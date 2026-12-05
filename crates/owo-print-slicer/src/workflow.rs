// SPDX-License-Identifier: Apache-2.0

//! `cad_to_plate`: resolve CAD inputs, check the build volume, slice once, check the plate,
//! and plan filament slots into a [`PrintJobPlan`]. It never talks to a printer.

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::backend::{SliceRequest, SlicerBackend};
use crate::cad::{CadInput, ResolvedPart, check_build_volume};
use crate::discovery::SlicerKind;
use crate::error::PlateError;
use crate::inspect::{SlicedArchiveManifest, SlicedPlateManifest};
use crate::model_settings::{
    PartFilament, build_objects, match_part_filaments, model_settings_config,
    stage_with_model_settings,
};
use crate::profiles::check_presets;
use crate::vortek::{
    LoadedTray, PrinterToolheadTopology, SlotMappingPlan, SlotOverride, plan_filament_slots,
    plate_filaments,
};

/// Everything `cad_to_plate` needs; build with [`CadToPlateRequest::new`] and adjust fields.
#[derive(Debug, Clone, PartialEq)]
pub struct CadToPlateRequest {
    /// Parts to put on one plate.
    pub inputs: Vec<CadInput>,
    /// Where the slicer places the `.gcode.3mf`; must not exist yet.
    pub output_path: PathBuf,
    /// Printable volume `[x, y, z]` in millimeters; a machine preset can only shrink it.
    pub build_volume_mm: [f64; 3],
    /// Printer toolhead the slots are planned for.
    pub topology: PrinterToolheadTopology,
    /// Filaments loaded on the printer.
    pub loaded_trays: Vec<LoadedTray>,
    /// User slot overrides.
    pub overrides: Vec<SlotOverride>,
    /// Machine and process preset files.
    pub settings_files: Vec<PathBuf>,
    /// Filament preset files.
    pub filament_files: Vec<PathBuf>,
    /// Lets the slicer re-orient parts; off keeps `build123d`'s Z-up datums.
    pub auto_orient: bool,
    /// Retries once with each part's STL when slicing the STEP files fails.
    pub allow_stl_fallback: bool,
    /// Filament slot per named `.3mf` build object, written into `model_settings.config`.
    pub part_filaments: Vec<PartFilament>,
}

impl CadToPlateRequest {
    /// Request with no trays, overrides, presets or part filaments, orientation kept, and no
    /// STL fallback.
    #[must_use]
    pub fn new(
        inputs: Vec<CadInput>,
        output_path: PathBuf,
        build_volume_mm: [f64; 3],
        topology: PrinterToolheadTopology,
    ) -> Self {
        Self {
            inputs,
            output_path,
            build_volume_mm,
            topology,
            loaded_trays: Vec::new(),
            overrides: Vec::new(),
            settings_files: Vec::new(),
            filament_files: Vec::new(),
            auto_orient: false,
            allow_stl_fallback: false,
            part_filaments: Vec::new(),
        }
    }
}

/// A sliced, checked plate and its filament routing, ready for a human-approved start.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PrintJobPlan {
    /// Resolved parts in input order, with the envelope the fit check used.
    pub parts: Vec<ResolvedPart>,
    /// The placed `.gcode.3mf`.
    pub output_path: PathBuf,
    /// Whether the slice that succeeded used the STL fallbacks.
    pub stl_fallback_used: bool,
    /// Slicer that produced the plate.
    pub slicer_kind: SlicerKind,
    /// Slice wall-clock time in milliseconds.
    pub duration_ms: u64,
    /// The one sliced plate.
    pub plate: SlicedPlateManifest,
    /// Filament routing for that plate.
    pub slot_plan: SlotMappingPlan,
}

/// Runs `cad_to_plate` against one slicer backend.
#[derive(Debug, Clone, Copy)]
pub struct PlateWorkflow<'a, B: SlicerBackend + ?Sized> {
    /// Slicer used for `--info` envelopes and the slice itself.
    pub backend: &'a B,
}

impl<B: SlicerBackend + ?Sized> PlateWorkflow<'_, B> {
    /// Checks every preset file, resolves every input, fit-checks every part, slices once
    /// (`--orient 0` unless `auto_orient`, `--arrange 1`, `--ensure-on-bed`), and plans the
    /// plate's filaments.
    ///
    /// Every check runs before the slicer does. Parts are fit against `build_volume_mm`, cut
    /// down per axis to the machine preset's printable volume when one is given. A part with
    /// no manifest envelope uses the slicer's `--info` bounding box; with neither it fails.
    /// `part_filaments` are written into private copies of the `.3mf` inputs, which are
    /// removed after the slice. The slice must yield exactly one plate the slicer reports
    /// nothing outside of, printing every assigned filament; a rejected plate's file is
    /// removed. With `allow_stl_fallback`, a failed slice is retried once with each part's STL
    /// where the manifest lists one.
    pub fn run(&self, request: &CadToPlateRequest) -> Result<PrintJobPlan, PlateError> {
        if request.inputs.is_empty() {
            return Err(PlateError::NoInputs);
        }
        // The smaller of preset and table per axis, so a preset can't widen the real bed.
        let volume = check_presets(&request.settings_files, &request.filament_files)?
            .map_or(request.build_volume_mm, |preset| {
                [0, 1, 2].map(|i| preset[i].min(request.build_volume_mm[i]))
            });
        let parts = request
            .inputs
            .iter()
            .map(|input| self.fit(input.resolve()?, volume))
            .collect::<Result<Vec<_>, PlateError>>()?;

        let Some((staging, models)) = stage_part_filaments(request, &parts)? else {
            let models = parts.iter().map(|p| p.path.clone()).collect();
            return self.slice_and_plan(request, parts, models);
        };
        let planned = self.slice_and_plan(request, parts, models);
        match (planned, fs::remove_dir_all(&staging)) {
            (planned, Ok(())) | (planned @ Err(_), Err(_)) => planned,
            (Ok(_), Err(source)) => Err(PlateError::Io {
                path: staging,
                source,
            }),
        }
    }

    /// Slices `models` (one per part, in order), retrying with STL fallbacks when allowed,
    /// then checks and plans the plate; a rejected plate's file is removed.
    fn slice_and_plan(
        &self,
        request: &CadToPlateRequest,
        parts: Vec<ResolvedPart>,
        models: Vec<PathBuf>,
    ) -> Result<PrintJobPlan, PlateError> {
        let has_fallback = parts.iter().any(|p| p.stl_fallback.is_some());
        let fallback = parts
            .iter()
            .zip(&models)
            .map(|(p, model)| p.stl_fallback.clone().unwrap_or_else(|| model.clone()))
            .collect();
        let (output, stl_fallback_used) = match self.backend.slice(&slice_request(request, models))
        {
            Ok(output) => (output, false),
            Err(err) if !request.allow_stl_fallback || !has_fallback => return Err(err.into()),
            Err(step) => match self.backend.slice(&slice_request(request, fallback)) {
                Ok(output) => (output, true),
                Err(stl) => {
                    return Err(PlateError::StlFallbackFailed {
                        step: Box::new(step),
                        stl: Box::new(stl),
                    });
                }
            },
        };

        match plan_plate(request, &output.manifest) {
            Ok((plate, slot_plan)) => Ok(PrintJobPlan {
                parts,
                output_path: output.output_path,
                stl_fallback_used,
                slicer_kind: output.slicer_kind,
                duration_ms: output.duration_ms,
                plate,
                slot_plan,
            }),
            // A rejected plate must not stay where a start-print call could pick it up.
            Err(source) => match fs::remove_file(&output.output_path) {
                Ok(()) => Err(source),
                Err(cleanup) if cleanup.kind() == std::io::ErrorKind::NotFound => Err(source),
                Err(cleanup) => Err(PlateError::RejectedSliceLeft {
                    source: Box::new(source),
                    cleanup,
                }),
            },
        }
    }

    /// Fills a missing envelope from `--info` and checks the part fits as exported.
    fn fit(&self, mut part: ResolvedPart, volume_mm: [f64; 3]) -> Result<ResolvedPart, PlateError> {
        if part.envelope_mm.is_none() {
            part.envelope_mm = self.backend.inspect_model(&part.path)?.bounding_box_mm;
        }
        let envelope = part
            .envelope_mm
            .ok_or_else(|| PlateError::MissingEnvelope {
                part: part.part_number.clone(),
            })?;
        check_build_volume(&part.part_number, envelope, volume_mm)?;
        Ok(part)
    }
}

/// Checks the slice is exactly one plate with every object reported inside, then plans it.
fn plan_plate(
    request: &CadToPlateRequest,
    manifest: &SlicedArchiveManifest,
) -> Result<(SlicedPlateManifest, SlotMappingPlan), PlateError> {
    let plate = match manifest.plates.as_slice() {
        [plate] if plate.outside == Some(false) => plate,
        [_] => {
            return Err(PlateError::PlateLayout {
                detail: "the slicer did not confirm every object is inside the plate".to_owned(),
            });
        }
        plates => {
            return Err(PlateError::PlateLayout {
                detail: format!("expected one plate, the slicer made {}", plates.len()),
            });
        }
    };
    let filaments = plate_filaments(plate, manifest.project_settings.as_ref())?;
    // The slicer may ignore model_settings.config; a part on the wrong filament must not print.
    if let Some(part) = request
        .part_filaments
        .iter()
        .find(|part| !filaments.iter().any(|f| f.slot == part.filament))
    {
        return Err(PlateError::PlateLayout {
            detail: format!(
                "the slicer did not use filament {} assigned to '{}'",
                part.filament, part.object
            ),
        });
    }
    let slot_plan = plan_filament_slots(
        &request.topology,
        &request.loaded_trays,
        &filaments,
        &request.overrides,
    )?;
    Ok((plate.clone(), slot_plan))
}

/// The slice request for one attempt: CAD-aware placement flags plus the request's presets.
fn slice_request(request: &CadToPlateRequest, models: Vec<PathBuf>) -> SliceRequest {
    let mut slice = SliceRequest::new(models, request.output_path.clone());
    slice.settings_files.clone_from(&request.settings_files);
    slice.filament_files.clone_from(&request.filament_files);
    slice.orient = Some(request.auto_orient);
    slice.arrange = Some(true);
    slice.ensure_on_bed = true;
    slice
}

/// Writes `part_filaments` into private `0700`-dir copies of the `.3mf` parts they name.
///
/// Returns the staging dir and one model path per part (the copy, or the original), or `None`
/// when no part filament is asked for. Fails with `PartFilament` on a filament past the given
/// filament presets, a name matching no `.3mf` build object or several, or an input that
/// already carries `model_settings.config`; nothing is left behind on failure.
fn stage_part_filaments(
    request: &CadToPlateRequest,
    parts: &[ResolvedPart],
) -> Result<Option<(PathBuf, Vec<PathBuf>)>, PlateError> {
    if request.part_filaments.is_empty() {
        return Ok(None);
    }
    let presets = request.filament_files.len();
    if let Some(part) = request
        .part_filaments
        .iter()
        .find(|p| presets > 0 && usize::try_from(p.filament).map_or(true, |f| f > presets))
    {
        return Err(PlateError::PartFilament {
            detail: format!(
                "'{}' asks for filament {} but only {presets} filament presets are given",
                part.object, part.filament
            ),
        });
    }
    let is_3mf = |path: &Path| {
        path.extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("3mf"))
    };
    let objects = parts
        .iter()
        .enumerate()
        .filter(|(_, part)| is_3mf(&part.path))
        .map(|(idx, part)| Ok((idx, build_objects(&part.path)?)))
        .collect::<Result<Vec<_>, PlateError>>()?;
    let matched = match_part_filaments(&objects, &request.part_filaments)?;

    let staging = private_staging_dir()?;
    let models = parts
        .iter()
        .enumerate()
        .map(|(idx, part)| {
            let Some(assigned) = matched.get(&idx) else {
                return Ok(part.path.clone());
            };
            let dest = staging.join(format!("{idx}-{}.3mf", part.part_number));
            stage_with_model_settings(&part.path, &dest, &model_settings_config(assigned)?)?;
            Ok(dest)
        })
        .collect::<Result<Vec<_>, PlateError>>();
    match models {
        Ok(models) => Ok(Some((staging, models))),
        Err(err) => match fs::remove_dir_all(&staging) {
            Ok(()) => Err(err),
            Err(source) => Err(PlateError::Io {
                path: staging,
                source,
            }),
        },
    }
}

/// Creates a fresh `0700` directory under the temp dir for staged `.3mf` copies.
fn private_staging_dir() -> Result<PathBuf, PlateError> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let dir = std::env::temp_dir().join(format!(
        "owo-print-parts-{}-{nanos}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|source| PlateError::Io {
            path: dir.clone(),
            source,
        })?;
    Ok(dir)
}
