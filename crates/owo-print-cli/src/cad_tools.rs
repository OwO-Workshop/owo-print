// SPDX-License-Identifier: Apache-2.0

//! `owo_print_cad_to_plate`: `build123d` `.step` / `.stl` / `.3mf` or an `owo-hardware`
//! manifest to a sliced, fit-checked plate with a validated Vortek / AMS slot plan, optionally
//! with a filament per `.3mf` part.
//!
//! It reads live telemetry and runs the local slicer but never commands the printer. The
//! returned `start_print_args` go to `owo_print_upload_and_start_print`, which only stages a
//! human Micro-Approval Card.

use std::path::{Path, PathBuf};

use owo_print_core::PrinterProfile;
use owo_print_slicer::{
    CadInput, CadToPlateRequest, PartFilament, PlateWorkflow, SlotOverride, build_volume_mm,
    loaded_trays, resolve_confined, topology_from_telemetry,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::catalog::MAX_SLICE_FILES;
use crate::service::{PrintService, parse};

/// `owo_print_cad_to_plate` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CadArgs {
    /// Fleet profile id.
    printer_id: String,
    /// New `.gcode.3mf` name, or a path directly inside `slices/`.
    output_path: String,
    /// `.step` / `.stp` / `.stl` / `.3mf` files inside the home root.
    #[serde(default)]
    models: Vec<String>,
    /// `mcad-manifest.json` or `pcbway-cnc-manifest.json` inside the home root.
    manifest: Option<String>,
    /// Part numbers to take from `manifest`.
    #[serde(default)]
    parts: Vec<String>,
    /// Slot overrides: `<slot>=ams<unit>:<tray>`, `<slot>=ext`, `<slot>=nozzle:<index>`.
    #[serde(default)]
    slots: Vec<String>,
    /// Machine/process presets inside the home root; replace the `print.toml` presets.
    #[serde(default)]
    settings_files: Vec<String>,
    /// Filament presets inside the home root; replace the `print.toml` preset.
    #[serde(default)]
    filament_files: Vec<String>,
    /// Let the slicer re-orient parts; off keeps the CAD Z-up.
    #[serde(default)]
    auto_orient: bool,
    /// Retry once with each part's STL if the STEP slice fails.
    #[serde(default)]
    allow_stl_fallback: bool,
    /// Per-part filaments for `.3mf` models: `<object name>=<filament slot>`.
    #[serde(default)]
    part_filaments: Vec<String>,
}

impl PrintService {
    /// Resolves, fit-checks, slices and slot-plans one plate; returns the plan and the
    /// arguments for `owo_print_upload_and_start_print`.
    ///
    /// Every input is confined (home root, manifest dir, `[slicer].profiles_dir`) and the
    /// toolhead and trays come from live telemetry, checked against `print.toml`'s
    /// `vortek_hotends` / `ams_units`, all before the slicer runs. Errors with no slicer, an
    /// unknown build volume, or a busy slice lock.
    pub(crate) fn cad_to_plate(&self, arguments: Value) -> Result<Value, String> {
        let args: CadArgs = parse(arguments)?;
        let slicer = self.slicer()?;
        let profile = self.printer(&args.printer_id)?;
        let lists = [
            args.models.len() + args.parts.len(),
            args.slots.len(),
            args.settings_files.len(),
            args.filament_files.len(),
            args.part_filaments.len(),
        ];
        if lists.iter().any(|n| *n > MAX_SLICE_FILES) {
            return Err(format!("at most {MAX_SLICE_FILES} entries per list"));
        }
        let inputs = self.cad_inputs(&args)?;
        let overrides = args
            .slots
            .iter()
            .map(|s| s.parse::<SlotOverride>().map_err(|err| err.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        let part_filaments = args
            .part_filaments
            .iter()
            .map(|s| s.parse::<PartFilament>().map_err(|err| err.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        let (settings_files, filament_files) = self.presets(profile, &args)?;
        let build_volume = build_volume_mm(&profile.model).ok_or_else(|| {
            format!(
                "no known build volume for model '{}'",
                profile.model.as_str()
            )
        })?;
        let telemetry = self.telemetry(profile)?;
        let err = |e: owo_print_slicer::SlotMapError| e.to_string();
        let topology = topology_from_telemetry(&profile.model, &telemetry, profile.vortek_hotends)
            .map_err(err)?;
        let trays = loaded_trays(&telemetry, profile.ams_units).map_err(err)?;

        let _one_slice = self.slice_guard()?;
        let request = CadToPlateRequest {
            inputs,
            output_path: self.slice_output(&args.output_path)?,
            build_volume_mm: build_volume,
            topology,
            loaded_trays: trays,
            overrides,
            settings_files,
            filament_files,
            auto_orient: args.auto_orient,
            allow_stl_fallback: args.allow_stl_fallback,
            part_filaments,
        };
        let mut plan = PlateWorkflow {
            backend: slicer.as_ref(),
        }
        .run(&request)
        .map_err(|err| err.to_string())?;

        if let Some(thumb) = plan.plate.thumbnail.as_mut() {
            thumb.png_bytes = Vec::new();
        }
        let start_print_args = json!({
            "printer_id": profile.id,
            "file_path": plan.output_path,
            "plate_index": plan.plate.index,
            "use_ams": plan.slot_plan.use_ams,
            "ams_mapping": plan.slot_plan.mapping.ams_mapping2,
        });
        Ok(json!({ "plan": plan, "start_print_args": start_print_args }))
    }

    /// Direct models by extension, then the manifest's parts; each path home-confined.
    fn cad_inputs(&self, args: &CadArgs) -> Result<Vec<CadInput>, String> {
        let direct = args.models.iter().map(|raw| {
            let path = self.input_file("models", raw)?;
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase);
            match ext.as_deref() {
                Some("step" | "stp") => Ok(CadInput::StepFile(path)),
                Some("stl") => Ok(CadInput::StlFile(path)),
                Some("3mf") => Ok(CadInput::ThreeMfFile(path)),
                _ => Err(format!(
                    "models: {} is not a .step / .stp / .stl / .3mf file",
                    path.display()
                )),
            }
        });
        let manifest = match (&args.manifest, args.parts.is_empty()) {
            (Some(raw), false) => Some(self.input_file("manifest", raw)?),
            (None, true) => None,
            (Some(_), true) => return Err("manifest given without parts".to_owned()),
            (None, false) => return Err("parts need a manifest".to_owned()),
        };
        let parts = manifest.iter().flat_map(|m| {
            args.parts.iter().map(|part| {
                Ok(CadInput::ManifestPart {
                    manifest: m.clone(),
                    part_number: part.clone(),
                })
            })
        });
        direct.chain(parts).collect()
    }

    /// Preset files: the call's own (home-confined) when given, else `print.toml`'s
    /// machine (printer `machine_profile` over `default_machine_profile`), process and
    /// filament presets, each confined to the absolute `[slicer].profiles_dir`.
    fn presets(
        &self,
        profile: &PrinterProfile,
        args: &CadArgs,
    ) -> Result<(Vec<PathBuf>, Vec<PathBuf>), String> {
        let own = |field, list: &[String]| -> Result<Vec<PathBuf>, String> {
            list.iter().map(|raw| self.input_file(field, raw)).collect()
        };
        let cfg = &self.fleet.slicer;
        let machine = profile
            .machine_profile
            .as_ref()
            .or(cfg.default_machine_profile.as_ref());
        let preset = |name: Option<&String>| -> Result<Option<PathBuf>, String> {
            let Some(name) = name else { return Ok(None) };
            let dir = cfg
                .profiles_dir
                .as_deref()
                .map(Path::new)
                .filter(|d| d.is_absolute())
                .ok_or("print.toml names a slicer preset but [slicer].profiles_dir is not an absolute path")?;
            resolve_confined(dir, name)
                .map(Some)
                .map_err(|err| format!("slicer preset '{name}': {err}"))
        };
        let settings = if args.settings_files.is_empty() {
            [machine, cfg.default_process_profile.as_ref()]
                .into_iter()
                .filter_map(|name| preset(name).transpose())
                .collect::<Result<_, _>>()?
        } else {
            own("settings_files", &args.settings_files)?
        };
        let filaments = if args.filament_files.is_empty() {
            preset(cfg.default_filament_profile.as_ref())?
                .into_iter()
                .collect()
        } else {
            own("filament_files", &args.filament_files)?
        };
        Ok((settings, filaments))
    }
}
