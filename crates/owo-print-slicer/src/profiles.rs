// SPDX-License-Identifier: Apache-2.0

//! Strict loader for the slicer preset JSON files `cad_to_plate` hands to `--load-settings` and
//! `--load-filaments`, and the machine preset's printable volume for the pre-slice fit check.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::cad::read_capped_file;
use crate::discovery::has_control_or_nul;
use crate::error::PlateError;

/// Maximum accepted preset size; upstream machine presets with embedded G-code are under
/// 100 KiB, so 1 MiB only bounds memory against a hostile file.
pub const MAX_PRESET_BYTES: u64 = 1024 * 1024;

/// Maximum length of a preset `name` / `inherits`, matching `print.toml`'s profile names.
const MAX_PRESET_NAME_LEN: usize = 256;

/// Preset role, from its `type` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresetKind {
    /// `"machine"`: printer, nozzle and bed.
    Machine,
    /// `"process"`: layer height, walls, infill, speeds.
    Process,
    /// `"filament"`: material temperatures and flow.
    Filament,
}

/// A preset file that passed [`load_preset`].
#[derive(Debug, Clone, PartialEq)]
pub struct Preset {
    /// Role from `type`.
    pub kind: PresetKind,
    /// `name`.
    pub name: String,
    /// System preset it builds on (`inherits`), resolved by the slicer.
    pub inherits: Option<String>,
    /// Printable `[x, y, z]` in millimeters every nozzle reaches; machine presets that set it.
    pub build_volume_mm: Option<[f64; 3]>,
}

/// Builds a [`PlateError::InvalidPreset`].
fn invalid(path: &Path, detail: impl Into<String>) -> PlateError {
    PlateError::InvalidPreset {
        path: path.to_path_buf(),
        detail: detail.into(),
    }
}

/// Reads and validates one preset file.
///
/// The file must be a regular non-symlink file of at most [`MAX_PRESET_BYTES`] holding a JSON
/// object whose values are all strings or arrays of strings (the slicers' preset shape) and
/// no `post_process` or `*_gcode` key, with
/// `type` of `machine` / `process` / `filament`, a `name`, and an optional `inherits`, each
/// 1..=256 bytes without control characters. A machine preset that gives `printable_area` /
/// `printable_height` must give both, well formed. Fails with `InvalidPreset`, `UnsafePath`, `FileTooLarge` or `Io`.
pub fn load_preset(path: &Path) -> Result<Preset, PlateError> {
    let bytes = read_capped_file(path, MAX_PRESET_BYTES)?;
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|err| invalid(path, err.to_string()))?;
    let Value::Object(fields) = value else {
        return Err(invalid(path, "not a JSON object"));
    };
    if let Some((key, _)) = fields.iter().find(|(_, v)| !is_preset_value(v)) {
        return Err(invalid(
            path,
            format!("{key:?} must be a string or an array of strings"),
        ));
    }
    if let Some(key) = fields.keys().find(|k| is_forbidden_key(k)) {
        return Err(invalid(
            path,
            format!("{key:?} is not allowed: presets may not run scripts or carry G-code"),
        ));
    }
    let kind = match fields.get("type").and_then(Value::as_str) {
        Some("machine") => PresetKind::Machine,
        Some("process") => PresetKind::Process,
        Some("filament") => PresetKind::Filament,
        _ => return Err(invalid(path, "'type' must be machine, process or filament")),
    };
    let name =
        preset_name(path, &fields, "name")?.ok_or_else(|| invalid(path, "missing 'name'"))?;
    let inherits = preset_name(path, &fields, "inherits")?;
    let build_volume_mm = match kind {
        PresetKind::Machine => machine_volume(&fields).map_err(|d| invalid(path, d))?,
        PresetKind::Process | PresetKind::Filament => None,
    };
    Ok(Preset {
        kind,
        name,
        inherits,
        build_volume_mm,
    })
}

/// Loads every preset of a slice: `settings` must be machine or process presets with at most
/// one machine, `filaments` filament presets. Returns the machine preset's build volume, if any.
pub fn check_presets(
    settings: &[PathBuf],
    filaments: &[PathBuf],
) -> Result<Option<[f64; 3]>, PlateError> {
    let mut volume = None;
    for path in settings {
        let preset = load_preset(path)?;
        match preset.kind {
            PresetKind::Machine if volume.is_some() => {
                return Err(invalid(path, "a second machine preset"));
            }
            PresetKind::Machine => volume = preset.build_volume_mm,
            PresetKind::Process => {}
            PresetKind::Filament => {
                return Err(invalid(path, "a filament preset given as a settings file"));
            }
        }
    }
    for path in filaments {
        if load_preset(path)?.kind != PresetKind::Filament {
            return Err(invalid(path, "not a filament preset"));
        }
    }
    Ok(volume)
}

/// Keys that make the slicer run a program (`post_process`) or emit raw G-code, which would
/// bypass the physical-safety G-code filter.
fn is_forbidden_key(key: &str) -> bool {
    key == "post_process" || key.ends_with("_gcode")
}

/// Slicer presets only hold strings and arrays of strings.
fn is_preset_value(value: &Value) -> bool {
    match value {
        Value::String(_) => true,
        Value::Array(items) => items.iter().all(Value::is_string),
        _ => false,
    }
}

/// Reads an optional name-like string field, rejecting blank, oversize or control characters.
fn preset_name(
    path: &Path,
    fields: &Map<String, Value>,
    key: &str,
) -> Result<Option<String>, PlateError> {
    let Some(value) = fields.get(key) else {
        return Ok(None);
    };
    let name = value
        .as_str()
        .filter(|s| {
            !s.trim().is_empty()
                && s.len() <= MAX_PRESET_NAME_LEN
                && !has_control_or_nul(std::ffi::OsStr::new(s))
        })
        .ok_or_else(|| {
            invalid(
                path,
                format!("'{key}' must be 1..={MAX_PRESET_NAME_LEN} bytes"),
            )
        })?;
    Ok(Some(name.to_owned()))
}

/// Volume every nozzle reaches: the `printable_area` bounding box intersected with each
/// `extruder_printable_area`, up to the lowest of `printable_height` and
/// `extruder_printable_height`. `None` when the preset leaves the bed to its `inherits` parent.
fn machine_volume(fields: &Map<String, Value>) -> Result<Option<[f64; 3]>, String> {
    // Points come as one "XxY" per string or comma-joined in one string; take both shapes.
    let strings = |key: &str| -> Vec<&str> {
        match fields.get(key) {
            Some(Value::String(s)) => vec![s.as_str()],
            Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        }
    };
    let area = strings("printable_area");
    let heights = strings("printable_height");
    if area.is_empty() && heights.is_empty() {
        return Ok(None);
    }
    if area.is_empty() || heights.is_empty() {
        return Err("machine preset needs both 'printable_area' and 'printable_height'".to_owned());
    }
    let mut bbox = bounding_box(area.iter().flat_map(|s| s.split(',')))?;
    for polygon in strings("extruder_printable_area") {
        let other = bounding_box(polygon.split(','))?;
        bbox = [
            bbox[0].max(other[0]),
            bbox[1].max(other[1]),
            bbox[2].min(other[2]),
            bbox[3].min(other[3]),
        ];
    }
    let height = heights
        .into_iter()
        .chain(strings("extruder_printable_height"))
        .map(parse_height)
        .try_fold(f64::INFINITY, |low, h| h.map(|h| low.min(h)))?;
    let volume = [bbox[2] - bbox[0], bbox[3] - bbox[1], height];
    if volume.iter().all(|d| *d > 0.0) {
        Ok(Some(volume))
    } else {
        Err(format!("printable volume {volume:?} mm is empty"))
    }
}

/// `[min_x, min_y, max_x, max_y]` of `"XxY"` points; needs at least three.
fn bounding_box<'a>(points: impl Iterator<Item = &'a str>) -> Result<[f64; 4], String> {
    let parsed = points
        .map(|p| {
            let (x, y) = p
                .trim()
                .split_once('x')
                .ok_or_else(|| format!("bad printable point {p:?}"))?;
            Ok((parse_coord(x)?, parse_coord(y)?))
        })
        .collect::<Result<Vec<_>, String>>()?;
    if parsed.len() < 3 {
        return Err("a printable area needs at least three points".to_owned());
    }
    Ok(parsed.iter().fold(
        [
            f64::INFINITY,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NEG_INFINITY,
        ],
        |b, &(x, y)| [b[0].min(x), b[1].min(y), b[2].max(x), b[3].max(y)],
    ))
}

/// Parses a finite bed coordinate in millimeters; some beds start below zero.
fn parse_coord(raw: &str) -> Result<f64, String> {
    raw.trim()
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .ok_or_else(|| format!("bad millimeter value {raw:?}"))
}

/// Parses a finite, non-negative height in millimeters.
fn parse_height(raw: &str) -> Result<f64, String> {
    parse_coord(raw).and_then(|v| {
        if v >= 0.0 {
            Ok(v)
        } else {
            Err(format!("negative height {raw:?}"))
        }
    })
}
