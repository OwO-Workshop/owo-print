// SPDX-License-Identifier: Apache-2.0

//! Strict loader for the slicer preset JSON files `cad_to_plate` hands to `--load-settings` and
//! `--load-filaments`, and the machine preset's printable volume for the pre-slice fit check.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::backend::StagingDir;
use crate::cad::read_capped_file;
use crate::discovery::has_control_or_bidi;
use crate::error::{PlateError, SlicerError};

/// Maximum accepted preset size; upstream machine presets with embedded G-code are under
/// 100 KiB, so 1 MiB only bounds memory against a hostile file.
pub const MAX_PRESET_BYTES: u64 = 1024 * 1024;

/// Maximum length of a preset `name` / `inherits`, matching `print.toml`'s profile names.
const MAX_PRESET_NAME_LEN: usize = 256;

/// Maximum inheritance/include recursion depth when flattening bundled slicer system presets.
const MAX_INHERIT_DEPTH: usize = 16;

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

/// Presets that passed [`check_presets`], as private copies of the exact bytes checked.
///
/// The copies sit in an owned `0700` dir, removed when this is dropped; keep it alive until
/// the slice is done and hand the slicer these paths, never the originals.
pub struct CheckedPresets {
    /// The machine preset's build volume, if it gives one.
    pub build_volume_mm: Option<[f64; 3]>,
    /// Copies of the settings files, in order.
    pub settings_files: Vec<PathBuf>,
    /// Copies of the filament files, in order.
    pub filament_files: Vec<PathBuf>,
    /// Holds the copies; `None` when there are no presets.
    _staging: Option<StagingDir>,
}

impl std::fmt::Debug for CheckedPresets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckedPresets")
            .field("build_volume_mm", &self.build_volume_mm)
            .field("settings_files", &self.settings_files)
            .field("filament_files", &self.filament_files)
            .finish_non_exhaustive()
    }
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
/// 1..=256 bytes without control (C0, DEL, C1) or bidi formatting characters. A machine preset that gives `printable_area` /
/// `printable_height` must give both, well formed. Fails with `InvalidPreset`, `UnsafePath`, `FileTooLarge` or `Io`.
pub fn load_preset(path: &Path) -> Result<Preset, PlateError> {
    parse_preset(path, &read_capped_file(path, MAX_PRESET_BYTES)?)
}

/// [`load_preset`] on bytes already read from `path`.
fn parse_preset(path: &Path, bytes: &[u8]) -> Result<Preset, PlateError> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|err| invalid(path, err.to_string()))?;
    let Value::Object(fields) = value else {
        return Err(invalid(path, "not a JSON object"));
    };
    if let Some((key, _)) = fields.iter().find(|(_, v)| !is_preset_value(v)) {
        return Err(invalid(
            path,
            format!("{key:?} must be a string or an array of strings"),
        ));
    }
    if let Some((key, _)) = fields.iter().find(|(k, v)| is_forbidden_entry(k, v)) {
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
        PresetKind::Machine => {
            machine_volume(&fields, inherits.is_some()).map_err(|d| invalid(path, d))?
        }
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
/// one machine, `filaments` filament presets.
///
/// Each file is read once and its checked bytes copied (`0600`, `create_new`) into a private
/// staging dir under `staging_root` (the platform temp dir when `None`), so a file swapped
/// after the check never reaches the slicer.
pub fn check_presets(
    settings: &[PathBuf],
    filaments: &[PathBuf],
    staging_root: Option<&Path>,
) -> Result<CheckedPresets, PlateError> {
    if settings.is_empty() && filaments.is_empty() {
        return Ok(CheckedPresets {
            build_volume_mm: None,
            settings_files: Vec::new(),
            filament_files: Vec::new(),
            _staging: None,
        });
    }
    let staging = StagingDir::create(staging_root)?;
    let stage = |path: &Path, dest: PathBuf| -> Result<(Preset, PathBuf), PlateError> {
        let bytes = read_capped_file(path, MAX_PRESET_BYTES)?;
        let preset = parse_preset(path, &bytes)?;
        let io = |source| PlateError::Io {
            path: dest.clone(),
            source,
        };
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&dest)
            .map_err(io)?;
        file.write_all(&bytes).map_err(io)?;
        Ok((preset, dest))
    };
    let mut volume = None;
    let mut settings_files = Vec::with_capacity(settings.len());
    for (idx, path) in settings.iter().enumerate() {
        let (preset, copy) = stage(path, staging.path().join(format!("settings-{idx}.json")))?;
        settings_files.push(copy);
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
    let filament_files = filaments
        .iter()
        .enumerate()
        .map(|(idx, path)| {
            let (preset, copy) = stage(path, staging.path().join(format!("filament-{idx}.json")))?;
            if preset.kind == PresetKind::Filament {
                Ok(copy)
            } else {
                Err(invalid(path, "not a filament preset"))
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(CheckedPresets {
        build_volume_mm: volume,
        settings_files,
        filament_files,
        _staging: Some(staging),
    })
}

/// Keys that make the slicer run a program (`post_process`) or emit raw G-code, which would
/// bypass the physical-safety G-code filter. Comment-only `*_gcode` placeholders (as shipped
/// in official Bambu filament presets) emit no commands and are permitted.
fn is_forbidden_entry(key: &str, value: &Value) -> bool {
    if key == "post_process" {
        return true;
    }
    key.ends_with("_gcode") && !is_comment_only_gcode(value)
}

/// Returns `true` when every line of a string or string-array G-code value is blank or a `;` comment.
fn is_comment_only_gcode(value: &Value) -> bool {
    let lines_ok = |s: &str| {
        s.lines()
            .map(str::trim)
            .all(|line| line.is_empty() || line.starts_with(';'))
    };
    match value {
        Value::String(s) => lines_ok(s),
        Value::Array(items) => items.iter().all(|item| item.as_str().is_some_and(lines_ok)),
        _ => false,
    }
}

/// Slicer presets only hold strings and arrays of strings.
fn is_preset_value(value: &Value) -> bool {
    match value {
        Value::String(_) => true,
        Value::Array(items) => items.iter().all(Value::is_string),
        _ => false,
    }
}

/// Reads an optional name-like string field, rejecting blank, oversize, control (C0, DEL, C1)
/// or bidi formatting characters.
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
                && !has_control_or_bidi(s)
        })
        .ok_or_else(|| {
            invalid(
                path,
                format!(
                    "'{key}' must be 1..={MAX_PRESET_NAME_LEN} bytes without control or bidi characters"
                ),
            )
        })?;
    Ok(Some(name.to_owned()))
}

/// Volume every nozzle reaches: the `printable_area` bounding box intersected with each
/// `extruder_printable_area`, up to the lowest of `printable_height` and
/// `extruder_printable_height`. `None` when the preset leaves the bed (or half of it) to its
/// `inherits` parent.
fn machine_volume(
    fields: &Map<String, Value>,
    has_inherits: bool,
) -> Result<Option<[f64; 3]>, String> {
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
        if !has_inherits {
            return Err(
                "machine preset needs both 'printable_area' and 'printable_height'".to_owned(),
            );
        }
        // Validate whichever half is present inline; the missing half comes from `inherits`.
        if !area.is_empty() {
            let _ = bounding_box(area.iter().flat_map(|s| s.split(',')))?;
            for polygon in strings("extruder_printable_area") {
                let _ = bounding_box(polygon.split(','))?;
            }
        } else {
            for h in heights
                .into_iter()
                .chain(strings("extruder_printable_height"))
            {
                let _ = parse_height(h)?;
            }
        }
        return Ok(None);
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

/// Resolves `inherits` and `include` chains against the slicer `.app` bundle's
/// `Contents/Resources/profiles/` directory, writing flattened `0600` copies into `staging_dir`.
///
/// BambuStudio CLI does not resolve `inherits` for `--load-settings` or `--load-filaments` files,
/// falling back to defaults or rejecting official bundled presets. When `binary_path` does not sit
/// inside an app bundle with `Resources/profiles/`, the input paths are returned unchanged.
pub(crate) fn flatten_presets_for_bundle(
    binary_path: &Path,
    settings: &[PathBuf],
    filaments: &[PathBuf],
    staging_dir: &Path,
) -> Result<(Vec<PathBuf>, Vec<PathBuf>), SlicerError> {
    let Some(profiles_root) = bundled_profiles_dir(binary_path) else {
        return Ok((settings.to_vec(), filaments.to_vec()));
    };
    let vendors = vendor_dirs(&profiles_root);
    if vendors.is_empty() {
        return Ok((settings.to_vec(), filaments.to_vec()));
    }
    let resolved_settings = settings
        .iter()
        .enumerate()
        .map(|(idx, p)| flatten_one(p, &vendors, staging_dir, "settings", idx))
        .collect::<Result<Vec<_>, _>>()?;
    let resolved_filaments = filaments
        .iter()
        .enumerate()
        .map(|(idx, p)| flatten_one(p, &vendors, staging_dir, "filament", idx))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((resolved_settings, resolved_filaments))
}

/// Locates `<App>.app/Contents/Resources/profiles` relative to `<App>.app/Contents/MacOS/<bin>`.
fn bundled_profiles_dir(binary_path: &Path) -> Option<PathBuf> {
    let contents_dir = binary_path.parent()?.parent()?;
    let profiles = contents_dir.join("Resources/profiles");
    profiles.is_dir().then_some(profiles)
}

/// Lists vendor subdirectories under `Resources/profiles`, preferring `BBL` first.
fn vendor_dirs(profiles_root: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(profiles_root) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    if let Some(pos) = dirs
        .iter()
        .position(|p| p.file_name().and_then(|n| n.to_str()) == Some("BBL"))
    {
        let bbl = dirs.remove(pos);
        dirs.insert(0, bbl);
    }
    dirs
}

/// Flattens one preset JSON file if it declares `inherits` or `include` matching a bundled parent.
fn flatten_one(
    path: &Path,
    vendors: &[PathBuf],
    staging_dir: &Path,
    prefix: &str,
    idx: usize,
) -> Result<PathBuf, SlicerError> {
    let Ok(bytes) = read_capped_file(path, MAX_PRESET_BYTES) else {
        return Ok(path.to_path_buf());
    };
    let Ok(Value::Object(fields)) = serde_json::from_slice::<Value>(&bytes) else {
        return Ok(path.to_path_buf());
    };
    let Some(kind) = fields
        .get("type")
        .and_then(Value::as_str)
        .filter(|t| matches!(*t, "machine" | "process" | "filament"))
    else {
        return Ok(path.to_path_buf());
    };
    let has_chain = fields.get("inherits").and_then(Value::as_str).is_some()
        || fields.get("include").and_then(Value::as_array).is_some();
    if !has_chain {
        return Ok(path.to_path_buf());
    }

    let mut visited = HashSet::new();
    let (mut merged, resolved_any) = resolve_chain(&fields, kind, vendors, 0, &mut visited);
    if !resolved_any {
        return Ok(path.to_path_buf());
    }
    merged.remove("include");
    merged.remove("post_process");
    // Multi-filament H2C slicing in BambuStudio 02.09.02.62 segfaults if filament_colour is absent.
    if kind == "filament" && !merged.contains_key("filament_colour") {
        merged.insert(
            "filament_colour".to_owned(),
            Value::Array(vec![Value::String("#FFFFFF".to_owned())]),
        );
    }

    let dest = staging_dir.join(format!("resolved-{prefix}-{idx}.json"));
    let encoded =
        serde_json::to_vec(&Value::Object(merged)).map_err(|err| SlicerError::InvalidArgument {
            field: "presets",
            reason: format!("failed to serialize flattened preset: {err}"),
        })?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&dest)
        .map_err(SlicerError::Io)?;
    file.write_all(&encoded).map_err(SlicerError::Io)?;
    Ok(dest)
}

/// Recursively resolves `inherits` and `include` references from bundled vendor directories.
fn resolve_chain(
    fields: &Map<String, Value>,
    kind: &str,
    vendors: &[PathBuf],
    depth: usize,
    visited: &mut HashSet<String>,
) -> (Map<String, Value>, bool) {
    if depth >= MAX_INHERIT_DEPTH {
        return (fields.clone(), false);
    }
    let mut merged = Map::new();
    let mut resolved_any = false;

    if let Some(parent_name) = fields.get("inherits").and_then(Value::as_str)
        && let Some((parent_fields, parent_resolved)) =
            load_and_resolve_bundled(parent_name, kind, vendors, depth + 1, visited)
    {
        merged.extend(parent_fields);
        resolved_any |= parent_resolved;
    }

    if let Some(includes) = fields.get("include").and_then(Value::as_array) {
        for inc_name in includes.iter().filter_map(Value::as_str) {
            if let Some((inc_fields, inc_resolved)) =
                load_and_resolve_bundled(inc_name, kind, vendors, depth + 1, visited)
            {
                merged.extend(inc_fields);
                resolved_any |= inc_resolved;
            }
        }
    }

    merged.extend(fields.clone());
    (merged, resolved_any)
}

/// Loads one bundled preset JSON by validated name from `<vendor>/<kind>/<name>.json`.
fn load_and_resolve_bundled(
    name: &str,
    kind: &str,
    vendors: &[PathBuf],
    depth: usize,
    visited: &mut HashSet<String>,
) -> Option<(Map<String, Value>, bool)> {
    if !is_safe_bundled_name(name) || !visited.insert(name.to_owned()) {
        return None;
    }
    let filename = format!("{name}.json");
    let raw = vendors.iter().find_map(|vendor| {
        let candidate = vendor.join(kind).join(&filename);
        let bytes = read_capped_file(&candidate, MAX_PRESET_BYTES).ok()?;
        let Value::Object(map) = serde_json::from_slice::<Value>(&bytes).ok()? else {
            return None;
        };
        Some(map)
    })?;
    let (resolved, _) = resolve_chain(&raw, kind, vendors, depth, visited);
    visited.remove(name);
    Some((resolved, true))
}

/// Rejects path separators, `..`, blank names, oversize names, and control/bidi characters.
fn is_safe_bundled_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name.len() <= MAX_PRESET_NAME_LEN
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !has_control_or_bidi(name)
}
