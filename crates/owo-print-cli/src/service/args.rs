// SPDX-License-Identifier: Apache-2.0

//! Service RPC tool argument schemas, validators, path confinement helpers, and RFC 3339 formatting.

use std::fs;
use std::io;
use std::num::NonZeroU32;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use owo_print_core::{CredentialStore, PrintError, PrinterTelemetry, SpeedProfile};
use owo_print_slicer::{BedType, SlicePlateTarget, SlicedArchiveManifest};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::catalog::{MAX_PATH_ARG_BYTES, MAX_PLATE_INDEX, MAX_SLICE_TIMEOUT_SECS};
use crate::paths::find_symlink_ancestor;

use super::ToolResult;

/// Arguments for tools that take none; any key is rejected.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NoArgs {}

/// Arguments naming just a printer.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PrinterArgs {
    /// Fleet profile id.
    pub(crate) printer_id: String,
}

/// `owo_print_inspect_3mf` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InspectArgs {
    /// Absolute path to a `.3mf` inside the home root.
    pub(super) path: String,
}

/// `owo_print_get_approval` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ApprovalArgs {
    /// Id returned when the card was staged.
    pub(super) approval_id: String,
}

/// `owo_print_get_camera_frame` arguments: exactly one of `printer_id` or `approval_id`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CameraFrameArgs {
    /// Live printer camera source.
    pub(super) printer_id: Option<String>,
    /// Staged card bed snapshot source.
    pub(super) approval_id: Option<String>,
}

/// `owo_print_get_plate_preview` arguments: exactly one of `approval_id`, `path`, or `slice_name`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PlatePreviewArgs {
    /// Staged approval card with a frozen `.gcode.3mf` upload.
    pub(super) approval_id: Option<String>,
    /// Local `.3mf` / `.gcode.3mf` path inside the home root.
    pub(super) path: Option<String>,
    /// Bare `.3mf` / `.gcode.3mf` filename inside the private `slices/` dir.
    pub(super) slice_name: Option<String>,
    /// Optional printer id for live AMS/Vortek mismatch warnings when previewing by `path` or `slice_name`.
    pub(super) printer_id: Option<String>,
    /// Optional 1-based plate index override.
    pub(super) plate_index: Option<u32>,
}

/// `owo_print_slice_model` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SliceArgs {
    /// Absolute model paths inside the home root.
    pub(super) input_models: Vec<String>,
    /// New `.gcode.3mf` name, or a path directly inside `slices/`.
    pub(super) output_path: String,
    /// Optional process/machine preset files, confined like the models.
    #[serde(default)]
    pub(super) settings_files: Vec<String>,
    /// Optional filament preset files, confined like the models.
    #[serde(default)]
    pub(super) filament_files: Vec<String>,
    /// Optional build plate surface override (`--curr-bed-type`).
    pub(super) bed_type: Option<String>,
    /// Optional auto-orient flag (`--orient 1|0`).
    pub(super) orient: Option<bool>,
    /// Optional auto-arrange flag (`--arrange 1|0`).
    pub(super) arrange: Option<bool>,
    /// Optional `--ensure-on-bed` flag.
    pub(super) ensure_on_bed: Option<bool>,
    /// Optional plate target (`0` = all plates, `1..=64` = specific 1-based plate).
    pub(super) plate_target: Option<u32>,
    /// Optional filament preset IDs (`--load-filament-ids`).
    #[serde(default)]
    pub(super) filament_ids: Vec<String>,
    /// Optional `--allow-newer-file` flag.
    pub(super) allow_newer_file: Option<bool>,
    /// Optional per-request slicer timeout in seconds (`1..=1800`).
    pub(super) timeout: Option<u64>,
}

/// `owo_print_get_job` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GetJobArgs {
    /// Async job id returned by `print.slice_model` or `print.cad_to_plate`.
    pub(super) job_id: String,
}

/// `owo_print_validate_ip` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ValidateIpArgs {
    /// Raw IPv4 literal to validate against `LanIpValidator`.
    pub(super) ip: String,
}

/// `owo_print_validate_id` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ValidateIdArgs {
    /// Raw printer profile id to validate against `PrinterId`.
    pub(super) printer_id: String,
}

/// Fail-closed credential store used when `PrintService` has no registered store.
pub(super) struct UnavailableCredentials;

impl CredentialStore for UnavailableCredentials {
    fn set_access_code(&self, _: &str, _: &owo_print_core::AccessCode) -> Result<(), PrintError> {
        Err(PrintError::KeychainError(
            "no credential store configured".to_owned(),
        ))
    }

    fn get_access_code(&self, _: &str) -> Result<Option<owo_print_core::AccessCode>, PrintError> {
        Err(PrintError::KeychainError(
            "no credential store configured".to_owned(),
        ))
    }

    fn delete_access_code(&self, _: &str) -> Result<(), PrintError> {
        Err(PrintError::KeychainError(
            "no credential store configured".to_owned(),
        ))
    }
}

/// Parses a `bed_type` string into a validated [`BedType`].
pub(super) fn parse_bed_type(raw: &str) -> Result<BedType, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("bed_type must be 1..=64 characters".to_owned());
    }
    let bed = match trimmed {
        "cool_plate" | "Cool Plate" => BedType::CoolPlate,
        "engineering_plate" | "Engineering Plate" => BedType::EngineeringPlate,
        "high_temp_plate" | "High Temp Plate" => BedType::HighTempPlate,
        "textured_pei_plate" | "Textured PEI Plate" => BedType::TexturedPeiPlate,
        "supertack_plate" | "Supertack Plate" => BedType::SupertackPlate,
        other => BedType::Custom(other.to_owned()),
    };
    bed.as_cli_value().map_err(|err| err.to_string())?;
    Ok(bed)
}

/// Validates a `plate_target` (`0` = all plates, `1..=MAX_PLATE_INDEX` = specific plate).
pub(super) fn parse_plate_target(raw: u32) -> Result<SlicePlateTarget, String> {
    if raw == 0 {
        return Ok(SlicePlateTarget::All);
    }
    if raw > MAX_PLATE_INDEX {
        return Err(format!(
            "plate_target {raw} exceeds maximum {MAX_PLATE_INDEX}"
        ));
    }
    let nz = NonZeroU32::new(raw).ok_or_else(|| "invalid plate_target".to_owned())?;
    Ok(SlicePlateTarget::Plate(nz))
}

/// Validates `filament_ids` against empty strings, leading `-`, control/NUL bytes, and length.
pub(super) fn validate_filament_ids(ids: &[String]) -> Result<(), String> {
    for id in ids {
        let trimmed = id.trim();
        if trimmed.is_empty()
            || id.len() > 128
            || trimmed.starts_with('-')
            || id.bytes().any(|b| b < 0x20 || b == 0x7F)
        {
            return Err(
                "filament_ids entries must be 1..=128 printable bytes without leading '-'"
                    .to_owned(),
            );
        }
    }
    Ok(())
}

/// Validates a per-request slice timeout in seconds (`1..=MAX_SLICE_TIMEOUT_SECS`).
pub(super) fn parse_slice_timeout(secs: u64) -> Result<Duration, String> {
    if secs == 0 || secs > MAX_SLICE_TIMEOUT_SECS {
        return Err(format!(
            "timeout must be between 1 and {MAX_SLICE_TIMEOUT_SECS} seconds"
        ));
    }
    Ok(Duration::from_secs(secs))
}

/// One filament slot in an `ams_mapping`, in plate filament order.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SlotArg {
    /// AMS unit id; 128 and up are AMS HT units.
    pub(super) ams_id: u8,
    /// Tray within the unit.
    pub(super) slot_id: u8,
}

/// `owo_print_upload_and_start_print` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StartArgs {
    /// Fleet profile id.
    pub(super) printer_id: String,
    /// Absolute `.gcode.3mf` path inside the home root; a plain `.gcode` for Klipper.
    pub(super) file_path: Option<String>,
    /// Bare `.gcode.3mf` (or `.gcode` for Klipper) filename inside the private `slices/` dir.
    pub(super) slice_name: Option<String>,
    /// Plate to print; defaults to 1.
    pub(super) plate_index: Option<u32>,
    /// Defaults to whether `ams_mapping` is given.
    pub(super) use_ams: Option<bool>,
    /// Slot per plate filament; checked against live AMS telemetry when there is some.
    pub(super) ams_mapping: Option<Vec<SlotArg>>,
    /// Defaults to on.
    pub(super) bed_leveling: Option<bool>,
    /// Defaults to off.
    pub(super) timelapse: Option<bool>,
}

/// `owo_print_set_temps` arguments; at least one target is required.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TempArgs {
    /// Fleet profile id.
    pub(super) printer_id: String,
    /// Nozzle target in Celsius.
    pub(super) nozzle_c: Option<f64>,
    /// Which nozzle `nozzle_c` sets; defaults to 0.
    pub(super) nozzle_index: Option<u8>,
    /// Bed target in Celsius.
    pub(super) bed_c: Option<f64>,
    /// Chamber target in Celsius.
    pub(super) chamber_c: Option<f64>,
}

/// Chamber light state as the tool accepts it: `on` or `off` only, no flashing.
#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum LightArg {
    /// Light on.
    On,
    /// Light off.
    Off,
}

/// `owo_print_set_chamber_light` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LightArgs {
    /// Fleet profile id.
    pub(super) printer_id: String,
    /// Target light state.
    pub(super) mode: LightArg,
}

/// `owo_print_set_speed_profile` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SpeedArgs {
    /// Fleet profile id.
    pub(super) printer_id: String,
    /// Target speed profile.
    pub(super) profile: SpeedProfile,
}

/// `owo_print_send_gcode` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GcodeArgs {
    /// Fleet profile id.
    pub(super) printer_id: String,
    /// Raw G-code lines, each checked by the strict filter before staging.
    pub(super) lines: Vec<String>,
}

/// Deserializes tool arguments, treating a JSON `null` as `{}`.
pub(crate) fn parse<T: DeserializeOwned>(arguments: Value) -> Result<T, String> {
    let arguments = if arguments.is_null() {
        json!({})
    } else {
        arguments
    };
    serde_json::from_value(arguments).map_err(|err| format!("invalid arguments: {err}"))
}

/// Milliseconds since `telemetry` was received; `None` when absent or unstamped.
pub(crate) fn telemetry_age_ms(telemetry: Option<&PrinterTelemetry>) -> Option<u64> {
    telemetry
        .and_then(PrinterTelemetry::age)
        .and_then(|age| u64::try_from(age.as_millis()).ok())
}

/// Serializes a tool result to JSON.
pub(super) fn to_json<T: serde::Serialize>(value: &T) -> ToolResult {
    serde_json::to_value(value).map_err(|err| err.to_string())
}

/// Returns the canonical path of a configured `[slicer].allowed_input_roots` entry when it
/// has no symlink components, is a real directory, and does not resolve inside a sensitive
/// system directory; otherwise `None` (fail-closed).
pub(super) fn verified_allowed_root(root: &Path) -> Option<PathBuf> {
    if !root.is_absolute()
        || root.components().any(|c| matches!(c, Component::ParentDir))
        || owo_print_core::config::is_sensitive_system_dir(root)
        || find_symlink_ancestor(root).is_some()
    {
        return None;
    }
    let meta = fs::symlink_metadata(root).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    let canonical = root.canonicalize().ok()?;
    if owo_print_core::config::is_sensitive_system_dir(&canonical) {
        return None;
    }
    Some(canonical)
}

/// Validates `[slicer].data_dir` at runtime before passing it to `--datadir`: no symlink
/// ancestors, outside sensitive system dirs, and if present on disk, must be a real directory.
pub(super) fn verified_slicer_data_dir(dir: &Path) -> Result<PathBuf, String> {
    if !dir.is_absolute()
        || dir.components().any(|c| matches!(c, Component::ParentDir))
        || owo_print_core::config::is_sensitive_system_dir(dir)
    {
        return Err(
            "[slicer].data_dir must be an absolute non-system path without '..'".to_owned(),
        );
    }
    if let Some(link) = find_symlink_ancestor(dir) {
        return Err(format!(
            "[slicer].data_dir runs through symlink {}",
            link.display()
        ));
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => Err(
            "[slicer].data_dir must be a real directory, not a symlink or regular file".to_owned(),
        ),
        Ok(_) => {
            let canonical = dir
                .canonicalize()
                .map_err(|err| format!("[slicer].data_dir: {err}"))?;
            if owo_print_core::config::is_sensitive_system_dir(&canonical) {
                return Err(
                    "[slicer].data_dir resolves inside a sensitive system directory".to_owned(),
                );
            }
            Ok(canonical)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(dir.to_path_buf()),
        Err(err) => Err(format!("[slicer].data_dir: {err}")),
    }
}

/// Validates an untrusted local path argument: absolute, bounded, no `..`, no control bytes.
pub(super) fn local_path(field: &str, raw: &str) -> Result<PathBuf, String> {
    let path = Path::new(raw);
    if raw.is_empty()
        || raw.len() > MAX_PATH_ARG_BYTES
        || raw.bytes().any(|b| b < 0x20 || b == 0x7F)
        || !path.is_absolute()
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "{field} must be an absolute path (max {MAX_PATH_ARG_BYTES} bytes) without '..' or control characters"
        ));
    }
    Ok(path.to_path_buf())
}

/// Keeps thumbnail metadata but drops PNG bytes so responses stay under the 1 MiB frame cap.
pub(crate) fn without_thumbnail_bytes(
    mut manifest: SlicedArchiveManifest,
) -> SlicedArchiveManifest {
    for thumb in manifest
        .plates
        .iter_mut()
        .filter_map(|p| p.thumbnail.as_mut())
    {
        thumb.png_bytes = Vec::new();
    }
    manifest
}

/// Formats Unix milliseconds as `YYYY-MM-DDTHH:MM:SS.mmmZ` (Hinnant's civil-from-days).
#[must_use]
pub fn utc_rfc3339(unix_ms: u64) -> String {
    let secs = unix_ms / 1000;
    let rem = secs % 86_400;
    let z = i64::try_from(secs / 86_400).unwrap_or(0) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        unix_ms % 1000
    )
}

#[cfg(test)]
mod tests {
    use super::utc_rfc3339;

    #[test]
    fn utc_rfc3339_matches_known_instants() {
        assert_eq!(utc_rfc3339(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(utc_rfc3339(951_782_400_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(utc_rfc3339(1_798_761_599_999), "2026-12-31T23:59:59.999Z");
    }
}
