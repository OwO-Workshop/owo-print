// SPDX-License-Identifier: Apache-2.0

//! Pure helpers for the P1 `owo ui print` Service RPC tools: JPEG validation, base64 encoding,
//! IPv4 redaction, 6-state status pill mapping, `.3mf` plate preview, and card redaction.

use owo_print_core::{GcodeState, HmsSeverity, PrinterTelemetry};
use owo_print_slicer::{SlicedArchiveManifest, SlicedPlateManifest};
use serde_json::{Value, json};

/// Largest JPEG camera frame served over Service RPC (2 MiB).
pub const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;

/// Largest PNG plate thumbnail inlined as a `data:` URL (512 KiB).
pub const MAX_THUMBNAIL_BYTES: usize = 512 * 1024;

/// Nozzle diameters closer than this are treated as the same size.
const NOZZLE_EPSILON_MM: f64 = 0.01;

/// Accepts complete JPEG frames (`FF D8 .. FF D9`) within `max_bytes`.
pub fn validate_jpeg_bounded(bytes: &[u8], max_bytes: usize) -> Result<(), String> {
    if bytes.len() > max_bytes {
        return Err(format!(
            "camera frame of {} bytes exceeds the {max_bytes} byte cap",
            bytes.len()
        ));
    }
    if bytes.len() < 4 || !bytes.starts_with(&[0xFF, 0xD8]) || !bytes.ends_with(&[0xFF, 0xD9]) {
        return Err("camera frame is not a complete JPEG".to_owned());
    }
    Ok(())
}

/// Accepts complete JPEG frames (`FF D8 .. FF D9`) within [`MAX_FRAME_BYTES`].
pub fn validate_jpeg(bytes: &[u8]) -> Result<(), String> {
    validate_jpeg_bounded(bytes, MAX_FRAME_BYTES)
}

/// Standard padded base64 encoder (RFC 4648) using std only.
#[must_use]
pub fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            out.push(if i <= chunk.len() {
                char::from(ALPHABET[((n >> shift) & 63) as usize])
            } else {
                '='
            });
        }
    }
    out
}

/// Replaces every dotted-quad IPv4 literal with `<printer>` so backend errors never leak LAN IPs.
#[must_use]
pub fn scrub_ipv4(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(|c: char| c.is_ascii_digit()) {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        let end = tail
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(tail.len());
        let run = tail[..end].trim_end_matches('.');
        let octets: Vec<&str> = run.split('.').collect();
        let is_ip = octets.len() == 4
            && octets
                .iter()
                .all(|o| !o.is_empty() && o.len() <= 3 && o.parse::<u8>().is_ok());
        out.push_str(if is_ip { "<printer>" } else { run });
        rest = &tail[run.len()..];
    }
    out.push_str(rest);
    out
}

/// Maps live telemetry into the 6-state OwO status pill vocabulary.
#[must_use]
pub fn status_pill(telemetry: Option<&PrinterTelemetry>) -> &'static str {
    let Some(t) = telemetry else {
        return "sleeping";
    };
    let faulted = t
        .hms_alerts
        .iter()
        .any(|a| matches!(a.severity, HmsSeverity::Fatal | HmsSeverity::Serious));
    match t.gcode_state {
        _ if faulted => "alert",
        GcodeState::Failed => "alert",
        GcodeState::Prepare | GcodeState::Pause => "thinking",
        GcodeState::Running => "working",
        GcodeState::Finish => "happy",
        GcodeState::Idle | GcodeState::Unknown(_) => "idle",
    }
}

/// Builds the `.3mf` plate preview payload: inline PNG thumbnail (`<= 512 KiB`), summary, and
/// filament/nozzle compatibility warnings against live AMS/Vortek telemetry.
#[must_use]
pub fn plate_preview(
    file: &str,
    sha256: Option<&str>,
    plate_index: Option<u32>,
    manifest: &SlicedArchiveManifest,
    telemetry: Option<&PrinterTelemetry>,
) -> Value {
    let plate = manifest
        .plates
        .iter()
        .find(|p| Some(p.index) == plate_index)
        .or_else(|| manifest.plates.first());
    let mut warnings = Vec::new();
    let thumbnail = plate.and_then(|p| p.thumbnail.as_ref()).and_then(|t| {
        if t.png_bytes.len() > MAX_THUMBNAIL_BYTES {
            warnings.push("plate thumbnail too large to preview".to_owned());
            None
        } else {
            Some(format!("data:image/png;base64,{}", base64(&t.png_bytes)))
        }
    });
    if let Some(p) = plate {
        warnings.extend(mismatches(p, telemetry));
    }
    let plate_view = plate.map(|p| {
        json!({
            "index": p.index,
            "layer_count": p.layer_count,
            "prediction_secs": p.prediction_secs,
            "weight_grams": p.weight_grams,
            "object_count": p.objects.len(),
            "nozzle_diameters": p.nozzle_diameters,
            "gcode_nozzle_temp_c": p.gcode_nozzle_temp_c,
            "gcode_bed_temp_c": p.gcode_bed_temp_c,
            "filaments": p.filaments.iter().map(|f| json!({
                "id": f.id,
                "type": f.filament_type,
                "color": f.color,
                "used_g": f.used_g,
                "used_m": f.used_m,
            })).collect::<Vec<_>>(),
        })
    });
    let sha256_prefix = sha256.map(|s| s.get(..12).unwrap_or(s));
    json!({
        "file": file,
        "sha256_prefix": sha256_prefix,
        "bed_type": manifest.project_settings.as_ref().and_then(|s| s.curr_bed_type.clone()),
        "plate_count": manifest.plates.len(),
        "plate": plate_view,
        "thumbnail": thumbnail,
        "warnings": warnings,
    })
}

/// Strips `printer.lan_ip` and `camera.snapshot.path` from a card view before it reaches
/// `owo ui print` over Service RPC.
pub fn redact_card_for_ui(card: &mut Value) {
    if let Some(printer) = card.get_mut("printer").and_then(Value::as_object_mut) {
        printer.remove("lan_ip");
    }
    if let Some(snapshot) = card
        .get_mut("camera")
        .and_then(|c| c.get_mut("snapshot"))
        .and_then(Value::as_object_mut)
    {
        snapshot.remove("path");
    }
}

/// Filament types no loaded tray has, and nozzle sizes no mounted nozzle or Vortek slot has.
fn mismatches(plate: &SlicedPlateManifest, telemetry: Option<&PrinterTelemetry>) -> Vec<String> {
    let Some(t) = telemetry else {
        return vec!["no live telemetry: filament and nozzle compatibility not checked".to_owned()];
    };
    let loaded: Vec<String> = t
        .ams_units
        .iter()
        .flat_map(|u| &u.trays)
        .chain(&t.vt_tray)
        .filter_map(|tray| tray.material.as_deref())
        .map(str::to_ascii_uppercase)
        .collect();
    let mut warnings: Vec<String> = plate
        .filaments
        .iter()
        .filter_map(|f| f.filament_type.as_deref())
        .filter(|kind| !loaded.contains(&kind.to_ascii_uppercase()))
        .map(|kind| format!("plate needs {kind} but no loaded AMS tray holds it"))
        .collect();
    let mounted: Vec<f64> = t
        .nozzles
        .iter()
        .map(|n| f64::from(n.nozzle_diameter_mm))
        .chain(
            t.vortek
                .iter()
                .flat_map(|v| &v.slots)
                .map(|s| f64::from(s.nozzle_diameter_mm)),
        )
        .collect();
    if !mounted.is_empty() {
        warnings.extend(
            plate
                .nozzle_diameters
                .iter()
                .filter(|d| !mounted.iter().any(|m| (*m - **d).abs() < NOZZLE_EPSILON_MM))
                .map(|d| format!("plate needs a {d} mm nozzle but none is mounted")),
        );
    }
    warnings
}
