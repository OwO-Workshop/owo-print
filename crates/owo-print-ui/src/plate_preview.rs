// SPDX-License-Identifier: Apache-2.0

//! `.3mf` plate preview: inline PNG thumbnail, plate summary, and filament/nozzle mismatch
//! warnings against live AMS and Vortek state.

use owo_print_core::PrinterTelemetry;
use owo_print_slicer::SlicedPlateManifest;
use serde_json::{Value, json};

use crate::api::PlateSource;

/// Largest thumbnail inlined as a `data:` URL.
pub const MAX_THUMBNAIL_BYTES: usize = 512 * 1024;

/// Nozzle diameters closer than this are the same size.
const NOZZLE_EPSILON_MM: f64 = 0.01;

/// Standard padded base64.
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

/// The preview payload for the plate the card will print (or the first plate).
#[must_use]
pub fn plate_preview(src: &PlateSource) -> Value {
    let plate = src
        .manifest
        .plates
        .iter()
        .find(|p| Some(p.index) == src.plate_index)
        .or_else(|| src.manifest.plates.first());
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
        warnings.extend(mismatches(p, src.telemetry.as_ref()));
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
    json!({
        "file": src.file,
        "sha256_prefix": src.sha256.get(..12).unwrap_or(&src.sha256),
        "bed_type": src.manifest.project_settings.as_ref().and_then(|s| s.curr_bed_type.clone()),
        "plate_count": src.manifest.plates.len(),
        "plate": plate_view,
        "thumbnail": thumbnail,
        "warnings": warnings,
    })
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
