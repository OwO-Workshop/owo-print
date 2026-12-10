// SPDX-License-Identifier: Apache-2.0

//! Pure helpers for the P1 `owo ui print` Service RPC tools: JPEG validation, base64 encoding,
//! IPv4 redaction, 6-state status pill mapping, `.3mf` plate preview, and card redaction.

use std::collections::{BTreeSet, VecDeque};

use owo_print_bambu::validate_jpeg_frame;
use owo_print_core::{
    AMS_SLOTS_PER_UNIT, AmsSlotRef, ApprovalRecord, ApprovalStatus, EXTERNAL_SPOOL_TRAY_ID,
    FilamentTray, GcodeState, HmsSeverity, LEGACY_UNUSED_AMS_INDEX, PrinterCommand,
    PrinterTelemetry, is_filament_runout_hms, is_spaghetti_hms,
};
use owo_print_slicer::{SlicedArchiveManifest, SlicedPlateManifest};
use serde::Serialize;
use serde_json::{Value, json};

/// Maximum thermal history samples retained per printer in `owo-printd` (~2–10 min at typical
/// 1–5 s UI polling cadence; keeps per-printer memory and RPC payload strictly bounded).
pub const MAX_THERMAL_HISTORY_SAMPLES: usize = 120;

/// Largest raw JPEG returned inline over Service RPC (`control.sock` caps NDJSON frames at
/// 1 MiB; 700 KiB raw expands to ~933 KiB base64, leaving ample headroom for JSON framing).
pub const MAX_RPC_JPEG_BYTES: usize = 700 * 1024;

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
    validate_jpeg_frame(bytes).map_err(|err| err.to_string())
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

/// Standard padded base64 decoder (RFC 4648) using std only.
///
/// Rejects non-base64 bytes, unaligned lengths, and malformed padding.
pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_owned());
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let (chunks, _) = bytes.as_chunks::<4>();
    for (chunk_idx, chunk) in chunks.iter().enumerate() {
        let is_last = (chunk_idx + 1) * 4 == bytes.len();
        let a = b64_val(chunk[0]).ok_or_else(|| "invalid base64 character".to_owned())?;
        let b = b64_val(chunk[1]).ok_or_else(|| "invalid base64 character".to_owned())?;
        let c_pad = chunk[2] == b'=';
        let d_pad = chunk[3] == b'=';
        if (c_pad || d_pad) && !is_last {
            return Err("unexpected base64 padding before end".to_owned());
        }
        if c_pad && !d_pad {
            return Err("invalid base64 padding".to_owned());
        }
        out.push((a << 2) | (b >> 4));
        if !c_pad {
            let c = b64_val(chunk[2]).ok_or_else(|| "invalid base64 character".to_owned())?;
            out.push((b << 4) | (c >> 2));
            if !d_pad {
                let d = b64_val(chunk[3]).ok_or_else(|| "invalid base64 character".to_owned())?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

fn b64_val(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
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
    let faulted = t.has_spaghetti_detected()
        || t.has_filament_runout()
        || t.hms_alerts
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

/// One timestamped thermal telemetry sample for dashboard sparklines.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ThermalSample {
    pub timestamp_unix_ms: u64,
    pub nozzle_c: Option<f32>,
    pub nozzle_target_c: Option<f32>,
    pub bed_c: Option<f32>,
    pub bed_target_c: Option<f32>,
    pub chamber_c: Option<f32>,
    pub chamber_target_c: Option<f32>,
}

impl ThermalSample {
    /// Extracts a thermal point from `telemetry`, picking the active extruder nozzle if present.
    #[must_use]
    pub fn from_telemetry(t: &PrinterTelemetry, fallback_unix_ms: u64) -> Self {
        let active_nozzle = t
            .active_extruder
            .and_then(|idx| t.nozzles.iter().find(|n| n.index == idx))
            .or_else(|| t.nozzles.iter().find(|n| n.is_active))
            .or_else(|| t.nozzles.first());
        Self {
            timestamp_unix_ms: t.received_at_unix_ms.unwrap_or(fallback_unix_ms),
            nozzle_c: active_nozzle.map(|n| n.temp_c),
            nozzle_target_c: active_nozzle.map(|n| n.target_temp_c),
            bed_c: t.bed_temp_c,
            bed_target_c: t.bed_target_temp_c,
            chamber_c: t.chamber_temp_c,
            chamber_target_c: t.chamber_target_temp_c,
        }
    }
}

/// Appends `sample` to a bounded per-printer ring buffer, deduplicating identical consecutive
/// points and evicting the oldest entry past [`MAX_THERMAL_HISTORY_SAMPLES`].
pub fn push_thermal_sample(history: &mut VecDeque<ThermalSample>, sample: ThermalSample) {
    if history.back() == Some(&sample) {
        return;
    }
    if history.len() >= MAX_THERMAL_HISTORY_SAMPLES {
        history.pop_front();
    }
    history.push_back(sample);
}

/// Builds IPv4-scrubbed dashboard alert banners for active spaghetti-detection and
/// filament-runout conditions.
#[must_use]
pub fn alert_banners(telemetry: &PrinterTelemetry) -> Vec<Value> {
    let mut banners = Vec::new();
    if telemetry.has_spaghetti_detected() {
        let msg = telemetry
            .hms_alerts
            .iter()
            .find(|a| is_spaghetti_hms(a))
            .and_then(|a| a.message.as_deref())
            .map(scrub_ipv4)
            .unwrap_or_else(|| {
                "AI vision detected a possible spaghetti print defect. Inspect the live bed camera and pause or stop the print."
                    .to_owned()
            });
        banners.push(json!({
            "kind": "spaghetti_detected",
            "severity": "critical",
            "title": "Spaghetti defect detected",
            "message": msg,
        }));
    }
    if telemetry.has_filament_runout() {
        let msg = telemetry
            .hms_alerts
            .iter()
            .find(|a| is_filament_runout_hms(a))
            .and_then(|a| a.message.as_deref())
            .map(scrub_ipv4)
            .unwrap_or_else(|| {
                "Filament runout reported. Load a replacement spool and resume when ready."
                    .to_owned()
            });
        banners.push(json!({
            "kind": "filament_runout",
            "severity": "warning",
            "title": "Filament runout detected",
            "message": msg,
        }));
    }
    banners
}

/// Seconds remaining until a pending approval card expires (`0` once expired or resolved).
#[must_use]
pub fn remaining_ttl_secs(record: &ApprovalRecord, now_unix_ms: u64) -> u64 {
    if record.status != ApprovalStatus::Pending {
        return 0;
    }
    record
        .expires_at_unix_ms
        .saturating_sub(now_unix_ms)
        .div_ceil(1000)
}

#[derive(Serialize)]
struct AmsDiffLine {
    filament_index: usize,
    target_slot: Option<String>,
    ams_id: Option<u8>,
    slot_id: Option<u8>,
    expected_material: Option<String>,
    expected_color: Option<String>,
    loaded_material: Option<String>,
    loaded_color: Option<String>,
    remain_percent: Option<u8>,
    status: &'static str,
    summary: String,
}

/// Compares a `StartProjectFile` card's AMS mapping (or cached stage-time plate filaments)
/// against live or stage-time AMS/Vortek trays. Never touches the filesystem or re-runs
/// `inspect_3mf`; all free text is IPv4-scrubbed.
///
/// Returns `(diff_lines, has_mismatch)`.
#[must_use]
pub fn build_ams_mapping_diff(
    commands: &[PrinterCommand],
    plate_summary: Option<&Value>,
    telemetry: Option<&PrinterTelemetry>,
) -> (Vec<Value>, bool) {
    let Some(req) = commands.iter().find_map(|c| match c {
        PrinterCommand::StartProjectFile(req) => Some(req),
        _ => None,
    }) else {
        return (Vec::new(), false);
    };

    let plate_filaments: &[Value] = plate_summary
        .and_then(|p| p.get("filaments"))
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice);
    let has_explicit_ids = plate_filaments
        .iter()
        .any(|f| f.get("id").and_then(Value::as_u64).is_some());

    let find_plate_filament = |filament_index: usize| -> Option<&Value> {
        if has_explicit_ids {
            let target_id = u64::try_from(filament_index).ok()?;
            plate_filaments
                .iter()
                .find(|f| f.get("id").and_then(Value::as_u64) == Some(target_id))
        } else {
            filament_index
                .checked_sub(1)
                .and_then(|idx| plate_filaments.get(idx))
        }
    };

    let mut lines = Vec::new();
    let mut has_mismatch = false;

    let explicit_slots = req
        .ams_mapping
        .as_ref()
        .map(resolved_slot_refs)
        .filter(|slots| !slots.is_empty());

    if let Some(slots) = explicit_slots {
        for (idx, slot_ref) in slots.into_iter().enumerate() {
            if slot_ref.is_unused() {
                continue;
            }
            let filament_index = idx + 1;
            let expected = find_plate_filament(filament_index);
            let expected_material = expected
                .and_then(|f| f.get("filament_type").or_else(|| f.get("type")))
                .and_then(Value::as_str)
                .map(scrub_ipv4);
            let expected_color = expected
                .and_then(|f| f.get("color"))
                .and_then(Value::as_str)
                .map(scrub_ipv4);

            let target_slot = format_slot_label(slot_ref);
            let live_tray = telemetry.and_then(|t| lookup_tray(t, slot_ref));
            let loaded_material = live_tray
                .and_then(|tr| tr.material.as_deref())
                .map(scrub_ipv4);
            let loaded_color = live_tray.and_then(|tr| tr.color_rgba.clone());
            let remain_percent = live_tray.and_then(|tr| tr.remain_percent);

            let (status, summary) = match (
                telemetry,
                live_tray,
                &expected_material,
                &loaded_material,
            ) {
                (None, _, _, _) => (
                    "unknown",
                    format!(
                        "Filament {filament_index} -> {target_slot}: no live AMS/Vortek telemetry"
                    ),
                ),
                (Some(_), None, _, _) => {
                    has_mismatch = true;
                    (
                        "missing",
                        format!(
                            "Filament {filament_index} -> {target_slot}: target tray not present"
                        ),
                    )
                }
                (Some(_), Some(_), Some(exp), None) => {
                    has_mismatch = true;
                    (
                        "missing",
                        format!(
                            "Filament {filament_index} -> {target_slot}: expects {exp}, tray is empty"
                        ),
                    )
                }
                (Some(_), Some(_), None, None) => {
                    has_mismatch = true;
                    (
                        "missing",
                        format!("Filament {filament_index} -> {target_slot}: tray is empty"),
                    )
                }
                (Some(_), Some(_), Some(exp), Some(got)) if !exp.eq_ignore_ascii_case(got) => {
                    has_mismatch = true;
                    (
                        "mismatch",
                        format!(
                            "Filament {filament_index} -> {target_slot}: expects {exp}, loaded {got}"
                        ),
                    )
                }
                (Some(_), Some(_), _, Some(got)) => (
                    "match",
                    format!("Filament {filament_index} -> {target_slot}: {got} ready"),
                ),
            };

            if let Ok(val) = serde_json::to_value(AmsDiffLine {
                filament_index,
                target_slot: Some(target_slot),
                ams_id: Some(slot_ref.ams_id),
                slot_id: Some(slot_ref.slot_id),
                expected_material,
                expected_color,
                loaded_material,
                loaded_color,
                remain_percent,
                status,
                summary: scrub_ipv4(&summary),
            }) {
                lines.push(val);
            }
        }
        return (lines, has_mismatch);
    }

    // No explicit ams_mapping: check each cached plate filament against loaded AMS/external trays.
    for (idx, filament) in plate_filaments.iter().enumerate() {
        let filament_index = filament
            .get("id")
            .and_then(Value::as_u64)
            .and_then(|id| usize::try_from(id).ok())
            .unwrap_or(idx + 1);
        let expected_material = filament
            .get("filament_type")
            .or_else(|| filament.get("type"))
            .and_then(Value::as_str)
            .map(scrub_ipv4);
        let expected_color = filament
            .get("color")
            .and_then(Value::as_str)
            .map(scrub_ipv4);

        let line = if let Some(t) = telemetry {
            let matched = expected_material
                .as_deref()
                .and_then(|exp| find_matching_loaded_tray(t, exp));
            match (expected_material.as_deref(), matched) {
                (Some(exp), Some((slot_ref, tray))) => AmsDiffLine {
                    filament_index,
                    target_slot: Some(format_slot_label(slot_ref)),
                    ams_id: Some(slot_ref.ams_id),
                    slot_id: Some(slot_ref.slot_id),
                    expected_material: expected_material.clone(),
                    expected_color,
                    loaded_material: tray.material.as_deref().map(scrub_ipv4),
                    loaded_color: tray.color_rgba.clone(),
                    remain_percent: tray.remain_percent,
                    status: "match",
                    summary: scrub_ipv4(&format!(
                        "Filament {filament_index}: {exp} available in {}",
                        format_slot_label(slot_ref)
                    )),
                },
                (Some(exp), None) => {
                    has_mismatch = true;
                    AmsDiffLine {
                        filament_index,
                        target_slot: None,
                        ams_id: None,
                        slot_id: None,
                        expected_material: expected_material.clone(),
                        expected_color,
                        loaded_material: None,
                        loaded_color: None,
                        remain_percent: None,
                        status: "mismatch",
                        summary: scrub_ipv4(&format!(
                            "Filament {filament_index}: expects {exp}, not loaded in any AMS/external tray"
                        )),
                    }
                }
                (None, _) => AmsDiffLine {
                    filament_index,
                    target_slot: None,
                    ams_id: None,
                    slot_id: None,
                    expected_material,
                    expected_color,
                    loaded_material: None,
                    loaded_color: None,
                    remain_percent: None,
                    status: "unknown",
                    summary: format!("Filament {filament_index}: plate material unspecified"),
                },
            }
        } else {
            AmsDiffLine {
                filament_index,
                target_slot: None,
                ams_id: None,
                slot_id: None,
                expected_material,
                expected_color,
                loaded_material: None,
                loaded_color: None,
                remain_percent: None,
                status: "unknown",
                summary: format!("Filament {filament_index}: no live AMS/Vortek telemetry"),
            }
        };

        if let Ok(val) = serde_json::to_value(line) {
            lines.push(val);
        }
    }

    (lines, has_mismatch)
}

fn resolved_slot_refs(mapping: &owo_print_core::AmsMapping) -> Vec<AmsSlotRef> {
    const MAX_LEGACY_FLAT_INDEX: i32 =
        62 * (AMS_SLOTS_PER_UNIT as i32) + (AMS_SLOTS_PER_UNIT as i32 - 1);
    if !mapping.ams_mapping2.is_empty() {
        return mapping.ams_mapping2.clone();
    }
    mapping
        .ams_mapping
        .iter()
        .copied()
        .map(|flat| {
            if flat == LEGACY_UNUSED_AMS_INDEX || flat < 0 {
                return owo_print_core::UNUSED_AMS_SLOT_REF;
            }
            if flat == i32::from(EXTERNAL_SPOOL_TRAY_ID) {
                return AmsSlotRef::external_spool();
            }
            if flat > MAX_LEGACY_FLAT_INDEX {
                return owo_print_core::UNUSED_AMS_SLOT_REF;
            }
            let per_unit = i32::from(AMS_SLOTS_PER_UNIT);
            match (u8::try_from(flat / per_unit), u8::try_from(flat % per_unit)) {
                (Ok(ams_id), Ok(slot_id)) => AmsSlotRef { ams_id, slot_id },
                _ => owo_print_core::UNUSED_AMS_SLOT_REF,
            }
        })
        .collect()
}

fn format_slot_label(slot: AmsSlotRef) -> String {
    if slot.is_external_spool() {
        "ext".to_owned()
    } else {
        format!("ams{}:{}", slot.ams_id, slot.slot_id)
    }
}

fn lookup_tray(telemetry: &PrinterTelemetry, slot: AmsSlotRef) -> Option<&FilamentTray> {
    if slot.is_external_spool() {
        return telemetry.vt_tray.as_ref();
    }
    telemetry
        .ams_units
        .iter()
        .find(|u| u.id == slot.ams_id)
        .and_then(|u| u.trays.iter().find(|t| t.id == slot.slot_id))
}

fn find_matching_loaded_tray<'a>(
    telemetry: &'a PrinterTelemetry,
    expected_material: &str,
) -> Option<(AmsSlotRef, &'a FilamentTray)> {
    for unit in &telemetry.ams_units {
        for tray in &unit.trays {
            if tray
                .material
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case(expected_material))
            {
                return Some((
                    AmsSlotRef {
                        ams_id: unit.id,
                        slot_id: tray.id,
                    },
                    tray,
                ));
            }
        }
    }
    telemetry.vt_tray.as_ref().and_then(|tray| {
        tray.material
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case(expected_material))
            .then_some((AmsSlotRef::external_spool(), tray))
    })
}

/// Builds the `.3mf` plate preview payload: inline PNG thumbnail (`<= 512 KiB`), summary, and
/// filament/nozzle compatibility warnings against live AMS/Vortek telemetry.
///
/// Errors when an explicit `plate_index` is requested that does not exist in `manifest`.
pub fn plate_preview(
    file: &str,
    sha256: Option<&str>,
    plate_index: Option<u32>,
    manifest: &SlicedArchiveManifest,
    telemetry: Option<&PrinterTelemetry>,
) -> Result<Value, String> {
    let plate = match plate_index {
        Some(idx) => Some(
            manifest
                .plates
                .iter()
                .find(|p| p.index == idx)
                .ok_or_else(|| format!("plate {idx} not found in the archive"))?,
        ),
        None => manifest.plates.first(),
    };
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
    Ok(json!({
        "file": file,
        "sha256_prefix": sha256_prefix,
        "bed_type": manifest.project_settings.as_ref().and_then(|s| s.curr_bed_type.clone()),
        "plate_count": manifest.plates.len(),
        "plate": plate_view,
        "thumbnail": thumbnail,
        "warnings": warnings,
    }))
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
    let mut seen_missing = BTreeSet::new();
    let mut warnings: Vec<String> = plate
        .filaments
        .iter()
        .filter_map(|f| f.filament_type.as_deref())
        .filter(|kind| {
            let upper = kind.to_ascii_uppercase();
            !loaded.contains(&upper) && seen_missing.insert(upper)
        })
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
