// SPDX-License-Identifier: Apache-2.0

//! Pure Bambu Lab MQTT report parser, sparse delta merger, and ACS rejection detector.

use owo_print_core::{
    AmsUnit, EXTERNAL_SPOOL_TRAY_ID, FilamentTray, GcodeState, HmsAlert, HmsSeverity, LightMode,
    NozzleState, PrintError, PrinterTelemetry, SpeedProfile, VortekHolderPosition,
    VortekHolderState, VortekRackState, VortekSlot,
};
use serde_json::{Map, Value};

use crate::mqtt::{HMS_ACS_COMMAND_VERIFICATION_ATTR, HMS_ACS_COMMAND_VERIFICATION_CODE};

/// Maximum accepted byte size of a single MQTT report JSON payload (1 MiB).
pub const MAX_REPORT_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Maximum Bambu raw fan speed step (`0..=15` represents `0%..=100%`).
const BAMBU_FAN_SPEED_MAX_STEP: u32 = 15;

/// Threshold above which Bambu H2D/H2C integer temperatures encode `(target << 16) | current`.
const PACKED_TEMP_THRESHOLD: f64 = 65_536.0;

/// HMS code string matching Bambu's Authorization Control System command verification failure.
const HMS_ACS_CODE_TEXT: &str = "0500-0500-0001-0007";

/// Actionable error message returned when a printer rejects unsigned LAN MQTT commands.
const DEVELOPER_MODE_REQUIRED_MSG: &str = "printer rejected LAN MQTT command (ACS / HMS 0500-0500-0001-0007): enable both LAN Only Mode and Developer Mode on the printer touchscreen (Settings -> Network -> LAN Only Mode -> Developer Mode)";

/// Outcome of applying a single MQTT `device/<serial>/report` JSON payload.
#[derive(Debug, Clone, PartialEq)]
pub enum ReportOutcome {
    /// Telemetry state was updated by merging full or sparse `push_status` fields.
    TelemetryUpdated(Box<PrinterTelemetry>),
    /// Non-telemetry command acknowledgement (e.g., `result: "success"` or generic failure).
    CommandAck {
        command: Option<String>,
        sequence_id: Option<String>,
        result: String,
        reason: Option<String>,
    },
    /// Report contained neither telemetry updates nor a command result (e.g., module `info`).
    Ignored,
}

/// Formats Bambu HMS `(attr, code)` integers into canonical `XXXX-XXXX-XXXX-XXXX` hex notation.
#[must_use]
pub fn format_hms_code(attr: u64, code: u64) -> String {
    format!(
        "{:04X}-{:04X}-{:04X}-{:04X}",
        (attr >> 16) & 0xFFFF,
        attr & 0xFFFF,
        (code >> 16) & 0xFFFF,
        code & 0xFFFF
    )
}

/// Parses a Bambu MQTT `device/<serial>/report` payload and merges any sparse delta onto `prev`
/// without zeroing omitted fields.
pub fn apply_report_patch(
    prev: Option<&PrinterTelemetry>,
    payload: &[u8],
) -> Result<ReportOutcome, PrintError> {
    if payload.len() > MAX_REPORT_PAYLOAD_BYTES {
        return Err(PrintError::ProtocolError(format!(
            "MQTT report payload exceeds maximum size of {MAX_REPORT_PAYLOAD_BYTES} bytes (got {})",
            payload.len()
        )));
    }

    let root: Value = serde_json::from_slice(payload)
        .map_err(|err| PrintError::ProtocolError(format!("invalid MQTT report JSON: {err}")))?;
    let Some(root_obj) = root.as_object() else {
        return Err(PrintError::ProtocolError(
            "MQTT report root JSON value must be an object".to_owned(),
        ));
    };

    // Detect ACS / Developer Mode rejections across all standard Bambu envelope sections.
    for section_key in ["print", "system", "pushing", "info"] {
        if let Some(section) = root_obj.get(section_key).and_then(Value::as_object) {
            check_acs_rejection(section)?;
        }
    }

    if let Some(print_obj) = root_obj.get("print").and_then(Value::as_object) {
        if is_telemetry_payload(print_obj) {
            let mut next = prev.cloned().unwrap_or_default();
            merge_print_telemetry(&mut next, print_obj);
            return Ok(ReportOutcome::TelemetryUpdated(Box::new(next)));
        }

        if let Some(ack) = parse_command_ack(print_obj) {
            return Ok(ack);
        }
    }

    for section_key in ["system", "pushing", "info"] {
        if let Some(section) = root_obj.get(section_key).and_then(Value::as_object)
            && let Some(ack) = parse_command_ack(section)
        {
            return Ok(ack);
        }
    }

    Ok(ReportOutcome::Ignored)
}

fn check_acs_rejection(section: &Map<String, Value>) -> Result<(), PrintError> {
    if let Some(result_str) = section.get("result").and_then(Value::as_str)
        && result_str.eq_ignore_ascii_case("failed")
    {
        for reason_key in ["reason", "err_msg", "message", "msg"] {
            if let Some(text) = section.get(reason_key).and_then(Value::as_str)
                && is_acs_rejection_text(text)
            {
                return Err(PrintError::DeveloperModeRequired(
                    DEVELOPER_MODE_REQUIRED_MSG.to_owned(),
                ));
            }
        }
    }

    if let Some(hms_entries) = section.get("hms").and_then(Value::as_array) {
        for entry in hms_entries {
            if let Some(obj) = entry.as_object() {
                let attr = obj.get("attr").and_then(parse_u64);
                let code = obj.get("code").and_then(parse_u64);
                if attr == Some(HMS_ACS_COMMAND_VERIFICATION_ATTR)
                    && code == Some(HMS_ACS_COMMAND_VERIFICATION_CODE)
                {
                    return Err(PrintError::DeveloperModeRequired(
                        DEVELOPER_MODE_REQUIRED_MSG.to_owned(),
                    ));
                }
                if let Some(code_str) = obj.get("code_str").and_then(Value::as_str)
                    && code_str.eq_ignore_ascii_case(HMS_ACS_CODE_TEXT)
                {
                    return Err(PrintError::DeveloperModeRequired(
                        DEVELOPER_MODE_REQUIRED_MSG.to_owned(),
                    ));
                }
            } else if let Some(raw_str) = entry.as_str()
                && raw_str.eq_ignore_ascii_case(HMS_ACS_CODE_TEXT)
            {
                return Err(PrintError::DeveloperModeRequired(
                    DEVELOPER_MODE_REQUIRED_MSG.to_owned(),
                ));
            }
        }
    }

    Ok(())
}

fn is_acs_rejection_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("command verification failed")
        || lower.contains("verify failed")
        || lower.contains("developer mode")
        || lower.contains("0500-0500-0001-0007")
}

fn parse_command_ack(section: &Map<String, Value>) -> Option<ReportOutcome> {
    let result = section.get("result").and_then(Value::as_str)?;
    let command = section
        .get("command")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let sequence_id = section.get("sequence_id").and_then(parse_string_or_num);
    let reason = ["reason", "err_msg", "message"]
        .iter()
        .find_map(|key| section.get(*key).and_then(Value::as_str))
        .map(str::to_owned);

    Some(ReportOutcome::CommandAck {
        command,
        sequence_id,
        result: result.to_owned(),
        reason,
    })
}

fn is_telemetry_payload(print_obj: &Map<String, Value>) -> bool {
    if print_obj
        .get("command")
        .and_then(Value::as_str)
        .is_some_and(|cmd| cmd.eq_ignore_ascii_case("push_status"))
    {
        return true;
    }

    const TELEMETRY_KEYS: &[&str] = &[
        "gcode_state",
        "mc_percent",
        "mc_remaining_time",
        "layer_num",
        "total_layer_num",
        "subtask_name",
        "gcode_file",
        "bed_temper",
        "bed_target_temper",
        "chamber_temper",
        "chamber_target_temper",
        "active_extruder",
        "nozzle_temper",
        "nozzle_target_temper",
        "nozzle_type",
        "nozzle_diameter",
        "nozzles",
        "vortek",
        "device",
        "ams",
        "vt_tray",
        "lights_report",
        "spd_lvl",
        "cooling_fan_speed",
        "big_fan1_speed",
        "big_fan2_speed",
        "hms",
        "wifi_signal",
    ];

    TELEMETRY_KEYS
        .iter()
        .any(|key| print_obj.contains_key(*key))
}

fn merge_print_telemetry(state: &mut PrinterTelemetry, print: &Map<String, Value>) {
    if let Some(seq) = print.get("sequence_id").and_then(parse_string_or_num) {
        state.sequence_id = Some(seq);
    }
    if let Some(raw_state) = print.get("gcode_state").and_then(Value::as_str)
        && !raw_state.trim().is_empty()
    {
        state.gcode_state = GcodeState::from_bambu_str(raw_state);
    }
    if let Some(pct) = print.get("mc_percent").and_then(parse_u8) {
        state.print_percent = Some(pct.min(100));
    }
    if let Some(rem) = print.get("mc_remaining_time").and_then(parse_u32) {
        state.remaining_minutes = Some(rem);
    }
    if let Some(layer) = print.get("layer_num").and_then(parse_u32) {
        state.layer_num = Some(layer);
    }
    if let Some(total) = print.get("total_layer_num").and_then(parse_u32) {
        state.total_layer_num = Some(total);
    }
    if let Some(subtask) = print.get("subtask_name").and_then(Value::as_str) {
        state.subtask_name = Some(subtask.to_owned());
    }
    if let Some(file) = print.get("gcode_file").and_then(Value::as_str) {
        state.gcode_file = Some(file.to_owned());
    }
    if let Some(bed) = print.get("bed_temper").and_then(parse_f32) {
        state.bed_temp_c = Some(bed);
    }
    if let Some(bed_target) = print.get("bed_target_temper").and_then(parse_f32) {
        state.bed_target_temp_c = Some(bed_target);
    }
    if let Some(chamber) = print.get("chamber_temper").and_then(parse_f32) {
        state.chamber_temp_c = Some(chamber);
    }
    if let Some(chamber_target) = print.get("chamber_target_temper").and_then(parse_f32) {
        state.chamber_target_temp_c = Some(chamber_target);
    }
    if let Some(spd) = print
        .get("spd_lvl")
        .and_then(parse_u8)
        .and_then(SpeedProfile::from_bambu_level)
    {
        state.speed_profile = Some(spd);
    }
    if let Some(fan) = print.get("cooling_fan_speed").and_then(parse_fan_percent) {
        state.cooling_fan_percent = Some(fan);
    }
    if let Some(fan) = print.get("big_fan1_speed").and_then(parse_fan_percent) {
        state.aux_fan_percent = Some(fan);
    }
    if let Some(fan) = print.get("big_fan2_speed").and_then(parse_fan_percent) {
        state.chamber_fan_percent = Some(fan);
    }
    if let Some(wifi) = print.get("wifi_signal").and_then(parse_wifi_dbm) {
        state.wifi_signal_dbm = Some(wifi);
    }
    if let Some(active) = print.get("active_extruder").and_then(parse_u8) {
        state.active_extruder = Some(active);
    }

    // Merge H2C/H2D `device` sub-object (dual extruders, chamber control, nested Vortek).
    if let Some(device) = print.get("device").and_then(Value::as_object) {
        merge_device_section(state, device);
    }

    // Merge structured `print.nozzles` array when present.
    if let Some(nozzles_arr) = print.get("nozzles").and_then(Value::as_array) {
        for entry in nozzles_arr {
            if let Some(obj) = entry.as_object() {
                merge_structured_nozzle(state, obj);
            }
        }
    }

    // Merge legacy / active-nozzle top-level scalar fields without wiping sibling nozzles.
    merge_legacy_nozzle_fields(state, print);

    // Keep `is_active` synchronized with `active_extruder` (or nozzle 0 when single-nozzle).
    sync_active_nozzle_flags(state);

    // Merge top-level `print.vortek` (in addition to `print.device.vortek` handled above).
    if let Some(vortek_obj) = print.get("vortek").and_then(Value::as_object) {
        merge_vortek_section(state, vortek_obj);
    }

    // Merge lighting nodes individually so partial `lights_report` deltas preserve untouched zones.
    if let Some(lights_arr) = print.get("lights_report").and_then(Value::as_array) {
        merge_lights_report(state, lights_arr);
    }

    // Merge AMS units by unit ID and trays by tray ID.
    if let Some(ams_units_arr) = print
        .get("ams")
        .and_then(Value::as_object)
        .and_then(|ams| ams.get("ams"))
        .and_then(Value::as_array)
    {
        merge_ams_units(state, ams_units_arr);
    }

    // Merge external spool (`vt_tray`, canonical ID 254).
    if let Some(vt_obj) = print.get("vt_tray").and_then(Value::as_object) {
        let existing = state.vt_tray.clone();
        state.vt_tray = Some(merge_tray(existing, vt_obj, EXTERNAL_SPOOL_TRAY_ID));
    }

    // Replace HMS alert list when the `hms` key is explicitly present (`[]` clears alerts).
    if let Some(hms_arr) = print.get("hms").and_then(Value::as_array) {
        state.hms_alerts = hms_arr
            .iter()
            .filter_map(Value::as_object)
            .filter_map(parse_hms_alert)
            .collect();
    }
}

fn merge_device_section(state: &mut PrinterTelemetry, device: &Map<String, Value>) {
    if let Some(ctc_info) = device
        .get("ctc")
        .and_then(Value::as_object)
        .and_then(|ctc| ctc.get("info"))
        .and_then(Value::as_object)
        && let Some(raw_temp) = ctc_info.get("temp").and_then(parse_f64)
    {
        let explicit_target = ctc_info.get("target_temp").and_then(parse_f32);
        let (current, target) = unpack_bambu_temp_pair(raw_temp, explicit_target);
        state.chamber_temp_c = Some(current);
        if let Some(t) = target {
            state.chamber_target_temp_c = Some(t);
        }
    }

    if let Some(extruder) = device.get("extruder").and_then(Value::as_object) {
        if let Some(active) = extruder.get("active_extruder").and_then(parse_u8) {
            state.active_extruder = Some(active);
        }
        if let Some(info_arr) = extruder.get("info").and_then(Value::as_array) {
            for entry in info_arr {
                if let Some(obj) = entry.as_object() {
                    merge_structured_nozzle(state, obj);
                }
            }
        }
    }

    if let Some(nozzle_info) = device
        .get("nozzle")
        .and_then(Value::as_object)
        .and_then(|n| n.get("info"))
        .and_then(Value::as_array)
    {
        for entry in nozzle_info {
            if let Some(obj) = entry.as_object() {
                merge_structured_nozzle(state, obj);
            }
        }
    }

    for vortek_key in ["vortek", "hotend_rack"] {
        if let Some(vortek_obj) = device.get(vortek_key).and_then(Value::as_object) {
            merge_vortek_section(state, vortek_obj);
        }
    }
}

fn merge_structured_nozzle(state: &mut PrinterTelemetry, obj: &Map<String, Value>) {
    let Some(index) = obj
        .get("index")
        .or_else(|| obj.get("id"))
        .and_then(parse_u8)
    else {
        return;
    };

    let nozzle = upsert_nozzle(state, index);

    let explicit_target = obj
        .get("target_temp_c")
        .or_else(|| obj.get("target_temp"))
        .or_else(|| obj.get("target_temper"))
        .and_then(parse_f32);

    if let Some(raw_temp) = obj
        .get("temp_c")
        .or_else(|| obj.get("temp"))
        .or_else(|| obj.get("temper"))
        .and_then(parse_f64)
    {
        let (current, target) = unpack_bambu_temp_pair(raw_temp, explicit_target);
        nozzle.temp_c = current;
        if let Some(t) = target {
            nozzle.target_temp_c = t;
        }
    } else if let Some(t) = explicit_target {
        nozzle.target_temp_c = t;
    }

    if let Some(nozzle_type) = obj
        .get("nozzle_type")
        .or_else(|| obj.get("type"))
        .and_then(Value::as_str)
        && !nozzle_type.trim().is_empty()
    {
        nozzle.nozzle_type = nozzle_type.to_owned();
    }

    if let Some(diameter) = obj
        .get("nozzle_diameter_mm")
        .or_else(|| obj.get("nozzle_diameter"))
        .or_else(|| obj.get("diameter"))
        .and_then(parse_f32)
    {
        nozzle.nozzle_diameter_mm = diameter;
    }

    if let Some(is_active) = obj.get("is_active").and_then(Value::as_bool) {
        nozzle.is_active = is_active;
    }
}

fn merge_legacy_nozzle_fields(state: &mut PrinterTelemetry, print: &Map<String, Value>) {
    let temp = print.get("nozzle_temper").and_then(parse_f32);
    let target = print.get("nozzle_target_temper").and_then(parse_f32);
    let nozzle_type = print
        .get("nozzle_type")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    let diameter = print.get("nozzle_diameter").and_then(parse_f32);

    if temp.is_none() && target.is_none() && nozzle_type.is_none() && diameter.is_none() {
        return;
    }

    let target_index = state.active_extruder.unwrap_or(0);
    let nozzle = upsert_nozzle(state, target_index);
    if let Some(t) = temp {
        nozzle.temp_c = t;
    }
    if let Some(t) = target {
        nozzle.target_temp_c = t;
    }
    if let Some(ty) = nozzle_type {
        nozzle.nozzle_type = ty.to_owned();
    }
    if let Some(d) = diameter {
        nozzle.nozzle_diameter_mm = d;
    }
}

fn upsert_nozzle(state: &mut PrinterTelemetry, index: u8) -> &mut NozzleState {
    if let Some(pos) = state.nozzles.iter().position(|n| n.index == index) {
        return &mut state.nozzles[pos];
    }

    state.nozzles.push(NozzleState {
        index,
        temp_c: 0.0,
        target_temp_c: 0.0,
        nozzle_type: String::new(),
        nozzle_diameter_mm: 0.0,
        is_active: false,
    });
    state.nozzles.sort_by_key(|n| n.index);

    // SAFETY-LOGIC: `index` was just inserted above, so `position` always finds it.
    let pos = state
        .nozzles
        .iter()
        .position(|n| n.index == index)
        .unwrap_or(0);
    &mut state.nozzles[pos]
}

fn sync_active_nozzle_flags(state: &mut PrinterTelemetry) {
    if state.nozzles.is_empty() {
        return;
    }
    let active_idx = state.active_extruder.unwrap_or(0);
    for nozzle in &mut state.nozzles {
        nozzle.is_active = nozzle.index == active_idx;
    }
}

fn merge_vortek_section(state: &mut PrinterTelemetry, vortek_obj: &Map<String, Value>) {
    let rack = state.vortek.get_or_insert_with(VortekRackState::default);

    if let Some(raw_state) = vortek_obj.get("holder_state").and_then(Value::as_str)
        && !raw_state.trim().is_empty()
    {
        rack.holder_state = VortekHolderState::parse(&normalize_vortek_label(raw_state));
    }

    if let Some(raw_pos) = vortek_obj.get("holder_position").and_then(Value::as_str)
        && !raw_pos.trim().is_empty()
    {
        rack.holder_position = VortekHolderPosition::parse(&normalize_vortek_label(raw_pos));
    }

    if let Some(slots_arr) = vortek_obj.get("slots").and_then(Value::as_array) {
        for entry in slots_arr {
            let Some(slot_obj) = entry.as_object() else {
                continue;
            };
            let Some(slot_num) = slot_obj.get("slot").and_then(parse_u8) else {
                continue;
            };
            if !VortekSlot::is_valid_slot(slot_num) {
                continue;
            }

            if let Some(existing) = rack.slots.iter_mut().find(|s| s.slot == slot_num) {
                apply_vortek_slot_fields(existing, slot_obj);
            } else {
                let mut slot = VortekSlot {
                    slot: slot_num,
                    nozzle_type: String::new(),
                    nozzle_diameter_mm: 0.0,
                    filament_id: None,
                    filament_name: None,
                    wear: None,
                    status: String::new(),
                };
                apply_vortek_slot_fields(&mut slot, slot_obj);
                rack.slots.push(slot);
            }
        }
        rack.slots.sort_by_key(|s| s.slot);
    }
}

fn apply_vortek_slot_fields(slot: &mut VortekSlot, obj: &Map<String, Value>) {
    if let Some(nozzle_type) = obj.get("nozzle_type").and_then(Value::as_str) {
        slot.nozzle_type = nozzle_type.to_owned();
    }
    if let Some(diameter) = obj
        .get("nozzle_diameter_mm")
        .or_else(|| obj.get("nozzle_diameter"))
        .and_then(parse_f32)
    {
        slot.nozzle_diameter_mm = diameter;
    }
    if let Some(val) = obj.get("filament_id") {
        slot.filament_id = parse_non_empty_string(val);
    }
    if let Some(val) = obj.get("filament_name") {
        slot.filament_name = parse_non_empty_string(val);
    }
    if let Some(wear) = obj.get("wear").and_then(parse_f32) {
        slot.wear = Some(wear);
    }
    if let Some(status) = obj.get("status").and_then(Value::as_str) {
        slot.status = status.to_owned();
    }
}

fn merge_lights_report(state: &mut PrinterTelemetry, lights_arr: &[Value]) {
    for entry in lights_arr {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let Some(node) = obj.get("node").and_then(Value::as_str) else {
            continue;
        };
        let Some(mode_raw) = obj.get("mode").and_then(Value::as_str) else {
            continue;
        };
        if mode_raw.trim().is_empty() {
            continue;
        }
        let mode = LightMode::parse(mode_raw);
        match node {
            "chamber_light" => state.lights.chamber_light = mode,
            "chamber_light2" => state.lights.chamber_light2 = Some(mode),
            "work_light" => state.lights.work_light = Some(mode),
            _ => {}
        }
    }
}

fn merge_ams_units(state: &mut PrinterTelemetry, units_arr: &[Value]) {
    for entry in units_arr {
        let Some(unit_obj) = entry.as_object() else {
            continue;
        };
        let Some(unit_id) = unit_obj.get("id").and_then(parse_u8) else {
            continue;
        };

        let unit = if let Some(pos) = state.ams_units.iter().position(|u| u.id == unit_id) {
            &mut state.ams_units[pos]
        } else {
            state.ams_units.push(AmsUnit {
                id: unit_id,
                humidity_level: None,
                temp_c: None,
                trays: Vec::new(),
            });
            state.ams_units.sort_by_key(|u| u.id);
            let pos = state
                .ams_units
                .iter()
                .position(|u| u.id == unit_id)
                .unwrap_or(0);
            &mut state.ams_units[pos]
        };

        if let Some(humidity) = unit_obj.get("humidity").and_then(parse_u8) {
            unit.humidity_level = Some(humidity);
        }
        if let Some(temp) = unit_obj.get("temp").and_then(parse_f32) {
            unit.temp_c = Some(temp);
        }

        if let Some(trays_arr) = unit_obj.get("tray").and_then(Value::as_array) {
            for tray_val in trays_arr {
                let Some(tray_obj) = tray_val.as_object() else {
                    continue;
                };
                let Some(tray_id) = tray_obj.get("id").and_then(parse_u8) else {
                    continue;
                };
                if let Some(pos) = unit.trays.iter().position(|t| t.id == tray_id) {
                    let prev = unit.trays[pos].clone();
                    unit.trays[pos] = merge_tray(Some(prev), tray_obj, tray_id);
                } else {
                    unit.trays.push(merge_tray(None, tray_obj, tray_id));
                }
            }
            unit.trays.sort_by_key(|t| t.id);
        }
    }
}

fn merge_tray(
    prev: Option<FilamentTray>,
    obj: &Map<String, Value>,
    default_id: u8,
) -> FilamentTray {
    let mut tray = prev.unwrap_or(FilamentTray {
        id: obj.get("id").and_then(parse_u8).unwrap_or(default_id),
        material: None,
        color_rgba: None,
        remain_percent: None,
        nozzle_temp_min_c: None,
        nozzle_temp_max_c: None,
        bed_temp_c: None,
        tag_uid: None,
    });

    if let Some(id) = obj.get("id").and_then(parse_u8) {
        tray.id = id;
    }
    if let Some(val) = obj.get("tray_type") {
        tray.material = parse_non_empty_string(val);
    }
    if let Some(val) = obj.get("tray_color") {
        tray.color_rgba = parse_non_empty_string(val);
    }
    if let Some(val) = obj.get("remain") {
        tray.remain_percent = parse_i32(val).and_then(|raw| {
            if raw < 0 {
                None
            } else {
                u8::try_from(raw.min(100)).ok()
            }
        });
    }
    if let Some(min_c) = obj.get("nozzle_temp_min").and_then(parse_u16) {
        tray.nozzle_temp_min_c = Some(min_c);
    }
    if let Some(max_c) = obj.get("nozzle_temp_max").and_then(parse_u16) {
        tray.nozzle_temp_max_c = Some(max_c);
    }
    if let Some(bed_c) = obj.get("bed_temp").and_then(parse_u16) {
        tray.bed_temp_c = Some(bed_c);
    }
    if let Some(val) = obj.get("tag_uid") {
        tray.tag_uid = parse_non_empty_string(val);
    }

    tray
}

fn parse_hms_alert(obj: &Map<String, Value>) -> Option<HmsAlert> {
    let attr = obj.get("attr").and_then(parse_u64)?;
    let code = obj.get("code").and_then(parse_u64)?;
    let severity = match (code >> 16) & 0xFFFF {
        1 => HmsSeverity::Fatal,
        2 => HmsSeverity::Serious,
        3 => HmsSeverity::Common,
        4 => HmsSeverity::Info,
        _ => HmsSeverity::Unknown,
    };
    let message = obj
        .get("msg")
        .or_else(|| obj.get("message"))
        .and_then(parse_non_empty_string);

    Some(HmsAlert {
        attr,
        code,
        severity,
        message,
    })
}

/// Normalizes H2C Vortek human-readable wire labels (e.g., `"Picking hotend"`, `"Position A"`)
/// into `snake_case` expected by `owo_print_core` parsers.
fn normalize_vortek_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_underscore = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_whitespace() || ch == '-' || ch == '_' {
            if !prev_underscore && !out.is_empty() {
                out.push('_');
                prev_underscore = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        }
    }
    out
}

fn unpack_bambu_temp_pair(raw_temp: f64, explicit_target: Option<f32>) -> (f32, Option<f32>) {
    if explicit_target.is_some() || raw_temp < PACKED_TEMP_THRESHOLD || raw_temp < 0.0 {
        return (raw_temp as f32, explicit_target);
    }
    let packed = raw_temp as u64;
    let current = (packed & 0xFFFF) as f32;
    let target = ((packed >> 16) & 0xFFFF) as f32;
    (current, Some(target))
}

fn parse_non_empty_string(val: &Value) -> Option<String> {
    let s = val.as_str()?.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_owned())
    }
}

fn parse_string_or_num(val: &Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    } else if let Some(n) = val.as_u64() {
        Some(n.to_string())
    } else {
        val.as_i64().map(|n| n.to_string())
    }
}

fn parse_u8(val: &Value) -> Option<u8> {
    if let Some(n) = val.as_u64() {
        u8::try_from(n).ok()
    } else if let Some(s) = val.as_str() {
        s.trim().parse::<u8>().ok()
    } else {
        None
    }
}

fn parse_u16(val: &Value) -> Option<u16> {
    if let Some(n) = val.as_u64() {
        u16::try_from(n).ok()
    } else if let Some(s) = val.as_str() {
        s.trim().parse::<u16>().ok()
    } else {
        None
    }
}

fn parse_u32(val: &Value) -> Option<u32> {
    if let Some(n) = val.as_u64() {
        u32::try_from(n).ok()
    } else if let Some(s) = val.as_str() {
        s.trim().parse::<u32>().ok()
    } else {
        None
    }
}

fn parse_u64(val: &Value) -> Option<u64> {
    if let Some(n) = val.as_u64() {
        Some(n)
    } else if let Some(s) = val.as_str() {
        s.trim().parse::<u64>().ok()
    } else {
        None
    }
}

fn parse_i32(val: &Value) -> Option<i32> {
    if let Some(n) = val.as_i64() {
        i32::try_from(n).ok()
    } else if let Some(s) = val.as_str() {
        s.trim().parse::<i32>().ok()
    } else {
        None
    }
}

fn parse_f32(val: &Value) -> Option<f32> {
    parse_f64(val).map(|n| n as f32)
}

fn parse_f64(val: &Value) -> Option<f64> {
    if let Some(n) = val.as_f64() {
        if n.is_finite() { Some(n) } else { None }
    } else if let Some(s) = val.as_str() {
        let parsed = s.trim().parse::<f64>().ok()?;
        if parsed.is_finite() {
            Some(parsed)
        } else {
            None
        }
    } else {
        None
    }
}

fn parse_fan_percent(val: &Value) -> Option<u8> {
    let raw = parse_u32(val)?;
    if raw <= BAMBU_FAN_SPEED_MAX_STEP {
        let pct = (raw * 100 + (BAMBU_FAN_SPEED_MAX_STEP / 2)) / BAMBU_FAN_SPEED_MAX_STEP;
        u8::try_from(pct.min(100)).ok()
    } else {
        u8::try_from(raw.min(100)).ok()
    }
}

fn parse_wifi_dbm(val: &Value) -> Option<i32> {
    if let Some(n) = val.as_i64() {
        return i32::try_from(n).ok();
    }
    let raw = val.as_str()?.trim();
    let stripped = raw
        .strip_suffix("dBm")
        .or_else(|| raw.strip_suffix("dbm"))
        .or_else(|| raw.strip_suffix("DBM"))
        .unwrap_or(raw)
        .trim();
    stripped.parse::<i32>().ok()
}
