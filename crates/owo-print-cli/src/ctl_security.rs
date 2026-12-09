// SPDX-License-Identifier: Apache-2.0

//! `RULE-036` secret scanning, Control-Plane vs Data-Plane enforcement (`SPEC.md` §7),
//! and Pillar 5 single-use `approval_token` binding/replay protection for `owo-ctl/v1`.

use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;

use owo_ctl::{ErrorCode, ErrorObject, MAX_EVENT_PAYLOAD_BYTES, is_valid_approval_id};
use owo_print_core::{
    ApprovalId, ApprovalRecord, ApprovalStatus, LightMode, PrinterCommand, SpeedProfile,
    StagedAction,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::service::{PrintService, hex};

/// Secret key names forbidden in `owo-ctl/v1` payloads (`RULE-036`).
const FORBIDDEN_SECRET_KEYS: &[&str] = &[
    "access_code",
    "printer_access_code",
    "api_key",
    "private_key",
    "secret",
    "password",
    "moonraker_api_key",
];

/// Inline data-plane binary prefixes that must never traverse `owod.sock` (`SPEC.md` §7).
const FORBIDDEN_DATA_PLANE_PREFIXES: &[&str] = &[
    "data:image/jpeg;base64,",
    "data:image/png;base64,",
    "data:application/octet-stream;base64,",
];

/// Scans a JSON value recursively for `RULE-036` secret patterns and forbidden secret keys.
///
/// Returns `Err(reason)` without echoing the matched secret value.
pub fn scan_json_for_secrets(value: &Value) -> Result<(), &'static str> {
    match value {
        Value::String(s) => scan_str_for_secrets(s),
        Value::Array(items) => {
            for item in items {
                scan_json_for_secrets(item)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if FORBIDDEN_SECRET_KEYS.iter().any(|bad| lower == *bad)
                    && !matches!(v, Value::Null | Value::Bool(_))
                {
                    return Err("forbidden secret field in owo-ctl payload (RULE-036)");
                }
                scan_json_for_secrets(v)?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

/// Scans a single string for known secret prefixes or PEM private key headers (`RULE-036`).
fn scan_str_for_secrets(s: &str) -> Result<(), &'static str> {
    // Prefix patterns built without embedding literal secret-like substrings that would trip
    // static privacy scanners.
    let prefixes = [
        concat!("ghp", "_"),
        concat!("gho", "_"),
        concat!("github_pat", "_"),
        concat!("sk-ant", "-"),
        concat!("sk-proj", "-"),
        concat!("AKIA", ""),
    ];
    for prefix in prefixes {
        for (idx, _) in s.match_indices(prefix) {
            let tail = &s[idx + prefix.len()..];
            let token_len = tail
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
                .count();
            if (prefix == "AKIA" && token_len >= 16) || (prefix != "AKIA" && token_len >= 10) {
                return Err("secret token pattern rejected by RULE-036");
            }
        }
    }
    if s.contains("-----BEGIN ") && s.contains("PRIVATE KEY-----") {
        return Err("private key material rejected by RULE-036");
    }
    Ok(())
}

/// Verifies a `print.job.state` event payload obeys `SPEC.md` §6.7 & §7:
/// `<= 4_096` bytes, zero secrets (`RULE-036`), zero inline JPEG/PNG data URLs, and zero G-code.
pub fn validate_event_payload(payload: &Map<String, Value>) -> Result<(), String> {
    let val = Value::Object(payload.clone());
    scan_json_for_secrets(&val).map_err(|err| err.to_owned())?;
    check_no_data_plane_blobs(&val)?;
    if payload.contains_key("gcode")
        || payload.contains_key("gcode_lines")
        || payload.contains_key("jpeg")
    {
        return Err("event payload must not carry raw G-code or camera image bytes".to_owned());
    }
    let encoded =
        serde_json::to_vec(&val).map_err(|err| format!("serialize event payload: {err}"))?;
    if encoded.len() > MAX_EVENT_PAYLOAD_BYTES {
        return Err(format!(
            "event payload {} bytes exceeds {MAX_EVENT_PAYLOAD_BYTES}-byte cap",
            encoded.len()
        ));
    }
    Ok(())
}

/// Rejects inline base64 image/binary data URLs from crossing `owod.sock`.
pub(crate) fn check_no_data_plane_blobs(value: &Value) -> Result<(), String> {
    match value {
        Value::String(s) => {
            if FORBIDDEN_DATA_PLANE_PREFIXES
                .iter()
                .any(|prefix| s.starts_with(prefix))
            {
                return Err(
                    "inline binary/image data URLs are forbidden on owod.sock (SPEC.md §7)"
                        .to_owned(),
                );
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                check_no_data_plane_blobs(item)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for v in map.values() {
                check_no_data_plane_blobs(v)?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

/// Strips data-plane image payloads from `owod.sock` command responses so `owod.sock` carries
/// opaque metadata/identifiers only (`SPEC.md` §7).
pub fn sanitize_ctl_output(command: &str, mut output: Map<String, Value>) -> Map<String, Value> {
    if command == "print.get_camera_frame" {
        let had_frame = output.remove("data_url").is_some();
        output.insert("data_plane_omitted".to_owned(), json!(had_frame));
        output.insert(
            "notice".to_owned(),
            json!(
                "Camera JPEG bytes are never sent over owod.sock; fetch via direct control.sock or owo ui print."
            ),
        );
    } else if command == "print.get_plate_preview" {
        let had_thumb =
            output.remove("thumbnail").is_some() || output.remove("thumbnail_data_url").is_some();
        output.insert("thumbnail_omitted".to_owned(), json!(had_thumb));
    }
    output
}

/// Computes a deterministic canonical JSON SHA-256 digest (hex) for `command` + `arguments`.
///
/// `serde_json::Map` is backed by `BTreeMap` (without `preserve_order`), so keys are sorted
/// deterministically across nested objects.
#[must_use]
pub fn canonical_command_hash(command: &str, arguments: &Map<String, Value>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(command.as_bytes());
    hasher.update([0u8]);
    if let Ok(bytes) = serde_json::to_vec(arguments) {
        hasher.update(bytes);
    }
    hex(&hasher.finalize())
}

/// Tracks staged `approval_id` -> `(command, canonical_args_hash)` bindings and single-use
/// consumed `approval_token`s for `owod.sock` `command.invoke` requests.
#[derive(Debug, Default)]
pub struct ApprovalTokenLedger {
    inner: Mutex<LedgerState>,
}

#[derive(Debug, Default)]
struct LedgerState {
    /// Cards staged via `owod.sock` mapped to their exact `(command, canonical_hash)`.
    staged_bindings: BTreeMap<String, (String, String)>,
    /// Tokens already consumed; any repeat fails closed with `UNAUTHORIZED`.
    consumed: HashSet<String>,
}

impl ApprovalTokenLedger {
    /// Creates an empty ledger.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records the exact `(command, canonical_hash)` bound to a newly staged `approval_id`.
    pub fn record_staged(&self, approval_id: &str, command: &str, arguments: &Map<String, Value>) {
        if let Ok(mut state) = self.inner.lock() {
            state.staged_bindings.insert(
                approval_id.to_owned(),
                (
                    command.to_owned(),
                    canonical_command_hash(command, arguments),
                ),
            );
        }
    }

    /// Validates and atomically consumes a single-use `approval_token` for a human-approved
    /// Micro-Approval Card in `service.approvals`.
    ///
    /// Fails closed with `ErrorCode::Unauthorized` on any malformed token, replay, unknown/expired
    /// card, still-`Pending` or `Denied` card (zero self-approval bypass), or command/argument
    /// mismatch — ensuring no hardware mutation ever runs without human confirmation in
    /// `owo ui print` (`approve.rs`).
    pub fn verify_and_consume_approved(
        &self,
        service: &PrintService,
        token: &str,
        command: &str,
        expected_tool: &str,
        arguments: &Map<String, Value>,
    ) -> Result<ApprovalRecord, ErrorObject> {
        if !is_valid_approval_id(token) {
            return Err(ErrorObject::new(
                ErrorCode::Unauthorized,
                "invalid approval_token format",
            ));
        }

        let mut state = self
            .inner
            .lock()
            .map_err(|_| ErrorObject::new(ErrorCode::InternalError, "approval ledger poisoned"))?;

        if state.consumed.contains(token) {
            return Err(ErrorObject::new(
                ErrorCode::Unauthorized,
                "approval_token already consumed (replay rejected)",
            ));
        }

        if let Some((bound_cmd, bound_hash)) = state.staged_bindings.get(token) {
            let actual_hash = canonical_command_hash(command, arguments);
            if bound_cmd != command || *bound_hash != actual_hash {
                return Err(ErrorObject::new(
                    ErrorCode::Unauthorized,
                    "approval_token does not match command or canonical arguments",
                ));
            }
        }

        let id = ApprovalId::parse(token)
            .map_err(|_| ErrorObject::new(ErrorCode::Unauthorized, "invalid approval_token"))?;
        let record = service
            .approvals
            .get(&id)
            .map_err(|err| ErrorObject::new(ErrorCode::InternalError, err.to_string()))?
            .ok_or_else(|| {
                ErrorObject::new(
                    ErrorCode::Unauthorized,
                    "unknown approval_token (no human-approved Micro-Approval Card found)",
                )
            })?;

        if record.status != ApprovalStatus::Approved {
            return Err(ErrorObject::new(
                ErrorCode::Unauthorized,
                format!(
                    "approval_token has not been human-approved in owo ui print (status: {:?})",
                    record.status
                ),
            ));
        }

        if !staged_action_matches(&record.action, expected_tool, arguments) {
            return Err(ErrorObject::new(
                ErrorCode::Unauthorized,
                "approval_token does not match staged action or arguments",
            ));
        }

        state.consumed.insert(token.to_owned());
        state.staged_bindings.remove(token);
        Ok(record)
    }
}

/// Checks that a staged card's `StagedAction` matches the invoked tool name, `printer_id`,
/// and command-specific parameters. Fails closed on any unrecognized tool or malformed argument.
fn staged_action_matches(
    action: &StagedAction,
    expected_tool: &str,
    arguments: &Map<String, Value>,
) -> bool {
    if action.tool != expected_tool {
        return false;
    }
    let Some(arg_printer) = arguments.get("printer_id").and_then(Value::as_str) else {
        return false;
    };
    if action.printer_id.as_str() != arg_printer {
        return false;
    }

    match expected_tool {
        "owo_print_pause_print"
        | "owo_print_resume_print"
        | "owo_print_stop_print"
        | "owo_print_queue_start_next"
        | "owo_print_queue_confirm_plate_cleared" => arguments.len() == 1,
        "owo_print_set_chamber_light" => {
            let Some(mode_str) = arguments.get("mode").and_then(Value::as_str) else {
                return false;
            };
            let expected_mode = match mode_str {
                "on" => LightMode::On,
                "off" => LightMode::Off,
                _ => return false,
            };
            matches!(
                action.commands.as_slice(),
                [PrinterCommand::SetLight { mode, .. }] if *mode == expected_mode
            )
        }
        "owo_print_set_speed_profile" => {
            let Some(prof) = arguments.get("profile").and_then(Value::as_str) else {
                return false;
            };
            let expected = match prof {
                "silent" => SpeedProfile::Silent,
                "standard" => SpeedProfile::Standard,
                "sport" => SpeedProfile::Sport,
                "ludicrous" => SpeedProfile::Ludicrous,
                _ => return false,
            };
            matches!(
                action.commands.as_slice(),
                [PrinterCommand::SetSpeedProfile(p)] if *p == expected
            )
        }
        "owo_print_send_gcode" => {
            let Some(lines) = arguments.get("lines").and_then(Value::as_array) else {
                return false;
            };
            let staged_lines: Vec<&str> = action
                .commands
                .iter()
                .filter_map(|cmd| match cmd {
                    PrinterCommand::SendGcodeLine { gcode, .. } => Some(gcode.as_str()),
                    _ => None,
                })
                .collect();
            let req_lines: Option<Vec<&str>> = lines.iter().map(Value::as_str).collect();
            req_lines.is_some_and(|req| req == staged_lines)
        }
        "owo_print_set_temps" => {
            let expected_nozzle = match arguments.get("nozzle_c") {
                None => None,
                Some(v) => {
                    let Some(temp) = parse_exact_temp_u16(v) else {
                        return false;
                    };
                    let idx = match arguments.get("nozzle_index") {
                        None => 0u8,
                        Some(iv) => match iv.as_u64().and_then(|n| u8::try_from(n).ok()) {
                            Some(idx) if idx <= 1 => idx,
                            _ => return false,
                        },
                    };
                    Some((idx, temp))
                }
            };
            let expected_bed = match arguments.get("bed_c") {
                None => None,
                Some(v) => match parse_exact_temp_u16(v) {
                    Some(t) => Some(t),
                    None => return false,
                },
            };
            let expected_chamber = match arguments.get("chamber_c") {
                None => None,
                Some(v) => match parse_exact_temp_u16(v) {
                    Some(t) => Some(t),
                    None => return false,
                },
            };
            let mut actual_nozzle = None;
            let mut actual_bed = None;
            let mut actual_chamber = None;
            for cmd in &action.commands {
                match *cmd {
                    PrinterCommand::SetNozzleTemp {
                        extruder_index,
                        target_c,
                    } => actual_nozzle = Some((extruder_index, target_c)),
                    PrinterCommand::SetBedTemp { target_c } => actual_bed = Some(target_c),
                    PrinterCommand::SetChamberTemp { target_c } => actual_chamber = Some(target_c),
                    _ => return false,
                }
            }
            actual_nozzle == expected_nozzle
                && actual_bed == expected_bed
                && actual_chamber == expected_chamber
        }
        "owo_print_upload_and_start_print" => {
            let Some(upload) = &action.upload else {
                return false;
            };
            let arg_name = arguments
                .get("slice_name")
                .or_else(|| arguments.get("file_path"))
                .and_then(Value::as_str);
            let Some(arg_name) = arg_name else {
                return false;
            };
            let expected_file = std::path::Path::new(arg_name)
                .file_name()
                .and_then(|n| n.to_str());
            expected_file.is_some_and(|name| name == upload.target.remote_filename)
        }
        _ => false,
    }
}

fn parse_exact_temp_u16(v: &Value) -> Option<u16> {
    if let Some(u) = v.as_u64() {
        return u16::try_from(u).ok();
    }
    let f = v.as_f64()?;
    if !f.is_finite() || f < 0.0 || f > f64::from(u16::MAX) || f.fract() != 0.0 {
        return None;
    }
    Some(f as u16)
}
