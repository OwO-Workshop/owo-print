// SPDX-License-Identifier: Apache-2.0

//! Bounded, metadata-only `owod` `StateTable` (`state.publish`) snapshot builder and
//! debouncing tracker for `owo-printd`.
//!
//! Publishes per-printer (`printer.<id>`) and aggregate (`fleet`) state under `service_id: "print"`
//! with canonical 6-state [`SummaryState`] (`idle | thinking | working | happy | alert | sleeping`),
//! strictly enforcing the `<= 4_096`-byte cap, `RULE-036` secret scanning, zero data-plane blobs
//! (no JPEG bytes or `.3mf`/G-code), and IPv4/path scrubbing.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use owo_ctl::{Envelope, MAX_STATE_PAYLOAD_BYTES, StatePublishParams, SummaryState};
use owo_print_core::{
    ApprovalStatus, GcodeState, HmsSeverity, MAX_TELEMETRY_AGE, PlateReadiness, PrintQueue,
    PrinterId, PrinterTelemetry, sanitize_terminal_text, system_unix_ms,
};
use serde_json::{Map, Value, json};

use crate::ctl_security::{check_no_data_plane_blobs, scan_json_for_secrets};
use crate::paths::SERVICE_NAME;
use crate::queue_store::QueueStore;
use crate::service::PrintService;

/// Default debounce window for steady-state telemetry updates (non-severity changes).
pub const DEFAULT_STATE_DEBOUNCE: Duration = Duration::from_secs(2);

/// Temperature target (`°C`) above which an idle printer is considered actively heating.
const ACTIVE_HEATING_THRESHOLD_C: f32 = 40.0;

/// Maximum per-printer summary rows included in the aggregate `fleet` `StateTable` entry.
const MAX_FLEET_PRINTER_ROWS: usize = 32;

/// Severity signature that bypasses steady-state debounce immediately whenever it changes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SeveritySignature {
    summary_state: SummaryState,
    lan_disconnected: bool,
    plate_readiness: &'static str,
    pending_approvals: usize,
    fault_reason: Option<String>,
    config_degraded: bool,
}

#[derive(Debug, Clone)]
struct PublishedRecord {
    signature: SeveritySignature,
    payload: Map<String, Value>,
    published_at: Instant,
}

/// Snapshot entry paired with its debounce-bypass [`SeveritySignature`].
#[derive(Debug, Clone)]
pub struct BuiltStateEntry {
    pub params: StatePublishParams,
    signature: SeveritySignature,
}

/// Debounces steady-state `state.publish` telemetry while immediately emitting severity
/// transitions (`alert`, `happy` / `AwaitingPlateClear`, `lan_disconnected`, `pending_approvals`)
/// and tombstoning removed printers.
#[derive(Debug)]
pub struct StatePublishTracker {
    debounce: Duration,
    last_published: BTreeMap<String, PublishedRecord>,
}

impl StatePublishTracker {
    /// Creates a new tracker with the given steady-state debounce interval.
    #[must_use]
    pub fn new(debounce: Duration) -> Self {
        Self {
            debounce,
            last_published: BTreeMap::new(),
        }
    }

    /// Computes all `state.publish` `Envelope::Notify` frames to emit at `now`.
    ///
    /// When `force` is `true` (e.g. initial connect or config reload), every valid entry is
    /// emitted immediately regardless of debounce.
    #[must_use]
    pub fn collect_updates(
        &mut self,
        service: &PrintService,
        now: Instant,
        force: bool,
    ) -> Vec<Envelope> {
        let built = build_print_state_entries(service);
        let ts_ms = Some(system_unix_ms());
        let mut frames = Vec::new();
        let mut active_keys = BTreeSet::new();

        for entry in built {
            let key = entry.params.key.clone();
            active_keys.insert(key.clone());

            let should_emit = if force {
                true
            } else {
                match self.last_published.get(&key) {
                    None => true,
                    Some(prev) => {
                        if prev.signature != entry.signature {
                            true
                        } else if prev.payload == entry.params.payload {
                            false
                        } else {
                            now.saturating_duration_since(prev.published_at) >= self.debounce
                        }
                    }
                }
            };

            if !should_emit {
                continue;
            }

            if let Some(frame) = encode_state_publish(&entry.params, ts_ms) {
                self.last_published.insert(
                    key,
                    PublishedRecord {
                        signature: entry.signature,
                        payload: entry.params.payload,
                        published_at: now,
                    },
                );
                frames.push(frame);
            }
        }

        // Tombstone any previously published printer keys that were removed from print.toml.
        let removed_keys: Vec<String> = self
            .last_published
            .keys()
            .filter(|k| !active_keys.contains(*k))
            .cloned()
            .collect();
        for key in removed_keys {
            self.last_published.remove(&key);
            let mut params = Map::new();
            params.insert("service_id".to_owned(), json!(SERVICE_NAME));
            params.insert("key".to_owned(), json!(key));
            params.insert("removed".to_owned(), json!(true));
            frames.push(Envelope::Notify {
                method: "state.publish".to_owned(),
                seq: None,
                ts_ms,
                params,
            });
        }

        frames
    }
}

/// Builds bounded, metadata-only `state.publish` entries for every configured printer
/// (`printer.<id>`) plus the aggregate fleet summary (`fleet`).
#[must_use]
pub fn build_print_state_entries(service: &PrintService) -> Vec<BuiltStateEntry> {
    let mut pending_by_printer: BTreeMap<PrinterId, usize> = BTreeMap::new();
    let mut total_pending: usize = 0;
    if let Ok(records) = service.approvals.list() {
        for rec in records {
            if rec.status == ApprovalStatus::Pending {
                *pending_by_printer
                    .entry(rec.action.printer_id.clone())
                    .or_insert(0) += 1;
                total_pending = total_pending.saturating_add(1);
            }
        }
    }

    let queue = QueueStore::new(service.queue_file.clone())
        .peek()
        .unwrap_or_else(|_| PrintQueue::default());

    let mut entries = Vec::with_capacity(service.fleet.printers.len() + 1);
    let mut fleet_summary = if service.config_error.is_some() {
        SummaryState::Alert
    } else if service.fleet.printers.is_empty() {
        SummaryState::Idle
    } else {
        SummaryState::Sleeping
    };
    let mut active_prints: usize = 0;
    let mut awaiting_plate_clear: usize = 0;
    let mut alert_count: usize = 0;
    let mut any_lan_disconnected = false;
    let mut fleet_rows: Vec<Value> = Vec::new();

    for profile in &service.fleet.printers {
        let telemetry = service
            .backends
            .get(&profile.id)
            .and_then(|backend| backend.telemetry_receiver().borrow().clone());
        let plate_readiness = queue.plate(&profile.id);
        let queued_jobs = queue
            .jobs()
            .iter()
            .filter(|j| j.printer_id == profile.id)
            .count();
        let pending_approvals = pending_by_printer.get(&profile.id).copied().unwrap_or(0);

        let stale_active = telemetry.as_ref().is_some_and(|t| {
            matches!(
                t.gcode_state,
                GcodeState::Running | GcodeState::Prepare | GcodeState::Pause
            ) && t.age().is_some_and(|age| age > MAX_TELEMETRY_AGE)
        });
        let printing_plate_lost = matches!(
            plate_readiness,
            PlateReadiness::Printing { started: true, .. }
        ) && telemetry
            .as_ref()
            .and_then(PrinterTelemetry::age)
            .is_none_or(|age| age > MAX_TELEMETRY_AGE);
        let lan_disconnected = stale_active || printing_plate_lost;
        if lan_disconnected {
            any_lan_disconnected = true;
        }

        let fault_reason = classify_fault_reason(telemetry.as_ref(), lan_disconnected);
        let summary_state = compute_printer_summary_state(
            telemetry.as_ref(),
            &plate_readiness,
            lan_disconnected,
            pending_approvals,
            fault_reason.is_some(),
        );

        if matches!(
            summary_state,
            SummaryState::Working | SummaryState::Thinking
        ) {
            active_prints = active_prints.saturating_add(1);
        }
        if matches!(plate_readiness, PlateReadiness::AwaitingPlateClear { .. }) {
            awaiting_plate_clear = awaiting_plate_clear.saturating_add(1);
        }
        if summary_state == SummaryState::Alert {
            alert_count = alert_count.saturating_add(1);
        }
        if summary_rank(summary_state) > summary_rank(fleet_summary) {
            fleet_summary = summary_state;
        }

        let plate_str = plate_readiness_str(&plate_readiness);
        let gcode_str = telemetry
            .as_ref()
            .map(|t| sanitize_terminal_text(t.gcode_state.as_str(), 32))
            .unwrap_or_else(|| "idle".to_owned());

        let mut payload = Map::new();
        payload.insert("printer_id".to_owned(), json!(profile.id.as_str()));
        let display_name = sanitize_terminal_text(&profile.name, 64);
        payload.insert(
            "display_name".to_owned(),
            json!(if display_name.is_empty() {
                profile.id.as_str().to_owned()
            } else {
                display_name
            }),
        );
        payload.insert("gcode_state".to_owned(), json!(gcode_str));
        payload.insert("lan_disconnected".to_owned(), json!(lan_disconnected));
        payload.insert("plate_readiness".to_owned(), json!(plate_str));
        payload.insert("pending_approvals".to_owned(), json!(pending_approvals));
        payload.insert("queued_jobs".to_owned(), json!(queued_jobs));

        if let Some(ref t) = telemetry {
            if let Some(pct) = t.print_percent {
                payload.insert("progress_pct".to_owned(), json!(pct.min(100)));
            }
            if let Some(layer) = t.layer_num {
                payload.insert("layer_num".to_owned(), json!(layer));
            }
            if let Some(total) = t.total_layer_num {
                payload.insert("total_layer_num".to_owned(), json!(total));
            }
            if let Some(eta) = t.remaining_minutes {
                payload.insert("eta_mins".to_owned(), json!(eta));
            }
            if let Some(ref subtask) = t.subtask_name {
                let clean = sanitize_terminal_text(subtask, 64);
                if !clean.is_empty() {
                    payload.insert("subtask_name".to_owned(), json!(clean));
                }
            }
            if let Some(temps) = build_temps_map(t) {
                payload.insert("temps".to_owned(), Value::Object(temps));
            }
        }

        if let Some(ref reason) = fault_reason {
            payload.insert(
                "fault_reason".to_owned(),
                json!(sanitize_terminal_text(reason, 96)),
            );
        }

        let key = format!("printer.{}", profile.id.as_str());
        let params = StatePublishParams {
            service_id: SERVICE_NAME.to_owned(),
            key,
            summary_state: Some(summary_state),
            payload,
        };
        if validate_state_publish(&params).is_ok() {
            entries.push(BuiltStateEntry {
                params,
                signature: SeveritySignature {
                    summary_state,
                    lan_disconnected,
                    plate_readiness: plate_str,
                    pending_approvals,
                    fault_reason,
                    config_degraded: false,
                },
            });
        }

        if fleet_rows.len() < MAX_FLEET_PRINTER_ROWS {
            let mut row = Map::new();
            row.insert("printer_id".to_owned(), json!(profile.id.as_str()));
            row.insert("summary_state".to_owned(), json!(summary_state));
            row.insert("gcode_state".to_owned(), json!(gcode_str));
            if let Some(pct) = telemetry.as_ref().and_then(|t| t.print_percent) {
                row.insert("progress_pct".to_owned(), json!(pct.min(100)));
            }
            fleet_rows.push(Value::Object(row));
        }
    }

    let config_degraded = service.config_error.is_some();
    let mut fleet_payload = build_fleet_payload(
        service.fleet.printers.len(),
        active_prints,
        total_pending,
        awaiting_plate_clear,
        alert_count,
        config_degraded,
        &fleet_rows,
    );

    // Guarantee fleet payload stays <= 4 KiB even if a user configures many printers.
    while serde_json::to_vec(&fleet_payload)
        .map(|b| b.len() > MAX_STATE_PAYLOAD_BYTES)
        .unwrap_or(true)
        && !fleet_rows.is_empty()
    {
        fleet_rows.pop();
        fleet_payload = build_fleet_payload(
            service.fleet.printers.len(),
            active_prints,
            total_pending,
            awaiting_plate_clear,
            alert_count,
            config_degraded,
            &fleet_rows,
        );
    }

    let fleet_params = StatePublishParams {
        service_id: SERVICE_NAME.to_owned(),
        key: "fleet".to_owned(),
        summary_state: Some(fleet_summary),
        payload: fleet_payload,
    };
    if validate_state_publish(&fleet_params).is_ok() {
        entries.push(BuiltStateEntry {
            params: fleet_params,
            signature: SeveritySignature {
                summary_state: fleet_summary,
                lan_disconnected: any_lan_disconnected,
                plate_readiness: if awaiting_plate_clear > 0 {
                    "awaiting_plate_clear"
                } else if active_prints > 0 {
                    "printing"
                } else {
                    "ready"
                },
                pending_approvals: total_pending,
                fault_reason: (alert_count > 0).then(|| format!("{alert_count}_alerts")),
                config_degraded,
            },
        });
    }

    entries
}

/// Validates a `StatePublishParams` against `state.schema.json` (`<= 4_096` B), `RULE-036`
/// secret scanning, and Control-Plane vs Data-Plane rules.
pub fn validate_state_publish(params: &StatePublishParams) -> Result<(), String> {
    params.validate().map_err(|err| err.to_string())?;
    let val = Value::Object(params.payload.clone());
    scan_json_for_secrets(&val).map_err(|err| err.to_owned())?;
    check_no_data_plane_blobs(&val)?;
    if params.payload.contains_key("gcode")
        || params.payload.contains_key("gcode_lines")
        || params.payload.contains_key("jpeg")
    {
        return Err("state.publish payload must not carry raw G-code or JPEG bytes".to_owned());
    }
    Ok(())
}

fn encode_state_publish(params: &StatePublishParams, ts_ms: Option<u64>) -> Option<Envelope> {
    if validate_state_publish(params).is_err() {
        return None;
    }
    let Value::Object(map) = serde_json::to_value(params).ok()? else {
        return None;
    };
    Some(Envelope::Notify {
        method: "state.publish".to_owned(),
        seq: None,
        ts_ms,
        params: map,
    })
}

fn build_fleet_payload(
    printer_count: usize,
    active_prints: usize,
    pending_approvals: usize,
    awaiting_plate_clear: usize,
    alerts: usize,
    config_degraded: bool,
    printers: &[Value],
) -> Map<String, Value> {
    let mut payload = Map::new();
    payload.insert("printer_count".to_owned(), json!(printer_count));
    payload.insert("active_prints".to_owned(), json!(active_prints));
    payload.insert("pending_approvals".to_owned(), json!(pending_approvals));
    payload.insert(
        "awaiting_plate_clear".to_owned(),
        json!(awaiting_plate_clear),
    );
    payload.insert("alerts".to_owned(), json!(alerts));
    payload.insert("config_degraded".to_owned(), json!(config_degraded));
    payload.insert("printers".to_owned(), Value::Array(printers.to_vec()));
    payload
}

fn compute_printer_summary_state(
    telemetry: Option<&PrinterTelemetry>,
    plate_readiness: &PlateReadiness,
    lan_disconnected: bool,
    pending_approvals: usize,
    has_fault: bool,
) -> SummaryState {
    if lan_disconnected || has_fault || pending_approvals > 0 {
        return SummaryState::Alert;
    }
    if matches!(plate_readiness, PlateReadiness::AwaitingPlateClear { .. }) {
        return SummaryState::Happy;
    }
    let Some(t) = telemetry else {
        return SummaryState::Sleeping;
    };
    match t.gcode_state {
        GcodeState::Failed => SummaryState::Alert,
        GcodeState::Finish => SummaryState::Happy,
        GcodeState::Running | GcodeState::Prepare => SummaryState::Working,
        GcodeState::Pause => SummaryState::Thinking,
        GcodeState::Idle | GcodeState::Unknown(_) => {
            if is_actively_heating(t) {
                SummaryState::Working
            } else {
                SummaryState::Idle
            }
        }
    }
}

const fn summary_rank(state: SummaryState) -> u8 {
    match state {
        SummaryState::Sleeping => 0,
        SummaryState::Idle => 1,
        SummaryState::Thinking => 2,
        SummaryState::Working => 3,
        SummaryState::Happy => 4,
        SummaryState::Alert => 5,
        _ => 1,
    }
}

fn is_actively_heating(t: &PrinterTelemetry) -> bool {
    t.bed_target_temp_c
        .is_some_and(|v| v >= ACTIVE_HEATING_THRESHOLD_C)
        || t.nozzles
            .iter()
            .any(|n| n.target_temp_c >= ACTIVE_HEATING_THRESHOLD_C)
}

fn classify_fault_reason(
    telemetry: Option<&PrinterTelemetry>,
    lan_disconnected: bool,
) -> Option<String> {
    if lan_disconnected {
        return Some("LAN disconnected".to_owned());
    }
    let t = telemetry?;
    if t.has_filament_runout() {
        return Some("Filament runout".to_owned());
    }
    if t.has_spaghetti_detected() {
        return Some("Spaghetti alert".to_owned());
    }
    if let Some(alert) = t
        .hms_alerts
        .iter()
        .find(|a| matches!(a.severity, HmsSeverity::Fatal | HmsSeverity::Serious))
    {
        let code = format!("HMS {:08X}-{:08X}", alert.attr, alert.code);
        return Some(match alert.message.as_deref() {
            Some(msg) => sanitize_terminal_text(&format!("{code}: {msg}"), 96),
            None => code,
        });
    }
    if t.gcode_state == GcodeState::Failed {
        return Some("Print failed".to_owned());
    }
    None
}

fn plate_readiness_str(plate: &PlateReadiness) -> &'static str {
    match plate {
        PlateReadiness::Ready => "ready",
        PlateReadiness::Printing { .. } => "printing",
        PlateReadiness::AwaitingPlateClear { .. } => "awaiting_plate_clear",
    }
}

fn build_temps_map(t: &PrinterTelemetry) -> Option<Map<String, Value>> {
    let mut temps = Map::new();
    if let Some(nozzle) = t.nozzles.first() {
        insert_temp(&mut temps, "nozzle_c", nozzle.temp_c);
        insert_temp(&mut temps, "nozzle_target_c", nozzle.target_temp_c);
    }
    if let Some(bed) = t.bed_temp_c {
        insert_temp(&mut temps, "bed_c", bed);
    }
    if let Some(bed_target) = t.bed_target_temp_c {
        insert_temp(&mut temps, "bed_target_c", bed_target);
    }
    if let Some(chamber) = t.chamber_temp_c {
        insert_temp(&mut temps, "chamber_c", chamber);
    }
    if let Some(chamber_target) = t.chamber_target_temp_c {
        insert_temp(&mut temps, "chamber_target_c", chamber_target);
    }
    (!temps.is_empty()).then_some(temps)
}

fn insert_temp(map: &mut Map<String, Value>, key: &str, value: f32) {
    if value.is_finite() {
        let rounded = (f64::from(value) * 10.0).round() / 10.0;
        map.insert(key.to_owned(), json!(rounded));
    }
}
