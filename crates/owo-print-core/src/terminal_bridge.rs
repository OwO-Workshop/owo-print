// SPDX-License-Identifier: Apache-2.0

//! Opt-in, fail-closed OwO Terminal AMOLED print-progress bridge (`[terminal_bridge]`).
//!
//! Pure domain logic: `[terminal_bridge]` config validation matching
//! `.owo-spec/schemas/v1/print.schema.json`, print-to-AMOLED reducer with UTF-8 byte bounds and
//! privacy sanitization, debounce/dedupe controller with bounded exponential backoff, Wire
//! Protocol v1 COBS + CRC-16/CCITT-FALSE codec, and strict `VID 0x303A` `/dev/cu.*` USB CDC port
//! selection. `AF_UNIX` broker and USB CDC transports live in `owo-print-cli`.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::domain::{
    GcodeState, HmsAlert, HmsSeverity, PrinterId, PrinterTelemetry, hms_indicates_filament_runout,
    hms_indicates_spaghetti,
};
use crate::error::PrintError;
use crate::mux_bridge::sanitize_sidebar_text;
use crate::queue::PlateReadiness;

/// Default home-relative path to `owo-hw-broker`'s `0600` `AF_UNIX` control socket.
pub const DEFAULT_BROKER_SOCKET_PATH: &str =
    "~/Library/Application Support/owo/hardware/broker.sock";

/// Default steady-state telemetry debounce window in milliseconds.
pub const DEFAULT_TERMINAL_DEBOUNCE_MS: u64 = 500;

/// Default initial reconnect backoff in milliseconds.
pub const DEFAULT_TERMINAL_RECONNECT_INITIAL_MS: u64 = 1_000;

/// Default maximum reconnect backoff ceiling in milliseconds.
pub const DEFAULT_TERMINAL_RECONNECT_MAX_MS: u64 = 30_000;

/// Maximum UTF-8 byte length of an AMOLED Status Card title.
pub const CARD_TITLE_MAX_BYTES: usize = 64;

/// Maximum number of body lines on an AMOLED Status Card.
pub const CARD_MAX_LINES: usize = 6;

/// Maximum UTF-8 byte length of each AMOLED Status Card line.
pub const CARD_LINE_MAX_BYTES: usize = 80;

/// Maximum UTF-8 byte length of an avatar state subtitle.
pub const AVATAR_SUBTITLE_MAX_BYTES: usize = 64;

/// OwO palette Working Amber (`#E3B341`) for active printing / heating.
pub const ACCENT_WORKING_AMBER: &str = "#E3B341";

/// OwO palette Status Green (`#56D364`) for clean completion / `AwaitingPlateClear`.
pub const ACCENT_STATUS_GREEN: &str = "#56D364";

/// OwO palette Alert Coral (`#FF6A5C`) for faults, filament runout, and spaghetti alerts.
pub const ACCENT_ALERT_CORAL: &str = "#FF6A5C";

/// OwO palette Idle Violet (`#7C5CFF`) for idle / plate cleared state.
pub const ACCENT_IDLE_VIOLET: &str = "#7C5CFF";

/// Espressif ESP32-S3 native USB CDC Vendor ID (Hub Port 2 — Wire Protocol v1 runtime).
pub const ESPRESSIF_USB_VID: u16 = 0x303A;

/// Silicon Labs CP2102N UART0 Vendor ID (Hub Port 3 — flashing only, NEVER selected).
pub const CP2102N_USB_VID: u16 = 0x10C4;

/// Wire Protocol v1 version byte.
pub const WIRE_PROTOCOL_VERSION: u8 = 0x01;

/// Wire Protocol v1 `OWO_FRAME_COMMAND` frame type.
pub const WIRE_FRAME_COMMAND: u8 = 0x01;

/// Wire Protocol v1 `OWO_FRAME_RESPONSE` frame type.
pub const WIRE_FRAME_RESPONSE: u8 = 0x03;

/// Wire Protocol v1 maximum unencoded raw frame size in bytes.
pub const WIRE_MAX_RAW_FRAME_BYTES: usize = 4096;

/// Wire Protocol v1 minimum unencoded raw frame size (4-byte header + 2-byte CRC).
const WIRE_MIN_RAW_FRAME_BYTES: usize = 6;

/// Nozzle/bed target temperature threshold (C) considered actively heating when idle.
const ACTIVE_HEATING_THRESHOLD_C: f32 = 35.0;

/// `[terminal_bridge]` table in `~/.config/owo/print.toml`.
///
/// Fail-closed default: `enabled = false` spawns zero threads/tasks and performs zero probes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TerminalBridgeConfig {
    /// Must be explicitly `true` to enable the OwO Terminal AMOLED bridge.
    pub enabled: bool,
    /// Steady-state telemetry coalesce window (`0..=10_000` ms); faults & completion bypass.
    pub debounce_ms: u64,
    /// Initial exponential backoff when `owo-hw-broker` or Terminal is absent (`100..=60_000` ms).
    pub reconnect_initial_ms: u64,
    /// Maximum exponential backoff ceiling (`100..=300_000` ms, `>= reconnect_initial_ms`).
    pub reconnect_max_ms: u64,
    /// Optional explicit absolute (`/...`) or home-relative (`~/...`) `owo-hw-broker` socket.
    pub broker_socket_path: Option<String>,
    /// Optional direct USB CDC Wire Protocol v1 fallback (`VID 0x303A` only; never `0x10C4`).
    pub usb_fallback: bool,
}

impl Default for TerminalBridgeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            debounce_ms: DEFAULT_TERMINAL_DEBOUNCE_MS,
            reconnect_initial_ms: DEFAULT_TERMINAL_RECONNECT_INITIAL_MS,
            reconnect_max_ms: DEFAULT_TERMINAL_RECONNECT_MAX_MS,
            broker_socket_path: None,
            usb_fallback: false,
        }
    }
}

impl TerminalBridgeConfig {
    /// Returns the configured broker socket path or [`DEFAULT_BROKER_SOCKET_PATH`].
    #[must_use]
    pub fn effective_socket_path(&self) -> &str {
        self.broker_socket_path
            .as_deref()
            .unwrap_or(DEFAULT_BROKER_SOCKET_PATH)
    }

    /// Enforces every `.owo-spec/schemas/v1/print.schema.json` bound on `[terminal_bridge]`.
    pub fn validate(&self) -> Result<(), PrintError> {
        if self.debounce_ms > 10_000 {
            return Err(PrintError::ConfigError(format!(
                "terminal_bridge.debounce_ms must be 0..=10000 (got {})",
                self.debounce_ms
            )));
        }
        if !(100..=60_000).contains(&self.reconnect_initial_ms) {
            return Err(PrintError::ConfigError(format!(
                "terminal_bridge.reconnect_initial_ms must be 100..=60000 (got {})",
                self.reconnect_initial_ms
            )));
        }
        if !(100..=300_000).contains(&self.reconnect_max_ms) {
            return Err(PrintError::ConfigError(format!(
                "terminal_bridge.reconnect_max_ms must be 100..=300000 (got {})",
                self.reconnect_max_ms
            )));
        }
        if self.reconnect_max_ms < self.reconnect_initial_ms {
            return Err(PrintError::ConfigError(format!(
                "terminal_bridge.reconnect_max_ms ({}) must be >= reconnect_initial_ms ({})",
                self.reconnect_max_ms, self.reconnect_initial_ms
            )));
        }
        if let Some(ref raw) = self.broker_socket_path {
            validate_broker_socket_path_schema(raw)?;
        }
        Ok(())
    }
}

/// Validates `[terminal_bridge].broker_socket_path` against `print.schema.json` lexical rules.
fn validate_broker_socket_path_schema(raw: &str) -> Result<(), PrintError> {
    let bytes = raw.as_bytes();
    let has_valid_prefix = raw.starts_with("~/") || raw.starts_with('/');
    let last_bad = bytes
        .last()
        .is_none_or(|&b| b <= 0x20 || b == 0x7F || b == b'/');
    let has_control = bytes.iter().any(|&b| b <= 0x1F || b == 0x7F);
    let has_traversal = raw.split('/').any(|seg| seg == "..") || raw.contains("//");
    if raw.is_empty()
        || raw.len() > 512
        || !has_valid_prefix
        || last_bad
        || raw.ends_with(char::is_whitespace)
        || has_control
        || has_traversal
    {
        return Err(PrintError::ConfigError(
            "terminal_bridge.broker_socket_path must be an absolute or ~/... path (1..=512 bytes) without '..', '//', control chars, or trailing slash/space".to_owned(),
        ));
    }
    Ok(())
}

/// Truncates `raw` to at most `max_bytes` UTF-8 bytes without splitting any multibyte character.
#[must_use]
pub fn truncate_utf8_bytes(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_owned();
    }
    let mut end = 0;
    for (idx, ch) in raw.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    raw[..end].to_owned()
}

/// Sanitizes display text (stripping ANSI/controls, IPv4 literals, and filesystem paths)
/// and caps the result to `max_bytes` UTF-8 bytes.
#[must_use]
pub fn sanitize_terminal_text(raw: &str, max_bytes: usize) -> String {
    truncate_utf8_bytes(&sanitize_sidebar_text(raw), max_bytes)
}

/// Returns `true` when `color` is a valid `#RRGGBB` hex string.
#[must_use]
pub fn is_valid_hex_color(color: &str) -> bool {
    let bytes = color.as_bytes();
    bytes.len() == 7 && bytes[0] == b'#' && bytes[1..].iter().all(u8::is_ascii_hexdigit)
}

/// OwO Terminal AMOLED avatar states pinned in `PROTOCOL.md` §5.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalAvatarState {
    Idle,
    Thinking,
    Working,
    Happy,
    Alert,
    Sleeping,
}

impl TerminalAvatarState {
    /// Canonical wire string for `avatar.set` and `owo_hardware_set_avatar_state`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Thinking => "thinking",
            Self::Working => "working",
            Self::Happy => "happy",
            Self::Alert => "alert",
            Self::Sleeping => "sleeping",
        }
    }
}

/// Bounded OwO Terminal Status Card payload (`owo_hardware_show_status_card` / `card.show`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusCard {
    /// Card header title (`1..=64` UTF-8 bytes).
    pub title: String,
    /// Up to 6 body lines, each `<= 80` UTF-8 bytes.
    pub lines: Vec<String>,
    /// Progress bar value (`0..=100`, or `-1` to hide).
    pub progress: i8,
    /// `#RRGGBB` accent stripe color.
    pub accent: String,
}

/// The 5 safe everyday OwO Terminal commands (structurally excludes destructive/Vial ops).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalCommand {
    /// `owo_hardware_show_status_card` / Wire `card.show`.
    ShowStatusCard(StatusCard),
    /// `owo_hardware_set_avatar_state` / Wire `avatar.set`.
    SetAvatarState {
        state: TerminalAvatarState,
        subtitle: Option<String>,
        duration_ms: Option<u32>,
    },
    /// `owo_hardware_play_foley` / Wire `foley.play`.
    PlayFoley { clip_id: String },
    /// `owo_hardware_set_ambient_rgb` / Wire `rgb.set`.
    SetAmbientRgb { mode: String, color: String },
    /// `owo_hardware_clear_card` / Wire `card.clear`.
    ClearCard,
}

/// Severity-ordered print phase reduced for the single OwO Terminal AMOLED display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TerminalPrintPhase {
    /// No active print, no pending clear-plate gate, no fault.
    Idle = 0,
    /// Actively printing or heating.
    Printing = 1,
    /// Clean completion awaiting human build-plate clear (`AwaitingPlateClear`).
    AwaitingPlateClear = 2,
    /// Fault, filament runout, spaghetti AI alert, thermal error, or LAN disconnect.
    Fault = 3,
}

impl TerminalPrintPhase {
    /// Faults and clean completion bypass steady-state telemetry debounce immediately.
    #[must_use]
    pub const fn bypasses_debounce(self) -> bool {
        matches!(self, Self::Fault | Self::AwaitingPlateClear)
    }
}

/// Per-printer state snapshot fed into [`reduce_terminal_state`] / [`TerminalBridgeController`].
#[derive(Debug, Clone, PartialEq)]
pub struct TerminalPrinterInput {
    /// Configured printer ID (deterministic tie-breaker across fleet).
    pub printer_id: PrinterId,
    /// Human display label (sanitized before any AMOLED emission).
    pub display_name: String,
    /// Latest normalized printer telemetry, if connected/available.
    pub telemetry: Option<PrinterTelemetry>,
    /// True when the LAN backend is known to be disconnected during an active print.
    pub lan_disconnected: bool,
    /// Persisted build-plate gate state from `queue.json`.
    pub plate_readiness: PlateReadiness,
    /// Number of jobs currently queued behind the active print.
    pub queued_jobs: usize,
}

/// Reduced AMOLED presentation state and command sequence for one sync tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalState {
    /// Highest-severity phase across the fleet.
    pub phase: TerminalPrintPhase,
    /// Ordered safe commands to dispatch to `owo-hw-broker` / OwO Terminal.
    pub commands: Vec<TerminalCommand>,
}

/// Safe label for display, falling back to `printer_id` if sanitization removes everything.
fn safe_printer_label(input: &TerminalPrinterInput) -> String {
    let clean = sanitize_terminal_text(&input.display_name, 24);
    if clean.is_empty() {
        truncate_utf8_bytes(input.printer_id.as_str(), 24)
    } else {
        clean
    }
}

/// True when telemetry shows a nozzle or bed actively heating above ambient.
fn is_actively_heating(telemetry: &PrinterTelemetry) -> bool {
    let bed_heating = telemetry
        .bed_target_temp_c
        .is_some_and(|t| t >= ACTIVE_HEATING_THRESHOLD_C);
    let nozzle_heating = telemetry
        .nozzles
        .iter()
        .any(|n| n.target_temp_c >= ACTIVE_HEATING_THRESHOLD_C);
    bed_heating || nozzle_heating
}

/// Classifies a fault condition into `(short_reason, detail_line, recovery_hint)`.
fn classify_fault(input: &TerminalPrinterInput) -> Option<(&'static str, String, &'static str)> {
    if input.lan_disconnected {
        return Some((
            "LAN disconnected",
            "Printer telemetry lost".to_owned(),
            "Check printer power & LAN link",
        ));
    }
    let telemetry = input.telemetry.as_ref()?;
    if telemetry.has_filament_runout() || hms_indicates_filament_runout(&telemetry.hms_alerts) {
        return Some((
            "Filament runout",
            format_hms_summary(&telemetry.hms_alerts, "Filament sensor triggered"),
            "Reload spool & resume print",
        ));
    }
    if telemetry.has_spaghetti_detected() || hms_indicates_spaghetti(&telemetry.hms_alerts) {
        return Some((
            "Spaghetti alert",
            format_hms_summary(&telemetry.hms_alerts, "AI vision defect detected"),
            "Inspect build plate & bed camera",
        ));
    }
    if let Some(alert) = find_thermal_hms(&telemetry.hms_alerts) {
        return Some((
            "Thermal error",
            format_single_hms(alert),
            "Check hotend & bed thermistors",
        ));
    }
    if let Some(alert) = telemetry
        .hms_alerts
        .iter()
        .find(|a| matches!(a.severity, HmsSeverity::Fatal | HmsSeverity::Serious))
    {
        return Some((
            "HMS fault",
            format_single_hms(alert),
            "Inspect HMS details in owo ui print",
        ));
    }
    if telemetry.gcode_state == GcodeState::Failed {
        return Some((
            "Print failed",
            "Printer reported FAILED state".to_owned(),
            "Clear plate before retrying",
        ));
    }
    None
}

fn find_thermal_hms(alerts: &[HmsAlert]) -> Option<&HmsAlert> {
    alerts.iter().find(|alert| {
        alert.message.as_deref().is_some_and(|msg| {
            let lower = msg.to_ascii_lowercase();
            lower.contains("thermal") || lower.contains("runaway") || lower.contains("heater")
        })
    })
}

fn format_single_hms(alert: &HmsAlert) -> String {
    let code = format!("HMS {:08X}-{:08X}", alert.attr, alert.code);
    match alert.message.as_deref() {
        Some(msg) => {
            let clean = sanitize_terminal_text(msg, 48);
            if clean.is_empty() {
                code
            } else {
                sanitize_terminal_text(&format!("{code} · {clean}"), CARD_LINE_MAX_BYTES)
            }
        }
        None => code,
    }
}

fn format_hms_summary(alerts: &[HmsAlert], fallback: &str) -> String {
    alerts
        .first()
        .map(format_single_hms)
        .unwrap_or_else(|| fallback.to_owned())
}

/// Formats `minutes` as `HH:MM`.
fn format_eta_hhmm(minutes: u32) -> String {
    let hours = minutes / 60;
    let mins = minutes % 60;
    format!("{hours:02}:{mins:02}")
}

/// Builds bounded status card lines for an active printing/heating snapshot.
fn build_printing_lines(input: &TerminalPrinterInput, telemetry: &PrinterTelemetry) -> Vec<String> {
    let mut lines = Vec::with_capacity(4);

    if let Some(ref name) = telemetry.subtask_name {
        let clean = sanitize_terminal_text(name, CARD_LINE_MAX_BYTES);
        if !clean.is_empty() {
            lines.push(clean);
        }
    }

    let mut temps = Vec::new();
    if let Some(nozzle) = telemetry
        .nozzles
        .iter()
        .find(|n| n.is_active)
        .or_else(|| telemetry.nozzles.first())
    {
        temps.push(format!(
            "Noz {:.0}/{:.0}°C",
            nozzle.temp_c, nozzle.target_temp_c
        ));
    }
    if let (Some(cur), Some(tgt)) = (telemetry.bed_temp_c, telemetry.bed_target_temp_c) {
        temps.push(format!("Bed {cur:.0}/{tgt:.0}°C"));
    } else if let Some(cur) = telemetry.bed_temp_c {
        temps.push(format!("Bed {cur:.0}°C"));
    }
    if let Some(chm) = telemetry.chamber_temp_c {
        temps.push(format!("Chm {chm:.0}°C"));
    }
    if !temps.is_empty() {
        lines.push(truncate_utf8_bytes(&temps.join(" · "), CARD_LINE_MAX_BYTES));
    }

    if let Some(ref vortek) = telemetry.vortek
        && let Some(slot) = vortek.slots.first()
    {
        let material = slot
            .filament_name
            .as_deref()
            .map(|m| sanitize_terminal_text(m, 32))
            .filter(|m| !m.is_empty());
        let text = match material {
            Some(mat) => format!("Vortek S{} · {mat}", slot.slot),
            None => format!("Vortek S{}", slot.slot),
        };
        lines.push(truncate_utf8_bytes(&text, CARD_LINE_MAX_BYTES));
    } else if let Some(unit) = telemetry.ams_units.first()
        && let Some(tray) = unit.trays.first()
    {
        let mat = tray
            .material
            .as_deref()
            .map(|m| sanitize_terminal_text(m, 24))
            .unwrap_or_default();
        let text = if mat.is_empty() {
            format!("AMS {} · T{}", unit.id + 1, tray.id + 1)
        } else {
            format!("AMS {} · T{} · {mat}", unit.id + 1, tray.id + 1)
        };
        lines.push(truncate_utf8_bytes(&text, CARD_LINE_MAX_BYTES));
    }

    let mut footer = Vec::new();
    if let Some(mins) = telemetry.remaining_minutes {
        footer.push(format!("ETA {}", format_eta_hhmm(mins)));
    }
    if input.queued_jobs > 0 {
        footer.push(format!("Q:{}", input.queued_jobs));
    }
    if !footer.is_empty() {
        lines.push(truncate_utf8_bytes(
            &footer.join(" · "),
            CARD_LINE_MAX_BYTES,
        ));
    }

    lines.truncate(CARD_MAX_LINES);
    lines
}

/// Reduces a single printer snapshot to its [`TerminalState`].
#[must_use]
pub fn reduce_printer_terminal_state(input: &TerminalPrinterInput) -> TerminalState {
    let label = safe_printer_label(input);

    // 1. Fault (highest priority, bypasses debounce)
    if let Some((reason, detail, recovery)) = classify_fault(input) {
        let header = truncate_utf8_bytes(&format!("{label} · {reason}"), CARD_TITLE_MAX_BYTES);
        let subtitle =
            truncate_utf8_bytes(&format!("{label} · {reason}"), AVATAR_SUBTITLE_MAX_BYTES);
        let card = StatusCard {
            title: header,
            lines: vec![
                truncate_utf8_bytes(&detail, CARD_LINE_MAX_BYTES),
                truncate_utf8_bytes(recovery, CARD_LINE_MAX_BYTES),
            ],
            progress: -1,
            accent: ACCENT_ALERT_CORAL.to_owned(),
        };
        return TerminalState {
            phase: TerminalPrintPhase::Fault,
            commands: vec![
                TerminalCommand::SetAvatarState {
                    state: TerminalAvatarState::Alert,
                    subtitle: Some(subtitle),
                    duration_ms: None,
                },
                TerminalCommand::PlayFoley {
                    clip_id: "tone_alert".to_owned(),
                },
                TerminalCommand::SetAmbientRgb {
                    mode: "solid".to_owned(),
                    color: ACCENT_ALERT_CORAL.to_owned(),
                },
                TerminalCommand::ShowStatusCard(card),
            ],
        };
    }

    // 2. Clean completion -> AwaitingPlateClear (bypasses debounce)
    if matches!(
        input.plate_readiness,
        PlateReadiness::AwaitingPlateClear { .. }
    ) {
        let mut lines = Vec::with_capacity(3);
        if let Some(ref telemetry) = input.telemetry
            && let Some(ref name) = telemetry.subtask_name
        {
            let clean = sanitize_terminal_text(name, CARD_LINE_MAX_BYTES);
            if !clean.is_empty() {
                lines.push(clean);
            }
        }
        lines.push("Clear build plate to unlock queue".to_owned());
        if input.queued_jobs > 0 {
            lines.push(format!("Queued jobs waiting: {}", input.queued_jobs));
        }
        let card = StatusCard {
            title: truncate_utf8_bytes(&format!("{label} · Print complete"), CARD_TITLE_MAX_BYTES),
            lines,
            progress: 100,
            accent: ACCENT_STATUS_GREEN.to_owned(),
        };
        return TerminalState {
            phase: TerminalPrintPhase::AwaitingPlateClear,
            commands: vec![
                TerminalCommand::SetAvatarState {
                    state: TerminalAvatarState::Happy,
                    subtitle: Some(truncate_utf8_bytes(
                        "Print complete · Clear plate",
                        AVATAR_SUBTITLE_MAX_BYTES,
                    )),
                    duration_ms: Some(8_000),
                },
                TerminalCommand::PlayFoley {
                    clip_id: "ding_happy".to_owned(),
                },
                TerminalCommand::SetAmbientRgb {
                    mode: "solid".to_owned(),
                    color: ACCENT_STATUS_GREEN.to_owned(),
                },
                TerminalCommand::ShowStatusCard(card),
            ],
        };
    }

    // 3. Printing / Heating
    if let Some(ref telemetry) = input.telemetry
        && (matches!(
            telemetry.gcode_state,
            GcodeState::Running | GcodeState::Prepare
        ) || is_actively_heating(telemetry))
    {
        let active_job = matches!(
            telemetry.gcode_state,
            GcodeState::Running | GcodeState::Prepare
        );
        let title_raw = if active_job {
            match (
                telemetry.print_percent,
                telemetry.layer_num,
                telemetry.total_layer_num,
            ) {
                (Some(pct), Some(cur), Some(tot)) if tot > 0 => {
                    format!("{label} · {}% · L{cur}/{tot}", pct.min(100))
                }
                (Some(pct), _, _) => format!("{label} · {}%", pct.min(100)),
                (None, _, _) if is_actively_heating(telemetry) => format!("{label} · Heating"),
                (None, _, _) => format!("{label} · Preparing"),
            }
        } else {
            format!("{label} · Heating")
        };
        let progress = if active_job {
            i8::try_from(telemetry.print_percent.unwrap_or(0).min(100)).unwrap_or(100)
        } else {
            0
        };
        let card = StatusCard {
            title: truncate_utf8_bytes(&title_raw, CARD_TITLE_MAX_BYTES),
            lines: build_printing_lines(input, telemetry),
            progress,
            accent: ACCENT_WORKING_AMBER.to_owned(),
        };
        return TerminalState {
            phase: TerminalPrintPhase::Printing,
            commands: vec![
                TerminalCommand::ShowStatusCard(card),
                TerminalCommand::SetAmbientRgb {
                    mode: "solid".to_owned(),
                    color: ACCENT_WORKING_AMBER.to_owned(),
                },
            ],
        };
    }

    // 4. Idle / Plate Cleared
    TerminalState {
        phase: TerminalPrintPhase::Idle,
        commands: vec![
            TerminalCommand::ClearCard,
            TerminalCommand::SetAvatarState {
                state: TerminalAvatarState::Idle,
                subtitle: None,
                duration_ms: None,
            },
            TerminalCommand::SetAmbientRgb {
                mode: "solid".to_owned(),
                color: ACCENT_IDLE_VIOLET.to_owned(),
            },
        ],
    }
}

/// Pure aggregate reducer picking the highest-severity printer across the fleet.
///
/// Precedence: `Fault > AwaitingPlateClear > Printing > Idle`, tie-broken by `printer_id`.
#[must_use]
pub fn reduce_terminal_state(inputs: &[TerminalPrinterInput]) -> TerminalState {
    let mut best: Option<(&PrinterId, TerminalState)> = None;
    for input in inputs {
        let candidate = reduce_printer_terminal_state(input);
        let replace = match best {
            None => true,
            Some((best_id, ref best_state)) => {
                candidate.phase > best_state.phase
                    || (candidate.phase == best_state.phase && &input.printer_id < best_id)
            }
        };
        if replace {
            best = Some((&input.printer_id, candidate));
        }
    }
    best.map(|(_, state)| state)
        .unwrap_or_else(|| TerminalState {
            phase: TerminalPrintPhase::Idle,
            commands: vec![
                TerminalCommand::ClearCard,
                TerminalCommand::SetAvatarState {
                    state: TerminalAvatarState::Idle,
                    subtitle: None,
                    duration_ms: None,
                },
                TerminalCommand::SetAmbientRgb {
                    mode: "solid".to_owned(),
                    color: ACCENT_IDLE_VIOLET.to_owned(),
                },
            ],
        })
}

/// Errors returned by a [`TerminalBridgeClient`] transport or Wire Protocol v1 codec.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TerminalBridgeError {
    /// `owo-hw-broker` socket or OwO Terminal USB link is absent or disconnected.
    #[error("owo-terminal transport unavailable: {0}")]
    Disconnected(String),
    /// Non-fatal Foley audio failure (e.g. audio rail settling); never blocks AMOLED updates.
    #[error("owo-terminal audio unavailable: {0}")]
    AudioUnavailable(String),
    /// Protocol, framing, CRC, or path validation error.
    #[error("owo-terminal protocol error: {0}")]
    Protocol(String),
}

/// Transport seam for dispatching safe [`TerminalCommand`]s to `owo-hw-broker` or USB CDC.
pub trait TerminalBridgeClient: Send + Sync {
    /// Dispatches one safe everyday OwO Terminal command.
    fn send(&self, command: &TerminalCommand) -> Result<(), TerminalBridgeError>;
}

/// Stateful controller managing dedupe, debounce, isolated foley errors, and reconnect backoff.
pub struct TerminalBridgeController<C: TerminalBridgeClient> {
    config: TerminalBridgeConfig,
    client: C,
    last_sent: Option<TerminalState>,
    last_sent_at: Option<Instant>,
    backoff_ms: u64,
    next_retry_at: Option<Instant>,
}

impl<C: TerminalBridgeClient> TerminalBridgeController<C> {
    /// Builds a controller from a [`TerminalBridgeConfig`] and transport client.
    #[must_use]
    pub fn new(config: TerminalBridgeConfig, client: C) -> Self {
        let initial = config.reconnect_initial_ms;
        Self {
            config,
            client,
            last_sent: None,
            last_sent_at: None,
            backoff_ms: initial,
            next_retry_at: None,
        }
    }

    /// Remaining reconnect backoff delay at `now`, or `None` if ready to sync immediately.
    #[must_use]
    pub fn retry_delay(&self, now: Instant) -> Option<Duration> {
        self.next_retry_at
            .and_then(|retry_at| retry_at.checked_duration_since(now))
            .filter(|d| !d.is_zero())
    }

    /// Synchronizes printer snapshots to OwO Terminal at monotonic timestamp `now`.
    ///
    /// When `config.enabled == false`, performs zero probes and zero calls.
    /// Never panics; returns the transport error message if backoff was triggered.
    pub fn sync(&mut self, inputs: &[TerminalPrinterInput], now: Instant) -> Option<String> {
        if !self.config.enabled {
            return None;
        }
        if self.retry_delay(now).is_some() {
            return None;
        }

        let state = reduce_terminal_state(inputs);
        if self.last_sent.as_ref() == Some(&state) {
            return None;
        }

        let debounce = Duration::from_millis(self.config.debounce_ms);
        if !state.phase.bypasses_debounce()
            && let Some(prev_at) = self.last_sent_at
            && now.saturating_duration_since(prev_at) < debounce
        {
            return None;
        }

        for cmd in &state.commands {
            match self.client.send(cmd) {
                Ok(()) => {}
                Err(TerminalBridgeError::AudioUnavailable(_))
                    if matches!(cmd, TerminalCommand::PlayFoley { .. }) =>
                {
                    // Transient audio errors never block AMOLED status card or RGB updates.
                }
                Err(err) => {
                    self.record_disconnect(now);
                    return Some(err.to_string());
                }
            }
        }

        self.last_sent = Some(state);
        self.last_sent_at = Some(now);
        self.reset_backoff();
        None
    }

    /// Schedules the next retry using bounded exponential backoff (`reconnect_initial_ms..=reconnect_max_ms`).
    fn record_disconnect(&mut self, now: Instant) {
        self.last_sent = None;
        let max_ms = self
            .config
            .reconnect_max_ms
            .max(self.config.reconnect_initial_ms);
        let delay = self
            .backoff_ms
            .clamp(self.config.reconnect_initial_ms, max_ms);
        self.next_retry_at = Some(now + Duration::from_millis(delay));
        self.backoff_ms = delay.saturating_mul(2).min(max_ms);
    }

    /// Resets exponential backoff after a successful sync pass.
    fn reset_backoff(&mut self) {
        self.backoff_ms = self.config.reconnect_initial_ms;
        self.next_retry_at = None;
    }
}

// --- Wire Protocol v1 (COBS + CRC-16/CCITT-FALSE) ---

/// Computes `CRC-16/CCITT-FALSE` (poly `0x1021`, init `0xFFFF`, no reflect, final XOR `0x0000`).
#[must_use]
pub fn crc16_ccitt_false(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Canonical COBS encoder (exact multiples of 254 non-zero bytes do not emit a trailing `0x01`).
#[must_use]
pub fn cobs_encode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + input.len() / 254 + 2);
    let mut idx = 0;
    while idx < input.len() {
        let code_pos = out.len();
        out.push(0);
        let mut code: u8 = 1;
        while idx < input.len() && input[idx] != 0 && code < 0xFF {
            out.push(input[idx]);
            idx += 1;
            code += 1;
        }
        out[code_pos] = code;
        if code < 0xFF && idx < input.len() && input[idx] == 0 {
            idx += 1;
            if idx == input.len() {
                out.push(0x01);
            }
        }
    }
    if out.is_empty() {
        out.push(0x01);
    }
    out
}

/// Canonical COBS decoder (rejects embedded `0x00` bytes and truncated blocks).
pub fn cobs_decode(input: &[u8]) -> Result<Vec<u8>, TerminalBridgeError> {
    if input.is_empty() {
        return Err(TerminalBridgeError::Protocol("empty COBS frame".to_owned()));
    }
    let mut out = Vec::with_capacity(input.len());
    let mut idx = 0;
    while idx < input.len() {
        let code = input[idx];
        if code == 0 {
            return Err(TerminalBridgeError::Protocol(
                "unexpected 0x00 delimiter inside COBS frame".to_owned(),
            ));
        }
        idx += 1;
        let run = usize::from(code - 1);
        if idx + run > input.len() {
            return Err(TerminalBridgeError::Protocol(
                "truncated COBS block".to_owned(),
            ));
        }
        for &b in &input[idx..idx + run] {
            if b == 0 {
                return Err(TerminalBridgeError::Protocol(
                    "unexpected 0x00 byte inside COBS payload".to_owned(),
                ));
            }
            out.push(b);
        }
        idx += run;
        if code < 0xFF && idx < input.len() {
            out.push(0);
        }
    }
    Ok(out)
}

/// Decoded OwO Terminal Wire Protocol v1 frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireFrame {
    pub version: u8,
    pub frame_type: u8,
    pub seq: u16,
    pub payload: Vec<u8>,
}

/// Encodes one Wire Protocol v1 `OWO_FRAME_COMMAND` JSON payload as `[COBS(raw), 0x00]`.
pub fn encode_wire_command(seq: u16, payload_json: &[u8]) -> Result<Vec<u8>, TerminalBridgeError> {
    let raw_len = WIRE_MIN_RAW_FRAME_BYTES + payload_json.len();
    if raw_len > WIRE_MAX_RAW_FRAME_BYTES {
        return Err(TerminalBridgeError::Protocol(format!(
            "wire command frame exceeds {WIRE_MAX_RAW_FRAME_BYTES} bytes ({raw_len})"
        )));
    }
    let mut raw = Vec::with_capacity(raw_len);
    raw.push(WIRE_PROTOCOL_VERSION);
    raw.push(WIRE_FRAME_COMMAND);
    raw.extend_from_slice(&seq.to_be_bytes());
    raw.extend_from_slice(payload_json);
    let crc = crc16_ccitt_false(&raw);
    raw.extend_from_slice(&crc.to_be_bytes());

    let mut framed = cobs_encode(&raw);
    framed.push(0x00);
    Ok(framed)
}

/// Decodes one COBS-encoded Wire Protocol v1 frame (excluding trailing `0x00`), verifying version and CRC-16.
pub fn decode_wire_frame(encoded: &[u8]) -> Result<WireFrame, TerminalBridgeError> {
    let raw = cobs_decode(encoded)?;
    if raw.len() < WIRE_MIN_RAW_FRAME_BYTES || raw.len() > WIRE_MAX_RAW_FRAME_BYTES {
        return Err(TerminalBridgeError::Protocol(format!(
            "invalid raw wire frame length: {}",
            raw.len()
        )));
    }
    let version = raw[0];
    if version != WIRE_PROTOCOL_VERSION {
        return Err(TerminalBridgeError::Protocol(format!(
            "unsupported wire protocol version: {version}"
        )));
    }
    let frame_type = raw[1];
    let seq = u16::from_be_bytes([raw[2], raw[3]]);
    let body_end = raw.len() - 2;
    let expected_crc = u16::from_be_bytes([raw[body_end], raw[body_end + 1]]);
    let actual_crc = crc16_ccitt_false(&raw[..body_end]);
    if expected_crc != actual_crc {
        return Err(TerminalBridgeError::Protocol(format!(
            "wire CRC-16 mismatch: expected 0x{expected_crc:04X}, got 0x{actual_crc:04X}"
        )));
    }
    Ok(WireFrame {
        version,
        frame_type,
        seq,
        payload: raw[4..body_end].to_vec(),
    })
}

// --- USB CDC Port Selection ---

/// Candidate macOS USB serial port discovered via IOKit or injected in tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbSerialCandidate {
    /// Device node path (e.g. `/dev/cu.usbmodem14101`).
    pub path: String,
    /// USB Vendor ID.
    pub vid: u16,
    /// USB Product ID.
    pub pid: u16,
    /// Optional USB product description string.
    pub product: Option<String>,
}

/// Strictly selects Espressif `VID 0x303A` `/dev/cu.*` ports and excludes `CP2102N` (`VID 0x10C4`),
/// Bluetooth serial ports, and `/dev/tty.*` dial-in nodes.
#[must_use]
pub fn select_usb_cdc_ports(candidates: &[UsbSerialCandidate]) -> Vec<&UsbSerialCandidate> {
    let mut selected: Vec<&UsbSerialCandidate> = candidates
        .iter()
        .filter(|c| {
            if c.vid != ESPRESSIF_USB_VID || c.vid == CP2102N_USB_VID {
                return false;
            }
            if !c.path.starts_with("/dev/cu.") {
                return false;
            }
            if c.path.to_ascii_lowercase().contains("bluetooth") {
                return false;
            }
            if c.product
                .as_deref()
                .is_some_and(|p| p.to_ascii_lowercase().contains("bluetooth"))
            {
                return false;
            }
            true
        })
        .collect();
    selected.sort_by(|a, b| a.path.cmp(&b.path));
    selected
}

// --- Deterministic Simulation Test Double ---

#[derive(Debug, Default)]
struct SimTerminalState {
    disconnected: bool,
    fail_foley_once: Option<TerminalBridgeError>,
    total_attempts: usize,
    commands: Vec<TerminalCommand>,
}

/// Deterministic in-memory [`TerminalBridgeClient`] for unit and simulation tests.
#[derive(Debug, Clone, Default)]
pub struct SimPrintTerminalBridge {
    state: Arc<Mutex<SimTerminalState>>,
}

impl SimPrintTerminalBridge {
    /// Creates an empty, connected simulated bridge.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Simulates `owo-hw-broker` / OwO Terminal being offline or disconnected.
    pub fn set_disconnected(&self, disconnected: bool) {
        if let Ok(mut guard) = self.state.lock() {
            guard.disconnected = disconnected;
        }
    }

    /// Injects a one-shot error on the next `PlayFoley` command.
    pub fn fail_foley_once(&self, err: TerminalBridgeError) {
        if let Ok(mut guard) = self.state.lock() {
            guard.fail_foley_once = Some(err);
        }
    }

    /// Total number of attempted `send` calls (including failed ones).
    #[must_use]
    pub fn total_attempts(&self) -> usize {
        self.state.lock().map(|g| g.total_attempts).unwrap_or(0)
    }

    /// All accepted commands in order.
    #[must_use]
    pub fn commands(&self) -> Vec<TerminalCommand> {
        self.state
            .lock()
            .map(|g| g.commands.clone())
            .unwrap_or_default()
    }
}

impl TerminalBridgeClient for SimPrintTerminalBridge {
    fn send(&self, command: &TerminalCommand) -> Result<(), TerminalBridgeError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| TerminalBridgeError::Protocol("sim lock poisoned".to_owned()))?;
        guard.total_attempts += 1;
        if guard.disconnected {
            return Err(TerminalBridgeError::Disconnected(
                "simulated disconnect".to_owned(),
            ));
        }
        if matches!(command, TerminalCommand::PlayFoley { .. })
            && let Some(err) = guard.fail_foley_once.take()
        {
            return Err(err);
        }
        guard.commands.push(command.clone());
        Ok(())
    }
}
