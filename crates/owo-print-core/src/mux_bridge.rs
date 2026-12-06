// SPDX-License-Identifier: Apache-2.0

//! Opt-in, fail-closed `OwO Mux` External App Session status bridge (`[mux_bridge]`).
//!
//! Pure domain logic: config validation matching `.owo-spec/schemas/v1/print.schema.json`,
//! 4-state severity reducer (`Error > NeedsAttention > Running > Stopped`), privacy sanitizer,
//! deduplicator, debounce controller, and bounded exponential backoff. Transport over `AF_UNIX`
//! lives in `owo-print-cli`.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::domain::{GcodeState, HmsAlert, HmsSeverity, PrinterId, PrinterTelemetry};
use crate::error::PrintError;
use crate::queue::PlateReadiness;

/// Default home-relative path to `OwO Mux`'s `0600` `AF_UNIX` control socket.
pub const DEFAULT_MUX_SOCKET_PATH: &str = "~/Library/Application Support/owo/mux/control.sock";

/// Default `OwO Mux` Left Sidebar folder name for 3D printer sessions.
pub const DEFAULT_MUX_FOLDER: &str = "3D Print";

/// Default steady-state telemetry debounce window in milliseconds.
pub const DEFAULT_DEBOUNCE_MS: u64 = 250;

/// Default initial reconnect backoff in milliseconds.
pub const DEFAULT_RECONNECT_INITIAL_MS: u64 = 1_000;

/// Default maximum reconnect backoff ceiling in milliseconds.
pub const DEFAULT_RECONNECT_MAX_MS: u64 = 30_000;

/// Maximum character length for sidebar titles and subtitles.
const MAX_SIDEBAR_TEXT_CHARS: usize = 96;

/// Nozzle/bed target temperature threshold (C) considered actively heating when idle.
const ACTIVE_HEATING_THRESHOLD_C: f32 = 35.0;

/// Sidebar session granularity for `[mux_bridge].mode`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MuxBridgeMode {
    /// One External App Session per configured printer (`surface = "print/<printer_id>"`).
    #[default]
    PerPrinter,
    /// One aggregate fleet session (`surface = "print"`, highest severity wins).
    Fleet,
}

/// `[mux_bridge]` table in `~/.config/owo/print.toml`.
///
/// Fail-closed default: `enabled = false` spawns zero threads/tasks and performs zero probes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MuxBridgeConfig {
    /// Must be explicitly `true` to enable the `OwO Mux` bridge.
    pub enabled: bool,
    /// Sidebar session granularity (`per_printer` or `fleet`).
    pub mode: MuxBridgeMode,
    /// Left Sidebar folder display name (`1..=64` non-control, non-blank characters).
    pub folder: String,
    /// Steady-state telemetry coalesce window (`0..=10_000` ms); `Error`/`NeedsAttention` bypass.
    pub debounce_ms: u64,
    /// Initial exponential backoff when `OwO Mux` is absent or disconnects (`100..=60_000` ms).
    pub reconnect_initial_ms: u64,
    /// Maximum exponential backoff ceiling (`100..=300_000` ms, `>= reconnect_initial_ms`).
    pub reconnect_max_ms: u64,
    /// Optional explicit absolute (`/...`) or home-relative (`~/...`) `OwO Mux` control socket.
    pub socket_path: Option<String>,
}

impl Default for MuxBridgeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: MuxBridgeMode::PerPrinter,
            folder: DEFAULT_MUX_FOLDER.to_owned(),
            debounce_ms: DEFAULT_DEBOUNCE_MS,
            reconnect_initial_ms: DEFAULT_RECONNECT_INITIAL_MS,
            reconnect_max_ms: DEFAULT_RECONNECT_MAX_MS,
            socket_path: None,
        }
    }
}

impl MuxBridgeConfig {
    /// Returns the configured socket path or [`DEFAULT_MUX_SOCKET_PATH`].
    #[must_use]
    pub fn effective_socket_path(&self) -> &str {
        self.socket_path
            .as_deref()
            .unwrap_or(DEFAULT_MUX_SOCKET_PATH)
    }

    /// Enforces every `.owo-spec/schemas/v1/print.schema.json` bound on `[mux_bridge]`.
    pub fn validate(&self) -> Result<(), PrintError> {
        let folder_len = self.folder.chars().count();
        if folder_len == 0
            || folder_len > 64
            || self.folder.trim().is_empty()
            || self
                .folder
                .chars()
                .any(|c| (c as u32) <= 0x1F || (c as u32) == 0x7F)
        {
            return Err(PrintError::ConfigError(
                "mux_bridge.folder must be 1..=64 non-control, non-blank characters".to_owned(),
            ));
        }
        if self.debounce_ms > 10_000 {
            return Err(PrintError::ConfigError(format!(
                "mux_bridge.debounce_ms must be 0..=10000 (got {})",
                self.debounce_ms
            )));
        }
        if !(100..=60_000).contains(&self.reconnect_initial_ms) {
            return Err(PrintError::ConfigError(format!(
                "mux_bridge.reconnect_initial_ms must be 100..=60000 (got {})",
                self.reconnect_initial_ms
            )));
        }
        if !(100..=300_000).contains(&self.reconnect_max_ms) {
            return Err(PrintError::ConfigError(format!(
                "mux_bridge.reconnect_max_ms must be 100..=300000 (got {})",
                self.reconnect_max_ms
            )));
        }
        if self.reconnect_max_ms < self.reconnect_initial_ms {
            return Err(PrintError::ConfigError(format!(
                "mux_bridge.reconnect_max_ms ({}) must be >= reconnect_initial_ms ({})",
                self.reconnect_max_ms, self.reconnect_initial_ms
            )));
        }
        if let Some(ref raw) = self.socket_path {
            validate_socket_path_schema(raw)?;
        }
        Ok(())
    }
}

/// Validates `[mux_bridge].socket_path` against `print.schema.json` lexical rules.
fn validate_socket_path_schema(raw: &str) -> Result<(), PrintError> {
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
            "mux_bridge.socket_path must be an absolute or ~/... path (1..=512 bytes) without '..', '//', control chars, or trailing slash/space".to_owned(),
        ));
    }
    Ok(())
}

/// Suite-wide 4-state `OwO Mux` Left Sidebar attention vocabulary, ordered by severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MuxSessionStatus {
    /// Dimmed: idle/offline with no pending approval, clear-plate gate, or fault.
    Stopped = 0,
    /// Green: actively printing or heating cleanly.
    Running = 1,
    /// Breathing yellow: pending Micro-Approval Card, `AwaitingPlateClear`, or filament swap.
    NeedsAttention = 2,
    /// Breathing red: HMS fault, thermal error, spaghetti detection, or LAN disconnect.
    Error = 3,
}

impl MuxSessionStatus {
    /// Canonical `OwO Mux` wire status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Running => "running",
            Self::NeedsAttention => "needs_attention",
            Self::Error => "error",
        }
    }

    /// High-priority transitions (`Error`, `NeedsAttention`) bypass steady-state debounce.
    #[must_use]
    pub const fn bypasses_debounce(self) -> bool {
        matches!(self, Self::Error | Self::NeedsAttention)
    }
}

/// Pure per-printer state snapshot fed into [`reduce_printer_status`] / [`MuxBridgeController`].
#[derive(Debug, Clone, PartialEq)]
pub struct PrinterBridgeInput {
    /// Configured printer ID (used for `surface = "print/<id>"` and deterministic ordering).
    pub printer_id: PrinterId,
    /// Human display label (sanitized before any sidebar emission).
    pub display_name: String,
    /// Latest normalized printer telemetry, if connected/available.
    pub telemetry: Option<PrinterTelemetry>,
    /// True when the LAN backend is known to be disconnected during an active session.
    pub lan_disconnected: bool,
    /// Count of unexpired `Pending` Micro-Approval Cards targeting this printer.
    pub pending_approvals: usize,
    /// Current build-plate gate state from `queue.json`.
    pub plate_readiness: PlateReadiness,
}

/// Reduced sidebar status and sanitized subtitle for one session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxSessionUpdate {
    /// Highest-severity 4-state status.
    pub status: MuxSessionStatus,
    /// Bounded, privacy-sanitized sidebar subtitle.
    pub subtitle: String,
}

/// Strips control characters, ANSI escapes, IPv4 literals, and filesystem paths from sidebar text.
#[must_use]
pub fn sanitize_sidebar_text(raw: &str) -> String {
    let stripped = strip_ansi_and_controls(raw);
    let mut kept = Vec::new();
    for token in stripped.split_whitespace() {
        let trimmed = token.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '[' | ']'));
        if is_ipv4_literal(trimmed) || is_path_like(trimmed) {
            continue;
        }
        kept.push(token);
    }
    let joined = kept.join(" ");
    joined.chars().take(MAX_SIDEBAR_TEXT_CHARS).collect()
}

/// Strips ANSI CSI sequences (`ESC [ ... final`) and all control characters.
fn strip_ansi_and_controls(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if chars.peek() == Some(&'[') {
                let _ = chars.next();
                for seq in chars.by_ref() {
                    if ('@'..='~').contains(&seq) {
                        break;
                    }
                }
            }
            continue;
        }
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

/// True when `token` is an IPv4 literal (with optional `:port`).
fn is_ipv4_literal(token: &str) -> bool {
    let host = token.split(':').next().unwrap_or(token);
    host.parse::<Ipv4Addr>().is_ok()
}

/// True when `token` resembles a Unix/home/Windows filesystem path.
fn is_path_like(token: &str) -> bool {
    token.contains('/') || token.contains('\\')
}

/// Formats `minutes` as compact ETA (`"1h12m"`, `"45m"`, `"2h"`).
fn format_eta(minutes: u32) -> String {
    let hours = minutes / 60;
    let mins = minutes % 60;
    match (hours, mins) {
        (0, m) => format!("{m}m"),
        (h, 0) => format!("{h}h"),
        (h, m) => format!("{h}h{m:02}m"),
    }
}

/// Classifies an HMS alert list into a specific error label, if any fatal/serious fault is active.
fn classify_hms_error(alerts: &[HmsAlert]) -> Option<&'static str> {
    let mut has_hms_fault = false;
    for alert in alerts {
        if let Some(ref msg) = alert.message {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("thermal") || lower.contains("runaway") || lower.contains("heater") {
                return Some("Thermal error");
            }
            if lower.contains("spaghetti") {
                return Some("Spaghetti detected");
            }
        }
        if matches!(alert.severity, HmsSeverity::Fatal | HmsSeverity::Serious) {
            has_hms_fault = true;
        }
    }
    has_hms_fault.then_some("HMS fault")
}

/// True when HMS alerts indicate a filament swap, runout, or AMS reload pause.
fn is_filament_swap_pause(alerts: &[HmsAlert]) -> bool {
    alerts.iter().any(|alert| {
        alert.message.as_ref().is_some_and(|msg| {
            let lower = msg.to_ascii_lowercase();
            lower.contains("filament")
                || lower.contains("ams")
                || lower.contains("runout")
                || lower.contains("spool")
                || lower.contains("reload")
        })
    })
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

/// Sanitizes a printer display label, falling back to `printer_id` if nothing remains.
fn safe_label(input: &PrinterBridgeInput) -> String {
    let clean = sanitize_sidebar_text(&input.display_name);
    if clean.is_empty() {
        input.printer_id.as_str().to_owned()
    } else {
        clean
    }
}

/// Pure reducer mapping one printer's state to its highest-severity 4-state sidebar update.
///
/// Precedence: `Error` > `NeedsAttention` > `Running` > `Stopped`.
#[must_use]
pub fn reduce_printer_status(input: &PrinterBridgeInput) -> MuxSessionUpdate {
    let label = safe_label(input);

    // 1. Error (breathing red)
    if input.lan_disconnected {
        return MuxSessionUpdate {
            status: MuxSessionStatus::Error,
            subtitle: sanitize_sidebar_text(&format!("{label} · LAN disconnected")),
        };
    }
    if let Some(ref telemetry) = input.telemetry {
        if let Some(reason) = classify_hms_error(&telemetry.hms_alerts) {
            return MuxSessionUpdate {
                status: MuxSessionStatus::Error,
                subtitle: sanitize_sidebar_text(&format!("{label} · {reason}")),
            };
        }
        if telemetry.gcode_state == GcodeState::Failed {
            return MuxSessionUpdate {
                status: MuxSessionStatus::Error,
                subtitle: sanitize_sidebar_text(&format!("{label} · Print failed")),
            };
        }
    }

    // 2. NeedsAttention (breathing yellow)
    if input.pending_approvals > 0 {
        return MuxSessionUpdate {
            status: MuxSessionStatus::NeedsAttention,
            subtitle: sanitize_sidebar_text(&format!("{label} · Approval pending")),
        };
    }
    if matches!(
        input.plate_readiness,
        PlateReadiness::AwaitingPlateClear { .. }
    ) {
        return MuxSessionUpdate {
            status: MuxSessionStatus::NeedsAttention,
            subtitle: sanitize_sidebar_text(&format!("{label} · Clear build plate")),
        };
    }
    if let Some(ref telemetry) = input.telemetry
        && telemetry.gcode_state == GcodeState::Pause
    {
        let reason = if is_filament_swap_pause(&telemetry.hms_alerts) {
            "Filament swap"
        } else {
            "Paused"
        };
        return MuxSessionUpdate {
            status: MuxSessionStatus::NeedsAttention,
            subtitle: sanitize_sidebar_text(&format!("{label} · {reason}")),
        };
    }

    // 3. Running (green)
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
        let detail = if active_job {
            match (telemetry.print_percent, telemetry.remaining_minutes) {
                (Some(pct), Some(mins)) => format!("{pct}% · {}", format_eta(mins)),
                (Some(pct), None) => format!("{pct}%"),
                (None, _) if telemetry.gcode_state == GcodeState::Prepare => "Preparing".to_owned(),
                (None, _) if is_actively_heating(telemetry) => "Heating".to_owned(),
                (None, _) => "Printing".to_owned(),
            }
        } else {
            "Heating".to_owned()
        };
        return MuxSessionUpdate {
            status: MuxSessionStatus::Running,
            subtitle: sanitize_sidebar_text(&format!("{label} · {detail}")),
        };
    }

    // 4. Stopped (dimmed)
    MuxSessionUpdate {
        status: MuxSessionStatus::Stopped,
        subtitle: sanitize_sidebar_text(&format!("{label} · Idle")),
    }
}

/// Pure reducer aggregating a fleet of printers into one sidebar update (highest severity wins).
#[must_use]
pub fn reduce_fleet_status(inputs: &[PrinterBridgeInput]) -> MuxSessionUpdate {
    let mut best: Option<(&PrinterId, MuxSessionUpdate)> = None;
    for input in inputs {
        let candidate = reduce_printer_status(input);
        let replace = match best {
            None => true,
            Some((best_id, ref best_update)) => {
                candidate.status > best_update.status
                    || (candidate.status == best_update.status && &input.printer_id < best_id)
            }
        };
        if replace {
            best = Some((&input.printer_id, candidate));
        }
    }
    best.map(|(_, update)| update)
        .unwrap_or_else(|| MuxSessionUpdate {
            status: MuxSessionStatus::Stopped,
            subtitle: "Fleet · Idle".to_owned(),
        })
}

/// Parameters sent to `OwO Mux` `register_external_app_session`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxSessionRegistration {
    /// Sidebar row title (sanitized).
    pub title: String,
    /// Headless `owo-control` click target (`"print"` or `"print/<printer_id>"`).
    pub surface: String,
    /// Sidebar folder grouping (from `[mux_bridge].folder`).
    pub folder: String,
}

/// Errors returned by a [`MuxSessionClient`] transport.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MuxBridgeError {
    /// `OwO Mux` control socket is absent, refused, or disconnected.
    #[error("owo-mux control socket unavailable: {0}")]
    Disconnected(String),
    /// `OwO Mux` rejected the cached `session_id` (e.g. after an `OwO Mux` restart).
    #[error("owo-mux session not found")]
    SessionNotFound,
    /// Protocol or validation failure on the wire.
    #[error("owo-mux protocol error: {0}")]
    Protocol(String),
}

/// Transport seam for registering and updating `OwO Mux` External App Sessions.
pub trait MuxSessionClient: Send + Sync {
    /// Registers (or idempotently upserts) an External App Session targeting `req.surface`.
    fn register_app(&self, req: &MuxSessionRegistration) -> Result<u64, MuxBridgeError>;

    /// Updates a registered session's 4-state status and subtitle.
    fn set_status(
        &self,
        session_id: u64,
        status: MuxSessionStatus,
        subtitle: &str,
    ) -> Result<(), MuxBridgeError>;
}

/// Per-target cached registration and last emitted state.
#[derive(Debug, Clone)]
struct SessionSlot {
    session_id: Option<u64>,
    last_sent: Option<MuxSessionUpdate>,
    last_sent_at: Option<Instant>,
}

impl SessionSlot {
    fn new() -> Self {
        Self {
            session_id: None,
            last_sent: None,
            last_sent_at: None,
        }
    }
}

/// Stateful controller managing registration, deduplication, debouncing, and reconnect backoff.
pub struct MuxBridgeController<C: MuxSessionClient> {
    config: MuxBridgeConfig,
    client: C,
    slots: BTreeMap<String, SessionSlot>,
    backoff_ms: u64,
    next_retry_at: Option<Instant>,
}

impl<C: MuxSessionClient> MuxBridgeController<C> {
    /// Builds a controller from a validated [`MuxBridgeConfig`] and transport client.
    #[must_use]
    pub fn new(config: MuxBridgeConfig, client: C) -> Self {
        let initial = config.reconnect_initial_ms;
        Self {
            config,
            client,
            slots: BTreeMap::new(),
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

    /// Synchronizes current printer snapshots to `OwO Mux` at monotonic timestamp `now`.
    ///
    /// When `config.enabled == false`, performs zero probes and zero RPC calls.
    /// Never panics; returns the last transport error message if backoff was triggered.
    pub fn sync(&mut self, inputs: &[PrinterBridgeInput], now: Instant) -> Option<String> {
        if !self.config.enabled {
            return None;
        }
        if self.retry_delay(now).is_some() {
            return None;
        }

        let targets = self.build_targets(inputs);
        let mut last_err = None;
        for (key, reg, update) in targets {
            if let Err(err) = self.sync_one(&key, &reg, &update, now) {
                self.record_disconnect(now);
                last_err = Some(err.to_string());
                break;
            }
        }
        last_err
    }

    /// Computes `(slot_key, registration, update)` tuples according to `config.mode`.
    fn build_targets(
        &self,
        inputs: &[PrinterBridgeInput],
    ) -> Vec<(String, MuxSessionRegistration, MuxSessionUpdate)> {
        match self.config.mode {
            MuxBridgeMode::PerPrinter => inputs
                .iter()
                .map(|input| {
                    let key = input.printer_id.as_str().to_owned();
                    let reg = MuxSessionRegistration {
                        title: safe_label(input),
                        surface: format!("print/{}", input.printer_id),
                        folder: self.config.folder.clone(),
                    };
                    let update = reduce_printer_status(input);
                    (key, reg, update)
                })
                .collect(),
            MuxBridgeMode::Fleet => {
                let reg = MuxSessionRegistration {
                    title: "OwO Print".to_owned(),
                    surface: "print".to_owned(),
                    folder: self.config.folder.clone(),
                };
                let update = reduce_fleet_status(inputs);
                vec![("fleet".to_owned(), reg, update)]
            }
        }
    }

    /// Syncs a single session slot with dedup, debounce, and idempotent re-registration on restart.
    fn sync_one(
        &mut self,
        key: &str,
        reg: &MuxSessionRegistration,
        update: &MuxSessionUpdate,
        now: Instant,
    ) -> Result<(), MuxBridgeError> {
        let debounce = Duration::from_millis(self.config.debounce_ms);
        let slot = self
            .slots
            .entry(key.to_owned())
            .or_insert_with(SessionSlot::new);

        if slot.session_id.is_some() {
            if slot.last_sent.as_ref() == Some(update) {
                return Ok(());
            }
            if !update.status.bypasses_debounce()
                && let Some(prev_at) = slot.last_sent_at
                && now.saturating_duration_since(prev_at) < debounce
            {
                return Ok(());
            }
        }

        let session_id = match slot.session_id {
            Some(id) => id,
            None => {
                let id = self.client.register_app(reg)?;
                slot.session_id = Some(id);
                id
            }
        };

        match self
            .client
            .set_status(session_id, update.status, &update.subtitle)
        {
            Ok(()) => {
                slot.last_sent = Some(update.clone());
                slot.last_sent_at = Some(now);
                self.reset_backoff();
                Ok(())
            }
            Err(MuxBridgeError::SessionNotFound) => {
                // OwO Mux restarted: invalidate every cached slot so idle siblings also re-register.
                self.invalidate_all_slots();
                let fresh_id = self.client.register_app(reg)?;
                self.client
                    .set_status(fresh_id, update.status, &update.subtitle)?;
                let slot = self
                    .slots
                    .entry(key.to_owned())
                    .or_insert_with(SessionSlot::new);
                slot.session_id = Some(fresh_id);
                slot.last_sent = Some(update.clone());
                slot.last_sent_at = Some(now);
                self.reset_backoff();
                Ok(())
            }
            Err(err) => {
                slot.session_id = None;
                slot.last_sent = None;
                Err(err)
            }
        }
    }

    /// Clears cached `session_id` and `last_sent` on every tracked slot after restart/disconnect.
    fn invalidate_all_slots(&mut self) {
        for slot in self.slots.values_mut() {
            slot.session_id = None;
            slot.last_sent = None;
        }
    }

    /// Schedules the next retry using bounded exponential backoff (`reconnect_initial_ms..=reconnect_max_ms`).
    fn record_disconnect(&mut self, now: Instant) {
        self.invalidate_all_slots();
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

    /// Resets exponential backoff after a successful RPC round-trip.
    fn reset_backoff(&mut self) {
        self.backoff_ms = self.config.reconnect_initial_ms;
        self.next_retry_at = None;
    }
}

/// Recorded `set_status` call captured by [`SimMuxBridgeClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimStatusCall {
    pub session_id: u64,
    pub status: MuxSessionStatus,
    pub subtitle: String,
}

#[derive(Debug, Default)]
struct SimState {
    next_id: u64,
    disconnected: bool,
    fail_next_status: Option<MuxBridgeError>,
    total_attempts: usize,
    register_calls: Vec<MuxSessionRegistration>,
    status_calls: Vec<SimStatusCall>,
}

/// Deterministic in-memory [`MuxSessionClient`] for unit and simulation tests.
#[derive(Debug, Clone, Default)]
pub struct SimMuxBridgeClient {
    state: Arc<Mutex<SimState>>,
}

impl SimMuxBridgeClient {
    /// Creates an empty, connected simulated client.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Simulates `OwO Mux` being offline or disconnected.
    pub fn set_disconnected(&self, disconnected: bool) {
        if let Ok(mut guard) = self.state.lock() {
            guard.disconnected = disconnected;
        }
    }

    /// Injects a one-shot error on the next `set_status` call (e.g. `SessionNotFound`).
    pub fn fail_next_status(&self, err: MuxBridgeError) {
        if let Ok(mut guard) = self.state.lock() {
            guard.fail_next_status = Some(err);
        }
    }

    /// Total number of attempted RPC calls (including failed ones).
    #[must_use]
    pub fn total_attempts(&self) -> usize {
        self.state.lock().map(|g| g.total_attempts).unwrap_or(0)
    }

    /// All successful `register_app` requests in order.
    #[must_use]
    pub fn register_calls(&self) -> Vec<MuxSessionRegistration> {
        self.state
            .lock()
            .map(|g| g.register_calls.clone())
            .unwrap_or_default()
    }

    /// All successful `set_status` calls in order.
    #[must_use]
    pub fn status_calls(&self) -> Vec<SimStatusCall> {
        self.state
            .lock()
            .map(|g| g.status_calls.clone())
            .unwrap_or_default()
    }
}

impl MuxSessionClient for SimMuxBridgeClient {
    fn register_app(&self, req: &MuxSessionRegistration) -> Result<u64, MuxBridgeError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| MuxBridgeError::Protocol("sim lock poisoned".to_owned()))?;
        guard.total_attempts += 1;
        if guard.disconnected {
            return Err(MuxBridgeError::Disconnected(
                "simulated disconnect".to_owned(),
            ));
        }
        guard.next_id += 1;
        let id = guard.next_id;
        guard.register_calls.push(req.clone());
        Ok(id)
    }

    fn set_status(
        &self,
        session_id: u64,
        status: MuxSessionStatus,
        subtitle: &str,
    ) -> Result<(), MuxBridgeError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| MuxBridgeError::Protocol("sim lock poisoned".to_owned()))?;
        guard.total_attempts += 1;
        if guard.disconnected {
            return Err(MuxBridgeError::Disconnected(
                "simulated disconnect".to_owned(),
            ));
        }
        if let Some(err) = guard.fail_next_status.take() {
            return Err(err);
        }
        guard.status_calls.push(SimStatusCall {
            session_id,
            status,
            subtitle: subtitle.to_owned(),
        });
        Ok(())
    }
}
