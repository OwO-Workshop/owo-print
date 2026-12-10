// SPDX-License-Identifier: Apache-2.0

//! `owo-printd` Service RPC v1 handler: dispatches the 37 `owo_print_*` tools.
//!
//! Read tools run directly. Physical and build-plate gate tools enforce
//! `~/.config/owo/mcp-policy.toml` (default-open `allow` with full hardware/network safety
//! invariants, or opt-in `prompt-user` Micro-Approval Cards resolved by a human in
//! [`crate::approve`], or `deny` / `read-only` / `off`).
//!
//! File arguments are confined: inputs must be regular non-symlink files inside the home
//! root or a configured `[slicer].allowed_input_roots` directory, slice outputs land only in
//! the private `slices/` dir and never overwrite.

mod actions;
mod args;
mod files;
mod helpers;

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use owo_print_core::{
    ApprovalQueue, CredentialStore, FleetConfig, GcodeFilter, GcodeState, LanIpValidator,
    LightMode, MAX_APPROVAL_TTL_SECS, MAX_CONFIG_TOML_BYTES, PrinterBackend, PrinterCommand,
    PrinterId, PrinterProfile, PrinterTelemetry, TempCaps, system_unix_ms,
};
use owo_print_slicer::{SlicerBackend, inspect_3mf};
use serde_json::{Value, json};

use crate::approval_store::FileApprovalQueue;
use crate::camera::CameraWorkers;
use crate::catalog;
use crate::ipc::{
    HealthResult, HealthStatus, IpcError, PeerCredentials, PingResult, SERVICE_RPC_SEMVER,
    SERVICE_RPC_VERSION, ServiceDescribeResult, ServiceHandler, ToolCallParams, ToolCallResult,
    ToolContent,
};
use crate::job_store::AsyncJobStore;
use crate::paths::{Paths, SERVICE_NAME};
use crate::policy::{PolicyConfig, ToolDecision};
use crate::secure_fs::read_private_file;
use crate::ui_tools::{ThermalSample, alert_banners, push_thermal_sample, scrub_ipv4, status_pill};

pub use args::utc_rfc3339;
pub(crate) use args::{PrinterArgs, StartArgs, parse, telemetry_age_ms, without_thumbnail_bytes};
pub(crate) use helpers::{
    action, artifact_name, copy_hashed, gcode_heater_targets, hex, named_file, unique_stem,
};
pub use helpers::{backend_for_profile, first_report, runtime};

use args::{
    ApprovalArgs, GcodeArgs, GetJobArgs, InspectArgs, LightArg, LightArgs, NoArgs, SpeedArgs,
    ValidateIdArgs, ValidateIpArgs, to_json,
};

/// Returned by live tools for a printer with no registered backend.
pub const BACKEND_NOT_CONNECTED: &str = "no live backend for this printer (unsupported backend kind or setup failed; see owo-printd log)";

/// Snapshots older than this are pruned before a new one is written.
pub const SNAPSHOT_RETENTION: Duration = Duration::from_secs(600);

/// Staged upload copies older than this belong to expired cards and are pruned; the 60 s
/// margin keeps a copy whose card is being approved right at its TTL.
const UPLOAD_RETENTION: Duration = Duration::from_secs(MAX_APPROVAL_TTL_SECS + 60);

/// How long a snapshot may take to open the camera and get the first frame.
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(10);

/// Longest accepted `.gcode.3mf` file name; bounds a name that lands on disk, in a card
/// summary, and on the printer.
const MAX_ARTIFACT_NAME_BYTES: usize = 128;

/// Upper bound on one `list_files` call (FTPS connect, login and listing).
const LIST_FILES_TIMEOUT: Duration = Duration::from_secs(30);

/// Upper bound on entries returned by `owo_print_list_slices` so responses stay well under the
/// 1 MiB Service RPC frame cap.
const MAX_LISTED_SLICES: usize = 256;

/// A tool's JSON payload, or the message `call` returns as an `isError` result.
type ToolResult = Result<Value, String>;

/// Loads `print.toml` as a [`FleetConfig`] and re-validates every printer IP through
/// [`LanGuard::strict`]. Missing means no printers; any other failure also yields no printers
/// plus a degraded-health reason.
///
/// The reason is generic on purpose: TOML errors quote source lines, which could echo a
/// secret someone wrongly put in the file.
#[must_use]
pub fn load_fleet(path: &Path) -> (FleetConfig, Option<String>) {
    match read_private_file(path, MAX_CONFIG_TOML_BYTES as u64) {
        Ok(None) => (FleetConfig::default(), None),
        Ok(Some(raw)) => match FleetConfig::from_toml(&raw) {
            Ok(fleet) => (fleet, None),
            Err(_) => (
                FleetConfig::default(),
                Some("print.toml failed FleetConfig validation; no printers loaded".to_owned()),
            ),
        },
        Err(err) => (
            FleetConfig::default(),
            Some(format!("print.toml unreadable ({err}); no printers loaded")),
        ),
    }
}

/// Shared state behind every connection of one `owo-printd` process.
pub struct PrintService {
    /// Printer profiles from `print.toml`; empty when it is missing or invalid.
    pub fleet: FleetConfig,
    /// Hot-reloaded `~/.config/owo/mcp-policy.toml` permissions policy (default-open `Allow`).
    pub policy: PolicyConfig,
    /// Set when `print.toml` failed to load; reported by `health` as degraded.
    pub config_error: Option<String>,
    /// One backend per printer. MQTT connects lazily on the first telemetry read or approved
    /// dispatch; FTPS opens per call; the camera runs in [`Self::cameras`].
    pub backends: BTreeMap<PrinterId, Arc<dyn PrinterBackend>>,
    /// Last live call per printer; read by [`Self::disconnect_idle`].
    last_used: Mutex<BTreeMap<PrinterId, Instant>>,
    /// Bounded thermal history ring buffer per configured printer, exposed by `owo_print_get_status`.
    thermal_history: Mutex<BTreeMap<PrinterId, VecDeque<ThermalSample>>>,
    /// Where physical tools stage their cards; the only effect a physical tool has.
    pub approvals: Arc<dyn ApprovalQueue>,
    /// Local slicer CLI; `None` disables `slice_model`.
    pub slicer: Option<Arc<dyn SlicerBackend>>,
    /// Built from human-managed config only, never from tool arguments.
    pub gcode_filter: GcodeFilter,
    /// Root every input file argument must resolve inside.
    pub home: PathBuf,
    /// Path to `~/.config/owo/print.toml` for `owo_print_fleet_*` fallback tools.
    pub print_config_path: PathBuf,
    /// Private `0700` dir for camera stills, pruned past [`SNAPSHOT_RETENTION`].
    pub snapshot_dir: PathBuf,
    /// Private `0700` dir every slice output must land in.
    pub slices_dir: PathBuf,
    /// Private `0700` dir holding the frozen copy each staged upload will send.
    pub upload_dir: PathBuf,
    /// Private `0700` dir holding ephemeral `0600` `ArtifactRef` files for `owod.sock`.
    pub artifacts_dir: PathBuf,
    /// `queue.json`, whose plate gate the plate watch and `owo_print_get_status` advance.
    pub queue_file: PathBuf,
    /// Bounded, TTL-evicted store of async `slice_model` / `cad_to_plate` jobs.
    pub jobs: Arc<AsyncJobStore>,
    /// Credential store registered with backends (used by `owo_print_fleet_test`).
    credentials: Option<Arc<dyn CredentialStore>>,
    /// Largest camera frame written to disk; bigger frames fail the call.
    pub max_snapshot_bytes: usize,
    /// Per-printer camera workers every snapshot reads from.
    cameras: CameraWorkers,
    /// Held for the length of a slice so only one slicer process runs at a time.
    slice_lock: Mutex<()>,
    /// Held while an approved card dispatches, so dispatches never interleave.
    pub(crate) dispatch_lock: Mutex<()>,
    /// Printers an approved start took the plate on: `None` while dispatching, then when the
    /// dispatch succeeded, until the plate watch sees the plate change. No plate-clear card is
    /// staged for them meanwhile ([`crate::queue_tools::START_REPORT_GRACE`]). Inserted under
    /// the `queue.json` lock; in-process only, so approval and staging must both run in
    /// `owo-printd`.
    starts_in_flight: Mutex<BTreeMap<PrinterId, Option<Instant>>>,
    /// Process start, for `health` uptime.
    started: Instant,
}

impl PrintService {
    /// Service with no backends, no slicer, a strict G-code filter, the persistent
    /// `approvals_dir` card store, and the approval TTL and snapshot cap from `fleet`.
    #[must_use]
    pub fn new(fleet: FleetConfig, paths: &Paths) -> Self {
        let approvals: Arc<dyn ApprovalQueue> = Arc::new(FileApprovalQueue::new(
            paths.approvals_dir(),
            fleet.safety.approval_ttl_secs,
        ));
        Self::new_with_approvals(fleet, paths, approvals)
    }

    /// Service wired to an explicit [`ApprovalQueue`] (e.g. [`crate::approval_store::OwodApprovalQueue`]).
    #[must_use]
    pub fn new_with_approvals(
        fleet: FleetConfig,
        paths: &Paths,
        approvals: Arc<dyn ApprovalQueue>,
    ) -> Self {
        let policy = PolicyConfig::load(
            &paths.mcp_policy(),
            fleet.safety.require_approval_for_physical_actions,
        );
        Self {
            approvals,
            max_snapshot_bytes: usize::try_from(fleet.daemon.camera_frame_max_bytes)
                .unwrap_or(usize::MAX),
            cameras: CameraWorkers::default(),
            fleet,
            policy,
            config_error: None,
            backends: BTreeMap::new(),
            last_used: Mutex::new(BTreeMap::new()),
            thermal_history: Mutex::new(BTreeMap::new()),
            slicer: None,
            gcode_filter: GcodeFilter::strict(),
            home: paths.home.clone(),
            print_config_path: paths.print_config(),
            snapshot_dir: paths.snapshot_dir(),
            slices_dir: paths.slices_dir(),
            upload_dir: paths.upload_dir(),
            artifacts_dir: paths.artifacts_dir(),
            queue_file: paths.queue_file(),
            jobs: Arc::new(AsyncJobStore::default()),
            credentials: None,
            slice_lock: Mutex::new(()),
            dispatch_lock: Mutex::new(()),
            starts_in_flight: Mutex::new(BTreeMap::new()),
            started: Instant::now(),
        }
    }

    /// Returns `true` when either `print.toml` or `mcp-policy.toml` failed validation/security checks.
    #[must_use]
    pub fn is_degraded(&self) -> bool {
        self.config_error.is_some() || self.policy.policy_error().is_some()
    }

    /// Returns `true` when any printer has a `Printing` plate or active telemetry
    /// (`Running`, `Prepare`, `Pause`).
    #[must_use]
    pub fn has_active_print(&self) -> bool {
        if self
            .printing_plates()
            .is_ok_and(|plates| !plates.is_empty())
        {
            return true;
        }
        self.backends.values().any(|backend| {
            backend
                .telemetry_receiver()
                .borrow()
                .as_ref()
                .is_some_and(|t| {
                    matches!(
                        t.gcode_state,
                        GcodeState::Running | GcodeState::Prepare | GcodeState::Pause
                    )
                })
        })
    }

    /// Carries over live backends (for printers whose connection parameters did not change),
    /// in-flight starts, and thermal history from `prev` so hot-reloading `print.toml` never
    /// disrupts active prints.
    pub(crate) fn carry_over_live_state_from(&mut self, prev: &Self) {
        self.started = prev.started;
        self.jobs = Arc::clone(&prev.jobs);
        self.credentials.clone_from(&prev.credentials);
        for next_profile in &self.fleet.printers {
            let unchanged = prev.fleet.printers.iter().find(|p| {
                p.id == next_profile.id
                    && p.lan_ip == next_profile.lan_ip
                    && p.mqtt_port == next_profile.mqtt_port
                    && p.ftps_port == next_profile.ftps_port
                    && p.serial == next_profile.serial
                    && p.keychain_account == next_profile.keychain_account
                    && p.backend == next_profile.backend
                    && p.model == next_profile.model
                    && p.tls_cert_sha256 == next_profile.tls_cert_sha256
            });
            if unchanged.is_some()
                && let Some(backend) = prev.backends.get(&next_profile.id)
            {
                self.backends
                    .insert(next_profile.id.clone(), Arc::clone(backend));
            }
        }
        if let (Ok(prev_in_flight), Ok(mut next_in_flight)) =
            (prev.starts_in_flight.lock(), self.starts_in_flight.lock())
        {
            for (id, at) in prev_in_flight.iter() {
                if self.fleet.printers.iter().any(|p| &p.id == id) {
                    next_in_flight.insert(id.clone(), *at);
                }
            }
        }
        if let (Ok(prev_hist), Ok(mut next_hist)) =
            (prev.thermal_history.lock(), self.thermal_history.lock())
        {
            for (id, samples) in prev_hist.iter() {
                if self.fleet.printers.iter().any(|p| &p.id == id) {
                    next_hist.insert(id.clone(), samples.clone());
                }
            }
        }
    }

    /// Process uptime in whole seconds since this `PrintService` was constructed.
    #[must_use]
    pub fn uptime_secs(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    /// Registers a lazy backend for every printer ([`backend_for_profile`]) that does not
    /// already have a preserved backend, reading secrets from `credentials` only when a
    /// connection is made.
    ///
    /// Returns one message per printer left without a backend; messages never carry secrets.
    pub fn register_backends(&mut self, credentials: Arc<dyn CredentialStore>) -> Vec<String> {
        self.credentials = Some(Arc::clone(&credentials));
        let mut skipped = Vec::new();
        for profile in &self.fleet.printers {
            if self.backends.contains_key(&profile.id) {
                continue;
            }
            match backend_for_profile(profile, Arc::clone(&credentials)) {
                Ok(backend) => {
                    self.backends.insert(profile.id.clone(), backend);
                }
                Err(err) => skipped.push(format!("printer '{}': no backend: {err}", profile.id)),
            }
        }
        skipped
    }

    /// Disconnects every printer whose last live call is at least `idle` old, except those
    /// with a `Printing` plate, and returns how many it disconnected. A failed disconnect is
    /// logged and the printer still counts as idle.
    ///
    /// Fails, disconnecting nothing, when `queue.json` is unreadable: a printing printer
    /// can't be told apart then.
    pub fn disconnect_idle(&self, idle: Duration) -> Result<usize, String> {
        // Explicit rather than relying on the watch's stamps, which a 1-4 s idle timeout outruns.
        let printing = self.printing_plates()?;
        let stale: Vec<PrinterId> = {
            let mut used = self
                .last_used
                .lock()
                .map_err(|_| "last-use lock poisoned".to_owned())?;
            let stale = used
                .iter()
                .filter(|(id, at)| at.elapsed() >= idle && !printing.contains(id))
                .map(|(id, _)| id.clone())
                .collect::<Vec<_>>();
            for id in &stale {
                used.remove(id);
            }
            stale
        };
        let rt = runtime()?;
        for id in &stale {
            if let Some(backend) = self.backends.get(id)
                && let Err(err) = rt.block_on(backend.disconnect())
            {
                crate::logging::warn("print::reaper", "idle_disconnect", format!("{id}: {err}"));
            }
        }
        Ok(stale.len())
    }

    /// Runs one tool; every failure becomes an `isError` result, never an RPC error.
    #[must_use]
    pub fn call(&self, name: &str, arguments: Value) -> ToolCallResult {
        let result = self
            .dispatch(name, arguments)
            .and_then(|value| serde_json::to_string_pretty(&value).map_err(|err| err.to_string()));
        match result {
            Ok(text) => ToolCallResult {
                content: vec![ToolContent::text(text)],
                is_error: false,
            },
            Err(err) => ToolCallResult {
                content: vec![ToolContent::text(err)],
                is_error: true,
            },
        }
    }

    /// Parses `arguments` for tool `name` and runs it; unknown tools and bad arguments error.
    fn dispatch(&self, name: &str, arguments: Value) -> ToolResult {
        if let ToolDecision::Deny(reason) = self.policy.decide(name) {
            return Err(format!("policy denied '{name}': {reason}"));
        }
        match name {
            "owo_print_list_printers" => {
                parse::<NoArgs>(arguments)?;
                Ok(self.list_printers())
            }
            "owo_print_get_status" => {
                let profile = self.printer(&parse::<PrinterArgs>(arguments)?.printer_id)?;
                let telemetry = self.telemetry(profile)?;
                self.observe_plate(&profile.id, &telemetry);
                let history = self.record_thermal_sample(&profile.id, &telemetry);
                let mut status = to_json(&telemetry)?;
                if let Some(alerts) = status.get_mut("hms_alerts").and_then(Value::as_array_mut) {
                    for alert in alerts {
                        if let Some(msg) = alert.get("message").and_then(Value::as_str) {
                            alert["message"] = json!(scrub_ipv4(msg));
                        }
                    }
                }
                status["telemetry_age_ms"] = json!(telemetry_age_ms(Some(&telemetry)));
                status["status_pill"] = json!(status_pill(Some(&telemetry)));
                status["alert_banners"] = json!(alert_banners(&telemetry));
                status["thermal_history"] = json!(history);
                Ok(status)
            }
            "owo_print_get_ams_vortek" => {
                let profile = self.printer(&parse::<PrinterArgs>(arguments)?.printer_id)?;
                let t = self.telemetry(profile)?;
                Ok(json!({
                    "printer_id": profile.id,
                    "active_extruder": t.active_extruder,
                    "ams_units": t.ams_units,
                    "vt_tray": t.vt_tray,
                    "vortek": t.vortek,
                }))
            }
            "owo_print_get_camera_snapshot" => {
                let profile = self.printer(&parse::<PrinterArgs>(arguments)?.printer_id)?;
                Ok(self.capture_snapshot(profile)?.1)
            }
            "owo_print_get_camera_frame" => self.get_camera_frame(parse(arguments)?),
            "owo_print_get_plate_preview" => self.get_plate_preview(parse(arguments)?),
            "owo_print_list_approvals" => {
                parse::<NoArgs>(arguments)?;
                self.list_approvals()
            }
            "owo_print_list_files" => {
                let profile = self.printer(&parse::<PrinterArgs>(arguments)?.printer_id)?;
                let backend = Arc::clone(self.backend(profile)?);
                let files = runtime()?.block_on(async move {
                    match tokio::time::timeout(LIST_FILES_TIMEOUT, backend.list_files()).await {
                        Ok(listed) => listed.map_err(|err| err.to_string()),
                        Err(_) => Err("timed out listing printer files".to_owned()),
                    }
                })?;
                Ok(json!({ "printer_id": profile.id, "files": files }))
            }
            "owo_print_list_slices" => {
                parse::<NoArgs>(arguments)?;
                self.list_slices()
            }
            "owo_print_slice_model" => self.slice_model(parse(arguments)?),
            "owo_print_get_job" => self.get_job(&parse::<GetJobArgs>(arguments)?),
            "owo_print_probe_slicer" => {
                parse::<NoArgs>(arguments)?;
                let probe = self.slicer()?.probe().map_err(|err| err.to_string())?;
                to_json(&probe)
            }
            "owo_print_inspect_model" => {
                let path = self.input_file("path", &parse::<InspectArgs>(arguments)?.path)?;
                let info = self
                    .slicer()?
                    .inspect_model(&path)
                    .map_err(|err| err.to_string())?;
                to_json(&info)
            }
            "owo_print_cad_to_plate" => self.cad_to_plate(arguments),
            "owo_print_inspect_3mf" => {
                let path = self.input_file("path", &parse::<InspectArgs>(arguments)?.path)?;
                let manifest = inspect_3mf(&path).map_err(|err| err.to_string())?;
                to_json(&without_thumbnail_bytes(manifest))
            }
            "owo_print_get_approval" => self.get_approval(&parse::<ApprovalArgs>(arguments)?),
            "owo_print_upload_and_start_print" => {
                let args: StartArgs = parse(arguments)?;
                let profile = self.printer(&args.printer_id)?;
                // Ad-hoc starts need a ready plate; queued jobs start via owo_print_queue_start_next.
                self.plate_gate(&profile.id, |q, p| q.may_start(p, None))?;
                self.upload_and_start(args)
            }
            "owo_print_pause_print" | "owo_print_resume_print" | "owo_print_stop_print" => {
                self.job_control(name, arguments)
            }
            "owo_print_set_temps" => self.set_temps(parse(arguments)?),
            "owo_print_set_chamber_light" => {
                let args: LightArgs = parse(arguments)?;
                let profile = self.printer(&args.printer_id)?;
                let mode = if args.mode == LightArg::On {
                    LightMode::On
                } else {
                    LightMode::Off
                };
                let summary = format!("Turn chamber light {} on {}", mode.as_str(), profile.id);
                let cmd = PrinterCommand::SetLight {
                    node: "chamber_light".to_owned(),
                    mode,
                };
                self.execute_or_stage(action(name, profile, vec![cmd], summary, false), false)
            }
            "owo_print_set_speed_profile" => {
                let args: SpeedArgs = parse(arguments)?;
                let profile = self.printer(&args.printer_id)?;
                let summary = format!("Set speed profile {:?} on {}", args.profile, profile.id);
                let cmd = PrinterCommand::SetSpeedProfile(args.profile);
                self.execute_or_stage(action(name, profile, vec![cmd], summary, false), false)
            }
            name if name.starts_with("owo_print_queue_") => self.queue_tool(name, arguments),
            "owo_print_send_gcode" => {
                let args: GcodeArgs = parse(arguments)?;
                let profile = self.printer(&args.printer_id)?;
                let lines = self
                    .gcode_filter
                    .validate_lines(&args.lines, &TempCaps::for_model(&profile.model))
                    .map_err(|err| err.to_string())?;
                let summary = format!(
                    "Send {} G-code line(s) to {}:\n{}",
                    lines.len(),
                    profile.id,
                    lines.join("\n")
                );
                let commands = lines
                    .into_iter()
                    .map(|gcode| PrinterCommand::SendGcodeLine {
                        gcode,
                        allow_while_running: false,
                    })
                    .collect();
                self.execute_or_stage(action(name, profile, commands, summary, true), false)
            }
            "owo_print_version" => {
                parse::<NoArgs>(arguments)?;
                Ok(json!({
                    "service": SERVICE_NAME,
                    "version": env!("CARGO_PKG_VERSION"),
                    "pid": std::process::id(),
                    "protocol_semver": owo_ctl::PROTOCOL_VERSION_STR,
                    "min_protocol_semver": owo_ctl::MIN_PROTOCOL_VERSION_STR,
                    "negotiated_semver": Value::Null,
                    "service_rpc_version": SERVICE_RPC_VERSION,
                    "service_rpc_semver": SERVICE_RPC_SEMVER,
                }))
            }
            "owo_print_health" => {
                parse::<NoArgs>(arguments)?;
                let status = if self.is_degraded() {
                    "degraded"
                } else {
                    "healthy"
                };
                Ok(json!({
                    "status": status,
                    "service": SERVICE_NAME,
                    "version": env!("CARGO_PKG_VERSION"),
                    "uptime_secs": self.uptime_secs(),
                    "printers": self.fleet.printers.len(),
                    "backends_connected": self.backends.len(),
                    "slicer_available": self.slicer.is_some(),
                    "config_error": self.config_error,
                    "policy_error": self.policy.policy_error(),
                    "negotiated_semver": Value::Null,
                }))
            }
            "owo_print_fleet_list" => {
                parse::<NoArgs>(arguments)?;
                self.run_fleet_action(&["list".to_owned()])
            }
            "owo_print_fleet_set_default" => {
                let args: PrinterArgs = parse(arguments)?;
                self.run_fleet_action(&["set-default".to_owned(), args.printer_id])
            }
            "owo_print_fleet_test" => {
                let args: PrinterArgs = parse(arguments)?;
                self.run_fleet_action(&["test".to_owned(), args.printer_id])
            }
            "owo_print_validate_ip" => {
                let args: ValidateIpArgs = parse(arguments)?;
                Ok(match LanIpValidator::parse(&args.ip) {
                    Ok(ip) => json!({ "valid": true, "ip": ip.to_string() }),
                    Err(err) => json!({ "valid": false, "error": err.to_string() }),
                })
            }
            "owo_print_validate_id" => {
                let args: ValidateIdArgs = parse(arguments)?;
                Ok(match PrinterId::parse(&args.printer_id) {
                    Ok(id) => json!({ "valid": true, "printer_id": id.as_str() }),
                    Err(err) => json!({ "valid": false, "error": err.to_string() }),
                })
            }
            other => Err(format!("unknown tool: {other}")),
        }
    }

    /// Looks up a fleet profile; errors on an invalid or unknown printer id.
    pub(crate) fn printer(&self, raw_id: &str) -> Result<&PrinterProfile, String> {
        let id = PrinterId::parse(raw_id).map_err(|err| err.to_string())?;
        self.fleet
            .printers
            .iter()
            .find(|p| p.id == id)
            .ok_or_else(|| format!("unknown printer_id '{id}'"))
    }

    /// Live backend for `profile`; errors with [`BACKEND_NOT_CONNECTED`] when there is none.
    pub(super) fn backend(
        &self,
        profile: &PrinterProfile,
    ) -> Result<&Arc<dyn PrinterBackend>, String> {
        self.backends
            .get(&profile.id)
            .ok_or_else(|| BACKEND_NOT_CONNECTED.to_owned())
    }

    /// Last telemetry the backend has seen; `None` without a backend or before the first report.
    pub(crate) fn latest_telemetry(&self, id: &PrinterId) -> Option<PrinterTelemetry> {
        self.backends
            .get(id)
            .and_then(|b| b.telemetry_receiver().borrow().clone())
    }

    /// Stamps `id` as used now, so the idle reaper disconnects it only after it goes quiet.
    /// Call on every path that may (re)connect a printer.
    pub(crate) fn mark_used(&self, id: &PrinterId) -> Result<(), String> {
        self.last_used
            .lock()
            .map_err(|_| "last-use lock poisoned".to_owned())?
            .insert(id.clone(), Instant::now());
        Ok(())
    }

    /// [`Self::starts_in_flight`]. A poisoned lock still yields the map: an error here would
    /// strand a printer in it or let a plate-clear through.
    pub(crate) fn in_flight(&self) -> MutexGuard<'_, BTreeMap<PrinterId, Option<Instant>>> {
        self.starts_in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Appends a bounded thermal sample for `id` and returns the current sparkline buffer.
    pub(crate) fn record_thermal_sample(
        &self,
        id: &PrinterId,
        telemetry: &PrinterTelemetry,
    ) -> Vec<ThermalSample> {
        let sample = ThermalSample::from_telemetry(telemetry, system_unix_ms());
        let mut map = self
            .thermal_history
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let ring = map.entry(id.clone()).or_default();
        push_thermal_sample(ring, sample);
        ring.iter().cloned().collect()
    }

    /// Connects the printer if needed and returns its telemetry, waiting for the first report.
    ///
    /// Connect plus wait are bounded by `[daemon].connect_timeout_ms`; the call stamps the
    /// printer as used so the idle reaper can later disconnect it.
    pub(crate) fn telemetry(&self, profile: &PrinterProfile) -> Result<PrinterTelemetry, String> {
        let backend = Arc::clone(self.backend(profile)?);
        self.mark_used(&profile.id)?;
        let limit = Duration::from_millis(self.fleet.daemon.connect_timeout_ms);
        first_report(backend.as_ref(), &profile.id, limit)
    }

    /// Sends `pushall` and waits for a report stamped after it, so a quiet printer's stale
    /// telemetry is refreshed.
    ///
    /// Send plus wait are bounded by `[daemon].connect_timeout_ms`, and the printer is stamped as
    /// used so the idle reaper leaves it connected. Errors when the send fails, the channel
    /// closes, or no fresh report arrives in time.
    pub(crate) fn refresh_telemetry(&self, profile: &PrinterProfile) -> Result<(), String> {
        let backend = Arc::clone(self.backend(profile)?);
        self.mark_used(&profile.id)?;
        let limit = Duration::from_millis(self.fleet.daemon.connect_timeout_ms);
        runtime()?.block_on(async move {
            let refresh = async {
                let mut rx = backend.telemetry_receiver();
                let sent = Instant::now();
                backend
                    .send_command(PrinterCommand::PushAll)
                    .await
                    .map_err(|err| err.to_string())?;
                rx.wait_for(|t| {
                    t.as_ref()
                        .and_then(|t| t.received_at)
                        .is_some_and(|at| at >= sent)
                })
                .await
                .map(|_| ())
                .map_err(|_| "telemetry channel closed".to_owned())
            };
            // The send is inside the bound too: a full MQTT request queue would block it.
            tokio::time::timeout(limit, refresh).await.map_err(|_| {
                format!(
                    "no report from '{}' within {} ms of pushall",
                    profile.id,
                    limit.as_millis()
                )
            })?
        })
    }

    /// Every fleet profile with its default flag, backend kind, whether a backend is registered,
    /// and the last cached `gcode_state` (no connect).
    fn list_printers(&self) -> Value {
        let printers: Vec<Value> = self
            .fleet
            .printers
            .iter()
            .map(|p| {
                json!({
                    "id": p.id,
                    "name": p.name,
                    "model": p.model,
                    "serial": p.serial,
                    "lan_ip": p.lan_ip,
                    "backend": p.backend,
                    "default": self.fleet.default_printer.as_ref() == Some(&p.id),
                    "backend_registered": self.backends.contains_key(&p.id),
                    "gcode_state": self.latest_telemetry(&p.id).map(|t| t.gcode_state),
                })
            })
            .collect();
        json!({ "printers": printers })
    }
}

impl ServiceHandler for PrintService {
    fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, IpcError> {
        Ok(PingResult {
            ok: true,
            service: SERVICE_NAME.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            pid: std::process::id(),
        })
    }

    fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, IpcError> {
        Ok(HealthResult {
            status: if self.is_degraded() {
                HealthStatus::Degraded
            } else {
                HealthStatus::Ok
            },
            service: SERVICE_NAME.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            uptime_secs: self.started.elapsed().as_secs(),
            details: json!({
                "printers": self.fleet.printers.len(),
                "backends_connected": self.backends.len(),
                "slicer_available": self.slicer.is_some(),
                "config_error": self.config_error,
                "policy_error": self.policy.policy_error(),
            }),
        })
    }

    fn describe(&self, _peer: &PeerCredentials) -> Result<ServiceDescribeResult, IpcError> {
        Ok(ServiceDescribeResult {
            service: SERVICE_NAME.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol_version: SERVICE_RPC_VERSION,
            protocol_semver: Some(SERVICE_RPC_SEMVER.to_owned()),
            tools: catalog::tools(),
        })
    }

    fn call_tool(
        &self,
        _peer: &PeerCredentials,
        params: ToolCallParams,
    ) -> Result<ToolCallResult, IpcError> {
        Ok(self.call(&params.name, params.arguments))
    }
}
