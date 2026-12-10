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

use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::num::NonZeroU32;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError};
use std::time::{Duration, Instant, UNIX_EPOCH};

use owo_print_bambu::{BambuLanBackend, MoonrakerBackend};
use owo_print_core::{
    AmsMapping, AmsSlotRef, ApprovalId, ApprovalQueue, CameraFrameFormat, CameraSnapshotRef,
    CredentialStore, FleetConfig, GcodeFilter, GcodeState, LanIpValidator, LightMode,
    MAX_APPROVAL_TTL_SECS, MAX_CONFIG_TOML_BYTES, PrintError, PrintQueue, PrinterBackend,
    PrinterBackendKind, PrinterCommand, PrinterId, PrinterModel, PrinterProfile, PrinterTelemetry,
    ProjectFileRequest, SpeedProfile, StagedAction, StagedUpload, TempCaps, UploadTarget,
    system_unix_ms,
};
use owo_print_slicer::{
    BedType, MAX_ARCHIVE_FILE_BYTES, SlicePlateTarget, SliceRequest, SlicedArchiveManifest,
    SlicerBackend, check_presets, inspect_3mf,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::approval_store::FileApprovalQueue;
use crate::approve::needs_live_bed_frame;
use crate::camera::CameraWorkers;
use crate::catalog::{
    self, MAX_PATH_ARG_BYTES, MAX_PLATE_INDEX, MAX_SLICE_FILES, MAX_SLICE_TIMEOUT_SECS,
};
use crate::fleet_cmd::{self, FleetEnv};
use crate::ipc::{
    HealthResult, HealthStatus, IpcError, PeerCredentials, PingResult, SERVICE_RPC_SEMVER,
    SERVICE_RPC_VERSION, ServiceDescribeResult, ServiceHandler, ToolCallParams, ToolCallResult,
    ToolContent,
};
use crate::job_store::{AsyncJobStore, is_valid_async_job_id};
use crate::paths::{Paths, SERVICE_NAME, find_symlink_ancestor};
use crate::policy::{PolicyConfig, ToolDecision};
use crate::queue_store::QueueStore;
use crate::secure_fs::{ensure_private_dir, read_private_file, write_atomic_private};
use crate::ui_tools::{
    MAX_RPC_JPEG_BYTES, ThermalSample, alert_banners, base64, plate_preview, push_thermal_sample,
    redact_card_for_ui, remaining_ttl_secs, scrub_ipv4, status_pill, validate_jpeg_bounded,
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

/// Process-wide runtime that owns every backend's background tasks (MQTT event loops).
static RUNTIME: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();

/// Per-process counter that makes `unique_stem` collision-free within one millisecond.
static UNIQUE: AtomicU64 = AtomicU64::new(0);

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
                eprintln!("owo-printd: idle disconnect of '{id}' failed: {err}");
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
    fn backend(&self, profile: &PrinterProfile) -> Result<&Arc<dyn PrinterBackend>, String> {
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

    /// Validates an input file: syntactically safe, a regular non-symlink file, and
    /// canonically inside [`Self::home`] or a validated non-symlink directory in
    /// `[slicer].allowed_input_roots`. Returns the canonical path.
    pub(crate) fn input_file(&self, field: &str, raw: &str) -> Result<PathBuf, String> {
        let path = local_path(field, raw)?;
        let meta = fs::symlink_metadata(&path).map_err(|err| format!("{field}: {err}"))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!("{field} must be a regular file, not a symlink"));
        }
        let canonical = path
            .canonicalize()
            .map_err(|err| format!("{field}: {err}"))?;
        let home = self
            .home
            .canonicalize()
            .map_err(|err| format!("home directory: {err}"))?;
        if canonical.starts_with(&home) {
            return Ok(canonical);
        }
        for root in &self.fleet.slicer.allowed_input_roots {
            if let Some(canonical_root) = verified_allowed_root(root)
                && canonical.starts_with(&canonical_root)
            {
                return Ok(canonical);
            }
        }
        Err(format!(
            "{field} must be inside the home directory or a configured [slicer].allowed_input_roots directory"
        ))
    }

    /// Resolves a bare `slice_name` directly inside the private `slices/` dir (matching one of
    /// `extensions`, regular non-symlink file, canonical parent equals canonical `slices_dir`).
    fn slice_file(&self, field: &str, name: &str, extensions: &[&str]) -> Result<PathBuf, String> {
        if !extensions
            .iter()
            .any(|ext| named_file(field, name, ext).is_ok())
        {
            return Err(format!(
                "{field} must name a {} file using only [A-Za-z0-9._-] (max {MAX_ARTIFACT_NAME_BYTES} bytes)",
                extensions.join(" or ")
            ));
        }
        let dir_meta =
            fs::symlink_metadata(&self.slices_dir).map_err(|err| format!("{field}: {err}"))?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err("slices directory is not a regular directory".to_owned());
        }
        let slices = self
            .slices_dir
            .canonicalize()
            .map_err(|err| format!("slices directory: {err}"))?;
        let candidate = self.slices_dir.join(name);
        let meta = fs::symlink_metadata(&candidate).map_err(|err| format!("{field}: {err}"))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!("{field} must be a regular file, not a symlink"));
        }
        let canonical = candidate
            .canonicalize()
            .map_err(|err| format!("{field}: {err}"))?;
        if canonical.parent() != Some(slices.as_path()) {
            return Err(format!(
                "{field} must be directly inside the slices directory"
            ));
        }
        Ok(canonical)
    }

    /// Lists regular, non-symlink `.gcode.3mf` / `.gcode` files in `slices/`, newest first,
    /// returning bare names, byte sizes, and UTC timestamps with zero local filesystem paths.
    fn list_slices(&self) -> ToolResult {
        let dir_meta = match fs::symlink_metadata(&self.slices_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(json!({ "slices": [] }));
            }
            Err(err) => return Err(format!("slices directory: {err}")),
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err("slices directory is not a regular directory".to_owned());
        }
        let entries =
            fs::read_dir(&self.slices_dir).map_err(|err| format!("slices directory: {err}"))?;
        let mut items: Vec<(u64, String, u64)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if named_file("slice", &name, ".gcode.3mf").is_err()
                && named_file("slice", &name, ".gcode").is_err()
            {
                continue;
            }
            let modified_ms = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .and_then(|d| u64::try_from(d.as_millis()).ok())
                .unwrap_or(0);
            items.push((modified_ms, name, meta.len()));
        }
        items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        items.truncate(MAX_LISTED_SLICES);
        let slices: Vec<Value> = items
            .into_iter()
            .map(|(modified_ms, name, size_bytes)| {
                json!({
                    "name": name,
                    "size_bytes": size_bytes,
                    "modified_at": utc_rfc3339(modified_ms),
                })
            })
            .collect();
        Ok(json!({ "slices": slices }))
    }

    /// Resolves a slice destination: a bare `.gcode.3mf` name or a path directly inside the
    /// private `slices/` dir, which must not exist yet.
    pub(crate) fn slice_output(&self, raw: &str) -> Result<PathBuf, String> {
        ensure_private_dir(&self.slices_dir).map_err(|err| err.to_string())?;
        let name = if raw.contains('/') {
            let path = local_path("output_path", raw)?;
            let slices = self
                .slices_dir
                .canonicalize()
                .map_err(|err| err.to_string())?;
            let parent_ok = path
                .parent()
                .and_then(|p| p.canonicalize().ok())
                .is_some_and(|p| p == slices);
            let name = path.file_name().and_then(|n| n.to_str());
            match (parent_ok, name) {
                (true, Some(name)) => name.to_owned(),
                _ => {
                    return Err(format!(
                        "output_path must be a file name or a path directly inside {}",
                        self.slices_dir.display()
                    ));
                }
            }
        } else {
            raw.to_owned()
        };
        artifact_name("output_path", &name)?;
        let out = self.slices_dir.join(&name);
        match fs::symlink_metadata(&out) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(out),
            Ok(_) => Err(format!(
                "output_path '{name}' already exists; choose a new name"
            )),
            Err(err) => Err(err.to_string()),
        }
    }

    /// Writes the printer's latest camera frame (from its [`CameraWorkers`] worker) atomically
    /// as `0600` in the `0700` snapshot dir, pruning snapshots older than
    /// [`SNAPSHOT_RETENTION`] first. Returns the card's snapshot ref and the tool's JSON.
    ///
    /// Fails with no backend for the printer, the worker's error (cached during backoff), no
    /// frame within [`SNAPSHOT_TIMEOUT`], a frame over `max_snapshot_bytes`, or a write error.
    fn capture_snapshot(
        &self,
        profile: &PrinterProfile,
    ) -> Result<(CameraSnapshotRef, Value), String> {
        let backend = Arc::clone(self.backend(profile)?);
        let open = move || async move { backend.start_camera_stream().await };
        let frame = runtime()?.block_on(self.cameras.frame(&profile.id, open, SNAPSHOT_TIMEOUT))?;
        if frame.bytes.len() > self.max_snapshot_bytes {
            return Err(format!(
                "camera frame of {} bytes exceeds the {} byte snapshot cap",
                frame.bytes.len(),
                self.max_snapshot_bytes
            ));
        }
        let ext = match frame.format {
            CameraFrameFormat::Jpeg => "jpg",
            CameraFrameFormat::H264AnnexB => "h264",
            CameraFrameFormat::Rgba => "rgba",
        };
        ensure_private_dir(&self.snapshot_dir).map_err(|err| err.to_string())?;
        prune_older_than(&self.snapshot_dir, SNAPSHOT_RETENTION);
        let captured_at_unix_ms = system_unix_ms();
        let path = self
            .snapshot_dir
            .join(format!("{}-{}.{ext}", profile.id, unique_stem()));
        write_atomic_private(&path, &frame.bytes).map_err(|err| err.to_string())?;
        let sha256_hex = hex(&Sha256::digest(&frame.bytes));
        let meta = json!({
            "printer_id": profile.id,
            "path": path,
            "sha256": sha256_hex,
            "captured_at": utc_rfc3339(captured_at_unix_ms),
            "format": frame.format,
            "bytes": frame.bytes.len(),
            "width": frame.width,
            "height": frame.height,
        });
        Ok((
            CameraSnapshotRef {
                path,
                sha256_hex,
                captured_at_unix_ms,
                width: frame.width,
                height: frame.height,
            },
            meta,
        ))
    }

    /// The local slicer, or the error telling the user how to point at one.
    pub(crate) fn slicer(&self) -> Result<&Arc<dyn SlicerBackend>, String> {
        self.slicer.as_ref().ok_or_else(|| {
            "no local OrcaSlicer/BambuStudio CLI found (set OWO_PRINT_SLICER_BIN)".to_owned()
        })
    }

    /// Holds the one-slice-at-a-time lock; errors instead of queueing when it is taken.
    pub(crate) fn slice_guard(&self) -> Result<MutexGuard<'_, ()>, String> {
        match self.slice_lock.try_lock() {
            Ok(guard) => Ok(guard),
            Err(TryLockError::WouldBlock) => {
                Err("another slice is already running; retry when it finishes".to_owned())
            }
            Err(TryLockError::Poisoned(_)) => Err("slice lock poisoned".to_owned()),
        }
    }

    /// Slices confined inputs into a new file in `slices/` with the local slicer CLI.
    ///
    /// Errors when no slicer is configured, a list exceeds [`MAX_SLICE_FILES`], any path fails
    /// confinement, a preset fails the strict preset check, the output exists, or another slice
    /// holds the lock (no queueing).
    fn slice_model(&self, args: SliceArgs) -> ToolResult {
        let slicer = self.slicer()?;
        if args.input_models.len() > MAX_SLICE_FILES
            || args.settings_files.len() > MAX_SLICE_FILES
            || args.filament_files.len() > MAX_SLICE_FILES
            || args.filament_ids.len() > MAX_SLICE_FILES
        {
            return Err(format!("at most {MAX_SLICE_FILES} items per list"));
        }
        let all = |field, raw: &[String]| -> Result<Vec<PathBuf>, String> {
            raw.iter().map(|r| self.input_file(field, r)).collect()
        };
        let mut request = SliceRequest::new(
            all("input_models", &args.input_models)?,
            self.slice_output(&args.output_path)?,
        );
        if let Some(ref data_dir) = self.fleet.slicer.data_dir {
            request.data_dir = Some(verified_slicer_data_dir(data_dir)?);
        }
        if let Some(raw_bed) = args.bed_type.as_deref() {
            request.bed_type = Some(parse_bed_type(raw_bed)?);
        }
        request.orient = args.orient;
        request.arrange = args.arrange;
        if let Some(ensure_on_bed) = args.ensure_on_bed {
            request.ensure_on_bed = ensure_on_bed;
        }
        if let Some(allow_newer_file) = args.allow_newer_file {
            request.allow_newer_file = allow_newer_file;
        }
        if let Some(plate) = args.plate_target {
            request.plate_target = parse_plate_target(plate)?;
        }
        if !args.filament_ids.is_empty() {
            validate_filament_ids(&args.filament_ids)?;
            request.filament_ids = args.filament_ids;
        }
        if let Some(timeout_secs) = args.timeout {
            request.timeout = Some(parse_slice_timeout(timeout_secs)?);
        }
        // Held until the slice is done; the slicer reads these checked copies.
        let presets = check_presets(
            &all("settings_files", &args.settings_files)?,
            &all("filament_files", &args.filament_files)?,
            slicer.staging_root(),
        )
        .map_err(|err| err.to_string())?;
        request.settings_files.clone_from(&presets.settings_files);
        request.filament_files.clone_from(&presets.filament_files);
        let _one_slice = self.slice_guard()?;
        let output = slicer.slice(&request).map_err(|err| err.to_string())?;
        Ok(json!({
            "output_path": output.output_path,
            "duration_ms": output.duration_ms,
            "slicer_kind": output.slicer_kind,
            "manifest": without_thumbnail_bytes(output.manifest),
        }))
    }

    /// Looks up one async slice/CAD job by `job_id`.
    fn get_job(&self, args: &GetJobArgs) -> ToolResult {
        if !is_valid_async_job_id(&args.job_id) {
            return Err(format!("invalid job_id '{}'", args.job_id));
        }
        let record = self
            .jobs
            .get(&args.job_id)
            .ok_or_else(|| format!("unknown or expired job_id '{}'", args.job_id))?;
        to_json(&record)
    }

    /// Runs a `fleet_cmd` action (`list`, `set-default`, `test`) for `control.sock` parity.
    fn run_fleet_action(&self, args: &[String]) -> ToolResult {
        let credentials: Arc<dyn CredentialStore> = match &self.credentials {
            Some(creds) => Arc::clone(creds),
            None => Arc::new(UnavailableCredentials),
        };
        let mut no_prompt = || Err("access code prompt not available over Service RPC".to_owned());
        let env = FleetEnv {
            config: self.print_config_path.clone(),
            credentials,
            read_access_code: &mut no_prompt,
        };
        fleet_cmd::run(args, env).map(|text| json!({ "output": text }))
    }

    /// Status of one staged card; errors on a malformed or unknown id.
    fn get_approval(&self, args: &ApprovalArgs) -> ToolResult {
        let id = ApprovalId::parse(&args.approval_id).map_err(|err| err.to_string())?;
        let record = self
            .approvals
            .get(&id)
            .map_err(|err| err.to_string())?
            .ok_or_else(|| format!("unknown approval_id '{id}'"))?;
        let (camera_status, needs_check, _, _) = self.effective_camera_state(&record.action);
        Ok(json!({
            "approval_id": record.id,
            "status": record.status,
            "tool": record.action.tool,
            "printer_id": record.action.printer_id,
            "summary": scrub_ipv4(&record.action.summary),
            "danger": record.action.danger,
            "camera_status": camera_status,
            "requires_manual_plate_check": needs_check,
            "telemetry_age_ms": telemetry_age_ms(record.action.current_telemetry.as_ref()),
            "outcome": record.outcome.as_deref().map(scrub_ipv4),
            "staged_at": utc_rfc3339(record.staged_at_unix_ms),
            "expires_at": utc_rfc3339(record.expires_at_unix_ms),
            "expires_at_secs": record.expires_at_unix_ms / 1000,
            "remaining_secs": remaining_ttl_secs(&record, system_unix_ms()),
            "can_agent_self_approve": false,
        }))
    }

    /// Returns a validated base64 JPEG `data:` URL from either a live printer camera or a staged
    /// approval card's bed snapshot. Never returns local file paths, LAN IPs, or secrets.
    fn get_camera_frame(&self, args: CameraFrameArgs) -> ToolResult {
        match (args.printer_id.as_deref(), args.approval_id.as_deref()) {
            (Some(_), Some(_)) | (None, None) => {
                Err("provide exactly one of 'printer_id' or 'approval_id'".to_owned())
            }
            (Some(raw_printer), None) => {
                let profile = self.printer(raw_printer)?;
                let backend = Arc::clone(self.backend(profile)?);
                let open = move || async move { backend.start_camera_stream().await };
                let frame = runtime()?
                    .block_on(self.cameras.frame(&profile.id, open, SNAPSHOT_TIMEOUT))
                    .map_err(|err| scrub_ipv4(&err))?;
                if frame.format != CameraFrameFormat::Jpeg {
                    return Err(format!(
                        "camera produced {:?} frames, not JPEG; H2C/H2D/X1 RTSPS needs ffmpeg \
                         (`brew install ffmpeg`)",
                        frame.format
                    ));
                }
                let rpc_cap = self.max_snapshot_bytes.min(MAX_RPC_JPEG_BYTES);
                validate_jpeg_bounded(&frame.bytes, rpc_cap)?;
                let sha256_hex = hex(&Sha256::digest(&frame.bytes));
                let captured_at_unix_ms = system_unix_ms();
                Ok(json!({
                    "printer_id": profile.id,
                    "content_type": "image/jpeg",
                    "data_url": format!("data:image/jpeg;base64,{}", base64(&frame.bytes)),
                    "sha256": sha256_hex,
                    "bytes": frame.bytes.len(),
                    "width": frame.width,
                    "height": frame.height,
                    "captured_at": utc_rfc3339(captured_at_unix_ms),
                }))
            }
            (None, Some(raw_id)) => {
                let id = ApprovalId::parse(raw_id).map_err(|err| err.to_string())?;
                let record = self
                    .approvals
                    .get(&id)
                    .map_err(|err| err.to_string())?
                    .ok_or_else(|| format!("unknown approval_id '{id}'"))?;
                let snap = record
                    .action
                    .camera_snapshot
                    .as_ref()
                    .ok_or_else(|| format!("approval '{id}' has no staged bed snapshot"))?;
                let bytes = self
                    .read_staged_snapshot_jpeg(snap)
                    .map_err(|err| scrub_ipv4(&err))?;
                let rpc_cap = self.max_snapshot_bytes.min(MAX_RPC_JPEG_BYTES);
                validate_jpeg_bounded(&bytes, rpc_cap)?;
                Ok(json!({
                    "approval_id": record.id,
                    "printer_id": record.action.printer_id,
                    "content_type": "image/jpeg",
                    "data_url": format!("data:image/jpeg;base64,{}", base64(&bytes)),
                    "sha256": snap.sha256_hex,
                    "bytes": bytes.len(),
                    "width": snap.width,
                    "height": snap.height,
                    "captured_at": utc_rfc3339(snap.captured_at_unix_ms),
                }))
            }
        }
    }

    /// Builds a `.3mf` plate preview (inline PNG thumbnail `<= 512 KiB`, plate summary, and
    /// filament/nozzle mismatch warnings) for a staged approval card, a `slice_name` inside
    /// `slices/`, or a confined local `.3mf` path.
    fn get_plate_preview(&self, args: PlatePreviewArgs) -> ToolResult {
        match (
            args.approval_id.as_deref(),
            args.path.as_deref(),
            args.slice_name.as_deref(),
        ) {
            (Some(raw_id), None, None) => {
                let id = ApprovalId::parse(raw_id).map_err(|err| err.to_string())?;
                let record = self
                    .approvals
                    .get(&id)
                    .map_err(|err| err.to_string())?
                    .ok_or_else(|| format!("unknown approval_id '{id}'"))?;
                let upload = record
                    .action
                    .upload
                    .as_ref()
                    .ok_or_else(|| format!("approval '{id}' has no staged upload"))?;
                if !self.in_upload_dir(upload) {
                    return Err("staged upload is outside the private uploads dir".to_owned());
                }
                let manifest = inspect_3mf(&upload.local_path).map_err(|err| err.to_string())?;
                let plate_index = args.plate_index.or_else(|| {
                    record.action.commands.iter().find_map(|cmd| match cmd {
                        PrinterCommand::StartProjectFile(req) => Some(req.plate_index),
                        _ => None,
                    })
                });
                let telemetry = self
                    .latest_telemetry(&record.action.printer_id)
                    .or(record.action.current_telemetry);
                plate_preview(
                    &upload.target.remote_filename,
                    Some(&upload.sha256_hex),
                    plate_index,
                    &manifest,
                    telemetry.as_ref(),
                )
            }
            (None, Some(raw_path), None) | (None, None, Some(raw_path)) => {
                let path = if args.slice_name.is_some() {
                    self.slice_file("slice_name", raw_path, &[".gcode.3mf", ".3mf"])?
                } else {
                    self.input_file("path", raw_path)?
                };
                let file_name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default()
                    .to_owned();
                let manifest = inspect_3mf(&path).map_err(|err| err.to_string())?;
                let telemetry = match args.printer_id.as_deref() {
                    Some(raw_printer) => {
                        let profile = self.printer(raw_printer)?;
                        self.latest_telemetry(&profile.id)
                    }
                    None => None,
                };
                plate_preview(
                    &file_name,
                    None,
                    args.plate_index,
                    &manifest,
                    telemetry.as_ref(),
                )
            }
            _ => Err("provide exactly one of 'approval_id', 'path', or 'slice_name'".to_owned()),
        }
    }

    /// Lists all staged Micro-Approval Cards for `owo ui print`, redacting `printer.lan_ip` and
    /// `camera.snapshot.path`.
    fn list_approvals(&self) -> ToolResult {
        let mut payload = self.approval_cards()?;
        if let Some(cards) = payload.get_mut("approvals").and_then(Value::as_array_mut) {
            for card in cards {
                redact_card_for_ui(card);
            }
        }
        Ok(payload)
    }

    /// Freezes a private copy of the `.gcode.3mf` (a plain `.gcode` on a `klipper-moonraker`
    /// printer) and validates it into a [`StagedAction`] without staging or dispatching yet.
    ///
    /// The copy is deleted when validation rejects it; the source file is never touched.
    /// Checks no plate gate; callers do.
    pub(crate) fn prepare_upload_and_start(&self, args: StartArgs) -> Result<StagedAction, String> {
        let profile = self.printer(&args.printer_id)?;
        let klipper = profile.backend == PrinterBackendKind::KlipperMoonraker;
        let extension = if klipper { ".gcode" } else { ".gcode.3mf" };
        let source = match (args.file_path.as_deref(), args.slice_name.as_deref()) {
            (Some(raw_path), None) => self.input_file("file_path", raw_path)?,
            (None, Some(name)) => self.slice_file("slice_name", name, &[extension])?,
            _ => return Err("provide exactly one of 'file_path' or 'slice_name'".to_owned()),
        };
        let file_name = source
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        named_file("file_path", &file_name, extension)?;

        let mut staged = self.copy_for_upload(&source, &file_name)?;
        let validated = if klipper {
            klipper_start(profile, &staged.local_path, &file_name, &args)
                .map(|(req, summary)| (req, summary, None))
        } else {
            self.validate_upload(profile, &staged.local_path, &file_name, args)
        };
        let (request, summary, plate_summary_json) = match validated {
            Ok(ok) => ok,
            Err(err) => {
                if let Err(rm) = fs::remove_file(&staged.local_path) {
                    eprintln!("owo-printd: could not remove rejected upload copy: {rm}");
                }
                return Err(err);
            }
        };
        staged.plate_summary_json = plate_summary_json;
        let mut staged_action = action(
            "owo_print_upload_and_start_print",
            profile,
            vec![PrinterCommand::StartProjectFile(request)],
            summary,
            false,
        );
        staged_action.upload = Some(staged);
        Ok(staged_action)
    }

    /// Freezes a private copy of the `.gcode.3mf` (or `.gcode`), validates it, and executes
    /// directly under `Allow` or stages a Micro-Approval Card under `PromptUser`.
    pub(crate) fn upload_and_start(&self, args: StartArgs) -> ToolResult {
        let staged_action = self.prepare_upload_and_start(args)?;
        self.execute_or_stage(staged_action, true)
    }

    /// Copies `source` through one `O_NOFOLLOW` fd into a fresh `0600` file in the `0700`
    /// upload dir, hashing as it goes, so later edits to `source` cannot change what prints.
    fn copy_for_upload(&self, source: &Path, file_name: &str) -> Result<StagedUpload, String> {
        ensure_private_dir(&self.upload_dir).map_err(|err| err.to_string())?;
        // Older copies belong to cards past the longest TTL that nobody resolved.
        prune_older_than(&self.upload_dir, UPLOAD_RETENTION);
        let dest = self
            .upload_dir
            .join(format!("{}-{file_name}", unique_stem()));
        let copied = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&dest)
            .and_then(|mut out| {
                let done = copy_hashed(source, &mut out, MAX_ARCHIVE_FILE_BYTES)?;
                out.sync_all()?;
                Ok(done)
            });
        let (sha256_hex, size_bytes) = match copied {
            Ok(done) => done,
            Err(err) => {
                if let Err(rm) = fs::remove_file(&dest)
                    && rm.kind() != io::ErrorKind::NotFound
                {
                    eprintln!("owo-printd: could not remove partial upload copy: {rm}");
                }
                return Err(format!("file_path: {err}"));
            }
        };
        Ok(StagedUpload {
            local_path: dest,
            target: UploadTarget {
                remote_filename: file_name.to_owned(),
                remote_dir: None,
            },
            sha256_hex,
            size_bytes,
            plate_summary_json: None,
        })
    }

    /// Validates the staged copy and builds the start request and card summary.
    ///
    /// Checks the archive parses, the plate exists (default 1), plate heater targets fit the
    /// model's caps, and the AMS mapping fits the last telemetry (skipped with none). AMS
    /// defaults to on only when a mapping is given; bed leveling defaults on, timelapse off.
    fn validate_upload(
        &self,
        profile: &PrinterProfile,
        staged: &Path,
        original: &str,
        args: StartArgs,
    ) -> Result<(ProjectFileRequest, String, Option<String>), String> {
        let manifest = inspect_3mf(staged).map_err(|err| err.to_string())?;
        let plate_index = args.plate_index.unwrap_or(1);
        let plate = manifest
            .plates
            .iter()
            .find(|p| p.index == plate_index)
            .ok_or_else(|| format!("plate {plate_index} not found in the archive"))?;
        let caps = TempCaps::for_model(&profile.model);
        if let Some(t) = plate.gcode_nozzle_temp_c {
            caps.validate_nozzle(t.ceil())
                .map_err(|err| err.to_string())?;
        }
        if let Some(t) = plate.gcode_bed_temp_c {
            caps.validate_bed(t.ceil()).map_err(|err| err.to_string())?;
        }

        let ams_mapping = match args.ams_mapping {
            None => None,
            Some(slots) => {
                let refs: Vec<AmsSlotRef> = slots
                    .iter()
                    .map(|s| AmsSlotRef {
                        ams_id: s.ams_id,
                        slot_id: s.slot_id,
                    })
                    .collect();
                // AMS HT units (ams_id 128..) have no legacy flat index, so they go v2-only.
                if refs.iter().any(|r| r.to_legacy_index().is_none()) {
                    Some(AmsMapping::from_v2_only(refs))
                } else {
                    Some(AmsMapping::from_slot_refs(refs).map_err(|err| err.to_string())?)
                }
            }
        };
        if let (Some(mapping), Some(t)) = (&ams_mapping, self.latest_telemetry(&profile.id)) {
            mapping
                .validate(&t.ams_units, t.vt_tray.is_some())
                .map_err(|err| err.to_string())?;
        }

        let request = ProjectFileRequest {
            file: original.to_owned(),
            plate_index,
            use_ams: args.use_ams.unwrap_or(ams_mapping.is_some()),
            ams_mapping,
            bed_leveling: args.bed_leveling.unwrap_or(true),
            flow_calibration: false,
            vibration_calibration: false,
            layer_inspect: false,
            timelapse: args.timelapse.unwrap_or(false),
        };
        let summary = format!(
            "Upload {original} and start plate {plate_index} on {} ({})",
            profile.id,
            profile.model.as_str()
        );
        let plate_summary_json = without_thumbnail_bytes(manifest)
            .plates
            .into_iter()
            .find(|p| p.index == plate_index)
            .and_then(|p| serde_json::to_string(&p).ok());
        Ok((request, summary, plate_summary_json))
    }

    /// Stages one card for every heater target given, each bounded by the model's caps.
    ///
    /// `nozzle_index` 1 is only valid on dual-nozzle H2C/H2D. Errors when no target is given.
    fn set_temps(&self, args: TempArgs) -> ToolResult {
        let profile = self.printer(&args.printer_id)?;
        let caps = TempCaps::for_model(&profile.model);
        let max_nozzle_index = u8::from(matches!(
            profile.model,
            PrinterModel::H2C | PrinterModel::H2D
        ));
        let extruder_index = args.nozzle_index.unwrap_or(0);
        if extruder_index > max_nozzle_index {
            return Err(format!(
                "nozzle_index must be 0..={max_nozzle_index} on {}",
                profile.model.as_str()
            ));
        }
        let now = self.latest_telemetry(&profile.id);
        let current = |v: Option<f32>| v.map_or_else(|| "?".to_owned(), |c| format!("{c}"));
        let mut commands = Vec::new();
        let mut parts = Vec::new();
        if let Some(t) = args.nozzle_c {
            let target_c = caps.validate_nozzle(t).map_err(|err| err.to_string())?;
            let cur = now.as_ref().and_then(|n| {
                n.nozzles
                    .iter()
                    .find(|z| z.index == extruder_index)
                    .map(|z| z.temp_c)
            });
            parts.push(format!(
                "nozzle {extruder_index} {} -> {target_c} C",
                current(cur)
            ));
            commands.push(PrinterCommand::SetNozzleTemp {
                extruder_index,
                target_c,
            });
        }
        if let Some(t) = args.bed_c {
            let target_c = caps.validate_bed(t).map_err(|err| err.to_string())?;
            parts.push(format!(
                "bed {} -> {target_c} C",
                current(now.as_ref().and_then(|n| n.bed_temp_c))
            ));
            commands.push(PrinterCommand::SetBedTemp { target_c });
        }
        if let Some(t) = args.chamber_c {
            let target_c = caps.validate_chamber(t).map_err(|err| err.to_string())?;
            parts.push(format!(
                "chamber {} -> {target_c} C",
                current(now.as_ref().and_then(|n| n.chamber_temp_c))
            ));
            commands.push(PrinterCommand::SetChamberTemp { target_c });
        }
        if commands.is_empty() {
            return Err("set at least one of nozzle_c, bed_c, chamber_c".to_owned());
        }
        let summary = format!("Set temps on {}: {}", profile.id, parts.join(", "));
        self.execute_or_stage(
            action("owo_print_set_temps", profile, commands, summary, false),
            false,
        )
    }

    /// Dispatches or stages a pause, resume, or stop action. Stop is flagged as dangerous;
    /// resume carries a bed snapshot when staged (or when `[safety].require_live_bed_frame`).
    fn job_control(&self, tool: &str, arguments: Value) -> ToolResult {
        let (cmd, verb, danger, snapshot) = match tool {
            "owo_print_pause_print" => (PrinterCommand::Pause, "Pause", false, false),
            "owo_print_resume_print" => (PrinterCommand::Resume, "Resume", false, true),
            "owo_print_stop_print" => (PrinterCommand::Stop, "Stop (abort)", true, false),
            other => return Err(format!("unknown tool: {other}")),
        };
        let profile = self.printer(&parse::<PrinterArgs>(arguments)?.printer_id)?;
        if matches!(cmd, PrinterCommand::Resume) {
            self.plate_gate(&profile.id, PrintQueue::may_resume)?;
        }
        let summary = format!("{verb} the active print on {}", profile.id);
        self.execute_or_stage(action(tool, profile, vec![cmd], summary, danger), snapshot)
    }

    /// Removes the frozen upload copy (if any) belonging to `action`.
    pub(crate) fn discard_staged_upload(&self, action: &StagedAction) {
        if let Some(upload) = &action.upload
            && self.in_upload_dir(upload)
            && let Err(rm) = fs::remove_file(&upload.local_path)
            && rm.kind() != io::ErrorKind::NotFound
        {
            eprintln!("owo-printd: could not remove staged upload copy: {rm}");
        }
    }

    /// Enforces `self.policy.decide(&action.tool)`:
    /// - `Deny`: discards any staged upload copy and returns an error.
    /// - `PromptUser`: stages a Pillar 5 Micro-Approval Card (`can_agent_self_approve: false`).
    /// - `Allow`: validates all hardware/network invariants and dispatches directly.
    pub(crate) fn execute_or_stage(&self, action: StagedAction, with_snapshot: bool) -> ToolResult {
        match self.policy.decide(&action.tool) {
            ToolDecision::Deny(reason) => {
                self.discard_staged_upload(&action);
                Err(format!("policy denied '{}': {reason}", action.tool))
            }
            ToolDecision::PromptUser => self.stage(action, with_snapshot),
            ToolDecision::Allow => self.execute_direct_action(action, with_snapshot, true),
        }
    }

    /// Direct (`Allow`-mode) hardware dispatch preserving every non-negotiable invariant:
    /// Klipper support check, opt-in `require_live_bed_frame`, `LanGuard::strict()`,
    /// `TempCaps::for_model`, `GcodeFilter::strict()`, `O_NOFOLLOW` SHA-256 `snapshot_upload`,
    /// and `QueueStore` plate lock (`take_for_start_direct` when `take_plate` is `true`).
    pub(crate) fn execute_direct_action(
        &self,
        action: StagedAction,
        with_snapshot: bool,
        take_plate: bool,
    ) -> ToolResult {
        let profile = match self.printer(action.printer_id.as_str()) {
            Ok(p) => p,
            Err(err) => {
                self.discard_staged_upload(&action);
                return Err(err);
            }
        };
        if profile.backend == PrinterBackendKind::KlipperMoonraker
            && !action.commands.iter().all(MoonrakerBackend::supports)
        {
            self.discard_staged_upload(&action);
            return Err(format!(
                "{} is not supported on klipper-moonraker printers; nothing was dispatched",
                action.tool
            ));
        }
        if with_snapshot
            && self.fleet.safety.require_live_bed_frame
            && needs_live_bed_frame(&action)
            && let Err(err) = self.capture_snapshot(profile)
        {
            self.discard_staged_upload(&action);
            return Err(format!(
                "camera unavailable ({}) and [safety].require_live_bed_frame is true; nothing was dispatched",
                scrub_ipv4(&err)
            ));
        }
        let snapshot = match self.prepare_direct_dispatch(&action) {
            Ok(snap) => snap,
            Err(err) => {
                self.discard_staged_upload(&action);
                return Err(err);
            }
        };
        self.discard_staged_upload(&action);

        let starts = action
            .commands
            .iter()
            .any(|c| matches!(c, PrinterCommand::StartProjectFile(_)));
        let printer = action.printer_id.clone();

        if starts && take_plate {
            let lock = QueueStore::new(self.queue_file.clone()).lock()?;
            lock.update(|q| q.take_for_start_direct(&printer))
                .map_err(|err| format!("plate not taken, nothing sent: {err}"))?;
            self.in_flight().insert(printer.clone(), None);
            drop(lock);
        }

        let sent = self.dispatch_action(&action, snapshot);
        if starts {
            if sent.is_ok() {
                self.in_flight()
                    .insert(printer.clone(), Some(Instant::now()));
            } else {
                self.in_flight().remove(&printer);
            }
        }

        let outcome = sent.map_err(|err| {
            if starts {
                format!(
                    "{err}; the plate stays locked: once it is clear, run {}",
                    owo_print_core::PLATE_CLEAR_TOOL
                )
            } else {
                err
            }
        })?;

        Ok(json!({
            "status": "executed",
            "printer_id": action.printer_id.as_str(),
            "tool": action.tool,
            "outcome": scrub_ipv4(&outcome),
        }))
    }

    /// Adds the card context (bed snapshot when required, current telemetry) and stages
    /// `action`.
    ///
    /// Fails for an unknown printer, and stages nothing for a `klipper-moonraker` printer when
    /// the card carries a command [`MoonrakerBackend::supports`] rejects (any upload copy is
    /// deleted), so no card is approved only to fail at dispatch.
    ///
    /// A required snapshot that fails on a start or resume stages nothing under
    /// `[safety].require_live_bed_frame` (the start's frozen copy is deleted); otherwise the
    /// card is marked camera-unavailable and the human must confirm a manual build plate check
    /// before approving.
    pub(crate) fn stage(&self, mut action: StagedAction, with_snapshot: bool) -> ToolResult {
        let profile = self.printer(action.printer_id.as_str())?;
        if profile.backend == PrinterBackendKind::KlipperMoonraker
            && !action.commands.iter().all(MoonrakerBackend::supports)
        {
            if let Some(upload) = &action.upload
                && let Err(rm) = fs::remove_file(&upload.local_path)
            {
                eprintln!("owo-printd: could not remove refused upload copy: {rm}");
            }
            return Err(format!(
                "{} is not supported on klipper-moonraker printers; nothing was staged",
                action.tool
            ));
        }
        if with_snapshot {
            action.camera_required = true;
            let profile = self.printer(action.printer_id.as_str())?;
            match self.capture_snapshot(profile) {
                Ok((snapshot, _)) => action.camera_snapshot = Some(snapshot),
                Err(err) => {
                    eprintln!(
                        "owo-printd: camera unavailable for {}: {err}",
                        action.printer_id
                    );
                    if self.fleet.safety.require_live_bed_frame && needs_live_bed_frame(&action) {
                        if let Some(upload) = &action.upload
                            && let Err(rm) = fs::remove_file(&upload.local_path)
                        {
                            eprintln!("owo-printd: could not remove refused upload copy: {rm}");
                        }
                        return Err(format!(
                            "camera unavailable ({}) and [safety].require_live_bed_frame is \
                             true; nothing was staged",
                            scrub_ipv4(&err)
                        ));
                    }
                    action.camera_error = Some(scrub_ipv4(&err));
                }
            }
        }
        action.summary = scrub_ipv4(&action.summary);
        action.current_telemetry = self.latest_telemetry(&action.printer_id);
        let record = self
            .approvals
            .stage(action)
            .map_err(|err| err.to_string())?;
        Ok(json!({
            "status": "prompt_user_required",
            "approval_id": record.id,
            "can_agent_self_approve": false,
            "ui_surface": "print",
            "ui_command": "owo ui print",
            "summary": record.action.summary,
            "danger": record.action.danger,
            "camera_status": record.action.camera_status(),
            "expires_at": utc_rfc3339(record.expires_at_unix_ms),
            "expires_at_secs": record.expires_at_unix_ms / 1000,
            "remaining_secs": remaining_ttl_secs(&record, system_unix_ms()),
        }))
    }
}

/// The shared multi-thread runtime, built on first use. Anything that drives a backend
/// (connect, commands, uploads) must run on it so MQTT event loops outlive the call.
pub fn runtime() -> Result<&'static tokio::runtime::Runtime, String> {
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("owo-printd-io")
                .enable_all()
                .build()
                .map_err(|err| format!("printer runtime: {err}"))
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// Connects `backend` and waits for its first telemetry report, all within `limit`, on the shared
/// printer runtime.
///
/// Fails with the backend's connect error, a closed telemetry channel, or a timeout message
/// naming `id`. Leaves the connection open; callers disconnect when they are done.
pub fn first_report(
    backend: &dyn PrinterBackend,
    id: &PrinterId,
    limit: Duration,
) -> Result<PrinterTelemetry, String> {
    runtime()?.block_on(async {
        let live = async {
            backend.connect().await.map_err(|err| err.to_string())?;
            let mut rx = backend.telemetry_receiver();
            loop {
                if let Some(t) = rx.borrow_and_update().clone() {
                    return Ok(t);
                }
                rx.changed()
                    .await
                    .map_err(|_| "telemetry channel closed".to_owned())?;
            }
        };
        tokio::time::timeout(limit, live).await.map_err(|_| {
            format!(
                "timed out after {} ms connecting to '{id}' or waiting for its first report",
                limit.as_millis(),
            )
        })?
    })
}

/// The backend for one profile: `bambu-lan` gets [`BambuLanBackend`], `klipper-moonraker`
/// gets [`MoonrakerBackend`] (pinned HTTPS only).
///
/// Opens no connection. Fails with the backend's constructor error, such as `ConfigError` for a
/// malformed `tls_cert_sha256` or a non-LAN address.
pub fn backend_for_profile(
    profile: &PrinterProfile,
    credentials: Arc<dyn CredentialStore>,
) -> Result<Arc<dyn PrinterBackend>, PrintError> {
    match profile.backend {
        PrinterBackendKind::BambuLan => Ok(Arc::new(BambuLanBackend::from_profile(
            profile,
            credentials,
        )?)),
        PrinterBackendKind::KlipperMoonraker => Ok(Arc::new(MoonrakerBackend::from_profile(
            profile,
            credentials,
        )?)),
    }
}

/// A card for `profile` with no upload, snapshot, or telemetry yet.
pub(crate) fn action(
    tool: &str,
    profile: &PrinterProfile,
    commands: Vec<PrinterCommand>,
    summary: String,
    danger: bool,
) -> StagedAction {
    StagedAction {
        tool: tool.to_owned(),
        printer_id: profile.id.clone(),
        commands,
        upload: None,
        summary,
        danger,
        camera_snapshot: None,
        current_telemetry: None,
        printer_lan_ip: profile.lan_ip,
        printer_backend: Some(profile.backend),
        camera_required: false,
        camera_error: None,
    }
}

/// The start request and card summary for a `klipper-moonraker` printer, after checking the
/// staged `.gcode`'s heater targets against the model's caps (see [`gcode_heater_targets`]).
///
/// A plain `.gcode` has one plate and Moonraker has no AMS, timelapse or leveling switch, so
/// asking for any of them is refused rather than silently dropped.
fn klipper_start(
    profile: &PrinterProfile,
    staged: &Path,
    file: &str,
    args: &StartArgs,
) -> Result<(ProjectFileRequest, String), String> {
    let bambu_only = args.plate_index.is_some_and(|p| p != 1)
        || args.ams_mapping.is_some()
        || [args.use_ams, args.timelapse, args.bed_leveling].contains(&Some(true));
    if bambu_only {
        return Err(
            "klipper-moonraker printers print a plain .gcode: plate_index must be 1, and \
             ams_mapping, use_ams, timelapse and bed_leveling are not supported"
                .to_owned(),
        );
    }
    let request = ProjectFileRequest {
        file: file.to_owned(),
        plate_index: 1,
        use_ams: false,
        ams_mapping: None,
        bed_leveling: false,
        flow_calibration: false,
        vibration_calibration: false,
        layer_inspect: false,
        timelapse: false,
    };
    let (nozzle, bed) = gcode_heater_targets(staged, &TempCaps::for_model(&profile.model))?;
    let summary = format!(
        "Upload {file} and start it on {} (Klipper; max targets nozzle {nozzle} C, bed {bed} C)",
        profile.id
    );
    Ok((request, summary))
}

/// The highest nozzle and bed targets a `.gcode` sets, each checked against `caps`.
///
/// Reads `M104`/`M109` (nozzle), `M140`/`M190` (bed) `S`/`R` values, `SET_HEATER_TEMPERATURE`
/// targets (any heater other than `extruder*` or `heater_bed` is held to the chamber cap), and
/// the usual `BED`/`EXTRUDER`/`HOTEND`/`NOZZLE` (`_TEMP`) parameters of a `PRINT_START` /
/// `START_PRINT` macro call. Comments after `;` are ignored. Returns `(nozzle, bed)` in whole
/// degrees, 0 when unset.
///
/// Opens `path` without following a symlink and reads at most [`MAX_ARCHIVE_FILE_BYTES`].
/// Fails on an over-cap or non-numeric target (the quoted line cut to 80 characters), a
/// `TARGET` for any other heater above the chamber cap, a symlink or non-regular file, or a
/// read error.
/// Targets set inside printer-side macros are Klipper's own `max_temp` to enforce.
pub(crate) fn gcode_heater_targets(path: &Path, caps: &TempCaps) -> Result<(u16, u16), String> {
    let file = open_regular(path).map_err(|err| format!(".gcode unreadable: {err}"))?;
    let (mut nozzle, mut bed) = (0u16, 0u16);
    for line in io::BufReader::new(file.take(MAX_ARCHIVE_FILE_BYTES)).split(b'\n') {
        let line = line.map_err(|err| format!(".gcode unreadable: {err}"))?;
        let text = String::from_utf8_lossy(&line);
        let code = text
            .split(';')
            .next()
            .unwrap_or_default()
            .to_ascii_uppercase();
        let mut words = code.split_whitespace();
        let Some(command) = words.next() else {
            continue;
        };
        let macro_call = matches!(command, "PRINT_START" | "START_PRINT");
        let mut heater = String::new();
        for word in words {
            let (key, value) = match word.split_once('=') {
                Some((key, value)) => (key, value),
                None => word.split_at(word.len().min(1)),
            };
            if key == "HEATER" {
                heater = value.to_owned();
                continue;
            }
            let kind = match (command, key) {
                ("M104" | "M109", "S" | "R") => "nozzle",
                ("M140" | "M190", "S" | "R") => "bed",
                ("SET_HEATER_TEMPERATURE", "TARGET") => match heater.as_str() {
                    "HEATER_BED" => "bed",
                    h if h.starts_with("EXTRUDER") => "nozzle",
                    _ => "chamber",
                },
                _ if macro_call && ["BED", "BED_TEMP", "BED_TEMPERATURE"].contains(&key) => "bed",
                _ if macro_call
                    && [
                        "EXTRUDER",
                        "EXTRUDER_TEMP",
                        "EXTRUDER_TEMPERATURE",
                        "HOTEND",
                        "HOTEND_TEMP",
                        "NOZZLE",
                        "NOZZLE_TEMP",
                    ]
                    .contains(&key) =>
                {
                    "nozzle"
                }
                _ => continue,
            };
            let target: f64 = value.parse().map_err(|_| {
                format!(
                    ".gcode has a non-numeric {kind} target in '{}'",
                    text.trim().chars().take(80).collect::<String>()
                )
            })?;
            let checked = match kind {
                "nozzle" => caps.validate_nozzle(target.ceil()),
                "bed" => caps.validate_bed(target.ceil()),
                _ => caps.validate_chamber(target.ceil()),
            }
            .map_err(|err| format!(".gcode: {err}"))?;
            match kind {
                "nozzle" => nozzle = nozzle.max(checked),
                "bed" => bed = bed.max(checked),
                _ => {}
            }
        }
    }
    Ok((nozzle, bed))
}

/// Requires a `.gcode.3mf` name of `[A-Za-z0-9._-]`, not hidden, at most 128 bytes.
pub(crate) fn artifact_name(field: &str, name: &str) -> Result<(), String> {
    named_file(field, name, ".gcode.3mf")
}

/// Requires a name ending in `extension`, of `[A-Za-z0-9._-]`, not hidden, at most 128 bytes.
pub(crate) fn named_file(field: &str, name: &str, extension: &str) -> Result<(), String> {
    let ok = name.len() <= MAX_ARTIFACT_NAME_BYTES
        && name.len() > extension.len()
        && name.ends_with(extension)
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "{field} must name a {extension} file using only [A-Za-z0-9._-] (max {MAX_ARTIFACT_NAME_BYTES} bytes)"
        ))
    }
}

/// Collision-free file stem within this process: `<unix ms>-<pid>-<counter>`.
pub(crate) fn unique_stem() -> String {
    format!(
        "{}-{}-{}",
        system_unix_ms(),
        std::process::id(),
        UNIQUE.fetch_add(1, Ordering::SeqCst)
    )
}

/// Lowercase hex encoding.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Opens `source` for reading without following a symlink or blocking on a FIFO; fails unless
/// it is a regular file.
fn open_regular(source: &Path) -> io::Result<fs::File> {
    let src = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(source)?;
    if !src.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(src)
}

/// Copies at most `max_bytes` from `source` (`O_NOFOLLOW`) into `out`, returning
/// `(sha256 hex, size)`; pass `io::sink()` to only hash.
///
/// Fails if `source` is a symlink or not a regular file, or the file is larger than
/// `max_bytes`; partial output is left for the caller to remove.
pub(crate) fn copy_hashed(
    source: &Path,
    out: &mut impl Write,
    max_bytes: u64,
) -> io::Result<(String, u64)> {
    let mut reader = open_regular(source)?.take(max_bytes + 1);
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = buf.get(..n).unwrap_or_default();
        hasher.update(chunk);
        out.write_all(chunk)?;
        size += n as u64;
    }
    if size > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file too large",
        ));
    }
    Ok((hex(&hasher.finalize()), size))
}

/// Deletes regular files in `dir` last modified more than `age` ago; failures are logged.
fn prune_older_than(dir: &Path, age: Duration) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) => {
            eprintln!(
                "owo-printd: could not list {} for pruning: {err}",
                dir.display()
            );
            return;
        }
    };
    for entry in entries.flatten() {
        let stale = entry.metadata().ok().is_some_and(|m| {
            m.is_file() && m.modified().ok().and_then(|t| t.elapsed().ok()) > Some(age)
        });
        if stale && let Err(err) = fs::remove_file(entry.path()) {
            eprintln!(
                "owo-printd: could not prune {}: {err}",
                entry.path().display()
            );
        }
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

/// Arguments for tools that take none; any key is rejected.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoArgs {}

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
struct InspectArgs {
    /// Absolute path to a `.3mf` inside the home root.
    path: String,
}

/// `owo_print_get_approval` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalArgs {
    /// Id returned when the card was staged.
    approval_id: String,
}

/// `owo_print_get_camera_frame` arguments: exactly one of `printer_id` or `approval_id`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CameraFrameArgs {
    /// Live printer camera source.
    printer_id: Option<String>,
    /// Staged card bed snapshot source.
    approval_id: Option<String>,
}

/// `owo_print_get_plate_preview` arguments: exactly one of `approval_id`, `path`, or `slice_name`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlatePreviewArgs {
    /// Staged approval card with a frozen `.gcode.3mf` upload.
    approval_id: Option<String>,
    /// Local `.3mf` / `.gcode.3mf` path inside the home root.
    path: Option<String>,
    /// Bare `.3mf` / `.gcode.3mf` filename inside the private `slices/` dir.
    slice_name: Option<String>,
    /// Optional printer id for live AMS/Vortek mismatch warnings when previewing by `path` or `slice_name`.
    printer_id: Option<String>,
    /// Optional 1-based plate index override.
    plate_index: Option<u32>,
}

/// `owo_print_slice_model` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SliceArgs {
    /// Absolute model paths inside the home root.
    input_models: Vec<String>,
    /// New `.gcode.3mf` name, or a path directly inside `slices/`.
    output_path: String,
    /// Optional process/machine preset files, confined like the models.
    #[serde(default)]
    settings_files: Vec<String>,
    /// Optional filament preset files, confined like the models.
    #[serde(default)]
    filament_files: Vec<String>,
    /// Optional build plate surface override (`--curr-bed-type`).
    bed_type: Option<String>,
    /// Optional auto-orient flag (`--orient 1|0`).
    orient: Option<bool>,
    /// Optional auto-arrange flag (`--arrange 1|0`).
    arrange: Option<bool>,
    /// Optional `--ensure-on-bed` flag.
    ensure_on_bed: Option<bool>,
    /// Optional plate target (`0` = all plates, `1..=64` = specific 1-based plate).
    plate_target: Option<u32>,
    /// Optional filament preset IDs (`--load-filament-ids`).
    #[serde(default)]
    filament_ids: Vec<String>,
    /// Optional `--allow-newer-file` flag.
    allow_newer_file: Option<bool>,
    /// Optional per-request slicer timeout in seconds (`1..=1800`).
    timeout: Option<u64>,
}

/// `owo_print_get_job` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GetJobArgs {
    /// Async job id returned by `print.slice_model` or `print.cad_to_plate`.
    job_id: String,
}

/// `owo_print_validate_ip` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidateIpArgs {
    /// Raw IPv4 literal to validate against `LanIpValidator`.
    ip: String,
}

/// `owo_print_validate_id` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidateIdArgs {
    /// Raw printer profile id to validate against `PrinterId`.
    printer_id: String,
}

/// Fail-closed credential store used when `PrintService` has no registered store.
struct UnavailableCredentials;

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
fn parse_bed_type(raw: &str) -> Result<BedType, String> {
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
fn parse_plate_target(raw: u32) -> Result<SlicePlateTarget, String> {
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
fn validate_filament_ids(ids: &[String]) -> Result<(), String> {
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
fn parse_slice_timeout(secs: u64) -> Result<Duration, String> {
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
struct SlotArg {
    /// AMS unit id; 128 and up are AMS HT units.
    ams_id: u8,
    /// Tray within the unit.
    slot_id: u8,
}

/// `owo_print_upload_and_start_print` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StartArgs {
    /// Fleet profile id.
    printer_id: String,
    /// Absolute `.gcode.3mf` path inside the home root; a plain `.gcode` for Klipper.
    file_path: Option<String>,
    /// Bare `.gcode.3mf` (or `.gcode` for Klipper) filename inside the private `slices/` dir.
    slice_name: Option<String>,
    /// Plate to print; defaults to 1.
    plate_index: Option<u32>,
    /// Defaults to whether `ams_mapping` is given.
    use_ams: Option<bool>,
    /// Slot per plate filament; checked against live AMS telemetry when there is some.
    ams_mapping: Option<Vec<SlotArg>>,
    /// Defaults to on.
    bed_leveling: Option<bool>,
    /// Defaults to off.
    timelapse: Option<bool>,
}

/// `owo_print_set_temps` arguments; at least one target is required.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TempArgs {
    /// Fleet profile id.
    printer_id: String,
    /// Nozzle target in Celsius.
    nozzle_c: Option<f64>,
    /// Which nozzle `nozzle_c` sets; defaults to 0.
    nozzle_index: Option<u8>,
    /// Bed target in Celsius.
    bed_c: Option<f64>,
    /// Chamber target in Celsius.
    chamber_c: Option<f64>,
}

/// Chamber light state as the tool accepts it: `on` or `off` only, no flashing.
#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum LightArg {
    /// Light on.
    On,
    /// Light off.
    Off,
}

/// `owo_print_set_chamber_light` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LightArgs {
    /// Fleet profile id.
    printer_id: String,
    /// Target light state.
    mode: LightArg,
}

/// `owo_print_set_speed_profile` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpeedArgs {
    /// Fleet profile id.
    printer_id: String,
    /// Target speed profile.
    profile: SpeedProfile,
}

/// `owo_print_send_gcode` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GcodeArgs {
    /// Fleet profile id.
    printer_id: String,
    /// Raw G-code lines, each checked by the strict filter before staging.
    lines: Vec<String>,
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
fn to_json<T: serde::Serialize>(value: &T) -> ToolResult {
    serde_json::to_value(value).map_err(|err| err.to_string())
}

/// Returns the canonical path of a configured `[slicer].allowed_input_roots` entry when it
/// has no symlink components, is a real directory, and does not resolve inside a sensitive
/// system directory; otherwise `None` (fail-closed).
fn verified_allowed_root(root: &Path) -> Option<PathBuf> {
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
fn verified_slicer_data_dir(dir: &Path) -> Result<PathBuf, String> {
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
fn local_path(field: &str, raw: &str) -> Result<PathBuf, String> {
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
