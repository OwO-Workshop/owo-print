// SPDX-License-Identifier: Apache-2.0

//! Optional outbound `owo-ctl/v1` client (`owod.sock`), `LiveService` hot-reload wrapper,
//! non-blocking long-job dispatch, lifecycle/update coordination, and standalone `kqueue`
//! `print.toml` watcher.

use std::collections::HashMap;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender, SyncSender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use owo_ctl::{
    BackoffConfig, ClientIdentity, CommandInvokeParams, CommandInvokeResult, ConfigChangedParams,
    CtlClient, CtlError, DirWatcher, Envelope, ErrorCode, ErrorObject, EventEmitParams,
    EventSubscribeParams, HANDSHAKE_TIMEOUT_MS, HealthReportParams, HelloParams, HelloResult,
    HubDrainingParams, LifecycleCloseWindowsParams, LifecycleCloseWindowsResult,
    LifecycleQuitParams, LifecycleQuitResult, MAX_FRAME_BYTES, PING_INTERVAL_MS, PeerAuthPolicy,
    PeerRole, PollInterest, ProtocolVersion, ReadinessState, ReconnectMachine, ReconnectState,
    ServiceHealthStatus, SplitStream, SubsystemHealth, UnsupportedVersionData, UpdateDrainParams,
    UpdateDrainResult, UpdatePrepareParams, UpdatePrepareResult, UpdateReadinessParams,
    WRITE_TIMEOUT_MS, read_frame, resolve_socket_path, wait_ready, write_frame,
};
use owo_print_core::{
    ApprovalQueue, CredentialStore, LanIpValidator, MAX_CONFIG_TOML_BYTES, PrinterId,
    system_unix_ms,
};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::approval_store::{ApprovalSyncEvent, OwodApprovalQueue};
use crate::ctl_manifest::{
    CONFIG_OWO_CHANGED_TOPIC, CONFIG_PRINT_CHANGED_TOPIC, LOGGING_CHANGED_TOPIC,
    PRINT_APPROVAL_CHANGED_TOPIC, PRINT_CAPABILITIES, PRINT_JOB_STATE_TOPIC, build_register_params,
    command_to_legacy_tool, is_async_job_command, is_physical_or_plate_gate,
};
use crate::ctl_security::{
    ApprovalTokenLedger, check_no_data_plane_blobs, sanitize_ctl_output, scan_json_for_secrets,
    validate_event_payload,
};
use crate::daemon::{set_current_thread_utility_qos, slicer_from_config};
use crate::fleet_cmd::{self, FleetEnv};
use crate::ipc::{SERVICE_RPC_SEMVER, SERVICE_RPC_VERSION};
use crate::logging::{
    MAX_OWO_TOML_BYTES, emit as log_emit, emit_msg as log_msg, emit_to as log_emit_to,
    load_logging_settings, resolve_level_from_payload,
};
use crate::paths::{Paths, SERVICE_NAME};
use crate::policy::{MAX_POLICY_TOML_BYTES, PolicyConfig, ToolDecision};
use crate::secure_fs::read_private_file;
use crate::service::{PrintService, load_fleet};
use crate::state_publisher::{DEFAULT_STATE_DEBOUNCE, StatePublishTracker};
use owo_ctl::logging::{LogLevel, OwoLogger};

/// Monotonic counter for async slice/CAD job IDs returned immediately on `owod.sock`.
static ASYNC_JOB_SEQ: AtomicU64 = AtomicU64::new(1);

/// Observable lifecycle phase of the background `owod.sock` client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ClientPhase {
    /// Waiting for `owod.sock` to appear or accept connections (standalone fallback active).
    WaitingForHub = 0,
    /// Connected, handshaken, and registered with `owod`.
    Connected = 1,
    /// Permanently halted after a security violation (symlink, permissions, peer auth).
    SecurityHalted = 2,
    /// Graceful `update.drain` in progress.
    Draining = 3,
    /// Cleanly stopped.
    Stopped = 4,
}

impl ClientPhase {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Connected,
            2 => Self::SecurityHalted,
            3 => Self::Draining,
            4 => Self::Stopped,
            _ => Self::WaitingForHub,
        }
    }
}

/// Content state of `print.toml`, distinguishing missing from unreadable so transitions
/// to/from bad permissions always trigger a reload and health update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigDigest {
    Missing,
    Unreadable,
    Hash([u8; 32]),
}

#[derive(Debug)]
struct ReloadState {
    last_print_toml: ConfigDigest,
    last_mcp_policy: ConfigDigest,
    last_owo_toml: ConfigDigest,
    last_config_changed: HashMap<String, String>,
    generation: u64,
}

/// Thread-safe hot-reloadable container around [`PrintService`].
///
/// Preserves `PrintService`'s direct fields for all existing standalone tests while allowing
/// `owo-printd` to atomically swap fleet config on `kqueue` or `config.print.changed` events
/// without interrupting active prints.
pub struct LiveService {
    current: RwLock<Arc<PrintService>>,
    paths: Paths,
    credentials: Arc<dyn CredentialStore>,
    approvals: Arc<dyn ApprovalQueue>,
    owod_approvals: Option<Arc<OwodApprovalQueue>>,
    owod_connected: Arc<AtomicBool>,
    negotiated_semver: RwLock<Option<String>>,
    logger: Option<Arc<OwoLogger>>,
    /// Serializes the full check -> load -> swap sequence so concurrent triggers never reorder.
    reload_lock: Mutex<()>,
    reload_state: Mutex<ReloadState>,
}

impl LiveService {
    /// Creates a new `LiveService` wrapping the initial `service`, recording the current
    /// `print.toml` content digest so initial watcher events do not trigger a redundant reload.
    #[must_use]
    pub fn new(
        service: Arc<PrintService>,
        paths: Paths,
        credentials: Arc<dyn CredentialStore>,
    ) -> Self {
        let approvals = Arc::clone(&service.approvals);
        let initial_digest = digest_file(&paths.print_config(), MAX_CONFIG_TOML_BYTES as u64);
        let initial_policy_digest = digest_file(&paths.mcp_policy(), MAX_POLICY_TOML_BYTES);
        let initial_owo_digest = digest_file(&paths.owo_config(), MAX_OWO_TOML_BYTES);
        Self {
            current: RwLock::new(service),
            paths,
            credentials,
            approvals,
            owod_approvals: None,
            owod_connected: Arc::new(AtomicBool::new(false)),
            negotiated_semver: RwLock::new(None),
            logger: None,
            reload_lock: Mutex::new(()),
            reload_state: Mutex::new(ReloadState {
                last_print_toml: initial_digest,
                last_mcp_policy: initial_policy_digest,
                last_owo_toml: initial_owo_digest,
                last_config_changed: HashMap::new(),
                generation: 1,
            }),
        }
    }

    /// Creates a `LiveService` wired to a unified [`OwodApprovalQueue`] and shared
    /// `owod_connected` flag so hot reloads preserve the unified store and `owod.sock`
    /// sessions automatically attach metadata-only approval hooks.
    #[must_use]
    pub fn new_with_owod(
        service: Arc<PrintService>,
        paths: Paths,
        credentials: Arc<dyn CredentialStore>,
        owod_approvals: Arc<OwodApprovalQueue>,
        owod_connected: Arc<AtomicBool>,
    ) -> Self {
        let approvals: Arc<dyn ApprovalQueue> =
            Arc::clone(&owod_approvals) as Arc<dyn ApprovalQueue>;
        let initial_digest = digest_file(&paths.print_config(), MAX_CONFIG_TOML_BYTES as u64);
        let initial_policy_digest = digest_file(&paths.mcp_policy(), MAX_POLICY_TOML_BYTES);
        let initial_owo_digest = digest_file(&paths.owo_config(), MAX_OWO_TOML_BYTES);
        Self {
            current: RwLock::new(service),
            paths,
            credentials,
            approvals,
            owod_approvals: Some(owod_approvals),
            owod_connected,
            negotiated_semver: RwLock::new(None),
            logger: None,
            reload_lock: Mutex::new(()),
            reload_state: Mutex::new(ReloadState {
                last_print_toml: initial_digest,
                last_mcp_policy: initial_policy_digest,
                last_owo_toml: initial_owo_digest,
                last_config_changed: HashMap::new(),
                generation: 1,
            }),
        }
    }

    /// Attaches an explicit [`OwoLogger`] target for live `[logging]` reloads (primarily for
    /// isolated tests; production falls back to [`OwoLogger::global`]).
    #[must_use]
    pub fn with_logger(mut self, logger: Arc<OwoLogger>) -> Self {
        self.logger = Some(logger);
        self
    }

    /// Shared flag indicating whether `owod.sock` is currently connected and publishing live
    /// `StateTable` state.
    #[must_use]
    pub fn owod_connected(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.owod_connected)
    }

    /// Returns the active negotiated `owo-ctl` SemVer string for the live `owod` session, or
    /// `None` when disconnected.
    #[must_use]
    pub fn negotiated_semver(&self) -> Option<String> {
        match self.negotiated_semver.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn set_negotiated_semver(&self, version: Option<String>) {
        match self.negotiated_semver.write() {
            Ok(mut guard) => *guard = version,
            Err(poisoned) => *poisoned.into_inner() = version,
        }
    }

    /// Returns the latest [`PrintService`] snapshot.
    #[must_use]
    pub fn snapshot(&self) -> Arc<PrintService> {
        match self.current.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    /// Returns the current config reload generation counter.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.reload_state.lock().map(|s| s.generation).unwrap_or(0)
    }

    /// Returns the daemon's [`Paths`].
    #[must_use]
    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    /// Reloads `~/.config/owo/print.toml` if its content digest changed since the last load.
    ///
    /// Preserves live backends, in-flight starts, and thermal history for unchanged printers
    /// so active prints are never interrupted. If the new file fails `FleetConfig` or
    /// `LanGuard::strict()` validation while a print is active, the last-known-good fleet and
    /// live backends are kept intact while `config_error` reports degraded health without
    /// echoing raw TOML lines.
    ///
    /// Returns `true` when `PrintService` was atomically swapped.
    pub fn reload_print_toml(&self) -> bool {
        let _guard = match self.reload_lock.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        let current_digest = digest_file(&self.paths.print_config(), MAX_CONFIG_TOML_BYTES as u64);
        {
            let state = match self.reload_state.lock() {
                Ok(g) => g,
                Err(_) => return false,
            };
            if state.last_print_toml == current_digest {
                return false;
            }
        }

        let prev = self.snapshot();
        let (fleet, config_error) = load_fleet(&self.paths.print_config());
        let mut next = if let Some(err) = config_error {
            log_msg(
                LogLevel::Warn,
                "print::config",
                "config.reload_error",
                err.clone(),
            );
            if prev.has_active_print() {
                // Fail closed on invalid reload without disrupting active prints.
                let mut preserved = PrintService::new_with_approvals(
                    prev.fleet.clone(),
                    &self.paths,
                    Arc::clone(&self.approvals),
                );
                preserved.carry_over_live_state_from(&prev);
                preserved.slicer = prev.slicer.clone();
                preserved.config_error = Some(err);
                preserved
            } else {
                let mut degraded = PrintService::new_with_approvals(
                    fleet,
                    &self.paths,
                    Arc::clone(&self.approvals),
                );
                degraded.config_error = Some(err);
                degraded
            }
        } else {
            if let Some(ref owod_approvals) = self.owod_approvals {
                owod_approvals.set_ttl_secs(fleet.safety.approval_ttl_secs);
            }
            let mut reloaded =
                PrintService::new_with_approvals(fleet, &self.paths, Arc::clone(&self.approvals));
            reloaded.carry_over_live_state_from(&prev);
            for skipped in reloaded.register_backends(Arc::clone(&self.credentials)) {
                log_msg(LogLevel::Warn, "print::config", "printer.skipped", skipped);
            }
            reloaded
        };
        if next.slicer.is_none() {
            match slicer_from_config(&next.fleet.slicer) {
                Ok(slicer) => next.slicer = Some(Arc::new(slicer)),
                Err(err) => log_msg(
                    LogLevel::Warn,
                    "print::slicer",
                    "slicer.disabled",
                    err.to_string(),
                ),
            }
        }

        match self.current.write() {
            Ok(mut guard) => *guard = Arc::new(next),
            Err(poisoned) => *poisoned.into_inner() = Arc::new(next),
        }

        if let Ok(mut state) = self.reload_state.lock() {
            state.last_print_toml = current_digest;
            state.last_mcp_policy = digest_file(&self.paths.mcp_policy(), MAX_POLICY_TOML_BYTES);
            state.generation = state.generation.saturating_add(1);
        }
        true
    }

    /// Reloads `~/.config/owo/mcp-policy.toml` if its content digest changed since the last load,
    /// preserving all live backends, in-flight starts, thermal history, and fleet config.
    ///
    /// Returns `true` when `PrintService` was atomically swapped (incrementing `generation`
    /// so `owod.sock` re-registers `AbilityManifest.requires_approval` and publishes health).
    pub fn reload_mcp_policy(&self) -> bool {
        let _guard = match self.reload_lock.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        let current_digest = digest_file(&self.paths.mcp_policy(), MAX_POLICY_TOML_BYTES);
        {
            let state = match self.reload_state.lock() {
                Ok(g) => g,
                Err(_) => return false,
            };
            if state.last_mcp_policy == current_digest {
                return false;
            }
        }

        let prev = self.snapshot();
        let next_policy = PolicyConfig::load(
            &self.paths.mcp_policy(),
            prev.fleet.safety.require_approval_for_physical_actions,
        );
        if let Some(err) = next_policy.policy_error() {
            log_msg(
                LogLevel::Warn,
                "print::policy",
                "policy.reload_error",
                err.to_owned(),
            );
        }
        let mut next = PrintService::new_with_approvals(
            prev.fleet.clone(),
            &self.paths,
            Arc::clone(&self.approvals),
        );
        next.carry_over_live_state_from(&prev);
        next.slicer = prev.slicer.clone();
        next.config_error = prev.config_error.clone();
        next.policy = next_policy;

        match self.current.write() {
            Ok(mut guard) => *guard = Arc::new(next),
            Err(poisoned) => *poisoned.into_inner() = Arc::new(next),
        }

        if let Ok(mut state) = self.reload_state.lock() {
            state.last_mcp_policy = current_digest;
            state.generation = state.generation.saturating_add(1);
        }
        true
    }

    /// Applies `level` to this service's logger (or [`OwoLogger::global`]) with zero restart.
    pub fn apply_log_level(&self, level: LogLevel) {
        let logger: Option<&OwoLogger> = self.logger.as_deref().or_else(|| OwoLogger::global());
        if let Some(logger) = logger {
            logger.set_level(level);
            let mut fields = Map::new();
            fields.insert("level".to_owned(), Value::String(level.as_str().to_owned()));
            fields.insert(
                "effective_level".to_owned(),
                Value::String(logger.effective_level().as_str().to_owned()),
            );
            log_emit_to(
                logger,
                LogLevel::Info,
                "print::logging",
                "logging.level_updated",
                fields,
            );
        }
    }

    /// Reloads `~/.config/owo/owo.toml` `[logging]` if its content digest changed and updates
    /// the active logger level live via [`OwoLogger::set_level`] (`OWO_LOG` still wins).
    pub fn reload_owo_logging(&self) -> bool {
        let _guard = match self.reload_lock.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        let current_digest = digest_file(&self.paths.owo_config(), MAX_OWO_TOML_BYTES);
        {
            let state = match self.reload_state.lock() {
                Ok(g) => g,
                Err(_) => return false,
            };
            if state.last_owo_toml == current_digest {
                return false;
            }
        }

        let settings = match load_logging_settings(&self.paths.owo_config()) {
            Ok(s) => s,
            Err(err) => {
                log_msg(
                    LogLevel::Warn,
                    "print::logging",
                    "logging.reload_error",
                    err,
                );
                if let Ok(mut state) = self.reload_state.lock() {
                    state.last_owo_toml = current_digest;
                }
                return false;
            }
        };

        if let Ok(mut state) = self.reload_state.lock() {
            state.last_owo_toml = current_digest;
        }
        self.apply_log_level(settings.level);
        true
    }

    /// Handles an inbound `owod` `logging.changed` payload, applying an inline level when
    /// provided or re-reading `~/.config/owo/owo.toml` otherwise.
    pub fn handle_logging_changed(&self, params: &Map<String, Value>) -> bool {
        if let Some(level) = resolve_level_from_payload(params) {
            self.apply_log_level(level);
            return true;
        }
        self.reload_owo_logging()
    }

    /// Handles an inbound `owod` `config.changed` notification, deduplicating by `(file, blake3)`
    /// to suppress echo reloads. Returns `true` if `print.toml`, `mcp-policy.toml`, or `owo.toml`
    /// was reloaded.
    pub fn handle_config_changed(&self, params: &ConfigChangedParams) -> bool {
        if params.file != "print.toml"
            && params.file != "mcp-policy.toml"
            && params.file != "owo.toml"
        {
            return false;
        }
        {
            let mut state = match self.reload_state.lock() {
                Ok(g) => g,
                Err(_) => return false,
            };
            if state
                .last_config_changed
                .get(&params.file)
                .is_some_and(|prev| prev == &params.blake3)
            {
                return false;
            }
            state
                .last_config_changed
                .insert(params.file.clone(), params.blake3.clone());
        }

        match params.file.as_str() {
            "mcp-policy.toml" => self.reload_mcp_policy(),
            "owo.toml" => self.reload_owo_logging(),
            _ => self.reload_print_toml(),
        }
    }
}

fn digest_file(path: &Path, max_bytes: u64) -> ConfigDigest {
    match read_private_file(path, max_bytes) {
        Ok(None) => ConfigDigest::Missing,
        Ok(Some(raw)) => {
            let digest = Sha256::digest(raw.as_bytes());
            let mut out = [0u8; 32];
            out.copy_from_slice(&digest);
            ConfigDigest::Hash(out)
        }
        Err(_) => ConfigDigest::Unreadable,
    }
}

/// Spawns a standalone `QOS_CLASS_UTILITY` `kqueue` (`EVFILT_VNODE`) watcher on
/// `~/.config/owo` so `print.toml` hot-reloads even when `owod` is absent (`OWOD.md` §2.7).
pub fn spawn_config_watcher(live: Arc<LiveService>, shutdown: Arc<AtomicBool>) -> JoinHandle<()> {
    thread::spawn(move || {
        if let Err(err) = set_current_thread_utility_qos() {
            log_msg(
                LogLevel::Warn,
                "print::config",
                "watcher.qos_failed",
                err.to_string(),
            );
        }
        let config_dir = live.paths().config_dir();
        let mut watcher: Option<DirWatcher> = None;
        while !shutdown.load(Ordering::Acquire) {
            if watcher.is_none() {
                match DirWatcher::new(&config_dir) {
                    Ok(w) => watcher = Some(w),
                    Err(CtlError::SymlinkRefused(p)) => {
                        let mut fields = Map::new();
                        fields.insert("path".to_owned(), Value::String(p.display().to_string()));
                        log_emit(
                            LogLevel::Error,
                            "print::config",
                            "watcher.symlink_refused",
                            fields,
                        );
                        return;
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(500));
                        continue;
                    }
                }
            }
            if let Some(ref mut w) = watcher {
                match w.wait_change(Duration::from_millis(500)) {
                    Ok(true) => {
                        if live.reload_print_toml() {
                            log_msg(
                                LogLevel::Info,
                                "print::config",
                                "config.reloaded",
                                "print.toml via kqueue",
                            );
                        }
                        if live.reload_mcp_policy() {
                            log_msg(
                                LogLevel::Info,
                                "print::policy",
                                "policy.reloaded",
                                "mcp-policy.toml via kqueue",
                            );
                        }
                        if live.reload_owo_logging() {
                            log_msg(
                                LogLevel::Info,
                                "print::logging",
                                "logging.reloaded",
                                "owo.toml via kqueue",
                            );
                        }
                    }
                    Ok(false) => {}
                    Err(_) => {
                        watcher = None;
                        thread::sleep(Duration::from_millis(250));
                    }
                }
            }
        }
    })
}

/// Configuration for the background `owod.sock` client thread.
#[derive(Debug, Clone)]
pub struct CtlClientConfig {
    /// Target `owod.sock` path (resolved via `owo_ctl::resolve_socket_path` in production).
    pub owod_socket_path: PathBuf,
    /// Interval between periodic `health.report` + `update.readiness` heartbeats (`15 s`).
    pub heartbeat_interval: Duration,
    /// Reconnect backoff bounds (`250 ms..10 s` jittered).
    pub backoff: BackoffConfig,
    /// Peer-auth policy applied when connecting to `owod.sock`.
    pub peer_auth_policy: PeerAuthPolicy,
    /// Debounce window for steady-state `state.publish` telemetry updates (`2 s` default).
    pub state_debounce: Duration,
    /// Poll interval for checking live telemetry / approval changes to publish (`500 ms` default).
    pub state_poll_interval: Duration,
}

impl CtlClientConfig {
    /// Production defaults resolving `owod.sock` via `owo_ctl::resolve_socket_path`.
    pub fn default_from_env() -> Result<Self, CtlError> {
        Ok(Self {
            owod_socket_path: resolve_socket_path()?,
            heartbeat_interval: Duration::from_millis(PING_INTERVAL_MS),
            backoff: BackoffConfig::default(),
            peer_auth_policy: PeerAuthPolicy::default(),
            state_debounce: DEFAULT_STATE_DEBOUNCE,
            state_poll_interval: Duration::from_millis(500),
        })
    }
}

/// Handle to the running background `owod.sock` client thread.
pub struct CtlClientHandle {
    phase: Arc<AtomicU8>,
    shutdown: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl CtlClientHandle {
    /// Returns the current [`ClientPhase`].
    #[must_use]
    pub fn phase(&self) -> ClientPhase {
        ClientPhase::from_u8(self.phase.load(Ordering::Acquire))
    }

    /// Signals shutdown and joins the background thread.
    pub fn stop(self) {
        drop(self);
    }
}

impl Drop for CtlClientHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

/// Spawns the optional background `QOS_CLASS_UTILITY` `owo-ctl/v1` client thread.
///
/// When `owod.sock` is absent, this thread sleeps inside `EVFILT_VNODE` (`0%` idle CPU) and
/// does not affect standalone `control.sock` operation.
#[must_use]
pub fn spawn_ctl_client(
    live: Arc<LiveService>,
    config: CtlClientConfig,
    shutdown: Arc<AtomicBool>,
) -> CtlClientHandle {
    let phase = Arc::new(AtomicU8::new(ClientPhase::WaitingForHub as u8));
    let phase_bg = Arc::clone(&phase);
    let shutdown_bg = Arc::clone(&shutdown);

    let join = thread::spawn(move || {
        if let Err(err) = set_current_thread_utility_qos() {
            log_msg(
                LogLevel::Warn,
                "print::ctl",
                "ctl.qos_failed",
                err.to_string(),
            );
        }
        run_client_loop(live, config, phase_bg, shutdown_bg);
    });

    CtlClientHandle {
        phase,
        shutdown,
        join: Some(join),
    }
}

fn is_security_halt_error(err: &CtlError) -> bool {
    matches!(
        err,
        CtlError::SymlinkRefused(_)
            | CtlError::InsecurePermissions { .. }
            | CtlError::PeerAuth(_)
            | CtlError::PeerUidMismatch { .. }
            | CtlError::PtyAncestryDenied(_)
    )
}

fn set_phase(phase: &AtomicU8, next: ClientPhase) {
    phase.store(next as u8, Ordering::Release);
}

fn run_client_loop(
    live: Arc<LiveService>,
    config: CtlClientConfig,
    phase: Arc<AtomicU8>,
    shutdown: Arc<AtomicBool>,
) {
    let seed = u64::from(std::process::id()) ^ system_unix_ms();
    let mut reconnect = ReconnectMachine::new(config.backoff, seed);
    let ledger = Arc::new(ApprovalTokenLedger::new());
    let mut dir_watcher: Option<DirWatcher> = None;
    let mut fast_reconnect_ms: Option<u64> = None;

    while !shutdown.load(Ordering::Acquire) {
        if let Some(fast_ms) = fast_reconnect_ms.take() {
            let clamped = fast_ms.clamp(100, 250);
            sleep_interruptible(Duration::from_millis(clamped), &shutdown);
            if shutdown.load(Ordering::Acquire) {
                break;
            }
        }

        reconnect.on_connect_start();
        let connect_timeout = Duration::from_millis(HANDSHAKE_TIMEOUT_MS);
        let client = match CtlClient::connect_with_policy(
            &config.owod_socket_path,
            connect_timeout,
            &config.peer_auth_policy,
        ) {
            Ok(c) => {
                reconnect.on_transport_connected();
                c
            }
            Err(err) => {
                if is_security_halt_error(&err) {
                    log_msg(
                        LogLevel::Error,
                        "print::ctl",
                        "ctl.security_halted",
                        err.to_string(),
                    );
                    set_phase(&phase, ClientPhase::SecurityHalted);
                    return;
                }
                if is_missing_socket_err(&err) {
                    if dir_watcher.is_none() {
                        dir_watcher = config
                            .owod_socket_path
                            .parent()
                            .and_then(|dir| DirWatcher::new(dir).ok());
                    }
                    // When owod.sock is absent, wait inside EVFILT_VNODE (0% idle CPU) in
                    // interruptible slices rather than spinning.
                    wait_for_socket_dir_or_shutdown(dir_watcher.as_mut(), &shutdown);
                    continue;
                }
                let _ = reconnect.on_failure();
                wait_backoff_interruptible(&mut reconnect, dir_watcher.as_mut(), &shutdown);
                continue;
            }
        };

        let session_outcome = run_connected_session(
            client,
            &live,
            &config,
            &ledger,
            &phase,
            &shutdown,
            &mut reconnect,
        );

        match session_outcome {
            SessionOutcome::Shutdown => break,
            SessionOutcome::HubDraining { reconnect_after_ms } => {
                set_phase(&phase, ClientPhase::WaitingForHub);
                fast_reconnect_ms = Some(reconnect_after_ms);
            }
            SessionOutcome::Disconnected(err) => {
                if let Some(ref e) = err {
                    if is_security_halt_error(e) {
                        log_msg(
                            LogLevel::Error,
                            "print::ctl",
                            "ctl.session_security_halted",
                            e.to_string(),
                        );
                        set_phase(&phase, ClientPhase::SecurityHalted);
                        return;
                    }
                    log_msg(
                        LogLevel::Warn,
                        "print::ctl",
                        "ctl.disconnected",
                        e.to_string(),
                    );
                }
                set_phase(&phase, ClientPhase::WaitingForHub);
                let _ = reconnect.on_failure();
                wait_backoff_interruptible(&mut reconnect, dir_watcher.as_mut(), &shutdown);
            }
        }
    }

    if ClientPhase::from_u8(phase.load(Ordering::Acquire)) != ClientPhase::SecurityHalted {
        set_phase(&phase, ClientPhase::Stopped);
    }
}

fn is_missing_socket_err(err: &CtlError) -> bool {
    matches!(
        err,
        CtlError::Io { source, .. } if source.kind() == io::ErrorKind::NotFound
    )
}

fn wait_for_socket_dir_or_shutdown(mut watcher: Option<&mut DirWatcher>, shutdown: &AtomicBool) {
    if let Some(ref mut w) = watcher {
        let _ = w.wait_change(Duration::from_millis(500));
    } else {
        sleep_interruptible(Duration::from_millis(500), shutdown);
    }
}

fn wait_backoff_interruptible(
    reconnect: &mut ReconnectMachine,
    mut watcher: Option<&mut DirWatcher>,
    shutdown: &AtomicBool,
) {
    let delay = match reconnect.state() {
        ReconnectState::WaitingBackoff { delay, .. } => delay,
        _ => return,
    };
    let deadline = Instant::now() + delay;
    while !shutdown.load(Ordering::Acquire) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let slice = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(100));
        if let Some(ref mut w) = watcher {
            if matches!(w.wait_change(slice), Ok(true)) {
                reconnect.on_dir_event();
                return;
            }
        } else {
            thread::sleep(slice);
        }
    }
    reconnect.on_dir_event();
}

fn sleep_interruptible(total: Duration, shutdown: &AtomicBool) {
    let deadline = Instant::now() + total;
    while !shutdown.load(Ordering::Acquire) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let step = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(50));
        thread::sleep(step);
    }
}

enum SessionOutcome {
    Shutdown,
    HubDraining { reconnect_after_ms: u64 },
    Disconnected(Option<CtlError>),
}

struct ConnectedSessionGuard<'a> {
    live: &'a LiveService,
}

impl Drop for ConnectedSessionGuard<'_> {
    fn drop(&mut self) {
        self.live.owod_connected.store(false, Ordering::Release);
        self.live.set_negotiated_semver(None);
        if let Some(ref approvals) = self.live.owod_approvals {
            approvals.set_change_hook(None);
        }
    }
}

/// Validates a `hello` response against the client's offered protocol version range, failing
/// closed with [`CtlError::UnsupportedVersion`] on major mismatch or floor/ceiling violation.
pub fn validate_negotiated_hello(
    hello: &HelloParams,
    res: &HelloResult,
) -> Result<ProtocolVersion, CtlError> {
    res.validate()?;
    let negotiated = res.negotiated_protocol_version;
    if negotiated.major != hello.protocol_version.major
        || negotiated < hello.min_protocol_version
        || negotiated > hello.protocol_version
    {
        return Err(CtlError::UnsupportedVersion(UnsupportedVersionData::new(
            res.server_protocol_version.to_string(),
            res.server_min_protocol_version.to_string(),
            hello.protocol_version.to_string(),
        )));
    }
    Ok(negotiated)
}

fn run_connected_session(
    mut client: CtlClient<UnixStream>,
    live: &Arc<LiveService>,
    config: &CtlClientConfig,
    ledger: &Arc<ApprovalTokenLedger>,
    phase: &Arc<AtomicU8>,
    shutdown: &Arc<AtomicBool>,
    reconnect: &mut ReconnectMachine,
) -> SessionOutcome {
    let hello = HelloParams {
        protocol: owo_ctl::PROTOCOL_NAME.to_owned(),
        protocol_version: owo_ctl::PROTOCOL_VERSION,
        min_protocol_version: owo_ctl::MIN_PROTOCOL_VERSION,
        spec_version: None,
        max_frame_bytes: MAX_FRAME_BYTES as u32,
        role: PeerRole::Product,
        client: ClientIdentity {
            service_id: Some(SERVICE_NAME.to_owned()),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            pid: std::process::id(),
            instance_id: format!("print-{}", std::process::id()),
        },
        capabilities: PRINT_CAPABILITIES.iter().map(|s| (*s).to_owned()).collect(),
    };

    let hello_res = match client.handshake(&hello) {
        Ok(res) => res,
        Err(err) => return SessionOutcome::Disconnected(Some(err)),
    };
    let negotiated = match validate_negotiated_hello(&hello, &hello_res) {
        Ok(v) => v,
        Err(err) => return SessionOutcome::Disconnected(Some(err)),
    };

    let initial_service = live.snapshot();
    let mut last_gen = live.generation();
    let reg = build_register_params(
        &initial_service.fleet,
        &initial_service.policy,
        live.paths(),
    );
    if let Err(err) = reg.validate() {
        return SessionOutcome::Disconnected(Some(err));
    }
    let reg_map = match to_map(&reg) {
        Ok(m) => m,
        Err(err) => return SessionOutcome::Disconnected(Some(err)),
    };
    if let Err(err) = client.call("register", reg_map) {
        return SessionOutcome::Disconnected(Some(err));
    }

    reconnect.on_handshake_complete();
    let max_frame_bytes = client.max_frame_bytes();

    // Move to full-duplex split stream so outbound responses/heartbeats/events never stall on
    // inbound reads or long-running jobs.
    let stream = client.into_inner();
    let SplitStream {
        mut reader,
        mut writer,
    } = match SplitStream::split(stream) {
        Ok(s) => s,
        Err(err) => return SessionOutcome::Disconnected(Some(err)),
    };
    let _ = writer.set_write_timeout(Some(Duration::from_millis(WRITE_TIMEOUT_MS)));

    let (tx, rx) = mpsc::channel::<OutboundFrame>();
    let writer_failed = Arc::new(AtomicBool::new(false));
    let writer_failed_bg = Arc::clone(&writer_failed);
    let writer_handle = thread::spawn(move || {
        while let Ok(msg) = rx.recv() {
            if let Err(err) = write_frame(&mut writer, &msg.envelope, max_frame_bytes) {
                log_msg(
                    LogLevel::Warn,
                    "print::ctl",
                    "ctl.writer_error",
                    err.to_string(),
                );
                writer_failed_bg.store(true, Ordering::Release);
                break;
            }
            if let Some(done) = msg.flushed
                && let Err(err) = done.send(())
            {
                log_msg(
                    LogLevel::Debug,
                    "print::ctl",
                    "ctl.flush_waiter_dropped",
                    err.to_string(),
                );
            }
        }
    });

    let mut next_req_id: u64 = 5;

    // Subscribe to `config.print.changed`, `config.owo.changed`, and `logging.changed` over
    // `owod.sock` so owod's EVFILT_VNODE config broker drives hot-reloads with blake3 dedup.
    let sub = EventSubscribeParams {
        topics: vec![
            CONFIG_PRINT_CHANGED_TOPIC.to_owned(),
            CONFIG_OWO_CHANGED_TOPIC.to_owned(),
            LOGGING_CHANGED_TOPIC.to_owned(),
        ],
    };
    if sub.validate().is_ok()
        && let Ok(params) = to_map(&sub)
    {
        let id = next_req_id;
        next_req_id = next_req_id.saturating_add(2);
        let _sent = send_frame(
            &tx,
            Envelope::Req {
                id,
                method: "event.subscribe".to_owned(),
                params,
            },
            "event.subscribe",
        );
    }

    // Wire metadata-only approval lifecycle notifications before advertising `owod_connected`
    // so callers observing `Connected` never miss `print.approval.changed`.
    let state_dirty = Arc::new(AtomicBool::new(false));
    if let Some(ref owod_approvals) = live.owod_approvals {
        let tx_hook = tx.clone();
        let dirty_hook = Arc::clone(&state_dirty);
        owod_approvals.set_change_hook(Some(Arc::new(move |ev: ApprovalSyncEvent| {
            dirty_hook.store(true, Ordering::Release);
            if let Err(err) = emit_print_approval_changed(&tx_hook, &ev) {
                log_msg(
                    LogLevel::Warn,
                    "print::ctl",
                    "ctl.approval_event_dropped",
                    err,
                );
            }
        })));
    }

    live.set_negotiated_semver(Some(negotiated.to_string()));
    live.owod_connected.store(true, Ordering::Release);
    set_phase(phase, ClientPhase::Connected);
    let _connected_guard = ConnectedSessionGuard { live };

    let mut last_health_status = publish_health_and_readiness(&tx, &initial_service);
    let mut state_tracker = StatePublishTracker::new(config.state_debounce);
    for frame in state_tracker.collect_updates(&initial_service, Instant::now(), true) {
        if !send_frame(&tx, frame, "initial state.publish") {
            break;
        }
    }

    let mut last_heartbeat = Instant::now();
    let mut last_state_check = Instant::now();
    let mut last_state_publish_poll = Instant::now();

    let outcome = loop {
        if shutdown.load(Ordering::Acquire) {
            break SessionOutcome::Shutdown;
        }
        if writer_failed.load(Ordering::Acquire) {
            break SessionOutcome::Disconnected(Some(CtlError::io(
                "owod writer closed",
                io::Error::new(io::ErrorKind::BrokenPipe, "writer thread exited"),
            )));
        }

        let current_gen = live.generation();
        if current_gen != last_gen {
            last_gen = current_gen;
            let svc = live.snapshot();
            let updated_reg = build_register_params(&svc.fleet, &svc.policy, live.paths());
            if let Ok(params) = to_map(&updated_reg) {
                let id = next_req_id;
                next_req_id = next_req_id.saturating_add(2);
                let _sent = send_frame(
                    &tx,
                    Envelope::Req {
                        id,
                        method: "register".to_owned(),
                        params,
                    },
                    "register",
                );
            }
            last_health_status = publish_health_and_readiness(&tx, &svc);
            for frame in state_tracker.collect_updates(&svc, Instant::now(), true) {
                if !send_frame(&tx, frame, "reload state.publish") {
                    break;
                }
            }
            state_dirty.store(false, Ordering::Release);
            last_heartbeat = Instant::now();
            last_state_check = Instant::now();
            last_state_publish_poll = Instant::now();
        } else if last_heartbeat.elapsed() >= config.heartbeat_interval {
            let svc = live.snapshot();
            last_health_status = publish_health_and_readiness(&tx, &svc);
            last_heartbeat = Instant::now();
            last_state_check = Instant::now();
        } else if last_state_check.elapsed() >= Duration::from_secs(1) {
            let svc = live.snapshot();
            let cur_state = compute_health_readiness_key(&svc);
            if cur_state != last_health_status {
                last_health_status = publish_health_and_readiness(&tx, &svc);
                last_heartbeat = Instant::now();
            }
            last_state_check = Instant::now();
        }

        let dirty = state_dirty.swap(false, Ordering::AcqRel);
        if dirty || last_state_publish_poll.elapsed() >= config.state_poll_interval {
            let svc = live.snapshot();
            for frame in state_tracker.collect_updates(&svc, Instant::now(), false) {
                if !send_frame(&tx, frame, "periodic state.publish") {
                    break;
                }
            }
            last_state_publish_poll = Instant::now();
        }

        let ready = match wait_ready(
            reader.as_raw_fd(),
            PollInterest::Readable,
            Duration::from_millis(100),
        ) {
            Ok(r) => r,
            Err(err) => break SessionOutcome::Disconnected(Some(err)),
        };

        if !ready.readable {
            if ready.hangup {
                break SessionOutcome::Disconnected(None);
            }
            continue;
        }

        let env = match read_frame(&mut reader, max_frame_bytes) {
            Ok(e) => e,
            Err(err) => break SessionOutcome::Disconnected(Some(err)),
        };

        match env {
            Envelope::Ping { ts_ms } => {
                let _sent = send_frame(&tx, Envelope::Pong { ts_ms }, "pong");
            }
            Envelope::Pong { .. } | Envelope::ResOk { .. } | Envelope::ResErr { .. } => {}
            Envelope::Req { id, method, params } => {
                let svc = live.snapshot();
                match method.as_str() {
                    "command.invoke" => {
                        handle_command_invoke(id, params, &svc, live, ledger, &tx);
                    }
                    "update.prepare" => {
                        let res = handle_update_prepare(params, &svc);
                        send_result(&tx, id, res);
                    }
                    "update.drain" => {
                        let (res, exiting) =
                            handle_update_drain(params, &svc, &tx, phase, shutdown);
                        send_result(&tx, id, res);
                        if exiting {
                            break SessionOutcome::Shutdown;
                        }
                    }
                    "lifecycle.close_windows" => {
                        let res = handle_lifecycle_close_windows(params);
                        send_result(&tx, id, res);
                    }
                    "lifecycle.quit" => match handle_lifecycle_quit(params) {
                        Ok(result) => {
                            // Normative [LIFE-01] ACK-before-exit contract: flush `{ accepted: true,
                            // exiting: true }` onto `owod.sock` before signalling shutdown or teardown.
                            send_result_and_flush(
                                &tx,
                                id,
                                result,
                                Duration::from_millis(WRITE_TIMEOUT_MS),
                            );
                            set_phase(phase, ClientPhase::Draining);
                            shutdown.store(true, Ordering::Release);
                            break SessionOutcome::Shutdown;
                        }
                        Err(err) => send_err(&tx, id, err),
                    },
                    _ => {
                        send_err(
                            &tx,
                            id,
                            make_error(
                                ErrorCode::MethodNotFound,
                                format!("unsupported method '{method}'"),
                            ),
                        );
                    }
                }
            }
            Envelope::Notify { method, params, .. } => match method.as_str() {
                "config.changed" | "config.print.changed" | "config.owo.changed" => {
                    if let Ok(parsed) =
                        serde_json::from_value::<ConfigChangedParams>(Value::Object(params))
                        && parsed.validate().is_ok()
                        && live.handle_config_changed(&parsed)
                    {
                        let mut fields = Map::new();
                        fields.insert("file".to_owned(), Value::String(parsed.file));
                        fields.insert("via".to_owned(), Value::String(method));
                        log_emit(LogLevel::Info, "print::config", "config.reloaded", fields);
                    }
                }
                "logging.changed" => {
                    if live.handle_logging_changed(&params) {
                        log_msg(
                            LogLevel::Info,
                            "print::logging",
                            "logging.reloaded",
                            "via logging.changed",
                        );
                    }
                }
                "event.emit" => {
                    if let Ok(ev) = serde_json::from_value::<EventEmitParams>(Value::Object(params))
                    {
                        if ev.topic == LOGGING_CHANGED_TOPIC {
                            if live.handle_logging_changed(&ev.payload) {
                                log_msg(
                                    LogLevel::Info,
                                    "print::logging",
                                    "logging.reloaded",
                                    "via event.emit logging.changed",
                                );
                            }
                        } else if (ev.topic == CONFIG_PRINT_CHANGED_TOPIC
                            || ev.topic == CONFIG_OWO_CHANGED_TOPIC
                            || ev.topic == "config.changed"
                            || ev.topic == "config.mcp_policy.changed")
                            && let Ok(parsed) = serde_json::from_value::<ConfigChangedParams>(
                                Value::Object(ev.payload),
                            )
                            && parsed.validate().is_ok()
                            && live.handle_config_changed(&parsed)
                        {
                            let mut fields = Map::new();
                            fields.insert("file".to_owned(), Value::String(parsed.file));
                            fields.insert("via".to_owned(), Value::String(ev.topic));
                            log_emit(LogLevel::Info, "print::config", "config.reloaded", fields);
                        }
                    }
                }
                "hub.draining" => {
                    let reconnect_after_ms =
                        serde_json::from_value::<HubDrainingParams>(Value::Object(params))
                            .ok()
                            .map_or(150, |p| p.reconnect_after_ms.clamp(100, 250));
                    break SessionOutcome::HubDraining { reconnect_after_ms };
                }
                "ctl.evicted" => {
                    let is_draining = params
                        .get("reason")
                        .and_then(Value::as_str)
                        .is_some_and(|r| r == "hub_draining");
                    if is_draining {
                        let reconnect_after_ms = params
                            .get("reconnect_after_ms")
                            .and_then(Value::as_u64)
                            .unwrap_or(150)
                            .clamp(100, 250);
                        break SessionOutcome::HubDraining { reconnect_after_ms };
                    }
                    break SessionOutcome::Disconnected(None);
                }
                _ => {}
            },
            _ => {}
        }
    };

    drop(_connected_guard);
    drop(tx);
    let _ = writer_handle.join();
    outcome
}

fn compute_health_readiness_key(service: &PrintService) -> (ServiceHealthStatus, ReadinessState) {
    let health = if service.is_degraded() {
        ServiceHealthStatus::Degraded
    } else {
        ServiceHealthStatus::Healthy
    };
    let busy = service
        .printing_plates()
        .map(|plates| !plates.is_empty())
        .unwrap_or(false);
    let readiness = if busy {
        ReadinessState::Busy
    } else {
        ReadinessState::Ready
    };
    (health, readiness)
}

fn publish_health_and_readiness(
    tx: &Sender<OutboundFrame>,
    service: &PrintService,
) -> (ServiceHealthStatus, ReadinessState) {
    let (status, readiness) = compute_health_readiness_key(service);
    let ts_ms = Some(system_unix_ms());

    let health = HealthReportParams {
        service_id: SERVICE_NAME.to_owned(),
        status,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        uptime_secs: service.uptime_secs(),
        heartbeat_age_ms: Some(0),
        ui_hang_count: None,
        subsystems: vec![
            SubsystemHealth {
                name: "fleet".to_owned(),
                status,
                detail: Some(format!(
                    "{} printers ({} backends)",
                    service.fleet.printers.len(),
                    service.backends.len()
                )),
            },
            SubsystemHealth {
                name: "slicer".to_owned(),
                status: if service.slicer.is_some() {
                    ServiceHealthStatus::Healthy
                } else {
                    ServiceHealthStatus::Degraded
                },
                detail: Some(if service.slicer.is_some() {
                    "available".to_owned()
                } else {
                    "unavailable".to_owned()
                }),
            },
        ],
        last_error: None,
    };
    if let Ok(params) = to_map(&health) {
        let _sent = send_frame(
            tx,
            Envelope::Notify {
                method: "health.report".to_owned(),
                seq: None,
                ts_ms,
                params,
            },
            "health.report",
        );
    }

    let readiness_params = UpdateReadinessParams {
        service_id: SERVICE_NAME.to_owned(),
        readiness,
        busy_reason: (readiness == ReadinessState::Busy).then(|| "active_print_job".to_owned()),
    };
    if let Ok(params) = to_map(&readiness_params) {
        let _sent = send_frame(
            tx,
            Envelope::Notify {
                method: "update.readiness".to_owned(),
                seq: None,
                ts_ms,
                params,
            },
            "update.readiness",
        );
    }

    (status, readiness)
}

fn handle_update_prepare(
    raw_params: Map<String, Value>,
    service: &PrintService,
) -> Result<Map<String, Value>, ErrorObject> {
    let params: UpdatePrepareParams = serde_json::from_value(Value::Object(raw_params))
        .map_err(|err| make_error(ErrorCode::InvalidParams, format!("update.prepare: {err}")))?;
    params.validate().map_err(|err| err.to_error_object())?;

    let printing = service
        .printing_plates()
        .map_err(|err| make_error(ErrorCode::InternalError, err))?;
    let force = params.force.unwrap_or(false);
    let result = if !printing.is_empty() && !force {
        UpdatePrepareResult {
            ready: false,
            busy_reason: Some("active_print_job".to_owned()),
            retry_after_ms: Some(15_000),
        }
    } else {
        UpdatePrepareResult {
            ready: true,
            busy_reason: None,
            retry_after_ms: None,
        }
    };
    result.validate().map_err(|err| err.to_error_object())?;
    to_map(&result).map_err(|err| err.to_error_object())
}

fn handle_update_drain(
    raw_params: Map<String, Value>,
    service: &PrintService,
    tx: &Sender<OutboundFrame>,
    phase: &Arc<AtomicU8>,
    shutdown: &Arc<AtomicBool>,
) -> (Result<Map<String, Value>, ErrorObject>, bool) {
    let params: UpdateDrainParams = match serde_json::from_value(Value::Object(raw_params)) {
        Ok(p) => p,
        Err(err) => {
            return (
                Err(make_error(
                    ErrorCode::InvalidParams,
                    format!("update.drain: {err}"),
                )),
                false,
            );
        }
    };
    if let Err(err) = params.validate() {
        return (Err(err.to_error_object()), false);
    }

    let force = params.force.unwrap_or(false);
    if !force
        && service
            .printing_plates()
            .is_ok_and(|plates| !plates.is_empty())
    {
        let busy = UpdateDrainResult {
            ready: false,
            flushed: Some(false),
            exiting: Some(false),
            busy_reason: Some("active_print_job".to_owned()),
        };
        return (to_map(&busy).map_err(|err| err.to_error_object()), false);
    }

    set_phase(phase, ClientPhase::Draining);
    let readiness = UpdateReadinessParams {
        service_id: SERVICE_NAME.to_owned(),
        readiness: ReadinessState::Draining,
        busy_reason: Some("update_drain".to_owned()),
    };
    if let Ok(map) = to_map(&readiness) {
        let _sent = send_frame(
            tx,
            Envelope::Notify {
                method: "update.readiness".to_owned(),
                seq: None,
                ts_ms: Some(system_unix_ms()),
                params: map,
            },
            "update.readiness (draining)",
        );
    }

    let result = UpdateDrainResult {
        ready: true,
        flushed: Some(true),
        exiting: Some(true),
        busy_reason: None,
    };
    if let Err(err) = result.validate() {
        return (Err(err.to_error_object()), false);
    }
    shutdown.store(true, Ordering::Release);
    (to_map(&result).map_err(|err| err.to_error_object()), true)
}

fn handle_lifecycle_close_windows(
    raw_params: Map<String, Value>,
) -> Result<Map<String, Value>, ErrorObject> {
    let params: LifecycleCloseWindowsParams = serde_json::from_value(Value::Object(raw_params))
        .map_err(|err| {
            make_error(
                ErrorCode::InvalidParams,
                format!("lifecycle.close_windows: {err}"),
            )
        })?;
    params.validate().map_err(|err| err.to_error_object())?;
    let result = LifecycleCloseWindowsResult {
        closed_count: 0,
        hidden: None,
    };
    result.validate().map_err(|err| err.to_error_object())?;
    to_map(&result).map_err(|err| err.to_error_object())
}

fn handle_lifecycle_quit(
    raw_params: Map<String, Value>,
) -> Result<Map<String, Value>, ErrorObject> {
    let params: LifecycleQuitParams = serde_json::from_value(Value::Object(raw_params))
        .map_err(|err| make_error(ErrorCode::InvalidParams, format!("lifecycle.quit: {err}")))?;
    params.validate().map_err(|err| err.to_error_object())?;
    let result = LifecycleQuitResult::ack();
    result.validate().map_err(|err| err.to_error_object())?;
    to_map(&result).map_err(|err| err.to_error_object())
}

fn handle_command_invoke(
    id: u64,
    raw_params: Map<String, Value>,
    service: &Arc<PrintService>,
    live: &Arc<LiveService>,
    ledger: &Arc<ApprovalTokenLedger>,
    tx: &Sender<OutboundFrame>,
) {
    let started = Instant::now();
    let params: CommandInvokeParams = match serde_json::from_value(Value::Object(raw_params)) {
        Ok(p) => p,
        Err(err) => {
            send_err(
                tx,
                id,
                make_error(ErrorCode::InvalidParams, format!("command.invoke: {err}")),
            );
            return;
        }
    };
    if let Err(err) = params.validate() {
        send_err(tx, id, err.to_error_object());
        return;
    }

    // RULE-036: scan inbound command arguments for secrets before any dispatch.
    if let Err(reason) = scan_json_for_secrets(&Value::Object(params.arguments.clone())) {
        send_err(tx, id, make_error(ErrorCode::SecretRejected, reason));
        return;
    }

    if !params.command.starts_with("print.") {
        send_err(
            tx,
            id,
            make_error(
                ErrorCode::MethodNotFound,
                format!("unknown command '{}'", params.command),
            ),
        );
        return;
    }

    // Non-blocking long-job dispatch for slice_model & cad_to_plate so owod.sock never stalls.
    if is_async_job_command(&params.command) {
        if let ToolDecision::Deny(reason) = service.policy.decide(&params.command) {
            send_err(tx, id, make_error(ErrorCode::PolicyDenied, reason));
            return;
        }
        dispatch_async_job(id, params, Arc::clone(service), tx.clone());
        return;
    }

    // Physical & build-plate gate enforcement (default-open allow, opt-in prompt-user/deny).
    if is_physical_or_plate_gate(&params.command) {
        let res = handle_physical_command(params, service, ledger, started);
        send_result(tx, id, res);
        return;
    }

    // Lifecycle & fleet actions for unified `owo print <action>` CLI parity.
    if let Some(action) = params.command.strip_prefix("print.")
        && let Some(res) = handle_lifecycle_or_fleet(action, &params, service, live, started)
    {
        send_result(tx, id, res);
        return;
    }

    // Remaining read/write Service RPC tools.
    let Some(legacy_tool) = command_to_legacy_tool(&params.command) else {
        send_err(
            tx,
            id,
            make_error(
                ErrorCode::MethodNotFound,
                format!("unknown command '{}'", params.command),
            ),
        );
        return;
    };

    if let ToolDecision::Deny(reason) = service.policy.decide(&legacy_tool) {
        send_err(tx, id, make_error(ErrorCode::PolicyDenied, reason));
        return;
    }

    let res = run_legacy_tool(
        &params.command,
        &legacy_tool,
        params.arguments,
        service,
        started,
    );
    send_result(tx, id, res);
}

fn dispatch_async_job(
    id: u64,
    params: CommandInvokeParams,
    service: Arc<PrintService>,
    tx: Sender<OutboundFrame>,
) {
    let Some(legacy_tool) = command_to_legacy_tool(&params.command) else {
        send_err(
            &tx,
            id,
            make_error(
                ErrorCode::MethodNotFound,
                format!("unknown async command '{}'", params.command),
            ),
        );
        return;
    };
    let seq = ASYNC_JOB_SEQ.fetch_add(1, Ordering::Relaxed);
    let job_id = format!("slice-{seq}");

    let command = params.command;
    let arguments = params.arguments;
    let printer_id = arguments
        .get("printer_id")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    service
        .jobs
        .insert_queued(job_id.clone(), command.clone(), printer_id.clone());

    let mut immediate = Map::new();
    immediate.insert("job_id".to_owned(), json!(job_id));
    immediate.insert("status".to_owned(), json!("queued"));
    immediate.insert("event_topic".to_owned(), json!(PRINT_JOB_STATE_TOPIC));
    let invoke_res = CommandInvokeResult {
        command: command.clone(),
        service_id: SERVICE_NAME.to_owned(),
        duration_ms: Some(0),
        output: immediate,
    };
    send_result(
        &tx,
        id,
        to_map(&invoke_res).map_err(|e| e.to_error_object()),
    );

    thread::spawn(move || {
        let _ = set_current_thread_utility_qos();
        service.jobs.mark_running(&job_id);
        let tool_res = service.call(&legacy_tool, Value::Object(arguments));
        let mut payload = Map::new();
        payload.insert("job_id".to_owned(), json!(job_id));
        payload.insert("command".to_owned(), json!(command));
        if let Some(pid) = printer_id {
            payload.insert("printer_id".to_owned(), json!(pid));
        }
        payload.insert("ts_unix_ms".to_owned(), json!(system_unix_ms()));

        if tool_res.is_error {
            let err_msg = tool_res
                .content
                .first()
                .map(|c| c.text.as_str())
                .unwrap_or("job failed");
            service.jobs.mark_failed(&job_id, err_msg);
            payload.insert("state".to_owned(), json!("failed"));
            payload.insert("error".to_owned(), json!(truncate_utf8(err_msg, 512)));
        } else {
            payload.insert("state".to_owned(), json!("completed"));
            let raw_text = tool_res
                .content
                .first()
                .map(|c| c.text.as_str())
                .unwrap_or("{}");
            let parsed_val: Value =
                serde_json::from_str(raw_text).unwrap_or_else(|_| json!({ "text": raw_text }));
            service.jobs.mark_completed(&job_id, parsed_val.clone());
            if let Some(out) = parsed_val
                .get("output_path")
                .or_else(|| parsed_val.pointer("/plan/output_path"))
                .and_then(Value::as_str)
            {
                payload.insert("output_path".to_owned(), json!(truncate_utf8(out, 1024)));
            }
            if let Some(plates) = parsed_val
                .pointer("/manifest/plates")
                .or_else(|| parsed_val.get("plates"))
                .and_then(Value::as_array)
            {
                payload.insert("plate_count".to_owned(), json!(plates.len()));
            }
        }

        if let Err(err) = emit_print_job_state(&tx, payload) {
            log_msg(LogLevel::Warn, "print::ctl", "ctl.job_event_dropped", err);
        }
    });
}

/// Validates and emits a metadata-only `owo-ctl/v1` `event.emit` (`<= 4_096` B, `RULE-036`-scanned).
fn emit_event(
    tx: &Sender<OutboundFrame>,
    topic: &str,
    payload: Map<String, Value>,
) -> Result<(), String> {
    validate_event_payload(&payload)?;
    let event = EventEmitParams {
        topic: topic.to_owned(),
        source_service: SERVICE_NAME.to_owned(),
        payload,
    };
    event.validate().map_err(|err| err.to_string())?;
    let params = to_map(&event).map_err(|err| err.to_string())?;
    tx.send(OutboundFrame {
        envelope: Envelope::Notify {
            method: "event.emit".to_owned(),
            seq: None,
            ts_ms: Some(system_unix_ms()),
            params,
        },
        flushed: None,
    })
    .map_err(|err| format!("send event.emit: {err}"))
}

fn emit_print_job_state(
    tx: &Sender<OutboundFrame>,
    payload: Map<String, Value>,
) -> Result<(), String> {
    emit_event(tx, PRINT_JOB_STATE_TOPIC, payload)
}

fn emit_print_approval_changed(
    tx: &Sender<OutboundFrame>,
    ev: &ApprovalSyncEvent,
) -> Result<(), String> {
    emit_event(tx, PRINT_APPROVAL_CHANGED_TOPIC, ev.to_payload_map())
}

fn handle_physical_command(
    params: CommandInvokeParams,
    service: &PrintService,
    ledger: &ApprovalTokenLedger,
    started: Instant,
) -> Result<Map<String, Value>, ErrorObject> {
    let Some(expected_tool) = command_to_legacy_tool(&params.command) else {
        return Err(make_error(
            ErrorCode::MethodNotFound,
            format!("unknown physical command '{}'", params.command),
        ));
    };

    match service.policy.decide(&expected_tool) {
        ToolDecision::Deny(reason) => return Err(make_error(ErrorCode::PolicyDenied, reason)),
        ToolDecision::Allow => {
            return run_legacy_tool(
                &params.command,
                &expected_tool,
                params.arguments,
                service,
                started,
            );
        }
        ToolDecision::PromptUser => {}
    }

    match params.approval_token.as_deref() {
        None => {
            // Stage a Micro-Approval Card in FileApprovalQueue; NEVER executes hardware mutations.
            let staged = service.call(&expected_tool, Value::Object(params.arguments.clone()));
            let raw_text = staged
                .content
                .first()
                .map(|c| c.text.as_str())
                .unwrap_or("staging failed");
            if staged.is_error {
                return Err(make_error(ErrorCode::InvalidParams, raw_text));
            }
            let parsed: Value = serde_json::from_str(raw_text).map_err(|err| {
                make_error(
                    ErrorCode::InternalError,
                    format!("invalid staged approval json: {err}"),
                )
            })?;
            let approval_id = parsed
                .get("approval_id")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    make_error(
                        ErrorCode::InternalError,
                        "staged physical tool did not return approval_id",
                    )
                })?;

            ledger.record_staged(approval_id, &params.command, &params.arguments);

            let mut data = Map::new();
            data.insert("ui_surface".to_owned(), json!("print"));
            data.insert("ui_command".to_owned(), json!("owo ui print"));
            data.insert("command".to_owned(), json!(params.command));
            Err(make_error(
                ErrorCode::ApprovalRequired,
                "Physical printer action requires human Pillar 5 Micro-Approval Card confirmation",
            )
            .with_approval_id(approval_id)
            .with_data(data))
        }
        Some(token) => {
            // Pillar 5 fail-closed check: only a card already human-approved in `owo ui print`
            // (`approve.rs`) matching this exact command + canonical arguments may be redeemed,
            // and strictly once. Pending/unapproved cards fail closed with UNAUTHORIZED.
            let record = ledger.verify_and_consume_approved(
                service,
                token,
                &params.command,
                &expected_tool,
                &params.arguments,
            )?;

            let output = value_to_output_map(json!({
                "approval_id": record.id.as_str(),
                "status": "approved",
                "printer_id": record.action.printer_id.as_str(),
                "outcome": record.outcome,
            }));
            finish_invoke_result(&params.command, output, started)
        }
    }
}

fn handle_lifecycle_or_fleet(
    action: &str,
    params: &CommandInvokeParams,
    service: &PrintService,
    live: &Arc<LiveService>,
    started: Instant,
) -> Option<Result<Map<String, Value>, ErrorObject>> {
    let out: Result<Map<String, Value>, ErrorObject> = match action {
        "version" => Ok(value_to_output_map(json!({
            "service": SERVICE_NAME,
            "version": env!("CARGO_PKG_VERSION"),
            "pid": std::process::id(),
            "protocol_semver": owo_ctl::PROTOCOL_VERSION_STR,
            "min_protocol_semver": owo_ctl::MIN_PROTOCOL_VERSION_STR,
            "negotiated_semver": live.negotiated_semver(),
            "service_rpc_version": SERVICE_RPC_VERSION,
            "service_rpc_semver": SERVICE_RPC_SEMVER,
        }))),
        "health" => {
            let status = if service.is_degraded() {
                "degraded"
            } else {
                "healthy"
            };
            Ok(value_to_output_map(json!({
                "status": status,
                "service": SERVICE_NAME,
                "version": env!("CARGO_PKG_VERSION"),
                "uptime_secs": service.uptime_secs(),
                "printers": service.fleet.printers.len(),
                "backends_connected": service.backends.len(),
                "slicer_available": service.slicer.is_some(),
                "config_error": service.config_error,
                "policy_error": service.policy.policy_error(),
                "negotiated_semver": live.negotiated_semver(),
            })))
        }
        "fleet_list" => run_fleet_cmd(live, &["list".to_owned()], ErrorCode::InternalError),
        "fleet_set_default" => {
            if let ToolDecision::Deny(reason) = service.policy.decide("print.fleet_set_default") {
                return Some(Err(make_error(ErrorCode::PolicyDenied, reason)));
            }
            require_str(&params.arguments, "printer_id").and_then(|id| {
                let res = run_fleet_cmd(
                    live,
                    &["set-default".to_owned(), id.to_owned()],
                    ErrorCode::InvalidParams,
                )?;
                let _ = live.reload_print_toml();
                Ok(res)
            })
        }
        "fleet_test" => require_str(&params.arguments, "printer_id").and_then(|id| {
            run_fleet_cmd(
                live,
                &["test".to_owned(), id.to_owned()],
                ErrorCode::Unavailable,
            )
        }),
        "validate_ip" => {
            require_str(&params.arguments, "ip").map(|ip_str| match LanIpValidator::parse(ip_str) {
                Ok(ip) => value_to_output_map(json!({ "valid": true, "ip": ip.to_string() })),
                Err(err) => {
                    value_to_output_map(json!({ "valid": false, "error": err.to_string() }))
                }
            })
        }
        "validate_id" => require_str(&params.arguments, "printer_id").map(|id_str| {
            match PrinterId::parse(id_str) {
                Ok(id) => value_to_output_map(json!({ "valid": true, "printer_id": id.as_str() })),
                Err(err) => {
                    value_to_output_map(json!({ "valid": false, "error": err.to_string() }))
                }
            }
        }),
        _ => return None,
    };

    Some(out.and_then(|output| finish_invoke_result(&params.command, output, started)))
}

fn require_str<'a>(args: &'a Map<String, Value>, key: &str) -> Result<&'a str, ErrorObject> {
    args.get(key).and_then(Value::as_str).ok_or_else(|| {
        make_error(
            ErrorCode::InvalidParams,
            format!("missing required string argument '{key}'"),
        )
    })
}

fn run_fleet_cmd(
    live: &LiveService,
    args: &[String],
    err_code: ErrorCode,
) -> Result<Map<String, Value>, ErrorObject> {
    let mut no_prompt = || Err("access code prompt not available over owod.sock".to_owned());
    let env = FleetEnv {
        config: live.paths().print_config(),
        credentials: Arc::clone(&live.credentials),
        read_access_code: &mut no_prompt,
    };
    fleet_cmd::run(args, env)
        .map(|text| value_to_output_map(json!({ "output": text })))
        .map_err(|err| make_error(err_code, err))
}

fn run_legacy_tool(
    command: &str,
    legacy_tool: &str,
    arguments: Map<String, Value>,
    service: &PrintService,
    started: Instant,
) -> Result<Map<String, Value>, ErrorObject> {
    let tool_res = service.call(legacy_tool, Value::Object(arguments));
    let raw_text = tool_res
        .content
        .first()
        .map(|c| c.text.as_str())
        .unwrap_or("");
    if tool_res.is_error {
        return Err(make_error(ErrorCode::InvalidParams, raw_text));
    }
    let parsed: Value =
        serde_json::from_str(raw_text).unwrap_or_else(|_| json!({ "text": raw_text }));
    let output = sanitize_ctl_output(command, value_to_output_map(parsed), &service.artifacts_dir)
        .map_err(|err| make_error(ErrorCode::InternalError, err))?;
    finish_invoke_result(command, output, started)
}

fn finish_invoke_result(
    command: &str,
    output: Map<String, Value>,
    started: Instant,
) -> Result<Map<String, Value>, ErrorObject> {
    let val = Value::Object(output.clone());
    if let Err(reason) = scan_json_for_secrets(&val) {
        return Err(make_error(ErrorCode::SecretRejected, reason));
    }
    if let Err(reason) = check_no_data_plane_blobs(&val) {
        return Err(make_error(ErrorCode::PolicyDenied, reason));
    }
    let result = CommandInvokeResult {
        command: command.to_owned(),
        service_id: SERVICE_NAME.to_owned(),
        duration_ms: Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)),
        output,
    };
    to_map(&result).map_err(|err| err.to_error_object())
}

fn make_error(code: ErrorCode, msg: impl AsRef<str>) -> ErrorObject {
    let raw = msg.as_ref();
    let bounded = if raw.is_empty() {
        "command failed".to_owned()
    } else {
        truncate_utf8(raw, 1024)
    };
    ErrorObject::new(code, bounded)
}

struct OutboundFrame {
    envelope: Envelope,
    flushed: Option<SyncSender<()>>,
}

fn send_frame(tx: &Sender<OutboundFrame>, frame: Envelope, context: &str) -> bool {
    let msg = OutboundFrame {
        envelope: frame,
        flushed: None,
    };
    if let Err(err) = tx.send(msg) {
        let mut fields = Map::new();
        fields.insert("context".to_owned(), Value::String(context.to_owned()));
        fields.insert("error".to_owned(), Value::String(err.to_string()));
        log_emit(LogLevel::Warn, "print::ctl", "ctl.outbound_closed", fields);
        return false;
    }
    true
}

fn send_result_and_flush(
    tx: &Sender<OutboundFrame>,
    id: u64,
    result: Map<String, Value>,
    timeout: Duration,
) {
    let (done_tx, done_rx) = mpsc::sync_channel::<()>(1);
    let msg = OutboundFrame {
        envelope: Envelope::ResOk { id, result },
        flushed: Some(done_tx),
    };
    if let Err(err) = tx.send(msg) {
        log_msg(
            LogLevel::Warn,
            "print::ctl",
            "ctl.quit_ack_send_failed",
            err.to_string(),
        );
        return;
    }
    if let Err(err) = done_rx.recv_timeout(timeout) {
        log_msg(
            LogLevel::Warn,
            "print::ctl",
            "ctl.quit_ack_flush_timeout",
            err.to_string(),
        );
    }
}

fn send_result(tx: &Sender<OutboundFrame>, id: u64, res: Result<Map<String, Value>, ErrorObject>) {
    match res {
        Ok(result) => {
            let _sent = send_frame(tx, Envelope::ResOk { id, result }, "response ok");
        }
        Err(error) => send_err(tx, id, error),
    }
}

fn send_err(tx: &Sender<OutboundFrame>, id: u64, error: ErrorObject) {
    let _sent = send_frame(tx, Envelope::ResErr { id, error }, "response err");
}

fn value_to_output_map(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        other => {
            let mut map = Map::new();
            map.insert("value".to_owned(), other);
            map
        }
    }
}

fn to_map<T: Serialize>(value: &T) -> Result<Map<String, Value>, CtlError> {
    match serde_json::to_value(value)
        .map_err(|err| CtlError::InvalidFrame(format!("serialize payload: {err}")))?
    {
        Value::Object(map) => Ok(map),
        _ => Err(CtlError::InvalidFrame(
            "serialized payload is not a JSON object".into(),
        )),
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}
