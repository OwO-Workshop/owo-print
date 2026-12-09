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
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use owo_ctl::{
    BackoffConfig, ClientIdentity, CommandInvokeParams, CommandInvokeResult, ConfigChangedParams,
    ConfigFile, CtlClient, CtlError, DirWatcher, Envelope, ErrorCode, ErrorObject, EventEmitParams,
    EventTopic, HANDSHAKE_TIMEOUT_MS, HealthReportParams, HelloParams, HubDrainingParams,
    MAX_FRAME_BYTES, PING_INTERVAL_MS, PeerAuthPolicy, PeerRole, PollInterest, ReadinessState,
    ReconnectMachine, ServiceHealthStatus, SplitStream, SubsystemHealth, ThemeSetParams,
    UpdateDrainParams, UpdateDrainResult, UpdatePrepareParams, UpdatePrepareResult,
    UpdateReadinessParams, WRITE_TIMEOUT_MS, read_frame, resolve_socket_path, wait_ready,
    write_frame,
};
use owo_print_core::{
    ApprovalDecision, CredentialStore, LanIpValidator, MAX_CONFIG_TOML_BYTES, PrinterId,
    system_unix_ms,
};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::ctl_manifest::{
    PRINT_CAPABILITIES, PRINT_JOB_STATE_TOPIC, build_register_params, command_to_legacy_tool,
    is_async_job_command, is_physical_or_plate_gate,
};
use crate::ctl_security::{
    ApprovalTokenLedger, sanitize_ctl_output, scan_json_for_secrets, validate_event_payload,
};
use crate::daemon::{set_current_thread_utility_qos, slicer_from_config};
use crate::descriptor::SERVICE_NAME;
use crate::fleet_cmd::{self, FleetEnv};
use crate::paths::Paths;
use crate::secure_fs::read_private_file;
use crate::service::{PrintService, load_fleet};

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

/// Outcome of attempting to reload `print.toml` from disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadOutcome {
    /// File bytes matched the last loaded SHA-256; skipped reload.
    Unchanged,
    /// Config changed and `PrintService` was atomically swapped.
    Reloaded,
}

#[derive(Debug, Default)]
struct ReloadState {
    last_print_toml_sha256: Option<[u8; 32]>,
    last_config_changed: HashMap<ConfigFile, String>,
    generation: u64,
}

/// Thread-safe hot-reloadable container around [`PrintService`].
///
/// Preserves `PrintService`'s direct fields for all existing standalone tests while allowing
/// `owo-printd` to atomically swap fleet config on `kqueue` or `config.changed` events.
pub struct LiveService {
    current: RwLock<Arc<PrintService>>,
    paths: Paths,
    credentials: Arc<dyn CredentialStore>,
    reload_state: Mutex<ReloadState>,
}

impl LiveService {
    /// Creates a new `LiveService` wrapping the initial `service`, recording the current
    /// `print.toml` content hash so initial watcher events do not trigger a redundant reload.
    #[must_use]
    pub fn new(
        service: Arc<PrintService>,
        paths: Paths,
        credentials: Arc<dyn CredentialStore>,
    ) -> Self {
        let initial_hash = hash_print_toml(&paths.print_config());
        Self {
            current: RwLock::new(service),
            paths,
            credentials,
            reload_state: Mutex::new(ReloadState {
                last_print_toml_sha256: initial_hash,
                last_config_changed: HashMap::new(),
                generation: 1,
            }),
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

    /// Reloads `~/.config/owo/print.toml` if its content SHA-256 changed since the last load.
    pub fn reload_print_toml(&self) -> ReloadOutcome {
        let current_hash = hash_print_toml(&self.paths.print_config());
        {
            let state = match self.reload_state.lock() {
                Ok(g) => g,
                Err(_) => return ReloadOutcome::Unchanged,
            };
            if state.last_print_toml_sha256 == current_hash {
                return ReloadOutcome::Unchanged;
            }
        }

        let (fleet, config_error) = load_fleet(&self.paths.print_config());
        if let Some(ref err) = config_error {
            eprintln!("owo-printd: hot reload: {err}");
        }
        let mut next = PrintService::new(fleet, &self.paths);
        next.config_error = config_error;
        for skipped in next.register_backends(Arc::clone(&self.credentials)) {
            eprintln!("owo-printd: hot reload: {skipped}");
        }
        match slicer_from_config(&next.fleet.slicer) {
            Ok(slicer) => next.slicer = Some(Arc::new(slicer)),
            Err(err) => eprintln!("owo-printd: hot reload: slicing disabled: {err}"),
        }

        match self.current.write() {
            Ok(mut guard) => *guard = Arc::new(next),
            Err(poisoned) => *poisoned.into_inner() = Arc::new(next),
        }

        if let Ok(mut state) = self.reload_state.lock() {
            state.last_print_toml_sha256 = current_hash;
            state.generation = state.generation.saturating_add(1);
        }
        ReloadOutcome::Reloaded
    }

    /// Handles an inbound `owod` `config.changed` notification, deduplicating by `(file, blake3)`
    /// to suppress echo reloads. Returns `true` if `print.toml` was actually reloaded.
    pub fn handle_config_changed(&self, params: &ConfigChangedParams) -> bool {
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
                .insert(params.file, params.blake3.clone());
        }

        if params.file == ConfigFile::PrintToml {
            self.reload_print_toml() == ReloadOutcome::Reloaded
        } else {
            false
        }
    }
}

fn hash_print_toml(path: &Path) -> Option<[u8; 32]> {
    let raw = read_private_file(path, MAX_CONFIG_TOML_BYTES as u64).ok()??;
    let digest = Sha256::digest(raw.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Some(out)
}

/// Spawns a standalone `QOS_CLASS_UTILITY` `kqueue` (`EVFILT_VNODE`) watcher on
/// `~/.config/owo` so `print.toml` hot-reloads even when `owod` is absent (`OWOD.md` §2.7).
pub fn spawn_config_watcher(live: Arc<LiveService>, shutdown: Arc<AtomicBool>) -> JoinHandle<()> {
    thread::spawn(move || {
        if let Err(err) = set_current_thread_utility_qos() {
            eprintln!("owo-printd: config watcher qos: {err}");
        }
        let config_dir = live.paths().config_dir();
        let mut watcher: Option<DirWatcher> = None;
        while !shutdown.load(Ordering::Acquire) {
            if watcher.is_none() {
                match DirWatcher::new(&config_dir) {
                    Ok(w) => watcher = Some(w),
                    Err(CtlError::SymlinkRefused(p)) => {
                        eprintln!(
                            "owo-printd: config watcher halted: refused symlink at {}",
                            p.display()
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
                        if live.reload_print_toml() == ReloadOutcome::Reloaded {
                            eprintln!("owo-printd: reloaded print.toml via kqueue");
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
}

impl CtlClientConfig {
    /// Production defaults resolving `owod.sock` via `owo_ctl::resolve_socket_path`.
    pub fn default_from_env() -> Result<Self, CtlError> {
        Ok(Self {
            owod_socket_path: resolve_socket_path()?,
            heartbeat_interval: Duration::from_millis(PING_INTERVAL_MS),
            backoff: BackoffConfig::default(),
            peer_auth_policy: PeerAuthPolicy::default(),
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
    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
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
            eprintln!("owo-printd: owod client qos: {err}");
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
    let mut dir_watcher = config
        .owod_socket_path
        .parent()
        .and_then(|dir| DirWatcher::new(dir).ok());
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
                    eprintln!(
                        "owo-printd: owod.sock client SecurityHalted (fail-closed, no retries): {err}"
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
                        eprintln!(
                            "owo-printd: owod.sock session SecurityHalted (fail-closed, no retries): {e}"
                        );
                        set_phase(&phase, ClientPhase::SecurityHalted);
                        return;
                    }
                    eprintln!("owo-printd: owod.sock disconnected: {e}");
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
    watcher: Option<&mut DirWatcher>,
    shutdown: &AtomicBool,
) {
    if shutdown.load(Ordering::Acquire) {
        return;
    }
    let _ = reconnect.wait_or_dir_event(watcher);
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
        min_version: owo_ctl::PROTOCOL_VERSION,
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

    if let Err(err) = client.handshake(&hello) {
        return SessionOutcome::Disconnected(Some(err));
    }

    let initial_service = live.snapshot();
    let mut last_gen = live.generation();
    let reg = build_register_params(&initial_service.fleet, live.paths());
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
    set_phase(phase, ClientPhase::Connected);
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

    let (tx, rx) = mpsc::channel::<Envelope>();
    let writer_failed = Arc::new(AtomicBool::new(false));
    let writer_failed_bg = Arc::clone(&writer_failed);
    let writer_handle = thread::spawn(move || {
        while let Ok(env) = rx.recv() {
            if let Err(err) = write_frame(&mut writer, &env, max_frame_bytes) {
                eprintln!("owo-printd: owod writer error: {err}");
                writer_failed_bg.store(true, Ordering::Release);
                break;
            }
        }
    });

    let mut last_health_status = publish_health_and_readiness(&tx, &initial_service);
    let mut last_heartbeat = Instant::now();
    let mut next_req_id: u64 = 5;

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
            let updated_reg = build_register_params(&svc.fleet, live.paths());
            if let Ok(params) = to_map(&updated_reg) {
                let id = next_req_id;
                next_req_id = next_req_id.saturating_add(2);
                let _ = tx.send(Envelope::Req {
                    id,
                    method: "register".to_owned(),
                    params,
                });
            }
            last_health_status = publish_health_and_readiness(&tx, &svc);
            last_heartbeat = Instant::now();
        } else {
            let svc = live.snapshot();
            let cur_state = compute_health_readiness_key(&svc);
            if cur_state != last_health_status
                || last_heartbeat.elapsed() >= config.heartbeat_interval
            {
                last_health_status = publish_health_and_readiness(&tx, &svc);
                last_heartbeat = Instant::now();
            }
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
                let _ = tx.send(Envelope::Pong { ts_ms });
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
                        let res = handle_update_drain(params, &tx, phase, shutdown);
                        let draining = res.is_ok();
                        send_result(&tx, id, res);
                        if draining {
                            break SessionOutcome::Shutdown;
                        }
                    }
                    _ => {
                        let _ = tx.send(Envelope::ResErr {
                            id,
                            error: ErrorObject::new(
                                ErrorCode::MethodNotFound,
                                format!("unsupported method '{method}'"),
                            ),
                        });
                    }
                }
            }
            Envelope::Notify { method, params, .. } => match method.as_str() {
                "config.changed" => {
                    if let Ok(parsed) =
                        serde_json::from_value::<ConfigChangedParams>(Value::Object(params))
                        && parsed.validate().is_ok()
                        && live.handle_config_changed(&parsed)
                    {
                        eprintln!("owo-printd: reloaded print.toml via config.changed");
                    }
                }
                "theme.set" => {
                    if let Ok(parsed) =
                        serde_json::from_value::<ThemeSetParams>(Value::Object(params))
                    {
                        let _ = parsed.validate();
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

    drop(tx);
    let _ = writer_handle.join();
    outcome
}

fn compute_health_readiness_key(service: &PrintService) -> (ServiceHealthStatus, ReadinessState) {
    let health = if service.config_error.is_some() {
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
    tx: &Sender<Envelope>,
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
        let _ = tx.send(Envelope::Notify {
            method: "health.report".to_owned(),
            seq: None,
            ts_ms,
            params,
        });
    }

    let readiness_params = UpdateReadinessParams {
        service_id: SERVICE_NAME.to_owned(),
        readiness,
        busy_reason: (readiness == ReadinessState::Busy).then(|| "active_print_job".to_owned()),
    };
    if let Ok(params) = to_map(&readiness_params) {
        let _ = tx.send(Envelope::Notify {
            method: "update.readiness".to_owned(),
            seq: None,
            ts_ms,
            params,
        });
    }

    (status, readiness)
}

fn handle_update_prepare(
    raw_params: Map<String, Value>,
    service: &PrintService,
) -> Result<Map<String, Value>, ErrorObject> {
    let params: UpdatePrepareParams =
        serde_json::from_value(Value::Object(raw_params)).map_err(|err| {
            ErrorObject::new(ErrorCode::InvalidParams, format!("update.prepare: {err}"))
        })?;
    params.validate().map_err(|err| err.to_error_object())?;

    let printing = service
        .printing_plates()
        .map_err(|err| ErrorObject::new(ErrorCode::InternalError, err))?;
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
    tx: &Sender<Envelope>,
    phase: &Arc<AtomicU8>,
    shutdown: &Arc<AtomicBool>,
) -> Result<Map<String, Value>, ErrorObject> {
    let params: UpdateDrainParams =
        serde_json::from_value(Value::Object(raw_params)).map_err(|err| {
            ErrorObject::new(ErrorCode::InvalidParams, format!("update.drain: {err}"))
        })?;
    params.validate().map_err(|err| err.to_error_object())?;

    set_phase(phase, ClientPhase::Draining);
    let readiness = UpdateReadinessParams {
        service_id: SERVICE_NAME.to_owned(),
        readiness: ReadinessState::Draining,
        busy_reason: Some("update_drain".to_owned()),
    };
    if let Ok(map) = to_map(&readiness) {
        let _ = tx.send(Envelope::Notify {
            method: "update.readiness".to_owned(),
            seq: None,
            ts_ms: Some(system_unix_ms()),
            params: map,
        });
    }

    let result = UpdateDrainResult {
        ready: true,
        flushed: Some(true),
        exiting: Some(true),
        busy_reason: None,
    };
    result.validate().map_err(|err| err.to_error_object())?;
    shutdown.store(true, Ordering::Release);
    to_map(&result).map_err(|err| err.to_error_object())
}

fn handle_command_invoke(
    id: u64,
    raw_params: Map<String, Value>,
    service: &Arc<PrintService>,
    live: &Arc<LiveService>,
    ledger: &Arc<ApprovalTokenLedger>,
    tx: &Sender<Envelope>,
) {
    let started = Instant::now();
    let params: CommandInvokeParams = match serde_json::from_value(Value::Object(raw_params)) {
        Ok(p) => p,
        Err(err) => {
            send_err(
                tx,
                id,
                ErrorObject::new(ErrorCode::InvalidParams, format!("command.invoke: {err}")),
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
        send_err(tx, id, ErrorObject::new(ErrorCode::SecretRejected, reason));
        return;
    }

    if !params.command.starts_with("print.") {
        send_err(
            tx,
            id,
            ErrorObject::new(
                ErrorCode::MethodNotFound,
                format!("unknown command '{}'", params.command),
            ),
        );
        return;
    }

    // Non-blocking long-job dispatch for slice_model & cad_to_plate so owod.sock never stalls.
    if is_async_job_command(&params.command) {
        dispatch_async_job(id, params, Arc::clone(service), tx.clone());
        return;
    }

    // Pillar 5 physical & build-plate gate enforcement.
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
            ErrorObject::new(
                ErrorCode::MethodNotFound,
                format!("unknown command '{}'", params.command),
            ),
        );
        return;
    };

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
    tx: Sender<Envelope>,
) {
    let Some(legacy_tool) = command_to_legacy_tool(&params.command) else {
        send_err(
            &tx,
            id,
            ErrorObject::new(
                ErrorCode::MethodNotFound,
                format!("unknown async command '{}'", params.command),
            ),
        );
        return;
    };
    let seq = ASYNC_JOB_SEQ.fetch_add(1, Ordering::Relaxed);
    let job_id = format!("slice-{seq}");

    let mut immediate = Map::new();
    immediate.insert("job_id".to_owned(), json!(job_id));
    immediate.insert("status".to_owned(), json!("queued"));
    immediate.insert("event_topic".to_owned(), json!(PRINT_JOB_STATE_TOPIC));
    let invoke_res = CommandInvokeResult {
        command: params.command.clone(),
        service_id: SERVICE_NAME.to_owned(),
        duration_ms: Some(0),
        output: immediate,
    };
    send_result(
        &tx,
        id,
        to_map(&invoke_res).map_err(|e| e.to_error_object()),
    );

    let command = params.command;
    let arguments = params.arguments;
    let printer_id = arguments
        .get("printer_id")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    thread::spawn(move || {
        let _ = set_current_thread_utility_qos();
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
            payload.insert("state".to_owned(), json!("failed"));
            payload.insert("error".to_owned(), json!(truncate_for_event(err_msg, 512)));
        } else {
            payload.insert("state".to_owned(), json!("completed"));
            if let Some(text) = tool_res.content.first().map(|c| c.text.as_str())
                && let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(text)
            {
                if let Some(out) = obj.get("output_path").and_then(Value::as_str) {
                    payload.insert(
                        "output_path".to_owned(),
                        json!(truncate_for_event(out, 1024)),
                    );
                }
                if let Some(plates) = obj.get("plates").and_then(Value::as_array) {
                    payload.insert("plate_count".to_owned(), json!(plates.len()));
                }
            }
        }

        if let Err(err) = emit_print_job_state(&tx, payload) {
            eprintln!("owo-printd: dropped invalid print.job.state event: {err}");
        }
    });
}

/// Validates and emits a metadata-only `print.job.state` event (`<= 4_096` B, `RULE-036`-scanned).
pub fn emit_print_job_state(
    tx: &Sender<Envelope>,
    payload: Map<String, Value>,
) -> Result<(), String> {
    validate_event_payload(&payload)?;
    let event = EventEmitParams {
        topic: EventTopic::PrintJobState,
        source_service: SERVICE_NAME.to_owned(),
        payload,
    };
    event.validate().map_err(|err| err.to_string())?;
    let params = to_map(&event).map_err(|err| err.to_string())?;
    tx.send(Envelope::Notify {
        method: "event.emit".to_owned(),
        seq: None,
        ts_ms: Some(system_unix_ms()),
        params,
    })
    .map_err(|err| format!("send event.emit: {err}"))
}

fn handle_physical_command(
    params: CommandInvokeParams,
    service: &PrintService,
    ledger: &ApprovalTokenLedger,
    started: Instant,
) -> Result<Map<String, Value>, ErrorObject> {
    let Some(expected_tool) = command_to_legacy_tool(&params.command) else {
        return Err(ErrorObject::new(
            ErrorCode::MethodNotFound,
            format!("unknown physical command '{}'", params.command),
        ));
    };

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
                return Err(ErrorObject::new(ErrorCode::InvalidParams, raw_text));
            }
            let parsed: Value = serde_json::from_str(raw_text).map_err(|err| {
                ErrorObject::new(
                    ErrorCode::InternalError,
                    format!("invalid staged approval json: {err}"),
                )
            })?;
            let approval_id = parsed
                .get("approval_id")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ErrorObject::new(
                        ErrorCode::InternalError,
                        "staged physical tool did not return approval_id",
                    )
                })?;

            ledger.record_staged(approval_id, &params.command, &params.arguments);

            let mut data = Map::new();
            data.insert("ui_surface".to_owned(), json!("print"));
            data.insert("command".to_owned(), json!(params.command));
            Err(ErrorObject::new(
                ErrorCode::ApprovalRequired,
                "Physical printer action requires human Pillar 5 Micro-Approval Card confirmation",
            )
            .with_approval_id(approval_id)
            .with_data(data))
        }
        Some(token) => {
            // Verify single-use token, command binding, canonical args binding, and live card state.
            ledger.verify_and_consume(
                service,
                token,
                &params.command,
                &expected_tool,
                &params.arguments,
            )?;

            let manual_plate_checked = params
                .arguments
                .get("manual_plate_checked")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let resolved = service
                .resolve_approval(token, ApprovalDecision::Approve, manual_plate_checked)
                .map_err(|err| ErrorObject::new(ErrorCode::InternalError, err))?;
            let output = value_to_output_map(resolved);
            if let Err(reason) = scan_json_for_secrets(&Value::Object(output.clone())) {
                return Err(ErrorObject::new(ErrorCode::SecretRejected, reason));
            }
            let result = CommandInvokeResult {
                command: params.command,
                service_id: SERVICE_NAME.to_owned(),
                duration_ms: Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)),
                output,
            };
            to_map(&result).map_err(|err| err.to_error_object())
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
        }))),
        "health" => {
            let status = if service.config_error.is_some() {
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
            })))
        }
        "fleet_list" => {
            let mut no_prompt =
                || Err("access code prompt not available over owod.sock".to_owned());
            let env = FleetEnv {
                config: live.paths().print_config(),
                credentials: Arc::clone(&live.credentials),
                read_access_code: &mut no_prompt,
            };
            match fleet_cmd::run(&["list".to_owned()], env) {
                Ok(text) => Ok(value_to_output_map(json!({ "output": text }))),
                Err(err) => Err(ErrorObject::new(ErrorCode::InternalError, err)),
            }
        }
        "fleet_set_default" => {
            let Some(printer_id) = params.arguments.get("printer_id").and_then(Value::as_str)
            else {
                return Some(Err(ErrorObject::new(
                    ErrorCode::InvalidParams,
                    "missing required string argument 'printer_id'",
                )));
            };
            let mut no_prompt =
                || Err("access code prompt not available over owod.sock".to_owned());
            let env = FleetEnv {
                config: live.paths().print_config(),
                credentials: Arc::clone(&live.credentials),
                read_access_code: &mut no_prompt,
            };
            match fleet_cmd::run(&["set-default".to_owned(), printer_id.to_owned()], env) {
                Ok(text) => {
                    let _ = live.reload_print_toml();
                    Ok(value_to_output_map(json!({ "output": text })))
                }
                Err(err) => Err(ErrorObject::new(ErrorCode::InvalidParams, err)),
            }
        }
        "fleet_test" => {
            let Some(printer_id) = params.arguments.get("printer_id").and_then(Value::as_str)
            else {
                return Some(Err(ErrorObject::new(
                    ErrorCode::InvalidParams,
                    "missing required string argument 'printer_id'",
                )));
            };
            let mut no_prompt =
                || Err("access code prompt not available over owod.sock".to_owned());
            let env = FleetEnv {
                config: live.paths().print_config(),
                credentials: Arc::clone(&live.credentials),
                read_access_code: &mut no_prompt,
            };
            match fleet_cmd::run(&["test".to_owned(), printer_id.to_owned()], env) {
                Ok(text) => Ok(value_to_output_map(json!({ "output": text }))),
                Err(err) => Err(ErrorObject::new(ErrorCode::Unavailable, err)),
            }
        }
        "validate_ip" => {
            let Some(ip_str) = params.arguments.get("ip").and_then(Value::as_str) else {
                return Some(Err(ErrorObject::new(
                    ErrorCode::InvalidParams,
                    "missing required string argument 'ip'",
                )));
            };
            match LanIpValidator::parse(ip_str) {
                Ok(ip) => Ok(value_to_output_map(json!({
                    "valid": true,
                    "ip": ip.to_string(),
                }))),
                Err(err) => Ok(value_to_output_map(json!({
                    "valid": false,
                    "error": err.to_string(),
                }))),
            }
        }
        "validate_id" => {
            let Some(id_str) = params.arguments.get("printer_id").and_then(Value::as_str) else {
                return Some(Err(ErrorObject::new(
                    ErrorCode::InvalidParams,
                    "missing required string argument 'printer_id'",
                )));
            };
            match PrinterId::parse(id_str) {
                Ok(id) => Ok(value_to_output_map(json!({
                    "valid": true,
                    "printer_id": id.as_str(),
                }))),
                Err(err) => Ok(value_to_output_map(json!({
                    "valid": false,
                    "error": err.to_string(),
                }))),
            }
        }
        _ => return None,
    };

    Some(out.and_then(|output| {
        if let Err(reason) = scan_json_for_secrets(&Value::Object(output.clone())) {
            return Err(ErrorObject::new(ErrorCode::SecretRejected, reason));
        }
        let result = CommandInvokeResult {
            command: params.command.clone(),
            service_id: SERVICE_NAME.to_owned(),
            duration_ms: Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)),
            output,
        };
        to_map(&result).map_err(|err| err.to_error_object())
    }))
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
        return Err(ErrorObject::new(ErrorCode::InvalidParams, raw_text));
    }
    let parsed: Value =
        serde_json::from_str(raw_text).unwrap_or_else(|_| json!({ "text": raw_text }));
    let output = sanitize_ctl_output(command, value_to_output_map(parsed));
    if let Err(reason) = scan_json_for_secrets(&Value::Object(output.clone())) {
        return Err(ErrorObject::new(ErrorCode::SecretRejected, reason));
    }
    let result = CommandInvokeResult {
        command: command.to_owned(),
        service_id: SERVICE_NAME.to_owned(),
        duration_ms: Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)),
        output,
    };
    to_map(&result).map_err(|err| err.to_error_object())
}

fn send_result(tx: &Sender<Envelope>, id: u64, res: Result<Map<String, Value>, ErrorObject>) {
    match res {
        Ok(result) => {
            let _ = tx.send(Envelope::ResOk { id, result });
        }
        Err(error) => send_err(tx, id, error),
    }
}

fn send_err(tx: &Sender<Envelope>, id: u64, error: ErrorObject) {
    let _ = tx.send(Envelope::ResErr { id, error });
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

fn truncate_for_event(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}
