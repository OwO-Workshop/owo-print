// SPDX-License-Identifier: Apache-2.0

//! `OwO Mux` `0600` `AF_UNIX` control socket client and `owo-printd` background bridge worker.
//!
//! Speaks `OwO Mux`'s JSON-RPC 2.0 `ctl/call` NDJSON protocol (`register_external_app_session`
//! with `--surface print` / `print/<printer_id>`, and `set_session_status`) over [`RpcClient`],
//! verified with symlink refusal, `0700`/`0600` ownership checks, and `getpeereid()`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use owo_print_core::{
    ApprovalStatus, GcodeState, MAX_TELEMETRY_AGE, MuxBridgeConfig, MuxBridgeController,
    MuxBridgeError, MuxSessionClient, MuxSessionRegistration, MuxSessionStatus, PlateReadiness,
    PrintQueue, PrinterBridgeInput, PrinterId, PrinterTelemetry,
};
use serde_json::{Value, json};

use crate::ctl_client::LiveService;
use crate::daemon::{new_error, set_current_thread_utility_qos};
use crate::ipc::{IpcError, RpcClient};
use crate::paths::{Paths, find_symlink_ancestor, resolve_private_socket_path};
use crate::queue_store::QueueStore;
use crate::service::PrintService;

/// Per-call read/write timeout on `OwO Mux`'s `control.sock`.
const MUX_IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Minimum and maximum sleep interval for the background bridge loop when enabled.
const MIN_POLL_MS: u64 = 250;
const MAX_POLL_MS: u64 = 1_000;

/// Expands `~/` against `home`, rejects traversal/control chars and any symlinked component.
pub fn resolve_mux_socket_path(home: &Path, raw: &str) -> Result<PathBuf, MuxBridgeError> {
    resolve_private_socket_path(home, raw, "mux_bridge.socket_path")
        .map_err(|err| MuxBridgeError::Protocol(err.to_string()))
}

/// Fail-closed `0600` `AF_UNIX` client for `OwO Mux`'s `control.sock`.
pub struct UnixMuxControlClient {
    socket_path: PathBuf,
    io_timeout: Duration,
}

impl UnixMuxControlClient {
    /// Creates a client targeting an explicit, already-resolved socket path.
    #[must_use]
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            io_timeout: MUX_IO_TIMEOUT,
        }
    }

    /// Resolves and validates `[mux_bridge].socket_path` (or the default `OwO Mux` socket).
    pub fn from_config(paths: &Paths, config: &MuxBridgeConfig) -> Result<Self, MuxBridgeError> {
        let resolved = resolve_mux_socket_path(&paths.home, config.effective_socket_path())?;
        Ok(Self::new(resolved))
    }

    /// Sends one JSON-RPC 2.0 `ctl/call` request over `RpcClient` and returns its `"result"`.
    fn call(&self, tool_name: &str, arguments: Value) -> Result<Value, MuxBridgeError> {
        if let Some(link) = find_symlink_ancestor(&self.socket_path) {
            return Err(MuxBridgeError::Protocol(format!(
                "refusing symlinked socket path {}",
                link.display()
            )));
        }

        let mut rpc = RpcClient::connect(&self.socket_path, self.io_timeout)
            .map_err(|err| MuxBridgeError::Disconnected(err.to_string()))?;

        rpc.call(
            "ctl/call",
            json!({
                "name": tool_name,
                "arguments": arguments,
            }),
        )
        .map_err(|err| match err {
            IpcError::Rpc { message, .. } => {
                let lower = message.to_ascii_lowercase();
                if lower.contains("not found")
                    || lower.contains("unknown session")
                    || lower.contains("no session")
                {
                    MuxBridgeError::SessionNotFound
                } else {
                    MuxBridgeError::Protocol(message)
                }
            }
            IpcError::Io { .. }
            | IpcError::StreamIo(_)
            | IpcError::PeerVerification(_)
            | IpcError::PeerUidMismatch { .. }
            | IpcError::InsecurePermissions { .. } => MuxBridgeError::Disconnected(err.to_string()),
            other => MuxBridgeError::Protocol(other.to_string()),
        })
    }
}

impl MuxSessionClient for UnixMuxControlClient {
    fn register_app(&self, req: &MuxSessionRegistration) -> Result<u64, MuxBridgeError> {
        let result = self.call(
            "register_external_app_session",
            json!({
                "title": req.title,
                "surface": req.surface,
                "folder": req.folder,
            }),
        )?;
        result
            .get("session_id")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                MuxBridgeError::Protocol(
                    "register_external_app_session result missing numeric session_id".to_owned(),
                )
            })
    }

    fn set_status(
        &self,
        session_id: u64,
        status: MuxSessionStatus,
        subtitle: &str,
    ) -> Result<(), MuxBridgeError> {
        let _ = self.call(
            "set_session_status",
            json!({
                "session_id": session_id,
                "status": status.as_str(),
                "subtitle": subtitle,
            }),
        )?;
        Ok(())
    }
}

/// Builds pure per-printer snapshots from `PrintService`'s in-memory telemetry, persistent
/// approval card store, and `queue.json` without ever triggering network I/O or blocking prints.
#[must_use]
pub fn snapshot_bridge_inputs(service: &PrintService) -> Vec<PrinterBridgeInput> {
    let mut pending_by_printer: BTreeMap<PrinterId, usize> = BTreeMap::new();
    if let Ok(records) = service.approvals.list() {
        for rec in records {
            if rec.status == ApprovalStatus::Pending {
                *pending_by_printer
                    .entry(rec.action.printer_id.clone())
                    .or_insert(0) += 1;
            }
        }
    }

    let queue = QueueStore::new(service.queue_file.clone())
        .peek()
        .unwrap_or_else(|_| PrintQueue::default());

    service
        .fleet
        .printers
        .iter()
        .map(|profile| {
            let telemetry = service
                .backends
                .get(&profile.id)
                .and_then(|backend| backend.telemetry_receiver().borrow().clone());
            let plate_readiness = queue.plate(&profile.id);
            let stale_active_telemetry = telemetry.as_ref().is_some_and(|t| {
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
            let lan_disconnected = stale_active_telemetry || printing_plate_lost;
            let pending_approvals = pending_by_printer.get(&profile.id).copied().unwrap_or(0);
            PrinterBridgeInput {
                printer_id: profile.id.clone(),
                display_name: profile.name.clone(),
                telemetry,
                lan_disconnected,
                pending_approvals,
                plate_readiness,
            }
        })
        .collect()
}

/// Spawns the `OwO Mux` status bridge worker strictly when `[mux_bridge].enabled == true`.
///
/// When `enabled == false` (the fail-closed default), spawns zero threads and performs zero
/// `AF_UNIX` or CLI probes.
#[must_use]
pub fn spawn_mux_bridge_if_enabled(
    service: Arc<PrintService>,
    paths: &Paths,
) -> Option<JoinHandle<()>> {
    spawn_mux_bridge_loop(
        move || Arc::clone(&service),
        paths,
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    )
}

/// Spawns the `OwO Mux` Pillar 1 standalone fallback bridge worker gated on `owod_connected`.
///
/// While `owod` is connected and receiving `state.publish` updates, direct `control.sock`
/// pushes to OwO Mux are suppressed so OwO Mux does not receive duplicate updates. When `owod`
/// is absent or disconnects, direct pushing resumes automatically.
#[must_use]
pub fn spawn_mux_bridge_with_gate(
    live: Arc<LiveService>,
    paths: &Paths,
    owod_connected: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
) -> Option<JoinHandle<()>> {
    spawn_mux_bridge_loop(move || live.snapshot(), paths, owod_connected, shutdown)
}

fn spawn_mux_bridge_loop<F>(
    snapshot_service: F,
    paths: &Paths,
    owod_connected: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
) -> Option<JoinHandle<()>>
where
    F: Fn() -> Arc<PrintService> + Send + 'static,
{
    let initial = snapshot_service();
    if !initial.fleet.mux_bridge.enabled {
        return None;
    }
    let config = initial.fleet.mux_bridge.clone();
    let client = match UnixMuxControlClient::from_config(paths, &config) {
        Ok(client) => client,
        Err(err) => {
            eprintln!("owo-printd: mux_bridge disabled: {err}");
            return None;
        }
    };
    let poll_interval = Duration::from_millis(config.debounce_ms.clamp(MIN_POLL_MS, MAX_POLL_MS));
    let mut controller = MuxBridgeController::new(config, client);
    Some(thread::spawn(move || {
        if let Err(err) = set_current_thread_utility_qos() {
            eprintln!("owo-printd: mux_bridge qos: {err}");
        }
        let mut last_err = None;
        while !shutdown.load(Ordering::Acquire) {
            if owod_connected.load(Ordering::Acquire) {
                thread::sleep(poll_interval);
                continue;
            }
            let now = Instant::now();
            if let Some(wait) = controller.retry_delay(now) {
                thread::sleep(wait.min(poll_interval));
                continue;
            }
            let service = snapshot_service();
            let inputs = snapshot_bridge_inputs(&service);
            let err = controller.sync(&inputs, now);
            if let Some(msg) = new_error(&mut last_err, err) {
                eprintln!("owo-printd: mux_bridge: {msg}");
            }
            thread::sleep(poll_interval);
        }
    }))
}
