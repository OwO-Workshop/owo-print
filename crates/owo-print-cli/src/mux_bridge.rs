// SPDX-License-Identifier: Apache-2.0

//! `OwO Mux` `0600` `AF_UNIX` control socket client and `owo-printd` background bridge worker.
//!
//! Speaks `OwO Mux`'s JSON-RPC 2.0 `ctl/call` NDJSON protocol (`register_external_app_session`
//! with `--surface print` / `print/<printer_id>`, and `set_session_status`) verified with
//! symlink refusal, `0700`/`0600` ownership checks, and `getpeereid()`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use owo_print_core::{
    ApprovalStatus, MAX_TELEMETRY_AGE, MuxBridgeConfig, MuxBridgeController, MuxBridgeError,
    MuxSessionClient, MuxSessionRegistration, MuxSessionStatus, PlateReadiness, PrintQueue,
    PrinterBridgeInput, PrinterId, PrinterTelemetry,
};
use serde_json::{Value, json};

use crate::daemon::new_error;
use crate::ipc::connect_verified;
use crate::paths::Paths;
use crate::queue_store::QueueStore;
use crate::service::PrintService;

/// Maximum bytes accepted on one JSON-RPC response line from `OwO Mux` (64 KiB).
const MAX_MUX_RESPONSE_BYTES: u64 = 64 * 1024;

/// Per-call read/write timeout on `OwO Mux`'s `control.sock`.
const MUX_IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Minimum and maximum sleep interval for the background bridge loop when enabled.
const MIN_POLL_MS: u64 = 250;
const MAX_POLL_MS: u64 = 1_000;

/// Expands `~/` against `home`, rejects traversal/control chars and any symlinked component.
pub fn resolve_mux_socket_path(home: &Path, raw: &str) -> Result<PathBuf, MuxBridgeError> {
    let expanded = match raw.strip_prefix("~/") {
        Some(rest) => home.join(rest),
        None => PathBuf::from(raw),
    };
    let bad = !expanded.is_absolute()
        || expanded
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        || expanded
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .any(|&b| b <= 0x1F || b == 0x7F);
    if bad {
        return Err(MuxBridgeError::Protocol(
            "mux_bridge.socket_path must resolve to an absolute path without '..' or control chars"
                .to_owned(),
        ));
    }
    if let Some(link) = expanded
        .ancestors()
        .find(|p| fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()))
    {
        return Err(MuxBridgeError::Protocol(format!(
            "mux_bridge.socket_path runs through symlink {}",
            link.display()
        )));
    }
    Ok(expanded)
}

/// Fail-closed `0600` `AF_UNIX` client for `OwO Mux`'s `control.sock`.
pub struct UnixMuxControlClient {
    socket_path: PathBuf,
    io_timeout: Duration,
    next_id: AtomicI64,
}

impl UnixMuxControlClient {
    /// Creates a client targeting an explicit, already-resolved socket path.
    #[must_use]
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            io_timeout: MUX_IO_TIMEOUT,
            next_id: AtomicI64::new(1),
        }
    }

    /// Resolves and validates `[mux_bridge].socket_path` (or the default `OwO Mux` socket).
    pub fn from_config(paths: &Paths, config: &MuxBridgeConfig) -> Result<Self, MuxBridgeError> {
        let resolved = resolve_mux_socket_path(&paths.home, config.effective_socket_path())?;
        Ok(Self::new(resolved))
    }

    /// Sends one JSON-RPC 2.0 `ctl/call` line and returns its `"result"` payload.
    fn call(&self, tool_name: &str, arguments: Value) -> Result<Value, MuxBridgeError> {
        if let Some(link) = self
            .socket_path
            .ancestors()
            .find(|p| fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()))
        {
            return Err(MuxBridgeError::Protocol(format!(
                "refusing symlinked socket path {}",
                link.display()
            )));
        }

        let (mut stream, _peer) = connect_verified(&self.socket_path, self.io_timeout)
            .map_err(|err| MuxBridgeError::Disconnected(err.to_string()))?;

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let request = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "ctl/call",
            "params": {
                "name": tool_name,
                "arguments": arguments,
            }
        });
        let mut line = serde_json::to_string(&request)
            .map_err(|err| MuxBridgeError::Protocol(err.to_string()))?;
        line.push('\n');
        stream
            .write_all(line.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|err| MuxBridgeError::Disconnected(err.to_string()))?;

        let mut reader = BufReader::new(stream.take(MAX_MUX_RESPONSE_BYTES));
        let mut response_line = String::new();
        let bytes_read = reader
            .read_line(&mut response_line)
            .map_err(|err| MuxBridgeError::Disconnected(err.to_string()))?;
        if bytes_read == 0 {
            return Err(MuxBridgeError::Disconnected(
                "control socket closed before replying".to_owned(),
            ));
        }

        let parsed: Value = serde_json::from_str(response_line.trim())
            .map_err(|err| MuxBridgeError::Protocol(format!("invalid JSON-RPC response: {err}")))?;
        if parsed.get("id").and_then(Value::as_i64) != Some(id) {
            return Err(MuxBridgeError::Protocol(
                "mismatched JSON-RPC response id".to_owned(),
            ));
        }
        if let Some(err_obj) = parsed.get("error") {
            let msg = err_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown owo-mux error");
            let lower = msg.to_ascii_lowercase();
            if lower.contains("not found")
                || lower.contains("unknown session")
                || lower.contains("no session")
            {
                return Err(MuxBridgeError::SessionNotFound);
            }
            return Err(MuxBridgeError::Protocol(msg.to_owned()));
        }
        parsed
            .get("result")
            .cloned()
            .ok_or_else(|| MuxBridgeError::Protocol("JSON-RPC response missing result".to_owned()))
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
            let lan_disconnected = matches!(
                plate_readiness,
                PlateReadiness::Printing { started: true, .. }
            ) && telemetry
                .as_ref()
                .and_then(PrinterTelemetry::age)
                .is_some_and(|age| age > MAX_TELEMETRY_AGE);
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
    if !service.fleet.mux_bridge.enabled {
        return None;
    }
    let config = service.fleet.mux_bridge.clone();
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
        let mut last_err = None;
        loop {
            let inputs = snapshot_bridge_inputs(&service);
            let err = controller.sync(&inputs, Instant::now());
            if let Some(msg) = new_error(&mut last_err, err) {
                eprintln!("owo-printd: mux_bridge: {msg}");
            }
            thread::sleep(poll_interval);
        }
    }))
}
