// SPDX-License-Identifier: Apache-2.0

//! `owo-printd` accept loop pieces: a concurrent-connection cap and per-stream I/O timeouts.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use owo_print_core::{SlicerBackendKind, SlicerConfig};
use owo_print_slicer::{CliSlicerBackend, SlicerError, SlicerKind};

use crate::ipc::{IpcError, UnixIpcListener, serve_rpc_connection};
use crate::service::PrintService;

/// Concurrent connections served before new ones are refused.
pub const MAX_CONNECTIONS: usize = 16;

/// Read/write timeout per connection; covers a full 300 s slice plus margin.
pub const CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(360);

/// Counts live connections against a fixed cap.
#[derive(Debug, Clone)]
pub struct ConnectionGate {
    /// Live connection count, shared with every outstanding `ConnectionPermit`.
    active: Arc<AtomicUsize>,
    /// Cap on `active`; `try_enter` refuses at this count.
    max: usize,
}

/// Held for the life of one connection; releases its slot on drop.
#[derive(Debug)]
pub struct ConnectionPermit(Arc<AtomicUsize>);

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl ConnectionGate {
    /// Gate with no live connections that admits at most `max` at once.
    #[must_use]
    pub fn new(max: usize) -> Self {
        Self {
            active: Arc::new(AtomicUsize::new(0)),
            max,
        }
    }

    /// Takes a slot, or `None` when `max` connections are already live.
    #[must_use]
    pub fn try_enter(&self) -> Option<ConnectionPermit> {
        // CAS loop instead of `fetch_update`, which newer toolchains deprecate.
        let mut current = self.active.load(Ordering::SeqCst);
        while current < self.max {
            match self.active.compare_exchange(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return Some(ConnectionPermit(Arc::clone(&self.active))),
                Err(seen) => current = seen,
            }
        }
        None
    }
}

/// Accepts one verified peer and serves it on its own thread with `io_timeout` applied.
///
/// Returns `Ok(None)` when the gate is full: the stream is dropped (closed) unserved.
pub fn serve_next(
    listener: &UnixIpcListener,
    service: &Arc<PrintService>,
    gate: &ConnectionGate,
    io_timeout: Duration,
) -> Result<Option<JoinHandle<()>>, IpcError> {
    let (stream, peer) = listener.accept_verified()?;
    let Some(permit) = gate.try_enter() else {
        let mut fields = serde_json::Map::new();
        fields.insert("pid".to_owned(), serde_json::Value::from(peer.pid));
        crate::logging::emit(
            owo_ctl::logging::LogLevel::Warn,
            "print::ipc",
            "ipc.peer_refused_limit",
            fields,
        );
        return Ok(None);
    };
    stream.set_read_timeout(Some(io_timeout))?;
    stream.set_write_timeout(Some(io_timeout))?;
    // uid is omitted: verify_peer already pinned it to euid.
    let mut fields = serde_json::Map::new();
    fields.insert("pid".to_owned(), serde_json::Value::from(peer.pid));
    crate::logging::emit(
        owo_ctl::logging::LogLevel::Debug,
        "print::ipc",
        "ipc.peer_connected",
        fields,
    );
    let service = Arc::clone(service);
    Ok(Some(thread::spawn(move || {
        let _permit = permit;
        if let Err(err) = serve_rpc_connection(stream, &peer, service.as_ref()) {
            crate::logging::emit_msg(
                owo_ctl::logging::LogLevel::Debug,
                "print::ipc",
                "ipc.connection_closed",
                err.to_string(),
            );
        }
    })))
}

/// The headless slicer `[slicer]` names: an explicit `binary_path` with its `backend` kind,
/// else auto-discovery, with `timeout_secs` as the slice timeout.
///
/// Fails with the [`SlicerError`] from discovery (missing, symlinked or unsafe binary).
pub fn slicer_from_config(cfg: &SlicerConfig) -> Result<CliSlicerBackend, SlicerError> {
    let explicit = cfg.binary_path.as_deref().map(Path::new);
    let kind = match (explicit, cfg.backend) {
        (None, _) => SlicerKind::Auto,
        (Some(_), SlicerBackendKind::OrcaSlicer) => SlicerKind::OrcaSlicer,
        (Some(_), SlicerBackendKind::BambuStudio) => SlicerKind::BambuStudio,
    };
    Ok(CliSlicerBackend::discover(kind, explicit)?
        .with_default_timeout(Duration::from_secs(cfg.timeout_secs)))
}

/// Returns `err` only when it differs from the last error seen, and remembers it, so a loop
/// that fails the same way every sweep logs it once. `None` (a clean sweep) resets it.
pub fn new_error(last: &mut Option<String>, err: Option<String>) -> Option<String> {
    if err == *last {
        return None;
    }
    last.clone_from(&err);
    err
}

/// Marks the current thread as `QOS_CLASS_UTILITY` so macOS schedules background daemon work
/// onto Apple Silicon Efficiency cores.
pub fn set_current_thread_utility_qos() -> io::Result<()> {
    // SAFETY: `pthread_set_qos_class_self_np` operates only on the calling thread and takes
    // plain scalar arguments (`QOS_CLASS_UTILITY` and relative priority `0`).
    let rc =
        unsafe { libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_UTILITY, 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(rc))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn current_thread_qos() -> io::Result<(libc::qos_class_t, libc::c_int)> {
        let mut qos = libc::qos_class_t::QOS_CLASS_UNSPECIFIED;
        let mut rel_prio: libc::c_int = -1;
        // SAFETY: `pthread_self()` returns the calling thread handle; `qos` and `rel_prio`
        // are valid, aligned stack pointers written by `pthread_get_qos_class_np`.
        let rc = unsafe {
            libc::pthread_get_qos_class_np(libc::pthread_self(), &mut qos, &mut rel_prio)
        };
        if rc == 0 {
            Ok((qos, rel_prio))
        } else {
            Err(io::Error::from_raw_os_error(rc))
        }
    }

    #[test]
    fn set_current_thread_utility_qos_applies_to_spawned_worker() -> Result<(), String> {
        let handle = thread::spawn(|| -> Result<(), String> {
            let (before_qos, _) = current_thread_qos().map_err(|e| e.to_string())?;
            if matches!(before_qos, libc::qos_class_t::QOS_CLASS_UTILITY) {
                return Err(format!(
                    "fresh worker unexpectedly started at {before_qos:?}"
                ));
            }
            set_current_thread_utility_qos().map_err(|e| e.to_string())?;
            let (after_qos, rel_prio) = current_thread_qos().map_err(|e| e.to_string())?;
            if !matches!(after_qos, libc::qos_class_t::QOS_CLASS_UTILITY) {
                return Err(format!("expected QOS_CLASS_UTILITY, got {after_qos:?}"));
            }
            if rel_prio != 0 {
                return Err(format!("expected relative priority 0, got {rel_prio}"));
            }
            Ok(())
        });
        handle
            .join()
            .map_err(|_| "worker thread panicked".to_owned())?
    }
}
