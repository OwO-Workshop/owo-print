// SPDX-License-Identifier: Apache-2.0

//! `owo-printd` accept loop pieces: a concurrent-connection cap and per-stream I/O timeouts.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::ipc::{IpcError, UnixIpcListener, serve_rpc_connection};
use crate::service::PrintService;

/// Concurrent connections served before new ones are refused.
pub const MAX_CONNECTIONS: usize = 16;

/// Read/write timeout per connection; covers a full 300 s slice plus margin.
pub const CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(360);

/// Counts live connections against a fixed cap.
#[derive(Debug, Clone)]
pub struct ConnectionGate {
    active: Arc<AtomicUsize>,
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
        self.active
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < self.max).then_some(n + 1)
            })
            .ok()
            .map(|_| ConnectionPermit(Arc::clone(&self.active)))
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
        eprintln!(
            "owo-printd: refused peer pid={:?}: connection limit reached",
            peer.pid
        );
        return Ok(None);
    };
    stream.set_read_timeout(Some(io_timeout))?;
    stream.set_write_timeout(Some(io_timeout))?;
    eprintln!("owo-printd: peer pid={:?} uid={}", peer.pid, peer.uid);
    let service = Arc::clone(service);
    Ok(Some(thread::spawn(move || {
        let _permit = permit;
        if let Err(err) = serve_rpc_connection(stream, &peer, service.as_ref()) {
            eprintln!("owo-printd: connection closed: {err}");
        }
    })))
}
