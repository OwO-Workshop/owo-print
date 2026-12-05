// SPDX-License-Identifier: Apache-2.0

//! Process groups for `run_bounded` children: group `SIGKILL` and SIGINT/SIGTERM
//! forwarding. The crate's only `unsafe`, all of it `libc` calls on plain integers.

use std::io;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicI32, Ordering};

/// Most `run_bounded` children alive at once; one more fails before spawning.
const MAX_LIVE_GROUPS: usize = 16;

/// Process groups of live `run_bounded` children: 0 free, -1 reserved while spawning.
static LIVE_GROUPS: [AtomicI32; MAX_LIVE_GROUPS] = [const { AtomicI32::new(0) }; MAX_LIVE_GROUPS];

/// First SIGINT/SIGTERM forwarded to a live group; re-raised once every group is reaped.
static CAUGHT_SIGNAL: AtomicI32 = AtomicI32::new(0);

/// `SIGKILL`s every process in group `pgid`; ESRCH (already empty) is fine.
pub(crate) fn kill_group(pgid: libc::pid_t) {
    // SAFETY: `killpg` takes plain integers and touches no memory; `pgid` is a group this
    // module created with `process_group(0)` and is still tracking.
    unsafe { libc::killpg(pgid, libc::SIGKILL) };
}

/// Restores the default action for `sig` and raises it on this process.
fn reraise(sig: libc::c_int) {
    // SAFETY: `signal` and `raise` are async-signal-safe and take plain integers.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

/// SIGINT/SIGTERM handler: forwards to every live group, or with none acts as `SIG_DFL`.
/// Only lock-free atomics and async-signal-safe calls.
extern "C" fn forward_signal(sig: libc::c_int) {
    let mut live = false;
    for slot in &LIVE_GROUPS {
        let pgid = slot.load(Ordering::SeqCst);
        if pgid > 0 {
            // SAFETY: async-signal-safe; `pgid` is a group `run_bounded` still tracks.
            unsafe { libc::killpg(pgid, sig) };
        }
        live |= pgid != 0;
    }
    if live {
        let _ = CAUGHT_SIGNAL.compare_exchange(0, sig, Ordering::SeqCst, Ordering::SeqCst);
    } else {
        reraise(sig);
    }
}

/// Installs `forward_signal` for SIGINT and SIGTERM once per process, only where the
/// action is still `SIG_DFL` so an ignored signal or a caller's own handler is kept.
pub(crate) fn install_signal_forwarding() -> io::Result<()> {
    static INSTALLED: OnceLock<Result<(), i32>> = OnceLock::new();
    let install = || -> Result<(), i32> {
        for sig in [libc::SIGINT, libc::SIGTERM] {
            // SAFETY: `sigaction` is plain-old-data, valid when zeroed; both pointers are
            // to live locals; `forward_signal` is an `extern "C" fn(c_int)` as `sa_sigaction`
            // expects without `SA_SIGINFO`.
            unsafe {
                let mut old: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(sig, std::ptr::null(), &mut old) != 0 {
                    return Err(sig);
                }
                if old.sa_sigaction != libc::SIG_DFL {
                    continue;
                }
                let mut new: libc::sigaction = std::mem::zeroed();
                new.sa_sigaction = forward_signal as extern "C" fn(libc::c_int) as usize;
                new.sa_flags = libc::SA_RESTART;
                libc::sigemptyset(&mut new.sa_mask);
                if libc::sigaction(sig, &new, std::ptr::null_mut()) != 0 {
                    return Err(sig);
                }
            }
        }
        Ok(())
    };
    INSTALLED
        .get_or_init(install)
        .map_err(|sig| io::Error::other(format!("unable to install a handler for signal {sig}")))
}

/// A reserved `LIVE_GROUPS` entry for one `run_bounded` child. Dropping it frees the
/// entry and, once no group is left, re-raises any caught SIGINT/SIGTERM.
pub(crate) struct GroupSlot(&'static AtomicI32);

impl GroupSlot {
    /// Reserves a free entry before spawning, so a signal in between is still caught.
    pub(crate) fn reserve() -> io::Result<Self> {
        LIVE_GROUPS
            .iter()
            .find(|slot| {
                slot.compare_exchange(0, -1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            })
            .map(Self)
            .ok_or_else(|| io::Error::other("too many concurrent slicer subprocesses"))
    }

    /// Records the spawned child's group and forwards a signal caught while spawning.
    pub(crate) fn set(&self, pgid: libc::pid_t) {
        self.0.store(pgid, Ordering::SeqCst);
        let sig = CAUGHT_SIGNAL.load(Ordering::SeqCst);
        if sig != 0 {
            // SAFETY: plain integers; `pgid` is the group just spawned.
            unsafe { libc::killpg(pgid, sig) };
        }
    }
}

impl Drop for GroupSlot {
    fn drop(&mut self) {
        self.0.store(0, Ordering::SeqCst);
        let sig = CAUGHT_SIGNAL.load(Ordering::SeqCst);
        if sig != 0 && LIVE_GROUPS.iter().all(|s| s.load(Ordering::SeqCst) == 0) {
            reraise(sig);
        }
    }
}

/// True once a SIGINT/SIGTERM has been caught and forwarded.
pub(crate) fn caught_signal() -> bool {
    CAUGHT_SIGNAL.load(Ordering::SeqCst) != 0
}
