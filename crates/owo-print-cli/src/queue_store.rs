// SPDX-License-Identifier: Apache-2.0

//! `queue.json` persistence: `0700` dir, `0600` file, `O_NOFOLLOW`, an exclusive `flock` on a
//! sidecar lock file, and atomic rename, so the CLI and `owo-printd` can share it.

use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use owo_print_core::{GcodeState, PrintError, PrintQueue, PrinterId, system_unix_ms};

use crate::secure_fs::{ensure_private_dir, read_private_file, write_atomic_private};
use crate::service::PrintService;

/// Largest `queue.json` accepted (256 jobs fit in well under this).
const MAX_QUEUE_FILE_BYTES: u64 = 1024 * 1024;

/// Handle on one `queue.json`; every access takes the lock.
#[derive(Debug, Clone)]
pub struct QueueStore {
    /// The queue file.
    path: PathBuf,
}

/// Held exclusive `flock`; released when dropped (the fd closes).
pub struct QueueLock {
    /// Open lock file whose fd carries the lock.
    _file: File,
    /// The queue file this lock guards.
    path: PathBuf,
}

impl QueueStore {
    /// Store for `path` (normally [`crate::paths::Paths::queue_file`]); touches nothing yet.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Blocks until the exclusive lock is held.
    pub fn lock(&self) -> Result<QueueLock, String> {
        self.open_lock(false)?
            .ok_or_else(|| "queue lock unavailable".to_owned())
    }

    /// The lock, or `None` right away when someone else holds it.
    pub fn try_lock(&self) -> Result<Option<QueueLock>, String> {
        self.open_lock(true)
    }

    /// Loads the queue under the lock.
    pub fn load(&self) -> Result<PrintQueue, String> {
        self.lock()?.load()
    }

    /// Loads, applies `f`, and saves when the queue changed, all under one lock.
    pub fn update<T>(
        &self,
        f: impl FnOnce(&mut PrintQueue) -> Result<T, PrintError>,
    ) -> Result<T, String> {
        self.lock()?.update(f)
    }

    /// Opens (creating `0600`, never following a symlink) the sidecar lock file and `flock`s it.
    fn open_lock(&self, nonblocking: bool) -> Result<Option<QueueLock>, String> {
        let dir = self
            .path
            .parent()
            .ok_or_else(|| "queue file has no parent directory".to_owned())?;
        ensure_private_dir(dir).map_err(|err| format!("queue dir: {err}"))?;
        let mut lock_name = self.path.as_os_str().to_owned();
        lock_name.push(".lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(PathBuf::from(lock_name))
            .map_err(|err| format!("queue lock: {err}"))?;
        let op = libc::LOCK_EX | if nonblocking { libc::LOCK_NB } else { 0 };
        // SAFETY: `file` owns a valid open fd for the whole call; `flock` reads no memory.
        if unsafe { libc::flock(file.as_raw_fd(), op) } != 0 {
            let err = std::io::Error::last_os_error();
            if nonblocking && err.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(format!("queue lock: {err}"));
        }
        Ok(Some(QueueLock {
            _file: file,
            path: self.path.clone(),
        }))
    }
}

impl QueueLock {
    /// Reads and validates the queue; a missing file is an empty queue.
    pub fn load(&self) -> Result<PrintQueue, String> {
        let Some(raw) = read_private_file(&self.path, MAX_QUEUE_FILE_BYTES)
            .map_err(|err| format!("queue file: {err}"))?
        else {
            return Ok(PrintQueue::default());
        };
        let queue: PrintQueue =
            serde_json::from_str(&raw).map_err(|err| format!("queue file is corrupt: {err}"))?;
        queue.validate().map_err(|err| err.to_string())?;
        Ok(queue)
    }

    /// Atomically replaces the queue file.
    pub fn save(&self, queue: &PrintQueue) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(queue).map_err(|err| err.to_string())?;
        write_atomic_private(&self.path, &bytes).map_err(|err| format!("queue file: {err}"))
    }

    /// Loads, applies `f`, and saves only if the queue changed.
    pub fn update<T>(
        &self,
        f: impl FnOnce(&mut PrintQueue) -> Result<T, PrintError>,
    ) -> Result<T, String> {
        let before = self.load()?;
        let mut queue = before.clone();
        let out = f(&mut queue).map_err(|err| err.to_string())?;
        if queue != before {
            self.save(&queue)?;
        }
        Ok(out)
    }
}

impl PrintService {
    /// Feeds one telemetry `gcode_state` to the plate gate in `queue.json`.
    ///
    /// Never fails or blocks the telemetry read: errors are logged, a busy lock skips this
    /// sample, and without a queue file nothing is created.
    // shortcut: runs only when owo_print_get_status reads telemetry, so an unpolled finish stays
    // `Printing` until a human clears it; #42 replaces this with a daemon-side watch.
    pub(crate) fn observe_plate(&self, id: &PrinterId, state: &GcodeState) {
        if !self.queue_file.exists() {
            return;
        }
        let store = QueueStore::new(self.queue_file.clone());
        let observed = store.try_lock().and_then(|lock| match lock {
            Some(lock) => lock
                .update(|q| Ok(q.observe(id, state, system_unix_ms() / 1000)))
                .map(|_| ()),
            None => Ok(()),
        });
        if let Err(err) = observed {
            eprintln!("owo-printd: plate gate for '{id}': {err}");
        }
    }
}
