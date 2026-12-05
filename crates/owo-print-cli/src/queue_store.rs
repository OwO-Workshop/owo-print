// SPDX-License-Identifier: Apache-2.0

//! `queue.json` persistence: `0700` dir, `0600` file, `O_NOFOLLOW`, an exclusive `flock` on a
//! sidecar lock file, and atomic rename, so the CLI and `owo-printd` can share it.

use std::fs::File;
use std::path::{Path, PathBuf};

use owo_print_core::{PrintError, PrintQueue};

use crate::secure_fs::{
    lock_exclusive, read_private_file, try_lock_exclusive, write_atomic_private,
};

/// Largest `queue.json` accepted (256 jobs fit in well under this).
const MAX_QUEUE_FILE_BYTES: u64 = 1024 * 1024;

/// Handle on one `queue.json`; every access takes the lock.
#[derive(Debug, Clone)]
pub struct QueueStore {
    /// The queue file.
    path: PathBuf,
}

/// Held exclusive `flock`; released when dropped (the fd closes).
pub(crate) struct QueueLock {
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

    /// Blocks until the exclusive lock is held, creating the `0700` dir and `0600` lock file
    /// if missing.
    ///
    /// Fails when the dir is not private, the lock file is refused (a symlink, a foreign owner
    /// or group/world bits), or `flock` errors.
    pub(crate) fn lock(&self) -> Result<QueueLock, String> {
        let file = lock_exclusive(&self.lock_path()).map_err(|err| format!("queue lock: {err}"))?;
        Ok(self.held(file))
    }

    /// The lock, or `None` right away when someone else holds it; fails as [`Self::lock`].
    pub(crate) fn try_lock(&self) -> Result<Option<QueueLock>, String> {
        let file =
            try_lock_exclusive(&self.lock_path()).map_err(|err| format!("queue lock: {err}"))?;
        Ok(file.map(|file| self.held(file)))
    }

    /// Loads the queue under the lock; a missing file is an empty queue. Fails as
    /// [`QueueLock::load`].
    pub fn load(&self) -> Result<PrintQueue, String> {
        self.lock()?.load()
    }

    /// Reads the queue without the lock, creating nothing; fails as [`QueueLock::load`].
    ///
    /// Saves are atomic renames, so this sees one whole queue. For callers that must not wait
    /// on the queue lock, e.g. approval re-checks that already hold the card store's lock.
    pub fn peek(&self) -> Result<PrintQueue, String> {
        read_queue(&self.path)
    }

    /// Loads, applies `f`, and saves when the queue changed, all under one lock.
    ///
    /// Returns what `f` returns. An error from `f` (as text) leaves the file untouched.
    pub fn update<T>(
        &self,
        f: impl FnOnce(&mut PrintQueue) -> Result<T, PrintError>,
    ) -> Result<T, String> {
        self.lock()?.update(f)
    }

    /// The sidecar `<queue>.lock` that carries the `flock`.
    fn lock_path(&self) -> PathBuf {
        let mut name = self.path.as_os_str().to_owned();
        name.push(".lock");
        PathBuf::from(name)
    }

    /// Wraps a locked fd as this store's [`QueueLock`].
    fn held(&self, file: File) -> QueueLock {
        QueueLock {
            _file: file,
            path: self.path.clone(),
        }
    }
}

impl QueueLock {
    /// Reads and validates the queue; a missing file is an empty queue.
    ///
    /// Fails on a symlink, a foreign owner, group/world mode bits, a file over 1 MiB, bad JSON
    /// or unknown keys, or a queue `PrintQueue::validate` refuses.
    pub fn load(&self) -> Result<PrintQueue, String> {
        read_queue(&self.path)
    }

    /// Atomically replaces the queue file (`0600` temp file, `fsync`, rename); fails on any of
    /// those steps or when `path` is a symlink.
    pub fn save(&self, queue: &PrintQueue) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(queue).map_err(|err| err.to_string())?;
        write_atomic_private(&self.path, &bytes).map_err(|err| format!("queue file: {err}"))
    }

    /// Loads, applies `f`, and saves only if the queue changed; an error from `f` saves nothing.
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

/// Reads and validates `path`; a missing file is an empty queue. Fails as [`QueueLock::load`].
fn read_queue(path: &Path) -> Result<PrintQueue, String> {
    let Some(raw) = read_private_file(path, MAX_QUEUE_FILE_BYTES)
        .map_err(|err| format!("queue file: {err}"))?
    else {
        return Ok(PrintQueue::default());
    };
    let corrupt = |err: &dyn std::fmt::Display| {
        format!(
            "queue file {} is corrupt ({err}); fix it, or move it aside to start an empty queue \
             (every plate then reads ready, so check the plates first)",
            path.display()
        )
    };
    let queue: PrintQueue = serde_json::from_str(&raw).map_err(|err| corrupt(&err))?;
    queue.validate().map_err(|err| corrupt(&err))?;
    Ok(queue)
}
