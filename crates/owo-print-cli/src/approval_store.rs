// SPDX-License-Identifier: Apache-2.0

//! File-backed [`ApprovalQueue`]: one `0600` `apr_*.json` card per approval in a `0700` dir,
//! every operation under `flock(LOCK_EX)` on `.approvals.lock`, so cards survive a daemon
//! restart and every process on the same home sees one queue.
//!
//! Same layout and limits as `owo-control`'s `owo ui approve` store, in a separate dir: its
//! cards use a closed action enum that print cards don't fit.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use owo_print_core::{
    APPROVAL_ID_PREFIX, ApprovalDecision, ApprovalId, ApprovalQueue, ApprovalRecord,
    ApprovalStatus, MAX_APPROVAL_RECORDS, MAX_APPROVAL_TTL_SECS, MIN_APPROVAL_TTL_SECS, PrintError,
    Revalidate, StagedAction, UnixMsClock, ensure_pending_capacity, system_unix_ms,
};

use crate::secure_fs::{denied, ensure_private_dir, euid, read_private_file, write_atomic_private};

/// Closed cards (denied, expired, approved) are deleted this long after they closed.
pub const RESOLVED_RETENTION_SECS: u64 = 86_400;

/// Advisory lock file every operation holds `LOCK_EX` on.
const LOCK_FILE: &str = ".approvals.lock";

/// Largest card file read back; a card holds at most 32 short G-code lines and telemetry.
const MAX_CARD_BYTES: u64 = 1024 * 1024;

/// [`ApprovalQueue`] persisted under `dir`, shared safely across processes.
pub struct FileApprovalQueue {
    /// `0700` card dir, e.g. `~/Library/Application Support/owo/print/approvals`.
    dir: PathBuf,
    /// Card lifetime, already clamped to `30..=600`.
    ttl_secs: u64,
    /// Time source for staging, expiry, and retention.
    clock: UnixMsClock,
}

impl std::fmt::Debug for FileApprovalQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileApprovalQueue")
            .field("dir", &self.dir)
            .field("ttl_secs", &self.ttl_secs)
            .finish_non_exhaustive()
    }
}

/// Held for one queue operation; closing the fd on drop releases the `flock`.
struct QueueLock {
    /// The locked `.approvals.lock` fd; never read, only held.
    _file: File,
}

impl FileApprovalQueue {
    /// Store in `dir` on the system clock; `ttl_secs` is clamped to `30..=600`. Touches no
    /// file until the first operation.
    #[must_use]
    pub fn new(dir: PathBuf, ttl_secs: u64) -> Self {
        Self::with_clock(dir, ttl_secs, Arc::new(system_unix_ms))
    }

    /// Store in `dir` on an injected clock; `ttl_secs` is clamped to `30..=600`.
    #[must_use]
    pub fn with_clock(dir: PathBuf, ttl_secs: u64, clock: UnixMsClock) -> Self {
        Self {
            dir,
            ttl_secs: ttl_secs.clamp(MIN_APPROVAL_TTL_SECS, MAX_APPROVAL_TTL_SECS),
            clock,
        }
    }

    /// Requires a private `0700` dir, takes `LOCK_EX` on a `0600` non-symlink lock file, then
    /// prunes temp cards a crashed write left behind.
    ///
    /// Each call opens its own fd, so threads of one process exclude each other as well as
    /// other processes (BSD `flock` locks per open file description).
    ///
    /// Fails with [`PrintError::Io`] when the dir or lock file is refused, `flock` fails, or
    /// the dir can't be listed for pruning.
    fn lock(&self) -> Result<QueueLock, PrintError> {
        ensure_private_dir(&self.dir)?;
        let path = self.dir.join(LOCK_FILE);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.uid() != euid() || meta.mode() & 0o077 != 0 {
            return Err(refused(&path, "must be a 0600 regular file owned by you"));
        }
        loop {
            // SAFETY: `file` owns a valid open fd for the whole call; flock only reads it.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
                let lock = QueueLock { _file: file };
                self.prune_stale_temps()?;
                return Ok(lock);
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err.into());
            }
        }
    }

    /// Deletes `apr_<id>.json.<pid>.tmp` files a crashed write left behind. Call only under
    /// the lock: every card write holds it, so any temp file seen then is stale.
    ///
    /// Symlinks, dirs and other names are left alone. A failed delete is logged, not fatal.
    fn prune_stale_temps(&self) -> Result<(), PrintError> {
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            // `DirEntry::file_type` is lstat-like, so a symlink is never followed.
            if !entry.file_type()?.is_file() || !is_stale_temp_name(&entry.file_name()) {
                continue;
            }
            if let Err(err) = fs::remove_file(entry.path()) {
                eprintln!(
                    "owo-printd: could not prune temp card {}: {err}",
                    entry.path().display()
                );
            }
        }
        Ok(())
    }

    /// `<dir>/<id>.json`.
    fn card_path(&self, id: &ApprovalId) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    /// Reads one card (`0600`, no symlink, size-capped); its stored id must match `id`.
    ///
    /// Returns `Ok(None)` when no card file exists; fails with [`PrintError::Io`] on a refused,
    /// unparsable, or mismatched card.
    fn read(&self, id: &ApprovalId) -> Result<Option<ApprovalRecord>, PrintError> {
        let path = self.card_path(id);
        let Some(raw) = read_private_file(&path, MAX_CARD_BYTES)? else {
            return Ok(None);
        };
        let record: ApprovalRecord = serde_json::from_str(&raw)
            .map_err(|err| refused(&path, &format!("unreadable approval card: {err}")))?;
        if record.id != *id {
            return Err(refused(
                &path,
                "approval card id does not match its file name",
            ));
        }
        Ok(Some(record))
    }

    /// Atomically writes `record` (`0600` temp file, `fsync`, `rename`).
    ///
    /// Fails with [`PrintError::Io`] when the dir is refused or the write fails; a failure
    /// before the rename leaves the old card intact.
    fn write(&self, record: &ApprovalRecord) -> Result<(), PrintError> {
        let bytes = serde_json::to_vec_pretty(record)
            .map_err(|err| PrintError::ProtocolError(format!("approval card encode: {err}")))?;
        Ok(write_atomic_private(&self.card_path(&record.id), &bytes)?)
    }

    /// Every readable `apr_*.json` card with expiry applied.
    ///
    /// A bad card (symlink, loose mode, bad id, unparsable) is skipped and logged rather than
    /// failing the queue: it can never be resolved, since `get`/`resolve` refuse it by id.
    fn load_all(&self, now: u64) -> Result<Vec<ApprovalRecord>, PrintError> {
        let mut records = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let name = entry?.file_name();
            let Some(stem) = name
                .to_str()
                .filter(|n| n.starts_with(APPROVAL_ID_PREFIX))
                .and_then(|n| n.strip_suffix(".json"))
            else {
                continue;
            };
            match ApprovalId::parse(stem).and_then(|id| self.read(&id)) {
                Ok(Some(mut record)) => {
                    record.expire(now);
                    records.push(record);
                }
                Ok(None) => {}
                Err(err) => eprintln!("owo-printd: skipping approval card {stem}: {err}"),
            }
        }
        Ok(records)
    }

    /// Deletes each card `drop` selects and returns the rest; a failed delete keeps the
    /// card and is logged.
    fn remove_where(
        &self,
        records: Vec<ApprovalRecord>,
        drop: impl Fn(&ApprovalRecord) -> bool,
    ) -> Vec<ApprovalRecord> {
        records
            .into_iter()
            .filter(|r| {
                if !drop(r) {
                    return true;
                }
                match fs::remove_file(self.card_path(&r.id)) {
                    Ok(()) => false,
                    Err(err) => {
                        eprintln!("owo-printd: could not prune approval {}: {err}", r.id);
                        true
                    }
                }
            })
            .collect()
    }
}

/// `apr_<valid id>.json.<pid>.tmp`, the temp name `write_atomic_private` gives a card.
fn is_stale_temp_name(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .and_then(|n| n.strip_suffix(".tmp"))
        .and_then(|n| n.rsplit_once(".json."))
        .is_some_and(|(stem, pid)| {
            !pid.is_empty()
                && pid.bytes().all(|b| b.is_ascii_digit())
                && ApprovalId::parse(stem).is_ok()
        })
}

/// [`denied`] as a [`PrintError`].
fn refused(path: &Path, reason: &str) -> PrintError {
    PrintError::Io(denied(path, reason))
}

/// Closed for longer than [`RESOLVED_RETENTION_SECS`] at `now`.
fn past_retention(record: &ApprovalRecord, now: u64) -> bool {
    let closed_at = record
        .resolved_at_unix_ms
        .unwrap_or(record.expires_at_unix_ms);
    record.status != ApprovalStatus::Pending
        && now > closed_at.saturating_add(RESOLVED_RETENTION_SECS * 1000)
}

impl ApprovalQueue for FileApprovalQueue {
    fn stage(&self, action: StagedAction) -> Result<ApprovalRecord, PrintError> {
        let _lock = self.lock()?;
        let now = (self.clock)();
        let records = self.remove_where(self.load_all(now)?, |r| past_retention(r, now));
        ensure_pending_capacity(&records, now)?;
        let records = if records.len() >= MAX_APPROVAL_RECORDS {
            self.remove_where(records, |r| !r.is_live(now))
        } else {
            records
        };
        if records.len() >= MAX_APPROVAL_RECORDS {
            return Err(PrintError::SafetyRejected(format!(
                "too many approval records (max {MAX_APPROVAL_RECORDS})"
            )));
        }
        let record = ApprovalRecord::pending(action, now, self.ttl_secs)?;
        self.write(&record)?;
        Ok(record)
    }

    fn get(&self, id: &ApprovalId) -> Result<Option<ApprovalRecord>, PrintError> {
        let _lock = self.lock()?;
        let now = (self.clock)();
        Ok(self.read(id)?.map(|mut record| {
            record.expire(now);
            record
        }))
    }

    fn list(&self) -> Result<Vec<ApprovalRecord>, PrintError> {
        let _lock = self.lock()?;
        let mut all = self.load_all((self.clock)())?;
        all.sort_by_key(|r| std::cmp::Reverse(r.staged_at_unix_ms));
        Ok(all)
    }

    fn resolve(
        &self,
        id: &ApprovalId,
        decision: ApprovalDecision,
        manual_plate_checked: bool,
        revalidate: Revalidate<'_>,
    ) -> Result<ApprovalRecord, PrintError> {
        let _lock = self.lock()?;
        let now = (self.clock)();
        let mut record = self
            .read(id)?
            .ok_or_else(|| PrintError::SafetyRejected(format!("unknown approval_id '{id}'")))?;
        let before = record.clone();
        let decided = record.apply_decision(decision, manual_plate_checked, now, revalidate);
        // Persisted before returning, so `Approved` is on disk before the caller dispatches.
        if record != before {
            self.write(&record)?;
        }
        decided.map(|()| record)
    }

    fn record_outcome(&self, id: &ApprovalId, outcome: String) -> Result<(), PrintError> {
        let _lock = self.lock()?;
        let mut record = self.read(id)?.ok_or_else(|| {
            PrintError::SafetyRejected(format!(
                "approval '{id}' is not approved; no outcome recorded"
            ))
        })?;
        record.set_outcome(outcome)?;
        self.write(&record)
    }
}
