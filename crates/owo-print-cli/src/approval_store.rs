// SPDX-License-Identifier: Apache-2.0

//! File-backed [`ApprovalQueue`]: one `0600` `apr_*.json` card per approval in a `0700` dir,
//! every operation under `flock(LOCK_EX)` on `.approvals.lock`, so cards survive a daemon
//! restart and every process on the same home sees one queue.
//!
//! Shares the `.approvals.lock` layout with `owod`'s unified `~/Library/Application Support/owo/approvals`
//! store when connected (via [`OwodApprovalQueue`]), falling back to the standalone
//! `~/Library/Application Support/owo/print/approvals` directory when `owod` is absent.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use owo_print_core::{
    APPROVAL_ID_PREFIX, ApprovalDecision, ApprovalId, ApprovalQueue, ApprovalRecord,
    ApprovalStatus, MAX_APPROVAL_RECORDS, MAX_APPROVAL_TTL_SECS, MIN_APPROVAL_TTL_SECS, PrintError,
    Revalidate, StagedAction, UnixMsClock, ensure_pending_capacity, system_unix_ms,
};
use serde_json::{Map, Value, json};

use crate::secure_fs::{denied, lock_exclusive, read_private_file, write_atomic_private};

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
    ttl_secs: AtomicU64,
    /// Time source for staging, expiry, and retention.
    clock: UnixMsClock,
}

impl std::fmt::Debug for FileApprovalQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileApprovalQueue")
            .field("dir", &self.dir)
            .field("ttl_secs", &self.ttl_secs.load(Ordering::Acquire))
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
            ttl_secs: AtomicU64::new(ttl_secs.clamp(MIN_APPROVAL_TTL_SECS, MAX_APPROVAL_TTL_SECS)),
            clock,
        }
    }

    /// Updates the card lifetime (`30..=600` seconds) for future staged cards.
    pub fn set_ttl_secs(&self, ttl_secs: u64) {
        self.ttl_secs.store(
            ttl_secs.clamp(MIN_APPROVAL_TTL_SECS, MAX_APPROVAL_TTL_SECS),
            Ordering::Release,
        );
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
        let file = lock_exclusive(&self.dir.join(LOCK_FILE))?;
        let lock = QueueLock { _file: file };
        self.prune_stale_temps()?;
        Ok(lock)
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
                crate::logging::emit_msg(
                    owo_ctl::logging::LogLevel::Warn,
                    "print::approvals",
                    "approvals.prune_temp_failed",
                    format!("{}: {err}", entry.path().display()),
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
    /// When `skip_non_print` is `true` (directory scans), silently returns `Ok(None)` for valid
    /// non-print JSON cards from `owod` or other OwO products sharing the unified `approvals/`
    /// directory (whose `"action"` object has no `"printer_id"`).
    fn read_card(
        &self,
        id: &ApprovalId,
        skip_non_print: bool,
    ) -> Result<Option<ApprovalRecord>, PrintError> {
        let path = self.card_path(id);
        let Some(raw) = read_private_file(&path, MAX_CARD_BYTES)? else {
            return Ok(None);
        };
        let record: ApprovalRecord = if skip_non_print {
            let value: Value = serde_json::from_str(&raw)
                .map_err(|err| refused(&path, &format!("unreadable approval card: {err}")))?;
            if value.as_object().is_some_and(|obj| {
                obj.get("action")
                    .and_then(Value::as_object)
                    .is_none_or(|a| !a.contains_key("printer_id"))
            }) {
                return Ok(None);
            }
            serde_json::from_value(value)
                .map_err(|err| refused(&path, &format!("unreadable approval card: {err}")))?
        } else {
            serde_json::from_str(&raw)
                .map_err(|err| refused(&path, &format!("unreadable approval card: {err}")))?
        };
        if record.id != *id {
            return Err(refused(
                &path,
                "approval card id does not match its file name",
            ));
        }
        Ok(Some(record))
    }

    fn read(&self, id: &ApprovalId) -> Result<Option<ApprovalRecord>, PrintError> {
        self.read_card(id, false)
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
            match ApprovalId::parse(stem).and_then(|id| self.read_card(&id, true)) {
                Ok(Some(mut record)) => {
                    record.expire(now);
                    records.push(record);
                }
                Ok(None) => {}
                Err(err) => crate::logging::emit_msg(
                    owo_ctl::logging::LogLevel::Warn,
                    "print::approvals",
                    "approvals.card_skipped",
                    format!("{stem}: {err}"),
                ),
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
                        crate::logging::emit_msg(
                            owo_ctl::logging::LogLevel::Warn,
                            "print::approvals",
                            "approvals.prune_failed",
                            format!("{}: {err}", r.id),
                        );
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
        let record = ApprovalRecord::pending(action, now, self.ttl_secs.load(Ordering::Acquire))?;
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

/// Metadata-only approval lifecycle event emitted over `owod.sock` (`print.approval.changed`).
///
/// Enforces Control-Plane vs Data-Plane separation (`SPEC.md` §7): carries only opaque IDs,
/// status, and SHA-256 digests — never raw camera JPEG bytes, `.3mf` upload blobs, filesystem
/// paths, LAN IPv4 addresses, or secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalSyncEvent {
    pub approval_id: String,
    pub printer_id: String,
    pub tool: String,
    pub status: ApprovalStatus,
    pub danger: bool,
    pub camera_status: &'static str,
    pub camera_snapshot_sha256: Option<String>,
    pub upload_sha256: Option<String>,
    pub expires_at_unix_ms: u64,
    pub resolved_at_unix_ms: Option<u64>,
}

impl ApprovalSyncEvent {
    /// Extracts bounded, metadata-only fields from an [`ApprovalRecord`].
    #[must_use]
    pub fn from_record(record: &ApprovalRecord) -> Self {
        Self {
            approval_id: record.id.as_str().to_owned(),
            printer_id: record.action.printer_id.as_str().to_owned(),
            tool: record.action.tool.clone(),
            status: record.status,
            danger: record.action.danger,
            camera_status: record.action.camera_status(),
            camera_snapshot_sha256: record
                .action
                .camera_snapshot
                .as_ref()
                .map(|s| s.sha256_hex.clone()),
            upload_sha256: record.action.upload.as_ref().map(|u| u.sha256_hex.clone()),
            expires_at_unix_ms: record.expires_at_unix_ms,
            resolved_at_unix_ms: record.resolved_at_unix_ms,
        }
    }

    /// Converts into a schema-validated `print.approval.changed` JSON payload object.
    #[must_use]
    pub fn to_payload_map(&self) -> Map<String, Value> {
        let status_str = match self.status {
            ApprovalStatus::Pending => "pending",
            ApprovalStatus::Approved => "approved",
            ApprovalStatus::Denied => "denied",
            ApprovalStatus::Expired => "expired",
        };
        let mut map = Map::new();
        map.insert("approval_id".to_owned(), json!(self.approval_id));
        map.insert("printer_id".to_owned(), json!(self.printer_id));
        map.insert("tool".to_owned(), json!(self.tool));
        map.insert("status".to_owned(), json!(status_str));
        map.insert("danger".to_owned(), json!(self.danger));
        map.insert("can_agent_self_approve".to_owned(), json!(false));
        map.insert("camera_status".to_owned(), json!(self.camera_status));
        if let Some(ref sha) = self.camera_snapshot_sha256 {
            map.insert("camera_snapshot_sha256".to_owned(), json!(sha));
        }
        if let Some(ref sha) = self.upload_sha256 {
            map.insert("upload_sha256".to_owned(), json!(sha));
        }
        map.insert(
            "expires_at_unix_ms".to_owned(),
            json!(self.expires_at_unix_ms),
        );
        if let Some(resolved_at) = self.resolved_at_unix_ms {
            map.insert("resolved_at_unix_ms".to_owned(), json!(resolved_at));
        }
        map
    }
}

/// Callback invoked whenever a print approval changes while connected to `owod`.
pub type ApprovalChangeHook = Arc<dyn Fn(ApprovalSyncEvent) + Send + Sync>;

/// Unified `owod`-backed [`ApprovalQueue`] with automatic Pillar 1 [`FileApprovalQueue`] fallback.
///
/// - When `owod_connected` is `true`, cards are staged into the hub-owned
///   `~/Library/Application Support/owo/approvals/` store and metadata-only lifecycle events are
///   emitted via `on_change` (zero JPEG bytes, zero `.3mf` blobs, zero secrets).
/// - When `owod` is absent (`owod_connected == false`), cards are staged into the standalone
///   `~/Library/Application Support/owo/print/approvals/` store without touching `owod`'s dir.
/// - Every physical safety invariant in `approve.rs` (human-only resolution, single-use
///   persistence before hardware dispatch, re-validation under `flock`) is preserved identically
///   in both modes.
pub struct OwodApprovalQueue {
    unified: FileApprovalQueue,
    fallback: FileApprovalQueue,
    owod_connected: Arc<AtomicBool>,
    on_change: RwLock<Option<ApprovalChangeHook>>,
}

impl std::fmt::Debug for OwodApprovalQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwodApprovalQueue")
            .field("unified_dir", &self.unified.dir)
            .field("fallback_dir", &self.fallback.dir)
            .field("owod_connected", &self.is_owod_connected())
            .finish_non_exhaustive()
    }
}

impl OwodApprovalQueue {
    /// Creates a unified queue on the system clock.
    #[must_use]
    pub fn new(
        unified_dir: PathBuf,
        fallback_dir: PathBuf,
        ttl_secs: u64,
        owod_connected: Arc<AtomicBool>,
    ) -> Self {
        let clock: UnixMsClock = Arc::new(system_unix_ms);
        Self {
            unified: FileApprovalQueue::with_clock(unified_dir, ttl_secs, Arc::clone(&clock)),
            fallback: FileApprovalQueue::with_clock(fallback_dir, ttl_secs, clock),
            owod_connected,
            on_change: RwLock::new(None),
        }
    }

    /// Updates the approval TTL on both unified and fallback stores after a config hot reload.
    pub fn set_ttl_secs(&self, ttl_secs: u64) {
        self.unified.set_ttl_secs(ttl_secs);
        self.fallback.set_ttl_secs(ttl_secs);
    }

    /// Returns `true` when `owod` is currently connected and the unified store is active.
    #[must_use]
    pub fn is_owod_connected(&self) -> bool {
        self.owod_connected.load(Ordering::Acquire)
    }

    /// Installs or clears the metadata-only change hook wired to the active `owod.sock` session.
    pub fn set_change_hook(&self, hook: Option<ApprovalChangeHook>) {
        match self.on_change.write() {
            Ok(mut guard) => *guard = hook,
            Err(poisoned) => *poisoned.into_inner() = hook,
        }
    }

    fn notify(&self, record: &ApprovalRecord) {
        if !self.is_owod_connected() {
            return;
        }
        let hook = match self.on_change.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        if let Some(cb) = hook {
            cb(ApprovalSyncEvent::from_record(record));
        }
    }

    fn store_has_card(store: &FileApprovalQueue, id: &ApprovalId) -> bool {
        store.dir.is_dir() && store.card_path(id).exists()
    }

    fn target_for_id(&self, id: &ApprovalId) -> &FileApprovalQueue {
        let use_unified = if self.is_owod_connected() {
            Self::store_has_card(&self.unified, id) || !Self::store_has_card(&self.fallback, id)
        } else {
            !Self::store_has_card(&self.fallback, id) && Self::store_has_card(&self.unified, id)
        };
        if use_unified {
            &self.unified
        } else {
            &self.fallback
        }
    }
}

impl ApprovalQueue for OwodApprovalQueue {
    fn stage(&self, action: StagedAction) -> Result<ApprovalRecord, PrintError> {
        let record = if self.is_owod_connected() {
            self.unified.stage(action)?
        } else {
            self.fallback.stage(action)?
        };
        self.notify(&record);
        Ok(record)
    }

    fn get(&self, id: &ApprovalId) -> Result<Option<ApprovalRecord>, PrintError> {
        let (primary, secondary) = if self.is_owod_connected() {
            (&self.unified, &self.fallback)
        } else {
            (&self.fallback, &self.unified)
        };
        if let Some(rec) = primary.get(id)? {
            return Ok(Some(rec));
        }
        if secondary.dir.is_dir() {
            return secondary.get(id);
        }
        Ok(None)
    }

    fn list(&self) -> Result<Vec<ApprovalRecord>, PrintError> {
        let mut by_id: BTreeMap<ApprovalId, ApprovalRecord> = BTreeMap::new();
        if self.fallback.dir.is_dir() {
            for rec in self.fallback.list()? {
                by_id.insert(rec.id.clone(), rec);
            }
        }
        if self.is_owod_connected() || self.unified.dir.is_dir() {
            for rec in self.unified.list()? {
                by_id.insert(rec.id.clone(), rec);
            }
        }
        let mut all: Vec<ApprovalRecord> = by_id.into_values().collect();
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
        let target = self.target_for_id(id);
        let before_status = target.get(id).ok().flatten().map(|r| r.status);
        let result = target.resolve(id, decision, manual_plate_checked, revalidate);
        if let Ok(ref record) = result {
            self.notify(record);
        } else if let Ok(Some(record)) = target.get(id)
            && Some(record.status) != before_status
        {
            self.notify(&record);
        }
        result
    }

    fn record_outcome(&self, id: &ApprovalId, outcome: String) -> Result<(), PrintError> {
        let target = self.target_for_id(id);
        target.record_outcome(id, outcome)?;
        if let Ok(Some(record)) = target.get(id) {
            self.notify(&record);
        }
        Ok(())
    }
}
