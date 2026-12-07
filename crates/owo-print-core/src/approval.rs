// SPDX-License-Identifier: Apache-2.0

//! Physical-action staging seam for 1-click human Micro-Approval Cards.
//!
//! Agents can only *stage* a physical action and read its status. [`ApprovalQueue::resolve`]
//! is for the human UI transport alone (`owo ui print`, PRINT-08 #1), never for MCP or
//! Service RPC. Nothing in this module ever touches a printer.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::config::PrinterBackendKind;
use crate::domain::{PrinterCommand, PrinterTelemetry, UploadTarget};
use crate::error::PrintError;
use crate::lan_guard::LanIp;
use crate::printer_id::PrinterId;

/// Prefix of every [`ApprovalId`].
pub const APPROVAL_ID_PREFIX: &str = "apr_";

/// Default staged-card lifetime (`print.schema.json` `safety.approval_ttl_secs`).
pub const DEFAULT_APPROVAL_TTL_SECS: u64 = 180;

/// Minimum staged-card lifetime accepted by `print.schema.json`.
pub const MIN_APPROVAL_TTL_SECS: u64 = 30;

/// Maximum staged-card lifetime accepted by `print.schema.json`.
pub const MAX_APPROVAL_TTL_SECS: u64 = 600;

/// Maximum records held in memory before staging fails closed.
pub const MAX_APPROVAL_RECORDS: usize = 256;

/// Maximum unexpired pending cards before staging fails closed (anti-DoS); matches
/// `owo-control`'s `MAX_PENDING_APPROVALS`, so both stores share one bound.
pub const MAX_PENDING_APPROVALS: usize = 64;

/// Banner the card shows when a required bed frame could not be captured.
pub const CAMERA_UNAVAILABLE_BANNER: &str =
    "CAMERA UNAVAILABLE — MANUAL BUILD PLATE CHECK REQUIRED BEFORE APPROVING!";

/// Hex chars after the prefix: 32 chars = 128 bits, too many to guess an id.
const APPROVAL_ID_HEX_LEN: usize = 32;

/// Unguessable approval handle: `apr_` + 32 lowercase hex chars from `/dev/urandom`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ApprovalId(String);

impl ApprovalId {
    /// Generates a fresh id from 128 bits of kernel randomness.
    ///
    /// Fails with [`PrintError::Io`] if `/dev/urandom` cannot be opened or read.
    pub fn generate() -> Result<Self, PrintError> {
        let mut bytes = [0u8; APPROVAL_ID_HEX_LEN / 2];
        File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        Ok(Self(format!("{APPROVAL_ID_PREFIX}{hex}")))
    }

    /// Parses an id, requiring the exact `apr_<32 lowercase hex>` shape.
    ///
    /// Fails with [`PrintError::InvalidApprovalId`] on any other shape, uppercase hex included.
    pub fn parse(raw: &str) -> Result<Self, PrintError> {
        let valid = raw.strip_prefix(APPROVAL_ID_PREFIX).is_some_and(|hex| {
            hex.len() == APPROVAL_ID_HEX_LEN
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
        if !valid {
            return Err(PrintError::InvalidApprovalId(
                "must match ^apr_[0-9a-f]{32}$".to_owned(),
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    /// The full id text, prefix included.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ApprovalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for ApprovalId {
    type Error = PrintError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw)
    }
}

impl From<ApprovalId> for String {
    fn from(id: ApprovalId) -> Self {
        id.0
    }
}

/// Bed camera frame captured for the card: a `0600` local file plus its digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CameraSnapshotRef {
    /// Private `0600` JPEG the card renders.
    pub path: PathBuf,
    /// Lowercase hex SHA-256 of the file, so the card can detect a swapped frame.
    pub sha256_hex: String,
    /// Capture time, so the card can show how stale the frame is.
    pub captured_at_unix_ms: u64,
    /// Frame width in pixels, when the camera reports it.
    pub width: Option<u32>,
    /// Frame height in pixels, when the camera reports it.
    pub height: Option<u32>,
}

/// Immutable copy of a validated `.gcode.3mf` (a plain `.gcode` on Klipper) to upload once
/// approved.
///
/// `local_path` is a private `0600` copy made at staging time, never the agent-supplied path.
/// Approval re-hashes it against `sha256_hex` / `size_bytes`, refuses on any mismatch, and
/// uploads only the verified snapshot that re-hash produced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedUpload {
    /// Private copy to upload; never the agent-supplied path.
    pub local_path: PathBuf,
    /// Remote name on the printer; the plate comes from the card's `StartProjectFile`.
    pub target: UploadTarget,
    /// Lowercase hex SHA-256 of `local_path` at staging time.
    pub sha256_hex: String,
    /// Byte size of `local_path` at staging time.
    pub size_bytes: u64,
    /// Cached JSON of the selected plate manifest (without thumbnail bytes) captured at
    /// staging time so listing cards never re-runs `inspect_3mf`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plate_summary_json: Option<String>,
}

/// One validated physical action awaiting a human decision.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StagedAction {
    /// MCP wire name that staged it, e.g. `owo_print_set_temps`.
    pub tool: String,
    /// Printer the commands go to.
    pub printer_id: PrinterId,
    /// Commands dispatched in order after approval (already safety-validated).
    pub commands: Vec<PrinterCommand>,
    /// File to upload before `commands` run; set only by `owo_print_upload_and_start_print`.
    pub upload: Option<StagedUpload>,
    /// Human-readable card text.
    pub summary: String,
    /// Card rendered as dangerous (stop, raw G-code).
    pub danger: bool,
    /// Bed frame at staging time; `None` when capture failed, since the card also shows the
    /// live feed.
    pub camera_snapshot: Option<CameraSnapshotRef>,
    /// Telemetry at staging time (current temps, Vortek/AMS state) for the diff view.
    pub current_telemetry: Option<PrinterTelemetry>,
    /// Printer LAN IP pinned at staging; approval fails if the fleet entry changed since.
    pub printer_lan_ip: LanIp,
    /// Printer backend kind pinned at staging; approval fails unless the fleet entry still
    /// has it. `None` (a card staged before it was pinned) is refused.
    #[serde(default)]
    pub printer_backend: Option<PrinterBackendKind>,
    /// A bed frame must be shown (start, resume); without one the human must tick the
    /// manual plate check.
    pub camera_required: bool,
    /// Why a required frame could not be captured; never contains secrets.
    pub camera_error: Option<String>,
}

impl StagedAction {
    /// `fresh` with a frame, `unavailable` when one was required but missing, else
    /// `not_required`.
    #[must_use]
    pub fn camera_status(&self) -> &'static str {
        match (self.camera_snapshot.is_some(), self.camera_required) {
            (true, _) => "fresh",
            (false, true) => "unavailable",
            (false, false) => "not_required",
        }
    }

    /// Approval needs `manual_plate_checked: true` because no required frame exists.
    #[must_use]
    pub fn needs_manual_plate_check(&self) -> bool {
        self.camera_required && self.camera_snapshot.is_none()
    }
}

/// A human's answer to a card, submitted only through the UI transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    /// Re-validate and dispatch.
    Approve,
    /// Close the card; the printer gets nothing.
    Deny,
}

/// Lifecycle of a staged card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    /// Awaiting a human decision and within its TTL.
    Pending,
    /// A human approved it.
    Approved,
    /// A human denied it.
    Denied,
    /// Its TTL lapsed while pending; it can no longer be approved.
    Expired,
}

/// A staged action with its id, status, and lifetime.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalRecord {
    /// Handle the agent polls with.
    pub id: ApprovalId,
    /// The validated action awaiting a decision.
    pub action: StagedAction,
    /// Lifecycle state as of the last read.
    pub status: ApprovalStatus,
    /// Staging time in Unix milliseconds.
    pub staged_at_unix_ms: u64,
    /// `staged_at_unix_ms` plus the queue TTL; a pending card reads as expired from here on.
    pub expires_at_unix_ms: u64,
    /// The human ticked "I physically inspected the build plate" when approving.
    pub manual_plate_checked: bool,
    /// When a human approved or denied it.
    pub resolved_at_unix_ms: Option<u64>,
    /// Rejection reason or dispatch result, for the card and the agent's poll.
    pub outcome: Option<String>,
}

/// Re-validation run under the queue lock before a card turns [`ApprovalStatus::Approved`].
pub type Revalidate<'a> = &'a dyn Fn(&ApprovalRecord) -> Result<(), PrintError>;

/// Card store shared by the MCP surface (stage, get) and the human UI transport (resolve).
///
/// Agents may only reach [`ApprovalQueue::stage`] and [`ApprovalQueue::get`].
/// [`ApprovalQueue::resolve`] and [`ApprovalQueue::record_outcome`] must only be wired to the
/// human `owo ui print` transport, never to an MCP tool or Service RPC method.
pub trait ApprovalQueue: Send + Sync {
    /// Stores `action` as [`ApprovalStatus::Pending`] with a fresh id and TTL.
    ///
    /// Fails closed past [`MAX_PENDING_APPROVALS`] unexpired pending cards.
    fn stage(&self, action: StagedAction) -> Result<ApprovalRecord, PrintError>;

    /// Returns the record, reporting a lapsed pending card as [`ApprovalStatus::Expired`].
    fn get(&self, id: &ApprovalId) -> Result<Option<ApprovalRecord>, PrintError>;

    /// Every record, newest first, with expiry applied.
    fn list(&self) -> Result<Vec<ApprovalRecord>, PrintError>;

    /// Applies a human decision exactly once, under the queue lock.
    ///
    /// Fails with [`PrintError::SafetyRejected`] when the card is unknown, not pending, or
    /// expired (which marks it [`ApprovalStatus::Expired`]). Approving a card that
    /// [`StagedAction::needs_manual_plate_check`] without `manual_plate_checked` fails and
    /// leaves it pending. A `revalidate` failure marks it [`ApprovalStatus::Denied`] with the
    /// reason. Otherwise the card turns `Approved` *before* the caller dispatches, so a retry
    /// can never replay it.
    fn resolve(
        &self,
        id: &ApprovalId,
        decision: ApprovalDecision,
        manual_plate_checked: bool,
        revalidate: Revalidate<'_>,
    ) -> Result<ApprovalRecord, PrintError>;

    /// Stores the dispatch result on an [`ApprovalStatus::Approved`] card.
    fn record_outcome(&self, id: &ApprovalId, outcome: String) -> Result<(), PrintError>;
}

/// Millisecond Unix clock, injectable for deterministic TTL tests.
pub type UnixMsClock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Process-local [`ApprovalQueue`]; cards do not survive a daemon restart.
pub struct InMemoryApprovalQueue {
    /// Card lifetime, already clamped to `30..=600`.
    ttl_secs: u64,
    /// Time source for staging and expiry checks.
    clock: UnixMsClock,
    /// All records by id, capped at [`MAX_APPROVAL_RECORDS`].
    records: Mutex<BTreeMap<ApprovalId, ApprovalRecord>>,
}

impl fmt::Debug for InMemoryApprovalQueue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryApprovalQueue")
            .field("ttl_secs", &self.ttl_secs)
            .finish_non_exhaustive()
    }
}

impl InMemoryApprovalQueue {
    /// Queue on the system clock; `ttl_secs` is clamped to `30..=600`.
    #[must_use]
    pub fn new(ttl_secs: u64) -> Self {
        Self::with_clock(ttl_secs, Arc::new(system_unix_ms))
    }

    /// Queue on an injected clock; `ttl_secs` is clamped to `30..=600`.
    #[must_use]
    pub fn with_clock(ttl_secs: u64, clock: UnixMsClock) -> Self {
        Self {
            ttl_secs: ttl_secs.clamp(MIN_APPROVAL_TTL_SECS, MAX_APPROVAL_TTL_SECS),
            clock,
            records: Mutex::new(BTreeMap::new()),
        }
    }

    /// Card lifetime in seconds, after clamping.
    #[must_use]
    pub fn ttl_secs(&self) -> u64 {
        self.ttl_secs
    }

    /// Locks the record map; fails with [`PrintError::ProtocolError`] if a holder panicked.
    fn lock(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, BTreeMap<ApprovalId, ApprovalRecord>>, PrintError> {
        self.records
            .lock()
            .map_err(|_| PrintError::ProtocolError("approval queue lock poisoned".to_owned()))
    }
}

impl ApprovalQueue for InMemoryApprovalQueue {
    fn stage(&self, action: StagedAction) -> Result<ApprovalRecord, PrintError> {
        let now = (self.clock)();
        let mut records = self.lock()?;
        ensure_pending_capacity(records.values(), now)?;
        if records.len() >= MAX_APPROVAL_RECORDS {
            records.retain(|_, r| r.is_live(now));
        }
        if records.len() >= MAX_APPROVAL_RECORDS {
            return Err(PrintError::SafetyRejected(format!(
                "too many pending approvals (max {MAX_APPROVAL_RECORDS})"
            )));
        }
        let record = ApprovalRecord::pending(action, now, self.ttl_secs)?;
        records.insert(record.id.clone(), record.clone());
        Ok(record)
    }

    fn get(&self, id: &ApprovalId) -> Result<Option<ApprovalRecord>, PrintError> {
        let now = (self.clock)();
        let mut records = self.lock()?;
        Ok(records.get_mut(id).map(|record| {
            record.expire(now);
            record.clone()
        }))
    }

    fn list(&self) -> Result<Vec<ApprovalRecord>, PrintError> {
        let now = (self.clock)();
        let mut records = self.lock()?;
        let mut all: Vec<ApprovalRecord> = records
            .values_mut()
            .map(|record| {
                record.expire(now);
                record.clone()
            })
            .collect();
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
        let mut records = self.lock()?;
        // Read after locking, so a resolve that waited on another can't approve a lapsed card.
        let now = (self.clock)();
        let record = records
            .get_mut(id)
            .ok_or_else(|| PrintError::SafetyRejected(format!("unknown approval_id '{id}'")))?;
        record.apply_decision(decision, manual_plate_checked, now, revalidate)?;
        Ok(record.clone())
    }

    fn record_outcome(&self, id: &ApprovalId, outcome: String) -> Result<(), PrintError> {
        let mut records = self.lock()?;
        records
            .get_mut(id)
            .ok_or_else(|| not_approved(id))?
            .set_outcome(outcome)
    }
}

/// Fails closed with [`PrintError::SafetyRejected`] once `records` hold
/// [`MAX_PENDING_APPROVALS`] unexpired pending cards.
pub fn ensure_pending_capacity<'a>(
    records: impl IntoIterator<Item = &'a ApprovalRecord>,
    now: u64,
) -> Result<(), PrintError> {
    let pending = records
        .into_iter()
        .filter(|r| r.status == ApprovalStatus::Pending && now < r.expires_at_unix_ms)
        .count();
    if pending >= MAX_PENDING_APPROVALS {
        return Err(PrintError::SafetyRejected(format!(
            "too many pending approvals (max {MAX_PENDING_APPROVALS}); resolve some in owo ui print"
        )));
    }
    Ok(())
}

/// Error for an outcome recorded on a card that is missing or not approved.
fn not_approved(id: &ApprovalId) -> PrintError {
    PrintError::SafetyRejected(format!(
        "approval '{id}' is not approved; no outcome recorded"
    ))
}

impl ApprovalRecord {
    /// A fresh [`ApprovalStatus::Pending`] record for `action`, expiring `ttl_secs` after `now`.
    ///
    /// Fails with [`PrintError::Io`] if no id can be generated.
    pub fn pending(action: StagedAction, now: u64, ttl_secs: u64) -> Result<Self, PrintError> {
        Ok(Self {
            id: ApprovalId::generate()?,
            action,
            status: ApprovalStatus::Pending,
            staged_at_unix_ms: now,
            expires_at_unix_ms: now.saturating_add(ttl_secs.saturating_mul(1000)),
            manual_plate_checked: false,
            resolved_at_unix_ms: None,
            outcome: None,
        })
    }

    /// Marks a lapsed pending card [`ApprovalStatus::Expired`].
    pub fn expire(&mut self, now: u64) {
        if self.status == ApprovalStatus::Pending && now >= self.expires_at_unix_ms {
            self.status = ApprovalStatus::Expired;
        }
    }

    /// Pending and unexpired, or approved with no outcome yet (mid-dispatch). Live cards are
    /// never evicted at the record cap: a mid-dispatch card is the only record the printer acted.
    #[must_use]
    pub fn is_live(&self, now: u64) -> bool {
        (self.status == ApprovalStatus::Pending && now < self.expires_at_unix_ms)
            || (self.status == ApprovalStatus::Approved && self.outcome.is_none())
    }

    /// The decision rules behind [`ApprovalQueue::resolve`], applied to this record at `now`.
    ///
    /// On error the record may still have changed (now `Expired` or `Denied`), so a store
    /// must persist it either way.
    pub fn apply_decision(
        &mut self,
        decision: ApprovalDecision,
        manual_plate_checked: bool,
        now: u64,
        revalidate: Revalidate<'_>,
    ) -> Result<(), PrintError> {
        self.expire(now);
        match self.status {
            ApprovalStatus::Pending => {}
            ApprovalStatus::Expired => {
                return Err(PrintError::SafetyRejected(format!(
                    "approval '{}' expired; nothing was sent to the printer",
                    self.id
                )));
            }
            ApprovalStatus::Approved | ApprovalStatus::Denied => {
                return Err(PrintError::SafetyRejected(format!(
                    "approval '{}' was already resolved; approvals are single-use",
                    self.id
                )));
            }
        }
        if decision == ApprovalDecision::Approve
            && self.action.needs_manual_plate_check()
            && !manual_plate_checked
        {
            return Err(PrintError::SafetyRejected(
                "camera unavailable: confirm the manual build plate check before approving"
                    .to_owned(),
            ));
        }
        self.resolved_at_unix_ms = Some(now);
        self.manual_plate_checked = manual_plate_checked;
        if decision == ApprovalDecision::Deny {
            self.status = ApprovalStatus::Denied;
            self.outcome = Some("denied by user; nothing was sent to the printer".to_owned());
            return Ok(());
        }
        if let Err(err) = revalidate(self) {
            self.status = ApprovalStatus::Denied;
            self.outcome = Some(format!("rejected at approval: {err}"));
            return Err(err);
        }
        self.status = ApprovalStatus::Approved;
        Ok(())
    }

    /// Stores the dispatch result; fails unless the card is [`ApprovalStatus::Approved`].
    pub fn set_outcome(&mut self, outcome: String) -> Result<(), PrintError> {
        if self.status != ApprovalStatus::Approved {
            return Err(not_approved(&self.id));
        }
        self.outcome = Some(outcome);
        Ok(())
    }
}

/// Current wall-clock time in Unix milliseconds (`0` before the epoch).
#[must_use]
pub fn system_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
