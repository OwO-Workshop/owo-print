// SPDX-License-Identifier: Apache-2.0

//! Physical-action staging seam for 1-click human Micro-Approval Cards.
//!
//! `PRINT-06` agents can only *stage* a physical action here. `PRINT-07` (#3) extends
//! [`ApprovalQueue`] with resolution (approve/deny), the `owo ui print` card, and dispatch to
//! `PrinterBackend`; nothing in this module ever touches a printer.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::domain::{PrinterCommand, PrinterTelemetry, UploadTarget};
use crate::error::PrintError;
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
}

/// Immutable copy of a validated `.gcode.3mf` to upload over FTPS once approved.
///
/// `local_path` is a private `0600` copy made at staging time, never the agent-supplied path.
/// PRINT-07 must re-hash it against `sha256_hex` / `size_bytes` before dispatch and refuse
/// on any mismatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedUpload {
    /// Private copy to upload; never the agent-supplied path.
    pub local_path: PathBuf,
    /// Remote name and plate to start on the printer.
    pub target: UploadTarget,
    /// Lowercase hex SHA-256 of `local_path` at staging time.
    pub sha256_hex: String,
    /// Byte size of `local_path` at staging time.
    pub size_bytes: u64,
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
    /// File to upload before `commands` run; set only by `owo_print_start_print`.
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
}

/// Staging seam between the MCP surface and the human approval flow.
///
/// Agents may only call [`ApprovalQueue::stage`] and [`ApprovalQueue::get`]; there is
/// deliberately no agent-reachable way to approve. `PRINT-07` (#3) adds approve/deny,
/// re-validation and dispatch on top of this trait for the human `owo ui print` card.
pub trait ApprovalQueue: Send + Sync {
    /// Stores `action` as [`ApprovalStatus::Pending`] with a fresh id and TTL.
    fn stage(&self, action: StagedAction) -> Result<ApprovalRecord, PrintError>;

    /// Returns the record, reporting a lapsed pending card as [`ApprovalStatus::Expired`].
    fn get(&self, id: &ApprovalId) -> Result<Option<ApprovalRecord>, PrintError>;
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
        if records.len() >= MAX_APPROVAL_RECORDS {
            records
                .retain(|_, r| r.status == ApprovalStatus::Pending && now < r.expires_at_unix_ms);
        }
        if records.len() >= MAX_APPROVAL_RECORDS {
            return Err(PrintError::SafetyRejected(format!(
                "too many pending approvals (max {MAX_APPROVAL_RECORDS})"
            )));
        }
        let record = ApprovalRecord {
            id: ApprovalId::generate()?,
            action,
            status: ApprovalStatus::Pending,
            staged_at_unix_ms: now,
            expires_at_unix_ms: now.saturating_add(self.ttl_secs * 1000),
        };
        records.insert(record.id.clone(), record.clone());
        Ok(record)
    }

    fn get(&self, id: &ApprovalId) -> Result<Option<ApprovalRecord>, PrintError> {
        let now = (self.clock)();
        let mut records = self.lock()?;
        Ok(records.get_mut(id).map(|record| {
            if record.status == ApprovalStatus::Pending && now >= record.expires_at_unix_ms {
                record.status = ApprovalStatus::Expired;
            }
            record.clone()
        }))
    }
}

/// Current wall-clock time in Unix milliseconds (`0` before the epoch).
#[must_use]
pub fn system_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
