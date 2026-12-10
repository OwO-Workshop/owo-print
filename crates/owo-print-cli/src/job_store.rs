// SPDX-License-Identifier: Apache-2.0

//! Bounded, TTL-evicted store for asynchronous `slice_model` and `cad_to_plate` jobs
//! dispatched over `owod.sock`, polled via `print.get_job` (`owo_print_get_job`).

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use owo_print_core::system_unix_ms;
use serde::Serialize;
use serde_json::Value;

use crate::ui_tools::scrub_ipv4;

/// Maximum number of async jobs retained in memory at once.
pub const MAX_ASYNC_JOBS: usize = 64;

/// Retention TTL for completed or failed async jobs (30 minutes).
pub const ASYNC_JOB_TTL: Duration = Duration::from_secs(1800);

/// Maximum UTF-8 byte length of a stored error string.
const MAX_ERROR_BYTES: usize = 512;

/// Lifecycle state of an asynchronous slice or CAD-to-plate job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AsyncJobStatus {
    /// Accepted and waiting for worker execution.
    Queued,
    /// Currently executing in the background worker.
    Running,
    /// Finished successfully; `result` holds the full tool payload.
    Completed,
    /// Finished with an error; `error` holds the scrubbed failure message.
    Failed,
}

impl AsyncJobStatus {
    fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed)
    }
}

/// Snapshot of one asynchronous job returned by `owo_print_get_job` (`print.get_job`).
#[derive(Debug, Clone, Serialize)]
pub struct AsyncJobRecord {
    /// Opaque job identifier (e.g. `slice-1`).
    pub job_id: String,
    /// Canonical `owo-ctl` command name (`print.slice_model` or `print.cad_to_plate`).
    pub command: String,
    /// Target printer id when applicable (`cad_to_plate`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub printer_id: Option<String>,
    /// Current job lifecycle status.
    pub status: AsyncJobStatus,
    /// UTC epoch milliseconds when the job was queued.
    pub created_at_unix_ms: u64,
    /// UTC epoch milliseconds of the most recent state transition.
    pub updated_at_unix_ms: u64,
    /// UTC epoch milliseconds when the job reached a terminal state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_at_unix_ms: Option<u64>,
    /// Full result payload on `Completed` (includes `output_path`, `manifest`, `start_print_args`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Sanitized error message on `Failed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Thread-safe, bounded, TTL-evicted in-memory store of async slice/CAD jobs.
#[derive(Debug)]
pub struct AsyncJobStore {
    inner: Mutex<BTreeMap<String, AsyncJobRecord>>,
    max_jobs: usize,
    ttl_ms: u64,
}

impl Default for AsyncJobStore {
    fn default() -> Self {
        Self::new(MAX_ASYNC_JOBS, ASYNC_JOB_TTL)
    }
}

impl AsyncJobStore {
    /// Creates a store bounded to `max_jobs` entries with terminal retention `ttl`.
    #[must_use]
    pub fn new(max_jobs: usize, ttl: Duration) -> Self {
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        Self {
            inner: Mutex::new(BTreeMap::new()),
            max_jobs: max_jobs.max(1),
            ttl_ms,
        }
    }

    /// Inserts a newly queued job, pruning expired entries and evicting the oldest entry if full.
    pub fn insert_queued(&self, job_id: String, command: String, printer_id: Option<String>) {
        self.insert_queued_at(job_id, command, printer_id, system_unix_ms());
    }

    /// Inserts a newly queued job at an explicit timestamp (for deterministic unit tests).
    pub fn insert_queued_at(
        &self,
        job_id: String,
        command: String,
        printer_id: Option<String>,
        now_ms: u64,
    ) {
        let Ok(mut jobs) = self.inner.lock() else {
            return;
        };
        prune_expired(&mut jobs, now_ms, self.ttl_ms);
        evict_to_capacity(&mut jobs, self.max_jobs.saturating_sub(1));
        jobs.insert(
            job_id.clone(),
            AsyncJobRecord {
                job_id,
                command,
                printer_id,
                status: AsyncJobStatus::Queued,
                created_at_unix_ms: now_ms,
                updated_at_unix_ms: now_ms,
                completed_at_unix_ms: None,
                result: None,
                error: None,
            },
        );
    }

    /// Transitions a queued job to `Running`.
    pub fn mark_running(&self, job_id: &str) {
        self.mark_running_at(job_id, system_unix_ms());
    }

    /// Transitions a queued job to `Running` at an explicit timestamp.
    pub fn mark_running_at(&self, job_id: &str, now_ms: u64) {
        let Ok(mut jobs) = self.inner.lock() else {
            return;
        };
        if let Some(rec) = jobs.get_mut(job_id) {
            rec.status = AsyncJobStatus::Running;
            rec.updated_at_unix_ms = now_ms;
        }
    }

    /// Transitions a job to `Completed` with its full result payload.
    pub fn mark_completed(&self, job_id: &str, result: Value) {
        self.mark_completed_at(job_id, result, system_unix_ms());
    }

    /// Transitions a job to `Completed` at an explicit timestamp.
    pub fn mark_completed_at(&self, job_id: &str, result: Value, now_ms: u64) {
        let Ok(mut jobs) = self.inner.lock() else {
            return;
        };
        if let Some(rec) = jobs.get_mut(job_id) {
            rec.status = AsyncJobStatus::Completed;
            rec.updated_at_unix_ms = now_ms;
            rec.completed_at_unix_ms = Some(now_ms);
            rec.result = Some(result);
            rec.error = None;
        }
    }

    /// Transitions a job to `Failed` with an IPv4-scrubbed, bounded error string.
    pub fn mark_failed(&self, job_id: &str, error: &str) {
        self.mark_failed_at(job_id, error, system_unix_ms());
    }

    /// Transitions a job to `Failed` at an explicit timestamp.
    pub fn mark_failed_at(&self, job_id: &str, error: &str, now_ms: u64) {
        let Ok(mut jobs) = self.inner.lock() else {
            return;
        };
        if let Some(rec) = jobs.get_mut(job_id) {
            rec.status = AsyncJobStatus::Failed;
            rec.updated_at_unix_ms = now_ms;
            rec.completed_at_unix_ms = Some(now_ms);
            rec.result = None;
            rec.error = Some(truncate_utf8(&scrub_ipv4(error), MAX_ERROR_BYTES));
        }
    }

    /// Looks up a job by `job_id`, pruning expired terminal entries first.
    #[must_use]
    pub fn get(&self, job_id: &str) -> Option<AsyncJobRecord> {
        self.get_at(job_id, system_unix_ms())
    }

    /// Looks up a job at an explicit timestamp (for deterministic TTL tests).
    #[must_use]
    pub fn get_at(&self, job_id: &str, now_ms: u64) -> Option<AsyncJobRecord> {
        let Ok(mut jobs) = self.inner.lock() else {
            return None;
        };
        prune_expired(&mut jobs, now_ms, self.ttl_ms);
        jobs.get(job_id).cloned()
    }

    /// Current number of entries in the store (for diagnostics and tests).
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Returns `true` when the store holds no jobs.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Validates a job id against `job.schema.json#/$defs/jobId` (`^[a-z0-9][a-z0-9_-]{0,63}$`).
#[must_use]
pub fn is_valid_async_job_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let first_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    first_ok
        && bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn prune_expired(jobs: &mut BTreeMap<String, AsyncJobRecord>, now_ms: u64, ttl_ms: u64) {
    jobs.retain(|_, rec| match rec.completed_at_unix_ms {
        Some(done_ms) if rec.status.is_terminal() => now_ms.saturating_sub(done_ms) < ttl_ms,
        _ => true,
    });
}

fn evict_to_capacity(jobs: &mut BTreeMap<String, AsyncJobRecord>, target_len: usize) {
    while jobs.len() > target_len {
        // Prefer evicting the oldest terminal job; fall back to oldest overall if all are active.
        let oldest_terminal = jobs
            .values()
            .filter(|r| r.status.is_terminal())
            .min_by_key(|r| (r.updated_at_unix_ms, r.job_id.as_str()))
            .map(|r| r.job_id.clone());
        let victim = oldest_terminal.or_else(|| {
            jobs.values()
                .min_by_key(|r| (r.created_at_unix_ms, r.job_id.as_str()))
                .map(|r| r.job_id.clone())
        });
        let Some(key) = victim else {
            break;
        };
        jobs.remove(&key);
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}
