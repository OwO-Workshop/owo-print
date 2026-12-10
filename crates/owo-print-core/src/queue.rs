// SPDX-License-Identifier: Apache-2.0

//! Local print queue (`.gcode.3mf` for Bambu, plain `.gcode` for Klipper) and the per-printer
//! build-plate gate.
//!
//! Pure state only; persistence lives in `owo-print-cli`. The queue never starts anything: it
//! only says which job may be *offered* for a Micro-Approval Card. A printer leaves `Ready`
//! when a job is begun and returns to `Ready` only through [`PrintQueue::confirm_plate_cleared`]
//! with the plate-clear card armed for its current state, which a human must approve.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::domain::{GcodeState, PrinterId};
use crate::error::PrintError;

/// Most jobs the queue holds across all printers.
pub const MAX_QUEUED_JOBS: usize = 256;

/// Longest job title, in characters.
const MAX_TITLE_CHARS: usize = 64;

/// Text prefix of a [`JobId`].
const JOB_ID_PREFIX: &str = "job-";

/// Queue-unique job id, shown as `job-<n>`; never reused within one queue file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct JobId(u64);

impl TryFrom<String> for JobId {
    type Error = PrintError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw)
    }
}

impl From<JobId> for String {
    fn from(id: JobId) -> Self {
        id.to_string()
    }
}

impl JobId {
    /// Parses `job-<n>`, with `n` plain decimal digits.
    pub fn parse(raw: &str) -> Result<Self, PrintError> {
        raw.strip_prefix(JOB_ID_PREFIX)
            .filter(|n| n.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|n| n.parse::<u64>().ok().filter(|v| v.to_string() == n))
            .map(Self)
            .ok_or_else(|| PrintError::Queue(format!("invalid job id '{raw}' (want job-<n>)")))
    }
}

impl fmt::Display for JobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{JOB_ID_PREFIX}{}", self.0)
    }
}

/// One queued, already-sliced `.gcode.3mf` (Bambu) or plain `.gcode` (Klipper).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueuedJob {
    /// Queue id.
    pub id: JobId,
    /// Printer the job is for.
    pub printer_id: PrinterId,
    /// Display title, `1..=64` characters, no control characters.
    pub title: String,
    /// Absolute path of the source file, as enqueued.
    pub file_path: PathBuf,
    /// SHA-256 of the file at enqueue time; a start re-checks it.
    pub sha256_hex: String,
    /// File size at enqueue time.
    pub size_bytes: u64,
    /// Enqueue time, Unix seconds.
    pub added_at_secs: u64,
}

/// How a job left the printer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobEnd {
    /// Telemetry reported `FINISH`.
    Finished,
    /// Telemetry reported `FAILED` (fault, runout, abort with error).
    Failed,
    /// Telemetry went back to `IDLE` mid-job (stopped).
    Stopped,
}

/// Whether a printer's build plate may take the next queued job.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum PlateReadiness {
    /// A human confirmed the plate is clear; the head job may be offered for approval.
    #[default]
    Ready,
    /// A job was offered for approval (and may be running). `started` turns true once
    /// telemetry shows it active, so a stale `FINISH` from the job before cannot end it.
    Printing {
        /// Job that took the plate.
        job_id: JobId,
        /// Telemetry has shown this job prepare, run or pause.
        started: bool,
    },
    /// The job ended; something may still be on the plate.
    AwaitingPlateClear {
        /// Job that ended.
        last_job_id: JobId,
        /// When the end was observed, Unix seconds.
        finished_at_secs: u64,
        /// How it ended.
        reason: JobEnd,
    },
}

/// The whole persisted queue: jobs in run order plus each printer's plate state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrintQueue {
    /// Next id to hand out; always above every id in `jobs` and `plates`.
    next_job_id: u64,
    /// Jobs in run order (per printer, the first matching job is the head).
    jobs: Vec<QueuedJob>,
    /// Plate state per printer; absent means `Ready`.
    plates: BTreeMap<PrinterId, PlateReadiness>,
    /// The one plate-clear card per printer that may unlock it. Any plate change disarms it,
    /// so a card staged against an older state can never unlock a newer one.
    #[serde(default)]
    clear_cards: BTreeMap<PrinterId, String>,
    /// The one upload+start card per printer that a queue start staged for its locked
    /// (`Printing`, not yet started) plate. Any plate change disarms it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    start_cards: BTreeMap<PrinterId, String>,
}

impl Default for PrintQueue {
    fn default() -> Self {
        Self {
            next_job_id: 1,
            jobs: Vec::new(),
            plates: BTreeMap::new(),
            clear_cards: BTreeMap::new(),
            start_cards: BTreeMap::new(),
        }
    }
}

/// Tool whose human-approved card unlocks a plate; named in every plate-lock error.
pub const PLATE_CLEAR_TOOL: &str = "owo_print_queue_confirm_plate_cleared";

/// `PrintError::Queue` from a message.
fn err(msg: impl Into<String>) -> PrintError {
    PrintError::Queue(msg.into())
}

impl PrintQueue {
    /// Jobs in run order.
    #[must_use]
    pub fn jobs(&self) -> &[QueuedJob] {
        &self.jobs
    }

    /// Every printer with a recorded plate state (others are `Ready`).
    #[must_use]
    pub fn plates(&self) -> &BTreeMap<PrinterId, PlateReadiness> {
        &self.plates
    }

    /// `printer`'s plate state.
    #[must_use]
    pub fn plate(&self, printer: &PrinterId) -> PlateReadiness {
        self.plates.get(printer).cloned().unwrap_or_default()
    }

    /// Appends a job after checking the title, path, digest and the queue cap.
    pub fn enqueue(
        &mut self,
        printer_id: PrinterId,
        title: &str,
        file_path: PathBuf,
        sha256_hex: &str,
        size_bytes: u64,
        now_secs: u64,
    ) -> Result<JobId, PrintError> {
        if self.jobs.len() >= MAX_QUEUED_JOBS {
            return Err(err(format!("queue is full ({MAX_QUEUED_JOBS} jobs)")));
        }
        let job = QueuedJob {
            id: JobId(self.next_job_id),
            printer_id,
            title: title.to_owned(),
            file_path,
            sha256_hex: sha256_hex.to_owned(),
            size_bytes,
            added_at_secs: now_secs,
        };
        check_job(&job)?;
        self.next_job_id = self
            .next_job_id
            .checked_add(1)
            .ok_or_else(|| err("job ids exhausted"))?;
        self.jobs.push(job);
        Ok(JobId(self.next_job_id - 1))
    }

    /// Removes and returns a job.
    pub fn remove(&mut self, id: JobId) -> Result<QueuedJob, PrintError> {
        let at = self.index(id)?;
        Ok(self.jobs.remove(at))
    }

    /// Moves a job to 1-based `position` in the whole queue.
    pub fn reorder(&mut self, id: JobId, position: usize) -> Result<(), PrintError> {
        if !(1..=self.jobs.len()).contains(&position) {
            return Err(err(format!(
                "position must be 1..={} (got {position})",
                self.jobs.len()
            )));
        }
        let job = self.remove(id)?;
        self.jobs.insert(position - 1, job);
        Ok(())
    }

    /// The job that may be offered next on `printer`: its head job, only while `Ready`.
    #[must_use]
    pub fn next_runnable(&self, printer: &PrinterId) -> Option<&QueuedJob> {
        if self.plate(printer) != PlateReadiness::Ready {
            return None;
        }
        self.jobs.iter().find(|j| &j.printer_id == printer)
    }

    /// Takes the plate for `id` (`Ready` -> `Printing`) and removes the job from the queue.
    ///
    /// Call before staging its Micro-Approval Card, so the plate is locked even if the card is
    /// later denied. Fails unless `id` is `printer`'s runnable head job.
    pub fn begin(&mut self, printer: &PrinterId, id: JobId) -> Result<QueuedJob, PrintError> {
        if self.next_runnable(printer).map(|j| j.id) != Some(id) {
            return Err(err(format!(
                "{id} is not the next runnable job on '{printer}' (plate: {})",
                self.plate(printer).label()
            )));
        }
        let job = self.remove(id)?;
        self.disarm(printer);
        self.plates.insert(
            printer.clone(),
            PlateReadiness::Printing {
                job_id: id,
                started: false,
            },
        );
        Ok(job)
    }

    /// Feeds one telemetry `gcode_state` in; returns whether the plate state changed.
    ///
    /// Only a `Printing` plate moves: prepare/run/pause marks it started, and a started job
    /// that reports finish, failed or idle becomes `AwaitingPlateClear`. Nothing here ever
    /// returns a printer to `Ready`.
    pub fn observe(&mut self, printer: &PrinterId, state: &GcodeState, now_secs: u64) -> bool {
        let Some(PlateReadiness::Printing { job_id, started }) = self.plates.get(printer) else {
            return false;
        };
        let (job_id, started) = (*job_id, *started);
        let active = matches!(
            state,
            GcodeState::Prepare | GcodeState::Running | GcodeState::Pause
        );
        let end = match state {
            GcodeState::Finish => Some(JobEnd::Finished),
            GcodeState::Failed => Some(JobEnd::Failed),
            GcodeState::Idle => Some(JobEnd::Stopped),
            _ => None,
        };
        let next = match (started, active, end) {
            (false, true, _) => PlateReadiness::Printing {
                job_id,
                started: true,
            },
            (true, _, Some(reason)) => PlateReadiness::AwaitingPlateClear {
                last_job_id: job_id,
                finished_at_secs: now_secs,
                reason,
            },
            _ => return false,
        };
        self.plates.insert(printer.clone(), next);
        self.disarm(printer);
        true
    }

    /// Arms `card_id` as the upload+start card for the job a queue start just locked
    /// `printer`'s plate for. Refused unless the plate is `Printing` and not yet started.
    pub fn arm_start(&mut self, printer: &PrinterId, card_id: &str) -> Result<(), PrintError> {
        match self.plate(printer) {
            PlateReadiness::Printing { started: false, .. } => {
                self.start_cards.insert(printer.clone(), card_id.to_owned());
                Ok(())
            }
            plate => Err(err(format!(
                "cannot arm a start card on '{printer}' (plate: {})",
                plate.label()
            ))),
        }
    }

    /// Whether a print may start on `printer`: a `Ready` plate, or `card` is the armed queue
    /// start card on a plate locked but not yet started. `None` is an ad-hoc start, which needs
    /// `Ready`. Fails with the plate-lock error naming [`PLATE_CLEAR_TOOL`].
    pub fn may_start(&self, printer: &PrinterId, card: Option<&str>) -> Result<(), PrintError> {
        let plate = self.plate(printer);
        let armed = matches!(plate, PlateReadiness::Printing { started: false, .. })
            && card.is_some()
            && self.start_cards.get(printer).map(String::as_str) == card;
        if plate == PlateReadiness::Ready || armed {
            return Ok(());
        }
        Err(locked(printer, &plate))
    }

    /// Takes the plate for human-approved start card `card`, before anything is sent: a
    /// `Ready` plate (an ad-hoc start) goes `Printing`, not yet started, under a fresh job id
    /// that names no queued job, so the queue can't offer its next job onto it. A plate a
    /// queue start already locked for `card` is left as it is. Either way, a plate-clear card
    /// staged before this start goes stale. Fails as [`Self::may_start`].
    pub fn take_for_start(&mut self, printer: &PrinterId, card: &str) -> Result<(), PrintError> {
        self.may_start(printer, Some(card))?;
        self.clear_cards.remove(printer);
        if self.plate(printer) != PlateReadiness::Ready {
            return Ok(());
        }
        let job_id = JobId(self.next_job_id);
        self.next_job_id = self
            .next_job_id
            .checked_add(1)
            .ok_or_else(|| err("job ids exhausted"))?;
        self.disarm(printer);
        self.plates.insert(
            printer.clone(),
            PlateReadiness::Printing {
                job_id,
                started: false,
            },
        );
        Ok(())
    }

    /// Takes the plate for a direct (`allow`-mode) start without a Micro-Approval Card id.
    ///
    /// Refuses unless the plate is `Ready`. On success, transitions the plate to
    /// `Printing { started: false }` under a fresh job id and disarms any stale cards.
    pub fn take_for_start_direct(&mut self, printer: &PrinterId) -> Result<(), PrintError> {
        self.may_start(printer, None)?;
        let job_id = JobId(self.next_job_id);
        self.next_job_id = self
            .next_job_id
            .checked_add(1)
            .ok_or_else(|| err("job ids exhausted"))?;
        self.disarm(printer);
        self.plates.insert(
            printer.clone(),
            PlateReadiness::Printing {
                job_id,
                started: false,
            },
        );
        Ok(())
    }

    /// Whether a paused print on `printer` may resume: refused once the job has ended
    /// (`AwaitingPlateClear`), since the plate may no longer hold it.
    pub fn may_resume(&self, printer: &PrinterId) -> Result<(), PrintError> {
        match self.plate(printer) {
            plate @ PlateReadiness::AwaitingPlateClear { .. } => Err(locked(printer, &plate)),
            _ => Ok(()),
        }
    }

    /// Drops both armed cards for `printer`; called on every plate change.
    fn disarm(&mut self, printer: &PrinterId) {
        self.clear_cards.remove(printer);
        self.start_cards.remove(printer);
    }

    /// Arms `card_id` as the only plate-clear card that may unlock `printer`, replacing any
    /// earlier one.
    ///
    /// Refused on a `Ready` plate and while the job is seen running (`Printing` with
    /// `started`); a `Printing` plate that never started (card denied or expired) may clear.
    pub fn arm_plate_clear(
        &mut self,
        printer: &PrinterId,
        card_id: &str,
    ) -> Result<(), PrintError> {
        match self.plate(printer) {
            PlateReadiness::Ready => Err(err(format!("the plate on '{printer}' is already ready"))),
            PlateReadiness::Printing { started: true, .. } => Err(err(format!(
                "'{printer}' is still printing; wait for the job to end"
            ))),
            _ => {
                self.clear_cards.insert(printer.clone(), card_id.to_owned());
                Ok(())
            }
        }
    }

    /// Human-approved plate-clear card `card_id`: `printer` goes back to `Ready`. Returns the
    /// state it replaced.
    ///
    /// Fails unless `card_id` is the armed card, i.e. the plate has not changed since it was
    /// staged and no newer card replaced it.
    pub fn confirm_plate_cleared(
        &mut self,
        printer: &PrinterId,
        card_id: &str,
    ) -> Result<PlateReadiness, PrintError> {
        if self.clear_cards.get(printer).map(String::as_str) != Some(card_id) {
            return Err(err(format!(
                "plate-clear card {card_id} is stale for '{printer}' (the plate changed or a newer card was staged)"
            )));
        }
        self.disarm(printer);
        Ok(self.plates.remove(printer).unwrap_or_default())
    }

    /// Direct (`allow`-mode) plate-clear confirmation without a Micro-Approval Card id:
    /// `printer` goes back to `Ready` and returns the state it replaced.
    ///
    /// Uses the same state guards as [`Self::arm_plate_clear`]: refused on a `Ready` plate
    /// and while the job is seen running (`Printing { started: true }`).
    pub fn confirm_plate_cleared_direct(
        &mut self,
        printer: &PrinterId,
    ) -> Result<PlateReadiness, PrintError> {
        match self.plate(printer) {
            PlateReadiness::Ready => Err(err(format!("the plate on '{printer}' is already ready"))),
            PlateReadiness::Printing { started: true, .. } => Err(err(format!(
                "'{printer}' is still printing; wait for the job to end"
            ))),
            _ => {
                self.disarm(printer);
                Ok(self.plates.remove(printer).unwrap_or_default())
            }
        }
    }

    /// Checks a deserialized queue: cap, unique ids below `next_job_id`, and every job's
    /// fields.
    pub fn validate(&self) -> Result<(), PrintError> {
        if self.jobs.len() > MAX_QUEUED_JOBS {
            return Err(err("queue file holds too many jobs"));
        }
        let plate_ids = self.plates.values().filter_map(|p| match p {
            PlateReadiness::Ready => None,
            PlateReadiness::Printing { job_id, .. } => Some(*job_id),
            PlateReadiness::AwaitingPlateClear { last_job_id, .. } => Some(*last_job_id),
        });
        if plate_ids
            .chain(self.jobs.iter().map(|j| j.id))
            .any(|id| id.0 >= self.next_job_id)
        {
            return Err(err("queue file has a job id at or past next_job_id"));
        }
        let mut seen = HashSet::with_capacity(self.jobs.len());
        for job in &self.jobs {
            if !seen.insert(job.id) {
                return Err(err(format!("queue file repeats {}", job.id)));
            }
            check_job(job)?;
        }
        Ok(())
    }

    /// Index of `id` in `jobs`.
    fn index(&self, id: JobId) -> Result<usize, PrintError> {
        self.jobs
            .iter()
            .position(|j| j.id == id)
            .ok_or_else(|| err(format!("unknown job id '{id}'")))
    }
}

impl PlateReadiness {
    /// Short lowercase state name for CLI output and errors.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Printing { .. } => "printing",
            Self::AwaitingPlateClear { .. } => "awaiting_plate_clear",
        }
    }
}

/// The plate-lock error, pointing at the human plate-clear card.
fn locked(printer: &PrinterId, plate: &PlateReadiness) -> PrintError {
    err(format!(
        "the build plate on '{printer}' is locked ({}); once the job has ended, stage {PLATE_CLEAR_TOOL} and have a human approve it",
        plate.label()
    ))
}

/// Title `1..=64` chars without control characters, absolute path, 64-hex digest.
fn check_job(job: &QueuedJob) -> Result<(), PrintError> {
    let chars = job.title.chars().count();
    if chars == 0 || chars > MAX_TITLE_CHARS || job.title.chars().any(char::is_control) {
        return Err(err(format!(
            "title must be 1..={MAX_TITLE_CHARS} characters without control characters"
        )));
    }
    if !job.file_path.is_absolute() {
        return Err(err("job file path must be absolute"));
    }
    if job.sha256_hex.len() != 64 || !job.sha256_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(err("sha256 must be 64 hex characters"));
    }
    Ok(())
}
