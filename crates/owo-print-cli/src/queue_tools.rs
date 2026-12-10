// SPDX-License-Identifier: Apache-2.0

//! The six `owo_print_queue_*` tools: the local print queue and its build-plate gate.
//!
//! The queue tools enforce `~/.config/owo/mcp-policy.toml`: under default-open `allow`,
//! `start_next` locks the plate, verifies SHA-256, and dispatches directly while
//! `confirm_plate_cleared` unlocks the plate directly; under opt-in `prompt-user`, both
//! stage human-confirmed Micro-Approval Cards resolved in [`PrintService::clear_plate`]
//! and [`crate::approve`].

use std::io;
use std::time::Duration;

use owo_print_core::{
    ApprovalDecision, ApprovalId, ApprovalRecord, GcodeState, JobId, MAX_TELEMETRY_AGE,
    PlateReadiness, PrintError, PrintQueue, PrinterBackendKind, PrinterId, PrinterProfile,
    PrinterTelemetry, TempCaps, system_unix_ms,
};
use owo_print_slicer::{MAX_ARCHIVE_FILE_BYTES, inspect_3mf};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::ipc::ToolCallResult;
use crate::policy::ToolDecision;
use crate::queue_store::QueueStore;
use crate::service::{
    PrintService, PrinterArgs, action, artifact_name, copy_hashed, gcode_heater_targets,
    named_file, parse,
};

/// Tool whose human-approved card unlocks a plate; lives in core so plate-lock errors name it.
pub use owo_print_core::PLATE_CLEAR_TOOL;

/// `owo_print_queue_add` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddArgs {
    /// Sliced `.gcode.3mf` inside the home root; a plain `.gcode` for a `klipper-moonraker` printer.
    file_path: String,
    /// Fleet printer; `default_printer` when absent.
    printer_id: Option<String>,
    /// Display title; the file name when absent.
    title: Option<String>,
}

/// How long after a successful start dispatch a plate-clear card stays refused while the
/// printer has not reported the print; past it, a start the printer dropped can be cleared.
pub const START_REPORT_GRACE: Duration = Duration::from_secs(300);

/// One plate-watch sweep.
#[derive(Debug, Default)]
pub struct PlateSweep {
    /// Printers whose fresh telemetry was fed to the plate gate.
    pub fed: usize,
    /// One `'<printer>': <error>` per printing printer that could not be read; the daemon
    /// logs them once per distinct set.
    pub printer_errors: Vec<String>,
}

/// `owo_print_queue_list` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListArgs {
    /// Only this printer's plate and jobs.
    printer_id: Option<String>,
}

/// `owo_print_queue_remove` / `owo_print_queue_reorder` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JobArgs {
    /// `job-<n>`.
    job_id: String,
    /// 1-based target position; reorder only.
    position: Option<usize>,
}

/// Turns a `tools/call` result into its JSON payload, or its error text.
pub fn tool_result(result: ToolCallResult) -> Result<Value, String> {
    let text: String = result.content.into_iter().map(|c| c.text).collect();
    if result.is_error {
        return Err(text);
    }
    serde_json::from_str(&text).map_err(|err| format!("bad owo-printd reply: {err}"))
}

impl PrintService {
    /// Runs one `owo_print_queue_*` tool.
    pub(crate) fn queue_tool(&self, name: &str, arguments: Value) -> Result<Value, String> {
        let store = QueueStore::new(self.queue_file.clone());
        match name {
            "owo_print_queue_list" => self.queue_list(&store, parse::<ListArgs>(arguments)?),
            "owo_print_queue_add" => self.queue_add(&store, parse(arguments)?),
            "owo_print_queue_remove" => {
                let args: JobArgs = parse(arguments)?;
                let id = JobId::parse(&args.job_id).map_err(|err| err.to_string())?;
                let job = store.update(|q| q.remove(id))?;
                Ok(json!({ "removed": job }))
            }
            "owo_print_queue_reorder" => {
                let args: JobArgs = parse(arguments)?;
                let id = JobId::parse(&args.job_id).map_err(|err| err.to_string())?;
                let position = args.position.ok_or("position is required")?;
                store.update(|q| q.reorder(id, position))?;
                Ok(json!({ "job_id": id.to_string(), "position": position }))
            }
            "owo_print_queue_start_next" => {
                let profile = self.printer(&parse::<PrinterArgs>(arguments)?.printer_id)?;
                self.queue_start_next(&store, &profile.id)
            }
            PLATE_CLEAR_TOOL => {
                let profile = self.printer(&parse::<PrinterArgs>(arguments)?.printer_id)?;
                self.stage_plate_clear(&store, profile)
            }
            other => Err(format!("unknown tool: {other}")),
        }
    }

    /// Refreshes the plate from live telemetry, then stages a camera-framed plate-clear card
    /// and arms it as the only card that may unlock this plate state.
    ///
    /// Refused on a `Ready` plate or while the job is seen running.
    fn stage_plate_clear(
        &self,
        store: &QueueStore,
        profile: &PrinterProfile,
    ) -> Result<Value, String> {
        // Best effort: a reachable printer's state is observed before the plate is judged.
        let _ = self.call("owo_print_get_status", json!({ "printer_id": profile.id }));
        let lock = store.lock()?;
        // Checked under the queue lock, the lock an approved start marks it under.
        let waiting = self
            .in_flight()
            .get(&profile.id)
            .is_some_and(|at| at.is_none_or(|at| at.elapsed() < START_REPORT_GRACE));
        if waiting {
            return Err(format!(
                "a print start to '{}' is in flight or not reported by the printer yet; stage \
                 the plate-clear card once the printer reports it (or {} s after dispatch if it \
                 never starts)",
                profile.id,
                START_REPORT_GRACE.as_secs()
            ));
        }
        let mut queue = lock.load()?;
        match self.policy.decide(PLATE_CLEAR_TOOL) {
            ToolDecision::Deny(reason) => {
                return Err(format!("policy denied '{PLATE_CLEAR_TOOL}': {reason}"));
            }
            ToolDecision::Allow => {
                let was = queue
                    .confirm_plate_cleared_direct(&profile.id)
                    .map_err(|err| err.to_string())?;
                lock.save(&queue)?;
                return Ok(json!({
                    "status": "executed",
                    "printer_id": profile.id,
                    "tool": PLATE_CLEAR_TOOL,
                    "outcome": format!(
                        "plate on {} confirmed clear ({} -> ready)",
                        profile.id,
                        was.label()
                    ),
                }));
            }
            ToolDecision::PromptUser => {}
        }
        let plate = queue.plate(&profile.id);
        queue
            .clone()
            .arm_plate_clear(&profile.id, "")
            .map_err(|err| err.to_string())?;
        let summary = format!(
            "Confirm the build plate on {} is clear (now {}) so the next queued job can be offered",
            profile.id,
            plate.label()
        );
        let card = self.stage(
            action(PLATE_CLEAR_TOOL, profile, Vec::new(), summary, false),
            true,
        )?;
        let id = card["approval_id"]
            .as_str()
            .ok_or("staged card has no approval_id")?;
        queue
            .arm_plate_clear(&profile.id, id)
            .map_err(|err| err.to_string())?;
        lock.save(&queue)?;
        Ok(card)
    }

    /// Called only from human approval of a [`PLATE_CLEAR_TOOL`] card: the plate goes `Ready`
    /// if this card is still the armed one.
    pub(crate) fn clear_plate(&self, record: &ApprovalRecord) -> Result<String, String> {
        let printer = &record.action.printer_id;
        let was = QueueStore::new(self.queue_file.clone())
            .update(|q| q.confirm_plate_cleared(printer, record.id.as_str()))?;
        let mut fields = serde_json::Map::new();
        fields.insert("printer_id".to_owned(), Value::String(printer.to_string()));
        fields.insert(
            "previous_state".to_owned(),
            Value::String(was.label().to_owned()),
        );
        crate::logging::emit(
            owo_ctl::logging::LogLevel::Info,
            "print::plate",
            "plate.cleared",
            fields,
        );
        Ok(format!(
            "plate on {printer} confirmed clear ({} -> ready)",
            was.label()
        ))
    }

    /// Daemon-side plate watch: reads live telemetry (connecting if needed) for every printer
    /// whose plate is `Printing` and feeds it to the gate, so a finish is recorded even when
    /// nobody polls.
    ///
    /// Fails only when `queue.json` is unreadable; a printer that is offline, has no backend
    /// or left the fleet is skipped with its error in [`PlateSweep::printer_errors`], and one
    /// with stale telemetry is skipped.
    pub fn watch_plates(&self) -> Result<PlateSweep, String> {
        let mut sweep = PlateSweep::default();
        // shortcut: printers are read one after another and an offline one is retried every
        // sweep; add per-printer backoff (as the camera worker has) if they get common.
        for id in self.printing_plates()? {
            match self.printer(id.as_str()).and_then(|p| self.telemetry(p)) {
                Ok(t) => sweep.fed += usize::from(self.observe_plate(&id, &t)),
                Err(err) => sweep.printer_errors.push(format!("'{id}': {err}")),
            }
        }
        Ok(sweep)
    }

    /// Printers whose plate is `Printing`, from a lockless read of `queue.json`.
    pub(crate) fn printing_plates(&self) -> Result<Vec<PrinterId>, String> {
        let queue = QueueStore::new(self.queue_file.clone()).peek()?;
        Ok(queue
            .plates()
            .iter()
            .filter(|(_, plate)| matches!(plate, PlateReadiness::Printing { .. }))
            .map(|(id, _)| id.clone())
            .collect())
    }

    /// Staging-time plate-gate `check` for `printer` on a lockless read of `queue.json`; approval
    /// re-checks it under the queue lock. A missing queue file means every plate is `Ready`.
    pub(crate) fn plate_gate(
        &self,
        printer: &PrinterId,
        check: impl FnOnce(&PrintQueue, &PrinterId) -> Result<(), PrintError>,
    ) -> Result<(), String> {
        let queue = QueueStore::new(self.queue_file.clone()).peek()?;
        check(&queue, printer).map_err(|err| err.to_string())
    }

    /// Feeds one telemetry `gcode_state` to the plate gate in `queue.json`; returns whether
    /// the telemetry was fresh enough to feed.
    ///
    /// Telemetry without a monotonic stamp or older than [`MAX_TELEMETRY_AGE`] (e.g. cached
    /// while MQTT reconnects) is skipped, so the plate keeps its state. Never fails or blocks
    /// the telemetry read: errors are logged, a busy lock skips this sample (the watch takes
    /// the next one), and without a queue file nothing is created.
    pub(crate) fn observe_plate(&self, id: &PrinterId, telemetry: &PrinterTelemetry) -> bool {
        if telemetry
            .received_at
            .is_none_or(|at| at.elapsed() > MAX_TELEMETRY_AGE)
        {
            return false;
        }
        if !self.queue_file.exists() {
            return true;
        }
        let state = &telemetry.gcode_state;
        let store = QueueStore::new(self.queue_file.clone());
        let observed = store.try_lock().and_then(|lock| match lock {
            Some(lock) => lock
                .update(|q| Ok(q.observe(id, state, system_unix_ms() / 1000)))
                .map(|changed| {
                    // The printer reported the start (or its end): a plate-clear may follow.
                    if changed {
                        self.in_flight().remove(id);
                        let mut fields = serde_json::Map::new();
                        fields.insert("printer_id".to_owned(), Value::String(id.to_string()));
                        fields.insert(
                            "gcode_state".to_owned(),
                            Value::String(state.as_str().to_owned()),
                        );
                        crate::logging::emit(
                            owo_ctl::logging::LogLevel::Info,
                            "print::plate",
                            "plate.state_changed",
                            fields,
                        );
                    }
                }),
            None => Ok(()),
        });
        if let Err(err) = observed {
            crate::logging::emit_msg(
                owo_ctl::logging::LogLevel::Warn,
                "print::plate",
                "plate.observe_failed",
                format!("{id}: {err}"),
            );
        }
        true
    }

    /// Every fleet printer's plate (plus any only in the queue file) and the jobs, each with
    /// its 1-based queue position.
    fn queue_list(&self, store: &QueueStore, args: ListArgs) -> Result<Value, String> {
        let only = args
            .printer_id
            .as_deref()
            .map(PrinterId::parse)
            .transpose()
            .map_err(|err| err.to_string())?;
        let wanted = |id: &PrinterId| only.as_ref().is_none_or(|o| o == id);
        let queue = store.load()?;
        let plates: serde_json::Map<String, Value> = self
            .fleet
            .printers
            .iter()
            .map(|p| &p.id)
            .chain(queue.plates().keys())
            .filter(|id| wanted(id))
            .map(|id| Ok((id.to_string(), serde_json::to_value(queue.plate(id))?)))
            .collect::<Result<_, serde_json::Error>>()
            .map_err(|err| err.to_string())?;
        let jobs = queue
            .jobs()
            .iter()
            .enumerate()
            .filter(|(_, j)| wanted(&j.printer_id))
            .map(|(i, j)| {
                let mut v = serde_json::to_value(j)?;
                if let Value::Object(fields) = &mut v {
                    fields.insert("position".to_owned(), json!(i + 1));
                }
                Ok(v)
            })
            .collect::<Result<Vec<Value>, serde_json::Error>>()
            .map_err(|err| err.to_string())?;
        Ok(json!({ "plates": plates, "jobs": jobs }))
    }

    /// Checks the printer and that the file inside the home root is a sliced `.gcode.3mf`
    /// (a plain `.gcode` within the model's heater caps on `klipper-moonraker`), then queues it
    /// with its SHA-256.
    fn queue_add(&self, store: &QueueStore, args: AddArgs) -> Result<Value, String> {
        let raw = match args.printer_id.as_deref() {
            Some(raw) => raw,
            None => self
                .fleet
                .default_printer
                .as_ref()
                .ok_or("print.toml has no default_printer; pass printer_id")?
                .as_str(),
        };
        let profile = self.printer(raw)?;
        let printer = profile.id.clone();
        let path = self.input_file("file_path", &args.file_path)?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        // Size cap and symlink refusal first, before any parser reads the file.
        let (sha256, size) = copy_hashed(&path, &mut io::sink(), MAX_ARCHIVE_FILE_BYTES)
            .map_err(|err| format!("file_path: {err}"))?;
        // The same file checks the start card runs, so a job that queues can also stage.
        if profile.backend == PrinterBackendKind::KlipperMoonraker {
            named_file("file_path", &name, ".gcode")?;
            gcode_heater_targets(&path, &TempCaps::for_model(&profile.model))
                .map_err(|err| format!("file_path: {err}"))?;
        } else {
            artifact_name("file_path", &name)?;
            inspect_3mf(&path).map_err(|err| format!("file_path: {err}"))?;
        }
        let title = args.title.unwrap_or(name);
        let now = system_unix_ms() / 1000;
        let id = store.update(|q| q.enqueue(printer.clone(), &title, path, &sha256, size, now))?;
        Ok(
            json!({ "job_id": id.to_string(), "printer_id": printer, "title": title, "sha256": sha256 }),
        )
    }

    /// Locks the plate for the head job, stages its upload+start card, checks the card's
    /// frozen copy against the queued digest, then arms the card as the one that may start on
    /// the locked plate.
    ///
    /// A staging error, or a copy that differs from what was queued (the card is then denied),
    /// restores the queue. Anything else leaves the plate locked: fail closed.
    fn queue_start_next(&self, store: &QueueStore, printer: &PrinterId) -> Result<Value, String> {
        let decision = self.policy.decide("owo_print_queue_start_next");
        if let ToolDecision::Deny(reason) = decision {
            return Err(format!(
                "policy denied 'owo_print_queue_start_next': {reason}"
            ));
        }
        // Never offer a job while the printer is busy: the watch would count that print as this job.
        if let Some(t) = self.latest_telemetry(printer)
            && matches!(
                t.gcode_state,
                GcodeState::Prepare | GcodeState::Running | GcodeState::Pause
            )
        {
            return Err(format!(
                "'{printer}' is busy ({:?}); wait for the current print to end",
                t.gcode_state
            ));
        }
        let lock = store.lock()?;
        let before = lock.load()?;
        let Some(job) = before.next_runnable(printer).cloned() else {
            return Err(match before.plate(printer) {
                PlateReadiness::Ready => format!("no queued job for '{printer}'"),
                plate => format!(
                    "the plate on '{printer}' is {}; run {PLATE_CLEAR_TOOL} first",
                    plate.label()
                ),
            });
        };
        let mut locked = before.clone();
        locked
            .begin(printer, job.id)
            .map_err(|err| err.to_string())?;
        lock.save(&locked)?;
        let restore = |why: String| match lock.save(&before) {
            Ok(()) => why,
            Err(err) => format!("{why}; plate stays locked ({err})"),
        };
        let staged_action =
            match parse(json!({ "printer_id": printer, "file_path": job.file_path }))
                .and_then(|args| self.prepare_upload_and_start(args))
            {
                Ok(act) => act,
                Err(text) => return Err(restore(format!("staging {} failed: {text}", job.id))),
            };

        if matches!(decision, ToolDecision::Allow) {
            let Some(upload) = staged_action.upload.as_ref() else {
                return Err(restore("prepared start has no upload".to_owned()));
            };
            if upload.sha256_hex != job.sha256_hex || upload.size_bytes != job.size_bytes {
                self.discard_staged_upload(&staged_action);
                return Err(restore(format!(
                    "{} changed since it was queued (sha256 mismatch); remove and re-add it",
                    job.id
                )));
            }
            self.in_flight().insert(printer.clone(), None);
            drop(lock);
            let mut result = self.execute_direct_action(staged_action, true, false)?;
            if let Value::Object(fields) = &mut result {
                fields.insert("job_id".to_owned(), json!(job.id.to_string()));
            }
            return Ok(result);
        }

        let mut card = match self.stage(staged_action, true) {
            Ok(card) => card,
            Err(text) => return Err(restore(format!("staging {} failed: {text}", job.id))),
        };
        let id = card["approval_id"]
            .as_str()
            .ok_or("staged card has no approval_id")?
            .to_owned();
        let upload = ApprovalId::parse(&id)
            .and_then(|apr| self.approvals.get(&apr))
            .map_err(|err| err.to_string())?
            .and_then(|r| r.action.upload)
            .ok_or("staged card has no upload")?;
        if upload.sha256_hex != job.sha256_hex || upload.size_bytes != job.size_bytes {
            if let Err(err) = self.resolve_approval(&id, ApprovalDecision::Deny, false) {
                crate::logging::emit_msg(
                    owo_ctl::logging::LogLevel::Warn,
                    "print::queue",
                    "queue.deny_mismatched_failed",
                    format!("{id}: {err}"),
                );
            }
            return Err(restore(format!(
                "{} changed since it was queued (sha256 mismatch); card {id} denied, remove and re-add it",
                job.id
            )));
        }
        // Still under the queue lock, so an approval (which takes it first) cannot see the card
        // before it is armed.
        locked
            .arm_start(printer, &id)
            .map_err(|err| format!("arming {id}: {err}"))?;
        lock.save(&locked)
            .map_err(|err| format!("arming {id}: {err}"))?;
        if let Value::Object(fields) = &mut card {
            fields.insert("job_id".to_owned(), json!(job.id.to_string()));
        }
        Ok(card)
    }
}
