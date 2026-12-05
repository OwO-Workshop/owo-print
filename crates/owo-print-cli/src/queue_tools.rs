// SPDX-License-Identifier: Apache-2.0

//! The six `owo_print_queue_*` tools: the local print queue and its build-plate gate.
//!
//! The queue never talks to a printer. `start_next` locks the plate and stages the head job's
//! ordinary upload+start Micro-Approval Card; `confirm_plate_cleared` only stages a card with a
//! live bed frame. The plate returns to `Ready` solely when a human approves that card
//! ([`PrintService::clear_plate`]), so no agent can unlock the next job.

use std::io;

use owo_print_core::{ApprovalRecord, JobId, PlateReadiness, PrinterId, system_unix_ms};
use owo_print_slicer::{MAX_ARCHIVE_FILE_BYTES, inspect_3mf};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::ipc::ToolCallResult;
use crate::queue_store::QueueStore;
use crate::service::{PrintService, PrinterArgs, action, artifact_name, copy_hashed, parse};

/// Tool whose approved card unlocks a plate.
pub const PLATE_CLEAR_TOOL: &str = "owo_print_queue_confirm_plate_cleared";

/// `owo_print_queue_add` arguments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddArgs {
    /// Sliced `.gcode.3mf` inside the home root.
    file_path: String,
    /// Fleet printer; `default_printer` when absent.
    printer_id: Option<String>,
    /// Display title; the file name when absent.
    title: Option<String>,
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
                let plate = store.load()?.plate(&profile.id);
                if plate == PlateReadiness::Ready {
                    return Err(format!("the plate on '{}' is already ready", profile.id));
                }
                let summary = format!(
                    "Confirm the build plate on {} is clear (now {}) so the next queued job can be offered",
                    profile.id,
                    plate.label()
                );
                self.stage(
                    action(PLATE_CLEAR_TOOL, profile, Vec::new(), summary, false),
                    true,
                )
            }
            other => Err(format!("unknown tool: {other}")),
        }
    }

    /// Called only from human approval of a [`PLATE_CLEAR_TOOL`] card: the plate goes `Ready`.
    pub(crate) fn clear_plate(&self, record: &ApprovalRecord) -> Result<String, String> {
        let printer = &record.action.printer_id;
        let was = QueueStore::new(self.queue_file.clone())
            .update(|q| Ok(q.confirm_plate_cleared(printer)))?;
        Ok(format!(
            "plate on {printer} confirmed clear ({} -> ready)",
            was.label()
        ))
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

    /// Checks the printer and that the file is a sliced `.gcode.3mf` inside the home root,
    /// then queues it with its SHA-256.
    fn queue_add(&self, store: &QueueStore, args: AddArgs) -> Result<Value, String> {
        let printer = match args.printer_id.as_deref() {
            None | Some("auto") => self
                .fleet
                .default_printer
                .clone()
                .ok_or("print.toml has no default_printer; pass printer_id")?,
            Some(raw) => self.printer(raw)?.id.clone(),
        };
        let path = self.input_file("file_path", &args.file_path)?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        artifact_name("file_path", &name)?;
        inspect_3mf(&path).map_err(|err| format!("file_path: {err}"))?;
        let (sha256, size) = copy_hashed(&path, &mut io::sink(), MAX_ARCHIVE_FILE_BYTES)
            .map_err(|err| format!("file_path: {err}"))?;
        let title = args.title.unwrap_or(name);
        let now = system_unix_ms() / 1000;
        let id = store.update(|q| q.enqueue(printer.clone(), &title, path, &sha256, size, now))?;
        Ok(
            json!({ "job_id": id.to_string(), "printer_id": printer, "title": title, "sha256": sha256 }),
        )
    }

    /// Locks the plate for the head job, then stages its upload+start card; a failed stage
    /// restores the queue.
    ///
    /// Refuses unless the plate is `Ready` and the file still hashes to what was queued.
    fn queue_start_next(&self, store: &QueueStore, printer: &PrinterId) -> Result<Value, String> {
        let lock = store.lock()?;
        let before = lock.load()?;
        let Some(job) = before.next_runnable(printer).cloned() else {
            return Err(match before.plate(printer) {
                PlateReadiness::Ready => format!("no queued job for '{printer}'"),
                plate => format!(
                    "the plate on '{printer}' is {}; stage {PLATE_CLEAR_TOOL} and have a human approve it first",
                    plate.label()
                ),
            });
        };
        let (sha256, size) = copy_hashed(&job.file_path, &mut io::sink(), MAX_ARCHIVE_FILE_BYTES)
            .map_err(|err| format!("{}: {err}", job.id))?;
        if sha256 != job.sha256_hex || size != job.size_bytes {
            return Err(format!(
                "{} changed since it was queued (sha256 mismatch); remove and re-add it",
                job.id
            ));
        }
        let mut locked = before.clone();
        locked
            .begin(printer, job.id)
            .map_err(|err| err.to_string())?;
        lock.save(&locked)?;
        let staged = tool_result(self.call(
            "owo_print_upload_and_start_print",
            json!({ "printer_id": printer, "file_path": job.file_path }),
        ));
        match staged {
            Ok(mut card) => {
                if let Value::Object(fields) = &mut card {
                    fields.insert("job_id".to_owned(), json!(job.id.to_string()));
                }
                Ok(card)
            }
            Err(err) => Err(match lock.save(&before) {
                Ok(()) => format!("staging {} failed: {err}", job.id),
                Err(restore) => {
                    format!(
                        "staging {} failed: {err}; plate stays locked ({restore})",
                        job.id
                    )
                }
            }),
        }
    }
}
