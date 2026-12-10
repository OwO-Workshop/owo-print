// SPDX-License-Identifier: Apache-2.0

//! Human side of the Physical Safety Gate: card views, approve/deny, re-validation, and
//! dispatch to `PrinterBackend`.
//!
//! Only the human `owo ui print` transport (PRINT-08 #1) may call these methods. They are
//! deliberately absent from `ServiceHandler` and the MCP catalog, so no agent can approve.

use std::cell::RefCell;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Arc;
use std::time::Instant;

use owo_print_core::{
    ApprovalDecision, ApprovalId, ApprovalRecord, ApprovalStatus, CAMERA_UNAVAILABLE_BANNER,
    CameraSnapshotRef, LanGuard, MAX_TELEMETRY_AGE, PrintError, PrinterCommand, PrinterModel,
    StagedAction, StagedUpload, TempCaps, system_unix_ms,
};
use owo_print_slicer::MAX_ARCHIVE_FILE_BYTES;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::queue_store::{QueueLock, QueueStore};
use crate::queue_tools::PLATE_CLEAR_TOOL;
use crate::service::{
    BACKEND_NOT_CONNECTED, PrintService, copy_hashed, hex, telemetry_age_ms, unique_stem,
    utc_rfc3339,
};
use crate::ui_tools::{
    build_ams_mapping_diff, remaining_ttl_secs, scrub_ipv4, validate_jpeg_bounded,
};

impl PrintService {
    /// Every card, newest first, as `{ "approvals": [card, …] }` for the UI list.
    pub fn approval_cards(&self) -> Result<Value, String> {
        let records = self.approvals.list().map_err(|err| err.to_string())?;
        let cards: Vec<Value> = records.iter().map(|r| self.card_view(r)).collect();
        Ok(json!({ "approvals": cards }))
    }

    /// One card's full inspection payload; errors on a malformed or unknown id.
    pub fn approval_card(&self, id: &str) -> Result<Value, String> {
        let id = ApprovalId::parse(id).map_err(|err| err.to_string())?;
        let record = self
            .approvals
            .get(&id)
            .map_err(|err| err.to_string())?
            .ok_or_else(|| format!("unknown approval_id '{id}'"))?;
        Ok(self.card_view(&record))
    }

    /// Applies a human decision, then dispatches an approved card to the printer.
    ///
    /// Human UI transport only. Every staging invariant is re-checked under the queue lock
    /// before the card turns approved, and the card is single-use. Returns the updated card.
    ///
    /// A card that needs fresh telemetry first reconnects an idle-disconnected printer, or
    /// sends a stale one `pushall` and waits up to `[daemon].connect_timeout_ms` for a reply.
    ///
    /// Errors, leaving the card pending, on a malformed id, a missing backend, a printer that
    /// fails to reconnect, or a missing manual plate check. Errors, closing the card, on expiry, replay, a failed re-check
    /// (denied) or a failed dispatch (approved, `outcome` says why). A closed card's frozen
    /// upload copy is deleted.
    ///
    /// Blocking: it runs its own Tokio runtime for dispatch, so call it from a plain thread or
    /// `spawn_blocking`; called inside a runtime it errors instead of panicking. Hashing the
    /// staged file holds the card store's lock, so other card calls wait for it. A start or
    /// resume card also holds the `queue.json` lock until it is resolved, and is refused (left
    /// pending) while the plate gate forbids it; an approved start takes the plate under that
    /// lock before dispatch (`PrintQueue::take_for_start`) and marks the printer in flight, so
    /// no plate-clear card is staged until the printer reports the start.
    pub fn resolve_approval(
        &self,
        id: &str,
        decision: ApprovalDecision,
        manual_plate_checked: bool,
    ) -> Result<Value, String> {
        let id = ApprovalId::parse(id).map_err(|err| err.to_string())?;
        let mut plate_lock = None;
        if decision == ApprovalDecision::Approve {
            if tokio::runtime::Handle::try_current().is_ok() {
                return Err("resolve_approval blocks; call it outside an async runtime".to_owned());
            }
            // Checked before resolving so a missing backend, unreachable printer, or missing
            // staged bed snapshot leaves the card pending for a retry.
            let pending_record = self.approvals.get(&id).map_err(|err| err.to_string())?;
            if let Some(ref record) = pending_record
                && record.status == ApprovalStatus::Pending
                && (record.action.camera_required || needs_live_bed_frame(&record.action))
                && !manual_plate_checked
                && let Some(snap) = &record.action.camera_snapshot
                && !self.snapshot_is_valid_jpeg(snap)
            {
                return Err(
                    "staged bed snapshot is missing or unreadable; physically inspect the build \
                     plate and confirm with manual_plate_checked: true"
                        .to_owned(),
                );
            }
            let action = pending_record
                .filter(|r| r.action.tool != PLATE_CLEAR_TOOL)
                .map(|r| r.action);
            // A plate-clear card sends nothing, so an offline printer may still be cleared.
            if let Some(action) = action {
                if !self.backends.contains_key(&action.printer_id) {
                    return Err(BACKEND_NOT_CONNECTED.to_owned());
                }
                // Reconnects an idle-disconnected printer (a failed reconnect leaves the card
                // pending), or asks a quiet one for a full report; one that stays silent is
                // denied by revalidate, with the cause logged.
                if needs_fresh_telemetry(&action) {
                    let profile = self.printer(action.printer_id.as_str())?;
                    match self.latest_telemetry(&action.printer_id) {
                        None => {
                            self.telemetry(profile)?;
                        }
                        Some(t)
                            if t.received_at
                                .is_none_or(|at| at.elapsed() > MAX_TELEMETRY_AGE) =>
                        {
                            if let Err(err) = self.refresh_telemetry(profile) {
                                crate::logging::emit_msg(
                                    owo_ctl::logging::LogLevel::Warn,
                                    "print::approvals",
                                    "telemetry.refresh_failed",
                                    err,
                                );
                            }
                        }
                        Some(_) => {}
                    }
                }
            }
            plate_lock = self.check_plate(&id)?;
        }
        // The re-hash's snapshot is what dispatch uploads, so the bytes checked are the bytes sent.
        let snapshot = RefCell::new(None);
        let revalidate = |record: &ApprovalRecord| {
            *snapshot.borrow_mut() = self
                .revalidate(record, manual_plate_checked)
                .map_err(PrintError::SafetyRejected)?;
            Ok(())
        };
        let resolved = self
            .approvals
            .resolve(&id, decision, manual_plate_checked, &revalidate);
        let record = match resolved {
            Ok(record) => record,
            Err(err) => {
                self.discard_upload_if_closed(&id);
                return Err(err.to_string());
            }
        };
        let approved = record.status == ApprovalStatus::Approved;
        let starts = record
            .action
            .commands
            .iter()
            .any(|c| matches!(c, PrinterCommand::StartProjectFile(_)));
        let printer = &record.action.printer_id;
        // An approved start takes the plate under check_plate's queue lock before anything is
        // sent, so the queue can't offer its next job onto it, and marks the printer in flight
        // under that same lock, so no plate-clear card can be staged until the printer reports
        // the start. A failed dispatch leaves the plate locked, as a queue start does.
        let took = match &plate_lock {
            Some(lock) if approved && starts => lock
                .update(|q| q.take_for_start(printer, id.as_str()))
                .map_err(|err| format!("plate not taken, nothing sent: {err}"))
                .map(|()| {
                    self.in_flight().insert(printer.clone(), None);
                    true
                }),
            _ => Ok(false),
        };
        drop(plate_lock);
        let dispatched = if approved {
            // A plate-clear card unlocks the queue's plate gate and sends nothing to the printer.
            let result = took.and_then(|took| {
                let sent = if record.action.tool == PLATE_CLEAR_TOOL {
                    self.clear_plate(&record)
                } else {
                    self.dispatch_approved(&record, snapshot.take())
                };
                if !took {
                    return sent;
                }
                if sent.is_ok() {
                    self.in_flight()
                        .insert(printer.clone(), Some(Instant::now()));
                } else {
                    self.in_flight().remove(printer);
                }
                sent.map_err(|err| {
                    format!(
                        "{err}; the plate stays locked: once it is clear, stage \
                         {PLATE_CLEAR_TOOL} and approve it"
                    )
                })
            });
            let outcome = match &result {
                Ok(done) => scrub_ipv4(done),
                Err(err) => scrub_ipv4(&format!("dispatch failed: {err}")),
            };
            // The printer already acted, so a lost outcome is logged rather than reported as a
            // failure the human might "retry".
            if let Err(err) = self.approvals.record_outcome(&id, outcome) {
                crate::logging::emit_msg(
                    owo_ctl::logging::LogLevel::Warn,
                    "print::approvals",
                    "approvals.record_outcome_failed",
                    format!("{id}: {err}"),
                );
            }
            result.map(|_| ())
        } else {
            Ok(())
        };
        self.discard_upload_if_closed(&id);
        dispatched?;
        self.approval_card(id.as_str())
    }

    /// Re-checks the plate gate for a start or resume card, since the plate may have been
    /// locked or the job ended after staging; other cards need no lock and get `None`.
    ///
    /// Returns the queue lock, to hold until the card is resolved: the queue lock comes before
    /// the card store's lock, as in `owo_print_queue_start_next`, so a queue start cannot slip
    /// in between. A refusal leaves the card pending.
    fn check_plate(&self, id: &ApprovalId) -> Result<Option<QueueLock>, String> {
        let Some(record) = self.approvals.get(id).map_err(|err| err.to_string())? else {
            return Ok(None);
        };
        let has = |want: fn(&PrinterCommand) -> bool| record.action.commands.iter().any(want);
        let starts = has(|c| matches!(c, PrinterCommand::StartProjectFile(_)));
        let resumes = has(|c| matches!(c, PrinterCommand::Resume));
        if !starts && !resumes {
            return Ok(None);
        }
        let lock = QueueStore::new(self.queue_file.clone()).lock()?;
        let queue = lock.load()?;
        let printer = &record.action.printer_id;
        if starts {
            queue
                .may_start(printer, Some(id.as_str()))
                .map_err(|err| err.to_string())?;
        }
        if resumes {
            queue.may_resume(printer).map_err(|err| err.to_string())?;
        }
        Ok(Some(lock))
    }

    /// Re-checks everything staging checked, against the current fleet and live telemetry.
    ///
    /// Runs under the queue lock. Returns the verified upload snapshot for a start card (see
    /// `snapshot_upload`), `None` otherwise.
    ///
    /// Fails with the reason when a required bed frame is missing under
    /// `[safety].require_live_bed_frame`, the printer left the fleet, moved IP or changed backend
    /// kind (or the card has none), live telemetry is missing or older than
    /// [`MAX_TELEMETRY_AGE`], a heater target, nozzle index, G-code payload, light node or AMS
    /// mapping is out of bounds, the card's upload and start don't pair, or the frozen copy
    /// changed.
    fn revalidate(
        &self,
        record: &ApprovalRecord,
        manual_plate_checked: bool,
    ) -> Result<Option<fs::File>, String> {
        let action = &record.action;
        let profile = self.printer(action.printer_id.as_str())?;
        if needs_fresh_telemetry(action) {
            let age = self
                .latest_telemetry(&profile.id)
                .and_then(|t| t.received_at)
                .map(|at| at.elapsed())
                .ok_or("no monotonic-stamped live telemetry; the printer may be reconnecting")?;
            if age > MAX_TELEMETRY_AGE {
                return Err(format!(
                    "live telemetry is {} s old (limit {} s); the printer may be reconnecting",
                    age.as_secs(),
                    MAX_TELEMETRY_AGE.as_secs()
                ));
            }
        }
        if profile.lan_ip != action.printer_lan_ip {
            return Err(format!(
                "printer '{}' LAN IP changed since staging",
                profile.id
            ));
        }
        match action.printer_backend {
            None => {
                return Err("card predates backend pinning; stage it again".to_owned());
            }
            Some(kind) if kind != profile.backend => {
                return Err(format!(
                    "printer '{}' backend kind differs from the one the card was staged for",
                    profile.id
                ));
            }
            Some(_) => {}
        }
        LanGuard::strict()
            .validate_ip(IpAddr::V4(profile.lan_ip.addr()))
            .map_err(|err| err.to_string())?;
        if action.tool == PLATE_CLEAR_TOOL {
            return match (action.commands.is_empty(), &action.upload) {
                (true, None) => Ok(None),
                _ => Err("a plate-clear card may not carry printer commands".to_owned()),
            };
        }
        let caps = TempCaps::for_model(&profile.model);
        let max_nozzle_index = u8::from(matches!(
            profile.model,
            PrinterModel::H2C | PrinterModel::H2D
        ));
        let gcode: Vec<String> = action
            .commands
            .iter()
            .filter_map(|cmd| match cmd {
                PrinterCommand::SendGcodeLine { gcode, .. } => Some(gcode.clone()),
                _ => None,
            })
            .collect();
        if !gcode.is_empty() {
            let normalized = self
                .gcode_filter
                .validate_lines(&gcode, &caps)
                .map_err(|err| err.to_string())?;
            if normalized != gcode {
                return Err("G-code differs from what staging produced".to_owned());
            }
        }
        if action.commands.is_empty() {
            return Err("card has no commands".to_owned());
        }
        let mut starts = 0;
        for cmd in &action.commands {
            match cmd {
                PrinterCommand::SetNozzleTemp {
                    extruder_index,
                    target_c,
                } => {
                    if *extruder_index > max_nozzle_index {
                        return Err(format!("nozzle index {extruder_index} out of range"));
                    }
                    caps.validate_nozzle(f64::from(*target_c))
                        .map_err(|err| err.to_string())?;
                }
                PrinterCommand::SetBedTemp { target_c } => {
                    caps.validate_bed(f64::from(*target_c))
                        .map_err(|err| err.to_string())?;
                }
                PrinterCommand::SetChamberTemp { target_c } => {
                    caps.validate_chamber(f64::from(*target_c))
                        .map_err(|err| err.to_string())?;
                }
                PrinterCommand::SendGcodeLine {
                    allow_while_running: true,
                    ..
                } => {
                    return Err("G-code may not run during an active print".to_owned());
                }
                PrinterCommand::SetLight { node, .. } if node != "chamber_light" => {
                    return Err(format!("light node '{node}' is not allowed"));
                }
                PrinterCommand::StartProjectFile(req) => {
                    starts += 1;
                    let upload = action
                        .upload
                        .as_ref()
                        .ok_or("print start has no staged upload")?;
                    if upload.target.remote_filename != req.file {
                        return Err("print start names a different file than the upload".into());
                    }
                    if let Some(mapping) = &req.ams_mapping {
                        let t = self
                            .latest_telemetry(&profile.id)
                            .ok_or("no live AMS telemetry to check the slot mapping against")?;
                        mapping
                            .validate(&t.ams_units, t.vt_tray.is_some())
                            .map_err(|err| err.to_string())?;
                    }
                }
                PrinterCommand::PushAll => {
                    return Err("push_all is never staged for approval".to_owned());
                }
                PrinterCommand::SetLight { .. }
                | PrinterCommand::SendGcodeLine { .. }
                | PrinterCommand::Pause
                | PrinterCommand::Resume
                | PrinterCommand::Stop
                | PrinterCommand::SetSpeedProfile(_) => {}
            }
        }
        // Read from the commands, not only the stored flag, so a tampered card or TOCTOU
        // snapshot deletion/corruption cannot bypass the bed-frame check under the lock.
        let camera_needed = action.camera_required || needs_live_bed_frame(action);
        let snapshot_missing_or_invalid = action
            .camera_snapshot
            .as_ref()
            .is_none_or(|snap| !self.snapshot_is_valid_jpeg(snap));
        if self.fleet.safety.require_live_bed_frame
            && needs_live_bed_frame(action)
            && snapshot_missing_or_invalid
        {
            return Err(
                "no valid live bed frame and [safety].require_live_bed_frame is true; \
                        a manual plate check cannot stand in"
                    .to_owned(),
            );
        }
        if camera_needed && !manual_plate_checked && snapshot_missing_or_invalid {
            return Err(
                "staged bed snapshot is missing or unreadable; physically inspect the build \
                 plate and confirm with manual_plate_checked: true"
                    .to_owned(),
            );
        }
        match (&action.upload, starts) {
            (None, 0) => Ok(None),
            (Some(upload), 1) if action.commands.len() == 1 => {
                self.snapshot_upload(upload).map(Some)
            }
            _ => Err("an upload must pair with exactly one print start".to_owned()),
        }
    }

    /// Validates hardware, network, telemetry, heater, G-code, AMS, and upload invariants on
    /// `action` before direct (`allow`-mode) dispatch, returning an unlinked `O_NOFOLLOW`
    /// SHA-256-verified snapshot fd for print starts.
    pub(crate) fn prepare_direct_dispatch(
        &self,
        action: &StagedAction,
    ) -> Result<Option<fs::File>, String> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err("direct dispatch blocks; call it outside an async runtime".to_owned());
        }
        let profile = self.printer(action.printer_id.as_str())?;
        if !self.backends.contains_key(&action.printer_id) {
            return Err(BACKEND_NOT_CONNECTED.to_owned());
        }
        if needs_fresh_telemetry(action) {
            match self.latest_telemetry(&action.printer_id) {
                None => {
                    self.telemetry(profile)?;
                }
                Some(t)
                    if t.received_at
                        .is_none_or(|at| at.elapsed() > MAX_TELEMETRY_AGE) =>
                {
                    if let Err(err) = self.refresh_telemetry(profile) {
                        crate::logging::emit_msg(
                            owo_ctl::logging::LogLevel::Warn,
                            "print::approvals",
                            "telemetry.refresh_failed",
                            err,
                        );
                    }
                }
                Some(_) => {}
            }
            let age = self
                .latest_telemetry(&profile.id)
                .and_then(|t| t.received_at)
                .map(|at| at.elapsed())
                .ok_or("no monotonic-stamped live telemetry; the printer may be reconnecting")?;
            if age > MAX_TELEMETRY_AGE {
                return Err(format!(
                    "live telemetry is {} s old (limit {} s); the printer may be reconnecting",
                    age.as_secs(),
                    MAX_TELEMETRY_AGE.as_secs()
                ));
            }
        }
        LanGuard::strict()
            .validate_ip(IpAddr::V4(profile.lan_ip.addr()))
            .map_err(|err| err.to_string())?;
        let caps = TempCaps::for_model(&profile.model);
        let max_nozzle_index = u8::from(matches!(
            profile.model,
            PrinterModel::H2C | PrinterModel::H2D
        ));
        let gcode: Vec<String> = action
            .commands
            .iter()
            .filter_map(|cmd| match cmd {
                PrinterCommand::SendGcodeLine { gcode, .. } => Some(gcode.clone()),
                _ => None,
            })
            .collect();
        if !gcode.is_empty() {
            let normalized = self
                .gcode_filter
                .validate_lines(&gcode, &caps)
                .map_err(|err| err.to_string())?;
            if normalized != gcode {
                return Err("G-code differs from what validation produced".to_owned());
            }
        }
        if action.commands.is_empty() {
            return Err("action has no commands".to_owned());
        }
        let mut starts = 0;
        for cmd in &action.commands {
            match cmd {
                PrinterCommand::SetNozzleTemp {
                    extruder_index,
                    target_c,
                } => {
                    if *extruder_index > max_nozzle_index {
                        return Err(format!("nozzle index {extruder_index} out of range"));
                    }
                    caps.validate_nozzle(f64::from(*target_c))
                        .map_err(|err| err.to_string())?;
                }
                PrinterCommand::SetBedTemp { target_c } => {
                    caps.validate_bed(f64::from(*target_c))
                        .map_err(|err| err.to_string())?;
                }
                PrinterCommand::SetChamberTemp { target_c } => {
                    caps.validate_chamber(f64::from(*target_c))
                        .map_err(|err| err.to_string())?;
                }
                PrinterCommand::SendGcodeLine {
                    allow_while_running: true,
                    ..
                } => {
                    return Err("G-code may not run during an active print".to_owned());
                }
                PrinterCommand::SetLight { node, .. } if node != "chamber_light" => {
                    return Err(format!("light node '{node}' is not allowed"));
                }
                PrinterCommand::StartProjectFile(req) => {
                    starts += 1;
                    let upload = action
                        .upload
                        .as_ref()
                        .ok_or("print start has no staged upload")?;
                    if upload.target.remote_filename != req.file {
                        return Err("print start names a different file than the upload".into());
                    }
                    if let Some(mapping) = &req.ams_mapping {
                        let t = self
                            .latest_telemetry(&profile.id)
                            .ok_or("no live AMS telemetry to check the slot mapping against")?;
                        mapping
                            .validate(&t.ams_units, t.vt_tray.is_some())
                            .map_err(|err| err.to_string())?;
                    }
                }
                PrinterCommand::PushAll => {
                    return Err("push_all is never dispatched as a physical action".to_owned());
                }
                PrinterCommand::SetLight { .. }
                | PrinterCommand::SendGcodeLine { .. }
                | PrinterCommand::Pause
                | PrinterCommand::Resume
                | PrinterCommand::Stop
                | PrinterCommand::SetSpeedProfile(_) => {}
            }
        }
        match (&action.upload, starts) {
            (None, 0) => Ok(None),
            (Some(upload), 1) if action.commands.len() == 1 => {
                self.snapshot_upload(upload).map(Some)
            }
            _ => Err("an upload must pair with exactly one print start".to_owned()),
        }
    }

    /// Re-hashes the frozen copy (no symlinks, inside `uploads/`) against the staged digest
    /// while copying it into a `0600` snapshot unlinked before any byte is written.
    ///
    /// The upload streams from this handle, never from a path, so an edit to the frozen file
    /// after the check cannot change what reaches the printer. Returns the snapshot positioned
    /// at its end; backends upload from byte 0.
    ///
    /// Fails when the copy is outside `uploads/`, the snapshot can't be created or unlinked,
    /// the frozen file is unreadable (symlink, not regular, over 512 MiB), or its sha256 or
    /// size differs from the card's.
    pub(crate) fn snapshot_upload(&self, upload: &StagedUpload) -> Result<fs::File, String> {
        if !self.in_upload_dir(upload) {
            return Err("staged upload is outside the private uploads dir".to_owned());
        }
        // shortcut: a same-user process that guesses this name and opens it before the unlink
        // below could still write through its fd; use a random name if that threat matters.
        let path = self.upload_dir.join(format!(".snapshot-{}", unique_stem()));
        let mut snapshot = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|err| format!("upload snapshot not created: {err}"))?;
        fs::remove_file(&path).map_err(|err| format!("upload snapshot not unlinked: {err}"))?;
        same_as_staged(upload, &mut snapshot)?;
        Ok(snapshot)
    }

    /// Uploads `snapshot` (the approval's verified copy of the card's upload) for the plate
    /// the card starts, checks the uploaded digest, then sends the commands in order.
    ///
    /// Holds `dispatch_lock` throughout. Fails without a backend, when a card with an upload
    /// has no snapshot or no print start, when the upload or a command fails (naming how many commands were
    /// sent), or when the uploaded digest differs, in which case no command is sent.
    fn dispatch_approved(
        &self,
        record: &ApprovalRecord,
        snapshot: Option<fs::File>,
    ) -> Result<String, String> {
        self.dispatch_action(&record.action, snapshot)
    }

    /// Shared hardware dispatch used by both approved Micro-Approval Cards and direct
    /// (`allow`-mode) execution.
    pub(crate) fn dispatch_action(
        &self,
        action: &StagedAction,
        snapshot: Option<fs::File>,
    ) -> Result<String, String> {
        let backend = Arc::clone(
            self.backends
                .get(&action.printer_id)
                .ok_or_else(|| BACKEND_NOT_CONNECTED.to_owned())?,
        );
        let action = action.clone();
        let printer = action.printer_id.clone();
        // One dispatch at a time, so two approved uploads of the same file name can't
        // interleave between one card's upload and its start.
        let _one_dispatch = self
            .dispatch_lock
            .lock()
            .map_err(|_| "dispatch lock poisoned".to_owned())?;
        // The connect below may revive an idle-disconnected printer; unstamped, it would never
        // be reaped again. Stamped again after, since a long upload can outlast the idle timeout.
        self.mark_used(&printer)?;
        // The shared runtime keeps the MQTT event loop alive past this call.
        let dispatched = crate::service::runtime()?.block_on(async move {
            backend.connect().await.map_err(|err| err.to_string())?;
            if let Some(upload) = &action.upload {
                let snapshot = snapshot
                    .ok_or("no verified snapshot of the staged file; nothing was uploaded")?;
                let plate_index = action
                    .commands
                    .iter()
                    .find_map(|cmd| match cmd {
                        PrinterCommand::StartProjectFile(req) => Some(req.plate_index),
                        _ => None,
                    })
                    .ok_or("upload has no print start; nothing was uploaded")?;
                let sent = backend
                    .upload_3mf(
                        snapshot,
                        upload.target.clone(),
                        plate_index,
                        Box::new(|_, _| {}),
                    )
                    .await
                    .map_err(|err| err.to_string())?;
                if sent.sha256_hex != upload.sha256_hex {
                    return Err(
                        "uploaded bytes differ from the approved file; print not started"
                            .to_owned(),
                    );
                }
            }
            let total = action.commands.len();
            for (sent, cmd) in action.commands.iter().enumerate() {
                backend
                    .send_command(cmd.clone())
                    .await
                    .map_err(|err| format!("{err} (sent {sent} of {total} commands)"))?;
            }
            Ok(format!(
                "dispatched {} command(s) to {}",
                action.commands.len(),
                action.printer_id
            ))
        });
        self.mark_used(&printer)?;
        dispatched
    }

    /// The card's copy sits directly in `uploads/`; card files on disk can be tampered with,
    /// so no other path is ever read or deleted on a card's say-so.
    pub(crate) fn in_upload_dir(&self, upload: &StagedUpload) -> bool {
        upload.local_path.parent() == Some(self.upload_dir.as_path())
    }

    /// Reads a staged bed snapshot from `snapshot_dir` (`O_NOFOLLOW`, bounded) and verifies it
    /// is a complete JPEG whose SHA-256 matches the card's digest.
    pub(crate) fn read_staged_snapshot_jpeg(
        &self,
        snap: &CameraSnapshotRef,
    ) -> Result<Vec<u8>, String> {
        if snap.path.parent() != Some(self.snapshot_dir.as_path()) {
            return Err("staged bed snapshot is outside the private snapshots dir".to_owned());
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&snap.path)
            .map_err(|err| format!("staged bed snapshot unreadable: {err}"))?;
        let meta = file
            .metadata()
            .map_err(|err| format!("staged bed snapshot metadata unreadable: {err}"))?;
        if !meta.is_file() {
            return Err("staged bed snapshot is not a regular file".to_owned());
        }
        let limit = self.max_snapshot_bytes.saturating_add(1) as u64;
        let mut bytes = Vec::new();
        file.take(limit)
            .read_to_end(&mut bytes)
            .map_err(|err| format!("staged bed snapshot read failed: {err}"))?;
        validate_jpeg_bounded(&bytes, self.max_snapshot_bytes)?;
        let digest = hex(&Sha256::digest(&bytes));
        if digest != snap.sha256_hex {
            return Err("staged bed snapshot digest mismatch".to_owned());
        }
        Ok(bytes)
    }

    /// True when the staged bed snapshot is still readable, confined, and a valid JPEG matching
    /// its recorded digest.
    pub(crate) fn snapshot_is_valid_jpeg(&self, snap: &CameraSnapshotRef) -> bool {
        self.read_staged_snapshot_jpeg(snap).is_ok()
    }

    /// Effective camera status, manual-plate-check requirement, scrubbed error text, and whether
    /// the staged snapshot is still usable.
    pub(crate) fn effective_camera_state(
        &self,
        action: &StagedAction,
    ) -> (&'static str, bool, Option<String>, bool) {
        let scrubbed_err = action.camera_error.as_deref().map(scrub_ipv4);
        match &action.camera_snapshot {
            Some(snap) if self.snapshot_is_valid_jpeg(snap) => ("fresh", false, scrubbed_err, true),
            Some(_) if action.camera_required => (
                "unavailable",
                true,
                Some(scrubbed_err.unwrap_or_else(|| {
                    "staged bed snapshot is missing or unreadable; manual plate check required"
                        .to_owned()
                })),
                false,
            ),
            Some(_) => ("not_required", false, scrubbed_err, false),
            None => (
                action.camera_status(),
                action.needs_manual_plate_check(),
                scrubbed_err,
                false,
            ),
        }
    }

    /// Deletes a closed card's frozen upload copy; it can never be sent again.
    fn discard_upload_if_closed(&self, id: &ApprovalId) {
        let Ok(Some(record)) = self.approvals.get(id) else {
            return;
        };
        if record.status == ApprovalStatus::Pending {
            return;
        }
        if let Some(upload) = record.action.upload
            && self.in_upload_dir(&upload)
            && let Err(err) = fs::remove_file(&upload.local_path)
            && err.kind() != io::ErrorKind::NotFound
        {
            crate::logging::emit_msg(
                owo_ctl::logging::LogLevel::Warn,
                "print::approvals",
                "upload.cleanup_failed",
                err.to_string(),
            );
        }
    }

    /// The card payload `owo ui print` renders. Printer identity is an explicit allowlist,
    /// so no credential can ride along; plate summary is read from the stage-time cache and
    /// dotted-quad printer IPs are scrubbed from free-text fields.
    fn card_view(&self, record: &ApprovalRecord) -> Value {
        let action = &record.action;
        let profile = self.printer(action.printer_id.as_str()).ok();
        let caps = profile.map(|p| TempCaps::for_model(&p.model));
        let cached_plate = action
            .upload
            .as_ref()
            .filter(|u| self.in_upload_dir(u))
            .and_then(|u| u.plate_summary_json.as_deref())
            .and_then(|raw| serde_json::from_str::<Value>(raw).ok());
        let upload = action.upload.as_ref().map(|u| {
            json!({
                "file": u.target.remote_filename,
                "sha256": u.sha256_hex,
                "size_bytes": u.size_bytes,
                "plate": cached_plate,
            })
        });
        let diff_telemetry = self
            .latest_telemetry(&action.printer_id)
            .or_else(|| action.current_telemetry.clone());
        let (ams_mapping_diff, has_ams_mismatch) = build_ams_mapping_diff(
            &action.commands,
            cached_plate.as_ref(),
            diff_telemetry.as_ref(),
        );
        let (camera_status, needs_check, camera_error, snapshot_valid) =
            self.effective_camera_state(action);
        let snapshot_json = action
            .camera_snapshot
            .as_ref()
            .filter(|_| snapshot_valid)
            .map(|s| {
                json!({
                    "path": s.path,
                    "sha256": s.sha256_hex,
                    "captured_at": utc_rfc3339(s.captured_at_unix_ms),
                    "captured_at_secs": s.captured_at_unix_ms / 1000,
                    "width": s.width,
                    "height": s.height,
                })
            });
        json!({
            "approval_id": record.id,
            "status": record.status,
            "tool": action.tool,
            "summary": scrub_ipv4(&action.summary),
            "danger": action.danger
                || action.commands.iter().any(|c| matches!(
                    c,
                    PrinterCommand::Stop | PrinterCommand::SendGcodeLine { .. }
                )),
            "printer": profile.map(|p| json!({
                "id": p.id,
                "name": p.name,
                "model": p.model,
                "serial": p.serial,
                "lan_ip": p.lan_ip,
            })),
            "commands": action.commands,
            "temp_caps": caps.map(|c| json!({
                "nozzle_c": c.nozzle_c,
                "bed_c": c.bed_c,
                "chamber_c": c.chamber_c,
            })),
            "current_telemetry": action.current_telemetry,
            "telemetry_age_ms": telemetry_age_ms(action.current_telemetry.as_ref()),
            "camera": {
                "status": camera_status,
                "banner": needs_check.then_some(CAMERA_UNAVAILABLE_BANNER),
                "error": camera_error,
                "snapshot": snapshot_json,
            },
            "upload": upload,
            "ams_mapping_diff": ams_mapping_diff,
            "has_ams_mismatch": has_ams_mismatch,
            "requires_manual_plate_check": needs_check,
            "manual_plate_checked": record.manual_plate_checked,
            "staged_at_secs": record.staged_at_unix_ms / 1000,
            "expires_at_secs": record.expires_at_unix_ms / 1000,
            "expires_at": utc_rfc3339(record.expires_at_unix_ms),
            "remaining_secs": remaining_ttl_secs(record, system_unix_ms()),
            "resolved_at_secs": record.resolved_at_unix_ms.map(|ms| ms / 1000),
            "outcome": record.outcome.as_deref().map(scrub_ipv4),
            "can_agent_self_approve": false,
        })
    }
}

/// Copies the staged file (`O_NOFOLLOW`) into `out` and fails unless its sha256 and size match
/// the card's, naming the file.
fn same_as_staged(upload: &StagedUpload, out: &mut impl io::Write) -> Result<(), String> {
    let (sha256_hex, size_bytes) = copy_hashed(&upload.local_path, out, MAX_ARCHIVE_FILE_BYTES)
        .map_err(|err| format!("staged upload unreadable: {err}"))?;
    if sha256_hex != upload.sha256_hex || size_bytes != upload.size_bytes {
        return Err(format!(
            "staged file '{}' changed since staging (sha256 mismatch); print refused",
            upload.target.remote_filename
        ));
    }
    Ok(())
}

/// Start and resume put a print on the plate, so `[safety].require_live_bed_frame` covers
/// them; a plate-clear card is the human's own attestation and keeps the manual check.
pub(crate) fn needs_live_bed_frame(action: &StagedAction) -> bool {
    action.commands.iter().any(|c| {
        matches!(
            c,
            PrinterCommand::Resume | PrinterCommand::StartProjectFile(_)
        )
    })
}

/// Stop and pause take energy out, so refusing them on stale telemetry would fail unsafe; a
/// plate-clear card sends nothing.
fn needs_fresh_telemetry(action: &StagedAction) -> bool {
    !action
        .commands
        .iter()
        .all(|c| matches!(c, PrinterCommand::Stop | PrinterCommand::Pause))
}
