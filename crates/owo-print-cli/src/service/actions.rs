// SPDX-License-Identifier: Apache-2.0

//! Physical and build-plate gate actions: upload staging, validation, direct execution, and approval cards.

use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Instant;

use owo_print_bambu::MoonrakerBackend;
use owo_print_core::{
    AmsMapping, AmsSlotRef, PrintQueue, PrinterBackendKind, PrinterCommand, PrinterModel,
    PrinterProfile, ProjectFileRequest, StagedAction, StagedUpload, TempCaps, UploadTarget,
    system_unix_ms,
};
use owo_print_slicer::{MAX_ARCHIVE_FILE_BYTES, inspect_3mf};
use serde_json::{Value, json};

use crate::approve::needs_live_bed_frame;
use crate::policy::ToolDecision;
use crate::queue_store::QueueStore;
use crate::secure_fs::ensure_private_dir;
use crate::ui_tools::{remaining_ttl_secs, scrub_ipv4};

use super::args::{PrinterArgs, StartArgs, TempArgs, parse, utc_rfc3339, without_thumbnail_bytes};
use super::helpers::{
    action, copy_hashed, klipper_start, named_file, prune_older_than, unique_stem,
};
use super::{PrintService, ToolResult, UPLOAD_RETENTION};

impl PrintService {
    /// Freezes a private copy of the `.gcode.3mf` (a plain `.gcode` on a `klipper-moonraker`
    /// printer) and validates it into a [`StagedAction`] without staging or dispatching yet.
    ///
    /// The copy is deleted when validation rejects it; the source file is never touched.
    /// Checks no plate gate; callers do.
    pub(crate) fn prepare_upload_and_start(&self, args: StartArgs) -> Result<StagedAction, String> {
        let profile = self.printer(&args.printer_id)?;
        let klipper = profile.backend == PrinterBackendKind::KlipperMoonraker;
        let extension = if klipper { ".gcode" } else { ".gcode.3mf" };
        let source = match (args.file_path.as_deref(), args.slice_name.as_deref()) {
            (Some(raw_path), None) => self.input_file("file_path", raw_path)?,
            (None, Some(name)) => self.slice_file("slice_name", name, &[extension])?,
            _ => return Err("provide exactly one of 'file_path' or 'slice_name'".to_owned()),
        };
        let file_name = source
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        named_file("file_path", &file_name, extension)?;

        let mut staged = self.copy_for_upload(&source, &file_name)?;
        let validated = if klipper {
            klipper_start(profile, &staged.local_path, &file_name, &args)
                .map(|(req, summary)| (req, summary, None))
        } else {
            self.validate_upload(profile, &staged.local_path, &file_name, args)
        };
        let (request, summary, plate_summary_json) = match validated {
            Ok(ok) => ok,
            Err(err) => {
                if let Err(rm) = fs::remove_file(&staged.local_path) {
                    crate::logging::emit_msg(
                        owo_ctl::logging::LogLevel::Warn,
                        "print::upload",
                        "upload.cleanup_failed",
                        rm.to_string(),
                    );
                }
                return Err(err);
            }
        };
        staged.plate_summary_json = plate_summary_json;
        let mut staged_action = action(
            "owo_print_upload_and_start_print",
            profile,
            vec![PrinterCommand::StartProjectFile(request)],
            summary,
            false,
        );
        staged_action.upload = Some(staged);
        Ok(staged_action)
    }

    /// Freezes a private copy of the `.gcode.3mf` (or `.gcode`), validates it, and executes
    /// directly under `Allow` or stages a Micro-Approval Card under `PromptUser`.
    pub(crate) fn upload_and_start(&self, args: StartArgs) -> ToolResult {
        let staged_action = self.prepare_upload_and_start(args)?;
        self.execute_or_stage(staged_action, true)
    }

    /// Copies `source` through one `O_NOFOLLOW` fd into a fresh `0600` file in the `0700`
    /// upload dir, hashing as it goes, so later edits to `source` cannot change what prints.
    pub(super) fn copy_for_upload(
        &self,
        source: &Path,
        file_name: &str,
    ) -> Result<StagedUpload, String> {
        ensure_private_dir(&self.upload_dir).map_err(|err| err.to_string())?;
        // Older copies belong to cards past the longest TTL that nobody resolved.
        prune_older_than(&self.upload_dir, UPLOAD_RETENTION);
        let dest = self
            .upload_dir
            .join(format!("{}-{file_name}", unique_stem()));
        let copied = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&dest)
            .and_then(|mut out| {
                let done = copy_hashed(source, &mut out, MAX_ARCHIVE_FILE_BYTES)?;
                out.sync_all()?;
                Ok(done)
            });
        let (sha256_hex, size_bytes) = match copied {
            Ok(done) => done,
            Err(err) => {
                if let Err(rm) = fs::remove_file(&dest)
                    && rm.kind() != io::ErrorKind::NotFound
                {
                    crate::logging::emit_msg(
                        owo_ctl::logging::LogLevel::Warn,
                        "print::upload",
                        "upload.cleanup_failed",
                        rm.to_string(),
                    );
                }
                return Err(format!("file_path: {err}"));
            }
        };
        Ok(StagedUpload {
            local_path: dest,
            target: UploadTarget {
                remote_filename: file_name.to_owned(),
                remote_dir: None,
            },
            sha256_hex,
            size_bytes,
            plate_summary_json: None,
        })
    }

    /// Validates the staged copy and builds the start request and card summary.
    ///
    /// Checks the archive parses, the plate exists (default 1), plate heater targets fit the
    /// model's caps, and the AMS mapping fits the last telemetry (skipped with none). AMS
    /// defaults to on only when a mapping is given; bed leveling defaults on, timelapse off.
    pub(super) fn validate_upload(
        &self,
        profile: &PrinterProfile,
        staged: &Path,
        original: &str,
        args: StartArgs,
    ) -> Result<(ProjectFileRequest, String, Option<String>), String> {
        let manifest = inspect_3mf(staged).map_err(|err| err.to_string())?;
        let plate_index = args.plate_index.unwrap_or(1);
        let plate = manifest
            .plates
            .iter()
            .find(|p| p.index == plate_index)
            .ok_or_else(|| format!("plate {plate_index} not found in the archive"))?;
        let caps = TempCaps::for_model(&profile.model);
        if let Some(t) = plate.gcode_nozzle_temp_c {
            caps.validate_nozzle(t.ceil())
                .map_err(|err| err.to_string())?;
        }
        if let Some(t) = plate.gcode_bed_temp_c {
            caps.validate_bed(t.ceil()).map_err(|err| err.to_string())?;
        }

        let ams_mapping = match args.ams_mapping {
            None => None,
            Some(slots) => {
                let refs: Vec<AmsSlotRef> = slots
                    .iter()
                    .map(|s| AmsSlotRef {
                        ams_id: s.ams_id,
                        slot_id: s.slot_id,
                    })
                    .collect();
                // AMS HT units (ams_id 128..) have no legacy flat index, so they go v2-only.
                if refs.iter().any(|r| r.to_legacy_index().is_none()) {
                    Some(AmsMapping::from_v2_only(refs))
                } else {
                    Some(AmsMapping::from_slot_refs(refs).map_err(|err| err.to_string())?)
                }
            }
        };
        if let (Some(mapping), Some(t)) = (&ams_mapping, self.latest_telemetry(&profile.id)) {
            mapping
                .validate(&t.ams_units, t.vt_tray.is_some())
                .map_err(|err| err.to_string())?;
        }

        let request = ProjectFileRequest {
            file: original.to_owned(),
            plate_index,
            use_ams: args.use_ams.unwrap_or(ams_mapping.is_some()),
            ams_mapping,
            bed_leveling: args.bed_leveling.unwrap_or(true),
            flow_calibration: false,
            vibration_calibration: false,
            layer_inspect: false,
            timelapse: args.timelapse.unwrap_or(false),
        };
        let summary = format!(
            "Upload {original} and start plate {plate_index} on {} ({})",
            profile.id,
            profile.model.as_str()
        );
        let plate_summary_json = without_thumbnail_bytes(manifest)
            .plates
            .into_iter()
            .find(|p| p.index == plate_index)
            .and_then(|p| serde_json::to_string(&p).ok());
        Ok((request, summary, plate_summary_json))
    }

    /// Stages one card for every heater target given, each bounded by the model's caps.
    ///
    /// `nozzle_index` 1 is only valid on dual-nozzle H2C/H2D. Errors when no target is given.
    pub(super) fn set_temps(&self, args: TempArgs) -> ToolResult {
        let profile = self.printer(&args.printer_id)?;
        let caps = TempCaps::for_model(&profile.model);
        let max_nozzle_index = u8::from(matches!(
            profile.model,
            PrinterModel::H2C | PrinterModel::H2D
        ));
        let extruder_index = args.nozzle_index.unwrap_or(0);
        if extruder_index > max_nozzle_index {
            return Err(format!(
                "nozzle_index must be 0..={max_nozzle_index} on {}",
                profile.model.as_str()
            ));
        }
        let now = self.latest_telemetry(&profile.id);
        let current = |v: Option<f32>| v.map_or_else(|| "?".to_owned(), |c| format!("{c}"));
        let mut commands = Vec::new();
        let mut parts = Vec::new();
        if let Some(t) = args.nozzle_c {
            let target_c = caps.validate_nozzle(t).map_err(|err| err.to_string())?;
            let cur = now.as_ref().and_then(|n| {
                n.nozzles
                    .iter()
                    .find(|z| z.index == extruder_index)
                    .map(|z| z.temp_c)
            });
            parts.push(format!(
                "nozzle {extruder_index} {} -> {target_c} C",
                current(cur)
            ));
            commands.push(PrinterCommand::SetNozzleTemp {
                extruder_index,
                target_c,
            });
        }
        if let Some(t) = args.bed_c {
            let target_c = caps.validate_bed(t).map_err(|err| err.to_string())?;
            parts.push(format!(
                "bed {} -> {target_c} C",
                current(now.as_ref().and_then(|n| n.bed_temp_c))
            ));
            commands.push(PrinterCommand::SetBedTemp { target_c });
        }
        if let Some(t) = args.chamber_c {
            let target_c = caps.validate_chamber(t).map_err(|err| err.to_string())?;
            parts.push(format!(
                "chamber {} -> {target_c} C",
                current(now.as_ref().and_then(|n| n.chamber_temp_c))
            ));
            commands.push(PrinterCommand::SetChamberTemp { target_c });
        }
        if commands.is_empty() {
            return Err("set at least one of nozzle_c, bed_c, chamber_c".to_owned());
        }
        let summary = format!("Set temps on {}: {}", profile.id, parts.join(", "));
        self.execute_or_stage(
            action("owo_print_set_temps", profile, commands, summary, false),
            false,
        )
    }

    /// Dispatches or stages a pause, resume, or stop action. Stop is flagged as dangerous;
    /// resume carries a bed snapshot when staged (or when `[safety].require_live_bed_frame`).
    pub(super) fn job_control(&self, tool: &str, arguments: Value) -> ToolResult {
        let (cmd, verb, danger, snapshot) = match tool {
            "owo_print_pause_print" => (PrinterCommand::Pause, "Pause", false, false),
            "owo_print_resume_print" => (PrinterCommand::Resume, "Resume", false, true),
            "owo_print_stop_print" => (PrinterCommand::Stop, "Stop (abort)", true, false),
            other => return Err(format!("unknown tool: {other}")),
        };
        let profile = self.printer(&parse::<PrinterArgs>(arguments)?.printer_id)?;
        if matches!(cmd, PrinterCommand::Resume) {
            self.plate_gate(&profile.id, PrintQueue::may_resume)?;
        }
        let summary = format!("{verb} the active print on {}", profile.id);
        self.execute_or_stage(action(tool, profile, vec![cmd], summary, danger), snapshot)
    }

    /// Removes the frozen upload copy (if any) belonging to `action`.
    pub(crate) fn discard_staged_upload(&self, action: &StagedAction) {
        if let Some(upload) = &action.upload
            && self.in_upload_dir(upload)
            && let Err(rm) = fs::remove_file(&upload.local_path)
            && rm.kind() != io::ErrorKind::NotFound
        {
            crate::logging::emit_msg(
                owo_ctl::logging::LogLevel::Warn,
                "print::upload",
                "upload.cleanup_failed",
                rm.to_string(),
            );
        }
    }

    /// Enforces `self.policy.decide(&action.tool)`:
    /// - `Deny`: discards any staged upload copy and returns an error.
    /// - `PromptUser`: stages a Pillar 5 Micro-Approval Card (`can_agent_self_approve: false`).
    /// - `Allow`: validates all hardware/network invariants and dispatches directly.
    pub(crate) fn execute_or_stage(&self, action: StagedAction, with_snapshot: bool) -> ToolResult {
        match self.policy.decide(&action.tool) {
            ToolDecision::Deny(reason) => {
                self.discard_staged_upload(&action);
                Err(format!("policy denied '{}': {reason}", action.tool))
            }
            ToolDecision::PromptUser => self.stage(action, with_snapshot),
            ToolDecision::Allow => self.execute_direct_action(action, with_snapshot, true),
        }
    }

    /// Direct (`Allow`-mode) hardware dispatch preserving every non-negotiable invariant:
    /// Klipper support check, opt-in `require_live_bed_frame`, `LanGuard::strict()`,
    /// `TempCaps::for_model`, `GcodeFilter::strict()`, `O_NOFOLLOW` SHA-256 `snapshot_upload`,
    /// and `QueueStore` plate lock (`take_for_start_direct` when `take_plate` is `true`).
    pub(crate) fn execute_direct_action(
        &self,
        action: StagedAction,
        with_snapshot: bool,
        take_plate: bool,
    ) -> ToolResult {
        let profile = match self.printer(action.printer_id.as_str()) {
            Ok(p) => p,
            Err(err) => {
                self.discard_staged_upload(&action);
                return Err(err);
            }
        };
        if profile.backend == PrinterBackendKind::KlipperMoonraker
            && !action.commands.iter().all(MoonrakerBackend::supports)
        {
            self.discard_staged_upload(&action);
            return Err(format!(
                "{} is not supported on klipper-moonraker printers; nothing was dispatched",
                action.tool
            ));
        }
        if with_snapshot
            && self.fleet.safety.require_live_bed_frame
            && needs_live_bed_frame(&action)
            && let Err(err) = self.capture_snapshot(profile)
        {
            self.discard_staged_upload(&action);
            return Err(format!(
                "camera unavailable ({}) and [safety].require_live_bed_frame is true; nothing was dispatched",
                scrub_ipv4(&err)
            ));
        }
        let snapshot = match self.prepare_direct_dispatch(&action) {
            Ok(snap) => snap,
            Err(err) => {
                self.discard_staged_upload(&action);
                return Err(err);
            }
        };
        self.discard_staged_upload(&action);

        let starts = action
            .commands
            .iter()
            .any(|c| matches!(c, PrinterCommand::StartProjectFile(_)));
        let printer = action.printer_id.clone();

        if starts && take_plate {
            let lock = QueueStore::new(self.queue_file.clone()).lock()?;
            lock.update(|q| q.take_for_start_direct(&printer))
                .map_err(|err| format!("plate not taken, nothing sent: {err}"))?;
            self.in_flight().insert(printer.clone(), None);
            drop(lock);
        }

        let sent = self.dispatch_action(&action, snapshot);
        if starts {
            if sent.is_ok() {
                self.in_flight()
                    .insert(printer.clone(), Some(Instant::now()));
            } else {
                self.in_flight().remove(&printer);
            }
        }

        let outcome = sent.map_err(|err| {
            if starts {
                format!(
                    "{err}; the plate stays locked: once it is clear, run {}",
                    owo_print_core::PLATE_CLEAR_TOOL
                )
            } else {
                err
            }
        })?;

        Ok(json!({
            "status": "executed",
            "printer_id": action.printer_id.as_str(),
            "tool": action.tool,
            "outcome": scrub_ipv4(&outcome),
        }))
    }

    /// Adds the card context (bed snapshot when required, current telemetry) and stages
    /// `action`.
    ///
    /// Fails for an unknown printer, and stages nothing for a `klipper-moonraker` printer when
    /// the card carries a command [`MoonrakerBackend::supports`] rejects (any upload copy is
    /// deleted), so no card is approved only to fail at dispatch.
    ///
    /// A required snapshot that fails on a start or resume stages nothing under
    /// `[safety].require_live_bed_frame` (the start's frozen copy is deleted); otherwise the
    /// card is marked camera-unavailable and the human must confirm a manual build plate check
    /// before approving.
    pub(crate) fn stage(&self, mut action: StagedAction, with_snapshot: bool) -> ToolResult {
        let profile = self.printer(action.printer_id.as_str())?;
        if profile.backend == PrinterBackendKind::KlipperMoonraker
            && !action.commands.iter().all(MoonrakerBackend::supports)
        {
            if let Some(upload) = &action.upload
                && let Err(rm) = fs::remove_file(&upload.local_path)
            {
                crate::logging::emit_msg(
                    owo_ctl::logging::LogLevel::Warn,
                    "print::upload",
                    "upload.cleanup_failed",
                    rm.to_string(),
                );
            }
            return Err(format!(
                "{} is not supported on klipper-moonraker printers; nothing was staged",
                action.tool
            ));
        }
        if with_snapshot {
            action.camera_required = true;
            let profile = self.printer(action.printer_id.as_str())?;
            match self.capture_snapshot(profile) {
                Ok((snapshot, _)) => action.camera_snapshot = Some(snapshot),
                Err(err) => {
                    crate::logging::emit_msg(
                        owo_ctl::logging::LogLevel::Warn,
                        "print::camera",
                        "camera.unavailable",
                        format!("{}: {err}", action.printer_id),
                    );
                    if self.fleet.safety.require_live_bed_frame && needs_live_bed_frame(&action) {
                        if let Some(upload) = &action.upload
                            && let Err(rm) = fs::remove_file(&upload.local_path)
                        {
                            crate::logging::emit_msg(
                                owo_ctl::logging::LogLevel::Warn,
                                "print::upload",
                                "upload.cleanup_failed",
                                rm.to_string(),
                            );
                        }
                        return Err(format!(
                            "camera unavailable ({}) and [safety].require_live_bed_frame is \
                             true; nothing was staged",
                            scrub_ipv4(&err)
                        ));
                    }
                    action.camera_error = Some(scrub_ipv4(&err));
                }
            }
        }
        action.summary = scrub_ipv4(&action.summary);
        action.current_telemetry = self.latest_telemetry(&action.printer_id);
        let record = self
            .approvals
            .stage(action)
            .map_err(|err| err.to_string())?;
        Ok(json!({
            "status": "prompt_user_required",
            "approval_id": record.id,
            "can_agent_self_approve": false,
            "ui_surface": "print",
            "ui_command": "owo ui print",
            "summary": record.action.summary,
            "danger": record.action.danger,
            "camera_status": record.action.camera_status(),
            "expires_at": utc_rfc3339(record.expires_at_unix_ms),
            "expires_at_secs": record.expires_at_unix_ms / 1000,
            "remaining_secs": remaining_ttl_secs(&record, system_unix_ms()),
        }))
    }
}
