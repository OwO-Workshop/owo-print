// SPDX-License-Identifier: Apache-2.0

//! File confinement, slicer invocation, camera snapshots, plate previews, and approval reads.

use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, MutexGuard, TryLockError};
use std::time::UNIX_EPOCH;

use owo_print_core::{
    ApprovalId, CameraFrameFormat, CameraSnapshotRef, CredentialStore, PrinterCommand,
    PrinterProfile, system_unix_ms,
};
use owo_print_slicer::{SliceRequest, SlicerBackend, check_presets, inspect_3mf};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::catalog::MAX_SLICE_FILES;
use crate::fleet_cmd::{self, FleetEnv};
use crate::job_store::is_valid_async_job_id;
use crate::secure_fs::{ensure_private_dir, write_atomic_private};
use crate::ui_tools::{
    MAX_RPC_JPEG_BYTES, base64, plate_preview, redact_card_for_ui, remaining_ttl_secs, scrub_ipv4,
    validate_jpeg_bounded,
};

use super::args::{
    ApprovalArgs, CameraFrameArgs, GetJobArgs, PlatePreviewArgs, SliceArgs, UnavailableCredentials,
    local_path, parse_bed_type, parse_plate_target, parse_slice_timeout, telemetry_age_ms, to_json,
    utc_rfc3339, validate_filament_ids, verified_allowed_root, verified_slicer_data_dir,
    without_thumbnail_bytes,
};
use super::helpers::{artifact_name, hex, named_file, prune_older_than, runtime, unique_stem};
use super::{
    MAX_ARTIFACT_NAME_BYTES, MAX_LISTED_SLICES, PrintService, SNAPSHOT_RETENTION, SNAPSHOT_TIMEOUT,
    ToolResult,
};

impl PrintService {
    /// Validates an input file: syntactically safe, a regular non-symlink file, and
    /// canonically inside [`Self::home`] or a validated non-symlink directory in
    /// `[slicer].allowed_input_roots`. Returns the canonical path.
    pub(crate) fn input_file(&self, field: &str, raw: &str) -> Result<PathBuf, String> {
        let path = local_path(field, raw)?;
        let meta = fs::symlink_metadata(&path).map_err(|err| format!("{field}: {err}"))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!("{field} must be a regular file, not a symlink"));
        }
        let canonical = path
            .canonicalize()
            .map_err(|err| format!("{field}: {err}"))?;
        let home = self
            .home
            .canonicalize()
            .map_err(|err| format!("home directory: {err}"))?;
        if canonical.starts_with(&home) {
            return Ok(canonical);
        }
        for root in &self.fleet.slicer.allowed_input_roots {
            if let Some(canonical_root) = verified_allowed_root(root)
                && canonical.starts_with(&canonical_root)
            {
                return Ok(canonical);
            }
        }
        Err(format!(
            "{field} must be inside the home directory or a configured [slicer].allowed_input_roots directory"
        ))
    }

    /// Resolves a bare `slice_name` directly inside the private `slices/` dir (matching one of
    /// `extensions`, regular non-symlink file, canonical parent equals canonical `slices_dir`).
    pub(super) fn slice_file(
        &self,
        field: &str,
        name: &str,
        extensions: &[&str],
    ) -> Result<PathBuf, String> {
        if !extensions
            .iter()
            .any(|ext| named_file(field, name, ext).is_ok())
        {
            return Err(format!(
                "{field} must name a {} file using only [A-Za-z0-9._-] (max {MAX_ARTIFACT_NAME_BYTES} bytes)",
                extensions.join(" or ")
            ));
        }
        let dir_meta =
            fs::symlink_metadata(&self.slices_dir).map_err(|err| format!("{field}: {err}"))?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err("slices directory is not a regular directory".to_owned());
        }
        let slices = self
            .slices_dir
            .canonicalize()
            .map_err(|err| format!("slices directory: {err}"))?;
        let candidate = self.slices_dir.join(name);
        let meta = fs::symlink_metadata(&candidate).map_err(|err| format!("{field}: {err}"))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!("{field} must be a regular file, not a symlink"));
        }
        let canonical = candidate
            .canonicalize()
            .map_err(|err| format!("{field}: {err}"))?;
        if canonical.parent() != Some(slices.as_path()) {
            return Err(format!(
                "{field} must be directly inside the slices directory"
            ));
        }
        Ok(canonical)
    }

    /// Lists regular, non-symlink `.gcode.3mf` / `.gcode` files in `slices/`, newest first,
    /// returning bare names, byte sizes, and UTC timestamps with zero local filesystem paths.
    pub(super) fn list_slices(&self) -> ToolResult {
        let dir_meta = match fs::symlink_metadata(&self.slices_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(json!({ "slices": [] }));
            }
            Err(err) => return Err(format!("slices directory: {err}")),
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err("slices directory is not a regular directory".to_owned());
        }
        let entries =
            fs::read_dir(&self.slices_dir).map_err(|err| format!("slices directory: {err}"))?;
        let mut items: Vec<(u64, String, u64)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if named_file("slice", &name, ".gcode.3mf").is_err()
                && named_file("slice", &name, ".gcode").is_err()
            {
                continue;
            }
            let modified_ms = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .and_then(|d| u64::try_from(d.as_millis()).ok())
                .unwrap_or(0);
            items.push((modified_ms, name, meta.len()));
        }
        items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        items.truncate(MAX_LISTED_SLICES);
        let slices: Vec<Value> = items
            .into_iter()
            .map(|(modified_ms, name, size_bytes)| {
                json!({
                    "name": name,
                    "size_bytes": size_bytes,
                    "modified_at": utc_rfc3339(modified_ms),
                })
            })
            .collect();
        Ok(json!({ "slices": slices }))
    }

    /// Resolves a slice destination: a bare `.gcode.3mf` name or a path directly inside the
    /// private `slices/` dir, which must not exist yet.
    pub(crate) fn slice_output(&self, raw: &str) -> Result<PathBuf, String> {
        ensure_private_dir(&self.slices_dir).map_err(|err| err.to_string())?;
        let name = if raw.contains('/') {
            let path = local_path("output_path", raw)?;
            let slices = self
                .slices_dir
                .canonicalize()
                .map_err(|err| err.to_string())?;
            let parent_ok = path
                .parent()
                .and_then(|p| p.canonicalize().ok())
                .is_some_and(|p| p == slices);
            let name = path.file_name().and_then(|n| n.to_str());
            match (parent_ok, name) {
                (true, Some(name)) => name.to_owned(),
                _ => {
                    return Err(format!(
                        "output_path must be a file name or a path directly inside {}",
                        self.slices_dir.display()
                    ));
                }
            }
        } else {
            raw.to_owned()
        };
        artifact_name("output_path", &name)?;
        let out = self.slices_dir.join(&name);
        match fs::symlink_metadata(&out) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(out),
            Ok(_) => Err(format!(
                "output_path '{name}' already exists; choose a new name"
            )),
            Err(err) => Err(err.to_string()),
        }
    }

    /// Writes the printer's latest camera frame (from its [`CameraWorkers`] worker) atomically
    /// as `0600` in the `0700` snapshot dir, pruning snapshots older than
    /// [`SNAPSHOT_RETENTION`] first. Returns the card's snapshot ref and the tool's JSON.
    ///
    /// Fails with no backend for the printer, the worker's error (cached during backoff), no
    /// frame within [`SNAPSHOT_TIMEOUT`], a frame over `max_snapshot_bytes`, or a write error.
    pub(super) fn capture_snapshot(
        &self,
        profile: &PrinterProfile,
    ) -> Result<(CameraSnapshotRef, Value), String> {
        let backend = Arc::clone(self.backend(profile)?);
        let open = move || async move { backend.start_camera_stream().await };
        let frame = runtime()?.block_on(self.cameras.frame(&profile.id, open, SNAPSHOT_TIMEOUT))?;
        if frame.bytes.len() > self.max_snapshot_bytes {
            return Err(format!(
                "camera frame of {} bytes exceeds the {} byte snapshot cap",
                frame.bytes.len(),
                self.max_snapshot_bytes
            ));
        }
        let ext = match frame.format {
            CameraFrameFormat::Jpeg => "jpg",
            CameraFrameFormat::H264AnnexB => "h264",
            CameraFrameFormat::Rgba => "rgba",
        };
        ensure_private_dir(&self.snapshot_dir).map_err(|err| err.to_string())?;
        prune_older_than(&self.snapshot_dir, SNAPSHOT_RETENTION);
        let captured_at_unix_ms = system_unix_ms();
        let path = self
            .snapshot_dir
            .join(format!("{}-{}.{ext}", profile.id, unique_stem()));
        write_atomic_private(&path, &frame.bytes).map_err(|err| err.to_string())?;
        let sha256_hex = hex(&Sha256::digest(&frame.bytes));
        let meta = json!({
            "printer_id": profile.id,
            "path": path,
            "sha256": sha256_hex,
            "captured_at": utc_rfc3339(captured_at_unix_ms),
            "format": frame.format,
            "bytes": frame.bytes.len(),
            "width": frame.width,
            "height": frame.height,
        });
        Ok((
            CameraSnapshotRef {
                path,
                sha256_hex,
                captured_at_unix_ms,
                width: frame.width,
                height: frame.height,
            },
            meta,
        ))
    }

    /// The local slicer, or the error telling the user how to point at one.
    pub(crate) fn slicer(&self) -> Result<&Arc<dyn SlicerBackend>, String> {
        self.slicer.as_ref().ok_or_else(|| {
            "no local OrcaSlicer/BambuStudio CLI found (set OWO_PRINT_SLICER_BIN)".to_owned()
        })
    }

    /// Holds the one-slice-at-a-time lock; errors instead of queueing when it is taken.
    pub(crate) fn slice_guard(&self) -> Result<MutexGuard<'_, ()>, String> {
        match self.slice_lock.try_lock() {
            Ok(guard) => Ok(guard),
            Err(TryLockError::WouldBlock) => {
                Err("another slice is already running; retry when it finishes".to_owned())
            }
            Err(TryLockError::Poisoned(_)) => Err("slice lock poisoned".to_owned()),
        }
    }

    /// Slices confined inputs into a new file in `slices/` with the local slicer CLI.
    ///
    /// Errors when no slicer is configured, a list exceeds [`MAX_SLICE_FILES`], any path fails
    /// confinement, a preset fails the strict preset check, the output exists, or another slice
    /// holds the lock (no queueing).
    pub(super) fn slice_model(&self, args: SliceArgs) -> ToolResult {
        let slicer = self.slicer()?;
        if args.input_models.len() > MAX_SLICE_FILES
            || args.settings_files.len() > MAX_SLICE_FILES
            || args.filament_files.len() > MAX_SLICE_FILES
            || args.filament_ids.len() > MAX_SLICE_FILES
        {
            return Err(format!("at most {MAX_SLICE_FILES} items per list"));
        }
        let all = |field, raw: &[String]| -> Result<Vec<PathBuf>, String> {
            raw.iter().map(|r| self.input_file(field, r)).collect()
        };
        let mut request = SliceRequest::new(
            all("input_models", &args.input_models)?,
            self.slice_output(&args.output_path)?,
        );
        if let Some(ref data_dir) = self.fleet.slicer.data_dir {
            request.data_dir = Some(verified_slicer_data_dir(data_dir)?);
        }
        if let Some(raw_bed) = args.bed_type.as_deref() {
            request.bed_type = Some(parse_bed_type(raw_bed)?);
        }
        request.orient = args.orient;
        request.arrange = args.arrange;
        if let Some(ensure_on_bed) = args.ensure_on_bed {
            request.ensure_on_bed = ensure_on_bed;
        }
        if let Some(allow_newer_file) = args.allow_newer_file {
            request.allow_newer_file = allow_newer_file;
        }
        if let Some(plate) = args.plate_target {
            request.plate_target = parse_plate_target(plate)?;
        }
        if !args.filament_ids.is_empty() {
            validate_filament_ids(&args.filament_ids)?;
            request.filament_ids = args.filament_ids;
        }
        if let Some(timeout_secs) = args.timeout {
            request.timeout = Some(parse_slice_timeout(timeout_secs)?);
        }
        // Held until the slice is done; the slicer reads these checked copies.
        let presets = check_presets(
            &all("settings_files", &args.settings_files)?,
            &all("filament_files", &args.filament_files)?,
            slicer.staging_root(),
        )
        .map_err(|err| err.to_string())?;
        request.settings_files.clone_from(&presets.settings_files);
        request.filament_files.clone_from(&presets.filament_files);
        let _one_slice = self.slice_guard()?;
        let output = slicer.slice(&request).map_err(|err| err.to_string())?;
        Ok(json!({
            "output_path": output.output_path,
            "duration_ms": output.duration_ms,
            "slicer_kind": output.slicer_kind,
            "manifest": without_thumbnail_bytes(output.manifest),
        }))
    }

    /// Looks up one async slice/CAD job by `job_id`.
    pub(super) fn get_job(&self, args: &GetJobArgs) -> ToolResult {
        if !is_valid_async_job_id(&args.job_id) {
            return Err(format!("invalid job_id '{}'", args.job_id));
        }
        let record = self
            .jobs
            .get(&args.job_id)
            .ok_or_else(|| format!("unknown or expired job_id '{}'", args.job_id))?;
        to_json(&record)
    }

    /// Runs a `fleet_cmd` action (`list`, `set-default`, `test`) for `control.sock` parity.
    pub(super) fn run_fleet_action(&self, args: &[String]) -> ToolResult {
        let credentials: Arc<dyn CredentialStore> = match &self.credentials {
            Some(creds) => Arc::clone(creds),
            None => Arc::new(UnavailableCredentials),
        };
        let mut no_prompt = || Err("access code prompt not available over Service RPC".to_owned());
        let env = FleetEnv {
            config: self.print_config_path.clone(),
            credentials,
            read_access_code: &mut no_prompt,
        };
        fleet_cmd::run(args, env).map(|text| json!({ "output": text }))
    }

    /// Status of one staged card; errors on a malformed or unknown id.
    pub(super) fn get_approval(&self, args: &ApprovalArgs) -> ToolResult {
        let id = ApprovalId::parse(&args.approval_id).map_err(|err| err.to_string())?;
        let record = self
            .approvals
            .get(&id)
            .map_err(|err| err.to_string())?
            .ok_or_else(|| format!("unknown approval_id '{id}'"))?;
        let (camera_status, needs_check, _, _) = self.effective_camera_state(&record.action);
        Ok(json!({
            "approval_id": record.id,
            "status": record.status,
            "tool": record.action.tool,
            "printer_id": record.action.printer_id,
            "summary": scrub_ipv4(&record.action.summary),
            "danger": record.action.danger,
            "camera_status": camera_status,
            "requires_manual_plate_check": needs_check,
            "telemetry_age_ms": telemetry_age_ms(record.action.current_telemetry.as_ref()),
            "outcome": record.outcome.as_deref().map(scrub_ipv4),
            "staged_at": utc_rfc3339(record.staged_at_unix_ms),
            "expires_at": utc_rfc3339(record.expires_at_unix_ms),
            "expires_at_secs": record.expires_at_unix_ms / 1000,
            "remaining_secs": remaining_ttl_secs(&record, system_unix_ms()),
            "can_agent_self_approve": false,
        }))
    }

    /// Returns a validated base64 JPEG `data:` URL from either a live printer camera or a staged
    /// approval card's bed snapshot. Never returns local file paths, LAN IPs, or secrets.
    pub(super) fn get_camera_frame(&self, args: CameraFrameArgs) -> ToolResult {
        match (args.printer_id.as_deref(), args.approval_id.as_deref()) {
            (Some(_), Some(_)) | (None, None) => {
                Err("provide exactly one of 'printer_id' or 'approval_id'".to_owned())
            }
            (Some(raw_printer), None) => {
                let profile = self.printer(raw_printer)?;
                let backend = Arc::clone(self.backend(profile)?);
                let open = move || async move { backend.start_camera_stream().await };
                let frame = runtime()?
                    .block_on(self.cameras.frame(&profile.id, open, SNAPSHOT_TIMEOUT))
                    .map_err(|err| scrub_ipv4(&err))?;
                if frame.format != CameraFrameFormat::Jpeg {
                    return Err(format!(
                        "camera produced {:?} frames, not JPEG; H2C/H2D/X1 RTSPS needs ffmpeg \
                         (`brew install ffmpeg`)",
                        frame.format
                    ));
                }
                let rpc_cap = self.max_snapshot_bytes.min(MAX_RPC_JPEG_BYTES);
                validate_jpeg_bounded(&frame.bytes, rpc_cap)?;
                let sha256_hex = hex(&Sha256::digest(&frame.bytes));
                let captured_at_unix_ms = system_unix_ms();
                Ok(json!({
                    "printer_id": profile.id,
                    "content_type": "image/jpeg",
                    "data_url": format!("data:image/jpeg;base64,{}", base64(&frame.bytes)),
                    "sha256": sha256_hex,
                    "bytes": frame.bytes.len(),
                    "width": frame.width,
                    "height": frame.height,
                    "captured_at": utc_rfc3339(captured_at_unix_ms),
                }))
            }
            (None, Some(raw_id)) => {
                let id = ApprovalId::parse(raw_id).map_err(|err| err.to_string())?;
                let record = self
                    .approvals
                    .get(&id)
                    .map_err(|err| err.to_string())?
                    .ok_or_else(|| format!("unknown approval_id '{id}'"))?;
                let snap = record
                    .action
                    .camera_snapshot
                    .as_ref()
                    .ok_or_else(|| format!("approval '{id}' has no staged bed snapshot"))?;
                let bytes = self
                    .read_staged_snapshot_jpeg(snap)
                    .map_err(|err| scrub_ipv4(&err))?;
                let rpc_cap = self.max_snapshot_bytes.min(MAX_RPC_JPEG_BYTES);
                validate_jpeg_bounded(&bytes, rpc_cap)?;
                Ok(json!({
                    "approval_id": record.id,
                    "printer_id": record.action.printer_id,
                    "content_type": "image/jpeg",
                    "data_url": format!("data:image/jpeg;base64,{}", base64(&bytes)),
                    "sha256": snap.sha256_hex,
                    "bytes": bytes.len(),
                    "width": snap.width,
                    "height": snap.height,
                    "captured_at": utc_rfc3339(snap.captured_at_unix_ms),
                }))
            }
        }
    }

    /// Builds a `.3mf` plate preview (inline PNG thumbnail `<= 512 KiB`, plate summary, and
    /// filament/nozzle mismatch warnings) for a staged approval card, a `slice_name` inside
    /// `slices/`, or a confined local `.3mf` path.
    pub(super) fn get_plate_preview(&self, args: PlatePreviewArgs) -> ToolResult {
        match (
            args.approval_id.as_deref(),
            args.path.as_deref(),
            args.slice_name.as_deref(),
        ) {
            (Some(raw_id), None, None) => {
                let id = ApprovalId::parse(raw_id).map_err(|err| err.to_string())?;
                let record = self
                    .approvals
                    .get(&id)
                    .map_err(|err| err.to_string())?
                    .ok_or_else(|| format!("unknown approval_id '{id}'"))?;
                let upload = record
                    .action
                    .upload
                    .as_ref()
                    .ok_or_else(|| format!("approval '{id}' has no staged upload"))?;
                if !self.in_upload_dir(upload) {
                    return Err("staged upload is outside the private uploads dir".to_owned());
                }
                let manifest = inspect_3mf(&upload.local_path).map_err(|err| err.to_string())?;
                let plate_index = args.plate_index.or_else(|| {
                    record.action.commands.iter().find_map(|cmd| match cmd {
                        PrinterCommand::StartProjectFile(req) => Some(req.plate_index),
                        _ => None,
                    })
                });
                let telemetry = self
                    .latest_telemetry(&record.action.printer_id)
                    .or(record.action.current_telemetry);
                plate_preview(
                    &upload.target.remote_filename,
                    Some(&upload.sha256_hex),
                    plate_index,
                    &manifest,
                    telemetry.as_ref(),
                )
            }
            (None, Some(raw_path), None) | (None, None, Some(raw_path)) => {
                let path = if args.slice_name.is_some() {
                    self.slice_file("slice_name", raw_path, &[".gcode.3mf", ".3mf"])?
                } else {
                    self.input_file("path", raw_path)?
                };
                let file_name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default()
                    .to_owned();
                let manifest = inspect_3mf(&path).map_err(|err| err.to_string())?;
                let telemetry = match args.printer_id.as_deref() {
                    Some(raw_printer) => {
                        let profile = self.printer(raw_printer)?;
                        self.latest_telemetry(&profile.id)
                    }
                    None => None,
                };
                plate_preview(
                    &file_name,
                    None,
                    args.plate_index,
                    &manifest,
                    telemetry.as_ref(),
                )
            }
            _ => Err("provide exactly one of 'approval_id', 'path', or 'slice_name'".to_owned()),
        }
    }

    /// Lists all staged Micro-Approval Cards for `owo ui print`, redacting `printer.lan_ip` and
    /// `camera.snapshot.path`.
    pub(super) fn list_approvals(&self) -> ToolResult {
        let mut payload = self.approval_cards()?;
        if let Some(cards) = payload.get_mut("approvals").and_then(Value::as_array_mut) {
            for card in cards {
                redact_card_for_ui(card);
            }
        }
        Ok(payload)
    }
}
