// SPDX-License-Identifier: Apache-2.0

//! `owo-printd` Service RPC v1 handler: dispatches the 16 `owo_print_*` tools.
//!
//! Read tools run directly. Physical tools validate their input and then only call
//! [`ApprovalQueue::stage`]; nothing here ever calls `PrinterBackend::send_command` or
//! `upload_3mf` (dispatch after human approval is `PRINT-07`, #3).
//!
//! File arguments are confined: inputs must be regular non-symlink files inside the home
//! root, slice outputs land only in the private `slices/` dir and never overwrite.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant};

use owo_print_core::{
    AmsMapping, AmsSlotRef, ApprovalId, ApprovalQueue, CameraFrameFormat, CameraSnapshotRef,
    DEFAULT_APPROVAL_TTL_SECS, FleetConfig, GcodeFilter, InMemoryApprovalQueue, LightMode,
    MAX_CONFIG_TOML_BYTES, PrinterBackend, PrinterCommand, PrinterId, PrinterModel, PrinterProfile,
    PrinterTelemetry, ProjectFileRequest, SpeedProfile, StagedAction, StagedUpload, TempCaps,
    UploadTarget, system_unix_ms,
};
use owo_print_slicer::{
    MAX_ARCHIVE_FILE_BYTES, SliceRequest, SlicedArchiveManifest, SlicerBackend, inspect_3mf,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::catalog::{self, MAX_PATH_ARG_BYTES, MAX_SLICE_FILES};
use crate::descriptor::SERVICE_NAME;
use crate::ipc::{
    HealthResult, HealthStatus, IpcError, PeerCredentials, PingResult, SERVICE_RPC_VERSION,
    ServiceDescribeResult, ServiceHandler, ToolCallParams, ToolCallResult, ToolContent,
};
use crate::paths::Paths;
use crate::secure_fs::{ensure_private_dir, read_private_file, write_atomic_private};

/// Returned by live tools until `BambuLanBackend` lands.
pub const BACKEND_NOT_CONNECTED: &str = "backend not connected (PRINT-06b #23)";

/// Default cap on one camera snapshot written to disk.
pub const DEFAULT_MAX_SNAPSHOT_BYTES: usize = 2 * 1024 * 1024;

/// Snapshots older than this are pruned before a new one is written.
pub const SNAPSHOT_RETENTION: Duration = Duration::from_secs(600);

const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(10);

const MAX_ARTIFACT_NAME_BYTES: usize = 128;

static UNIQUE: AtomicU64 = AtomicU64::new(0);

type ToolResult = Result<Value, String>;

/// Loads `print.toml` as a [`FleetConfig`]. Missing means no printers; any other failure
/// also yields no printers plus a degraded-health reason.
///
/// The reason is generic on purpose: TOML errors quote source lines, which could echo a
/// secret someone wrongly put in the file.
#[must_use]
pub fn load_fleet(path: &Path) -> (FleetConfig, Option<String>) {
    match read_private_file(path, MAX_CONFIG_TOML_BYTES as u64) {
        Ok(None) => (FleetConfig::default(), None),
        Ok(Some(raw)) => match FleetConfig::from_toml(&raw) {
            Ok(fleet) => (fleet, None),
            Err(_) => (
                FleetConfig::default(),
                Some("print.toml failed FleetConfig validation; no printers loaded".to_owned()),
            ),
        },
        Err(err) => (
            FleetConfig::default(),
            Some(format!("print.toml unreadable ({err}); no printers loaded")),
        ),
    }
}

/// Shared state behind every connection of one `owo-printd` process.
pub struct PrintService {
    pub fleet: FleetConfig,
    /// Set when `print.toml` failed to load; reported by `health` as degraded.
    pub config_error: Option<String>,
    /// Live printer connections. Empty in production until PRINT-06b (#23).
    pub backends: BTreeMap<PrinterId, Arc<dyn PrinterBackend>>,
    pub approvals: Arc<dyn ApprovalQueue>,
    pub slicer: Option<Arc<dyn SlicerBackend>>,
    /// Built from human-managed config only, never from tool arguments.
    pub gcode_filter: GcodeFilter,
    /// Root every input file argument must resolve inside.
    pub home: PathBuf,
    pub snapshot_dir: PathBuf,
    pub slices_dir: PathBuf,
    pub upload_dir: PathBuf,
    pub max_snapshot_bytes: usize,
    slice_lock: Mutex<()>,
    started: Instant,
}

impl PrintService {
    /// Service with no backends, no slicer, a strict G-code filter, and a 180 s approval TTL.
    #[must_use]
    pub fn new(fleet: FleetConfig, paths: &Paths) -> Self {
        Self {
            fleet,
            config_error: None,
            backends: BTreeMap::new(),
            approvals: Arc::new(InMemoryApprovalQueue::new(DEFAULT_APPROVAL_TTL_SECS)),
            slicer: None,
            gcode_filter: GcodeFilter::strict(),
            home: paths.home.clone(),
            snapshot_dir: paths.snapshot_dir(),
            slices_dir: paths.slices_dir(),
            upload_dir: paths.upload_dir(),
            max_snapshot_bytes: DEFAULT_MAX_SNAPSHOT_BYTES,
            slice_lock: Mutex::new(()),
            started: Instant::now(),
        }
    }

    /// Runs one tool; every failure becomes an `isError` result, never an RPC error.
    #[must_use]
    pub fn call(&self, name: &str, arguments: Value) -> ToolCallResult {
        let result = self
            .dispatch(name, arguments)
            .and_then(|value| serde_json::to_string_pretty(&value).map_err(|err| err.to_string()));
        match result {
            Ok(text) => ToolCallResult {
                content: vec![ToolContent::text(text)],
                is_error: false,
            },
            Err(err) => ToolCallResult {
                content: vec![ToolContent::text(err)],
                is_error: true,
            },
        }
    }

    fn dispatch(&self, name: &str, arguments: Value) -> ToolResult {
        match name {
            "owo_print_list_printers" => {
                parse::<NoArgs>(arguments)?;
                Ok(self.list_printers())
            }
            "owo_print_get_status" => {
                let profile = self.printer(&parse::<PrinterArgs>(arguments)?.printer_id)?;
                to_json(&self.telemetry(profile)?)
            }
            "owo_print_get_ams_vortek" => {
                let profile = self.printer(&parse::<PrinterArgs>(arguments)?.printer_id)?;
                let t = self.telemetry(profile)?;
                Ok(json!({
                    "printer_id": profile.id,
                    "active_extruder": t.active_extruder,
                    "ams_units": t.ams_units,
                    "vt_tray": t.vt_tray,
                    "vortek": t.vortek,
                }))
            }
            "owo_print_get_camera_snapshot" => {
                let profile = self.printer(&parse::<PrinterArgs>(arguments)?.printer_id)?;
                Ok(self.capture_snapshot(profile)?.1)
            }
            "owo_print_list_files" => {
                self.printer(&parse::<PrinterArgs>(arguments)?.printer_id)?;
                Err(
                    "owo_print_list_files needs FTPS LIST, not implemented yet (PRINT-06b #23)"
                        .to_owned(),
                )
            }
            "owo_print_slice_model" => self.slice_model(parse(arguments)?),
            "owo_print_inspect_3mf" => {
                let path = self.input_file("path", &parse::<InspectArgs>(arguments)?.path)?;
                let manifest = inspect_3mf(&path).map_err(|err| err.to_string())?;
                to_json(&without_thumbnail_bytes(manifest))
            }
            "owo_print_get_approval" => self.get_approval(&parse::<ApprovalArgs>(arguments)?),
            "owo_print_upload_and_start_print" => self.upload_and_start(parse(arguments)?),
            "owo_print_pause_print" | "owo_print_resume_print" | "owo_print_stop_print" => {
                self.job_control(name, arguments)
            }
            "owo_print_set_temps" => self.set_temps(parse(arguments)?),
            "owo_print_set_chamber_light" => {
                let args: LightArgs = parse(arguments)?;
                let profile = self.printer(&args.printer_id)?;
                let mode = if args.mode == LightArg::On {
                    LightMode::On
                } else {
                    LightMode::Off
                };
                let summary = format!("Turn chamber light {} on {}", mode.as_str(), profile.id);
                let cmd = PrinterCommand::SetLight {
                    node: "chamber_light".to_owned(),
                    mode,
                };
                self.stage(action(name, profile, vec![cmd], summary, false), false)
            }
            "owo_print_set_speed_profile" => {
                let args: SpeedArgs = parse(arguments)?;
                let profile = self.printer(&args.printer_id)?;
                let summary = format!("Set speed profile {:?} on {}", args.profile, profile.id);
                let cmd = PrinterCommand::SetSpeedProfile(args.profile);
                self.stage(action(name, profile, vec![cmd], summary, false), false)
            }
            "owo_print_send_gcode" => {
                let args: GcodeArgs = parse(arguments)?;
                let profile = self.printer(&args.printer_id)?;
                let lines = self
                    .gcode_filter
                    .validate_lines(&args.lines, &TempCaps::for_model(&profile.model))
                    .map_err(|err| err.to_string())?;
                let summary = format!(
                    "Send {} G-code line(s) to {}:\n{}",
                    lines.len(),
                    profile.id,
                    lines.join("\n")
                );
                let commands = lines
                    .into_iter()
                    .map(|gcode| PrinterCommand::SendGcodeLine {
                        gcode,
                        allow_while_running: false,
                    })
                    .collect();
                self.stage(action(name, profile, commands, summary, true), false)
            }
            other => Err(format!("unknown tool: {other}")),
        }
    }

    fn printer(&self, raw_id: &str) -> Result<&PrinterProfile, String> {
        let id = PrinterId::parse(raw_id).map_err(|err| err.to_string())?;
        self.fleet
            .printers
            .iter()
            .find(|p| p.id == id)
            .ok_or_else(|| format!("unknown printer_id '{id}'"))
    }

    fn backend(&self, profile: &PrinterProfile) -> Result<&Arc<dyn PrinterBackend>, String> {
        self.backends
            .get(&profile.id)
            .ok_or_else(|| BACKEND_NOT_CONNECTED.to_owned())
    }

    fn latest_telemetry(&self, id: &PrinterId) -> Option<PrinterTelemetry> {
        self.backends
            .get(id)
            .and_then(|b| b.telemetry_receiver().borrow().clone())
    }

    fn telemetry(&self, profile: &PrinterProfile) -> Result<PrinterTelemetry, String> {
        self.backend(profile)?;
        self.latest_telemetry(&profile.id)
            .ok_or_else(|| format!("no telemetry received yet from '{}'", profile.id))
    }

    fn list_printers(&self) -> Value {
        let printers: Vec<Value> = self
            .fleet
            .printers
            .iter()
            .map(|p| {
                json!({
                    "id": p.id,
                    "name": p.name,
                    "model": p.model,
                    "serial": p.serial,
                    "lan_ip": p.lan_ip,
                    "camera_mode": p.camera_mode,
                    "default": self.fleet.default_printer.as_ref() == Some(&p.id),
                    "backend_connected": self.backends.contains_key(&p.id),
                    "gcode_state": self.latest_telemetry(&p.id).map(|t| t.gcode_state),
                })
            })
            .collect();
        json!({ "printers": printers })
    }

    /// Validates an input file: syntactically safe, a regular non-symlink file, and
    /// canonically inside [`Self::home`]. Returns the canonical path.
    fn input_file(&self, field: &str, raw: &str) -> Result<PathBuf, String> {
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
        if !canonical.starts_with(&home) {
            return Err(format!("{field} must be inside the home directory"));
        }
        Ok(canonical)
    }

    /// Resolves a slice destination: a bare `.gcode.3mf` name or a path directly inside the
    /// private `slices/` dir, which must not exist yet.
    fn slice_output(&self, raw: &str) -> Result<PathBuf, String> {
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

    /// Writes one bounded camera frame atomically as `0600` in the `0700` snapshot dir,
    /// pruning snapshots older than [`SNAPSHOT_RETENTION`] first.
    fn capture_snapshot(
        &self,
        profile: &PrinterProfile,
    ) -> Result<(CameraSnapshotRef, Value), String> {
        let backend = Arc::clone(self.backend(profile)?);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| format!("camera runtime: {err}"))?;
        let frame = runtime.block_on(async move {
            let mut stream = backend
                .start_camera_stream()
                .await
                .map_err(|err| err.to_string())?;
            match tokio::time::timeout(SNAPSHOT_TIMEOUT, stream.recv()).await {
                Ok(Some(frame)) => frame.map_err(|err| err.to_string()),
                Ok(None) => Err("camera stream closed before the first frame".to_owned()),
                Err(_) => Err("timed out waiting for a camera frame".to_owned()),
            }
        })?;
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
            },
            meta,
        ))
    }

    fn slice_model(&self, args: SliceArgs) -> ToolResult {
        let slicer = self.slicer.as_ref().ok_or_else(|| {
            "no local OrcaSlicer/BambuStudio CLI found (set OWO_PRINT_SLICER_BIN)".to_owned()
        })?;
        if args.input_models.len() > MAX_SLICE_FILES
            || args.settings_files.len() > MAX_SLICE_FILES
            || args.filament_files.len() > MAX_SLICE_FILES
        {
            return Err(format!("at most {MAX_SLICE_FILES} files per list"));
        }
        let all = |field, raw: &[String]| -> Result<Vec<PathBuf>, String> {
            raw.iter().map(|r| self.input_file(field, r)).collect()
        };
        let mut request = SliceRequest::new(
            all("input_models", &args.input_models)?,
            self.slice_output(&args.output_path)?,
        );
        request.settings_files = all("settings_files", &args.settings_files)?;
        request.filament_files = all("filament_files", &args.filament_files)?;
        let _one_slice = match self.slice_lock.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::WouldBlock) => {
                return Err("another slice is already running; retry when it finishes".to_owned());
            }
            Err(TryLockError::Poisoned(_)) => return Err("slice lock poisoned".to_owned()),
        };
        // shortcut: the slicer's final rename could replace a file raced into our private
        // 0700 slices dir by the same user; only owo-printd writes there.
        let output = slicer.slice(&request).map_err(|err| err.to_string())?;
        Ok(json!({
            "output_path": output.output_path,
            "duration_ms": output.duration_ms,
            "slicer_kind": output.slicer_kind,
            "manifest": without_thumbnail_bytes(output.manifest),
        }))
    }

    fn get_approval(&self, args: &ApprovalArgs) -> ToolResult {
        let id = ApprovalId::parse(&args.approval_id).map_err(|err| err.to_string())?;
        let record = self
            .approvals
            .get(&id)
            .map_err(|err| err.to_string())?
            .ok_or_else(|| format!("unknown approval_id '{id}'"))?;
        Ok(json!({
            "approval_id": record.id,
            "status": record.status,
            "tool": record.action.tool,
            "printer_id": record.action.printer_id,
            "summary": record.action.summary,
            "danger": record.action.danger,
            "staged_at": utc_rfc3339(record.staged_at_unix_ms),
            "expires_at": utc_rfc3339(record.expires_at_unix_ms),
            "can_agent_self_approve": false,
        }))
    }

    fn upload_and_start(&self, args: StartArgs) -> ToolResult {
        let profile = self.printer(&args.printer_id)?;
        let source = self.input_file("file_path", &args.file_path)?;
        let file_name = source
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        artifact_name("file_path", &file_name)?;

        let staged = self.copy_for_upload(&source, &file_name)?;
        let validated = self.validate_upload(profile, &staged.local_path, &file_name, args);
        let (request, summary) = match validated {
            Ok(ok) => ok,
            Err(err) => {
                if let Err(rm) = fs::remove_file(&staged.local_path) {
                    eprintln!("owo-printd: could not remove rejected upload copy: {rm}");
                }
                return Err(err);
            }
        };
        let mut staged_action = action(
            "owo_print_upload_and_start_print",
            profile,
            vec![PrinterCommand::StartProjectFile(request)],
            summary,
            false,
        );
        staged_action.upload = Some(staged);
        self.stage(staged_action, true)
    }

    /// Copies `source` through one `O_NOFOLLOW` fd into a fresh `0600` file in the `0700`
    /// upload dir, hashing as it goes, so later edits to `source` cannot change what prints.
    fn copy_for_upload(&self, source: &Path, file_name: &str) -> Result<StagedUpload, String> {
        ensure_private_dir(&self.upload_dir).map_err(|err| err.to_string())?;
        let dest = self
            .upload_dir
            .join(format!("{}-{file_name}", unique_stem()));
        let copied = copy_hashed(source, &dest, MAX_ARCHIVE_FILE_BYTES);
        let (sha256_hex, size_bytes) = match copied {
            Ok(done) => done,
            Err(err) => {
                if let Err(rm) = fs::remove_file(&dest)
                    && rm.kind() != io::ErrorKind::NotFound
                {
                    eprintln!("owo-printd: could not remove partial upload copy: {rm}");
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
        })
    }

    /// Validates the staged copy (archive, plate, heater targets, AMS mapping).
    fn validate_upload(
        &self,
        profile: &PrinterProfile,
        staged: &Path,
        original: &str,
        args: StartArgs,
    ) -> Result<(ProjectFileRequest, String), String> {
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
        Ok((request, summary))
    }

    fn set_temps(&self, args: TempArgs) -> ToolResult {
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
        self.stage(
            action("owo_print_set_temps", profile, commands, summary, false),
            false,
        )
    }

    fn job_control(&self, tool: &str, arguments: Value) -> ToolResult {
        let (cmd, verb, danger, snapshot) = match tool {
            "owo_print_pause_print" => (PrinterCommand::Pause, "Pause", false, false),
            "owo_print_resume_print" => (PrinterCommand::Resume, "Resume", false, true),
            "owo_print_stop_print" => (PrinterCommand::Stop, "Stop (abort)", true, false),
            other => return Err(format!("unknown tool: {other}")),
        };
        let profile = self.printer(&parse::<PrinterArgs>(arguments)?.printer_id)?;
        let summary = format!("{verb} the active print on {}", profile.id);
        self.stage(action(tool, profile, vec![cmd], summary, danger), snapshot)
    }

    /// Adds the card context (optional bed snapshot, current telemetry) and stages `action`.
    fn stage(&self, mut action: StagedAction, with_snapshot: bool) -> ToolResult {
        if with_snapshot && self.backends.contains_key(&action.printer_id) {
            let profile = self.printer(action.printer_id.as_str())?;
            match self.capture_snapshot(profile) {
                Ok((snapshot, _)) => action.camera_snapshot = Some(snapshot),
                // The card UI also shows the live feed, so a missing still must not block staging.
                Err(err) => eprintln!(
                    "owo-printd: card snapshot skipped for {}: {err}",
                    action.printer_id
                ),
            }
        }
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
            "expires_at": utc_rfc3339(record.expires_at_unix_ms),
        }))
    }
}

/// A card for `profile` with no upload, snapshot, or telemetry yet.
fn action(
    tool: &str,
    profile: &PrinterProfile,
    commands: Vec<PrinterCommand>,
    summary: String,
    danger: bool,
) -> StagedAction {
    StagedAction {
        tool: tool.to_owned(),
        printer_id: profile.id.clone(),
        commands,
        upload: None,
        summary,
        danger,
        camera_snapshot: None,
        current_telemetry: None,
    }
}

/// Requires a `.gcode.3mf` name of `[A-Za-z0-9._-]`, not hidden, at most 128 bytes.
fn artifact_name(field: &str, name: &str) -> Result<(), String> {
    let ok = name.len() <= MAX_ARTIFACT_NAME_BYTES
        && name.len() > ".gcode.3mf".len()
        && name.ends_with(".gcode.3mf")
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "{field} must name a .gcode.3mf file using only [A-Za-z0-9._-] (max {MAX_ARTIFACT_NAME_BYTES} bytes)"
        ))
    }
}

/// Collision-free file stem within this process: `<unix ms>-<pid>-<counter>`.
fn unique_stem() -> String {
    format!(
        "{}-{}-{}",
        system_unix_ms(),
        std::process::id(),
        UNIQUE.fetch_add(1, Ordering::SeqCst)
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Copies at most `max_bytes` from `source` (`O_NOFOLLOW`) into a new `0600` `dest`,
/// returning `(sha256 hex, size)`.
fn copy_hashed(source: &Path, dest: &Path, max_bytes: u64) -> io::Result<(String, u64)> {
    let src = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(source)?;
    if !src.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dest)?;
    let mut reader = src.take(max_bytes + 1);
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = buf.get(..n).unwrap_or_default();
        hasher.update(chunk);
        out.write_all(chunk)?;
        size += n as u64;
    }
    if size > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file too large",
        ));
    }
    out.sync_all()?;
    Ok((hex(&hasher.finalize()), size))
}

/// Deletes regular files in `dir` last modified more than `age` ago; failures are logged.
fn prune_older_than(dir: &Path, age: Duration) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) => {
            eprintln!(
                "owo-printd: could not list {} for pruning: {err}",
                dir.display()
            );
            return;
        }
    };
    for entry in entries.flatten() {
        let stale = entry.metadata().ok().is_some_and(|m| {
            m.is_file() && m.modified().ok().and_then(|t| t.elapsed().ok()) > Some(age)
        });
        if stale && let Err(err) = fs::remove_file(entry.path()) {
            eprintln!(
                "owo-printd: could not prune {}: {err}",
                entry.path().display()
            );
        }
    }
}

impl ServiceHandler for PrintService {
    fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, IpcError> {
        Ok(PingResult {
            ok: true,
            service: SERVICE_NAME.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            pid: std::process::id(),
        })
    }

    fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, IpcError> {
        Ok(HealthResult {
            status: if self.config_error.is_some() {
                HealthStatus::Degraded
            } else {
                HealthStatus::Ok
            },
            service: SERVICE_NAME.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            uptime_secs: self.started.elapsed().as_secs(),
            details: json!({
                "printers": self.fleet.printers.len(),
                "backends_connected": self.backends.len(),
                "slicer_available": self.slicer.is_some(),
                "config_error": self.config_error,
            }),
        })
    }

    fn describe(&self, _peer: &PeerCredentials) -> Result<ServiceDescribeResult, IpcError> {
        Ok(ServiceDescribeResult {
            service: SERVICE_NAME.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol_version: SERVICE_RPC_VERSION,
            tools: catalog::tools(),
        })
    }

    fn call_tool(
        &self,
        _peer: &PeerCredentials,
        params: ToolCallParams,
    ) -> Result<ToolCallResult, IpcError> {
        Ok(self.call(&params.name, params.arguments))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoArgs {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrinterArgs {
    printer_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InspectArgs {
    path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalArgs {
    approval_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SliceArgs {
    input_models: Vec<String>,
    output_path: String,
    #[serde(default)]
    settings_files: Vec<String>,
    #[serde(default)]
    filament_files: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SlotArg {
    ams_id: u8,
    slot_id: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartArgs {
    printer_id: String,
    file_path: String,
    plate_index: Option<u32>,
    use_ams: Option<bool>,
    ams_mapping: Option<Vec<SlotArg>>,
    bed_leveling: Option<bool>,
    timelapse: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TempArgs {
    printer_id: String,
    nozzle_c: Option<f64>,
    nozzle_index: Option<u8>,
    bed_c: Option<f64>,
    chamber_c: Option<f64>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum LightArg {
    On,
    Off,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LightArgs {
    printer_id: String,
    mode: LightArg,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpeedArgs {
    printer_id: String,
    profile: SpeedProfile,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GcodeArgs {
    printer_id: String,
    lines: Vec<String>,
}

fn parse<T: DeserializeOwned>(arguments: Value) -> Result<T, String> {
    let arguments = if arguments.is_null() {
        json!({})
    } else {
        arguments
    };
    serde_json::from_value(arguments).map_err(|err| format!("invalid arguments: {err}"))
}

fn to_json<T: serde::Serialize>(value: &T) -> ToolResult {
    serde_json::to_value(value).map_err(|err| err.to_string())
}

/// Validates an untrusted local path argument: absolute, bounded, no `..`, no control bytes.
fn local_path(field: &str, raw: &str) -> Result<PathBuf, String> {
    let path = Path::new(raw);
    if raw.is_empty()
        || raw.len() > MAX_PATH_ARG_BYTES
        || raw.bytes().any(|b| b < 0x20 || b == 0x7F)
        || !path.is_absolute()
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "{field} must be an absolute path (max {MAX_PATH_ARG_BYTES} bytes) without '..' or control characters"
        ));
    }
    Ok(path.to_path_buf())
}

/// Keeps thumbnail metadata but drops PNG bytes so responses stay under the 1 MiB frame cap.
fn without_thumbnail_bytes(mut manifest: SlicedArchiveManifest) -> SlicedArchiveManifest {
    for thumb in manifest
        .plates
        .iter_mut()
        .filter_map(|p| p.thumbnail.as_mut())
    {
        thumb.png_bytes = Vec::new();
    }
    manifest
}

/// Formats Unix milliseconds as `YYYY-MM-DDTHH:MM:SS.mmmZ` (Hinnant's civil-from-days).
#[must_use]
pub fn utc_rfc3339(unix_ms: u64) -> String {
    let secs = unix_ms / 1000;
    let rem = secs % 86_400;
    let z = i64::try_from(secs / 86_400).unwrap_or(0) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        unix_ms % 1000
    )
}

#[cfg(test)]
mod tests {
    use super::utc_rfc3339;

    #[test]
    fn utc_rfc3339_matches_known_instants() {
        assert_eq!(utc_rfc3339(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(utc_rfc3339(951_782_400_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(utc_rfc3339(1_798_761_599_999), "2026-12-31T23:59:59.999Z");
    }
}
