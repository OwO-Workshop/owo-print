// SPDX-License-Identifier: Apache-2.0

//! Shared fixtures: short private temp dirs under Cargo's target tmp, a recording sim
//! printer backend, a two-printer fleet, and a minimal sliced archive.

#![allow(dead_code)]

use std::fs::{self, DirBuilder};
use std::io::{self, Cursor, Read, Seek, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use owo_print_cli::paths::Paths;
use owo_print_cli::service::PrintService;
use owo_print_core::{
    CameraFrame, CameraFrameFormat, CameraFrameStream, FleetConfig, GcodeState, NozzleState,
    PrintError, PrinterBackend, PrinterCommand, PrinterId, PrinterTelemetry, ProgressCallback,
    UploadTarget, UploadedProjectFile,
};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, watch};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

/// Fallible helper return type, so failures propagate with `?`.
pub type BoxResult<T> = Result<T, Box<dyn std::error::Error>>;

/// Test return type, so failures propagate with `?` instead of panicking.
pub type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Per-process counter that keeps parallel tests' dirs distinct.
static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

/// `0700` scratch dir kept short so socket paths fit macOS's 103-byte `sun_path`.
pub struct TestDir(PathBuf);

impl TestDir {
    /// Creates a fresh `0700` dir, wiping any leftover from a reused pid.
    pub fn new() -> io::Result<Self> {
        let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let path =
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("p6-{}-{n}", std::process::id()));
        if path.exists() {
            fs::remove_dir_all(&path)?;
        }
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path)?;
        Ok(Self(path))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        // Best effort: a leftover dir under target/tmp is harmless and Drop cannot report.
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Two-printer fleet: H2C `h2c-desk` (default) and P1S `p1s-shelf`, for per-model caps.
pub const FLEET_TOML: &str = r#"
schema_version = 1
default_printer = "h2c-desk"

[printers.h2c-desk]
label = "Desk H2C"
serial = "0948AB123456789"
model = "bambu-h2c"
backend = "bambu-lan"
lan_ip = "192.168.1.50"

[printers.p1s-shelf]
label = "Shelf P1S"
serial = "01P00A123456789"
model = "bambu-p1s"
backend = "bambu-lan"
lan_ip = "10.0.0.20"
"#;

/// Parses [`FLEET_TOML`] with default-open safety settings (`allow` mode).
pub fn fleet() -> Result<FleetConfig, PrintError> {
    FleetConfig::from_toml(FLEET_TOML)
}

/// Parses [`FLEET_TOML`] with opt-in `prompt-user` approvals and live bed frame enabled.
pub fn prompt_user_fleet() -> Result<FleetConfig, PrintError> {
    let mut cfg = fleet()?;
    cfg.safety.require_approval_for_physical_actions = true;
    cfg.safety.require_live_bed_frame = true;
    Ok(cfg)
}

/// Sim backend that records every mutating call so tests can prove none happened.
pub struct SimBackend {
    /// Telemetry the service reads; tests can push updates through it.
    pub telemetry: watch::Sender<Option<PrinterTelemetry>>,
    /// Every command sent, in order.
    pub commands: Mutex<Vec<PrinterCommand>>,
    /// Count of upload attempts.
    pub uploads: AtomicUsize,
    /// Plate each upload was validated for, in order.
    pub upload_plates: Mutex<Vec<u32>>,
    /// JPEG bytes served as the single camera frame; empty means the camera is offline.
    pub frame: Vec<u8>,
    /// Report a wrong digest for the uploaded bytes, as if the file changed mid-transfer.
    pub corrupt_upload: AtomicBool,
    /// Names returned by `list_files`.
    pub files: Vec<String>,
    /// `connect` calls seen.
    pub connects: AtomicUsize,
    /// `disconnect` calls seen.
    pub disconnects: AtomicUsize,
    /// Restamp the current telemetry on `PushAll`, like a live printer's reply; else stay
    /// silent. Unset telemetry stays unset either way.
    pub answers_pushall: AtomicBool,
    /// Keep `upload_3mf` in flight (after counting it) until cleared, as a slow FTPS upload.
    pub hold_upload: AtomicBool,
    /// Runs once on the next `connect`, after approval's re-hash and before the upload.
    pub on_connect: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl SimBackend {
    /// Backend seeded with `telemetry` that serves `frame` as its camera still.
    pub fn new(telemetry: Option<PrinterTelemetry>, frame: Vec<u8>) -> Self {
        let (tx, _rx) = watch::channel(telemetry);
        Self {
            telemetry: tx,
            commands: Mutex::new(Vec::new()),
            uploads: AtomicUsize::new(0),
            upload_plates: Mutex::new(Vec::new()),
            frame,
            corrupt_upload: AtomicBool::new(false),
            files: vec!["benchy.gcode.3mf".to_owned()],
            connects: AtomicUsize::new(0),
            disconnects: AtomicUsize::new(0),
            answers_pushall: AtomicBool::new(false),
            hold_upload: AtomicBool::new(false),
            on_connect: Mutex::new(None),
        }
    }

    /// Commands other than the read-only `PushAll`, plus uploads, seen so far; `usize::MAX` if
    /// the command lock is poisoned, so a "no mutation" assert fails loudly.
    pub fn mutations(&self) -> usize {
        self.commands.lock().map_or(usize::MAX, |c| {
            c.iter().filter(|c| **c != PrinterCommand::PushAll).count()
        }) + self.uploads.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl PrinterBackend for SimBackend {
    async fn connect(&self) -> Result<(), PrintError> {
        self.connects.fetch_add(1, Ordering::SeqCst);
        let hook = self
            .on_connect
            .lock()
            .map_err(|_| PrintError::ProtocolError("poisoned".to_owned()))?
            .take();
        if let Some(hook) = hook {
            hook();
        }
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), PrintError> {
        self.disconnects.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn list_files(&self) -> Result<Vec<String>, PrintError> {
        Ok(self.files.clone())
    }

    fn telemetry_receiver(&self) -> watch::Receiver<Option<PrinterTelemetry>> {
        self.telemetry.subscribe()
    }

    async fn send_command(&self, cmd: PrinterCommand) -> Result<(), PrintError> {
        if cmd == PrinterCommand::PushAll && self.answers_pushall.load(Ordering::SeqCst) {
            self.telemetry.send_modify(|t| {
                if let Some(t) = t {
                    t.stamp_received();
                }
            });
        }
        self.commands
            .lock()
            .map_err(|_| PrintError::ProtocolError("poisoned".to_owned()))?
            .push(cmd);
        Ok(())
    }

    async fn upload_3mf(
        &self,
        mut file: fs::File,
        target: UploadTarget,
        plate_index: u32,
        _on_progress: ProgressCallback,
    ) -> Result<UploadedProjectFile, PrintError> {
        self.uploads.fetch_add(1, Ordering::SeqCst);
        self.upload_plates
            .lock()
            .map_err(|_| PrintError::ProtocolError("poisoned".to_owned()))?
            .push(plate_index);
        while self.hold_upload.load(Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        // Like the real backends: the whole file, from byte 0.
        let mut bytes = Vec::new();
        file.rewind()?;
        file.read_to_end(&mut bytes)?;
        let sha256_hex = if self.corrupt_upload.load(Ordering::SeqCst) {
            "f".repeat(64)
        } else {
            Sha256::digest(&bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        Ok(UploadedProjectFile {
            remote_path: target.remote_filename.clone(),
            project_url: format!("ftp://{}", target.remote_filename),
            bytes_written: bytes.len() as u64,
            sha256_hex,
        })
    }

    async fn start_camera_stream(&self) -> Result<CameraFrameStream, PrintError> {
        if self.frame.is_empty() {
            return Err(PrintError::ProtocolError("camera offline".to_owned()));
        }
        let (tx, rx) = mpsc::channel(1);
        tx.send(Ok(CameraFrame {
            format: CameraFrameFormat::Jpeg,
            bytes: self.frame.clone(),
            timestamp_ms: 1,
            width: Some(1920),
            height: Some(1080),
        }))
        .await
        .map_err(|_| PrintError::ProtocolError("camera channel closed".to_owned()))?;
        Ok(rx)
    }
}

/// Running print on one hardened-steel nozzle at 215/220 C, bed at 55 C.
pub fn h2c_telemetry() -> PrinterTelemetry {
    let mut telemetry = PrinterTelemetry {
        gcode_state: GcodeState::Running,
        bed_temp_c: Some(55.0),
        nozzles: vec![NozzleState {
            index: 0,
            temp_c: 215.0,
            target_temp_c: 220.0,
            nozzle_type: "hardened_steel".to_owned(),
            nozzle_diameter_mm: 0.4,
            is_active: true,
        }],
        ..PrinterTelemetry::default()
    };
    telemetry.stamp_received();
    telemetry
}

/// Service over [`prompt_user_fleet`] (opt-in Micro-Approval Cards) with a [`SimBackend`]
/// on `h2c-desk` serving a minimal JPEG.
///
/// `p1s-shelf` gets no backend.
pub fn service_with_sim(dir: &TestDir) -> BoxResult<(PrintService, Arc<SimBackend>)> {
    let mut service = PrintService::new(prompt_user_fleet()?, &Paths::rooted_at(dir.path()));
    let sim = Arc::new(SimBackend::new(
        Some(h2c_telemetry()),
        vec![0xFF, 0xD8, 0xFF, 0xD9],
    ));
    service
        .backends
        .insert(PrinterId::parse("h2c-desk")?, sim.clone());
    Ok((service, sim))
}

/// Service over default-open [`fleet`] (`allow` mode) with a [`SimBackend`] on `h2c-desk`.
pub fn service_with_sim_open(dir: &TestDir) -> BoxResult<(PrintService, Arc<SimBackend>)> {
    let mut service = PrintService::new(fleet()?, &Paths::rooted_at(dir.path()));
    let sim = Arc::new(SimBackend::new(
        Some(h2c_telemetry()),
        vec![0xFF, 0xD8, 0xFF, 0xD9],
    ));
    service
        .backends
        .insert(PrinterId::parse("h2c-desk")?, sim.clone());
    Ok((service, sim))
}

/// Writes `bytes` to `path`, creating parent dirs, and returns the path.
pub fn write_file(path: &Path, bytes: &[u8]) -> BoxResult<PathBuf> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes)?;
    Ok(path.to_path_buf())
}

/// Smallest archive `inspect_3mf` accepts: one plate with heater targets in its header.
pub fn sliced_archive(nozzle_c: u32) -> BoxResult<Vec<u8>> {
    sliced_archive_for_plate(1, nozzle_c)
}

/// [`sliced_archive`] whose only plate is `plate`.
pub fn sliced_archive_for_plate(plate: u32, nozzle_c: u32) -> BoxResult<Vec<u8>> {
    let slice_info = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<config><plate><metadata key="index" value="{plate}"/></plate></config>"#
    );
    let gcode = format!(
        "; HEADER_BLOCK_START\n; nozzle_temperature = {nozzle_c}\n; bed_temperature = 60\nG28\n"
    );
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut cursor);
        zip.start_file("Metadata/slice_info.config", SimpleFileOptions::default())?;
        zip.write_all(slice_info.as_bytes())?;
        zip.start_file(
            format!("Metadata/plate_{plate}.gcode"),
            SimpleFileOptions::default(),
        )?;
        zip.write_all(gcode.as_bytes())?;
        zip.finish()?;
    }
    Ok(cursor.into_inner())
}

/// Calls one of the `owo_print_queue_*` tools on `service` using shorthand test args
/// (`add`, `list`, `reorder`, `remove`, `start`, `confirm-clear`).
pub fn call_queue(service: &PrintService, args: &[&str]) -> Result<serde_json::Value, String> {
    let (cmd, rest) = args
        .split_first()
        .ok_or_else(|| "missing queue command".to_owned())?;
    let mut positional = Vec::new();
    let mut fields = serde_json::Map::new();
    let mut it = rest.iter();
    while let Some(arg) = it.next() {
        let key = match *arg {
            "--printer" => "printer_id",
            "--title" => "title",
            "--position" => "position",
            other if other.starts_with("--") => return Err(format!("unknown flag {other}")),
            _ => {
                positional.push(*arg);
                continue;
            }
        };
        let value = it.next().ok_or_else(|| format!("{arg} needs a value"))?;
        let value = match key {
            "position" => serde_json::json!(
                value
                    .parse::<u64>()
                    .map_err(|_| "--position must be a number")?
            ),
            _ => serde_json::json!(value),
        };
        fields.insert(key.to_owned(), value);
    }
    let tool = match (*cmd, positional.as_slice()) {
        ("add", [file]) => {
            let absolute = std::path::absolute(file).map_err(|err| format!("{file}: {err}"))?;
            fields.insert("file_path".to_owned(), serde_json::json!(absolute));
            "owo_print_queue_add"
        }
        ("list", []) => "owo_print_queue_list",
        ("reorder", [id]) => {
            fields.insert("job_id".to_owned(), serde_json::json!(id));
            "owo_print_queue_reorder"
        }
        ("remove", [id]) => {
            fields.insert("job_id".to_owned(), serde_json::json!(id));
            "owo_print_queue_remove"
        }
        ("start", []) => "owo_print_queue_start_next",
        ("confirm-clear", []) => owo_print_cli::queue_tools::PLATE_CLEAR_TOOL,
        _ => return Err(format!("unsupported queue test command: {args:?}")),
    };
    owo_print_cli::queue_tools::tool_result(service.call(tool, serde_json::Value::Object(fields)))
}
