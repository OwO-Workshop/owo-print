// SPDX-License-Identifier: Apache-2.0

//! Shared fixtures: short private temp dirs under Cargo's target tmp, a recording sim
//! printer backend, and a fleet with one H2C.

#![allow(dead_code)]

use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use owo_print_core::{
    CameraFrame, CameraFrameFormat, CameraFrameStream, FleetConfig, PrintError, PrinterBackend,
    PrinterCommand, PrinterTelemetry, ProgressCallback, UploadTarget, UploadedProjectFile,
};
use tokio::sync::{mpsc, watch};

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
default_printer = "h2c-desk"

[[printers]]
id = "h2c-desk"
name = "Desk H2C"
serial = "0948AB123456789"
model = "h2c"
lan_ip = "192.168.1.50"

[[printers]]
id = "p1s-shelf"
name = "Shelf P1S"
serial = "01P00A123456789"
model = "p1s"
lan_ip = "10.0.0.20"
"#;

/// Parses [`FLEET_TOML`].
pub fn fleet() -> Result<FleetConfig, PrintError> {
    FleetConfig::from_toml(FLEET_TOML)
}

/// Sim backend that records every mutating call so tests can prove none happened.
pub struct SimBackend {
    /// Telemetry the service reads; tests can push updates through it.
    pub telemetry: watch::Sender<Option<PrinterTelemetry>>,
    /// Every command sent, in order.
    pub commands: Mutex<Vec<PrinterCommand>>,
    /// Count of upload attempts; each one fails.
    pub uploads: AtomicUsize,
    /// JPEG bytes served as the single camera frame.
    pub frame: Vec<u8>,
}

impl SimBackend {
    /// Backend seeded with `telemetry` that serves `frame` as its camera still.
    pub fn new(telemetry: Option<PrinterTelemetry>, frame: Vec<u8>) -> Self {
        let (tx, _rx) = watch::channel(telemetry);
        Self {
            telemetry: tx,
            commands: Mutex::new(Vec::new()),
            uploads: AtomicUsize::new(0),
            frame,
        }
    }

    /// Commands plus uploads seen so far; `usize::MAX` if the command lock is poisoned, so a
    /// "no mutation" assert fails loudly.
    pub fn mutations(&self) -> usize {
        self.commands.lock().map_or(usize::MAX, |c| c.len()) + self.uploads.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl PrinterBackend for SimBackend {
    async fn connect(&self) -> Result<(), PrintError> {
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), PrintError> {
        Ok(())
    }

    fn telemetry_receiver(&self) -> watch::Receiver<Option<PrinterTelemetry>> {
        self.telemetry.subscribe()
    }

    async fn send_command(&self, cmd: PrinterCommand) -> Result<(), PrintError> {
        self.commands
            .lock()
            .map_err(|_| PrintError::ProtocolError("poisoned".to_owned()))?
            .push(cmd);
        Ok(())
    }

    async fn upload_3mf(
        &self,
        _local_path: &Path,
        _target: UploadTarget,
        _on_progress: ProgressCallback,
    ) -> Result<UploadedProjectFile, PrintError> {
        self.uploads.fetch_add(1, Ordering::SeqCst);
        Err(PrintError::ProtocolError("sim upload".to_owned()))
    }

    async fn start_camera_stream(&self) -> Result<CameraFrameStream, PrintError> {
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
