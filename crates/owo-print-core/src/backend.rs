// SPDX-License-Identifier: Apache-2.0

//! Async `PrinterBackend` trait boundary for LAN-only 3D printer protocol adapters.

use std::path::Path;

use async_trait::async_trait;
use tokio::sync::{mpsc, watch};

use crate::domain::{
    CameraFrame, PrinterCommand, PrinterTelemetry, UploadTarget, UploadedProjectFile,
};
use crate::error::PrintError;

/// Thread-safe byte-progress callback `(bytes_sent, total_bytes)` for 3MF uploads.
pub type ProgressCallback = Box<dyn Fn(u64, u64) + Send + Sync>;

/// Bounded async channel delivering local bed camera frames.
pub type CameraFrameStream = mpsc::Receiver<Result<CameraFrame, PrintError>>;

/// Protocol-agnostic async interface to a local LAN 3D printer.
#[async_trait]
pub trait PrinterBackend: Send + Sync {
    /// Establishes the local LAN connection (after passing `LanGuard`).
    async fn connect(&self) -> Result<(), PrintError>;

    /// Cleanly tears down the local LAN connection.
    async fn disconnect(&self) -> Result<(), PrintError>;

    /// Returns a watch receiver yielding the latest normalized telemetry snapshot.
    fn telemetry_receiver(&self) -> watch::Receiver<Option<PrinterTelemetry>>;

    /// Dispatches a typed command to the printer.
    async fn send_command(&self, cmd: PrinterCommand) -> Result<(), PrintError>;

    /// Uploads a local `.gcode.3mf` file to the printer with byte progress reporting.
    async fn upload_3mf(
        &self,
        local_path: &Path,
        target: UploadTarget,
        on_progress: ProgressCallback,
    ) -> Result<UploadedProjectFile, PrintError>;

    /// Starts streaming local camera frames over a bounded channel.
    async fn start_camera_stream(&self) -> Result<CameraFrameStream, PrintError>;

    /// Names of printable `.3mf` / `.gcode.3mf` files on printer storage, sorted.
    ///
    /// Defaults to an error so backends without file storage need not implement it.
    async fn list_files(&self) -> Result<Vec<String>, PrintError> {
        Err(PrintError::ProtocolError(
            "this printer backend cannot list files".to_owned(),
        ))
    }
}

/// Placeholder for `backend = "klipper-moonraker"` profiles: the kind parses, but there is no
/// Moonraker client yet (#57). Every call fails closed with [`PrintError::NotImplemented`] and
/// telemetry stays `None`, so the printer never looks connected. `disconnect` alone succeeds,
/// as there is nothing to close.
#[derive(Debug)]
pub struct KlipperMoonrakerStub {
    /// Never sent on; held so receivers see an open, empty channel.
    telemetry: watch::Sender<Option<PrinterTelemetry>>,
}

impl KlipperMoonrakerStub {
    /// The stub; opens nothing and holds no credentials.
    #[must_use]
    pub fn new() -> Self {
        Self {
            telemetry: watch::channel(None).0,
        }
    }
}

impl Default for KlipperMoonrakerStub {
    fn default() -> Self {
        Self::new()
    }
}

/// The one error every stub call returns.
fn klipper_not_implemented() -> PrintError {
    PrintError::NotImplemented(
        "klipper-moonraker printer backend is not implemented yet (OwO-Workshop/owo-print#57)"
            .to_owned(),
    )
}

#[async_trait]
impl PrinterBackend for KlipperMoonrakerStub {
    /// Always fails with `NotImplemented`; no socket is opened.
    async fn connect(&self) -> Result<(), PrintError> {
        Err(klipper_not_implemented())
    }

    /// Nothing is ever open, so there is nothing to tear down.
    async fn disconnect(&self) -> Result<(), PrintError> {
        Ok(())
    }

    /// An open channel that never yields a snapshot, so the printer never looks connected.
    fn telemetry_receiver(&self) -> watch::Receiver<Option<PrinterTelemetry>> {
        self.telemetry.subscribe()
    }

    async fn send_command(&self, _cmd: PrinterCommand) -> Result<(), PrintError> {
        Err(klipper_not_implemented())
    }

    async fn upload_3mf(
        &self,
        _local_path: &Path,
        _target: UploadTarget,
        _on_progress: ProgressCallback,
    ) -> Result<UploadedProjectFile, PrintError> {
        Err(klipper_not_implemented())
    }

    async fn start_camera_stream(&self) -> Result<CameraFrameStream, PrintError> {
        Err(klipper_not_implemented())
    }

    async fn list_files(&self) -> Result<Vec<String>, PrintError> {
        Err(klipper_not_implemented())
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::domain::{CameraFrameFormat, GcodeState, LightMode, SpeedProfile};

    struct SimPrinterBackend {
        connected: AtomicBool,
        telemetry_tx: watch::Sender<Option<PrinterTelemetry>>,
        commands: Mutex<Vec<PrinterCommand>>,
    }

    impl SimPrinterBackend {
        fn new() -> Self {
            let (telemetry_tx, _rx) = watch::channel(None);
            Self {
                connected: AtomicBool::new(false),
                telemetry_tx,
                commands: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl PrinterBackend for SimPrinterBackend {
        async fn connect(&self) -> Result<(), PrintError> {
            self.connected.store(true, Ordering::SeqCst);
            let mut snapshot = PrinterTelemetry {
                gcode_state: GcodeState::Idle,
                bed_temp_c: Some(24.5),
                ..PrinterTelemetry::default()
            };
            snapshot.stamp_received();
            self.telemetry_tx.send_replace(Some(snapshot));
            Ok(())
        }

        async fn disconnect(&self) -> Result<(), PrintError> {
            self.connected.store(false, Ordering::SeqCst);
            Ok(())
        }

        fn telemetry_receiver(&self) -> watch::Receiver<Option<PrinterTelemetry>> {
            self.telemetry_tx.subscribe()
        }

        async fn send_command(&self, cmd: PrinterCommand) -> Result<(), PrintError> {
            if !self.connected.load(Ordering::SeqCst) {
                return Err(PrintError::ProtocolError(
                    "simulated printer not connected".to_owned(),
                ));
            }
            let mut guard = self.commands.lock().map_err(|_| {
                PrintError::ProtocolError("simulated command queue poisoned".to_owned())
            })?;
            guard.push(cmd);
            Ok(())
        }

        async fn upload_3mf(
            &self,
            _local_path: &Path,
            target: UploadTarget,
            on_progress: ProgressCallback,
        ) -> Result<UploadedProjectFile, PrintError> {
            on_progress(512, 1024);
            on_progress(1024, 1024);
            let remote_path = match target.remote_dir {
                Some(dir) => format!("{dir}/{}", target.remote_filename),
                None => target.remote_filename,
            };
            let project_url = format!("ftp://{remote_path}");
            Ok(UploadedProjectFile {
                remote_path,
                project_url,
                bytes_written: 1024,
                sha256_hex: "0".repeat(64),
            })
        }

        async fn start_camera_stream(&self) -> Result<CameraFrameStream, PrintError> {
            let (tx, rx) = mpsc::channel(4);
            let frame = CameraFrame {
                format: CameraFrameFormat::Jpeg,
                bytes: vec![0xFF, 0xD8, 0xFF, 0xD9],
                timestamp_ms: 42,
                width: Some(1920),
                height: Some(1080),
            };
            tx.send(Ok(frame))
                .await
                .map_err(|_| PrintError::ProtocolError("camera channel closed".to_owned()))?;
            Ok(rx)
        }
    }

    #[tokio::test]
    async fn klipper_moonraker_stub_fails_every_call_closed() -> Result<(), PrintError> {
        let backend: Arc<dyn PrinterBackend> = Arc::new(KlipperMoonrakerStub::new());
        let not_impl = |r: Result<(), PrintError>| matches!(r, Err(PrintError::NotImplemented(_)));
        assert!(not_impl(backend.connect().await));
        backend.disconnect().await?;
        assert!(not_impl(
            backend.send_command(PrinterCommand::PushAll).await
        ));
        assert!(not_impl(
            backend
                .upload_3mf(
                    Path::new("benchy.gcode.3mf"),
                    UploadTarget {
                        remote_filename: "benchy.gcode.3mf".to_owned(),
                        remote_dir: None,
                    },
                    Box::new(|_, _| {}),
                )
                .await
                .map(|_| ())
        ));
        assert!(not_impl(backend.start_camera_stream().await.map(|_| ())));
        assert!(not_impl(backend.list_files().await.map(|_| ())));
        assert!(backend.telemetry_receiver().borrow().is_none());
        Ok(())
    }

    #[tokio::test]
    async fn sim_printer_backend_is_dyn_compatible_and_exercises_all_methods()
    -> Result<(), PrintError> {
        let sim = Arc::new(SimPrinterBackend::new());
        let backend: Arc<dyn PrinterBackend> = sim.clone();

        let mut rx = backend.telemetry_receiver();
        assert!(rx.borrow().is_none());

        backend.connect().await?;
        rx.changed()
            .await
            .map_err(|_| PrintError::ProtocolError("telemetry channel dropped".to_owned()))?;
        let snap = rx.borrow().clone();
        assert_eq!(
            snap.as_ref().map(|t| &t.gcode_state),
            Some(&GcodeState::Idle)
        );

        backend
            .send_command(PrinterCommand::SetSpeedProfile(SpeedProfile::Sport))
            .await?;
        backend
            .send_command(PrinterCommand::SetLight {
                node: "chamber_light".to_owned(),
                mode: LightMode::On,
            })
            .await?;
        backend
            .send_command(PrinterCommand::SendGcodeLine {
                gcode: "M105".to_owned(),
                allow_while_running: false,
            })
            .await?;

        let last_sent = Arc::new(AtomicU64::new(0));
        let last_sent_cb = Arc::clone(&last_sent);
        let uploaded = backend
            .upload_3mf(
                Path::new("benchy.gcode.3mf"),
                UploadTarget {
                    remote_filename: "benchy.gcode.3mf".to_owned(),
                    remote_dir: Some("cache".to_owned()),
                },
                Box::new(move |sent, _total| {
                    last_sent_cb.store(sent, Ordering::SeqCst);
                }),
            )
            .await?;
        assert_eq!(uploaded.remote_path, "cache/benchy.gcode.3mf");
        assert_eq!(uploaded.project_url, "ftp://cache/benchy.gcode.3mf");
        assert_eq!(uploaded.bytes_written, 1024);
        assert_eq!(last_sent.load(Ordering::SeqCst), 1024);

        let mut cam_rx = backend.start_camera_stream().await?;
        let frame_res = cam_rx.recv().await.ok_or_else(|| {
            PrintError::ProtocolError("expected simulated camera frame".to_owned())
        })?;
        let frame = frame_res?;
        assert_eq!(frame.format, CameraFrameFormat::Jpeg);
        assert_eq!(frame.bytes, vec![0xFF, 0xD8, 0xFF, 0xD9]);

        backend.disconnect().await?;
        assert!(matches!(
            backend.send_command(PrinterCommand::PushAll).await,
            Err(PrintError::ProtocolError(_))
        ));

        Ok(())
    }
}
