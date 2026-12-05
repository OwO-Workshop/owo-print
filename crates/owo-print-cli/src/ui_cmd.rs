// SPDX-License-Identifier: Apache-2.0

//! `owo ui print` wiring: the dashboard state over [`PrintService`], the `ui.sock` accept
//! loop `owo-printd` runs (Transport A), and `owo-print ui`, the `127.0.0.1` browser relay
//! (Transport B) that forwards `/api/*` to `ui.sock`.
//!
//! `ui.sock` is the only path to `resolve_approval`. It is not in the service descriptor,
//! the MCP catalog, or `ServiceHandler`, so `owo mcp` never routes to it.

use std::fs::OpenOptions;
use std::io::{BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use owo_print_core::{
    ApprovalDecision, ApprovalId, CameraFrame, PrinterCommand, PrinterId, PrinterProfile,
};
use owo_print_slicer::inspect_3mf;
use owo_print_ui::api::{PlateSource, PrintUi, PrintUiState, PrinterSummary, TelemetryView};
use owo_print_ui::assets;
use owo_print_ui::camera_proxy::MAX_FRAME_BYTES;
use owo_print_ui::guard::TransportMode;
use owo_print_ui::http::{self, LoopbackServer, Request, Response};
use serde_json::Value;

use crate::daemon::{CONNECTION_IO_TIMEOUT, ConnectionGate};
use crate::ipc::{IpcError, UnixIpcListener, connect_verified};
use crate::paths::Paths;
use crate::secure_fs::read_private_file;
use crate::service::{BACKEND_NOT_CONNECTED, PrintService};

/// Largest `ui.sock` response the browser relay forwards (a 2 MiB frame plus headroom).
pub const MAX_RELAY_BYTES: usize = 4 * 1024 * 1024;

/// Default `owo-print ui` idle exit; the open page polls every second or two.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Cap on `owo.toml`, read only for `theme.preset`.
const MAX_OWO_TOML_BYTES: u64 = 64 * 1024;

/// Dashboard state inside `owo-printd`.
pub struct DaemonUi {
    /// The daemon's service: same cards and backends `control.sock` stages into.
    pub service: Arc<PrintService>,
    /// `theme.preset` from `owo.toml`.
    pub theme: Option<String>,
}

impl DaemonUi {
    /// `printer`, else the fleet default, else the first profile; `None` with no printers.
    fn profile(&self, printer: Option<&PrinterId>) -> Result<Option<&PrinterProfile>, String> {
        let fleet = &self.service.fleet;
        match printer {
            Some(id) => self.service.printer(id.as_str()).map(Some),
            None => Ok(fleet
                .default_printer
                .as_ref()
                .and_then(|d| fleet.printers.iter().find(|p| &p.id == d))
                .or_else(|| fleet.printers.first())),
        }
    }

    fn record(&self, id: &ApprovalId) -> Result<owo_print_core::ApprovalRecord, String> {
        self.service
            .approvals
            .get(id)
            .map_err(|err| err.to_string())?
            .ok_or_else(|| format!("unknown approval_id '{id}'"))
    }
}

impl PrintUiState for DaemonUi {
    fn approvals(&self) -> Result<Value, String> {
        self.service.approval_cards()
    }

    fn resolve(
        &self,
        id: &ApprovalId,
        decision: ApprovalDecision,
        manual_plate_checked: bool,
    ) -> Result<Value, String> {
        self.service
            .resolve_approval(id.as_str(), decision, manual_plate_checked)
    }

    fn telemetry(&self, printer: Option<&PrinterId>) -> Result<TelemetryView, String> {
        let Some(profile) = self.profile(printer)? else {
            return Ok(TelemetryView {
                error: Some("no printers configured in print.toml".to_owned()),
                ..TelemetryView::default()
            });
        };
        let telemetry = self.service.latest_telemetry(&profile.id);
        let error = if !self.service.backends.contains_key(&profile.id) {
            Some(BACKEND_NOT_CONNECTED.to_owned())
        } else {
            telemetry
                .is_none()
                .then(|| "no telemetry received yet".to_owned())
        };
        Ok(TelemetryView {
            printer: Some(PrinterSummary {
                id: profile.id.to_string(),
                name: profile.name.clone(),
                model: profile.model.as_str().to_owned(),
            }),
            telemetry,
            error,
        })
    }

    fn camera_frame(&self, printer: Option<&PrinterId>) -> Result<CameraFrame, String> {
        let profile = self
            .profile(printer)?
            .ok_or("no printers configured in print.toml")?;
        self.service.grab_frame(profile)
    }

    fn approval_snapshot(&self, id: &ApprovalId) -> Result<Vec<u8>, String> {
        let snapshot = self
            .record(id)?
            .action
            .camera_snapshot
            .ok_or("card has no bed snapshot")?;
        if snapshot.path.parent() != Some(self.service.snapshot_dir.as_path()) {
            return Err("snapshot is outside the private snapshot dir".to_owned());
        }
        read_bounded(&snapshot.path, MAX_FRAME_BYTES)
            .map_err(|err| format!("snapshot unreadable: {err}"))
    }

    fn plate_source(&self, id: &ApprovalId) -> Result<PlateSource, String> {
        let action = self.record(id)?.action;
        let upload = action.upload.ok_or("card has no .3mf upload")?;
        let manifest = inspect_3mf(&upload.local_path).map_err(|err| err.to_string())?;
        let plate_index = action.commands.iter().find_map(|cmd| match cmd {
            PrinterCommand::StartProjectFile(req) => Some(req.plate_index),
            _ => None,
        });
        Ok(PlateSource {
            file: upload.target.remote_filename,
            sha256: upload.sha256_hex,
            plate_index,
            manifest,
            telemetry: self.service.latest_telemetry(&action.printer_id),
        })
    }

    fn theme(&self) -> Option<String> {
        self.theme.clone()
    }
}

/// Reads a regular, non-symlink file of at most `max` bytes.
fn read_bounded(path: &Path, max: usize) -> std::io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(std::io::Error::other("file exceeds the frame cap"));
    }
    Ok(bytes)
}

/// `theme.preset` from `owo.toml`; `Ok(None)` when the file or key is absent.
pub fn load_theme(paths: &Paths) -> Result<Option<String>, String> {
    let path = paths.config_dir().join("owo.toml");
    let Some(raw) = read_private_file(&path, MAX_OWO_TOML_BYTES).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    // The error is generic on purpose: TOML errors quote source lines.
    let doc: toml::Value = toml::from_str(&raw).map_err(|_| "owo.toml is not valid TOML")?;
    Ok(doc
        .get("theme")
        .and_then(|t| t.get("preset"))
        .and_then(toml::Value::as_str)
        .map(str::to_owned))
}

/// Accepts one verified same-euid `ui.sock` peer and serves its request on a new thread.
///
/// Returns `Ok(None)` when the gate is full (the stream is closed unserved). `/api/bye` is
/// answered but ignored: the daemon outlives any one page.
pub fn serve_ui_next(
    listener: &UnixIpcListener,
    ui: &Arc<PrintUi<DaemonUi>>,
    gate: &ConnectionGate,
) -> Result<Option<JoinHandle<()>>, IpcError> {
    let (mut stream, _peer) = listener.accept_verified()?;
    let Some(permit) = gate.try_enter() else {
        return Ok(None);
    };
    // Approve can upload a large .3mf before it answers, so it gets the daemon's long timeout.
    stream.set_read_timeout(Some(CONNECTION_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(CONNECTION_IO_TIMEOUT))?;
    let ui = Arc::clone(ui);
    Ok(Some(thread::spawn(move || {
        let _permit = permit;
        if let Err(err) = http::handle(&mut stream, &TransportMode::UnixSocket, |r| ui.route(r)) {
            eprintln!("owo-printd: ui connection closed: {err}");
        }
    })))
}

/// Browser-relay router: the embedded shell locally, everything under `/api/` via `ui.sock`.
///
/// The relayed request carries no token or Origin; `ui.sock` trusts its verified peer.
pub fn relay_route(ui_socket: &Path, req: &Request) -> Response {
    if !req.path.starts_with("/api/") {
        if req.method != "GET" {
            return Response::error(405, "method not allowed");
        }
        return assets::lookup(&req.path).unwrap_or_else(|| Response::error(404, "not found"));
    }
    relay(ui_socket, req).unwrap_or_else(|err| {
        eprintln!("owo-print ui: ui.sock relay failed: {err}");
        Response::error(
            503,
            "owo-printd is not reachable on ui.sock; start owo-printd and reload",
        )
    })
}

fn relay(ui_socket: &Path, req: &Request) -> Result<Response, String> {
    let (mut stream, _peer) =
        connect_verified(ui_socket, CONNECTION_IO_TIMEOUT).map_err(|err| err.to_string())?;
    let target = match &req.query {
        Some(q) => format!("{}?{q}", req.path),
        None => req.path.clone(),
    };
    let head = format!(
        "{} {target} HTTP/1.1\r\nHost: owo-print\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        req.method,
        req.body.len()
    );
    stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(&req.body))
        .map_err(|err| err.to_string())?;
    http::read_response(&mut BufReader::new(stream), MAX_RELAY_BYTES).map_err(|err| err.to_string())
}

/// Parses `owo-print ui` flags: only `--idle-timeout-secs <n>` (1..=86400).
pub fn parse_ui_args(args: &[String]) -> Result<Duration, String> {
    match args {
        [] => Ok(DEFAULT_IDLE_TIMEOUT),
        [flag, n] if flag == "--idle-timeout-secs" => n
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=86_400).contains(n))
            .map(Duration::from_secs)
            .ok_or_else(|| "--idle-timeout-secs takes 1..=86400".to_owned()),
        _ => Err("usage: owo-print ui [--idle-timeout-secs <n>]".to_owned()),
    }
}

/// `owo-print ui`: binds `127.0.0.1:0`, opens the browser on the token handoff URL, and
/// relays to `ui.sock` until the tab says bye or the page goes idle.
///
/// The URL is passed only to `open(1)`, never printed, since it carries the session token.
pub fn run_ui(args: &[String]) -> ExitCode {
    let result = parse_ui_args(args).and_then(|idle| {
        let paths = Paths::from_env().map_err(|err| err.to_string())?;
        let server =
            LoopbackServer::bind(([127, 0, 0, 1], 0).into()).map_err(|err| err.to_string())?;
        let opened = Command::new("/usr/bin/open")
            .arg(server.handoff_url())
            .status()
            .map_err(|err| format!("could not run open(1): {err}"))?;
        if !opened.success() {
            return Err(format!("open(1) failed: {opened}"));
        }
        eprintln!(
            "owo-print ui: serving on 127.0.0.1:{}; exits when the tab closes",
            server.port()
        );
        let socket = paths.ui_socket();
        server
            .run(idle, |req| relay_route(&socket, req))
            .map_err(|err| err.to_string())
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("owo-print ui: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_args_accept_only_a_bounded_idle_timeout() {
        let args = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(parse_ui_args(&[]), Ok(DEFAULT_IDLE_TIMEOUT));
        assert_eq!(
            parse_ui_args(&args(&["--idle-timeout-secs", "30"])),
            Ok(Duration::from_secs(30))
        );
        for bad in [
            &["--idle-timeout-secs", "0"][..],
            &["--idle-timeout-secs", "x"],
            &["--no-open"],
            &["--idle-timeout-secs"],
        ] {
            assert!(parse_ui_args(&args(bad)).is_err(), "{bad:?}");
        }
    }
}
