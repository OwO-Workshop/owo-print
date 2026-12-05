// SPDX-License-Identifier: Apache-2.0

//! `owo-printd`: serves Service RPC v1 on the `0600` control socket, publishes the
//! `services/print.json` descriptor for `owo mcp` discovery, and serves the human-only
//! `owo ui print` dashboard on the separate `0600` `ui.sock`.

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use owo_print_cli::daemon::{CONNECTION_IO_TIMEOUT, ConnectionGate, MAX_CONNECTIONS, serve_next};
use owo_print_cli::descriptor::write_descriptor;
use owo_print_cli::ipc::UnixIpcListener;
use owo_print_cli::paths::Paths;
use owo_print_cli::service::{PrintService, load_fleet};
use owo_print_cli::ui_cmd::{DaemonUi, load_theme, serve_ui_next};
use owo_print_core::{MacOsKeychainStore, SlicerBackendKind};
use owo_print_slicer::{CliSlicerBackend, SlicerKind};
use owo_print_ui::api::PrintUi;

/// Longest gap between idle-reaper sweeps.
const MAX_IDLE_SWEEP: Duration = Duration::from_secs(30);

/// Runs the daemon; prints a startup error to stderr and exits non-zero.
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("owo-printd: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Loads the fleet, registers one lazy backend per `bambu-lan` printer, binds the control
/// socket, publishes the descriptor, then serves forever.
///
/// A broken `print.toml`, a printer without a backend, or a missing slicer degrades the service
/// instead of stopping it.
/// Fails only when paths resolve badly, the socket cannot bind, or the descriptor cannot be
/// written; per-connection errors are logged and the loop keeps going.
fn run() -> Result<(), String> {
    let paths = Paths::from_env().map_err(|err| err.to_string())?;
    let (fleet, config_error) = load_fleet(&paths.print_config());
    // shortcut: [daemon].socket_path is not honoured yet; flag it rather than bind silently elsewhere.
    let config_error = config_error.or_else(|| {
        fleet.daemon.socket_path.as_ref().map(|_| {
            "[daemon].socket_path is not supported yet; using the default socket".to_owned()
        })
    });
    if let Some(ref err) = config_error {
        eprintln!("owo-printd: {err}");
    }
    let mut service = PrintService::new(fleet, &paths);
    service.config_error = config_error;
    for skipped in service.register_bambu_backends(Arc::new(MacOsKeychainStore::new())) {
        eprintln!("owo-printd: {skipped}");
    }
    let slicer_cfg = &service.fleet.slicer;
    let explicit = slicer_cfg.binary_path.as_deref().map(Path::new);
    // An explicit binary names its kind; otherwise keep auto-discovery.
    let kind = match (explicit, slicer_cfg.backend) {
        (None, _) => SlicerKind::Auto,
        (Some(_), SlicerBackendKind::OrcaSlicer) => SlicerKind::OrcaSlicer,
        (Some(_), SlicerBackendKind::BambuStudio) => SlicerKind::BambuStudio,
    };
    match CliSlicerBackend::discover(kind, explicit) {
        Ok(slicer) => service.slicer = Some(Arc::new(slicer)),
        Err(err) => eprintln!("owo-printd: slicing disabled: {err}"),
    }

    let listener = UnixIpcListener::bind(&paths.socket()).map_err(|err| err.to_string())?;
    write_descriptor(&paths).map_err(|err| format!("service descriptor: {err}"))?;
    eprintln!("owo-printd: listening on {}", listener.path().display());

    let service = Arc::new(service);
    let idle = Duration::from_secs(service.fleet.daemon.idle_timeout_secs);
    if !idle.is_zero() {
        let reaper = Arc::clone(&service);
        thread::spawn(move || {
            loop {
                thread::sleep(idle.min(MAX_IDLE_SWEEP));
                if let Err(err) = reaper.disconnect_idle(idle) {
                    eprintln!("owo-printd: idle reaper: {err}");
                }
            }
        });
    }
    spawn_ui_socket(&paths, &service);
    let gate = ConnectionGate::new(MAX_CONNECTIONS);
    loop {
        if let Err(err) = serve_next(&listener, &service, &gate, CONNECTION_IO_TIMEOUT) {
            eprintln!("owo-printd: rejected connection: {err}");
            // Avoid a hot loop if accept keeps failing (e.g. fd exhaustion).
            thread::sleep(Duration::from_millis(50));
        }
    }
}

/// Binds `ui.sock` and serves the dashboard on its own thread and connection gate.
///
/// A failed bind only disables the dashboard: printing and MCP keep running without it.
fn spawn_ui_socket(paths: &Paths, service: &Arc<PrintService>) {
    let listener = match UnixIpcListener::bind(&paths.ui_socket()) {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("owo-printd: owo ui print disabled: {err}");
            return;
        }
    };
    let theme = load_theme(paths).unwrap_or_else(|err| {
        eprintln!("owo-printd: owo.toml theme ignored: {err}");
        None
    });
    let ui = Arc::new(PrintUi::new(DaemonUi {
        service: Arc::clone(service),
        theme,
    }));
    eprintln!("owo-printd: ui listening on {}", listener.path().display());
    thread::spawn(move || {
        let gate = ConnectionGate::new(MAX_CONNECTIONS);
        loop {
            if let Err(err) = serve_ui_next(&listener, &ui, &gate) {
                eprintln!("owo-printd: rejected ui connection: {err}");
                thread::sleep(Duration::from_millis(50));
            }
        }
    });
}
