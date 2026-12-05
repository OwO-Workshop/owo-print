// SPDX-License-Identifier: Apache-2.0

//! `owo-printd`: serves Service RPC v1 on the `0600` control socket and publishes the
//! `services/print.json` descriptor for `owo mcp` discovery.

use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use owo_print_cli::daemon::{CONNECTION_IO_TIMEOUT, ConnectionGate, MAX_CONNECTIONS, serve_next};
use owo_print_cli::descriptor::write_descriptor;
use owo_print_cli::ipc::UnixIpcListener;
use owo_print_cli::paths::Paths;
use owo_print_cli::service::{PrintService, load_fleet};
use owo_print_slicer::{CliSlicerBackend, SlicerKind};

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

/// Loads the fleet, binds the control socket, publishes the descriptor, then serves forever.
///
/// A broken `print.toml` or missing slicer degrades the service instead of stopping it.
/// Fails only when paths resolve badly, the socket cannot bind, or the descriptor cannot be
/// written; per-connection errors are logged and the loop keeps going.
fn run() -> Result<(), String> {
    let paths = Paths::from_env().map_err(|err| err.to_string())?;
    let (fleet, config_error) = load_fleet(&paths.print_config());
    if let Some(ref err) = config_error {
        eprintln!("owo-printd: {err}");
    }
    let mut service = PrintService::new(fleet, &paths);
    service.config_error = config_error;
    match CliSlicerBackend::discover(SlicerKind::Auto, None) {
        Ok(slicer) => service.slicer = Some(Arc::new(slicer)),
        Err(err) => eprintln!("owo-printd: slicing disabled: {err}"),
    }

    let listener = UnixIpcListener::bind(&paths.socket()).map_err(|err| err.to_string())?;
    write_descriptor(&paths).map_err(|err| format!("service descriptor: {err}"))?;
    eprintln!("owo-printd: listening on {}", listener.path().display());

    let service = Arc::new(service);
    let gate = ConnectionGate::new(MAX_CONNECTIONS);
    loop {
        if let Err(err) = serve_next(&listener, &service, &gate, CONNECTION_IO_TIMEOUT) {
            eprintln!("owo-printd: rejected connection: {err}");
            // Avoid a hot loop if accept keeps failing (e.g. fd exhaustion).
            thread::sleep(Duration::from_millis(50));
        }
    }
}
