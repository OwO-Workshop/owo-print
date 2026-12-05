// SPDX-License-Identifier: Apache-2.0

//! `owo-printd`: serves Service RPC v1 on the `0600` control socket and publishes the
//! `services/print.json` descriptor for `owo mcp` discovery.

use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use owo_print_cli::descriptor::write_descriptor;
use owo_print_cli::ipc::{UnixIpcListener, serve_rpc_connection};
use owo_print_cli::paths::Paths;
use owo_print_cli::service::{PrintService, load_fleet};
use owo_print_slicer::{CliSlicerBackend, SlicerKind};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("owo-printd: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let paths = Paths::from_env().map_err(|err| err.to_string())?;
    let (fleet, config_error) = load_fleet(&paths.print_config());
    if let Some(ref err) = config_error {
        eprintln!("owo-printd: {err}");
    }
    let mut service = PrintService::new(fleet, paths.snapshot_dir());
    service.config_error = config_error;
    match CliSlicerBackend::discover(SlicerKind::Auto, None) {
        Ok(slicer) => service.slicer = Some(Arc::new(slicer)),
        Err(err) => eprintln!("owo-printd: slicing disabled: {err}"),
    }

    let listener = UnixIpcListener::bind(&paths.socket()).map_err(|err| err.to_string())?;
    write_descriptor(&paths).map_err(|err| format!("service descriptor: {err}"))?;
    eprintln!("owo-printd: listening on {}", listener.path().display());

    let service = Arc::new(service);
    loop {
        match listener.accept_verified() {
            Ok((stream, peer)) => {
                eprintln!("owo-printd: peer pid={:?} uid={}", peer.pid, peer.uid);
                let service = Arc::clone(&service);
                thread::spawn(move || {
                    if let Err(err) = serve_rpc_connection(stream, &peer, service.as_ref()) {
                        eprintln!("owo-printd: connection closed: {err}");
                    }
                });
            }
            Err(err) => {
                eprintln!("owo-printd: rejected connection: {err}");
                // Avoid a hot loop if accept keeps failing (e.g. fd exhaustion).
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}
