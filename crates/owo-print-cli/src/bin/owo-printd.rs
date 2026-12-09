// SPDX-License-Identifier: Apache-2.0

//! `owo-printd`: serves Service RPC v1 on the `0600` control socket, publishes the
//! `services/print.json` descriptor for `owo mcp` discovery, and optionally connects
//! outbound to `owod.sock` (`owo-ctl/v1`) to register its `AbilityManifest`.

use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use owo_ctl::{PollInterest, wait_ready};
use owo_print_cli::ctl_client::{
    CtlClientConfig, LiveService, spawn_config_watcher, spawn_ctl_client,
};
use owo_print_cli::daemon::{
    CONNECTION_IO_TIMEOUT, ConnectionGate, MAX_CONNECTIONS, new_error, serve_next,
    set_current_thread_utility_qos, slicer_from_config,
};
use owo_print_cli::descriptor::write_descriptor;
use owo_print_cli::ipc::{LAUNCHD_CONTROL_SOCKET_NAME, UnixIpcListener};
use owo_print_cli::mux_bridge::spawn_mux_bridge_if_enabled;
use owo_print_cli::paths::Paths;
use owo_print_cli::service::{PrintService, load_fleet};
use owo_print_cli::terminal_bridge::spawn_terminal_bridge_if_enabled;
use owo_print_core::{CredentialStore, MacOsKeychainStore};

/// Gap between plate-watch sweeps of printers with a `Printing` plate.
// shortcut: a job that prepares, runs and ends inside one gap is never seen started, so its
// plate stays `Printing` until a human clears it; subscribe to telemetry changes if that bites.
const PLATE_WATCH_INTERVAL: Duration = Duration::from_secs(5);

/// Longest gap between idle-reaper sweeps.
const MAX_IDLE_SWEEP: Duration = Duration::from_secs(30);

/// Poll slice on `control.sock` accept loop so `update.drain` exits cleanly within `deadline_ms`.
const ACCEPT_POLL_SLICE: Duration = Duration::from_millis(100);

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

/// Parses `owo-printd` CLI flags (`--launchd`).
fn parse_launchd_flag<I: IntoIterator<Item = String>>(args: I) -> Result<bool, String> {
    let mut launchd = false;
    for arg in args {
        match arg.as_str() {
            "--launchd" => launchd = true,
            other => {
                return Err(format!(
                    "unknown argument '{other}' (usage: owo-printd [--launchd])"
                ));
            }
        }
    }
    Ok(launchd)
}

/// Loads the fleet, registers one lazy backend per `bambu-lan` printer, binds (or adopts via
/// `launchd`) the control socket, publishes the descriptor, spawns the optional `owod.sock`
/// client and standalone `kqueue` config watcher, then serves until `update.drain` exits cleanly.
///
/// A broken `print.toml`, a printer without a backend, or a missing slicer degrades the service
/// instead of stopping it.
/// Fails only when paths resolve badly, the socket cannot bind/adopt, or the descriptor cannot be
/// written; per-connection errors are logged and the loop keeps going.
fn run() -> Result<(), String> {
    let launchd = parse_launchd_flag(std::env::args().skip(1))?;
    let paths = Paths::from_env().map_err(|err| err.to_string())?;
    let (fleet, config_error) = load_fleet(&paths.print_config());
    // A bad socket_path stops the daemon rather than binding somewhere the user didn't ask.
    let paths = paths
        .with_socket_path(fleet.daemon.socket_path.as_deref())
        .map_err(|err| err.to_string())?;
    if let Some(ref err) = config_error {
        eprintln!("owo-printd: {err}");
    }
    let credentials: Arc<dyn CredentialStore> = Arc::new(MacOsKeychainStore::new());
    let mut service = PrintService::new(fleet, &paths);
    service.config_error = config_error;
    for skipped in service.register_backends(Arc::clone(&credentials)) {
        eprintln!("owo-printd: {skipped}");
    }
    match slicer_from_config(&service.fleet.slicer) {
        Ok(slicer) => service.slicer = Some(Arc::new(slicer)),
        Err(err) => eprintln!("owo-printd: slicing disabled: {err}"),
    }

    let listener = if launchd {
        UnixIpcListener::from_launchd(LAUNCHD_CONTROL_SOCKET_NAME, &paths.socket())
            .map_err(|err| err.to_string())?
    } else {
        UnixIpcListener::bind(&paths.socket()).map_err(|err| err.to_string())?
    };
    write_descriptor(&paths).map_err(|err| format!("service descriptor: {err}"))?;
    eprintln!("owo-printd: listening on {}", listener.path().display());

    let service = Arc::new(service);
    let live = Arc::new(LiveService::new(
        Arc::clone(&service),
        paths.clone(),
        credentials,
    ));
    let shutdown = Arc::new(AtomicBool::new(false));

    let idle = Duration::from_secs(service.fleet.daemon.idle_timeout_secs);
    if !idle.is_zero() {
        let reaper = Arc::clone(&live);
        let stop = Arc::clone(&shutdown);
        thread::spawn(move || {
            if let Err(err) = set_current_thread_utility_qos() {
                eprintln!("owo-printd: idle reaper qos: {err}");
            }
            let mut last = None;
            while !stop.load(Ordering::Acquire) {
                thread::sleep(idle.min(MAX_IDLE_SWEEP));
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let svc = reaper.snapshot();
                if let Some(err) = new_error(&mut last, svc.disconnect_idle(idle).err()) {
                    eprintln!("owo-printd: idle reaper: {err}");
                }
            }
        });
    }

    let watcher = Arc::clone(&live);
    let watch_stop = Arc::clone(&shutdown);
    thread::spawn(move || {
        if let Err(err) = set_current_thread_utility_qos() {
            eprintln!("owo-printd: plate watch qos: {err}");
        }
        let (mut last, mut last_printers) = (None, None);
        while !watch_stop.load(Ordering::Acquire) {
            thread::sleep(PLATE_WATCH_INTERVAL);
            if watch_stop.load(Ordering::Acquire) {
                break;
            }
            let svc = watcher.snapshot();
            let sweep = svc.watch_plates();
            let printers = sweep
                .as_ref()
                .ok()
                .filter(|s| !s.printer_errors.is_empty())
                .map(|s| s.printer_errors.join("; "));
            if let Some(err) = new_error(&mut last, sweep.err()) {
                eprintln!("owo-printd: plate watch: {err}");
            }
            if let Some(err) = new_error(&mut last_printers, printers) {
                eprintln!("owo-printd: plate watch for {err}");
            }
        }
    });

    let _config_watcher = spawn_config_watcher(Arc::clone(&live), Arc::clone(&shutdown));
    let _ctl_client = match CtlClientConfig::default_from_env() {
        Ok(cfg) => Some(spawn_ctl_client(
            Arc::clone(&live),
            cfg,
            Arc::clone(&shutdown),
        )),
        Err(err) => {
            eprintln!("owo-printd: owod.sock client disabled (standalone mode): {err}");
            None
        }
    };

    let _mux_bridge = spawn_mux_bridge_if_enabled(Arc::clone(&service), &paths);
    let _terminal_bridge = spawn_terminal_bridge_if_enabled(Arc::clone(&service), &paths);
    let gate = ConnectionGate::new(MAX_CONNECTIONS);
    while !shutdown.load(Ordering::Acquire) {
        match wait_ready(
            listener.as_raw_fd(),
            PollInterest::Readable,
            ACCEPT_POLL_SLICE,
        ) {
            Ok(ready) if ready.readable => {
                let current_service = live.snapshot();
                if let Err(err) =
                    serve_next(&listener, &current_service, &gate, CONNECTION_IO_TIMEOUT)
                {
                    eprintln!("owo-printd: rejected connection: {err}");
                    // Avoid a hot loop if accept keeps failing (e.g. fd exhaustion).
                    thread::sleep(Duration::from_millis(50));
                }
            }
            Ok(_) => {}
            Err(err) => {
                eprintln!("owo-printd: accept poll error: {err}");
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
    eprintln!("owo-printd: drained cleanly, exiting 0");
    Ok(())
}
