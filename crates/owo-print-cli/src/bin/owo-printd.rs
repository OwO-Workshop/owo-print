// SPDX-License-Identifier: Apache-2.0

//! `owo-printd`: serves Service RPC v1 on the `0600` control socket and optionally connects
//! outbound to `owod.sock` (`owo-ctl/v1`) to register its `AbilityManifest`.
//! Open-world discovery is declared statically in `share/owo/components/print.json`.

use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use owo_ctl::logging::LogLevel;
use owo_ctl::{PollInterest, wait_ready};
use owo_print_cli::approval_store::OwodApprovalQueue;
use owo_print_cli::ctl_client::{
    CtlClientConfig, LiveService, spawn_config_watcher, spawn_ctl_client,
};
use owo_print_cli::daemon::{
    CONNECTION_IO_TIMEOUT, ConnectionGate, MAX_CONNECTIONS, new_error, serve_next,
    set_current_thread_utility_qos, slicer_from_config,
};
use owo_print_cli::fleet_cmd;
use owo_print_cli::ipc::{LAUNCHD_CONTROL_SOCKET_NAME, UnixIpcListener};
use owo_print_cli::launchagent::{install_aqua_launchagent, logs_dir, render_aqua_plist};
use owo_print_cli::logging::{emit as log_emit, emit_msg as log_msg, init_global_logger};
use owo_print_cli::mux_bridge::spawn_mux_bridge_with_gate;
use owo_print_cli::paths::Paths;
use owo_print_cli::service::{PrintService, load_fleet};
use owo_print_cli::terminal_bridge::spawn_terminal_bridge_with_gate;
use owo_print_core::{
    AccessCode, ApprovalQueue, CredentialStore, FleetConfig, MacOsKeychainStore, PrinterId,
};

/// Crate version, printed by `--version`.
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Usage text for `--help` / `-h`.
const HELP_TEXT: &str = "\
owo-printd — 100% local, LAN-only 3D printer daemon for Apple Silicon Macs (The OwO Line)

USAGE:
  owo-printd [OPTIONS]

OPTIONS:
  --launchd                    Adopt the launchd-activated control.sock file descriptor
  --install-launchagent        Install the macOS Aqua LaunchAgent plist into ~/Library/LaunchAgents
  --print-launchagent          Print the macOS Aqua LaunchAgent plist to stdout without writing
  --pair-keychain <PRINTER_ID> Store a printer's Access Code (or Moonraker API key) directly
                               in the macOS Keychain via hidden prompt / stdin (never argv/IPC)
  -V, --version                Show version information
  -h, --help                   Show this help message

User commands run through the unified `owo` CLI (`owo print <action>`, `owo ui print`,
`owo mcp --service print`).
";

/// Parsed `owo-printd` invocation mode.
#[derive(Debug, PartialEq, Eq)]
enum DaemonAction {
    /// Serve the daemon (optionally adopting the `launchd` socket).
    Serve { launchd: bool },
    /// Print `--version` output and exit 0.
    Version,
    /// Print `--help` output and exit 0.
    Help,
    /// Interactively store a printer's Access Code in macOS Keychain and exit 0.
    PairKeychain(String),
    /// Install the macOS Aqua LaunchAgent plist into `~/Library/LaunchAgents` and exit 0.
    InstallLaunchAgent,
    /// Print the rendered macOS Aqua LaunchAgent plist to stdout and exit 0.
    PrintLaunchAgent,
}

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

/// Parses `owo-printd` CLI flags (`--launchd`, `--pair-keychain <PRINTER_ID>`, `-V`/`--version`,
/// `-h`/`--help`).
fn parse_cli_args<I: IntoIterator<Item = String>>(args: I) -> Result<DaemonAction, String> {
    let collected: Vec<String> = args.into_iter().collect();
    match collected.as_slice() {
        [] => Ok(DaemonAction::Serve { launchd: false }),
        [flag] if flag == "--launchd" => Ok(DaemonAction::Serve { launchd: true }),
        [flag] if flag == "--install-launchagent" => Ok(DaemonAction::InstallLaunchAgent),
        [flag] if flag == "--print-launchagent" => Ok(DaemonAction::PrintLaunchAgent),
        [flag] if flag == "-V" || flag == "--version" => Ok(DaemonAction::Version),
        [flag] if flag == "-h" || flag == "--help" => Ok(DaemonAction::Help),
        [flag, id] if flag == "--pair-keychain" => Ok(DaemonAction::PairKeychain(id.clone())),
        [flag] if flag == "--pair-keychain" => {
            Err("--pair-keychain requires <PRINTER_ID>".to_owned())
        }
        _ => Err(
            "unrecognized arguments (usage: owo-printd [--launchd | --install-launchagent | --print-launchagent | --pair-keychain <PRINTER_ID> | --version | --help])"
                .to_owned(),
        ),
    }
}

/// Validates `raw_id` against `fleet`, reads an Access Code via `read_code` (hidden prompt /
/// stdin), and stores it in `store` under the printer's `keychain_account` (or `serial`) without
/// logging or echoing the secret.
fn pair_keychain_with<F>(
    raw_id: &str,
    fleet: &FleetConfig,
    store: &dyn CredentialStore,
    mut read_code: F,
) -> Result<String, String>
where
    F: FnMut() -> Result<AccessCode, String>,
{
    let id = PrinterId::parse(raw_id)
        .map_err(|_| "<PRINTER_ID> must match ^[a-z0-9][a-z0-9_-]{0,31}$".to_owned())?;
    let profile = fleet
        .printers
        .iter()
        .find(|p| p.id == id)
        .ok_or_else(|| "printer not found in print.toml".to_owned())?;
    let account = profile
        .keychain_account
        .as_deref()
        .unwrap_or(&profile.serial);
    let code = read_code()?;
    store
        .set_access_code(account, &code)
        .map_err(|err| format!("keychain store failed: {err}"))?;
    Ok(format!("stored macOS Keychain access code for {id}\n"))
}

/// Loads the fleet, registers one lazy backend per configured printer (`bambu-lan` or
/// `klipper-moonraker`), binds (or adopts via `launchd`) the control socket, spawns the optional
/// `owod.sock` client and standalone `kqueue` config watcher, then serves until `update.drain`
/// exits cleanly.
///
/// A broken `print.toml`, a printer without a backend, or a missing slicer degrades the service
/// instead of stopping it.
/// Fails only when paths resolve badly or the socket cannot bind/adopt; per-connection errors are
/// logged and the loop keeps going.
fn run() -> Result<(), String> {
    let launchd = match parse_cli_args(std::env::args().skip(1))? {
        DaemonAction::Version => {
            println!("owo-printd {VERSION}");
            return Ok(());
        }
        DaemonAction::Help => {
            print!("{HELP_TEXT}");
            return Ok(());
        }
        DaemonAction::PairKeychain(raw_id) => {
            let paths = Paths::from_env().map_err(|err| err.to_string())?;
            let (fleet, config_error) = load_fleet(&paths.print_config());
            if let Some(err) = config_error {
                return Err(format!("print.toml invalid: {err}"));
            }
            let store = MacOsKeychainStore::new();
            let msg = pair_keychain_with(&raw_id, &fleet, &store, fleet_cmd::prompt_access_code)?;
            print!("{msg}");
            return Ok(());
        }
        DaemonAction::InstallLaunchAgent => {
            let paths = Paths::from_env().map_err(|err| err.to_string())?;
            let exe = std::env::current_exe()
                .and_then(|p| p.canonicalize())
                .map_err(|err| format!("failed to resolve owo-printd executable path: {err}"))?;
            let dest = install_aqua_launchagent(&paths, &exe)?;
            println!("installed Aqua LaunchAgent plist: {}", dest.display());
            println!("load in your Aqua GUI session with:");
            println!(
                "  launchctl bootstrap \"gui/$(id -u)\" \"{}\"",
                dest.display()
            );
            return Ok(());
        }
        DaemonAction::PrintLaunchAgent => {
            let paths = Paths::from_env().map_err(|err| err.to_string())?;
            let exe = std::env::current_exe()
                .and_then(|p| p.canonicalize())
                .map_err(|err| format!("failed to resolve owo-printd executable path: {err}"))?;
            let plist = render_aqua_plist(&exe, &logs_dir(&paths))?;
            print!("{plist}");
            return Ok(());
        }
        DaemonAction::Serve { launchd } => launchd,
    };
    let paths = Paths::from_env().map_err(|err| err.to_string())?;
    let _logger = init_global_logger(&paths);
    let (fleet, config_error) = load_fleet(&paths.print_config());
    // A bad socket_path stops the daemon rather than binding somewhere the user didn't ask.
    let paths = paths
        .with_socket_path(fleet.daemon.socket_path.as_deref())
        .map_err(|err| err.to_string())?;
    if let Some(ref err) = config_error {
        log_msg(
            LogLevel::Warn,
            "print::config",
            "config.load_error",
            err.clone(),
        );
    }
    let credentials: Arc<dyn CredentialStore> = Arc::new(MacOsKeychainStore::new());
    let owod_connected = Arc::new(AtomicBool::new(false));
    let owod_approvals = Arc::new(OwodApprovalQueue::new(
        paths.unified_approvals_dir(),
        paths.approvals_dir(),
        fleet.safety.approval_ttl_secs,
        Arc::clone(&owod_connected),
    ));
    let mut service = PrintService::new_with_approvals(
        fleet,
        &paths,
        Arc::clone(&owod_approvals) as Arc<dyn ApprovalQueue>,
    );
    service.config_error = config_error;
    for skipped in service.register_backends(Arc::clone(&credentials)) {
        log_msg(LogLevel::Warn, "print::fleet", "printer.skipped", skipped);
    }
    match slicer_from_config(&service.fleet.slicer) {
        Ok(slicer) => {
            service.slicer = Some(Arc::new(slicer));
            log_msg(
                LogLevel::Info,
                "print::slicer",
                "slicer.ready",
                "slicer backend initialized",
            );
        }
        Err(err) => log_msg(
            LogLevel::Warn,
            "print::slicer",
            "slicer.disabled",
            err.to_string(),
        ),
    }

    let listener = if launchd {
        UnixIpcListener::from_launchd(LAUNCHD_CONTROL_SOCKET_NAME, &paths.socket())
            .map_err(|err| err.to_string())?
    } else {
        UnixIpcListener::bind(&paths.socket()).map_err(|err| err.to_string())?
    };
    let mut listen_fields = serde_json::Map::new();
    listen_fields.insert(
        "socket_path".to_owned(),
        serde_json::Value::String(listener.path().display().to_string()),
    );
    log_emit(
        LogLevel::Info,
        "print::daemon",
        "daemon.listening",
        listen_fields,
    );

    let service = Arc::new(service);
    let live = Arc::new(LiveService::new_with_owod(
        Arc::clone(&service),
        paths.clone(),
        credentials,
        owod_approvals,
        Arc::clone(&owod_connected),
    ));
    let shutdown = Arc::new(AtomicBool::new(false));

    let idle = Duration::from_secs(service.fleet.daemon.idle_timeout_secs);
    if !idle.is_zero() {
        let reaper = Arc::clone(&live);
        let stop = Arc::clone(&shutdown);
        thread::spawn(move || {
            if let Err(err) = set_current_thread_utility_qos() {
                log_msg(
                    LogLevel::Warn,
                    "print::reaper",
                    "reaper.qos_failed",
                    err.to_string(),
                );
            }
            let mut last = None;
            while !stop.load(Ordering::Acquire) {
                thread::sleep(idle.min(MAX_IDLE_SWEEP));
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let svc = reaper.snapshot();
                if let Some(err) = new_error(&mut last, svc.disconnect_idle(idle).err()) {
                    log_msg(LogLevel::Warn, "print::reaper", "reaper.error", err);
                }
            }
        });
    }

    let watcher = Arc::clone(&live);
    let watch_stop = Arc::clone(&shutdown);
    thread::spawn(move || {
        if let Err(err) = set_current_thread_utility_qos() {
            log_msg(
                LogLevel::Warn,
                "print::plate",
                "plate_watch.qos_failed",
                err.to_string(),
            );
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
                log_msg(LogLevel::Warn, "print::plate", "plate_watch.error", err);
            }
            if let Some(err) = new_error(&mut last_printers, printers) {
                log_msg(
                    LogLevel::Warn,
                    "print::plate",
                    "plate_watch.printer_error",
                    err,
                );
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
            log_msg(
                LogLevel::Info,
                "print::ctl",
                "ctl.standalone_mode",
                err.to_string(),
            );
            None
        }
    };

    let _mux_bridge = spawn_mux_bridge_with_gate(
        Arc::clone(&live),
        &paths,
        Arc::clone(&owod_connected),
        Arc::clone(&shutdown),
    );
    let _terminal_bridge = spawn_terminal_bridge_with_gate(
        Arc::clone(&live),
        &paths,
        owod_connected,
        Arc::clone(&shutdown),
    );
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
                    log_msg(
                        LogLevel::Warn,
                        "print::ipc",
                        "ipc.connection_rejected",
                        err.to_string(),
                    );
                    // Avoid a hot loop if accept keeps failing (e.g. fd exhaustion).
                    thread::sleep(Duration::from_millis(50));
                }
            }
            Ok(_) => {}
            Err(err) => {
                log_msg(
                    LogLevel::Warn,
                    "print::ipc",
                    "ipc.accept_poll_error",
                    err.to_string(),
                );
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
    live.snapshot().disconnect_all();
    log_msg(
        LogLevel::Info,
        "print::daemon",
        "daemon.shutdown",
        "drained cleanly, exiting 0",
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use owo_print_core::InMemoryCredentialStore;

    fn args(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_daemon_cli_flags() {
        assert_eq!(
            parse_cli_args(args(&[])),
            Ok(DaemonAction::Serve { launchd: false })
        );
        assert_eq!(
            parse_cli_args(args(&["--launchd"])),
            Ok(DaemonAction::Serve { launchd: true })
        );
        assert_eq!(
            parse_cli_args(args(&["--install-launchagent"])),
            Ok(DaemonAction::InstallLaunchAgent)
        );
        assert_eq!(
            parse_cli_args(args(&["--print-launchagent"])),
            Ok(DaemonAction::PrintLaunchAgent)
        );
        assert_eq!(
            parse_cli_args(args(&["--version"])),
            Ok(DaemonAction::Version)
        );
        assert_eq!(parse_cli_args(args(&["-V"])), Ok(DaemonAction::Version));
        assert_eq!(parse_cli_args(args(&["--help"])), Ok(DaemonAction::Help));
        assert_eq!(parse_cli_args(args(&["-h"])), Ok(DaemonAction::Help));
        assert_eq!(
            parse_cli_args(args(&["--pair-keychain", "h2c-desk"])),
            Ok(DaemonAction::PairKeychain("h2c-desk".to_owned()))
        );
        assert!(parse_cli_args(args(&["--pair-keychain"])).is_err());
        assert!(parse_cli_args(args(&["--launchd", "--version"])).is_err());
        assert!(parse_cli_args(args(&["--bogus"])).is_err());
    }

    #[test]
    fn pair_keychain_stores_secret_without_echoing_it() -> Result<(), Box<dyn std::error::Error>> {
        let fleet = FleetConfig::from_toml(
            r#"
schema_version = 1
default_printer = "h2c-desk"

[printers.h2c-desk]
label = "H2C Desk"
lan_ip = "192.168.1.50"
serial = "01P00A450100001"
model = "bambu-h2c"
backend = "bambu-lan"

[printers.studio]
label = "Studio H2C"
lan_ip = "192.168.1.51"
serial = "01P00A450100002"
keychain_account = "studio-h2c"
model = "bambu-h2c"
backend = "bambu-lan"
"#,
        )?;
        let store = InMemoryCredentialStore::new();
        let secret = "12345678";
        let out = pair_keychain_with("h2c-desk", &fleet, &store, || {
            AccessCode::new(secret.to_owned()).map_err(|err| err.to_string())
        })?;
        assert!(out.contains("h2c-desk"), "output: {out}");
        assert!(!out.contains(secret), "output must never echo access code");
        let stored = store
            .get_access_code("01P00A450100001")?
            .ok_or("expected stored access code for serial")?;
        assert_eq!(stored.expose_secret(), secret);

        // When keychain_account is set, pairing stores under keychain_account.
        pair_keychain_with("studio", &fleet, &store, || {
            AccessCode::new("87654321".to_owned()).map_err(|err| err.to_string())
        })?;
        let studio_stored = store
            .get_access_code("studio-h2c")?
            .ok_or("expected stored access code for keychain_account")?;
        assert_eq!(studio_stored.expose_secret(), "87654321");

        // Unknown printer fails closed without prompting.
        assert!(
            pair_keychain_with("missing", &fleet, &store, || {
                Err("must not prompt for unknown printer".to_owned())
            })
            .is_err()
        );

        let err = pair_keychain_with("../bad-secret", &fleet, &store, || {
            Err("must not prompt on invalid id".to_owned())
        })
        .err()
        .ok_or("expected invalid id error")?;
        assert!(
            !err.contains("../bad-secret"),
            "error must not quote rejected input: {err}"
        );
        Ok(())
    }
}
