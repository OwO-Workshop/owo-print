// SPDX-License-Identifier: Apache-2.0

use std::env;
use std::io;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use owo_print_cli::cad_cmd;
use owo_print_cli::daemon::with_configured_socket;
use owo_print_cli::fleet_cmd::{self, FleetEnv};
use owo_print_cli::ipc::RpcClient;
use owo_print_cli::mcp::McpBridge;
use owo_print_cli::paths::Paths;
use owo_print_cli::queue_cmd::{self, CallFn};
use owo_print_cli::queue_tools::tool_result;
use owo_print_cli::ui_cmd;
use owo_print_core::{LanIpValidator, MacOsKeychainStore, PrinterId};

/// Crate version, printed by `--version`.
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Bound on connecting to `owo-printd` and staging one card (snapshot plus `.3mf` hashing).
const STAGE_TIMEOUT: Duration = Duration::from_secs(60);

/// Bound on one `cad-to-plate` call: a STEP slice and its STL retry at the largest
/// `[slicer].timeout_secs` (1800 s each), plus a minute to stage.
const CAD_TIMEOUT: Duration = Duration::from_secs(2 * 1800 + 60);

/// Usage text for `--help` and a bare `owo-print`.
const HELP_TEXT: &str = "\
owo-print — 100% local, LAN-only 3D printer CLI for Apple Silicon Macs (The OwO Line)

USAGE:
  owo-print [OPTIONS] [COMMAND]

OPTIONS:
  -h, --help                 Show this help message
  -V, --version              Show version information

COMMANDS:
  validate-ip <IPV4>         Validate a pinned RFC 1918 / link-local LAN printer IP
  validate-id <PRINTER_ID>   Validate a canonical printer profile ID
  mcp                        Serve owo_print_* MCP over stdio (bridges to owo-printd)
  queue <COMMAND>            Local print queue and build-plate gate via owo-printd
  cad-to-plate <ARGS>        Slice + slot-plan a build123d plate via owo-printd (--help)
  fleet <COMMAND>            list | add | set-default | test printers in print.toml
  ui [PRINTER_ID] [OPTIONS]  Open the OwO Print dashboard via `owo ui print --detach`
";

/// Result of a one-shot subcommand, kept as text so tests can assert on it without a process.
#[derive(Debug, PartialEq, Eq)]
enum CommandOutput {
    /// Text for stdout; exit 0.
    Ok(String),
    /// Text for stderr; exit 1.
    Err(String),
}

/// Parses argv (program name first) and runs a one-shot subcommand.
///
/// `mcp` is not handled here: `main` routes it to `run_mcp` before this runs.
fn run_args<I, S>(args: I) -> CommandOutput
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let collected: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    let tail = collected.get(1..).unwrap_or(&[]);

    match tail {
        [] => CommandOutput::Ok(HELP_TEXT.to_owned()),
        [flag] if flag == "-h" || flag == "--help" => CommandOutput::Ok(HELP_TEXT.to_owned()),
        [flag] if flag == "-V" || flag == "--version" => {
            CommandOutput::Ok(format!("owo-print {VERSION}\n"))
        }
        [cmd, value] if cmd == "validate-ip" => match LanIpValidator::parse(value) {
            Ok(ip) => CommandOutput::Ok(format!("OK: {ip} is a valid LAN-only printer IP\n")),
            Err(err) => CommandOutput::Err(format!("error: {err}\n")),
        },
        [cmd, value] if cmd == "validate-id" => match PrinterId::parse(value) {
            Ok(id) => CommandOutput::Ok(format!("OK: {id} is a valid printer ID\n")),
            Err(err) => CommandOutput::Err(format!("error: {err}\n")),
        },
        _ => CommandOutput::Err(
            "error: unrecognized arguments (run `owo-print --help`)\n".to_owned(),
        ),
    }
}

/// Serves the `owo_print_*` MCP stdio bridge until stdin closes.
///
/// Prints the error and exits non-zero if paths cannot resolve or the bridge fails.
fn run_mcp() -> ExitCode {
    let served = Paths::from_env()
        .and_then(with_configured_socket)
        .map_err(|err| err.to_string())
        .and_then(|paths| {
            McpBridge::new(&paths)
                .serve(io::stdin().lock(), io::stdout().lock())
                .map_err(|err| err.to_string())
        });
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Runs a socket subcommand (`queue`, `cad-to-plate`) against `owo-printd`.
///
/// `run` gets the configured [`Paths`] and a call fn that opens one RPC connection per tool
/// call with `timeout`; its text goes to stdout (exit 0), any error to stderr (exit 1).
fn run_socket_cmd(
    run: impl FnOnce(&Paths, &mut CallFn<'_>) -> Result<String, String>,
    timeout: Duration,
) -> ExitCode {
    let out = Paths::from_env()
        .and_then(with_configured_socket)
        .map_err(|err| err.to_string())
        .and_then(|paths| {
            let socket = paths.socket();
            run(&paths, &mut |tool, tool_args| {
                let mut client = RpcClient::connect(&socket, timeout)
                    .map_err(|err| format!("owo-printd unreachable ({err}); is it running?"))?;
                let result = client
                    .call_tool(tool, tool_args)
                    .map_err(|err| err.to_string())?;
                tool_result(result)
            })
        });
    match out {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Runs `owo-print fleet …` against `print.toml` and the macOS Keychain.
fn run_fleet(args: &[String]) -> ExitCode {
    let out = Paths::from_env()
        .map_err(|err| err.to_string())
        .and_then(|paths| {
            fleet_cmd::run(
                args,
                FleetEnv {
                    config: paths.print_config(),
                    credentials: Arc::new(MacOsKeychainStore::new()),
                    read_access_code: &mut fleet_cmd::prompt_access_code,
                },
            )
        });
    match out {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Runs `owo-print ui …` by delegating to `owo ui print --detach`.
fn run_ui(args: &[String]) -> ExitCode {
    match ui_cmd::run(args) {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match args.get(1..).unwrap_or(&[]) {
        [cmd] if cmd == "mcp" => return run_mcp(),
        [cmd, rest @ ..] if cmd == "queue" => {
            return run_socket_cmd(|_, call| queue_cmd::run(rest, call), STAGE_TIMEOUT);
        }
        [cmd, rest @ ..] if cmd == "cad-to-plate" => {
            return run_socket_cmd(
                |paths, call| cad_cmd::run(rest, &paths.builds_dir(), call),
                CAD_TIMEOUT,
            );
        }
        [cmd, rest @ ..] if cmd == "fleet" => return run_fleet(rest),
        [cmd, rest @ ..] if cmd == "ui" => return run_ui(rest),
        _ => {}
    }
    match run_args(&args) {
        CommandOutput::Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        CommandOutput::Err(err) => {
            eprint!("{err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prints_version_and_help() {
        assert_eq!(
            run_args(["owo-print", "--version"]),
            CommandOutput::Ok(format!("owo-print {VERSION}\n"))
        );
        assert_eq!(
            run_args(["owo-print", "-V"]),
            CommandOutput::Ok(format!("owo-print {VERSION}\n"))
        );
        assert_eq!(
            run_args(["owo-print", "--help"]),
            CommandOutput::Ok(HELP_TEXT.to_owned())
        );
        assert_eq!(
            run_args(["owo-print"]),
            CommandOutput::Ok(HELP_TEXT.to_owned())
        );
    }

    #[test]
    fn validates_lan_ip_and_printer_id_via_cli() {
        assert_eq!(
            run_args(["owo-print", "validate-ip", "192.168.1.50"]),
            CommandOutput::Ok("OK: 192.168.1.50 is a valid LAN-only printer IP\n".to_owned())
        );
        assert!(matches!(
            run_args(["owo-print", "validate-ip", "8.8.8.8"]),
            CommandOutput::Err(_)
        ));
        assert_eq!(
            run_args(["owo-print", "validate-id", "h2c-desk"]),
            CommandOutput::Ok("OK: h2c-desk is a valid printer ID\n".to_owned())
        );
        assert!(matches!(
            run_args(["owo-print", "validate-id", "../bad"]),
            CommandOutput::Err(_)
        ));
    }
}
