// SPDX-License-Identifier: Apache-2.0

//! Thin `owo-print ui` launcher wrapper delegating to `owo ui print --detach` per the
//! headless OwO Line launcher contract (`.owo-spec/products/owo-control.md` §3a).

use std::io;
use std::process::Command;

use owo_print_core::PrinterId;

/// Install command printed when `owo` is not found on `PATH`.
pub const INSTALL_HINT: &str = "brew install OwO-Workshop/owo/owo";

/// Usage text for `owo-print ui --help`.
pub const UI_HELP_TEXT: &str = "\
owo-print ui — open the OwO Print dashboard via `owo ui print --detach`

USAGE:
  owo-print ui [PRINTER_ID] [OPTIONS]

OPTIONS:
  --browser                   Open in a hardened loopback browser tab instead of OwO Mux
  --no-open                   Print the loopback URL instead of launching a browser
  --json                      Emit machine-readable launch JSON from `owo ui`
  --idle-timeout-secs <SECS>  Browser fallback idle timeout in seconds (positive integer)
  -h, --help                  Show this help message
";

/// Validates `owo-print ui` arguments and builds the exact argv vector passed to `owo`.
pub fn build_owo_ui_args(args: &[String]) -> Result<Vec<String>, String> {
    let mut printer_id: Option<PrinterId> = None;
    let mut flags: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "--browser" | "--no-open" | "--json" => {
                flags.push(arg.clone());
                i += 1;
            }
            "--idle-timeout-secs" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "--idle-timeout-secs requires a positive integer".to_owned())?;
                let secs: u64 = raw
                    .parse()
                    .map_err(|_| format!("invalid --idle-timeout-secs value '{raw}'"))?;
                if secs == 0 {
                    return Err("--idle-timeout-secs must be greater than 0".to_owned());
                }
                flags.push("--idle-timeout-secs".to_owned());
                flags.push(secs.to_string());
                i += 2;
            }
            other if other.starts_with('-') => {
                return Err(format!(
                    "unrecognized ui flag '{other}' (run `owo-print ui --help`)"
                ));
            }
            positional => {
                if printer_id.is_some() {
                    return Err(format!(
                        "unexpected extra argument '{positional}' (expected at most one printer_id)"
                    ));
                }
                let parsed = PrinterId::parse(positional)
                    .map_err(|err| format!("invalid printer_id '{positional}': {err}"))?;
                printer_id = Some(parsed);
                i += 1;
            }
        }
    }

    let target = match printer_id {
        Some(id) => format!("print/{id}"),
        None => "print".to_owned(),
    };
    let mut argv = Vec::with_capacity(3 + flags.len());
    argv.push("ui".to_owned());
    argv.push(target);
    argv.push("--detach".to_owned());
    argv.extend(flags);
    Ok(argv)
}

/// Runs `owo-print ui` using a custom launcher callback (for unit/integration tests).
pub fn run_with_launcher<F>(args: &[String], launch: F) -> Result<String, String>
where
    F: FnOnce(&[String]) -> io::Result<String>,
{
    if args.iter().any(|a| a == "-h" || a == "--help") {
        return Ok(UI_HELP_TEXT.to_owned());
    }
    let argv = build_owo_ui_args(args)?;
    match launch(&argv) {
        Ok(stdout) => Ok(stdout),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Err(format!(
            "owo CLI is not installed; install it with:\n  {INSTALL_HINT}"
        )),
        Err(err) => Err(format!("failed to run `owo {}`: {err}", argv.join(" "))),
    }
}

/// Runs `owo-print ui` by invoking `owo ui print[/<printer_id>] --detach` with explicit argv.
pub fn run(args: &[String]) -> Result<String, String> {
    run_with_launcher(args, |argv| {
        let output = Command::new("owo").args(argv).output()?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let msg = stderr.trim();
            Err(io::Error::other(if msg.is_empty() {
                format!("owo exited with status {}", output.status)
            } else {
                msg.to_owned()
            }))
        }
    })
}
