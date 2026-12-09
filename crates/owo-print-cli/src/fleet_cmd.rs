// SPDX-License-Identifier: Apache-2.0

//! `owo-print fleet list|add|set-default|test`: edits `print.toml` under an exclusive `flock`,
//! keeping its comments and layout, re-validates the result through [`FleetConfig::from_toml`],
//! and writes it atomically `0600`. Access Codes go only to the [`CredentialStore`], never to
//! argv, TOML or output.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use owo_print_core::{
    AccessCode, CredentialStore, FleetConfig, LanIpValidator, MAX_CONFIG_TOML_BYTES,
    PRINT_SCHEMA_VERSION, PrinterBackendKind, PrinterId, PrinterProfile,
};
use toml_edit::{DocumentMut, Item, Table, value};
use zeroize::Zeroizing;

use crate::secure_fs::{read_private_file, try_lock_exclusive, write_atomic_private};
use crate::service::{backend_for_profile, first_report, runtime};

/// Usage for `owo-print fleet help` and bad arguments.
pub const FLEET_USAGE: &str = "\
usage:
  owo-print fleet list
  owo-print fleet add <ID> --ip <LAN_IPV4> --serial <SERIAL> --model <MODEL>
                      [--label <LABEL>] [--backend bambu-lan|klipper-moonraker]
                      [--tls-cert-sha256 <HEX64>] [--camera-port <1-65535>]
                      [--access-code]
  owo-print fleet set-default <ID>
  owo-print fleet test <ID>

MODEL: bambu-h2c | bambu-h2d | bambu-x1c | bambu-p1s | bambu-a1 | klipper | custom
--camera-port: the camera's TLS port (Bambu: 322 RTSPS or 6000 JPEG, default by model;
klipper-moonraker: the webcam's TLS front, default 443).
--access-code takes no value: the code (for klipper-moonraker, the Moonraker API key) is
read from a hidden prompt (or one line of stdin) and stored in the macOS Keychain, never in
print.toml.
owo-printd hot-reloads print.toml automatically via kqueue and owod config.changed.
";

/// Refusal for anything unparsable. Never quotes the argument: it could be a pasted secret.
const UNRECOGNIZED: &str = "unrecognized fleet arguments (run `owo-print fleet help`)";

/// Refusal for an existing `print.toml` that fails validation. Never quotes the parser error:
/// TOML errors echo source lines, which could hold a secret pasted into the file.
const INVALID_EXISTING: &str =
    "print.toml failed FleetConfig validation; fix it by hand before using `owo-print fleet`";

/// Longest Access Code line read; codes are at most 32 bytes.
const MAX_CODE_LINE: usize = 64;

/// What a fleet command needs from the outside world; tests swap in fakes.
pub struct FleetEnv<'a> {
    /// `print.toml`; its sibling `print.toml.lock` carries the `flock`.
    pub config: PathBuf,
    /// Where `add --access-code` stores the code and `test` reads it.
    pub credentials: Arc<dyn CredentialStore>,
    /// Asks the human for an Access Code (hidden prompt or stdin in production).
    pub read_access_code: &'a mut dyn FnMut() -> Result<AccessCode, String>,
}

/// Runs `owo-print fleet <args…>` and returns the text for stdout.
///
/// Error text never quotes an argument that failed validation.
pub fn run(args: &[String], env: FleetEnv<'_>) -> Result<String, String> {
    match args {
        [cmd] if ["help", "-h", "--help"].contains(&cmd.as_str()) => Ok(FLEET_USAGE.to_owned()),
        [cmd] if cmd == "list" => list(&env.config),
        [cmd, id] if cmd == "set-default" => set_default(&env.config, id),
        [cmd, id] if cmd == "test" => test(&env.config, id, env.credentials),
        [cmd, rest @ ..] if cmd == "add" => add(parse_add(rest)?, env),
        _ => Err(UNRECOGNIZED.to_owned()),
    }
}

/// Reads one Access Code from fd 0: a hidden prompt on a terminal, else one line of piped input.
///
/// Reads the fd directly into a zeroized buffer, bypassing std's stdin buffer, so no unzeroized
/// copy of the code is left behind. Fails on a terminal error, a line over 63 bytes, a read
/// error, or a code `AccessCode` rejects; the terminal mode is restored in every case.
pub fn prompt_access_code() -> Result<AccessCode, String> {
    let hidden = EchoOff::on_stdin_tty().map_err(|err| format!("terminal: {err}"))?;
    if hidden.is_some() {
        eprint!("Printer Access Code (input hidden): ");
    }
    let mut buf = Zeroizing::new([0u8; MAX_CODE_LINE]);
    let mut len = 0;
    let read = loop {
        let Some(slot) = buf.get_mut(len..=len) else {
            break Err("Access Code line too long".to_owned());
        };
        // SAFETY: `slot` is one valid, writable byte owned by `buf` for the whole call.
        match unsafe { libc::read(libc::STDIN_FILENO, slot.as_mut_ptr().cast(), 1) } {
            0 => break Ok(()),
            1 if slot == b"\n" => break Ok(()),
            1 => len += 1,
            _ => {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted {
                    break Err(format!("reading Access Code: {err}"));
                }
            }
        }
    };
    if hidden.is_some() {
        eprintln!();
    }
    drop(hidden);
    read?;
    let line = buf.get(..len).unwrap_or_default();
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    // `AccessCode::new` owns and zeroizes this copy on drop or rejection.
    let code = String::from_utf8(line.to_vec()).map_err(|err| {
        let mut bytes = err.into_bytes();
        zeroize::Zeroize::zeroize(&mut bytes);
        "Access Code must be printable ASCII".to_owned()
    })?;
    AccessCode::new(code).map_err(|err| err.to_string())
}

/// Turns off echo and signal keys on stdin while held; restores the saved mode on drop.
///
/// With `ISIG` off, Ctrl-C arrives as a byte the Access Code check rejects, so the prompt
/// returns normally and the terminal is restored instead of being left without echo.
struct EchoOff(libc::termios);

impl EchoOff {
    /// `None` when stdin is not a terminal (piped input needs no hiding).
    fn on_stdin_tty() -> io::Result<Option<Self>> {
        // SAFETY: `isatty` only inspects the fd number.
        if unsafe { libc::isatty(libc::STDIN_FILENO) } != 1 {
            return Ok(None);
        }
        // SAFETY: an all-zero `termios` is a valid plain-data value that `tcgetattr` overwrites.
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `saved` is a valid, writable `termios` for the whole call.
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut saved) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut hidden = saved;
        hidden.c_lflag &= !(libc::ECHO | libc::ISIG);
        // SAFETY: `hidden` is a valid `termios` copied from the terminal's own settings.
        if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &hidden) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Some(Self(saved)))
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        // SAFETY: `self.0` is the `termios` `tcgetattr` returned for this same fd.
        if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.0) } != 0 {
            eprintln!(
                "warning: could not restore terminal echo ({}); run `stty sane`",
                io::Error::last_os_error()
            );
        }
    }
}

/// Parsed `fleet add` arguments.
struct AddArgs {
    /// Key under `[printers]`.
    id: PrinterId,
    /// `(schema key, value)` pairs for the new `[printers.<id>]` table.
    fields: Vec<(&'static str, String)>,
    /// `--camera-port`, written as a TOML integer.
    camera_port: Option<u16>,
    /// `--access-code` was given.
    access_code: bool,
}

impl AddArgs {
    /// The value given for `key`, if any.
    fn get(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// Parses `<ID> --flag value …`. `--ip` and `--camera-port` (1-65535) are checked here; other
/// field values are checked against the schema later, on the whole rendered file.
///
/// Fails on an unknown flag, a flag without a value or given twice, or a missing required
/// flag, never quoting the rejected value.
fn parse_add(args: &[String]) -> Result<AddArgs, String> {
    let [id, rest @ ..] = args else {
        return Err(UNRECOGNIZED.to_owned());
    };
    let id = PrinterId::parse(id)
        .map_err(|_| "<ID> must match ^[a-z0-9][a-z0-9_-]{0,31}$".to_owned())?;
    let mut fields: Vec<(&'static str, String)> = Vec::new();
    let mut access_code = false;
    let mut camera_port = None;
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        let key = match flag.as_str() {
            "--access-code" => {
                access_code = true;
                continue;
            }
            "--ip" => "lan_ip",
            "--serial" => "serial",
            "--model" => "model",
            "--label" => "label",
            "--backend" => "backend",
            "--tls-cert-sha256" => "tls_cert_sha256",
            "--camera-port" => {
                let port = it
                    .next()
                    .and_then(|v| v.parse::<u16>().ok())
                    .filter(|p| *p > 0)
                    .ok_or("--camera-port needs a port 1-65535")?;
                if camera_port.is_some() {
                    return Err("--camera-port given more than once".to_owned());
                }
                camera_port = Some(port);
                continue;
            }
            _ => return Err(UNRECOGNIZED.to_owned()),
        };
        let v = it
            .next()
            .filter(|v| !v.starts_with("--"))
            .ok_or_else(|| format!("{flag} needs a value"))?;
        if fields.iter().any(|(k, _)| *k == key) {
            return Err(format!("{flag} given more than once"));
        }
        fields.push((key, v.clone()));
    }
    if !fields.iter().any(|(k, _)| *k == "backend") {
        fields.push(("backend", "bambu-lan".to_owned()));
    }
    let args = AddArgs {
        id,
        fields,
        camera_port,
        access_code,
    };
    for (key, flag) in [
        ("lan_ip", "--ip"),
        ("serial", "--serial"),
        ("model", "--model"),
    ] {
        if args.get(key).is_none() {
            return Err(format!("{flag} is required"));
        }
    }
    LanIpValidator::parse(args.get("lan_ip").unwrap_or_default()).map_err(|_| {
        "--ip must be a pinned RFC 1918 or link-local IPv4 literal (public, CGNAT, loopback, \
         metadata, IPv6 and hostnames are refused)"
            .to_owned()
    })?;
    Ok(args)
}

/// `print.toml.lock` beside `config`.
fn lock_path(config: &Path) -> PathBuf {
    let mut name = config.as_os_str().to_owned();
    name.push(".lock");
    PathBuf::from(name)
}

/// Takes the `print.toml` lock without waiting; the lock holds until the returned file drops.
///
/// Fails when another fleet command holds it, or when the lock file or its dir is refused.
fn lock(config: &Path) -> Result<std::fs::File, String> {
    try_lock_exclusive(&lock_path(config))
        .map_err(|err| format!("print.toml lock: {err}"))?
        .ok_or_else(|| "another `owo-print fleet` command is editing print.toml".to_owned())
}

/// Reads and validates `print.toml` as both the typed config and the editable document (so
/// edits keep comments and keys the typed config drops). A missing file is an empty fleet.
fn load(config: &Path) -> Result<(FleetConfig, DocumentMut), String> {
    let raw = read_private_file(config, MAX_CONFIG_TOML_BYTES as u64)
        .map_err(|err| format!("print.toml unreadable: {err}"))?;
    let Some(raw) = raw else {
        let mut doc = DocumentMut::new();
        doc["schema_version"] = value(i64::from(PRINT_SCHEMA_VERSION));
        return Ok((FleetConfig::default(), doc));
    };
    let fleet = FleetConfig::from_toml(&raw).map_err(|_| INVALID_EXISTING.to_owned())?;
    let doc = raw
        .parse::<DocumentMut>()
        .map_err(|_| INVALID_EXISTING.to_owned())?;
    Ok((fleet, doc))
}

/// Renders `doc` and proves it loads back through [`FleetConfig::from_toml`].
///
/// The loader's error is withheld: it quotes the value that failed, which could be a secret
/// typed into the wrong flag.
fn render(doc: &DocumentMut) -> Result<String, String> {
    let rendered = doc.to_string();
    FleetConfig::from_toml(&rendered).map_err(|_| {
        "refusing to write print.toml: the new profile fails the print.toml schema \
         (check --serial, --model, --label, --backend, --tls-cert-sha256 and --camera-port; see `owo-print fleet help`)"
            .to_owned()
    })?;
    Ok(rendered)
}

/// The profile named `id`, or an error that does not quote it.
fn find<'a>(fleet: &'a FleetConfig, id: &str) -> Result<&'a PrinterProfile, String> {
    fleet
        .printers
        .iter()
        .find(|p| p.id.as_str() == id)
        .ok_or_else(|| "no such printer in print.toml (see `owo-print fleet list`)".to_owned())
}

/// One line per printer, `*` marking the default. Never creates `print.toml`.
fn list(config: &Path) -> Result<String, String> {
    let (fleet, _) = load(config)?;
    if fleet.printers.is_empty() {
        return Ok("no printers configured (add one with `owo-print fleet add`)\n".to_owned());
    }
    Ok(fleet
        .printers
        .iter()
        .map(|p| {
            let mark = if fleet.default_printer.as_ref() == Some(&p.id) {
                '*'
            } else {
                ' '
            };
            let backend = match p.backend {
                PrinterBackendKind::BambuLan => "bambu-lan",
                PrinterBackendKind::KlipperMoonraker => "klipper-moonraker",
            };
            format!(
                "{mark} {:<16} {:<15} {:<10} {backend:<17} {}\n",
                p.id.as_str(),
                p.lan_ip.to_string(),
                p.model.as_str(),
                p.name
            )
        })
        .collect())
}

/// Adds one printer. With `--access-code`, prompts and stores the code only after the new file
/// validates, then removes it again if the file write fails.
fn add(args: AddArgs, env: FleetEnv<'_>) -> Result<String, String> {
    let _lock = lock(&env.config)?;
    let (fleet, mut doc) = load(&env.config)?;
    let serial = args.get("serial").unwrap_or_default();
    // A serial equal to another printer's Keychain account would overwrite that printer's code.
    if fleet
        .printers
        .iter()
        .any(|p| p.keychain_account.as_deref() == Some(serial))
    {
        return Err("--serial collides with another printer's keychain_account".to_owned());
    }
    let printers = doc
        .entry("printers")
        .or_insert_with(|| {
            let mut t = Table::new();
            t.set_implicit(true);
            Item::Table(t)
        })
        .as_table_mut()
        .ok_or(INVALID_EXISTING)?;
    if printers.contains_key(args.id.as_str()) {
        return Err(format!("printer '{}' already exists", args.id));
    }
    let mut profile = Table::new();
    for (key, v) in &args.fields {
        profile.insert(key, value(v.as_str()));
    }
    if let Some(port) = args.camera_port {
        profile.insert("camera_port", value(i64::from(port)));
    }
    printers.insert(args.id.as_str(), Item::Table(profile));
    let rendered = render(&doc)?;
    let mut note = "";
    if args.access_code {
        let code = (env.read_access_code)()?;
        env.credentials
            .set_access_code(serial, &code)
            .map_err(|err| err.to_string())?;
        note = "; Access Code stored in Keychain";
    }
    if let Err(err) = write_atomic_private(&env.config, rendered.as_bytes()) {
        if args.access_code
            && let Err(undo) = env.credentials.delete_access_code(serial)
        {
            eprintln!("warning: could not remove the stored Access Code: {undo}");
        }
        return Err(format!("print.toml: {err}"));
    }
    Ok(format!(
        "OK: added printer '{}'{note}; restart owo-printd to load it\n",
        args.id
    ))
}

/// Points `default_printer` at an existing printer, under the lock.
///
/// Fails if `id` is not configured, the file is invalid, or the write fails.
fn set_default(config: &Path, id: &str) -> Result<String, String> {
    let _lock = lock(config)?;
    let (fleet, mut doc) = load(config)?;
    let id = find(&fleet, id)?.id.to_string();
    doc["default_printer"] = value(id.as_str());
    write_atomic_private(config, render(&doc)?.as_bytes())
        .map_err(|err| format!("print.toml: {err}"))?;
    Ok(format!(
        "OK: default printer is '{id}'; restart owo-printd to load it\n"
    ))
}

/// Connects to one printer through its backend (strict `LanGuard` inside) and waits for the
/// first telemetry report, bounded by `[daemon].connect_timeout_ms`, then disconnects.
///
/// Fails for an unknown `id`, a backend that cannot be built, or a failed or timed-out probe.
fn test(config: &Path, id: &str, credentials: Arc<dyn CredentialStore>) -> Result<String, String> {
    let (fleet, _) = load(config)?;
    let profile = find(&fleet, id)?;
    let backend = backend_for_profile(profile, credentials).map_err(|err| err.to_string())?;
    let limit = Duration::from_millis(fleet.daemon.connect_timeout_ms);
    let probe = first_report(backend.as_ref(), &profile.id, limit);
    if let Err(err) = runtime().and_then(|rt| {
        rt.block_on(backend.disconnect())
            .map_err(|err| err.to_string())
    }) {
        eprintln!("warning: disconnect from '{}' failed: {err}", profile.id);
    }
    let telemetry = probe.map_err(|err| format!("printer '{}': {err}", profile.id))?;
    Ok(format!(
        "OK: '{}' answered at {} (gcode_state: {})\n",
        profile.id,
        profile.lan_ip,
        telemetry.gcode_state.as_str()
    ))
}
