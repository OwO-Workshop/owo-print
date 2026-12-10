// SPDX-License-Identifier: Apache-2.0

//! Runtime, backend construction, Klipper upload/start, G-code heater validation, and atomic file helpers.

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use owo_print_bambu::{BambuLanBackend, MoonrakerBackend};
use owo_print_core::{
    CredentialStore, PrintError, PrinterBackend, PrinterBackendKind, PrinterCommand, PrinterId,
    PrinterProfile, PrinterTelemetry, ProjectFileRequest, StagedAction, TempCaps, system_unix_ms,
};
use owo_print_slicer::MAX_ARCHIVE_FILE_BYTES;
use sha2::{Digest, Sha256};

use super::args::StartArgs;
use super::{MAX_ARTIFACT_NAME_BYTES, PrintService};

impl PrintService {
    /// Disconnects every registered printer backend cleanly (signalling MQTT / Moonraker
    /// shutdown channels) during graceful daemon shutdown (`lifecycle.quit` / `update.drain`).
    pub fn disconnect_all(&self) {
        let Ok(rt) = runtime() else {
            return;
        };
        for (id, backend) in &self.backends {
            if let Err(err) = rt.block_on(backend.disconnect()) {
                crate::logging::warn(
                    "print::daemon",
                    "shutdown_disconnect",
                    format!("{id}: {err}"),
                );
            }
        }
    }
}

/// Process-wide runtime that owns every backend's background tasks (MQTT event loops).
static RUNTIME: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();

/// Per-process counter that makes `unique_stem` collision-free within one millisecond.
static UNIQUE: AtomicU64 = AtomicU64::new(0);

/// The shared multi-thread runtime, built on first use. Anything that drives a backend
/// (connect, commands, uploads) must run on it so MQTT event loops outlive the call.
pub fn runtime() -> Result<&'static tokio::runtime::Runtime, String> {
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("owo-printd-io")
                .enable_all()
                .build()
                .map_err(|err| format!("printer runtime: {err}"))
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// Connects `backend` and waits for its first telemetry report, all within `limit`, on the shared
/// printer runtime.
///
/// Fails with the backend's connect error, a closed telemetry channel, or a timeout message
/// naming `id`. Leaves the connection open; callers disconnect when they are done.
pub fn first_report(
    backend: &dyn PrinterBackend,
    id: &PrinterId,
    limit: Duration,
) -> Result<PrinterTelemetry, String> {
    runtime()?.block_on(async {
        let live = async {
            backend.connect().await.map_err(|err| err.to_string())?;
            let mut rx = backend.telemetry_receiver();
            loop {
                if let Some(t) = rx.borrow_and_update().clone() {
                    return Ok(t);
                }
                rx.changed()
                    .await
                    .map_err(|_| "telemetry channel closed".to_owned())?;
            }
        };
        tokio::time::timeout(limit, live).await.map_err(|_| {
            format!(
                "timed out after {} ms connecting to '{id}' or waiting for its first report",
                limit.as_millis(),
            )
        })?
    })
}

/// The backend for one profile: `bambu-lan` gets [`BambuLanBackend`], `klipper-moonraker`
/// gets [`MoonrakerBackend`] (pinned HTTPS only).
///
/// Opens no connection. Fails with the backend's constructor error, such as `ConfigError` for a
/// malformed `tls_cert_sha256` or a non-LAN address.
pub fn backend_for_profile(
    profile: &PrinterProfile,
    credentials: Arc<dyn CredentialStore>,
) -> Result<Arc<dyn PrinterBackend>, PrintError> {
    match profile.backend {
        PrinterBackendKind::BambuLan => Ok(Arc::new(BambuLanBackend::from_profile(
            profile,
            credentials,
        )?)),
        PrinterBackendKind::KlipperMoonraker => Ok(Arc::new(MoonrakerBackend::from_profile(
            profile,
            credentials,
        )?)),
    }
}

/// A card for `profile` with no upload, snapshot, or telemetry yet.
pub(crate) fn action(
    tool: &str,
    profile: &PrinterProfile,
    commands: Vec<PrinterCommand>,
    summary: String,
    danger: bool,
) -> StagedAction {
    StagedAction {
        tool: tool.to_owned(),
        printer_id: profile.id.clone(),
        commands,
        upload: None,
        summary,
        danger,
        camera_snapshot: None,
        current_telemetry: None,
        printer_lan_ip: profile.lan_ip,
        printer_backend: Some(profile.backend),
        camera_required: false,
        camera_error: None,
    }
}

/// The start request and card summary for a `klipper-moonraker` printer, after checking the
/// staged `.gcode`'s heater targets against the model's caps (see [`gcode_heater_targets`]).
///
/// A plain `.gcode` has one plate and Moonraker has no AMS, timelapse or leveling switch, so
/// asking for any of them is refused rather than silently dropped.
pub(super) fn klipper_start(
    profile: &PrinterProfile,
    staged: &Path,
    file: &str,
    args: &StartArgs,
) -> Result<(ProjectFileRequest, String), String> {
    let bambu_only = args.plate_index.is_some_and(|p| p != 1)
        || args.ams_mapping.is_some()
        || [args.use_ams, args.timelapse, args.bed_leveling].contains(&Some(true));
    if bambu_only {
        return Err(
            "klipper-moonraker printers print a plain .gcode: plate_index must be 1, and \
             ams_mapping, use_ams, timelapse and bed_leveling are not supported"
                .to_owned(),
        );
    }
    let request = ProjectFileRequest {
        file: file.to_owned(),
        plate_index: 1,
        use_ams: false,
        ams_mapping: None,
        bed_leveling: false,
        flow_calibration: false,
        vibration_calibration: false,
        layer_inspect: false,
        timelapse: false,
    };
    let (nozzle, bed) = gcode_heater_targets(staged, &TempCaps::for_model(&profile.model))?;
    let summary = format!(
        "Upload {file} and start it on {} (Klipper; max targets nozzle {nozzle} C, bed {bed} C)",
        profile.id
    );
    Ok((request, summary))
}

/// The highest nozzle and bed targets a `.gcode` sets, each checked against `caps`.
///
/// Reads `M104`/`M109` (nozzle), `M140`/`M190` (bed) `S`/`R` values, `SET_HEATER_TEMPERATURE`
/// targets (any heater other than `extruder*` or `heater_bed` is held to the chamber cap), and
/// the usual `BED`/`EXTRUDER`/`HOTEND`/`NOZZLE` (`_TEMP`) parameters of a `PRINT_START` /
/// `START_PRINT` macro call. Comments after `;` are ignored. Returns `(nozzle, bed)` in whole
/// degrees, 0 when unset.
///
/// Opens `path` without following a symlink and reads at most [`MAX_ARCHIVE_FILE_BYTES`].
/// Fails on an over-cap or non-numeric target (the quoted line cut to 80 characters), a
/// `TARGET` for any other heater above the chamber cap, a symlink or non-regular file, or a
/// read error.
/// Targets set inside printer-side macros are Klipper's own `max_temp` to enforce.
pub(crate) fn gcode_heater_targets(path: &Path, caps: &TempCaps) -> Result<(u16, u16), String> {
    let file = open_regular(path).map_err(|err| format!(".gcode unreadable: {err}"))?;
    let (mut nozzle, mut bed) = (0u16, 0u16);
    for line in io::BufReader::new(file.take(MAX_ARCHIVE_FILE_BYTES)).split(b'\n') {
        let line = line.map_err(|err| format!(".gcode unreadable: {err}"))?;
        let text = String::from_utf8_lossy(&line);
        let code = text
            .split(';')
            .next()
            .unwrap_or_default()
            .to_ascii_uppercase();
        let mut words = code.split_whitespace();
        let Some(command) = words.next() else {
            continue;
        };
        let macro_call = matches!(command, "PRINT_START" | "START_PRINT");
        let mut heater = String::new();
        for word in words {
            let (key, value) = match word.split_once('=') {
                Some((key, value)) => (key, value),
                None => word.split_at(word.len().min(1)),
            };
            if key == "HEATER" {
                heater = value.to_owned();
                continue;
            }
            let kind = match (command, key) {
                ("M104" | "M109", "S" | "R") => "nozzle",
                ("M140" | "M190", "S" | "R") => "bed",
                ("SET_HEATER_TEMPERATURE", "TARGET") => match heater.as_str() {
                    "HEATER_BED" => "bed",
                    h if h.starts_with("EXTRUDER") => "nozzle",
                    _ => "chamber",
                },
                _ if macro_call && ["BED", "BED_TEMP", "BED_TEMPERATURE"].contains(&key) => "bed",
                _ if macro_call
                    && [
                        "EXTRUDER",
                        "EXTRUDER_TEMP",
                        "EXTRUDER_TEMPERATURE",
                        "HOTEND",
                        "HOTEND_TEMP",
                        "NOZZLE",
                        "NOZZLE_TEMP",
                    ]
                    .contains(&key) =>
                {
                    "nozzle"
                }
                _ => continue,
            };
            let target: f64 = value.parse().map_err(|_| {
                format!(
                    ".gcode has a non-numeric {kind} target in '{}'",
                    text.trim().chars().take(80).collect::<String>()
                )
            })?;
            let checked = match kind {
                "nozzle" => caps.validate_nozzle(target.ceil()),
                "bed" => caps.validate_bed(target.ceil()),
                _ => caps.validate_chamber(target.ceil()),
            }
            .map_err(|err| format!(".gcode: {err}"))?;
            match kind {
                "nozzle" => nozzle = nozzle.max(checked),
                "bed" => bed = bed.max(checked),
                _ => {}
            }
        }
    }
    Ok((nozzle, bed))
}

/// Requires a `.gcode.3mf` name of `[A-Za-z0-9._-]`, not hidden, at most 128 bytes.
pub(crate) fn artifact_name(field: &str, name: &str) -> Result<(), String> {
    named_file(field, name, ".gcode.3mf")
}

/// Requires a name ending in `extension`, of `[A-Za-z0-9._-]`, not hidden, at most 128 bytes.
pub(crate) fn named_file(field: &str, name: &str, extension: &str) -> Result<(), String> {
    let ok = name.len() <= MAX_ARTIFACT_NAME_BYTES
        && name.len() > extension.len()
        && name.ends_with(extension)
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "{field} must name a {extension} file using only [A-Za-z0-9._-] (max {MAX_ARTIFACT_NAME_BYTES} bytes)"
        ))
    }
}

/// Collision-free file stem within this process: `<unix ms>-<pid>-<counter>`.
pub(crate) fn unique_stem() -> String {
    format!(
        "{}-{}-{}",
        system_unix_ms(),
        std::process::id(),
        UNIQUE.fetch_add(1, Ordering::SeqCst)
    )
}

/// Lowercase hex encoding.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Opens `source` for reading without following a symlink or blocking on a FIFO; fails unless
/// it is a regular file.
fn open_regular(source: &Path) -> io::Result<fs::File> {
    let src = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(source)?;
    if !src.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(src)
}

/// Copies at most `max_bytes` from `source` (`O_NOFOLLOW`) into `out`, returning
/// `(sha256 hex, size)`; pass `io::sink()` to only hash.
///
/// Fails if `source` is a symlink or not a regular file, or the file is larger than
/// `max_bytes`; partial output is left for the caller to remove.
pub(crate) fn copy_hashed(
    source: &Path,
    out: &mut impl Write,
    max_bytes: u64,
) -> io::Result<(String, u64)> {
    let mut reader = open_regular(source)?.take(max_bytes + 1);
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = buf.get(..n).unwrap_or_default();
        hasher.update(chunk);
        out.write_all(chunk)?;
        size += n as u64;
    }
    if size > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file too large",
        ));
    }
    Ok((hex(&hasher.finalize()), size))
}

/// Deletes regular files in `dir` last modified more than `age` ago; failures are logged.
pub(super) fn prune_older_than(dir: &Path, age: Duration) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) => {
            crate::logging::emit_msg(
                owo_ctl::logging::LogLevel::Warn,
                "print::storage",
                "storage.prune_list_failed",
                format!("{}: {err}", dir.display()),
            );
            return;
        }
    };
    for entry in entries.flatten() {
        let stale = entry.metadata().ok().is_some_and(|m| {
            m.is_file() && m.modified().ok().and_then(|t| t.elapsed().ok()) > Some(age)
        });
        if stale && let Err(err) = fs::remove_file(entry.path()) {
            crate::logging::emit_msg(
                owo_ctl::logging::LogLevel::Warn,
                "print::storage",
                "storage.prune_remove_failed",
                format!("{}: {err}", entry.path().display()),
            );
        }
    }
}
