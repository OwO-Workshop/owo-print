// SPDX-License-Identifier: Apache-2.0

//! Structured JSONL logging (`owo_ctl::logging`) and `[logging]` config parsing for `owo-printd`.
//!
//! Writes `0600` `O_NOFOLLOW` JSONL records to `~/Library/Logs/OwO/print.jsonl` (`0700` dir)
//! with size-based rotation, `ADR-0002` redaction, and live level reload honoring:
//! `OWO_LOG` > `logging.services.print` > `logging.level` > `info`.

use std::collections::BTreeMap;
use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};

use owo_ctl::logging::{
    DEFAULT_MAX_FILE_MB, DEFAULT_MAX_ROTATED_FILES, LogLevel, LoggerConfig, MAX_MAX_FILE_MB,
    MAX_MAX_ROTATED_FILES, MIN_MAX_FILE_MB, MIN_MAX_ROTATED_FILES, OwoLogger,
};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::paths::{Paths, SERVICE_NAME};
use crate::secure_fs::read_private_file;

/// Upper bound on `~/.config/owo/owo.toml` size read during startup and hot reload.
pub const MAX_OWO_TOML_BYTES: u64 = 256 * 1024;

static SINK_WARNED: AtomicBool = AtomicBool::new(false);

/// Resolved `[logging]` settings extracted from `~/.config/owo/owo.toml` for `print`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoggingSettings {
    /// Effective config level (`logging.services.print` > `logging.level` > `Info`).
    pub level: LogLevel,
    /// Rotation threshold in MiB (`1..=256`).
    pub max_file_mb: u64,
    /// Rotated files retained (`1..=32`).
    pub max_rotated_files: usize,
}

impl Default for LoggingSettings {
    fn default() -> Self {
        Self {
            level: LogLevel::Info,
            max_file_mb: DEFAULT_MAX_FILE_MB,
            max_rotated_files: DEFAULT_MAX_ROTATED_FILES,
        }
    }
}

#[derive(Debug, Deserialize)]
struct OwoTomlRoot {
    #[serde(default)]
    logging: Option<OwoLoggingSection>,
}

#[derive(Debug, Deserialize)]
struct OwoLoggingSection {
    #[serde(default)]
    level: Option<String>,
    #[serde(default)]
    max_file_mb: Option<u64>,
    #[serde(default)]
    max_rotated_files: Option<usize>,
    #[serde(default)]
    services: BTreeMap<String, String>,
}

/// Parses `[logging]` from `owo.toml` (`0600` private file).
///
/// A missing file returns [`LoggingSettings::default`]. Unrelated sections in `owo.toml` are
/// ignored; invalid TOML or invalid level strings return an error so callers can keep the
/// previous level and emit a warning without disrupting the daemon.
pub fn load_logging_settings(path: &Path) -> Result<LoggingSettings, String> {
    let Some(raw) = read_private_file(path, MAX_OWO_TOML_BYTES).map_err(|err| err.to_string())?
    else {
        return Ok(LoggingSettings::default());
    };
    parse_logging_settings(&raw)
}

/// Parses `[logging]` settings from raw `owo.toml` text for service `"print"`.
pub fn parse_logging_settings(raw: &str) -> Result<LoggingSettings, String> {
    let parsed: OwoTomlRoot =
        toml::from_str(raw).map_err(|err| format!("invalid owo.toml: {err}"))?;
    let Some(section) = parsed.logging else {
        return Ok(LoggingSettings::default());
    };

    let global_level = match section.level.as_deref() {
        Some(raw_lvl) => Some(LogLevel::from_str(raw_lvl)?),
        None => None,
    };
    let service_level = match section.services.get(SERVICE_NAME) {
        Some(raw_lvl) => Some(LogLevel::from_str(raw_lvl)?),
        None => None,
    };
    let level = service_level.or(global_level).unwrap_or(LogLevel::Info);

    let max_file_mb = section
        .max_file_mb
        .unwrap_or(DEFAULT_MAX_FILE_MB)
        .clamp(MIN_MAX_FILE_MB, MAX_MAX_FILE_MB);
    let max_rotated_files = section
        .max_rotated_files
        .unwrap_or(DEFAULT_MAX_ROTATED_FILES)
        .clamp(MIN_MAX_ROTATED_FILES, MAX_MAX_ROTATED_FILES);

    Ok(LoggingSettings {
        level,
        max_file_mb,
        max_rotated_files,
    })
}

/// Extracts a target [`LogLevel`] for `"print"` from an inline `owod` `logging.changed` payload,
/// honoring `services.print` > `level`.
#[must_use]
pub fn resolve_level_from_payload(params: &Map<String, Value>) -> Option<LogLevel> {
    if let Some(svc_level) = params
        .get("services")
        .and_then(Value::as_object)
        .and_then(|s| s.get(SERVICE_NAME))
        .and_then(Value::as_str)
        .and_then(|s| LogLevel::from_str(s).ok())
    {
        return Some(svc_level);
    }
    params
        .get("level")
        .and_then(Value::as_str)
        .and_then(|s| LogLevel::from_str(s).ok())
}

/// Builds a [`LoggerConfig`] for `"print"` rooted at `paths.logs_dir()` with `[logging]`
/// defaults and `OWO_LOG` environment override.
#[must_use]
pub fn build_logger_config(paths: &Paths, settings: LoggingSettings) -> LoggerConfig {
    let mut cfg = LoggerConfig::for_service(SERVICE_NAME)
        .with_max_file_mb(settings.max_file_mb)
        .with_max_rotated_files(settings.max_rotated_files);
    cfg.level = settings.level;
    cfg.log_dir = Some(paths.logs_dir());
    cfg
}

/// Initializes the process-wide `OwoLogger` for `owo-printd` (`~/Library/Logs/OwO/print.jsonl`).
///
/// Fail-safe (`policies/logging.md` §5.1): if `owo.toml` is unreadable/invalid or logger
/// initialization fails, emits a single warning to `stderr` and continues with defaults.
pub fn init_global_logger(paths: &Paths) -> Option<&'static OwoLogger> {
    let settings = match load_logging_settings(&paths.owo_config()) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("owo-printd: [logging] config fallback to info: {err}");
            LoggingSettings::default()
        }
    };
    let cfg = build_logger_config(paths, settings);
    match OwoLogger::init_global(cfg) {
        Ok(logger) => Some(logger),
        Err(err) => {
            eprintln!("owo-printd: failed to initialize structured logger: {err}");
            None
        }
    }
}

/// Emits a structured JSONL event to the global `OwoLogger` if initialized.
///
/// On sink failure, prints a single warning to `stderr` and keeps the daemon running.
pub fn emit(level: LogLevel, target: &str, event: &str, fields: Map<String, Value>) {
    let Some(logger) = OwoLogger::global() else {
        return;
    };
    emit_to(logger, level, target, event, fields);
}

/// Emits a structured JSONL event to a specific [`OwoLogger`].
pub fn emit_to(
    logger: &OwoLogger,
    level: LogLevel,
    target: &str,
    event: &str,
    fields: Map<String, Value>,
) {
    if let Err(err) = logger.log(level, target, event, fields)
        && !SINK_WARNED.swap(true, Ordering::Relaxed)
    {
        eprintln!("owo-printd: structured log sink unavailable: {err}");
    }
}

/// Convenience helper for structured events carrying a single `message` field.
pub fn emit_msg(level: LogLevel, target: &str, event: &str, message: impl Into<String>) {
    let mut fields = Map::new();
    fields.insert("message".to_owned(), Value::String(message.into()));
    emit(level, target, event, fields);
}

/// Convenience helper for `Warn`-level structured events carrying a single `message` field.
pub fn warn(target: &str, event: &str, message: impl Into<String>) {
    emit_msg(LogLevel::Warn, target, event, message);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    use owo_ctl::logging::REDACTED;

    fn temp_home(tag: &str) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
        let root = std::env::var_os("TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let uniq = format!(
            "owo-print-log-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let dir = root.join(uniq);
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn parses_logging_precedence_service_over_global_over_default()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(parse_logging_settings("")?, LoggingSettings::default());
        assert_eq!(
            parse_logging_settings("schema_version = 1\n[theme]\npreset = \"owo_brass\"\n")?,
            LoggingSettings::default()
        );

        let global_only = parse_logging_settings(
            "schema_version = 1\n[logging]\nlevel = \"debug\"\nmax_file_mb = 25\nmax_rotated_files = 8\n",
        )?;
        assert_eq!(global_only.level, LogLevel::Debug);
        assert_eq!(global_only.max_file_mb, 25);
        assert_eq!(global_only.max_rotated_files, 8);

        let service_override = parse_logging_settings(
            "schema_version = 1\n[logging]\nlevel = \"warn\"\n[logging.services]\nprint = \"trace\"\nmux = \"error\"\n",
        )?;
        assert_eq!(service_override.level, LogLevel::Trace);

        let other_service_only = parse_logging_settings(
            "schema_version = 1\n[logging]\nlevel = \"warn\"\n[logging.services]\nmux = \"trace\"\n",
        )?;
        assert_eq!(other_service_only.level, LogLevel::Warn);

        assert!(parse_logging_settings("[logging]\nlevel = \"bogus\"\n").is_err());
        Ok(())
    }

    #[test]
    fn resolves_inline_logging_changed_payload() {
        let mut payload = Map::new();
        payload.insert("level".into(), Value::String("warn".into()));
        assert_eq!(resolve_level_from_payload(&payload), Some(LogLevel::Warn));

        let mut services = Map::new();
        services.insert("print".into(), Value::String("trace".into()));
        payload.insert("services".into(), Value::Object(services));
        assert_eq!(resolve_level_from_payload(&payload), Some(LogLevel::Trace));
    }

    #[test]
    fn logger_enforces_0700_0600_env_override_and_adr0002_redaction()
    -> Result<(), Box<dyn std::error::Error>> {
        let home = temp_home("adr0002")?;
        let paths = Paths::rooted_at(&home);
        let mut cfg = build_logger_config(
            &paths,
            LoggingSettings {
                level: LogLevel::Info,
                max_file_mb: 1,
                max_rotated_files: 2,
            },
        );
        cfg.env_override = None;
        let logger = OwoLogger::new(cfg)?;

        // Filtered out at Info level
        let mut dbg_fields = Map::new();
        dbg_fields.insert("step".into(), Value::String("filtered".into()));
        emit_to(
            &logger,
            LogLevel::Debug,
            "print::mqtt",
            "mqtt.debug",
            dbg_fields,
        );
        assert!(!logger.log_path().exists());

        // Live set_level to Trace
        logger.set_level(LogLevel::Trace);
        let secret_code = "87654321";
        let mut fields = Map::new();
        fields.insert("printer_id".into(), Value::String("h2c-desk".into()));
        fields.insert("access_code".into(), Value::String(secret_code.into()));
        fields.insert(
            "authorization".into(),
            Value::String("Bearer supersecret".into()),
        );
        emit_to(&logger, LogLevel::Trace, "print::mqtt", "mqtt.auth", fields);

        let dir_mode = fs::metadata(paths.logs_dir())?.permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        let file_mode = fs::metadata(logger.log_path())?.permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);

        let raw = fs::read_to_string(logger.log_path())?;
        assert!(
            !raw.contains(secret_code),
            "access code leaked into print.jsonl: {raw}"
        );
        assert!(
            !raw.contains("supersecret"),
            "authorization leaked into print.jsonl: {raw}"
        );
        let parsed: Value = serde_json::from_str(raw.trim())?;
        assert_eq!(parsed["service"], "print");
        assert_eq!(parsed["level"], "trace");
        assert_eq!(parsed["event"], "mqtt.auth");
        assert_eq!(parsed["fields"]["access_code"], REDACTED);
        assert_eq!(parsed["fields"]["authorization"], REDACTED);
        assert_eq!(parsed["fields"]["printer_id"], "h2c-desk");

        // OWO_LOG env_override beats live set_level
        let mut env_cfg = build_logger_config(&paths, LoggingSettings::default());
        env_cfg.env_override = Some(LogLevel::Error);
        let env_logger = OwoLogger::new(env_cfg)?;
        env_logger.set_level(LogLevel::Trace);
        assert_eq!(env_logger.effective_level(), LogLevel::Error);

        let _ = fs::remove_dir_all(&home);
        Ok(())
    }
}
