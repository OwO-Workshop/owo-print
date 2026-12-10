// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `[LOG-03]` (`owo_ctl::logging` adoption & live `[logging]` hot reload):
//! - `~/Library/Logs/OwO/print.jsonl` emission with `0700` dir / `0600` file permissions
//! - Live `set_level()` reload via `owod` (`config.changed` & `logging.changed`) with zero restart
//! - Standalone `kqueue` fallback watching `~/.config/owo/owo.toml` when `owod` is absent
//! - `OWO_LOG` > `logging.services.print` > `logging.level` > `info` precedence
//! - Strict `ADR-0002` redaction of printer access codes and credentials at all levels (`trace`..`error`)

use std::fs::{self, Permissions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use owo_ctl::logging::{LogLevel, OwoLogger, REDACTED};
use owo_ctl::{
    BackoffConfig, ConfigChangedParams, Envelope, HelloResult, HelloSnapshot, MAX_FRAME_BYTES,
    MIN_PROTOCOL_VERSION, PROTOCOL_NAME, PROTOCOL_VERSION, PeerAuthPolicy, ProtocolCompat,
    ThemePreset, read_frame, write_frame,
};
use owo_print_cli::ctl_client::{
    ClientPhase, CtlClientConfig, LiveService, spawn_config_watcher, spawn_ctl_client,
};
use owo_print_cli::logging::{LoggingSettings, build_logger_config, emit_to};
use owo_print_cli::paths::Paths;
use owo_print_cli::service::PrintService;
use owo_print_core::{FleetConfig, InMemoryCredentialStore};
use serde_json::{Map, Value, json};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempHome {
    dir: PathBuf,
}

impl TempHome {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let root = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let uniq = format!(
            "owo-p-log-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let dir = root.join(uniq);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        Ok(Self { dir })
    }

    fn paths(&self) -> Paths {
        Paths::rooted_at(&self.dir)
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn write_private_file(path: &Path, body: &str) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
        fs::set_permissions(parent, Permissions::from_mode(0o700))?;
    }
    let tmp = path.with_extension("tmp");
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
    }
    fs::set_permissions(&tmp, Permissions::from_mode(0o600))?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn make_live_with_logger(
    paths: &Paths,
    initial_level: LogLevel,
) -> Result<(Arc<LiveService>, Arc<OwoLogger>), Box<dyn std::error::Error>> {
    let mut cfg = build_logger_config(
        paths,
        LoggingSettings {
            level: initial_level,
            max_file_mb: 1,
            max_rotated_files: 2,
        },
    );
    cfg.env_override = None;
    let logger = Arc::new(OwoLogger::new(cfg)?);
    let service = Arc::new(PrintService::new(FleetConfig::default(), paths));
    let creds = Arc::new(InMemoryCredentialStore::new());
    let live =
        Arc::new(LiveService::new(service, paths.clone(), creds).with_logger(Arc::clone(&logger)));
    Ok((live, logger))
}

#[test]
fn config_changed_reloads_owo_toml_and_enforces_0600_and_redaction() -> TestResult {
    let home = TempHome::new("cfg")?;
    let paths = home.paths();
    write_private_file(
        &paths.owo_config(),
        "schema_version = 1\n[logging]\nlevel = \"info\"\n",
    )?;

    let (live, logger) = make_live_with_logger(&paths, LogLevel::Info)?;
    assert_eq!(logger.level(), LogLevel::Info);

    // Filtered out while at Info.
    emit_to(
        &logger,
        LogLevel::Debug,
        "print::mqtt",
        "mqtt.filtered",
        Map::new(),
    );
    assert!(!logger.log_path().exists());

    // Update owo.toml to set print = "trace" and notify via config.changed.
    write_private_file(
        &paths.owo_config(),
        "schema_version = 1\n[logging]\nlevel = \"warn\"\n[logging.services]\nprint = \"trace\"\n",
    )?;
    let params = ConfigChangedParams {
        file: "owo.toml".to_owned(),
        generation: 2,
        blake3: "a".repeat(64),
        changed_keys: vec!["logging.services.print".to_owned()],
    };
    assert!(live.handle_config_changed(&params));
    assert_eq!(logger.level(), LogLevel::Trace);

    // Same blake3 digest is deduplicated.
    assert!(!live.handle_config_changed(&params));

    // Emit trace record containing a simulated printer access code: must be redacted.
    let secret = "94827163";
    let mut fields = Map::new();
    fields.insert("printer_id".into(), Value::String("h2c-desk".into()));
    fields.insert("access_code".into(), Value::String(secret.into()));
    emit_to(
        &logger,
        LogLevel::Trace,
        "print::mqtt",
        "mqtt.trace_probe",
        fields,
    );

    let dir_mode = fs::metadata(paths.logs_dir())?.permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    let file_mode = fs::metadata(logger.log_path())?.permissions().mode() & 0o777;
    assert_eq!(file_mode, 0o600);

    let raw = fs::read_to_string(logger.log_path())?;
    assert!(!raw.contains(secret), "printer access code leaked: {raw}");
    let last_line = raw.lines().last().ok_or("expected JSONL log line")?;
    let parsed: Value = serde_json::from_str(last_line)?;
    assert_eq!(parsed["service"], "print");
    assert_eq!(parsed["level"], "trace");
    assert_eq!(parsed["event"], "mqtt.trace_probe");
    assert_eq!(parsed["fields"]["access_code"], REDACTED);
    Ok(())
}

#[test]
fn standalone_kqueue_watcher_reloads_owo_toml_without_owod() -> TestResult {
    let home = TempHome::new("kqueue")?;
    let paths = home.paths();
    write_private_file(
        &paths.owo_config(),
        "schema_version = 1\n[logging]\nlevel = \"info\"\n",
    )?;

    let (live, logger) = make_live_with_logger(&paths, LogLevel::Info)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let handle = spawn_config_watcher(Arc::clone(&live), Arc::clone(&shutdown));

    // Give kqueue DirWatcher a brief moment to arm on config_dir.
    thread::sleep(Duration::from_millis(120));

    write_private_file(
        &paths.owo_config(),
        "schema_version = 1\n[logging]\nlevel = \"debug\"\n",
    )?;

    let deadline = Instant::now() + Duration::from_secs(4);
    while logger.level() != LogLevel::Debug && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(40));
    }

    shutdown.store(true, Ordering::Release);
    let _ = handle.join();

    assert_eq!(
        logger.level(),
        LogLevel::Debug,
        "standalone kqueue watcher must reload [logging].level live"
    );
    Ok(())
}

#[test]
fn owod_session_reloads_logging_via_config_changed_and_logging_changed() -> TestResult {
    let home = TempHome::new("owod")?;
    let paths = home.paths();
    write_private_file(
        &paths.owo_config(),
        "schema_version = 1\n[logging]\nlevel = \"info\"\n",
    )?;

    let sock_dir = home.dir.join("run");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&sock_dir)?;
    let sock_path = sock_dir.join("owod.sock");
    let listener = UnixListener::bind(&sock_path)?;
    fs::set_permissions(&sock_path, Permissions::from_mode(0o600))?;

    let owo_cfg_path = paths.owo_config();
    let server = thread::spawn(move || -> Result<(), String> {
        let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| e.to_string())?;
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| e.to_string())?;

        // 1. hello
        let env = read_frame(&mut stream, MAX_FRAME_BYTES).map_err(|e| e.to_string())?;
        if let Envelope::Req { id, method, .. } = env {
            assert_eq!(method, "hello");
            let res = HelloResult {
                protocol: PROTOCOL_NAME.to_owned(),
                server_protocol_version: PROTOCOL_VERSION,
                server_min_protocol_version: MIN_PROTOCOL_VERSION,
                negotiated_protocol_version: PROTOCOL_VERSION,
                protocol_compat: Some(ProtocolCompat::Current),
                daemon_version: "0.3.0-test".to_owned(),
                session_id: "ses_0123456789abcdef0123456789abcdef".to_owned(),
                max_frame_bytes: MAX_FRAME_BYTES as u32,
                ping_interval_ms: 15_000,
                idle_timeout_ms: 45_000,
                capabilities: vec![
                    "abilities.register".to_owned(),
                    "event.subscribe".to_owned(),
                    "config.changed".to_owned(),
                ],
                snapshot: HelloSnapshot {
                    theme_preset: ThemePreset::OwoBrass,
                    config_rev: 1,
                },
            };
            let map = match serde_json::to_value(&res).map_err(|e| e.to_string())? {
                Value::Object(m) => m,
                _ => Map::new(),
            };
            write_frame(
                &mut stream,
                &Envelope::ResOk { id, result: map },
                MAX_FRAME_BYTES,
            )
            .map_err(|e| e.to_string())?;
        }

        // 2. register
        let env = read_frame(&mut stream, MAX_FRAME_BYTES).map_err(|e| e.to_string())?;
        if let Envelope::Req { id, method, .. } = env {
            assert_eq!(method, "register");
            write_frame(
                &mut stream,
                &Envelope::ResOk {
                    id,
                    result: Map::new(),
                },
                MAX_FRAME_BYTES,
            )
            .map_err(|e| e.to_string())?;
        }

        // 3. Push config.changed for owo.toml -> debug
        let _ = write_private_file(
            &owo_cfg_path,
            "schema_version = 1\n[logging]\nlevel = \"warn\"\n[logging.services]\nprint = \"debug\"\n",
        );
        let cfg_params = match json!({
            "file": "owo.toml",
            "generation": 2,
            "blake3": "b".repeat(64),
            "changed_keys": ["logging.services.print"]
        }) {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        write_frame(
            &mut stream,
            &Envelope::Notify {
                method: "config.changed".to_owned(),
                seq: None,
                ts_ms: None,
                params: cfg_params,
            },
            MAX_FRAME_BYTES,
        )
        .map_err(|e| e.to_string())?;

        // 4. Push logging.changed inline -> trace
        thread::sleep(Duration::from_millis(120));
        let log_params = match json!({
            "level": "warn",
            "services": { "print": "trace" }
        }) {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        write_frame(
            &mut stream,
            &Envelope::Notify {
                method: "logging.changed".to_owned(),
                seq: None,
                ts_ms: None,
                params: log_params,
            },
            MAX_FRAME_BYTES,
        )
        .map_err(|e| e.to_string())?;

        thread::sleep(Duration::from_millis(300));
        Ok(())
    });

    let (live, logger) = make_live_with_logger(&paths, LogLevel::Info)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let client = spawn_ctl_client(
        Arc::clone(&live),
        CtlClientConfig {
            owod_socket_path: sock_path,
            heartbeat_interval: Duration::from_secs(30),
            backoff: BackoffConfig::default(),
            peer_auth_policy: PeerAuthPolicy::default(),
            state_debounce: Duration::from_secs(5),
            state_poll_interval: Duration::from_secs(5),
        },
        Arc::clone(&shutdown),
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    while logger.level() != LogLevel::Trace && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(30));
    }

    assert_eq!(client.phase(), ClientPhase::Connected);
    assert_eq!(logger.level(), LogLevel::Trace);

    shutdown.store(true, Ordering::Release);
    client.stop();
    let _ = server.join();
    Ok(())
}
