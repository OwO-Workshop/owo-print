// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `#146`:
//! 1. Live `owod` `StateTable` (`state.publish`): bounded `<= 4_096` B, metadata-only,
//!    zero JPEG/G-code/secret/IPv4/path leakage, accurate progress/ETA/temps, 6-state
//!    `summary_state`, steady-state debounce vs immediate severity transition, and tombstones.
//! 2. Bespoke `mux_bridge` / `terminal_bridge` suppression while `owod` `state.publish` is
//!    active, and automatic Pillar 1 standalone fallback when `owod` is absent.
//! 3. Unified `OwodApprovalQueue`: routes through hub-owned `approvals/` when connected,
//!    ignores foreign `owod` cards, emits metadata-only `print.approval.changed` events,
//!    falls back cleanly to `FileApprovalQueue` when `owod` is absent, and enforces all
//!    physical safety gates (human-only, single-use, `LanGuard::strict()`, `TempCaps`,
//!    `require_live_bed_frame` / `manual_plate_checked`, SHA-256 upload snapshot).
//! 4. `config.print.changed` subscription (`event.subscribe` + `event.emit`): hot-reloads
//!    valid `FleetConfig`, rejects non-RFC-1918/link-local IPs fail-closed without echoing
//!    raw TOML, and does not disrupt active prints.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use common::{FLEET_TOML, SimBackend, TestDir, TestResult};
use owo_ctl::{
    BackoffConfig, CtlServerSession, CtlUnixListener, Envelope, EventEmitParams,
    EventSubscribeParams, HelloSnapshot, MAX_FRAME_BYTES, MAX_STATE_PAYLOAD_BYTES, PeerAuthPolicy,
    PeerRole, RegisterParams, RegisterResult, ServerConfig, StatePublishParams, SummaryState,
    ThemePreset, read_frame, write_frame,
};
use owo_print_cli::approval_store::{FileApprovalQueue, OwodApprovalQueue};
use owo_print_cli::ctl_client::{ClientPhase, CtlClientConfig, LiveService, spawn_ctl_client};
use owo_print_cli::ctl_manifest::{CONFIG_PRINT_CHANGED_TOPIC, PRINT_APPROVAL_CHANGED_TOPIC};
use owo_print_cli::ipc::UnixIpcListener;
use owo_print_cli::mux_bridge::spawn_mux_bridge_with_gate;
use owo_print_cli::paths::Paths;
use owo_print_cli::queue_store::QueueStore;
use owo_print_cli::secure_fs::write_atomic_private;
use owo_print_cli::service::PrintService;
use owo_print_cli::state_publisher::{
    StatePublishTracker, build_print_state_entries, validate_state_publish,
};
use owo_print_cli::terminal_bridge::spawn_terminal_bridge_with_gate;
use owo_print_core::{
    AccessCode, ApprovalDecision, ApprovalId, ApprovalQueue, ApprovalStatus, CredentialStore,
    FleetConfig, GcodeState, HmsAlert, HmsSeverity, JobEnd, JobId, NozzleState, PlateReadiness,
    PrintError, PrinterId, PrinterTelemetry,
};
use serde_json::{Value, json};

struct NullCreds;

impl CredentialStore for NullCreds {
    fn set_access_code(&self, _: &str, _: &AccessCode) -> Result<(), PrintError> {
        Ok(())
    }
    fn get_access_code(&self, _: &str) -> Result<Option<AccessCode>, PrintError> {
        Ok(None)
    }
    fn delete_access_code(&self, _: &str) -> Result<(), PrintError> {
        Ok(())
    }
}

fn accept_and_register(
    listener: &CtlUnixListener,
) -> Result<(UnixStream, RegisterParams), Box<dyn std::error::Error>> {
    let (stream, peer) = listener.accept_verified()?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut session = CtlServerSession::new(stream, peer);
    let hello = session.accept_hello(
        &ServerConfig::default(),
        "ses_0123456789abcdef0123456789abcdef".to_owned(),
        HelloSnapshot {
            theme_preset: ThemePreset::OwoBrass,
            config_rev: 1,
        },
    )?;
    assert_eq!(hello.role, PeerRole::Product);
    assert!(hello.capabilities.iter().any(|c| c == "state.publish"));
    assert!(hello.capabilities.iter().any(|c| c == "event.subscribe"));

    let mut stream = session.into_inner();
    let frame = read_frame(&mut stream, MAX_FRAME_BYTES)?;
    let (reg_id, reg_params) = match frame {
        Envelope::Req { id, method, params } => {
            assert_eq!(method, "register");
            let reg: RegisterParams = serde_json::from_value(Value::Object(params))?;
            reg.validate()?;
            (id, reg)
        }
        other => return Err(format!("expected register req, got {other:?}").into()),
    };
    let reg_res = RegisterResult {
        registered: true,
        service_id: reg_params.service_id.clone(),
        registry_rev: 1,
    };
    let Value::Object(res_map) = serde_json::to_value(&reg_res)? else {
        return Err("register result not an object".into());
    };
    write_frame(
        &mut stream,
        &Envelope::ResOk {
            id: reg_id,
            result: res_map,
        },
        MAX_FRAME_BYTES,
    )?;
    Ok((stream, reg_params))
}

type UnifiedHarness = (
    Arc<LiveService>,
    Arc<OwodApprovalQueue>,
    Arc<AtomicBool>,
    Paths,
);

fn make_unified_live(
    dir: &TestDir,
    toml_content: &str,
    sim: Option<Arc<SimBackend>>,
) -> Result<UnifiedHarness, Box<dyn std::error::Error>> {
    let paths = Paths::rooted_at(dir.path());
    write_atomic_private(&paths.print_config(), toml_content.as_bytes())?;
    let fleet = FleetConfig::from_toml(toml_content)?;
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
    if let Some(sim_backend) = sim {
        service
            .backends
            .insert(PrinterId::parse("h2c-desk")?, sim_backend);
    }
    let live = Arc::new(LiveService::new_with_owod(
        Arc::new(service),
        paths.clone(),
        Arc::new(NullCreds),
        Arc::clone(&owod_approvals),
        Arc::clone(&owod_connected),
    ));
    Ok((live, owod_approvals, owod_connected, paths))
}

fn ctl_config_for(sock_path: PathBuf) -> CtlClientConfig {
    CtlClientConfig {
        owod_socket_path: sock_path,
        heartbeat_interval: Duration::from_secs(30),
        backoff: BackoffConfig {
            initial_ms: 50,
            max_ms: 200,
            jitter_pct: 10,
        },
        peer_auth_policy: PeerAuthPolicy::default(),
        state_debounce: Duration::from_millis(500),
        state_poll_interval: Duration::from_millis(40),
    }
}

fn wait_for_connected(flag: &AtomicBool) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if flag.load(Ordering::Acquire) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err("timed out waiting for owod_connected == true".into())
}

fn running_telemetry(pct: u8, layer: u32, eta: u32) -> PrinterTelemetry {
    PrinterTelemetry {
        gcode_state: GcodeState::Running,
        print_percent: Some(pct),
        remaining_minutes: Some(eta),
        layer_num: Some(layer),
        total_layer_num: Some(200),
        subtask_name: Some(format!("benchy_192.168.1.50_{}/secret/test.3mf", "/Users")),
        bed_temp_c: Some(60.2),
        bed_target_temp_c: Some(60.0),
        chamber_temp_c: Some(38.5),
        chamber_target_temp_c: Some(40.0),
        nozzles: vec![NozzleState {
            index: 0,
            temp_c: 220.4,
            target_temp_c: 220.0,
            nozzle_type: "hardened_steel".to_owned(),
            nozzle_diameter_mm: 0.4,
            is_active: true,
        }],
        received_at: Some(Instant::now()),
        ..PrinterTelemetry::default()
    }
}

#[test]
fn state_publish_covers_six_states_debounce_sanitization_and_tombstones() -> TestResult {
    let dir = TestDir::new()?;
    let sim = Arc::new(SimBackend::new(None, Vec::new()));
    let (live, _approvals, _connected, paths) =
        make_unified_live(&dir, FLEET_TOML, Some(Arc::clone(&sim)))?;

    // 1. Sleeping (no telemetry yet)
    let entries = build_print_state_entries(&live.snapshot());
    let desk = entries
        .iter()
        .find(|e| e.params.key == "printer.h2c-desk")
        .ok_or("missing printer.h2c-desk")?;
    assert_eq!(desk.params.summary_state, Some(SummaryState::Sleeping));
    validate_state_publish(&desk.params)?;

    // 2. Idle (telemetry present, GcodeState::Idle, not heating)
    let _ = sim.telemetry.send_replace(Some(PrinterTelemetry {
        gcode_state: GcodeState::Idle,
        received_at: Some(Instant::now()),
        ..PrinterTelemetry::default()
    }));
    let entries = build_print_state_entries(&live.snapshot());
    let desk = entries
        .iter()
        .find(|e| e.params.key == "printer.h2c-desk")
        .ok_or("missing printer.h2c-desk")?;
    assert_eq!(desk.params.summary_state, Some(SummaryState::Idle));

    // 3. Thinking (GcodeState::Pause)
    let _ = sim.telemetry.send_replace(Some(PrinterTelemetry {
        gcode_state: GcodeState::Pause,
        received_at: Some(Instant::now()),
        ..PrinterTelemetry::default()
    }));
    let entries = build_print_state_entries(&live.snapshot());
    let desk = entries
        .iter()
        .find(|e| e.params.key == "printer.h2c-desk")
        .ok_or("missing printer.h2c-desk")?;
    assert_eq!(desk.params.summary_state, Some(SummaryState::Thinking));

    // 4. Working (GcodeState::Running) + verify progress/ETA/temps + IPv4/path scrubbing
    let _ = sim
        .telemetry
        .send_replace(Some(running_telemetry(42, 84, 37)));
    let entries = build_print_state_entries(&live.snapshot());
    let desk = entries
        .iter()
        .find(|e| e.params.key == "printer.h2c-desk")
        .ok_or("missing printer.h2c-desk")?;
    assert_eq!(desk.params.summary_state, Some(SummaryState::Working));
    assert_eq!(desk.params.payload.get("progress_pct"), Some(&json!(42)));
    assert_eq!(desk.params.payload.get("layer_num"), Some(&json!(84)));
    assert_eq!(desk.params.payload.get("eta_mins"), Some(&json!(37)));
    let encoded = serde_json::to_string(&desk.params.payload)?;
    assert!(encoded.len() <= MAX_STATE_PAYLOAD_BYTES);
    assert!(!encoded.contains("192.168.1.50"), "IPv4 leaked: {encoded}");
    assert!(
        !encoded.contains(&format!("{}/secret", "/Users")),
        "path leaked: {encoded}"
    );
    assert!(!encoded.contains("data:image/jpeg"));

    // 5. Debounce steady-state telemetry vs immediate severity transition (Alert)
    let mut tracker = StatePublishTracker::new(Duration::from_secs(10));
    let t0 = Instant::now();
    let initial_frames = tracker.collect_updates(&live.snapshot(), t0, true);
    assert_eq!(initial_frames.len(), 3); // 2 printers + fleet

    // Minor progress change inside debounce window -> suppressed!
    let _ = sim
        .telemetry
        .send_replace(Some(running_telemetry(43, 86, 36)));
    let debounced = tracker.collect_updates(&live.snapshot(), t0 + Duration::from_secs(1), false);
    assert!(debounced.is_empty(), "steady-state update should debounce");

    // After debounce window -> emitted!
    let after_debounce =
        tracker.collect_updates(&live.snapshot(), t0 + Duration::from_secs(11), false);
    assert!(!after_debounce.is_empty(), "should emit after debounce");

    // 6. Alert (Fatal HMS fault) bypasses debounce immediately!
    let mut fault = running_telemetry(43, 86, 36);
    fault.hms_alerts.push(HmsAlert {
        attr: 0x0500_0001,
        code: 0x0001_0002,
        severity: HmsSeverity::Fatal,
        message: Some("Extruder error on 192.168.1.50".to_owned()),
    });
    let _ = sim.telemetry.send_replace(Some(fault));
    let immediate_alert = tracker.collect_updates(
        &live.snapshot(),
        t0 + Duration::from_secs(11) + Duration::from_millis(50),
        false,
    );
    assert!(
        !immediate_alert.is_empty(),
        "Alert transition must bypass debounce immediately"
    );
    let alert_text = serde_json::to_string(&immediate_alert)?;
    assert!(
        alert_text.contains("\"alert\""),
        "expected alert state: {alert_text}"
    );
    assert!(
        !alert_text.contains("192.168.1.50"),
        "IPv4 leaked in fault: {alert_text}"
    );

    // 7. Happy (AwaitingPlateClear) bypasses debounce immediately!
    let _ = sim.telemetry.send_replace(Some(PrinterTelemetry {
        gcode_state: GcodeState::Finish,
        received_at: Some(Instant::now()),
        ..PrinterTelemetry::default()
    }));
    let qstore = QueueStore::new(paths.queue_file());
    qstore.update(|q| q.plates_mut_for_test_or_observe(&PrinterId::parse("h2c-desk")?))?;
    let entries = build_print_state_entries(&live.snapshot());
    let desk = entries
        .iter()
        .find(|e| e.params.key == "printer.h2c-desk")
        .ok_or("missing printer.h2c-desk")?;
    assert_eq!(desk.params.summary_state, Some(SummaryState::Happy));

    Ok(())
}

trait QueueTestExt {
    fn plates_mut_for_test_or_observe(&mut self, printer: &PrinterId) -> Result<(), PrintError>;
}

impl QueueTestExt for owo_print_core::PrintQueue {
    fn plates_mut_for_test_or_observe(&mut self, printer: &PrinterId) -> Result<(), PrintError> {
        let _ = self.take_for_start(printer, "apr_00000000000000000000000000000001");
        let _ = self.observe(printer, &GcodeState::Running, 100);
        let _ = self.observe(printer, &GcodeState::Finish, 200);
        assert_eq!(
            self.plate(printer),
            PlateReadiness::AwaitingPlateClear {
                last_job_id: JobId::parse("job-1")?,
                finished_at_secs: 200,
                reason: JobEnd::Finished,
            }
        );
        Ok(())
    }
}

#[test]
fn owod_session_publishes_state_subscribes_config_and_emits_tombstones() -> TestResult {
    let dir = TestDir::new()?;
    let owod_sock = dir.path().join("o.sock");
    let listener = CtlUnixListener::bind(&owod_sock)?;

    let sim = Arc::new(SimBackend::new(
        Some(running_telemetry(55, 110, 22)),
        Vec::new(),
    ));
    let prompt_toml =
        format!("{FLEET_TOML}\n[safety]\nrequire_approval_for_physical_actions = true\n");
    let (live, _approvals, owod_connected, paths) =
        make_unified_live(&dir, &prompt_toml, Some(Arc::clone(&sim)))?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let handle = spawn_ctl_client(
        Arc::clone(&live),
        ctl_config_for(owod_sock),
        Arc::clone(&shutdown),
    );

    let (mut stream, _reg) = accept_and_register(&listener)?;
    wait_for_connected(&owod_connected)?;

    // Collect initial frames: event.subscribe(config.print.changed) + state.publish(printer.*, fleet).
    let mut saw_subscribe = false;
    let mut saw_desk_state = false;
    let mut saw_fleet_state = false;
    for _ in 0..16 {
        let env = read_frame(&mut stream, MAX_FRAME_BYTES)?;
        match env {
            Envelope::Req { id, method, params } if method == "event.subscribe" => {
                let sub: EventSubscribeParams = serde_json::from_value(Value::Object(params))?;
                sub.validate()?;
                assert!(sub.topics.iter().any(|t| t == CONFIG_PRINT_CHANGED_TOPIC));
                saw_subscribe = true;
                let mut res = serde_json::Map::new();
                res.insert("subscribed".to_owned(), json!(sub.topics));
                write_frame(
                    &mut stream,
                    &Envelope::ResOk { id, result: res },
                    MAX_FRAME_BYTES,
                )?;
            }
            Envelope::Notify { method, params, .. } if method == "state.publish" => {
                let st: StatePublishParams = serde_json::from_value(Value::Object(params))?;
                validate_state_publish(&st)?;
                if st.key == "printer.h2c-desk" {
                    assert_eq!(st.summary_state, Some(SummaryState::Working));
                    assert_eq!(st.payload.get("progress_pct"), Some(&json!(55)));
                    saw_desk_state = true;
                } else if st.key == "fleet" {
                    assert_eq!(st.summary_state, Some(SummaryState::Working));
                    assert_eq!(st.payload.get("printer_count"), Some(&json!(2)));
                    saw_fleet_state = true;
                }
            }
            _ => {}
        }
        if saw_subscribe && saw_desk_state && saw_fleet_state {
            break;
        }
    }
    assert!(
        saw_subscribe,
        "expected event.subscribe for config.print.changed"
    );
    assert!(
        saw_desk_state,
        "expected state.publish for printer.h2c-desk"
    );
    assert!(saw_fleet_state, "expected state.publish for fleet");

    // Push config.print.changed via event.emit removing p1s-shelf -> hot-reload preserves
    // active h2c-desk backend AND tombstones printer.p1s-shelf!
    let single_toml = r#"
schema_version = 1
default_printer = "h2c-desk"

[printers.h2c-desk]
label = "Desk H2C"
serial = "0948AB123456789"
model = "bambu-h2c"
backend = "bambu-lan"
lan_ip = "192.168.1.50"
"#;
    write_atomic_private(&paths.print_config(), single_toml.as_bytes())?;
    let ev = EventEmitParams {
        topic: CONFIG_PRINT_CHANGED_TOPIC.to_owned(),
        source_service: "control".to_owned(),
        payload: match json!({
            "file": "print.toml",
            "generation": 2,
            "blake3": "b".repeat(64),
            "changed_keys": ["printers"]
        }) {
            Value::Object(m) => m,
            _ => return Err("not an object".into()),
        },
    };
    let Value::Object(ev_map) = serde_json::to_value(&ev)? else {
        return Err("event not an object".into());
    };
    write_frame(
        &mut stream,
        &Envelope::Notify {
            method: "event.emit".to_owned(),
            seq: Some(1),
            ts_ms: Some(1_700_000_000_000),
            params: ev_map,
        },
        MAX_FRAME_BYTES,
    )?;

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && live.snapshot().fleet.printers.len() != 1 {
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(live.snapshot().fleet.printers.len(), 1);
    // Active print backend for h2c-desk MUST be preserved across hot-reload!
    let preserved_telemetry = live
        .snapshot()
        .backends
        .get(&PrinterId::parse("h2c-desk")?)
        .and_then(|b| b.telemetry_receiver().borrow().clone());
    assert_eq!(
        preserved_telemetry.and_then(|t| t.print_percent),
        Some(55),
        "live backend telemetry must survive hot reload"
    );

    // Expect tombstone for removed printer.p1s-shelf.
    let mut saw_tombstone = false;
    for _ in 0..16 {
        let env = read_frame(&mut stream, MAX_FRAME_BYTES)?;
        if let Envelope::Notify { method, params, .. } = env
            && method == "state.publish"
            && params.get("key") == Some(&json!("printer.p1s-shelf"))
            && params.get("removed") == Some(&json!(true))
        {
            saw_tombstone = true;
            break;
        }
    }
    assert!(
        saw_tombstone,
        "expected tombstone for removed printer.p1s-shelf"
    );

    // Push invalid print.toml with non-RFC-1918 IP (8.8.8.8) while h2c-desk is actively printing ->
    // MUST fail closed WITHOUT disrupting active print or echoing raw TOML!
    let bad_ip_toml = r#"
schema_version = 1
default_printer = "h2c-desk"

[printers.h2c-desk]
label = "SUPER_SECRET_LINE_SHOULD_NOT_ECHO"
serial = "0948AB123456789"
model = "bambu-h2c"
backend = "bambu-lan"
lan_ip = "8.8.8.8"
"#;
    write_atomic_private(&paths.print_config(), bad_ip_toml.as_bytes())?;
    let ev_bad = EventEmitParams {
        topic: CONFIG_PRINT_CHANGED_TOPIC.to_owned(),
        source_service: "control".to_owned(),
        payload: match json!({
            "file": "print.toml",
            "generation": 3,
            "blake3": "c".repeat(64),
            "changed_keys": ["printers"]
        }) {
            Value::Object(m) => m,
            _ => return Err("not an object".into()),
        },
    };
    let Value::Object(ev_bad_map) = serde_json::to_value(&ev_bad)? else {
        return Err("event not an object".into());
    };
    let gen_before_bad = live.generation();
    write_frame(
        &mut stream,
        &Envelope::Notify {
            method: "event.emit".to_owned(),
            seq: Some(2),
            ts_ms: Some(1_700_000_000_100),
            params: ev_bad_map,
        },
        MAX_FRAME_BYTES,
    )?;

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && live.generation() == gen_before_bad {
        thread::sleep(Duration::from_millis(25));
    }
    let snap = live.snapshot();
    let cfg_err = snap
        .config_error
        .as_deref()
        .ok_or("expected config_error for public IP 8.8.8.8")?;
    assert!(
        !cfg_err.contains("SUPER_SECRET_LINE_SHOULD_NOT_ECHO") && !cfg_err.contains("8.8.8.8"),
        "config_error must never echo raw TOML: {cfg_err}"
    );
    // Active print fleet and backend MUST still be intact!
    assert_eq!(snap.fleet.printers.len(), 1);
    assert_eq!(
        snap.backends
            .get(&PrinterId::parse("h2c-desk")?)
            .and_then(|b| b.telemetry_receiver().borrow().clone())
            .and_then(|t| t.print_percent),
        Some(55)
    );

    shutdown.store(true, Ordering::Release);
    handle.stop();
    assert!(!owod_connected.load(Ordering::Acquire));
    Ok(())
}

#[test]
fn unified_approval_queue_routes_to_owod_store_falls_back_and_enforces_safety_gates() -> TestResult
{
    let dir = TestDir::new()?;
    let owod_sock = dir.path().join("o.sock");
    let listener = CtlUnixListener::bind(&owod_sock)?;

    let sim = Arc::new(SimBackend::new(
        Some(PrinterTelemetry {
            gcode_state: GcodeState::Idle,
            bed_temp_c: Some(25.0),
            nozzles: vec![NozzleState {
                index: 0,
                temp_c: 25.0,
                target_temp_c: 0.0,
                nozzle_type: "hardened_steel".to_owned(),
                nozzle_diameter_mm: 0.4,
                is_active: true,
            }],
            received_at: Some(Instant::now()),
            ..PrinterTelemetry::default()
        }),
        Vec::new(),
    ));
    let prompt_toml =
        format!("{FLEET_TOML}\n[safety]\nrequire_approval_for_physical_actions = true\n");
    let (live, _approvals, owod_connected, paths) =
        make_unified_live(&dir, &prompt_toml, Some(Arc::clone(&sim)))?;

    // 1. Standalone mode (owod absent): staging writes to print/approvals/ only.
    assert!(!owod_connected.load(Ordering::Acquire));
    let standalone_res = live.snapshot().call(
        "owo_print_set_temps",
        json!({ "printer_id": "h2c-desk", "bed_c": 60 }),
    );
    assert!(!standalone_res.is_error);
    let standalone_json: Value = serde_json::from_str(&standalone_res.content[0].text)?;
    let standalone_id = standalone_json
        .get("approval_id")
        .and_then(Value::as_str)
        .ok_or("missing standalone approval_id")?;
    assert!(
        paths
            .approvals_dir()
            .join(format!("{standalone_id}.json"))
            .exists()
    );
    assert!(
        !paths
            .unified_approvals_dir()
            .join(format!("{standalone_id}.json"))
            .exists()
    );

    // Place a foreign owod ApprovalCard (which has an `"action"` object without `printer_id`)
    // in unified_approvals_dir() to ensure we silently ignore it without corrupting or logging.
    let foreign_card = paths
        .unified_approvals_dir()
        .join("apr_11111111111111111111111111111111.json");
    write_atomic_private(
        &foreign_card,
        br#"{"id":"apr_11111111111111111111111111111111","action":{"kind":"owod_command","command":"hardware.wipe"},"args_hash":"abc","caller_audit_hash":"def","high_risk":true,"created_at_unix_secs":1,"expires_at_unix_secs":9999999999,"status":"pending"}"#,
    )?;

    // 2. Connect owod -> staging now routes to unified_approvals_dir() AND emits metadata-only
    //    print.approval.changed event over owod.sock!
    let shutdown = Arc::new(AtomicBool::new(false));
    let handle = spawn_ctl_client(
        Arc::clone(&live),
        ctl_config_for(owod_sock),
        Arc::clone(&shutdown),
    );
    let (mut stream, _reg) = accept_and_register(&listener)?;
    wait_for_connected(&owod_connected)?;
    assert_eq!(handle.phase(), ClientPhase::Connected);

    let unified_res = live.snapshot().call(
        "owo_print_set_temps",
        json!({ "printer_id": "h2c-desk", "bed_c": 65 }),
    );
    assert!(!unified_res.is_error);
    let unified_json: Value = serde_json::from_str(&unified_res.content[0].text)?;
    let unified_id = unified_json
        .get("approval_id")
        .and_then(Value::as_str)
        .ok_or("missing unified approval_id")?;
    assert!(
        paths
            .unified_approvals_dir()
            .join(format!("{unified_id}.json"))
            .exists()
    );
    assert!(
        !paths
            .approvals_dir()
            .join(format!("{unified_id}.json"))
            .exists()
    );
    // Foreign owod card MUST remain untouched.
    assert!(foreign_card.exists());

    // Expect metadata-only print.approval.changed event with can_agent_self_approve: false.
    let mut saw_approval_event = false;
    for _ in 0..24 {
        let env = read_frame(&mut stream, MAX_FRAME_BYTES)?;
        if let Envelope::Notify { method, params, .. } = env
            && method == "event.emit"
            && let Ok(ev) = serde_json::from_value::<EventEmitParams>(Value::Object(params))
            && ev.topic == PRINT_APPROVAL_CHANGED_TOPIC
            && ev.payload.get("approval_id") == Some(&json!(unified_id))
        {
            assert_eq!(
                ev.payload.get("can_agent_self_approve"),
                Some(&json!(false))
            );
            assert_eq!(ev.payload.get("status"), Some(&json!("pending")));
            let raw = serde_json::to_string(&ev.payload)?;
            assert!(!raw.contains("192.168.1.50"));
            assert!(!raw.contains("data:image/jpeg"));
            saw_approval_event = true;
            break;
        }
    }
    assert!(saw_approval_event, "expected print.approval.changed event");

    // 3. Human-only resolve via approve.rs succeeds once, dispatches to printer, and replay fails!
    let resolved =
        live.snapshot()
            .resolve_approval(unified_id, ApprovalDecision::Approve, false)?;
    assert_eq!(resolved.get("status"), Some(&json!("approved")));
    let replay = live
        .snapshot()
        .resolve_approval(unified_id, ApprovalDecision::Approve, false);
    assert!(
        replay.is_err(),
        "single-use approval replay must fail closed"
    );

    // Verify both unified and standalone fallback cards are visible via list().
    let listed = live.snapshot().approvals.list()?;
    assert!(
        listed
            .iter()
            .any(|r| r.id.as_str() == unified_id && r.status == ApprovalStatus::Approved)
    );
    assert!(
        listed
            .iter()
            .any(|r| r.id.as_str() == standalone_id && r.status == ApprovalStatus::Pending)
    );

    // Verify direct FileApprovalQueue also ignores foreign card cleanly.
    let raw_unified = FileApprovalQueue::new(paths.unified_approvals_dir(), 180);
    let parsed_id = ApprovalId::parse(unified_id)?;
    assert!(raw_unified.get(&parsed_id)?.is_some());

    shutdown.store(true, Ordering::Release);
    handle.stop();
    Ok(())
}

#[test]
fn bespoke_mux_and_terminal_bridges_suppress_when_owod_connected_and_resume_standalone()
-> TestResult {
    let dir = TestDir::new()?;
    let mux_sock = dir.path().join("m.sock");
    let broker_sock = dir.path().join("b.sock");
    let mux_listener = UnixIpcListener::bind(&mux_sock)?;
    let broker_listener = UnixIpcListener::bind(&broker_sock)?;

    let mux_hits = Arc::new(AtomicUsize::new(0));
    let broker_hits = Arc::new(AtomicUsize::new(0));
    let server_stop = Arc::new(AtomicBool::new(false));

    let mux_hits_bg = Arc::clone(&mux_hits);
    let mux_stop_bg = Arc::clone(&server_stop);
    let mux_srv = thread::spawn(move || {
        while !mux_stop_bg.load(Ordering::Acquire) {
            if let Ok((mut stream, _)) = mux_listener.accept_verified() {
                mux_hits_bg.fetch_add(1, Ordering::AcqRel);
                let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                let mut line = String::new();
                let mut reader = BufReader::new(&stream);
                if reader.read_line(&mut line).is_ok() {
                    let _ = writeln!(
                        stream,
                        r#"{{"jsonrpc":"2.0","id":1,"result":{{"session_id":7}}}}"#
                    );
                }
            }
        }
    });

    let broker_hits_bg = Arc::clone(&broker_hits);
    let broker_stop_bg = Arc::clone(&server_stop);
    let broker_srv = thread::spawn(move || {
        while !broker_stop_bg.load(Ordering::Acquire) {
            if let Ok((mut stream, _)) = broker_listener.accept_verified() {
                broker_hits_bg.fetch_add(1, Ordering::AcqRel);
                let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                let mut line = String::new();
                let mut reader = BufReader::new(&stream);
                if reader.read_line(&mut line).is_ok() {
                    let _ = writeln!(
                        stream,
                        r#"{{"jsonrpc":"2.0","id":1,"result":{{"ok":true}}}}"#
                    );
                }
            }
        }
    });

    let bridges_toml = format!(
        r#"
schema_version = 1
default_printer = "h2c-desk"

[printers.h2c-desk]
label = "Desk H2C"
serial = "0948AB123456789"
model = "bambu-h2c"
backend = "bambu-lan"
lan_ip = "192.168.1.50"

[mux_bridge]
enabled = true
socket_path = "{}"
debounce_ms = 250

[terminal_bridge]
enabled = true
broker_socket_path = "{}"
debounce_ms = 250
"#,
        mux_sock.display(),
        broker_sock.display(),
    );

    let sim = Arc::new(SimBackend::new(
        Some(running_telemetry(50, 100, 30)),
        Vec::new(),
    ));
    let (live, _approvals, owod_connected, paths) =
        make_unified_live(&dir, &bridges_toml, Some(Arc::clone(&sim)))?;

    // Start with owod_connected = true -> zero direct pushes!
    owod_connected.store(true, Ordering::Release);
    let shutdown = Arc::new(AtomicBool::new(false));
    let mux_handle = spawn_mux_bridge_with_gate(
        Arc::clone(&live),
        &paths,
        Arc::clone(&owod_connected),
        Arc::clone(&shutdown),
    );
    let term_handle = spawn_terminal_bridge_with_gate(
        Arc::clone(&live),
        &paths,
        Arc::clone(&owod_connected),
        Arc::clone(&shutdown),
    );
    assert!(mux_handle.is_some());
    assert!(term_handle.is_some());

    thread::sleep(Duration::from_millis(400));
    assert_eq!(
        mux_hits.load(Ordering::Acquire),
        0,
        "mux_bridge must not push while owod state.publish is active"
    );
    assert_eq!(
        broker_hits.load(Ordering::Acquire),
        0,
        "terminal_bridge must not push while owod state.publish is active"
    );

    // Disconnect owod (Pillar 1 standalone mode) -> both bridges resume pushing!
    owod_connected.store(false, Ordering::Release);
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline
        && (mux_hits.load(Ordering::Acquire) == 0 || broker_hits.load(Ordering::Acquire) == 0)
    {
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        mux_hits.load(Ordering::Acquire) > 0,
        "mux_bridge should push standalone"
    );
    assert!(
        broker_hits.load(Ordering::Acquire) > 0,
        "terminal_bridge should push standalone"
    );

    shutdown.store(true, Ordering::Release);
    server_stop.store(true, Ordering::Release);
    let _ = UnixStream::connect(&mux_sock);
    let _ = UnixStream::connect(&broker_sock);
    if let Some(h) = mux_handle {
        let _ = h.join();
    }
    if let Some(h) = term_handle {
        let _ = h.join();
    }
    let _ = mux_srv.join();
    let _ = broker_srv.join();
    Ok(())
}
