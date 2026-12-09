// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `owo-printd`'s optional outbound `owod.sock` (`owo-ctl/v1`) client,
//! `AbilityManifest` schema conformance, Pillar 5 single-use `approval_token` enforcement,
//! `RULE-036` / Control-Plane vs Data-Plane separation, non-blocking slice dispatch,
//! `update.prepare` / `update.drain` lifecycle, `config.changed` + `kqueue` hot reload,
//! and fail-closed `SecurityHalted`.

mod common;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use common::{FLEET_TOML, SimBackend, TestDir, TestResult, fleet};
use owo_ctl::{
    AbilityManifest, BackoffConfig, CommandInvokeParams, CommandInvokeResult, ConfigChangedParams,
    CtlServerSession, CtlUnixListener, Envelope, ErrorCode, EventEmitParams, HelloSnapshot,
    MAX_EVENT_PAYLOAD_BYTES, MAX_FRAME_BYTES, PeerAuthPolicy, PeerRole, RegisterParams,
    RegisterResult, RiskTier, ServerConfig, ThemePreset, UpdateDrainParams, UpdateDrainResult,
    UpdatePrepareParams, UpdatePrepareResult, read_frame, write_frame,
};
use owo_print_cli::ctl_client::{
    ClientPhase, CtlClientConfig, LiveService, spawn_config_watcher, spawn_ctl_client,
};
use owo_print_cli::ctl_manifest::{
    PHYSICAL_AND_PLATE_GATE_COMMANDS, PRINT_JOB_STATE_TOPIC, build_ability_manifest,
};
use owo_print_cli::ctl_security::{
    sanitize_ctl_output, scan_json_for_secrets, validate_event_payload,
};
use owo_print_cli::paths::Paths;
use owo_print_cli::queue_store::QueueStore;
use owo_print_cli::secure_fs::write_atomic_private;
use owo_print_cli::service::PrintService;
use owo_print_core::{
    AccessCode, ApprovalDecision, CredentialStore, FleetConfig, PrintError, PrinterId,
    PrinterTelemetry,
};
use owo_print_slicer::{
    ModelInfo, SliceOutput, SliceRequest, SlicedArchiveManifest, SlicerBackend, SlicerError,
    SlicerKind, SlicerProbe,
};
use serde_json::{Map, Value, json};

struct NoopCreds;

impl CredentialStore for NoopCreds {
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

struct SlowSlicer {
    delay: Duration,
}

impl SlicerBackend for SlowSlicer {
    fn probe(&self) -> Result<SlicerProbe, SlicerError> {
        Err(SlicerError::InvalidArgument {
            field: "probe",
            reason: "unused".to_owned(),
        })
    }

    fn inspect_model(&self, _: &Path) -> Result<ModelInfo, SlicerError> {
        Err(SlicerError::InvalidArgument {
            field: "inspect",
            reason: "unused".to_owned(),
        })
    }

    fn slice(&self, req: &SliceRequest) -> Result<SliceOutput, SlicerError> {
        thread::sleep(self.delay);
        fs::write(
            &req.output_path,
            b"PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        )?;
        Ok(SliceOutput {
            output_path: req.output_path.clone(),
            slicer_kind: SlicerKind::OrcaSlicer,
            duration_ms: u64::try_from(self.delay.as_millis()).unwrap_or(0),
            manifest: SlicedArchiveManifest::default(),
        })
    }
}

fn accept_and_register(
    listener: &CtlUnixListener,
) -> Result<(std::os::unix::net::UnixStream, RegisterParams), Box<dyn std::error::Error>> {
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
    assert_eq!(hello.client.service_id.as_deref(), Some("print"));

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

fn read_until_response(
    stream: &mut std::os::unix::net::UnixStream,
    expected_id: u64,
) -> Result<(Envelope, Vec<Envelope>), Box<dyn std::error::Error>> {
    let mut side_frames = Vec::new();
    for _ in 0..32 {
        let env = read_frame(stream, MAX_FRAME_BYTES)?;
        match &env {
            Envelope::ResOk { id, .. } | Envelope::ResErr { id, .. } if *id == expected_id => {
                return Ok((env, side_frames));
            }
            _ => side_frames.push(env),
        }
    }
    Err(format!("did not receive response for id {expected_id}").into())
}

fn make_live_service(
    dir: &TestDir,
    sim: Option<Arc<SimBackend>>,
    slicer: Option<Arc<dyn SlicerBackend>>,
) -> Result<(Arc<LiveService>, Paths), Box<dyn std::error::Error>> {
    let paths = Paths::rooted_at(dir.path())
        .with_socket_path(Some(&dir.path().join("c.sock").display().to_string()))?;
    write_atomic_private(&paths.print_config(), FLEET_TOML.as_bytes())?;
    let mut fleet_cfg = fleet()?;
    fleet_cfg.safety.require_live_bed_frame = false;
    let mut svc = PrintService::new(fleet_cfg, &paths);
    if let Some(backend) = sim {
        svc.backends.insert(PrinterId::parse("h2c-desk")?, backend);
    }
    svc.slicer = slicer;
    let live = Arc::new(LiveService::new(
        Arc::new(svc),
        paths.clone(),
        Arc::new(NoopCreds),
    ));
    Ok((live, paths))
}

fn ctl_config_for(sock_path: PathBuf) -> CtlClientConfig {
    CtlClientConfig {
        owod_socket_path: sock_path,
        heartbeat_interval: Duration::from_millis(250),
        backoff: BackoffConfig {
            initial_ms: 50,
            max_ms: 200,
            jitter_pct: 10,
        },
        peer_auth_policy: PeerAuthPolicy::default(),
        state_debounce: Duration::from_millis(200),
        state_poll_interval: Duration::from_millis(50),
    }
}

#[test]
fn hello_and_register_validate_against_owo_ctl_schemas() -> TestResult {
    let dir = TestDir::new()?;
    let owod_sock = dir.path().join("o.sock");
    let listener = CtlUnixListener::bind(&owod_sock)?;

    let (live, _paths) = make_live_service(&dir, None, None)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let handle = spawn_ctl_client(
        Arc::clone(&live),
        ctl_config_for(owod_sock),
        Arc::clone(&shutdown),
    );

    let (_stream, reg) = accept_and_register(&listener)?;
    assert_eq!(reg.service_id, "print");
    assert!(reg.direct_socket_path.is_some());
    assert_eq!(reg.abilities.commands.len(), 34);
    assert!(
        reg.abilities
            .events
            .iter()
            .any(|e| e.topic == PRINT_JOB_STATE_TOPIC)
    );
    assert!(reg.abilities.surfaces.iter().any(|s| s.path.is_none()));
    assert!(
        reg.abilities
            .surfaces
            .iter()
            .any(|s| s.path.as_deref() == Some("h2c-desk"))
    );

    // Verify all 7 lifecycle & fleet commands are advertised for `owo print <action>`.
    for required in [
        "print.version",
        "print.health",
        "print.fleet_list",
        "print.fleet_set_default",
        "print.fleet_test",
        "print.validate_ip",
        "print.validate_id",
    ] {
        assert!(
            reg.abilities.commands.iter().any(|c| c.name == required),
            "missing required command {required}"
        );
    }

    // Cross-check against the synced .owo-spec JSON schemas on disk.
    let spec_root =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.owo-spec/protocols/owo-ctl/v1/schemas");
    let hello_schema: Value =
        serde_json::from_str(&fs::read_to_string(spec_root.join("hello.schema.json"))?)?;
    let abilities_schema: Value = serde_json::from_str(&fs::read_to_string(
        spec_root.join("abilities.schema.json"),
    )?)?;
    let reg_json = serde_json::to_value(&reg)?;
    let abilities_json = serde_json::to_value(&reg.abilities)?;

    let reg_required = hello_schema["$defs"]["registerParams"]["required"]
        .as_array()
        .ok_or("missing registerParams.required")?;
    for key in reg_required {
        let key_str = key.as_str().ok_or("non-string required key")?;
        assert!(
            reg_json.get(key_str).is_some(),
            "registerParams missing required field {key_str}"
        );
    }

    let ab_required = abilities_schema["required"]
        .as_array()
        .ok_or("missing abilities.required")?;
    for key in ab_required {
        let key_str = key.as_str().ok_or("non-string required key")?;
        assert!(
            abilities_json.get(key_str).is_some(),
            "AbilityManifest missing required field {key_str}"
        );
    }

    let cmd_required = abilities_schema["$defs"]["commandAbility"]["required"]
        .as_array()
        .ok_or("missing commandAbility.required")?;
    for cmd in abilities_json["commands"]
        .as_array()
        .ok_or("commands not array")?
    {
        for key in cmd_required {
            let key_str = key.as_str().ok_or("non-string cmd key")?;
            assert!(
                cmd.get(key_str).is_some(),
                "commandAbility missing required field {key_str}"
            );
        }
    }

    handle.stop();
    Ok(())
}

#[test]
fn physical_and_plate_gate_commands_require_approval_and_fail_closed() -> TestResult {
    // 1. Verify all 10 physical/plate-gate commands declare requires_approval = true + Physical.
    let manifest: AbilityManifest = build_ability_manifest(&FleetConfig::default());
    assert_eq!(PHYSICAL_AND_PLATE_GATE_COMMANDS.len(), 10);
    for gated in PHYSICAL_AND_PLATE_GATE_COMMANDS {
        let spec = manifest
            .commands
            .iter()
            .find(|c| c.name == *gated)
            .ok_or_else(|| format!("missing gated command {gated}"))?;
        assert_eq!(spec.risk_tier, RiskTier::Physical, "{gated} risk_tier");
        assert!(spec.requires_approval, "{gated} requires_approval");
    }

    // 2. Live wire verification against mock owod.
    let dir = TestDir::new()?;
    let owod_sock = dir.path().join("o.sock");
    let listener = CtlUnixListener::bind(&owod_sock)?;
    let telem = PrinterTelemetry {
        received_at: Some(Instant::now()),
        ..PrinterTelemetry::default()
    };
    let sim = Arc::new(SimBackend::new(Some(telem), Vec::new()));
    let (live, _paths) = make_live_service(&dir, Some(Arc::clone(&sim)), None)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let handle = spawn_ctl_client(
        Arc::clone(&live),
        ctl_config_for(owod_sock),
        Arc::clone(&shutdown),
    );
    let (mut stream, _reg) = accept_and_register(&listener)?;

    // Invoke without approval_token -> APPROVAL_REQUIRED + zero commands sent.
    let mut args = Map::new();
    args.insert("printer_id".to_owned(), json!("h2c-desk"));
    args.insert("mode".to_owned(), json!("on"));
    let invoke = CommandInvokeParams {
        command: "print.set_chamber_light".to_owned(),
        arguments: args.clone(),
        timeout_ms: Some(2500),
        approval_token: None,
    };
    let Value::Object(params) = serde_json::to_value(&invoke)? else {
        return Err("params not object".into());
    };
    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 2,
            method: "command.invoke".to_owned(),
            params,
        },
        MAX_FRAME_BYTES,
    )?;
    let (resp, _) = read_until_response(&mut stream, 2)?;
    let approval_id = match resp {
        Envelope::ResErr { error, .. } => {
            assert_eq!(error.code, ErrorCode::ApprovalRequired);
            error
                .approval_id
                .ok_or("APPROVAL_REQUIRED missing approval_id")?
        }
        other => return Err(format!("expected APPROVAL_REQUIRED, got {other:?}").into()),
    };
    assert_eq!(sim.commands.lock().map_err(|_| "lock")?.len(), 0);

    // Unknown approval_token -> UNAUTHORIZED + zero commands sent.
    let bad_invoke = CommandInvokeParams {
        command: "print.set_chamber_light".to_owned(),
        arguments: args.clone(),
        timeout_ms: Some(2500),
        approval_token: Some("apr_0123456789abcdef0123456789abcdef".to_owned()),
    };
    let Value::Object(params) = serde_json::to_value(&bad_invoke)? else {
        return Err("params not object".into());
    };
    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 4,
            method: "command.invoke".to_owned(),
            params,
        },
        MAX_FRAME_BYTES,
    )?;
    let (resp, _) = read_until_response(&mut stream, 4)?;
    match resp {
        Envelope::ResErr { error, .. } => assert_eq!(error.code, ErrorCode::Unauthorized),
        other => return Err(format!("expected UNAUTHORIZED, got {other:?}").into()),
    }
    assert_eq!(sim.commands.lock().map_err(|_| "lock")?.len(), 0);

    // Replaying the still-Pending approval_id as approval_token (self-approval attempt)
    // MUST fail closed with UNAUTHORIZED and transmit ZERO printer commands.
    let self_approve = CommandInvokeParams {
        command: "print.set_chamber_light".to_owned(),
        arguments: args.clone(),
        timeout_ms: Some(2500),
        approval_token: Some(approval_id.clone()),
    };
    let Value::Object(params) = serde_json::to_value(&self_approve)? else {
        return Err("params not object".into());
    };
    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 5,
            method: "command.invoke".to_owned(),
            params,
        },
        MAX_FRAME_BYTES,
    )?;
    let (resp, _) = read_until_response(&mut stream, 5)?;
    match resp {
        Envelope::ResErr { error, .. } => assert_eq!(error.code, ErrorCode::Unauthorized),
        other => {
            return Err(
                format!("expected UNAUTHORIZED on pending self-approval, got {other:?}").into(),
            );
        }
    }
    assert_eq!(sim.commands.lock().map_err(|_| "lock")?.len(), 0);

    // Human confirms the card via the human-only `owo ui print` path (`approve.rs`).
    live.snapshot()
        .resolve_approval(&approval_id, ApprovalDecision::Approve, false)
        .map_err(|err| format!("human approve failed: {err}"))?;
    assert_eq!(sim.commands.lock().map_err(|_| "lock")?.len(), 1);

    // Mismatched arguments with the human-approved approval_id -> UNAUTHORIZED.
    let mut wrong_args = Map::new();
    wrong_args.insert("printer_id".to_owned(), json!("h2c-desk"));
    wrong_args.insert("mode".to_owned(), json!("off"));
    let mismatch_invoke = CommandInvokeParams {
        command: "print.set_chamber_light".to_owned(),
        arguments: wrong_args,
        timeout_ms: Some(2500),
        approval_token: Some(approval_id.clone()),
    };
    let Value::Object(params) = serde_json::to_value(&mismatch_invoke)? else {
        return Err("params not object".into());
    };
    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 6,
            method: "command.invoke".to_owned(),
            params,
        },
        MAX_FRAME_BYTES,
    )?;
    let (resp, _) = read_until_response(&mut stream, 6)?;
    match resp {
        Envelope::ResErr { error, .. } => assert_eq!(error.code, ErrorCode::Unauthorized),
        other => return Err(format!("expected UNAUTHORIZED on mismatch, got {other:?}").into()),
    }
    assert_eq!(sim.commands.lock().map_err(|_| "lock")?.len(), 1);

    // Valid matching approval_token after human approval -> succeeds once (single-use).
    let ok_invoke = CommandInvokeParams {
        command: "print.set_chamber_light".to_owned(),
        arguments: args.clone(),
        timeout_ms: Some(2500),
        approval_token: Some(approval_id.clone()),
    };
    let Value::Object(params) = serde_json::to_value(&ok_invoke)? else {
        return Err("params not object".into());
    };
    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 8,
            method: "command.invoke".to_owned(),
            params,
        },
        MAX_FRAME_BYTES,
    )?;
    let (resp, _) = read_until_response(&mut stream, 8)?;
    match resp {
        Envelope::ResOk { .. } => {}
        other => return Err(format!("expected ResOk on valid approval, got {other:?}").into()),
    }
    assert_eq!(sim.commands.lock().map_err(|_| "lock")?.len(), 1);

    // Replaying the same approval_token -> UNAUTHORIZED + zero additional commands.
    let replay_invoke = CommandInvokeParams {
        command: "print.set_chamber_light".to_owned(),
        arguments: args,
        timeout_ms: Some(2500),
        approval_token: Some(approval_id),
    };
    let Value::Object(params) = serde_json::to_value(&replay_invoke)? else {
        return Err("params not object".into());
    };
    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 10,
            method: "command.invoke".to_owned(),
            params,
        },
        MAX_FRAME_BYTES,
    )?;
    let (resp, _) = read_until_response(&mut stream, 10)?;
    match resp {
        Envelope::ResErr { error, .. } => assert_eq!(error.code, ErrorCode::Unauthorized),
        other => return Err(format!("expected UNAUTHORIZED on replay, got {other:?}").into()),
    }
    assert_eq!(sim.commands.lock().map_err(|_| "lock")?.len(), 1);

    handle.stop();
    Ok(())
}

#[test]
fn events_bounded_4kib_and_rule_036_data_plane_enforced() -> TestResult {
    // Oversized event (> 4_096 B) rejected.
    let mut big = Map::new();
    big.insert("state".to_owned(), json!("running"));
    big.insert(
        "note".to_owned(),
        json!("a".repeat(MAX_EVENT_PAYLOAD_BYTES + 16)),
    );
    assert!(validate_event_payload(&big).is_err());

    // Inline JPEG data URL rejected.
    let mut jpeg_ev = Map::new();
    jpeg_ev.insert("state".to_owned(), json!("running"));
    jpeg_ev.insert("frame".to_owned(), json!("data:image/jpeg;base64,/9j/4AAQ"));
    assert!(validate_event_payload(&jpeg_ev).is_err());

    // G-code field rejected.
    let mut gcode_ev = Map::new();
    gcode_ev.insert("state".to_owned(), json!("running"));
    gcode_ev.insert("gcode".to_owned(), json!("G28"));
    assert!(validate_event_payload(&gcode_ev).is_err());

    // Synthetic RULE-036 secret token rejected (constructed via concat to keep test file clean).
    let fake_token = format!("{}{}", "ghp", "_0123456789abcdefghij1234567890");
    assert!(scan_json_for_secrets(&json!({ "note": fake_token })).is_err());
    assert!(scan_json_for_secrets(&json!({ "access_code": "12345678" })).is_err());

    // Data-plane sanitizer strips camera JPEG & plate PNG ("thumbnail") from owod.sock responses.
    let mut cam = Map::new();
    cam.insert("data_url".to_owned(), json!("data:image/jpeg;base64,AAAA"));
    cam.insert("sha256".to_owned(), json!("abcd"));
    let sanitized = sanitize_ctl_output("print.get_camera_frame", cam);
    assert!(sanitized.get("data_url").is_none());
    assert_eq!(sanitized.get("data_plane_omitted"), Some(&json!(true)));

    let mut preview = Map::new();
    preview.insert("thumbnail".to_owned(), json!("data:image/png;base64,BBBB"));
    let sanitized_preview = sanitize_ctl_output("print.get_plate_preview", preview);
    assert!(sanitized_preview.get("thumbnail").is_none());
    assert_eq!(
        sanitized_preview.get("thumbnail_omitted"),
        Some(&json!(true))
    );

    // Verify wire-level SECRET_REJECTED on command.invoke.
    let dir = TestDir::new()?;
    let owod_sock = dir.path().join("o.sock");
    let listener = CtlUnixListener::bind(&owod_sock)?;
    let (live, _paths) = make_live_service(&dir, None, None)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let handle = spawn_ctl_client(
        Arc::clone(&live),
        ctl_config_for(owod_sock),
        Arc::clone(&shutdown),
    );
    let (mut stream, _reg) = accept_and_register(&listener)?;

    let mut secret_args = Map::new();
    secret_args.insert("printer_id".to_owned(), json!(fake_token));
    let invoke = CommandInvokeParams {
        command: "print.validate_id".to_owned(),
        arguments: secret_args,
        timeout_ms: Some(2500),
        approval_token: None,
    };
    let Value::Object(params) = serde_json::to_value(&invoke)? else {
        return Err("params not object".into());
    };
    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 2,
            method: "command.invoke".to_owned(),
            params,
        },
        MAX_FRAME_BYTES,
    )?;
    let (resp, _) = read_until_response(&mut stream, 2)?;
    match resp {
        Envelope::ResErr { error, .. } => assert_eq!(error.code, ErrorCode::SecretRejected),
        other => return Err(format!("expected SECRET_REJECTED, got {other:?}").into()),
    }

    handle.stop();
    Ok(())
}

#[test]
fn long_running_slice_does_not_block_ping_pong_or_health_report() -> TestResult {
    let dir = TestDir::new()?;
    let owod_sock = dir.path().join("o.sock");
    let listener = CtlUnixListener::bind(&owod_sock)?;

    let model_path = dir.path().join("part.stl");
    fs::write(&model_path, b"solid part\nendsolid part\n")?;
    let slicer = Arc::new(SlowSlicer {
        delay: Duration::from_millis(450),
    });
    let (live, paths) = make_live_service(&dir, None, Some(slicer))?;
    let output_path = paths.slices_dir().join("out.gcode.3mf");

    let shutdown = Arc::new(AtomicBool::new(false));
    let handle = spawn_ctl_client(
        Arc::clone(&live),
        ctl_config_for(owod_sock),
        Arc::clone(&shutdown),
    );
    let (mut stream, _reg) = accept_and_register(&listener)?;

    let mut slice_args = Map::new();
    slice_args.insert(
        "input_models".to_owned(),
        json!([model_path.display().to_string()]),
    );
    slice_args.insert(
        "output_path".to_owned(),
        json!(output_path.display().to_string()),
    );
    let invoke = CommandInvokeParams {
        command: "print.slice_model".to_owned(),
        arguments: slice_args,
        timeout_ms: Some(2500),
        approval_token: None,
    };
    let Value::Object(params) = serde_json::to_value(&invoke)? else {
        return Err("params not object".into());
    };

    let t0 = Instant::now();
    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 2,
            method: "command.invoke".to_owned(),
            params,
        },
        MAX_FRAME_BYTES,
    )?;
    let (resp, mut observed) = read_until_response(&mut stream, 2)?;
    assert!(
        t0.elapsed() < Duration::from_millis(300),
        "slice_model should return job_id immediately, took {:?}",
        t0.elapsed()
    );
    let job_id = match resp {
        Envelope::ResOk { result, .. } => {
            let parsed: CommandInvokeResult = serde_json::from_value(Value::Object(result))?;
            assert_eq!(parsed.output.get("status"), Some(&json!("queued")));
            parsed
                .output
                .get("job_id")
                .and_then(Value::as_str)
                .ok_or("missing job_id")?
                .to_owned()
        }
        other => return Err(format!("expected ResOk with job_id, got {other:?}").into()),
    };

    // Send ping while slice is still running and verify immediate pong + health.report + completion event.
    let ping_ts = 1_700_000_000_000;
    let ping_sent = Instant::now();
    write_frame(
        &mut stream,
        &Envelope::Ping { ts_ms: ping_ts },
        MAX_FRAME_BYTES,
    )?;

    let mut got_pong = false;
    let mut got_health = false;
    let mut got_job_event = false;
    for env in observed.drain(..) {
        if let Envelope::Notify { method, .. } = env
            && method == "health.report"
        {
            got_health = true;
        }
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !(got_pong && got_health && got_job_event) {
        let env = read_frame(&mut stream, MAX_FRAME_BYTES)?;
        match env {
            Envelope::Pong { ts_ms } if ts_ms == ping_ts => {
                assert!(
                    ping_sent.elapsed() < Duration::from_millis(300),
                    "pong was blocked by slice job"
                );
                got_pong = true;
            }
            Envelope::Notify { method, params, .. } if method == "health.report" => {
                let _ = params;
                got_health = true;
            }
            Envelope::Notify { method, params, .. } if method == "event.emit" => {
                let ev: EventEmitParams = serde_json::from_value(Value::Object(params))?;
                ev.validate()?;
                assert_eq!(ev.topic, "print.job.state");
                assert_eq!(ev.payload.get("job_id"), Some(&json!(job_id)));
                assert_eq!(ev.payload.get("state"), Some(&json!("completed")));
                let encoded = serde_json::to_vec(&ev.payload)?;
                assert!(encoded.len() <= MAX_EVENT_PAYLOAD_BYTES);
                got_job_event = true;
            }
            _ => {}
        }
    }

    assert!(got_pong, "did not receive pong during active slice");
    assert!(got_health, "did not receive health.report");
    assert!(
        got_job_event,
        "did not receive print.job.state completion event"
    );

    handle.stop();
    Ok(())
}

#[test]
fn update_prepare_refuses_while_printing_and_update_drain_exits_cleanly() -> TestResult {
    let dir = TestDir::new()?;
    let owod_sock = dir.path().join("o.sock");
    let listener = CtlUnixListener::bind(&owod_sock)?;
    let (live, paths) = make_live_service(&dir, None, None)?;

    // Mark h2c-desk plate as Printing in queue.json.
    let store = QueueStore::new(paths.queue_file());
    let printer = PrinterId::parse("h2c-desk")?;
    store.update(|queue| queue.take_for_start(&printer, "apr_0123456789abcdef0123456789abcdef"))?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let handle = spawn_ctl_client(
        Arc::clone(&live),
        ctl_config_for(owod_sock),
        Arc::clone(&shutdown),
    );
    let (mut stream, _reg) = accept_and_register(&listener)?;

    // Non-forced update.prepare refuses with active_print_job.
    let prep = UpdatePrepareParams {
        target_version: "0.2.0".to_owned(),
        force: None,
    };
    let Value::Object(params) = serde_json::to_value(&prep)? else {
        return Err("params not object".into());
    };
    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 2,
            method: "update.prepare".to_owned(),
            params,
        },
        MAX_FRAME_BYTES,
    )?;
    let (resp, _) = read_until_response(&mut stream, 2)?;
    match resp {
        Envelope::ResOk { result, .. } => {
            let parsed: UpdatePrepareResult = serde_json::from_value(Value::Object(result))?;
            assert!(!parsed.ready);
            assert_eq!(parsed.busy_reason.as_deref(), Some("active_print_job"));
        }
        other => return Err(format!("expected update.prepare ResOk, got {other:?}").into()),
    }

    // Forced update.prepare returns ready: true.
    let prep_force = UpdatePrepareParams {
        target_version: "0.2.0".to_owned(),
        force: Some(true),
    };
    let Value::Object(params) = serde_json::to_value(&prep_force)? else {
        return Err("params not object".into());
    };
    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 4,
            method: "update.prepare".to_owned(),
            params,
        },
        MAX_FRAME_BYTES,
    )?;
    let (resp, _) = read_until_response(&mut stream, 4)?;
    match resp {
        Envelope::ResOk { result, .. } => {
            let parsed: UpdatePrepareResult = serde_json::from_value(Value::Object(result))?;
            assert!(parsed.ready);
        }
        other => return Err(format!("expected forced update.prepare ResOk, got {other:?}").into()),
    }

    // update.drain returns ready/flushed/exiting and sets shutdown within deadline_ms.
    let drain_start = Instant::now();
    let drain = UpdateDrainParams {
        target_version: "0.2.0".to_owned(),
        deadline_ms: Some(2000),
        timeout_ms: None,
        force: Some(true),
    };
    let Value::Object(params) = serde_json::to_value(&drain)? else {
        return Err("params not object".into());
    };
    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 6,
            method: "update.drain".to_owned(),
            params,
        },
        MAX_FRAME_BYTES,
    )?;
    let (resp, _) = read_until_response(&mut stream, 6)?;
    match resp {
        Envelope::ResOk { result, .. } => {
            let parsed: UpdateDrainResult = serde_json::from_value(Value::Object(result))?;
            assert!(parsed.ready);
            assert_eq!(parsed.flushed, Some(true));
            assert_eq!(parsed.exiting, Some(true));
        }
        other => return Err(format!("expected update.drain ResOk, got {other:?}").into()),
    }
    assert!(shutdown.load(Ordering::Acquire));
    assert!(drain_start.elapsed() < Duration::from_millis(2000));

    handle.stop();
    Ok(())
}

#[test]
fn config_changed_dedupes_echoes_and_kqueue_hot_reloads_standalone() -> TestResult {
    let dir = TestDir::new()?;
    let (live, paths) = make_live_service(&dir, None, None)?;
    assert_eq!(live.snapshot().fleet.printers.len(), 2);

    // Update print.toml to 1 printer and send config.changed with a blake3 digest.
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
    let b3 = "a".repeat(64);
    let ev = ConfigChangedParams {
        file: "print.toml".to_owned(),
        generation: 1,
        blake3: b3.clone(),
        changed_keys: vec!["printers".to_owned()],
    };
    assert!(live.handle_config_changed(&ev));
    assert_eq!(live.snapshot().fleet.printers.len(), 1);
    let gen_after_first = live.generation();

    // Duplicate (file, blake3) is suppressed as an echo reload.
    assert!(!live.handle_config_changed(&ev));
    assert_eq!(live.generation(), gen_after_first);

    // Standalone kqueue watcher reloads when print.toml changes on disk without owod.
    let shutdown = Arc::new(AtomicBool::new(false));
    let watcher = spawn_config_watcher(Arc::clone(&live), Arc::clone(&shutdown));
    thread::sleep(Duration::from_millis(100));
    write_atomic_private(&paths.print_config(), FLEET_TOML.as_bytes())?;

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && live.snapshot().fleet.printers.len() != 2 {
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(live.snapshot().fleet.printers.len(), 2);

    shutdown.store(true, Ordering::Release);
    let _ = watcher.join();
    Ok(())
}

#[test]
fn security_halted_on_symlinked_owod_socket() -> TestResult {
    let dir = TestDir::new()?;
    let target = dir.path().join("r.sock");
    let link = dir.path().join("o.sock");
    symlink(&target, &link)?;

    let (live, _paths) = make_live_service(&dir, None, None)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let handle = spawn_ctl_client(
        Arc::clone(&live),
        ctl_config_for(link),
        Arc::clone(&shutdown),
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && handle.phase() != ClientPhase::SecurityHalted {
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(handle.phase(), ClientPhase::SecurityHalted);

    handle.stop();
    Ok(())
}
