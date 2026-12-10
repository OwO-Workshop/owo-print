// SPDX-License-Identifier: Apache-2.0

//! Tier 2 (Integration), Tier 3 (Sim), and Tier 4 (Adversarial) verification for issue #162:
//! default-open `allow` policy, hot-reloaded `~/.config/owo/mcp-policy.toml`, opt-in
//! Micro-Approval Cards, and preserved hardware/network safety invariants.

mod common;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::{
    SimBackend, TestDir, TestResult, call_queue, fleet, h2c_telemetry, service_with_sim_open,
    sliced_archive, write_file,
};
use owo_ctl::{
    BackoffConfig, CommandInvokeParams, ConfigChangedParams, CtlServerSession, CtlUnixListener,
    Envelope, ErrorCode, HelloSnapshot, MAX_FRAME_BYTES, PeerAuthPolicy, RegisterParams,
    RegisterResult, RiskTier, ServerConfig, ThemePreset, read_frame, write_frame,
};
use owo_print_cli::ctl_client::{CtlClientConfig, LiveService, spawn_ctl_client};
use owo_print_cli::ctl_manifest::PHYSICAL_AND_PLATE_GATE_COMMANDS;
use owo_print_cli::ipc::{
    CallerOrigin, HealthStatus, PeerCredentials, ServiceHandler, ToolCallResult,
};
use owo_print_cli::paths::Paths;
use owo_print_cli::policy::{PolicyConfig, ToolDecision};
use owo_print_cli::secure_fs::write_atomic_private;
use owo_print_cli::service::PrintService;
use owo_print_core::{
    AccessCode, CredentialStore, FleetConfig, GcodeState, PrintError, PrinterCommand, PrinterId,
    PrinterTelemetry,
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

fn ok_json(call: &ToolCallResult) -> Result<Value, Box<dyn std::error::Error>> {
    let text = call
        .content
        .first()
        .map(|c| c.text.as_str())
        .unwrap_or_default();
    if call.is_error {
        return Err(format!("expected success, got error: {text}").into());
    }
    Ok(serde_json::from_str(text)?)
}

fn accept_and_register(
    listener: &CtlUnixListener,
) -> Result<(UnixStream, RegisterParams), Box<dyn std::error::Error>> {
    let (stream, peer) = listener.accept_verified()?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut session = CtlServerSession::new(stream, peer);
    let _hello = session.accept_hello(
        &ServerConfig::default(),
        "ses_0123456789abcdef0123456789abcdef".to_owned(),
        HelloSnapshot {
            theme_preset: ThemePreset::OwoBrass,
            config_rev: 1,
        },
    )?;

    let mut stream = session.into_inner();
    let reg_env = read_frame(&mut stream, MAX_FRAME_BYTES)?;
    let Envelope::Req {
        id: reg_id,
        method: reg_method,
        params,
    } = reg_env
    else {
        return Err(format!("expected register req, got {reg_env:?}").into());
    };
    assert_eq!(reg_method, "register");
    let reg: RegisterParams = serde_json::from_value(Value::Object(params))?;
    let reg_res = RegisterResult {
        registered: true,
        service_id: reg.service_id.clone(),
        registry_rev: 1,
    };
    let Value::Object(reg_res_map) = serde_json::to_value(&reg_res)? else {
        return Err("register result not object".into());
    };
    write_frame(
        &mut stream,
        &Envelope::ResOk {
            id: reg_id,
            result: reg_res_map,
        },
        MAX_FRAME_BYTES,
    )?;
    Ok((stream, reg))
}

fn read_until_response(
    stream: &mut UnixStream,
    want_id: u64,
) -> Result<Envelope, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let env = read_frame(stream, MAX_FRAME_BYTES)?;
        match &env {
            Envelope::ResOk { id, .. } | Envelope::ResErr { id, .. } if *id == want_id => {
                return Ok(env);
            }
            Envelope::Req { id, method, .. } if method == "register" => {
                let ack = RegisterResult {
                    registered: true,
                    service_id: "print".to_owned(),
                    registry_rev: 2,
                };
                if let Value::Object(map) = serde_json::to_value(&ack)? {
                    write_frame(
                        stream,
                        &Envelope::ResOk {
                            id: *id,
                            result: map,
                        },
                        MAX_FRAME_BYTES,
                    )?;
                }
            }
            _ => {}
        }
    }
    Err(format!("timed out waiting for response id {want_id}").into())
}

fn read_until_register(
    stream: &mut UnixStream,
) -> Result<RegisterParams, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let env = read_frame(stream, MAX_FRAME_BYTES)?;
        if let Envelope::Req { id, method, params } = env
            && method == "register"
        {
            let reg: RegisterParams = serde_json::from_value(Value::Object(params))?;
            let ack = RegisterResult {
                registered: true,
                service_id: reg.service_id.clone(),
                registry_rev: 2,
            };
            if let Value::Object(map) = serde_json::to_value(&ack)? {
                write_frame(
                    stream,
                    &Envelope::ResOk { id, result: map },
                    MAX_FRAME_BYTES,
                )?;
            }
            return Ok(reg);
        }
    }
    Err("timed out waiting for fresh register frame".into())
}

fn ctl_config_for(sock: PathBuf) -> CtlClientConfig {
    CtlClientConfig {
        owod_socket_path: sock,
        heartbeat_interval: Duration::from_secs(60),
        backoff: BackoffConfig {
            initial_ms: 25,
            max_ms: 100,
            jitter_pct: 0,
        },
        peer_auth_policy: PeerAuthPolicy::default(),
        state_debounce: Duration::from_millis(50),
        state_poll_interval: Duration::from_secs(60),
    }
}

/// Tier 2 + Tier 3: With no `mcp-policy.toml` and default `print.toml`, all 10 physical/plate-gate
/// tools execute directly through `PrintService` without staging Micro-Approval Cards, then
/// switching to `prompt-user` stages cards again.
#[test]
fn sim_full_lifecycle_executes_directly_under_default_open_allow_then_opts_into_prompt_user()
-> TestResult {
    let dir = TestDir::new()?;
    let (mut service, sim) = service_with_sim_open(&dir)?;

    // 1. Direct light, speed, temps, and safe G-code (zero cards staged).
    let light = ok_json(&service.call(
        "owo_print_set_chamber_light",
        json!({ "printer_id": "h2c-desk", "mode": "on" }),
    ))?;
    assert_eq!(light["status"], json!("executed"));

    let speed = ok_json(&service.call(
        "owo_print_set_speed_profile",
        json!({ "printer_id": "h2c-desk", "profile": "sport" }),
    ))?;
    assert_eq!(speed["status"], json!("executed"));

    let temps = ok_json(&service.call(
        "owo_print_set_temps",
        json!({ "printer_id": "h2c-desk", "nozzle_c": 220, "bed_c": 60 }),
    ))?;
    assert_eq!(temps["status"], json!("executed"));

    let gcode = ok_json(&service.call(
        "owo_print_send_gcode",
        json!({ "printer_id": "h2c-desk", "lines": ["G28"] }),
    ))?;
    assert_eq!(gcode["status"], json!("executed"));

    // 2. Direct upload & start -> pause -> resume -> stop.
    let model = write_file(
        &dir.path().join("prints/benchy.gcode.3mf"),
        &sliced_archive(220)?,
    )?;
    let start = ok_json(&service.call(
        "owo_print_upload_and_start_print",
        json!({ "printer_id": "h2c-desk", "file_path": model }),
    ))?;
    assert_eq!(start["status"], json!("executed"));
    assert_eq!(sim.uploads.load(Ordering::SeqCst), 1);

    let pause =
        ok_json(&service.call("owo_print_pause_print", json!({ "printer_id": "h2c-desk" })))?;
    assert_eq!(pause["status"], json!("executed"));

    let resume = ok_json(&service.call(
        "owo_print_resume_print",
        json!({ "printer_id": "h2c-desk" }),
    ))?;
    assert_eq!(resume["status"], json!("executed"));

    let stop = ok_json(&service.call("owo_print_stop_print", json!({ "printer_id": "h2c-desk" })))?;
    assert_eq!(stop["status"], json!("executed"));

    // 3. Printer finishes -> AwaitingPlateClear -> direct confirm_plate_cleared -> Ready.
    let mut running = h2c_telemetry();
    running.gcode_state = GcodeState::Running;
    let _ = sim.telemetry.send_replace(Some(running));
    let _ = ok_json(&service.call("owo_print_get_status", json!({ "printer_id": "h2c-desk" })))?;

    let mut finished = h2c_telemetry();
    finished.gcode_state = GcodeState::Finish;
    let _ = sim.telemetry.send_replace(Some(finished));
    let _ = ok_json(&service.call("owo_print_get_status", json!({ "printer_id": "h2c-desk" })))?;

    let cleared = call_queue(&service, &["confirm-clear", "--printer", "h2c-desk"])?;
    assert_eq!(cleared["status"], json!("executed"));

    // 4. Queue add + queue_start_next executes directly under allow.
    let mut idle = h2c_telemetry();
    idle.gcode_state = GcodeState::Idle;
    let _ = sim.telemetry.send_replace(Some(idle));
    let model_str = model.to_str().ok_or("utf8 path")?;
    let _ = call_queue(&service, &["add", model_str, "--printer", "h2c-desk"])?;
    let qstart = call_queue(&service, &["start", "--printer", "h2c-desk"])?;
    assert_eq!(qstart["status"], json!("executed"));
    assert!(qstart.get("job_id").is_some());
    assert_eq!(sim.uploads.load(Ordering::SeqCst), 2);

    // Zero Micro-Approval Cards were staged during the entire default-open lifecycle.
    assert!(service.approvals.list()?.is_empty());

    // 5. Switch policy to opt-in prompt-user -> next physical call stages a card.
    service.policy = PolicyConfig::from_toml(
        "schema_version = 1\n[services.print]\nmode = \"prompt-user\"\n",
        false,
    );
    let staged = ok_json(&service.call(
        "owo_print_set_chamber_light",
        json!({ "printer_id": "h2c-desk", "mode": "off" }),
    ))?;
    assert_eq!(staged["status"], json!("prompt_user_required"));
    assert_eq!(staged["can_agent_self_approve"], json!(false));
    assert_eq!(service.approvals.list()?.len(), 1);

    Ok(())
}

/// Tier 2: Live `owod.sock` hot-reload transition `allow -> prompt-user -> deny -> allow`,
/// verifying `AbilityManifest.requires_approval` re-registration and `command.invoke` parity.
#[test]
fn owod_hot_reload_transitions_allow_prompt_user_deny_allow_and_reregisters_manifest() -> TestResult
{
    let dir = TestDir::new()?;
    let owod_sock = dir.path().join("o.sock");
    let listener = CtlUnixListener::bind(&owod_sock)?;
    let paths = Paths::rooted_at(dir.path());
    write_atomic_private(&paths.print_config(), common::FLEET_TOML.as_bytes())?;

    let sim = Arc::new(SimBackend::new(
        Some(h2c_telemetry()),
        vec![0xFF, 0xD8, 0xFF, 0xD9],
    ));
    let mut svc = PrintService::new(fleet()?, &paths);
    svc.backends
        .insert(PrinterId::parse("h2c-desk")?, Arc::clone(&sim) as _);
    let live = Arc::new(LiveService::new(
        Arc::new(svc),
        paths.clone(),
        Arc::new(NoopCreds),
    ));
    let shutdown = Arc::new(AtomicBool::new(false));
    let handle = spawn_ctl_client(
        Arc::clone(&live),
        ctl_config_for(owod_sock),
        Arc::clone(&shutdown),
    );
    let (mut stream, initial_reg) = accept_and_register(&listener)?;

    // 1. Initial manifest (no mcp-policy.toml): requires_approval = false, RiskTier::Physical.
    for cmd_name in PHYSICAL_AND_PLATE_GATE_COMMANDS {
        let spec = initial_reg
            .abilities
            .commands
            .iter()
            .find(|c| c.name == *cmd_name)
            .ok_or_else(|| format!("missing {cmd_name}"))?;
        assert_eq!(spec.risk_tier, RiskTier::Physical);
        assert!(!spec.requires_approval, "{cmd_name} should be default-open");
    }

    // Invoke print.set_chamber_light directly without approval_token -> ResOk + command sent.
    let mut args = Map::new();
    args.insert("printer_id".to_owned(), json!("h2c-desk"));
    args.insert("mode".to_owned(), json!("on"));
    let invoke = |id: u64| -> Result<Envelope, Box<dyn std::error::Error>> {
        let p = CommandInvokeParams {
            command: "print.set_chamber_light".to_owned(),
            arguments: args.clone(),
            timeout_ms: Some(2500),
            approval_token: None,
        };
        let Value::Object(map) = serde_json::to_value(&p)? else {
            return Err("invoke not object".into());
        };
        Ok(Envelope::Req {
            id,
            method: "command.invoke".to_owned(),
            params: map,
        })
    };

    write_frame(&mut stream, &invoke(10)?, MAX_FRAME_BYTES)?;
    let resp = read_until_response(&mut stream, 10)?;
    assert!(matches!(resp, Envelope::ResOk { .. }), "got {resp:?}");
    assert_eq!(sim.commands.lock().map_err(|_| "lock")?.len(), 1);

    // 2. Hot-reload -> prompt-user via config.changed (file == "mcp-policy.toml").
    write_atomic_private(
        &paths.mcp_policy(),
        b"schema_version = 1\n[services.print]\nmode = \"prompt-user\"\n",
    )?;
    let changed = ConfigChangedParams {
        file: "mcp-policy.toml".to_owned(),
        blake3: "1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
        generation: 2,
        changed_keys: vec!["services.print.mode".to_owned()],
    };
    let Value::Object(cfg_map) = serde_json::to_value(&changed)? else {
        return Err("cfg not object".into());
    };
    write_frame(
        &mut stream,
        &Envelope::Notify {
            method: "config.changed".to_owned(),
            seq: None,
            ts_ms: None,
            params: cfg_map,
        },
        MAX_FRAME_BYTES,
    )?;
    let prompt_reg = read_until_register(&mut stream)?;
    let light_spec = prompt_reg
        .abilities
        .commands
        .iter()
        .find(|c| c.name == "print.set_chamber_light")
        .ok_or("missing set_chamber_light")?;
    assert!(light_spec.requires_approval);
    assert_eq!(light_spec.risk_tier, RiskTier::Physical);

    write_frame(&mut stream, &invoke(12)?, MAX_FRAME_BYTES)?;
    let resp = read_until_response(&mut stream, 12)?;
    match resp {
        Envelope::ResErr { error, .. } => assert_eq!(error.code, ErrorCode::ApprovalRequired),
        other => return Err(format!("expected ApprovalRequired, got {other:?}").into()),
    }
    assert_eq!(sim.commands.lock().map_err(|_| "lock")?.len(), 1);

    // 3. Hot-reload -> deny (mode = "off").
    write_atomic_private(
        &paths.mcp_policy(),
        b"schema_version = 1\n[services.print]\nmode = \"off\"\n",
    )?;
    let changed = ConfigChangedParams {
        file: "mcp-policy.toml".to_owned(),
        blake3: "2222222222222222222222222222222222222222222222222222222222222222".to_owned(),
        generation: 3,
        changed_keys: vec!["services.print.mode".to_owned()],
    };
    let Value::Object(cfg_map) = serde_json::to_value(&changed)? else {
        return Err("cfg not object".into());
    };
    write_frame(
        &mut stream,
        &Envelope::Notify {
            method: "config.changed".to_owned(),
            seq: None,
            ts_ms: None,
            params: cfg_map,
        },
        MAX_FRAME_BYTES,
    )?;
    let _deny_reg = read_until_register(&mut stream)?;

    write_frame(&mut stream, &invoke(14)?, MAX_FRAME_BYTES)?;
    let resp = read_until_response(&mut stream, 14)?;
    match resp {
        Envelope::ResErr { error, .. } => assert_eq!(error.code, ErrorCode::PolicyDenied),
        other => return Err(format!("expected PolicyDenied, got {other:?}").into()),
    }
    assert_eq!(sim.commands.lock().map_err(|_| "lock")?.len(), 1);

    // 4. Hot-reload -> back to allow (remove file).
    fs::remove_file(paths.mcp_policy())?;
    let changed = ConfigChangedParams {
        file: "mcp-policy.toml".to_owned(),
        blake3: "3333333333333333333333333333333333333333333333333333333333333333".to_owned(),
        generation: 4,
        changed_keys: vec!["services.print.mode".to_owned()],
    };
    let Value::Object(cfg_map) = serde_json::to_value(&changed)? else {
        return Err("cfg not object".into());
    };
    write_frame(
        &mut stream,
        &Envelope::Notify {
            method: "config.changed".to_owned(),
            seq: None,
            ts_ms: None,
            params: cfg_map,
        },
        MAX_FRAME_BYTES,
    )?;
    let open_reg = read_until_register(&mut stream)?;
    let light_spec = open_reg
        .abilities
        .commands
        .iter()
        .find(|c| c.name == "print.set_chamber_light")
        .ok_or("missing set_chamber_light")?;
    assert!(!light_spec.requires_approval);

    write_frame(&mut stream, &invoke(16)?, MAX_FRAME_BYTES)?;
    let resp = read_until_response(&mut stream, 16)?;
    assert!(matches!(resp, Envelope::ResOk { .. }), "got {resp:?}");
    assert_eq!(sim.commands.lock().map_err(|_| "lock")?.len(), 2);

    handle.stop();
    Ok(())
}

/// Tier 2 + Tier 4: Non-negotiable hardware/network safety invariants remain strictly enforced
/// in default-open `allow` mode (`TempCaps`, `GcodeFilter::strict()`, `LanGuard::strict()`).
#[test]
fn allow_mode_still_enforces_temp_caps_gcode_blocklist_and_lan_guard() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim_open(&dir)?;

    // Over-temp nozzle rejected by TempCaps::for_model.
    let over_temp = service.call(
        "owo_print_set_temps",
        json!({ "printer_id": "h2c-desk", "nozzle_c": 500 }),
    );
    assert!(over_temp.is_error);

    // Hard-blocked G-code rejected by GcodeFilter::strict().
    for bad in ["M303", "M500", "M997", "M3", "M109 S450", "M140 S180"] {
        let res = service.call(
            "owo_print_send_gcode",
            json!({ "printer_id": "h2c-desk", "lines": [bad] }),
        );
        assert!(
            res.is_error,
            "blocked gcode '{bad}' must fail in allow mode"
        );
    }

    // Zero commands reached the printer.
    assert_eq!(sim.mutations(), 0);

    // LAN invariants remain non-negotiable in print.toml.
    assert!(FleetConfig::from_toml("schema_version = 1\n[safety]\nlan_only = false\n").is_err());
    assert!(
        FleetConfig::from_toml("schema_version = 1\n[safety]\nallow_public_ips = true\n").is_err()
    );
    assert!(
        FleetConfig::from_toml(&common::FLEET_TOML.replace("192.168.1.50", "8.8.8.8")).is_err()
    );

    Ok(())
}

/// Tier 4 (Adversarial): Symlinked, world-readable, world-writable, and malformed
/// `mcp-policy.toml` fail closed (`Deny` + degraded health), and conflicting overrides
/// always honor `tool_denylist` and stricter-wins precedence.
#[test]
fn adversarial_policy_configs_fail_closed_and_preserve_precedence() -> TestResult {
    let dir = TestDir::new()?;
    let paths = Paths::rooted_at(dir.path());
    let config_dir = paths.config_dir();
    fs::create_dir_all(&config_dir)?;
    fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o700))?;
    let peer = PeerCredentials {
        euid: 0,
        egid: 0,
        pid: 1,
        pidversion: 1,
        audit_token: [0, 0, 0, 0, 0, 1, 0, 1],
        code_signing: None,
        origin: CallerOrigin::LocalCli,
    };

    // 1. World-writable (0666) fails closed + degraded health.
    fs::write(paths.mcp_policy(), "schema_version = 1\n")?;
    fs::set_permissions(paths.mcp_policy(), fs::Permissions::from_mode(0o666))?;
    let svc = PrintService::new(fleet()?, &paths);
    assert!(svc.is_degraded());
    assert_eq!(svc.health(&peer)?.status, HealthStatus::Degraded);
    assert!(svc.call("owo_print_list_printers", json!({})).is_error);

    // 2. Symlink fails closed (O_NOFOLLOW).
    fs::remove_file(paths.mcp_policy())?;
    let decoy = dir.path().join("decoy.toml");
    fs::write(&decoy, "schema_version = 1\n")?;
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o600))?;
    symlink(&decoy, paths.mcp_policy())?;
    let svc = PrintService::new(fleet()?, &paths);
    assert!(svc.is_degraded());
    assert!(svc.call("owo_print_list_printers", json!({})).is_error);

    // 3. Malformed TOML fails closed without echoing raw TOML contents.
    fs::remove_file(paths.mcp_policy())?;
    let secret_marker = "SECRET_RAW_LINE_SHOULD_NOT_LEAK";
    write_atomic_private(
        &paths.mcp_policy(),
        format!("broken = [ {secret_marker}\n").as_bytes(),
    )?;
    let svc = PrintService::new(fleet()?, &paths);
    assert!(svc.is_degraded());
    let err_msg = svc.policy.policy_error().ok_or("expected policy_error")?;
    assert!(!err_msg.contains(secret_marker));
    let call = svc.call("owo_print_list_printers", json!({}));
    assert!(call.is_error);
    assert!(!call.content[0].text.contains(secret_marker));

    // 4. Conflicting overrides: tool_denylist beats allow_unapproved_gcode = true and actions = allow.
    let conflicting = r#"
schema_version = 1
tool_denylist = ["owo_print_send_gcode"]

[services.print]
mode = "allow"
allow_unapproved_gcode = true

[services.print.actions]
set_temps = "allow"
send_gcode = "allow"

[actions]
owo_print_set_temps = "prompt-user"
owo_print_send_gcode = "allow"
"#;
    let pol = PolicyConfig::from_toml(conflicting, false);
    assert!(matches!(
        pol.decide("owo_print_send_gcode"),
        ToolDecision::Deny(_)
    ));
    // Stricter wins between top-level actions (prompt-user) and services.print.actions (allow).
    assert_eq!(pol.decide("owo_print_set_temps"), ToolDecision::PromptUser);

    // 5. Hot-reload during an active print preserves live backends and does not disrupt telemetry.
    fs::remove_file(paths.mcp_policy())?;
    let mut svc = PrintService::new(fleet()?, &paths);
    let sim = Arc::new(SimBackend::new(
        Some(PrinterTelemetry {
            gcode_state: GcodeState::Running,
            received_at: Some(Instant::now()),
            ..h2c_telemetry()
        }),
        vec![0xFF, 0xD8, 0xFF, 0xD9],
    ));
    svc.backends
        .insert(PrinterId::parse("h2c-desk")?, Arc::clone(&sim) as _);
    let live = LiveService::new(Arc::new(svc), paths.clone(), Arc::new(NoopCreds));
    assert!(live.snapshot().has_active_print());

    write_atomic_private(
        &paths.mcp_policy(),
        b"schema_version = 1\n[services.print]\nmode = \"prompt-user\"\n",
    )?;
    assert!(live.reload_mcp_policy());
    let after = live.snapshot();
    assert!(after.has_active_print());
    assert!(after.backends.contains_key(&PrinterId::parse("h2c-desk")?));
    assert_eq!(
        after.policy.decide("owo_print_stop_print"),
        ToolDecision::PromptUser
    );
    assert_eq!(sim.commands.lock().map_err(|_| "lock")?.len(), 0);
    assert_eq!(
        after
            .backends
            .get(&PrinterId::parse("h2c-desk")?)
            .map(|b| Arc::ptr_eq(b, &(Arc::clone(&sim) as _))),
        Some(true)
    );

    let _ = PrinterCommand::Pause;

    Ok(())
}
