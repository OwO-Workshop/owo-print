// SPDX-License-Identifier: Apache-2.0

//! PRINT-07 human approval path: single-use resolve, re-validation of every invariant at
//! approve time, dispatch through `PrinterBackend`, the camera-unavailable gate, and proof
//! that no MCP tool call can approve.

mod common;

use std::fs;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use common::{
    BoxResult, SimBackend, TestDir, TestResult, service_with_sim, sliced_archive,
    sliced_archive_for_plate, write_file,
};
use owo_print_cli::catalog;
use owo_print_cli::ipc::ToolCallResult;
use owo_print_cli::paths::Paths;
use owo_print_cli::service::{BACKEND_NOT_CONNECTED, PrintService};
use owo_print_core::{
    ApprovalDecision, ApprovalId, ApprovalStatus, CAMERA_UNAVAILABLE_BANNER, InMemoryApprovalQueue,
    MAX_TELEMETRY_AGE, PrinterCommand, PrinterId, StagedAction,
};
use serde_json::{Value, json};

/// Parses the first content block as JSON; fails if the result is a tool error.
fn ok_json(result: &ToolCallResult) -> BoxResult<Value> {
    let text = &result.content.first().ok_or("empty content")?.text;
    if result.is_error {
        return Err(format!("unexpected tool error: {text}").into());
    }
    Ok(serde_json::from_str(text)?)
}

/// Stages `tool` through the MCP dispatch path and returns the card id.
fn stage(service: &PrintService, tool: &str, args: Value) -> BoxResult<ApprovalId> {
    let staged = ok_json(&service.call(tool, args))?;
    assert_eq!(staged["status"], json!("prompt_user_required"));
    Ok(ApprovalId::parse(
        staged["approval_id"].as_str().ok_or("no approval id")?,
    )?)
}

/// Current status of `id`.
fn status(service: &PrintService, id: &ApprovalId) -> BoxResult<ApprovalStatus> {
    Ok(service.approvals.get(id)?.ok_or("record missing")?.status)
}

/// Stages a valid `.gcode.3mf` start on `h2c-desk` and returns the card id.
fn stage_start(service: &PrintService, dir: &TestDir) -> BoxResult<ApprovalId> {
    let source = write_file(
        &dir.path().join("prints/benchy.gcode.3mf"),
        &sliced_archive(220)?,
    )?;
    stage(
        service,
        "owo_print_upload_and_start_print",
        json!({ "printer_id": "h2c-desk", "file_path": source }),
    )
}

/// Stages `action` straight into the queue, as a tampered or forged card would arrive.
fn stage_raw(service: &PrintService, action: StagedAction) -> BoxResult<ApprovalId> {
    Ok(service.approvals.stage(action)?.id)
}

/// A pause card for `h2c-desk` built by hand, for tampering.
fn raw_action(commands: Vec<PrinterCommand>) -> BoxResult<StagedAction> {
    Ok(StagedAction {
        tool: "owo_print_set_temps".to_owned(),
        printer_id: PrinterId::parse("h2c-desk")?,
        commands,
        upload: None,
        summary: "tampered".to_owned(),
        danger: false,
        camera_snapshot: None,
        current_telemetry: None,
        printer_lan_ip: "192.168.1.50".parse()?,
        printer_backend: Some(owo_print_core::PrinterBackendKind::BambuLan),
        camera_required: false,
        camera_error: None,
    })
}

#[test]
fn approving_a_start_uploads_the_frozen_copy_then_starts_once() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    let id = stage_start(&service, &dir)?;

    let card = service.resolve_approval(id.as_str(), ApprovalDecision::Approve, false)?;
    assert_eq!(card["status"], json!("approved"));
    assert!(
        card["outcome"]
            .as_str()
            .is_some_and(|o| o.starts_with("dispatched"))
    );
    assert_eq!(sim.uploads.load(Ordering::SeqCst), 1);
    // A lazily connected backend must be connected before dispatch.
    assert_eq!(sim.connects.load(Ordering::SeqCst), 1);
    let commands = sim.commands.lock().map_err(|_| "poisoned")?.clone();
    assert!(matches!(
        commands.as_slice(),
        [PrinterCommand::StartProjectFile(req)] if req.file == "benchy.gcode.3mf"
    ));

    // Single use: a second approve or a late deny never dispatches again.
    for decision in [ApprovalDecision::Approve, ApprovalDecision::Deny] {
        assert!(
            service
                .resolve_approval(id.as_str(), decision, true)
                .is_err()
        );
    }
    assert_eq!(sim.mutations(), 2);
    Ok(())
}

#[test]
fn approving_a_plate_2_card_uploads_for_plate_2() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    // No plate 1 in this file, so the backend must be handed plate 2 to validate.
    let source = write_file(
        &dir.path().join("prints/plate2.gcode.3mf"),
        &sliced_archive_for_plate(2, 220)?,
    )?;
    let id = stage(
        &service,
        "owo_print_upload_and_start_print",
        json!({ "printer_id": "h2c-desk", "file_path": source, "plate_index": 2 }),
    )?;

    let card = service.resolve_approval(id.as_str(), ApprovalDecision::Approve, false)?;
    assert_eq!(card["status"], json!("approved"), "{card}");
    assert_eq!(*sim.upload_plates.lock().map_err(|_| "poisoned")?, [2]);
    let commands = sim.commands.lock().map_err(|_| "poisoned")?.clone();
    assert!(matches!(
        commands.as_slice(),
        [PrinterCommand::StartProjectFile(req)] if req.plate_index == 2
    ));
    Ok(())
}

#[test]
fn deny_sends_nothing_and_cannot_be_re_approved() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    let id = stage(
        &service,
        "owo_print_stop_print",
        json!({ "printer_id": "h2c-desk" }),
    )?;
    let card = service.resolve_approval(id.as_str(), ApprovalDecision::Deny, false)?;
    assert_eq!(card["status"], json!("denied"));
    assert!(
        service
            .resolve_approval(id.as_str(), ApprovalDecision::Approve, true)
            .is_err()
    );
    assert_eq!(sim.mutations(), 0);
    Ok(())
}

#[test]
fn expired_card_fails_closed_with_zero_printer_io() -> TestResult {
    let dir = TestDir::new()?;
    let (mut service, sim) = service_with_sim(&dir)?;
    let now = Arc::new(std::sync::atomic::AtomicU64::new(1_000_000));
    let clock = Arc::clone(&now);
    service.approvals = Arc::new(InMemoryApprovalQueue::with_clock(
        600,
        Arc::new(move || clock.load(Ordering::SeqCst)),
    ));
    let id = stage(
        &service,
        "owo_print_pause_print",
        json!({ "printer_id": "h2c-desk" }),
    )?;
    now.store(1_000_000 + 600_000, Ordering::SeqCst);
    let err = service
        .resolve_approval(id.as_str(), ApprovalDecision::Approve, true)
        .err()
        .ok_or("expired card was approved")?;
    assert!(err.contains("expired"), "{err}");
    assert_eq!(status(&service, &id)?, ApprovalStatus::Expired);
    assert_eq!(sim.mutations(), 0);
    Ok(())
}

#[test]
fn a_3mf_swapped_after_staging_aborts_before_upload() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    let id = stage_start(&service, &dir)?;
    let upload = service
        .approvals
        .get(&id)?
        .and_then(|r| r.action.upload)
        .ok_or("no staged upload")?;
    fs::write(&upload.local_path, sliced_archive(230)?)?;

    let err = service
        .resolve_approval(id.as_str(), ApprovalDecision::Approve, false)
        .err()
        .ok_or("swapped file was approved")?;
    assert!(
        err.contains("sha256") && err.contains("'benchy.gcode.3mf'"),
        "{err}"
    );
    assert_eq!(status(&service, &id)?, ApprovalStatus::Denied);
    assert_eq!(sim.mutations(), 0, "nothing may reach FTPS or MQTT");
    Ok(())
}

#[test]
fn a_symlinked_staged_upload_is_refused() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    let id = stage_start(&service, &dir)?;
    let upload = service
        .approvals
        .get(&id)?
        .and_then(|r| r.action.upload)
        .ok_or("no staged upload")?;
    let real = dir.path().join("real.gcode.3mf");
    fs::rename(&upload.local_path, &real)?;
    std::os::unix::fs::symlink(&real, &upload.local_path)?;

    assert!(
        service
            .resolve_approval(id.as_str(), ApprovalDecision::Approve, false)
            .is_err()
    );
    assert_eq!(sim.mutations(), 0);
    Ok(())
}

#[test]
fn uploaded_digest_mismatch_never_starts_the_print() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    sim.corrupt_upload.store(true, Ordering::SeqCst);
    let id = stage_start(&service, &dir)?;

    let err = service
        .resolve_approval(id.as_str(), ApprovalDecision::Approve, false)
        .err()
        .ok_or("mismatched upload started a print")?;
    assert!(err.contains("not started"), "{err}");
    assert!(sim.commands.lock().map_err(|_| "poisoned")?.is_empty());
    let outcome = service.approvals.get(&id)?.and_then(|r| r.outcome);
    assert!(outcome.is_some_and(|o| o.contains("dispatch failed")));
    Ok(())
}

#[test]
fn tampered_temperatures_are_rejected_at_resolve() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    for cmd in [
        PrinterCommand::SetNozzleTemp {
            extruder_index: 0,
            target_c: 351,
        },
        PrinterCommand::SetNozzleTemp {
            extruder_index: 2,
            target_c: 200,
        },
        PrinterCommand::SetBedTemp { target_c: 121 },
        PrinterCommand::SetChamberTemp { target_c: 66 },
    ] {
        let id = stage_raw(&service, raw_action(vec![cmd.clone()])?)?;
        assert!(
            service
                .resolve_approval(id.as_str(), ApprovalDecision::Approve, true)
                .is_err(),
            "{cmd:?}"
        );
        assert_eq!(status(&service, &id)?, ApprovalStatus::Denied);
    }

    // P1S has no chamber heater: any chamber target above 0 is out of bounds.
    let mut p1s = raw_action(vec![PrinterCommand::SetChamberTemp { target_c: 1 }])?;
    p1s.printer_id = PrinterId::parse("p1s-shelf")?;
    p1s.printer_lan_ip = "10.0.0.20".parse()?;
    let id = stage_raw(&service, p1s)?;
    assert!(
        service
            .resolve_approval(id.as_str(), ApprovalDecision::Approve, true)
            .is_err()
    );
    assert_eq!(sim.mutations(), 0);

    // Control: the same hand-built card with an in-range target dispatches, so the
    // rejections above came from the temperature checks, not the fixture.
    let id = stage_raw(
        &service,
        raw_action(vec![PrinterCommand::SetBedTemp { target_c: 60 }])?,
    )?;
    service.resolve_approval(id.as_str(), ApprovalDecision::Approve, true)?;
    assert_eq!(sim.mutations(), 1);
    Ok(())
}

#[test]
fn an_approved_gcode_card_sends_the_normalized_lines_in_order() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    let id = stage(
        &service,
        "owo_print_send_gcode",
        json!({ "printer_id": "h2c-desk", "lines": ["g28", "m104 s200"] }),
    )?;
    let card = service.resolve_approval(id.as_str(), ApprovalDecision::Approve, false)?;
    assert_eq!(card["danger"], json!(true));
    let sent: Vec<String> = sim
        .commands
        .lock()
        .map_err(|_| "poisoned")?
        .iter()
        .filter_map(|c| match c {
            PrinterCommand::SendGcodeLine { gcode, .. } => Some(gcode.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(sent, ["G28", "M104 S200"]);
    Ok(())
}

#[test]
fn forged_card_shapes_are_rejected_at_resolve() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    let start_id = stage_start(&service, &dir)?;
    let start = service
        .approvals
        .get(&start_id)?
        .ok_or("record missing")?
        .action;
    let start_cmd = start.commands.first().cloned().ok_or("no start command")?;

    let mut wrong_file = start.clone();
    if let Some(PrinterCommand::StartProjectFile(req)) = wrong_file.commands.first_mut() {
        req.file = "other.gcode.3mf".to_owned();
    }
    let mut no_upload = start.clone();
    no_upload.upload = None;
    let mut upload_plus_extra = start.clone();
    upload_plus_extra.commands.push(PrinterCommand::Stop);
    let mut outside_dir = start.clone();
    if let Some(upload) = outside_dir.upload.as_mut() {
        let elsewhere = dir.path().join("elsewhere.gcode.3mf");
        fs::copy(&upload.local_path, &elsewhere)?;
        upload.local_path = elsewhere;
    }
    let too_many_lines = (0..=owo_print_core::MAX_GCODE_LINES)
        .map(|_| PrinterCommand::SendGcodeLine {
            gcode: "G28".to_owned(),
            allow_while_running: false,
        })
        .collect();

    let cases = [
        (
            raw_action(vec![PrinterCommand::SetLight {
                node: "work_light".to_owned(),
                mode: owo_print_core::LightMode::On,
            }])?,
            "light node",
        ),
        (raw_action(vec![PrinterCommand::PushAll])?, "push_all"),
        (raw_action(Vec::new())?, "no commands"),
        (raw_action(too_many_lines)?, "lines"),
        (raw_action(vec![start_cmd])?, "no staged upload"),
        (wrong_file, "different file"),
        (no_upload, "no staged upload"),
        (upload_plus_extra, "exactly one print start"),
        (outside_dir, "outside the private uploads dir"),
    ];
    for (action, reason) in cases {
        let id = stage_raw(&service, action)?;
        let err = service
            .resolve_approval(id.as_str(), ApprovalDecision::Approve, true)
            .err()
            .ok_or(format!("forged card ({reason}) was approved"))?;
        assert!(err.contains(reason), "{reason}: {err}");
    }
    assert_eq!(sim.mutations(), 0);
    Ok(())
}

#[test]
fn tampered_gcode_is_rejected_at_resolve() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    for gcode in [
        "M303 S200",
        "M302",
        "M500",
        "M502",
        "M997",
        "M999",
        "M1002",
        "G28\nM303 S200",
        "m104 s200",
    ] {
        let cmd = PrinterCommand::SendGcodeLine {
            gcode: gcode.to_owned(),
            allow_while_running: false,
        };
        let id = stage_raw(&service, raw_action(vec![cmd])?)?;
        assert!(
            service
                .resolve_approval(id.as_str(), ApprovalDecision::Approve, true)
                .is_err(),
            "{gcode:?}"
        );
    }
    let running = PrinterCommand::SendGcodeLine {
        gcode: "G28".to_owned(),
        allow_while_running: true,
    };
    let id = stage_raw(&service, raw_action(vec![running])?)?;
    assert!(
        service
            .resolve_approval(id.as_str(), ApprovalDecision::Approve, true)
            .is_err()
    );
    assert_eq!(sim.mutations(), 0);
    Ok(())
}

#[test]
fn a_changed_or_unknown_printer_ip_is_rejected_at_resolve() -> TestResult {
    let dir = TestDir::new()?;
    let (mut service, sim) = service_with_sim(&dir)?;
    let mut moved = raw_action(vec![PrinterCommand::Pause])?;
    moved.printer_lan_ip = "192.168.1.99".parse()?;
    // A live connection to a printer that is no longer in the fleet still fails closed.
    let ghost = PrinterId::parse("ghost-printer")?;
    service.backends.insert(ghost.clone(), sim.clone());
    let mut gone = raw_action(vec![PrinterCommand::Pause])?;
    gone.printer_id = ghost;
    for action in [moved, gone] {
        let id = stage_raw(&service, action)?;
        assert!(
            service
                .resolve_approval(id.as_str(), ApprovalDecision::Approve, true)
                .is_err()
        );
        assert_eq!(status(&service, &id)?, ApprovalStatus::Denied);
    }
    assert_eq!(sim.mutations(), 0);
    Ok(())
}

#[test]
fn public_and_non_lan_printer_ips_never_load_or_stage() -> TestResult {
    for ip in [
        "8.8.8.8",
        "1.1.1.1",
        "2001:4860:4860::8888",
        "printer.example.com",
        "127.0.0.1",
    ] {
        let toml = common::FLEET_TOML.replace("192.168.1.50", ip);
        assert!(
            owo_print_core::FleetConfig::from_toml(&toml).is_err(),
            "{ip} must fail closed"
        );
    }
    Ok(())
}

#[test]
fn camera_unavailable_card_requires_the_manual_plate_check() -> TestResult {
    let dir = TestDir::new()?;
    let mut service =
        PrintService::new(common::prompt_user_fleet()?, &Paths::rooted_at(dir.path()));
    service.fleet.safety.require_live_bed_frame = false;
    let sim = Arc::new(SimBackend::new(Some(common::h2c_telemetry()), Vec::new()));
    service
        .backends
        .insert(PrinterId::parse("h2c-desk")?, sim.clone());
    let source = write_file(
        &dir.path().join("prints/benchy.gcode.3mf"),
        &sliced_archive(220)?,
    )?;
    let staged = ok_json(&service.call(
        "owo_print_upload_and_start_print",
        json!({ "printer_id": "h2c-desk", "file_path": source }),
    ))?;
    assert_eq!(staged["camera_status"], json!("unavailable"));
    assert!(staged["expires_at_secs"].as_u64().is_some());
    let id = staged["approval_id"].as_str().ok_or("no id")?;

    let card = service.approval_card(id)?;
    assert_eq!(card["camera"]["status"], json!("unavailable"));
    assert_eq!(card["camera"]["banner"], json!(CAMERA_UNAVAILABLE_BANNER));
    assert!(
        card["camera"]["error"]
            .as_str()
            .is_some_and(|e| e.contains("camera offline"))
    );
    assert_eq!(card["requires_manual_plate_check"], json!(true));

    assert!(
        service
            .resolve_approval(id, ApprovalDecision::Approve, false)
            .is_err()
    );
    assert_eq!(sim.mutations(), 0);
    assert_eq!(
        status(&service, &ApprovalId::parse(id)?)?,
        ApprovalStatus::Pending
    );

    let card = service.resolve_approval(id, ApprovalDecision::Approve, true)?;
    assert_eq!(card["status"], json!("approved"));
    assert_eq!(card["manual_plate_checked"], json!(true));
    assert_eq!(sim.mutations(), 2);
    Ok(())
}

#[test]
fn resume_without_a_backend_is_staged_camera_unavailable() -> TestResult {
    let dir = TestDir::new()?;
    let mut service =
        PrintService::new(common::prompt_user_fleet()?, &Paths::rooted_at(dir.path()));
    service.fleet.safety.require_live_bed_frame = false;
    let staged = ok_json(&service.call(
        "owo_print_resume_print",
        json!({ "printer_id": "h2c-desk" }),
    ))?;
    assert_eq!(staged["camera_status"], json!("unavailable"));
    let id = staged["approval_id"].as_str().ok_or("no id")?;
    let err = service
        .resolve_approval(id, ApprovalDecision::Approve, true)
        .err()
        .ok_or("dispatched without a backend")?;
    assert_eq!(err, BACKEND_NOT_CONNECTED);
    assert_eq!(
        status(&service, &ApprovalId::parse(id)?)?,
        ApprovalStatus::Pending,
        "a missing backend must leave the card for a retry"
    );
    Ok(())
}

/// Live telemetry on `sim` as last received `age` ago, or unstamped for `None`.
fn age_live_telemetry(sim: &SimBackend, age: Option<Duration>) -> BoxResult<()> {
    let mut telemetry = common::h2c_telemetry();
    telemetry.received_at = match age {
        Some(age) => Some(Instant::now().checked_sub(age).ok_or("clock too young")?),
        None => None,
    };
    sim.telemetry.send_replace(Some(telemetry));
    Ok(())
}

#[test]
fn stale_or_unstamped_live_telemetry_denies_at_approve_when_pushall_gets_no_reply() -> TestResult {
    let dir = TestDir::new()?;
    let (mut service, sim) = service_with_sim(&dir)?;
    // Bounds the pushall wait, so the silent printer costs 200 ms per card.
    service.fleet.daemon.connect_timeout_ms = 200;
    for age in [Some(MAX_TELEMETRY_AGE + Duration::from_secs(1)), None] {
        let id = stage(
            &service,
            "owo_print_send_gcode",
            json!({ "printer_id": "h2c-desk", "lines": ["G28"] }),
        )?;
        age_live_telemetry(&sim, age)?;
        let err = service
            .resolve_approval(id.as_str(), ApprovalDecision::Approve, false)
            .err()
            .ok_or("approved on stale telemetry")?;
        assert!(err.contains("telemetry"), "{err}");
        assert_eq!(status(&service, &id)?, ApprovalStatus::Denied);
    }
    assert_eq!(sim.mutations(), 0);
    let commands = sim.commands.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(commands, vec![PrinterCommand::PushAll; 2]);
    Ok(())
}

#[test]
fn quiet_printer_is_approved_after_its_pushall_reply() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    sim.answers_pushall.store(true, Ordering::SeqCst);
    for age in [Some(MAX_TELEMETRY_AGE + Duration::from_secs(1)), None] {
        let id = stage(
            &service,
            "owo_print_send_gcode",
            json!({ "printer_id": "h2c-desk", "lines": ["G28"] }),
        )?;
        age_live_telemetry(&sim, age)?;
        let card = service.resolve_approval(id.as_str(), ApprovalDecision::Approve, false)?;
        assert_eq!(card["status"], json!("approved"), "{card}");
    }
    let commands = sim.commands.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(
        commands
            .iter()
            .filter(|c| **c == PrinterCommand::PushAll)
            .count(),
        2
    );
    assert_eq!(sim.mutations(), 2);
    Ok(())
}

#[test]
fn stop_still_dispatches_on_stale_telemetry() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    let id = stage(
        &service,
        "owo_print_stop_print",
        json!({ "printer_id": "h2c-desk" }),
    )?;
    age_live_telemetry(&sim, Some(MAX_TELEMETRY_AGE * 2))?;
    let card = service.resolve_approval(id.as_str(), ApprovalDecision::Approve, false)?;
    assert_eq!(card["status"], json!("approved"));
    assert_eq!(sim.mutations(), 1);
    Ok(())
}

#[test]
fn cards_and_get_approval_show_the_staged_telemetry_age() -> TestResult {
    let dir = TestDir::new()?;
    let (service, _sim) = service_with_sim(&dir)?;
    let id = stage(
        &service,
        "owo_print_send_gcode",
        json!({ "printer_id": "h2c-desk", "lines": ["G28"] }),
    )?;
    let card = service.approval_card(id.as_str())?;
    assert!(
        card["telemetry_age_ms"]
            .as_u64()
            .is_some_and(|ms| ms < 5_000),
        "{card}"
    );
    let mcp = ok_json(&service.call("owo_print_get_approval", json!({ "approval_id": id })))?;
    assert!(
        mcp["telemetry_age_ms"]
            .as_u64()
            .is_some_and(|ms| ms < 5_000),
        "{mcp}"
    );
    Ok(())
}

#[test]
fn require_live_bed_frame_refuses_to_stage_without_a_frame() -> TestResult {
    let dir = TestDir::new()?;
    let mut service =
        PrintService::new(common::prompt_user_fleet()?, &Paths::rooted_at(dir.path()));
    assert!(
        service.fleet.safety.require_live_bed_frame,
        "opt-in prompt-user fixture enables require_live_bed_frame"
    );
    let sim = Arc::new(SimBackend::new(Some(common::h2c_telemetry()), Vec::new()));
    service
        .backends
        .insert(PrinterId::parse("h2c-desk")?, sim.clone());
    let source = write_file(
        &dir.path().join("prints/benchy.gcode.3mf"),
        &sliced_archive(220)?,
    )?;

    let start = service.call(
        "owo_print_upload_and_start_print",
        json!({ "printer_id": "h2c-desk", "file_path": source }),
    );
    let resume = service.call(
        "owo_print_resume_print",
        json!({ "printer_id": "p1s-shelf" }),
    );
    for result in [start, resume] {
        let text = &result.content.first().ok_or("empty content")?.text;
        assert!(result.is_error, "staged without a live bed frame: {text}");
        assert!(text.contains("require_live_bed_frame"), "{text}");
    }
    assert!(service.approvals.list()?.is_empty());
    assert_eq!(
        fs::read_dir(&service.upload_dir)?.count(),
        0,
        "the refused start's frozen copy must be deleted"
    );
    assert_eq!(sim.mutations(), 0);
    Ok(())
}

#[test]
fn require_live_bed_frame_overrides_the_manual_plate_check_at_approve() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    let mut action = raw_action(vec![PrinterCommand::Resume])?;
    action.camera_required = true;
    action.camera_error = Some("camera offline".to_owned());
    let id = stage_raw(&service, action)?;

    let err = service
        .resolve_approval(id.as_str(), ApprovalDecision::Approve, true)
        .err()
        .ok_or("approved without a live bed frame")?;
    assert!(err.contains("require_live_bed_frame"), "{err}");
    assert_eq!(status(&service, &id)?, ApprovalStatus::Denied);
    assert_eq!(sim.mutations(), 0);
    Ok(())
}

#[test]
fn a_resume_card_forged_as_camera_not_required_is_still_refused() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    let id = stage_raw(&service, raw_action(vec![PrinterCommand::Resume])?)?;

    let err = service
        .resolve_approval(id.as_str(), ApprovalDecision::Approve, false)
        .err()
        .ok_or("approved a frameless resume")?;
    assert!(err.contains("require_live_bed_frame"), "{err}");
    assert_eq!(sim.mutations(), 0);
    Ok(())
}

#[test]
fn no_mcp_tool_call_can_approve_a_card() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    let id = stage(
        &service,
        "owo_print_send_gcode",
        json!({ "printer_id": "h2c-desk", "lines": ["G28"] }),
    )?;

    let forged = [
        (
            "owo_print_get_approval",
            json!({ "approval_id": id, "decision": "approve" }),
        ),
        (
            "owo_print_get_approval",
            json!({ "approval_id": id, "manual_plate_checked": true }),
        ),
        (
            "owo_print_approve",
            json!({ "approval_id": id, "decision": "approve" }),
        ),
        (
            "owo_print_resolve_approval",
            json!({ "approval_id": id, "decision": "approve" }),
        ),
        (
            "approval/resolve",
            json!({ "id": id, "decision": "approve" }),
        ),
    ];
    for (tool, args) in forged {
        let result = service.call(tool, args);
        assert!(result.is_error, "{tool} must refuse");
    }
    let polled = ok_json(&service.call("owo_print_get_approval", json!({ "approval_id": id })))?;
    assert_eq!(polled["status"], json!("pending"));
    assert_eq!(polled["can_agent_self_approve"], json!(false));
    assert_eq!(status(&service, &id)?, ApprovalStatus::Pending);

    let catalog = serde_json::to_string(&catalog::tools())?;
    for word in ["decision", "approve\"", "resolve", "manual_plate_checked"] {
        assert!(!catalog.contains(word), "catalog exposes {word}");
    }
    assert_eq!(sim.mutations(), 0);
    Ok(())
}

#[test]
fn card_view_carries_the_inspection_payload_without_secrets() -> TestResult {
    let dir = TestDir::new()?;
    let (service, _sim) = service_with_sim(&dir)?;
    let id = stage_start(&service, &dir)?;
    let card = service.approval_card(id.as_str())?;

    assert_eq!(card["status"], json!("pending"));
    assert_eq!(card["printer"]["id"], json!("h2c-desk"));
    assert_eq!(card["printer"]["lan_ip"], json!("192.168.1.50"));
    assert_eq!(card["printer"]["serial"], json!("0948AB123456789"));
    // Explicit allowlist, so a future credential field can never ride along.
    let keys: Vec<&str> = card["printer"]
        .as_object()
        .ok_or("printer is not an object")?
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, ["id", "lan_ip", "model", "name", "serial"]);
    assert_eq!(card["temp_caps"]["nozzle_c"], json!(350));
    assert_eq!(card["camera"]["status"], json!("fresh"));
    assert!(card["camera"]["snapshot"]["sha256"].as_str().is_some());
    assert!(card["camera"]["banner"].is_null());
    assert_eq!(card["requires_manual_plate_check"], json!(false));
    assert!(
        card["upload"]["sha256"]
            .as_str()
            .is_some_and(|s| s.len() == 64)
    );
    assert_eq!(card["upload"]["plate"]["index"], json!(1));
    assert!(card["current_telemetry"]["nozzles"].is_array());
    assert_eq!(card["can_agent_self_approve"], json!(false));
    assert!(card["expires_at_secs"].as_u64().is_some());

    let list = service.approval_cards()?;
    assert_eq!(list["approvals"].as_array().map(Vec::len), Some(1));
    assert!(service.approval_card("apr_x").is_err());
    Ok(())
}

#[test]
fn a_dispatch_reconnect_is_stamped_so_the_idle_reaper_can_drop_it() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    let id = stage(
        &service,
        "owo_print_stop_print",
        json!({ "printer_id": "h2c-desk" }),
    )?;
    // Reaps staging's own use, so only the dispatch's reconnect is left to stamp.
    service.disconnect_idle(Duration::ZERO)?;
    service.resolve_approval(id.as_str(), ApprovalDecision::Approve, false)?;
    let before = sim.disconnects.load(Ordering::SeqCst);
    assert_eq!(
        service.disconnect_idle(Duration::ZERO)?,
        1,
        "the reconnected printer is idle-reapable"
    );
    assert_eq!(sim.disconnects.load(Ordering::SeqCst), before + 1);
    Ok(())
}
