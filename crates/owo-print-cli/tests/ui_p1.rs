// SPDX-License-Identifier: Apache-2.0

//! P1 `owo ui print` Service RPC, launcher wrapper, and approval-card safety tests (PRINT-08 #1).

mod common;

use std::fs;
use std::io::{self, Cursor, Write};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use common::{BoxResult, SimBackend, TestDir, TestResult, fleet, h2c_telemetry, sliced_archive};
use owo_print_cli::ipc::{RpcClient, UnixIpcListener, serve_rpc_connection};
use owo_print_cli::paths::Paths;
use owo_print_cli::service::PrintService;
use owo_print_cli::ui_cmd::{self, INSTALL_HINT};
use owo_print_cli::ui_tools::{
    MAX_RPC_JPEG_BYTES, base64, scrub_ipv4, status_pill, validate_jpeg_bounded,
};
use owo_print_core::{
    ApprovalDecision, ApprovalId, GcodeState, HmsAlert, HmsSeverity, PrinterBackendKind,
    PrinterCommand, PrinterId, StagedAction,
};
use serde_json::{Value, json};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn ok_json(result: &owo_print_cli::ipc::ToolCallResult) -> BoxResult<Value> {
    if result.is_error {
        let msg = result
            .content
            .first()
            .map_or("", |c| c.text.as_str())
            .to_owned();
        return Err(format!("expected ok tool result, got error: {msg}").into());
    }
    let text = result
        .content
        .first()
        .ok_or("tool result had no content")?
        .text
        .as_str();
    Ok(serde_json::from_str(text)?)
}

fn service_with_sim(dir: &TestDir) -> BoxResult<(PrintService, Arc<SimBackend>)> {
    let paths = Paths::rooted_at(dir.path());
    let mut service = PrintService::new(fleet()?, &paths);
    let sim = Arc::new(SimBackend::new(
        Some(h2c_telemetry()),
        vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xFF, 0xD9],
    ));
    service
        .backends
        .insert(PrinterId::parse("h2c-desk")?, Arc::clone(&sim) as _);
    Ok((service, sim))
}

#[test]
fn ui_cmd_builds_detach_argv_and_validates_printer_id() -> TestResult {
    let args = ui_cmd::build_owo_ui_args(&[])?;
    assert_eq!(args, vec!["ui", "print", "--detach"]);

    let args = ui_cmd::build_owo_ui_args(&["h2c-desk".to_owned(), "--browser".to_owned()])?;
    assert_eq!(args, vec!["ui", "print/h2c-desk", "--detach", "--browser"]);

    let args = ui_cmd::build_owo_ui_args(&[
        "--json".to_owned(),
        "--no-open".to_owned(),
        "--idle-timeout-secs".to_owned(),
        "120".to_owned(),
    ])?;
    assert_eq!(
        args,
        vec![
            "ui",
            "print",
            "--detach",
            "--json",
            "--no-open",
            "--idle-timeout-secs",
            "120",
        ]
    );

    assert!(ui_cmd::build_owo_ui_args(&["../bad".to_owned()]).is_err());
    assert!(ui_cmd::build_owo_ui_args(&["--unknown".to_owned()]).is_err());
    assert!(
        ui_cmd::build_owo_ui_args(&["--idle-timeout-secs".to_owned(), "0".to_owned()]).is_err()
    );
    Ok(())
}

#[test]
fn ui_cmd_prints_install_command_when_owo_is_missing() -> TestResult {
    let err = ui_cmd::run_with_launcher(&[], |_argv| {
        Err(io::Error::new(io::ErrorKind::NotFound, "not found"))
    })
    .err()
    .ok_or("expected missing-owo error")?;
    assert!(err.contains(INSTALL_HINT), "missing install hint: {err}");
    Ok(())
}

#[test]
fn get_status_includes_six_state_status_pill() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;

    let body = ok_json(&service.call("owo_print_get_status", json!({ "printer_id": "h2c-desk" })))?;
    assert_eq!(body["status_pill"], json!("working"));

    let mut idle = h2c_telemetry();
    idle.gcode_state = GcodeState::Idle;
    sim.telemetry.send_replace(Some(idle));
    let body = ok_json(&service.call("owo_print_get_status", json!({ "printer_id": "h2c-desk" })))?;
    assert_eq!(body["status_pill"], json!("idle"));

    let mut faulted = h2c_telemetry();
    faulted.hms_alerts.push(HmsAlert {
        attr: 0x0300_0100,
        code: 0x0001_0001,
        severity: HmsSeverity::Fatal,
        message: Some("thermal fault".to_owned()),
    });
    assert_eq!(status_pill(Some(&faulted)), "alert");
    assert_eq!(status_pill(None), "sleeping");
    Ok(())
}

#[test]
fn get_camera_frame_returns_base64_jpeg_without_leaking_path_or_ip() -> TestResult {
    let dir = TestDir::new()?;
    let (service, _sim) = service_with_sim(&dir)?;

    let body = ok_json(&service.call(
        "owo_print_get_camera_frame",
        json!({ "printer_id": "h2c-desk" }),
    ))?;
    assert_eq!(body["printer_id"], json!("h2c-desk"));
    assert_eq!(body["content_type"], json!("image/jpeg"));
    let expected_url = format!(
        "data:image/jpeg;base64,{}",
        base64(&[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xFF, 0xD9])
    );
    assert_eq!(body["data_url"], json!(expected_url));
    let serialized = body.to_string();
    assert!(!serialized.contains("192.168.1.50"), "must not leak LAN IP");
    assert!(body.get("path").is_none(), "must not leak local file path");
    Ok(())
}

#[test]
fn get_camera_frame_scrubs_ipv4_from_errors_and_serves_staged_snapshot() -> TestResult {
    let dir = TestDir::new()?;
    let (service, _sim) = service_with_sim(&dir)?;

    assert_eq!(
        scrub_ipv4("connect 192.168.1.50:322 failed (alt 10.0.0.20)"),
        "connect <printer>:322 failed (alt <printer>)"
    );
    assert!(validate_jpeg_bounded(&[0xFF, 0xD8, 0x00, 0xFF, 0xD9], MAX_RPC_JPEG_BYTES).is_ok());
    assert!(validate_jpeg_bounded(&[0x00, 0x01, 0x02, 0x03], MAX_RPC_JPEG_BYTES).is_err());

    // Oversized JPEG (> MAX_RPC_JPEG_BYTES) returns a clean tool error instead of breaking IPC.
    let mut big_jpeg = vec![0x00u8; MAX_RPC_JPEG_BYTES + 16];
    big_jpeg[0] = 0xFF;
    big_jpeg[1] = 0xD8;
    let n = big_jpeg.len();
    big_jpeg[n - 2] = 0xFF;
    big_jpeg[n - 1] = 0xD9;
    let big_paths = Paths::rooted_at(dir.path());
    let mut big_service = PrintService::new(fleet()?, &big_paths);
    let big_sim = Arc::new(SimBackend::new(Some(h2c_telemetry()), big_jpeg));
    big_service
        .backends
        .insert(PrinterId::parse("h2c-desk")?, big_sim as _);
    let big_res = big_service.call(
        "owo_print_get_camera_frame",
        json!({ "printer_id": "h2c-desk" }),
    );
    assert!(
        big_res.is_error,
        "oversized RPC JPEG must return tool error"
    );

    let file = dir.path().join("part.gcode.3mf");
    fs::write(&file, sliced_archive(220)?)?;
    let staged = ok_json(&service.call(
        "owo_print_upload_and_start_print",
        json!({ "printer_id": "h2c-desk", "file_path": file }),
    ))?;
    let id = staged["approval_id"]
        .as_str()
        .ok_or("missing approval_id")?;

    let frame = ok_json(&service.call("owo_print_get_camera_frame", json!({ "approval_id": id })))?;
    assert_eq!(frame["approval_id"], json!(id));
    assert_eq!(frame["content_type"], json!("image/jpeg"));
    assert!(
        frame["data_url"]
            .as_str()
            .is_some_and(|u| u.starts_with("data:image/jpeg;base64,"))
    );
    assert!(frame.get("path").is_none());
    Ok(())
}

#[test]
fn get_plate_preview_returns_metadata_warnings_and_enforces_upload_dir() -> TestResult {
    let dir = TestDir::new()?;
    let (service, _sim) = service_with_sim(&dir)?;

    let file = dir.path().join("part.gcode.3mf");
    fs::write(&file, sliced_archive(220)?)?;
    let staged = ok_json(&service.call(
        "owo_print_upload_and_start_print",
        json!({ "printer_id": "h2c-desk", "file_path": file }),
    ))?;
    let id = staged["approval_id"]
        .as_str()
        .ok_or("missing approval_id")?;

    let preview =
        ok_json(&service.call("owo_print_get_plate_preview", json!({ "approval_id": id })))?;
    assert_eq!(preview["file"], json!("part.gcode.3mf"));
    assert_eq!(preview["plate"]["index"], json!(1));
    assert_eq!(preview["plate_count"], json!(1));

    // Direct path preview also works for files confined under home.
    let direct = ok_json(&service.call(
        "owo_print_get_plate_preview",
        json!({ "path": file, "printer_id": "h2c-desk" }),
    ))?;
    assert_eq!(direct["plate"]["index"], json!(1));

    // Explicit missing plate_index must error rather than silently returning plate 1.
    let missing_plate = service.call(
        "owo_print_get_plate_preview",
        json!({ "path": file, "plate_index": 99 }),
    );
    assert!(missing_plate.is_error, "missing plate_index must error");

    // Archive with an unloaded filament (ASA) + 0.8 mm nozzle triggers deduplicated warnings.
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default();
        zip.start_file("Metadata/slice_info.config", opts)?;
        zip.write_all(
            br##"<config><plate>
                <metadata key="index" value="1"/>
                <metadata key="nozzle_diameters" value="0.8"/>
                <filament id="1" type="ASA" color="#112233" used_g="12.5" used_m="4.1"/>
                <filament id="2" type="ASA" color="#445566" used_g="5.0" used_m="1.6"/>
            </plate></config>"##,
        )?;
        zip.start_file("Metadata/plate_1.gcode", opts)?;
        zip.write_all(b"M104 S240\nM140 S90\n")?;
        zip.finish()?;
    }
    let mismatch_file = dir.path().join("asa.gcode.3mf");
    fs::write(&mismatch_file, buf.into_inner())?;
    let mismatch = ok_json(&service.call(
        "owo_print_get_plate_preview",
        json!({ "path": mismatch_file, "printer_id": "h2c-desk" }),
    ))?;
    let warnings: Vec<&str> = mismatch["warnings"]
        .as_array()
        .ok_or("warnings not array")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        warnings.iter().filter(|w| w.contains("ASA")).count(),
        1,
        "missing material warning must be deduplicated: {warnings:?}"
    );
    assert!(
        warnings.iter().any(|w| w.contains("0.8 mm nozzle")),
        "missing nozzle warning expected: {warnings:?}"
    );

    // Tampering with upload.local_path on disk to escape upload_dir must be refused.
    let card_file = Paths::rooted_at(dir.path())
        .approvals_dir()
        .join(format!("{id}.json"));
    let mut card_json: Value = serde_json::from_str(&fs::read_to_string(&card_file)?)?;
    card_json["action"]["upload"]["local_path"] = json!(file);
    fs::write(&card_file, serde_json::to_vec(&card_json)?)?;
    let tampered = service.call("owo_print_get_plate_preview", json!({ "approval_id": id }));
    assert!(tampered.is_error, "out-of-upload_dir card must be refused");
    Ok(())
}

#[test]
fn get_camera_frame_round_trips_over_real_af_unix_ipc() -> TestResult {
    let dir = TestDir::new()?;
    let (service, _sim) = service_with_sim(&dir)?;
    let sock = dir.path().join("control.sock");
    let listener = UnixIpcListener::bind(&sock)?;
    let service = Arc::new(service);
    let server_svc = Arc::clone(&service);
    let handle = thread::spawn(move || {
        if let Ok((stream, peer)) = listener.accept_verified() {
            let _ = serve_rpc_connection(stream, &peer, server_svc.as_ref());
        }
    });

    let mut client = RpcClient::connect(&sock, Duration::from_secs(5))?;
    let res = client.call_tool(
        "owo_print_get_camera_frame",
        json!({ "printer_id": "h2c-desk" }),
    )?;
    let body = ok_json(&res)?;
    assert_eq!(body["content_type"], json!("image/jpeg"));
    assert!(
        body["data_url"]
            .as_str()
            .is_some_and(|u| u.starts_with("data:image/jpeg;base64,"))
    );
    drop(client);
    handle.join().map_err(|_| "server thread panicked")?;
    Ok(())
}

#[test]
fn list_approvals_redacts_lan_ip_and_snapshot_path_and_scrubs_text() -> TestResult {
    let dir = TestDir::new()?;
    let (service, _sim) = service_with_sim(&dir)?;

    let file = dir.path().join("part.gcode.3mf");
    fs::write(&file, sliced_archive(220)?)?;
    let _ = ok_json(&service.call(
        "owo_print_upload_and_start_print",
        json!({ "printer_id": "h2c-desk", "file_path": file }),
    ))?;

    let listed = ok_json(&service.call("owo_print_list_approvals", json!({})))?;
    let approvals = listed["approvals"]
        .as_array()
        .ok_or("approvals not an array")?;
    assert_eq!(approvals.len(), 1);
    let card = &approvals[0];
    assert!(
        card["printer"].get("lan_ip").is_none(),
        "list_approvals must redact printer.lan_ip"
    );
    assert!(
        card["camera"]["snapshot"].get("path").is_none(),
        "list_approvals must redact camera.snapshot.path"
    );
    assert_eq!(card["can_agent_self_approve"], json!(false));
    assert!(!listed.to_string().contains("192.168.1.50"));
    Ok(())
}

#[test]
fn addendum_a_plate_summary_is_cached_at_stage_time() -> TestResult {
    let dir = TestDir::new()?;
    let (service, _sim) = service_with_sim(&dir)?;

    let file = dir.path().join("part.gcode.3mf");
    fs::write(&file, sliced_archive(220)?)?;
    let staged = ok_json(&service.call(
        "owo_print_upload_and_start_print",
        json!({ "printer_id": "h2c-desk", "file_path": file }),
    ))?;
    let id = staged["approval_id"]
        .as_str()
        .ok_or("missing approval_id")?;

    // Delete the frozen upload copy on disk; card_view must still serve the cached plate summary
    // without re-running inspect_3mf.
    let parsed_id = ApprovalId::parse(id)?;
    let record = service
        .approvals
        .get(&parsed_id)?
        .ok_or("missing approval record")?;
    let upload_path = record
        .action
        .upload
        .as_ref()
        .ok_or("missing upload")?
        .local_path
        .clone();
    fs::remove_file(&upload_path)?;

    let card = service.approval_card(id)?;
    assert_eq!(card["upload"]["plate"]["index"], json!(1));
    Ok(())
}

#[test]
fn addendum_b_card_text_fields_scrub_dotted_quad_ips() -> TestResult {
    let dir = TestDir::new()?;
    let (service, _sim) = service_with_sim(&dir)?;
    let profile = service
        .fleet
        .printers
        .iter()
        .find(|p| p.id.as_str() == "h2c-desk")
        .ok_or("missing profile")?;

    let record = service.approvals.stage(StagedAction {
        tool: "owo_print_pause_print".to_owned(),
        printer_id: profile.id.clone(),
        commands: vec![PrinterCommand::Pause],
        upload: None,
        summary: "Pause job on 192.168.1.50".to_owned(),
        danger: false,
        camera_snapshot: None,
        current_telemetry: None,
        printer_lan_ip: profile.lan_ip,
        printer_backend: Some(PrinterBackendKind::BambuLan),
        camera_required: true,
        camera_error: Some("camera connect 192.168.1.50:322 refused".to_owned()),
    })?;
    service.resolve_approval(record.id.as_str(), ApprovalDecision::Approve, true)?;
    service.approvals.record_outcome(
        &record.id,
        "dispatch failed: 192.168.1.50 unreachable".to_owned(),
    )?;

    let card = service.approval_card(record.id.as_str())?;
    assert_eq!(card["summary"], json!("Pause job on <printer>"));
    assert_eq!(
        card["camera"]["error"],
        json!("camera connect <printer>:322 refused")
    );
    assert_eq!(
        card["outcome"],
        json!("dispatch failed: <printer> unreachable")
    );
    Ok(())
}

#[test]
fn addendum_c_corrupt_or_missing_snapshot_forces_manual_plate_check() -> TestResult {
    let dir = TestDir::new()?;
    let (mut service, _sim) = service_with_sim(&dir)?;
    service.fleet.safety.require_live_bed_frame = false;

    let file = dir.path().join("part.gcode.3mf");
    fs::write(&file, sliced_archive(220)?)?;
    let staged = ok_json(&service.call(
        "owo_print_upload_and_start_print",
        json!({ "printer_id": "h2c-desk", "file_path": file }),
    ))?;
    let id = staged["approval_id"]
        .as_str()
        .ok_or("missing approval_id")?;

    let parsed_id = ApprovalId::parse(id)?;
    let record = service
        .approvals
        .get(&parsed_id)?
        .ok_or("missing approval record")?;
    let snap_path = record
        .action
        .camera_snapshot
        .as_ref()
        .ok_or("missing snapshot")?
        .path
        .clone();

    // Corrupt the staged snapshot on disk.
    fs::write(&snap_path, b"not-a-jpeg")?;

    let card = service.approval_card(id)?;
    assert_eq!(card["requires_manual_plate_check"], json!(true));
    assert_eq!(card["camera"]["status"], json!("unavailable"));
    assert!(card["camera"]["banner"].as_str().is_some());

    // Approving without manual_plate_checked must fail and leave the card pending.
    let refused = service.resolve_approval(id, ApprovalDecision::Approve, false);
    assert!(refused.is_err(), "must require manual_plate_checked");
    assert_eq!(service.approval_card(id)?["status"], json!("pending"));

    // Approving with manual_plate_checked: true succeeds when require_live_bed_frame is false.
    let approved = service.resolve_approval(id, ApprovalDecision::Approve, true)?;
    assert_eq!(approved["status"], json!("approved"));
    Ok(())
}

#[test]
fn job_controls_stage_cards_and_reach_backend_only_after_approval() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;

    let pause =
        ok_json(&service.call("owo_print_pause_print", json!({ "printer_id": "h2c-desk" })))?;
    let resume = ok_json(&service.call(
        "owo_print_resume_print",
        json!({ "printer_id": "h2c-desk" }),
    ))?;
    let stop = ok_json(&service.call("owo_print_stop_print", json!({ "printer_id": "h2c-desk" })))?;
    let denied_stop =
        ok_json(&service.call("owo_print_stop_print", json!({ "printer_id": "h2c-desk" })))?;

    assert_eq!(pause["danger"], json!(false));
    assert_eq!(resume["danger"], json!(false));
    assert_eq!(stop["danger"], json!(true));
    assert_eq!(denied_stop["danger"], json!(true));
    assert_eq!(
        sim.mutations(),
        0,
        "staging job controls must never touch the backend"
    );

    let denied_id = denied_stop["approval_id"]
        .as_str()
        .ok_or("missing denied stop approval_id")?;
    let denied_card = service.resolve_approval(denied_id, ApprovalDecision::Deny, false)?;
    assert_eq!(denied_card["status"], json!("denied"));
    assert_eq!(
        sim.mutations(),
        0,
        "denying a stop card must not touch the backend"
    );

    for card in [&pause, &resume, &stop] {
        let id = card["approval_id"]
            .as_str()
            .ok_or("missing job control approval_id")?;
        let approved = service.resolve_approval(id, ApprovalDecision::Approve, false)?;
        assert_eq!(approved["status"], json!("approved"));
    }

    let cmds = sim
        .commands
        .lock()
        .map_err(|_| "sim.commands lock poisoned")?
        .clone();
    assert_eq!(
        cmds,
        vec![
            PrinterCommand::Pause,
            PrinterCommand::Resume,
            PrinterCommand::Stop,
        ]
    );
    Ok(())
}

#[test]
fn list_slices_returns_valid_local_slices_without_paths_or_symlinks() -> TestResult {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new()?;
    let (service, _sim) = service_with_sim(&dir)?;

    // Missing slices dir returns an empty list rather than an error.
    let empty = ok_json(&service.call("owo_print_list_slices", json!({})))?;
    assert_eq!(empty["slices"], json!([]));

    owo_print_cli::secure_fs::ensure_private_dir(&service.slices_dir)?;
    let archive = sliced_archive(220)?;
    fs::write(service.slices_dir.join("benchy.gcode.3mf"), &archive)?;
    fs::write(service.slices_dir.join("voron.gcode"), b"G28\n")?;
    fs::write(service.slices_dir.join(".hidden.gcode.3mf"), &archive)?;
    fs::write(service.slices_dir.join("notes.txt"), b"ignore me")?;
    fs::create_dir(service.slices_dir.join("nested.gcode.3mf"))?;
    let outside = dir.path().join("outside.gcode.3mf");
    fs::write(&outside, &archive)?;
    symlink(&outside, service.slices_dir.join("symlinked.gcode.3mf"))?;

    let listed = ok_json(&service.call("owo_print_list_slices", json!({})))?;
    let items = listed["slices"]
        .as_array()
        .ok_or("slices must be an array")?;
    let names: Vec<&str> = items.iter().filter_map(|v| v["name"].as_str()).collect();
    assert_eq!(names.len(), 2);
    assert!(names.contains(&"benchy.gcode.3mf"));
    assert!(names.contains(&"voron.gcode"));
    for item in items {
        assert!(item["size_bytes"].as_u64().is_some_and(|n| n > 0));
        assert!(
            item["modified_at"]
                .as_str()
                .is_some_and(|s| s.ends_with('Z'))
        );
        assert!(item.get("path").is_none(), "must not expose local path");
    }
    assert!(
        !listed
            .to_string()
            .contains(dir.path().to_string_lossy().as_ref()),
        "response must never leak local filesystem paths"
    );
    Ok(())
}

#[test]
fn ui_staged_print_from_slices_dir_previews_and_stages_by_bare_name() -> TestResult {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    owo_print_cli::secure_fs::ensure_private_dir(&service.slices_dir)?;

    let archive = sliced_archive(220)?;
    fs::write(service.slices_dir.join("benchy.gcode.3mf"), &archive)?;
    let outside = dir.path().join("outside.gcode.3mf");
    fs::write(&outside, &archive)?;
    symlink(&outside, service.slices_dir.join("escape.gcode.3mf"))?;

    // Preview by bare slice_name succeeds without needing an absolute path.
    let preview = ok_json(&service.call(
        "owo_print_get_plate_preview",
        json!({ "slice_name": "benchy.gcode.3mf", "printer_id": "h2c-desk" }),
    ))?;
    assert_eq!(preview["file"], json!("benchy.gcode.3mf"));
    assert_eq!(preview["plate"]["index"], json!(1));

    // Traversal, symlinked slice, and missing slice are refused.
    for bad in [
        "../outside.gcode.3mf",
        "escape.gcode.3mf",
        "missing.gcode.3mf",
    ] {
        assert!(
            service
                .call(
                    "owo_print_get_plate_preview",
                    json!({ "slice_name": bad, "printer_id": "h2c-desk" }),
                )
                .is_error,
            "preview must reject {bad}"
        );
        assert!(
            service
                .call(
                    "owo_print_upload_and_start_print",
                    json!({ "printer_id": "h2c-desk", "slice_name": bad }),
                )
                .is_error,
            "upload_and_start must reject {bad}"
        );
    }

    // Passing both file_path and slice_name (or neither) is refused.
    assert!(
        service
            .call(
                "owo_print_upload_and_start_print",
                json!({ "printer_id": "h2c-desk" }),
            )
            .is_error
    );
    assert!(
        service
            .call(
                "owo_print_upload_and_start_print",
                json!({
                    "printer_id": "h2c-desk",
                    "file_path": outside,
                    "slice_name": "benchy.gcode.3mf",
                }),
            )
            .is_error
    );

    // Stage upload & start by bare slice_name.
    let staged = ok_json(&service.call(
        "owo_print_upload_and_start_print",
        json!({ "printer_id": "h2c-desk", "slice_name": "benchy.gcode.3mf" }),
    ))?;
    assert_eq!(staged["status"], json!("prompt_user_required"));
    assert_eq!(sim.mutations(), 0);

    // Approve card -> uploads and starts on backend.
    let id = staged["approval_id"]
        .as_str()
        .ok_or("missing staged upload approval_id")?;
    let approved = service.resolve_approval(id, ApprovalDecision::Approve, false)?;
    assert_eq!(approved["status"], json!("approved"));
    assert_eq!(sim.uploads.load(std::sync::atomic::Ordering::SeqCst), 1);
    let cmds = sim
        .commands
        .lock()
        .map_err(|_| "sim.commands lock poisoned")?
        .clone();
    assert_eq!(cmds.len(), 1);
    assert!(matches!(
        &cmds[0],
        PrinterCommand::StartProjectFile(req) if req.file == "benchy.gcode.3mf"
    ));
    Ok(())
}

#[test]
fn get_status_tracks_bounded_thermal_history_and_alert_banners() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;

    // Push 130 distinct thermal snapshots and verify the ring buffer caps at 120 (evicting oldest).
    for i in 0u32..130 {
        let mut t = h2c_telemetry();
        t.received_at_unix_ms = Some(1_700_000_000_000 + u64::from(i) * 1000);
        t.nozzles[0].temp_c = 100.0 + i as f32;
        t.bed_temp_c = Some(50.0 + (i as f32) * 0.1);
        t.chamber_temp_c = Some(30.0);
        sim.telemetry.send_replace(Some(t));
        let _ =
            ok_json(&service.call("owo_print_get_status", json!({ "printer_id": "h2c-desk" })))?;
    }

    // Identical consecutive sample is deduplicated.
    let status =
        ok_json(&service.call("owo_print_get_status", json!({ "printer_id": "h2c-desk" })))?;
    let history = status["thermal_history"]
        .as_array()
        .ok_or("missing thermal_history array")?;
    assert_eq!(
        history.len(),
        owo_print_cli::ui_tools::MAX_THERMAL_HISTORY_SAMPLES
    );
    assert_eq!(history[0]["nozzle_c"], json!(110.0));
    assert_eq!(history[history.len() - 1]["nozzle_c"], json!(229.0));
    assert_eq!(status["alert_banners"], json!([]));

    // Runout + spaghetti flags and HMS alerts produce IPv4-scrubbed banners and alert status pill.
    let mut alerted = h2c_telemetry();
    alerted.received_at_unix_ms = Some(1_700_000_200_000);
    alerted.filament_runout = true;
    alerted.spaghetti_detected = true;
    alerted.hms_alerts.push(HmsAlert {
        attr: 0x0C00_0300,
        code: 0x0003_0008,
        severity: HmsSeverity::Serious,
        message: Some("Spaghetti detected on 192.168.1.50 camera".to_owned()),
    });
    sim.telemetry.send_replace(Some(alerted));

    let alerted_status =
        ok_json(&service.call("owo_print_get_status", json!({ "printer_id": "h2c-desk" })))?;
    assert_eq!(alerted_status["status_pill"], json!("alert"));
    assert_eq!(alerted_status["filament_runout"], json!(true));
    assert_eq!(alerted_status["spaghetti_detected"], json!(true));
    let banners = alerted_status["alert_banners"]
        .as_array()
        .ok_or("missing alert_banners")?;
    assert_eq!(banners.len(), 2);
    assert!(
        banners
            .iter()
            .any(|b| b["kind"] == json!("spaghetti_detected") && b["severity"] == json!("critical"))
    );
    assert!(
        banners
            .iter()
            .any(|b| b["kind"] == json!("filament_runout") && b["severity"] == json!("warning"))
    );
    assert!(
        !alerted_status["alert_banners"]
            .to_string()
            .contains("192.168.1.50"),
        "alert banners must scrub IPv4 literals"
    );
    Ok(())
}

#[test]
fn approval_cards_include_ams_mapping_diff_and_ttl_remaining_secs() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;

    let mut loaded = h2c_telemetry();
    loaded.ams_units.push(owo_print_core::AmsUnit {
        id: 0,
        humidity_level: Some(2),
        temp_c: Some(25.0),
        trays: vec![owo_print_core::FilamentTray {
            id: 0,
            material: Some("PLA".to_owned()),
            color_rgba: Some("FFFFFFFF".to_owned()),
            remain_percent: Some(80),
            nozzle_temp_min_c: Some(190),
            nozzle_temp_max_c: Some(230),
            bed_temp_c: Some(55),
            tag_uid: None,
        }],
    });
    sim.telemetry.send_replace(Some(loaded));

    // Build a 2-filament .gcode.3mf: filament 1 = PLA (matches ams0:0), filament 2 = PETG
    // (mismatches ams0:0 which holds PLA).
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default();
        zip.start_file("Metadata/slice_info.config", opts)?;
        zip.write_all(
            br##"<config><plate>
                <metadata key="index" value="1"/>
                <filament id="1" type="PLA" color="#FFFFFF" used_g="10.0" used_m="3.2"/>
                <filament id="2" type="PETG" color="#112233" used_g="4.0" used_m="1.3"/>
            </plate></config>"##,
        )?;
        zip.start_file("Metadata/plate_1.gcode", opts)?;
        zip.write_all(b"M104 S220\nM140 S60\n")?;
        zip.finish()?;
    }
    let file = dir.path().join("dual.gcode.3mf");
    fs::write(&file, buf.into_inner())?;

    let staged = ok_json(&service.call(
        "owo_print_upload_and_start_print",
        json!({
            "printer_id": "h2c-desk",
            "file_path": file,
            "ams_mapping": [
                { "ams_id": 0, "slot_id": 0 },
                { "ams_id": 0, "slot_id": 0 }
            ]
        }),
    ))?;
    let id = staged["approval_id"]
        .as_str()
        .ok_or("missing approval_id")?;
    assert!(
        staged["remaining_secs"].as_u64().is_some_and(|s| s > 0),
        "staged response must include positive remaining_secs"
    );

    // Delete the staged upload copy on disk to prove card listing uses the cached plate summary
    // rather than re-running inspect_3mf.
    for entry in fs::read_dir(Paths::rooted_at(dir.path()).upload_dir())? {
        let _ = fs::remove_file(entry?.path());
    }

    let list = ok_json(&service.call("owo_print_list_approvals", json!({})))?;
    let card = list["approvals"]
        .as_array()
        .and_then(|arr| arr.iter().find(|c| c["approval_id"] == json!(id)))
        .ok_or("staged card not found in list")?;
    assert_eq!(card["has_ams_mismatch"], json!(true));
    let diff = card["ams_mapping_diff"]
        .as_array()
        .ok_or("missing ams_mapping_diff")?;
    assert_eq!(diff.len(), 2);
    assert_eq!(diff[0]["filament_index"], json!(1));
    assert_eq!(diff[0]["target_slot"], json!("ams0:0"));
    assert_eq!(diff[0]["status"], json!("match"));
    assert_eq!(diff[1]["filament_index"], json!(2));
    assert_eq!(diff[1]["expected_material"], json!("PETG"));
    assert_eq!(diff[1]["loaded_material"], json!("PLA"));
    assert_eq!(diff[1]["status"], json!("mismatch"));
    assert!(card["expires_at_secs"].as_u64().is_some());
    assert!(card["remaining_secs"].as_u64().is_some_and(|s| s > 0));

    // get_approval also surfaces expires_at_secs and remaining_secs.
    let polled = ok_json(&service.call("owo_print_get_approval", json!({ "approval_id": id })))?;
    assert_eq!(polled["expires_at_secs"], card["expires_at_secs"]);
    assert!(polled["remaining_secs"].as_u64().is_some_and(|s| s > 0));

    // Denying the card drops remaining_secs to 0.
    let denied = service.resolve_approval(id, ApprovalDecision::Deny, false)?;
    assert_eq!(denied["status"], json!("denied"));
    assert_eq!(denied["remaining_secs"], json!(0));
    Ok(())
}
