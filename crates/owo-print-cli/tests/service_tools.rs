// SPDX-License-Identifier: Apache-2.0

//! Tool catalog shape and `PrintService` dispatch: read tools, approval-only physical tools,
//! argument hardening, and Access Code hygiene.

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex};

use common::{SimBackend, TestDir, TestResult, fleet};
use owo_print_cli::catalog;
use owo_print_cli::ipc::ToolCallResult;
use owo_print_cli::service::{BACKEND_NOT_CONNECTED, PrintService, load_fleet};
use owo_print_core::{
    AccessCode, CredentialStore, FleetConfig, GcodeState, InMemoryCredentialStore, NozzleState,
    PrinterId, PrinterTelemetry,
};
use owo_print_slicer::{
    ModelInfo, SliceOutput, SliceRequest, SlicedArchiveManifest, SlicerBackend, SlicerError,
    SlicerKind, SlicerProbe,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const READ_TOOLS: [&str; 8] = [
    "owo_print_list_printers",
    "owo_print_get_status",
    "owo_print_get_ams_vortek",
    "owo_print_get_camera_snapshot",
    "owo_print_list_files",
    "owo_print_slice_model",
    "owo_print_inspect_3mf",
    "owo_print_get_approval",
];

const PHYSICAL_TOOLS: [&str; 8] = [
    "owo_print_upload_and_start_print",
    "owo_print_pause_print",
    "owo_print_resume_print",
    "owo_print_stop_print",
    "owo_print_set_temps",
    "owo_print_set_chamber_light",
    "owo_print_set_speed_profile",
    "owo_print_send_gcode",
];

const ACCESS_CODE_SENTINEL: &str = "Zq9Sentl";

fn ok_json(result: &ToolCallResult) -> Result<Value, Box<dyn std::error::Error>> {
    let text = &result.content.first().ok_or("empty content")?.text;
    if result.is_error {
        return Err(format!("unexpected tool error: {text}").into());
    }
    Ok(serde_json::from_str(text)?)
}

fn err_text(result: &ToolCallResult) -> String {
    assert!(result.is_error, "expected isError result");
    result
        .content
        .iter()
        .map(|c| c.text.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

fn h2c_telemetry() -> PrinterTelemetry {
    PrinterTelemetry {
        gcode_state: GcodeState::Running,
        bed_temp_c: Some(55.0),
        nozzles: vec![NozzleState {
            index: 0,
            temp_c: 215.0,
            target_temp_c: 220.0,
            nozzle_type: "hardened_steel".to_owned(),
            nozzle_diameter_mm: 0.4,
            is_active: true,
        }],
        ..PrinterTelemetry::default()
    }
}

fn service_with_sim(
    dir: &TestDir,
) -> Result<(PrintService, Arc<SimBackend>), Box<dyn std::error::Error>> {
    let mut service = PrintService::new(fleet()?, dir.path().join("snapshots"));
    let sim = Arc::new(SimBackend::new(
        Some(h2c_telemetry()),
        vec![0xFF, 0xD8, 0xFF, 0xD9],
    ));
    service
        .backends
        .insert(PrinterId::parse("h2c-desk")?, sim.clone());
    Ok((service, sim))
}

/// `owo-control` `normalize_wire_tool_name("print", name)` acceptance rules.
fn passes_owo_control_normalization(name: &str) -> bool {
    name.strip_prefix("owo_print_").is_some_and(|action| {
        !action.is_empty()
            && action
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    }) && name.len() <= 64
}

#[test]
fn catalog_has_exactly_the_16_wire_names_with_strict_schemas_and_classification() {
    let tools = catalog::tools();
    let names: BTreeSet<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    let expected: BTreeSet<&str> = READ_TOOLS.iter().chain(&PHYSICAL_TOOLS).copied().collect();
    assert_eq!(tools.len(), 16);
    assert_eq!(names, expected);
    for tool in &tools {
        assert!(
            passes_owo_control_normalization(&tool.name),
            "{}",
            tool.name
        );
        assert_eq!(tool.input_schema["type"], json!("object"));
        assert_eq!(
            tool.input_schema["additionalProperties"],
            json!(false),
            "{}",
            tool.name
        );
        assert!(!tool.destructive, "{} must not be destructive", tool.name);
        assert_eq!(
            tool.read_only,
            READ_TOOLS.contains(&tool.name.as_str()),
            "{}",
            tool.name
        );
    }
}

#[test]
fn physical_tools_only_stage_approvals_and_never_touch_the_printer() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    let calls = [
        (
            "owo_print_pause_print",
            json!({ "printer_id": "h2c-desk" }),
            false,
        ),
        (
            "owo_print_resume_print",
            json!({ "printer_id": "h2c-desk" }),
            false,
        ),
        (
            "owo_print_stop_print",
            json!({ "printer_id": "h2c-desk" }),
            true,
        ),
        (
            "owo_print_set_temps",
            json!({ "printer_id": "h2c-desk", "nozzle_c": 220, "bed_c": 60, "chamber_c": 45 }),
            false,
        ),
        (
            "owo_print_set_chamber_light",
            json!({ "printer_id": "h2c-desk", "mode": "on" }),
            false,
        ),
        (
            "owo_print_set_speed_profile",
            json!({ "printer_id": "h2c-desk", "profile": "sport" }),
            false,
        ),
        (
            "owo_print_send_gcode",
            json!({ "printer_id": "h2c-desk", "lines": ["G28", "M104 S220"] }),
            true,
        ),
    ];
    for (tool, args, danger) in calls {
        let staged = ok_json(&service.call(tool, args))?;
        assert_eq!(staged["status"], json!("prompt_user_required"), "{tool}");
        assert_eq!(staged["can_agent_self_approve"], json!(false));
        assert_eq!(staged["danger"], json!(danger), "{tool}");
        let id = staged["approval_id"].as_str().ok_or("no approval id")?;
        assert!(id.starts_with("apr_") && id.len() == 36);

        let polled =
            ok_json(&service.call("owo_print_get_approval", json!({ "approval_id": id })))?;
        assert_eq!(polled["status"], json!("pending"));
        assert_eq!(polled["tool"], json!(tool));
        assert_eq!(polled["can_agent_self_approve"], json!(false));
    }
    assert_eq!(
        sim.mutations(),
        0,
        "physical tools must never reach the backend"
    );

    let resumed = service.call(
        "owo_print_get_approval",
        json!({ "approval_id": "apr_0123456789abcdef0123456789abcdef" }),
    );
    assert!(err_text(&resumed).contains("unknown approval_id"));
    Ok(())
}

#[test]
fn resume_card_carries_a_camera_snapshot_and_current_temps_in_summary() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    ok_json(&service.call(
        "owo_print_resume_print",
        json!({ "printer_id": "h2c-desk" }),
    ))?;
    let temps = ok_json(&service.call(
        "owo_print_set_temps",
        json!({ "printer_id": "h2c-desk", "nozzle_c": 230 }),
    ))?;
    assert!(
        temps["summary"]
            .as_str()
            .unwrap_or("")
            .contains("nozzle 0 215 -> 230 C")
    );
    assert_eq!(fs::read_dir(dir.path().join("snapshots"))?.count(), 1);
    assert_eq!(sim.mutations(), 0);
    Ok(())
}

#[test]
fn physical_tools_reject_unsafe_or_malformed_input_before_staging() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    let cases = [
        (
            "owo_print_set_temps",
            json!({ "printer_id": "h2c-desk", "nozzle_c": 351 }),
            "exceeds",
        ),
        (
            "owo_print_set_temps",
            json!({ "printer_id": "h2c-desk", "nozzle_c": -5 }),
            "whole number",
        ),
        (
            "owo_print_set_temps",
            json!({ "printer_id": "h2c-desk", "bed_c": 121 }),
            "exceeds",
        ),
        (
            "owo_print_set_temps",
            json!({ "printer_id": "h2c-desk", "chamber_c": 66 }),
            "exceeds",
        ),
        (
            "owo_print_set_temps",
            json!({ "printer_id": "p1s-shelf", "chamber_c": 30 }),
            "exceeds",
        ),
        (
            "owo_print_set_temps",
            json!({ "printer_id": "p1s-shelf", "nozzle_c": 200, "nozzle_index": 1 }),
            "nozzle_index",
        ),
        (
            "owo_print_set_temps",
            json!({ "printer_id": "h2c-desk" }),
            "at least one",
        ),
        (
            "owo_print_send_gcode",
            json!({ "printer_id": "h2c-desk", "lines": ["M303 E0 S200"] }),
            "hard-blocked",
        ),
        (
            "owo_print_send_gcode",
            json!({ "printer_id": "h2c-desk", "lines": ["G28\nM303"] }),
            "only ASCII",
        ),
        (
            "owo_print_send_gcode",
            json!({ "printer_id": "h2c-desk", "lines": ["G28;M303"] }),
            "only ASCII",
        ),
        (
            "owo_print_send_gcode",
            json!({ "printer_id": "h2c-desk", "lines": ["M140 S121"] }),
            "outside",
        ),
        (
            "owo_print_set_chamber_light",
            json!({ "printer_id": "h2c-desk", "mode": "flashing" }),
            "invalid arguments",
        ),
        (
            "owo_print_set_speed_profile",
            json!({ "printer_id": "h2c-desk", "profile": "warp" }),
            "invalid arguments",
        ),
        (
            "owo_print_pause_print",
            json!({ "printer_id": "h2c-desk", "force": true }),
            "unknown field",
        ),
        (
            "owo_print_pause_print",
            json!({ "printer_id": "../etc" }),
            "printer id",
        ),
        (
            "owo_print_pause_print",
            json!({ "printer_id": "ghost" }),
            "unknown printer_id",
        ),
        (
            "owo_print_send_gcode",
            json!({ "printer_id": "h2c-desk", "lines": ["G28"], "allowlist": ["M303"] }),
            "unknown field",
        ),
        (
            "owo_print_upload_and_start_print",
            json!({ "printer_id": "h2c-desk", "file_path": "relative.gcode.3mf" }),
            "absolute path",
        ),
        (
            "owo_print_upload_and_start_print",
            json!({ "printer_id": "h2c-desk", "file_path": "/a/../b.gcode.3mf" }),
            "absolute path",
        ),
        (
            "owo_print_upload_and_start_print",
            json!({ "printer_id": "h2c-desk", "file_path": "/a/model.stl" }),
            ".gcode.3mf",
        ),
        (
            "owo_print_upload_and_start_print",
            json!({ "printer_id": "h2c-desk", "file_path": "/a/b\u{0}.gcode.3mf" }),
            "absolute path",
        ),
    ];
    for (tool, args, needle) in cases {
        let text = err_text(&service.call(tool, args.clone()));
        assert!(text.contains(needle), "{tool} {args}: {text}");
    }
    assert_eq!(sim.mutations(), 0);
    Ok(())
}

#[test]
fn live_read_tools_use_the_backend_registry_and_fail_typed_without_one() -> TestResult {
    let dir = TestDir::new()?;
    let (service, _sim) = service_with_sim(&dir)?;

    let status =
        ok_json(&service.call("owo_print_get_status", json!({ "printer_id": "h2c-desk" })))?;
    assert_eq!(status["gcode_state"], json!("running"));
    assert_eq!(status["bed_temp_c"], json!(55.0));
    let ams = ok_json(&service.call(
        "owo_print_get_ams_vortek",
        json!({ "printer_id": "h2c-desk" }),
    ))?;
    assert_eq!(ams["printer_id"], json!("h2c-desk"));

    for tool in [
        "owo_print_get_status",
        "owo_print_get_ams_vortek",
        "owo_print_get_camera_snapshot",
    ] {
        let text = err_text(&service.call(tool, json!({ "printer_id": "p1s-shelf" })));
        assert_eq!(text, BACKEND_NOT_CONNECTED, "{tool}");
    }
    let files =
        err_text(&service.call("owo_print_list_files", json!({ "printer_id": "h2c-desk" })));
    assert!(files.contains("#23"));

    let listed = ok_json(&service.call("owo_print_list_printers", json!({})))?;
    assert_eq!(listed["printers"][0]["backend_connected"], json!(true));
    assert_eq!(listed["printers"][0]["default"], json!(true));
    assert_eq!(listed["printers"][1]["backend_connected"], json!(false));
    Ok(())
}

#[test]
fn camera_snapshot_writes_a_bounded_0600_file_with_sha256() -> TestResult {
    let dir = TestDir::new()?;
    let (mut service, _sim) = service_with_sim(&dir)?;
    let snap = ok_json(&service.call(
        "owo_print_get_camera_snapshot",
        json!({ "printer_id": "h2c-desk" }),
    ))?;
    let path = Path::new(snap["path"].as_str().ok_or("no path")?);
    assert_eq!(fs::read(path)?, vec![0xFF, 0xD8, 0xFF, 0xD9]);
    assert_eq!(fs::metadata(path)?.mode() & 0o777, 0o600);
    assert_eq!(
        fs::metadata(dir.path().join("snapshots"))?.mode() & 0o777,
        0o700
    );
    let expected: String = Sha256::digest([0xFF, 0xD8, 0xFF, 0xD9])
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(snap["sha256"], json!(expected));
    assert!(
        snap["captured_at"]
            .as_str()
            .is_some_and(|t| t.ends_with('Z'))
    );

    service.max_snapshot_bytes = 3;
    let capped = err_text(&service.call(
        "owo_print_get_camera_snapshot",
        json!({ "printer_id": "h2c-desk" }),
    ));
    assert!(capped.contains("snapshot cap"));
    Ok(())
}

struct RecordingSlicer(Mutex<Vec<SliceRequest>>);

impl SlicerBackend for RecordingSlicer {
    fn probe(&self) -> Result<SlicerProbe, SlicerError> {
        Err(SlicerError::InvalidArgument {
            field: "probe",
            reason: "unused".to_owned(),
        })
    }

    fn inspect_model(&self, _model_path: &Path) -> Result<ModelInfo, SlicerError> {
        Err(SlicerError::InvalidArgument {
            field: "inspect",
            reason: "unused".to_owned(),
        })
    }

    fn slice(&self, request: &SliceRequest) -> Result<SliceOutput, SlicerError> {
        self.0
            .lock()
            .map_err(|_| SlicerError::InvalidArgument {
                field: "lock",
                reason: "poisoned".to_owned(),
            })?
            .push(request.clone());
        Ok(SliceOutput {
            output_path: request.output_path.clone(),
            manifest: SlicedArchiveManifest::default(),
            duration_ms: 7,
            slicer_kind: SlicerKind::OrcaSlicer,
        })
    }
}

#[test]
fn slice_and_inspect_validate_paths_and_delegate_to_the_slicer_crate() -> TestResult {
    let dir = TestDir::new()?;
    let mut service = PrintService::new(FleetConfig::default(), dir.path().join("s"));
    let args = json!({ "input_models": ["/m/cube.stl"], "output_path": "/o/cube.gcode.3mf" });
    assert!(
        err_text(&service.call("owo_print_slice_model", args.clone()))
            .contains("OWO_PRINT_SLICER_BIN")
    );

    let slicer = Arc::new(RecordingSlicer(Mutex::new(Vec::new())));
    service.slicer = Some(slicer.clone());
    let out = ok_json(&service.call("owo_print_slice_model", args))?;
    assert_eq!(out["duration_ms"], json!(7));
    assert_eq!(out["slicer_kind"], json!("orca-slicer"));
    let recorded = slicer.0.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        recorded[0].input_models,
        vec![Path::new("/m/cube.stl").to_path_buf()]
    );

    let bad = json!({ "input_models": ["/m/../etc/passwd"], "output_path": "/o/x.gcode.3mf" });
    assert!(err_text(&service.call("owo_print_slice_model", bad)).contains("input_models"));
    assert_eq!(slicer.0.lock().map_err(|_| "poisoned")?.len(), 1);

    assert!(
        err_text(&service.call("owo_print_inspect_3mf", json!({ "path": "x/../y.3mf" })))
            .contains("absolute path")
    );
    let missing = dir.path().join("missing.gcode.3mf");
    let text = err_text(&service.call("owo_print_inspect_3mf", json!({ "path": missing })));
    assert!(!text.is_empty());
    Ok(())
}

#[test]
fn fleet_loader_fails_closed_without_echoing_file_contents() -> TestResult {
    let dir = TestDir::new()?;
    let path = dir.path().join("print.toml");
    assert_eq!(load_fleet(&path), (FleetConfig::default(), None));

    fs::write(&path, common::FLEET_TOML)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    assert_eq!(load_fleet(&path).0.printers.len(), 2);

    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    let (fleet, err) = load_fleet(&path);
    assert!(fleet.printers.is_empty() && err.is_some());

    let leaky = format!(
        "{}access_code = \"{ACCESS_CODE_SENTINEL}\"\n",
        common::FLEET_TOML
    );
    fs::write(&path, leaky)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let (fleet, err) = load_fleet(&path);
    assert!(fleet.printers.is_empty());
    assert!(!err.ok_or("expected error")?.contains(ACCESS_CODE_SENTINEL));

    let public = common::FLEET_TOML.replace("192.168.1.50", "8.8.8.8");
    fs::write(&path, public)?;
    assert!(load_fleet(&path).0.printers.is_empty());
    Ok(())
}

#[test]
fn access_code_sentinel_never_appears_in_any_service_output() -> TestResult {
    let dir = TestDir::new()?;
    let store = InMemoryCredentialStore::new();
    let fleet = fleet()?;
    for printer in &fleet.printers {
        store.set_access_code(&printer.serial, &AccessCode::parse(ACCESS_CODE_SENTINEL)?)?;
    }
    let (service, _sim) = service_with_sim(&dir)?;

    let outputs: Vec<ToolCallResult> = vec![
        service.call("owo_print_list_printers", json!({})),
        service.call("owo_print_get_status", json!({ "printer_id": "h2c-desk" })),
        service.call("owo_print_get_status", json!({ "printer_id": "ghost" })),
        service.call("owo_print_get_status", json!({ "printer_id": "p1s-shelf" })),
        service.call(
            "owo_print_set_temps",
            json!({ "printer_id": "h2c-desk", "nozzle_c": 999 }),
        ),
        service.call("owo_print_pause_print", json!({ "printer_id": "h2c-desk" })),
    ];
    let describe = serde_json::to_string(&catalog::tools())?;
    let combined = outputs
        .iter()
        .flat_map(|r| r.content.iter().map(|c| c.text.clone()))
        .chain([describe])
        .collect::<String>();
    assert!(!combined.contains(ACCESS_CODE_SENTINEL));
    assert_eq!(
        store
            .get_access_code("0948AB123456789")?
            .map(|c| c.expose_secret() == ACCESS_CODE_SENTINEL),
        Some(true)
    );
    Ok(())
}
