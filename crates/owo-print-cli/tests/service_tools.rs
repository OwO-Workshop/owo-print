// SPDX-License-Identifier: Apache-2.0

//! Tool catalog shape and `PrintService` dispatch: read tools, approval-only physical tools,
//! file-argument confinement, immutable staged uploads, and secret hygiene.

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use common::{
    BoxResult, SimBackend, TestDir, TestResult, fleet, h2c_telemetry, service_with_sim,
    sliced_archive, write_file,
};
use owo_print_cli::catalog;
use owo_print_cli::daemon::slicer_from_config;
use owo_print_cli::ipc::{CallerOrigin, PeerCredentials, ServiceHandler, ToolCallResult};
use owo_print_cli::paths::Paths;
use owo_print_cli::service::{BACKEND_NOT_CONNECTED, PrintService, load_fleet};
use owo_print_core::{
    AccessCode, ApprovalId, CredentialStore, FleetConfig, GcodeState, InMemoryCredentialStore,
    LightMode, PrinterCommand, PrinterId, SpeedProfile,
};
use owo_print_slicer::{
    ModelInfo, SliceOutput, SliceRequest, SlicedArchiveManifest, SlicerBackend, SlicerError,
    SlicerKind, SlicerProbe,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Tools that run directly without staging an approval.
const READ_TOOLS: [&str; 22] = [
    "owo_print_list_printers",
    "owo_print_get_status",
    "owo_print_get_ams_vortek",
    "owo_print_get_camera_snapshot",
    "owo_print_get_camera_frame",
    "owo_print_get_plate_preview",
    "owo_print_list_approvals",
    "owo_print_list_files",
    "owo_print_list_slices",
    "owo_print_slice_model",
    "owo_print_get_job",
    "owo_print_probe_slicer",
    "owo_print_inspect_model",
    "owo_print_cad_to_plate",
    "owo_print_inspect_3mf",
    "owo_print_get_approval",
    "owo_print_version",
    "owo_print_health",
    "owo_print_fleet_list",
    "owo_print_fleet_test",
    "owo_print_validate_ip",
    "owo_print_validate_id",
];

/// Local non-physical config write tools (outside queue).
const CONFIG_WRITE_TOOLS: [&str; 1] = ["owo_print_fleet_set_default"];

/// Tools that must only ever stage an approval card, never touch the printer.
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

/// Local queue tools; only `owo_print_queue_list` is read-only.
const QUEUE_TOOLS: [&str; 6] = [
    "owo_print_queue_list",
    "owo_print_queue_add",
    "owo_print_queue_remove",
    "owo_print_queue_reorder",
    "owo_print_queue_start_next",
    "owo_print_queue_confirm_plate_cleared",
];

/// Fake access code; finding it in any error text means a secret leaked.
const ACCESS_CODE_SENTINEL: &str = "Zq9Sentl";

/// Parses the first content block as JSON; fails if the result is a tool error.
fn ok_json(result: &ToolCallResult) -> BoxResult<Value> {
    let text = &result.content.first().ok_or("empty content")?.text;
    if result.is_error {
        return Err(format!("unexpected tool error: {text}").into());
    }
    Ok(serde_json::from_str(text)?)
}

/// Joins all content text of a result that must be a tool error; asserts `is_error`.
fn err_text(result: &ToolCallResult) -> String {
    assert!(result.is_error, "expected isError result");
    result
        .content
        .iter()
        .map(|c| c.text.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Lowercase hex SHA-256 of `bytes`.
fn sha_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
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
fn catalog_has_exactly_the_37_wire_names_with_strict_schemas_and_classification() {
    let tools = catalog::tools();
    let names: BTreeSet<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    let expected: BTreeSet<&str> = READ_TOOLS
        .iter()
        .chain(&CONFIG_WRITE_TOOLS)
        .chain(&PHYSICAL_TOOLS)
        .chain(&QUEUE_TOOLS)
        .copied()
        .collect();
    assert_eq!(tools.len(), 37);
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
            READ_TOOLS.contains(&tool.name.as_str()) || tool.name == "owo_print_queue_list",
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
            PrinterCommand::Pause,
        ),
        (
            "owo_print_resume_print",
            json!({ "printer_id": "h2c-desk" }),
            false,
            PrinterCommand::Resume,
        ),
        (
            "owo_print_stop_print",
            json!({ "printer_id": "h2c-desk" }),
            true,
            PrinterCommand::Stop,
        ),
        (
            "owo_print_set_temps",
            json!({ "printer_id": "h2c-desk", "chamber_c": 45 }),
            false,
            PrinterCommand::SetChamberTemp { target_c: 45 },
        ),
        (
            "owo_print_set_chamber_light",
            json!({ "printer_id": "h2c-desk", "mode": "on" }),
            false,
            PrinterCommand::SetLight {
                node: "chamber_light".to_owned(),
                mode: LightMode::On,
            },
        ),
        (
            "owo_print_set_speed_profile",
            json!({ "printer_id": "h2c-desk", "profile": "sport" }),
            false,
            PrinterCommand::SetSpeedProfile(SpeedProfile::Sport),
        ),
        (
            "owo_print_send_gcode",
            json!({ "printer_id": "h2c-desk", "lines": ["G28"] }),
            true,
            PrinterCommand::SendGcodeLine {
                gcode: "G28".to_owned(),
                allow_while_running: false,
            },
        ),
    ];
    for (tool, args, danger, command) in calls {
        let staged = ok_json(&service.call(tool, args))?;
        assert_eq!(staged["status"], json!("prompt_user_required"), "{tool}");
        assert_eq!(staged["can_agent_self_approve"], json!(false));
        assert_eq!(staged["danger"], json!(danger), "{tool}");
        let id = staged["approval_id"].as_str().ok_or("no approval id")?;
        assert!(id.starts_with("apr_") && id.len() == 36);

        let record = service
            .approvals
            .get(&ApprovalId::parse(id)?)?
            .ok_or("record missing")?;
        assert_eq!(record.action.commands, vec![command], "{tool}");
        assert!(record.action.current_telemetry.is_some());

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

    let unknown = service.call(
        "owo_print_get_approval",
        json!({ "approval_id": "apr_0123456789abcdef0123456789abcdef" }),
    );
    assert!(err_text(&unknown).contains("unknown approval_id"));
    let malformed = service.call("owo_print_get_approval", json!({ "approval_id": "apr_x" }));
    assert!(err_text(&malformed).contains("invalid approval id"));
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
    assert_eq!(fs::read_dir(&service.snapshot_dir)?.count(), 1);
    assert_eq!(sim.mutations(), 0);
    Ok(())
}

#[test]
fn physical_tools_reject_unsafe_or_malformed_input_before_staging() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    let cases = [
        // One case each for the core temperature and G-code validators (unit-tested in core).
        (
            "owo_print_set_temps",
            json!({ "printer_id": "h2c-desk", "nozzle_c": 351 }),
            "exceeds",
        ),
        (
            "owo_print_send_gcode",
            json!({ "printer_id": "h2c-desk", "lines": ["M303 E0 S200"] }),
            "hard-blocked",
        ),
        // Checks the service owns.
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
fn upload_and_start_stages_an_immutable_hashed_private_copy() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    let archive = sliced_archive(220)?;
    let source = write_file(&dir.path().join("prints/benchy.gcode.3mf"), &archive)?;

    let staged = ok_json(&service.call(
        "owo_print_upload_and_start_print",
        json!({ "printer_id": "h2c-desk", "file_path": source }),
    ))?;
    assert_eq!(staged["status"], json!("prompt_user_required"));
    let id = ApprovalId::parse(staged["approval_id"].as_str().ok_or("no id")?)?;
    let record = service.approvals.get(&id)?.ok_or("record missing")?;
    let upload = record.action.upload.ok_or("no staged upload")?;

    assert_ne!(upload.local_path, source.canonicalize()?);
    assert!(upload.local_path.starts_with(&service.upload_dir));
    assert_eq!(upload.target.remote_filename, "benchy.gcode.3mf");
    assert_eq!(upload.size_bytes, archive.len() as u64);
    assert_eq!(upload.sha256_hex, sha_hex(&archive));
    assert_eq!(fs::metadata(&upload.local_path)?.mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(&service.upload_dir)?.mode() & 0o777, 0o700);
    assert!(record.action.camera_snapshot.is_some());
    match record.action.commands.as_slice() {
        [PrinterCommand::StartProjectFile(req)] => {
            assert_eq!(req.file, "benchy.gcode.3mf");
            assert_eq!(req.plate_index, 1);
            assert!(!req.use_ams);
        }
        other => return Err(format!("unexpected commands {other:?}").into()),
    }

    fs::write(&source, b"swapped after staging")?;
    assert_eq!(
        fs::read(&upload.local_path)?,
        archive,
        "staged copy must not follow the source"
    );
    assert_eq!(sim.mutations(), 0);

    // A plate header hotter than the printer allows is rejected and its copy removed.
    let hot = write_file(
        &dir.path().join("prints/hot.gcode.3mf"),
        &sliced_archive(400)?,
    )?;
    let text = err_text(&service.call(
        "owo_print_upload_and_start_print",
        json!({ "printer_id": "p1s-shelf", "file_path": hot }),
    ));
    assert!(text.contains("exceeds"), "{text}");
    assert_eq!(fs::read_dir(&service.upload_dir)?.count(), 1);
    Ok(())
}

#[test]
fn file_arguments_are_confined_to_home_and_refuse_symlinks() -> TestResult {
    let home = TestDir::new()?;
    let outside = TestDir::new()?;
    let (service, _sim) = service_with_sim(&home)?;
    let foreign = write_file(&outside.path().join("x.gcode.3mf"), &sliced_archive(220)?)?;
    let target = write_file(&home.path().join("real.gcode.3mf"), &sliced_archive(220)?)?;
    let link = home.path().join("link.gcode.3mf");
    symlink(&target, &link)?;

    for (tool, args, needle) in [
        (
            "owo_print_inspect_3mf",
            json!({ "path": foreign }),
            "inside the home directory",
        ),
        (
            "owo_print_inspect_3mf",
            json!({ "path": link }),
            "not a symlink",
        ),
        (
            "owo_print_inspect_3mf",
            json!({ "path": home.path() }),
            "regular file",
        ),
        (
            "owo_print_upload_and_start_print",
            json!({ "printer_id": "h2c-desk", "file_path": foreign }),
            "inside the home directory",
        ),
        (
            "owo_print_upload_and_start_print",
            json!({ "printer_id": "h2c-desk", "file_path": link }),
            "not a symlink",
        ),
    ] {
        let text = err_text(&service.call(tool, args.clone()));
        assert!(text.contains(needle), "{tool} {args}: {text}");
    }
    let manifest = ok_json(&service.call("owo_print_inspect_3mf", json!({ "path": target })))?;
    assert_eq!(manifest["plates"][0]["index"], json!(1));
    Ok(())
}

/// `(entered, release)` channel pair that lets a test hold a slice mid-flight.
type SliceGate = (Mutex<mpsc::Sender<()>>, Mutex<mpsc::Receiver<()>>);

/// Slicer double that records each request and echoes its output path.
struct RecordingSlicer {
    /// Every `slice` request, in call order.
    requests: Mutex<Vec<SliceRequest>>,
    /// When set, `slice` reports entry and then blocks until released.
    gate: Option<SliceGate>,
}

impl RecordingSlicer {
    /// Snapshot of the recorded requests.
    fn recorded(&self) -> BoxResult<Vec<SliceRequest>> {
        Ok(self.requests.lock().map_err(|_| "poisoned")?.clone())
    }
}

/// Placeholder error for paths a test never takes, tagged with `field`.
fn unused(field: &'static str) -> SlicerError {
    SlicerError::InvalidArgument {
        field,
        reason: "unused".to_owned(),
    }
}

impl SlicerBackend for RecordingSlicer {
    fn probe(&self) -> Result<SlicerProbe, SlicerError> {
        Err(unused("probe"))
    }

    fn inspect_model(&self, _model_path: &Path) -> Result<ModelInfo, SlicerError> {
        Err(unused("inspect"))
    }

    fn slice(&self, request: &SliceRequest) -> Result<SliceOutput, SlicerError> {
        if let Some((entered, release)) = &self.gate {
            entered
                .lock()
                .map_err(|_| unused("lock"))?
                .send(())
                .map_err(|_| unused("send"))?;
            release
                .lock()
                .map_err(|_| unused("lock"))?
                .recv()
                .map_err(|_| unused("recv"))?;
        }
        self.requests
            .lock()
            .map_err(|_| unused("lock"))?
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
fn slice_output_is_confined_to_the_private_slices_dir_and_never_overwrites() -> TestResult {
    let dir = TestDir::new()?;
    let mut service = PrintService::new(FleetConfig::default(), &Paths::rooted_at(dir.path()));
    let model = write_file(&dir.path().join("models/cube.stl"), b"solid cube")?;
    let args = |out: &str| json!({ "input_models": [model], "output_path": out });
    let no_slicer = service.call("owo_print_slice_model", args("cube.gcode.3mf"));
    assert!(err_text(&no_slicer).contains("OWO_PRINT_SLICER_BIN"));

    let slicer = Arc::new(RecordingSlicer {
        requests: Mutex::new(Vec::new()),
        gate: None,
    });
    service.slicer = Some(slicer.clone());
    let out = ok_json(&service.call("owo_print_slice_model", args("cube.gcode.3mf")))?;
    assert_eq!(out["slicer_kind"], json!("orca-slicer"));
    let recorded = slicer.recorded()?;
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].input_models, vec![model.canonicalize()?]);
    assert_eq!(
        recorded[0].output_path,
        service.slices_dir.join("cube.gcode.3mf")
    );
    assert_eq!(fs::metadata(&service.slices_dir)?.mode() & 0o777, 0o700);

    let inside = service.slices_dir.join("two.gcode.3mf");
    ok_json(&service.call("owo_print_slice_model", args(&inside.to_string_lossy())))?;

    let hook = write_file(
        &dir.path().join("presets/hook.json"),
        br#"{"type":"process","name":"x","post_process":["/bin/sh"]}"#,
    )?;
    let mut hooked = args("hook.gcode.3mf");
    hooked["settings_files"] = json!([hook]);
    let refused = service.call("owo_print_slice_model", hooked);
    assert!(err_text(&refused).contains("post_process"));
    assert_eq!(
        slicer.recorded()?.len(),
        2,
        "a scripted preset never reached the slicer"
    );

    let preset = write_file(
        &dir.path().join("presets/ok.json"),
        br#"{"type":"process","name":"x"}"#,
    )?;
    let mut checked = args("checked.gcode.3mf");
    checked["settings_files"] = json!([preset]);
    ok_json(&service.call("owo_print_slice_model", checked))?;
    let recorded = slicer.recorded()?;
    let [copy] = recorded[2].settings_files.as_slice() else {
        return Err("one settings file expected".into());
    };
    assert_ne!(
        copy,
        &preset.canonicalize()?,
        "the slicer gets the checked copy"
    );
    assert!(!copy.exists(), "the copy is removed after the slice");

    let zshrc = write_file(&dir.path().join(".zshrc"), b"export PATH=keep")?;
    fs::write(service.slices_dir.join("taken.gcode.3mf"), b"old")?;
    let elsewhere = dir.path().join("elsewhere.gcode.3mf");
    for (out, needle) in [
        (zshrc.to_string_lossy().into_owned(), "directly inside"),
        (".zshrc".to_owned(), ".gcode.3mf"),
        ("cube.stl".to_owned(), ".gcode.3mf"),
        ("taken.gcode.3mf".to_owned(), "already exists"),
        (elsewhere.to_string_lossy().into_owned(), "directly inside"),
    ] {
        let text = err_text(&service.call("owo_print_slice_model", args(&out)));
        assert!(text.contains(needle), "{out}: {text}");
    }
    assert_eq!(fs::read(&zshrc)?, b"export PATH=keep");

    let bad_input = json!({ "input_models": ["/m/../etc/passwd"], "output_path": "x.gcode.3mf" });
    assert!(err_text(&service.call("owo_print_slice_model", bad_input)).contains("input_models"));
    assert_eq!(slicer.recorded()?.len(), 3);
    Ok(())
}

#[test]
fn only_one_slice_runs_at_a_time() -> TestResult {
    let dir = TestDir::new()?;
    let mut service = PrintService::new(FleetConfig::default(), &Paths::rooted_at(dir.path()));
    let model = write_file(&dir.path().join("cube.stl"), b"solid cube")?;
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    service.slicer = Some(Arc::new(RecordingSlicer {
        requests: Mutex::new(Vec::new()),
        gate: Some((Mutex::new(entered_tx), Mutex::new(release_rx))),
    }));
    let service = Arc::new(service);

    let first = {
        let service = Arc::clone(&service);
        let args = json!({ "input_models": [model], "output_path": "a.gcode.3mf" });
        thread::spawn(move || service.call("owo_print_slice_model", args))
    };
    entered_rx.recv_timeout(Duration::from_secs(5))?;
    let second = service.call(
        "owo_print_slice_model",
        json!({ "input_models": [model], "output_path": "b.gcode.3mf" }),
    );
    assert!(err_text(&second).contains("already running"));
    release_tx.send(())?;
    ok_json(&first.join().map_err(|_| "slice thread panicked")?)?;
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
    assert!(
        status["telemetry_age_ms"]
            .as_u64()
            .is_some_and(|ms| ms < 5_000),
        "{status}"
    );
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
        ok_json(&service.call("owo_print_list_files", json!({ "printer_id": "h2c-desk" })))?;
    assert_eq!(
        files,
        json!({ "printer_id": "h2c-desk", "files": ["benchy.gcode.3mf"] })
    );
    let no_backend =
        err_text(&service.call("owo_print_list_files", json!({ "printer_id": "p1s-shelf" })));
    assert_eq!(no_backend, BACKEND_NOT_CONNECTED);

    let listed = ok_json(&service.call("owo_print_list_printers", json!({})))?;
    assert_eq!(listed["printers"][0]["backend_registered"], json!(true));
    assert_eq!(listed["printers"][0]["default"], json!(true));
    assert_eq!(listed["printers"][1]["backend_registered"], json!(false));
    Ok(())
}

#[test]
fn live_telemetry_connects_lazily_and_idle_printers_are_disconnected() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = service_with_sim(&dir)?;
    assert_eq!(
        sim.connects.load(Ordering::SeqCst),
        0,
        "no connect before use"
    );

    let args = json!({ "printer_id": "h2c-desk" });
    ok_json(&service.call("owo_print_get_status", args.clone()))?;
    ok_json(&service.call("owo_print_get_ams_vortek", args))?;
    assert_eq!(sim.connects.load(Ordering::SeqCst), 2);

    assert_eq!(service.disconnect_idle(Duration::from_secs(3600))?, 0);
    assert_eq!(service.disconnect_idle(Duration::ZERO)?, 1);
    assert_eq!(service.disconnect_idle(Duration::ZERO)?, 0, "already idle");
    assert_eq!(sim.disconnects.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn live_telemetry_waits_for_the_first_report_within_the_connect_timeout() -> TestResult {
    let dir = TestDir::new()?;
    let mut service = PrintService::new(fleet()?, &Paths::rooted_at(dir.path()));
    service.fleet.daemon.connect_timeout_ms = 250;
    let silent = Arc::new(SimBackend::new(None, Vec::new()));
    service
        .backends
        .insert(PrinterId::parse("h2c-desk")?, silent.clone());
    let started = Instant::now();
    let text = err_text(&service.call("owo_print_get_status", json!({ "printer_id": "h2c-desk" })));
    assert!(text.contains("timed out"), "{text}");
    assert!(started.elapsed() < Duration::from_secs(5));

    let mut late = h2c_telemetry();
    late.gcode_state = GcodeState::Idle;
    let sender = silent.telemetry.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        sender.send_replace(Some(late));
    });
    service.fleet.daemon.connect_timeout_ms = 3000;
    let status =
        ok_json(&service.call("owo_print_get_status", json!({ "printer_id": "h2c-desk" })))?;
    assert_eq!(status["gcode_state"], json!("idle"));
    Ok(())
}

#[test]
fn registry_builds_one_lazy_backend_per_printer_including_klipper() -> TestResult {
    let dir = TestDir::new()?;
    let toml = format!(
        "{}\n[printers.klipper-bench]\nserial = \"KLIP0001\"\nmodel = \"klipper\"\nbackend = \"klipper-moonraker\"\nlan_ip = \"192.168.1.60\"\n",
        common::FLEET_TOML
    );
    let mut service = PrintService::new(
        FleetConfig::from_toml(&toml)?,
        &Paths::rooted_at(dir.path()),
    );
    let store = Arc::new(InMemoryCredentialStore::new());
    store.set_access_code("0948AB123456789", &AccessCode::parse(ACCESS_CODE_SENTINEL)?)?;
    let skipped = service.register_backends(store);

    let ids: Vec<&str> = service.backends.keys().map(PrinterId::as_str).collect();
    assert_eq!(ids, ["h2c-desk", "klipper-bench", "p1s-shelf"]);
    assert!(skipped.is_empty(), "{skipped:?}");
    let klipper = service
        .backends
        .get(&PrinterId::parse("klipper-bench")?)
        .ok_or("klipper backend registered")?;
    // The Moonraker client refuses an empty line itself, before opening any socket.
    let empty_line = PrinterCommand::SendGcodeLine {
        gcode: String::new(),
        allow_while_running: true,
    };
    let err = owo_print_cli::service::runtime()?
        .block_on(klipper.send_command(empty_line))
        .err()
        .ok_or("empty G-code must fail")?;
    assert!(err.to_string().contains("gcode_line"), "{err}");

    // Commands Moonraker can't carry yet are refused at staging, so no card can only fail later.
    let refused = err_text(&service.call(
        "owo_print_set_chamber_light",
        json!({ "printer_id": "klipper-bench", "mode": "on" }),
    ));
    assert!(refused.contains("klipper-moonraker"), "{refused}");
    assert!(service.approvals.list()?.is_empty());

    let listed = serde_json::to_string(&ok_json(
        &service.call("owo_print_list_printers", json!({})),
    )?)?;
    assert!(!listed.contains(ACCESS_CODE_SENTINEL));
    assert!(!format!("{skipped:?}").contains(ACCESS_CODE_SENTINEL));
    Ok(())
}

#[test]
fn camera_snapshot_is_atomic_0600_unique_and_prunes_stale_frames() -> TestResult {
    let dir = TestDir::new()?;
    let (mut service, _sim) = service_with_sim(&dir)?;
    let stale = write_file(&service.snapshot_dir.join("h2c-desk-old.jpg"), b"old")?;
    fs::set_permissions(&service.snapshot_dir, fs::Permissions::from_mode(0o700))?;
    fs::File::options()
        .write(true)
        .open(&stale)?
        .set_modified(SystemTime::now() - Duration::from_secs(700))?;

    let snapshot = json!({ "printer_id": "h2c-desk" });
    let snap = ok_json(&service.call("owo_print_get_camera_snapshot", snapshot.clone()))?;
    let again = ok_json(&service.call("owo_print_get_camera_snapshot", snapshot.clone()))?;
    assert_ne!(snap["path"], again["path"], "names must not collide");
    assert!(!stale.exists(), "snapshots older than 600 s are pruned");
    assert_eq!(
        fs::read_dir(&service.snapshot_dir)?.count(),
        2,
        "no temp files left behind"
    );

    let path = Path::new(snap["path"].as_str().ok_or("no path")?);
    assert_eq!(fs::read(path)?, vec![0xFF, 0xD8, 0xFF, 0xD9]);
    assert_eq!(fs::metadata(path)?.mode() & 0o777, 0o600);
    assert_eq!(snap["sha256"], json!(sha_hex(&[0xFF, 0xD8, 0xFF, 0xD9])));
    assert!(
        snap["captured_at"]
            .as_str()
            .is_some_and(|t| t.ends_with('Z'))
    );

    service.max_snapshot_bytes = 3;
    let capped = err_text(&service.call("owo_print_get_camera_snapshot", snapshot));
    assert!(capped.contains("snapshot cap"));
    Ok(())
}

#[test]
fn offline_camera_failure_is_cached_so_repeat_snapshots_return_at_once() -> TestResult {
    let dir = TestDir::new()?;
    let mut service = PrintService::new(fleet()?, &Paths::rooted_at(dir.path()));
    let offline = Arc::new(SimBackend::new(Some(h2c_telemetry()), Vec::new()));
    service
        .backends
        .insert(PrinterId::parse("h2c-desk")?, offline);
    let args = json!({ "printer_id": "h2c-desk" });
    let first = err_text(&service.call("owo_print_get_camera_snapshot", args.clone()));
    assert!(first.contains("camera offline"), "{first}");
    let again = err_text(&service.call("owo_print_get_camera_snapshot", args));
    assert!(
        again.contains("retry in"),
        "served from the failure cache: {again}"
    );
    Ok(())
}

#[test]
fn fleet_loader_fails_closed_for_bad_mode_and_public_ips() -> TestResult {
    let dir = TestDir::new()?;
    let path = dir.path().join("print.toml");
    assert_eq!(load_fleet(&path), (FleetConfig::default(), None));

    fs::write(&path, common::FLEET_TOML)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    assert_eq!(load_fleet(&path).0.printers.len(), 2);

    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    let (fleet, err) = load_fleet(&path);
    assert!(fleet.printers.is_empty() && err.is_some());

    fs::write(&path, common::FLEET_TOML.replace("192.168.1.50", "8.8.8.8"))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    assert!(load_fleet(&path).0.printers.is_empty());
    Ok(())
}

#[test]
fn access_code_in_print_toml_never_leaks_into_health_or_tool_output() -> TestResult {
    let dir = TestDir::new()?;
    let path = dir.path().join("print.toml");
    // The real leak path: an access code pasted into print.toml. TOML errors quote source
    // lines, so the reported reason must stay generic.
    fs::write(
        &path,
        format!(
            "{}access_code = \"{ACCESS_CODE_SENTINEL}\"\n",
            common::FLEET_TOML
        ),
    )?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let (fleet, config_error) = load_fleet(&path);
    assert!(fleet.printers.is_empty());

    let mut service = PrintService::new(fleet, &Paths::rooted_at(dir.path()));
    service.config_error = config_error.clone();
    let peer = PeerCredentials {
        euid: 0,
        egid: 0,
        pid: 1,
        pidversion: 1,
        audit_token: [0, 0, 0, 0, 0, 1, 0, 1],
        code_signing: None,
        origin: CallerOrigin::LocalCli,
    };
    let health = serde_json::to_string(&service.health(&peer)?)?;
    assert!(health.contains("degraded"));

    let mut combined = format!("{config_error:?}{health}");
    for tool in READ_TOOLS.iter().chain(&PHYSICAL_TOOLS) {
        for args in [json!({}), json!({ "printer_id": "h2c-desk" })] {
            let result = service.call(tool, args);
            combined.extend(result.content.into_iter().map(|c| c.text));
        }
    }
    combined.push_str(&serde_json::to_string(&catalog::tools())?);
    assert!(!combined.contains(ACCESS_CODE_SENTINEL));
    Ok(())
}

#[test]
fn slicer_config_drives_discovery_kind_and_timeout() -> TestResult {
    let dir = TestDir::new()?;
    let bin = dir.path().join("bin/studio-cli");
    fs::create_dir_all(bin.parent().ok_or("no parent")?)?;
    fs::write(&bin, "#!/bin/sh\necho BambuStudio 1.10.0\n")?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700))?;

    let fleet = FleetConfig::from_toml(&format!(
        "schema_version = 1\n[slicer]\nbackend = \"bambu-studio\"\nbinary_path = \"{}\"\ntimeout_secs = 42\n",
        bin.display()
    ))?;
    let slicer = slicer_from_config(&fleet.slicer)?;
    assert_eq!(slicer.binary().kind, SlicerKind::BambuStudio);
    assert_eq!(slicer.default_timeout(), Duration::from_secs(42));

    let missing = FleetConfig::from_toml(&format!(
        "schema_version = 1\n[slicer]\nbinary_path = \"{}\"\n",
        dir.path().join("bin/nope").display()
    ))?;
    assert!(slicer_from_config(&missing.slicer).is_err());
    Ok(())
}

#[test]
fn slice_model_accepts_allowed_input_roots_forwards_data_dir_and_rejects_escapes() -> TestResult {
    let dir = TestDir::new()?;
    let home = dir.path().join("home");
    let workspace = dir.path().join("workspace");
    let outside = dir.path().join("outside");
    let data_dir = dir.path().join("slicer-data");
    for d in [&home, &workspace, &outside, &data_dir] {
        fs::create_dir_all(d)?;
    }

    let ok_stl = workspace.join("part.stl");
    fs::write(&ok_stl, b"solid p\nendsolid p\n")?;
    let outside_stl = outside.join("secret.stl");
    fs::write(&outside_stl, b"solid s\nendsolid s\n")?;
    let link_in_ws = workspace.join("link.stl");
    symlink(&ok_stl, &link_in_ws)?;
    let escape_dir = workspace.join("escape");
    symlink(&outside, &escape_dir)?;

    let mut cfg = fleet()?;
    cfg.slicer.allowed_input_roots = vec![workspace.clone()];
    cfg.slicer.data_dir = Some(data_dir.clone());

    let paths = Paths::rooted_at(&home);
    let mut service = PrintService::new(cfg, &paths);
    let slicer = Arc::new(RecordingSlicer {
        requests: Mutex::new(Vec::new()),
        gate: None,
    });
    service.slicer = Some(slicer.clone());

    // Regular file inside configured allowed_input_roots succeeds and forwards data_dir.
    let res = service.call(
        "owo_print_slice_model",
        json!({
            "input_models": [ok_stl.to_string_lossy()],
            "output_path": "ws-part.gcode.3mf",
        }),
    );
    assert!(
        !res.is_error,
        "expected allowed root slice to succeed: {res:?}"
    );
    let recorded = slicer.recorded()?;
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].input_models, vec![ok_stl.canonicalize()?]);
    assert_eq!(recorded[0].data_dir, Some(data_dir.canonicalize()?));

    // File outside both $HOME and allowed_input_roots is rejected.
    let outside_res = service.call(
        "owo_print_slice_model",
        json!({
            "input_models": [outside_stl.to_string_lossy()],
            "output_path": "outside.gcode.3mf",
        }),
    );
    assert!(outside_res.is_error, "outside path must fail closed");

    // Direct symlink inside allowed root is rejected.
    let link_res = service.call(
        "owo_print_slice_model",
        json!({
            "input_models": [link_in_ws.to_string_lossy()],
            "output_path": "link.gcode.3mf",
        }),
    );
    assert!(link_res.is_error, "symlink file must fail closed");

    // Symlinked directory escaping allowed root is rejected.
    let escape_res = service.call(
        "owo_print_slice_model",
        json!({
            "input_models": [escape_dir.join("secret.stl").to_string_lossy()],
            "output_path": "escape.gcode.3mf",
        }),
    );
    assert!(escape_res.is_error, "symlink escape dir must fail closed");

    // `..` traversal is rejected.
    let traversal = format!("{}/sub/../part.stl", workspace.display());
    let trav_res = service.call(
        "owo_print_slice_model",
        json!({
            "input_models": [traversal],
            "output_path": "trav.gcode.3mf",
        }),
    );
    assert!(trav_res.is_error, ".. traversal must fail closed");

    // A symlinked root listed in allowed_input_roots is ignored (fail-closed).
    let symlink_root = dir.path().join("ws-link");
    symlink(&workspace, &symlink_root)?;
    let mut symlink_root_cfg = fleet()?;
    symlink_root_cfg.slicer.allowed_input_roots = vec![symlink_root];
    let mut svc_sym_root = PrintService::new(symlink_root_cfg, &paths);
    svc_sym_root.slicer = Some(Arc::new(RecordingSlicer {
        requests: Mutex::new(Vec::new()),
        gate: None,
    }));
    let sym_root_res = svc_sym_root.call(
        "owo_print_slice_model",
        json!({
            "input_models": [ok_stl.to_string_lossy()],
            "output_path": "symroot.gcode.3mf",
        }),
    );
    assert!(
        sym_root_res.is_error,
        "symlinked allowed_input_roots entry must fail closed"
    );

    // A symlinked data_dir fails closed.
    let symlink_data = dir.path().join("data-link");
    symlink(&data_dir, &symlink_data)?;
    let mut symlink_data_cfg = fleet()?;
    symlink_data_cfg.slicer.allowed_input_roots = vec![workspace];
    symlink_data_cfg.slicer.data_dir = Some(symlink_data);
    let mut svc_sym_data = PrintService::new(symlink_data_cfg, &paths);
    svc_sym_data.slicer = Some(Arc::new(RecordingSlicer {
        requests: Mutex::new(Vec::new()),
        gate: None,
    }));
    let sym_data_res = svc_sym_data.call(
        "owo_print_slice_model",
        json!({
            "input_models": [ok_stl.to_string_lossy()],
            "output_path": "symdata.gcode.3mf",
        }),
    );
    assert!(
        sym_data_res.is_error,
        "symlinked slicer.data_dir must fail closed"
    );
    Ok(())
}
