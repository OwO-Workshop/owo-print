// SPDX-License-Identifier: Apache-2.0

//! `owo_print_cad_to_plate` end to end on a sim printer and a fake slicer, and the
//! `owo-print cad-to-plate` argument mapping.

mod common;

use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use common::{BoxResult, SimBackend, TestDir, TestResult, fleet, sliced_archive, write_file};
use owo_print_bambu::build_command_json;
use owo_print_cli::cad_cmd;
use owo_print_cli::ipc::ToolCallResult;
use owo_print_cli::paths::Paths;
use owo_print_cli::service::PrintService;
use owo_print_core::{
    AmsUnit, ApprovalId, FilamentTray, NozzleState, PrinterCommand, PrinterId, PrinterModel,
    PrinterTelemetry,
};
use owo_print_slicer::{
    FilamentUsage, ModelInfo, ProjectSettingsSummary, SliceOutput, SliceRequest,
    SlicedArchiveManifest, SlicedPlateManifest, SlicerBackend, SlicerError, SlicerKind,
    SlicerProbe,
};
use serde_json::{Value, json};

/// Trimmed `owo-hardware` `mcad-manifest.json` with one coupon.
const PAD_MANIFEST: &str = r#"{
  "parts": [
    {
      "part_number": "OWO-PAD-COUPON-001",
      "name": "OwO_Pad_Dock_Test_Coupon",
      "pcbway_dir": "pcbway/06-dock-test-coupon",
      "material": "PLA",
      "process": "FDM",
      "envelope_mm": [50.0, 20.95, 22.0],
      "step_relpath": "pcbway/06-dock-test-coupon/OWO-PAD-COUPON-001.step",
      "stl_relpath": "pcbway/06-dock-test-coupon/OWO-PAD-COUPON-001.stl"
    },
    {
      "part_number": "OWO-EVIL-001",
      "name": "escape",
      "material": "PLA",
      "process": "FDM",
      "envelope_mm": [1.0, 1.0, 1.0],
      "step_relpath": "../../outside.step"
    }
  ]
}"#;

/// Slicer double: records requests, writes a real archive at the output, returns `manifest`.
struct PlateSlicer {
    /// Every slice request, in order.
    requests: Mutex<Vec<SliceRequest>>,
    /// Manifest each slice reports.
    manifest: SlicedArchiveManifest,
}

impl PlateSlicer {
    /// Slicer double whose plate uses PLA (14 g) and PETG (6 g) on extruder group 0.
    fn new() -> Self {
        let filament = |id, kind: &str, grams| FilamentUsage {
            id,
            filament_type: Some(kind.to_owned()),
            used_g: Some(grams),
            nozzle_diameter: Some(0.4),
            group_id: Some("0".to_owned()),
            ..FilamentUsage::default()
        };
        Self {
            requests: Mutex::new(Vec::new()),
            manifest: SlicedArchiveManifest {
                plates: vec![SlicedPlateManifest {
                    index: 1,
                    outside: Some(false),
                    filaments: vec![filament(1, "PLA", 14.0), filament(2, "PETG", 6.0)],
                    ..SlicedPlateManifest::default()
                }],
                project_settings: Some(ProjectSettingsSummary {
                    nozzle_temperatures_c: vec![220.0, 250.0],
                    ..ProjectSettingsSummary::default()
                }),
                ..SlicedArchiveManifest::default()
            },
        }
    }

    /// Every slice request so far, in order; errors on a poisoned lock.
    fn recorded(&self) -> BoxResult<Vec<SliceRequest>> {
        Ok(self.requests.lock().map_err(|_| "poisoned")?.clone())
    }
}

/// The error the double returns for calls a plate test never makes.
fn refused(field: &'static str) -> SlicerError {
    SlicerError::InvalidArgument {
        field,
        reason: "not used by this test".to_owned(),
    }
}

impl SlicerBackend for PlateSlicer {
    fn probe(&self) -> Result<SlicerProbe, SlicerError> {
        Err(refused("probe"))
    }

    fn inspect_model(&self, _model_path: &Path) -> Result<ModelInfo, SlicerError> {
        Err(refused("inspect"))
    }

    fn slice(&self, request: &SliceRequest) -> Result<SliceOutput, SlicerError> {
        self.requests
            .lock()
            .map_err(|_| refused("lock"))?
            .push(request.clone());
        let archive = sliced_archive(220).map_err(|_| refused("archive"))?;
        fs::write(&request.output_path, archive)?;
        Ok(SliceOutput {
            output_path: request.output_path.clone(),
            manifest: self.manifest.clone(),
            duration_ms: 3,
            slicer_kind: SlicerKind::OrcaSlicer,
        })
    }
}

/// H2C with a hardened 0.4 left nozzle, PLA in AMS 0 tray 0, PETG on the external spool.
fn loaded_h2c() -> PrinterTelemetry {
    let tray = |id, material: &str| FilamentTray {
        id,
        material: Some(material.to_owned()),
        color_rgba: None,
        remain_percent: None,
        nozzle_temp_min_c: None,
        nozzle_temp_max_c: None,
        bed_temp_c: None,
        tag_uid: None,
    };
    PrinterTelemetry {
        nozzles: vec![NozzleState {
            index: 0,
            temp_c: 25.0,
            target_temp_c: 0.0,
            nozzle_type: "hardened_steel".to_owned(),
            nozzle_diameter_mm: 0.4,
            is_active: true,
        }],
        ams_units: vec![AmsUnit {
            id: 0,
            humidity_level: None,
            temp_c: None,
            trays: vec![tray(0, "PLA")],
        }],
        vt_tray: Some(tray(254, "PETG")),
        ..PrinterTelemetry::default()
    }
}

/// Service on `dir` with a loaded sim H2C as `h2c-desk`, a [`PlateSlicer`], and the pad
/// manifest fixture under `dir/hw/owo-pad`.
fn setup(dir: &TestDir) -> BoxResult<(PrintService, Arc<SimBackend>, Arc<PlateSlicer>)> {
    let mut service = PrintService::new(fleet()?, &Paths::rooted_at(dir.path()));
    let sim = Arc::new(SimBackend::new(
        Some(loaded_h2c()),
        vec![0xFF, 0xD8, 0xFF, 0xD9],
    ));
    service
        .backends
        .insert(PrinterId::parse("h2c-desk")?, sim.clone());
    let slicer = Arc::new(PlateSlicer::new());
    service.slicer = Some(slicer.clone());
    let pad = dir.path().join("hw/owo-pad");
    write_file(&pad.join("mcad-manifest.json"), PAD_MANIFEST.as_bytes())?;
    for rel in [
        "pcbway/06-dock-test-coupon/OWO-PAD-COUPON-001.step",
        "pcbway/06-dock-test-coupon/OWO-PAD-COUPON-001.stl",
    ] {
        write_file(&pad.join(rel), b"solid dummy\n")?;
    }
    write_file(&dir.path().join("outside.step"), b"solid outside\n")?;
    Ok((service, sim, slicer))
}

/// Parses a successful tool result as JSON; errors on an `isError` result.
fn ok_json(result: &ToolCallResult) -> BoxResult<Value> {
    let text: String = result.content.iter().map(|c| c.text.as_str()).collect();
    if result.is_error {
        return Err(format!("unexpected tool error: {text}").into());
    }
    Ok(serde_json::from_str(&text)?)
}

/// Text of a tool result that must be an error (asserts `isError`).
fn err_text(result: &ToolCallResult) -> String {
    assert!(result.is_error, "expected isError result");
    result.content.iter().map(|c| c.text.as_str()).collect()
}

/// `owo_print_cad_to_plate` args for the pad coupon from the fixture manifest, slot 2 on the external spool.
fn coupon_args(dir: &TestDir, output: &str) -> Value {
    json!({
        "printer_id": "h2c-desk",
        "manifest": dir.path().join("hw/owo-pad/mcad-manifest.json"),
        "parts": ["OWO-PAD-COUPON-001"],
        "output_path": output,
        "slots": ["2=ext"],
    })
}

#[test]
fn cad_to_plate_plans_a_plate_and_only_a_human_card_can_start_it() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim, slicer) = setup(&dir)?;

    let plan = ok_json(&service.call(
        "owo_print_cad_to_plate",
        coupon_args(&dir, "gate1.gcode.3mf"),
    ))?;
    let recorded = slicer.recorded()?;
    let [request] = recorded.as_slice() else {
        return Err(format!("expected one slice, got {}", recorded.len()).into());
    };
    assert_eq!(request.orient, Some(false), "build123d Z-up kept");
    assert_eq!(request.arrange, Some(true));
    assert!(request.ensure_on_bed);
    assert_eq!(
        request.output_path,
        service.slices_dir.join("gate1.gcode.3mf")
    );
    assert!(request.input_models[0].ends_with("OWO-PAD-COUPON-001.step"));

    let slots = &plan["plan"]["slot_plan"];
    assert!(slots["use_ams"].is_boolean());
    assert_eq!(slots["mapping"]["ams_mapping"], json!([0, 254]));
    let start = plan["start_print_args"].clone();
    assert_eq!(start["use_ams"], Value::Bool(true));
    assert_eq!(
        start["ams_mapping"],
        json!([{ "ams_id": 0, "slot_id": 0 }, { "ams_id": 254, "slot_id": 254 }])
    );
    assert_eq!(sim.mutations(), 0, "planning never touches the printer");

    let staged = ok_json(&service.call("owo_print_upload_and_start_print", start))?;
    assert_eq!(staged["status"], json!("prompt_user_required"));
    assert_eq!(sim.mutations(), 0, "dispatch only stages a card");
    let id = ApprovalId::parse(staged["approval_id"].as_str().ok_or("no id")?)?;
    let record = service.approvals.get(&id)?.ok_or("record missing")?;
    let [cmd @ PrinterCommand::StartProjectFile(req)] = record.action.commands.as_slice() else {
        return Err("expected one StartProjectFile".into());
    };
    assert!(req.use_ams);
    let wire = build_command_json(cmd, 1, &PrinterModel::H2C, Some(&loaded_h2c()))?;
    assert!(wire["print"]["use_ams"].is_boolean(), "never an integer");
    assert_eq!(wire["print"]["ams_mapping"], json!([0, 254]));
    Ok(())
}

#[test]
fn cad_to_plate_fails_closed_before_slicing() -> TestResult {
    let dir = TestDir::new()?;
    let (mut service, _sim, slicer) = setup(&dir)?;
    let manifest = dir.path().join("hw/owo-pad/mcad-manifest.json");
    let call = |service: &PrintService, args: Value| {
        err_text(&service.call("owo_print_cad_to_plate", args))
    };

    let mut escape = coupon_args(&dir, "a.gcode.3mf");
    escape["parts"] = json!(["OWO-EVIL-001"]);
    assert!(call(&service, escape).contains("unsafe path"));

    let mut no_manifest = coupon_args(&dir, "a.gcode.3mf");
    no_manifest["manifest"] = Value::Null;
    assert!(call(&service, no_manifest).contains("manifest"));

    let nothing = json!({ "printer_id": "h2c-desk", "output_path": "a.gcode.3mf" });
    assert!(call(&service, nothing).contains("no CAD inputs"));

    let mut not_cad = coupon_args(&dir, "a.gcode.3mf");
    not_cad["parts"] = json!([]);
    assert!(call(&service, not_cad.clone()).contains("without parts"));
    not_cad["manifest"] = Value::Null;
    not_cad["models"] = json!([manifest]);
    assert!(call(&service, not_cad).contains(".step"));

    let mut bad_part = coupon_args(&dir, "a.gcode.3mf");
    bad_part["part_filaments"] = json!(["lid=0"]);
    assert!(call(&service, bad_part).contains("per-part filament"));
    let mut unmatched = coupon_args(&dir, "a.gcode.3mf");
    unmatched["part_filaments"] = json!(["lid=2"]);
    assert!(call(&service, unmatched).contains("no .3mf build object"));

    let mut bad_slot = coupon_args(&dir, "a.gcode.3mf");
    bad_slot["slots"] = json!(["2=ams254:0"]);
    assert!(call(&service, bad_slot).contains("invalid override"));

    service.fleet.printers[0].ams_units = Some(0);
    assert!(call(&service, coupon_args(&dir, "a.gcode.3mf")).contains("AMS units"));
    service.fleet.printers[0].ams_units = None;

    service.fleet.slicer.default_machine_profile = Some("h2c.json".to_owned());
    assert!(call(&service, coupon_args(&dir, "a.gcode.3mf")).contains("profiles_dir"));
    service.fleet.slicer.profiles_dir = Some(dir.path().join("profiles").display().to_string());
    service.fleet.printers[0].machine_profile = Some("../outside.step".to_owned());
    assert!(call(&service, coupon_args(&dir, "a.gcode.3mf")).contains("unsafe path"));

    assert!(slicer.recorded()?.is_empty(), "no slice ran");
    Ok(())
}

#[test]
fn print_toml_presets_feed_the_slice() -> TestResult {
    let dir = TestDir::new()?;
    let (mut service, _sim, slicer) = setup(&dir)?;
    let profiles = dir.path().join("profiles");
    let bundle = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles/h2c");
    let copy = |from: &str, to: &str| -> BoxResult<std::path::PathBuf> {
        write_file(&profiles.join(to), &fs::read(bundle.join(from))?)
    };
    let machine = copy("machine/owo-h2c-0.4.json", "h2c-0.4.json")?;
    let process = copy(
        "process/owo-0.20mm-standard-h2c.json",
        "process/standard.json",
    )?;
    let filament = copy("filament/owo-pla-h2c.json", "pla.json")?;
    let junk = write_file(&profiles.join("junk.json"), b"{}")?;
    service.fleet.slicer.profiles_dir = Some(profiles.display().to_string());
    service.fleet.slicer.default_machine_profile = Some("not-used.json".to_owned());
    service.fleet.slicer.default_process_profile = Some("process/standard.json".to_owned());
    service.fleet.slicer.default_filament_profile = Some("pla.json".to_owned());
    service.fleet.printers[0].machine_profile = Some("h2c-0.4.json".to_owned());

    ok_json(&service.call("owo_print_cad_to_plate", coupon_args(&dir, "p.gcode.3mf")))?;
    let recorded = slicer.recorded()?;
    let request = recorded.first().ok_or("no slice")?;
    // The slicer gets private copies of the checked presets, removed once the slice is done.
    let sources = [machine, process, filament];
    let copies = [
        request.settings_files.clone(),
        request.filament_files.clone(),
    ]
    .concat();
    assert_eq!(copies.len(), sources.len());
    for (copy, source) in copies.iter().zip(&sources) {
        assert_ne!(copy, &source.canonicalize()?);
        assert!(!copy.exists(), "{} outlived the slice", copy.display());
    }

    service.fleet.slicer.default_filament_profile = Some("junk.json".to_owned());
    assert!(
        err_text(&service.call("owo_print_cad_to_plate", coupon_args(&dir, "q.gcode.3mf")))
            .contains("invalid slicer preset"),
        "{} must fail closed",
        junk.display()
    );
    assert_eq!(
        slicer.recorded()?.len(),
        1,
        "the bad preset never reached the slicer"
    );
    Ok(())
}

#[test]
fn cli_maps_flags_to_one_plan_call_and_dispatch_to_a_second() -> TestResult {
    let calls = Mutex::new(Vec::new());
    let mut call = |tool: &str, args: Value| -> Result<Value, String> {
        calls
            .lock()
            .map_err(|_| "poisoned".to_owned())?
            .push((tool.to_owned(), args));
        Ok(json!({ "start_print_args": { "printer_id": "h2c-desk" } }))
    };
    let argv = strings(&[
        "/hw/owo-pad/a.step",
        "--printer",
        "h2c-desk",
        "--output",
        "gate1.gcode.3mf",
        "--manifest",
        "/hw/owo-pad/mcad-manifest.json",
        "--part",
        "OWO-PAD-COUPON-001",
        "--part",
        "OWO-PAD-SHL-001",
        "--slot",
        "2=ext",
        "--part-filament",
        "lid=2",
        "--auto-orient",
        "--dispatch",
    ]);
    cad_cmd::run(&argv, Path::new("/nonexistent/builds"), &mut call)?;
    let calls = calls.into_inner().map_err(|_| "poisoned")?;
    let [(plan_tool, plan_args), (start_tool, start_args)] = calls.as_slice() else {
        return Err(format!("expected two calls, got {calls:?}").into());
    };
    assert_eq!(plan_tool, "owo_print_cad_to_plate");
    assert_eq!(
        *plan_args,
        json!({
            "printer_id": "h2c-desk",
            "output_path": "gate1.gcode.3mf",
            "models": ["/hw/owo-pad/a.step"],
            "manifest": "/hw/owo-pad/mcad-manifest.json",
            "parts": ["OWO-PAD-COUPON-001", "OWO-PAD-SHL-001"],
            "slots": ["2=ext"],
            "part_filaments": ["lid=2"],
            "auto_orient": true,
        })
    );
    assert_eq!(start_tool, "owo_print_upload_and_start_print");
    assert_eq!(*start_args, json!({ "printer_id": "h2c-desk" }));

    let mut never = |_: &str, _: Value| -> Result<Value, String> { Err("called".to_owned()) };
    for bad in [&["--printer"][..], &["--bogus", "x"], &["--dispatch"]] {
        let argv = strings(bad);
        let builds = Path::new("/nonexistent/builds");
        assert!(cad_cmd::run(&argv, builds, &mut never).is_err(), "{bad:?}");
    }
    Ok(())
}

/// Fake interpreter: sources the "script" (`$2`) as shell with the out dir as `$3`.
const FAKE_PYTHON: &str = "#!/bin/sh\n. \"$2\"\n";

/// Writes the fake interpreter and a build script into `dir`; returns their paths.
fn build_tools(dir: &TestDir, script: &str) -> BoxResult<(PathBuf, PathBuf)> {
    let python = write_file(&dir.path().join("bin/python3"), FAKE_PYTHON.as_bytes())?;
    fs::set_permissions(&python, Permissions::from_mode(0o700))?;
    let script = write_file(&dir.path().join("cad/pad.py"), script.as_bytes())?;
    Ok((python, script))
}

/// Owned argv from string literals.
fn strings(argv: &[&str]) -> Vec<String> {
    argv.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn build_script_regenerates_into_a_private_scratch_dir_and_plans_from_it() -> TestResult {
    let dir = TestDir::new()?;
    let (python, script) = build_tools(
        &dir,
        "/bin/mkdir -p \"$3/owo-pad\"\n\
         echo solid > \"$3/owo-pad/pad.step\"\n\
         echo '{\"parts\": []}' > \"$3/owo-pad/mcad-manifest.json\"\n",
    )?;
    let builds = dir.path().join("builds");
    let (stale, fresh) = (builds.join("build-1-1"), builds.join("build-2-2"));
    for kept in [&stale, &fresh] {
        fs::create_dir_all(kept)?;
    }
    fs::set_permissions(&builds, Permissions::from_mode(0o700))?;
    let three_hours_ago = SystemTime::now() - Duration::from_secs(3 * 60 * 60);
    fs::File::open(&stale)?.set_modified(three_hours_ago)?;
    let seen = Mutex::new(Vec::new());
    let mut call = |tool: &str, args: Value| -> Result<Value, String> {
        let on_disk = ["/models/0", "/manifest"]
            .iter()
            .filter_map(|ptr| args.pointer(ptr).and_then(Value::as_str))
            .all(|p| Path::new(p).is_file());
        seen.lock()
            .map_err(|_| "poisoned".to_owned())?
            .push((tool.to_owned(), args, on_disk));
        Ok(json!({}))
    };
    let argv = strings(&[
        "--printer",
        "h2c-desk",
        "--output",
        "pad.gcode.3mf",
        "--build-script",
        &script.display().to_string(),
        "--python",
        &python.display().to_string(),
        "--manifest",
        "owo-pad/mcad-manifest.json",
        "--part",
        "OWO-PAD-COUPON-001",
        "owo-pad/pad.step",
    ]);
    cad_cmd::run(&argv, &builds, &mut call)?;

    let seen = seen.into_inner().map_err(|_| "poisoned")?;
    let [(tool, args, on_disk)] = seen.as_slice() else {
        return Err(format!("expected one call, got {seen:?}").into());
    };
    assert_eq!(tool, "owo_print_cad_to_plate");
    assert!(on_disk, "outputs must exist while the daemon slices");
    let builds = builds.canonicalize()?;
    let model = PathBuf::from(args["models"][0].as_str().ok_or("no model")?);
    let manifest = PathBuf::from(args["manifest"].as_str().ok_or("no manifest")?);
    assert!(model.starts_with(&builds) && model.ends_with("owo-pad/pad.step"));
    assert!(manifest.starts_with(&builds) && manifest.ends_with("owo-pad/mcad-manifest.json"));
    assert_eq!(fs::metadata(&builds)?.permissions().mode() & 0o777, 0o700);
    let left: Vec<_> = fs::read_dir(&builds)?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<Result<_, _>>()?;
    assert_eq!(
        left,
        vec![fresh.file_name().ok_or("name")?],
        "scratch and stale dirs removed, a live one kept"
    );
    Ok(())
}

#[test]
fn build_script_fails_closed_without_calling_owo_printd() -> TestResult {
    let dir = TestDir::new()?;
    let ran = dir.path().join("ran");
    let (python, script) = build_tools(
        &dir,
        &format!(
            "echo yes > '{}'\n\
             echo solid > \"$3/pad.step\"\n\
             /bin/ln -s /etc/hosts \"$3/evil.step\"\n",
            ran.display()
        ),
    )?;
    let failing = write_file(
        &dir.path().join("cad/fail.py"),
        b"echo 'NameError: boom' >&2\nexit 1\n",
    )?;
    let link = dir.path().join("bin/venv-python3");
    symlink(&python, &link)?;
    let builds = dir.path().join("builds");
    let (python, script) = (python.display().to_string(), script.display().to_string());
    let (failing, link) = (failing.display().to_string(), link.display().to_string());
    let base = ["--printer", "h2c-desk", "--output", "a.gcode.3mf"];
    let with = |extra: &[&str]| strings(&[&base[..], extra].concat());

    let cases: [(Vec<String>, &str, bool); 9] = [
        (
            with(&["--build-script", &script, "pad.step"]),
            "--python",
            false,
        ),
        (
            with(&["--python", &python, "pad.step"]),
            "--build-script",
            false,
        ),
        (
            strings(&["--build-script", &script, "--python", &python, "pad.step"]),
            "usage",
            false,
        ),
        (
            with(&["--build-script", &script, "--python", &link, "pad.step"]),
            "symlink",
            false,
        ),
        (
            with(&[
                "--build-script",
                &script,
                "--python",
                &python,
                "/etc/hosts.step",
            ]),
            "relative",
            false,
        ),
        (
            with(&[
                "--build-script",
                &script,
                "--python",
                &python,
                "../pad.step",
            ]),
            "relative",
            false,
        ),
        (
            with(&[
                "--build-script",
                &script,
                "--python",
                &python,
                "--manifest",
                "/etc/m.json",
            ]),
            "relative",
            false,
        ),
        (
            with(&["--build-script", &script, "--python", &python, "evil.step"]),
            "symlink",
            true,
        ),
        (
            with(&["--build-script", &failing, "--python", &python, "pad.step"]),
            "NameError: boom",
            false,
        ),
    ];
    for (argv, want, script_runs) in cases {
        let _ = fs::remove_file(&ran);
        let mut never = |_: &str, _: Value| -> Result<Value, String> { Err("called".to_owned()) };
        let err = cad_cmd::run(&argv, &builds, &mut never)
            .err()
            .ok_or(format!("{argv:?} succeeded"))?;
        assert!(err.contains(want), "{argv:?}: {err}");
        assert!(!err.contains("called"), "{argv:?} reached owo-printd");
        assert_eq!(ran.exists(), script_runs, "{argv:?}");
        if builds.exists() {
            assert_eq!(fs::read_dir(&builds)?.count(), 0, "{argv:?} left scratch");
        }
    }
    Ok(())
}

#[test]
fn mcp_callers_cannot_name_a_build_script() -> TestResult {
    let dir = TestDir::new()?;
    let (service, _sim, slicer) = setup(&dir)?;
    for field in ["build_script", "python"] {
        let mut args = coupon_args(&dir, "a.gcode.3mf");
        args[field] = json!(dir.path().join("cad/pad.py"));
        let err = err_text(&service.call("owo_print_cad_to_plate", args));
        assert!(err.contains("unknown field"), "{field}: {err}");
    }
    assert!(slicer.recorded()?.is_empty(), "no slice ran");
    Ok(())
}
