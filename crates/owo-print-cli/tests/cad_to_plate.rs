// SPDX-License-Identifier: Apache-2.0

//! `owo_print_cad_to_plate` end to end on a sim printer and a fake slicer.

mod common;

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use common::{BoxResult, SimBackend, TestDir, TestResult, sliced_archive, write_file};
use owo_print_bambu::build_command_json;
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
    let mut service =
        PrintService::new(common::prompt_user_fleet()?, &Paths::rooted_at(dir.path()));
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

#[test]
fn cad_to_plate_accepts_model_in_allowed_input_root_and_rejects_outside() -> TestResult {
    let dir = TestDir::new()?;
    let (mut service, _sim, _slicer) = setup(&dir)?;
    let ext_root = TestDir::new()?;
    let outside = TestDir::new()?;
    let ext_pad = ext_root.path().join("hw/owo-pad");
    write_file(&ext_pad.join("mcad-manifest.json"), PAD_MANIFEST.as_bytes())?;
    for rel in [
        "pcbway/06-dock-test-coupon/OWO-PAD-COUPON-001.step",
        "pcbway/06-dock-test-coupon/OWO-PAD-COUPON-001.stl",
    ] {
        write_file(&ext_pad.join(rel), b"solid dummy\n")?;
    }
    let outside_manifest = write_file(
        &outside.path().join("mcad-manifest.json"),
        PAD_MANIFEST.as_bytes(),
    )?;

    // Without allowed_input_roots, external workspace manifest is rejected.
    let before = service.call(
        "owo_print_cad_to_plate",
        json!({
            "printer_id": "h2c-desk",
            "manifest": ext_pad.join("mcad-manifest.json"),
            "parts": ["OWO-PAD-COUPON-001"],
            "output_path": "before.gcode.3mf",
            "slots": ["2=ext"],
        }),
    );
    assert!(before.is_error, "unconfigured external root must fail");

    // Once configured, external workspace manifest succeeds while outside dir still fails.
    service.fleet.slicer.allowed_input_roots = vec![ext_root.path().to_path_buf()];
    ok_json(&service.call(
        "owo_print_cad_to_plate",
        json!({
            "printer_id": "h2c-desk",
            "manifest": ext_pad.join("mcad-manifest.json"),
            "parts": ["OWO-PAD-COUPON-001"],
            "output_path": "ext-ok.gcode.3mf",
            "slots": ["2=ext"],
        }),
    ))?;

    let rejected = service.call(
        "owo_print_cad_to_plate",
        json!({
            "printer_id": "h2c-desk",
            "manifest": outside_manifest,
            "parts": ["OWO-PAD-COUPON-001"],
            "output_path": "ext-bad.gcode.3mf",
            "slots": ["2=ext"],
        }),
    );
    assert!(rejected.is_error, "file outside allowed roots must fail");
    Ok(())
}
