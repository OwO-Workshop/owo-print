// SPDX-License-Identifier: Apache-2.0

//! CAD input resolution, build-volume fit, and the `MockSlicerBackend` CAD-to-plate roundtrip.

use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use owo_print_core::PrinterModel;
use owo_print_slicer::{
    CadInput, CadToPlateRequest, FeedSide, FilamentUsage, FlowClass, HotendSlot, LoadedTray,
    McadManifest, MockSlicerBackend, ModelExtruderBinding, ModelInfo, NozzleMaterial, PlateError,
    PlateWorkflow, PrinterToolheadTopology, ProjectSettingsSummary, SliceOutput, SliceRequest,
    SlicedArchiveManifest, SlicedPlateManifest, SlicerBackend, SlicerError, SlicerKind,
    SlicerProbe, TraySource, build_volume_mm, check_build_volume, resolve_confined,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

const H2C_VOLUME_MM: [f64; 3] = [300.0, 320.0, 320.0];

/// Owned `0700` test workspace under `CARGO_TARGET_TMPDIR`, removed on drop.
struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        let base = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let pid = std::process::id();
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = base.join(format!("owo-slicer-cad-{label}-{pid}-{seq}"));
        DirBuilder::new().mode(0o700).create(&dir)?;
        let canonical = fs::canonicalize(&dir)?;
        Ok(Self { path: canonical })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        // Best effort: a leftover dir under target/tmp is harmless and Drop cannot report.
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Trimmed copy of `owo-hardware` `hardware/mcad/owo-pad/mcad-manifest.json`.
const PAD_MANIFEST: &str = r#"{
  "issue": 11,
  "cad_stack": "ADR-0014 FOSS (build123d + OpenCASCADE OCP + cairosvg)",
  "spec": { "body_width_mm": 78.0 },
  "parts": [
    {
      "part_number": "OWO-PAD-SHL-001",
      "name": "OwO_Pad_Shell_6061T6",
      "pcbway_dir": "pcbway/02-cnc-aluminum-shell",
      "material": "6061-T6 Aluminum",
      "finish": "Matte Black Anodize",
      "process": "3-Axis CNC",
      "envelope_mm": [78.0, 40.95, 13.3],
      "step_relpath": "pcbway/02-cnc-aluminum-shell/OWO-PAD-SHL-001.step",
      "pdf_relpath": "pcbway/02-cnc-aluminum-shell/OWO-PAD-SHL-001.pdf",
      "stl_relpath": "pcbway/02-cnc-aluminum-shell/OWO-PAD-SHL-001-MJF.stl"
    },
    {
      "part_number": "OWO-PAD-COUPON-001",
      "name": "OwO_Pad_Dock_Test_Coupon",
      "pcbway_dir": "pcbway/06-dock-test-coupon",
      "material": "HP MJF PA12 Nylon (or 6061-T6 sample)",
      "process": "MJF 3D Print / 3-Axis CNC",
      "envelope_mm": [50.0, 20.95, 22.0],
      "step_relpath": "pcbway/06-dock-test-coupon/OWO-PAD-COUPON-001.step",
      "stl_relpath": "pcbway/06-dock-test-coupon/OWO-PAD-COUPON-001.stl"
    }
  ]
}"#;

/// Trimmed copy of `owo-hardware` `hardware/mcad/owo-terminal/pcbway/pcbway-cnc-manifest.json`.
const TERMINAL_MANIFEST: &str = r#"{
  "schema_version": "2.0",
  "engine": "build123d",
  "parts": [
    {
      "part_number": "OWO-V3-COUPON-001",
      "folder": "06-dock-test-coupon",
      "name": "Gate 1 #22 Front Dock Bench Test Coupon (Proto Only)",
      "material": "HP PA12 (MJF) / PLA",
      "process": "MJF 3D Print (Non-Production Gate 1 Fixture)",
      "envelope_mm": [54.0, 22.0, 22.0],
      "mass_g": 13.72,
      "mass_source": "build123d_brep"
    }
  ]
}"#;

fn write_file(path: &Path, body: &str) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, body)?;
    Ok(())
}

/// Lays out the Pad and Terminal manifests with dummy STEP/STL files; returns both manifest paths.
fn hardware_fixture(root: &Path) -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let pad = root.join("owo-pad");
    let pad_manifest = pad.join("mcad-manifest.json");
    write_file(&pad_manifest, PAD_MANIFEST)?;
    for rel in [
        "pcbway/02-cnc-aluminum-shell/OWO-PAD-SHL-001.step",
        "pcbway/02-cnc-aluminum-shell/OWO-PAD-SHL-001-MJF.stl",
        "pcbway/06-dock-test-coupon/OWO-PAD-COUPON-001.step",
        "pcbway/06-dock-test-coupon/OWO-PAD-COUPON-001.stl",
    ] {
        write_file(&pad.join(rel), "solid dummy\n")?;
    }

    let terminal = root.join("owo-terminal/pcbway");
    let terminal_manifest = terminal.join("pcbway-cnc-manifest.json");
    write_file(&terminal_manifest, TERMINAL_MANIFEST)?;
    for rel in [
        "06-dock-test-coupon/OWO-V3-COUPON-001.step",
        "06-dock-test-coupon/OWO-V3-COUPON-001.stl",
    ] {
        write_file(&terminal.join(rel), "solid dummy\n")?;
    }
    Ok((pad_manifest, terminal_manifest))
}

fn manifest_part(manifest: &Path, part_number: &str) -> CadInput {
    CadInput::ManifestPart {
        manifest: manifest.to_path_buf(),
        part_number: part_number.to_owned(),
    }
}

fn sliced_manifest() -> SlicedArchiveManifest {
    SlicedArchiveManifest {
        plates: vec![SlicedPlateManifest {
            index: 1,
            outside: Some(false),
            nozzle_diameters: vec![0.4],
            filaments: vec![
                FilamentUsage {
                    id: 1,
                    filament_type: Some("PLA".to_owned()),
                    used_g: Some(14.0),
                    nozzle_diameter: Some(0.4),
                    group_id: Some("1".to_owned()),
                    ..FilamentUsage::default()
                },
                FilamentUsage {
                    id: 2,
                    filament_type: Some("PETG".to_owned()),
                    used_g: Some(6.0),
                    nozzle_diameter: Some(0.4),
                    group_id: Some("1".to_owned()),
                    ..FilamentUsage::default()
                },
            ],
            ..SlicedPlateManifest::default()
        }],
        project_settings: Some(ProjectSettingsSummary {
            nozzle_temperatures_c: vec![220.0, 250.0],
            ..ProjectSettingsSummary::default()
        }),
        ..SlicedArchiveManifest::default()
    }
}

fn probe() -> SlicerProbe {
    SlicerProbe {
        kind: SlicerKind::OrcaSlicer,
        binary_path: PathBuf::from("/Applications/OrcaSlicer.app/Contents/MacOS/OrcaSlicer"),
        version: "2.3.1".to_owned(),
    }
}

fn mock_backend(bounding_box_mm: Option<[f64; 3]>) -> MockSlicerBackend {
    MockSlicerBackend::new(
        probe(),
        ModelInfo {
            input_path: PathBuf::new(),
            raw_output: String::new(),
            bounding_box_mm,
            volume_cm3: None,
            triangle_count: None,
            manifold: None,
        },
        sliced_manifest(),
    )
}

fn h2c() -> Result<PrinterToolheadTopology, Box<dyn std::error::Error>> {
    let slot = |index| HotendSlot {
        index,
        diameter_mm: 0.4,
        flow: FlowClass::Standard,
        material: NozzleMaterial::HardenedSteel,
        max_temp_c: 350,
    };
    Ok(PrinterToolheadTopology::h2c(
        slot(0),
        (1..=6).map(slot).collect(),
    )?)
}

fn trays() -> Vec<LoadedTray> {
    ["PLA", "PETG"]
        .iter()
        .zip(0u8..)
        .map(|(material, slot_id)| LoadedTray {
            source: TraySource::Ams { ams_id: 0, slot_id },
            material: (*material).to_owned(),
            color: None,
            feed: FeedSide::Both,
        })
        .collect()
}

fn two_coupon_request(
    pad: &Path,
    terminal: &Path,
    output: PathBuf,
) -> Result<CadToPlateRequest, Box<dyn std::error::Error>> {
    let mut request = CadToPlateRequest::new(
        vec![
            manifest_part(pad, "OWO-PAD-COUPON-001"),
            manifest_part(terminal, "OWO-V3-COUPON-001"),
        ],
        output,
        H2C_VOLUME_MM,
        h2c()?,
    );
    request.loaded_trays = trays();
    Ok(request)
}

#[test]
fn manifest_parses_both_owo_hardware_shapes() -> TestResult {
    let root = TestTempDir::new("shapes")?;
    let (pad, terminal) = hardware_fixture(root.path())?;

    let pad_parts = McadManifest::load(&pad)?.parts;
    assert_eq!(pad_parts.len(), 2);
    let terminal_parts = McadManifest::load(&terminal)?.parts;
    assert_eq!(
        terminal_parts.first().map(|p| p.envelope_mm),
        Some([54.0, 22.0, 22.0])
    );

    let coupon = manifest_part(&terminal, "OWO-V3-COUPON-001").resolve()?;
    assert!(
        coupon
            .path
            .ends_with("06-dock-test-coupon/OWO-V3-COUPON-001.step")
    );
    assert!(
        coupon
            .stl_fallback
            .as_ref()
            .is_some_and(|p| p.ends_with("06-dock-test-coupon/OWO-V3-COUPON-001.stl"))
    );
    assert_eq!(coupon.envelope_mm, Some([54.0, 22.0, 22.0]));

    let shell = manifest_part(&pad, "OWO-PAD-SHL-001").resolve()?;
    assert!(
        shell
            .stl_fallback
            .as_ref()
            .is_some_and(|p| p.ends_with("OWO-PAD-SHL-001-MJF.stl"))
    );

    let missing = manifest_part(&pad, "OWO-PAD-NOPE-001").resolve();
    assert!(matches!(missing, Err(PlateError::PartNotFound { .. })));
    Ok(())
}

#[test]
fn manifest_relpath_traversal_and_absolute_paths_are_rejected() -> TestResult {
    let root = TestTempDir::new("traversal")?;
    let (pad, _) = hardware_fixture(root.path())?;
    let pad_root = pad.parent().ok_or("pad manifest has no parent")?;
    for bad in [
        "../owo-terminal/pcbway/06-dock-test-coupon/OWO-V3-COUPON-001.step",
        "pcbway/../pcbway/06-dock-test-coupon/OWO-PAD-COUPON-001.step",
        "./pcbway/06-dock-test-coupon/OWO-PAD-COUPON-001.step",
        "",
        "pcbway/06-dock-test-coupon/OWO\u{0}.step",
        "pcbway/06-dock-test-coupon/OWO\n.step",
    ] {
        let result = resolve_confined(pad_root, bad);
        assert!(
            matches!(result, Err(PlateError::UnsafePath { .. })),
            "{bad:?} must be rejected"
        );
    }
    let absolute = pad_root.join("pcbway/06-dock-test-coupon/OWO-PAD-COUPON-001.step");
    let absolute = absolute.to_str().ok_or("non-UTF-8 temp path")?;
    assert!(matches!(
        resolve_confined(pad_root, absolute),
        Err(PlateError::UnsafePath { .. })
    ));

    let evil = root.path().join("evil/mcad-manifest.json");
    write_file(
        &evil,
        &PAD_MANIFEST.replace(
            "pcbway/06-dock-test-coupon/OWO-PAD-COUPON-001.step",
            "../owo-pad/pcbway/06-dock-test-coupon/OWO-PAD-COUPON-001.step",
        ),
    )?;
    let result = manifest_part(&evil, "OWO-PAD-COUPON-001").resolve();
    assert!(matches!(result, Err(PlateError::UnsafePath { .. })));
    Ok(())
}

#[test]
fn symlink_escapes_are_rejected() -> TestResult {
    let root = TestTempDir::new("symlink")?;
    let (pad, _) = hardware_fixture(root.path())?;
    let pad_root = pad.parent().ok_or("pad manifest has no parent")?;
    let outside = root.path().join("outside");
    write_file(&outside.join("secret.step"), "solid secret\n")?;

    symlink(outside.join("secret.step"), pad_root.join("link.step"))?;
    assert!(matches!(
        resolve_confined(pad_root, "link.step"),
        Err(PlateError::UnsafePath { .. })
    ));

    symlink(&outside, pad_root.join("linkdir"))?;
    assert!(matches!(
        resolve_confined(pad_root, "linkdir/secret.step"),
        Err(PlateError::UnsafePath { .. })
    ));

    let direct = CadInput::StepFile(pad_root.join("link.step")).resolve();
    assert!(matches!(direct, Err(PlateError::UnsafePath { .. })));
    Ok(())
}

#[test]
fn direct_cad_files_require_supported_extension() -> TestResult {
    let root = TestTempDir::new("ext")?;
    let step = root.path().join("Part.STP");
    let stl = root.path().join("part.stl");
    let obj = root.path().join("part.obj");
    for path in [&step, &stl, &obj] {
        write_file(path, "solid dummy\n")?;
    }
    let resolved = CadInput::StepFile(step).resolve()?;
    assert_eq!(resolved.part_number, "Part");
    assert_eq!(resolved.envelope_mm, None);
    CadInput::StlFile(stl.clone()).resolve()?;
    assert!(matches!(
        CadInput::StepFile(stl).resolve(),
        Err(PlateError::UnsupportedExtension { .. })
    ));
    assert!(matches!(
        CadInput::StlFile(obj).resolve(),
        Err(PlateError::UnsupportedExtension { .. })
    ));
    Ok(())
}

#[test]
fn build_volume_check_is_axis_wise_and_rejects_garbage() {
    assert!(check_build_volume("ok", [50.0, 20.0, 22.0], H2C_VOLUME_MM).is_ok());
    assert!(check_build_volume("edge", H2C_VOLUME_MM, H2C_VOLUME_MM).is_ok());
    // Fits by area but not along Y: orientation is preserved, so no axis swap is allowed.
    assert!(matches!(
        check_build_volume("tall-y", [10.0, 321.0, 10.0], H2C_VOLUME_MM),
        Err(PlateError::ExceedsBuildVolume { .. })
    ));
    for bad in [
        [f64::NAN, 1.0, 1.0],
        [1.0, -1.0, 1.0],
        [1.0, 1.0, f64::INFINITY],
    ] {
        assert!(check_build_volume("bad", bad, H2C_VOLUME_MM).is_err());
        assert!(check_build_volume("bad", [1.0, 1.0, 1.0], bad).is_err());
    }
}

#[test]
fn oversize_part_fails_before_any_slice() -> TestResult {
    let root = TestTempDir::new("oversize")?;
    let (pad, terminal) = hardware_fixture(root.path())?;
    let mut request = two_coupon_request(&pad, &terminal, root.path().join("plate.gcode.3mf"))?;
    request.build_volume_mm = [53.0, 320.0, 320.0];
    let backend = mock_backend(None);
    let workflow = PlateWorkflow { backend: &backend };

    let result = workflow.run(&request);
    assert!(matches!(
        result,
        Err(PlateError::ExceedsBuildVolume { ref part, .. }) if part == "OWO-V3-COUPON-001"
    ));
    assert!(backend.recorded_requests()?.is_empty());
    Ok(())
}

#[test]
fn machine_preset_volume_bounds_the_fit_and_bad_presets_stop_the_slice() -> TestResult {
    let root = TestTempDir::new("preset-volume")?;
    let (pad, terminal) = hardware_fixture(root.path())?;
    let machine = root.path().join("small.json");
    write_file(
        &machine,
        r#"{"type":"machine","name":"Small","printable_area":["0x0","40x0","40x40","0x40"],"printable_height":"100"}"#,
    )?;
    let mut request = two_coupon_request(&pad, &terminal, root.path().join("plate.gcode.3mf"))?;
    request.settings_files = vec![machine];
    let backend = mock_backend(None);
    let workflow = PlateWorkflow { backend: &backend };
    assert!(matches!(
        workflow.run(&request),
        Err(PlateError::ExceedsBuildVolume { volume_mm, .. }) if volume_mm == [40.0, 40.0, 100.0]
    ));

    let huge = root.path().join("huge.json");
    write_file(
        &huge,
        r#"{"type":"machine","name":"Huge","printable_area":["0x0","9000x0","9000x9000","0x9000"],"printable_height":"9000"}"#,
    )?;
    let mut tall = two_coupon_request(&pad, &terminal, root.path().join("tall.gcode.3mf"))?;
    tall.build_volume_mm = [53.0, 320.0, 320.0];
    tall.settings_files = vec![huge];
    assert!(matches!(
        workflow.run(&tall),
        Err(PlateError::ExceedsBuildVolume { volume_mm, .. }) if volume_mm == [53.0, 320.0, 320.0]
    ));

    let junk = root.path().join("junk.json");
    write_file(&junk, "{}")?;
    request.settings_files = vec![junk];
    assert!(matches!(
        workflow.run(&request),
        Err(PlateError::InvalidPreset { .. })
    ));
    assert!(backend.recorded_requests()?.is_empty());
    Ok(())
}

/// Plain `.3mf` with build objects `body` (id 1) and `lid` (id 2).
fn assembly_3mf(path: &Path) -> TestResult {
    use std::io::Write;
    let model = br#"<?xml version="1.0" encoding="UTF-8"?>
<model unit="millimeter"><resources>
<object id="1" name="body" type="model"/><object id="2" name="lid" type="model"/>
</resources><build><item objectid="1"/><item objectid="2"/></build></model>"#;
    let mut zip = zip::ZipWriter::new(fs::File::create(path)?);
    zip.start_file("3D/3dmodel.model", zip::write::SimpleFileOptions::default())?;
    zip.write_all(model)?;
    zip.finish()?;
    Ok(())
}

#[test]
fn part_filaments_slice_a_private_annotated_copy_and_must_be_used() -> TestResult {
    let root = TestTempDir::new("part-filaments")?;
    let model = root.path().join("assembly.3mf");
    assembly_3mf(&model)?;
    let mut request = CadToPlateRequest::new(
        vec![CadInput::ThreeMfFile(model.clone())],
        root.path().join("plate.gcode.3mf"),
        H2C_VOLUME_MM,
        h2c()?,
    );
    request.loaded_trays = trays();
    request.part_filaments = vec!["body=1".parse()?, "lid=2".parse()?];
    // Real BambuStudio renumbers <object id> on slice while preserving <metadata key="name"/>.
    let mut with_bindings = sliced_manifest();
    with_bindings.model_extruder_bindings = vec![
        ModelExtruderBinding {
            object_id: "4".to_owned(),
            object_name: Some("body".to_owned()),
            part_id: None,
            plate_index: Some(1),
            extruder: 1,
        },
        ModelExtruderBinding {
            object_id: "2".to_owned(),
            object_name: Some("lid".to_owned()),
            part_id: None,
            plate_index: Some(1),
            extruder: 2,
        },
    ];
    let backend = MockSlicerBackend::new(
        probe(),
        ModelInfo {
            input_path: PathBuf::new(),
            raw_output: String::new(),
            bounding_box_mm: Some([20.0, 20.0, 20.0]),
            volume_cm3: None,
            triangle_count: None,
            manifold: None,
        },
        with_bindings,
    );
    let workflow = PlateWorkflow { backend: &backend };
    let plan = workflow.run(&request)?;
    assert_eq!(plan.parts.len(), 1);

    let recorded = backend.recorded_requests()?;
    let staged = recorded
        .first()
        .and_then(|r| r.input_models.first())
        .ok_or("no slice")?;
    assert_ne!(
        staged,
        &fs::canonicalize(&model)?,
        "the original is never sliced"
    );
    assert!(
        !staged.exists(),
        "the staged copy is removed after the slice"
    );

    // Swapped per-object assignments must fail closed even though both filaments 1 & 2 are used.
    request.part_filaments = vec!["body=2".parse()?, "lid=1".parse()?];
    assert!(matches!(
        workflow.run(&request),
        Err(PlateError::PlateLayout { ref detail }) if detail.contains("bound 'body'")
    ));

    // A slicer that drops model_settings bindings entirely must also fail closed.
    let no_bindings_backend = mock_backend(Some([20.0, 20.0, 20.0]));
    request.part_filaments = vec!["body=1".parse()?, "lid=2".parse()?];
    assert!(matches!(
        PlateWorkflow {
            backend: &no_bindings_backend
        }
        .run(&request),
        Err(PlateError::PlateLayout { ref detail }) if detail.contains("extruder binding for 'body'")
    ));

    request.part_filaments = vec!["lid=3".parse()?];
    assert!(matches!(
        workflow.run(&request),
        Err(PlateError::PlateLayout { ref detail }) if detail.contains("filament 3")
    ));
    request.part_filaments = vec!["hinge=1".parse()?];
    assert!(matches!(
        workflow.run(&request),
        Err(PlateError::PartFilament { .. })
    ));
    assert_eq!(
        backend.recorded_requests()?.len(),
        3,
        "unmatched names never slice"
    );
    Ok(())
}

#[test]
fn missing_envelope_fails_closed_and_bbox_is_used_when_known() -> TestResult {
    let root = TestTempDir::new("bbox")?;
    let step = root.path().join("loose.step");
    write_file(&step, "solid dummy\n")?;
    let mut request = CadToPlateRequest::new(
        vec![CadInput::StepFile(step)],
        root.path().join("plate.gcode.3mf"),
        H2C_VOLUME_MM,
        h2c()?,
    );
    request.loaded_trays = trays();

    let unknown = mock_backend(None);
    let result = PlateWorkflow { backend: &unknown }.run(&request);
    assert!(matches!(result, Err(PlateError::MissingEnvelope { .. })));
    assert!(unknown.recorded_requests()?.is_empty());

    let huge = mock_backend(Some([400.0, 10.0, 10.0]));
    let result = PlateWorkflow { backend: &huge }.run(&request);
    assert!(matches!(result, Err(PlateError::ExceedsBuildVolume { .. })));

    let fits = mock_backend(Some([40.0, 10.0, 10.0]));
    let plan = PlateWorkflow { backend: &fits }.run(&request)?;
    assert_eq!(
        plan.parts.first().and_then(|p| p.envelope_mm),
        Some([40.0, 10.0, 10.0])
    );
    Ok(())
}

#[test]
fn two_coupon_plate_slices_once_without_reorienting() -> TestResult {
    let root = TestTempDir::new("two-coupon")?;
    let (pad, terminal) = hardware_fixture(root.path())?;
    let output = root.path().join("gate1.gcode.3mf");
    let backend = mock_backend(None);

    let plan = PlateWorkflow { backend: &backend }.run(&two_coupon_request(
        &pad,
        &terminal,
        output.clone(),
    )?)?;

    let requests = backend.recorded_requests()?;
    assert_eq!(requests.len(), 1);
    let request = requests.first().ok_or("no slice request recorded")?;
    assert_eq!(request.input_models.len(), 2);
    assert!(
        request
            .input_models
            .iter()
            .all(|p| p.extension().is_some_and(|e| e == "step"))
    );
    assert_eq!(request.orient, Some(false));
    assert_eq!(request.arrange, Some(true));
    assert!(request.ensure_on_bed);
    assert_eq!(request.output_path, output);

    assert!(!plan.stl_fallback_used);
    assert_eq!(plan.output_path, output);
    assert_eq!(plan.plate.index, 1);
    assert_eq!(plan.slot_plan.assignments.len(), 2);
    assert_eq!(plan.slot_plan.mapping.ams_mapping, vec![0, 1]);
    assert!(plan.slot_plan.use_ams);

    let json = serde_json::to_value(&plan)?;
    assert!(json["slot_plan"]["use_ams"].is_boolean());
    assert_eq!(json["parts"][0]["part_number"], "OWO-PAD-COUPON-001");
    Ok(())
}

#[test]
fn a_plate_that_spills_or_sits_outside_fails_closed() -> TestResult {
    let root = TestTempDir::new("plate")?;
    let (pad, terminal) = hardware_fixture(root.path())?;
    let request = two_coupon_request(&pad, &terminal, root.path().join("p.gcode.3mf"))?;

    let mut two_plates = sliced_manifest();
    let mut second = two_plates.plates.first().cloned().ok_or("no plate")?;
    second.index = 2;
    two_plates.plates.push(second);
    let spilled = MockSlicerBackend::new(probe(), ModelInfo::default(), two_plates);
    let result = PlateWorkflow { backend: &spilled }.run(&request);
    assert!(matches!(result, Err(PlateError::PlateLayout { .. })));

    for reported in [Some(true), None] {
        let mut outside = sliced_manifest();
        if let Some(plate) = outside.plates.first_mut() {
            plate.outside = reported;
        }
        let outside = MockSlicerBackend::new(probe(), ModelInfo::default(), outside);
        // Stands in for the file the real backend places before the plate is checked.
        fs::write(&request.output_path, b"sliced")?;
        let result = PlateWorkflow { backend: &outside }.run(&request);
        assert!(
            matches!(result, Err(PlateError::PlateLayout { .. })),
            "{reported:?}"
        );
        assert!(!request.output_path.exists(), "rejected slice removed");
    }
    Ok(())
}

#[test]
fn build_volume_is_known_per_model_and_unknown_fails_closed() {
    assert_eq!(build_volume_mm(&PrinterModel::H2C), Some(H2C_VOLUME_MM));
    assert_eq!(
        build_volume_mm(&PrinterModel::A1Mini),
        Some([180.0, 180.0, 180.0])
    );
    assert_eq!(
        build_volume_mm(&PrinterModel::Unknown("x".to_owned())),
        None
    );
}

#[test]
fn empty_plate_request_is_rejected() -> TestResult {
    let root = TestTempDir::new("empty")?;
    let mut request = CadToPlateRequest::new(
        Vec::new(),
        root.path().join("p.gcode.3mf"),
        H2C_VOLUME_MM,
        h2c()?,
    );
    request.loaded_trays = trays();
    let backend = mock_backend(None);
    let result = PlateWorkflow { backend: &backend }.run(&request);
    assert!(matches!(result, Err(PlateError::NoInputs)));
    Ok(())
}

/// Backend that refuses STEP imports, standing in for a slicer build without OCCT support.
struct NoStepBackend(MockSlicerBackend);

impl SlicerBackend for NoStepBackend {
    fn probe(&self) -> Result<SlicerProbe, SlicerError> {
        self.0.probe()
    }

    fn inspect_model(&self, model_path: &Path) -> Result<ModelInfo, SlicerError> {
        self.0.inspect_model(model_path)
    }

    fn slice(&self, request: &SliceRequest) -> Result<SliceOutput, SlicerError> {
        let output = self.0.slice(request)?;
        if request
            .input_models
            .iter()
            .any(|p| p.extension().is_some_and(|e| e == "step"))
        {
            return Err(SlicerError::ProcessFailed {
                exit_code: Some(1),
                signal: None,
                stderr_tail: "STEP import failed".to_owned(),
            });
        }
        Ok(output)
    }
}

/// Backend whose every slice fails.
struct NoSliceBackend(MockSlicerBackend);

impl SlicerBackend for NoSliceBackend {
    fn probe(&self) -> Result<SlicerProbe, SlicerError> {
        self.0.probe()
    }

    fn inspect_model(&self, model_path: &Path) -> Result<ModelInfo, SlicerError> {
        self.0.inspect_model(model_path)
    }

    fn slice(&self, _request: &SliceRequest) -> Result<SliceOutput, SlicerError> {
        Err(SlicerError::ProcessFailed {
            exit_code: Some(1),
            signal: None,
            stderr_tail: "slicer crashed".to_owned(),
        })
    }
}

#[test]
fn stl_fallback_is_opt_in_and_keeps_orientation_flags() -> TestResult {
    let root = TestTempDir::new("fallback")?;
    let (pad, terminal) = hardware_fixture(root.path())?;
    let mut request = two_coupon_request(&pad, &terminal, root.path().join("p.gcode.3mf"))?;
    request.auto_orient = true;

    let strict = NoStepBackend(mock_backend(None));
    let result = PlateWorkflow { backend: &strict }.run(&request);
    assert!(matches!(result, Err(PlateError::Slicer(_))));
    assert_eq!(strict.0.recorded_requests()?.len(), 1);

    request.allow_stl_fallback = true;
    let neither = NoSliceBackend(mock_backend(None));
    let result = PlateWorkflow { backend: &neither }.run(&request);
    assert!(matches!(result, Err(PlateError::StlFallbackFailed { .. })));
    request.allow_stl_fallback = false;

    request.allow_stl_fallback = true;
    let lenient = NoStepBackend(mock_backend(None));
    let plan = PlateWorkflow { backend: &lenient }.run(&request)?;
    let requests = lenient.0.recorded_requests()?;
    assert_eq!(requests.len(), 2);
    let retry = requests.get(1).ok_or("no retry recorded")?;
    assert_eq!(retry.orient, Some(true));
    assert!(
        retry
            .input_models
            .iter()
            .all(|p| p.extension().is_some_and(|e| e == "stl"))
    );
    assert!(plan.stl_fallback_used);
    assert_eq!(plan.parts.len(), 2);
    Ok(())
}
