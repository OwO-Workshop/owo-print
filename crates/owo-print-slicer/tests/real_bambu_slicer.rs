// SPDX-License-Identifier: Apache-2.0

//! Real BambuStudio CLI integration tests (skipped cleanly when BambuStudio is not installed)
//! plus a synthetic `.app` bundle test for `inherits`/`include` preset flattening that runs on CI.

use std::fs::{self, DirBuilder};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use owo_print_slicer::{
    BedType, CadInput, CadToPlateRequest, CliSlicerBackend, FeedSide, FlowClass, HotendSlot,
    LoadedTray, NozzleMaterial, PlateWorkflow, PrinterToolheadTopology, SliceRequest,
    SlicerBackend, SlicerKind, TraySource, check_presets, discover_slicer,
};
use zip::write::SimpleFileOptions;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Owned `0700` test workspace under `CARGO_TARGET_TMPDIR`, removed on drop.
struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        let base = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = base.join(format!(
            "owo-real-slicer-{label}-{}-{seq}",
            std::process::id()
        ));
        DirBuilder::new().mode(0o700).create(&dir)?;
        Ok(Self {
            path: fs::canonicalize(&dir)?,
        })
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Env var that turns missing live BambuStudio binaries or bundled profiles into a hard error.
const LIVE_SLICER_ENV: &str = "OWO_PRINT_LIVE_SLICER";

/// Returns true when the caller explicitly requested fail-closed live slicer verification.
fn require_live_slicer() -> bool {
    std::env::var(LIVE_SLICER_ENV).as_deref() == Ok("1")
}

/// Applies the fail-closed `OWO_PRINT_LIVE_SLICER=1` policy to a slicer discovery result.
fn resolve_live_slicer_result<T, E: std::fmt::Display>(
    require_live: bool,
    discovered: Result<T, E>,
) -> Result<Option<T>, Box<dyn std::error::Error>> {
    match discovered {
        Ok(val) => Ok(Some(val)),
        Err(err) if require_live => Err(format!(
            "{LIVE_SLICER_ENV}=1 requires BambuStudio CLI, but discovery failed: {err}"
        )
        .into()),
        Err(_) => Ok(None),
    }
}

/// Discovers an installed real BambuStudio binary.
///
/// When `OWO_PRINT_LIVE_SLICER=1` is set, missing binaries fail closed with an error
/// instead of silently skipping. When unset, hosts without BambuStudio skip cleanly.
fn real_bambu_backend(
    staging: &Path,
) -> Result<Option<CliSlicerBackend>, Box<dyn std::error::Error>> {
    let discovered = discover_slicer(SlicerKind::BambuStudio, None)
        .map(|binary| CliSlicerBackend::new(binary).with_staging_root(staging.to_path_buf()));
    resolve_live_slicer_result(require_live_slicer(), discovered)
}

#[test]
fn live_slicer_gate_fails_closed_when_required_and_skips_otherwise() -> TestResult {
    let skipped = resolve_live_slicer_result::<(), _>(false, Err("not installed"))?;
    assert!(skipped.is_none());

    let err = resolve_live_slicer_result::<(), _>(true, Err("not installed"))
        .err()
        .ok_or("expected fail-closed error when OWO_PRINT_LIVE_SLICER=1")?;
    assert!(err.to_string().contains(LIVE_SLICER_ENV));
    Ok(())
}

fn repo_h2c_bundle() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles/h2c")
}

/// Writes a 20x20x20 mm ASCII STL cube.
fn write_cube_stl(path: &Path) -> TestResult {
    let verts = [
        (0, 0, 0),
        (20, 0, 0),
        (20, 20, 0),
        (0, 20, 0),
        (0, 0, 20),
        (20, 0, 20),
        (20, 20, 20),
        (0, 20, 20),
    ];
    let tris = [
        (0, 2, 1),
        (0, 3, 2),
        (4, 5, 6),
        (4, 6, 7),
        (0, 1, 5),
        (0, 5, 4),
        (2, 3, 7),
        (2, 7, 6),
        (0, 4, 7),
        (0, 7, 3),
        (1, 2, 6),
        (1, 6, 5),
    ];
    let mut stl = String::from("solid cube\n");
    for (a, b, c) in tris {
        stl.push_str("  facet normal 0 0 0\n    outer loop\n");
        for idx in [a, b, c] {
            let (x, y, z) = verts[idx];
            stl.push_str(&format!("      vertex {x} {y} {z}\n"));
        }
        stl.push_str("    endloop\n  endfacet\n");
    }
    stl.push_str("endsolid cube\n");
    fs::write(path, stl)?;
    Ok(())
}

/// Writes a plain non-Bambu `.3mf` with two 20 mm cube build objects (`body_left`, `body_right`).
fn write_two_cube_3mf(path: &Path) -> TestResult {
    let mesh = |dx: i32| -> String {
        let verts = [
            (dx, 0, 0),
            (dx + 20, 0, 0),
            (dx + 20, 20, 0),
            (dx, 20, 0),
            (dx, 0, 20),
            (dx + 20, 0, 20),
            (dx + 20, 20, 20),
            (dx, 20, 20),
        ];
        let tris = [
            (0, 2, 1),
            (0, 3, 2),
            (4, 5, 6),
            (4, 6, 7),
            (0, 1, 5),
            (0, 5, 4),
            (2, 3, 7),
            (2, 7, 6),
            (0, 4, 7),
            (0, 7, 3),
            (1, 2, 6),
            (1, 6, 5),
        ];
        let mut out = String::from("        <mesh>\n          <vertices>\n");
        for (x, y, z) in verts {
            out.push_str(&format!(
                "            <vertex x=\"{x}\" y=\"{y}\" z=\"{z}\"/>\n"
            ));
        }
        out.push_str("          </vertices>\n          <triangles>\n");
        for (a, b, c) in tris {
            out.push_str(&format!(
                "            <triangle v1=\"{a}\" v2=\"{b}\" v3=\"{c}\"/>\n"
            ));
        }
        out.push_str("          </triangles>\n        </mesh>");
        out
    };
    let model_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<model unit="millimeter" xml:lang="en-US" xmlns="http://schemas.microsoft.com/3dmanufacturing/core/2015/02">
  <resources>
    <object id="1" name="body_left" type="model">
{}
    </object>
    <object id="2" name="body_right" type="model">
{}
    </object>
  </resources>
  <build>
    <item objectid="1"/>
    <item objectid="2"/>
  </build>
</model>
"#,
        mesh(0),
        mesh(30),
    );
    let content_types = r#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="model" ContentType="application/vnd.ms-package.3dmanufacturing-3dmodel+xml"/>
</Types>
"#;
    let rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Target="/3D/3dmodel.model" Id="rel0" Type="http://schemas.microsoft.com/3dmanufacturing/2015/02/3dmodel"/>
</Relationships>
"#;
    let mut zip = zip::ZipWriter::new(fs::File::create(path)?);
    let opts = SimpleFileOptions::default();
    zip.start_file("[Content_Types].xml", opts)?;
    zip.write_all(content_types.as_bytes())?;
    zip.start_file("_rels/.rels", opts)?;
    zip.write_all(rels.as_bytes())?;
    zip.start_file("3D/3dmodel.model", opts)?;
    zip.write_all(model_xml.as_bytes())?;
    zip.finish()?;
    Ok(())
}

#[test]
fn synthetic_bundle_flattens_inherits_and_includes_and_strips_post_process() -> TestResult {
    let dir = TestTempDir::new("synth-bundle")?;
    let macos_dir = dir.path.join("FakeSlicer.app/Contents/MacOS");
    let bbl_filament = dir
        .path
        .join("FakeSlicer.app/Contents/Resources/profiles/BBL/filament");
    fs::create_dir_all(&macos_dir)?;
    fs::create_dir_all(&bbl_filament)?;

    // Bundled parent chain + include template + a post_process key that must be stripped.
    fs::write(
        bbl_filament.join("base_pla.json"),
        r#"{"type":"filament","name":"base_pla","filament_type":["PLA"],"nozzle_temperature":["220"],"post_process":["/bin/sh"]}"#,
    )?;
    fs::write(
        bbl_filament.join("tpl_dual.json"),
        r#"{"type":"filament","name":"tpl_dual","filament_flow_ratio":["0.99"]}"#,
    )?;
    fs::write(
        bbl_filament.join("child_pla.json"),
        r#"{"type":"filament","name":"child_pla","inherits":"base_pla","include":["tpl_dual"],"nozzle_temperature":["225"]}"#,
    )?;

    // Fake slicer binary that copies the resolved filament JSON to dump_path and creates an empty .3mf.
    let dump_path = dir.path.join("captured-filament.json");
    let fake_bin = macos_dir.join("FakeSlicer");
    let script = format!(
        r#"#!/bin/sh
set -eu
out_dir=""
export_name=""
fil=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --outputdir) out_dir="$2"; shift 2 ;;
    --export-3mf) export_name="$2"; shift 2 ;;
    --load-filaments) fil="$2"; shift 2 ;;
    *) shift ;;
  esac
done
cp "$fil" "{}"
/usr/bin/python3 -c '
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as zf:
    zf.writestr("Metadata/slice_info.config", "<config><plate><metadata key=\"index\" value=\"1\"/><metadata key=\"outside\" value=\"false\"/></plate></config>")
' "$out_dir/$export_name"
"#,
        dump_path.display()
    );
    fs::write(&fake_bin, script)?;
    fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755))?;

    let user_fil = dir.path.join("user-pla.json");
    fs::write(
        &user_fil,
        r#"{"type":"filament","name":"User PLA","inherits":"child_pla","filament_flow_ratio":["1.01"]}"#,
    )?;
    let cube = dir.path.join("cube.stl");
    write_cube_stl(&cube)?;

    let checked = check_presets(&[], std::slice::from_ref(&user_fil), Some(&dir.path))?;
    let backend = CliSlicerBackend::discover(SlicerKind::BambuStudio, Some(&fake_bin))?
        .with_staging_root(dir.path.clone());
    let mut req = SliceRequest::new(vec![cube], dir.path.join("out.gcode.3mf"));
    req.filament_files = checked.filament_files.clone();
    let _ = backend.slice(&req)?;

    let captured: serde_json::Value = serde_json::from_slice(&fs::read(&dump_path)?)?;
    assert_eq!(captured["filament_type"][0], "PLA");
    assert_eq!(captured["nozzle_temperature"][0], "225");
    assert_eq!(captured["filament_flow_ratio"][0], "1.01");
    assert_eq!(captured["filament_colour"][0], "#FFFFFF");
    assert!(captured.get("post_process").is_none());
    assert!(captured.get("include").is_none());
    Ok(())
}

#[test]
fn real_bambu_slices_all_bundled_h2c_presets() -> TestResult {
    let dir = TestTempDir::new("h2c-bundled")?;
    let Some(backend) = real_bambu_backend(&dir.path)? else {
        return Ok(());
    };
    let data_dir = dir.path.join("bs-data");
    DirBuilder::new().mode(0o700).create(&data_dir)?;

    let cube = dir.path.join("cube.stl");
    write_cube_stl(&cube)?;
    let bundle = repo_h2c_bundle();
    let machine = bundle.join("machine/owo-h2c-0.4.json");
    let pla = bundle.join("filament/owo-pla-h2c.json");

    for (proc_file, min_layers) in [
        ("owo-0.20mm-standard-h2c.json", 95),
        ("owo-0.20mm-structural-h2c.json", 95),
        ("owo-0.24mm-draft-h2c.json", 75),
    ] {
        let process = bundle.join("process").join(proc_file);
        let checked = check_presets(
            &[machine.clone(), process],
            std::slice::from_ref(&pla),
            Some(&dir.path),
        )?;
        assert_eq!(checked.build_volume_mm, Some([300.0, 320.0, 320.0]));

        let out_path = dir.path.join(format!("{proc_file}.gcode.3mf"));
        let mut req = SliceRequest::new(vec![cube.clone()], out_path);
        req.data_dir = Some(data_dir.clone());
        req.settings_files = checked.settings_files.clone();
        req.filament_files = checked.filament_files.clone();
        req.orient = Some(false);
        req.arrange = Some(true);
        req.ensure_on_bed = true;

        let sliced = backend.slice(&req)?;
        let [plate] = sliced.manifest.plates.as_slice() else {
            return Err(format!("expected 1 plate for {proc_file}").into());
        };
        assert_eq!(plate.outside, Some(false), "{proc_file}");
        assert!(plate.gcode_md5_verified, "{proc_file}");
        assert!(
            plate.weight_grams.unwrap_or(0.0) > 2.0,
            "{proc_file} weight={:?}",
            plate.weight_grams
        );
        assert!(
            plate.layer_count.unwrap_or(0) >= min_layers,
            "{proc_file} layers={:?}",
            plate.layer_count
        );
        // Confirms `inherits` resolved Bambu PLA Basic (220 C) rather than 200 C fallback.
        let temps = sliced
            .manifest
            .project_settings
            .as_ref()
            .map(|ps| ps.nozzle_temperatures_c.clone())
            .unwrap_or_default();
        assert!(
            temps.iter().any(|t| (*t - 220.0).abs() < 1.0),
            "{proc_file} expected 220C PLA temp, got {temps:?}"
        );
    }
    Ok(())
}

#[test]
fn real_bambu_slices_official_bundled_h2c_presets() -> TestResult {
    let dir = TestTempDir::new("h2c-official")?;
    let Some(backend) = real_bambu_backend(&dir.path)? else {
        return Ok(());
    };
    let Some(bbl) = backend
        .binary()
        .path
        .parent()
        .and_then(Path::parent)
        .map(|p| p.join("Resources/profiles/BBL"))
    else {
        return Ok(());
    };
    let machine = bbl.join("machine/Bambu Lab H2C 0.4 nozzle.json");
    let process = bbl.join("process/0.20mm Standard @BBL H2C.json");
    let filament = bbl.join("filament/Bambu PLA Basic @BBL H2C.json");
    if !machine.is_file() || !process.is_file() || !filament.is_file() {
        if require_live_slicer() {
            return Err(format!(
                "{LIVE_SLICER_ENV}=1 requires official BBL H2C profiles under {}",
                bbl.display()
            )
            .into());
        }
        return Ok(());
    }

    let data_dir = dir.path.join("bs-data");
    DirBuilder::new().mode(0o700).create(&data_dir)?;
    let cube = dir.path.join("cube.stl");
    write_cube_stl(&cube)?;

    let checked = check_presets(&[machine, process], &[filament], Some(&dir.path))?;
    let mut req = SliceRequest::new(vec![cube], dir.path.join("official.gcode.3mf"));
    req.data_dir = Some(data_dir);
    req.settings_files = checked.settings_files.clone();
    req.filament_files = checked.filament_files.clone();
    req.orient = Some(false);
    req.arrange = Some(true);
    req.ensure_on_bed = true;

    let sliced = backend.slice(&req)?;
    let [plate] = sliced.manifest.plates.as_slice() else {
        return Err("expected 1 plate for official H2C presets".into());
    };
    assert_eq!(plate.outside, Some(false));
    assert!(plate.gcode_md5_verified);
    assert!(plate.weight_grams.unwrap_or(0.0) > 2.0);
    Ok(())
}

#[test]
fn real_bambu_preserves_per_object_extruders_in_cad_to_plate() -> TestResult {
    let dir = TestTempDir::new("per-object")?;
    let Some(backend) = real_bambu_backend(&dir.path)? else {
        return Ok(());
    };
    let data_dir = dir.path.join("bs-data");
    DirBuilder::new().mode(0o700).create(&data_dir)?;

    let two_cubes = dir.path.join("two_cubes.3mf");
    write_two_cube_3mf(&two_cubes)?;

    let bundle = repo_h2c_bundle();
    let machine = bundle.join("machine/owo-h2c-0.4.json");
    // Prime tower disabled so CLI auto-arrange stays inside dual-extruder H2C bounds.
    let process = dir.path.join("process-no-tower.json");
    fs::write(
        &process,
        r#"{
  "type": "process",
  "name": "OwO 0.20mm Standard No Tower @H2C",
  "inherits": "0.20mm Standard @BBL H2C",
  "from": "User",
  "instantiation": "true",
  "compatible_printers": ["Bambu Lab H2C 0.4 nozzle"],
  "enable_prime_tower": "0",
  "print_settings_id": "OwO 0.20mm Standard No Tower @H2C"
}"#,
    )?;
    let pla = bundle.join("filament/owo-pla-h2c.json");
    let support_pla = bundle.join("filament/owo-support-pla-h2c.json");

    // Wrap the real backend so `PlateWorkflow` injects `--datadir` and Textured PEI Plate.
    struct RealBambuWithDataDir {
        inner: CliSlicerBackend,
        data_dir: PathBuf,
    }
    impl SlicerBackend for RealBambuWithDataDir {
        fn probe(&self) -> Result<owo_print_slicer::SlicerProbe, owo_print_slicer::SlicerError> {
            self.inner.probe()
        }
        fn inspect_model(
            &self,
            model_path: &Path,
        ) -> Result<owo_print_slicer::ModelInfo, owo_print_slicer::SlicerError> {
            self.inner.inspect_model(model_path)
        }
        fn slice(
            &self,
            request: &SliceRequest,
        ) -> Result<owo_print_slicer::SliceOutput, owo_print_slicer::SlicerError> {
            let mut req = request.clone();
            req.data_dir = Some(self.data_dir.clone());
            req.bed_type = Some(BedType::TexturedPeiPlate);
            self.inner.slice(&req)
        }
        fn staging_root(&self) -> Option<&Path> {
            self.inner.staging_root()
        }
    }

    let slot = |index| HotendSlot {
        index,
        diameter_mm: 0.4,
        flow: FlowClass::Standard,
        material: NozzleMaterial::HardenedSteel,
        max_temp_c: 350,
    };
    let topology = PrinterToolheadTopology::h2c(slot(0), (1..=6).map(slot).collect())?;
    let mut request = CadToPlateRequest::new(
        vec![CadInput::ThreeMfFile(two_cubes)],
        dir.path.join("two_cubes.gcode.3mf"),
        [300.0, 320.0, 320.0],
        topology,
    );
    request.settings_files = vec![machine, process];
    request.filament_files = vec![pla, support_pla];
    request.part_filaments = vec!["body_left=1".parse()?, "body_right=2".parse()?];
    request.loaded_trays = vec![
        LoadedTray {
            source: TraySource::Ams {
                ams_id: 0,
                slot_id: 0,
            },
            material: "PLA".to_owned(),
            color: Some("#00AE42".to_owned()),
            feed: FeedSide::Both,
        },
        LoadedTray {
            source: TraySource::Ams {
                ams_id: 0,
                slot_id: 1,
            },
            material: "PLA-S".to_owned(),
            color: Some("#FFFFFF".to_owned()),
            feed: FeedSide::Both,
        },
    ];

    let wrapped = RealBambuWithDataDir {
        inner: backend,
        data_dir,
    };
    let workflow = PlateWorkflow { backend: &wrapped };
    let plan = workflow.run(&request)?;
    assert_eq!(plan.plate.outside, Some(false));
    assert!(plan.plate.gcode_md5_verified);
    assert_eq!(plan.plate.filaments.len(), 2);
    assert_eq!(plan.slot_plan.assignments.len(), 2);
    Ok(())
}
