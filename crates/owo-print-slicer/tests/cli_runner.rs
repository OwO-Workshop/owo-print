// SPDX-License-Identifier: Apache-2.0

//! TDD integration tests for slicer binary discovery, `ArgvBuilder`, and `CliSlicerBackend`.

use std::ffi::OsStr;
use std::fs::{self, DirBuilder, Permissions};
use std::io::{Cursor, Write};
use std::num::NonZeroU32;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use md5::{Digest, Md5};
use owo_print_slicer::{
    ArgvBuilder, BatchAction, BedType, CliSlicerBackend, DEFAULT_SLICE_TIMEOUT_SECS, PNG_SIGNATURE,
    SlicePlateTarget, SliceRequest, SlicerBackend, SlicerBinary, SlicerError, SlicerKind,
    discover_slicer_with, validate_slicer_executable,
};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// Lets a test return any error with `?`.
type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Per-process counter that keeps each `TestTempDir` name unique when tests run in parallel.
static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Owned `0700` test workspace inside the platform temp dir, removed with its contents on drop.
struct TestTempDir {
    /// Canonical path, so it matches the canonical paths the slicer backend reports and checks.
    path: PathBuf,
}

impl TestTempDir {
    /// Creates `owo-slicer-test-<label>-<pid>-<seq>` as `0700` under the temp dir.
    ///
    /// Fails if the directory already exists or can't be created or canonicalized.
    fn new(label: &str) -> Result<Self, std::io::Error> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = base.join(format!("owo-slicer-test-{label}-{pid}-{seq}"));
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
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Writes `body` to `path` as a `0700` script, creating its parent as `0700` too.
///
/// The `0700` parent matters: `validate_slicer_executable` rejects a binary under a
/// world-writable directory. Fails on any filesystem error.
fn write_executable_script(path: &Path, body: &str) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, Permissions::from_mode(0o700))?;
    }
    fs::write(path, body)?;
    fs::set_permissions(path, Permissions::from_mode(0o700))?;
    Ok(())
}

/// Builds a minimal sliced `.gcode.3mf` that `inspect_3mf` accepts: one plate whose `slice_info`
/// reports 420 s and 12.5 g of PLA, G-code with 42 layers, a matching `.md5`, and a 64x64 PNG
/// thumbnail header.
///
/// Fails only if the zip writer does.
fn build_valid_3mf_bytes() -> Result<Vec<u8>, zip::result::ZipError> {
    let slice_info = r##"<?xml version="1.0" encoding="UTF-8"?>
<config>
  <header>
    <header_item key="X-BBL-Client-Type" value="OrcaSlicer"/>
    <header_item key="X-BBL-Client-Version" value="2.3.1"/>
  </header>
  <plate>
    <metadata key="index" value="1"/>
    <metadata key="prediction" value="420"/>
    <metadata key="weight" value="12.5"/>
    <object identify_id="1" name="part.step" skipped="false"/>
    <filament id="1" type="PLA" color="#FFFFFF" used_g="12.5" used_m="4.1"/>
  </plate>
</config>"##;
    let gcode = b"; total layer number: 42\nG28\n";
    let digest = Md5::digest(gcode);
    let mut md5_str = String::with_capacity(32);
    for b in digest {
        md5_str.push_str(&format!("{b:02x}"));
    }
    let mut png = Vec::with_capacity(33);
    png.extend_from_slice(&PNG_SIGNATURE);
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&64u32.to_be_bytes());
    png.extend_from_slice(&64u32.to_be_bytes());
    png.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        writer.start_file("Metadata/slice_info.config", opts)?;
        writer.write_all(slice_info.as_bytes())?;
        writer.start_file("Metadata/plate_1.gcode", opts)?;
        writer.write_all(gcode)?;
        writer.start_file("Metadata/plate_1.gcode.md5", opts)?;
        writer.write_all(md5_str.as_bytes())?;
        writer.start_file("Metadata/plate_1.png", opts)?;
        writer.write_all(&png)?;
        writer.finish()?;
    }
    Ok(cursor.into_inner())
}

#[test]
fn discover_slicer_respects_priority_and_rejects_malformed_paths() -> TestResult {
    let root = TestTempDir::new("discover")?;
    let sys_apps = root.path().join("Applications");
    let user_apps = root.path().join("UserApplications");
    let orca = sys_apps.join("OrcaSlicer.app/Contents/MacOS/OrcaSlicer");
    let bambu = sys_apps.join("BambuStudio.app/Contents/MacOS/BambuStudio");
    let override_bin = root.path().join("custom/OrcaSlicer");

    write_executable_script(&orca, "#!/bin/sh\necho OrcaSlicer 2.3.1\n")?;
    write_executable_script(&bambu, "#!/bin/sh\necho BambuStudio 1.10.0\n")?;
    write_executable_script(&override_bin, "#!/bin/sh\necho OrcaSlicer 2.4.0\n")?;

    let resolved_auto =
        discover_slicer_with(SlicerKind::Auto, None, None, &sys_apps, Some(&user_apps))?;
    assert_eq!(resolved_auto.kind, SlicerKind::OrcaSlicer);
    assert_eq!(resolved_auto.path, fs::canonicalize(&orca)?);

    let resolved_bambu = discover_slicer_with(
        SlicerKind::BambuStudio,
        None,
        None,
        &sys_apps,
        Some(&user_apps),
    )?;
    assert_eq!(resolved_bambu.kind, SlicerKind::BambuStudio);
    assert_eq!(resolved_bambu.path, fs::canonicalize(&bambu)?);

    let resolved_env = discover_slicer_with(
        SlicerKind::Auto,
        None,
        Some(override_bin.as_os_str()),
        &sys_apps,
        Some(&user_apps),
    )?;
    assert_eq!(resolved_env.path, fs::canonicalize(&override_bin)?);

    let non_exec = root.path().join("custom/not-exec");
    fs::write(&non_exec, "not executable")?;
    fs::set_permissions(&non_exec, Permissions::from_mode(0o600))?;
    let err = validate_slicer_executable(&non_exec)
        .err()
        .ok_or("expected non-exec failure")?;
    assert!(matches!(err, SlicerError::InvalidPath { .. }));

    let ww_dir = root.path().join("world_writable");
    fs::create_dir(&ww_dir)?;
    let ww_bin = ww_dir.join("slicer");
    fs::write(&ww_bin, "#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&ww_bin, Permissions::from_mode(0o700))?;
    fs::set_permissions(&ww_dir, Permissions::from_mode(0o777))?;
    let ww_err = validate_slicer_executable(&ww_bin)
        .err()
        .ok_or("expected world-writable parent rejection")?;
    fs::set_permissions(&ww_dir, Permissions::from_mode(0o700))?;
    assert!(matches!(ww_err, SlicerError::InvalidPath { .. }));

    let bad_env = discover_slicer_with(
        SlicerKind::Auto,
        None,
        Some(OsStr::new("/bin/sh\nwhoami")),
        &sys_apps,
        Some(&user_apps),
    )
    .err()
    .ok_or("expected bad env override failure")?;
    assert!(matches!(bad_env, SlicerError::InvalidPath { .. }));

    Ok(())
}

#[test]
fn argv_builder_constructs_exact_args_and_rejects_semicolons_and_flag_injection() -> TestResult {
    let plate_2 = NonZeroU32::new(2).ok_or("non-zero plate")?;
    let argv = ArgvBuilder::new(BatchAction::SliceAndExport {
        plate_target: SlicePlateTarget::Plate(plate_2),
        export_filename: "benchy.gcode.3mf".to_owned(),
    })
    .data_dir(PathBuf::from("profiles/data"))
    .load_settings(vec![
        PathBuf::from("profiles/machine.json"),
        PathBuf::from("profiles/process.json"),
    ])
    .load_filaments(vec![PathBuf::from("profiles/pla.json")])
    .load_filament_ids(vec!["GFL99".to_owned(), "GFG00".to_owned()])
    .curr_bed_type(BedType::TexturedPeiPlate)
    .orient(false)
    .arrange(true)
    .ensure_on_bed(true)
    .allow_newer_file(true)
    .output_dir(PathBuf::from("staging"))
    .input_models(vec![PathBuf::from("-flag.step")])
    .build()?;

    let strs: Vec<String> = argv
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        strs,
        vec![
            "--datadir",
            "profiles/data",
            "--load-settings",
            "profiles/machine.json;profiles/process.json",
            "--load-filaments",
            "profiles/pla.json",
            "--load-filament-ids",
            "GFL99,GFG00",
            "--curr-bed-type",
            "Textured PEI Plate",
            "--orient",
            "0",
            "--arrange",
            "1",
            "--ensure-on-bed",
            "--allow-newer-file",
            "--slice",
            "2",
            "--outputdir",
            "staging",
            "--export-3mf",
            "benchy.gcode.3mf",
            "--",
            "-flag.step",
        ]
    );

    let semi_err = ArgvBuilder::new(BatchAction::SliceAndExport {
        plate_target: SlicePlateTarget::All,
        export_filename: "out.gcode.3mf".to_owned(),
    })
    .output_dir(PathBuf::from("staging"))
    .load_settings(vec![PathBuf::from("bad;path.json")])
    .input_models(vec![PathBuf::from("part.stl")])
    .build()
    .err()
    .ok_or("expected semicolon rejection")?;
    assert!(matches!(semi_err, SlicerError::InvalidArgument { .. }));

    let export_err = ArgvBuilder::new(BatchAction::SliceAndExport {
        plate_target: SlicePlateTarget::All,
        export_filename: "../escape.3mf".to_owned(),
    })
    .output_dir(PathBuf::from("staging"))
    .input_models(vec![PathBuf::from("part.stl")])
    .build()
    .err()
    .ok_or("expected export filename rejection")?;
    assert!(matches!(export_err, SlicerError::InvalidArgument { .. }));

    Ok(())
}

#[test]
fn cli_runner_end_to_end_argv_clean_env_and_slice_inspect_roundtrip() -> TestResult {
    let root = TestTempDir::new("e2e")?;
    let fixture_3mf = root.path().join("fixture.gcode.3mf");
    fs::write(&fixture_3mf, build_valid_3mf_bytes()?)?;

    let argv_log = root.path().join("argv.log");
    let env_log = root.path().join("env.log");
    let model = root.path().join("-flag.step");
    fs::write(&model, "ISO-10303-21;\nEND-ISO-10303-21;\n")?;
    let output_path = root.path().join("result.gcode.3mf");
    let staging_root = root.path().join("staging_root");
    DirBuilder::new().mode(0o700).create(&staging_root)?;

    let mock_bin = root.path().join("bin/OrcaSlicer");
    let script = format!(
        r#"#!/bin/sh
set -eu
for arg in "$@"; do
  printf '%s\n' "$arg" >> "{argv_log}"
done
/usr/bin/env > "{env_log}"
if [ "${{1:-}}" = "--version" ] || [ "${{1:-}}" = "--help" ]; then
  echo "OrcaSlicer 2.3.1"
  exit 0
fi
if [ "${{1:-}}" = "--info" ]; then
  echo "size_x = 40.0"
  echo "size_y = 20.0"
  echo "size_z = 10.0"
  echo "volume = 8.0"
  echo "number_of_facets = 120"
  echo "manifold = yes"
  exit 0
fi
outdir=""
export_name=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --outputdir) outdir="$2"; shift 2 ;;
    --export-3mf) export_name="$2"; shift 2 ;;
    --) break ;;
    *) shift ;;
  esac
done
/bin/cp "{fixture}" "$outdir/$export_name"
exit 0
"#,
        argv_log = argv_log.display(),
        env_log = env_log.display(),
        fixture = fixture_3mf.display(),
    );
    write_executable_script(&mock_bin, &script)?;

    let backend = CliSlicerBackend::new(SlicerBinary {
        kind: SlicerKind::OrcaSlicer,
        path: fs::canonicalize(&mock_bin)?,
    })
    // macOS assesses a freshly written script at first exec; under load that alone outlasts 15 s.
    .with_probe_timeout(Duration::from_secs(DEFAULT_SLICE_TIMEOUT_SECS))
    .with_staging_root(staging_root.clone());
    assert_eq!(backend.staging_root(), Some(staging_root.as_path()));

    let probe = backend.probe()?;
    assert_eq!(probe.kind, SlicerKind::OrcaSlicer);
    assert!(probe.version.contains("2.3.1"));

    let info = backend.inspect_model(&model)?;
    assert_eq!(info.bounding_box_mm, Some([40.0, 20.0, 10.0]));
    assert_eq!(info.volume_cm3, Some(8.0));
    assert_eq!(info.triangle_count, Some(120));
    assert_eq!(info.manifold, Some(true));

    fs::write(&argv_log, "")?;
    fs::write(&env_log, "")?;

    let mut req = SliceRequest::new(vec![model.clone()], output_path.clone());
    req.bed_type = Some(BedType::TexturedPeiPlate);
    req.ensure_on_bed = true;
    req.staging_root = Some(staging_root.clone());

    let out = backend.slice(&req)?;
    assert_eq!(out.output_path, output_path);
    assert_eq!(out.slicer_kind, SlicerKind::OrcaSlicer);
    assert_eq!(out.manifest.plates.len(), 1);
    assert_eq!(out.manifest.plates[0].layer_count, Some(42));
    assert!(out.manifest.plates[0].gcode_md5_verified);

    let meta = fs::metadata(&output_path)?;
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    let remaining_staging: Vec<_> = fs::read_dir(&staging_root)?.collect::<Result<_, _>>()?;
    assert!(
        remaining_staging.is_empty(),
        "staging dir should be cleaned up, found {remaining_staging:?}"
    );

    let logged_args: Vec<String> = fs::read_to_string(&argv_log)?
        .lines()
        .map(str::to_owned)
        .collect();
    let sep_idx = logged_args
        .iter()
        .position(|a| a == "--")
        .ok_or("expected -- separator in argv")?;
    assert_eq!(
        logged_args.get(sep_idx + 1).map(String::as_str),
        Some(model.to_string_lossy().as_ref())
    );

    let allowed = [
        "HOME", "PATH", "TMPDIR", "LANG", "LC_ALL", "PWD", "SHLVL", "_",
    ];
    for line in fs::read_to_string(&env_log)?.lines() {
        if let Some((key, _)) = line.split_once('=') {
            assert!(
                allowed.contains(&key),
                "unexpected inherited env var leaked into slicer subprocess: {key}"
            );
        }
    }

    Ok(())
}

#[test]
fn cli_runner_never_replaces_an_output_planted_mid_slice() -> TestResult {
    let root = TestTempDir::new("excl")?;
    let fixture_3mf = root.path().join("fixture.gcode.3mf");
    fs::write(&fixture_3mf, build_valid_3mf_bytes()?)?;
    let model = root.path().join("cube.stl");
    fs::write(&model, "solid cube\nendsolid cube\n")?;
    let victim = root.path().join("victim.txt");
    fs::write(&victim, "keep me")?;
    let output_path = root.path().join("out.gcode.3mf");
    let ran_marker = root.path().join("slicer-ran");

    // Plants a symlink at the destination after validation, as a racing local process would.
    let bin = root.path().join("bin/OrcaSlicer");
    let script = format!(
        r#"#!/bin/sh
set -eu
: > "{marker}"
outdir=""
export_name=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --outputdir) outdir="$2"; shift 2 ;;
    --export-3mf) export_name="$2"; shift 2 ;;
    --) break ;;
    *) shift ;;
  esac
done
/bin/cp "{fixture}" "$outdir/$export_name"
/bin/ln -s "{victim}" "{output}"
exit 0
"#,
        marker = ran_marker.display(),
        fixture = fixture_3mf.display(),
        victim = victim.display(),
        output = output_path.display(),
    );
    write_executable_script(&bin, &script)?;
    let backend = CliSlicerBackend::new(SlicerBinary {
        kind: SlicerKind::OrcaSlicer,
        path: fs::canonicalize(&bin)?,
    })
    .with_staging_root(root.path().to_path_buf());
    let req = SliceRequest::new(vec![model.clone()], output_path.clone());

    match backend.slice(&req) {
        Err(SlicerError::Io(err)) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        other => return Err(format!("expected Io(AlreadyExists), got {other:?}").into()),
    }
    assert!(fs::symlink_metadata(&output_path)?.file_type().is_symlink());
    assert_eq!(fs::read_link(&output_path)?, victim);
    assert_eq!(fs::read_to_string(&victim)?, "keep me");

    fs::remove_file(&output_path)?;
    fs::write(&output_path, "earlier slice")?;
    fs::remove_file(&ran_marker)?;
    assert!(
        backend.slice(&req).is_err(),
        "existing output must be refused"
    );
    assert!(
        !ran_marker.exists(),
        "slicer must not run for an existing output"
    );
    assert_eq!(fs::read_to_string(&output_path)?, "earlier slice");
    Ok(())
}

#[test]
fn cli_runner_classifies_aqua_session_abort_and_nonzero_exit() -> TestResult {
    let root = TestTempDir::new("aqua")?;
    let model = root.path().join("cube.stl");
    fs::write(&model, "solid cube\nendsolid cube\n")?;
    let output_path = root.path().join("out.gcode.3mf");

    let aqua_bin = root.path().join("bin/OrcaSlicer-aqua");
    write_executable_script(
        &aqua_bin,
        "#!/bin/sh\necho 'Unable to connect to WindowServer (CGS_REQUIRE_INIT)' >&2\nexit 134\n",
    )?;
    let backend = CliSlicerBackend::new(SlicerBinary {
        kind: SlicerKind::OrcaSlicer,
        path: fs::canonicalize(&aqua_bin)?,
    })
    .with_staging_root(root.path().to_path_buf());

    let aqua_err = backend
        .slice(&SliceRequest::new(vec![model.clone()], output_path.clone()))
        .err()
        .ok_or("expected AquaSessionUnavailable")?;
    assert!(
        matches!(aqua_err, SlicerError::AquaSessionUnavailable { .. }),
        "expected AquaSessionUnavailable, got {aqua_err:?}"
    );

    let fail_bin = root.path().join("bin/OrcaSlicer-fail");
    write_executable_script(
        &fail_bin,
        "#!/bin/sh\necho 'mesh error: empty geometry' >&2\nexit 2\n",
    )?;
    let fail_backend = CliSlicerBackend::new(SlicerBinary {
        kind: SlicerKind::OrcaSlicer,
        path: fs::canonicalize(&fail_bin)?,
    })
    .with_staging_root(root.path().to_path_buf());

    let fail_err = fail_backend
        .slice(&SliceRequest::new(vec![model], output_path))
        .err()
        .ok_or("expected ProcessFailed")?;
    match fail_err {
        SlicerError::ProcessFailed {
            exit_code,
            stderr_tail,
            ..
        } => {
            assert_eq!(exit_code, Some(2));
            assert!(stderr_tail.contains("empty geometry"));
        }
        other => return Err(format!("expected ProcessFailed, got {other:?}").into()),
    }

    Ok(())
}

#[test]
fn cli_runner_enforces_timeout_and_cleans_up_staging_dir() -> TestResult {
    let root = TestTempDir::new("timeout")?;
    let model = root.path().join("slow.stl");
    fs::write(&model, "solid slow\nendsolid slow\n")?;
    let output_path = root.path().join("out.gcode.3mf");
    let staging_root = root.path().join("staging");
    DirBuilder::new().mode(0o700).create(&staging_root)?;

    let hang_bin = root.path().join("bin/OrcaSlicer-hang");
    write_executable_script(&hang_bin, "#!/bin/sh\nexec /bin/sleep 30\n")?;

    let backend = CliSlicerBackend::new(SlicerBinary {
        kind: SlicerKind::OrcaSlicer,
        path: fs::canonicalize(&hang_bin)?,
    })
    .with_staging_root(staging_root.clone());

    let mut req = SliceRequest::new(vec![model], output_path);
    req.timeout = Some(Duration::from_millis(300));
    req.staging_root = Some(staging_root.clone());

    let started = std::time::Instant::now();
    let err = backend.slice(&req).err().ok_or("expected Timeout error")?;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "timeout must return promptly without hanging"
    );
    assert!(
        matches!(err, SlicerError::Timeout { .. }),
        "expected Timeout, got {err:?}"
    );

    let remaining: Vec<_> = fs::read_dir(&staging_root)?.collect::<Result<_, _>>()?;
    assert!(
        remaining.is_empty(),
        "staging dir should be removed after timeout, found {remaining:?}"
    );
    Ok(())
}

#[test]
fn cli_runner_rejects_symlink_inputs_and_caps_stderr_capture() -> TestResult {
    use std::os::unix::fs::symlink;

    let root = TestTempDir::new("symlinks-stderr")?;
    let real_model = root.path().join("real.stl");
    fs::write(&real_model, "solid s\nendsolid s\n")?;
    let symlink_model = root.path().join("link.stl");
    symlink(&real_model, &symlink_model)?;

    let noisy_bin = root.path().join("bin/OrcaSlicer-noisy");
    // Emit ~128 KiB to stderr (2x the 64 KiB capture cap) with a trailing marker and exit 1.
    write_executable_script(
        &noisy_bin,
        "#!/bin/sh\ni=0\nline='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'\nwhile [ $i -lt 2048 ]; do\n  printf '%s\\n' \"$line\" >&2\n  i=$((i + 1))\ndone\nprintf 'FINAL_STDERR_MARKER\\n' >&2\nexit 1\n",
    )?;
    let backend = CliSlicerBackend::new(SlicerBinary {
        kind: SlicerKind::OrcaSlicer,
        path: fs::canonicalize(&noisy_bin)?,
    })
    .with_staging_root(root.path().to_path_buf());

    let sym_err = backend
        .slice(&SliceRequest::new(
            vec![symlink_model],
            root.path().join("out.gcode.3mf"),
        ))
        .err()
        .ok_or("expected symlink model rejection")?;
    assert!(matches!(sym_err, SlicerError::InvalidPath { .. }));

    let existing_dir = root.path().join("out_is_dir");
    fs::create_dir(&existing_dir)?;
    let dir_err = backend
        .slice(&SliceRequest::new(vec![real_model.clone()], existing_dir))
        .err()
        .ok_or("expected existing directory output rejection")?;
    assert!(matches!(dir_err, SlicerError::InvalidPath { .. }));

    let mut overflow_req =
        SliceRequest::new(vec![real_model.clone()], root.path().join("out.gcode.3mf"));
    overflow_req.timeout = Some(Duration::MAX);
    let overflow_err = backend
        .slice(&overflow_req)
        .err()
        .ok_or("expected timeout overflow InvalidArgument")?;
    assert!(matches!(overflow_err, SlicerError::InvalidArgument { .. }));

    let noisy_err = backend
        .slice(&SliceRequest::new(
            vec![real_model],
            root.path().join("out.gcode.3mf"),
        ))
        .err()
        .ok_or("expected ProcessFailed")?;
    match noisy_err {
        SlicerError::ProcessFailed {
            exit_code,
            stderr_tail,
            ..
        } => {
            assert_eq!(exit_code, Some(1));
            assert_eq!(stderr_tail.len(), owo_print_slicer::MAX_STDIO_CAPTURE_BYTES);
            assert!(
                stderr_tail.contains("FINAL_STDERR_MARKER"),
                "stderr_tail must retain trailing bytes, not just leading bytes"
            );
        }
        other => return Err(format!("expected ProcessFailed, got {other:?}").into()),
    }

    let link_bin = root.path().join("bin/OrcaSlicer-link");
    symlink(&noisy_bin, &link_bin)?;
    let link_err = validate_slicer_executable(&link_bin)
        .err()
        .ok_or("expected leaf symlink binary rejection")?;
    assert!(matches!(link_err, SlicerError::InvalidPath { .. }));

    let custom_bed_err = BedType::Custom("--evil-flag".to_owned())
        .as_cli_value()
        .err()
        .ok_or("expected leading '-' rejection in custom bed type")?;
    assert!(matches!(
        custom_bed_err,
        SlicerError::InvalidArgument { .. }
    ));

    let opt_dash_err = ArgvBuilder::new(BatchAction::SliceAndExport {
        plate_target: SlicePlateTarget::All,
        export_filename: "out.gcode.3mf".to_owned(),
    })
    .output_dir(PathBuf::from("staging"))
    .load_settings(vec![PathBuf::from("-evil.json")])
    .input_models(vec![PathBuf::from("part.stl")])
    .build()
    .err()
    .ok_or("expected leading '-' rejection in option path")?;
    assert!(matches!(opt_dash_err, SlicerError::InvalidArgument { .. }));

    Ok(())
}

#[cfg(feature = "sim")]
#[test]
fn mock_slicer_backend_works_deterministically_under_sim_feature() -> TestResult {
    use owo_print_slicer::{MockSlicerBackend, ModelInfo, SlicedArchiveManifest, SlicerProbe};

    let mock = MockSlicerBackend::new(
        SlicerProbe {
            kind: SlicerKind::OrcaSlicer,
            binary_path: PathBuf::from("/sim/OrcaSlicer"),
            version: "OrcaSlicer 2.3.1-sim".to_owned(),
        },
        ModelInfo {
            input_path: PathBuf::from("benchy.stl"),
            raw_output: "sim".to_owned(),
            bounding_box_mm: Some([60.0, 31.0, 48.0]),
            volume_cm3: Some(15.5),
            triangle_count: Some(225_000),
            manifold: Some(true),
        },
        SlicedArchiveManifest {
            client_type: Some("OrcaSlicer".to_owned()),
            total_prediction_secs: 2400,
            total_weight_grams: 14.2,
            ..SlicedArchiveManifest::default()
        },
    );

    let probe = mock.probe()?;
    assert_eq!(probe.version, "OrcaSlicer 2.3.1-sim");

    let info = mock.inspect_model(Path::new("benchy.stl"))?;
    assert_eq!(info.manifold, Some(true));

    let req = SliceRequest::new(
        vec![PathBuf::from("benchy.stl")],
        PathBuf::from("benchy.gcode.3mf"),
    );
    let out = mock.slice(&req)?;
    assert_eq!(out.manifest.total_prediction_secs, 2400);
    assert_eq!(mock.recorded_requests()?.len(), 1);
    Ok(())
}
