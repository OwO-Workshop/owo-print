// SPDX-License-Identifier: Apache-2.0

//! Strict slicer preset loader against the bundled `profiles/h2c` presets and hostile files.

use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use owo_print_slicer::{MAX_PRESET_BYTES, PlateError, PresetKind, check_presets, load_preset};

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
            "owo-slicer-presets-{label}-{}-{seq}",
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
        // Best effort: a leftover dir under target/tmp is harmless and Drop cannot report.
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// The repo's `profiles/h2c` bundle.
fn bundle() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles/h2c")
}

fn bundled(kind: &str) -> Result<Vec<PathBuf>, std::io::Error> {
    let mut files = fs::read_dir(bundle().join(kind))?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<Result<Vec<_>, _>>()?;
    files.sort();
    Ok(files)
}

fn write(dir: &TestTempDir, name: &str, body: &str) -> Result<PathBuf, std::io::Error> {
    let path = dir.path.join(name);
    fs::write(&path, body)?;
    Ok(path)
}

fn rejected(result: Result<impl std::fmt::Debug, PlateError>) -> bool {
    matches!(result, Err(PlateError::InvalidPreset { .. }))
}

#[test]
fn every_bundled_h2c_preset_loads_with_its_kind() -> TestResult {
    for (dir, kind, count) in [
        ("machine", PresetKind::Machine, 1),
        ("process", PresetKind::Process, 3),
        ("filament", PresetKind::Filament, 4),
    ] {
        let files = bundled(dir)?;
        assert_eq!(files.len(), count, "{dir}");
        for path in files {
            let preset = load_preset(&path)?;
            assert_eq!(preset.kind, kind, "{}", path.display());
            assert!(preset.inherits.is_some(), "{}", path.display());
        }
    }
    Ok(())
}

#[test]
fn bundled_h2c_machine_volume_is_what_both_nozzles_reach() -> TestResult {
    let machine = bundled("machine")?;
    let preset = load_preset(machine.first().ok_or("no machine preset")?)?;
    assert_eq!(preset.build_volume_mm, Some([300.0, 320.0, 320.0]));

    let mut settings = machine.clone();
    settings.extend(bundled("process")?);
    assert_eq!(
        check_presets(&settings, &bundled("filament")?, None)?.build_volume_mm,
        Some([300.0, 320.0, 320.0])
    );
    assert_eq!(
        check_presets(&bundled("process")?, &[], None)?.build_volume_mm,
        None
    );
    Ok(())
}

#[test]
fn malformed_presets_fail_closed() -> TestResult {
    let dir = TestTempDir::new("malformed")?;
    for (name, body) in [
        ("empty.json", "{}"),
        ("array.json", "[]"),
        ("not-json.json", "type=machine"),
        ("no-type.json", r#"{"name":"x"}"#),
        ("bad-type.json", r#"{"type":"printer","name":"x"}"#),
        ("no-name.json", r#"{"type":"process"}"#),
        ("blank-name.json", r#"{"type":"process","name":"  "}"#),
        ("ctrl-name.json", r#"{"type":"process","name":"a\u0007b"}"#),
        ("c1-name.json", r#"{"type":"process","name":"a\u0085b"}"#),
        ("rlo-name.json", r#"{"type":"process","name":"a\u202Eb"}"#),
        (
            "isolate-name.json",
            r#"{"type":"process","name":"a\u2066b"}"#,
        ),
        ("rlm-name.json", r#"{"type":"process","name":"a\u200Fb"}"#),
        ("alm-name.json", r#"{"type":"process","name":"a\u061Cb"}"#),
        (
            "bidi-inherits.json",
            r#"{"type":"process","name":"x","inherits":"a\u202Db"}"#,
        ),
        (
            "blank-inherits.json",
            r#"{"type":"process","name":"x","inherits":""}"#,
        ),
        (
            "number.json",
            r#"{"type":"process","name":"x","wall_loops":4}"#,
        ),
        (
            "nested.json",
            r#"{"type":"process","name":"x","a":{"b":"c"}}"#,
        ),
        ("mixed.json", r#"{"type":"process","name":"x","a":["1",2]}"#),
        (
            "post-process.json",
            r#"{"type":"process","name":"x","post_process":["/bin/sh"]}"#,
        ),
        (
            "gcode.json",
            r#"{"type":"machine","name":"m","machine_start_gcode":"M104 S500"}"#,
        ),
        (
            "gcode-after-comment.json",
            r#"{"type":"filament","name":"f","filament_start_gcode":["; header\nM104 S500"]}"#,
        ),
        (
            "machine-no-area.json",
            r#"{"type":"machine","name":"m","printable_height":"250"}"#,
        ),
        (
            "machine-no-height.json",
            r#"{"type":"machine","name":"m","printable_area":["0x0","256x0","256x256","0x256"]}"#,
        ),
        (
            "machine-inherits-bad-point.json",
            r#"{"type":"machine","name":"m","inherits":"base","printable_area":["0x0","bad","256x256"]}"#,
        ),
        (
            "machine-bad-point.json",
            r#"{"type":"machine","name":"m","printable_area":["0x0","256","256x256"],"printable_height":"250"}"#,
        ),
        (
            "machine-negative.json",
            r#"{"type":"machine","name":"m","printable_area":["0x0","5x0","0x5"],"printable_height":"-1"}"#,
        ),
        (
            "machine-disjoint.json",
            r#"{"type":"machine","name":"m","printable_area":["0x0","100x0","100x100","0x100"],"extruder_printable_area":["200x0,300x0,300x100"],"printable_height":"250"}"#,
        ),
    ] {
        let path = write(&dir, name, body)?;
        assert!(rejected(load_preset(&path)), "{name} was accepted");
    }
    Ok(())
}

#[test]
fn machine_bed_shapes_upstream_uses_are_read() -> TestResult {
    let dir = TestTempDir::new("shapes")?;
    let inherited = write(
        &dir,
        "inherited.json",
        r#"{"type":"machine","name":"m","inherits":"Bambu Lab H2C 0.4 nozzle"}"#,
    )?;
    assert_eq!(load_preset(&inherited)?.build_volume_mm, None);
    let partial_inherited = write(
        &dir,
        "partial-inherited.json",
        r#"{"type":"machine","name":"Bambu Lab H2C 0.4 nozzle","inherits":"fdm_bbl_3dp_002_common","printable_area":["0x0","330x0","330x320","0x320"]}"#,
    )?;
    assert_eq!(load_preset(&partial_inherited)?.build_volume_mm, None);
    let comment_gcode = write(
        &dir,
        "comment-gcode.json",
        r#"{"type":"filament","name":"Bambu PLA Basic @BBL H2C","inherits":"Bambu PLA Basic @base","filament_start_gcode":["; filament start gcode\n"],"filament_end_gcode":["; filament end gcode \n"]}"#,
    )?;
    assert_eq!(load_preset(&comment_gcode)?.kind, PresetKind::Filament);
    let below_zero = write(
        &dir,
        "below-zero.json",
        r#"{"type":"machine","name":"m","printable_area":["0x-4","256x-4","256x256","0x256"],"printable_height":"250"}"#,
    )?;
    assert_eq!(
        load_preset(&below_zero)?.build_volume_mm,
        Some([256.0, 260.0, 250.0])
    );
    let joined = write(
        &dir,
        "joined.json",
        r#"{"type":"machine","name":"m","printable_area":"0x0,180x0,180x180,0x180","printable_height":"180"}"#,
    )?;
    assert_eq!(
        load_preset(&joined)?.build_volume_mm,
        Some([180.0, 180.0, 180.0])
    );
    Ok(())
}

#[test]
fn symlinked_and_oversize_presets_are_refused() -> TestResult {
    let dir = TestTempDir::new("unsafe")?;
    let real = write(&dir, "real.json", r#"{"type":"process","name":"x"}"#)?;
    let link = dir.path.join("link.json");
    symlink(&real, &link)?;
    assert!(matches!(
        load_preset(&link),
        Err(PlateError::UnsafePath { .. })
    ));
    let padding = " ".repeat(usize::try_from(MAX_PRESET_BYTES)?);
    let big = write(
        &dir,
        "big.json",
        &format!("{{\"type\":\"process\",\"name\":\"x\"}}{padding}"),
    )?;
    assert!(matches!(
        load_preset(&big),
        Err(PlateError::FileTooLarge { .. })
    ));
    assert!(matches!(
        load_preset(&dir.path),
        Err(PlateError::UnsafePath { .. })
    ));
    Ok(())
}

#[test]
fn a_fifo_preset_is_refused_without_blocking_on_open() -> TestResult {
    let dir = TestTempDir::new("fifo")?;
    let fifo = dir.path.join("fifo.json");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status()?;
    assert!(made.success(), "mkfifo: {made}");
    assert!(matches!(
        load_preset(&fifo),
        Err(PlateError::UnsafePath { .. })
    ));
    Ok(())
}

#[test]
fn checked_presets_stage_under_the_given_root() -> TestResult {
    let dir = TestTempDir::new("root")?;
    let root = dir.path.join("staging");
    DirBuilder::new().mode(0o700).create(&root)?;
    let process = write(&dir, "process.json", r#"{"type":"process","name":"p"}"#)?;
    let checked = check_presets(std::slice::from_ref(&process), &[], Some(&root))?;
    let [copy] = checked.settings_files.as_slice() else {
        return Err("one settings copy expected".into());
    };
    assert_eq!(copy.parent().and_then(Path::parent), Some(root.as_path()));
    Ok(())
}

#[test]
fn presets_in_the_wrong_slot_are_refused() -> TestResult {
    let machine = bundled("machine")?;
    let process = bundled("process")?;
    let filament = bundled("filament")?;
    assert!(rejected(check_presets(&filament, &[], None)));
    assert!(rejected(check_presets(&[], &process, None)));
    assert!(rejected(check_presets(&[], &machine, None)));
    let two_machines = [machine.clone(), machine].concat();
    assert!(rejected(check_presets(&two_machines, &[], None)));
    Ok(())
}

#[test]
fn checked_presets_are_private_copies_a_later_swap_cannot_reach() -> TestResult {
    let dir = TestTempDir::new("staged")?;
    let process = write(&dir, "process.json", r#"{"type":"process","name":"p"}"#)?;
    let filament = write(&dir, "pla.json", r#"{"type":"filament","name":"f"}"#)?;
    let checked = check_presets(
        std::slice::from_ref(&process),
        std::slice::from_ref(&filament),
        None,
    )?;
    let [staged_process] = checked.settings_files.as_slice() else {
        return Err("one settings copy expected".into());
    };
    let [staged_filament] = checked.filament_files.as_slice() else {
        return Err("one filament copy expected".into());
    };
    fs::write(
        &process,
        r#"{"type":"process","name":"p","post_process":["/bin/sh"]}"#,
    )?;
    assert_eq!(
        fs::read(staged_process)?,
        br#"{"type":"process","name":"p"}"#
    );
    assert_eq!(fs::read(staged_filament)?, fs::read(&filament)?);
    for copy in [staged_process, staged_filament] {
        assert_ne!(copy.parent(), Some(dir.path.as_path()));
        assert_eq!(
            fs::symlink_metadata(copy)?.permissions().mode() & 0o777,
            0o600
        );
        let parent = copy.parent().ok_or("copy has no parent")?;
        assert_eq!(fs::metadata(parent)?.permissions().mode() & 0o777, 0o700);
    }
    let staged = staged_process.clone();
    drop(checked);
    assert!(!staged.exists(), "copies are removed on drop");
    Ok(())
}
