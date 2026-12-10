// SPDX-License-Identifier: Apache-2.0

//! Per-part filament assignment: `<object>=<filament>` parsing, the pure
//! `Metadata/model_settings.config` writer, and staging an annotated `.3mf` copy.

use std::fs::{self, DirBuilder, File};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use owo_print_slicer::model_settings::{
    BuildObject, build_objects, model_settings_config, stage_with_model_settings,
};
use owo_print_slicer::{InspectOptions, PartFilament, PlateError, inspect_3mf_with_options};
use zip::ZipWriter;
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
            "owo-slicer-parts-{label}-{}-{seq}",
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

/// Two printable bodies (`body`, `lid`) plus a component object no build item names.
const MODEL_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<model unit="millimeter" xmlns="http://schemas.microsoft.com/3dmanufacturing/core/2015/02">
 <resources>
  <object id="1" name="body" type="model"><mesh><vertices/><triangles/></mesh></object>
  <object id="2" name="lid &amp; latch" type="model"><mesh><vertices/><triangles/></mesh></object>
  <object id="3" name="body" type="model"><components><component objectid="1"/></components></object>
 </resources>
 <build>
  <item objectid="1"/>
  <item objectid="2"/>
 </build>
</model>
"#;

/// Writes a plain `.3mf` with `entries` (name, bytes).
fn write_3mf(path: &Path, entries: &[(&str, &[u8])]) -> TestResult {
    let mut zip = ZipWriter::new(File::create(path)?);
    for (name, bytes) in entries {
        zip.start_file(*name, SimpleFileOptions::default())?;
        zip.write_all(bytes)?;
    }
    zip.finish()?;
    Ok(())
}

fn plain_3mf(dir: &TestTempDir) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let path = dir.path.join("assembly.3mf");
    write_3mf(
        &path,
        &[
            ("[Content_Types].xml", b"<Types/>"),
            ("3D/3dmodel.model", MODEL_XML.as_bytes()),
        ],
    )?;
    Ok(path)
}

fn is_part_error<T: std::fmt::Debug>(result: &Result<T, PlateError>) -> bool {
    matches!(result, Err(PlateError::PartFilament { .. }))
}

#[test]
fn part_filament_flags_parse_strictly() -> TestResult {
    assert_eq!(
        "body=2".parse::<PartFilament>()?,
        PartFilament {
            object: "body".to_owned(),
            filament: 2
        }
    );
    assert_eq!("a=b=3".parse::<PartFilament>()?.object, "a=b");
    for bad in [
        "body",
        "=2",
        " =2",
        "body=0",
        "body=33",
        "body=-1",
        "body=x",
        "a\u{7}=1",
        "a\u{85}=1",
        "a\u{202E}b=1",
        "a\u{2066}=1",
    ] {
        assert!(
            is_part_error(&bad.parse::<PartFilament>()),
            "{bad:?} parsed"
        );
    }
    Ok(())
}

#[test]
fn model_settings_xml_is_escaped_and_rejects_bad_assignments() -> TestResult {
    let obj = |id, name: &str| BuildObject {
        id,
        name: name.to_owned(),
    };
    let xml = model_settings_config(&[(obj(1, "body"), 1), (obj(2, "lid & \"latch\" <x>"), 2)])?;
    assert!(xml.contains(r#"<object id="2">"#));
    assert!(xml.contains(r#"<metadata key="extruder" value="2"/>"#));
    assert!(xml.contains("lid &amp; &quot;latch&quot; &lt;x&gt;"));
    assert!(is_part_error(&model_settings_config(&[(obj(1, "a"), 0)])));
    assert!(is_part_error(&model_settings_config(&[
        (obj(1, "a"), 1),
        (obj(1, "a"), 2)
    ])));
    Ok(())
}

#[test]
fn build_objects_are_the_build_items_with_their_names() -> TestResult {
    let dir = TestTempDir::new("objects")?;
    let objects = build_objects(&plain_3mf(&dir)?)?;
    assert_eq!(
        objects,
        vec![
            BuildObject {
                id: 1,
                name: "body".to_owned()
            },
            BuildObject {
                id: 2,
                name: "lid & latch".to_owned()
            },
        ]
    );

    let doctype = dir.path.join("doctype.3mf");
    write_3mf(
        &doctype,
        &[(
            "3D/3dmodel.model",
            br#"<?xml version="1.0"?><!DOCTYPE m [<!ENTITY x "y">]><model/>"#,
        )],
    )?;
    assert!(is_part_error(&build_objects(&doctype)));

    let no_model = dir.path.join("empty.3mf");
    write_3mf(&no_model, &[("[Content_Types].xml", b"<Types/>")])?;
    assert!(is_part_error(&build_objects(&no_model)));

    let repeated = dir.path.join("repeated.3mf");
    write_3mf(
        &repeated,
        &[(
            "3D/3dmodel.model",
            br#"<model><resources><object id="1" name="a"/><object id="1" name="b"/></resources><build><item objectid="1"/></build></model>"#,
        )],
    )?;
    assert!(is_part_error(&build_objects(&repeated)));
    Ok(())
}

#[test]
fn staged_copy_carries_the_bindings_the_inspector_reads_back() -> TestResult {
    let dir = TestTempDir::new("stage")?;
    let src = plain_3mf(&dir)?;
    let objects = build_objects(&src)?;
    let assignments: Vec<(BuildObject, u32)> = objects.into_iter().zip([1, 3]).collect();
    let dest = dir.path.join("staged.3mf");
    stage_with_model_settings(&src, &dest, &model_settings_config(&assignments)?)?;
    assert_eq!(fs::metadata(&dest)?.permissions().mode() & 0o777, 0o600);

    let options = InspectOptions {
        verify_md5: false,
        extract_thumbnails: false,
        ..InspectOptions::default()
    };
    let manifest = inspect_3mf_with_options(&dest, &options)?;
    let bindings: Vec<(String, Option<String>, u32)> = manifest
        .model_extruder_bindings
        .iter()
        .map(|b| (b.object_id.clone(), b.object_name.clone(), b.extruder))
        .collect();
    assert_eq!(
        bindings,
        vec![
            ("1".to_owned(), Some("body".to_owned()), 1),
            ("2".to_owned(), Some("lid & latch".to_owned()), 3),
        ]
    );
    assert_eq!(
        build_objects(&dest)?.len(),
        2,
        "the model entry is copied intact"
    );

    assert!(
        stage_with_model_settings(&src, &dest, "<config/>").is_err(),
        "an existing file is never overwritten"
    );
    Ok(())
}

#[test]
fn a_slicer_project_with_its_own_model_settings_is_refused_and_leaves_nothing() -> TestResult {
    let dir = TestTempDir::new("project")?;
    let src = dir.path.join("project.3mf");
    write_3mf(
        &src,
        &[
            ("3D/3dmodel.model", MODEL_XML.as_bytes()),
            ("Metadata/model_settings.config", b"<config/>"),
        ],
    )?;
    let dest = dir.path.join("staged.3mf");
    assert!(is_part_error(&stage_with_model_settings(
        &src,
        &dest,
        "<config/>"
    )));
    assert!(!dest.exists());
    Ok(())
}
