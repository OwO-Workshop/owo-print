// SPDX-License-Identifier: Apache-2.0

//! `owo-print cad-to-plate …`: a thin CLI over `owo_print_cad_to_plate` on `owo-printd`'s
//! control socket. `--dispatch` passes the plan's `start_print_args` to
//! `owo_print_upload_and_start_print`, which only stages a human Micro-Approval Card.
//!
//! `--build-script` runs here, in the CLI, never in `owo-printd`: the MCP tool has no field
//! for it, so only the human at the terminal can pick the script and the interpreter.

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{self, Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use owo_print_slicer::{Build123dRunner, resolve_confined};
use serde_json::{Map, Value, json};

use crate::queue_cmd::CallFn;
use crate::secure_fs::ensure_private_dir;

/// Usage text for a bad `owo-print cad-to-plate` invocation.
const CAD_HELP: &str = "\
usage: owo-print cad-to-plate --printer <id> --output <name.gcode.3mf> [<model.step|.stp|.stl|.3mf>...]
         [--manifest <mcad-manifest.json> --part <PART_NUMBER>...]
         [--part-filament <3mf object name>=<filament slot>...]
         [--slot <n>=ams<unit>:<tray>|<n>=ext|<n>=nozzle:<index>...]
         [--settings <preset.json>...] [--filament <preset.json>...]
         [--auto-orient] [--allow-stl-fallback] [--dispatch]
         [--build-script <script.py> --python <interpreter>]
  Slices one fit-checked plate (CAD Z-up kept unless --auto-orient) and plans its Vortek/AMS
  slots from live telemetry. --dispatch then stages the start-print Micro-Approval Card.
  --build-script first runs `<interpreter> -B <script.py> <out_dir>` (cwd out_dir, scrubbed
  env, 300 s cap) in a fresh private dir; models and --manifest are then relative paths
  inside that dir. <interpreter> must be a real file, not a symlink: a default venv's
  bin/python3 is one, so make the venv with `python3 -m venv --copies`. The dir lives under
  this shell's OWO_PRINT_HOME (else HOME), which must be owo-printd's too.
";

/// Maps `args` (after `cad-to-plate`) to the plan call, plus the start call with `--dispatch`;
/// returns the payloads as pretty JSON.
///
/// Local paths are made absolute against the current dir; `--output` stays as given. With
/// `--build-script`, the script first runs in a fresh `0700` dir under `builds_dir`, which is
/// removed on return, and models / `--manifest` resolve confined inside it. Fails with the
/// usage text on an unknown flag, a flag without a value, or a missing `--printer` /
/// `--output`, with the build or path error, or with the tool's own error text. `help`
/// returns the usage.
pub fn run(args: &[String], builds_dir: &Path, call: &mut CallFn<'_>) -> Result<String, String> {
    if matches!(args, [one] if ["help", "--help", "-h"].contains(&one.as_str())) {
        return Ok(CAD_HELP.to_owned());
    }
    let absolute = |raw: &str| {
        path::absolute(raw)
            .map(|p| json!(p))
            .map_err(|err| format!("{raw}: {err}"))
    };
    let mut fields = Map::new();
    let mut push = |key: &str, value: Value| match fields
        .entry(key)
        .or_insert_with(|| json!([]))
        .as_array_mut()
    {
        Some(list) => {
            list.push(value);
            Ok(())
        }
        None => Err(CAD_HELP.to_owned()),
    };
    let (mut printer, mut output, mut manifest) = (None, None, None);
    let (mut build_script, mut python, mut models) = (None, None, Vec::new());
    let (mut auto_orient, mut stl_fallback, mut dispatch) = (false, false, false);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "--printer" => printer = Some(value()?.clone()),
            "--output" => output = Some(value()?.clone()),
            "--manifest" => manifest = Some(value()?.clone()),
            "--build-script" => build_script = Some(value()?.clone()),
            "--python" => python = Some(value()?.clone()),
            "--part" => push("parts", json!(value()?))?,
            "--part-filament" => push("part_filaments", json!(value()?))?,
            "--slot" => push("slots", json!(value()?))?,
            "--settings" => push("settings_files", absolute(value()?)?)?,
            "--filament" => push("filament_files", absolute(value()?)?)?,
            "--auto-orient" => auto_orient = true,
            "--allow-stl-fallback" => stl_fallback = true,
            "--dispatch" => dispatch = true,
            other if other.starts_with("--") => return Err(format!("unknown flag {other}")),
            model => models.push(model),
        }
    }
    let (Some(printer), Some(output)) = (printer, output) else {
        return Err(CAD_HELP.to_owned());
    };
    // Held until the calls return: owo-printd slices straight out of this dir.
    let build = match (build_script, python) {
        (Some(script), Some(python)) => {
            // Checked again by resolve_confined; here only so bad paths fail before the build.
            let outputs = models.iter().copied().chain(manifest.as_deref());
            if let Some(bad) = outputs.into_iter().find(|raw| {
                raw.is_empty()
                    || !Path::new(raw)
                        .components()
                        .all(|c| matches!(c, Component::Normal(_)))
            }) {
                return Err(format!(
                    "{bad}: with --build-script, models and --manifest must be plain relative paths inside the build output"
                ));
            }
            Some(regenerate(&script, &python, builds_dir)?)
        }
        (None, None) => None,
        (Some(_), None) => return Err("--build-script needs --python <interpreter>".to_owned()),
        (None, Some(_)) => return Err("--python is only used with --build-script".to_owned()),
    };
    let locate = |raw: &str| match &build {
        Some(scratch) => resolve_confined(&scratch.0, raw)
            .map(|p| json!(p))
            .map_err(|err| format!("{raw}: {err}")),
        None => absolute(raw),
    };
    for model in &models {
        push("models", locate(model)?)?;
    }
    let manifest = manifest.as_deref().map(locate).transpose()?;
    fields.insert("printer_id".to_owned(), json!(printer));
    fields.insert("output_path".to_owned(), json!(output));
    if let Some(manifest) = manifest {
        fields.insert("manifest".to_owned(), manifest);
    }
    if auto_orient {
        fields.insert("auto_orient".to_owned(), json!(true));
    }
    if stl_fallback {
        fields.insert("allow_stl_fallback".to_owned(), json!(true));
    }

    let plan = call("owo_print_cad_to_plate", Value::Object(fields))?;
    let out = if dispatch {
        let start = plan
            .get("start_print_args")
            .cloned()
            .ok_or("owo-printd returned no start_print_args")?;
        let card = call("owo_print_upload_and_start_print", start)?;
        json!({ "plan": plan, "approval": card })
    } else {
        plan
    };
    serde_json::to_string_pretty(&out)
        .map(|s| s + "\n")
        .map_err(|err| err.to_string())
}

/// Age past which a `build-*` dir is abandoned: a live one lasts at most a 300 s build plus
/// one `cad-to-plate` call (about an hour).
const STALE_BUILD_AGE: Duration = Duration::from_secs(2 * 60 * 60);

/// A per-run build output dir, removed with everything in it on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        // Drop cannot return the error; a leftover is swept by a later run.
        if let Err(err) = fs::remove_dir_all(&self.0) {
            eprintln!("warning: build dir {} not removed: {err}", self.0.display());
        }
    }
}

/// Removes `build-*` dirs older than [`STALE_BUILD_AGE`], left by runs that never reached
/// `Scratch`'s Drop (Ctrl-C; release builds abort on panic). Symlinks are skipped.
fn sweep_stale(builds_dir: &Path) {
    let Ok(entries) = fs::read_dir(builds_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let named = entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with("build-"));
        // DirEntry::metadata does not follow symlinks.
        let old = entry.metadata().is_ok_and(|m| {
            m.is_dir()
                && m.modified()
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age > STALE_BUILD_AGE)
        });
        if named
            && old
            && let Err(err) = fs::remove_dir_all(entry.path())
        {
            eprintln!(
                "warning: stale build dir {} not removed: {err}",
                entry.path().display()
            );
        }
    }
}

/// Runs `script` on `python` into a fresh `0700` dir under the private `builds_dir`.
fn regenerate(script: &str, python: &str, builds_dir: &Path) -> Result<Scratch, String> {
    let runner =
        Build123dRunner::new(Path::new(python)).map_err(|err| format!("--python: {err}"))?;
    ensure_private_dir(builds_dir).map_err(|err| format!("build dir: {err}"))?;
    sweep_stale(builds_dir);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = builds_dir.join(format!("build-{}-{nanos}", std::process::id()));
    // Non-recursive and fails if it exists, so nothing planted there is reused.
    DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|err| format!("build dir {}: {err}", dir.display()))?;
    let scratch = Scratch(dir);
    runner
        .run(Path::new(script), &scratch.0)
        .map_err(|err| format!("--build-script: {err}"))?;
    Ok(scratch)
}
