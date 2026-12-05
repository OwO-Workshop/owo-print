// SPDX-License-Identifier: Apache-2.0

//! `owo-print cad-to-plate …`: a thin CLI over `owo_print_cad_to_plate` on `owo-printd`'s
//! control socket. `--dispatch` passes the plan's `start_print_args` to
//! `owo_print_upload_and_start_print`, which only stages a human Micro-Approval Card.

use std::path;

use serde_json::{Map, Value, json};

use crate::queue_cmd::CallFn;

/// Usage text for a bad `owo-print cad-to-plate` invocation.
const CAD_HELP: &str = "\
usage: owo-print cad-to-plate --printer <id> --output <name.gcode.3mf> [<model.step|.stp|.stl>...]
         [--manifest <mcad-manifest.json> --part <PART_NUMBER>...]
         [--slot <n>=ams<unit>:<tray>|<n>=ext|<n>=nozzle:<index>...]
         [--settings <preset.json>...] [--filament <preset.json>...]
         [--auto-orient] [--allow-stl-fallback] [--dispatch]
  Slices one fit-checked plate (CAD Z-up kept unless --auto-orient) and plans its Vortek/AMS
  slots from live telemetry. --dispatch then stages the start-print Micro-Approval Card.
";

/// Maps `args` (after `cad-to-plate`) to the plan call, plus the start call with `--dispatch`;
/// returns the payloads as pretty JSON.
///
/// Local paths are made absolute against the current dir; `--output` stays as given. Fails
/// with the usage text on an unknown flag, a flag without a value, or a missing `--printer` /
/// `--output`, or with the tool's own error text. `help` returns the usage.
pub fn run(args: &[String], call: &mut CallFn<'_>) -> Result<String, String> {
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
    let (mut auto_orient, mut stl_fallback, mut dispatch) = (false, false, false);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "--printer" => printer = Some(value()?.clone()),
            "--output" => output = Some(value()?.clone()),
            "--manifest" => manifest = Some(absolute(value()?)?),
            "--part" => push("parts", json!(value()?))?,
            "--slot" => push("slots", json!(value()?))?,
            "--settings" => push("settings_files", absolute(value()?)?)?,
            "--filament" => push("filament_files", absolute(value()?)?)?,
            "--auto-orient" => auto_orient = true,
            "--allow-stl-fallback" => stl_fallback = true,
            "--dispatch" => dispatch = true,
            other if other.starts_with("--") => return Err(format!("unknown flag {other}")),
            model => push("models", absolute(model)?)?,
        }
    }
    let (Some(printer), Some(output)) = (printer, output) else {
        return Err(CAD_HELP.to_owned());
    };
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
