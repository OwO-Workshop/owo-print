// SPDX-License-Identifier: Apache-2.0

//! `owo-print queue …`: a thin CLI over the `owo_print_queue_*` tools on `owo-printd`'s
//! control socket. It holds no queue logic and cannot unlock a plate on its own:
//! `confirm-clear` only stages a card a human must approve.

use std::path;

use serde_json::{Map, Value, json};

use crate::queue_tools::PLATE_CLEAR_TOOL;

/// Usage text for a bad `owo-print queue` invocation.
const QUEUE_HELP: &str = "\
usage: owo-print queue <command>
  add <file.gcode.3mf|file.gcode> [--printer <id>] [--title <name>]   (.gcode: klipper-moonraker only)
  list [--printer <id>]
  reorder <job_id> --position <n>
  remove <job_id>
  start --printer <id>           stage the next job's Micro-Approval Card
  confirm-clear --printer <id>   stage a plate-clear card; approving it unlocks the next job
";

/// Calls one tool on `owo-printd` and returns its JSON payload or error text.
pub type CallFn<'a> = dyn FnMut(&str, Value) -> Result<Value, String> + 'a;

/// Maps `args` (after `queue`) to one tool call and returns its payload as pretty JSON.
///
/// `add` makes its file path absolute against the current dir first. Fails with the usage
/// text on an unknown command or wrong arity, on an unknown flag or a flag without a value,
/// a non-numeric `--position`, or with the tool's own error text. `help` returns the usage.
pub fn run(args: &[String], call: &mut CallFn<'_>) -> Result<String, String> {
    let (cmd, rest) = args.split_first().ok_or_else(|| QUEUE_HELP.to_owned())?;
    let mut positional = Vec::new();
    let mut fields = Map::new();
    let mut it = rest.iter();
    while let Some(arg) = it.next() {
        let key = match arg.as_str() {
            "--printer" => "printer_id",
            "--title" => "title",
            "--position" => "position",
            other if other.starts_with("--") => return Err(format!("unknown flag {other}")),
            _ => {
                positional.push(arg.as_str());
                continue;
            }
        };
        let value = it.next().ok_or_else(|| format!("{arg} needs a value"))?;
        let value = match key {
            "position" => json!(
                value
                    .parse::<u64>()
                    .map_err(|_| "--position must be a number")?
            ),
            _ => json!(value),
        };
        fields.insert(key.to_owned(), value);
    }
    let tool = match (cmd.as_str(), positional.as_slice()) {
        ("add", [file]) => {
            let absolute = path::absolute(file).map_err(|err| format!("{file}: {err}"))?;
            fields.insert("file_path".to_owned(), json!(absolute));
            "owo_print_queue_add"
        }
        ("list", []) => "owo_print_queue_list",
        ("reorder", [id]) => {
            fields.insert("job_id".to_owned(), json!(id));
            "owo_print_queue_reorder"
        }
        ("remove", [id]) => {
            fields.insert("job_id".to_owned(), json!(id));
            "owo_print_queue_remove"
        }
        ("start", []) => "owo_print_queue_start_next",
        ("confirm-clear", []) => PLATE_CLEAR_TOOL,
        ("help" | "--help" | "-h", []) => return Ok(QUEUE_HELP.to_owned()),
        _ => return Err(QUEUE_HELP.to_owned()),
    };
    let out = call(tool, Value::Object(fields))?;
    serde_json::to_string_pretty(&out)
        .map(|s| s + "\n")
        .map_err(|err| err.to_string())
}
