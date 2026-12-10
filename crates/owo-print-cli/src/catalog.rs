// SPDX-License-Identifier: Apache-2.0

//! The 37 `owo_print_*` tools advertised over `service/describe` and `owo mcp --service print`.
//!
//! Read tools are `read_only: true, destructive: false`. Physical tools are
//! `read_only: false, destructive: false`: calling one only stages a Micro-Approval Card. The
//! queue's add/remove/reorder edit only the local `queue.json`; its start and plate-clear tools
//! stage cards like the physical tools. No tool is destructive, since
//! `owo-control`'s `is_hard_denied` drops `destructive` tools for unknown services.

use serde_json::{Value, json};

use crate::ipc::ServiceToolDef;

/// Upper bound, in bytes, for untrusted path arguments; real paths sit far below it.
pub const MAX_PATH_ARG_BYTES: usize = 1024;

/// Upper bound for each list of slice input, settings or filament files, so one call
/// cannot fan out into an unbounded slicer argv.
pub const MAX_SLICE_FILES: usize = 16;

/// Upper bound, in seconds, for a per-request `owo_print_slice_model` timeout (30 min).
pub const MAX_SLICE_TIMEOUT_SECS: u64 = 1800;

/// Upper bound for 1-based plate indices accepted by slice and preview tools.
pub const MAX_PLATE_INDEX: u32 = 64;

/// JSON Schema for a `printer_id`: the `PrinterId` charset and 32-byte length cap.
fn printer_id() -> Value {
    json!({ "type": "string", "pattern": "^[a-z0-9][a-z0-9_-]{0,31}$" })
}

/// JSON Schema for one non-empty path argument capped at `MAX_PATH_ARG_BYTES`.
fn path() -> Value {
    json!({ "type": "string", "minLength": 1, "maxLength": MAX_PATH_ARG_BYTES })
}

/// JSON Schema for a list of `min..=MAX_SLICE_FILES` path arguments.
fn paths(min: usize) -> Value {
    json!({ "type": "array", "items": path(), "minItems": min, "maxItems": MAX_SLICE_FILES })
}

/// Closed object schema: `properties`, the `required` keys, and no additional properties.
fn schema(properties: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false,
    })
}

/// JSON Schema for a queue `job_id` (`job-<n>`).
fn job_id() -> Value {
    json!({ "type": "string", "pattern": "^job-[0-9]{1,19}$" })
}

/// Input schema for tools that take only a `printer_id`.
fn printer_only() -> Value {
    schema(json!({ "printer_id": printer_id() }), &["printer_id"])
}

/// Builds one catalog entry; `destructive` is always `false` (see module docs).
fn tool(name: &str, description: &str, input_schema: Value, read_only: bool) -> ServiceToolDef {
    ServiceToolDef {
        name: name.to_owned(),
        description: description.to_owned(),
        input_schema,
        read_only,
        destructive: false,
    }
}

/// JSON Schema for an async slice/CAD job id (`job.schema.json#/$defs/jobId`).
fn async_job_id() -> Value {
    json!({ "type": "string", "pattern": "^[a-z0-9][a-z0-9_-]{0,63}$" })
}

/// Every tool in wire order: read/slicer/inspection tools, physical (approval-staging) tools,
/// local queue tools, and lifecycle/fleet tools (exact 1:1 parity with `AbilityManifest`).
#[must_use]
pub fn tools() -> Vec<ServiceToolDef> {
    let temp = json!({ "type": "number", "minimum": 0, "maximum": 350 });
    vec![
        tool(
            "owo_print_list_printers",
            "List configured LAN printers (id, name, model, serial, LAN IP, connection state). Never returns access codes.",
            schema(json!({}), &[]),
            true,
        ),
        tool(
            "owo_print_get_status",
            "Live telemetry snapshot: nozzle/bed/chamber temps, progress, layer, ETA, fans, speed profile, HMS alerts.",
            printer_only(),
            true,
        ),
        tool(
            "owo_print_get_ams_vortek",
            "AMS/AMS HT tray inventory, external spool, and H2C Vortek hotend rack state.",
            printer_only(),
            true,
        ),
        tool(
            "owo_print_get_camera_snapshot",
            "Capture one local bed camera frame to a 0600 file; returns path, SHA-256, and UTC timestamp.",
            printer_only(),
            true,
        ),
        tool(
            "owo_print_get_camera_frame",
            "Return a validated base64 JPEG data URL from a printer's live bed camera or a staged card's bed snapshot. Never returns local file paths, LAN IPs, or access codes.",
            schema(
                json!({
                    "printer_id": printer_id(),
                    "approval_id": { "type": "string", "pattern": "^apr_[0-9a-f]{32}$" },
                }),
                &[],
            ),
            true,
        ),
        tool(
            "owo_print_get_plate_preview",
            "Return a .3mf plate preview (inline PNG thumbnail <= 512 KiB, summary, and AMS/Vortek filament/nozzle mismatch warnings) for a staged card, a slice_name in the private slices dir, or a confined local .3mf path.",
            schema(
                json!({
                    "approval_id": { "type": "string", "pattern": "^apr_[0-9a-f]{32}$" },
                    "path": path(),
                    "slice_name": { "type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$" },
                    "printer_id": printer_id(),
                    "plate_index": { "type": "integer", "minimum": 1, "maximum": 64 },
                }),
                &[],
            ),
            true,
        ),
        tool(
            "owo_print_list_approvals",
            "List staged physical-safety Micro-Approval Cards (newest first, expiry applied, printer LAN IP and local snapshot paths redacted). Agents can never approve cards.",
            schema(json!({}), &[]),
            true,
        ),
        tool(
            "owo_print_list_files",
            "List printable .3mf / .gcode.3mf files on printer storage over LAN FTPS (.gcode in Moonraker's gcodes root on Klipper).",
            printer_only(),
            true,
        ),
        tool(
            "owo_print_list_slices",
            "List printable .gcode.3mf / .gcode files in the private local slices directory (newest first; returns names, sizes, and timestamps with zero local paths).",
            schema(json!({}), &[]),
            true,
        ),
        tool(
            "owo_print_slice_model",
            "Slice local models with the local OrcaSlicer/BambuStudio CLI into a .gcode.3mf; returns plates, filament use, and time estimate.",
            schema(
                json!({
                    "input_models": paths(1),
                    "output_path": path(),
                    "settings_files": paths(0),
                    "filament_files": paths(0),
                    "bed_type": { "type": "string", "minLength": 1, "maxLength": 64 },
                    "orient": { "type": "boolean" },
                    "arrange": { "type": "boolean" },
                    "ensure_on_bed": { "type": "boolean" },
                    "plate_target": { "type": "integer", "minimum": 0, "maximum": MAX_PLATE_INDEX },
                    "filament_ids": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1, "maxLength": 128 },
                        "maxItems": MAX_SLICE_FILES,
                    },
                    "allow_newer_file": { "type": "boolean" },
                    "timeout": { "type": "integer", "minimum": 1, "maximum": MAX_SLICE_TIMEOUT_SECS },
                }),
                &["input_models", "output_path"],
            ),
            true,
        ),
        tool(
            "owo_print_get_job",
            "Poll an asynchronous slice_model or cad_to_plate job by job_id; returns status (queued, running, completed, failed) and full result payload including output_path, manifest, and start_print_args when completed.",
            schema(json!({ "job_id": async_job_id() }), &["job_id"]),
            true,
        ),
        tool(
            "owo_print_probe_slicer",
            "Probe the configured local OrcaSlicer/BambuStudio CLI binary and return its flavor, canonical path, and version.",
            schema(json!({}), &[]),
            true,
        ),
        tool(
            "owo_print_inspect_model",
            "Inspect an input mesh (.stl/.step/.3mf) via the local slicer --info flag; returns bounding box, volume, triangle count, and manifold status.",
            schema(json!({ "path": path() }), &["path"]),
            true,
        ),
        tool(
            "owo_print_cad_to_plate",
            "build123d .step/.stl/.3mf files or owo-hardware manifest parts -> fit-checked, sliced plate (CAD orientation kept) with a Vortek/AMS slot plan from live telemetry. part_filaments (\"<.3mf object name>=<filament slot>\") pick a filament per body. Never starts a print: pass start_print_args to owo_print_upload_and_start_print to stage a human Micro-Approval Card.",
            schema(
                json!({
                    "printer_id": printer_id(),
                    "output_path": path(),
                    "models": paths(0),
                    "manifest": path(),
                    "parts": { "type": "array", "items": { "type": "string", "minLength": 1, "maxLength": 128 }, "maxItems": MAX_SLICE_FILES },
                    "slots": { "type": "array", "items": { "type": "string", "pattern": "^[0-9]{1,3}=(ams[0-9]{1,3}:[0-9]|ext|nozzle:[0-9])$" }, "maxItems": MAX_SLICE_FILES },
                    "settings_files": paths(0),
                    "filament_files": paths(0),
                    "auto_orient": { "type": "boolean" },
                    "allow_stl_fallback": { "type": "boolean" },
                    "part_filaments": { "type": "array", "items": { "type": "string", "pattern": "^.+=([1-9]|[12][0-9]|3[0-2])$", "maxLength": 260 }, "maxItems": MAX_SLICE_FILES },
                }),
                &["printer_id", "output_path"],
            ),
            true,
        ),
        tool(
            "owo_print_inspect_3mf",
            "Safely parse a local .3mf / .gcode.3mf: plates, temps, filament/Vortek mapping, print time, thumbnail metadata.",
            schema(json!({ "path": path() }), &["path"]),
            true,
        ),
        tool(
            "owo_print_get_approval",
            "Poll a staged physical-safety Micro-Approval Card. Agents can never approve it themselves.",
            schema(
                json!({ "approval_id": { "type": "string", "pattern": "^apr_[0-9a-f]{32}$" } }),
                &["approval_id"],
            ),
            true,
        ),
        tool(
            "owo_print_upload_and_start_print",
            "Validate a local .gcode.3mf (a plain .gcode on a klipper-moonraker printer; provide exactly one of file_path or slice_name in the private slices dir) and stage a pre-print Micro-Approval Card; uploads and starts only after a human approves. Refused while the printer's build plate is locked by the queue; once approved, the print locks the plate until a human approves owo_print_queue_confirm_plate_cleared.",
            schema(
                json!({
                    "printer_id": printer_id(),
                    "file_path": path(),
                    "slice_name": { "type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$" },
                    "plate_index": { "type": "integer", "minimum": 1, "maximum": 64 },
                    "use_ams": { "type": "boolean" },
                    "ams_mapping": {
                        "type": "array",
                        "maxItems": 32,
                        "items": {
                            "type": "object",
                            "properties": {
                                "ams_id": { "type": "integer", "minimum": 0, "maximum": 255 },
                                "slot_id": { "type": "integer", "minimum": 0, "maximum": 255 },
                            },
                            "required": ["ams_id", "slot_id"],
                            "additionalProperties": false,
                        },
                    },
                    "bed_leveling": { "type": "boolean" },
                    "timelapse": { "type": "boolean" },
                }),
                &["printer_id"],
            ),
            false,
        ),
        tool(
            "owo_print_pause_print",
            "Stage a Micro-Approval Card to pause the active print.",
            printer_only(),
            false,
        ),
        tool(
            "owo_print_resume_print",
            "Stage a Micro-Approval Card to resume a paused print. Refused once the job has ended and the plate awaits a plate-clear card.",
            printer_only(),
            false,
        ),
        tool(
            "owo_print_stop_print",
            "Stage a danger-flagged Micro-Approval Card to abort the active print.",
            printer_only(),
            false,
        ),
        tool(
            "owo_print_set_temps",
            "Validate nozzle/bed/chamber targets against the printer's limits, then stage a Micro-Approval Card.",
            schema(
                json!({
                    "printer_id": printer_id(),
                    "nozzle_c": temp,
                    "nozzle_index": { "type": "integer", "minimum": 0, "maximum": 1 },
                    "bed_c": temp,
                    "chamber_c": temp,
                }),
                &["printer_id"],
            ),
            false,
        ),
        tool(
            "owo_print_set_chamber_light",
            "Stage a Micro-Approval Card to turn the chamber light on or off.",
            schema(
                json!({
                    "printer_id": printer_id(),
                    "mode": { "type": "string", "enum": ["on", "off"] },
                }),
                &["printer_id", "mode"],
            ),
            false,
        ),
        tool(
            "owo_print_set_speed_profile",
            "Stage a Micro-Approval Card to change the print speed profile.",
            schema(
                json!({
                    "printer_id": printer_id(),
                    "profile": { "type": "string", "enum": ["silent", "standard", "sport", "ludicrous"] },
                }),
                &["printer_id", "profile"],
            ),
            false,
        ),
        tool(
            "owo_print_send_gcode",
            "Validate G-code lines against the hard blocklist and heater limits, then stage a danger-flagged Micro-Approval Card showing the exact payload.",
            schema(
                json!({
                    "printer_id": printer_id(),
                    "lines": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": owo_print_core::MAX_GCODE_LINES,
                        "items": { "type": "string", "minLength": 1, "maxLength": owo_print_core::MAX_GCODE_LINE_BYTES },
                    },
                }),
                &["printer_id", "lines"],
            ),
            false,
        ),
        tool(
            "owo_print_queue_list",
            "List the local print queue and each printer's build-plate state (ready, printing, awaiting_plate_clear).",
            schema(json!({ "printer_id": printer_id() }), &[]),
            true,
        ),
        tool(
            "owo_print_queue_add",
            "Queue a local sliced .gcode.3mf (a plain .gcode on a klipper-moonraker printer; checked and SHA-256 pinned) for a printer; printer_id defaults to default_printer. Never starts it.",
            schema(
                json!({
                    "file_path": path(),
                    "printer_id": printer_id(),
                    "title": { "type": "string", "minLength": 1, "maxLength": 64 },
                }),
                &["file_path"],
            ),
            false,
        ),
        tool(
            "owo_print_queue_remove",
            "Remove a job from the local print queue.",
            schema(json!({ "job_id": job_id() }), &["job_id"]),
            false,
        ),
        tool(
            "owo_print_queue_reorder",
            "Move a queued job to a 1-based position in the local print queue.",
            schema(
                json!({ "job_id": job_id(), "position": { "type": "integer", "minimum": 1 } }),
                &["job_id", "position"],
            ),
            false,
        ),
        tool(
            "owo_print_queue_start_next",
            "Stage the pre-print Micro-Approval Card for a printer's next queued job; refused until a human has confirmed the build plate clear. Uploads and starts only after a human approves.",
            printer_only(),
            false,
        ),
        tool(
            crate::queue_tools::PLATE_CLEAR_TOOL,
            "Stage a Micro-Approval Card with a live bed frame asking a human to confirm the build plate is clear; only the human's approval unlocks the next queued job.",
            printer_only(),
            false,
        ),
        tool(
            "owo_print_version",
            "Return owo-printd version and protocol compatibility metadata.",
            schema(json!({}), &[]),
            true,
        ),
        tool(
            "owo_print_health",
            "Return owo-printd health status, uptime, fleet counts, and slicer availability.",
            schema(json!({}), &[]),
            true,
        ),
        tool(
            "owo_print_fleet_list",
            "List configured printers from ~/.config/owo/print.toml (never returns access codes).",
            schema(json!({}), &[]),
            true,
        ),
        tool(
            "owo_print_fleet_set_default",
            "Set default_printer in ~/.config/owo/print.toml atomically under flock.",
            printer_only(),
            false,
        ),
        tool(
            "owo_print_fleet_test",
            "Connect to a configured LAN printer, verify credentials/TLS, and print a short status summary.",
            printer_only(),
            true,
        ),
        tool(
            "owo_print_validate_ip",
            "Validate that an IPv4 literal is a pinned RFC 1918 or link-local LAN printer IP.",
            schema(
                json!({ "ip": { "type": "string", "minLength": 1, "maxLength": 64 } }),
                &["ip"],
            ),
            true,
        ),
        tool(
            "owo_print_validate_id",
            "Validate a canonical printer profile ID.",
            schema(
                json!({ "printer_id": { "type": "string", "minLength": 1, "maxLength": 64 } }),
                &["printer_id"],
            ),
            true,
        ),
    ]
}
