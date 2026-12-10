// SPDX-License-Identifier: Apache-2.0

//! `owo-ctl/v1` `AbilityManifest` and `RegisterParams` builder for `owo-printd`.
//!
//! Maps all 27 `owo_print_*` Service RPC tools to canonical `print.<action>` commands,
//! adds the 7 lifecycle/fleet actions required by the unified `owo print <action>` CLI,
//! tags `risk_tier` and `requires_approval` on all 10 physical/plate-gate commands, and
//! declares the `print.job.state` metadata event and `print` / `print/<printer_id>` surfaces.

use owo_ctl::{
    AbilityManifest, CommandSpec, EventSpec, MAX_SUN_PATH_BYTES, RegisterParams, RiskTier,
    SurfaceSpec,
};
use owo_print_core::FleetConfig;
use serde_json::{Map, Value, json};

use crate::catalog;
use crate::paths::{Paths, SERVICE_NAME};
use crate::policy::{PolicyConfig, ToolDecision};

/// Canonical `owo-ctl/v1` event topic emitted for print/slice job state transitions.
pub const PRINT_JOB_STATE_TOPIC: &str = "print.job.state";

/// Canonical `owo-ctl/v1` event topic emitted for metadata-only Pillar 5 approval lifecycle changes.
pub const PRINT_APPROVAL_CHANGED_TOPIC: &str = "print.approval.changed";

/// Canonical `owod` config change topic for `print.toml`.
pub const CONFIG_PRINT_CHANGED_TOPIC: &str = "config.print.changed";

/// Capabilities advertised by `owo-printd` in `hello` and `register`.
pub const PRINT_CAPABILITIES: &[&str] = &[
    "abilities.register",
    "command.invoke",
    "health.report",
    "state.publish",
    "event.emit",
    "event.subscribe",
    "config.changed",
    "theme.set",
    "update.lifecycle",
];

/// Exact set of 10 physical hardware and build-plate gate commands that ALWAYS declare
/// `risk_tier = RiskTier::Physical` and set `requires_approval` dynamically from
/// `~/.config/owo/mcp-policy.toml` (`true` under opt-in `prompt-user`, `false` under `allow`).
pub const PHYSICAL_AND_PLATE_GATE_COMMANDS: &[&str] = &[
    "print.upload_and_start_print",
    "print.pause_print",
    "print.resume_print",
    "print.stop_print",
    "print.set_temps",
    "print.set_chamber_light",
    "print.set_speed_profile",
    "print.send_gcode",
    "print.queue_start_next",
    "print.queue_confirm_plate_cleared",
];

/// Commands that mutate local non-hardware state (`queue.json` or `print.toml`).
const WRITE_COMMANDS: &[&str] = &[
    "print.queue_add",
    "print.queue_remove",
    "print.queue_reorder",
    "print.fleet_set_default",
];

/// Long-running commands offloaded to a background worker thread on `owod.sock` so
/// heartbeats and control frames are never head-of-line blocked.
const ASYNC_JOB_COMMANDS: &[&str] = &["print.slice_model", "print.cad_to_plate"];

/// Returns `true` if `command` is one of the 10 Pillar 5 physical/plate-gate commands.
#[must_use]
pub fn is_physical_or_plate_gate(command: &str) -> bool {
    PHYSICAL_AND_PLATE_GATE_COMMANDS.contains(&command)
}

/// Returns `true` if `command` must be dispatched asynchronously off the `owod.sock` loop.
#[must_use]
pub fn is_async_job_command(command: &str) -> bool {
    ASYNC_JOB_COMMANDS.contains(&command)
}

/// Maps a canonical `print.<action>` command name to its legacy `owo_print_<action>` tool name,
/// if it is backed by one of the 27 Service RPC tools.
#[must_use]
pub fn command_to_legacy_tool(command: &str) -> Option<String> {
    let action = command.strip_prefix("print.")?;
    if is_lifecycle_or_fleet_action(action) {
        return None;
    }
    Some(format!("owo_print_{action}"))
}

/// Returns `true` if `action` is one of the 7 lifecycle/fleet actions not in `catalog::tools()`.
#[must_use]
fn is_lifecycle_or_fleet_action(action: &str) -> bool {
    matches!(
        action,
        "version"
            | "health"
            | "fleet_list"
            | "fleet_set_default"
            | "fleet_test"
            | "validate_ip"
            | "validate_id"
    )
}

/// Builds the full `owo-ctl/v1` [`RegisterParams`] for `owo-printd`.
#[must_use]
pub fn build_register_params(
    fleet: &FleetConfig,
    policy: &PolicyConfig,
    paths: &Paths,
) -> RegisterParams {
    let direct_socket = paths.socket_display();
    let direct_socket_path = (!direct_socket.is_empty()
        && direct_socket.len() <= MAX_SUN_PATH_BYTES)
        .then_some(direct_socket);

    RegisterParams {
        service_id: SERVICE_NAME.to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        pid: std::process::id(),
        direct_socket_path,
        capabilities: PRINT_CAPABILITIES
            .iter()
            .map(|cap| (*cap).to_owned())
            .collect(),
        abilities: build_ability_manifest(fleet, policy),
    }
}

/// Builds the canonical `AbilityManifest` (`commands[]`, `events[]`, `surfaces[]`) for `print`.
#[must_use]
pub fn build_ability_manifest(fleet: &FleetConfig, policy: &PolicyConfig) -> AbilityManifest {
    let mut commands = Vec::with_capacity(34);

    for def in catalog::tools() {
        let action = def.name.strip_prefix("owo_print_").unwrap_or(&def.name);
        let name = format!("{SERVICE_NAME}.{action}");
        let is_physical = is_physical_or_plate_gate(&name);
        let requires_approval = matches!(policy.decide(&def.name), ToolDecision::PromptUser);
        let risk_tier = if is_physical {
            RiskTier::Physical
        } else if WRITE_COMMANDS.contains(&name.as_str()) {
            RiskTier::Write
        } else {
            RiskTier::ReadOnly
        };
        let input_schema = value_to_object(def.input_schema);
        let output_schema = output_schema_for(&name);

        let async_job = is_async_job_command(&name);
        let idempotent = risk_tier == RiskTier::ReadOnly;
        commands.push(CommandSpec {
            name,
            description: truncate_chars(&def.description, 512),
            input_schema,
            output_schema,
            risk_tier,
            requires_approval,
            async_job,
            idempotent,
            deprecated: false,
            since_version: None,
        });
    }

    commands.extend(lifecycle_and_fleet_commands());

    let events = vec![
        EventSpec {
            topic: PRINT_JOB_STATE_TOPIC.to_owned(),
            description: "Metadata-only print and slice job state transitions (<= 4 KiB; zero camera JPEGs, G-code, or secrets).".to_owned(),
            payload_schema: Some(value_to_object(json!({
                "type": "object",
                "properties": {
                    "job_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "command": { "type": "string", "minLength": 1, "maxLength": 96 },
                    "printer_id": { "type": "string", "pattern": "^[a-z0-9][a-z0-9_-]{0,31}$" },
                    "state": { "type": "string", "enum": ["queued", "running", "printing", "completed", "failed"] },
                    "progress_pct": { "type": "integer", "minimum": 0, "maximum": 100 },
                    "output_path": { "type": "string", "maxLength": 1024 },
                    "error": { "type": "string", "maxLength": 512 },
                    "ts_unix_ms": { "type": "integer", "minimum": 0 }
                },
                "required": ["state"],
                "additionalProperties": true
            }))),
        },
        EventSpec {
            topic: PRINT_APPROVAL_CHANGED_TOPIC.to_owned(),
            description: "Metadata-only Pillar 5 approval card lifecycle updates (opaque ids and SHA-256 digests only; zero JPEG/3MF blobs or secrets).".to_owned(),
            payload_schema: Some(value_to_object(json!({
                "type": "object",
                "properties": {
                    "approval_id": { "type": "string", "pattern": "^apr_[0-9a-f]{32}$" },
                    "printer_id": { "type": "string", "pattern": "^[a-z0-9][a-z0-9_-]{0,31}$" },
                    "tool": { "type": "string", "minLength": 1, "maxLength": 96 },
                    "status": { "type": "string", "enum": ["pending", "approved", "denied", "expired"] },
                    "danger": { "type": "boolean" },
                    "can_agent_self_approve": { "type": "boolean", "const": false },
                    "camera_status": { "type": "string", "enum": ["fresh", "unavailable", "not_required"] },
                    "camera_snapshot_sha256": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
                    "upload_sha256": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
                    "expires_at_unix_ms": { "type": "integer", "minimum": 0 },
                    "resolved_at_unix_ms": { "type": "integer", "minimum": 0 }
                },
                "required": ["approval_id", "printer_id", "tool", "status", "can_agent_self_approve"],
                "additionalProperties": false
            }))),
        },
    ];

    let mut surfaces = Vec::with_capacity(1 + fleet.printers.len().min(63));
    surfaces.push(SurfaceSpec {
        surface: SERVICE_NAME.to_owned(),
        path: None,
        title: "OwO Print".to_owned(),
        description:
            "Local LAN 3D printer fleet dashboard, telemetry, queue, and Pillar 5 approval cards."
                .to_owned(),
        route_params: Vec::new(),
    });
    for printer in fleet.printers.iter().take(63) {
        let title = truncate_chars(
            if printer.name.is_empty() {
                printer.id.as_str()
            } else {
                &printer.name
            },
            64,
        );
        surfaces.push(SurfaceSpec {
            surface: SERVICE_NAME.to_owned(),
            path: Some(printer.id.as_str().to_owned()),
            title,
            description: format!("Live status, camera, and approvals for {}.", printer.id),
            route_params: Vec::new(),
        });
    }

    AbilityManifest {
        commands,
        events,
        surfaces,
    }
}

/// Builds the 7 lifecycle and fleet commands exposed for unified `owo print <action>` CLI parity.
fn lifecycle_and_fleet_commands() -> Vec<CommandSpec> {
    let empty_obj = value_to_object(json!({
        "type": "object",
        "properties": {},
        "required": [],
        "additionalProperties": false
    }));
    let printer_id_schema = value_to_object(json!({
        "type": "object",
        "properties": {
            "printer_id": { "type": "string", "pattern": "^[a-z0-9][a-z0-9_-]{0,31}$" }
        },
        "required": ["printer_id"],
        "additionalProperties": false
    }));
    let generic_out = value_to_object(json!({ "type": "object" }));

    vec![
        CommandSpec {
            name: "print.version".to_owned(),
            description: "Return owo-printd version and protocol compatibility metadata.".to_owned(),
            input_schema: empty_obj.clone(),
            output_schema: value_to_object(json!({
                "type": "object",
                "properties": {
                    "service": { "type": "string" },
                    "version": { "type": "string" },
                    "pid": { "type": "integer", "minimum": 1 },
                    "protocol_semver": { "type": "string" },
                    "min_protocol_semver": { "type": "string" },
                    "negotiated_semver": { "type": ["string", "null"] },
                    "service_rpc_version": { "type": "integer", "minimum": 1 },
                    "service_rpc_semver": { "type": "string" }
                },
                "required": [
                    "service",
                    "version",
                    "pid",
                    "protocol_semver",
                    "min_protocol_semver",
                    "negotiated_semver",
                    "service_rpc_version",
                    "service_rpc_semver"
                ]
            })),
            risk_tier: RiskTier::ReadOnly,
            requires_approval: false,
            async_job: false,
            idempotent: true,
            deprecated: false,
            since_version: None,
        },
        CommandSpec {
            name: "print.health".to_owned(),
            description: "Return owo-printd health status, uptime, fleet counts, and slicer availability.".to_owned(),
            input_schema: empty_obj.clone(),
            output_schema: value_to_object(json!({
                "type": "object",
                "properties": {
                    "status": { "type": "string" },
                    "service": { "type": "string" },
                    "version": { "type": "string" },
                    "uptime_secs": { "type": "integer", "minimum": 0 },
                    "printers": { "type": "integer", "minimum": 0 },
                    "backends_connected": { "type": "integer", "minimum": 0 },
                    "slicer_available": { "type": "boolean" },
                    "negotiated_semver": { "type": ["string", "null"] }
                },
                "required": ["status", "service", "version", "uptime_secs"]
            })),
            risk_tier: RiskTier::ReadOnly,
            requires_approval: false,
            async_job: false,
            idempotent: true,
            deprecated: false,
            since_version: None,
        },
        CommandSpec {
            name: "print.fleet_list".to_owned(),
            description: "List configured printers from ~/.config/owo/print.toml (never returns access codes).".to_owned(),
            input_schema: empty_obj,
            output_schema: generic_out.clone(),
            risk_tier: RiskTier::ReadOnly,
            requires_approval: false,
            async_job: false,
            idempotent: true,
            deprecated: false,
            since_version: None,
        },
        CommandSpec {
            name: "print.fleet_set_default".to_owned(),
            description: "Set default_printer in ~/.config/owo/print.toml atomically under flock.".to_owned(),
            input_schema: printer_id_schema.clone(),
            output_schema: generic_out.clone(),
            risk_tier: RiskTier::Write,
            requires_approval: false,
            async_job: false,
            idempotent: true,
            deprecated: false,
            since_version: None,
        },
        CommandSpec {
            name: "print.fleet_test".to_owned(),
            description: "Connect to a configured LAN printer, verify credentials/TLS, and print a short status summary.".to_owned(),
            input_schema: printer_id_schema,
            output_schema: generic_out,
            risk_tier: RiskTier::ReadOnly,
            requires_approval: false,
            async_job: false,
            idempotent: true,
            deprecated: false,
            since_version: None,
        },
        CommandSpec {
            name: "print.validate_ip".to_owned(),
            description: "Validate that an IPv4 literal is a pinned RFC 1918 or link-local LAN printer IP.".to_owned(),
            input_schema: value_to_object(json!({
                "type": "object",
                "properties": {
                    "ip": { "type": "string", "minLength": 1, "maxLength": 64 }
                },
                "required": ["ip"],
                "additionalProperties": false
            })),
            output_schema: value_to_object(json!({
                "type": "object",
                "properties": {
                    "valid": { "type": "boolean" },
                    "ip": { "type": "string" }
                },
                "required": ["valid"]
            })),
            risk_tier: RiskTier::ReadOnly,
            requires_approval: false,
            async_job: false,
            idempotent: true,
            deprecated: false,
            since_version: None,
        },
        CommandSpec {
            name: "print.validate_id".to_owned(),
            description: "Validate a canonical printer profile ID.".to_owned(),
            input_schema: value_to_object(json!({
                "type": "object",
                "properties": {
                    "printer_id": { "type": "string", "minLength": 1, "maxLength": 64 }
                },
                "required": ["printer_id"],
                "additionalProperties": false
            })),
            output_schema: value_to_object(json!({
                "type": "object",
                "properties": {
                    "valid": { "type": "boolean" },
                    "printer_id": { "type": "string" }
                },
                "required": ["valid"]
            })),
            risk_tier: RiskTier::ReadOnly,
            requires_approval: false,
            async_job: false,
            idempotent: true,
            deprecated: false,
            since_version: None,
        },
    ]
}

fn output_schema_for(command: &str) -> Map<String, Value> {
    if is_async_job_command(command) {
        return value_to_object(json!({
            "type": "object",
            "properties": {
                "job_id": { "type": "string" },
                "status": { "type": "string", "enum": ["queued"] },
                "event_topic": { "type": "string", "const": PRINT_JOB_STATE_TOPIC }
            },
            "required": ["job_id", "status"]
        }));
    }
    value_to_object(json!({ "type": "object" }))
}

fn value_to_object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}
