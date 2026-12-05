// SPDX-License-Identifier: Apache-2.0

//! `owo-print mcp` policy gating, stdio protocol, daemon bridging, redacted audit, and the
//! `services/print.json` descriptor.

mod common;

use std::fs;
use std::io::Cursor;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use common::{TestDir, TestResult, fleet};
use owo_print_cli::descriptor::{SERVICE_DESCRIPTION, ServiceDescriptor, write_descriptor};
use owo_print_cli::ipc::{UnixIpcListener, serve_rpc_connection};
use owo_print_cli::mcp::{
    MCP_PROTOCOL_VERSION, McpBridge, PolicyTier, load_print_tier, parse_print_tier, tools_for_tier,
};
use owo_print_cli::paths::{DEFAULT_SOCKET_DISPLAY, Paths};
use owo_print_cli::service::PrintService;
use serde_json::{Value, json};

const SENTINEL: &str = "Zq9Sentl";

fn write_policy(paths: &Paths, body: &str, mode: u32) -> TestResult {
    let path = paths.mcp_policy();
    fs::create_dir_all(path.parent().ok_or("no parent")?)?;
    fs::write(&path, body)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

fn policy(print_mode: &str) -> String {
    format!(
        "schema_version = 1\ndefault_action = \"off\"\n\n[services.print]\nmode = \"{print_mode}\"\n"
    )
}

fn bridge(paths: &Paths) -> McpBridge {
    let mut bridge = McpBridge::new(paths);
    bridge.call_timeout = Duration::from_secs(5);
    bridge
}

/// Feeds `requests` as NDJSON and returns every reply line.
fn run(bridge: &McpBridge, requests: &[Value]) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let input: String = requests.iter().map(|r| format!("{r}\n")).collect();
    let mut out = Vec::new();
    bridge.serve(Cursor::new(input), &mut out)?;
    String::from_utf8(out)?
        .lines()
        .map(|l| serde_json::from_str(l).map_err(Into::into))
        .collect()
}

fn tool_count(bridge: &McpBridge) -> Result<usize, Box<dyn std::error::Error>> {
    let replies = run(
        bridge,
        &[json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })],
    )?;
    Ok(replies
        .first()
        .and_then(|r| r["result"]["tools"].as_array())
        .ok_or("no tools array")?
        .len())
}

#[test]
fn policy_parsing_resolves_print_mode_then_default_action_and_fails_closed() {
    assert_eq!(
        parse_print_tier(&policy("read-only")),
        Ok(PolicyTier::ReadOnly)
    );
    assert_eq!(parse_print_tier(&policy("allow")), Ok(PolicyTier::Allow));
    assert_eq!(
        parse_print_tier("schema_version = 1\ndefault_action = \"prompt-user\"\n"),
        Ok(PolicyTier::PromptUser)
    );
    assert_eq!(
        parse_print_tier(
            "schema_version = 1\ndefault_action = \"allow\"\n[services.mux]\nmode = \"off\"\n"
        ),
        Ok(PolicyTier::Allow)
    );
    for bad in [
        "",
        "not toml = = =",
        "default_action = \"allow\"",
        "schema_version = 2\ndefault_action = \"allow\"",
        "schema_version = 1\ndefault_action = \"yolo\"",
        "schema_version = 1\ndefault_action = \"allow\"\n[services.print]\nmode = \"everything\"",
        "schema_version = 1\ndefault_action = \"allow\"\n[services.print]\n",
        "schema_version = 1\ndefault_action = \"allow\"\nservices = 3",
    ] {
        assert!(parse_print_tier(bad).is_err(), "{bad:?} must fail closed");
    }
    assert_eq!(tools_for_tier(PolicyTier::Off).len(), 0);
    assert_eq!(tools_for_tier(PolicyTier::ReadOnly).len(), 8);
    assert!(
        tools_for_tier(PolicyTier::ReadOnly)
            .iter()
            .all(|t| t.read_only)
    );
    assert_eq!(tools_for_tier(PolicyTier::PromptUser).len(), 16);
    assert_eq!(tools_for_tier(PolicyTier::Allow).len(), 16);
}

#[test]
fn tools_list_is_empty_for_missing_malformed_0644_or_symlinked_policy() -> TestResult {
    let dir = TestDir::new()?;
    let paths = Paths::rooted_at(dir.path());
    let bridge = bridge(&paths);

    assert_eq!(tool_count(&bridge)?, 0, "missing policy");
    write_policy(&paths, "schema_version = [", 0o600)?;
    assert_eq!(tool_count(&bridge)?, 0, "malformed policy");
    write_policy(&paths, &policy("allow"), 0o644)?;
    assert_eq!(tool_count(&bridge)?, 0, "0644 policy");
    write_policy(&paths, &policy("allow"), 0o600)?;
    assert_eq!(tool_count(&bridge)?, 16);
    write_policy(&paths, &policy("read-only"), 0o600)?;
    assert_eq!(tool_count(&bridge)?, 8);
    write_policy(&paths, &policy("off"), 0o600)?;
    assert_eq!(tool_count(&bridge)?, 0);

    let real = dir.path().join("real-policy.toml");
    fs::write(&real, policy("allow"))?;
    fs::set_permissions(&real, fs::Permissions::from_mode(0o600))?;
    fs::remove_file(paths.mcp_policy())?;
    symlink(&real, paths.mcp_policy())?;
    assert_eq!(tool_count(&bridge)?, 0, "symlinked policy");
    assert!(load_print_tier(&paths.mcp_policy()).is_err());
    Ok(())
}

#[test]
fn initialize_ping_notifications_and_unknown_methods() -> TestResult {
    let dir = TestDir::new()?;
    let replies = run(
        &bridge(&Paths::rooted_at(dir.path())),
        &[
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2024-11-05" } }),
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
            json!({ "jsonrpc": "2.0", "id": 3, "method": "resources/list" }),
        ],
    )?;
    assert_eq!(replies.len(), 3, "notifications get no reply");
    assert_eq!(
        replies[0]["result"]["protocolVersion"],
        json!(MCP_PROTOCOL_VERSION)
    );
    assert_eq!(
        replies[0]["result"]["serverInfo"]["name"],
        json!("owo-print-mcp")
    );
    assert_eq!(replies[1]["result"], json!({}));
    assert_eq!(replies[2]["error"]["code"], json!(-32601));
    Ok(())
}

#[test]
fn tools_call_bridges_to_the_daemon_and_audits_without_argument_bodies() -> TestResult {
    let dir = TestDir::new()?;
    let paths = Paths::rooted_at(dir.path());
    write_policy(&paths, &policy("read-only"), 0o600)?;

    // The home-rooted socket path can exceed sun_path under CI's long target dir.
    let mut bridge = bridge(&paths);
    bridge.socket_path = dir.path().join("c.sock");
    let listener = UnixIpcListener::bind(&bridge.socket_path)?;
    let service = Arc::new(PrintService::new(fleet()?, paths.snapshot_dir()));
    let server = thread::spawn(move || -> Result<(), String> {
        let (stream, peer) = listener.accept_verified().map_err(|e| e.to_string())?;
        serve_rpc_connection(stream, &peer, service.as_ref()).map_err(|e| e.to_string())
    });

    let replies = run(
        &bridge,
        &[
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": { "name": "owo_print_list_printers", "arguments": {} } }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": { "name": "owo_print_send_gcode",
                                "arguments": { "printer_id": "h2c-desk", "lines": [format!("M117 {SENTINEL}")] } } }),
            json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": { "name": SENTINEL, "arguments": { "access_code": SENTINEL } } }),
            json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {} }),
        ],
    )?;
    server.join().map_err(|_| "server panicked")??;

    let listed: Value = serde_json::from_str(
        replies[0]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("no text")?,
    )?;
    assert_eq!(listed["printers"][1]["id"], json!("p1s-shelf"));
    assert_eq!(replies[0]["result"]["isError"], json!(false));
    assert_eq!(
        replies[1]["error"]["code"],
        json!(-32003),
        "physical tool hidden under read-only"
    );
    assert_eq!(replies[2]["error"]["code"], json!(-32003));
    assert_eq!(replies[3]["error"]["code"], json!(-32602));

    let audit_path = paths.audit_log();
    let audit = fs::read_to_string(&audit_path)?;
    assert_eq!(fs::metadata(&audit_path)?.mode() & 0o777, 0o600);
    assert_eq!(
        fs::metadata(audit_path.parent().ok_or("no parent")?)?.mode() & 0o777,
        0o700
    );
    assert!(
        !audit.contains(SENTINEL),
        "audit must never carry argument bodies or unknown names"
    );
    let entries: Vec<Value> = audit
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["tool"], json!("owo_print_list_printers"));
    assert_eq!(entries[0]["decision"], json!("allow"));
    assert_eq!(entries[1]["decision"], json!("denied"));
    assert_eq!(entries[2]["tool"], json!("<unknown>"));
    for entry in &entries {
        assert_eq!(entry["service"], json!("print"));
        assert_eq!(entry["redacted"], json!(true));
        assert!(entry["arg_bytes"].as_u64().is_some());
        let keys: Vec<&str> = entry
            .as_object()
            .ok_or("not object")?
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys.len(), 7, "unexpected audit keys: {keys:?}");
    }
    Ok(())
}

#[test]
fn tools_call_reports_unreachable_daemon_as_tool_error() -> TestResult {
    let dir = TestDir::new()?;
    let paths = Paths::rooted_at(dir.path());
    write_policy(&paths, &policy("prompt-user"), 0o600)?;
    let replies = run(
        &bridge(&paths),
        &[json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                  "params": { "name": "owo_print_pause_print", "arguments": { "printer_id": "h2c-desk" } } })],
    )?;
    assert_eq!(replies[0]["result"]["isError"], json!(true));
    let audit = fs::read_to_string(paths.audit_log())?;
    assert!(audit.contains("\"decision\":\"error\""));
    Ok(())
}

#[test]
fn descriptor_is_0600_in_0700_dir_and_matches_service_descriptor_shape() -> TestResult {
    let dir = TestDir::new()?;
    let paths = Paths::rooted_at(dir.path());
    let written = write_descriptor(&paths)?;
    let path = paths.service_descriptor();
    assert_eq!(fs::metadata(&path)?.mode() & 0o777, 0o600);
    assert_eq!(
        fs::metadata(path.parent().ok_or("no parent")?)?.mode() & 0o777,
        0o700
    );

    let parsed: ServiceDescriptor = serde_json::from_str(&fs::read_to_string(&path)?)?;
    assert_eq!(parsed, written);
    assert_eq!(parsed.service, "print");
    assert_eq!(parsed.description.as_deref(), Some(SERVICE_DESCRIPTION));
    assert_eq!(Path::new(&parsed.socket_path), paths.socket());

    write_descriptor(&paths)?;
    assert_eq!(
        fs::read_dir(path.parent().ok_or("no parent")?)?.count(),
        1,
        "no temp files left"
    );

    let user_home = Paths {
        home: dir.path().to_path_buf(),
        is_user_home: true,
    };
    assert_eq!(user_home.socket_display(), DEFAULT_SOCKET_DISPLAY);

    fs::remove_file(&path)?;
    symlink(dir.path().join("elsewhere.json"), &path)?;
    assert!(
        write_descriptor(&paths).is_err(),
        "must refuse to replace a symlink"
    );
    Ok(())
}
