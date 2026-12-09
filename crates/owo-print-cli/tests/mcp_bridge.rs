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
use owo_print_cli::daemon::with_configured_socket;
use owo_print_cli::descriptor::{SERVICE_DESCRIPTION, ServiceDescriptor, write_descriptor};
use owo_print_cli::ipc::{UnixIpcListener, serve_rpc_connection};
use owo_print_cli::mcp::{
    AuditSettings, MCP_PROTOCOL_VERSION, McpBridge, PolicyTier, load_policy, parse_policy,
    tools_for_tier,
};
use owo_print_cli::paths::{DEFAULT_SOCKET_DISPLAY, Paths};
use owo_print_cli::service::PrintService;
use serde_json::{Value, json};

/// Distinctive token planted in arguments; finding it in the audit log means a leak.
const SENTINEL: &str = "Zq9Sentl";

/// Writes `body` as the MCP policy file with permission bits `mode`.
fn write_policy(paths: &Paths, body: &str, mode: u32) -> TestResult {
    let path = paths.mcp_policy();
    fs::create_dir_all(path.parent().ok_or("no parent")?)?;
    fs::write(&path, body)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// Minimal valid policy: `default_action = "off"` and `[services.print] mode = print_mode`.
fn policy(print_mode: &str) -> String {
    format!(
        "schema_version = 1\ndefault_action = \"off\"\n\n[services.print]\nmode = \"{print_mode}\"\n"
    )
}

/// Bridge on `paths` with a 5 s daemon call timeout.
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

/// Number of tools `tools/list` advertises under the current policy.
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

/// Effective print tier `parse_policy` resolves from `raw`.
fn parse_print_tier(raw: &str) -> Result<PolicyTier, String> {
    parse_policy(raw).map(|p| p.tier)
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
    assert_eq!(
        parse_print_tier(
            "schema_version = 1\ndefault_action = \"allow\"\n[services.macros]\nmode = \"read-only\"\n"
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
        // Unknown keys anywhere the schema is closed.
        "schema_version = 1\ndefault_action = \"allow\"\nservcies = {}",
        "schema_version = 1\ndefault_action = \"allow\"\n[services.printer]\nmode = \"allow\"",
        "schema_version = 1\ndefault_action = \"allow\"\n[services.print]\nmode = \"allow\"\nyolo = true",
        "schema_version = 1\ndefault_action = \"allow\"\n[audit]\nverbose = true",
        // Schema consts that must hold.
        "schema_version = 1\ndefault_action = \"allow\"\nfail_closed_on_invalid = false",
        "schema_version = 1\ndefault_action = \"allow\"\nimmutable_via_mcp = false",
        "schema_version = 1\ndefault_action = \"allow\"\n[services.print]\nmode = \"allow\"\nrequire_approval_for_physical_actions = false",
        "schema_version = 1\ndefault_action = \"allow\"\n[services.print]\nmode = \"allow\"\nallow_unapproved_start_print = true",
        "schema_version = 1\ndefault_action = \"allow\"\n[services.print]\nmode = \"allow\"\nallow_unapproved_temps = true",
        "schema_version = 1\ndefault_action = \"allow\"\n[services.print]\nmode = \"allow\"\nallow_unapproved_stop_print = true",
        "schema_version = 1\ndefault_action = \"allow\"\n[services.print]\nmode = \"allow\"\nallow_unapproved_gcode = true",
        "schema_version = 1\ndefault_action = \"allow\"\n[services.print]\nmode = \"allow\"\nallow_public_ip_connections = true",
        "schema_version = 1\ndefault_action = \"allow\"\n[audit]\nmax_file_bytes = 10",
        "schema_version = 1\ndefault_action = \"allow\"\n[audit]\nretention_days = 0",
        "schema_version = 1\ndefault_action = \"allow\"\n[audit]\nretention_days = 91",
        // Audit log paths outside the schema's intent.
        "schema_version = 1\ndefault_action = \"allow\"\n[audit]\nlog_path = \"\"",
        "schema_version = 1\ndefault_action = \"allow\"\n[audit]\nlog_path = \"audit.jsonl\"",
        "schema_version = 1\ndefault_action = \"allow\"\n[audit]\nlog_path = \"~other/audit.jsonl\"",
        "schema_version = 1\ndefault_action = \"allow\"\n[audit]\nlog_path = \"~/../audit.jsonl\"",
        "schema_version = 1\ndefault_action = \"allow\"\n[audit]\nlog_path = \"/var/../etc/audit.jsonl\"",
        "schema_version = 1\ndefault_action = \"allow\"\n[audit]\nlog_path = \"~/.ssh/authorized_keys\"",
        "schema_version = 1\ndefault_action = \"allow\"\n[audit]\nlog_path = \"~/a\\nb.jsonl\"",
        "schema_version = 1\ndefault_action = \"allow\"\n[audit]\nlog_path = \"~//etc/audit.jsonl\"",
    ] {
        assert!(parse_print_tier(bad).is_err(), "{bad:?} must fail closed");
    }
    let full = parse_policy(
        "schema_version = 1\ndefault_action = \"off\"\nfail_closed_on_invalid = true\n\
         immutable_via_mcp = true\n[services.print]\nmode = \"prompt-user\"\n\
         require_approval_for_physical_actions = true\nallow_unapproved_gcode = false\n\
         [services.control]\nmode = \"prompt-user\"\n[profiles.ci]\ndescription = \"x\"\n\
         [audit]\nenabled = false\nmax_file_bytes = 65536\nredact_arguments = true\n\
         log_path = \"~/logs/mcp.jsonl\"\nretention_days = 30\n",
    );
    assert_eq!(
        full.map(|p| (p.tier, p.audit)),
        Ok((
            PolicyTier::PromptUser,
            AuditSettings {
                enabled: false,
                max_file_bytes: 65_536,
                log_path: Some("~/logs/mcp.jsonl".to_owned()),
                retention_days: 30,
            }
        ))
    );
    assert_eq!(tools_for_tier(PolicyTier::Off).len(), 0);
    assert_eq!(tools_for_tier(PolicyTier::ReadOnly).len(), 14);
    assert!(
        tools_for_tier(PolicyTier::ReadOnly)
            .iter()
            .all(|t| t.read_only)
    );
    assert_eq!(tools_for_tier(PolicyTier::PromptUser).len(), 27);
    assert_eq!(tools_for_tier(PolicyTier::Allow).len(), 27);
}

#[test]
fn policy_accepts_services_maker_and_unknown_services_still_fail_closed() -> TestResult {
    let shared_with_maker = "schema_version = 1\ndefault_action = \"off\"\n\
        [services.print]\nmode = \"read-only\"\n\
        [services.maker]\nmode = \"prompt-user\"\n";
    assert_eq!(
        parse_print_tier(shared_with_maker),
        Ok(PolicyTier::ReadOnly)
    );
    assert_eq!(
        parse_print_tier(
            "schema_version = 1\ndefault_action = \"prompt-user\"\n\
             [services.maker]\nmode = \"read-only\"\n"
        ),
        Ok(PolicyTier::PromptUser)
    );

    let unknown_service = "schema_version = 1\ndefault_action = \"allow\"\n\
        [services.print]\nmode = \"read-only\"\n\
        [services.maker]\nmode = \"prompt-user\"\n\
        [services.unknown_service]\nmode = \"off\"\n";
    assert!(
        parse_print_tier(unknown_service).is_err(),
        "unknown service key must fail closed"
    );

    let dir = TestDir::new()?;
    let paths = Paths::rooted_at(dir.path());
    let bridge = bridge(&paths);
    write_policy(&paths, shared_with_maker, 0o600)?;
    assert_eq!(tool_count(&bridge)?, 14);

    write_policy(&paths, unknown_service, 0o600)?;
    assert_eq!(tool_count(&bridge)?, 0);
    Ok(())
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
    assert_eq!(tool_count(&bridge)?, 27);
    write_policy(&paths, &policy("read-only"), 0o600)?;
    assert_eq!(tool_count(&bridge)?, 14);
    write_policy(&paths, &policy("off"), 0o600)?;
    assert_eq!(tool_count(&bridge)?, 0);

    let real = dir.path().join("real-policy.toml");
    fs::write(&real, policy("allow"))?;
    fs::set_permissions(&real, fs::Permissions::from_mode(0o600))?;
    fs::remove_file(paths.mcp_policy())?;
    symlink(&real, paths.mcp_policy())?;
    assert_eq!(tool_count(&bridge)?, 0, "symlinked policy");
    assert!(load_policy(&paths.mcp_policy()).is_err());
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
    let service = Arc::new(PrintService::new(fleet()?, &paths));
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
        home: Path::new("/var/empty").to_path_buf(),
        is_user_home: true,
        config_dir_override: None,
        socket_override: None,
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

/// One `ping` JSON-RPC request with `id`, without the trailing newline.
fn ping_request(id: u64) -> String {
    format!(
        "{}",
        json!({ "jsonrpc": "2.0", "id": id, "method": "ping" })
    )
}

#[test]
fn oversized_stdin_line_is_discarded_whole_before_resuming() -> TestResult {
    let dir = TestDir::new()?;
    let bridge = bridge(&Paths::rooted_at(dir.path()));
    // A request smuggled after 1 MiB of padding on the same line must never run.
    let input = format!(
        "{}{}\n{}\n",
        "x".repeat(owo_print_cli::ipc::MAX_FRAME_BYTES + 10),
        ping_request(7),
        ping_request(8)
    );
    let mut out = Vec::new();
    bridge.serve(Cursor::new(input), &mut out)?;
    let replies: Vec<Value> = String::from_utf8(out)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(replies.len(), 2, "{replies:?}");
    assert_eq!(replies[0]["error"]["code"], json!(-32700));
    assert_eq!(replies[1]["id"], json!(8));
    Ok(())
}

/// Reader whose every read fails, standing in for a closed stdin.
struct FailingReader;

impl std::io::Read for FailingReader {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("stdin gone"))
    }
}

#[test]
fn stdin_io_error_ends_the_loop_instead_of_spinning() -> TestResult {
    let dir = TestDir::new()?;
    let bridge = bridge(&Paths::rooted_at(dir.path()));
    let mut out = Vec::new();
    assert!(
        bridge
            .serve(std::io::BufReader::new(FailingReader), &mut out)
            .is_err()
    );
    assert!(out.is_empty());
    Ok(())
}

/// `tools/call` for `owo_print_pause_print`, a physical tool a read-only policy denies.
fn denied_call() -> Value {
    json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "owo_print_pause_print", "arguments": {} } })
}

#[test]
fn audit_honors_enabled_and_rotates_at_max_file_bytes() -> TestResult {
    let dir = TestDir::new()?;
    let paths = Paths::rooted_at(dir.path());
    let bridge = bridge(&paths);
    let audit = paths.audit_log();

    write_policy(
        &paths,
        "schema_version = 1\ndefault_action = \"read-only\"\n[audit]\nenabled = false\n",
        0o600,
    )?;
    run(&bridge, &[denied_call()])?;
    assert!(!audit.exists(), "audit.enabled = false writes nothing");

    write_policy(
        &paths,
        "schema_version = 1\ndefault_action = \"read-only\"\n[audit]\nmax_file_bytes = 65536\n",
        0o600,
    )?;
    run(&bridge, &[denied_call()])?;
    let one_line = fs::metadata(&audit)?.len();
    let lines_per_file = 65_536 / one_line;
    let calls: Vec<Value> = (0..=lines_per_file).map(|_| denied_call()).collect();
    run(&bridge, &calls)?;
    let mut rotated = audit.as_os_str().to_owned();
    rotated.push(".1");
    assert!(fs::metadata(&rotated)?.len() <= 65_536);
    assert!(fs::metadata(&audit)?.len() <= 65_536);
    assert!(fs::metadata(&audit)?.len() >= one_line);
    Ok(())
}

#[test]
fn audit_refuses_an_existing_log_that_is_not_private() -> TestResult {
    let dir = TestDir::new()?;
    let paths = Paths::rooted_at(dir.path());
    let audit = paths.audit_log();
    let parent = audit.parent().ok_or("no parent")?;
    fs::create_dir_all(parent)?;
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    fs::write(&audit, b"")?;
    fs::set_permissions(&audit, fs::Permissions::from_mode(0o644))?;
    write_policy(&paths, &policy("read-only"), 0o600)?;

    run(&bridge(&paths), &[denied_call()])?;
    assert_eq!(
        fs::read(&audit)?,
        b"",
        "a 0644 audit log must not be appended to"
    );
    Ok(())
}

/// One audit JSONL line stamped `age_days` ago.
fn aged_entry(age_days: u64, tool: &str) -> Result<String, Box<dyn std::error::Error>> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    let ts = now.as_secs().saturating_sub(age_days * 86_400);
    Ok(format!("{{\"ts\":{ts},\"tool\":\"{tool}\"}}\n"))
}

/// Creates `path` as a `0600` file holding `body` inside a `0700` parent.
fn write_private(path: &Path, body: &str) -> TestResult {
    let parent = path.parent().ok_or("no parent")?;
    fs::create_dir_all(parent)?;
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    fs::write(path, body)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[test]
fn audit_honors_log_path_under_home_and_absolute() -> TestResult {
    let dir = TestDir::new()?;
    let paths = Paths::rooted_at(dir.path());
    let bridge = bridge(&paths);

    write_policy(
        &paths,
        "schema_version = 1\ndefault_action = \"read-only\"\n[audit]\nlog_path = \"~/logs/mcp.jsonl\"\n",
        0o600,
    )?;
    run(&bridge, &[denied_call()])?;
    let custom = dir.path().join("logs").join("mcp.jsonl");
    assert!(fs::read_to_string(&custom)?.contains("owo_print_pause_print"));
    assert_eq!(fs::metadata(&custom)?.mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(dir.path().join("logs"))?.mode() & 0o777, 0o700);
    assert!(!paths.audit_log().exists(), "default path must stay unused");

    let absolute = dir.path().join("abs").join("audit.jsonl");
    write_policy(
        &paths,
        &format!(
            "schema_version = 1\ndefault_action = \"read-only\"\n[audit]\nlog_path = \"{}\"\n",
            absolute.display()
        ),
        0o600,
    )?;
    run(&bridge, &[denied_call()])?;
    assert!(fs::read_to_string(&absolute)?.contains("owo_print_pause_print"));
    Ok(())
}

#[test]
fn audit_refuses_a_symlinked_log_path_dir() -> TestResult {
    let dir = TestDir::new()?;
    let paths = Paths::rooted_at(dir.path());
    let real = dir.path().join("real");
    fs::create_dir_all(&real)?;
    fs::set_permissions(&real, fs::Permissions::from_mode(0o700))?;
    symlink(&real, dir.path().join("logs"))?;
    write_policy(
        &paths,
        "schema_version = 1\ndefault_action = \"read-only\"\n[audit]\nlog_path = \"~/logs/mcp.jsonl\"\n",
        0o600,
    )?;

    run(&bridge(&paths), &[denied_call()])?;
    assert_eq!(
        fs::read_dir(&real)?.count(),
        0,
        "symlinked dir must not be written through"
    );

    symlink(&real, dir.path().join("up"))?;
    write_policy(
        &paths,
        "schema_version = 1\ndefault_action = \"read-only\"\n[audit]\nlog_path = \"~/up/sub/mcp.jsonl\"\n",
        0o600,
    )?;
    run(&bridge(&paths), &[denied_call()])?;
    assert_eq!(
        fs::read_dir(&real)?.count(),
        0,
        "symlinked ancestor must not be written through"
    );
    Ok(())
}

#[test]
fn audit_prunes_entries_older_than_retention_days() -> TestResult {
    let dir = TestDir::new()?;
    let paths = Paths::rooted_at(dir.path());
    let audit = paths.audit_log();
    let rotated = std::path::PathBuf::from(format!("{}.1", audit.display()));
    write_private(
        &rotated,
        &format!(
            "{}{}",
            aged_entry(40, "old_rotated")?,
            aged_entry(35, "mid_rotated")?
        ),
    )?;
    write_private(
        &audit,
        &format!(
            "{}{}",
            aged_entry(31, "old_live")?,
            aged_entry(29, "fresh_live")?
        ),
    )?;
    write_policy(
        &paths,
        "schema_version = 1\ndefault_action = \"read-only\"\n[audit]\nretention_days = 30\n",
        0o600,
    )?;

    run(&bridge(&paths), &[denied_call()])?;
    let kept = fs::read_to_string(&rotated)?;
    assert!(
        !audit.exists(),
        "an expired live log rotates instead of being rewritten"
    );
    for gone in ["old_rotated", "mid_rotated", "old_live"] {
        assert!(!kept.contains(gone), "{gone} must be pruned: {kept}");
    }
    assert!(kept.contains("fresh_live") && kept.contains("owo_print_pause_print"));
    assert_eq!(fs::metadata(&rotated)?.mode() & 0o777, 0o600);

    run(&bridge(&paths), &[denied_call()])?;
    assert!(fs::read_to_string(&audit)?.contains("owo_print_pause_print"));
    Ok(())
}

#[test]
fn audit_line_is_written_even_when_retention_cannot_prune() -> TestResult {
    let dir = TestDir::new()?;
    let paths = Paths::rooted_at(dir.path());
    let audit = paths.audit_log();
    let rotated = std::path::PathBuf::from(format!("{}.1", audit.display()));
    write_private(&rotated, &aged_entry(40, "old_rotated")?)?;
    fs::set_permissions(&rotated, fs::Permissions::from_mode(0o644))?;
    write_policy(&paths, &policy("read-only"), 0o600)?;

    run(&bridge(&paths), &[denied_call()])?;
    assert!(fs::read_to_string(&audit)?.contains("owo_print_pause_print"));
    assert!(
        fs::read_to_string(&rotated)?.contains("old_rotated"),
        "0644 .1 left untouched"
    );
    Ok(())
}

#[test]
fn owo_config_dir_override_moves_policy_and_descriptor() {
    let paths = Paths {
        home: Path::new("/h").to_path_buf(),
        is_user_home: false,
        config_dir_override: Some(Path::new("/cfg").to_path_buf()),
        socket_override: None,
    };
    assert_eq!(paths.mcp_policy(), Path::new("/cfg/mcp-policy.toml"));
    assert_eq!(paths.print_config(), Path::new("/cfg/print.toml"));
    assert_eq!(
        paths.service_descriptor(),
        Path::new("/cfg/services/print.json")
    );
    assert_eq!(
        paths.socket(),
        Path::new("/h/Library/Application Support/owo/print/control.sock")
    );
}

#[test]
fn daemon_socket_path_moves_bind_descriptor_and_bridge() -> TestResult {
    let dir = TestDir::new()?;
    let paths = Paths::rooted_at(dir.path()).with_socket_path(Some("~/run/owo/p.sock"))?;
    let expected = dir.path().join("run/owo/p.sock");
    assert_eq!(paths.socket(), expected);
    assert_eq!(Path::new(&paths.socket_display()), expected);
    assert_eq!(McpBridge::new(&paths).socket_path, expected);
    assert_eq!(Path::new(&write_descriptor(&paths)?.socket_path), expected);

    let listener = UnixIpcListener::bind(&paths.socket())?;
    let parent = expected.parent().ok_or("no parent")?;
    assert_eq!(fs::metadata(parent)?.mode() & 0o777, 0o700);
    assert_eq!(fs::symlink_metadata(&expected)?.mode() & 0o777, 0o600);
    drop(listener);

    let config = Paths::rooted_at(dir.path()).print_config();
    fs::create_dir_all(config.parent().ok_or("no parent")?)?;
    fs::write(
        &config,
        "schema_version = 1\n[daemon]\nsocket_path = \"~/run/owo/p.sock\"\n",
    )?;
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
    let configured = with_configured_socket(Paths::rooted_at(dir.path()))?;
    assert_eq!(
        configured.socket(),
        expected,
        "mcp and queue dial the daemon's socket"
    );

    let unset = Paths::rooted_at(dir.path()).with_socket_path(None)?;
    assert_eq!(unset.socket(), Paths::rooted_at(dir.path()).socket());
    Ok(())
}

#[test]
fn bad_daemon_socket_paths_fail_closed() -> TestResult {
    let dir = TestDir::new()?;
    let real = dir.path().join("real");
    fs::create_dir_all(&real)?;
    symlink(&real, dir.path().join("link"))?;
    let link = dir.path().join("link/p.sock");
    let bad = [
        "relative/p.sock".to_owned(),
        "~user/p.sock".to_owned(),
        format!("{}/../p.sock", dir.path().display()),
        format!("{}/a\u{7}.sock", dir.path().display()),
        link.display().to_string(),
    ];
    for raw in bad {
        assert!(
            Paths::rooted_at(dir.path())
                .with_socket_path(Some(&raw))
                .is_err(),
            "{raw} must be refused"
        );
    }
    Ok(())
}
