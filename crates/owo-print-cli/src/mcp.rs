// SPDX-License-Identifier: Apache-2.0

//! `owo-print mcp`: stdio MCP (`2025-03-26`) bridge to `owo-printd` over Service RPC v1.
//!
//! Fails closed: a missing, malformed, symlinked, or non-`0600` `mcp-policy.toml` exposes
//! zero tools. Every `tools/call` appends a redacted line (no argument bodies) to the audit log.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use owo_print_slicer::DEFAULT_SLICE_TIMEOUT_SECS;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::catalog;
use crate::descriptor::SERVICE_NAME;
use crate::ipc::{
    IpcError, RpcClient, ServiceToolDef, ToolCallResult, ToolContent, read_frame_bytes, write_frame,
};
use crate::paths::Paths;
use crate::secure_fs::{ensure_private_dir, euid, read_private_file, write_atomic_private};

/// MCP spec revision this bridge speaks, returned from `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Read cap for `mcp-policy.toml`; a real policy is a few hundred bytes, so 64 KiB only
/// stops a planted huge file from being read into memory.
const MAX_POLICY_BYTES: u64 = 64 * 1024;

/// Covers the slowest tool (`slice_model`, 300 s slicer timeout) plus margin.
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(DEFAULT_SLICE_TIMEOUT_SECS + 30);

/// `mcp-policy.schema.json` `policyTier`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyTier {
    /// No tools listed or callable.
    Off,
    /// Read-only telemetry, snapshot, and slicing tools only.
    ReadOnly,
    /// Every non-destructive tool; physical actions still stage an approval card.
    PromptUser,
    /// Same tool set as `PromptUser`: the bridge never lets a policy skip the approval card.
    Allow,
}

/// `[audit]` settings honored by the bridge. Argument bodies are always redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditSettings {
    /// When false, `tools/call` writes no audit line.
    pub enabled: bool,
    /// The log rotates to `<path>.1` before a write would exceed this.
    pub max_file_bytes: u64,
    /// Validated `~/…` or absolute `.jsonl` path; `None` means `Paths::audit_log`.
    pub log_path: Option<String>,
    /// Entries older than this many days are pruned from the log and `<path>.1`.
    pub retention_days: u32,
}

impl Default for AuditSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            max_file_bytes: DEFAULT_AUDIT_MAX_BYTES,
            log_path: None,
            retention_days: DEFAULT_AUDIT_RETENTION_DAYS,
        }
    }
}

/// What the bridge needs from `mcp-policy.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Effective `print` tier: `services.print.mode`, else `default_action`.
    pub tier: PolicyTier,
    /// `[audit]` table, or defaults when it is absent.
    pub audit: AuditSettings,
}

/// Audit log size before rotation when `[audit]` omits `max_file_bytes`; the schema default.
const DEFAULT_AUDIT_MAX_BYTES: u64 = 5 * 1024 * 1024;

/// Schema default for `audit.retention_days`.
const DEFAULT_AUDIT_RETENTION_DAYS: u32 = 14;

/// Schema maximum for `audit.max_file_bytes`; also the read cap when pruning `<path>.1`.
const MAX_AUDIT_FILE_BYTES: u64 = 52_428_800;

/// Serde default for booleans the schema defaults to `true`.
fn yes() -> bool {
    true
}

/// Serde default for `audit.max_file_bytes`.
fn default_audit_max() -> u64 {
    DEFAULT_AUDIT_MAX_BYTES
}

/// Serde default for `audit.retention_days`.
fn default_audit_retention() -> u32 {
    DEFAULT_AUDIT_RETENTION_DAYS
}

/// Raw `mcp-policy.toml`, mirroring `mcp-policy.schema.json` closely enough that unknown keys
/// and `const` violations fail closed.
///
/// Other services' tables are owo-control's to validate, so they parse as opaque tables.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    /// Must be `1`; checked in `parse_policy`.
    schema_version: i64,
    /// Tier for `print` when `services.print` is absent.
    default_action: PolicyTier,
    /// Schema `const true`; `false` is rejected.
    #[serde(default = "yes")]
    fail_closed_on_invalid: bool,
    /// Schema `const true`; `false` is rejected.
    #[serde(default = "yes")]
    immutable_via_mcp: bool,
    /// Per-service overrides.
    #[serde(default)]
    services: ServicesPolicy,
    /// Accepted so a valid shared policy parses; unused by the print bridge.
    #[serde(default)]
    #[allow(dead_code)]
    profiles: Option<toml::Table>,
    /// Audit log settings; defaults apply when absent.
    #[serde(default)]
    audit: Option<AuditPolicy>,
}

/// `[services]`: only `print` is read. The other known service tables are accepted unparsed,
/// and a typo'd service name still fails closed.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct ServicesPolicy {
    /// The print service's override; the only table this bridge reads.
    print: Option<PrintPolicy>,
    /// Accepted unparsed; owo-control validates it.
    control: Option<toml::Table>,
    /// Accepted unparsed; owo-control validates it.
    mux: Option<toml::Table>,
    /// Accepted unparsed; owo-control validates it.
    speak: Option<toml::Table>,
    /// Accepted unparsed; owo-control validates it.
    hardware: Option<toml::Table>,
    /// Accepted unparsed; owo-control validates it.
    macros: Option<toml::Table>,
    /// Accepted unparsed; owo-control validates it.
    config: Option<toml::Table>,
    /// Accepted unparsed; owo-control validates it.
    harness: Option<toml::Table>,
    /// Accepted unparsed; owo-control validates it.
    maker: Option<toml::Table>,
}

/// `[services.print]`. Every waiver flag is a schema `const` that `parse_policy` rejects when
/// set to the unsafe value, so a policy can narrow the tier but never skip approval or LAN-only.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrintPolicy {
    /// Effective tier for print tools, overriding `default_action`.
    mode: PolicyTier,
    /// Must stay `true`.
    #[serde(default = "yes")]
    require_approval_for_physical_actions: bool,
    /// Must stay `false`.
    #[serde(default)]
    allow_unapproved_start_print: bool,
    /// Must stay `false`.
    #[serde(default)]
    allow_unapproved_temps: bool,
    /// Must stay `false`.
    #[serde(default)]
    allow_unapproved_stop_print: bool,
    /// Must stay `false`.
    #[serde(default)]
    allow_unapproved_gcode: bool,
    /// Must stay `false`: printer traffic is LAN-only.
    #[serde(default)]
    allow_public_ip_connections: bool,
}

/// `[audit]`. `redact_arguments` parses so a valid shared policy is accepted, but argument
/// bodies are always redacted. A `log_path` outside `valid_log_path` fails the policy closed
/// even where the schema would accept it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct AuditPolicy {
    /// Turns audit lines on or off.
    #[serde(default = "yes")]
    enabled: bool,
    /// Log location; `parse_policy` checks it with `valid_log_path`.
    log_path: Option<String>,
    /// Ignored: argument bodies are never logged.
    redact_arguments: Option<bool>,
    /// Rotation threshold; `parse_policy` bounds it to 64 KiB..=50 MiB.
    #[serde(default = "default_audit_max")]
    max_file_bytes: u64,
    /// Prune age; `parse_policy` bounds it to 1..=90.
    #[serde(default = "default_audit_retention")]
    retention_days: u32,
}

/// `~/…` or absolute, ending in a `.jsonl` file name, at most 512 bytes, with no `..` or
/// control characters. The `.jsonl` rule keeps the policy from pointing appends and prunes
/// at an unrelated owner-only file.
fn valid_log_path(raw: &str) -> bool {
    let rest = raw.strip_prefix("~/");
    let path = Path::new(rest.unwrap_or(raw));
    // `~//abs` would join past home, so a `~/` remainder must be relative.
    path.is_absolute() != rest.is_some()
        && raw.len() <= 512
        && path.extension().is_some_and(|ext| ext == "jsonl")
        && !path.components().any(|c| c == Component::ParentDir)
        && !raw.bytes().any(|b| b < 0x20 || b == 0x7F)
}

/// Parses policy TOML, failing on unknown keys and on any schema `const` violation.
pub fn parse_policy(raw: &str) -> Result<Policy, String> {
    let file: PolicyFile = toml::from_str(raw)
        .map_err(|err| format!("mcp-policy.toml is invalid: {}", err.message()))?;
    if file.schema_version != 1 {
        return Err("mcp-policy.toml schema_version must be 1".to_owned());
    }
    if !file.fail_closed_on_invalid || !file.immutable_via_mcp {
        return Err(
            "mcp-policy.toml fail_closed_on_invalid and immutable_via_mcp must be true".to_owned(),
        );
    }
    let tier = match file.services.print {
        None => file.default_action,
        Some(p) => {
            let unsafe_flags = !p.require_approval_for_physical_actions
                || p.allow_unapproved_start_print
                || p.allow_unapproved_temps
                || p.allow_unapproved_stop_print
                || p.allow_unapproved_gcode
                || p.allow_public_ip_connections;
            if unsafe_flags {
                return Err(
                    "mcp-policy.toml services.print may not waive approval or LAN-only rules"
                        .to_owned(),
                );
            }
            p.mode
        }
    };
    let audit = match file.audit {
        None => AuditSettings::default(),
        Some(a) => {
            if !(65_536..=MAX_AUDIT_FILE_BYTES).contains(&a.max_file_bytes) {
                return Err(
                    "mcp-policy.toml audit.max_file_bytes must be 65536..=52428800".to_owned(),
                );
            }
            if !(1..=90).contains(&a.retention_days) {
                return Err("mcp-policy.toml audit.retention_days must be 1..=90".to_owned());
            }
            if a.log_path.as_deref().is_some_and(|p| !valid_log_path(p)) {
                return Err(
                    "mcp-policy.toml audit.log_path must be an absolute or ~/ .jsonl path without '..'"
                        .to_owned(),
                );
            }
            AuditSettings {
                enabled: a.enabled,
                max_file_bytes: a.max_file_bytes,
                log_path: a.log_path,
                retention_days: a.retention_days,
            }
        }
    };
    Ok(Policy { tier, audit })
}

/// Loads the policy fail-closed; the error says why the tier collapsed to `off`.
pub fn load_policy(path: &Path) -> Result<Policy, String> {
    match read_private_file(path, MAX_POLICY_BYTES) {
        Ok(Some(raw)) => parse_policy(&raw),
        Ok(None) => Err(format!("{} not found", path.display())),
        Err(err) => Err(err.to_string()),
    }
}

/// Tools visible at `tier`: none when `off`, read tools only when `read-only`, every
/// non-destructive tool otherwise.
#[must_use]
pub fn tools_for_tier(tier: PolicyTier) -> Vec<ServiceToolDef> {
    catalog::tools()
        .into_iter()
        .filter(|t| match tier {
            PolicyTier::Off => false,
            PolicyTier::ReadOnly => t.read_only,
            PolicyTier::PromptUser | PolicyTier::Allow => !t.destructive,
        })
        .collect()
}

/// Stdio MCP server forwarding permitted tool calls to the daemon socket.
#[derive(Debug, Clone)]
pub struct McpBridge {
    /// `mcp-policy.toml`, re-read on every `tools/list` and `tools/call` so edits apply live.
    pub policy_path: PathBuf,
    /// Default JSONL audit log when the policy sets no `audit.log_path`.
    pub audit_path: PathBuf,
    /// Root that a `~/` `audit.log_path` resolves against.
    pub home: PathBuf,
    /// `owo-printd` control socket.
    pub socket_path: PathBuf,
    /// Per-call RPC read/write timeout.
    pub call_timeout: Duration,
}

impl McpBridge {
    /// Bridge on the standard paths with `DEFAULT_CALL_TIMEOUT`.
    #[must_use]
    pub fn new(paths: &Paths) -> Self {
        Self {
            policy_path: paths.mcp_policy(),
            audit_path: paths.audit_log(),
            home: paths.home.clone(),
            socket_path: paths.socket(),
            call_timeout: DEFAULT_CALL_TIMEOUT,
        }
    }

    /// Serves NDJSON JSON-RPC 2.0 until EOF on `reader`; returns on any stdin I/O error.
    pub fn serve<R: BufRead, W: Write>(
        &self,
        mut reader: R,
        mut writer: W,
    ) -> Result<(), IpcError> {
        loop {
            let raw = match read_frame_bytes(&mut reader) {
                Ok(Some(raw)) => raw,
                Ok(None) => return Ok(()),
                Err(err @ IpcError::FrameTooLarge { .. }) => {
                    write_frame(
                        &mut writer,
                        &rpc_error(Value::Null, -32700, &err.to_string()),
                    )?;
                    // Drop the rest of the oversized line so its tail is never parsed as a request.
                    reader.skip_until(b'\n')?;
                    continue;
                }
                Err(err) => return Err(err),
            };
            if raw.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let reply = match serde_json::from_slice::<Value>(&raw) {
                Ok(req) => self.handle(&req),
                Err(err) => Some(rpc_error(
                    Value::Null,
                    -32700,
                    &format!("parse error: {err}"),
                )),
            };
            if let Some(reply) = reply {
                write_frame(&mut writer, &reply)?;
            }
        }
    }

    /// Answers one JSON-RPC request; `None` for notifications (no `id`).
    ///
    /// Unknown methods get `-32601`; a denied or malformed `tools/call` gets the error from
    /// `call_tool`.
    fn handle(&self, req: &Value) -> Option<Value> {
        // No id: a notification (e.g. notifications/initialized) gets no reply.
        let id = req.get("id")?.clone();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(Value::Null);
        let result = match method {
            "initialize" => json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": "owo-print-mcp", "version": env!("CARGO_PKG_VERSION") },
            }),
            "ping" => json!({}),
            "tools/list" => {
                let tools: Vec<Value> = tools_for_tier(self.policy().tier)
                    .into_iter()
                    .map(|t| json!({ "name": t.name, "description": t.description, "inputSchema": t.input_schema }))
                    .collect();
                json!({ "tools": tools })
            }
            "tools/call" => match self.call_tool(&params) {
                Ok(result) => json!(result),
                Err((code, message)) => return Some(rpc_error(id, code, &message)),
            },
            other => return Some(rpc_error(id, -32601, &format!("method not found: {other}"))),
        };
        Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
    }

    /// Loads the policy fresh, collapsing to tier `off` (and logging why to stderr) on any error.
    fn policy(&self) -> Policy {
        load_policy(&self.policy_path).unwrap_or_else(|reason| {
            eprintln!("owo-print mcp: policy fails closed to off: {reason}");
            Policy {
                tier: PolicyTier::Off,
                audit: AuditSettings::default(),
            }
        })
    }

    /// Forwards a permitted `tools/call` to the daemon and audits the outcome.
    ///
    /// Errors with `-32602` when `name` is missing and `-32003` when the tool is not visible at
    /// the current tier (audited as `denied`). Daemon failures come back as an `is_error`
    /// result, not an RPC error.
    fn call_tool(&self, params: &Value) -> Result<ToolCallResult, (i32, String)> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or((-32602, "tools/call requires string 'name'".to_owned()))?;
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let arg_bytes = serde_json::to_vec(&arguments).map_or(0, |b| b.len());

        let policy = self.policy();
        let Some(tool) = tools_for_tier(policy.tier)
            .into_iter()
            .find(|t| t.name == name)
        else {
            // Unknown names are agent-controlled text, so they never reach the audit log verbatim.
            let known = catalog::tools().into_iter().any(|t| t.name == name);
            self.audit(
                &policy.audit,
                if known { name } else { "<unknown>" },
                "denied",
                arg_bytes,
            );
            return Err((
                -32003,
                format!("tool '{name}' is not permitted by active mcp-policy.toml"),
            ));
        };

        let result = RpcClient::connect(&self.socket_path, self.call_timeout)
            .and_then(|mut client| client.call_tool(name, arguments))
            .unwrap_or_else(|err| ToolCallResult {
                content: vec![ToolContent::text(format!("owo-printd call failed: {err}"))],
                is_error: true,
            });
        let decision = match (result.is_error, tool.read_only) {
            (true, _) => "error",
            (false, true) => "allow",
            (false, false) => "prompt-user",
        };
        self.audit(&policy.audit, name, decision, arg_bytes);
        Ok(result)
    }

    /// Appends one redacted JSONL entry; failures are reported on stderr, never to the agent.
    fn audit(&self, settings: &AuditSettings, tool: &str, decision: &str, arg_bytes: usize) {
        if !settings.enabled {
            return;
        }
        let path = match settings.log_path.as_deref() {
            None => Ok(self.audit_path.clone()),
            Some(raw) => match raw.strip_prefix("~/") {
                Some(rest) => refuse_symlinked_ancestors(&self.home, Path::new(rest)),
                None => refuse_symlinked_ancestors(Path::new("/"), Path::new(raw)),
            },
        };
        if let Err(err) =
            path.and_then(|path| append_audit(&path, settings, tool, decision, arg_bytes))
        {
            eprintln!("owo-print mcp: audit write failed: {err}");
        }
    }
}

/// `root.join(rest)` once no existing dir between `root` and the file is a symlink; the leaf
/// dir and file get their own checks in `append_audit`.
fn refuse_symlinked_ancestors(root: &Path, rest: &Path) -> io::Result<PathBuf> {
    for dir in rest.ancestors().skip(1).map(|a| root.join(a)) {
        if fs::symlink_metadata(&dir).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{}: audit log_path may not pass through a symlink",
                    dir.display()
                ),
            ));
        }
    }
    Ok(root.join(rest))
}

/// Writes one redacted JSONL line, creating the private parent dir if needed.
///
/// Rotates the log to `<path>.1` first when the line would push it past `max_file_bytes`,
/// replacing any older rotation. Fails on any I/O or ownership/mode check error. Retention
/// then runs best effort, so a prune failure never costs the audit line; it only runs on
/// audited calls, so a quiet log keeps old entries until the next one.
fn append_audit(
    path: &Path,
    settings: &AuditSettings,
    tool: &str,
    decision: &str,
    arg_bytes: usize,
) -> io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "audit path has no parent"))?;
    ensure_private_dir(dir)?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut rotated = path.as_os_str().to_owned();
    rotated.push(".1");
    let rotated = PathBuf::from(rotated);
    let mut line = serde_json::to_vec(&json!({
        "ts": ts,
        "pid": std::process::id(),
        "service": SERVICE_NAME,
        "tool": tool,
        "decision": decision,
        "arg_bytes": arg_bytes,
        "redacted": true,
    }))?;
    line.push(b'\n');
    let mut file = open_audit(path)?;
    if file.metadata()?.len() + line.len() as u64 > settings.max_file_bytes {
        drop(file);
        fs::rename(path, &rotated)?;
        file = open_audit(path)?;
    }
    file.write_all(&line)?;
    drop(file);
    let cutoff = ts.saturating_sub(u64::from(settings.retention_days) * 86_400);
    if let Err(err) = prune_expired(path, &rotated, cutoff) {
        eprintln!("owo-print mcp: audit retention prune failed: {err}");
    }
    Ok(())
}

/// Drops entries older than `cutoff` without ever rewriting the live log, which other OwO
/// products append to: an expired live log is rotated to `<path>.1` (any older rotation holds
/// only older, so expired, entries), then the expired head of `<path>.1` is cut.
fn prune_expired(path: &Path, rotated: &Path, cutoff: u64) -> io::Result<()> {
    if first_entry_expired(path, cutoff)? {
        fs::rename(path, rotated)?;
    }
    if !first_entry_expired(rotated, cutoff)? {
        return Ok(());
    }
    let Some(raw) = read_private_file(rotated, MAX_AUDIT_FILE_BYTES)? else {
        return Ok(());
    };
    // Entries are in time order, so the first fresh or unparseable line ends the cut and
    // foreign lines survive.
    let expired: usize = raw
        .split_inclusive('\n')
        .take_while(|line| entry_expired(line, cutoff))
        .map(str::len)
        .sum();
    write_atomic_private(rotated, &raw.as_bytes()[expired..])
}

/// Whether the first line of `path` (if any) is an entry with `ts` before `cutoff`. Reads at
/// most 4 KiB; ownership and mode are checked by whatever reads or appends the file next.
fn first_entry_expired(path: &Path, cutoff: u64) -> io::Result<bool> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    let mut first = String::new();
    BufReader::new(file.take(4096)).read_line(&mut first)?;
    Ok(entry_expired(&first, cutoff))
}

/// Whether `line` is a JSON entry whose `ts` is before `cutoff`.
fn entry_expired(line: &str, cutoff: u64) -> bool {
    serde_json::from_str::<Value>(line)
        .ok()
        .and_then(|entry| entry.get("ts").and_then(Value::as_u64))
        .is_some_and(|ts| ts < cutoff)
}

/// Opens the log for append (`O_NOFOLLOW`), refusing a foreign-owned or non-`0600` file.
fn open_audit(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != euid() || meta.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "audit log must be a regular 0600 file owned by the current user",
        ));
    }
    Ok(file)
}

/// JSON-RPC 2.0 error response.
fn rpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}
