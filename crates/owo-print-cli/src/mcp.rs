// SPDX-License-Identifier: Apache-2.0

//! `owo-print mcp`: stdio MCP (`2025-03-26`) bridge to `owo-printd` over Service RPC v1.
//!
//! Fails closed: a missing, malformed, symlinked, or non-`0600` `mcp-policy.toml` exposes
//! zero tools. Every `tools/call` appends a redacted line (no argument bodies) to the audit log.

use std::fs::OpenOptions;
use std::io::{self, BufRead, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use owo_print_slicer::DEFAULT_SLICE_TIMEOUT_SECS;
use serde_json::{Value, json};

use crate::catalog;
use crate::descriptor::SERVICE_NAME;
use crate::ipc::{
    IpcError, RpcClient, ServiceToolDef, ToolCallResult, ToolContent, read_frame_bytes, write_frame,
};
use crate::paths::Paths;
use crate::secure_fs::{ensure_private_dir, read_private_file};

pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

const MAX_POLICY_BYTES: u64 = 64 * 1024;

/// Covers the slowest tool (`slice_model`, 300 s slicer timeout) plus margin.
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(DEFAULT_SLICE_TIMEOUT_SECS + 30);

/// `mcp-policy.schema.json` `policyTier`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyTier {
    Off,
    ReadOnly,
    PromptUser,
    Allow,
}

impl PolicyTier {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "off" => Some(Self::Off),
            "read-only" => Some(Self::ReadOnly),
            "prompt-user" => Some(Self::PromptUser),
            "allow" => Some(Self::Allow),
            _ => None,
        }
    }
}

/// Effective `print` tier from policy TOML: `services.print.mode`, else `default_action`.
pub fn parse_print_tier(raw: &str) -> Result<PolicyTier, String> {
    let doc: toml::Table = raw
        .parse()
        .map_err(|_| "mcp-policy.toml is not valid TOML".to_owned())?;
    if doc.get("schema_version").and_then(toml::Value::as_integer) != Some(1) {
        return Err("mcp-policy.toml schema_version must be 1".to_owned());
    }
    let tier = |v: Option<&toml::Value>, key: &str| {
        v.and_then(toml::Value::as_str)
            .and_then(PolicyTier::parse)
            .ok_or_else(|| format!("mcp-policy.toml {key} must be off|read-only|prompt-user|allow"))
    };
    let default_action = tier(doc.get("default_action"), "default_action")?;
    let services = match doc.get("services") {
        None => return Ok(default_action),
        Some(v) => v
            .as_table()
            .ok_or_else(|| "mcp-policy.toml services must be a table".to_owned())?,
    };
    match services.get(SERVICE_NAME) {
        None => Ok(default_action),
        Some(print) => tier(
            print
                .as_table()
                .ok_or_else(|| "mcp-policy.toml services.print must be a table".to_owned())?
                .get("mode"),
            "services.print.mode",
        ),
    }
}

/// Loads the policy fail-closed; the error says why the tier collapsed to `off`.
pub fn load_print_tier(path: &Path) -> Result<PolicyTier, String> {
    match read_private_file(path, MAX_POLICY_BYTES) {
        Ok(Some(raw)) => parse_print_tier(&raw),
        Ok(None) => Err(format!("{} not found", path.display())),
        Err(err) => Err(err.to_string()),
    }
}

/// Tools visible at `tier`: none when `off`, read tools only when `read-only`.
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
    pub policy_path: PathBuf,
    pub audit_path: PathBuf,
    pub socket_path: PathBuf,
    pub call_timeout: Duration,
}

impl McpBridge {
    #[must_use]
    pub fn new(paths: &Paths) -> Self {
        Self {
            policy_path: paths.mcp_policy(),
            audit_path: paths.audit_log(),
            socket_path: paths.socket(),
            call_timeout: DEFAULT_CALL_TIMEOUT,
        }
    }

    /// Serves NDJSON JSON-RPC 2.0 until EOF on `reader`.
    pub fn serve<R: BufRead, W: Write>(
        &self,
        mut reader: R,
        mut writer: W,
    ) -> Result<(), IpcError> {
        loop {
            let raw = match read_frame_bytes(&mut reader) {
                Ok(Some(raw)) => raw,
                Ok(None) => return Ok(()),
                Err(err) => {
                    write_frame(
                        &mut writer,
                        &rpc_error(Value::Null, -32700, &err.to_string()),
                    )?;
                    continue;
                }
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
                let tools: Vec<Value> = tools_for_tier(self.tier())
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

    fn tier(&self) -> PolicyTier {
        load_print_tier(&self.policy_path).unwrap_or_else(|reason| {
            eprintln!("owo-print mcp: policy fails closed to off: {reason}");
            PolicyTier::Off
        })
    }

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

        let Some(tool) = tools_for_tier(self.tier())
            .into_iter()
            .find(|t| t.name == name)
        else {
            // Unknown names are agent-controlled text, so they never reach the audit log verbatim.
            let known = catalog::tools().into_iter().any(|t| t.name == name);
            self.audit(if known { name } else { "<unknown>" }, "denied", arg_bytes);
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
        self.audit(name, decision, arg_bytes);
        Ok(result)
    }

    /// Appends one redacted JSONL entry; failures are reported on stderr, never to the agent.
    fn audit(&self, tool: &str, decision: &str, arg_bytes: usize) {
        if let Err(err) = append_audit(&self.audit_path, tool, decision, arg_bytes) {
            eprintln!("owo-print mcp: audit write failed: {err}");
        }
    }
}

fn append_audit(path: &Path, tool: &str, decision: &str, arg_bytes: usize) -> io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "audit path has no parent"))?;
    ensure_private_dir(dir)?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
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
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?
        .write_all(&line)
}

fn rpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}
