// SPDX-License-Identifier: Apache-2.0

//! Hot-reloaded `~/.config/owo/mcp-policy.toml` resolver for `owo-printd`.
//!
//! Follows the Start-Free Default (`CHARTER.md` Pillar 5 & Pillar 6):
//! - Absent `mcp-policy.toml` -> default-open `Allow` for all tools (unless `print.toml` sets
//!   `[safety].require_approval_for_physical_actions = true`, which escalates the 10
//!   physical/plate-gate tools to `PromptUser`).
//! - Existing malformed, symlinked (`O_NOFOLLOW`), foreign-owned, oversized, or group/world-
//!   accessible (`mode & 0o077 != 0`) `mcp-policy.toml` -> fail closed (`Deny` all tools,
//!   surfaced as degraded health).
//! - Valid `mcp-policy.toml` -> evaluates `tool_denylist`, `services.print.mode` (`allow`,
//!   `prompt-user`, `read-only`, `deny` / `off`), `default_action`, per-action opt-in flags
//!   (`require_approval_for_physical_actions`, `allow_unapproved_{start_print,temps,stop_print,
//!   gcode}`), and explicit `actions` / `services.print.actions` overrides.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Deserialize;

use crate::secure_fs::read_private_file;

/// Upper bound on `~/.config/owo/mcp-policy.toml` read into memory.
pub const MAX_POLICY_TOML_BYTES: u64 = 128 * 1024;

/// Canonical schema version for `mcp-policy.toml`.
const POLICY_SCHEMA_VERSION: u32 = 1;

/// Action suffixes (without `owo_print_` / `print.` prefix) for the 10 physical & plate-gate tools.
const PHYSICAL_ACTIONS: &[&str] = &[
    "upload_and_start_print",
    "pause_print",
    "resume_print",
    "stop_print",
    "set_temps",
    "set_chamber_light",
    "set_speed_profile",
    "send_gcode",
    "queue_start_next",
    "queue_confirm_plate_cleared",
];

/// Action suffixes for non-physical mutating tools blocked under `mode = "read-only"`.
const WRITE_ACTIONS: &[&str] = &[
    "queue_add",
    "queue_remove",
    "queue_reorder",
    "fleet_set_default",
];

/// Effective permission decision for one `owo-print` tool or `owo-ctl` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolDecision {
    /// Execute directly (all hardware/network safety invariants still apply).
    Allow,
    /// Stage a human-confirmed Pillar 5 Micro-Approval Card (`can_agent_self_approve: false`).
    PromptUser,
    /// Refuse execution with a non-secret, human-readable reason.
    Deny(String),
}

/// Service-level capability tier in `mcp-policy.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceTier {
    /// Default-open: execute directly.
    #[default]
    Allow,
    /// Read-only tools execute directly; write and physical/plate-gate tools are denied.
    ReadOnly,
    /// Physical/plate-gate tools stage a Micro-Approval Card; read/write tools execute directly.
    PromptUser,
    /// All print tools are denied.
    Deny,
    /// Legacy alias for `Deny`.
    Off,
}

/// Per-action permission override in `mcp-policy.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActionDecision {
    Allow,
    PromptUser,
    Deny,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicyFile {
    schema_version: Option<u32>,
    #[serde(default)]
    default_action: Option<ServiceTier>,
    #[serde(default)]
    fail_closed_on_invalid: Option<bool>,
    #[serde(default)]
    #[allow(dead_code)]
    immutable_via_mcp: Option<bool>,
    #[serde(default)]
    services: BTreeMap<String, toml::Value>,
    #[serde(default)]
    actions: BTreeMap<String, ActionDecision>,
    #[serde(default)]
    tool_denylist: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    profiles: Option<toml::Value>,
    #[serde(default)]
    #[allow(dead_code)]
    audit: Option<toml::Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPrintServicePolicy {
    #[serde(default)]
    mode: Option<ServiceTier>,
    #[serde(default)]
    actions: BTreeMap<String, ActionDecision>,
    #[serde(default)]
    #[allow(dead_code)]
    require_touch_id: Option<bool>,
    #[serde(default)]
    #[allow(dead_code)]
    deny_pty_descendants: Option<bool>,
    #[serde(default)]
    require_approval_for_physical_actions: Option<bool>,
    #[serde(default)]
    allow_unapproved_start_print: Option<bool>,
    #[serde(default)]
    allow_unapproved_temps: Option<bool>,
    #[serde(default)]
    allow_unapproved_stop_print: Option<bool>,
    #[serde(default)]
    allow_unapproved_gcode: Option<bool>,
    #[serde(default)]
    tool_denylist: Vec<String>,
}

/// Evaluated policy state held by `PrintService`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyConfig {
    /// When `Some`, `mcp-policy.toml` exists but failed security/parse/schema checks; every
    /// tool fails closed to `Deny`.
    invalid_reason: Option<String>,
    /// Effective service-level tier (`services.print.mode` or `default_action`, default `Allow`).
    mode: ServiceTier,
    /// `services.print.require_approval_for_physical_actions`.
    policy_require_approval: bool,
    /// `print.toml` `[safety].require_approval_for_physical_actions` opt-in escalation.
    print_toml_require_approval: bool,
    /// Per-action opt-in flags under `[services.print]`.
    allow_unapproved_start_print: Option<bool>,
    allow_unapproved_temps: Option<bool>,
    allow_unapproved_stop_print: Option<bool>,
    allow_unapproved_gcode: Option<bool>,
    /// Merged explicit per-action decisions keyed by normalized action suffix (e.g. `set_temps`),
    /// with stricter-wins merging between top-level `actions` and `services.print.actions`.
    action_overrides: BTreeMap<String, ActionDecision>,
    /// Normalized action suffixes denied unconditionally (`tool_denylist` always wins).
    denylist: BTreeSet<String>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self::default_open(false)
    }
}

impl PolicyConfig {
    /// Default-open policy (`Allow` for all tools, or `PromptUser` for physical/plate-gate tools
    /// when `print_toml_require_approval` is `true`).
    #[must_use]
    pub fn default_open(print_toml_require_approval: bool) -> Self {
        Self {
            invalid_reason: None,
            mode: ServiceTier::Allow,
            policy_require_approval: false,
            print_toml_require_approval,
            allow_unapproved_start_print: None,
            allow_unapproved_temps: None,
            allow_unapproved_stop_print: None,
            allow_unapproved_gcode: None,
            action_overrides: BTreeMap::new(),
            denylist: BTreeSet::new(),
        }
    }

    /// Fail-closed policy denying every tool with `reason`.
    #[must_use]
    pub fn fail_closed(reason: impl Into<String>) -> Self {
        Self {
            invalid_reason: Some(reason.into()),
            ..Self::default_open(false)
        }
    }

    /// Loads `~/.config/owo/mcp-policy.toml` via `read_private_file` (`O_NOFOLLOW`, `0600`,
    /// owner-only, bounded size). Missing file -> `default_open`; any I/O, permission, symlink,
    /// parse, or schema error -> `fail_closed`.
    #[must_use]
    pub fn load(path: &Path, print_toml_require_approval: bool) -> Self {
        match read_private_file(path, MAX_POLICY_TOML_BYTES) {
            Ok(None) => Self::default_open(print_toml_require_approval),
            Ok(Some(raw)) => Self::from_toml(&raw, print_toml_require_approval),
            Err(err) => Self::fail_closed(format!(
                "mcp-policy.toml failed security/read check ({err}); failing closed"
            )),
        }
    }

    /// Parses and validates an in-memory `mcp-policy.toml` document; any error fails closed.
    #[must_use]
    pub fn from_toml(raw: &str, print_toml_require_approval: bool) -> Self {
        if raw.len() as u64 > MAX_POLICY_TOML_BYTES {
            return Self::fail_closed(format!(
                "mcp-policy.toml exceeds maximum size of {MAX_POLICY_TOML_BYTES} bytes"
            ));
        }
        let parsed: RawPolicyFile = match toml::from_str(raw) {
            Ok(file) => file,
            Err(_) => {
                // Never echo raw TOML lines into errors/health (RULE-036).
                return Self::fail_closed(
                    "mcp-policy.toml failed TOML/schema validation; failing closed",
                );
            }
        };
        if parsed.schema_version != Some(POLICY_SCHEMA_VERSION) {
            return Self::fail_closed(format!(
                "mcp-policy.toml schema_version must be {POLICY_SCHEMA_VERSION}"
            ));
        }
        if parsed.fail_closed_on_invalid == Some(false) {
            return Self::fail_closed("mcp-policy.toml fail_closed_on_invalid must not be false");
        }
        let print_svc: RawPrintServicePolicy = match parsed.services.get("print") {
            None => RawPrintServicePolicy::default(),
            Some(val) => match val.clone().try_into() {
                Ok(svc) => svc,
                Err(_) => {
                    return Self::fail_closed(
                        "mcp-policy.toml [services.print] failed schema validation; failing closed",
                    );
                }
            },
        };

        let mode = print_svc
            .mode
            .or(parsed.default_action)
            .unwrap_or(ServiceTier::Allow);

        let mut denylist = BTreeSet::new();
        for entry in parsed
            .tool_denylist
            .into_iter()
            .chain(print_svc.tool_denylist)
        {
            if let Some(action) = normalize_print_action(&entry) {
                denylist.insert(action.to_owned());
            }
        }

        let mut action_overrides: BTreeMap<String, ActionDecision> = BTreeMap::new();
        for (raw_name, dec) in parsed.actions {
            if let Some(action) = normalize_print_action(&raw_name) {
                merge_action_override(&mut action_overrides, action, dec);
            }
        }
        for (action, dec) in print_svc.actions {
            let norm = normalize_print_action(&action).unwrap_or(action.as_str());
            merge_action_override(&mut action_overrides, norm, dec);
        }

        Self {
            invalid_reason: None,
            mode,
            policy_require_approval: print_svc.require_approval_for_physical_actions == Some(true),
            print_toml_require_approval,
            allow_unapproved_start_print: print_svc.allow_unapproved_start_print,
            allow_unapproved_temps: print_svc.allow_unapproved_temps,
            allow_unapproved_stop_print: print_svc.allow_unapproved_stop_print,
            allow_unapproved_gcode: print_svc.allow_unapproved_gcode,
            action_overrides,
            denylist,
        }
    }

    /// Returns a degraded-health detail string when `mcp-policy.toml` failed closed.
    #[must_use]
    pub fn policy_error(&self) -> Option<&str> {
        self.invalid_reason.as_deref()
    }

    /// Evaluates the effective [`ToolDecision`] for a tool (`owo_print_<action>`) or canonical
    /// `owo-ctl` command (`print.<action>`).
    #[must_use]
    pub fn decide(&self, tool_or_command: &str) -> ToolDecision {
        if let Some(ref reason) = self.invalid_reason {
            return ToolDecision::Deny(reason.clone());
        }

        let action = normalize_print_action(tool_or_command).unwrap_or(tool_or_command);
        let is_physical = PHYSICAL_ACTIONS.contains(&action);
        let is_write = WRITE_ACTIONS.contains(&action);

        // 1. Explicit tool_denylist always wins.
        if self.denylist.contains(action) {
            return ToolDecision::Deny(format!(
                "tool '{tool_or_command}' is denied by mcp-policy.toml tool_denylist"
            ));
        }

        // 2. Service-wide mode.
        let mut decision = match self.mode {
            ServiceTier::Off | ServiceTier::Deny => {
                return ToolDecision::Deny(
                    "print service is disabled in mcp-policy.toml".to_owned(),
                );
            }
            ServiceTier::ReadOnly => {
                if is_physical || is_write {
                    return ToolDecision::Deny(format!(
                        "tool '{tool_or_command}' is denied because services.print is read-only in mcp-policy.toml"
                    ));
                }
                ToolDecision::Allow
            }
            ServiceTier::PromptUser => {
                if is_physical {
                    ToolDecision::PromptUser
                } else {
                    ToolDecision::Allow
                }
            }
            ServiceTier::Allow => ToolDecision::Allow,
        };

        // 3. Service-wide opt-in require_approval_for_physical_actions.
        if self.policy_require_approval && is_physical {
            decision = strictest(decision, ToolDecision::PromptUser);
        }

        // 4. Per-action allow_unapproved_* flags (only apply to their mapped physical actions).
        if let Some(allowed) = self.allow_unapproved_flag_for(action) {
            if allowed {
                decision = ToolDecision::Allow;
            } else {
                decision = strictest(decision, ToolDecision::PromptUser);
            }
        }

        // 5. Explicit per-action overrides (`actions` / `services.print.actions`).
        if let Some(&override_dec) = self.action_overrides.get(action) {
            decision = match override_dec {
                ActionDecision::Deny => ToolDecision::Deny(format!(
                    "tool '{tool_or_command}' is denied by mcp-policy.toml actions override"
                )),
                ActionDecision::PromptUser => {
                    if is_physical {
                        ToolDecision::PromptUser
                    } else {
                        ToolDecision::Deny(format!(
                            "tool '{tool_or_command}' requires prompt-user approval in mcp-policy.toml"
                        ))
                    }
                }
                ActionDecision::Allow => ToolDecision::Allow,
            };
        }

        // 6. print.toml [safety].require_approval_for_physical_actions escalation (never relaxes Deny).
        if self.print_toml_require_approval && is_physical {
            decision = strictest(decision, ToolDecision::PromptUser);
        }

        decision
    }

    fn allow_unapproved_flag_for(&self, action: &str) -> Option<bool> {
        match action {
            "upload_and_start_print" | "queue_start_next" => self.allow_unapproved_start_print,
            "set_temps" => self.allow_unapproved_temps,
            "stop_print" => self.allow_unapproved_stop_print,
            "send_gcode" => self.allow_unapproved_gcode,
            _ => None,
        }
    }
}

/// Extracts the bare action suffix from `owo_print_<action>` or `print.<action>`.
fn normalize_print_action(raw: &str) -> Option<&str> {
    raw.strip_prefix("owo_print_")
        .or_else(|| raw.strip_prefix("print."))
}

fn merge_action_override(
    map: &mut BTreeMap<String, ActionDecision>,
    action: &str,
    incoming: ActionDecision,
) {
    let merged = match map.get(action).copied() {
        None => incoming,
        Some(existing) => strictest_action(existing, incoming),
    };
    map.insert(action.to_owned(), merged);
}

fn strictest_action(a: ActionDecision, b: ActionDecision) -> ActionDecision {
    match (a, b) {
        (ActionDecision::Deny, _) | (_, ActionDecision::Deny) => ActionDecision::Deny,
        (ActionDecision::PromptUser, _) | (_, ActionDecision::PromptUser) => {
            ActionDecision::PromptUser
        }
        (ActionDecision::Allow, ActionDecision::Allow) => ActionDecision::Allow,
    }
}

fn strictest(a: ToolDecision, b: ToolDecision) -> ToolDecision {
    match (&a, &b) {
        (ToolDecision::Deny(_), _) => a,
        (_, ToolDecision::Deny(_)) => b,
        (ToolDecision::PromptUser, _) | (_, ToolDecision::PromptUser) => ToolDecision::PromptUser,
        (ToolDecision::Allow, ToolDecision::Allow) => ToolDecision::Allow,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Result<Self, std::io::Error> {
            let n = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("owo-pol-{}-{n}", std::process::id()));
            fs::create_dir_all(&dir)?;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
            Ok(Self(dir))
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn absent_file_defaults_to_open_allow_unless_print_toml_escalates() -> TestResult {
        let dir = TempDir::new()?;
        let missing = dir.0.join("mcp-policy.toml");

        let open = PolicyConfig::load(&missing, false);
        assert!(open.policy_error().is_none());
        for action in PHYSICAL_ACTIONS {
            let tool = format!("owo_print_{action}");
            assert_eq!(open.decide(&tool), ToolDecision::Allow, "{tool}");
            let cmd = format!("print.{action}");
            assert_eq!(open.decide(&cmd), ToolDecision::Allow, "{cmd}");
        }
        assert_eq!(open.decide("owo_print_get_status"), ToolDecision::Allow);

        let escalated = PolicyConfig::load(&missing, true);
        assert!(escalated.policy_error().is_none());
        for action in PHYSICAL_ACTIONS {
            let tool = format!("owo_print_{action}");
            assert_eq!(escalated.decide(&tool), ToolDecision::PromptUser, "{tool}");
        }
        assert_eq!(
            escalated.decide("owo_print_get_status"),
            ToolDecision::Allow
        );
        assert_eq!(escalated.decide("owo_print_queue_add"), ToolDecision::Allow);
        Ok(())
    }

    #[test]
    fn modes_off_deny_read_only_prompt_user_allow() {
        let off = PolicyConfig::from_toml(
            "schema_version = 1\n[services.print]\nmode = \"off\"\n",
            false,
        );
        assert!(matches!(
            off.decide("owo_print_get_status"),
            ToolDecision::Deny(_)
        ));
        assert!(matches!(
            off.decide("owo_print_set_temps"),
            ToolDecision::Deny(_)
        ));

        let deny = PolicyConfig::from_toml(
            "schema_version = 1\n[services.print]\nmode = \"deny\"\n",
            false,
        );
        assert!(matches!(
            deny.decide("owo_print_list_printers"),
            ToolDecision::Deny(_)
        ));

        let ro = PolicyConfig::from_toml(
            "schema_version = 1\n[services.print]\nmode = \"read-only\"\n",
            false,
        );
        assert_eq!(ro.decide("owo_print_get_status"), ToolDecision::Allow);
        assert!(matches!(
            ro.decide("owo_print_queue_add"),
            ToolDecision::Deny(_)
        ));
        assert!(matches!(
            ro.decide("owo_print_set_temps"),
            ToolDecision::Deny(_)
        ));
        assert!(matches!(
            ro.decide("print.upload_and_start_print"),
            ToolDecision::Deny(_)
        ));

        let prompt = PolicyConfig::from_toml(
            "schema_version = 1\n[services.print]\nmode = \"prompt-user\"\n",
            false,
        );
        assert_eq!(prompt.decide("owo_print_get_status"), ToolDecision::Allow);
        assert_eq!(prompt.decide("owo_print_queue_add"), ToolDecision::Allow);
        assert_eq!(
            prompt.decide("owo_print_set_temps"),
            ToolDecision::PromptUser
        );
        assert_eq!(prompt.decide("print.stop_print"), ToolDecision::PromptUser);

        let allow = PolicyConfig::from_toml(
            "schema_version = 1\n[services.print]\nmode = \"allow\"\n",
            false,
        );
        assert_eq!(allow.decide("owo_print_set_temps"), ToolDecision::Allow);
        assert_eq!(allow.decide("print.send_gcode"), ToolDecision::Allow);
    }

    #[test]
    fn per_action_flags_actions_and_denylist_precedence() {
        let raw = r#"
schema_version = 1
tool_denylist = ["owo_print_send_gcode"]

[services.print]
mode = "allow"
allow_unapproved_start_print = false
allow_unapproved_temps = false
allow_unapproved_stop_print = false

[actions]
owo_print_set_chamber_light = "prompt-user"
"#;
        let pol = PolicyConfig::from_toml(raw, false);
        assert!(pol.policy_error().is_none());
        assert!(matches!(
            pol.decide("owo_print_send_gcode"),
            ToolDecision::Deny(_)
        ));
        assert!(matches!(
            pol.decide("print.send_gcode"),
            ToolDecision::Deny(_)
        ));
        assert_eq!(
            pol.decide("owo_print_upload_and_start_print"),
            ToolDecision::PromptUser
        );
        assert_eq!(
            pol.decide("owo_print_queue_start_next"),
            ToolDecision::PromptUser
        );
        assert_eq!(pol.decide("owo_print_set_temps"), ToolDecision::PromptUser);
        assert_eq!(pol.decide("owo_print_stop_print"), ToolDecision::PromptUser);
        assert_eq!(
            pol.decide("owo_print_set_chamber_light"),
            ToolDecision::PromptUser
        );
        assert_eq!(pol.decide("owo_print_pause_print"), ToolDecision::Allow);
        assert_eq!(
            pol.decide("owo_print_set_speed_profile"),
            ToolDecision::Allow
        );
    }

    #[test]
    fn malformed_world_readable_and_symlinked_policy_fail_closed() -> TestResult {
        let dir = TempDir::new()?;

        // 1. Malformed TOML fails closed.
        let bad_toml = dir.0.join("bad.toml");
        fs::write(&bad_toml, "not valid = [toml\n")?;
        fs::set_permissions(&bad_toml, fs::Permissions::from_mode(0o600))?;
        let pol = PolicyConfig::load(&bad_toml, false);
        assert!(pol.policy_error().is_some());
        assert!(matches!(
            pol.decide("owo_print_get_status"),
            ToolDecision::Deny(_)
        ));

        // 2. World-readable (0644) fails closed.
        let readable = dir.0.join("readable.toml");
        fs::write(&readable, "schema_version = 1\n")?;
        fs::set_permissions(&readable, fs::Permissions::from_mode(0o644))?;
        let pol = PolicyConfig::load(&readable, false);
        assert!(pol.policy_error().is_some());
        assert!(matches!(
            pol.decide("owo_print_list_printers"),
            ToolDecision::Deny(_)
        ));

        // 3. Symlink fails closed (O_NOFOLLOW).
        let target = dir.0.join("real.toml");
        fs::write(&target, "schema_version = 1\n")?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
        let link = dir.0.join("link.toml");
        symlink(&target, &link)?;
        let pol = PolicyConfig::load(&link, false);
        assert!(pol.policy_error().is_some());
        assert!(matches!(
            pol.decide("owo_print_list_printers"),
            ToolDecision::Deny(_)
        ));

        // 4. Wrong schema_version or fail_closed_on_invalid = false fails closed.
        let bad_ver = PolicyConfig::from_toml("schema_version = 2\n", false);
        assert!(bad_ver.policy_error().is_some());
        assert!(matches!(
            bad_ver.decide("owo_print_get_status"),
            ToolDecision::Deny(_)
        ));

        let bad_fc = PolicyConfig::from_toml(
            "schema_version = 1\nfail_closed_on_invalid = false\n",
            false,
        );
        assert!(bad_fc.policy_error().is_some());
        assert!(matches!(
            bad_fc.decide("owo_print_get_status"),
            ToolDecision::Deny(_)
        ));
        Ok(())
    }
}
