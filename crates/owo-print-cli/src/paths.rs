// SPDX-License-Identifier: Apache-2.0

//! Home-relative OwO paths, overridable via `OWO_PRINT_HOME` so tests never touch `$HOME`.

use std::ffi::OsString;
use std::io;
use std::path::{Component, Path, PathBuf};

/// Replaces `$HOME` as the root of every path below.
pub const ENV_PRINT_HOME: &str = "OWO_PRINT_HOME";

/// Canonical descriptor value for the default socket (`owo-control` expands `~`).
pub const DEFAULT_SOCKET_DISPLAY: &str = "~/Library/Application Support/owo/print/control.sock";

/// All filesystem locations used by `owo-printd` and `owo-print mcp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    pub home: PathBuf,
    /// `true` when `home` is the real `$HOME` (descriptor then uses `~/…`).
    pub is_user_home: bool,
}

impl Paths {
    /// Resolves from `OWO_PRINT_HOME`, else `HOME`; both must be absolute without `..`.
    pub fn from_env() -> io::Result<Self> {
        let override_home = std::env::var_os(ENV_PRINT_HOME).filter(|v| !v.is_empty());
        let is_user_home = override_home.is_none();
        let raw = override_home
            .or_else(|| std::env::var_os("HOME"))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is not set"))?;
        Ok(Self {
            home: validate_home(raw)?,
            is_user_home,
        })
    }

    /// Paths rooted at an explicit directory (tests, alternate homes).
    #[must_use]
    pub fn rooted_at(home: &Path) -> Self {
        Self {
            home: home.to_path_buf(),
            is_user_home: false,
        }
    }

    #[must_use]
    pub fn config_dir(&self) -> PathBuf {
        self.home.join(".config").join("owo")
    }

    /// `~/.config/owo/print.toml` (non-secret fleet profiles).
    #[must_use]
    pub fn print_config(&self) -> PathBuf {
        self.config_dir().join("print.toml")
    }

    #[must_use]
    pub fn mcp_policy(&self) -> PathBuf {
        self.config_dir().join("mcp-policy.toml")
    }

    /// `~/.config/owo/services/print.json` (`owo mcp` discovery).
    #[must_use]
    pub fn service_descriptor(&self) -> PathBuf {
        self.config_dir().join("services").join("print.json")
    }

    fn support_dir(&self) -> PathBuf {
        self.home
            .join("Library")
            .join("Application Support")
            .join("owo")
    }

    #[must_use]
    pub fn socket(&self) -> PathBuf {
        self.support_dir().join("print").join("control.sock")
    }

    #[must_use]
    pub fn snapshot_dir(&self) -> PathBuf {
        self.support_dir().join("print").join("snapshots")
    }

    #[must_use]
    pub fn audit_log(&self) -> PathBuf {
        self.support_dir().join("mcp").join("audit.jsonl")
    }

    /// Socket path as written into the descriptor: `~/…` for the real home, else absolute.
    #[must_use]
    pub fn socket_display(&self) -> String {
        if self.is_user_home {
            DEFAULT_SOCKET_DISPLAY.to_owned()
        } else {
            self.socket().display().to_string()
        }
    }
}

fn validate_home(raw: OsString) -> io::Result<PathBuf> {
    let path = PathBuf::from(raw);
    let bad = !path.is_absolute()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || path
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .any(|&b| b < 0x20 || b == 0x7F);
    if bad {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "home directory must be an absolute path without '..' or control characters",
        ));
    }
    Ok(path)
}
