// SPDX-License-Identifier: Apache-2.0

//! Home-relative OwO paths, overridable via `OWO_PRINT_HOME` so tests never touch `$HOME`,
//! with `OWO_CONFIG_DIR` overriding the config dir as `owo-control` does.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

/// Replaces `$HOME` as the root of every path below.
pub const ENV_PRINT_HOME: &str = "OWO_PRINT_HOME";

/// Replaces `~/.config/owo` (same variable as `owo-control`'s `owo-config`).
pub const ENV_CONFIG_DIR: &str = "OWO_CONFIG_DIR";

/// Canonical service identifier for OwO Print (`owo-ctl/v1`, Service RPC v1, and
/// `share/owo/components/print.json`).
pub const SERVICE_NAME: &str = "print";

/// Canonical display value for the default direct socket (`owo-control` expands `~`).
pub const DEFAULT_SOCKET_DISPLAY: &str = "~/Library/Application Support/owo/print/control.sock";

/// All filesystem locations used by `owo-printd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// Validated absolute root (`OWO_PRINT_HOME` or `$HOME`) every path hangs off.
    pub home: PathBuf,
    /// `true` when `home` is the real `$HOME` (direct socket display then uses `~/…`).
    pub is_user_home: bool,
    /// `OWO_CONFIG_DIR` override for [`Paths::config_dir`].
    pub config_dir_override: Option<PathBuf>,
    /// `[daemon].socket_path`, already checked by [`Paths::with_socket_path`].
    pub socket_override: Option<PathBuf>,
}

impl Paths {
    /// Resolves from `OWO_PRINT_HOME`, else `HOME`; both must be absolute without `..`.
    pub fn from_env() -> io::Result<Self> {
        let override_home = std::env::var_os(ENV_PRINT_HOME).filter(|v| !v.is_empty());
        let is_user_home = override_home.is_none();
        let raw = override_home
            .or_else(|| std::env::var_os("HOME"))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is not set"))?;
        let config_dir_override = std::env::var_os(ENV_CONFIG_DIR)
            .filter(|v| !v.is_empty())
            .map(validate_home)
            .transpose()?;
        Ok(Self {
            home: validate_home(raw)?,
            is_user_home,
            config_dir_override,
            socket_override: None,
        })
    }

    /// Paths rooted at an explicit directory (tests, alternate homes).
    #[must_use]
    pub fn rooted_at(home: &Path) -> Self {
        Self {
            home: home.to_path_buf(),
            is_user_home: false,
            config_dir_override: None,
            socket_override: None,
        }
    }

    /// `~/.config/owo`, or the `OWO_CONFIG_DIR` override.
    #[must_use]
    pub fn config_dir(&self) -> PathBuf {
        self.config_dir_override
            .clone()
            .unwrap_or_else(|| self.home.join(".config").join("owo"))
    }

    /// `~/.config/owo/print.toml` (non-secret fleet profiles).
    #[must_use]
    pub fn print_config(&self) -> PathBuf {
        self.config_dir().join("print.toml")
    }

    /// `~/.config/owo/mcp-policy.toml` (opt-in unified MCP permissions policy).
    #[must_use]
    pub fn mcp_policy(&self) -> PathBuf {
        self.config_dir().join("mcp-policy.toml")
    }

    /// `~/.config/owo/owo.toml` (shared OwO Control hub configuration including `[logging]`).
    #[must_use]
    pub fn owo_config(&self) -> PathBuf {
        self.config_dir().join("owo.toml")
    }

    /// `~/Library/Logs/OwO` (canonical `0700` structured JSONL log directory).
    #[must_use]
    pub fn logs_dir(&self) -> PathBuf {
        self.home.join("Library").join("Logs").join("OwO")
    }

    /// `~/Library/Application Support/owo`, shared by every OwO product.
    fn support_dir(&self) -> PathBuf {
        self.home
            .join("Library")
            .join("Application Support")
            .join("owo")
    }

    /// Applies `[daemon].socket_path`; `None` keeps the default socket.
    ///
    /// `~/` expands against `home`. Fails with `InvalidInput` unless the result is absolute,
    /// free of `..` and control characters, and no existing component is a symlink; bind and
    /// connect then add the `0700` dir and `0600` socket checks.
    pub fn with_socket_path(mut self, raw: Option<&str>) -> io::Result<Self> {
        let Some(raw) = raw else {
            return Ok(self);
        };
        let path = resolve_private_socket_path(&self.home, raw, "[daemon].socket_path")?;
        self.socket_override = Some(path);
        Ok(self)
    }

    /// `[daemon].socket_path`, else `~/Library/Application Support/owo/print/control.sock`
    /// (falling back to `<confstr(_CS_DARWIN_USER_TEMP_DIR)>/owo/print/control.sock` when the
    /// real user home's default path exceeds macOS's 103-byte `sun_path` cap per `SPEC.md` §2.1).
    #[must_use]
    pub fn socket(&self) -> PathBuf {
        let default = self.support_dir().join("print").join("control.sock");
        let darwin_tmp = self
            .is_user_home
            .then(crate::ipc::darwin_user_temp_dir)
            .flatten();
        crate::ipc::resolve_print_socket_path_with(
            self.socket_override.as_deref(),
            &default,
            darwin_tmp.as_deref(),
        )
        .unwrap_or_else(|_| self.socket_override.clone().unwrap_or(default))
    }

    /// Private dir for bed camera snapshots referenced by approval cards.
    #[must_use]
    pub fn snapshot_dir(&self) -> PathBuf {
        self.support_dir().join("print").join("snapshots")
    }

    /// Private output dir for `owo_print_slice_model`.
    #[must_use]
    pub fn slices_dir(&self) -> PathBuf {
        self.support_dir().join("print").join("slices")
    }

    /// Private `0700` dir of `0600` Micro-Approval Cards (`apr_*.json`) for Pillar 1 standalone
    /// fallback when `owod` is absent.
    #[must_use]
    pub fn approvals_dir(&self) -> PathBuf {
        self.support_dir().join("print").join("approvals")
    }

    /// Unified hub-owned `0700` dir of `0600` Micro-Approval Cards (`apr_*.json`) shared with
    /// `owod` (`~/Library/Application Support/owo/approvals`).
    #[must_use]
    pub fn unified_approvals_dir(&self) -> PathBuf {
        self.support_dir().join("approvals")
    }

    /// Private dir of per-run `--build-script` output dirs (removed after each run).
    #[must_use]
    pub fn builds_dir(&self) -> PathBuf {
        self.support_dir().join("print").join("builds")
    }

    /// Private dir holding immutable copies of staged uploads.
    #[must_use]
    pub fn upload_dir(&self) -> PathBuf {
        self.support_dir().join("print").join("uploads")
    }

    /// Private `0700` dir holding ephemeral `0600` `ArtifactRef` files (camera frames, plate
    /// thumbnails) returned over `owod.sock` so bulk image bytes never traverse the control plane.
    #[must_use]
    pub fn artifacts_dir(&self) -> PathBuf {
        self.support_dir().join("print").join("artifacts")
    }

    /// `~/Library/Application Support/owo/print/queue.json` (local print queue and plate gate).
    #[must_use]
    pub fn queue_file(&self) -> PathBuf {
        self.support_dir().join("print").join("queue.json")
    }

    /// Socket path advertised over `owo-ctl/v1` `register.direct_socket_path`: `~/…` for the real
    /// home's default socket (when not redirected to `_CS_DARWIN_USER_TEMP_DIR`), else absolute.
    #[must_use]
    pub fn socket_display(&self) -> String {
        let resolved = self.socket();
        let default = self.support_dir().join("print").join("control.sock");
        if self.is_user_home && self.socket_override.is_none() && resolved == default {
            DEFAULT_SOCKET_DISPLAY.to_owned()
        } else {
            resolved.display().to_string()
        }
    }
}

/// Returns the first existing ancestor (or `path` itself) that is a symlink.
#[must_use]
pub fn find_symlink_ancestor(path: &Path) -> Option<PathBuf> {
    path.ancestors()
        .find(|p| fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()))
        .map(Path::to_path_buf)
}

/// Expands `~/` against `home` and verifies the socket path is absolute, free of `..` and
/// control characters, and has no symlinked component.
pub fn resolve_private_socket_path(home: &Path, raw: &str, field: &str) -> io::Result<PathBuf> {
    let path = match raw.strip_prefix("~/") {
        Some(rest) => home.join(rest),
        None => PathBuf::from(raw),
    };
    let path = validate_home(path.into_os_string()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{field} must be absolute or ~/…, without '..' or control characters"),
        )
    })?;
    if let Some(link) = find_symlink_ancestor(&path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{field} runs through symlink {}", link.display()),
        ));
    }
    Ok(path)
}

/// Accepts `raw` as a root dir only if absolute, free of `..` and control characters.
///
/// Fails with `InvalidInput` otherwise; no filesystem access.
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
            "home/config directory must be an absolute path without '..' or control characters",
        ));
    }
    Ok(path)
}
