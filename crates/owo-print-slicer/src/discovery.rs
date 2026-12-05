// SPDX-License-Identifier: Apache-2.0

//! Deterministic macOS (`aarch64-apple-darwin`) slicer binary discovery and validation.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::SlicerError;

/// Environment variable overriding slicer binary resolution.
pub const ENV_SLICER_BIN: &str = "OWO_PRINT_SLICER_BIN";

/// Relative executable path inside an `OrcaSlicer.app` macOS bundle.
const ORCA_BUNDLE_REL_PATH: &str = "OrcaSlicer.app/Contents/MacOS/OrcaSlicer";

/// Relative executable path inside a `BambuStudio.app` macOS bundle.
const BAMBU_BUNDLE_REL_PATH: &str = "BambuStudio.app/Contents/MacOS/BambuStudio";

/// Standard macOS system applications root directory.
const SYSTEM_APPLICATIONS_DIR: &str = "/Applications";

/// POSIX permission bitmask checking any execute bit (user/group/other).
const UNIX_EXEC_BIT_MASK: u32 = 0o111;

/// POSIX permission bitmask checking world-writable bit.
const UNIX_WORLD_WRITE_MASK: u32 = 0o002;

/// Supported headless slicer engine flavors.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SlicerKind {
    /// Prefer `OrcaSlicer`, falling back to `BambuStudio` or filename/probe inference.
    #[default]
    Auto,
    /// OrcaSlicer macOS bundle or compatible CLI executable.
    OrcaSlicer,
    /// BambuStudio macOS bundle or compatible CLI executable.
    BambuStudio,
}

/// Validated, canonicalized slicer binary descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlicerBinary {
    /// Resolved slicer flavor.
    pub kind: SlicerKind,
    /// Canonical path to the validated non-symlink executable file.
    pub path: PathBuf,
}

/// Checks whether an `OsStr` contains NUL or ASCII control characters (`0x00..=0x1F`, `0x7F`).
pub(crate) fn has_control_or_nul(raw: &OsStr) -> bool {
    raw.as_encoded_bytes()
        .iter()
        .any(|&b| b <= 0x1F || b == 0x7F)
}

/// Bidi embeddings, overrides, isolates and marks, which can make a name display as another.
fn is_bidi_format(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Whether `s` holds a control (C0, DEL, C1) or bidi formatting character.
pub(crate) fn has_control_or_bidi(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || is_bidi_format(c))
}

/// Infers slicer flavor from the binary filename when [`SlicerKind::Auto`] is requested.
fn infer_kind_from_path(path: &Path) -> SlicerKind {
    let lower = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if lower.contains("orca") {
        SlicerKind::OrcaSlicer
    } else if lower.contains("bambu") {
        SlicerKind::BambuStudio
    } else {
        SlicerKind::Auto
    }
}

/// Validates a candidate slicer executable path fail-closed:
/// non-empty, no NUL/control characters, no `..` traversal, leaf not a symlink,
/// canonicalized regular executable file, not world-writable, and parent directory
/// not world-writable.
///
/// Also the gate for `Build123dRunner`'s Python interpreter: tightening it for slicers
/// tightens `--build-script` too.
pub fn validate_slicer_executable(path: &Path) -> Result<PathBuf, SlicerError> {
    if path.as_os_str().is_empty() {
        return Err(SlicerError::InvalidPath {
            path: path.to_path_buf(),
            reason: "slicer binary path must not be empty".to_owned(),
        });
    }

    if has_control_or_nul(path.as_os_str()) {
        return Err(SlicerError::InvalidPath {
            path: path.to_path_buf(),
            reason: "slicer binary path contains NUL or control characters".to_owned(),
        });
    }

    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(SlicerError::InvalidPath {
            path: path.to_path_buf(),
            reason: "slicer binary path must not contain '..' traversal".to_owned(),
        });
    }

    // Reject leaf symlinks explicitly before canonicalization (policies/security.md §5).
    let leaf_meta = fs::symlink_metadata(path).map_err(|err| SlicerError::InvalidPath {
        path: path.to_path_buf(),
        reason: format!("unable to inspect slicer binary: {err}"),
    })?;
    if leaf_meta.file_type().is_symlink() {
        return Err(SlicerError::InvalidPath {
            path: path.to_path_buf(),
            reason: "slicer binary path must not be a symlink".to_owned(),
        });
    }

    let canonical = fs::canonicalize(path).map_err(|err| SlicerError::InvalidPath {
        path: path.to_path_buf(),
        reason: format!("unable to canonicalize slicer binary: {err}"),
    })?;

    let meta = fs::metadata(&canonical).map_err(|err| SlicerError::InvalidPath {
        path: canonical.clone(),
        reason: format!("unable to stat slicer binary: {err}"),
    })?;

    if !meta.is_file() {
        return Err(SlicerError::InvalidPath {
            path: canonical,
            reason: "slicer binary path is not a regular file".to_owned(),
        });
    }

    let mode = meta.permissions().mode();
    if mode & UNIX_EXEC_BIT_MASK == 0 {
        return Err(SlicerError::InvalidPath {
            path: canonical,
            reason: "slicer binary is not executable".to_owned(),
        });
    }

    if mode & UNIX_WORLD_WRITE_MASK != 0 {
        return Err(SlicerError::InvalidPath {
            path: canonical,
            reason: "slicer binary must not be world-writable".to_owned(),
        });
    }

    let parent = canonical.parent().ok_or_else(|| SlicerError::InvalidPath {
        path: canonical.clone(),
        reason: "slicer binary has no parent directory".to_owned(),
    })?;

    let parent_meta = fs::metadata(parent).map_err(|err| SlicerError::InvalidPath {
        path: parent.to_path_buf(),
        reason: format!("unable to stat slicer parent directory: {err}"),
    })?;

    if parent_meta.permissions().mode() & UNIX_WORLD_WRITE_MASK != 0 {
        return Err(SlicerError::InvalidPath {
            path: canonical,
            reason: "slicer binary parent directory must not be world-writable".to_owned(),
        });
    }

    Ok(canonical)
}

/// Validates an override path (explicit config or `OWO_PRINT_SLICER_BIN`) and resolves its flavor.
fn resolve_override(kind: SlicerKind, path: &Path) -> Result<SlicerBinary, SlicerError> {
    let canonical = validate_slicer_executable(path)?;
    let resolved_kind = match kind {
        SlicerKind::Auto => infer_kind_from_path(&canonical),
        explicit => explicit,
    };
    Ok(SlicerBinary {
        kind: resolved_kind,
        path: canonical,
    })
}

/// Resolves a local slicer binary using `explicit_path`, `OWO_PRINT_SLICER_BIN`,
/// `/Applications/*.app`, and `~/Applications/*.app`.
pub fn discover_slicer(
    kind: SlicerKind,
    explicit_path: Option<&Path>,
) -> Result<SlicerBinary, SlicerError> {
    let env_override = std::env::var_os(ENV_SLICER_BIN);
    let user_apps_dir = std::env::var_os("HOME").and_then(|raw_home| {
        let home = PathBuf::from(&raw_home);
        if raw_home.is_empty()
            || !home.is_absolute()
            || has_control_or_nul(&raw_home)
            || home.components().any(|c| matches!(c, Component::ParentDir))
        {
            return None;
        }
        Some(home.join("Applications"))
    });
    discover_slicer_with(
        kind,
        explicit_path,
        env_override.as_deref(),
        Path::new(SYSTEM_APPLICATIONS_DIR),
        user_apps_dir.as_deref(),
    )
}

/// Pure testable discovery entrypoint accepting explicit environment override and bundle roots.
pub fn discover_slicer_with(
    kind: SlicerKind,
    explicit_path: Option<&Path>,
    env_override: Option<&OsStr>,
    system_apps_dir: &Path,
    user_apps_dir: Option<&Path>,
) -> Result<SlicerBinary, SlicerError> {
    if let Some(path) = explicit_path {
        return resolve_override(kind, path);
    }

    if let Some(raw_env) = env_override {
        return resolve_override(kind, Path::new(raw_env));
    }

    let mut candidates: Vec<(SlicerKind, PathBuf)> = Vec::with_capacity(4);
    let push_root = |root: &Path, list: &mut Vec<(SlicerKind, PathBuf)>| match kind {
        SlicerKind::Auto => {
            list.push((SlicerKind::OrcaSlicer, root.join(ORCA_BUNDLE_REL_PATH)));
            list.push((SlicerKind::BambuStudio, root.join(BAMBU_BUNDLE_REL_PATH)));
        }
        SlicerKind::OrcaSlicer => {
            list.push((SlicerKind::OrcaSlicer, root.join(ORCA_BUNDLE_REL_PATH)));
        }
        SlicerKind::BambuStudio => {
            list.push((SlicerKind::BambuStudio, root.join(BAMBU_BUNDLE_REL_PATH)));
        }
    };

    push_root(system_apps_dir, &mut candidates);
    if let Some(user_root) = user_apps_dir {
        push_root(user_root, &mut candidates);
    }

    let mut searched = Vec::with_capacity(candidates.len());
    for (candidate_kind, candidate_path) in candidates {
        searched.push(candidate_path.clone());
        match fs::symlink_metadata(&candidate_path) {
            Ok(_) => {
                let canonical = validate_slicer_executable(&candidate_path)?;
                return Ok(SlicerBinary {
                    kind: candidate_kind,
                    path: canonical,
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(SlicerError::InvalidPath {
                    path: candidate_path,
                    reason: format!("unable to inspect slicer candidate: {err}"),
                });
            }
        }
    }

    Err(SlicerError::BinaryNotFound { searched })
}
