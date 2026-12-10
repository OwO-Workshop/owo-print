// SPDX-License-Identifier: Apache-2.0

//! macOS `Aqua` LaunchAgent plist renderer and fail-closed installer for `owo-printd`.
//!
//! Running `owo-printd` inside the user's `Aqua` GUI session ensures access to
//! `login.keychain-db` and macOS Local Network permissions even when clients invoke
//! `owo print ...` from a headless `Background` session.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use crate::paths::{Paths, find_symlink_ancestor};
use crate::secure_fs::{euid, write_new_private};

/// Canonical LaunchAgent label matching `share/owo/components/print.json` and `scripts/uninstall.sh`.
pub const LAUNCHAGENT_LABEL: &str = "dev.constdecimalserrno.owo-printd";

/// LaunchAgent plist filename under `~/Library/LaunchAgents/`.
pub const LAUNCHAGENT_FILENAME: &str = "dev.constdecimalserrno.owo-printd.plist";

/// Destination plist path: `<home>/Library/LaunchAgents/dev.constdecimalserrno.owo-printd.plist`.
#[must_use]
pub fn plist_path(paths: &Paths) -> PathBuf {
    paths
        .home
        .join("Library")
        .join("LaunchAgents")
        .join(LAUNCHAGENT_FILENAME)
}

/// Log directory: `<home>/Library/Logs`.
#[must_use]
pub fn logs_dir(paths: &Paths) -> PathBuf {
    paths.home.join("Library").join("Logs")
}

/// Renders an XML-escaped macOS `Aqua` LaunchAgent plist for `owo-printd`.
///
/// Validates that `binary_path` and `logs_dir` are absolute UTF-8 paths without `..` or
/// control characters.
pub fn render_aqua_plist(binary_path: &Path, logs_dir: &Path) -> Result<String, String> {
    let bin = validate_plist_path("binary_path", binary_path)?;
    let logs = validate_plist_path("logs_dir", logs_dir)?;
    let stdout_log = xml_escape(&format!("{logs}/owo-printd.out.log"));
    let stderr_log = xml_escape(&format!("{logs}/owo-printd.err.log"));
    let bin_escaped = xml_escape(bin);
    let label_escaped = xml_escape(LAUNCHAGENT_LABEL);

    Ok(format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
            "<plist version=\"1.0\">\n",
            "<dict>\n",
            "  <key>Label</key>\n",
            "  <string>{label_escaped}</string>\n",
            "\n",
            "  <key>ProgramArguments</key>\n",
            "  <array>\n",
            "    <string>{bin_escaped}</string>\n",
            "  </array>\n",
            "\n",
            "  <key>LimitLoadToSessionType</key>\n",
            "  <string>Aqua</string>\n",
            "  <key>RunAtLoad</key>\n",
            "  <true/>\n",
            "  <key>KeepAlive</key>\n",
            "  <false/>\n",
            "  <key>ProcessType</key>\n",
            "  <string>Standard</string>\n",
            "  <key>ExitTimeOut</key>\n",
            "  <integer>5</integer>\n",
            "  <key>ThrottleInterval</key>\n",
            "  <integer>1</integer>\n",
            "  <key>StandardOutPath</key>\n",
            "  <string>{stdout_log}</string>\n",
            "  <key>StandardErrorPath</key>\n",
            "  <string>{stderr_log}</string>\n",
            "</dict>\n",
            "</plist>\n",
        ),
        label_escaped = label_escaped,
        bin_escaped = bin_escaped,
        stdout_log = stdout_log,
        stderr_log = stderr_log,
    ))
}

/// Atomically installs the `Aqua` LaunchAgent plist at
/// `<home>/Library/LaunchAgents/dev.constdecimalserrno.owo-printd.plist` with mode `0600`
/// and `O_NOFOLLOW`, refusing symlinks on `binary_path`, any destination ancestor, or an
/// existing plist path.
pub fn install_aqua_launchagent(paths: &Paths, binary_path: &Path) -> Result<PathBuf, String> {
    let _ = validate_plist_path("binary_path", binary_path)?;
    if let Some(link) = find_symlink_ancestor(binary_path) {
        return Err(format!(
            "binary_path runs through symlink {}",
            link.display()
        ));
    }
    let bin_meta = fs::symlink_metadata(binary_path)
        .map_err(|err| format!("binary_path ({}): {err}", binary_path.display()))?;
    if bin_meta.file_type().is_symlink() || !bin_meta.is_file() {
        return Err("binary_path must be a regular executable file, not a symlink".to_owned());
    }

    let dest = plist_path(paths);
    let logs = logs_dir(paths);
    if let Some(link) = find_symlink_ancestor(&dest) {
        return Err(format!(
            "LaunchAgent path runs through symlink {}",
            link.display()
        ));
    }
    if let Some(link) = find_symlink_ancestor(&logs) {
        return Err(format!(
            "logs directory runs through symlink {}",
            link.display()
        ));
    }

    let agents_dir = dest
        .parent()
        .ok_or_else(|| "LaunchAgent plist path has no parent directory".to_owned())?;
    ensure_user_dir(agents_dir).map_err(|err| format!("LaunchAgents dir: {err}"))?;
    ensure_user_dir(&logs).map_err(|err| format!("Logs dir: {err}"))?;

    if let Ok(meta) = fs::symlink_metadata(&dest)
        && !meta.file_type().is_file()
    {
        return Err(format!(
            "refusing to replace symlink or non-regular file at {}",
            dest.display()
        ));
    }

    let plist = render_aqua_plist(binary_path, &logs)?;
    let tmp = agents_dir.join(format!("{LAUNCHAGENT_FILENAME}.{}.tmp", std::process::id()));
    let written = write_new_private(&tmp, plist.as_bytes()).and_then(|()| fs::rename(&tmp, &dest));
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written.map_err(|err| format!("writing {}: {err}", dest.display()))?;
    File::open(agents_dir)
        .and_then(|dir| dir.sync_all())
        .map_err(|err| format!("syncing {}: {err}", agents_dir.display()))?;

    Ok(dest)
}

/// Creates `dir` if missing and verifies it is a real non-symlink directory owned by `euid()`.
///
/// Unlike `ensure_private_dir`, this permits macOS's standard `0755` mode on
/// `~/Library/LaunchAgents` and `~/Library/Logs`.
fn ensure_user_dir(dir: &Path) -> io::Result<()> {
    if fs::symlink_metadata(dir).is_err() {
        fs::create_dir_all(dir)?;
    }
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{}: must be a real directory, not a symlink", dir.display()),
        ));
    }
    if meta.uid() != euid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{}: not owned by the current user", dir.display()),
        ));
    }
    Ok(())
}

/// Validates a path embedded into a plist string value.
fn validate_plist_path<'a>(field: &str, path: &'a Path) -> Result<&'a str, String> {
    let text = path
        .to_str()
        .ok_or_else(|| format!("{field} must be valid UTF-8"))?;
    if text.is_empty()
        || text.bytes().any(|b| b < 0x20 || b == 0x7F)
        || !path.is_absolute()
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "{field} must be an absolute path without '..' or control characters"
        ));
    }
    Ok(text)
}

/// Escapes XML 1.0 special characters for safe interpolation inside `<string>...</string>`.
#[must_use]
pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_escape_escapes_all_five_xml_entities() {
        assert_eq!(
            xml_escape("a&b<c>d\"e'f"),
            "a&amp;b&lt;c&gt;d&quot;e&apos;f"
        );
    }

    #[test]
    fn render_aqua_plist_contains_required_keys_and_escapes_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let plist = render_aqua_plist(
            Path::new("/opt/owo/bin/owo-printd"),
            Path::new("/opt/owo/logs & more"),
        )?;
        for expected in [
            "<key>Label</key>\n  <string>dev.constdecimalserrno.owo-printd</string>",
            "<string>/opt/owo/bin/owo-printd</string>",
            "<key>LimitLoadToSessionType</key>\n  <string>Aqua</string>",
            "<key>RunAtLoad</key>\n  <true/>",
            "<key>KeepAlive</key>\n  <false/>",
            "<string>/opt/owo/logs &amp; more/owo-printd.out.log</string>",
            "<string>/opt/owo/logs &amp; more/owo-printd.err.log</string>",
        ] {
            assert!(plist.contains(expected), "missing {expected} in:\n{plist}");
        }
        assert!(
            !plist.contains("<key>KeepAlive</key>\n  <true/>"),
            "Aqua plist must set KeepAlive=false so component.stop / lifecycle.quit never triggers respawn"
        );
        assert!(
            !plist.contains("--launchd"),
            "Aqua RunAtLoad plist must not pass --launchd socket-activation flag"
        );
        Ok(())
    }

    #[test]
    fn render_aqua_plist_rejects_relative_traversal_and_control_chars() {
        assert!(
            render_aqua_plist(Path::new("relative/owo-printd"), Path::new("/opt/logs")).is_err()
        );
        assert!(
            render_aqua_plist(Path::new("/opt/../bin/owo-printd"), Path::new("/opt/logs")).is_err()
        );
        assert!(
            render_aqua_plist(Path::new("/opt/bin/owo-printd\n"), Path::new("/opt/logs")).is_err()
        );
        assert!(
            render_aqua_plist(Path::new("/opt/bin/owo-printd"), Path::new("relative/logs"))
                .is_err()
        );
    }
}
