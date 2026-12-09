// SPDX-License-Identifier: Apache-2.0

//! Tests for `scripts/uninstall.sh` (Clean Removal Contract: Tier-1 default,
//! Tier-2 `--purge-data` Crypto-Shred order, `--dry-run`, `--yes`, Bash 3.2
//! syntax, and symlink/path-traversal refusal).

mod common;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use common::{TestDir, TestResult};

fn repo_root() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("failed to locate workspace root from CARGO_MANIFEST_DIR")?;
    Ok(root.to_path_buf())
}

fn uninstall_script() -> Result<PathBuf, Box<dyn std::error::Error>> {
    Ok(repo_root()?.join("scripts").join("uninstall.sh"))
}

struct FakeFootprint {
    _root: TestDir,
    home: PathBuf,
    libexec_printd: PathBuf,
    bin_print: PathBuf,
    bin_printd: PathBuf,
    launch_agent: PathBuf,
    control_sock: PathBuf,
    component_manifest: PathBuf,
    service_descriptor: PathBuf,
    print_toml: PathBuf,
    print_toml_lock: PathBuf,
    queue_json: PathBuf,
    approval_card: PathBuf,
    shared_mcp_policy: PathBuf,
    shared_audit_log: PathBuf,
}

impl FakeFootprint {
    fn new() -> std::io::Result<Self> {
        let root = TestDir::new()?;
        let home = root.path().join("home");
        let libexec_dir = home.join(".local").join("libexec");
        let bin_dir = home.join(".local").join("bin");
        let components_dir = home
            .join(".local")
            .join("share")
            .join("owo")
            .join("components");
        let launch_agents = home.join("Library").join("LaunchAgents");
        let config_dir = home.join(".config").join("owo");
        let services_dir = config_dir.join("services");
        let support_print = home
            .join("Library")
            .join("Application Support")
            .join("owo")
            .join("print");
        let approvals_dir = support_print.join("approvals");
        let shared_mcp_dir = home
            .join("Library")
            .join("Application Support")
            .join("owo")
            .join("mcp");

        for dir in [
            &libexec_dir,
            &bin_dir,
            &components_dir,
            &launch_agents,
            &services_dir,
            &approvals_dir,
            &shared_mcp_dir,
        ] {
            fs::create_dir_all(dir)?;
        }

        let libexec_printd = libexec_dir.join("owo-printd");
        let bin_print = bin_dir.join("owo-print");
        let bin_printd = bin_dir.join("owo-printd");
        let launch_agent = launch_agents.join("dev.constdecimalserrno.owo-printd.plist");
        let control_sock = support_print.join("control.sock");
        let component_manifest = components_dir.join("print.json");
        let service_descriptor = services_dir.join("print.json");
        let print_toml = config_dir.join("print.toml");
        let print_toml_lock = config_dir.join("print.toml.lock");
        let queue_json = support_print.join("queue.json");
        let approval_card = approvals_dir.join("apr_test.json");
        let shared_mcp_policy = config_dir.join("mcp-policy.toml");
        let shared_audit_log = shared_mcp_dir.join("audit.jsonl");

        for file in [
            &libexec_printd,
            &bin_print,
            &bin_printd,
            &launch_agent,
            &control_sock,
            &component_manifest,
            &service_descriptor,
            &print_toml,
            &print_toml_lock,
            &queue_json,
            &approval_card,
            &shared_mcp_policy,
            &shared_audit_log,
        ] {
            fs::write(file, b"fixture")?;
        }

        Ok(Self {
            _root: root,
            home,
            libexec_printd,
            bin_print,
            bin_printd,
            launch_agent,
            control_sock,
            component_manifest,
            service_descriptor,
            print_toml,
            print_toml_lock,
            queue_json,
            approval_card,
            shared_mcp_policy,
            shared_audit_log,
        })
    }

    fn run(&self, args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
        let script = uninstall_script()?;
        let output = Command::new("/bin/bash")
            .arg(&script)
            .args(args)
            .env("OWO_PRINT_HOME", &self.home)
            .env_remove("OWO_CONFIG_DIR")
            .stdin(Stdio::null())
            .output()?;
        Ok(output)
    }
}

#[test]
fn script_is_executable_bash32_valid_and_has_no_eval() -> TestResult {
    let script = uninstall_script()?;
    let meta = fs::metadata(&script)?;
    assert_ne!(
        meta.permissions().mode() & 0o111,
        0,
        "scripts/uninstall.sh must be executable"
    );

    let syntax = Command::new("/bin/bash").arg("-n").arg(&script).output()?;
    assert!(
        syntax.status.success(),
        "/bin/bash -n failed: {}",
        String::from_utf8_lossy(&syntax.stderr)
    );

    let contents = fs::read_to_string(&script)?;
    assert!(
        contents.starts_with("#!/bin/bash\n"),
        "script must use #!/bin/bash for macOS Bash 3.2 compatibility"
    );
    assert!(
        contents.contains("set -euo pipefail"),
        "script must enable set -euo pipefail"
    );
    for forbidden in ["eval ", "sh -c", "bash -c"] {
        assert!(
            !contents.contains(forbidden),
            "script must not contain forbidden construct `{forbidden}`"
        );
    }
    Ok(())
}

#[test]
fn dry_run_leaves_all_files_intact_and_reports_crypto_shred_order() -> TestResult {
    let fx = FakeFootprint::new()?;

    let tier1 = fx.run(&["--dry-run"])?;
    assert!(
        tier1.status.success(),
        "tier-1 dry-run failed: {}",
        String::from_utf8_lossy(&tier1.stderr)
    );
    let tier1_out = String::from_utf8_lossy(&tier1.stdout);
    assert!(
        tier1_out.contains("libexec/owo-printd"),
        "stdout: {tier1_out}"
    );
    assert!(tier1_out.contains("control.sock"), "stdout: {tier1_out}");
    assert!(tier1_out.contains("print.json"), "stdout: {tier1_out}");
    assert!(
        !tier1_out.contains("delete-generic-password"),
        "tier-1 dry-run must not delete Keychain items: {tier1_out}"
    );
    assert!(fx.libexec_printd.exists());
    assert!(fx.bin_print.exists());
    assert!(fx.control_sock.exists());
    assert!(fx.service_descriptor.exists());
    assert!(fx.print_toml.exists());

    let tier2 = fx.run(&["--purge-data", "--dry-run"])?;
    assert!(
        tier2.status.success(),
        "tier-2 dry-run failed: {}",
        String::from_utf8_lossy(&tier2.stderr)
    );
    let tier2_out = String::from_utf8_lossy(&tier2.stdout);
    let keychain_pos = tier2_out
        .find("security delete-generic-password -s dev.constdecimalserrno.owo-print")
        .ok_or("tier-2 dry-run missing Keychain delete-generic-password step")?;
    let support_pos = tier2_out
        .find("Application Support/owo/print")
        .ok_or("tier-2 dry-run missing Application Support/owo/print removal")?;
    let config_pos = tier2_out
        .find("print.toml")
        .ok_or("tier-2 dry-run missing print.toml removal")?;
    assert!(
        keychain_pos < support_pos && keychain_pos < config_pos,
        "Crypto-Shred invariant violated: Keychain deletion must precede disk deletion.\n{tier2_out}"
    );

    assert!(fx.bin_print.exists());
    assert!(fx.print_toml.exists());
    assert!(fx.queue_json.exists());
    assert!(fx.approval_card.exists());
    Ok(())
}

#[test]
fn tier1_removes_runtime_and_binaries_but_keeps_user_data_and_shared_files() -> TestResult {
    let fx = FakeFootprint::new()?;

    let out = fx.run(&["--yes"])?;
    assert!(
        out.status.success(),
        "tier-1 uninstall failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert!(
        !fx.libexec_printd.exists(),
        "libexec/owo-printd binary should be removed"
    );
    assert!(
        !fx.bin_print.exists(),
        "legacy owo-print binary should be removed"
    );
    assert!(
        !fx.bin_printd.exists(),
        "legacy owo-printd binary should be removed"
    );
    assert!(
        !fx.launch_agent.exists(),
        "LaunchAgent plist should be removed"
    );
    assert!(!fx.control_sock.exists(), "control.sock should be removed");
    assert!(
        !fx.component_manifest.exists(),
        "share/owo/components/print.json should be removed"
    );
    assert!(
        !fx.service_descriptor.exists(),
        "services/print.json should be removed"
    );

    assert!(fx.print_toml.exists(), "Tier-1 must preserve print.toml");
    assert!(fx.queue_json.exists(), "Tier-1 must preserve queue.json");
    assert!(
        fx.approval_card.exists(),
        "Tier-1 must preserve approval cards"
    );
    assert!(
        fx.shared_mcp_policy.exists(),
        "Tier-1 must preserve shared mcp-policy.toml"
    );
    assert!(
        fx.shared_audit_log.exists(),
        "Tier-1 must preserve shared mcp/audit.jsonl"
    );
    Ok(())
}

#[test]
fn tier2_purge_data_removes_product_data_and_preserves_shared_owo_files() -> TestResult {
    let fx = FakeFootprint::new()?;

    let out = fx.run(&["--purge-data", "--yes"])?;
    assert!(
        out.status.success(),
        "tier-2 uninstall failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert!(!fx.libexec_printd.exists());
    assert!(!fx.bin_print.exists());
    assert!(!fx.bin_printd.exists());
    assert!(!fx.launch_agent.exists());
    assert!(!fx.control_sock.exists());
    assert!(!fx.component_manifest.exists());
    assert!(!fx.service_descriptor.exists());
    assert!(!fx.print_toml.exists(), "Tier-2 must remove print.toml");
    assert!(
        !fx.print_toml_lock.exists(),
        "Tier-2 must remove print.toml.lock"
    );
    assert!(!fx.queue_json.exists(), "Tier-2 must remove queue.json");
    assert!(
        !fx.approval_card.exists(),
        "Tier-2 must remove Application Support/owo/print/"
    );

    assert!(
        fx.shared_mcp_policy.exists(),
        "Tier-2 must NEVER remove shared mcp-policy.toml"
    );
    assert!(
        fx.shared_audit_log.exists(),
        "Tier-2 must NEVER remove shared mcp/audit.jsonl"
    );
    Ok(())
}

#[test]
fn rejects_unknown_flags_and_non_interactive_without_yes() -> TestResult {
    let fx = FakeFootprint::new()?;

    let bad_flag = fx.run(&["--bogus"])?;
    assert!(!bad_flag.status.success());
    assert!(
        String::from_utf8_lossy(&bad_flag.stderr).contains("unknown option"),
        "expected unknown option error, got: {}",
        String::from_utf8_lossy(&bad_flag.stderr)
    );
    assert!(fx.bin_print.exists());

    let no_yes = fx.run(&[])?;
    assert!(
        !no_yes.status.success(),
        "non-interactive invocation without --yes or --dry-run must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&no_yes.stderr).contains("--yes"),
        "expected --yes requirement error, got: {}",
        String::from_utf8_lossy(&no_yes.stderr)
    );
    assert!(fx.bin_print.exists());
    Ok(())
}

fn assert_refused(
    args: &[&str],
    home: &Path,
    config_dir: Option<&Path>,
    expected_stderr: &str,
) -> TestResult {
    let script = uninstall_script()?;
    let mut cmd = Command::new("/bin/bash");
    cmd.arg(&script)
        .args(args)
        .env("OWO_PRINT_HOME", home)
        .stdin(Stdio::null());
    match config_dir {
        Some(dir) => {
            cmd.env("OWO_CONFIG_DIR", dir);
        }
        None => {
            cmd.env_remove("OWO_CONFIG_DIR");
        }
    }
    let out = cmd.output()?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "expected failure for args={args:?} home={} config_dir={config_dir:?}",
        home.display()
    );
    assert!(
        stderr.contains(expected_stderr),
        "expected stderr containing `{expected_stderr}`, got: {stderr}"
    );
    Ok(())
}

#[test]
fn refuses_path_traversal_multi_slash_and_symlinks_at_sensitive_targets() -> TestResult {
    let root = TestDir::new()?;

    // 1. Path traversal, root/multi-slash, and relative OWO_CONFIG_DIR fail closed.
    assert_refused(&["--dry-run"], Path::new("/tmp/../tmp"), None, "..")?;
    assert_refused(&["--dry-run"], Path::new("//"), None, "must not be /")?;
    assert_refused(
        &["--dry-run"],
        root.path(),
        Some(Path::new("///")),
        "must not be /",
    )?;
    assert_refused(
        &["--dry-run"],
        root.path(),
        Some(Path::new("relative/config")),
        "absolute path",
    )?;

    // 2. Symlinked OWO_PRINT_HOME with trailing slashes must still fail closed.
    let outside = root.path().join("outside-victim");
    fs::create_dir_all(&outside)?;
    let victim_file = outside.join("precious.txt");
    fs::write(&victim_file, b"keep-me")?;

    let sym_root = root.path().join("sym-home-link");
    symlink(&outside, &sym_root)?;
    let sym_root_slashes = PathBuf::from(format!("{}//", sym_root.display()));
    assert_refused(
        &["--purge-data", "--yes"],
        &sym_root_slashes,
        None,
        "symlink",
    )?;
    assert!(victim_file.exists());

    // 3. Symlink at ~/Library/Application Support/owo/print pointing outside must be refused.
    let home = root.path().join("symlink-home");
    let support_owo = home.join("Library").join("Application Support").join("owo");
    fs::create_dir_all(&support_owo)?;
    symlink(&outside, support_owo.join("print"))?;
    assert_refused(&["--purge-data", "--yes"], &home, None, "symlink")?;
    assert!(
        victim_file.exists(),
        "symlink target outside Application Support must remain untouched"
    );

    // 4. Symlink at ~/.config/owo/print.toml pointing outside must be refused.
    let home2 = root.path().join("symlink-cfg-home");
    let cfg_dir = home2.join(".config").join("owo");
    fs::create_dir_all(&cfg_dir)?;
    symlink(&victim_file, cfg_dir.join("print.toml"))?;
    assert_refused(&["--purge-data", "--yes"], &home2, None, "symlink")?;
    assert!(
        victim_file.exists(),
        "symlink target of print.toml must remain untouched"
    );

    // 5. Symlink at ~/.local/libexec pointing outside must be refused.
    let home3 = root.path().join("symlink-libexec-home");
    let local_dir = home3.join(".local");
    fs::create_dir_all(&local_dir)?;
    let outside_bin = outside.join("owo-printd");
    fs::write(&outside_bin, b"keep-me")?;
    symlink(&outside, local_dir.join("libexec"))?;
    assert_refused(&["--yes"], &home3, None, "symlink")?;
    assert!(
        outside_bin.exists(),
        "symlink target outside ~/.local/libexec must remain untouched"
    );

    Ok(())
}
