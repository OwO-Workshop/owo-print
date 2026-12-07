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
    bin_print: PathBuf,
    bin_printd: PathBuf,
    launch_agent: PathBuf,
    control_sock: PathBuf,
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
        let bin_dir = home.join(".local").join("bin");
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
            &bin_dir,
            &launch_agents,
            &services_dir,
            &approvals_dir,
            &shared_mcp_dir,
        ] {
            fs::create_dir_all(dir)?;
        }

        let bin_print = bin_dir.join("owo-print");
        let bin_printd = bin_dir.join("owo-printd");
        let launch_agent = launch_agents.join("dev.constdecimalserrno.owo-printd.plist");
        let control_sock = support_print.join("control.sock");
        let service_descriptor = services_dir.join("print.json");
        let print_toml = config_dir.join("print.toml");
        let print_toml_lock = config_dir.join("print.toml.lock");
        let queue_json = support_print.join("queue.json");
        let approval_card = approvals_dir.join("apr_test.json");
        let shared_mcp_policy = config_dir.join("mcp-policy.toml");
        let shared_audit_log = shared_mcp_dir.join("audit.jsonl");

        for file in [
            &bin_print,
            &bin_printd,
            &launch_agent,
            &control_sock,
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
            bin_print,
            bin_printd,
            launch_agent,
            control_sock,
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
    assert!(tier1_out.contains("control.sock"), "stdout: {tier1_out}");
    assert!(tier1_out.contains("print.json"), "stdout: {tier1_out}");
    assert!(
        !tier1_out.contains("delete-generic-password"),
        "tier-1 dry-run must not delete Keychain items: {tier1_out}"
    );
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

    assert!(!fx.bin_print.exists(), "owo-print binary should be removed");
    assert!(
        !fx.bin_printd.exists(),
        "owo-printd binary should be removed"
    );
    assert!(
        !fx.launch_agent.exists(),
        "LaunchAgent plist should be removed"
    );
    assert!(!fx.control_sock.exists(), "control.sock should be removed");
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

    assert!(!fx.bin_print.exists());
    assert!(!fx.bin_printd.exists());
    assert!(!fx.launch_agent.exists());
    assert!(!fx.control_sock.exists());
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

#[test]
fn refuses_path_traversal_and_symlinks_at_sensitive_targets() -> TestResult {
    let script = uninstall_script()?;
    let root = TestDir::new()?;

    // 1. Path traversal in OWO_PRINT_HOME must fail closed.
    let traversal = Command::new("/bin/bash")
        .arg(&script)
        .args(["--dry-run"])
        .env("OWO_PRINT_HOME", "/tmp/../tmp")
        .stdin(Stdio::null())
        .output()?;
    assert!(
        !traversal.status.success(),
        "OWO_PRINT_HOME with '..' must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&traversal.stderr).contains(".."),
        "expected traversal error, got: {}",
        String::from_utf8_lossy(&traversal.stderr)
    );

    // 2. Relative OWO_CONFIG_DIR must fail closed.
    let rel_cfg = Command::new("/bin/bash")
        .arg(&script)
        .args(["--dry-run"])
        .env("OWO_PRINT_HOME", root.path())
        .env("OWO_CONFIG_DIR", "relative/config")
        .stdin(Stdio::null())
        .output()?;
    assert!(
        !rel_cfg.status.success(),
        "relative OWO_CONFIG_DIR must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&rel_cfg.stderr).contains("absolute path"),
        "expected absolute path error, got: {}",
        String::from_utf8_lossy(&rel_cfg.stderr)
    );

    // 3. Symlink at ~/Library/Application Support/owo/print pointing outside must be refused.
    let outside = root.path().join("outside-victim");
    fs::create_dir_all(&outside)?;
    let victim_file = outside.join("precious.txt");
    fs::write(&victim_file, b"keep-me")?;

    let home = root.path().join("symlink-home");
    let support_owo = home.join("Library").join("Application Support").join("owo");
    fs::create_dir_all(&support_owo)?;
    symlink(&outside, support_owo.join("print"))?;

    let sym_run = Command::new("/bin/bash")
        .arg(&script)
        .args(["--purge-data", "--yes"])
        .env("OWO_PRINT_HOME", &home)
        .env_remove("OWO_CONFIG_DIR")
        .stdin(Stdio::null())
        .output()?;
    assert!(
        !sym_run.status.success(),
        "symlink at Application Support/owo/print must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&sym_run.stderr).contains("symlink"),
        "expected symlink error, got: {}",
        String::from_utf8_lossy(&sym_run.stderr)
    );
    assert!(
        victim_file.exists(),
        "symlink target outside Application Support must remain untouched"
    );

    // 4. Symlink at ~/.config/owo/print.toml pointing outside must be refused.
    let home2 = root.path().join("symlink-cfg-home");
    let cfg_dir = home2.join(".config").join("owo");
    fs::create_dir_all(&cfg_dir)?;
    symlink(&victim_file, cfg_dir.join("print.toml"))?;

    let sym_cfg = Command::new("/bin/bash")
        .arg(&script)
        .args(["--purge-data", "--yes"])
        .env("OWO_PRINT_HOME", &home2)
        .env_remove("OWO_CONFIG_DIR")
        .stdin(Stdio::null())
        .output()?;
    assert!(
        !sym_cfg.status.success(),
        "symlink at print.toml must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&sym_cfg.stderr).contains("symlink"),
        "expected symlink error, got: {}",
        String::from_utf8_lossy(&sym_cfg.stderr)
    );
    assert!(
        victim_file.exists(),
        "symlink target of print.toml must remain untouched"
    );

    Ok(())
}
