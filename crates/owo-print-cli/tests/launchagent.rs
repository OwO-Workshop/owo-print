// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `owo-printd` Aqua LaunchAgent plist rendering and installation.

mod common;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::process::Command;

use common::{TestDir, TestResult};
use owo_print_cli::launchagent::{
    LAUNCHAGENT_FILENAME, LAUNCHAGENT_LABEL, install_aqua_launchagent, plist_path,
};
use owo_print_cli::paths::{ENV_PRINT_HOME, Paths};

#[test]
fn install_aqua_launchagent_writes_valid_0600_plist_and_refuses_symlinks() -> TestResult {
    let dir = TestDir::new()?;
    let home = dir.path().join("home");
    fs::create_dir_all(&home)?;
    let bin = dir.path().join("owo-printd");
    fs::write(&bin, b"#!/bin/sh\n")?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700))?;

    let paths = Paths::rooted_at(&home);
    let installed = install_aqua_launchagent(&paths, &bin)?;
    assert_eq!(installed, plist_path(&paths));
    assert_eq!(
        installed.file_name().and_then(|n| n.to_str()),
        Some(LAUNCHAGENT_FILENAME)
    );

    let meta = fs::symlink_metadata(&installed)?;
    assert!(meta.file_type().is_file());
    assert_eq!(meta.mode() & 0o777, 0o600, "plist must be mode 0600");

    let contents = fs::read_to_string(&installed)?;
    for required in [
        format!("<string>{LAUNCHAGENT_LABEL}</string>"),
        format!("<string>{}</string>", bin.display()),
        "<key>LimitLoadToSessionType</key>\n  <string>Aqua</string>".to_owned(),
        "<key>RunAtLoad</key>\n  <true/>".to_owned(),
        "<key>KeepAlive</key>\n  <false/>".to_owned(),
    ] {
        assert!(
            contents.contains(&required),
            "installed plist missing {required}:\n{contents}"
        );
    }
    assert!(
        !contents.contains("<key>KeepAlive</key>\n  <true/>"),
        "installed plist must set KeepAlive=false to prevent launchd respawn after component.stop"
    );

    // Validate XML syntax with macOS `plutil -lint`.
    #[cfg(target_os = "macos")]
    {
        let status = Command::new("/usr/bin/plutil")
            .args(["-lint", "-s"])
            .arg(&installed)
            .status()?;
        assert!(status.success(), "plutil -lint failed for installed plist");
    }

    // Re-installing over an existing regular file succeeds atomically.
    let reinstalled = install_aqua_launchagent(&paths, &bin)?;
    assert_eq!(reinstalled, installed);

    // Symlinked binary_path fails closed.
    let bin_link = dir.path().join("owo-printd-link");
    symlink(&bin, &bin_link)?;
    assert!(install_aqua_launchagent(&paths, &bin_link).is_err());

    // Existing symlink at plist destination fails closed.
    let decoy = dir.path().join("decoy.plist");
    fs::write(&decoy, b"decoy")?;
    fs::remove_file(&installed)?;
    symlink(&decoy, &installed)?;
    assert!(install_aqua_launchagent(&paths, &bin).is_err());
    assert_eq!(fs::read_to_string(&decoy)?, "decoy");

    // Symlinked LaunchAgents directory fails closed.
    let home2 = dir.path().join("home2");
    fs::create_dir_all(home2.join("Library"))?;
    let fake_agents = dir.path().join("fake-agents");
    fs::create_dir_all(&fake_agents)?;
    symlink(&fake_agents, home2.join("Library").join("LaunchAgents"))?;
    let paths2 = Paths::rooted_at(&home2);
    assert!(install_aqua_launchagent(&paths2, &bin).is_err());

    Ok(())
}

#[test]
fn owo_printd_cli_print_and_install_launchagent_flags() -> TestResult {
    let dir = TestDir::new()?;
    let home = dir.path().join("home");
    fs::create_dir_all(&home)?;
    let exe = env!("CARGO_BIN_EXE_owo-printd");

    let printed = Command::new(exe)
        .arg("--print-launchagent")
        .env(ENV_PRINT_HOME, &home)
        .output()?;
    assert!(
        printed.status.success(),
        "--print-launchagent failed: {}",
        String::from_utf8_lossy(&printed.stderr)
    );
    let stdout = String::from_utf8(printed.stdout)?;
    assert!(stdout.contains("<string>Aqua</string>"));
    assert!(stdout.contains(LAUNCHAGENT_LABEL));

    let installed = Command::new(exe)
        .arg("--install-launchagent")
        .env(ENV_PRINT_HOME, &home)
        .output()?;
    assert!(
        installed.status.success(),
        "--install-launchagent failed: {}",
        String::from_utf8_lossy(&installed.stderr)
    );
    let expected = plist_path(&Paths::rooted_at(&home));
    assert!(
        expected.is_file(),
        "expected plist at {}",
        expected.display()
    );
    Ok(())
}

#[test]
fn checked_in_launchd_plist_preserves_keepalive_false_and_socket_activation() -> TestResult {
    let plist_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../launchd/dev.constdecimalserrno.owo-printd.plist");
    let contents = fs::read_to_string(&plist_path)?;
    assert!(
        contents.contains("<key>KeepAlive</key>\n  <false/>"),
        "launchd plist must keep KeepAlive=false"
    );
    assert!(
        contents.contains("<string>--launchd</string>"),
        "launchd plist must pass --launchd so UnixIpcListener never unlinks the inherited socket"
    );
    assert!(
        contents.contains("<key>OwoPrintControlSocket</key>"),
        "launchd plist must declare OwoPrintControlSocket"
    );
    Ok(())
}
