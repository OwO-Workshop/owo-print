// SPDX-License-Identifier: Apache-2.0

//! `owo print` fleet commands (`list`, `set-default`, `test`): atomic `0600` round-tripping
//! writes, fail-closed validation, and zero secret echo.

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use common::{TestDir, TestResult};
use owo_print_cli::fleet_cmd::{self, FleetEnv};
use owo_print_core::{FleetConfig, InMemoryCredentialStore};

/// Never a real code; tests grep every output and file for it.
const SECRET: &str = "Zq7Kx9Wp";

/// One `print.toml` under a private test dir and an in-memory credential store.
struct Fixture {
    /// Owns the private dir; dropping it leaves the files for post-mortem.
    _dir: TestDir,
    /// `print.toml` inside the dir; absent until a test writes it.
    config: PathBuf,
    /// Stands in for the Keychain.
    store: Arc<InMemoryCredentialStore>,
}

impl Fixture {
    /// Fresh private dir, no `print.toml`, empty store.
    fn new() -> std::io::Result<Self> {
        let dir = TestDir::new()?;
        let config = dir.path().join("print.toml");
        Ok(Self {
            _dir: dir,
            config,
            store: Arc::new(InMemoryCredentialStore::new()),
        })
    }

    /// Runs an `owo print` fleet command (`list`, `set-default`, `test`).
    fn run(&self, args: &[&str]) -> Result<String, String> {
        let args: Vec<String> = args.iter().map(|&a| a.to_owned()).collect();
        let mut no_prompt = || Err("access code prompt not available".to_owned());
        fleet_cmd::run(
            &args,
            FleetEnv {
                config: self.config.clone(),
                credentials: self.store.clone(),
                read_access_code: &mut no_prompt,
            },
        )
    }

    /// Writes `raw` as a `0600` `print.toml`, as a human editing it by hand would.
    fn write(&self, raw: &str) -> std::io::Result<()> {
        fs::write(&self.config, raw)?;
        fs::set_permissions(&self.config, fs::Permissions::from_mode(0o600))
    }

    /// Current `print.toml` text; fails if it does not exist.
    fn read(&self) -> std::io::Result<String> {
        fs::read_to_string(&self.config)
    }
}

/// Minimal valid `print.toml` with one H2C printer.
const ONE_PRINTER_TOML: &str = "\
schema_version = 1

[printers.h2c-desk]
label = \"Desk H2C\"
lan_ip = \"192.168.1.50\"
serial = \"0948AB123456789\"
model = \"bambu-h2c\"
backend = \"bambu-lan\"
";

/// Permission bits of `path`.
fn mode(path: &Path) -> std::io::Result<u32> {
    Ok(fs::metadata(path)?.permissions().mode() & 0o777)
}

#[test]
fn edits_keep_keys_the_runtime_profile_drops() -> TestResult {
    let fx = Fixture::new()?;
    fx.write(
        "# my printers\nschema_version = 1\n[slicer]\ntimeout_secs = 120\n[printers.shelf]\nlan_ip = \"10.0.0.20\"\nserial = \"01P00A123456789\"\nmodel = \"bambu-p1s\"\nbackend = \"bambu-lan\"\nvortek_hotends = 2\nams_units = 1\nmachine_profile = \"P1S 0.4\"\ndeveloper_mode = true\n[printers.h2c-desk]\nlabel = \"Desk H2C\"\nlan_ip = \"192.168.1.50\"\nserial = \"0948AB123456789\"\nmodel = \"bambu-h2c\"\nbackend = \"bambu-lan\"\n",
    )?;
    fx.run(&["set-default", "shelf"])?;
    assert_eq!(mode(&fx.config)?, 0o600);
    let raw = fx.read()?;
    for kept in [
        "# my printers",
        "timeout_secs = 120",
        "vortek_hotends = 2",
        "ams_units = 1",
        "machine_profile = \"P1S 0.4\"",
        "developer_mode = true",
    ] {
        assert!(raw.contains(kept), "{kept} lost:\n{raw}");
    }
    let fleet = FleetConfig::from_toml(&raw)?;
    assert_eq!(fleet.printers.len(), 2);
    assert_eq!(
        fleet.default_printer.as_ref().map(|d| d.as_str()),
        Some("shelf")
    );
    Ok(())
}

#[test]
fn set_default_requires_a_configured_printer() -> TestResult {
    let fx = Fixture::new()?;
    let missing_err = fx
        .run(&["set-default", "h2c-desk"])
        .err()
        .ok_or("missing config must fail")?;
    assert!(
        missing_err.contains("owo print fleet_list"),
        "{missing_err}"
    );
    assert!(!missing_err.contains("owo-print fleet"), "{missing_err}");

    fx.write(ONE_PRINTER_TOML)?;
    let ghost_err = fx
        .run(&["set-default", "ghost"])
        .err()
        .ok_or("unknown printer must fail")?;
    assert!(ghost_err.contains("owo print fleet_list"), "{ghost_err}");
    assert!(!ghost_err.contains("owo-print fleet"), "{ghost_err}");

    fx.run(&["set-default", "h2c-desk"])?;
    let listed = fx.run(&["list"])?;
    let line = listed
        .lines()
        .find(|l| l.contains("h2c-desk"))
        .ok_or("listed")?;
    assert!(line.starts_with('*'), "{listed}");
    assert!(
        line.contains("192.168.1.50") && line.contains("Desk H2C"),
        "{listed}"
    );
    Ok(())
}

#[test]
fn list_on_missing_file_reports_no_printers() -> TestResult {
    let fx = Fixture::new()?;
    let out = fx.run(&["list"])?;
    assert!(out.contains("no printers configured"), "{out}");
    assert!(out.contains("owo print"), "{out}");
    assert!(!out.contains("owo-print fleet"), "{out}");
    assert!(!fx.config.exists(), "list never creates the file");
    Ok(())
}

#[test]
fn invalid_or_insecure_existing_file_is_refused_without_echoing_it() -> TestResult {
    let fx = Fixture::new()?;
    let pasted = format!(
        "schema_version = 1\n[printers.h2c]\nlan_ip = \"192.168.1.50\"\nserial = \"0948AB123456789\"\nmodel = \"bambu-h2c\"\nbackend = \"bambu-lan\"\naccess_code = \"{SECRET}\"\n"
    );
    fx.write(&pasted)?;
    for args in [
        &["list"][..],
        &["set-default", "h2c"][..],
        &["test", "h2c"][..],
    ] {
        let err = fx.run(args).err().ok_or("invalid file must be refused")?;
        assert!(!err.contains(SECRET), "{err}");
        assert!(err.contains("owo print"), "{err}");
        assert!(!err.contains("owo-print fleet"), "{err}");
    }
    assert_eq!(fx.read()?, pasted);

    fs::set_permissions(&fx.config, fs::Permissions::from_mode(0o644))?;
    assert!(
        fx.run(&["list"]).is_err(),
        "group/world-readable file refused"
    );
    Ok(())
}

#[test]
fn test_subcommand_fails_closed_for_a_missing_access_code() -> TestResult {
    let fx = Fixture::new()?;
    fx.write(ONE_PRINTER_TOML)?;
    let err = fx
        .run(&["test", "h2c-desk"])
        .err()
        .ok_or("no code must fail")?;
    assert!(err.contains("access code"), "{err}");
    assert!(fx.run(&["test", "ghost"]).is_err());
    Ok(())
}

#[test]
fn unknown_and_removed_arguments_are_refused_without_echo() -> TestResult {
    let fx = Fixture::new()?;
    for args in [
        &["help"][..],
        &["-h"][..],
        &["--help"][..],
        &["add", "h2c-desk"][..],
        &["frobnicate"][..],
        &[][..],
        &["list", SECRET][..],
        &["set-default", SECRET][..],
        &["test", SECRET][..],
    ] {
        let err = fx.run(args).err().ok_or("must be refused")?;
        assert!(!err.contains(SECRET), "{err}");
        assert!(!err.contains("owo-print fleet"), "{err}");
    }
    let help_err = fx.run(&["help"]).err().ok_or("help must be refused")?;
    assert!(help_err.contains("owo print"), "{help_err}");
    Ok(())
}

#[test]
fn lock_contention_fails_closed() -> TestResult {
    let fx = Fixture::new()?;
    fx.write(ONE_PRINTER_TOML)?;

    let mut lock = fx.config.as_os_str().to_owned();
    lock.push(".lock");
    let held = owo_print_cli::secure_fs::try_lock_exclusive(Path::new(&lock))?;
    assert!(held.is_some());
    let err = fx
        .run(&["set-default", "h2c-desk"])
        .err()
        .ok_or("busy lock must refuse")?;
    assert!(err.contains("another `owo print` command"), "{err}");
    assert!(!err.contains("owo-print fleet"), "{err}");
    drop(held);
    Ok(())
}
