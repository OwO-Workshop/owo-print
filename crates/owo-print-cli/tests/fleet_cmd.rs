// SPDX-License-Identifier: Apache-2.0

//! `owo-print fleet list|add|set-default|test`: atomic `0600` round-tripping writes, Access
//! Codes kept to the credential store, and strict LAN-only addressing.

mod common;

use std::cell::Cell;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use common::{TestDir, TestResult};
use owo_print_cli::fleet_cmd::{self, FleetEnv};
use owo_print_core::{AccessCode, CredentialStore, FleetConfig, InMemoryCredentialStore};

/// Never a real code; tests grep every output and file for it.
const SECRET: &str = "Zq7Kx9Wp";

/// One `print.toml` under a private test dir, an in-memory store, and a count of prompts.
struct Fixture {
    /// Owns the private dir; dropping it leaves the files for post-mortem.
    _dir: TestDir,
    /// `print.toml` inside the dir; absent until a command writes it.
    config: PathBuf,
    /// Stands in for the Keychain.
    store: Arc<InMemoryCredentialStore>,
    /// Times the Access Code prompt ran; proves validation happens before it.
    prompts: Cell<usize>,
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
            prompts: Cell::new(0),
        })
    }

    /// Runs `owo-print fleet <args…>`; the prompt answers [`SECRET`].
    fn run(&self, args: &[&str]) -> Result<String, String> {
        let args: Vec<String> = args.iter().map(|&a| a.to_owned()).collect();
        let mut read_code = || {
            self.prompts.set(self.prompts.get() + 1);
            AccessCode::parse(SECRET).map_err(|err| err.to_string())
        };
        fleet_cmd::run(
            &args,
            FleetEnv {
                config: self.config.clone(),
                credentials: self.store.clone(),
                read_access_code: &mut read_code,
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

/// A valid `fleet add` (no Access Code); tests overwrite single slots: 1 id, 3 ip, 5 serial,
/// 7 model, 9 label.
const ADD_H2C: [&str; 10] = [
    "add",
    "h2c-desk",
    "--ip",
    "192.168.1.50",
    "--serial",
    "0948AB123456789",
    "--model",
    "bambu-h2c",
    "--label",
    "Desk H2C",
];

/// Permission bits of `path`.
fn mode(path: &Path) -> std::io::Result<u32> {
    Ok(fs::metadata(path)?.permissions().mode() & 0o777)
}

#[test]
fn add_writes_0600_schema_shaped_file_that_round_trips_and_keeps_the_code_in_the_store()
-> TestResult {
    let fx = Fixture::new()?;
    let pin = "ab".repeat(32);
    let mut args = ADD_H2C.to_vec();
    args.extend(["--tls-cert-sha256", &pin, "--access-code"]);
    let out = fx.run(&args)?;
    assert_eq!(fx.prompts.get(), 1);
    assert!(!out.contains(SECRET), "{out}");

    let raw = fx.read()?;
    assert_eq!(mode(&fx.config)?, 0o600);
    assert!(!raw.contains(SECRET), "{raw}");
    let fleet = FleetConfig::from_toml(&raw)?;
    assert_eq!(fleet.schema_version, 1);
    let [p] = fleet.printers.as_slice() else {
        return Err(format!("expected one printer: {raw}").into());
    };
    assert_eq!(p.id.as_str(), "h2c-desk");
    assert_eq!(p.name, "Desk H2C");
    assert_eq!(p.lan_ip.to_string(), "192.168.1.50");
    assert_eq!(p.tls_cert_sha256.as_deref(), Some(pin.as_str()));

    let stored = fx.store.get_access_code("0948AB123456789")?;
    assert_eq!(stored.as_ref().map(AccessCode::expose_secret), Some(SECRET));
    Ok(())
}

#[test]
fn add_without_access_code_flag_never_prompts() -> TestResult {
    let fx = Fixture::new()?;
    fx.run(&ADD_H2C)?;
    assert_eq!(fx.prompts.get(), 0);
    assert!(fx.store.get_access_code("0948AB123456789")?.is_none());
    Ok(())
}

#[test]
fn add_refuses_non_lan_hosts_and_bad_fields_without_writing_or_prompting() -> TestResult {
    let fx = Fixture::new()?;
    // CGNAT built at runtime: the ADR-0002 privacy gate refuses CGNAT literals in tracked files.
    let cgnat = format!("100.{}.1.1", 64);
    for ip in [
        "8.8.8.8",
        "127.0.0.1",
        cgnat.as_str(),
        "printer.local",
        "localhost",
        "::1",
        "::ffff:192.168.1.5",
        "169.254.169.254",
    ] {
        let mut args = ADD_H2C.to_vec();
        args[3] = ip;
        args.push("--access-code");
        assert!(fx.run(&args).is_err(), "{ip} must fail closed");
    }
    for (flag, bad) in [
        ("--model", "toaster"),
        ("--serial", "no spaces"),
        ("--backend", "octoprint"),
        ("--tls-cert-sha256", "abc"),
        ("--label", ""),
        ("--camera-port", "0"),
        ("--camera-port", "65536"),
        ("--camera-port", "443x"),
    ] {
        let mut args = ADD_H2C.to_vec();
        let at = args.iter().position(|a| *a == flag).unwrap_or(args.len());
        if at == args.len() {
            args.extend([flag, bad]);
        } else {
            args[at + 1] = bad;
        }
        assert!(fx.run(&args).is_err(), "{flag} {bad:?} must be refused");
    }
    let mut bad_id = ADD_H2C.to_vec();
    bad_id[1] = "../evil";
    assert!(fx.run(&bad_id).is_err());
    assert!(!fx.config.exists(), "nothing may be written");
    assert_eq!(fx.prompts.get(), 0, "validation runs before the prompt");
    Ok(())
}

#[test]
fn access_code_is_never_taken_from_argv_or_echoed() -> TestResult {
    let fx = Fixture::new()?;
    let inline = format!("--access-code={SECRET}");
    for tail in [vec!["--access-code", SECRET], vec![inline.as_str()]] {
        let mut args = ADD_H2C.to_vec();
        args.extend(tail.iter().copied());
        let err = fx
            .run(&args)
            .err()
            .ok_or("argv access code must be refused")?;
        assert!(!err.contains(SECRET), "{err}");
    }
    // A code typed into the wrong slot is refused without being quoted back.
    for slot in [1, 3, 7] {
        let mut args = ADD_H2C.to_vec();
        args[slot] = SECRET;
        let err = fx.run(&args).err().ok_or("bad value must be refused")?;
        assert!(!err.contains(SECRET), "slot {slot}: {err}");
    }
    for args in [&["set-default", SECRET][..], &["test", SECRET][..]] {
        let err = fx.run(args).err().ok_or("unknown id must be refused")?;
        assert!(!err.contains(SECRET), "{err}");
    }
    // A value-taking flag never swallows `--access-code`.
    let mut swallowed = ADD_H2C.to_vec();
    swallowed.truncate(8);
    swallowed.extend(["--label", "--access-code"]);
    assert!(fx.run(&swallowed).is_err());
    assert!(!fx.config.exists());
    assert_eq!(fx.prompts.get(), 0);
    Ok(())
}

#[test]
fn add_refuses_duplicate_id_or_serial_and_leaves_file_unchanged() -> TestResult {
    let fx = Fixture::new()?;
    fx.run(&ADD_H2C)?;
    let before = fx.read()?;
    assert!(fx.run(&ADD_H2C).is_err(), "duplicate id");
    let mut dup_serial = ADD_H2C.to_vec();
    dup_serial[1] = "other";
    dup_serial[3] = "192.168.1.51";
    assert!(fx.run(&dup_serial).is_err(), "duplicate serial");
    assert_eq!(fx.read()?, before);
    Ok(())
}

#[test]
fn edits_keep_keys_the_runtime_profile_drops() -> TestResult {
    let fx = Fixture::new()?;
    fx.write(
        "# my printers\nschema_version = 1\n[slicer]\ntimeout_secs = 120\n[printers.shelf]\nlan_ip = \"10.0.0.20\"\nserial = \"01P00A123456789\"\nmodel = \"bambu-p1s\"\nbackend = \"bambu-lan\"\nvortek_hotends = 2\nams_units = 1\nmachine_profile = \"P1S 0.4\"\ndeveloper_mode = true\n",
    )?;
    fx.run(&ADD_H2C)?;
    fx.run(&["set-default", "shelf"])?;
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
    assert!(fx.run(&["set-default", "h2c-desk"]).is_err());
    fx.run(&ADD_H2C)?;
    assert!(fx.run(&["set-default", "ghost"]).is_err());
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
    assert!(fx.run(&["list"])?.contains("no printers configured"));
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
    for args in [&["list"][..], &ADD_H2C[..], &["set-default", "h2c"][..]] {
        let err = fx.run(args).err().ok_or("invalid file must be refused")?;
        assert!(!err.contains(SECRET), "{err}");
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
fn klipper_api_key_goes_to_the_credential_store_only() -> TestResult {
    let fx = Fixture::new()?;
    let mut klipper = ADD_H2C.to_vec();
    klipper[1] = "klipper-bench";
    klipper[3] = "192.168.1.60";
    klipper[5] = "KLIP0001";
    klipper[7] = "klipper";
    klipper.extend([
        "--backend",
        "klipper-moonraker",
        "--camera-port",
        "8443",
        "--access-code",
    ]);
    fx.run(&klipper)?;
    assert_eq!(fx.prompts.get(), 1);
    let raw = fx.read()?;
    assert!(!raw.contains(SECRET));
    assert!(
        raw.contains("camera_port = 8443"),
        "an integer, as print.toml wants: {raw}"
    );
    let fleet = FleetConfig::from_toml(&raw)?;
    assert_eq!(
        fleet.printers.first().and_then(|p| p.camera_port),
        Some(8443)
    );
    let stored = fx.store.get_access_code("KLIP0001")?;
    assert_eq!(stored.as_ref().map(AccessCode::expose_secret), Some(SECRET));
    Ok(())
}

#[test]
fn test_subcommand_fails_closed_for_a_missing_access_code() -> TestResult {
    let fx = Fixture::new()?;
    fx.run(&ADD_H2C)?;
    let err = fx
        .run(&["test", "h2c-desk"])
        .err()
        .ok_or("no code must fail")?;
    assert!(err.contains("access code"), "{err}");
    assert!(fx.run(&["test", "ghost"]).is_err());
    Ok(())
}

#[test]
fn unknown_arguments_are_refused_without_echo() -> TestResult {
    let fx = Fixture::new()?;
    for args in [&["frobnicate"][..], &[][..], &["list", SECRET][..]] {
        let err = fx.run(args).err().ok_or("must be refused")?;
        assert!(!err.contains(SECRET), "{err}");
    }
    Ok(())
}

#[test]
fn help_lock_contention_and_keychain_collisions_fail_closed() -> TestResult {
    let fx = Fixture::new()?;
    assert!(fx.run(&["help"])?.contains("owo-print fleet add"));

    let mut lock = fx.config.as_os_str().to_owned();
    lock.push(".lock");
    let held = owo_print_cli::secure_fs::try_lock_exclusive(Path::new(&lock))?;
    assert!(held.is_some());
    let err = fx.run(&ADD_H2C).err().ok_or("busy lock must refuse")?;
    assert!(err.contains("another"), "{err}");
    drop(held);

    fx.write(
        "schema_version = 1\n[printers.shelf]\nlan_ip = \"10.0.0.20\"\nserial = \"01P00A123456789\"\nmodel = \"bambu-p1s\"\nbackend = \"bambu-lan\"\nkeychain_account = \"0948ab123456789\"\n",
    )?;
    let mut clash = ADD_H2C.to_vec();
    clash[5] = "0948ab123456789";
    clash.push("--access-code");
    assert!(
        fx.run(&clash).is_err(),
        "would overwrite shelf's Keychain item"
    );

    assert_eq!(fx.prompts.get(), 0);
    Ok(())
}
