// SPDX-License-Identifier: Apache-2.0

//! Integration tests for OwO Print core domain, LAN firewall guard, credentials, config, and traits.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[cfg(feature = "test-loopback")]
use owo_print_core::LanIpError;
use owo_print_core::credentials::AccessCode;
use owo_print_core::{
    AmsMapping, AmsSlotRef, AmsUnit, CameraFrameFormat, CredentialStore, DEFAULT_KEYCHAIN_SERVICE,
    EXTERNAL_SPOOL_TRAY_ID, FilamentTray, FleetConfig, GcodeState, HmsAlert, HmsSeverity,
    InMemoryCredentialStore, LEGACY_UNUSED_AMS_INDEX, LanGuard, LanIp, LanPrinterIp, LightMode,
    LightStates, MAX_CONFIG_TOML_BYTES, MAX_PRINTER_SERIAL_LEN, MIN_PRINTER_SERIAL_LEN,
    NozzleState, PrintError, PrinterBackendKind, PrinterCommand, PrinterId, PrinterModel,
    PrinterTelemetry, ProjectFileRequest, SlicerBackendKind, SpeedProfile, UNUSED_AMS_SLOT_REF,
    VORTEK_MAX_SLOT, VORTEK_MIN_SLOT, VortekHolderPosition, VortekHolderState, VortekRackState,
    VortekSlot, validate_printer_serial,
};

fn make_ams_units() -> Vec<AmsUnit> {
    let make_tray = |id: u8| FilamentTray {
        id,
        material: Some("PLA".to_owned()),
        color_rgba: Some("FFFFFFFF".to_owned()),
        remain_percent: Some(80),
        nozzle_temp_min_c: Some(190),
        nozzle_temp_max_c: Some(230),
        bed_temp_c: Some(55),
        tag_uid: None,
    };

    vec![
        AmsUnit {
            id: 0,
            humidity_level: Some(2),
            temp_c: Some(28.5),
            trays: vec![make_tray(0), make_tray(1), make_tray(2), make_tray(3)],
        },
        AmsUnit {
            id: 1,
            humidity_level: Some(3),
            temp_c: Some(27.0),
            trays: vec![make_tray(0), make_tray(1), make_tray(2), make_tray(3)],
        },
        // AMS HT unit in high-ID space (128..=135) with single tray 0.
        AmsUnit {
            id: 128,
            humidity_level: Some(1),
            temp_c: Some(45.0),
            trays: vec![make_tray(0)],
        },
    ]
}

#[test]
fn lan_guard_strict_accepts_all_rfc1918_and_link_local_cidr_boundaries() -> Result<(), PrintError> {
    #[cfg(not(feature = "test-loopback"))]
    assert_eq!(std::mem::size_of::<LanGuard>(), 0);

    let guard = LanGuard::strict();
    let allowed = [
        "10.0.0.0",
        "10.0.0.1",
        "10.255.255.254",
        "10.255.255.255",
        "172.16.0.0",
        "172.16.0.1",
        "172.31.255.254",
        "172.31.255.255",
        "192.168.0.0",
        "192.168.0.1",
        "192.168.1.50",
        "192.168.255.254",
        "192.168.255.255",
        "169.254.0.0",
        "169.254.0.1",
        "169.254.1.1",
        "169.254.254.254",
        "169.254.255.255",
    ];

    for raw in allowed {
        let ip = guard.parse_ip(raw)?;
        assert_eq!(ip.to_string(), raw);

        let min_port_sock = guard.socket_addr(ip, 1)?;
        assert_eq!(min_port_sock.port(), 1);
        let max_port_sock = min_port_sock.with_port(65535)?;
        assert_eq!(max_port_sock.ip(), ip);
        assert_eq!(max_port_sock.port(), 65535);
        assert_eq!(max_port_sock.to_string(), format!("{raw}:65535"));
        assert!(matches!(
            max_port_sock.with_port(0),
            Err(PrintError::InvalidLanAddress(_))
        ));

        let parsed_sock = guard.parse_socket_addr(&format!("{raw}:990"))?;
        assert_eq!(parsed_sock.ip(), ip);
        assert_eq!(parsed_sock.port(), 990);

        let roundtrip = LanPrinterIp::try_from(ip)?;
        assert_eq!(LanIp::from(roundtrip), ip);
    }

    Ok(())
}

#[test]
fn lan_guard_strict_rejects_public_cgnat_loopback_ipv6_special_and_hostnames() {
    let guard = LanGuard::strict();

    let cgnat_low = format!("{}.{}.{}.{}", 100, 64, 0, 1);
    let cgnat_mid = format!("{}.{}.{}.{}", 100, 100, 50, 25);
    let cgnat_high = format!("{}.{}.{}.{}", 100, 127, 255, 254);

    let rejected_ips = [
        "1.1.1.1",
        "8.8.8.8",
        "9.255.255.255",
        "11.0.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "192.167.255.255",
        "192.169.0.0",
        "169.253.255.255",
        "169.255.0.0",
        "169.254.169.254",
        "169.254.170.2",
        "127.0.0.1",
        "127.255.255.254",
        "0.0.0.0",
        "255.255.255.255",
        "224.0.0.1",
        "::1",
        "::",
        "::ffff:192.168.1.50",
        "::ffff:8.8.8.8",
        "::ffff:127.0.0.1",
        "fe80::1",
        "2606:4700:4700::1111",
        cgnat_low.as_str(),
        cgnat_mid.as_str(),
        cgnat_high.as_str(),
    ];

    for raw in rejected_ips {
        let res = guard.parse_ip(raw);
        assert!(
            matches!(res, Err(PrintError::NonLanAddressRejected(_))),
            "expected NonLanAddressRejected for {raw}, got {res:?}"
        );
    }

    let rejected_non_literals = [
        "",
        "   ",
        " 192.168.1.50",
        "192.168.1.50\n",
        "localhost",
        "h2c.local",
        "api.bambulab.com",
        "192.168.1.50:8883",
        "https://192.168.1.50",
    ];

    for raw in rejected_non_literals {
        let res = guard.parse_ip(raw);
        assert!(
            matches!(res, Err(PrintError::InvalidLanAddress(_))),
            "expected InvalidLanAddress for {raw:?}, got {res:?}"
        );
    }

    let zero_port =
        guard.validate_socket_addr(SocketAddr::from((Ipv4Addr::new(192, 168, 1, 50), 0)));
    assert!(matches!(zero_port, Err(PrintError::InvalidLanAddress(_))));

    let v6_mapped = IpAddr::V6(Ipv4Addr::new(192, 168, 1, 50).to_ipv6_mapped());
    assert!(matches!(
        guard.validate_ip(v6_mapped),
        Err(PrintError::NonLanAddressRejected(_))
    ));
    assert!(matches!(
        guard.validate_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        Err(PrintError::NonLanAddressRejected(_))
    ));
}

#[cfg(feature = "test-loopback")]
#[test]
fn lan_guard_test_loopback_allows_ipv4_loopback_only_and_still_rejects_everything_else()
-> Result<(), PrintError> {
    let guard = LanGuard::allow_loopback_for_tests();

    let loopback = guard.parse_ip("127.0.0.1")?;
    assert_eq!(loopback.addr(), Ipv4Addr::LOCALHOST);
    let sock = guard.parse_socket_addr("127.0.0.1:18883")?;
    assert_eq!(sock.port(), 18883);
    let pasv = sock.with_port(50000)?;
    assert_eq!(pasv.ip(), loopback);
    assert_eq!(pasv.port(), 50000);
    assert!(matches!(
        sock.with_port(0),
        Err(PrintError::InvalidLanAddress(_))
    ));

    assert_eq!(
        LanPrinterIp::try_from(loopback),
        Err(LanIpError::LoopbackRejected(Ipv4Addr::LOCALHOST))
    );

    assert!(matches!(
        LanGuard::strict().socket_addr(loopback, 8883),
        Err(PrintError::NonLanAddressRejected(_))
    ));

    let cgnat = format!("{}.{}.{}.{}", 100, 64, 0, 1);
    for bad in [
        "1.1.1.1",
        "8.8.8.8",
        "0.0.0.0",
        "255.255.255.255",
        "224.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:192.168.1.50",
        "fe80::1",
        cgnat.as_str(),
    ] {
        assert!(
            matches!(
                guard.parse_ip(bad),
                Err(PrintError::NonLanAddressRejected(_))
            ),
            "expected NonLanAddressRejected under test-loopback for {bad}"
        );
    }

    for hostname in ["localhost", "api.bambulab.com", "h2c.local"] {
        assert!(
            matches!(
                guard.parse_ip(hostname),
                Err(PrintError::InvalidLanAddress(_))
            ),
            "expected InvalidLanAddress under test-loopback for {hostname}"
        );
    }

    Ok(())
}

#[test]
fn access_code_boundaries_redaction_and_bambu_format() -> Result<(), PrintError> {
    assert_eq!(DEFAULT_KEYCHAIN_SERVICE, "dev.constdecimalserrno.owo-print");

    let one_char = AccessCode::parse("!")?;
    assert_eq!(one_char.expose_secret(), "!");
    assert!(!one_char.is_bambu_lan_format());

    let max_len_str = format!("!{}~", "a".repeat(30));
    assert_eq!(max_len_str.len(), 32);
    let max_code = AccessCode::parse(&max_len_str)?;
    assert_eq!(max_code.expose_secret(), max_len_str);

    let min_ascii = AccessCode::parse("\x21")?;
    assert_eq!(min_ascii.expose_secret(), "!");
    let max_ascii = AccessCode::parse("\x7E")?;
    assert_eq!(max_ascii.expose_secret(), "~");

    let bambu = AccessCode::parse("1234abcd")?;
    assert_eq!(bambu.expose_secret(), "1234abcd");
    assert!(bambu.is_bambu_lan_format());
    assert_eq!(format!("{bambu:?}"), "AccessCode(\"[REDACTED]\")");
    assert!(!format!("{bambu:?}").contains("1234abcd"));

    let custom = AccessCode::parse("custom-lan-pass!99")?;
    assert!(!custom.is_bambu_lan_format());
    assert_eq!(format!("{custom:?}"), "AccessCode(\"[REDACTED]\")");

    for bad in [
        "",
        "\x20",
        "\x7F",
        "has space",
        "newline\n",
        "tab\there",
        "ctrl\x07bell",
        "non-ascii-é",
        &"a".repeat(33),
    ] {
        let res = AccessCode::parse(bad);
        assert!(
            matches!(res, Err(PrintError::InvalidAccessCode(_))),
            "expected InvalidAccessCode for invalid input of len {}",
            bad.len()
        );
        if let Err(err) = res
            && !bad.trim().is_empty()
        {
            assert!(!err.to_string().contains(bad));
        }
    }

    Ok(())
}

#[test]
fn in_memory_credential_store_crud_and_serial_boundaries() -> Result<(), PrintError> {
    let store = InMemoryCredentialStore::new();
    let serial = "01P00A450100001";

    assert!(store.get_access_code(serial)?.is_none());
    store.delete_access_code(serial)?;

    let first = AccessCode::parse("11223344")?;
    store.set_access_code(serial, &first)?;
    let fetched = store.get_access_code(serial)?;
    assert_eq!(
        fetched.as_ref().map(AccessCode::expose_secret),
        Some("11223344")
    );

    let updated = AccessCode::parse("AABBCCDD")?;
    store.set_access_code(serial, &updated)?;
    let fetched2 = store.get_access_code(serial)?;
    assert_eq!(
        fetched2.as_ref().map(AccessCode::expose_secret),
        Some("AABBCCDD")
    );

    store.delete_access_code(serial)?;
    assert!(store.get_access_code(serial)?.is_none());

    let min_serial = "A".repeat(MIN_PRINTER_SERIAL_LEN);
    let max_serial = "B".repeat(MAX_PRINTER_SERIAL_LEN);
    validate_printer_serial(&min_serial)?;
    validate_printer_serial(&max_serial)?;
    store.set_access_code(&min_serial, &first)?;
    store.set_access_code(&max_serial, &first)?;

    let too_short = "A".repeat(MIN_PRINTER_SERIAL_LEN - 1);
    let too_long = "A".repeat(MAX_PRINTER_SERIAL_LEN + 1);
    for bad_serial in [
        "",
        too_short.as_str(),
        too_long.as_str(),
        "../escape",
        "has space",
        "bad:colon",
    ] {
        assert!(matches!(
            validate_printer_serial(bad_serial),
            Err(PrintError::ConfigError(_))
        ));
        assert!(matches!(
            store.set_access_code(bad_serial, &first),
            Err(PrintError::KeychainError(_))
        ));
        assert!(matches!(
            store.get_access_code(bad_serial),
            Err(PrintError::KeychainError(_))
        ));
        assert!(matches!(
            store.delete_access_code(bad_serial),
            Err(PrintError::KeychainError(_))
        ));
    }

    Ok(())
}

#[test]
fn fleet_config_parses_schema_shape_and_fails_closed() -> Result<(), PrintError> {
    let pin = "a".repeat(64);
    let toml_src = format!(
        r#"
schema_version = 1
default_printer = "h2c-desk"

[safety]
approval_ttl_secs = 120

[daemon]
idle_timeout_secs = 0
connect_timeout_ms = 500

[slicer]
backend = "bambu-studio"
timeout_secs = 60

[printers.h2c-desk]
label = "Studio H2C"
lan_ip = "192.168.1.50"
serial = "01P00A450100001"
model = "bambu-h2c"
backend = "bambu-lan"
developer_mode = true
tls_cert_sha256 = "{pin}"
keychain_account = "studio-h2c"
vortek_hotends = 6
ams_units = 2
machine_profile = "Bambu Lab H2C 0.4 nozzle.json"

[printers.p1s]
lan_ip = "10.0.0.20"
serial = "01P00A450100002"
model = "bambu-p1s"
backend = "bambu-lan"
mqtt_port = 18883
camera_port = 6000
"#
    );

    let parsed = FleetConfig::from_toml(&toml_src)?;
    assert_eq!(parsed.default_printer, Some(PrinterId::parse("h2c-desk")?));
    assert_eq!(parsed.safety.approval_ttl_secs, 120);
    assert_eq!(parsed.daemon.idle_timeout_secs, 0);
    assert_eq!(parsed.daemon.connect_timeout_ms, 500);
    assert_eq!(parsed.daemon.camera_frame_max_bytes, 2 * 1024 * 1024);
    assert_eq!(parsed.slicer.backend, SlicerBackendKind::BambuStudio);
    assert_eq!(parsed.printers.len(), 2);
    let h2c = &parsed.printers[0];
    assert_eq!(h2c.id, PrinterId::parse("h2c-desk")?);
    assert_eq!(h2c.name, "Studio H2C");
    assert_eq!(h2c.model, PrinterModel::H2C);
    assert_eq!(h2c.backend, PrinterBackendKind::BambuLan);
    assert_eq!(
        (h2c.mqtt_port, h2c.ftps_port, h2c.camera_port),
        (8883, 990, None)
    );
    assert_eq!(h2c.keychain_account.as_deref(), Some("studio-h2c"));
    assert_eq!((h2c.vortek_hotends, h2c.ams_units), (Some(6), Some(2)));
    assert_eq!(
        h2c.machine_profile.as_deref(),
        Some("Bambu Lab H2C 0.4 nozzle.json")
    );
    let p1s = &parsed.printers[1];
    assert_eq!(p1s.name, "p1s");
    assert_eq!(
        (
            p1s.vortek_hotends,
            p1s.ams_units,
            p1s.machine_profile.as_deref()
        ),
        (None, None, None)
    );
    assert_eq!((p1s.mqtt_port, p1s.camera_port), (18883, Some(6000)));

    let defaults = FleetConfig::from_toml("schema_version = 1\n")?;
    assert_eq!(defaults, FleetConfig::default());

    let oversized = " ".repeat(MAX_CONFIG_TOML_BYTES + 1);
    expect_config_error(&oversized, "exceeds maximum size")?;

    let printer = |extra: &str| {
        format!(
            r#"
schema_version = 1
[printers.h2c]
lan_ip = "192.168.1.50"
serial = "01P00A450100001"
model = "bambu-h2c"
backend = "bambu-lan"
{extra}
"#
        )
    };

    // Secrets and anything else outside the schema are rejected.
    for forbidden_field in ["access_code = \"12345678\"", "password = \"hunter2\""] {
        expect_config_error(&printer(forbidden_field), "unknown field")?;
    }
    expect_config_error(
        &printer("tls_cert_sha256 = \"deadbeef\""),
        "tls_cert_sha256",
    )?;
    expect_config_error(&printer("mqtt_port = 0"), "ports")?;
    expect_config_error(&printer("vortek_hotends = 13"), "vortek_hotends")?;
    expect_config_error(&printer("ams_units = 5"), "ams_units")?;
    expect_config_error(
        &printer("keychain_account = \"Bad Acct\""),
        "keychain_account",
    )?;
    expect_config_error(&printer("label = \"\""), "label")?;
    expect_config_error(
        &printer("keychain_account = \"studio.h2c\""),
        "Keychain item key",
    )?;
    FleetConfig::from_toml(&printer(&format!("label = \"{}\"", "é".repeat(64))))?;

    let base = printer("");
    expect_config_error(&base.replace("192.168.1.50", "8.8.8.8"), "non-LAN")?;
    expect_config_error(&base.replace("bambu-h2c", "h2c"), "model must be one of")?;
    expect_config_error(&base.replace("bambu-lan", "cloud"), "unknown variant")?;
    expect_config_error(&base.replace("01P00A450100001", "abc"), "printer serial")?;
    expect_config_error(
        &base.replace("schema_version = 1", "schema_version = 2"),
        "schema_version",
    )?;
    expect_config_error(&base.replace("schema_version = 1", ""), "schema_version")?;

    // The pre-schema `[[printers]]` array shape is no longer accepted.
    let legacy_array = r#"
schema_version = 1
[[printers]]
id = "h2c"
name = "H2C"
serial = "01P00A450100001"
model = "bambu-h2c"
lan_ip = "192.168.1.50"
"#;
    expect_config_error(legacy_array, "invalid type")?;

    let dup_serial = format!(
        "{base}\n[printers.h2c-two]\nlan_ip = \"192.168.1.51\"\nserial = \"01P00A450100001\"\nmodel = \"bambu-h2c\"\nbackend = \"bambu-lan\"\n"
    );
    expect_config_error(&dup_serial, "duplicate printer serial")?;
    expect_config_error(
        &format!("default_printer = \"missing-id\"\n{base}"),
        "default_printer",
    )?;

    // require_approval_for_physical_actions = false and true are both valid (opt-in escalation).
    let open_cfg = FleetConfig::from_toml(
        "schema_version = 1\n[safety]\nrequire_approval_for_physical_actions = false\n",
    )?;
    assert!(!open_cfg.safety.require_approval_for_physical_actions);
    assert!(!open_cfg.safety.require_live_bed_frame);
    assert!(open_cfg.safety.lan_only);
    assert!(!open_cfg.safety.allow_public_ips);
    let opt_in_cfg = FleetConfig::from_toml(
        "schema_version = 1\n[safety]\nrequire_approval_for_physical_actions = true\n",
    )?;
    assert!(opt_in_cfg.safety.require_approval_for_physical_actions);

    for (section, msg) in [
        ("[safety]\nlan_only = false", "fixed"),
        ("[safety]\nallow_public_ips = true", "fixed"),
        ("[safety]\napproval_ttl_secs = 29", "approval_ttl_secs"),
        ("[daemon]\nidle_timeout_secs = 86401", "idle_timeout_secs"),
        (
            "[daemon]\ncamera_frame_max_bytes = 1024",
            "camera_frame_max_bytes",
        ),
        ("[daemon]\nconnect_timeout_ms = 100", "connect_timeout_ms"),
        ("[daemon]\nsocket_path = \"\"", "socket_path"),
        ("[slicer]\ntimeout_secs = 5", "timeout_secs"),
        ("[slicer]\nbackend = \"cura\"", "unknown variant"),
        ("[slicer]\nprofiles_dir = \"\"", "profiles_dir"),
        ("[daemon]\nsurprise = 1", "unknown field"),
    ] {
        expect_config_error(&format!("schema_version = 1\n{section}\n"), msg)?;
    }

    let mut empty_name = FleetConfig::from_toml(&base)?;
    empty_name.printers[0].name = "   ".to_owned();
    match empty_name.validate() {
        Err(PrintError::ConfigError(msg)) => assert!(msg.contains("name must not be empty")),
        other => {
            return Err(PrintError::ProtocolError(format!(
                "expected empty name error, got {other:?}"
            )));
        }
    }

    let mut empty_unknown_model = FleetConfig::from_toml(&base)?;
    empty_unknown_model.printers[0].model = PrinterModel::Unknown("   ".to_owned());
    match empty_unknown_model.validate() {
        Err(PrintError::ConfigError(msg)) => assert!(msg.contains("model must not be empty")),
        other => {
            return Err(PrintError::ProtocolError(format!(
                "expected empty model error, got {other:?}"
            )));
        }
    }

    Ok(())
}

/// Fails unless `raw` is rejected with a `ConfigError` mentioning `needle`.
fn expect_config_error(raw: &str, needle: &str) -> Result<(), PrintError> {
    match FleetConfig::from_toml(raw) {
        Err(PrintError::ConfigError(msg)) if msg.contains(needle) => Ok(()),
        other => Err(PrintError::ProtocolError(format!(
            "expected ConfigError containing {needle:?}, got {other:?}"
        ))),
    }
}

#[test]
fn domain_helpers_and_ams_mapping_validation() -> Result<(), PrintError> {
    assert_eq!(PrinterModel::parse("H2C"), PrinterModel::H2C);
    assert_eq!(PrinterModel::parse("a1_mini"), PrinterModel::A1Mini);
    assert_eq!(PrinterModel::parse("a1-mini"), PrinterModel::A1Mini);
    assert_eq!(
        PrinterModel::parse("  future_model  "),
        PrinterModel::Unknown("future_model".to_owned())
    );

    assert_eq!(GcodeState::from_bambu_str("RUNNING"), GcodeState::Running);
    assert_eq!(GcodeState::from_bambu_str("pause"), GcodeState::Pause);
    assert_eq!(
        GcodeState::from_bambu_str("  MYSTERY  "),
        GcodeState::Unknown("MYSTERY".to_owned())
    );

    assert!(!VortekSlot::is_valid_slot(0));
    for slot in VORTEK_MIN_SLOT..=VORTEK_MAX_SLOT {
        assert!(VortekSlot::is_valid_slot(slot));
    }
    assert!(!VortekSlot::is_valid_slot(7));

    assert_eq!(SpeedProfile::Silent.as_bambu_level(), 1);
    assert_eq!(SpeedProfile::Standard.as_bambu_level(), 2);
    assert_eq!(SpeedProfile::Sport.as_bambu_level(), 3);
    assert_eq!(SpeedProfile::Ludicrous.as_bambu_level(), 4);
    assert_eq!(
        SpeedProfile::from_bambu_level(1),
        Some(SpeedProfile::Silent)
    );
    assert_eq!(
        SpeedProfile::from_bambu_level(4),
        Some(SpeedProfile::Ludicrous)
    );
    assert_eq!(SpeedProfile::from_bambu_level(0), None);
    assert_eq!(SpeedProfile::from_bambu_level(5), None);

    assert_eq!(
        AmsSlotRef {
            ams_id: 62,
            slot_id: 3
        }
        .to_legacy_index(),
        Some(251)
    );
    assert_eq!(
        AmsSlotRef {
            ams_id: 63,
            slot_id: 0
        }
        .to_legacy_index(),
        None
    );
    assert_eq!(
        AmsSlotRef {
            ams_id: 0,
            slot_id: 4
        }
        .to_legacy_index(),
        None
    );
    assert_eq!(
        UNUSED_AMS_SLOT_REF.to_legacy_index(),
        Some(LEGACY_UNUSED_AMS_INDEX)
    );
    assert_eq!(
        AmsSlotRef::external_spool().to_legacy_index(),
        Some(i32::from(EXTERNAL_SPOOL_TRAY_ID))
    );

    let units = make_ams_units();
    let mapping = AmsMapping::from_slot_refs(vec![
        AmsSlotRef {
            ams_id: 0,
            slot_id: 2,
        },
        AmsSlotRef {
            ams_id: 1,
            slot_id: 1,
        },
        UNUSED_AMS_SLOT_REF,
        AmsSlotRef::external_spool(),
    ])?;
    assert_eq!(
        mapping.ams_mapping,
        vec![
            2,
            5,
            LEGACY_UNUSED_AMS_INDEX,
            i32::from(EXTERNAL_SPOOL_TRAY_ID)
        ]
    );
    mapping.validate(&units, true)?;

    // AMS HT (ams_id = 128) is supported via v2-only mapping while legacy flat index rejects 252..=1023.
    let ams_ht_mapping = AmsMapping::from_v2_only(vec![AmsSlotRef {
        ams_id: 128,
        slot_id: 0,
    }]);
    ams_ht_mapping.validate(&units, true)?;

    for out_of_range_legacy in [252, 253, 255, 512, 1023] {
        let invalid_legacy = AmsMapping {
            ams_mapping: vec![out_of_range_legacy],
            ams_mapping2: vec![],
        };
        assert!(
            matches!(
                invalid_legacy.validate(&units, true),
                Err(PrintError::InvalidAmsMapping(_))
            ),
            "expected InvalidAmsMapping for legacy index {out_of_range_legacy}"
        );
    }

    assert!(matches!(
        mapping.validate(&units, false),
        Err(PrintError::InvalidAmsMapping(_))
    ));

    let missing_unit = AmsMapping::from_slot_refs(vec![AmsSlotRef {
        ams_id: 3,
        slot_id: 0,
    }])?;
    assert!(matches!(
        missing_unit.validate(&units, true),
        Err(PrintError::InvalidAmsMapping(_))
    ));

    let mismatched = AmsMapping {
        ams_mapping: vec![0],
        ams_mapping2: vec![AmsSlotRef {
            ams_id: 0,
            slot_id: 1,
        }],
    };
    assert!(matches!(
        mismatched.validate(&units, true),
        Err(PrintError::InvalidAmsMapping(_))
    ));

    let negative = AmsMapping {
        ams_mapping: vec![-2],
        ams_mapping2: vec![],
    };
    assert!(matches!(
        negative.validate(&units, true),
        Err(PrintError::InvalidAmsMapping(_))
    ));

    assert_ne!(CameraFrameFormat::Jpeg, CameraFrameFormat::Rgba);

    Ok(())
}

#[test]
fn full_h2c_telemetry_and_domain_serde_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
    let telemetry = PrinterTelemetry {
        gcode_state: GcodeState::Unknown("CUSTOM_STAGE".to_owned()),
        print_percent: Some(67),
        remaining_minutes: Some(42),
        layer_num: Some(120),
        total_layer_num: Some(200),
        subtask_name: Some("benchy_plate_1".to_owned()),
        gcode_file: Some("/data/Metadata/plate_1.gcode".to_owned()),
        bed_temp_c: Some(60.0),
        bed_target_temp_c: Some(60.0),
        chamber_temp_c: Some(48.5),
        chamber_target_temp_c: Some(50.0),
        active_extruder: Some(1),
        nozzles: vec![
            NozzleState {
                index: 0,
                temp_c: 140.0,
                target_temp_c: 140.0,
                nozzle_type: "hardened_steel".to_owned(),
                nozzle_diameter_mm: 0.4,
                is_active: false,
            },
            NozzleState {
                index: 1,
                temp_c: 220.0,
                target_temp_c: 220.0,
                nozzle_type: "hardened_steel".to_owned(),
                nozzle_diameter_mm: 0.6,
                is_active: true,
            },
        ],
        vortek: Some(VortekRackState {
            slots: vec![VortekSlot {
                slot: 3,
                nozzle_type: "hardened_steel".to_owned(),
                nozzle_diameter_mm: 0.4,
                filament_id: Some("GFA00".to_owned()),
                filament_name: Some("Bambu PLA Basic".to_owned()),
                wear: Some(0.12),
                status: "ready".to_owned(),
            }],
            holder_state: VortekHolderState::parse("calibrating_rack").ok_or("state")?,
            holder_position: VortekHolderPosition::parse("park_left").ok_or("position")?,
        }),
        ams_units: make_ams_units(),
        vt_tray: Some(FilamentTray {
            id: EXTERNAL_SPOOL_TRAY_ID,
            material: Some("TPU".to_owned()),
            color_rgba: Some("000000FF".to_owned()),
            remain_percent: Some(55),
            nozzle_temp_min_c: Some(210),
            nozzle_temp_max_c: Some(235),
            bed_temp_c: Some(35),
            tag_uid: Some("TAG123".to_owned()),
        }),
        lights: LightStates {
            chamber_light: LightMode::On,
            chamber_light2: Some(LightMode::Unknown("dimmed_50".to_owned())),
            work_light: Some(LightMode::Flashing),
        },
        speed_profile: Some(SpeedProfile::Sport),
        cooling_fan_percent: Some(80),
        aux_fan_percent: Some(50),
        chamber_fan_percent: Some(30),
        hms_alerts: vec![HmsAlert {
            attr: 0x0300_0100,
            code: 0x0001_0001,
            severity: HmsSeverity::Common,
            message: Some("AMS slot low filament".to_owned()),
        }],
        filament_runout: false,
        spaghetti_detected: false,
        wifi_signal_dbm: Some(-52),
        sequence_id: Some("1001".to_owned()),
        received_at: None,
        received_at_unix_ms: None,
    };

    let toml_text = toml::to_string(&telemetry)?;
    // Verify flat-string serialization for Unknown variants (no nested tables).
    assert!(toml_text.contains("gcode_state = \"CUSTOM_STAGE\""));
    assert!(toml_text.contains("holder_state = \"calibrating_rack\""));
    assert!(toml_text.contains("holder_position = \"park_left\""));
    assert!(toml_text.contains("chamber_light2 = \"dimmed_50\""));

    let reparsed: PrinterTelemetry = toml::from_str(&toml_text)?;
    assert_eq!(reparsed, telemetry);

    let req = ProjectFileRequest {
        file: "benchy.gcode.3mf".to_owned(),
        plate_index: 1,
        use_ams: true,
        ams_mapping: Some(AmsMapping::from_slot_refs(vec![AmsSlotRef {
            ams_id: 0,
            slot_id: 0,
        }])?),
        bed_leveling: true,
        flow_calibration: false,
        vibration_calibration: true,
        layer_inspect: true,
        timelapse: false,
    };
    let req_toml = toml::to_string(&req)?;
    let req_back: ProjectFileRequest = toml::from_str(&req_toml)?;
    assert_eq!(req_back, req);

    let cmd = PrinterCommand::SendGcodeLine {
        gcode: "M104 S200".to_owned(),
        allow_while_running: false,
    };
    let cmd_toml = toml::to_string(&cmd)?;
    let cmd_back: PrinterCommand = toml::from_str(&cmd_toml)?;
    assert_eq!(cmd_back, cmd);

    #[derive(serde::Deserialize)]
    struct ModelWrap {
        #[allow(dead_code)]
        model: PrinterModel,
    }
    for empty in ["model = \"\"", "model = \"   \""] {
        match toml::from_str::<ModelWrap>(empty) {
            Err(err) => assert!(err.to_string().contains("printer model must not be empty")),
            Ok(_) => {
                return Err(Box::new(PrintError::ProtocolError(format!(
                    "expected empty PrinterModel deserialization failure for {empty}"
                ))));
            }
        }
    }

    Ok(())
}

#[test]
fn critical_path_validators_stay_pure_without_network_fs_env_clock_or_logging_imports()
-> Result<(), std::io::Error> {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let critical_files = ["src/lan_ip.rs", "src/lan_guard.rs", "src/printer_id.rs"];
    let forbidden_tokens = [
        "tokio::net",
        "ToSocketAddrs",
        "TcpStream",
        "UdpSocket",
        "std::fs",
        "std::process",
        "std::env",
        "Instant",
        "SystemTime",
        "tracing",
        "log::",
    ];

    for rel_path in critical_files {
        let full_path = format!("{manifest_dir}/{rel_path}");
        let source = std::fs::read_to_string(&full_path)?;
        let prod_source = source.split("#[cfg(test)]").next().unwrap_or(&source);

        for token in forbidden_tokens {
            assert!(
                !prod_source.contains(token),
                "critical-path file {rel_path} must not reference forbidden token `{token}`"
            );
        }
    }

    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "touches live macOS login Keychain; run manually with -- --ignored"]
fn macos_keychain_store_smoke_roundtrip() -> Result<(), PrintError> {
    use owo_print_core::MacOsKeychainStore;

    struct CleanupGuard<'a> {
        store: &'a MacOsKeychainStore,
        serial: &'a str,
    }

    impl Drop for CleanupGuard<'_> {
        fn drop(&mut self) {
            let _ = self.store.delete_access_code(self.serial);
        }
    }

    let store = MacOsKeychainStore::with_service("dev.constdecimalserrno.owo-print.test-smoke");
    let serial = "TEST00H2C0001";
    let _cleanup = CleanupGuard {
        store: &store,
        serial,
    };

    let first = AccessCode::parse("12345678")?;
    let updated = AccessCode::parse("87654321")?;

    store.delete_access_code(serial)?;
    assert!(store.get_access_code(serial)?.is_none());

    store.set_access_code(serial, &first)?;
    assert_eq!(
        store
            .get_access_code(serial)?
            .as_ref()
            .map(AccessCode::expose_secret),
        Some("12345678")
    );

    store.set_access_code(serial, &updated)?;
    assert_eq!(
        store
            .get_access_code(serial)?
            .as_ref()
            .map(AccessCode::expose_secret),
        Some("87654321")
    );

    store.delete_access_code(serial)?;
    assert!(store.get_access_code(serial)?.is_none());
    Ok(())
}

#[test]
fn telemetry_age_is_none_until_stamped_then_elapsed() -> Result<(), serde_json::Error> {
    use std::time::{Duration, Instant};

    let mut telemetry = PrinterTelemetry::default();
    assert_eq!(telemetry.age(), None);
    telemetry.received_at = Instant::now().checked_sub(Duration::from_secs(5));
    assert!(
        telemetry
            .age()
            .is_some_and(|age| age >= Duration::from_secs(5))
    );
    assert!(owo_print_core::MAX_TELEMETRY_AGE >= Duration::from_secs(5));

    // A card reloaded from disk keeps only the wall-clock stamp.
    telemetry.stamp_received();
    let reloaded: PrinterTelemetry = serde_json::from_value(serde_json::to_value(&telemetry)?)?;
    assert_eq!(reloaded.received_at, None);
    assert!(
        reloaded
            .age()
            .is_some_and(|age| age < Duration::from_secs(5))
    );
    Ok(())
}

#[test]
fn vortek_holder_parse_fails_closed_on_blank_labels() {
    for raw in ["", " ", "\t\n"] {
        assert_eq!(VortekHolderState::parse(raw), None, "state {raw:?}");
        assert_eq!(VortekHolderPosition::parse(raw), None, "position {raw:?}");
    }
    assert_eq!(
        VortekHolderState::parse(" Picking_Hotend "),
        Some(VortekHolderState::PickingHotend)
    );
    assert_eq!(
        VortekHolderPosition::parse("center"),
        Some(VortekHolderPosition::Centre)
    );
    assert!(matches!(
        VortekHolderState::parse(" park "),
        Some(VortekHolderState::Unknown(label)) if label.as_str() == "park"
    ));
}

#[test]
fn every_parsed_vortek_holder_label_round_trips_through_serde()
-> Result<(), Box<dyn std::error::Error>> {
    let labels = [
        "idle",
        "centering_hotend",
        "unlocking_hotend",
        "lifting_rack",
        "picking_hotend",
        "locking_hotend",
        "position_a",
        "position_b",
        "centre",
        "calibrating_rack",
        "-",
    ];
    for raw in labels {
        let state = VortekHolderState::parse(raw).ok_or("state parse failed")?;
        let back: VortekHolderState = serde_json::from_str(&serde_json::to_string(&state)?)?;
        assert_eq!(back, state);
        let pos = VortekHolderPosition::parse(raw).ok_or("position parse failed")?;
        let back: VortekHolderPosition = serde_json::from_str(&serde_json::to_string(&pos)?)?;
        assert_eq!(back, pos);
    }
    Ok(())
}

#[test]
fn slicer_allowed_input_roots_and_data_dir_validation() -> Result<(), Box<dyn std::error::Error>> {
    // Omitted fields default to empty / None.
    let default_cfg = FleetConfig::from_toml("schema_version = 1\n")?;
    assert!(default_cfg.slicer.allowed_input_roots.is_empty());
    assert!(default_cfg.slicer.data_dir.is_none());

    // Valid non-system absolute paths are accepted.
    let valid = FleetConfig::from_toml(
        r#"
schema_version = 1

[slicer]
allowed_input_roots = ["/opt/cad-workspace", "/mnt/projects"]
data_dir = "/opt/slicer-data"
"#,
    )?;
    assert_eq!(valid.slicer.allowed_input_roots.len(), 2);
    assert_eq!(
        valid.slicer.data_dir.as_deref(),
        Some(std::path::Path::new("/opt/slicer-data"))
    );

    // Every disallowed path class fails closed for both allowed_input_roots and data_dir.
    let bad_paths = [
        "",
        "relative/dir",
        "/",
        "/opt/workspace/../etc",
        "/opt/bad\npath",
        "/System",
        "/System/Library",
        "/etc",
        "/private/etc",
        "/var",
        "/private/var/folders",
        "/usr",
        "/usr/local",
        "/bin",
        "/sbin",
        "/Library",
        "/Library/Preferences",
        "/dev",
    ];
    for bad in bad_paths {
        let root_toml = format!("schema_version = 1\n[slicer]\nallowed_input_roots = [{bad:?}]\n");
        assert!(
            FleetConfig::from_toml(&root_toml).is_err(),
            "expected allowed_input_roots to reject {bad:?}"
        );
        let data_toml = format!("schema_version = 1\n[slicer]\ndata_dir = {bad:?}\n");
        assert!(
            FleetConfig::from_toml(&data_toml).is_err(),
            "expected data_dir to reject {bad:?}"
        );
    }

    // Overlong path (> 512 bytes) fails closed.
    let overlong = format!("/opt/{}", "a".repeat(520));
    let overlong_toml =
        format!("schema_version = 1\n[slicer]\nallowed_input_roots = [{overlong:?}]\n");
    assert!(FleetConfig::from_toml(&overlong_toml).is_err());

    // More than 16 roots fails closed.
    let many: Vec<String> = (0..17).map(|i| format!("\"/opt/root-{i}\"")).collect();
    let many_toml = format!(
        "schema_version = 1\n[slicer]\nallowed_input_roots = [{}]\n",
        many.join(", ")
    );
    assert!(FleetConfig::from_toml(&many_toml).is_err());

    Ok(())
}

#[test]
fn queue_direct_start_and_plate_clear_enforce_state_guards() -> Result<(), PrintError> {
    use owo_print_core::{GcodeState, PlateReadiness, PrintQueue};

    let printer = PrinterId::parse("h2c-desk")?;
    let mut queue = PrintQueue::default();

    // Direct plate clear is refused on a Ready plate.
    assert!(queue.confirm_plate_cleared_direct(&printer).is_err());

    // Direct start transitions Ready -> Printing { started: false } without a card id.
    queue.take_for_start_direct(&printer)?;
    assert!(matches!(
        queue.plate(&printer),
        PlateReadiness::Printing { started: false, .. }
    ));

    // A second direct start is refused while the plate is locked.
    assert!(queue.take_for_start_direct(&printer).is_err());

    // Once the printer reports Running (started = true), direct plate clear is refused.
    assert!(queue.observe(&printer, &GcodeState::Running, 100));
    assert!(matches!(
        queue.plate(&printer),
        PlateReadiness::Printing { started: true, .. }
    ));
    assert!(queue.confirm_plate_cleared_direct(&printer).is_err());

    // When the print ends -> AwaitingPlateClear, direct plate clear succeeds -> Ready.
    assert!(queue.observe(&printer, &GcodeState::Finish, 200));
    assert!(matches!(
        queue.plate(&printer),
        PlateReadiness::AwaitingPlateClear { .. }
    ));
    let prev = queue.confirm_plate_cleared_direct(&printer)?;
    assert!(matches!(prev, PlateReadiness::AwaitingPlateClear { .. }));
    assert_eq!(queue.plate(&printer), PlateReadiness::Ready);

    // An unstarted Printing plate (e.g. failed dispatch) may also be cleared directly.
    queue.take_for_start_direct(&printer)?;
    let prev = queue.confirm_plate_cleared_direct(&printer)?;
    assert!(matches!(
        prev,
        PlateReadiness::Printing { started: false, .. }
    ));
    assert_eq!(queue.plate(&printer), PlateReadiness::Ready);

    Ok(())
}
