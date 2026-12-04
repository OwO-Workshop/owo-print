// SPDX-License-Identifier: Apache-2.0

//! Integration tests for OwO Print core domain, LAN firewall guard, credentials, config, and traits.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use owo_print_core::config::{CameraProtocol, FleetConfig, PrinterProfile};
use owo_print_core::credentials::{AccessCode, CredentialStore, InMemoryCredentialStore};
use owo_print_core::domain::{
    AmsMapping, AmsSlotRef, AmsUnit, EXTERNAL_SPOOL_TRAY_ID, FilamentTray, GcodeState,
    PrinterModel, SpeedProfile, UNUSED_AMS_SLOT_REF, VORTEK_MAX_SLOT, VORTEK_MIN_SLOT, VortekSlot,
};
use owo_print_core::error::PrintError;
use owo_print_core::lan_guard::{LanGuard, LanIp};
use owo_print_core::{LanIpValidator, LanPrinterIp, PrinterId};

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
    ]
}

#[test]
fn lan_guard_strict_accepts_rfc1918_and_link_local() -> Result<(), PrintError> {
    let guard = LanGuard::strict();
    let allowed = [
        "10.0.0.1",
        "10.255.255.254",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.0.1",
        "192.168.1.50",
        "192.168.255.254",
        "169.254.0.1",
        "169.254.254.254",
    ];

    for raw in allowed {
        let ip = guard.parse_ip(raw)?;
        assert_eq!(ip.to_string(), raw);

        let sock = guard.socket_addr(ip, 8883)?;
        assert_eq!(sock.ip(), ip);
        assert_eq!(sock.port(), 8883);
        assert_eq!(sock.to_string(), format!("{raw}:8883"));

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

    // Port 0 rejected even on valid LAN IP.
    let zero_port =
        guard.validate_socket_addr(SocketAddr::from((Ipv4Addr::new(192, 168, 1, 50), 0)));
    assert!(matches!(zero_port, Err(PrintError::InvalidLanAddress(_))));

    // IPv6-mapped IPv4 rejected via validate_ip too.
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

    // Converting loopback LanIp back to strict LanPrinterIp must still fail closed.
    assert!(LanPrinterIp::try_from(loopback).is_err());

    // Strict guard must reject a loopback LanIp passed into socket_addr.
    assert!(matches!(
        LanGuard::strict().socket_addr(loopback, 8883),
        Err(PrintError::NonLanAddressRejected(_))
    ));

    // Public, CGNAT, IPv6/IPv6-mapped, special, and hostnames still fail closed.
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
fn access_code_validates_redacts_and_detects_bambu_format() -> Result<(), PrintError> {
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
            && !bad.is_empty()
        {
            // Never leak the rejected secret into error text.
            assert!(!err.to_string().contains(bad));
        }
    }

    Ok(())
}

#[test]
fn in_memory_credential_store_crud_and_serial_validation() -> Result<(), PrintError> {
    let store = InMemoryCredentialStore::new();
    let serial = "01P00A450100001";

    assert!(store.get_access_code(serial)?.is_none());
    // Deleting missing item succeeds idempotently.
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

    // Invalid serials fail closed.
    for bad_serial in ["", "../escape", "has space", "bad:colon", &"A".repeat(65)] {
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
fn fleet_config_roundtrip_and_fail_closed_validation() -> Result<(), PrintError> {
    let pin = "a".repeat(64);
    let toml_src = format!(
        r#"
default_printer = "h2c-desk"

[[printers]]
id = "h2c-desk"
name = "Studio H2C"
serial = "01P00A450100001"
model = "h2c"
lan_ip = "192.168.1.50"
tls_cert_sha256 = "{pin}"
camera_mode = "rtsps322"
"#
    );

    let parsed = FleetConfig::from_toml(&toml_src)?;
    assert_eq!(parsed.default_printer, Some(PrinterId::parse("h2c-desk")?));
    assert_eq!(parsed.printers.len(), 1);
    assert_eq!(parsed.printers[0].model, PrinterModel::H2C);
    assert_eq!(parsed.printers[0].camera_mode, CameraProtocol::Rtsps322);

    let serialized = parsed.to_toml()?;
    let reparsed = FleetConfig::from_toml(&serialized)?;
    assert_eq!(parsed, reparsed);

    // Secrets in TOML are rejected by deny_unknown_fields.
    let secret_in_toml = r#"
[[printers]]
id = "h2c"
name = "H2C"
serial = "01P00A450100001"
model = "h2c"
lan_ip = "192.168.1.50"
access_code = "12345678"
"#;
    assert!(matches!(
        FleetConfig::from_toml(secret_in_toml),
        Err(PrintError::ConfigError(_))
    ));

    // Public IP in TOML fails closed.
    let public_ip_toml = r#"
[[printers]]
id = "h2c"
name = "H2C"
serial = "01P00A450100001"
model = "h2c"
lan_ip = "8.8.8.8"
"#;
    assert!(matches!(
        FleetConfig::from_toml(public_ip_toml),
        Err(PrintError::ConfigError(_))
    ));

    // Duplicate printer IDs fail closed.
    let dup_id_toml = r#"
[[printers]]
id = "h2c"
name = "H2C One"
serial = "01P00A450100001"
model = "h2c"
lan_ip = "192.168.1.50"

[[printers]]
id = "h2c"
name = "H2C Two"
serial = "01P00A450100002"
model = "h2c"
lan_ip = "192.168.1.51"
"#;
    assert!(matches!(
        FleetConfig::from_toml(dup_id_toml),
        Err(PrintError::ConfigError(_))
    ));

    // Missing default_printer target fails closed.
    let bad_default = r#"
default_printer = "missing-id"

[[printers]]
id = "h2c"
name = "H2C"
serial = "01P00A450100001"
model = "h2c"
lan_ip = "192.168.1.50"
"#;
    assert!(matches!(
        FleetConfig::from_toml(bad_default),
        Err(PrintError::ConfigError(_))
    ));

    // Invalid TLS pin length fails closed.
    let bad_pin = r#"
[[printers]]
id = "h2c"
name = "H2C"
serial = "01P00A450100001"
model = "h2c"
lan_ip = "192.168.1.50"
tls_cert_sha256 = "deadbeef"
"#;
    assert!(matches!(
        FleetConfig::from_toml(bad_pin),
        Err(PrintError::ConfigError(_))
    ));

    // Short serial (< 4 chars) fails closed.
    let bad_serial = r#"
[[printers]]
id = "h2c"
name = "H2C"
serial = "abc"
model = "h2c"
lan_ip = "192.168.1.50"
"#;
    assert!(matches!(
        FleetConfig::from_toml(bad_serial),
        Err(PrintError::ConfigError(_))
    ));

    // Programmatic validation rejects empty name too.
    let empty_name = FleetConfig {
        default_printer: None,
        printers: vec![PrinterProfile {
            id: PrinterId::parse("h2c")?,
            name: "   ".to_owned(),
            serial: "01P00A450100001".to_owned(),
            model: PrinterModel::H2C,
            lan_ip: LanIp::from(LanIpValidator::parse("192.168.1.50")?),
            tls_cert_sha256: None,
            camera_mode: CameraProtocol::Auto,
        }],
    };
    assert!(matches!(
        empty_name.validate(),
        Err(PrintError::ConfigError(_))
    ));

    Ok(())
}

#[test]
fn domain_helpers_and_ams_mapping_validation() -> Result<(), PrintError> {
    assert_eq!(PrinterModel::parse("H2C"), PrinterModel::H2C);
    assert_eq!(PrinterModel::parse("a1_mini"), PrinterModel::A1Mini);
    assert_eq!(PrinterModel::parse("a1-mini"), PrinterModel::A1Mini);
    assert_eq!(
        PrinterModel::parse("future_model"),
        PrinterModel::Unknown("future_model".to_owned())
    );

    assert_eq!(GcodeState::from_bambu_str("RUNNING"), GcodeState::Running);
    assert_eq!(GcodeState::from_bambu_str("pause"), GcodeState::Pause);
    assert_eq!(
        GcodeState::from_bambu_str("MYSTERY"),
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
        vec![2, 5, -1, i32::from(EXTERNAL_SPOOL_TRAY_ID)]
    );
    mapping.validate(&units, true)?;

    // External spool requested when printer has no vt_tray fails closed.
    assert!(matches!(
        mapping.validate(&units, false),
        Err(PrintError::InvalidAmsMapping(_))
    ));

    // Missing AMS unit fails closed.
    let missing_unit = AmsMapping::from_slot_refs(vec![AmsSlotRef {
        ams_id: 3,
        slot_id: 0,
    }])?;
    assert!(matches!(
        missing_unit.validate(&units, true),
        Err(PrintError::InvalidAmsMapping(_))
    ));

    // Legacy / v2 mismatch fails closed.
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

    // Negative index < -1 fails closed.
    let negative = AmsMapping {
        ams_mapping: vec![-2],
        ams_mapping2: vec![],
    };
    assert!(matches!(
        negative.validate(&units, true),
        Err(PrintError::InvalidAmsMapping(_))
    ));

    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "touches live macOS login Keychain; run manually with -- --ignored"]
fn macos_keychain_store_smoke_roundtrip() -> Result<(), PrintError> {
    use owo_print_core::credentials::MacOsKeychainStore;

    let store = MacOsKeychainStore::with_service("dev.owo-workshop.owo-print.test-smoke");
    let serial = "TEST00H2C0001";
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
