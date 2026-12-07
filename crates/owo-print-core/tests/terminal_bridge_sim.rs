// SPDX-License-Identifier: Apache-2.0

//! TDD & simulation tests for the opt-in OwO Terminal AMOLED print-progress bridge (`#41`).

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::{Duration, Instant};

use owo_print_core::{
    ACCENT_ALERT_CORAL, ACCENT_IDLE_VIOLET, ACCENT_STATUS_GREEN, ACCENT_WORKING_AMBER,
    AVATAR_SUBTITLE_MAX_BYTES, CARD_LINE_MAX_BYTES, CARD_MAX_LINES, CARD_TITLE_MAX_BYTES,
    CP2102N_USB_VID, DEFAULT_BROKER_SOCKET_PATH, DEFAULT_TERMINAL_DEBOUNCE_MS,
    DEFAULT_TERMINAL_RECONNECT_INITIAL_MS, DEFAULT_TERMINAL_RECONNECT_MAX_MS, ESPRESSIF_USB_VID,
    FleetConfig, GcodeState, HmsAlert, HmsSeverity, JobEnd, JobId, NozzleState, PlateReadiness,
    PrintError, PrinterId, PrinterTelemetry, SimPrintTerminalBridge, TerminalAvatarState,
    TerminalBridgeConfig, TerminalBridgeController, TerminalBridgeError, TerminalCommand,
    TerminalPrintPhase, TerminalPrinterInput, UsbSerialCandidate, cobs_decode, cobs_encode,
    crc16_ccitt_false, decode_wire_frame, encode_wire_command, is_valid_hex_color,
    reduce_terminal_state, select_usb_cdc_ports, truncate_utf8_bytes,
};

fn pid(raw: &str) -> Result<PrinterId, PrintError> {
    PrinterId::parse(raw).map_err(|err| PrintError::ConfigError(err.to_string()))
}

fn base_input(id: &str, name: &str) -> Result<TerminalPrinterInput, PrintError> {
    Ok(TerminalPrinterInput {
        printer_id: pid(id)?,
        display_name: name.to_owned(),
        telemetry: Some(PrinterTelemetry {
            gcode_state: GcodeState::Idle,
            ..PrinterTelemetry::default()
        }),
        lan_disconnected: false,
        plate_readiness: PlateReadiness::Ready,
        queued_jobs: 0,
    })
}

#[test]
fn default_config_is_fail_closed_and_executes_zero_probes_or_updates() -> Result<(), PrintError> {
    let cfg = TerminalBridgeConfig::default();
    assert!(!cfg.enabled);
    assert_eq!(cfg.debounce_ms, DEFAULT_TERMINAL_DEBOUNCE_MS);
    assert_eq!(
        cfg.reconnect_initial_ms,
        DEFAULT_TERMINAL_RECONNECT_INITIAL_MS
    );
    assert_eq!(cfg.reconnect_max_ms, DEFAULT_TERMINAL_RECONNECT_MAX_MS);
    assert_eq!(cfg.broker_socket_path, None);
    assert_eq!(cfg.effective_socket_path(), DEFAULT_BROKER_SOCKET_PATH);
    assert!(!cfg.usb_fallback);

    let parsed = FleetConfig::from_toml("schema_version = 1\n")?;
    assert_eq!(parsed.terminal_bridge, TerminalBridgeConfig::default());

    let sim = SimPrintTerminalBridge::new();
    let mut ctrl = TerminalBridgeController::new(cfg, sim.clone());
    let now = Instant::now();
    let mut active = base_input("h2c-desk", "H2C")?;
    active.telemetry = Some(PrinterTelemetry {
        gcode_state: GcodeState::Running,
        print_percent: Some(50),
        ..PrinterTelemetry::default()
    });
    assert!(ctrl.sync(&[active], now).is_none());
    assert_eq!(sim.total_attempts(), 0);
    assert!(sim.commands().is_empty());
    Ok(())
}

#[test]
fn config_parses_valid_table_and_rejects_invalid_bounds_keys_and_socket_paths()
-> Result<(), PrintError> {
    let valid = FleetConfig::from_toml(
        r#"
schema_version = 1

[terminal_bridge]
enabled = true
debounce_ms = 250
reconnect_initial_ms = 500
reconnect_max_ms = 15000
broker_socket_path = "~/Library/Application Support/owo/hardware/broker.sock"
usb_fallback = true
"#,
    )?;
    assert!(valid.terminal_bridge.enabled);
    assert_eq!(valid.terminal_bridge.debounce_ms, 250);
    assert_eq!(valid.terminal_bridge.reconnect_initial_ms, 500);
    assert_eq!(valid.terminal_bridge.reconnect_max_ms, 15_000);
    assert!(valid.terminal_bridge.usb_fallback);

    let long_sock = format!("/{}", "a".repeat(512));
    let invalid_cases = [
        ("unknown key", "extra = true"),
        ("secret key access_code", "access_code = \"12345678\""),
        ("debounce_ms too high", "debounce_ms = 10001"),
        ("reconnect_initial_ms too low", "reconnect_initial_ms = 99"),
        (
            "reconnect_initial_ms too high",
            "reconnect_initial_ms = 60001",
        ),
        ("reconnect_max_ms too low", "reconnect_max_ms = 99"),
        ("reconnect_max_ms too high", "reconnect_max_ms = 300001"),
        (
            "reconnect_max_ms < reconnect_initial_ms",
            "reconnect_initial_ms = 5000\nreconnect_max_ms = 1000",
        ),
        (
            "relative broker_socket_path",
            "broker_socket_path = \"owo/hardware/broker.sock\"",
        ),
        (
            "traversal broker_socket_path",
            "broker_socket_path = \"~/Library/../broker.sock\"",
        ),
        (
            "double slash broker_socket_path",
            "broker_socket_path = \"/var//run/broker.sock\"",
        ),
        (
            "trailing slash broker_socket_path",
            "broker_socket_path = \"/var/run/owo/\"",
        ),
        (
            "trailing space broker_socket_path",
            "broker_socket_path = \"/var/run/broker.sock \"",
        ),
        (
            "control char broker_socket_path",
            "broker_socket_path = \"/var/run/a\\nb.sock\"",
        ),
    ];
    for (label, body) in invalid_cases {
        let doc = format!("schema_version = 1\n\n[terminal_bridge]\n{body}\n");
        assert!(
            FleetConfig::from_toml(&doc).is_err(),
            "expected invalid [terminal_bridge] case '{label}' to fail"
        );
    }
    let long_doc =
        format!("schema_version = 1\n\n[terminal_bridge]\nbroker_socket_path = \"{long_sock}\"\n");
    assert!(FleetConfig::from_toml(&long_doc).is_err());
    Ok(())
}

#[test]
fn active_print_emits_bounded_status_card_and_dedupes_steady_state() -> Result<(), PrintError> {
    let mut input = base_input(
        "h2c-desk",
        "H2C 🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀",
    )?;
    input.queued_jobs = 2;
    input.telemetry = Some(PrinterTelemetry {
        gcode_state: GcodeState::Running,
        print_percent: Some(64),
        remaining_minutes: Some(42),
        layer_num: Some(142),
        total_layer_num: Some(220),
        subtask_name: Some(
            "/var/private/models/super_long_job_name_🔥_192.168.1.50_access_code_12345678.gcode.3mf"
                .to_owned(),
        ),
        bed_temp_c: Some(60.0),
        bed_target_temp_c: Some(60.0),
        chamber_temp_c: Some(42.0),
        nozzles: vec![NozzleState {
            index: 0,
            temp_c: 220.0,
            target_temp_c: 220.0,
            nozzle_type: "hardened_steel".to_owned(),
            nozzle_diameter_mm: 0.4,
            is_active: true,
        }],
        ..PrinterTelemetry::default()
    });

    let cfg = TerminalBridgeConfig {
        enabled: true,
        debounce_ms: 500,
        ..TerminalBridgeConfig::default()
    };
    let sim = SimPrintTerminalBridge::new();
    let mut ctrl = TerminalBridgeController::new(cfg, sim.clone());
    let t0 = Instant::now();

    assert!(ctrl.sync(std::slice::from_ref(&input), t0).is_none());
    let cmds = sim.commands();
    assert!(!cmds.is_empty());

    let card = cmds
        .iter()
        .find_map(|c| match c {
            TerminalCommand::ShowStatusCard(card) => Some(card),
            _ => None,
        })
        .ok_or_else(|| PrintError::ConfigError("missing ShowStatusCard".to_owned()))?;

    assert!(!card.title.is_empty());
    assert!(card.title.len() <= CARD_TITLE_MAX_BYTES);
    assert!(card.lines.len() <= CARD_MAX_LINES);
    for line in &card.lines {
        assert!(line.len() <= CARD_LINE_MAX_BYTES);
        assert!(!line.contains("192.168.1.50"));
        assert!(!line.contains("/var/private"));
    }
    assert_eq!(card.progress, 64);
    assert_eq!(card.accent, ACCENT_WORKING_AMBER);
    assert!(is_valid_hex_color(&card.accent));

    assert!(cmds.iter().any(|c| matches!(
        c,
        TerminalCommand::SetAmbientRgb { mode, color }
            if mode == "solid" && color == ACCENT_WORKING_AMBER
    )));

    let count_after_first = sim.commands().len();
    // Duplicate steady-state frame after debounce -> 0 extra commands.
    assert!(
        ctrl.sync(
            std::slice::from_ref(&input),
            t0 + Duration::from_millis(1_000)
        )
        .is_none()
    );
    assert_eq!(sim.commands().len(), count_after_first);

    // Steady-state update within debounce window -> suppressed.
    if let Some(ref mut t) = input.telemetry {
        t.print_percent = Some(65);
    }
    assert!(
        ctrl.sync(
            std::slice::from_ref(&input),
            t0 + Duration::from_millis(200)
        )
        .is_none()
    );
    assert_eq!(sim.commands().len(), count_after_first);

    // After debounce window -> emitted.
    assert!(
        ctrl.sync(
            std::slice::from_ref(&input),
            t0 + Duration::from_millis(600)
        )
        .is_none()
    );
    assert!(sim.commands().len() > count_after_first);
    Ok(())
}

#[test]
fn clean_completion_emits_happy_separate_foley_green_and_clear_plate_card() -> Result<(), PrintError>
{
    let mut done = base_input("h2c-desk", "H2C")?;
    done.plate_readiness = PlateReadiness::AwaitingPlateClear {
        last_job_id: JobId::parse("job-42")?,
        finished_at_secs: 1_700_000_000,
        reason: JobEnd::Finished,
    };
    done.telemetry = Some(PrinterTelemetry {
        gcode_state: GcodeState::Finish,
        print_percent: Some(100),
        ..PrinterTelemetry::default()
    });

    let cfg = TerminalBridgeConfig {
        enabled: true,
        debounce_ms: 500,
        ..TerminalBridgeConfig::default()
    };
    let sim = SimPrintTerminalBridge::new();
    // Inject a transient foley failure: must NOT block AMOLED card or RGB updates.
    sim.fail_foley_once(TerminalBridgeError::AudioUnavailable(
        "audio rail settling".to_owned(),
    ));
    let mut ctrl = TerminalBridgeController::new(cfg, sim.clone());
    let t0 = Instant::now();

    assert!(ctrl.sync(&[done], t0).is_none());
    let cmds = sim.commands();
    assert!(cmds.iter().any(|c| matches!(
        c,
        TerminalCommand::SetAvatarState {
            state: TerminalAvatarState::Happy,
            subtitle: Some(sub),
            duration_ms: Some(8_000),
        } if sub.len() <= AVATAR_SUBTITLE_MAX_BYTES
    )));
    assert!(cmds.iter().any(|c| matches!(
        c,
        TerminalCommand::SetAmbientRgb { mode, color }
            if mode == "solid" && color == ACCENT_STATUS_GREEN
    )));
    assert!(cmds.iter().any(|c| matches!(
        c,
        TerminalCommand::ShowStatusCard(card)
            if card.progress == 100 && card.accent == ACCENT_STATUS_GREEN
    )));

    // Without foley error, PlayFoley("ding_happy") is emitted as its own call.
    let sim2 = SimPrintTerminalBridge::new();
    let mut ctrl2 = TerminalBridgeController::new(
        TerminalBridgeConfig {
            enabled: true,
            debounce_ms: 500,
            ..TerminalBridgeConfig::default()
        },
        sim2.clone(),
    );
    let mut done2 = base_input("h2c-desk", "H2C")?;
    done2.plate_readiness = PlateReadiness::AwaitingPlateClear {
        last_job_id: JobId::parse("job-43")?,
        finished_at_secs: 1_700_000_001,
        reason: JobEnd::Finished,
    };
    assert!(ctrl2.sync(&[done2], t0).is_none());
    assert!(sim2.commands().iter().any(|c| matches!(
        c,
        TerminalCommand::PlayFoley { clip_id } if clip_id == "ding_happy"
    )));

    // Transition back to Idle after plate cleared emits ClearCard + Idle + #7C5CFF.
    let idle = base_input("h2c-desk", "H2C")?;
    assert!(
        ctrl2
            .sync(&[idle], t0 + Duration::from_millis(1_000))
            .is_none()
    );
    let all = sim2.commands();
    assert!(all.iter().any(|c| matches!(c, TerminalCommand::ClearCard)));
    assert!(all.iter().any(|c| matches!(
        c,
        TerminalCommand::SetAvatarState {
            state: TerminalAvatarState::Idle,
            ..
        }
    )));
    assert!(all.iter().any(|c| matches!(
        c,
        TerminalCommand::SetAmbientRgb { color, .. } if color == ACCENT_IDLE_VIOLET
    )));
    Ok(())
}

#[test]
fn fault_runout_spaghetti_and_hms_bypass_debounce_immediately() -> Result<(), PrintError> {
    let cfg = TerminalBridgeConfig {
        enabled: true,
        debounce_ms: 5_000,
        ..TerminalBridgeConfig::default()
    };
    let sim = SimPrintTerminalBridge::new();
    let mut ctrl = TerminalBridgeController::new(cfg, sim.clone());
    let t0 = Instant::now();

    let mut running = base_input("h2c-desk", "H2C")?;
    running.telemetry = Some(PrinterTelemetry {
        gcode_state: GcodeState::Running,
        print_percent: Some(30),
        ..PrinterTelemetry::default()
    });
    assert!(ctrl.sync(&[running], t0).is_none());
    let before = sim.commands().len();

    // 10 ms later (well inside 5000 ms debounce), filament runout fires immediately.
    let mut runout = base_input("h2c-desk", "H2C")?;
    runout.telemetry = Some(PrinterTelemetry {
        gcode_state: GcodeState::Pause,
        filament_runout: true,
        ..PrinterTelemetry::default()
    });
    assert!(
        ctrl.sync(&[runout], t0 + Duration::from_millis(10))
            .is_none()
    );
    let added = &sim.commands()[before..];
    assert!(added.iter().any(|c| matches!(
        c,
        TerminalCommand::SetAvatarState {
            state: TerminalAvatarState::Alert,
            subtitle: Some(sub),
            ..
        } if sub.contains("Filament runout") && sub.len() <= AVATAR_SUBTITLE_MAX_BYTES
    )));
    assert!(added.iter().any(|c| matches!(
        c,
        TerminalCommand::PlayFoley { clip_id } if clip_id == "tone_alert"
    )));
    assert!(added.iter().any(|c| matches!(
        c,
        TerminalCommand::SetAmbientRgb { mode, color }
            if mode == "solid" && color == ACCENT_ALERT_CORAL
    )));
    assert!(added.iter().any(|c| matches!(
        c,
        TerminalCommand::ShowStatusCard(card)
            if card.progress == -1 && card.accent == ACCENT_ALERT_CORAL
    )));

    // Spaghetti AI detection also maps to Fault.
    let mut spaghetti = base_input("h2c-desk", "H2C")?;
    spaghetti.telemetry = Some(PrinterTelemetry {
        gcode_state: GcodeState::Pause,
        spaghetti_detected: true,
        ..PrinterTelemetry::default()
    });
    let st = reduce_terminal_state(&[spaghetti]);
    assert_eq!(st.phase, TerminalPrintPhase::Fault);

    // Fatal HMS alert also maps to Fault.
    let mut hms = base_input("h2c-desk", "H2C")?;
    hms.telemetry = Some(PrinterTelemetry {
        gcode_state: GcodeState::Running,
        hms_alerts: vec![HmsAlert {
            attr: 0x0300_0200,
            code: 0x0001_0002,
            severity: HmsSeverity::Fatal,
            message: Some("Nozzle thermal runaway".to_owned()),
        }],
        ..PrinterTelemetry::default()
    });
    let st = reduce_terminal_state(&[hms]);
    assert_eq!(st.phase, TerminalPrintPhase::Fault);
    Ok(())
}

#[test]
fn disconnect_backs_off_exponentially_within_bounds_and_recovers() -> Result<(), PrintError> {
    let cfg = TerminalBridgeConfig {
        enabled: true,
        debounce_ms: 0,
        reconnect_initial_ms: 1_000,
        reconnect_max_ms: 4_000,
        ..TerminalBridgeConfig::default()
    };
    let sim = SimPrintTerminalBridge::new();
    sim.set_disconnected(true);
    let mut ctrl = TerminalBridgeController::new(cfg, sim.clone());
    let t0 = Instant::now();
    let input = [base_input("h2c-desk", "H2C")?];

    // First attempt fails -> backoff 1000 ms.
    assert!(ctrl.sync(&input, t0).is_some());
    let a1 = sim.total_attempts();
    assert_eq!(a1, 1);

    // At +500 ms -> skipped.
    assert!(ctrl.sync(&input, t0 + Duration::from_millis(500)).is_none());
    assert_eq!(sim.total_attempts(), a1);

    // At +1000 ms -> retries, fails -> backoff 2000 ms.
    assert!(
        ctrl.sync(&input, t0 + Duration::from_millis(1_000))
            .is_some()
    );
    let a2 = sim.total_attempts();
    assert_eq!(a2, 2);

    // At +2500 ms (1500 ms elapsed) -> skipped.
    assert!(
        ctrl.sync(&input, t0 + Duration::from_millis(2_500))
            .is_none()
    );
    assert_eq!(sim.total_attempts(), a2);

    // At +3000 ms (2000 ms elapsed) -> retries, fails -> backoff clamped to 4000 ms.
    assert!(
        ctrl.sync(&input, t0 + Duration::from_millis(3_000))
            .is_some()
    );
    let a3 = sim.total_attempts();
    assert_eq!(a3, 3);

    // At +6500 ms (3500 ms elapsed) -> still backed off.
    assert!(
        ctrl.sync(&input, t0 + Duration::from_millis(6_500))
            .is_none()
    );
    assert_eq!(sim.total_attempts(), a3);

    // At +7000 ms -> reconnects and resets backoff.
    sim.set_disconnected(false);
    assert!(
        ctrl.sync(&input, t0 + Duration::from_millis(7_000))
            .is_none()
    );
    assert!(!sim.commands().is_empty());
    assert!(
        ctrl.retry_delay(t0 + Duration::from_millis(7_000))
            .is_none()
    );
    Ok(())
}

#[test]
fn usb_cdc_selector_strictly_picks_espressif_0x303a_cu_and_excludes_cp2102n_bt_tty() {
    let candidates = vec![
        UsbSerialCandidate {
            path: "/dev/cu.usbserial-0001".to_owned(),
            vid: CP2102N_USB_VID,
            pid: 0xEA60,
            product: Some("CP2102N USB to UART Bridge".to_owned()),
        },
        UsbSerialCandidate {
            path: "/dev/tty.usbmodem14101".to_owned(),
            vid: ESPRESSIF_USB_VID,
            pid: 0x1001,
            product: Some("USB JTAG/serial debug unit".to_owned()),
        },
        UsbSerialCandidate {
            path: "/dev/cu.Bluetooth-Incoming-Port".to_owned(),
            vid: ESPRESSIF_USB_VID,
            pid: 0x1001,
            product: Some("Bluetooth".to_owned()),
        },
        UsbSerialCandidate {
            path: "/dev/cu.usbmodem14201".to_owned(),
            vid: ESPRESSIF_USB_VID,
            pid: 0x1001,
            product: Some("OwO Terminal S1-Audio V3".to_owned()),
        },
        UsbSerialCandidate {
            path: "/dev/cu.usbmodem14101".to_owned(),
            vid: ESPRESSIF_USB_VID,
            pid: 0x1001,
            product: Some("OwO Terminal S1-Audio V3".to_owned()),
        },
    ];

    let selected = select_usb_cdc_ports(&candidates);
    let paths: Vec<&str> = selected.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(
        paths,
        vec!["/dev/cu.usbmodem14101", "/dev/cu.usbmodem14201"]
    );
}

#[test]
fn wire_protocol_v1_crc16_cobs_and_utf8_truncation_hold() -> Result<(), TerminalBridgeError> {
    assert_eq!(crc16_ccitt_false(b"123456789"), 0x29B1);

    let sample = [0x01, 0x00, 0x02, 0x03, 0x00, 0xFF];
    let enc = cobs_encode(&sample);
    assert!(!enc.contains(&0x00));
    assert_eq!(cobs_decode(&enc)?, sample);

    // Exact 254 non-zero bytes must not emit a trailing 0x01 (canonical COBS),
    // and 254 non-zero bytes followed by 0x00 must round-trip cleanly.
    let exact_254 = vec![0x42u8; 254];
    let enc_254 = cobs_encode(&exact_254);
    assert_eq!(enc_254.len(), 255);
    assert_eq!(cobs_decode(&enc_254)?, exact_254);

    let mut with_trailing_zero = vec![0x42u8; 254];
    with_trailing_zero.push(0x00);
    let enc_254_zero = cobs_encode(&with_trailing_zero);
    assert!(!enc_254_zero.contains(&0x00));
    assert_eq!(cobs_decode(&enc_254_zero)?, with_trailing_zero);

    let frame = encode_wire_command(7, br#"{"cmd":"card.clear"}"#)?;
    assert_eq!(frame.last(), Some(&0x00));
    let decoded = decode_wire_frame(&frame[..frame.len() - 1])?;
    assert_eq!(decoded.seq, 7);
    assert_eq!(decoded.payload, br#"{"cmd":"card.clear"}"#);

    // UTF-8 safe truncation never splits a multibyte char.
    let emoji = "H2C 🚀🔥✨";
    let trunc = truncate_utf8_bytes(emoji, 6);
    assert!(trunc.len() <= 6);
    assert_eq!(trunc, "H2C ");
    Ok(())
}
