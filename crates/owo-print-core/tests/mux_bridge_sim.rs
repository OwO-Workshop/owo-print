// SPDX-License-Identifier: Apache-2.0

//! TDD & simulation tests for the opt-in OwO Mux External App Session status bridge (`#11`).

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::{Duration, Instant};

use owo_print_core::{
    DEFAULT_MUX_SOCKET_PATH, FleetConfig, GcodeState, HmsAlert, HmsSeverity, JobEnd, JobId,
    MuxBridgeConfig, MuxBridgeController, MuxBridgeError, MuxBridgeMode, MuxSessionStatus,
    NozzleState, PlateReadiness, PrintError, PrinterBridgeInput, PrinterId, PrinterTelemetry,
    SimMuxBridgeClient, reduce_fleet_status, reduce_printer_status, sanitize_sidebar_text,
};

fn pid(raw: &str) -> Result<PrinterId, PrintError> {
    PrinterId::parse(raw).map_err(|err| PrintError::ConfigError(err.to_string()))
}

fn base_input(id: &str, name: &str) -> Result<PrinterBridgeInput, PrintError> {
    Ok(PrinterBridgeInput {
        printer_id: pid(id)?,
        display_name: name.to_owned(),
        telemetry: Some(PrinterTelemetry {
            gcode_state: GcodeState::Idle,
            ..PrinterTelemetry::default()
        }),
        lan_disconnected: false,
        pending_approvals: 0,
        plate_readiness: PlateReadiness::Ready,
    })
}

#[test]
fn config_default_is_fail_closed_and_emits_zero_rpc_calls() -> Result<(), PrintError> {
    let cfg = MuxBridgeConfig::default();
    assert!(!cfg.enabled);
    assert_eq!(cfg.mode, MuxBridgeMode::PerPrinter);
    assert_eq!(cfg.folder, "3D Print");
    assert_eq!(cfg.debounce_ms, 250);
    assert_eq!(cfg.reconnect_initial_ms, 1_000);
    assert_eq!(cfg.reconnect_max_ms, 30_000);
    assert_eq!(cfg.socket_path, None);
    assert_eq!(cfg.effective_socket_path(), DEFAULT_MUX_SOCKET_PATH);

    let parsed = FleetConfig::from_toml("schema_version = 1\n")?;
    assert_eq!(parsed.mux_bridge, MuxBridgeConfig::default());

    let client = SimMuxBridgeClient::new();
    let mut ctrl = MuxBridgeController::new(cfg, client.clone());
    let now = Instant::now();
    let inputs = [base_input("h2c-desk", "H2C")?];
    ctrl.sync(&inputs, now);
    assert_eq!(client.register_calls().len(), 0);
    assert_eq!(client.status_calls().len(), 0);
    Ok(())
}

#[test]
fn config_accepts_valid_per_printer_and_fleet_tables() -> Result<(), PrintError> {
    let per_printer = FleetConfig::from_toml(
        r#"
schema_version = 1

[mux_bridge]
enabled = true
mode = "per_printer"
folder = "3D Print"
debounce_ms = 250
reconnect_initial_ms = 1000
reconnect_max_ms = 30000
socket_path = "~/Library/Application Support/owo/mux/control.sock"
"#,
    )?;
    assert!(per_printer.mux_bridge.enabled);
    assert_eq!(per_printer.mux_bridge.mode, MuxBridgeMode::PerPrinter);
    assert_eq!(
        per_printer.mux_bridge.socket_path.as_deref(),
        Some("~/Library/Application Support/owo/mux/control.sock")
    );

    let fleet = FleetConfig::from_toml(
        r#"
schema_version = 1

[mux_bridge]
enabled = false
mode = "fleet"
folder = "Workshop"
debounce_ms = 0
reconnect_initial_ms = 100
reconnect_max_ms = 300000
socket_path = "/var/run/owo/mux-control.sock"
"#,
    )?;
    assert!(!fleet.mux_bridge.enabled);
    assert_eq!(fleet.mux_bridge.mode, MuxBridgeMode::Fleet);
    assert_eq!(fleet.mux_bridge.folder, "Workshop");
    Ok(())
}

#[test]
fn config_rejects_invalid_keys_modes_folders_bounds_and_socket_paths() {
    let long_folder = "f".repeat(65);
    let long_sock = format!("/{}", "a".repeat(512));
    let invalid_cases = [
        ("unknown key", "extra = true"),
        ("secret key token", "token = \"secret\""),
        ("secret key access_code", "access_code = \"12345678\""),
        ("invalid mode", "mode = \"single\""),
        ("empty folder", "folder = \"\""),
        ("blank folder", "folder = \"   \""),
        ("unicode blank folder", "folder = \"\\u00a0\""),
        ("newline in folder", "folder = \"3D\\nPrint\""),
        ("control char in folder", "folder = \"3D\\u001bPrint\""),
        ("DEL in folder", "folder = \"3D\\u007fPrint\""),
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
            "relative socket_path",
            "socket_path = \"owo/mux/control.sock\"",
        ),
        (
            "dot-relative socket_path",
            "socket_path = \"./control.sock\"",
        ),
        (
            "traversal socket_path",
            "socket_path = \"~/Library/../control.sock\"",
        ),
        ("trailing .. socket_path", "socket_path = \"/var/run/..\""),
        ("home trailing .. socket_path", "socket_path = \"~/..\""),
        (
            "double slash socket_path",
            "socket_path = \"/var//run/control.sock\"",
        ),
        (
            "newline in socket_path",
            "socket_path = \"/var/run/a\\nb.sock\"",
        ),
        (
            "trailing space socket_path",
            "socket_path = \"/var/run/owo.sock \"",
        ),
        (
            "trailing slash socket_path",
            "socket_path = \"/var/run/owo/\"",
        ),
        ("bare root socket_path", "socket_path = \"/\""),
        ("bare home socket_path", "socket_path = \"~/\""),
    ];

    for (label, body) in invalid_cases {
        let doc = format!("schema_version = 1\n\n[mux_bridge]\n{body}\n");
        assert!(
            FleetConfig::from_toml(&doc).is_err(),
            "expected invalid [mux_bridge] case '{label}' to fail"
        );
    }

    let too_long_folder_doc =
        format!("schema_version = 1\n\n[mux_bridge]\nfolder = \"{long_folder}\"\n");
    assert!(FleetConfig::from_toml(&too_long_folder_doc).is_err());

    let too_long_sock_doc =
        format!("schema_version = 1\n\n[mux_bridge]\nsocket_path = \"{long_sock}\"\n");
    assert!(FleetConfig::from_toml(&too_long_sock_doc).is_err());
}

#[test]
fn state_mapping_covers_running_attention_error_and_stopped() -> Result<(), PrintError> {
    // 1. Clean active print -> running with percent and ETA
    let mut running = base_input("h2c-desk", "H2C")?;
    running.telemetry = Some(PrinterTelemetry {
        gcode_state: GcodeState::Running,
        print_percent: Some(42),
        remaining_minutes: Some(72),
        ..PrinterTelemetry::default()
    });
    let u = reduce_printer_status(&running);
    assert_eq!(u.status, MuxSessionStatus::Running);
    assert_eq!(u.subtitle, "H2C · 42% · 1h12m");

    // Heating cleanly -> running
    let mut heating = base_input("h2c-desk", "H2C")?;
    heating.telemetry = Some(PrinterTelemetry {
        gcode_state: GcodeState::Prepare,
        nozzles: vec![NozzleState {
            index: 0,
            temp_c: 180.0,
            target_temp_c: 220.0,
            nozzle_type: "hardened_steel".to_owned(),
            nozzle_diameter_mm: 0.4,
            is_active: true,
        }],
        ..PrinterTelemetry::default()
    });
    let u = reduce_printer_status(&heating);
    assert_eq!(u.status, MuxSessionStatus::Running);
    assert!(u.subtitle.contains("H2C"));

    // 2. NeedsAttention: pending Micro-Approval Card
    let mut approval = running.clone();
    approval.pending_approvals = 1;
    let u = reduce_printer_status(&approval);
    assert_eq!(u.status, MuxSessionStatus::NeedsAttention);
    assert_eq!(u.subtitle, "H2C · Approval pending");

    // NeedsAttention: AwaitingPlateClear
    let mut plate = base_input("h2c-desk", "H2C")?;
    plate.plate_readiness = PlateReadiness::AwaitingPlateClear {
        last_job_id: JobId::parse("job-1")?,
        finished_at_secs: 1_700_000_000,
        reason: JobEnd::Finished,
    };
    let u = reduce_printer_status(&plate);
    assert_eq!(u.status, MuxSessionStatus::NeedsAttention);
    assert_eq!(u.subtitle, "H2C · Clear build plate");

    // NeedsAttention: filament-swap pause
    let mut pause = base_input("h2c-desk", "H2C")?;
    pause.telemetry = Some(PrinterTelemetry {
        gcode_state: GcodeState::Pause,
        hms_alerts: vec![HmsAlert {
            attr: 0x0700_2000,
            code: 0x0002_0001,
            severity: HmsSeverity::Common,
            message: Some("AMS filament runout".to_owned()),
        }],
        ..PrinterTelemetry::default()
    });
    let u = reduce_printer_status(&pause);
    assert_eq!(u.status, MuxSessionStatus::NeedsAttention);
    assert_eq!(u.subtitle, "H2C · Filament swap");

    // 3. Error: HMS fault
    let mut hms = approval.clone();
    hms.telemetry = Some(PrinterTelemetry {
        gcode_state: GcodeState::Running,
        hms_alerts: vec![HmsAlert {
            attr: 0x0500_0100,
            code: 0x0001_0001,
            severity: HmsSeverity::Fatal,
            message: Some("Motor overload".to_owned()),
        }],
        ..PrinterTelemetry::default()
    });
    let u = reduce_printer_status(&hms);
    assert_eq!(u.status, MuxSessionStatus::Error);
    assert_eq!(u.subtitle, "H2C · HMS fault");

    // Error: thermal error
    let mut thermal = base_input("h2c-desk", "H2C")?;
    thermal.telemetry = Some(PrinterTelemetry {
        gcode_state: GcodeState::Running,
        hms_alerts: vec![HmsAlert {
            attr: 0x0300_0200,
            code: 0x0001_0002,
            severity: HmsSeverity::Serious,
            message: Some("Nozzle thermal runaway detected".to_owned()),
        }],
        ..PrinterTelemetry::default()
    });
    let u = reduce_printer_status(&thermal);
    assert_eq!(u.status, MuxSessionStatus::Error);
    assert_eq!(u.subtitle, "H2C · Thermal error");

    // Error: spaghetti detection
    let mut spaghetti = base_input("h2c-desk", "H2C")?;
    spaghetti.telemetry = Some(PrinterTelemetry {
        gcode_state: GcodeState::Pause,
        hms_alerts: vec![HmsAlert {
            attr: 0x0C00_0300,
            code: 0x0003_0008,
            severity: HmsSeverity::Serious,
            message: Some("AI spaghetti defect detected".to_owned()),
        }],
        ..PrinterTelemetry::default()
    });
    let u = reduce_printer_status(&spaghetti);
    assert_eq!(u.status, MuxSessionStatus::Error);
    assert_eq!(u.subtitle, "H2C · Spaghetti detected");

    // Error: LAN disconnect (beats approval & running)
    let mut disconnected = approval;
    disconnected.lan_disconnected = true;
    let u = reduce_printer_status(&disconnected);
    assert_eq!(u.status, MuxSessionStatus::Error);
    assert_eq!(u.subtitle, "H2C · LAN disconnected");

    // 4. Stopped: idle with cleared plate and no pending approvals
    let idle = base_input("h2c-desk", "H2C")?;
    let u = reduce_printer_status(&idle);
    assert_eq!(u.status, MuxSessionStatus::Stopped);
    assert_eq!(u.subtitle, "H2C · Idle");
    Ok(())
}

#[test]
fn severity_precedence_holds_in_fleet_mode() -> Result<(), PrintError> {
    let idle = base_input("a1-shelf", "A1")?;
    let mut running = base_input("x1c-bench", "X1C")?;
    running.telemetry = Some(PrinterTelemetry {
        gcode_state: GcodeState::Running,
        print_percent: Some(50),
        remaining_minutes: Some(30),
        ..PrinterTelemetry::default()
    });
    let mut attention = base_input("h2c-desk", "H2C")?;
    attention.pending_approvals = 2;
    let mut fault = base_input("p1s-rack", "P1S")?;
    fault.lan_disconnected = true;

    assert_eq!(
        reduce_fleet_status(&[idle.clone(), running.clone()]).status,
        MuxSessionStatus::Running
    );
    assert_eq!(
        reduce_fleet_status(&[idle.clone(), running.clone(), attention.clone()]).status,
        MuxSessionStatus::NeedsAttention
    );
    let top = reduce_fleet_status(&[idle, running, attention, fault]);
    assert_eq!(top.status, MuxSessionStatus::Error);
    assert_eq!(top.subtitle, "P1S · LAN disconnected");
    Ok(())
}

#[test]
fn debounce_dedup_and_high_priority_bypass() -> Result<(), PrintError> {
    let cfg = MuxBridgeConfig {
        enabled: true,
        debounce_ms: 250,
        ..MuxBridgeConfig::default()
    };
    let client = SimMuxBridgeClient::new();
    let mut ctrl = MuxBridgeController::new(cfg, client.clone());
    let t0 = Instant::now();

    let mut p = base_input("h2c-desk", "H2C")?;
    p.telemetry = Some(PrinterTelemetry {
        gcode_state: GcodeState::Running,
        print_percent: Some(41),
        remaining_minutes: Some(73),
        ..PrinterTelemetry::default()
    });

    // Initial emission registers session with surface "print/h2c-desk" and emits status.
    ctrl.sync(std::slice::from_ref(&p), t0);
    assert_eq!(client.register_calls().len(), 1);
    assert_eq!(client.register_calls()[0].surface, "print/h2c-desk");
    assert_eq!(client.register_calls()[0].folder, "3D Print");
    assert_eq!(client.status_calls().len(), 1);

    // Identical frame after debounce window -> deduplicated (0 extra RPCs).
    ctrl.sync(std::slice::from_ref(&p), t0 + Duration::from_millis(500));
    assert_eq!(client.status_calls().len(), 1);

    // Steady-state update within debounce window -> suppressed.
    p.telemetry = Some(PrinterTelemetry {
        gcode_state: GcodeState::Running,
        print_percent: Some(42),
        remaining_minutes: Some(72),
        ..PrinterTelemetry::default()
    });
    ctrl.sync(std::slice::from_ref(&p), t0 + Duration::from_millis(100));
    assert_eq!(client.status_calls().len(), 1);

    // After debounce_ms -> emitted.
    ctrl.sync(std::slice::from_ref(&p), t0 + Duration::from_millis(300));
    assert_eq!(client.status_calls().len(), 2);
    assert_eq!(client.status_calls()[1].subtitle, "H2C · 42% · 1h12m");

    // NeedsAttention bypasses debounce immediately (only 10 ms later).
    let mut attention = p.clone();
    attention.pending_approvals = 1;
    ctrl.sync(&[attention], t0 + Duration::from_millis(310));
    assert_eq!(client.status_calls().len(), 3);
    assert_eq!(
        client.status_calls()[2].status,
        MuxSessionStatus::NeedsAttention
    );

    // Error bypasses debounce immediately (only 5 ms later).
    let mut err = p;
    err.lan_disconnected = true;
    ctrl.sync(&[err], t0 + Duration::from_millis(315));
    assert_eq!(client.status_calls().len(), 4);
    assert_eq!(client.status_calls()[3].status, MuxSessionStatus::Error);
    Ok(())
}

#[test]
fn restart_reregisters_idempotently_and_disconnect_applies_bounded_backoff()
-> Result<(), PrintError> {
    let cfg = MuxBridgeConfig {
        enabled: true,
        mode: MuxBridgeMode::Fleet,
        debounce_ms: 0,
        reconnect_initial_ms: 1_000,
        reconnect_max_ms: 4_000,
        ..MuxBridgeConfig::default()
    };
    let client = SimMuxBridgeClient::new();
    let mut ctrl = MuxBridgeController::new(cfg, client.clone());
    let t0 = Instant::now();
    let p = base_input("h2c-desk", "H2C")?;

    ctrl.sync(std::slice::from_ref(&p), t0);
    assert_eq!(client.register_calls().len(), 1);
    assert_eq!(client.register_calls()[0].surface, "print");
    assert_eq!(client.status_calls().len(), 1);

    // Simulate OwO Mux restart: next set_status returns SessionNotFound.
    client.fail_next_status(MuxBridgeError::SessionNotFound);
    let mut active = p.clone();
    active.pending_approvals = 1;
    ctrl.sync(
        std::slice::from_ref(&active),
        t0 + Duration::from_millis(50),
    );
    // Re-registered and re-sent status immediately.
    assert_eq!(client.register_calls().len(), 2);
    assert_eq!(client.status_calls().len(), 2);

    // Simulate OwO Mux disconnect: backoff 1000ms -> 2000ms -> 4000ms (clamped at 4000ms).
    client.set_disconnected(true);
    let mut err = active;
    err.lan_disconnected = true;
    let t1 = t0 + Duration::from_millis(100);
    ctrl.sync(std::slice::from_ref(&err), t1);
    let attempts_after_first_fail = client.total_attempts();

    // Within 1000ms backoff window -> 0 attempts.
    ctrl.sync(std::slice::from_ref(&err), t1 + Duration::from_millis(500));
    assert_eq!(client.total_attempts(), attempts_after_first_fail);

    // At +1000ms -> retries once, fails, doubles backoff to 2000ms.
    ctrl.sync(
        std::slice::from_ref(&err),
        t1 + Duration::from_millis(1_000),
    );
    let attempts_after_second = client.total_attempts();
    assert!(attempts_after_second > attempts_after_first_fail);

    // At +2500ms (only 1500ms after second fail) -> still backed off.
    ctrl.sync(
        std::slice::from_ref(&err),
        t1 + Duration::from_millis(2_500),
    );
    assert_eq!(client.total_attempts(), attempts_after_second);

    // At +3000ms (2000ms after second fail) -> retries, fails, doubles to 4000ms.
    ctrl.sync(
        std::slice::from_ref(&err),
        t1 + Duration::from_millis(3_000),
    );
    let attempts_after_third = client.total_attempts();
    assert!(attempts_after_third > attempts_after_second);

    // At +6500ms (3500ms after third fail) -> still backed off (max 4000ms).
    ctrl.sync(
        std::slice::from_ref(&err),
        t1 + Duration::from_millis(6_500),
    );
    assert_eq!(client.total_attempts(), attempts_after_third);

    // Reconnect succeeds at +7000ms (4000ms after third fail) and resets backoff.
    client.set_disconnected(false);
    ctrl.sync(&[err], t1 + Duration::from_millis(7_000));
    assert_eq!(
        client.status_calls().last().map(|c| c.status),
        Some(MuxSessionStatus::Error)
    );
    Ok(())
}

#[test]
fn privacy_sanitizer_strips_lan_ips_paths_control_chars_and_secrets() -> Result<(), PrintError> {
    let raw = "H2C 192.168.1.50 /var/models/secret.3mf ~/Library/owo\x1b[31m\n";
    let clean = sanitize_sidebar_text(raw);
    assert!(!clean.contains("192.168.1.50"));
    assert!(!clean.contains("/var/"));
    assert!(!clean.contains("~/Library"));
    assert!(!clean.chars().any(char::is_control));

    let mut input = base_input("h2c-desk", "H2C 10.0.0.42 /opt/model.3mf")?;
    input.telemetry = Some(PrinterTelemetry {
        gcode_state: GcodeState::Running,
        print_percent: Some(12),
        remaining_minutes: Some(9),
        subtask_name: Some("/var/private/access_code_12345678.gcode.3mf".to_owned()),
        gcode_file: Some("/cache/secret.gcode.3mf".to_owned()),
        ..PrinterTelemetry::default()
    });
    let update = reduce_printer_status(&input);
    assert!(!update.subtitle.contains("10.0.0.42"));
    assert!(!update.subtitle.contains("/opt/"));
    assert!(!update.subtitle.contains("/var/"));
    assert!(!update.subtitle.contains("12345678"));
    Ok(())
}

#[test]
fn per_printer_restart_reregisters_idle_siblings_and_preheat_after_finish_shows_heating()
-> Result<(), PrintError> {
    // Preheating after a completed print must not display stale "100% · 0m".
    let mut preheat = base_input("h2c-desk", "H2C")?;
    preheat.telemetry = Some(PrinterTelemetry {
        gcode_state: GcodeState::Finish,
        print_percent: Some(100),
        remaining_minutes: Some(0),
        bed_target_temp_c: Some(60.0),
        ..PrinterTelemetry::default()
    });
    let update = reduce_printer_status(&preheat);
    assert_eq!(update.status, MuxSessionStatus::Running);
    assert_eq!(update.subtitle, "H2C · Heating");

    // Multi-printer PerPrinter restart: idle sibling must re-register when another hits SessionNotFound.
    let cfg = MuxBridgeConfig {
        enabled: true,
        mode: MuxBridgeMode::PerPrinter,
        debounce_ms: 0,
        ..MuxBridgeConfig::default()
    };
    let client = SimMuxBridgeClient::new();
    let mut ctrl = MuxBridgeController::new(cfg, client.clone());
    let t0 = Instant::now();
    let mut p1 = base_input("h2c-desk", "H2C")?;
    let p2 = base_input("x1c-bench", "X1C")?;

    ctrl.sync(&[p1.clone(), p2.clone()], t0);
    assert_eq!(client.register_calls().len(), 2);

    // Simulate OwO Mux restart while p1 changes state and p2 remains idle.
    client.fail_next_status(MuxBridgeError::SessionNotFound);
    p1.pending_approvals = 1;
    ctrl.sync(&[p1, p2], t0 + Duration::from_millis(20));
    // Both p1 and idle sibling p2 re-registered in the same sync pass.
    assert_eq!(client.register_calls().len(), 4);
    assert_eq!(client.register_calls()[2].surface, "print/h2c-desk");
    assert_eq!(client.register_calls()[3].surface, "print/x1c-bench");

    // Inverted backoff bounds (e.g. direct struct construction) must never panic.
    let inverted = MuxBridgeConfig {
        enabled: true,
        reconnect_initial_ms: 5_000,
        reconnect_max_ms: 1_000,
        ..MuxBridgeConfig::default()
    };
    let bad_client = SimMuxBridgeClient::new();
    bad_client.set_disconnected(true);
    let mut bad_ctrl = MuxBridgeController::new(inverted, bad_client);
    let err = bad_ctrl.sync(&[base_input("h2c-desk", "H2C")?], t0);
    assert!(err.is_some());
    assert!(bad_ctrl.retry_delay(t0).is_some());
    Ok(())
}
