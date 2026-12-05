// SPDX-License-Identifier: Apache-2.0

//! Physical-safety validators (`safety`) and the PRINT-07 approval staging seam (`approval`).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use owo_print_core::{
    APPROVAL_ID_PREFIX, ApprovalId, ApprovalQueue, ApprovalStatus, DEFAULT_APPROVAL_TTL_SECS,
    GcodeFilter, InMemoryApprovalQueue, MAX_GCODE_LINE_BYTES, MAX_GCODE_LINES, PrintError,
    PrinterCommand, PrinterId, PrinterModel, StagedAction, TempCaps,
};

/// Owns `raw` as the `Vec<String>` the G-code filter takes.
fn lines(raw: &[&str]) -> Vec<String> {
    raw.iter().map(|s| (*s).to_owned()).collect()
}

fn is_safety_rejected<T>(res: &Result<T, PrintError>) -> bool {
    matches!(res, Err(PrintError::SafetyRejected(_)))
}

#[test]
fn temp_caps_follow_model_heater_hardware() {
    let h2c = TempCaps::for_model(&PrinterModel::H2C);
    assert_eq!((h2c.nozzle_c, h2c.bed_c, h2c.chamber_c), (350, 120, 65));
    let h2d = TempCaps::for_model(&PrinterModel::H2D);
    assert_eq!((h2d.nozzle_c, h2d.chamber_c), (350, 65));
    let x1e = TempCaps::for_model(&PrinterModel::X1E);
    assert_eq!((x1e.nozzle_c, x1e.chamber_c), (300, 65));
    for model in [
        PrinterModel::X1C,
        PrinterModel::P1S,
        PrinterModel::P1P,
        PrinterModel::A1,
        PrinterModel::A1Mini,
        PrinterModel::Unknown("klipper".to_owned()),
    ] {
        let caps = TempCaps::for_model(&model);
        assert_eq!((caps.nozzle_c, caps.bed_c, caps.chamber_c), (300, 120, 0));
    }
}

#[test]
fn temperature_bounds_reject_out_of_range_nan_inf_negative_and_fractional() -> Result<(), PrintError>
{
    let h2c = TempCaps::for_model(&PrinterModel::H2C);
    assert_eq!(h2c.validate_nozzle(350.0)?, 350);
    assert_eq!(h2c.validate_nozzle(0.0)?, 0);
    assert_eq!(h2c.validate_bed(120.0)?, 120);
    assert_eq!(h2c.validate_chamber(65.0)?, 65);

    assert!(is_safety_rejected(&h2c.validate_nozzle(351.0)));
    assert!(is_safety_rejected(&h2c.validate_nozzle(-5.0)));
    assert!(is_safety_rejected(&h2c.validate_nozzle(f64::NAN)));
    assert!(is_safety_rejected(&h2c.validate_nozzle(f64::INFINITY)));
    assert!(is_safety_rejected(&h2c.validate_nozzle(210.5)));
    assert!(is_safety_rejected(&h2c.validate_bed(121.0)));
    assert!(is_safety_rejected(&h2c.validate_chamber(66.0)));

    let p1s = TempCaps::for_model(&PrinterModel::P1S);
    assert!(is_safety_rejected(&p1s.validate_nozzle(301.0)));
    assert!(is_safety_rejected(&p1s.validate_chamber(40.0)));
    assert_eq!(p1s.validate_chamber(0.0)?, 0);
    Ok(())
}

#[test]
fn gcode_filter_accepts_ordinary_motion_and_in_range_temps() -> Result<(), PrintError> {
    let caps = TempCaps::for_model(&PrinterModel::H2C);
    let ok = GcodeFilter::strict().validate_lines(
        &lines(&[
            "G28",
            "  g1 x10 y-2.5 f3000 ",
            "M104 S220 T1",
            "M140 S60",
            "M141 S40",
        ]),
        &caps,
    )?;
    assert_eq!(
        ok,
        lines(&[
            "G28",
            "G1 X10 Y-2.5 F3000",
            "M104 S220 T1",
            "M140 S60",
            "M141 S40"
        ])
    );
    Ok(())
}

#[test]
fn gcode_filter_hard_blocks_dangerous_codes_case_insensitively() {
    let caps = TempCaps::for_model(&PrinterModel::H2C);
    let filter = GcodeFilter::strict();
    for bad in [
        "M303",
        "m303",
        "M303 E0 S200 C8",
        "M0303",
        "M303.1",
        "M302",
        "M500",
        "M502",
        "M997",
        "M999",
        "M1002",
        "m1002 gcode_claim_action",
        "M92 X80",
        "M906 X900",
        "M211 S0",
        "M121",
    ] {
        assert!(
            is_safety_rejected(&filter.validate_lines(&lines(&[bad]), &caps)),
            "{bad} must be hard-blocked"
        );
    }
}

#[test]
fn gcode_filter_rejects_comment_newline_and_control_smuggling() {
    let caps = TempCaps::for_model(&PrinterModel::H2C);
    let filter = GcodeFilter::strict();
    for bad in [
        "M303 ; c",
        "G28;M303",
        "G28\nM303",
        "G28\rM303",
        "G28\0",
        "G28\tX1",
        "G28 (M303)",
        "G28 *12",
        "G28 M303",
        "G28 G1",
        "N10 G28",
        "X10",
        "",
        "   ",
        "G28 é",
    ] {
        assert!(
            is_safety_rejected(&filter.validate_lines(&lines(&[bad]), &caps)),
            "{bad:?} must be rejected"
        );
    }
}

#[test]
fn gcode_filter_rejects_out_of_range_temperature_mcodes() {
    let h2c = TempCaps::for_model(&PrinterModel::H2C);
    let p1s = TempCaps::for_model(&PrinterModel::P1S);
    let filter = GcodeFilter::strict();
    for bad in [
        "M104 S351",
        "M109 S400",
        "M109 R351",
        "M140 S121",
        "M190 S130",
        "M141 S66",
        "M191 R70",
        "M104 S-5",
        "M104 Snan",
        "M104 S",
        "M104 S1e3",
    ] {
        assert!(
            is_safety_rejected(&filter.validate_lines(&lines(&[bad]), &h2c)),
            "{bad} must be rejected on H2C"
        );
    }
    assert!(is_safety_rejected(
        &filter.validate_lines(&lines(&["M141 S30"]), &p1s)
    ));
    assert!(is_safety_rejected(
        &filter.validate_lines(&lines(&["M104 S310"]), &p1s)
    ));
}

#[test]
fn heater_mcodes_accept_only_s_r_t_parameters() {
    let caps = TempCaps::for_model(&PrinterModel::H2C);
    let filter = GcodeFilter::strict();
    assert!(
        filter
            .validate_lines(&lines(&["M104 S220 T1", "M109 R200", "M190 S60"]), &caps)
            .is_ok()
    );
    for bad in [
        "M104 S200 B400 F1",
        "M104 I0",
        "M109 S200 P1",
        "M140 H0 S60",
        "M141 X1",
    ] {
        assert!(
            is_safety_rejected(&filter.validate_lines(&lines(&[bad]), &caps)),
            "{bad} must be rejected"
        );
    }
}

#[test]
fn gcode_errors_report_one_based_line_numbers() {
    let caps = TempCaps::for_model(&PrinterModel::H2C);
    let err = GcodeFilter::strict().validate_lines(&lines(&["G28", "M303"]), &caps);
    assert!(matches!(err, Err(PrintError::SafetyRejected(ref m)) if m.starts_with("line 2:")));
}

#[test]
fn gcode_filter_bounds_line_count_and_length() {
    let caps = TempCaps::for_model(&PrinterModel::H2C);
    let filter = GcodeFilter::strict();
    assert!(is_safety_rejected(&filter.validate_lines(&[], &caps)));
    let too_many = vec!["G4 P0".to_owned(); MAX_GCODE_LINES + 1];
    assert!(is_safety_rejected(&filter.validate_lines(&too_many, &caps)));
    let max_ok = vec!["G4 P0".to_owned(); MAX_GCODE_LINES];
    assert!(filter.validate_lines(&max_ok, &caps).is_ok());
    let long = format!("G1 X{}", "1".repeat(MAX_GCODE_LINE_BYTES));
    assert!(is_safety_rejected(&filter.validate_lines(&[long], &caps)));
}

#[test]
fn gcode_allowlist_only_overrides_blocklist_not_temperature_bounds() -> Result<(), PrintError> {
    let caps = TempCaps::for_model(&PrinterModel::H2C);
    let filter = GcodeFilter::with_allowlist(["m500", "M303"])?;
    assert_eq!(
        filter.validate_lines(&lines(&["M500"]), &caps)?,
        lines(&["M500"])
    );
    assert_eq!(
        filter.validate_lines(&lines(&["m303 e0 s200"]), &caps)?,
        lines(&["M303 E0 S200"])
    );
    assert!(is_safety_rejected(
        &filter.validate_lines(&lines(&["M997"]), &caps)
    ));
    assert!(is_safety_rejected(
        &filter.validate_lines(&lines(&["M303 S400"]), &caps)
    ));

    let minor = GcodeFilter::with_allowlist(["M303"])?;
    assert!(is_safety_rejected(
        &minor.validate_lines(&lines(&["M303.1 S200"]), &caps)
    ));
    let exact_minor = GcodeFilter::with_allowlist(["M303.1"])?;
    assert!(
        exact_minor
            .validate_lines(&lines(&["M303.1 S200"]), &caps)
            .is_ok()
    );
    assert!(is_safety_rejected(
        &exact_minor.validate_lines(&lines(&["M303 S200"]), &caps)
    ));

    assert!(GcodeFilter::with_allowlist(["M500;M997"]).is_err());
    assert!(GcodeFilter::with_allowlist(["X5"]).is_err());
    assert!(GcodeFilter::with_allowlist([""]).is_err());
    Ok(())
}

#[test]
fn approval_id_is_prefixed_32_lowercase_hex_and_parse_is_strict() -> Result<(), PrintError> {
    let a = ApprovalId::generate()?;
    let b = ApprovalId::generate()?;
    assert_ne!(a, b);
    let raw = a.as_str();
    assert!(raw.starts_with(APPROVAL_ID_PREFIX));
    let hex = &raw[APPROVAL_ID_PREFIX.len()..];
    assert_eq!(hex.len(), 32);
    assert!(
        hex.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    );
    assert_eq!(ApprovalId::parse(raw)?, a);

    assert!(matches!(
        ApprovalId::parse("apr_x"),
        Err(PrintError::InvalidApprovalId(_))
    ));
    for bad in [
        "",
        "apr_",
        "apr_0123",
        "APR_0123456789abcdef0123456789abcdef",
        "apr_0123456789ABCDEF0123456789abcdef",
        "apr_0123456789abcdef0123456789abcdeg",
        "apr_0123456789abcdef0123456789abcdef0",
        "apr_../../etc/passwd000000000000000",
    ] {
        assert!(ApprovalId::parse(bad).is_err(), "{bad:?} must be rejected");
    }
    Ok(())
}

/// A benign pause on `h2c-desk` with no upload or snapshot.
fn sample_action() -> Result<StagedAction, PrintError> {
    Ok(StagedAction {
        tool: "owo_print_pause_print".to_owned(),
        printer_id: PrinterId::parse("h2c-desk")?,
        commands: vec![PrinterCommand::Pause],
        upload: None,
        summary: "Pause the active print on h2c-desk".to_owned(),
        danger: false,
        camera_snapshot: None,
        current_telemetry: None,
    })
}

#[test]
fn in_memory_queue_stages_pending_and_expires_after_ttl() -> Result<(), PrintError> {
    let now = Arc::new(AtomicU64::new(1_000_000));
    let clock_now = Arc::clone(&now);
    let queue =
        InMemoryApprovalQueue::with_clock(60, Arc::new(move || clock_now.load(Ordering::SeqCst)));
    assert_eq!(queue.ttl_secs(), 60);

    let record = queue.stage(sample_action()?)?;
    assert_eq!(record.status, ApprovalStatus::Pending);
    assert_eq!(record.staged_at_unix_ms, 1_000_000);
    assert_eq!(record.expires_at_unix_ms, 1_060_000);

    let fetched = queue.get(&record.id)?;
    assert_eq!(
        fetched.as_ref().map(|r| r.status),
        Some(ApprovalStatus::Pending)
    );
    assert_eq!(fetched.map(|r| r.action), Some(sample_action()?));

    now.store(1_059_999, Ordering::SeqCst);
    assert_eq!(
        queue.get(&record.id)?.map(|r| r.status),
        Some(ApprovalStatus::Pending)
    );
    now.store(1_060_000, Ordering::SeqCst);
    assert_eq!(
        queue.get(&record.id)?.map(|r| r.status),
        Some(ApprovalStatus::Expired)
    );

    assert!(queue.get(&ApprovalId::generate()?)?.is_none());
    Ok(())
}

#[test]
fn approval_ttl_clamps_to_schema_bounds() {
    assert_eq!(
        InMemoryApprovalQueue::new(DEFAULT_APPROVAL_TTL_SECS).ttl_secs(),
        180
    );
    assert_eq!(InMemoryApprovalQueue::new(1).ttl_secs(), 30);
    assert_eq!(InMemoryApprovalQueue::new(10_000).ttl_secs(), 600);
}

#[test]
fn approval_status_serializes_snake_case() -> Result<(), serde_json::Error> {
    assert_eq!(
        serde_json::to_string(&ApprovalStatus::Pending)?,
        "\"pending\""
    );
    assert_eq!(
        serde_json::to_string(&ApprovalStatus::Expired)?,
        "\"expired\""
    );
    Ok(())
}
