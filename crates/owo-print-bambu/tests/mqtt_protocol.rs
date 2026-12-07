// SPDX-License-Identifier: Apache-2.0

//! Unit and fixture tests for Bambu Lab H2C/legacy MQTT telemetry parsing, delta merging,
//! command wire contracts, pre-flight safety guards, and ACS/Developer Mode rejection.

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use owo_print_bambu::{
    HMS_ACS_COMMAND_VERIFICATION_ATTR, HMS_ACS_COMMAND_VERIFICATION_CODE, LIGHT_NODE_CHAMBER,
    LIGHT_NODE_CHAMBER_2, LIGHT_NODE_WORK, ReportOutcome, apply_report_patch, build_command_json,
    constant_time_eq_32, format_hms_code, parse_sha256_hex, report_topic, request_topic,
    sha256_hex,
};
use owo_print_core::{
    AmsMapping, AmsSlotRef, AmsUnit, EXTERNAL_SPOOL_TRAY_ID, FilamentTray, GcodeState, HmsSeverity,
    LightMode, PrintError, PrinterCommand, PrinterModel, PrinterTelemetry, ProjectFileRequest,
    SpeedProfile, VortekHolderPosition, VortekHolderState,
};
use serde_json::json;

fn h2c_full_pushall_fixture_bytes() -> Vec<u8> {
    br#"{
        "print": {
            "command": "push_status",
            "sequence_id": "101",
            "gcode_state": "RUNNING",
            "mc_percent": 42,
            "mc_remaining_time": 73,
            "layer_num": 120,
            "total_layer_num": 280,
            "subtask_name": "bracket_v3.gcode.3mf",
            "gcode_file": "/cache/bracket_v3.gcode.3mf",
            "bed_temper": 60.2,
            "bed_target_temper": 60.0,
            "chamber_temper": 55.5,
            "chamber_target_temper": 60.0,
            "active_extruder": 0,
            "nozzle_temper": 220.5,
            "nozzle_target_temper": 220.0,
            "nozzle_type": "hardened_steel",
            "nozzle_diameter": "0.4",
            "spd_lvl": 2,
            "cooling_fan_speed": "15",
            "big_fan1_speed": "8",
            "big_fan2_speed": "3",
            "wifi_signal": "-48dBm",
            "unknown_future_firmware_field": { "nested": [1, 2, 3] },
            "nozzles": [
                {
                    "index": 0,
                    "temp_c": 220.5,
                    "target_temp_c": 220.0,
                    "nozzle_type": "hardened_steel",
                    "nozzle_diameter": 0.4
                },
                {
                    "index": 1,
                    "temp_c": 35.0,
                    "target_temp_c": 0.0,
                    "nozzle_type": "stainless_steel",
                    "nozzle_diameter": 0.6
                }
            ],
            "vortek": {
                "holder_state": "Picking hotend",
                "holder_position": "Position A",
                "unknown_vortek_metric": 99,
                "slots": [
                    {
                        "slot": 1,
                        "nozzle_type": "hardened_steel",
                        "nozzle_diameter": 0.4,
                        "filament_id": "GFA00",
                        "filament_name": "Bambu PLA Basic",
                        "wear": 0.12,
                        "status": "mounted"
                    },
                    {
                        "slot": 2,
                        "nozzle_type": "hardened_steel",
                        "nozzle_diameter": 0.4,
                        "filament_id": "GFG02",
                        "filament_name": "Bambu PETG HF",
                        "wear": 0.05,
                        "status": "docked"
                    },
                    {
                        "slot": 3,
                        "nozzle_type": "hardened_steel",
                        "nozzle_diameter": 0.6,
                        "filament_id": "GFN03",
                        "filament_name": "PA6-CF",
                        "wear": 0.31,
                        "status": "docked"
                    },
                    {
                        "slot": 4,
                        "nozzle_type": "stainless_steel",
                        "nozzle_diameter": 0.2,
                        "filament_id": null,
                        "filament_name": null,
                        "wear": 0.0,
                        "status": "docked"
                    },
                    {
                        "slot": 5,
                        "nozzle_type": "hardened_steel",
                        "nozzle_diameter": 0.8,
                        "filament_id": "GFT01",
                        "filament_name": "TPU 95A HF",
                        "wear": 0.02,
                        "status": "docked"
                    },
                    {
                        "slot": 6,
                        "nozzle_type": "hardened_steel",
                        "nozzle_diameter": 0.4,
                        "filament_id": "GFS00",
                        "filament_name": "Support for PLA",
                        "wear": 0.08,
                        "status": "docked"
                    }
                ]
            },
            "lights_report": [
                { "node": "chamber_light", "mode": "on" },
                { "node": "chamber_light2", "mode": "flashing" },
                { "node": "work_light", "mode": "off" }
            ],
            "ams": {
                "ams": [
                    {
                        "id": "0",
                        "humidity": "3",
                        "temp": "24.5",
                        "tray": [
                            {
                                "id": "0",
                                "tray_type": "PLA",
                                "tray_color": "FF0000FF",
                                "remain": 85,
                                "nozzle_temp_min": "190",
                                "nozzle_temp_max": "230",
                                "bed_temp": "55",
                                "tag_uid": "AABBCCDD11223344"
                            },
                            {
                                "id": "1",
                                "tray_type": "PETG",
                                "tray_color": "00FF00FF",
                                "remain": 60,
                                "nozzle_temp_min": "230",
                                "nozzle_temp_max": "260",
                                "bed_temp": "70",
                                "tag_uid": "1122334455667788"
                            },
                            {
                                "id": "2",
                                "tray_type": "ABS",
                                "tray_color": "0000FFFF",
                                "remain": -1,
                                "nozzle_temp_min": "240",
                                "nozzle_temp_max": "270",
                                "bed_temp": "95",
                                "tag_uid": ""
                            },
                            {
                                "id": "3",
                                "tray_type": "",
                                "tray_color": "",
                                "remain": -1
                            }
                        ]
                    }
                ]
            },
            "vt_tray": {
                "id": "254",
                "tray_type": "PA6-CF",
                "tray_color": "111111FF",
                "remain": 40,
                "nozzle_temp_min": "270",
                "nozzle_temp_max": "300",
                "bed_temp": "100",
                "tag_uid": "EXT0000000000254"
            },
            "hms": [
                {
                    "attr": 50331648,
                    "code": 196609
                }
            ]
        },
        "unknown_top_level_key": true
    }"#
    .to_vec()
}

fn single_ams_telemetry(with_vt_tray: bool) -> PrinterTelemetry {
    PrinterTelemetry {
        gcode_state: GcodeState::Idle,
        ams_units: vec![AmsUnit {
            id: 0,
            humidity_level: Some(3),
            temp_c: Some(24.0),
            trays: (0..4)
                .map(|id| FilamentTray {
                    id,
                    material: Some("PLA".to_owned()),
                    color_rgba: Some("FFFFFFFF".to_owned()),
                    remain_percent: Some(80),
                    nozzle_temp_min_c: Some(190),
                    nozzle_temp_max_c: Some(230),
                    bed_temp_c: Some(55),
                    tag_uid: None,
                })
                .collect(),
        }],
        vt_tray: if with_vt_tray {
            Some(FilamentTray {
                id: EXTERNAL_SPOOL_TRAY_ID,
                material: Some("TPU".to_owned()),
                color_rgba: None,
                remain_percent: None,
                nozzle_temp_min_c: Some(220),
                nozzle_temp_max_c: Some(240),
                bed_temp_c: Some(45),
                tag_uid: None,
            })
        } else {
            None
        },
        ..PrinterTelemetry::default()
    }
}

#[test]
fn h2c_full_pushall_and_sparse_delta_preserve_untouched_state() -> Result<(), PrintError> {
    let full_bytes = h2c_full_pushall_fixture_bytes();

    let outcome = apply_report_patch(None, &full_bytes)?;
    let ReportOutcome::TelemetryUpdated(full) = outcome else {
        return Err(PrintError::ProtocolError(
            "expected TelemetryUpdated for full H2C pushall".to_owned(),
        ));
    };

    assert_eq!(full.gcode_state, GcodeState::Running);
    assert_eq!(full.print_percent, Some(42));
    assert_eq!(full.remaining_minutes, Some(73));
    assert_eq!(full.layer_num, Some(120));
    assert_eq!(full.total_layer_num, Some(280));
    assert_eq!(full.subtask_name.as_deref(), Some("bracket_v3.gcode.3mf"));
    assert_eq!(
        full.gcode_file.as_deref(),
        Some("/cache/bracket_v3.gcode.3mf")
    );
    assert_eq!(full.bed_temp_c, Some(60.2));
    assert_eq!(full.bed_target_temp_c, Some(60.0));
    assert_eq!(full.chamber_temp_c, Some(55.5));
    assert_eq!(full.chamber_target_temp_c, Some(60.0));
    assert_eq!(full.active_extruder, Some(0));
    assert_eq!(full.nozzles.len(), 2);
    assert_eq!(full.nozzles[0].index, 0);
    assert_eq!(full.nozzles[0].temp_c, 220.5);
    assert_eq!(full.nozzles[0].target_temp_c, 220.0);
    assert!(full.nozzles[0].is_active);
    assert_eq!(full.nozzles[1].index, 1);
    assert_eq!(full.nozzles[1].temp_c, 35.0);
    assert!(!full.nozzles[1].is_active);
    assert_eq!(full.speed_profile, Some(SpeedProfile::Standard));
    assert_eq!(full.cooling_fan_percent, Some(100));
    assert_eq!(full.wifi_signal_dbm, Some(-48));
    assert_eq!(full.sequence_id.as_deref(), Some("101"));

    let vortek = full.vortek.as_ref().ok_or_else(|| {
        PrintError::ProtocolError("expected vortek state in H2C telemetry".to_owned())
    })?;
    assert_eq!(vortek.slots.len(), 6);
    assert_eq!(vortek.slots[0].slot, 1);
    assert_eq!(vortek.slots[0].filament_id.as_deref(), Some("GFA00"));
    assert_eq!(
        vortek.slots[0].filament_name.as_deref(),
        Some("Bambu PLA Basic")
    );
    assert_eq!(vortek.slots[5].slot, 6);
    assert_eq!(vortek.holder_state, VortekHolderState::PickingHotend);
    assert_eq!(vortek.holder_position, VortekHolderPosition::PositionA);

    assert_eq!(full.lights.chamber_light, LightMode::On);
    assert_eq!(full.lights.chamber_light2, Some(LightMode::Flashing));
    assert_eq!(full.lights.work_light, Some(LightMode::Off));

    assert_eq!(full.ams_units.len(), 1);
    assert_eq!(full.ams_units[0].id, 0);
    assert_eq!(full.ams_units[0].humidity_level, Some(3));
    assert_eq!(full.ams_units[0].temp_c, Some(24.5));
    assert_eq!(full.ams_units[0].trays.len(), 4);
    assert_eq!(full.ams_units[0].trays[0].material.as_deref(), Some("PLA"));
    assert_eq!(full.ams_units[0].trays[0].remain_percent, Some(85));
    assert_eq!(full.ams_units[0].trays[2].remain_percent, None);
    assert_eq!(full.ams_units[0].trays[3].material, None);

    let vt = full
        .vt_tray
        .as_ref()
        .ok_or_else(|| PrintError::ProtocolError("expected vt_tray in H2C telemetry".to_owned()))?;
    assert_eq!(vt.id, EXTERNAL_SPOOL_TRAY_ID);
    assert_eq!(vt.material.as_deref(), Some("PA6-CF"));
    assert_eq!(vt.remain_percent, Some(40));

    assert_eq!(full.hms_alerts.len(), 1);
    assert_eq!(full.hms_alerts[0].severity, HmsSeverity::Common);

    let delta_bytes = serde_json::to_vec(&json!({
        "print": {
            "command": "push_status",
            "sequence_id": "102",
            "nozzle_temper": 225.25,
            "mc_percent": 47,
            "unknown_delta_key": "ignored"
        }
    }))
    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;

    let delta_outcome = apply_report_patch(Some(full.as_ref()), &delta_bytes)?;
    let ReportOutcome::TelemetryUpdated(merged) = delta_outcome else {
        return Err(PrintError::ProtocolError(
            "expected TelemetryUpdated for sparse delta".to_owned(),
        ));
    };

    assert_eq!(merged.print_percent, Some(47));
    assert_eq!(merged.nozzles[0].temp_c, 225.25);
    assert_eq!(merged.sequence_id.as_deref(), Some("102"));

    assert_eq!(merged.nozzles[1], full.nozzles[1]);
    assert_eq!(merged.vortek, full.vortek);
    assert_eq!(merged.ams_units, full.ams_units);
    assert_eq!(merged.vt_tray, full.vt_tray);
    assert_eq!(merged.total_layer_num, Some(280));
    assert_eq!(merged.layer_num, Some(120));
    assert_eq!(merged.lights, full.lights);
    assert_eq!(merged.bed_temp_c, Some(60.2));
    assert_eq!(merged.chamber_temp_c, Some(55.5));
    assert_eq!(merged.gcode_state, GcodeState::Running);

    let light_delta = serde_json::to_vec(&json!({
        "print": {
            "command": "push_status",
            "lights_report": [
                { "node": "work_light", "mode": "on" }
            ]
        }
    }))
    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
    let light_outcome = apply_report_patch(Some(merged.as_ref()), &light_delta)?;
    let ReportOutcome::TelemetryUpdated(after_light) = light_outcome else {
        return Err(PrintError::ProtocolError(
            "expected TelemetryUpdated for sparse lighting delta".to_owned(),
        ));
    };
    assert_eq!(after_light.lights.chamber_light, LightMode::On);
    assert_eq!(after_light.lights.chamber_light2, Some(LightMode::Flashing));
    assert_eq!(after_light.lights.work_light, Some(LightMode::On));

    Ok(())
}

#[test]
fn legacy_x1_p1_report_parses_without_vortek() -> Result<(), PrintError> {
    let payload = serde_json::to_vec(&json!({
        "print": {
            "command": "push_status",
            "sequence_id": "10",
            "gcode_state": "IDLE",
            "bed_temper": 26.0,
            "bed_target_temper": 0.0,
            "nozzle_temper": 28.5,
            "nozzle_target_temper": 0.0,
            "nozzle_type": "hardened_steel",
            "nozzle_diameter": "0.4",
            "lights_report": [
                { "node": "chamber_light", "mode": "off" }
            ],
            "hms": []
        }
    }))
    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;

    let outcome = apply_report_patch(None, &payload)?;
    let ReportOutcome::TelemetryUpdated(tel) = outcome else {
        return Err(PrintError::ProtocolError(
            "expected TelemetryUpdated for legacy X1/P1 payload".to_owned(),
        ));
    };

    assert_eq!(tel.gcode_state, GcodeState::Idle);
    assert!(tel.vortek.is_none());
    assert_eq!(tel.nozzles.len(), 1);
    assert_eq!(tel.nozzles[0].index, 0);
    assert_eq!(tel.nozzles[0].temp_c, 28.5);
    assert_eq!(tel.nozzles[0].nozzle_diameter_mm, 0.4);
    assert!(tel.nozzles[0].is_active);
    assert_eq!(tel.lights.chamber_light, LightMode::Off);
    assert_eq!(tel.lights.chamber_light2, None);
    assert_eq!(tel.lights.work_light, None);
    assert!(tel.hms_alerts.is_empty());

    Ok(())
}

#[test]
fn exact_command_wire_contracts_match_bambu_spec() -> Result<(), PrintError> {
    let telemetry = single_ams_telemetry(true);

    let pushall = build_command_json(&PrinterCommand::PushAll, 1, &PrinterModel::H2C, None)?;
    assert_eq!(
        pushall,
        json!({ "pushing": { "command": "pushall", "sequence_id": "1" } })
    );

    let h2c_mapping = AmsMapping::from_slot_refs(vec![AmsSlotRef {
        ams_id: 0,
        slot_id: 0,
    }])?;
    let project_req = ProjectFileRequest {
        file: "part.gcode.3mf".to_owned(),
        plate_index: 1,
        use_ams: true,
        ams_mapping: Some(h2c_mapping),
        bed_leveling: true,
        flow_calibration: false,
        vibration_calibration: true,
        layer_inspect: false,
        timelapse: false,
    };
    let project_h2c = build_command_json(
        &PrinterCommand::StartProjectFile(project_req),
        2,
        &PrinterModel::H2C,
        Some(&telemetry),
    )?;
    assert_eq!(
        project_h2c,
        json!({
            "print": {
                "sequence_id": "2",
                "command": "project_file",
                "url": "ftp:///cache/part.gcode.3mf",
                "param": "Metadata/plate_1.gcode",
                "subtask_name": "part.gcode.3mf",
                "use_ams": true,
                "ams_mapping": [0],
                "ams_mapping2": [{ "ams_id": 0, "slot_id": 0 }],
                "bed_leveling": true,
                "flow_cali": false,
                "vibration_cali": true,
                "layer_inspect": false,
                "timelapse": false,
                "bed_type": "auto"
            }
        })
    );

    let legacy_req = ProjectFileRequest {
        file: "benchy.gcode.3mf".to_owned(),
        plate_index: 2,
        use_ams: true,
        ams_mapping: Some(AmsMapping {
            ams_mapping: vec![1],
            ams_mapping2: Vec::new(),
        }),
        bed_leveling: true,
        flow_calibration: false,
        vibration_calibration: false,
        layer_inspect: false,
        timelapse: false,
    };
    let project_x1c = build_command_json(
        &PrinterCommand::StartProjectFile(legacy_req),
        20,
        &PrinterModel::X1C,
        Some(&telemetry),
    )?;
    assert!(project_x1c["print"].get("ams_mapping2").is_none());
    assert_eq!(project_x1c["print"]["ams_mapping"], json!([1]));
    assert_eq!(
        project_x1c["print"]["param"],
        json!("Metadata/plate_2.gcode")
    );

    assert_eq!(
        build_command_json(&PrinterCommand::Pause, 3, &PrinterModel::H2C, None)?,
        json!({ "print": { "command": "pause", "sequence_id": "3" } })
    );
    assert_eq!(
        build_command_json(&PrinterCommand::Resume, 4, &PrinterModel::H2C, None)?,
        json!({ "print": { "command": "resume", "sequence_id": "4" } })
    );
    assert_eq!(
        build_command_json(&PrinterCommand::Stop, 5, &PrinterModel::H2C, None)?,
        json!({ "print": { "command": "stop", "sequence_id": "5" } })
    );

    for (profile, expected_param) in [
        (SpeedProfile::Silent, "1"),
        (SpeedProfile::Standard, "2"),
        (SpeedProfile::Sport, "3"),
        (SpeedProfile::Ludicrous, "4"),
    ] {
        let speed = build_command_json(
            &PrinterCommand::SetSpeedProfile(profile),
            6,
            &PrinterModel::H2C,
            None,
        )?;
        assert_eq!(
            speed,
            json!({
                "print": {
                    "command": "print_speed",
                    "sequence_id": "6",
                    "param": expected_param
                }
            })
        );
    }

    for (node, mode, expected_mode) in [
        (LIGHT_NODE_CHAMBER, LightMode::On, "on"),
        (LIGHT_NODE_CHAMBER_2, LightMode::Off, "off"),
        (LIGHT_NODE_WORK, LightMode::Flashing, "flashing"),
    ] {
        let led = build_command_json(
            &PrinterCommand::SetLight {
                node: node.to_owned(),
                mode,
            },
            7,
            &PrinterModel::H2C,
            None,
        )?;
        assert_eq!(
            led,
            json!({
                "system": {
                    "sequence_id": "7",
                    "command": "ledctrl",
                    "led_node": node,
                    "led_mode": expected_mode,
                    "led_on_time": 500,
                    "led_off_time": 500,
                    "loop_times": 1,
                    "interval_time": 1000
                }
            })
        );
    }

    let gcode = build_command_json(
        &PrinterCommand::SendGcodeLine {
            gcode: "G28".to_owned(),
            allow_while_running: false,
        },
        8,
        &PrinterModel::H2C,
        Some(&telemetry),
    )?;
    assert_eq!(
        gcode,
        json!({ "print": { "command": "gcode_line", "sequence_id": "8", "param": "G28\n" } })
    );

    Ok(())
}

#[test]
fn preflight_guards_reject_out_of_range_ams_and_unsafe_gcode() -> Result<(), PrintError> {
    let one_ams_no_vt = single_ams_telemetry(false);

    let bad_legacy_req = ProjectFileRequest {
        file: "part.gcode.3mf".to_owned(),
        plate_index: 1,
        use_ams: true,
        ams_mapping: Some(AmsMapping {
            ams_mapping: vec![4],
            ams_mapping2: Vec::new(),
        }),
        bed_leveling: true,
        flow_calibration: false,
        vibration_calibration: false,
        layer_inspect: false,
        timelapse: false,
    };
    let err = build_command_json(
        &PrinterCommand::StartProjectFile(bad_legacy_req),
        1,
        &PrinterModel::H2C,
        Some(&one_ams_no_vt),
    );
    assert!(matches!(err, Err(PrintError::InvalidAmsMapping(_))));

    let missing_vt_req = ProjectFileRequest {
        file: "part.gcode.3mf".to_owned(),
        plate_index: 1,
        use_ams: false,
        ams_mapping: Some(AmsMapping::from_slot_refs(vec![
            AmsSlotRef::external_spool(),
        ])?),
        bed_leveling: false,
        flow_calibration: false,
        vibration_calibration: false,
        layer_inspect: false,
        timelapse: false,
    };
    let err_vt = build_command_json(
        &PrinterCommand::StartProjectFile(missing_vt_req),
        2,
        &PrinterModel::H2C,
        Some(&one_ams_no_vt),
    );
    assert!(matches!(err_vt, Err(PrintError::InvalidAmsMapping(_))));

    let nul_err = build_command_json(
        &PrinterCommand::SendGcodeLine {
            gcode: "G28\0M104 S200".to_owned(),
            allow_while_running: true,
        },
        3,
        &PrinterModel::H2C,
        None,
    );
    assert!(matches!(nul_err, Err(PrintError::ProtocolError(_))));

    let empty_err = build_command_json(
        &PrinterCommand::SendGcodeLine {
            gcode: "   \n ".to_owned(),
            allow_while_running: true,
        },
        4,
        &PrinterModel::H2C,
        None,
    );
    assert!(matches!(empty_err, Err(PrintError::ProtocolError(_))));

    let running_telemetry = PrinterTelemetry {
        gcode_state: GcodeState::Running,
        ..PrinterTelemetry::default()
    };
    let blocked_running = build_command_json(
        &PrinterCommand::SendGcodeLine {
            gcode: "G28".to_owned(),
            allow_while_running: false,
        },
        5,
        &PrinterModel::H2C,
        Some(&running_telemetry),
    );
    assert!(matches!(blocked_running, Err(PrintError::ProtocolError(_))));

    let allowed_running = build_command_json(
        &PrinterCommand::SendGcodeLine {
            gcode: "M105\n".to_owned(),
            allow_while_running: true,
        },
        6,
        &PrinterModel::H2C,
        Some(&running_telemetry),
    )?;
    assert_eq!(allowed_running["print"]["param"], json!("M105\n"));

    Ok(())
}

#[test]
fn acs_and_developer_mode_rejections_return_developer_mode_required() -> Result<(), PrintError> {
    let acs_text_report = serde_json::to_vec(&json!({
        "print": {
            "command": "pause",
            "sequence_id": "3",
            "result": "failed",
            "reason": "command verification failed"
        }
    }))
    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;

    let err_text = apply_report_patch(None, &acs_text_report);
    let Err(PrintError::DeveloperModeRequired(msg)) = err_text else {
        return Err(PrintError::ProtocolError(
            "expected DeveloperModeRequired for command verification failed".to_owned(),
        ));
    };
    assert!(msg.contains("Developer Mode"));
    assert!(msg.contains("LAN Only Mode"));

    let hms_report = serde_json::to_vec(&json!({
        "print": {
            "command": "push_status",
            "hms": [
                {
                    "attr": HMS_ACS_COMMAND_VERIFICATION_ATTR,
                    "code": HMS_ACS_COMMAND_VERIFICATION_CODE
                }
            ]
        }
    }))
    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;

    assert_eq!(
        format_hms_code(
            HMS_ACS_COMMAND_VERIFICATION_ATTR,
            HMS_ACS_COMMAND_VERIFICATION_CODE
        ),
        "0500-0500-0001-0007"
    );
    let err_hms = apply_report_patch(None, &hms_report);
    assert!(matches!(err_hms, Err(PrintError::DeveloperModeRequired(_))));

    Ok(())
}

#[test]
fn topic_helpers_and_sha256_pin_utilities_validate_boundaries() -> Result<(), PrintError> {
    assert_eq!(
        report_topic("01P00A000000001")?,
        "device/01P00A000000001/report"
    );
    assert_eq!(
        request_topic("01P00A000000001")?,
        "device/01P00A000000001/request"
    );
    assert!(matches!(
        report_topic("../evil"),
        Err(PrintError::ConfigError(_))
    ));

    let digest_hex = sha256_hex(b"owo-print-bambu-test-cert");
    assert_eq!(digest_hex.len(), 64);
    let parsed_lower = parse_sha256_hex(&digest_hex)?;
    let parsed_upper = parse_sha256_hex(&digest_hex.to_ascii_uppercase())?;
    assert!(constant_time_eq_32(&parsed_lower, &parsed_upper));

    let mut flipped = parsed_lower;
    flipped[31] ^= 0x01;
    assert!(!constant_time_eq_32(&parsed_lower, &flipped));

    assert!(matches!(
        parse_sha256_hex("deadbeef"),
        Err(PrintError::ConfigError(_))
    ));
    assert!(matches!(
        parse_sha256_hex(&"z".repeat(64)),
        Err(PrintError::ConfigError(_))
    ));

    Ok(())
}

#[test]
fn h2c_device_nested_packed_temps_and_all_vortek_holder_variants_parse() -> Result<(), PrintError> {
    let packed_nozzle_temp: u64 = (230 << 16) | 215;
    let packed_chamber_temp: u64 = (60 << 16) | 52;
    let payload = serde_json::to_vec(&json!({
        "print": {
            "command": "push_status",
            "device": {
                "ctc": { "info": { "temp": packed_chamber_temp } },
                "extruder": {
                    "active_extruder": 1,
                    "info": [
                        { "id": 0, "temp": 30.0, "target_temp": 0.0 },
                        { "id": 1, "temp": packed_nozzle_temp }
                    ]
                },
                "nozzle": {
                    "info": [
                        { "id": 1, "type": "HS01-0.4", "diameter": "0.4" }
                    ]
                },
                "vortek": {
                    "holder_state": "Locking hotend",
                    "holder_position": "Position B",
                    "slots": [
                        { "slot": 1, "nozzle_type": "hardened_steel", "nozzle_diameter": 0.4, "status": "mounted" },
                        { "slot": 0, "nozzle_type": "invalid_low", "nozzle_diameter": 0.4, "status": "ignored" },
                        { "slot": 7, "nozzle_type": "invalid_high", "nozzle_diameter": 0.4, "status": "ignored" }
                    ]
                }
            }
        }
    }))
    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;

    let ReportOutcome::TelemetryUpdated(tel) = apply_report_patch(None, &payload)? else {
        return Err(PrintError::ProtocolError(
            "expected TelemetryUpdated".to_owned(),
        ));
    };

    assert_eq!(tel.chamber_temp_c, Some(52.0));
    assert_eq!(tel.chamber_target_temp_c, Some(60.0));
    assert_eq!(tel.active_extruder, Some(1));
    assert_eq!(tel.nozzles.len(), 2);
    assert!(!tel.nozzles[0].is_active);
    assert!(tel.nozzles[1].is_active);
    assert_eq!(tel.nozzles[1].temp_c, 215.0);
    assert_eq!(tel.nozzles[1].target_temp_c, 230.0);
    assert_eq!(tel.nozzles[1].nozzle_type, "HS01-0.4");
    assert_eq!(tel.nozzles[1].nozzle_diameter_mm, 0.4);

    let vortek = tel
        .vortek
        .as_ref()
        .ok_or_else(|| PrintError::ProtocolError("expected vortek state".to_owned()))?;
    assert_eq!(vortek.slots.len(), 1);
    assert_eq!(vortek.slots[0].slot, 1);
    assert_eq!(vortek.holder_state, VortekHolderState::LockingHotend);
    assert_eq!(vortek.holder_position, VortekHolderPosition::PositionB);

    for (raw_state, expected_state) in [
        ("Idle", VortekHolderState::Idle),
        ("Centering hotend", VortekHolderState::CenteringHotend),
        ("Unlocking hotend", VortekHolderState::UnlockingHotend),
        ("Lifting rack", VortekHolderState::LiftingRack),
        ("Picking hotend", VortekHolderState::PickingHotend),
        ("Locking hotend", VortekHolderState::LockingHotend),
    ] {
        let delta = serde_json::to_vec(&json!({
            "print": {
                "vortek": { "holder_state": raw_state }
            }
        }))
        .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
        let ReportOutcome::TelemetryUpdated(next) = apply_report_patch(Some(tel.as_ref()), &delta)?
        else {
            return Err(PrintError::ProtocolError(
                "expected TelemetryUpdated".to_owned(),
            ));
        };
        assert_eq!(
            next.vortek.as_ref().map(|v| &v.holder_state),
            Some(&expected_state)
        );
    }

    Ok(())
}

#[test]
fn separator_only_vortek_labels_are_kept_not_emptied() -> Result<(), PrintError> {
    for raw in ["-", "_", " - ", "__"] {
        let payload = serde_json::to_vec(&json!({
            "print": {
                "vortek": { "holder_state": raw, "holder_position": raw }
            }
        }))
        .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
        let ReportOutcome::TelemetryUpdated(tel) = apply_report_patch(None, &payload)? else {
            return Err(PrintError::ProtocolError(
                "expected TelemetryUpdated".to_owned(),
            ));
        };
        let vortek = tel
            .vortek
            .ok_or_else(|| PrintError::ProtocolError("expected vortek state".to_owned()))?;
        let kept = raw.trim().to_owned();
        assert!(
            matches!(&vortek.holder_state, VortekHolderState::Unknown(l) if l.as_str() == kept)
        );
        assert!(
            matches!(&vortek.holder_position, VortekHolderPosition::Unknown(l) if l.as_str() == kept)
        );
    }
    Ok(())
}

#[test]
fn trailing_separator_vortek_labels_resolve_to_known_variants() -> Result<(), PrintError> {
    for (raw_state, raw_pos, state, pos) in [
        (
            "Picking hotend-",
            "Position A_",
            Some(VortekHolderState::PickingHotend),
            Some(VortekHolderPosition::PositionA),
        ),
        (
            "-Lifting  rack_ ",
            " position-b - ",
            Some(VortekHolderState::LiftingRack),
            Some(VortekHolderPosition::PositionB),
        ),
        (
            "Calibrating rack-",
            "Park left_",
            VortekHolderState::parse("calibrating_rack"),
            VortekHolderPosition::parse("park_left"),
        ),
    ] {
        let payload = serde_json::to_vec(&json!({
            "print": {
                "vortek": { "holder_state": raw_state, "holder_position": raw_pos }
            }
        }))
        .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
        let ReportOutcome::TelemetryUpdated(tel) = apply_report_patch(None, &payload)? else {
            return Err(PrintError::ProtocolError(
                "expected TelemetryUpdated".to_owned(),
            ));
        };
        let vortek = tel
            .vortek
            .ok_or_else(|| PrintError::ProtocolError("expected vortek state".to_owned()))?;
        assert_eq!(Some(vortek.holder_state), state, "{raw_state:?}");
        assert_eq!(Some(vortek.holder_position), pos, "{raw_pos:?}");
    }
    Ok(())
}

#[test]
fn temp_commands_path_traversal_and_oversized_reports_are_handled_safely() -> Result<(), PrintError>
{
    assert_eq!(
        build_command_json(
            &PrinterCommand::SetBedTemp { target_c: 65 },
            9,
            &PrinterModel::H2C,
            None
        )?,
        json!({ "print": { "command": "gcode_line", "sequence_id": "9", "param": "M140 S65\n" } })
    );
    assert_eq!(
        build_command_json(
            &PrinterCommand::SetNozzleTemp {
                extruder_index: 1,
                target_c: 245,
            },
            10,
            &PrinterModel::H2C,
            None
        )?,
        json!({ "print": { "command": "gcode_line", "sequence_id": "10", "param": "M104 T1 S245\n" } })
    );
    assert_eq!(
        build_command_json(
            &PrinterCommand::SetChamberTemp { target_c: 60 },
            11,
            &PrinterModel::H2C,
            None
        )?,
        json!({ "print": { "command": "gcode_line", "sequence_id": "11", "param": "M141 S60\n" } })
    );

    let traversal_req = ProjectFileRequest {
        file: "../escape.gcode.3mf".to_owned(),
        plate_index: 1,
        use_ams: false,
        ams_mapping: None,
        bed_leveling: false,
        flow_calibration: false,
        vibration_calibration: false,
        layer_inspect: false,
        timelapse: false,
    };
    assert!(matches!(
        build_command_json(
            &PrinterCommand::StartProjectFile(traversal_req),
            12,
            &PrinterModel::H2C,
            None
        ),
        Err(PrintError::ProtocolError(_))
    ));

    let bad_light = build_command_json(
        &PrinterCommand::SetLight {
            node: "unknown_led".to_owned(),
            mode: LightMode::On,
        },
        13,
        &PrinterModel::H2C,
        None,
    );
    assert!(matches!(bad_light, Err(PrintError::ProtocolError(_))));

    let oversized = vec![b' '; owo_print_bambu::MAX_REPORT_PAYLOAD_BYTES + 1];
    assert!(matches!(
        apply_report_patch(None, &oversized),
        Err(PrintError::ProtocolError(_))
    ));

    for bad_path in [
        "ftp://evil.example/part.gcode.3mf",
        "file://host/part.gcode.3mf",
        "//evil.example/part.gcode.3mf",
        "dir\\part.gcode.3mf",
        " part.gcode.3mf",
        "part.gcode.3mf ",
        "ftp:////cache/part.gcode.3mf",
    ] {
        let req = ProjectFileRequest {
            file: bad_path.to_owned(),
            plate_index: 1,
            use_ams: false,
            ams_mapping: None,
            bed_leveling: false,
            flow_calibration: false,
            vibration_calibration: false,
            layer_inspect: false,
            timelapse: false,
        };
        assert!(
            matches!(
                build_command_json(
                    &PrinterCommand::StartProjectFile(req),
                    14,
                    &PrinterModel::H2C,
                    None
                ),
                Err(PrintError::ProtocolError(_))
            ),
            "expected ProtocolError for bad project_file path: {bad_path}"
        );
    }

    assert!(matches!(
        build_command_json(
            &PrinterCommand::SendGcodeLine {
                gcode: "G28".to_owned(),
                allow_while_running: false,
            },
            15,
            &PrinterModel::H2C,
            None,
        ),
        Err(PrintError::ProtocolError(_))
    ));
    let prepare_telemetry = PrinterTelemetry {
        gcode_state: GcodeState::Prepare,
        ..PrinterTelemetry::default()
    };
    assert!(matches!(
        build_command_json(
            &PrinterCommand::SendGcodeLine {
                gcode: "G28".to_owned(),
                allow_while_running: false,
            },
            16,
            &PrinterModel::H2C,
            Some(&prepare_telemetry),
        ),
        Err(PrintError::ProtocolError(_))
    ));

    let bad_v2 = AmsMapping::from_v2_only(vec![AmsSlotRef {
        ams_id: EXTERNAL_SPOOL_TRAY_ID,
        slot_id: 0,
    }]);
    assert!(matches!(
        owo_print_bambu::validate_ams_mapping_preflight(&bad_v2, None),
        Err(PrintError::InvalidAmsMapping(_))
    ));

    Ok(())
}

#[test]
fn review_regression_command_ack_packed_zero_target_is_active_and_f32_overflow()
-> Result<(), PrintError> {
    let ack_bytes = serde_json::to_vec(&json!({
        "print": {
            "command": "project_file",
            "sequence_id": "42",
            "result": "failed",
            "subtask_name": "rejected_job.gcode.3mf",
            "msg": "sd card missing"
        }
    }))
    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
    let ack_outcome = apply_report_patch(None, &ack_bytes)?;
    assert_eq!(
        ack_outcome,
        ReportOutcome::CommandAck {
            command: Some("project_file".to_owned()),
            sequence_id: Some("42".to_owned()),
            result: "failed".to_owned(),
            reason: Some("sd card missing".to_owned()),
        }
    );

    let active_bytes = serde_json::to_vec(&json!({
        "print": {
            "command": "push_status",
            "nozzles": [
                { "index": 0, "temp_c": 30.0, "is_active": false },
                { "index": 1, "temp_c": 210.0, "is_active": true }
            ]
        }
    }))
    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
    let ReportOutcome::TelemetryUpdated(active_tel) = apply_report_patch(None, &active_bytes)?
    else {
        return Err(PrintError::ProtocolError(
            "expected TelemetryUpdated".to_owned(),
        ));
    };
    assert_eq!(active_tel.active_extruder, Some(1));
    assert!(!active_tel.nozzles[0].is_active);
    assert!(active_tel.nozzles[1].is_active);

    let heated_bytes = serde_json::to_vec(&json!({
        "print": {
            "command": "push_status",
            "device": {
                "ctc": { "info": { "temp": (60u64 << 16) | 52 } },
                "extruder": { "info": [{ "id": 0, "temp": (230u64 << 16) | 215 }] }
            }
        }
    }))
    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
    let ReportOutcome::TelemetryUpdated(heated) = apply_report_patch(None, &heated_bytes)? else {
        return Err(PrintError::ProtocolError(
            "expected TelemetryUpdated".to_owned(),
        ));
    };
    assert_eq!(heated.nozzles[0].target_temp_c, 230.0);
    assert_eq!(heated.chamber_target_temp_c, Some(60.0));

    let cooled_bytes = serde_json::to_vec(&json!({
        "print": {
            "command": "push_status",
            "device": {
                "ctc": { "info": { "temp": 45 } },
                "extruder": { "info": [{ "id": 0, "temp": 180 }] }
            }
        }
    }))
    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
    let ReportOutcome::TelemetryUpdated(cooled) =
        apply_report_patch(Some(heated.as_ref()), &cooled_bytes)?
    else {
        return Err(PrintError::ProtocolError(
            "expected TelemetryUpdated".to_owned(),
        ));
    };
    assert_eq!(cooled.nozzles[0].temp_c, 180.0);
    assert_eq!(cooled.nozzles[0].target_temp_c, 0.0);
    assert_eq!(cooled.chamber_temp_c, Some(45.0));
    assert_eq!(cooled.chamber_target_temp_c, Some(0.0));

    let inf_bytes = serde_json::to_vec(&json!({
        "print": {
            "command": "push_status",
            "bed_temper": 1e300
        }
    }))
    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
    let ReportOutcome::TelemetryUpdated(inf_tel) = apply_report_patch(None, &inf_bytes)? else {
        return Err(PrintError::ProtocolError(
            "expected TelemetryUpdated".to_owned(),
        ));
    };
    assert_eq!(inf_tel.bed_temp_c, None);

    let tofu = owo_print_bambu::PinnedLanCertVerifier::tofu();
    let cert_der = rustls::pki_types::CertificateDer::from(vec![0x30, 0x82, 0x01, 0x0a]);
    let server_name = rustls::pki_types::ServerName::try_from("192.168.1.50")
        .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
    let verified = rustls::client::danger::ServerCertVerifier::verify_server_cert(
        &tofu,
        &cert_der,
        &[],
        &server_name,
        &[],
        rustls::pki_types::UnixTime::now(),
    );
    assert!(verified.is_ok());
    assert_eq!(tofu.captured_fingerprint_hex(), None);

    Ok(())
}

#[test]
fn runout_and_spaghetti_parsed_from_direct_fields_and_hms_and_cleared_on_empty_hms()
-> Result<(), PrintError> {
    let direct_bytes = serde_json::to_vec(&json!({
        "print": {
            "command": "push_status",
            "gcode_state": "PAUSE",
            "filament_runout": true,
            "spaghetti_detected": true
        }
    }))
    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
    let ReportOutcome::TelemetryUpdated(direct) = apply_report_patch(None, &direct_bytes)? else {
        return Err(PrintError::ProtocolError(
            "expected TelemetryUpdated".to_owned(),
        ));
    };
    assert!(direct.filament_runout);
    assert!(direct.spaghetti_detected);

    // A subsequent sparse delta with `hms: []` must not clobber direct flags.
    let empty_hms_after_direct = serde_json::to_vec(&json!({
        "print": {
            "command": "push_status",
            "hms": []
        }
    }))
    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
    let ReportOutcome::TelemetryUpdated(still_direct) =
        apply_report_patch(Some(direct.as_ref()), &empty_hms_after_direct)?
    else {
        return Err(PrintError::ProtocolError(
            "expected TelemetryUpdated".to_owned(),
        ));
    };
    assert!(still_direct.filament_runout);
    assert!(still_direct.spaghetti_detected);

    // Explicit false clears direct flags.
    let cleared_direct = serde_json::to_vec(&json!({
        "print": {
            "command": "push_status",
            "filament_runout": false,
            "spaghetti_detected": false
        }
    }))
    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
    let ReportOutcome::TelemetryUpdated(after_clear) =
        apply_report_patch(Some(direct.as_ref()), &cleared_direct)?
    else {
        return Err(PrintError::ProtocolError(
            "expected TelemetryUpdated".to_owned(),
        ));
    };
    assert!(!after_clear.filament_runout);
    assert!(!after_clear.spaghetti_detected);

    // Bambu HMS codes trigger runout (0700-8006) and spaghetti (0C00-0300) without direct flags.
    let hms_bytes = serde_json::to_vec(&json!({
        "print": {
            "command": "push_status",
            "hms": [
                { "attr": 0x0700_8006u64, "code": 0x0002_0001u64, "msg": "AMS filament ran out" },
                { "attr": 0x0C00_0300u64, "code": 0x0003_0008u64, "msg": "AI spaghetti defect detected" }
            ]
        }
    }))
    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
    let ReportOutcome::TelemetryUpdated(from_hms) =
        apply_report_patch(Some(after_clear.as_ref()), &hms_bytes)?
    else {
        return Err(PrintError::ProtocolError(
            "expected TelemetryUpdated".to_owned(),
        ));
    };
    assert!(from_hms.filament_runout);
    assert!(from_hms.spaghetti_detected);

    // Empty `hms: []` clears HMS-derived flags.
    let empty_hms = serde_json::to_vec(&json!({
        "print": {
            "command": "push_status",
            "hms": []
        }
    }))
    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
    let ReportOutcome::TelemetryUpdated(cleared_hms) =
        apply_report_patch(Some(from_hms.as_ref()), &empty_hms)?
    else {
        return Err(PrintError::ProtocolError(
            "expected TelemetryUpdated".to_owned(),
        ));
    };
    assert!(!cleared_hms.filament_runout);
    assert!(!cleared_hms.spaghetti_detected);

    Ok(())
}
