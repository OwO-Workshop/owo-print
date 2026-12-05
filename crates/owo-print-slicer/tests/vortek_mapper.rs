// SPDX-License-Identifier: Apache-2.0

//! TDD tests for the pure H2C Vortek / H2D / single-nozzle filament slot planner.

use owo_print_core::{
    AmsUnit, FilamentTray, NozzleState, PrinterModel, PrinterTelemetry, VortekRackState, VortekSlot,
};
use owo_print_slicer::{
    FeedSide, FilamentUsage, FlowClass, FlowMode, HotendSlot, LoadedTray, NozzleMaterial,
    PlateFilament, PrinterToolheadTopology, ProjectSettingsSummary, SlicedPlateManifest,
    SlotMapError, SlotMappingPlan, SlotOverride, TraySource, loaded_trays, plan_filament_slots,
    plate_filaments, topology_from_telemetry,
};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn hotend(index: u8, flow: FlowClass, material: NozzleMaterial) -> HotendSlot {
    HotendSlot {
        index,
        diameter_mm: 0.4,
        flow,
        material,
        max_temp_c: 350,
    }
}

/// H2C: hardened standard left nozzle plus a six-dock rack alternating flow class (odd = high flow).
fn h2c() -> Result<PrinterToolheadTopology, SlotMapError> {
    let rack = (1..=6)
        .map(|i| {
            let flow = if i % 2 == 1 {
                FlowClass::HighFlow
            } else {
                FlowClass::Standard
            };
            hotend(i, flow, NozzleMaterial::HardenedSteel)
        })
        .collect();
    PrinterToolheadTopology::h2c(
        hotend(0, FlowClass::Standard, NozzleMaterial::HardenedSteel),
        rack,
    )
}

fn filament(slot: u32, material: &str, used_g: f64) -> PlateFilament {
    PlateFilament {
        slot,
        material: material.to_owned(),
        color: None,
        used_g,
        nozzle_temp_c: 220,
        nozzle_diameter_mm: 0.4,
        flow: FlowClass::Standard,
        extruder: None,
    }
}

/// A filament the slicer put on the right extruder (H2C rack).
fn rack(slot: u32, material: &str, used_g: f64) -> PlateFilament {
    on(1, filament(slot, material, used_g))
}

/// `f` as the slicer put it on `extruder`.
fn on(extruder: u8, mut f: PlateFilament) -> PlateFilament {
    f.extruder = Some(extruder);
    f
}

fn ams(ams_id: u8, slot_id: u8, material: &str) -> LoadedTray {
    LoadedTray {
        source: TraySource::Ams { ams_id, slot_id },
        material: material.to_owned(),
        color: None,
        feed: FeedSide::Both,
    }
}

fn external(material: &str) -> LoadedTray {
    LoadedTray {
        source: TraySource::External,
        material: material.to_owned(),
        color: None,
        feed: FeedSide::Both,
    }
}

fn hotend_of(plan: &SlotMappingPlan, slot: u32) -> Option<u8> {
    plan.assignments
        .iter()
        .find(|a| a.filament_slot == slot)
        .map(|a| a.hotend_index)
}

#[test]
fn h2c_spreads_seven_filaments_over_seven_hotends_with_heaviest_on_left() -> TestResult {
    let topology = h2c()?;
    let filaments: Vec<_> = (1..=7)
        .map(|s| on(u8::from(s != 7), filament(s, "PLA", f64::from(s) * 10.0)))
        .collect();
    let trays: Vec<_> = (0..7).map(|i| ams(i / 4, i % 4, "PLA")).collect();

    let plan = plan_filament_slots(&topology, &trays, &filaments, &[])?;

    let mut hotends: Vec<u8> = plan.assignments.iter().map(|a| a.hotend_index).collect();
    assert_eq!(hotend_of(&plan, 7), Some(0), "heaviest filament on left");
    hotends.sort_unstable();
    hotends.dedup();
    assert_eq!(hotends, vec![0, 1, 2, 3, 4, 5, 6]);
    assert_eq!(plan.mapping.ams_mapping.len(), 7);
    assert!(plan.use_ams);
    let slots: Vec<u32> = plan.assignments.iter().map(|a| a.filament_slot).collect();
    assert_eq!(
        slots,
        vec![1, 2, 3, 4, 5, 6, 7],
        "assignments sorted by slot"
    );
    Ok(())
}

#[test]
fn h2c_topology_rejects_bad_rack_and_temperature_cap() {
    let left = hotend(0, FlowClass::Standard, NozzleMaterial::HardenedSteel);
    let dup = vec![
        hotend(1, FlowClass::Standard, NozzleMaterial::HardenedSteel),
        hotend(1, FlowClass::Standard, NozzleMaterial::HardenedSteel),
    ];
    assert!(PrinterToolheadTopology::h2c(left.clone(), dup).is_err());
    let out_of_range = vec![hotend(
        7,
        FlowClass::Standard,
        NozzleMaterial::HardenedSteel,
    )];
    assert!(PrinterToolheadTopology::h2c(left.clone(), out_of_range).is_err());
    let bad_left = hotend(3, FlowClass::Standard, NozzleMaterial::HardenedSteel);
    assert!(PrinterToolheadTopology::h2c(bad_left, Vec::new()).is_err());
    let mut too_hot = hotend(1, FlowClass::Standard, NozzleMaterial::HardenedSteel);
    too_hot.max_temp_c = 360;
    assert!(PrinterToolheadTopology::h2c(left, vec![too_hot]).is_err());
}

#[test]
fn mixed_plate_nozzle_diameters_are_rejected() -> TestResult {
    let mut wide = rack(2, "PLA", 5.0);
    wide.nozzle_diameter_mm = 0.6;
    let result = plan_filament_slots(
        &h2c()?,
        &[ams(0, 0, "PLA"), ams(0, 1, "PLA")],
        &[rack(1, "PLA", 10.0), wide],
        &[],
    );
    assert!(matches!(
        result,
        Err(SlotMapError::MixedNozzleDiameter { .. })
    ));
    Ok(())
}

#[test]
fn nozzle_override_to_wrong_diameter_hotend_is_rejected() -> TestResult {
    let mut wide = hotend(1, FlowClass::Standard, NozzleMaterial::HardenedSteel);
    wide.diameter_mm = 0.6;
    let topology = PrinterToolheadTopology::h2c(
        hotend(0, FlowClass::Standard, NozzleMaterial::HardenedSteel),
        vec![wide],
    )?;
    let result = plan_filament_slots(
        &topology,
        &[ams(0, 0, "PLA")],
        &[rack(1, "PLA", 10.0)],
        &["1=nozzle:1".parse::<SlotOverride>()?],
    );
    assert!(matches!(
        result,
        Err(SlotMapError::MixedNozzleDiameter { .. })
    ));
    Ok(())
}

#[test]
fn flow_mode_is_hybrid_only_when_flow_classes_mix() -> TestResult {
    let mut fast = rack(2, "PLA", 5.0);
    fast.flow = FlowClass::HighFlow;
    let trays = [ams(0, 0, "PLA"), ams(0, 1, "PLA")];

    let left = on(0, filament(1, "PLA", 10.0));
    let hybrid = plan_filament_slots(&h2c()?, &trays, &[left.clone(), fast], &[])?;
    assert_eq!(hybrid.flow_mode, FlowMode::Hybrid);
    assert_eq!(hotend_of(&hybrid, 1), Some(0));
    assert_eq!(
        hotend_of(&hybrid, 2),
        Some(1),
        "high-flow filament on a high-flow dock"
    );

    let standard = plan_filament_slots(&h2c()?, &trays[..1], &[left], &[])?;
    assert_eq!(standard.flow_mode, FlowMode::Standard);
    Ok(())
}

#[test]
fn abrasive_filament_requires_hardened_nozzle() -> TestResult {
    let stainless = PrinterToolheadTopology::single(hotend(
        0,
        FlowClass::Standard,
        NozzleMaterial::StainlessSteel,
    ))?;
    let hardened = PrinterToolheadTopology::single(hotend(
        0,
        FlowClass::Standard,
        NozzleMaterial::HardenedSteel,
    ))?;
    for material in ["PA-CF", "pla-cf", "PETG-GF", "Nylon-CF"] {
        let result = plan_filament_slots(
            &stainless,
            &[ams(0, 0, material)],
            &[filament(1, material, 10.0)],
            &[],
        );
        assert!(
            matches!(
                result,
                Err(SlotMapError::AbrasiveRequiresHardenedNozzle { .. })
            ),
            "{material} on stainless must fail"
        );
        plan_filament_slots(
            &hardened,
            &[ams(0, 0, material)],
            &[filament(1, material, 10.0)],
            &[],
        )?;
    }
    Ok(())
}

#[test]
fn nozzle_temperature_above_hotend_limit_is_rejected() -> TestResult {
    let mut capped = hotend(0, FlowClass::Standard, NozzleMaterial::HardenedSteel);
    capped.max_temp_c = 300;
    let topology = PrinterToolheadTopology::single(capped)?;
    let mut hot = filament(1, "PC", 10.0);
    hot.nozzle_temp_c = 320;
    let result = plan_filament_slots(&topology, &[ams(0, 0, "PC")], &[hot.clone()], &[]);
    assert!(matches!(
        result,
        Err(SlotMapError::TemperatureExceedsHotendLimit { .. })
    ));
    hot.nozzle_temp_c = 300;
    plan_filament_slots(&topology, &[ams(0, 0, "PC")], &[hot], &[])?;
    Ok(())
}

#[test]
fn the_slicer_extruder_pins_the_side_and_overrides_cannot_cross_it() -> TestResult {
    let plan = plan_filament_slots(&h2c()?, &[ams(0, 0, "PLA")], &[rack(1, "PLA", 50.0)], &[])?;
    assert_ne!(
        hotend_of(&plan, 1),
        Some(0),
        "heaviest stays on the rack it was sliced for"
    );

    let forced = plan_filament_slots(
        &h2c()?,
        &[ams(0, 0, "PLA")],
        &[rack(1, "PLA", 50.0)],
        &["1=nozzle:0".parse()?],
    );
    assert!(matches!(forced, Err(SlotMapError::InvalidOverride { .. })));

    let mut right_only = ams(0, 0, "PLA");
    right_only.feed = FeedSide::Right;
    let left = plan_filament_slots(
        &h2c()?,
        &[right_only],
        &[on(0, filament(1, "PLA", 50.0))],
        &[],
    );
    assert!(matches!(left, Err(SlotMapError::FeedUnavailable { .. })));

    let unknown = plan_filament_slots(
        &h2c()?,
        &[ams(0, 0, "PLA")],
        &[filament(1, "PLA", 5.0)],
        &[],
    );
    assert!(matches!(
        unknown,
        Err(SlotMapError::InvalidPlateFilament { .. })
    ));
    Ok(())
}

#[test]
fn abrasive_sliced_onto_a_stainless_left_nozzle_is_refused_despite_hardened_docks() -> TestResult {
    let topology = PrinterToolheadTopology::h2c(
        hotend(0, FlowClass::Standard, NozzleMaterial::StainlessSteel),
        vec![hotend(
            1,
            FlowClass::Standard,
            NozzleMaterial::HardenedSteel,
        )],
    )?;
    let trays = [ams(0, 0, "PA-CF")];
    let as_sliced =
        plan_filament_slots(&topology, &trays, &[on(0, filament(1, "PA-CF", 9.0))], &[]);
    assert!(matches!(
        as_sliced,
        Err(SlotMapError::AbrasiveRequiresHardenedNozzle {
            hotend_index: 0,
            ..
        })
    ));
    let on_rack = plan_filament_slots(&topology, &trays, &[rack(1, "PA-CF", 9.0)], &[])?;
    assert_eq!(hotend_of(&on_rack, 1), Some(1));
    Ok(())
}

#[test]
fn tray_overrides_are_reserved_material_checked_and_exclusive() -> TestResult {
    let trays = [ams(0, 0, "PLA"), ams(0, 1, "PLA"), ams(0, 2, "PETG")];
    let plates = [rack(1, "PLA", 50.0), rack(2, "PLA", 10.0)];
    let plan = plan_filament_slots(&h2c()?, &trays, &plates, &["2=ams0:0".parse()?])?;
    assert_eq!(
        plan.mapping.ams_mapping,
        vec![1, 0],
        "heavier slot 1 skips the reserved tray"
    );

    let wrong = plan_filament_slots(&h2c()?, &trays, &plates[..1], &["1=ams0:2".parse()?]);
    assert!(matches!(wrong, Err(SlotMapError::InvalidOverride { .. })));

    let twice = plan_filament_slots(
        &h2c()?,
        &trays,
        &plates,
        &["1=ams0:0".parse()?, "2=ams0:0".parse()?],
    );
    assert!(matches!(twice, Err(SlotMapError::InvalidOverride { .. })));
    Ok(())
}

#[test]
fn external_spool_uses_core_encoding_gaps_are_unused_and_use_ams_is_a_bool() -> TestResult {
    let all_external =
        plan_filament_slots(&h2c()?, &[external("PLA")], &[rack(1, "PLA", 10.0)], &[])?;
    let fields = serde_json::to_value(&all_external)?;
    assert_eq!(fields["mapping"]["ams_mapping"], json!([254]));
    assert_eq!(
        fields["mapping"]["ams_mapping2"],
        json!([{"ams_id": 254, "slot_id": 254}])
    );
    assert!(fields["use_ams"].is_boolean());
    assert_eq!(fields["use_ams"], Value::Bool(false));

    // Slot 2 is not on the plate, so it is the unused sentinel; slot 1 is the external spool.
    let mixed = plan_filament_slots(
        &h2c()?,
        &[external("PLA"), ams(1, 2, "PETG")],
        &[rack(1, "PLA", 10.0), rack(3, "PETG", 5.0)],
        &[],
    )?;
    let fields = serde_json::to_value(&mixed)?;
    assert_eq!(fields["mapping"]["ams_mapping"], json!([254, -1, 6]));
    assert_eq!(
        fields["mapping"]["ams_mapping2"],
        json!([
            {"ams_id": 254, "slot_id": 254},
            {"ams_id": 255, "slot_id": 255},
            {"ams_id": 1, "slot_id": 2}
        ])
    );
    assert!(fields["use_ams"].is_boolean());
    assert_eq!(fields["use_ams"], Value::Bool(true));
    Ok(())
}

#[test]
fn ams_ht_units_go_v2_only() -> TestResult {
    let plan = plan_filament_slots(&h2c()?, &[ams(128, 0, "PLA")], &[rack(1, "PLA", 10.0)], &[])?;
    assert!(plan.mapping.ams_mapping.is_empty());
    assert_eq!(plan.mapping.ams_mapping2.len(), 1);
    Ok(())
}

#[test]
fn tray_override_forces_source_and_missing_material_is_reported() -> TestResult {
    let plan = plan_filament_slots(
        &h2c()?,
        &[ams(0, 0, "PLA"), external("PLA")],
        &[rack(1, "PLA", 10.0)],
        &["1=ext".parse()?],
    )?;
    assert_eq!(
        plan.assignments.first().map(|a| a.source),
        Some(TraySource::External)
    );
    assert!(!plan.use_ams);

    let missing = plan_filament_slots(&h2c()?, &[ams(0, 0, "PLA")], &[rack(1, "PETG", 10.0)], &[]);
    assert!(matches!(missing, Err(SlotMapError::NoMatchingTray { .. })));
    Ok(())
}

#[test]
fn tray_choice_prefers_matching_color() -> TestResult {
    let mut black = ams(0, 0, "PLA");
    black.color = Some("000000FF".to_owned());
    let mut white = ams(0, 1, "pla");
    white.color = Some("FFFFFFFF".to_owned());
    let mut wanted = rack(1, "PLA", 10.0);
    wanted.color = Some("#ffffff".to_owned());
    let plan = plan_filament_slots(&h2c()?, &[black, white], &[wanted], &[])?;
    assert_eq!(
        plan.assignments.first().map(|a| a.source),
        Some(TraySource::Ams {
            ams_id: 0,
            slot_id: 1
        })
    );
    Ok(())
}

#[test]
fn slot_override_parsing_accepts_valid_and_rejects_bad_inputs() -> TestResult {
    assert_eq!(
        "1=ams0:0".parse::<SlotOverride>()?,
        SlotOverride::Tray {
            filament_slot: 1,
            source: TraySource::Ams {
                ams_id: 0,
                slot_id: 0
            }
        }
    );
    assert_eq!(
        "2=ext".parse::<SlotOverride>()?,
        SlotOverride::Tray {
            filament_slot: 2,
            source: TraySource::External
        }
    );
    assert_eq!(
        "3=nozzle:4".parse::<SlotOverride>()?,
        SlotOverride::Nozzle {
            filament_slot: 3,
            hotend_index: 4
        }
    );
    for bad in [
        "",
        "1",
        "=ext",
        "0=ext",
        "x=ext",
        "1=",
        "1=ams",
        "1=ams0",
        "1=ams0:4",
        "1=ams254:0",
        "1=amsx:0",
        "1=nozzle:",
        "1=nozzle:x",
        "1=nozzle:7",
        "1=disk",
        " 1=ext",
    ] {
        assert!(
            matches!(
                bad.parse::<SlotOverride>(),
                Err(SlotMapError::InvalidOverride { .. })
            ),
            "{bad:?} must be rejected"
        );
    }
    Ok(())
}

#[test]
fn override_for_unknown_slot_or_hotend_is_rejected() -> TestResult {
    let trays = [ams(0, 0, "PLA")];
    let filaments = [rack(1, "PLA", 10.0)];
    for raw in ["2=ext", "2=nozzle:1"] {
        let result = plan_filament_slots(&h2c()?, &trays, &filaments, &[raw.parse()?]);
        assert!(matches!(result, Err(SlotMapError::InvalidOverride { .. })));
    }
    let single = PrinterToolheadTopology::single(hotend(
        0,
        FlowClass::Standard,
        NozzleMaterial::HardenedSteel,
    ))?;
    let result = plan_filament_slots(&single, &trays, &filaments, &["1=nozzle:3".parse()?]);
    assert!(matches!(result, Err(SlotMapError::InvalidOverride { .. })));
    Ok(())
}

#[test]
fn single_nozzle_reuses_its_only_hotend_for_every_filament() -> TestResult {
    let single = PrinterToolheadTopology::single(hotend(
        0,
        FlowClass::Standard,
        NozzleMaterial::HardenedSteel,
    ))?;
    let mut right = ams(0, 1, "PETG");
    right.feed = FeedSide::Right;
    let plan = plan_filament_slots(
        &single,
        &[ams(0, 0, "PLA"), right],
        &[filament(1, "PLA", 10.0), filament(2, "PETG", 20.0)],
        &[],
    )?;
    assert!(plan.assignments.iter().all(|a| a.hotend_index == 0));
    assert_eq!(plan.mapping.ams_mapping, vec![0, 1]);
    assert!((plan.nozzle_diameter_mm - 0.4).abs() < f32::EPSILON);
    Ok(())
}

#[test]
fn h2d_follows_the_slicer_extruder_and_checks_its_feed() -> TestResult {
    let h2d = PrinterToolheadTopology::h2d(
        hotend(0, FlowClass::Standard, NozzleMaterial::HardenedSteel),
        hotend(1, FlowClass::Standard, NozzleMaterial::HardenedSteel),
    )?;
    let mut left = ams(0, 0, "PLA");
    left.feed = FeedSide::Left;
    let mut right = ams(1, 0, "PETG");
    right.feed = FeedSide::Right;
    let trays = [right, left];
    let plan = plan_filament_slots(
        &h2d,
        &trays,
        &[
            on(1, filament(1, "PETG", 30.0)),
            on(0, filament(2, "PLA", 10.0)),
        ],
        &[],
    )?;
    assert_eq!(hotend_of(&plan, 1), Some(1));
    assert_eq!(hotend_of(&plan, 2), Some(0));
    assert_eq!(plan.mapping.ams_mapping, vec![4, 0]);

    let crossed = plan_filament_slots(&h2d, &trays, &[on(0, filament(1, "PETG", 30.0))], &[]);
    assert!(matches!(crossed, Err(SlotMapError::FeedUnavailable { .. })));
    Ok(())
}

#[test]
fn plan_is_independent_of_input_order() -> TestResult {
    let topology = h2c()?;
    let base_filaments: Vec<_> = [("PLA", 12.0), ("PETG", 40.0), ("PA-CF", 7.5), ("PLA", 12.0)]
        .iter()
        .zip(1u32..)
        .map(|(&(m, g), s)| rack(s, m, g))
        .collect();
    let base_trays = vec![
        ams(0, 0, "PLA"),
        ams(0, 1, "PETG"),
        ams(0, 2, "PA-CF"),
        ams(0, 3, "PLA"),
    ];
    let expected = plan_filament_slots(&topology, &base_trays, &base_filaments, &[])?;

    // Deterministic rotations of filament order; trays keep order since "first unused tray" is by design.
    for shift in 0..base_filaments.len() {
        let mut filaments = base_filaments.clone();
        filaments.rotate_left(shift);
        let mut reversed = filaments.clone();
        reversed.reverse();
        for order in [filaments, reversed] {
            let plan = plan_filament_slots(&topology, &base_trays, &order, &[])?;
            assert_eq!(plan, expected, "shift {shift}");
        }
    }
    Ok(())
}

#[test]
fn plate_filaments_reads_temperature_diameter_and_flow() -> TestResult {
    let plate = SlicedPlateManifest {
        index: 1,
        filaments: vec![
            FilamentUsage {
                id: 1,
                filament_type: Some("PLA".to_owned()),
                color: Some("#FFFFFF".to_owned()),
                used_g: Some(12.5),
                nozzle_diameter: Some(0.4),
                volume_type: Some("Standard".to_owned()),
                ..FilamentUsage::default()
            },
            FilamentUsage {
                id: 2,
                filament_type: Some("PETG".to_owned()),
                used_g: Some(3.0),
                nozzle_diameter: Some(0.4),
                volume_type: Some("High Flow".to_owned()),
                ..FilamentUsage::default()
            },
        ],
        ..SlicedPlateManifest::default()
    };
    let settings = ProjectSettingsSummary {
        nozzle_temperatures_c: vec![220.0, 255.0],
        ..ProjectSettingsSummary::default()
    };

    let filaments = plate_filaments(&plate, Some(&settings))?;
    assert_eq!(filaments.len(), 2);
    assert_eq!(filaments.first().map(|f| f.nozzle_temp_c), Some(220));
    assert_eq!(filaments.get(1).map(|f| f.flow), Some(FlowClass::HighFlow));
    assert_eq!(filaments.get(1).map(|f| f.nozzle_temp_c), Some(255));

    assert!(
        plate_filaments(&plate, None).is_err(),
        "no temps -> fail closed"
    );
    let mut no_diameter = plate.clone();
    if let Some(first) = no_diameter.filaments.first_mut() {
        first.nozzle_diameter = None;
    }
    assert!(plate_filaments(&no_diameter, Some(&settings)).is_err());
    Ok(())
}

fn nozzle(index: u8, nozzle_type: &str, diameter: f32) -> NozzleState {
    NozzleState {
        index,
        temp_c: 25.0,
        target_temp_c: 0.0,
        nozzle_type: nozzle_type.to_owned(),
        nozzle_diameter_mm: diameter,
        is_active: index == 0,
    }
}

fn dock(slot: u8, nozzle_type: &str, diameter: f32) -> VortekSlot {
    VortekSlot {
        slot,
        nozzle_type: nozzle_type.to_owned(),
        nozzle_diameter_mm: diameter,
        filament_id: None,
        filament_name: None,
        wear: None,
        status: "idle".to_owned(),
    }
}

fn tray(id: u8, material: Option<&str>, color: &str) -> FilamentTray {
    FilamentTray {
        id,
        material: material.map(str::to_owned),
        color_rgba: Some(color.to_owned()),
        remain_percent: None,
        nozzle_temp_min_c: None,
        nozzle_temp_max_c: None,
        bed_temp_c: None,
        tag_uid: None,
    }
}

fn h2c_telemetry() -> PrinterTelemetry {
    PrinterTelemetry {
        nozzles: vec![
            nozzle(0, "hardened_steel", 0.4),
            nozzle(1, "stainless_steel", 0.4),
        ],
        vortek: Some(VortekRackState {
            slots: vec![
                dock(1, "hardened_steel", 0.4),
                dock(2, "stainless_steel_high_flow", 0.4),
                dock(3, "", 0.0),
            ],
            ..VortekRackState::default()
        }),
        ams_units: vec![AmsUnit {
            id: 0,
            humidity_level: None,
            temp_c: None,
            trays: vec![
                tray(0, Some("PLA"), "FFFFFFFF"),
                tray(1, None, "00000000"),
                tray(2, Some(""), "00000000"),
            ],
        }],
        vt_tray: Some(tray(254, Some("PETG"), "000000FF")),
        ..PrinterTelemetry::default()
    }
}

#[test]
fn h2c_topology_comes_from_live_nozzles_and_docked_hotends() -> TestResult {
    let topology = topology_from_telemetry(&PrinterModel::H2C, &h2c_telemetry(), Some(2))?;
    let PrinterToolheadTopology::VortekMultiHotendH2C { left, rack } = &topology else {
        return Err("expected an H2C topology".into());
    };
    assert_eq!(left.material, NozzleMaterial::HardenedSteel);
    assert_eq!(left.max_temp_c, 350);
    let docks: Vec<_> = rack.iter().map(|h| (h.index, h.material, h.flow)).collect();
    assert_eq!(
        docks,
        vec![
            (1, NozzleMaterial::HardenedSteel, FlowClass::Standard),
            (2, NozzleMaterial::StainlessSteel, FlowClass::HighFlow),
        ],
        "empty dock 3 is skipped"
    );
    Ok(())
}

#[test]
fn print_toml_counts_cap_what_the_live_printer_may_report() -> TestResult {
    let t = h2c_telemetry();
    assert!(matches!(
        topology_from_telemetry(&PrinterModel::H2C, &t, Some(1)),
        Err(SlotMapError::InvalidTopology { .. })
    ));
    topology_from_telemetry(&PrinterModel::H2C, &t, Some(6))?;
    assert!(matches!(
        loaded_trays(&t, Some(0)),
        Err(SlotMapError::InvalidTopology { .. })
    ));
    loaded_trays(&t, Some(4))?;
    Ok(())
}

#[test]
fn unknown_nozzle_type_reads_as_stainless_so_abrasives_fail_closed() -> TestResult {
    let mut t = h2c_telemetry();
    t.nozzles = vec![nozzle(0, "mystery", 0.4)];
    let topology = topology_from_telemetry(&PrinterModel::P1S, &t, None)?;
    let PrinterToolheadTopology::SingleNozzle { nozzle } = &topology else {
        return Err("expected a single-nozzle topology".into());
    };
    assert_eq!(nozzle.material, NozzleMaterial::StainlessSteel);
    assert_eq!(nozzle.max_temp_c, 300);
    Ok(())
}

#[test]
fn topology_needs_the_nozzles_the_model_has() {
    let mut t = h2c_telemetry();
    t.nozzles.retain(|n| n.index == 0);
    assert!(topology_from_telemetry(&PrinterModel::H2D, &t, None).is_err());
    t.nozzles.clear();
    assert!(topology_from_telemetry(&PrinterModel::H2C, &t, None).is_err());
    assert!(
        topology_from_telemetry(
            &PrinterModel::Unknown("x".to_owned()),
            &h2c_telemetry(),
            None
        )
        .is_err()
    );
}

#[test]
fn loaded_trays_skip_empty_trays_and_match_colors_across_formats() -> TestResult {
    let trays = loaded_trays(&h2c_telemetry(), Some(1))?;
    let sources: Vec<_> = trays.iter().map(|t| t.source).collect();
    assert_eq!(
        sources,
        vec![
            TraySource::Ams {
                ams_id: 0,
                slot_id: 0
            },
            TraySource::External
        ]
    );
    let mut white = rack(1, "PLA", 10.0);
    white.color = Some("#ffffff".to_owned());
    let plan = plan_filament_slots(&h2c()?, &trays, &[white], &[])?;
    assert_eq!(plan.mapping.ams_mapping, vec![0]);
    Ok(())
}
