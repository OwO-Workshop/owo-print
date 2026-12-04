// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust domain types for 3D printers, telemetry, Vortek/AMS state, commands, and camera frames.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::PrintError;
pub use crate::printer_id::PrinterId;

/// Minimum valid 1-based Vortek rack slot index on Bambu Lab H2C.
pub const VORTEK_MIN_SLOT: u8 = 1;

/// Maximum valid 1-based Vortek rack slot index on Bambu Lab H2C.
pub const VORTEK_MAX_SLOT: u8 = 6;

/// Bambu protocol tray identifier for the external spool (`vt_tray`).
pub const EXTERNAL_SPOOL_TRAY_ID: u8 = 254;

/// Number of filament slots per standard AMS unit.
pub const AMS_SLOTS_PER_UNIT: u8 = 4;

/// Maximum AMS unit index representable in legacy flat `ams_mapping` without colliding with `254`.
const MAX_LEGACY_AMS_ID: u8 = 62;

/// Sentinel `AmsSlotRef` representing an unused slot in `ams_mapping2`.
pub const UNUSED_AMS_SLOT_REF: AmsSlotRef = AmsSlotRef {
    ams_id: 255,
    slot_id: 255,
};

/// Known 3D printer hardware models with forward-compatible fallback.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PrinterModel {
    H2C,
    H2D,
    X1C,
    X1E,
    P1S,
    P1P,
    A1,
    A1Mini,
    Unknown(String),
}

impl PrinterModel {
    /// Returns the canonical lowercase string identifier for this model.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::H2C => "h2c",
            Self::H2D => "h2d",
            Self::X1C => "x1c",
            Self::X1E => "x1e",
            Self::P1S => "p1s",
            Self::P1P => "p1p",
            Self::A1 => "a1",
            Self::A1Mini => "a1_mini",
            Self::Unknown(raw) => raw.as_str(),
        }
    }

    /// Parses a model identifier case-insensitively, preserving unrecognized values in `Unknown`.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "h2c" | "bambu-h2c" => Self::H2C,
            "h2d" | "bambu-h2d" => Self::H2D,
            "x1c" | "bambu-x1c" => Self::X1C,
            "x1e" | "bambu-x1e" => Self::X1E,
            "p1s" | "bambu-p1s" => Self::P1S,
            "p1p" | "bambu-p1p" => Self::P1P,
            "a1" | "bambu-a1" => Self::A1,
            "a1_mini" | "a1-mini" | "a1mini" | "bambu-a1-mini" => Self::A1Mini,
            _ => Self::Unknown(raw.to_owned()),
        }
    }
}

impl Serialize for PrinterModel {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for PrinterModel {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        if raw.trim().is_empty() {
            return Err(serde::de::Error::custom("printer model must not be empty"));
        }
        Ok(Self::parse(&raw))
    }
}

/// Printer G-code execution state reported in telemetry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GcodeState {
    #[default]
    Idle,
    Prepare,
    Running,
    Pause,
    Finish,
    Failed,
    Unknown(String),
}

impl GcodeState {
    /// Parses a Bambu MQTT `gcode_state` string case-insensitively.
    #[must_use]
    pub fn from_bambu_str(raw: &str) -> Self {
        match raw.trim().to_ascii_uppercase().as_str() {
            "IDLE" => Self::Idle,
            "PREPARE" => Self::Prepare,
            "RUNNING" => Self::Running,
            "PAUSE" => Self::Pause,
            "FINISH" => Self::Finish,
            "FAILED" => Self::Failed,
            _ => Self::Unknown(raw.to_owned()),
        }
    }
}

/// Telemetry state for an individual extruder nozzle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NozzleState {
    pub index: u8,
    pub temp_c: f32,
    pub target_temp_c: f32,
    pub nozzle_type: String,
    pub nozzle_diameter_mm: f32,
    pub is_active: bool,
}

/// Mechanical state of the H2C Vortek hotend holder.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VortekHolderState {
    #[default]
    Idle,
    CenteringHotend,
    UnlockingHotend,
    LiftingRack,
    PickingHotend,
    LockingHotend,
    Unknown(String),
}

/// Physical position of the H2C Vortek hotend holder.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VortekHolderPosition {
    PositionA,
    PositionB,
    #[default]
    Centre,
    Unknown(String),
}

/// State of a single 1-based slot (`1..=6`) in the Vortek multi-hotend rack.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VortekSlot {
    pub slot: u8,
    pub nozzle_type: String,
    pub nozzle_diameter_mm: f32,
    pub filament_id: Option<String>,
    pub filament_name: Option<String>,
    pub wear: Option<f32>,
    pub status: String,
}

impl VortekSlot {
    /// Returns `true` when `slot` falls within `VORTEK_MIN_SLOT..=VORTEK_MAX_SLOT`.
    #[must_use]
    pub const fn is_valid_slot(slot: u8) -> bool {
        slot >= VORTEK_MIN_SLOT && slot <= VORTEK_MAX_SLOT
    }
}

/// Aggregate state of the Vortek multi-hotend rack.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct VortekRackState {
    pub slots: Vec<VortekSlot>,
    pub holder_state: VortekHolderState,
    pub holder_position: VortekHolderPosition,
}

/// Filament spool/tray metadata inside an AMS unit or the external `vt_tray`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FilamentTray {
    pub id: u8,
    pub material: Option<String>,
    pub color_rgba: Option<String>,
    pub remain_percent: Option<u8>,
    pub nozzle_temp_min_c: Option<u16>,
    pub nozzle_temp_max_c: Option<u16>,
    pub bed_temp_c: Option<u16>,
    pub tag_uid: Option<String>,
}

/// State of a single AMS / AMS 2 Pro / AMS HT unit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AmsUnit {
    pub id: u8,
    pub humidity_level: Option<u8>,
    pub temp_c: Option<f32>,
    pub trays: Vec<FilamentTray>,
}

/// Illumination mode for a printer light channel.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LightMode {
    #[default]
    Off,
    On,
    Flashing,
    Unknown(String),
}

/// Named printer light node and its active mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LightNode {
    pub node: String,
    pub mode: LightMode,
}

/// Consolidated light states reported by the printer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LightStates {
    pub chamber_light: LightMode,
    pub chamber_light2: Option<LightMode>,
    pub work_light: Option<LightMode>,
}

/// Severity level of a Bambu Health Management System (HMS) alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HmsSeverity {
    Fatal,
    Serious,
    Common,
    Info,
    Unknown,
}

/// Individual Health Management System (HMS) diagnostic alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmsAlert {
    pub attr: u64,
    pub code: u64,
    pub severity: HmsSeverity,
    pub message: Option<String>,
}

/// Print speed profile matching Bambu numeric levels `1..=4`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpeedProfile {
    Silent,
    #[default]
    Standard,
    Sport,
    Ludicrous,
}

impl SpeedProfile {
    /// Converts to Bambu's numeric `spd_lvl` (`1..=4`).
    #[must_use]
    pub const fn as_bambu_level(self) -> u8 {
        match self {
            Self::Silent => 1,
            Self::Standard => 2,
            Self::Sport => 3,
            Self::Ludicrous => 4,
        }
    }

    /// Parses Bambu's numeric `spd_lvl` (`1..=4`).
    #[must_use]
    pub const fn from_bambu_level(level: u8) -> Option<Self> {
        match level {
            1 => Some(Self::Silent),
            2 => Some(Self::Standard),
            3 => Some(Self::Sport),
            4 => Some(Self::Ludicrous),
            _ => None,
        }
    }
}

/// Normalized snapshot of printer telemetry.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PrinterTelemetry {
    pub gcode_state: GcodeState,
    pub print_percent: Option<u8>,
    pub remaining_minutes: Option<u32>,
    pub layer_num: Option<u32>,
    pub total_layer_num: Option<u32>,
    pub subtask_name: Option<String>,
    pub gcode_file: Option<String>,
    pub bed_temp_c: Option<f32>,
    pub bed_target_temp_c: Option<f32>,
    pub chamber_temp_c: Option<f32>,
    pub chamber_target_temp_c: Option<f32>,
    pub active_extruder: Option<u8>,
    pub nozzles: Vec<NozzleState>,
    pub vortek: Option<VortekRackState>,
    pub ams_units: Vec<AmsUnit>,
    pub vt_tray: Option<FilamentTray>,
    pub lights: LightStates,
    pub speed_profile: Option<SpeedProfile>,
    pub cooling_fan_percent: Option<u8>,
    pub aux_fan_percent: Option<u8>,
    pub chamber_fan_percent: Option<u8>,
    pub hms_alerts: Vec<HmsAlert>,
    pub wifi_signal_dbm: Option<i32>,
    pub sequence_id: Option<String>,
}

/// Explicit `(ams_id, slot_id)` tuple used by Bambu's `ams_mapping2` payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AmsSlotRef {
    pub ams_id: u8,
    pub slot_id: u8,
}

impl AmsSlotRef {
    /// Returns the `AmsSlotRef` referencing the external spool (`vt_tray`).
    #[must_use]
    pub const fn external_spool() -> Self {
        Self {
            ams_id: EXTERNAL_SPOOL_TRAY_ID,
            slot_id: EXTERNAL_SPOOL_TRAY_ID,
        }
    }

    /// Returns `true` if this reference targets the external spool (`254`).
    #[must_use]
    pub const fn is_external_spool(self) -> bool {
        self.ams_id == EXTERNAL_SPOOL_TRAY_ID && self.slot_id == EXTERNAL_SPOOL_TRAY_ID
    }

    /// Returns `true` if this reference marks an unused filament slot.
    #[must_use]
    pub const fn is_unused(self) -> bool {
        self.ams_id == UNUSED_AMS_SLOT_REF.ams_id && self.slot_id == UNUSED_AMS_SLOT_REF.slot_id
    }

    /// Converts a slot reference into the legacy flat `ams_mapping` integer index.
    #[must_use]
    pub const fn to_legacy_index(self) -> Option<i32> {
        if self.is_unused() {
            return Some(-1);
        }
        if self.is_external_spool() {
            return Some(EXTERNAL_SPOOL_TRAY_ID as i32);
        }
        if self.ams_id <= MAX_LEGACY_AMS_ID && self.slot_id < AMS_SLOTS_PER_UNIT {
            Some((self.ams_id as i32) * (AMS_SLOTS_PER_UNIT as i32) + (self.slot_id as i32))
        } else {
            None
        }
    }
}

/// Dual-format AMS filament mapping supporting both legacy `ams_mapping` and `ams_mapping2`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmsMapping {
    pub ams_mapping: Vec<i32>,
    pub ams_mapping2: Vec<AmsSlotRef>,
}

impl AmsMapping {
    /// Builds a consistent dual-format `AmsMapping` from `ams_mapping2` slot references.
    pub fn from_slot_refs(slots: Vec<AmsSlotRef>) -> Result<Self, PrintError> {
        let mut legacy = Vec::with_capacity(slots.len());
        for (idx, slot) in slots.iter().copied().enumerate() {
            let Some(flat) = slot.to_legacy_index() else {
                return Err(PrintError::InvalidAmsMapping(format!(
                    "slot entry {idx} (ams_id={}, slot_id={}) cannot be represented in legacy ams_mapping",
                    slot.ams_id, slot.slot_id
                )));
            };
            legacy.push(flat);
        }
        Ok(Self {
            ams_mapping: legacy,
            ams_mapping2: slots,
        })
    }

    /// Pure topology validation against the printer's reported AMS units and external spool state.
    pub fn validate(&self, ams_units: &[AmsUnit], has_vt_tray: bool) -> Result<(), PrintError> {
        let has_slot = |ams_id: u8, slot_id: u8| -> bool {
            ams_units
                .iter()
                .find(|unit| unit.id == ams_id)
                .is_some_and(|unit| unit.trays.iter().any(|tray| tray.id == slot_id))
        };

        for (idx, &entry) in self.ams_mapping.iter().enumerate() {
            if entry == -1 {
                continue;
            }
            if entry == i32::from(EXTERNAL_SPOOL_TRAY_ID) {
                if !has_vt_tray {
                    return Err(PrintError::InvalidAmsMapping(format!(
                        "ams_mapping[{idx}] requests external spool (254) but printer has no vt_tray"
                    )));
                }
                continue;
            }
            if entry < -1 {
                return Err(PrintError::InvalidAmsMapping(format!(
                    "ams_mapping[{idx}] has invalid negative index {entry}"
                )));
            }
            let slots_per_unit = i32::from(AMS_SLOTS_PER_UNIT);
            let Ok(ams_id) = u8::try_from(entry / slots_per_unit) else {
                return Err(PrintError::InvalidAmsMapping(format!(
                    "ams_mapping[{idx}] index {entry} overflows AMS unit ID"
                )));
            };
            let Ok(slot_id) = u8::try_from(entry % slots_per_unit) else {
                return Err(PrintError::InvalidAmsMapping(format!(
                    "ams_mapping[{idx}] index {entry} overflows AMS tray ID"
                )));
            };
            if !has_slot(ams_id, slot_id) {
                return Err(PrintError::InvalidAmsMapping(format!(
                    "ams_mapping[{idx}]={entry} targets missing AMS unit {ams_id} tray {slot_id}"
                )));
            }
        }

        for (idx, &slot_ref) in self.ams_mapping2.iter().enumerate() {
            if slot_ref.is_unused() {
                continue;
            }
            if slot_ref.is_external_spool() {
                if !has_vt_tray {
                    return Err(PrintError::InvalidAmsMapping(format!(
                        "ams_mapping2[{idx}] requests external spool (254) but printer has no vt_tray"
                    )));
                }
                continue;
            }
            if !has_slot(slot_ref.ams_id, slot_ref.slot_id) {
                return Err(PrintError::InvalidAmsMapping(format!(
                    "ams_mapping2[{idx}] targets missing AMS unit {} tray {}",
                    slot_ref.ams_id, slot_ref.slot_id
                )));
            }
        }

        if !self.ams_mapping.is_empty() && !self.ams_mapping2.is_empty() {
            if self.ams_mapping.len() != self.ams_mapping2.len() {
                return Err(PrintError::InvalidAmsMapping(format!(
                    "ams_mapping length ({}) does not match ams_mapping2 length ({})",
                    self.ams_mapping.len(),
                    self.ams_mapping2.len()
                )));
            }
            for (idx, (&legacy, &v2)) in self
                .ams_mapping
                .iter()
                .zip(self.ams_mapping2.iter())
                .enumerate()
            {
                if v2.to_legacy_index() != Some(legacy) {
                    return Err(PrintError::InvalidAmsMapping(format!(
                        "ams_mapping[{idx}]={legacy} disagrees with ams_mapping2[{idx}]=(ams_id={}, slot_id={})",
                        v2.ams_id, v2.slot_id
                    )));
                }
            }
        }

        Ok(())
    }
}

/// Request parameters to start a sliced `.gcode.3mf` project file on a printer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectFileRequest {
    pub file: String,
    pub plate_index: u32,
    pub use_ams: bool,
    pub ams_mapping: Option<AmsMapping>,
    pub bed_leveling: bool,
    pub flow_calibration: bool,
    pub vibration_calibration: bool,
    pub layer_inspect: bool,
    pub timelapse: bool,
}

/// Typed command sent to a `PrinterBackend`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrinterCommand {
    PushAll,
    StartProjectFile(ProjectFileRequest),
    Pause,
    Resume,
    Stop,
    SetSpeedProfile(SpeedProfile),
    SetLight { node: String, mode: LightMode },
    SetBedTemp { target_c: u16 },
    SetNozzleTemp { extruder_index: u8, target_c: u16 },
    SetChamberTemp { target_c: u16 },
    SendGcodeLine(String),
}

/// Destination metadata for uploading a `.gcode.3mf` artifact to the printer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadTarget {
    pub remote_filename: String,
    pub remote_dir: Option<String>,
}

/// Confirmation returned after uploading a `.gcode.3mf` project file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadedProjectFile {
    pub remote_path: String,
    pub bytes_written: u64,
    pub sha256_hex: String,
}

/// Encoded payload format of a local camera frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CameraFrameFormat {
    Jpeg,
    H264AnnexB,
}

/// Single bounded frame emitted by a local printer camera stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CameraFrame {
    pub format: CameraFrameFormat,
    pub bytes: Vec<u8>,
    pub timestamp_ms: u64,
    pub width: Option<u32>,
    pub height: Option<u32>,
}
