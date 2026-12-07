// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust domain types for 3D printers, telemetry, Vortek/AMS state, commands, and camera frames.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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

/// Legacy `ams_mapping` sentinel integer representing an unused filament slot.
pub const LEGACY_UNUSED_AMS_INDEX: i32 = -1;

/// Maximum AMS unit index representable in legacy flat `ams_mapping` without colliding with `254`.
const MAX_LEGACY_AMS_ID: u8 = 62;

/// Maximum valid legacy flat `ams_mapping` index before the reserved range (`62 * 4 + 3 = 251`).
const MAX_LEGACY_FLAT_INDEX: i32 =
    (MAX_LEGACY_AMS_ID as i32) * (AMS_SLOTS_PER_UNIT as i32) + (AMS_SLOTS_PER_UNIT as i32 - 1);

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

    /// Parses a model identifier case-insensitively, storing trimmed unrecognized values in `Unknown`.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        match trimmed.to_ascii_lowercase().as_str() {
            "h2c" | "bambu-h2c" => Self::H2C,
            "h2d" | "bambu-h2d" => Self::H2D,
            "x1c" | "bambu-x1c" => Self::X1C,
            "x1e" | "bambu-x1e" => Self::X1E,
            "p1s" | "bambu-p1s" => Self::P1S,
            "p1p" | "bambu-p1p" => Self::P1P,
            "a1" | "bambu-a1" => Self::A1,
            "a1_mini" | "a1-mini" | "a1mini" | "bambu-a1-mini" => Self::A1Mini,
            _ => Self::Unknown(trimmed.to_owned()),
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
#[derive(Debug, Clone, Default, PartialEq, Eq)]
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
    /// Returns the canonical lowercase string identifier for this state.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Idle => "idle",
            Self::Prepare => "prepare",
            Self::Running => "running",
            Self::Pause => "pause",
            Self::Finish => "finish",
            Self::Failed => "failed",
            Self::Unknown(raw) => raw.as_str(),
        }
    }

    /// Parses a Bambu MQTT `gcode_state` string case-insensitively.
    #[must_use]
    pub fn from_bambu_str(raw: &str) -> Self {
        let trimmed = raw.trim();
        match trimmed.to_ascii_uppercase().as_str() {
            "IDLE" => Self::Idle,
            "PREPARE" => Self::Prepare,
            "RUNNING" => Self::Running,
            "PAUSE" => Self::Pause,
            "FINISH" => Self::Finish,
            "FAILED" => Self::Failed,
            _ => Self::Unknown(trimmed.to_owned()),
        }
    }
}

impl Serialize for GcodeState {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for GcodeState {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        if raw.trim().is_empty() {
            return Err(serde::de::Error::custom("gcode_state must not be empty"));
        }
        Ok(Self::from_bambu_str(&raw))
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

/// Trimmed, non-blank Vortek holder label kept in an `Unknown` variant; private so `""`,
/// which could not deserialize back, cannot be built.
///
/// ```compile_fail
/// let blank = owo_print_core::HolderLabel(String::new());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HolderLabel(String);

impl HolderLabel {
    /// Trims `raw`; `None` when nothing is left. Crate-only: outside code goes through
    /// `parse`, which keeps known labels out of `Unknown` so they read back the same.
    #[must_use]
    pub(crate) fn new(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        (!trimmed.is_empty()).then(|| Self(trimmed.to_owned()))
    }

    /// The label text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Mechanical state of the H2C Vortek hotend holder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum VortekHolderState {
    #[default]
    Idle,
    CenteringHotend,
    UnlockingHotend,
    LiftingRack,
    PickingHotend,
    LockingHotend,
    Unknown(HolderLabel),
}

impl VortekHolderState {
    /// Returns the canonical snake_case string identifier for this holder state.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Idle => "idle",
            Self::CenteringHotend => "centering_hotend",
            Self::UnlockingHotend => "unlocking_hotend",
            Self::LiftingRack => "lifting_rack",
            Self::PickingHotend => "picking_hotend",
            Self::LockingHotend => "locking_hotend",
            Self::Unknown(label) => label.as_str(),
        }
    }

    /// Parses a Vortek holder state string case-insensitively, keeping unrecognized labels
    /// trimmed in `Unknown`. Returns `None` for a blank label, which could not deserialize back.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        Some(match trimmed.to_ascii_lowercase().as_str() {
            "" => return None,
            "idle" => Self::Idle,
            "centering_hotend" => Self::CenteringHotend,
            "unlocking_hotend" => Self::UnlockingHotend,
            "lifting_rack" => Self::LiftingRack,
            "picking_hotend" => Self::PickingHotend,
            "locking_hotend" => Self::LockingHotend,
            _ => Self::Unknown(HolderLabel::new(trimmed)?),
        })
    }
}

impl Serialize for VortekHolderState {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for VortekHolderState {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw)
            .ok_or_else(|| serde::de::Error::custom("vortek holder state must not be empty"))
    }
}

/// Physical position of the H2C Vortek hotend holder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum VortekHolderPosition {
    PositionA,
    PositionB,
    #[default]
    Centre,
    Unknown(HolderLabel),
}

impl VortekHolderPosition {
    /// Returns the canonical snake_case string identifier for this holder position.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::PositionA => "position_a",
            Self::PositionB => "position_b",
            Self::Centre => "centre",
            Self::Unknown(label) => label.as_str(),
        }
    }

    /// Parses a Vortek holder position string case-insensitively, keeping unrecognized labels
    /// trimmed in `Unknown`. Returns `None` for a blank label, which could not deserialize back.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        Some(match trimmed.to_ascii_lowercase().as_str() {
            "" => return None,
            "position_a" => Self::PositionA,
            "position_b" => Self::PositionB,
            "centre" | "center" => Self::Centre,
            _ => Self::Unknown(HolderLabel::new(trimmed)?),
        })
    }
}

impl Serialize for VortekHolderPosition {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for VortekHolderPosition {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw)
            .ok_or_else(|| serde::de::Error::custom("vortek holder position must not be empty"))
    }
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
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum LightMode {
    #[default]
    Off,
    On,
    Flashing,
    Unknown(String),
}

impl LightMode {
    /// Returns the canonical lowercase string identifier for this light mode.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Flashing => "flashing",
            Self::Unknown(raw) => raw.as_str(),
        }
    }

    /// Parses a light mode string case-insensitively.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        match trimmed.to_ascii_lowercase().as_str() {
            "off" => Self::Off,
            "on" => Self::On,
            "flashing" => Self::Flashing,
            _ => Self::Unknown(trimmed.to_owned()),
        }
    }
}

impl Serialize for LightMode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for LightMode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        if raw.trim().is_empty() {
            return Err(serde::de::Error::custom("light mode must not be empty"));
        }
        Ok(Self::parse(&raw))
    }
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
    /// True when the printer reports a filament runout condition (direct flag or HMS alert).
    #[serde(default)]
    pub filament_runout: bool,
    /// True when AI vision reports a spaghetti defect (direct flag or HMS alert).
    #[serde(default)]
    pub spaghetti_detected: bool,
    pub wifi_signal_dbm: Option<i32>,
    pub sequence_id: Option<String>,
    /// Monotonic time the last report was merged; `None` until a backend stamps it. Not
    /// serialized: an `Instant` means nothing outside this process.
    #[serde(skip)]
    pub received_at: Option<Instant>,
    /// Wall-clock twin of `received_at`, so a card reloaded from disk still shows its age.
    #[serde(default)]
    pub received_at_unix_ms: Option<u64>,
}

/// Oldest telemetry an approval may act on. A connected Bambu printer reports about every
/// second while busy, so 30 s leaves headroom without acting on a dead session's state. An idle
/// printer can stay quiet longer, so approve first asks it for a full report (`pushall`) and
/// denies only if none arrives.
pub const MAX_TELEMETRY_AGE: Duration = Duration::from_secs(30);

impl PrinterTelemetry {
    /// Stamps both received-at clocks with now.
    pub fn stamp_received(&mut self) {
        self.received_at = Some(Instant::now());
        self.received_at_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok());
    }

    /// Time since the last merged report, for display: monotonic when stamped in this
    /// process, else from the wall-clock stamp; `None` when unstamped. Safety checks read
    /// `received_at` directly.
    #[must_use]
    pub fn age(&self) -> Option<Duration> {
        self.received_at.map(|at| at.elapsed()).or_else(|| {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
            Some(now.saturating_sub(Duration::from_millis(self.received_at_unix_ms?)))
        })
    }

    /// True when either the direct `filament_runout` flag or an active HMS alert signals runout.
    #[must_use]
    pub fn has_filament_runout(&self) -> bool {
        self.filament_runout || hms_indicates_filament_runout(&self.hms_alerts)
    }

    /// True when either the direct `spaghetti_detected` flag or an active HMS alert signals spaghetti.
    #[must_use]
    pub fn has_spaghetti_detected(&self) -> bool {
        self.spaghetti_detected || hms_indicates_spaghetti(&self.hms_alerts)
    }
}

/// True when any HMS alert matches a Bambu filament-runout code (`0700/07FF/12FF-8006`,
/// `0700-2000-0002-0001/0004`) or message text (`runout`, `ran out`, `out of filament`).
#[must_use]
pub fn hms_indicates_filament_runout(alerts: &[HmsAlert]) -> bool {
    alerts.iter().any(is_filament_runout_hms)
}

/// True when a single HMS alert represents a filament-runout condition.
#[must_use]
pub fn is_filament_runout_hms(alert: &HmsAlert) -> bool {
    let module = (alert.attr >> 16) & 0xFFFF;
    let err = alert.attr & 0xFFFF;
    let known_code = (matches!(module, 0x0700 | 0x07FF | 0x12FF) && err == 0x8006)
        || (alert.attr == 0x0700_2000 && matches!(alert.code, 0x0002_0001 | 0x0002_0004));
    if known_code {
        return true;
    }
    alert.message.as_deref().is_some_and(|msg| {
        let lower = msg.to_ascii_lowercase();
        lower.contains("runout") || lower.contains("ran out") || lower.contains("out of filament")
    })
}

/// True when any HMS alert matches Bambu's XCam spaghetti detector (`0C00-0300`) or message text.
#[must_use]
pub fn hms_indicates_spaghetti(alerts: &[HmsAlert]) -> bool {
    alerts.iter().any(is_spaghetti_hms)
}

/// True when a single HMS alert represents an AI spaghetti-detection condition.
#[must_use]
pub fn is_spaghetti_hms(alert: &HmsAlert) -> bool {
    if alert.attr == 0x0C00_0300 {
        return true;
    }
    alert
        .message
        .as_deref()
        .is_some_and(|msg| msg.to_ascii_lowercase().contains("spaghetti"))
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
            return Some(LEGACY_UNUSED_AMS_INDEX);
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
        let legacy = slots
            .iter()
            .copied()
            .enumerate()
            .map(|(idx, slot)| {
                slot.to_legacy_index().ok_or_else(|| {
                    PrintError::InvalidAmsMapping(format!(
                        "slot entry {idx} (ams_id={}, slot_id={}) cannot be represented in legacy ams_mapping",
                        slot.ams_id, slot.slot_id
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            ams_mapping: legacy,
            ams_mapping2: slots,
        })
    }

    /// Builds a v2-only `AmsMapping` (for high-ID units such as AMS HT `ams_id = 128..=135`
    /// that cannot be encoded in legacy flat `ams_mapping`).
    #[must_use]
    pub fn from_v2_only(slots: Vec<AmsSlotRef>) -> Self {
        Self {
            ams_mapping: Vec::new(),
            ams_mapping2: slots,
        }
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
            if entry == LEGACY_UNUSED_AMS_INDEX {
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
            if entry < LEGACY_UNUSED_AMS_INDEX {
                return Err(PrintError::InvalidAmsMapping(format!(
                    "ams_mapping[{idx}] has invalid negative index {entry}"
                )));
            }
            if entry > MAX_LEGACY_FLAT_INDEX {
                return Err(PrintError::InvalidAmsMapping(format!(
                    "ams_mapping[{idx}] index {entry} exceeds maximum legacy flat index {MAX_LEGACY_FLAT_INDEX}"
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
    SetLight {
        node: String,
        mode: LightMode,
    },
    SetBedTemp {
        target_c: u16,
    },
    SetNozzleTemp {
        extruder_index: u8,
        target_c: u16,
    },
    SetChamberTemp {
        target_c: u16,
    },
    SendGcodeLine {
        gcode: String,
        allow_while_running: bool,
    },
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
    pub project_url: String,
    pub bytes_written: u64,
    pub sha256_hex: String,
}

/// Encoded payload format of a local camera frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CameraFrameFormat {
    Jpeg,
    H264AnnexB,
    Rgba,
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
