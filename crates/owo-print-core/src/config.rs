// SPDX-License-Identifier: Apache-2.0

//! Non-secret `~/.config/owo/print.toml` loader matching `.owo-spec/schemas/v1/print.schema.json`:
//! `schema_version`, `default_printer`, `[safety]`, `[daemon]`, `[slicer]` and a
//! `[printers.<id>]` map. Access Codes are never accepted here.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

use serde::{Deserialize, Deserializer, Serialize};

use crate::credentials::validate_printer_serial;
use crate::domain::{PrinterId, PrinterModel};
use crate::error::PrintError;
use crate::lan_guard::{LanGuard, LanIp};

/// Maximum accepted byte size of a fleet configuration TOML document (256 KiB).
pub const MAX_CONFIG_TOML_BYTES: usize = 256 * 1024;

/// The only `schema_version` this loader accepts.
pub const PRINT_SCHEMA_VERSION: u32 = 1;

/// Required hexadecimal string length of a pinned SHA-256 TLS certificate fingerprint.
const SHA256_HEX_LEN: usize = 64;

/// `printerProfile.model` values the schema allows.
const SCHEMA_MODELS: [&str; 7] = [
    "bambu-h2c",
    "bambu-h2d",
    "bambu-x1c",
    "bambu-p1s",
    "bambu-a1",
    "klipper",
    "custom",
];

/// Default LAN MQTT-over-TLS port.
const DEFAULT_MQTT_PORT: u16 = 8883;

/// Default LAN Implicit FTPS port.
const DEFAULT_FTPS_PORT: u16 = 990;

/// Local camera stream transport protocol selection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CameraProtocol {
    #[default]
    Auto,
    Rtsps322,
    LegacyJpeg6000,
}

/// LAN protocol adapter a printer profile asks for (`printerProfile.backend`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PrinterBackendKind {
    BambuLan,
    KlipperMoonraker,
}

/// Headless slicer CLI named by `[slicer].backend`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SlicerBackendKind {
    #[default]
    OrcaSlicer,
    BambuStudio,
}

/// Non-secret LAN printer profile. Access codes are strictly prohibited here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrinterProfile {
    /// Key under `[printers.<id>]`.
    pub id: PrinterId,
    /// Display name: `label`, or the id when unset.
    pub name: String,
    pub serial: String,
    pub model: PrinterModel,
    pub backend: PrinterBackendKind,
    pub lan_ip: LanIp,
    pub mqtt_port: u16,
    pub ftps_port: u16,
    /// Explicit camera port; `None` uses the model's transport default (`:322` or `:6000`).
    pub camera_port: Option<u16>,
    pub tls_cert_sha256: Option<String>,
    /// Keychain lookup key for the Access Code; `None` looks it up by `serial`.
    pub keychain_account: Option<String>,
}

/// `[safety]`: the three hard invariants plus approval timing.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SafetyConfig {
    pub lan_only: bool,
    pub allow_public_ips: bool,
    pub require_approval_for_physical_actions: bool,
    pub approval_ttl_secs: u64,
    pub require_live_bed_frame: bool,
}

impl Default for SafetyConfig {
    fn default() -> Self {
        Self {
            lan_only: true,
            allow_public_ips: false,
            require_approval_for_physical_actions: true,
            approval_ttl_secs: 180,
            require_live_bed_frame: true,
        }
    }
}

/// `[daemon]`: `owo-printd` socket, idle and connection bounds.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DaemonConfig {
    /// Not honoured yet: `owo-printd` reports health degraded when it is set.
    pub socket_path: Option<String>,
    /// Idle seconds before a printer's MQTT connection is dropped; `0` keeps it open.
    /// (The schema describes daemon auto-exit; owo-printd never auto-exits.)
    pub idle_timeout_secs: u64,
    pub camera_frame_max_bytes: u64,
    pub connect_timeout_ms: u64,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            socket_path: None,
            idle_timeout_secs: 600,
            camera_frame_max_bytes: 2 * 1024 * 1024,
            connect_timeout_ms: 3000,
        }
    }
}

/// `[slicer]`: local headless slicer CLI settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SlicerConfig {
    pub backend: SlicerBackendKind,
    pub binary_path: Option<String>,
    pub profiles_dir: Option<String>,
    pub default_machine_profile: Option<String>,
    pub default_process_profile: Option<String>,
    pub default_filament_profile: Option<String>,
    pub output_dir: Option<String>,
    pub timeout_secs: u64,
}

impl Default for SlicerConfig {
    fn default() -> Self {
        Self {
            backend: SlicerBackendKind::OrcaSlicer,
            binary_path: None,
            profiles_dir: None,
            default_machine_profile: None,
            default_process_profile: None,
            default_filament_profile: None,
            output_dir: None,
            timeout_secs: 300,
        }
    }
}

/// Top-level non-secret `print.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub default_printer: Option<PrinterId>,
    #[serde(default)]
    pub safety: SafetyConfig,
    #[serde(default)]
    pub daemon: DaemonConfig,
    #[serde(default)]
    pub slicer: SlicerConfig,
    /// Profiles from the `[printers.<id>]` map, ordered by id.
    #[serde(default, deserialize_with = "printers_from_map")]
    pub printers: Vec<PrinterProfile>,
}

impl Default for FleetConfig {
    fn default() -> Self {
        Self {
            schema_version: PRINT_SCHEMA_VERSION,
            default_printer: None,
            safety: SafetyConfig::default(),
            daemon: DaemonConfig::default(),
            slicer: SlicerConfig::default(),
            printers: Vec::new(),
        }
    }
}

/// Wire shape of one `[printers.<id>]` table (`$defs.printerProfile`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrinterProfileToml {
    label: Option<String>,
    lan_ip: LanIp,
    serial: String,
    model: String,
    backend: PrinterBackendKind,
    #[serde(rename = "developer_mode")]
    _developer_mode: Option<bool>,
    mqtt_port: Option<u16>,
    ftps_port: Option<u16>,
    camera_port: Option<u16>,
    tls_cert_sha256: Option<String>,
    keychain_account: Option<String>,
    vortek_hotends: Option<u8>,
    ams_units: Option<u8>,
    machine_profile: Option<String>,
}

/// Deserializes the `printers` map into profiles, checking the per-profile schema rules
/// the runtime type does not carry.
fn printers_from_map<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<PrinterProfile>, D::Error> {
    let raw = BTreeMap::<PrinterId, PrinterProfileToml>::deserialize(d)?;
    raw.into_iter()
        .map(|(id, p)| to_profile(id, p).map_err(serde::de::Error::custom))
        .collect()
}

/// Converts one wire profile, enforcing schema bounds for model, ports, label, keychain
/// account, Vortek, AMS and machine profile.
fn to_profile(id: PrinterId, p: PrinterProfileToml) -> Result<PrinterProfile, String> {
    let err = |msg: &str| format!("printer '{id}': {msg}");
    if !SCHEMA_MODELS.contains(&p.model.as_str()) {
        return Err(err(&format!("model must be one of {SCHEMA_MODELS:?}")));
    }
    if [p.mqtt_port, p.ftps_port, p.camera_port].contains(&Some(0)) {
        return Err(err("ports must be 1..=65535"));
    }
    if p.label
        .as_ref()
        .is_some_and(|l| l.is_empty() || l.chars().count() > 64)
    {
        return Err(err("label must be 1..=64 characters"));
    }
    if let Some(ref acct) = p.keychain_account {
        let ok = acct.len() <= 64
            && acct
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && acct
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b));
        if !ok {
            return Err(err(
                "keychain_account must match ^[a-z0-9][a-z0-9._-]{0,63}$",
            ));
        }
        // The Keychain store keys items with the serial rule, so stricter than the schema.
        if validate_printer_serial(acct).is_err() {
            return Err(err(
                "keychain_account must also be 4..=64 of [a-z0-9_-] (Keychain item key rule)",
            ));
        }
    }
    if p.vortek_hotends.is_some_and(|n| !(1..=12).contains(&n)) {
        return Err(err("vortek_hotends must be 1..=12"));
    }
    if p.ams_units.is_some_and(|n| n > 4) {
        return Err(err("ams_units must be 0..=4"));
    }
    if p.machine_profile
        .as_ref()
        .is_some_and(|m| m.is_empty() || m.len() > 256)
    {
        return Err(err("machine_profile must be 1..=256 bytes"));
    }
    Ok(PrinterProfile {
        name: p.label.unwrap_or_else(|| id.to_string()),
        id,
        serial: p.serial,
        model: PrinterModel::parse(&p.model),
        backend: p.backend,
        lan_ip: p.lan_ip,
        mqtt_port: p.mqtt_port.unwrap_or(DEFAULT_MQTT_PORT),
        ftps_port: p.ftps_port.unwrap_or(DEFAULT_FTPS_PORT),
        camera_port: p.camera_port,
        tls_cert_sha256: p.tls_cert_sha256,
        keychain_account: p.keychain_account,
    })
}

/// Fails with `ConfigError` unless `value` is in `lo..=hi`.
fn in_range(field: &str, value: u64, lo: u64, hi: u64) -> Result<(), PrintError> {
    if (lo..=hi).contains(&value) {
        return Ok(());
    }
    Err(PrintError::ConfigError(format!(
        "{field} must be {lo}..={hi} (got {value})"
    )))
}

/// Fails with `ConfigError` unless an optional string is `1..=max` bytes.
fn opt_len(field: &str, value: Option<&String>, max: usize) -> Result<(), PrintError> {
    match value {
        Some(v) if v.is_empty() || v.len() > max => Err(PrintError::ConfigError(format!(
            "{field} must be 1..={max} bytes"
        ))),
        _ => Ok(()),
    }
}

impl FleetConfig {
    /// Parses and validates a `print.toml` document (capped at `MAX_CONFIG_TOML_BYTES`).
    pub fn from_toml(raw: &str) -> Result<Self, PrintError> {
        if raw.len() > MAX_CONFIG_TOML_BYTES {
            return Err(PrintError::ConfigError(format!(
                "fleet configuration exceeds maximum size of {MAX_CONFIG_TOML_BYTES} bytes (got {})",
                raw.len()
            )));
        }
        let config: Self =
            toml::from_str(raw).map_err(|err| PrintError::ConfigError(err.to_string()))?;
        config.validate()?;
        Ok(config)
    }

    /// Pure invariant check: schema version, section bounds and consts, ID/serial uniqueness,
    /// profile fields, TLS pin format, strict LAN addressing, and `default_printer` resolution.
    pub fn validate(&self) -> Result<(), PrintError> {
        self.validate_sections()?;
        let strict_guard = LanGuard::strict();
        let mut seen_ids = HashSet::with_capacity(self.printers.len());
        let mut seen_serials = HashSet::with_capacity(self.printers.len());

        for profile in &self.printers {
            if !seen_ids.insert(&profile.id) {
                return Err(PrintError::ConfigError(format!(
                    "duplicate printer id in fleet configuration: {}",
                    profile.id
                )));
            }

            if profile.name.trim().is_empty() {
                return Err(PrintError::ConfigError(format!(
                    "printer '{}' name must not be empty",
                    profile.id
                )));
            }

            validate_printer_serial(&profile.serial).map_err(|err| {
                PrintError::ConfigError(format!("printer '{}': {err}", profile.id))
            })?;

            if !seen_serials.insert(profile.serial.as_str()) {
                return Err(PrintError::ConfigError(format!(
                    "duplicate printer serial in fleet configuration: {}",
                    profile.serial
                )));
            }

            if let PrinterModel::Unknown(ref raw_model) = profile.model
                && raw_model.trim().is_empty()
            {
                return Err(PrintError::ConfigError(format!(
                    "printer '{}' model must not be empty",
                    profile.id
                )));
            }

            strict_guard
                .validate_ip(IpAddr::V4(profile.lan_ip.addr()))
                .map_err(|err| {
                    PrintError::ConfigError(format!(
                        "printer '{}' lan_ip failed strict LAN guard: {err}",
                        profile.id
                    ))
                })?;

            if let Some(ref pin) = profile.tls_cert_sha256
                && (pin.len() != SHA256_HEX_LEN || !pin.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(PrintError::ConfigError(format!(
                    "printer '{}' tls_cert_sha256 must be exactly {SHA256_HEX_LEN} hex characters",
                    profile.id
                )));
            }
        }

        if let Some(ref default_id) = self.default_printer
            && !seen_ids.contains(default_id)
        {
            return Err(PrintError::ConfigError(format!(
                "default_printer '{default_id}' does not match any configured printer"
            )));
        }

        Ok(())
    }

    /// Checks `schema_version` and the `[safety]`, `[daemon]` and `[slicer]` schema bounds.
    fn validate_sections(&self) -> Result<(), PrintError> {
        if self.schema_version != PRINT_SCHEMA_VERSION {
            return Err(PrintError::ConfigError(format!(
                "schema_version must be {PRINT_SCHEMA_VERSION} (got {})",
                self.schema_version
            )));
        }
        let s = &self.safety;
        if !s.lan_only || s.allow_public_ips || !s.require_approval_for_physical_actions {
            return Err(PrintError::ConfigError(
                "[safety] lan_only = true, allow_public_ips = false and require_approval_for_physical_actions = true are fixed"
                    .to_owned(),
            ));
        }
        in_range("safety.approval_ttl_secs", s.approval_ttl_secs, 30, 600)?;
        let d = &self.daemon;
        opt_len("daemon.socket_path", d.socket_path.as_ref(), 512)?;
        in_range("daemon.idle_timeout_secs", d.idle_timeout_secs, 0, 86_400)?;
        in_range(
            "daemon.camera_frame_max_bytes",
            d.camera_frame_max_bytes,
            65_536,
            8_388_608,
        )?;
        in_range(
            "daemon.connect_timeout_ms",
            d.connect_timeout_ms,
            250,
            15_000,
        )?;
        let sl = &self.slicer;
        for (field, value, max) in [
            ("slicer.binary_path", &sl.binary_path, 512),
            ("slicer.profiles_dir", &sl.profiles_dir, 512),
            ("slicer.output_dir", &sl.output_dir, 512),
            (
                "slicer.default_machine_profile",
                &sl.default_machine_profile,
                256,
            ),
            (
                "slicer.default_process_profile",
                &sl.default_process_profile,
                256,
            ),
            (
                "slicer.default_filament_profile",
                &sl.default_filament_profile,
                256,
            ),
        ] {
            opt_len(field, value.as_ref(), max)?;
        }
        in_range("slicer.timeout_secs", sl.timeout_secs, 10, 1800)
    }
}
