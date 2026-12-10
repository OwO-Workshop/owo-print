// SPDX-License-Identifier: Apache-2.0

//! Non-secret `~/.config/owo/print.toml` loader matching `.owo-spec/schemas/v1/print.schema.json`:
//! `schema_version`, `default_printer`, `[safety]`, `[daemon]`, `[slicer]` and a
//! `[printers.<id>]` map. Access Codes are never accepted here.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize};

use crate::credentials::validate_printer_serial;
use crate::domain::{PrinterId, PrinterModel};
use crate::error::PrintError;
use crate::lan_guard::{LanGuard, LanIp};
use crate::mux_bridge::MuxBridgeConfig;
use crate::terminal_bridge::TerminalBridgeConfig;

/// Maximum accepted byte size of a fleet configuration TOML document (256 KiB).
pub const MAX_CONFIG_TOML_BYTES: usize = 256 * 1024;

/// The only `schema_version` this loader accepts.
pub const PRINT_SCHEMA_VERSION: u32 = 1;

/// Maximum number of configured `[slicer].allowed_input_roots` entries.
pub const MAX_ALLOWED_INPUT_ROOTS: usize = 16;

/// Maximum byte length of a configured workspace or slicer path.
const MAX_CONFIG_PATH_BYTES: usize = 512;

/// Sensitive macOS/Unix system prefixes refused as workspace input roots or slicer data dirs.
const SENSITIVE_SYSTEM_DIRS: [&str; 10] = [
    "/System",
    "/etc",
    "/private/etc",
    "/var",
    "/private/var",
    "/usr",
    "/bin",
    "/sbin",
    "/Library",
    "/dev",
];

/// Returns `true` when `path` is `/` or equal to / nested under a sensitive system directory.
#[must_use]
pub fn is_sensitive_system_dir(path: &Path) -> bool {
    path == Path::new("/")
        || SENSITIVE_SYSTEM_DIRS
            .iter()
            .any(|dir| path.starts_with(dir))
}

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
    /// Pick by model: RTSPS for H2C/H2D/X1, legacy JPEG for P1/A1.
    #[default]
    Auto,
    /// RTSPS on `:322`.
    Rtsps322,
    /// JPEG-over-TLS on `:6000`.
    LegacyJpeg6000,
}

/// LAN protocol adapter a printer profile asks for (`printerProfile.backend`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PrinterBackendKind {
    /// Bambu LAN Only + Developer Mode: MQTT `:8883`, FTPS `:990`, local camera.
    BambuLan,
    /// Accepted by the schema; `owo-printd` registers no backend for it yet.
    KlipperMoonraker,
}

/// Headless slicer CLI named by `[slicer].backend`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SlicerBackendKind {
    /// OrcaSlicer CLI (the schema default).
    #[default]
    OrcaSlicer,
    /// BambuStudio CLI.
    BambuStudio,
}

/// Non-secret LAN printer profile. Access codes are strictly prohibited here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrinterProfile {
    /// Key under `[printers.<id>]`.
    pub id: PrinterId,
    /// Display name: `label`, or the id when unset.
    pub name: String,
    /// Device serial; scopes the MQTT topics and, by default, the Keychain lookup.
    pub serial: String,
    /// Hardware model; picks temperature caps and the camera transport.
    pub model: PrinterModel,
    /// Protocol adapter; only `BambuLan` gets a live backend.
    pub backend: PrinterBackendKind,
    /// Pinned LAN IPv4 literal, already through the strict `LanGuard`.
    pub lan_ip: LanIp,
    /// MQTT-over-TLS port; `8883` unless the profile overrides it.
    pub mqtt_port: u16,
    /// Implicit FTPS port; `990` unless the profile overrides it.
    pub ftps_port: u16,
    /// Explicit camera port; `None` uses the model's transport default (`:322` or `:6000`),
    /// or `:443` (the webcam's TLS front) on a `klipper-moonraker` printer.
    pub camera_port: Option<u16>,
    /// Pinned 64-hex SHA-256 of the printer's TLS leaf cert; `None` means trust on first use.
    pub tls_cert_sha256: Option<String>,
    /// Keychain lookup key for the Access Code; `None` looks it up by `serial`.
    pub keychain_account: Option<String>,
    /// Vortek rack hotends the printer must report before a plate is planned (`1..=12`).
    pub vortek_hotends: Option<u8>,
    /// AMS units the printer must report before a plate is planned (`0..=4`).
    pub ams_units: Option<u8>,
    /// Machine preset file under `[slicer].profiles_dir`, overriding `default_machine_profile`.
    pub machine_profile: Option<String>,
}

/// `[safety]`: LAN-only hard invariants plus opt-in approval settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SafetyConfig {
    /// Must be `true`; present only so a file stating it parses.
    pub lan_only: bool,
    /// Must be `false`; present only so a file stating it parses.
    pub allow_public_ips: bool,
    /// Opt-in escalation (default `false`): when `true`, escalates all 10 physical/plate-gate
    /// tools to `prompt-user` Micro-Approval Cards even if `mcp-policy.toml` is absent.
    pub require_approval_for_physical_actions: bool,
    /// Lifetime of a staged Micro-Approval Card, `30..=600` s.
    pub approval_ttl_secs: u64,
    /// Opt-in (default `false`): when `true`, start and resume require a live bed frame.
    pub require_live_bed_frame: bool,
}

impl Default for SafetyConfig {
    fn default() -> Self {
        Self {
            lan_only: true,
            allow_public_ips: false,
            require_approval_for_physical_actions: false,
            approval_ttl_secs: 180,
            require_live_bed_frame: false,
        }
    }
}

/// `[daemon]`: `owo-printd` socket, idle and connection bounds.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DaemonConfig {
    /// Moves the control socket; `owo-printd` refuses a relative, `..` or symlinked path
    /// (`Paths::with_socket_path`). Only the socket's own dir is held to `0700`, so keep it
    /// under a tree other users can't write.
    pub socket_path: Option<String>,
    /// Idle seconds before a printer's MQTT connection is dropped; `0` keeps it open.
    /// (The schema describes daemon auto-exit; owo-printd never auto-exits.)
    pub idle_timeout_secs: u64,
    /// Largest camera frame a snapshot writes, `65_536..=8_388_608` bytes.
    pub camera_frame_max_bytes: u64,
    /// Bound on a lazy MQTT connect plus the wait for the first report, `250..=15_000` ms.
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
    /// Slicer kind; used only together with `binary_path`, otherwise discovery is automatic.
    pub backend: SlicerBackendKind,
    /// Explicit slicer CLI path, validated by slicer discovery.
    pub binary_path: Option<String>,
    /// Absolute dir the `cad_to_plate` preset files below must resolve inside.
    pub profiles_dir: Option<String>,
    /// Machine preset file under `profiles_dir` for `cad_to_plate`.
    pub default_machine_profile: Option<String>,
    /// Process preset file under `profiles_dir` for `cad_to_plate`.
    pub default_process_profile: Option<String>,
    /// Filament preset file under `profiles_dir` for `cad_to_plate`.
    pub default_filament_profile: Option<String>,
    /// Parsed and length-checked; slices always land in the private `slices/` dir.
    pub output_dir: Option<String>,
    /// Slice timeout handed to the CLI slicer, `10..=1800` s.
    pub timeout_secs: u64,
    /// Additional non-symlink absolute workspace directories allowed alongside `$HOME` for
    /// model/manifest inputs.
    pub allowed_input_roots: Vec<PathBuf>,
    /// Optional isolated slicer configuration directory passed via `--datadir`.
    pub data_dir: Option<PathBuf>,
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
            allowed_input_roots: Vec::new(),
            data_dir: None,
        }
    }
}

/// Top-level non-secret `print.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetConfig {
    /// Required; only [`PRINT_SCHEMA_VERSION`] is accepted.
    pub schema_version: u32,
    /// Printer marked default in `list_printers`; must name a configured printer.
    #[serde(default)]
    pub default_printer: Option<PrinterId>,
    /// `[safety]`, defaulted when absent.
    #[serde(default)]
    pub safety: SafetyConfig,
    /// `[daemon]`, defaulted when absent.
    #[serde(default)]
    pub daemon: DaemonConfig,
    /// `[slicer]`, defaulted when absent.
    #[serde(default)]
    pub slicer: SlicerConfig,
    /// `[mux_bridge]`, defaulted to `enabled = false` (fail-closed) when absent.
    #[serde(default)]
    pub mux_bridge: MuxBridgeConfig,
    /// `[terminal_bridge]`, defaulted to `enabled = false` (fail-closed) when absent.
    #[serde(default)]
    pub terminal_bridge: TerminalBridgeConfig,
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
            mux_bridge: MuxBridgeConfig::default(),
            terminal_bridge: TerminalBridgeConfig::default(),
            printers: Vec::new(),
        }
    }
}

/// Wire shape of one `[printers.<id>]` table (`$defs.printerProfile`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
///
/// Fields mirror the schema one to one; `deny_unknown_fields` is what rejects an
/// `access_code` or any other secret pasted into the file.
struct PrinterProfileToml {
    /// Display name, `1..=64` characters.
    label: Option<String>,
    /// Pinned LAN IPv4; deserializing runs the strict `LanGuard`.
    lan_ip: LanIp,
    /// Device serial, checked by `validate_printer_serial` in `FleetConfig::validate`.
    serial: String,
    /// One of `SCHEMA_MODELS`.
    model: String,
    /// Protocol adapter enum.
    backend: PrinterBackendKind,
    /// Accepted for schema conformance; Developer Mode is detected live from the printer's
    /// MQTT rejection instead.
    #[serde(rename = "developer_mode")]
    _developer_mode: Option<bool>,
    /// MQTT port override, `1..=65535`.
    mqtt_port: Option<u16>,
    /// FTPS port override, `1..=65535`.
    ftps_port: Option<u16>,
    /// Camera port override, `1..=65535`.
    camera_port: Option<u16>,
    /// Optional 64-hex TLS pin, checked in `FleetConfig::validate`.
    tls_cert_sha256: Option<String>,
    /// Keychain lookup key; must meet both the schema and the Keychain item-key rule.
    keychain_account: Option<String>,
    /// Range-checked, `1..=12`.
    vortek_hotends: Option<u8>,
    /// Range-checked, `0..=4`.
    ams_units: Option<u8>,
    /// Length-checked, `1..=256` bytes.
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
///
/// `name` falls back to the id and unset ports to `8883` / `990`. Fails with a message naming
/// the printer and the first rule broken; serial, pin and LAN checks run later in `validate`.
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
        vortek_hotends: p.vortek_hotends,
        ams_units: p.ams_units,
        machine_profile: p.machine_profile,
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

/// Validates a configured workspace or slicer data directory path lexically: absolute, bounded,
/// free of `..` and control bytes, and outside `/` and sensitive system directories.
fn validate_workspace_dir(field: &str, path: &Path) -> Result<(), PrintError> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_CONFIG_PATH_BYTES
        || bytes.iter().any(|&b| b < 0x20 || b == 0x7F)
    {
        return Err(PrintError::ConfigError(format!(
            "{field} must be 1..={MAX_CONFIG_PATH_BYTES} bytes without control characters"
        )));
    }
    if !path.is_absolute() {
        return Err(PrintError::ConfigError(format!(
            "{field} must be an absolute path"
        )));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(PrintError::ConfigError(format!(
            "{field} must not contain '..' path traversal"
        )));
    }
    if is_sensitive_system_dir(path) {
        return Err(PrintError::ConfigError(format!(
            "{field} must not point to '/' or a sensitive system directory"
        )));
    }
    Ok(())
}

impl FleetConfig {
    /// Parses and validates a `print.toml` document (capped at `MAX_CONFIG_TOML_BYTES`).
    ///
    /// Validated but not consumed: `[slicer].output_dir`, since slices always land in the
    /// private `slices/` dir.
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
        if !s.lan_only || s.allow_public_ips {
            return Err(PrintError::ConfigError(
                "[safety] lan_only = true and allow_public_ips = false are fixed".to_owned(),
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
        in_range("slicer.timeout_secs", sl.timeout_secs, 10, 1800)?;
        if sl.allowed_input_roots.len() > MAX_ALLOWED_INPUT_ROOTS {
            return Err(PrintError::ConfigError(format!(
                "slicer.allowed_input_roots may contain at most {MAX_ALLOWED_INPUT_ROOTS} entries (got {})",
                sl.allowed_input_roots.len()
            )));
        }
        for root in &sl.allowed_input_roots {
            validate_workspace_dir("slicer.allowed_input_roots", root)?;
        }
        if let Some(ref data_dir) = sl.data_dir {
            validate_workspace_dir("slicer.data_dir", data_dir)?;
        }
        self.mux_bridge.validate()?;
        self.terminal_bridge.validate()
    }
}
