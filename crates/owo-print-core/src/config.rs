// SPDX-License-Identifier: Apache-2.0

//! Non-secret core printer fleet profile configuration (`PRINT-01`).
//!
//! Full `~/.config/owo/print.toml` (`schemas/v1/print.schema.json`) overlay fields
//! (`schema_version`, `[safety]`, `[daemon]`, `[slicer]`) land in `PRINT-06`/`PRINT-09`.

use std::collections::HashSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::credentials::validate_printer_serial;
use crate::domain::{PrinterId, PrinterModel};
use crate::error::PrintError;
use crate::lan_guard::{LanGuard, LanIp};

/// Maximum accepted byte size of a fleet configuration TOML document (256 KiB).
pub const MAX_CONFIG_TOML_BYTES: usize = 256 * 1024;

/// Required hexadecimal string length of a pinned SHA-256 TLS certificate fingerprint.
const SHA256_HEX_LEN: usize = 64;

/// Local camera stream transport protocol selection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CameraProtocol {
    #[default]
    Auto,
    Rtsps322,
    LegacyJpeg6000,
}

/// Non-secret LAN printer profile. Access codes are strictly prohibited here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrinterProfile {
    pub id: PrinterId,
    pub name: String,
    pub serial: String,
    pub model: PrinterModel,
    pub lan_ip: LanIp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_sha256: Option<String>,
    #[serde(default)]
    pub camera_mode: CameraProtocol,
}

/// Top-level non-secret fleet configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_printer: Option<PrinterId>,
    #[serde(default)]
    pub printers: Vec<PrinterProfile>,
}

impl FleetConfig {
    /// Parses and validates a fleet configuration from TOML (capped at `MAX_CONFIG_TOML_BYTES`).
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

    /// Validates and serializes this fleet configuration to pretty TOML.
    pub fn to_toml(&self) -> Result<String, PrintError> {
        self.validate()?;
        toml::to_string_pretty(self).map_err(|err| PrintError::ConfigError(err.to_string()))
    }

    /// Pure invariant check covering ID/serial uniqueness, profile fields, model validity,
    /// TLS pin format, strict LAN addressing, and `default_printer` resolution.
    pub fn validate(&self) -> Result<(), PrintError> {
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
}
