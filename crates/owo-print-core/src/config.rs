// SPDX-License-Identifier: Apache-2.0

//! Non-secret fleet configuration parsed from TOML (`~/.config/owo/print.toml`).

use std::collections::HashSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::domain::{PrinterId, PrinterModel};
use crate::error::PrintError;
use crate::lan_guard::{LanGuard, LanIp};

const MIN_SERIAL_LEN: usize = 4;
const MAX_SERIAL_LEN: usize = 64;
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
    /// Parses and validates a fleet configuration from TOML.
    pub fn from_toml(raw: &str) -> Result<Self, PrintError> {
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

    /// Pure invariant check covering ID uniqueness, profile fields, TLS pin format, strict LAN
    /// addressing, and `default_printer` resolution.
    pub fn validate(&self) -> Result<(), PrintError> {
        let strict_guard = LanGuard::strict();
        let mut seen_ids = HashSet::with_capacity(self.printers.len());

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

            if !is_valid_profile_serial(&profile.serial) {
                return Err(PrintError::ConfigError(format!(
                    "printer '{}' serial must match ^[A-Za-z0-9_-]{{4,64}}$",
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

fn is_valid_profile_serial(serial: &str) -> bool {
    (MIN_SERIAL_LEN..=MAX_SERIAL_LEN).contains(&serial.len())
        && serial
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
