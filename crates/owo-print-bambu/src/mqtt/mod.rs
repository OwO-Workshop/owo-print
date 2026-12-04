// SPDX-License-Identifier: Apache-2.0

//! Bambu Lab LAN-mode MQTT over TLS (`:8883`) protocol modules and constants.

use owo_print_core::{PrintError, validate_printer_serial};

pub mod client;
pub mod commands;
pub mod schema;

/// Standard Bambu Lab LAN MQTT-over-TLS broker port.
pub const BAMBU_MQTT_PORT: u16 = 8883;

/// Fixed MQTT username required by Bambu Lab LAN brokers.
pub const BAMBU_MQTT_USERNAME: &str = "bblp";

/// Maximum MQTT packet size (256 KiB) to accommodate full H2C `pushall` snapshots.
pub const MQTT_MAX_PACKET_BYTES: usize = 256 * 1024;

/// Default MQTT keep-alive interval in seconds.
pub const MQTT_KEEP_ALIVE_SECS: u64 = 15;

/// Initial reconnect backoff delay in milliseconds.
pub const INITIAL_RECONNECT_BACKOFF_MS: u64 = 250;

/// Maximum exponential reconnect backoff delay in milliseconds.
pub const MAX_RECONNECT_BACKOFF_MS: u64 = 10_000;

/// HMS `attr` field for Bambu ACS command verification failure (`0500-0500-0001-0007`).
pub const HMS_ACS_COMMAND_VERIFICATION_ATTR: u64 = 0x0500_0500;

/// HMS `code` field for Bambu ACS command verification failure (`0500-0500-0001-0007`).
pub const HMS_ACS_COMMAND_VERIFICATION_CODE: u64 = 0x0001_0007;

/// Builds the Bambu MQTT telemetry report topic (`device/<serial>/report`) after serial validation.
pub fn report_topic(serial: &str) -> Result<String, PrintError> {
    validate_printer_serial(serial)?;
    Ok(format!("device/{serial}/report"))
}

/// Builds the Bambu MQTT command request topic (`device/<serial>/request`) after serial validation.
pub fn request_topic(serial: &str) -> Result<String, PrintError> {
    validate_printer_serial(serial)?;
    Ok(format!("device/{serial}/request"))
}
