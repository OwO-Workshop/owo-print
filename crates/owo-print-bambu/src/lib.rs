// SPDX-License-Identifier: Apache-2.0

//! LAN-only Bambu Lab MQTT-over-TLS (`:8883`) telemetry & command client and pinned TLS verifier.

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod mqtt;
pub mod tls;

pub use mqtt::client::{BambuMqttClient, BambuMqttConfig, MqttSessionError};
pub use mqtt::commands::{
    LIGHT_NODE_CHAMBER, LIGHT_NODE_CHAMBER_2, LIGHT_NODE_WORK, build_command_bytes,
    build_command_json, validate_ams_mapping_preflight,
};
pub use mqtt::schema::{
    MAX_REPORT_PAYLOAD_BYTES, ReportOutcome, apply_report_patch, format_hms_code,
};
pub use mqtt::{
    BAMBU_MQTT_PORT, BAMBU_MQTT_USERNAME, HMS_ACS_COMMAND_VERIFICATION_ATTR,
    HMS_ACS_COMMAND_VERIFICATION_CODE, INITIAL_RECONNECT_BACKOFF_MS, MAX_RECONNECT_BACKOFF_MS,
    MQTT_KEEP_ALIVE_SECS, MQTT_MAX_PACKET_BYTES, report_topic, request_topic,
};
pub use tls::{
    PinnedLanCertVerifier, SHA256_FINGERPRINT_HEX_LEN, TlsPinMismatchRecord, build_lan_tls_config,
    constant_time_eq_32, lan_crypto_provider, parse_sha256_hex, sha256_hex,
};
