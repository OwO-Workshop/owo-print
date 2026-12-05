// SPDX-License-Identifier: Apache-2.0

//! Typed error definitions for OwO Print core domain operations.

use thiserror::Error;

use crate::lan_ip::LanIpError;
use crate::printer_id::PrinterIdError;

/// Top-level error type for OwO Print core domain, firewall, config, and backend operations.
#[derive(Debug, Error)]
pub enum PrintError {
    #[error("non-LAN address rejected fail-closed: {0}")]
    NonLanAddressRejected(String),

    #[error("invalid LAN address: {0}")]
    InvalidLanAddress(String),

    #[error("invalid printer access code: {0}")]
    InvalidAccessCode(String),

    #[error("keychain error: {0}")]
    KeychainError(String),

    #[error("configuration error: {0}")]
    ConfigError(String),

    #[error("printer developer mode required: {0}")]
    DeveloperModeRequired(String),

    #[error("printer LAN liveview disabled: {0}")]
    LanLiveviewDisabled(String),

    #[error("TLS certificate pin mismatch (expected {expected}, got {actual})")]
    TlsPinMismatch { expected: String, actual: String },

    #[error("invalid AMS filament mapping: {0}")]
    InvalidAmsMapping(String),

    #[error("physical safety check rejected: {0}")]
    SafetyRejected(String),

    #[error("invalid approval id: {0}")]
    InvalidApprovalId(String),

    #[error("printer protocol error: {0}")]
    ProtocolError(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    PrinterId(#[from] PrinterIdError),

    #[error(transparent)]
    LanIp(#[from] LanIpError),
}
