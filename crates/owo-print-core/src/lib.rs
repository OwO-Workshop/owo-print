// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust domain primitives, fail-closed LAN firewall guards, Keychain credentials,
//! configuration schemas, and backend traits for OwO Print.

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod backend;
pub mod config;
pub mod credentials;
pub mod domain;
pub mod error;
pub mod lan_guard;
pub mod lan_ip;
pub mod printer_id;

pub use backend::{CameraFrameStream, PrinterBackend, ProgressCallback};
pub use config::{CameraProtocol, FleetConfig, PrinterProfile};
#[cfg(target_os = "macos")]
pub use credentials::MacOsKeychainStore;
pub use credentials::{
    AccessCode, CredentialStore, DEFAULT_KEYCHAIN_SERVICE, InMemoryCredentialStore,
};
pub use error::PrintError;
pub use lan_guard::{LanGuard, LanIp, LanSocketAddr};
pub use lan_ip::{LanIpError, LanIpValidator, LanPrinterIp};
pub use printer_id::{PrinterId, PrinterIdError};
