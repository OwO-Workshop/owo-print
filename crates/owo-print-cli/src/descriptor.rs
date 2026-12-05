// SPDX-License-Identifier: Apache-2.0

//! `~/.config/owo/services/print.json`, matching `owo-control`'s `ServiceDescriptor`.

use std::io;

use serde::{Deserialize, Serialize};

use crate::paths::Paths;
use crate::secure_fs::write_atomic_private;

/// Service key `owo mcp` routes `owo_print_*` tools under; also the descriptor file stem.
pub const SERVICE_NAME: &str = "print";

/// Human-readable summary written into the descriptor.
pub const SERVICE_DESCRIPTION: &str =
    "OwO Print local LAN-only 3D printer control daemon (Service RPC v1)";

/// Discovery record read by `owo mcp` (`collect_service_sockets`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceDescriptor {
    /// Service name; always `SERVICE_NAME` for this daemon.
    pub service: String,
    /// The daemon's `control.sock`: `~/…` for the real home (expanded by `owo-control`),
    /// else absolute.
    pub socket_path: String,
    /// Optional summary; absent in older descriptors, hence `serde(default)`.
    #[serde(default)]
    pub description: Option<String>,
}

/// Atomically writes the `0600` descriptor inside a `0700` `services/` dir.
///
/// Returns the record written. Fails with the `io::Error` from serialization or
/// `write_atomic_private` (which refuses symlinks and foreign-owned dirs).
pub fn write_descriptor(paths: &Paths) -> io::Result<ServiceDescriptor> {
    let descriptor = ServiceDescriptor {
        service: SERVICE_NAME.to_owned(),
        socket_path: paths.socket_display(),
        description: Some(SERVICE_DESCRIPTION.to_owned()),
    };
    let mut json = serde_json::to_vec_pretty(&descriptor)?;
    json.push(b'\n');
    write_atomic_private(&paths.service_descriptor(), &json)?;
    Ok(descriptor)
}
