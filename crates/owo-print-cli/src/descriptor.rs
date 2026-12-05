// SPDX-License-Identifier: Apache-2.0

//! `~/.config/owo/services/print.json`, matching `owo-control`'s `ServiceDescriptor`.

use std::io;

use serde::{Deserialize, Serialize};

use crate::paths::Paths;
use crate::secure_fs::write_atomic_private;

pub const SERVICE_NAME: &str = "print";

pub const SERVICE_DESCRIPTION: &str =
    "OwO Print local LAN-only 3D printer control daemon (Service RPC v1)";

/// Discovery record read by `owo mcp` (`collect_service_sockets`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceDescriptor {
    pub service: String,
    pub socket_path: String,
    #[serde(default)]
    pub description: Option<String>,
}

/// Atomically writes the `0600` descriptor inside a `0700` `services/` dir.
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
