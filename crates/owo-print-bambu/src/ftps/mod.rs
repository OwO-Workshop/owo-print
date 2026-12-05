// SPDX-License-Identifier: Apache-2.0

//! Bambu Lab LAN-only Implicit FTPS (`:990`) `.gcode.3mf` validation and upload client.

pub mod client;
pub mod validate;

pub use client::{BambuFtpsConfig, BambuFtpsUploader, parse_pasv_response};
pub use validate::{
    MAX_REMOTE_SEGMENT_LEN, ResolvedUploadTarget, Validated3mfMeta, resolve_upload_paths,
    sanitize_remote_dir, sanitize_remote_filename, validate_3mf_bytes, validate_3mf_file,
};

/// Standard Bambu Lab LAN Implicit FTPS port (`vsftpd` over immediate TLS).
pub const BAMBU_FTPS_PORT: u16 = 990;

/// Fixed FTPS login username required by Bambu Lab LAN printers.
pub const BAMBU_FTPS_USERNAME: &str = "bblp";

/// Default 1-based plate index validated inside `.gcode.3mf` archives.
pub const DEFAULT_PLATE_INDEX: u32 = 1;

/// Chunk size (64 KiB) used when streaming `.gcode.3mf` bytes over the FTPS data channel.
pub const FTPS_UPLOAD_CHUNK_BYTES: usize = 64 * 1024;

/// Default network I/O timeout in seconds for FTPS control and data channel operations.
pub const FTPS_IO_TIMEOUT_SECS: u64 = 30;

/// Largest `NLST` listing read from the data channel (256 KiB).
pub const FTPS_MAX_LIST_BYTES: usize = 256 * 1024;

/// Most file names `BambuFtpsUploader::list_files` returns.
pub const FTPS_MAX_LIST_ENTRIES: usize = 1024;
