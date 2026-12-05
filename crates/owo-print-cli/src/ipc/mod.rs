// SPDX-License-Identifier: Apache-2.0

//! In-repo, wire-compatible port of `owo-control`'s `owo-ipc`: peer-verified `0600`
//! `AF_UNIX` transport, bounded 1 MiB NDJSON framing, and Service RPC v1.
//!
//! Ported rather than depended on because `owo-ipc` is unpublished and `deny.toml` forbids
//! git sources. Frame cap, method names, and JSON field names must stay identical so
//! `owo mcp --service print` can drive `owo-printd`.

mod error;
mod framing;
mod peer;
mod rpc;
mod transport;

pub use error::IpcError;
pub use framing::{MAX_FRAME_BYTES, read_frame, read_frame_bytes, write_frame};
pub use peer::{PeerCredentials, verify_peer};
pub use rpc::{
    HealthResult, HealthStatus, PingResult, RpcClient, RpcErrorObj, RpcRequest, RpcResponse,
    SERVICE_RPC_VERSION, ServiceDescribeResult, ServiceHandler, ServiceToolDef, ToolCallParams,
    ToolCallResult, ToolContent, serve_rpc_connection,
};
pub use transport::{
    MAX_SUN_PATH_BYTES, UnixIpcListener, connect_verified, validate_socket_path, verify_socket_dir,
    verify_socket_file,
};
