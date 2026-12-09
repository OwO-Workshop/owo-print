// SPDX-License-Identifier: Apache-2.0

//! Peer-verified `0600` `AF_UNIX` transport (backed by `.owo-spec/crates/owo-ctl`),
//! bounded 1 MiB NDJSON framing, and Service RPC v1.
//!
//! Frame cap, method names, and JSON field names stay wire-compatible with `owo-control`'s
//! Service RPC v1 so `owo mcp --service print` can drive `owo-printd` standalone when `owod`
//! is absent.

mod error;
mod framing;
mod peer;
mod rpc;
mod transport;

pub use error::IpcError;
pub use framing::{MAX_FRAME_BYTES, read_frame, read_frame_bytes, write_frame};
pub use peer::{
    AuditToken, CallerOrigin, INVALID_AUDIT_TOKEN, PeerAuthPolicy, PeerCredentials,
    validate_audit_token_fields, verify_peer, verify_peer_with_policy,
};
pub use rpc::{
    HealthResult, HealthStatus, PingResult, RpcClient, RpcErrorObj, RpcRequest, RpcResponse,
    SERVICE_RPC_VERSION, ServiceDescribeResult, ServiceHandler, ServiceToolDef, ToolCallParams,
    ToolCallResult, ToolContent, serve_rpc_connection,
};
pub use transport::{
    LAUNCHD_CONTROL_SOCKET_NAME, MAX_SUN_PATH_BYTES, UnixIpcListener, connect_verified,
    connect_verified_with_policy, darwin_user_temp_dir, resolve_print_socket_path_with,
    validate_socket_path, verify_socket_dir, verify_socket_file,
};
