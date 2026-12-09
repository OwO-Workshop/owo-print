// SPDX-License-Identifier: Apache-2.0

//! Fail-closed macOS `AF_UNIX` peer credential verification backed by `.owo-spec/crates/owo-ctl`.

use std::os::fd::RawFd;

pub use owo_ctl::{
    CallerOrigin, INVALID_AUDIT_TOKEN, VerifiedPeer as PeerCredentials, validate_audit_token_fields,
};

use crate::ipc::error::IpcError;

/// Verifies peer credentials on a connected `AF_UNIX` socket with fail-closed `getpeereid`,
/// `LOCAL_PEERPID`, and `LOCAL_PEERTOKEN` cross-checks.
pub fn verify_peer(fd: RawFd) -> Result<PeerCredentials, IpcError> {
    owo_ctl::verify_peer(fd).map_err(Into::into)
}
