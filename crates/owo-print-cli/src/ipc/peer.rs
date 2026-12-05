// SPDX-License-Identifier: Apache-2.0

//! macOS `AF_UNIX` peer credential verification (`getpeereid`, `LOCAL_PEERPID`, `LOCAL_PEERTOKEN`).

use std::os::fd::RawFd;

use crate::ipc::error::IpcError;

// macOS <sys/un.h> SOL_LOCAL socket option constants (Darwin aarch64-apple-darwin).
const LOCAL_PEERPID: libc::c_int = 0x002;
const LOCAL_PEERTOKEN: libc::c_int = 0x006;

/// Verified peer credentials extracted from a connected macOS `AF_UNIX` stream socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCredentials {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<i32>,
    /// macOS `audit_token_t` (`[u32; 8]`, 32 bytes) from `LOCAL_PEERTOKEN`.
    pub audit_token: Option<[u32; 8]>,
}

/// Verifies peer credentials on a connected macOS `AF_UNIX` socket:
/// 1. Calls `getpeereid()` and requires `peer_uid == geteuid()` (fail-closed).
/// 2. Queries `LOCAL_PEERPID` via `getsockopt(SOL_LOCAL, LOCAL_PEERPID)`.
/// 3. Queries `LOCAL_PEERTOKEN` (`audit_token_t`) via `getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)`.
pub fn verify_peer(fd: RawFd) -> Result<PeerCredentials, IpcError> {
    let mut peer_uid: libc::uid_t = 0;
    let mut peer_gid: libc::gid_t = 0;

    // SAFETY: `peer_uid` and `peer_gid` are valid stack pointers; `fd` is a connected socket fd.
    let rc = unsafe { libc::getpeereid(fd, &mut peer_uid, &mut peer_gid) };
    if rc != 0 {
        return Err(IpcError::PeerVerification(format!(
            "getpeereid() failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    // SAFETY: `geteuid()` is infallible and thread-safe.
    let expected_uid = unsafe { libc::geteuid() };
    if peer_uid != expected_uid {
        return Err(IpcError::PeerUidMismatch {
            peer_uid,
            expected_uid,
        });
    }

    let mut pid_val: libc::pid_t = 0;
    let mut pid_len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: `pid_val` and `pid_len` are valid stack pointers matching `sizeof(pid_t)`.
    let pid_rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            LOCAL_PEERPID,
            (&mut pid_val as *mut libc::pid_t).cast::<libc::c_void>(),
            &mut pid_len,
        )
    };
    let pid =
        if pid_rc == 0 && pid_len as usize == std::mem::size_of::<libc::pid_t>() && pid_val > 0 {
            Some(pid_val)
        } else {
            None
        };

    let mut token_val: [u32; 8] = [0u32; 8];
    let mut token_len = std::mem::size_of::<[u32; 8]>() as libc::socklen_t;
    // SAFETY: `token_val` matches Darwin `audit_token_t` (`unsigned int val[8]`, 32 bytes).
    let token_rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            LOCAL_PEERTOKEN,
            token_val.as_mut_ptr().cast::<libc::c_void>(),
            &mut token_len,
        )
    };
    let audit_token = if token_rc == 0 && token_len as usize == std::mem::size_of::<[u32; 8]>() {
        Some(token_val)
    } else {
        None
    };

    Ok(PeerCredentials {
        uid: peer_uid,
        gid: peer_gid,
        pid,
        audit_token,
    })
}
