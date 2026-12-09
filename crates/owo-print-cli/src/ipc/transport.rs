// SPDX-License-Identifier: Apache-2.0

//! `0700` dir / `0600` socket listener, verified client connect, and `launchd` socket activation
//! backed by `.owo-spec/crates/owo-ctl`.

use std::ffi::CString;
use std::fs::{self, File};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

pub use owo_ctl::{MAX_SUN_PATH_BYTES, darwin_user_temp_dir};

use crate::ipc::error::IpcError;
use crate::ipc::peer::{PeerAuthPolicy, PeerCredentials, verify_peer_with_policy};

/// `launchd` plist `Sockets` dictionary key for `owo-printd`'s control socket.
pub const LAUNCHD_CONTROL_SOCKET_NAME: &str = "OwoPrintControlSocket";

/// Serializes `umask` changes around `bind()`, since the umask is process-wide state.
static UMASK_LOCK: Mutex<()> = Mutex::new(());

/// Validates a Unix socket path against traversal (`..`), NUL/control bytes, and macOS `sun_path` cap.
pub fn validate_socket_path(path: &Path) -> Result<(), IpcError> {
    owo_ctl::validate_socket_path(path).map_err(Into::into)
}

/// Verifies that a socket parent directory is non-symlink, owned by `geteuid()`, and mode `0700`.
pub fn verify_socket_dir(dir: &Path) -> Result<(), IpcError> {
    owo_ctl::verify_socket_dir(dir).map_err(Into::into)
}

/// Verifies an existing socket path via `lstat`: non-symlink, `S_IFSOCK`, owned by `geteuid()`, `0600`.
pub fn verify_socket_file(path: &Path) -> Result<(), IpcError> {
    owo_ctl::verify_socket_file(path).map_err(Into::into)
}

/// Resolves `owo-printd`'s control socket path per `SPEC.md` §2.1:
/// 1. Explicit `[daemon].socket_path` override (must satisfy `SUN_LEN <= 103`, never silently redirected).
/// 2. Primary default `~/Library/Application Support/owo/print/control.sock` if `<= 103` bytes.
/// 3. `<confstr(_CS_DARWIN_USER_TEMP_DIR)>/owo/print/control.sock` fallback on macOS.
pub fn resolve_print_socket_path_with(
    explicit: Option<&Path>,
    primary: &Path,
    darwin_tmp: Option<&Path>,
) -> Result<PathBuf, IpcError> {
    if let Some(path) = explicit
        && !path.as_os_str().is_empty()
    {
        validate_socket_path(path)?;
        return Ok(path.to_path_buf());
    }

    if primary.as_os_str().as_bytes().len() <= MAX_SUN_PATH_BYTES {
        validate_socket_path(primary)?;
        return Ok(primary.to_path_buf());
    }

    if let Some(tmp_dir) = darwin_tmp
        && !tmp_dir.as_os_str().is_empty()
    {
        let fallback = tmp_dir.join("owo").join("print").join("control.sock");
        validate_socket_path(&fallback)?;
        return Ok(fallback);
    }

    Err(IpcError::InvalidPath {
        path: primary.display().to_string(),
        reason: format!(
            "socket path exceeds {MAX_SUN_PATH_BYTES}-byte sun_path limit with no valid _CS_DARWIN_USER_TEMP_DIR fallback"
        ),
    })
}

fn acquire_lock_file(lock_path: &Path) -> Result<File, IpcError> {
    let c_path =
        CString::new(lock_path.as_os_str().as_bytes()).map_err(|_| IpcError::InvalidPath {
            path: lock_path.display().to_string(),
            reason: "lock path contains NUL byte".into(),
        })?;

    // SAFETY: `c_path` is NUL-terminated; `O_NOFOLLOW` refuses symlinks; mode is `0o600`.
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if raw_fd < 0 {
        let source = std::io::Error::last_os_error();
        if source.raw_os_error() == Some(libc::ELOOP) {
            return Err(IpcError::SymlinkRefused(lock_path.to_path_buf()));
        }
        return Err(IpcError::Io {
            path: lock_path.to_path_buf(),
            source,
        });
    }
    // SAFETY: `raw_fd` is a newly opened valid file descriptor.
    let file = unsafe { File::from_raw_fd(raw_fd) };

    // SAFETY: `file` is open; `fchmod` ensures `0600` even if the lock file pre-existed.
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
        return Err(IpcError::Io {
            path: lock_path.to_path_buf(),
            source: std::io::Error::last_os_error(),
        });
    }

    // SAFETY: `LOCK_EX | LOCK_NB` acquires an exclusive non-blocking advisory lock.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(IpcError::InvalidPath {
            path: lock_path.display().to_string(),
            reason: "another listener holds the exclusive socket lock".into(),
        });
    }
    Ok(file)
}

fn lock_path_for(socket_path: &Path, parent: &Path) -> PathBuf {
    let name = socket_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("control.sock");
    parent.join(format!(".{name}.lock"))
}

fn set_cloexec(fd: std::os::fd::RawFd, path: &Path) -> Result<(), IpcError> {
    // SAFETY: `F_GETFD`/`F_SETFD` with `FD_CLOEXEC` operate strictly on the valid descriptor `fd`.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(IpcError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::last_os_error(),
        });
    }
    // SAFETY: `fd` is valid and `flags | FD_CLOEXEC` is a valid descriptor flag mask.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(IpcError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::last_os_error(),
        });
    }
    Ok(())
}

/// Strict `0700`/`0600` macOS `AF_UNIX` server listener that authenticates every accepted peer.
///
/// Supports both self-bound mode (`owns_socket_file = true`, exclusive `flock`, `(dev, ino)`
/// drop guard) and `launchd` inherited-FD mode (`owns_socket_file = false`, never unlinks).
pub struct UnixIpcListener {
    listener: UnixListener,
    path: PathBuf,
    bound_id: Option<(u64, u64)>,
    owns_socket_file: bool,
    _lock_file: Option<File>,
    policy: PeerAuthPolicy,
}

impl UnixIpcListener {
    /// Binds a `0600` `AF_UNIX` socket inside a verified `0700` directory with default peer auth.
    pub fn bind(path: &Path) -> Result<Self, IpcError> {
        Self::bind_with_policy(path, PeerAuthPolicy::default())
    }

    /// Binds a `0600` `AF_UNIX` socket inside a verified `0700` directory under `policy`.
    ///
    /// Enforces `O_DIRECTORY | O_NOFOLLOW` + `fchmod(0o700)` via `owo_ctl::ensure_socket_dir`,
    /// acquires an exclusive `flock(LOCK_EX | LOCK_NB)` lock file, sets `umask(0o077)` around
    /// `bind()`, enforces `0600`, and records `(dev, ino)` so `Drop` only removes its own socket.
    pub fn bind_with_policy(path: &Path, policy: PeerAuthPolicy) -> Result<Self, IpcError> {
        validate_socket_path(path)?;
        let parent = path.parent().ok_or_else(|| IpcError::InvalidPath {
            path: path.display().to_string(),
            reason: "socket path has no parent directory".into(),
        })?;

        owo_ctl::ensure_socket_dir(parent)?;
        let lock_file = acquire_lock_file(&lock_path_for(path, parent))?;

        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(IpcError::SymlinkRefused(path.to_path_buf()));
                }
                if !meta.file_type().is_socket() {
                    return Err(IpcError::InvalidPath {
                        path: path.display().to_string(),
                        reason: "refusing to overwrite non-socket file".into(),
                    });
                }
                match UnixStream::connect(path) {
                    Ok(_) => {
                        return Err(IpcError::InvalidPath {
                            path: path.display().to_string(),
                            reason: "socket is already in use by an active listener".into(),
                        });
                    }
                    Err(_) => {
                        fs::remove_file(path).map_err(|source| IpcError::Io {
                            path: path.to_path_buf(),
                            source,
                        })?;
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(IpcError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }

        let listener = {
            let _guard = UMASK_LOCK.lock().map_err(|_| IpcError::LockPoisoned)?;
            // SAFETY: `umask()` is protected process-wide by `UMASK_LOCK` and restored immediately.
            let prev_mask = unsafe { libc::umask(0o077) };
            let bound = UnixListener::bind(path);
            // SAFETY: restores the prior process umask while holding `UMASK_LOCK`.
            unsafe {
                libc::umask(prev_mask);
            }
            bound.map_err(|source| IpcError::Io {
                path: path.to_path_buf(),
                source,
            })?
        };

        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| {
            IpcError::Io {
                path: path.to_path_buf(),
                source,
            }
        })?;
        verify_socket_file(path)?;
        let meta = fs::symlink_metadata(path).map_err(|source| IpcError::Io {
            path: path.to_path_buf(),
            source,
        })?;

        Ok(Self {
            listener,
            path: path.to_path_buf(),
            bound_id: Some((meta.dev(), meta.ino())),
            owns_socket_file: true,
            _lock_file: Some(lock_file),
            policy,
        })
    }

    /// Adopts a `launchd`-activated socket descriptor via `launch_activate_socket(name)` with
    /// `owns_socket_file = false` so `owo-printd` never unlinks the inherited socket on exit.
    pub fn from_launchd(socket_name: &str, path: &Path) -> Result<Self, IpcError> {
        let c_name = CString::new(socket_name).map_err(|_| IpcError::InvalidPath {
            path: socket_name.to_owned(),
            reason: "launchd socket name contains NUL byte".into(),
        })?;

        unsafe extern "C" {
            fn launch_activate_socket(
                name: *const libc::c_char,
                fds: *mut *mut libc::c_int,
                cnt: *mut libc::size_t,
            ) -> libc::c_int;
        }

        let mut fds_ptr: *mut libc::c_int = std::ptr::null_mut();
        let mut cnt: libc::size_t = 0;
        // SAFETY: `c_name` is a valid NUL-terminated string; `fds_ptr` and `cnt` are valid out-pointers.
        let rc = unsafe { launch_activate_socket(c_name.as_ptr(), &mut fds_ptr, &mut cnt) };
        if rc != 0 {
            if !fds_ptr.is_null() {
                // SAFETY: `fds_ptr` was allocated by `launch_activate_socket` and must be freed via `free`.
                unsafe { libc::free(fds_ptr.cast::<libc::c_void>()) };
            }
            return Err(IpcError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::from_raw_os_error(rc),
            });
        }

        let fds = if !fds_ptr.is_null() && cnt > 0 {
            // SAFETY: `launch_activate_socket` returned `rc == 0` with `cnt` valid `c_int` fds.
            let slice = unsafe { std::slice::from_raw_parts(fds_ptr, cnt) }.to_vec();
            // SAFETY: `fds_ptr` is heap-allocated by libSystem and owned by the caller to `free`.
            unsafe { libc::free(fds_ptr.cast::<libc::c_void>()) };
            slice
        } else {
            if !fds_ptr.is_null() {
                // SAFETY: `fds_ptr` is non-null from `launch_activate_socket` and must be freed.
                unsafe { libc::free(fds_ptr.cast::<libc::c_void>()) };
            }
            Vec::new()
        };

        if fds.len() != 1 {
            for fd in fds {
                // SAFETY: closing unexpected inherited fds before returning an error.
                unsafe { libc::close(fd) };
            }
            return Err(IpcError::Protocol(format!(
                "launch_activate_socket({socket_name}) returned {cnt} descriptors, expected 1"
            )));
        }

        // SAFETY: `fds[0]` is a single valid listening socket descriptor transferred by `launchd`.
        let listener = unsafe { UnixListener::from_raw_fd(fds[0]) };
        Self::from_inherited(listener, path.to_path_buf())
    }

    /// Wraps an inherited listening socket (e.g. from `launchd`) with `owns_socket_file = false`,
    /// enforcing `FD_CLOEXEC` and full `0700`/`0600` socket verification.
    pub fn from_inherited(listener: UnixListener, path: PathBuf) -> Result<Self, IpcError> {
        Self::from_inherited_with_policy(listener, path, PeerAuthPolicy::default())
    }

    /// Wraps an inherited listening socket under an explicit [`PeerAuthPolicy`] with
    /// `owns_socket_file = false`.
    pub fn from_inherited_with_policy(
        listener: UnixListener,
        path: PathBuf,
        policy: PeerAuthPolicy,
    ) -> Result<Self, IpcError> {
        set_cloexec(listener.as_raw_fd(), &path)?;
        verify_socket_file(&path)?;
        Ok(Self {
            listener,
            path,
            bound_id: None,
            owns_socket_file: false,
            _lock_file: None,
            policy,
        })
    }

    /// Returns the bound or inherited socket path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns `true` when this listener bound the socket itself and may unlink its own `(dev, ino)` on drop.
    #[must_use]
    pub const fn owns_socket_file(&self) -> bool {
        self.owns_socket_file
    }

    /// Blocks for one connection, sets `SO_NOSIGPIPE = 1`, and verifies its peer fail-closed via `owo-ctl`.
    pub fn accept_verified(&self) -> Result<(UnixStream, PeerCredentials), IpcError> {
        let (stream, _addr) = self.listener.accept().map_err(|source| IpcError::Io {
            path: self.path.clone(),
            source,
        })?;
        owo_ctl::set_nosigpipe(stream.as_raw_fd())?;
        let creds = verify_peer_with_policy(stream.as_raw_fd(), &self.policy)?;
        Ok((stream, creds))
    }
}

impl Drop for UnixIpcListener {
    fn drop(&mut self) {
        if !self.owns_socket_file {
            return;
        }
        if let Some(bound_id) = self.bound_id
            && let Ok(meta) = fs::symlink_metadata(&self.path)
            && meta.file_type().is_socket()
            && (meta.dev(), meta.ino()) == bound_id
            && let Err(err) = fs::remove_file(&self.path)
        {
            eprintln!("owo-print: could not remove {}: {err}", self.path.display());
        }
    }
}

/// Connects to a verified `0600` `AF_UNIX` socket, sets `SO_NOSIGPIPE` and timeouts, and verifies
/// peer credentials fail-closed via `.owo-spec/crates/owo-ctl`.
pub fn connect_verified(
    path: &Path,
    timeout: Duration,
) -> Result<(UnixStream, PeerCredentials), IpcError> {
    owo_ctl::connect_verified(path, timeout).map_err(Into::into)
}

/// Connects to a verified `0600` `AF_UNIX` socket under an explicit [`PeerAuthPolicy`].
pub fn connect_verified_with_policy(
    path: &Path,
    timeout: Duration,
    policy: &PeerAuthPolicy,
) -> Result<(UnixStream, PeerCredentials), IpcError> {
    owo_ctl::connect_verified_with_policy(path, timeout, policy).map_err(Into::into)
}
