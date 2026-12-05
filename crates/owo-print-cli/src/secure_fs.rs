// SPDX-License-Identifier: Apache-2.0

//! Owner-only filesystem helpers: `0700` dirs, symlink-refusing reads, atomic `0600` writes.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

/// Effective user id of this process.
pub(crate) fn euid() -> u32 {
    // SAFETY: `geteuid()` takes no arguments, cannot fail, and is thread-safe.
    unsafe { libc::geteuid() }
}

/// `PermissionDenied` error naming `path` and why it was refused.
pub(crate) fn denied(path: &Path, reason: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{}: {reason}", path.display()),
    )
}

/// Creates `dir` (and missing parents) as `0700`, then requires it to be a non-symlink
/// directory owned by the effective user with no group/world bits.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    if fs::symlink_metadata(dir).is_err() {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(denied(dir, "must be a real directory, not a symlink"));
    }
    if meta.uid() != euid() {
        return Err(denied(dir, "not owned by the current user"));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(denied(dir, "must be mode 0700"));
    }
    Ok(())
}

/// Reads an owner-controlled config file up to `max_bytes`, refusing symlinks (`O_NOFOLLOW`),
/// non-regular files, foreign owners, and any group/world bits (`mode & 0o077`, as
/// `owo-control`'s `owo-config` does).
///
/// Returns `Ok(None)` when the file does not exist.
pub fn read_private_file(path: &Path, max_bytes: u64) -> io::Result<Option<String>> {
    let file = match OpenOptions::new()
        .read(true)
        // O_NONBLOCK: a FIFO planted at `path` must not hang the open.
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(denied(path, "not a regular file"));
    }
    if meta.uid() != euid() {
        return Err(denied(path, "not owned by the current user"));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(denied(path, "must be mode 0600"));
    }
    if meta.len() > max_bytes {
        return Err(denied(path, "file too large"));
    }
    let mut raw = String::new();
    file.take(max_bytes + 1).read_to_string(&mut raw)?;
    Ok(Some(raw))
}

/// Creates a new `0600` file (`O_EXCL | O_NOFOLLOW`) and writes `bytes`, failing if anything
/// already exists at `path`.
pub fn write_new_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Atomically replaces `path` with `bytes`: `0600` temp file in the same `0700` dir, `fsync`,
/// `rename`. Refuses to replace a symlink or non-regular file.
pub fn write_atomic_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| denied(path, "has no parent directory"))?;
    let name = path
        .file_name()
        .ok_or_else(|| denied(path, "has no file name"))?;
    ensure_private_dir(dir)?;
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_file()
    {
        return Err(denied(
            path,
            "refusing to replace a symlink or non-regular file",
        ));
    }
    let mut tmp_name = name.to_os_string();
    tmp_name.push(format!(".{}.tmp", std::process::id()));
    let tmp = dir.join(tmp_name);
    let written = write_new_private(&tmp, bytes).and_then(|()| fs::rename(&tmp, path));
    if written.is_err() {
        // Best effort: the write already failed and that error is what the caller needs.
        let _ = fs::remove_file(&tmp);
    }
    written?;
    File::open(dir)?.sync_all()
}

/// Tries for an exclusive `flock` on `path` without waiting, creating it `0600` (never following
/// a symlink) inside a private `0700` parent dir. The lock lasts until the returned file drops.
///
/// Returns `Ok(None)` when another holder has it. Fails when the dir or file is refused
/// (symlink, foreign owner, group/world bits) or `flock` fails for any reason but `EINTR`.
pub fn try_lock_exclusive(path: &Path) -> io::Result<Option<File>> {
    flock_private(path, libc::LOCK_EX | libc::LOCK_NB)
}

/// Blocks for an exclusive `flock` on `path`; otherwise as [`try_lock_exclusive`].
pub fn lock_exclusive(path: &Path) -> io::Result<File> {
    flock_private(path, libc::LOCK_EX)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "blocking flock would block"))
}

/// Opens and checks the private lock file at `path`, then `flock`s it with `op`, retrying on
/// `EINTR`; `Ok(None)` only when `op` has `LOCK_NB` and another holder has it.
fn flock_private(path: &Path, op: libc::c_int) -> io::Result<Option<File>> {
    let dir = path
        .parent()
        .ok_or_else(|| denied(path, "has no parent directory"))?;
    ensure_private_dir(dir)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != euid() || meta.mode() & 0o077 != 0 {
        return Err(denied(path, "must be a 0600 regular file owned by you"));
    }
    loop {
        // SAFETY: `file` owns a valid open fd for the whole call; `flock` reads no memory.
        let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
        if rc == 0 {
            return Ok(Some(file));
        }
        let err = io::Error::last_os_error();
        match err.kind() {
            io::ErrorKind::WouldBlock => return Ok(None),
            io::ErrorKind::Interrupted => {}
            _ => return Err(err),
        }
    }
}
