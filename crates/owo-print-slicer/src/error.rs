// SPDX-License-Identifier: Apache-2.0

//! Typed error definitions for headless slicing and `.3mf` archive inspection.

use std::path::PathBuf;

use thiserror::Error;

/// Top-level error type for slicer binary discovery, argv construction, and CLI execution.
#[derive(Debug, Error)]
pub enum SlicerError {
    /// Neither an override nor any standard macOS `.app` bundle contained an executable slicer.
    #[error("no supported slicer binary found (searched: {searched:?})")]
    BinaryNotFound {
        /// Ordered list of candidate executable paths inspected before failing.
        searched: Vec<PathBuf>,
    },

    /// A caller-supplied or discovered filesystem path failed fail-closed safety validation.
    #[error("invalid path '{path}': {reason}", path = path.display())]
    InvalidPath {
        /// Rejected path value.
        path: PathBuf,
        /// Human-readable validation failure reason.
        reason: String,
    },

    /// A CLI flag or request parameter failed argument-injection or structural validation.
    #[error("invalid slicer argument '{field}': {reason}")]
    InvalidArgument {
        /// Logical request or builder field name that failed validation.
        field: &'static str,
        /// Human-readable validation failure reason.
        reason: String,
    },

    /// Slicer process aborted because macOS WindowServer/Aqua GUI services were unavailable.
    #[error(
        "macOS Aqua/WindowServer session unavailable (exit={exit_code:?}, signal={signal:?}): {hint}"
    )]
    AquaSessionUnavailable {
        /// Child exit status code when terminated normally.
        exit_code: Option<i32>,
        /// Terminating POSIX signal number when killed by signal.
        signal: Option<i32>,
        /// Trailing captured stderr bytes (capped at `MAX_STDIO_CAPTURE_BYTES`).
        stderr_tail: String,
        /// Actionable operator guidance for running in an Aqua login session.
        hint: String,
    },

    /// Slicer subprocess exceeded its configured wall-clock timeout and was killed and reaped.
    #[error("slicer process timed out after {timeout_secs}s")]
    Timeout {
        /// Configured timeout threshold in seconds (clamped to at least 1).
        timeout_secs: u64,
        /// Best-effort snapshot of trailing stderr captured before termination.
        stderr_tail: String,
    },

    /// Slicer subprocess exited non-zero or terminated by signal without an Aqua abort signature.
    #[error("slicer process failed (exit={exit_code:?}, signal={signal:?}): {stderr_tail}")]
    ProcessFailed {
        /// Child exit status code when terminated normally.
        exit_code: Option<i32>,
        /// Terminating POSIX signal number when killed by signal.
        signal: Option<i32>,
        /// Trailing captured stderr bytes (capped at `MAX_STDIO_CAPTURE_BYTES`).
        stderr_tail: String,
    },

    /// Slicer exited zero but did not produce the expected `.gcode.3mf` file in staging.
    #[error("expected sliced output file missing at '{expected}'", expected = expected.display())]
    OutputMissing {
        /// Expected staged output path that was absent after subprocess exit.
        expected: PathBuf,
    },

    /// Hardened post-slice `.3mf` archive inspection rejected the produced artifact.
    #[error(transparent)]
    Inspect(#[from] InspectError),

    /// Underlying OS filesystem or process I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Typed error enum for hardened `.3mf` ZIP, XML, JSON, G-code, MD5, and PNG inspection.
#[derive(Debug, Error)]
pub enum InspectError {
    /// Archive size exceeded `InspectLimits::max_archive_file_bytes`.
    #[error("archive size {actual_bytes} bytes exceeds maximum {max_bytes} bytes")]
    ArchiveTooLarge {
        /// Observed or declared archive byte size.
        actual_bytes: u64,
        /// Configured maximum allowed archive byte size.
        max_bytes: u64,
    },

    /// Central directory contained more entries than `InspectLimits::max_zip_entry_count`.
    #[error("archive entry count {count} exceeds maximum {max_entries}")]
    TooManyEntries {
        /// Observed ZIP entry count.
        count: usize,
        /// Configured maximum allowed entry count.
        max_entries: usize,
    },

    /// Archive path or ZIP entry name attempted traversal, absolute addressing, or unsafe characters.
    #[error("unsafe ZIP entry path rejected: '{entry}'")]
    ZipTraversal {
        /// Offending archive path or ZIP entry name.
        entry: String,
    },

    /// Archive path on disk or ZIP entry carried a symbolic link mode.
    #[error("ZIP symlink entry rejected: '{entry}'")]
    ZipSymlink {
        /// Offending archive path or ZIP entry name.
        entry: String,
    },

    /// Entry exceeded per-entry size, cumulative byte budget, or compression-ratio defenses.
    #[error("ZIP bomb / size budget exceeded on entry '{entry}': {detail}")]
    ZipBombExceeded {
        /// Offending ZIP entry name.
        entry: String,
        /// Specific budget or ratio invariant that tripped.
        detail: String,
    },

    /// XML metadata entry contained a forbidden `<!DOCTYPE` / entity declaration.
    #[error("XML DOCTYPE/entity declaration forbidden in entry '{entry}'")]
    XmlEntityForbidden {
        /// Offending XML ZIP entry name.
        entry: String,
    },

    /// XML, JSON, MD5, duplicate-entry, or structural metadata validation failed.
    #[error("malformed metadata in entry '{entry}': {detail}")]
    MalformedMetadata {
        /// Offending ZIP entry or path name.
        entry: String,
        /// Specific parsing or schema failure detail.
        detail: String,
    },

    /// Plate thumbnail failed PNG magic signature, IHDR layout, or dimension bounds validation.
    #[error("invalid PNG thumbnail in entry '{entry}': {detail}")]
    InvalidPng {
        /// Offending PNG ZIP entry name.
        entry: String,
        /// Specific PNG validation failure detail.
        detail: String,
    },

    /// Streamed plate G-code MD5 digest did not match the companion `.gcode.md5` entry.
    #[error("MD5 mismatch for '{entry}' (expected {expected}, actual {actual})")]
    Md5Mismatch {
        /// Plate G-code ZIP entry name whose digest mismatched.
        entry: String,
        /// Lowercase 32-hex digest declared in `Metadata/plate_<N>.gcode.md5`.
        expected: String,
        /// Lowercase 32-hex digest computed while streaming the G-code entry.
        actual: String,
    },

    /// Underlying `zip` crate archive decoding error.
    #[error("ZIP archive error: {0}")]
    Zip(#[from] zip::result::ZipError),

    /// Underlying OS filesystem or reader I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
