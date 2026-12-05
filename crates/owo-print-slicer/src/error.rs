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

/// Error type for CAD input resolution, the build-volume fit check, and `cad_to_plate`.
#[derive(Debug, Error)]
pub enum PlateError {
    /// The request named no CAD input.
    #[error("no CAD inputs given")]
    NoInputs,

    /// A part's envelope does not fit the build volume along at least one axis.
    #[error("part '{part}' envelope {envelope_mm:?} mm exceeds build volume {volume_mm:?} mm")]
    ExceedsBuildVolume {
        /// Part number or file stem.
        part: String,
        /// Part envelope `[x, y, z]` in millimeters, as exported.
        envelope_mm: [f64; 3],
        /// Build volume `[x, y, z]` in millimeters.
        volume_mm: [f64; 3],
    },

    /// An envelope or build volume had a non-finite or negative dimension.
    #[error(
        "part '{part}' has invalid dimensions (envelope {envelope_mm:?}, volume {volume_mm:?})"
    )]
    InvalidDimensions {
        /// Part number or file stem.
        part: String,
        /// Part envelope `[x, y, z]` in millimeters.
        envelope_mm: [f64; 3],
        /// Build volume `[x, y, z]` in millimeters.
        volume_mm: [f64; 3],
    },

    /// Neither the manifest nor the slicer's `--info` gave an envelope, so fit is unproven.
    #[error("no envelope known for part '{part}'")]
    MissingEnvelope {
        /// Part number or file stem.
        part: String,
    },

    /// A path was unsafe: traversal, absolute relpath, control characters, symlink, or escape.
    #[error("unsafe path '{path}': {reason}", path = path.display())]
    UnsafePath {
        /// Rejected path.
        path: PathBuf,
        /// What was wrong with it.
        reason: String,
    },

    /// A manifest exceeded its size cap.
    #[error("file '{path}' exceeds {max_bytes} bytes", path = path.display())]
    FileTooLarge {
        /// Offending file.
        path: PathBuf,
        /// Cap in bytes.
        max_bytes: u64,
    },

    /// A CAD manifest failed to parse or listed no usable file for a part.
    #[error("invalid manifest '{path}': {detail}", path = path.display())]
    ManifestParse {
        /// Manifest path.
        path: PathBuf,
        /// Parse or shape failure.
        detail: String,
    },

    /// A slicer preset file failed the strict shape check or sat in the wrong slot.
    #[error("invalid slicer preset '{path}': {detail}", path = path.display())]
    InvalidPreset {
        /// Preset path.
        path: PathBuf,
        /// What was wrong.
        detail: String,
    },

    /// A per-part filament assignment was malformed or could not be applied to the `.3mf`.
    #[error("per-part filament: {detail}")]
    PartFilament {
        /// What was wrong.
        detail: String,
    },

    /// The requested part number is not in the manifest.
    #[error("part '{part_number}' not found in manifest")]
    PartNotFound {
        /// Requested part number.
        part_number: String,
    },

    /// A CAD file lacked a `.step` / `.stp` / `.stl` / `.3mf` extension for its role.
    #[error("unsupported CAD file extension on '{path}'", path = path.display())]
    UnsupportedExtension {
        /// Offending file.
        path: PathBuf,
    },

    /// The sliced output is not exactly one plate with every object inside it.
    #[error("sliced plate layout rejected: {detail}")]
    PlateLayout {
        /// What was wrong.
        detail: String,
    },

    /// Both the STEP slice and its opt-in STL retry failed.
    #[error("STEP slice failed ({step}); STL fallback failed too ({stl})")]
    StlFallbackFailed {
        /// The STEP attempt's error.
        step: Box<SlicerError>,
        /// The STL retry's error.
        stl: Box<SlicerError>,
    },

    /// The sliced plate was rejected and its file could not be removed.
    #[error("{source}; also could not remove the rejected slice: {cleanup}")]
    RejectedSliceLeft {
        /// Why the plate was rejected.
        source: Box<PlateError>,
        /// The removal failure.
        cleanup: std::io::Error,
    },

    /// Filesystem failure on a named path.
    #[error("'{path}': {source}", path = path.display())]
    Io {
        /// Path being read or resolved.
        path: PathBuf,
        /// Underlying OS error.
        source: std::io::Error,
    },

    /// Slicer backend failure.
    #[error(transparent)]
    Slicer(#[from] SlicerError),

    /// Filament slot planning failure.
    #[error(transparent)]
    SlotMap(#[from] SlotMapError),
}

/// Error type for the pure Vortek / AMS filament slot planner.
#[derive(Debug, Error)]
pub enum SlotMapError {
    /// Plate filaments, or a filament and its hotend, disagree on nozzle diameter.
    #[error("nozzle diameter mismatch: expected {expected_mm} mm, found {found_mm} mm")]
    MixedNozzleDiameter {
        /// Diameter of the plate's heaviest filament.
        expected_mm: f32,
        /// Conflicting filament or hotend diameter.
        found_mm: f32,
    },

    /// An abrasive (carbon/glass-filled) filament was routed to a non-hardened nozzle.
    #[error(
        "filament {filament_slot} ({material}) is abrasive; hotend {hotend_index} is not hardened"
    )]
    AbrasiveRequiresHardenedNozzle {
        /// 1-based 3MF filament slot.
        filament_slot: u32,
        /// Filament material.
        material: String,
        /// Refused hotend.
        hotend_index: u8,
    },

    /// A filament's nozzle temperature exceeds the hotend's rated maximum.
    #[error(
        "filament {filament_slot} needs {nozzle_temp_c} °C; hotend {hotend_index} max is {max_temp_c} °C"
    )]
    TemperatureExceedsHotendLimit {
        /// 1-based 3MF filament slot.
        filament_slot: u32,
        /// Required nozzle temperature.
        nozzle_temp_c: u16,
        /// Refused hotend.
        hotend_index: u8,
        /// Hotend rated maximum.
        max_temp_c: u16,
    },

    /// The filament's tray cannot feed the hotend's side of the toolhead.
    #[error("filament {filament_slot} tray feeds {feed:?}; hotend {hotend_index} is unreachable")]
    FeedUnavailable {
        /// 1-based 3MF filament slot.
        filament_slot: u32,
        /// Tray feed side.
        feed: crate::vortek::FeedSide,
        /// Refused hotend.
        hotend_index: u8,
    },

    /// No loaded, unclaimed tray carries the filament's material.
    #[error("no loaded tray matches filament {filament_slot} ({material})")]
    NoMatchingTray {
        /// 1-based 3MF filament slot.
        filament_slot: u32,
        /// Required material.
        material: String,
    },

    /// No hotend on the toolhead can print the filament.
    #[error("no compatible hotend for filament {filament_slot}")]
    NoCompatibleHotend {
        /// 1-based 3MF filament slot.
        filament_slot: u32,
    },

    /// A plate filament record was incomplete or out of range.
    #[error("invalid plate filament {filament_slot}: {reason}")]
    InvalidPlateFilament {
        /// 1-based 3MF filament slot.
        filament_slot: u32,
        /// What was missing or wrong.
        reason: String,
    },

    /// The toolhead layout is invalid or disagrees with `print.toml`.
    #[error("invalid toolhead topology: {reason}")]
    InvalidTopology {
        /// What was wrong.
        reason: String,
    },

    /// A slot override failed to parse or named an unknown slot, tray, or hotend.
    #[error("invalid override '{input}': {reason}")]
    InvalidOverride {
        /// Raw override.
        input: String,
        /// What was wrong.
        reason: String,
    },

    /// Core rejected the resulting AMS mapping.
    #[error(transparent)]
    InvalidAmsMapping(#[from] owo_print_core::PrintError),
}
