// SPDX-License-Identifier: Apache-2.0

//! Hardened pure-Rust `.3mf` ZIP/XML/JSON/G-code/PNG metadata and thumbnail inspector.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{Read, Seek};
use std::path::{Component, Path};

use md5::{Digest, Md5};
use quick_xml::Reader as XmlReader;
use quick_xml::events::{BytesStart, Event};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use zip::ZipArchive;

use crate::discovery::has_control_or_nul;
use crate::error::InspectError;

/// Maximum accepted `.3mf` archive size on disk (512 MiB).
pub const MAX_ARCHIVE_FILE_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum ZIP central directory entry count allowed in a `.3mf` archive.
pub const MAX_ZIP_ENTRY_COUNT: usize = 2048;

/// Maximum decompressed byte size for any single XML or JSON metadata entry (4 MiB).
pub const MAX_CONFIG_ENTRY_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum decompressed byte size for any single plate preview PNG entry (16 MiB).
pub const MAX_PNG_ENTRY_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum prefix bytes scanned from `Metadata/plate_<N>.gcode` for header comments (64 KiB).
pub const MAX_GCODE_HEADER_BYTES: u64 = 64 * 1024;

/// Maximum byte size for a `Metadata/plate_<N>.gcode.md5` entry.
pub const MAX_MD5_ENTRY_BYTES: u64 = 256;

/// Cumulative decompressed byte budget across all buffered inspector reads (64 MiB).
pub const MAX_CUMULATIVE_INSPECT_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum allowed decompressed-to-compressed ratio before rejecting as a zip bomb (100:1).
pub const MAX_COMPRESSION_RATIO: u64 = 100;

/// Minimum decompressed byte count before applying the compression ratio guard.
pub const MIN_RATIO_CHECK_BYTES: u64 = 4096;

/// Maximum nesting depth allowed in `.3mf` XML metadata documents.
pub const MAX_XML_DEPTH: usize = 64;

/// Maximum allowed PNG thumbnail width or height in pixels to prevent pixel bombs.
pub const MAX_PNG_DIMENSION: u32 = 16_384;

/// Canonical 8-byte PNG file header magic signature.
pub const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Sentinel filament slot ID emitted by BambuStudio/OrcaSlicer for unused slots.
pub const SENTINEL_UNUSED_FILAMENT_ID: u32 = 255;

/// POSIX file-type bitmask extracted from ZIP Unix external attributes (`S_IFMT`).
const UNIX_FILE_TYPE_MASK: u32 = 0o170_000;
/// POSIX symlink file-type bits in ZIP Unix external attributes (`S_IFLNK`).
const UNIX_SYMLINK_MODE: u32 = 0o120_000;

/// Streaming chunk size for MD5 verification without buffering full G-code in RAM (32 KiB).
const GCODE_STREAM_CHUNK_BYTES: usize = 32 * 1024;

/// Minimum byte length of a valid PNG signature + complete IHDR chunk (8 + 4 + 4 + 13 + 4 = 33).
const MIN_PNG_IHDR_TOTAL_BYTES: usize = 33;

/// Expected byte length of the PNG IHDR chunk payload.
const PNG_IHDR_PAYLOAD_LEN: u32 = 13;

/// Expected hexadecimal character length of an MD5 digest.
const MD5_HEX_LEN: usize = 32;

/// Seconds per day used when parsing G-code duration comments (`PROG-051`).
const SECS_PER_DAY: u64 = 86_400;
/// Seconds per hour used when parsing G-code duration comments (`PROG-051`).
const SECS_PER_HOUR: u64 = 3_600;
/// Seconds per minute used when parsing G-code duration comments (`PROG-051`).
const SECS_PER_MINUTE: u64 = 60;

/// Lowercase ASCII hexadecimal lookup table for zero-allocation digest encoding.
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Configurable resource limits for `.3mf` inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InspectLimits {
    /// Maximum accepted `.3mf` archive size in bytes (also bounds cumulative streamed G-code).
    pub max_archive_file_bytes: u64,
    /// Maximum allowed entries in the ZIP central directory.
    pub max_zip_entry_count: usize,
    /// Maximum decompressed byte size for any single XML or JSON config entry.
    pub max_config_entry_bytes: u64,
    /// Maximum decompressed byte size for any single plate thumbnail PNG entry.
    pub max_png_entry_bytes: u64,
    /// Maximum prefix bytes buffered from each plate G-code entry for header comment parsing.
    pub max_gcode_header_bytes: u64,
    /// Cumulative decompressed byte budget across all buffered inspector reads.
    pub max_cumulative_bytes: u64,
    /// Maximum allowed decompressed-to-compressed ratio before rejecting as a zip bomb.
    pub max_compression_ratio: u64,
}

impl Default for InspectLimits {
    fn default() -> Self {
        Self {
            max_archive_file_bytes: MAX_ARCHIVE_FILE_BYTES,
            max_zip_entry_count: MAX_ZIP_ENTRY_COUNT,
            max_config_entry_bytes: MAX_CONFIG_ENTRY_BYTES,
            max_png_entry_bytes: MAX_PNG_ENTRY_BYTES,
            max_gcode_header_bytes: MAX_GCODE_HEADER_BYTES,
            max_cumulative_bytes: MAX_CUMULATIVE_INSPECT_BYTES,
            max_compression_ratio: MAX_COMPRESSION_RATIO,
        }
    }
}

/// Options governing `.3mf` inspection behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InspectOptions {
    /// Security and memory resource limits enforced during archive parsing.
    pub limits: InspectLimits,
    /// Whether to stream plate G-code entries and verify them against companion `.gcode.md5` files.
    pub verify_md5: bool,
    /// Whether to read and validate `Metadata/plate_<N>.png` (or `_small.png`) thumbnails.
    pub extract_thumbnails: bool,
}

impl Default for InspectOptions {
    fn default() -> Self {
        Self {
            limits: InspectLimits::default(),
            verify_md5: true,
            extract_thumbnails: true,
        }
    }
}

/// Parsed top-level manifest extracted from a sliced `.gcode.3mf` archive.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SlicedArchiveManifest {
    /// Slicer client identifier from `X-BBL-Client-Type` (e.g., `"OrcaSlicer"`).
    pub client_type: Option<String>,
    /// Slicer version string from `X-BBL-Client-Version`.
    pub client_version: Option<String>,
    /// Ordered list of parsed per-plate manifests.
    pub plates: Vec<SlicedPlateManifest>,
    /// Normalized global project settings when `Metadata/project_settings.config` is present.
    pub project_settings: Option<ProjectSettingsSummary>,
    /// Per-object and per-part extruder assignments from `Metadata/model_settings.config`.
    pub model_extruder_bindings: Vec<ModelExtruderBinding>,
    /// Saturating sum of `prediction_secs` across all plates.
    pub total_prediction_secs: u64,
    /// Sum of reported `weight_grams` across all plates.
    pub total_weight_grams: f64,
}

/// Per-plate sliced metadata, filament usage, objects, G-code header info, and thumbnail.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SlicedPlateManifest {
    /// 1-based plate index declared in `Metadata/slice_info.config`.
    pub index: u32,
    /// Printer hardware model code (e.g., `"C11"`).
    pub printer_model_id: Option<String>,
    /// Positive finite nozzle diameters configured for this plate in millimeters.
    pub nozzle_diameters: Vec<f64>,
    /// Estimated print duration in seconds from `slice_info.config` or G-code header fallback.
    pub prediction_secs: Option<u64>,
    /// Total estimated filament mass for this plate in grams.
    pub weight_grams: Option<f64>,
    /// Whether generated supports are present on this plate.
    pub support_used: Option<bool>,
    /// Whether any printable geometry extends outside the build volume.
    pub outside: Option<bool>,
    /// Total layer count parsed from the plate G-code header comments.
    pub layer_count: Option<u32>,
    /// Lowercase 32-hex MD5 digest read from `Metadata/plate_<N>.gcode.md5`.
    pub gcode_md5: Option<String>,
    /// `true` when `verify_md5` streamed the G-code entry and confirmed it matched `gcode_md5`.
    pub gcode_md5_verified: bool,
    /// Nozzle temperature parsed from plate G-code header comments in degrees Celsius.
    pub gcode_nozzle_temp_c: Option<f64>,
    /// Bed temperature parsed from plate G-code header comments in degrees Celsius.
    pub gcode_bed_temp_c: Option<f64>,
    /// Inventory of objects placed on this plate.
    pub objects: Vec<PlateObject>,
    /// Non-sentinel filament slot usage records for this plate.
    pub filaments: Vec<FilamentUsage>,
    /// Validated PNG preview thumbnail when extracted.
    pub thumbnail: Option<PlateThumbnail>,
}

/// Filament slot consumption reported in `Metadata/slice_info.config`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FilamentUsage {
    /// 1-based filament slot ID (sentinel `255` entries are filtered out).
    pub id: u32,
    /// Bambu/Orca filament preset identifier (`tray_info_idx`).
    pub tray_info_idx: Option<String>,
    /// Material family string (e.g., `"PLA"`, `"PETG"`).
    pub filament_type: Option<String>,
    /// Hex RGB color string (e.g., `"#E4BD68"`).
    pub color: Option<String>,
    /// Estimated filament length consumed in meters.
    pub used_m: Option<f64>,
    /// Estimated filament mass consumed in grams.
    pub used_g: Option<f64>,
    /// Optional multi-extruder or Vortek group identifier.
    pub group_id: Option<String>,
    /// Positive nozzle diameter bound to this filament in millimeters.
    pub nozzle_diameter: Option<f64>,
    /// Slicer volume classification (e.g., `"model"`, `"support"`).
    pub volume_type: Option<String>,
    /// Whether this filament is used for model geometry.
    pub used_for_object: Option<bool>,
    /// Whether this filament is used for support structures.
    pub used_for_support: Option<bool>,
}

/// Printable object inventory entry on a sliced plate.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlateObject {
    /// Slicer-assigned unique object identifier used for skip-object commands.
    pub identify_id: String,
    /// Human-readable object or mesh filename.
    pub name: String,
    /// Whether the object is marked skipped on the plate.
    pub skipped: bool,
}

/// Per-object or per-part extruder binding extracted from `Metadata/model_settings.config`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelExtruderBinding {
    /// Parent object ID attribute from `<object id="...">`.
    pub object_id: String,
    /// Object or part name from `<metadata key="name" value="..."/>` when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_name: Option<String>,
    /// Optional child part ID when the extruder binding overrides a specific `<part id="...">`.
    pub part_id: Option<String>,
    /// 1-based plate index resolved from `<plate>` / `<model_instance>` mapping when available.
    pub plate_index: Option<u32>,
    /// 1-based extruder/filament slot index bound to the object or part.
    pub extruder: u32,
}

/// Normalized summary of global settings from `Metadata/project_settings.config`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProjectSettingsSummary {
    /// Configured printer model display name.
    pub printer_model: Option<String>,
    /// Selected build plate surface label.
    pub curr_bed_type: Option<String>,
    /// Maximum printable Z height in millimeters.
    pub printable_height_mm: Option<f64>,
    /// Configured nozzle diameters across extruders in millimeters.
    pub nozzle_diameters: Vec<f64>,
    /// Per-filament steady-state nozzle target temperatures in degrees Celsius.
    pub nozzle_temperatures_c: Vec<f64>,
    /// Per-filament first-layer nozzle target temperatures in degrees Celsius.
    pub nozzle_temperatures_initial_layer_c: Vec<f64>,
    /// Per-filament high-temp / smooth plate temperatures in degrees Celsius.
    pub hot_plate_temps_c: Vec<f64>,
    /// Per-filament textured PEI plate temperatures in degrees Celsius.
    pub textured_plate_temps_c: Vec<f64>,
    /// Per-filament cool plate temperatures in degrees Celsius.
    pub cool_plate_temps_c: Vec<f64>,
    /// Per-filament engineering plate temperatures in degrees Celsius.
    pub eng_plate_temps_c: Vec<f64>,
    /// Per-slot filament material family names.
    pub filament_types: Vec<String>,
    /// Per-slot filament hex color strings.
    pub filament_colours: Vec<String>,
}

/// Validated PNG plate preview image extracted from `Metadata/plate_<N>.png`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlateThumbnail {
    /// ZIP entry name from which the thumbnail was read.
    pub entry_name: String,
    /// Validated PNG image width in pixels (`1..=MAX_PNG_DIMENSION`).
    pub width: u32,
    /// Validated PNG image height in pixels (`1..=MAX_PNG_DIMENSION`).
    pub height: u32,
    /// Raw bounded PNG bytes verified to carry a valid PNG signature and IHDR chunk.
    pub png_bytes: Vec<u8>,
}

/// Inspects a `.gcode.3mf` file on disk using default hardened limits.
pub fn inspect_3mf(path: &Path) -> Result<SlicedArchiveManifest, InspectError> {
    inspect_3mf_with_options(path, &InspectOptions::default())
}

/// Inspects a `.gcode.3mf` file on disk with explicit security limits and options.
pub fn inspect_3mf_with_options(
    path: &Path,
    options: &InspectOptions,
) -> Result<SlicedArchiveManifest, InspectError> {
    if path.as_os_str().is_empty()
        || has_control_or_nul(path.as_os_str())
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(InspectError::ZipTraversal {
            entry: path.display().to_string(),
        });
    }

    let sym_meta = fs::symlink_metadata(path)?;
    if sym_meta.file_type().is_symlink() {
        return Err(InspectError::ZipSymlink {
            entry: path.display().to_string(),
        });
    }
    if !sym_meta.is_file() {
        return Err(InspectError::MalformedMetadata {
            entry: path.display().to_string(),
            detail: "archive path is not a regular file".to_owned(),
        });
    }
    if sym_meta.len() > options.limits.max_archive_file_bytes {
        return Err(InspectError::ArchiveTooLarge {
            actual_bytes: sym_meta.len(),
            max_bytes: options.limits.max_archive_file_bytes,
        });
    }

    let file = File::open(path)?;
    let file_meta = file.metadata()?;
    if !file_meta.is_file() {
        return Err(InspectError::MalformedMetadata {
            entry: path.display().to_string(),
            detail: "opened archive is not a regular file".to_owned(),
        });
    }

    inspect_3mf_reader(file, file_meta.len(), options)
}

/// Inspects a `.gcode.3mf` archive from an in-memory or file reader.
pub fn inspect_3mf_reader<R: Read + Seek>(
    reader: R,
    archive_size_bytes: u64,
    options: &InspectOptions,
) -> Result<SlicedArchiveManifest, InspectError> {
    let limits = &options.limits;
    if archive_size_bytes > limits.max_archive_file_bytes {
        return Err(InspectError::ArchiveTooLarge {
            actual_bytes: archive_size_bytes,
            max_bytes: limits.max_archive_file_bytes,
        });
    }

    let mut archive = ZipArchive::new(reader)?;
    if archive.len() > limits.max_zip_entry_count {
        return Err(InspectError::TooManyEntries {
            count: archive.len(),
            max_entries: limits.max_zip_entry_count,
        });
    }

    // Audit every ZIP central-directory entry fail-closed before reading any payload.
    let mut entry_indices: HashMap<String, usize> = HashMap::with_capacity(archive.len());
    let mut seen_case_folded: HashSet<String> = HashSet::with_capacity(archive.len());
    for i in 0..archive.len() {
        let entry = archive.by_index_raw(i)?;
        let name = entry.name()?.into_owned();
        validate_zip_entry_name(&name)?;

        // Reject exact or ASCII case-folded duplicates to prevent parser-differential spoofing.
        let folded = name.to_ascii_lowercase();
        if !seen_case_folded.insert(folded) {
            return Err(InspectError::MalformedMetadata {
                entry: name,
                detail: "duplicate ZIP entry name rejected fail-closed".to_owned(),
            });
        }

        let is_unix_symlink = entry
            .unix_mode()
            .is_some_and(|mode| (mode & UNIX_FILE_TYPE_MASK) == UNIX_SYMLINK_MODE);
        if entry.is_symlink() || is_unix_symlink {
            return Err(InspectError::ZipSymlink { entry: name });
        }

        if entry.compressed_size() > archive_size_bytes {
            return Err(InspectError::ZipBombExceeded {
                entry: name,
                detail: format!(
                    "declared compressed size {} exceeds archive size {archive_size_bytes}",
                    entry.compressed_size()
                ),
            });
        }

        check_compression_ratio(
            &name,
            entry.size(),
            entry.compressed_size(),
            limits.max_compression_ratio,
        )?;

        entry_indices.insert(name, i);
    }

    let mut manifest = SlicedArchiveManifest::default();
    let mut cumulative_bytes: u64 = 0;
    let mut cumulative_streamed_bytes: u64 = 0;

    if let Some(&idx) = entry_indices.get("Metadata/slice_info.config") {
        let bytes = read_bounded_entry(
            &mut archive,
            idx,
            "Metadata/slice_info.config",
            limits.max_config_entry_bytes,
            limits,
            &mut cumulative_bytes,
        )?;
        parse_slice_info_xml("Metadata/slice_info.config", &bytes, &mut manifest)?;
    }

    if let Some(&idx) = entry_indices.get("Metadata/project_settings.config") {
        let bytes = read_bounded_entry(
            &mut archive,
            idx,
            "Metadata/project_settings.config",
            limits.max_config_entry_bytes,
            limits,
            &mut cumulative_bytes,
        )?;
        manifest.project_settings = Some(parse_project_settings_json(
            "Metadata/project_settings.config",
            &bytes,
        )?);
    }

    if let Some(&idx) = entry_indices.get("Metadata/model_settings.config") {
        let bytes = read_bounded_entry(
            &mut archive,
            idx,
            "Metadata/model_settings.config",
            limits.max_config_entry_bytes,
            limits,
            &mut cumulative_bytes,
        )?;
        manifest.model_extruder_bindings =
            parse_model_settings_xml("Metadata/model_settings.config", &bytes)?;
    }

    for plate in &mut manifest.plates {
        let md5_entry_name = format!("Metadata/plate_{}.gcode.md5", plate.index);
        if let Some(&md5_idx) = entry_indices.get(&md5_entry_name) {
            let md5_bytes = read_bounded_entry(
                &mut archive,
                md5_idx,
                &md5_entry_name,
                MAX_MD5_ENTRY_BYTES,
                limits,
                &mut cumulative_bytes,
            )?;
            let expected_md5 = parse_md5_file(&md5_entry_name, &md5_bytes)?;
            plate.gcode_md5 = Some(expected_md5);
        }

        let gcode_entry_name = format!("Metadata/plate_{}.gcode", plate.index);
        if let Some(&gcode_idx) = entry_indices.get(&gcode_entry_name) {
            let expected_md5 = if options.verify_md5 {
                plate.gcode_md5.as_deref()
            } else {
                None
            };
            let header_info = inspect_gcode_entry(
                &mut archive,
                gcode_idx,
                &gcode_entry_name,
                limits,
                expected_md5,
                &mut cumulative_bytes,
                &mut cumulative_streamed_bytes,
            )?;
            plate.layer_count = header_info.layer_count;
            plate.gcode_nozzle_temp_c = header_info.nozzle_temp_c;
            plate.gcode_bed_temp_c = header_info.bed_temp_c;
            if plate.prediction_secs.is_none() {
                plate.prediction_secs = header_info.estimated_secs;
            }
            if expected_md5.is_some() {
                plate.gcode_md5_verified = true;
            }
        } else if options.verify_md5 && plate.gcode_md5.is_some() {
            return Err(InspectError::MalformedMetadata {
                entry: gcode_entry_name,
                detail: "MD5 digest present without matching plate G-code entry".to_owned(),
            });
        }

        if options.extract_thumbnails {
            let primary_png = format!("Metadata/plate_{}.png", plate.index);
            let fallback_png = format!("Metadata/plate_{}_small.png", plate.index);
            let chosen = entry_indices
                .get(&primary_png)
                .map(|&idx| (primary_png.as_str(), idx))
                .or_else(|| {
                    entry_indices
                        .get(&fallback_png)
                        .map(|&idx| (fallback_png.as_str(), idx))
                });

            if let Some((png_name, png_idx)) = chosen {
                let png_bytes = read_bounded_entry(
                    &mut archive,
                    png_idx,
                    png_name,
                    limits.max_png_entry_bytes,
                    limits,
                    &mut cumulative_bytes,
                )?;
                let (width, height) = validate_png_header(png_name, &png_bytes)?;
                plate.thumbnail = Some(PlateThumbnail {
                    entry_name: png_name.to_owned(),
                    width,
                    height,
                    png_bytes,
                });
            }
        }
    }

    // Clamp display total on u64 overflow rather than panicking.
    manifest.total_prediction_secs = manifest.plates.iter().fold(0u64, |acc, p| {
        acc.saturating_add(p.prediction_secs.unwrap_or(0))
    });
    manifest.total_weight_grams = manifest.plates.iter().filter_map(|p| p.weight_grams).sum();

    Ok(manifest)
}

/// Rejects empty, absolute, backslash, drive-letter, `.`/`..`, empty-segment, and control-byte ZIP entry names.
fn validate_zip_entry_name(name: &str) -> Result<(), InspectError> {
    if name.is_empty()
        || name.starts_with('/')
        || name.starts_with('\\')
        || name.contains('\\')
        || has_control_or_nul(OsStr::new(name))
    {
        return Err(InspectError::ZipTraversal {
            entry: name.to_owned(),
        });
    }

    let trimmed = name.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(InspectError::ZipTraversal {
            entry: name.to_owned(),
        });
    }

    // Inspect raw segments directly so interior `.` or `//` cannot bypass Path::components().
    for (idx, seg) in trimmed.split('/').enumerate() {
        if seg.is_empty() || seg == "." || seg == ".." || (idx == 0 && seg.contains(':')) {
            return Err(InspectError::ZipTraversal {
                entry: name.to_owned(),
            });
        }
    }

    Ok(())
}

/// Rejects entries above `MIN_RATIO_CHECK_BYTES` whose decompressed-to-compressed ratio exceeds `max_ratio`.
fn check_compression_ratio(
    entry_name: &str,
    uncompressed_bytes: u64,
    compressed_bytes: u64,
    max_ratio: u64,
) -> Result<(), InspectError> {
    if uncompressed_bytes < MIN_RATIO_CHECK_BYTES {
        return Ok(());
    }
    let denom = u128::from(compressed_bytes.max(1));
    let max_allowed = denom.saturating_mul(u128::from(max_ratio));
    if u128::from(uncompressed_bytes) > max_allowed {
        return Err(InspectError::ZipBombExceeded {
            entry: entry_name.to_owned(),
            detail: format!(
                "decompressed size {uncompressed_bytes} exceeds {max_ratio}:1 ratio for {compressed_bytes} compressed bytes"
            ),
        });
    }
    Ok(())
}

/// Reads a ZIP entry bounded by both `entry_limit` and remaining `max_cumulative_bytes`, verifying actual ratio.
fn read_bounded_entry<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    index: usize,
    entry_name: &str,
    entry_limit: u64,
    limits: &InspectLimits,
    cumulative_bytes: &mut u64,
) -> Result<Vec<u8>, InspectError> {
    let entry = archive.by_index(index)?;
    let compressed_size = entry.compressed_size();

    let remaining_budget = limits
        .max_cumulative_bytes
        .checked_sub(*cumulative_bytes)
        .ok_or_else(|| InspectError::ZipBombExceeded {
            entry: entry_name.to_owned(),
            detail: "cumulative inspector byte budget exhausted".to_owned(),
        })?;
    let effective_limit = entry_limit.min(remaining_budget);

    // Read at most `effective_limit + 1` bytes so we never trust central-directory sizes alone.
    let take_limit =
        effective_limit
            .checked_add(1)
            .ok_or_else(|| InspectError::ZipBombExceeded {
                entry: entry_name.to_owned(),
                detail: "byte read limit overflow".to_owned(),
            })?;
    let mut buf = Vec::new();
    entry.take(take_limit).read_to_end(&mut buf)?;

    let actual_len = buf.len() as u64;
    if actual_len > entry_limit {
        return Err(InspectError::ZipBombExceeded {
            entry: entry_name.to_owned(),
            detail: format!("entry exceeds maximum allowed size of {entry_limit} bytes"),
        });
    }
    if actual_len > remaining_budget {
        return Err(InspectError::ZipBombExceeded {
            entry: entry_name.to_owned(),
            detail: format!(
                "cumulative inspector byte budget of {} bytes exceeded",
                limits.max_cumulative_bytes
            ),
        });
    }

    check_compression_ratio(
        entry_name,
        actual_len,
        compressed_size,
        limits.max_compression_ratio,
    )?;

    *cumulative_bytes =
        cumulative_bytes
            .checked_add(actual_len)
            .ok_or_else(|| InspectError::ZipBombExceeded {
                entry: entry_name.to_owned(),
                detail: "cumulative byte counter overflow".to_owned(),
            })?;

    Ok(buf)
}

/// Header metadata extracted from the leading 64 KiB of a plate G-code entry.
#[derive(Debug, Default)]
struct GcodeHeaderInfo {
    /// Total layer count parsed from header comments.
    layer_count: Option<u32>,
    /// First nozzle temperature parsed from header comments in degrees Celsius.
    nozzle_temp_c: Option<f64>,
    /// First bed/plate temperature parsed from header comments in degrees Celsius.
    bed_temp_c: Option<f64>,
    /// Fallback print duration parsed from G-code comments in seconds.
    estimated_secs: Option<u64>,
}

/// Scans a plate G-code entry's header prefix and, when `expected_md5` is `Some`, streams the full entry to verify MD5.
fn inspect_gcode_entry<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    index: usize,
    entry_name: &str,
    limits: &InspectLimits,
    expected_md5: Option<&str>,
    cumulative_bytes: &mut u64,
    cumulative_streamed_bytes: &mut u64,
) -> Result<GcodeHeaderInfo, InspectError> {
    let remaining_budget = limits
        .max_cumulative_bytes
        .checked_sub(*cumulative_bytes)
        .ok_or_else(|| InspectError::ZipBombExceeded {
            entry: entry_name.to_owned(),
            detail: "cumulative inspector byte budget exhausted".to_owned(),
        })?;

    let mut entry = archive.by_index(index)?;
    let compressed_size = entry.compressed_size();
    let header_cap =
        usize::try_from(limits.max_gcode_header_bytes.min(remaining_budget)).unwrap_or(usize::MAX);

    let mut header_bytes = Vec::with_capacity(header_cap.min(GCODE_STREAM_CHUNK_BYTES));
    let mut header_truncated = false;

    if let Some(expected) = expected_md5 {
        let mut hasher = Md5::new();
        let mut chunk = [0u8; GCODE_STREAM_CHUNK_BYTES];
        let mut entry_streamed: u64 = 0;

        loop {
            let read_n = entry.read(&mut chunk)?;
            if read_n == 0 {
                break;
            }
            let slice = &chunk[..read_n];
            entry_streamed = entry_streamed.checked_add(read_n as u64).ok_or_else(|| {
                InspectError::ZipBombExceeded {
                    entry: entry_name.to_owned(),
                    detail: "G-code stream byte counter overflow".to_owned(),
                }
            })?;
            *cumulative_streamed_bytes = cumulative_streamed_bytes
                .checked_add(read_n as u64)
                .ok_or_else(|| InspectError::ZipBombExceeded {
                    entry: entry_name.to_owned(),
                    detail: "cumulative G-code stream byte counter overflow".to_owned(),
                })?;
            if *cumulative_streamed_bytes > limits.max_archive_file_bytes {
                return Err(InspectError::ZipBombExceeded {
                    entry: entry_name.to_owned(),
                    detail: format!(
                        "cumulative G-code stream exceeded maximum allowed size of {} bytes",
                        limits.max_archive_file_bytes
                    ),
                });
            }
            check_compression_ratio(
                entry_name,
                entry_streamed,
                compressed_size,
                limits.max_compression_ratio,
            )?;

            hasher.update(slice);
            if header_bytes.len() < header_cap {
                // Clamping remaining capacity to zero once header_cap is reached.
                let remaining = header_cap.saturating_sub(header_bytes.len());
                let take_n = remaining.min(slice.len());
                header_bytes.extend_from_slice(&slice[..take_n]);
                if take_n < slice.len() {
                    header_truncated = true;
                }
            } else {
                header_truncated = true;
            }
        }

        let digest = hasher.finalize();
        let actual_hex = format_md5_hex(&digest);
        if !actual_hex.eq_ignore_ascii_case(expected) {
            return Err(InspectError::Md5Mismatch {
                entry: entry_name.to_owned(),
                expected: expected.to_ascii_lowercase(),
                actual: actual_hex,
            });
        }
    } else {
        let take_cap =
            (header_cap as u64)
                .checked_add(1)
                .ok_or_else(|| InspectError::ZipBombExceeded {
                    entry: entry_name.to_owned(),
                    detail: "G-code header read limit overflow".to_owned(),
                })?;
        entry
            .by_ref()
            .take(take_cap)
            .read_to_end(&mut header_bytes)?;
        if header_bytes.len() > header_cap {
            header_bytes.truncate(header_cap);
            header_truncated = true;
        }
        check_compression_ratio(
            entry_name,
            header_bytes.len() as u64,
            compressed_size,
            limits.max_compression_ratio,
        )?;
    }

    *cumulative_bytes = cumulative_bytes
        .checked_add(header_bytes.len() as u64)
        .ok_or_else(|| InspectError::ZipBombExceeded {
            entry: entry_name.to_owned(),
            detail: "cumulative byte counter overflow".to_owned(),
        })?;
    if *cumulative_bytes > limits.max_cumulative_bytes {
        return Err(InspectError::ZipBombExceeded {
            entry: entry_name.to_owned(),
            detail: format!(
                "cumulative inspector byte budget of {} bytes exceeded",
                limits.max_cumulative_bytes
            ),
        });
    }

    // Discard any partial line split across the 64 KiB header boundary.
    let header_slice = if header_truncated {
        match header_bytes.iter().rposition(|&b| b == b'\n') {
            Some(pos) => &header_bytes[..pos],
            None => &header_bytes[..],
        }
    } else {
        &header_bytes[..]
    };

    Ok(parse_gcode_header(&String::from_utf8_lossy(header_slice)))
}

/// Encodes a raw MD5 digest slice as a lowercase 32-character hexadecimal string.
fn format_md5_hex(digest: &[u8]) -> String {
    let mut hex = String::with_capacity(MD5_HEX_LEN);
    for &byte in digest {
        hex.push(HEX_DIGITS[usize::from(byte >> 4)] as char);
        hex.push(HEX_DIGITS[usize::from(byte & 0x0F)] as char);
    }
    hex
}

/// Parses and lowercases a 32-hex MD5 token from a `.gcode.md5` entry, failing on non-UTF-8 or malformed text.
fn parse_md5_file(entry_name: &str, bytes: &[u8]) -> Result<String, InspectError> {
    let text = std::str::from_utf8(bytes).map_err(|err| InspectError::MalformedMetadata {
        entry: entry_name.to_owned(),
        detail: format!("non-UTF-8 MD5 entry: {err}"),
    })?;
    let token = text
        .split_whitespace()
        .next()
        .ok_or_else(|| InspectError::MalformedMetadata {
            entry: entry_name.to_owned(),
            detail: "empty MD5 file".to_owned(),
        })?;
    if token.len() != MD5_HEX_LEN || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(InspectError::MalformedMetadata {
            entry: entry_name.to_owned(),
            detail: format!("invalid 32-hex MD5 digest: '{token}'"),
        });
    }
    Ok(token.to_ascii_lowercase())
}

/// Extracts layer count, temperatures, and fallback duration from `;`-prefixed G-code header comments.
fn parse_gcode_header(header: &str) -> GcodeHeaderInfo {
    let mut info = GcodeHeaderInfo::default();
    let mut fallback_layers: Option<u32> = None;

    for raw_line in header.lines() {
        let line = raw_line.trim();
        let Some(comment) = line.strip_prefix(';') else {
            continue;
        };
        let comment = comment.trim();
        let lower = comment.to_ascii_lowercase();

        if let Some(rest) = lower.strip_prefix("total layer number:") {
            if let Ok(n) = rest.trim().parse::<u32>() {
                info.layer_count = Some(n);
            }
        } else if let Some(rest) = lower.strip_prefix("total layers count =") {
            if let Ok(n) = rest.trim().parse::<u32>() {
                fallback_layers = Some(n);
            }
        } else if info.nozzle_temp_c.is_none()
            && let Some(rest) = lower
                .strip_prefix("nozzle_temperature =")
                .or_else(|| lower.strip_prefix("nozzle_temperature:"))
        {
            info.nozzle_temp_c = parse_first_f64(rest);
        } else if info.bed_temp_c.is_none()
            && let Some(rest) = lower
                .strip_prefix("bed_temperature =")
                .or_else(|| lower.strip_prefix("bed_temperature:"))
                .or_else(|| lower.strip_prefix("hot_plate_temp ="))
        {
            info.bed_temp_c = parse_first_f64(rest);
        } else if info.estimated_secs.is_none()
            && let Some(rest) = lower
                .strip_prefix("estimated printing time (normal mode) =")
                .or_else(|| lower.strip_prefix("total estimated time:"))
        {
            info.estimated_secs = parse_duration_comment_secs(rest);
        }
    }

    if info.layer_count.is_none() {
        info.layer_count = fallback_layers;
    }

    info
}

/// Parses the first comma- or semicolon-delimited finite `f64` from a slicer header value.
fn parse_first_f64(raw: &str) -> Option<f64> {
    raw.split([',', ';'])
        .next()
        .and_then(|part| part.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite())
}

/// Parses human-readable duration tokens (e.g., `1d 2h 3m 4s`) into total seconds with checked arithmetic.
fn parse_duration_comment_secs(raw: &str) -> Option<u64> {
    let mut total: u64 = 0;
    let mut matched = false;
    for raw_token in raw.split_whitespace() {
        let token = raw_token.trim_matches(|c: char| matches!(c, ',' | ';'));
        if let Some(d) = token.strip_suffix('d').and_then(|v| v.parse::<u64>().ok()) {
            total = total.checked_add(d.checked_mul(SECS_PER_DAY)?)?;
            matched = true;
        } else if let Some(h) = token.strip_suffix('h').and_then(|v| v.parse::<u64>().ok()) {
            total = total.checked_add(h.checked_mul(SECS_PER_HOUR)?)?;
            matched = true;
        } else if let Some(m) = token.strip_suffix('m').and_then(|v| v.parse::<u64>().ok()) {
            total = total.checked_add(m.checked_mul(SECS_PER_MINUTE)?)?;
            matched = true;
        } else if let Some(s) = token.strip_suffix('s').and_then(|v| v.parse::<u64>().ok()) {
            total = total.checked_add(s)?;
            matched = true;
        }
    }
    matched.then_some(total)
}

/// Validates PNG magic bytes, 13-byte IHDR framing, and `1..=MAX_PNG_DIMENSION` width/height bounds.
fn validate_png_header(entry_name: &str, bytes: &[u8]) -> Result<(u32, u32), InspectError> {
    if bytes.len() < MIN_PNG_IHDR_TOTAL_BYTES {
        return Err(InspectError::InvalidPng {
            entry: entry_name.to_owned(),
            detail: format!(
                "PNG truncated ({} bytes, need at least {MIN_PNG_IHDR_TOTAL_BYTES})",
                bytes.len()
            ),
        });
    }

    if bytes[..8] != PNG_SIGNATURE {
        return Err(InspectError::InvalidPng {
            entry: entry_name.to_owned(),
            detail: "invalid PNG magic signature".to_owned(),
        });
    }

    let ihdr_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if ihdr_len != PNG_IHDR_PAYLOAD_LEN || &bytes[12..16] != b"IHDR" {
        return Err(InspectError::InvalidPng {
            entry: entry_name.to_owned(),
            detail: "missing or malformed IHDR chunk".to_owned(),
        });
    }

    let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    if width == 0 || height == 0 || width > MAX_PNG_DIMENSION || height > MAX_PNG_DIMENSION {
        return Err(InspectError::InvalidPng {
            entry: entry_name.to_owned(),
            detail: format!(
                "PNG dimensions {width}x{height} outside valid 1..={MAX_PNG_DIMENSION} bounds"
            ),
        });
    }

    Ok((width, height))
}

/// Decodes XML 1.0 attributes on an element into a key-value map, rejecting malformed attribute encodings.
pub(crate) fn collect_xml_attrs(
    entry_name: &str,
    elem: &BytesStart<'_>,
) -> Result<HashMap<String, String>, InspectError> {
    let mut attrs = HashMap::new();
    for attr_res in elem.attributes() {
        let attr = attr_res.map_err(|err| InspectError::MalformedMetadata {
            entry: entry_name.to_owned(),
            detail: format!("malformed XML attribute: {err}"),
        })?;
        let key = attr.key.as_ref().to_owned();
        let val = attr
            .normalized_value(quick_xml::XmlVersion::Explicit1_0)
            .map_err(|err| InspectError::MalformedMetadata {
                entry: entry_name.to_owned(),
                detail: format!("invalid XML attribute value for '{key}': {err}"),
            })?
            .into_owned();
        attrs.insert(key, val);
    }
    Ok(attrs)
}

/// Parses case-insensitive XML boolean literals (`true`/`1`/`yes` or `false`/`0`/`no`).
fn parse_bool_attr(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

/// Parses `Metadata/slice_info.config` XML, rejecting DOCTYPE/XXE, excess nesting, duplicate/zero plates, and truncation.
fn parse_slice_info_xml(
    entry_name: &str,
    bytes: &[u8],
    manifest: &mut SlicedArchiveManifest,
) -> Result<(), InspectError> {
    let mut reader = XmlReader::from_reader(bytes);
    let mut buf = Vec::new();
    let mut tag_stack: Vec<String> = Vec::new();
    let mut seen_plate_indices: HashSet<u32> = HashSet::new();
    let mut in_header = false;
    let mut current_plate: Option<SlicedPlateManifest> = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => {
                return Err(InspectError::XmlEntityForbidden {
                    entry: entry_name.to_owned(),
                });
            }
            Ok(Event::Start(ref e)) => {
                let tag = e.name().as_ref().to_owned();
                if tag_stack.len() >= MAX_XML_DEPTH {
                    return Err(InspectError::MalformedMetadata {
                        entry: entry_name.to_owned(),
                        detail: format!("XML nesting depth exceeds maximum {MAX_XML_DEPTH}"),
                    });
                }
                tag_stack.push(tag.clone());
                match tag.as_str() {
                    "header" => in_header = true,
                    "plate" => {
                        if current_plate.is_some() {
                            return Err(InspectError::MalformedMetadata {
                                entry: entry_name.to_owned(),
                                detail: "nested <plate> element rejected".to_owned(),
                            });
                        }
                        current_plate = Some(SlicedPlateManifest::default());
                    }
                    other => dispatch_slice_info_leaf(
                        entry_name,
                        other,
                        e,
                        in_header,
                        manifest,
                        current_plate.as_mut(),
                    )?,
                }
            }
            Ok(Event::Empty(ref e)) => {
                let tag = e.name().as_ref().to_owned();
                if tag == "plate" {
                    return Err(InspectError::MalformedMetadata {
                        entry: entry_name.to_owned(),
                        detail: "empty <plate/> missing positive <metadata key=\"index\"/>"
                            .to_owned(),
                    });
                }
                dispatch_slice_info_leaf(
                    entry_name,
                    tag.as_str(),
                    e,
                    in_header,
                    manifest,
                    current_plate.as_mut(),
                )?;
            }
            Ok(Event::End(ref e)) => {
                let tag = e.name().as_ref().to_owned();
                if tag_stack.pop().as_deref() != Some(tag.as_str()) {
                    return Err(InspectError::MalformedMetadata {
                        entry: entry_name.to_owned(),
                        detail: format!("mismatched XML closing tag '</{tag}>'"),
                    });
                }
                match tag.as_str() {
                    "header" => in_header = false,
                    "plate" => {
                        if let Some(plate) = current_plate.take() {
                            if plate.index == 0 {
                                return Err(InspectError::MalformedMetadata {
                                    entry: entry_name.to_owned(),
                                    detail: "plate missing positive <metadata key=\"index\"/>"
                                        .to_owned(),
                                });
                            }
                            if !seen_plate_indices.insert(plate.index) {
                                return Err(InspectError::MalformedMetadata {
                                    entry: entry_name.to_owned(),
                                    detail: format!("duplicate plate index {}", plate.index),
                                });
                            }
                            manifest.plates.push(plate);
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(InspectError::MalformedMetadata {
                    entry: entry_name.to_owned(),
                    detail: format!("XML parse error: {err}"),
                });
            }
        }
        buf.clear();
    }

    if !tag_stack.is_empty() {
        return Err(InspectError::MalformedMetadata {
            entry: entry_name.to_owned(),
            detail: format!("truncated XML: unclosed tags {tag_stack:?}"),
        });
    }

    Ok(())
}

/// Routes leaf elements inside `slice_info.config` to header, plate metadata, object, or filament handlers.
fn dispatch_slice_info_leaf(
    entry_name: &str,
    tag: &str,
    elem: &BytesStart<'_>,
    in_header: bool,
    manifest: &mut SlicedArchiveManifest,
    current_plate: Option<&mut SlicedPlateManifest>,
) -> Result<(), InspectError> {
    match tag {
        "header_item" if in_header => apply_header_item(entry_name, elem, manifest),
        "metadata" => {
            if let Some(plate) = current_plate {
                apply_plate_metadata(entry_name, elem, plate)?;
            }
            Ok(())
        }
        "object" => {
            if let Some(plate) = current_plate {
                apply_plate_object(entry_name, elem, plate)?;
            }
            Ok(())
        }
        "filament" => {
            if let Some(plate) = current_plate {
                apply_plate_filament(entry_name, elem, plate)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Applies `X-BBL-Client-Type` and `X-BBL-Client-Version` attributes from `<header_item>`.
fn apply_header_item(
    entry_name: &str,
    elem: &BytesStart<'_>,
    manifest: &mut SlicedArchiveManifest,
) -> Result<(), InspectError> {
    let attrs = collect_xml_attrs(entry_name, elem)?;
    if let (Some(key), Some(value)) = (attrs.get("key"), attrs.get("value")) {
        match key.as_str() {
            "X-BBL-Client-Type" => manifest.client_type = Some(value.clone()),
            "X-BBL-Client-Version" => manifest.client_version = Some(value.clone()),
            _ => {}
        }
    }
    Ok(())
}

/// Applies plate-level `<metadata key="..." value="..."/>` entries, validating positive plate indices.
fn apply_plate_metadata(
    entry_name: &str,
    elem: &BytesStart<'_>,
    plate: &mut SlicedPlateManifest,
) -> Result<(), InspectError> {
    let attrs = collect_xml_attrs(entry_name, elem)?;
    if let (Some(key), Some(value)) = (attrs.get("key"), attrs.get("value")) {
        match key.as_str() {
            "index" => {
                let idx =
                    value
                        .trim()
                        .parse::<u32>()
                        .map_err(|_| InspectError::MalformedMetadata {
                            entry: entry_name.to_owned(),
                            detail: format!("invalid plate index value '{value}'"),
                        })?;
                if idx == 0 {
                    return Err(InspectError::MalformedMetadata {
                        entry: entry_name.to_owned(),
                        detail: "plate index must be >= 1".to_owned(),
                    });
                }
                plate.index = idx;
            }
            "printer_model_id" => plate.printer_model_id = Some(value.clone()),
            "nozzle_diameters" => {
                plate.nozzle_diameters = value
                    .split([',', ';'])
                    .filter_map(|s| s.trim().parse::<f64>().ok())
                    .filter(|v| v.is_finite() && *v > 0.0)
                    .collect();
            }
            "prediction" => {
                plate.prediction_secs = value.trim().parse::<u64>().ok();
            }
            "weight" => {
                plate.weight_grams = value
                    .trim()
                    .parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite() && *v >= 0.0);
            }
            "support_used" => plate.support_used = parse_bool_attr(value),
            "outside" => plate.outside = parse_bool_attr(value),
            _ => {}
        }
    }
    Ok(())
}

/// Appends a `<object>` record to `plate.objects`.
fn apply_plate_object(
    entry_name: &str,
    elem: &BytesStart<'_>,
    plate: &mut SlicedPlateManifest,
) -> Result<(), InspectError> {
    let attrs = collect_xml_attrs(entry_name, elem)?;
    let identify_id = attrs.get("identify_id").cloned().unwrap_or_default();
    let name = attrs.get("name").cloned().unwrap_or_default();
    let skipped = attrs
        .get("skipped")
        .and_then(|v| parse_bool_attr(v))
        .unwrap_or(false);
    plate.objects.push(PlateObject {
        identify_id,
        name,
        skipped,
    });
    Ok(())
}

/// Appends a `<filament>` consumption record to `plate.filaments`, filtering out sentinel `id="255"` slots.
fn apply_plate_filament(
    entry_name: &str,
    elem: &BytesStart<'_>,
    plate: &mut SlicedPlateManifest,
) -> Result<(), InspectError> {
    let attrs = collect_xml_attrs(entry_name, elem)?;
    let Some(id) = attrs.get("id").and_then(|v| v.trim().parse::<u32>().ok()) else {
        return Ok(());
    };
    if id == SENTINEL_UNUSED_FILAMENT_ID {
        return Ok(());
    }
    plate.filaments.push(FilamentUsage {
        id,
        tray_info_idx: attrs.get("tray_info_idx").cloned(),
        filament_type: attrs.get("type").cloned(),
        color: attrs.get("color").cloned(),
        used_m: attrs
            .get("used_m")
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0),
        used_g: attrs
            .get("used_g")
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0),
        group_id: attrs.get("group_id").cloned(),
        nozzle_diameter: attrs
            .get("nozzle_diameter")
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v > 0.0),
        volume_type: attrs.get("volume_type").cloned(),
        used_for_object: attrs
            .get("used_for_object")
            .and_then(|v| parse_bool_attr(v)),
        used_for_support: attrs
            .get("used_for_support")
            .and_then(|v| parse_bool_attr(v)),
    });
    Ok(())
}

/// Parses `Metadata/project_settings.config` JSON object into a normalized [`ProjectSettingsSummary`].
fn parse_project_settings_json(
    entry_name: &str,
    bytes: &[u8],
) -> Result<ProjectSettingsSummary, InspectError> {
    let root: JsonValue =
        serde_json::from_slice(bytes).map_err(|err| InspectError::MalformedMetadata {
            entry: entry_name.to_owned(),
            detail: format!("JSON parse error: {err}"),
        })?;

    let obj = root
        .as_object()
        .ok_or_else(|| InspectError::MalformedMetadata {
            entry: entry_name.to_owned(),
            detail: "project_settings.config root must be a JSON object".to_owned(),
        })?;

    Ok(ProjectSettingsSummary {
        printer_model: json_string(obj, "printer_model"),
        curr_bed_type: json_string(obj, "curr_bed_type"),
        printable_height_mm: json_f64(obj, "printable_height"),
        nozzle_diameters: json_f64_vec(obj, "nozzle_diameter"),
        nozzle_temperatures_c: json_f64_vec(obj, "nozzle_temperature"),
        nozzle_temperatures_initial_layer_c: json_f64_vec(obj, "nozzle_temperature_initial_layer"),
        hot_plate_temps_c: json_f64_vec(obj, "hot_plate_temp"),
        textured_plate_temps_c: json_f64_vec(obj, "textured_plate_temp"),
        cool_plate_temps_c: json_f64_vec(obj, "cool_plate_temp"),
        eng_plate_temps_c: json_f64_vec(obj, "eng_plate_temp"),
        filament_types: json_string_vec(obj, "filament_type"),
        filament_colours: json_string_vec(obj, "filament_colour"),
    })
}

/// Extracts a string or first array string element for `key` from a JSON settings object.
fn json_string(obj: &serde_json::Map<String, JsonValue>, key: &str) -> Option<String> {
    match obj.get(key)? {
        JsonValue::String(s) => Some(s.clone()),
        JsonValue::Array(arr) => arr.first().and_then(JsonValue::as_str).map(str::to_owned),
        _ => None,
    }
}

/// Parses a finite `f64` from either a JSON number or numeric string.
fn parse_json_value_f64(val: &JsonValue) -> Option<f64> {
    match val {
        JsonValue::Number(n) => n.as_f64().filter(|v| v.is_finite()),
        JsonValue::String(s) => s.trim().parse::<f64>().ok().filter(|v| v.is_finite()),
        _ => None,
    }
}

/// Extracts a single finite `f64` (or first array element) for `key` from a JSON settings object.
fn json_f64(obj: &serde_json::Map<String, JsonValue>, key: &str) -> Option<f64> {
    match obj.get(key)? {
        JsonValue::Array(arr) => arr.first().and_then(parse_json_value_f64),
        other => parse_json_value_f64(other),
    }
}

/// Extracts a vector of finite `f64` values from a scalar or array JSON setting.
fn json_f64_vec(obj: &serde_json::Map<String, JsonValue>, key: &str) -> Vec<f64> {
    match obj.get(key) {
        Some(JsonValue::Array(arr)) => arr.iter().filter_map(parse_json_value_f64).collect(),
        Some(other) => parse_json_value_f64(other).into_iter().collect(),
        None => Vec::new(),
    }
}

/// Extracts a vector of strings from a scalar or array JSON setting.
fn json_string_vec(obj: &serde_json::Map<String, JsonValue>, key: &str) -> Vec<String> {
    match obj.get(key) {
        Some(JsonValue::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        Some(JsonValue::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

/// Streaming parser state tracking object/part/plate nesting in `Metadata/model_settings.config`.
#[derive(Default)]
struct ModelSettingsState {
    /// Active `<object id="...">` identifier while inside an `<object>` element.
    current_object_id: Option<String>,
    /// Active `<metadata key="name"/>` on the enclosing `<object>`.
    current_object_name: Option<String>,
    /// Active `<part id="...">` identifier while inside a `<part>` element.
    current_part_id: Option<String>,
    /// Active `<metadata key="name"/>` on the enclosing `<part>`.
    current_part_name: Option<String>,
    /// Whether the parser is currently inside a `<plate>` element.
    in_plate: bool,
    /// Whether the parser is currently inside a `<model_instance>` under `<plate>`.
    in_model_instance: bool,
    /// Active `plater_id` for the enclosing `<plate>`.
    current_plate_id: Option<u32>,
    /// Collected object and part extruder bindings.
    bindings: Vec<ModelExtruderBinding>,
    /// Mapping from `object_id` to `<object>` name, backfilled if `name` follows `extruder`.
    object_names: HashMap<String, String>,
    /// Mapping from `object_id` to `plater_id` used to backfill `plate_index` after parsing.
    object_plate_map: HashMap<String, u32>,
}

impl ModelSettingsState {
    /// Applies a `<metadata>` element to record extruder bindings, names, or object-to-plate mappings.
    fn apply_metadata(
        &mut self,
        entry_name: &str,
        elem: &BytesStart<'_>,
    ) -> Result<(), InspectError> {
        let attrs = collect_xml_attrs(entry_name, elem)?;
        let (Some(key), Some(value)) = (attrs.get("key"), attrs.get("value")) else {
            return Ok(());
        };

        if key == "name" {
            if self.current_part_id.is_some() {
                self.current_part_name = Some(value.clone());
            } else if let Some(obj_id) = self.current_object_id.as_deref() {
                self.current_object_name = Some(value.clone());
                self.object_names.insert(obj_id.to_owned(), value.clone());
            }
        } else if key == "extruder"
            && let (Some(obj_id), Ok(extruder)) = (
                self.current_object_id.as_deref(),
                value.trim().parse::<u32>(),
            )
        {
            self.bindings.push(ModelExtruderBinding {
                object_id: obj_id.to_owned(),
                object_name: self
                    .current_part_name
                    .clone()
                    .or_else(|| self.current_object_name.clone()),
                part_id: self.current_part_id.clone(),
                plate_index: None,
                extruder,
            });
        } else if self.in_plate && !self.in_model_instance && key == "plater_id" {
            self.current_plate_id = value.trim().parse::<u32>().ok();
        } else if self.in_plate
            && self.in_model_instance
            && key == "object_id"
            && let Some(plate_idx) = self.current_plate_id
        {
            self.object_plate_map.insert(value.clone(), plate_idx);
        }

        Ok(())
    }
}

/// Parses `Metadata/model_settings.config` XML to extract per-object/per-part extruder bindings with plate indices.
fn parse_model_settings_xml(
    entry_name: &str,
    bytes: &[u8],
) -> Result<Vec<ModelExtruderBinding>, InspectError> {
    let mut reader = XmlReader::from_reader(bytes);
    let mut buf = Vec::new();
    let mut tag_stack: Vec<String> = Vec::new();
    let mut state = ModelSettingsState::default();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => {
                return Err(InspectError::XmlEntityForbidden {
                    entry: entry_name.to_owned(),
                });
            }
            Ok(Event::Start(ref e)) => {
                let tag = e.name().as_ref().to_owned();
                if tag_stack.len() >= MAX_XML_DEPTH {
                    return Err(InspectError::MalformedMetadata {
                        entry: entry_name.to_owned(),
                        detail: format!("XML nesting depth exceeds maximum {MAX_XML_DEPTH}"),
                    });
                }
                tag_stack.push(tag.clone());
                match tag.as_str() {
                    "object" => {
                        let attrs = collect_xml_attrs(entry_name, e)?;
                        state.current_object_id = attrs.get("id").cloned();
                    }
                    "part" => {
                        let attrs = collect_xml_attrs(entry_name, e)?;
                        state.current_part_id = attrs.get("id").cloned();
                    }
                    "plate" => {
                        state.in_plate = true;
                        state.current_plate_id = None;
                    }
                    "model_instance" if state.in_plate => {
                        state.in_model_instance = true;
                    }
                    "metadata" => state.apply_metadata(entry_name, e)?,
                    _ => {}
                }
            }
            Ok(Event::Empty(ref e)) => {
                if e.name().as_ref() == "metadata" {
                    state.apply_metadata(entry_name, e)?;
                }
            }
            Ok(Event::End(ref e)) => {
                let tag = e.name().as_ref().to_owned();
                if tag_stack.pop().as_deref() != Some(tag.as_str()) {
                    return Err(InspectError::MalformedMetadata {
                        entry: entry_name.to_owned(),
                        detail: format!("mismatched XML closing tag '</{tag}>'"),
                    });
                }
                match tag.as_str() {
                    "object" => {
                        state.current_object_id = None;
                        state.current_object_name = None;
                        state.current_part_id = None;
                        state.current_part_name = None;
                    }
                    "part" => {
                        state.current_part_id = None;
                        state.current_part_name = None;
                    }
                    "model_instance" => state.in_model_instance = false,
                    "plate" => {
                        state.in_plate = false;
                        state.in_model_instance = false;
                        state.current_plate_id = None;
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(InspectError::MalformedMetadata {
                    entry: entry_name.to_owned(),
                    detail: format!("XML parse error: {err}"),
                });
            }
        }
        buf.clear();
    }

    if !tag_stack.is_empty() {
        return Err(InspectError::MalformedMetadata {
            entry: entry_name.to_owned(),
            detail: format!("truncated XML: unclosed tags {tag_stack:?}"),
        });
    }

    for binding in &mut state.bindings {
        if binding.object_name.is_none()
            && let Some(name) = state.object_names.get(&binding.object_id)
        {
            binding.object_name = Some(name.clone());
        }
        if binding.plate_index.is_none()
            && let Some(&plate_idx) = state.object_plate_map.get(&binding.object_id)
        {
            binding.plate_index = Some(plate_idx);
        }
    }

    Ok(state.bindings)
}
