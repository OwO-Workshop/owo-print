// SPDX-License-Identifier: Apache-2.0

//! Pure pre-flight `.gcode.3mf` ZIP structural validation, FTP remote path sanitization,
//! and `UploadTarget` -> Bambu MQTT `project_file` URI mapping.

use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::{Component, Path};

use owo_print_core::{PrintError, UploadTarget};

/// ZIP local file header magic (`PK\x03\x04`).
const ZIP_LOCAL_HEADER_SIG: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];

/// ZIP central directory file header magic (`PK\x01\x02`).
const ZIP_CENTRAL_DIR_SIG: [u8; 4] = [0x50, 0x4B, 0x01, 0x02];

/// ZIP end-of-central-directory record magic (`PK\x05\x06`).
const ZIP_EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];

/// ZIP64 end-of-central-directory locator magic (`PK\x06\x07`).
const ZIP64_EOCD_LOCATOR_SIG: [u8; 4] = [0x50, 0x4B, 0x06, 0x07];

/// ZIP64 end-of-central-directory record magic (`PK\x06\x06`).
const ZIP64_EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x06, 0x06];

/// Fixed size of a ZIP end-of-central-directory record without comment.
const ZIP_EOCD_MIN_LEN: usize = 22;

/// Fixed size of a ZIP64 end-of-central-directory locator.
const ZIP64_LOCATOR_LEN: usize = 20;

/// Fixed size of a ZIP64 end-of-central-directory record header.
const ZIP64_EOCD_MIN_LEN: usize = 56;

/// Fixed size of a ZIP central directory file header before variable fields.
const ZIP_CD_HEADER_LEN: usize = 46;

/// Fixed size of a ZIP local file header before variable fields.
const ZIP_LOCAL_HEADER_LEN: usize = 30;

/// Maximum byte span from EOF scanned for a ZIP EOCD record (22 + max 65535-byte comment).
const MAX_EOCD_SEARCH_BYTES: u64 = (ZIP_EOCD_MIN_LEN as u64) + u16::MAX as u64;

/// Maximum accepted ZIP central directory size (16 MiB) to bound memory on untrusted archives.
const MAX_ZIP_CENTRAL_DIR_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum accepted ZIP entry count inside a `.3mf` archive.
const MAX_ZIP_ENTRIES: u64 = 65_535;

/// Maximum length of a single sanitized FTP filename or directory segment.
const MAX_REMOTE_SEGMENT_LEN: usize = 255;

/// ZIP64 sentinel value indicating the true count or offset lives in the ZIP64 record.
const ZIP64_SENTINEL_U16: u16 = u16::MAX;

/// ZIP64 sentinel value indicating the true size or offset lives in the ZIP64 record.
const ZIP64_SENTINEL_U32: u32 = u32::MAX;

/// ZIP64 extended information extra-field header ID.
const ZIP64_EXTRA_FIELD_ID: u16 = 0x0001;

/// Sanitized FTPS destination paths and matching MQTT `project_file` URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedUploadTarget {
    pub remote_dir: Option<String>,
    pub remote_filename: String,
    pub remote_path: String,
    pub project_url: String,
}

impl ResolvedUploadTarget {
    /// Returns the legacy SD/USB card `file:///mnt/sdcard/...` URL corresponding to this upload.
    #[must_use]
    pub fn sd_card_file_url(&self) -> String {
        let rel = self
            .remote_path
            .strip_prefix('/')
            .unwrap_or(&self.remote_path);
        format!("file:///mnt/sdcard/{rel}")
    }
}

/// Structural metadata extracted from a validated local `.gcode.3mf` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Validated3mfMeta {
    pub file_size: u64,
    pub plate_entry: String,
}

/// Validates a remote FTP filename against path traversal, separators, NULs, and CR/LF injection.
pub fn sanitize_remote_filename(filename: &str) -> Result<&str, PrintError> {
    if filename.is_empty() || filename.trim() != filename {
        return Err(PrintError::ProtocolError(
            "remote filename must not be empty or contain surrounding whitespace".to_owned(),
        ));
    }
    if filename.len() > MAX_REMOTE_SEGMENT_LEN {
        return Err(PrintError::ProtocolError(format!(
            "remote filename exceeds maximum length of {MAX_REMOTE_SEGMENT_LEN} bytes"
        )));
    }
    if filename.bytes().any(|b| b.is_ascii_control()) {
        return Err(PrintError::ProtocolError(
            "remote filename must not contain NUL, CR, LF, or control characters".to_owned(),
        ));
    }
    if filename.contains('/') || filename.contains('\\') {
        return Err(PrintError::ProtocolError(
            "remote filename must not contain path separators ('/' or '\\')".to_owned(),
        ));
    }
    if filename == "." || filename.contains("..") {
        return Err(PrintError::ProtocolError(
            "remote filename must not contain parent directory traversal ('..')".to_owned(),
        ));
    }
    Ok(filename)
}

/// Validates and normalizes an optional remote FTP directory (e.g. `Some("cache")` or `Some("/cache")`).
pub fn sanitize_remote_dir(dir: Option<&str>) -> Result<Option<String>, PrintError> {
    let Some(raw) = dir else {
        return Ok(None);
    };
    if raw.is_empty() || raw.trim() != raw {
        return Err(PrintError::ProtocolError(
            "remote directory must not be empty or contain surrounding whitespace".to_owned(),
        ));
    }
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return Err(PrintError::ProtocolError(
            "remote directory must not contain NUL, CR, LF, or control characters".to_owned(),
        ));
    }
    if raw.contains('\\') {
        return Err(PrintError::ProtocolError(
            "remote directory must not contain backslashes".to_owned(),
        ));
    }

    let stripped = raw.strip_prefix('/').unwrap_or(raw);
    if stripped.is_empty() {
        return Err(PrintError::ProtocolError(
            "remote directory must name a directory or be omitted (None for root)".to_owned(),
        ));
    }

    let mut normalized_segments = Vec::new();
    for segment in stripped.split('/') {
        if segment.is_empty()
            || segment.trim() != segment
            || segment == "."
            || segment.contains("..")
            || segment.len() > MAX_REMOTE_SEGMENT_LEN
        {
            return Err(PrintError::ProtocolError(format!(
                "remote directory contains invalid path segment: '{segment}'"
            )));
        }
        normalized_segments.push(segment);
    }

    Ok(Some(normalized_segments.join("/")))
}

/// Sanitizes an `UploadTarget` and derives the exact FTPS `STOR` path and matching `ftp:///` URL.
pub fn resolve_upload_paths(target: &UploadTarget) -> Result<ResolvedUploadTarget, PrintError> {
    let filename = sanitize_remote_filename(&target.remote_filename)?.to_owned();
    let dir = sanitize_remote_dir(target.remote_dir.as_deref())?;

    let (remote_path, project_url) = match &dir {
        Some(clean_dir) => (
            format!("/{clean_dir}/{filename}"),
            format!("ftp:///{clean_dir}/{filename}"),
        ),
        None => (format!("/{filename}"), format!("ftp:///{filename}")),
    };

    Ok(ResolvedUploadTarget {
        remote_dir: dir,
        remote_filename: filename,
        remote_path,
        project_url,
    })
}

/// Validates an in-memory `.gcode.3mf` byte slice for valid ZIP structure and `Metadata/plate_<n>.gcode`.
pub fn validate_3mf_bytes(data: &[u8], plate_index: u32) -> Result<Validated3mfMeta, PrintError> {
    let file_size = u64::try_from(data.len())
        .map_err(|_| PrintError::ProtocolError("3MF archive size overflows u64".to_owned()))?;
    let mut cursor = Cursor::new(data);
    validate_3mf_reader(&mut cursor, file_size, plate_index)
}

/// Validates a local `.gcode.3mf` file on disk using bounded streaming reads (rejects symlinks and `..`).
pub fn validate_3mf_file(path: &Path, plate_index: u32) -> Result<Validated3mfMeta, PrintError> {
    if path.as_os_str().is_empty() {
        return Err(PrintError::ProtocolError(
            "local 3MF path must not be empty".to_owned(),
        ));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(PrintError::ProtocolError(
            "local 3MF path must not contain parent directory traversal ('..')".to_owned(),
        ));
    }

    let symlink_meta = std::fs::symlink_metadata(path)
        .map_err(|err| PrintError::ProtocolError(format!("cannot stat local 3MF file: {err}")))?;
    if symlink_meta.file_type().is_symlink() || !symlink_meta.is_file() {
        return Err(PrintError::ProtocolError(
            "local 3MF path must be a regular non-symlink file".to_owned(),
        ));
    }

    let mut file = File::open(path)?;
    let file_size = file.metadata()?.len();
    validate_3mf_reader(&mut file, file_size, plate_index)
}

struct CentralDirectoryLocator {
    entry_count: u64,
    cd_size: u64,
    cd_offset: u64,
}

fn validate_3mf_reader<R: Read + Seek>(
    reader: &mut R,
    file_size: u64,
    plate_index: u32,
) -> Result<Validated3mfMeta, PrintError> {
    if plate_index == 0 {
        return Err(PrintError::ProtocolError(
            "3MF plate_index must be 1-based (>= 1)".to_owned(),
        ));
    }

    let min_zip_len = u64::try_from(ZIP_LOCAL_HEADER_LEN + ZIP_EOCD_MIN_LEN)
        .map_err(|_| PrintError::ProtocolError("ZIP constant overflow".to_owned()))?;
    if file_size < min_zip_len {
        return Err(PrintError::ProtocolError(
            "3MF file is too small to be a valid ZIP archive".to_owned(),
        ));
    }

    reader.seek(SeekFrom::Start(0))?;
    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic)?;
    if magic != ZIP_LOCAL_HEADER_SIG {
        return Err(PrintError::ProtocolError(
            "3MF file does not begin with a valid ZIP local header signature (PK\\x03\\x04)"
                .to_owned(),
        ));
    }

    let cd = locate_central_directory(reader, file_size)?;
    if cd.entry_count == 0 || cd.entry_count > MAX_ZIP_ENTRIES {
        return Err(PrintError::ProtocolError(format!(
            "3MF ZIP entry count ({}) out of supported range 1..={MAX_ZIP_ENTRIES}",
            cd.entry_count
        )));
    }
    if cd.cd_size > MAX_ZIP_CENTRAL_DIR_BYTES {
        return Err(PrintError::ProtocolError(format!(
            "3MF ZIP central directory ({} bytes) exceeds maximum of {MAX_ZIP_CENTRAL_DIR_BYTES} bytes",
            cd.cd_size
        )));
    }
    let cd_end = cd.cd_offset.checked_add(cd.cd_size).ok_or_else(|| {
        PrintError::ProtocolError("3MF ZIP central directory offset overflows u64".to_owned())
    })?;
    if cd_end > file_size {
        return Err(PrintError::ProtocolError(
            "3MF ZIP central directory extends past end of file".to_owned(),
        ));
    }

    let cd_len = usize::try_from(cd.cd_size).map_err(|_| {
        PrintError::ProtocolError("3MF ZIP central directory length overflows usize".to_owned())
    })?;
    let mut cd_buf = vec![0u8; cd_len];
    reader.seek(SeekFrom::Start(cd.cd_offset))?;
    reader.read_exact(&mut cd_buf)?;

    let target_entry = format!("Metadata/plate_{plate_index}.gcode");
    let matched_local_offset =
        find_central_directory_entry(&cd_buf, cd.entry_count, &target_entry, file_size)?;

    let Some(local_offset) = matched_local_offset else {
        return Err(PrintError::ProtocolError(format!(
            "3MF archive is missing required sliced plate entry '{target_entry}'"
        )));
    };

    verify_local_entry_header(reader, local_offset, file_size, &target_entry)?;

    Ok(Validated3mfMeta {
        file_size,
        plate_entry: target_entry,
    })
}

fn locate_central_directory<R: Read + Seek>(
    reader: &mut R,
    file_size: u64,
) -> Result<CentralDirectoryLocator, PrintError> {
    let search_len = file_size.min(MAX_EOCD_SEARCH_BYTES);
    let search_start = file_size
        .checked_sub(search_len)
        .ok_or_else(|| PrintError::ProtocolError("ZIP EOCD search offset underflow".to_owned()))?;
    let search_len_usize = usize::try_from(search_len).map_err(|_| {
        PrintError::ProtocolError("ZIP EOCD search length overflows usize".to_owned())
    })?;

    let mut tail = vec![0u8; search_len_usize];
    reader.seek(SeekFrom::Start(search_start))?;
    reader.read_exact(&mut tail)?;

    let max_eocd_pos = tail.len().checked_sub(ZIP_EOCD_MIN_LEN).ok_or_else(|| {
        PrintError::ProtocolError("3MF archive truncated before ZIP EOCD".to_owned())
    })?;

    let mut eocd_pos = None;
    for pos in (0..=max_eocd_pos).rev() {
        if tail.get(pos..pos + 4) == Some(ZIP_EOCD_SIG.as_slice()) {
            let comment_len = usize::from(read_u16_le(&tail, pos + 20)?);
            let expected_end = pos
                .checked_add(ZIP_EOCD_MIN_LEN)
                .and_then(|v| v.checked_add(comment_len));
            if expected_end == Some(tail.len()) {
                eocd_pos = Some(pos);
                break;
            }
        }
    }

    let Some(pos) = eocd_pos else {
        return Err(PrintError::ProtocolError(
            "3MF file is missing a valid ZIP end-of-central-directory record".to_owned(),
        ));
    };

    let disk_num = read_u16_le(&tail, pos + 4)?;
    let cd_disk = read_u16_le(&tail, pos + 6)?;
    let total_entries = read_u16_le(&tail, pos + 10)?;
    let cd_size = read_u32_le(&tail, pos + 12)?;
    let cd_offset = read_u32_le(&tail, pos + 16)?;

    let is_zip64 = disk_num == ZIP64_SENTINEL_U16
        || cd_disk == ZIP64_SENTINEL_U16
        || total_entries == ZIP64_SENTINEL_U16
        || cd_size == ZIP64_SENTINEL_U32
        || cd_offset == ZIP64_SENTINEL_U32;

    if !is_zip64 {
        return Ok(CentralDirectoryLocator {
            entry_count: u64::from(total_entries),
            cd_size: u64::from(cd_size),
            cd_offset: u64::from(cd_offset),
        });
    }

    let eocd_file_offset =
        search_start
            .checked_add(u64::try_from(pos).map_err(|_| {
                PrintError::ProtocolError("ZIP EOCD offset overflows u64".to_owned())
            })?)
            .ok_or_else(|| PrintError::ProtocolError("ZIP EOCD offset overflows u64".to_owned()))?;
    let locator_offset = eocd_file_offset
        .checked_sub(ZIP64_LOCATOR_LEN as u64)
        .ok_or_else(|| {
            PrintError::ProtocolError("ZIP64 EOCD locator missing before EOCD".to_owned())
        })?;

    let mut locator = [0u8; ZIP64_LOCATOR_LEN];
    reader.seek(SeekFrom::Start(locator_offset))?;
    reader.read_exact(&mut locator)?;
    if locator[0..4] != ZIP64_EOCD_LOCATOR_SIG {
        return Err(PrintError::ProtocolError(
            "ZIP64 EOCD locator signature mismatch".to_owned(),
        ));
    }

    let zip64_eocd_offset = read_u64_le(&locator, 8)?;
    let zip64_end = zip64_eocd_offset
        .checked_add(ZIP64_EOCD_MIN_LEN as u64)
        .ok_or_else(|| PrintError::ProtocolError("ZIP64 EOCD offset overflow".to_owned()))?;
    if zip64_end > file_size {
        return Err(PrintError::ProtocolError(
            "ZIP64 EOCD record extends past end of file".to_owned(),
        ));
    }

    let mut zip64_eocd = [0u8; ZIP64_EOCD_MIN_LEN];
    reader.seek(SeekFrom::Start(zip64_eocd_offset))?;
    reader.read_exact(&mut zip64_eocd)?;
    if zip64_eocd[0..4] != ZIP64_EOCD_SIG {
        return Err(PrintError::ProtocolError(
            "ZIP64 EOCD record signature mismatch".to_owned(),
        ));
    }

    Ok(CentralDirectoryLocator {
        entry_count: read_u64_le(&zip64_eocd, 32)?,
        cd_size: read_u64_le(&zip64_eocd, 40)?,
        cd_offset: read_u64_le(&zip64_eocd, 48)?,
    })
}

fn find_central_directory_entry(
    cd_buf: &[u8],
    entry_count: u64,
    target_entry: &str,
    file_size: u64,
) -> Result<Option<u64>, PrintError> {
    let mut offset = 0usize;
    let mut matched_offset = None;

    for _ in 0..entry_count {
        let header_end = offset.checked_add(ZIP_CD_HEADER_LEN).ok_or_else(|| {
            PrintError::ProtocolError("ZIP central directory header offset overflow".to_owned())
        })?;
        let header = cd_buf.get(offset..header_end).ok_or_else(|| {
            PrintError::ProtocolError("ZIP central directory truncated inside header".to_owned())
        })?;
        if header[0..4] != ZIP_CENTRAL_DIR_SIG {
            return Err(PrintError::ProtocolError(
                "ZIP central directory entry signature mismatch".to_owned(),
            ));
        }

        let comp_size = read_u32_le(header, 20)?;
        let uncomp_size = read_u32_le(header, 24)?;
        let name_len = usize::from(read_u16_le(header, 28)?);
        let extra_len = usize::from(read_u16_le(header, 30)?);
        let comment_len = usize::from(read_u16_le(header, 32)?);
        let local_offset_32 = read_u32_le(header, 42)?;

        let name_start = header_end;
        let name_end = name_start.checked_add(name_len).ok_or_else(|| {
            PrintError::ProtocolError("ZIP entry filename offset overflow".to_owned())
        })?;
        let extra_end = name_end.checked_add(extra_len).ok_or_else(|| {
            PrintError::ProtocolError("ZIP entry extra field offset overflow".to_owned())
        })?;
        let next_offset = extra_end.checked_add(comment_len).ok_or_else(|| {
            PrintError::ProtocolError("ZIP entry comment offset overflow".to_owned())
        })?;

        let name_bytes = cd_buf.get(name_start..name_end).ok_or_else(|| {
            PrintError::ProtocolError("ZIP central directory truncated inside filename".to_owned())
        })?;
        let extra_bytes = cd_buf.get(name_end..extra_end).ok_or_else(|| {
            PrintError::ProtocolError(
                "ZIP central directory truncated inside extra field".to_owned(),
            )
        })?;
        if next_offset > cd_buf.len() {
            return Err(PrintError::ProtocolError(
                "ZIP central directory truncated inside entry comment".to_owned(),
            ));
        }

        let local_offset = if local_offset_32 == ZIP64_SENTINEL_U32 {
            extract_zip64_local_offset(extra_bytes, uncomp_size, comp_size)?
        } else {
            u64::from(local_offset_32)
        };

        let local_end = local_offset
            .checked_add(ZIP_LOCAL_HEADER_LEN as u64)
            .ok_or_else(|| {
                PrintError::ProtocolError("ZIP local file header offset overflow".to_owned())
            })?;
        if local_end > file_size {
            return Err(PrintError::ProtocolError(
                "ZIP entry local file header offset exceeds archive size".to_owned(),
            ));
        }

        if matched_offset.is_none() && name_bytes == target_entry.as_bytes() {
            matched_offset = Some(local_offset);
        }

        offset = next_offset;
    }

    Ok(matched_offset)
}

fn extract_zip64_local_offset(
    extra: &[u8],
    uncomp_size: u32,
    comp_size: u32,
) -> Result<u64, PrintError> {
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let header_id = read_u16_le(extra, pos)?;
        let data_len = usize::from(read_u16_le(extra, pos + 2)?);
        let data_start = pos + 4;
        let data_end = data_start.checked_add(data_len).ok_or_else(|| {
            PrintError::ProtocolError("ZIP64 extra field length overflow".to_owned())
        })?;
        let payload = extra
            .get(data_start..data_end)
            .ok_or_else(|| PrintError::ProtocolError("ZIP64 extra field truncated".to_owned()))?;

        if header_id == ZIP64_EXTRA_FIELD_ID {
            let mut field_pos = 0usize;
            if uncomp_size == ZIP64_SENTINEL_U32 {
                field_pos = field_pos.checked_add(8).ok_or_else(|| {
                    PrintError::ProtocolError("ZIP64 extra offset overflow".to_owned())
                })?;
            }
            if comp_size == ZIP64_SENTINEL_U32 {
                field_pos = field_pos.checked_add(8).ok_or_else(|| {
                    PrintError::ProtocolError("ZIP64 extra offset overflow".to_owned())
                })?;
            }
            return read_u64_le(payload, field_pos);
        }

        pos = data_end;
    }

    Err(PrintError::ProtocolError(
        "ZIP64 entry missing 0x0001 local header offset extra field".to_owned(),
    ))
}

fn verify_local_entry_header<R: Read + Seek>(
    reader: &mut R,
    local_offset: u64,
    file_size: u64,
    expected_name: &str,
) -> Result<(), PrintError> {
    let mut local_hdr = [0u8; ZIP_LOCAL_HEADER_LEN];
    reader.seek(SeekFrom::Start(local_offset))?;
    reader.read_exact(&mut local_hdr)?;
    if local_hdr[0..4] != ZIP_LOCAL_HEADER_SIG {
        return Err(PrintError::ProtocolError(
            "3MF matched plate entry does not point to a valid ZIP local file header".to_owned(),
        ));
    }

    let name_len = usize::from(read_u16_le(&local_hdr, 26)?);
    let name_end = local_offset
        .checked_add(ZIP_LOCAL_HEADER_LEN as u64)
        .and_then(|v| v.checked_add(name_len as u64))
        .ok_or_else(|| PrintError::ProtocolError("ZIP local entry name overflow".to_owned()))?;
    if name_end > file_size {
        return Err(PrintError::ProtocolError(
            "ZIP local entry filename extends past end of file".to_owned(),
        ));
    }

    if name_len != expected_name.len() {
        return Err(PrintError::ProtocolError(
            "ZIP local entry filename disagrees with central directory".to_owned(),
        ));
    }

    let mut local_name = vec![0u8; name_len];
    reader.read_exact(&mut local_name)?;
    if local_name != expected_name.as_bytes() {
        return Err(PrintError::ProtocolError(
            "ZIP local entry filename disagrees with central directory".to_owned(),
        ));
    }

    Ok(())
}

fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, PrintError> {
    let end = offset
        .checked_add(2)
        .ok_or_else(|| PrintError::ProtocolError("ZIP u16 offset overflow".to_owned()))?;
    let slice = buf
        .get(offset..end)
        .ok_or_else(|| PrintError::ProtocolError("ZIP record truncated reading u16".to_owned()))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, PrintError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| PrintError::ProtocolError("ZIP u32 offset overflow".to_owned()))?;
    let slice = buf
        .get(offset..end)
        .ok_or_else(|| PrintError::ProtocolError("ZIP record truncated reading u32".to_owned()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, PrintError> {
    let end = offset
        .checked_add(8)
        .ok_or_else(|| PrintError::ProtocolError("ZIP u64 offset overflow".to_owned()))?;
    let slice = buf
        .get(offset..end)
        .ok_or_else(|| PrintError::ProtocolError("ZIP record truncated reading u64".to_owned()))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}
