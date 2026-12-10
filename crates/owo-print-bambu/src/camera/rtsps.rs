// SPDX-License-Identifier: Apache-2.0

//! H2C / H2D / X1 local RTSPS (`:322`) TCP-interleaved TLS demuxer (RFC 2326, RFC 6184 H.264,
//! RFC 7798 HEVC) and Apple Silicon `VideoToolbox` piped hardware decoder with strict Access Code
//! hygiene (zero credentials in URLs, error strings, logs, or subprocess argv).

use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use owo_print_core::{AccessCode, CameraFrame, CameraFrameFormat, CameraFrameStream, PrintError};
use rustls::pki_types::ServerName;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use zeroize::{Zeroize, Zeroizing};

use crate::camera::legacy_6000::JPEG_SOI;
use crate::camera::{
    BAMBU_CAMERA_USERNAME, BambuCameraConfig, CAMERA_SHUTDOWN_TIMEOUT_SECS, RtspsDecoderMode,
    current_timestamp_ms,
};
use crate::tls::{PinnedLanCertVerifier, build_lan_tls_config};
use crate::transport::{map_handshake_error, read_bounded_utf8_line};

/// Canonical Bambu Lab H2C / H2D / X1 RTSPS live stream path.
pub const RTSPS_STREAM_PATH: &str = "/streaming/live/1";

/// Standard RTSP success status code (`200 OK`).
const RTSP_STATUS_OK: u16 = 200;

/// Standard RTSP authentication challenge status code (`401 Unauthorized`).
const RTSP_STATUS_UNAUTHORIZED: u16 = 401;

/// Maximum byte length accepted for a `WWW-Authenticate: Digest ...` header value.
const RTSP_MAX_DIGEST_CHALLENGE_BYTES: usize = 1024;

/// Maximum byte length accepted for any single Digest challenge parameter value.
const RTSP_MAX_DIGEST_PARAM_BYTES: usize = 256;

/// Maximum number of `key=value` parameters accepted in one Digest challenge.
const RTSP_MAX_DIGEST_PARAMS: usize = 16;

/// Maximum byte length of a single RTSP response header line.
const RTSP_MAX_LINE_BYTES: usize = 4096;

/// Maximum number of header lines accepted in a single RTSP response.
const RTSP_MAX_HEADER_LINES: usize = 64;

/// Maximum SDP body size accepted from RTSP `DESCRIBE` (64 KiB).
const RTSP_MAX_BODY_BYTES: usize = 64 * 1024;

/// Maximum consecutive non-`$` lines skipped in the interleaved demuxer before failing closed.
const RTSP_MAX_SKIPPED_TEXT_LINES: usize = 64;

/// Minimum RFC 3550 RTP fixed header length in bytes.
const RTP_MIN_HEADER_LEN: usize = 12;

/// Expected RFC 3550 RTP protocol version.
const RTP_VERSION_2: u8 = 2;

/// Annex-B 4-byte NAL start code (`00 00 00 01`).
const ANNEX_B_START_CODE: [u8; 4] = [0x00, 0x00, 0x00, 0x01];

/// RFC 6184 H.264 NAL unit type for STAP-A aggregation packets.
const H264_NAL_STAP_A: u8 = 24;

/// RFC 6184 H.264 NAL unit type for FU-A fragmentation units.
const H264_NAL_FU_A: u8 = 28;

/// RFC 7798 HEVC NAL unit type for Aggregation Packets (AP).
const HEVC_NAL_AP: u8 = 48;

/// RFC 7798 HEVC NAL unit type for Fragmentation Units (FU).
const HEVC_NAL_FU: u8 = 49;

/// Default RTP interleaved channel index negotiated via `interleaved=0-1`.
const DEFAULT_RTP_INTERLEAVED_CHANNEL: u8 = 0;

/// Bounded capacity for piping Annex-B access units to the hardware decoder thread.
const DECODER_PIPE_QUEUE_CAPACITY: usize = 4;

/// Read chunk size (16 KiB) when draining decoded MJPEG frames from `ffmpeg` stdout.
const DECODER_STDOUT_CHUNK_BYTES: usize = 16 * 1024;

/// Default `ffmpeg` binary name looked up in `PATH` under `RtspsDecoderMode::AutoVideoToolbox`.
const DEFAULT_FFMPEG_BIN: &str = "ffmpeg";

/// JPEG marker prefix byte (`0xFF`) that starts every marker in a JPEG stream.
const JPEG_MARKER_PREFIX: u8 = 0xFF;
/// Second byte of the Start-of-Image marker (`FF D8`).
const JPEG_MARKER_SOI_LO: u8 = 0xD8;
/// Second byte of the End-of-Image marker (`FF D9`).
const JPEG_MARKER_EOI_LO: u8 = 0xD9;
/// Second byte of the Start-of-Scan marker (`FF DA`), after which entropy-coded data begins.
const JPEG_MARKER_SOS_LO: u8 = 0xDA;
/// Second byte of the first restart marker (`FF D0`), which carries no length field.
const JPEG_MARKER_RST0_LO: u8 = 0xD0;
/// Second byte of the last restart marker (`FF D7`), which carries no length field.
const JPEG_MARKER_RST7_LO: u8 = 0xD7;
/// Second byte of the standalone TEM marker (`FF 01`), which carries no length field.
const JPEG_MARKER_TEM_LO: u8 = 0x01;

/// Video codec announced in the RTSPS `DESCRIBE` SDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RtspsVideoCodec {
    /// H.264 / AVC, depacketized per RFC 6184; the default when the SDP names no codec.
    H264,
    /// H.265 / HEVC, depacketized per RFC 7798.
    Hevc,
}

/// Parsed video track metadata extracted from an RTSPS `DESCRIBE` SDP document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtspsSdpInfo {
    /// Absolute `rtsps://` track URI for `SETUP`, pinned to the base URL's authority.
    pub control_uri: String,
    /// Video codec from the track's `a=rtpmap`.
    pub codec: RtspsVideoCodec,
    /// Decoded parameter-set NAL units (VPS/SPS/PPS) from `a=fmtp`, in SDP order.
    pub sprop_nalus: Vec<Vec<u8>>,
}

/// Builds the explicit argv array for piping raw Annex-B frames into `ffmpeg -hwaccel videotoolbox`
/// on Apple Silicon (`aarch64-apple-darwin`) with ZERO URLs or credentials observable in `ps aux`.
#[must_use]
pub fn build_ffmpeg_videotoolbox_args(codec: RtspsVideoCodec) -> Vec<&'static str> {
    let input_format = match codec {
        RtspsVideoCodec::H264 => "h264",
        RtspsVideoCodec::Hevc => "hevc",
    };
    vec![
        "-hide_banner",
        "-loglevel",
        "error",
        "-hwaccel",
        "videotoolbox",
        "-f",
        input_format,
        "-i",
        "pipe:0",
        "-f",
        "image2pipe",
        "-vcodec",
        "mjpeg",
        "-pix_fmt",
        "yuvj420p",
        "-strict",
        "-1",
        "-q:v",
        "5",
        "pipe:1",
    ]
}

/// Parses an RTSP `DESCRIBE` SDP payload for the video track control URI, codec, and H.264/HEVC
/// parameter-set NAL units (`sprop-parameter-sets`, `sprop-vps`, `sprop-sps`, `sprop-pps`).
///
/// Only lines inside `m=video` sections count. Fails with `ProtocolError` when there is no video
/// section, a parameter set is not valid base64 or `base_url` is not `rtsps://`, and with
/// `NonLanAddressRejected` when `a=control` points away from `base_url`'s authority.
pub fn parse_sdp_video_track(sdp: &str, base_url: &str) -> Result<RtspsSdpInfo, PrintError> {
    let mut in_video_section = false;
    let mut saw_video_section = false;
    let mut codec = RtspsVideoCodec::H264;
    let mut track_control: Option<String> = None;
    let mut sprop_nalus = Vec::new();

    for raw_line in sdp.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(media) = line.strip_prefix("m=") {
            in_video_section = media.starts_with("video ");
            if in_video_section {
                saw_video_section = true;
            }
            continue;
        }
        if !in_video_section {
            continue;
        }
        if let Some(rtpmap) = line.strip_prefix("a=rtpmap:") {
            let upper = rtpmap.to_ascii_uppercase();
            if upper.contains("H265/") || upper.contains("HEVC/") {
                codec = RtspsVideoCodec::Hevc;
            } else if upper.contains("H264/") {
                codec = RtspsVideoCodec::H264;
            }
        } else if let Some(control) = line.strip_prefix("a=control:") {
            let trimmed = control.trim();
            if !trimmed.is_empty() && trimmed != "*" {
                track_control = Some(trimmed.to_owned());
            }
        } else if let Some(fmtp) = line.strip_prefix("a=fmtp:") {
            let params_str = fmtp
                .trim()
                .split_once(' ')
                .map_or(fmtp.trim(), |(_, rest)| rest.trim());
            for param in params_str.split(';') {
                let item = param.trim();
                let sprop_list = item
                    .strip_prefix("sprop-parameter-sets=")
                    .or_else(|| item.strip_prefix("sprop-vps="))
                    .or_else(|| item.strip_prefix("sprop-sps="))
                    .or_else(|| item.strip_prefix("sprop-pps="));
                if let Some(sprop) = sprop_list {
                    for b64_nal in sprop.split(',') {
                        let trimmed = b64_nal.trim();
                        if !trimmed.is_empty() {
                            let decoded = base64_decode(trimmed)?;
                            if !decoded.is_empty() {
                                sprop_nalus.push(decoded);
                            }
                        }
                    }
                }
            }
        }
    }

    if !saw_video_section {
        return Err(PrintError::ProtocolError(
            "RTSPS SDP response did not advertise a video media section".to_owned(),
        ));
    }

    let control_uri = resolve_sdp_control_uri(track_control.as_deref(), base_url)?;

    Ok(RtspsSdpInfo {
        control_uri,
        codec,
        sprop_nalus,
    })
}

/// Resolves the SDP `a=control` value against `base_url` into an absolute `rtsps://` URI.
///
/// `None` returns `base_url`. Absolute `rtsp`/`rtsps` values must name the base authority, or
/// its bare host when the base uses `:322`, and are rewritten onto the base authority. Relative
/// values are joined to the base. Fails with `ProtocolError` on whitespace or control bytes, and
/// `NonLanAddressRejected` on any other scheme, `@` userinfo or a foreign authority.
fn resolve_sdp_control_uri(
    track_control: Option<&str>,
    base_url: &str,
) -> Result<String, PrintError> {
    let Some(ctrl) = track_control else {
        return Ok(base_url.to_owned());
    };

    if ctrl
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(PrintError::ProtocolError(
            "RTSPS SDP a=control contains invalid whitespace or control characters".to_owned(),
        ));
    }

    let (base_authority, base_host_only) = parse_base_rtsp_authority(base_url)?;

    if let Some((scheme, rest)) = ctrl.split_once("://") {
        if !(scheme.eq_ignore_ascii_case("rtsps") || scheme.eq_ignore_ascii_case("rtsp")) {
            return Err(PrintError::NonLanAddressRejected(format!(
                "RTSPS SDP a=control used disallowed scheme '{scheme}'"
            )));
        }

        let (ctrl_authority, ctrl_path) = match rest.find(['/', '?']) {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };

        // Block userinfo/authority spoofing (`@`) and verify authority matches pinned printer IP[:port].
        let authority_matches = !ctrl_authority.contains('@')
            && (ctrl_authority == base_authority
                || (base_authority.ends_with(":322") && ctrl_authority == base_host_only));
        if !authority_matches {
            return Err(PrintError::NonLanAddressRejected(
                "RTSPS SDP a=control redirected outside the pinned printer authority".to_owned(),
            ));
        }

        // Preserve pinned rtsps://<authority> while keeping the printer's relative track path.
        return Ok(format!("rtsps://{base_authority}{ctrl_path}"));
    }

    // Reject ambiguous `scheme:...` values (e.g. `javascript:` or `file:`) before a `/`.
    if let Some(colon_idx) = ctrl.find(':') {
        let slash_idx = ctrl.find('/').unwrap_or(ctrl.len());
        if colon_idx < slash_idx {
            return Err(PrintError::NonLanAddressRejected(
                "RTSPS SDP a=control contains an unexpected URI scheme".to_owned(),
            ));
        }
    }

    if ctrl.starts_with('/') {
        Ok(format!("rtsps://{base_authority}{ctrl}"))
    } else {
        let trimmed_base = base_url.trim_end_matches('/');
        Ok(format!("{trimmed_base}/{ctrl}"))
    }
}

/// Splits an `rtsps://host[:port]/...` URL into its `host[:port]` authority and bare host.
///
/// Fails with `ProtocolError` when the scheme is not `rtsps://` or the authority is empty.
fn parse_base_rtsp_authority(base_url: &str) -> Result<(&str, &str), PrintError> {
    let rest = base_url.strip_prefix("rtsps://").ok_or_else(|| {
        PrintError::ProtocolError("RTSPS base_url must start with 'rtsps://'".to_owned())
    })?;
    let authority = rest.split('/').next().unwrap_or(rest);
    if authority.is_empty() {
        return Err(PrintError::ProtocolError(
            "RTSPS base_url missing host authority".to_owned(),
        ));
    }
    let host_only = authority
        .rsplit_once(':')
        .map_or(authority, |(host, _)| host);
    Ok((authority, host_only))
}

/// Fields of an RFC 3550 RTP packet the depacketizers need, borrowing the payload.
struct ParsedRtpPacket<'a> {
    /// Marker bit, set on the last packet of an access unit.
    marker: bool,
    /// RTP timestamp; a change starts a new access unit.
    timestamp: u32,
    /// Payload after the CSRC list and header extension, with padding stripped.
    payload: &'a [u8],
}

/// Parses an RFC 3550 RTP packet header and slices out its payload.
///
/// Fails with `ProtocolError` when the packet is shorter than its header, CSRC list, extension or
/// padding claims, or its version is not 2.
fn parse_rtp_packet(rtp_packet: &[u8]) -> Result<ParsedRtpPacket<'_>, PrintError> {
    if rtp_packet.len() < RTP_MIN_HEADER_LEN {
        return Err(PrintError::ProtocolError(format!(
            "RTP packet shorter than {RTP_MIN_HEADER_LEN}-byte header ({} bytes)",
            rtp_packet.len()
        )));
    }

    let version = rtp_packet[0] >> 6;
    if version != RTP_VERSION_2 {
        return Err(PrintError::ProtocolError(format!(
            "unsupported RTP version {version} (expected {RTP_VERSION_2})"
        )));
    }

    let padding = (rtp_packet[0] & 0x20) != 0;
    let extension = (rtp_packet[0] & 0x10) != 0;
    let csrc_count = usize::from(rtp_packet[0] & 0x0F);
    let marker = (rtp_packet[1] & 0x80) != 0;
    let timestamp =
        u32::from_be_bytes([rtp_packet[4], rtp_packet[5], rtp_packet[6], rtp_packet[7]]);

    let mut offset = RTP_MIN_HEADER_LEN
        .checked_add(csrc_count * 4)
        .ok_or_else(|| PrintError::ProtocolError("RTP CSRC offset overflow".to_owned()))?;
    if offset > rtp_packet.len() {
        return Err(PrintError::ProtocolError(
            "RTP packet truncated inside CSRC list".to_owned(),
        ));
    }

    if extension {
        let ext_end = offset
            .checked_add(4)
            .ok_or_else(|| PrintError::ProtocolError("RTP extension offset overflow".to_owned()))?;
        let ext_hdr = rtp_packet.get(offset..ext_end).ok_or_else(|| {
            PrintError::ProtocolError("RTP packet truncated inside extension header".to_owned())
        })?;
        let ext_words = usize::from(u16::from_be_bytes([ext_hdr[2], ext_hdr[3]]));
        let ext_bytes = ext_words
            .checked_mul(4)
            .ok_or_else(|| PrintError::ProtocolError("RTP extension length overflow".to_owned()))?;
        offset = ext_end
            .checked_add(ext_bytes)
            .ok_or_else(|| PrintError::ProtocolError("RTP extension end overflow".to_owned()))?;
        if offset > rtp_packet.len() {
            return Err(PrintError::ProtocolError(
                "RTP packet truncated inside header extension".to_owned(),
            ));
        }
    }

    let mut payload_end = rtp_packet.len();
    if padding {
        let pad_len = usize::from(*rtp_packet.last().ok_or_else(|| {
            PrintError::ProtocolError("empty RTP packet with padding flag".to_owned())
        })?);
        let available = payload_end
            .checked_sub(offset)
            .ok_or_else(|| PrintError::ProtocolError("RTP payload bounds underflow".to_owned()))?;
        if pad_len == 0 || pad_len > available {
            return Err(PrintError::ProtocolError(
                "invalid RTP padding length".to_owned(),
            ));
        }
        payload_end = payload_end
            .checked_sub(pad_len)
            .ok_or_else(|| PrintError::ProtocolError("RTP padding underflow".to_owned()))?;
    }

    Ok(ParsedRtpPacket {
        marker,
        timestamp,
        payload: &rtp_packet[offset..payload_end],
    })
}

/// Pure RFC 6184 H.264 RTP depacketizer assembling bounded Annex-B access units.
#[derive(Debug)]
pub struct H264RtpDepacketizer {
    /// Upper bound on one access unit and on one reassembled FU-A NAL.
    max_frame_bytes: usize,
    /// SDP parameter sets still to prepend; emptied by the first appended NAL.
    pending_sprop_nalus: Vec<Vec<u8>>,
    /// RTP timestamp of the access unit being assembled.
    current_timestamp: Option<u32>,
    /// Annex-B bytes of the access unit being assembled.
    access_unit: Vec<u8>,
    /// FU-A NAL being reassembled, starting with its rebuilt NAL header.
    fragment_buffer: Vec<u8>,
    /// Whether an FU-A start was seen and its end is still pending.
    in_fragment: bool,
}

impl H264RtpDepacketizer {
    /// Creates a new bounded H.264 RTP depacketizer, optionally prepending SDP SPS/PPS NALUs
    /// to the first emitted access unit.
    #[must_use]
    pub fn new(max_frame_bytes: usize, sprop_nalus: Vec<Vec<u8>>) -> Self {
        Self {
            max_frame_bytes,
            pending_sprop_nalus: sprop_nalus,
            current_timestamp: None,
            access_unit: Vec::new(),
            fragment_buffer: Vec::new(),
            in_fragment: false,
        }
    }

    /// Consumes one raw RTP packet and returns zero, one, or two completed Annex-B access units.
    ///
    /// A timestamp change flushes the pending unit and drops any unfinished FU-A; the marker bit
    /// flushes the current one. Unknown NAL types are ignored, and FU-A middles or ends with no
    /// start are dropped. Fails with `ProtocolError` on a malformed RTP header, a truncated
    /// STAP-A or FU-A, an FU-A with both S and E set, or a unit over `max_frame_bytes`; an
    /// oversize clears the unit being built.
    pub fn push_rtp_packet(&mut self, rtp_packet: &[u8]) -> Result<Vec<Vec<u8>>, PrintError> {
        let parsed = parse_rtp_packet(rtp_packet)?;
        if parsed.payload.is_empty() {
            return Ok(Vec::new());
        }

        let mut completed = Vec::new();
        if let Some(prev_ts) = self.current_timestamp
            && prev_ts != parsed.timestamp
        {
            // A fragment whose end packet was lost must not glue onto the next access unit.
            self.in_fragment = false;
            self.fragment_buffer.clear();
            if !self.access_unit.is_empty() {
                completed.push(std::mem::take(&mut self.access_unit));
            }
        }
        self.current_timestamp = Some(parsed.timestamp);

        let payload = parsed.payload;
        let nal_type = payload[0] & 0x1F;
        match nal_type {
            1..=23 => {
                self.in_fragment = false;
                self.fragment_buffer.clear();
                self.append_annex_b_nal(payload)?;
            }
            H264_NAL_STAP_A => {
                self.in_fragment = false;
                self.fragment_buffer.clear();
                let mut pos = 1usize;
                while pos < payload.len() {
                    let len_end = pos.checked_add(2).ok_or_else(|| {
                        PrintError::ProtocolError("STAP-A length offset overflow".to_owned())
                    })?;
                    let len_bytes = payload.get(pos..len_end).ok_or_else(|| {
                        PrintError::ProtocolError("truncated STAP-A NALU length".to_owned())
                    })?;
                    let nal_len = usize::from(u16::from_be_bytes([len_bytes[0], len_bytes[1]]));
                    let nal_end = len_end.checked_add(nal_len).ok_or_else(|| {
                        PrintError::ProtocolError("STAP-A NALU offset overflow".to_owned())
                    })?;
                    let nal = payload.get(len_end..nal_end).ok_or_else(|| {
                        PrintError::ProtocolError("truncated STAP-A NALU payload".to_owned())
                    })?;
                    if !nal.is_empty() {
                        self.append_annex_b_nal(nal)?;
                    }
                    pos = nal_end;
                }
            }
            H264_NAL_FU_A => {
                if payload.len() < 2 {
                    return Err(PrintError::ProtocolError(
                        "truncated H.264 FU-A fragment".to_owned(),
                    ));
                }
                let fu_indicator = payload[0];
                let fu_header = payload[1];
                let is_start = (fu_header & 0x80) != 0;
                let is_end = (fu_header & 0x40) != 0;
                if is_start && is_end {
                    self.in_fragment = false;
                    self.fragment_buffer.clear();
                    return Err(PrintError::ProtocolError(
                        "invalid H.264 FU-A packet with both S and E bits set".to_owned(),
                    ));
                }

                let reconstructed_nal_header = (fu_indicator & 0xE0) | (fu_header & 0x1F);
                let frag = &payload[2..];

                if is_start {
                    self.fragment_buffer.clear();
                    self.in_fragment = true;
                    let needed = 1usize.checked_add(frag.len()).ok_or_else(|| {
                        PrintError::ProtocolError("FU-A fragment length overflow".to_owned())
                    })?;
                    if needed > self.max_frame_bytes {
                        self.in_fragment = false;
                        return Err(PrintError::ProtocolError(format!(
                            "RTSPS FU-A fragment exceeds max_frame_bytes ({})",
                            self.max_frame_bytes
                        )));
                    }
                    self.fragment_buffer.push(reconstructed_nal_header);
                    self.fragment_buffer.extend_from_slice(frag);
                } else if self.in_fragment {
                    let next_len = self
                        .fragment_buffer
                        .len()
                        .checked_add(frag.len())
                        .ok_or_else(|| {
                            PrintError::ProtocolError("FU-A reassembly length overflow".to_owned())
                        })?;
                    if next_len > self.max_frame_bytes {
                        self.in_fragment = false;
                        self.fragment_buffer.clear();
                        return Err(PrintError::ProtocolError(format!(
                            "RTSPS FU-A reassembled frame exceeds max_frame_bytes ({})",
                            self.max_frame_bytes
                        )));
                    }
                    self.fragment_buffer.extend_from_slice(frag);
                }

                if is_end && self.in_fragment {
                    let assembled = std::mem::take(&mut self.fragment_buffer);
                    self.in_fragment = false;
                    self.append_annex_b_nal(&assembled)?;
                }
            }
            _ => {}
        }

        if parsed.marker && !self.access_unit.is_empty() {
            completed.push(std::mem::take(&mut self.access_unit));
        }

        Ok(completed)
    }

    /// Appends `nal` to the access unit, first flushing any pending SDP parameter sets.
    ///
    /// Fails with `push_bounded_nal`'s error.
    fn append_annex_b_nal(&mut self, nal: &[u8]) -> Result<(), PrintError> {
        if !self.pending_sprop_nalus.is_empty() {
            let sprops = std::mem::take(&mut self.pending_sprop_nalus);
            for sprop in sprops {
                self.push_bounded_nal(&sprop)?;
            }
        }
        self.push_bounded_nal(nal)
    }

    /// Appends one Annex-B start code plus `nal` to the access unit.
    ///
    /// Fails with `ProtocolError` and clears the unit when it would exceed `max_frame_bytes`.
    fn push_bounded_nal(&mut self, nal: &[u8]) -> Result<(), PrintError> {
        let added = ANNEX_B_START_CODE
            .len()
            .checked_add(nal.len())
            .and_then(|v| self.access_unit.len().checked_add(v))
            .ok_or_else(|| {
                PrintError::ProtocolError("RTSPS Annex-B frame length overflow".to_owned())
            })?;
        if added > self.max_frame_bytes {
            self.access_unit.clear();
            return Err(PrintError::ProtocolError(format!(
                "RTSPS Annex-B access unit exceeds max_frame_bytes ({})",
                self.max_frame_bytes
            )));
        }
        self.access_unit.extend_from_slice(&ANNEX_B_START_CODE);
        self.access_unit.extend_from_slice(nal);
        Ok(())
    }
}

/// Pure RFC 7798 HEVC/H.265 RTP depacketizer assembling bounded Annex-B access units.
#[derive(Debug)]
pub struct HevcRtpDepacketizer {
    /// Upper bound on one access unit and on one reassembled FU NAL.
    max_frame_bytes: usize,
    /// SDP parameter sets still to prepend; emptied by the first appended NAL.
    pending_sprop_nalus: Vec<Vec<u8>>,
    /// RTP timestamp of the access unit being assembled.
    current_timestamp: Option<u32>,
    /// Annex-B bytes of the access unit being assembled.
    access_unit: Vec<u8>,
    /// FU NAL being reassembled, starting with its rebuilt 2-byte NAL header.
    fragment_buffer: Vec<u8>,
    /// Whether an FU start was seen and its end is still pending.
    in_fragment: bool,
}

impl HevcRtpDepacketizer {
    /// Creates a new bounded HEVC RTP depacketizer, optionally prepending SDP VPS/SPS/PPS NALUs.
    #[must_use]
    pub fn new(max_frame_bytes: usize, sprop_nalus: Vec<Vec<u8>>) -> Self {
        Self {
            max_frame_bytes,
            pending_sprop_nalus: sprop_nalus,
            current_timestamp: None,
            access_unit: Vec::new(),
            fragment_buffer: Vec::new(),
            in_fragment: false,
        }
    }

    /// Consumes one raw HEVC RTP packet and returns zero, one, or two completed Annex-B units.
    ///
    /// Payloads shorter than the 2-byte NAL header are ignored. A timestamp change flushes the
    /// pending unit and drops any unfinished FU; the marker bit flushes the current one. PACI and
    /// other unknown types are ignored, and FU middles or ends with no start are dropped. Fails
    /// with `ProtocolError` on a malformed RTP header, a truncated AP or FU, an FU with both S and
    /// E set, or a unit over `max_frame_bytes`.
    pub fn push_rtp_packet(&mut self, rtp_packet: &[u8]) -> Result<Vec<Vec<u8>>, PrintError> {
        let parsed = parse_rtp_packet(rtp_packet)?;
        if parsed.payload.len() < 2 {
            return Ok(Vec::new());
        }

        let mut completed = Vec::new();
        if let Some(prev_ts) = self.current_timestamp
            && prev_ts != parsed.timestamp
        {
            self.in_fragment = false;
            self.fragment_buffer.clear();
            if !self.access_unit.is_empty() {
                completed.push(std::mem::take(&mut self.access_unit));
            }
        }
        self.current_timestamp = Some(parsed.timestamp);

        let payload = parsed.payload;
        let nal_type = (payload[0] >> 1) & 0x3F;
        match nal_type {
            0..=47 => {
                self.in_fragment = false;
                self.fragment_buffer.clear();
                self.append_annex_b_nal(payload)?;
            }
            HEVC_NAL_AP => {
                self.in_fragment = false;
                self.fragment_buffer.clear();
                let mut pos = 2usize;
                while pos < payload.len() {
                    let len_end = pos.checked_add(2).ok_or_else(|| {
                        PrintError::ProtocolError("HEVC AP length offset overflow".to_owned())
                    })?;
                    let len_bytes = payload.get(pos..len_end).ok_or_else(|| {
                        PrintError::ProtocolError("truncated HEVC AP NALU length".to_owned())
                    })?;
                    let nal_len = usize::from(u16::from_be_bytes([len_bytes[0], len_bytes[1]]));
                    let nal_end = len_end.checked_add(nal_len).ok_or_else(|| {
                        PrintError::ProtocolError("HEVC AP NALU offset overflow".to_owned())
                    })?;
                    let nal = payload.get(len_end..nal_end).ok_or_else(|| {
                        PrintError::ProtocolError("truncated HEVC AP NALU payload".to_owned())
                    })?;
                    if !nal.is_empty() {
                        self.append_annex_b_nal(nal)?;
                    }
                    pos = nal_end;
                }
            }
            HEVC_NAL_FU => {
                if payload.len() < 3 {
                    return Err(PrintError::ProtocolError(
                        "truncated HEVC FU fragment".to_owned(),
                    ));
                }
                let hdr0 = payload[0];
                let hdr1 = payload[1];
                let fu_header = payload[2];
                let is_start = (fu_header & 0x80) != 0;
                let is_end = (fu_header & 0x40) != 0;
                if is_start && is_end {
                    self.in_fragment = false;
                    self.fragment_buffer.clear();
                    return Err(PrintError::ProtocolError(
                        "invalid HEVC FU packet with both S and E bits set".to_owned(),
                    ));
                }
                let fu_type = fu_header & 0x3F;
                let reconstructed_hdr0 = (hdr0 & 0x81) | (fu_type << 1);
                let frag = &payload[3..];

                if is_start {
                    self.fragment_buffer.clear();
                    self.in_fragment = true;
                    let needed = 2usize.checked_add(frag.len()).ok_or_else(|| {
                        PrintError::ProtocolError("HEVC FU fragment length overflow".to_owned())
                    })?;
                    if needed > self.max_frame_bytes {
                        self.in_fragment = false;
                        return Err(PrintError::ProtocolError(format!(
                            "RTSPS HEVC FU fragment exceeds max_frame_bytes ({})",
                            self.max_frame_bytes
                        )));
                    }
                    self.fragment_buffer.push(reconstructed_hdr0);
                    self.fragment_buffer.push(hdr1);
                    self.fragment_buffer.extend_from_slice(frag);
                } else if self.in_fragment {
                    let next_len = self
                        .fragment_buffer
                        .len()
                        .checked_add(frag.len())
                        .ok_or_else(|| {
                            PrintError::ProtocolError(
                                "HEVC FU reassembly length overflow".to_owned(),
                            )
                        })?;
                    if next_len > self.max_frame_bytes {
                        self.in_fragment = false;
                        self.fragment_buffer.clear();
                        return Err(PrintError::ProtocolError(format!(
                            "RTSPS HEVC FU frame exceeds max_frame_bytes ({})",
                            self.max_frame_bytes
                        )));
                    }
                    self.fragment_buffer.extend_from_slice(frag);
                }

                if is_end && self.in_fragment {
                    let assembled = std::mem::take(&mut self.fragment_buffer);
                    self.in_fragment = false;
                    self.append_annex_b_nal(&assembled)?;
                }
            }
            _ => {}
        }

        if parsed.marker && !self.access_unit.is_empty() {
            completed.push(std::mem::take(&mut self.access_unit));
        }

        Ok(completed)
    }

    /// Appends `nal` to the access unit, first flushing any pending SDP parameter sets.
    ///
    /// Fails with `push_bounded_nal`'s error.
    fn append_annex_b_nal(&mut self, nal: &[u8]) -> Result<(), PrintError> {
        if !self.pending_sprop_nalus.is_empty() {
            let sprops = std::mem::take(&mut self.pending_sprop_nalus);
            for sprop in sprops {
                self.push_bounded_nal(&sprop)?;
            }
        }
        self.push_bounded_nal(nal)
    }

    /// Appends one Annex-B start code plus `nal` to the access unit.
    ///
    /// Fails with `ProtocolError` and clears the unit when it would exceed `max_frame_bytes`.
    fn push_bounded_nal(&mut self, nal: &[u8]) -> Result<(), PrintError> {
        let added = ANNEX_B_START_CODE
            .len()
            .checked_add(nal.len())
            .and_then(|v| self.access_unit.len().checked_add(v))
            .ok_or_else(|| {
                PrintError::ProtocolError("RTSPS HEVC Annex-B length overflow".to_owned())
            })?;
        if added > self.max_frame_bytes {
            self.access_unit.clear();
            return Err(PrintError::ProtocolError(format!(
                "RTSPS HEVC Annex-B access unit exceeds max_frame_bytes ({})",
                self.max_frame_bytes
            )));
        }
        self.access_unit.extend_from_slice(&ANNEX_B_START_CODE);
        self.access_unit.extend_from_slice(nal);
        Ok(())
    }
}

/// Position of `JpegStreamExtractor` inside the JPEG byte stream.
///
/// `is_sos` marks a Start-of-Scan segment, after which entropy-coded data follows instead of
/// another header marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JpegScanState {
    /// Discarding bytes until `FF D8`; `prev_ff` is whether the last byte was `0xFF`.
    SeekingSoi { prev_ff: bool },
    /// In the header section, expecting the `0xFF` that starts the next marker.
    HeadersExpectPrefix,
    /// Just read a header `0xFF`; the next byte names the marker.
    HeadersMarkerType,
    /// Expecting the high byte of a segment length.
    SegmentLenHi { is_sos: bool },
    /// Expecting the low byte of a segment length whose high byte is `hi`.
    SegmentLenLo { hi: u8, is_sos: bool },
    /// Copying a segment body with `remaining` bytes left.
    SegmentBody { remaining: usize, is_sos: bool },
    /// Copying entropy-coded data, watching for an unstuffed marker after `0xFF`.
    EntropyScan { prev_ff: bool },
}

/// Segment-aware bounded MJPEG stream framer that skips length-prefixed JPEG headers (`APPn`,
/// `DQT`, `DHT`, `COM`, `SOF`, `SOS`) before scanning entropy-coded data for unstuffed `0xFF 0xD9`.
#[derive(Debug)]
pub struct JpegStreamExtractor {
    /// Upper bound on one buffered frame.
    max_frame_bytes: usize,
    /// Where the scanner is in the current frame.
    state: JpegScanState,
    /// Bytes of the frame being assembled, starting at its SOI.
    buffer: Vec<u8>,
}

impl JpegStreamExtractor {
    /// Creates a new bounded JPEG stream extractor capped at `max_frame_bytes` per frame.
    #[must_use]
    pub fn new(max_frame_bytes: usize) -> Self {
        Self {
            max_frame_bytes,
            state: JpegScanState::SeekingSoi { prev_ff: false },
            buffer: Vec::new(),
        }
    }

    /// Feeds raw bytes from an MJPEG pipe and returns all completed JPEG frames.
    ///
    /// Bytes before an SOI are discarded, and a partial frame carries over to the next call.
    /// Fails with `ProtocolError` and resets on a segment length below 2 or a frame over
    /// `max_frame_bytes`; frames completed earlier in the same chunk are lost with the error.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<Vec<Vec<u8>>, PrintError> {
        let mut frames = Vec::new();
        for &byte in chunk {
            if let Some(frame) = self.push_byte(byte)? {
                frames.push(frame);
            }
        }
        Ok(frames)
    }

    /// Advances the scanner by one byte, returning the frame it completes, if any.
    ///
    /// Fails with `append_bounded_byte`'s error, or `ProtocolError` on a segment length below 2.
    fn push_byte(&mut self, byte: u8) -> Result<Option<Vec<u8>>, PrintError> {
        match self.state {
            JpegScanState::SeekingSoi { prev_ff } => {
                if prev_ff && byte == JPEG_MARKER_SOI_LO {
                    self.buffer.clear();
                    self.buffer.extend_from_slice(&JPEG_SOI);
                    self.state = JpegScanState::HeadersExpectPrefix;
                } else {
                    self.state = JpegScanState::SeekingSoi {
                        prev_ff: byte == JPEG_MARKER_PREFIX,
                    };
                }
                Ok(None)
            }
            JpegScanState::HeadersExpectPrefix => {
                self.append_bounded_byte(byte)?;
                if byte == JPEG_MARKER_PREFIX {
                    self.state = JpegScanState::HeadersMarkerType;
                } else {
                    self.reset();
                }
                Ok(None)
            }
            JpegScanState::HeadersMarkerType => {
                self.append_bounded_byte(byte)?;
                match byte {
                    JPEG_MARKER_PREFIX => {}
                    JPEG_MARKER_SOI_LO => {
                        self.buffer.clear();
                        self.buffer.extend_from_slice(&JPEG_SOI);
                        self.state = JpegScanState::HeadersExpectPrefix;
                    }
                    JPEG_MARKER_EOI_LO => {
                        let frame = std::mem::take(&mut self.buffer);
                        self.state = JpegScanState::SeekingSoi { prev_ff: false };
                        return Ok(Some(frame));
                    }
                    0x00 | JPEG_MARKER_TEM_LO | JPEG_MARKER_RST0_LO..=JPEG_MARKER_RST7_LO => {
                        self.state = JpegScanState::HeadersExpectPrefix;
                    }
                    JPEG_MARKER_SOS_LO => {
                        self.state = JpegScanState::SegmentLenHi { is_sos: true };
                    }
                    _ => {
                        self.state = JpegScanState::SegmentLenHi { is_sos: false };
                    }
                }
                Ok(None)
            }
            JpegScanState::SegmentLenHi { is_sos } => {
                self.append_bounded_byte(byte)?;
                self.state = JpegScanState::SegmentLenLo { hi: byte, is_sos };
                Ok(None)
            }
            JpegScanState::SegmentLenLo { hi, is_sos } => {
                self.append_bounded_byte(byte)?;
                let seg_len = usize::from(u16::from_be_bytes([hi, byte]));
                if seg_len < 2 {
                    self.reset();
                    return Err(PrintError::ProtocolError(format!(
                        "invalid JPEG segment length {seg_len} (< 2)"
                    )));
                }
                let remaining = seg_len - 2;
                if remaining == 0 {
                    self.state = if is_sos {
                        JpegScanState::EntropyScan { prev_ff: false }
                    } else {
                        JpegScanState::HeadersExpectPrefix
                    };
                } else {
                    self.state = JpegScanState::SegmentBody { remaining, is_sos };
                }
                Ok(None)
            }
            JpegScanState::SegmentBody { remaining, is_sos } => {
                self.append_bounded_byte(byte)?;
                let next_rem = remaining - 1;
                if next_rem == 0 {
                    self.state = if is_sos {
                        JpegScanState::EntropyScan { prev_ff: false }
                    } else {
                        JpegScanState::HeadersExpectPrefix
                    };
                } else {
                    self.state = JpegScanState::SegmentBody {
                        remaining: next_rem,
                        is_sos,
                    };
                }
                Ok(None)
            }
            JpegScanState::EntropyScan { prev_ff } => {
                self.append_bounded_byte(byte)?;
                if prev_ff {
                    match byte {
                        0x00 | JPEG_MARKER_RST0_LO..=JPEG_MARKER_RST7_LO => {
                            self.state = JpegScanState::EntropyScan { prev_ff: false };
                        }
                        JPEG_MARKER_PREFIX => {
                            self.state = JpegScanState::EntropyScan { prev_ff: true };
                        }
                        JPEG_MARKER_EOI_LO => {
                            let frame = std::mem::take(&mut self.buffer);
                            self.state = JpegScanState::SeekingSoi { prev_ff: false };
                            return Ok(Some(frame));
                        }
                        JPEG_MARKER_SOS_LO => {
                            self.state = JpegScanState::SegmentLenHi { is_sos: true };
                        }
                        _ => {
                            self.state = JpegScanState::SegmentLenHi { is_sos: false };
                        }
                    }
                } else {
                    self.state = JpegScanState::EntropyScan {
                        prev_ff: byte == JPEG_MARKER_PREFIX,
                    };
                }
                Ok(None)
            }
        }
    }

    /// Appends `byte` to the frame buffer.
    ///
    /// Fails with `ProtocolError` and resets when the buffer already holds `max_frame_bytes`.
    fn append_bounded_byte(&mut self, byte: u8) -> Result<(), PrintError> {
        if self.buffer.len() >= self.max_frame_bytes {
            self.reset();
            return Err(PrintError::ProtocolError(format!(
                "decoded VideoToolbox JPEG frame exceeded max_frame_bytes ({})",
                self.max_frame_bytes
            )));
        }
        self.buffer.push(byte);
        Ok(())
    }

    /// Drops the partial frame and goes back to seeking an SOI.
    fn reset(&mut self) {
        self.buffer.clear();
        self.state = JpegScanState::SeekingSoi { prev_ff: false };
    }
}

/// RTP depacketizer for whichever codec the SDP announced.
enum VideoDepacketizer {
    /// RFC 6184 H.264 depacketizer.
    H264(H264RtpDepacketizer),
    /// RFC 7798 HEVC depacketizer.
    Hevc(HevcRtpDepacketizer),
}

impl VideoDepacketizer {
    /// Builds the depacketizer for `codec`, prepending `sprop_nalus` to its first access unit.
    fn new(codec: RtspsVideoCodec, max_frame_bytes: usize, sprop_nalus: Vec<Vec<u8>>) -> Self {
        match codec {
            RtspsVideoCodec::H264 => {
                Self::H264(H264RtpDepacketizer::new(max_frame_bytes, sprop_nalus))
            }
            RtspsVideoCodec::Hevc => {
                Self::Hevc(HevcRtpDepacketizer::new(max_frame_bytes, sprop_nalus))
            }
        }
    }

    /// Forwards one RTP packet to the codec's depacketizer and returns its completed units.
    fn push_rtp_packet(&mut self, rtp_packet: &[u8]) -> Result<Vec<Vec<u8>>, PrintError> {
        match self {
            Self::H264(inner) => inner.push_rtp_packet(rtp_packet),
            Self::Hevc(inner) => inner.push_rtp_packet(rtp_packet),
        }
    }
}

/// Connects to `<lan_ip>:322` over pinned TLS, performs RFC 2326 RTSP negotiation with zeroized
/// Basic or RFC 2617 Digest auth headers, and streams decoded JPEG (VideoToolbox) or raw H.264
/// Annex-B `CameraFrame`s.
///
/// The Access Code and auth header are dropped once the handshake ends. Packets on channels other
/// than the negotiated RTP channel are skipped. The task sends at most one error, then ends on EOF,
/// that error, a dead decoder, or a dropped receiver, killing the decoder and closing TLS. Fails
/// with `LanLiveviewDisabled` when the port refuses, `TlsPinMismatch` on a pin mismatch, and
/// `DecoderMissing` when the decoder binary is not found, and `ProtocolError` on any other
/// connect, handshake or RTSP failure, a decoder spawn failure, or an HEVC stream with no decoder.
pub(crate) async fn start_rtsps_stream(
    config: &BambuCameraConfig,
    access_code: AccessCode,
    verifier: Arc<PinnedLanCertVerifier>,
) -> Result<CameraFrameStream, PrintError> {
    let tcp = match timeout(
        config.io_timeout,
        TcpStream::connect(config.addr.to_socket_addr()),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) if err.kind() == io::ErrorKind::ConnectionRefused => {
            return Err(PrintError::LanLiveviewDisabled(
                "RTSPS camera connection refused on printer; enable Settings > Network > LAN Only Liveview on the printer touchscreen"
                    .to_owned(),
            ));
        }
        Ok(Err(err)) => {
            return Err(PrintError::ProtocolError(format!(
                "RTSPS TCP connect failed: {err}"
            )));
        }
        Err(_) => {
            return Err(PrintError::ProtocolError(format!(
                "timed out connecting to RTSPS camera port {}",
                config.addr
            )));
        }
    };

    let tls_config = build_lan_tls_config(Arc::clone(&verifier))?;
    let connector = TlsConnector::from(tls_config);
    let server_name = ServerName::IpAddress(IpAddr::V4(config.addr.ip().addr()).into());

    let tls = timeout(config.io_timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| PrintError::ProtocolError("RTSPS TLS handshake timed out".to_owned()))?
        .map_err(|err| map_handshake_error("RTSPS TLS handshake failed", &err))?;

    let mut reader = BufReader::new(tls);

    // Credentials live only in zeroized Authorization headers during the handshake, never in the URL.
    let stream_url = format!(
        "rtsps://{}:{}{RTSPS_STREAM_PATH}",
        config.addr.ip(),
        config.addr.port()
    );
    let handshake_res =
        perform_rtsp_handshake(&mut reader, &stream_url, &access_code, config.io_timeout).await;
    drop(access_code);

    let (sdp_info, rtp_channel) = handshake_res?;

    let (tx, rx) = mpsc::channel(config.channel_capacity);
    let max_frame_bytes = config.max_frame_bytes;
    let decoder_mode = config.decoder_mode.clone();

    let maybe_decoder =
        spawn_videotoolbox_decoder(&decoder_mode, sdp_info.codec, max_frame_bytes, tx.clone())?;

    if sdp_info.codec == RtspsVideoCodec::Hevc && maybe_decoder.is_none() {
        return Err(PrintError::ProtocolError(
            "HEVC RTSPS stream requires Apple Silicon VideoToolbox ffmpeg decoder (raw HEVC frame format is unsupported)"
                .to_owned(),
        ));
    }

    tokio::spawn(async move {
        let mut depacketizer =
            VideoDepacketizer::new(sdp_info.codec, max_frame_bytes, sdp_info.sprop_nalus);
        let decoder = maybe_decoder;

        'stream: loop {
            let next_packet = tokio::select! {
                biased;
                () = tx.closed() => break,
                res = read_interleaved_packet(&mut reader) => res,
            };

            let (channel, payload) = match next_packet {
                Ok(Some(pkt)) => pkt,
                Ok(None) => break,
                Err(err) => {
                    let _ = tx.send(Err(err)).await;
                    break;
                }
            };

            if channel != rtp_channel {
                continue;
            }

            let access_units = match depacketizer.push_rtp_packet(&payload) {
                Ok(units) => units,
                Err(err) => {
                    let _ = tx.send(Err(err)).await;
                    break;
                }
            };

            for access_unit in access_units {
                if let Some(ref dec) = decoder {
                    let feed_res = tokio::select! {
                        biased;
                        () = tx.closed() => break 'stream,
                        res = dec.feed(access_unit) => res,
                    };
                    if feed_res.is_err() {
                        break 'stream;
                    }
                } else {
                    let frame = CameraFrame {
                        format: CameraFrameFormat::H264AnnexB,
                        bytes: access_unit,
                        timestamp_ms: current_timestamp_ms(),
                        width: None,
                        height: None,
                    };
                    if tx.send(Ok(frame)).await.is_err() {
                        break 'stream;
                    }
                }
            }
        }

        // Kill the decoder before waiting up to CAMERA_SHUTDOWN_TIMEOUT_SECS on TLS close_notify.
        drop(decoder);
        let _ = timeout(
            Duration::from_secs(CAMERA_SHUTDOWN_TIMEOUT_SECS),
            reader.get_mut().shutdown(),
        )
        .await;
    });

    Ok(rx)
}

/// Runs `OPTIONS`, `DESCRIBE`, `SETUP` and `PLAY`, starting with Basic auth and transparently
/// upgrading to RFC 2617 HTTP Digest auth (retrying once per request) on `401` Digest challenges.
///
/// `SETUP` asks for TCP interleaving on channels 0-1. Returns the parsed SDP track and the RTP
/// channel the server granted, defaulting to 0. Fails with `ProtocolError` on any non-200 reply,
/// malformed Digest challenge, non-UTF-8 SDP, or a missing or malformed `Session` header, and with
/// `parse_sdp_video_track`'s errors.
async fn perform_rtsp_handshake(
    reader: &mut BufReader<tokio_rustls::client::TlsStream<TcpStream>>,
    stream_url: &str,
    access_code: &AccessCode,
    io_timeout: Duration,
) -> Result<(RtspsSdpInfo, u8), PrintError> {
    let mut auth = RtspAuthState::new(BAMBU_CAMERA_USERNAME, access_code);

    let options_resp = auth
        .send_request(reader, "OPTIONS", stream_url, &[], io_timeout)
        .await?;
    expect_rtsp_ok(&options_resp, "OPTIONS")?;

    let describe_resp = auth
        .send_request(
            reader,
            "DESCRIBE",
            stream_url,
            &[("Accept", "application/sdp")],
            io_timeout,
        )
        .await?;
    expect_rtsp_ok(&describe_resp, "DESCRIBE")?;
    let sdp_text = String::from_utf8(describe_resp.body).map_err(|_| {
        PrintError::ProtocolError("RTSPS DESCRIBE returned non-UTF-8 SDP payload".to_owned())
    })?;
    let sdp_info = parse_sdp_video_track(&sdp_text, stream_url)?;

    let setup_resp = auth
        .send_request(
            reader,
            "SETUP",
            &sdp_info.control_uri,
            &[("Transport", "RTP/AVP/TCP;unicast;interleaved=0-1")],
            io_timeout,
        )
        .await?;
    expect_rtsp_ok(&setup_resp, "SETUP")?;

    let session_id = setup_resp
        .header("session")
        .map(|raw| raw.split(';').next().unwrap_or(raw).trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            PrintError::ProtocolError("RTSPS SETUP response missing Session header".to_owned())
        })?;
    if session_id
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(PrintError::ProtocolError(
            "RTSPS SETUP Session header contains invalid control or whitespace characters"
                .to_owned(),
        ));
    }

    let rtp_channel = setup_resp
        .header("transport")
        .and_then(parse_interleaved_rtp_channel)
        .unwrap_or(DEFAULT_RTP_INTERLEAVED_CHANNEL);

    let play_resp = auth
        .send_request(
            reader,
            "PLAY",
            stream_url,
            &[("Session", &session_id), ("Range", "npt=0.000-")],
            io_timeout,
        )
        .await?;
    expect_rtsp_ok(&play_resp, "PLAY")?;

    Ok((sdp_info, rtp_channel))
}

/// Per-handshake RTSP authentication state tracking `CSeq`, pre-built Basic auth, and any
/// negotiated RFC 2617 Digest challenge reused across subsequent requests.
struct RtspAuthState<'a> {
    /// Fixed camera username (`bblp`).
    username: &'a str,
    /// Borrowed printer Access Code, dropped by the caller as soon as the handshake completes.
    access_code: &'a AccessCode,
    /// Zeroized `Basic ...` Authorization value used until a server issues a Digest challenge.
    basic_header: Zeroizing<String>,
    /// Active Digest challenge negotiated from a `401 WWW-Authenticate: Digest` response.
    digest: Option<DigestChallenge>,
    /// Monotonically increasing RTSP `CSeq` counter (starts at 1).
    next_cseq: u32,
}

impl<'a> RtspAuthState<'a> {
    /// Creates initial handshake auth state starting at `CSeq: 1` with Basic auth.
    fn new(username: &'a str, access_code: &'a AccessCode) -> Self {
        Self {
            username,
            access_code,
            basic_header: build_basic_auth_header(username, access_code),
            digest: None,
            next_cseq: 1,
        }
    }

    /// Returns the next monotonic `CSeq` value.
    fn take_cseq(&mut self) -> u32 {
        let cseq = self.next_cseq;
        self.next_cseq = self.next_cseq.saturating_add(1);
        cseq
    }

    /// Sends one RTSP request with the active auth scheme; if the server replies `401` with a
    /// `WWW-Authenticate: Digest` challenge, updates state and retries the request once.
    async fn send_request(
        &mut self,
        reader: &mut BufReader<tokio_rustls::client::TlsStream<TcpStream>>,
        method: &str,
        uri: &str,
        extra_headers: &[(&str, &str)],
        io_timeout: Duration,
    ) -> Result<RtspResponse, PrintError> {
        let cseq = self.take_cseq();
        let resp = if let Some(ref mut challenge) = self.digest {
            let digest_header =
                build_digest_auth_header(self.username, self.access_code, method, uri, challenge);
            send_rtsp_request(
                reader,
                method,
                uri,
                cseq,
                &digest_header,
                extra_headers,
                io_timeout,
            )
            .await?
        } else {
            send_rtsp_request(
                reader,
                method,
                uri,
                cseq,
                &self.basic_header,
                extra_headers,
                io_timeout,
            )
            .await?
        };

        if resp.status_code == RTSP_STATUS_UNAUTHORIZED
            && let Some(raw_challenge) = find_digest_challenge(&resp)
        {
            let mut challenge = parse_digest_challenge(raw_challenge)?;
            let retry_header = build_digest_auth_header(
                self.username,
                self.access_code,
                method,
                uri,
                &mut challenge,
            );
            self.digest = Some(challenge);
            let retry_cseq = self.take_cseq();
            return send_rtsp_request(
                reader,
                method,
                uri,
                retry_cseq,
                &retry_header,
                extra_headers,
                io_timeout,
            )
            .await;
        }

        Ok(resp)
    }
}

/// One parsed RTSP response.
struct RtspResponse {
    /// Numeric status code from the status line.
    status_code: u16,
    /// Reason phrase from the status line, possibly empty.
    reason: String,
    /// Header name/value pairs in arrival order, both trimmed.
    headers: Vec<(String, String)>,
    /// Body of exactly `Content-Length` bytes, empty when the header is absent.
    body: Vec<u8>,
}

impl RtspResponse {
    /// Returns the first header whose name matches `name` case-insensitively.
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Writes one RTSP request with `auth_header` and `extra_headers`, then reads its response.
///
/// The request buffer is zeroized after the write. Fails with `ProtocolError` on a write timeout or
/// failure, and with `read_rtsp_response`'s errors.
async fn send_rtsp_request(
    reader: &mut BufReader<tokio_rustls::client::TlsStream<TcpStream>>,
    method: &str,
    uri: &str,
    cseq: u32,
    auth_header: &Zeroizing<String>,
    extra_headers: &[(&str, &str)],
    io_timeout: Duration,
) -> Result<RtspResponse, PrintError> {
    let head = format!("{method} {uri} RTSP/1.0\r\nCSeq: {cseq}\r\nUser-Agent: owo-print\r\n");
    let extra_bytes: usize = extra_headers
        .iter()
        .map(|(k, v)| k.len() + 2 + v.len() + 2)
        .sum();
    // Exact capacity: a reallocation would leave an unzeroized copy of the Authorization header.
    let exact_len = head.len() + b"Authorization: ".len() + auth_header.len() + 2 + extra_bytes + 2;

    let mut req = Zeroizing::new(Vec::with_capacity(exact_len));
    req.extend_from_slice(head.as_bytes());
    req.extend_from_slice(b"Authorization: ");
    req.extend_from_slice(auth_header.as_bytes());
    req.extend_from_slice(b"\r\n");
    for (k, v) in extra_headers {
        req.extend_from_slice(k.as_bytes());
        req.extend_from_slice(b": ");
        req.extend_from_slice(v.as_bytes());
        req.extend_from_slice(b"\r\n");
    }
    req.extend_from_slice(b"\r\n");

    let write_res = timeout(io_timeout, async {
        reader.get_mut().write_all(&req).await?;
        reader.get_mut().flush().await
    })
    .await;
    drop(req);

    write_res
        .map_err(|_| PrintError::ProtocolError(format!("RTSPS {method} write timed out")))?
        .map_err(|err| PrintError::ProtocolError(format!("RTSPS {method} write failed: {err}")))?;

    read_rtsp_response(reader, io_timeout).await
}

/// Reads one RTSP status line, up to `RTSP_MAX_HEADER_LINES` headers, and a bounded body.
///
/// Header lines without a `:` are skipped. Fails with `ProtocolError` on a bad status line, an
/// invalid, oversized or conflicting `Content-Length`, too many headers, or a read timeout,
/// over-long line or early close.
async fn read_rtsp_response<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    io_timeout: Duration,
) -> Result<RtspResponse, PrintError> {
    let status_line =
        read_bounded_utf8_line(reader, RTSP_MAX_LINE_BYTES, io_timeout, "RTSPS").await?;
    let trimmed_status = status_line.trim_end_matches(['\r', '\n']);
    let mut status_parts = trimmed_status.splitn(3, ' ');
    let version = status_parts.next().unwrap_or("");
    if !version.starts_with("RTSP/") {
        return Err(PrintError::ProtocolError(format!(
            "invalid RTSPS status line: {trimmed_status}"
        )));
    }
    let status_code = status_parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            PrintError::ProtocolError(format!(
                "invalid RTSPS status code in line: {trimmed_status}"
            ))
        })?;
    let reason = status_parts.next().unwrap_or("").to_owned();

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut saw_header_end = false;

    for _ in 0..RTSP_MAX_HEADER_LINES {
        let line = read_bounded_utf8_line(reader, RTSP_MAX_LINE_BYTES, io_timeout, "RTSPS").await?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            saw_header_end = true;
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let k = name.trim().to_owned();
            let v = val.trim().to_owned();
            if k.eq_ignore_ascii_case("content-length") {
                let parsed_len = v.parse::<usize>().map_err(|_| {
                    PrintError::ProtocolError(format!("invalid RTSPS Content-Length: '{v}'"))
                })?;
                if parsed_len > RTSP_MAX_BODY_BYTES {
                    return Err(PrintError::ProtocolError(format!(
                        "RTSPS response body ({parsed_len} bytes) exceeds limit ({RTSP_MAX_BODY_BYTES})"
                    )));
                }
                if let Some(prev) = content_length
                    && prev != parsed_len
                {
                    return Err(PrintError::ProtocolError(
                        "RTSPS response contained conflicting Content-Length headers".to_owned(),
                    ));
                }
                content_length = Some(parsed_len);
            }
            headers.push((k, v));
        }
    }

    if !saw_header_end {
        return Err(PrintError::ProtocolError(format!(
            "RTSPS response exceeded maximum header limit ({RTSP_MAX_HEADER_LINES})"
        )));
    }

    let body_len = content_length.unwrap_or(0);
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        timeout(io_timeout, reader.read_exact(&mut body))
            .await
            .map_err(|_| {
                PrintError::ProtocolError("RTSPS response body read timed out".to_owned())
            })?
            .map_err(|err| {
                PrintError::ProtocolError(format!("failed reading RTSPS response body: {err}"))
            })?;
    }

    Ok(RtspResponse {
        status_code,
        reason,
        headers,
        body,
    })
}

/// Fails with `ProtocolError` naming `method`, status and reason unless the status is `200`.
fn expect_rtsp_ok(resp: &RtspResponse, method: &str) -> Result<(), PrintError> {
    if resp.status_code == RTSP_STATUS_OK {
        return Ok(());
    }
    Err(PrintError::ProtocolError(format!(
        "RTSPS {method} rejected with status {} {}",
        resp.status_code, resp.reason
    )))
}

/// Returns the first channel of a `Transport` header's `interleaved=a-b` range, if it parses.
fn parse_interleaved_rtp_channel(transport: &str) -> Option<u8> {
    for part in transport.split(';') {
        if let Some(range) = part.trim().strip_prefix("interleaved=") {
            let first = range.split('-').next()?;
            return first.trim().parse::<u8>().ok();
        }
    }
    None
}

/// Reads the next `$`-framed interleaved packet as `(channel, payload)`.
///
/// Text lines between packets, such as stray RTSP replies, are skipped up to
/// `RTSP_MAX_SKIPPED_TEXT_LINES`. Returns `Ok(None)` on EOF. Fails with `ProtocolError` on a read
/// error, a truncated frame, or too many skipped lines.
async fn read_interleaved_packet<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> Result<Option<(u8, Vec<u8>)>, PrintError> {
    let mut skipped_lines = 0usize;
    loop {
        let mut first = [0u8; 1];
        let n = reader.read(&mut first).await.map_err(|err| {
            PrintError::ProtocolError(format!("RTSPS interleaved read failed: {err}"))
        })?;
        if n == 0 {
            return Ok(None);
        }

        if first[0] == b'$' {
            let mut hdr = [0u8; 3];
            reader.read_exact(&mut hdr).await.map_err(|err| {
                PrintError::ProtocolError(format!("truncated RTSPS interleaved header: {err}"))
            })?;
            let channel = hdr[0];
            let payload_len = usize::from(u16::from_be_bytes([hdr[1], hdr[2]]));
            let mut payload = vec![0u8; payload_len];
            reader.read_exact(&mut payload).await.map_err(|err| {
                PrintError::ProtocolError(format!("truncated RTSPS interleaved payload: {err}"))
            })?;
            return Ok(Some((channel, payload)));
        }

        skipped_lines += 1;
        if skipped_lines > RTSP_MAX_SKIPPED_TEXT_LINES {
            return Err(PrintError::ProtocolError(format!(
                "RTSPS stream exceeded {RTSP_MAX_SKIPPED_TEXT_LINES} non-interleaved text lines"
            )));
        }

        let mut discard = Vec::new();
        let skipped = reader
            .take(RTSP_MAX_LINE_BYTES as u64)
            .read_until(b'\n', &mut discard)
            .await
            .map_err(|err| {
                PrintError::ProtocolError(format!("RTSPS interleaved text skip failed: {err}"))
            })?;
        if skipped == 0 {
            return Ok(None);
        }
    }
}

/// Owns the decoder subprocess and kills and reaps it on drop.
struct ChildKillGuard {
    /// Decoder subprocess with its stdin and stdout already taken.
    child: Child,
}

/// Kills then reaps the child; both errors are ignored because the child may already be gone.
impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Running decoder subprocess fed through a bounded queue; dropping it kills the subprocess.
struct PipedVideoToolboxDecoder {
    /// Queue drained by the stdin writer thread into the decoder's stdin.
    stdin_tx: mpsc::Sender<Vec<u8>>,
    /// Kills the decoder when this struct drops.
    _child_guard: ChildKillGuard,
}

impl PipedVideoToolboxDecoder {
    /// Queues one Annex-B access unit for the decoder, waiting while the queue is full.
    ///
    /// Fails with `ProtocolError` once the stdin writer thread has exited.
    async fn feed(&self, annex_b_frame: Vec<u8>) -> Result<(), PrintError> {
        self.stdin_tx
            .send(annex_b_frame)
            .await
            .map_err(|_| PrintError::ProtocolError("VideoToolbox decoder stdin closed".to_owned()))
    }
}

/// Spawns the decoder for `mode` with two threads: one writes queued access units to its stdin,
/// one splits its stdout into JPEG frames and sends them on `frame_tx`.
///
/// Returns `None` for `RawAnnexB`. The stdout thread sends at most one error, then exits. Fails
/// with `DecoderMissing` when the decoder binary is not found, and with `ProtocolError` when the
/// spawn fails for any other reason, a pipe is missing, or a thread cannot start.
fn spawn_videotoolbox_decoder(
    mode: &RtspsDecoderMode,
    codec: RtspsVideoCodec,
    max_frame_bytes: usize,
    frame_tx: mpsc::Sender<Result<CameraFrame, PrintError>>,
) -> Result<Option<PipedVideoToolboxDecoder>, PrintError> {
    let binary_path: &Path = match mode {
        RtspsDecoderMode::RawAnnexB => return Ok(None),
        RtspsDecoderMode::AutoVideoToolbox => Path::new(DEFAULT_FFMPEG_BIN),
        RtspsDecoderMode::CustomBinary(path) => path.as_path(),
    };

    let args = build_ffmpeg_videotoolbox_args(codec);
    let spawn_res = Command::new(binary_path)
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();

    let mut child = match spawn_res {
        Ok(child) => child,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(PrintError::DecoderMissing(format!(
                "'{}' not found; install it with `brew install ffmpeg` (or put it on \
                 owo-printd's PATH) to get JPEG frames from H2C/H2D/X1 RTSPS cameras",
                binary_path.display()
            )));
        }
        Err(err) => {
            return Err(PrintError::ProtocolError(format!(
                "failed to spawn VideoToolbox ffmpeg decoder: {err}"
            )));
        }
    };

    let Some(mut child_stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(PrintError::ProtocolError(
            "failed to attach stdin pipe to VideoToolbox decoder".to_owned(),
        ));
    };
    let Some(mut child_stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(PrintError::ProtocolError(
            "failed to attach stdout pipe to VideoToolbox decoder".to_owned(),
        ));
    };

    // Guard owns `Child` directly (no Arc clones in worker threads) so dropping the decoder
    // kills and reaps the subprocess immediately even if stdout is blocked.
    let child_guard = ChildKillGuard { child };
    let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(DECODER_PIPE_QUEUE_CAPACITY);

    std::thread::Builder::new()
        .name("owo-rtsps-vt-in".to_owned())
        .spawn(move || {
            while let Some(bytes) = stdin_rx.blocking_recv() {
                if child_stdin.write_all(&bytes).is_err() || child_stdin.flush().is_err() {
                    break;
                }
            }
            drop(child_stdin);
        })
        .map_err(|err| {
            PrintError::ProtocolError(format!("failed spawning decoder stdin thread: {err}"))
        })?;

    std::thread::Builder::new()
        .name("owo-rtsps-vt-out".to_owned())
        .spawn(move || {
            let mut buf = [0u8; DECODER_STDOUT_CHUNK_BYTES];
            let mut extractor = JpegStreamExtractor::new(max_frame_bytes);

            loop {
                match child_stdout.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => match extractor.push_bytes(&buf[..n]) {
                        Ok(frames) => {
                            for jpeg_bytes in frames {
                                let frame = CameraFrame {
                                    format: CameraFrameFormat::Jpeg,
                                    bytes: jpeg_bytes,
                                    timestamp_ms: current_timestamp_ms(),
                                    width: None,
                                    height: None,
                                };
                                if frame_tx.blocking_send(Ok(frame)).is_err() {
                                    return;
                                }
                            }
                        }
                        Err(err) => {
                            let _ = frame_tx.blocking_send(Err(err));
                            return;
                        }
                    },
                    Err(err) => {
                        let _ = frame_tx.blocking_send(Err(PrintError::ProtocolError(format!(
                            "VideoToolbox decoder stdout read failed: {err}"
                        ))));
                        return;
                    }
                }
            }
        })
        .map_err(|err| {
            PrintError::ProtocolError(format!("failed spawning decoder stdout thread: {err}"))
        })?;

    Ok(Some(PipedVideoToolboxDecoder {
        stdin_tx,
        _child_guard: child_guard,
    }))
}

/// Builds `Basic base64(username:access_code)` with every intermediate buffer zeroized.
fn build_basic_auth_header(username: &str, access_code: &AccessCode) -> Zeroizing<String> {
    let mut raw = Zeroizing::new(Vec::with_capacity(
        username.len() + 1 + access_code.expose_secret().len(),
    ));
    raw.extend_from_slice(username.as_bytes());
    raw.push(b':');
    raw.extend_from_slice(access_code.expose_secret().as_bytes());

    let encoded = base64_encode(&raw);
    let mut header = Zeroizing::new(String::with_capacity(6 + encoded.len()));
    header.push_str("Basic ");
    header.push_str(&encoded);
    header
}

/// Parsed RFC 2617 HTTP Digest `WWW-Authenticate` challenge parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DigestChallenge {
    /// Server authentication realm (non-empty, bounded).
    realm: String,
    /// Server-issued nonce (non-empty, bounded).
    nonce: String,
    /// Optional server opaque token echoed back verbatim.
    opaque: Option<String>,
    /// True when the challenge advertised `qop` including `auth`.
    qop_auth: bool,
    /// True when the challenge explicitly specified `algorithm=MD5`.
    algorithm_md5: bool,
    /// Monotonic nonce count incremented on each `qop=auth` response.
    nc: u32,
}

/// Finds the first `WWW-Authenticate` header carrying a `Digest` scheme (case-insensitive).
fn find_digest_challenge(resp: &RtspResponse) -> Option<&str> {
    resp.headers.iter().find_map(|(name, value)| {
        if !name.eq_ignore_ascii_case("www-authenticate") {
            return None;
        }
        let bytes = value.as_bytes();
        if bytes.len() > 6
            && bytes[..6].eq_ignore_ascii_case(b"digest")
            && matches!(bytes[6], b' ' | b'\t')
        {
            Some(value.as_str())
        } else {
            None
        }
    })
}

/// Parses and validates an RFC 2617 `WWW-Authenticate: Digest ...` header value.
///
/// Fails closed with `ProtocolError` when the header is oversized, malformed, contains control
/// characters or duplicate parameters, omits `realm`/`nonce`, or requests an unsupported
/// `algorithm` (only `MD5` or omitted) or `qop` (only lists containing `auth` or omitted).
fn parse_digest_challenge(header_value: &str) -> Result<DigestChallenge, PrintError> {
    if header_value.len() > RTSP_MAX_DIGEST_CHALLENGE_BYTES {
        return Err(PrintError::ProtocolError(format!(
            "RTSPS Digest challenge exceeds maximum length ({RTSP_MAX_DIGEST_CHALLENGE_BYTES} bytes)"
        )));
    }
    let bytes = header_value.as_bytes();
    if bytes.len() <= 6
        || !bytes[..6].eq_ignore_ascii_case(b"digest")
        || !matches!(bytes[6], b' ' | b'\t')
    {
        return Err(PrintError::ProtocolError(
            "RTSPS WWW-Authenticate header is not a Digest challenge".to_owned(),
        ));
    }

    let mut pos = 6usize;
    let mut param_count = 0usize;
    let mut realm: Option<String> = None;
    let mut nonce: Option<String> = None;
    let mut opaque: Option<String> = None;
    let mut qop_auth: Option<bool> = None;
    let mut algorithm_md5: Option<bool> = None;

    while pos < bytes.len() {
        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b',') {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }

        param_count += 1;
        if param_count > RTSP_MAX_DIGEST_PARAMS {
            return Err(PrintError::ProtocolError(format!(
                "RTSPS Digest challenge exceeded maximum parameter count ({RTSP_MAX_DIGEST_PARAMS})"
            )));
        }

        let key_start = pos;
        while pos < bytes.len()
            && (bytes[pos].is_ascii_alphanumeric() || matches!(bytes[pos], b'-' | b'_'))
        {
            pos += 1;
        }
        if pos == key_start {
            return Err(PrintError::ProtocolError(
                "malformed parameter name in RTSPS Digest challenge".to_owned(),
            ));
        }
        let key = &header_value[key_start..pos];

        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
        if bytes.get(pos) != Some(&b'=') {
            return Err(PrintError::ProtocolError(
                "missing '=' in RTSPS Digest challenge parameter".to_owned(),
            ));
        }
        pos += 1;

        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
        if pos >= bytes.len() {
            return Err(PrintError::ProtocolError(
                "missing value in RTSPS Digest challenge parameter".to_owned(),
            ));
        }

        let value = if bytes[pos] == b'"' {
            pos += 1;
            let mut decoded = String::new();
            let mut closed = false;
            while pos < bytes.len() {
                let ch = bytes[pos];
                if ch.is_ascii_control() {
                    return Err(PrintError::ProtocolError(
                        "RTSPS Digest challenge parameter contains control character".to_owned(),
                    ));
                }
                if ch == b'\\' {
                    pos += 1;
                    let Some(&escaped) = bytes.get(pos) else {
                        return Err(PrintError::ProtocolError(
                            "unterminated escape in RTSPS Digest challenge".to_owned(),
                        ));
                    };
                    if !escaped.is_ascii() || escaped.is_ascii_control() {
                        return Err(PrintError::ProtocolError(
                            "RTSPS Digest challenge escape contains non-ASCII or control character"
                                .to_owned(),
                        ));
                    }
                    decoded.push(char::from(escaped));
                    pos += 1;
                } else if ch == b'"' {
                    pos += 1;
                    closed = true;
                    break;
                } else {
                    let rest = &header_value[pos..];
                    let Some(c) = rest.chars().next() else {
                        break;
                    };
                    decoded.push(c);
                    pos += c.len_utf8();
                }
                if decoded.len() > RTSP_MAX_DIGEST_PARAM_BYTES {
                    return Err(PrintError::ProtocolError(format!(
                        "RTSPS Digest challenge parameter exceeds maximum length ({RTSP_MAX_DIGEST_PARAM_BYTES} bytes)"
                    )));
                }
            }
            if !closed {
                return Err(PrintError::ProtocolError(
                    "unterminated quoted string in RTSPS Digest challenge".to_owned(),
                ));
            }
            decoded
        } else {
            let val_start = pos;
            while pos < bytes.len() && !matches!(bytes[pos], b',' | b' ' | b'\t') {
                if bytes[pos].is_ascii_control() || matches!(bytes[pos], b'"' | b'\\') {
                    return Err(PrintError::ProtocolError(
                        "invalid character in RTSPS Digest challenge token".to_owned(),
                    ));
                }
                pos += 1;
            }
            let token = &header_value[val_start..pos];
            if token.is_empty() {
                return Err(PrintError::ProtocolError(
                    "empty token value in RTSPS Digest challenge".to_owned(),
                ));
            }
            if token.len() > RTSP_MAX_DIGEST_PARAM_BYTES {
                return Err(PrintError::ProtocolError(format!(
                    "RTSPS Digest challenge parameter exceeds maximum length ({RTSP_MAX_DIGEST_PARAM_BYTES} bytes)"
                )));
            }
            token.to_owned()
        };

        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
        if pos < bytes.len() {
            if bytes[pos] != b',' {
                return Err(PrintError::ProtocolError(
                    "expected ',' between RTSPS Digest challenge parameters".to_owned(),
                ));
            }
            pos += 1;
        }

        if key.eq_ignore_ascii_case("realm") {
            if realm.is_some() || value.is_empty() {
                return Err(PrintError::ProtocolError(
                    "invalid or duplicate realm in RTSPS Digest challenge".to_owned(),
                ));
            }
            realm = Some(value);
        } else if key.eq_ignore_ascii_case("nonce") {
            if nonce.is_some() || value.is_empty() {
                return Err(PrintError::ProtocolError(
                    "invalid or duplicate nonce in RTSPS Digest challenge".to_owned(),
                ));
            }
            nonce = Some(value);
        } else if key.eq_ignore_ascii_case("opaque") {
            if opaque.is_some() {
                return Err(PrintError::ProtocolError(
                    "duplicate opaque in RTSPS Digest challenge".to_owned(),
                ));
            }
            opaque = Some(value);
        } else if key.eq_ignore_ascii_case("algorithm") {
            if algorithm_md5.is_some() {
                return Err(PrintError::ProtocolError(
                    "duplicate algorithm in RTSPS Digest challenge".to_owned(),
                ));
            }
            if value.eq_ignore_ascii_case("md5") {
                algorithm_md5 = Some(true);
            } else {
                return Err(PrintError::ProtocolError(
                    "unsupported algorithm in RTSPS Digest challenge (only MD5 is supported)"
                        .to_owned(),
                ));
            }
        } else if key.eq_ignore_ascii_case("qop") {
            if qop_auth.is_some() {
                return Err(PrintError::ProtocolError(
                    "duplicate qop in RTSPS Digest challenge".to_owned(),
                ));
            }
            let supports_auth = value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("auth"));
            if !supports_auth {
                return Err(PrintError::ProtocolError(
                    "unsupported qop in RTSPS Digest challenge (only auth is supported)".to_owned(),
                ));
            }
            qop_auth = Some(true);
        }
    }

    let Some(realm) = realm else {
        return Err(PrintError::ProtocolError(
            "RTSPS Digest challenge missing required realm parameter".to_owned(),
        ));
    };
    let Some(nonce) = nonce else {
        return Err(PrintError::ProtocolError(
            "RTSPS Digest challenge missing required nonce parameter".to_owned(),
        ));
    };

    Ok(DigestChallenge {
        realm,
        nonce,
        opaque,
        qop_auth: qop_auth.unwrap_or(false),
        algorithm_md5: algorithm_md5.unwrap_or(false),
        nc: 0,
    })
}

/// Builds an RFC 2617 `Digest ...` Authorization header value with every credential and hash
/// intermediate buffer zeroized on drop.
fn build_digest_auth_header(
    username: &str,
    access_code: &AccessCode,
    method: &str,
    uri: &str,
    challenge: &mut DigestChallenge,
) -> Zeroizing<String> {
    let generated_cnonce = if challenge.qop_auth {
        let next_nc = challenge.nc.saturating_add(1);
        Some(generate_digest_cnonce(&challenge.nonce, next_nc))
    } else {
        None
    };
    build_digest_auth_header_with_cnonce(
        username,
        access_code,
        method,
        uri,
        challenge,
        generated_cnonce.as_deref(),
    )
}

/// Deterministic core of `build_digest_auth_header`, allowing unit tests to supply a fixed `cnonce`.
fn build_digest_auth_header_with_cnonce(
    username: &str,
    access_code: &AccessCode,
    method: &str,
    uri: &str,
    challenge: &mut DigestChallenge,
    cnonce: Option<&str>,
) -> Zeroizing<String> {
    let secret = access_code.expose_secret();
    let mut ha1_input = Zeroizing::new(Vec::with_capacity(
        username.len() + 1 + challenge.realm.len() + 1 + secret.len(),
    ));
    ha1_input.extend_from_slice(username.as_bytes());
    ha1_input.push(b':');
    ha1_input.extend_from_slice(challenge.realm.as_bytes());
    ha1_input.push(b':');
    ha1_input.extend_from_slice(secret.as_bytes());
    let ha1 = md5_hex(&ha1_input);
    drop(ha1_input);

    let mut ha2_input = Vec::with_capacity(method.len() + 1 + uri.len());
    ha2_input.extend_from_slice(method.as_bytes());
    ha2_input.push(b':');
    ha2_input.extend_from_slice(uri.as_bytes());
    let ha2 = md5_hex(&ha2_input);

    let (response, qop_fields) = if challenge.qop_auth {
        challenge.nc = challenge.nc.saturating_add(1);
        let nc_hex = format!("{:08x}", challenge.nc);
        let cnonce_val = cnonce.unwrap_or("0000000000000000");
        let resp_cap = ha1.len()
            + 1
            + challenge.nonce.len()
            + 1
            + nc_hex.len()
            + 1
            + cnonce_val.len()
            + 6
            + ha2.len();
        let mut resp_input = Zeroizing::new(Vec::with_capacity(resp_cap));
        resp_input.extend_from_slice(ha1.as_bytes());
        resp_input.push(b':');
        resp_input.extend_from_slice(challenge.nonce.as_bytes());
        resp_input.push(b':');
        resp_input.extend_from_slice(nc_hex.as_bytes());
        resp_input.push(b':');
        resp_input.extend_from_slice(cnonce_val.as_bytes());
        resp_input.extend_from_slice(b":auth:");
        resp_input.extend_from_slice(ha2.as_bytes());
        (md5_hex(&resp_input), Some((nc_hex, cnonce_val.to_owned())))
    } else {
        let resp_cap = ha1.len() + 1 + challenge.nonce.len() + 1 + ha2.len();
        let mut resp_input = Zeroizing::new(Vec::with_capacity(resp_cap));
        resp_input.extend_from_slice(ha1.as_bytes());
        resp_input.push(b':');
        resp_input.extend_from_slice(challenge.nonce.as_bytes());
        resp_input.push(b':');
        resp_input.extend_from_slice(ha2.as_bytes());
        (md5_hex(&resp_input), None)
    };

    // Reserve enough capacity up front so the final Authorization header never reallocates after
    // writing `response`.
    let est_cap = 128
        + username.len() * 2
        + challenge.realm.len() * 2
        + challenge.nonce.len() * 2
        + uri.len() * 2
        + response.len()
        + challenge.opaque.as_ref().map_or(0, |o| o.len() * 2 + 12)
        + qop_fields.as_ref().map_or(0, |(_, c)| c.len() * 2 + 32);
    let mut header = Zeroizing::new(String::with_capacity(est_cap));
    header.push_str("Digest ");
    push_quoted_digest_param(&mut header, "username", username);
    header.push_str(", ");
    push_quoted_digest_param(&mut header, "realm", &challenge.realm);
    header.push_str(", ");
    push_quoted_digest_param(&mut header, "nonce", &challenge.nonce);
    header.push_str(", ");
    push_quoted_digest_param(&mut header, "uri", uri);
    header.push_str(", ");
    push_quoted_digest_param(&mut header, "response", &response);
    if challenge.algorithm_md5 {
        header.push_str(", algorithm=MD5");
    }
    if let Some((nc_hex, cnonce_val)) = qop_fields {
        header.push_str(", qop=auth, nc=");
        header.push_str(&nc_hex);
        header.push_str(", ");
        push_quoted_digest_param(&mut header, "cnonce", &cnonce_val);
    }
    if let Some(ref opaque) = challenge.opaque {
        header.push_str(", ");
        push_quoted_digest_param(&mut header, "opaque", opaque);
    }
    header
}

/// Appends `key="escaped_value"` to `out`, escaping `\` and `"` per RFC 2617 quoted-string rules.
fn push_quoted_digest_param(out: &mut String, key: &str, value: &str) {
    out.push_str(key);
    out.push_str("=\"");
    for ch in value.chars() {
        if matches!(ch, '\\' | '"') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
}

/// Derives a 16-character lowercase hex `cnonce` for `qop=auth` Digest requests without adding an
/// RNG crate dependency.
fn generate_digest_cnonce(nonce: &str, nc: u32) -> String {
    let mut hasher = Sha256::new();
    hasher.update(nonce.as_bytes());
    hasher.update(nc.to_be_bytes());
    hasher.update(current_timestamp_ms().to_be_bytes());
    hasher.update(std::process::id().to_be_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for byte in &digest[..8] {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        hex.push(char::from(HEX[usize::from(byte >> 4)]));
        hex.push(char::from(HEX[usize::from(byte & 0x0F)]));
    }
    hex
}

/// Pure-Rust RFC 1321 MD5 returning 32 lowercase hex characters in a zeroizing string.
///
/// Used exclusively for RFC 2617 HTTP Digest auth against local LAN RTSPS (LIVE555) cameras;
/// all intermediate state and padded message buffers are zeroized before return.
fn md5_hex(input: &[u8]) -> Zeroizing<String> {
    const SHIFT: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76a_a478,
        0xe8c7_b756,
        0x2420_70db,
        0xc1bd_ceee,
        0xf57c_0faf,
        0x4787_c62a,
        0xa830_4613,
        0xfd46_9501,
        0x6980_98d8,
        0x8b44_f7af,
        0xffff_5bb1,
        0x895c_d7be,
        0x6b90_1122,
        0xfd98_7193,
        0xa679_438e,
        0x49b4_0821,
        0xf61e_2562,
        0xc040_b340,
        0x265e_5a51,
        0xe9b6_c7aa,
        0xd62f_105d,
        0x0244_1453,
        0xd8a1_e681,
        0xe7d3_fbc8,
        0x21e1_cde6,
        0xc337_07d6,
        0xf4d5_0d87,
        0x455a_14ed,
        0xa9e3_e905,
        0xfcef_a3f8,
        0x676f_02d9,
        0x8d2a_4c8a,
        0xfffa_3942,
        0x8771_f681,
        0x6d9d_6122,
        0xfde5_380c,
        0xa4be_ea44,
        0x4bde_cfa9,
        0xf6bb_4b60,
        0xbebf_bc70,
        0x289b_7ec6,
        0xeaa1_27fa,
        0xd4ef_3085,
        0x0488_1d05,
        0xd9d4_d039,
        0xe6db_99e5,
        0x1fa2_7cf8,
        0xc4ac_5665,
        0xf429_2244,
        0x432a_ff97,
        0xab94_23a7,
        0xfc93_a039,
        0x655b_59c3,
        0x8f0c_cc92,
        0xffef_f47d,
        0x8584_5dd1,
        0x6fa8_7e4f,
        0xfe2c_e6e0,
        0xa301_4314,
        0x4e08_11a1,
        0xf753_7e82,
        0xbd3a_f235,
        0x2ad7_d2bb,
        0xeb86_d391,
    ];
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let pad_zeros = (56usize.wrapping_sub((input.len() + 1) % 64)) % 64;
    let total_len = input.len() + 1 + pad_zeros + 8;
    let mut padded = Zeroizing::new(Vec::with_capacity(total_len));
    padded.extend_from_slice(input);
    padded.push(0x80);
    padded.resize(input.len() + 1 + pad_zeros, 0);
    padded.extend_from_slice(&bit_len.to_le_bytes());

    let mut state: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let mut m = [0u32; 16];

    for chunk in padded.as_chunks::<64>().0 {
        for (idx, word) in m.iter_mut().enumerate() {
            let base = idx * 4;
            *word = u32::from_le_bytes([
                chunk[base],
                chunk[base + 1],
                chunk[base + 2],
                chunk[base + 3],
            ]);
        }

        let [mut a, mut b, mut c, mut d] = state;
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let next_b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g])
                    .rotate_left(SHIFT[i]),
            );
            a = d;
            d = c;
            c = b;
            b = next_b;
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }

    let mut out = Zeroizing::new(String::with_capacity(32));
    for word in state {
        for byte in word.to_le_bytes() {
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0F)]));
        }
    }
    state.zeroize();
    m.zeroize();
    out
}

/// Encodes `input` as padded standard base64 into a zeroizing string, since it carries credentials.
fn base64_encode(input: &[u8]) -> Zeroizing<String> {
    /// Standard RFC 4648 base64 alphabet.
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let cap = input.len().div_ceil(3).saturating_mul(4);
    let mut out = Zeroizing::new(String::with_capacity(cap));
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(char::from(TABLE[((triple >> 18) & 0x3F) as usize]));
        out.push(char::from(TABLE[((triple >> 12) & 0x3F) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((triple >> 6) & 0x3F) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(triple & 0x3F) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

/// Decodes padded standard base64 from an SDP parameter.
///
/// Fails with `ProtocolError` on an empty input, a length not a multiple of 4, padding before the
/// last group, or a character outside the alphabet.
fn base64_decode(input: &str) -> Result<Vec<u8>, PrintError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(PrintError::ProtocolError(
            "invalid base64 length in SDP parameter".to_owned(),
        ));
    }

    let chunks = bytes.as_chunks::<4>().0;
    let last_idx = chunks.len() - 1;
    let mut out = Vec::with_capacity(chunks.len() * 3);

    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx == last_idx;
        let v0 = decode_b64_byte(chunk[0])?;
        let v1 = decode_b64_byte(chunk[1])?;
        out.push((v0 << 2) | (v1 >> 4));

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err(PrintError::ProtocolError(
                    "invalid base64 padding in SDP parameter".to_owned(),
                ));
            }
            continue;
        }

        let v2 = decode_b64_byte(chunk[2])?;
        out.push((v1 << 4) | (v2 >> 2));

        if chunk[3] == b'=' {
            if !is_last {
                return Err(PrintError::ProtocolError(
                    "invalid base64 padding in SDP parameter".to_owned(),
                ));
            }
            continue;
        }

        let v3 = decode_b64_byte(chunk[3])?;
        out.push((v2 << 6) | v3);
    }
    Ok(out)
}

/// Maps one base64 alphabet character to its 6-bit value.
///
/// Fails with `ProtocolError` on any other byte, including `=`.
fn decode_b64_byte(byte: u8) -> Result<u8, PrintError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(PrintError::ProtocolError(
            "invalid base64 character in SDP parameter".to_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_decoder_binary_is_a_typed_error_with_an_install_hint() {
        let (tx, _rx) = mpsc::channel(1);
        let mode = RtspsDecoderMode::CustomBinary("/nonexistent/owo-print-ffmpeg".into());
        let res = spawn_videotoolbox_decoder(&mode, RtspsVideoCodec::H264, 1024, tx);
        assert!(
            matches!(&res, Err(PrintError::DecoderMissing(msg)) if msg.contains("brew install ffmpeg")),
            "want DecoderMissing with an install hint, got ok={}",
            res.is_ok()
        );
    }

    #[test]
    fn md5_hex_matches_rfc_1321_test_vectors() {
        let vectors = [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ];
        for (input, expected) in vectors {
            assert_eq!(md5_hex(input.as_bytes()).as_str(), expected);
        }

        // RFC 2617 Section 3.5 example vector.
        let ha1 = md5_hex(b"Mufasa:testrealm@host.com:Circle Of Life");
        let ha2 = md5_hex(b"GET:/dir/index.html");
        let resp_input = format!(
            "{}:{}:00000001:0a4f113b:auth:{}",
            ha1.as_str(),
            "dcd98b7102dd2f0e8b11d0f600bfb0c093",
            ha2.as_str()
        );
        assert_eq!(
            md5_hex(resp_input.as_bytes()).as_str(),
            "6629fae49393a05397450978507c4ef1"
        );
    }

    #[test]
    fn parse_digest_challenge_handles_live555_and_optional_params() -> Result<(), PrintError> {
        let live555 = parse_digest_challenge(
            r#"Digest realm="LIVE555 Streaming Media", nonce="0123456789abcdef""#,
        )?;
        assert_eq!(live555.realm, "LIVE555 Streaming Media");
        assert_eq!(live555.nonce, "0123456789abcdef");
        assert_eq!(live555.opaque, None);
        assert!(!live555.qop_auth);
        assert!(!live555.algorithm_md5);
        assert_eq!(live555.nc, 0);

        let full = parse_digest_challenge(
            r#"digest REALM="Bambu \"H2C\"", nonce="n1", algorithm=MD5, qop="auth-int, auth", opaque="op1", stale=true"#,
        )?;
        assert_eq!(full.realm, r#"Bambu "H2C""#);
        assert_eq!(full.nonce, "n1");
        assert_eq!(full.opaque.as_deref(), Some("op1"));
        assert!(full.qop_auth);
        assert!(full.algorithm_md5);
        Ok(())
    }

    #[test]
    fn parse_digest_challenge_fails_closed_on_malformed_or_oversized_inputs() {
        let oversized_header = format!(
            r#"Digest realm="LIVE555", nonce="{}""#,
            "a".repeat(RTSP_MAX_DIGEST_CHALLENGE_BYTES)
        );
        let oversized_param = format!(
            r#"Digest realm="LIVE555", nonce="{}""#,
            "a".repeat(RTSP_MAX_DIGEST_PARAM_BYTES + 1)
        );
        let too_many_params = (0..=RTSP_MAX_DIGEST_PARAMS)
            .map(|i| format!(r#"p{i}="v""#))
            .collect::<Vec<_>>()
            .join(", ");
        let too_many_header = format!("Digest {too_many_params}");

        let bad_cases: &[&str] = &[
            "",
            "Basic realm=\"bambu\"",
            "Digest",
            r#"Digest realm="LIVE555""#,
            r#"Digest nonce="abc""#,
            r#"Digest realm="", nonce="abc""#,
            r#"Digest realm="LIVE555", nonce="""#,
            r#"Digest realm="LIVE555", nonce="abc", algorithm=SHA-256"#,
            r#"Digest realm="LIVE555", nonce="abc", algorithm=MD5-sess"#,
            r#"Digest realm="LIVE555", nonce="abc", qop="auth-int""#,
            "Digest realm=\"LIVE555\r\nX-Injected: 1\", nonce=\"abc\"",
            "Digest realm=\"LIVE555\", nonce=\"abc\n\"",
            "Digest realm=\"a\\\u{00e9}\", nonce=\"abc\"",
            r#"Digest realm="LIVE555, nonce="abc""#,
            r#"Digest realm="LIVE555", realm="dup", nonce="abc""#,
            r#"Digest realm="LIVE555", nonce="a", nonce="b""#,
            r#"Digest realm="LIVE555", nonce="abc", malformed"#,
            r#"Digest realm="LIVE555" nonce="abc""#,
            &oversized_header,
            &oversized_param,
            &too_many_header,
        ];

        for case in bad_cases {
            assert!(
                matches!(
                    parse_digest_challenge(case),
                    Err(PrintError::ProtocolError(_))
                ),
                "expected ProtocolError for challenge: {case:?}"
            );
        }
    }

    #[test]
    fn build_digest_auth_header_computes_exact_classic_and_qop_auth_responses()
    -> Result<(), PrintError> {
        let code = AccessCode::parse("12345678")?;
        let uri = "rtsps://192.168.1.143:322/streaming/live/1";

        let mut classic = parse_digest_challenge(
            r#"Digest realm="LIVE555 Streaming Media", nonce="1a2b3c4d5e6f7081""#,
        )?;
        let classic_hdr = build_digest_auth_header_with_cnonce(
            "bblp",
            &code,
            "DESCRIBE",
            uri,
            &mut classic,
            None,
        );
        let ha1 = md5_hex(b"bblp:LIVE555 Streaming Media:12345678");
        let ha2 = md5_hex(format!("DESCRIBE:{uri}").as_bytes());
        let expected_classic =
            md5_hex(format!("{}:1a2b3c4d5e6f7081:{}", ha1.as_str(), ha2.as_str()).as_bytes());
        assert_eq!(
            classic_hdr.as_str(),
            format!(
                r#"Digest username="bblp", realm="LIVE555 Streaming Media", nonce="1a2b3c4d5e6f7081", uri="{uri}", response="{}""#,
                expected_classic.as_str()
            )
        );
        assert!(!classic_hdr.contains("12345678"));

        let mut qop = parse_digest_challenge(
            r#"Digest realm="LIVE555 Streaming Media", nonce="n2", qop="auth", opaque="op9", algorithm=MD5"#,
        )?;
        let qop_hdr = build_digest_auth_header_with_cnonce(
            "bblp",
            &code,
            "PLAY",
            uri,
            &mut qop,
            Some("0a4f113b"),
        );
        let ha2_play = md5_hex(format!("PLAY:{uri}").as_bytes());
        let expected_qop = md5_hex(
            format!(
                "{}:n2:00000001:0a4f113b:auth:{}",
                ha1.as_str(),
                ha2_play.as_str()
            )
            .as_bytes(),
        );
        assert_eq!(
            qop_hdr.as_str(),
            format!(
                r#"Digest username="bblp", realm="LIVE555 Streaming Media", nonce="n2", uri="{uri}", response="{}", algorithm=MD5, qop=auth, nc=00000001, cnonce="0a4f113b", opaque="op9""#,
                expected_qop.as_str()
            )
        );
        assert_eq!(qop.nc, 1);
        Ok(())
    }

    #[test]
    fn find_digest_challenge_selects_digest_among_multiple_www_authenticate_headers() {
        let resp = RtspResponse {
            status_code: 401,
            reason: "Unauthorized".to_owned(),
            headers: vec![
                (
                    "WWW-Authenticate".to_owned(),
                    r#"Basic realm="bambu""#.to_owned(),
                ),
                (
                    "Www-Authenticate".to_owned(),
                    r#"Digest realm="LIVE555 Streaming Media", nonce="abc""#.to_owned(),
                ),
            ],
            body: Vec::new(),
        };
        assert_eq!(
            find_digest_challenge(&resp),
            Some(r#"Digest realm="LIVE555 Streaming Media", nonce="abc""#)
        );

        let basic_only = RtspResponse {
            status_code: 401,
            reason: "Unauthorized".to_owned(),
            headers: vec![(
                "WWW-Authenticate".to_owned(),
                r#"Basic realm="bambu""#.to_owned(),
            )],
            body: Vec::new(),
        };
        assert_eq!(find_digest_challenge(&basic_only), None);
    }
}
