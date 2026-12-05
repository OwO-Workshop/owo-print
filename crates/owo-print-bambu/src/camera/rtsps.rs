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
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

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
/// Basic auth headers, and streams decoded JPEG (VideoToolbox) or raw H.264 Annex-B `CameraFrame`s.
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

    // Credentials live only in the zeroized Basic Authorization header, never in the URL.
    let stream_url = format!(
        "rtsps://{}:{}{RTSPS_STREAM_PATH}",
        config.addr.ip(),
        config.addr.port()
    );
    let auth_header = build_basic_auth_header(BAMBU_CAMERA_USERNAME, &access_code);
    drop(access_code);

    let handshake_res =
        perform_rtsp_handshake(&mut reader, &stream_url, &auth_header, config.io_timeout).await;
    drop(auth_header);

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

/// Runs `OPTIONS`, `DESCRIBE`, `SETUP` and `PLAY` (CSeq 1 to 4), all carrying `auth_header`.
///
/// `SETUP` asks for TCP interleaving on channels 0-1. Returns the parsed SDP track and the RTP
/// channel the server granted, defaulting to 0. Fails with `ProtocolError` on any non-200 reply,
/// a non-UTF-8 SDP, or a missing or malformed `Session` header, and with
/// `parse_sdp_video_track`'s errors.
async fn perform_rtsp_handshake(
    reader: &mut BufReader<tokio_rustls::client::TlsStream<TcpStream>>,
    stream_url: &str,
    auth_header: &Zeroizing<String>,
    io_timeout: Duration,
) -> Result<(RtspsSdpInfo, u8), PrintError> {
    let options_resp = send_rtsp_request(
        reader,
        "OPTIONS",
        stream_url,
        1,
        auth_header,
        &[],
        io_timeout,
    )
    .await?;
    expect_rtsp_ok(&options_resp, "OPTIONS")?;

    let describe_resp = send_rtsp_request(
        reader,
        "DESCRIBE",
        stream_url,
        2,
        auth_header,
        &[("Accept", "application/sdp")],
        io_timeout,
    )
    .await?;
    expect_rtsp_ok(&describe_resp, "DESCRIBE")?;
    let sdp_text = String::from_utf8(describe_resp.body).map_err(|_| {
        PrintError::ProtocolError("RTSPS DESCRIBE returned non-UTF-8 SDP payload".to_owned())
    })?;
    let sdp_info = parse_sdp_video_track(&sdp_text, stream_url)?;

    let setup_resp = send_rtsp_request(
        reader,
        "SETUP",
        &sdp_info.control_uri,
        3,
        auth_header,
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

    let play_resp = send_rtsp_request(
        reader,
        "PLAY",
        stream_url,
        4,
        auth_header,
        &[("Session", &session_id), ("Range", "npt=0.000-")],
        io_timeout,
    )
    .await?;
    expect_rtsp_ok(&play_resp, "PLAY")?;

    Ok((sdp_info, rtp_channel))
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
}
