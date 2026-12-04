// SPDX-License-Identifier: Apache-2.0

//! H2C / H2D / X1 local RTSPS (`:322`) TCP-interleaved TLS demuxer and Apple Silicon
//! `VideoToolbox` piped hardware decoder with strict Access Code hygiene (zero credentials
//! in URLs, error strings, logs, or subprocess argv).

use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, mpsc as std_mpsc};
use std::time::Duration;

use owo_print_core::{AccessCode, CameraFrame, CameraFrameFormat, CameraFrameStream, PrintError};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::camera::legacy_6000::{JPEG_EOI, JPEG_SOI};
use crate::camera::{
    BAMBU_CAMERA_USERNAME, BambuCameraConfig, RtspsDecoderMode, current_timestamp_ms,
};
use crate::tls::{PinnedLanCertVerifier, build_lan_tls_config};

/// Canonical Bambu Lab H2C / H2D / X1 RTSPS live stream path.
pub const RTSPS_STREAM_PATH: &str = "/streaming/live/1";

/// Maximum byte length of a single RTSP response header line.
const RTSP_MAX_LINE_BYTES: usize = 4096;

/// Maximum number of header lines accepted in a single RTSP response.
const RTSP_MAX_HEADER_LINES: usize = 64;

/// Maximum SDP body size accepted from RTSP `DESCRIBE` (64 KiB).
const RTSP_MAX_BODY_BYTES: usize = 64 * 1024;

/// Minimum RFC 3550 RTP fixed header length in bytes.
const RTP_MIN_HEADER_LEN: usize = 12;

/// RFC 6184 H.264 Annex-B 4-byte start code.
const ANNEX_B_START_CODE: [u8; 4] = [0x00, 0x00, 0x00, 0x01];

/// RFC 6184 H.264 NAL unit type for STAP-A aggregation packets.
const H264_NAL_STAP_A: u8 = 24;

/// RFC 6184 H.264 NAL unit type for FU-A fragmentation units.
const H264_NAL_FU_A: u8 = 28;

/// Default RTP interleaved channel index negotiated via `interleaved=0-1`.
const DEFAULT_RTP_INTERLEAVED_CHANNEL: u8 = 0;

/// Bounded capacity for piping Annex-B access units to the hardware decoder thread.
const DECODER_PIPE_QUEUE_CAPACITY: usize = 4;

/// Read chunk size (16 KiB) when draining decoded MJPEG frames from `ffmpeg` stdout.
const DECODER_STDOUT_CHUNK_BYTES: usize = 16 * 1024;

/// Default `ffmpeg` binary name looked up in `PATH` under `RtspsDecoderMode::AutoVideoToolbox`.
const DEFAULT_FFMPEG_BIN: &str = "ffmpeg";

/// Video codec announced in the RTSPS `DESCRIBE` SDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RtspsVideoCodec {
    H264,
    Hevc,
}

/// Parsed video track metadata extracted from an RTSPS `DESCRIBE` SDP document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtspsSdpInfo {
    pub control_uri: String,
    pub codec: RtspsVideoCodec,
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
        "-q:v",
        "5",
        "pipe:1",
    ]
}

/// Parses an RTSP `DESCRIBE` SDP payload for the video track control URI, codec, and H.264
/// `sprop-parameter-sets` SPS/PPS NAL units.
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
            for param in fmtp.split(';') {
                let cleaned = param
                    .trim()
                    .split_once(' ')
                    .map_or(param.trim(), |(_, rhs)| rhs.trim());
                if let Some(sprop) = cleaned.strip_prefix("sprop-parameter-sets=") {
                    for b64_nal in sprop.split(',') {
                        let trimmed = b64_nal.trim();
                        if !trimmed.is_empty()
                            && let Ok(decoded) = base64_decode(trimmed)
                            && !decoded.is_empty()
                        {
                            sprop_nalus.push(decoded);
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

    let control_uri = match track_control {
        Some(ctrl) if ctrl.starts_with("rtsps://") || ctrl.starts_with("rtsp://") => {
            // Only accept an absolute control URI if it stays on the exact same base URL prefix.
            if ctrl.starts_with(base_url) {
                ctrl
            } else {
                return Err(PrintError::NonLanAddressRejected(
                    "RTSPS SDP a=control redirected outside the pinned printer stream URL"
                        .to_owned(),
                ));
            }
        }
        Some(rel) => {
            let trimmed_base = base_url.trim_end_matches('/');
            let trimmed_rel = rel.trim_start_matches('/');
            format!("{trimmed_base}/{trimmed_rel}")
        }
        None => base_url.to_owned(),
    };

    Ok(RtspsSdpInfo {
        control_uri,
        codec,
        sprop_nalus,
    })
}

/// Pure RFC 6184 H.264 RTP depacketizer assembling bounded Annex-B access units.
#[derive(Debug)]
pub struct H264RtpDepacketizer {
    max_frame_bytes: usize,
    pending_sprop_nalus: Vec<Vec<u8>>,
    current_timestamp: Option<u32>,
    access_unit: Vec<u8>,
    fua_buffer: Vec<u8>,
    in_fua: bool,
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
            fua_buffer: Vec::new(),
            in_fua: false,
        }
    }

    /// Consumes one raw RTP packet and returns zero or one completed Annex-B access unit.
    pub fn push_rtp_packet(&mut self, rtp_packet: &[u8]) -> Result<Option<Vec<u8>>, PrintError> {
        if rtp_packet.len() < RTP_MIN_HEADER_LEN {
            return Err(PrintError::ProtocolError(format!(
                "RTP packet shorter than 12-byte header ({} bytes)",
                rtp_packet.len()
            )));
        }

        let version = rtp_packet[0] >> 6;
        if version != 2 {
            return Err(PrintError::ProtocolError(format!(
                "unsupported RTP version {version} (expected 2)"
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
            let ext_hdr = rtp_packet.get(offset..offset + 4).ok_or_else(|| {
                PrintError::ProtocolError("RTP packet truncated inside extension header".to_owned())
            })?;
            let ext_words = usize::from(u16::from_be_bytes([ext_hdr[2], ext_hdr[3]]));
            offset = offset
                .checked_add(4)
                .and_then(|v| v.checked_add(ext_words * 4))
                .ok_or_else(|| {
                    PrintError::ProtocolError("RTP extension length overflow".to_owned())
                })?;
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
            if pad_len == 0 || pad_len > payload_end.saturating_sub(offset) {
                return Err(PrintError::ProtocolError(
                    "invalid RTP padding length".to_owned(),
                ));
            }
            payload_end -= pad_len;
        }

        let payload = &rtp_packet[offset..payload_end];
        if payload.is_empty() {
            return Ok(None);
        }

        let mut completed = None;
        if let Some(prev_ts) = self.current_timestamp
            && prev_ts != timestamp
            && !self.access_unit.is_empty()
        {
            completed = Some(std::mem::take(&mut self.access_unit));
            self.in_fua = false;
            self.fua_buffer.clear();
        }
        self.current_timestamp = Some(timestamp);

        let nal_type = payload[0] & 0x1F;
        match nal_type {
            1..=23 => {
                self.in_fua = false;
                self.fua_buffer.clear();
                self.append_annex_b_nal(payload)?;
            }
            H264_NAL_STAP_A => {
                self.in_fua = false;
                self.fua_buffer.clear();
                let mut pos = 1usize;
                while pos < payload.len() {
                    let len_bytes = payload.get(pos..pos + 2).ok_or_else(|| {
                        PrintError::ProtocolError("truncated STAP-A NALU length".to_owned())
                    })?;
                    let nal_len = usize::from(u16::from_be_bytes([len_bytes[0], len_bytes[1]]));
                    pos += 2;
                    let nal_end = pos.checked_add(nal_len).ok_or_else(|| {
                        PrintError::ProtocolError("STAP-A NALU offset overflow".to_owned())
                    })?;
                    let nal = payload.get(pos..nal_end).ok_or_else(|| {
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
                let reconstructed_nal_header = (fu_indicator & 0xE0) | (fu_header & 0x1F);
                let frag = &payload[2..];

                if is_start {
                    self.fua_buffer.clear();
                    self.in_fua = true;
                    let needed = 1usize.checked_add(frag.len()).ok_or_else(|| {
                        PrintError::ProtocolError("FU-A fragment length overflow".to_owned())
                    })?;
                    if needed > self.max_frame_bytes {
                        self.in_fua = false;
                        return Err(PrintError::ProtocolError(format!(
                            "RTSPS FU-A fragment exceeds max_frame_bytes ({})",
                            self.max_frame_bytes
                        )));
                    }
                    self.fua_buffer.push(reconstructed_nal_header);
                    self.fua_buffer.extend_from_slice(frag);
                } else if self.in_fua {
                    let next_len =
                        self.fua_buffer
                            .len()
                            .checked_add(frag.len())
                            .ok_or_else(|| {
                                PrintError::ProtocolError(
                                    "FU-A reassembly length overflow".to_owned(),
                                )
                            })?;
                    if next_len > self.max_frame_bytes {
                        self.in_fua = false;
                        self.fua_buffer.clear();
                        return Err(PrintError::ProtocolError(format!(
                            "RTSPS FU-A reassembled frame exceeds max_frame_bytes ({})",
                            self.max_frame_bytes
                        )));
                    }
                    self.fua_buffer.extend_from_slice(frag);
                }

                if is_end && self.in_fua {
                    let assembled = std::mem::take(&mut self.fua_buffer);
                    self.in_fua = false;
                    self.append_annex_b_nal(&assembled)?;
                }
            }
            _ => {
                // Ignore unsupported auxiliary NAL packetization types without failing the stream.
            }
        }

        if marker && !self.access_unit.is_empty() && completed.is_none() {
            completed = Some(std::mem::take(&mut self.access_unit));
        }

        Ok(completed)
    }

    fn append_annex_b_nal(&mut self, nal: &[u8]) -> Result<(), PrintError> {
        if !self.pending_sprop_nalus.is_empty() {
            let sprops = std::mem::take(&mut self.pending_sprop_nalus);
            for sprop in sprops {
                self.push_bounded_nal(&sprop)?;
            }
        }
        self.push_bounded_nal(nal)
    }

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

/// Connects to `<lan_ip>:322` over pinned TLS, performs RFC 2326 RTSP negotiation with zeroized
/// Basic auth headers, and streams decoded JPEG (VideoToolbox) or raw Annex-B `CameraFrame`s.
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
        .map_err(|err| {
            if let Some(mismatch) = verifier.last_mismatch() {
                PrintError::TlsPinMismatch {
                    expected: mismatch.expected,
                    actual: mismatch.actual,
                }
            } else {
                PrintError::ProtocolError(format!("RTSPS TLS handshake failed: {err}"))
            }
        })?;

    let mut reader = BufReader::new(tls);

    // Credentials live strictly in the zeroized Basic Authorization header, NEVER in the URL.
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

    tokio::spawn(async move {
        let mut depacketizer = H264RtpDepacketizer::new(max_frame_bytes, sdp_info.sprop_nalus);
        let decoder = maybe_decoder;

        loop {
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

            let maybe_au = match sdp_info.codec {
                RtspsVideoCodec::H264 => depacketizer.push_rtp_packet(&payload),
                RtspsVideoCodec::Hevc => {
                    extract_raw_rtp_payload(&payload, max_frame_bytes).map(Some)
                }
            };

            match maybe_au {
                Ok(Some(au_bytes)) => {
                    if let Some(ref dec) = decoder {
                        if dec.feed(au_bytes).is_err() {
                            break;
                        }
                    } else {
                        let frame = CameraFrame {
                            format: CameraFrameFormat::H264AnnexB,
                            bytes: au_bytes,
                            timestamp_ms: current_timestamp_ms(),
                            width: None,
                            height: None,
                        };
                        if tx.send(Ok(frame)).await.is_err() {
                            break;
                        }
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    let _ = tx.send(Err(err)).await;
                    break;
                }
            }
        }

        drop(decoder);
        let _ = reader.get_mut().shutdown().await;
    });

    Ok(rx)
}

async fn perform_rtsp_handshake(
    reader: &mut BufReader<tokio_rustls::client::TlsStream<TcpStream>>,
    stream_url: &str,
    auth_header: &Zeroizing<String>,
    io_timeout: Duration,
) -> Result<(RtspsSdpInfo, u8), PrintError> {
    // 1. OPTIONS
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

    // 2. DESCRIBE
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

    // 3. SETUP with TCP interleaved transport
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

    let rtp_channel = setup_resp
        .header("transport")
        .and_then(parse_interleaved_rtp_channel)
        .unwrap_or(DEFAULT_RTP_INTERLEAVED_CHANNEL);

    // 4. PLAY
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

struct RtspResponse {
    status_code: u16,
    reason: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl RtspResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

async fn send_rtsp_request(
    reader: &mut BufReader<tokio_rustls::client::TlsStream<TcpStream>>,
    method: &str,
    uri: &str,
    cseq: u32,
    auth_header: &Zeroizing<String>,
    extra_headers: &[(&str, &str)],
    io_timeout: Duration,
) -> Result<RtspResponse, PrintError> {
    let mut req = Zeroizing::new(Vec::with_capacity(256));
    req.extend_from_slice(format!("{method} {uri} RTSP/1.0\r\nCSeq: {cseq}\r\n").as_bytes());
    req.extend_from_slice(b"User-Agent: owo-print\r\n");
    req.extend_from_slice(b"Authorization: ");
    req.extend_from_slice(auth_header.as_bytes());
    req.extend_from_slice(b"\r\n");
    for (k, v) in extra_headers {
        req.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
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

async fn read_rtsp_response<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    io_timeout: Duration,
) -> Result<RtspResponse, PrintError> {
    let status_line = read_bounded_rtsp_line(reader, io_timeout).await?;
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
    let mut content_length = 0usize;
    for _ in 0..RTSP_MAX_HEADER_LINES {
        let line = read_bounded_rtsp_line(reader, io_timeout).await?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let k = name.trim().to_owned();
            let v = val.trim().to_owned();
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.parse::<usize>().map_err(|_| {
                    PrintError::ProtocolError(format!("invalid RTSPS Content-Length: '{v}'"))
                })?;
                if content_length > RTSP_MAX_BODY_BYTES {
                    return Err(PrintError::ProtocolError(format!(
                        "RTSPS response body ({content_length} bytes) exceeds limit ({RTSP_MAX_BODY_BYTES})"
                    )));
                }
            }
            headers.push((k, v));
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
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

async fn read_bounded_rtsp_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    io_timeout: Duration,
) -> Result<String, PrintError> {
    let mut buf = Vec::with_capacity(128);
    let read = timeout(
        io_timeout,
        reader
            .take((RTSP_MAX_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf),
    )
    .await
    .map_err(|_| PrintError::ProtocolError("RTSPS response read timed out".to_owned()))??;

    if read == 0 {
        return Err(PrintError::ProtocolError(
            "RTSPS server closed connection unexpectedly".to_owned(),
        ));
    }
    if buf.len() > RTSP_MAX_LINE_BYTES {
        return Err(PrintError::ProtocolError(format!(
            "RTSPS response line exceeded {RTSP_MAX_LINE_BYTES} bytes"
        )));
    }
    String::from_utf8(buf)
        .map_err(|_| PrintError::ProtocolError("RTSPS server sent non-UTF-8 header".to_owned()))
}

fn expect_rtsp_ok(resp: &RtspResponse, method: &str) -> Result<(), PrintError> {
    if resp.status_code == 200 {
        return Ok(());
    }
    Err(PrintError::ProtocolError(format!(
        "RTSPS {method} rejected with status {} {}",
        resp.status_code, resp.reason
    )))
}

fn parse_interleaved_rtp_channel(transport: &str) -> Option<u8> {
    for part in transport.split(';') {
        if let Some(range) = part.trim().strip_prefix("interleaved=") {
            let first = range.split('-').next()?;
            return first.trim().parse::<u8>().ok();
        }
    }
    None
}

async fn read_interleaved_packet<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> Result<Option<(u8, Vec<u8>)>, PrintError> {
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

        // Skip any server-initiated RTSP text keepalive line cleanly (bounded).
        let mut discard = Vec::new();
        let _ = reader
            .take(RTSP_MAX_LINE_BYTES as u64)
            .read_until(b'\n', &mut discard)
            .await;
    }
}

fn extract_raw_rtp_payload(
    rtp_packet: &[u8],
    max_frame_bytes: usize,
) -> Result<Vec<u8>, PrintError> {
    if rtp_packet.len() < RTP_MIN_HEADER_LEN {
        return Err(PrintError::ProtocolError(
            "HEVC RTP packet shorter than 12-byte header".to_owned(),
        ));
    }
    let payload = &rtp_packet[RTP_MIN_HEADER_LEN..];
    if payload.len() > max_frame_bytes {
        return Err(PrintError::ProtocolError(format!(
            "HEVC RTP payload exceeds max_frame_bytes ({max_frame_bytes})"
        )));
    }
    Ok(payload.to_vec())
}

struct PipedVideoToolboxDecoder {
    stdin_tx: Option<std_mpsc::SyncSender<Vec<u8>>>,
    _child_guard: Arc<ChildKillGuard>,
}

impl PipedVideoToolboxDecoder {
    fn feed(&self, annex_b_frame: Vec<u8>) -> Result<(), ()> {
        let Some(ref tx) = self.stdin_tx else {
            return Err(());
        };
        tx.send(annex_b_frame).map_err(|_| ())
    }
}

struct ChildKillGuard {
    child: std::sync::Mutex<Option<Child>>,
}

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.child.lock()
            && let Some(mut child) = guard.take()
        {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn spawn_videotoolbox_decoder(
    mode: &RtspsDecoderMode,
    codec: RtspsVideoCodec,
    max_frame_bytes: usize,
    frame_tx: mpsc::Sender<Result<CameraFrame, PrintError>>,
) -> Result<Option<PipedVideoToolboxDecoder>, PrintError> {
    let (binary_path, allow_missing_fallback): (&Path, bool) = match mode {
        RtspsDecoderMode::RawAnnexB => return Ok(None),
        RtspsDecoderMode::AutoVideoToolbox => (Path::new(DEFAULT_FFMPEG_BIN), true),
        RtspsDecoderMode::CustomBinary(path) => (path.as_path(), false),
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
        Err(err) if err.kind() == io::ErrorKind::NotFound && allow_missing_fallback => {
            return Ok(None);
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

    let child_guard = Arc::new(ChildKillGuard {
        child: std::sync::Mutex::new(Some(child)),
    });

    let (stdin_tx, stdin_rx) = std_mpsc::sync_channel::<Vec<u8>>(DECODER_PIPE_QUEUE_CAPACITY);
    let writer_guard = Arc::clone(&child_guard);
    let _writer_thread = std::thread::Builder::new()
        .name("owo-rtsps-vt-in".to_owned())
        .spawn(move || {
            let _keep = writer_guard;
            while let Ok(bytes) = stdin_rx.recv() {
                if child_stdin.write_all(&bytes).is_err() || child_stdin.flush().is_err() {
                    break;
                }
            }
            drop(child_stdin);
        });

    let reader_guard = Arc::clone(&child_guard);
    let _reader_thread = std::thread::Builder::new()
        .name("owo-rtsps-vt-out".to_owned())
        .spawn(move || {
            let _keep = reader_guard;
            let mut buf = [0u8; DECODER_STDOUT_CHUNK_BYTES];
            let mut current_frame: Vec<u8> = Vec::new();
            let mut in_frame = false;

            while let Ok(n) = child_stdout.read(&mut buf) {
                if n == 0 {
                    break;
                }
                for &byte in &buf[..n] {
                    if !in_frame {
                        if current_frame.last().copied() == Some(JPEG_SOI[0]) && byte == JPEG_SOI[1]
                        {
                            current_frame.clear();
                            current_frame.extend_from_slice(&JPEG_SOI);
                            in_frame = true;
                        } else {
                            current_frame.clear();
                            if byte == JPEG_SOI[0] {
                                current_frame.push(byte);
                            }
                        }
                        continue;
                    }

                    if current_frame.len() >= max_frame_bytes {
                        let _ = frame_tx.blocking_send(Err(PrintError::ProtocolError(format!(
                            "decoded VideoToolbox JPEG frame exceeded max_frame_bytes ({max_frame_bytes})"
                        ))));
                        return;
                    }

                    let prev = current_frame.last().copied();
                    current_frame.push(byte);
                    if prev == Some(JPEG_EOI[0]) && byte == JPEG_EOI[1] {
                        let completed = std::mem::take(&mut current_frame);
                        in_frame = false;
                        let frame = CameraFrame {
                            format: CameraFrameFormat::Jpeg,
                            bytes: completed,
                            timestamp_ms: current_timestamp_ms(),
                            width: None,
                            height: None,
                        };
                        if frame_tx.blocking_send(Ok(frame)).is_err() {
                            return;
                        }
                    }
                }
            }
        });

    Ok(Some(PipedVideoToolboxDecoder {
        stdin_tx: Some(stdin_tx),
        _child_guard: child_guard,
    }))
}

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

fn base64_encode(input: &[u8]) -> Zeroizing<String> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Zeroizing::new(String::with_capacity(input.len().div_ceil(3) * 4));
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

fn base64_decode(input: &str) -> Result<Vec<u8>, PrintError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(PrintError::ProtocolError(
            "invalid base64 length in SDP parameter".to_owned(),
        ));
    }

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let v0 = decode_b64_byte(chunk[0])?;
        let v1 = decode_b64_byte(chunk[1])?;
        out.push((v0 << 2) | (v1 >> 4));

        if chunk[2] != b'=' {
            let v2 = decode_b64_byte(chunk[2])?;
            out.push((v1 << 4) | (v2 >> 2));
            if chunk[3] != b'=' {
                let v3 = decode_b64_byte(chunk[3])?;
                out.push((v2 << 6) | v3);
            }
        }
    }
    Ok(out)
}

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
