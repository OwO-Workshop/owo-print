// SPDX-License-Identifier: Apache-2.0

//! H2C / H2D / X1 local RTSPS (`:322`) TCP-interleaved TLS session, handshake, and framing.

use std::io;
use std::net::IpAddr;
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

use super::auth::RtspAuthState;
use super::decoder::spawn_videotoolbox_decoder;
use super::rtp::VideoDepacketizer;
use super::{
    BAMBU_CAMERA_USERNAME, BambuCameraConfig, CAMERA_SHUTDOWN_TIMEOUT_SECS, current_timestamp_ms,
};
use crate::tls::{PinnedLanCertVerifier, build_lan_tls_config};
use crate::transport::{map_handshake_error, read_bounded_utf8_line};

pub use super::decoder::{JpegStreamExtractor, build_ffmpeg_videotoolbox_args};
pub use super::rtp::{H264RtpDepacketizer, HevcRtpDepacketizer};
pub use super::sdp::{RtspsSdpInfo, RtspsVideoCodec, parse_sdp_video_track};

/// Canonical Bambu Lab H2C / H2D / X1 RTSPS live stream path.
pub const RTSPS_STREAM_PATH: &str = "/streaming/live/1";

/// Standard RTSP success status code (`200 OK`).
const RTSP_STATUS_OK: u16 = 200;

/// Standard RTSP authentication challenge status code (`401 Unauthorized`).
pub(super) const RTSP_STATUS_UNAUTHORIZED: u16 = 401;

/// Maximum byte length of a single RTSP response header line.
const RTSP_MAX_LINE_BYTES: usize = 4096;

/// Maximum number of header lines accepted in a single RTSP response.
const RTSP_MAX_HEADER_LINES: usize = 64;

/// Maximum SDP body size accepted from RTSP `DESCRIBE` (64 KiB).
const RTSP_MAX_BODY_BYTES: usize = 64 * 1024;

/// Maximum consecutive non-`$` lines skipped in the interleaved demuxer before failing closed.
const RTSP_MAX_SKIPPED_TEXT_LINES: usize = 64;

/// Default RTP interleaved channel index negotiated via `interleaved=0-1`.
const DEFAULT_RTP_INTERLEAVED_CHANNEL: u8 = 0;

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

/// One parsed RTSP response.
pub(super) struct RtspResponse {
    /// Numeric status code from the status line.
    pub(super) status_code: u16,
    /// Reason phrase from the status line, possibly empty.
    pub(super) reason: String,
    /// Header name/value pairs in arrival order, both trimmed.
    pub(super) headers: Vec<(String, String)>,
    /// Body of exactly `Content-Length` bytes, empty when the header is absent.
    pub(super) body: Vec<u8>,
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
pub(super) async fn send_rtsp_request(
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
