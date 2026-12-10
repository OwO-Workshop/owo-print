// SPDX-License-Identifier: Apache-2.0

//! Deterministic offline unit and mock TLS integration tests for Bambu Lab local camera streams:
//! - P1/A1 fallback custom `:6000` 80-byte auth packet + 16-byte-header JPEG-over-TLS framing
//! - H2C/H2D/X1 RTSPS (`:322`) TCP-interleaved TLS demuxer, `LanLiveviewDisabled` mapping,
//!   Apple Silicon VideoToolbox argv hygiene, and strict Access Code redaction.

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use owo_print_bambu::{
    BAMBU_CAMERA_USERNAME, BAMBU_LEGACY_CAMERA_PORT, BAMBU_RTSPS_PORT, BambuCameraConfig,
    BambuCameraStreamer, BambuFtpsConfig, BambuLanBackend, BambuMqttConfig, H264RtpDepacketizer,
    HevcRtpDepacketizer, JPEG_EOI, JPEG_SOI, JpegStreamExtractor, LEGACY_AUTH_COMMAND,
    LEGACY_AUTH_MAGIC, LEGACY_AUTH_PACKET_LEN, LEGACY_FRAME_HEADER_LEN, MAX_FRAME_BYTES,
    ResolvedCameraProtocol, RtspsDecoderMode, RtspsVideoCodec, build_ffmpeg_videotoolbox_args,
    build_legacy_auth_packet, lan_crypto_provider, parse_legacy_frame_header,
    parse_sdp_video_track, resolve_camera_protocol, sha256_hex, validate_jpeg_frame,
};
use owo_print_core::{
    AccessCode, CameraFrameFormat, CameraProtocol, CredentialStore, InMemoryCredentialStore,
    LanGuard, LanSocketAddr, PrintError, PrinterBackend, PrinterModel,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

/// The printer serial every test's credentials and configs use.
const TEST_SERIAL: &str = "01P00A987654321";
/// A valid 8-digit Access Code; tests grep errors and `Debug` output for it to prove redaction.
const TEST_ACCESS_CODE: &str = "12345678";
/// Wait for a mock-server event; loopback tests that pass finish far inside it.
const TEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Builds a TLS acceptor with a fresh self-signed `127.0.0.1` cert and returns it with the
/// cert's SHA-256 hex, which tests pass as the pin.
///
/// Fails with `ProtocolError` if cert generation or the rustls server config fails.
fn generate_self_signed_acceptor() -> Result<(TlsAcceptor, String), PrintError> {
    let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()])
        .map_err(|err| PrintError::ProtocolError(format!("rcgen failed: {err}")))?;
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();
    let cert_sha256_hex = sha256_hex(cert_der.as_ref());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));

    let server_config = ServerConfig::builder_with_provider(lan_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|err| PrintError::ProtocolError(format!("tls server config: {err}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|err| PrintError::ProtocolError(format!("tls server cert: {err}")))?;

    Ok((TlsAcceptor::from(Arc::new(server_config)), cert_sha256_hex))
}

/// An in-memory credential store holding `TEST_ACCESS_CODE` for `TEST_SERIAL`.
///
/// Fails only if the code doesn't parse or the store rejects it.
fn test_credentials() -> Result<Arc<dyn CredentialStore>, PrintError> {
    let store = Arc::new(InMemoryCredentialStore::new());
    store.set_access_code(TEST_SERIAL, &AccessCode::parse(TEST_ACCESS_CODE)?)?;
    Ok(store)
}

/// A `:6000` frame header announcing `payload_len` bytes (little-endian in the first 4 bytes),
/// with the rest zeroed.
fn make_legacy_header(payload_len: u32) -> [u8; LEGACY_FRAME_HEADER_LEN] {
    let mut hdr = [0u8; LEGACY_FRAME_HEADER_LEN];
    hdr[0..4].copy_from_slice(&payload_len.to_le_bytes());
    hdr
}

/// A fake JPEG: SOI, `body_len` copies of `tag`, then EOI. `tag` tells frames apart.
fn make_synthetic_jpeg(tag: u8, body_len: usize) -> Vec<u8> {
    let mut frame = Vec::with_capacity(4 + body_len);
    frame.extend_from_slice(&JPEG_SOI);
    frame.extend(std::iter::repeat_n(tag, body_len));
    frame.extend_from_slice(&JPEG_EOI);
    frame
}

#[test]
fn legacy_6000_auth_packet_exact_bytes_and_debug_redaction() -> Result<(), PrintError> {
    let code = AccessCode::parse(TEST_ACCESS_CODE)?;
    let packet = build_legacy_auth_packet(BAMBU_CAMERA_USERNAME, &code)?;
    let bytes = packet.as_bytes();

    assert_eq!(bytes.len(), LEGACY_AUTH_PACKET_LEN);
    assert_eq!(&bytes[0x00..0x04], &LEGACY_AUTH_MAGIC.to_le_bytes());
    assert_eq!(&bytes[0x04..0x08], &LEGACY_AUTH_COMMAND.to_le_bytes());
    assert_eq!(&bytes[0x08..0x0C], &[0u8; 4]);
    assert_eq!(&bytes[0x0C..0x10], &[0u8; 4]);

    let mut expected_user = [0u8; 32];
    expected_user[..4].copy_from_slice(b"bblp");
    assert_eq!(&bytes[0x10..0x30], &expected_user);

    let mut expected_code = [0u8; 32];
    expected_code[..8].copy_from_slice(b"12345678");
    assert_eq!(&bytes[0x30..0x50], &expected_code);

    let debug_str = format!("{packet:?}");
    assert!(
        !debug_str.contains(TEST_ACCESS_CODE),
        "LegacyAuthPacket Debug leaked access code: {debug_str}"
    );

    Ok(())
}

#[test]
fn legacy_6000_header_and_jpeg_validation_reject_oversized_zero_and_corrupt()
-> Result<(), PrintError> {
    assert!(matches!(
        parse_legacy_frame_header(&make_legacy_header(0), MAX_FRAME_BYTES),
        Err(PrintError::ProtocolError(_))
    ));

    assert!(matches!(
        parse_legacy_frame_header(&make_legacy_header(3), MAX_FRAME_BYTES),
        Err(PrintError::ProtocolError(_))
    ));

    let ok_hdr =
        parse_legacy_frame_header(&make_legacy_header(MAX_FRAME_BYTES as u32), MAX_FRAME_BYTES)?;
    assert_eq!(ok_hdr.payload_len as usize, MAX_FRAME_BYTES);
    assert!(matches!(
        parse_legacy_frame_header(
            &make_legacy_header((MAX_FRAME_BYTES + 1) as u32),
            MAX_FRAME_BYTES
        ),
        Err(PrintError::ProtocolError(_))
    ));
    assert!(matches!(
        parse_legacy_frame_header(&make_legacy_header(u32::MAX), MAX_FRAME_BYTES),
        Err(PrintError::ProtocolError(_))
    ));

    assert!(validate_jpeg_frame(&[0xFF, 0xD8, 0xFF, 0xD9]).is_ok());
    assert!(matches!(
        validate_jpeg_frame(&[0x00, 0xD8, 0xFF, 0xD9]),
        Err(PrintError::ProtocolError(_))
    ));
    assert!(matches!(
        validate_jpeg_frame(&[0xFF, 0xD8, 0xFF, 0x00]),
        Err(PrintError::ProtocolError(_))
    ));
    assert!(matches!(
        validate_jpeg_frame(&[0xFF, 0xD8]),
        Err(PrintError::ProtocolError(_))
    ));

    Ok(())
}

#[tokio::test]
async fn legacy_6000_mock_tls_server_streams_three_frames_and_closes_on_drop()
-> Result<(), PrintError> {
    let (acceptor, cert_sha256_hex) = generate_self_signed_acceptor()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let lan_addr =
        LanGuard::allow_loopback_for_tests().validate_socket_addr(listener.local_addr()?)?;

    let expected_frames = vec![
        make_synthetic_jpeg(0x11, 16),
        make_synthetic_jpeg(0x22, 64),
        make_synthetic_jpeg(0x33, 32),
    ];
    let server_frames = expected_frames.clone();
    let (auth_tx, auth_rx) = oneshot::channel::<[u8; LEGACY_AUTH_PACKET_LEN]>();
    let (closed_tx, closed_rx) = oneshot::channel::<()>();

    let server_handle = tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return;
        };
        let mut auth_buf = [0u8; LEGACY_AUTH_PACKET_LEN];
        if tls.read_exact(&mut auth_buf).await.is_err() {
            return;
        }
        let _ = auth_tx.send(auth_buf);

        for frame in &server_frames {
            let hdr = make_legacy_header(frame.len() as u32);
            if tls.write_all(&hdr).await.is_err() || tls.write_all(frame).await.is_err() {
                return;
            }
        }
        let _ = tls.flush().await;

        let mut eof_probe = [0u8; 16];
        loop {
            match tls.read(&mut eof_probe).await {
                Ok(0) | Err(_) => {
                    let _ = closed_tx.send(());
                    break;
                }
                Ok(_) => {}
            }
        }
    });

    let creds = test_credentials()?;
    let config = BambuCameraConfig::new(
        lan_addr,
        TEST_SERIAL,
        PrinterModel::P1S,
        CameraProtocol::Auto,
        Some(cert_sha256_hex.clone()),
    )?;
    let streamer = BambuCameraStreamer::new(config, creds)?;
    assert_eq!(
        streamer.resolved_protocol(),
        ResolvedCameraProtocol::LegacyJpeg6000
    );

    let mut stream = streamer.start_stream().await?;
    assert_eq!(
        streamer.captured_tls_fingerprint().as_deref(),
        Some(cert_sha256_hex.as_str())
    );

    let received_auth = timeout(TEST_TIMEOUT, auth_rx)
        .await
        .map_err(|_| {
            PrintError::ProtocolError("timed out waiting for :6000 auth packet".to_owned())
        })?
        .map_err(|_| PrintError::ProtocolError("auth channel closed".to_owned()))?;
    let expected_auth =
        build_legacy_auth_packet(BAMBU_CAMERA_USERNAME, &AccessCode::parse(TEST_ACCESS_CODE)?)?;
    assert_eq!(&received_auth, expected_auth.as_bytes());

    for expected in &expected_frames {
        let frame_res = timeout(TEST_TIMEOUT, stream.recv())
            .await
            .map_err(|_| PrintError::ProtocolError("timed out waiting for JPEG frame".to_owned()))?
            .ok_or_else(|| PrintError::ProtocolError("camera stream closed early".to_owned()))?;
        let frame = frame_res?;
        assert_eq!(frame.format, CameraFrameFormat::Jpeg);
        assert_eq!(&frame.bytes, expected);
    }

    drop(stream);
    timeout(TEST_TIMEOUT, closed_rx)
        .await
        .map_err(|_| {
            PrintError::ProtocolError("timed out waiting for clean socket close".to_owned())
        })?
        .map_err(|_| PrintError::ProtocolError("close signal channel dropped".to_owned()))?;

    server_handle.abort();
    Ok(())
}

#[tokio::test]
async fn legacy_6000_mock_tls_server_rejects_oversized_and_corrupt_wire_frames()
-> Result<(), PrintError> {
    let (acceptor, cert_sha256_hex) = generate_self_signed_acceptor()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let lan_addr =
        LanGuard::allow_loopback_for_tests().validate_socket_addr(listener.local_addr()?)?;

    let server_oversized = tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return;
        };
        let mut auth_buf = [0u8; LEGACY_AUTH_PACKET_LEN];
        if tls.read_exact(&mut auth_buf).await.is_err() {
            return;
        }
        let oversized_hdr = make_legacy_header((MAX_FRAME_BYTES + 1) as u32);
        let _ = tls.write_all(&oversized_hdr).await;
        let _ = tls.flush().await;
    });

    let creds = test_credentials()?;
    let config = BambuCameraConfig::new(
        lan_addr,
        TEST_SERIAL,
        PrinterModel::A1,
        CameraProtocol::LegacyJpeg6000,
        Some(cert_sha256_hex),
    )?;
    let streamer = BambuCameraStreamer::new(config, Arc::clone(&creds))?;
    let mut stream = streamer.start_stream().await?;
    let item = timeout(TEST_TIMEOUT, stream.recv())
        .await
        .map_err(|_| PrintError::ProtocolError("timed out on oversized frame error".to_owned()))?
        .ok_or_else(|| PrintError::ProtocolError("stream ended without error".to_owned()))?;
    assert!(matches!(item, Err(PrintError::ProtocolError(_))));
    server_oversized.abort();

    let (acceptor2, cert_sha2) = generate_self_signed_acceptor()?;
    let listener2 = TcpListener::bind("127.0.0.1:0").await?;
    let lan_addr2 =
        LanGuard::allow_loopback_for_tests().validate_socket_addr(listener2.local_addr()?)?;

    let server_corrupt = tokio::spawn(async move {
        let Ok((tcp, _)) = listener2.accept().await else {
            return;
        };
        let Ok(mut tls) = acceptor2.accept(tcp).await else {
            return;
        };
        let mut auth_buf = [0u8; LEGACY_AUTH_PACKET_LEN];
        if tls.read_exact(&mut auth_buf).await.is_err() {
            return;
        }
        let corrupt_payload = [0x00u8, 0x11, 0x22, 0x33, 0x44, 0x55];
        let hdr = make_legacy_header(corrupt_payload.len() as u32);
        let _ = tls.write_all(&hdr).await;
        let _ = tls.write_all(&corrupt_payload).await;
        let _ = tls.flush().await;
    });

    let config2 = BambuCameraConfig::new(
        lan_addr2,
        TEST_SERIAL,
        PrinterModel::A1Mini,
        CameraProtocol::Auto,
        Some(cert_sha2),
    )?;
    let streamer2 = BambuCameraStreamer::new(config2, creds)?;
    let mut stream2 = streamer2.start_stream().await?;
    let item2 = timeout(TEST_TIMEOUT, stream2.recv())
        .await
        .map_err(|_| PrintError::ProtocolError("timed out on corrupt frame error".to_owned()))?
        .ok_or_else(|| PrintError::ProtocolError("stream ended without error".to_owned()))?;
    assert!(matches!(item2, Err(PrintError::ProtocolError(_))));
    server_corrupt.abort();

    Ok(())
}

#[tokio::test]
async fn rtsps_322_connection_refused_maps_to_lan_liveview_disabled_and_redacts_secret()
-> Result<(), PrintError> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let closed_addr =
        LanGuard::allow_loopback_for_tests().validate_socket_addr(listener.local_addr()?)?;
    drop(listener);

    let creds = test_credentials()?;
    let config = BambuCameraConfig::new(
        closed_addr,
        TEST_SERIAL,
        PrinterModel::H2C,
        CameraProtocol::Auto,
        None,
    )?;
    let streamer = BambuCameraStreamer::new(config, creds)?;
    assert_eq!(
        streamer.resolved_protocol(),
        ResolvedCameraProtocol::Rtsps322
    );
    assert!(!format!("{streamer:?}").contains(TEST_ACCESS_CODE));

    let err = match streamer.start_stream().await {
        Ok(_) => {
            return Err(PrintError::ProtocolError(
                "expected LanLiveviewDisabled on refused RTSPS port".to_owned(),
            ));
        }
        Err(err) => err,
    };

    assert!(
        matches!(err, PrintError::LanLiveviewDisabled(_)),
        "expected PrintError::LanLiveviewDisabled, got {err:?}"
    );
    assert!(!format!("{err}").contains(TEST_ACCESS_CODE));
    assert!(!format!("{err:?}").contains(TEST_ACCESS_CODE));

    Ok(())
}

/// Reads one RTSP request from the mock server's side: the request line and its header lines,
/// both with CRLF stripped, up to the blank line. Ignores any body.
///
/// Fails with `UnexpectedEof` if the client disconnected before a request line, or on a read error.
async fn read_rtsp_request<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
) -> Result<(String, Vec<String>), std::io::Error> {
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line).await?;
    if n == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "rtsp client disconnected",
        ));
    }
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
        if trimmed.is_empty() {
            break;
        }
        headers.push(trimmed);
    }
    Ok((
        request_line.trim_end_matches(['\r', '\n']).to_owned(),
        headers,
    ))
}

/// Wraps `payload` in a 12-byte RTP header (PT 96, fixed SSRC) inside a 4-byte RTSP interleaved
/// frame (`$`, `channel`, length). Tests slice off `[4..]` to feed a depacketizer the bare RTP.
///
/// `marker` sets the RTP marker bit, which ends an access unit.
fn build_interleaved_rtp_packet(
    channel: u8,
    marker: bool,
    seq: u16,
    ts: u32,
    payload: &[u8],
) -> Vec<u8> {
    let rtp_len = 12 + payload.len();
    let mut packet = Vec::with_capacity(4 + rtp_len);
    packet.push(b'$');
    packet.push(channel);
    packet.extend_from_slice(&(rtp_len as u16).to_be_bytes());
    // 12-byte RTP header: V=2, P=0, X=0, CC=0, M=marker, PT=96
    packet.push(0x80);
    packet.push(if marker { 0x80 | 96 } else { 96 });
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(&ts.to_be_bytes());
    packet.extend_from_slice(&0x1234_5678u32.to_be_bytes()); // SSRC
    packet.extend_from_slice(payload);
    packet
}

#[tokio::test]
async fn rtsps_322_mock_tls_server_streams_interleaved_h264_and_redacts_auth_errors()
-> Result<(), PrintError> {
    let h264_args = build_ffmpeg_videotoolbox_args(RtspsVideoCodec::H264);
    assert!(h264_args.contains(&"-hwaccel"));
    assert!(h264_args.contains(&"videotoolbox"));
    assert!(h264_args.contains(&"-pix_fmt"));
    assert!(h264_args.contains(&"yuvj420p"));
    assert!(h264_args.contains(&"pipe:0"));
    assert!(h264_args.contains(&"pipe:1"));
    assert!(
        !h264_args
            .iter()
            .any(|a| a.contains("rtsps://") || a.contains("bblp"))
    );

    let (acceptor, cert_sha) = generate_self_signed_acceptor()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let lan_addr =
        LanGuard::allow_loopback_for_tests().validate_socket_addr(listener.local_addr()?)?;

    let observed_requests = Arc::new(Mutex::new(Vec::<(String, Vec<String>)>::new()));
    let observed_task = Arc::clone(&observed_requests);

    let server_handle = tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(tls) = acceptor.accept(tcp).await else {
            return;
        };
        let mut reader = BufReader::new(tls);

        for _ in 0..4 {
            let Ok((req_line, headers)) = read_rtsp_request(&mut reader).await else {
                return;
            };
            let cseq = headers
                .iter()
                .find_map(|h| h.strip_prefix("CSeq:").or_else(|| h.strip_prefix("Cseq:")))
                .map_or("1", str::trim)
                .to_owned();
            if let Ok(mut guard) = observed_task.lock() {
                guard.push((req_line.clone(), headers));
            }

            if req_line.starts_with("OPTIONS ") {
                let resp = format!(
                    "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN\r\n\r\n"
                );
                if reader.get_mut().write_all(resp.as_bytes()).await.is_err() {
                    return;
                }
            } else if req_line.starts_with("DESCRIBE ") {
                // Base64 of [0x67, 0x42, 0x00, 0x1E] (SPS) and [0x68, 0xCE, 0x3C, 0x80] (PPS)
                let sdp = concat!(
                    "v=0\r\n",
                    "o=- 0 0 IN IP4 127.0.0.1\r\n",
                    "s=Bambu H2C\r\n",
                    "m=video 0 RTP/AVP 96\r\n",
                    "a=rtpmap:96 H264/90000\r\n",
                    "a=fmtp:96 packetization-mode=1;sprop-parameter-sets=Z0IAHg==,aM48gA==\r\n",
                    "a=control:trackID=0\r\n"
                );
                let resp = format!(
                    "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
                    sdp.len()
                );
                if reader.get_mut().write_all(resp.as_bytes()).await.is_err() {
                    return;
                }
            } else if req_line.starts_with("SETUP ") {
                let resp = format!(
                    "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: 123456;timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n"
                );
                if reader.get_mut().write_all(resp.as_bytes()).await.is_err() {
                    return;
                }
            } else if req_line.starts_with("PLAY ") {
                let resp = format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: 123456\r\n\r\n");
                if reader.get_mut().write_all(resp.as_bytes()).await.is_err() {
                    return;
                }
                let _ = reader.get_mut().flush().await;

                let idr_nal = [0x65u8, 0x88, 0x84, 0x21];
                let pkt1 = build_interleaved_rtp_packet(0, true, 1, 90_000, &idr_nal);
                if reader.get_mut().write_all(&pkt1).await.is_err() {
                    return;
                }

                // Original NAL header 0x41 (type=1, NRI=2) -> FU indicator 0x5C (NRI=2, type=28).
                let fua_start = [0x5Cu8, 0x81, 0xAA, 0xBB]; // S=1, E=0, type=1
                let fua_end = [0x5Cu8, 0x41, 0xCC, 0xDD]; // S=0, E=1, type=1
                let pkt2 = build_interleaved_rtp_packet(0, false, 2, 93_000, &fua_start);
                let pkt3 = build_interleaved_rtp_packet(0, true, 3, 93_000, &fua_end);
                let _ = reader.get_mut().write_all(&pkt2).await;
                let _ = reader.get_mut().write_all(&pkt3).await;
                let _ = reader.get_mut().flush().await;
                break;
            }
            let _ = reader.get_mut().flush().await;
        }
    });

    let creds = test_credentials()?;
    let mut config = BambuCameraConfig::new(
        lan_addr,
        TEST_SERIAL,
        PrinterModel::H2C,
        CameraProtocol::Rtsps322,
        Some(cert_sha),
    )?;
    config.decoder_mode = RtspsDecoderMode::RawAnnexB;

    let streamer = BambuCameraStreamer::new(config, Arc::clone(&creds))?;
    let mut stream = streamer.start_stream().await?;

    let frame1 = timeout(TEST_TIMEOUT, stream.recv())
        .await
        .map_err(|_| PrintError::ProtocolError("timed out waiting for RTSPS frame 1".to_owned()))?
        .ok_or_else(|| {
            PrintError::ProtocolError("RTSPS stream closed before frame 1".to_owned())
        })??;
    assert_eq!(frame1.format, CameraFrameFormat::H264AnnexB);
    let mut expected_f1 = Vec::new();
    expected_f1.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1E]);
    expected_f1.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x3C, 0x80]);
    expected_f1.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21]);
    assert_eq!(frame1.bytes, expected_f1);

    let frame2 = timeout(TEST_TIMEOUT, stream.recv())
        .await
        .map_err(|_| PrintError::ProtocolError("timed out waiting for RTSPS frame 2".to_owned()))?
        .ok_or_else(|| {
            PrintError::ProtocolError("RTSPS stream closed before frame 2".to_owned())
        })??;
    assert_eq!(frame2.format, CameraFrameFormat::H264AnnexB);
    assert_eq!(
        frame2.bytes,
        vec![0x00, 0x00, 0x00, 0x01, 0x41, 0xAA, 0xBB, 0xCC, 0xDD]
    );

    {
        let reqs = observed_requests
            .lock()
            .map_err(|_| PrintError::ProtocolError("observed requests lock poisoned".to_owned()))?;
        assert_eq!(reqs.len(), 4);
        for (req_line, headers) in reqs.iter() {
            assert!(
                !req_line.contains(TEST_ACCESS_CODE),
                "RTSP request line leaked access code: {req_line}"
            );
            assert!(
                headers
                    .iter()
                    .any(|h| h == "Authorization: Basic YmJscDoxMjM0NTY3OA=="),
                "missing Basic auth header in {headers:?}"
            );
        }
    }
    server_handle.abort();

    let (acceptor_401, cert_sha_401) = generate_self_signed_acceptor()?;
    let listener_401 = TcpListener::bind("127.0.0.1:0").await?;
    let lan_addr_401 =
        LanGuard::allow_loopback_for_tests().validate_socket_addr(listener_401.local_addr()?)?;
    let server_401 = tokio::spawn(async move {
        let Ok((tcp, _)) = listener_401.accept().await else {
            return;
        };
        let Ok(tls) = acceptor_401.accept(tcp).await else {
            return;
        };
        let mut reader = BufReader::new(tls);
        let _ = read_rtsp_request(&mut reader).await;
        let _ = reader
            .get_mut()
            .write_all(b"RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nWWW-Authenticate: Basic realm=\"bambu\"\r\n\r\n")
            .await;
        let _ = reader.get_mut().flush().await;
    });

    let cfg_401 = BambuCameraConfig::new(
        lan_addr_401,
        TEST_SERIAL,
        PrinterModel::H2C,
        CameraProtocol::Rtsps322,
        Some(cert_sha_401),
    )?;
    let streamer_401 = BambuCameraStreamer::new(cfg_401, creds)?;
    let err_401 = match streamer_401.start_stream().await {
        Ok(_) => {
            return Err(PrintError::ProtocolError(
                "expected error on RTSP 401".to_owned(),
            ));
        }
        Err(err) => err,
    };
    assert!(matches!(err_401, PrintError::ProtocolError(_)));
    assert!(!format!("{err_401}").contains(TEST_ACCESS_CODE));
    assert!(!format!("{err_401:?}").contains(TEST_ACCESS_CODE));
    server_401.abort();

    Ok(())
}

#[tokio::test]
async fn camera_protocol_auto_selection_and_tls_pin_mismatch() -> Result<(), PrintError> {
    for rtsps_model in [
        PrinterModel::H2C,
        PrinterModel::H2D,
        PrinterModel::X1C,
        PrinterModel::X1E,
    ] {
        assert_eq!(
            resolve_camera_protocol(&rtsps_model, CameraProtocol::Auto),
            ResolvedCameraProtocol::Rtsps322
        );
        assert_eq!(
            resolve_camera_protocol(&rtsps_model, CameraProtocol::LegacyJpeg6000),
            ResolvedCameraProtocol::LegacyJpeg6000
        );
    }

    for legacy_model in [
        PrinterModel::P1S,
        PrinterModel::P1P,
        PrinterModel::A1,
        PrinterModel::A1Mini,
    ] {
        assert_eq!(
            resolve_camera_protocol(&legacy_model, CameraProtocol::Auto),
            ResolvedCameraProtocol::LegacyJpeg6000
        );
        assert_eq!(
            resolve_camera_protocol(&legacy_model, CameraProtocol::Rtsps322),
            ResolvedCameraProtocol::Rtsps322
        );
    }

    let (acceptor, actual_sha) = generate_self_signed_acceptor()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let lan_addr: LanSocketAddr =
        LanGuard::allow_loopback_for_tests().validate_socket_addr(listener.local_addr()?)?;
    let server_handle = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let _ = acceptor.accept(tcp).await;
        }
    });

    let wrong_pin = "f".repeat(64);
    let creds = test_credentials()?;
    let cfg = BambuCameraConfig::new(
        lan_addr,
        TEST_SERIAL,
        PrinterModel::P1S,
        CameraProtocol::LegacyJpeg6000,
        Some(wrong_pin.clone()),
    )?;
    let streamer = BambuCameraStreamer::new(cfg, creds)?;
    let err = match streamer.start_stream().await {
        Ok(_) => {
            return Err(PrintError::ProtocolError(
                "expected TlsPinMismatch".to_owned(),
            ));
        }
        Err(err) => err,
    };
    let PrintError::TlsPinMismatch { expected, actual } = err else {
        return Err(PrintError::ProtocolError(format!(
            "expected PrintError::TlsPinMismatch, got {err:?}"
        )));
    };
    assert_eq!(expected, wrong_pin);
    assert_eq!(actual, actual_sha);
    server_handle.abort();

    Ok(())
}

#[test]
fn sdp_redirect_guard_h264_depacketizer_bounds_and_for_printer_ports() -> Result<(), PrintError> {
    let base_url = "rtsps://192.168.1.50:322/streaming/live/1";
    let spoofed_sdp = concat!(
        "v=0\r\n",
        "m=video 0 RTP/AVP 96\r\n",
        "a=rtpmap:96 H264/90000\r\n",
        "a=control:rtsps://8.8.8.8:322/streaming/live/1/trackID=0\r\n",
    );
    assert!(matches!(
        parse_sdp_video_track(spoofed_sdp, base_url),
        Err(PrintError::NonLanAddressRejected(_))
    ));

    let mut depkt = H264RtpDepacketizer::new(16, Vec::new());
    let stap_a_payload = [
        24u8, // STAP-A
        0x00, 0x02, 0x67, 0x42, // NAL 1 (2 bytes)
        0x00, 0x02, 0x68, 0xCE, // NAL 2 (2 bytes)
    ];
    let rtp = build_interleaved_rtp_packet(0, true, 1, 90_000, &stap_a_payload);
    let aus = depkt.push_rtp_packet(&rtp[4..])?;
    assert_eq!(
        aus,
        vec![vec![
            0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x00, 0x00, 0x01, 0x68, 0xCE
        ]]
    );

    let mut big_fua = vec![0x5Cu8, 0x81];
    big_fua.extend(std::iter::repeat_n(0xAA, 20));
    let big_rtp = build_interleaved_rtp_packet(0, false, 2, 93_000, &big_fua);
    assert!(matches!(
        depkt.push_rtp_packet(&big_rtp[4..]),
        Err(PrintError::ProtocolError(_))
    ));

    let mut depkt2 = H264RtpDepacketizer::new(64, Vec::new());
    let p1 = build_interleaved_rtp_packet(0, false, 1, 1000, &[0x65, 0x11]);
    assert!(depkt2.push_rtp_packet(&p1[4..])?.is_empty());
    let p2 = build_interleaved_rtp_packet(0, true, 2, 2000, &[0x41, 0x22]);
    let both = depkt2.push_rtp_packet(&p2[4..])?;
    assert_eq!(
        both,
        vec![
            vec![0x00, 0x00, 0x00, 0x01, 0x65, 0x11],
            vec![0x00, 0x00, 0x00, 0x01, 0x41, 0x22],
        ]
    );

    let fua_start = build_interleaved_rtp_packet(0, false, 3, 3000, &[0x5C, 0x81, 0xAA]);
    assert!(depkt2.push_rtp_packet(&fua_start[4..])?.is_empty());
    let fua_end_wrong_ts = build_interleaved_rtp_packet(0, true, 4, 4000, &[0x5C, 0x41, 0xBB]);
    assert!(depkt2.push_rtp_packet(&fua_end_wrong_ts[4..])?.is_empty());
    let fua_both_bits = build_interleaved_rtp_packet(0, true, 5, 5000, &[0x5C, 0xC1, 0xCC]);
    assert!(matches!(
        depkt2.push_rtp_packet(&fua_both_bits[4..]),
        Err(PrintError::ProtocolError(_))
    ));

    let mut hevc = HevcRtpDepacketizer::new(64, Vec::new());
    let hevc_single = build_interleaved_rtp_packet(0, true, 1, 90_000, &[0x26, 0x01, 0xAA]);
    assert_eq!(
        hevc.push_rtp_packet(&hevc_single[4..])?,
        vec![vec![0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xAA]]
    );
    let hevc_fu_s =
        build_interleaved_rtp_packet(0, false, 2, 93_000, &[0x62, 0x01, 0x80 | 19, 0x11]);
    let hevc_fu_e =
        build_interleaved_rtp_packet(0, true, 3, 93_000, &[0x62, 0x01, 0x40 | 19, 0x22]);
    assert!(hevc.push_rtp_packet(&hevc_fu_s[4..])?.is_empty());
    assert_eq!(
        hevc.push_rtp_packet(&hevc_fu_e[4..])?,
        vec![vec![0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0x11, 0x22]]
    );

    for bad_ctrl in [
        "RTSPS://8.8.8.8:322/streaming/live/1",
        "http://192.168.1.50:322/streaming/live/1",
        "rtsps://192.168.1.50:322@8.8.8.8/streaming/live/1",
        "trackID=0 RTSP/1.0",
    ] {
        let sdp = format!(
            "v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:{bad_ctrl}\r\n"
        );
        assert!(
            parse_sdp_video_track(&sdp, base_url).is_err(),
            "expected SDP rejection for a=control:{bad_ctrl}"
        );
    }

    let rtsp_same_host_sdp = "v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:rtsp://192.168.1.50:322/streaming/live/1/trackID=0\r\n";
    let parsed_same = parse_sdp_video_track(rtsp_same_host_sdp, base_url)?;
    assert_eq!(
        parsed_same.control_uri,
        "rtsps://192.168.1.50:322/streaming/live/1/trackID=0"
    );

    let root_rel_sdp = "v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:/streaming/live/1/trackID=0\r\n";
    let parsed_root = parse_sdp_video_track(root_rel_sdp, base_url)?;
    assert_eq!(
        parsed_root.control_uri,
        "rtsps://192.168.1.50:322/streaming/live/1/trackID=0"
    );

    let lan_ip = LanGuard::strict().parse_ip("192.168.1.50")?;
    let h2c_cfg = BambuCameraConfig::for_printer(
        lan_ip,
        TEST_SERIAL,
        PrinterModel::H2C,
        CameraProtocol::Auto,
        None,
    )?;
    assert_eq!(h2c_cfg.addr.port(), BAMBU_RTSPS_PORT);

    let mut bad_bin_cfg = h2c_cfg.clone();
    bad_bin_cfg.decoder_mode = RtspsDecoderMode::CustomBinary(std::path::PathBuf::new());
    assert!(matches!(
        bad_bin_cfg.validate(),
        Err(PrintError::ConfigError(_))
    ));
    bad_bin_cfg.decoder_mode =
        RtspsDecoderMode::CustomBinary(std::path::PathBuf::from("../evil-ffmpeg"));
    assert!(matches!(
        bad_bin_cfg.validate(),
        Err(PrintError::ConfigError(_))
    ));

    let p1s_cfg = BambuCameraConfig::for_printer(
        lan_ip,
        TEST_SERIAL,
        PrinterModel::P1S,
        CameraProtocol::Auto,
        None,
    )?;
    assert_eq!(p1s_cfg.addr.port(), BAMBU_LEGACY_CAMERA_PORT);

    Ok(())
}

#[test]
fn jpeg_stream_extractor_handles_embedded_eoi_in_app1_segment_and_enforces_max_bytes()
-> Result<(), PrintError> {
    let mut jpeg = Vec::new();
    jpeg.extend_from_slice(&[0xFF, 0xD8]); // SOI
    jpeg.extend_from_slice(&[0xFF, 0xE1, 0x00, 0x06, 0xAA, 0xFF, 0xD9, 0xBB]); // APP1 len=6 containing FF D9
    jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00]); // SOS len=4
    jpeg.extend_from_slice(&[0x12, 0xFF, 0x00, 0x34]); // entropy data with stuffed FF 00
    jpeg.extend_from_slice(&[0xFF, 0xD9]); // real EOI

    let mut extractor = JpegStreamExtractor::new(1024);
    let frames = extractor.push_bytes(&jpeg)?;
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0], jpeg);

    let mut tiny = JpegStreamExtractor::new(8);
    assert!(matches!(
        tiny.push_bytes(&jpeg),
        Err(PrintError::ProtocolError(_))
    ));

    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn rtsps_piped_decoder_emits_jpeg_frames_and_kills_child_on_drop() -> Result<(), PrintError> {
    use std::os::unix::fs::PermissionsExt;

    /// Path of the mock decoder script; removes the file on drop so a failed test leaves none.
    struct TempScript(std::path::PathBuf);
    impl Drop for TempScript {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    let script_file = TempScript(std::env::temp_dir().join(format!(
        "owo-print-mock-vt-decoder-{}.sh",
        std::process::id()
    )));
    // Emit one valid JPEG (with embedded 0xFF 0xD9 inside APP1) then `exec /bin/cat` so
    // no orphan child survives SIGKILL when `ChildKillGuard` tears down the subprocess.
    let script = "#!/bin/sh\nprintf '\\377\\330\\377\\341\\000\\006\\252\\377\\331\\273\\377\\332\\000\\004\\001\\000\\022\\377\\331'\nexec /bin/cat >/dev/null\n";
    std::fs::write(&script_file.0, script)?;
    std::fs::set_permissions(&script_file.0, std::fs::Permissions::from_mode(0o755))?;

    let (acceptor, cert_sha) = generate_self_signed_acceptor()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let lan_addr =
        LanGuard::allow_loopback_for_tests().validate_socket_addr(listener.local_addr()?)?;

    let server_handle = tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(tls) = acceptor.accept(tcp).await else {
            return;
        };
        let mut reader = BufReader::new(tls);
        for _ in 0..4 {
            let Ok((req_line, headers)) = read_rtsp_request(&mut reader).await else {
                return;
            };
            let cseq = headers
                .iter()
                .find_map(|h| h.strip_prefix("CSeq:"))
                .map_or("1", str::trim)
                .to_owned();
            if req_line.starts_with("OPTIONS ") {
                let _ = reader
                    .get_mut()
                    .write_all(format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n\r\n").as_bytes())
                    .await;
            } else if req_line.starts_with("DESCRIBE ") {
                let sdp = "v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:trackID=0\r\n";
                let resp = format!(
                    "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Length: {}\r\n\r\n{sdp}",
                    sdp.len()
                );
                let _ = reader.get_mut().write_all(resp.as_bytes()).await;
            } else if req_line.starts_with("SETUP ") {
                let resp = format!(
                    "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: 77\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n"
                );
                let _ = reader.get_mut().write_all(resp.as_bytes()).await;
            } else if req_line.starts_with("PLAY ") {
                let resp = format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: 77\r\n\r\n");
                let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                let _ = reader.get_mut().flush().await;
                let pkt = build_interleaved_rtp_packet(0, true, 1, 90_000, &[0x65, 0x88]);
                let _ = reader.get_mut().write_all(&pkt).await;
                let _ = reader.get_mut().flush().await;
                let mut buf = [0u8; 8];
                let _ = reader.read(&mut buf).await;
                break;
            }
            let _ = reader.get_mut().flush().await;
        }
    });

    let creds = test_credentials()?;
    let mut cfg = BambuCameraConfig::new(
        lan_addr,
        TEST_SERIAL,
        PrinterModel::H2C,
        CameraProtocol::Rtsps322,
        Some(cert_sha),
    )?;
    cfg.decoder_mode = RtspsDecoderMode::CustomBinary(script_file.0.clone());

    let streamer = BambuCameraStreamer::new(cfg, creds)?;
    let mut stream = streamer.start_stream().await?;

    // macOS assesses a freshly written script at first exec; under load that alone outlasts 15 s.
    let frame = timeout(Duration::from_secs(300), stream.recv())
        .await
        .map_err(|_| {
            PrintError::ProtocolError("timed out waiting for piped JPEG frame".to_owned())
        })?
        .ok_or_else(|| {
            PrintError::ProtocolError("piped decoder stream closed early".to_owned())
        })??;
    assert_eq!(frame.format, CameraFrameFormat::Jpeg);
    assert!(frame.bytes.starts_with(&JPEG_SOI));
    assert!(frame.bytes.ends_with(&JPEG_EOI));
    assert_eq!(frame.bytes.len(), 19);

    drop(stream);
    timeout(Duration::from_secs(3), server_handle)
        .await
        .map_err(|_| {
            PrintError::ProtocolError("RTSPS server did not observe clean drop".to_owned())
        })?
        .map_err(|err| {
            PrintError::ProtocolError(format!("mock RTSPS server task failed: {err}"))
        })?;
    Ok(())
}

#[tokio::test]
async fn bambu_lan_backend_streams_a_camera_frame_from_the_6000_mock() -> Result<(), PrintError> {
    let (acceptor, cert_sha256_hex) = generate_self_signed_acceptor()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let lan_addr =
        LanGuard::allow_loopback_for_tests().validate_socket_addr(listener.local_addr()?)?;
    let jpeg = make_synthetic_jpeg(0x44, 48);
    let server_jpeg = jpeg.clone();
    let server_handle = tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return;
        };
        let mut auth_buf = [0u8; LEGACY_AUTH_PACKET_LEN];
        if tls.read_exact(&mut auth_buf).await.is_err() {
            return;
        }
        let hdr = make_legacy_header(server_jpeg.len() as u32);
        let _ = tls.write_all(&hdr).await;
        let _ = tls.write_all(&server_jpeg).await;
        let _ = tls.flush().await;
        let mut sink = [0u8; 16];
        while matches!(tls.read(&mut sink).await, Ok(n) if n > 0) {}
    });

    let pin = Some(cert_sha256_hex);
    let backend: Arc<dyn PrinterBackend> = Arc::new(BambuLanBackend::new(
        BambuMqttConfig::new(lan_addr, TEST_SERIAL, PrinterModel::P1S, pin.clone())?,
        BambuFtpsConfig::new(lan_addr, TEST_SERIAL, pin.clone())?,
        BambuCameraConfig::new(
            lan_addr,
            TEST_SERIAL,
            PrinterModel::P1S,
            CameraProtocol::Auto,
            pin,
        )?,
        test_credentials()?,
    )?);

    let mut stream = backend.start_camera_stream().await?;
    let frame = timeout(TEST_TIMEOUT, stream.recv())
        .await
        .map_err(|_| PrintError::ProtocolError("timed out waiting for frame".to_owned()))?
        .ok_or_else(|| PrintError::ProtocolError("camera stream closed early".to_owned()))??;
    assert_eq!(frame.format, CameraFrameFormat::Jpeg);
    assert_eq!(frame.bytes, jpeg);

    drop(stream);
    server_handle.abort();
    Ok(())
}

/// Extracts a quoted or unquoted `key=value` parameter from an `Authorization: Digest ...` header.
fn extract_digest_param<'a>(auth_header: &'a str, key: &str) -> Option<&'a str> {
    let rest = auth_header.strip_prefix("Authorization: Digest ")?;
    for part in rest.split(',') {
        let trimmed = part.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case(key) {
            let val = v.trim();
            return Some(
                val.strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(val),
            );
        }
    }
    None
}

#[tokio::test]
async fn rtsps_322_mock_tls_server_handles_live555_digest_auth_and_stale_nonce()
-> Result<(), PrintError> {
    let (acceptor, cert_sha) = generate_self_signed_acceptor()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let lan_addr =
        LanGuard::allow_loopback_for_tests().validate_socket_addr(listener.local_addr()?)?;

    let observed_requests = Arc::new(Mutex::new(Vec::<(String, Vec<String>)>::new()));
    let observed_task = Arc::clone(&observed_requests);

    let nonce_1 = "1a2b3c4d5e6f708192a3b4c5d6e7f809";
    let nonce_2 = "fedcba98765432100123456789abcdef";

    let server_handle = tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(tls) = acceptor.accept(tcp).await else {
            return;
        };
        let mut reader = BufReader::new(tls);
        let mut challenged_describe = false;
        let mut challenged_play = false;

        for _ in 0..8 {
            let Ok((req_line, headers)) = read_rtsp_request(&mut reader).await else {
                return;
            };
            let cseq = headers
                .iter()
                .find_map(|h| h.strip_prefix("CSeq:").or_else(|| h.strip_prefix("Cseq:")))
                .map_or("1", str::trim)
                .to_owned();
            let auth_hdr = headers
                .iter()
                .find(|h| h.starts_with("Authorization:"))
                .cloned()
                .unwrap_or_default();
            if let Ok(mut guard) = observed_task.lock() {
                guard.push((req_line.clone(), headers));
            }

            if req_line.starts_with("OPTIONS ") {
                let resp = format!(
                    "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN\r\n\r\n"
                );
                if reader.get_mut().write_all(resp.as_bytes()).await.is_err() {
                    return;
                }
            } else if req_line.starts_with("DESCRIBE ") {
                if !challenged_describe && !auth_hdr.starts_with("Authorization: Digest ") {
                    challenged_describe = true;
                    let resp = format!(
                        "RTSP/1.0 401 Unauthorized\r\nCSeq: {cseq}\r\nWWW-Authenticate: Digest realm=\"LIVE555 Streaming Media\", nonce=\"{nonce_1}\"\r\n\r\n"
                    );
                    if reader.get_mut().write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                } else {
                    let sdp = concat!(
                        "v=0\r\n",
                        "o=- 0 0 IN IP4 127.0.0.1\r\n",
                        "s=Bambu H2C\r\n",
                        "m=video 0 RTP/AVP 96\r\n",
                        "a=rtpmap:96 H264/90000\r\n",
                        "a=control:trackID=0\r\n"
                    );
                    let resp = format!(
                        "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
                        sdp.len()
                    );
                    if reader.get_mut().write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            } else if req_line.starts_with("SETUP ") {
                if !auth_hdr.starts_with("Authorization: Digest ") {
                    let resp = format!("RTSP/1.0 401 Unauthorized\r\nCSeq: {cseq}\r\n\r\n");
                    let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                    let _ = reader.get_mut().flush().await;
                    return;
                }
                let resp = format!(
                    "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: 998877;timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n"
                );
                if reader.get_mut().write_all(resp.as_bytes()).await.is_err() {
                    return;
                }
            } else if req_line.starts_with("PLAY ") {
                if !challenged_play {
                    challenged_play = true;
                    let resp = format!(
                        "RTSP/1.0 401 Unauthorized\r\nCSeq: {cseq}\r\nWWW-Authenticate: Digest realm=\"LIVE555 Streaming Media\", nonce=\"{nonce_2}\", qop=\"auth\", opaque=\"h2c-opaque-1\", stale=true\r\n\r\n"
                    );
                    if reader.get_mut().write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                } else {
                    let resp =
                        format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: 998877\r\n\r\n");
                    if reader.get_mut().write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = reader.get_mut().flush().await;
                    let idr_nal = [0x65u8, 0x88, 0x84, 0x21];
                    let pkt = build_interleaved_rtp_packet(0, true, 1, 90_000, &idr_nal);
                    let _ = reader.get_mut().write_all(&pkt).await;
                    let _ = reader.get_mut().flush().await;
                    break;
                }
            }
            let _ = reader.get_mut().flush().await;
        }
    });

    let creds = test_credentials()?;
    let mut config = BambuCameraConfig::new(
        lan_addr,
        TEST_SERIAL,
        PrinterModel::H2C,
        CameraProtocol::Rtsps322,
        Some(cert_sha),
    )?;
    config.decoder_mode = RtspsDecoderMode::RawAnnexB;

    let streamer = BambuCameraStreamer::new(config, creds)?;
    let mut stream = streamer.start_stream().await?;

    let frame = timeout(TEST_TIMEOUT, stream.recv())
        .await
        .map_err(|_| {
            PrintError::ProtocolError("timed out waiting for Digest RTSPS frame".to_owned())
        })?
        .ok_or_else(|| {
            PrintError::ProtocolError("Digest RTSPS stream closed early".to_owned())
        })??;
    assert_eq!(frame.format, CameraFrameFormat::H264AnnexB);
    assert_eq!(
        frame.bytes,
        vec![0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21]
    );

    {
        let reqs = observed_requests
            .lock()
            .map_err(|_| PrintError::ProtocolError("observed requests lock poisoned".to_owned()))?;
        // OPTIONS(1), DESCRIBE Basic(2), DESCRIBE Digest(3), SETUP Digest(4), PLAY stale(5), PLAY Digest qop=auth(6)
        assert_eq!(reqs.len(), 6, "unexpected request sequence: {reqs:?}");

        for (idx, (req_line, headers)) in reqs.iter().enumerate() {
            assert!(
                !req_line.contains(TEST_ACCESS_CODE),
                "RTSP request line leaked access code: {req_line}"
            );
            let expected_cseq = format!("CSeq: {}", idx + 1);
            assert!(
                headers.iter().any(|h| h == &expected_cseq),
                "expected {expected_cseq} in {headers:?}"
            );
        }

        let expected_stream_uri = format!("rtsps://{lan_addr}/streaming/live/1");
        let expected_control_uri = format!("rtsps://{lan_addr}/streaming/live/1/trackID=0");

        let describe_auth = reqs[2]
            .1
            .iter()
            .find(|h| h.starts_with("Authorization: Digest "))
            .ok_or_else(|| {
                PrintError::ProtocolError("missing Digest header on DESCRIBE retry".to_owned())
            })?;
        assert_eq!(
            extract_digest_param(describe_auth, "username"),
            Some("bblp")
        );
        assert_eq!(
            extract_digest_param(describe_auth, "realm"),
            Some("LIVE555 Streaming Media")
        );
        assert_eq!(extract_digest_param(describe_auth, "nonce"), Some(nonce_1));
        assert_eq!(
            extract_digest_param(describe_auth, "uri"),
            Some(expected_stream_uri.as_str())
        );
        let describe_resp = extract_digest_param(describe_auth, "response").ok_or_else(|| {
            PrintError::ProtocolError("missing Digest response on DESCRIBE".to_owned())
        })?;
        assert_eq!(describe_resp.len(), 32);
        assert!(
            describe_resp
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        );

        let setup_auth = reqs[3]
            .1
            .iter()
            .find(|h| h.starts_with("Authorization: Digest "))
            .ok_or_else(|| {
                PrintError::ProtocolError("missing Digest header on SETUP".to_owned())
            })?;
        assert_eq!(extract_digest_param(setup_auth, "nonce"), Some(nonce_1));
        assert_eq!(
            extract_digest_param(setup_auth, "uri"),
            Some(expected_control_uri.as_str())
        );
        let setup_resp = extract_digest_param(setup_auth, "response").ok_or_else(|| {
            PrintError::ProtocolError("missing Digest response on SETUP".to_owned())
        })?;
        assert_ne!(
            describe_resp, setup_resp,
            "SETUP Digest response must differ from DESCRIBE response"
        );

        let play_retry_auth = reqs[5]
            .1
            .iter()
            .find(|h| h.starts_with("Authorization: Digest "))
            .ok_or_else(|| {
                PrintError::ProtocolError("missing Digest header on PLAY retry".to_owned())
            })?;
        assert_eq!(
            extract_digest_param(play_retry_auth, "nonce"),
            Some(nonce_2)
        );
        assert_eq!(extract_digest_param(play_retry_auth, "qop"), Some("auth"));
        assert_eq!(
            extract_digest_param(play_retry_auth, "nc"),
            Some("00000001")
        );
        assert_eq!(
            extract_digest_param(play_retry_auth, "opaque"),
            Some("h2c-opaque-1")
        );
        let cnonce = extract_digest_param(play_retry_auth, "cnonce")
            .ok_or_else(|| PrintError::ProtocolError("missing cnonce on PLAY retry".to_owned()))?;
        assert!(!cnonce.is_empty());
    }

    drop(stream);
    server_handle.abort();
    Ok(())
}

#[tokio::test]
async fn rtsps_322_digest_auth_fails_closed_on_rejected_retry_and_malformed_challenge()
-> Result<(), PrintError> {
    let creds = test_credentials()?;

    // Case 1: Server rejects both Basic and Digest retry with 401 -> must fail closed after 1 retry.
    let (acceptor_1, cert_sha_1) = generate_self_signed_acceptor()?;
    let listener_1 = TcpListener::bind("127.0.0.1:0").await?;
    let lan_addr_1 =
        LanGuard::allow_loopback_for_tests().validate_socket_addr(listener_1.local_addr()?)?;
    let req_count = Arc::new(Mutex::new(0usize));
    let req_count_task = Arc::clone(&req_count);
    let server_1 = tokio::spawn(async move {
        let Ok((tcp, _)) = listener_1.accept().await else {
            return;
        };
        let Ok(tls) = acceptor_1.accept(tcp).await else {
            return;
        };
        let mut reader = BufReader::new(tls);
        for _ in 0..5 {
            let Ok((req_line, headers)) = read_rtsp_request(&mut reader).await else {
                return;
            };
            if let Ok(mut g) = req_count_task.lock() {
                *g += 1;
            }
            let cseq = headers
                .iter()
                .find_map(|h| h.strip_prefix("CSeq:"))
                .map_or("1", str::trim)
                .to_owned();
            if req_line.starts_with("OPTIONS ") {
                let _ = reader
                    .get_mut()
                    .write_all(format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n\r\n").as_bytes())
                    .await;
            } else {
                let _ = reader
                    .get_mut()
                    .write_all(
                        format!(
                            "RTSP/1.0 401 Unauthorized\r\nCSeq: {cseq}\r\nWWW-Authenticate: Digest realm=\"LIVE555 Streaming Media\", nonce=\"secret-nonce-val\"\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await;
            }
            let _ = reader.get_mut().flush().await;
        }
    });

    let cfg_1 = BambuCameraConfig::new(
        lan_addr_1,
        TEST_SERIAL,
        PrinterModel::H2C,
        CameraProtocol::Rtsps322,
        Some(cert_sha_1),
    )?;
    let streamer_1 = BambuCameraStreamer::new(cfg_1, Arc::clone(&creds))?;
    let err_1 = match streamer_1.start_stream().await {
        Ok(_) => {
            return Err(PrintError::ProtocolError(
                "expected error when Digest retry is rejected".to_owned(),
            ));
        }
        Err(err) => err,
    };
    assert!(matches!(err_1, PrintError::ProtocolError(_)));
    assert!(!format!("{err_1}").contains(TEST_ACCESS_CODE));
    assert!(!format!("{err_1:?}").contains(TEST_ACCESS_CODE));
    assert!(!format!("{err_1}").contains("secret-nonce-val"));
    // OPTIONS + DESCRIBE (Basic) + DESCRIBE (Digest retry) = 3 requests total.
    let count = *req_count
        .lock()
        .map_err(|_| PrintError::ProtocolError("req_count lock poisoned".to_owned()))?;
    assert_eq!(count, 3, "client must retry Digest at most once");
    server_1.abort();

    // Case 2: Server sends unsupported algorithm=SHA-512 -> must fail closed without retrying.
    let (acceptor_2, cert_sha_2) = generate_self_signed_acceptor()?;
    let listener_2 = TcpListener::bind("127.0.0.1:0").await?;
    let lan_addr_2 =
        LanGuard::allow_loopback_for_tests().validate_socket_addr(listener_2.local_addr()?)?;
    let server_2 = tokio::spawn(async move {
        let Ok((tcp, _)) = listener_2.accept().await else {
            return;
        };
        let Ok(tls) = acceptor_2.accept(tcp).await else {
            return;
        };
        let mut reader = BufReader::new(tls);
        let _ = read_rtsp_request(&mut reader).await;
        let _ = reader
            .get_mut()
            .write_all(
                b"RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nWWW-Authenticate: Digest realm=\"LIVE555\", nonce=\"abc\", algorithm=SHA-512\r\n\r\n",
            )
            .await;
        let _ = reader.get_mut().flush().await;
    });

    let cfg_2 = BambuCameraConfig::new(
        lan_addr_2,
        TEST_SERIAL,
        PrinterModel::H2C,
        CameraProtocol::Rtsps322,
        Some(cert_sha_2),
    )?;
    let streamer_2 = BambuCameraStreamer::new(cfg_2, creds)?;
    let err_2 = match streamer_2.start_stream().await {
        Ok(_) => {
            return Err(PrintError::ProtocolError(
                "expected error on unsupported Digest algorithm".to_owned(),
            ));
        }
        Err(err) => err,
    };
    assert!(matches!(err_2, PrintError::ProtocolError(_)));
    assert!(!format!("{err_2}").contains(TEST_ACCESS_CODE));
    server_2.abort();

    Ok(())
}
