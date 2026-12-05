// SPDX-License-Identifier: Apache-2.0

//! Deterministic offline integration tests for Bambu Lab Implicit FTPS (`:990`) `.3mf` upload,
//! mandatory `vsftpd` TLS session reuse (`HandshakeKind::Resumed`), PASV LAN firewall checks,
//! and pre-flight `.3mf` / filename injection guards.

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use owo_print_bambu::{
    BAMBU_FTPS_USERNAME, BambuCameraConfig, BambuFtpsConfig, BambuFtpsUploader, BambuLanBackend,
    BambuMqttConfig, FTPS_MAX_LIST_BYTES, MAX_REMOTE_SEGMENT_LEN, PinnedLanCertVerifier,
    build_lan_tls_config, lan_crypto_provider, parse_pasv_response, resolve_upload_paths,
    sanitize_remote_filename, sha256_hex, validate_3mf_bytes, validate_3mf_file,
};
use owo_print_core::{
    AccessCode, CameraProtocol, CredentialStore, InMemoryCredentialStore, LanGuard, LanSocketAddr,
    PrintError, PrinterBackend, PrinterModel, UploadTarget,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::ServerSessionMemoryCache;
use rustls::{HandshakeKind, ServerConfig, SupportedProtocolVersion};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const TEST_SERIAL: &str = "01P00A123456789";
const TEST_ACCESS_CODE: &str = "87654321";
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempTestFile {
    path: PathBuf,
}

impl TempTestFile {
    fn write(name_hint: &str, bytes: &[u8]) -> Result<Self, PrintError> {
        let nonce = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "owo-print-ftps-test-{}-{nonce}-{name_hint}",
            std::process::id()
        ));
        std::fs::write(&path, bytes)?;
        Ok(Self { path })
    }
}

impl Drop for TempTestFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Builds a valid uncompressed (STORE) ZIP archive containing the given `(name, content)` entries.
fn build_synthetic_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central_dir = Vec::new();

    for (name, content) in entries {
        let name_bytes = name.as_bytes();
        let local_offset = out.len() as u32;
        let size = content.len() as u32;
        let name_len = name_bytes.len() as u16;

        // Local file header (PK\x03\x04)
        out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method = STORE
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc32 (unused by structural header check)
        out.extend_from_slice(&size.to_le_bytes()); // compressed size
        out.extend_from_slice(&size.to_le_bytes()); // uncompressed size
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(content);

        // Central directory file header (PK\x01\x02)
        central_dir.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // flags
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // method = STORE
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod date
        central_dir.extend_from_slice(&0u32.to_le_bytes()); // crc32
        central_dir.extend_from_slice(&size.to_le_bytes()); // compressed size
        central_dir.extend_from_slice(&size.to_le_bytes()); // uncompressed size
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central_dir.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central_dir.len() as u32;
    let entry_count = entries.len() as u16;
    out.extend_from_slice(&central_dir);

    // End of central directory record (PK\x05\x06)
    out.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    out
}

#[derive(Clone)]
enum MockPasvBehavior {
    Normal,
    SpoofedIp(Ipv4Addr, u16),
}

#[derive(Default)]
struct MockFtpsState {
    commands: Vec<String>,
    uploaded_path: Option<String>,
    uploaded_bytes: Vec<u8>,
    resumed_data_handshakes: usize,
    rejected_non_resumed: usize,
    /// Bytes served on the data channel for `NLST`.
    listing: Vec<u8>,
}

struct MockFtpsServer {
    addr: LanSocketAddr,
    cert_sha256_hex: String,
    state: Arc<Mutex<MockFtpsState>>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockFtpsServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockFtpsServer {
    async fn start(
        protocol_versions: Option<&'static [&'static SupportedProtocolVersion]>,
        pasv_behavior: MockPasvBehavior,
        reject_pass: bool,
    ) -> Result<Self, PrintError> {
        let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()])
            .map_err(|err| PrintError::ProtocolError(format!("rcgen failed: {err}")))?;
        let cert_der: CertificateDer<'static> = certified.cert.der().clone();
        let cert_sha256_hex = sha256_hex(cert_der.as_ref());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));

        let provider = lan_crypto_provider();
        let builder = ServerConfig::builder_with_provider(provider);
        let builder = match protocol_versions {
            Some(versions) => builder.with_protocol_versions(versions),
            None => builder.with_safe_default_protocol_versions(),
        }
        .map_err(|err| PrintError::ProtocolError(format!("tls server versions: {err}")))?;

        let mut server_config = builder
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .map_err(|err| PrintError::ProtocolError(format!("tls server cert: {err}")))?;

        // Enable both session-ID cache (TLS 1.2) and session tickets (TLS 1.2 & TLS 1.3)
        // mirroring embedded vsftpd's SSL session cache.
        server_config.session_storage = ServerSessionMemoryCache::new(32);
        #[allow(deprecated)]
        let ticketer = rustls::crypto::ring::Ticketer::new()
            .map_err(|err| PrintError::ProtocolError(format!("ticketer init: {err}")))?;
        server_config.ticketer = ticketer;

        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let local_addr = listener.local_addr()?;
        let lan_addr = LanGuard::allow_loopback_for_tests().validate_socket_addr(local_addr)?;
        let state = Arc::new(Mutex::new(MockFtpsState::default()));
        let state_task = Arc::clone(&state);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor_conn = acceptor.clone();
                let state_conn = Arc::clone(&state_task);
                let pasv_mode = pasv_behavior.clone();

                tokio::spawn(async move {
                    let Ok(tls_stream) = acceptor_conn.accept(tcp).await else {
                        return;
                    };
                    let mut reader = BufReader::new(tls_stream);
                    if reader
                        .get_mut()
                        .write_all(b"220-Bambu Mock FTPS Ready\r\n220 Welcome\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let _ = reader.get_mut().flush().await;

                    let mut data_listener: Option<TcpListener> = None;
                    let mut line = String::new();

                    loop {
                        line.clear();
                        let Ok(n) = reader.read_line(&mut line).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
                        if let Ok(mut guard) = state_conn.lock() {
                            guard.commands.push(trimmed.clone());
                        }

                        if let Some(user) = trimmed.strip_prefix("USER ") {
                            let reply = if user == BAMBU_FTPS_USERNAME {
                                b"331 Please specify the password.\r\n".as_slice()
                            } else {
                                b"530 Unknown user.\r\n".as_slice()
                            };
                            if reader.get_mut().write_all(reply).await.is_err() {
                                break;
                            }
                        } else if let Some(pass) = trimmed.strip_prefix("PASS ") {
                            let reply_owned;
                            let reply = if !reject_pass && pass == TEST_ACCESS_CODE {
                                b"230 Login successful.\r\n".as_slice()
                            } else {
                                // Intentionally echo the received password to verify client redacts PASS errors.
                                reply_owned = format!("530 Login incorrect for {pass}.\r\n");
                                reply_owned.as_bytes()
                            };
                            if reader.get_mut().write_all(reply).await.is_err() {
                                break;
                            }
                        } else if trimmed == "PBSZ 0" {
                            if reader
                                .get_mut()
                                .write_all(b"200 PBSZ set to 0.\r\n")
                                .await
                                .is_err()
                            {
                                break;
                            }
                        } else if trimmed == "PROT P" {
                            if reader
                                .get_mut()
                                .write_all(b"200 PROT now Private.\r\n")
                                .await
                                .is_err()
                            {
                                break;
                            }
                        } else if trimmed == "TYPE I" {
                            if reader
                                .get_mut()
                                .write_all(b"200 Switching to Binary mode.\r\n")
                                .await
                                .is_err()
                            {
                                break;
                            }
                        } else if trimmed == "PASV" {
                            match &pasv_mode {
                                MockPasvBehavior::Normal => {
                                    let Ok(dl) = TcpListener::bind("127.0.0.1:0").await else {
                                        break;
                                    };
                                    let Ok(dl_addr) = dl.local_addr() else {
                                        break;
                                    };
                                    let p1 = dl_addr.port() >> 8;
                                    let p2 = dl_addr.port() & 0xFF;
                                    data_listener = Some(dl);
                                    let reply = format!(
                                        "227 Entering Passive Mode (127,0,0,1,{p1},{p2}).\r\n"
                                    );
                                    if reader.get_mut().write_all(reply.as_bytes()).await.is_err() {
                                        break;
                                    }
                                }
                                MockPasvBehavior::SpoofedIp(ip, port) => {
                                    let [a, b, c, d] = ip.octets();
                                    let p1 = port >> 8;
                                    let p2 = port & 0xFF;
                                    let reply = format!(
                                        "227 Entering Passive Mode ({a},{b},{c},{d},{p1},{p2}).\r\n"
                                    );
                                    if reader.get_mut().write_all(reply.as_bytes()).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        } else if let Some(remote_path) = trimmed.strip_prefix("STOR ") {
                            let Some(dl) = data_listener.take() else {
                                let _ =
                                    reader.get_mut().write_all(b"425 Use PASV first.\r\n").await;
                                continue;
                            };
                            if reader
                                .get_mut()
                                .write_all(b"150 Ok to send data.\r\n")
                                .await
                                .is_err()
                            {
                                break;
                            }
                            let _ = reader.get_mut().flush().await;

                            let Ok((data_tcp, _)) = dl.accept().await else {
                                break;
                            };
                            let Ok(mut data_tls) = acceptor_conn.accept(data_tcp).await else {
                                let _ = reader
                                    .get_mut()
                                    .write_all(b"522 SSL connection failed: handshake error\r\n")
                                    .await;
                                continue;
                            };

                            // Strictly enforce vsftpd `require_ssl_reuse=YES`!
                            let resumed = data_tls.get_ref().1.handshake_kind()
                                == Some(HandshakeKind::Resumed);
                            if !resumed {
                                if let Ok(mut guard) = state_conn.lock() {
                                    guard.rejected_non_resumed += 1;
                                }
                                drop(data_tls);
                                let _ = reader
                                    .get_mut()
                                    .write_all(
                                        b"522 SSL connection failed: session reuse required\r\n",
                                    )
                                    .await;
                                let _ = reader.get_mut().flush().await;
                                continue;
                            }

                            if let Ok(mut guard) = state_conn.lock() {
                                guard.resumed_data_handshakes += 1;
                            }

                            let mut received = Vec::new();
                            if data_tls.read_to_end(&mut received).await.is_err() {
                                let _ = reader
                                    .get_mut()
                                    .write_all(b"426 Failure reading network stream.\r\n")
                                    .await;
                                continue;
                            }
                            if let Ok(mut guard) = state_conn.lock() {
                                guard.uploaded_path = Some(remote_path.to_owned());
                                guard.uploaded_bytes = received;
                            }
                            if reader
                                .get_mut()
                                .write_all(b"226 Transfer complete.\r\n")
                                .await
                                .is_err()
                            {
                                break;
                            }
                        } else if trimmed == "NLST" {
                            let Some(dl) = data_listener.take() else {
                                let _ =
                                    reader.get_mut().write_all(b"425 Use PASV first.\r\n").await;
                                continue;
                            };
                            if reader
                                .get_mut()
                                .write_all(b"150 Here comes the directory listing.\r\n")
                                .await
                                .is_err()
                            {
                                break;
                            }
                            let _ = reader.get_mut().flush().await;
                            let Ok((data_tcp, _)) = dl.accept().await else {
                                break;
                            };
                            let Ok(mut data_tls) = acceptor_conn.accept(data_tcp).await else {
                                continue;
                            };
                            if data_tls.get_ref().1.handshake_kind() != Some(HandshakeKind::Resumed)
                            {
                                if let Ok(mut guard) = state_conn.lock() {
                                    guard.rejected_non_resumed += 1;
                                }
                                continue;
                            }
                            let listing = match state_conn.lock() {
                                Ok(mut guard) => {
                                    guard.resumed_data_handshakes += 1;
                                    guard.listing.clone()
                                }
                                Err(_) => break,
                            };
                            let _ = data_tls.write_all(&listing).await;
                            let _ = data_tls.shutdown().await;
                            drop(data_tls);
                            if reader
                                .get_mut()
                                .write_all(b"226 Directory send OK.\r\n")
                                .await
                                .is_err()
                            {
                                break;
                            }
                        } else if trimmed == "QUIT" {
                            let _ = reader.get_mut().write_all(b"221 Goodbye.\r\n").await;
                            let _ = reader.get_mut().flush().await;
                            break;
                        } else {
                            let _ = reader
                                .get_mut()
                                .write_all(b"502 Command not implemented.\r\n")
                                .await;
                        }
                        let _ = reader.get_mut().flush().await;
                    }
                });
            }
        });

        Ok(Self {
            addr: lan_addr,
            cert_sha256_hex,
            state,
            handle,
        })
    }
}

fn test_credentials() -> Result<Arc<dyn CredentialStore>, PrintError> {
    let store = Arc::new(InMemoryCredentialStore::new());
    store.set_access_code(TEST_SERIAL, &AccessCode::parse(TEST_ACCESS_CODE)?)?;
    Ok(store)
}

#[tokio::test]
async fn implicit_ftps_upload_enforces_tls_session_reuse_and_returns_cache_url()
-> Result<(), PrintError> {
    let server = MockFtpsServer::start(None, MockPasvBehavior::Normal, false).await?;
    let creds = test_credentials()?;
    let config = BambuFtpsConfig::new(
        server.addr,
        TEST_SERIAL,
        Some(server.cert_sha256_hex.clone()),
    )?;
    let uploader = BambuFtpsUploader::new(config, creds)?;

    // Build > 128 KiB synthetic .gcode.3mf so chunked upload fires multiple progress updates.
    let gcode_body = vec![b'G'; 150 * 1024];
    let zip_bytes = build_synthetic_zip(&[
        ("3D/3dmodel.model", b"<model/>"),
        ("Metadata/plate_1.gcode", &gcode_body),
    ]);
    let expected_sha = sha256_hex(&zip_bytes);
    let temp_file = TempTestFile::write("benchy.gcode.3mf", &zip_bytes)?;

    let progress_events = Arc::new(Mutex::new(Vec::<(u64, u64)>::new()));
    let progress_clone = Arc::clone(&progress_events);

    let uploaded = timeout(
        TEST_TIMEOUT,
        uploader.upload_3mf(
            &temp_file.path,
            UploadTarget {
                remote_filename: "benchy.gcode.3mf".to_owned(),
                remote_dir: Some("cache".to_owned()),
            },
            Box::new(move |sent, total| {
                if let Ok(mut guard) = progress_clone.lock() {
                    guard.push((sent, total));
                }
            }),
        ),
    )
    .await
    .map_err(|_| PrintError::ProtocolError("FTPS upload timed out".to_owned()))??;

    assert_eq!(uploaded.remote_path, "/cache/benchy.gcode.3mf");
    assert_eq!(uploaded.project_url, "ftp:///cache/benchy.gcode.3mf");
    assert_eq!(uploaded.bytes_written, zip_bytes.len() as u64);
    assert_eq!(uploaded.sha256_hex, expected_sha);
    assert_eq!(
        uploader.captured_tls_fingerprint().as_deref(),
        Some(server.cert_sha256_hex.as_str())
    );

    let events = progress_events
        .lock()
        .map_err(|_| PrintError::ProtocolError("progress lock poisoned".to_owned()))?
        .clone();
    assert!(events.len() >= 2, "expected multi-chunk progress callbacks");
    let mut prev_sent = 0u64;
    for &(sent, total) in &events {
        assert_eq!(total, zip_bytes.len() as u64);
        assert!(sent >= prev_sent && sent <= total);
        prev_sent = sent;
    }
    assert_eq!(
        events.last().copied(),
        Some((zip_bytes.len() as u64, zip_bytes.len() as u64))
    );

    let state = server
        .state
        .lock()
        .map_err(|_| PrintError::ProtocolError("mock state lock poisoned".to_owned()))?;
    assert_eq!(state.resumed_data_handshakes, 1);
    assert_eq!(state.rejected_non_resumed, 0);
    assert_eq!(
        state.uploaded_path.as_deref(),
        Some("/cache/benchy.gcode.3mf")
    );
    assert_eq!(state.uploaded_bytes, zip_bytes);
    assert!(state.commands.iter().any(|c| c == "USER bblp"));
    assert!(state.commands.iter().any(|c| c == "PBSZ 0"));
    assert!(state.commands.iter().any(|c| c == "PROT P"));
    assert!(state.commands.iter().any(|c| c == "TYPE I"));
    assert!(state.commands.iter().any(|c| c == "PASV"));
    assert!(
        state
            .commands
            .iter()
            .any(|c| c == "STOR /cache/benchy.gcode.3mf")
    );

    Ok(())
}

#[tokio::test]
async fn implicit_ftps_tls12_only_server_resumes_session_and_uploads_to_root()
-> Result<(), PrintError> {
    // Bambu embedded vsftpd frequently negotiates TLS 1.2; verify TLS 1.2 resumption explicitly.
    static TLS12_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];
    let server = MockFtpsServer::start(Some(TLS12_ONLY), MockPasvBehavior::Normal, false).await?;
    let creds = test_credentials()?;
    let config = BambuFtpsConfig::new(server.addr, TEST_SERIAL, None)?;
    let uploader = BambuFtpsUploader::new(config, creds)?;

    let zip_bytes = build_synthetic_zip(&[("Metadata/plate_1.gcode", b"G28\nM104 S210\n")]);
    let temp_file = TempTestFile::write("root.gcode.3mf", &zip_bytes)?;
    let progress_calls = Arc::new(AtomicUsize::new(0));
    let progress_calls_cb = Arc::clone(&progress_calls);

    let uploaded = timeout(
        TEST_TIMEOUT,
        uploader.upload_3mf(
            &temp_file.path,
            UploadTarget {
                remote_filename: "root.gcode.3mf".to_owned(),
                remote_dir: None,
            },
            Box::new(move |_sent, _total| {
                progress_calls_cb.fetch_add(1, Ordering::Relaxed);
            }),
        ),
    )
    .await
    .map_err(|_| PrintError::ProtocolError("TLS 1.2 FTPS upload timed out".to_owned()))??;

    assert_eq!(uploaded.remote_path, "/root.gcode.3mf");
    assert_eq!(uploaded.project_url, "ftp:///root.gcode.3mf");
    assert_eq!(uploaded.bytes_written, zip_bytes.len() as u64);
    assert!(progress_calls.load(Ordering::Relaxed) >= 1);
    assert_eq!(
        uploader.captured_tls_fingerprint().as_deref(),
        Some(server.cert_sha256_hex.as_str())
    );

    let state = server
        .state
        .lock()
        .map_err(|_| PrintError::ProtocolError("mock state lock poisoned".to_owned()))?;
    assert_eq!(state.resumed_data_handshakes, 1);
    assert_eq!(state.rejected_non_resumed, 0);
    assert_eq!(state.uploaded_bytes, zip_bytes);

    Ok(())
}

#[tokio::test]
async fn mock_ftps_server_rejects_non_resumed_data_handshake_with_522() -> Result<(), PrintError> {
    // Proves the mock server enforces HandshakeKind::Resumed strictly rather than passing vacuously.
    let server = MockFtpsServer::start(None, MockPasvBehavior::Normal, false).await?;

    let verifier1 = Arc::new(PinnedLanCertVerifier::with_pin_hex(
        &server.cert_sha256_hex,
    )?);
    let cfg1 = build_lan_tls_config(verifier1)?;
    let verifier2 = Arc::new(PinnedLanCertVerifier::with_pin_hex(
        &server.cert_sha256_hex,
    )?);
    let cfg2 = build_lan_tls_config(verifier2)?;
    let server_name = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());

    let ctrl_tcp = TcpStream::connect(server.addr.to_socket_addr()).await?;
    let ctrl_tls = TlsConnector::from(cfg1)
        .connect(server_name.clone(), ctrl_tcp)
        .await
        .map_err(|err| PrintError::ProtocolError(format!("control tls: {err}")))?;
    let mut ctrl = BufReader::new(ctrl_tls);

    let mut line = String::new();
    ctrl.read_line(&mut line).await?;
    line.clear();
    ctrl.read_line(&mut line).await?;

    for cmd in [
        "USER bblp\r\n",
        "PASS 87654321\r\n",
        "PBSZ 0\r\n",
        "PROT P\r\n",
        "TYPE I\r\n",
        "PASV\r\n",
    ] {
        ctrl.get_mut().write_all(cmd.as_bytes()).await?;
        ctrl.get_mut().flush().await?;
        line.clear();
        ctrl.read_line(&mut line).await?;
    }

    let data_addr = parse_pasv_response(&line, server.addr)?;
    let data_tcp = TcpStream::connect(data_addr.to_socket_addr()).await?;
    ctrl.get_mut()
        .write_all(b"STOR /cache/no-resume.gcode.3mf\r\n")
        .await?;
    ctrl.get_mut().flush().await?;
    line.clear();
    ctrl.read_line(&mut line).await?;
    assert!(line.starts_with("150 "));

    // Connect data socket using a SEPARATE ClientConfig (no shared session cache!).
    let mut data_tls = TlsConnector::from(cfg2)
        .connect(server_name, data_tcp)
        .await
        .map_err(|err| PrintError::ProtocolError(format!("data tls: {err}")))?;
    let _ = data_tls.write_all(b"payload").await;
    drop(data_tls);

    line.clear();
    ctrl.read_line(&mut line).await?;
    assert!(
        line.starts_with("522 "),
        "expected 522 session reuse rejection, got: {line}"
    );

    let state = server
        .state
        .lock()
        .map_err(|_| PrintError::ProtocolError("mock state lock poisoned".to_owned()))?;
    assert_eq!(state.rejected_non_resumed, 1);
    assert_eq!(state.resumed_data_handshakes, 0);

    Ok(())
}

#[tokio::test]
async fn malicious_pasv_public_ip_is_rejected_by_lan_firewall_guard() -> Result<(), PrintError> {
    let server = MockFtpsServer::start(
        None,
        MockPasvBehavior::SpoofedIp(Ipv4Addr::new(8, 8, 8, 8), 2580),
        false,
    )
    .await?;
    let creds = test_credentials()?;
    let config = BambuFtpsConfig::new(
        server.addr,
        TEST_SERIAL,
        Some(server.cert_sha256_hex.clone()),
    )?;
    let uploader = BambuFtpsUploader::new(config, creds)?;

    let zip_bytes = build_synthetic_zip(&[("Metadata/plate_1.gcode", b"G28\n")]);
    let temp_file = TempTestFile::write("pasv-guard.gcode.3mf", &zip_bytes)?;

    let err = uploader
        .upload_3mf(
            &temp_file.path,
            UploadTarget {
                remote_filename: "pasv-guard.gcode.3mf".to_owned(),
                remote_dir: Some("cache".to_owned()),
            },
            Box::new(|_, _| {}),
        )
        .await;

    assert!(
        matches!(err, Err(PrintError::NonLanAddressRejected(_))),
        "expected NonLanAddressRejected for spoofed 8.8.8.8 PASV, got: {err:?}"
    );

    let lan_ctrl = LanGuard::strict().parse_socket_addr("192.168.1.50:990")?;
    assert!(matches!(
        parse_pasv_response("227 Entering Passive Mode (8,8,8,8,10,20).", lan_ctrl),
        Err(PrintError::NonLanAddressRejected(_))
    ));
    assert!(matches!(
        parse_pasv_response("227 Entering Passive Mode (192,168,1,99,10,20).", lan_ctrl),
        Err(PrintError::NonLanAddressRejected(_))
    ));
    assert!(matches!(
        parse_pasv_response("227 Entering Passive Mode (192,168,1,50,0,0).", lan_ctrl),
        Err(PrintError::InvalidLanAddress(_))
    ));
    let ok_pasv =
        parse_pasv_response("227 Entering Passive Mode (192,168,1,50,195,80).", lan_ctrl)?;
    assert_eq!(ok_pasv.ip(), lan_ctrl.ip());
    assert_eq!(ok_pasv.port(), (195u16 << 8) | 80);

    Ok(())
}

#[tokio::test]
async fn threemf_validation_and_injection_guard_reject_before_network_connect()
-> Result<(), PrintError> {
    // Bind & immediately drop a listener so any network attempt would fail with IO error.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let dead_addr =
        LanGuard::allow_loopback_for_tests().validate_socket_addr(listener.local_addr()?)?;
    drop(listener);

    let creds = test_credentials()?;
    let config = BambuFtpsConfig::new(dead_addr, TEST_SERIAL, None)?;
    let uploader = BambuFtpsUploader::new(config, creds)?;

    let non_zip = TempTestFile::write("bad.3mf", b"not a zip archive at all")?;
    let err = uploader
        .upload_3mf(
            &non_zip.path,
            UploadTarget {
                remote_filename: "bad.gcode.3mf".to_owned(),
                remote_dir: Some("cache".to_owned()),
            },
            Box::new(|_, _| {}),
        )
        .await;
    assert!(matches!(err, Err(PrintError::ProtocolError(_))));

    let missing_plate_bytes = build_synthetic_zip(&[("3D/3dmodel.model", b"<model/>")]);
    let missing_plate = TempTestFile::write("noplate.3mf", &missing_plate_bytes)?;
    let err = uploader
        .upload_3mf(
            &missing_plate.path,
            UploadTarget {
                remote_filename: "noplate.gcode.3mf".to_owned(),
                remote_dir: Some("cache".to_owned()),
            },
            Box::new(|_, _| {}),
        )
        .await;
    assert!(matches!(err, Err(PrintError::ProtocolError(_))));

    let plate2_bytes = build_synthetic_zip(&[("Metadata/plate_2.gcode", b"G28\n")]);
    assert!(validate_3mf_bytes(&plate2_bytes, 2).is_ok());
    assert!(matches!(
        validate_3mf_bytes(&plate2_bytes, 1),
        Err(PrintError::ProtocolError(_))
    ));
    assert!(matches!(
        validate_3mf_bytes(&plate2_bytes, 0),
        Err(PrintError::ProtocolError(_))
    ));

    let valid_zip = build_synthetic_zip(&[("Metadata/plate_1.gcode", b"G28\n")]);
    let valid_file = TempTestFile::write("valid.gcode.3mf", &valid_zip)?;
    for bad_name in [
        "",
        " ",
        " leading.3mf",
        "trailing.3mf ",
        "foo\r\nDELE secret.3mf",
        "foo\nbar.3mf",
        "foo\rbar.3mf",
        "foo\0bar.3mf",
        "../escape.3mf",
        "sub/file.3mf",
        "sub\\file.3mf",
        "..",
        ".",
    ] {
        assert!(
            matches!(
                sanitize_remote_filename(bad_name),
                Err(PrintError::ProtocolError(_))
            ),
            "expected rejection for filename: {bad_name:?}"
        );
        let res = uploader
            .upload_3mf(
                &valid_file.path,
                UploadTarget {
                    remote_filename: bad_name.to_owned(),
                    remote_dir: Some("cache".to_owned()),
                },
                Box::new(|_, _| {}),
            )
            .await;
        assert!(
            matches!(res, Err(PrintError::ProtocolError(_))),
            "expected pre-network ProtocolError for {bad_name:?}, got {res:?}"
        );
    }

    for bad_dir in [
        "",
        "..",
        "../etc",
        "cache\r\nQUIT",
        "cache\\sub",
        "a//b",
        "cache\0x",
    ] {
        let target = UploadTarget {
            remote_filename: "ok.gcode.3mf".to_owned(),
            remote_dir: Some(bad_dir.to_owned()),
        };
        assert!(
            matches!(
                resolve_upload_paths(&target),
                Err(PrintError::ProtocolError(_))
            ),
            "expected rejection for remote_dir: {bad_dir:?}"
        );
    }

    let cache_resolved = resolve_upload_paths(&UploadTarget {
        remote_filename: "part.gcode.3mf".to_owned(),
        remote_dir: Some("cache".to_owned()),
    })?;
    assert_eq!(cache_resolved.remote_path, "/cache/part.gcode.3mf");
    assert_eq!(cache_resolved.project_url, "ftp:///cache/part.gcode.3mf");

    let root_resolved = resolve_upload_paths(&UploadTarget {
        remote_filename: "part.gcode.3mf".to_owned(),
        remote_dir: None,
    })?;
    assert_eq!(root_resolved.remote_path, "/part.gcode.3mf");
    assert_eq!(root_resolved.project_url, "ftp:///part.gcode.3mf");
    assert_eq!(
        root_resolved.sd_card_file_url(),
        "file:///mnt/sdcard/part.gcode.3mf"
    );

    Ok(())
}

#[tokio::test]
async fn ftps_tls_pin_mismatch_and_credential_redaction() -> Result<(), PrintError> {
    let server = MockFtpsServer::start(None, MockPasvBehavior::Normal, true).await?;
    let creds = test_credentials()?;
    let zip_bytes = build_synthetic_zip(&[("Metadata/plate_1.gcode", b"G28\n")]);
    let temp_file = TempTestFile::write("pin.gcode.3mf", &zip_bytes)?;

    let wrong_pin = "0".repeat(64);
    let bad_pin_cfg = BambuFtpsConfig::new(server.addr, TEST_SERIAL, Some(wrong_pin.clone()))?;
    let bad_pin_uploader = BambuFtpsUploader::new(bad_pin_cfg, Arc::clone(&creds))?;
    let debug_str = format!("{bad_pin_uploader:?}");
    assert!(!debug_str.contains(TEST_ACCESS_CODE));

    let err = bad_pin_uploader
        .upload_3mf(
            &temp_file.path,
            UploadTarget {
                remote_filename: "pin.gcode.3mf".to_owned(),
                remote_dir: Some("cache".to_owned()),
            },
            Box::new(|_, _| {}),
        )
        .await;
    let Err(PrintError::TlsPinMismatch { expected, actual }) = err else {
        return Err(PrintError::ProtocolError(format!(
            "expected TlsPinMismatch, got {err:?}"
        )));
    };
    assert_eq!(expected, wrong_pin);
    assert_eq!(actual, server.cert_sha256_hex);

    let good_pin_cfg = BambuFtpsConfig::new(
        server.addr,
        TEST_SERIAL,
        Some(server.cert_sha256_hex.clone()),
    )?;
    let auth_uploader = BambuFtpsUploader::new(good_pin_cfg, creds)?;
    let auth_err = auth_uploader
        .upload_3mf(
            &temp_file.path,
            UploadTarget {
                remote_filename: "pin.gcode.3mf".to_owned(),
                remote_dir: Some("cache".to_owned()),
            },
            Box::new(|_, _| {}),
        )
        .await;
    let Err(err) = auth_err else {
        return Err(PrintError::ProtocolError(
            "expected auth failure error".to_owned(),
        ));
    };
    assert!(matches!(err, PrintError::ProtocolError(_)));
    assert!(!format!("{err}").contains(TEST_ACCESS_CODE));
    assert!(!format!("{err:?}").contains(TEST_ACCESS_CODE));

    Ok(())
}

#[test]
fn ftps_validate_boundaries_symlink_traversal_and_zip64_fail_closed() -> Result<(), PrintError> {
    let max_ok = "a".repeat(MAX_REMOTE_SEGMENT_LEN);
    assert_eq!(sanitize_remote_filename(&max_ok)?, max_ok.as_str());
    let too_long = "a".repeat(MAX_REMOTE_SEGMENT_LEN + 1);
    assert!(matches!(
        sanitize_remote_filename(&too_long),
        Err(PrintError::ProtocolError(_))
    ));

    assert!(matches!(
        validate_3mf_file(std::path::Path::new("../escape.3mf"), 1),
        Err(PrintError::ProtocolError(_))
    ));

    #[cfg(unix)]
    {
        let valid_zip = build_synthetic_zip(&[("Metadata/plate_1.gcode", b"G28\n")]);
        let target_file = TempTestFile::write("real.gcode.3mf", &valid_zip)?;
        let nonce = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let link_path = std::env::temp_dir().join(format!(
            "owo-print-ftps-symlink-{}-{nonce}.3mf",
            std::process::id()
        ));
        std::os::unix::fs::symlink(&target_file.path, &link_path)?;
        let res = validate_3mf_file(&link_path, 1);
        let _ = std::fs::remove_file(&link_path);
        assert!(matches!(res, Err(PrintError::ProtocolError(_))));
    }

    let mut zip64_eocd = build_synthetic_zip(&[("Metadata/plate_1.gcode", b"G28\n")]);
    let eocd_start = zip64_eocd.len() - 22;
    zip64_eocd[eocd_start + 10..eocd_start + 12].copy_from_slice(&u16::MAX.to_le_bytes());
    assert!(matches!(
        validate_3mf_bytes(&zip64_eocd, 1),
        Err(PrintError::ProtocolError(_))
    ));

    Ok(())
}

/// `BambuLanBackend` whose FTPS side points at `server`; MQTT and camera are never dialed.
fn backend_for(
    server: &MockFtpsServer,
    creds: Arc<dyn CredentialStore>,
) -> Result<BambuLanBackend, PrintError> {
    let pin = Some(server.cert_sha256_hex.clone());
    BambuLanBackend::new(
        BambuMqttConfig::new(server.addr, TEST_SERIAL, PrinterModel::P1S, pin.clone())?,
        BambuFtpsConfig::new(server.addr, TEST_SERIAL, pin.clone())?,
        BambuCameraConfig::new(
            server.addr,
            TEST_SERIAL,
            PrinterModel::P1S,
            CameraProtocol::Auto,
            pin,
        )?,
        creds,
    )
}

#[tokio::test]
async fn nlst_lists_printable_3mf_names_over_a_resumed_session_and_fails_closed()
-> Result<(), PrintError> {
    let server = MockFtpsServer::start(None, MockPasvBehavior::Normal, false).await?;
    server
        .state
        .lock()
        .map_err(|_| PrintError::ProtocolError("mock state lock poisoned".to_owned()))?
        .listing = b"/cache/benchy.gcode.3mf\r\nnotes.txt\r\nplate.3mf\r\nbad\x07name.3mf\r\nbenchy.gcode.3mf\r\nUPPER.3MF\r\n\r\n".to_vec();
    let creds = test_credentials()?;
    let config = BambuFtpsConfig::new(
        server.addr,
        TEST_SERIAL,
        Some(server.cert_sha256_hex.clone()),
    )?;
    let uploader = BambuFtpsUploader::new(config, Arc::clone(&creds))?;

    let expected = vec![
        "UPPER.3MF".to_owned(),
        "benchy.gcode.3mf".to_owned(),
        "plate.3mf".to_owned(),
    ];
    let names = timeout(TEST_TIMEOUT, uploader.list_files())
        .await
        .map_err(|_| PrintError::ProtocolError("NLST timed out".to_owned()))??;
    assert_eq!(names, expected);

    let backend: Arc<dyn PrinterBackend> = Arc::new(backend_for(&server, creds)?);
    let via_backend = timeout(TEST_TIMEOUT, backend.list_files())
        .await
        .map_err(|_| PrintError::ProtocolError("backend NLST timed out".to_owned()))??;
    assert_eq!(via_backend, expected);

    {
        let mut state = server
            .state
            .lock()
            .map_err(|_| PrintError::ProtocolError("mock state lock poisoned".to_owned()))?;
        assert_eq!(state.resumed_data_handshakes, 2);
        assert_eq!(state.rejected_non_resumed, 0);
        assert_eq!(state.commands.iter().filter(|c| *c == "NLST").count(), 2);
        assert!(!state.commands.iter().any(|c| c.starts_with("STOR")));
        state.listing = vec![b'a'; FTPS_MAX_LIST_BYTES + 1];
    }
    let oversized = uploader.list_files().await;
    assert!(
        matches!(&oversized, Err(PrintError::ProtocolError(msg)) if msg.contains("exceeded")),
        "expected oversized listing to fail, got {oversized:?}"
    );

    let spoofed = MockFtpsServer::start(
        None,
        MockPasvBehavior::SpoofedIp(Ipv4Addr::new(8, 8, 8, 8), 2580),
        false,
    )
    .await?;
    let spoofed_uploader = BambuFtpsUploader::new(
        BambuFtpsConfig::new(
            spoofed.addr,
            TEST_SERIAL,
            Some(spoofed.cert_sha256_hex.clone()),
        )?,
        test_credentials()?,
    )?;
    let err = spoofed_uploader.list_files().await;
    assert!(
        matches!(err, Err(PrintError::NonLanAddressRejected(_))),
        "expected NonLanAddressRejected for spoofed PASV, got {err:?}"
    );

    // The mock echoes a rejected PASS; the error must not.
    let rejecting = MockFtpsServer::start(None, MockPasvBehavior::Normal, true).await?;
    let backend = backend_for(&rejecting, test_credentials()?)?;
    let Err(err) = backend.list_files().await else {
        return Err(PrintError::ProtocolError(
            "expected auth failure".to_owned(),
        ));
    };
    assert!(!format!("{err} {err:?}").contains(TEST_ACCESS_CODE));

    Ok(())
}
