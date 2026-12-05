// SPDX-License-Identifier: Apache-2.0

//! Loopback Implicit-FTPS mock of the printer's `vsftpd`: pinned self-signed cert, `USER`/`PASS`,
//! `PASV`, and `STOR`/`NLST` that demand TLS session reuse. Shared by the bambu transport tests
//! and the owo-print-cli end-to-end test.

#![allow(dead_code)]

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use owo_print_bambu::{BAMBU_FTPS_USERNAME, lan_crypto_provider, sha256_hex};
use owo_print_core::{LanGuard, LanSocketAddr, PrintError};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::ServerSessionMemoryCache;
use rustls::{HandshakeKind, ServerConfig, SupportedProtocolVersion};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// Access code the mock accepts on `PASS`.
pub const TEST_ACCESS_CODE: &str = "87654321";

/// How the mock answers `PASV`.
#[derive(Clone)]
pub enum MockPasvBehavior {
    /// Opens a real loopback data listener and advertises it.
    Normal,
    /// Advertises this address and opens nothing, to test the client's PASV firewall.
    SpoofedIp(Ipv4Addr, u16),
}

/// What the mock saw, shared with the test through [`MockFtpsServer::state`].
#[derive(Default)]
pub struct MockFtpsState {
    /// Every control-channel line received, CRLF stripped, in order.
    pub commands: Vec<String>,
    /// Path named by the last completed `STOR`.
    pub uploaded_path: Option<String>,
    /// Bytes received by the last completed `STOR`.
    pub uploaded_bytes: Vec<u8>,
    /// Data channels that resumed the control channel's TLS session and were served.
    pub resumed_data_handshakes: usize,
    /// Data channels refused for a full handshake, as `require_ssl_reuse=YES` does.
    pub rejected_non_resumed: usize,
    /// Bytes served on the data channel for `NLST`.
    pub listing: Vec<u8>,
}

/// Loopback Implicit-FTPS server; its accept loop is aborted on drop.
pub struct MockFtpsServer {
    /// Loopback control address, already through `LanGuard::allow_loopback_for_tests`.
    pub addr: LanSocketAddr,
    /// SHA-256 of the self-signed leaf, for pinning.
    pub cert_sha256_hex: String,
    /// What the server saw so far.
    pub state: Arc<Mutex<MockFtpsState>>,
    /// Accept loop task.
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockFtpsServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockFtpsServer {
    /// Binds `127.0.0.1:0` with a fresh self-signed cert and starts serving.
    ///
    /// `protocol_versions` pins the TLS versions (`None` for rustls defaults), `pasv_behavior`
    /// picks the `PASV` reply, and `reject_pass` refuses every password. Errors when the cert,
    /// TLS config or listener can't be built.
    pub async fn start(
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
