// SPDX-License-Identifier: Apache-2.0

//! Loopback MQTT-over-TLS mock of the printer's broker: pinned self-signed cert, CONNECT,
//! SUBSCRIBE, PUBLISH events out, report frames in, and cert rotation. Shared by the bambu
//! transport tests and the owo-print-cli end-to-end test.

#![allow(dead_code)]

use std::sync::{Arc, RwLock};
use std::time::Duration;

use owo_print_bambu::{lan_crypto_provider, sha256_hex};
use owo_print_core::{LanGuard, LanSocketAddr, PrintError};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

/// Bound on waiting for one broker event.
const TEST_TIMEOUT: Duration = Duration::from_secs(5);

/// One packet the broker received from the client.
#[derive(Debug, Clone)]
pub enum BrokerEvent {
    /// `CONNECT` with its credentials.
    Connect {
        username: Option<String>,
        password: Option<String>,
    },
    /// `SUBSCRIBE` to one topic.
    Subscribe { topic: String, qos: u8 },
    /// `PUBLISH` from the client, such as a command or `pushall`.
    Publish {
        topic: String,
        qos: u8,
        payload: Vec<u8>,
    },
}

/// Loopback MQTT-over-TLS broker serving one connection at a time; aborted on drop.
pub struct MockTlsMqttBroker {
    /// Loopback address, already through `LanGuard::allow_loopback_for_tests`.
    pub addr: LanSocketAddr,
    /// SHA-256 of the initial self-signed leaf, for pinning.
    pub cert_sha256_hex: String,
    /// Acceptor for the next connection; swapped by [`Self::rotate_certificate`].
    acceptor: Arc<RwLock<TlsAcceptor>>,
    /// Packets received, in order.
    events_rx: mpsc::Receiver<BrokerEvent>,
    /// `(topic, payload)` reports to push to the connected client.
    outbound_tx: mpsc::Sender<(String, Vec<u8>)>,
    /// Signals the broker to close the current connection.
    drop_tx: mpsc::Sender<()>,
    /// Accept loop task.
    handle: tokio::task::JoinHandle<()>,
}

/// Fresh self-signed TLS acceptor and its leaf SHA-256; errors if the cert or config fails.
pub fn generate_self_signed_acceptor() -> Result<(TlsAcceptor, String), PrintError> {
    let certified = rcgen::generate_simple_self_signed(vec!["bambulab-h2c.local".to_owned()])
        .map_err(|err| PrintError::ProtocolError(format!("rcgen failed: {err}")))?;
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();
    let cert_sha256_hex = sha256_hex(cert_der.as_ref());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));

    let provider = lan_crypto_provider();
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| PrintError::ProtocolError(format!("tls server config: {err}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|err| PrintError::ProtocolError(format!("tls server cert: {err}")))?;

    Ok((TlsAcceptor::from(Arc::new(server_config)), cert_sha256_hex))
}

impl MockTlsMqttBroker {
    /// Binds `127.0.0.1:0` and starts serving; errors when the cert or listener fails.
    pub async fn start() -> Result<Self, PrintError> {
        let (initial_acceptor, cert_sha256_hex) = generate_self_signed_acceptor()?;
        let acceptor = Arc::new(RwLock::new(initial_acceptor));
        let acceptor_task = Arc::clone(&acceptor);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let local_addr = listener.local_addr()?;
        let lan_addr = LanGuard::allow_loopback_for_tests().validate_socket_addr(local_addr)?;

        let (events_tx, events_rx) = mpsc::channel(64);
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<(String, Vec<u8>)>(32);
        let (drop_tx, mut drop_rx) = mpsc::channel::<()>(4);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let current_acceptor = match acceptor_task.read() {
                    Ok(guard) => guard.clone(),
                    Err(_) => break,
                };
                let Ok(mut tls_stream) = current_acceptor.accept(tcp).await else {
                    continue;
                };

                loop {
                    tokio::select! {
                        packet = read_mqtt_packet(&mut tls_stream) => {
                            let Ok((packet_type, flags, body)) = packet else {
                                break;
                            };
                            match packet_type {
                                1 => {
                                    if let Some((username, password)) = parse_connect_credentials(&body) {
                                        let _ = events_tx.send(BrokerEvent::Connect { username, password }).await;
                                    }
                                    let _ = tls_stream.write_all(&[0x20, 0x02, 0x00, 0x00]).await;
                                }
                                8 => {
                                    if let Some((pid, topic, qos)) = parse_subscribe(&body) {
                                        let _ = events_tx.send(BrokerEvent::Subscribe { topic, qos }).await;
                                        let _ = tls_stream
                                            .write_all(&[0x90, 0x03, (pid >> 8) as u8, (pid & 0xFF) as u8, 0x00])
                                            .await;
                                    }
                                }
                                3 => {
                                    let qos = (flags >> 1) & 0x03;
                                    if let Some((topic, payload, pid)) = parse_publish(&body, qos) {
                                        let _ = events_tx.send(BrokerEvent::Publish { topic, qos, payload }).await;
                                        if qos == 1 && let Some(pid) = pid {
                                            let _ = tls_stream
                                                .write_all(&[0x40, 0x02, (pid >> 8) as u8, (pid & 0xFF) as u8])
                                                .await;
                                        }
                                    }
                                }
                                12 => {
                                    let _ = tls_stream.write_all(&[0xD0, 0x00]).await;
                                }
                                14 => {
                                    break;
                                }
                                _ => {}
                            }
                        }
                        outbound = outbound_rx.recv() => {
                            let Some((topic, payload)) = outbound else {
                                return;
                            };
                            let frame = encode_publish_qos0(&topic, &payload);
                            if tls_stream.write_all(&frame).await.is_err() {
                                break;
                            }
                        }
                        _ = drop_rx.recv() => {
                            let _ = tls_stream.shutdown().await;
                            break;
                        }
                    }
                }
            }
        });

        Ok(Self {
            addr: lan_addr,
            cert_sha256_hex,
            acceptor,
            events_rx,
            outbound_tx,
            drop_tx,
            handle,
        })
    }

    /// Serves later connections with a new cert and returns its SHA-256; the live
    /// connection keeps the old one.
    pub fn rotate_certificate(&self) -> Result<String, PrintError> {
        let (new_acceptor, new_sha256) = generate_self_signed_acceptor()?;
        let mut guard = self.acceptor.write().map_err(|_| {
            PrintError::ProtocolError("mock broker acceptor lock poisoned".to_owned())
        })?;
        *guard = new_acceptor;
        Ok(new_sha256)
    }

    /// Next received packet; errors after a 5 s wait or when the broker has stopped.
    pub async fn next_event(&mut self) -> Result<BrokerEvent, PrintError> {
        let maybe = timeout(TEST_TIMEOUT, self.events_rx.recv())
            .await
            .map_err(|_| {
                PrintError::ProtocolError("timed out waiting for mock broker event".to_owned())
            })?;
        maybe
            .ok_or_else(|| PrintError::ProtocolError("mock broker event channel closed".to_owned()))
    }

    /// Queues a QoS 0 `PUBLISH` of `payload` on `topic` to the connected client.
    pub async fn publish_report(&self, topic: &str, payload: Vec<u8>) -> Result<(), PrintError> {
        self.outbound_tx
            .send((topic.to_owned(), payload))
            .await
            .map_err(|_| {
                PrintError::ProtocolError("mock broker outbound channel closed".to_owned())
            })
    }

    /// Closes the current connection, so the client must reconnect.
    pub async fn drop_active_connection(&self) -> Result<(), PrintError> {
        self.drop_tx
            .send(())
            .await
            .map_err(|_| PrintError::ProtocolError("mock broker drop channel closed".to_owned()))
    }
}

impl Drop for MockTlsMqttBroker {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Reads one packet as `(type, flags, body)`, decoding the variable-length size.
async fn read_mqtt_packet<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(u8, u8, Vec<u8>), std::io::Error> {
    let first = stream.read_u8().await?;
    let packet_type = first >> 4;
    let flags = first & 0x0F;

    let mut multiplier: usize = 1;
    let mut remaining_len: usize = 0;
    loop {
        let encoded = stream.read_u8().await?;
        remaining_len += usize::from(encoded & 0x7F) * multiplier;
        if encoded & 0x80 == 0 {
            break;
        }
        multiplier *= 128;
    }

    let mut body = vec![0u8; remaining_len];
    stream.read_exact(&mut body).await?;
    Ok((packet_type, flags, body))
}

/// Reads a length-prefixed UTF-8 string at `offset` and advances it; `None` if short or invalid.
fn read_utf8_field(buf: &[u8], offset: &mut usize) -> Option<String> {
    let hi = *buf.get(*offset)?;
    let lo = *buf.get(*offset + 1)?;
    let len = usize::from(u16::from_be_bytes([hi, lo]));
    *offset += 2;
    let slice = buf.get(*offset..*offset + len)?;
    *offset += len;
    String::from_utf8(slice.to_vec()).ok()
}

/// `(username, password)` from a `CONNECT` body, skipping any will; `None` if malformed.
fn parse_connect_credentials(body: &[u8]) -> Option<(Option<String>, Option<String>)> {
    let mut offset = 0usize;
    let _proto = read_utf8_field(body, &mut offset)?;
    let _level = *body.get(offset)?;
    offset += 1;
    let connect_flags = *body.get(offset)?;
    offset += 1;
    offset += 2; // keep-alive

    let _client_id = read_utf8_field(body, &mut offset)?;
    if connect_flags & 0x04 != 0 {
        let _will_topic = read_utf8_field(body, &mut offset)?;
        let _will_msg = read_utf8_field(body, &mut offset)?;
    }
    let username = if connect_flags & 0x80 != 0 {
        Some(read_utf8_field(body, &mut offset)?)
    } else {
        None
    };
    let password = if connect_flags & 0x40 != 0 {
        Some(read_utf8_field(body, &mut offset)?)
    } else {
        None
    };
    Some((username, password))
}

/// `(packet id, topic, qos)` of the first filter in a `SUBSCRIBE` body.
fn parse_subscribe(body: &[u8]) -> Option<(u16, String, u8)> {
    let pid = u16::from_be_bytes([*body.first()?, *body.get(1)?]);
    let mut offset = 2usize;
    let topic = read_utf8_field(body, &mut offset)?;
    let qos = *body.get(offset)?;
    Some((pid, topic, qos))
}

/// `(topic, payload, packet id)` of a `PUBLISH` body; the id is present only for `qos > 0`.
fn parse_publish(body: &[u8], qos: u8) -> Option<(String, Vec<u8>, Option<u16>)> {
    let mut offset = 0usize;
    let topic = read_utf8_field(body, &mut offset)?;
    let pid = if qos > 0 {
        let id = u16::from_be_bytes([*body.get(offset)?, *body.get(offset + 1)?]);
        offset += 2;
        Some(id)
    } else {
        None
    };
    let payload = body.get(offset..)?.to_vec();
    Some((topic, payload, pid))
}

/// Encodes a QoS 0 `PUBLISH` frame of `payload` on `topic`.
fn encode_publish_qos0(topic: &str, payload: &[u8]) -> Vec<u8> {
    let topic_bytes = topic.as_bytes();
    let remaining_len = 2 + topic_bytes.len() + payload.len();
    let mut frame = Vec::with_capacity(5 + remaining_len);
    frame.push(0x30);
    let mut x = remaining_len;
    loop {
        let mut byte = (x % 128) as u8;
        x /= 128;
        if x > 0 {
            byte |= 0x80;
        }
        frame.push(byte);
        if x == 0 {
            break;
        }
    }
    let topic_len = topic_bytes.len() as u16;
    frame.extend_from_slice(&topic_len.to_be_bytes());
    frame.extend_from_slice(topic_bytes);
    frame.extend_from_slice(payload);
    frame
}
