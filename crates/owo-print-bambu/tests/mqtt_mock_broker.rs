// SPDX-License-Identifier: Apache-2.0

//! Deterministic offline integration tests spinning up an in-process self-signed TLS MQTT
//! mock broker (`rcgen` + `tokio-rustls`) bound to `127.0.0.1:0`.

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, RwLock};
use std::time::Duration;

use owo_print_bambu::{
    BAMBU_MQTT_USERNAME, BambuCameraConfig, BambuFtpsConfig, BambuLanBackend, BambuMqttClient,
    BambuMqttConfig, LIGHT_NODE_WORK, MqttSessionError, lan_crypto_provider, sha256_hex,
};
use owo_print_core::{
    AccessCode, AmsMapping, AmsSlotRef, CameraProtocol, CredentialStore, GcodeState,
    InMemoryCredentialStore, LanGuard, LanSocketAddr, LightMode, PrintError, PrinterBackend,
    PrinterCommand, PrinterModel, ProjectFileRequest, VortekHolderPosition, VortekHolderState,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

const TEST_SERIAL: &str = "01P00A123456789";
const TEST_ACCESS_CODE: &str = "87654321";
const TEST_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
enum BrokerEvent {
    Connect {
        username: Option<String>,
        password: Option<String>,
    },
    Subscribe {
        topic: String,
        qos: u8,
    },
    Publish {
        topic: String,
        qos: u8,
        payload: Vec<u8>,
    },
}

struct MockTlsMqttBroker {
    addr: LanSocketAddr,
    cert_sha256_hex: String,
    acceptor: Arc<RwLock<TlsAcceptor>>,
    events_rx: mpsc::Receiver<BrokerEvent>,
    outbound_tx: mpsc::Sender<(String, Vec<u8>)>,
    drop_tx: mpsc::Sender<()>,
    handle: tokio::task::JoinHandle<()>,
}

fn generate_self_signed_acceptor() -> Result<(TlsAcceptor, String), PrintError> {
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
    async fn start() -> Result<Self, PrintError> {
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

    fn rotate_certificate(&self) -> Result<String, PrintError> {
        let (new_acceptor, new_sha256) = generate_self_signed_acceptor()?;
        let mut guard = self.acceptor.write().map_err(|_| {
            PrintError::ProtocolError("mock broker acceptor lock poisoned".to_owned())
        })?;
        *guard = new_acceptor;
        Ok(new_sha256)
    }

    async fn next_event(&mut self) -> Result<BrokerEvent, PrintError> {
        let maybe = timeout(TEST_TIMEOUT, self.events_rx.recv())
            .await
            .map_err(|_| {
                PrintError::ProtocolError("timed out waiting for mock broker event".to_owned())
            })?;
        maybe
            .ok_or_else(|| PrintError::ProtocolError("mock broker event channel closed".to_owned()))
    }

    async fn publish_report(&self, topic: &str, payload: Vec<u8>) -> Result<(), PrintError> {
        self.outbound_tx
            .send((topic.to_owned(), payload))
            .await
            .map_err(|_| {
                PrintError::ProtocolError("mock broker outbound channel closed".to_owned())
            })
    }

    async fn drop_active_connection(&self) -> Result<(), PrintError> {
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

fn read_utf8_field(buf: &[u8], offset: &mut usize) -> Option<String> {
    let hi = *buf.get(*offset)?;
    let lo = *buf.get(*offset + 1)?;
    let len = usize::from(u16::from_be_bytes([hi, lo]));
    *offset += 2;
    let slice = buf.get(*offset..*offset + len)?;
    *offset += len;
    String::from_utf8(slice.to_vec()).ok()
}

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

fn parse_subscribe(body: &[u8]) -> Option<(u16, String, u8)> {
    let pid = u16::from_be_bytes([*body.first()?, *body.get(1)?]);
    let mut offset = 2usize;
    let topic = read_utf8_field(body, &mut offset)?;
    let qos = *body.get(offset)?;
    Some((pid, topic, qos))
}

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

fn test_credentials() -> Result<Arc<dyn CredentialStore>, PrintError> {
    let store = Arc::new(InMemoryCredentialStore::new());
    store.set_access_code(TEST_SERIAL, &AccessCode::parse(TEST_ACCESS_CODE)?)?;
    Ok(store)
}

#[tokio::test]
async fn pinned_tls_connect_subscribes_pushes_telemetry_and_publishes_commands()
-> Result<(), PrintError> {
    let mut broker = MockTlsMqttBroker::start().await?;
    let creds = test_credentials()?;
    let config = BambuMqttConfig::new(
        broker.addr,
        TEST_SERIAL,
        PrinterModel::H2C,
        Some(broker.cert_sha256_hex.clone()),
    )?;
    let client = BambuMqttClient::new(config, creds)?;
    let mut telemetry_rx = client.telemetry_receiver();
    assert!(telemetry_rx.borrow().is_none());

    client.connect().await?;
    assert_eq!(
        client.captured_tls_fingerprint().as_deref(),
        Some(broker.cert_sha256_hex.as_str())
    );

    let mut saw_connect = false;
    let mut saw_subscribe = false;
    let mut saw_pushall = false;
    for _ in 0..3 {
        match broker.next_event().await? {
            BrokerEvent::Connect { username, password } => {
                assert_eq!(username.as_deref(), Some(BAMBU_MQTT_USERNAME));
                assert_eq!(password.as_deref(), Some(TEST_ACCESS_CODE));
                saw_connect = true;
            }
            BrokerEvent::Subscribe { topic, qos } => {
                assert_eq!(topic, format!("device/{TEST_SERIAL}/report"));
                assert_eq!(qos, 0);
                saw_subscribe = true;
            }
            BrokerEvent::Publish {
                topic,
                qos,
                payload,
            } => {
                assert_eq!(topic, format!("device/{TEST_SERIAL}/request"));
                assert_eq!(qos, 0);
                let parsed: serde_json::Value = serde_json::from_slice(&payload)
                    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
                assert_eq!(parsed["pushing"]["command"], json!("pushall"));
                saw_pushall = true;
            }
        }
    }
    assert!(saw_connect && saw_subscribe && saw_pushall);

    let report_json = serde_json::to_vec(&json!({
        "print": {
            "command": "push_status",
            "sequence_id": "1",
            "gcode_state": "IDLE",
            "bed_temper": 25.5,
            "chamber_temper": 30.0,
            "active_extruder": 0,
            "nozzle_temper": 27.0,
            "vortek": {
                "holder_state": "Idle",
                "holder_position": "Centre",
                "slots": [
                    {
                        "slot": 1,
                        "nozzle_type": "hardened_steel",
                        "nozzle_diameter": 0.4,
                        "status": "mounted"
                    }
                ]
            },
            "ams": {
                "ams": [
                    {
                        "id": "0",
                        "tray": [
                            { "id": "0", "tray_type": "PLA", "remain": 90 }
                        ]
                    }
                ]
            }
        }
    }))
    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;

    broker
        .publish_report(&format!("device/{TEST_SERIAL}/report"), report_json)
        .await?;

    timeout(TEST_TIMEOUT, telemetry_rx.changed())
        .await
        .map_err(|_| {
            PrintError::ProtocolError("timed out waiting for telemetry update".to_owned())
        })?
        .map_err(|_| PrintError::ProtocolError("telemetry channel dropped".to_owned()))?;

    let snapshot = telemetry_rx.borrow().clone().ok_or_else(|| {
        PrintError::ProtocolError("expected populated telemetry snapshot".to_owned())
    })?;
    assert_eq!(snapshot.gcode_state, GcodeState::Idle);
    assert_eq!(snapshot.bed_temp_c, Some(25.5));
    assert!(
        snapshot.age().is_some_and(|age| age < TEST_TIMEOUT),
        "a merged report must carry its monotonic received-at"
    );
    let vortek = snapshot.vortek.as_ref().ok_or_else(|| {
        PrintError::ProtocolError("expected vortek state in mock report".to_owned())
    })?;
    assert_eq!(vortek.holder_state, VortekHolderState::Idle);
    assert_eq!(vortek.holder_position, VortekHolderPosition::Centre);

    client.send_command(PrinterCommand::Pause).await?;
    let BrokerEvent::Publish {
        topic,
        qos,
        payload,
    } = broker.next_event().await?
    else {
        return Err(PrintError::ProtocolError(
            "expected pause publish".to_owned(),
        ));
    };
    assert_eq!(topic, format!("device/{TEST_SERIAL}/request"));
    assert_eq!(qos, 0);
    let pause_json: serde_json::Value = serde_json::from_slice(&payload)
        .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
    assert_eq!(pause_json["print"]["command"], json!("pause"));

    client
        .send_command(PrinterCommand::SetLight {
            node: LIGHT_NODE_WORK.to_owned(),
            mode: LightMode::On,
        })
        .await?;
    let BrokerEvent::Publish {
        topic,
        qos,
        payload,
    } = broker.next_event().await?
    else {
        return Err(PrintError::ProtocolError(
            "expected ledctrl publish".to_owned(),
        ));
    };
    assert_eq!(topic, format!("device/{TEST_SERIAL}/request"));
    assert_eq!(qos, 0);
    let led_json: serde_json::Value = serde_json::from_slice(&payload)
        .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
    assert_eq!(led_json["system"]["command"], json!("ledctrl"));
    assert_eq!(led_json["system"]["led_node"], json!("work_light"));
    assert_eq!(led_json["system"]["led_mode"], json!("on"));

    let req = ProjectFileRequest {
        file: "part.gcode.3mf".to_owned(),
        plate_index: 1,
        use_ams: true,
        ams_mapping: Some(AmsMapping::from_slot_refs(vec![AmsSlotRef {
            ams_id: 0,
            slot_id: 0,
        }])?),
        bed_leveling: true,
        flow_calibration: false,
        vibration_calibration: true,
        layer_inspect: false,
        timelapse: false,
    };
    client
        .send_command(PrinterCommand::StartProjectFile(req))
        .await?;
    let BrokerEvent::Publish {
        topic,
        qos,
        payload,
    } = broker.next_event().await?
    else {
        return Err(PrintError::ProtocolError(
            "expected project_file publish".to_owned(),
        ));
    };
    assert_eq!(topic, format!("device/{TEST_SERIAL}/request"));
    assert_eq!(qos, 0);
    let proj_json: serde_json::Value = serde_json::from_slice(&payload)
        .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
    assert_eq!(proj_json["print"]["command"], json!("project_file"));
    assert_eq!(
        proj_json["print"]["url"],
        json!("ftp:///cache/part.gcode.3mf")
    );
    assert_eq!(
        proj_json["print"]["ams_mapping2"],
        json!([{ "ams_id": 0, "slot_id": 0 }])
    );

    let mut err_rx = client.error_receiver();
    let acs_payload = serde_json::to_vec(&json!({
        "print": {
            "command": "pause",
            "result": "failed",
            "reason": "command verification failed"
        }
    }))
    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
    broker
        .publish_report(&format!("device/{TEST_SERIAL}/report"), acs_payload)
        .await?;
    timeout(TEST_TIMEOUT, err_rx.changed())
        .await
        .map_err(|_| PrintError::ProtocolError("timed out waiting for ACS error".to_owned()))?
        .map_err(|_| PrintError::ProtocolError("error channel dropped".to_owned()))?;
    assert!(matches!(
        err_rx.borrow().as_ref(),
        Some(MqttSessionError::DeveloperModeRequired(_))
    ));

    client.disconnect().await?;
    Ok(())
}

#[tokio::test]
async fn mismatched_tls_pin_fails_hard_with_tls_pin_mismatch() -> Result<(), PrintError> {
    let broker = MockTlsMqttBroker::start().await?;
    let creds = test_credentials()?;
    let wrong_pin = "0".repeat(64);
    let config = BambuMqttConfig::new(
        broker.addr,
        TEST_SERIAL,
        PrinterModel::H2C,
        Some(wrong_pin.clone()),
    )?;
    let client = BambuMqttClient::new(config, creds)?;

    let err = client.connect().await;
    let Err(PrintError::TlsPinMismatch { expected, actual }) = err else {
        return Err(PrintError::ProtocolError(format!(
            "expected PrintError::TlsPinMismatch, got {err:?}"
        )));
    };
    assert_eq!(expected, wrong_pin);
    assert_eq!(actual, broker.cert_sha256_hex);

    Ok(())
}

#[tokio::test]
async fn tofu_mode_captures_leaf_cert_sha256_fingerprint() -> Result<(), PrintError> {
    let broker = MockTlsMqttBroker::start().await?;
    let creds = test_credentials()?;
    let config = BambuMqttConfig::new(broker.addr, TEST_SERIAL, PrinterModel::H2C, None)?;
    let client = BambuMqttClient::new(config, creds)?;

    client.connect().await?;
    assert_eq!(
        client.captured_tls_fingerprint().as_deref(),
        Some(broker.cert_sha256_hex.as_str())
    );

    let debug_str = format!("{client:?}");
    assert!(!debug_str.contains(TEST_ACCESS_CODE));

    let pre_telemetry_req = ProjectFileRequest {
        file: "part.gcode.3mf".to_owned(),
        plate_index: 1,
        use_ams: true,
        ams_mapping: Some(AmsMapping::from_slot_refs(vec![AmsSlotRef {
            ams_id: 0,
            slot_id: 0,
        }])?),
        bed_leveling: true,
        flow_calibration: false,
        vibration_calibration: false,
        layer_inspect: false,
        timelapse: false,
    };
    assert!(matches!(
        client
            .send_command(PrinterCommand::StartProjectFile(pre_telemetry_req))
            .await,
        Err(PrintError::InvalidAmsMapping(_))
    ));

    client.disconnect().await?;
    Ok(())
}

#[tokio::test]
async fn missing_access_code_in_credential_store_fails_closed() -> Result<(), PrintError> {
    let broker = MockTlsMqttBroker::start().await?;
    let empty_store: Arc<dyn CredentialStore> = Arc::new(InMemoryCredentialStore::new());
    let config = BambuMqttConfig::new(
        broker.addr,
        TEST_SERIAL,
        PrinterModel::H2C,
        Some(broker.cert_sha256_hex.clone()),
    )?;
    let client = BambuMqttClient::new(config, empty_store)?;

    assert!(matches!(
        client.connect().await,
        Err(PrintError::KeychainError(_))
    ));
    Ok(())
}

#[tokio::test]
async fn a_dropped_session_clears_telemetry_so_stale_data_is_never_served() -> Result<(), PrintError>
{
    let mut broker = MockTlsMqttBroker::start().await?;
    let mut config = BambuMqttConfig::new(
        broker.addr,
        TEST_SERIAL,
        PrinterModel::H2C,
        Some(broker.cert_sha256_hex.clone()),
    )?;
    config.initial_reconnect_backoff_ms = 20;
    config.max_reconnect_backoff_ms = 100;
    let client = BambuMqttClient::new(config, test_credentials()?)?;
    let mut telemetry_rx = client.telemetry_receiver();
    client.connect().await?;
    for _ in 0..3 {
        broker.next_event().await?;
    }
    let report = serde_json::to_vec(&json!({
        "print": { "command": "push_status", "gcode_state": "IDLE", "bed_temper": 25.5 }
    }))
    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
    broker
        .publish_report(&format!("device/{TEST_SERIAL}/report"), report)
        .await?;
    timeout(
        TEST_TIMEOUT,
        telemetry_rx.wait_for(|t| t.as_ref().is_some_and(|t| t.received_at.is_some())),
    )
    .await
    .map_err(|_| PrintError::ProtocolError("no stamped telemetry".to_owned()))?
    .map_err(|_| PrintError::ProtocolError("telemetry channel dropped".to_owned()))?;

    broker.drop_active_connection().await?;
    timeout(TEST_TIMEOUT, telemetry_rx.wait_for(Option::is_none))
        .await
        .map_err(|_| PrintError::ProtocolError("stale telemetry kept after a drop".to_owned()))?
        .map_err(|_| PrintError::ProtocolError("telemetry channel dropped".to_owned()))?;
    client.disconnect().await?;
    Ok(())
}

#[tokio::test]
async fn reconnect_automatically_resubscribes_and_sends_pushall() -> Result<(), PrintError> {
    let mut broker = MockTlsMqttBroker::start().await?;
    let creds = test_credentials()?;
    let mut config = BambuMqttConfig::new(
        broker.addr,
        TEST_SERIAL,
        PrinterModel::H2C,
        Some(broker.cert_sha256_hex.clone()),
    )?;
    config.initial_reconnect_backoff_ms = 20;
    config.max_reconnect_backoff_ms = 100;

    let client = BambuMqttClient::new(config, creds)?;
    client.connect().await?;

    for _ in 0..3 {
        let _ = broker.next_event().await?;
    }

    broker.drop_active_connection().await?;

    let mut saw_connect = false;
    let mut saw_sub = false;
    let mut saw_pushall = false;
    for _ in 0..3 {
        match broker.next_event().await? {
            BrokerEvent::Connect { username, password } => {
                assert_eq!(username.as_deref(), Some(BAMBU_MQTT_USERNAME));
                assert_eq!(password.as_deref(), Some(TEST_ACCESS_CODE));
                saw_connect = true;
            }
            BrokerEvent::Subscribe { topic, qos }
                if topic == format!("device/{TEST_SERIAL}/report") =>
            {
                assert_eq!(qos, 0);
                saw_sub = true;
            }
            BrokerEvent::Publish {
                topic,
                qos,
                payload,
            } if topic == format!("device/{TEST_SERIAL}/request") => {
                assert_eq!(qos, 0);
                let parsed: serde_json::Value = serde_json::from_slice(&payload)
                    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
                if parsed["pushing"]["command"] == json!("pushall") {
                    saw_pushall = true;
                }
            }
            _ => {}
        }
    }
    assert!(saw_connect && saw_sub && saw_pushall);

    client.disconnect().await?;
    Ok(())
}

#[tokio::test]
async fn tofu_mid_session_cert_swap_fails_closed_with_tls_pin_mismatch() -> Result<(), PrintError> {
    let mut broker = MockTlsMqttBroker::start().await?;
    let initial_sha = broker.cert_sha256_hex.clone();
    let creds = test_credentials()?;
    let mut config = BambuMqttConfig::new(broker.addr, TEST_SERIAL, PrinterModel::H2C, None)?;
    config.initial_reconnect_backoff_ms = 20;
    config.max_reconnect_backoff_ms = 80;

    let client = BambuMqttClient::new(config, creds)?;
    let mut err_rx = client.error_receiver();

    client.connect().await?;
    assert_eq!(
        client.captured_tls_fingerprint().as_deref(),
        Some(initial_sha.as_str())
    );

    for _ in 0..3 {
        let _ = broker.next_event().await?;
    }

    let swapped_sha = broker.rotate_certificate()?;
    assert_ne!(initial_sha, swapped_sha);
    broker.drop_active_connection().await?;

    // Wait until error_receiver emits TlsPinMismatch (may first see connection interrupted).
    let mismatch = timeout(TEST_TIMEOUT, async {
        loop {
            if let Some(MqttSessionError::TlsPinMismatch { expected, actual }) =
                err_rx.borrow().clone()
            {
                return Ok::<_, PrintError>((expected, actual));
            }
            err_rx
                .changed()
                .await
                .map_err(|_| PrintError::ProtocolError("error channel closed".to_owned()))?;
        }
    })
    .await
    .map_err(|_| PrintError::ProtocolError("timed out waiting for TlsPinMismatch".to_owned()))??;

    assert_eq!(mismatch.0, initial_sha);
    assert_eq!(mismatch.1, swapped_sha);

    client.disconnect().await?;
    Ok(())
}

#[test]
fn invalid_config_timing_fields_are_rejected_at_construction() -> Result<(), PrintError> {
    let addr = LanGuard::allow_loopback_for_tests().parse_socket_addr("127.0.0.1:8883")?;
    let creds = test_credentials()?;

    let mut zero_keepalive = BambuMqttConfig::new(addr, TEST_SERIAL, PrinterModel::H2C, None)?;
    zero_keepalive.keep_alive_secs = 0;
    assert!(matches!(
        BambuMqttClient::new(zero_keepalive, Arc::clone(&creds)),
        Err(PrintError::ConfigError(_))
    ));

    let mut overflow_keepalive = BambuMqttConfig::new(addr, TEST_SERIAL, PrinterModel::H2C, None)?;
    overflow_keepalive.keep_alive_secs = u64::from(u16::MAX) + 1;
    assert!(matches!(
        BambuMqttClient::new(overflow_keepalive, Arc::clone(&creds)),
        Err(PrintError::ConfigError(_))
    ));

    let mut zero_backoff = BambuMqttConfig::new(addr, TEST_SERIAL, PrinterModel::H2C, None)?;
    zero_backoff.initial_reconnect_backoff_ms = 0;
    assert!(matches!(
        BambuMqttClient::new(zero_backoff, Arc::clone(&creds)),
        Err(PrintError::ConfigError(_))
    ));

    let mut inverted_backoff = BambuMqttConfig::new(addr, TEST_SERIAL, PrinterModel::H2C, None)?;
    inverted_backoff.initial_reconnect_backoff_ms = 500;
    inverted_backoff.max_reconnect_backoff_ms = 100;
    assert!(matches!(
        BambuMqttClient::new(inverted_backoff, creds),
        Err(PrintError::ConfigError(_))
    ));

    Ok(())
}

#[tokio::test]
async fn bambu_lan_backend_connects_lazily_and_streams_live_telemetry() -> Result<(), PrintError> {
    let mut broker = MockTlsMqttBroker::start().await?;
    let pin = Some(broker.cert_sha256_hex.clone());
    let backend: Arc<dyn PrinterBackend> = Arc::new(BambuLanBackend::new(
        BambuMqttConfig::new(broker.addr, TEST_SERIAL, PrinterModel::H2C, pin.clone())?,
        BambuFtpsConfig::new(broker.addr, TEST_SERIAL, pin.clone())?,
        BambuCameraConfig::new(
            broker.addr,
            TEST_SERIAL,
            PrinterModel::H2C,
            CameraProtocol::Auto,
            pin,
        )?,
        test_credentials()?,
    )?);
    let mut telemetry_rx = backend.telemetry_receiver();
    assert!(telemetry_rx.borrow().is_none());

    backend.connect().await?;
    // A second connect on a live session is a no-op, so lazy callers may connect every time.
    backend.connect().await?;
    for _ in 0..3 {
        broker.next_event().await?;
    }

    let report = serde_json::to_vec(&json!({
        "print": { "command": "push_status", "sequence_id": "1", "gcode_state": "RUNNING", "bed_temper": 60.0 }
    }))
    .map_err(|err| PrintError::ProtocolError(err.to_string()))?;
    broker
        .publish_report(&format!("device/{TEST_SERIAL}/report"), report)
        .await?;
    timeout(TEST_TIMEOUT, telemetry_rx.changed())
        .await
        .map_err(|_| PrintError::ProtocolError("timed out waiting for telemetry".to_owned()))?
        .map_err(|_| PrintError::ProtocolError("telemetry channel dropped".to_owned()))?;
    let snapshot = telemetry_rx
        .borrow()
        .clone()
        .ok_or_else(|| PrintError::ProtocolError("expected telemetry".to_owned()))?;
    assert_eq!(snapshot.gcode_state, GcodeState::Running);
    assert_eq!(snapshot.bed_temp_c, Some(60.0));

    backend.disconnect().await?;
    assert!(backend.telemetry_receiver().borrow().is_none());
    Ok(())
}

#[tokio::test]
async fn tofu_pin_survives_disconnect_so_a_swapped_cert_fails_the_next_connect()
-> Result<(), PrintError> {
    let mut broker = MockTlsMqttBroker::start().await?;
    let initial_sha = broker.cert_sha256_hex.clone();
    let config = BambuMqttConfig::new(broker.addr, TEST_SERIAL, PrinterModel::H2C, None)?;
    let client = BambuMqttClient::new(config, test_credentials()?)?;

    client.connect().await?;
    for _ in 0..3 {
        broker.next_event().await?;
    }
    client.disconnect().await?;

    let swapped_sha = broker.rotate_certificate()?;
    broker.drop_active_connection().await?;
    let err = timeout(TEST_TIMEOUT, client.connect())
        .await
        .map_err(|_| PrintError::ProtocolError("reconnect timed out".to_owned()))?;
    let Err(PrintError::TlsPinMismatch { expected, actual }) = err else {
        return Err(PrintError::ProtocolError(format!(
            "expected TlsPinMismatch on reconnect, got {err:?}"
        )));
    };
    assert_eq!((expected, actual), (initial_sha, swapped_sha));
    Ok(())
}
