// SPDX-License-Identifier: Apache-2.0

//! Async LAN-only Bambu Lab MQTT-over-TLS (`:8883`) telemetry subscriber and command publisher.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use owo_print_core::{
    CredentialStore, LanSocketAddr, PrintError, PrinterCommand, PrinterModel, PrinterTelemetry,
    validate_printer_serial,
};
use rumqttc::{
    AsyncClient, ConnectReturnCode, Event, EventLoop, MqttOptions, Packet, QoS, TlsConfiguration,
    Transport,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use crate::mqtt::commands::build_command_bytes;
use crate::mqtt::schema::{ReportOutcome, apply_report_patch};
use crate::mqtt::{
    BAMBU_MQTT_USERNAME, INITIAL_RECONNECT_BACKOFF_MS, MAX_RECONNECT_BACKOFF_MS,
    MQTT_KEEP_ALIVE_SECS, MQTT_MAX_PACKET_BYTES, report_topic, request_topic,
};
use crate::tls::{PinnedLanCertVerifier, build_lan_tls_config, parse_sha256_hex};

/// Bounded internal `rumqttc` request queue capacity.
const MQTT_CHANNEL_CAPACITY: usize = 32;

/// Maximum time to wait for initial TLS handshake + MQTT `CONNACK`.
const INITIAL_CONNECT_TIMEOUT_SECS: u64 = 10;

/// Typed asynchronous error observed by the background MQTT event loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MqttSessionError {
    DeveloperModeRequired(String),
    TlsPinMismatch { expected: String, actual: String },
    ProtocolError(String),
}

/// Validated configuration for `BambuMqttClient`.
///
/// Accepts strictly `LanSocketAddr` so dialing public IPs, CGNAT, or DNS hostnames
/// is impossible by construction.
#[derive(Debug, Clone)]
pub struct BambuMqttConfig {
    pub addr: LanSocketAddr,
    pub serial: String,
    pub model: PrinterModel,
    pub tls_cert_sha256: Option<String>,
    pub keep_alive_secs: u64,
    pub initial_reconnect_backoff_ms: u64,
    pub max_reconnect_backoff_ms: u64,
}

impl BambuMqttConfig {
    /// Validates serial and optional SHA-256 TLS pin up front before creating a client.
    pub fn new(
        addr: LanSocketAddr,
        serial: impl Into<String>,
        model: PrinterModel,
        tls_cert_sha256: Option<String>,
    ) -> Result<Self, PrintError> {
        let serial = serial.into();
        validate_printer_serial(&serial)?;
        if let Some(ref pin) = tls_cert_sha256 {
            let _ = parse_sha256_hex(pin)?;
        }

        Ok(Self {
            addr,
            serial,
            model,
            tls_cert_sha256,
            keep_alive_secs: MQTT_KEEP_ALIVE_SECS,
            initial_reconnect_backoff_ms: INITIAL_RECONNECT_BACKOFF_MS,
            max_reconnect_backoff_ms: MAX_RECONNECT_BACKOFF_MS,
        })
    }
}

struct ActiveSession {
    client: AsyncClient,
    verifier: Arc<PinnedLanCertVerifier>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

/// Async LAN-only Bambu Lab MQTT TLS (`:8883`) client with reconnect backoff, auto-`pushall`,
/// sparse delta telemetry publishing, and ACS/Developer Mode rejection detection.
pub struct BambuMqttClient {
    config: BambuMqttConfig,
    credentials: Arc<dyn CredentialStore>,
    report_topic: String,
    request_topic: String,
    sequence_id: Arc<AtomicU64>,
    telemetry_tx: watch::Sender<Option<PrinterTelemetry>>,
    error_tx: watch::Sender<Option<MqttSessionError>>,
    session: Mutex<Option<ActiveSession>>,
}

impl fmt::Debug for BambuMqttClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BambuMqttClient")
            .field("addr", &self.config.addr)
            .field("serial", &self.config.serial)
            .field("model", &self.config.model)
            .finish_non_exhaustive()
    }
}

impl BambuMqttClient {
    /// Creates a new disconnected `BambuMqttClient` with validated config and credential store.
    pub fn new(
        config: BambuMqttConfig,
        credentials: Arc<dyn CredentialStore>,
    ) -> Result<Self, PrintError> {
        let report_topic = report_topic(&config.serial)?;
        let request_topic = request_topic(&config.serial)?;
        if let Some(ref pin) = config.tls_cert_sha256 {
            let _ = parse_sha256_hex(pin)?;
        }

        let (telemetry_tx, _) = watch::channel(None);
        let (error_tx, _) = watch::channel(None);

        Ok(Self {
            config,
            credentials,
            report_topic,
            request_topic,
            sequence_id: Arc::new(AtomicU64::new(0)),
            telemetry_tx,
            error_tx,
            session: Mutex::new(None),
        })
    }

    /// Connects to the pinned LAN broker over TLS, verifies the certificate fingerprint,
    /// authenticates with `bblp` + Keychain `AccessCode`, subscribes to `device/<serial>/report`,
    /// immediately publishes `pushall`, and spawns the background event loop.
    pub async fn connect(&self) -> Result<(), PrintError> {
        if self.is_connected()? {
            return Ok(());
        }

        let access_code = self
            .credentials
            .get_access_code(&self.config.serial)?
            .ok_or_else(|| {
                PrintError::KeychainError(format!(
                    "missing LAN access code in credential store for printer '{}'",
                    self.config.serial
                ))
            })?;

        let verifier = Arc::new(PinnedLanCertVerifier::from_optional_pin(
            self.config.tls_cert_sha256.as_deref(),
        )?);
        let tls_config = build_lan_tls_config(Arc::clone(&verifier))?;

        let client_id = format!("owo-print-{}", self.config.serial);
        let mut mqtt_options = MqttOptions::new(
            client_id,
            self.config.addr.ip().to_string(),
            self.config.addr.port(),
        );
        mqtt_options.set_credentials(BAMBU_MQTT_USERNAME, access_code.expose_secret());
        drop(access_code);

        mqtt_options.set_keep_alive(Duration::from_secs(self.config.keep_alive_secs.max(1)));
        mqtt_options.set_max_packet_size(MQTT_MAX_PACKET_BYTES, MQTT_MAX_PACKET_BYTES);
        mqtt_options.set_transport(Transport::tls_with_config(TlsConfiguration::Rustls(
            tls_config,
        )));

        let (client, mut eventloop) = AsyncClient::new(mqtt_options, MQTT_CHANNEL_CAPACITY);

        // Perform initial handshake synchronously so TLS pin mismatches and auth errors fail fast.
        await_initial_connack(&mut eventloop, &verifier).await?;

        // Subscribe to report topic and immediately trigger full state push (`pushall`).
        subscribe_and_pushall(
            &client,
            &self.report_topic,
            &self.request_topic,
            &self.sequence_id,
            &self.config.model,
        )
        .await?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = spawn_event_loop(EventLoopContext {
            eventloop,
            client: client.clone(),
            verifier: Arc::clone(&verifier),
            report_topic: self.report_topic.clone(),
            request_topic: self.request_topic.clone(),
            model: self.config.model.clone(),
            sequence_id: Arc::clone(&self.sequence_id),
            telemetry_tx: self.telemetry_tx.clone(),
            error_tx: self.error_tx.clone(),
            shutdown_rx,
            initial_backoff_ms: self.config.initial_reconnect_backoff_ms.max(1),
            max_backoff_ms: self
                .config
                .max_reconnect_backoff_ms
                .max(self.config.initial_reconnect_backoff_ms.max(1)),
        });

        let mut guard = self.session.lock().map_err(|_| {
            PrintError::ProtocolError("MQTT client session lock poisoned".to_owned())
        })?;
        *guard = Some(ActiveSession {
            client,
            verifier,
            shutdown_tx,
            task,
        });

        Ok(())
    }

    /// Cleanly disconnects from the LAN broker and terminates the background event loop.
    pub async fn disconnect(&self) -> Result<(), PrintError> {
        let active = {
            let mut guard = self.session.lock().map_err(|_| {
                PrintError::ProtocolError("MQTT client session lock poisoned".to_owned())
            })?;
            guard.take()
        };

        if let Some(session) = active {
            session.shutdown_tx.send_replace(true);
            let _ = session.client.disconnect().await;
            session.task.abort();
            let _ = session.task.await;
        }

        Ok(())
    }

    /// Returns a watch receiver yielding the latest merged `PrinterTelemetry` snapshot.
    #[must_use]
    pub fn telemetry_receiver(&self) -> watch::Receiver<Option<PrinterTelemetry>> {
        self.telemetry_tx.subscribe()
    }

    /// Returns a watch receiver yielding typed asynchronous session errors (such as ACS
    /// `DeveloperModeRequired` rejections or mid-session `TlsPinMismatch`).
    #[must_use]
    pub fn error_receiver(&self) -> watch::Receiver<Option<MqttSessionError>> {
        self.error_tx.subscribe()
    }

    /// Returns the verified or TOFU-captured lowercase SHA-256 certificate fingerprint hex.
    #[must_use]
    pub fn captured_tls_fingerprint(&self) -> Option<String> {
        let guard = self.session.lock().ok()?;
        guard
            .as_ref()
            .and_then(|s| s.verifier.captured_fingerprint_hex())
    }

    /// Validates pre-flight safety invariants and publishes a typed command to
    /// `device/<serial>/request` (QoS 0).
    pub async fn send_command(&self, cmd: PrinterCommand) -> Result<(), PrintError> {
        let client = {
            let guard = self.session.lock().map_err(|_| {
                PrintError::ProtocolError("MQTT client session lock poisoned".to_owned())
            })?;
            guard.as_ref().map(|s| s.client.clone()).ok_or_else(|| {
                PrintError::ProtocolError("MQTT client is not connected".to_owned())
            })?
        };

        let current_telemetry = self.telemetry_tx.borrow().clone();

        // Fail closed if caller requests AMS slot mapping before live AMS topology is known.
        if let PrinterCommand::StartProjectFile(ref req) = cmd
            && req.ams_mapping.is_some()
            && current_telemetry.is_none()
        {
            return Err(PrintError::InvalidAmsMapping(
                "cannot validate ams_mapping before initial printer telemetry is received"
                    .to_owned(),
            ));
        }

        let seq = next_sequence_id(&self.sequence_id);
        let payload =
            build_command_bytes(&cmd, seq, &self.config.model, current_telemetry.as_ref())?;

        client
            .publish(&self.request_topic, QoS::AtMostOnce, false, payload)
            .await
            .map_err(|err| PrintError::ProtocolError(format!("MQTT publish failed: {err}")))
    }

    fn is_connected(&self) -> Result<bool, PrintError> {
        let guard = self.session.lock().map_err(|_| {
            PrintError::ProtocolError("MQTT client session lock poisoned".to_owned())
        })?;
        Ok(guard.is_some())
    }
}

impl Drop for BambuMqttClient {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.session.lock()
            && let Some(session) = guard.take()
        {
            session.shutdown_tx.send_replace(true);
            session.task.abort();
        }
    }
}

struct EventLoopContext {
    eventloop: EventLoop,
    client: AsyncClient,
    verifier: Arc<PinnedLanCertVerifier>,
    report_topic: String,
    request_topic: String,
    model: PrinterModel,
    sequence_id: Arc<AtomicU64>,
    telemetry_tx: watch::Sender<Option<PrinterTelemetry>>,
    error_tx: watch::Sender<Option<MqttSessionError>>,
    shutdown_rx: watch::Receiver<bool>,
    initial_backoff_ms: u64,
    max_backoff_ms: u64,
}

async fn await_initial_connack(
    eventloop: &mut EventLoop,
    verifier: &PinnedLanCertVerifier,
) -> Result<(), PrintError> {
    let connect_future = async {
        loop {
            match eventloop.poll().await {
                Ok(Event::Incoming(Packet::ConnAck(ack))) => {
                    if ack.code == ConnectReturnCode::Success {
                        return Ok(());
                    }
                    return Err(PrintError::ProtocolError(format!(
                        "MQTT broker rejected connection: {:?}",
                        ack.code
                    )));
                }
                Ok(_) => {}
                Err(err) => {
                    if let Some(mismatch) = verifier.last_mismatch() {
                        return Err(PrintError::TlsPinMismatch {
                            expected: mismatch.expected,
                            actual: mismatch.actual,
                        });
                    }
                    return Err(PrintError::ProtocolError(format!(
                        "MQTT TLS connection failed: {err}"
                    )));
                }
            }
        }
    };

    timeout(
        Duration::from_secs(INITIAL_CONNECT_TIMEOUT_SECS),
        connect_future,
    )
    .await
    .map_err(|_| PrintError::ProtocolError("timed out waiting for MQTT CONNACK".to_owned()))?
}

async fn subscribe_and_pushall(
    client: &AsyncClient,
    report_topic: &str,
    request_topic: &str,
    sequence_id: &AtomicU64,
    model: &PrinterModel,
) -> Result<(), PrintError> {
    client
        .subscribe(report_topic, QoS::AtMostOnce)
        .await
        .map_err(|err| PrintError::ProtocolError(format!("MQTT subscribe failed: {err}")))?;

    let seq = next_sequence_id(sequence_id);
    let pushall_bytes = build_command_bytes(&PrinterCommand::PushAll, seq, model, None)?;
    client
        .publish(request_topic, QoS::AtMostOnce, false, pushall_bytes)
        .await
        .map_err(|err| PrintError::ProtocolError(format!("MQTT pushall publish failed: {err}")))?;

    Ok(())
}

fn spawn_event_loop(mut ctx: EventLoopContext) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut backoff_ms = ctx.initial_backoff_ms;

        loop {
            if *ctx.shutdown_rx.borrow() {
                break;
            }

            let poll_result = tokio::select! {
                _ = ctx.shutdown_rx.changed() => {
                    if *ctx.shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = ctx.eventloop.poll() => res,
            };

            match poll_result {
                Ok(Event::Incoming(Packet::ConnAck(ack))) => {
                    backoff_ms = ctx.initial_backoff_ms;
                    if ack.code == ConnectReturnCode::Success {
                        if let Err(err) = subscribe_and_pushall(
                            &ctx.client,
                            &ctx.report_topic,
                            &ctx.request_topic,
                            &ctx.sequence_id,
                            &ctx.model,
                        )
                        .await
                        {
                            ctx.error_tx
                                .send_replace(Some(MqttSessionError::ProtocolError(
                                    err.to_string(),
                                )));
                        }
                    } else {
                        ctx.error_tx
                            .send_replace(Some(MqttSessionError::ProtocolError(format!(
                                "MQTT broker rejected reconnect: {:?}",
                                ack.code
                            ))));
                    }
                }
                Ok(Event::Incoming(Packet::Publish(publish))) => {
                    backoff_ms = ctx.initial_backoff_ms;
                    if publish.topic != ctx.report_topic {
                        continue;
                    }
                    let prev = ctx.telemetry_tx.borrow().clone();
                    match apply_report_patch(prev.as_ref(), &publish.payload) {
                        Ok(ReportOutcome::TelemetryUpdated(updated)) => {
                            ctx.telemetry_tx.send_replace(Some(*updated));
                        }
                        Ok(ReportOutcome::CommandAck { .. } | ReportOutcome::Ignored) => {}
                        Err(PrintError::DeveloperModeRequired(msg)) => {
                            ctx.error_tx
                                .send_replace(Some(MqttSessionError::DeveloperModeRequired(msg)));
                        }
                        Err(err) => {
                            ctx.error_tx
                                .send_replace(Some(MqttSessionError::ProtocolError(
                                    err.to_string(),
                                )));
                        }
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    if let Some(mismatch) = ctx.verifier.last_mismatch() {
                        ctx.error_tx
                            .send_replace(Some(MqttSessionError::TlsPinMismatch {
                                expected: mismatch.expected,
                                actual: mismatch.actual,
                            }));
                        // Fail closed: never keep retrying against a mismatched certificate.
                        break;
                    }

                    ctx.error_tx
                        .send_replace(Some(MqttSessionError::ProtocolError(format!(
                            "MQTT connection interrupted: {err}"
                        ))));

                    let delay = Duration::from_millis(backoff_ms);
                    backoff_ms = backoff_ms.saturating_mul(2).min(ctx.max_backoff_ms);

                    tokio::select! {
                        _ = ctx.shutdown_rx.changed() => {
                            if *ctx.shutdown_rx.borrow() {
                                break;
                            }
                        }
                        _ = sleep(delay) => {}
                    }
                }
            }
        }
    })
}

fn next_sequence_id(counter: &AtomicU64) -> u64 {
    counter.fetch_add(1, Ordering::Relaxed).saturating_add(1)
}
