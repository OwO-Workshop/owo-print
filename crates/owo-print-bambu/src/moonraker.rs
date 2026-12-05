// SPDX-License-Identifier: Apache-2.0

//! `MoonrakerBackend`: LAN-only Klipper printer behind Moonraker's HTTPS API (`ssl_port`,
//! default `:7130`). TLS only, pinned by `PinnedLanCertVerifier`; plain HTTP is never spoken,
//! because the security policy requires TLS for every printer connection.

use std::fmt;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use owo_print_core::{
    AccessCode, CameraFrameStream, CredentialStore, GcodeState, LanGuard, LanSocketAddr,
    MAX_GCODE_LINE_BYTES, NozzleState, PrintError, PrinterBackend, PrinterBackendKind,
    PrinterCommand, PrinterProfile, PrinterTelemetry, ProgressCallback, UploadTarget,
    UploadedProjectFile,
};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::tls::{PinnedLanCertVerifier, build_lan_tls_config};
use crate::transport::map_tls_error;

/// Moonraker's default `[server] ssl_port`. The print schema has no Moonraker port field.
pub const MOONRAKER_TLS_PORT: u16 = 7130;

/// Largest Moonraker response accepted, headers included.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Bound on connect, handshake and sending a request, and on a telemetry poll's answer.
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a command may run before Moonraker answers: it replies only once Klipper has
/// finished the script, and homing or heat-and-wait takes minutes.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(300);

/// How often the background task refreshes telemetry while connected.
const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// The printer objects telemetry is built from.
const QUERY_PATH: &str =
    "/printer/objects/query?webhooks&print_stats&heater_bed&extruder&virtual_sdcard";

/// A Klipper printer on the LAN, reached only through Moonraker over pinned TLS.
///
/// The optional Moonraker API key is read from the `CredentialStore` (once per connect for the
/// poller, once per command) and sent as `X-Api-Key`; with none stored, requests carry no key
/// (Moonraker `trusted_clients`).
pub struct MoonrakerBackend {
    /// State shared with the poller task, which outlives any one `&self` borrow.
    inner: Arc<Inner>,
    /// Background telemetry poller while connected; `None` before connect and after disconnect.
    poller: Mutex<Option<JoinHandle<()>>>,
}

/// Everything a request needs: where, which key, how to verify, where telemetry goes.
struct Inner {
    /// Moonraker's TLS address, already through `LanGuard`.
    addr: LanSocketAddr,
    /// Credential-store key for the API key: `keychain_account`, else the serial.
    account: String,
    /// Where the optional API key lives (Keychain in production).
    credentials: Arc<dyn CredentialStore>,
    /// One verifier per backend, so a TOFU pin holds for the backend's lifetime.
    verifier: Arc<PinnedLanCertVerifier>,
    /// Client config built once around `verifier`, with zero WebPKI roots.
    tls: Arc<ClientConfig>,
    /// Latest stamped snapshot; `None` until the first poll and after disconnect.
    telemetry: watch::Sender<Option<PrinterTelemetry>>,
}

impl fmt::Debug for MoonrakerBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MoonrakerBackend")
            .field("addr", &self.inner.addr.to_string())
            .field("account", &self.inner.account)
            .field("verifier", &self.inner.verifier)
            .finish_non_exhaustive()
    }
}

impl MoonrakerBackend {
    /// A backend for Moonraker at `addr`, pinned to `pin_sha256_hex` or TOFU when `None`.
    /// Opens no connection. Fails with `ConfigError` for a malformed pin.
    pub fn new(
        addr: LanSocketAddr,
        account: String,
        pin_sha256_hex: Option<&str>,
        credentials: Arc<dyn CredentialStore>,
    ) -> Result<Self, PrintError> {
        let verifier = Arc::new(PinnedLanCertVerifier::from_optional_pin(pin_sha256_hex)?);
        let tls = build_lan_tls_config(Arc::clone(&verifier))?;
        Ok(Self {
            inner: Arc::new(Inner {
                addr,
                account,
                credentials,
                verifier,
                tls,
                telemetry: watch::channel(None).0,
            }),
            poller: Mutex::new(None),
        })
    }

    /// Builds the backend for a `klipper-moonraker` profile on `MOONRAKER_TLS_PORT`, the
    /// address re-checked by `LanGuard::strict()`. Fails with `ConfigError` for other kinds.
    pub fn from_profile(
        profile: &PrinterProfile,
        credentials: Arc<dyn CredentialStore>,
    ) -> Result<Self, PrintError> {
        if profile.backend != PrinterBackendKind::KlipperMoonraker {
            return Err(PrintError::ConfigError(format!(
                "printer '{}' is not a klipper-moonraker printer",
                profile.id
            )));
        }
        let addr = LanGuard::strict().socket_addr(profile.lan_ip, MOONRAKER_TLS_PORT)?;
        let account = profile
            .keychain_account
            .clone()
            .unwrap_or_else(|| profile.serial.clone());
        Self::new(
            addr,
            account,
            profile.tls_cert_sha256.as_deref(),
            credentials,
        )
    }

    /// Whether this backend can carry `cmd` today; staging refuses the rest so no card is
    /// approved only to fail at dispatch.
    #[must_use]
    pub fn supports(cmd: &PrinterCommand) -> bool {
        matches!(
            cmd,
            PrinterCommand::PushAll
                | PrinterCommand::Pause
                | PrinterCommand::Resume
                | PrinterCommand::Stop
                | PrinterCommand::SetBedTemp { .. }
                | PrinterCommand::SetNozzleTemp { .. }
                | PrinterCommand::SendGcodeLine { .. }
        )
    }

    /// The poller slot, recovering a poisoned lock (it only holds a task handle).
    fn poller(&self) -> std::sync::MutexGuard<'_, Option<JoinHandle<()>>> {
        self.poller.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Inner {
    /// The stored API key, if any; fails with the store's `KeychainError`.
    fn key(&self) -> Result<Option<AccessCode>, PrintError> {
        self.credentials.get_access_code(&self.account)
    }

    /// Queries the printer objects and publishes the mapped, freshly stamped snapshot.
    async fn poll(&self, key: Option<&AccessCode>) -> Result<(), PrintError> {
        let result = self
            .request(key, "GET", QUERY_PATH, None, IO_TIMEOUT)
            .await?;
        let mut telemetry = map_moonraker_status(&result["status"]);
        telemetry.stamp_received();
        self.telemetry.send_replace(Some(telemetry));
        Ok(())
    }

    /// POSTs one command, with a fresh key lookup and the long command wait.
    async fn post(&self, path: &str, body: Option<&Value>) -> Result<(), PrintError> {
        let key = self.key()?;
        self.request(key.as_ref(), "POST", path, body, COMMAND_TIMEOUT)
            .await
            .map(|_| ())
    }

    /// Runs one Klipper G-code script through `/printer/gcode/script`.
    async fn script(&self, script: &str) -> Result<(), PrintError> {
        self.post("/printer/gcode/script", Some(&json!({ "script": script })))
            .await
    }

    /// One HTTPS request on a fresh `Connection: close` session; returns the JSON `result`.
    /// Connect, handshake and send are bounded by `IO_TIMEOUT`, the answer by `wait`.
    async fn request(
        &self,
        key: Option<&AccessCode>,
        method: &str,
        path: &str,
        body: Option<&Value>,
        wait: Duration,
    ) -> Result<Value, PrintError> {
        let body = body.map(Value::to_string).unwrap_or_default();
        let content_type = if body.is_empty() {
            ""
        } else {
            "Content-Type: application/json\r\n"
        };
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\nContent-Length: {}\r\n{content_type}",
            self.addr,
            body.len()
        );
        let timed_out = |what: &str| {
            PrintError::ProtocolError(format!("Moonraker {what} at {} timed out", self.addr))
        };

        let send = async {
            let tcp = TcpStream::connect(self.addr.to_socket_addr()).await?;
            let name = ServerName::IpAddress(IpAddr::V4(self.addr.ip().addr()).into());
            let mut tls = TlsConnector::from(Arc::clone(&self.tls))
                .connect(name, tcp)
                .await
                .map_err(|err| map_tls_error(&self.verifier, "Moonraker TLS handshake", err))?;
            tls.write_all(head.as_bytes()).await?;
            // The key goes straight from the zeroizing AccessCode to the TLS writer, never into
            // a growable buffer whose freed copies would keep it.
            if let Some(key) = key {
                tls.write_all(b"X-Api-Key: ").await?;
                tls.write_all(key.expose_secret().as_bytes()).await?;
                tls.write_all(b"\r\n").await?;
            }
            tls.write_all(b"\r\n").await?;
            tls.write_all(body.as_bytes()).await?;
            tls.flush().await?;
            Ok::<_, PrintError>(tls)
        };
        let mut tls = timeout(IO_TIMEOUT, send)
            .await
            .map_err(|_| timed_out("connect or send"))??;
        timeout(wait, read_response(&mut tls)).await.map_err(|_| {
            PrintError::ProtocolError(format!(
                "{method} {path} was sent to Moonraker at {} but got no answer within {} s; \
                 its outcome is unknown, check the printer before retrying",
                self.addr,
                wait.as_secs()
            ))
        })?
    }
}

/// Reads until one full `Content-Length` response is buffered; a close before that fails.
async fn read_response<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<Value, PrintError> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    loop {
        if let Some(result) = parse_response(&buf)? {
            return Ok(result);
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(PrintError::ProtocolError(
                "Moonraker closed the connection before a full response".to_owned(),
            ));
        }
        if buf.len() + n > MAX_RESPONSE_BYTES {
            return Err(PrintError::ProtocolError(format!(
                "Moonraker response exceeds {MAX_RESPONSE_BYTES} bytes"
            )));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Parses a buffered HTTP/1.1 response: `Ok(None)` while incomplete, the JSON `result` on a
/// complete `200`, an error otherwise. Chunked or unframed bodies are refused.
fn parse_response(buf: &[u8]) -> Result<Option<Value>, PrintError> {
    let Some(head_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let bad = |what: &str| PrintError::ProtocolError(format!("Moonraker response: {what}"));
    let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| bad("non-UTF-8 headers"))?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.strip_prefix("HTTP/1.1 "))
        .and_then(|rest| rest.get(..3))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| bad("malformed status line"))?;
    let mut length = None;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| bad("malformed header"))?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(bad("chunked bodies are not accepted"));
        }
        if name.eq_ignore_ascii_case("content-length") {
            let value = value.trim();
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad("bad Content-Length"));
            }
            let parsed = value
                .parse::<usize>()
                .map_err(|_| bad("bad Content-Length"))?;
            if length.replace(parsed).is_some_and(|prev| prev != parsed) {
                return Err(bad("conflicting Content-Length"));
            }
        }
    }
    let length = length.ok_or_else(|| bad("missing Content-Length"))?;
    let body_start = head_end + 4;
    if buf.len() < body_start.saturating_add(length) {
        return Ok(None);
    }
    if status != 200 {
        return Err(PrintError::ProtocolError(format!(
            "Moonraker answered HTTP {status}"
        )));
    }
    let mut json: Value = serde_json::from_slice(&buf[body_start..body_start + length])
        .map_err(|_| bad("body is not JSON"))?;
    match json.get_mut("result") {
        Some(result) => Ok(Some(result.take())),
        None => Err(bad("no result field")),
    }
}

/// Maps a Moonraker `status` object (`webhooks`, `print_stats`, `heater_bed`, `extruder`,
/// `virtual_sdcard`) to `PrinterTelemetry`. Unstamped; missing fields stay `None`, and a
/// missing or unrecognised state reads `Unknown`, which the safety gates treat as busy.
#[must_use]
fn map_moonraker_status(status: &Value) -> PrinterTelemetry {
    let text = |v: &Value| v.as_str().map(str::to_owned);
    let temp = |v: &Value| v.as_f64().map(|t| t as f32);
    let count = |v: &Value| v.as_u64().and_then(|n| u32::try_from(n).ok());
    let print = &status["print_stats"];
    let gcode_state = match status["webhooks"]["state"].as_str() {
        Some("ready") => match print["state"].as_str() {
            Some("standby") => GcodeState::Idle,
            Some("printing") => GcodeState::Running,
            Some("paused") => GcodeState::Pause,
            Some("complete") => GcodeState::Finish,
            // Cancelled reads Failed because Bambu reports FAILED after a cancel too.
            Some("cancelled" | "error") => GcodeState::Failed,
            other => GcodeState::Unknown(other.unwrap_or("unknown").to_owned()),
        },
        Some("startup") => GcodeState::Prepare,
        Some("shutdown" | "error") => GcodeState::Failed,
        other => GcodeState::Unknown(other.unwrap_or("unknown").to_owned()),
    };
    let file = text(&print["filename"]).filter(|f| !f.is_empty());
    let extruder = &status["extruder"];
    let nozzles = match (temp(&extruder["temperature"]), temp(&extruder["target"])) {
        (Some(temp_c), target) => vec![NozzleState {
            index: 0,
            temp_c,
            target_temp_c: target.unwrap_or(0.0),
            nozzle_type: String::new(),
            nozzle_diameter_mm: 0.0,
            is_active: true,
        }],
        (None, _) => Vec::new(),
    };
    PrinterTelemetry {
        gcode_state,
        print_percent: status["virtual_sdcard"]["progress"]
            .as_f64()
            .map(|p| (p.clamp(0.0, 1.0) * 100.0).round() as u8),
        layer_num: count(&print["info"]["current_layer"]),
        total_layer_num: count(&print["info"]["total_layer"]),
        subtask_name: file.clone(),
        gcode_file: file,
        bed_temp_c: temp(&status["heater_bed"]["temperature"]),
        bed_target_temp_c: temp(&status["heater_bed"]["target"]),
        nozzles,
        ..PrinterTelemetry::default()
    }
}

/// One G-code line, trimmed of its trailing newline; refuses empty, multi-line, control
/// characters, oversize, and (unless `allow_while_running`) a busy or unreported printer.
fn gcode_line<'a>(
    gcode: &'a str,
    allow_while_running: bool,
    current: Option<&PrinterTelemetry>,
) -> Result<&'a str, PrintError> {
    let line = gcode.trim_end_matches(['\r', '\n']);
    let refuse = |why: &str| Err(PrintError::ProtocolError(format!("gcode_line {why}")));
    if line.trim().is_empty() {
        return refuse("must not be empty");
    }
    if line.len() > MAX_GCODE_LINE_BYTES {
        return refuse("is too long");
    }
    if line.chars().any(char::is_control) {
        return refuse("must be one line without control characters");
    }
    if !allow_while_running {
        match current.map(|t| &t.gcode_state) {
            Some(
                GcodeState::Idle | GcodeState::Pause | GcodeState::Finish | GcodeState::Failed,
            ) => {}
            _ => {
                return refuse(
                    "blocked while the printer is busy, unknown, or unreported unless allow_while_running is set",
                );
            }
        }
    }
    Ok(line)
}

/// The error for what this backend cannot do yet.
fn not_implemented(what: &str) -> PrintError {
    PrintError::NotImplemented(format!("klipper-moonraker backend: {what}"))
}

#[async_trait]
impl PrinterBackend for MoonrakerBackend {
    /// Fetches a first report, then polls every 2 s; a no-op while the poller runs.
    async fn connect(&self) -> Result<(), PrintError> {
        if self.poller().as_ref().is_some_and(|h| !h.is_finished()) {
            return Ok(());
        }
        let key = self.inner.key()?;
        self.inner.poll(key.as_ref()).await?;
        let inner = Arc::clone(&self.inner);
        let handle = tokio::spawn(async move {
            let mut failing = false;
            loop {
                tokio::time::sleep(POLL_INTERVAL).await;
                // A failed poll keeps the last snapshot: its received_at ages past
                // MAX_TELEMETRY_AGE, so approvals fail closed until polls succeed again.
                // Logged once per outage rather than every 2 s.
                match inner.poll(key.as_ref()).await {
                    Ok(()) if failing => {
                        failing = false;
                        eprintln!("owo-print: Moonraker at {} answering again", inner.addr);
                    }
                    Err(err) if !failing => {
                        failing = true;
                        eprintln!("owo-print: Moonraker poll at {} failed: {err}", inner.addr);
                    }
                    _ => {}
                }
            }
        });
        if let Some(old) = self.poller().replace(handle) {
            old.abort();
        }
        Ok(())
    }

    /// Stops the poller and clears telemetry.
    async fn disconnect(&self) -> Result<(), PrintError> {
        if let Some(handle) = self.poller().take() {
            handle.abort();
        }
        self.inner.telemetry.send_replace(None);
        Ok(())
    }

    /// Subscribes to the poller's snapshots.
    fn telemetry_receiver(&self) -> watch::Receiver<Option<PrinterTelemetry>> {
        self.inner.telemetry.subscribe()
    }

    /// Sends one command without needing `connect`; each call opens its own session.
    ///
    /// Fails with `NotImplemented` for what [`MoonrakerBackend::supports`] rejects, with
    /// `ProtocolError` for a refused G-code line (nothing sent), an HTTP error, or no answer in
    /// time (sent, outcome unknown), and with `TlsPinMismatch` on a changed certificate.
    async fn send_command(&self, cmd: PrinterCommand) -> Result<(), PrintError> {
        match cmd {
            PrinterCommand::PushAll => self.inner.poll(self.inner.key()?.as_ref()).await,
            PrinterCommand::Pause => self.inner.post("/printer/print/pause", None).await,
            PrinterCommand::Resume => self.inner.post("/printer/print/resume", None).await,
            PrinterCommand::Stop => self.inner.post("/printer/print/cancel", None).await,
            PrinterCommand::SetBedTemp { target_c } => {
                self.inner
                    .script(&format!(
                        "SET_HEATER_TEMPERATURE HEATER=heater_bed TARGET={target_c}"
                    ))
                    .await
            }
            PrinterCommand::SetNozzleTemp {
                extruder_index,
                target_c,
            } => {
                // Klipper names the first extruder `extruder`, then `extruder1`, `extruder2`...
                let heater = match extruder_index {
                    0 => "extruder".to_owned(),
                    n => format!("extruder{n}"),
                };
                self.inner
                    .script(&format!(
                        "SET_HEATER_TEMPERATURE HEATER={heater} TARGET={target_c}"
                    ))
                    .await
            }
            PrinterCommand::SendGcodeLine {
                gcode,
                allow_while_running,
            } => {
                let current = self.inner.telemetry.borrow().clone();
                let line = gcode_line(&gcode, allow_while_running, current.as_ref())?;
                self.inner.script(line).await
            }
            PrinterCommand::StartProjectFile(_) => Err(not_implemented(
                "starting a print (OwO-Workshop/owo-print#81)",
            )),
            PrinterCommand::SetChamberTemp { .. } => Err(not_implemented("chamber temperature")),
            PrinterCommand::SetLight { .. } => Err(not_implemented("lights")),
            PrinterCommand::SetSpeedProfile(_) => Err(not_implemented("speed profiles")),
        }
    }

    /// Always `NotImplemented` until #81; staging refuses uploads for Klipper first.
    async fn upload_3mf(
        &self,
        _local_path: &Path,
        _target: UploadTarget,
        _on_progress: ProgressCallback,
    ) -> Result<UploadedProjectFile, PrintError> {
        Err(not_implemented("file upload (OwO-Workshop/owo-print#81)"))
    }

    /// Always `NotImplemented` until #82.
    async fn start_camera_stream(&self) -> Result<CameraFrameStream, PrintError> {
        Err(not_implemented("camera (OwO-Workshop/owo-print#82)"))
    }

    /// Always `NotImplemented` until #81.
    async fn list_files(&self) -> Result<Vec<String>, PrintError> {
        Err(not_implemented("file listing (OwO-Workshop/owo-print#81)"))
    }
}

/// Stops the poller, which would otherwise keep polling with no backend to read it.
impl Drop for MoonrakerBackend {
    fn drop(&mut self) {
        if let Some(handle) = self.poller().take() {
            handle.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(head: &str, body: &str) -> Vec<u8> {
        format!("{head}\r\n\r\n{body}").into_bytes()
    }

    #[test]
    fn parse_response_waits_for_the_full_body_and_returns_result() -> Result<(), PrintError> {
        let full = response(
            "HTTP/1.1 200 OK\r\nContent-Length: 15",
            r#"{"result":"ok"}"#,
        );
        assert_eq!(parse_response(&full[..10])?, None);
        assert_eq!(parse_response(&full[..full.len() - 1])?, None);
        assert_eq!(parse_response(&full)?, Some(json!("ok")));
        Ok(())
    }

    #[test]
    fn parse_response_refuses_unframed_chunked_and_error_responses() {
        for raw in [
            response("HTTP/1.1 200 OK", "{}"),
            response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked", "2\r\n{}"),
            response(
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3",
                "{}",
            ),
            response("HTTP/1.1 401 Unauthorized\r\nContent-Length: 2", "{}"),
            response("HTTP/1.1 200 OK\r\nContent-Length: 2", "{}"),
            response("HTTP/1.1 200 OK\r\nContent-Length: 3", "nop"),
            response("ICY 200 OK\r\nContent-Length: 2", "{}"),
            response("HTTP/1.1 200 OK\r\nContent-Length: +2", "{}"),
        ] {
            assert!(
                parse_response(&raw).is_err(),
                "{}",
                String::from_utf8_lossy(&raw)
            );
        }
    }

    #[tokio::test]
    async fn read_response_stops_at_the_size_cap() {
        let mut big = b"HTTP/1.1 200 OK\r\nContent-Length: 9999999\r\n\r\n".to_vec();
        big.resize(MAX_RESPONSE_BYTES + 10, b'a');
        let err = read_response(&mut big.as_slice()).await.err();
        assert!(
            err.as_ref()
                .is_some_and(|e| e.to_string().contains("exceeds")),
            "{err:?}"
        );
    }

    #[test]
    fn status_maps_every_klipper_state() {
        let state = |webhooks: &str, print: &str| {
            map_moonraker_status(&json!({
                "webhooks": { "state": webhooks },
                "print_stats": { "state": print }
            }))
            .gcode_state
        };
        assert_eq!(state("ready", "standby"), GcodeState::Idle);
        assert_eq!(state("ready", "printing"), GcodeState::Running);
        assert_eq!(state("ready", "paused"), GcodeState::Pause);
        assert_eq!(state("ready", "complete"), GcodeState::Finish);
        assert_eq!(state("ready", "cancelled"), GcodeState::Failed);
        assert_eq!(state("ready", "error"), GcodeState::Failed);
        assert_eq!(state("startup", "standby"), GcodeState::Prepare);
        assert_eq!(state("shutdown", "printing"), GcodeState::Failed);
        assert_eq!(state("error", "standby"), GcodeState::Failed);
        assert_eq!(
            state("ready", "weird"),
            GcodeState::Unknown("weird".to_owned())
        );
        let empty = map_moonraker_status(&json!({}));
        assert_eq!(empty.gcode_state, GcodeState::Unknown("unknown".to_owned()));
        assert!(empty.nozzles.is_empty() && empty.print_percent.is_none());
        assert!(empty.received_at.is_none(), "stamping is the poller's job");
    }

    #[test]
    fn gcode_line_guards_match_the_bambu_rules() {
        let idle = PrinterTelemetry::default();
        assert_eq!(gcode_line("G28\r\n", false, Some(&idle)).ok(), Some("G28"));
        assert!(gcode_line("G28", false, None).is_err());
        let running = PrinterTelemetry {
            gcode_state: GcodeState::Running,
            ..PrinterTelemetry::default()
        };
        assert!(gcode_line("G28", false, Some(&running)).is_err());
        assert!(gcode_line("G28", true, Some(&running)).is_ok());
        assert!(gcode_line("G28\nG1 X0", true, None).is_err());
        assert!(gcode_line("M117 \u{0}", true, None).is_err());
        assert!(gcode_line(&"G".repeat(MAX_GCODE_LINE_BYTES + 1), true, None).is_err());
    }
}
