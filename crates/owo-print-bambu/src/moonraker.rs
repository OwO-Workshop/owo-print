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
    CameraFrameStream, CredentialStore, GcodeState, LanGuard, LanSocketAddr, NozzleState,
    PrintError, PrinterBackend, PrinterBackendKind, PrinterCommand, PrinterProfile,
    PrinterTelemetry, ProgressCallback, UploadTarget, UploadedProjectFile,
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
use zeroize::Zeroizing;

use crate::tls::{PinnedLanCertVerifier, build_lan_tls_config};
use crate::transport::map_tls_error;

/// Moonraker's default `[server] ssl_port`. The print schema has no Moonraker port field.
pub const MOONRAKER_TLS_PORT: u16 = 7130;

/// Largest Moonraker response accepted, headers included.
pub const MOONRAKER_MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Longest G-code line sent through `SendGcodeLine`.
pub const MOONRAKER_MAX_GCODE_BYTES: usize = 1024;

/// Bound on connect, handshake, and the whole request/response exchange.
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// How often the background task refreshes telemetry while connected.
const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// The printer objects telemetry is built from.
const QUERY_PATH: &str =
    "/printer/objects/query?webhooks&print_stats&heater_bed&extruder&virtual_sdcard";

/// A Klipper printer on the LAN, reached only through Moonraker over pinned TLS.
///
/// The optional Moonraker API key is read from the `CredentialStore` per request and sent as
/// `X-Api-Key`; with none stored, requests carry no key (Moonraker `trusted_clients`).
pub struct MoonrakerBackend {
    inner: Arc<Inner>,
    /// Background telemetry poller while connected.
    poller: Mutex<Option<JoinHandle<()>>>,
}

struct Inner {
    addr: LanSocketAddr,
    /// Credential-store key for the API key: `keychain_account`, else the serial.
    account: String,
    credentials: Arc<dyn CredentialStore>,
    /// One verifier per backend, so a TOFU pin holds for the backend's lifetime.
    verifier: Arc<PinnedLanCertVerifier>,
    tls: Arc<ClientConfig>,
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
    /// Opens no connection.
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

    fn poller(&self) -> std::sync::MutexGuard<'_, Option<JoinHandle<()>>> {
        self.poller.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Inner {
    /// Queries the printer objects and publishes the mapped, freshly stamped snapshot.
    async fn poll(&self) -> Result<(), PrintError> {
        let result = self.request("GET", QUERY_PATH, None).await?;
        let mut telemetry = map_moonraker_status(&result["status"]);
        telemetry.stamp_received();
        self.telemetry.send_replace(Some(telemetry));
        Ok(())
    }

    /// Runs one Klipper G-code script through `/printer/gcode/script`.
    async fn script(&self, script: &str) -> Result<(), PrintError> {
        let body = json!({ "script": script });
        self.request("POST", "/printer/gcode/script", Some(&body))
            .await
            .map(|_| ())
    }

    /// One HTTPS request on a fresh `Connection: close` session; returns the JSON `result`.
    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, PrintError> {
        let body = body.map(Value::to_string).unwrap_or_default();
        let key = self.credentials.get_access_code(&self.account)?;
        let mut head = Zeroizing::new(format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\nContent-Length: {}\r\n",
            self.addr,
            body.len()
        ));
        if !body.is_empty() {
            head.push_str("Content-Type: application/json\r\n");
        }
        if let Some(key) = &key {
            head.push_str("X-Api-Key: ");
            head.push_str(key.expose_secret());
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        head.push_str(&body);

        let exchange = async {
            let tcp = TcpStream::connect(self.addr.to_socket_addr()).await?;
            let name = ServerName::IpAddress(IpAddr::V4(self.addr.ip().addr()).into());
            let mut tls = TlsConnector::from(Arc::clone(&self.tls))
                .connect(name, tcp)
                .await
                .map_err(|err| map_tls_error(&self.verifier, "Moonraker TLS handshake", err))?;
            tls.write_all(head.as_bytes()).await?;
            tls.flush().await?;
            read_response(&mut tls).await
        };
        timeout(IO_TIMEOUT, exchange).await.map_err(|_| {
            PrintError::ProtocolError(format!("Moonraker request to {} timed out", self.addr))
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
        if buf.len() + n > MOONRAKER_MAX_RESPONSE_BYTES {
            return Err(PrintError::ProtocolError(format!(
                "Moonraker response exceeds {MOONRAKER_MAX_RESPONSE_BYTES} bytes"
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
            let parsed = value
                .trim()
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
pub fn map_moonraker_status(status: &Value) -> PrinterTelemetry {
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
            // Bambu reports FAILED after a cancel too.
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
    if line.len() > MOONRAKER_MAX_GCODE_BYTES {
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
        self.inner.poll().await?;
        let inner = Arc::clone(&self.inner);
        let handle = tokio::spawn(async move {
            loop {
                tokio::time::sleep(POLL_INTERVAL).await;
                // A failed poll keeps the last snapshot: its received_at ages past
                // MAX_TELEMETRY_AGE, so approvals fail closed until polls succeed again.
                let _ = inner.poll().await;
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

    fn telemetry_receiver(&self) -> watch::Receiver<Option<PrinterTelemetry>> {
        self.inner.telemetry.subscribe()
    }

    async fn send_command(&self, cmd: PrinterCommand) -> Result<(), PrintError> {
        let post = |path: &'static str| async move {
            self.inner.request("POST", path, None).await.map(|_| ())
        };
        match cmd {
            PrinterCommand::PushAll => self.inner.poll().await,
            PrinterCommand::Pause => post("/printer/print/pause").await,
            PrinterCommand::Resume => post("/printer/print/resume").await,
            PrinterCommand::Stop => post("/printer/print/cancel").await,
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

    async fn upload_3mf(
        &self,
        _local_path: &Path,
        _target: UploadTarget,
        _on_progress: ProgressCallback,
    ) -> Result<UploadedProjectFile, PrintError> {
        Err(not_implemented("file upload (OwO-Workshop/owo-print#81)"))
    }

    async fn start_camera_stream(&self) -> Result<CameraFrameStream, PrintError> {
        Err(not_implemented("camera (OwO-Workshop/owo-print#82)"))
    }
}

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
        ] {
            assert!(
                parse_response(&raw).is_err(),
                "{}",
                String::from_utf8_lossy(&raw)
            );
        }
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
        assert!(gcode_line(&"G".repeat(MOONRAKER_MAX_GCODE_BYTES + 1), true, None).is_err());
    }
}
