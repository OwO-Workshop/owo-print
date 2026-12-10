// SPDX-License-Identifier: Apache-2.0

//! `MoonrakerBackend`: LAN-only Klipper printer behind Moonraker's HTTPS API (`ssl_port`,
//! default `:7130`): telemetry, commands, `.gcode` upload, print start, file listing and the
//! webcam's JPEG snapshots (its TLS front on the printer, same pin). TLS only, pinned by
//! `PinnedLanCertVerifier`; plain HTTP is never spoken, because the security policy requires
//! TLS for every printer connection.

use std::fmt;
use std::io::{Seek, SeekFrom};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use owo_print_core::{
    AccessCode, CameraFrame, CameraFrameFormat, CameraFrameStream, CredentialStore, GcodeState,
    LanGuard, LanSocketAddr, MAX_GCODE_LINE_BYTES, NozzleState, PrintError, PrinterBackend,
    PrinterBackendKind, PrinterCommand, PrinterProfile, PrinterTelemetry, ProgressCallback,
    UploadTarget, UploadedProjectFile,
};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::camera::{current_timestamp_ms, validate_jpeg_frame};
use crate::tls::{PinnedLanCertVerifier, build_lan_tls_config, lan_crypto_provider};
use crate::transport::{encode_hex_lower, map_handshake_error};

/// Moonraker's default `[server] ssl_port`. The print schema has no Moonraker port field.
pub const MOONRAKER_TLS_PORT: u16 = 7130;

/// Largest Moonraker response accepted, headers included.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Largest `.gcode` uploaded; the same cap as the staged copy of a sliced archive.
const MAX_GCODE_UPLOAD_BYTES: u64 = 512 * 1024 * 1024;

/// Longest remote `.gcode` name, matching the staging name rule.
const MAX_GCODE_NAME_BYTES: usize = 128;

/// Bound on connect, handshake and sending a request, and on a telemetry poll's answer.
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a command may run before Moonraker answers: it replies only once Klipper has
/// finished the script, and homing or heat-and-wait takes minutes.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(300);

/// The webcam's TLS front when the profile sets no `camera_port`: nginx's `listen 443 ssl`.
const WEBCAM_TLS_PORT: u16 = 443;

/// Largest webcam snapshot accepted, headers included: the schema's `camera_frame_max_bytes`
/// ceiling (8 MiB), so the daemon's own, smaller cap is what normally applies.
const MAX_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;

/// Bound on opening the camera (webcam lookup plus first snapshot): under the camera worker's
/// 8 s open wait, so its caller sees this error and hint rather than a bare timeout.
const CAMERA_OPEN_TIMEOUT: Duration = Duration::from_secs(7);

/// Gap between webcam snapshots while the camera worker keeps the stream open.
const SNAPSHOT_INTERVAL: Duration = Duration::from_secs(1);

/// Where every camera refusal points: plain-HTTP webcams are refused, not worked around.
const WEBCAM_TLS_HINT: &str = "Klipper webcams must be served over TLS by the printer itself, \
     with Moonraker's certificate; see README \"Klipper camera over TLS\"";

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
    /// Port of the webcam's TLS front on the same IP, for a relative snapshot URL.
    camera_port: u16,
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
    /// A backend for Moonraker at `addr`, pinned to `pin_sha256_hex` or TOFU when `None`, with
    /// its webcam's TLS front on `camera_port` of the same IP. Opens no connection. Fails with
    /// `ConfigError` for a malformed pin.
    pub fn new(
        addr: LanSocketAddr,
        camera_port: u16,
        account: String,
        pin_sha256_hex: Option<&str>,
        credentials: Arc<dyn CredentialStore>,
    ) -> Result<Self, PrintError> {
        let verifier = Arc::new(PinnedLanCertVerifier::from_optional_pin(pin_sha256_hex)?);
        let tls = build_lan_tls_config(Arc::clone(&verifier))?;
        Ok(Self {
            inner: Arc::new(Inner {
                addr,
                camera_port,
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
    /// address re-checked by `LanGuard::strict()`, with the webcam on `camera_port` (default
    /// `443`). Fails with `ConfigError` for other kinds.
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
            profile.camera_port.unwrap_or(WEBCAM_TLS_PORT),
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
                | PrinterCommand::StartProjectFile(_)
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
    ///
    /// Fails with `TlsPinMismatch` on a changed certificate, and with `ProtocolError` on a
    /// timeout, a non-2xx answer, or a body without `result`.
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
        let send = async {
            let mut tls = self.open(&head, key).await?;
            tls.write_all(body.as_bytes()).await?;
            tls.flush().await?;
            Ok::<_, PrintError>(tls)
        };
        let mut tls = timeout(IO_TIMEOUT, send)
            .await
            .map_err(|_| self.timed_out("connect or send"))??;
        let mut json = self.answer(&mut tls, method, path, wait).await?;
        json.get_mut("result")
            .map(Value::take)
            .ok_or_else(|| PrintError::ProtocolError("Moonraker response: no result field".into()))
    }

    /// Connects through the pinned verifier and writes `head` plus the optional `X-Api-Key`
    /// and the blank line that ends the headers; the caller sends the body.
    async fn open(
        &self,
        head: &str,
        key: Option<&AccessCode>,
    ) -> Result<TlsStream<TcpStream>, PrintError> {
        let tcp = TcpStream::connect(self.addr.to_socket_addr()).await?;
        let name = ServerName::IpAddress(IpAddr::V4(self.addr.ip().addr()).into());
        let mut tls = TlsConnector::from(Arc::clone(&self.tls))
            .connect(name, tcp)
            .await
            .map_err(|err| map_handshake_error("Moonraker TLS handshake", &err))?;
        tls.write_all(head.as_bytes()).await?;
        // The key goes straight from the zeroizing AccessCode to the TLS writer, never into
        // a growable buffer whose freed copies would keep it.
        if let Some(key) = key {
            tls.write_all(b"X-Api-Key: ").await?;
            tls.write_all(key.expose_secret().as_bytes()).await?;
            tls.write_all(b"\r\n").await?;
        }
        tls.write_all(b"\r\n").await?;
        Ok(tls)
    }

    /// Waits up to `wait` for the full JSON answer to a request already sent; past `wait` it
    /// fails with a `ProtocolError` saying the outcome is unknown, since the request went out.
    async fn answer(
        &self,
        tls: &mut TlsStream<TcpStream>,
        method: &str,
        path: &str,
        wait: Duration,
    ) -> Result<Value, PrintError> {
        timeout(wait, read_response(tls)).await.map_err(|_| {
            PrintError::ProtocolError(format!(
                "{method} {path} was sent to Moonraker at {} but got no answer within {} s; \
                 its outcome is unknown, check the printer before retrying",
                self.addr,
                wait.as_secs()
            ))
        })?
    }

    /// The error for a connect or send step that ran past `IO_TIMEOUT`.
    fn timed_out(&self, what: &str) -> PrintError {
        PrintError::ProtocolError(format!("Moonraker {what} at {} timed out", self.addr))
    }

    /// Streams all of `file` to `POST /server/files/upload` as `multipart/form-data` into the
    /// `gcodes` root under `name`, with a trailing `checksum` field so Moonraker rejects bytes
    /// that differ from what was sent. Returns the SHA-256 of the bytes sent.
    ///
    /// Fails before any socket opens on a bad name or local file; fails if the file grows or
    /// shrinks mid-upload, or Moonraker answers anything but the file it stored in `gcodes`.
    async fn upload(
        &self,
        mut file: std::fs::File,
        name: &str,
        on_progress: &ProgressCallback,
    ) -> Result<UploadedProjectFile, PrintError> {
        let name = gcode_name(name)?;
        let size = gcode_size(&mut file)?;
        let key = self.key()?;
        // Random, so a crafted file can't close its part early and add form fields; a chance
        // collision still fails closed on the checksum.
        let mut nonce = [0u8; 16];
        lan_crypto_provider()
            .secure_random
            .fill(&mut nonce)
            .map_err(|_| PrintError::ProtocolError("no randomness for the upload".to_owned()))?;
        let boundary = format!("owo-print-{}", encode_hex_lower(&nonce));
        let preamble = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"root\"\r\n\r\ngcodes\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n\
             Content-Type: application/octet-stream\r\n\r\n"
        );
        let trailer = |checksum: &str| {
            format!(
                "\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"checksum\"\r\n\r\n\
                 {checksum}\r\n--{boundary}--\r\n"
            )
        };
        let length = preamble.len() as u64 + size + trailer(&"0".repeat(64)).len() as u64;
        let path = "/server/files/upload";
        let head = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n\
             Content-Type: multipart/form-data; boundary={boundary}\r\nContent-Length: {length}\r\n",
            self.addr
        );
        let mut tls = timeout(IO_TIMEOUT, async {
            let mut tls = self.open(&head, key.as_ref()).await?;
            tls.write_all(preamble.as_bytes()).await?;
            Ok::<_, PrintError>(tls)
        })
        .await
        .map_err(|_| self.timed_out("connect or send"))??;

        let mut file = tokio::fs::File::from_std(file);
        let mut hasher = Sha256::new();
        let mut sent = 0u64;
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            let n = file.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            sent += n as u64;
            if sent > size {
                break;
            }
            let bytes = &chunk[..n];
            hasher.update(bytes);
            timeout(IO_TIMEOUT, tls.write_all(bytes))
                .await
                .map_err(|_| self.timed_out("upload"))??;
            on_progress(sent, size);
        }
        if sent != size {
            return Err(PrintError::ProtocolError(
                "the local .gcode changed size during the upload; nothing was stored".to_owned(),
            ));
        }
        let sha256_hex = encode_hex_lower(&hasher.finalize());
        timeout(IO_TIMEOUT, async {
            tls.write_all(trailer(&sha256_hex).as_bytes()).await?;
            tls.flush().await
        })
        .await
        .map_err(|_| self.timed_out("upload"))??;

        let reply = self.answer(&mut tls, "POST", path, COMMAND_TIMEOUT).await?;
        let item = &reply["item"];
        if item["root"] != "gcodes" || item["path"] != name {
            return Err(PrintError::ProtocolError(format!(
                "Moonraker stored the upload as {} in {}, not {name} in gcodes",
                item["path"], item["root"]
            )));
        }
        Ok(UploadedProjectFile {
            remote_path: name.to_owned(),
            project_url: format!("gcodes/{name}"),
            bytes_written: size,
            sha256_hex,
        })
    }
}

impl Inner {
    /// The first enabled webcam's snapshot address and path from `/server/webcams/list` (a
    /// webcam without an `enabled` field counts as enabled, as in Moonraker).
    ///
    /// A path (`/webcam/?action=snapshot`) is served on `camera_port`; an `https://` URL only
    /// on this printer's own IP. Fails closed on `http://` or any other scheme, a foreign or
    /// DNS host, userinfo, a bad port or path, or no enabled webcam.
    async fn webcam(&self) -> Result<(LanSocketAddr, String), PrintError> {
        let key = self.key()?;
        let list = self
            .request(
                key.as_ref(),
                "GET",
                "/server/webcams/list",
                None,
                IO_TIMEOUT,
            )
            .await?;
        let refuse = |why: String| PrintError::ProtocolError(format!("{why}; {WEBCAM_TLS_HINT}"));
        let url = list["webcams"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|cam| cam["enabled"].as_bool() != Some(false))
            .find_map(|cam| cam["snapshot_url"].as_str().filter(|u| !u.is_empty()))
            .ok_or_else(|| {
                refuse("Moonraker lists no enabled webcam with a snapshot_url".into())
            })?;
        // The URL comes from the printer: quoted and cut, so it can't smuggle control or bidi
        // characters into errors, cards and logs.
        let shown = format!("{:?}", url.chars().take(200).collect::<String>());
        let url = url.split('#').next().unwrap_or_default();
        let scheme_end = url.find("://").map(|at| at + 3);
        let (port, path) = match scheme_end {
            None if url.starts_with('/') && !url.starts_with("//") => {
                (self.camera_port, url.to_owned())
            }
            Some(end) if url[..end].eq_ignore_ascii_case("https://") => {
                let rest = &url[end..];
                let (authority, path) = rest.find('/').map_or((rest, "/"), |at| rest.split_at(at));
                if authority.contains('@') {
                    return Err(refuse(format!("webcam URL {shown} carries credentials")));
                }
                let (host, port) = authority.split_once(':').unwrap_or((authority, ""));
                let port =
                    match port {
                        "" => WEBCAM_TLS_PORT,
                        digits if digits.bytes().all(|b| b.is_ascii_digit()) => digits
                            .parse::<u16>()
                            .map_err(|_| refuse(format!("bad webcam port in {shown}")))?,
                        _ => return Err(refuse(format!("bad webcam port in {shown}"))),
                    };
                if host.parse::<std::net::Ipv4Addr>().ok() != Some(self.addr.ip().addr()) {
                    return Err(refuse(format!(
                        "webcam URL {shown} is not on the printer's own IP {}",
                        self.addr.ip().addr()
                    )));
                }
                (port, path.to_owned())
            }
            Some(_) => {
                return Err(refuse(format!(
                    "webcam URL {shown} is not TLS (plain HTTP and other schemes are refused)"
                )));
            }
            None => {
                return Err(refuse(format!(
                    "webcam URL {shown} is neither an absolute path nor an https:// URL"
                )));
            }
        };
        if path.len() > 1024 || !path.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(refuse(format!("bad webcam path in {shown}")));
        }
        Ok((self.addr.with_port(port)?, path))
    }

    /// One JPEG snapshot over pinned TLS: `GET path` as HTTP/1.0 (so never chunked), read
    /// until its `Content-Length` is in or the front closes, at most [`MAX_SNAPSHOT_BYTES`].
    /// Sends no API key: that is Moonraker's alone.
    ///
    /// Fails with `ProtocolError` when nothing speaks TLS there, when its certificate differs
    /// from Moonraker's pin, on a timeout, a non-200 answer, an oversize body, an unframed
    /// body cut without TLS `close_notify`, or a body that is not one complete JPEG.
    async fn snapshot(&self, at: LanSocketAddr, path: &str) -> Result<CameraFrame, PrintError> {
        let fail = |what: String| {
            PrintError::ProtocolError(format!("webcam at {at}: {what}; {WEBCAM_TLS_HINT}"))
        };
        let fetch = async {
            let tcp = TcpStream::connect(at.to_socket_addr())
                .await
                .map_err(|err| fail(format!("no TLS listener ({err})")))?;
            let name = ServerName::IpAddress(IpAddr::V4(at.ip().addr()).into());
            let mut tls = TlsConnector::from(Arc::clone(&self.tls))
                .connect(name, tcp)
                .await
                .map_err(|err| match map_handshake_error("handshake", &err) {
                    PrintError::TlsPinMismatch { expected, actual } => fail(format!(
                        "its certificate {actual} is not Moonraker's pinned {expected}"
                    )),
                    other => fail(format!("no TLS listener ({other})")),
                })?;
            let head = format!(
                "GET {path} HTTP/1.0\r\nHost: {at}\r\nAccept: image/jpeg\r\nConnection: close\r\n\r\n"
            );
            tls.write_all(head.as_bytes()).await?;
            tls.flush().await?;
            let mut buf = Vec::new();
            let mut chunk = vec![0u8; 64 * 1024];
            let mut clean_close = true;
            loop {
                if let Some((_, Some(len), start)) = parse_head(&buf, "webcam")?
                    && buf.len() >= start.saturating_add(len)
                {
                    break;
                }
                let n = match tls.read(&mut chunk).await {
                    Ok(n) => n,
                    Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                        clean_close = false;
                        0
                    }
                    Err(err) => return Err(fail(format!("read failed ({err})"))),
                };
                if n == 0 {
                    break;
                }
                if buf.len() + n > MAX_SNAPSHOT_BYTES {
                    return Err(fail(format!("snapshot exceeds {MAX_SNAPSHOT_BYTES} bytes")));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Ok::<_, PrintError>((buf, clean_close))
        };
        let (buf, clean_close) = timeout(IO_TIMEOUT, fetch)
            .await
            .map_err(|_| fail("timed out".to_owned()))??;
        let (status, length, body_start) = parse_head(&buf, "webcam")?
            .ok_or_else(|| fail("closed before a full response".to_owned()))?;
        if status != 200 {
            return Err(fail(format!("answered HTTP {status}")));
        }
        let body = &buf[body_start..];
        let body = match length {
            Some(len) => body
                .get(..len)
                .ok_or_else(|| fail("closed before its Content-Length".to_owned()))?,
            // Without a length only a TLS close_notify proves the body is whole: an injected
            // FIN could cut it at an embedded thumbnail's EOI.
            None if clean_close => body,
            None => return Err(fail("closed without TLS close_notify".to_owned())),
        };
        validate_jpeg_frame(body)?;
        Ok(CameraFrame {
            format: CameraFrameFormat::Jpeg,
            bytes: body.to_vec(),
            timestamp_ms: current_timestamp_ms(),
            width: None,
            height: None,
        })
    }
}

/// A remote `.gcode` name: `[A-Za-z0-9._-]`, not hidden, at most 128 bytes, no directory.
fn gcode_name(name: &str) -> Result<&str, PrintError> {
    let ok = name.len() <= MAX_GCODE_NAME_BYTES
        && name.len() > ".gcode".len()
        && name.ends_with(".gcode")
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if ok {
        Ok(name)
    } else {
        Err(PrintError::ProtocolError(format!(
            "Moonraker file name must be a .gcode of [A-Za-z0-9._-] (max {MAX_GCODE_NAME_BYTES} bytes)"
        )))
    }
}

/// Checks the open `file` is a regular file of at most [`MAX_GCODE_UPLOAD_BYTES`], rewinds
/// it to byte 0, and returns its size.
fn gcode_size(file: &mut std::fs::File) -> Result<u64, PrintError> {
    let refuse = |why: &str| PrintError::ProtocolError(format!("local .gcode {why}"));
    let opened = file.metadata()?;
    if !opened.is_file() {
        return Err(refuse("must be a regular file"));
    }
    if opened.len() > MAX_GCODE_UPLOAD_BYTES {
        return Err(refuse("is larger than 512 MiB"));
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(opened.len())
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

/// Parses a buffered HTTP/1.1 response: `Ok(None)` while incomplete, the JSON body on a
/// complete `200` or `201` (an upload), an error otherwise. Chunked or unframed bodies are
/// refused.
fn parse_response(buf: &[u8]) -> Result<Option<Value>, PrintError> {
    let Some((status, length, body_start)) = parse_head(buf, "Moonraker response")? else {
        return Ok(None);
    };
    let bad = |what: &str| PrintError::ProtocolError(format!("Moonraker response: {what}"));
    let length = length.ok_or_else(|| bad("missing Content-Length"))?;
    if buf.len() < body_start.saturating_add(length) {
        return Ok(None);
    }
    if !matches!(status, 200 | 201) {
        return Err(PrintError::ProtocolError(format!(
            "Moonraker answered HTTP {status}"
        )));
    }
    serde_json::from_slice(&buf[body_start..body_start + length])
        .map(Some)
        .map_err(|_| bad("body is not JSON"))
}

/// Parses an HTTP/1.x response head: `Ok(None)` until the blank line, else the status, the
/// `Content-Length` if any, and where the body starts. Fails, its error prefixed with
/// `label`, on a malformed status line or header, a chunked body, or a bad or conflicting
/// `Content-Length`.
fn parse_head(buf: &[u8], label: &str) -> Result<Option<(u16, Option<usize>, usize)>, PrintError> {
    let Some(head_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let bad = |what: &str| PrintError::ProtocolError(format!("{label}: {what}"));
    let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| bad("non-UTF-8 headers"))?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| {
            line.strip_prefix("HTTP/1.1 ")
                .or_else(|| line.strip_prefix("HTTP/1.0 "))
        })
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
    Ok(Some((status, length, head_end + 4)))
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
                        let mut fields = serde_json::Map::new();
                        fields.insert(
                            "addr".to_owned(),
                            serde_json::Value::String(inner.addr.to_string()),
                        );
                        crate::logging::emit(
                            owo_ctl::logging::LogLevel::Info,
                            "print::moonraker",
                            "moonraker.recovered",
                            fields,
                        );
                    }
                    Err(err) if !failing => {
                        failing = true;
                        let mut fields = serde_json::Map::new();
                        fields.insert(
                            "addr".to_owned(),
                            serde_json::Value::String(inner.addr.to_string()),
                        );
                        fields.insert(
                            "error".to_owned(),
                            serde_json::Value::String(err.to_string()),
                        );
                        crate::logging::emit(
                            owo_ctl::logging::LogLevel::Warn,
                            "print::moonraker",
                            "moonraker.poll_failed",
                            fields,
                        );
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
            PrinterCommand::StartProjectFile(req) => {
                if req.use_ams || req.ams_mapping.is_some() {
                    return Err(PrintError::ProtocolError(
                        "klipper-moonraker printers have no AMS mapping".to_owned(),
                    ));
                }
                let name = gcode_name(&req.file)?;
                self.inner
                    .post(&format!("/printer/print/start?filename={name}"), None)
                    .await
            }
            PrinterCommand::SetChamberTemp { .. } => Err(not_implemented("chamber temperature")),
            PrinterCommand::SetLight { .. } => Err(not_implemented("lights")),
            PrinterCommand::SetSpeedProfile(_) => Err(not_implemented("speed profiles")),
        }
    }

    /// Uploads a plain `.gcode` (despite the trait's name) into Moonraker's `gcodes` root;
    /// `target.remote_dir` must be `None`. Opens its own session; needs no `connect`.
    async fn upload_3mf(
        &self,
        file: std::fs::File,
        target: UploadTarget,
        _plate_index: u32,
        on_progress: ProgressCallback,
    ) -> Result<UploadedProjectFile, PrintError> {
        if target.remote_dir.is_some() {
            return Err(PrintError::ProtocolError(
                "Moonraker uploads go to the gcodes root; remote_dir must be unset".to_owned(),
            ));
        }
        self.inner
            .upload(file, &target.remote_filename, &on_progress)
            .await
    }

    /// Polls the first enabled webcam's JPEG snapshot about once a second over pinned TLS.
    ///
    /// Fails before returning when the webcam is not TLS, not on this printer, missing, its
    /// first snapshot fails (see `Inner::snapshot`), or opening takes longer than
    /// `CAMERA_OPEN_TIMEOUT` (7 s). After that a failed snapshot is sent down the stream and ends
    /// it; dropping the receiver ends it too.
    async fn start_camera_stream(&self) -> Result<CameraFrameStream, PrintError> {
        let open = async {
            let (at, path) = self.inner.webcam().await?;
            let first = self.inner.snapshot(at, &path).await?;
            Ok::<_, PrintError>((at, path, first))
        };
        let (at, path, first) = timeout(CAMERA_OPEN_TIMEOUT, open).await.map_err(|_| {
            PrintError::ProtocolError(format!(
                "Klipper webcam did not open within {} s; {WEBCAM_TLS_HINT}",
                CAMERA_OPEN_TIMEOUT.as_secs()
            ))
        })??;
        let (tx, rx) = mpsc::channel(1);
        let inner = Arc::clone(&self.inner);
        tokio::spawn(async move {
            let mut frame = Ok(first);
            loop {
                let failed = frame.is_err();
                if tx.send(frame).await.is_err() || failed {
                    break;
                }
                // Stop as soon as the camera worker drops the stream, not one snapshot later.
                if timeout(SNAPSHOT_INTERVAL, tx.closed()).await.is_ok() {
                    break;
                }
                frame = inner.snapshot(at, &path).await;
            }
        });
        Ok(rx)
    }

    /// Printable `.gcode` names at the top of Moonraker's `gcodes` root, sorted.
    async fn list_files(&self) -> Result<Vec<String>, PrintError> {
        let key = self.inner.key()?;
        let listing = self
            .inner
            .request(
                key.as_ref(),
                "GET",
                "/server/files/list?root=gcodes",
                None,
                IO_TIMEOUT,
            )
            .await?;
        let mut names: Vec<String> = listing
            .as_array()
            .ok_or_else(|| PrintError::ProtocolError("Moonraker file list is not an array".into()))?
            .iter()
            .filter_map(|f| f["path"].as_str().filter(|p| gcode_name(p).is_ok()))
            .map(str::to_owned)
            .collect();
        names.sort();
        Ok(names)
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
        assert_eq!(parse_response(&full)?, Some(json!({ "result": "ok" })));
        let created = response("HTTP/1.1 201 Created\r\nContent-Length: 2", "{}");
        assert_eq!(parse_response(&created)?, Some(json!({})));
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
            response("HTTP/1.1 204 No Content\r\nContent-Length: 2", "{}"),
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
