// SPDX-License-Identifier: Apache-2.0

//! Offline integration tests for the LAN-only Moonraker (Klipper) client against a loopback
//! HTTPS mock: pinned and TOFU TLS, the optional `X-Api-Key`, telemetry polling, commands, the
//! `.gcode` upload, print start and `gcodes` listing, and webcam snapshots over TLS.

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use owo_print_bambu::{MOONRAKER_TLS_PORT, MoonrakerBackend, lan_crypto_provider, sha256_hex};
use owo_print_core::{
    AccessCode, CameraFrameFormat, CredentialStore, FleetConfig, GcodeState,
    InMemoryCredentialStore, LanGuard, LanSocketAddr, PrintError, PrinterBackend,
    PrinterBackendKind, PrinterCommand, ProjectFileRequest, UploadTarget,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

/// Credential-store account the backends under test read their API key from.
const ACCOUNT: &str = "klipper-bench";
/// A Moonraker-shaped 32-hex API key; must never show up anywhere but the request header.
const API_KEY: &str = "0123456789abcdef0123456789abcdef";
/// Upper bound on a connect, so a hung client fails the test instead of stalling it.
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// One request the mock served: method, path, `X-Api-Key` (if any) and body.
#[derive(Debug, Clone, PartialEq)]
struct Seen {
    /// `GET` or `POST`.
    method: String,
    /// Request target, query string included.
    path: String,
    /// `X-Api-Key` header value; `None` when the client sent no key.
    api_key: Option<String>,
    /// Parsed JSON body; `None` for an empty or non-JSON body.
    body: Option<Value>,
    /// Raw body bytes, for multipart uploads.
    raw: Vec<u8>,
}

/// Loopback HTTPS Moonraker: answers the objects query with `status`, an upload with
/// Moonraker's unwrapped `201` body, a `gcodes` listing, and anything else with
/// `{"result":"ok"}`, recording every request.
struct MockMoonraker {
    /// Loopback address, admitted only by the test-loopback guard.
    addr: LanSocketAddr,
    /// SHA-256 of the mock's self-signed leaf, for pinned clients.
    cert_sha256_hex: String,
    /// Every request served, in order; a request refused at the handshake never lands here.
    seen: Arc<Mutex<Vec<Seen>>>,
    /// The `status` object the objects query returns; tests swap it mid-run.
    status: Arc<Mutex<Value>>,
    /// `/server/webcams/list` result and the bytes `/webcam/...` serves; tests swap them.
    camera: Arc<Mutex<(Value, Vec<u8>)>>,
    /// Accept loop, aborted on drop.
    handle: tokio::task::JoinHandle<()>,
}

/// Stops accepting so a dropped mock frees its port and tasks.
impl Drop for MockMoonraker {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockMoonraker {
    /// Binds 127.0.0.1:0 with a fresh self-signed cert and serves `status`; fails if the cert,
    /// TLS config or bind fails.
    async fn start(status: Value) -> Result<Self, PrintError> {
        let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()])
            .map_err(|err| PrintError::ProtocolError(format!("rcgen failed: {err}")))?;
        let cert_der: CertificateDer<'static> = certified.cert.der().clone();
        let cert_sha256_hex = sha256_hex(cert_der.as_ref());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let config = ServerConfig::builder_with_provider(lan_crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|err| PrintError::ProtocolError(format!("tls versions: {err}")))?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .map_err(|err| PrintError::ProtocolError(format!("tls cert: {err}")))?;
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr =
            LanGuard::allow_loopback_for_tests().validate_socket_addr(listener.local_addr()?)?;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let status = Arc::new(Mutex::new(status));
        let camera = Arc::new(Mutex::new((
            json!({ "webcams": [{ "name": "bed", "enabled": true, "snapshot_url": SNAPSHOT_PATH }] }),
            JPEG.to_vec(),
        )));
        let (seen_task, status_task, camera_task) =
            (Arc::clone(&seen), Arc::clone(&status), Arc::clone(&camera));
        let handle = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, seen, status, camera) = (
                    acceptor.clone(),
                    Arc::clone(&seen_task),
                    Arc::clone(&status_task),
                    Arc::clone(&camera_task),
                );
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let Some(req) = read_request(&mut tls).await else {
                        return;
                    };
                    if req.path.starts_with("/webcam/") {
                        // Close-delimited like mjpg-streamer's snapshot: no Content-Length.
                        let jpeg = camera.lock().map(|c| c.1.clone()).unwrap_or_default();
                        if let Ok(mut guard) = seen.lock() {
                            guard.push(req);
                        }
                        let _ = tls
                            .write_all(b"HTTP/1.0 200 OK\r\nContent-Type: image/jpeg\r\n\r\n")
                            .await;
                        let _ = tls.write_all(&jpeg).await;
                        let _ = tls.shutdown().await;
                        return;
                    }
                    let (code, body) = if req.path == "/server/webcams/list" {
                        let list = camera.lock().map(|c| c.0.clone()).unwrap_or(Value::Null);
                        ("200 OK", json!({ "result": list }))
                    } else if req.path.starts_with("/printer/objects/query") {
                        let status = status.lock().map(|s| s.clone()).unwrap_or(Value::Null);
                        (
                            "200 OK",
                            json!({ "result": { "eventtime": 1.0, "status": status } }),
                        )
                    } else if req.path == "/server/files/upload" {
                        let name = multipart_filename(&req.raw).unwrap_or_default();
                        // One name the mock files elsewhere, to prove the reply is checked.
                        let name = if name == "misfiled.gcode" {
                            "other.gcode".to_owned()
                        } else {
                            name
                        };
                        (
                            "201 Created",
                            json!({
                                "item": { "path": name, "root": "gcodes" },
                                "print_started": false,
                                "action": "create_file"
                            }),
                        )
                    } else if req.path == "/server/files/list?root=gcodes" {
                        let files = json!([
                            { "path": "zeta.gcode", "size": 10 },
                            { "path": "benchy.gcode", "size": 20 }
                        ]);
                        ("200 OK", json!({ "result": files }))
                    } else {
                        ("200 OK", json!({ "result": "ok" }))
                    };
                    if let Ok(mut guard) = seen.lock() {
                        guard.push(req);
                    }
                    let body = body.to_string();
                    let reply = format!(
                        "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = tls.write_all(reply.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        Ok(Self {
            addr,
            cert_sha256_hex,
            seen,
            status,
            camera,
            handle,
        })
    }

    /// Snapshot of the requests served so far; empty if the lock was poisoned.
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

/// Reads one `Content-Length`-framed request; `None` on any malformed input.
async fn read_request<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Option<Seen> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = std::str::from_utf8(&buf[..end]).ok()?.to_owned();
        let mut lines = head.split("\r\n");
        let mut request_line = lines.next()?.split(' ');
        let (method, path) = (
            request_line.next()?.to_owned(),
            request_line.next()?.to_owned(),
        );
        let mut api_key = None;
        let mut length = 0usize;
        for line in lines {
            let (name, value) = line.split_once(':')?;
            match name.trim().to_ascii_lowercase().as_str() {
                "x-api-key" => api_key = Some(value.trim().to_owned()),
                "content-length" => length = value.trim().parse().ok()?,
                _ => {}
            }
        }
        if buf.len() < end + 4 + length {
            continue;
        }
        let raw = buf[end + 4..end + 4 + length].to_vec();
        let body = serde_json::from_slice(&raw).ok();
        return Some(Seen {
            method,
            path,
            api_key,
            body,
            raw,
        });
    }
}

/// The `filename="..."` of the multipart file part, if any.
fn multipart_filename(raw: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let start = text.find("filename=\"")? + "filename=\"".len();
    let len = text[start..].find('"')?;
    Some(text[start..start + len].to_owned())
}

/// The value of multipart form field `name`, if any.
fn multipart_field(raw: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let marker = format!("name=\"{name}\"\r\n\r\n");
    let start = text.find(&marker)? + marker.len();
    let len = text[start..].find("\r\n")?;
    Some(text[start..start + len].to_owned())
}

/// The webcam snapshot path crowsnest + nginx expose by default.
const SNAPSHOT_PATH: &str = "/webcam/?action=snapshot";

/// A minimal complete JPEG (SOI ... EOI).
const JPEG: &[u8] = &[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xFF, 0xD9];

/// A ready Klipper mid-print: 42.6 % through `benchy.gcode`, layer 12/150, bed and nozzle hot.
fn printing_status() -> Value {
    json!({
        "webhooks": { "state": "ready", "state_message": "Printer is ready" },
        "print_stats": {
            "state": "printing",
            "filename": "benchy.gcode",
            "info": { "current_layer": 12, "total_layer": 150 }
        },
        "virtual_sdcard": { "progress": 0.426 },
        "heater_bed": { "temperature": 59.8, "target": 60.0 },
        "extruder": { "temperature": 214.5, "target": 215.0 }
    })
}

/// A backend aimed at `mock` under [`ACCOUNT`], pinned to `pin` or TOFU when `None`.
fn backend(
    mock: &MockMoonraker,
    pin: Option<&str>,
    credentials: Arc<dyn CredentialStore>,
) -> Result<MoonrakerBackend, PrintError> {
    MoonrakerBackend::new(
        mock.addr,
        mock.addr.port(),
        ACCOUNT.to_owned(),
        pin,
        credentials,
    )
}

#[tokio::test]
async fn connect_maps_pinned_telemetry_and_stamps_received_at() -> Result<(), PrintError> {
    let mock = MockMoonraker::start(printing_status()).await?;
    let client = backend(
        &mock,
        Some(&mock.cert_sha256_hex),
        Arc::new(InMemoryCredentialStore::new()),
    )?;
    timeout(TEST_TIMEOUT, client.connect())
        .await
        .map_err(|_| PrintError::ProtocolError("connect timed out".to_owned()))??;

    let t = client
        .telemetry_receiver()
        .borrow()
        .clone()
        .ok_or_else(|| PrintError::ProtocolError("no telemetry after connect".to_owned()))?;
    assert_eq!(t.gcode_state, GcodeState::Running);
    assert_eq!(t.print_percent, Some(43));
    assert_eq!((t.layer_num, t.total_layer_num), (Some(12), Some(150)));
    assert_eq!(t.gcode_file.as_deref(), Some("benchy.gcode"));
    assert_eq!(
        (t.bed_temp_c, t.bed_target_temp_c),
        (Some(59.8), Some(60.0))
    );
    assert_eq!(t.nozzles.len(), 1);
    assert_eq!(t.nozzles[0].temp_c, 214.5);
    assert_eq!(t.nozzles[0].target_temp_c, 215.0);
    assert!(t.received_at.is_some() && t.received_at_unix_ms.is_some());
    assert!(t.age().is_some_and(|age| age < Duration::from_secs(5)));

    let seen = mock.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, "GET");
    assert!(
        seen[0].path.starts_with("/printer/objects/query?"),
        "{seen:?}"
    );
    for object in [
        "webhooks",
        "print_stats",
        "heater_bed",
        "extruder",
        "virtual_sdcard",
    ] {
        assert!(seen[0].path.contains(object), "{seen:?}");
    }
    assert_eq!(seen[0].api_key, None, "no key in the store, no header");

    client.disconnect().await?;
    assert!(client.telemetry_receiver().borrow().is_none());
    Ok(())
}

#[tokio::test]
async fn api_key_comes_only_from_the_credential_store() -> Result<(), PrintError> {
    let mock = MockMoonraker::start(printing_status()).await?;
    let store = Arc::new(InMemoryCredentialStore::new());
    store.set_access_code(ACCOUNT, &AccessCode::parse(API_KEY)?)?;
    let client = backend(&mock, Some(&mock.cert_sha256_hex), store)?;
    assert!(
        !format!("{client:?}").contains(API_KEY),
        "Debug must not leak the key"
    );
    client.connect().await?;
    assert_eq!(mock.seen()[0].api_key.as_deref(), Some(API_KEY));
    client.disconnect().await?;
    Ok(())
}

#[tokio::test]
async fn pin_mismatch_fails_closed_before_any_request() -> Result<(), PrintError> {
    let mock = MockMoonraker::start(printing_status()).await?;
    let store = Arc::new(InMemoryCredentialStore::new());
    store.set_access_code(ACCOUNT, &AccessCode::parse(API_KEY)?)?;
    let client = backend(&mock, Some(&"ab".repeat(32)), store)?;
    let err = client.connect().await.err();
    assert!(
        matches!(err, Some(PrintError::TlsPinMismatch { .. })),
        "{err:?}"
    );
    assert!(
        mock.seen().is_empty(),
        "no request (and no key) may cross a bad pin"
    );
    assert!(client.telemetry_receiver().borrow().is_none());
    Ok(())
}

#[tokio::test]
async fn unpinned_profile_connects_via_tofu() -> Result<(), PrintError> {
    let mock = MockMoonraker::start(printing_status()).await?;
    let client = backend(&mock, None, Arc::new(InMemoryCredentialStore::new()))?;
    client.send_command(PrinterCommand::PushAll).await?;
    assert_eq!(mock.seen().len(), 1);
    assert!(client.telemetry_receiver().borrow().is_some());
    Ok(())
}

#[tokio::test]
async fn commands_hit_moonraker_endpoints_and_unsupported_ones_fail_closed()
-> Result<(), PrintError> {
    let mock = MockMoonraker::start(printing_status()).await?;
    let client = backend(
        &mock,
        Some(&mock.cert_sha256_hex),
        Arc::new(InMemoryCredentialStore::new()),
    )?;
    client.connect().await?;
    for cmd in [
        PrinterCommand::Pause,
        PrinterCommand::Resume,
        PrinterCommand::Stop,
        PrinterCommand::SetBedTemp { target_c: 60 },
        PrinterCommand::SetNozzleTemp {
            extruder_index: 1,
            target_c: 210,
        },
        PrinterCommand::SendGcodeLine {
            gcode: "M117 hello\n".to_owned(),
            allow_while_running: true,
        },
    ] {
        client.send_command(cmd).await?;
    }
    let posts: Vec<(String, Option<Value>)> = mock
        .seen()
        .into_iter()
        .filter(|s| s.method == "POST")
        .map(|s| (s.path, s.body))
        .collect();
    let script = |s: &str| Some(json!({ "script": s }));
    assert_eq!(
        posts,
        [
            ("/printer/print/pause".to_owned(), None),
            ("/printer/print/resume".to_owned(), None),
            ("/printer/print/cancel".to_owned(), None),
            (
                "/printer/gcode/script".to_owned(),
                script("SET_HEATER_TEMPERATURE HEATER=heater_bed TARGET=60")
            ),
            (
                "/printer/gcode/script".to_owned(),
                script("SET_HEATER_TEMPERATURE HEATER=extruder1 TARGET=210")
            ),
            ("/printer/gcode/script".to_owned(), script("M117 hello")),
        ]
    );

    let before = mock.seen().len();
    // Running printer: a G-code line without allow_while_running is refused, as on Bambu.
    let refused = [
        PrinterCommand::SendGcodeLine {
            gcode: "G28".to_owned(),
            allow_while_running: false,
        },
        PrinterCommand::SendGcodeLine {
            gcode: "M117 a\nG28".to_owned(),
            allow_while_running: true,
        },
        PrinterCommand::SendGcodeLine {
            gcode: "  ".to_owned(),
            allow_while_running: true,
        },
    ];
    for cmd in refused {
        assert!(client.send_command(cmd).await.is_err());
    }
    let not_impl = |r: Result<(), PrintError>| matches!(r, Err(PrintError::NotImplemented(_)));
    assert!(not_impl(
        client
            .send_command(PrinterCommand::SetChamberTemp { target_c: 40 })
            .await
    ));
    assert_eq!(mock.seen().len(), before, "refused commands send nothing");
    client.disconnect().await?;
    Ok(())
}

#[tokio::test]
async fn push_all_refreshes_telemetry_and_klippy_shutdown_reads_failed() -> Result<(), PrintError> {
    let mock = MockMoonraker::start(printing_status()).await?;
    let client = backend(
        &mock,
        Some(&mock.cert_sha256_hex),
        Arc::new(InMemoryCredentialStore::new()),
    )?;
    client.connect().await?;
    if let Ok(mut status) = mock.status.lock() {
        *status =
            json!({ "webhooks": { "state": "shutdown" }, "print_stats": { "state": "printing" } });
    }
    client.send_command(PrinterCommand::PushAll).await?;
    let state = client
        .telemetry_receiver()
        .borrow()
        .as_ref()
        .map(|t| t.gcode_state.clone());
    assert_eq!(state, Some(GcodeState::Failed));
    client.disconnect().await?;
    Ok(())
}

#[test]
fn from_profile_uses_the_tls_port_and_refuses_other_backends() -> Result<(), PrintError> {
    let fleet = FleetConfig::from_toml(
        "schema_version = 1\n[printers.klipper-bench]\nlan_ip = \"192.168.1.60\"\nserial = \"KLIP0001\"\nmodel = \"klipper\"\nbackend = \"klipper-moonraker\"\n",
    )?;
    let mut profile = fleet
        .printers
        .into_iter()
        .next()
        .ok_or_else(|| PrintError::ConfigError("no printer parsed".to_owned()))?;
    let client =
        MoonrakerBackend::from_profile(&profile, Arc::new(InMemoryCredentialStore::new()))?;
    assert!(
        format!("{client:?}").contains(&format!("192.168.1.60:{MOONRAKER_TLS_PORT}")),
        "{client:?}"
    );
    profile.backend = PrinterBackendKind::BambuLan;
    assert!(matches!(
        MoonrakerBackend::from_profile(&profile, Arc::new(InMemoryCredentialStore::new())),
        Err(PrintError::ConfigError(_))
    ));
    Ok(())
}

/// A scratch dir under the target dir, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    /// A fresh, empty dir unique to `name` and this process.
    fn new(name: &str) -> Result<Self, PrintError> {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("moonraker-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    /// Writes `bytes` to `name` inside the dir and returns its path.
    fn file(&self, name: &str, bytes: &[u8]) -> Result<PathBuf, PrintError> {
        let path = self.0.join(name);
        std::fs::write(&path, bytes)?;
        Ok(path)
    }
}

/// Best effort: a leftover dir under the target dir is harmless and Drop cannot report.
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An upload target named `name` in the default `gcodes` root.
fn target(name: &str) -> UploadTarget {
    UploadTarget {
        remote_filename: name.to_owned(),
        remote_dir: None,
    }
}

/// A plain start request for `file`, as staging builds it for a Klipper printer.
fn start(file: &str) -> ProjectFileRequest {
    ProjectFileRequest {
        file: file.to_owned(),
        plate_index: 1,
        use_ams: false,
        ams_mapping: None,
        bed_leveling: false,
        flow_calibration: false,
        vibration_calibration: false,
        layer_inspect: false,
        timelapse: false,
    }
}

#[tokio::test]
async fn upload_streams_multipart_gcode_with_its_checksum_then_start_prints_it()
-> Result<(), PrintError> {
    let mock = MockMoonraker::start(printing_status()).await?;
    let store = Arc::new(InMemoryCredentialStore::new());
    store.set_access_code(ACCOUNT, &AccessCode::parse(API_KEY)?)?;
    let client = backend(&mock, Some(&mock.cert_sha256_hex), store)?;
    let scratch = Scratch::new("upload")?;
    let gcode = b"; sliced by OrcaSlicer\nG28\nG1 X10 Y10 F3000\n".repeat(3000);
    let local = scratch.file("frozen-benchy.gcode", &gcode)?;
    let progress = Arc::new(AtomicU64::new(0));
    let seen_progress = Arc::clone(&progress);

    let uploaded = client
        .upload_3mf(
            std::fs::File::open(&local)?,
            target("benchy.gcode"),
            1,
            Box::new(move |sent, total| {
                assert!(sent <= total);
                seen_progress.store(sent, Ordering::SeqCst);
            }),
        )
        .await?;
    let digest = sha256_hex(&gcode);
    assert_eq!(uploaded.sha256_hex, digest);
    assert_eq!(uploaded.bytes_written, gcode.len() as u64);
    assert_eq!(uploaded.remote_path, "benchy.gcode");
    assert_eq!(progress.load(Ordering::SeqCst), gcode.len() as u64);

    client
        .send_command(PrinterCommand::StartProjectFile(start("benchy.gcode")))
        .await?;
    let seen = mock.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    let upload = &seen[0];
    assert_eq!(
        (upload.method.as_str(), upload.path.as_str()),
        ("POST", "/server/files/upload")
    );
    assert_eq!(upload.api_key.as_deref(), Some(API_KEY));
    assert_eq!(
        multipart_field(&upload.raw, "root").as_deref(),
        Some("gcodes")
    );
    assert_eq!(multipart_field(&upload.raw, "checksum"), Some(digest));
    assert_eq!(
        multipart_filename(&upload.raw).as_deref(),
        Some("benchy.gcode")
    );
    assert!(
        upload
            .raw
            .windows(gcode.len())
            .any(|w| w == gcode.as_slice()),
        "the file bytes travel unchanged"
    );
    assert!(
        upload.raw.ends_with(b"--\r\n"),
        "the closing boundary ends the body"
    );
    assert_eq!(
        (seen[1].method.as_str(), seen[1].path.as_str()),
        ("POST", "/printer/print/start?filename=benchy.gcode")
    );
    Ok(())
}

#[tokio::test]
async fn unsafe_uploads_and_starts_send_nothing() -> Result<(), PrintError> {
    let mock = MockMoonraker::start(printing_status()).await?;
    let client = backend(
        &mock,
        Some(&mock.cert_sha256_hex),
        Arc::new(InMemoryCredentialStore::new()),
    )?;
    let scratch = Scratch::new("refused")?;
    let local = scratch.file("frozen.gcode", b"G28\n")?;

    let mut refused: Vec<(PathBuf, UploadTarget)> = [
        "../escape.gcode",
        "sub/dir.gcode",
        ".hidden.gcode",
        "benchy.gcode.3mf",
        "benchy.gco",
        "bad name.gcode",
        "",
    ]
    .into_iter()
    .map(|name| (local.clone(), target(name)))
    .collect();
    refused.push((
        local.clone(),
        UploadTarget {
            remote_filename: "benchy.gcode".to_owned(),
            remote_dir: Some("cache".to_owned()),
        },
    ));
    // A directory handle is not a regular file.
    refused.push((scratch.0.clone(), target("benchy.gcode")));
    for (path, target) in refused {
        let result = client
            .upload_3mf(
                std::fs::File::open(&path)?,
                target.clone(),
                1,
                Box::new(|_, _| {}),
            )
            .await;
        assert!(result.is_err(), "{path:?} {target:?} was uploaded");
    }

    let mut mapped = start("benchy.gcode");
    mapped.use_ams = true;
    for req in [start("../benchy.gcode"), start("benchy.gcode.3mf"), mapped] {
        assert!(
            client
                .send_command(PrinterCommand::StartProjectFile(req.clone()))
                .await
                .is_err(),
            "{req:?} was started"
        );
    }
    assert!(mock.seen().is_empty(), "refused calls reach no socket");
    Ok(())
}

#[tokio::test]
async fn list_files_returns_sorted_gcodes() -> Result<(), PrintError> {
    let mock = MockMoonraker::start(printing_status()).await?;
    let client = backend(
        &mock,
        Some(&mock.cert_sha256_hex),
        Arc::new(InMemoryCredentialStore::new()),
    )?;
    assert_eq!(client.list_files().await?, ["benchy.gcode", "zeta.gcode"]);
    assert_eq!(mock.seen()[0].method, "GET");
    Ok(())
}

#[tokio::test]
async fn upload_over_a_mismatched_pin_sends_no_bytes() -> Result<(), PrintError> {
    let mock = MockMoonraker::start(printing_status()).await?;
    let client = backend(
        &mock,
        Some(&"ab".repeat(32)),
        Arc::new(InMemoryCredentialStore::new()),
    )?;
    let scratch = Scratch::new("pin")?;
    let local = scratch.file("frozen.gcode", b"G28\n")?;
    let err = client
        .upload_3mf(
            std::fs::File::open(&local)?,
            target("benchy.gcode"),
            1,
            Box::new(|_, _| {}),
        )
        .await
        .err();
    assert!(
        matches!(err, Some(PrintError::TlsPinMismatch { .. })),
        "{err:?}"
    );
    assert!(mock.seen().is_empty());
    Ok(())
}

#[tokio::test]
async fn an_upload_stored_under_another_name_or_an_oversize_file_fails() -> Result<(), PrintError> {
    let mock = MockMoonraker::start(printing_status()).await?;
    let client = backend(
        &mock,
        Some(&mock.cert_sha256_hex),
        Arc::new(InMemoryCredentialStore::new()),
    )?;
    let scratch = Scratch::new("reply")?;
    let local = scratch.file("frozen.gcode", b"G28\n")?;
    let misfiled = client
        .upload_3mf(
            std::fs::File::open(&local)?,
            target("misfiled.gcode"),
            1,
            Box::new(|_, _| {}),
        )
        .await;
    assert!(misfiled.is_err(), "{misfiled:?}");

    let before = mock.seen().len();
    let huge = scratch.file("huge.gcode", b"")?;
    std::fs::OpenOptions::new()
        .write(true)
        .open(&huge)?
        .set_len(512 * 1024 * 1024 + 1)?;
    let oversize = client
        .upload_3mf(
            std::fs::File::open(&huge)?,
            target("huge.gcode"),
            1,
            Box::new(|_, _| {}),
        )
        .await;
    assert!(oversize.is_err(), "{oversize:?}");
    assert_eq!(
        mock.seen().len(),
        before,
        "an oversize file opens no socket"
    );
    Ok(())
}

/// Points the mock's only webcam at `snapshot_url`.
fn set_webcam(mock: &MockMoonraker, snapshot_url: &str) {
    if let Ok(mut camera) = mock.camera.lock() {
        camera.0 = json!({ "webcams": [{ "name": "bed", "enabled": true, "snapshot_url": snapshot_url }] });
    }
}

/// The camera paths (not Moonraker API calls) the mock served.
fn camera_requests(mock: &MockMoonraker) -> Vec<Seen> {
    mock.seen()
        .into_iter()
        .filter(|s| s.path.starts_with("/webcam/"))
        .collect()
}

#[tokio::test]
async fn camera_streams_pinned_jpeg_snapshots_from_the_tls_webcam_front() -> Result<(), PrintError>
{
    let mock = MockMoonraker::start(printing_status()).await?;
    let store = Arc::new(InMemoryCredentialStore::new());
    store.set_access_code(ACCOUNT, &AccessCode::parse(API_KEY)?)?;
    let client = backend(&mock, Some(&mock.cert_sha256_hex), store)?;
    let absolute = format!("https://127.0.0.1:{}{SNAPSHOT_PATH}", mock.addr.port());
    for url in [SNAPSHOT_PATH, absolute.as_str()] {
        set_webcam(&mock, url);
        let mut frames = client.start_camera_stream().await?;
        for _ in 0..2 {
            let frame = timeout(TEST_TIMEOUT, frames.recv())
                .await
                .map_err(|_| PrintError::ProtocolError("no frame in time".to_owned()))?
                .ok_or_else(|| PrintError::ProtocolError("stream ended".to_owned()))??;
            assert_eq!(frame.format, CameraFrameFormat::Jpeg);
            assert_eq!(frame.bytes, JPEG);
        }
    }
    let list = mock
        .seen()
        .into_iter()
        .find(|s| s.path == "/server/webcams/list")
        .ok_or_else(|| PrintError::ProtocolError("no webcam lookup".to_owned()))?;
    assert_eq!(list.api_key.as_deref(), Some(API_KEY));
    let snapshots = camera_requests(&mock);
    assert!(snapshots.len() >= 4, "{snapshots:?}");
    assert!(
        snapshots
            .iter()
            .all(|s| s.api_key.is_none() && s.method == "GET"),
        "the Moonraker key never goes to the webcam front"
    );
    Ok(())
}

#[tokio::test]
async fn plaintext_foreign_or_missing_webcams_fail_closed_before_any_camera_request()
-> Result<(), PrintError> {
    let mock = MockMoonraker::start(printing_status()).await?;
    let client = backend(
        &mock,
        Some(&mock.cert_sha256_hex),
        Arc::new(InMemoryCredentialStore::new()),
    )?;
    for (url, why) in [
        ("http://127.0.0.1/webcam/?action=snapshot", "TLS"),
        ("rtsp://127.0.0.1/stream", "TLS"),
        (
            "https://192.168.1.99/webcam/?action=snapshot",
            "printer's own",
        ),
        (
            "https://printer.local/webcam/?action=snapshot",
            "printer's own",
        ),
        ("webcam/?action=snapshot", "neither an absolute path"),
        (
            "//127.0.0.1/webcam/?action=snapshot",
            "neither an absolute path",
        ),
        ("HTTP://127.0.0.1/webcam/?action=snapshot", "not TLS"),
        ("https://user:pw@127.0.0.1/webcam/", "credentials"),
        ("https://127.0.0.1:+443/webcam/", "bad webcam port"),
        ("https://127.0.0.1/\u{202e}gpj", "bad webcam path"),
        ("", "no enabled webcam"),
    ] {
        set_webcam(&mock, url);
        let err = client.start_camera_stream().await.err();
        assert!(
            err.as_ref().is_some_and(|e| e.to_string().contains(why)),
            "{url}: {err:?}"
        );
    }
    if let Ok(mut camera) = mock.camera.lock() {
        camera.0 = json!({ "webcams": [{ "name": "bed", "enabled": false, "snapshot_url": SNAPSHOT_PATH }] });
    }
    assert!(client.start_camera_stream().await.is_err());
    assert!(
        camera_requests(&mock).is_empty(),
        "no camera socket was used"
    );
    Ok(())
}

#[tokio::test]
async fn non_jpeg_snapshots_and_pin_mismatches_are_refused() -> Result<(), PrintError> {
    let mock = MockMoonraker::start(printing_status()).await?;
    let client = backend(
        &mock,
        Some(&mock.cert_sha256_hex),
        Arc::new(InMemoryCredentialStore::new()),
    )?;
    if let Ok(mut camera) = mock.camera.lock() {
        camera.1 = b"<html>login</html>".to_vec();
    }
    let err = client.start_camera_stream().await.err();
    assert!(
        err.as_ref().is_some_and(|e| e.to_string().contains("JPEG")),
        "{err:?}"
    );

    let pinned_wrong = backend(
        &mock,
        Some(&"ab".repeat(32)),
        Arc::new(InMemoryCredentialStore::new()),
    )?;
    let err = pinned_wrong.start_camera_stream().await.err();
    assert!(
        matches!(err, Some(PrintError::TlsPinMismatch { .. })),
        "{err:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_webcam_without_a_tls_listener_fails_closed_with_the_fronting_hint()
-> Result<(), PrintError> {
    let mock = MockMoonraker::start(printing_status()).await?;
    // A plain-HTTP webcam (mjpg-streamer style) on its own port: no TLS listener.
    let plain = TcpListener::bind("127.0.0.1:0").await?;
    let plain_port = plain.local_addr()?.port();
    let served = Arc::new(AtomicU64::new(0));
    let served_task = Arc::clone(&served);
    let plain_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = plain.accept().await {
            served_task.fetch_add(1, Ordering::SeqCst);
            let _ = tcp
                .write_all(b"HTTP/1.0 200 OK\r\nContent-Type: image/jpeg\r\n\r\n")
                .await;
            let _ = tcp.shutdown().await;
        }
    });
    let client = MoonrakerBackend::new(
        mock.addr,
        plain_port,
        ACCOUNT.to_owned(),
        Some(&mock.cert_sha256_hex),
        Arc::new(InMemoryCredentialStore::new()),
    )?;
    let err = client.start_camera_stream().await.err();
    plain_task.abort();
    let text = err.as_ref().map(ToString::to_string).unwrap_or_default();
    assert!(
        text.contains("no TLS listener") && text.contains("README"),
        "{err:?}"
    );
    assert!(
        served.load(Ordering::SeqCst) >= 1,
        "the plain listener was reached and refused"
    );
    Ok(())
}

#[tokio::test]
async fn tofu_camera_stream_ends_after_a_bad_snapshot_and_oversize_is_refused()
-> Result<(), PrintError> {
    let mock = MockMoonraker::start(printing_status()).await?;
    let client = backend(&mock, None, Arc::new(InMemoryCredentialStore::new()))?;
    let mut frames = client.start_camera_stream().await?;
    let first = timeout(TEST_TIMEOUT, frames.recv())
        .await
        .map_err(|_| PrintError::ProtocolError("no frame in time".to_owned()))?;
    assert!(
        matches!(first, Some(Ok(_))),
        "TOFU pin reused by the webcam"
    );
    if let Ok(mut camera) = mock.camera.lock() {
        camera.1 = b"not a jpeg".to_vec();
    }
    // A good frame already in flight may arrive first; then the error, then the end.
    let mut ended_with_error = false;
    while let Some(frame) = timeout(TEST_TIMEOUT, frames.recv())
        .await
        .map_err(|_| PrintError::ProtocolError("stream never ended".to_owned()))?
    {
        ended_with_error = frame.is_err();
    }
    assert!(
        ended_with_error,
        "a failed snapshot is reported, then the stream ends"
    );

    if let Ok(mut camera) = mock.camera.lock() {
        camera.1 = JPEG.repeat(8 * 1024 * 1024 / JPEG.len() + 1);
    }
    let err = client.start_camera_stream().await.err();
    assert!(
        err.as_ref()
            .is_some_and(|e| e.to_string().contains("exceeds")),
        "{err:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_webcam_front_with_another_certificate_is_refused() -> Result<(), PrintError> {
    let moonraker = MockMoonraker::start(printing_status()).await?;
    let other_cert = MockMoonraker::start(printing_status()).await?;
    let client = MoonrakerBackend::new(
        moonraker.addr,
        other_cert.addr.port(),
        ACCOUNT.to_owned(),
        Some(&moonraker.cert_sha256_hex),
        Arc::new(InMemoryCredentialStore::new()),
    )?;
    let err = client.start_camera_stream().await.err();
    let text = err.as_ref().map(ToString::to_string).unwrap_or_default();
    assert!(
        text.contains("is not Moonraker's pinned") && text.contains("README"),
        "{err:?}"
    );
    assert!(
        camera_requests(&other_cert).is_empty(),
        "nothing sent past a bad cert"
    );
    Ok(())
}

#[tokio::test]
async fn a_webcam_pin_mismatch_is_not_blamed_for_a_later_unrelated_api_handshake_failure()
-> Result<(), PrintError> {
    let moonraker = MockMoonraker::start(printing_status()).await?;
    let other_cert = MockMoonraker::start(printing_status()).await?;
    // Moonraker's front: relays to the mock while `up`, else answers plain HTTP (no TLS).
    let front = TcpListener::bind("127.0.0.1:0").await?;
    let front_addr =
        LanGuard::allow_loopback_for_tests().validate_socket_addr(front.local_addr()?)?;
    let up = Arc::new(AtomicBool::new(true));
    let (up_task, upstream) = (Arc::clone(&up), moonraker.addr.to_socket_addr());
    let front_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = front.accept().await {
            if up_task.load(Ordering::SeqCst) {
                tokio::spawn(async move {
                    if let Ok(mut to) = tokio::net::TcpStream::connect(upstream).await {
                        let _ = tokio::io::copy_bidirectional(&mut tcp, &mut to).await;
                    }
                });
            } else {
                let _ = tcp.write_all(b"HTTP/1.0 503 Busy\r\n\r\n").await;
                let _ = tcp.shutdown().await;
            }
        }
    });
    let client = MoonrakerBackend::new(
        front_addr,
        other_cert.addr.port(),
        ACCOUNT.to_owned(),
        Some(&moonraker.cert_sha256_hex),
        Arc::new(InMemoryCredentialStore::new()),
    )?;
    let webcam = client.start_camera_stream().await.err();
    assert!(
        webcam
            .as_ref()
            .is_some_and(|e| e.to_string().contains("is not Moonraker's pinned")),
        "{webcam:?}"
    );

    up.store(false, Ordering::SeqCst);
    let api = client.send_command(PrinterCommand::PushAll).await.err();
    front_task.abort();
    assert!(
        matches!(api, Some(PrintError::ProtocolError(_))),
        "a non-TLS answer is a handshake failure, not the webcam's pin mismatch: {api:?}"
    );
    Ok(())
}
