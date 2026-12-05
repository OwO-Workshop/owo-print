// SPDX-License-Identifier: Apache-2.0

//! PRINT-10 offline end-to-end pipeline: slice, stage a Micro-Approval card, approve it as the
//! human, then the real `BambuLanBackend` uploads over Implicit FTPS and starts over MQTTS.
//!
//! Every hop runs on loopback against the bambu crate's mocks plus a `:6000` JPEG camera, so it
//! needs no printer, no network, and no slicer binary.

mod common;
#[path = "../../owo-print-bambu/tests/support/ftps_mock.rs"]
mod ftps_mock;
#[path = "../../owo-print-bambu/tests/support/mqtt_mock.rs"]
mod mqtt_mock;

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{BoxResult, TestDir, TestResult, fleet, sliced_archive};
use ftps_mock::{MockFtpsServer, MockPasvBehavior, TEST_ACCESS_CODE};
use mqtt_mock::{BrokerEvent, MockTlsMqttBroker, generate_self_signed_acceptor};
use owo_print_bambu::{
    BambuCameraConfig, BambuFtpsConfig, BambuLanBackend, BambuMqttConfig, LEGACY_AUTH_PACKET_LEN,
    LEGACY_FRAME_HEADER_LEN,
};
use owo_print_cli::paths::Paths;
use owo_print_cli::service::PrintService;
use owo_print_core::{
    AccessCode, ApprovalDecision, CameraProtocol, CredentialStore, InMemoryCredentialStore,
    LanGuard, LanSocketAddr, PrinterId, PrinterModel,
};
use owo_print_slicer::{
    ModelInfo, SliceOutput, SliceRequest, SlicedArchiveManifest, SlicerBackend, SlicerError,
    SlicerKind, SlicerProbe,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::runtime::Runtime;

/// `p1s-shelf` in the shared fleet: a P1S, so its camera is the `:6000` JPEG-over-TLS stream.
const PRINTER: &str = "p1s-shelf";
/// Serial of `p1s-shelf`; MQTT topics and the access-code lookup key on it.
const SERIAL: &str = "01P00A123456789";
/// Bed frame the camera mock serves; SOI and EOI markers around a few body bytes.
const BED_JPEG: &[u8] = &[0xFF, 0xD8, 0x42, 0x42, 0x42, 0x42, 0xFF, 0xD9];
/// Bound on waiting for the MQTT start to reach the broker.
const WAIT: Duration = Duration::from_secs(10);

/// Fake slicer CLI: writes a minimal sliced archive where the real one would.
struct FakeSlicer;

impl SlicerBackend for FakeSlicer {
    fn probe(&self) -> Result<SlicerProbe, SlicerError> {
        Err(unused("probe"))
    }

    fn inspect_model(&self, _model_path: &Path) -> Result<ModelInfo, SlicerError> {
        Err(unused("inspect_model"))
    }

    fn slice(&self, request: &SliceRequest) -> Result<SliceOutput, SlicerError> {
        let archive = sliced_archive(220).map_err(|err| SlicerError::InvalidArgument {
            field: "archive",
            reason: err.to_string(),
        })?;
        fs::write(&request.output_path, archive).map_err(|err| SlicerError::InvalidArgument {
            field: "output_path",
            reason: err.to_string(),
        })?;
        Ok(SliceOutput {
            output_path: request.output_path.clone(),
            manifest: SlicedArchiveManifest::default(),
            duration_ms: 1,
            slicer_kind: SlicerKind::OrcaSlicer,
        })
    }
}

/// Error for slicer calls this pipeline never makes.
fn unused(field: &'static str) -> SlicerError {
    SlicerError::InvalidArgument {
        field,
        reason: "not used by the e2e pipeline".to_owned(),
    }
}

/// Loopback `:6000` camera: per connection, reads the auth packet, sends one framed JPEG, then
/// holds the stream open until the client hangs up. Returns its address and cert pin.
async fn start_camera_mock() -> BoxResult<(LanSocketAddr, String)> {
    let (acceptor, pin) = generate_self_signed_acceptor()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = LanGuard::allow_loopback_for_tests().validate_socket_addr(listener.local_addr()?)?;
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut auth = [0u8; LEGACY_AUTH_PACKET_LEN];
                if tls.read_exact(&mut auth).await.is_err() {
                    return;
                }
                // Legacy frame header: little-endian payload length, then zero padding.
                let mut header = [0u8; LEGACY_FRAME_HEADER_LEN];
                let Some(len) = header.get_mut(..4) else {
                    return;
                };
                len.copy_from_slice(&(BED_JPEG.len() as u32).to_le_bytes());
                if tls.write_all(&header).await.is_err()
                    || tls.write_all(BED_JPEG).await.is_err()
                    || tls.flush().await.is_err()
                {
                    return;
                }
                let mut sink = [0u8; 64];
                while matches!(tls.read(&mut sink).await, Ok(n) if n > 0) {}
            });
        }
    });
    Ok((addr, pin))
}

/// Records every broker event and answers each `pushall` with an idle `push_status` report,
/// as a real printer does on connect.
fn answer_pushall(rt: &Runtime, mut broker: MockTlsMqttBroker) -> Arc<Mutex<Vec<BrokerEvent>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    rt.spawn(async move {
        let report = json!({ "print": {
            "command": "push_status", "sequence_id": "1", "gcode_state": "IDLE",
            "bed_temper": 25.0, "nozzle_temper": 25.0,
        }});
        loop {
            let event = match broker.next_event().await {
                Ok(event) => event,
                // A quiet broker just times out; a closed one never comes back.
                Err(err) if err.to_string().contains("closed") => return,
                Err(_) => continue,
            };
            let pushall = matches!(&event, BrokerEvent::Publish { payload, .. }
                if String::from_utf8_lossy(payload).contains("pushall"));
            if let Ok(mut log) = log.lock() {
                log.push(event);
            }
            if pushall {
                let topic = format!("device/{SERIAL}/report");
                if broker
                    .publish_report(&topic, report.to_string().into_bytes())
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
    });
    seen
}

/// JSON payloads the client has published so far.
fn published(seen: &Mutex<Vec<BrokerEvent>>) -> BoxResult<Vec<Value>> {
    Ok(seen
        .lock()
        .map_err(|_| "broker log poisoned")?
        .iter()
        .filter_map(|event| match event {
            BrokerEvent::Publish { payload, .. } => serde_json::from_slice(payload).ok(),
            _ => None,
        })
        .collect())
}

/// Parses the first content block of a tool result as JSON; fails on a tool error.
fn ok_json(service: &PrintService, tool: &str, args: Value) -> BoxResult<Value> {
    let result = service.call(tool, args);
    let text = &result.content.first().ok_or("empty content")?.text;
    if result.is_error {
        return Err(format!("{tool} failed: {text}").into());
    }
    Ok(serde_json::from_str(text)?)
}

/// The whole pipeline, with nothing reaching the printer until the human approves.
#[test]
fn slice_stage_approve_uploads_over_ftps_then_starts_over_mqtt() -> TestResult {
    // The service blocks on its own runtime, so the mocks get a separate one and every service
    // call runs from this plain test thread.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let ftps = rt.block_on(MockFtpsServer::start(None, MockPasvBehavior::Normal, false))?;
    let broker = rt.block_on(MockTlsMqttBroker::start())?;
    let (camera_addr, camera_pin) = rt.block_on(start_camera_mock())?;
    let (mqtt_addr, mqtt_pin) = (broker.addr, broker.cert_sha256_hex.clone());
    let broker_log = answer_pushall(&rt, broker);

    let credentials = Arc::new(InMemoryCredentialStore::new());
    credentials.set_access_code(SERIAL, &AccessCode::parse(TEST_ACCESS_CODE)?)?;
    let backend = BambuLanBackend::new(
        BambuMqttConfig::new(mqtt_addr, SERIAL, PrinterModel::P1S, Some(mqtt_pin))?,
        BambuFtpsConfig::new(ftps.addr, SERIAL, Some(ftps.cert_sha256_hex.clone()))?,
        BambuCameraConfig::new(
            camera_addr,
            SERIAL,
            PrinterModel::P1S,
            CameraProtocol::Auto,
            Some(camera_pin),
        )?,
        credentials,
    )?;

    let dir = TestDir::new()?;
    let mut service = PrintService::new(fleet()?, &Paths::rooted_at(dir.path()));
    service.slicer = Some(Arc::new(FakeSlicer));
    service
        .backends
        .insert(PrinterId::parse(PRINTER)?, Arc::new(backend));

    // 1. Slice a model into the private slices dir.
    let model = common::write_file(&dir.path().join("models/cube.stl"), b"solid cube")?;
    let sliced = ok_json(
        &service,
        "owo_print_slice_model",
        json!({ "input_models": [model], "output_path": "cube.gcode.3mf" }),
    )?;
    let sliced_path = sliced["output_path"].as_str().ok_or("no output_path")?;
    let sliced_bytes = fs::read(sliced_path)?;

    // 2. Stage the start: the agent gets a card, never a print.
    let staged = ok_json(
        &service,
        "owo_print_upload_and_start_print",
        json!({ "printer_id": PRINTER, "file_path": sliced_path }),
    )?;
    assert_eq!(staged["status"], json!("prompt_user_required"));
    let id = staged["approval_id"].as_str().ok_or("no approval_id")?;
    let card = service.approval_card(id)?;
    assert_eq!(card["status"], json!("pending"));
    assert_eq!(card["camera"]["status"], json!("fresh"));
    assert_eq!(card["requires_manual_plate_check"], json!(false));
    assert!(
        ftps.state
            .lock()
            .map_err(|_| "ftps state poisoned")?
            .uploaded_bytes
            .is_empty(),
        "nothing may upload before the human approves"
    );
    assert!(
        published(&broker_log)?
            .iter()
            .all(|p| p["print"]["command"] != json!("project_file")),
        "nothing may start before the human approves"
    );

    // 3. The human approves through the in-process API the UI calls.
    let approved = service.resolve_approval(id, ApprovalDecision::Approve, false)?;
    assert_eq!(approved["status"], json!("approved"));

    // 4. The approved bytes landed on the printer's FTPS server, byte for byte.
    {
        let state = ftps.state.lock().map_err(|_| "ftps state poisoned")?;
        // Digests, so a mismatch prints two hashes rather than two byte dumps.
        assert_eq!(
            Sha256::digest(&state.uploaded_bytes),
            Sha256::digest(&sliced_bytes)
        );
        let remote = state.uploaded_path.as_deref().ok_or("no STOR")?;
        assert!(remote.ends_with("cube.gcode.3mf"), "{remote}");
        assert_eq!(state.rejected_non_resumed, 0);
    }

    // 5. Then exactly one `project_file` start went out over MQTTS, naming that file.
    let starts = || -> BoxResult<Vec<Value>> {
        Ok(published(&broker_log)?
            .into_iter()
            .filter(|p| p["print"]["command"] == json!("project_file"))
            .collect())
    };
    let deadline = Instant::now() + WAIT;
    while starts()?.is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    // QoS 0 publishes land asynchronously, so give a duplicate start time to show up.
    std::thread::sleep(Duration::from_millis(200));
    let starts = starts()?;
    assert_eq!(starts.len(), 1, "{starts:?}");
    let url = starts
        .first()
        .and_then(|s| s["print"]["url"].as_str())
        .ok_or("no url")?;
    assert!(url.ends_with("cube.gcode.3mf"), "{url}");
    Ok(())
}
