// SPDX-License-Identifier: Apache-2.0

//! PRINT-10 offline end-to-end pipeline: slice (a model, or a build123d `.step` through
//! `owo_print_cad_to_plate`), stage a Micro-Approval card, approve it as the human, then the real
//! `BambuLanBackend` uploads over Implicit FTPS, starts over MQTTS, and serves live telemetry,
//! camera frames, and the `AwaitingPlateClear` queue transition over `control.sock` Service RPC.
//!
//! Every hop runs on loopback against the bambu crate's mocks plus a `:6000` JPEG camera, so it
//! needs no printer, no network, and no slicer binary.

mod common;
#[path = "../../owo-print-bambu/tests/support/ftps_mock.rs"]
mod ftps_mock;
#[path = "../../owo-print-bambu/tests/support/mqtt_mock.rs"]
mod mqtt_mock;

use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use common::{BoxResult, TestDir, TestResult, sliced_archive};
use ftps_mock::{MockFtpsServer, MockPasvBehavior, TEST_ACCESS_CODE};
use mqtt_mock::{BrokerEvent, MockTlsMqttBroker, generate_self_signed_acceptor};
use owo_print_bambu::{
    BambuCameraConfig, BambuFtpsConfig, BambuLanBackend, BambuMqttConfig, LEGACY_AUTH_PACKET_LEN,
    LEGACY_FRAME_HEADER_LEN,
};
use owo_print_cli::ipc::{RpcClient, ToolCallResult, UnixIpcListener, serve_rpc_connection};
use owo_print_cli::paths::Paths;
use owo_print_cli::service::PrintService;
use owo_print_cli::ui_tools::{MAX_RPC_JPEG_BYTES, base64, validate_jpeg_bounded};
use owo_print_core::{
    AccessCode, ApprovalDecision, CameraProtocol, CredentialStore, InMemoryCredentialStore,
    LanGuard, LanSocketAddr, PrinterId, PrinterModel,
};
use owo_print_slicer::{
    InspectOptions, ModelInfo, PNG_SIGNATURE, SliceOutput, SliceRequest, SlicedArchiveManifest,
    SlicerBackend, SlicerError, SlicerKind, SlicerProbe, inspect_3mf, inspect_3mf_reader,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

/// `p1s-shelf` in the shared fleet: a P1S, so its camera is the `:6000` JPEG-over-TLS stream.
const PRINTER: &str = "p1s-shelf";
/// Serial of `p1s-shelf`; MQTT topics and the access-code lookup key on it.
const SERIAL: &str = "01P00A123456789";
/// Configured LAN IP of `p1s-shelf` in `common::FLEET_TOML`; must never leak over UI RPC.
const PRINTER_LAN_IP: &str = "10.0.0.20";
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

/// Header-only STEP stand-in for a build123d calibration cube, relative to this crate.
const CUBE_STEP: &str = "tests/fixtures/calibration_cube.step";
/// Filament the fake slice reports for the cube.
const CUBE_GRAMS: f64 = 6.25;
/// Print-time estimate the fake slice reports for the cube.
const CUBE_SECS: u64 = 1520;

/// Fake slicer CLI for CAD input: reports the cube's `--info` box, then writes a full plate
/// (G-code, PNG thumbnail, `slice_info` grams and ETA) stamped with the STEP's digest and
/// reports what `inspect_3mf` reads back from it, as the real CLI runner does.
struct StepSlicer;

impl SlicerBackend for StepSlicer {
    fn probe(&self) -> Result<SlicerProbe, SlicerError> {
        Err(unused("probe"))
    }

    fn inspect_model(&self, model_path: &Path) -> Result<ModelInfo, SlicerError> {
        Ok(ModelInfo {
            input_path: model_path.to_path_buf(),
            bounding_box_mm: Some([20.0; 3]),
            ..ModelInfo::default()
        })
    }

    fn slice(&self, request: &SliceRequest) -> Result<SliceOutput, SlicerError> {
        let bad = |field, reason: String| SlicerError::InvalidArgument { field, reason };
        let [model] = request.input_models.as_slice() else {
            return Err(bad("input_models", "expected the one cube".to_owned()));
        };
        let step = fs::read(model)?;
        if !step.starts_with(b"ISO-10303-21;") {
            return Err(bad("input_models", "not a STEP file".to_owned()));
        }
        let archive = plate_archive(&step).map_err(|err| bad("archive", err.to_string()))?;
        fs::write(&request.output_path, archive)?;
        let manifest =
            inspect_3mf(&request.output_path).map_err(|err| bad("output_path", err.to_string()))?;
        Ok(SliceOutput {
            output_path: request.output_path.clone(),
            manifest,
            duration_ms: 1,
            slicer_kind: SlicerKind::OrcaSlicer,
        })
    }
}

/// G-code comment naming the STEP the plate was sliced from.
fn step_tag(step: &[u8]) -> String {
    let hex: String = Sha256::digest(step)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("; source_step_sha256 = {hex}")
}

/// One-plate `.gcode.3mf` for the cube: PLA on nozzle 0, everything inside the plate.
fn plate_archive(step: &[u8]) -> BoxResult<Vec<u8>> {
    let slice_info = format!(
        r##"<?xml version="1.0" encoding="UTF-8"?>
<config><plate>
<metadata key="index" value="1"/>
<metadata key="prediction" value="{CUBE_SECS}"/>
<metadata key="weight" value="{CUBE_GRAMS}"/>
<metadata key="outside" value="false"/>
<object identify_id="1" name="calibration_cube.step" skipped="false"/>
<filament id="1" type="PLA" color="#FFFFFF" used_g="{CUBE_GRAMS}" group_id="0" nozzle_diameter="0.40"/>
</plate></config>"##
    );
    let settings = r#"{ "nozzle_diameter": ["0.4"], "nozzle_temperature": ["220"] }"#;
    let gcode = format!(
        "; HEADER_BLOCK_START\n; nozzle_temperature = 220\n; bed_temperature = 60\n{}\n; HEADER_BLOCK_END\nG28\n",
        step_tag(step)
    );
    // Signature plus a 128x128 RGB IHDR; the inspector checks the header, not the pixels.
    let png: Vec<u8> = PNG_SIGNATURE
        .iter()
        .copied()
        .chain(13u32.to_be_bytes())
        .chain(*b"IHDR")
        .chain(128u32.to_be_bytes())
        .chain(128u32.to_be_bytes())
        .chain([8, 2, 0, 0, 0, 0, 0, 0, 0])
        .collect();
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut cursor);
        for (name, bytes) in [
            ("Metadata/slice_info.config", slice_info.as_bytes()),
            ("Metadata/project_settings.config", settings.as_bytes()),
            ("Metadata/plate_1.gcode", gcode.as_bytes()),
            ("Metadata/plate_1.png", png.as_slice()),
        ] {
            zip.start_file(name, SimpleFileOptions::default())?;
            zip.write_all(bytes)?;
        }
        zip.finish()?;
    }
    Ok(cursor.into_inner())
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

/// Records every broker event, answers each `pushall` with an idle `push_status` report (as a
/// real printer does on connect), and forwards any synthetic reports sent on the returned channel.
fn answer_pushall(
    rt: &Runtime,
    mut broker: MockTlsMqttBroker,
) -> (Arc<Mutex<Vec<BrokerEvent>>>, mpsc::UnboundedSender<Value>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let (report_tx, mut report_rx) = mpsc::unbounded_channel::<Value>();
    rt.spawn(async move {
        let report = json!({ "print": {
            "command": "push_status", "sequence_id": "1", "gcode_state": "IDLE",
            "bed_temper": 25.0, "nozzle_temper": 25.0,
            // Toolhead and spool, so cad-to-plate can plan slots from live telemetry.
            "nozzle_type": "hardened_steel", "nozzle_diameter": "0.4",
            "vt_tray": { "id": "254", "tray_type": "PLA", "tray_color": "FFFFFFFF" },
        }});
        let topic = format!("device/{SERIAL}/report");
        loop {
            tokio::select! {
                event = broker.next_event() => {
                    let event = match event {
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
                    if pushall
                        && broker
                            .publish_report(&topic, report.to_string().into_bytes())
                            .await
                            .is_err()
                    {
                        return;
                    }
                }
                outbound = report_rx.recv() => {
                    let Some(status) = outbound else {
                        return;
                    };
                    if broker
                        .publish_report(&topic, status.to_string().into_bytes())
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
        }
    });
    (seen, report_tx)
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
fn parse_tool_json(tool: &str, result: ToolCallResult) -> BoxResult<Value> {
    let text = &result.content.first().ok_or("empty content")?.text;
    if result.is_error {
        return Err(format!("{tool} failed: {text}").into());
    }
    Ok(serde_json::from_str(text)?)
}

/// Calls a tool directly on `service` and parses its JSON payload.
fn ok_json(service: &PrintService, tool: &str, args: Value) -> BoxResult<Value> {
    parse_tool_json(tool, service.call(tool, args))
}

/// Calls a tool over the `AF_UNIX` `control.sock` Service RPC client, checks no access code or
/// printer LAN IP leaked in the JSON reply, and returns the parsed payload.
fn rpc_ok_json(client: &mut RpcClient, tool: &str, args: Value) -> BoxResult<Value> {
    let value = parse_tool_json(tool, client.call_tool(tool, args)?)?;
    let serialized = value.to_string();
    assert!(
        !serialized.contains(TEST_ACCESS_CODE),
        "{tool} leaked printer access code"
    );
    assert!(
        !serialized.contains(PRINTER_LAN_IP),
        "{tool} leaked printer LAN IP"
    );
    Ok(value)
}

/// Mocks on their own runtime and a `PrintService` whose `p1s-shelf` is a real
/// `BambuLanBackend` pointed at them.
///
/// Fields drop in order, so the service goes before the runtime its mocks run on.
struct Rig {
    service: Arc<PrintService>,
    dir: TestDir,
    ftps: MockFtpsServer,
    broker_log: Arc<Mutex<Vec<BrokerEvent>>>,
    broker_reports: mpsc::UnboundedSender<Value>,
    _rt: Runtime,
}

impl Rig {
    /// Starts the FTPS, MQTT and camera mocks and wires `slicer` into a fresh service.
    fn start(slicer: Arc<dyn SlicerBackend>) -> BoxResult<Self> {
        // The service blocks on its own runtime, so the mocks get a separate one and every
        // service call runs from the plain test thread.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let ftps = rt.block_on(MockFtpsServer::start(None, MockPasvBehavior::Normal, false))?;
        let broker = rt.block_on(MockTlsMqttBroker::start())?;
        let (camera_addr, camera_pin) = rt.block_on(start_camera_mock())?;
        let (mqtt_addr, mqtt_pin) = (broker.addr, broker.cert_sha256_hex.clone());
        let (broker_log, broker_reports) = answer_pushall(&rt, broker);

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
        let mut service =
            PrintService::new(common::prompt_user_fleet()?, &Paths::rooted_at(dir.path()));
        service.slicer = Some(slicer);
        service
            .backends
            .insert(PrinterId::parse(PRINTER)?, Arc::new(backend));
        Ok(Self {
            service: Arc::new(service),
            dir,
            ftps,
            broker_log,
            broker_reports,
            _rt: rt,
        })
    }

    /// Pushes one synthetic `push_status` report from the mock broker to the connected client.
    fn push_status(&self, status: Value) -> TestResult {
        self.broker_reports
            .send(status)
            .map_err(|_| "mock broker report channel closed")?;
        Ok(())
    }

    /// Stages `start_args` as a card, checks nothing reached the printer, then approves it.
    fn stage_and_approve(&self, start_args: Value) -> TestResult {
        let staged = ok_json(
            &self.service,
            "owo_print_upload_and_start_print",
            start_args,
        )?;
        assert_eq!(staged["status"], json!("prompt_user_required"));
        let id = staged["approval_id"].as_str().ok_or("no approval_id")?;
        let card = self.service.approval_card(id)?;
        assert_eq!(card["status"], json!("pending"));
        assert_eq!(card["camera"]["status"], json!("fresh"));
        assert_eq!(card["requires_manual_plate_check"], json!(false));
        assert!(
            self.ftps
                .state
                .lock()
                .map_err(|_| "ftps state poisoned")?
                .uploaded_bytes
                .is_empty(),
            "nothing may upload before the human approves"
        );
        assert!(
            published(&self.broker_log)?
                .iter()
                .all(|p| p["print"]["command"] != json!("project_file")),
            "nothing may start before the human approves"
        );

        // The human approves through the in-process API the UI calls.
        let approved = self
            .service
            .resolve_approval(id, ApprovalDecision::Approve, false)?;
        assert_eq!(approved["status"], json!("approved"));
        Ok(())
    }

    /// Bytes the FTPS mock received, after checking the STOR named `file` and TLS session
    /// reuse held on the data channel.
    fn uploaded(&self, file: &str) -> BoxResult<Vec<u8>> {
        let state = self.ftps.state.lock().map_err(|_| "ftps state poisoned")?;
        let remote = state.uploaded_path.as_deref().ok_or("no STOR")?;
        assert!(
            remote.ends_with(&format!("/{file}")) || remote == file,
            "{remote}"
        );
        assert_eq!(state.rejected_non_resumed, 0);
        Ok(state.uploaded_bytes.clone())
    }

    /// Waits for the MQTT start, checks exactly one `project_file` went out naming `file`, and
    /// returns its `print` object.
    fn assert_one_start(&self, file: &str) -> BoxResult<Value> {
        let starts = || -> BoxResult<Vec<Value>> {
            Ok(published(&self.broker_log)?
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
        let start = starts.into_iter().next().ok_or("no start")?["print"].take();
        let url = start["url"].as_str().ok_or("no url")?;
        assert!(url.ends_with(&format!("/{file}")), "{url}");
        Ok(start)
    }
}

/// The whole pipeline, with nothing reaching the printer until the human approves.
#[test]
fn slice_stage_approve_uploads_over_ftps_then_starts_over_mqtt() -> TestResult {
    let rig = Rig::start(Arc::new(FakeSlicer))?;

    // 1. Slice a model into the private slices dir.
    let model = common::write_file(&rig.dir.path().join("models/cube.stl"), b"solid cube")?;
    let sliced = ok_json(
        &rig.service,
        "owo_print_slice_model",
        json!({ "input_models": [model], "output_path": "cube.gcode.3mf" }),
    )?;
    let sliced_path = sliced["output_path"].as_str().ok_or("no output_path")?;
    let sliced_bytes = fs::read(sliced_path)?;

    // 2-3. Stage the start as a card, then approve it as the human.
    rig.stage_and_approve(json!({ "printer_id": PRINTER, "file_path": sliced_path }))?;

    // 4. The approved bytes landed on the printer's FTPS server, byte for byte. Digests, so a
    // mismatch prints two hashes rather than two byte dumps.
    assert_eq!(
        Sha256::digest(rig.uploaded("cube.gcode.3mf")?),
        Sha256::digest(&sliced_bytes)
    );

    // 5. Then exactly one `project_file` start went out over MQTTS, naming that file.
    rig.assert_one_start("cube.gcode.3mf")?;
    Ok(())
}

/// PRINT-10b: a build123d `.step` through `owo_print_cad_to_plate`, then the same card,
/// approval, FTPS upload and MQTT start. The uploaded file must be the cad-to-plate output.
#[test]
fn step_cad_to_plate_stage_approve_uploads_that_plate_then_starts() -> TestResult {
    let rig = Rig::start(Arc::new(StepSlicer))?;
    let fixture = fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(CUBE_STEP))?;
    let model = common::write_file(
        &rig.dir.path().join("models/calibration_cube.step"),
        &fixture,
    )?;

    // 1. CAD to plate: fit-check, slice once, plan slots from the printer's live telemetry.
    let plan = ok_json(
        &rig.service,
        "owo_print_cad_to_plate",
        json!({ "printer_id": PRINTER, "models": [model], "output_path": "cube.gcode.3mf" }),
    )?;
    let plate_path = plan["plan"]["output_path"]
        .as_str()
        .ok_or("no plan.output_path")?;
    let plate_bytes = fs::read(plate_path)?;
    let start_args = plan["start_print_args"].clone();
    assert_eq!(start_args["file_path"], json!(plate_path));

    // 2-3. Its start_print_args stage the card unchanged; the human approves.
    rig.stage_and_approve(start_args.clone())?;

    // 4. The upload is the cad-to-plate plate, byte for byte...
    let uploaded = rig.uploaded("cube.gcode.3mf")?;
    assert_eq!(Sha256::digest(&uploaded), Sha256::digest(&plate_bytes));

    // ...sliced from this fixture, with G-code, a PNG thumbnail, filament grams and an ETA.
    let manifest = inspect_3mf_reader(
        Cursor::new(&uploaded),
        u64::try_from(uploaded.len())?,
        &InspectOptions::default(),
    )?;
    let [plate] = manifest.plates.as_slice() else {
        return Err(format!("expected one plate, got {}", manifest.plates.len()).into());
    };
    assert_eq!(
        plate.gcode_nozzle_temp_c,
        Some(220.0),
        "G-code header parsed"
    );
    let thumb = plate.thumbnail.as_ref().ok_or("no plate thumbnail")?;
    assert_eq!((thumb.width, thumb.height), (128, 128));
    assert_eq!(plate.weight_grams, Some(CUBE_GRAMS));
    let grams: Vec<_> = plate.filaments.iter().map(|f| f.used_g).collect();
    assert_eq!(grams, vec![Some(CUBE_GRAMS)]);
    assert_eq!(manifest.total_prediction_secs, CUBE_SECS);
    let mut gcode = String::new();
    zip::ZipArchive::new(Cursor::new(&uploaded))?
        .by_name("Metadata/plate_1.gcode")?
        .read_to_string(&mut gcode)?;
    assert!(
        gcode.contains(&step_tag(&fixture)),
        "plate not sliced from the fixture"
    );

    // 5. One `project_file` start, naming that plate and carrying the plan's slot routing.
    let start = rig.assert_one_start("cube.gcode.3mf")?;
    assert_eq!(start["use_ams"], start_args["use_ams"]);
    // A P1S takes the legacy flat mapping: the external spool is 254.
    let flat = &plan["plan"]["slot_plan"]["mapping"]["ams_mapping"];
    assert_eq!(*flat, json!([254]));
    assert_eq!(start["ams_mapping"], *flat);
    Ok(())
}

/// Polls `owo_print_get_status` over `control.sock` until the mock broker's `push_status` report
/// with `expected_seq` has been merged into live telemetry.
fn wait_for_status(client: &mut RpcClient, expected_seq: &str) -> BoxResult<Value> {
    let deadline = Instant::now() + WAIT;
    loop {
        let status = rpc_ok_json(
            client,
            "owo_print_get_status",
            json!({ "printer_id": PRINTER }),
        )?;
        if status["sequence_id"] == json!(expected_seq) {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for status sequence_id={expected_seq}; last={status}"
            )
            .into());
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// PRINT-10c: WebView/UI Service RPC leg over real `AF_UNIX` `control.sock` after MQTT start:
/// synthetic `push_status` frames (`PREPARE` -> `RUNNING` 1/10 -> `RUNNING` 10/10 -> `FINISH`),
/// live telemetry & `status_pill`, camera JPEG frame, redaction checks, and `AwaitingPlateClear`.
///
/// Under P1 (`owo-spec#12`), HTTP CSP headers live in `owo-control`'s WebView proxy while
/// `owo-printd` serves these Service RPC tools; `SimPrintTerminalBridge` remains tracked by `#41`.
#[test]
fn webview_rpc_telemetry_camera_and_plate_clear_queue_leg() -> TestResult {
    let rig = Rig::start(Arc::new(StepSlicer))?;

    // Serve the real `AF_UNIX` `control.sock` Service RPC endpoint that `owo-control` proxies.
    let sock = rig.dir.path().join("control.sock");
    let listener = UnixIpcListener::bind(&sock)?;
    let server_svc = Arc::clone(&rig.service);
    let server = thread::spawn(move || -> Result<(), String> {
        let (stream, peer) = listener.accept_verified().map_err(|err| err.to_string())?;
        serve_rpc_connection(stream, &peer, server_svc.as_ref()).map_err(|err| err.to_string())
    });
    let mut rpc = RpcClient::connect(&sock, WAIT)?;

    // 1. Slice a cube plate and stage the start Micro-Approval Card.
    let fixture = fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(CUBE_STEP))?;
    let model = common::write_file(
        &rig.dir.path().join("models/calibration_cube.step"),
        &fixture,
    )?;
    let plan = rpc_ok_json(
        &mut rpc,
        "owo_print_cad_to_plate",
        json!({ "printer_id": PRINTER, "models": [model], "output_path": "cube.gcode.3mf" }),
    )?;
    let staged = rpc_ok_json(
        &mut rpc,
        "owo_print_upload_and_start_print",
        plan["start_print_args"].clone(),
    )?;
    assert_eq!(staged["status"], json!("prompt_user_required"));
    let approval_id = staged["approval_id"]
        .as_str()
        .ok_or("no approval_id")?
        .to_owned();

    // 2. Inspect pending approval card and plate preview over `control.sock` before approving.
    let listed = rpc_ok_json(&mut rpc, "owo_print_list_approvals", json!({}))?;
    let approvals = listed["approvals"]
        .as_array()
        .ok_or("approvals not array")?;
    assert_eq!(approvals.len(), 1);
    assert_eq!(approvals[0]["approval_id"], json!(approval_id));
    assert!(approvals[0]["printer"].get("lan_ip").is_none());
    assert!(approvals[0]["camera"]["snapshot"].get("path").is_none());

    let preview = rpc_ok_json(
        &mut rpc,
        "owo_print_get_plate_preview",
        json!({ "approval_id": approval_id }),
    )?;
    assert_eq!(preview["file"], json!("cube.gcode.3mf"));
    assert_eq!(preview["plate"]["index"], json!(1));
    assert!(
        preview["thumbnail"]
            .as_str()
            .is_some_and(|u| u.starts_with("data:image/png;base64,"))
    );

    // 3. Human approves -> FTPS upload -> single MQTT `project_file` start.
    let approved = rig
        .service
        .resolve_approval(&approval_id, ApprovalDecision::Approve, false)?;
    assert_eq!(approved["status"], json!("approved"));
    rig.assert_one_start("cube.gcode.3mf")?;

    // 4. Push synthetic `push_status` frames: PREPARE -> RUNNING 1/10 -> RUNNING 10/10 -> FINISH.
    rig.push_status(json!({ "print": {
        "command": "push_status",
        "sequence_id": "2",
        "gcode_state": "PREPARE",
        "bed_temper": 45.0,
        "bed_target_temper": 60.0,
        "nozzle_temper": 140.0,
        "nozzle_target_temper": 220.0,
        "layer_num": 0,
        "total_layer_num": 10,
        "mc_percent": 0,
    }}))?;
    let prepare = wait_for_status(&mut rpc, "2")?;
    assert_eq!(prepare["gcode_state"], json!("prepare"));
    assert_eq!(prepare["status_pill"], json!("thinking"));
    assert_eq!(prepare["bed_temp_c"], json!(45.0));
    assert_eq!(prepare["bed_target_temp_c"], json!(60.0));
    assert_eq!(prepare["nozzles"][0]["temp_c"], json!(140.0));
    assert_eq!(prepare["nozzles"][0]["target_temp_c"], json!(220.0));
    assert_eq!(prepare["layer_num"], json!(0));
    assert_eq!(prepare["total_layer_num"], json!(10));

    let mid_queue = rpc_ok_json(
        &mut rpc,
        "owo_print_queue_list",
        json!({ "printer_id": PRINTER }),
    )?;
    assert_eq!(mid_queue["plates"][PRINTER]["state"], json!("printing"));
    assert_eq!(mid_queue["plates"][PRINTER]["started"], json!(true));

    rig.push_status(json!({ "print": {
        "command": "push_status",
        "sequence_id": "3",
        "gcode_state": "RUNNING",
        "bed_temper": 60.0,
        "bed_target_temper": 60.0,
        "nozzle_temper": 220.0,
        "nozzle_target_temper": 220.0,
        "layer_num": 1,
        "total_layer_num": 10,
        "mc_percent": 10,
    }}))?;
    let running_1 = wait_for_status(&mut rpc, "3")?;
    assert_eq!(running_1["gcode_state"], json!("running"));
    assert_eq!(running_1["status_pill"], json!("working"));
    assert_eq!(running_1["bed_temp_c"], json!(60.0));
    assert_eq!(running_1["nozzles"][0]["temp_c"], json!(220.0));
    assert_eq!(running_1["layer_num"], json!(1));
    assert_eq!(running_1["total_layer_num"], json!(10));
    assert_eq!(running_1["print_percent"], json!(10));

    // 5. Read the live camera frame over `control.sock` and validate JPEG bytes + redaction.
    let frame = rpc_ok_json(
        &mut rpc,
        "owo_print_get_camera_frame",
        json!({ "printer_id": PRINTER }),
    )?;
    assert_eq!(frame["printer_id"], json!(PRINTER));
    assert_eq!(frame["content_type"], json!("image/jpeg"));
    assert!(frame.get("path").is_none(), "must not leak local path");
    validate_jpeg_bounded(BED_JPEG, MAX_RPC_JPEG_BYTES)
        .map_err(|err| format!("invalid BED_JPEG: {err}"))?;
    assert_eq!(
        frame["data_url"],
        json!(format!("data:image/jpeg;base64,{}", base64(BED_JPEG)))
    );

    rig.push_status(json!({ "print": {
        "command": "push_status",
        "sequence_id": "4",
        "gcode_state": "RUNNING",
        "bed_temper": 60.0,
        "bed_target_temper": 60.0,
        "nozzle_temper": 220.0,
        "nozzle_target_temper": 220.0,
        "layer_num": 10,
        "total_layer_num": 10,
        "mc_percent": 100,
    }}))?;
    let running_10 = wait_for_status(&mut rpc, "4")?;
    assert_eq!(running_10["gcode_state"], json!("running"));
    assert_eq!(running_10["status_pill"], json!("working"));
    assert_eq!(running_10["layer_num"], json!(10));
    assert_eq!(running_10["total_layer_num"], json!(10));
    assert_eq!(running_10["print_percent"], json!(100));

    rig.push_status(json!({ "print": {
        "command": "push_status",
        "sequence_id": "5",
        "gcode_state": "FINISH",
        "bed_temper": 35.0,
        "bed_target_temper": 0.0,
        "nozzle_temper": 40.0,
        "nozzle_target_temper": 0.0,
        "layer_num": 10,
        "total_layer_num": 10,
        "mc_percent": 100,
    }}))?;
    let finished = wait_for_status(&mut rpc, "5")?;
    assert_eq!(finished["gcode_state"], json!("finish"));
    assert_eq!(finished["status_pill"], json!("happy"));
    assert_eq!(finished["bed_temp_c"], json!(35.0));
    assert_eq!(finished["nozzles"][0]["temp_c"], json!(40.0));
    assert_eq!(finished["layer_num"], json!(10));
    assert_eq!(finished["total_layer_num"], json!(10));

    // 6. After FINISH, the print queue plate must transition to AwaitingPlateClear.
    let done_queue = rpc_ok_json(
        &mut rpc,
        "owo_print_queue_list",
        json!({ "printer_id": PRINTER }),
    )?;
    assert_eq!(
        done_queue["plates"][PRINTER]["state"],
        json!("awaiting_plate_clear")
    );
    assert_eq!(done_queue["plates"][PRINTER]["reason"], json!("finished"));

    drop(rpc);
    server
        .join()
        .map_err(|_| "rpc server thread panicked")?
        .map_err(|err| format!("rpc server failed: {err}"))?;
    Ok(())
}
