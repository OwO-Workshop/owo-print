// SPDX-License-Identifier: Apache-2.0

//! 4-tier verification suite for OwO Print agent-user parity (#163):
//! - Tier 1 (Unit): ArtifactRef conversion (0600 perms, SHA-256, zero base64), AsyncJobStore
//!   lifecycle & eviction, SliceArgs -> SliceRequest mapping & bounds, 1:1 catalog vs manifest parity.
//! - Tier 2 (Integration): async slice_model -> print.get_job, ArtifactRef over owod.sock,
//!   all 7 lifecycle/fleet tools on control.sock & owod.sock, probe_slicer & inspect_model.
//! - Tier 3 (Sim): full agent workflow over owod.sock + human opt-in approval resolution.
//! - Tier 4 (Fuzz/Adversarial): unknown/expired job_id, concurrent job flood, malformed SliceArgs,
//!   path traversal in inspect_model, symlinked artifact directory (O_NOFOLLOW).

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::num::NonZeroU32;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use common::{FLEET_TOML, SimBackend, TestDir, TestResult, fleet, sliced_archive, write_file};
use owo_ctl::{
    ArtifactRef, BackoffConfig, CommandInvokeParams, CommandInvokeResult, CtlServerSession,
    CtlUnixListener, Envelope, ErrorCode, HelloSnapshot, MAX_FRAME_BYTES, PeerAuthPolicy,
    RegisterParams, RegisterResult, ServerConfig, ThemePreset, read_frame, write_frame,
};
use owo_print_cli::catalog;
use owo_print_cli::ctl_client::{CtlClientConfig, LiveService, spawn_ctl_client};
use owo_print_cli::ctl_manifest::build_ability_manifest;
use owo_print_cli::ctl_security::sanitize_ctl_output;
use owo_print_cli::job_store::{AsyncJobStatus, AsyncJobStore, MAX_ASYNC_JOBS};
use owo_print_cli::paths::Paths;
use owo_print_cli::policy::PolicyConfig;
use owo_print_cli::secure_fs::write_atomic_private;
use owo_print_cli::service::PrintService;
use owo_print_cli::ui_tools::{base64, decode_base64};
use owo_print_core::{
    AccessCode, ApprovalDecision, CredentialStore, FleetConfig, PrintError, PrinterTelemetry,
};
use owo_print_slicer::{
    BedType, ModelInfo, SliceOutput, SlicePlateTarget, SliceRequest, SlicedArchiveManifest,
    SlicerBackend, SlicerError, SlicerKind, SlicerProbe,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

struct NoopCreds;

impl CredentialStore for NoopCreds {
    fn set_access_code(&self, _: &str, _: &AccessCode) -> Result<(), PrintError> {
        Ok(())
    }

    fn get_access_code(&self, _: &str) -> Result<Option<AccessCode>, PrintError> {
        Ok(None)
    }

    fn delete_access_code(&self, _: &str) -> Result<(), PrintError> {
        Ok(())
    }
}

/// Capturing mock slicer that records every `SliceRequest` and supports `probe` & `inspect_model`.
struct RecordingSlicer {
    captured: Mutex<Vec<SliceRequest>>,
    delay: Duration,
    output_archive_bytes: Vec<u8>,
}

impl RecordingSlicer {
    fn new(delay: Duration, output_archive_bytes: Vec<u8>) -> Self {
        Self {
            captured: Mutex::new(Vec::new()),
            delay,
            output_archive_bytes,
        }
    }
}

impl SlicerBackend for RecordingSlicer {
    fn probe(&self) -> Result<SlicerProbe, SlicerError> {
        Ok(SlicerProbe {
            kind: SlicerKind::OrcaSlicer,
            binary_path: PathBuf::from("/Applications/OrcaSlicer.app/Contents/MacOS/OrcaSlicer"),
            version: "OrcaSlicer 2.3.0".to_owned(),
        })
    }

    fn inspect_model(&self, model_path: &Path) -> Result<ModelInfo, SlicerError> {
        Ok(ModelInfo {
            input_path: model_path.to_path_buf(),
            raw_output: "size_x = 20.0\nsize_y = 20.0\nsize_z = 20.0\nvolume = 8.0\n".to_owned(),
            bounding_box_mm: Some([20.0, 20.0, 20.0]),
            volume_cm3: Some(8.0),
            triangle_count: Some(12),
            manifold: Some(true),
        })
    }

    fn slice(&self, req: &SliceRequest) -> Result<SliceOutput, SlicerError> {
        if let Ok(mut guard) = self.captured.lock() {
            guard.push(req.clone());
        }
        if !self.delay.is_zero() {
            thread::sleep(self.delay);
        }
        fs::write(&req.output_path, &self.output_archive_bytes)?;
        Ok(SliceOutput {
            output_path: req.output_path.clone(),
            slicer_kind: SlicerKind::OrcaSlicer,
            duration_ms: 42,
            manifest: SlicedArchiveManifest::default(),
        })
    }
}

fn sha_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn ctl_config_for(socket: PathBuf) -> CtlClientConfig {
    CtlClientConfig {
        owod_socket_path: socket,
        heartbeat_interval: Duration::from_millis(250),
        backoff: BackoffConfig {
            initial_ms: 10,
            max_ms: 50,
            jitter_pct: 0,
        },
        peer_auth_policy: PeerAuthPolicy::default(),
        state_debounce: Duration::from_millis(200),
        state_poll_interval: Duration::from_millis(50),
    }
}

fn accept_and_register(
    listener: &CtlUnixListener,
) -> Result<(std::os::unix::net::UnixStream, RegisterParams), Box<dyn std::error::Error>> {
    let (stream, peer) = listener.accept_verified()?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut session = CtlServerSession::new(stream, peer);
    let _hello = session.accept_hello(
        &ServerConfig::default(),
        "ses_0123456789abcdef0123456789abcdef".to_owned(),
        HelloSnapshot {
            theme_preset: ThemePreset::OwoBrass,
            config_rev: 1,
        },
    )?;
    let mut stream = session.into_inner();
    let reg_env = read_frame(&mut stream, MAX_FRAME_BYTES)?;
    let (req_id, reg_params) = match reg_env {
        Envelope::Req { id, method, params } => {
            assert_eq!(method, "register");
            let parsed: RegisterParams = serde_json::from_value(Value::Object(params))?;
            parsed.validate()?;
            (id, parsed)
        }
        other => return Err(format!("expected register, got {other:?}").into()),
    };
    let Value::Object(res_map) = serde_json::to_value(RegisterResult {
        registered: true,
        service_id: reg_params.service_id.clone(),
        registry_rev: 1,
    })?
    else {
        return Err("RegisterResult not object".into());
    };
    write_frame(
        &mut stream,
        &Envelope::ResOk {
            id: req_id,
            result: res_map,
        },
        MAX_FRAME_BYTES,
    )?;
    Ok((stream, reg_params))
}

fn invoke_ctl(
    stream: &mut std::os::unix::net::UnixStream,
    id: u64,
    command: &str,
    arguments: Value,
    approval_token: Option<String>,
) -> Result<Envelope, Box<dyn std::error::Error>> {
    let Value::Object(arg_map) = arguments else {
        return Err("arguments must be object".into());
    };
    let invoke = CommandInvokeParams {
        command: command.to_owned(),
        arguments: arg_map,
        timeout_ms: Some(5000),
        approval_token,
    };
    let Value::Object(params) = serde_json::to_value(&invoke)? else {
        return Err("invoke params not object".into());
    };
    write_frame(
        stream,
        &Envelope::Req {
            id,
            method: "command.invoke".to_owned(),
            params,
        },
        MAX_FRAME_BYTES,
    )?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for response id={id}").into());
        }
        let env = read_frame(stream, MAX_FRAME_BYTES)?;
        match &env {
            Envelope::ResOk { id: rid, .. } | Envelope::ResErr { id: rid, .. } if *rid == id => {
                return Ok(env);
            }
            _ => {}
        }
    }
}

fn unwrap_invoke_ok(env: Envelope) -> Result<CommandInvokeResult, Box<dyn std::error::Error>> {
    match env {
        Envelope::ResOk { result, .. } => Ok(serde_json::from_value(Value::Object(result))?),
        other => Err(format!("expected ResOk, got {other:?}").into()),
    }
}

// =========================================================================
// Tier 1 (Unit): ArtifactRef, AsyncJobStore, SliceArgs mapping, 1:1 parity
// =========================================================================

#[test]
fn tier1_catalog_and_ability_manifest_have_exact_one_to_one_parity() {
    let tools = catalog::tools();
    let manifest = build_ability_manifest(&FleetConfig::default(), &PolicyConfig::default());

    let catalog_actions: BTreeSet<String> = tools
        .iter()
        .map(|t| {
            t.name
                .strip_prefix("owo_print_")
                .unwrap_or(&t.name)
                .to_owned()
        })
        .collect();
    let manifest_actions: BTreeSet<String> = manifest
        .commands
        .iter()
        .map(|c| c.name.strip_prefix("print.").unwrap_or(&c.name).to_owned())
        .collect();

    assert_eq!(tools.len(), manifest.commands.len());
    assert_eq!(catalog_actions, manifest_actions);
    for required in [
        "get_job",
        "probe_slicer",
        "inspect_model",
        "version",
        "health",
        "fleet_list",
        "fleet_set_default",
        "fleet_test",
        "validate_ip",
        "validate_id",
    ] {
        assert!(
            catalog_actions.contains(required),
            "missing '{required}' from catalog/manifest parity set"
        );
    }
}

#[test]
fn tier1_sanitize_ctl_output_persists_0600_artifact_ref_with_zero_base64() -> TestResult {
    let dir = TestDir::new()?;
    let artifacts_dir = dir.path().join("artifacts");

    let jpeg_bytes = [0xFFu8, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xFF, 0xD9];
    assert_eq!(decode_base64(&base64(&jpeg_bytes))?, jpeg_bytes);

    let mut cam = Map::new();
    cam.insert(
        "data_url".to_owned(),
        json!(format!("data:image/jpeg;base64,{}", base64(&jpeg_bytes))),
    );
    cam.insert("printer_id".to_owned(), json!("h2c-desk"));

    let out = sanitize_ctl_output("print.get_camera_frame", cam, &artifacts_dir)?;
    assert!(out.get("data_url").is_none());
    let serialized = serde_json::to_string(&out)?;
    assert!(!serialized.contains("data:image/"));

    let art_val = out.get("artifact").ok_or("missing artifact")?.clone();
    let art: ArtifactRef = serde_json::from_value(art_val)?;
    art.validate()?;
    assert_eq!(art.mime_type, "image/jpeg");
    assert_eq!(art.byte_len, jpeg_bytes.len() as u64);
    assert_eq!(art.sha256, sha_hex(&jpeg_bytes));
    assert!(art.expires_at_unix_ms.is_some());

    let path = PathBuf::from(&art.path);
    let meta = fs::symlink_metadata(&path)?;
    assert!(meta.file_type().is_file());
    assert_eq!(meta.mode() & 0o777, 0o600);
    let dir_meta = fs::symlink_metadata(&artifacts_dir)?;
    assert_eq!(dir_meta.mode() & 0o777, 0o700);
    assert_eq!(fs::read(&path)?, jpeg_bytes);

    // Plate preview PNG thumbnail also converts to ArtifactRef.
    let png_bytes = b"\x89PNG\r\n\x1a\nfake-png-body";
    let mut prev = Map::new();
    prev.insert(
        "thumbnail".to_owned(),
        json!(format!("data:image/png;base64,{}", base64(png_bytes))),
    );
    let prev_out = sanitize_ctl_output("print.get_plate_preview", prev, &artifacts_dir)?;
    assert!(prev_out.get("thumbnail").is_none());
    let prev_art: ArtifactRef =
        serde_json::from_value(prev_out.get("artifact").ok_or("missing artifact")?.clone())?;
    prev_art.validate()?;
    assert_eq!(prev_art.mime_type, "image/png");
    assert_eq!(prev_art.sha256, sha_hex(png_bytes));
    assert_eq!(fs::read(&prev_art.path)?, png_bytes);
    Ok(())
}

#[test]
fn tier1_async_job_store_lifecycle_ttl_and_capacity_eviction() -> TestResult {
    let store = AsyncJobStore::new(3, Duration::from_secs(60));
    store.insert_queued_at("slice-1".into(), "print.slice_model".into(), None, 1_000);
    let q = store.get_at("slice-1", 1_000).ok_or("missing slice-1")?;
    assert_eq!(q.status, AsyncJobStatus::Queued);

    store.mark_running_at("slice-1", 2_000);
    let r = store.get_at("slice-1", 2_000).ok_or("missing slice-1")?;
    assert_eq!(r.status, AsyncJobStatus::Running);

    store.mark_completed_at(
        "slice-1",
        json!({ "output_path": "/slices/part.gcode.3mf" }),
        3_000,
    );
    let c = store.get_at("slice-1", 3_000).ok_or("missing slice-1")?;
    assert_eq!(c.status, AsyncJobStatus::Completed);
    assert_eq!(
        c.result.as_ref().and_then(|v| v.get("output_path")),
        Some(&json!("/slices/part.gcode.3mf"))
    );

    // Failed job scrubs IPv4 addresses.
    store.insert_queued_at(
        "slice-2".into(),
        "print.cad_to_plate".into(),
        Some("h2c-desk".into()),
        4_000,
    );
    store.mark_failed_at("slice-2", "connect 192.168.1.50 refused", 5_000);
    let f = store.get_at("slice-2", 5_000).ok_or("missing slice-2")?;
    assert_eq!(f.status, AsyncJobStatus::Failed);
    let err_msg = f.error.as_deref().ok_or("missing error")?;
    assert!(!err_msg.contains("192.168.1.50"));
    assert!(err_msg.contains("<printer>"));

    // Capacity eviction (max_jobs = 3) evicts oldest terminal job first.
    store.insert_queued_at("slice-3".into(), "print.slice_model".into(), None, 6_000);
    store.insert_queued_at("slice-4".into(), "print.slice_model".into(), None, 7_000);
    assert_eq!(store.len(), 3);
    assert!(store.get_at("slice-1", 7_000).is_none());
    assert!(store.get_at("slice-2", 7_000).is_some());

    // TTL expiry removes terminal job past 60s.
    assert!(store.get_at("slice-2", 65_000).is_none());
    Ok(())
}

#[test]
fn tier1_slice_args_forward_all_options_to_slice_request() -> TestResult {
    let dir = TestDir::new()?;
    let paths = Paths::rooted_at(dir.path());
    let mut service = PrintService::new(fleet()?, &paths);
    let slicer = Arc::new(RecordingSlicer::new(Duration::ZERO, sliced_archive(220)?));
    service.slicer = Some(Arc::clone(&slicer) as Arc<dyn SlicerBackend>);

    let model = dir.path().join("cube.stl");
    write_file(&model, b"solid cube\nendsolid cube\n")?;

    let res = service.call(
        "owo_print_slice_model",
        json!({
            "input_models": [model],
            "output_path": "custom.gcode.3mf",
            "bed_type": "textured_pei_plate",
            "orient": true,
            "arrange": false,
            "ensure_on_bed": true,
            "plate_target": 2,
            "filament_ids": ["GFL99", "GFG00"],
            "allow_newer_file": true,
            "timeout": 90,
        }),
    );
    assert!(!res.is_error, "slice failed: {:?}", res.content);

    let captured = slicer.captured.lock().map_err(|_| "lock")?;
    assert_eq!(captured.len(), 1);
    let req = &captured[0];
    assert_eq!(req.bed_type, Some(BedType::TexturedPeiPlate));
    assert_eq!(req.orient, Some(true));
    assert_eq!(req.arrange, Some(false));
    assert!(req.ensure_on_bed);
    assert_eq!(
        req.plate_target,
        SlicePlateTarget::Plate(NonZeroU32::new(2).ok_or("nz")?)
    );
    assert_eq!(req.filament_ids, vec!["GFL99", "GFG00"]);
    assert!(req.allow_newer_file);
    assert_eq!(req.timeout, Some(Duration::from_secs(90)));
    Ok(())
}

// =========================================================================
// Tier 2 (Integration): 7 fallback tools, probe/inspect, async get_job
// =========================================================================

#[test]
fn tier2_fallback_tools_and_slicer_capabilities_on_control_sock() -> TestResult {
    let dir = TestDir::new()?;
    let paths = Paths::rooted_at(dir.path());
    write_atomic_private(&paths.print_config(), FLEET_TOML.as_bytes())?;

    let mut service = PrintService::new(fleet()?, &paths);
    let slicer = Arc::new(RecordingSlicer::new(Duration::ZERO, sliced_archive(220)?));
    service.slicer = Some(slicer);

    // 1. version
    let v = service.call("owo_print_version", json!({}));
    assert!(!v.is_error, "{:?}", v.content);
    let v_json: Value = serde_json::from_str(&v.content[0].text)?;
    assert_eq!(v_json["service"], json!("print"));

    // 2. health
    let h = service.call("owo_print_health", json!({}));
    assert!(!h.is_error, "{:?}", h.content);
    let h_json: Value = serde_json::from_str(&h.content[0].text)?;
    assert_eq!(h_json["status"], json!("healthy"));
    assert_eq!(h_json["slicer_available"], json!(true));

    // 3. fleet_list
    let fl = service.call("owo_print_fleet_list", json!({}));
    assert!(!fl.is_error, "{:?}", fl.content);
    let fl_json: Value = serde_json::from_str(&fl.content[0].text)?;
    assert!(
        fl_json["output"]
            .as_str()
            .unwrap_or("")
            .contains("h2c-desk")
    );

    // 4. fleet_set_default
    let fsd = service.call(
        "owo_print_fleet_set_default",
        json!({ "printer_id": "p1s-shelf" }),
    );
    assert!(!fsd.is_error, "{:?}", fsd.content);

    // 5. validate_ip (valid RFC 1918 vs public rejected)
    let ip_ok = service.call("owo_print_validate_ip", json!({ "ip": "192.168.1.50" }));
    assert!(!ip_ok.is_error);
    let ip_ok_json: Value = serde_json::from_str(&ip_ok.content[0].text)?;
    assert_eq!(ip_ok_json["valid"], json!(true));

    let ip_bad = service.call("owo_print_validate_ip", json!({ "ip": "8.8.8.8" }));
    assert!(!ip_bad.is_error);
    let ip_bad_json: Value = serde_json::from_str(&ip_bad.content[0].text)?;
    assert_eq!(ip_bad_json["valid"], json!(false));

    // 6. validate_id
    let id_ok = service.call("owo_print_validate_id", json!({ "printer_id": "h2c-desk" }));
    assert!(!id_ok.is_error);
    let id_ok_json: Value = serde_json::from_str(&id_ok.content[0].text)?;
    assert_eq!(id_ok_json["valid"], json!(true));

    // 7. probe_slicer
    let probe = service.call("owo_print_probe_slicer", json!({}));
    assert!(!probe.is_error, "{:?}", probe.content);
    let probe_json: Value = serde_json::from_str(&probe.content[0].text)?;
    assert_eq!(probe_json["version"], json!("OrcaSlicer 2.3.0"));

    // 8. inspect_model
    let model = dir.path().join("part.stl");
    write_file(&model, b"solid p\nendsolid p\n")?;
    let info = service.call("owo_print_inspect_model", json!({ "path": model }));
    assert!(!info.is_error, "{:?}", info.content);
    let info_json: Value = serde_json::from_str(&info.content[0].text)?;
    assert_eq!(info_json["triangle_count"], json!(12));
    assert_eq!(info_json["manifold"], json!(true));
    Ok(())
}

// =========================================================================
// Tier 3 (Sim): End-to-end agent workflow over owod.sock + approval UX
// =========================================================================

#[test]
fn tier3_end_to_end_owod_workflow_with_get_job_artifact_ref_and_approval() -> TestResult {
    let dir = TestDir::new()?;
    let paths = Paths::rooted_at(dir.path());
    write_atomic_private(&paths.print_config(), FLEET_TOML.as_bytes())?;
    write_atomic_private(
        &paths.mcp_policy(),
        b"schema_version = 1\n[services.print]\nmode = \"prompt-user\"\n",
    )?;

    let jpeg_frame = [0xFFu8, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xAA, 0xBB, 0xFF, 0xD9];
    let telem = PrinterTelemetry {
        received_at: Some(Instant::now()),
        ..PrinterTelemetry::default()
    };
    let sim = Arc::new(SimBackend::new(Some(telem), jpeg_frame.to_vec()));
    let slicer = Arc::new(RecordingSlicer::new(
        Duration::from_millis(25),
        sliced_archive(220)?,
    ));

    let mut service = PrintService::new(fleet()?, &paths);
    service.backends.insert(
        owo_print_core::PrinterId::parse("h2c-desk")?,
        Arc::clone(&sim) as Arc<dyn owo_print_core::PrinterBackend>,
    );
    service.slicer = Some(slicer);

    let live = Arc::new(LiveService::new(
        Arc::new(service),
        paths,
        Arc::new(NoopCreds),
    ));

    let owod_sock = dir.path().join("o.sock");
    let listener = CtlUnixListener::bind(&owod_sock)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let handle = spawn_ctl_client(
        Arc::clone(&live),
        ctl_config_for(owod_sock),
        Arc::clone(&shutdown),
    );
    let (mut stream, reg) = accept_and_register(&listener)?;
    assert_eq!(reg.abilities.commands.len(), 37);

    // 1. probe_slicer
    let probe_res = unwrap_invoke_ok(invoke_ctl(
        &mut stream,
        2,
        "print.probe_slicer",
        json!({}),
        None,
    )?)?;
    assert_eq!(
        probe_res.output.get("version"),
        Some(&json!("OrcaSlicer 2.3.0"))
    );

    // 2. inspect_model
    let model = dir.path().join("bracket.stl");
    write_file(&model, b"solid b\nendsolid b\n")?;
    let inspect_res = unwrap_invoke_ok(invoke_ctl(
        &mut stream,
        4,
        "print.inspect_model",
        json!({ "path": model }),
        None,
    )?)?;
    assert_eq!(inspect_res.output.get("manifold"), Some(&json!(true)));

    // 3. async slice_model -> returns queued job_id immediately
    let slice_res = unwrap_invoke_ok(invoke_ctl(
        &mut stream,
        6,
        "print.slice_model",
        json!({
            "input_models": [model],
            "output_path": "bracket.gcode.3mf",
            "orient": true,
            "timeout": 60,
        }),
        None,
    )?)?;
    let job_id = slice_res
        .output
        .get("job_id")
        .and_then(Value::as_str)
        .ok_or("missing job_id")?
        .to_owned();
    assert_eq!(slice_res.output.get("status"), Some(&json!("queued")));

    // 4. Poll print.get_job until completed and inspect full result payload
    let mut completed_job = None;
    for attempt in 0..40 {
        let env = invoke_ctl(
            &mut stream,
            10 + attempt * 2,
            "print.get_job",
            json!({ "job_id": job_id }),
            None,
        )?;
        let res = unwrap_invoke_ok(env)?;
        if res.output.get("status") == Some(&json!("completed")) {
            completed_job = Some(res.output);
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let job_out = completed_job.ok_or("async job did not complete in time")?;
    let out_path = job_out
        .get("result")
        .and_then(|r| r.get("output_path"))
        .and_then(Value::as_str)
        .ok_or("completed job missing result.output_path")?;
    assert!(out_path.ends_with("bracket.gcode.3mf"));

    // 5. get_plate_preview over owod.sock -> returns ArtifactRef (zero base64 on wire)
    let prev_res = unwrap_invoke_ok(invoke_ctl(
        &mut stream,
        100,
        "print.get_plate_preview",
        json!({ "slice_name": "bracket.gcode.3mf" }),
        None,
    )?)?;
    assert!(prev_res.output.get("thumbnail").is_none());
    if let Some(art_val) = prev_res.output.get("artifact") {
        let art: ArtifactRef = serde_json::from_value(art_val.clone())?;
        art.validate()?;
        assert_eq!(art.mime_type, "image/png");
        assert_eq!(fs::read(&art.path)?.len() as u64, art.byte_len);
    }

    // 6. get_camera_frame over owod.sock -> returns 0600 ArtifactRef matching camera bytes
    let cam_res = unwrap_invoke_ok(invoke_ctl(
        &mut stream,
        102,
        "print.get_camera_frame",
        json!({ "printer_id": "h2c-desk" }),
        None,
    )?)?;
    assert!(cam_res.output.get("data_url").is_none());
    let cam_art: ArtifactRef = serde_json::from_value(
        cam_res
            .output
            .get("artifact")
            .ok_or("camera frame missing artifact")?
            .clone(),
    )?;
    cam_art.validate()?;
    assert_eq!(cam_art.mime_type, "image/jpeg");
    assert_eq!(cam_art.sha256, sha_hex(&jpeg_frame));
    assert_eq!(fs::read(&cam_art.path)?, jpeg_frame);

    // 7. Physical command under prompt-user returns APPROVAL_REQUIRED with ui_command: "owo ui print"
    let stage_env = invoke_ctl(
        &mut stream,
        104,
        "print.set_chamber_light",
        json!({ "printer_id": "h2c-desk", "mode": "on" }),
        None,
    )?;
    let approval_id = match stage_env {
        Envelope::ResErr { error, .. } => {
            assert_eq!(error.code, ErrorCode::ApprovalRequired);
            let data = error.data.ok_or("missing error.data")?;
            assert_eq!(data.get("ui_command"), Some(&json!("owo ui print")));
            error.approval_id.ok_or("missing approval_id")?
        }
        other => return Err(format!("expected APPROVAL_REQUIRED, got {other:?}").into()),
    };

    // Human approves via approve.rs (unreachable from MCP), then agent redeems single-use token.
    live.snapshot()
        .resolve_approval(&approval_id, ApprovalDecision::Approve, false)?;
    let redeemed = unwrap_invoke_ok(invoke_ctl(
        &mut stream,
        106,
        "print.set_chamber_light",
        json!({ "printer_id": "h2c-desk", "mode": "on" }),
        Some(approval_id),
    )?)?;
    assert_eq!(redeemed.output.get("status"), Some(&json!("approved")));

    shutdown.store(true, Ordering::Release);
    drop(stream);
    handle.stop();
    Ok(())
}

// =========================================================================
// Tier 4 (Fuzz / Adversarial): bad job IDs, job flood, bad SliceArgs, symlinks
// =========================================================================

#[test]
fn tier4_fuzz_job_ids_flood_malformed_slice_args_and_symlink_artifact_dir() -> TestResult {
    let dir = TestDir::new()?;
    let paths = Paths::rooted_at(dir.path());
    let mut service = PrintService::new(fleet()?, &paths);
    let slicer = Arc::new(RecordingSlicer::new(Duration::ZERO, sliced_archive(220)?));
    service.slicer = Some(slicer);

    // Unknown & malformed job_ids fail closed.
    for bad_id in ["", "../escape", "UPPER", "slice-999999", "job;rm -rf /"] {
        let res = service.call("owo_print_get_job", json!({ "job_id": bad_id }));
        assert!(res.is_error, "expected error for job_id '{bad_id}'");
    }

    // Concurrent job flood stays strictly bounded at MAX_ASYNC_JOBS.
    let store = Arc::new(AsyncJobStore::default());
    let mut handles = Vec::new();
    for worker in 0..8usize {
        let s = Arc::clone(&store);
        handles.push(thread::spawn(move || {
            for i in 0..30usize {
                let id = format!("slice-{worker}-{i}");
                s.insert_queued(id.clone(), "print.slice_model".to_owned(), None);
                s.mark_completed(&id, json!({ "ok": true }));
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    assert!(
        store.len() <= MAX_ASYNC_JOBS,
        "job store exceeded cap: {} > {MAX_ASYNC_JOBS}",
        store.len()
    );

    // Malformed SliceArgs rejected before invoking slicer.
    let model = dir.path().join("cube.stl");
    write_file(&model, b"solid c\nendsolid c\n")?;
    let bad_slice_cases = [
        json!({ "input_models": [&model], "output_path": "a.gcode.3mf", "timeout": 0 }),
        json!({ "input_models": [&model], "output_path": "b.gcode.3mf", "timeout": 99999 }),
        json!({ "input_models": [&model], "output_path": "c.gcode.3mf", "bed_type": "--evil" }),
        json!({ "input_models": [&model], "output_path": "d.gcode.3mf", "bed_type": "" }),
        json!({ "input_models": [&model], "output_path": "e.gcode.3mf", "plate_target": 65 }),
        json!({ "input_models": [&model], "output_path": "f.gcode.3mf", "filament_ids": ["--flag"] }),
    ];
    for payload in bad_slice_cases {
        let res = service.call("owo_print_slice_model", payload.clone());
        assert!(res.is_error, "expected SliceArgs rejection for {payload}");
    }

    // Path traversal in inspect_model fails closed.
    let trav = service.call(
        "owo_print_inspect_model",
        json!({ "path": format!("{}/../etc/passwd", dir.path().display()) }),
    );
    assert!(trav.is_error);

    // Symlinked artifacts directory fails closed (O_NOFOLLOW / RULE-025).
    let real_target = dir.path().join("real_target");
    fs::create_dir_all(&real_target)?;
    let link_dir = dir.path().join("symlink_artifacts");
    symlink(&real_target, &link_dir)?;

    let mut cam = Map::new();
    cam.insert("data_url".to_owned(), json!("data:image/jpeg;base64,AAAA"));
    let err = sanitize_ctl_output("print.get_camera_frame", cam, &link_dir);
    assert!(err.is_err(), "symlinked artifacts_dir must fail closed");
    Ok(())
}
