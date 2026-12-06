// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `UnixMuxControlClient` over `0600` `AF_UNIX` and `owo-printd` bridge wiring.

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::symlink;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use common::TestDir;
use owo_print_cli::ipc::UnixIpcListener;
use owo_print_cli::mux_bridge::{
    UnixMuxControlClient, resolve_mux_socket_path, snapshot_bridge_inputs,
    spawn_mux_bridge_if_enabled,
};
use owo_print_cli::paths::Paths;
use owo_print_cli::service::PrintService;
use owo_print_core::{
    FleetConfig, MuxBridgeConfig, MuxBridgeController, MuxBridgeError, MuxSessionClient,
    MuxSessionRegistration, MuxSessionStatus, PlateReadiness, PrinterBridgeInput, PrinterId,
};
use serde_json::{Value, json};

#[test]
fn disabled_mux_bridge_spawns_zero_threads_and_performs_zero_probes() -> Result<(), String> {
    let dir = TestDir::new().map_err(|e| e.to_string())?;
    let paths = Paths::rooted_at(dir.path());
    let fleet = FleetConfig::from_toml("schema_version = 1\n").map_err(|e| e.to_string())?;
    let service = Arc::new(PrintService::new(fleet, &paths));

    assert!(spawn_mux_bridge_if_enabled(service, &paths).is_none());
    Ok(())
}

#[test]
fn symlinked_socket_path_is_refused_fail_closed() -> Result<(), String> {
    let dir = TestDir::new().map_err(|e| e.to_string())?;
    let real_dir = dir.path().join("real");
    let link_dir = dir.path().join("link");
    fs::create_dir_all(&real_dir).map_err(|e| e.to_string())?;
    symlink(&real_dir, &link_dir).map_err(|e| e.to_string())?;

    let sock = link_dir.join("control.sock");
    let raw = sock.to_str().ok_or_else(|| "non-utf8 path".to_owned())?;
    let err = resolve_mux_socket_path(dir.path(), raw);
    assert!(matches!(err, Err(MuxBridgeError::Protocol(_))));
    Ok(())
}

#[test]
fn unix_client_speaks_ctl_call_over_0600_socket_and_recovers_on_restart() -> Result<(), String> {
    let dir = TestDir::new().map_err(|e| e.to_string())?;
    let sock_path = dir.path().join("mux").join("control.sock");
    let listener = UnixIpcListener::bind(&sock_path).map_err(|e| e.to_string())?;

    // Mock OwO Mux server handling 4 requests:
    // 1) register_external_app_session -> session_id 7
    // 2) set_session_status -> ok
    // 3) set_session_status -> SessionNotFound (simulated restart)
    // 4) register_external_app_session -> session_id 8
    // 5) set_session_status -> ok
    let server = thread::spawn(move || -> Result<Vec<Value>, String> {
        let mut received = Vec::new();
        for step in 0..5 {
            let (mut stream, _peer) = listener.accept_verified().map_err(|e| e.to_string())?;
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .map_err(|e| e.to_string())?;
            let mut line = String::new();
            BufReader::new(&stream)
                .read_line(&mut line)
                .map_err(|e| e.to_string())?;
            let req: Value = serde_json::from_str(line.trim()).map_err(|e| e.to_string())?;
            let id = req.get("id").and_then(Value::as_i64).unwrap_or(0);
            received.push(req);

            let resp = match step {
                0 => {
                    json!({"jsonrpc": "2.0", "id": id, "result": {"session_id": 7, "adopted": false}})
                }
                1 => json!({"jsonrpc": "2.0", "id": id, "result": {"ok": true}}),
                2 => {
                    json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": "session 7 not found"}})
                }
                3 => {
                    json!({"jsonrpc": "2.0", "id": id, "result": {"session_id": 8, "adopted": false}})
                }
                _ => json!({"jsonrpc": "2.0", "id": id, "result": {"ok": true}}),
            };
            let mut out = serde_json::to_string(&resp).map_err(|e| e.to_string())?;
            out.push('\n');
            stream
                .write_all(out.as_bytes())
                .map_err(|e| e.to_string())?;
            stream.flush().map_err(|e| e.to_string())?;
        }
        Ok(received)
    });

    let cfg = MuxBridgeConfig {
        enabled: true,
        debounce_ms: 0,
        socket_path: Some(
            sock_path
                .to_str()
                .ok_or_else(|| "non-utf8 path".to_owned())?
                .to_owned(),
        ),
        ..MuxBridgeConfig::default()
    };
    let client = UnixMuxControlClient::new(sock_path);
    let mut ctrl = MuxBridgeController::new(cfg, client);
    let t0 = Instant::now();
    let pid = PrinterId::parse("h2c-desk").map_err(|e| e.to_string())?;
    let mut input = PrinterBridgeInput {
        printer_id: pid,
        display_name: "H2C".to_owned(),
        telemetry: None,
        lan_disconnected: false,
        pending_approvals: 0,
        plate_readiness: PlateReadiness::Ready,
    };

    // First sync: registers (step 0) + sets status stopped (step 1).
    assert!(ctrl.sync(std::slice::from_ref(&input), t0).is_none());

    // Second sync: pending approval -> hits SessionNotFound (step 2), re-registers (step 3), sets status (step 4).
    input.pending_approvals = 1;
    assert!(
        ctrl.sync(&[input], t0 + Duration::from_millis(10))
            .is_none()
    );

    let received = server
        .join()
        .map_err(|_| "mock server panicked".to_owned())??;
    assert_eq!(received.len(), 5);
    assert_eq!(received[0]["method"], "ctl/call");
    assert_eq!(
        received[0]["params"]["name"],
        "register_external_app_session"
    );
    assert_eq!(
        received[0]["params"]["arguments"]["surface"],
        "print/h2c-desk"
    );
    assert_eq!(received[0]["params"]["arguments"]["folder"], "3D Print");
    assert_eq!(received[1]["params"]["name"], "set_session_status");
    assert_eq!(received[1]["params"]["arguments"]["session_id"], 7);
    assert_eq!(received[1]["params"]["arguments"]["status"], "stopped");
    assert_eq!(received[4]["params"]["arguments"]["session_id"], 8);
    assert_eq!(
        received[4]["params"]["arguments"]["status"],
        "needs_attention"
    );
    Ok(())
}

#[test]
fn snapshot_bridge_inputs_reads_fleet_without_network_io() -> Result<(), String> {
    let dir = TestDir::new().map_err(|e| e.to_string())?;
    let paths = Paths::rooted_at(dir.path());
    let fleet = FleetConfig::from_toml(
        r#"
schema_version = 1

[printers.h2c-desk]
label = "Bambu Lab H2C"
lan_ip = "192.168.1.50"
serial = "01P00A000000001"
model = "bambu-h2c"
backend = "bambu-lan"
"#,
    )
    .map_err(|e| e.to_string())?;
    let service = PrintService::new(fleet, &paths);
    let inputs = snapshot_bridge_inputs(&service);
    assert_eq!(inputs.len(), 1);
    assert_eq!(inputs[0].printer_id.as_str(), "h2c-desk");
    assert_eq!(inputs[0].display_name, "Bambu Lab H2C");
    assert_eq!(inputs[0].pending_approvals, 0);
    assert_eq!(inputs[0].plate_readiness, PlateReadiness::Ready);
    // Keep unused imports checked.
    let _ = MuxSessionRegistration {
        title: "H2C".to_owned(),
        surface: "print/h2c-desk".to_owned(),
        folder: "3D Print".to_owned(),
    };
    let _ = MuxSessionStatus::Stopped;
    let _: fn(&UnixMuxControlClient, &MuxSessionRegistration) -> Result<u64, MuxBridgeError> =
        MuxSessionClient::register_app;
    Ok(())
}
