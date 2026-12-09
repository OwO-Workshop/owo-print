// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `UnixHardwareBrokerClient` over `0600` `AF_UNIX` and `owo-printd` wiring.

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::symlink;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::{Duration, Instant};

use common::TestDir;
use owo_print_cli::ctl_client::LiveService;
use owo_print_cli::ipc::UnixIpcListener;
use owo_print_cli::paths::Paths;
use owo_print_cli::service::PrintService;
use owo_print_cli::terminal_bridge::{
    UnixHardwareBrokerClient, resolve_broker_socket_path, snapshot_terminal_inputs,
    spawn_terminal_bridge_with_gate,
};
use owo_print_core::{
    FleetConfig, GcodeState, InMemoryCredentialStore, PlateReadiness, PrinterId, PrinterTelemetry,
    TerminalBridgeConfig, TerminalBridgeController, TerminalBridgeError, TerminalPrinterInput,
};
use serde_json::{Value, json};

#[test]
fn disabled_terminal_bridge_spawns_zero_threads_and_performs_zero_probes() -> Result<(), String> {
    let dir = TestDir::new().map_err(|e| e.to_string())?;
    let paths = Paths::rooted_at(dir.path());
    let fleet = FleetConfig::from_toml("schema_version = 1\n").map_err(|e| e.to_string())?;
    let service = Arc::new(PrintService::new(fleet, &paths));
    let live = Arc::new(LiveService::new(
        service,
        paths.clone(),
        Arc::new(InMemoryCredentialStore::new()),
    ));

    assert!(
        spawn_terminal_bridge_with_gate(
            live,
            &paths,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        )
        .is_none()
    );
    Ok(())
}

#[test]
fn symlinked_broker_socket_path_is_refused_fail_closed() -> Result<(), String> {
    let dir = TestDir::new().map_err(|e| e.to_string())?;
    let real_dir = dir.path().join("real");
    let link_dir = dir.path().join("link");
    fs::create_dir_all(&real_dir).map_err(|e| e.to_string())?;
    symlink(&real_dir, &link_dir).map_err(|e| e.to_string())?;

    let sock = link_dir.join("broker.sock");
    let raw = sock.to_str().ok_or_else(|| "non-utf8 path".to_owned())?;
    let err = resolve_broker_socket_path(dir.path(), raw);
    assert!(matches!(err, Err(TerminalBridgeError::Protocol(_))));
    Ok(())
}

#[test]
fn unix_broker_client_speaks_service_rpc_tools_call_over_0600_socket() -> Result<(), String> {
    let dir = TestDir::new().map_err(|e| e.to_string())?;
    let sock_path = dir.path().join("hardware").join("broker.sock");
    let listener = UnixIpcListener::bind(&sock_path).map_err(|e| e.to_string())?;

    // Active print emits 2 RPC calls: owo_hardware_show_status_card + owo_hardware_set_ambient_rgb.
    let server = thread::spawn(move || -> Result<Vec<Value>, String> {
        let mut received = Vec::new();
        for _ in 0..2 {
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

            let resp = json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{"type": "text", "text": "{\"ok\":true}"}],
                    "isError": false
                }
            });
            let mut out = serde_json::to_string(&resp).map_err(|e| e.to_string())?;
            out.push('\n');
            stream
                .write_all(out.as_bytes())
                .map_err(|e| e.to_string())?;
            stream.flush().map_err(|e| e.to_string())?;
        }
        Ok(received)
    });

    let cfg = TerminalBridgeConfig {
        enabled: true,
        debounce_ms: 0,
        broker_socket_path: Some(
            sock_path
                .to_str()
                .ok_or_else(|| "non-utf8 path".to_owned())?
                .to_owned(),
        ),
        ..TerminalBridgeConfig::default()
    };
    let client = UnixHardwareBrokerClient::new(sock_path);
    let mut ctrl = TerminalBridgeController::new(cfg, client);
    let t0 = Instant::now();
    let pid = PrinterId::parse("h2c-desk").map_err(|e| e.to_string())?;
    let input = TerminalPrinterInput {
        printer_id: pid,
        display_name: "H2C".to_owned(),
        telemetry: Some(PrinterTelemetry {
            gcode_state: GcodeState::Running,
            print_percent: Some(64),
            layer_num: Some(142),
            total_layer_num: Some(220),
            ..PrinterTelemetry::default()
        }),
        lan_disconnected: false,
        plate_readiness: PlateReadiness::Ready,
        queued_jobs: 1,
    };

    assert!(ctrl.sync(&[input], t0).is_none());

    let received = server
        .join()
        .map_err(|_| "mock broker panicked".to_owned())??;
    assert_eq!(received.len(), 2);
    assert_eq!(received[0]["method"], "tools/call");
    assert_eq!(
        received[0]["params"]["name"],
        "owo_hardware_show_status_card"
    );
    assert_eq!(received[0]["params"]["arguments"]["progress"], 64);
    assert_eq!(received[0]["params"]["arguments"]["accent"], "#E3B341");
    assert_eq!(received[1]["method"], "tools/call");
    assert_eq!(
        received[1]["params"]["name"],
        "owo_hardware_set_ambient_rgb"
    );
    assert_eq!(received[1]["params"]["arguments"]["mode"], "solid");
    assert_eq!(received[1]["params"]["arguments"]["color"], "#E3B341");
    Ok(())
}

#[test]
fn snapshot_terminal_inputs_reads_fleet_and_queue_without_network_io() -> Result<(), String> {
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
    let inputs = snapshot_terminal_inputs(&service);
    assert_eq!(inputs.len(), 1);
    assert_eq!(inputs[0].printer_id.as_str(), "h2c-desk");
    assert_eq!(inputs[0].display_name, "Bambu Lab H2C");
    assert_eq!(inputs[0].plate_readiness, PlateReadiness::Ready);
    assert_eq!(inputs[0].queued_jobs, 0);
    Ok(())
}
