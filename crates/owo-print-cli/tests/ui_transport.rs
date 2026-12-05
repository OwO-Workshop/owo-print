// SPDX-License-Identifier: Apache-2.0

//! PRINT-08 human UI transports end to end: `ui.sock` (0600, same-euid peers) in front of a
//! real `PrintService` with a sim printer, and the `127.0.0.1` browser relay in front of it.

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use common::{
    BoxResult, SimBackend, TestDir, TestResult, service_with_sim, sliced_archive, write_file,
};
use owo_print_cli::daemon::{ConnectionGate, MAX_CONNECTIONS};
use owo_print_cli::ipc::UnixIpcListener;
use owo_print_cli::service::PrintService;
use owo_print_cli::ui_cmd::{DaemonUi, relay_route, serve_ui_next};
use owo_print_ui::api::PrintUi;
use owo_print_ui::guard::TransportMode;
use owo_print_ui::http::LoopbackServer;
use serde_json::{Value, json};

/// Status and body of one raw HTTP exchange.
struct Reply {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> BoxResult<Value> {
        Ok(serde_json::from_slice(&self.body)?)
    }
}

fn parse(raw: &[u8]) -> BoxResult<Reply> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no header terminator")?;
    let head = String::from_utf8(raw[..split].to_vec())?;
    let status = head.split(' ').nth(1).ok_or("no status")?.parse()?;
    Ok(Reply {
        status,
        head,
        body: raw[split + 4..].to_vec(),
    })
}

fn exchange(mut stream: impl Read + Write, raw: &str) -> BoxResult<Reply> {
    stream.write_all(raw.as_bytes())?;
    let mut out = Vec::new();
    stream.read_to_end(&mut out)?;
    parse(&out)
}

/// A `ui.sock` served by a real `PrintService` with a sim printer on `h2c-desk`.
struct Harness {
    dir: TestDir,
    service: Arc<PrintService>,
    sim: Arc<SimBackend>,
    listener: Arc<UnixIpcListener>,
    ui: Arc<PrintUi<DaemonUi>>,
    gate: ConnectionGate,
}

impl Harness {
    fn new() -> BoxResult<Self> {
        let dir = TestDir::new()?;
        let (service, sim) = service_with_sim(&dir)?;
        let service = Arc::new(service);
        let listener = Arc::new(UnixIpcListener::bind(&dir.path().join("s/ui.sock"))?);
        let ui = Arc::new(PrintUi::new(DaemonUi {
            service: Arc::clone(&service),
            theme: Some("gruvbox".to_owned()),
        }));
        Ok(Self {
            dir,
            service,
            sim,
            listener,
            ui,
            gate: ConnectionGate::new(MAX_CONNECTIONS),
        })
    }

    /// One request over `ui.sock`, served by `serve_ui_next` on a helper thread.
    fn call(&self, method: &str, target: &str, body: &str) -> BoxResult<Reply> {
        let (listener, ui, gate) = (
            Arc::clone(&self.listener),
            Arc::clone(&self.ui),
            self.gate.clone(),
        );
        let server = thread::spawn(move || serve_ui_next(&listener, &ui, &gate));
        let stream = UnixStream::connect(self.listener.path())?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        let raw = format!(
            "{method} {target} HTTP/1.1\r\nHost: print\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let reply = exchange(stream, &raw)?;
        if let Some(handle) = server.join().map_err(|_| "ui thread panicked")?? {
            handle.join().map_err(|_| "connection thread panicked")?;
        }
        Ok(reply)
    }

    fn stage(&self, tool: &str, args: Value) -> BoxResult<String> {
        let result = self.service.call(tool, args);
        let text = &result.content.first().ok_or("empty content")?.text;
        let staged: Value = serde_json::from_str(text)?;
        Ok(staged["approval_id"]
            .as_str()
            .ok_or_else(|| format!("not staged: {text}"))?
            .to_owned())
    }

    fn stage_start(&self) -> BoxResult<String> {
        let source = write_file(
            &self.dir.path().join("prints/benchy.gcode.3mf"),
            &sliced_archive(220)?,
        )?;
        self.stage(
            "owo_print_upload_and_start_print",
            json!({ "printer_id": "h2c-desk", "file_path": source }),
        )
    }
}

fn confirm(id: &str, decision: &str) -> String {
    format!(r#"{{"id":"{id}","decision":"{decision}","manual_plate_checked":false}}"#)
}

#[test]
fn ui_socket_is_0600_and_serves_the_shell_and_theme() -> TestResult {
    let h = Harness::new()?;
    let mode = std::fs::symlink_metadata(h.listener.path())?
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    let shell = h.call("GET", "/", "")?;
    assert_eq!(shell.status, 200);
    assert!(
        shell
            .head
            .contains("Content-Security-Policy: default-src 'self'")
    );
    assert!(String::from_utf8(shell.body)?.contains("print.js"));
    assert_eq!(
        h.call("GET", "/api/print/theme", "")?.json()?,
        json!({ "preset": "gruvbox" })
    );
    assert_eq!(
        h.call("GET", "/api/print/approvals", "")?.json()?,
        json!({ "approvals": [] })
    );
    Ok(())
}

#[test]
fn deny_over_ui_socket_leaves_printer_idle_and_replay_fails_closed() -> TestResult {
    let h = Harness::new()?;
    let id = h.stage("owo_print_pause_print", json!({ "printer_id": "h2c-desk" }))?;

    let list = h.call("GET", "/api/print/approvals", "")?;
    let text = String::from_utf8(list.body.clone())?;
    assert!(
        !text.contains("192.168.1.50"),
        "LAN IP reached the UI: {text}"
    );
    let card = &list.json()?["approvals"][0];
    assert_eq!(card["approval_id"], json!(id));
    assert_eq!(card["status"], json!("pending"));
    assert_eq!(card["can_agent_self_approve"], json!(false));

    let denied = h.call("POST", "/api/print/approve/confirm", &confirm(&id, "deny"))?;
    assert_eq!(denied.status, 200);
    assert_eq!(denied.json()?["status"], json!("denied"));
    for decision in ["approve", "deny"] {
        let replay = h.call(
            "POST",
            "/api/print/approve/confirm",
            &confirm(&id, decision),
        )?;
        assert_eq!(replay.status, 400);
    }
    assert_eq!(h.sim.mutations(), 0);
    Ok(())
}

#[test]
fn approve_over_ui_socket_dispatches_the_print_exactly_once() -> TestResult {
    let h = Harness::new()?;
    let id = h.stage_start()?;

    let plate = h.call("GET", &format!("/api/print/plate?job_id={id}"), "")?;
    assert_eq!(plate.status, 200);
    assert_eq!(plate.json()?["file"], json!("benchy.gcode.3mf"));
    let snap = h.call(
        "GET",
        &format!("/api/print/camera/frame?approval_id={id}"),
        "",
    )?;
    assert_eq!(snap.status, 200);
    assert_eq!(snap.body, [0xFF, 0xD8, 0xFF, 0xD9]);

    let approved = h.call(
        "POST",
        "/api/print/approve/confirm",
        &confirm(&id, "approve"),
    )?;
    assert_eq!(
        approved.status,
        200,
        "{}",
        String::from_utf8_lossy(&approved.body)
    );
    assert_eq!(approved.json()?["status"], json!("approved"));
    let replay = h.call(
        "POST",
        "/api/print/approve/confirm",
        &confirm(&id, "approve"),
    )?;
    assert_eq!(replay.status, 400);
    assert_eq!(h.sim.uploads.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(h.sim.commands.lock().map_err(|_| "poisoned")?.len(), 1);
    Ok(())
}

#[test]
fn telemetry_and_camera_degrade_when_no_backend_is_connected() -> TestResult {
    let h = Harness::new()?;
    let live = h.call("GET", "/api/print/telemetry", "")?.json()?;
    assert_eq!(live["printer"]["id"], json!("h2c-desk"));
    assert_eq!(live["connected"], json!(true));
    assert_eq!(live["status"], json!("working"));
    let frame = h.call("GET", "/api/print/camera/frame", "")?;
    assert_eq!(frame.status, 200);
    assert!(frame.head.contains("Content-Type: image/jpeg"));

    let offline = h
        .call("GET", "/api/print/telemetry?printer=p1s-shelf", "")?
        .json()?;
    assert_eq!(offline["connected"], json!(false));
    assert_eq!(offline["status"], json!("sleeping"));
    assert!(
        offline["error"]
            .as_str()
            .is_some_and(|e| e.contains("no live backend"))
    );
    let cam = h
        .call("GET", "/api/print/camera/status?printer=p1s-shelf", "")?
        .json()?;
    assert_eq!(cam["available"], json!(false));
    assert_eq!(
        h.call("GET", "/api/print/camera/frame?printer=p1s-shelf", "")?
            .status,
        503
    );
    Ok(())
}

/// Serves `ui.sock` until the test process exits.
fn serve_forever(h: &Harness) {
    let (listener, ui, gate) = (Arc::clone(&h.listener), Arc::clone(&h.ui), h.gate.clone());
    thread::spawn(
        move || {
            while serve_ui_next(&listener, &ui, &gate).is_ok() {}
        },
    );
}

fn tcp(port: u16, raw: &str) -> BoxResult<Reply> {
    let stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    exchange(stream, raw)
}

#[test]
fn browser_relay_needs_the_token_and_reaches_the_daemon_only_through_ui_sock() -> TestResult {
    let h = Harness::new()?;
    serve_forever(&h);
    let id = h.stage("owo_print_pause_print", json!({ "printer_id": "h2c-desk" }))?;

    let server = Arc::new(LoopbackServer::bind("127.0.0.1:0".parse()?)?);
    let port = server.port();
    let TransportMode::Loopback { token, .. } = server.mode() else {
        return Err("expected loopback".into());
    };
    let socket = h.listener.path().to_path_buf();
    let runner = {
        let server = Arc::clone(&server);
        thread::spawn(move || server.run(Duration::from_secs(30), |req| relay_route(&socket, req)))
    };
    let host = format!("Host: 127.0.0.1:{port}");
    let origin = format!("Origin: http://127.0.0.1:{port}");

    let shell = tcp(port, &format!("GET / HTTP/1.1\r\n{host}\r\n\r\n"))?;
    assert_eq!(shell.status, 200);
    let no_token = tcp(
        port,
        &format!("GET /api/print/approvals HTTP/1.1\r\n{host}\r\n\r\n"),
    )?;
    assert_eq!(no_token.status, 403);
    let list = tcp(
        port,
        &format!("GET /api/print/approvals HTTP/1.1\r\n{host}\r\nX-OwO-Token: {token}\r\n\r\n"),
    )?;
    assert_eq!(list.status, 200);
    assert_eq!(list.json()?["approvals"][0]["approval_id"], json!(id));

    let body = confirm(&id, "deny");
    let forged = tcp(
        port,
        &format!(
            "POST /api/print/approve/confirm HTTP/1.1\r\n{host}\r\nOrigin: https://evil.test\r\nX-OwO-Token: {token}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    )?;
    assert_eq!(forged.status, 403);
    let denied = tcp(
        port,
        &format!(
            "POST /api/print/approve/confirm HTTP/1.1\r\n{host}\r\n{origin}\r\nX-OwO-Token: {token}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    )?;
    assert_eq!(denied.status, 200);
    assert_eq!(denied.json()?["status"], json!("denied"));
    let frame = tcp(
        port,
        &format!("GET /api/print/camera/frame HTTP/1.1\r\n{host}\r\nX-OwO-Token: {token}\r\n\r\n"),
    )?;
    assert_eq!(frame.status, 200);
    assert_eq!(frame.body, [0xFF, 0xD8, 0xFF, 0xD9]);

    let bye = tcp(
        port,
        &format!(
            "POST /api/bye HTTP/1.1\r\n{host}\r\n{origin}\r\nX-OwO-Token: {token}\r\nContent-Length: 0\r\n\r\n"
        ),
    )?;
    assert_eq!(bye.status, 200);
    runner.join().map_err(|_| "relay panicked")??;
    assert_eq!(h.sim.mutations(), 0);
    Ok(())
}

#[test]
fn browser_relay_reports_a_missing_daemon() -> TestResult {
    let dir = TestDir::new()?;
    let req = owo_print_ui::http::Request {
        method: "GET".to_owned(),
        path: "/api/print/approvals".to_owned(),
        query: None,
        headers: Vec::new(),
        body: Vec::new(),
    };
    let resp = relay_route(&dir.path().join("missing.sock"), &req);
    assert_eq!(resp.status, 503);
    assert!(String::from_utf8_lossy(&resp.body).contains("owo-printd"));
    let shell = relay_route(
        Path::new("/nonexistent"),
        &owo_print_ui::http::Request {
            path: "/".to_owned(),
            ..req
        },
    );
    assert_eq!(shell.status, 200);
    Ok(())
}
