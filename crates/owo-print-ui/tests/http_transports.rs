// SPDX-License-Identifier: Apache-2.0

//! Real `127.0.0.1:0` loopback server: token handoff URL, guarded requests over TCP, and
//! clean shutdown on `/api/bye` and on idle.

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use common::{MockState, TestResult, parse_reply};
use owo_print_ui::guard::TransportMode;
use owo_print_ui::http::LoopbackServer;

fn send(port: u16, raw: &str) -> Result<common::Reply, Box<dyn std::error::Error>> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(raw.as_bytes())?;
    let mut out = Vec::new();
    stream.read_to_end(&mut out)?;
    parse_reply(&out, false)
}

#[test]
fn loopback_server_serves_guarded_requests_and_exits_on_bye() -> TestResult {
    let server = Arc::new(LoopbackServer::bind("127.0.0.1:0".parse()?)?);
    let port = server.port();
    let TransportMode::Loopback { token, .. } = server.mode() else {
        return Err("expected loopback mode".into());
    };
    assert_eq!(
        server.handoff_url(),
        format!("http://127.0.0.1:{port}/#t={token}")
    );

    let ui = Arc::new(MockState::ui());
    let runner = {
        let (server, ui) = (Arc::clone(&server), Arc::clone(&ui));
        thread::spawn(move || server.run(Duration::from_secs(30), move |req| ui.route(req)))
    };

    let host = format!("Host: 127.0.0.1:{port}");
    let ok = send(
        port,
        &format!("GET /api/print/approvals HTTP/1.1\r\n{host}\r\nX-OwO-Token: {token}\r\n\r\n"),
    )?;
    assert_eq!(ok.status, 200);
    let denied = send(
        port,
        &format!("GET /api/print/approvals HTTP/1.1\r\n{host}\r\n\r\n"),
    )?;
    assert_eq!(denied.status, 403);

    let started = Instant::now();
    let bye = send(
        port,
        &format!(
            "POST /api/bye HTTP/1.1\r\n{host}\r\nOrigin: http://127.0.0.1:{port}\r\nX-OwO-Token: {token}\r\nContent-Length: 0\r\n\r\n"
        ),
    )?;
    assert_eq!(bye.status, 200);
    runner.join().map_err(|_| "server thread panicked")??;
    assert!(started.elapsed() < Duration::from_secs(10));
    drop(server);
    assert!(
        TcpStream::connect(("127.0.0.1", port)).is_err(),
        "port still open"
    );
    Ok(())
}

#[test]
fn loopback_server_exits_when_idle() -> TestResult {
    let server = LoopbackServer::bind("127.0.0.1:0".parse()?)?;
    let ui = MockState::ui();
    let started = Instant::now();
    server.run(Duration::from_millis(300), |req| ui.route(req))?;
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert!(started.elapsed() < Duration::from_secs(5));
    Ok(())
}

#[test]
fn loopback_server_refuses_non_loopback_binds() {
    for bad in ["0.0.0.0:0", "[::1]:0"] {
        let addr = bad.parse();
        assert!(
            addr.is_ok_and(|a| LoopbackServer::bind(a).is_err()),
            "{bad}"
        );
    }
}
