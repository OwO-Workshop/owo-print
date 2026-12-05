// SPDX-License-Identifier: Apache-2.0

//! Socket hardening, framing caps, and the Service RPC v1 round trip against `PrintService`.

mod common;

use std::fs;
use std::io::Cursor;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use common::{TestDir, TestResult, fleet};
use owo_print_cli::daemon::{ConnectionGate, serve_next};
use owo_print_cli::ipc::{
    HealthStatus, IpcError, MAX_FRAME_BYTES, MAX_SUN_PATH_BYTES, RpcClient, SERVICE_RPC_VERSION,
    UnixIpcListener, read_frame_bytes, serve_rpc_connection, write_frame,
};
use owo_print_cli::paths::Paths;
use owo_print_cli::service::PrintService;
use serde_json::{Value, json};

/// Client read/write timeout: long enough for slow CI, short enough that a hang fails fast.
const TIMEOUT: Duration = Duration::from_secs(5);

/// Serves exactly `connections` verified connections on a background thread.
fn spawn_server(
    socket: &Path,
    service: PrintService,
    connections: usize,
) -> Result<thread::JoinHandle<Result<(), IpcError>>, IpcError> {
    let listener = UnixIpcListener::bind(socket)?;
    let service = Arc::new(service);
    Ok(thread::spawn(move || {
        for _ in 0..connections {
            let (stream, peer) = listener.accept_verified()?;
            serve_rpc_connection(stream, &peer, service.as_ref())?;
        }
        Ok(())
    }))
}

/// Joins the server thread, turning a panic or its `IpcError` into a test failure.
fn join(handle: thread::JoinHandle<Result<(), IpcError>>) -> TestResult {
    handle
        .join()
        .map_err(|_| "server thread panicked")?
        .map_err(Into::into)
}

#[test]
fn bind_creates_0600_socket_inside_0700_dir_and_unlinks_on_drop() -> TestResult {
    let dir = TestDir::new()?;
    let socket = dir.path().join("print").join("control.sock");
    let listener = UnixIpcListener::bind(&socket)?;

    let dir_meta = fs::symlink_metadata(socket.parent().ok_or("no parent")?)?;
    assert_eq!(dir_meta.mode() & 0o777, 0o700);
    let sock_meta = fs::symlink_metadata(&socket)?;
    assert!(sock_meta.file_type().is_socket());
    assert_eq!(sock_meta.mode() & 0o777, 0o600);

    drop(listener);
    assert!(!socket.exists());
    Ok(())
}

#[test]
fn bind_creates_every_missing_parent_as_0700() -> TestResult {
    let dir = TestDir::new()?;
    let socket = dir.path().join("a").join("b").join("c.sock");
    let _listener = UnixIpcListener::bind(&socket)?;
    for parent in [dir.path().join("a"), dir.path().join("a").join("b")] {
        assert_eq!(
            fs::metadata(&parent)?.mode() & 0o777,
            0o700,
            "{}",
            parent.display()
        );
    }
    Ok(())
}

#[test]
fn dropping_a_stale_listener_keeps_a_newer_socket_at_the_same_path() -> TestResult {
    let dir = TestDir::new()?;
    let socket = dir.path().join("c.sock");
    let old = UnixIpcListener::bind(&socket)?;
    fs::remove_file(&socket)?;
    let new = UnixIpcListener::bind(&socket)?;
    drop(old);
    assert!(
        socket.exists(),
        "old listener must not unlink its successor's socket"
    );
    drop(new);
    assert!(!socket.exists());
    Ok(())
}

#[test]
fn daemon_caps_connections_and_times_out_idle_peers() -> TestResult {
    let dir = TestDir::new()?;
    let socket = dir.path().join("c.sock");
    let listener = UnixIpcListener::bind(&socket)?;
    let service = Arc::new(PrintService::new(
        Default::default(),
        &Paths::rooted_at(dir.path()),
    ));
    let gate = ConnectionGate::new(1);
    let io_timeout = Duration::from_millis(200);

    let mut idle = RpcClient::connect(&socket, TIMEOUT)?;
    let held = serve_next(&listener, &service, &gate, io_timeout)?.ok_or("first peer refused")?;
    idle.ping()?;

    let mut refused = RpcClient::connect(&socket, TIMEOUT)?;
    assert!(serve_next(&listener, &service, &gate, io_timeout)?.is_none());
    assert!(refused.ping().is_err(), "peer over the cap must be closed");

    // The idle peer's read timeout ends its thread and frees the slot.
    held.join().map_err(|_| "connection thread panicked")?;
    let mut next = RpcClient::connect(&socket, TIMEOUT)?;
    let served = serve_next(&listener, &service, &gate, io_timeout)?.ok_or("slot not freed")?;
    assert!(next.ping()?.ok);
    drop(next);
    served.join().map_err(|_| "connection thread panicked")?;
    Ok(())
}

#[test]
fn bind_refuses_symlinked_and_group_writable_dirs() -> TestResult {
    let dir = TestDir::new()?;
    let real = dir.path().join("real");
    fs::create_dir(&real)?;
    fs::set_permissions(&real, fs::Permissions::from_mode(0o700))?;
    let link = dir.path().join("link");
    symlink(&real, &link)?;
    assert!(matches!(
        UnixIpcListener::bind(&link.join("c.sock")),
        Err(IpcError::SymlinkRefused(_))
    ));

    let open = dir.path().join("open");
    fs::create_dir(&open)?;
    fs::set_permissions(&open, fs::Permissions::from_mode(0o770))?;
    assert!(matches!(
        UnixIpcListener::bind(&open.join("c.sock")),
        Err(IpcError::InsecurePermissions { .. })
    ));
    Ok(())
}

#[test]
fn bind_refuses_symlink_at_socket_path_and_paths_over_sun_path() -> TestResult {
    let dir = TestDir::new()?;
    let target = dir.path().join("target");
    fs::write(&target, b"x")?;
    let socket = dir.path().join("c.sock");
    symlink(&target, &socket)?;
    assert!(matches!(
        UnixIpcListener::bind(&socket),
        Err(IpcError::SymlinkRefused(_))
    ));

    let long: PathBuf = dir.path().join("s".repeat(MAX_SUN_PATH_BYTES));
    assert!(matches!(
        UnixIpcListener::bind(&long),
        Err(IpcError::InvalidPath { .. })
    ));
    assert!(matches!(
        UnixIpcListener::bind(&dir.path().join("..").join("c.sock")),
        Err(IpcError::InvalidPath { .. })
    ));
    Ok(())
}

#[test]
fn frames_are_capped_at_one_mebibyte() -> TestResult {
    let mut oversized = vec![b'a'; MAX_FRAME_BYTES + 1];
    oversized.push(b'\n');
    assert!(matches!(
        read_frame_bytes(&mut Cursor::new(oversized)),
        Err(IpcError::FrameTooLarge { .. })
    ));

    // The cap includes the trailing newline, as in `owo-ipc`.
    let mut exact = vec![b'a'; MAX_FRAME_BYTES - 1];
    exact.push(b'\n');
    assert_eq!(
        read_frame_bytes(&mut Cursor::new(exact))?.map(|f| f.len()),
        Some(MAX_FRAME_BYTES - 1)
    );

    let mut sink = Vec::new();
    let huge = Value::String("a".repeat(MAX_FRAME_BYTES));
    assert!(matches!(
        write_frame(&mut sink, &huge),
        Err(IpcError::FrameTooLarge { .. })
    ));
    assert!(sink.is_empty());
    Ok(())
}

#[test]
fn rpc_round_trip_ping_health_describe_and_tools_call() -> TestResult {
    let dir = TestDir::new()?;
    let socket = dir.path().join("print").join("control.sock");
    let service = PrintService::new(fleet()?, &Paths::rooted_at(dir.path()));
    let server = spawn_server(&socket, service, 1)?;

    let mut client = RpcClient::connect(&socket, TIMEOUT)?;
    assert_eq!(client.peer().pid.map(|p| p > 0), Some(true));
    assert!(client.peer().audit_token.is_some());

    let ping = client.ping()?;
    assert!(ping.ok);
    assert_eq!(ping.service, "print");
    assert_eq!(ping.pid, std::process::id());

    let health = client.health()?;
    assert_eq!(health.status, HealthStatus::Ok);
    assert_eq!(health.details["printers"], json!(2));

    let describe = client.describe()?;
    assert_eq!(describe.service, "print");
    assert_eq!(describe.protocol_version, SERVICE_RPC_VERSION);
    assert_eq!(describe.tools.len(), 16);

    let listed = client.call_tool("owo_print_list_printers", json!({}))?;
    assert!(!listed.is_error);
    let body: Value = serde_json::from_str(&listed.content[0].text)?;
    assert_eq!(body["printers"][0]["id"], json!("h2c-desk"));

    let unknown = client.call("no/such/method", json!({}));
    assert!(matches!(unknown, Err(IpcError::Rpc { code: -32601, .. })));

    drop(client);
    join(server)
}

#[test]
fn health_reports_degraded_with_config_error_and_wire_names_match_owo_ipc() -> TestResult {
    let dir = TestDir::new()?;
    let socket = dir.path().join("c.sock");
    let mut service = PrintService::new(Default::default(), &Paths::rooted_at(dir.path()));
    service.config_error = Some("print.toml failed".to_owned());
    let server = spawn_server(&socket, service, 1)?;

    let mut client = RpcClient::connect(&socket, TIMEOUT)?;
    let health = client.call("health", json!({}))?;
    assert_eq!(health["status"], json!("degraded"));
    let describe = client.call("service/describe", json!({}))?;
    let tool = &describe["tools"][0];
    for field in [
        "name",
        "description",
        "inputSchema",
        "read_only",
        "destructive",
    ] {
        assert!(tool.get(field).is_some(), "missing wire field {field}");
    }
    assert_eq!(describe["protocol_version"], json!(1));
    let call = client.call(
        "tools/call",
        json!({ "name": "owo_print_nope", "arguments": {} }),
    )?;
    assert_eq!(call["isError"], json!(true));

    drop(client);
    join(server)
}
