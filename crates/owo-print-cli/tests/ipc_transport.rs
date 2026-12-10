// SPDX-License-Identifier: Apache-2.0

//! Socket hardening, framing caps, and the Service RPC v1 round trip against `PrintService`.

mod common;

use std::fs;
use std::io::Cursor;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use common::{TestDir, TestResult, fleet};
use owo_print_cli::daemon::{ConnectionGate, serve_next};
use owo_print_cli::ipc::{
    HealthStatus, INVALID_AUDIT_TOKEN, IpcError, LAUNCHD_CONTROL_SOCKET_NAME, MAX_FRAME_BYTES,
    MAX_SUN_PATH_BYTES, RpcClient, SERVICE_RPC_SEMVER, SERVICE_RPC_VERSION, ServiceDescribeResult,
    UnixIpcListener, read_frame_bytes, resolve_print_socket_path_with, serve_rpc_connection,
    validate_audit_token_fields, verify_socket_dir, verify_socket_file, write_frame,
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
fn dropping_a_stale_listener_keeps_a_newer_socket_at_the_same_path_and_flock_blocks_dupes()
-> TestResult {
    let dir = TestDir::new()?;
    let socket = dir.path().join("c.sock");
    let old = UnixIpcListener::bind(&socket)?;
    assert!(old.owns_socket_file());

    // Exclusive flock prevents a second concurrent listener on the same socket.
    assert!(matches!(
        UnixIpcListener::bind(&socket),
        Err(IpcError::InvalidPath { .. })
    ));

    // If the socket path is replaced by a different inode, dropping `old` must not unlink it.
    fs::remove_file(&socket)?;
    let replacement = UnixListener::bind(&socket)?;
    drop(old);
    assert!(
        socket.exists(),
        "old listener must not unlink a successor socket with a different (dev, ino)"
    );
    drop(replacement);
    fs::remove_file(&socket)?;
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
fn bind_refuses_symlinked_dir_auto_tightens_user_dir_and_verify_refuses_open_perms() -> TestResult {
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

    // verify_socket_dir fails closed on 0770 directories.
    let open = dir.path().join("open");
    fs::create_dir(&open)?;
    fs::set_permissions(&open, fs::Permissions::from_mode(0o770))?;
    assert!(matches!(
        verify_socket_dir(&open),
        Err(IpcError::InsecurePermissions { .. })
    ));

    // bind auto-tightens a user-owned 0770 dir to 0700 via O_DIRECTORY | O_NOFOLLOW + fchmod.
    let sock = open.join("c.sock");
    let _listener = UnixIpcListener::bind(&sock)?;
    assert_eq!(fs::symlink_metadata(&open)?.mode() & 0o777, 0o700);

    // Group/world-writable sockets fail closed under verify_socket_file and RpcClient::connect.
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o660))?;
    assert!(matches!(
        verify_socket_file(&sock),
        Err(IpcError::InsecurePermissions { .. })
    ));
    assert!(matches!(
        RpcClient::connect(&sock, TIMEOUT),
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
    assert!(client.peer().pid > 0);
    assert_ne!(client.peer().audit_token, [0u32; 8]);
    assert_ne!(client.peer().audit_token, INVALID_AUDIT_TOKEN);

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
    assert_eq!(
        describe.protocol_semver.as_deref(),
        Some(SERVICE_RPC_SEMVER)
    );
    assert_eq!(describe.protocol_semver.as_deref(), Some("2.0.0"));
    assert_eq!(describe.tools.len(), 27);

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
fn service_describe_result_semver_roundtrip_and_backcompat() -> TestResult {
    let with_semver = ServiceDescribeResult {
        service: "print".to_owned(),
        version: "0.2.0".to_owned(),
        protocol_version: SERVICE_RPC_VERSION,
        protocol_semver: Some(SERVICE_RPC_SEMVER.to_owned()),
        tools: Vec::new(),
    };
    let encoded = serde_json::to_value(&with_semver)?;
    assert_eq!(encoded["protocol_version"], json!(1));
    assert_eq!(encoded["protocol_semver"], json!("2.0.0"));
    let decoded: ServiceDescribeResult = serde_json::from_value(encoded)?;
    assert_eq!(decoded, with_semver);

    // Omitting protocol_semver deserializes cleanly as None and skips it on re-serialization.
    let legacy: ServiceDescribeResult = serde_json::from_value(json!({
        "service": "print",
        "version": "0.2.0",
        "protocol_version": 1,
        "tools": []
    }))?;
    assert_eq!(legacy.protocol_semver, None);
    let legacy_encoded = serde_json::to_value(&legacy)?;
    assert!(legacy_encoded.get("protocol_semver").is_none());
    Ok(())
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

#[test]
fn local_peertoken_fails_closed_on_zero_and_invalid_audit_token() -> TestResult {
    // GAP-1 closed: all-zero and INVALID_AUDIT_TOKEN ([u32::MAX; 8]) are rejected.
    assert!(validate_audit_token_fields(&[0u32; 8], 501, Some(20), Some(1234)).is_err());
    assert!(validate_audit_token_fields(&INVALID_AUDIT_TOKEN, 501, Some(20), Some(1234)).is_err());

    let valid = [501, 501, 20, 501, 20, 1234, 100, 42];
    validate_audit_token_fields(&valid, 501, Some(20), Some(1234))?;

    // Cross-check mismatches against getpeereid() and LOCAL_PEERPID fail closed.
    assert!(validate_audit_token_fields(&valid, 502, Some(20), Some(1234)).is_err());
    assert!(validate_audit_token_fields(&valid, 501, Some(99), Some(1234)).is_err());
    assert!(validate_audit_token_fields(&valid, 501, Some(20), Some(9999)).is_err());
    Ok(())
}

#[test]
fn sun_len_over_103_falls_back_to_darwin_user_temp_dir_and_explicit_fails_closed() -> TestResult {
    let long_primary = PathBuf::from(format!(
        "/{}/Library/Application Support/owo/print/control.sock",
        "u".repeat(70)
    ));
    assert!(long_primary.as_os_str().len() > MAX_SUN_PATH_BYTES);

    let darwin_tmp = Path::new("/var/folders/aa/bb/T");
    let resolved = resolve_print_socket_path_with(None, &long_primary, Some(darwin_tmp))?;
    assert_eq!(
        resolved,
        PathBuf::from("/var/folders/aa/bb/T/owo/print/control.sock")
    );
    assert!(resolved.as_os_str().len() <= MAX_SUN_PATH_BYTES);

    // Without a fallback, an oversized default fails closed.
    assert!(matches!(
        resolve_print_socket_path_with(None, &long_primary, None),
        Err(IpcError::InvalidPath { .. })
    ));

    // An explicit override over 103 bytes must fail closed rather than silently redirecting.
    assert!(matches!(
        resolve_print_socket_path_with(Some(&long_primary), &long_primary, Some(darwin_tmp)),
        Err(IpcError::InvalidPath { .. })
    ));
    Ok(())
}

#[test]
fn launchd_inherited_listener_never_unlinks_socket_on_drop() -> TestResult {
    let dir = TestDir::new()?;
    let sock_dir = dir.path().join("print");
    fs::create_dir_all(&sock_dir)?;
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700))?;
    let socket = sock_dir.join("control.sock");

    let raw_listener = UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;

    // A mismatched expected path must fail closed rather than advertising the wrong socket.
    let other_socket = sock_dir.join("other.sock");
    let raw_other = UnixListener::bind(&other_socket)?;
    fs::set_permissions(&other_socket, fs::Permissions::from_mode(0o600))?;
    assert!(matches!(
        UnixIpcListener::from_inherited(raw_other, socket.clone()),
        Err(IpcError::InvalidPath { .. })
    ));
    fs::remove_file(&other_socket)?;

    let inherited = UnixIpcListener::from_inherited(raw_listener, socket.clone())?;
    assert!(!inherited.owns_socket_file());

    let service = Arc::new(PrintService::new(fleet()?, &Paths::rooted_at(dir.path())));
    let server = thread::spawn(move || -> Result<(), IpcError> {
        let (stream, peer) = inherited.accept_verified()?;
        serve_rpc_connection(stream, &peer, service.as_ref())?;
        // `inherited` drops here without unlinking `socket`.
        Ok(())
    });

    let mut client = RpcClient::connect(&socket, TIMEOUT)?;
    assert!(client.ping()?.ok);
    drop(client);
    join(server)?;

    assert!(
        socket.exists(),
        "launchd-inherited listener must never unlink its socket on drop/exit"
    );
    fs::remove_file(&socket)?;
    Ok(())
}

#[test]
fn launchd_plist_template_matches_normative_socket_activation_spec() -> TestResult {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let plist_path = manifest_dir
        .join("../..")
        .join("launchd")
        .join("dev.constdecimalserrno.owo-printd.plist");
    let plist = fs::read_to_string(&plist_path)?;
    for required in [
        "dev.constdecimalserrno.owo-printd",
        LAUNCHD_CONTROL_SOCKET_NAME,
        "<string>--launchd</string>",
        "<key>SockPathMode</key>\n      <integer>384</integer>",
        "<key>KeepAlive</key>\n  <false/>",
        "<key>RunAtLoad</key>\n  <false/>",
        "<key>ExitTimeOut</key>\n  <integer>5</integer>",
    ] {
        assert!(
            plist.contains(required),
            "plist missing required directive: {required}"
        );
    }
    Ok(())
}
