// SPDX-License-Identifier: Apache-2.0

//! Guard invariants: loopback-only binds, Host/Origin/token checks, path traversal, framing
//! limits, JSON depth, and the strict security headers on every response.

mod common;

use common::{CARD_ID, MockState, PORT, TOKEN, TestResult, exchange, get, loopback, post};
use owo_print_ui::guard::{
    MAX_BODY_BYTES, MAX_HEADER_BYTES, MAX_JSON_DEPTH, STRICT_CSP, TransportMode, check_bind_addr,
    constant_time_eq, json_depth_ok, mint_token,
};

#[test]
fn only_ipv4_loopback_binds_are_allowed() -> TestResult {
    assert!(check_bind_addr("127.0.0.1:0".parse()?).is_ok());
    for bad in [
        "0.0.0.0:0",
        "192.168.1.5:0",
        "10.0.0.2:8080",
        "[::]:0",
        "[::1]:0",
    ] {
        assert!(
            check_bind_addr(bad.parse()?).is_err(),
            "{bad} must fail closed"
        );
    }
    Ok(())
}

#[test]
fn loopback_rejects_bad_host_origin_and_token() -> TestResult {
    let ui = MockState::ui();
    let mode = loopback();
    let cases = [
        // Wrong Host (DNS rebinding), even with the right token.
        format!(
            "GET /api/print/approvals HTTP/1.1\r\nHost: evil.test:{PORT}\r\nX-OwO-Token: {TOKEN}\r\n\r\n"
        ),
        format!(
            "GET /api/print/approvals HTTP/1.1\r\nHost: 127.0.0.1:1\r\nX-OwO-Token: {TOKEN}\r\n\r\n"
        ),
        format!("GET / HTTP/1.1\r\nHost: localhost:{PORT}\r\n\r\n"),
        // Missing Host.
        format!("GET /api/print/approvals HTTP/1.1\r\nX-OwO-Token: {TOKEN}\r\n\r\n"),
        // Foreign Origin.
        format!(
            "GET /api/print/approvals HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nOrigin: https://evil.test\r\nX-OwO-Token: {TOKEN}\r\n\r\n"
        ),
        // Missing and wrong tokens.
        format!("GET /api/print/approvals HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\n\r\n"),
        format!(
            "GET /api/print/approvals HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nX-OwO-Token: {}\r\n\r\n",
            "f".repeat(32)
        ),
        format!(
            "GET /api/print/approvals HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nX-OwO-Token: {}\r\n\r\n",
            &TOKEN[..31]
        ),
        // A POST without Origin is refused even with the token.
        format!(
            "POST /api/print/approve/confirm HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nX-OwO-Token: {TOKEN}\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
        // Bye needs the token too.
        format!(
            "POST /api/bye HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nOrigin: http://127.0.0.1:{PORT}\r\nContent-Length: 0\r\n\r\n"
        ),
    ];
    for raw in cases {
        let reply = exchange(&ui, &mode, raw.as_bytes())?;
        assert_eq!(reply.status, 403, "{raw}");
        assert!(!reply.bye);
    }
    // Nothing reached the state.
    assert!(
        ui.state()
            .resolved
            .lock()
            .map_err(|_| "poisoned")?
            .is_empty()
    );

    assert_eq!(
        exchange(&ui, &mode, &get("/api/print/approvals"))?.status,
        200
    );
    // The static shell carries no secrets and loads before the token is known.
    let shell = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\n\r\n");
    assert_eq!(exchange(&ui, &mode, shell.as_bytes())?.status, 200);
    Ok(())
}

#[test]
fn unix_socket_mode_needs_no_token_but_refuses_web_origins() -> TestResult {
    let ui = MockState::ui();
    let mode = TransportMode::UnixSocket;
    let ok = b"GET /api/print/approvals HTTP/1.1\r\nHost: print\r\n\r\n";
    assert_eq!(exchange(&ui, &mode, ok)?.status, 200);
    let mux = b"GET /api/print/approvals HTTP/1.1\r\nOrigin: owo-ui://print\r\n\r\n";
    assert_eq!(exchange(&ui, &mode, mux)?.status, 200);
    let web = b"GET /api/print/approvals HTTP/1.1\r\nOrigin: http://127.0.0.1:9\r\n\r\n";
    assert_eq!(exchange(&ui, &mode, web)?.status, 403);
    Ok(())
}

#[test]
fn traversal_and_hidden_paths_are_not_found() -> TestResult {
    let ui = MockState::ui();
    for path in [
        "/../etc/passwd",
        "/%2e%2e/etc/passwd",
        "/%2E%2E%2Fsecret",
        "/ui-kit/../../x",
        "/.git/config",
        "/ui-kit/.hidden",
        "/ui-kit//owo-ui.js",
        "//evil.test/x",
        "/a\\b",
        "http://evil.test/",
        "*",
    ] {
        let reply = exchange(&ui, &loopback(), &get(path))?;
        assert_eq!(reply.status, 404, "{path}");
    }
    Ok(())
}

#[test]
fn framing_limits_fail_closed() -> TestResult {
    let ui = MockState::ui();
    let mode = loopback();

    let chunked = format!(
        "POST /api/print/approve/confirm HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nOrigin: http://127.0.0.1:{PORT}\r\nX-OwO-Token: {TOKEN}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
    );
    assert_eq!(exchange(&ui, &mode, chunked.as_bytes())?.status, 411);

    let huge = format!(
        "POST /api/print/approve/confirm HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nOrigin: http://127.0.0.1:{PORT}\r\nX-OwO-Token: {TOKEN}\r\nContent-Length: {}\r\n\r\n",
        MAX_BODY_BYTES + 1
    );
    assert_eq!(exchange(&ui, &mode, huge.as_bytes())?.status, 413);

    let big_header = format!(
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nX-Pad: {}\r\n\r\n",
        "a".repeat(MAX_HEADER_BYTES)
    );
    assert_eq!(exchange(&ui, &mode, big_header.as_bytes())?.status, 431);

    let deep = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    let reply = exchange(&ui, &mode, &post("/api/print/approve/confirm", &deep))?;
    assert_eq!(reply.status, 400);

    let bad_cl = format!(
        "POST /api/print/approve/confirm HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nOrigin: http://127.0.0.1:{PORT}\r\nX-OwO-Token: {TOKEN}\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{{}}"
    );
    assert_eq!(exchange(&ui, &mode, bad_cl.as_bytes())?.status, 400);

    let method = format!(
        "DELETE /api/print/approvals HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nX-OwO-Token: {TOKEN}\r\n\r\n"
    );
    assert_eq!(exchange(&ui, &mode, method.as_bytes())?.status, 405);

    assert!(
        ui.state()
            .resolved
            .lock()
            .map_err(|_| "poisoned")?
            .is_empty()
    );
    Ok(())
}

#[test]
fn json_depth_counts_only_structure() {
    let at_limit = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH),
        "]".repeat(MAX_JSON_DEPTH)
    );
    assert!(json_depth_ok(at_limit.as_bytes()));
    let over = format!("{}{}", "{\"a\":".repeat(MAX_JSON_DEPTH + 1), "1");
    assert!(!json_depth_ok(over.as_bytes()));
    // Brackets inside strings (including escaped quotes) do not count.
    let strings = format!("{{\"k\":\"\\\"{}\"}}", "[".repeat(200));
    assert!(json_depth_ok(strings.as_bytes()));
}

#[test]
fn every_response_carries_the_strict_headers() -> TestResult {
    let ui = MockState::ui();
    let mode = loopback();
    let paths = [
        "/",
        "/print.css",
        "/print.js",
        "/ui-kit/owo-ui.js",
        "/ui-kit/fonts/sub-SpaceGrotesk-700.woff2",
        "/api/print/approvals",
        "/api/print/camera/frame",
        "/nope",
    ];
    let mut replies = paths
        .iter()
        .map(|p| exchange(&ui, &mode, &get(p)))
        .collect::<Result<Vec<_>, _>>()?;
    replies.push(exchange(&ui, &mode, b"garbage\r\n\r\n")?);
    let bye = exchange(&ui, &mode, &post("/api/bye", ""))?;
    assert!(bye.bye);
    replies.push(bye);
    replies.push(exchange(
        &ui,
        &mode,
        &post(
            "/api/print/approve/confirm",
            &format!(r#"{{"id":"{CARD_ID}","decision":"deny"}}"#),
        ),
    )?);
    for reply in &replies {
        assert_eq!(reply.header("Content-Security-Policy"), Some(STRICT_CSP));
        assert_eq!(reply.header("X-Content-Type-Options"), Some("nosniff"));
        assert_eq!(reply.header("Referrer-Policy"), Some("no-referrer"));
        assert_eq!(reply.header("Cache-Control"), Some("no-store"));
        assert!(reply.header("Access-Control-Allow-Origin").is_none());
    }
    let types: Vec<_> = replies
        .iter()
        .filter_map(|r| r.header("Content-Type"))
        .collect();
    for want in [
        "text/html",
        "text/css",
        "text/javascript",
        "application/json",
        "image/jpeg",
        "font/woff2",
    ] {
        assert!(
            types.iter().any(|t| t.starts_with(want)),
            "{want} not served"
        );
    }
    Ok(())
}

#[test]
fn tokens_are_32_hex_distinct_and_compared_in_constant_time() -> TestResult {
    let a = mint_token()?;
    let b = mint_token()?;
    assert_eq!(a.len(), 32);
    assert!(
        a.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
    assert_ne!(a, b);
    assert!(constant_time_eq(a.as_bytes(), a.as_bytes()));
    assert!(!constant_time_eq(a.as_bytes(), b.as_bytes()));
    assert!(!constant_time_eq(a.as_bytes(), &a.as_bytes()[..31]));
    Ok(())
}
