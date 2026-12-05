// SPDX-License-Identifier: Apache-2.0

//! Pure request validators: bind address, request target, Host/Origin/token, and JSON depth.

use std::fs::File;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Content-Security-Policy every response carries (`.owo-spec/ui-kit/README.md`).
pub const STRICT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

/// Headers added to every response, error responses included.
pub const SECURITY_HEADERS: [(&str, &str); 4] = [
    ("Content-Security-Policy", STRICT_CSP),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
];

/// Cap on the request line plus headers.
pub const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Cap on a request body.
pub const MAX_BODY_BYTES: usize = 64 * 1024;

/// Deepest JSON nesting a request body may have.
pub const MAX_JSON_DEPTH: usize = 64;

/// Header carrying the loopback session token.
pub const TOKEN_HEADER: &str = "x-owo-token";

/// How the connection reached us, and what it must prove.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportMode {
    /// `ui.sock`: the peer is already verified same-euid by `getpeereid()`.
    UnixSocket,
    /// `127.0.0.1:<port>`: exact Host, same-origin Origin, and the token on `/api/*`.
    Loopback {
        /// Port the listener is bound to; Host must name it exactly.
        port: u16,
        /// 32-hex session token minted at bind.
        token: String,
    },
}

/// A refused request: the status to answer with and a short reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    /// HTTP status.
    pub status: u16,
    /// Reason returned as `{"error": …}`.
    pub reason: &'static str,
}

const fn reject(status: u16, reason: &'static str) -> Rejection {
    Rejection { status, reason }
}

/// Accepts only `127.0.0.1`. Every other address, IPv6 loopback included, fails closed.
pub fn check_bind_addr(addr: SocketAddr) -> Result<(), Rejection> {
    if addr.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) {
        Ok(())
    } else {
        Err(reject(500, "UI server binds 127.0.0.1 only"))
    }
}

/// Splits an origin-form target into `(path, query)`.
///
/// Paths are `/`-separated segments of `[A-Za-z0-9_.-]`, none empty or starting with `.`, so
/// `..`, percent-encoding, backslashes and hidden files all fail with 404. The query allows
/// only `[A-Za-z0-9_=&-]` and fails with 400.
pub fn split_target(target: &str) -> Result<(String, Option<String>), Rejection> {
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    let not_found = reject(404, "not found");
    let rest = path.strip_prefix('/').ok_or(not_found.clone())?;
    if !rest.is_empty() {
        for segment in rest.split('/') {
            let clean = !segment.is_empty()
                && !segment.starts_with('.')
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
            if !clean {
                return Err(not_found);
            }
        }
    }
    if let Some(q) = query
        && !q
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'=' | b'&'))
    {
        return Err(reject(400, "malformed query"));
    }
    Ok((path.to_owned(), query.map(str::to_owned)))
}

/// Checks Host, Origin and token for `mode`. `header` looks up a lowercase header name.
///
/// Unix: any `Origin` must be `owo-ui://…`. Loopback: `Host` must be exactly
/// `127.0.0.1:<port>`; `Origin` must be absent (GET only) or exactly `http://127.0.0.1:<port>`;
/// every `/api/` path needs the token, compared in constant time. All failures are 403.
pub fn authorize<'a>(
    mode: &TransportMode,
    method: &str,
    path: &str,
    header: impl Fn(&str) -> Option<&'a str>,
) -> Result<(), Rejection> {
    let forbidden = reject(403, "forbidden");
    match mode {
        TransportMode::UnixSocket => match header("origin") {
            Some(origin) if !origin.starts_with("owo-ui://") => Err(forbidden),
            _ => Ok(()),
        },
        TransportMode::Loopback { port, token } => {
            let host = format!("127.0.0.1:{port}");
            if header("host") != Some(host.as_str()) {
                return Err(forbidden);
            }
            match header("origin") {
                Some(origin) if origin != format!("http://{host}") => return Err(forbidden),
                None if method != "GET" => return Err(forbidden),
                _ => {}
            }
            if path.starts_with("/api/") {
                let given = header(TOKEN_HEADER).unwrap_or_default();
                if !constant_time_eq(given.as_bytes(), token.as_bytes()) {
                    return Err(forbidden);
                }
            }
            Ok(())
        }
    }
}

/// Compares without an early exit on the first differing byte. Lengths are not secret.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// 32 lowercase hex chars from 16 bytes of `/dev/urandom`.
pub fn mint_token() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// `true` when `[`/`{` nesting stays within [`MAX_JSON_DEPTH`], ignoring brackets in strings.
#[must_use]
pub fn json_depth_ok(body: &[u8]) -> bool {
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for &b in body {
        if in_string {
            match (escaped, b) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => in_string = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > MAX_JSON_DEPTH {
                    return false;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    true
}
