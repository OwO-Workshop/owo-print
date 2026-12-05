// SPDX-License-Identifier: Apache-2.0

//! Minimal bounded HTTP/1.1: one request per connection (`Connection: close`), fixed
//! `Content-Length` bodies only, strict headers on every response, and the loopback server.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::guard::{
    self, MAX_BODY_BYTES, MAX_HEADER_BYTES, Rejection, SECURITY_HEADERS, TransportMode,
};

/// Per-connection read/write timeout on the loopback listener.
pub const LOOPBACK_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// After `/api/bye`, how long a reload has to reconnect before the server exits.
pub const BYE_GRACE: Duration = Duration::from_secs(3);

/// Loopback connections served at once; more are closed unanswered.
pub const MAX_LOOPBACK_CONNECTIONS: usize = 16;

/// How often the idle loop checks for a new connection or a passed deadline.
const ACCEPT_POLL: Duration = Duration::from_millis(25);

/// A parsed, size-bounded request whose target already passed [`guard::split_target`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// `GET` or `POST`.
    pub method: String,
    /// Validated path.
    pub path: String,
    /// Validated raw query, without `?`.
    pub query: Option<String>,
    /// Headers with lowercase names.
    pub headers: Vec<(String, String)>,
    /// Body, at most [`MAX_BODY_BYTES`].
    pub body: Vec<u8>,
}

impl Request {
    /// First value of a header, by lowercase name.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// The only value of query key `key`; `None` when absent, `Err` when repeated.
    pub fn query_param(&self, key: &str) -> Result<Option<&str>, Response> {
        let mut values = self
            .query
            .as_deref()
            .unwrap_or_default()
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .filter(|(k, _)| *k == key)
            .map(|(_, v)| v);
        let first = values.next();
        if values.next().is_some() {
            return Err(Response::error(400, &format!("repeated query key '{key}'")));
        }
        Ok(first)
    }
}

/// A complete response; [`write_response`] adds framing and the security headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// HTTP status.
    pub status: u16,
    /// `Content-Type` value.
    pub content_type: &'static str,
    /// Body bytes.
    pub body: Vec<u8>,
}

impl Response {
    /// JSON response; serialization of a `Value` cannot fail, but falls back to `{}`.
    #[must_use]
    pub fn json(status: u16, value: &Value) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec()),
        }
    }

    /// `{"error": message}`.
    #[must_use]
    pub fn error(status: u16, message: &str) -> Self {
        Self::json(status, &json!({ "error": message }))
    }

    /// Raw bytes with a fixed content type.
    #[must_use]
    pub fn bytes(content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status: 200,
            content_type,
            body,
        }
    }
}

impl From<Rejection> for Response {
    fn from(r: Rejection) -> Self {
        Self::error(r.status, r.reason)
    }
}

/// Reads one request: request line and headers within [`MAX_HEADER_BYTES`], then a body of
/// exactly `Content-Length` bytes.
///
/// Fails with the response to send: 400 malformed, 404 bad target, 405 method, 411
/// `Transfer-Encoding`, 413 body too large, 431 headers too large.
pub fn read_request<R: BufRead>(reader: &mut R) -> Result<Request, Response> {
    let mut lines = Vec::new();
    let mut budget = MAX_HEADER_BYTES;
    loop {
        let mut line = Vec::new();
        let read = reader
            .by_ref()
            .take(budget as u64)
            .read_until(b'\n', &mut line)
            .map_err(|_| Response::error(400, "unreadable request"))?;
        if !line.ends_with(b"\n") {
            return Err(if read == budget {
                Response::error(431, "headers too large")
            } else {
                Response::error(400, "truncated request")
            });
        }
        budget -= read;
        let text = String::from_utf8(line).map_err(|_| Response::error(400, "non-UTF-8 header"))?;
        let text = text.trim_end_matches(['\r', '\n']).to_owned();
        if text.is_empty() {
            break;
        }
        lines.push(text);
    }
    let mut lines = lines.into_iter();
    let request_line = lines
        .next()
        .ok_or_else(|| Response::error(400, "empty request"))?;
    let mut parts = request_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Response::error(400, "malformed request line"));
    };
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(Response::error(400, "unsupported HTTP version"));
    }
    let (path, query) = guard::split_target(target)?;
    if !matches!(method, "GET" | "POST") {
        return Err(Response::error(405, "method not allowed"));
    }

    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| Response::error(400, "malformed header"))?;
        let name = name.to_ascii_lowercase();
        if name.is_empty()
            || name
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || b == b'-'))
        {
            return Err(Response::error(400, "malformed header name"));
        }
        headers.push((name, value.trim().to_owned()));
    }
    let count = |name: &str| headers.iter().filter(|(k, _)| k == name).count();
    if count("transfer-encoding") > 0 {
        return Err(Response::error(411, "Transfer-Encoding is not supported"));
    }
    for unique in ["host", "origin", "content-length", guard::TOKEN_HEADER] {
        if count(unique) > 1 {
            return Err(Response::error(400, "duplicate header"));
        }
    }
    let length = match headers.iter().find(|(k, _)| k == "content-length") {
        None => 0,
        Some((_, v)) => v
            .parse::<usize>()
            .map_err(|_| Response::error(400, "bad Content-Length"))?,
    };
    if length > MAX_BODY_BYTES {
        return Err(Response::error(413, "body too large"));
    }
    let mut body = vec![0u8; length];
    reader
        .read_exact(&mut body)
        .map_err(|_| Response::error(400, "truncated body"))?;
    Ok(Request {
        method: method.to_owned(),
        path,
        query,
        headers,
        body,
    })
}

/// Writes `resp` with `Content-Length`, `Connection: close` and [`SECURITY_HEADERS`].
pub fn write_response<W: Write>(writer: &mut W, resp: &Response) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        reason(resp.status),
        resp.content_type,
        resp.body.len()
    );
    for (name, value) in SECURITY_HEADERS {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    writer.write_all(head.as_bytes())?;
    writer.write_all(&resp.body)?;
    writer.flush()
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

/// Serves one request on `stream`: read, guard, then `/api/bye` or `route`.
///
/// Returns `true` when the request was an authorized `POST /api/bye`; the caller decides what
/// shutting down means for its transport. Fails only when the response cannot be written.
pub fn handle<S: Read + Write>(
    stream: &mut S,
    mode: &TransportMode,
    route: impl FnOnce(&Request) -> Response,
) -> io::Result<bool> {
    let parsed = read_request(&mut BufReader::new(&mut *stream));
    let (resp, bye) = match parsed {
        Err(resp) => (resp, false),
        Ok(req) => match guard::authorize(mode, &req.method, &req.path, |n| req.header(n)) {
            Err(rejection) => (rejection.into(), false),
            Ok(()) if req.path == "/api/bye" && req.method == "POST" => {
                (Response::json(200, &json!({ "bye": true })), true)
            }
            Ok(()) => (route(&req), false),
        },
    };
    write_response(stream, &resp)?;
    Ok(bye)
}

/// Reads a response written by [`write_response`] (status, `Content-Type`, body to EOF),
/// refusing bodies over `max_body` and content types other than JSON or JPEG.
pub fn read_response<R: BufRead>(reader: &mut R, max_body: usize) -> io::Result<Response> {
    let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_owned());
    let mut status = None;
    let mut content_type = None;
    loop {
        let mut line = String::new();
        reader
            .by_ref()
            .take(MAX_HEADER_BYTES as u64)
            .read_line(&mut line)?;
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if status.is_none() {
            status = line.split(' ').nth(1).and_then(|s| s.parse::<u16>().ok());
            continue;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-type")
        {
            content_type = match value.trim() {
                "application/json" => Some("application/json"),
                "image/jpeg" => Some("image/jpeg"),
                _ => return Err(bad("unexpected content type from ui.sock")),
            };
        }
    }
    let mut body = Vec::new();
    reader.take(max_body as u64 + 1).read_to_end(&mut body)?;
    if body.len() > max_body {
        return Err(bad("ui.sock response too large"));
    }
    Ok(Response {
        status: status.ok_or_else(|| bad("no status from ui.sock"))?,
        content_type: content_type.ok_or_else(|| bad("no content type from ui.sock"))?,
        body,
    })
}

/// Ephemeral `127.0.0.1:0` listener with a fresh token, for the standalone browser.
pub struct LoopbackServer {
    listener: TcpListener,
    port: u16,
    token: String,
}

impl LoopbackServer {
    /// Binds `addr` (only `127.0.0.1` passes [`guard::check_bind_addr`]) and mints a token.
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        guard::check_bind_addr(addr)
            .map_err(|r| io::Error::new(io::ErrorKind::PermissionDenied, r.reason))?;
        let listener = TcpListener::bind(addr)?;
        let port = listener.local_addr()?.port();
        Ok(Self {
            listener,
            port,
            token: guard::mint_token()?,
        })
    }

    /// Bound port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Guard mode for this listener.
    #[must_use]
    pub fn mode(&self) -> TransportMode {
        TransportMode::Loopback {
            port: self.port,
            token: self.token.clone(),
        }
    }

    /// URL that hands the token to the page in its fragment, which never reaches a server
    /// log or `Referer`. Secret: pass it to the browser only, never print it.
    #[must_use]
    pub fn handoff_url(&self) -> String {
        format!("http://127.0.0.1:{}/#t={}", self.port, self.token)
    }

    /// Serves until `idle` passes without a request, or [`BYE_GRACE`] (capped at `idle`)
    /// passes after `/api/bye` without a new one. Each connection runs on its own thread.
    pub fn run(
        &self,
        idle: Duration,
        route: impl Fn(&Request) -> Response + Sync,
    ) -> io::Result<()> {
        self.listener.set_nonblocking(true)?;
        let mode = self.mode();
        let deadline = Mutex::new(Instant::now() + idle);
        let live = AtomicUsize::new(0);
        let push = |by: Duration| {
            if let Ok(mut d) = deadline.lock() {
                *d = Instant::now() + by;
            }
        };
        thread::scope(|scope| -> io::Result<()> {
            loop {
                let expired = deadline.lock().map_or(true, |d| Instant::now() >= *d);
                if expired && live.load(Ordering::SeqCst) == 0 {
                    return Ok(());
                }
                let (stream, peer) = match self.listener.accept() {
                    Ok(pair) => pair,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(ACCEPT_POLL);
                        continue;
                    }
                    Err(err) => return Err(err),
                };
                if !peer.ip().is_loopback()
                    || live.load(Ordering::SeqCst) >= MAX_LOOPBACK_CONNECTIONS
                {
                    continue;
                }
                push(idle);
                live.fetch_add(1, Ordering::SeqCst);
                let (mode, route, live, push) = (&mode, &route, &live, &push);
                scope.spawn(move || {
                    if let Ok(bye) = serve_tcp(stream, mode, route)
                        && bye
                    {
                        push(BYE_GRACE.min(idle));
                    }
                    live.fetch_sub(1, Ordering::SeqCst);
                });
            }
        })
    }
}

/// One loopback connection with blocking I/O and [`LOOPBACK_IO_TIMEOUT`].
fn serve_tcp(
    mut stream: TcpStream,
    mode: &TransportMode,
    route: &(impl Fn(&Request) -> Response + Sync),
) -> io::Result<bool> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(LOOPBACK_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(LOOPBACK_IO_TIMEOUT))?;
    handle(&mut stream, mode, |req| route(req))
}
