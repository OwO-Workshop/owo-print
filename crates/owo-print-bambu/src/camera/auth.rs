// SPDX-License-Identifier: Apache-2.0

//! RTSP Basic and RFC 2617 HTTP Digest authentication state for local LAN Bambu cameras.

use std::time::Duration;

use owo_print_core::{AccessCode, PrintError};
use sha2::{Digest as _, Sha256};
use tokio::io::BufReader;
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use super::current_timestamp_ms;
use super::rtsps::{RTSP_STATUS_UNAUTHORIZED, RtspResponse, send_rtsp_request};

/// Maximum byte length accepted for a `WWW-Authenticate: Digest ...` header value.
const RTSP_MAX_DIGEST_CHALLENGE_BYTES: usize = 1024;

/// Maximum byte length accepted for any single Digest challenge parameter value.
const RTSP_MAX_DIGEST_PARAM_BYTES: usize = 256;

/// Maximum number of `key=value` parameters accepted in one Digest challenge.
const RTSP_MAX_DIGEST_PARAMS: usize = 16;

/// Per-handshake RTSP authentication state tracking `CSeq`, pre-built Basic auth, and any
/// negotiated RFC 2617 Digest challenge reused across subsequent requests.
pub(super) struct RtspAuthState<'a> {
    /// Fixed camera username (`bblp`).
    username: &'a str,
    /// Borrowed printer Access Code, dropped by the caller as soon as the handshake completes.
    access_code: &'a AccessCode,
    /// Zeroized `Basic ...` Authorization value used until a server issues a Digest challenge.
    basic_header: Zeroizing<String>,
    /// Active Digest challenge negotiated from a `401 WWW-Authenticate: Digest` response.
    digest: Option<DigestChallenge>,
    /// Monotonically increasing RTSP `CSeq` counter (starts at 1).
    next_cseq: u32,
}

impl<'a> RtspAuthState<'a> {
    /// Creates initial handshake auth state starting at `CSeq: 1` with Basic auth.
    pub(super) fn new(username: &'a str, access_code: &'a AccessCode) -> Self {
        Self {
            username,
            access_code,
            basic_header: build_basic_auth_header(username, access_code),
            digest: None,
            next_cseq: 1,
        }
    }

    /// Returns the next monotonic `CSeq` value.
    fn take_cseq(&mut self) -> u32 {
        let cseq = self.next_cseq;
        self.next_cseq = self.next_cseq.saturating_add(1);
        cseq
    }

    /// Sends one RTSP request with the active auth scheme; if the server replies `401` with a
    /// `WWW-Authenticate: Digest` challenge, updates state and retries the request once.
    pub(super) async fn send_request(
        &mut self,
        reader: &mut BufReader<tokio_rustls::client::TlsStream<TcpStream>>,
        method: &str,
        uri: &str,
        extra_headers: &[(&str, &str)],
        io_timeout: Duration,
    ) -> Result<RtspResponse, PrintError> {
        let cseq = self.take_cseq();
        let resp = if let Some(ref mut challenge) = self.digest {
            let digest_header =
                build_digest_auth_header(self.username, self.access_code, method, uri, challenge);
            send_rtsp_request(
                reader,
                method,
                uri,
                cseq,
                &digest_header,
                extra_headers,
                io_timeout,
            )
            .await?
        } else {
            send_rtsp_request(
                reader,
                method,
                uri,
                cseq,
                &self.basic_header,
                extra_headers,
                io_timeout,
            )
            .await?
        };

        if resp.status_code == RTSP_STATUS_UNAUTHORIZED
            && let Some(raw_challenge) = find_digest_challenge(&resp)
        {
            let mut challenge = parse_digest_challenge(raw_challenge)?;
            let retry_header = build_digest_auth_header(
                self.username,
                self.access_code,
                method,
                uri,
                &mut challenge,
            );
            self.digest = Some(challenge);
            let retry_cseq = self.take_cseq();
            return send_rtsp_request(
                reader,
                method,
                uri,
                retry_cseq,
                &retry_header,
                extra_headers,
                io_timeout,
            )
            .await;
        }

        Ok(resp)
    }
}

/// Builds `Basic base64(username:access_code)` with every intermediate buffer zeroized.
fn build_basic_auth_header(username: &str, access_code: &AccessCode) -> Zeroizing<String> {
    let mut raw = Zeroizing::new(Vec::with_capacity(
        username.len() + 1 + access_code.expose_secret().len(),
    ));
    raw.extend_from_slice(username.as_bytes());
    raw.push(b':');
    raw.extend_from_slice(access_code.expose_secret().as_bytes());

    let encoded = base64_encode(&raw);
    let mut header = Zeroizing::new(String::with_capacity(6 + encoded.len()));
    header.push_str("Basic ");
    header.push_str(&encoded);
    header
}

/// Parsed RFC 2617 HTTP Digest `WWW-Authenticate` challenge parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DigestChallenge {
    /// Server authentication realm (non-empty, bounded).
    realm: String,
    /// Server-issued nonce (non-empty, bounded).
    nonce: String,
    /// Optional server opaque token echoed back verbatim.
    opaque: Option<String>,
    /// True when the challenge advertised `qop` including `auth`.
    qop_auth: bool,
    /// True when the challenge explicitly specified `algorithm=MD5`.
    algorithm_md5: bool,
    /// Monotonic nonce count incremented on each `qop=auth` response.
    nc: u32,
}

/// Finds the first `WWW-Authenticate` header carrying a `Digest` scheme (case-insensitive).
fn find_digest_challenge(resp: &RtspResponse) -> Option<&str> {
    resp.headers.iter().find_map(|(name, value)| {
        if !name.eq_ignore_ascii_case("www-authenticate") {
            return None;
        }
        let bytes = value.as_bytes();
        if bytes.len() > 6
            && bytes[..6].eq_ignore_ascii_case(b"digest")
            && matches!(bytes[6], b' ' | b'\t')
        {
            Some(value.as_str())
        } else {
            None
        }
    })
}

/// Parses and validates an RFC 2617 `WWW-Authenticate: Digest ...` header value.
///
/// Fails closed with `ProtocolError` when the header is oversized, malformed, contains control
/// characters or duplicate parameters, omits `realm`/`nonce`, or requests an unsupported
/// `algorithm` (only `MD5` or omitted) or `qop` (only lists containing `auth` or omitted).
fn parse_digest_challenge(header_value: &str) -> Result<DigestChallenge, PrintError> {
    if header_value.len() > RTSP_MAX_DIGEST_CHALLENGE_BYTES {
        return Err(PrintError::ProtocolError(format!(
            "RTSPS Digest challenge exceeds maximum length ({RTSP_MAX_DIGEST_CHALLENGE_BYTES} bytes)"
        )));
    }
    let bytes = header_value.as_bytes();
    if bytes.len() <= 6
        || !bytes[..6].eq_ignore_ascii_case(b"digest")
        || !matches!(bytes[6], b' ' | b'\t')
    {
        return Err(PrintError::ProtocolError(
            "RTSPS WWW-Authenticate header is not a Digest challenge".to_owned(),
        ));
    }

    let mut pos = 6usize;
    let mut param_count = 0usize;
    let mut realm: Option<String> = None;
    let mut nonce: Option<String> = None;
    let mut opaque: Option<String> = None;
    let mut qop_auth: Option<bool> = None;
    let mut algorithm_md5: Option<bool> = None;

    while pos < bytes.len() {
        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b',') {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }

        param_count += 1;
        if param_count > RTSP_MAX_DIGEST_PARAMS {
            return Err(PrintError::ProtocolError(format!(
                "RTSPS Digest challenge exceeded maximum parameter count ({RTSP_MAX_DIGEST_PARAMS})"
            )));
        }

        let key_start = pos;
        while pos < bytes.len()
            && (bytes[pos].is_ascii_alphanumeric() || matches!(bytes[pos], b'-' | b'_'))
        {
            pos += 1;
        }
        if pos == key_start {
            return Err(PrintError::ProtocolError(
                "malformed parameter name in RTSPS Digest challenge".to_owned(),
            ));
        }
        let key = &header_value[key_start..pos];

        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
        if bytes.get(pos) != Some(&b'=') {
            return Err(PrintError::ProtocolError(
                "missing '=' in RTSPS Digest challenge parameter".to_owned(),
            ));
        }
        pos += 1;

        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
        if pos >= bytes.len() {
            return Err(PrintError::ProtocolError(
                "missing value in RTSPS Digest challenge parameter".to_owned(),
            ));
        }

        let value = if bytes[pos] == b'"' {
            pos += 1;
            let mut decoded = String::new();
            let mut closed = false;
            while pos < bytes.len() {
                let ch = bytes[pos];
                if ch.is_ascii_control() {
                    return Err(PrintError::ProtocolError(
                        "RTSPS Digest challenge parameter contains control character".to_owned(),
                    ));
                }
                if ch == b'\\' {
                    pos += 1;
                    let Some(&escaped) = bytes.get(pos) else {
                        return Err(PrintError::ProtocolError(
                            "unterminated escape in RTSPS Digest challenge".to_owned(),
                        ));
                    };
                    if !escaped.is_ascii() || escaped.is_ascii_control() {
                        return Err(PrintError::ProtocolError(
                            "RTSPS Digest challenge escape contains non-ASCII or control character"
                                .to_owned(),
                        ));
                    }
                    decoded.push(char::from(escaped));
                    pos += 1;
                } else if ch == b'"' {
                    pos += 1;
                    closed = true;
                    break;
                } else {
                    let rest = &header_value[pos..];
                    let Some(c) = rest.chars().next() else {
                        break;
                    };
                    decoded.push(c);
                    pos += c.len_utf8();
                }
                if decoded.len() > RTSP_MAX_DIGEST_PARAM_BYTES {
                    return Err(PrintError::ProtocolError(format!(
                        "RTSPS Digest challenge parameter exceeds maximum length ({RTSP_MAX_DIGEST_PARAM_BYTES} bytes)"
                    )));
                }
            }
            if !closed {
                return Err(PrintError::ProtocolError(
                    "unterminated quoted string in RTSPS Digest challenge".to_owned(),
                ));
            }
            decoded
        } else {
            let val_start = pos;
            while pos < bytes.len() && !matches!(bytes[pos], b',' | b' ' | b'\t') {
                if bytes[pos].is_ascii_control() || matches!(bytes[pos], b'"' | b'\\') {
                    return Err(PrintError::ProtocolError(
                        "invalid character in RTSPS Digest challenge token".to_owned(),
                    ));
                }
                pos += 1;
            }
            let token = &header_value[val_start..pos];
            if token.is_empty() {
                return Err(PrintError::ProtocolError(
                    "empty token value in RTSPS Digest challenge".to_owned(),
                ));
            }
            if token.len() > RTSP_MAX_DIGEST_PARAM_BYTES {
                return Err(PrintError::ProtocolError(format!(
                    "RTSPS Digest challenge parameter exceeds maximum length ({RTSP_MAX_DIGEST_PARAM_BYTES} bytes)"
                )));
            }
            token.to_owned()
        };

        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
        if pos < bytes.len() {
            if bytes[pos] != b',' {
                return Err(PrintError::ProtocolError(
                    "expected ',' between RTSPS Digest challenge parameters".to_owned(),
                ));
            }
            pos += 1;
        }

        if key.eq_ignore_ascii_case("realm") {
            if realm.is_some() || value.is_empty() {
                return Err(PrintError::ProtocolError(
                    "invalid or duplicate realm in RTSPS Digest challenge".to_owned(),
                ));
            }
            realm = Some(value);
        } else if key.eq_ignore_ascii_case("nonce") {
            if nonce.is_some() || value.is_empty() {
                return Err(PrintError::ProtocolError(
                    "invalid or duplicate nonce in RTSPS Digest challenge".to_owned(),
                ));
            }
            nonce = Some(value);
        } else if key.eq_ignore_ascii_case("opaque") {
            if opaque.is_some() {
                return Err(PrintError::ProtocolError(
                    "duplicate opaque in RTSPS Digest challenge".to_owned(),
                ));
            }
            opaque = Some(value);
        } else if key.eq_ignore_ascii_case("algorithm") {
            if algorithm_md5.is_some() {
                return Err(PrintError::ProtocolError(
                    "duplicate algorithm in RTSPS Digest challenge".to_owned(),
                ));
            }
            if value.eq_ignore_ascii_case("md5") {
                algorithm_md5 = Some(true);
            } else {
                return Err(PrintError::ProtocolError(
                    "unsupported algorithm in RTSPS Digest challenge (only MD5 is supported)"
                        .to_owned(),
                ));
            }
        } else if key.eq_ignore_ascii_case("qop") {
            if qop_auth.is_some() {
                return Err(PrintError::ProtocolError(
                    "duplicate qop in RTSPS Digest challenge".to_owned(),
                ));
            }
            let supports_auth = value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("auth"));
            if !supports_auth {
                return Err(PrintError::ProtocolError(
                    "unsupported qop in RTSPS Digest challenge (only auth is supported)".to_owned(),
                ));
            }
            qop_auth = Some(true);
        }
    }

    let Some(realm) = realm else {
        return Err(PrintError::ProtocolError(
            "RTSPS Digest challenge missing required realm parameter".to_owned(),
        ));
    };
    let Some(nonce) = nonce else {
        return Err(PrintError::ProtocolError(
            "RTSPS Digest challenge missing required nonce parameter".to_owned(),
        ));
    };

    Ok(DigestChallenge {
        realm,
        nonce,
        opaque,
        qop_auth: qop_auth.unwrap_or(false),
        algorithm_md5: algorithm_md5.unwrap_or(false),
        nc: 0,
    })
}

/// Builds an RFC 2617 `Digest ...` Authorization header value with every credential and hash
/// intermediate buffer zeroized on drop.
fn build_digest_auth_header(
    username: &str,
    access_code: &AccessCode,
    method: &str,
    uri: &str,
    challenge: &mut DigestChallenge,
) -> Zeroizing<String> {
    let generated_cnonce = if challenge.qop_auth {
        let next_nc = challenge.nc.saturating_add(1);
        Some(generate_digest_cnonce(&challenge.nonce, next_nc))
    } else {
        None
    };
    build_digest_auth_header_with_cnonce(
        username,
        access_code,
        method,
        uri,
        challenge,
        generated_cnonce.as_deref(),
    )
}

/// Deterministic core of `build_digest_auth_header`, allowing unit tests to supply a fixed `cnonce`.
fn build_digest_auth_header_with_cnonce(
    username: &str,
    access_code: &AccessCode,
    method: &str,
    uri: &str,
    challenge: &mut DigestChallenge,
    cnonce: Option<&str>,
) -> Zeroizing<String> {
    let secret = access_code.expose_secret();
    let mut ha1_input = Zeroizing::new(Vec::with_capacity(
        username.len() + 1 + challenge.realm.len() + 1 + secret.len(),
    ));
    ha1_input.extend_from_slice(username.as_bytes());
    ha1_input.push(b':');
    ha1_input.extend_from_slice(challenge.realm.as_bytes());
    ha1_input.push(b':');
    ha1_input.extend_from_slice(secret.as_bytes());
    let ha1 = md5_hex(&ha1_input);
    drop(ha1_input);

    let mut ha2_input = Vec::with_capacity(method.len() + 1 + uri.len());
    ha2_input.extend_from_slice(method.as_bytes());
    ha2_input.push(b':');
    ha2_input.extend_from_slice(uri.as_bytes());
    let ha2 = md5_hex(&ha2_input);

    let (response, qop_fields) = if challenge.qop_auth {
        challenge.nc = challenge.nc.saturating_add(1);
        let nc_hex = format!("{:08x}", challenge.nc);
        let cnonce_val = cnonce.unwrap_or("0000000000000000");
        let resp_cap = ha1.len()
            + 1
            + challenge.nonce.len()
            + 1
            + nc_hex.len()
            + 1
            + cnonce_val.len()
            + 6
            + ha2.len();
        let mut resp_input = Zeroizing::new(Vec::with_capacity(resp_cap));
        resp_input.extend_from_slice(ha1.as_bytes());
        resp_input.push(b':');
        resp_input.extend_from_slice(challenge.nonce.as_bytes());
        resp_input.push(b':');
        resp_input.extend_from_slice(nc_hex.as_bytes());
        resp_input.push(b':');
        resp_input.extend_from_slice(cnonce_val.as_bytes());
        resp_input.extend_from_slice(b":auth:");
        resp_input.extend_from_slice(ha2.as_bytes());
        (md5_hex(&resp_input), Some((nc_hex, cnonce_val.to_owned())))
    } else {
        let resp_cap = ha1.len() + 1 + challenge.nonce.len() + 1 + ha2.len();
        let mut resp_input = Zeroizing::new(Vec::with_capacity(resp_cap));
        resp_input.extend_from_slice(ha1.as_bytes());
        resp_input.push(b':');
        resp_input.extend_from_slice(challenge.nonce.as_bytes());
        resp_input.push(b':');
        resp_input.extend_from_slice(ha2.as_bytes());
        (md5_hex(&resp_input), None)
    };

    // Reserve enough capacity up front so the final Authorization header never reallocates after
    // writing `response`.
    let est_cap = 128
        + username.len() * 2
        + challenge.realm.len() * 2
        + challenge.nonce.len() * 2
        + uri.len() * 2
        + response.len()
        + challenge.opaque.as_ref().map_or(0, |o| o.len() * 2 + 12)
        + qop_fields.as_ref().map_or(0, |(_, c)| c.len() * 2 + 32);
    let mut header = Zeroizing::new(String::with_capacity(est_cap));
    header.push_str("Digest ");
    push_quoted_digest_param(&mut header, "username", username);
    header.push_str(", ");
    push_quoted_digest_param(&mut header, "realm", &challenge.realm);
    header.push_str(", ");
    push_quoted_digest_param(&mut header, "nonce", &challenge.nonce);
    header.push_str(", ");
    push_quoted_digest_param(&mut header, "uri", uri);
    header.push_str(", ");
    push_quoted_digest_param(&mut header, "response", &response);
    if challenge.algorithm_md5 {
        header.push_str(", algorithm=MD5");
    }
    if let Some((nc_hex, cnonce_val)) = qop_fields {
        header.push_str(", qop=auth, nc=");
        header.push_str(&nc_hex);
        header.push_str(", ");
        push_quoted_digest_param(&mut header, "cnonce", &cnonce_val);
    }
    if let Some(ref opaque) = challenge.opaque {
        header.push_str(", ");
        push_quoted_digest_param(&mut header, "opaque", opaque);
    }
    header
}

/// Appends `key="escaped_value"` to `out`, escaping `\` and `"` per RFC 2617 quoted-string rules.
fn push_quoted_digest_param(out: &mut String, key: &str, value: &str) {
    out.push_str(key);
    out.push_str("=\"");
    for ch in value.chars() {
        if matches!(ch, '\\' | '"') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
}

/// Derives a 16-character lowercase hex `cnonce` for `qop=auth` Digest requests without adding an
/// RNG crate dependency.
fn generate_digest_cnonce(nonce: &str, nc: u32) -> String {
    let mut hasher = Sha256::new();
    hasher.update(nonce.as_bytes());
    hasher.update(nc.to_be_bytes());
    hasher.update(current_timestamp_ms().to_be_bytes());
    hasher.update(std::process::id().to_be_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for byte in &digest[..8] {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        hex.push(char::from(HEX[usize::from(byte >> 4)]));
        hex.push(char::from(HEX[usize::from(byte & 0x0F)]));
    }
    hex
}

/// Pure-Rust RFC 1321 MD5 returning 32 lowercase hex characters in a zeroizing string.
///
/// Used exclusively for RFC 2617 HTTP Digest auth against local LAN RTSPS (LIVE555) cameras;
/// the raw digest buffer is zeroized before return.
fn md5_hex(input: &[u8]) -> Zeroizing<String> {
    use md5::{Digest, Md5};
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let digest: Zeroizing<[u8; 16]> = Zeroizing::new(Md5::digest(input).into());
    let mut out = Zeroizing::new(String::with_capacity(32));
    for byte in digest.iter().copied() {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0F)]));
    }
    out
}

/// Encodes `input` as padded standard base64 into a zeroizing string, since it carries credentials.
fn base64_encode(input: &[u8]) -> Zeroizing<String> {
    /// Standard RFC 4648 base64 alphabet.
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let cap = input.len().div_ceil(3).saturating_mul(4);
    let mut out = Zeroizing::new(String::with_capacity(cap));
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(char::from(TABLE[((triple >> 18) & 0x3F) as usize]));
        out.push(char::from(TABLE[((triple >> 12) & 0x3F) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((triple >> 6) & 0x3F) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(triple & 0x3F) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_hex_matches_rfc_1321_test_vectors() {
        let vectors = [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ];
        for (input, expected) in vectors {
            assert_eq!(md5_hex(input.as_bytes()).as_str(), expected);
        }

        // RFC 2617 Section 3.5 example vector.
        let ha1 = md5_hex(b"Mufasa:testrealm@host.com:Circle Of Life");
        let ha2 = md5_hex(b"GET:/dir/index.html");
        let resp_input = format!(
            "{}:{}:00000001:0a4f113b:auth:{}",
            ha1.as_str(),
            "dcd98b7102dd2f0e8b11d0f600bfb0c093",
            ha2.as_str()
        );
        assert_eq!(
            md5_hex(resp_input.as_bytes()).as_str(),
            "6629fae49393a05397450978507c4ef1"
        );
    }

    #[test]
    fn parse_digest_challenge_handles_live555_and_optional_params() -> Result<(), PrintError> {
        let live555 = parse_digest_challenge(
            r#"Digest realm="LIVE555 Streaming Media", nonce="0123456789abcdef""#,
        )?;
        assert_eq!(live555.realm, "LIVE555 Streaming Media");
        assert_eq!(live555.nonce, "0123456789abcdef");
        assert_eq!(live555.opaque, None);
        assert!(!live555.qop_auth);
        assert!(!live555.algorithm_md5);
        assert_eq!(live555.nc, 0);

        let full = parse_digest_challenge(
            r#"digest REALM="Bambu \"H2C\"", nonce="n1", algorithm=MD5, qop="auth-int, auth", opaque="op1", stale=true"#,
        )?;
        assert_eq!(full.realm, r#"Bambu "H2C""#);
        assert_eq!(full.nonce, "n1");
        assert_eq!(full.opaque.as_deref(), Some("op1"));
        assert!(full.qop_auth);
        assert!(full.algorithm_md5);
        Ok(())
    }

    #[test]
    fn parse_digest_challenge_fails_closed_on_malformed_or_oversized_inputs() {
        let oversized_header = format!(
            r#"Digest realm="LIVE555", nonce="{}""#,
            "a".repeat(RTSP_MAX_DIGEST_CHALLENGE_BYTES)
        );
        let oversized_param = format!(
            r#"Digest realm="LIVE555", nonce="{}""#,
            "a".repeat(RTSP_MAX_DIGEST_PARAM_BYTES + 1)
        );
        let too_many_params = (0..=RTSP_MAX_DIGEST_PARAMS)
            .map(|i| format!(r#"p{i}="v""#))
            .collect::<Vec<_>>()
            .join(", ");
        let too_many_header = format!("Digest {too_many_params}");

        let bad_cases: &[&str] = &[
            "",
            "Basic realm=\"bambu\"",
            "Digest",
            r#"Digest realm="LIVE555""#,
            r#"Digest nonce="abc""#,
            r#"Digest realm="", nonce="abc""#,
            r#"Digest realm="LIVE555", nonce="""#,
            r#"Digest realm="LIVE555", nonce="abc", algorithm=SHA-256"#,
            r#"Digest realm="LIVE555", nonce="abc", algorithm=MD5-sess"#,
            r#"Digest realm="LIVE555", nonce="abc", qop="auth-int""#,
            "Digest realm=\"LIVE555\r\nX-Injected: 1\", nonce=\"abc\"",
            "Digest realm=\"LIVE555\", nonce=\"abc\n\"",
            "Digest realm=\"a\\\u{00e9}\", nonce=\"abc\"",
            r#"Digest realm="LIVE555, nonce="abc""#,
            r#"Digest realm="LIVE555", realm="dup", nonce="abc""#,
            r#"Digest realm="LIVE555", nonce="a", nonce="b""#,
            r#"Digest realm="LIVE555", nonce="abc", malformed"#,
            r#"Digest realm="LIVE555" nonce="abc""#,
            &oversized_header,
            &oversized_param,
            &too_many_header,
        ];

        for case in bad_cases {
            assert!(
                matches!(
                    parse_digest_challenge(case),
                    Err(PrintError::ProtocolError(_))
                ),
                "expected ProtocolError for challenge: {case:?}"
            );
        }
    }

    #[test]
    fn build_digest_auth_header_computes_exact_classic_and_qop_auth_responses()
    -> Result<(), PrintError> {
        let code = AccessCode::parse("12345678")?;
        let uri = "rtsps://192.168.1.143:322/streaming/live/1";

        let mut classic = parse_digest_challenge(
            r#"Digest realm="LIVE555 Streaming Media", nonce="1a2b3c4d5e6f7081""#,
        )?;
        let classic_hdr = build_digest_auth_header_with_cnonce(
            "bblp",
            &code,
            "DESCRIBE",
            uri,
            &mut classic,
            None,
        );
        let ha1 = md5_hex(b"bblp:LIVE555 Streaming Media:12345678");
        let ha2 = md5_hex(format!("DESCRIBE:{uri}").as_bytes());
        let expected_classic =
            md5_hex(format!("{}:1a2b3c4d5e6f7081:{}", ha1.as_str(), ha2.as_str()).as_bytes());
        assert_eq!(
            classic_hdr.as_str(),
            format!(
                r#"Digest username="bblp", realm="LIVE555 Streaming Media", nonce="1a2b3c4d5e6f7081", uri="{uri}", response="{}""#,
                expected_classic.as_str()
            )
        );
        assert!(!classic_hdr.contains("12345678"));

        let mut qop = parse_digest_challenge(
            r#"Digest realm="LIVE555 Streaming Media", nonce="n2", qop="auth", opaque="op9", algorithm=MD5"#,
        )?;
        let qop_hdr = build_digest_auth_header_with_cnonce(
            "bblp",
            &code,
            "PLAY",
            uri,
            &mut qop,
            Some("0a4f113b"),
        );
        let ha2_play = md5_hex(format!("PLAY:{uri}").as_bytes());
        let expected_qop = md5_hex(
            format!(
                "{}:n2:00000001:0a4f113b:auth:{}",
                ha1.as_str(),
                ha2_play.as_str()
            )
            .as_bytes(),
        );
        assert_eq!(
            qop_hdr.as_str(),
            format!(
                r#"Digest username="bblp", realm="LIVE555 Streaming Media", nonce="n2", uri="{uri}", response="{}", algorithm=MD5, qop=auth, nc=00000001, cnonce="0a4f113b", opaque="op9""#,
                expected_qop.as_str()
            )
        );
        assert_eq!(qop.nc, 1);
        Ok(())
    }

    #[test]
    fn find_digest_challenge_selects_digest_among_multiple_www_authenticate_headers() {
        let resp = RtspResponse {
            status_code: 401,
            reason: "Unauthorized".to_owned(),
            headers: vec![
                (
                    "WWW-Authenticate".to_owned(),
                    r#"Basic realm="bambu""#.to_owned(),
                ),
                (
                    "Www-Authenticate".to_owned(),
                    r#"Digest realm="LIVE555 Streaming Media", nonce="abc""#.to_owned(),
                ),
            ],
            body: Vec::new(),
        };
        assert_eq!(
            find_digest_challenge(&resp),
            Some(r#"Digest realm="LIVE555 Streaming Media", nonce="abc""#)
        );

        let basic_only = RtspResponse {
            status_code: 401,
            reason: "Unauthorized".to_owned(),
            headers: vec![(
                "WWW-Authenticate".to_owned(),
                r#"Basic realm="bambu""#.to_owned(),
            )],
            body: Vec::new(),
        };
        assert_eq!(find_digest_challenge(&basic_only), None);
    }
}
