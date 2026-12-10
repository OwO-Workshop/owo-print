// SPDX-License-Identifier: Apache-2.0

//! RTSPS `DESCRIBE` SDP video track parsing, authority-pinned control URI resolution, and base64
//! `sprop-parameter-sets` / `sprop-vps`/`sprop-sps`/`sprop-pps` decoding.

use owo_print_core::PrintError;

/// Video codec announced in the RTSPS `DESCRIBE` SDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RtspsVideoCodec {
    /// H.264 / AVC, depacketized per RFC 6184; the default when the SDP names no codec.
    H264,
    /// H.265 / HEVC, depacketized per RFC 7798.
    Hevc,
}

/// Parsed video track metadata extracted from an RTSPS `DESCRIBE` SDP document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtspsSdpInfo {
    /// Absolute `rtsps://` track URI for `SETUP`, pinned to the base URL's authority.
    pub control_uri: String,
    /// Video codec from the track's `a=rtpmap`.
    pub codec: RtspsVideoCodec,
    /// Decoded parameter-set NAL units (VPS/SPS/PPS) from `a=fmtp`, in SDP order.
    pub sprop_nalus: Vec<Vec<u8>>,
}

/// `NonLanAddressRejected` when `a=control` points away from `base_url`'s authority.
pub fn parse_sdp_video_track(sdp: &str, base_url: &str) -> Result<RtspsSdpInfo, PrintError> {
    let mut in_video_section = false;
    let mut saw_video_section = false;
    let mut codec = RtspsVideoCodec::H264;
    let mut track_control: Option<String> = None;
    let mut sprop_nalus = Vec::new();

    for raw_line in sdp.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(media) = line.strip_prefix("m=") {
            in_video_section = media.starts_with("video ");
            if in_video_section {
                saw_video_section = true;
            }
            continue;
        }
        if !in_video_section {
            continue;
        }
        if let Some(rtpmap) = line.strip_prefix("a=rtpmap:") {
            let upper = rtpmap.to_ascii_uppercase();
            if upper.contains("H265/") || upper.contains("HEVC/") {
                codec = RtspsVideoCodec::Hevc;
            } else if upper.contains("H264/") {
                codec = RtspsVideoCodec::H264;
            }
        } else if let Some(control) = line.strip_prefix("a=control:") {
            let trimmed = control.trim();
            if !trimmed.is_empty() && trimmed != "*" {
                track_control = Some(trimmed.to_owned());
            }
        } else if let Some(fmtp) = line.strip_prefix("a=fmtp:") {
            let params_str = fmtp
                .trim()
                .split_once(' ')
                .map_or(fmtp.trim(), |(_, rest)| rest.trim());
            for param in params_str.split(';') {
                let item = param.trim();
                let sprop_list = item
                    .strip_prefix("sprop-parameter-sets=")
                    .or_else(|| item.strip_prefix("sprop-vps="))
                    .or_else(|| item.strip_prefix("sprop-sps="))
                    .or_else(|| item.strip_prefix("sprop-pps="));
                if let Some(sprop) = sprop_list {
                    for b64_nal in sprop.split(',') {
                        let trimmed = b64_nal.trim();
                        if !trimmed.is_empty() {
                            let decoded = base64_decode(trimmed)?;
                            if !decoded.is_empty() {
                                sprop_nalus.push(decoded);
                            }
                        }
                    }
                }
            }
        }
    }

    if !saw_video_section {
        return Err(PrintError::ProtocolError(
            "RTSPS SDP response did not advertise a video media section".to_owned(),
        ));
    }

    let control_uri = resolve_sdp_control_uri(track_control.as_deref(), base_url)?;

    Ok(RtspsSdpInfo {
        control_uri,
        codec,
        sprop_nalus,
    })
}

/// Resolves the SDP `a=control` value against `base_url` into an absolute `rtsps://` URI.
///
/// `None` returns `base_url`. Absolute `rtsp`/`rtsps` values must name the base authority, or
/// its bare host when the base uses `:322`, and are rewritten onto the base authority. Relative
/// values are joined to the base. Fails with `ProtocolError` on whitespace or control bytes, and
/// `NonLanAddressRejected` on any other scheme, `@` userinfo or a foreign authority.
fn resolve_sdp_control_uri(
    track_control: Option<&str>,
    base_url: &str,
) -> Result<String, PrintError> {
    let Some(ctrl) = track_control else {
        return Ok(base_url.to_owned());
    };

    if ctrl
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(PrintError::ProtocolError(
            "RTSPS SDP a=control contains invalid whitespace or control characters".to_owned(),
        ));
    }

    let (base_authority, base_host_only) = parse_base_rtsp_authority(base_url)?;

    if let Some((scheme, rest)) = ctrl.split_once("://") {
        if !(scheme.eq_ignore_ascii_case("rtsps") || scheme.eq_ignore_ascii_case("rtsp")) {
            return Err(PrintError::NonLanAddressRejected(format!(
                "RTSPS SDP a=control used disallowed scheme '{scheme}'"
            )));
        }

        let (ctrl_authority, ctrl_path) = match rest.find(['/', '?']) {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };

        // Block userinfo/authority spoofing (`@`) and verify authority matches pinned printer IP[:port].
        let authority_matches = !ctrl_authority.contains('@')
            && (ctrl_authority == base_authority
                || (base_authority.ends_with(":322") && ctrl_authority == base_host_only));
        if !authority_matches {
            return Err(PrintError::NonLanAddressRejected(
                "RTSPS SDP a=control redirected outside the pinned printer authority".to_owned(),
            ));
        }

        // Preserve pinned rtsps://<authority> while keeping the printer's relative track path.
        return Ok(format!("rtsps://{base_authority}{ctrl_path}"));
    }

    // Reject ambiguous `scheme:...` values (e.g. `javascript:` or `file:`) before a `/`.
    if let Some(colon_idx) = ctrl.find(':') {
        let slash_idx = ctrl.find('/').unwrap_or(ctrl.len());
        if colon_idx < slash_idx {
            return Err(PrintError::NonLanAddressRejected(
                "RTSPS SDP a=control contains an unexpected URI scheme".to_owned(),
            ));
        }
    }

    if ctrl.starts_with('/') {
        Ok(format!("rtsps://{base_authority}{ctrl}"))
    } else {
        let trimmed_base = base_url.trim_end_matches('/');
        Ok(format!("{trimmed_base}/{ctrl}"))
    }
}

/// Splits an `rtsps://host[:port]/...` URL into its `host[:port]` authority and bare host.
///
/// Fails with `ProtocolError` when the scheme is not `rtsps://` or the authority is empty.
fn parse_base_rtsp_authority(base_url: &str) -> Result<(&str, &str), PrintError> {
    let rest = base_url.strip_prefix("rtsps://").ok_or_else(|| {
        PrintError::ProtocolError("RTSPS base_url must start with 'rtsps://'".to_owned())
    })?;
    let authority = rest.split('/').next().unwrap_or(rest);
    if authority.is_empty() {
        return Err(PrintError::ProtocolError(
            "RTSPS base_url missing host authority".to_owned(),
        ));
    }
    let host_only = authority
        .rsplit_once(':')
        .map_or(authority, |(host, _)| host);
    Ok((authority, host_only))
}

/// Decodes padded standard base64 from an SDP parameter.
///
/// Fails with `ProtocolError` on an empty input, a length not a multiple of 4, padding before the
/// last group, or a character outside the alphabet.
fn base64_decode(input: &str) -> Result<Vec<u8>, PrintError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(PrintError::ProtocolError(
            "invalid base64 length in SDP parameter".to_owned(),
        ));
    }

    let chunks = bytes.as_chunks::<4>().0;
    let last_idx = chunks.len() - 1;
    let mut out = Vec::with_capacity(chunks.len() * 3);

    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx == last_idx;
        let v0 = decode_b64_byte(chunk[0])?;
        let v1 = decode_b64_byte(chunk[1])?;
        out.push((v0 << 2) | (v1 >> 4));

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err(PrintError::ProtocolError(
                    "invalid base64 padding in SDP parameter".to_owned(),
                ));
            }
            continue;
        }

        let v2 = decode_b64_byte(chunk[2])?;
        out.push((v1 << 4) | (v2 >> 2));

        if chunk[3] == b'=' {
            if !is_last {
                return Err(PrintError::ProtocolError(
                    "invalid base64 padding in SDP parameter".to_owned(),
                ));
            }
            continue;
        }

        let v3 = decode_b64_byte(chunk[3])?;
        out.push((v2 << 6) | v3);
    }
    Ok(out)
}

/// Maps one base64 alphabet character to its 6-bit value.
///
/// Fails with `ProtocolError` on any other byte, including `=`.
fn decode_b64_byte(byte: u8) -> Result<u8, PrintError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(PrintError::ProtocolError(
            "invalid base64 character in SDP parameter".to_owned(),
        )),
    }
}
