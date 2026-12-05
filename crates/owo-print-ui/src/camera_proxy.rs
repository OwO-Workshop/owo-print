// SPDX-License-Identifier: Apache-2.0

//! Bounded JPEG validation and a latest-frame cache between the browser and the printer.
//!
//! The browser only ever sees validated JPEG bytes from this process; printer addresses
//! are scrubbed from every error string before it leaves.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use owo_print_core::{CameraFrame, CameraFrameFormat};

/// Largest frame served to the WebView.
pub const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;

/// A cached frame younger than this is reused instead of asking the printer again.
pub const FRAME_MAX_AGE: Duration = Duration::from_secs(1);

/// Accepts `FF D8 … FF D9` within [`MAX_FRAME_BYTES`].
pub fn validate_jpeg(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(format!(
            "camera frame of {} bytes exceeds the {MAX_FRAME_BYTES} byte cap",
            bytes.len()
        ));
    }
    if bytes.len() < 4 || !bytes.starts_with(&[0xFF, 0xD8]) || !bytes.ends_with(&[0xFF, 0xD9]) {
        return Err("camera frame is not a complete JPEG".to_owned());
    }
    Ok(())
}

/// Replaces every dotted-quad IPv4 literal with `<printer>`.
#[must_use]
pub fn scrub_ipv4(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(|c: char| c.is_ascii_digit()) {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        let end = tail
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(tail.len());
        let run = tail[..end].trim_end_matches('.');
        let octets: Vec<&str> = run.split('.').collect();
        let is_ip = octets.len() == 4
            && octets
                .iter()
                .all(|o| !o.is_empty() && o.len() <= 3 && o.parse::<u8>().is_ok());
        out.push_str(if is_ip { "<printer>" } else { run });
        rest = &tail[run.len()..];
    }
    out.push_str(rest);
    out
}

/// A validated frame and when it was fetched.
#[derive(Debug, Clone)]
pub struct CachedFrame {
    /// Printer the frame came from (`None` = default printer).
    pub printer: Option<String>,
    /// Validated JPEG frame.
    pub frame: CameraFrame,
    /// When it was fetched.
    pub fetched_at: Instant,
}

/// Holds the latest frame. Fetches are serialized, so the printer sees at most one camera
/// request per [`FRAME_MAX_AGE`] however many tabs poll.
// shortcut: each refresh opens a fresh camera stream; swap for a long-lived camera worker
// once the live Bambu backend (#23) lands.
#[derive(Debug, Default)]
pub struct FrameCache {
    slot: Mutex<Option<CachedFrame>>,
}

impl FrameCache {
    /// The cached frame for `printer` if fresh, else one from `fetch`, validated.
    ///
    /// Errors (scrubbed of IPv4 literals) when `fetch` fails, the frame is not JPEG, or it
    /// fails [`validate_jpeg`]; the stale entry is dropped so status reports offline.
    pub fn get(
        &self,
        printer: Option<&str>,
        fetch: impl FnOnce() -> Result<CameraFrame, String>,
    ) -> Result<CachedFrame, String> {
        let mut slot = self
            .slot
            .lock()
            .map_err(|_| "camera cache lock poisoned".to_owned())?;
        if let Some(cached) = slot.as_ref()
            && cached.printer.as_deref() == printer
            && cached.fetched_at.elapsed() < FRAME_MAX_AGE
        {
            return Ok(cached.clone());
        }
        *slot = None;
        let frame = fetch().map_err(|e| scrub_ipv4(&e))?;
        if frame.format != CameraFrameFormat::Jpeg {
            return Err("camera frame is not JPEG (H.264 needs ffmpeg on PATH for decode, #46)".to_owned());
        }
        validate_jpeg(&frame.bytes)?;
        let cached = CachedFrame {
            printer: printer.map(str::to_owned),
            frame,
            fetched_at: Instant::now(),
        };
        *slot = Some(cached.clone());
        Ok(cached)
    }
}
