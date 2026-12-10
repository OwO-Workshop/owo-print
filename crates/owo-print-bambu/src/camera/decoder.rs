// SPDX-License-Identifier: Apache-2.0

//! Apple Silicon `VideoToolbox` piped hardware decoder (`ffmpeg`) and MJPEG stream frame extractor.

use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use owo_print_core::{CameraFrame, CameraFrameFormat, PrintError};
use tokio::sync::mpsc;

use super::legacy_6000::JPEG_SOI;
use super::sdp::RtspsVideoCodec;
use super::{RtspsDecoderMode, current_timestamp_ms};

/// Bounded capacity for piping Annex-B access units to the hardware decoder thread.
const DECODER_PIPE_QUEUE_CAPACITY: usize = 4;

/// Read chunk size (16 KiB) when draining decoded MJPEG frames from `ffmpeg` stdout.
const DECODER_STDOUT_CHUNK_BYTES: usize = 16 * 1024;

/// Default `ffmpeg` binary name looked up in `PATH` under `RtspsDecoderMode::AutoVideoToolbox`.
const DEFAULT_FFMPEG_BIN: &str = "ffmpeg";

/// JPEG marker prefix byte (`0xFF`) that starts every marker in a JPEG stream.
const JPEG_MARKER_PREFIX: u8 = 0xFF;
/// Second byte of the Start-of-Image marker (`FF D8`).
const JPEG_MARKER_SOI_LO: u8 = 0xD8;
/// Second byte of the End-of-Image marker (`FF D9`).
const JPEG_MARKER_EOI_LO: u8 = 0xD9;
/// Second byte of the Start-of-Scan marker (`FF DA`), after which entropy-coded data begins.
const JPEG_MARKER_SOS_LO: u8 = 0xDA;
/// Second byte of the first restart marker (`FF D0`), which carries no length field.
const JPEG_MARKER_RST0_LO: u8 = 0xD0;
/// Second byte of the last restart marker (`FF D7`), which carries no length field.
const JPEG_MARKER_RST7_LO: u8 = 0xD7;
/// Second byte of the standalone TEM marker (`FF 01`), which carries no length field.
const JPEG_MARKER_TEM_LO: u8 = 0x01;

/// Builds the explicit argv array for piping raw Annex-B frames into `ffmpeg -hwaccel videotoolbox`
/// on Apple Silicon (`aarch64-apple-darwin`) with ZERO URLs or credentials observable in `ps aux`.
#[must_use]
pub fn build_ffmpeg_videotoolbox_args(codec: RtspsVideoCodec) -> Vec<&'static str> {
    let input_format = match codec {
        RtspsVideoCodec::H264 => "h264",
        RtspsVideoCodec::Hevc => "hevc",
    };
    vec![
        "-hide_banner",
        "-loglevel",
        "error",
        "-hwaccel",
        "videotoolbox",
        "-f",
        input_format,
        "-i",
        "pipe:0",
        "-f",
        "image2pipe",
        "-vcodec",
        "mjpeg",
        "-pix_fmt",
        "yuvj420p",
        "-strict",
        "-1",
        "-q:v",
        "5",
        "pipe:1",
    ]
}

/// Position of `JpegStreamExtractor` inside the JPEG byte stream.
///
/// `is_sos` marks a Start-of-Scan segment, after which entropy-coded data follows instead of
/// another header marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JpegScanState {
    /// Discarding bytes until `FF D8`; `prev_ff` is whether the last byte was `0xFF`.
    SeekingSoi { prev_ff: bool },
    /// In the header section, expecting the `0xFF` that starts the next marker.
    HeadersExpectPrefix,
    /// Just read a header `0xFF`; the next byte names the marker.
    HeadersMarkerType,
    /// Expecting the high byte of a segment length.
    SegmentLenHi { is_sos: bool },
    /// Expecting the low byte of a segment length whose high byte is `hi`.
    SegmentLenLo { hi: u8, is_sos: bool },
    /// Copying a segment body with `remaining` bytes left.
    SegmentBody { remaining: usize, is_sos: bool },
    /// Copying entropy-coded data, watching for an unstuffed marker after `0xFF`.
    EntropyScan { prev_ff: bool },
}

/// Segment-aware bounded MJPEG stream framer that skips length-prefixed JPEG headers (`APPn`,
/// `DQT`, `DHT`, `COM`, `SOF`, `SOS`) before scanning entropy-coded data for unstuffed `0xFF 0xD9`.
#[derive(Debug)]
pub struct JpegStreamExtractor {
    /// Upper bound on one buffered frame.
    max_frame_bytes: usize,
    /// Where the scanner is in the current frame.
    state: JpegScanState,
    /// Bytes of the frame being assembled, starting at its SOI.
    buffer: Vec<u8>,
}

impl JpegStreamExtractor {
    /// Creates a new bounded JPEG stream extractor capped at `max_frame_bytes` per frame.
    #[must_use]
    pub fn new(max_frame_bytes: usize) -> Self {
        Self {
            max_frame_bytes,
            state: JpegScanState::SeekingSoi { prev_ff: false },
            buffer: Vec::new(),
        }
    }

    /// Feeds raw bytes from an MJPEG pipe and returns all completed JPEG frames.
    ///
    /// Bytes before an SOI are discarded, and a partial frame carries over to the next call.
    /// Fails with `ProtocolError` and resets on a segment length below 2 or a frame over
    /// `max_frame_bytes`; frames completed earlier in the same chunk are lost with the error.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<Vec<Vec<u8>>, PrintError> {
        let mut frames = Vec::new();
        for &byte in chunk {
            if let Some(frame) = self.push_byte(byte)? {
                frames.push(frame);
            }
        }
        Ok(frames)
    }

    /// Advances the scanner by one byte, returning the frame it completes, if any.
    ///
    /// Fails with `append_bounded_byte`'s error, or `ProtocolError` on a segment length below 2.
    fn push_byte(&mut self, byte: u8) -> Result<Option<Vec<u8>>, PrintError> {
        match self.state {
            JpegScanState::SeekingSoi { prev_ff } => {
                if prev_ff && byte == JPEG_MARKER_SOI_LO {
                    self.buffer.clear();
                    self.buffer.extend_from_slice(&JPEG_SOI);
                    self.state = JpegScanState::HeadersExpectPrefix;
                } else {
                    self.state = JpegScanState::SeekingSoi {
                        prev_ff: byte == JPEG_MARKER_PREFIX,
                    };
                }
                Ok(None)
            }
            JpegScanState::HeadersExpectPrefix => {
                self.append_bounded_byte(byte)?;
                if byte == JPEG_MARKER_PREFIX {
                    self.state = JpegScanState::HeadersMarkerType;
                } else {
                    self.reset();
                }
                Ok(None)
            }
            JpegScanState::HeadersMarkerType => {
                self.append_bounded_byte(byte)?;
                match byte {
                    JPEG_MARKER_PREFIX => {}
                    JPEG_MARKER_SOI_LO => {
                        self.buffer.clear();
                        self.buffer.extend_from_slice(&JPEG_SOI);
                        self.state = JpegScanState::HeadersExpectPrefix;
                    }
                    JPEG_MARKER_EOI_LO => {
                        let frame = std::mem::take(&mut self.buffer);
                        self.state = JpegScanState::SeekingSoi { prev_ff: false };
                        return Ok(Some(frame));
                    }
                    0x00 | JPEG_MARKER_TEM_LO | JPEG_MARKER_RST0_LO..=JPEG_MARKER_RST7_LO => {
                        self.state = JpegScanState::HeadersExpectPrefix;
                    }
                    JPEG_MARKER_SOS_LO => {
                        self.state = JpegScanState::SegmentLenHi { is_sos: true };
                    }
                    _ => {
                        self.state = JpegScanState::SegmentLenHi { is_sos: false };
                    }
                }
                Ok(None)
            }
            JpegScanState::SegmentLenHi { is_sos } => {
                self.append_bounded_byte(byte)?;
                self.state = JpegScanState::SegmentLenLo { hi: byte, is_sos };
                Ok(None)
            }
            JpegScanState::SegmentLenLo { hi, is_sos } => {
                self.append_bounded_byte(byte)?;
                let seg_len = usize::from(u16::from_be_bytes([hi, byte]));
                if seg_len < 2 {
                    self.reset();
                    return Err(PrintError::ProtocolError(format!(
                        "invalid JPEG segment length {seg_len} (< 2)"
                    )));
                }
                let remaining = seg_len - 2;
                if remaining == 0 {
                    self.state = if is_sos {
                        JpegScanState::EntropyScan { prev_ff: false }
                    } else {
                        JpegScanState::HeadersExpectPrefix
                    };
                } else {
                    self.state = JpegScanState::SegmentBody { remaining, is_sos };
                }
                Ok(None)
            }
            JpegScanState::SegmentBody { remaining, is_sos } => {
                self.append_bounded_byte(byte)?;
                let next_rem = remaining - 1;
                if next_rem == 0 {
                    self.state = if is_sos {
                        JpegScanState::EntropyScan { prev_ff: false }
                    } else {
                        JpegScanState::HeadersExpectPrefix
                    };
                } else {
                    self.state = JpegScanState::SegmentBody {
                        remaining: next_rem,
                        is_sos,
                    };
                }
                Ok(None)
            }
            JpegScanState::EntropyScan { prev_ff } => {
                self.append_bounded_byte(byte)?;
                if prev_ff {
                    match byte {
                        0x00 | JPEG_MARKER_RST0_LO..=JPEG_MARKER_RST7_LO => {
                            self.state = JpegScanState::EntropyScan { prev_ff: false };
                        }
                        JPEG_MARKER_PREFIX => {
                            self.state = JpegScanState::EntropyScan { prev_ff: true };
                        }
                        JPEG_MARKER_EOI_LO => {
                            let frame = std::mem::take(&mut self.buffer);
                            self.state = JpegScanState::SeekingSoi { prev_ff: false };
                            return Ok(Some(frame));
                        }
                        JPEG_MARKER_SOS_LO => {
                            self.state = JpegScanState::SegmentLenHi { is_sos: true };
                        }
                        _ => {
                            self.state = JpegScanState::SegmentLenHi { is_sos: false };
                        }
                    }
                } else {
                    self.state = JpegScanState::EntropyScan {
                        prev_ff: byte == JPEG_MARKER_PREFIX,
                    };
                }
                Ok(None)
            }
        }
    }

    /// Appends `byte` to the frame buffer.
    ///
    /// Fails with `ProtocolError` and resets when the buffer already holds `max_frame_bytes`.
    fn append_bounded_byte(&mut self, byte: u8) -> Result<(), PrintError> {
        if self.buffer.len() >= self.max_frame_bytes {
            self.reset();
            return Err(PrintError::ProtocolError(format!(
                "decoded VideoToolbox JPEG frame exceeded max_frame_bytes ({})",
                self.max_frame_bytes
            )));
        }
        self.buffer.push(byte);
        Ok(())
    }

    /// Drops the partial frame and goes back to seeking an SOI.
    fn reset(&mut self) {
        self.buffer.clear();
        self.state = JpegScanState::SeekingSoi { prev_ff: false };
    }
}

/// Owns the decoder subprocess and kills and reaps it on drop.
struct ChildKillGuard {
    /// Decoder subprocess with its stdin and stdout already taken.
    child: Child,
}

/// Kills then reaps the child; both errors are ignored because the child may already be gone.
impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Running decoder subprocess fed through a bounded queue; dropping it kills the subprocess.
pub(super) struct PipedVideoToolboxDecoder {
    /// Queue drained by the stdin writer thread into the decoder's stdin.
    stdin_tx: mpsc::Sender<Vec<u8>>,
    /// Kills the decoder when this struct drops.
    _child_guard: ChildKillGuard,
}

impl PipedVideoToolboxDecoder {
    /// Queues one Annex-B access unit for the decoder, waiting while the queue is full.
    ///
    /// Fails with `ProtocolError` once the stdin writer thread has exited.
    pub(super) async fn feed(&self, annex_b_frame: Vec<u8>) -> Result<(), PrintError> {
        self.stdin_tx
            .send(annex_b_frame)
            .await
            .map_err(|_| PrintError::ProtocolError("VideoToolbox decoder stdin closed".to_owned()))
    }
}

/// Spawns the decoder for `mode` with two threads: one writes queued access units to its stdin,
/// one splits its stdout into JPEG frames and sends them on `frame_tx`.
///
/// Returns `None` for `RawAnnexB`. The stdout thread sends at most one error, then exits. Fails
/// with `DecoderMissing` when the decoder binary is not found, and with `ProtocolError` when the
/// spawn fails for any other reason, a pipe is missing, or a thread cannot start.
pub(super) fn spawn_videotoolbox_decoder(
    mode: &RtspsDecoderMode,
    codec: RtspsVideoCodec,
    max_frame_bytes: usize,
    frame_tx: mpsc::Sender<Result<CameraFrame, PrintError>>,
) -> Result<Option<PipedVideoToolboxDecoder>, PrintError> {
    let binary_path: &Path = match mode {
        RtspsDecoderMode::RawAnnexB => return Ok(None),
        RtspsDecoderMode::AutoVideoToolbox => Path::new(DEFAULT_FFMPEG_BIN),
        RtspsDecoderMode::CustomBinary(path) => path.as_path(),
    };

    let args = build_ffmpeg_videotoolbox_args(codec);
    let spawn_res = Command::new(binary_path)
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();

    let mut child = match spawn_res {
        Ok(child) => child,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(PrintError::DecoderMissing(format!(
                "'{}' not found; install it with `brew install ffmpeg` (or put it on \
                 owo-printd's PATH) to get JPEG frames from H2C/H2D/X1 RTSPS cameras",
                binary_path.display()
            )));
        }
        Err(err) => {
            return Err(PrintError::ProtocolError(format!(
                "failed to spawn VideoToolbox ffmpeg decoder: {err}"
            )));
        }
    };

    let Some(mut child_stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(PrintError::ProtocolError(
            "failed to attach stdin pipe to VideoToolbox decoder".to_owned(),
        ));
    };
    let Some(mut child_stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(PrintError::ProtocolError(
            "failed to attach stdout pipe to VideoToolbox decoder".to_owned(),
        ));
    };

    // Guard owns `Child` directly (no Arc clones in worker threads) so dropping the decoder
    // kills and reaps the subprocess immediately even if stdout is blocked.
    let child_guard = ChildKillGuard { child };
    let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(DECODER_PIPE_QUEUE_CAPACITY);

    std::thread::Builder::new()
        .name("owo-rtsps-vt-in".to_owned())
        .spawn(move || {
            while let Some(bytes) = stdin_rx.blocking_recv() {
                if child_stdin.write_all(&bytes).is_err() || child_stdin.flush().is_err() {
                    break;
                }
            }
            drop(child_stdin);
        })
        .map_err(|err| {
            PrintError::ProtocolError(format!("failed spawning decoder stdin thread: {err}"))
        })?;

    std::thread::Builder::new()
        .name("owo-rtsps-vt-out".to_owned())
        .spawn(move || {
            let mut buf = [0u8; DECODER_STDOUT_CHUNK_BYTES];
            let mut extractor = JpegStreamExtractor::new(max_frame_bytes);

            loop {
                match child_stdout.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => match extractor.push_bytes(&buf[..n]) {
                        Ok(frames) => {
                            for jpeg_bytes in frames {
                                let frame = CameraFrame {
                                    format: CameraFrameFormat::Jpeg,
                                    bytes: jpeg_bytes,
                                    timestamp_ms: current_timestamp_ms(),
                                    width: None,
                                    height: None,
                                };
                                if frame_tx.blocking_send(Ok(frame)).is_err() {
                                    return;
                                }
                            }
                        }
                        Err(err) => {
                            let _ = frame_tx.blocking_send(Err(err));
                            return;
                        }
                    },
                    Err(err) => {
                        let _ = frame_tx.blocking_send(Err(PrintError::ProtocolError(format!(
                            "VideoToolbox decoder stdout read failed: {err}"
                        ))));
                        return;
                    }
                }
            }
        })
        .map_err(|err| {
            PrintError::ProtocolError(format!("failed spawning decoder stdout thread: {err}"))
        })?;

    Ok(Some(PipedVideoToolboxDecoder {
        stdin_tx,
        _child_guard: child_guard,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_decoder_binary_is_a_typed_error_with_an_install_hint() {
        let (tx, _rx) = mpsc::channel(1);
        let mode = RtspsDecoderMode::CustomBinary("/nonexistent/owo-print-ffmpeg".into());
        let res = spawn_videotoolbox_decoder(&mode, RtspsVideoCodec::H264, 1024, tx);
        assert!(
            matches!(&res, Err(PrintError::DecoderMissing(msg)) if msg.contains("brew install ffmpeg")),
            "want DecoderMissing with an install hint, got ok={}",
            res.is_ok()
        );
    }
}
