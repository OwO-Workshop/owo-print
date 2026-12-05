// SPDX-License-Identifier: Apache-2.0

//! Long-lived per-printer camera workers behind `owo_print_get_camera_snapshot` and the
//! bed still on approval cards.
//!
//! Each printer has at most one open camera stream. Its latest JPEG frame sits in a 1-frame
//! ring, the stream stops once nobody has asked for a frame in `idle`, and a failed open is
//! cached with exponential backoff so callers get the error at once instead of each holding a
//! connection slot while an offline camera times out.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use owo_print_bambu::{JPEG_EOI, JPEG_SOI};
use owo_print_core::{CameraFrame, CameraFrameFormat, CameraFrameStream, PrintError, PrinterId};
use tokio::sync::watch;
use tokio::time::timeout;

/// A ring frame younger than this is served without waiting for the next one.
const FRAME_FRESH: Duration = Duration::from_secs(1);

/// A worker stops its stream once no frame has been asked for in this long.
const CAMERA_IDLE_STOP: Duration = Duration::from_secs(30);

/// First retry delay after a failed camera open; doubles per failure up to [`BACKOFF_MAX`].
const BACKOFF_MIN: Duration = Duration::from_secs(1);

/// Longest retry delay after repeated failures.
const BACKOFF_MAX: Duration = Duration::from_secs(30);

/// Longest a worker waits for the stream to open or for its next frame; under the service's
/// 10 s snapshot wait so the first caller sees the real open error, not a timeout.
const STREAM_TIMEOUT: Duration = Duration::from_secs(8);

/// A failed open or stream, and when the next attempt may run.
#[derive(Debug)]
struct Failure {
    /// Error text returned to callers until `retry_at`.
    message: String,
    /// When the failure was recorded.
    at: Instant,
    /// No new attempt starts before this.
    retry_at: Instant,
    /// Delay that produced `retry_at`; doubled on the next failure.
    backoff: Duration,
}

/// One printer's camera state, shared between its worker and its callers.
#[derive(Debug, Default)]
struct State {
    /// The 1-frame ring: latest validated JPEG and when it arrived.
    frame: Option<(Arc<CameraFrame>, Instant)>,
    /// Last failure, cleared by the next good frame.
    failure: Option<Failure>,
    /// A worker task owns an open (or opening) stream.
    running: bool,
    /// Last time a caller asked for a frame; drives the idle stop.
    last_wanted: Option<Instant>,
}

/// How a worker's stream loop ended.
enum Ended {
    /// Stopped for idleness; `running` was already cleared under the same lock.
    Idle,
    /// The stream closed cleanly after at least one frame.
    Closed,
}

/// Per-printer camera workers. Cheap to share; workers run on the caller's tokio runtime.
#[derive(Debug)]
pub struct CameraWorkers {
    /// One state channel per printer that has ever been asked for a frame.
    slots: Mutex<BTreeMap<PrinterId, Arc<watch::Sender<State>>>>,
    /// Idle time after which a worker stops its stream.
    idle: Duration,
}

impl Default for CameraWorkers {
    fn default() -> Self {
        Self::new(CAMERA_IDLE_STOP)
    }
}

impl CameraWorkers {
    /// Workers that stop a stream after `idle` without a request.
    #[must_use]
    pub fn new(idle: Duration) -> Self {
        Self {
            slots: Mutex::new(BTreeMap::new()),
            idle,
        }
    }

    /// The latest JPEG frame for `printer`, starting its worker with `open` when none runs.
    ///
    /// Returns a ring frame younger than [`FRAME_FRESH`] at once, and the cached error while a
    /// failure's backoff or its retry runs, so only the caller that starts a retry waits; other
    /// callers wait up to `wait` for the next frame or failure. Records the request time, which
    /// keeps a running worker from going idle. Must be called inside a tokio runtime, which the
    /// worker is spawned on.
    ///
    /// Fails with the worker's error (the open error, a non-JPEG frame, a stalled stream), a
    /// stream that ended before a new frame, a timeout after `wait`, or a poisoned slot lock.
    pub async fn frame<F, Fut>(
        &self,
        printer: &PrinterId,
        open: F,
        wait: Duration,
    ) -> Result<Arc<CameraFrame>, String>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<CameraFrameStream, PrintError>> + Send + 'static,
    {
        let slot = self.slot(printer)?;
        let asked = Instant::now();
        let mut early = None;
        let mut start = false;
        slot.send_modify(|s| {
            s.last_wanted = Some(asked);
            if let Some((frame, at)) = &s.frame
                && at.elapsed() < FRAME_FRESH
            {
                early = Some(Ok(Arc::clone(frame)));
            } else if let Some(f) = &s.failure
                && (asked < f.retry_at || s.running)
            {
                early = Some(Err(retry_message(f, asked)));
            } else if !s.running {
                s.running = true;
                start = true;
            }
        });
        if let Some(result) = early {
            return result;
        }
        let mut rx = slot.subscribe();
        if start {
            tokio::spawn(run(Arc::clone(&slot), open, self.idle));
        }
        let next = async {
            loop {
                {
                    let s = rx.borrow_and_update();
                    if let Some((frame, at)) = &s.frame
                        && *at >= asked
                    {
                        return Ok(Arc::clone(frame));
                    }
                    if let Some(f) = &s.failure
                        && f.at >= asked
                    {
                        return Err(f.message.clone());
                    }
                    if !s.running {
                        return Err("camera stream ended before a new frame; retry".to_owned());
                    }
                }
                rx.changed()
                    .await
                    .map_err(|_| "camera worker state dropped".to_owned())?;
            }
        };
        timeout(wait, next)
            .await
            .map_err(|_| "timed out waiting for a camera frame".to_owned())?
    }

    /// The state channel for `printer`, created on first use.
    fn slot(&self, printer: &PrinterId) -> Result<Arc<watch::Sender<State>>, String> {
        let mut slots = self
            .slots
            .lock()
            .map_err(|_| "camera worker lock poisoned".to_owned())?;
        Ok(Arc::clone(slots.entry(printer.clone()).or_insert_with(
            || Arc::new(watch::Sender::new(State::default())),
        )))
    }
}

/// The cached failure plus how long until the next attempt.
fn retry_message(f: &Failure, now: Instant) -> String {
    let left = f.retry_at.saturating_duration_since(now);
    format!(
        "{} (camera retry in {} ms)",
        f.message,
        left.as_millis().max(1)
    )
}

/// Worker task: opens the stream, fills the ring, and records how it ended.
async fn run<F, Fut>(slot: Arc<watch::Sender<State>>, open: F, idle: Duration)
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<CameraFrameStream, PrintError>>,
{
    let outcome = stream_frames(&slot, open, idle).await;
    if matches!(outcome, Ok(Ended::Idle)) {
        return;
    }
    slot.send_modify(|s| {
        s.running = false;
        if let Err(message) = outcome {
            let now = Instant::now();
            let backoff = s
                .failure
                .as_ref()
                .map_or(BACKOFF_MIN, |f| (f.backoff * 2).min(BACKOFF_MAX));
            s.failure = Some(Failure {
                message,
                at: now,
                retry_at: now + backoff,
                backoff,
            });
        }
    });
}

/// Reads frames into the ring until the stream ends, fails, or goes idle.
async fn stream_frames<F, Fut>(
    slot: &watch::Sender<State>,
    open: F,
    idle: Duration,
) -> Result<Ended, String>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<CameraFrameStream, PrintError>>,
{
    let mut stream = timeout(STREAM_TIMEOUT, open())
        .await
        .map_err(|_| "timed out opening the camera stream".to_owned())?
        .map_err(|err| err.to_string())?;
    let mut got_frame = false;
    loop {
        let frame = match timeout(STREAM_TIMEOUT, stream.recv()).await {
            Err(_) => {
                return Err(format!(
                    "camera sent no frame for {} s",
                    STREAM_TIMEOUT.as_secs()
                ));
            }
            Ok(None) if got_frame => return Ok(Ended::Closed),
            Ok(None) => return Err("camera stream closed before the first frame".to_owned()),
            Ok(Some(frame)) => frame.map_err(|err| err.to_string())?,
        };
        check_jpeg(&frame)?;
        got_frame = true;
        let mut stopped = false;
        slot.send_modify(|s| {
            s.frame = Some((Arc::new(frame), Instant::now()));
            s.failure = None;
            if s.last_wanted.is_none_or(|t| t.elapsed() >= idle) {
                s.running = false;
                stopped = true;
            }
        });
        if stopped {
            return Ok(Ended::Idle);
        }
    }
}

/// Accepts only complete JPEG frames (`FF D8 … FF D9`).
fn check_jpeg(frame: &CameraFrame) -> Result<(), String> {
    if frame.format != CameraFrameFormat::Jpeg {
        return Err(format!(
            "camera produced {:?} frames, not JPEG; H2C/H2D/X1 RTSPS needs ffmpeg \
             (`brew install ffmpeg`)",
            frame.format
        ));
    }
    if !frame.bytes.starts_with(&JPEG_SOI) || !frame.bytes.ends_with(&JPEG_EOI) {
        return Err("camera frame is not a complete JPEG (SOI/EOI missing)".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use owo_print_core::CameraFrame;
    use tokio::sync::mpsc;

    use super::*;

    /// Lets a test return any error with `?`.
    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// Generous caller wait; tests that pass never come near it.
    const WAIT: Duration = Duration::from_secs(5);

    /// Where a test open parks its stream's sender so the test can feed or watch it.
    type SenderSlot = Arc<Mutex<Option<mpsc::Sender<Result<CameraFrame, PrintError>>>>>;

    /// A 2-thread runtime like the daemon's, so spawned workers run while the test blocks.
    fn rt() -> Result<tokio::runtime::Runtime, std::io::Error> {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
    }

    /// A minimal 5-byte JPEG (`FF D8 n FF D9`) whose middle byte tells frames apart.
    fn jpeg(n: u8) -> CameraFrame {
        CameraFrame {
            format: CameraFrameFormat::Jpeg,
            bytes: vec![0xFF, 0xD8, n, 0xFF, 0xD9],
            timestamp_ms: u64::from(n),
            width: None,
            height: None,
        }
    }

    /// The printer id every test uses.
    fn id() -> Result<PrinterId, PrintError> {
        Ok(PrinterId::parse("h2c-desk")?)
    }

    /// An open that counts calls and hands back a live stream whose sender the test keeps.
    fn live_open(
        opens: &Arc<AtomicUsize>,
        tx_out: &SenderSlot,
        first: CameraFrame,
    ) -> impl FnOnce() -> std::future::Ready<Result<CameraFrameStream, PrintError>> + Send + 'static
    {
        let opens = Arc::clone(opens);
        let tx_out = Arc::clone(tx_out);
        move || {
            opens.fetch_add(1, Ordering::SeqCst);
            let (tx, rx) = mpsc::channel(1);
            let sent = tx.try_send(Ok(first));
            if let Ok(mut slot) = tx_out.lock() {
                *slot = Some(tx);
            }
            std::future::ready(
                sent.map(|()| rx)
                    .map_err(|_| PrintError::ProtocolError("test channel full".to_owned())),
            )
        }
    }

    #[test]
    fn ring_frame_is_reused_without_reopening() -> TestResult {
        let rt = rt()?;
        let workers = CameraWorkers::default();
        let opens = Arc::new(AtomicUsize::new(0));
        let tx = Arc::new(Mutex::new(None));
        let printer = id()?;
        rt.block_on(async {
            let a = workers
                .frame(&printer, live_open(&opens, &tx, jpeg(1)), WAIT)
                .await?;
            let b = workers
                .frame(&printer, live_open(&opens, &tx, jpeg(2)), WAIT)
                .await?;
            assert_eq!(a.bytes, b.bytes, "second call served from the ring");
            Ok::<_, String>(())
        })?;
        assert_eq!(opens.load(Ordering::SeqCst), 1, "one stream for both calls");
        Ok(())
    }

    #[test]
    fn offline_camera_opens_once_per_backoff_window() -> TestResult {
        let rt = rt()?;
        let workers = CameraWorkers::default();
        let opens = Arc::new(AtomicUsize::new(0));
        let printer = id()?;
        let errors = rt.block_on(async {
            let mut errors = Vec::new();
            for _ in 0..16 {
                let opens = Arc::clone(&opens);
                let open = move || {
                    opens.fetch_add(1, Ordering::SeqCst);
                    std::future::ready(Err::<CameraFrameStream, _>(PrintError::ProtocolError(
                        "camera offline".to_owned(),
                    )))
                };
                errors.push(workers.frame(&printer, open, WAIT).await);
            }
            errors
        });
        assert_eq!(opens.load(Ordering::SeqCst), 1, "failure is cached");
        assert!(
            errors
                .iter()
                .all(|e| e.as_ref().is_err_and(|m| m.contains("camera offline")))
        );
        assert!(
            errors
                .iter()
                .skip(1)
                .all(|e| e.as_ref().is_err_and(|m| m.contains("retry in")))
        );
        Ok(())
    }

    #[test]
    fn backoff_doubles_and_caps() -> TestResult {
        let rt = rt()?;
        let workers = CameraWorkers::default();
        let printer = id()?;
        let fail = || {
            std::future::ready(Err::<CameraFrameStream, _>(PrintError::ProtocolError(
                "offline".to_owned(),
            )))
        };
        let backoffs = rt.block_on(async {
            let mut seen = Vec::new();
            for _ in 0..7 {
                if workers.frame(&printer, fail, WAIT).await.is_ok() {
                    return Err("offline camera yielded a frame".to_owned());
                }
                let slot = workers.slot(&printer)?;
                let backoff = slot.borrow().failure.as_ref().map(|f| f.backoff);
                seen.push(backoff);
                // Expire the window so the next call retries.
                slot.send_modify(|s| {
                    if let Some(f) = s.failure.as_mut() {
                        f.retry_at = Instant::now();
                    }
                });
            }
            Ok::<_, String>(seen)
        })?;
        let secs: Vec<u64> = backoffs.iter().flatten().map(Duration::as_secs).collect();
        assert_eq!(secs, vec![1, 2, 4, 8, 16, 30, 30]);
        Ok(())
    }

    #[test]
    fn callers_during_a_retry_get_the_cached_error_at_once() -> TestResult {
        let rt = rt()?;
        let workers = CameraWorkers::default();
        let printer = id()?;
        let fail = || {
            std::future::ready(Err::<CameraFrameStream, _>(PrintError::ProtocolError(
                "offline".to_owned(),
            )))
        };
        let joined = rt.block_on(async {
            let first = workers.frame(&printer, fail, WAIT).await;
            assert!(first.is_err());
            workers.slot(&printer)?.send_modify(|s| {
                if let Some(f) = s.failure.as_mut() {
                    f.retry_at = Instant::now();
                }
            });
            // This caller starts a retry whose open never finishes, then gives up waiting.
            let hang = || std::future::pending::<Result<CameraFrameStream, PrintError>>();
            let starter = workers
                .frame(&printer, hang, Duration::from_millis(50))
                .await;
            assert!(starter.is_err());
            let started = Instant::now();
            let joined = workers.frame(&printer, fail, WAIT).await;
            Ok::<_, String>((joined, started.elapsed()))
        })?;
        assert!(joined.0.is_err_and(|m| m.contains("offline")));
        assert!(joined.1 < Duration::from_secs(1), "joiner must not wait");
        Ok(())
    }

    #[test]
    fn idle_worker_drops_its_stream() -> TestResult {
        let rt = rt()?;
        let workers = CameraWorkers::new(Duration::from_millis(50));
        let opens = Arc::new(AtomicUsize::new(0));
        let tx = Arc::new(Mutex::new(None));
        let printer = id()?;
        rt.block_on(async {
            workers
                .frame(&printer, live_open(&opens, &tx, jpeg(1)), WAIT)
                .await?;
            tokio::time::sleep(Duration::from_millis(100)).await;
            let sender = tx
                .lock()
                .map_err(|_| "poisoned".to_owned())?
                .clone()
                .ok_or("no sender")?;
            // The next frame lands after the idle window, so the worker stops and drops rx.
            sender.send(Ok(jpeg(2))).await.map_err(|e| e.to_string())?;
            timeout(WAIT, sender.closed())
                .await
                .map_err(|_| "worker kept the idle stream open".to_owned())?;
            Ok::<_, String>(())
        })?;
        Ok(())
    }

    #[test]
    fn non_jpeg_frames_are_refused_with_the_ffmpeg_hint() -> TestResult {
        let rt = rt()?;
        let workers = CameraWorkers::default();
        let opens = Arc::new(AtomicUsize::new(0));
        let tx = Arc::new(Mutex::new(None));
        let printer = id()?;
        let h264 = CameraFrame {
            format: CameraFrameFormat::H264AnnexB,
            bytes: vec![0, 0, 0, 1, 0x65],
            timestamp_ms: 1,
            width: None,
            height: None,
        };
        let err = rt.block_on(workers.frame(&printer, live_open(&opens, &tx, h264), WAIT));
        assert!(err.is_err_and(|m| m.contains("brew install ffmpeg")));
        Ok(())
    }
}
