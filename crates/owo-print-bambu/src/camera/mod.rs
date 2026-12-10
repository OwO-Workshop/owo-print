// SPDX-License-Identifier: Apache-2.0

//! LAN-only Bambu Lab local bed camera streamers:
//! - H2C / H2D / X1 RTSPS (`:322`) TCP-interleaved TLS demuxer + Apple Silicon VideoToolbox decode
//! - P1 / A1 fallback custom `:6000` 80-byte auth + 16-byte-header JPEG-over-TLS framing.

mod auth;
mod decoder;
pub mod legacy_6000;
mod rtp;
pub mod rtsps;
mod sdp;

use std::fmt;
use std::path::{Component, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use owo_print_core::{
    CameraFrameStream, CameraProtocol, CredentialStore, LanGuard, LanIp, LanSocketAddr, PrintError,
    PrinterModel, validate_printer_serial,
};

pub use legacy_6000::{
    JPEG_EOI, JPEG_SOI, LEGACY_AUTH_COMMAND, LEGACY_AUTH_MAGIC, LEGACY_AUTH_PACKET_LEN,
    LEGACY_FRAME_HEADER_LEN, LegacyAuthPacket, LegacyFrameHeader, MIN_JPEG_BYTES,
    build_legacy_auth_packet, parse_legacy_frame_header, read_legacy_frame, validate_jpeg_frame,
};
pub use rtsps::{
    H264RtpDepacketizer, HevcRtpDepacketizer, JpegStreamExtractor, RTSPS_STREAM_PATH, RtspsSdpInfo,
    RtspsVideoCodec, build_ffmpeg_videotoolbox_args, parse_sdp_video_track,
};

use crate::tls::{PinnedLanCertVerifier, parse_sha256_hex};
use crate::transport::load_access_code;

/// Standard Bambu Lab LAN RTSPS camera port (H2C / H2D / X1).
pub const BAMBU_RTSPS_PORT: u16 = 322;

/// Standard Bambu Lab LAN legacy JPEG-over-TLS camera port (P1 / A1).
pub const BAMBU_LEGACY_CAMERA_PORT: u16 = 6000;

/// Fixed username required by Bambu Lab local camera endpoints.
pub const BAMBU_CAMERA_USERNAME: &str = "bblp";

/// Hard upper bound (16 MiB) on any single camera frame payload to prevent OOM/DoS.
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Default bounded `CameraFrameStream` channel capacity.
pub const DEFAULT_CAMERA_CHANNEL_CAPACITY: usize = 4;

/// Maximum permitted `CameraFrameStream` channel capacity.
const MAX_CAMERA_CHANNEL_CAPACITY: usize = 32;

/// Default network connect/handshake timeout in seconds for local camera streams.
const CAMERA_IO_TIMEOUT_SECS: u64 = 10;

/// Maximum time in seconds to wait for TLS `close_notify` when shutting down a camera socket.
pub(crate) const CAMERA_SHUTDOWN_TIMEOUT_SECS: u64 = 2;

/// Concrete camera transport selected for a printer after applying model-based auto-selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolvedCameraProtocol {
    /// RTSPS over TLS on `:322` (H2C / H2D / X1 and unknown models).
    Rtsps322,
    /// Bambu's custom JPEG-over-TLS framing on `:6000` (P1 / A1).
    LegacyJpeg6000,
}

impl ResolvedCameraProtocol {
    /// Returns the default TCP port for this camera transport.
    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Rtsps322 => BAMBU_RTSPS_PORT,
            Self::LegacyJpeg6000 => BAMBU_LEGACY_CAMERA_PORT,
        }
    }
}

/// Resolves `CameraProtocol::Auto` by printer model (`H2C`/`H2D`/`X1` -> `:322` RTSPS,
/// `P1`/`A1` -> `:6000` legacy JPEG-over-TLS), honoring explicit overrides.
#[must_use]
pub const fn resolve_camera_protocol(
    model: &PrinterModel,
    mode: CameraProtocol,
) -> ResolvedCameraProtocol {
    match mode {
        CameraProtocol::Rtsps322 => ResolvedCameraProtocol::Rtsps322,
        CameraProtocol::LegacyJpeg6000 => ResolvedCameraProtocol::LegacyJpeg6000,
        CameraProtocol::Auto => match model {
            PrinterModel::P1S | PrinterModel::P1P | PrinterModel::A1 | PrinterModel::A1Mini => {
                ResolvedCameraProtocol::LegacyJpeg6000
            }
            PrinterModel::H2C
            | PrinterModel::H2D
            | PrinterModel::X1C
            | PrinterModel::X1E
            | PrinterModel::Unknown(_) => ResolvedCameraProtocol::Rtsps322,
        },
    }
}

/// Video decoding mode for H2C/H2D/X1 RTSPS (`:322`) streams on Apple Silicon.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum RtspsDecoderMode {
    /// Pipe demuxed Annex-B NALUs into `ffmpeg -hwaccel videotoolbox` to emit JPEG `CameraFrame`s;
    /// fails with `PrintError::DecoderMissing` if `ffmpeg` is not on `PATH`.
    #[default]
    AutoVideoToolbox,
    /// Emit demuxed H.264 Annex-B NALUs directly without spawning a decoder process.
    RawAnnexB,
    /// Pipe demuxed Annex-B NALUs into an explicit local decoder binary path.
    CustomBinary(PathBuf),
}

/// Validated configuration for `BambuCameraStreamer`.
///
/// Fields are public, so a caller that mutates one after construction must call
/// `validate` again; `BambuCameraStreamer::new` re-validates for that reason.
#[derive(Debug, Clone)]
pub struct BambuCameraConfig {
    /// LAN-guarded printer socket address the camera stream connects to.
    pub addr: LanSocketAddr,
    /// Printer serial used as the TLS server name and the Keychain lookup key.
    pub serial: String,
    /// Printer model driving `CameraProtocol::Auto` transport selection.
    pub model: PrinterModel,
    /// Requested camera transport, or `Auto` to pick by `model`.
    pub camera_mode: CameraProtocol,
    /// Optional lowercase hex SHA-256 certificate pin; `None` captures one on first use (TOFU).
    pub tls_cert_sha256: Option<String>,
    /// Upper bound on a single frame or access unit, `MIN_JPEG_BYTES..=MAX_FRAME_BYTES`.
    pub max_frame_bytes: usize,
    /// Bounded frame channel depth, `1..=MAX_CAMERA_CHANNEL_CAPACITY`, capping undelivered frames.
    pub channel_capacity: usize,
    /// Non-zero connect, handshake and per-read timeout.
    pub io_timeout: Duration,
    /// How RTSPS video is turned into frames; ignored by the `:6000` transport.
    pub decoder_mode: RtspsDecoderMode,
}

impl BambuCameraConfig {
    /// Creates a camera configuration with an explicit validated `LanSocketAddr`.
    ///
    /// Fills frame, channel, timeout and decoder fields with their defaults, then fails with
    /// `validate`'s errors.
    pub fn new(
        addr: LanSocketAddr,
        serial: impl Into<String>,
        model: PrinterModel,
        camera_mode: CameraProtocol,
        tls_cert_sha256: Option<String>,
    ) -> Result<Self, PrintError> {
        let cfg = Self {
            addr,
            serial: serial.into(),
            model,
            camera_mode,
            tls_cert_sha256,
            max_frame_bytes: MAX_FRAME_BYTES,
            channel_capacity: DEFAULT_CAMERA_CHANNEL_CAPACITY,
            io_timeout: Duration::from_secs(CAMERA_IO_TIMEOUT_SECS),
            decoder_mode: RtspsDecoderMode::AutoVideoToolbox,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Creates a production LAN camera configuration deriving the standard port (`:322` or `:6000`)
    /// from the printer model and `camera_mode` under `LanGuard::strict()`.
    ///
    /// Fails when `lan_ip` is outside the strict LAN guard or the config fails `validate`.
    pub fn for_printer(
        lan_ip: LanIp,
        serial: impl Into<String>,
        model: PrinterModel,
        camera_mode: CameraProtocol,
        tls_cert_sha256: Option<String>,
    ) -> Result<Self, PrintError> {
        let port = resolve_camera_protocol(&model, camera_mode).default_port();
        let addr = LanGuard::strict().socket_addr(lan_ip, port)?;
        Self::new(addr, serial, model, camera_mode, tls_cert_sha256)
    }

    /// Returns the concrete camera transport selected by this configuration.
    #[must_use]
    pub const fn resolved_protocol(&self) -> ResolvedCameraProtocol {
        resolve_camera_protocol(&self.model, self.camera_mode)
    }

    /// Validates serial, optional SHA-256 TLS pin, frame/channel bounds, decoder binary path,
    /// and timeout (`PROG-075`).
    ///
    /// Fails with `ConfigError` on a bound or decoder-path violation, or with the serial or pin
    /// parser's error.
    pub fn validate(&self) -> Result<(), PrintError> {
        validate_printer_serial(&self.serial)?;
        if let Some(ref pin) = self.tls_cert_sha256 {
            let _ = parse_sha256_hex(pin)?;
        }
        if self.max_frame_bytes < MIN_JPEG_BYTES || self.max_frame_bytes > MAX_FRAME_BYTES {
            return Err(PrintError::ConfigError(format!(
                "camera max_frame_bytes must be {MIN_JPEG_BYTES}..={MAX_FRAME_BYTES} (got {})",
                self.max_frame_bytes
            )));
        }
        if self.channel_capacity == 0 || self.channel_capacity > MAX_CAMERA_CHANNEL_CAPACITY {
            return Err(PrintError::ConfigError(format!(
                "camera channel_capacity must be 1..={MAX_CAMERA_CHANNEL_CAPACITY} (got {})",
                self.channel_capacity
            )));
        }
        if self.io_timeout.is_zero() {
            return Err(PrintError::ConfigError(
                "camera io_timeout must be non-zero".to_owned(),
            ));
        }
        if let RtspsDecoderMode::CustomBinary(ref path) = self.decoder_mode {
            if path.as_os_str().is_empty() {
                return Err(PrintError::ConfigError(
                    "camera decoder CustomBinary path must not be empty".to_owned(),
                ));
            }
            if path
                .components()
                .any(|component| matches!(component, Component::ParentDir))
            {
                return Err(PrintError::ConfigError(
                    "camera decoder CustomBinary path must not contain parent traversal ('..')"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// LAN-only Bambu Lab local bed camera streamer supporting both RTSPS (`:322`) and
/// legacy `:6000` JPEG-over-TLS transports.
pub struct BambuCameraStreamer {
    /// Validated camera configuration.
    config: BambuCameraConfig,
    /// Keychain-backed store the Access Code is loaded from on every `start_stream`.
    credentials: Arc<dyn CredentialStore>,
    /// Fingerprint verified or TOFU-captured by the last successful stream, pinned for later ones.
    last_captured_fingerprint: Mutex<Option<String>>,
}

/// Prints address, serial, model and transport only, so credentials never reach logs.
impl fmt::Debug for BambuCameraStreamer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BambuCameraStreamer")
            .field("addr", &self.config.addr)
            .field("serial", &self.config.serial)
            .field("model", &self.config.model)
            .field("protocol", &self.resolved_protocol())
            .finish_non_exhaustive()
    }
}

impl BambuCameraStreamer {
    /// Creates a new `BambuCameraStreamer` with validated config and credential store.
    ///
    /// Fails with `BambuCameraConfig::validate`'s errors.
    pub fn new(
        config: BambuCameraConfig,
        credentials: Arc<dyn CredentialStore>,
    ) -> Result<Self, PrintError> {
        config.validate()?;
        Ok(Self {
            config,
            credentials,
            last_captured_fingerprint: Mutex::new(None),
        })
    }

    /// Returns the resolved camera transport (`Rtsps322` or `LegacyJpeg6000`).
    #[must_use]
    pub const fn resolved_protocol(&self) -> ResolvedCameraProtocol {
        self.config.resolved_protocol()
    }

    /// Returns the most recently verified or TOFU-captured SHA-256 TLS certificate fingerprint.
    #[must_use]
    pub fn captured_tls_fingerprint(&self) -> Option<String> {
        self.last_captured_fingerprint
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Opens the local LAN camera TLS stream and returns a bounded `CameraFrameStream`.
    ///
    /// Dropping the returned receiver terminates the background reader task and closes the socket.
    /// On success, records the verified or TOFU-captured fingerprint so later streams pin it.
    ///
    /// Fails with `KeychainError` when no Access Code is stored, `TlsPinMismatch` on a pin
    /// mismatch, or the transport's connect, auth and protocol errors.
    pub async fn start_stream(&self) -> Result<CameraFrameStream, PrintError> {
        let access_code = load_access_code(self.credentials.as_ref(), &self.config.serial)?;

        let effective_pin = self
            .config
            .tls_cert_sha256
            .clone()
            .or_else(|| self.captured_tls_fingerprint());
        let verifier = Arc::new(PinnedLanCertVerifier::from_optional_pin(
            effective_pin.as_deref(),
        )?);

        let stream = match self.resolved_protocol() {
            ResolvedCameraProtocol::LegacyJpeg6000 => {
                legacy_6000::start_legacy_6000_stream(
                    &self.config,
                    access_code,
                    Arc::clone(&verifier),
                )
                .await?
            }
            ResolvedCameraProtocol::Rtsps322 => {
                rtsps::start_rtsps_stream(&self.config, access_code, Arc::clone(&verifier)).await?
            }
        };

        if let Some(fp) = verifier.captured_fingerprint_hex() {
            let mut guard = self
                .last_captured_fingerprint
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *guard = Some(fp);
        }

        let mut fields = serde_json::Map::new();
        fields.insert(
            "addr".to_owned(),
            serde_json::Value::String(self.config.addr.to_string()),
        );
        fields.insert(
            "protocol".to_owned(),
            serde_json::Value::String(match self.resolved_protocol() {
                ResolvedCameraProtocol::Rtsps322 => "rtsps_322".to_owned(),
                ResolvedCameraProtocol::LegacyJpeg6000 => "legacy_6000".to_owned(),
            }),
        );
        crate::logging::emit(
            owo_ctl::logging::LogLevel::Info,
            "print::camera",
            "camera.stream_started",
            fields,
        );

        Ok(stream)
    }
}

/// Returns the current UNIX timestamp in milliseconds (clamped to `u64::MAX`).
pub(crate) fn current_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
