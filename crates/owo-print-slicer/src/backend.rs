// SPDX-License-Identifier: Apache-2.0

//! `SlicerBackend` trait, type-enforced `ArgvBuilder`, headless `CliSlicerBackend`, and
//! build-time gated `MockSlicerBackend`.

use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read};
use std::num::NonZeroU32;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::discovery::{SlicerBinary, SlicerKind, has_control_or_nul};
use crate::error::SlicerError;
use crate::inspect::{InspectOptions, SlicedArchiveManifest, inspect_3mf_with_options};

/// Default wall-clock timeout for a headless slice invocation (300 seconds).
pub const DEFAULT_SLICE_TIMEOUT_SECS: u64 = 300;

/// Default wall-clock timeout for a slicer `--help` / `--version` probe (15 seconds).
pub const DEFAULT_PROBE_TIMEOUT_SECS: u64 = 15;

/// Maximum captured stdout/stderr byte count per subprocess invocation (64 KiB).
pub const MAX_STDIO_CAPTURE_BYTES: usize = 64 * 1024;

/// Polling cadence while waiting for a child slicer process to finish or time out.
const CHILD_WAIT_POLL_INTERVAL_MS: u64 = 20;

/// Maximum attempts to allocate a unique owned `0700` staging directory without collision.
const MAX_STAGING_DIR_ATTEMPTS: u32 = 32;

/// Streaming chunk size for draining child stdout/stderr pipes without deadlocking.
const STDIO_READ_CHUNK_BYTES: usize = 8 * 1024;

/// Default staged filename passed to `--export-3mf`.
const DEFAULT_EXPORT_FILENAME: &str = "sliced.gcode.3mf";

/// Explicit environment variable allowlist forwarded to slicer subprocesses (`policies/security.md` §7).
const SUBPROCESS_ENV_ALLOWLIST: [&str; 5] = ["HOME", "PATH", "TMPDIR", "LANG", "LC_ALL"];

/// macOS `SIGABRT` signal number emitted when Cocoa/WindowServer aborts.
const MACOS_SIGABRT: i32 = 6;

/// Shell/POSIX convention exit code for `SIGABRT` (`128 + 6`).
const EXIT_CODE_SIGABRT: i32 = 134;

/// macOS `EXDEV` errno for cross-filesystem `rename(2)`.
const MACOS_EXDEV_ERRNO: i32 = 18;

static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

/// Build plate surface selection passed via `--curr-bed-type`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BedType {
    CoolPlate,
    EngineeringPlate,
    HighTempPlate,
    TexturedPeiPlate,
    SupertackPlate,
    Custom(String),
}

impl BedType {
    /// Returns the validated CLI string for `--curr-bed-type`.
    pub fn as_cli_value(&self) -> Result<&str, SlicerError> {
        match self {
            Self::CoolPlate => Ok("Cool Plate"),
            Self::EngineeringPlate => Ok("Engineering Plate"),
            Self::HighTempPlate => Ok("High Temp Plate"),
            Self::TexturedPeiPlate => Ok("Textured PEI Plate"),
            Self::SupertackPlate => Ok("Supertack Plate"),
            Self::Custom(raw) => {
                if raw.trim().is_empty() || has_control_or_nul(OsStr::new(raw)) {
                    return Err(SlicerError::InvalidArgument {
                        field: "curr_bed_type",
                        reason: "custom bed type must be non-empty without control characters"
                            .to_owned(),
                    });
                }
                Ok(raw.as_str())
            }
        }
    }
}

/// Plate selection target for `--slice`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlicePlateTarget {
    #[default]
    All,
    Plate(NonZeroU32),
}

impl SlicePlateTarget {
    fn as_cli_value(self) -> String {
        match self {
            Self::All => "0".to_owned(),
            Self::Plate(n) => n.get().to_string(),
        }
    }
}

/// Mandatory batch action flag preventing accidental macOS Cocoa/Aqua GUI startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchAction {
    Help,
    Version,
    Info,
    SliceAndExport {
        plate_target: SlicePlateTarget,
        export_filename: String,
    },
}

/// Result of probing a local slicer binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlicerProbe {
    pub kind: SlicerKind,
    pub binary_path: PathBuf,
    pub version: String,
}

/// Unrepaired mesh/model metadata returned by `--info`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ModelInfo {
    pub input_path: PathBuf,
    pub raw_output: String,
    pub bounding_box_mm: Option<[f64; 3]>,
    pub volume_cm3: Option<f64>,
    pub triangle_count: Option<u64>,
    pub manifold: Option<bool>,
}

/// Declarative headless slice invocation request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceRequest {
    pub input_models: Vec<PathBuf>,
    pub output_path: PathBuf,
    pub data_dir: Option<PathBuf>,
    pub settings_files: Vec<PathBuf>,
    pub filament_files: Vec<PathBuf>,
    pub filament_ids: Vec<String>,
    pub bed_type: Option<BedType>,
    pub orient: Option<bool>,
    pub arrange: Option<bool>,
    pub ensure_on_bed: bool,
    pub allow_newer_file: bool,
    pub plate_target: SlicePlateTarget,
    pub timeout: Option<Duration>,
    pub verify_md5: bool,
    pub staging_root: Option<PathBuf>,
}

impl SliceRequest {
    /// Creates a slice request with safe defaults (`SlicePlateTarget::All`, MD5 verification on).
    pub fn new(input_models: Vec<PathBuf>, output_path: PathBuf) -> Self {
        Self {
            input_models,
            output_path,
            data_dir: None,
            settings_files: Vec::new(),
            filament_files: Vec::new(),
            filament_ids: Vec::new(),
            bed_type: None,
            orient: None,
            arrange: None,
            ensure_on_bed: false,
            allow_newer_file: false,
            plate_target: SlicePlateTarget::All,
            timeout: None,
            verify_md5: true,
            staging_root: None,
        }
    }
}

/// Output of a completed, inspected headless slice operation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SliceOutput {
    pub output_path: PathBuf,
    pub manifest: SlicedArchiveManifest,
    pub duration_ms: u64,
    pub slicer_kind: SlicerKind,
}

/// Type-safe argv builder enforcing at least one batch action flag and `--` before models.
#[derive(Debug, Clone)]
pub struct ArgvBuilder {
    action: BatchAction,
    data_dir: Option<PathBuf>,
    settings_files: Vec<PathBuf>,
    filament_files: Vec<PathBuf>,
    filament_ids: Vec<String>,
    bed_type: Option<BedType>,
    orient: Option<bool>,
    arrange: Option<bool>,
    ensure_on_bed: bool,
    allow_newer_file: bool,
    output_dir: Option<PathBuf>,
    input_models: Vec<PathBuf>,
}

impl ArgvBuilder {
    /// Starts an argv builder requiring a concrete headless [`BatchAction`].
    pub fn new(action: BatchAction) -> Self {
        Self {
            action,
            data_dir: None,
            settings_files: Vec::new(),
            filament_files: Vec::new(),
            filament_ids: Vec::new(),
            bed_type: None,
            orient: None,
            arrange: None,
            ensure_on_bed: false,
            allow_newer_file: false,
            output_dir: None,
            input_models: Vec::new(),
        }
    }

    pub fn data_dir(mut self, dir: PathBuf) -> Self {
        self.data_dir = Some(dir);
        self
    }

    pub fn load_settings(mut self, files: Vec<PathBuf>) -> Self {
        self.settings_files = files;
        self
    }

    pub fn load_filaments(mut self, files: Vec<PathBuf>) -> Self {
        self.filament_files = files;
        self
    }

    pub fn load_filament_ids(mut self, ids: Vec<String>) -> Self {
        self.filament_ids = ids;
        self
    }

    pub fn curr_bed_type(mut self, bed_type: BedType) -> Self {
        self.bed_type = Some(bed_type);
        self
    }

    pub fn orient(mut self, enabled: bool) -> Self {
        self.orient = Some(enabled);
        self
    }

    pub fn arrange(mut self, enabled: bool) -> Self {
        self.arrange = Some(enabled);
        self
    }

    pub fn ensure_on_bed(mut self, enabled: bool) -> Self {
        self.ensure_on_bed = enabled;
        self
    }

    pub fn allow_newer_file(mut self, enabled: bool) -> Self {
        self.allow_newer_file = enabled;
        self
    }

    pub fn output_dir(mut self, dir: PathBuf) -> Self {
        self.output_dir = Some(dir);
        self
    }

    pub fn input_models(mut self, models: Vec<PathBuf>) -> Self {
        self.input_models = models;
        self
    }

    /// Validates all arguments and builds an explicit argv vector for `Command::args`.
    pub fn build(self) -> Result<Vec<OsString>, SlicerError> {
        let mut argv: Vec<OsString> = Vec::new();

        if let Some(ref data_dir) = self.data_dir {
            validate_safe_arg_path(data_dir, "data_dir")?;
            argv.push(OsString::from("--datadir"));
            argv.push(data_dir.as_os_str().to_os_string());
        }

        if !self.settings_files.is_empty() {
            let joined = join_semicolon_paths(&self.settings_files, "load_settings")?;
            argv.push(OsString::from("--load-settings"));
            argv.push(joined);
        }

        if !self.filament_files.is_empty() {
            let joined = join_semicolon_paths(&self.filament_files, "load_filaments")?;
            argv.push(OsString::from("--load-filaments"));
            argv.push(joined);
        }

        if !self.filament_ids.is_empty() {
            let joined = join_filament_ids(&self.filament_ids)?;
            argv.push(OsString::from("--load-filament-ids"));
            argv.push(OsString::from(joined));
        }

        if let Some(ref bed) = self.bed_type {
            let cli_val = bed.as_cli_value()?;
            argv.push(OsString::from("--curr-bed-type"));
            argv.push(OsString::from(cli_val));
        }

        if let Some(orient) = self.orient {
            argv.push(OsString::from("--orient"));
            argv.push(OsString::from(if orient { "1" } else { "0" }));
        }

        if let Some(arrange) = self.arrange {
            argv.push(OsString::from("--arrange"));
            argv.push(OsString::from(if arrange { "1" } else { "0" }));
        }

        if self.ensure_on_bed {
            argv.push(OsString::from("--ensure-on-bed"));
        }

        if self.allow_newer_file {
            argv.push(OsString::from("--allow-newer-file"));
        }

        match self.action {
            BatchAction::Help => {
                argv.push(OsString::from("--help"));
            }
            BatchAction::Version => {
                argv.push(OsString::from("--version"));
            }
            BatchAction::Info => {
                if self.input_models.is_empty() {
                    return Err(SlicerError::InvalidArgument {
                        field: "input_models",
                        reason: "--info requires at least one input model path".to_owned(),
                    });
                }
                argv.push(OsString::from("--info"));
            }
            BatchAction::SliceAndExport {
                plate_target,
                export_filename,
            } => {
                validate_export_filename(&export_filename)?;
                let output_dir =
                    self.output_dir
                        .as_ref()
                        .ok_or_else(|| SlicerError::InvalidArgument {
                            field: "output_dir",
                            reason: "slice action requires --outputdir staging directory"
                                .to_owned(),
                        })?;
                validate_safe_arg_path(output_dir, "output_dir")?;
                if self.input_models.is_empty() {
                    return Err(SlicerError::InvalidArgument {
                        field: "input_models",
                        reason: "slice action requires at least one input model".to_owned(),
                    });
                }
                argv.push(OsString::from("--slice"));
                argv.push(OsString::from(plate_target.as_cli_value()));
                argv.push(OsString::from("--outputdir"));
                argv.push(output_dir.as_os_str().to_os_string());
                argv.push(OsString::from("--export-3mf"));
                argv.push(OsString::from(export_filename));
            }
        }

        if !self.input_models.is_empty() {
            argv.push(OsString::from("--"));
            for model in &self.input_models {
                validate_safe_arg_path(model, "input_models")?;
                argv.push(model.as_os_str().to_os_string());
            }
        }

        Ok(argv)
    }
}

/// Pure-Rust local headless slicing engine boundary.
pub trait SlicerBackend: Send + Sync {
    /// Probes the local slicer binary for flavor, canonical path, and version.
    fn probe(&self) -> Result<SlicerProbe, SlicerError>;

    /// Inspects an input mesh (`.stl` / `.step` / `.3mf`) via `--info`.
    fn inspect_model(&self, model_path: &Path) -> Result<ModelInfo, SlicerError>;

    /// Slices input models into a verified `.gcode.3mf` output archive.
    fn slice(&self, request: &SliceRequest) -> Result<SliceOutput, SlicerError>;
}

/// Real local subprocess backend invoking `OrcaSlicer` or `BambuStudio` directly.
#[derive(Debug, Clone)]
pub struct CliSlicerBackend {
    binary: SlicerBinary,
    probe_timeout: Duration,
    default_timeout: Duration,
    staging_root: Option<PathBuf>,
}

impl CliSlicerBackend {
    pub fn new(binary: SlicerBinary) -> Self {
        Self {
            binary,
            probe_timeout: Duration::from_secs(DEFAULT_PROBE_TIMEOUT_SECS),
            default_timeout: Duration::from_secs(DEFAULT_SLICE_TIMEOUT_SECS),
            staging_root: None,
        }
    }

    pub fn discover(kind: SlicerKind, explicit_path: Option<&Path>) -> Result<Self, SlicerError> {
        let binary = crate::discovery::discover_slicer(kind, explicit_path)?;
        Ok(Self::new(binary))
    }

    pub fn with_probe_timeout(mut self, timeout: Duration) -> Self {
        self.probe_timeout = timeout;
        self
    }

    pub fn with_default_timeout(mut self, timeout: Duration) -> Self {
        self.default_timeout = timeout;
        self
    }

    pub fn with_staging_root(mut self, staging_root: PathBuf) -> Self {
        self.staging_root = Some(staging_root);
        self
    }

    pub fn binary(&self) -> &SlicerBinary {
        &self.binary
    }

    fn run_command(
        &self,
        argv: &[OsString],
        timeout: Duration,
        tmpdir_override: Option<&Path>,
    ) -> Result<CommandCapture, SlicerError> {
        let mut cmd = Command::new(&self.binary.path);
        cmd.args(argv);
        cmd.env_clear();

        for key in SUBPROCESS_ENV_ALLOWLIST {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        if let Some(tmp) = tmpdir_override {
            cmd.env("TMPDIR", tmp);
        }

        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn()?;
        let stdout_pipe = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("failed to capture slicer stdout pipe"))?;
        let stderr_pipe = child
            .stderr
            .take()
            .ok_or_else(|| io::Error::other("failed to capture slicer stderr pipe"))?;

        let stdout_buf = Arc::new(Mutex::new(Vec::new()));
        let stderr_buf = Arc::new(Mutex::new(Vec::new()));
        let stdout_buf_t = Arc::clone(&stdout_buf);
        let stderr_buf_t = Arc::clone(&stderr_buf);

        let stdout_handle = thread::spawn(move || {
            read_bounded_and_drain(stdout_pipe, stdout_buf_t, MAX_STDIO_CAPTURE_BYTES);
        });
        let stderr_handle = thread::spawn(move || {
            read_bounded_and_drain(stderr_pipe, stderr_buf_t, MAX_STDIO_CAPTURE_BYTES);
        });

        let deadline = Instant::now() + timeout;
        let poll_sleep = Duration::from_millis(CHILD_WAIT_POLL_INTERVAL_MS);

        let status = loop {
            match child.try_wait()? {
                Some(exit_status) => break exit_status,
                None => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        // Snapshot captured stderr without blocking on any grandchild holding the pipe FD open.
                        let stderr_bytes = snapshot_buffer(&stderr_buf);
                        return Err(SlicerError::Timeout {
                            timeout_secs: timeout.as_secs().max(1),
                            stderr_tail: String::from_utf8_lossy(&stderr_bytes).into_owned(),
                        });
                    }
                    thread::sleep(poll_sleep);
                }
            }
        };

        let _ = stdout_handle.join();
        let _ = stderr_handle.join();
        let stdout_bytes = snapshot_buffer(&stdout_buf);
        let stderr_bytes = snapshot_buffer(&stderr_buf);

        let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
        let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();

        if !status.success() {
            let exit_code = status.code();
            let signal = status.signal();
            if is_aqua_session_abort(exit_code, signal, &stderr) {
                return Err(SlicerError::AquaSessionUnavailable {
                    exit_code,
                    signal,
                    stderr_tail: stderr,
                    hint: "Run inside an active macOS Aqua GUI login session (not a headless SSH/launchd context without WindowServer access).".to_owned(),
                });
            }
            return Err(SlicerError::ProcessFailed {
                exit_code,
                signal,
                stderr_tail: stderr,
            });
        }

        Ok(CommandCapture { stdout, stderr })
    }
}

impl SlicerBackend for CliSlicerBackend {
    fn probe(&self) -> Result<SlicerProbe, SlicerError> {
        let version_argv = ArgvBuilder::new(BatchAction::Version).build()?;
        let capture = match self.run_command(&version_argv, self.probe_timeout, None) {
            Ok(out) => out,
            Err(SlicerError::ProcessFailed { .. }) => {
                let help_argv = ArgvBuilder::new(BatchAction::Help).build()?;
                self.run_command(&help_argv, self.probe_timeout, None)?
            }
            Err(other) => return Err(other),
        };

        let combined = if !capture.stdout.trim().is_empty() {
            capture.stdout
        } else {
            capture.stderr
        };

        let version = combined
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or("unknown")
            .to_owned();

        let detected_kind = match self.binary.kind {
            SlicerKind::Auto => {
                let lower = version.to_ascii_lowercase();
                if lower.contains("orca") {
                    SlicerKind::OrcaSlicer
                } else if lower.contains("bambu") {
                    SlicerKind::BambuStudio
                } else {
                    SlicerKind::Auto
                }
            }
            explicit => explicit,
        };

        Ok(SlicerProbe {
            kind: detected_kind,
            binary_path: self.binary.path.clone(),
            version,
        })
    }

    fn inspect_model(&self, model_path: &Path) -> Result<ModelInfo, SlicerError> {
        validate_existing_regular_file(model_path, "model_path")?;
        let argv = ArgvBuilder::new(BatchAction::Info)
            .input_models(vec![model_path.to_path_buf()])
            .build()?;
        let capture = self.run_command(&argv, self.probe_timeout, None)?;
        let raw_output = if !capture.stdout.trim().is_empty() {
            capture.stdout
        } else {
            capture.stderr
        };
        Ok(parse_model_info(model_path.to_path_buf(), raw_output))
    }

    fn slice(&self, request: &SliceRequest) -> Result<SliceOutput, SlicerError> {
        let started = Instant::now();

        if request.input_models.is_empty() {
            return Err(SlicerError::InvalidArgument {
                field: "input_models",
                reason: "at least one input model is required".to_owned(),
            });
        }
        for model in &request.input_models {
            validate_existing_regular_file(model, "input_models")?;
        }
        for settings in &request.settings_files {
            validate_existing_regular_file(settings, "settings_files")?;
        }
        for filament in &request.filament_files {
            validate_existing_regular_file(filament, "filament_files")?;
        }
        if let Some(ref data_dir) = request.data_dir {
            validate_safe_arg_path(data_dir, "data_dir")?;
            let meta = fs::symlink_metadata(data_dir).map_err(|err| SlicerError::InvalidPath {
                path: data_dir.clone(),
                reason: format!("unable to stat data_dir: {err}"),
            })?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(SlicerError::InvalidPath {
                    path: data_dir.clone(),
                    reason: "data_dir must be a non-symlink directory".to_owned(),
                });
            }
        }
        validate_output_destination(&request.output_path)?;

        let staging_base = request
            .staging_root
            .as_deref()
            .or(self.staging_root.as_deref());
        let staging_dir = StagingDir::create(staging_base)?;

        let export_filename = request
            .output_path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|name| validate_export_filename(name).is_ok())
            .unwrap_or(DEFAULT_EXPORT_FILENAME)
            .to_owned();

        let mut builder = ArgvBuilder::new(BatchAction::SliceAndExport {
            plate_target: request.plate_target,
            export_filename: export_filename.clone(),
        })
        .output_dir(staging_dir.path().to_path_buf())
        .input_models(request.input_models.clone())
        .ensure_on_bed(request.ensure_on_bed)
        .allow_newer_file(request.allow_newer_file);

        if let Some(ref data_dir) = request.data_dir {
            builder = builder.data_dir(data_dir.clone());
        }
        if !request.settings_files.is_empty() {
            builder = builder.load_settings(request.settings_files.clone());
        }
        if !request.filament_files.is_empty() {
            builder = builder.load_filaments(request.filament_files.clone());
        }
        if !request.filament_ids.is_empty() {
            builder = builder.load_filament_ids(request.filament_ids.clone());
        }
        if let Some(ref bed_type) = request.bed_type {
            builder = builder.curr_bed_type(bed_type.clone());
        }
        if let Some(orient) = request.orient {
            builder = builder.orient(orient);
        }
        if let Some(arrange) = request.arrange {
            builder = builder.arrange(arrange);
        }

        let argv = builder.build()?;
        let timeout = request.timeout.unwrap_or(self.default_timeout);
        let _capture = self.run_command(&argv, timeout, Some(staging_dir.path()))?;

        let staged_output = staging_dir.path().join(&export_filename);
        let staged_meta = fs::symlink_metadata(&staged_output).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                SlicerError::OutputMissing {
                    expected: staged_output.clone(),
                }
            } else {
                SlicerError::Io(err)
            }
        })?;
        if staged_meta.file_type().is_symlink() || !staged_meta.is_file() {
            return Err(SlicerError::InvalidPath {
                path: staged_output,
                reason: "staged slicer output must be a regular non-symlink file".to_owned(),
            });
        }

        let manifest = inspect_3mf_with_options(
            &staged_output,
            &InspectOptions {
                verify_md5: request.verify_md5,
                ..InspectOptions::default()
            },
        )?;

        move_staged_output_atomically(&staged_output, &request.output_path)?;

        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(SliceOutput {
            output_path: request.output_path.clone(),
            manifest,
            duration_ms,
            slicer_kind: self.binary.kind,
        })
    }
}

struct CommandCapture {
    stdout: String,
    stderr: String,
}

fn read_bounded_and_drain<R: Read>(mut reader: R, dest: Arc<Mutex<Vec<u8>>>, max_bytes: usize) {
    let mut buf = [0u8; STDIO_READ_CHUNK_BYTES];
    let mut captured_len: usize = 0;
    loop {
        match reader.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if captured_len < max_bytes {
                    let remaining = max_bytes.saturating_sub(captured_len);
                    let take_n = remaining.min(n);
                    if let Ok(mut guard) = dest.lock() {
                        guard.extend_from_slice(&buf[..take_n]);
                    }
                    captured_len = captured_len.saturating_add(take_n);
                }
            }
        }
    }
}

fn snapshot_buffer(buf: &Arc<Mutex<Vec<u8>>>) -> Vec<u8> {
    buf.lock().map(|guard| guard.clone()).unwrap_or_default()
}

fn is_aqua_session_abort(exit_code: Option<i32>, signal: Option<i32>, stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    let aqua_signatures = [
        "windowserver",
        "cgs_require_init",
        "kcgerrorfailure",
        "nsinternalinconsistencyexception",
        "_registerapplication",
        "aqua session",
        "lsopenurlswithrole",
        "failed to initialize gui",
        "wxapp",
        "cgconnection",
    ];
    if aqua_signatures.iter().any(|sig| lower.contains(sig)) {
        return true;
    }

    let aborted = signal == Some(MACOS_SIGABRT) || exit_code == Some(EXIT_CODE_SIGABRT);
    aborted
        && (lower.contains("cocoa")
            || lower.contains("nswindow")
            || lower.contains("quartz")
            || lower.contains("display"))
}

fn validate_safe_arg_path(path: &Path, field: &'static str) -> Result<(), SlicerError> {
    if path.as_os_str().is_empty() {
        return Err(SlicerError::InvalidArgument {
            field,
            reason: "path must not be empty".to_owned(),
        });
    }
    if has_control_or_nul(path.as_os_str()) {
        return Err(SlicerError::InvalidArgument {
            field,
            reason: "path contains NUL or control characters".to_owned(),
        });
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(SlicerError::InvalidArgument {
            field,
            reason: "path must not contain '..' traversal".to_owned(),
        });
    }
    Ok(())
}

fn join_semicolon_paths(paths: &[PathBuf], field: &'static str) -> Result<OsString, SlicerError> {
    let mut joined = OsString::new();
    for (idx, path) in paths.iter().enumerate() {
        validate_safe_arg_path(path, field)?;
        if path.as_os_str().as_encoded_bytes().contains(&b';') {
            return Err(SlicerError::InvalidArgument {
                field,
                reason: "semicolon-delimited profile path must not contain ';'".to_owned(),
            });
        }
        if idx > 0 {
            joined.push(";");
        }
        joined.push(path.as_os_str());
    }
    Ok(joined)
}

fn join_filament_ids(ids: &[String]) -> Result<String, SlicerError> {
    let mut out = String::new();
    for (idx, id) in ids.iter().enumerate() {
        if id.trim().is_empty()
            || id.starts_with('-')
            || id.contains(',')
            || id.contains(';')
            || has_control_or_nul(OsStr::new(id))
        {
            return Err(SlicerError::InvalidArgument {
                field: "load_filament_ids",
                reason: format!("invalid filament ID '{id}'"),
            });
        }
        if idx > 0 {
            out.push(',');
        }
        out.push_str(id);
    }
    Ok(out)
}

fn validate_export_filename(name: &str) -> Result<(), SlicerError> {
    if name.is_empty()
        || name.starts_with('-')
        || name.contains('/')
        || name.contains('\\')
        || has_control_or_nul(OsStr::new(name))
    {
        return Err(SlicerError::InvalidArgument {
            field: "export_filename",
            reason: format!("export filename must be a plain filename, got '{name}'"),
        });
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(SlicerError::InvalidArgument {
            field: "export_filename",
            reason: format!("export filename must be a single path component, got '{name}'"),
        }),
    }
}

fn validate_existing_regular_file(path: &Path, field: &'static str) -> Result<(), SlicerError> {
    validate_safe_arg_path(path, field)?;
    let meta = fs::symlink_metadata(path).map_err(|err| SlicerError::InvalidPath {
        path: path.to_path_buf(),
        reason: format!("unable to stat {field}: {err}"),
    })?;
    if meta.file_type().is_symlink() {
        return Err(SlicerError::InvalidPath {
            path: path.to_path_buf(),
            reason: format!("{field} must not be a symlink"),
        });
    }
    if !meta.is_file() {
        return Err(SlicerError::InvalidPath {
            path: path.to_path_buf(),
            reason: format!("{field} must be a regular file"),
        });
    }
    Ok(())
}

fn validate_output_destination(path: &Path) -> Result<(), SlicerError> {
    validate_safe_arg_path(path, "output_path")?;
    if path.file_name().is_none() {
        return Err(SlicerError::InvalidPath {
            path: path.to_path_buf(),
            reason: "output_path must include a filename".to_owned(),
        });
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(SlicerError::InvalidPath {
            path: path.to_path_buf(),
            reason: "output_path must not be a symlink".to_owned(),
        });
    }
    let parent = path.parent().ok_or_else(|| SlicerError::InvalidPath {
        path: path.to_path_buf(),
        reason: "output_path must have a parent directory".to_owned(),
    })?;
    let parent_meta = fs::symlink_metadata(parent).map_err(|err| SlicerError::InvalidPath {
        path: parent.to_path_buf(),
        reason: format!("output parent directory unavailable: {err}"),
    })?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(SlicerError::InvalidPath {
            path: parent.to_path_buf(),
            reason: "output parent directory must be a non-symlink directory".to_owned(),
        });
    }
    Ok(())
}

struct StagingDir {
    path: PathBuf,
}

impl StagingDir {
    fn create(explicit_root: Option<&Path>) -> Result<Self, SlicerError> {
        let base = if let Some(root) = explicit_root {
            validate_safe_arg_path(root, "staging_root")?;
            let meta = fs::symlink_metadata(root).map_err(|err| SlicerError::InvalidPath {
                path: root.to_path_buf(),
                reason: format!("staging_root unavailable: {err}"),
            })?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(SlicerError::InvalidPath {
                    path: root.to_path_buf(),
                    reason: "staging_root must be a non-symlink directory".to_owned(),
                });
            }
            root.to_path_buf()
        } else if let Some(darwin_tmp) = std::env::var_os("DARWIN_USER_TEMP_DIR") {
            PathBuf::from(darwin_tmp)
        } else {
            std::env::temp_dir()
        };

        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);

        for _ in 0..MAX_STAGING_DIR_ATTEMPTS {
            let seq = STAGING_SEQ.fetch_add(1, Ordering::SeqCst);
            let candidate = base.join(format!("owo-print-stage-{pid}-{nanos}-{seq}"));
            match DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(SlicerError::Io(err)),
            }
        }

        Err(SlicerError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "exhausted attempts to create unique 0700 staging directory",
        )))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

fn move_staged_output_atomically(staged: &Path, destination: &Path) -> Result<(), SlicerError> {
    fs::set_permissions(staged, Permissions::from_mode(0o600))?;

    match fs::rename(staged, destination) {
        Ok(()) => Ok(()),
        Err(err)
            if err.kind() == io::ErrorKind::CrossesDevices
                || err.raw_os_error() == Some(MACOS_EXDEV_ERRNO) =>
        {
            let parent = destination
                .parent()
                .ok_or_else(|| SlicerError::InvalidPath {
                    path: destination.to_path_buf(),
                    reason: "destination has no parent directory".to_owned(),
                })?;
            let pid = std::process::id();
            let seq = STAGING_SEQ.fetch_add(1, Ordering::SeqCst);
            let sibling_tmp = parent.join(format!(".owo-print-atomic-{pid}-{seq}.tmp"));

            let mut dst_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&sibling_tmp)?;
            let mut guard = TempFileGuard::new(sibling_tmp.clone());

            let mut src_file = File::open(staged)?;
            io::copy(&mut src_file, &mut dst_file)?;
            dst_file.sync_all()?;
            drop(dst_file);

            fs::rename(&sibling_tmp, destination)?;
            guard.disarm();
            Ok(())
        }
        Err(err) => Err(SlicerError::Io(err)),
    }
}

fn parse_model_info(input_path: PathBuf, raw_output: String) -> ModelInfo {
    let mut size_x: Option<f64> = None;
    let mut size_y: Option<f64> = None;
    let mut size_z: Option<f64> = None;
    let mut volume_cm3: Option<f64> = None;
    let mut triangle_count: Option<u64> = None;
    let mut manifold: Option<bool> = None;

    for raw_line in raw_output.lines() {
        let line = raw_line.trim();
        let Some((lhs, rhs)) = line.split_once('=').or_else(|| line.split_once(':')) else {
            continue;
        };
        let key = lhs.trim().to_ascii_lowercase();
        let val = rhs.trim();

        match key.as_str() {
            "size_x" => size_x = val.parse::<f64>().ok().filter(|v| v.is_finite()),
            "size_y" => size_y = val.parse::<f64>().ok().filter(|v| v.is_finite()),
            "size_z" => size_z = val.parse::<f64>().ok().filter(|v| v.is_finite()),
            "volume" => volume_cm3 = val.parse::<f64>().ok().filter(|v| v.is_finite()),
            "number_of_facets" | "facets" | "triangles" => {
                triangle_count = val.parse::<u64>().ok();
            }
            "manifold" => {
                manifold = match val.to_ascii_lowercase().as_str() {
                    "yes" | "true" | "1" => Some(true),
                    "no" | "false" | "0" => Some(false),
                    _ => None,
                };
            }
            _ => {}
        }
    }

    let bounding_box_mm = match (size_x, size_y, size_z) {
        (Some(x), Some(y), Some(z)) => Some([x, y, z]),
        _ => None,
    };

    ModelInfo {
        input_path,
        raw_output,
        bounding_box_mm,
        volume_cm3,
        triangle_count,
        manifold,
    }
}

/// Deterministic in-memory mock backend compiled only under `test` or `--features sim`.
#[cfg(any(test, feature = "sim"))]
#[derive(Debug)]
pub struct MockSlicerBackend {
    probe: SlicerProbe,
    model_info: ModelInfo,
    manifest: SlicedArchiveManifest,
    recorded_requests: std::sync::Mutex<Vec<SliceRequest>>,
}

#[cfg(any(test, feature = "sim"))]
impl MockSlicerBackend {
    pub fn new(probe: SlicerProbe, model_info: ModelInfo, manifest: SlicedArchiveManifest) -> Self {
        Self {
            probe,
            model_info,
            manifest,
            recorded_requests: std::sync::Mutex::new(Vec::new()),
        }
    }

    pub fn recorded_requests(&self) -> Result<Vec<SliceRequest>, SlicerError> {
        let guard = self
            .recorded_requests
            .lock()
            .map_err(|_| SlicerError::ProcessFailed {
                exit_code: None,
                signal: None,
                stderr_tail: "mock request log poisoned".to_owned(),
            })?;
        Ok(guard.clone())
    }
}

#[cfg(any(test, feature = "sim"))]
impl SlicerBackend for MockSlicerBackend {
    fn probe(&self) -> Result<SlicerProbe, SlicerError> {
        Ok(self.probe.clone())
    }

    fn inspect_model(&self, model_path: &Path) -> Result<ModelInfo, SlicerError> {
        let mut info = self.model_info.clone();
        info.input_path = model_path.to_path_buf();
        Ok(info)
    }

    fn slice(&self, request: &SliceRequest) -> Result<SliceOutput, SlicerError> {
        let mut guard = self
            .recorded_requests
            .lock()
            .map_err(|_| SlicerError::ProcessFailed {
                exit_code: None,
                signal: None,
                stderr_tail: "mock request log poisoned".to_owned(),
            })?;
        guard.push(request.clone());

        Ok(SliceOutput {
            output_path: request.output_path.clone(),
            manifest: self.manifest.clone(),
            duration_ms: 1,
            slicer_kind: self.probe.kind,
        })
    }
}
