// SPDX-License-Identifier: Apache-2.0

//! `build123d` CAD input resolution (STEP/STL files and `owo-hardware` manifests), confined path
//! resolution, and the pre-slice build-volume fit check.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use owo_print_core::PrinterModel;
use serde::{Deserialize, Serialize};

use crate::backend::{
    run_bounded, validate_existing_non_symlink_dir, validate_existing_regular_file,
};
use crate::discovery::{has_control_or_nul, validate_slicer_executable};
use crate::error::{PlateError, SlicerError};
use crate::model_settings::audit_3mf;

/// Maximum accepted size of a CAD manifest; real owo-hardware manifests are a few KiB, so
/// 1 MiB only bounds memory against a hostile file.
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

/// Printable volume `[x, y, z]` in millimeters for a model; `None` when unknown (fit fails closed).
///
/// H2C/H2D use the region both nozzles reach (the left nozzle tops out at 320 mm). This is
/// the fallback when no machine preset is given; a machine preset's printable volume wins.
#[must_use]
pub fn build_volume_mm(model: &PrinterModel) -> Option<[f64; 3]> {
    match model {
        PrinterModel::H2C | PrinterModel::H2D => Some([300.0, 320.0, 320.0]),
        PrinterModel::X1C
        | PrinterModel::X1E
        | PrinterModel::P1S
        | PrinterModel::P1P
        | PrinterModel::A1 => Some([256.0, 256.0, 256.0]),
        PrinterModel::A1Mini => Some([180.0, 180.0, 180.0]),
        PrinterModel::Unknown(_) => None,
    }
}

/// Wraps an I/O error with the path it happened on.
fn io_at(path: &Path) -> impl FnOnce(io::Error) -> PlateError + '_ {
    move |source| PlateError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// `owo-hardware` MCAD manifest (`mcad-manifest.json` or `pcbway-cnc-manifest.json`).
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct McadManifest {
    /// Listed parts; unknown manifest fields are ignored.
    pub parts: Vec<McadPart>,
}

/// One manifest part in either `owo-hardware` manifest shape; other fields are ignored.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct McadPart {
    /// Part number (e.g. `OWO-PAD-COUPON-001`).
    pub part_number: String,
    /// Part folder relative to the manifest (`pcbway-cnc-manifest.json` shape).
    pub folder: Option<String>,
    /// Exported bounding envelope `[x, y, z]` in millimeters.
    pub envelope_mm: [f64; 3],
    /// STEP path relative to the manifest (`mcad-manifest.json` shape).
    pub step_relpath: Option<String>,
    /// STL path relative to the manifest (`mcad-manifest.json` shape).
    pub stl_relpath: Option<String>,
}

impl McadPart {
    /// STEP relpath: explicit, else `<folder>/<part_number>.step`.
    fn step_path(&self) -> Option<String> {
        self.step_relpath.clone().or_else(|| {
            self.folder
                .as_ref()
                .map(|f| format!("{f}/{}.step", self.part_number))
        })
    }

    /// STL relpath: explicit, else `<folder>/<part_number>.stl`.
    fn stl_path(&self) -> Option<String> {
        self.stl_relpath.clone().or_else(|| {
            self.folder
                .as_ref()
                .map(|f| format!("{f}/{}.stl", self.part_number))
        })
    }
}

impl McadManifest {
    /// Reads and parses a manifest from a regular, non-symlink, size-capped file.
    pub fn load(path: &Path) -> Result<Self, PlateError> {
        let bytes = read_capped_file(path, MAX_MANIFEST_BYTES)?;
        serde_json::from_slice(&bytes).map_err(|err| PlateError::ManifestParse {
            path: path.to_path_buf(),
            detail: err.to_string(),
        })
    }
}

/// One CAD input for a plate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CadInput {
    /// A `.step` / `.stp` file.
    StepFile(PathBuf),
    /// An `.stl` file.
    StlFile(PathBuf),
    /// A `.3mf` model, e.g. a multi-body assembly for per-part filaments.
    ThreeMfFile(PathBuf),
    /// A part listed in an `owo-hardware` manifest.
    ManifestPart {
        /// Manifest path; relpaths are confined to its directory.
        manifest: PathBuf,
        /// Part number to resolve.
        part_number: String,
    },
}

/// A resolved, validated CAD part ready to slice.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ResolvedPart {
    /// Part number (manifest) or file stem (direct file).
    pub part_number: String,
    /// Canonical model path handed to the slicer.
    pub path: PathBuf,
    /// Envelope `[x, y, z]` in millimeters, when known.
    pub envelope_mm: Option<[f64; 3]>,
    /// Canonical STL alternative for a STEP part, when present.
    pub stl_fallback: Option<PathBuf>,
}

/// CAD file role, derived from the extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CadKind {
    /// `.step` / `.stp`.
    Step,
    /// `.stl`.
    Stl,
    /// `.3mf`.
    ThreeMf,
}

/// Classifies a path by its (case-insensitive) extension.
fn cad_kind(path: &Path) -> Option<CadKind> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "step" | "stp" => Some(CadKind::Step),
        "stl" => Some(CadKind::Stl),
        // An already-sliced plate is not a CAD input.
        "3mf" if !is_gcode_3mf(path) => Some(CadKind::ThreeMf),
        _ => None,
    }
}

/// Whether `path` names a sliced `.gcode.3mf`.
fn is_gcode_3mf(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().ends_with(".gcode.3mf"))
}

/// Whether `path` is a `.3mf` CAD model (not a sliced `.gcode.3mf`).
pub(crate) fn is_3mf(path: &Path) -> bool {
    cad_kind(path) == Some(CadKind::ThreeMf)
}

/// Requires `path` to carry an extension of the expected kind.
fn require_kind(path: &Path, kind: CadKind) -> Result<(), PlateError> {
    if cad_kind(path) == Some(kind) {
        Ok(())
    } else {
        Err(PlateError::UnsupportedExtension {
            path: path.to_path_buf(),
        })
    }
}

/// Builds a [`PlateError::UnsafePath`].
fn unsafe_path(path: &Path, reason: &str) -> PlateError {
    PlateError::UnsafePath {
        path: path.to_path_buf(),
        reason: reason.to_owned(),
    }
}

/// Requires `path` to be an existing regular file that is not itself a symlink.
fn require_regular_file(path: &Path) -> Result<(), PlateError> {
    let meta = fs::symlink_metadata(path).map_err(io_at(path))?;
    if meta.file_type().is_symlink() {
        return Err(unsafe_path(path, "symlinks are not followed"));
    }
    if !meta.is_file() {
        return Err(unsafe_path(path, "not a regular file"));
    }
    Ok(())
}

/// Reads a regular non-symlink file, rejecting anything larger than `max_bytes`.
///
/// The type and size checks run on the opened handle, so a leaf swapped after any earlier
/// path check is still refused: `O_NOFOLLOW` fails a symlinked leaf (parent dirs are the
/// caller's to confine) and `O_NONBLOCK` keeps a FIFO from blocking the open.
pub(crate) fn read_capped_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, PlateError> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|err| match err.raw_os_error() {
            Some(libc::ELOOP) => unsafe_path(path, "symlinks are not followed"),
            _ => io_at(path)(err),
        })?;
    let meta = file.metadata().map_err(io_at(path))?;
    if !meta.is_file() {
        return Err(unsafe_path(path, "not a regular file"));
    }
    let too_large = || PlateError::FileTooLarge {
        path: path.to_path_buf(),
        max_bytes,
    };
    if meta.len() > max_bytes {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    // One byte past the cap is read, so a file that grew since the fstat is still caught.
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(io_at(path))?;
    if !u64::try_from(bytes.len()).is_ok_and(|len| len <= max_bytes) {
        return Err(too_large());
    }
    Ok(bytes)
}

/// Resolves `relpath` under `root`, rejecting traversal, absolute paths, control characters,
/// symlinked leaves, non-regular files, and canonical escapes through symlinked directories.
pub fn resolve_confined(root: &Path, relpath: &str) -> Result<PathBuf, PlateError> {
    let rel = Path::new(relpath);
    if relpath.is_empty() || has_control_or_nul(rel.as_os_str()) {
        return Err(unsafe_path(rel, "empty or contains control characters"));
    }
    let odd_segment = relpath
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..");
    if odd_segment || !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(unsafe_path(
            rel,
            "must be a plain relative path without '..' or '.'",
        ));
    }
    let root = fs::canonicalize(root).map_err(io_at(root))?;
    let candidate = root.join(rel);
    let leaf = fs::symlink_metadata(&candidate).map_err(io_at(&candidate))?;
    if leaf.file_type().is_symlink() {
        return Err(unsafe_path(&candidate, "symlinks are not followed"));
    }
    let canonical = fs::canonicalize(&candidate).map_err(io_at(&candidate))?;
    if !canonical.starts_with(&root) {
        return Err(unsafe_path(&candidate, "escapes the manifest root"));
    }
    require_regular_file(&canonical)?;
    Ok(canonical)
}

/// Resolves an optional STL fallback; a missing file means no fallback, anything unsafe still fails.
fn resolve_fallback(root: &Path, relpath: Option<String>) -> Result<Option<PathBuf>, PlateError> {
    let Some(relpath) = relpath else {
        return Ok(None);
    };
    match resolve_confined(root, &relpath) {
        Ok(path) => require_kind(&path, CadKind::Stl).map(|()| Some(path)),
        Err(PlateError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Validates a directly supplied CAD file and returns its canonical path.
fn resolve_direct(path: &Path, kind: CadKind) -> Result<ResolvedPart, PlateError> {
    if has_control_or_nul(path.as_os_str()) {
        return Err(unsafe_path(path, "contains control characters"));
    }
    require_kind(path, kind)?;
    require_regular_file(path)?;
    let canonical = fs::canonicalize(path).map_err(io_at(path))?;
    let part_number = canonical
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| unsafe_path(path, "file name is not UTF-8"))?
        .to_owned();
    Ok(ResolvedPart {
        part_number,
        path: canonical,
        envelope_mm: None,
        stl_fallback: None,
    })
}

impl CadInput {
    /// Resolves this input to a validated, canonical model path.
    ///
    /// A direct file keeps its stem as part number and has no envelope. A manifest part takes
    /// its STEP (else STL) relpath under the manifest dir, its envelope, and an STL fallback
    /// when one exists. Fails with `UnsupportedExtension`, `UnsafePath`, `PartNotFound`,
    /// `ManifestParse`, `FileTooLarge` or `Io`.
    pub fn resolve(&self) -> Result<ResolvedPart, PlateError> {
        match self {
            Self::StepFile(path) => resolve_direct(path, CadKind::Step),
            Self::StlFile(path) => resolve_direct(path, CadKind::Stl),
            Self::ThreeMfFile(path) => {
                let part = resolve_direct(path, CadKind::ThreeMf)?;
                audit_3mf(&part.path)?;
                Ok(part)
            }
            Self::ManifestPart {
                manifest,
                part_number,
            } => {
                let parsed = McadManifest::load(manifest)?;
                let part = parsed
                    .parts
                    .iter()
                    .find(|p| &p.part_number == part_number)
                    .ok_or_else(|| PlateError::PartNotFound {
                        part_number: part_number.clone(),
                    })?;
                let root = manifest
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                let (path, stl_fallback) = match (part.step_path(), part.stl_path()) {
                    (Some(step), stl) => {
                        let path = resolve_confined(root, &step)?;
                        require_kind(&path, CadKind::Step)?;
                        (path, resolve_fallback(root, stl)?)
                    }
                    (None, Some(stl)) => {
                        let path = resolve_confined(root, &stl)?;
                        require_kind(&path, CadKind::Stl)?;
                        (path, None)
                    }
                    (None, None) => {
                        return Err(PlateError::ManifestParse {
                            path: manifest.clone(),
                            detail: format!("part '{part_number}' lists no STEP or STL file"),
                        });
                    }
                };
                Ok(ResolvedPart {
                    part_number: part.part_number.clone(),
                    path,
                    envelope_mm: Some(part.envelope_mm),
                    stl_fallback,
                })
            }
        }
    }
}

/// Checks a part envelope against the build volume axis by axis (exported orientation is kept).
///
/// Fails with `InvalidDimensions` on a non-finite or negative value, or `ExceedsBuildVolume`
/// when any axis is larger.
pub fn check_build_volume(
    part: &str,
    envelope_mm: [f64; 3],
    volume_mm: [f64; 3],
) -> Result<(), PlateError> {
    let sane = |d: &f64| d.is_finite() && *d >= 0.0;
    if !envelope_mm.iter().chain(volume_mm.iter()).all(sane) {
        return Err(PlateError::InvalidDimensions {
            part: part.to_owned(),
            envelope_mm,
            volume_mm,
        });
    }
    if envelope_mm.iter().zip(volume_mm.iter()).any(|(e, v)| e > v) {
        return Err(PlateError::ExceedsBuildVolume {
            part: part.to_owned(),
            envelope_mm,
            volume_mm,
        });
    }
    Ok(())
}

/// Default wall-clock bound for one `build123d` script run (300 seconds).
///
/// Matches the default slice timeout; exporting a print-sized part takes seconds, so this
/// only stops a hung script.
pub const DEFAULT_BUILD_TIMEOUT_SECS: u64 = 300;

/// Runs a `build123d` script on a local Python interpreter to regenerate STEP/STL exports.
///
/// The interpreter must be the real executable: a symlink (a default virtualenv's
/// `bin/python3`) is refused, and resolving it would drop the venv's packages, so use
/// `python3 -m venv --copies` or a real install path.
#[derive(Debug, Clone)]
pub struct Build123dRunner {
    /// Canonical, validated interpreter.
    python: PathBuf,
    /// Wall-clock bound; the interpreter is killed and reaped past it.
    timeout: Duration,
}

impl Build123dRunner {
    /// Validates `python` like a slicer binary (no symlink, executable, not world-writable,
    /// parent not world-writable); the timeout starts at `DEFAULT_BUILD_TIMEOUT_SECS`.
    pub fn new(python: &Path) -> Result<Self, SlicerError> {
        Ok(Self {
            python: validate_slicer_executable(python)?,
            timeout: Duration::from_secs(DEFAULT_BUILD_TIMEOUT_SECS),
        })
    }

    /// Replaces the wall-clock timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Runs `<python> -B <script> <out_dir>` with cwd and `TMPDIR` set to `out_dir` and only
    /// `HOME`, `LANG` and `LC_ALL` kept from the environment.
    ///
    /// `script` must be a regular, non-symlink `.py` file without `..`, not group/world
    /// writable, in a directory that is not world-writable; `out_dir` a
    /// non-symlink directory with no group/world write bits. Both are passed canonical, so
    /// neither can read as a Python option. Fails with `InvalidPath` / `InvalidArgument`
    /// before spawning, `Timeout`, or `ProcessFailed` with the bounded stderr tail.
    pub fn run(&self, script: &Path, out_dir: &Path) -> Result<(), SlicerError> {
        validate_existing_regular_file(script, "build_script")?;
        if script.extension().and_then(|e| e.to_str()) != Some("py") {
            return Err(SlicerError::InvalidPath {
                path: script.to_path_buf(),
                reason: "build_script must be a .py file".to_owned(),
            });
        }
        // Anyone else who can rewrite the script, or plant a module beside it, runs code as us.
        let dir = script
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        for (path, mask) in [(script, 0o022), (dir, 0o002)] {
            let meta = fs::metadata(path).map_err(|err| SlicerError::InvalidPath {
                path: path.to_path_buf(),
                reason: format!("unable to stat: {err}"),
            })?;
            if meta.permissions().mode() & mask != 0 {
                return Err(SlicerError::InvalidPath {
                    path: path.to_path_buf(),
                    reason: "build_script and its directory must not be writable by others"
                        .to_owned(),
                });
            }
        }
        validate_existing_non_symlink_dir(out_dir, "build_out_dir", true)?;
        let canonical = |path: &Path| {
            fs::canonicalize(path).map_err(|err| SlicerError::InvalidPath {
                path: path.to_path_buf(),
                reason: format!("unable to canonicalize: {err}"),
            })
        };
        let (script, out_dir) = (canonical(script)?, canonical(out_dir)?);
        let mut env: Vec<(&str, OsString)> = ["HOME", "LANG", "LC_ALL"]
            .into_iter()
            .filter_map(|key| std::env::var_os(key).map(|val| (key, val)))
            .collect();
        env.push(("TMPDIR", out_dir.clone().into_os_string()));
        // -B: no __pycache__ beside the script or its imports.
        let argv = [
            OsString::from("-B"),
            script.into_os_string(),
            out_dir.clone().into_os_string(),
        ];
        run_bounded(&self.python, &argv, &env, Some(&out_dir), self.timeout).map(|_| ())
    }
}
