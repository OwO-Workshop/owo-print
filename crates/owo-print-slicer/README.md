# `owo-print-slicer`

Pure-Rust local headless slicing engine wrapper (`OrcaSlicer` / `BambuStudio` CLI) and hardened `.3mf` archive metadata/thumbnail inspector for **OwO Print** (`aarch64-apple-darwin`).

## Seams

- **Slicer binary discovery (`discovery.rs`):** `discover_slicer` / `discover_slicer_with` resolves `OWO_PRINT_SLICER_BIN`, `/Applications/*.app`, and `~/Applications/*.app` fail-closed (no symlinks, no `..`, executable, non-world-writable binary and parent directory).
- **Subprocess boundary (`backend.rs`):** `SlicerBackend` trait (`probe`, `inspect_model`, `slice`) with two implementations selected at build time:
  - `CliSlicerBackend` (real local subprocess via `Command::new` explicit argv arrays, `--` separator, `env_clear()` allowlist, owned `0700` RAII staging directory, bounded 64 KiB rolling stderr tail, wall-clock timeout, macOS Aqua/WindowServer abort classification, and atomic `0600` output placement).
  - `MockSlicerBackend` (`#[cfg(any(test, feature = "sim"))]`, deterministic in-memory sim for downstream tests).
- **CAD inputs (`cad.rs`):** `CadInput` / `McadManifest` resolve STEP/STL parts and `owo-hardware` manifests through `resolve_confined` (no `..`, no symlinks, capped reads); `check_build_volume` fit-checks envelopes; `Build123dRunner` runs a `build123d` build script with a timeout.
- **Process groups (`pgroup.rs`):** slicer and build-script children run in their own process group, `SIGKILL`ed as a group on timeout, with terminating signals forwarded; the crate's only `unsafe` (`libc` calls).
- **Slicer presets (`profiles.rs`):** `load_preset` refuses symlinked (`O_NOFOLLOW`, checked on the open handle), non-regular, oversize, non-string, `post_process` / `*_gcode`, and control- or bidi-character names; `check_presets` returns `CheckedPresets`, private `0600` copies of the checked bytes in a `0700` dir under the backend's `staging_root` (platform temp dir when unset), which the slicer gets in place of the originals.
- **Per-part filaments (`model_settings.rs`):** `build_objects` / `model_settings_config` / `stage_with_model_settings` write `Metadata/model_settings.config` into a private copy of an audited `.3mf`; `PartFilament` object names refuse the same control and bidi characters as preset names.
- **Slot planning (`vortek.rs`):** `plate_filaments` and `plan_filament_slots` map a sliced plate's filaments onto the H2C Vortek rack, H2D or single-nozzle `PrinterToolheadTopology` and loaded AMS trays; pure and deterministic.
- **Workflow (`workflow.rs`):** `PlateWorkflow::run` turns a `CadToPlateRequest` into a `PrintJobPlan`: check presets, resolve and fit parts, slice once (optional STL fallback), check the one plate, plan slots. It never talks to a printer.
- **Archive inspection (`inspect.rs`):** `inspect_3mf` / `inspect_3mf_with_options` / `inspect_3mf_reader` enforces zip-bomb, compression-ratio, entry-count, duplicate-entry, path-traversal, symlink, XML DOCTYPE/depth, PNG header/dimension, streaming 64 KiB G-code header, and streaming MD5 verification invariants.
