# `owo-print-slicer`

Pure-Rust local headless slicing engine wrapper (`OrcaSlicer` / `BambuStudio` CLI) and hardened `.3mf` archive metadata/thumbnail inspector for **OwO Print** (`aarch64-apple-darwin`).

## Seams

- **Slicer binary discovery (`discovery.rs`):** `discover_slicer` / `discover_slicer_with` resolves `OWO_PRINT_SLICER_BIN`, `/Applications/*.app`, and `~/Applications/*.app` fail-closed (no symlinks, no `..`, executable, non-world-writable binary and parent directory).
- **Subprocess boundary (`backend.rs`):** `SlicerBackend` trait (`probe`, `inspect_model`, `slice`) with two implementations selected at build time:
  - `CliSlicerBackend` (real local subprocess via `Command::new` explicit argv arrays, `--` separator, `env_clear()` allowlist, owned `0700` RAII staging directory, bounded 64 KiB rolling stderr tail, wall-clock timeout, macOS Aqua/WindowServer abort classification, and atomic `0600` output placement).
  - `MockSlicerBackend` (`#[cfg(any(test, feature = "sim"))]`, deterministic in-memory sim for downstream tests).
- **Archive inspection (`inspect.rs`):** `inspect_3mf` / `inspect_3mf_with_options` / `inspect_3mf_reader` enforces zip-bomb, compression-ratio, entry-count, duplicate-entry, path-traversal, symlink, XML DOCTYPE/depth, PNG header/dimension, streaming 64 KiB G-code header, and streaming MD5 verification invariants.
