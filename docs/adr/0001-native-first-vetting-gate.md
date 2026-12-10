# ADR-0001: Native-First Vetting Gate & Structural Override Ratchet

- **Status:** Accepted
- **Date:** 2026-12-10
- **Scope:** `OwO-Workshop/owo-print` (`crates/*/src/`, `scripts/`, `.github/workflows/`)

## Context

An audit of `owo-print` identified four classes of structural bloat and safety debt:

1. **Hand-rolled duplicates of already-pinned workspace crates:**
   - `crates/owo-print-bambu/src/camera/rtsps.rs` hand-rolls 134 LOC of RFC 1321 MD5 despite `md-5 = "=0.10.6"` already pinned in `Cargo.toml`.
   - `crates/owo-print-cli/src/terminal_bridge.rs` hand-rolls 98 LOC of raw `unsafe extern "C"` CoreFoundation FFI (`CFString*`, `CFNumber*`, `CFRelease`) despite `core-foundation = "=0.10.1"` already pinned in `Cargo.toml`.
2. **God-files that hinder review and testing:**
   - `crates/owo-print-bambu/src/camera/rtsps.rs` (2,679 LOC) mixes RTSP auth, SDP parsing, RTP depacketization, VideoToolbox/H.264 decoding, and TLS session state.
   - `crates/owo-print-cli/src/service.rs` (2,482 LOC) mixes fleet lifecycle, MCP tool dispatch, camera workers, and daemon state management.
3. **Uncontained `unsafe` surface:**
   - 47 `unsafe` tokens across `crates/*/src/`, including avoidable raw CoreFoundation FFI blocks.
4. **Silent channel drops:**
   - 11 `let _ = tx.send(...)` calls in `crates/owo-print-cli/src/ctl_client.rs` silently discard closed-channel errors.

## Decision

1. **Native-First Vetting Gate:** Before adding hand-rolled cryptography, FFI bindings, or protocol helpers, contributors must check `[workspace.dependencies]` in `Cargo.toml` and reuse audited, pinned workspace crates (`md-5`, `core-foundation`, `security-framework`, `rustls`, etc.) whenever they satisfy the requirement.
2. **Structural Override Ratchet:** `scripts/check-override-ratchet.py` enforces five non-regressing ceilings pinned in `scripts/override-ceiling.json`:
   - `max_unsafe_blocks`: total `unsafe` keyword occurrences across `crates/*/src/`.
   - `max_handrolled_md5_cf`: hand-rolled MD5 implementations and raw `extern "C"` CoreFoundation FFI declarations in `crates/*/src/` (target: `0`).
   - `max_silent_tx_drops`: `let _ = tx.send(...)` calls in `crates/owo-print-cli/src/ctl_client.rs` (target: `0`).
   - `max_rtsps_file_loc`: maximum LOC of any single `.rs` file under `crates/owo-print-bambu/src/camera/` (target: `<= 900`).
   - `max_service_file_loc`: maximum LOC of `crates/owo-print-cli/src/service.rs` or any file under `crates/owo-print-cli/src/service/` (target: `<= 1000`).
3. **CI Enforcement:** `scripts/ci.sh` runs `python3 scripts/check-override-ratchet.py`, which is executed on every PR and `main` push by `.github/workflows/ci.yml`.
4. **Ratchet-Down Rule:** Any PR that reduces a measured metric below its pinned ceiling must lower the corresponding ceiling in `scripts/override-ceiling.json` in the same PR.

## Consequences

- Regressions in `unsafe` count, hand-rolled crate duplicates, silent channel drops, or god-file size fail CI immediately.
- De-bloat waves can land incrementally while locking in every gain permanently.
