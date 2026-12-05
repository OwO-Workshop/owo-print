# OwO Print (`OwO-Workshop/owo-print`) — Agent Rules

Part of **The OwO Line** (`OwO-Workshop`). The master charter, policies, product design docs, schemas, themes, and UI kit synced into `.owo-spec/` (`CHARTER.md`, `policies/security.md`, `policies/apple-silicon-performance.md`, `products/owo-print.md`, `schemas/v1/print.schema.json`, `schemas/v1/mcp-policy.schema.json`, `themes/`, `ui-kit/`) are binding — never hand-edit `.owo-spec/`.

## Non-Negotiable Core Pillars

1. **100% Free & Open Source Forever (`Apache-2.0`, No-CLA):** Zero telemetry, zero analytics, zero Bambu Cloud, zero phone-home.
2. **Security-Focused to a Fault (Fail Closed):**
   - **Strictly LAN-Only Local-Hardware Peripheral Boundary:** All printer traffic (`MQTT :8883`, `FTPS :990`, local camera stream) MUST pass through `owo_print_core::LanIpValidator` / `LanPrinterIp`, allowing **only** user-pinned RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) or IPv4 link-local (`169.254.0.0/16`) IPv4 literals. Public IPs, CGNAT, cloud metadata endpoints (`169.254.169.254`, `169.254.170.2`), loopback (`127.0.0.0/8`, `::1`), IPv6-mapped addresses, unspecified/broadcast/multicast, and DNS hostnames MUST fail closed before any socket is created. Zero Bambu Cloud endpoints or internet egress.
   - **Physical Safety Gate (Pillar 5):** Read-only telemetry, headless slicing, and bed camera snapshots may run directly over `owo_print_*` MCP (`0600` `AF_UNIX` `~/Library/Application Support/owo/print/control.sock`). Physical printer actions (`start_print`, `set_temps`, `stop_print`, `send_gcode`) MUST **always** resolve to `prompt-user`, staging a 1-click human Micro-Approval Card in `owo ui print` displaying the live bed camera frame, current/target temperatures, and Vortek/AMS filament mapping.
   - **Zero Secrets in TOML:** `~/.config/owo/print.toml` (`0600`, validated against `.owo-spec/schemas/v1/print.schema.json`) holds non-secret printer profiles and slicer paths only. Printer Access Codes live strictly in macOS Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`), zeroized in RAM on drop, and never logged or emitted over MCP/IPC.
   - **Headless Slicer Wrapper Only:** Never write a slicer from scratch. Invoke local `OrcaSlicer` / `BambuStudio` CLI binaries behind `SlicerBackend` via explicit `Command` argv arrays (zero `sh -c`, zero shell interpolation), validating all input/output paths against `..` traversal and symlinks.
   - **Zero `.unwrap()`, `.expect()`, or `panic!()`:** Enforced across all workspace and test targets via `[workspace.lints.clippy]`. Every `unsafe` block must document its invariants in a `// SAFETY:` block.
   - **`ADR-0002` privacy gate:** Strictly `constdecimalserrno` / `OwO-Workshop` identity; zero absolute local paths, CGNAT IPs, or secret prefixes in tracked files.
3. **Apple Silicon M-Series Macs Only (`aarch64-apple-darwin`) + Max Performance:** Native `arm64` Rust (`edition = "2024"`, `-C target-cpu=apple-m1`, LTO, `panic = "abort"`), bounded camera frame buffers, and on-demand local WebView UI (`owo ui print`) — zero standalone desktop `.app` or Electron bloat.

## Workspace Components

- `crates/owo-print-core`: Pure-Rust domain model (`LanIpValidator`, `LanPrinterIp`, `LanGuard`, `LanSocketAddr`, `PrinterId`, `CredentialStore` / `MacOsKeychainStore`, `FleetConfig` (schema-shaped `print.toml` loader), H2C Vortek/AMS domain, `PrinterBackend`, `TempCaps` / `GcodeFilter` safety validators, `ApprovalQueue` Micro-Approval Card queue: stage, single-use human resolve; `PrintQueue` / `PlateReadiness` local print queue and build-plate gate).
- `crates/owo-print-bambu`: LAN-only Bambu Lab H2C/H2D/X1/P1/A1 MQTT-over-TLS (`:8883`) telemetry & command client (`BambuMqttClient`, sparse delta parser & ACS/Dev Mode rejection detector, pre-flight `ams_mapping`/`gcode_line` guards), Implicit FTPS (`:990`) `.gcode.3mf` uploader with `vsftpd` TLS session reuse (`BambuFtpsUploader`), local camera streamer (`BambuCameraStreamer`: H2C/H2D/X1 RTSPS `:322` + Apple Silicon VideoToolbox decode, P1/A1 `:6000` fallback JPEG-over-TLS), `PinnedLanCertVerifier` with SHA-256 pinning & signature-verified TOFU capture, FTPS `NLST` listing, `BambuLanBackend` (`PrinterBackend` over all three), and `MoonrakerBackend` (Klipper over pinned Moonraker HTTPS `:7130`; plain HTTP refused).
- `crates/owo-print-slicer`: Pure-Rust headless `OrcaSlicer`/`BambuStudio` CLI runner (`SlicerBackend`, `ArgvBuilder`, `CliSlicerBackend`, build-time `sim` `MockSlicerBackend`, binary discovery) hardened `.3mf` metadata/thumbnail inspector (`inspect_3mf`), and the `build123d` CAD-to-plate workflow (`cad`: `CadInput`/`resolve_confined`/`build_volume_mm`; `vortek`: `plan_filament_slots`, `topology_from_telemetry`; `workflow`: `PlateWorkflow`).
- `crates/owo-print-cli`: Native `arm64` binaries: `owo-print` CLI (incl. `owo-print mcp` stdio bridge and `owo-print queue`) and `owo-printd` Service RPC v1 daemon (`0600` `control.sock`, `services/print.json`, 22 `owo_print_*` tools incl. six `owo_print_queue_*` over a `flock`ed `0600` `print/queue.json`; physical tools and queue start/plate-clear only stage approvals, persisted by `FileApprovalQueue` as `0600` `apr_*.json` cards under a `flock`ed `0700` `print/approvals/` dir; `approve.rs` holds the human-only card view, approve/deny, re-validation and dispatch API for the `owo ui print` transport (PRINT-08 #1), never reachable from MCP; lazy per-printer `BambuLanBackend` registry with idle disconnect, except while a plate is `Printing`, which the daemon's plate watch observes; ad-hoc starts and resumes respect the plate lock).
- `.owo-spec/`: Read-only synced mirror of `OwO-Workshop/owo-spec` verified in CI (`check-owo-spec.yml`).

## Verification Commands

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace --locked`
- `./scripts/ci.sh`

## Ticket Runbook

- **Deploy:** local macOS `arm64` binaries (`cargo install --path crates/owo-print-cli --locked --force`)
- **Merge deploys:** no
- **Deploy window / freeze:** none
- **Shared code & critical path:** `crates/owo-print-core/src/lan_ip.rs`, `crates/owo-print-core/src/lan_guard.rs`, `crates/owo-print-core/src/printer_id.rs`, `crates/owo-print-core/src/credentials.rs`, `deny.toml`, `scripts/ci.sh`, `.github/workflows/`
- **Merge level:** Free rein (`OwO-Workshop/*`, per `RULE-013`)
- **Confirmed expected outages:** none
