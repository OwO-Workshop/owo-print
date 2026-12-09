# OwO Print (`OwO-Workshop/owo-print`) — Agent Rules

Part of **The OwO Line** (`OwO-Workshop`). The master charter, policies, product design docs, schemas, themes, and UI kit synced into `.owo-spec/` (`CHARTER.md`, `policies/security.md`, `policies/apple-silicon-performance.md`, `products/owo-print.md`, `schemas/v1/print.schema.json`, `schemas/v1/mcp-policy.schema.json`, `themes/`, `ui-kit/`) are binding — never hand-edit `.owo-spec/`.

## Non-Negotiable Core Pillars

1. **100% Free & Open Source Forever (`Apache-2.0`, No-CLA):** Zero telemetry, zero analytics, zero Bambu Cloud, zero phone-home.
2. **Security-Focused to a Fault (Fail Closed):**
   - **Strictly LAN-Only Local-Hardware Peripheral Boundary:** All printer traffic (`MQTT :8883`, `FTPS :990`, local camera stream) MUST pass through `owo_print_core::LanIpValidator` / `LanPrinterIp`, allowing **only** user-pinned RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) or IPv4 link-local (`169.254.0.0/16`) IPv4 literals. Public IPs, CGNAT, cloud metadata endpoints (`169.254.169.254`, `169.254.170.2`), loopback (`127.0.0.0/8`, `::1`), IPv6-mapped addresses, unspecified/broadcast/multicast, and DNS hostnames MUST fail closed before any socket is created. Zero Bambu Cloud endpoints or internet egress.
   - **Physical Safety Gate (Pillar 5):** Read-only telemetry, headless slicing, and bed camera snapshots may run directly over `owo_print_*` MCP (`0600` `AF_UNIX` `~/Library/Application Support/owo/print/control.sock`). All 10 physical and build-plate gate actions (`upload_and_start_print`, `pause_print`, `resume_print`, `stop_print`, `set_temps`, `set_chamber_light`, `set_speed_profile`, `send_gcode`, `queue_start_next`, `queue_confirm_plate_cleared`) MUST **always** resolve to `prompt-user` (`RiskTier::Physical`, `requires_approval = true`), staging a 1-click human Micro-Approval Card via `OwodApprovalQueue` under `~/Library/Application Support/owo/approvals/` (standalone fallback: `~/Library/Application Support/owo/print/approvals/`) for `owo ui print`, displaying the live bed camera frame, current/target temperatures, and Vortek/AMS filament mapping.
   - **Zero Secrets in TOML:** `~/.config/owo/print.toml` (`0600`, validated against `.owo-spec/schemas/v1/print.schema.json`) holds non-secret printer profiles and slicer paths only. Printer Access Codes live strictly in macOS Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`), zeroized in RAM on drop, and never logged or emitted over MCP/IPC.
   - **Headless Slicer Wrapper Only:** Never write a slicer from scratch. Invoke local `OrcaSlicer` / `BambuStudio` CLI binaries behind `SlicerBackend` via explicit `Command` argv arrays (zero `sh -c`, zero shell interpolation), validating all input/output paths against `..` traversal and symlinks.
   - **Zero `.unwrap()`, `.expect()`, or `panic!()`:** Enforced across all workspace and test targets via `[workspace.lints.clippy]`. Every `unsafe` block must document its invariants in a `// SAFETY:` block.
   - **`ADR-0002` privacy gate:** Strictly `constdecimalserrno` / `OwO-Workshop` identity; zero absolute local paths, CGNAT IPs, or secret prefixes in tracked files.
3. **Apple Silicon M-Series Macs Only (`aarch64-apple-darwin`) + Max Performance:** Native `arm64` Rust (`edition = "2024"`, `-C target-cpu=apple-m1`, LTO, `panic = "abort"`), bounded camera frame buffers, and on-demand local WebView UI (`owo ui print`) — zero standalone desktop `.app` or Electron bloat.

## Workspace Components

- `crates/owo-print-core`: Pure-Rust domain model (`LanIpValidator`, `LanPrinterIp`, `LanGuard`, `LanSocketAddr`, `PrinterId`, `CredentialStore` / `MacOsKeychainStore`, `FleetConfig` `print.toml` loader, H2C Vortek/AMS domain, `PrinterBackend`, `TempCaps` / `GcodeFilter` safety validators, `ApprovalQueue` Micro-Approval Cards, `PrintQueue` / `PlateReadiness` print queue and build-plate gate).
- `crates/owo-print-bambu`: LAN-only Bambu Lab H2C/H2D/X1/P1/A1 clients: MQTT-over-TLS (`:8883`) telemetry & commands (`BambuMqttClient`, sparse delta parser, ACS/Dev Mode rejection detector, pre-flight `ams_mapping`/`gcode_line` guards), Implicit FTPS (`:990`) upload/`NLST` with `vsftpd` TLS session reuse (`BambuFtpsUploader`), camera (`BambuCameraStreamer`: H2C/H2D/X1 RTSPS `:322` + VideoToolbox decode, P1/A1 `:6000` JPEG-over-TLS), `PinnedLanCertVerifier` (SHA-256 pinning, signature-verified TOFU), `BambuLanBackend` over all three, and `MoonrakerBackend` (Klipper over pinned Moonraker HTTPS `:7130`; plain HTTP refused).
- `crates/owo-print-slicer`: Headless `OrcaSlicer`/`BambuStudio` CLI runner (`SlicerBackend`, `ArgvBuilder`, `CliSlicerBackend`, `sim` `MockSlicerBackend`, binary discovery), hardened `.3mf` inspector (`inspect_3mf`), and the `build123d` CAD-to-plate workflow (`cad` incl. `Build123dRunner`, `vortek` slot planner, `PlateWorkflow`, `profiles` strict preset loader for `profiles/h2c`, `model_settings` per-part `.3mf` filaments).
- `crates/owo-print-cli`: Native `arm64` `libexec/owo-printd` daemon (`--launchd`, `--pair-keychain <PRINTER_ID>`, `--version`, `--help`). Serves Service RPC v1 on `0600` `control.sock`, ships canonical drop-in manifest `share/owo/components/print.json` for `owod` / `owo` discovery and Tier-2 purge, and registers its `owo-ctl/v1` `AbilityManifest` on `owod.sock` for `owo print <action>` and `owo ui print` (27 `owo_print_*` tools + 7 lifecycle/fleet actions; all 10 physical/plate-gate tools only stage cards via `OwodApprovalQueue` in unified `~/Library/Application Support/owo/approvals/` with standalone `FileApprovalQueue` fallback under `~/Library/Application Support/owo/print/approvals/`; `approve.rs` is the human-only `owo ui print` side, never reachable from MCP; `state_publisher.rs` publishes bounded metadata-only `printer.<id>` and `fleet` snapshots to `owod`'s `StateTable`, suppressing direct `[mux_bridge]` pushes while `owod` is connected; lazy per-printer backends with idle disconnect, per-printer camera workers, plate watch). `secure_fs` owns the `0700`/`0600`/`O_NOFOLLOW`/`flock` helpers every store (queue, approvals, fleet) uses.
- `.owo-spec/`: Read-only synced mirror of `OwO-Workshop/owo-spec` verified in CI (`check-owo-spec.yml`).

## Verification Commands

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace --locked`
- `./scripts/ci.sh`

## Ticket Runbook

- **Deploy:** local macOS `arm64` daemon binary (`cargo build --release --locked --target aarch64-apple-darwin -p owo-print-cli --bin owo-printd`, installed into `libexec/owo-printd`)
- **Merge deploys:** no
- **Deploy window / freeze:** none
- **Shared code & critical path:** `crates/owo-print-core/src/lan_ip.rs`, `crates/owo-print-core/src/lan_guard.rs`, `crates/owo-print-core/src/printer_id.rs`, `crates/owo-print-core/src/credentials.rs`, `deny.toml`, `scripts/ci.sh`, `.github/workflows/`
- **Merge level:** Free rein (`OwO-Workshop/*`, per `RULE-013`)
- **Confirmed expected outages:** none
