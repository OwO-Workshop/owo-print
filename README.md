<p align="left">
  <img src=".owo-spec/assets/product-icons/svg/owo-print.svg" alt="OwO Print" width="72" height="72">
</p>

# OwO Print

[![Apple Silicon M-Series](https://img.shields.io/badge/Apple_Silicon-M--Series_(arm64)-C8A86B?style=flat-square&labelColor=17191D)](.owo-spec/policies/apple-silicon-performance.md)
[![100% FOSS — Apache-2.0](https://img.shields.io/badge/100%25_FOSS-Apache--2.0-56D364?style=flat-square&labelColor=17191D)](LICENSE)
[![LAN-Only Peripheral](https://img.shields.io/badge/Network-LAN--Only_(RFC_1918)-39C5CF?style=flat-square&labelColor=17191D)](.owo-spec/products/owo-print.md)
[![Security-to-a-Fault](https://img.shields.io/badge/Security-Fail_Closed-7C5CFF?style=flat-square&labelColor=17191D)](.owo-spec/policies/security.md)

100% local, LAN-only 3D printer control, headless slicing wrapper (`OrcaSlicer` / `BambuStudio` CLI), live bed camera/telemetry WebView (`owo ui print`), and Pillar 5 MCP server (`owo_print_*`) built exclusively for **Apple Silicon M-series Macs** (`aarch64-apple-darwin`) — Layer 2 of **[The OwO Line](https://constdecimalserrno.dev/owo/)**.

> Works with any CLI or MCP coding agent - Claude Code, Codex, Antigravity, OpenCode, Goose, Aider, or your own shell scripts. Free and open source forever, zero telemetry, zero Bambu Cloud, zero vendor lock-in.

**Built exclusively for Apple Silicon M-series Macs (`M1`-`M4+`):** `OwO Print` targets **Bambu Lab H2C (Vortek multi-hotend)** in **LAN Only + Developer Mode** (extensible to other Bambu Lab and Klipper printers via `PrinterBackend`), enforces a fail-closed **RFC 1918 / link-local LAN-only boundary** (zero internet, zero cloud, public IPs rejected fail-closed), keeps Bambu Access Codes strictly in macOS Keychain (`WhenUnlockedThisDeviceOnly`), and gates all 10 Pillar 5 physical and build-plate actions (`upload_and_start_print`, `pause_print`, `resume_print`, `stop_print`, `set_temps`, `set_chamber_light`, `set_speed_profile`, `send_gcode`, `queue_start_next`, `queue_confirm_plate_cleared`) behind a 1-click human **Micro-Approval Card** showing the live bed camera frame, temperatures, and Vortek/AMS filament mapping.

## The OwO Line

Every tool in **[The OwO Line](https://constdecimalserrno.dev/owo/)** works standalone with zero lock-in and shares one visual language, charter, and security contract.

| Layer | Product(s) | Repository | What it does |
|---|---|---|---|
| **Common Hub** | **OwO Spec** | [`OwO-Workshop/owo-spec`](https://github.com/OwO-Workshop/owo-spec) | Master charter, security & Apple Silicon policies, product design docs, JSON Schemas (`schemas/v1/`), Brand Kit, tokens, shared `themes/`, local WebView `ui-kit/` |
| **Layer 0** | **OwO Harness & OwO Monitor** | [`OwO-Workshop/owo-harness`](https://github.com/OwO-Workshop/owo-harness) | Agent-agnostic pull-only rules, skills, guides, status line, browser control panel, and native Apple Silicon Rust TUI keep-awake dashboard |
| **Layer 1 (Control)** | **OwO Control**, `owo` CLI, `owo ui` & `owo mcp` | [`OwO-Workshop/owo-control`](https://github.com/OwO-Workshop/owo-control) | Unified `owo` CLI, on-demand local WebView server (`owo ui <product>`), `owo-config-core`, standalone zero-network `owo mcp` router, `owo-hw-broker`, and 3-zone verified installer |
| **Layer 1 (Cockpit)** | **OwO Mux & OwO Buddy** | [`OwO-Workshop/owo-mux`](https://github.com/OwO-Workshop/owo-mux) | Native Apple Silicon Rust/GPUI Metal Agent Cockpit + generic terminal-space `WKWebView` host (`owo-ui://` `AF_UNIX`, 0 TCP ports) |
| **Layer 1 (Voice)** | **OwO Speak** | [`OwO-Workshop/owo-speak`](https://github.com/OwO-Workshop/owo-speak) | Native Apple Silicon zero-network local dictation (`Fn` floating Metal pill) and encrypted `.owoe` raw meeting transcription |
| **Layer 2 (Hardware)** | **OwO Terminal & OwO Pad** | [`OwO-Workshop/owo-hardware`](https://github.com/OwO-Workshop/owo-hardware) | 100% FOSS (`build123d` + `KiCad 10` + `Blender 5.2.1 LTS`) CNC aluminum/brass AMOLED/audio companion (`ESP32-S3`) and snap-on 3-key hot-swap keypad (`RP2040`/QMK), configured via `owo ui hardware` (+ static web fallback) |
| **Layer 2 (Dev)** | **OwO Macros** | [`OwO-Workshop/owo-macros`](https://github.com/OwO-Workshop/owo-macros) | Standalone headless Apple Silicon global-hotkey & macro daemon (`OwO Macros.app`, `owo ui macros`, `owo_macros_*` MCP) |
| **Layer 2 (Maker)** | **OwO Maker** | [`OwO-Workshop/owo-maker`](https://github.com/OwO-Workshop/owo-maker) | Local-only `ADR-0014` `build123d` MCAD, `KiCad 10` ECAD, `Blender 5.2.1 LTS` & offline PCBWay/DFM toolkit (`owo-maker`, `owo ui maker`, `owo_maker_*` MCP) |
| **Layer 2 (Maker)** | **OwO Print** *(this repo)* | **[`OwO-Workshop/owo-print`](https://github.com/OwO-Workshop/owo-print)** | **100% local, LAN-only 3D printer control, headless slicing wrapper (`OrcaSlicer`/`BambuStudio` CLI), live bed camera/telemetry WebView (`owo ui print`), and Pillar 5 MCP (`owo_print_*`)** |
| **Distribution** | **Homebrew Tap** | [`OwO-Workshop/homebrew-owo`](https://github.com/OwO-Workshop/homebrew-owo) | À-la-carte Apple Silicon (`aarch64-apple-darwin`) Homebrew casks & formulae (`brew tap OwO-Workshop/owo`, `depends_on "owo"` Mandatory Shared Runtime Core Rule; zero forced sibling installs) + 3 Persona Suite meta-formulae (**OwO Dev**, **OwO Maker**, **OwO Hardware**) |

## Bambu Lab H2C LAN-Only + Developer Mode Quickstart

1. **Enable LAN Only + Developer Mode on your H2C:**
   - On the printer touchscreen: `Settings` -> `Network` -> enable **LAN Only Mode**, then enable **Developer Mode**.
   - Note the printer's **LAN IP** (for example `192.168.1.50`), **Serial Number**, and **Access Code**.
2. **Store non-secret profile metadata in `~/.config/owo/print.toml` (`0600`):**
   ```toml
   schema_version = 1
   default_printer = "h2c-desk"

   [slicer]
   backend = "orca-slicer"
   # Absolute path to this repo's profiles/h2c starter presets (or your own copies).
   profiles_dir = "/path/to/owo-print/profiles/h2c"
   default_machine_profile = "machine/owo-h2c-0.4.json"
   default_process_profile = "process/owo-0.20mm-standard-h2c.json"
   default_filament_profile = "filament/owo-pla-h2c.json"

   [printers.h2c-desk]
   label = "Bambu Lab H2C"
   lan_ip = "192.168.1.50"
   serial = "01P00A000000001"
   model = "bambu-h2c"
   backend = "bambu-lan"
   developer_mode = true
   vortek_hotends = 6
   ams_units = 1
   ```
   *(Never put your Access Code in `print.toml` — `schemas/v1/print.schema.json` rejects secret keys fail-closed. Access Codes live strictly in macOS Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.)*
3. **Build and verify locally on Apple Silicon:**
   ```bash
   ./scripts/ci.sh
   cargo build --release --locked --target aarch64-apple-darwin -p owo-print-cli --bin owo-printd
   target/aarch64-apple-darwin/release/owo-printd --version
   ```
4. **Pair your printer's Access Code in macOS Keychain** (hidden prompt or stdin; never on argv, in `print.toml`, or over `owod.sock` — use `libexec/owo-printd` on installed builds or `target/aarch64-apple-darwin/release/owo-printd` from a source checkout):
   ```bash
   target/aarch64-apple-darwin/release/owo-printd --pair-keychain h2c-desk
   ```
5. **Start `owo-printd` (or load its LaunchAgent) and use OwO Print through the unified `owo` CLI:**
   ```bash
   owo print fleet_list
   owo print validate_ip --ip 192.168.1.50
   owo ui print
   owo mcp --service print
   ```

## `owod` `StateTable` & Opt-In OwO Mux Fallback Bridge (`[mux_bridge]`)

When connected to `owod` (`owod.sock`), `owo-printd` publishes bounded, metadata-only per-printer (`printer.<id>`) and aggregate (`fleet`) snapshots (`<= 4_096` bytes, 6-state `SummaryState`: `idle | thinking | working | happy | alert | sleeping`) to the `owod` **`StateTable`** via `state.publish`.

`owo-printd` also includes an opt-in standalone fallback bridge (`[mux_bridge]`) that surfaces configured printers in **`OwO Mux`**'s Left Sidebar as headless External App Sessions using the suite-wide 4-state attention vocabulary (`error` breathing red for HMS faults/thermal errors/spaghetti/LAN disconnect > `needs_attention` breathing yellow for pending Micro-Approval Cards, `AwaitingPlateClear`, or filament swap > `running` green > `stopped` dimmed). Clicking a printer row opens or focuses **`owo ui print`** (`--surface print/<printer_id>` in `per_printer` mode, or `--surface print` in `fleet` mode) inside `OwO Mux` over `owo-ui://` (`0600` `AF_UNIX`, zero TCP ports).

While `owod` is connected and receiving `state.publish` updates, direct `[mux_bridge]` pushes to `OwO Mux`'s `control.sock` are **suppressed** so `OwO Mux` does not receive duplicate updates; if `owod` is absent or disconnects, direct pushing resumes automatically. By default, `[mux_bridge]` is **disabled** (`enabled = false`): `owo-printd` spawns zero bridge threads, performs zero `AF_UNIX` probes, and adds zero idle wakeups. To opt in, add `[mux_bridge]` to `~/.config/owo/print.toml`:

```toml
[mux_bridge]
enabled = true
mode = "per_printer"             # "per_printer" | "fleet"
folder = "3D Print"
debounce_ms = 250
reconnect_initial_ms = 1000
reconnect_max_ms = 30000
# socket_path = "~/Library/Application Support/owo/mux/control.sock"
```

Sidebar titles and subtitles are sanitized and never include printer LAN IPs, Access Codes, TLS certificates, or local filesystem paths.

## Klipper camera over TLS

`owo-printd` never opens a plaintext socket to a printer. A Klipper webcam that crowsnest, ustreamer or mjpg-streamer serves over plain HTTP is refused, and with `[safety].require_live_bed_frame = true` (the default) Klipper starts and resumes are refused too. The camera works once the printer serves the webcam over TLS:

1. Moonraker already needs TLS on `ssl_port` `7130`. Current Moonraker reads its certificate and private key from `<data_path>/certs/`; older releases used `[server] ssl_certificate_path` and its companion setting.
2. Serve the webcam with the **same certificate**, because the camera is checked against the same pin: `tls_cert_sha256`, or the TOFU pin taken from Moonraker. On a Mainsail or Fluidd install, add a TLS listener to the nginx server block that proxies `/webcam/`, then `sudo systemctl reload nginx`. The nginx user must be able to read Moonraker's private key.

   ```nginx
   listen 443 ssl default_server;   # owo-printd sends no SNI, so this must be the default server
   ssl_certificate     <data_path>/certs/moonraker.cert;
   ssl_certificate_key <data_path>/certs/moonraker.key;
   ```

3. In Moonraker's `[webcam <name>]` section, or in the Mainsail / Fluidd webcam settings, set `snapshot_url` to one of:
   - a path such as `/webcam/?action=snapshot`, fetched from the printer's own IP on `camera_port` in `print.toml` (default `443`)
   - an `https://<printer LAN IP>[:port]/...` URL

   `http://` URLs, other hosts, DNS names and URLs with credentials are refused.

The first enabled webcam with a `snapshot_url` is used. Its snapshot is polled about once a second while a card or `owo_print_get_camera_snapshot` keeps asking, and the camera worker stops 30 s after the last request. Each snapshot must be one complete JPEG of at most 8 MiB, and `[daemon].camera_frame_max_bytes` still caps what is saved.

## Workspace Layout

- `crates/owo-print-core` — pure-Rust domain primitives (`LanIpValidator`, `LanPrinterIp`, `LanGuard`/`LanSocketAddr`, `PrinterId`, Keychain `CredentialStore`, `FleetConfig`, H2C Vortek/AMS domain, `PrinterBackend`, `TempCaps`/`GcodeFilter` physical-safety validators, the `ApprovalQueue` Micro-Approval Card queue, and the local `PrintQueue` with its per-printer build-plate gate).
- `crates/owo-print-bambu` — LAN-only Bambu Lab MQTT-over-TLS (`:8883`) client (`BambuMqttClient`), Implicit FTPS (`:990`) `.gcode.3mf` uploader with `vsftpd` TLS session reuse (`BambuFtpsUploader`), local camera streamer (`BambuCameraStreamer`: RTSPS `:322` with Apple Silicon VideoToolbox decode & P1/A1 `:6000` fallback), H2C Vortek + legacy sparse delta parser, ACS/Developer Mode rejection detection, pre-flight AMS/`gcode_line` guards, `PinnedLanCertVerifier` (SHA-256 pinning + TOFU capture), FTPS `NLST` file listing, `BambuLanBackend` composing all three behind `PrinterBackend`, and `MoonrakerBackend` (Klipper over pinned Moonraker HTTPS `:7130`, reusing the same verifier: telemetry, commands, multipart `.gcode` upload with a SHA-256 checksum, print start, `gcodes` listing and JPEG webcam snapshots over the same pinned TLS).
- `crates/owo-print-slicer` — pure-Rust headless `OrcaSlicer`/`BambuStudio` CLI wrapper (`SlicerBackend`, `ArgvBuilder`, `CliSlicerBackend`, `sim`-gated `MockSlicerBackend`), hardened `.3mf` metadata/thumbnail inspector (`inspect_3mf`), and the `build123d` CAD-to-plate workflow (`PlateWorkflow`: `owo-hardware` manifest/STEP/STL/`.3mf` resolution confined to the manifest dir, per-part filaments written into a private copy's `Metadata/model_settings.config`, pre-slice build-volume fit bounded by the machine preset's printable volume, CAD orientation kept, optional `Build123dRunner` regeneration), the strict slicer preset loader (`load_preset` / `check_presets`; starter H2C presets in `profiles/h2c/` inherit the slicers' bundled `Bambu Lab H2C 0.4 nozzle` system presets) with the H2C Vortek / AMS slot planner (`plan_filament_slots`, checked against the extruder the slicer chose).
- `crates/owo-print-cli` — native Apple Silicon `libexec/owo-printd` daemon (`--launchd`, `--pair-keychain <PRINTER_ID>`, `--version`, `--help`). Serves Service RPC v1 on `0600` `control.sock`, ships canonical drop-in manifest `share/owo/components/print.json` for `owod` / `owo` discovery and Tier-2 purge, and registers its `owo-ctl/v1` `AbilityManifest` on `owod.sock` for the unified `owo` CLI (`owo print <action>` and `owo ui print`), publishing bounded metadata-only `printer.<id>` and `fleet` snapshots to `owod`'s `StateTable` (suppressing direct `[mux_bridge]` pushes while `owod` is connected). Exposes all 37 `owo_print_*` tools with 1:1 parity across `owod.sock` (`owo-ctl/v1`) and `control.sock` (including the 7 lifecycle/fleet actions `version`, `health`, `fleet_list`, `fleet_set_default`, `fleet_test`, `validate_ip`, `validate_id`, async `get_job`, `probe_slicer`, `inspect_model`, and the `owo_print_queue_*` local print-queue tools): all 10 Pillar 5 physical/plate-gate actions only stage Micro-Approval Cards via `OwodApprovalQueue`, persisting `0600` cards under the unified `~/Library/Application Support/owo/approvals/` store when `owod` is connected (falling back to `~/Library/Application Support/owo/print/approvals/` when standalone), and only a human approves through `owo ui print`; the queue never starts a job on its own, and a printer's plate unlocks for the next job only when a human approves a plate-clear card; one lazily connected backend per printer in `print.toml` (`BambuLanBackend` for `bambu-lan`; `MoonrakerBackend` for `klipper-moonraker`, which speaks only pinned HTTPS to Moonraker's `ssl_port` `7130` and refuses plain HTTP; a Klipper start takes a plain `.gcode` whose heater targets (`M104`/`M109`/`M140`/`M190`, `SET_HEATER_TEMPERATURE`, `PRINT_START` temps) must fit the model caps, uploaded by Moonraker multipart with a SHA-256 `checksum` and started only from an approved card, with the same frozen-copy re-hash and plate gate as Bambu, and `owo_print_queue_add` queues a plain `.gcode` for a Klipper printer (a Bambu printer takes only a `.gcode.3mf`); on any printer, approval re-checks the backend kind the card was staged for and uploads only from a private unlinked snapshot whose bytes match the approved digest; the Klipper bed camera is a JPEG snapshot polled over pinned TLS from the webcam Moonraker lists (see "Klipper camera over TLS"; plain-HTTP webcams fail closed); `libexec/owo-printd --pair-keychain <PRINTER_ID>` stores the printer Access Code or optional Moonraker API key directly in macOS Keychain), disconnected after `[daemon].idle_timeout_secs` unless its plate is `Printing`, which a 5 s plate watch keeps observing (skipping telemetry older than 30 s) so a finish locks the plate even when nobody polls; ad-hoc starts need a `Ready` plate and a resume is refused once the job ended, at staging and again at approval, and an approved ad-hoc start locks the plate as a queue start does; no plate-clear card is staged while an approved start is still dispatching or (for up to 5 min) not yet reported by the printer; one long-lived camera worker per printer feeds `owo_print_get_camera_snapshot` and card bed stills, and H2C/H2D/X1 RTSPS cameras need `ffmpeg` on `owo-printd`'s PATH for JPEG frames.
- `.owo-spec/` — read-only synced mirror of [`OwO-Workshop/owo-spec`](https://github.com/OwO-Workshop/owo-spec) verified in CI (`check-owo-spec.yml`). See [`.owo-spec/products/owo-print.md`](.owo-spec/products/owo-print.md) for the complete product design document.

## Security & Physical Safety Guarantees

- **Strict RFC 1918 / Link-Local LAN-Only Boundary:** Only pinned IPv4 literals in `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, or `169.254.0.0/16` are accepted, minus the cloud metadata endpoints `169.254.169.254` and `169.254.170.2`. Public IPs, loopback (`127.0.0.0/8`, `::1`), CGNAT, and DNS hostnames fail closed before any socket is created.
- **Pillar 5 Physical Safety Gate:** Read/slice/camera inspection runs directly via `owo_print_*` MCP; all 10 physical and build-plate gate actions (`upload_and_start_print`, `pause_print`, `resume_print`, `stop_print`, `set_temps`, `set_chamber_light`, `set_speed_profile`, `send_gcode`, `queue_start_next`, `queue_confirm_plate_cleared`) **always** resolve to `prompt-user` (`RiskTier::Physical`, `requires_approval = true`), staging a 1-click human Micro-Approval Card via `OwodApprovalQueue` in `~/Library/Application Support/owo/approvals/` (standalone fallback: `~/Library/Application Support/owo/print/approvals/`) showing the live bed camera frame, current/target temps, and Vortek/AMS filament mapping.
- **Zero `.unwrap()` / `.expect()` / `panic!()`:** Denied across all workspace and test targets in `Cargo.toml`.

## Licensing & Trademarks

Licensed under the [Apache License, Version 2.0](LICENSE) (verbatim 201-line official text). No CLA (`Inbound = Outbound`) — see [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [TRADEMARK.md](TRADEMARK.md).

**Non-affiliation notice:** The OwO Line (`OwO Print`, `OwO Mux`, `OwO Speak`, `OwO Control`, `OwO Terminal`, `OwO Pad`, `OwO Macros`, `OwO Maker`, `OwO Harness`, `OwO Monitor`) is an independent open-source project by [`constdecimalserrno`](https://constdecimalserrno.dev/). It is **not affiliated with, endorsed by, or sponsored by OWO / OWO Game (Boreal Technology S.L.)**, maker of wearable haptic gaming vests, nor by **Bambu Lab**, **OrcaSlicer**, **Klipper**, Anthropic, OpenAI, or Google.
