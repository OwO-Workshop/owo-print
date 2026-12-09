# `owo-print-bambu`

LAN-only Bambu Lab MQTT-over-TLS (`:8883`), Implicit FTPS (`:990`), and local camera (`:322` RTSPS / `:6000` legacy JPEG-over-TLS) transports, pinned LAN TLS certificate verifier, unified `BambuLanBackend`, and Klipper `MoonrakerBackend` (HTTPS `:7130`) for **OwO Print**.

Targets **Bambu Lab H2C** (Vortek 6-slot multi-hotend + dual extruders + heated chamber + 3 lighting zones) in **LAN Only + Developer Mode**, with backward compatibility for H2D, X1, P1, and A1 fleets, plus LAN Klipper printers via Moonraker over pinned TLS.

## Seams

- **Network boundary (`owo_print_core::LanSocketAddr`):** All transport configs (`BambuMqttConfig`, `BambuFtpsConfig`, `BambuCameraConfig`, and `MoonrakerBackend`) accept strictly `LanSocketAddr` — public IPs, CGNAT, loopback (outside `test-loopback`), IPv6, and DNS hostnames are impossible to dial.
- **Credentials (`owo_print_core::CredentialStore`):** Printer LAN Access Codes (`bblp` password) and optional Moonraker API keys are retrieved exclusively via `CredentialStore`, zeroized on drop, and never logged or formatted.
- **TLS verification (`tls::PinnedLanCertVerifier`):** Custom `rustls::client::danger::ServerCertVerifier` with constant-time SHA-256 leaf-certificate pin verification and signature-verified TOFU capture (zero WebPKI cloud roots). Instantiate a dedicated verifier per transport (MQTT, FTPS, camera, Moonraker HTTPS).
- **Protocol core (`mqtt::schema`, `mqtt::commands`):** Pure, side-effect-free JSON report delta merging, ACS/Developer Mode rejection detection, command serialization, and pre-flight `ams_mapping`/`ams_mapping2` + `gcode_line` safety guards.
- **Implicit FTPS (`ftps::BambuFtpsUploader`, `:990`):** LAN-only Implicit FTPS uploader for `.gcode.3mf` print packages and `NLST` file listing with `vsftpd` TLS session reuse and bounded I/O timeouts.
- **Local camera (`camera::BambuCameraStreamer`, `:322` / `:6000`):** RTSPS (`:322`) streaming with Apple Silicon VideoToolbox decode for H2C/H2D/X1, and legacy `:6000` JPEG-over-TLS streaming for P1/A1, with bounded JPEG frame validation.
- **Backends (`backend::BambuLanBackend`, `moonraker::MoonrakerBackend`):** `BambuLanBackend` composes MQTT (`:8883`), FTPS (`:990`), and camera (`:322` / `:6000`) behind `owo_print_core::PrinterBackend`. `MoonrakerBackend` implements `PrinterBackend` for Klipper printers over pinned Moonraker HTTPS (`:7130`, plain HTTP refused): telemetry, commands, multipart `.gcode` upload with a SHA-256 checksum, `gcodes` listing, and pinned-TLS JPEG webcam snapshots.
- **Test seams (`tests/support/mqtt_mock.rs`, `tests/support/ftps_mock.rs`):** In-process self-signed TLS MQTT broker and Implicit-FTPS mocks (`rcgen` + `tokio-rustls`), shared with `owo-print-cli`'s e2e test, bound to `127.0.0.1:0` using `LanGuard::allow_loopback_for_tests()`.
