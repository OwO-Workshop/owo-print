# `owo-print-bambu`

LAN-only Bambu Lab MQTT-over-TLS (`:8883`) telemetry subscriber, command publisher, and pinned LAN TLS certificate verifier for **OwO Print**.

Targets **Bambu Lab H2C** (Vortek 6-slot multi-hotend + dual extruders + heated chamber + 3 lighting zones) in **LAN Only + Developer Mode**, with backward compatibility for H2D, X1, P1, and A1 fleets.

## Seams

- **Network boundary (`owo_print_core::LanSocketAddr`):** `BambuMqttConfig` accepts strictly `LanSocketAddr` — public IPs, CGNAT, loopback (outside `test-loopback`), IPv6, and DNS hostnames are impossible to dial.
- **Credentials (`owo_print_core::CredentialStore`):** Printer LAN Access Codes (`bblp` password) are retrieved exclusively via `CredentialStore`, zeroized on drop, and never logged or formatted.
- **TLS verification (`tls::PinnedLanCertVerifier`):** Custom `rustls::client::danger::ServerCertVerifier` with constant-time SHA-256 leaf-certificate pin verification and signature-verified TOFU capture (zero WebPKI cloud roots). Instantiate a dedicated verifier per transport (MQTT, FTPS, camera).
- **Protocol core (`mqtt::schema`, `mqtt::commands`):** Pure, side-effect-free JSON report delta merging, ACS/Developer Mode rejection detection, command serialization, and pre-flight `ams_mapping`/`ams_mapping2` + `gcode_line` safety guards.
- **Test seams (`tests/support/mqtt_mock.rs`, `tests/support/ftps_mock.rs`):** In-process self-signed TLS MQTT broker and Implicit-FTPS mocks (`rcgen` + `tokio-rustls`), shared with `owo-print-cli`'s e2e test, bound to `127.0.0.1:0` using `LanGuard::allow_loopback_for_tests()`.
