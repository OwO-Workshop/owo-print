// SPDX-License-Identifier: Apache-2.0

//! `BambuLanBackend`: one `PrinterBackend` composed of the LAN MQTT (`:8883`), Implicit FTPS
//! (`:990`) and local camera (`:322` / `:6000`) clients for a single printer.

use std::sync::Arc;

use async_trait::async_trait;
use owo_print_core::{
    AccessCode, CameraFrameStream, CameraProtocol, CredentialStore, LanGuard, PrintError,
    PrinterBackend, PrinterBackendKind, PrinterCommand, PrinterProfile, PrinterTelemetry,
    ProgressCallback, UploadTarget, UploadedProjectFile,
};
use tokio::sync::watch;

use crate::camera::{
    BAMBU_LEGACY_CAMERA_PORT, BAMBU_RTSPS_PORT, BambuCameraConfig, BambuCameraStreamer,
    resolve_camera_protocol,
};
use crate::ftps::{BambuFtpsConfig, BambuFtpsUploader, DEFAULT_PLATE_INDEX};
use crate::mqtt::client::{BambuMqttClient, BambuMqttConfig};

/// LAN-only Bambu Lab printer: telemetry and commands over MQTT, files over FTPS, frames from
/// the local camera. The Access Code is read from the `CredentialStore` per connection.
///
/// `Debug` shows the composed clients, which redact their own credentials.
#[derive(Debug)]
pub struct BambuLanBackend {
    /// Telemetry, commands and the connect/disconnect lifecycle.
    mqtt: BambuMqttClient,
    /// Uploads and `list_files`; opens its own session per call.
    ftps: BambuFtpsUploader,
    /// Camera frames; opens its own stream per call.
    camera: BambuCameraStreamer,
}

impl BambuLanBackend {
    /// Composes a backend from client configs sharing one credential store.
    ///
    /// Opens no connection. Fails with the first client constructor's validation error.
    pub fn new(
        mqtt: BambuMqttConfig,
        ftps: BambuFtpsConfig,
        camera: BambuCameraConfig,
        credentials: Arc<dyn CredentialStore>,
    ) -> Result<Self, PrintError> {
        Ok(Self {
            mqtt: BambuMqttClient::new(mqtt, Arc::clone(&credentials))?,
            ftps: BambuFtpsUploader::new(ftps, Arc::clone(&credentials))?,
            camera: BambuCameraStreamer::new(camera, credentials)?,
        })
    }

    /// Builds the production backend for a `bambu-lan` profile, with every address re-checked
    /// by `LanGuard::strict()`.
    ///
    /// The Access Code is looked up under `keychain_account` when the profile sets one, else
    /// under the serial. Fails with `ConfigError` for any other backend kind.
    pub fn from_profile(
        profile: &PrinterProfile,
        credentials: Arc<dyn CredentialStore>,
    ) -> Result<Self, PrintError> {
        if profile.backend != PrinterBackendKind::BambuLan {
            return Err(PrintError::ConfigError(format!(
                "printer '{}' is not a bambu-lan printer",
                profile.id
            )));
        }
        let guard = LanGuard::strict();
        let pin = profile.tls_cert_sha256.clone();
        // A standard camera port names its transport; any other port keeps the model's.
        let camera_mode = match profile.camera_port {
            Some(BAMBU_RTSPS_PORT) => CameraProtocol::Rtsps322,
            Some(BAMBU_LEGACY_CAMERA_PORT) => CameraProtocol::LegacyJpeg6000,
            _ => CameraProtocol::Auto,
        };
        let camera_port = profile
            .camera_port
            .unwrap_or_else(|| resolve_camera_protocol(&profile.model, camera_mode).default_port());
        let credentials: Arc<dyn CredentialStore> = match profile.keychain_account {
            Some(ref account) => Arc::new(AccountAlias {
                inner: credentials,
                account: account.clone(),
            }),
            None => credentials,
        };
        Self::new(
            BambuMqttConfig::new(
                guard.socket_addr(profile.lan_ip, profile.mqtt_port)?,
                profile.serial.clone(),
                profile.model.clone(),
                pin.clone(),
            )?,
            BambuFtpsConfig::new(
                guard.socket_addr(profile.lan_ip, profile.ftps_port)?,
                profile.serial.clone(),
                pin.clone(),
            )?,
            BambuCameraConfig::new(
                guard.socket_addr(profile.lan_ip, camera_port)?,
                profile.serial.clone(),
                profile.model.clone(),
                camera_mode,
                pin,
            )?,
            credentials,
        )
    }
}

#[async_trait]
impl PrinterBackend for BambuLanBackend {
    /// Connects MQTT only (a no-op on a live session); FTPS and the camera open per call.
    async fn connect(&self) -> Result<(), PrintError> {
        self.mqtt.connect().await
    }

    /// Drops the MQTT session and clears cached telemetry.
    async fn disconnect(&self) -> Result<(), PrintError> {
        self.mqtt.disconnect().await
    }

    fn telemetry_receiver(&self) -> watch::Receiver<Option<PrinterTelemetry>> {
        self.mqtt.telemetry_receiver()
    }

    async fn send_command(&self, cmd: PrinterCommand) -> Result<(), PrintError> {
        self.mqtt.send_command(cmd).await
    }

    async fn upload_3mf(
        &self,
        file: std::fs::File,
        target: UploadTarget,
        on_progress: ProgressCallback,
    ) -> Result<UploadedProjectFile, PrintError> {
        self.ftps
            .upload_open_3mf(file, target, DEFAULT_PLATE_INDEX, on_progress)
            .await
    }

    async fn start_camera_stream(&self) -> Result<CameraFrameStream, PrintError> {
        self.camera.start_stream().await
    }

    async fn list_files(&self) -> Result<Vec<String>, PrintError> {
        self.ftps.list_files().await
    }
}

/// Redirects every lookup to the profile's `keychain_account`, so the clients (which key by
/// serial) read the right Keychain item.
struct AccountAlias {
    /// The real store (Keychain in production).
    inner: Arc<dyn CredentialStore>,
    /// Profile's `keychain_account`, used in place of every serial the clients pass.
    account: String,
}

impl CredentialStore for AccountAlias {
    fn set_access_code(&self, _serial: &str, code: &AccessCode) -> Result<(), PrintError> {
        self.inner.set_access_code(&self.account, code)
    }

    fn get_access_code(&self, _serial: &str) -> Result<Option<AccessCode>, PrintError> {
        self.inner.get_access_code(&self.account)
    }

    fn delete_access_code(&self, _serial: &str) -> Result<(), PrintError> {
        self.inner.delete_access_code(&self.account)
    }
}

#[cfg(test)]
mod tests {
    use owo_print_core::{FleetConfig, InMemoryCredentialStore};

    use super::*;

    /// Fleet with one H2C, optionally aliased to a Keychain account.
    fn profile(extra: &str) -> Result<PrinterProfile, PrintError> {
        let fleet = FleetConfig::from_toml(&format!(
            "schema_version = 1\n[printers.h2c]\nlan_ip = \"192.168.1.50\"\nserial = \"01P00A450100001\"\nmodel = \"bambu-h2c\"\nbackend = \"bambu-lan\"\n{extra}\n"
        ))?;
        fleet
            .printers
            .into_iter()
            .next()
            .ok_or_else(|| PrintError::ConfigError("no printer parsed".to_owned()))
    }

    #[test]
    fn from_profile_builds_strict_lan_clients_and_honours_keychain_account()
    -> Result<(), PrintError> {
        let store = Arc::new(InMemoryCredentialStore::new());
        store.set_access_code("studio-h2c", &AccessCode::parse("12345678")?)?;

        let backend = BambuLanBackend::from_profile(
            &profile("keychain_account = \"studio-h2c\"\ncamera_port = 6000")?,
            store.clone(),
        )?;
        let debug = format!("{backend:?}");
        assert!(debug.contains("port: 8883"), "{debug}");
        assert!(debug.contains("port: 990"), "{debug}");
        assert!(debug.contains("port: 6000"), "{debug}");
        assert!(debug.contains("LegacyJpeg6000"), "{debug}");
        assert!(!debug.contains("12345678"));

        let alias = AccountAlias {
            inner: store,
            account: "studio-h2c".to_owned(),
        };
        let code = alias.get_access_code("01P00A450100001")?;
        assert_eq!(
            code.as_ref().map(AccessCode::expose_secret),
            Some("12345678")
        );

        let default_ports =
            BambuLanBackend::from_profile(&profile("")?, Arc::new(InMemoryCredentialStore::new()))?;
        assert!(format!("{default_ports:?}").contains("port: 322"));

        let mut klipper = profile("")?;
        klipper.backend = PrinterBackendKind::KlipperMoonraker;
        assert!(matches!(
            BambuLanBackend::from_profile(&klipper, Arc::new(InMemoryCredentialStore::new())),
            Err(PrintError::ConfigError(_))
        ));
        Ok(())
    }
}
