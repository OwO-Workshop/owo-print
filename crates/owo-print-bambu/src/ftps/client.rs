// SPDX-License-Identifier: Apache-2.0

//! Async LAN-only Bambu Lab Implicit FTPS (`:990`) uploader with mandatory `vsftpd`
//! TLS session reuse (`ClientSessionMemoryCache` + identical `ServerName`), strict PASV
//! IP firewall enforcement, zeroized password buffers, and streaming chunked `STOR`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use owo_print_core::{
    CredentialStore, LanSocketAddr, PrintError, ProgressCallback, UploadTarget,
    UploadedProjectFile, validate_printer_serial,
};
use rustls::ClientConfig;
use rustls::client::{ClientSessionMemoryCache, Resumption};
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

use crate::ftps::validate::{
    MAX_REMOTE_SEGMENT_LEN, open_3mf_file, resolve_upload_paths, validate_open_3mf_file,
};
use crate::ftps::{
    BAMBU_FTPS_USERNAME, DEFAULT_PLATE_INDEX, FTPS_IO_TIMEOUT_SECS, FTPS_MAX_LIST_BYTES,
    FTPS_MAX_LIST_ENTRIES, FTPS_UPLOAD_CHUNK_BYTES,
};
use crate::tls::{PinnedLanCertVerifier, lan_crypto_provider, parse_sha256_hex};
use crate::transport::{
    encode_hex_lower, load_access_code, map_handshake_error, read_bounded_utf8_line,
};

/// Capacity of the shared `rustls` `ClientSessionMemoryCache` across control & PASV data sockets.
const FTPS_SESSION_CACHE_CAPACITY: usize = 32;

/// Maximum byte length of a single FTP control reply line.
const FTPS_MAX_RESPONSE_LINE_BYTES: usize = 4096;

/// Maximum number of lines accepted in a multi-line RFC 959 FTP reply.
const FTPS_MAX_RESPONSE_LINES: usize = 64;

/// Maximum timeout in seconds when polling control channel after a data-channel failure.
const FTPS_ERROR_REPLY_TIMEOUT_SECS: u64 = 2;

/// RFC 959 `125`: data connection already open, transfer starting (accepted STOR preliminary).
const FTP_CODE_DATA_ALREADY_OPEN: u16 = 125;
/// RFC 959 `150`: file status okay, about to open data connection (vsftpd's STOR preliminary).
const FTP_CODE_FILE_OK_OPENING_DATA: u16 = 150;
/// RFC 959 `200`: command okay; the reply to `PBSZ 0`, `PROT P` and `TYPE I`.
const FTP_CODE_COMMAND_OK: u16 = 200;
/// RFC 959 `220`: service ready; the greeting expected right after the Implicit TLS handshake.
const FTP_CODE_SERVICE_READY: u16 = 220;
/// RFC 959 `226`: transfer complete, data connection closed.
const FTP_CODE_TRANSFER_COMPLETE: u16 = 226;
/// RFC 959 `227`: entering passive mode; its `(h1,h2,h3,h4,p1,p2)` tuple names the data port.
const FTP_CODE_ENTERING_PASSIVE: u16 = 227;
/// RFC 959 `230`: user logged in.
const FTP_CODE_USER_LOGGED_IN: u16 = 230;
/// RFC 959 `250`: requested file action completed; some servers end STOR with it instead of `226`.
const FTP_CODE_FILE_ACTION_OK: u16 = 250;
/// RFC 959 `331`: user name okay, password needed.
const FTP_CODE_NEED_PASSWORD: u16 = 331;

/// Validated configuration for `BambuFtpsUploader`.
///
/// Accepts strictly `LanSocketAddr` so public IPs, CGNAT, and DNS hostnames fail closed
/// by construction.
#[derive(Debug, Clone)]
pub struct BambuFtpsConfig {
    /// Printer's LAN-validated FTPS control address (`:990`); PASV data IPs must match it.
    pub addr: LanSocketAddr,
    /// Printer serial, used to look up the Access Code in the credential store.
    pub serial: String,
    /// Static SHA-256 leaf-certificate pin (64 hex chars); `None` means TOFU.
    pub tls_cert_sha256: Option<String>,
    /// Per-step connect, handshake and reply timeout; non-zero.
    pub io_timeout: Duration,
}

impl BambuFtpsConfig {
    /// Creates and validates an Implicit FTPS configuration up front (`PROG-075`).
    pub fn new(
        addr: LanSocketAddr,
        serial: impl Into<String>,
        tls_cert_sha256: Option<String>,
    ) -> Result<Self, PrintError> {
        let cfg = Self {
            addr,
            serial: serial.into(),
            tls_cert_sha256,
            io_timeout: Duration::from_secs(FTPS_IO_TIMEOUT_SECS),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates printer serial, optional TLS SHA-256 pin, and non-zero timeout.
    pub fn validate(&self) -> Result<(), PrintError> {
        validate_printer_serial(&self.serial)?;
        if let Some(ref pin) = self.tls_cert_sha256 {
            let _ = parse_sha256_hex(pin)?;
        }
        if self.io_timeout.is_zero() {
            return Err(PrintError::ConfigError(
                "FTPS io_timeout must be non-zero".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Async LAN-only Bambu Lab Implicit FTPS (`:990`) uploader.
pub struct BambuFtpsUploader {
    /// Validated printer address, serial, optional TLS pin and I/O timeout.
    config: BambuFtpsConfig,
    /// Keychain-backed store the Access Code is loaded from per upload; never cached here.
    credentials: Arc<dyn CredentialStore>,
    /// SHA-256 leaf fingerprint seen on the last handshake; with no static pin, later uploads
    /// pin to it (TOFU).
    last_captured_fingerprint: Mutex<Option<String>>,
}

impl fmt::Debug for BambuFtpsUploader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BambuFtpsUploader")
            .field("addr", &self.config.addr)
            .field("serial", &self.config.serial)
            .field("io_timeout", &self.config.io_timeout)
            .finish_non_exhaustive()
    }
}

impl BambuFtpsUploader {
    /// Creates a new `BambuFtpsUploader` after validating configuration.
    pub fn new(
        config: BambuFtpsConfig,
        credentials: Arc<dyn CredentialStore>,
    ) -> Result<Self, PrintError> {
        config.validate()?;
        Ok(Self {
            config,
            credentials,
            last_captured_fingerprint: Mutex::new(None),
        })
    }

    /// Returns the most recently verified or TOFU-captured SHA-256 TLS leaf fingerprint.
    #[must_use]
    pub fn captured_tls_fingerprint(&self) -> Option<String> {
        self.last_captured_fingerprint
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Validates `local_path` (plate 1) and `target`, then uploads over Implicit FTPS (`:990`).
    pub async fn upload_3mf(
        &self,
        local_path: &Path,
        target: UploadTarget,
        on_progress: ProgressCallback,
    ) -> Result<UploadedProjectFile, PrintError> {
        self.upload_3mf_for_plate(local_path, target, DEFAULT_PLATE_INDEX, on_progress)
            .await
    }

    /// Opens `local_path` once (no symlink, no `..`), then uploads it as
    /// [`Self::upload_open_3mf`] does.
    pub async fn upload_3mf_for_plate(
        &self,
        local_path: &Path,
        target: UploadTarget,
        plate_index: u32,
        on_progress: ProgressCallback,
    ) -> Result<UploadedProjectFile, PrintError> {
        let path_owned = local_path.to_path_buf();
        let std_file = tokio::task::spawn_blocking(move || open_3mf_file(&path_owned))
            .await
            .map_err(|err| PrintError::ProtocolError(format!("3MF open task failed: {err}")))??;
        self.upload_open_3mf(std_file, target, plate_index, on_progress)
            .await
    }

    /// Validates the open `file` for `plate_index` and `target`, then uploads exactly its
    /// bytes over Implicit FTPS (`:990`); nothing is reopened by path.
    ///
    /// Returns the remote path and the SHA-256 of the bytes streamed. Fails before any socket
    /// I/O on a bad target, a non-regular file or an archive without that plate; after, on a
    /// login, TLS pin, PASV or transfer failure.
    pub async fn upload_open_3mf(
        &self,
        file: std::fs::File,
        target: UploadTarget,
        plate_index: u32,
        on_progress: ProgressCallback,
    ) -> Result<UploadedProjectFile, PrintError> {
        // PROG-064: validate remote target and the local .3mf fd before any socket I/O.
        let resolved = resolve_upload_paths(&target)?;
        let (std_file, validated_meta) =
            tokio::task::spawn_blocking(move || validate_open_3mf_file(file, plate_index))
                .await
                .map_err(|err| {
                    PrintError::ProtocolError(format!("3MF validation task failed: {err}"))
                })??;
        let async_file = File::from_std(std_file);

        let mut session = self.login().await?;
        let stor_cmd = format!("STOR {}\r\n", resolved.remote_path);
        let mut data_tls = self.open_data_channel(&mut session, &stor_cmd).await?;

        let transfer_result = stream_file_to_data_socket(
            async_file,
            validated_meta.file_size,
            &mut data_tls,
            self.config.io_timeout,
            &on_progress,
        )
        .await;

        let (bytes_written, sha256_hex) = match transfer_result {
            Ok(outcome) => outcome,
            Err(data_err) => {
                drop(data_tls);
                return Err(surface_control_rejection_or(&mut session.ctrl, data_err).await);
            }
        };

        drop(data_tls);
        self.finish_transfer(session, "STOR completion").await?;

        let mut fields = serde_json::Map::new();
        fields.insert(
            "addr".to_owned(),
            serde_json::Value::String(self.config.addr.to_string()),
        );
        fields.insert(
            "remote_path".to_owned(),
            serde_json::Value::String(resolved.remote_path.clone()),
        );
        fields.insert(
            "bytes_written".to_owned(),
            serde_json::Value::from(bytes_written),
        );
        crate::logging::emit(
            owo_ctl::logging::LogLevel::Info,
            "print::ftps",
            "ftps.upload_completed",
            fields,
        );

        Ok(UploadedProjectFile {
            remote_path: resolved.remote_path,
            project_url: resolved.project_url,
            bytes_written,
            sha256_hex,
        })
    }

    /// Lists printable `.3mf` / `.gcode.3mf` file names in the FTPS root with `NLST`.
    ///
    /// Uses the same pinned/TOFU verifier, session-reused data channel and PASV IP check as
    /// uploads. The listing is capped at `FTPS_MAX_LIST_BYTES`; names are reduced to their last
    /// path segment, names with control characters are dropped, and at most
    /// `FTPS_MAX_LIST_ENTRIES` sorted names are returned.
    pub async fn list_files(&self) -> Result<Vec<String>, PrintError> {
        let mut session = self.login().await?;
        let mut data_tls = self.open_data_channel(&mut session, "NLST\r\n").await?;

        let mut raw = Vec::new();
        let read = timeout(
            self.config.io_timeout,
            (&mut data_tls)
                .take(FTPS_MAX_LIST_BYTES as u64 + 1)
                .read_to_end(&mut raw),
        )
        .await
        .map_err(|_| PrintError::ProtocolError("FTPS NLST data read timed out".to_owned()))?;
        drop(data_tls);
        // A server closing without TLS close_notify still ends the listing; 226 confirms it.
        if let Err(err) = read
            && err.kind() != std::io::ErrorKind::UnexpectedEof
        {
            return Err(surface_control_rejection_or(&mut session.ctrl, err.into()).await);
        }
        if raw.len() > FTPS_MAX_LIST_BYTES {
            return Err(PrintError::ProtocolError(format!(
                "FTPS NLST listing exceeded {FTPS_MAX_LIST_BYTES} bytes"
            )));
        }
        self.finish_transfer(session, "NLST completion").await?;

        let text = String::from_utf8(raw)
            .map_err(|_| PrintError::ProtocolError("FTPS NLST listing is not UTF-8".to_owned()))?;
        Ok(printable_names(&text))
    }

    /// Connects, verifies the TLS pin (or captures one, TOFU), logs in as `bblp` with the
    /// Keychain Access Code, and sets `PBSZ 0`, `PROT P` and `TYPE I`.
    async fn login(&self) -> Result<ControlSession, PrintError> {
        let access_code = load_access_code(self.credentials.as_ref(), &self.config.serial)?;

        // TOFU: with no static pin, later sessions must present the first-seen cert, so a LAN
        // MITM swapping certs between sessions fails closed.
        let effective_pin = self
            .config
            .tls_cert_sha256
            .clone()
            .or_else(|| self.captured_tls_fingerprint());
        let verifier = Arc::new(PinnedLanCertVerifier::from_optional_pin(
            effective_pin.as_deref(),
        )?);
        let tls_config = build_ftps_tls_config(Arc::clone(&verifier))?;
        let connector = TlsConnector::from(Arc::clone(&tls_config));

        // Exact same ServerName MUST be used for both control and PASV data handshakes so
        // rustls resolves the cached TLS session instead of triggering a fresh handshake.
        let server_name = ServerName::IpAddress(IpAddr::V4(self.config.addr.ip().addr()).into());

        let ctrl_tcp = timeout(
            self.config.io_timeout,
            TcpStream::connect(self.config.addr.to_socket_addr()),
        )
        .await
        .map_err(|_| {
            PrintError::ProtocolError(format!(
                "timed out connecting to FTPS control port {}",
                self.config.addr
            ))
        })??;

        let ctrl_tls = timeout(
            self.config.io_timeout,
            connector.connect(server_name.clone(), ctrl_tcp),
        )
        .await
        .map_err(|_| PrintError::ProtocolError("FTPS control TLS handshake timed out".to_owned()))?
        .map_err(|err| map_handshake_error("FTPS control TLS handshake failed", &err))?;

        if let Some(fp) = verifier.captured_fingerprint_hex() {
            let mut guard = self
                .last_captured_fingerprint
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *guard = Some(fp);
        }

        let mut ctrl = BufReader::new(ctrl_tls);
        let greeting = read_ftp_reply(&mut ctrl, self.config.io_timeout).await?;
        expect_ftp_code(&greeting, &[FTP_CODE_SERVICE_READY], "FTPS greeting")?;

        let user_cmd = format!("USER {BAMBU_FTPS_USERNAME}\r\n");
        let user_reply =
            send_ftp_command(&mut ctrl, user_cmd.as_bytes(), self.config.io_timeout).await?;
        expect_ftp_code(
            &user_reply,
            &[FTP_CODE_USER_LOGGED_IN, FTP_CODE_NEED_PASSWORD],
            "USER",
        )?;

        if user_reply.code == FTP_CODE_NEED_PASSWORD {
            let mut pass_cmd = Zeroizing::new(Vec::with_capacity(
                5 + access_code.expose_secret().len() + 2,
            ));
            pass_cmd.extend_from_slice(b"PASS ");
            pass_cmd.extend_from_slice(access_code.expose_secret().as_bytes());
            pass_cmd.extend_from_slice(b"\r\n");
            let pass_res = send_ftp_command(&mut ctrl, &pass_cmd, self.config.io_timeout).await;
            drop(pass_cmd);
            drop(access_code);
            let pass_reply = pass_res?;
            // Omit server reply text on PASS failure so a hostile server echoing the password cannot leak it.
            if pass_reply.code != FTP_CODE_USER_LOGGED_IN {
                return Err(PrintError::ProtocolError(format!(
                    "FTPS PASS rejected with code {}",
                    pass_reply.code
                )));
            }
        } else {
            drop(access_code);
        }

        let pbsz_reply = send_ftp_command(&mut ctrl, b"PBSZ 0\r\n", self.config.io_timeout).await?;
        expect_ftp_code(&pbsz_reply, &[FTP_CODE_COMMAND_OK], "PBSZ 0")?;

        let prot_reply = send_ftp_command(&mut ctrl, b"PROT P\r\n", self.config.io_timeout).await?;
        expect_ftp_code(&prot_reply, &[FTP_CODE_COMMAND_OK], "PROT P")?;

        let type_reply = send_ftp_command(&mut ctrl, b"TYPE I\r\n", self.config.io_timeout).await?;
        expect_ftp_code(&type_reply, &[FTP_CODE_COMMAND_OK], "TYPE I")?;

        Ok(ControlSession {
            ctrl,
            connector,
            server_name,
        })
    }

    /// Enters PASV (data IP pinned to the printer), sends `transfer_cmd` (CRLF-terminated) and
    /// returns the session-resumed TLS data stream.
    async fn open_data_channel(
        &self,
        session: &mut ControlSession,
        transfer_cmd: &str,
    ) -> Result<TlsStream<TcpStream>, PrintError> {
        let ctrl = &mut session.ctrl;
        let pasv_reply = send_ftp_command(ctrl, b"PASV\r\n", self.config.io_timeout).await?;
        expect_ftp_code(&pasv_reply, &[FTP_CODE_ENTERING_PASSIVE], "PASV")?;

        // A 227 naming any IP but the pinned printer fails closed, blocking PASV bounce/SSRF.
        let data_addr = parse_pasv_response(&pasv_reply.text, self.config.addr)?;

        // Open data TCP socket into server backlog before the transfer command so vsftpd
        // accepts it immediately after issuing 150 and then negotiates the resumed TLS handshake.
        let data_tcp = timeout(
            self.config.io_timeout,
            TcpStream::connect(data_addr.to_socket_addr()),
        )
        .await
        .map_err(|_| {
            PrintError::ProtocolError(format!(
                "timed out connecting to FTPS PASV data port {data_addr}"
            ))
        })??;

        let stage = transfer_cmd.split_whitespace().next().unwrap_or("transfer");
        let reply = send_ftp_command(ctrl, transfer_cmd.as_bytes(), self.config.io_timeout).await?;
        expect_ftp_code(
            &reply,
            &[FTP_CODE_DATA_ALREADY_OPEN, FTP_CODE_FILE_OK_OPENING_DATA],
            stage,
        )?;

        let data_tls_res = timeout(
            self.config.io_timeout,
            session
                .connector
                .connect(session.server_name.clone(), data_tcp),
        )
        .await;
        match data_tls_res {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(err)) => {
                let mapped = map_handshake_error("FTPS data TLS handshake failed", &err);
                if matches!(mapped, PrintError::TlsPinMismatch { .. }) {
                    return Err(mapped);
                }
                Err(surface_control_rejection_or(&mut session.ctrl, mapped).await)
            }
            Err(_) => Err(surface_control_rejection_or(
                &mut session.ctrl,
                PrintError::ProtocolError("FTPS data TLS handshake timed out".to_owned()),
            )
            .await),
        }
    }

    /// Reads the transfer's completion reply, then sends a best-effort `QUIT`.
    async fn finish_transfer(
        &self,
        mut session: ControlSession,
        stage: &str,
    ) -> Result<(), PrintError> {
        let done_reply = read_ftp_reply(&mut session.ctrl, self.config.io_timeout).await?;
        expect_ftp_code(
            &done_reply,
            &[FTP_CODE_TRANSFER_COMPLETE, FTP_CODE_FILE_ACTION_OK],
            stage,
        )?;

        // Best-effort QUIT: the transfer already completed, so a failed goodbye must not fail it.
        let _ = send_ftp_command(
            &mut session.ctrl,
            b"QUIT\r\n",
            Duration::from_secs(FTPS_ERROR_REPLY_TIMEOUT_SECS),
        )
        .await;
        let _ = timeout(
            Duration::from_secs(FTPS_ERROR_REPLY_TIMEOUT_SECS),
            session.ctrl.get_mut().shutdown(),
        )
        .await;
        Ok(())
    }
}

/// A logged-in control channel plus what its data channels need to resume the same TLS session.
struct ControlSession {
    /// Buffered TLS control stream.
    ctrl: BufReader<TlsStream<TcpStream>>,
    /// Connector sharing the session cache with the control handshake.
    connector: TlsConnector,
    /// Server name reused verbatim so the data handshake resumes.
    server_name: ServerName<'static>,
}

/// Keeps the `.3mf` / `.gcode.3mf` entries of an `NLST` listing: last path segment only, no
/// control characters, at most `MAX_REMOTE_SEGMENT_LEN` bytes, sorted, deduplicated, and capped
/// at `FTPS_MAX_LIST_ENTRIES`.
fn printable_names(listing: &str) -> Vec<String> {
    let mut names: Vec<String> = listing
        .lines()
        .filter_map(|line| line.rsplit('/').next())
        .filter(|name| {
            !name.is_empty()
                && name.len() <= MAX_REMOTE_SEGMENT_LEN
                && !name.chars().any(char::is_control)
                && name.to_ascii_lowercase().ends_with(".3mf")
        })
        .map(str::to_owned)
        .collect();
    names.sort();
    names.dedup();
    names.truncate(FTPS_MAX_LIST_ENTRIES);
    names
}

/// Turns a data-channel failure into the control channel's own rejection when one arrives.
///
/// Polls `ctrl` for one reply for at most `FTPS_ERROR_REPLY_TIMEOUT_SECS`. Returns a
/// `ProtocolError` carrying that reply's code and text, or `fallback` when no reply parses
/// in time.
async fn surface_control_rejection_or(
    ctrl: &mut BufReader<TlsStream<TcpStream>>,
    fallback: PrintError,
) -> PrintError {
    if let Ok(ctrl_reply) =
        read_ftp_reply(ctrl, Duration::from_secs(FTPS_ERROR_REPLY_TIMEOUT_SECS)).await
    {
        return PrintError::ProtocolError(format!(
            "FTPS transfer failed (server reply {}): {}",
            ctrl_reply.code, ctrl_reply.text
        ));
    }
    fallback
}

/// Builds a shared `rustls::ClientConfig` backed by `ClientSessionMemoryCache` so
/// Implicit FTPS control and `PASV` data handshakes resume the exact same TLS session.
fn build_ftps_tls_config(
    verifier: Arc<PinnedLanCertVerifier>,
) -> Result<Arc<ClientConfig>, PrintError> {
    let mut config = ClientConfig::builder_with_provider(lan_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|err| {
            PrintError::ProtocolError(format!("failed to configure FTPS TLS versions: {err}"))
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    config.resumption = Resumption::store(Arc::new(ClientSessionMemoryCache::new(
        FTPS_SESSION_CACHE_CAPACITY,
    )));

    Ok(Arc::new(config))
}

/// Parses an RFC 959 `227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)` reply and enforces that
/// the server-returned IP matches the pinned printer control `LanIp` (blocking PASV SSRF/bounce).
pub fn parse_pasv_response(
    reply: &str,
    control_addr: LanSocketAddr,
) -> Result<LanSocketAddr, PrintError> {
    let open = reply.find('(').ok_or_else(|| {
        PrintError::ProtocolError(format!("malformed PASV reply (missing '('): {reply}"))
    })?;
    let close = reply[open + 1..].find(')').ok_or_else(|| {
        PrintError::ProtocolError(format!("malformed PASV reply (missing ')'): {reply}"))
    })?;
    let tuple = &reply[open + 1..open + 1 + close];

    let mut parts = tuple.split(',');
    let mut nums = [0u8; 6];
    for slot in &mut nums {
        let token = parts.next().ok_or_else(|| {
            PrintError::ProtocolError(format!("malformed PASV reply (expected 6 octets): {reply}"))
        })?;
        *slot = token.trim().parse::<u8>().map_err(|_| {
            PrintError::ProtocolError(format!("malformed PASV octet '{token}' in reply: {reply}"))
        })?;
    }
    if parts.next().is_some() {
        return Err(PrintError::ProtocolError(format!(
            "malformed PASV reply (trailing octets): {reply}"
        )));
    }

    let pasv_ip = Ipv4Addr::new(nums[0], nums[1], nums[2], nums[3]);
    let pasv_port = (u16::from(nums[4]) << 8) | u16::from(nums[5]);

    if pasv_ip != control_addr.ip().addr() {
        return Err(PrintError::NonLanAddressRejected(format!(
            "FTPS PASV response IP {pasv_ip} does not match pinned printer LAN IP {}",
            control_addr.ip()
        )));
    }

    control_addr.with_port(pasv_port)
}

/// One complete (possibly multi-line) RFC 959 FTP reply.
#[derive(Debug)]
struct FtpReply {
    /// Three-digit status code.
    code: u16,
    /// Final status line, CR/LF trimmed; may echo attacker-controlled server text.
    text: String,
}

/// Writes `cmd_bytes` (already CRLF-terminated) to the control channel and reads its reply.
///
/// The write, flush and read each get `io_timeout`. Fails with `ProtocolError` on timeout or
/// a malformed reply, and with the I/O error on a broken socket.
async fn send_ftp_command(
    ctrl: &mut BufReader<TlsStream<TcpStream>>,
    cmd_bytes: &[u8],
    io_timeout: Duration,
) -> Result<FtpReply, PrintError> {
    timeout(io_timeout, async {
        ctrl.get_mut().write_all(cmd_bytes).await?;
        ctrl.get_mut().flush().await
    })
    .await
    .map_err(|_| PrintError::ProtocolError("FTPS control write timed out".to_owned()))??;

    read_ftp_reply(ctrl, io_timeout).await
}

/// Reads one RFC 959 reply, following `NNN-` continuation lines to the closing `NNN ` line.
///
/// Each line is capped at `FTPS_MAX_RESPONSE_LINE_BYTES` and the reply at
/// `FTPS_MAX_RESPONSE_LINES`, so a hostile server cannot grow memory without bound. Fails with
/// `ProtocolError` past either cap, on a first line with no 3-digit code or a bad separator,
/// or on timeout.
async fn read_ftp_reply<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    io_timeout: Duration,
) -> Result<FtpReply, PrintError> {
    let mut lines_read = 0usize;
    let mut expected_code: Option<u16> = None;

    loop {
        lines_read += 1;
        if lines_read > FTPS_MAX_RESPONSE_LINES {
            return Err(PrintError::ProtocolError(format!(
                "FTPS server exceeded maximum multi-line reply limit ({FTPS_MAX_RESPONSE_LINES})"
            )));
        }

        let line = read_bounded_utf8_line(reader, FTPS_MAX_RESPONSE_LINE_BYTES, io_timeout, "FTPS")
            .await?;
        let trimmed = line.trim_end_matches(['\r', '\n']);

        if let Some(code_str) = trimmed.get(0..3)
            && code_str.bytes().all(|b| b.is_ascii_digit())
            && let Ok(code) = code_str.parse::<u16>()
        {
            let sep = trimmed.as_bytes().get(3).copied();
            match expected_code {
                None => {
                    if sep == Some(b'-') {
                        expected_code = Some(code);
                    } else if sep.is_none() || sep == Some(b' ') {
                        return Ok(FtpReply {
                            code,
                            text: trimmed.to_owned(),
                        });
                    } else {
                        return Err(PrintError::ProtocolError(format!(
                            "malformed FTPS status line: {trimmed}"
                        )));
                    }
                }
                Some(want) => {
                    if code == want && (sep.is_none() || sep == Some(b' ')) {
                        return Ok(FtpReply {
                            code: want,
                            text: trimmed.to_owned(),
                        });
                    }
                }
            }
        } else if expected_code.is_none() {
            return Err(PrintError::ProtocolError(format!(
                "invalid FTPS reply without 3-digit status code: {trimmed}"
            )));
        }
    }
}

/// Fails with `ProtocolError` naming `stage`, the code and the reply text unless
/// `reply.code` is in `allowed`.
fn expect_ftp_code(reply: &FtpReply, allowed: &[u16], stage: &str) -> Result<(), PrintError> {
    if allowed.contains(&reply.code) {
        return Ok(());
    }
    Err(PrintError::ProtocolError(format!(
        "FTPS {stage} rejected with code {}: {}",
        reply.code, reply.text
    )))
}

/// Streams `file` over the TLS data channel in `FTPS_UPLOAD_CHUNK_BYTES` chunks, then flushes
/// and sends TLS `close_notify`.
///
/// Calls `on_progress(sent, total)` after each chunk and returns the bytes sent with their
/// lowercase SHA-256 hex. Fails with `ProtocolError` if the file grows past or ends short of
/// `expected_total_bytes`, or a write or shutdown passes `io_timeout`.
async fn stream_file_to_data_socket(
    mut file: File,
    expected_total_bytes: u64,
    data_tls: &mut TlsStream<TcpStream>,
    io_timeout: Duration,
    on_progress: &ProgressCallback,
) -> Result<(u64, String), PrintError> {
    let mut hasher = Sha256::new();
    let mut chunk = vec![0u8; FTPS_UPLOAD_CHUNK_BYTES];
    let mut bytes_sent = 0u64;

    loop {
        let read_len = file.read(&mut chunk).await?;
        if read_len == 0 {
            break;
        }
        let read_u64 = u64::try_from(read_len)
            .map_err(|_| PrintError::ProtocolError("FTPS chunk length overflows u64".to_owned()))?;
        let next_bytes_sent = bytes_sent.checked_add(read_u64).ok_or_else(|| {
            PrintError::ProtocolError("FTPS uploaded byte counter overflow".to_owned())
        })?;
        if next_bytes_sent > expected_total_bytes {
            return Err(PrintError::ProtocolError(format!(
                "local 3MF file grew during upload (expected {expected_total_bytes} bytes)"
            )));
        }

        let slice = &chunk[..read_len];
        hasher.update(slice);

        timeout(io_timeout, data_tls.write_all(slice))
            .await
            .map_err(|_| PrintError::ProtocolError("FTPS data write timed out".to_owned()))??;

        bytes_sent = next_bytes_sent;
        on_progress(bytes_sent, expected_total_bytes);
    }

    if bytes_sent != expected_total_bytes {
        return Err(PrintError::ProtocolError(format!(
            "local 3MF file truncated during upload (sent {bytes_sent} of {expected_total_bytes} bytes)"
        )));
    }

    timeout(io_timeout, async {
        data_tls.flush().await?;
        data_tls.shutdown().await
    })
    .await
    .map_err(|_| PrintError::ProtocolError("FTPS data shutdown timed out".to_owned()))??;

    let digest = hasher.finalize();
    Ok((bytes_sent, encode_hex_lower(&digest)))
}
