// SPDX-License-Identifier: Apache-2.0

//! Async LAN-only Bambu Lab Implicit FTPS (`:990`) uploader with mandatory `vsftpd`
//! TLS session reuse (`ClientSessionMemoryCache` + identical `ServerName`), strict PASV
//! IP firewall enforcement, zeroized password buffers, and streaming chunked `STOR`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::{Arc, Mutex};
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
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

use crate::ftps::validate::{resolve_upload_paths, validate_3mf_file};
use crate::ftps::{
    BAMBU_FTPS_USERNAME, DEFAULT_PLATE_INDEX, FTPS_IO_TIMEOUT_SECS, FTPS_UPLOAD_CHUNK_BYTES,
};
use crate::tls::{PinnedLanCertVerifier, lan_crypto_provider, parse_sha256_hex};

/// Capacity of the shared `rustls` `ClientSessionMemoryCache` across control & PASV data sockets.
const FTPS_SESSION_CACHE_CAPACITY: usize = 32;

/// Maximum byte length of a single FTP control reply line.
const FTPS_MAX_RESPONSE_LINE_BYTES: usize = 4096;

/// Maximum number of lines accepted in a multi-line RFC 959 FTP reply.
const FTPS_MAX_RESPONSE_LINES: usize = 64;

/// Maximum timeout in seconds when polling control channel after a data-channel write error.
const FTPS_ERROR_REPLY_TIMEOUT_SECS: u64 = 2;

/// Validated configuration for `BambuFtpsUploader`.
///
/// Accepts strictly `LanSocketAddr` so public IPs, CGNAT, and DNS hostnames fail closed
/// by construction.
#[derive(Debug, Clone)]
pub struct BambuFtpsConfig {
    pub addr: LanSocketAddr,
    pub serial: String,
    pub tls_cert_sha256: Option<String>,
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
    config: BambuFtpsConfig,
    credentials: Arc<dyn CredentialStore>,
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
            .ok()
            .and_then(|guard| guard.clone())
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

    /// Validates `local_path` for `plate_index` and `target`, then uploads over Implicit FTPS (`:990`).
    pub async fn upload_3mf_for_plate(
        &self,
        local_path: &Path,
        target: UploadTarget,
        plate_index: u32,
        on_progress: ProgressCallback,
    ) -> Result<UploadedProjectFile, PrintError> {
        // PROG-064: validate remote target and local .3mf archive before opening any socket.
        let resolved = resolve_upload_paths(&target)?;
        let validated_meta = validate_3mf_file(local_path, plate_index)?;

        let access_code = self
            .credentials
            .get_access_code(&self.config.serial)?
            .ok_or_else(|| {
                PrintError::KeychainError(format!(
                    "missing LAN access code in credential store for printer '{}'",
                    self.config.serial
                ))
            })?;

        let verifier = Arc::new(PinnedLanCertVerifier::from_optional_pin(
            self.config.tls_cert_sha256.as_deref(),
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
        .map_err(|err| map_tls_error(&verifier, "FTPS control TLS handshake failed", err))?;

        if let Some(fp) = verifier.captured_fingerprint_hex()
            && let Ok(mut guard) = self.last_captured_fingerprint.lock()
        {
            *guard = Some(fp);
        }

        let mut ctrl = BufReader::new(ctrl_tls);
        let greeting = read_ftp_reply(&mut ctrl, self.config.io_timeout).await?;
        expect_ftp_code(&greeting, &[220], "FTPS greeting")?;

        // Authenticate with USER bblp + zeroized PASS <access_code>.
        let user_cmd = format!("USER {BAMBU_FTPS_USERNAME}\r\n");
        let user_reply =
            send_ftp_command(&mut ctrl, user_cmd.as_bytes(), self.config.io_timeout).await?;
        expect_ftp_code(&user_reply, &[230, 331], "USER")?;

        if user_reply.code == 331 {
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
            expect_ftp_code(&pass_reply, &[230], "PASS")?;
        } else {
            drop(access_code);
        }

        let pbsz_reply = send_ftp_command(&mut ctrl, b"PBSZ 0\r\n", self.config.io_timeout).await?;
        expect_ftp_code(&pbsz_reply, &[200], "PBSZ 0")?;

        let prot_reply = send_ftp_command(&mut ctrl, b"PROT P\r\n", self.config.io_timeout).await?;
        expect_ftp_code(&prot_reply, &[200], "PROT P")?;

        let type_reply = send_ftp_command(&mut ctrl, b"TYPE I\r\n", self.config.io_timeout).await?;
        expect_ftp_code(&type_reply, &[200], "TYPE I")?;

        let pasv_reply = send_ftp_command(&mut ctrl, b"PASV\r\n", self.config.io_timeout).await?;
        expect_ftp_code(&pasv_reply, &[227], "PASV")?;

        // Fail closed if server returns a non-LAN or foreign IP in 227 response.
        let data_addr = parse_pasv_response(&pasv_reply.text, self.config.addr)?;

        // Open data TCP socket into server backlog before STOR so vsftpd accepts it immediately
        // after issuing 150 and then negotiates the resumed TLS data handshake.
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

        let stor_cmd = format!("STOR {}\r\n", resolved.remote_path);
        let stor_reply =
            send_ftp_command(&mut ctrl, stor_cmd.as_bytes(), self.config.io_timeout).await?;
        expect_ftp_code(&stor_reply, &[125, 150], "STOR")?;

        let mut data_tls = timeout(
            self.config.io_timeout,
            connector.connect(server_name, data_tcp),
        )
        .await
        .map_err(|_| PrintError::ProtocolError("FTPS data TLS handshake timed out".to_owned()))?
        .map_err(|err| map_tls_error(&verifier, "FTPS data TLS handshake failed", err))?;

        let transfer_result = stream_file_to_data_socket(
            local_path,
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
                // Surface server-side control rejection (e.g. 522 session reuse required) if present.
                if let Ok(ctrl_reply) = read_ftp_reply(
                    &mut ctrl,
                    Duration::from_secs(FTPS_ERROR_REPLY_TIMEOUT_SECS),
                )
                .await
                {
                    return Err(PrintError::ProtocolError(format!(
                        "FTPS STOR failed (server reply {}): {}",
                        ctrl_reply.code, ctrl_reply.text
                    )));
                }
                return Err(data_err);
            }
        };

        drop(data_tls);

        let done_reply = read_ftp_reply(&mut ctrl, self.config.io_timeout).await?;
        expect_ftp_code(&done_reply, &[226, 250], "STOR completion")?;

        // Best-effort clean QUIT + TLS close_notify on control channel.
        let _ = send_ftp_command(
            &mut ctrl,
            b"QUIT\r\n",
            Duration::from_secs(FTPS_ERROR_REPLY_TIMEOUT_SECS),
        )
        .await;
        let _ = timeout(
            Duration::from_secs(FTPS_ERROR_REPLY_TIMEOUT_SECS),
            ctrl.get_mut().shutdown(),
        )
        .await;

        Ok(UploadedProjectFile {
            remote_path: resolved.remote_path,
            project_url: resolved.project_url,
            bytes_written,
            sha256_hex,
        })
    }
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

#[derive(Debug)]
struct FtpReply {
    code: u16,
    text: String,
}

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

        let line = read_bounded_line(reader, io_timeout).await?;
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

async fn read_bounded_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    io_timeout: Duration,
) -> Result<String, PrintError> {
    let mut buf = Vec::with_capacity(128);
    let bytes_read = timeout(
        io_timeout,
        reader
            .take((FTPS_MAX_RESPONSE_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf),
    )
    .await
    .map_err(|_| PrintError::ProtocolError("FTPS control read timed out".to_owned()))??;

    if bytes_read == 0 {
        return Err(PrintError::ProtocolError(
            "FTPS control connection closed unexpectedly".to_owned(),
        ));
    }
    if buf.len() > FTPS_MAX_RESPONSE_LINE_BYTES {
        return Err(PrintError::ProtocolError(format!(
            "FTPS response line exceeded maximum length of {FTPS_MAX_RESPONSE_LINE_BYTES} bytes"
        )));
    }

    String::from_utf8(buf).map_err(|_| {
        PrintError::ProtocolError("FTPS server sent non-UTF-8 control response".to_owned())
    })
}

fn expect_ftp_code(reply: &FtpReply, allowed: &[u16], stage: &str) -> Result<(), PrintError> {
    if allowed.contains(&reply.code) {
        return Ok(());
    }
    Err(PrintError::ProtocolError(format!(
        "FTPS {stage} rejected with code {}: {}",
        reply.code, reply.text
    )))
}

async fn stream_file_to_data_socket(
    local_path: &Path,
    expected_total_bytes: u64,
    data_tls: &mut TlsStream<TcpStream>,
    io_timeout: Duration,
    on_progress: &ProgressCallback,
) -> Result<(u64, String), PrintError> {
    let mut file = File::open(local_path).await?;
    let total_bytes = file.metadata().await?.len();
    if total_bytes != expected_total_bytes {
        return Err(PrintError::ProtocolError(format!(
            "local 3MF file size changed between validation ({expected_total_bytes}) and upload ({total_bytes})"
        )));
    }

    let mut hasher = Sha256::new();
    let mut chunk = vec![0u8; FTPS_UPLOAD_CHUNK_BYTES];
    let mut bytes_sent = 0u64;

    loop {
        let read_len = file.read(&mut chunk).await?;
        if read_len == 0 {
            break;
        }
        let slice = &chunk[..read_len];
        hasher.update(slice);

        timeout(io_timeout, data_tls.write_all(slice))
            .await
            .map_err(|_| PrintError::ProtocolError("FTPS data write timed out".to_owned()))??;

        bytes_sent = bytes_sent
            .checked_add(u64::try_from(read_len).map_err(|_| {
                PrintError::ProtocolError("FTPS chunk length overflows u64".to_owned())
            })?)
            .ok_or_else(|| {
                PrintError::ProtocolError("FTPS uploaded byte counter overflow".to_owned())
            })?;

        on_progress(bytes_sent, total_bytes);
    }

    timeout(io_timeout, async {
        data_tls.flush().await?;
        data_tls.shutdown().await
    })
    .await
    .map_err(|_| PrintError::ProtocolError("FTPS data shutdown timed out".to_owned()))??;

    let digest = hasher.finalize();
    let sha_hex = encode_hex_slice(&digest);
    Ok((bytes_sent, sha_hex))
}

fn map_tls_error(
    verifier: &PinnedLanCertVerifier,
    context: &str,
    err: std::io::Error,
) -> PrintError {
    if let Some(mismatch) = verifier.last_mismatch() {
        return PrintError::TlsPinMismatch {
            expected: mismatch.expected,
            actual: mismatch.actual,
        };
    }
    PrintError::ProtocolError(format!("{context}: {err}"))
}

fn encode_hex_slice(bytes: &[u8]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(HEX_DIGITS[usize::from(byte & 0x0F)]));
    }
    out
}
