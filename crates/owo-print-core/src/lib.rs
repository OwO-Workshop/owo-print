// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust domain primitives, fail-closed LAN firewall guards, Keychain credentials,
//! configuration schemas, physical-safety validators, the Micro-Approval Card queue, and backend
//! traits, and the local print queue with its build-plate gate for OwO Print.

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod approval;
pub mod backend;
pub mod config;
pub mod credentials;
pub mod domain;
pub mod error;
pub mod lan_guard;
pub mod lan_ip;
pub mod mux_bridge;
pub mod printer_id;
pub mod queue;
pub mod safety;
pub mod terminal_bridge;

pub use approval::{
    APPROVAL_ID_PREFIX, ApprovalDecision, ApprovalId, ApprovalQueue, ApprovalRecord,
    ApprovalStatus, CAMERA_UNAVAILABLE_BANNER, CameraSnapshotRef, DEFAULT_APPROVAL_TTL_SECS,
    InMemoryApprovalQueue, MAX_APPROVAL_RECORDS, MAX_APPROVAL_TTL_SECS, MAX_PENDING_APPROVALS,
    MIN_APPROVAL_TTL_SECS, Revalidate, StagedAction, StagedUpload, UnixMsClock,
    ensure_pending_capacity, system_unix_ms,
};
pub use backend::{CameraFrameStream, PrinterBackend, ProgressCallback};
pub use config::{
    CameraProtocol, DaemonConfig, FleetConfig, MAX_CONFIG_TOML_BYTES, PRINT_SCHEMA_VERSION,
    PrinterBackendKind, PrinterProfile, SafetyConfig, SlicerBackendKind, SlicerConfig,
};
#[cfg(target_os = "macos")]
pub use credentials::MacOsKeychainStore;
pub use credentials::{
    AccessCode, CredentialStore, DEFAULT_KEYCHAIN_SERVICE, InMemoryCredentialStore,
    MAX_PRINTER_SERIAL_LEN, MIN_PRINTER_SERIAL_LEN, validate_printer_serial,
};
pub use domain::{
    AMS_SLOTS_PER_UNIT, AmsMapping, AmsSlotRef, AmsUnit, CameraFrame, CameraFrameFormat,
    EXTERNAL_SPOOL_TRAY_ID, FilamentTray, GcodeState, HmsAlert, HmsSeverity, HolderLabel,
    LEGACY_UNUSED_AMS_INDEX, LightMode, LightStates, MAX_TELEMETRY_AGE, NozzleState,
    PrinterCommand, PrinterModel, PrinterTelemetry, ProjectFileRequest, SpeedProfile,
    UNUSED_AMS_SLOT_REF, UploadTarget, UploadedProjectFile, VORTEK_MAX_SLOT, VORTEK_MIN_SLOT,
    VortekHolderPosition, VortekHolderState, VortekRackState, VortekSlot,
    hms_indicates_filament_runout, hms_indicates_spaghetti, is_filament_runout_hms,
    is_spaghetti_hms,
};
pub use error::PrintError;
pub use lan_guard::{LanGuard, LanIp, LanSocketAddr};
pub use lan_ip::{LanIpError, LanIpValidator, LanPrinterIp};
pub use mux_bridge::{
    DEFAULT_DEBOUNCE_MS, DEFAULT_MUX_FOLDER, DEFAULT_MUX_SOCKET_PATH, DEFAULT_RECONNECT_INITIAL_MS,
    DEFAULT_RECONNECT_MAX_MS, MuxBridgeConfig, MuxBridgeController, MuxBridgeError, MuxBridgeMode,
    MuxSessionClient, MuxSessionRegistration, MuxSessionStatus, MuxSessionUpdate,
    PrinterBridgeInput, SimMuxBridgeClient, SimStatusCall, reduce_fleet_status,
    reduce_printer_status, sanitize_sidebar_text,
};
pub use printer_id::{PrinterId, PrinterIdError};
pub use queue::{
    JobEnd, JobId, MAX_QUEUED_JOBS, PLATE_CLEAR_TOOL, PlateReadiness, PrintQueue, QueuedJob,
};
pub use safety::{
    GCODE_HARD_BLOCKLIST, GcodeFilter, MAX_GCODE_LINE_BYTES, MAX_GCODE_LINES, TempCaps,
};
pub use terminal_bridge::{
    ACCENT_ALERT_CORAL, ACCENT_IDLE_VIOLET, ACCENT_STATUS_GREEN, ACCENT_WORKING_AMBER,
    AVATAR_SUBTITLE_MAX_BYTES, CARD_LINE_MAX_BYTES, CARD_MAX_LINES, CARD_TITLE_MAX_BYTES,
    CP2102N_USB_VID, DEFAULT_BROKER_SOCKET_PATH, DEFAULT_TERMINAL_DEBOUNCE_MS,
    DEFAULT_TERMINAL_RECONNECT_INITIAL_MS, DEFAULT_TERMINAL_RECONNECT_MAX_MS, ESPRESSIF_USB_VID,
    SimPrintTerminalBridge, StatusCard, TerminalAvatarState, TerminalBridgeClient,
    TerminalBridgeConfig, TerminalBridgeController, TerminalBridgeError, TerminalCommand,
    TerminalPrintPhase, TerminalPrinterInput, TerminalState, UsbSerialCandidate,
    WIRE_FRAME_COMMAND, WIRE_FRAME_RESPONSE, WIRE_MAX_RAW_FRAME_BYTES, WIRE_PROTOCOL_VERSION,
    WireFrame, cobs_decode, cobs_encode, crc16_ccitt_false, decode_wire_frame, encode_wire_command,
    is_valid_hex_color, reduce_printer_terminal_state, reduce_terminal_state,
    sanitize_terminal_text, select_usb_cdc_ports, truncate_utf8_bytes,
};
