// SPDX-License-Identifier: Apache-2.0

//! `owo-hw-broker` `0600` `AF_UNIX` Service RPC v1 client, optional direct `VID 0x303A` USB CDC
//! Wire Protocol v1 fallback, and `owo-printd` background bridge worker.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use owo_print_core::{
    GcodeState, MAX_TELEMETRY_AGE, PlateReadiness, PrintQueue, PrinterTelemetry,
    TerminalBridgeClient, TerminalBridgeConfig, TerminalBridgeController, TerminalBridgeError,
    TerminalCommand, TerminalPrinterInput, UsbSerialCandidate, encode_wire_command,
    select_usb_cdc_ports,
};
use serde_json::{Map, Value, json};

use crate::ctl_client::LiveService;
use crate::daemon::{new_error, set_current_thread_utility_qos};
use crate::ipc::{IpcError, RpcClient};
use crate::paths::{Paths, find_symlink_ancestor, resolve_private_socket_path};
use crate::queue_store::QueueStore;
use crate::service::PrintService;

/// Per-call read/write timeout on `owo-hw-broker`'s `broker.sock`.
const BROKER_IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Minimum and maximum sleep interval for the background bridge loop when enabled.
const MIN_POLL_MS: u64 = 250;
const MAX_POLL_MS: u64 = 1_000;

/// Expands `~/` against `home`, rejects traversal/control chars and any symlinked component.
pub fn resolve_broker_socket_path(home: &Path, raw: &str) -> Result<PathBuf, TerminalBridgeError> {
    resolve_private_socket_path(home, raw, "terminal_bridge.broker_socket_path")
        .map_err(|err| TerminalBridgeError::Protocol(err.to_string()))
}

/// Maps a safe [`TerminalCommand`] to its canonical `owo-hw-broker` Service RPC v1 tool name
/// and arguments payload.
#[must_use]
pub fn command_to_broker_tool(cmd: &TerminalCommand) -> (&'static str, Value) {
    match cmd {
        TerminalCommand::ShowStatusCard(card) => (
            "owo_hardware_show_status_card",
            json!({
                "title": card.title,
                "lines": card.lines,
                "progress": card.progress,
                "accent": card.accent,
            }),
        ),
        TerminalCommand::SetAvatarState {
            state,
            subtitle,
            duration_ms,
        } => {
            let mut obj = Map::new();
            obj.insert("state".to_owned(), Value::String(state.as_str().to_owned()));
            if let Some(sub) = subtitle {
                obj.insert("subtitle".to_owned(), Value::String(sub.clone()));
            }
            if let Some(dur) = duration_ms {
                obj.insert("duration_ms".to_owned(), Value::from(*dur));
            }
            ("owo_hardware_set_avatar_state", Value::Object(obj))
        }
        TerminalCommand::PlayFoley { clip_id } => {
            ("owo_hardware_play_foley", json!({ "clip_id": clip_id }))
        }
        TerminalCommand::SetAmbientRgb { mode, color } => (
            "owo_hardware_set_ambient_rgb",
            json!({ "mode": mode, "color": color }),
        ),
        TerminalCommand::ClearCard => ("owo_hardware_clear_card", json!({})),
    }
}

/// Maps a safe [`TerminalCommand`] to its Wire Protocol v1 JSON command object.
#[must_use]
pub fn command_to_wire_json(cmd: &TerminalCommand) -> Value {
    match cmd {
        TerminalCommand::ShowStatusCard(card) => json!({
            "cmd": "card.show",
            "title": card.title,
            "lines": card.lines,
            "progress": card.progress,
            "accent": card.accent,
        }),
        TerminalCommand::SetAvatarState {
            state,
            subtitle,
            duration_ms,
        } => {
            let mut obj = Map::new();
            obj.insert("cmd".to_owned(), Value::String("avatar.set".to_owned()));
            obj.insert("state".to_owned(), Value::String(state.as_str().to_owned()));
            if let Some(sub) = subtitle {
                obj.insert("subtitle".to_owned(), Value::String(sub.clone()));
            }
            if let Some(dur) = duration_ms {
                obj.insert("duration_ms".to_owned(), Value::from(*dur));
            }
            Value::Object(obj)
        }
        TerminalCommand::PlayFoley { clip_id } => json!({
            "cmd": "foley.play",
            "clip_id": clip_id,
        }),
        TerminalCommand::SetAmbientRgb { mode, color } => json!({
            "cmd": "rgb.set",
            "mode": mode,
            "color": color,
        }),
        TerminalCommand::ClearCard => json!({ "cmd": "card.clear" }),
    }
}

/// Fail-closed `0600` `AF_UNIX` Service RPC v1 client for `owo-hw-broker`.
pub struct UnixHardwareBrokerClient {
    socket_path: PathBuf,
    io_timeout: Duration,
}

impl UnixHardwareBrokerClient {
    /// Creates a client targeting an explicit, already-resolved broker socket path.
    #[must_use]
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            io_timeout: BROKER_IO_TIMEOUT,
        }
    }

    /// Resolves and validates `[terminal_bridge].broker_socket_path` (or the default broker socket).
    pub fn from_config(
        paths: &Paths,
        config: &TerminalBridgeConfig,
    ) -> Result<Self, TerminalBridgeError> {
        let resolved = resolve_broker_socket_path(&paths.home, config.effective_socket_path())?;
        Ok(Self::new(resolved))
    }
}

impl TerminalBridgeClient for UnixHardwareBrokerClient {
    fn send(&self, command: &TerminalCommand) -> Result<(), TerminalBridgeError> {
        if let Some(link) = find_symlink_ancestor(&self.socket_path) {
            return Err(TerminalBridgeError::Protocol(format!(
                "refusing symlinked broker socket path {}",
                link.display()
            )));
        }

        let mut rpc = RpcClient::connect(&self.socket_path, self.io_timeout)
            .map_err(|err| TerminalBridgeError::Disconnected(err.to_string()))?;

        let (tool_name, arguments) = command_to_broker_tool(command);
        let result = rpc
            .call_tool(tool_name, arguments)
            .map_err(|err| match err {
                IpcError::Io { .. }
                | IpcError::StreamIo(_)
                | IpcError::PeerVerification(_)
                | IpcError::PeerUidMismatch { .. }
                | IpcError::InsecurePermissions { .. } => {
                    TerminalBridgeError::Disconnected(err.to_string())
                }
                other => TerminalBridgeError::Protocol(other.to_string()),
            })?;

        if result.is_error {
            let msg = result
                .content
                .first()
                .map(|c| c.text.as_str())
                .unwrap_or("owo-hw-broker tool error");
            let lower = msg.to_ascii_lowercase();
            if matches!(command, TerminalCommand::PlayFoley { .. })
                && (lower.contains("audio") || lower.contains("foley") || lower.contains("muted"))
            {
                return Err(TerminalBridgeError::AudioUnavailable(msg.to_owned()));
            }
            if lower.contains("not connected")
                || lower.contains("disconnected")
                || lower.contains("unplugged")
                || lower.contains("no device")
            {
                return Err(TerminalBridgeError::Disconnected(msg.to_owned()));
            }
            return Err(TerminalBridgeError::Protocol(msg.to_owned()));
        }
        Ok(())
    }
}

/// Optional direct USB CDC Wire Protocol v1 fallback (`VID 0x303A` `/dev/cu.*` only).
pub struct UsbCdcFallbackClient {
    next_seq: AtomicU16,
}

impl UsbCdcFallbackClient {
    /// Creates a new USB CDC fallback client (performs zero probes until `send` is called).
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_seq: AtomicU16::new(1),
        }
    }

    fn next_sequence(&self) -> u16 {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        if seq == 0 { 1 } else { seq }
    }
}

impl Default for UsbCdcFallbackClient {
    fn default() -> Self {
        Self::new()
    }
}

impl TerminalBridgeClient for UsbCdcFallbackClient {
    fn send(&self, command: &TerminalCommand) -> Result<(), TerminalBridgeError> {
        let candidates = discover_usb_serial_candidates();
        let selected = select_usb_cdc_ports(&candidates);
        let Some(port) = selected.first() else {
            return Err(TerminalBridgeError::Disconnected(
                "no Espressif VID 0x303A /dev/cu.* OwO Terminal port found".to_owned(),
            ));
        };

        let payload = serde_json::to_vec(&command_to_wire_json(command))
            .map_err(|err| TerminalBridgeError::Protocol(err.to_string()))?;
        let framed = encode_wire_command(self.next_sequence(), &payload)?;

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(&port.path)
            .map_err(|err| TerminalBridgeError::Disconnected(format!("{}: {err}", port.path)))?;
        file.write_all(&framed)
            .and_then(|()| file.flush())
            .map_err(|err| TerminalBridgeError::Disconnected(format!("{}: {err}", port.path)))?;
        Ok(())
    }
}

/// Primary `owo-hw-broker` client with optional `VID 0x303A` USB CDC fallback when enabled.
pub struct CompositeTerminalClient {
    broker: UnixHardwareBrokerClient,
    usb_fallback: Option<UsbCdcFallbackClient>,
}

impl CompositeTerminalClient {
    /// Builds a composite client from `[terminal_bridge]` config.
    pub fn from_config(
        paths: &Paths,
        config: &TerminalBridgeConfig,
    ) -> Result<Self, TerminalBridgeError> {
        let broker = UnixHardwareBrokerClient::from_config(paths, config)?;
        let usb_fallback = config.usb_fallback.then(UsbCdcFallbackClient::new);
        Ok(Self {
            broker,
            usb_fallback,
        })
    }
}

impl TerminalBridgeClient for CompositeTerminalClient {
    fn send(&self, command: &TerminalCommand) -> Result<(), TerminalBridgeError> {
        match self.broker.send(command) {
            Ok(()) => Ok(()),
            Err(TerminalBridgeError::Disconnected(broker_err)) => {
                if let Some(ref usb) = self.usb_fallback {
                    usb.send(command)
                } else {
                    Err(TerminalBridgeError::Disconnected(broker_err))
                }
            }
            Err(other) => Err(other),
        }
    }
}

/// Builds pure per-printer snapshots from `PrintService`'s in-memory telemetry and `queue.json`
/// without ever triggering network I/O or blocking prints.
#[must_use]
pub fn snapshot_terminal_inputs(service: &PrintService) -> Vec<TerminalPrinterInput> {
    let queue = QueueStore::new(service.queue_file.clone())
        .peek()
        .unwrap_or_else(|_| PrintQueue::default());

    service
        .fleet
        .printers
        .iter()
        .map(|profile| {
            let telemetry = service
                .backends
                .get(&profile.id)
                .and_then(|backend| backend.telemetry_receiver().borrow().clone());
            let plate_readiness = queue.plate(&profile.id);
            let queued_jobs = queue
                .jobs()
                .iter()
                .filter(|j| j.printer_id == profile.id)
                .count();
            let stale_active_telemetry = telemetry.as_ref().is_some_and(|t| {
                matches!(
                    t.gcode_state,
                    GcodeState::Running | GcodeState::Prepare | GcodeState::Pause
                ) && t.age().is_some_and(|age| age > MAX_TELEMETRY_AGE)
            });
            let printing_plate_lost = matches!(
                plate_readiness,
                PlateReadiness::Printing { started: true, .. }
            ) && telemetry
                .as_ref()
                .and_then(PrinterTelemetry::age)
                .is_none_or(|age| age > MAX_TELEMETRY_AGE);
            let lan_disconnected = stale_active_telemetry || printing_plate_lost;
            TerminalPrinterInput {
                printer_id: profile.id.clone(),
                display_name: profile.name.clone(),
                telemetry,
                lan_disconnected,
                plate_readiness,
                queued_jobs,
            }
        })
        .collect()
}

/// Spawns the OwO Terminal AMOLED bridge worker strictly when `[terminal_bridge].enabled == true`.
///
/// When `enabled == false` (the fail-closed default), spawns zero threads and performs zero
/// `AF_UNIX` or USB probes.
#[must_use]
pub fn spawn_terminal_bridge_if_enabled(
    service: Arc<PrintService>,
    paths: &Paths,
) -> Option<JoinHandle<()>> {
    spawn_terminal_bridge_loop(
        move || Arc::clone(&service),
        paths,
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    )
}

/// Spawns the OwO Terminal AMOLED Pillar 1 standalone fallback bridge worker gated on
/// `owod_connected`.
///
/// While `owod` is connected and receiving `state.publish` updates, direct `broker.sock` / USB
/// pushes are suppressed so OwO Terminal does not receive duplicate updates. When `owod` is
/// absent or disconnects, direct pushing resumes automatically.
#[must_use]
pub fn spawn_terminal_bridge_with_gate(
    live: Arc<LiveService>,
    paths: &Paths,
    owod_connected: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
) -> Option<JoinHandle<()>> {
    spawn_terminal_bridge_loop(move || live.snapshot(), paths, owod_connected, shutdown)
}

fn spawn_terminal_bridge_loop<F>(
    snapshot_service: F,
    paths: &Paths,
    owod_connected: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
) -> Option<JoinHandle<()>>
where
    F: Fn() -> Arc<PrintService> + Send + 'static,
{
    let initial = snapshot_service();
    if !initial.fleet.terminal_bridge.enabled {
        return None;
    }
    let config = initial.fleet.terminal_bridge.clone();
    let client = match CompositeTerminalClient::from_config(paths, &config) {
        Ok(client) => client,
        Err(err) => {
            eprintln!("owo-printd: terminal_bridge disabled: {err}");
            return None;
        }
    };
    let poll_interval = Duration::from_millis(config.debounce_ms.clamp(MIN_POLL_MS, MAX_POLL_MS));
    let mut controller = TerminalBridgeController::new(config, client);
    Some(thread::spawn(move || {
        if let Err(err) = set_current_thread_utility_qos() {
            eprintln!("owo-printd: terminal_bridge qos: {err}");
        }
        let mut last_err = None;
        while !shutdown.load(Ordering::Acquire) {
            if owod_connected.load(Ordering::Acquire) {
                thread::sleep(poll_interval);
                continue;
            }
            let now = Instant::now();
            if let Some(wait) = controller.retry_delay(now) {
                thread::sleep(wait.min(poll_interval));
                continue;
            }
            let service = snapshot_service();
            let inputs = snapshot_terminal_inputs(&service);
            let err = controller.sync(&inputs, now);
            if let Some(msg) = new_error(&mut last_err, err) {
                eprintln!("owo-printd: terminal_bridge: {msg}");
            }
            thread::sleep(poll_interval);
        }
    }))
}

// --- macOS IOKit USB Serial Candidate Enumeration (used only when usb_fallback = true) ---

#[cfg(target_os = "macos")]
fn discover_usb_serial_candidates() -> Vec<UsbSerialCandidate> {
    use std::ffi::{CStr, CString, c_char, c_void};
    use std::ptr;

    const IO_MAIN_PORT_DEFAULT: u32 = 0;
    const IO_RETURN_SUCCESS: i32 = 0;
    const IO_REGISTRY_ITERATE_PARENTS_RECURSIVELY: u32 = 0x0000_0003;
    const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const CF_NUMBER_SINT32_TYPE: isize = 3;

    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        fn IOServiceMatching(name: *const c_char) -> *mut c_void;
        fn IOServiceGetMatchingServices(
            main_port: u32,
            matching: *mut c_void,
            existing: *mut u32,
        ) -> i32;
        fn IOIteratorNext(iterator: u32) -> u32;
        fn IOObjectRelease(object: u32) -> i32;
        fn IORegistryEntryCreateCFProperty(
            entry: u32,
            key: *const c_void,
            allocator: *const c_void,
            options: u32,
        ) -> *const c_void;
        fn IORegistryEntrySearchCFProperty(
            entry: u32,
            plane: *const c_char,
            key: *const c_void,
            allocator: *const c_void,
            options: u32,
        ) -> *const c_void;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFStringCreateWithBytes(
            alloc: *const c_void,
            bytes: *const u8,
            num_bytes: isize,
            encoding: u32,
            is_external_representation: u8,
        ) -> *const c_void;
        fn CFStringGetTypeID() -> usize;
        fn CFNumberGetTypeID() -> usize;
        fn CFGetTypeID(cf: *const c_void) -> usize;
        fn CFStringGetCString(
            the_string: *const c_void,
            buffer: *mut c_char,
            buffer_size: isize,
            encoding: u32,
        ) -> u8;
        fn CFNumberGetValue(number: *const c_void, the_type: isize, value_ptr: *mut c_void) -> u8;
        fn CFRelease(cf: *const c_void);
    }

    struct IoGuard(u32);
    impl Drop for IoGuard {
        fn drop(&mut self) {
            if self.0 != 0 {
                // SAFETY: `self.0` is an owned IOKit object handle acquired from IOKit APIs.
                unsafe {
                    let _ = IOObjectRelease(self.0);
                }
            }
        }
    }

    struct CfGuard(*const c_void);
    impl Drop for CfGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned CoreFoundation reference acquired via Create/Search.
                unsafe {
                    CFRelease(self.0);
                }
            }
        }
    }

    fn make_cf_string(s: &str) -> Option<CfGuard> {
        let len = isize::try_from(s.len()).ok()?;
        // SAFETY: `s.as_ptr()` is valid for `len` UTF-8 bytes; returned CFString is owned.
        let ptr = unsafe {
            CFStringCreateWithBytes(ptr::null(), s.as_ptr(), len, CF_STRING_ENCODING_UTF8, 0)
        };
        (!ptr.is_null()).then_some(CfGuard(ptr))
    }

    fn cf_to_string(cf: *const c_void) -> Option<String> {
        if cf.is_null() {
            return None;
        }
        // SAFETY: `cf` is non-null; check CoreFoundation runtime type before calling CFStringGetCString.
        unsafe {
            if CFGetTypeID(cf) != CFStringGetTypeID() {
                return None;
            }
            let mut buf = [0u8; 512];
            let ok = CFStringGetCString(
                cf,
                buf.as_mut_ptr().cast::<c_char>(),
                isize::try_from(buf.len()).ok()?,
                CF_STRING_ENCODING_UTF8,
            );
            if ok == 0 {
                return None;
            }
            CStr::from_ptr(buf.as_ptr().cast::<c_char>())
                .to_str()
                .ok()
                .map(str::to_owned)
        }
    }

    fn cf_to_u16(cf: *const c_void) -> Option<u16> {
        if cf.is_null() {
            return None;
        }
        // SAFETY: `cf` is non-null; check CoreFoundation runtime type before reading SInt32.
        unsafe {
            if CFGetTypeID(cf) != CFNumberGetTypeID() {
                return None;
            }
            let mut val: i32 = 0;
            let ok = CFNumberGetValue(cf, CF_NUMBER_SINT32_TYPE, (&raw mut val).cast::<c_void>());
            if ok == 0 {
                return None;
            }
            u16::try_from(val).ok()
        }
    }

    let Ok(class_name) = CString::new("IOSerialBSDClient") else {
        return Vec::new();
    };
    let Ok(plane_name) = CString::new("IOService") else {
        return Vec::new();
    };
    let (Some(callout_key), Some(vid_key), Some(pid_key), Some(prod_key)) = (
        make_cf_string("IOCalloutDevice"),
        make_cf_string("idVendor"),
        make_cf_string("idProduct"),
        make_cf_string("USB Product Name"),
    ) else {
        return Vec::new();
    };

    let mut iterator: u32 = 0;
    // SAFETY: `IOServiceMatching` transfers ownership of the matching dict to `IOServiceGetMatchingServices`.
    let kr = unsafe {
        let matching = IOServiceMatching(class_name.as_ptr());
        if matching.is_null() {
            return Vec::new();
        }
        IOServiceGetMatchingServices(IO_MAIN_PORT_DEFAULT, matching, &raw mut iterator)
    };
    if kr != IO_RETURN_SUCCESS || iterator == 0 {
        return Vec::new();
    }
    let iter_guard = IoGuard(iterator);
    let mut out = Vec::new();

    loop {
        // SAFETY: `iter_guard.0` is a valid IOKit iterator handle.
        let entry = unsafe { IOIteratorNext(iter_guard.0) };
        if entry == 0 {
            break;
        }
        let entry_guard = IoGuard(entry);

        // SAFETY: `entry_guard.0` and CF keys are valid; returned CF objects are wrapped in `CfGuard`.
        let path = unsafe {
            let cf = IORegistryEntryCreateCFProperty(entry_guard.0, callout_key.0, ptr::null(), 0);
            let guard = CfGuard(cf);
            cf_to_string(guard.0)
        };
        let Some(path) = path else {
            continue;
        };

        // SAFETY: recursive parent search on `IOService` plane; returned CF objects wrapped in `CfGuard`.
        let (vid, pid, product) = unsafe {
            let vid_cf = CfGuard(IORegistryEntrySearchCFProperty(
                entry_guard.0,
                plane_name.as_ptr(),
                vid_key.0,
                ptr::null(),
                IO_REGISTRY_ITERATE_PARENTS_RECURSIVELY,
            ));
            let pid_cf = CfGuard(IORegistryEntrySearchCFProperty(
                entry_guard.0,
                plane_name.as_ptr(),
                pid_key.0,
                ptr::null(),
                IO_REGISTRY_ITERATE_PARENTS_RECURSIVELY,
            ));
            let prod_cf = CfGuard(IORegistryEntrySearchCFProperty(
                entry_guard.0,
                plane_name.as_ptr(),
                prod_key.0,
                ptr::null(),
                IO_REGISTRY_ITERATE_PARENTS_RECURSIVELY,
            ));
            (
                cf_to_u16(vid_cf.0),
                cf_to_u16(pid_cf.0),
                cf_to_string(prod_cf.0),
            )
        };
        if let (Some(vid), Some(pid)) = (vid, pid) {
            out.push(UsbSerialCandidate {
                path,
                vid,
                pid,
                product,
            });
        }
    }
    out
}

#[cfg(not(target_os = "macos"))]
fn discover_usb_serial_candidates() -> Vec<UsbSerialCandidate> {
    Vec::new()
}
