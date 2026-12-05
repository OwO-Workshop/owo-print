// SPDX-License-Identifier: Apache-2.0

//! Shared fixtures: an in-memory duplex stream, a recording mock `PrintUiState`, and a
//! raw-HTTP exchange helper that returns status, headers and body.

#![allow(dead_code)]

use std::io::{self, Cursor, Read, Write};
use std::sync::Mutex;

use owo_print_core::{
    AmsUnit, ApprovalDecision, ApprovalId, CameraFrame, CameraFrameFormat, FilamentTray,
    GcodeState, NozzleState, PrinterId, PrinterTelemetry,
};
use owo_print_slicer::{FilamentUsage, PlateThumbnail, SlicedArchiveManifest, SlicedPlateManifest};
use owo_print_ui::api::{PlateSource, PrintUi, PrintUiState, PrinterSummary, TelemetryView};
use owo_print_ui::guard::TransportMode;
use owo_print_ui::http::handle;
use serde_json::{Value, json};

/// Test return type, so failures propagate with `?` instead of panicking.
pub type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Fixed 32-hex loopback token used by every loopback test.
pub const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// Loopback port the guard is told it is serving on.
pub const PORT: u16 = 43_210;

/// A real approval id shape.
pub const CARD_ID: &str = "apr_0123456789abcdef0123456789abcdef";

/// Loopback mode on [`PORT`] with [`TOKEN`].
pub fn loopback() -> TransportMode {
    TransportMode::Loopback {
        port: PORT,
        token: TOKEN.to_owned(),
    }
}

/// Reads from a fixed request buffer, collects everything written.
pub struct Duplex {
    input: Cursor<Vec<u8>>,
    pub output: Vec<u8>,
}

impl Read for Duplex {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for Duplex {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A parsed response.
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub bye: bool,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn json(&self) -> Result<Value, serde_json::Error> {
        serde_json::from_slice(&self.body)
    }
}

/// Splits raw response bytes into status, headers and body.
pub fn parse_reply(raw: &[u8], bye: bool) -> Result<Reply, Box<dyn std::error::Error>> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no header terminator")?;
    let head = std::str::from_utf8(&raw[..split])?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or("no status line")?;
    let status: u16 = status_line.split(' ').nth(1).ok_or("no status")?.parse()?;
    let headers = lines
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    Ok(Reply {
        status,
        headers,
        body: raw[split + 4..].to_vec(),
        bye,
    })
}

/// Runs one raw request through `handle` with the dashboard router over `state`.
pub fn exchange(
    ui: &PrintUi<MockState>,
    mode: &TransportMode,
    raw: &[u8],
) -> Result<Reply, Box<dyn std::error::Error>> {
    let mut duplex = Duplex {
        input: Cursor::new(raw.to_vec()),
        output: Vec::new(),
    };
    let bye = handle(&mut duplex, mode, |req| ui.route(req))?;
    parse_reply(&duplex.output, bye)
}

/// A loopback GET with correct Host and token.
pub fn get(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nX-OwO-Token: {TOKEN}\r\n\r\n")
        .into_bytes()
}

/// A loopback POST with correct Host, Origin and token.
pub fn post(path: &str, body: &str) -> Vec<u8> {
    format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nOrigin: http://127.0.0.1:{PORT}\r\nX-OwO-Token: {TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Smallest JPEG the validator accepts.
pub const JPEG: [u8; 4] = [0xFF, 0xD8, 0xFF, 0xD9];

/// Mock state: records resolves, serves a configurable camera frame and H2C telemetry.
pub struct MockState {
    pub frame: Mutex<Result<CameraFrame, String>>,
    pub resolved: Mutex<Vec<(String, ApprovalDecision, bool)>>,
    pub connected: bool,
}

impl MockState {
    pub fn new() -> Self {
        Self {
            frame: Mutex::new(Ok(jpeg_frame(JPEG.to_vec()))),
            resolved: Mutex::new(Vec::new()),
            connected: true,
        }
    }

    pub fn ui() -> PrintUi<Self> {
        PrintUi::new(Self::new())
    }
}

pub fn jpeg_frame(bytes: Vec<u8>) -> CameraFrame {
    CameraFrame {
        format: CameraFrameFormat::Jpeg,
        bytes,
        timestamp_ms: 1,
        width: Some(1920),
        height: Some(1080),
    }
}

/// H2C printing on two nozzles (0.4 active, 0.6 parked) with one AMS of PLA + PETG.
pub fn h2c_telemetry() -> PrinterTelemetry {
    let tray = |id: u8, material: &str, color: &str| FilamentTray {
        id,
        material: Some(material.to_owned()),
        color_rgba: Some(color.to_owned()),
        remain_percent: Some(80),
        nozzle_temp_min_c: None,
        nozzle_temp_max_c: None,
        bed_temp_c: None,
        tag_uid: None,
    };
    PrinterTelemetry {
        gcode_state: GcodeState::Running,
        print_percent: Some(42),
        remaining_minutes: Some(73),
        layer_num: Some(120),
        total_layer_num: Some(300),
        bed_temp_c: Some(55.0),
        bed_target_temp_c: Some(55.0),
        chamber_temp_c: Some(35.0),
        nozzles: vec![
            NozzleState {
                index: 0,
                temp_c: 215.0,
                target_temp_c: 220.0,
                nozzle_type: "hardened_steel".to_owned(),
                nozzle_diameter_mm: 0.4,
                is_active: true,
            },
            NozzleState {
                index: 1,
                temp_c: 30.0,
                target_temp_c: 0.0,
                nozzle_type: "hardened_steel".to_owned(),
                nozzle_diameter_mm: 0.6,
                is_active: false,
            },
        ],
        ams_units: vec![AmsUnit {
            id: 0,
            humidity_level: Some(2),
            temp_c: Some(24.0),
            trays: vec![tray(0, "PLA", "FF8800FF"), tray(1, "PETG", "00AAFFFF")],
        }],
        ..PrinterTelemetry::default()
    }
}

impl PrintUiState for MockState {
    fn approvals(&self) -> Result<Value, String> {
        Ok(json!({ "approvals": [{
            "approval_id": CARD_ID,
            "status": "pending",
            "printer": { "id": "h2c-desk", "name": "Desk H2C", "model": "h2c", "lan_ip": "192.168.1.50" },
            "camera": { "status": "fresh", "snapshot": { "path": "/private/snap.jpg", "sha256": "ab" } },
            "can_agent_self_approve": false,
        }]}))
    }

    fn resolve(
        &self,
        id: &ApprovalId,
        decision: ApprovalDecision,
        manual_plate_checked: bool,
    ) -> Result<Value, String> {
        let mut log = self.resolved.lock().map_err(|_| "poisoned")?;
        if log.iter().any(|(seen, _, _)| seen == id.as_str()) {
            return Err(format!("approval '{id}' is not pending"));
        }
        log.push((id.as_str().to_owned(), decision, manual_plate_checked));
        let status = if decision == ApprovalDecision::Approve {
            "approved"
        } else {
            "denied"
        };
        Ok(json!({ "approval_id": id, "status": status,
            "printer": { "id": "h2c-desk", "lan_ip": "192.168.1.50" } }))
    }

    fn telemetry(&self, _printer: Option<&PrinterId>) -> Result<TelemetryView, String> {
        let printer = Some(PrinterSummary {
            id: "h2c-desk".to_owned(),
            name: "Desk H2C".to_owned(),
            model: "h2c".to_owned(),
        });
        Ok(if self.connected {
            TelemetryView {
                printer,
                telemetry: Some(h2c_telemetry()),
                error: None,
            }
        } else {
            TelemetryView {
                printer,
                telemetry: None,
                error: Some("backend not connected (PRINT-06b #23)".to_owned()),
            }
        })
    }

    fn camera_frame(&self, _printer: Option<&PrinterId>) -> Result<CameraFrame, String> {
        self.frame.lock().map_err(|_| "poisoned")?.clone()
    }

    fn approval_snapshot(&self, _id: &ApprovalId) -> Result<Vec<u8>, String> {
        Ok(JPEG.to_vec())
    }

    fn plate_source(&self, _id: &ApprovalId) -> Result<PlateSource, String> {
        let filament = |id: u32, kind: &str| FilamentUsage {
            id,
            filament_type: Some(kind.to_owned()),
            used_g: Some(12.5),
            used_m: Some(4.2),
            ..FilamentUsage::default()
        };
        Ok(PlateSource {
            file: "benchy.gcode.3mf".to_owned(),
            sha256: "ab".repeat(32),
            plate_index: Some(1),
            manifest: SlicedArchiveManifest {
                plates: vec![SlicedPlateManifest {
                    index: 1,
                    nozzle_diameters: vec![0.4, 0.8],
                    prediction_secs: Some(3600),
                    weight_grams: Some(25.0),
                    layer_count: Some(300),
                    filaments: vec![filament(1, "PLA"), filament(2, "ABS")],
                    thumbnail: Some(PlateThumbnail {
                        entry_name: "Metadata/plate_1.png".to_owned(),
                        width: 1,
                        height: 1,
                        png_bytes: b"\x89PNG".to_vec(),
                    }),
                    ..SlicedPlateManifest::default()
                }],
                ..SlicedArchiveManifest::default()
            },
            telemetry: self.connected.then(h2c_telemetry),
        })
    }

    fn theme(&self) -> Option<String> {
        Some("nord".to_owned())
    }
}
