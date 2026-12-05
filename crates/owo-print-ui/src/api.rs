// SPDX-License-Identifier: Apache-2.0

//! Transport-agnostic router: static shell, approvals, telemetry, camera and plate preview.

use owo_print_core::{
    ApprovalDecision, ApprovalId, CameraFrame, GcodeState, HmsSeverity, PrinterId, PrinterTelemetry,
};
use owo_print_slicer::SlicedArchiveManifest;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::assets;
use crate::camera_proxy::{FrameCache, scrub_ipv4, validate_jpeg};
use crate::guard::json_depth_ok;
use crate::http::{Request, Response};
use crate::plate_preview::plate_preview;

/// Printer identity shown in the dashboard; never carries the LAN IP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PrinterSummary {
    /// Profile id.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Model id, e.g. `h2c`.
    pub model: String,
}

/// Telemetry for one printer, or why there is none.
#[derive(Debug, Clone, Default)]
pub struct TelemetryView {
    /// Selected printer; `None` when no printers are configured.
    pub printer: Option<PrinterSummary>,
    /// Latest snapshot; `None` when the backend is not connected or silent.
    pub telemetry: Option<PrinterTelemetry>,
    /// Why `telemetry` is `None`.
    pub error: Option<String>,
}

/// What the plate preview needs about a staged upload.
#[derive(Debug, Clone)]
pub struct PlateSource {
    /// File name sent to the printer.
    pub file: String,
    /// SHA-256 of the frozen copy.
    pub sha256: String,
    /// Plate the card starts, if any.
    pub plate_index: Option<u32>,
    /// `inspect_3mf` manifest, thumbnails included.
    pub manifest: SlicedArchiveManifest,
    /// Live telemetry of the target printer, for mismatch warnings.
    pub telemetry: Option<PrinterTelemetry>,
}

/// What the dashboard needs from `owo-printd`. Implemented over `PrintService`; the only
/// caller of `resolve`.
pub trait PrintUiState: Send + Sync {
    /// `{ "approvals": [card, …] }`, newest first.
    fn approvals(&self) -> Result<Value, String>;
    /// Applies a human decision; blocking. Returns the updated card.
    fn resolve(
        &self,
        id: &ApprovalId,
        decision: ApprovalDecision,
        manual_plate_checked: bool,
    ) -> Result<Value, String>;
    /// Telemetry for `printer`, or the default printer.
    fn telemetry(&self, printer: Option<&PrinterId>) -> Result<TelemetryView, String>;
    /// One fresh camera frame from `printer`, or the default printer.
    fn camera_frame(&self, printer: Option<&PrinterId>) -> Result<CameraFrame, String>;
    /// JPEG bytes of the bed snapshot taken when card `id` was staged.
    fn approval_snapshot(&self, id: &ApprovalId) -> Result<Vec<u8>, String>;
    /// The staged upload behind card `id`.
    fn plate_source(&self, id: &ApprovalId) -> Result<PlateSource, String>;
    /// `theme.preset` from `owo.toml`, if set.
    fn theme(&self) -> Option<String>;
}

/// The six-state OwO status pill for a telemetry snapshot.
#[must_use]
pub fn status_pill(telemetry: Option<&PrinterTelemetry>) -> &'static str {
    let Some(t) = telemetry else {
        return "sleeping";
    };
    let faulted = t
        .hms_alerts
        .iter()
        .any(|a| matches!(a.severity, HmsSeverity::Fatal | HmsSeverity::Serious));
    match t.gcode_state {
        _ if faulted => "alert",
        GcodeState::Failed => "alert",
        GcodeState::Prepare | GcodeState::Pause => "thinking",
        GcodeState::Running => "working",
        GcodeState::Finish => "happy",
        GcodeState::Idle | GcodeState::Unknown(_) => "idle",
    }
}

/// `POST /api/print/approve/confirm` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmBody {
    id: String,
    decision: ApprovalDecision,
    #[serde(default)]
    manual_plate_checked: bool,
}

/// The dashboard router over a [`PrintUiState`], with its camera frame cache.
pub struct PrintUi<S> {
    state: S,
    camera: FrameCache,
}

impl<S: PrintUiState> PrintUi<S> {
    /// Router over `state` with an empty camera cache.
    pub fn new(state: S) -> Self {
        Self {
            state,
            camera: FrameCache::default(),
        }
    }

    /// The wrapped state.
    pub fn state(&self) -> &S {
        &self.state
    }

    /// Answers one guarded request. Error text is scrubbed of IPv4 literals.
    pub fn route(&self, req: &Request) -> Response {
        let result = match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/api/print/approvals") => self
                .state
                .approvals()
                .map(|v| Response::json(200, &redact(v)))
                .map_err(|e| (500, e)),
            ("POST", "/api/print/approve/confirm") => self.confirm(req),
            ("GET", "/api/print/telemetry") => self.telemetry(req),
            ("GET", "/api/print/camera/status") => self.camera_status(req),
            ("GET", "/api/print/camera/frame") => self.camera_frame(req),
            ("GET", "/api/print/plate") => self.plate(req),
            ("GET", "/api/print/theme") => Ok(Response::json(
                200,
                &json!({ "preset": self.state.theme().unwrap_or_else(|| "owo_brass".to_owned()) }),
            )),
            ("GET", path) => assets::lookup(path).ok_or((404, "not found".to_owned())),
            (_, path) if path.starts_with("/api/") || assets::lookup(path).is_some() => {
                Err((405, "method not allowed".to_owned()))
            }
            _ => Err((404, "not found".to_owned())),
        };
        result.unwrap_or_else(|(status, err)| Response::error(status, &scrub_ipv4(&err)))
    }

    fn confirm(&self, req: &Request) -> Result<Response, (u16, String)> {
        if !json_depth_ok(&req.body) {
            return Err((400, "JSON nested too deeply".to_owned()));
        }
        let body: ConfirmBody =
            serde_json::from_slice(&req.body).map_err(|e| (400, format!("bad request: {e}")))?;
        let id = ApprovalId::parse(&body.id).map_err(|e| (400, e.to_string()))?;
        self.state
            .resolve(&id, body.decision, body.manual_plate_checked)
            .map(|card| Response::json(200, &redact(card)))
            .map_err(|e| (400, e))
    }

    fn telemetry(&self, req: &Request) -> Result<Response, (u16, String)> {
        let printer = printer_param(req)?;
        let view = self
            .state
            .telemetry(printer.as_ref())
            .map_err(|e| (500, e))?;
        Ok(Response::json(
            200,
            &json!({
                "printer": view.printer,
                "connected": view.telemetry.is_some(),
                "status": status_pill(view.telemetry.as_ref()),
                "telemetry": view.telemetry,
                "error": view.error,
            }),
        ))
    }

    fn fresh_frame(
        &self,
        printer: Option<&PrinterId>,
    ) -> Result<crate::camera_proxy::CachedFrame, String> {
        self.camera.get(printer.map(PrinterId::as_str), || {
            self.state.camera_frame(printer)
        })
    }

    fn camera_status(&self, req: &Request) -> Result<Response, (u16, String)> {
        let printer = printer_param(req)?;
        let body = match self.fresh_frame(printer.as_ref()) {
            Ok(c) => json!({
                "available": true,
                "fps": Value::Null,
                "last_frame_age_ms": u64::try_from(c.fetched_at.elapsed().as_millis()).unwrap_or(u64::MAX),
                "resolution": c.frame.width.zip(c.frame.height).map(|(w, h)| format!("{w}x{h}")),
                "error": Value::Null,
            }),
            Err(err) => json!({
                "available": false,
                "fps": Value::Null,
                "last_frame_age_ms": Value::Null,
                "resolution": Value::Null,
                "error": scrub_ipv4(&err),
            }),
        };
        Ok(Response::json(200, &body))
    }

    fn camera_frame(&self, req: &Request) -> Result<Response, (u16, String)> {
        if let Some(raw) = req
            .query_param("approval_id")
            .map_err(|r| (r.status, "repeated query key".to_owned()))?
        {
            let id = ApprovalId::parse(raw).map_err(|e| (400, e.to_string()))?;
            let bytes = self.state.approval_snapshot(&id).map_err(|e| (404, e))?;
            validate_jpeg(&bytes).map_err(|e| (502, e))?;
            return Ok(Response::bytes("image/jpeg", bytes));
        }
        let printer = printer_param(req)?;
        self.fresh_frame(printer.as_ref())
            .map(|c| Response::bytes("image/jpeg", c.frame.bytes))
            .map_err(|e| (503, e))
    }

    fn plate(&self, req: &Request) -> Result<Response, (u16, String)> {
        let raw = req
            .query_param("job_id")
            .map_err(|r| (r.status, "repeated query key".to_owned()))?
            .ok_or((400, "job_id is required".to_owned()))?;
        let id = ApprovalId::parse(raw).map_err(|e| (400, e.to_string()))?;
        let source = self.state.plate_source(&id).map_err(|e| (404, e))?;
        Ok(Response::json(200, &plate_preview(&source)))
    }
}

/// Optional `?printer=` as a validated id.
fn printer_param(req: &Request) -> Result<Option<PrinterId>, (u16, String)> {
    req.query_param("printer")
        .map_err(|r| (r.status, "repeated query key".to_owned()))?
        .map(|raw| PrinterId::parse(raw).map_err(|e| (400, e.to_string())))
        .transpose()
}

/// Drops the printer LAN IP and the local snapshot path from a card or `{approvals: […]}`.
fn redact(mut value: Value) -> Value {
    fn card(c: &mut Value) {
        if let Some(p) = c.get_mut("printer").and_then(Value::as_object_mut) {
            p.remove("lan_ip");
        }
        if let Some(s) = c
            .get_mut("camera")
            .and_then(|cam| cam.get_mut("snapshot"))
            .and_then(Value::as_object_mut)
        {
            s.remove("path");
        }
    }
    match value.get_mut("approvals").and_then(Value::as_array_mut) {
        Some(cards) => cards.iter_mut().for_each(card),
        None => card(&mut value),
    }
    value
}
