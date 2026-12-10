// SPDX-License-Identifier: Apache-2.0

//! Thin structured-logging helper for `owo-print-bambu` delegating to the process-wide
//! `owo_ctl::logging::OwoLogger` (`~/Library/Logs/OwO/print.jsonl`).
//!
//! Never logs printer access codes, LAN credentials, or secrets (`ADR-0002`).

use std::sync::atomic::{AtomicBool, Ordering};

use owo_ctl::logging::{LogLevel, OwoLogger};
use serde_json::{Map, Value};

static SINK_WARNED: AtomicBool = AtomicBool::new(false);

/// Emits a structured JSONL event to the global `OwoLogger` if initialized.
///
/// On sink I/O or permission failure, emits a single warning to `stderr` and keeps running
/// (`policies/logging.md` §5.1).
pub(crate) fn emit(level: LogLevel, target: &str, event: &str, fields: Map<String, Value>) {
    let Some(logger) = OwoLogger::global() else {
        return;
    };
    if let Err(err) = logger.log(level, target, event, fields)
        && !SINK_WARNED.swap(true, Ordering::Relaxed)
    {
        eprintln!("owo-print: structured log sink unavailable: {err}");
    }
}
