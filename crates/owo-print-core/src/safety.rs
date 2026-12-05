// SPDX-License-Identifier: Apache-2.0

//! Pure physical-safety validators: per-model heater bounds and the fail-closed G-code filter.
//!
//! Runs before a physical action is staged for human approval and again before dispatch
//! (`PRINT-07`), so an approved card can never carry an out-of-bounds heater target or a
//! blocklisted G-code command.

use std::collections::BTreeSet;

use crate::domain::PrinterModel;
use crate::error::PrintError;

/// Maximum number of G-code lines accepted in one staged `send_gcode` payload.
pub const MAX_GCODE_LINES: usize = 32;

/// Maximum byte length of a single G-code line.
pub const MAX_GCODE_LINE_BYTES: usize = 96;

/// Hard-blocked `(letter, code)` pairs. Only a human-managed allowlist can lift one.
///
/// `M303` PID autotune · `M302` cold extrusion · `M500`/`M502` EEPROM save/factory reset ·
/// `M997` firmware update · `M999` restart after halt · `M1002` Bambu calibration/action claims ·
/// `M92` steps/mm · `M906` motor current · `M211` software endstops · `M121` disable endstops.
pub const GCODE_HARD_BLOCKLIST: &[(char, u32)] = &[
    ('M', 303),
    ('M', 302),
    ('M', 500),
    ('M', 502),
    ('M', 997),
    ('M', 999),
    ('M', 1002),
    ('M', 92),
    ('M', 906),
    ('M', 211),
    ('M', 121),
];

/// Per-model heater ceilings in whole degrees Celsius.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TempCaps {
    pub nozzle_c: u16,
    pub bed_c: u16,
    /// `0` on printers without an active chamber heater.
    pub chamber_c: u16,
}

impl TempCaps {
    /// Returns the heater ceilings for `model`; unknown models get the conservative caps.
    #[must_use]
    pub fn for_model(model: &PrinterModel) -> Self {
        let (nozzle_c, chamber_c) = match model {
            PrinterModel::H2C | PrinterModel::H2D => (350, 65),
            PrinterModel::X1E => (300, 65),
            PrinterModel::X1C
            | PrinterModel::P1S
            | PrinterModel::P1P
            | PrinterModel::A1
            | PrinterModel::A1Mini
            | PrinterModel::Unknown(_) => (300, 0),
        };
        Self {
            nozzle_c,
            bed_c: 120,
            chamber_c,
        }
    }

    /// Validates a nozzle target against `0..=nozzle_c`.
    pub fn validate_nozzle(&self, target_c: f64) -> Result<u16, PrintError> {
        validate_temp("nozzle", target_c, self.nozzle_c)
    }

    /// Validates a bed target against `0..=bed_c`.
    pub fn validate_bed(&self, target_c: f64) -> Result<u16, PrintError> {
        validate_temp("bed", target_c, self.bed_c)
    }

    /// Validates a chamber target against `0..=chamber_c`.
    pub fn validate_chamber(&self, target_c: f64) -> Result<u16, PrintError> {
        validate_temp("chamber", target_c, self.chamber_c)
    }
}

fn validate_temp(heater: &str, target_c: f64, cap: u16) -> Result<u16, PrintError> {
    if !target_c.is_finite() || target_c < 0.0 || target_c.fract() != 0.0 {
        return Err(PrintError::SafetyRejected(format!(
            "{heater} temperature must be a whole number of degrees in 0..={cap} C"
        )));
    }
    if target_c > f64::from(cap) {
        return Err(PrintError::SafetyRejected(format!(
            "{heater} temperature {target_c} C exceeds this printer's {cap} C limit"
        )));
    }
    u16::try_from(target_c as u32)
        .map_err(|_| PrintError::SafetyRejected(format!("{heater} temperature out of range")))
}

/// Line-by-line G-code filter with a hard blocklist and an optional human-managed allowlist.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcodeFilter {
    allowlist: BTreeSet<(char, u32)>,
}

impl GcodeFilter {
    /// Filter with no allowlist: every blocklisted command is rejected.
    #[must_use]
    pub fn strict() -> Self {
        Self::default()
    }

    /// Filter lifting the blocklist for `codes` (e.g. `"M500"`).
    ///
    /// Only for human-managed local config; never build one from MCP arguments.
    pub fn with_allowlist<I, S>(codes: I) -> Result<Self, PrintError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let allowlist = codes
            .into_iter()
            .map(|code| parse_command(&code.as_ref().to_ascii_uppercase()))
            .collect::<Result<_, _>>()?;
        Ok(Self { allowlist })
    }

    /// Validates every line and returns them normalized (uppercase, single-spaced).
    ///
    /// Rejects empty or oversized payloads, anything outside `[A-Za-z0-9 .+-]` (so no
    /// `;`/`()` comments, `*` checksums, NUL, control bytes, or embedded newlines), a second
    /// `G`/`M` command smuggled as a parameter, blocklisted commands, and heater M-codes whose
    /// `S`/`R` target exceeds `caps`.
    pub fn validate_lines(
        &self,
        lines: &[String],
        caps: &TempCaps,
    ) -> Result<Vec<String>, PrintError> {
        if lines.is_empty() || lines.len() > MAX_GCODE_LINES {
            return Err(PrintError::SafetyRejected(format!(
                "G-code payload must contain 1..={MAX_GCODE_LINES} lines"
            )));
        }
        lines
            .iter()
            .enumerate()
            .map(|(idx, line)| {
                self.validate_line(line, caps)
                    .map_err(|reason| PrintError::SafetyRejected(format!("line {idx}: {reason}")))
            })
            .collect()
    }

    fn validate_line(&self, line: &str, caps: &TempCaps) -> Result<String, String> {
        if line.len() > MAX_GCODE_LINE_BYTES {
            return Err(format!("exceeds {MAX_GCODE_LINE_BYTES} bytes"));
        }
        if !line
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'-' | b'+'))
        {
            return Err(
                "only ASCII letters, digits, spaces and . + - are allowed (no comments, \
                 checksums, control characters or newlines)"
                    .to_owned(),
            );
        }
        let upper = line.to_ascii_uppercase();
        let mut tokens = upper.split_ascii_whitespace();
        let command = tokens.next().ok_or_else(|| "empty line".to_owned())?;
        let code = parse_command(command).map_err(|err| err.to_string())?;
        let params: Vec<&str> = tokens.collect();

        if GCODE_HARD_BLOCKLIST.contains(&code) && !self.allowlist.contains(&code) {
            return Err(format!("{}{} is hard-blocked", code.0, code.1));
        }

        let heater_cap = match code {
            // M303's S is the autotune target, so an allowlisted autotune is still heater-bounded.
            ('M', 104 | 109 | 303) => Some(caps.nozzle_c),
            ('M', 140 | 190) => Some(caps.bed_c),
            ('M', 141 | 191) => Some(caps.chamber_c),
            _ => None,
        };
        for param in &params {
            let mut chars = param.chars();
            let letter = chars.next().unwrap_or(' ');
            let value = chars.as_str();
            if !letter.is_ascii_alphabetic() || matches!(letter, 'G' | 'M' | 'N') {
                return Err(format!("parameter {param:?} is not allowed"));
            }
            if !value
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'+'))
            {
                return Err(format!("parameter {param:?} has a non-numeric value"));
            }
            if let Some(cap) = heater_cap
                && matches!(letter, 'S' | 'R')
            {
                let target: f64 = value
                    .parse()
                    .map_err(|_| format!("heater target {param:?} is not a number"))?;
                if !(0.0..=f64::from(cap)).contains(&target) {
                    return Err(format!("heater target {target} C outside 0..={cap} C"));
                }
            }
        }

        Ok(std::iter::once(command)
            .chain(params)
            .collect::<Vec<_>>()
            .join(" "))
    }
}

/// Parses `G28`, `M0303`, or `M620.1` into `(letter, integer code)`.
fn parse_command(token: &str) -> Result<(char, u32), PrintError> {
    let mut chars = token.chars();
    let letter = chars.next().unwrap_or(' ');
    let digits = chars.as_str();
    let (major, minor) = digits.split_once('.').unwrap_or((digits, "0"));
    let numeric = |s: &str| !s.is_empty() && s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit());
    if !matches!(letter, 'G' | 'M' | 'T') || !numeric(major) || !numeric(minor) {
        return Err(PrintError::SafetyRejected(format!(
            "{token:?} is not a G/M/T command"
        )));
    }
    let code = major
        .parse()
        .map_err(|_| PrintError::SafetyRejected(format!("{token:?} has an invalid code")))?;
    Ok((letter, code))
}
