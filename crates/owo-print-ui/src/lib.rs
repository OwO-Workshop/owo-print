// SPDX-License-Identifier: Apache-2.0

//! `owo ui print`: the strict-CSP local WebView dashboard for OwO Print.
//!
//! Transport-agnostic: [`http::handle`] serves one request over any `Read + Write` stream,
//! guarded per [`guard::TransportMode`]. `owo-printd` feeds it verified `AF_UNIX` peers on
//! `ui.sock`; `owo-print ui` feeds it `127.0.0.1` connections from [`http::LoopbackServer`].
//! This is the only surface that can resolve a Micro-Approval Card; nothing here is
//! reachable over `control.sock` or MCP.

pub mod api;
pub mod assets;
pub mod camera_proxy;
pub mod guard;
pub mod http;
pub mod plate_preview;
