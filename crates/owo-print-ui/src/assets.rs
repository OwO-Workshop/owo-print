// SPDX-License-Identifier: Apache-2.0

//! Compile-time embedded dashboard: the synced `.owo-spec/` design system plus the print
//! surface's own shell, stylesheet and controller.

use crate::http::Response;

/// One embedded file served at a fixed path.
#[derive(Debug, Clone, Copy)]
pub struct Asset {
    /// URL path.
    pub path: &'static str,
    /// `Content-Type`.
    pub content_type: &'static str,
    /// File bytes.
    pub bytes: &'static [u8],
}

macro_rules! spec {
    ($path:literal, $ct:literal) => {
        Asset {
            path: concat!("/", $path),
            content_type: $ct,
            bytes: include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../.owo-spec/",
                $path
            )),
        }
    };
}

macro_rules! own {
    ($path:literal, $file:literal, $ct:literal) => {
        Asset {
            path: $path,
            content_type: $ct,
            bytes: include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/", $file)),
        }
    };
}

/// Every file the dashboard serves.
pub const ASSETS: &[Asset] = &[
    own!("/index.html", "index.html", "text/html; charset=utf-8"),
    own!("/print.css", "print.css", "text/css; charset=utf-8"),
    own!("/print.js", "print.js", "text/javascript; charset=utf-8"),
    spec!("tokens/tokens.css", "text/css; charset=utf-8"),
    spec!("themes/themes.css", "text/css; charset=utf-8"),
    spec!("ui-kit/owo-ui.css", "text/css; charset=utf-8"),
    spec!("ui-kit/owo-ui.js", "text/javascript; charset=utf-8"),
    spec!("ui-kit/fonts/sub-SpaceGrotesk-700.woff2", "font/woff2"),
    spec!("ui-kit/fonts/sub-JetBrainsMono-400.woff2", "font/woff2"),
    spec!(
        "ui-kit/fonts/OFL-SpaceGrotesk.txt",
        "text/plain; charset=utf-8"
    ),
    spec!(
        "ui-kit/fonts/OFL-JetBrainsMono.txt",
        "text/plain; charset=utf-8"
    ),
];

/// The embedded file at `path` (`/` is the shell), or `None`.
#[must_use]
pub fn lookup(path: &str) -> Option<Response> {
    let path = if path == "/" { "/index.html" } else { path };
    ASSETS
        .iter()
        .find(|a| a.path == path)
        .map(|a| Response::bytes(a.content_type, a.bytes.to_vec()))
}
