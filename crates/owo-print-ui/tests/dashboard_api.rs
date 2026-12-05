// SPDX-License-Identifier: Apache-2.0

//! Dashboard surface: zero-network embedded assets, fonts budget, theme presets, camera
//! proxy validation, telemetry, `.3mf` plate preview, and the approval confirm route.

mod common;

use common::{CARD_ID, JPEG, MockState, TestResult, exchange, get, jpeg_frame, loopback, post};
use owo_print_core::{
    ApprovalDecision, CameraFrameFormat, GcodeState, HmsAlert, HmsSeverity, PrinterTelemetry,
};
use owo_print_ui::api::status_pill;
use owo_print_ui::assets::ASSETS;
use owo_print_ui::camera_proxy::{MAX_FRAME_BYTES, scrub_ipv4, validate_jpeg};
use owo_print_ui::guard::TransportMode;
use owo_print_ui::plate_preview::base64;
use serde_json::json;

const PRESETS: [&str; 9] = [
    "owo_brass",
    "midnight",
    "nord",
    "gruvbox",
    "catppuccin",
    "tokyo_night",
    "monochrome_dark",
    "slate_light",
    "monochrome_light",
];

/// Drops `/* … */` comments so a URL in a licence banner is not mistaken for a fetch.
fn strip_block_comments(src: &str) -> String {
    let mut out = String::new();
    let mut rest = src;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        rest = rest[start + 2..]
            .find("*/")
            .map_or("", |end| &rest[start + 2 + end + 2..]);
    }
    out.push_str(rest);
    out
}

#[test]
fn embedded_assets_are_zero_network_and_strict_csp_clean() -> TestResult {
    let text_assets: Vec<_> = ASSETS
        .iter()
        .filter(|a| {
            ["text/html", "text/css", "text/javascript"]
                .iter()
                .any(|t| a.content_type.starts_with(t))
        })
        .collect();
    assert!(text_assets.len() >= 7);
    for asset in text_assets {
        let src = strip_block_comments(std::str::from_utf8(asset.bytes)?);
        for banned in [
            "http://",
            "https://",
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "eval(",
            "new Function",
            "document.write",
            "style=",
            ".style.",
        ] {
            assert!(!src.contains(banned), "{} contains {banned}", asset.path);
        }
        if asset.path.ends_with(".html") {
            assert!(!src.contains("<style"), "inline <style> in {}", asset.path);
            for tag in src.split("<script").skip(1) {
                assert!(
                    tag.trim_start().starts_with("src="),
                    "inline <script> in {}",
                    asset.path
                );
            }
        }
    }
    Ok(())
}

#[test]
fn embedded_fonts_fit_the_30_kib_budget_with_licences() {
    let fonts: usize = ASSETS
        .iter()
        .filter(|a| a.content_type == "font/woff2")
        .map(|a| a.bytes.len())
        .sum();
    assert!(fonts > 0 && fonts <= 30_720, "{fonts} bytes of WOFF2");
    for licence in [
        "/ui-kit/fonts/OFL-SpaceGrotesk.txt",
        "/ui-kit/fonts/OFL-JetBrainsMono.txt",
    ] {
        assert!(
            ASSETS.iter().any(|a| a.path == licence),
            "{licence} missing"
        );
    }
}

#[test]
fn all_nine_theme_presets_ship_with_a_color_scheme() -> TestResult {
    let themes = ASSETS
        .iter()
        .find(|a| a.path == "/themes/themes.css")
        .ok_or("themes.css not embedded")?;
    let css = std::str::from_utf8(themes.bytes)?;
    for preset in PRESETS {
        let selector = format!("[data-owo-theme=\"{preset}\"]");
        let block = css
            .split(&selector)
            .nth(1)
            .ok_or_else(|| format!("{preset} missing"))?;
        let body = block.split('}').next().unwrap_or_default();
        assert!(
            body.contains("color-scheme"),
            "{preset} has no color-scheme"
        );
    }
    let js = ASSETS
        .iter()
        .find(|a| a.path == "/ui-kit/owo-ui.js")
        .ok_or("owo-ui.js not embedded")?;
    let js = std::str::from_utf8(js.bytes)?;
    assert!(PRESETS.iter().all(|p| js.contains(&format!("'{p}'"))));

    let ui = MockState::ui();
    let theme = exchange(&ui, &loopback(), &get("/api/print/theme"))?.json()?;
    assert_eq!(theme, json!({ "preset": "nord" }));
    Ok(())
}

#[test]
fn camera_frame_is_proxied_jpeg_over_both_transports() -> TestResult {
    let ui = MockState::ui();
    let unix = b"GET /api/print/camera/frame HTTP/1.1\r\n\r\n";
    for reply in [
        exchange(&ui, &loopback(), &get("/api/print/camera/frame"))?,
        exchange(&ui, &TransportMode::UnixSocket, unix)?,
    ] {
        assert_eq!(reply.status, 200);
        assert_eq!(reply.header("Content-Type"), Some("image/jpeg"));
        assert_eq!(reply.body, JPEG);
    }
    let status = exchange(&ui, &loopback(), &get("/api/print/camera/status"))?.json()?;
    assert_eq!(status["available"], json!(true));
    assert_eq!(status["resolution"], json!("1920x1080"));
    assert!(status["last_frame_age_ms"].is_u64());

    let snap = exchange(
        &ui,
        &loopback(),
        &get(&format!("/api/print/camera/frame?approval_id={CARD_ID}")),
    )?;
    assert_eq!(snap.status, 200);
    assert_eq!(snap.body, JPEG);
    let bad = exchange(
        &ui,
        &loopback(),
        &get("/api/print/camera/frame?approval_id=../x"),
    )?;
    assert_eq!(bad.status, 400);
    Ok(())
}

#[test]
fn camera_rejects_non_jpeg_oversized_and_leaks_no_printer_address() -> TestResult {
    assert!(validate_jpeg(&JPEG).is_ok());
    assert!(validate_jpeg(b"\x89PNG\r\n").is_err());
    assert!(validate_jpeg(&[0xFF, 0xD8, 0x00, 0x00]).is_err());
    let mut huge = vec![0u8; MAX_FRAME_BYTES + 1];
    huge[..2].copy_from_slice(&[0xFF, 0xD8]);
    let len = huge.len();
    huge[len - 2..].copy_from_slice(&[0xFF, 0xD9]);
    assert!(validate_jpeg(&huge).is_err());

    for bad in [
        Ok(jpeg_frame(b"not a jpeg".to_vec())),
        Ok(owo_print_core::CameraFrame {
            format: CameraFrameFormat::H264AnnexB,
            ..jpeg_frame(JPEG.to_vec())
        }),
        Err("connect to 192.168.1.50:322 refused".to_owned()),
    ] {
        let state = MockState::new();
        *state.frame.lock().map_err(|_| "poisoned")? = bad;
        let ui = owo_print_ui::api::PrintUi::new(state);
        let reply = exchange(&ui, &loopback(), &get("/api/print/camera/frame"))?;
        assert!(reply.status >= 500, "status {}", reply.status);
        let all = format!(
            "{:?}{}",
            reply.headers,
            String::from_utf8_lossy(&reply.body)
        );
        assert!(!all.contains("192.168"), "printer address leaked: {all}");
        let status = exchange(&ui, &loopback(), &get("/api/print/camera/status"))?;
        assert_eq!(status.json()?["available"], json!(false));
        assert!(!String::from_utf8_lossy(&status.body).contains("192.168"));
    }
    assert_eq!(
        scrub_ipv4("at 10.0.0.20:990 and 1.2"),
        "at <printer>:990 and 1.2"
    );
    Ok(())
}

#[test]
fn telemetry_reports_thermals_progress_vortek_and_ams() -> TestResult {
    let ui = MockState::ui();
    let t = exchange(
        &ui,
        &loopback(),
        &get("/api/print/telemetry?printer=h2c-desk"),
    )?
    .json()?;
    assert_eq!(t["status"], json!("working"));
    assert_eq!(t["connected"], json!(true));
    assert_eq!(t["printer"]["id"], json!("h2c-desk"));
    assert!(t["printer"].get("lan_ip").is_none());
    let tel = &t["telemetry"];
    assert_eq!(tel["nozzles"].as_array().map(Vec::len), Some(2));
    assert_eq!(tel["layer_num"], json!(120));
    assert_eq!(tel["total_layer_num"], json!(300));
    assert_eq!(tel["ams_units"][0]["trays"][1]["material"], json!("PETG"));
    assert_eq!(tel["bed_target_temp_c"], json!(55.0));

    let bad = exchange(&ui, &loopback(), &get("/api/print/telemetry?printer=../x"))?;
    assert_eq!(bad.status, 400);

    let offline = owo_print_ui::api::PrintUi::new(MockState {
        connected: false,
        ..MockState::new()
    });
    let t = exchange(&offline, &loopback(), &get("/api/print/telemetry"))?.json()?;
    assert_eq!(t["connected"], json!(false));
    assert_eq!(t["status"], json!("sleeping"));
    assert!(
        t["error"]
            .as_str()
            .is_some_and(|e| e.contains("not connected"))
    );
    Ok(())
}

#[test]
fn status_pill_maps_the_six_owo_states() {
    let with = |state: GcodeState| PrinterTelemetry {
        gcode_state: state,
        ..PrinterTelemetry::default()
    };
    assert_eq!(status_pill(None), "sleeping");
    assert_eq!(status_pill(Some(&with(GcodeState::Idle))), "idle");
    assert_eq!(status_pill(Some(&with(GcodeState::Prepare))), "thinking");
    assert_eq!(status_pill(Some(&with(GcodeState::Running))), "working");
    assert_eq!(status_pill(Some(&with(GcodeState::Finish))), "happy");
    assert_eq!(status_pill(Some(&with(GcodeState::Failed))), "alert");
    let faulted = PrinterTelemetry {
        hms_alerts: vec![HmsAlert {
            attr: 1,
            code: 2,
            severity: HmsSeverity::Serious,
            message: None,
        }],
        ..with(GcodeState::Running)
    };
    assert_eq!(status_pill(Some(&faulted)), "alert");
}

#[test]
fn plate_preview_inlines_thumbnail_and_flags_mismatches() -> TestResult {
    let ui = MockState::ui();
    let reply = exchange(
        &ui,
        &loopback(),
        &get(&format!("/api/print/plate?job_id={CARD_ID}")),
    )?;
    assert_eq!(reply.status, 200);
    let p = reply.json()?;
    assert_eq!(p["file"], json!("benchy.gcode.3mf"));
    assert_eq!(p["sha256_prefix"], json!("abababababab"));
    assert_eq!(
        p["thumbnail"],
        json!(format!("data:image/png;base64,{}", base64(b"\x89PNG")))
    );
    assert_eq!(p["plate"]["weight_grams"], json!(25.0));
    assert_eq!(p["plate"]["prediction_secs"], json!(3600));
    let warnings = p["warnings"].as_array().ok_or("no warnings")?;
    let text = format!("{warnings:?}");
    assert!(text.contains("ABS"), "{text}");
    assert!(text.contains("0.8"), "{text}");
    assert!(!text.contains("PLA"), "PLA is loaded: {text}");
    assert_eq!(warnings.len(), 2);

    for bad in [
        "/api/print/plate",
        "/api/print/plate?job_id=apr_zz",
        "/api/print/plate?job_id=x&job_id=y",
    ] {
        assert_eq!(exchange(&ui, &loopback(), &get(bad))?.status, 400, "{bad}");
    }
    assert_eq!(base64(b"Man"), "TWFu");
    assert_eq!(base64(b"Ma"), "TWE=");
    assert_eq!(base64(b"M"), "TQ==");
    Ok(())
}

#[test]
fn approvals_are_redacted_and_confirm_is_single_use() -> TestResult {
    let ui = MockState::ui();
    let list = exchange(&ui, &loopback(), &get("/api/print/approvals"))?;
    let body = String::from_utf8_lossy(&list.body).to_string();
    assert!(!body.contains("192.168.1.50"), "{body}");
    assert!(!body.contains("/private/snap.jpg"), "{body}");
    assert_eq!(
        list.json()?["approvals"][0]["can_agent_self_approve"],
        json!(false)
    );

    let deny = format!(r#"{{"id":"{CARD_ID}","decision":"deny"}}"#);
    let reply = exchange(&ui, &loopback(), &post("/api/print/approve/confirm", &deny))?;
    assert_eq!(reply.status, 200);
    assert_eq!(reply.json()?["status"], json!("denied"));
    assert!(!String::from_utf8_lossy(&reply.body).contains("192.168"));
    // Replay fails closed.
    let approve =
        format!(r#"{{"id":"{CARD_ID}","decision":"approve","manual_plate_checked":true}}"#);
    let replay = exchange(
        &ui,
        &loopback(),
        &post("/api/print/approve/confirm", &approve),
    )?;
    assert_eq!(replay.status, 400);
    let log = ui.state().resolved.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(
        log,
        vec![(CARD_ID.to_owned(), ApprovalDecision::Deny, false)]
    );

    for bad in [
        r#"{"id":"apr_nothex","decision":"approve"}"#.to_owned(),
        format!(r#"{{"id":"{CARD_ID}","decision":"maybe"}}"#),
        format!(r#"{{"id":"{CARD_ID}","decision":"approve","extra":1}}"#),
        format!(r#"{{"id":"{CARD_ID}"}}"#),
        "not json".to_owned(),
    ] {
        let reply = exchange(&ui, &loopback(), &post("/api/print/approve/confirm", &bad))?;
        assert_eq!(reply.status, 400, "{bad}");
    }
    assert_eq!(ui.state().resolved.lock().map_err(|_| "poisoned")?.len(), 1);
    Ok(())
}
