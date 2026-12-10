// SPDX-License-Identifier: Apache-2.0

//! Drop-in component manifest validation (`share/owo/components/print.json`) against
//! `.owo-spec/schemas/v1/component-manifest.schema.json` and regression test proving
//! `owo-printd` no longer creates `~/.config/owo/services/print.json` at startup.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use common::{TestDir, TestResult};
use owo_ctl::{
    MAX_SUN_PATH_BYTES, MIN_PROTOCOL_VERSION_STR, PROTOCOL_VERSION_STR, ProtocolVersion,
};
use owo_print_cli::ipc::RpcClient;
use owo_print_cli::paths::{DEFAULT_SOCKET_DISPLAY, ENV_CONFIG_DIR, ENV_PRINT_HOME, Paths};
use owo_print_core::DEFAULT_KEYCHAIN_SERVICE;
use serde_json::{Map, Value};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn assert_no_additional_properties(
    obj: &Map<String, Value>,
    schema_obj: &Value,
    context: &str,
) -> TestResult {
    let props = schema_obj["properties"]
        .as_object()
        .ok_or_else(|| format!("{context}: schema missing properties"))?;
    if schema_obj["additionalProperties"].as_bool() == Some(false) {
        for key in obj.keys() {
            assert!(
                props.contains_key(key),
                "{context}: unexpected property '{key}' forbidden by additionalProperties: false"
            );
        }
    }
    if let Some(required) = schema_obj["required"].as_array() {
        for req in required {
            let key = req
                .as_str()
                .ok_or_else(|| format!("{context}: non-string required key"))?;
            assert!(
                obj.contains_key(key),
                "{context}: missing required property '{key}'"
            );
        }
    }
    Ok(())
}

fn is_valid_component_slug(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn is_valid_reverse_dns(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && !value.contains("..")
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn has_parent_traversal(value: &str) -> bool {
    value == ".." || value.starts_with("../") || value.ends_with("/..") || value.contains("/../")
}

#[test]
fn component_manifest_conforms_to_spec_schema_and_runtime_paths() -> TestResult {
    let root = repo_root();
    let manifest_path = root.join("share/owo/components/print.json");
    let schema_path = root.join(".owo-spec/schemas/v1/component-manifest.schema.json");
    let plist_path = root.join("launchd/dev.constdecimalserrno.owo-printd.plist");

    let raw_manifest = fs::read_to_string(&manifest_path)?;
    let manifest: Value = serde_json::from_str(&raw_manifest)?;
    let schema: Value = serde_json::from_str(&fs::read_to_string(&schema_path)?)?;

    let root_obj = manifest
        .as_object()
        .ok_or("manifest must be a JSON object")?;
    assert_no_additional_properties(root_obj, &schema, "root")?;

    // schema_version == 1
    assert_eq!(
        manifest["schema_version"], schema["properties"]["schema_version"]["const"],
        "schema_version must match schema const"
    );

    // protocol_version and min_protocol_version declare strict SemVer 2.0.0 matching owo-ctl
    let protocol_version = manifest["protocol_version"]
        .as_str()
        .ok_or("protocol_version must be a string")?;
    let min_protocol_version = manifest["min_protocol_version"]
        .as_str()
        .ok_or("min_protocol_version must be a string")?;
    assert_eq!(protocol_version, PROTOCOL_VERSION_STR);
    assert_eq!(min_protocol_version, MIN_PROTOCOL_VERSION_STR);
    let parsed_ver = ProtocolVersion::parse(protocol_version)?;
    let parsed_min = ProtocolVersion::parse(min_protocol_version)?;
    assert!(
        parsed_min <= parsed_ver,
        "min_protocol_version ({parsed_min}) must be <= protocol_version ({parsed_ver})"
    );
    assert!(
        schema["properties"].get("protocol_version").is_some()
            && schema["properties"].get("min_protocol_version").is_some(),
        "component-manifest.schema.json must define protocol_version and min_protocol_version"
    );

    // service_id matches filename stem and slug pattern
    let service_id = manifest["service_id"]
        .as_str()
        .ok_or("service_id must be a string")?;
    assert_eq!(service_id, "print");
    assert!(is_valid_component_slug(service_id));
    assert_eq!(
        manifest_path.file_stem().and_then(|s| s.to_str()),
        Some(service_id),
        "manifest filename stem must match service_id"
    );

    // display_name within schema bounds
    let display_name = manifest["display_name"]
        .as_str()
        .ok_or("display_name must be a string")?;
    assert!(!display_name.is_empty() && display_name.len() <= 64);

    // binary_path points to libexec/owo-printd without traversal
    let binary_path = manifest["binary_path"]
        .as_str()
        .ok_or("binary_path must be a string")?;
    assert_eq!(binary_path, "libexec/owo-printd");
    assert!(!has_parent_traversal(binary_path));

    // direct_socket matches Paths::DEFAULT_SOCKET_DISPLAY and SUN_LEN cap
    let direct_socket = manifest["direct_socket"]
        .as_str()
        .ok_or("direct_socket must be a string")?;
    assert_eq!(direct_socket, DEFAULT_SOCKET_DISPLAY);
    assert!(direct_socket.len() <= MAX_SUN_PATH_BYTES);
    assert!(!has_parent_traversal(direct_socket));

    // config_file matches Paths::print_config()
    let sample_paths = Paths::rooted_at(Path::new("/var/empty/owo-print-sample-home"));
    let expected_config_file = sample_paths
        .print_config()
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("print_config missing filename")?
        .to_owned();
    let config_file = manifest["config_file"]
        .as_str()
        .ok_or("config_file must be a string")?;
    assert_eq!(config_file, expected_config_file);
    assert_eq!(config_file, format!("{service_id}.toml"));

    // config_schema_path points to packaged print.schema.json without traversal
    let config_schema_path = manifest["config_schema_path"]
        .as_str()
        .ok_or("config_schema_path must be a string")?;
    assert_eq!(config_schema_path, "share/owo/schemas/print.schema.json");
    assert!(!has_parent_traversal(config_schema_path));

    // ui_surface declares canonical OwO Print surface metadata for One Master UI Shell discovery
    let ui_surface_obj = manifest["ui_surface"]
        .as_object()
        .ok_or("ui_surface must be an object")?;
    assert_no_additional_properties(ui_surface_obj, &schema["$defs"]["uiSurface"], "ui_surface")?;
    let ui_surface = ui_surface_obj["surface"]
        .as_str()
        .ok_or("ui_surface.surface must be a string")?;
    assert_eq!(ui_surface, "print");
    assert!(is_valid_component_slug(ui_surface));
    let ui_title = ui_surface_obj["title"]
        .as_str()
        .ok_or("ui_surface.title must be a string")?;
    assert_eq!(ui_title, "OwO Print");
    assert!(!ui_title.is_empty() && ui_title.len() <= 64);
    let ui_desc = ui_surface_obj["description"]
        .as_str()
        .ok_or("ui_surface.description must be a string")?;
    assert!(!ui_desc.is_empty() && ui_desc.len() <= 256);
    let ui_bundle_dir = ui_surface_obj["bundle_dir"]
        .as_str()
        .ok_or("ui_surface.bundle_dir must be a string")?;
    assert!(!ui_bundle_dir.is_empty() && ui_bundle_dir.len() <= 512);
    assert!(!has_parent_traversal(ui_bundle_dir));
    let ui_icon = ui_surface_obj["icon"]
        .as_str()
        .ok_or("ui_surface.icon must be a string")?;
    assert_eq!(ui_icon, "owo-print.svg");
    assert!(!has_parent_traversal(ui_icon));

    // default_policy_tier is default-open ("allow") and valid per schema enum
    let tier = manifest["default_policy_tier"]
        .as_str()
        .ok_or("default_policy_tier must be a string")?;
    let allowed_tiers = schema["$defs"]["policyTier"]["enum"]
        .as_array()
        .ok_or("policyTier.enum missing")?;
    assert!(
        allowed_tiers.iter().any(|v| v.as_str() == Some(tier)),
        "default_policy_tier '{tier}' not in schema enum"
    );
    assert_eq!(
        tier, "allow",
        "default_policy_tier must be default-open 'allow'"
    );

    // purge_metadata conforms to schema and matches credentials.rs + Paths
    let purge_obj = manifest["purge_metadata"]
        .as_object()
        .ok_or("purge_metadata must be an object")?;
    assert_no_additional_properties(
        purge_obj,
        &schema["$defs"]["purgeMetadata"],
        "purge_metadata",
    )?;

    let runtime_dir = purge_obj["runtime_dir"]
        .as_str()
        .ok_or("purge_metadata.runtime_dir must be a string")?;
    assert_eq!(runtime_dir, "print");
    assert!(is_valid_component_slug(runtime_dir));

    // Verify every private runtime path in Paths lives under ~/Library/Application Support/owo/<runtime_dir>
    let expected_support_dir = sample_paths
        .home
        .join("Library")
        .join("Application Support")
        .join("owo")
        .join(runtime_dir);
    for private_path in [
        sample_paths.socket(),
        sample_paths.approvals_dir(),
        sample_paths.upload_dir(),
        sample_paths.snapshot_dir(),
        sample_paths.slices_dir(),
        sample_paths.builds_dir(),
        sample_paths.queue_file(),
    ] {
        assert!(
            private_path.starts_with(&expected_support_dir),
            "expected {} to live under {}",
            private_path.display(),
            expected_support_dir.display()
        );
    }

    let keychain_service = purge_obj["keychain_service"]
        .as_str()
        .ok_or("purge_metadata.keychain_service must be set")?;
    assert_eq!(keychain_service, DEFAULT_KEYCHAIN_SERVICE);

    let bundle_id = purge_obj["bundle_id"]
        .as_str()
        .ok_or("purge_metadata.bundle_id must be set")?;
    assert_eq!(bundle_id, DEFAULT_KEYCHAIN_SERVICE);
    assert!(is_valid_reverse_dns(bundle_id));

    assert_eq!(
        purge_obj["tcc_reset"].as_bool(),
        Some(false),
        "owo-printd is a CLI/daemon with no .app TCC grants"
    );

    // cold_start matches launchd/dev.constdecimalserrno.owo-printd.plist
    let cold_start_obj = manifest["cold_start"]
        .as_object()
        .ok_or("cold_start must be an object")?;
    assert_no_additional_properties(cold_start_obj, &schema["$defs"]["coldStart"], "cold_start")?;
    let kind = cold_start_obj["kind"]
        .as_str()
        .ok_or("cold_start.kind must be a string")?;
    let allowed_kinds = schema["$defs"]["coldStart"]["properties"]["kind"]["enum"]
        .as_array()
        .ok_or("coldStart.kind.enum missing")?;
    assert!(allowed_kinds.iter().any(|v| v.as_str() == Some(kind)));
    assert_eq!(kind, "launchd");

    let label = cold_start_obj["label"]
        .as_str()
        .ok_or("cold_start.label must be set")?;
    assert_eq!(label, "dev.constdecimalserrno.owo-printd");
    assert!(is_valid_reverse_dns(label));

    let plist_raw = fs::read_to_string(&plist_path)?;
    assert!(
        plist_raw.contains(&format!("<string>{label}</string>")),
        "launchd plist must declare Label {label}"
    );

    // Zero shared OwO files and zero host-specific paths or secrets (RULE-036 / ADR-0002)
    for forbidden in [
        "mcp-policy.toml",
        "audit.jsonl",
        "services/print.json",
        "/Users/",
        "/Volumes/",
        "BEGIN ",
    ] {
        assert!(
            !raw_manifest.contains(forbidden),
            "manifest must not reference '{forbidden}'"
        );
    }

    // Verify release workflow packages share/owo/components/print.json and print.schema.json
    let release_yml = fs::read_to_string(root.join(".github/workflows/release.yml"))?;
    assert!(
        release_yml.contains("share/owo/components/print.json"),
        "release.yml must package share/owo/components/print.json"
    );
    assert!(
        release_yml.contains(".owo-spec/schemas/v1/print.schema.json")
            && release_yml.contains("stage/${STAGE_NAME}/share/owo/schemas/print.schema.json"),
        "release.yml must stage .owo-spec/schemas/v1/print.schema.json to share/owo/schemas/print.schema.json"
    );

    Ok(())
}

fn assert_third_party_actions_sha_pinned(workflow_path: &Path) -> TestResult {
    let raw = fs::read_to_string(workflow_path)?;
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        let Some(rest) = trimmed
            .strip_prefix("- uses:")
            .or_else(|| trimmed.strip_prefix("uses:"))
        else {
            continue;
        };
        let target = rest.trim().split('#').next().unwrap_or("").trim();
        if target.starts_with("OwO-Workshop/") {
            continue;
        }
        let Some((action, rev)) = target.split_once('@') else {
            return Err(format!(
                "{}:{}: uses entry missing '@': {target}",
                workflow_path.display(),
                idx + 1
            )
            .into());
        };
        assert!(
            rev.len() == 40 && rev.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "{}:{}: third-party action '{action}' must be pinned to a 40-char commit SHA, got '{rev}'",
            workflow_path.display(),
            idx + 1
        );
    }
    Ok(())
}

#[test]
fn workflows_enforce_sha_pinning_ci_gate_and_notarization() -> TestResult {
    let root = repo_root();
    let ci_path = root.join(".github/workflows/ci.yml");
    let release_path = root.join(".github/workflows/release.yml");

    assert_third_party_actions_sha_pinned(&ci_path)?;
    assert_third_party_actions_sha_pinned(&release_path)?;

    let release_yml = fs::read_to_string(&release_path)?;
    let ci_pos = release_yml
        .find("./scripts/ci.sh")
        .ok_or("release.yml must run ./scripts/ci.sh")?;
    let pkg_pos = release_yml
        .find("Package release tarball")
        .ok_or("release.yml missing Package release tarball step")?;
    assert!(
        ci_pos < pkg_pos,
        "release.yml must run ./scripts/ci.sh before packaging"
    );

    assert!(
        release_yml.contains("ditto -c -k")
            && release_yml.contains("xcrun notarytool submit")
            && release_yml.contains("--output-format json")
            && release_yml.contains("--wait")
            && release_yml.contains("!= \"Accepted\""),
        "release.yml must notarize owo-printd via ditto -c -k and fail closed unless notarytool returns Accepted"
    );
    assert!(
        release_yml.contains("APPLE_NOTARY_KEY_P8_BASE64")
            && release_yml.contains("APPLE_NOTARY_KEY_ID")
            && release_yml.contains("APPLE_NOTARY_ISSUER_ID"),
        "release.yml must wire Apple notarization secrets"
    );
    assert!(
        release_yml.contains("v0.*") && release_yml.contains("v1.0+"),
        "release.yml must fail closed on v1.*+ tags when signing/notarization secrets are unset"
    );

    Ok(())
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn owo_printd_serves_control_sock_without_writing_legacy_service_descriptor() -> TestResult {
    let dir = TestDir::new()?;
    let paths = Paths::rooted_at(dir.path());
    let legacy_descriptor = paths.config_dir().join("services").join("print.json");
    // Use a short socket_path override so deep worktree paths stay within macOS's 103-byte sun_path.
    let control_sock = dir.path().join("c.sock");
    let print_toml = format!(
        "schema_version = 1\n\n[daemon]\nsocket_path = \"{}\"\n",
        control_sock.display()
    );
    owo_print_cli::secure_fs::write_atomic_private(&paths.print_config(), print_toml.as_bytes())?;

    let child = Command::new(env!("CARGO_BIN_EXE_owo-printd"))
        .env(ENV_PRINT_HOME, dir.path())
        .env_remove(ENV_CONFIG_DIR)
        .env("OWO_CTL_SOCK", dir.path().join("no-owod.sock"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let mut guard = ChildGuard(child);

    let deadline = Instant::now() + Duration::from_secs(5);
    while !control_sock.exists() {
        if let Some(status) = guard.0.try_wait()? {
            return Err(format!("owo-printd exited early with status {status}").into());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for owo-printd to bind {}",
                control_sock.display()
            )
            .into());
        }
        thread::sleep(Duration::from_millis(25));
    }

    let mut client = RpcClient::connect(&control_sock, Duration::from_secs(2))?;
    client.ping()?;
    let health = client.health()?;
    assert_eq!(health.service, "print");

    assert!(
        !legacy_descriptor.exists(),
        "owo-printd must no longer create legacy {}",
        legacy_descriptor.display()
    );

    Ok(())
}
