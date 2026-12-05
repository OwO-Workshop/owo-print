// SPDX-License-Identifier: Apache-2.0

//! PRINT-07b file-backed approval store: `0600` cards in a `0700` dir under `flock`,
//! persistence across restarts, single use across instances, 24 h retention, and the
//! filesystem and symlink hardening from PRINT-07 test 10.

mod common;

use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use common::{BoxResult, TestDir, TestResult, service_with_sim, sliced_archive, write_file};
use owo_print_bambu::{ReportOutcome, apply_report_patch};
use owo_print_cli::approval_store::{FileApprovalQueue, RESOLVED_RETENTION_SECS};
use owo_print_cli::paths::Paths;
use owo_print_core::{
    ApprovalDecision, ApprovalId, ApprovalQueue, ApprovalRecord, ApprovalStatus,
    MAX_PENDING_APPROVALS, PrintError, PrinterCommand, PrinterId, StagedAction,
    VortekHolderPosition, VortekHolderState,
};
use serde_json::{Value, json};

/// Start of the injected clock, in Unix ms.
const T0: u64 = 1_000_000;

/// Re-validation that always passes.
fn pass(_: &ApprovalRecord) -> Result<(), PrintError> {
    Ok(())
}

/// A pause card for `h2c-desk`.
fn action() -> BoxResult<StagedAction> {
    Ok(StagedAction {
        tool: "owo_print_pause_print".to_owned(),
        printer_id: PrinterId::parse("h2c-desk")?,
        commands: vec![PrinterCommand::Pause],
        upload: None,
        summary: "pause".to_owned(),
        danger: false,
        camera_snapshot: None,
        current_telemetry: None,
        printer_lan_ip: "192.168.1.50".parse()?,
        printer_backend: Some(owo_print_core::PrinterBackendKind::BambuLan),
        camera_required: false,
        camera_error: None,
    })
}

/// A 60 s TTL queue on `dir` with a shared, settable clock.
fn clocked(dir: &Path, now: &Arc<AtomicU64>) -> FileApprovalQueue {
    let clock = Arc::clone(now);
    FileApprovalQueue::with_clock(
        dir.to_path_buf(),
        60,
        Arc::new(move || clock.load(Ordering::SeqCst)),
    )
}

/// `<home>/approvals`, not yet created.
fn store_dir(home: &TestDir) -> PathBuf {
    home.path().join("approvals")
}

/// Path of `id`'s card file.
fn card_path(dir: &Path, id: &ApprovalId) -> PathBuf {
    dir.join(format!("{id}.json"))
}

/// Mode bits of `path` without following a symlink.
fn mode(path: &Path) -> BoxResult<u32> {
    Ok(fs::symlink_metadata(path)?.mode() & 0o777)
}

#[test]
fn cards_are_0600_files_in_a_0700_dir_and_survive_a_restart() -> TestResult {
    let home = TestDir::new()?;
    let dir = store_dir(&home);
    let id = FileApprovalQueue::new(dir.clone(), 180)
        .stage(action()?)?
        .id;

    assert_eq!(mode(&dir)?, 0o700);
    assert_eq!(mode(&card_path(&dir, &id))?, 0o600);
    assert_eq!(mode(&dir.join(".approvals.lock"))?, 0o600);

    let restarted = FileApprovalQueue::new(dir, 180);
    let record = restarted.get(&id)?.ok_or("card lost on restart")?;
    assert_eq!(record.status, ApprovalStatus::Pending);
    assert_eq!(record.action, action()?);
    assert_eq!(restarted.list()?.len(), 1);
    Ok(())
}

#[test]
fn approved_is_on_disk_before_dispatch_so_no_instance_can_replay() -> TestResult {
    let home = TestDir::new()?;
    let dir = store_dir(&home);
    let ui = FileApprovalQueue::new(dir.clone(), 180);
    let id = ui.stage(action()?)?.id;

    let approved = ui.resolve(&id, ApprovalDecision::Approve, false, &pass)?;
    assert_eq!(approved.status, ApprovalStatus::Approved);

    // Before any outcome is recorded (i.e. before dispatch), a second process already sees it.
    let other = FileApprovalQueue::new(dir, 180);
    assert_eq!(
        other.get(&id)?.ok_or("missing")?.status,
        ApprovalStatus::Approved
    );
    for decision in [ApprovalDecision::Approve, ApprovalDecision::Deny] {
        let err = other
            .resolve(&id, decision, true, &pass)
            .err()
            .ok_or("replayed an approved card")?;
        assert!(err.to_string().contains("single-use"), "{err}");
    }

    other.record_outcome(&id, "dispatched 1 command(s)".to_owned())?;
    assert_eq!(
        ui.get(&id)?.ok_or("missing")?.outcome.as_deref(),
        Some("dispatched 1 command(s)")
    );
    Ok(())
}

#[test]
fn failed_revalidation_is_persisted_as_denied() -> TestResult {
    let home = TestDir::new()?;
    let dir = store_dir(&home);
    let queue = FileApprovalQueue::new(dir.clone(), 180);
    let id = queue.stage(action()?)?.id;
    let fail = |_: &ApprovalRecord| Err(PrintError::SafetyRejected("nope".to_owned()));
    assert!(
        queue
            .resolve(&id, ApprovalDecision::Approve, false, &fail)
            .is_err()
    );
    let record = FileApprovalQueue::new(dir, 180)
        .get(&id)?
        .ok_or("missing")?;
    assert_eq!(record.status, ApprovalStatus::Denied);
    Ok(())
}

#[test]
fn group_or_world_accessible_dir_is_refused() -> TestResult {
    for bad in [0o755, 0o777] {
        let home = TestDir::new()?;
        let dir = store_dir(&home);
        DirBuilder::new().mode(0o700).create(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(bad))?;
        let queue = FileApprovalQueue::new(dir.clone(), 180);
        assert!(queue.stage(action()?).is_err(), "{bad:o} dir accepted");
        assert!(queue.list().is_err(), "{bad:o} dir listed");
        assert!(queue.get(&ApprovalId::generate()?).is_err());
        assert_eq!(fs::read_dir(&dir)?.count(), 0, "{bad:o} dir written to");
    }
    Ok(())
}

#[test]
fn symlinked_dir_is_refused() -> TestResult {
    let home = TestDir::new()?;
    let real = home.path().join("real");
    DirBuilder::new().mode(0o700).create(&real)?;
    let dir = store_dir(&home);
    symlink(&real, &dir)?;
    assert!(FileApprovalQueue::new(dir, 180).stage(action()?).is_err());
    assert_eq!(fs::read_dir(&real)?.count(), 0);
    Ok(())
}

#[test]
fn symlinked_card_is_refused() -> TestResult {
    let home = TestDir::new()?;
    let dir = store_dir(&home);
    let queue = FileApprovalQueue::new(dir.clone(), 180);
    let id = queue.stage(action()?)?.id;
    let card = card_path(&dir, &id);
    let elsewhere = home.path().join("planted.json");
    fs::rename(&card, &elsewhere)?;
    symlink(&elsewhere, &card)?;

    assert!(queue.get(&id).is_err());
    assert!(
        queue
            .resolve(&id, ApprovalDecision::Approve, true, &pass)
            .is_err()
    );
    // Skipped, not trusted, so one planted file can't take the queue down.
    assert!(queue.list()?.is_empty());
    queue.stage(action()?)?;
    // The planted target was never rewritten through the link.
    let planted: ApprovalRecord = serde_json::from_slice(&fs::read(&elsewhere)?)?;
    assert_eq!(planted.status, ApprovalStatus::Pending);
    Ok(())
}

#[test]
fn symlinked_lock_file_is_refused() -> TestResult {
    let home = TestDir::new()?;
    let dir = store_dir(&home);
    DirBuilder::new().mode(0o700).create(&dir)?;
    let victim = home.path().join("victim");
    fs::write(&victim, b"keep")?;
    symlink(&victim, dir.join(".approvals.lock"))?;

    let queue = FileApprovalQueue::new(dir, 180);
    assert!(queue.stage(action()?).is_err());
    assert!(queue.list().is_err());
    assert_eq!(fs::read(&victim)?, b"keep");
    Ok(())
}

#[test]
fn loose_card_mode_and_mismatched_id_are_refused() -> TestResult {
    let home = TestDir::new()?;
    let dir = store_dir(&home);
    let queue = FileApprovalQueue::new(dir.clone(), 180);
    let id = queue.stage(action()?)?.id;
    let card = card_path(&dir, &id);

    fs::set_permissions(&card, fs::Permissions::from_mode(0o644))?;
    assert!(queue.get(&id).is_err(), "0644 card accepted");
    fs::set_permissions(&card, fs::Permissions::from_mode(0o600))?;

    // A card copied under another id must not resolve as that id.
    let other = ApprovalId::generate()?;
    fs::copy(&card, card_path(&dir, &other))?;
    assert!(queue.get(&other).is_err());
    assert!(
        queue
            .resolve(&other, ApprovalDecision::Approve, false, &pass)
            .is_err()
    );
    Ok(())
}

#[test]
fn invalid_ids_never_reach_the_store() -> TestResult {
    let home = TestDir::new()?;
    let (service, sim) = service_with_sim(&home)?;
    for bad in [
        "../escape",
        "apr_../escape",
        "apr_zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        "apr_0123456789ABCDEF0123456789ABCDEF",
    ] {
        assert!(service.approval_card(bad).is_err(), "{bad}");
        assert!(
            service
                .resolve_approval(bad, ApprovalDecision::Approve, true)
                .is_err(),
            "{bad}"
        );
        let parsed: Result<ApprovalRecord, _> =
            serde_json::from_value(json!({ "id": bad, "action": {} }));
        assert!(parsed.is_err(), "{bad}");
    }
    assert_eq!(sim.mutations(), 0);
    Ok(())
}

#[test]
fn pending_cap_is_enforced_across_instances_and_frees_on_expiry() -> TestResult {
    let home = TestDir::new()?;
    let dir = store_dir(&home);
    let now = Arc::new(AtomicU64::new(T0));
    for _ in 0..MAX_PENDING_APPROVALS {
        clocked(&dir, &now).stage(action()?)?;
    }
    let err = clocked(&dir, &now)
        .stage(action()?)
        .err()
        .ok_or("65th pending card accepted")?;
    assert!(err.to_string().contains("too many pending"), "{err}");

    now.store(T0 + 60_000, Ordering::SeqCst);
    clocked(&dir, &now).stage(action()?)?;
    Ok(())
}

#[test]
fn closed_cards_are_pruned_after_24_hours() -> TestResult {
    let home = TestDir::new()?;
    let dir = store_dir(&home);
    let now = Arc::new(AtomicU64::new(T0));
    let queue = clocked(&dir, &now);
    let denied = queue.stage(action()?)?.id;
    queue.resolve(&denied, ApprovalDecision::Deny, false, &pass)?;
    let lapsed = queue.stage(action()?)?.id;

    let day = RESOLVED_RETENTION_SECS * 1000;
    now.store(T0 + day, Ordering::SeqCst);
    let fresh = queue.stage(action()?)?.id;
    assert!(card_path(&dir, &denied).exists(), "pruned before 24 h");

    now.store(T0 + 60_000 + day + 1, Ordering::SeqCst);
    queue.stage(action()?)?;
    assert!(!card_path(&dir, &denied).exists());
    assert!(!card_path(&dir, &lapsed).exists());
    assert!(card_path(&dir, &fresh).exists());
    Ok(())
}

#[test]
fn tampered_card_on_disk_is_revalidated_and_rejected() -> TestResult {
    let home = TestDir::new()?;
    let (service, sim) = service_with_sim(&home)?;
    let staged: Value = serde_json::from_str(
        &service
            .call("owo_print_pause_print", json!({ "printer_id": "h2c-desk" }))
            .content
            .first()
            .ok_or("empty content")?
            .text,
    )?;
    let id = ApprovalId::parse(staged["approval_id"].as_str().ok_or("no id")?)?;
    let card = card_path(&Paths::rooted_at(home.path()).approvals_dir(), &id);

    let mut record: Value = serde_json::from_slice(&fs::read(&card)?)?;
    record["action"]["printer_lan_ip"] = json!("192.168.1.99");
    fs::write(&card, serde_json::to_vec(&record)?)?;

    let err = service
        .resolve_approval(id.as_str(), ApprovalDecision::Approve, true)
        .err()
        .ok_or("tampered card approved")?;
    assert!(err.contains("LAN IP changed"), "{err}");
    assert_eq!(
        service.approvals.get(&id)?.ok_or("missing")?.status,
        ApprovalStatus::Denied
    );
    assert_eq!(sim.mutations(), 0);
    Ok(())
}

#[test]
fn tampered_upload_path_is_never_deleted_or_read() -> TestResult {
    let home = TestDir::new()?;
    let (service, sim) = service_with_sim(&home)?;
    let source = write_file(
        &home.path().join("prints/benchy.gcode.3mf"),
        &sliced_archive(220)?,
    )?;
    let staged: Value = serde_json::from_str(
        &service
            .call(
                "owo_print_upload_and_start_print",
                json!({ "printer_id": "h2c-desk", "file_path": source }),
            )
            .content
            .first()
            .ok_or("empty content")?
            .text,
    )?;
    let id = ApprovalId::parse(staged["approval_id"].as_str().ok_or("no id")?)?;
    let card = card_path(&Paths::rooted_at(home.path()).approvals_dir(), &id);

    // Point the card's upload at a file outside uploads/, as a tampered card would.
    let mut record: Value = serde_json::from_slice(&fs::read(&card)?)?;
    record["action"]["upload"]["local_path"] = json!(source);
    fs::write(&card, serde_json::to_vec(&record)?)?;

    let view = service.approval_card(id.as_str())?;
    assert_eq!(
        view["upload"]["plate"],
        Value::Null,
        "read a path outside uploads/"
    );
    service.resolve_approval(id.as_str(), ApprovalDecision::Deny, false)?;
    assert!(source.exists(), "deleted a path outside uploads/");
    assert_eq!(sim.mutations(), 0);
    Ok(())
}

#[test]
fn unreadable_cards_are_skipped_without_taking_the_queue_down() -> TestResult {
    let home = TestDir::new()?;
    let dir = store_dir(&home);
    let queue = FileApprovalQueue::new(dir.clone(), 180);
    let good = queue.stage(action()?)?.id;
    let junk = ApprovalId::generate()?;
    fs::write(card_path(&dir, &junk), b"{ not json")?;
    fs::set_permissions(card_path(&dir, &junk), fs::Permissions::from_mode(0o600))?;
    fs::write(dir.join("apr_not-an-id.json"), b"{}")?;

    assert!(queue.get(&junk).is_err());
    let listed: Vec<ApprovalId> = queue.list()?.into_iter().map(|r| r.id).collect();
    assert_eq!(listed, vec![good]);
    queue.stage(action()?)?;
    Ok(())
}

#[test]
fn racing_approvals_from_two_instances_dispatch_once() -> TestResult {
    let home = TestDir::new()?;
    let dir = store_dir(&home);
    let id = FileApprovalQueue::new(dir.clone(), 180)
        .stage(action()?)?
        .id;
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let (dir, id) = (dir.clone(), id.clone());
            std::thread::spawn(move || {
                FileApprovalQueue::new(dir, 180)
                    .resolve(&id, ApprovalDecision::Approve, false, &pass)
                    .is_ok()
            })
        })
        .collect();
    let mut wins = 0;
    for handle in handles {
        wins += usize::from(handle.join().map_err(|_| "resolver thread panicked")?);
    }
    assert_eq!(wins, 1);
    Ok(())
}

#[test]
fn card_with_separator_only_vortek_labels_reads_back() -> TestResult {
    let home = TestDir::new()?;
    let dir = store_dir(&home);
    let payload = serde_json::to_vec(&json!({
        "print": { "vortek": { "holder_state": "-", "holder_position": "_" } }
    }))?;
    let ReportOutcome::TelemetryUpdated(tel) = apply_report_patch(None, &payload)? else {
        return Err("expected TelemetryUpdated".into());
    };
    let mut staged = action()?;
    staged.current_telemetry = Some(*tel);
    let queue = FileApprovalQueue::new(dir, 180);
    let id = queue.stage(staged)?.id;

    let record = queue.get(&id)?.ok_or("card did not read back")?;
    let vortek = record
        .action
        .current_telemetry
        .and_then(|t| t.vortek)
        .ok_or("vortek state lost")?;
    assert_eq!(
        vortek.holder_state,
        VortekHolderState::parse("-").ok_or("state")?
    );
    assert_eq!(
        vortek.holder_position,
        VortekHolderPosition::parse("_").ok_or("position")?
    );
    let listed: Vec<ApprovalId> = queue.list()?.into_iter().map(|r| r.id).collect();
    assert_eq!(listed, vec![id]);
    Ok(())
}

#[test]
fn stale_temp_cards_are_pruned_and_nothing_else_is_touched() -> TestResult {
    let home = TestDir::new()?;
    let dir = store_dir(&home);
    let queue = FileApprovalQueue::new(dir.clone(), 180);
    let id = queue.stage(action()?)?.id;
    let stale = dir.join(format!("{id}.json.4242.tmp"));
    write_file(&stale, b"{ half a card")?;
    let outside = home.path().join("outside.tmp");
    write_file(&outside, b"keep")?;
    let link = dir.join(format!("{}.json.7.tmp", ApprovalId::generate()?));
    symlink(&outside, &link)?;
    let keep = [
        dir.join("notes.tmp"),
        dir.join(format!("{id}.json.tmp")),
        dir.join(format!("{id}.json.12x.tmp")),
        dir.join("apr_not-an-id.json.1.tmp"),
    ];
    for path in &keep {
        write_file(path, b"keep")?;
    }

    assert_eq!(queue.list()?.len(), 1);
    assert!(!stale.exists());
    assert!(fs::symlink_metadata(&link)?.file_type().is_symlink());
    assert_eq!(fs::read(&outside)?, b"keep");
    for path in &keep {
        assert!(path.exists(), "{} was removed", path.display());
    }
    Ok(())
}

#[test]
fn cards_from_trailing_separator_and_unknown_vortek_labels_read_back() -> TestResult {
    let home = TestDir::new()?;
    let queue = FileApprovalQueue::new(store_dir(&home), 180);
    for (raw_state, raw_pos, state, pos) in [
        (
            "Picking hotend-",
            "Position A_",
            Some(VortekHolderState::PickingHotend),
            Some(VortekHolderPosition::PositionA),
        ),
        (
            "Calibrating rack_",
            "Park left-",
            VortekHolderState::parse("calibrating_rack"),
            VortekHolderPosition::parse("park_left"),
        ),
    ] {
        let payload = serde_json::to_vec(&json!({
            "print": { "vortek": { "holder_state": raw_state, "holder_position": raw_pos } }
        }))?;
        let ReportOutcome::TelemetryUpdated(tel) = apply_report_patch(None, &payload)? else {
            return Err("expected TelemetryUpdated".into());
        };
        let staged_vortek = tel.vortek.clone().ok_or("vortek state missing")?;
        assert_eq!(Some(staged_vortek.holder_state.clone()), state);
        assert_eq!(Some(staged_vortek.holder_position.clone()), pos);
        let mut staged = action()?;
        staged.current_telemetry = Some(*tel);
        let id = queue.stage(staged)?.id;

        let record = queue.get(&id)?.ok_or("card did not read back")?;
        let read_back = record
            .action
            .current_telemetry
            .and_then(|t| t.vortek)
            .ok_or("vortek state lost")?;
        assert_eq!(read_back, staged_vortek);
    }
    assert_eq!(queue.list()?.len(), 2);
    Ok(())
}
