// SPDX-License-Identifier: Apache-2.0

//! The local print queue: `queue.json` persistence (`0600`, `flock`, restart-safe plate gate),
//! the `owo_print_queue_*` tools, the human-only plate-clear card, the `owo-print queue` CLI
//! mapping, the daemon-side plate watch, and the plate lock on ad-hoc starts and resumes.

mod common;

use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use common::{
    BoxResult, SimBackend, TestDir, TestResult, h2c_telemetry, service_with_sim, sliced_archive,
    write_file,
};
use owo_print_cli::daemon::new_error;
use owo_print_cli::queue_cmd;
use owo_print_cli::queue_store::QueueStore;
use owo_print_cli::queue_tools::tool_result;
use owo_print_cli::service::PrintService;
use owo_print_core::{
    ApprovalDecision, GcodeState, JobEnd, MAX_PENDING_APPROVALS, MAX_TELEMETRY_AGE, PlateReadiness,
    PrinterId, PrinterTelemetry,
};
use serde_json::{Value, json};

/// Placeholder 64-hex digest for jobs enqueued straight into the store (never hashed).
const SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// The fixture fleet's default printer, `h2c-desk`.
fn h2c() -> BoxResult<PrinterId> {
    Ok(PrinterId::parse("h2c-desk")?)
}

/// Sim-backed service with an idle `h2c-desk`, plus two sliced archives under the home root.
fn setup(dir: &TestDir) -> BoxResult<(PrintService, Arc<SimBackend>)> {
    write_file(
        &dir.path().join("prints/one.gcode.3mf"),
        &sliced_archive(220)?,
    )?;
    write_file(
        &dir.path().join("prints/two.gcode.3mf"),
        &sliced_archive(220)?,
    )?;
    let (service, sim) = service_with_sim(dir)?;
    set_state(&sim, GcodeState::Idle);
    Ok((service, sim))
}

/// Runs `owo-print queue <args>` with `service` standing in for the daemon socket.
fn queue(service: &PrintService, args: &[&str]) -> Result<Value, String> {
    let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let out = queue_cmd::run(&args, &mut |tool, tool_args| {
        tool_result(service.call(tool, tool_args))
    })?;
    serde_json::from_str(&out).map_err(|err| err.to_string())
}

/// `owo-print queue add <home>/prints/<name>` on the default printer; returns the tool payload.
fn add(service: &PrintService, dir: &TestDir, name: &str) -> Result<Value, String> {
    let file = dir.path().join("prints").join(name);
    queue(service, &["add", &file.display().to_string()])
}

/// `h2c-desk`'s plate state as persisted in the service's `queue.json`.
fn plate(service: &PrintService) -> BoxResult<PlateReadiness> {
    Ok(QueueStore::new(service.queue_file.clone())
        .load()?
        .plate(&h2c()?))
}

/// The `approval_id` of a staged-card payload; errors when it is missing.
fn approval_id(card: &Value) -> BoxResult<String> {
    Ok(card["approval_id"]
        .as_str()
        .ok_or("no approval_id")?
        .to_owned())
}

/// Sets the sim printer's `gcode_state`, keeping the rest of the running telemetry.
fn set_state(sim: &SimBackend, state: GcodeState) {
    sim.telemetry.send_replace(Some(PrinterTelemetry {
        gcode_state: state,
        ..h2c_telemetry()
    }));
}

/// Permission bits (`mode & 0o777`) of `path`.
fn mode(path: &Path) -> std::io::Result<u32> {
    Ok(fs::metadata(path)?.mode() & 0o777)
}

#[test]
fn store_is_private_and_keeps_awaiting_plate_clear_across_restarts() -> TestResult {
    let dir = TestDir::new()?;
    let path = dir.path().join("print/queue.json");
    let p = h2c()?;
    QueueStore::new(path.clone()).update(|q| {
        let a = q.enqueue(p.clone(), "a", "/x/a.gcode.3mf".into(), SHA, 1, 0)?;
        q.enqueue(p.clone(), "b", "/x/b.gcode.3mf".into(), SHA, 1, 0)?;
        q.begin(&p, a)?;
        q.observe(&p, &GcodeState::Running, 10);
        q.observe(&p, &GcodeState::Finish, 20);
        Ok(())
    })?;
    assert_eq!(mode(&path)?, 0o600);
    assert_eq!(mode(path.parent().ok_or("no parent")?)?, 0o700);

    // A fresh store is a restarted daemon.
    let reloaded = QueueStore::new(path).load()?;
    assert!(matches!(
        reloaded.plate(&p),
        PlateReadiness::AwaitingPlateClear {
            reason: JobEnd::Finished,
            finished_at_secs: 20,
            ..
        }
    ));
    assert!(reloaded.next_runnable(&p).is_none());
    Ok(())
}

#[test]
fn store_refuses_a_world_readable_or_corrupt_queue_file() -> TestResult {
    let dir = TestDir::new()?;
    let path = dir.path().join("print/queue.json");
    let store = QueueStore::new(path.clone());
    let p = h2c()?;
    store.update(|q| q.enqueue(p, "a", "/x/a.gcode.3mf".into(), SHA, 1, 0))?;
    fs::write(&path, b"{not json")?;
    assert!(store.load().is_err());
    fs::write(&path, b"{}")?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    assert!(store.load().is_err());
    Ok(())
}

#[test]
fn concurrent_writers_serialize_under_flock() -> TestResult {
    let dir = TestDir::new()?;
    let path = Arc::new(dir.path().join("print/queue.json"));
    let workers: Vec<_> = (0..8)
        .map(|w| {
            let path = Arc::clone(&path);
            thread::spawn(move || -> Result<(), String> {
                let p = PrinterId::parse("h2c-desk").map_err(|e| e.to_string())?;
                for i in 0..8 {
                    QueueStore::new(path.to_path_buf()).update(|q| {
                        q.enqueue(
                            p.clone(),
                            &format!("w{w}-{i}"),
                            "/x/a.gcode.3mf".into(),
                            SHA,
                            1,
                            0,
                        )
                    })?;
                }
                Ok(())
            })
        })
        .collect();
    for w in workers {
        w.join().map_err(|_| "worker panicked")??;
    }
    let q = QueueStore::new(path.to_path_buf()).load()?;
    assert_eq!(q.jobs().len(), 64, "every enqueue landed exactly once");
    q.validate()?;
    Ok(())
}

#[test]
fn store_refuses_a_loose_mode_lock_file() -> TestResult {
    let dir = TestDir::new()?;
    let path = dir.path().join("print/queue.json");
    let store = QueueStore::new(path.clone());
    store.load()?;
    let lock = dir.path().join("print/queue.json.lock");
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o644))?;
    let err = store.load().err().ok_or("0644 lock file accepted")?;
    assert!(err.contains("must be a 0600 regular file"), "{err}");
    assert!(store.update(|_| Ok(())).is_err());
    assert!(!path.exists(), "nothing written through a refused lock");
    Ok(())
}

#[test]
fn store_refuses_a_symlinked_lock_file() -> TestResult {
    let dir = TestDir::new()?;
    let path = dir.path().join("print/queue.json");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(dir.path().join("print"))?;
    let victim = dir.path().join("victim");
    fs::write(&victim, b"keep")?;
    std::os::unix::fs::symlink(&victim, dir.path().join("print/queue.json.lock"))?;
    let store = QueueStore::new(path.clone());
    let err = store.load().err().ok_or("symlinked lock file accepted")?;
    assert!(err.contains("symbolic links"), "{err}");
    assert!(store.update(|_| Ok(())).is_err());
    assert_eq!(fs::read(&victim)?, b"keep");
    assert!(!path.exists());
    Ok(())
}

#[test]
fn only_a_human_approved_plate_clear_card_unlocks_the_next_job() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = setup(&dir)?;
    assert_eq!(add(&service, &dir, "one.gcode.3mf")?["job_id"], "job-1");
    add(&service, &dir, "two.gcode.3mf")?;
    let listed = queue(&service, &["list"])?;
    assert_eq!(listed["jobs"].as_array().map(Vec::len), Some(2));
    assert_eq!(listed["plates"]["h2c-desk"]["state"], "ready");

    let started = queue(&service, &["start", "--printer", "h2c-desk"])?;
    assert_eq!(started["status"], "prompt_user_required");
    assert_eq!(started["job_id"], "job-1");
    assert_eq!(
        sim.mutations(),
        0,
        "the queue only stages; a human must approve"
    );

    let again = queue(&service, &["start", "--printer", "h2c-desk"]);
    assert!(again.is_err_and(|e| e.contains("printing")));
    set_state(&sim, GcodeState::Running);

    // While the job is seen running, no plate-clear card can even be staged.
    let mid = queue(&service, &["confirm-clear", "--printer", "h2c-desk"]);
    assert!(mid.is_err_and(|e| e.contains("still printing")));
    set_state(&sim, GcodeState::Finish);

    // Asking to clear only stages a card; the plate stays locked until a human approves it.
    let stale = queue(&service, &["confirm-clear", "--printer", "h2c-desk"])?;
    let clear = queue(&service, &["confirm-clear", "--printer", "h2c-desk"])?;
    assert_eq!(clear["status"], "prompt_user_required");
    assert_eq!(clear["camera_status"], "fresh");
    assert!(matches!(
        plate(&service)?,
        PlateReadiness::AwaitingPlateClear { .. }
    ));
    assert!(queue(&service, &["start", "--printer", "h2c-desk"]).is_err());

    // Only the newest card is armed; approving the older one is recorded but unlocks nothing.
    let old = service.resolve_approval(&approval_id(&stale)?, ApprovalDecision::Approve, false);
    assert!(old.is_err_and(|e| e.contains("stale")));
    assert!(matches!(
        plate(&service)?,
        PlateReadiness::AwaitingPlateClear { .. }
    ));
    service.resolve_approval(&approval_id(&clear)?, ApprovalDecision::Approve, false)?;
    assert_eq!(plate(&service)?, PlateReadiness::Ready);
    assert_eq!(
        sim.mutations(),
        0,
        "a plate-clear card sends nothing to the printer"
    );

    let next = queue(&service, &["start", "--printer", "h2c-desk"])?;
    assert_eq!(next["job_id"], "job-2");
    assert_eq!(service.approvals.list()?.len(), 4);
    Ok(())
}

#[test]
fn a_denied_plate_clear_card_keeps_the_plate_locked() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = setup(&dir)?;
    let refused = queue(&service, &["confirm-clear", "--printer", "h2c-desk"]);
    assert!(refused.is_err_and(|e| e.contains("already ready")));
    add(&service, &dir, "one.gcode.3mf")?;
    set_state(&sim, GcodeState::Idle);
    queue(&service, &["start", "--printer", "h2c-desk"])?;
    let clear = queue(&service, &["confirm-clear", "--printer", "h2c-desk"])?;
    service.resolve_approval(&approval_id(&clear)?, ApprovalDecision::Deny, false)?;
    assert!(matches!(plate(&service)?, PlateReadiness::Printing { .. }));
    Ok(())
}

#[test]
fn start_refuses_a_changed_file_and_a_failed_stage_leaves_the_queue_as_it_was() -> TestResult {
    let dir = TestDir::new()?;
    let (service, _sim) = setup(&dir)?;
    add(&service, &dir, "one.gcode.3mf")?;

    let file = dir.path().join("prints/one.gcode.3mf");
    write_file(&file, &sliced_archive(230)?)?;
    let changed = queue(&service, &["start", "--printer", "h2c-desk"]);
    assert!(changed.is_err_and(|e| e.contains("changed")));
    write_file(&file, &sliced_archive(220)?)?;

    // Fill every pending slot so staging the start card fails.
    for _ in 0..MAX_PENDING_APPROVALS {
        let r = service.call(
            "owo_print_set_temps",
            json!({ "printer_id": "h2c-desk", "bed_c": 50 }),
        );
        assert!(!r.is_error);
    }
    let failed = queue(&service, &["start", "--printer", "h2c-desk"]);
    assert!(failed.is_err_and(|e| e.contains("staging job-1 failed")));
    let q = QueueStore::new(service.queue_file.clone()).load()?;
    assert_eq!(q.plate(&h2c()?), PlateReadiness::Ready);
    assert_eq!(q.jobs().len(), 1, "the job stays queued when staging fails");
    Ok(())
}

#[test]
fn add_validates_the_archive_printer_and_location() -> TestResult {
    let dir = TestDir::new()?;
    let (service, _sim) = setup(&dir)?;
    write_file(&dir.path().join("prints/junk.gcode.3mf"), b"not a zip")?;
    assert!(add(&service, &dir, "junk.gcode.3mf").is_err());
    write_file(&dir.path().join("prints/raw.3mf"), &sliced_archive(220)?)?;
    assert!(add(&service, &dir, "raw.3mf").is_err());
    let file = dir
        .path()
        .join("prints/one.gcode.3mf")
        .display()
        .to_string();
    assert!(queue(&service, &["add", &file, "--printer", "nope"]).is_err());
    assert!(queue(&service, &["add", "/etc/hosts"]).is_err());
    // An omitted printer means `default_printer`.
    let out = queue(&service, &["add", &file, "--title", "Benchy"])?;
    assert_eq!(out["printer_id"], "h2c-desk");
    let p1s = queue(&service, &["add", &file, "--printer", "p1s-shelf"])?;
    assert_eq!(p1s["printer_id"], "p1s-shelf");
    let listed = queue(&service, &["list", "--printer", "h2c-desk"])?;
    assert_eq!(listed["jobs"][0]["title"], "Benchy");
    assert_eq!(listed["jobs"].as_array().map(Vec::len), Some(1));
    assert!(listed["plates"].get("p1s-shelf").is_none());
    Ok(())
}

#[test]
fn reorder_remove_and_bad_cli_input() -> TestResult {
    let dir = TestDir::new()?;
    let (service, _sim) = setup(&dir)?;
    add(&service, &dir, "one.gcode.3mf")?;
    add(&service, &dir, "two.gcode.3mf")?;
    queue(&service, &["reorder", "job-2", "--position", "1"])?;
    let listed = queue(&service, &["list"])?;
    assert_eq!(listed["jobs"][0]["id"], "job-2");
    assert_eq!(listed["jobs"][0]["position"], 1);
    queue(&service, &["remove", "job-2"])?;
    assert!(queue(&service, &["remove", "job-2"]).is_err());
    assert!(queue(&service, &["reorder", "job-1", "--position", "x"]).is_err());
    assert!(queue(&service, &["list", "--bogus"]).is_err());
    assert!(queue(&service, &["bogus"]).is_err());
    Ok(())
}

#[test]
fn get_status_moves_a_finished_queued_job_to_awaiting_plate_clear() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = setup(&dir)?;
    add(&service, &dir, "one.gcode.3mf")?;
    queue(&service, &["start", "--printer", "h2c-desk"])?;

    let status = |state: GcodeState| {
        set_state(&sim, state);
        service
            .call("owo_print_get_status", json!({ "printer_id": "h2c-desk" }))
            .is_error
    };
    assert!(!status(GcodeState::Running));
    assert!(!status(GcodeState::Finish));
    assert!(matches!(
        plate(&service)?,
        PlateReadiness::AwaitingPlateClear {
            reason: JobEnd::Finished,
            ..
        }
    ));
    Ok(())
}

#[test]
fn an_offline_printer_can_still_have_its_plate_cleared() -> TestResult {
    let dir = TestDir::new()?;
    let (mut service, _sim) = setup(&dir)?;
    // Staging the offline start needs the manual-plate-check fallback (#38).
    service.fleet.safety.require_live_bed_frame = false;
    let file = dir
        .path()
        .join("prints/one.gcode.3mf")
        .display()
        .to_string();
    queue(&service, &["add", &file, "--printer", "p1s-shelf"])?;
    queue(&service, &["start", "--printer", "p1s-shelf"])?;
    // A plate-clear card is the human's own attestation, so the setting doesn't cover it.
    service.fleet.safety.require_live_bed_frame = true;
    let clear = queue(&service, &["confirm-clear", "--printer", "p1s-shelf"])?;
    assert_eq!(clear["camera_status"], "unavailable");
    service.resolve_approval(&approval_id(&clear)?, ApprovalDecision::Approve, true)?;
    let q = QueueStore::new(service.queue_file.clone()).load()?;
    assert_eq!(
        q.plate(&PrinterId::parse("p1s-shelf")?),
        PlateReadiness::Ready
    );
    Ok(())
}

/// Stages an ad-hoc `owo_print_upload_and_start_print` of `<home>/prints/<name>` on `h2c-desk`.
fn adhoc_start(service: &PrintService, dir: &TestDir, name: &str) -> Result<Value, String> {
    let file = dir.path().join("prints").join(name).display().to_string();
    tool_result(service.call(
        "owo_print_upload_and_start_print",
        json!({ "printer_id": "h2c-desk", "file_path": file }),
    ))
}

/// Stages an `owo_print_resume_print` card on `h2c-desk`.
fn resume(service: &PrintService) -> Result<Value, String> {
    tool_result(service.call(
        "owo_print_resume_print",
        json!({ "printer_id": "h2c-desk" }),
    ))
}

#[test]
fn the_plate_watch_records_a_finish_nobody_polled_and_keeps_the_link_up() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = setup(&dir)?;
    assert_eq!(
        service.watch_plates()?.fed,
        0,
        "no printing plate, nothing to watch"
    );
    assert_eq!(sim.connects.load(Ordering::SeqCst), 0);
    add(&service, &dir, "one.gcode.3mf")?;
    // A busy printer is never offered a queued job: the watch would count that print as it.
    set_state(&sim, GcodeState::Running);
    let busy = queue(&service, &["start", "--printer", "h2c-desk"]);
    assert!(busy.is_err_and(|e| e.contains("busy")));
    set_state(&sim, GcodeState::Idle);
    queue(&service, &["start", "--printer", "h2c-desk"])?;
    set_state(&sim, GcodeState::Running);

    assert_eq!(service.watch_plates()?.fed, 1);
    assert!(matches!(
        plate(&service)?,
        PlateReadiness::Printing { started: true, .. }
    ));
    assert_eq!(
        service.disconnect_idle(Duration::ZERO)?,
        0,
        "a printing plate keeps its MQTT link"
    );
    set_state(&sim, GcodeState::Finish);
    service.watch_plates()?;
    assert!(matches!(
        plate(&service)?,
        PlateReadiness::AwaitingPlateClear {
            reason: JobEnd::Finished,
            ..
        }
    ));
    assert_eq!(
        service.watch_plates()?.fed,
        0,
        "an ended job is no longer watched"
    );
    assert_eq!(service.disconnect_idle(Duration::ZERO)?, 1);
    assert_eq!(sim.disconnects.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn adhoc_start_and_resume_respect_a_locked_plate() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = setup(&dir)?;
    add(&service, &dir, "one.gcode.3mf")?;
    queue(&service, &["start", "--printer", "h2c-desk"])?;

    let busy = adhoc_start(&service, &dir, "two.gcode.3mf");
    assert!(busy.is_err_and(|e| e.contains("owo_print_queue_confirm_plate_cleared")));
    // A paused queued job may still be resumed.
    assert_eq!(resume(&service)?["status"], "prompt_user_required");

    set_state(&sim, GcodeState::Running);
    service.watch_plates()?;
    set_state(&sim, GcodeState::Failed);
    service.watch_plates()?;
    let ended = resume(&service);
    assert!(ended.is_err_and(|e| e.contains("owo_print_queue_confirm_plate_cleared")));
    let dirty = adhoc_start(&service, &dir, "two.gcode.3mf");
    assert!(dirty.is_err_and(|e| e.contains("locked (awaiting_plate_clear)")));
    assert_eq!(sim.mutations(), 0);
    assert_eq!(
        fs::read_dir(&service.upload_dir)?.count(),
        1,
        "a refused start leaves no frozen copy (only the queue job's)"
    );
    Ok(())
}

#[test]
fn approval_rechecks_the_plate_lock() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = setup(&dir)?;
    // Staged on a ready plate, then a queued job takes the plate before a human approves.
    let adhoc = adhoc_start(&service, &dir, "two.gcode.3mf")?;
    let paused = resume(&service)?;
    add(&service, &dir, "one.gcode.3mf")?;
    let queued = queue(&service, &["start", "--printer", "h2c-desk"])?;
    let refused = service.resolve_approval(&approval_id(&adhoc)?, ApprovalDecision::Approve, false);
    assert!(refused.is_err_and(|e| e.contains("locked (printing)")));
    assert_eq!(sim.mutations(), 0);
    assert_eq!(
        service.approval_card(&approval_id(&adhoc)?)?["status"],
        "pending",
        "a plate refusal sends nothing and leaves the card pending"
    );

    service.resolve_approval(&approval_id(&queued)?, ApprovalDecision::Approve, false)?;
    assert_eq!(
        sim.uploads.load(Ordering::SeqCst),
        1,
        "the queue's own card starts"
    );

    set_state(&sim, GcodeState::Running);
    service.watch_plates()?;
    set_state(&sim, GcodeState::Finish);
    service.watch_plates()?;
    let late = service.resolve_approval(&approval_id(&paused)?, ApprovalDecision::Approve, false);
    assert!(late.is_err_and(|e| e.contains("awaiting_plate_clear")));
    assert_eq!(sim.mutations(), 2, "upload + start only");
    Ok(())
}

#[test]
fn a_queue_start_card_from_an_older_plate_state_cannot_start() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = setup(&dir)?;
    add(&service, &dir, "one.gcode.3mf")?;
    add(&service, &dir, "two.gcode.3mf")?;
    let first = queue(&service, &["start", "--printer", "h2c-desk"])?;
    // Never started, so the plate may be cleared while job-1's card is still pending.
    let clear = queue(&service, &["confirm-clear", "--printer", "h2c-desk"])?;
    service.resolve_approval(&approval_id(&clear)?, ApprovalDecision::Approve, false)?;
    let second = queue(&service, &["start", "--printer", "h2c-desk"])?;
    let stale = service.resolve_approval(&approval_id(&first)?, ApprovalDecision::Approve, false);
    assert!(stale.is_err_and(|e| e.contains("locked (printing)")));
    assert_eq!(sim.mutations(), 0);
    service.resolve_approval(&approval_id(&second)?, ApprovalDecision::Approve, false)?;
    assert_eq!(sim.uploads.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn an_approved_adhoc_start_locks_the_plate_so_the_queue_cannot_offer_onto_it() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = setup(&dir)?;
    let denied = adhoc_start(&service, &dir, "two.gcode.3mf")?;
    service.resolve_approval(&approval_id(&denied)?, ApprovalDecision::Deny, false)?;
    assert_eq!(
        plate(&service)?,
        PlateReadiness::Ready,
        "a denial takes nothing"
    );

    let adhoc = adhoc_start(&service, &dir, "two.gcode.3mf")?;
    service.resolve_approval(&approval_id(&adhoc)?, ApprovalDecision::Approve, false)?;
    assert_eq!(sim.uploads.load(Ordering::SeqCst), 1);
    assert!(matches!(
        plate(&service)?,
        PlateReadiness::Printing { started: false, .. }
    ));
    add(&service, &dir, "one.gcode.3mf")?;
    let next = queue(&service, &["start", "--printer", "h2c-desk"]);
    assert!(next.is_err_and(|e| e.contains("printing")));

    set_state(&sim, GcodeState::Running);
    assert_eq!(
        service.watch_plates()?.fed,
        1,
        "the ad-hoc print is watched"
    );
    set_state(&sim, GcodeState::Finish);
    service.watch_plates()?;
    assert!(matches!(
        plate(&service)?,
        PlateReadiness::AwaitingPlateClear {
            reason: JobEnd::Finished,
            ..
        }
    ));
    Ok(())
}

/// Puts `state` on the sim printer, stamped older than `MAX_TELEMETRY_AGE` (as during an MQTT
/// reconnect).
fn set_stale_state(sim: &SimBackend, state: GcodeState) -> BoxResult<()> {
    let mut telemetry = PrinterTelemetry {
        gcode_state: state,
        ..h2c_telemetry()
    };
    telemetry.received_at = Some(
        Instant::now()
            .checked_sub(MAX_TELEMETRY_AGE + Duration::from_secs(1))
            .ok_or("clock too young")?,
    );
    sim.telemetry.send_replace(Some(telemetry));
    Ok(())
}

#[test]
fn stale_telemetry_never_moves_the_plate() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = setup(&dir)?;
    add(&service, &dir, "one.gcode.3mf")?;
    queue(&service, &["start", "--printer", "h2c-desk"])?;
    set_stale_state(&sim, GcodeState::Running)?;
    assert_eq!(service.watch_plates()?.fed, 0, "stale telemetry is skipped");
    assert!(matches!(
        plate(&service)?,
        PlateReadiness::Printing { started: false, .. }
    ));
    set_state(&sim, GcodeState::Running);
    assert_eq!(service.watch_plates()?.fed, 1);

    set_stale_state(&sim, GcodeState::Finish)?;
    service.watch_plates()?;
    let status = service.call("owo_print_get_status", json!({ "printer_id": "h2c-desk" }));
    assert!(!status.is_error);
    assert!(matches!(
        plate(&service)?,
        PlateReadiness::Printing { started: true, .. }
    ));
    set_state(&sim, GcodeState::Finish);
    service.watch_plates()?;
    assert!(matches!(
        plate(&service)?,
        PlateReadiness::AwaitingPlateClear { .. }
    ));
    Ok(())
}

#[test]
fn a_corrupt_queue_file_blocks_adhoc_starts_and_names_the_file_and_the_fix() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = setup(&dir)?;
    add(&service, &dir, "one.gcode.3mf")?;
    fs::write(&service.queue_file, b"{not json")?;
    let path = service.queue_file.display().to_string();
    let named = |e: &String| e.contains(&path) && e.contains("move it aside");
    let start = adhoc_start(&service, &dir, "two.gcode.3mf");
    assert!(start.is_err_and(|e| named(&e)), "fail closed");
    assert!(service.watch_plates().is_err_and(|e| named(&e)));
    // Without the plate states, the reaper can't tell a printing printer: it drops nobody.
    let status = service.call("owo_print_get_status", json!({ "printer_id": "h2c-desk" }));
    assert!(!status.is_error, "connects and stamps the printer");
    assert!(
        service
            .disconnect_idle(Duration::ZERO)
            .is_err_and(|e| named(&e))
    );
    assert_eq!(sim.disconnects.load(Ordering::SeqCst), 0);
    assert_eq!(sim.mutations(), 0);
    Ok(())
}

#[test]
fn the_plate_watch_logs_each_distinct_error_once() {
    let mut last = None;
    let corrupt = || Some("queue file is corrupt".to_owned());
    assert_eq!(new_error(&mut last, corrupt()), corrupt());
    assert_eq!(
        new_error(&mut last, corrupt()),
        None,
        "same error, no new line"
    );
    let other = Some("queue file: permission denied".to_owned());
    assert_eq!(new_error(&mut last, other.clone()), other);
    assert_eq!(
        new_error(&mut last, None),
        None,
        "a clean sweep logs nothing"
    );
    assert_eq!(
        new_error(&mut last, corrupt()),
        corrupt(),
        "an error after a recovery logs again"
    );
}

#[test]
fn a_plate_clear_cannot_be_staged_while_a_start_is_still_uploading() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = setup(&dir)?;
    let adhoc = adhoc_start(&service, &dir, "one.gcode.3mf")?;
    let id = approval_id(&adhoc)?;
    sim.hold_upload.store(true, Ordering::SeqCst);
    thread::scope(|scope| -> TestResult {
        let approving =
            scope.spawn(|| service.resolve_approval(&id, ApprovalDecision::Approve, false));
        let deadline = Instant::now() + Duration::from_secs(10);
        while sim.uploads.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        let uploading = sim.uploads.load(Ordering::SeqCst);
        let mid = queue(&service, &["confirm-clear", "--printer", "h2c-desk"]);
        // Released before any assert, so a failure can't leave the approval thread spinning.
        sim.hold_upload.store(false, Ordering::SeqCst);
        assert_eq!(uploading, 1, "upload in flight");
        let approved = approving.join().map_err(|_| "approval thread panicked")?;
        assert!(approved.is_ok(), "{approved:?}");
        assert!(
            mid.as_ref().is_err_and(|e| e.contains("in flight")),
            "{mid:?}"
        );
        Ok(())
    })?;
    assert!(matches!(
        plate(&service)?,
        PlateReadiness::Printing { started: false, .. }
    ));
    Ok(())
}

#[test]
fn a_plate_clear_card_staged_before_a_start_was_approved_goes_stale() -> TestResult {
    let dir = TestDir::new()?;
    let (service, _sim) = setup(&dir)?;
    add(&service, &dir, "one.gcode.3mf")?;
    let start = queue(&service, &["start", "--printer", "h2c-desk"])?;
    let clear = queue(&service, &["confirm-clear", "--printer", "h2c-desk"])?;
    service.resolve_approval(&approval_id(&start)?, ApprovalDecision::Approve, false)?;
    let cleared = service.resolve_approval(&approval_id(&clear)?, ApprovalDecision::Approve, false);
    assert!(cleared.is_err_and(|e| e.contains("stale")));
    assert!(matches!(
        plate(&service)?,
        PlateReadiness::Printing { started: false, .. }
    ));
    Ok(())
}

#[test]
fn a_failed_start_dispatch_says_the_plate_stays_locked_and_how_to_clear_it() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = setup(&dir)?;
    let adhoc = adhoc_start(&service, &dir, "one.gcode.3mf")?;
    let id = approval_id(&adhoc)?;
    sim.corrupt_upload.store(true, Ordering::SeqCst);
    let failed = service.resolve_approval(&id, ApprovalDecision::Approve, false);
    let names_fix =
        |e: &str| e.contains("plate stays locked") && e.contains(owo_print_core::PLATE_CLEAR_TOOL);
    assert!(failed.as_ref().is_err_and(|e| names_fix(e)), "{failed:?}");
    let card = service.approval_card(&id)?;
    assert!(card["outcome"].as_str().is_some_and(names_fix), "{card}");
    assert!(matches!(plate(&service)?, PlateReadiness::Printing { .. }));
    Ok(())
}

#[test]
fn the_plate_watch_returns_an_offline_printing_printers_error_for_the_daemon_to_dedupe()
-> TestResult {
    let dir = TestDir::new()?;
    let (mut service, _sim) = setup(&dir)?;
    service.fleet.safety.require_live_bed_frame = false;
    let file = dir
        .path()
        .join("prints/one.gcode.3mf")
        .display()
        .to_string();
    queue(&service, &["add", &file, "--printer", "p1s-shelf"])?;
    queue(&service, &["start", "--printer", "p1s-shelf"])?;
    let first = service.watch_plates()?;
    let second = service.watch_plates()?;
    assert_eq!(first.fed, 0);
    assert_eq!(first.printer_errors.len(), 1);
    assert!(
        first
            .printer_errors
            .first()
            .is_some_and(|e| e.contains("p1s-shelf"))
    );
    assert_eq!(
        first.printer_errors, second.printer_errors,
        "stable text dedupes"
    );
    let mut last = None;
    let joined = |s: &owo_print_cli::queue_tools::PlateSweep| Some(s.printer_errors.join("; "));
    assert!(new_error(&mut last, joined(&first)).is_some());
    assert_eq!(new_error(&mut last, joined(&second)), None, "logged once");
    Ok(())
}

#[test]
fn a_plate_clear_waits_until_the_printer_reports_a_dispatched_start() -> TestResult {
    let dir = TestDir::new()?;
    let (service, sim) = setup(&dir)?;
    let adhoc = adhoc_start(&service, &dir, "one.gcode.3mf")?;
    service.resolve_approval(&approval_id(&adhoc)?, ApprovalDecision::Approve, false)?;
    // Dispatched, but the printer still reports IDLE (or its link dropped): no clear yet.
    let early = queue(&service, &["confirm-clear", "--printer", "h2c-desk"]);
    assert!(early.is_err_and(|e| e.contains("not reported")));
    set_state(&sim, GcodeState::Running);
    assert_eq!(service.watch_plates()?.fed, 1);
    let mid = queue(&service, &["confirm-clear", "--printer", "h2c-desk"]);
    assert!(mid.is_err_and(|e| e.contains("still printing")));
    set_state(&sim, GcodeState::Finish);
    service.watch_plates()?;
    let clear = queue(&service, &["confirm-clear", "--printer", "h2c-desk"])?;
    service.resolve_approval(&approval_id(&clear)?, ApprovalDecision::Approve, false)?;
    assert_eq!(plate(&service)?, PlateReadiness::Ready);
    Ok(())
}
