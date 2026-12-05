// SPDX-License-Identifier: Apache-2.0

//! Local print queue and the inter-job build-plate gate (`queue`).

use std::path::PathBuf;

use owo_print_core::{
    GcodeState, JobEnd, JobId, MAX_QUEUED_JOBS, PlateReadiness, PrintError, PrintQueue, PrinterId,
};

/// Test return type, so failures propagate with `?` instead of panicking.
type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Placeholder 64-hex digest; the core queue only checks its shape.
const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// The `h2c-desk` printer id every test queues for.
fn h2c() -> Result<PrinterId, PrintError> {
    Ok(PrinterId::parse("h2c-desk")?)
}

/// Enqueues `/home/<title>.gcode.3mf` for `printer` at `t = 1000`; returns its id.
fn add(q: &mut PrintQueue, printer: &PrinterId, title: &str) -> Result<JobId, PrintError> {
    q.enqueue(
        printer.clone(),
        title,
        PathBuf::from(format!("/home/{title}.gcode.3mf")),
        SHA,
        42,
        1_000,
    )
}

/// Arms and approves a plate-clear card, as a human approving it would.
fn clear(q: &mut PrintQueue, printer: &PrinterId) -> Result<(), PrintError> {
    q.arm_plate_clear(printer, "apr_x")?;
    q.confirm_plate_cleared(printer, "apr_x").map(|_| ())
}

/// Starts the head job and walks telemetry through a real print to `end`.
fn run_head(q: &mut PrintQueue, printer: &PrinterId, end: GcodeState) -> Result<JobId, PrintError> {
    let job = q
        .next_runnable(printer)
        .map(|j| j.id)
        .ok_or_else(|| PrintError::Queue("nothing runnable".to_owned()))?;
    q.begin(printer, job)?;
    // A stale FINISH from the previous job must not end this one before it ever ran.
    assert!(!q.observe(printer, &GcodeState::Finish, 1_100));
    assert!(q.observe(printer, &GcodeState::Prepare, 1_200));
    assert!(!q.observe(printer, &GcodeState::Running, 1_300));
    assert!(q.observe(printer, &end, 2_000));
    Ok(job)
}

#[test]
fn finished_job_blocks_the_next_until_a_human_confirms() -> TestResult {
    let p = h2c()?;
    let mut q = PrintQueue::default();
    let first = add(&mut q, &p, "first")?;
    let second = add(&mut q, &p, "second")?;
    assert_eq!(q.plate(&p), PlateReadiness::Ready);
    assert_eq!(q.next_runnable(&p).map(|j| j.id), Some(first));

    run_head(&mut q, &p, GcodeState::Finish)?;
    assert_eq!(
        q.plate(&p),
        PlateReadiness::AwaitingPlateClear {
            last_job_id: first,
            finished_at_secs: 2_000,
            reason: JobEnd::Finished,
        }
    );
    assert!(q.next_runnable(&p).is_none(), "job #2 must not be runnable");
    assert!(
        q.begin(&p, second).is_err(),
        "begin must refuse a locked plate"
    );

    clear(&mut q, &p)?;
    assert_eq!(q.plate(&p), PlateReadiness::Ready);
    assert_eq!(q.next_runnable(&p).map(|j| j.id), Some(second));
    Ok(())
}

#[test]
fn failed_and_stopped_jobs_also_lock_the_plate() -> TestResult {
    let p = h2c()?;
    for (end, reason) in [
        (GcodeState::Failed, JobEnd::Failed),
        (GcodeState::Idle, JobEnd::Stopped),
    ] {
        let mut q = PrintQueue::default();
        add(&mut q, &p, "a")?;
        add(&mut q, &p, "b")?;
        run_head(&mut q, &p, end)?;
        assert!(
            matches!(q.plate(&p), PlateReadiness::AwaitingPlateClear { reason: r, .. } if r == reason)
        );
        assert!(q.next_runnable(&p).is_none());
    }
    Ok(())
}

#[test]
fn printing_plate_is_never_runnable_and_only_a_human_unlocks_it() -> TestResult {
    let p = h2c()?;
    let mut q = PrintQueue::default();
    let first = add(&mut q, &p, "a")?;
    add(&mut q, &p, "b")?;
    q.begin(&p, first)?;
    assert!(matches!(q.plate(&p), PlateReadiness::Printing { job_id, .. } if job_id == first));
    assert!(q.next_runnable(&p).is_none());
    // A card that was denied never runs; telemetry alone cannot unlock the plate.
    assert!(!q.observe(&p, &GcodeState::Idle, 5_000));
    assert!(q.next_runnable(&p).is_none());
    clear(&mut q, &p)?;
    assert!(q.next_runnable(&p).is_some());
    Ok(())
}

#[test]
fn begin_only_takes_the_head_job_and_removes_it() -> TestResult {
    let p = h2c()?;
    let other = PrinterId::parse("x1c-shop")?;
    let mut q = PrintQueue::default();
    let a = add(&mut q, &p, "a")?;
    let b = add(&mut q, &p, "b")?;
    let c = add(&mut q, &other, "c")?;
    assert!(q.begin(&p, b).is_err(), "only the head job may start");
    assert!(
        q.begin(&p, c).is_err(),
        "a job for another printer may not start here"
    );
    let started = q.begin(&p, a)?;
    assert_eq!(started.id, a);
    assert_eq!(
        q.jobs().iter().map(|j| j.id).collect::<Vec<_>>(),
        vec![b, c]
    );
    // Printers gate independently.
    assert_eq!(q.next_runnable(&other).map(|j| j.id), Some(c));
    Ok(())
}

#[test]
fn reorder_and_remove() -> TestResult {
    let p = h2c()?;
    let mut q = PrintQueue::default();
    let a = add(&mut q, &p, "a")?;
    let b = add(&mut q, &p, "b")?;
    let c = add(&mut q, &p, "c")?;
    q.reorder(c, 1)?;
    assert_eq!(
        q.jobs().iter().map(|j| j.id).collect::<Vec<_>>(),
        vec![c, a, b]
    );
    q.reorder(c, 3)?;
    assert_eq!(
        q.jobs().iter().map(|j| j.id).collect::<Vec<_>>(),
        vec![a, b, c]
    );
    assert!(q.reorder(a, 0).is_err());
    assert!(q.reorder(a, 4).is_err());
    assert_eq!(q.remove(b)?.id, b);
    assert!(q.remove(b).is_err());
    assert_eq!(
        q.jobs().iter().map(|j| j.id).collect::<Vec<_>>(),
        vec![a, c]
    );
    // Ids are never reused after a removal.
    assert!(add(&mut q, &p, "d")? > c);
    Ok(())
}

#[test]
fn enqueue_rejects_bad_input_and_caps_the_queue() -> TestResult {
    let p = h2c()?;
    let mut q = PrintQueue::default();
    let path = PathBuf::from("/home/a.gcode.3mf");
    assert!(q.enqueue(p.clone(), "", path.clone(), SHA, 1, 0).is_err());
    assert!(
        q.enqueue(p.clone(), &"x".repeat(65), path.clone(), SHA, 1, 0)
            .is_err()
    );
    assert!(
        q.enqueue(p.clone(), "bad\nline", path.clone(), SHA, 1, 0)
            .is_err()
    );
    assert!(
        q.enqueue(p.clone(), "ok", path.clone(), "abc", 1, 0)
            .is_err()
    );
    assert!(
        q.enqueue(p.clone(), "ok", PathBuf::from("rel.gcode.3mf"), SHA, 1, 0)
            .is_err()
    );
    for i in 0..MAX_QUEUED_JOBS {
        q.enqueue(p.clone(), &format!("j{i}"), path.clone(), SHA, 1, 0)?;
    }
    assert!(matches!(
        q.enqueue(p, "over", path, SHA, 1, 0),
        Err(PrintError::Queue(_))
    ));
    Ok(())
}

#[test]
fn validate_refuses_a_tampered_queue() -> TestResult {
    let p = h2c()?;
    let mut q = PrintQueue::default();
    add(&mut q, &p, "a")?;
    q.validate()?;
    let json = serde_json::to_string(&q)?;
    let dup = json.replace("\"next_job_id\":2", "\"next_job_id\":1");
    let tampered: PrintQueue = serde_json::from_str(&dup)?;
    assert!(
        tampered.validate().is_err(),
        "a job id at or past next_job_id is refused"
    );
    assert!(
        serde_json::from_str::<PrintQueue>(&json.replace("{\"next", "{\"x\":1,\"next")).is_err()
    );
    Ok(())
}

#[test]
fn job_ids_round_trip_their_text_form() -> TestResult {
    let id = JobId::parse("job-7")?;
    assert_eq!(id.to_string(), "job-7");
    for bad in [
        "7", "job-", "job-x", "job--1", "JOB-7", "job-07x", "job-007",
    ] {
        assert!(JobId::parse(bad).is_err(), "{bad}");
    }
    Ok(())
}

#[test]
fn awaiting_plate_clear_survives_a_serde_round_trip() -> TestResult {
    let p = h2c()?;
    let mut q = PrintQueue::default();
    add(&mut q, &p, "a")?;
    add(&mut q, &p, "b")?;
    run_head(&mut q, &p, GcodeState::Finish)?;
    let reloaded: PrintQueue = serde_json::from_str(&serde_json::to_string(&q)?)?;
    reloaded.validate()?;
    assert_eq!(reloaded, q);
    assert!(reloaded.next_runnable(&p).is_none());
    Ok(())
}

#[test]
fn plate_clear_cards_are_tied_to_the_plate_state_they_were_staged_for() -> TestResult {
    let p = h2c()?;
    let mut q = PrintQueue::default();
    let first = add(&mut q, &p, "a")?;
    add(&mut q, &p, "b")?;
    assert!(
        q.arm_plate_clear(&p, "apr_ready").is_err(),
        "nothing to clear on a ready plate"
    );

    q.begin(&p, first)?;
    q.observe(&p, &GcodeState::Running, 10);
    assert!(
        q.arm_plate_clear(&p, "apr_mid").is_err(),
        "no clearing mid-print"
    );
    q.observe(&p, &GcodeState::Finish, 20);

    q.arm_plate_clear(&p, "apr_old")?;
    q.arm_plate_clear(&p, "apr_new")?;
    assert!(
        q.confirm_plate_cleared(&p, "apr_old").is_err(),
        "a newer card replaced it"
    );
    assert!(q.confirm_plate_cleared(&p, "apr_unknown").is_err());
    assert!(matches!(
        q.plate(&p),
        PlateReadiness::AwaitingPlateClear { .. }
    ));
    q.confirm_plate_cleared(&p, "apr_new")?;
    assert_eq!(q.plate(&p), PlateReadiness::Ready);
    assert!(
        q.confirm_plate_cleared(&p, "apr_new").is_err(),
        "single use"
    );

    // A card armed before the plate changes can never unlock the newer state.
    let second = q.next_runnable(&p).map(|j| j.id).ok_or("no job")?;
    q.begin(&p, second)?;
    q.arm_plate_clear(&p, "apr_stale")?;
    q.observe(&p, &GcodeState::Prepare, 30);
    q.observe(&p, &GcodeState::Finish, 40);
    assert!(q.confirm_plate_cleared(&p, "apr_stale").is_err());
    Ok(())
}

#[test]
fn a_tampered_next_job_id_cannot_overflow() -> TestResult {
    let json = serde_json::to_string(&PrintQueue::default())?.replace(
        "\"next_job_id\":1",
        &format!("\"next_job_id\":{}", u64::MAX),
    );
    let mut q: PrintQueue = serde_json::from_str(&json)?;
    let added = q.enqueue(h2c()?, "a", PathBuf::from("/a.gcode.3mf"), SHA, 1, 0);
    assert!(matches!(added, Err(PrintError::Queue(_))));
    Ok(())
}

#[test]
fn only_a_ready_plate_or_the_armed_queue_card_may_start_a_print() -> TestResult {
    let p = h2c()?;
    let mut q = PrintQueue::default();
    q.may_start(&p, None)?;
    q.may_start(&p, Some("apr_adhoc"))?;
    let job = add(&mut q, &p, "first")?;
    // The plate must be locked by a queue start before its card can be armed.
    assert!(q.arm_start(&p, "apr_q").is_err());
    q.begin(&p, job)?;
    q.arm_start(&p, "apr_q")?;
    q.may_start(&p, Some("apr_q"))?;
    let adhoc = q.may_start(&p, Some("apr_adhoc"));
    assert!(adhoc.is_err_and(|e| {
        e.to_string()
            .contains("owo_print_queue_confirm_plate_cleared")
    }));
    assert!(q.may_start(&p, None).is_err());

    // Once the job runs, the armed card is spent; nothing more may start on this plate.
    assert!(q.observe(&p, &GcodeState::Running, 1_100));
    assert!(q.may_start(&p, Some("apr_q")).is_err());
    assert!(q.arm_start(&p, "apr_q2").is_err());
    assert!(q.observe(&p, &GcodeState::Finish, 1_200));
    assert!(q.may_start(&p, None).is_err());
    clear(&mut q, &p)?;
    q.may_start(&p, None)?;
    Ok(())
}

#[test]
fn a_cleared_plate_disarms_an_unused_queue_start_card() -> TestResult {
    let p = h2c()?;
    let mut q = PrintQueue::default();
    let job = add(&mut q, &p, "first")?;
    add(&mut q, &p, "second")?;
    q.begin(&p, job)?;
    q.arm_start(&p, "apr_q")?;
    // The card was denied or expired; a human clears the plate and the next job locks it.
    clear(&mut q, &p)?;
    let next = q.next_runnable(&p).map(|j| j.id).ok_or("no next job")?;
    q.begin(&p, next)?;
    assert!(q.may_start(&p, Some("apr_q")).is_err(), "stale card");
    Ok(())
}

#[test]
fn resume_is_refused_only_once_the_job_has_ended() -> TestResult {
    let p = h2c()?;
    let mut q = PrintQueue::default();
    q.may_resume(&p)?;
    add(&mut q, &p, "first")?;
    let job = q.next_runnable(&p).map(|j| j.id).ok_or("no job")?;
    q.begin(&p, job)?;
    assert!(q.observe(&p, &GcodeState::Pause, 1_100));
    q.may_resume(&p)?;
    assert!(q.observe(&p, &GcodeState::Failed, 1_200));
    let refused = q.may_resume(&p);
    assert!(refused.is_err_and(|e| {
        e.to_string()
            .contains("owo_print_queue_confirm_plate_cleared")
    }));
    Ok(())
}

#[test]
fn a_queue_file_without_start_cards_still_loads() -> TestResult {
    let raw = r#"{"next_job_id": 1, "jobs": [], "plates": {}, "clear_cards": {}}"#;
    let q: PrintQueue = serde_json::from_str(raw)?;
    q.validate()?;
    Ok(())
}

#[test]
fn an_approved_adhoc_start_takes_a_ready_plate_like_a_queue_start() -> TestResult {
    let p = h2c()?;
    let mut q = PrintQueue::default();
    add(&mut q, &p, "queued")?;
    q.take_for_start(&p, "apr_adhoc")?;
    assert!(matches!(
        q.plate(&p),
        PlateReadiness::Printing { started: false, .. }
    ));
    assert!(
        q.next_runnable(&p).is_none(),
        "the queue can't offer onto it"
    );
    assert_eq!(q.jobs().len(), 1, "the queued job is untouched");
    q.validate()?;
    assert!(q.take_for_start(&p, "apr_other").is_err(), "plate taken");

    // The ad-hoc print runs, ends and needs a human clear, as a queued one does.
    assert!(q.observe(&p, &GcodeState::Running, 1_100));
    assert!(q.observe(&p, &GcodeState::Finish, 1_200));
    assert!(q.next_runnable(&p).is_none());
    clear(&mut q, &p)?;

    // A queue start's own armed card leaves its locked plate as it is.
    let job = q.next_runnable(&p).map(|j| j.id).ok_or("no job")?;
    q.begin(&p, job)?;
    q.arm_start(&p, "apr_q")?;
    let locked = q.plate(&p);
    q.take_for_start(&p, "apr_q")?;
    assert_eq!(q.plate(&p), locked);
    Ok(())
}
