// SPDX-License-Identifier: Apache-2.0

//! `Build123dRunner` against a fake `/bin/sh` interpreter that sources the "script", so the
//! argv, cwd, env, timeout and output bounds are checked without Python or build123d.

use std::fs::{self, DirBuilder, Permissions};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use owo_print_slicer::{Build123dRunner, MAX_STDIO_CAPTURE_BYTES, SlicerError};

/// Test outcome; `?` replaces `unwrap` in tests.
type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Per-process counter that keeps parallel tests' workspace names apart.
static SEQ: AtomicU64 = AtomicU64::new(0);

/// Fake interpreter: records argv, cwd and env into the out dir (`$3`), then runs the
/// script (`$2`) as shell. Absolute tool paths, since the runner passes no `PATH`.
const FAKE_PYTHON: &str = "#!/bin/sh
printf '%s\\n' \"$@\" > \"$3/argv.txt\"
pwd -P > \"$3/cwd.txt\"
/usr/bin/env > \"$3/env.txt\"
. \"$2\"
";

/// `0700` temp workspace with a fake interpreter and an out dir, removed on drop.
struct Workspace {
    /// Canonical root, so assertions compare against the paths the runner passes.
    root: PathBuf,
}

impl Workspace {
    /// Creates `<temp>/owo-build-script-<label>-<pid>-<seq>` with `python3` and `out/`.
    ///
    /// Fails if the dir already exists or any write fails.
    fn new(label: &str) -> Result<Self, std::io::Error> {
        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "owo-build-script-{label}-{}-{seq}",
            std::process::id()
        ));
        DirBuilder::new().mode(0o700).create(&dir)?;
        let root = fs::canonicalize(&dir)?;
        let ws = Self { root };
        DirBuilder::new().mode(0o700).create(ws.out())?;
        fs::write(ws.python(), FAKE_PYTHON)?;
        fs::set_permissions(ws.python(), Permissions::from_mode(0o700))?;
        Ok(ws)
    }

    /// The fake interpreter (`0700`, a regular file).
    fn python(&self) -> PathBuf {
        self.root.join("python3")
    }

    /// The `0700` out dir handed to the runner.
    fn out(&self) -> PathBuf {
        self.root.join("out")
    }

    /// Writes a shell-bodied "script" named `name` in the root (default `0644`).
    fn script(&self, name: &str, body: &str) -> Result<PathBuf, std::io::Error> {
        let path = self.root.join(name);
        fs::write(&path, body)?;
        Ok(path)
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn runs_the_script_argv_only_in_the_out_dir_with_a_scrubbed_env() -> TestResult {
    let ws = Workspace::new("ok")?;
    let script = ws.script("pad.py", "echo 'ISO-10303-21;' > \"$3/pad.step\"\n")?;

    Build123dRunner::new(&ws.python())?.run(&script, &ws.out())?;

    let out = ws.out();
    assert_eq!(fs::read_to_string(out.join("pad.step"))?, "ISO-10303-21;\n");
    assert_eq!(
        fs::read_to_string(out.join("argv.txt"))?,
        format!("-B\n{}\n{}\n", script.display(), out.display())
    );
    assert_eq!(
        fs::read_to_string(out.join("cwd.txt"))?.trim_end(),
        out.display().to_string()
    );
    let env = fs::read_to_string(out.join("env.txt"))?;
    assert!(
        env.lines()
            .any(|l| l == format!("TMPDIR={}", out.display())),
        "{env}"
    );
    // /bin/sh itself adds PWD, SHLVL and _; anything else must come from the allowlist.
    let allowed = ["HOME", "LANG", "LC_ALL", "TMPDIR", "PWD", "SHLVL", "_"];
    for line in env.lines() {
        let key = line.split('=').next().unwrap_or_default();
        assert!(allowed.contains(&key), "leaked env var {key}: {env}");
    }
    Ok(())
}

#[test]
fn a_symlinked_interpreter_is_refused() -> TestResult {
    let ws = Workspace::new("link")?;
    let link = ws.root.join("venv-python3");
    symlink(ws.python(), &link)?;

    let err = Build123dRunner::new(&link)
        .err()
        .ok_or("symlinked interpreter accepted")?;
    assert!(matches!(err, SlicerError::InvalidPath { .. }), "{err}");
    assert!(err.to_string().contains("symlink"), "{err}");
    Ok(())
}

#[test]
fn unsafe_scripts_and_out_dirs_are_refused_before_running() -> TestResult {
    let ws = Workspace::new("unsafe")?;
    let runner = Build123dRunner::new(&ws.python())?;
    let good = ws.script("good.py", "echo ran > \"$3/ran\"\n")?;
    let link = ws.root.join("link.py");
    symlink(&good, &link)?;
    let not_py = ws.script("build.sh", "echo ran > \"$3/ran\"\n")?;
    let dotdot = ws.out().join("..").join("good.py");
    let missing = ws.root.join("missing.py");
    let shared = ws.script("shared.py", "echo ran > \"$3/ran\"\n")?;
    fs::set_permissions(&shared, Permissions::from_mode(0o666))?;
    let out_link = ws.root.join("out-link");
    symlink(ws.out(), &out_link)?;

    for script in [&link, &not_py, &dotdot, &missing, &shared] {
        let err = runner
            .run(script, &ws.out())
            .err()
            .ok_or(format!("{} accepted", script.display()))?;
        assert!(
            matches!(
                err,
                SlicerError::InvalidPath { .. } | SlicerError::InvalidArgument { .. }
            ),
            "{err}"
        );
    }
    let err = runner
        .run(&good, &out_link)
        .err()
        .ok_or("symlinked out dir accepted")?;
    assert!(matches!(err, SlicerError::InvalidPath { .. }), "{err}");
    fs::set_permissions(ws.out(), Permissions::from_mode(0o777))?;
    let err = runner
        .run(&good, &ws.out())
        .err()
        .ok_or("world-writable out dir accepted")?;
    assert!(matches!(err, SlicerError::InvalidPath { .. }), "{err}");
    assert!(!ws.out().join("ran").exists(), "a refused script ran");
    Ok(())
}

#[test]
fn a_failing_script_reports_a_bounded_stderr_tail() -> TestResult {
    let ws = Workspace::new("fail")?;
    let script = ws.script(
        "fail.py",
        "/usr/bin/head -c 200000 /dev/zero >&2\necho FINAL_MARKER >&2\nexit 3\n",
    )?;

    let err = Build123dRunner::new(&ws.python())?
        .run(&script, &ws.out())
        .err()
        .ok_or("failing script succeeded")?;
    match err {
        SlicerError::ProcessFailed {
            exit_code,
            stderr_tail,
            ..
        } => {
            assert_eq!(exit_code, Some(3));
            assert_eq!(stderr_tail.len(), MAX_STDIO_CAPTURE_BYTES);
            assert!(stderr_tail.ends_with("FINAL_MARKER\n"));
        }
        other => return Err(format!("expected ProcessFailed, got {other}").into()),
    }
    Ok(())
}

#[test]
fn a_hung_script_is_killed_at_the_timeout() -> TestResult {
    let ws = Workspace::new("hang")?;
    let script = ws.script("hang.py", "exec /bin/sleep 30\n")?;

    let started = Instant::now();
    let err = Build123dRunner::new(&ws.python())?
        .with_timeout(Duration::from_secs(1))
        .run(&script, &ws.out())
        .err()
        .ok_or("hung script succeeded")?;
    assert!(matches!(err, SlicerError::Timeout { .. }), "{err}");
    assert!(started.elapsed() < Duration::from_secs(10));
    Ok(())
}

#[test]
fn a_grandchild_holding_the_pipes_cannot_outlast_the_timeout() -> TestResult {
    let ws = Workspace::new("orphan")?;
    let script = ws.script("orphan.py", "/bin/sleep 20 &\nexit 0\n")?;
    let runner = Build123dRunner::new(&ws.python())?;
    // Warm up: macOS can stall the first exec of a fresh file past the 2 s cap below.
    runner.run(&ws.script("warm.py", "exit 0\n")?, &ws.out())?;

    let started = Instant::now();
    let err = runner
        .with_timeout(Duration::from_secs(2))
        .run(&script, &ws.out())
        .err()
        .ok_or("returned before its background process closed the pipes")?;
    assert!(matches!(err, SlicerError::Timeout { .. }), "{err}");
    assert!(started.elapsed() < Duration::from_secs(15));
    Ok(())
}

/// Records its pgid (`$$`, the interpreter) and a background grandchild's pid, then hangs
/// in a foreground grandchild.
const SPAWNS_GRANDCHILDREN: &str = "echo $$ > \"$3/pgid\"
/bin/sleep 30 &
echo $! > \"$3/grandchild\"
/bin/sleep 30
";

fn read_pid(path: &Path) -> Result<libc::pid_t, Box<dyn std::error::Error>> {
    Ok(fs::read_to_string(path)?.trim().parse()?)
}

/// True once `kill(target, 0)` reports ESRCH, polled for a few seconds so killed orphans
/// have time to be reaped.
fn gone(target: libc::pid_t) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        // SAFETY: signal 0 only checks that `target` exists; nothing is delivered.
        if unsafe { libc::kill(target, 0) } != 0
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Asserts the grandchild and its whole group are gone, killing any survivor first so a
/// failing run leaves no stray `sleep` behind.
fn assert_group_reaped(out: &Path) -> TestResult {
    let pgid = read_pid(&out.join("pgid"))?;
    let grandchild = read_pid(&out.join("grandchild"))?;
    let (grandchild_gone, group_gone) = (gone(grandchild), gone(-pgid));
    if !(grandchild_gone && group_gone) {
        // SAFETY: SIGKILL to processes this test's script started; ESRCH is fine.
        unsafe {
            libc::kill(grandchild, libc::SIGKILL);
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
    assert!(
        grandchild_gone,
        "grandchild {grandchild} outlived the runner"
    );
    assert!(group_gone, "process group {pgid} outlived the runner");
    Ok(())
}

#[test]
fn a_timeout_kills_the_whole_process_group() -> TestResult {
    let ws = Workspace::new("pgroup")?;
    let script = ws.script("spawn.py", SPAWNS_GRANDCHILDREN)?;
    let runner = Build123dRunner::new(&ws.python())?;
    runner.run(&ws.script("warm.py", "exit 0\n")?, &ws.out())?;

    let err = runner
        .with_timeout(Duration::from_secs(2))
        .run(&script, &ws.out())
        .err()
        .ok_or("hung script succeeded")?;
    assert!(matches!(err, SlicerError::Timeout { .. }), "{err}");
    assert_group_reaped(&ws.out())
}

/// Set only in the copy of this test binary that a SIGINT test re-executes and signals.
const SIGINT_CHILD_VAR: &str = "OWO_BUILD_SCRIPT_SIGINT_OUT";

/// Re-runs test `name` in a child copy of this binary, where it runs `script` through the
/// runner with a 60 s timeout; once the grandchild is up, SIGINTs that copy and asserts it
/// dies of SIGINT within `within` and leaves no process of the script's group behind.
fn sigint_case(name: &str, script: &str, within: Duration) -> TestResult {
    if let Some(out) = std::env::var_os(SIGINT_CHILD_VAR) {
        // SAFETY: plain integers; undoes a SIG_IGN inherited from whoever runs cargo test.
        unsafe { libc::signal(libc::SIGINT, libc::SIG_DFL) };
        let out = PathBuf::from(out);
        let result = Build123dRunner::new(&out.with_file_name("python3"))?
            .with_timeout(Duration::from_secs(60))
            .run(&out.with_file_name("spawn.py"), &out);
        return Err(format!("runner outlived SIGINT: {result:?}").into());
    }

    let ws = Workspace::new("sigint")?;
    ws.script("spawn.py", script)?;
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.args(["--exact", name, "--nocapture"])
        .stdout(std::process::Stdio::null());
    cmd.env(SIGINT_CHILD_VAR, ws.out());
    let mut child = cmd.spawn()?;
    let child_pid = libc::pid_t::try_from(child.id())?;

    let deadline = Instant::now() + Duration::from_secs(20);
    while !ws.out().join("grandchild").exists() {
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Err("script never started its grandchild".into());
        }
        thread::sleep(Duration::from_millis(50));
    }
    let signalled = Instant::now();
    // SAFETY: SIGINT to the test-binary copy spawned above, which is not yet reaped.
    assert_eq!(unsafe { libc::kill(child_pid, libc::SIGINT) }, 0);

    let status = child.wait()?;
    let elapsed = signalled.elapsed();
    assert_group_reaped(&ws.out())?;
    assert_eq!(status.signal(), Some(libc::SIGINT), "{status}");
    assert!(elapsed < within, "took {elapsed:?} to end after SIGINT");
    Ok(())
}

#[test]
fn sigint_reaches_the_script_group_and_then_ends_the_runner() -> TestResult {
    sigint_case(
        "sigint_reaches_the_script_group_and_then_ends_the_runner",
        SPAWNS_GRANDCHILDREN,
        Duration::from_secs(15),
    )
}

#[test]
fn a_script_ignoring_sigint_is_killed_after_the_grace() -> TestResult {
    sigint_case(
        "a_script_ignoring_sigint_is_killed_after_the_grace",
        &format!("trap '' INT\n{SPAWNS_GRANDCHILDREN}"),
        Duration::from_secs(15),
    )
}
