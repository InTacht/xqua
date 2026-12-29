//! Real multi-process scheduler tests: attach instead of duplicate, an
//! inherited action lock across a supervisor SIGKILL, the exit-result window,
//! and the job budget across processes. Racy cases loop.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_xqua");

struct Fixture {
    dir: PathBuf,
    home: PathBuf,
    worktree: PathBuf,
    session: String,
}

fn unique(tag: &str) -> PathBuf {
    xqua_test_support::scratch(tag)
}

fn command(home: &Path, cwd: &Path) -> Command {
    let mut command = Command::new(BIN);
    command
        .current_dir(cwd)
        .env("XQUA_HOME", home)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0");
    command
}

fn xqua(fixture_home: &Path, cwd: &Path, args: &[&str]) -> std::process::Output {
    let output = command(fixture_home, cwd)
        .args(args)
        .output()
        .expect("run xqua");
    assert!(
        output.status.success(),
        "xqua {:?} failed: {}{}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn xqua_json(home: &Path, cwd: &Path, args: &[&str]) -> Value {
    let mut args = args.to_vec();
    args.push("--json");
    let output = xqua(home, cwd, &args);
    serde_json::from_slice(&output.stdout).expect("json output")
}

fn fixture(tag: &str, cpu: u32, mem_bytes: u64, mem_per_job: u64) -> Fixture {
    let dir = unique(tag);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch");
    let home = dir.join("home");
    fs::create_dir_all(&home).expect("home");
    fs::write(
        home.join("config.toml"),
        format!(
            "[jobs]\ncpu = {cpu}\nmem_bytes = {mem_bytes}\nmem_per_job = {mem_per_job}\n\n\
             [gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n\n[daemon]\nenabled = false\n"
        ),
    )
    .expect("config");

    let repo = dir.join("repo-a");
    fs::create_dir_all(&repo).expect("repo");
    git(&repo, &["init", "-b", "main", "-q"]);
    fs::write(repo.join("README.md"), "fixture\n").expect("readme");
    git(&repo, &["add", "-A"]);
    git(
        &repo,
        &[
            "-c",
            "user.name=E2E",
            "-c",
            "user.email=e2e@example.com",
            "commit",
            "-q",
            "-m",
            "init",
        ],
    );

    let added = xqua_json(&home, &dir, &["repo", "add", repo.to_str().unwrap()]);
    let repo_id = added["data"]["repo_id"]
        .as_str()
        .expect("repo id")
        .to_string();

    let ws = dir.join("ws");
    xqua(
        &home,
        &dir,
        &["workspace", "init", ws.to_str().unwrap(), "--name", "ws"],
    );
    fs::write(
        ws.join("xqua.toml"),
        format!(
            "[workspace]\nschema = 1\nname = \"ws\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [sessions]\nlanding = \"gated\"\n\n[gates]\nrequired = []\n"
        ),
    )
    .expect("toml");

    let created = xqua_json(
        &home,
        &ws,
        &[
            "session",
            "new",
            "--workspace",
            "ws",
            "--repo",
            "repo-a",
            "--slug",
            "s1",
        ],
    );
    let session = created["data"]["id"]
        .as_str()
        .expect("session id")
        .to_string();
    let worktree: PathBuf = created["data"]["repos"][0]["worktree"]
        .as_str()
        .expect("worktree")
        .into();
    xqua(&home, &worktree, &["session", "open", &session]);
    Fixture {
        dir,
        home,
        worktree,
        session,
    }
}

fn git(cwd: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .status()
        .expect("git");
    assert!(status.success(), "git {:?} failed", args);
}

fn run_command(
    fixture: &Fixture,
    flags: &[&str],
    argv: &[&str],
    extra_env: &[(&str, &str)],
) -> Command {
    let mut command = command(&fixture.home, &fixture.worktree);
    // These actions write marker files outside the worktree. That is the
    // scheduler probe, not a sandbox case.
    command
        .arg("run")
        .args(["--sandbox", "off", "--read-patch", "off"])
        .args(flags)
        .arg("--")
        .args(argv)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (name, value) in extra_env {
        command.env(name, value);
    }
    command
}

fn spawn_run(fixture: &Fixture, argv: &[&str], extra_env: &[(&str, &str)]) -> Child {
    run_command(fixture, &["--no-cache"], argv, extra_env)
        .spawn()
        .expect("spawn xqua run")
}

fn wait_timeout(child: &mut Child, limit: Duration) -> ExitStatus {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            return status;
        }
        if start.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            panic!("a child exceeded {limit:?}");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn kill9(pid: u32) {
    let _ = Command::new("kill").arg("-9").arg(pid.to_string()).status();
}

fn wait_for_lines(path: &Path, count: usize, limit: Duration) {
    let start = Instant::now();
    while start.elapsed() < limit {
        if fs::read_to_string(path)
            .map(|text| text.lines().count())
            .unwrap_or(0)
            >= count
        {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("{} did not reach {count} lines", path.display());
}

fn lines(path: &Path) -> Vec<u64> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.trim().parse::<u64>().ok())
        .collect()
}

/// Wait for a `--json` run and return whether it replayed.
#[cfg(feature = "test-hooks")]
fn replayed(mut child: Child, round: usize) -> bool {
    use std::io::Read;
    let status = wait_timeout(&mut child, Duration::from_secs(60));
    assert!(status.success(), "round {round}: a requester failed");
    let mut stdout = String::new();
    child
        .stdout
        .take()
        .expect("piped stdout")
        .read_to_string(&mut stdout)
        .expect("read stdout");
    let value: Value = serde_json::from_str(&stdout).expect("json output");
    value["data"]["replayed"].as_bool().expect("replayed flag")
}

/// test_scheduler_attach_once: requesters that find a `--no-cache` action
/// executing attach to it and replay its result, so the command runs once.
/// A barrier, not a sleep: the action blocks on a `go` file until the
/// test-only hook reports that all three late requesters found the lock busy
/// and read the running marker. They start only after the action wrote its
/// first line, so the marker already exists when they read it. Without the
/// barrier a late requester could reach a free lock after the first run ended
/// and, with `--no-cache`, correctly execute again. Looped 20 times.
#[cfg(feature = "test-hooks")]
#[test]
fn test_scheduler_attach_once() {
    let fixture = fixture("attach", 4, 8 * 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024);
    let counter = fixture.dir.join("counter.txt");
    let notify = fixture.dir.join("attach-notify");
    let go = fixture.dir.join("go");
    let command = format!(
        "echo run >> {counter}; while [ ! -e {go} ]; do sleep 0.01; done",
        counter = counter.to_string_lossy(),
        go = go.to_string_lossy()
    );
    let notify_text = notify.to_string_lossy().into_owned();
    let env = [
        ("XQUA_TEST_HOOKS", "1"),
        ("XQUA_TEST_ATTACH_NOTIFY_DIR", notify_text.as_str()),
    ];
    let spawn = || {
        run_command(
            &fixture,
            &["--no-cache", "--json"],
            &["sh", "-c", &command],
            &env,
        )
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn xqua run")
    };
    for round in 0..20 {
        fs::write(&counter, b"").expect("reset counter");
        let _ = fs::remove_file(&go);
        let _ = fs::remove_dir_all(&notify);
        fs::create_dir_all(&notify).expect("notify dir");

        let first = spawn();
        wait_for_lines(&counter, 1, Duration::from_secs(60));
        let late: Vec<Child> = (0..3).map(|_| spawn()).collect();
        let start = Instant::now();
        while fs::read_dir(&notify).map(|dir| dir.count()).unwrap_or(0) < 3 {
            assert!(
                start.elapsed() < Duration::from_secs(60),
                "round {round}: the late requesters never found the action busy"
            );
            thread::sleep(Duration::from_millis(10));
        }
        fs::write(&go, b"").expect("go");

        assert!(!replayed(first, round), "round {round}: the first replayed");
        let replays = late
            .into_iter()
            .map(|child| replayed(child, round))
            .filter(|replayed| *replayed)
            .count();
        let count = fs::read_to_string(&counter)
            .unwrap_or_default()
            .lines()
            .count();
        assert_eq!(count, 1, "round {round}: the command ran {count} times");
        assert_eq!(replays, 3, "round {round}: {replays} of 3 attached");
    }
}

/// test_scheduler_attach_once: without the test hooks there is no barrier, so
/// concurrent requesters of a fresh key (no `--no-cache`) are checked for the
/// scheduler's guarantee: executions never overlap and the stored result
/// replays, so the command runs once. Looped 20 times.
#[cfg(not(feature = "test-hooks"))]
#[test]
fn test_scheduler_attach_once() {
    let fixture = fixture("attach", 4, 8 * 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024);
    let log = fixture.dir.join("attach-log.txt");
    let command = format!(
        "echo start >> {log}; sleep 0.3; echo end >> {log}",
        log = log.to_string_lossy()
    );
    for round in 0..20 {
        fs::write(&log, b"").expect("reset log");
        // A per-round marker keeps the key fresh, so an earlier round's
        // result can never satisfy this one.
        let marker = format!("attach-{round}");
        let mut children: Vec<Child> = (0..4)
            .map(|_| {
                run_command(&fixture, &[], &["sh", "-c", &command, &marker], &[])
                    .spawn()
                    .expect("spawn xqua run")
            })
            .collect();
        for child in &mut children {
            let status = wait_timeout(child, Duration::from_secs(60));
            assert!(status.success(), "round {round}: a requester failed");
        }
        // Sequential executions alternate start and end; any overlap puts two
        // starts next to each other.
        let text = fs::read_to_string(&log).unwrap_or_default();
        let stamps: Vec<&str> = text.lines().collect();
        for (index, stamp) in stamps.iter().enumerate() {
            let expected = if index % 2 == 0 { "start" } else { "end" };
            assert_eq!(
                *stamp, expected,
                "round {round}: executions overlapped: {stamps:?}"
            );
        }
        assert_eq!(
            stamps,
            ["start", "end"],
            "round {round}: the command must run exactly once"
        );
    }
}

/// test_scheduler_requester_kill: killing the requester kills the whole action
/// tree, so the inherited lock is released and a second requester never runs
/// concurrently with a surviving first execution. Looped 20 times.
#[test]
fn test_scheduler_requester_kill() {
    let fixture = fixture("kill", 4, 8 * 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024);
    let log = fixture.dir.join("kill-log.txt");
    let inner = format!(
        "sh -c \"date +%s%N >> {log}; sleep 0.5; date +%s%N >> {log}\" & wait",
        log = log.to_string_lossy()
    );
    for round in 0..20 {
        fs::write(&log, b"").expect("reset log");
        // A per-round marker keeps the action key fresh, so no earlier result
        // can be replayed by the second requester.
        let marker = format!("marker-{round}");
        let mut first = spawn_run(&fixture, &["sh", "-c", &inner, &marker], &[]);
        // Wait until the child has actually started before killing the
        // requester, so a loaded host cannot kill it before it spawns.
        wait_for_lines(&log, 1, Duration::from_secs(10));
        kill9(first.id());
        let _ = first.wait();
        // The requester's death kills the group: the first execution writes no
        // end stamp. Give the supervisor a moment to finish the kill.
        thread::sleep(Duration::from_millis(150));

        let mut second = spawn_run(&fixture, &["sh", "-c", &inner, &marker], &[]);
        let status = wait_timeout(&mut second, Duration::from_secs(30));
        assert!(
            status.success(),
            "round {round}: the second requester failed"
        );

        let stamps = lines(&log);
        assert_eq!(
            stamps.len(),
            3,
            "round {round}: the killed execution must not finish, got {stamps:?}"
        );
        assert!(
            stamps[0] < stamps[1] && stamps[1] < stamps[2],
            "round {round}: executions overlapped: {stamps:?}"
        );
    }
}

#[cfg(target_os = "linux")]
fn process_state(pid: u32) -> Option<char> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The comm field may contain ')'; the state follows the last one.
    let rest = stat.rsplit_once(')')?.1.trim_start();
    rest.chars().next()
}

#[cfg(target_os = "linux")]
fn process_gone(pid: u32) -> bool {
    matches!(process_state(pid), None | Some('Z'))
}

#[cfg(target_os = "linux")]
fn wait_until_gone(pid: u32, limit: Duration) {
    let start = Instant::now();
    while start.elapsed() < limit {
        if process_gone(pid) {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("process {pid} survived the requester kill");
}

fn wait_for_file(path: &Path, limit: Duration) {
    let start = Instant::now();
    while start.elapsed() < limit {
        if fs::read(path)
            .map(|bytes| !bytes.is_empty())
            .unwrap_or(false)
        {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("{} never appeared", path.display());
}

/// A SIGKILL of the requester kills the grandchild process too, within the
/// bound, and the next identical run executes instead of timing out on the
/// orphan-held lock. Looped 20 times.
#[cfg(target_os = "linux")]
#[test]
fn test_requester_kill_kills_orphan_tree() {
    let fixture = fixture("orphan", 4, 8 * 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024);
    for round in 0..20 {
        let stop = fixture.dir.join(format!("stop-{round}"));
        let pid_file = fixture.dir.join(format!("grandchild-{round}.pid"));
        let _ = fs::remove_file(&stop);
        let script = format!(
            "if [ -f {stop} ]; then sleep 0.05; else sleep 300 & echo $! > {pid}; wait; fi",
            stop = stop.display(),
            pid = pid_file.display()
        );
        let _ = fs::remove_file(&pid_file);
        let mut first = spawn_run(&fixture, &["sh", "-c", &script], &[]);
        wait_for_file(&pid_file, Duration::from_secs(10));
        let grandchild: u32 = fs::read_to_string(&pid_file)
            .expect("pid file")
            .trim()
            .parse()
            .expect("grandchild pid");
        assert!(
            !process_gone(grandchild),
            "round {round}: the grandchild should be running"
        );

        kill9(first.id());
        let _ = first.wait();
        wait_until_gone(grandchild, Duration::from_secs(5));

        // The same action now completes: no orphan holds the action lock.
        fs::write(&stop, b"stop").expect("stop file");
        let retry = command(&fixture.home, &fixture.worktree)
            .args([
                "--lock-timeout",
                "5",
                "run",
                "--sandbox",
                "off",
                "--read-patch",
                "off",
                "--no-cache",
                "--",
                "sh",
                "-c",
                &script,
            ])
            .output()
            .expect("retry xqua run");
        assert!(
            retry.status.success(),
            "round {round}: the retry failed: {}{}",
            String::from_utf8_lossy(&retry.stdout),
            String::from_utf8_lossy(&retry.stderr)
        );
        let _ = fs::remove_file(&stop);
    }
}

/// test_scheduler_exit_result_window: a kill between child exit and result
/// publication publishes no result; the next requester re-executes once and
/// then a finished result replays. Requires the test-only result window hook.
#[cfg(feature = "test-hooks")]
#[test]
fn test_scheduler_exit_result_window() {
    let fixture = fixture("window", 4, 8 * 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024);
    let counter = fixture.dir.join("counter.txt");
    let action = format!("echo run >> {}", counter.to_string_lossy());
    fs::write(&counter, b"").expect("reset counter");

    let mut first = spawn_run(
        &fixture,
        &["sh", "-c", &action],
        &[
            ("XQUA_TEST_HOOKS", "1"),
            ("XQUA_TEST_RESULT_WINDOW_MS", "3000"),
        ],
    );
    wait_for_lines(&counter, 1, Duration::from_secs(10));
    kill9(first.id());
    let _ = first.wait();

    let mut second = spawn_run(&fixture, &["sh", "-c", &action], &[]);
    let status = wait_timeout(&mut second, Duration::from_secs(30));
    assert!(status.success(), "the second requester failed");
    assert_eq!(
        fs::read_to_string(&counter)
            .unwrap_or_default()
            .lines()
            .count(),
        2,
        "the second requester re-executed once"
    );

    // Without --no-cache the third request replays the stored result.
    let third = command(&fixture.home, &fixture.worktree)
        .args(["run", "--sandbox", "off", "--read-patch", "off", "--"])
        .args(["sh", "-c", &action])
        .output()
        .expect("third run");
    assert!(third.status.success(), "the third run failed");
    assert_eq!(
        fs::read_to_string(&counter)
            .unwrap_or_default()
            .lines()
            .count(),
        2,
        "a finished result replayed instead of re-executing"
    );
    let _ = fixture.session;
}

/// test_scheduler_budget_cross_process: with one slot, four distinct actions
/// never overlap. Looped 20 times.
#[test]
fn test_scheduler_budget_cross_process() {
    let fixture = fixture("budget", 1, 8 * 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024);
    let log = fixture.dir.join("budget-log.txt");
    let command = format!(
        "date +%s%N >> {log}; sleep 0.4; date +%s%N >> {log}",
        log = log.to_string_lossy()
    );
    for round in 0..20 {
        fs::write(&log, b"").expect("reset log");
        let mut children: Vec<Child> = (0..4)
            .map(|index| {
                let marker = format!("marker-{index}");
                spawn_run(&fixture, &["sh", "-c", &command, &marker], &[])
            })
            .collect();
        for child in &mut children {
            let status = wait_timeout(child, Duration::from_secs(60));
            assert!(status.success(), "round {round}: an action failed");
        }
        let stamps = lines(&log);
        assert_eq!(stamps.len(), 8, "round {round}: expected four executions");
        for pair in 0..4 {
            let start = stamps[pair * 2];
            let end = stamps[pair * 2 + 1];
            assert!(start < end, "round {round}: bad pair");
            if pair < 3 {
                assert!(
                    end <= stamps[pair * 2 + 2],
                    "round {round}: two actions overlapped with one slot: {stamps:?}"
                );
            }
        }
    }
}

fn declare_gate(fixture: &Fixture, name: &str, argv: &[&str]) {
    let path = fixture.dir.join("ws/xqua.toml");
    let mut text = fs::read_to_string(&path).expect("workspace toml");
    let rendered: Vec<String> = argv.iter().map(|arg| format!("{arg:?}")).collect();
    text.push_str(&format!(
        "\n[[gates.checks]]\nname = \"{name}\"\nargv = [{}]\n",
        rendered.join(", ")
    ));
    fs::write(&path, text).expect("write workspace toml");
}

fn try_run(fixture: &Fixture, args: &[&str]) -> std::process::Output {
    command(&fixture.home, &fixture.worktree)
        .args(args)
        .output()
        .expect("run xqua")
}

fn json_error_code(output: &std::process::Output) -> String {
    let value: Value = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
    value["error"]["code"].as_str().unwrap_or("").to_string()
}

fn count_lines(path: &Path) -> usize {
    fs::read_to_string(path).unwrap_or_default().lines().count()
}

/// M1: a signal death is `signaled` with exit `128 + signal`, and it never
/// replays as a cached success. Through the real binary.
#[test]
fn test_run_signal_death_is_not_success() {
    let fixture = fixture("signal", 4, 8 * 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024);
    let argv = [
        "run",
        "--sandbox",
        "off",
        "--json",
        "--",
        "sh",
        "-c",
        "kill -9 $$",
    ];
    let first = try_run(&fixture, &argv);
    assert_eq!(
        first.status.code(),
        Some(137),
        "signal death must exit 128+9: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let value: Value = serde_json::from_slice(&first.stdout).expect("json envelope");
    assert_eq!(value["ok"], false, "{value}");
    assert_eq!(value["data"]["state"].as_str(), Some("signaled"));
    assert_eq!(value["data"]["exit"], 137, "{value}");
    assert!(value.get("error").is_none(), "{value}");
    assert_eq!(value["data"]["replayed"].as_bool(), Some(false));

    let second = try_run(&fixture, &argv);
    assert_eq!(second.status.code(), Some(137));
    let value: Value = serde_json::from_slice(&second.stdout).expect("json envelope");
    assert_eq!(
        value["data"]["replayed"].as_bool(),
        Some(false),
        "a signaled result must never replay"
    );
}

/// M1: a gate run that dies by signal never seals gate evidence.
#[test]
fn test_gate_signal_death_seals_no_gate_evidence() {
    let fixture = fixture(
        "gate-signal",
        4,
        8 * 1024 * 1024 * 1024,
        2 * 1024 * 1024 * 1024,
    );
    declare_gate(&fixture, "killer", &["sh", "-c", "kill -9 $$"]);
    let out = try_run(
        &fixture,
        &[
            "run",
            "--gate",
            "killer",
            "--in",
            fixture.session.as_str(),
            "--json",
            "--",
            "sh",
            "-c",
            "kill -9 $$",
        ],
    );
    assert_eq!(out.status.code(), Some(137));
    let listed = xqua_json(
        &fixture.home,
        &fixture.worktree,
        &[
            "evidence",
            "ls",
            "--session",
            fixture.session.as_str(),
            "--kind",
            "gate",
        ],
    );
    assert!(
        listed["data"]["records"]
            .as_array()
            .expect("records")
            .is_empty(),
        "a signal-killed gate sealed gate evidence"
    );
}

/// m8: every non-declared override on a gate run is refused.
#[test]
fn test_gate_override_refusals() {
    let fixture = fixture(
        "gate-override",
        4,
        8 * 1024 * 1024 * 1024,
        2 * 1024 * 1024 * 1024,
    );
    declare_gate(&fixture, "check", &["true", "check"]);
    let overrides: [&[&str]; 3] = [&["--cwd", "."], &["--env", "A=B"], &["--out", "out.txt"]];
    for extra in overrides {
        let mut args = vec![
            "run",
            "--gate",
            "check",
            "--in",
            fixture.session.as_str(),
            "--json",
        ];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--", "true", "check"]);
        let out = try_run(&fixture, &args);
        assert_eq!(
            out.status.code(),
            Some(1),
            "override {extra:?} was accepted: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert_eq!(json_error_code(&out), "gate.override_forbidden");
    }
}

/// m1: a `--no-cache` requester that only waited behind a peer replaying an
/// older result must execute fresh, not replay that result.
#[test]
fn test_no_cache_executes_after_a_peer_replay() {
    let fixture = fixture("nocache", 4, 8 * 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024);
    let counter = fixture.dir.join("nocache-counter.txt");
    let command_text = format!("echo run >> {}", counter.to_string_lossy());
    let first = try_run(
        &fixture,
        &[
            "run",
            "--sandbox",
            "off",
            "--read-patch",
            "off",
            "--",
            "sh",
            "-c",
            &command_text,
        ],
    );
    assert!(first.status.success());
    assert_eq!(count_lines(&counter), 1);

    let actions = fixture.home.join("build/actions");
    let mut locks = Vec::new();
    for entry in fs::read_dir(&actions).expect("actions dir") {
        let path = entry.expect("entry").path().join("lock");
        if path.is_file() {
            locks.push(path);
        }
    }
    assert_eq!(locks.len(), 1, "expected one action lock");
    let held = xqua_os::lock(
        &locks[0],
        xqua_os::LockMode::Exclusive,
        None,
        xqua_os::Host::real().clock,
    )
    .expect("hold the action lock");

    let mut child = command(&fixture.home, &fixture.worktree)
        .args([
            "run",
            "--sandbox",
            "off",
            "--read-patch",
            "off",
            "--no-cache",
            "--",
            "sh",
            "-c",
            &command_text,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn no-cache run");
    thread::sleep(Duration::from_millis(400));
    drop(held);
    let status = wait_timeout(&mut child, Duration::from_secs(30));
    assert!(status.success(), "the no-cache requester failed");
    assert_eq!(
        count_lines(&counter),
        2,
        "--no-cache replayed an older result instead of executing"
    );
}

/// M2: a skip-worktree file that differs from HEAD is refused.
#[test]
fn test_gate_tree_mismatch_skip_worktree() {
    let fixture = fixture(
        "gate-skip",
        4,
        8 * 1024 * 1024 * 1024,
        2 * 1024 * 1024 * 1024,
    );
    declare_gate(&fixture, "check", &["true", "check"]);
    git(
        &fixture.worktree,
        &["update-index", "--skip-worktree", "README.md"],
    );
    fs::write(fixture.worktree.join("README.md"), "hidden change\n").expect("write");
    let out = try_run(
        &fixture,
        &[
            "run",
            "--gate",
            "check",
            "--in",
            fixture.session.as_str(),
            "--json",
            "--",
            "true",
            "check",
        ],
    );
    assert_eq!(json_error_code(&out), "gate.tree_mismatch");
}

/// M2: an assume-unchanged file that differs from HEAD is refused.
#[test]
fn test_gate_tree_mismatch_assume_unchanged() {
    let fixture = fixture(
        "gate-assume",
        4,
        8 * 1024 * 1024 * 1024,
        2 * 1024 * 1024 * 1024,
    );
    declare_gate(&fixture, "check", &["true", "check"]);
    git(
        &fixture.worktree,
        &["update-index", "--assume-unchanged", "README.md"],
    );
    fs::write(fixture.worktree.join("README.md"), "hidden change\n").expect("write");
    let out = try_run(
        &fixture,
        &[
            "run",
            "--gate",
            "check",
            "--in",
            fixture.session.as_str(),
            "--json",
            "--",
            "true",
            "check",
        ],
    );
    assert_eq!(json_error_code(&out), "gate.tree_mismatch");
}

/// M2: a status-clean worktree with eol-normalized bytes differs from HEAD and
/// is refused.
#[test]
fn test_gate_tree_mismatch_eol_normalized() {
    let fixture = fixture(
        "gate-eol",
        4,
        8 * 1024 * 1024 * 1024,
        2 * 1024 * 1024 * 1024,
    );
    fs::write(
        fixture.worktree.join(".gitattributes"),
        "*.txt text eol=crlf\n",
    )
    .expect("attrs");
    fs::write(fixture.worktree.join("notes.txt"), "line one\nline two\n").expect("notes");
    git(&fixture.worktree, &["add", ".gitattributes", "notes.txt"]);
    git(
        &fixture.worktree,
        &[
            "-c",
            "user.name=E2E",
            "-c",
            "user.email=e2e@example.com",
            "commit",
            "-q",
            "-m",
            "crlf",
        ],
    );
    fs::remove_file(fixture.worktree.join("notes.txt")).expect("remove");
    git(&fixture.worktree, &["checkout", "--", "notes.txt"]);
    let bytes = fs::read(fixture.worktree.join("notes.txt")).expect("read notes");
    assert!(
        bytes.windows(2).any(|window| window == b"\r\n"),
        "the worktree bytes are not CRLF as declared"
    );
    declare_gate(&fixture, "check", &["true", "check"]);
    let out = try_run(
        &fixture,
        &[
            "run",
            "--gate",
            "check",
            "--in",
            fixture.session.as_str(),
            "--json",
            "--",
            "true",
            "check",
        ],
    );
    assert_eq!(json_error_code(&out), "gate.tree_mismatch");
}

/// M2: a commit during the gate run moves HEAD after the check; the gate is
/// refused and no gate evidence is sealed.
#[test]
fn test_gate_head_changed_during_run() {
    let fixture = fixture(
        "gate-race",
        4,
        8 * 1024 * 1024 * 1024,
        2 * 1024 * 1024 * 1024,
    );
    // The gate makes the commit itself, so it always falls into the run.
    let script =
        "git -c user.name=E2E -c user.email=e2e@example.com commit --allow-empty -q -m race";
    declare_gate(&fixture, "racy", &["sh", "-c", script]);
    let toml = fixture.dir.join("ws/xqua.toml");
    let text = fs::read_to_string(&toml).expect("workspace toml");
    fs::write(&toml, format!("{text}sandbox = \"off\"\n")).expect("write workspace toml");
    let config = fixture.home.join("config.toml");
    let text = fs::read_to_string(&config).expect("home config");
    let root = fs::canonicalize(fixture.dir.join("ws")).expect("workspace root");
    fs::write(
        &config,
        format!(
            "{text}\n[[grants]]\nworkspace = {}\nsandbox_off = [\"gate:racy\"]\n",
            Value::from(root.to_str().expect("UTF-8 path"))
        ),
    )
    .expect("write home config");
    let output = try_run(
        &fixture,
        &[
            "run",
            "--gate",
            "racy",
            "--in",
            fixture.session.as_str(),
            "--json",
            "--",
            "sh",
            "-c",
            script,
        ],
    );
    assert_eq!(json_error_code(&output), "gate.head_changed");
    let listed = xqua_json(
        &fixture.home,
        &fixture.worktree,
        &[
            "evidence",
            "ls",
            "--session",
            fixture.session.as_str(),
            "--kind",
            "gate",
        ],
    );
    assert!(
        listed["data"]["records"]
            .as_array()
            .expect("records")
            .is_empty(),
        "a racing commit still sealed gate evidence"
    );
}

/// m10: the memory side of the budget binds across real processes.
#[test]
fn test_scheduler_memory_budget_cross_process() {
    let fixture = fixture(
        "memory-budget",
        4,
        2 * 1024 * 1024 * 1024,
        1024 * 1024 * 1024,
    );
    let log = fixture.dir.join("memory-log.txt");
    let command = format!(
        "date +%s%N >> {log}; sleep 0.3; date +%s%N >> {log}",
        log = log.to_string_lossy()
    );
    let mut children: Vec<Child> = (0..4)
        .map(|index| {
            let marker = format!("mem-{index}");
            spawn_run(&fixture, &["sh", "-c", &command, &marker], &[])
        })
        .collect();
    for child in &mut children {
        let status = wait_timeout(child, Duration::from_secs(60));
        assert!(status.success(), "a memory-bound action failed");
    }
    let stamps = lines(&log);
    assert_eq!(stamps.len(), 8, "expected four executions");
    let mut peak = 0i32;
    let mut running = 0i32;
    let mut events: Vec<(u64, i32)> = Vec::new();
    for pair in 0..4 {
        events.push((stamps[pair * 2], 1));
        events.push((stamps[pair * 2 + 1], -1));
    }
    events.sort_by_key(|(stamp, _)| *stamp);
    for (_, delta) in events {
        running += delta;
        peak = peak.max(running);
    }
    assert!(peak <= 2, "two memory slots ran {peak} actions: {stamps:?}");
}

fn git_output(cwd: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("git");
    assert!(output.status.success(), "git {args:?} failed");
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// m7: approval requires a review session scoped to the gate's workspace and a
/// reviewed commit matching the gate subject.
#[test]
fn test_approval_requires_a_matching_review_subject() {
    let fixture = fixture("approve", 4, 8 * 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024);
    declare_gate(&fixture, "check", &["true", "check"]);
    let run = try_run(
        &fixture,
        &[
            "run",
            "--gate",
            "check",
            "--in",
            fixture.session.as_str(),
            "--json",
            "--",
            "true",
            "check",
        ],
    );
    assert!(run.status.success());
    let listed = xqua_json(
        &fixture.home,
        &fixture.worktree,
        &[
            "evidence",
            "ls",
            "--session",
            fixture.session.as_str(),
            "--kind",
            "gate",
        ],
    );
    let gate_id = listed["data"]["records"][0]["id"]
        .as_str()
        .expect("gate id")
        .to_string();
    let head = git_output(&fixture.worktree, &["rev-parse", "HEAD"]);

    let create_review = |slug: &str, base: &str| -> String {
        let created = xqua_json(
            &fixture.home,
            &fixture.dir,
            &[
                "session",
                "new",
                "--kind",
                "review",
                "--workspace",
                "ws",
                "--repo",
                "repo-a",
                "--base",
                base,
                "--slug",
                slug,
            ],
        );
        created["data"]["id"]
            .as_str()
            .expect("review id")
            .to_string()
    };
    let approve = |reviewer: &str| -> std::process::Output {
        command(&fixture.home, &fixture.dir)
            .args([
                "evidence",
                "approve",
                gate_id.as_str(),
                "--session",
                reviewer,
                "--json",
            ])
            .output()
            .expect("approve")
    };

    let base = format!("commit:{head}");
    let reviewer = create_review("review-ok", &base);
    assert!(
        approve(&reviewer).status.success(),
        "a matching review was refused"
    );

    // A review session with no workspace subject cannot approve.
    let bare = xqua_json(
        &fixture.home,
        &fixture.dir,
        &[
            "session",
            "new",
            "--kind",
            "review",
            "--slug",
            "review-bare",
        ],
    );
    let bare_id = bare["data"]["id"].as_str().expect("id");
    assert_eq!(
        json_error_code(&approve(bare_id)),
        "evidence.workspace_mismatch"
    );

    // A review session at a different commit does not match the subject.
    fs::write(fixture.worktree.join("later.txt"), "later\n").expect("write");
    git(&fixture.worktree, &["add", "later.txt"]);
    git(
        &fixture.worktree,
        &[
            "-c",
            "user.name=E2E",
            "-c",
            "user.email=e2e@example.com",
            "commit",
            "-q",
            "-m",
            "later",
        ],
    );
    let later = git_output(&fixture.worktree, &["rev-parse", "HEAD"]);
    let wrong = create_review("review-wrong", &format!("commit:{later}"));
    assert_eq!(json_error_code(&approve(&wrong)), "evidence.review_subject");

    // A review session that is no longer review-capable cannot approve.
    let abandoned = create_review("review-abandoned", &base);
    assert!(
        xqua(
            &fixture.home,
            &fixture.dir,
            &["session", "abandon", abandoned.as_str()]
        )
        .status
        .success()
    );
    assert_eq!(
        json_error_code(&approve(&abandoned)),
        "evidence.review_state"
    );
}

/// m3: the default build compiles out every test-only hook, so the binary
/// does not even contain the variable names. A runtime check keeps a wide
/// margin: a 60 s window would have to finish within 30 s.
#[cfg(not(feature = "test-hooks"))]
#[test]
fn test_release_build_ignores_result_window_hook() {
    let binary = fs::read(BIN).expect("read the xqua binary");
    let names: [&[u8]; 9] = [
        b"XQUA_TEST_HOOKS",
        b"XQUA_TEST_RESULT_WINDOW_MS",
        b"XQUA_TEST_ATTACH_NOTIFY_DIR",
        b"XQUA_TEST_WORKER_PANIC",
        b"XQUA_TEST_LOCAL_UNITS",
        b"XQUA_TEST_NO_BARRIER",
        b"XQUA_TEST_BOOT_ID",
        b"XQUA_TEST_FAIL_UNIT",
        b"XQUA_TEST_INCR_KILL",
    ];
    // One pass over the shared prefix keeps the scan fast in a debug build.
    let prefix = b"XQUA_TEST_";
    let mut rest = binary.as_slice();
    while let Some(at) = rest.iter().position(|&byte| byte == b'X') {
        rest = &rest[at..];
        if rest.starts_with(prefix) {
            for name in names {
                assert!(
                    !rest.starts_with(name),
                    "the default xqua binary contains the test-only hook name {}",
                    String::from_utf8_lossy(name)
                );
            }
        }
        rest = &rest[1..];
    }

    let fixture = fixture("no-hook", 4, 8 * 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024);
    let start = Instant::now();
    let out = command(&fixture.home, &fixture.worktree)
        .args(["run", "--sandbox", "off", "--", "true"])
        .env("XQUA_TEST_HOOKS", "1")
        .env("XQUA_TEST_RESULT_WINDOW_MS", "60000")
        .output()
        .expect("run");
    assert!(out.status.success());
    assert!(
        start.elapsed() < Duration::from_secs(30),
        "the default build honored a test-only hook"
    );
}

/// The action lock descriptor (rank 28) is made inheritable in
/// the spawned child only. A unit started while another unit of the same
/// process still runs never inherits that unit's lock, through the direct
/// spawn and through the `xqua` supervisor alike.
#[test]
fn test_sibling_child_never_holds_action_lock() {
    use std::collections::BTreeMap;

    use xqua_build::{
        ActionSpec, Budget, RelPath, RunRequest, Scheduler, Sink, SlotWait, Stream, default_env,
        resolve_tool,
    };
    use xqua_home::{Home, MapEnv};
    use xqua_os::Host;

    struct NullSink;
    impl Sink for NullSink {
        fn data(&mut self, _stream: Stream, _bytes: &[u8]) {}
    }
    let dir = unique("h5-sibling-lock");
    let env = MapEnv::new().with_var("XQUA_HOME", dir.join("home").to_string_lossy().into_owned());
    let host = Host::real();
    let home = Home::resolve(&env, &host).expect("home");
    home.ensure(&host).expect("ensure");
    let budget = Budget {
        cpu: 2,
        mem_bytes: 4 << 30,
        mem_per_job: 1 << 30,
        output_bytes: 1 << 20,
    };
    let spec = |script: String| {
        let env = default_env(&BTreeMap::new());
        let path = env.get("PATH").cloned().unwrap_or_default();
        ActionSpec {
            tool: resolve_tool("sh", &path).expect("sh"),
            argv: vec!["sh".to_string(), "-c".to_string(), script],
            cwd: RelPath::parse(".").unwrap(),
            inputs: BTreeMap::new(),
            env,
            host: "test-host".to_string(),
            target: "test-target".to_string(),
            outputs: Vec::new(),
        }
    };
    let request = |spec: ActionSpec| RunRequest {
        spec,
        workdir: dir.clone(),
        session: "s".to_string(),
        checkout: "c".to_string(),
        no_cache: true,
        cancel: None,
        slot_wait: SlotWait::Deadline,
        base_env: BTreeMap::new(),
        scratch: None,
        inherit: Vec::new(),
        sandbox: None,
        read_patch: xqua_os::ReadPatchMode::Auto,
        read_patch_allowed_ro: Vec::new(),
        read_patch_root: None,
        crate_reads: None,
        staged_snapshots: None,
        looks: None,
        sink: Box::new(NullSink),
    };
    for supervised in [false, true] {
        let ctl = dir.join(format!("ctl-{supervised}"));
        fs::create_dir_all(&ctl).expect("ctl");
        let scheduler = if supervised {
            Scheduler::new(&home, &host, budget).with_supervisor(PathBuf::from(BIN))
        } else {
            Scheduler::new(&home, &host, budget)
        };
        let c = ctl.display();
        let a = spec(format!(
            "echo started > {c}/a-started; while [ ! -e {c}/go ]; do sleep 0.02; done"
        ));
        let b = if cfg!(target_os = "macos") {
            spec(format!(
                "lsof -a -p $$ -F n | sed -n 's/^n//p' > {c}/b-fds; touch {c}/go"
            ))
        } else {
            spec(format!(
                "for f in /proc/$$/fd/*; do readlink \"$f\"; done > {c}/b-fds; touch {c}/go"
            ))
        };
        let lock = |spec: &ActionSpec| {
            let key = scheduler.key(spec).expect("key").key;
            home.path("build/actions")
                .join(key)
                .join("lock")
                .display()
                .to_string()
        };
        let (a_lock, b_lock) = (lock(&a), lock(&b));
        thread::scope(|scope| {
            let running = scope.spawn(|| scheduler.execute(request(a)));
            wait_for_file(&ctl.join("a-started"), Duration::from_secs(60));
            let done = scheduler.execute(request(b)).expect("b");
            assert_eq!(done.record().outcome.exit_code(), 0);
            let first = running.join().expect("a thread").expect("a");
            assert_eq!(first.record().outcome.exit_code(), 0);
        });
        let fds = fs::read_to_string(ctl.join("b-fds")).expect("b fds");
        assert!(
            fds.lines().any(|line| line == b_lock),
            "supervised={supervised}: the unit lost its own lock: {fds}"
        );
        assert!(
            !fds.lines().any(|line| line == a_lock),
            "supervised={supervised}: a sibling holds another unit's action lock: {fds}"
        );
    }
}
