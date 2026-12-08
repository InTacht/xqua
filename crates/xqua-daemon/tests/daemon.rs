//! Daemon protocol and lifecycle tests. Every daemon started here is stopped
//! or killed before the test returns.

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::net::UnixStream,
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use xqua_build::{ActionSpec, ProcessOutcome, RelPath, default_env, resolve_tool};
use xqua_home::{Home, MapEnv};
use xqua_os::Host;

struct Daemon {
    child: Child,
    home: Home,
}

impl Daemon {
    fn start(home: &Home) -> Self {
        Self::start_with_env(home, &[])
    }

    fn start_with_env(home: &Home, extra: &[(&str, &str)]) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_xquad"));
        command
            .env("XQUA_HOME", home.root())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for (name, value) in extra {
            command.env(name, value);
        }
        let child = command.spawn().expect("spawn xquad");
        let daemon = Self {
            child,
            home: home.clone(),
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Ok(status) = xqua_daemon::status(home)
                && status.running
            {
                return daemon;
            }
            if Instant::now() >= deadline {
                panic!("xquad did not become ready");
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = xqua_daemon::stop(&self.home);
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn fixture(tag: &str) -> (PathBuf, Home) {
    let dir = xqua_test_support::scratch(tag);
    let home_dir = dir.join("home");
    fs::create_dir_all(&home_dir).expect("home dir");
    let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
    let host = Host::real();
    let home = Home::resolve(&env, &host).expect("resolve home");
    home.ensure(&host).expect("ensure home");
    (dir, home)
}

fn action(argv: &[&str]) -> ActionSpec {
    let env = default_env(&BTreeMap::new());
    let path = env.get("PATH").cloned().unwrap_or_default();
    let tool = resolve_tool(argv[0], &path).expect("tool resolves");
    ActionSpec {
        tool,
        argv: argv.iter().map(|arg| arg.to_string()).collect(),
        cwd: RelPath::parse(".").unwrap(),
        inputs: BTreeMap::new(),
        env,
        host: "test-host".to_string(),
        target: "test-target".to_string(),
        outputs: Vec::new(),
    }
}

#[test]
fn test_daemon_single_instance() {
    let (_dir, home) = fixture("single");
    let first = Daemon::start(&home);
    let first_id = xqua_daemon::status(&home).expect("status").daemon_id;

    // A second process must lose the lock race and exit without a second
    // socket.
    let mut second = Command::new(env!("CARGO_BIN_EXE_xquad"))
        .env("XQUA_HOME", home.root())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn second");
    let deadline = Instant::now() + Duration::from_secs(2);
    let exit = loop {
        if let Ok(Some(exit)) = second.try_wait() {
            break exit;
        }
        assert!(
            Instant::now() < deadline,
            "the second instance did not exit"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert!(exit.success(), "losing the instance race is not an error");
    let status = xqua_daemon::status(&home).expect("status");
    assert!(status.running, "the first daemon is still running");
    assert_eq!(
        status.daemon_id, first_id,
        "the first daemon kept ownership"
    );
    drop(first);
}

#[test]
fn test_daemon_stale_socket_replaced() {
    let (_dir, home) = fixture("stale");
    let socket = xqua_daemon::socket_path(&home).expect("socket path");
    fs::write(&socket, b"stale").expect("stale socket file");
    let daemon = Daemon::start(&home);
    assert!(xqua_daemon::status(&home).expect("status").running);
    drop(daemon);
}

#[test]
fn test_daemon_restart_new_id() {
    let (_dir, home) = fixture("restart");
    let first = Daemon::start(&home);
    let first_id = xqua_daemon::status(&home).expect("status").daemon_id;
    drop(first);
    assert!(!xqua_daemon::is_running(&home), "the lock was released");
    let second = Daemon::start(&home);
    let second_id = xqua_daemon::status(&home).expect("status").daemon_id;
    assert_ne!(first_id, second_id, "daemon_id changes every start");
    drop(second);
}

#[test]
fn test_daemon_frame_cap() {
    let (_dir, home) = fixture("frame-cap");
    let _daemon = Daemon::start(&home);
    let mut stream =
        UnixStream::connect(xqua_daemon::socket_path(&home).expect("socket")).expect("connect");
    xqua_daemon::write_frame(
        &mut stream,
        &serde_json::json!({"type":"hello","v":1,"client_version":"test","proto":1}),
    )
    .expect("hello");
    let welcome = xqua_daemon::read_frame(&mut stream).expect("welcome");
    assert_eq!(
        welcome.get("type").and_then(|v| v.as_str()),
        Some("welcome")
    );

    let oversized = (xqua_daemon::MAX_FRAME + 1) as u32;
    stream
        .write_all(&oversized.to_be_bytes())
        .expect("length prefix");
    let reply = xqua_daemon::read_frame(&mut stream).expect("error frame");
    assert_eq!(reply.get("type").and_then(|v| v.as_str()), Some("error"));
    assert_eq!(
        reply.get("code").and_then(|v| v.as_str()),
        Some("daemon.frame_too_large")
    );
}

#[test]
fn test_daemon_incompatible_protocol() {
    let (_dir, home) = fixture("incompatible");
    let _daemon = Daemon::start(&home);
    let mut stream =
        UnixStream::connect(xqua_daemon::socket_path(&home).expect("socket")).expect("connect");
    xqua_daemon::write_frame(
        &mut stream,
        &serde_json::json!({"type":"hello","v":1,"client_version":"test","proto":99}),
    )
    .expect("hello");
    let reply = xqua_daemon::read_frame(&mut stream).expect("error frame");
    assert_eq!(reply.get("type").and_then(|v| v.as_str()), Some("error"));
    assert_eq!(
        reply.get("code").and_then(|v| v.as_str()),
        Some("daemon.incompatible_protocol")
    );
}

/// test_scheduler_fairness: five sessions share a two-slot daemon; all finish
/// and the running count never exceeds the budget. Round-robin selection keeps
/// a session from occupying both slots while a peer waits.
#[test]
fn test_scheduler_fairness() {
    let (dir, home) = fixture("fairness");
    fs::write(
        home.path("config.toml"),
        "[jobs]\ncpu = 2\nmem_bytes = 2147483648\nmem_per_job = 1073741824\n\n\
         [gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    )
    .expect("config");
    let daemon = Daemon::start(&home);
    let log = dir.join("fairness.txt");
    let handles: Vec<_> = (0..5)
        .map(|session| {
            let home = home.clone();
            let workdir = dir.clone();
            let log = log.clone();
            let command = format!(
                "echo start $(date +%s%N) s{session} >> {log}; sleep 0.2; \
                 echo end $(date +%s%N) s{session} >> {log}",
                log = log.to_string_lossy()
            );
            let marker = format!("marker-{session}");
            let spec = action(&["sh", "-c", &command, &marker]);
            thread::spawn(move || {
                xqua_daemon::submit(
                    &home,
                    &spec,
                    &workdir,
                    &format!("s{session}"),
                    "c",
                    false,
                    &mut |_, _| {},
                    None,
                )
            })
        })
        .collect();
    for handle in handles {
        let result = handle.join().expect("submit thread");
        assert!(result.is_ok(), "a session's action failed: {result:?}");
    }

    // Sweep start and end timestamps: the running count never exceeds two.
    let text = fs::read_to_string(&log).expect("fairness log");
    let mut events: Vec<(u64, i32)> = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let kind = parts.next().unwrap_or("");
        let ts: u64 = parts.next().and_then(|ts| ts.parse().ok()).unwrap_or(0);
        match kind {
            "start" => events.push((ts, 1)),
            "end" => events.push((ts, -1)),
            _ => {}
        }
    }
    events.sort_by_key(|(ts, _)| *ts);
    let mut running = 0i32;
    let mut peak = 0i32;
    assert_eq!(
        events.len(),
        10,
        "five actions each logged a start and an end"
    );
    for (_, delta) in &events {
        running += *delta;
        peak = peak.max(running);
    }
    assert!(
        peak <= 2,
        "the daemon exceeded its two-slot budget: peak {peak}"
    );
    drop(daemon);
}

#[test]
fn test_daemon_death_mid_action() {
    let (dir, home) = fixture("death");
    let mut daemon = Daemon::start(&home);
    let pid = xqua_daemon::status(&home).expect("status").pid;
    let spec = action(&["sh", "-c", "sleep 0.6"]);
    let home_for_thread = home.clone();
    let workdir = dir.clone();
    let handle = thread::spawn(move || {
        xqua_daemon::submit(
            &home_for_thread,
            &spec,
            &workdir,
            "s",
            "c",
            false,
            &mut |_, _| {},
            None,
        )
    });
    thread::sleep(Duration::from_millis(250));
    let _ = Command::new("kill").arg("-9").arg(pid.to_string()).status();
    let _ = daemon.child.wait();
    // The connection fails; the caller retries locally in the CLI. Here we
    // only assert that the daemon is gone and a fresh one can take the lock.
    let _ = handle.join();
    let deadline = Instant::now() + Duration::from_secs(3);
    while xqua_daemon::is_running(&home) {
        assert!(
            Instant::now() < deadline,
            "the dead daemon still holds the lock"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let replacement = Daemon::start(&home);
    assert!(xqua_daemon::status(&home).expect("status").running);
    drop(replacement);
}

fn kill9(pid: u32) {
    let _ = Command::new("kill").arg("-9").arg(pid.to_string()).status();
}

#[cfg(target_os = "linux")]
fn process_gone(pid: u32) -> bool {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(_) => true,
        // A zombie is reaped shortly; treat it as gone for the bound.
        Ok(stat) => stat
            .rsplit_once(')')
            .map(|(_, rest)| rest.trim_start().starts_with('Z'))
            .unwrap_or(false),
    }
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
    panic!("process {pid} survived the daemon kill");
}

/// Killing the daemon takes the action's whole process tree with it; the next
/// identical submission executes instead of timing out on an orphan-held
/// action lock. Looped 20 times.
#[cfg(target_os = "linux")]
#[test]
fn test_daemon_kill_kills_orphan_tree() {
    let (dir, home) = fixture("daemon-orphan");
    for round in 0..20 {
        let daemon = Daemon::start(&home);
        let pid = xqua_daemon::status(&home).expect("status").pid;
        let stop = dir.join(format!("daemon-stop-{round}"));
        let pid_file = dir.join(format!("daemon-grandchild-{round}.pid"));
        let _ = fs::remove_file(&stop);
        let _ = fs::remove_file(&pid_file);
        let script = format!(
            "if [ -f {stop} ]; then sleep 0.05; else sleep 300 & echo $! > {pid}; wait; fi",
            stop = stop.display(),
            pid = pid_file.display()
        );
        let spec = action(&["sh", "-c", &script]);
        let home_for = home.clone();
        let dir_for = dir.clone();
        let handle = thread::spawn(move || {
            xqua_daemon::submit(
                &home_for,
                &spec,
                &dir_for,
                "s",
                "c",
                true,
                &mut |_, _| {},
                None,
            )
        });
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

        kill9(pid);
        let _ = handle.join();
        let deadline = Instant::now() + Duration::from_secs(5);
        while xqua_daemon::is_running(&home) {
            assert!(
                Instant::now() < deadline,
                "round {round}: the dead daemon still holds the lock"
            );
            thread::sleep(Duration::from_millis(10));
        }
        wait_until_gone(grandchild, Duration::from_secs(5));
        drop(daemon);

        // The same action now completes under a replacement daemon.
        fs::write(&stop, b"stop").expect("stop file");
        let replacement = Daemon::start(&home);
        let spec = action(&["sh", "-c", &script]);
        let record = xqua_daemon::submit(&home, &spec, &dir, "s", "c", true, &mut |_, _| {}, None)
            .expect("the retry must execute, not time out on the lock");
        assert_eq!(record.outcome, ProcessOutcome::Exited { exit: 0 });
        drop(replacement);
        let _ = fs::remove_file(&stop);
        let deadline = Instant::now() + Duration::from_secs(5);
        while xqua_daemon::is_running(&home) {
            assert!(
                Instant::now() < deadline,
                "round {round}: the replacement daemon did not stop"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
}

fn connect(home: &Home) -> UnixStream {
    let mut stream =
        UnixStream::connect(xqua_daemon::socket_path(home).expect("socket")).expect("connect");
    xqua_daemon::write_frame(
        &mut stream,
        &serde_json::json!({"type":"hello","v":1,"client_version":"test","proto":1}),
    )
    .expect("hello");
    let welcome = xqua_daemon::read_frame(&mut stream).expect("welcome");
    assert_eq!(welcome["type"].as_str(), Some("welcome"));
    stream
}

fn wait_for_file(path: &std::path::Path, limit: Duration) {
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

/// m6: raw bytes survive the daemon frame encoding, including invalid UTF-8.
#[test]
fn test_daemon_preserves_invalid_utf8() {
    let (dir, home) = fixture("raw-bytes");
    let _daemon = Daemon::start(&home);
    let spec = action(&["sh", "-c", "printf '\\377\\376\\000\\001'"]);
    let mut got = Vec::new();
    let record = xqua_daemon::submit(
        &home,
        &spec,
        &dir,
        "s",
        "c",
        false,
        &mut |_, bytes| {
            got.extend_from_slice(bytes);
        },
        None,
    )
    .expect("submit");
    assert!(record.outcome.is_replayable());
    assert_eq!(got, vec![0xff, 0xfe, 0x00, 0x01]);
}

/// m6: a multi-byte character split across two 8 KiB reads is reassembled.
#[test]
fn test_daemon_preserves_split_multibyte() {
    let (dir, home) = fixture("split-utf8");
    let _daemon = Daemon::start(&home);
    let script = "head -c 8191 /dev/zero | tr '\\000' a; printf '\\303\\251'";
    let spec = action(&["sh", "-c", script]);
    let mut got = Vec::new();
    xqua_daemon::submit(
        &home,
        &spec,
        &dir,
        "s",
        "c",
        false,
        &mut |_, bytes| {
            got.extend_from_slice(bytes);
        },
        None,
    )
    .expect("submit");
    let mut expected = vec![b'a'; 8191];
    expected.extend_from_slice("\u{e9}".as_bytes());
    assert_eq!(got, expected);
}

/// m6: an attached waiter receives live output, not only the final result.
#[test]
fn test_daemon_fans_out_live_output() {
    let (dir, home) = fixture("fanout");
    let _daemon = Daemon::start(&home);
    let spec = action(&["sh", "-c", "sleep 0.5; printf live"]);
    let first = {
        let home = home.clone();
        let dir = dir.clone();
        let spec = spec.clone();
        thread::spawn(move || {
            let mut got = Vec::new();
            let result = xqua_daemon::submit(
                &home,
                &spec,
                &dir,
                "s",
                "c",
                false,
                &mut |_, bytes| {
                    got.extend_from_slice(bytes);
                },
                None,
            );
            (result.is_ok(), got)
        })
    };
    thread::sleep(Duration::from_millis(150));
    let second = {
        let home = home.clone();
        let dir = dir.clone();
        let spec = spec.clone();
        thread::spawn(move || {
            let mut got = Vec::new();
            let result = xqua_daemon::submit(
                &home,
                &spec,
                &dir,
                "s",
                "c",
                false,
                &mut |_, bytes| {
                    got.extend_from_slice(bytes);
                },
                None,
            );
            (result.is_ok(), got)
        })
    };
    let (first_ok, first_bytes) = first.join().expect("first");
    let (second_ok, second_bytes) = second.join().expect("second");
    assert!(first_ok && second_ok, "a submit failed");
    assert!(
        first_bytes.windows(4).any(|window| window == b"live"),
        "the submitter saw no live output"
    );
    assert!(
        second_bytes.windows(4).any(|window| window == b"live"),
        "the attached waiter saw no live output"
    );
}

/// m10/M3: cancelling from another connection kills the whole process tree.
#[test]
fn test_daemon_cancel_kills_grandchildren() {
    let (dir, home) = fixture("cancel-tree");
    let _daemon = Daemon::start(&home);
    let ticks = dir.join("ticks.txt");
    let inner = format!(
        "sh -c 'while true; do echo tick >> {ticks}; sleep 0.05; done' & wait",
        ticks = ticks.to_string_lossy()
    );
    let spec = action(&["sh", "-c", &inner]);
    let wire = xqua_daemon::WireActionSpec::from(&spec);
    let mut stream = connect(&home);
    xqua_daemon::write_frame(
        &mut stream,
        &serde_json::json!({
            "type": "submit_action",
            "spec": wire,
            "workdir": dir.to_string_lossy(),
            "session": "s",
            "checkout": "c",
            "no_cache": false
        }),
    )
    .expect("submit");
    let key = loop {
        let reply = xqua_daemon::read_frame(&mut stream).expect("reply");
        match reply["type"].as_str() {
            Some("queued") | Some("attached") => {
                break reply["key"].as_str().unwrap_or("").to_string();
            }
            Some("result") => panic!("the action finished before cancellation"),
            Some("error") => panic!("submit failed: {reply:?}"),
            _ => {}
        }
    };
    assert!(!key.is_empty(), "no action key");
    wait_for_file(&ticks, Duration::from_secs(5));
    thread::sleep(Duration::from_millis(200));

    let mut cancel = connect(&home);
    xqua_daemon::write_frame(
        &mut cancel,
        &serde_json::json!({"type":"cancel_action","key":key}),
    )
    .expect("cancel");
    let status = xqua_daemon::read_frame(&mut cancel).expect("cancel status");
    assert_eq!(status["type"].as_str(), Some("status"));

    let record = loop {
        let reply = xqua_daemon::read_frame(&mut stream).expect("result");
        match reply["type"].as_str() {
            Some("result") => break reply["record"].clone(),
            Some("error") => panic!("the action failed: {reply:?}"),
            _ => {}
        }
    };
    let record: xqua_build::ResultRecord = serde_json::from_value(record).expect("record");
    assert_eq!(record.outcome, ProcessOutcome::Cancelled);
    let before = fs::read_to_string(&ticks)
        .unwrap_or_default()
        .lines()
        .count();
    assert!(before > 0);
    thread::sleep(Duration::from_millis(400));
    let after = fs::read_to_string(&ticks)
        .unwrap_or_default()
        .lines()
        .count();
    assert_eq!(after, before, "a grandchild survived cancellation");
}

/// M3: 200 racing attaches against one execution, each bounded by a deadline,
/// never time out and never start a second execution.
#[test]
fn test_daemon_attach_race_stress() {
    let (dir, home) = fixture("attach-race");
    let _daemon = Daemon::start(&home);
    let counter = dir.join("attach-counter.txt");
    let command = format!("echo run >> {}; sleep 0.1", counter.to_string_lossy());
    let spec = action(&["sh", "-c", &command]);
    let (sender, receiver) = std::sync::mpsc::channel();
    for _ in 0..200 {
        let home = home.clone();
        let dir = dir.clone();
        let spec = spec.clone();
        let sender = sender.clone();
        thread::spawn(move || {
            let result =
                xqua_daemon::submit(&home, &spec, &dir, "s", "c", false, &mut |_, _| {}, None);
            let _ = sender.send(result.is_ok());
        });
    }
    drop(sender);
    // Count results until every submitter has reported (the
    // channel disconnects), under one generous deadline. A fixed 1 s gap
    // between results ended the count early when the first result took
    // longer than that under load.
    let deadline = Instant::now() + Duration::from_secs(300);
    let mut ok = 0usize;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match receiver.recv_timeout(left) {
            Ok(success) => ok += usize::from(success),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                panic!("a racing attach did not finish in 300 s ({ok} ok so far)")
            }
        }
    }
    assert_eq!(ok, 200, "a racing attach failed");
    let runs = fs::read_to_string(&counter)
        .unwrap_or_default()
        .lines()
        .count();
    assert_eq!(runs, 1, "racing attaches started {runs} executions");
}

/// m10: a daemon killed while idle releases its lock and a replacement starts.
#[test]
fn test_daemon_death_idle() {
    let (_dir, home) = fixture("idle-death");
    let mut daemon = Daemon::start(&home);
    let pid = xqua_daemon::status(&home).expect("status").pid;
    kill9(pid);
    let _ = daemon.child.wait();
    let deadline = Instant::now() + Duration::from_secs(3);
    while xqua_daemon::is_running(&home) {
        assert!(
            Instant::now() < deadline,
            "the dead daemon still holds the lock"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let replacement = Daemon::start(&home);
    assert!(xqua_daemon::status(&home).expect("status").running);
    drop(replacement);
}

/// m10: a daemon killed between the action result and its publication leaves no
/// result and frees the lock. Requires the test-only publication window hook.
#[cfg(feature = "test-hooks")]
#[test]
fn test_daemon_death_during_result_publication() {
    let (dir, home) = fixture("publication-death");
    let mut daemon = Daemon::start_with_env(
        &home,
        &[
            ("XQUA_TEST_HOOKS", "1"),
            ("XQUA_TEST_DAEMON_RESULT_WINDOW_MS", "3000"),
        ],
    );
    let pid = xqua_daemon::status(&home).expect("status").pid;
    let counter = dir.join("publication-counter.txt");
    let command = format!("echo done >> {}", counter.to_string_lossy());
    let spec = action(&["sh", "-c", &command]);
    let handle = {
        let home = home.clone();
        let dir = dir.clone();
        thread::spawn(move || {
            xqua_daemon::submit(&home, &spec, &dir, "s", "c", false, &mut |_, _| {}, None)
        })
    };
    wait_for_file(&counter, Duration::from_secs(10));
    thread::sleep(Duration::from_millis(250));
    kill9(pid);
    let _ = daemon.child.wait();
    let result = handle.join().expect("submit thread");
    assert!(
        result.is_err(),
        "a daemon that died before publication returned a result"
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    while xqua_daemon::is_running(&home) {
        assert!(
            Instant::now() < deadline,
            "the dead daemon still holds the lock"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let replacement = Daemon::start(&home);
    assert!(xqua_daemon::status(&home).expect("status").running);
    drop(replacement);
}

/// Concurrent liveness probes with no daemon must all report it absent: a
/// probe never mistakes another probe's lock for the daemon. Many threads
/// probe at once, so their probe locks overlap.
#[test]
fn test_concurrent_probes_never_see_a_daemon() {
    let (_dir, home) = fixture("probe-race");
    let false_positives: usize = (0..16)
        .map(|_| {
            let home = home.clone();
            thread::spawn(move || (0..500).filter(|_| xqua_daemon::is_running(&home)).count())
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|handle| handle.join().expect("probe thread"))
        .sum();
    assert_eq!(false_positives, 0, "a probe was taken for the daemon");
}

/// Deterministic form: while another probe holds its probe lock, a probe
/// still reports no daemon, and a daemon starting at that moment still comes
/// up instead of deciding another instance owns the home.
#[test]
fn test_probe_lock_is_not_a_daemon() {
    let (_dir, home) = fixture("probe-held");
    // Exactly the lock one probe holds for the moment of its check.
    let held = xqua_os::try_lock(&xqua_daemon::lock_path(&home), xqua_os::LockMode::Shared)
        .expect("probe lock")
        .expect("no daemon holds the lock");
    assert!(
        !xqua_daemon::is_running(&home),
        "a held probe lock was taken for the daemon"
    );
    let release = thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        drop(held);
    });
    let daemon = Daemon::start(&home);
    release.join().expect("release thread");
    assert!(xqua_daemon::status(&home).expect("status").running);
    drop(daemon);
    assert!(!xqua_daemon::is_running(&home), "the lock was released");
}

/// A liveness lock held shared past the start wait (a stuck probe, or a
/// daemon from an older release) makes a start fail with its own code and a
/// nonzero exit, never the "already running" success, and leaves no daemon.
#[test]
fn test_daemon_start_contended() {
    let (_dir, home) = fixture("start-contended");
    let held = xqua_os::try_lock(&xqua_daemon::lock_path(&home), xqua_os::LockMode::Shared)
        .expect("probe lock")
        .expect("no daemon holds the lock");
    let started = Instant::now();
    let mut child = Command::new(env!("CARGO_BIN_EXE_xquad"))
        .env("XQUA_HOME", home.root())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn xquad");
    let deadline = Instant::now() + Duration::from_secs(10);
    let exit = loop {
        if let Some(exit) = child.try_wait().expect("wait xquad") {
            break exit;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("xquad did not give up while the liveness lock was held");
        }
        thread::sleep(Duration::from_millis(20));
    };
    assert!(
        started.elapsed() >= Duration::from_secs(2),
        "xquad gave up before the liveness wait"
    );
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().expect("stderr"), &mut stderr)
        .expect("read stderr");
    assert_eq!(exit.code(), Some(2), "a contended start exits 2: {stderr}");
    assert!(
        stderr.contains("daemon.start_contended"),
        "distinct code expected: {stderr}"
    );
    assert!(
        !stderr.contains("already running"),
        "a contended start is not another daemon: {stderr}"
    );
    assert!(
        !xqua_daemon::socket_path(&home)
            .expect("socket path")
            .exists(),
        "no socket was bound"
    );
    drop(held);
    assert!(!xqua_daemon::is_running(&home), "no daemon is left running");
    let daemon = Daemon::start(&home);
    assert!(xqua_daemon::status(&home).expect("status").running);
    drop(daemon);
}
