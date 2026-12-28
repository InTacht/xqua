//! Daemon protocol and lifecycle tests. Every daemon started here is stopped
//! or killed before the test returns.

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use serde_json::json;
use xqua_build::{
    ActionSpec, CancelToken, Outcome, ProcessOutcome, RUN_CANCELLED, RelPath, default_env,
    resolve_tool,
};
use xqua_daemon::{DaemonAvailability, SubmitOptions};
use xqua_home::{Config, Home, MapEnv};
use xqua_os::{Host, LocalIpcListener, LocalIpcStream, LockMode};

struct Daemon {
    child: Child,
    home: Home,
}

impl Daemon {
    fn start(home: &Home) -> Self {
        Self::start_with_env(home, &[])
    }

    fn start_with_env(home: &Home, extra: &[(&str, &str)]) -> Self {
        Self::start_ready(home, extra, Duration::from_secs(2))
    }

    fn start_ready(home: &Home, extra: &[(&str, &str)], ready: Duration) -> Self {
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
        let deadline = Instant::now() + ready;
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
    let root = xqua_test_support::scratch(tag);
    let home_dir = root.join("home");
    // The daemon declines a workspace that contains its home.
    let dir = root.join("ws");
    fs::create_dir_all(&dir).expect("ws dir");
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

#[cfg(windows)]
fn win_helper() -> &'static Path {
    use std::sync::OnceLock;
    static EXE: OnceLock<PathBuf> = OnceLock::new();
    EXE.get_or_init(|| {
        let dir = xqua_test_support::scratch("daemon-win-helper");
        let src = dir.join("daemon-helper.rs");
        let exe = dir.join("daemon-helper.exe");
        let code = r#"
use std::env;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::process::Command;
use std::thread;
use std::time::Duration;

fn main() {
    let args: Vec<String> = env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("");
    match mode {
        "sleep" => {
            let ms: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
            thread::sleep(Duration::from_millis(ms));
        }
        "append-sleep" => {
            let path = args.get(2).expect("path");
            let line = args.get(3).expect("line");
            let ms: u64 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(0);
            {
                let mut f = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .expect("open log");
                writeln!(f, "{line}").expect("write log");
            }
            if ms > 0 {
                thread::sleep(Duration::from_millis(ms));
            }
        }
        "raw-bytes" => {
            let mut out = io::stdout();
            out.write_all(&[0xff, 0xfe, 0x00, 0x01]).expect("write raw");
            out.flush().expect("flush raw");
        }
        "split-utf8" => {
            let mut out = io::stdout();
            let buf = vec![b'a'; 8191];
            out.write_all(&buf).expect("write padding");
            out.write_all(&[0xc3, 0xa9]).expect("write utf8");
            out.flush().expect("flush utf8");
        }
        "sleep-print" => {
            let ms: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
            let text = args.get(3).expect("text");
            thread::sleep(Duration::from_millis(ms));
            let mut out = io::stdout();
            out.write_all(text.as_bytes()).expect("write text");
            out.flush().expect("flush text");
        }
        "tick-parent" => {
            let path = args.get(2).expect("path");
            let self_exe = env::current_exe().expect("current_exe");
            let status = Command::new(self_exe)
                .arg("tick-child")
                .arg(path)
                .status()
                .expect("spawn tick-child");
            std::process::exit(status.code().unwrap_or(1));
        }
        "tick-child" => {
            let path = args.get(2).expect("path");
            loop {
                {
                    let mut f = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(path)
                        .expect("open ticks");
                    writeln!(f, "tick").expect("write tick");
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
        other => {
            eprintln!("unknown helper mode: {other}");
            std::process::exit(2);
        }
    }
}
"#;
        fs::write(&src, code).expect("write daemon-helper.rs");
        let rustc = resolve_tool("rustc", &std::env::var("PATH").unwrap_or_default())
            .expect("rustc resolves")
            .tool_path;
        let out = Command::new(&rustc)
            .args(["--edition=2021", "-C", "debuginfo=0", "-o"])
            .arg(&exe)
            .arg(&src)
            .output()
            .expect("invoke rustc for daemon-helper");
        assert!(
            out.status.success(),
            "compiling daemon-helper failed ({:?}):\nstdout: {}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        exe
    })
}

#[cfg(windows)]
fn win_action(args: &[&str]) -> ActionSpec {
    let exe = win_helper().to_string_lossy();
    let mut argv = Vec::with_capacity(1 + args.len());
    argv.push(exe.as_ref());
    argv.extend_from_slice(args);
    action(&argv)
}

fn sleep_action(ms: u64, tag: &str) -> ActionSpec {
    #[cfg(unix)]
    {
        let secs = format!("{:.3}", ms as f64 / 1000.0);
        let cmd = format!("sleep {secs} # {tag}");
        action(&["sh", "-c", &cmd])
    }
    #[cfg(windows)]
    {
        let ms_str = ms.to_string();
        win_action(&["sleep", &ms_str, tag])
    }
}

fn append_and_sleep_action(log: &Path, line: &str, ms: u64) -> ActionSpec {
    #[cfg(unix)]
    {
        let secs = format!("{:.3}", ms as f64 / 1000.0);
        let cmd = format!("echo {line} >> {}; sleep {secs}", log.to_string_lossy());
        action(&["sh", "-c", &cmd])
    }
    #[cfg(windows)]
    {
        let log_str = log.to_string_lossy();
        let ms_str = ms.to_string();
        win_action(&["append-sleep", log_str.as_ref(), line, &ms_str])
    }
}

fn secret_path(home: &Home) -> PathBuf {
    home.run_dir().join("xquad.secret")
}

fn secret(home: &Home) -> String {
    fs::read_to_string(secret_path(home)).expect("daemon secret")
}

fn connect(home: &Home) -> LocalIpcStream {
    let ep = xqua_daemon::endpoint(home).expect("endpoint");
    let mut stream = LocalIpcStream::connect(&ep).expect("connect");
    xqua_daemon::write_frame(
        &mut stream,
        &json!({"type":"hello","v":1,"client_version":"test","proto":1,"access":secret(home)}),
    )
    .expect("hello");
    let welcome = xqua_daemon::read_frame(&mut stream).expect("welcome");
    assert_eq!(welcome["type"].as_str(), Some("welcome"));
    stream
}

#[cfg(any(target_os = "linux", feature = "test-hooks"))]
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

#[test]
fn test_daemon_single_instance() {
    let (_dir, home) = fixture("single");
    let first = Daemon::start(&home);
    let first_id = xqua_daemon::status(&home).expect("status").daemon_id;

    // A second process must lose the lock race and exit without a second
    // endpoint.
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

#[cfg(unix)]
#[test]
fn test_daemon_stale_socket_replaced() {
    let (_dir, home) = fixture("stale");
    let socket = xqua_daemon::socket_path(&home).expect("socket path");
    fs::write(&socket, b"stale").expect("stale socket file");
    let daemon = Daemon::start(&home);
    assert!(xqua_daemon::status(&home).expect("status").running);
    drop(daemon);
}

#[cfg(unix)]
#[test]
fn test_socket_path_limit() {
    let dir = xqua_test_support::scratch("sock-limit");
    let deep = dir.join("a".repeat(120)).join("home");
    fs::create_dir_all(&deep).expect("mkdir");
    let env = MapEnv::new().with_var("XQUA_HOME", deep.to_string_lossy().into_owned());
    let host = Host::real();
    let home = Home::resolve(&env, &host).expect("resolve");
    let err = xqua_daemon::socket_path(&home).expect_err("must reject long socket path");
    assert_eq!(err.code, "daemon.socket_path_too_long");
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
    let mut stream = connect(&home);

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
fn test_daemon_refuses_missing_and_wrong_secret() {
    let (_dir, home) = fixture("secret");
    let _daemon = Daemon::start(&home);
    let good = secret(&home);
    assert_eq!(good.len(), 64);
    let flipped = format!(
        "{}{}",
        if good.starts_with('0') { "1" } else { "0" },
        &good[1..]
    );
    let hellos = [
        json!({"type":"hello","v":1,"client_version":"test","proto":1}),
        json!({"type":"hello","v":1,"client_version":"test","proto":1,"access":null}),
        json!({"type":"hello","v":1,"client_version":"test","proto":1,"access":""}),
        json!({"type":"hello","v":1,"client_version":"test","proto":1,"access":[good]}),
        json!({"type":"hello","v":1,"client_version":"test","proto":1,"access":good[..63]}),
        json!({"type":"hello","v":1,"client_version":"test","proto":1,"access":format!("{good}0")}),
        json!({"type":"hello","v":1,"client_version":"test","proto":1,"access":flipped}),
    ];
    let requests = [
        json!({"type":"status"}),
        json!({"type":"shutdown"}),
        json!({"type":"submit_action"}),
        json!({"type":"watch_status"}),
    ];
    for hello in &hellos {
        for request in &requests {
            let ep = xqua_daemon::endpoint(&home).expect("endpoint");
            let mut stream = LocalIpcStream::connect(&ep).expect("connect");
            xqua_daemon::write_frame(&mut stream, hello).expect("hello");
            let reply = xqua_daemon::read_frame(&mut stream).expect("reply");
            assert_eq!(reply["code"], "daemon.peer_mismatch", "{hello}: {reply}");
            assert!(!reply.to_string().contains(&good), "{reply}");
            // The connection is over, so no request is read after a refusal.
            let _ = xqua_daemon::write_frame(&mut stream, request);
            assert!(xqua_daemon::read_frame(&mut stream).is_err(), "{request}");
        }
    }
    // The first frame cannot be anything else.
    let ep = xqua_daemon::endpoint(&home).expect("endpoint");
    let mut stream = LocalIpcStream::connect(&ep).expect("connect");
    xqua_daemon::write_frame(&mut stream, &requests[1]).expect("request");
    let reply = xqua_daemon::read_frame(&mut stream).expect("reply");
    assert_eq!(reply["code"], "daemon.bad_handshake", "{reply}");
    assert!(xqua_daemon::status(&home).expect("status").running);
}

/// The client of such an action must run it itself, whatever its version.
#[test]
fn test_daemon_declines_workspace_that_contains_its_home() {
    let (dir, home) = fixture("covers");
    let _daemon = Daemon::start(&home);
    let submit = |workdir: &Path| {
        xqua_daemon::submit(
            &home,
            &sleep_action(1, "covers"),
            workdir,
            "s",
            "c",
            true,
            &mut |_, _| {},
            None,
        )
    };
    let error = submit(dir.parent().expect("root")).expect_err("declined");
    assert!(xqua_daemon::is_connection_error(&error), "{error:?}");
    let served = submit(&dir).expect("served");
    assert_eq!(served.outcome, ProcessOutcome::Exited { exit: 0 });
}

#[test]
fn test_daemon_secret_file_lifecycle() {
    let (dir, home) = fixture("secret-file");
    fs::create_dir_all(home.run_dir()).expect("run");
    let bystander = dir.join("bystander");
    fs::write(&bystander, "untouched").expect("bystander");
    // What a crash or somebody else left behind is replaced, not followed.
    #[cfg(unix)]
    std::os::unix::fs::symlink(&bystander, secret_path(&home)).expect("link");
    #[cfg(windows)]
    fs::write(secret_path(&home), "stale").expect("stale");
    let first = Daemon::start(&home);
    let old = secret(&home);
    assert_eq!(fs::read_to_string(&bystander).expect("read"), "untouched");
    assert!(
        fs::symlink_metadata(secret_path(&home))
            .expect("meta")
            .is_file()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| fs::metadata(path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode(&secret_path(&home)), 0o600);
        assert_eq!(mode(&home.run_dir()), 0o700);
    }
    drop(first);
    assert!(!secret_path(&home).exists(), "removed on shutdown");

    let mut killed = Daemon::start(&home);
    let stale = secret(&home);
    assert_ne!(stale, old, "each start has its own secret");
    killed.child.kill().expect("kill");
    killed.child.wait().expect("wait");
    assert_eq!(secret(&home), stale, "a killed daemon leaves its file");
    // Nobody answers for the stale file, so clients must not wait for it.
    let started = Instant::now();
    assert!(!xqua_daemon::status(&home).expect("status").running);
    let submitted = xqua_daemon::submit(
        &home,
        &sleep_action(1, "stale"),
        &dir,
        "s",
        "c",
        true,
        &mut |_, _| {},
        None,
    );
    assert!(xqua_daemon::is_connection_error(
        &submitted.expect_err("no daemon")
    ));
    assert!(started.elapsed() < Duration::from_secs(1), "clients waited");

    let second = Daemon::start(&home);
    assert_ne!(secret(&home), stale, "a restart replaces the stale file");
    // Without the file nobody can connect: clients work alone, the daemon ends.
    fs::remove_file(secret_path(&home)).expect("remove");
    let config = Config::default();
    let started = Instant::now();
    let refused = xqua_daemon::ensure_auto_with_env(&home, &config, |_| None);
    assert!(!matches!(refused, DaemonAvailability::Ready), "{refused:?}");
    assert!(started.elapsed() < Duration::from_secs(1), "clients waited");
    while xqua_daemon::is_running(&home) {
        assert!(started.elapsed() < Duration::from_secs(10), "daemon hangs");
        thread::sleep(Duration::from_millis(20));
    }
    drop(second);
    let _third = Daemon::start(&home);
    assert!(xqua_daemon::status(&home).expect("status").running);
}

#[test]
fn test_daemon_incompatible_protocol() {
    let (_dir, home) = fixture("incompatible");
    let _daemon = Daemon::start(&home);
    let ep = xqua_daemon::endpoint(&home).expect("endpoint");
    let mut stream = LocalIpcStream::connect(&ep).expect("connect");
    xqua_daemon::write_frame(
        &mut stream,
        &json!({"type":"hello","v":1,"client_version":"test","proto":99,"access":secret(&home)}),
    )
    .expect("hello");
    let reply = xqua_daemon::read_frame(&mut stream).expect("error frame");
    assert_eq!(reply.get("type").and_then(|v| v.as_str()), Some("error"));
    assert_eq!(
        reply.get("code").and_then(|v| v.as_str()),
        Some("daemon.incompatible_protocol")
    );
}

#[test]
fn test_warm_daemon_failure_context_rpc_and_v1_fallback() {
    let (dir, home) = fixture("failure-context");
    let ws = dir.join("ws");
    fs::create_dir_all(ws.join("src")).expect("ws");
    fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("manifest");
    fs::write(
        ws.join("src/lib.rs"),
        "pub fn two() -> u32 {\n    3\n}\n#[test]\nfn two_is_two() {\n    assert_eq!(two(), 2);\n}\n",
    )
    .expect("lib");
    let req = xqua_intel::IntelRpcRequest::FailureContext {
        start_dir: ws.clone(),
        request: xqua_intel::FailureContextRequest {
            seeds: vec![xqua_intel::FailureSeed {
                suite: "demo".into(),
                test: "two_is_two".into(),
                file: Some("src/lib.rs".into()),
                line: Some(6),
                column: None,
                message: "assertion `left == right` failed".into(),
                left: Some("3".into()),
                right: Some("2".into()),
            }],
            budget_bytes: xqua_intel::DEFAULT_FAILURE_CONTEXT_BUDGET_BYTES,
        },
    };
    let cfg = Config {
        daemon_enabled: true,
        ..Default::default()
    };

    // No daemon running and no auto-start: in-process fallback, nothing spawned.
    assert!(
        xqua_daemon::query_intel_with_env(&home, &cfg, false, &req, |_| None)
            .expect("offline")
            .is_none()
    );
    assert!(!xqua_daemon::is_running(&home));

    let _daemon = Daemon::start(&home);
    let ep = xqua_daemon::endpoint(&home).expect("endpoint");
    let mut stream = LocalIpcStream::connect(&ep).expect("connect");
    xqua_daemon::write_frame(
        &mut stream,
        &json!({"type":"hello","v":1,"client_version":"test","proto":1,"access":secret(&home)}),
    )
    .expect("hello");
    let welcome = xqua_daemon::read_frame(&mut stream).expect("welcome");
    assert_eq!(
        welcome["capabilities"],
        json!(["intel_v1", "intel_v2", "watch_v1", "write_patch_v1"])
    );
    drop(stream);

    let warm = xqua_daemon::query_intel_with_env(&home, &cfg, false, &req, |_| None)
        .expect("warm")
        .expect("served by xquad");
    let host = Host::real();
    let cold = xqua_intel::build_failure_context(
        &home,
        &host,
        &ws,
        match &req {
            xqua_intel::IntelRpcRequest::FailureContext { request, .. } => request,
            _ => unreachable!(),
        },
    )
    .expect("cold");
    assert_eq!(
        warm,
        xqua_intel::IntelRpcResponse::FailureContext(cold.clone())
    );
    assert_eq!(cold.frames[0].symbol.as_deref(), Some("two_is_two"));
    assert_eq!(cold.frames[0].callees[0].qualified_name, "two");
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
    let done = Arc::new(AtomicBool::new(false));
    let poller = {
        let home = home.clone();
        let done = Arc::clone(&done);
        thread::spawn(move || {
            let mut max_observed = 0u32;
            while !done.load(Ordering::SeqCst) {
                if let Ok(st) = xqua_daemon::status(&home) {
                    max_observed = max_observed.max(st.running_jobs);
                }
                thread::sleep(Duration::from_millis(20));
            }
            max_observed
        })
    };
    let handles: Vec<_> = (0..5)
        .map(|session| {
            let home = home.clone();
            let workdir = dir.clone();
            let spec = sleep_action(250, &format!("fairness-{session}"));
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

    let mut events: Vec<(u64, i32)> = Vec::new();
    for handle in handles {
        let record = handle
            .join()
            .expect("submit thread")
            .expect("session action failed");
        events.push((record.started_at, 1));
        events.push((record.ended_at, -1));
    }
    done.store(true, Ordering::SeqCst);
    let max_polled = poller.join().expect("poller");
    assert!(
        max_polled <= 2,
        "polled running_jobs exceeded 2-slot budget: {max_polled}"
    );

    // Sort ends (-1) before starts (+1) at identical millisecond boundaries.
    events.sort_by_key(|&(ts, delta)| (ts, delta));
    let mut running = 0i32;
    let mut peak = 0i32;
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
    let spec = sleep_action(600, "death-mid-action");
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
    let _ = xqua_os::kill_pid(pid);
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

        let _ = xqua_os::kill_pid(pid);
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

/// m6: raw bytes survive the daemon frame encoding, including invalid UTF-8.
#[test]
fn test_daemon_preserves_invalid_utf8() {
    let (dir, home) = fixture("raw-bytes");
    let _daemon = Daemon::start(&home);
    #[cfg(unix)]
    let spec = action(&["sh", "-c", "printf '\\377\\376\\000\\001'"]);
    #[cfg(windows)]
    let spec = win_action(&["raw-bytes"]);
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
    #[cfg(unix)]
    let spec = action(&[
        "sh",
        "-c",
        "head -c 8191 /dev/zero | tr '\\000' a; printf '\\303\\251'",
    ]);
    #[cfg(windows)]
    let spec = win_action(&["split-utf8"]);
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
    #[cfg(unix)]
    let spec = action(&["sh", "-c", "sleep 0.5; printf live"]);
    #[cfg(windows)]
    let spec = win_action(&["sleep-print", "500", "live"]);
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
    #[cfg(unix)]
    let spec = {
        let inner = format!(
            "sh -c 'while true; do echo tick >> {ticks}; sleep 0.05; done' & wait",
            ticks = ticks.to_string_lossy()
        );
        action(&["sh", "-c", &inner])
    };
    #[cfg(windows)]
    let spec = {
        let ticks_s = ticks.to_string_lossy().into_owned();
        win_action(&["tick-parent", &ticks_s])
    };
    let wire = xqua_daemon::WireActionSpec::from(&spec);
    let mut stream = connect(&home);
    xqua_daemon::write_frame(
        &mut stream,
        &json!({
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
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut appeared = false;
    while Instant::now() < deadline {
        if fs::read(&ticks)
            .map(|bytes| !bytes.is_empty())
            .unwrap_or(false)
        {
            appeared = true;
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    if !appeared {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
        let mut frames = Vec::new();
        for _ in 0..16 {
            match xqua_daemon::read_frame(&mut stream) {
                Ok(mut frame) => {
                    if let Some(hex) = frame.get("data_hex").and_then(|v| v.as_str())
                        && let Some(bytes) = xqua_daemon::decode_hex(hex)
                    {
                        frame["decoded"] = json!(String::from_utf8_lossy(&bytes).into_owned());
                    }
                    let done = matches!(frame["type"].as_str(), Some("result") | Some("error"));
                    frames.push(frame);
                    if done {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        panic!(
            "{} never appeared; daemon frames: {frames:?}",
            ticks.display()
        );
    }
    thread::sleep(Duration::from_millis(200));

    let mut cancel = connect(&home);
    xqua_daemon::write_frame(&mut cancel, &json!({"type":"cancel_action","key":key}))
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
///
/// On a loaded macOS runner the listener backlog is 128 and accept is one
/// connection at a time. A 200-wide burst refuses or delays the rest, and the
/// old 150ms action finished before those clients attached (their 5s welcome
/// read then failed). The action now stays in flight long enough for the
/// refused clients to retry onto that same execution. Retries cover only
/// connection and timeout failures. A second execution still fails the test.
/// The action spec (and the Windows helper binary) is built before the burst.
#[test]
fn test_daemon_attach_race_stress() {
    let (dir, home) = fixture("attach-race");
    let counter = dir.join("attach-counter.txt");
    let spec = append_and_sleep_action(&counter, "run", 8_000);
    let _daemon = Daemon::start_ready(&home, &[], Duration::from_secs(15));
    let (sender, receiver) = std::sync::mpsc::channel();
    for _ in 0..200 {
        let home = home.clone();
        let dir = dir.clone();
        let spec = spec.clone();
        let sender = sender.clone();
        thread::spawn(move || {
            let _ = sender.send(submit_racing_attach(&home, &spec, &dir));
        });
    }
    drop(sender);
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

/// Re-submit only when the socket burst refused or timed out the connect.
/// Any other failure is final, and a retry still has to join the one in-flight
/// execution rather than start another.
fn submit_racing_attach(home: &Home, spec: &ActionSpec, dir: &Path) -> bool {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match xqua_daemon::submit(home, spec, dir, "s", "c", false, &mut |_, _| {}, None) {
            Ok(_) => return true,
            Err(error) if transient_attach_error(&error.code) && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return false,
        }
    }
}

fn transient_attach_error(code: &str) -> bool {
    matches!(
        code,
        "daemon.connection" | "daemon.timeout" | "daemon.unreachable"
    )
}

/// m10: a daemon killed while idle releases its lock and a replacement starts.
#[test]
fn test_daemon_death_idle() {
    let (_dir, home) = fixture("idle-death");
    let mut daemon = Daemon::start(&home);
    let pid = xqua_daemon::status(&home).expect("status").pid;
    let _ = xqua_os::kill_pid(pid);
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
    let spec = append_and_sleep_action(&counter, "done", 0);
    let handle = {
        let home = home.clone();
        let dir = dir.clone();
        thread::spawn(move || {
            xqua_daemon::submit(&home, &spec, &dir, "s", "c", false, &mut |_, _| {}, None)
        })
    };
    wait_for_file(&counter, Duration::from_secs(10));
    thread::sleep(Duration::from_millis(250));
    let _ = xqua_os::kill_pid(pid);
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
/// probe never mistakes another probe's lock for the daemon.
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
    let held = xqua_os::try_lock(&xqua_daemon::lock_path(&home), LockMode::Shared)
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

/// A liveness lock held shared past the start wait makes a start fail with its
/// own code and a nonzero exit, never the "already running" success.
#[test]
fn test_daemon_start_contended() {
    let (_dir, home) = fixture("start-contended");
    let held = xqua_os::try_lock(&xqua_daemon::lock_path(&home), LockMode::Shared)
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
    #[cfg(unix)]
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

#[test]
fn test_daemon_idle_reap() {
    let (_dir, home) = fixture("idle-reap");
    fs::write(
        home.path("config.toml"),
        "[daemon]\nenabled = true\nidle_timeout_secs = 2\n",
    )
    .expect("config");
    let mut daemon = Daemon::start(&home);
    let st = xqua_daemon::status(&home).expect("status");
    assert!(st.running);
    assert_eq!(st.idle_timeout_secs, 2);
    assert_eq!(st.version, env!("CARGO_PKG_VERSION"));

    let deadline = Instant::now() + Duration::from_secs(6);
    while xqua_daemon::is_running(&home) {
        assert!(
            Instant::now() < deadline,
            "daemon did not idle-reap within 6s"
        );
        thread::sleep(Duration::from_millis(50));
    }
    let exit = loop {
        if let Some(code) = daemon.child.try_wait().expect("try_wait") {
            break code;
        }
        assert!(Instant::now() < deadline, "daemon process did not exit");
        thread::sleep(Duration::from_millis(20));
    };
    assert!(exit.success(), "idle exit must succeed: {exit}");
    #[cfg(unix)]
    assert!(
        !xqua_daemon::socket_path(&home).expect("sock").exists(),
        "idle reap must unlink socket"
    );
}

#[test]
fn test_daemon_active_job_delays_idle_reap() {
    let (dir, home) = fixture("idle-active-delay");
    fs::write(
        home.path("config.toml"),
        "[daemon]\nenabled = true\nidle_timeout_secs = 2\n",
    )
    .expect("config");
    // Build the action before starting the short-idle daemon so helper
    // compilation on Windows does not exhaust the idle window pre-submit.
    let spec = sleep_action(2600, "active-delays-reap");
    let mut daemon = Daemon::start(&home);
    let record = xqua_daemon::submit(&home, &spec, &dir, "s", "c", false, &mut |_, _| {}, None)
        .expect("submit longer than idle timeout must complete");
    assert_eq!(record.outcome, ProcessOutcome::Exited { exit: 0 });
    assert!(
        xqua_daemon::is_running(&home),
        "daemon must still be alive right after active job finishes"
    );

    let deadline = Instant::now() + Duration::from_secs(6);
    while xqua_daemon::is_running(&home) {
        assert!(
            Instant::now() < deadline,
            "daemon did not reap after job finished"
        );
        thread::sleep(Duration::from_millis(50));
    }
    let _ = daemon.child.wait();
}

#[test]
fn test_daemon_idle_timeout_zero_stays_alive() {
    let (_dir, home) = fixture("idle-zero");
    fs::write(
        home.path("config.toml"),
        "[daemon]\nenabled = true\nidle_timeout_secs = 0\n",
    )
    .expect("config");
    let daemon = Daemon::start(&home);
    thread::sleep(Duration::from_millis(1500));
    assert!(xqua_daemon::is_running(&home));
    let st = xqua_daemon::status(&home).expect("status");
    assert!(st.running);
    assert_eq!(st.idle_timeout_secs, 0);
    drop(daemon);
}

#[test]
fn test_daemon_submit_outcome_cancel_and_replay() {
    let (dir, home) = fixture("submit-outcome");
    let _daemon = Daemon::start(&home);

    // 1. Pre-cancelled token returns RUN_CANCELLED without hitting daemon.
    let pre_token = CancelToken::new();
    pre_token.cancel();
    let quick = sleep_action(50, "pre-cancel");
    let err = xqua_daemon::submit_outcome(
        &home,
        &quick,
        &SubmitOptions {
            workdir: &dir,
            session: "s",
            checkout: "c",
            no_cache: false,
            sandbox: None,
            read_patch: None,
            cancel: Some(&pre_token),
        },
        &mut |_, _| {},
    )
    .expect_err("pre-cancelled must fail");
    assert_eq!(err.code, RUN_CANCELLED);

    // 2. First run returns Executed; second run returns Replayed.
    let first = xqua_daemon::submit_outcome(
        &home,
        &quick,
        &SubmitOptions {
            workdir: &dir,
            session: "s",
            checkout: "c",
            no_cache: false,
            sandbox: None,
            read_patch: None,
            cancel: None,
        },
        &mut |_, _| {},
    )
    .expect("first");
    assert!(matches!(first, Outcome::Executed(_)));
    let second = xqua_daemon::submit_outcome(
        &home,
        &quick,
        &SubmitOptions {
            workdir: &dir,
            session: "s",
            checkout: "c",
            no_cache: false,
            sandbox: None,
            read_patch: None,
            cancel: None,
        },
        &mut |_, _| {},
    )
    .expect("second");
    assert!(matches!(second, Outcome::Replayed(_)));

    // 3. In-flight CancelToken cancels action and yields Outcome::Executed(Cancelled).
    // It must run by then: a queued action is refused with `run.cancelled` instead.
    let started = dir.join("cancel-started");
    let long_spec = append_and_sleep_action(&started, "started", 60_000);
    let token = CancelToken::new();
    let token_trigger = token.clone();
    thread::spawn(move || {
        while !started.exists() {
            thread::sleep(Duration::from_millis(20));
        }
        token_trigger.cancel();
    });
    let outcome = xqua_daemon::submit_outcome(
        &home,
        &long_spec,
        &SubmitOptions {
            workdir: &dir,
            session: "s",
            checkout: "c",
            no_cache: true,
            sandbox: None,
            read_patch: None,
            cancel: Some(&token),
        },
        &mut |_, _| {},
    )
    .expect("cancelled action delivers cancelled result frame");
    match outcome {
        Outcome::Executed(rec) => assert_eq!(rec.outcome, ProcessOutcome::Cancelled),
        Outcome::Replayed(_) | Outcome::RemoteReplayed { .. } => {
            panic!("cancelled result must not be marked Replayed")
        }
    }
}

#[test]
fn test_daemon_version_mismatch_busy_via_ensure_auto() {
    let (_dir, home) = fixture("ver-busy-int");
    let ep = xqua_daemon::endpoint(&home).expect("ep");
    let mut listener = LocalIpcListener::bind(&ep).expect("bind");
    let lock = xqua_os::try_lock(&xqua_daemon::lock_path(&home), LockMode::Exclusive)
        .expect("lock")
        .expect("free");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let cfg = Config {
        daemon_enabled: true,
        ..Default::default()
    };
    let adopt = matches!(
        xqua_daemon::auto_start_policy_with(&cfg, |_| None),
        xqua_daemon::DaemonPolicy::AutoStart
    );
    let j = thread::spawn(move || {
        let _lock = lock;
        while !stop_c.load(Ordering::SeqCst) {
            if let Ok(Some(mut stream)) = listener.accept_timeout(Duration::from_millis(20)) {
                let _ = xqua_daemon::read_frame(&mut stream);
                let _ = xqua_daemon::write_frame(
                    &mut stream,
                    &json!({
                        "type": "welcome",
                        "v": 1,
                        "daemon_id": "old-busy",
                        "daemon_version": "0.4.0",
                        "proto_min": 1,
                        "proto_max": 1
                    }),
                );
                let req = xqua_daemon::read_frame(&mut stream);
                if adopt {
                    let req = req.expect("shutdown request");
                    assert_eq!(req["type"].as_str(), Some("shutdown"));
                    assert_eq!(req["if_idle"].as_bool(), Some(true));
                    let _ = xqua_daemon::write_frame(
                        &mut stream,
                        &json!({
                            "type": "status",
                            "daemon_id": "old-busy",
                            "pid": 1,
                            "running": 1,
                            "queued": 0,
                            "max_jobs": 4,
                            "stopped": false
                        }),
                    );
                } else {
                    assert!(
                        req.is_err(),
                        "ConnectOnly must not send shutdown, got {req:?}"
                    );
                }
            }
        }
    });

    let avail = xqua_daemon::ensure_auto_with_env(&home, &cfg, |_| None);
    stop.store(true, Ordering::SeqCst);
    j.join().expect("join");
    assert_eq!(
        avail,
        DaemonAvailability::BusyVersionMismatch {
            running_version: "0.4.0".to_string(),
            current_version: env!("CARGO_PKG_VERSION").to_string(),
        }
    );
}

#[cfg(windows)]
#[test]
fn test_windows_pipe_endpoint_deterministic() {
    let dir = xqua_test_support::scratch("win-pipe-ep");
    let p1 = dir.join("HomeOne");
    let p2 = PathBuf::from(format!(r"\\?\{}\", p1.display()));
    let p3 = PathBuf::from(p1.to_string_lossy().to_ascii_lowercase());
    fs::create_dir_all(&p1).expect("mkdir");
    let host = Host::real();
    let h1 = Home::resolve(
        &MapEnv::new().with_var("XQUA_HOME", p1.to_string_lossy()),
        &host,
    )
    .expect("h1");
    let h2 = Home::resolve(
        &MapEnv::new().with_var("XQUA_HOME", p2.to_string_lossy()),
        &host,
    )
    .expect("h2");
    let h3 = Home::resolve(
        &MapEnv::new().with_var("XQUA_HOME", p3.to_string_lossy()),
        &host,
    )
    .expect("h3");
    assert_eq!(
        xqua_daemon::endpoint(&h1).unwrap(),
        xqua_daemon::endpoint(&h2).unwrap()
    );
    assert_eq!(
        xqua_daemon::endpoint(&h1).unwrap(),
        xqua_daemon::endpoint(&h3).unwrap()
    );
}
