//! Portable end-to-end integration tests for auto-started, idle-reaped,
//! single-binary-capable `xquad` across `xqua run`, `xqua task run`, `doctor`,
//! `store ls`, and `xqua mcp`.

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use xqua_home::{Home, MapEnv};
use xqua_os::{Host, LocalIpcListener, LockMode};

const BIN: &str = env!("CARGO_BIN_EXE_xqua");

fn command(bin: &Path, home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("CI")
        .env_remove("GITHUB_ACTIONS")
        .env_remove("BUILDKITE")
        .env_remove("GITLAB_CI")
        .env_remove("CIRCLECI")
        .env_remove("JENKINS_URL")
        .env_remove("TF_BUILD")
        .env_remove("XQUA_NO_DAEMON")
        .env_remove("XQUA_DAEMON")
        .env_remove("XQUA_XQUAD")
        .env_remove("XQUA_IN_SUITE")
        .env_remove("XQUA_IN_ACTION")
        .env_remove("XQUA_ACTION_KEY")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_JOBS");
    cmd
}

fn xqua(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    command(Path::new(BIN), home, cwd)
        .args(args)
        .output()
        .expect("run xqua")
}

fn write(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, text).expect("write file");
}

fn json_out(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn ok_json(output: &Output, what: &str) -> Value {
    assert!(
        output.status.success(),
        "{what} failed ({:?}):\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    json_out(output)
}

fn daemon_status(home: &Path, cwd: &Path) -> Value {
    ok_json(&xqua(home, cwd, &["daemon", "status", "--json"]), "status")["data"].clone()
}

fn stop_daemon(home: &Path, cwd: &Path) {
    let out = xqua(home, cwd, &["daemon", "stop", "--json"]);
    assert!(
        out.status.success(),
        "daemon stop failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

struct DaemonGuard {
    bin: PathBuf,
    home: PathBuf,
    cwd: PathBuf,
}

impl DaemonGuard {
    fn new(home: &Path, cwd: &Path) -> Self {
        Self {
            bin: PathBuf::from(BIN),
            home: home.to_path_buf(),
            cwd: cwd.to_path_buf(),
        }
    }

    fn with_bin(bin: &Path, home: &Path, cwd: &Path) -> Self {
        Self {
            bin: bin.to_path_buf(),
            home: home.to_path_buf(),
            cwd: cwd.to_path_buf(),
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if self.home.exists() && self.cwd.exists() {
            let _ = command(&self.bin, &self.home, &self.cwd)
                .args(["daemon", "stop", "--json"])
                .output();
        }
    }
}

fn expected_transport() -> &'static str {
    if cfg!(windows) {
        "named-pipe"
    } else {
        "unix-socket"
    }
}

fn shell_cmd<'a>(unix_script: &'a str, win_script: &'a str) -> [&'a str; 3] {
    if cfg!(windows) {
        ["cmd", "/C", win_script]
    } else {
        ["sh", "-c", unix_script]
    }
}

fn toml_shell_argv(unix_script: &str, win_script: &str) -> String {
    let [prog, flag, script] = shell_cmd(unix_script, win_script);
    serde_json::to_string(&[prog, flag, script]).expect("serialize argv")
}

fn git(cwd: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdout(Stdio::null())
        .status()
        .expect("git");
    assert!(status.success(), "git {args:?} failed in {}", cwd.display());
}

struct McpClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: i64,
}

impl McpClient {
    fn spawn(home: &Path, cwd: &Path) -> Self {
        let mut child = command(Path::new(BIN), home, cwd)
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn xqua mcp");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        Self {
            child,
            stdin: Some(stdin),
            stdout,
            next_id: 1,
        }
    }

    fn send_raw(&mut self, msg: &Value) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        let line = serde_json::to_string(msg).expect("encode");
        writeln!(stdin, "{line}").expect("write line");
        stdin.flush().expect("flush");
    }

    fn read_response(&mut self) -> Value {
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read stdout line");
        assert!(n > 0, "unexpected EOF waiting for JSON-RPC response");
        assert!(line.ends_with('\n'), "frame must terminate with LF");
        serde_json::from_str::<Value>(line.trim_end_matches('\n')).unwrap_or_else(|e| {
            panic!("stdout purity violated (non-JSON-RPC line): {e}\nline: {line:?}")
        })
    }

    fn request(&mut self, method: &str, params: Option<Value>) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let mut msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
        });
        if let Some(p) = params {
            msg.as_object_mut().unwrap().insert("params".to_string(), p);
        }
        self.send_raw(&msg);
        let resp = self.read_response();
        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], id);
        resp
    }

    fn initialize(&mut self) {
        let resp = self.request(
            "initialize",
            Some(json!({ "protocolVersion": "2025-03-26" })),
        );
        assert!(resp.get("result").is_some(), "initialize failed: {resp}");
        self.send_raw(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        }));
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> Value {
        self.request(
            "tools/call",
            Some(json!({
                "name": name,
                "arguments": arguments,
            })),
        )
    }

    fn close_and_wait(mut self) -> (i32, String) {
        drop(self.stdin.take());
        let mut trailing = String::new();
        let _ = std::io::Read::read_to_string(&mut self.stdout, &mut trailing);
        assert!(
            trailing.trim().is_empty(),
            "unexpected trailing stdout on MCP exit: {trailing:?}"
        );
        let status = self.child.wait().expect("wait xqua mcp");
        (status.code().unwrap_or(-1), trailing)
    }
}

#[test]
fn run_auto_starts_daemon_and_stops_cleanly() {
    let dir = xqua_test_support::scratch("da-run");
    let home = dir.join("home");
    let ws = dir.join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();
    let _guard = DaemonGuard::new(&home, &ws);

    assert_eq!(daemon_status(&home, &ws)["running"], false);

    let [prog, flag, script] = shell_cmd("echo run-ok", "echo run-ok");
    let ran = ok_json(
        &xqua(&home, &ws, &["run", "--json", "--", prog, flag, script]),
        "xqua run",
    );
    assert_eq!(ran["data"]["exit"], 0);

    let st = daemon_status(&home, &ws);
    assert_eq!(st["running"], true, "expected auto-started daemon: {st}");
    assert_eq!(st["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(st["transport"], expected_transport());
    assert_eq!(st["auto_start"], true);
    assert_eq!(st["ci_disabled"], false);

    stop_daemon(&home, &ws);
    assert_eq!(daemon_status(&home, &ws)["running"], false);
}

#[test]
fn single_binary_isolated_copy_self_execs_internal_daemon() {
    let dir = xqua_test_support::scratch("da-iso");
    let home = dir.join("home");
    let ws = dir.join("ws");
    let bin_dir = dir.join("bin");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    let exe_name = if cfg!(windows) { "xqua.exe" } else { "xqua" };
    let isolated_bin = bin_dir.join(exe_name);
    // Prefer hard_link (never opens a writable fd that concurrent test forks can inherit
    // briefly and trigger ETXTBSY), falling back to copy across mount boundaries. Not on
    // macOS: a link changes the ctime of `BIN`, and native tasks of a suite that runs
    // meanwhile would refuse it as a changed program.
    if cfg!(target_os = "macos") || fs::hard_link(BIN, &isolated_bin).is_err() {
        fs::copy(BIN, &isolated_bin).expect("copy xqua binary");
    }
    assert!(!bin_dir.join("xquad").exists());
    assert!(!bin_dir.join("xquad.exe").exists());
    let _guard = DaemonGuard::with_bin(&isolated_bin, &home, &ws);

    let [prog, flag, script] = shell_cmd("echo self-exec", "echo self-exec");
    let run_out = {
        let mut attempts = 0;
        loop {
            match command(&isolated_bin, &home, &ws)
                .args(["run", "--json", "--", prog, flag, script])
                .output()
            {
                Ok(out) => break out,
                Err(err)
                    if err.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 20 =>
                {
                    attempts += 1;
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => panic!("run isolated xqua: {err:?}"),
            }
        }
    };
    let ran = ok_json(&run_out, "isolated xqua run");
    assert_eq!(ran["data"]["exit"], 0);

    let st = ok_json(
        &command(&isolated_bin, &home, &ws)
            .args(["daemon", "status", "--json"])
            .output()
            .expect("isolated status"),
        "isolated status",
    );
    assert_eq!(st["data"]["running"], true, "{st}");
    assert_eq!(st["data"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(st["data"]["transport"], expected_transport());

    let stopped = ok_json(
        &command(&isolated_bin, &home, &ws)
            .args(["daemon", "stop", "--json"])
            .output()
            .expect("isolated stop"),
        "isolated stop",
    );
    assert_eq!(stopped["data"]["running"], false);
}

#[test]
fn idle_timeout_reaps_daemon_cleanly() {
    let dir = xqua_test_support::scratch("da-idle");
    let home = dir.join("home");
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).unwrap();
    write(
        &home.join("config.toml"),
        "[daemon]\nenabled = true\nidle_timeout_secs = 1\n",
    );
    let _guard = DaemonGuard::new(&home, &ws);

    let [prog, flag, script] = shell_cmd("echo idle-test", "echo idle-test");
    ok_json(
        &xqua(&home, &ws, &["run", "--json", "--", prog, flag, script]),
        "run with idle timeout",
    );

    let initial = daemon_status(&home, &ws);
    assert_eq!(initial["running"], true, "{initial}");
    assert_eq!(initial["idle_timeout_secs"], 1);

    let deadline = Instant::now() + Duration::from_secs(6);
    let mut reaped = false;
    while Instant::now() < deadline {
        if daemon_status(&home, &ws)["running"] == false {
            reaped = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(reaped, "daemon did not idle-reap within 6s");
}

#[test]
fn ci_suppresses_autostart_while_explicit_and_override_start() {
    let dir = xqua_test_support::scratch("da-ci");
    let home = dir.join("home");
    let ws = dir.join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();
    let _guard = DaemonGuard::new(&home, &ws);
    let [prog, flag, script] = shell_cmd("echo ci-check", "echo ci-check");

    for (var, val) in [("CI", "true"), ("GITHUB_ACTIONS", "true")] {
        let out = command(Path::new(BIN), &home, &ws)
            .env(var, val)
            .args(["run", "--json", "--", prog, flag, script])
            .output()
            .expect("ci run");
        ok_json(&out, var);

        let st = ok_json(
            &command(Path::new(BIN), &home, &ws)
                .env(var, val)
                .args(["daemon", "status", "--json"])
                .output()
                .expect("ci status"),
            "ci status",
        );
        assert_eq!(st["data"]["running"], false, "{var}={val}: {st}");
        assert_eq!(st["data"]["auto_start"], false, "{var}={val}: {st}");
        assert_eq!(st["data"]["ci_disabled"], true, "{var}={val}: {st}");
    }

    // Explicit `daemon ensure` works even in CI.
    let ensured = ok_json(
        &command(Path::new(BIN), &home, &ws)
            .env("CI", "true")
            .args(["daemon", "ensure", "--json"])
            .output()
            .expect("ci ensure"),
        "ci ensure",
    );
    assert_eq!(ensured["data"]["running"], true, "{ensured}");
    assert_eq!(ensured["data"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(ensured["data"]["transport"], expected_transport());
    stop_daemon(&home, &ws);

    // `XQUA_DAEMON=1` overrides CI opt-out on `xqua run`.
    ok_json(
        &command(Path::new(BIN), &home, &ws)
            .env("CI", "true")
            .env("XQUA_DAEMON", "1")
            .args(["run", "--json", "--", prog, flag, script])
            .output()
            .expect("ci override run"),
        "ci override run",
    );
    assert_eq!(daemon_status(&home, &ws)["running"], true);
    stop_daemon(&home, &ws);

    // `CI=false` does NOT disable auto-start.
    ok_json(
        &command(Path::new(BIN), &home, &ws)
            .env("CI", "false")
            .args(["run", "--json", "--", prog, flag, script])
            .output()
            .expect("ci false run"),
        "ci false run",
    );
    assert_eq!(daemon_status(&home, &ws)["running"], true);
    stop_daemon(&home, &ws);
}

#[test]
fn env_kill_switches_block_autostart_and_running_daemon() {
    let dir = xqua_test_support::scratch("da-env");
    let home_path = dir.join("home");
    let ws = dir.join("ws");
    fs::create_dir_all(&home_path).unwrap();
    fs::create_dir_all(&ws).unwrap();
    let _guard = DaemonGuard::new(&home_path, &ws);

    let [prog, flag, script] = shell_cmd("echo env-ok", "echo env-ok");

    // 1. Stopped daemon: neither XQUA_NO_DAEMON=1 nor XQUA_DAEMON=0 starts it.
    for (var, val) in [("XQUA_NO_DAEMON", "1"), ("XQUA_DAEMON", "0")] {
        ok_json(
            &command(Path::new(BIN), &home_path, &ws)
                .env(var, val)
                .args(["run", "--json", "--", prog, flag, script])
                .output()
                .expect("run"),
            var,
        );
        assert_eq!(daemon_status(&home_path, &ws)["running"], false);
    }

    // 2. Running lock + listener oracle: XQUA_NO_DAEMON=1 and XQUA_DAEMON=0 never connect.
    let env = MapEnv::new().with_var("XQUA_HOME", home_path.to_string_lossy().into_owned());
    let host = Host::real();
    let home = Home::resolve(&env, &host).expect("resolve");
    home.ensure(&host).expect("ensure");
    let lock = xqua_os::try_lock(&xqua_daemon::lock_path(&home), LockMode::Exclusive)
        .expect("try_lock")
        .expect("lock free");
    let ep = xqua_daemon::endpoint(&home).expect("endpoint");
    let mut listener = LocalIpcListener::bind(&ep).expect("bind listener");
    let stop = Arc::new(AtomicBool::new(false));
    let accepted = Arc::new(AtomicUsize::new(0));
    let stop_bg = Arc::clone(&stop);
    let accepted_bg = Arc::clone(&accepted);
    let handle = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::SeqCst) {
            if let Ok(Some(_stream)) = listener.accept_timeout(Duration::from_millis(20)) {
                accepted_bg.fetch_add(1, Ordering::SeqCst);
            }
        }
    });

    for (var, val) in [("XQUA_NO_DAEMON", "1"), ("XQUA_DAEMON", "0")] {
        let out = command(Path::new(BIN), &home_path, &ws)
            .env(var, val)
            .args(["run", "--json", "--", prog, flag, script])
            .output()
            .expect("run with kill switch");
        ok_json(&out, var);
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "{var}={val} must not connect to running daemon"
        );
    }

    // Without kill-switch, `xqua run` attempts to connect and falls back cleanly.
    let connected = command(Path::new(BIN), &home_path, &ws)
        .args(["run", "--json", "--", prog, flag, script])
        .output()
        .expect("run connecting to oracle");
    ok_json(&connected, "connected oracle");
    assert!(
        accepted.load(Ordering::SeqCst) >= 1,
        "expected normal xqua run to connect to running listener"
    );

    stop.store(true, Ordering::SeqCst);
    handle.join().expect("join listener");
    drop(lock);
}

#[test]
fn cacheable_task_run_autostarts_replays_and_restores_cas_outputs() {
    let dir = xqua_test_support::scratch("da-task");
    let home = dir.join("home");
    let ws = dir.join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();
    let _guard = DaemonGuard::new(&home, &ws);

    write(&ws.join("in.txt"), "cas-payload\n");
    let argv_toml = toml_shell_argv("cat in.txt > out.txt", "type in.txt > out.txt");
    write(
        &ws.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"da-task\"\nmembers = []\n\n\
             [[tasks]]\nname = \"gen\"\ninputs = [\"in.txt\"]\noutputs = [\"out.txt\"]\nargv = {argv_toml}\n"
        ),
    );

    // Wait past the 1s filesystem racy window so cold ReadPatch is clean for replay.
    std::thread::sleep(Duration::from_millis(1200));

    let cold = ok_json(
        &xqua(&home, &ws, &["task", "run", "gen", "--json"]),
        "cold task run",
    );
    assert_eq!(cold["data"]["exit"], 0);
    assert_eq!(cold["data"]["waves"][0]["tasks"][0]["replayed"], false);
    assert_eq!(
        daemon_status(&home, &ws)["running"],
        true,
        "cacheable task run must auto-start daemon"
    );

    let original = fs::read(ws.join("out.txt")).expect("read generated out.txt");
    assert!(!original.is_empty());
    fs::remove_file(ws.join("out.txt")).expect("delete out.txt");

    let warm = ok_json(
        &xqua(&home, &ws, &["task", "run", "gen", "--json"]),
        "warm replay task run",
    );
    let task0 = &warm["data"]["waves"][0]["tasks"][0];
    assert_eq!(task0["replayed"], true, "{warm}");
    assert_eq!(task0["restored_outputs"], true, "{warm}");
    assert_eq!(
        fs::read(ws.join("out.txt")).expect("restored out.txt"),
        original
    );

    stop_daemon(&home, &ws);
}

#[test]
fn secret_task_never_starts_daemon_and_redacts_output() {
    let dir = xqua_test_support::scratch("da-sec");
    let home = dir.join("home");
    let ws = dir.join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();
    let _guard = DaemonGuard::new(&home, &ws);

    let argv_toml = toml_shell_argv(
        "printf 'OUT=%s\\n' \"$MY_SECRET\"; printf 'ERR=%s\\n' \"$MY_SECRET\" >&2",
        "echo OUT=%MY_SECRET% & echo ERR=%MY_SECRET% 1>&2",
    );
    write(
        &ws.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"da-sec\"\nmembers = []\n\n\
             [[tasks]]\nname = \"sec\"\nsecrets = [\"MY_SECRET\"]\nargv = {argv_toml}\n"
        ),
    );

    let secret = "super_secret_daemon_guard_987";
    let out = command(Path::new(BIN), &home, &ws)
        .env("MY_SECRET", secret)
        .args(["task", "run", "sec", "--json"])
        .output()
        .expect("secret task run");
    let parsed = ok_json(&out, "secret task run");
    assert_eq!(parsed["data"]["exit"], 0);
    assert_eq!(
        daemon_status(&home, &ws)["running"],
        false,
        "secret-bearing task must NEVER auto-start daemon"
    );

    let stdout_s = String::from_utf8_lossy(&out.stdout);
    let stderr_s = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout_s.contains(secret), "secret leaked to stdout");
    assert!(!stderr_s.contains(secret), "secret leaked to stderr");
    assert!(
        stderr_s.contains("[REDACTED]"),
        "expected [REDACTED] in stderr: {stderr_s}"
    );
}

#[test]
fn wave_fail_fast_cancels_daemon_sibling_preserving_exit_code() {
    let dir = xqua_test_support::scratch("da-ff");
    let home = dir.join("home");
    let ws = dir.join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();
    let _guard = DaemonGuard::new(&home, &ws);

    let fail_argv = toml_shell_argv("sleep 0.2; exit 1", "ping -n 2 127.0.0.1 >nul & exit /b 1");
    let slow_argv = toml_shell_argv("sleep 30", "ping -n 31 127.0.0.1 >nul");
    let after_argv = toml_shell_argv("echo never", "echo never");
    write(
        &ws.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"da-ff\"\nmembers = []\n\n\
             [[tasks]]\nname = \"fail_fast\"\nargv = {fail_argv}\n\n\
             [[tasks]]\nname = \"slow_sibling\"\nargv = {slow_argv}\n\n\
             [[tasks]]\nname = \"after\"\ndepends_on = [\"fail_fast\", \"slow_sibling\"]\nargv = {after_argv}\n"
        ),
    );

    let started = Instant::now();
    let out = xqua(&home, &ws, &["task", "run", "after", "-j", "2", "--json"]);
    let elapsed = started.elapsed();

    assert_eq!(
        out.status.code(),
        Some(1),
        "primary exit 1 must win over sibling cancel: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        elapsed < Duration::from_secs(12),
        "wave fail-fast took too long ({elapsed:?}), slow_sibling was not cancelled promptly"
    );
    let body = json_out(&out);
    assert_eq!(body["data"]["exit"], 1);
    assert_eq!(body["data"]["waves"].as_array().unwrap().len(), 1);
    assert_eq!(daemon_status(&home, &ws)["running"], true);

    stop_daemon(&home, &ws);
}

#[test]
fn doctor_store_and_mcp_never_autostart_daemon() {
    let dir = xqua_test_support::scratch("da-no");
    let home = dir.join("home");
    let repo = dir.join("repo");
    let ws = dir.join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&ws).unwrap();
    let _guard = DaemonGuard::new(&home, &ws);

    // 1. `doctor --json` reports `daemon` check with `running=false` and leaves daemon stopped.
    let doc = ok_json(&xqua(&home, &ws, &["doctor", "--json"]), "doctor");
    assert_eq!(doc["data"]["ok"], true);
    let checks = doc["data"]["checks"].as_array().expect("checks");
    let daemon_check = checks
        .iter()
        .find(|c| c["name"] == "daemon")
        .expect("doctor missing daemon check");
    assert_eq!(daemon_check["ok"], true);
    assert!(
        daemon_check["detail"]
            .as_str()
            .unwrap_or("")
            .contains("running=false"),
        "{daemon_check}"
    );
    assert_eq!(daemon_status(&home, &ws)["running"], false);

    // 2. `store ls --json` leaves daemon stopped.
    ok_json(&xqua(&home, &ws, &["store", "ls", "--json"]), "store ls");
    assert_eq!(daemon_status(&home, &ws)["running"], false);

    // 3. `xqua mcp` calling `xqua_workspace` (`doctor`, `task_run`) and `xqua_gate` (`run`)
    // never auto-starts daemon and preserves stdout JSON-RPC purity.
    write(&repo.join("README.md"), "hi\n");
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["add", "-A"]);
    git(
        &repo,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-q",
            "-m",
            "init",
        ],
    );
    ok_json(
        &xqua(
            &home,
            &ws,
            &[
                "workspace",
                "init",
                ws.to_str().unwrap(),
                "--name",
                "mcpws",
                "--json",
            ],
        ),
        "workspace init",
    );
    ok_json(
        &xqua(
            &home,
            &ws,
            &[
                "workspace",
                "add",
                repo.to_str().unwrap(),
                "--pin",
                "main",
                "--json",
            ],
        ),
        "workspace add",
    );
    let written = fs::read_to_string(ws.join("xqua.toml")).unwrap();
    let repo_id = written
        .split("repo = \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("repo_id")
        .to_string();
    let gate_argv = toml_shell_argv("echo gate-ok", "echo gate-ok");
    let task_argv = toml_shell_argv("echo task-ok", "echo task-ok");
    write(
        &ws.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"mcpws\"\n\
             members = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [gates]\nrequired = [\"check\"]\n\
             [[gates.checks]]\nname = \"check\"\nargv = {gate_argv}\n\n\
             [[tasks]]\nname = \"cached_ok\"\nargv = {task_argv}\n"
        ),
    );
    let created = ok_json(
        &xqua(
            &home,
            &ws,
            &[
                "session",
                "new",
                "--kind",
                "work",
                "--workspace",
                "mcpws",
                "--slug",
                "s",
                "--json",
            ],
        ),
        "session new",
    );
    let session_id = created["data"]["id"]
        .as_str()
        .expect("session id")
        .to_string();
    ok_json(
        &xqua(&home, &ws, &["session", "open", &session_id, "--json"]),
        "session open",
    );

    let mut client = McpClient::spawn(&home, &ws);
    client.initialize();

    let doc_resp = client.call_tool("xqua_workspace", json!({ "op": "doctor" }));
    assert_eq!(doc_resp["result"]["isError"], false, "{doc_resp}");

    let task_resp = client.call_tool(
        "xqua_workspace",
        json!({ "op": "task_run", "task": "cached_ok" }),
    );
    assert_eq!(task_resp["result"]["isError"], false, "{task_resp}");

    let gate_resp = client.call_tool(
        "xqua_gate",
        json!({ "op": "run", "session": session_id, "gate": "check" }),
    );
    assert_eq!(gate_resp["result"]["isError"], false, "{gate_resp}");

    let (code, _) = client.close_and_wait();
    assert_eq!(code, 0);
    assert_eq!(
        daemon_status(&home, &ws)["running"],
        false,
        "xqua mcp must NEVER auto-start daemon"
    );
}

#[test]
fn daemon_stop_reports_honestly_when_not_running() {
    let dir = xqua_test_support::scratch("daemon-stop-honest");
    let home = dir.join("home");
    let ws = dir.join("ws");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&ws).unwrap();

    let out = xqua(&home, &ws, &["daemon", "stop", "--json"]);
    let val = ok_json(&out, "daemon stop");
    assert_eq!(val["data"]["running"], false, "{val}");
    assert_eq!(val["data"]["stopped"], false, "{val}");

    let txt = xqua(&home, &ws, &["daemon", "stop"]);
    assert!(txt.status.success());
    let stdout = String::from_utf8_lossy(&txt.stdout);
    assert!(stdout.contains("not running"), "got: {stdout}");
}
