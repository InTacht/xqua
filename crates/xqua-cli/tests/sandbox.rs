//! Live OS sandbox checks for `xqua run`, `xqua build`, and `xqua evidence`.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::Value;

mod common;
/// Tasks and gates that run `xqua` itself. They are here because this file also runs
/// on macOS and Windows in CI.
#[path = "native/sandbox.rs"]
mod native;
/// The own loopback of a run with the network off.
#[cfg(target_os = "linux")]
#[path = "native/own_loopback.rs"]
mod own_loopback;

const BIN: &str = env!("CARGO_BIN_EXE_xqua");

fn unique(tag: &str) -> PathBuf {
    xqua_test_support::scratch(tag)
}

fn command(home: &Path, cwd: &Path) -> Command {
    let mut command = Command::new(BIN);
    command
        .current_dir(cwd)
        .env("XQUA_HOME", home)
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0");
    command
}

fn output(home: &Path, cwd: &Path, args: &[&str]) -> std::process::Output {
    command(home, cwd).args(args).output().expect("run xqua")
}

fn xqua(home: &Path, cwd: &Path, args: &[&str]) -> std::process::Output {
    let output = output(home, cwd, args);
    assert!(
        output.status.success(),
        "xqua {:?} failed: {}{}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn json_stdout(output: &std::process::Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        panic!(
            "json: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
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
        .status()
        .expect("git");
    assert!(status.success(), "git {args:?}");
}

struct Fixture {
    home: PathBuf,
    worktree: PathBuf,
    session: String,
}

fn fixture(tag: &str) -> Fixture {
    let dir = unique(tag);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch");
    let home = dir.join("home");
    fs::create_dir_all(&home).expect("home");
    fs::write(
        home.join("config.toml"),
        "[jobs]\ncpu = 2\nmem_bytes = 1073741824\nmem_per_job = 268435456\n\n\
         [gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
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
    let added = json_stdout(&xqua(
        &home,
        &dir,
        &["repo", "add", "--json", repo.to_str().unwrap()],
    ));
    let repo_id = added["data"]["repo_id"].as_str().expect("repo id");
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
             [sessions]\nlanding = \"gated\"\n\n[gates]\nrequired = [\"check\"]\n\n\
             [[gates.checks]]\nname = \"check\"\nargv = [\"true\"]\nnetwork = false\nsandbox = \"require\"\n"
        ),
    )
    .expect("toml");
    let created = json_stdout(&xqua(
        &home,
        &ws,
        &[
            "session",
            "new",
            "--json",
            "--workspace",
            "ws",
            "--repo",
            "repo-a",
            "--slug",
            "s1",
        ],
    ));
    let session = created["data"]["id"].as_str().expect("session").to_string();
    let worktree: PathBuf = created["data"]["repos"][0]["worktree"]
        .as_str()
        .expect("worktree")
        .into();
    xqua(&home, &worktree, &["session", "open", &session]);
    Fixture {
        home,
        worktree,
        session,
    }
}

fn run_json(fx: &Fixture, extra: &[&str]) -> (std::process::Output, Value) {
    let mut args = vec!["run", "--json", "--in", fx.session.as_str()];
    args.extend_from_slice(extra);
    let output = output(&fx.home, &fx.worktree, &args);
    let value = if output.stdout.is_empty() {
        Value::Null
    } else {
        json_stdout(&output)
    };
    (output, value)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn assert_enforced_sandbox(label: &str, ctx: &Value) {
    assert!(
        xqua_os::is_enforced_sandbox_label(label),
        "expected enforced sandbox label, got {label:?}: {ctx}"
    );
    if cfg!(target_os = "macos") {
        assert_eq!(label, "seatbelt-v1", "{ctx}");
    } else {
        assert!(label.starts_with("landlock-v"), "{ctx}");
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_run_write_containment() {
    let fx = fixture("write");
    let outside = fx.worktree.join("../outside-write");
    let outside = outside.to_str().unwrap().to_string();
    let script = format!("printf in > inside && printf out > {outside:?}");
    let (output, value) = run_json(&fx, &["--sandbox", "require", "--", "sh", "-c", &script]);
    assert!(!output.status.success(), "outside write must fail: {value}");
    assert!(fx.worktree.join("inside").is_file(), "inside write");
    assert!(!Path::new(&outside).exists(), "outside file");
    let data = &value["data"];
    assert_enforced_sandbox(data["sandbox"].as_str().unwrap_or(""), data);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_run_tcp_policy() {
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let fx = fixture("tcp");
    let script = format!(
        "import socket; socket.create_connection(('127.0.0.1', {port}), timeout=2).close()"
    );
    let (allowed, allowed_json) = run_json(
        &fx,
        &[
            "--sandbox",
            "require",
            "--network",
            "--",
            "python3",
            "-S",
            "-c",
            &script,
        ],
    );
    assert!(
        allowed.status.success(),
        "network=true must allow loopback: {}{}",
        String::from_utf8_lossy(&allowed.stdout),
        String::from_utf8_lossy(&allowed.stderr)
    );
    assert_eq!(allowed_json["data"]["network"], true);
    assert_eq!(allowed_json["data"]["replayed"], false);
    let (denied, denied_json) = run_json(
        &fx,
        &["--sandbox", "require", "--", "python3", "-S", "-c", &script],
    );
    assert!(
        !denied.status.success(),
        "network=false must deny loopback: {denied_json}"
    );
    assert_eq!(denied_json["data"]["replayed"], false);
    assert_eq!(denied_json["data"]["network"], false);
    assert_enforced_sandbox(
        denied_json["data"]["sandbox"].as_str().unwrap_or(""),
        &denied_json,
    );
    drop(listener);
}

/// Seatbelt cannot tell the servers of a run from others, so there is no loopback.
#[cfg(target_os = "macos")]
#[test]
fn localhost_stays_closed() {
    let fx = fixture("mac-loopback");
    let script = "import socket; socket.socket().bind(('127.0.0.1', 0)); open('bound', 'w')";
    for (network, bound) in [(&["--network"][..], true), (&[][..], false)] {
        let mut args = vec!["--sandbox", "require"];
        args.extend(network);
        args.extend(["--", "python3", "-S", "-c", script]);
        let (output, value) = run_json(&fx, &args);
        assert_eq!(output.status.success(), bound, "{value}");
        assert_eq!(value["data"]["own_loopback"], false, "{value}");
        assert_eq!(fx.worktree.join("bound").exists(), bound, "{value}");
        let _ = fs::remove_file(fx.worktree.join("bound"));
    }
}

/// Runs in the task that `run_daemon_client` starts, and does nothing in a
/// normal test run. Its working directory then holds `daemon-home`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn helper_daemon_client() {
    use std::collections::BTreeMap;

    let Ok(home) = fs::read_to_string("daemon-home") else {
        return;
    };
    let env = xqua_home::MapEnv::new().with_var("XQUA_HOME", home);
    let home = xqua_home::Home::resolve(&env, &xqua_os::Host::real()).expect("home");
    // Same-user processes can lower each other's limits. That must not matter.
    if cfg!(target_os = "linux") {
        let pid = fs::read_to_string("daemon-pid").expect("daemon-pid");
        let _ = Command::new("prlimit")
            .args(["--pid", &pid, "--locks=0", "--nice=0", "--rtprio=0"])
            .output();
    }
    let workdir = std::env::current_dir().expect("cwd");
    let env = xqua_build::default_env(&BTreeMap::new());
    let spec = xqua_build::ActionSpec {
        tool: xqua_build::resolve_tool("touch", &env["PATH"]).expect("touch"),
        argv: vec!["touch".into(), "ran-by-daemon".into()],
        cwd: xqua_build::RelPath::parse(".").expect("cwd"),
        inputs: BTreeMap::new(),
        env,
        host: "test-host".into(),
        target: "test-target".into(),
        outputs: Vec::new(),
    };
    let result = xqua_daemon::submit_outcome(
        &home,
        &spec,
        &xqua_daemon::SubmitOptions {
            workdir: &workdir,
            session: "s",
            checkout: "c",
            no_cache: true,
            sandbox: None,
            read_patch: None,
            cancel: None,
        },
        &mut |_, _| {},
    );
    let submit = match result {
        Ok(_) => "accepted".to_string(),
        Err(error) => error.code.to_string(),
    };
    let auto = xqua_daemon::ensure_auto(&home, &xqua_home::Config::default());
    let secret = match fs::read_to_string(home.run_dir().join("xquad.secret")) {
        Ok(secret) => {
            for (name, value) in std::env::vars() {
                assert!(!value.contains(&secret), "{name} holds the secret");
            }
            assert!(!std::env::args().any(|arg| arg.contains(&secret)));
            "readable".to_string()
        }
        Err(error) => format!("{:?}", error.kind()),
    };
    fs::write("daemon-reply", format!("{submit}\n{secret}\n{auto:?}\n")).expect("reply");
}

/// A daemon process that a test started for `home`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
struct Daemon(std::process::Child);

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Daemon {
    fn start(home: &Path) -> Self {
        // An unusual limit from the start, for the same reason as above.
        let mut command = Command::new("sh");
        command
            .args([
                "-c",
                "ulimit -x 0 2>/dev/null; exec \"$0\" --xqua-internal-daemon",
            ])
            .arg(BIN)
            .env("XQUA_HOME", home)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let daemon = Self(command.spawn().expect("daemon"));
        let home = resolve_home(home);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !xqua_daemon::status(&home).is_ok_and(|status| status.running) {
            assert!(std::time::Instant::now() < deadline, "daemon not ready");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        daemon
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn resolve_home(home: &Path) -> xqua_home::Home {
    let env = xqua_home::MapEnv::new().with_var("XQUA_HOME", home.to_string_lossy());
    xqua_home::Home::resolve(&env, &xqua_os::Host::real()).expect("home")
}

/// Assert that no file below `dir` but the secret itself contains `secret`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn assert_secret_absent(dir: &Path, secret: &[u8]) {
    for entry in fs::read_dir(dir).expect("dir").flatten() {
        let (path, kind) = (entry.path(), entry.file_type().expect("type"));
        if kind.is_dir() {
            assert_secret_absent(&path, secret);
        } else if kind.is_file() && !path.ends_with("run/xquad.secret") {
            let bytes = fs::read(&path).unwrap_or_default();
            let found = bytes.windows(secret.len()).any(|part| part == secret);
            assert!(!found, "{} holds the secret", path.display());
        }
    }
}

/// Submit an action to the daemon of the fixture home from inside a task that
/// runs with `flags`. Returns what the client saw and whether the daemon ran it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run_daemon_client(tag: &str, flags: &[&str]) -> (String, bool) {
    let fx = fixture(tag);
    let daemon = Daemon::start(&fx.home);
    let write = |name: &str, text: &str| fs::write(fx.worktree.join(name), text).expect(name);
    write("daemon-home", fx.home.to_str().expect("utf-8 home"));
    write("daemon-pid", &daemon.0.id().to_string());
    fs::copy(
        std::env::current_exe().expect("current exe"),
        fx.worktree.join("client"),
    )
    .expect("copy client");
    let mut args = flags.to_vec();
    args.extend(["--", "./client", "--exact", "helper_daemon_client"]);
    let (output, value) = run_json(&fx, &args);
    assert!(
        output.status.success(),
        "{value} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let secret = fs::read_to_string(fx.home.join("run/xquad.secret")).expect("secret");
    let printed = [output.stdout, output.stderr].concat();
    assert!(!String::from_utf8_lossy(&printed).contains(&secret));
    fs::remove_file(fx.worktree.join("client")).expect("client");
    assert_secret_absent(&fx.home, secret.as_bytes());
    assert_secret_absent(&fx.worktree, secret.as_bytes());
    let reply = fs::read_to_string(fx.worktree.join("daemon-reply")).expect("reply");
    (reply, fx.worktree.join("ran-by-daemon").exists())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_daemon_refuses_sandboxed_clients() {
    let (reply, ran) = run_daemon_client("daemon-free", &["--sandbox", "off"]);
    assert!(
        ran && reply.starts_with("accepted\nreadable\nReady"),
        "a client outside a sandbox is served: {reply}"
    );
    // The two modes apply the Linux sandbox in different places.
    for (tag, read_patch) in [("daemon-plain", "off"), ("daemon-traced", "auto")] {
        for network in [&[][..], &["--network"][..]] {
            let mut flags = vec!["--sandbox", "require", "--read-patch", read_patch];
            flags.extend(network);
            let (reply, ran) = run_daemon_client(tag, &flags);
            assert!(!ran, "{flags:?}: {reply}");
            // The caller of each client then works without the daemon.
            assert!(
                reply.starts_with("daemon.connection\nPermissionDenied\n"),
                "{flags:?}: {reply}"
            );
            assert!(!reply.contains("Ready"), "{flags:?}: {reply}");
            if cfg!(target_os = "linux") {
                assert!(
                    reply.contains("SpawnFallback(\"daemon.peer_mismatch"),
                    "{flags:?}: {reply}"
                );
            }
        }
    }
}

/// Landlock cannot exclude a file below a granted directory. When a grant covers
/// the xqua home, the daemon goes away before the task starts.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_grant_over_the_home_turns_the_daemon_off() {
    let dir = unique("daemon-covered");
    let ws = dir.join("ws");
    let home = ws.join(".xq");
    fs::create_dir_all(home.join("state")).expect("home");
    fs::write(home.join("config.toml"), "[daemon]\nenabled = true\n").expect("config");
    fs::write(ws.join(".gitignore"), ".xq\n").expect("ignore");
    let task = |name: &str, sandbox: &str| {
        format!(
            "[[tasks]]\nname = \"{name}\"\nargv = [\"sh\", \"-c\", \"cat .xq/run/xquad.secret .xq/run/bridge.state.json .xq/state/bridge-*.json > {name}.txt 2>/dev/null; true\"]\noutputs = [\"{name}.txt\"]\nsandbox = \"{sandbox}\"\n\n"
        )
    };
    fs::write(
        ws.join("xqua.toml"),
        format!(
            "[workspace]\nschema = 1\nname = \"d\"\nmembers = []\n\n{}{}",
            task("closed", "require"),
            task("again", "require")
        ),
    )
    .expect("toml");
    git(&ws, &["init", "-q", "-b", "main"]);
    let daemon = Daemon::start(&home);
    let secrets = [
        home.join("run/xquad.secret"),
        home.join("run/bridge.state.json"),
        home.join("state/bridge-windows.json"),
    ];
    for path in &secrets[1..] {
        fs::write(path, "bridge nonce").expect("nonce");
    }
    let run = |name: &str| {
        let mut command = command(&home, &ws);
        for name in ["CI", "GITHUB_ACTIONS", "XQUA_NO_DAEMON", "XQUA_IN_ACTION"] {
            command.env_remove(name);
        }
        let out = command.args(["task", "run", name]).output().expect("xqua");
        assert!(out.status.success(), "{out:?}");
        let got = fs::read_to_string(ws.join(format!("{name}.txt"))).expect("output");
        assert_eq!(got, "", "{name} read a secret");
    };
    run("closed");
    assert!(xqua_os::home_exposed(&home));
    for path in &secrets {
        assert!(!path.exists(), "{}", path.display());
    }
    // The running daemon ends, and no later command starts one there.
    let resolved = resolve_home(&home);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while xqua_daemon::is_running(&resolved) {
        assert!(std::time::Instant::now() < deadline, "daemon still runs");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    drop(daemon);
    run("again");
    assert!(!xqua_daemon::is_running(&resolved));
    let start = output(&home, &ws, &["daemon", "start"]);
    assert!(!start.status.success());
    assert!(String::from_utf8_lossy(&start.stderr).contains("daemon.home_exposed"));
    let bridge = output(&home, &ws, &["server", "--bridge", "--bootstrap"]);
    assert!(!bridge.status.success(), "{bridge:?}");
    for path in &secrets {
        assert!(!path.exists(), "{}", path.display());
    }
}

/// No policy says where a second hard link of a secret file is, so such a home
/// is closed and the link loses the secret before the tool starts.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_linked_secret_is_erased_and_turns_the_daemon_off() {
    for name in [
        "run/xquad.secret",
        "run/bridge.state.json",
        "state/bridge-windows.json",
    ] {
        let fx = fixture("linked-secret");
        let daemon = Daemon::start(&fx.home);
        let path = fx.home.join(name);
        let secret = if name == "run/xquad.secret" {
            fs::read_to_string(&path).expect("secret")
        } else {
            let nonce = "0123456789abcdef".repeat(4);
            let client = if name.starts_with("state/") {
                r#""target":"windows","distro":null,"vm_id":"0","#
            } else {
                ""
            };
            let record = format!(
                "{{\"v\":1,{client}\"port\":1,\"pid\":2,\"daemon_version\":\"0.1.0\",\"nonce\":\"{nonce}\"}}\n"
            );
            xqua_os::create_private_file(&path, record.as_bytes()).expect("nonce");
            nonce
        };
        let link = fx.worktree.join("linked");
        fs::hard_link(&path, &link).expect("link");

        let args = ["--no-cache", "--sandbox", "require", "--", "cat", "linked"];
        let (out, value) = run_json(&fx, &args);
        assert!(out.status.success(), "{name}: {value} {out:?}");
        let printed = [out.stdout, out.stderr].concat();
        let printed = String::from_utf8_lossy(&printed);
        assert!(!printed.contains(&secret), "{name}: the tool read it");
        assert_eq!(fs::read(&link).expect("link"), b"", "{name}");
        assert!(!path.exists(), "{name}");
        assert_secret_absent(&fx.home, secret.as_bytes());
        assert!(xqua_os::home_exposed(&fx.home), "{name}");

        let home = resolve_home(&fx.home);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while xqua_daemon::is_running(&home) {
            assert!(std::time::Instant::now() < deadline, "daemon still runs");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        drop(daemon);
        let start = output(&fx.home, &fx.worktree, &["daemon", "start"]);
        assert!(!start.status.success(), "{name}: {start:?}");
        assert!(String::from_utf8_lossy(&start.stderr).contains("daemon.home_exposed"));

        // A daemon that the user allows again does not write into the old link.
        fs::remove_file(fx.home.join("run/sandbox-readable")).expect("note");
        let _daemon = Daemon::start(&fx.home);
        let fresh = fs::read_to_string(fx.home.join("run/xquad.secret")).expect("secret");
        assert_ne!(fresh, secret, "{name}");
        assert_eq!(fs::read(&link).expect("link"), b"", "{name}");
    }
}

/// A user's own file that is linked to the name of a secret file keeps its
/// content. Only the name in the home goes away, and the daemon is turned off.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_foreign_file_linked_as_a_secret_keeps_its_content() {
    use std::os::unix::fs::PermissionsExt;

    for mode in [0o600, 0o644, 0o400] {
        let mut lost = Vec::new();
        for name in [
            "run/xquad.secret",
            "run/bridge.state.json",
            "state/bridge-windows.json",
        ] {
            let fx = fixture("linked-foreign");
            let path = fx.home.join(name);
            let own = fx.worktree.join("notes");
            fs::write(&own, "my notes\n").expect("notes");
            fs::set_permissions(&own, fs::Permissions::from_mode(mode)).expect("mode");
            fs::create_dir_all(path.parent().expect("parent")).expect("dir");
            fs::hard_link(&own, &path).expect("link");

            let args = ["--no-cache", "--sandbox", "require", "--", "cat", "notes"];
            let (out, value) = run_json(&fx, &args);
            assert!(out.status.success(), "{name} {mode:o}: {value} {out:?}");
            if fs::read(&own).expect("notes") != b"my notes\n" {
                lost.push(name);
            }
            assert!(fs::symlink_metadata(&path).is_err(), "{name} {mode:o}");
            assert!(xqua_os::home_exposed(&fx.home), "{name} {mode:o}");
            let start = output(&fx.home, &fx.worktree, &["daemon", "start"]);
            assert!(!start.status.success(), "{name}: {start:?}");
            assert!(String::from_utf8_lossy(&start.stderr).contains("daemon.home_exposed"));
        }
        assert!(lost.is_empty(), "{mode:o}: lost the content of {lost:?}");
    }
}

/// The daemon of the usual home can run while a command uses another one.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_grant_over_the_default_home_closes_it() {
    let dir = unique("default-covered");
    let user = dir.join("user");
    let usual = user.join(".xqua");
    let secrets = [
        usual.join("run/xquad.secret"),
        usual.join("run/bridge.state.json"),
        usual.join("state/bridge-windows.json"),
    ];
    for path in &secrets {
        fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        fs::write(path, "secret").expect("secret");
    }
    fs::write(
        user.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"d\"\nmembers = []\n\n[[tasks]]\nname = \"t\"\nargv = [\"sh\", \"-c\", \"cat .xqua/*/*secret .xqua/*/bridge*; true\"]\nsandbox = \"require\"\n",
    )
    .expect("toml");
    fs::write(user.join(".gitignore"), ".xqua\n").expect("ignore");
    git(&user, &["init", "-q", "-b", "main"]);
    let home = dir.join("other");
    let out = command(&home, &user)
        .env("HOME", &user)
        .args(["task", "run", "t"])
        .output()
        .expect("xqua");
    assert!(out.status.success(), "{out:?}");
    assert!(!String::from_utf8_lossy(&out.stdout).contains("secret"));
    for path in &secrets {
        assert!(!path.exists(), "{}", path.display());
    }
    assert!(xqua_os::home_exposed(&usual));
    assert!(!xqua_os::home_exposed(&home), "the home in use is outside");
    // A usual home that does not exist is not created.
    fs::remove_dir_all(&usual).expect("remove");
    let out = command(&home, &user)
        .env("HOME", &user)
        .args(["task", "run", "t", "--no-cache"])
        .output()
        .expect("xqua");
    assert!(out.status.success(), "{out:?}");
    assert!(!usual.exists());
}

/// A confined tool must not get at the daemon under any name, and an ordinary
/// file and socket next to it must keep working.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_confined_tool_reaches_neither_secrets_nor_the_daemon() {
    const SCRIPT: &str = "import os, socket, sys
home = sys.argv[1]
secrets = ['run/xquad.secret', 'run/bridge.state.json', 'state/bridge-windows.json']
def names(path):
    yield path
    for link in (os.symlink, os.link):
        try:
            link(path, 'other-name')
        except OSError:
            continue
        yield 'other-name'
        os.unlink('other-name')
for secret in secrets:
    for name in names(os.path.join(home, secret)):
        try:
            open(name).read()
            print('read', secret, name)
        except OSError:
            pass
if sys.platform == 'darwin':
    for name in names(os.path.join(home, 'run/xquad.sock')):
        try:
            socket.socket(socket.AF_UNIX).connect(name)
            print('connected', name)
        except OSError:
            pass
open('made', 'w').write(open('README.md').read())
";
    let fx = fixture("no-daemon-access");
    let _daemon = Daemon::start(&fx.home);
    for name in ["run/bridge.state.json", "state/bridge-windows.json"] {
        fs::write(fx.home.join(name), "nonce").expect("nonce");
    }
    let home = fx.home.to_str().expect("utf-8");
    for network in [false, true] {
        let mut args = vec!["run", "--no-cache", "--in", &fx.session];
        args.extend(["--sandbox", "require"]);
        if network {
            args.push("--network");
        }
        args.extend(["--", "python3", "-S", "-c", SCRIPT, home]);
        let out = output(&fx.home, &fx.worktree, &args);
        assert!(out.status.success(), "network {network}: {out:?}");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(!text.contains("read "), "network {network}: {text}");
        assert!(!text.contains("connected"), "network {network}: {text}");
        let made = fx.worktree.join("made");
        assert_eq!(fs::read_to_string(&made).expect("made"), "fixture\n");
        fs::remove_file(made).expect("remove");
    }
    // The socket works outside, so a refusal above came from the sandbox.
    std::os::unix::net::UnixStream::connect(fx.home.join("run/xquad.sock")).expect("connect");
}

/// A run gets its usual temp directory, inside the sandbox and the trace, also
/// when that one cannot be emptied: what is in it is moved aside.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_run_after_a_temp_dir_that_cannot_be_removed() {
    let fx = fixture("deep-temp");
    let script = "[ -z \"$(ls \"$TMPDIR\")\" ] && echo x > \"$TMPDIR/f\" && cat \"$TMPDIR/f\"";
    let run = || {
        // `auto` traces on Linux, unless this test itself runs under a trace.
        let args = ["--no-cache", "--sandbox", "require", "--read-patch"];
        let tool = ["auto", "--", "sh", "-c", script];
        let (output, value) = run_json(&fx, &[&args[..], &tool].concat());
        assert!(output.status.success(), "{value}");
        assert_enforced_sandbox(value["data"]["sandbox"].as_str().unwrap_or(""), &value);
        value["data"]["key"].as_str().expect("key").to_string()
    };
    let key = run();
    let usual = fx.home.join("build/scratch").join(&key);
    fs::create_dir_all(&usual).expect("usual");
    let made = Command::new("sh")
        .args(["-c", &xqua_test_support::deep_tree("555")])
        .env("TMPDIR", &usual)
        .status()
        .expect("sh");
    assert!(made.success());
    assert_eq!(run(), key);
    assert!(!usual.exists());
    let aside = fs::read_dir(fx.home.join("build/scratch"))
        .expect("scratch")
        .map(|entry| entry.expect("entry").file_name().into_string())
        .filter(|name| name.as_ref().is_ok_and(|n| n.starts_with(&key)))
        .count();
    assert_eq!(aside, 1);
    xqua_test_support::unlock(&fx.home.join("build/scratch"));
}

/// An action's tool keeps only the action lock, on purpose: it stays held until
/// the last process of the action is gone, even if `xqua` is killed. Shared
/// build units keep the claim of their store entry in the same way. A file that
/// the caller of `xqua` left open reaches only a tool without a sandbox.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_confined_tool_gets_no_descriptor_of_the_caller() {
    use std::os::unix::fs::MetadataExt;

    const SCRIPT: &str = "import os
found = []
for fd in range(3, 1024):
    try:
        found.append('%d:%d' % (os.fstat(fd).st_dev, os.fstat(fd).st_ino))
    except OSError:
        pass
open('fds', 'w').write('\\n'.join(found))
";
    let id = |path: &Path| {
        let meta = fs::metadata(path).expect("metadata");
        format!("{}:{}", meta.dev(), meta.ino())
    };
    for (sandbox, read_patch) in [("require", "off"), ("require", "auto"), ("off", "off")] {
        let fx = fixture("descriptors");
        let left_open: Vec<PathBuf> = (0..3)
            .map(|n| fx.home.with_file_name(format!("caller-{n}")))
            .collect();
        let files: Vec<fs::File> = left_open
            .iter()
            .map(|path| fs::File::create(path).expect("caller file"))
            .collect();
        let mut command = command(&fx.home, &fx.worktree);
        command.args(["run", "--json", "--in", &fx.session]);
        command.args(["--sandbox", sandbox, "--read-patch", read_patch]);
        command.args(["--", "python3", "-S", "-c", SCRIPT]);
        for file in &files {
            xqua_os::inherit_in_child(&mut command, file);
        }
        let output = command.output().expect("run xqua");
        let case = format!("{sandbox} {read_patch}");
        assert!(output.status.success(), "{case}: {output:?}");
        let text = fs::read_to_string(fx.worktree.join("fds")).expect("fds");
        let found: Vec<&str> = text.lines().collect();
        let locks: Vec<String> = fs::read_dir(fx.home.join("build/actions"))
            .expect("actions")
            .map(|entry| id(&entry.expect("entry").path().join("lock")))
            .collect();
        if sandbox == "off" {
            for path in &left_open {
                assert!(found.contains(&id(path).as_str()), "{case}: {text}");
            }
        } else {
            assert_eq!(found, locks, "{case}: only the action lock");
        }
    }
}

#[test]
fn test_gate_refuses_sandbox_override() {
    let fx = fixture("gate-flag");
    let output = output(
        &fx.home,
        &fx.worktree,
        &[
            "run",
            "--json",
            "--in",
            &fx.session,
            "--gate",
            "check",
            "--sandbox",
            "off",
            "--",
            "true",
        ],
    );
    assert!(!output.status.success());
    let body = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(body.contains("gate.override_forbidden"), "{body}");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_replay_refuses_off_and_open_network() {
    let fx = fixture("replay");
    let (off, off_json) = run_json(&fx, &["--sandbox", "off", "--", "true"]);
    assert!(off.status.success(), "{off_json}");
    assert_eq!(off_json["data"]["sandbox"], "off");
    assert_eq!(off_json["data"]["replayed"], false);

    let (again, again_json) = run_json(&fx, &["--sandbox", "require", "--", "true"]);
    assert!(again.status.success(), "{again_json}");
    assert_eq!(again_json["data"]["replayed"], false);
    assert_enforced_sandbox(
        again_json["data"]["sandbox"].as_str().unwrap_or(""),
        &again_json,
    );

    let (open, open_json) = run_json(
        &fx,
        &["--network", "--sandbox", "require", "--", "true", "net"],
    );
    assert!(open.status.success(), "{open_json}");
    assert_eq!(open_json["data"]["replayed"], false);
    assert_eq!(open_json["data"]["network"], true);
    let (closed, closed_json) = run_json(&fx, &["--sandbox", "require", "--", "true", "net"]);
    assert!(closed.status.success(), "{closed_json}");
    assert_eq!(closed_json["data"]["replayed"], false);
    assert_eq!(closed_json["data"]["network"], false);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
enum HostToolchain {
    Channel(String),
    Path(PathBuf),
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rustup_has_rustc(toolchain: &str) -> bool {
    let Ok(out) = Command::new("rustup")
        .env_remove("RUSTUP_TOOLCHAIN")
        .args(["which", "--toolchain", toolchain, "rustc"])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let resolved = String::from_utf8_lossy(&out.stdout).trim().to_string();
    !resolved.is_empty() && Path::new(&resolved).is_file()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn discover_host_toolchain() -> HostToolchain {
    for var in ["RUST_ENGINE", "RUSTUP_TOOLCHAIN"] {
        if let Ok(value) = std::env::var(var) {
            let trimmed = value.trim();
            if !trimmed.is_empty() && rustup_has_rustc(trimmed) {
                return HostToolchain::Channel(trimmed.to_string());
            }
        }
    }

    if let Ok(out) = Command::new("rustup")
        .env_remove("RUSTUP_TOOLCHAIN")
        .args(["toolchain", "list"])
        .output()
        && out.status.success()
    {
        let mut entries: Vec<(String, bool)> = Vec::new();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some(name) = trimmed.split_whitespace().next() else {
                continue;
            };
            let is_default = trimmed.contains("(default)");
            if !entries.iter().any(|(seen, _)| seen == name) {
                entries.push((name.to_string(), is_default));
            }
        }
        let picked = entries
            .iter()
            .find(|(name, _)| name.starts_with("1.97.1") && rustup_has_rustc(name))
            .or_else(|| {
                entries
                    .iter()
                    .find(|(name, is_default)| *is_default && rustup_has_rustc(name))
            })
            .or_else(|| {
                entries
                    .iter()
                    .find(|(name, _)| name.starts_with("stable") && rustup_has_rustc(name))
            })
            .or_else(|| entries.iter().find(|(name, _)| rustup_has_rustc(name)));
        if let Some((name, _)) = picked {
            return HostToolchain::Channel(name.clone());
        }
    }

    if let Ok(out) = Command::new("rustup")
        .env_remove("RUSTUP_TOOLCHAIN")
        .args(["which", "rustc"])
        .output()
        && out.status.success()
    {
        let rustc = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if let Some(sysroot) = rustc.parent().and_then(Path::parent)
            && sysroot.is_dir()
        {
            return HostToolchain::Path(sysroot.to_path_buf());
        }
    }

    if let Ok(out) = Command::new("rustc").args(["--print", "sysroot"]).output()
        && out.status.success()
    {
        let sysroot = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if sysroot.is_dir() {
            return HostToolchain::Path(sysroot);
        }
    }

    panic!("could not discover an installed host Rust toolchain via RUST_ENGINE, rustup, or PATH");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn adopt_toolchain(home: &Path, ws: &Path) {
    match discover_host_toolchain() {
        HostToolchain::Channel(channel) => {
            xqua(
                home,
                ws,
                &["toolchain", "resolve", "--channel", &channel, "--json"],
            );
        }
        HostToolchain::Path(sysroot) => {
            let escaped = serde_json::to_string(sysroot.to_string_lossy().as_ref())
                .expect("escape sysroot path");
            fs::write(
                ws.join("rust-toolchain.toml"),
                format!("[toolchain]\npath = {escaped}\n"),
            )
            .expect("rust-toolchain.toml");
            xqua(home, ws, &["toolchain", "resolve", "--json"]);
        }
    }
    assert!(ws.join("xqua.lock").is_file(), "xqua.lock must be created");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_build_script_cannot_write_outside_out_dir() {
    let dir = unique("build-script");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch");
    let home = dir.join("home");
    fs::create_dir_all(&home).expect("home");
    fs::write(
        home.join("config.toml"),
        "[jobs]\ncpu = 2\nmem_bytes = 1073741824\nmem_per_job = 268435456\n\n\
         [gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n\n[daemon]\nenabled = false\n\
         [build]\nsandbox = \"require\"\n",
    )
    .expect("config");
    let ws = dir.join("ws");
    let leak = dir.join("leak");
    fs::create_dir_all(ws.join("src")).expect("src");
    let leak_lit = leak.display().to_string();
    fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"leak\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("manifest");
    fs::write(ws.join("src/lib.rs"), "pub fn leak() {}\n").expect("lib");
    fs::write(
        ws.join("build.rs"),
        format!(
            "fn main() {{\n    \
             let err = std::fs::write({leak_lit:?}, b\"no\");\n    \
             assert!(err.is_err(), \"outside write must fail: {{err:?}}\");\n    \
             let out = std::env::var(\"OUT_DIR\").unwrap();\n    \
             std::fs::write(std::path::Path::new(&out).join(\"ok\"), b\"ok\").unwrap();\n\
             }}\n"
        ),
    )
    .expect("build.rs");
    fs::write(ws.join(".gitignore"), "/target\n").expect("gitignore");
    fs::write(
        ws.join("Cargo.lock"),
        "# This file is automatically @generated by Cargo.\n\
         # It is not intended for manual editing.\n\
         version = 4\n\n\
         [[package]]\nname = \"leak\"\nversion = \"0.1.0\"\n",
    )
    .expect("Cargo.lock");
    adopt_toolchain(&home, &ws);
    git(&ws, &["init", "-b", "main", "-q"]);
    git(&ws, &["add", "-A"]);
    git(
        &ws,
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
    let built = output(&home, &ws, &["build", "--json"]);
    assert!(
        built.status.success(),
        "build script containment: {}{}",
        String::from_utf8_lossy(&built.stdout),
        String::from_utf8_lossy(&built.stderr)
    );
    let built_json = json_stdout(&built);
    assert_enforced_sandbox(
        built_json["data"]["receipt"]["sandbox"]
            .as_str()
            .unwrap_or(""),
        &built_json,
    );
    assert!(!leak.exists(), "leak file");
}

/// A single package whose build script is `build_rs`, under
/// `sandbox = "require"`, with an adopted toolchain.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn script_package(dir: &Path, build_rs: &str) -> (PathBuf, PathBuf) {
    let home = dir.join("home");
    fs::create_dir_all(&home).expect("home");
    fs::write(
        home.join("config.toml"),
        "[jobs]\ncpu = 2\nmem_bytes = 1073741824\nmem_per_job = 268435456\n\n\
         [gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n\n[daemon]\nenabled = false\n\
         [build]\nsandbox = \"require\"\n",
    )
    .expect("config");
    let ws = dir.join("ws");
    fs::create_dir_all(ws.join("src")).expect("src");
    fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"scripted\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("manifest");
    fs::write(ws.join("src/lib.rs"), "pub fn scripted() {}\n").expect("lib");
    fs::write(ws.join("build.rs"), build_rs).expect("build.rs");
    fs::write(
        ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"scripted\"\nversion = \"0.1.0\"\n",
    )
    .expect("Cargo.lock");
    adopt_toolchain(&home, &ws);
    (home, ws)
}

/// [`script_package`] with `[build] sandbox = <setting>` and a build script
/// that tries to create the returned file outside its folder.
/// Tracing is off: it runs a script again that touched an outside path, and
/// these tests watch which results the keys alone reuse.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn leaking_package(tag: &str, setting: &str) -> (PathBuf, PathBuf, PathBuf) {
    let dir = unique(tag);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch");
    let leak = dir.join("leak");
    let (home, ws) = script_package(
        &dir,
        &format!(
            "fn main() {{ println!(\"cargo:rerun-if-changed=build.rs\"); \
             let _ = std::fs::write({:?}, b\"out\"); }}\n",
            leak.display().to_string()
        ),
    );
    let config = home.join("config.toml");
    let text = fs::read_to_string(&config).expect("config");
    let text = text.replace(
        "sandbox = \"require\"",
        &format!("sandbox = \"{setting}\"\nread_patch = \"off\""),
    );
    fs::write(&config, text).expect("config");
    // A binary for `exec` and `prove`.
    fs::write(ws.join("src/main.rs"), "fn main() {}\n").expect("main");
    fs::write(ws.join("xqua.toml"), PROVE_TARGET).expect("xqua.toml");
    // Results of files written in the last moment are not reused.
    std::thread::sleep(std::time::Duration::from_millis(1200));
    (home, ws, leak)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
const PROVE_TARGET: &str = "[workspace]\nschema = 1\nname = \"scripted\"\nmembers = []\n\n\
     [[prove.sim]]\nname = \"empty\"\nkind = \"workspace\"\npackage = \"scripted\"\n\
     target_kind = \"bin\"\ntarget = \"scripted\"\nseeds = 1\nticks = 1\nnodes = 1\n\
     check_determinism = false\n";

/// Run `args`; returns the payload and whether the script left its folder.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run_leaking(home: &Path, ws: &Path, leak: &Path, args: &[&str]) -> (Value, bool) {
    let _ = fs::remove_file(leak);
    let mut argv = args.to_vec();
    argv.push("--json");
    let data = json_stdout(&xqua(home, ws, &argv))["data"].clone();
    (data, leak.exists())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn unit_keys(data: &Value) -> Vec<String> {
    let units = data["receipt"]["units"].as_array().expect("units");
    units
        .iter()
        .map(|unit| unit["key"].as_str().expect("key").to_string())
        .collect()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_sandbox_require_confines_the_build_over_the_setting() {
    for sub in ["build", "check"] {
        let (home, ws, leak) = leaking_package(&format!("flag-require-{sub}"), "off");
        let (open, leaked) = run_leaking(&home, &ws, &leak, &[sub]);
        assert_eq!(open["receipt"]["sandbox"], "off", "{sub}: {open}");
        assert!(leaked, "{sub}: the setting leaves the script unconfined");

        // The unconfined results above are current, and still not reused.
        let require = [sub, "--sandbox", "require"];
        let (confined, leaked) = run_leaking(&home, &ws, &leak, &require);
        assert!(!leaked, "{sub}: the script wrote outside its folder");
        let label = confined["receipt"]["sandbox"].as_str().unwrap_or("");
        assert_enforced_sandbox(label, &confined);
        assert_eq!(confined["executed"], confined["units"], "{sub}: {confined}");

        let (again, _) = run_leaking(&home, &ws, &leak, &require);
        assert_eq!(again["executed"], 0, "{sub}: {again}");
    }
}

/// `exec`, `fix`, and `prove` report no units, so a build or check with the
/// same option shows which keys their results went under.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_sandbox_require_of_exec_fix_and_prove_keeps_its_own_results() {
    for (args, twin) in [
        (&["exec"][..], "build"),
        (&["fix", "--machine-applicable"][..], "check"),
        (&["prove", "sim"][..], "build"),
    ] {
        let sub = args[0];
        let (home, ws, leak) = leaking_package(&format!("flag-own-{sub}"), "off");
        let (_, leaked) = run_leaking(&home, &ws, &leak, &[twin]);
        assert!(leaked, "{sub}: the setting leaves the script unconfined");

        let require = [args, &["--sandbox", "require"]].concat();
        let (_, leaked) = run_leaking(&home, &ws, &leak, &require);
        assert!(!leaked, "{sub}: the script wrote outside its folder");

        let (same, _) = run_leaking(&home, &ws, &leak, &[twin, "--sandbox", "require"]);
        assert_eq!(same["executed"], 0, "{sub}: {same}");
    }
}

/// Set `[prove] sandbox` in the home config, or in the workspace's
/// `xqua.toml`, which can only tighten it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn set_prove_sandbox(file: &Path, mode: &str) {
    let text = fs::read_to_string(file).expect("config");
    fs::write(file, format!("{text}\n[prove]\nsandbox = \"{mode}\"\n")).expect("config");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_prove_sandbox_setting_keeps_its_own_results() {
    for in_workspace in [false, true] {
        let place = if in_workspace { "ws" } else { "home" };
        let file = |home: &Path, ws: &Path| {
            if in_workspace {
                ws.join("xqua.toml")
            } else {
                home.join("config.toml")
            }
        };

        // A build under `require` takes nothing from an open `prove`. A repository
        // cannot open one.
        let (home, ws, leak) = leaking_package(&format!("prove-off-{place}"), "require");
        set_prove_sandbox(&file(&home, &ws), "off");
        let (_, leaked) = run_leaking(&home, &ws, &leak, &["prove", "sim"]);
        assert_eq!(leaked, !in_workspace, "{place}");
        if in_workspace {
            let note = xqua(&home, &ws, &["prove", "sim"]).stderr;
            let note = String::from_utf8_lossy(&note).into_owned();
            assert!(
                note.contains("asks for [prove] sandbox = \"off\""),
                "{note}"
            );
            let off = ["prove", "sim", "--sandbox", "off"];
            let (_, leaked) = run_leaking(&home, &ws, &leak, &off);
            assert!(leaked, "the user can open it");
        }
        let (built, leaked) = run_leaking(&home, &ws, &leak, &["build"]);
        assert!(!leaked, "{place}: the build is confined");
        assert_eq!(built["executed"], built["units"], "{place}: {built}");

        // A `prove` under `require` takes nothing from an open build.
        let (home, ws, leak) = leaking_package(&format!("prove-require-{place}"), "off");
        set_prove_sandbox(&file(&home, &ws), "require");
        let (_, leaked) = run_leaking(&home, &ws, &leak, &["build"]);
        assert!(leaked, "{place}: the setting leaves the script unconfined");
        let (_, leaked) = run_leaking(&home, &ws, &leak, &["prove", "sim"]);
        assert!(!leaked, "{place}: prove confines the script");
        let require = ["build", "--sandbox", "require"];
        let (same, _) = run_leaking(&home, &ws, &leak, &require);
        assert_eq!(same["executed"], 0, "{place}: {same}");
    }
}

/// The command of a gate keeps the rule its evidence was made with: `xqua.toml`
/// replaces the home setting. Elsewhere it can only tighten it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_prove_in_a_gate_command_keeps_the_sandbox_of_the_repository() {
    let (home, ws, leak) = leaking_package("prove-gate-command", "auto");
    set_prove_sandbox(&ws.join("xqua.toml"), "off");
    // A gate reads only a committed `xqua.toml`.
    fs::write(ws.join(".gitignore"), "/target\n").expect("gitignore");
    common::git(&ws, &["init", "-q", "-b", "main"]);
    common::commit_all(&ws, "init");
    for in_gate in [false, true] {
        let _ = fs::remove_file(&leak);
        let mut prove = command(&home, &ws);
        prove.args(["prove", "sim", "--json"]);
        prove.env_remove("XQUA_GATE_COMMAND");
        if in_gate {
            prove.env("XQUA_GATE_COMMAND", "1");
        }
        let out = prove.output().expect("run xqua");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{in_gate}: {stderr}");
        assert_eq!(leak.exists(), in_gate, "{stderr}");
        let note = stderr.contains("asks for [prove] sandbox = \"off\"");
        assert_eq!(note, !in_gate, "{stderr}");
    }
}

/// Equal settings, by default or by name, leave the keys of `prove` as they
/// were: it shares the results of a plain build.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_prove_shares_build_results_when_the_settings_are_equal() {
    for (build, prove) in [("auto", None), ("require", Some("require"))] {
        let (home, ws, leak) = leaking_package(&format!("prove-same-{build}"), build);
        if let Some(mode) = prove {
            set_prove_sandbox(&home.join("config.toml"), mode);
        }
        run_leaking(&home, &ws, &leak, &["prove", "sim"]);
        let (built, _) = run_leaking(&home, &ws, &leak, &["build"]);
        assert_eq!(built["executed"], 0, "{build}: {built}");
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_sandbox_off_opens_only_its_own_build() {
    for sub in ["build", "check"] {
        let (home, ws, leak) = leaking_package(&format!("flag-off-{sub}"), "auto");
        let (first, leaked) = run_leaking(&home, &ws, &leak, &[sub]);
        assert!(!leaked, "{sub}: the default confines the script");
        let label = first["receipt"]["sandbox"].as_str().unwrap_or("");
        assert_enforced_sandbox(label, &first);
        // Naming the configured mode changes no key.
        let (same, _) = run_leaking(&home, &ws, &leak, &[sub, "--sandbox", "auto"]);
        assert_eq!(same["executed"], 0, "{sub}: {same}");

        let (open, leaked) = run_leaking(&home, &ws, &leak, &[sub, "--sandbox=off"]);
        assert!(leaked, "{sub}: --sandbox off does not confine");
        assert_eq!(open["receipt"]["sandbox"], "off", "{sub}: {open}");

        // A later run without the option takes nothing from the open one.
        let (last, leaked) = run_leaking(&home, &ws, &leak, &[sub]);
        assert!(!leaked, "{sub}: confined again");
        assert_eq!(unit_keys(&last), unit_keys(&first), "{sub}");
        let open_keys = unit_keys(&open);
        assert!(
            unit_keys(&last).iter().all(|key| !open_keys.contains(key)),
            "{sub}: {open}"
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_sandbox_of_a_test_run_never_weakens_its_build() {
    let (home, ws, leak) = leaking_package("flag-test-off", "auto");
    let (data, leaked) = run_leaking(&home, &ws, &leak, &["test", "--sandbox", "off"]);
    assert!(!leaked, "the build stays confined");
    let label = data["receipt"]["sandbox"].as_str().unwrap_or("");
    assert_enforced_sandbox(label, &data);
    assert_eq!(data["tests"]["sandbox"], "off", "{data}");

    let (home, ws, leak) = leaking_package("flag-test-require", "off");
    let (data, leaked) = run_leaking(&home, &ws, &leak, &["test", "--sandbox", "require"]);
    assert!(!leaked, "require confines the build too");
    for label in [&data["receipt"]["sandbox"], &data["tests"]["sandbox"]] {
        assert_enforced_sandbox(label.as_str().unwrap_or(""), &data);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_via_cargo_refuses_a_sandbox_other_than_the_setting() {
    let (home, ws, leak) = leaking_package("flag-cargo", "off");
    let refused = output(
        &home,
        &ws,
        &["build", "--via", "cargo", "--sandbox", "require", "--json"],
    );
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    let body = json_stdout(&refused);
    assert_eq!(body["error"]["code"], "conformance.unsupported", "{body}");
    assert!(!leak.exists(), "nothing ran");
}

/// A build script formats code the way `bindgen` does: `RUSTFMT` first, then
/// `rustfmt` on `PATH`. The rustup proxy on `PATH` lives in the cargo home,
/// which stays closed, so `RUSTFMT` has to name the toolchain's own binary.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_build_script_runs_toolchain_rustfmt_while_cargo_home_and_ssh_stay_denied() {
    let dir = unique("script-rustfmt");
    let _ = fs::remove_dir_all(&dir);
    let user_home = dir.join("user-home");
    let secrets = [
        user_home.join(".ssh/id_ed25519"),
        user_home.join(".cargo/credentials.toml"),
    ];
    for secret in &secrets {
        fs::create_dir_all(secret.parent().unwrap()).expect("secret dir");
        fs::write(secret, "secret\n").expect("secret");
    }
    let proxy = user_home.join(".cargo/bin/rustfmt");
    fs::create_dir_all(proxy.parent().unwrap()).expect("proxy dir");
    fs::copy("/bin/sh", &proxy).expect("proxy");
    let build_rs = format!(
        r##"use std::io::Write;
use std::process::{{Command, Stdio}};
fn main() {{
    let proxy = Command::new({proxy:?}).args(["-c", "exit 0"]).status();
    assert!(proxy.is_err(), "the cargo home proxy must stay denied: {{proxy:?}}");
    for secret in {secrets:?} {{
        let read = std::fs::read(secret);
        assert!(read.is_err(), "{{secret}} must stay unreadable");
    }}
    let rustfmt = std::env::var("RUSTFMT").unwrap_or_else(|_| {proxy:?}.to_string());
    let mut child = Command::new(&rustfmt)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run {{rustfmt}}: {{e}}"));
    child.stdin.take().unwrap().write_all(b"# [ link_name = \"x\" ] fn  f( ) {{ }}").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{{rustfmt}}: {{out:?}}");
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.starts_with("#[link_name = \"x\"]\nfn f() {{}}"), "{{text}}");
}}
"##,
        proxy = proxy.to_str().unwrap(),
        secrets = secrets.each_ref().map(|p| p.to_str().unwrap()),
    );
    let (home, ws) = script_package(&dir, &build_rs);
    // rustfmt searches upward for its config and must stop inside the package.
    fs::write(ws.join("rustfmt.toml"), "").expect("rustfmt.toml");
    // The rustup home must stay reachable once `HOME` moves.
    let rustup_home = std::env::var("RUSTUP_HOME")
        .unwrap_or_else(|_| format!("{}/.rustup", std::env::var("HOME").expect("HOME")));
    let built = command(&home, &ws)
        .args(["build", "--json"])
        .env("HOME", &user_home)
        .env("RUSTUP_HOME", rustup_home)
        .env("CARGO_HOME", user_home.join(".cargo"))
        .env("RUSTFMT", &proxy)
        .output()
        .expect("run xqua");
    assert!(
        built.status.success(),
        "{}{}",
        String::from_utf8_lossy(&built.stdout),
        String::from_utf8_lossy(&built.stderr)
    );
    let body = json_stdout(&built);
    assert_enforced_sandbox(
        body["data"]["receipt"]["sandbox"].as_str().unwrap_or(""),
        &body,
    );
}

/// An SDK below `$HOME/.*` stays closed to the build script, and the build
/// says so: with the variable and the path, only when the script fails, and in
/// the receipt either way.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_dropped_sdk_root_is_reported_and_stays_denied() {
    let dir = unique("dropped-sdk");
    let _ = fs::remove_dir_all(&dir);
    let user_home = dir.join("user-home");
    let clang = user_home.join(".sdk/ndk/bin/clang");
    fs::create_dir_all(clang.parent().unwrap()).expect("sdk");
    fs::copy("/bin/sh", &clang).expect("clang");
    let build_rs = r#"fn main() {
    println!("cargo:rerun-if-changed=mode");
    let cc = std::env::var("CC").unwrap();
    let run = std::process::Command::new(&cc).args(["-c", "exit 0"]).status();
    assert!(run.is_err(), "the hidden SDK must stay denied: {run:?}");
    if std::fs::read_to_string("mode").unwrap() == "fail" {
        panic!("{cc}: {run:?}");
    }
}
"#;
    let (home, ws) = script_package(&dir, build_rs);
    let rustup_home = std::env::var("RUSTUP_HOME")
        .unwrap_or_else(|_| format!("{}/.rustup", std::env::var("HOME").expect("HOME")));
    let build = |mode: &str| {
        fs::write(ws.join("mode"), mode).expect("mode");
        let out = command(&home, &ws)
            .args(["build", "--json"])
            .env("HOME", &user_home)
            .env("RUSTUP_HOME", &rustup_home)
            .env("CC", &clang)
            .output()
            .expect("run xqua");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.success(), json_stdout(&out), stderr)
    };
    let root = fs::canonicalize(user_home.join(".sdk/ndk")).expect("canonical root");
    let expected = serde_json::json!([
        {"variable": "CC", "path": root.to_str().unwrap(), "reason": "hidden_home"}
    ]);
    let dropped = |body: &Value| {
        body["data"]["receipt"]["units"]
            .as_array()
            .unwrap_or_else(|| panic!("units: {body}"))
            .iter()
            .find(|unit| unit["kind"] == "run")
            .unwrap_or_else(|| panic!("run unit: {body}"))["sandbox_dropped_roots"]
            .clone()
    };

    let (ok, body, stderr) = build("fail");
    assert!(!ok, "{body}");
    assert_eq!(dropped(&body), expected, "{body}");
    let note = format!("the sandbox denies {} (from CC)", root.display());
    assert!(stderr.contains(&note), "{stderr}");

    let (ok, body, stderr) = build("pass");
    assert!(ok, "{body}{stderr}");
    assert_eq!(dropped(&body), expected, "{body}");
    assert!(!stderr.contains("the sandbox denies"), "{stderr}");
}

/// A tracked directory may hold links to directories, as the
/// `/usr/lib/x86_64-linux-gnu` that `pkg-config` scripts search does. They are
/// followed, so a change behind the link causes a rebuild, and an unhashable
/// input is named. A search folder follows only links to files.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_directory_link_in_a_tracked_directory_is_hashed_and_named_on_error() {
    use std::os::unix::fs::symlink;
    let dir = unique("dir-link");
    let _ = fs::remove_dir_all(&dir);
    let (home, ws) = script_package(
        &dir,
        r#"fn main() {
    println!("cargo:rerun-if-changed=assets");
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo:rustc-link-search=native={dir}/native");
}
"#,
    );
    fs::create_dir_all(ws.join("assets")).expect("assets");
    fs::create_dir_all(ws.join("shared/icons")).expect("shared");
    fs::write(ws.join("shared/icons/a.svg"), "one").expect("icon");
    symlink("../shared", ws.join("assets/shared")).expect("link");
    fs::create_dir_all(ws.join("native")).expect("native");
    fs::create_dir_all(ws.join("versions/1")).expect("versions");
    fs::write(ws.join("versions/1/data"), "one").expect("data");
    symlink("../versions/1", ws.join("native/current")).expect("link");
    symlink("../versions/1/data", ws.join("native/libdata.so")).expect("link");
    fs::write(ws.join("versions/1/other"), "one").expect("other");
    // Whether the build script and the library were executed.
    let build = || {
        std::thread::sleep(std::time::Duration::from_millis(1200));
        let body = json_stdout(&xqua(&home, &ws, &["build", "--json"]));
        let units = body["data"]["receipt"]["units"].as_array().expect("units");
        ["run", "lib"].map(|kind| {
            let unit = units.iter().find(|unit| unit["kind"] == kind);
            !unit.expect("unit")["fresh"].as_bool().expect("fresh")
        })
    };
    assert_eq!(build(), [true, true]);
    assert_eq!(build(), [false, false], "unchanged targets must stay fresh");
    fs::write(ws.join("shared/icons/a.svg"), "two").expect("icon");
    assert!(build()[0], "a change behind the link must rerun the script");
    fs::write(ws.join("versions/1/other"), "two").expect("other");
    assert_eq!(build(), [false, false], "no library is searched below it");
    fs::write(ws.join("versions/1/data"), "two").expect("data");
    assert_eq!(build(), [false, true], "only the library searches `native`");

    symlink("looped", ws.join("assets/looped")).expect("looped link");
    let failed = output(&home, &ws, &["build", "--json"]);
    assert_eq!(failed.status.code(), Some(2));
    let text = String::from_utf8_lossy(&failed.stdout).into_owned();
    for part in ["engine.hash", "scripted 0.1.0 (", "assets/looped: "] {
        assert!(text.contains(part), "missing {part:?}: {text}");
    }
}

/// `cxx-build` links the package directory into `OUT_DIR`. The link is part of
/// the output, but the target directory behind it is not.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_link_to_the_package_in_out_dir_stays_fresh() {
    use std::os::unix::fs::symlink;
    let dir = unique("out-dir-link");
    let _ = fs::remove_dir_all(&dir);
    let (home, ws) = script_package(
        &dir,
        r#"fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let link = out.join("crate/me");
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(std::env::var("CARGO_MANIFEST_DIR").unwrap(), &link).unwrap();
}
"#,
    );
    let build = || {
        std::thread::sleep(std::time::Duration::from_millis(1200));
        json_stdout(&xqua(&home, &ws, &["build", "--json"]))["data"]["receipt"]["units"].take()
    };
    let stale = |units: &Value| {
        let units = units.as_array().expect("units");
        units.iter().filter(|unit| unit["fresh"] != true).count()
    };
    assert_ne!(stale(&build()), 0);
    for _ in 0..2 {
        let units = build();
        assert_eq!(stale(&units), 0, "{units:#}");
    }
    let mut stack = vec![home.clone(), ws.clone()];
    let mut link = None;
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read_dir").flatten() {
            if entry.file_type().expect("type").is_dir() {
                stack.push(entry.path());
            } else if entry.path().ends_with("crate/me") {
                link = Some(entry.path());
            }
        }
    }
    let link = link.expect("the link in OUT_DIR");
    let parent = link.parent().unwrap();
    let mut mode = fs::metadata(parent).expect("mode").permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut mode, 0o755);
    fs::set_permissions(parent, mode).expect("writable");
    fs::remove_file(&link).expect("remove link");
    symlink(ws.join("src"), &link).expect("retarget");
    let units = build();
    assert_ne!(
        stale(&units),
        0,
        "a retargeted link must be noticed: {units:#}"
    );
}

/// A dependency links `prebuilt/` into its `OUT_DIR` and declares it. Every way
/// a dependent can read through that link, or a regular file beside it, has to
/// notice a change. Both read patch modes run: a patch leaves out the engine
/// directories, so the keys have to notice a regular file in either mode.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_change_behind_a_link_in_out_dir_reaches_dependents() {
    for read_patch in ["off", "auto"] {
        check_out_dir_dependents(read_patch);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn check_out_dir_dependents(read_patch: &str) {
    let dir = unique(&format!("out-dir-dependents-{read_patch}"));
    let _ = fs::remove_dir_all(&dir);
    let (home, ws) = script_package(&dir, "fn main() {}\n");
    fs::remove_dir_all(ws.join("src")).expect("src");
    fs::remove_file(ws.join("build.rs")).expect("build.rs");
    let link_and = |rest: &str| {
        format!(
            r#"use std::{{env::var, fs, os::unix::fs::symlink}};
fn main() {{
    let out = var("OUT_DIR").unwrap();
    let dir = var("CARGO_MANIFEST_DIR").unwrap();
    {rest}
}}
"#
        )
    };
    let files = [
        (
            "Cargo.toml",
            "[workspace]\nmembers = [\"foo-sys\", \"mid-sys\", \"direct\", \"helper\", \"relay\", \"app\"]\nresolver = \"2\"\n"
                .to_string(),
        ),
        (
            "Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"direct\",\n \"foo-sys\",\n \"mid-sys\",\n \"relay\",\n]\n\n\
             [[package]]\nname = \"direct\"\nversion = \"0.1.0\"\n\n\
             [[package]]\nname = \"foo-sys\"\nversion = \"0.1.0\"\n\n\
             [[package]]\nname = \"helper\"\nversion = \"0.1.0\"\n\n\
             [[package]]\nname = \"mid-sys\"\nversion = \"0.1.0\"\ndependencies = [\n \"foo-sys\",\n]\n\n\
             [[package]]\nname = \"relay\"\nversion = \"0.1.0\"\ndependencies = [\n \"helper\",\n]\n"
                .to_string(),
        ),
        (
            "foo-sys/Cargo.toml",
            "[package]\nname = \"foo-sys\"\nversion = \"0.1.0\"\nedition = \"2021\"\nlinks = \"foo\"\n"
                .to_string(),
        ),
        (
            "foo-sys/build.rs",
            link_and(
                r#"println!("cargo:rerun-if-changed=prebuilt");
    let _ = fs::remove_file(format!("{out}/libs"));
    symlink(format!("{dir}/prebuilt"), format!("{out}/libs")).unwrap();
    println!("cargo:rerun-if-changed=objects");
    let _ = fs::remove_file(format!("{out}/objects"));
    symlink(format!("{dir}/objects"), format!("{out}/objects")).unwrap();
    fs::copy(format!("{dir}/prebuilt/copied"), format!("{out}/copied")).unwrap();
    println!("cargo:rustc-link-search=native={out}/libs");
    println!("cargo:rustc-link-lib=static:-bundle=foo");
    println!("cargo:out={out}");"#,
            ),
        ),
        (
            "foo-sys/src/lib.rs",
            "pub const INCLUDED: &str = include_str!(concat!(env!(\"OUT_DIR\"), \"/libs/include\"));\n\
             extern \"C\" { fn foo() -> i32; }\npub fn native() -> i32 { unsafe { foo() } }\n"
                .to_string(),
        ),
        // Links into the `OUT_DIR` of `foo-sys` and passes that on.
        (
            "mid-sys/Cargo.toml",
            "[package]\nname = \"mid-sys\"\nversion = \"0.1.0\"\nedition = \"2021\"\nlinks = \"mid\"\n\
             [dependencies]\nfoo-sys = { path = \"../foo-sys\" }\n"
                .to_string(),
        ),
        (
            "mid-sys/build.rs",
            link_and(
                r#"let _ = dir;
    println!("cargo:rerun-if-changed=build.rs");
    let _ = fs::remove_file(format!("{out}/foo"));
    symlink(var("DEP_FOO_OUT").unwrap(), format!("{out}/foo")).unwrap();
    println!("cargo:out={out}");"#,
            ),
        ),
        ("mid-sys/src/lib.rs", String::new()),
        // Declares only its script, but searches the directory natively.
        (
            "direct/Cargo.toml",
            "[package]\nname = \"direct\"\nversion = \"0.1.0\"\nedition = \"2021\"\n".to_string(),
        ),
        (
            "direct/build.rs",
            link_and(
                r#"println!("cargo:rerun-if-changed=build.rs");
    let _ = fs::remove_file(format!("{out}/libs"));
    symlink(format!("{dir}/prebuilt"), format!("{out}/libs")).unwrap();
    println!("cargo:rustc-link-search=native={out}/libs");
    println!("cargo:rustc-link-lib=static:-bundle=bar");"#,
            ),
        ),
        (
            "direct/src/lib.rs",
            "extern \"C\" { fn bar() -> i32; }\npub fn native() -> i32 { unsafe { bar() } }\n"
                .to_string(),
        ),
        // A build-dependency that hands out its `OUT_DIR` as a path.
        (
            "helper/Cargo.toml",
            "[package]\nname = \"helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n".to_string(),
        ),
        (
            "helper/build.rs",
            link_and(
                r#"println!("cargo:rerun-if-changed=prebuilt");
    let _ = fs::remove_file(format!("{out}/libs"));
    symlink(format!("{dir}/prebuilt"), format!("{out}/libs")).unwrap();
    for name in ["file", "passed"] {
        fs::copy(format!("{dir}/prebuilt/{name}"), format!("{out}/{name}")).unwrap();
    }"#,
            ),
        ),
        (
            "helper/src/lib.rs",
            "pub fn dir() -> &'static str { env!(\"OUT_DIR\") }\n".to_string(),
        ),
        // Passes that path on without an output of its own.
        (
            "relay/Cargo.toml",
            "[package]\nname = \"relay\"\nversion = \"0.1.0\"\nedition = \"2021\"\nlinks = \"relay\"\n\
             [build-dependencies]\nhelper = { path = \"../helper\" }\n"
                .to_string(),
        ),
        (
            "relay/build.rs",
            r#"fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:out={}", helper::dir());
    for (name, file) in [("BEHIND", "libs/behind"), ("FILE", "file")] {
        let value = std::fs::read_to_string(format!("{}/{file}", helper::dir())).unwrap();
        println!("cargo:rustc-env={name}={value}");
    }
}
"#
            .to_string(),
        ),
        (
            "relay/src/lib.rs",
            "pub const READ: [&str; 2] = [env!(\"BEHIND\"), env!(\"FILE\")];\n".to_string(),
        ),
        (
            "app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\n\
             foo-sys = { path = \"../foo-sys\" }\nmid-sys = { path = \"../mid-sys\" }\ndirect = { path = \"../direct\" }\nrelay = { path = \"../relay\" }\n"
                .to_string(),
        ),
        (
            "app/build.rs",
            r#"fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let foo = std::env::var("DEP_FOO_OUT").unwrap();
    let mid = std::env::var("DEP_MID_OUT").unwrap();
    let helper = std::env::var("DEP_RELAY_OUT").unwrap();
    for (name, path) in [
        ("LINKED", format!("{foo}/libs/linked")),
        ("COPIED", format!("{foo}/copied")),
        ("NESTED", format!("{mid}/foo/libs/nested")),
        ("PASSED", format!("{helper}/passed")),
        ("ONWARD", format!("{helper}/libs/onward")),
    ] {
        let value = std::fs::read_to_string(path).unwrap();
        println!("cargo:rustc-env={name}={value}");
    }
    println!("cargo:rustc-link-arg-bins={foo}/objects/arg.o");
}
"#
            .to_string(),
        ),
        (
            "app/src/main.rs",
            r#"extern "C" { fn arg() -> i32; }
fn main() {
    let arg = unsafe { arg() };
    let [behind, file] = relay::READ;
    print!(
        "lib={} arg={arg} include={} linked={} copied={} nested={} direct={} \
         behind={behind} file={file} passed={} onward={}",
        foo_sys::native(), foo_sys::INCLUDED, env!("LINKED"), env!("COPIED"), env!("NESTED"),
        direct::native(), env!("PASSED"), env!("ONWARD"),
    );
}
"#
            .to_string(),
        ),
    ];
    for (name, text) in files {
        let path = ws.join(name);
        fs::create_dir_all(path.parent().unwrap()).expect("dir");
        fs::write(path, text).expect("write");
    }
    let run = |program: &str, args: &[&str], cwd: &Path| {
        let status = Command::new(program).args(args).current_dir(cwd).status();
        assert!(status.expect(program).success(), "{program} {args:?}");
    };
    // One input: a file of `foo-sys` or `helper`, or `libbar.a` of `direct`.
    let write = |name: &str, value: u32| {
        let package = match name {
            "direct" => "direct",
            "behind" | "file" | "passed" | "onward" => "helper",
            _ => "foo-sys",
        };
        let sub = if name == "arg" { "objects" } else { "prebuilt" };
        let dir = ws.join(package).join(sub);
        fs::create_dir_all(&dir).expect("prebuilt");
        let symbol = match name {
            "lib" => "foo",
            "direct" => "bar",
            "arg" => "arg",
            _ => return fs::write(dir.join(name), value.to_string()).expect("value"),
        };
        let source = ws.join(format!("{symbol}.c"));
        let object = if name == "arg" {
            dir.join("arg.o")
        } else {
            ws.join(format!("{symbol}.o"))
        };
        let code = format!("int {symbol}(void) {{ return {value}; }}\n");
        fs::write(&source, code).expect("c");
        let object = object.to_str().expect("utf-8");
        let source = source.to_str().expect("utf-8");
        run("cc", &["-c", source, "-o", object], &dir);
        if name != "arg" {
            let archive = format!("lib{symbol}.a");
            let _ = fs::remove_file(dir.join(&archive));
            run("ar", &["rcs", &archive, object], &dir);
        }
    };
    let build = || {
        std::thread::sleep(std::time::Duration::from_millis(1200));
        xqua(&home, &ws, &["build", "--read-patch", read_patch, "--json"])
    };
    let mut want = [
        "lib", "arg", "include", "linked", "copied", "nested", "direct", "behind", "file",
        "passed", "onward",
    ]
    .map(|name| (name, 1));
    let check = |want: &[(&str, u32)], what: &str| {
        let out = Command::new(ws.join("target/debug/app")).output();
        let printed = String::from_utf8_lossy(&out.expect("app").stdout).into_owned();
        let want: Vec<String> = want.iter().map(|(k, v)| format!("{k}={v}")).collect();
        assert_eq!(printed, want.join(" "), "{what}");
    };
    for (name, value) in want {
        write(name, value);
    }
    build();
    check(&want, "first build");
    let units = json_stdout(&build())["data"]["receipt"]["units"].take();
    let units = units.as_array().expect("units");
    assert!(units.iter().all(|unit| unit["fresh"] == true), "{units:#?}");
    // One file at a time, so that no other change can hide a stale one.
    let mut stale = Vec::new();
    for (name, value) in &mut want {
        *value = 2;
        write(name, 2);
        build();
        let out = Command::new(ws.join("target/debug/app")).output();
        let printed = String::from_utf8_lossy(&out.expect("app").stdout).into_owned();
        if !printed.contains(&format!("{name}=2")) {
            stale.push(*name);
        }
    }
    assert!(
        stale.is_empty(),
        "stale after a change (read patch {read_patch}): {stale:?}"
    );
    // Units restored from the shared store are keyed the same way.
    want[1].1 = 1;
    write("arg", 1);
    fs::remove_dir_all(home.join("build/engine")).expect("engine dirs");
    build();
    check(&want, "restored units");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rustup_tool_exists(toolchain: &str, tool: &str) -> bool {
    let Ok(output) = Command::new("rustup")
        .env_remove("RUSTUP_TOOLCHAIN")
        .args(["which", "--toolchain", toolchain, tool])
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let resolved = String::from_utf8_lossy(&output.stdout).trim().to_string();
    !resolved.is_empty() && PathBuf::from(&resolved).is_file()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn discover_cargo_fmt_toolchain() -> Option<String> {
    let output = Command::new("rustup")
        .env_remove("RUSTUP_TOOLCHAIN")
        .args(["toolchain", "list"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let mut candidates = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Some(name) = line.split(" (").next().map(str::trim) else {
            continue;
        };
        if name.is_empty() || candidates.iter().any(|seen| seen == name) {
            continue;
        }
        if rustup_tool_exists(name, "cargo-fmt") && rustup_tool_exists(name, "rustfmt") {
            candidates.push(name.to_string());
        }
    }
    candidates
        .iter()
        .find(|tc| tc.contains("nightly"))
        .or_else(|| candidates.first())
        .cloned()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_run_cargo_fmt_under_sandbox_require() {
    let Some(toolchain) = discover_cargo_fmt_toolchain() else {
        return;
    };
    let fx = fixture("cargo-fmt-sandbox");
    fs::create_dir_all(fx.worktree.join("src")).expect("src");
    fs::write(
        fx.worktree.join("Cargo.toml"),
        "[package]\nname = \"fmtcheck\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("manifest");
    fs::write(
        fx.worktree.join("src/lib.rs"),
        "pub fn greet() -> &'static str {\n    \"ok\"\n}\n",
    )
    .expect("lib.rs");

    // 1. Ambient RUSTUP_TOOLCHAIN=<toolchain>
    let ambient = command(&fx.home, &fx.worktree)
        .env("RUSTUP_TOOLCHAIN", &toolchain)
        .args([
            "run",
            "--json",
            "--in",
            &fx.session,
            "--sandbox",
            "require",
            "--",
            "cargo",
            "fmt",
            "--all",
            "--",
            "--check",
        ])
        .output()
        .expect("run ambient cargo fmt");
    assert!(
        ambient.status.success(),
        "ambient RUSTUP_TOOLCHAIN={toolchain} cargo fmt failed: {}{}",
        String::from_utf8_lossy(&ambient.stdout),
        String::from_utf8_lossy(&ambient.stderr)
    );
    let ambient_json = json_stdout(&ambient);
    assert_enforced_sandbox(
        ambient_json["data"]["sandbox"].as_str().unwrap_or(""),
        &ambient_json,
    );

    // 2. Declared --env RUSTUP_TOOLCHAIN=<toolchain> (ambient removed)
    let declared_env = format!("RUSTUP_TOOLCHAIN={toolchain}");
    let declared = command(&fx.home, &fx.worktree)
        .env_remove("RUSTUP_TOOLCHAIN")
        .args([
            "run",
            "--json",
            "--in",
            &fx.session,
            "--sandbox",
            "require",
            "--env",
            &declared_env,
            "--",
            "cargo",
            "fmt",
            "--all",
            "--",
            "--check",
        ])
        .output()
        .expect("run declared cargo fmt");
    assert!(
        declared.status.success(),
        "declared --env RUSTUP_TOOLCHAIN={toolchain} cargo fmt failed: {}{}",
        String::from_utf8_lossy(&declared.stdout),
        String::from_utf8_lossy(&declared.stderr)
    );
    let declared_json = json_stdout(&declared);
    assert_enforced_sandbox(
        declared_json["data"]["sandbox"].as_str().unwrap_or(""),
        &declared_json,
    );

    // 3. Prove ~/.cargo (or a .cargo sibling proxy dir) remains unreadable under the sandbox
    let cargo_bin = std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".cargo/bin"))
        .filter(|p| p.is_dir());
    if let Some(cargo_bin) = cargo_bin {
        let probe = format!("ls {:?}", cargo_bin.display());
        let (denied, denied_json) =
            run_json(&fx, &["--sandbox", "require", "--", "sh", "-c", &probe]);
        assert!(
            !denied.status.success(),
            "~/.cargo/bin must remain unreadable under sandbox: {denied_json}"
        );
    }
}

#[cfg(target_os = "macos")]
fn discover_rustc() -> PathBuf {
    match discover_host_toolchain() {
        HostToolchain::Channel(channel) => {
            let out = Command::new("rustup")
                .env_remove("RUSTUP_TOOLCHAIN")
                .args(["which", "--toolchain", &channel, "rustc"])
                .output()
                .expect("rustup which rustc");
            assert!(out.status.success(), "rustup which rustc failed");
            PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())
        }
        HostToolchain::Path(sysroot) => sysroot.join("bin").join("rustc"),
    }
}

#[cfg(target_os = "macos")]
#[test]
fn test_macos_seatbelt_preserves_dyld_env_in_non_sip_binary() {
    let fx = fixture("macos-dyld");
    let src = fx.worktree.join("probe.rs");
    let bin = fx.worktree.join("probe-dyld");
    fs::write(
        &src,
        "fn main() {\n\
             println!(\n\
                 \"FB={} LP={}\",\n\
                 std::env::var(\"DYLD_FALLBACK_LIBRARY_PATH\").unwrap_or_default(),\n\
                 std::env::var(\"DYLD_LIBRARY_PATH\").unwrap_or_default()\n\
             );\n\
         }\n",
    )
    .expect("write probe.rs");
    let rustc = discover_rustc();
    let compiled = Command::new(&rustc)
        .args([src.to_str().unwrap(), "-o", bin.to_str().unwrap()])
        .output()
        .expect("compile probe-dyld");
    assert!(
        compiled.status.success(),
        "rustc probe.rs failed: {}",
        String::from_utf8_lossy(&compiled.stderr)
    );

    let out = command(&fx.home, &fx.worktree)
        .args([
            "run",
            "--in",
            &fx.session,
            "--sandbox",
            "require",
            "--env",
            "DYLD_FALLBACK_LIBRARY_PATH=/tmp/xqua-dyld-fb",
            "--env",
            "DYLD_LIBRARY_PATH=/tmp/xqua-dyld-lp",
            "--",
            "./probe-dyld",
        ])
        .output()
        .expect("run probe-dyld");
    assert!(
        out.status.success(),
        "probe-dyld failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("FB=/tmp/xqua-dyld-fb LP=/tmp/xqua-dyld-lp"),
        "DYLD_* env was stripped: stdout={stdout:?} stderr={stderr:?}"
    );
    assert!(
        stderr.contains("sandbox=seatbelt-v1"),
        "expected seatbelt-v1 in stderr summary: {stderr:?}"
    );
}

#[cfg(target_os = "windows")]
mod windows_sandbox {
    use super::*;

    #[test]
    fn test_windows_auto_fallback_require_refusal_off_and_proof() {
        assert_eq!(xqua_os::WINDOWS_FALLBACK_LABEL, "windows-restricted-v2");
        let fx = fixture("win-sandbox");

        let (auto_out, auto_json) = run_json(&fx, &["--sandbox", "auto", "--", BIN, "--version"]);
        assert!(auto_out.status.success(), "{auto_json}");
        assert_eq!(auto_json["ok"], true, "{auto_json}");
        assert_eq!(
            auto_json["data"]["sandbox"],
            xqua_os::WINDOWS_FALLBACK_LABEL,
            "{auto_json}"
        );
        assert_eq!(auto_json["data"]["replayed"], false, "{auto_json}");

        let records = json_stdout(&xqua(
            &fx.home,
            &fx.worktree,
            &["evidence", "ls", "--session", &fx.session, "--json"],
        ));
        let action_id = records["data"]["records"]
            .as_array()
            .expect("evidence records")
            .iter()
            .find(|r| r["kind"] == "action")
            .and_then(|r| r["id"].as_str())
            .expect("action evidence id")
            .to_string();
        let shown = json_stdout(&xqua(
            &fx.home,
            &fx.worktree,
            &["evidence", "show", &action_id, "--json"],
        ));
        let unverified = shown["data"]["body"]["proof"]["unverified"]
            .as_array()
            .expect("proof.unverified");
        assert!(
            unverified.iter().any(|v| v == "sandbox:unenforced"),
            "expected sandbox:unenforced in proof.unverified: {shown}"
        );

        let (req_out, req_json) = run_json(&fx, &["--sandbox", "require", "--", BIN, "--version"]);
        assert_eq!(req_out.status.code(), Some(2), "{req_json}");
        assert_eq!(req_json["ok"], false, "{req_json}");
        assert_eq!(
            req_json["error"]["code"], "sandbox.unsupported",
            "{req_json}"
        );

        let (off_out, off_json) = run_json(&fx, &["--sandbox", "off", "--", BIN, "--help"]);
        assert!(off_out.status.success(), "{off_json}");
        assert_eq!(off_json["data"]["sandbox"], "off", "{off_json}");
    }

    #[test]
    fn test_windows_replay_refuses_off_and_open_network() {
        let fx = fixture("win-replay");

        let (off_out, off_json) = run_json(&fx, &["--sandbox", "off", "--", BIN, "--help"]);
        assert!(off_out.status.success(), "{off_json}");
        assert_eq!(off_json["data"]["sandbox"], "off", "{off_json}");
        assert_eq!(off_json["data"]["replayed"], false, "{off_json}");

        let (auto_out, auto_json) = run_json(&fx, &["--sandbox", "auto", "--", BIN, "--help"]);
        assert!(auto_out.status.success(), "{auto_json}");
        assert_eq!(auto_json["data"]["replayed"], false, "{auto_json}");
        assert_eq!(
            auto_json["data"]["sandbox"],
            xqua_os::WINDOWS_FALLBACK_LABEL,
            "{auto_json}"
        );

        let (open_out, open_json) =
            run_json(&fx, &["--network", "--sandbox", "auto", "--", BIN, "-V"]);
        assert!(open_out.status.success(), "{open_json}");
        assert_eq!(open_json["data"]["replayed"], false, "{open_json}");
        assert_eq!(open_json["data"]["network"], true, "{open_json}");

        let (closed_out, closed_json) = run_json(&fx, &["--sandbox", "auto", "--", BIN, "-V"]);
        assert!(closed_out.status.success(), "{closed_json}");
        assert_eq!(closed_json["data"]["replayed"], false, "{closed_json}");
        assert_eq!(closed_json["data"]["network"], false, "{closed_json}");
    }

    /// Runs in the program that `test_windows_loopback_stays_open` starts, and does
    /// nothing in a normal test run.
    #[test]
    fn helper_use_loopback() {
        if std::env::var_os("XQUA_USE_LOOPBACK").is_some() {
            let server = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = server.local_addr().expect("addr");
            std::net::TcpStream::connect(addr).expect("connect");
            fs::write("connected", "").expect("result");
        }
    }

    /// `network = false` limits nothing here, so loopback works, and no result says
    /// that the run had its own.
    #[test]
    fn test_windows_loopback_stays_open() {
        let fx = fixture("win-loopback");
        let test = std::env::current_exe().expect("this test");
        // Windows finds its socket library through this variable.
        let root = std::env::var("SystemRoot").expect("SystemRoot");
        let args = [
            "--sandbox",
            "auto",
            "--env",
            "XQUA_USE_LOOPBACK=1",
            "--env",
            &format!("SystemRoot={root}"),
            "--",
            test.to_str().expect("utf-8"),
            "--exact",
            "windows_sandbox::helper_use_loopback",
        ];
        let (out, value) = run_json(&fx, &args);
        assert!(out.status.success(), "{value} {out:?}");
        assert!(fx.worktree.join("connected").exists(), "{value}");
        assert_eq!(value["data"]["network"], false, "{value}");
        assert_eq!(value["data"]["own_loopback"], false, "{value}");
    }

    #[test]
    fn test_windows_run_env_clear_isolation() {
        let fx = fixture("win-env-clear");
        let out = command(&fx.home, &fx.worktree)
            .env("XQUA_HOST_SECRET_CANARY", "must-not-leak")
            .args([
                "run",
                "--in",
                &fx.session,
                "--sandbox",
                "auto",
                "--env",
                "XQUA_EXPLICIT_VAR=visible",
                "--",
                "cmd.exe",
                "/d",
                "/c",
                "set",
            ])
            .output()
            .expect("run cmd.exe set");
        assert!(
            out.status.success(),
            "cmd.exe set failed: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stdout.lines().any(|line| line
                .trim()
                .eq_ignore_ascii_case("XQUA_EXPLICIT_VAR=visible")),
            "explicit --env missing under Windows sandbox: stdout={stdout:?}"
        );
        assert!(
            !stdout.contains("XQUA_HOST_SECRET_CANARY"),
            "host canary leaked into Windows sandboxed child: stdout={stdout:?}"
        );
        let expected_tag = format!("sandbox={}", xqua_os::WINDOWS_FALLBACK_LABEL);
        assert!(
            stderr.contains(&expected_tag),
            "expected {expected_tag} in stderr summary: {stderr:?}"
        );
    }
}

/// Paths that a repository or a gate asks for.
mod path_grants {
    use serde_json::json;

    use super::*;

    /// Add `text` to the workspace of `fx`, in its `xqua.toml` or, for consent, in
    /// the config of its home.
    fn append(file: &Path, text: &str) {
        let old = fs::read_to_string(file).expect("read");
        fs::write(file, format!("{old}\n{text}\n")).expect("write");
    }

    fn workspace_file(fx: &Fixture) -> PathBuf {
        let root = fx.home.parent().expect("scratch").join("ws");
        fs::canonicalize(root)
            .map(xqua_os::simplify_windows_verbatim)
            .expect("workspace")
            .join("xqua.toml")
    }

    fn allow(fx: &Fixture, path: &Path) {
        let file = workspace_file(fx);
        let root = file.parent().expect("root");
        append(
            &fx.home.join("config.toml"),
            &format!(
                "[[grants]]\nworkspace = {}\nro_paths = [{}]",
                json!(root),
                json!(path)
            ),
        );
    }

    fn run_task(fx: &Fixture, name: &str) -> (std::process::Output, Value) {
        let args = ["task", "run", name, "--json", "--in", &fx.session];
        let out = output(&fx.home, &fx.worktree, &args);
        let value = json_stdout(&out);
        (out, value)
    }

    #[test]
    fn gate_refuses_grant_flags() {
        let fx = fixture("gate-grant");
        let file = workspace_file(&fx);
        let text = fs::read_to_string(&file).expect("xqua.toml");
        for flags in [
            &["--ro-path", "/a/b"][..],
            &["--ro-path=/a/b"],
            &["--rw-path", "/a/b"],
            &["--rw-path=/a/b"],
        ] {
            let argv = [&["xqua", "exec"], flags, &["--", "x"]].concat();
            let gate = text.replace("[\"true\"]", &json!(argv).to_string());
            assert_ne!(gate, text);
            fs::write(&file, gate).expect("write");
            let run = [
                "run",
                "--json",
                "--in",
                &fx.session,
                "--gate",
                "check",
                "--",
            ];
            let out = output(&fx.home, &fx.worktree, &[&run[..], &argv].concat());
            assert!(!out.status.success(), "{flags:?}");
            let code = json_stdout(&out)["error"]["code"].clone();
            assert_eq!(code, "gate.override_forbidden", "{flags:?}");
        }
    }

    /// The program of a cached action could store what a grant let it read.
    #[test]
    fn granted_task_refused_inside_action() {
        let fx = fixture("grant-nested");
        let sdk = xqua_test_support::grantable("grant-nested-sdk");
        let inner = json!([BIN, "--version"]);
        let outer = json!([BIN, "task", "run", "inner"]);
        append(
            &workspace_file(&fx),
            &format!(
                "[[tasks]]\nname = \"inner\"\nargv = {inner}\nro_paths = [{}]\n\n\
                 [[tasks]]\nname = \"outer\"\nargv = {outer}\ncache = true\nsandbox = \"off\"\nenv = {{ XQUA_HOME = {} }}",
                json!(sdk),
                json!(fx.home)
            ),
        );
        allow(&fx, &sdk);
        let root = workspace_file(&fx);
        let root = root.parent().expect("root");
        common::allow(&fx.home, root, "sandbox_off = [\"outer\"]");
        let (out, value) = run_task(&fx, "inner");
        assert!(out.status.success(), "{value}");
        let (out, value) = run_task(&fx, "outer");
        assert!(!out.status.success(), "{value}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("grant.nested_action"),
            "{out:?}"
        );
        let _ = fs::remove_dir_all(&sdk);
    }

    #[test]
    fn session_grant_rejects_worktree_registered_root_and_members() {
        let fx = fixture("grant-session");
        let file = workspace_file(&fx);
        let text = fs::read_to_string(&file).expect("xqua.toml");
        let scratch = fx.home.parent().expect("scratch");
        let canonical = |path: &Path| {
            xqua_os::simplify_windows_verbatim(fs::canonicalize(path).expect("canonical"))
        };
        let member = canonical(&scratch.join("repo-a"));
        let unrelated = xqua_test_support::grantable("grant-unrelated");
        git(&unrelated, &["init", "-q", "-b", "main"]);
        fs::write(unrelated.join("data"), "data").expect("data");
        allow(&fx, &unrelated);

        let run = |path: &Path| {
            let task = format!(
                "\n[[tasks]]\nname = \"t\"\nargv = {}\nro_paths = [{}]\n",
                json!([BIN, "--version"]),
                json!(path)
            );
            fs::write(&file, format!("{text}{task}")).expect("write");
            run_task(&fx, "t").1
        };
        // The worktree lies in the xqua home, which is refused first.
        let refused = |path: &Path, code: &str| {
            let value = run(path);
            assert_eq!(value["error"]["code"], code, "{path:?}: {value}");
        };
        refused(&canonical(&fx.worktree), "grant.xqua_home");
        for path in [&canonical(&scratch.join("ws")), &member] {
            refused(path, "grant.workspace_overlap");
        }
        let granted = run(&unrelated);
        assert_eq!(granted["ok"], true, "{granted}");
        let _ = fs::remove_dir_all(&unrelated);
    }

    /// Mounts can give a protected directory another name. This needs user
    /// namespaces and must fail without them, so that it cannot pass by accident.
    #[cfg(target_os = "linux")]
    #[test]
    fn grant_bind_mounts_rejected() {
        let dir = xqua_test_support::grantable("grant-mounts");
        let (home, ws) = (dir.join("home"), dir.join("ws"));
        for name in [
            "home/cas", "ws", "alias", "data/x", "secret", "plain", "plain2",
        ] {
            fs::create_dir_all(dir.join(name)).expect("dir");
        }
        let mut consent = String::from("[daemon]\nenabled = false\n[[grants]]\n");
        consent.push_str(&format!("workspace = {}\n", json!(ws)));
        consent.push_str(&format!("ro_paths = [{}]\n", json!(dir.join("plain"))));
        fs::write(home.join("config.toml"), consent).expect("config");
        let user = std::os::unix::fs::MetadataExt::uid(&fs::metadata(&dir).expect("dir"));
        let run = |mounts: &[(&str, &str)], grant: &str| {
            fs::write(
                ws.join("xqua.toml"),
                format!(
                    "[workspace]\nschema = 1\nname = \"m\"\nmembers = []\n\n[[tasks]]\nname = \"t\"\nargv = [\"true\"]\nro_paths = [{}]\n",
                    json!(dir.join(grant))
                ),
            )
            .expect("xqua.toml");
            let mut script = String::from("set -e\n");
            for (from, to) in mounts {
                script.push_str(&format!("mount --bind \"$0/{from}\" \"$0/{to}\"\n"));
            }
            // Mounting needs root in the namespace, and xqua the user's own id.
            script.push_str("exec unshare -U --map-user=\"$2\" \"$1\" task run t --json");
            let out = Command::new("unshare")
                .args(["-Urm", "sh", "-c", &script])
                .args([&dir, Path::new(BIN)])
                .arg(user.to_string())
                .current_dir(&ws)
                .env("XQUA_HOME", &home)
                .env_remove("XQUA_IN_SUITE")
                .env_remove("XQUA_IN_ACTION")
                .output()
                .expect("unshare");
            assert!(!out.stdout.is_empty(), "no user namespaces: {out:?}");
            json_stdout(&out)
        };
        let ok = run(&[("home/cas", "alias")], "plain");
        assert_eq!(ok["ok"], true, "{ok}");
        // The home under another name, and a directory above such a mount.
        let home_alias = run(&[("home/cas", "alias")], "alias");
        assert_eq!(
            home_alias["error"]["code"], "grant.mount_alias",
            "{home_alias}"
        );
        // A part of the home that is mounted from elsewhere, by its other name.
        let moved = run(&[("plain2", "home/cas")], "plain2");
        assert_eq!(moved["error"]["code"], "grant.xqua_home", "{moved}");
        for grant in ["alias", "data"] {
            let nested = run(&[("data", "alias"), ("secret", "data/x")], grant);
            assert_eq!(
                nested["error"]["code"], "grant.mount_alias",
                "{grant}: {nested}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn test_build_script_udp_isolated_by_own_loopback() {
    use std::{net::UdpSocket, time::Duration};

    if !xqua_os::require_satisfiable(false) {
        return;
    }
    let dir = unique("build-udp-isolation");
    let home = dir.join("home");
    let ws = dir.join("ws");
    fs::create_dir_all(home.clone()).expect("home");
    fs::create_dir_all(ws.join("src")).expect("src");
    fs::write(home.join("config.toml"), "[daemon]\nenabled = false\n").expect("config");

    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
    sock.set_read_timeout(Some(Duration::from_millis(200)))
        .expect("timeout");
    let port = sock.local_addr().expect("addr").port();

    fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"udp-probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("Cargo.toml");
    fs::write(
        ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"udp-probe\"\nversion = \"0.1.0\"\n",
    )
    .expect("Cargo.lock");
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").expect("lib.rs");
    fs::write(
        ws.join("build.rs"),
        format!(
            "use std::net::UdpSocket;\n\
             fn main() {{\n\
                 if let Ok(s) = UdpSocket::bind(\"127.0.0.1:0\") {{\n\
                     let _ = s.send_to(b\"leak\", \"127.0.0.1:{port}\");\n\
                 }}\n\
             }}\n"
        ),
    )
    .expect("build.rs");
    adopt_toolchain(&home, &ws);

    let out = output(&home, &ws, &["check", "--sandbox", "require", "--json"]);
    assert!(
        out.status.success(),
        "check failed: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let body = json_stdout(&out);
    if body["receipt"]["sandbox"]
        .as_str()
        .is_some_and(|s| s.contains("own-loopback"))
    {
        let mut buf = [0u8; 16];
        assert!(
            sock.recv_from(&mut buf).is_err(),
            "build script UDP packet escaped own_loopback"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

/// Tasks and gates that ask to run without a sandbox or with network access.
mod consent {
    use serde_json::json;

    use super::*;

    const OFF_TASK: &str = "sandbox = \"off\"\ncache = false\n";

    fn version_task(extra: &str) -> String {
        format!(
            "[[tasks]]\nname = \"t\"\nargv = {}\n{extra}",
            json!([BIN, "--version"])
        )
    }

    #[test]
    fn session_uses_the_approval_of_its_registered_root() {
        let fx = fixture("consent-session");
        let workspace = fx.home.parent().expect("scratch").join("ws");
        let file = workspace.join("xqua.toml");
        let text = fs::read_to_string(&file).expect("xqua.toml");
        fs::write(&file, format!("{text}\n{}", version_task(OFF_TASK))).expect("write");
        let args = ["task", "run", "t", "--json", "--in", &fx.session];
        let run = || json_stdout(&output(&fx.home, &fx.worktree, &args));
        // An entry for the worktree itself does not count.
        common::allow(&fx.home, &fx.worktree, "sandbox_off = [\"t\"]");
        let refused = run();
        assert_eq!(refused["error"]["code"], "grant.not_allowed", "{refused}");
        common::append_config(&fx.home, &common::printed_entry(&refused));
        let allowed = run();
        assert_eq!(allowed["ok"], true, "{allowed}");
    }

    /// The entry for one workspace must not serve a directory that was replaced by a
    /// link to it.
    #[cfg(unix)]
    #[test]
    fn replaced_root_does_not_use_the_entry_of_its_target() {
        let fx = fixture("consent-swapped");
        let workspace = fx.home.parent().expect("scratch").join("ws");
        let other = workspace.with_file_name("other");
        fs::rename(&workspace, &other).expect("rename");
        std::os::unix::fs::symlink(&other, &workspace).expect("link");
        let file = other.join("xqua.toml");
        let text = fs::read_to_string(&file).expect("xqua.toml");
        fs::write(&file, format!("{text}\n{}", version_task(OFF_TASK))).expect("write");
        common::allow(&fx.home, &other, "sandbox_off = [\"t\"]");
        let args = ["task", "run", "t", "--json", "--in", &fx.session];
        let result = json_stdout(&output(&fx.home, &fx.worktree, &args));
        assert_eq!(result["error"]["code"], "grant.unverifiable", "{result}");
        // The same for a remote cache. No entry is offered, because none would help.
        let text = fs::read_to_string(&file).expect("xqua.toml");
        let url = "http://127.0.0.1:9";
        fs::write(&file, format!("{text}\n[remote]\nurl = \"{url}\"\n")).expect("write");
        common::allow(&fx.home, &other, &format!("remote = {{ url = \"{url}\" }}"));
        let status = json_stdout(&output(
            &fx.home,
            &fx.worktree,
            &["remote", "status", "--json"],
        ));
        assert_eq!(status["data"]["configured"], false, "{status}");
        let unapproved = &status["data"]["remote_unapproved"];
        let why = unapproved["why"].as_str().expect("why");
        assert!(why.contains("grant.unverifiable"), "{why}");
        assert!(unapproved["entry"].is_null(), "{status}");
    }

    #[test]
    fn home_inside_workspace_cannot_approve() {
        let dir = unique("consent-inside");
        let ws = dir.join("ws");
        let home = ws.join("home");
        fs::create_dir_all(&home).expect("home");
        fs::write(home.join("config.toml"), "[daemon]\nenabled = false\n").expect("config");
        let head = "[workspace]\nschema = 1\nname = \"i\"\nmembers = []\n\n";
        let task = |extra: &str| {
            let text = format!("{head}{}", version_task(extra));
            fs::write(ws.join("xqua.toml"), text).expect("xqua.toml");
            json_stdout(&output(&home, &ws, &["task", "run", "t", "--json"]))
        };
        common::allow(&home, &ws, "sandbox_off = [\"t\"]");
        for extra in [OFF_TASK, "network = true\ncache = false\n"] {
            let refused = task(extra);
            let code = &refused["error"]["code"];
            assert_eq!(code, "grant.consent_untrusted", "{refused}");
        }
        let plain = task("cache = false\n");
        assert_eq!(plain["ok"], true, "{plain}");
    }

    /// Guards against asking too much: what the user types needs no entry.
    #[test]
    fn typed_flags_need_no_entry() {
        let fx = fixture("consent-typed");
        for flags in [
            &["--sandbox", "off"][..],
            &["--network"],
            &["--sandbox", "off", "--network"],
        ] {
            let args = [flags, &["--", BIN, "--version"]].concat();
            let (out, value) = run_json(&fx, &args);
            assert!(out.status.success(), "{flags:?}: {value}");
        }
    }
}

#[cfg(unix)]
#[test]
fn unix_cc_wrapper_shebang_on_path_runs_under_sandbox_require() {
    use std::os::unix::fs::PermissionsExt as _;

    let ws = unique("cc-wrapper-ws");
    let home = unique("cc-wrapper-home");
    let bin_dir = Path::new("/tmp").join(format!("xqua-cc-wrapper-bin-{}", std::process::id()));
    let _ = fs::remove_dir_all(&bin_dir);
    fs::create_dir_all(ws.join("src")).expect("ws src");
    fs::create_dir_all(&home).expect("home");
    fs::create_dir_all(&bin_dir).expect("bin_dir");
    fs::write(home.join("config.toml"), "[daemon]\nenabled = false\n").expect("config");

    fs::write(
        ws.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.97.1\"\n",
    )
    .expect("rust-toolchain.toml");

    fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"cc-wrap-probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("Cargo.toml");
    fs::write(
        ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"cc-wrap-probe\"\nversion = \"0.1.0\"\n",
    )
    .expect("Cargo.lock");
    fs::write(ws.join("src/main.rs"), "fn main() {}\n").expect("main.rs");

    let old_path = std::env::var_os("PATH").unwrap_or_default();
    let real_cc = std::env::split_paths(&old_path)
        .map(|d| d.join("cc"))
        .find(|p| p.is_file())
        .expect("real cc on PATH");

    let wrapper = bin_dir.join("cc");
    fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\necho \"XQUA_CC_WRAPPER_RAN\" >&2\nexec \"{}\" \"$@\"\n",
            real_cc.display()
        ),
    )
    .expect("write cc wrapper");
    let mut perms = fs::metadata(&wrapper).expect("stat").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&wrapper, perms).expect("chmod");

    let mut new_paths = vec![bin_dir.clone()];
    new_paths.extend(std::env::split_paths(&old_path));
    let joined_path = std::env::join_paths(new_paths).expect("join PATH");

    let out = command(&home, &ws)
        .env("PATH", joined_path)
        .args([
            "build",
            "--sandbox",
            "require",
            "--read-patch",
            "off",
            "--json",
        ])
        .output()
        .expect("run xqua build");
    let _ = fs::remove_dir_all(&bin_dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "xqua build with #!/bin/sh cc wrapper failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    let value: Value = serde_json::from_str(stdout.trim()).expect("json");
    assert_eq!(value["ok"], true, "{value}");
    assert!(
        stderr.contains("XQUA_CC_WRAPPER_RAN"),
        "expected wrapper marker in stderr, got:\n{stderr}"
    );
}
