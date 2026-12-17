//! Cross-platform end-to-end coverage for warm `xquad` code intelligence:
//! auto-start, live edits, single-flight `HEAD` switches, session restore,
//! daemon-off byte parity, and `doctor` / `mcp` non-autostart.

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio},
    time::{Duration, Instant},
};

use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_xqua");

fn engine_channel() -> &'static str {
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "1.97.1-x86_64-unknown-linux-gnu"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "1.97.1-aarch64-unknown-linux-gnu"
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "1.97.1-aarch64-apple-darwin"
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        "1.97.1-x86_64-pc-windows-msvc"
    } else {
        "stable"
    }
}

fn command(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(BIN);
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
    command(home, cwd).args(args).output().expect("run xqua")
}

fn xqua_env(home: &Path, cwd: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = command(home, cwd);
    for (key, value) in env {
        cmd.env(key, value);
    }
    cmd.args(args).output().expect("run xqua")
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

fn data_of(output: &Output, what: &str) -> Value {
    ok_json(output, what)["data"].clone()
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
        .stderr(Stdio::null())
        .status()
        .expect("git");
    assert!(status.success(), "git {args:?} failed in {}", cwd.display());
}

fn git_stdout(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn commit_all(cwd: &Path, message: &str) {
    git(cwd, &["add", "-A"]);
    git(
        cwd,
        &[
            "-c",
            "user.name=WarmIntel",
            "-c",
            "user.email=warm@example.com",
            "commit",
            "-q",
            "-m",
            message,
        ],
    );
}

fn daemon_status(home: &Path, cwd: &Path) -> Value {
    data_of(&xqua(home, cwd, &["daemon", "status", "--json"]), "status")
}

fn stat_u64(status: &Value, key: &str) -> u64 {
    status["intel"][key]
        .as_u64()
        .unwrap_or_else(|| panic!("missing intel.{key} in {status}"))
}

struct DaemonGuard {
    home: PathBuf,
    cwd: PathBuf,
}

impl DaemonGuard {
    fn new(home: &Path, cwd: &Path) -> Self {
        Self {
            home: home.to_path_buf(),
            cwd: cwd.to_path_buf(),
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if self.home.exists() && self.cwd.exists() {
            let _ = command(&self.home, &self.cwd)
                .args(["daemon", "stop", "--json"])
                .output();
        }
    }
}

fn rust_workspace(repo: &Path) {
    write(
        &repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/a\", \"crates/b\"]\n",
    );
    write(
        &repo.join("crates/a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &repo.join("crates/a/src/lib.rs"),
        "pub fn alpha() -> u32 { 1 }\n",
    );
    write(
        &repo.join("crates/b/Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\na = { path = \"../a\" }\n",
    );
    write(
        &repo.join("crates/b/src/lib.rs"),
        "pub fn beta() -> u32 { a::alpha() }\n",
    );
    write(
        &repo.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{}\"\n", engine_channel()),
    );
    write(
        &repo.join("Cargo.lock"),
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n\
         [[package]]\nname = \"a\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"b\"\nversion = \"0.1.0\"\ndependencies = [\n \"a\",\n]\n",
    );
    git(repo, &["init", "-q", "-b", "main"]);
    commit_all(repo, "init");
}

fn symbol_names(data: &Value) -> Vec<String> {
    data["symbols"]
        .as_array()
        .expect("symbols")
        .iter()
        .map(|sym| sym["qualified_name"].as_str().unwrap_or("").to_string())
        .collect()
}

fn has_symbol(data: &Value, needle: &str) -> bool {
    symbol_names(data).iter().any(|name| name.contains(needle))
}

fn has_exact_symbol(data: &Value, needle: &str) -> bool {
    let suffix = format!("::{needle}");
    symbol_names(data)
        .iter()
        .any(|name| name == needle || name.ends_with(&suffix))
}

fn changed_paths(data: &Value) -> Vec<String> {
    data["changed_files"]
        .as_array()
        .expect("changed_files")
        .iter()
        .map(|entry| entry["path"].as_str().unwrap_or("").to_string())
        .collect()
}

fn affected_packages(data: &Value) -> Vec<String> {
    data["affected_packages"]
        .as_array()
        .expect("affected_packages")
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect()
}

fn strip_cached(mut value: Value) -> Value {
    if let Some(data) = value.get_mut("data").and_then(|v| v.as_object_mut()) {
        data.remove("cached");
    }
    value
}

struct McpClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: i64,
}

impl McpClient {
    fn spawn(home: &Path, cwd: &Path) -> Self {
        let mut child = command(home, cwd)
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
        if let Some(params) = params {
            msg.as_object_mut()
                .expect("object")
                .insert("params".to_string(), params);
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

    fn close_and_wait(mut self) -> i32 {
        drop(self.stdin.take());
        let mut trailing = String::new();
        let _ = std::io::Read::read_to_string(&mut self.stdout, &mut trailing);
        assert!(
            trailing.trim().is_empty(),
            "unexpected trailing stdout on MCP exit: {trailing:?}"
        );
        self.child
            .wait()
            .expect("wait xqua mcp")
            .code()
            .unwrap_or(-1)
    }
}

fn try_symlink(original: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(original, link).is_ok()
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(original, link).is_ok()
    }
}

#[test]
fn auto_start_and_warm_hits() {
    let dir = xqua_test_support::scratch("warm-hits");
    let home = dir.join("home");
    let repo = dir.join("repo");
    fs::create_dir_all(&home).unwrap();
    rust_workspace(&repo);
    // Settle past the 2s racy-stat window so the second query can be a snapshot hit.
    std::thread::sleep(Duration::from_millis(2_500));
    let _guard = DaemonGuard::new(&home, &repo);

    assert_eq!(daemon_status(&home, &repo)["running"], false);

    let symbols = data_of(
        &xqua(&home, &repo, &["intel", "symbols", "alpha", "--json"]),
        "symbols",
    );
    assert!(has_symbol(&symbols, "alpha"), "{symbols}");

    let st = daemon_status(&home, &repo);
    assert_eq!(st["running"], true, "{st}");
    assert_eq!(st["intel"]["warm_repos"], 1, "{st}");
    assert!(stat_u64(&st, "warm_commits") >= 1, "{st}");
    assert_eq!(stat_u64(&st, "commit_misses"), 1, "{st}");
    let hits = stat_u64(&st, "commit_hits");
    let snaps = stat_u64(&st, "snapshot_hits");

    data_of(
        &xqua(&home, &repo, &["intel", "symbols", "alpha", "--json"]),
        "symbols again",
    );
    data_of(
        &xqua(&home, &repo, &["intel", "impact", "--json"]),
        "impact",
    );
    data_of(
        &xqua(&home, &repo, &["intel", "context", "alpha", "--json"]),
        "context",
    );
    data_of(
        &xqua(&home, &repo, &["check", "--affected", "--json"]),
        "check affected",
    );

    let after = daemon_status(&home, &repo);
    assert!(stat_u64(&after, "commit_hits") > hits, "{after}");
    assert!(stat_u64(&after, "snapshot_hits") > snaps, "{after}");
    assert!(stat_u64(&after, "commit_hits") >= stat_u64(&st, "commit_hits"));
    assert!(stat_u64(&after, "snapshot_hits") >= snaps);
}

#[test]
fn live_edit_untracked_delete_and_manifests() {
    let dir = xqua_test_support::scratch("warm-edit");
    let home = dir.join("home");
    let repo = dir.join("repo");
    fs::create_dir_all(&home).unwrap();
    rust_workspace(&repo);
    let _guard = DaemonGuard::new(&home, &repo);

    data_of(
        &xqua(&home, &repo, &["intel", "symbols", "--json"]),
        "warm symbols",
    );

    write(
        &repo.join("crates/a/src/lib.rs"),
        "pub fn alpha_renamed() -> u32 { 2 }\n",
    );
    let symbols = data_of(
        &xqua(&home, &repo, &["intel", "symbols", "--json"]),
        "edited symbols",
    );
    assert!(has_exact_symbol(&symbols, "alpha_renamed"), "{symbols}");
    assert!(!has_exact_symbol(&symbols, "alpha"), "{symbols}");
    let impact = data_of(
        &xqua(&home, &repo, &["intel", "impact", "--json"]),
        "edited impact",
    );
    let pkgs = affected_packages(&impact);
    assert!(
        pkgs.iter().any(|p| p == "b"),
        "downstream b missing: {impact}"
    );

    git(&repo, &["add", "crates/a/src/lib.rs"]);
    let staged = data_of(
        &xqua(
            &home,
            &repo,
            &["intel", "symbols", "alpha_renamed", "--json"],
        ),
        "staged symbols",
    );
    assert!(has_symbol(&staged, "alpha_renamed"), "{staged}");

    write(
        &repo.join("crates/a/src/extra.rs"),
        "pub fn extra_fn() -> u32 { 9 }\n",
    );
    write(
        &repo.join("crates/a/src/lib.rs"),
        "pub mod extra;\npub fn alpha_renamed() -> u32 { 2 }\n",
    );
    let with_extra = data_of(
        &xqua(&home, &repo, &["intel", "symbols", "extra_fn", "--json"]),
        "untracked extra",
    );
    assert!(has_symbol(&with_extra, "extra_fn"), "{with_extra}");

    fs::remove_file(repo.join("crates/a/src/extra.rs")).unwrap();
    write(
        &repo.join("crates/a/src/lib.rs"),
        "pub fn alpha_renamed() -> u32 { 2 }\n",
    );
    let deleted = data_of(
        &xqua(&home, &repo, &["intel", "symbols", "extra_fn", "--json"]),
        "deleted extra",
    );
    assert!(!has_symbol(&deleted, "extra_fn"), "{deleted}");

    let link = repo.join("crates/a/src/link.rs");
    let link_target = repo.join("crates/a/src/linked_target.rs");
    write(&link_target, "pub fn via_link() -> u32 { 3 }\n");
    if try_symlink(&link_target, &link) {
        let linked = data_of(
            &xqua(&home, &repo, &["intel", "impact", "--json"]),
            "symlink impact",
        );
        assert!(
            changed_paths(&linked)
                .iter()
                .any(|p| p.ends_with("link.rs")),
            "{linked}"
        );
        write(&link_target, "pub fn via_link_edited() -> u32 { 4 }\n");
        let edited_link = data_of(
            &xqua(&home, &repo, &["intel", "impact", "--json"]),
            "edited symlink target",
        );
        assert!(
            changed_paths(&edited_link)
                .iter()
                .any(|p| p.ends_with("link.rs") || p.ends_with("linked_target.rs")),
            "{edited_link}"
        );
        let _ = fs::remove_file(&link);
        let _ = fs::remove_file(&link_target);
    }

    let cargo = fs::read_to_string(repo.join("Cargo.toml")).unwrap();
    write(
        &repo.join("Cargo.toml"),
        &format!("{cargo}\n# warm-intel manifest touch\n"),
    );
    write(
        &repo.join("package.json"),
        "{\"name\":\"warm\",\"private\":true}\n",
    );
    write(
        &repo.join("pyproject.toml"),
        "[project]\nname = \"warm\"\nversion = \"0.1.0\"\n",
    );
    write(&repo.join("go.mod"), "module example.com/warm\n\ngo 1.22\n");
    write(
        &repo.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"warm\"\n",
    );
    let manifests = data_of(
        &xqua(&home, &repo, &["intel", "impact", "--json"]),
        "manifest impact",
    );
    let paths = changed_paths(&manifests);
    for needle in [
        "Cargo.toml",
        "package.json",
        "pyproject.toml",
        "go.mod",
        "xqua.toml",
    ] {
        assert!(
            paths.iter().any(|p| p == needle || p.ends_with(needle)),
            "{needle} missing from {paths:?}"
        );
    }
}

#[test]
fn head_switch_and_concurrent_singleflight() {
    let dir = xqua_test_support::scratch("warm-head");
    let home = dir.join("home");
    let repo = dir.join("repo");
    fs::create_dir_all(&home).unwrap();
    rust_workspace(&repo);
    let _guard = DaemonGuard::new(&home, &repo);

    data_of(
        &xqua(&home, &repo, &["intel", "impact", "--json"]),
        "prime impact",
    );
    let before = daemon_status(&home, &repo);
    let misses_before = stat_u64(&before, "commit_misses");

    write(
        &repo.join("crates/a/src/lib.rs"),
        "pub fn alpha() -> u32 { 1 }\npub fn after_commit() -> u32 { 7 }\n",
    );
    commit_all(&repo, "second");

    let home_threads = home.clone();
    let repo_threads = repo.clone();
    let mut handles = Vec::new();
    for _ in 0..8 {
        let home = home_threads.clone();
        let repo = repo_threads.clone();
        handles.push(std::thread::spawn(move || {
            xqua(
                &home,
                &repo,
                &["intel", "impact", "--base", "HEAD~1", "--json"],
            )
        }));
    }
    let outputs: Vec<Output> = handles
        .into_iter()
        .map(|handle| handle.join().expect("join impact"))
        .collect();
    let mut bodies = Vec::new();
    for output in &outputs {
        assert!(
            output.status.success(),
            "concurrent impact failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        bodies.push(json_out(output));
    }
    for body in &bodies[1..] {
        assert_eq!(body, &bodies[0], "concurrent impact JSON diverged");
    }

    let after = daemon_status(&home, &repo);
    let miss_delta = stat_u64(&after, "commit_misses").saturating_sub(misses_before);
    assert!(
        stat_u64(&after, "singleflight_waits") >= 1 || miss_delta <= 1,
        "expected single-flight or one new HEAD miss, got {after}"
    );

    git(&repo, &["checkout", "-q", "-b", "feature"]);
    git(&repo, &["reset", "--hard", "HEAD~1"]);
    let head = git_stdout(&repo, &["rev-parse", "HEAD"]);
    let impact = data_of(
        &xqua(&home, &repo, &["intel", "impact", "--json"]),
        "reset impact",
    );
    assert_eq!(
        impact["base_commit"].as_str(),
        Some(head.as_str()),
        "{impact}"
    );
    let symbols = data_of(
        &xqua(
            &home,
            &repo,
            &["intel", "symbols", "after_commit", "--json"],
        ),
        "reset symbols",
    );
    assert!(!has_symbol(&symbols, "after_commit"), "{symbols}");
}

#[test]
fn session_restore_and_deleted_commit_cache() {
    let dir = xqua_test_support::scratch("warm-session");
    let home = dir.join("home");
    let repo = dir.join("repo");
    let ws = dir.join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();
    rust_workspace(&repo);
    let _guard = DaemonGuard::new(&home, &ws);

    ok_json(
        &xqua(
            &home,
            &ws,
            &[
                "workspace",
                "init",
                ws.to_str().expect("utf8"),
                "--name",
                "warmws",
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
                repo.to_str().expect("utf8"),
                "--pin",
                "main",
                "--json",
            ],
        ),
        "workspace add",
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
                "warmws",
                "--slug",
                "warm",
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
    let status = data_of(
        &xqua(&home, &ws, &["session", "status", &session_id, "--json"]),
        "session status",
    );
    let worktree = PathBuf::from(status["repos"][0]["worktree"].as_str().expect("worktree"));

    write(
        &worktree.join("crates/a/src/lib.rs"),
        "pub fn alpha_snap() -> u32 { 5 }\n",
    );
    ok_json(
        &xqua(
            &home,
            &ws,
            &[
                "session",
                "snapshot",
                &session_id,
                "--id",
                "snap1",
                "--json",
            ],
        ),
        "session snapshot",
    );
    write(
        &worktree.join("crates/a/src/lib.rs"),
        "pub fn alpha_live() -> u32 { 6 }\n",
    );
    let live = data_of(
        &xqua(
            &home,
            &worktree,
            &["intel", "symbols", "alpha_live", "--json"],
        ),
        "live symbols",
    );
    assert!(has_symbol(&live, "alpha_live"), "{live}");

    ok_json(
        &xqua(
            &home,
            &ws,
            &["session", "restore", &session_id, "snap1", "--json"],
        ),
        "session restore",
    );
    let restored = data_of(
        &xqua(&home, &worktree, &["intel", "symbols", "--json"]),
        "restored symbols",
    );
    assert!(has_symbol(&restored, "alpha_snap"), "{restored}");
    assert!(!has_symbol(&restored, "alpha_live"), "{restored}");

    let commits = home.join("intel").join("commits");
    if commits.is_dir() {
        for entry in fs::read_dir(&commits).expect("read commits") {
            let path = entry.expect("dirent").path();
            if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
                fs::remove_file(&path).expect("delete commit cache");
            }
        }
    }
    data_of(
        &xqua(&home, &worktree, &["intel", "index", "--json"]),
        "reindex after delete",
    );
    let restored_files = fs::read_dir(&commits)
        .expect("commits dir")
        .filter_map(|entry| entry.ok())
        .any(|entry| entry.path().extension().and_then(|ext| ext.to_str()) == Some("json"));
    assert!(restored_files, "index did not restore commit cache json");
}

#[test]
fn daemon_off_ci_and_config_byte_parity() {
    let dir = xqua_test_support::scratch("warm-parity");
    let home = dir.join("home");
    let repo = dir.join("repo");
    fs::create_dir_all(&home).unwrap();
    rust_workspace(&repo);
    let _guard = DaemonGuard::new(&home, &repo);

    let commands: &[&[&str]] = &[
        &["intel", "index", "--json"],
        &["intel", "symbols", "--json"],
        &["intel", "impact", "--json"],
        &["intel", "context", "alpha", "--json"],
        &["check", "--affected", "--json"],
        &["test", "--affected", "--json"],
    ];

    let warm: Vec<Value> = commands
        .iter()
        .map(|args| ok_json(&xqua(&home, &repo, args), &args.join(" ")))
        .collect();
    let _ = xqua(&home, &repo, &["daemon", "stop", "--json"]);

    let modes: &[(&str, &[(&str, &str)])] = &[
        ("XQUA_NO_DAEMON", &[("XQUA_NO_DAEMON", "1")]),
        ("CI", &[("CI", "true")]),
    ];
    for (label, env) in modes {
        for (args, warm_body) in commands.iter().zip(&warm) {
            let got = ok_json(&xqua_env(&home, &repo, args, env), label);
            assert_eq!(
                strip_cached(got),
                strip_cached(warm_body.clone()),
                "{label} diverged for {}",
                args.join(" ")
            );
        }
        assert_eq!(daemon_status(&home, &repo)["running"], false, "{label}");
    }

    write(&home.join("config.toml"), "[daemon]\nenabled = false\n");
    for (args, warm_body) in commands.iter().zip(&warm) {
        let got = ok_json(&xqua(&home, &repo, args), "enabled=false");
        assert_eq!(
            strip_cached(got),
            strip_cached(warm_body.clone()),
            "enabled=false diverged for {}",
            args.join(" ")
        );
    }
    assert_eq!(daemon_status(&home, &repo)["running"], false);
}

#[test]
fn doctor_and_mcp_do_not_autostart() {
    let dir = xqua_test_support::scratch("warm-mcp");
    let home = dir.join("home");
    let repo = dir.join("repo");
    fs::create_dir_all(&home).unwrap();
    rust_workspace(&repo);
    let _guard = DaemonGuard::new(&home, &repo);

    let doc = ok_json(&xqua(&home, &repo, &["doctor", "--json"]), "doctor");
    let checks = doc["data"]["checks"].as_array().expect("checks");
    let daemon_check = checks
        .iter()
        .find(|check| check["name"] == "daemon")
        .expect("daemon check");
    assert!(
        daemon_check["detail"]
            .as_str()
            .unwrap_or("")
            .contains("running=false"),
        "{daemon_check}"
    );
    assert_eq!(daemon_status(&home, &repo)["running"], false);

    let mut client = McpClient::spawn(&home, &repo);
    client.initialize();
    let listed = client.request("tools/list", None);
    let tools = listed["result"]["tools"].as_array().expect("tools");
    assert_eq!(tools.len(), 7, "{listed}");
    let listed_bytes = serde_json::to_vec(&listed["result"]).expect("encode tools");
    assert!(
        listed_bytes.len() <= 8_192,
        "tools/list result is {} bytes",
        listed_bytes.len()
    );
    let intel = client.call_tool(
        "xqua_intel",
        json!({
            "op": "symbols",
            "query": "alpha",
            "cwd": repo.to_string_lossy(),
        }),
    );
    assert_eq!(intel["result"]["isError"], false, "{intel}");
    let built = client.call_tool(
        "xqua_build",
        json!({
            "op": "check",
            "affected": true,
            "cwd": repo.to_string_lossy(),
        }),
    );
    assert_eq!(built["result"]["isError"], false, "{built}");
    assert_eq!(client.close_and_wait(), 0);
    assert_eq!(
        daemon_status(&home, &repo)["running"],
        false,
        "mcp must not auto-start xquad"
    );

    ok_json(
        &xqua(&home, &repo, &["daemon", "ensure", "--json"]),
        "ensure",
    );
    let mut warm = McpClient::spawn(&home, &repo);
    warm.initialize();
    let first = warm.call_tool(
        "xqua_intel",
        json!({
            "op": "symbols",
            "query": "alpha",
            "cwd": repo.to_string_lossy(),
        }),
    );
    assert_eq!(first["result"]["isError"], false, "{first}");
    let hits_before = stat_u64(&daemon_status(&home, &repo), "commit_hits");
    let second = warm.call_tool(
        "xqua_intel",
        json!({
            "op": "impact",
            "cwd": repo.to_string_lossy(),
        }),
    );
    assert_eq!(second["result"]["isError"], false, "{second}");
    let hits_after = stat_u64(&daemon_status(&home, &repo), "commit_hits");
    assert!(
        hits_after > hits_before,
        "warm mcp did not record a commit hit"
    );
    let affected = warm.call_tool(
        "xqua_build",
        json!({
            "op": "check",
            "affected": true,
            "cwd": repo.to_string_lossy(),
        }),
    );
    assert_eq!(affected["result"]["isError"], false, "{affected}");
    assert_eq!(warm.close_and_wait(), 0);
    assert_eq!(daemon_status(&home, &repo)["running"], true);

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut idle_seen = 0;
    while Instant::now() < deadline {
        idle_seen = daemon_status(&home, &repo)["idle_secs"]
            .as_u64()
            .unwrap_or(0);
        if idle_seen >= 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(idle_seen >= 1, "daemon idle_secs did not advance");
    let hits = stat_u64(&daemon_status(&home, &repo), "commit_hits");
    ok_json(&xqua(&home, &repo, &["doctor", "--json"]), "doctor warm");
    let after = daemon_status(&home, &repo);
    assert_eq!(stat_u64(&after, "commit_hits"), hits, "{after}");
    let idle_after = after["idle_secs"].as_u64().unwrap_or(0);
    assert!(
        idle_after >= idle_seen,
        "doctor reset idle_secs from {idle_seen} to {idle_after}"
    );
}

#[test]
fn warm_and_cold_impact_agree_on_lock_delta() {
    let dir = xqua_test_support::scratch("warm-lock-delta");
    let home = dir.join("home");
    let repo = dir.join("repo");
    fs::create_dir_all(&home).unwrap();
    write(
        &repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/a\", \"crates/b\"]\n",
    );
    write(
        &repo.join("crates/a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &repo.join("crates/a/src/lib.rs"),
        "pub fn alpha() -> u32 { 1 }\n",
    );
    write(
        &repo.join("crates/b/Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\na = { path = \"../a\" }\n",
    );
    write(
        &repo.join("crates/b/src/lib.rs"),
        "pub fn beta() -> u32 { a::alpha() }\n",
    );
    let sum_a = format!("{}a", "a".repeat(63));
    let sum_b = format!("{}b", "b".repeat(63));
    let lock = |sum: &str| {
        format!(
            "# This file is automatically @generated by Cargo.\n\
             # It is not intended for manual editing.\nversion = 3\n\n\
             [[package]]\nname = \"a\"\nversion = \"0.1.0\"\nchecksum = \"{sum}\"\n\n\
             [[package]]\nname = \"b\"\nversion = \"0.1.0\"\ndependencies = [\n \"a\",\n]\n"
        )
    };
    write(&repo.join("Cargo.lock"), &lock(&sum_a));
    git(&repo, &["init", "-q", "-b", "main"]);
    commit_all(&repo, "init");
    write(&repo.join("Cargo.lock"), &lock(&sum_b));

    let _guard = DaemonGuard::new(&home, &repo);
    let warm = data_of(
        &xqua(&home, &repo, &["intel", "impact", "--json"]),
        "warm impact",
    );
    drop(_guard);
    write(&home.join("config.toml"), "[daemon]\nenabled = false\n");
    let cold = data_of(
        &xqua(&home, &repo, &["intel", "impact", "--json"]),
        "cold impact",
    );
    for key in [
        "base_commit",
        "base_source",
        "widened",
        "fallback_reasons",
        "affected_packages",
        "affected_targets",
        "affected_check_packages",
        "affected_check_targets",
    ] {
        assert_eq!(warm[key], cold[key], "{key}: warm {warm} cold {cold}");
    }
    let reasons = warm["fallback_reasons"].to_string();
    assert!(reasons.contains("lockfile_delta_check"), "{warm}");
    let checks = warm["affected_check_packages"].to_string();
    assert!(
        checks.contains("\"a\"") && checks.contains("\"b\""),
        "{warm}"
    );
}
