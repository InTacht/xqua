//! Cross-platform and Linux `seccomp-trace-v1` integration tests for `A3`
//! hermetic `TestResultRecord` caching, impurity sensing, flake quarantine,
//! gate replay policy, `RemoteCas` reuse, and `-- <filter>` AST pruning.

// Some tests are only for Linux, and so is the code that only they use.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]
#![cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]

use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    time::Duration,
};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_xqua");

fn unique(tag: &str) -> PathBuf {
    let dir = xqua_test_support::scratch(tag);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch");
    dir
}

fn write_file(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, body).expect("write file");
}

fn write_home_config(home: &Path, extra: &str) {
    fs::create_dir_all(home).expect("home");
    write_file(
        &home.join("config.toml"),
        &format!(
            "[jobs]\ncpu = 2\nmem_bytes = 1073741824\nmem_per_job = 268435456\n\n\
             [gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n\n\
             [daemon]\nenabled = false\n\n\
             [build]\nsandbox = \"auto\"\n\n{extra}"
        ),
    );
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
        .env_remove("XQUA_IN_SUITE")
        .env_remove("XQUA_IN_ACTION")
        .env_remove("XQUA_ACTION_KEY")
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("RUSTC")
        .env_remove("RUSTDOC")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_TARGET_TMPDIR")
        .env_remove("CARGO_BUILD_JOBS")
        .env_remove("CARGO_BUILD_TARGET")
        .env_remove("CARGO_BUILD_WARNINGS")
        .env_remove("RUST_TEST_THREADS")
        .env_remove("NO_COLOR")
        .env_remove("RUST_BACKTRACE")
        .env_remove("RUST_LOG")
        .env_remove("RUST_TEST_NOCAPTURE")
        .env_remove("LD_LIBRARY_PATH")
        .env_remove("DYLD_LIBRARY_PATH")
        .env_remove("DYLD_FALLBACK_LIBRARY_PATH")
        .env_remove("XQUA_REMOTE_URL")
        .env_remove("XQUA_REMOTE_MODE")
        .env_remove("XQUA_REMOTE_TOKEN")
        .env_remove("XQUA_REMOTE_REQUIRE")
        .env_remove("XQUA_REMOTE_ALLOW_INSECURE_HTTP");
    // Keep standard OS tool directories on PATH (dropping user dotdirs, /mnt/*, and /snap/bin)
    // so rustdoc linking doctests does not stat-probe non-immutable PATH directories under seccomp.
    #[cfg(unix)]
    if let Some(path_os) = std::env::var_os("PATH") {
        let filtered: Vec<PathBuf> = std::env::split_paths(&path_os)
            .filter(|dir| {
                dir.starts_with("/usr/")
                    || dir == Path::new("/bin")
                    || dir == Path::new("/sbin")
                    || dir.starts_with("/opt/homebrew/")
            })
            .collect();
        let clean = if filtered.is_empty() {
            std::ffi::OsString::from("/usr/local/bin:/usr/bin:/bin")
        } else {
            std::env::join_paths(filtered).unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into())
        };
        cmd.env("PATH", clean);
    }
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

fn ok_env(home: &Path, cwd: &Path, args: &[&str], env: &[(&str, &str)]) -> Value {
    let out = xqua_env(home, cwd, args, env);
    ok(&out, &format!("xqua {}", args.join(" ")));
    json_stdout(&out)
}

fn ok(output: &Output, what: &str) {
    assert!(
        output.status.success(),
        "{what} failed ({:?}):\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn stdout_str(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_str(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn json_stdout(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}):\nstdout: {}\nstderr: {}",
            stdout_str(output),
            stderr_str(output)
        )
    })
}

fn ok_json(home: &Path, cwd: &Path, args: &[&str]) -> Value {
    let out = xqua(home, cwd, args);
    ok(&out, &format!("xqua {}", args.join(" ")));
    json_stdout(&out)
}

fn error_code(output: &Output) -> String {
    serde_json::from_slice::<Value>(&output.stdout)
        .ok()
        .and_then(|v| v["error"]["code"].as_str().map(str::to_string))
        .unwrap_or_default()
}

fn settle() {
    std::thread::sleep(Duration::from_millis(1100));
}

fn git(cwd: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(cwd)
        .args(["-c", "user.name=Test", "-c", "user.email=test@example.com"])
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

fn commit_all(cwd: &Path, msg: &str) -> String {
    git(cwd, &["add", "-A"]);
    git(cwd, &["commit", "-q", "-m", msg]);
    let out = Command::new("git")
        .current_dir(cwd)
        .args(["rev-parse", "HEAD"])
        .output()
        .expect("rev-parse");
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn rustup_sysroot(toolchain: &str) -> Option<PathBuf> {
    let out = Command::new("rustup")
        .env_remove("RUSTUP_TOOLCHAIN")
        .args(["which", "--toolchain", toolchain, "rustc"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let resolved = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let rustc = PathBuf::from(&resolved);
    if !rustc.is_file() {
        return None;
    }
    let sysroot = rustc.parent().and_then(Path::parent)?.to_path_buf();
    sysroot.is_dir().then_some(sysroot)
}

fn discover_host_toolchain() -> PathBuf {
    for var in ["RUST_ENGINE", "RUSTUP_TOOLCHAIN"] {
        if let Ok(value) = std::env::var(var) {
            let trimmed = value.trim();
            if !trimmed.is_empty()
                && let Some(sysroot) = rustup_sysroot(trimmed)
            {
                return sysroot;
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
            .find_map(|(name, _)| {
                name.starts_with("1.97.1")
                    .then(|| rustup_sysroot(name))
                    .flatten()
            })
            .or_else(|| {
                entries.iter().find_map(|(name, is_default)| {
                    is_default.then(|| rustup_sysroot(name)).flatten()
                })
            })
            .or_else(|| {
                entries.iter().find_map(|(name, _)| {
                    name.starts_with("stable")
                        .then(|| rustup_sysroot(name))
                        .flatten()
                })
            })
            .or_else(|| entries.iter().find_map(|(name, _)| rustup_sysroot(name)));
        if let Some(sysroot) = picked {
            return sysroot;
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
            return sysroot.to_path_buf();
        }
    }

    if let Ok(out) = Command::new("rustc").args(["--print", "sysroot"]).output()
        && out.status.success()
    {
        let sysroot = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if sysroot.is_dir() {
            return sysroot;
        }
    }

    panic!("could not discover an installed host Rust toolchain");
}

/// For a run whose `CARGO_HOME`, `RUSTUP_HOME`, or `HOME` is not the one of the toolchain.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn trust_toolchain(cmd: &mut Command) {
    cmd.env("XQUA_TRUSTED_TOOLCHAINS", discover_host_toolchain());
}

fn adopt_toolchain(home: &Path, ws: &Path) {
    let sysroot = discover_host_toolchain();
    let escaped =
        serde_json::to_string(sysroot.to_string_lossy().as_ref()).expect("escape sysroot");
    let desired = format!("[toolchain]\npath = {escaped}\n");
    let tc_path = ws.join("rust-toolchain.toml");
    if fs::read_to_string(&tc_path).ok().as_deref() != Some(desired.as_str()) {
        write_file(&tc_path, &desired);
    }
    ok_json(home, ws, &["toolchain", "resolve", "--json"]);
}

fn create_simple_ws(ws: &Path) {
    write_file(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"a\", \"b\"]\n",
    );
    write_file(&ws.join(".gitignore"), "/target\n");
    write_file(
        &ws.join("a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.join("a/src/lib.rs"),
        "/// Adds one.\n\
         /// ```\n\
         /// assert_eq!(a::add_one(2), 3);\n\
         /// ```\n\
         pub fn add_one(x: i32) -> i32 { x + 1 }\n\
         #[cfg(test)]\n\
         mod tests {\n    \
             #[test]\n    \
             fn a_unit_ok() { assert_eq!(super::add_one(1), 2); }\n\
         }\n",
    );
    write_file(
        &ws.join("b/Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.join("b/src/lib.rs"),
        "pub fn b_val() -> i32 { 7 }\n\
         #[cfg(test)]\n\
         mod tests {\n    \
             #[test]\n    \
             fn b_unit_ok() { assert_eq!(super::b_val(), 7); }\n\
         }\n",
    );
    write_file(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"b\"\nversion = \"0.1.0\"\n",
    );
}

fn setup_session_repo(
    home: &Path,
    root: &Path,
    repo_name: &str,
    xqua_toml_fn: &dyn Fn(&str) -> String,
    seed_files: &dyn Fn(&Path),
) -> (String, PathBuf) {
    let bare_seed = root.join(format!("{repo_name}-seed"));
    fs::create_dir_all(&bare_seed).expect("seed dir");
    git(&bare_seed, &["init", "-q", "-b", "main"]);
    seed_files(&bare_seed);
    write_file(&bare_seed.join(".xqua-repo-id"), &format!("{repo_name}\n"));
    commit_all(&bare_seed, "init");

    let ws_name = format!("{repo_name}-ws");
    let ws_dir = root.join(&ws_name);
    fs::create_dir_all(&ws_dir).expect("ws dir");
    ok_json(
        home,
        &ws_dir,
        &[
            "workspace",
            "init",
            ws_dir.to_str().expect("utf8"),
            "--name",
            &ws_name,
            "--json",
        ],
    );
    ok_json(
        home,
        &ws_dir,
        &[
            "workspace",
            "add",
            bare_seed.to_str().expect("utf8"),
            "--pin",
            "main",
            "--json",
        ],
    );
    let initial_toml = fs::read_to_string(ws_dir.join("xqua.toml")).expect("read xqua.toml");
    let repo_id = initial_toml
        .split("repo = \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("repo_id")
        .to_string();
    write_file(&ws_dir.join("xqua.toml"), &xqua_toml_fn(&repo_id));

    let sess = ok_json(
        home,
        &ws_dir,
        &[
            "session",
            "new",
            "--workspace",
            &ws_name,
            "--slug",
            repo_name,
            "--json",
        ],
    );
    let sess_id = sess["data"]["id"].as_str().expect("session id").to_string();
    ok_json(home, &ws_dir, &["session", "open", &sess_id, "--json"]);
    let worktree = PathBuf::from(
        sess["data"]["repos"][0]["worktree"]
            .as_str()
            .expect("worktree"),
    );
    adopt_toolchain(home, &worktree);
    commit_all(&worktree, "adopt toolchain");
    (sess_id, worktree)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn test_linux_cold_warm_replay_no_cache_and_readpatch_invalidation() {
    let root = unique("tc-linux-replay");
    let home = root.join("home");
    let ws = root.join("ws");
    write_home_config(&home, "");
    create_simple_ws(&ws);
    write_file(&ws.join("a/data.txt"), "v1\n");
    write_file(
        &ws.join("a/tests/rt.rs"),
        r#"#[test]
fn reads_runtime_file() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/data.txt")).unwrap();
    assert_eq!(text.trim(), "v1");
}
"#,
    );
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    adopt_toolchain(&home, &ws);
    settle();

    // 1. Cold run: all suites execute live.
    let cold = ok_json(&home, &ws, &["test", "--workspace", "--json"]);
    assert!(cold["data"]["tests"]["suites_executed"].as_u64().unwrap() >= 3);
    assert_eq!(cold["data"]["tests"]["suites_replayed"], 0);
    let cold_ev_id = cold["data"]["evidence"].as_str().unwrap();
    let cold_ev = ok_json(&home, &ws, &["evidence", "show", cold_ev_id, "--json"]);
    let cold_proof = &cold_ev["data"]["body"]["proof"];
    assert!(
        cold_proof["replayed_verified"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| !v
                .as_str()
                .unwrap_or("")
                .starts_with("tests:replayed_verified:"))
    );

    // 2. Warm repeat: 100% replay, 0 executed, 2 fsyncs, valid test_cache_roots & evidence verify.
    settle();
    let _warm_seed = ok_json(&home, &ws, &["test", "--workspace", "--json"]);
    settle();
    let warm = ok_json(&home, &ws, &["test", "--workspace", "--json"]);
    assert_eq!(warm["data"]["tests"]["suites_executed"], 0, "{warm}");
    assert!(
        warm["data"]["tests"]["suites_replayed"].as_u64().unwrap() >= 3,
        "{warm}"
    );
    assert!(
        warm["data"]["io"]["fsyncs"].as_u64().unwrap() <= 2,
        "{warm}"
    );
    let warm_ev_id = warm["data"]["evidence"].as_str().unwrap();
    let warm_ev = ok_json(&home, &ws, &["evidence", "show", warm_ev_id, "--json"]);
    let warm_proof = &warm_ev["data"]["body"]["proof"];
    assert!(
        warm_proof["replayed_verified"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v
                .as_str()
                .is_some_and(|s| s.starts_with("tests:replayed_verified:"))),
        "{warm_proof}"
    );
    let roots = &warm_ev["data"]["body"]["body"]["test_cache_roots"];
    assert!(!roots["records"].as_array().unwrap().is_empty(), "{roots}");
    assert!(!roots["blobs"].as_array().unwrap().is_empty(), "{roots}");

    let verify = ok_json(&home, &ws, &["evidence", "verify", "--json"]);
    assert!(verify["data"]["proof_checked"].as_u64().unwrap() >= 2);
    assert!(
        verify["data"]["replayed_verified_records"]
            .as_u64()
            .unwrap()
            >= 1
    );

    // 3. --no-test-cache forces live execution without modifying cache.
    let no_cache = ok_json(
        &home,
        &ws,
        &[
            "test",
            "--workspace",
            "--no-test-cache",
            "--why-rerun",
            "--json",
        ],
    );
    assert!(
        no_cache["data"]["tests"]["suites_executed"]
            .as_u64()
            .unwrap()
            >= 3
    );
    assert_eq!(no_cache["data"]["tests"]["suites_replayed"], 0);
    assert!(
        no_cache["data"]["why_rerun"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["reason"] == "test_no_cache_flag"),
        "{no_cache}"
    );

    // 4. Editing an unrelated crate `b` does NOT invalidate `a`'s TestResultRecord.
    write_file(
        &ws.join("b/src/lib.rs"),
        "pub fn b_val() -> i32 { 8 }\n\
         #[cfg(test)]\n\
         mod tests {\n    #[test]\n    fn b_unit_ok() { assert_eq!(super::b_val(), 8); }\n}\n",
    );
    settle();
    let after_b = ok_json(&home, &ws, &["test", "--workspace", "--json"]);
    let reports = after_b["data"]["tests"]["suite_reports"]
        .as_array()
        .unwrap();
    let a_rt = reports
        .iter()
        .find(|r| r["suite"] == "a::test:rt")
        .expect("a::test:rt report");
    assert_eq!(a_rt["status"], "replayed_verified", "{a_rt}");

    // 5. Editing untracked runtime-read file `a/data.txt` invalidates ReadPatch Phase 2.
    write_file(&ws.join("a/data.txt"), "v2\n");
    settle();
    let stale_out = xqua(
        &home,
        &ws,
        &["test", "--workspace", "--why-rerun", "--json"],
    );
    assert_eq!(
        stale_out.status.code(),
        Some(101),
        "{}",
        stderr_str(&stale_out)
    );
    let stale_json = json_stdout(&stale_out);
    assert!(
        stale_json["data"]["why_rerun"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["unit"] == "a::test:rt" && e["reason"] == "test_read_patch_stale"),
        "{stale_json}"
    );
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn test_linux_seccomp_impurity_sensing_withholds_caching() {
    let root = unique("tc-linux-impure");
    let home = root.join("home");
    let ws = root.join("ws");
    let outside_file = root.join("outside-secret.txt");
    write_file(&outside_file, "external-data\n");
    write_home_config(&home, "");
    write_file(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"imp\"]\n",
    );
    write_file(
        &ws.join("imp/Cargo.toml"),
        "[package]\nname = \"imp\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.join("imp/src/lib.rs"), "pub fn ok() -> i32 { 1 }\n");
    write_file(
        &ws.join("imp/tests/write_ws.rs"),
        r#"#[test]
fn writes_into_workspace() {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("dirty.txt");
    std::fs::write(&p, "oops").unwrap();
    let _ = std::fs::remove_file(&p);
}
"#,
    );
    write_file(
        &ws.join("imp/tests/read_outside.rs"),
        &format!(
            "#[test]\nfn reads_outside_workspace() {{\n    let _ = std::fs::read_to_string({:?});\n}}\n",
            outside_file.to_string_lossy()
        ),
    );
    write_file(
        &ws.join("imp/tests/net_probe.rs"),
        r#"#[test]
fn tries_tcp_connect() {
    let _ = std::net::TcpStream::connect(("127.0.0.1", 1));
}
"#,
    );
    write_file(
        &ws.join("imp/tests/nondet.rs"),
        r#"#[test]
fn reads_proc_uptime() {
    let _ = std::fs::read_to_string("/proc/uptime");
}
"#,
    );
    write_file(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"imp\"\nversion = \"0.1.0\"\n",
    );
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    adopt_toolchain(&home, &ws);
    settle();

    // First run executes all 4 impure suites without a sandbox and withholds caching.
    let r1 = ok_json(
        &home,
        &ws,
        &["test", "--workspace", "--why-rerun", "--json"],
    );
    assert_eq!(r1["data"]["tests"]["suites_replayed"], 0, "{r1}");
    assert!(
        r1["data"]["tests"]["cache_withheld"].as_u64().unwrap() >= 4,
        "{r1}"
    );
    let reasons: Vec<(&str, &str)> = r1["data"]["why_rerun"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| Some((e["unit"].as_str()?, e["reason"].as_str()?)))
        .collect();
    assert!(
        reasons.contains(&("imp::test:write_ws", "test_unexpected_write")),
        "{reasons:?}"
    );
    assert!(
        reasons.contains(&("imp::test:read_outside", "test_outside_root")),
        "{reasons:?}"
    );
    assert!(
        reasons.contains(&("imp::test:net_probe", "test_network_attempt")),
        "{reasons:?}"
    );
    assert!(
        reasons.contains(&("imp::test:nondet", "test_nondet_probe")),
        "{reasons:?}"
    );

    let ev_id = r1["data"]["evidence"].as_str().unwrap();
    let ev = ok_json(&home, &ws, &["evidence", "show", ev_id, "--json"]);
    assert!(
        ev["data"]["body"]["proof"]["unverified"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v
                .as_str()
                .is_some_and(|s| s.starts_with("tests:impure_suites="))),
        "{ev}"
    );

    // Second run must still NOT replay any impure suite (only pure empty lib/doctest suites may replay).
    settle();
    let r2 = ok_json(&home, &ws, &["test", "--workspace", "--json"]);
    assert_eq!(r2["data"]["tests"]["suites_executed"], 4, "{r2}");
    assert_eq!(r2["data"]["tests"]["cache_withheld"], 4, "{r2}");
    let r2_reports = r2["data"]["tests"]["suite_reports"].as_array().unwrap();
    for suite in [
        "imp::test:write_ws",
        "imp::test:read_outside",
        "imp::test:net_probe",
        "imp::test:nondet",
    ] {
        let rep = r2_reports
            .iter()
            .find(|r| r["suite"] == suite)
            .unwrap_or_else(|| panic!("missing suite report {suite}: {r2}"));
        assert_eq!(rep["status"], "executed", "{rep}");
        assert_eq!(rep["cache_status"], "withheld", "{rep}");
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn test_linux_remote_cas_portable_push_and_pull_across_homes() {
    let root = unique("tc-linux-remote");
    let home_a = root.join("home-a");
    let home_b = root.join("home-b");
    let home_c = root.join("home-c");
    let remote_dir = root.join("remote-cas");
    let remote_url = format!("file://{}", remote_dir.display());
    fs::create_dir_all(&remote_dir).expect("remote dir");

    write_home_config(
        &home_a,
        &format!(
            "[remote]\nurl = {remote_url:?}\nmode = \"read-write\"\n\n\
             [test]\nsandbox = \"auto\"\nnetwork = false\nenv_isolation = \"strict\"\n"
        ),
    );
    write_home_config(
        &home_b,
        &format!(
            "[remote]\nurl = {remote_url:?}\nmode = \"read\"\n\n\
             [test]\nsandbox = \"auto\"\nnetwork = false\nenv_isolation = \"strict\"\n"
        ),
    );
    write_home_config(
        &home_c,
        &format!(
            "[remote]\nurl = {remote_url:?}\nmode = \"read\"\n\n\
             [test]\nsandbox = \"auto\"\nnetwork = false\nenv_isolation = \"strict\"\n"
        ),
    );

    let ws = root.join("ws");
    create_simple_ws(&ws);
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    adopt_toolchain(&home_a, &ws);
    settle();

    // Home A builds and runs tests, pushing portable TestResultRecord + blobs to remote CAS.
    let run_a = ok_json(&home_a, &ws, &["test", "--workspace", "--json"]);
    assert!(run_a["data"]["tests"]["suites_executed"].as_u64().unwrap() >= 2);
    let test_key_a = run_a["data"]["tests"]["suite_reports"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["suite"] == "a::lib")
        .and_then(|r| r["test_key"].as_str())
        .expect("a::lib test_key")
        .to_string();

    // Verify `xqua remote push --key <test_key>` and `--all` handle TestResultRecord cleanly.
    ok_json(
        &home_a,
        &ws,
        &["remote", "push", "--key", &test_key_a, "--json"],
    );
    ok_json(&home_a, &ws, &["remote", "push", "--all", "--json"]);

    // Home C pulls that single TestResultRecord explicitly via `xqua remote pull --key`.
    let pull_c = ok_json(
        &home_c,
        &ws,
        &["remote", "pull", "--key", &test_key_a, "--json"],
    );
    assert_eq!(pull_c["data"]["kind"], "record");

    // Home B runs `xqua test` from a fresh home and replays from RemoteCas!
    adopt_toolchain(&home_b, &ws);
    settle();
    let run_b = ok_json(&home_b, &ws, &["test", "--workspace", "--json"]);
    assert!(
        run_b["data"]["tests"]["suites_replayed"].as_u64().unwrap() >= 2,
        "expected remote replay on Home B: {run_b}"
    );
    assert_eq!(run_b["data"]["tests"]["suites_executed"], 0, "{run_b}");
    let reports = run_b["data"]["tests"]["suite_reports"].as_array().unwrap();
    let remote_n = reports
        .iter()
        .filter(|r| r["cache_status"] == "replayed_remote")
        .count();
    assert!(remote_n >= 1, "{run_b}");
    let ev_id = run_b["data"]["evidence"].as_str().unwrap();
    let ev = ok_json(&home_b, &ws, &["evidence", "show", ev_id, "--json"]);
    let lines: Vec<&str> = ev["data"]["body"]["proof"]["replayed_verified"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    let needle = format!("tests:replayed_remote={remote_n}");
    let verified_at = lines
        .iter()
        .position(|s| s.starts_with("tests:replayed_verified:"));
    let remote_at = lines.iter().position(|s| *s == needle);
    assert!(
        verified_at.is_some_and(|v| remote_at.is_some_and(|r| v < r)),
        "proof lines {lines:?}"
    );
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
#[test]
fn test_non_linux_honest_degradation_and_no_test_replay() {
    let root = unique("tc-nonlinux");
    let home = root.join("home");
    let ws = root.join("ws");
    write_home_config(&home, "");
    create_simple_ws(&ws);
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    adopt_toolchain(&home, &ws);
    settle();

    let r1 = ok_json(&home, &ws, &["test", "--workspace", "--json"]);
    assert_eq!(r1["data"]["tests"]["suites_replayed"], 0);
    settle();
    let r2 = ok_json(&home, &ws, &["test", "--workspace", "--json"]);
    assert_eq!(r2["data"]["tests"]["suites_replayed"], 0);
    assert!(r2["data"]["tests"]["suites_executed"].as_u64().unwrap() >= 2);
    let ev_id = r2["data"]["evidence"].as_str().unwrap();
    let ev = ok_json(&home, &ws, &["evidence", "show", ev_id, "--json"]);
    let proof = &ev["data"]["body"]["proof"];
    assert!(
        proof["unverified"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "readpatch:unverified"),
        "{proof}"
    );
    assert!(
        proof["replayed_verified"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| !v
                .as_str()
                .unwrap_or("")
                .starts_with("tests:replayed_verified:")),
        "{proof}"
    );
}

/// The `.crate` archive of a crate that is one empty library.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn empty_crate(name: &str) -> Vec<u8> {
    let manifest =
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut builder = tar::Builder::new(encoder);
    for (path, body) in [("Cargo.toml", manifest.as_str()), ("src/lib.rs", "")] {
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        builder
            .append_data(&mut header, format!("{name}-0.1.0/{path}"), body.as_bytes())
            .expect("append");
    }
    builder
        .into_inner()
        .expect("tar")
        .finish()
        .expect("crate file")
}

/// A test that keeps a copy of `Cargo.lock` in its temp directory reads the
/// real file again in the next run. With the copy still there, it passed
/// wrongly, and that pass was stored and replayed.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn a_copy_in_the_temp_dir_does_not_outlive_the_run() {
    use sha2::Digest;
    use xqua_test_support::registry::{RegistryEntry, RegistryServer};
    let root = unique("tc-temp-copy");
    let home = root.join("home");
    let ws = root.join("ws");
    write_home_config(&home, "");

    let mut entries = Vec::new();
    let mut locked = BTreeMap::new();
    for name in ["leaf", "extra"] {
        let krate = empty_crate(name);
        let sum = xqua_cas::hash::hex_encode(&sha2::Sha256::digest(&krate));
        entries.push(RegistryEntry::new(
            format!("/{}", xqua_fetch::index::index_path(name)),
            format!(
                "{{\"name\":\"{name}\",\"vers\":\"0.1.0\",\"deps\":[],\"cksum\":\"{sum}\",\"features\":{{}},\"yanked\":false}}\n"
            ),
        ));
        entries.push(RegistryEntry::new(
            format!("/crates/{name}/0.1.0/download"),
            krate,
        ));
        locked.insert(
            name,
            format!(
                "\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n\
                 source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
                 checksum = \"{sum}\"\n"
            ),
        );
    }
    let server = RegistryServer::start(entries).expect("registry");
    server.set_entry(RegistryEntry::new(
        "/config.json",
        format!("{{\"dl\":\"{}crates\"}}", server.url()),
    ));

    let member = |name: &str, dependency: &str| {
        write_file(
            &ws.join(name).join("Cargo.toml"),
            &format!(
                "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
                 [dependencies]\n{dependency}"
            ),
        );
        write_file(&ws.join(name).join("src/lib.rs"), "");
    };
    let package = |name: &str, dependencies: &str| {
        format!("\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n{dependencies}")
    };
    write_file(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\", \"other\"]\n",
    );
    write_file(&ws.join(".gitignore"), "/target\n/xqua.lock\n");
    member("app", "leaf = \"0.1.0\"\n");
    member("other", "");
    let app = package("app", "dependencies = [\n \"leaf\",\n]\n");
    write_file(
        &ws.join("Cargo.lock"),
        &format!(
            "version = 4\n{app}{}{}",
            locked["leaf"],
            package("other", "")
        ),
    );
    write_file(
        &ws.join("app/tests/lock.rs"),
        r#"#[test]
fn lock_has_no_extra() {
    let copy = std::env::temp_dir().join("Cargo.lock");
    if !copy.exists() {
        std::fs::copy(concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.lock"), &copy).unwrap();
    }
    assert!(!std::fs::read_to_string(&copy).unwrap().contains("extra"));
}
"#,
    );
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    adopt_toolchain(&home, &ws);
    let fetch = ["fetch", "--registry", &server.url()];
    ok(&xqua(&home, &ws, &fetch), "fetch");
    settle();
    let args = ["test", "-p", "app", "--test", "lock", "--json"];
    let first = ok_json(&home, &ws, &args);
    assert_eq!(
        first["data"]["tests"]["suite_reports"][0]["cache_status"], "cached",
        "{first}"
    );

    member("other", "extra = \"0.1.0\"\n");
    write_file(
        &ws.join("Cargo.lock"),
        &format!(
            "version = 4\n{app}{}{}{}",
            locked["extra"],
            locked["leaf"],
            package("other", "dependencies = [\n \"extra\",\n]\n")
        ),
    );
    ok(&xqua(&home, &ws, &fetch), "fetch extra");
    settle();
    for _ in 0..2 {
        let run = xqua(&home, &ws, &args);
        assert_eq!(run.status.code(), Some(101), "{}", stdout_str(&run));
    }
}

/// A link from the temp directory into the workspace withholds the result. That
/// is found after the run, so the directory has to stay until then.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn a_link_out_of_the_temp_dir_withholds_the_result() {
    let root = unique("tc-temp-link");
    let home = root.join("home");
    let ws = root.join("ws");
    write_home_config(&home, "");
    create_simple_ws(&ws);
    write_file(&ws.join("a/data.txt"), "v1");
    write_file(
        &ws.join("a/tests/link.rs"),
        r#"#[test]
fn links_out() {
    let link = std::env::temp_dir().join("link");
    std::os::unix::fs::symlink(concat!(env!("CARGO_MANIFEST_DIR"), "/data.txt"), &link).unwrap();
}
"#,
    );
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    adopt_toolchain(&home, &ws);
    settle();
    let run = ok_json(&home, &ws, &["test", "-p", "a", "--test", "link", "--json"]);
    let report = &run["data"]["tests"]["suite_reports"][0];
    assert_eq!(report["cache_status"], "withheld", "{report}");
}

/// Suites, doctests, and retries, in parallel or not, each start with an empty
/// temp directory of their own, and none of them is left.
#[test]
fn every_execution_gets_its_own_empty_temp_dir() {
    let root = unique("tc-temp-fresh");
    let home = root.join("home");
    let ws = root.join("ws");
    write_home_config(&home, "[test]\nflake_detect = \"on\"\nflake_retries = 2\n");
    create_simple_ws(&ws);
    write_file(
        &ws.join("a/src/lib.rs"),
        "/// ```\n\
         /// let left = std::env::temp_dir().join(\"left\");\n\
         /// assert!(!left.exists());\n\
         /// std::fs::write(left, \"\").unwrap();\n\
         /// ```\n\
         pub fn a() {}\n\
         #[test]\n\
         fn starts_empty() {\n    \
             let temp = std::env::temp_dir();\n    \
             assert_eq!(std::fs::read_dir(&temp).unwrap().count(), 0);\n    \
             std::fs::write(temp.join(\"left\"), \"\").unwrap();\n\
         }\n",
    );
    write_file(
        &ws.join("b/tests/fails.rs"),
        r#"use std::io::Write;
#[test]
fn fails() {
    let temp = std::env::temp_dir();
    assert_eq!(std::fs::read_dir(&temp).unwrap().count(), 0);
    std::fs::write(temp.join("left"), "").unwrap();
    let log = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("log");
    let mut log = std::fs::OpenOptions::new().create(true).append(true).open(log).unwrap();
    writeln!(log, "{}", temp.display()).unwrap();
    panic!("retry");
}
"#,
    );
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    adopt_toolchain(&home, &ws);
    let args = [
        "test",
        "--workspace",
        "--no-test-cache",
        "--no-fail-fast",
        "--json",
    ];
    for extra in [&[][..], &["--sequential"]] {
        let run = xqua(&home, &ws, &[&args[..], extra].concat());
        assert_eq!(run.status.code(), Some(101), "{}", stderr_str(&run));
        let run = json_stdout(&run);
        for report in run["data"]["tests"]["suite_reports"].as_array().unwrap() {
            let fails = report["suite"] == "b::test:fails";
            assert_eq!(report["failed"], u64::from(fails), "{run}");
        }
    }
    let log = fs::read_to_string(ws.join("target/tmp/log")).expect("log");
    let mut dirs: Vec<&str> = log.lines().collect();
    assert_eq!(dirs.len(), 6, "{log}");
    // A Unix socket in there needs a short path: at most that of 0.10.
    let longest = home.join("build/scratch").join("0".repeat(64)).join("tmp");
    assert!(
        dirs.iter()
            .all(|dir| dir.len() <= longest.as_os_str().len())
    );
    dirs.sort_unstable();
    dirs.dedup();
    assert_eq!(dirs.len(), 6, "{log}");
    let left = fs::read_dir(home.join("build/scratch")).expect("scratch");
    assert_eq!(left.count(), 0);
}

#[test]
fn test_flake_quarantine_list_rerun_and_clear() {
    let root = unique("tc-quarantine");
    let home = root.join("home");
    write_home_config(&home, "");

    let (_sess, worktree) = setup_session_repo(
        &home,
        &root,
        "fq",
        &|repo_id| {
            format!(
                "[workspace]\nschema = 1\nname = \"fq-ws\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
                 [test]\nflake_detect = \"quarantine\"\nflake_retries = 2\nquarantine_threshold = 1\n\
                 quarantine_mode = \"warn\"\nquarantine = [\"app::test:pinned_it\"]\n"
            )
        },
        &|ws| {
            write_file(
                &ws.join("Cargo.toml"),
                "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n",
            );
            write_file(&ws.join(".gitignore"), "/target\n");
            write_file(
                &ws.join("app/Cargo.toml"),
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            );
            write_file(&ws.join("app/src/lib.rs"), "pub fn ok() -> i32 { 1 }\n");
            write_file(
                &ws.join("app/tests/flaky_it.rs"),
                r#"#[test]
fn flaky_once_then_pass() {
    let tmp = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let marker = tmp.join("flaky_once.marker");
    if !marker.exists() {
        std::fs::write(&marker, "1").unwrap();
        panic!("simulated transient flake");
    }
}
"#,
            );
            write_file(
                &ws.join("app/tests/pinned_it.rs"),
                "#[test]\nfn pinned_fails() { panic!(\"known pinned flake\"); }\n",
            );
            write_file(
                &ws.join("Cargo.lock"),
                "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
            );
        },
    );
    settle();

    // 1. First run: flaky_it fails once then passes on retry -> auto-quarantined (threshold = 1).
    //    Because flaky_it started Clean (not yet Quarantined), run1 exits 101 even under warn mode;
    //    pinned_it is already quarantined and emits warning without failing the suite itself.
    let run1_out = xqua(&home, &worktree, &["test", "--workspace", "--json"]);
    assert_eq!(
        run1_out.status.code(),
        Some(101),
        "{}",
        stderr_str(&run1_out)
    );
    let run1 = json_stdout(&run1_out);
    assert_eq!(run1["data"]["tests"]["flaky_suites"], 1, "{run1}");
    assert_eq!(run1["data"]["tests"]["quarantined_failed"], 1, "{run1}");

    // 1b. Subsequent run without --rerun-flaky: flaky_it is now Quarantined (passes cleanly with marker)
    //     and pinned_it is Quarantined (still fails), so quarantine_mode = "warn" exits 0!
    let run2 = ok_json(&home, &worktree, &["test", "--workspace", "--json"]);
    assert_eq!(run2["data"]["tests"]["quarantined_failed"], 1, "{run2}");

    // 2. --quarantine-list surfaces both auto-quarantined and pinned entries; human mode doesn't emit buildkey=.
    let qlist_json = ok_json(&home, &worktree, &["test", "--quarantine-list", "--json"]);
    let entries = qlist_json["data"]["entries"].as_array().unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e["suite_id"] == "app::test:flaky_it" && e["state"] == "quarantined"),
        "{qlist_json}"
    );
    assert!(
        entries
            .iter()
            .any(|e| e["suite_id"] == "app::test:pinned_it" && e["pinned"] == true),
        "{qlist_json}"
    );
    let qlist_human = xqua(&home, &worktree, &["test", "--quarantine-list"]);
    ok(&qlist_human, "quarantine-list human");
    let human_out = stdout_str(&qlist_human);
    assert!(human_out.contains("app::test:flaky_it"), "{human_out}");
    assert!(!human_out.contains("buildkey="), "{human_out}");
    assert!(!stderr_str(&qlist_human).contains("buildkey="));

    // 3. --rerun-flaky bypasses warn leniency: pinned_it fails -> exit 101;
    //    flaky_it (marker already exists -> clean pass on first try) graduates back to Clean!
    let rerun = xqua(
        &home,
        &worktree,
        &["test", "--workspace", "--rerun-flaky", "--json"],
    );
    assert_eq!(rerun.status.code(), Some(101), "{}", stderr_str(&rerun));
    let qlist_after_grad = ok_json(&home, &worktree, &["test", "--quarantine-list", "--json"]);
    assert!(
        !qlist_after_grad["data"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["suite_id"] == "app::test:flaky_it"),
        "{qlist_after_grad}"
    );

    // 4. --quarantine-clear refuses pinned suite with test.quarantine_pinned (exit 1).
    let clear_pinned = xqua(
        &home,
        &worktree,
        &[
            "test",
            "--quarantine-clear",
            "app::test:pinned_it",
            "--json",
        ],
    );
    assert_eq!(clear_pinned.status.code(), Some(1));
    assert_eq!(error_code(&clear_pinned), "test.quarantine_pinned");

    // 5. --quarantine-clear all human output stays clean.
    let clear_all = xqua(&home, &worktree, &["test", "--quarantine-clear", "all"]);
    ok(&clear_all, "quarantine-clear all human");
    assert!(stdout_str(&clear_all).contains("quarantine-clear target=all"));
    assert!(!stdout_str(&clear_all).contains("buildkey="));
}

#[test]
fn test_gate_replay_policy_and_forbidden_configs() {
    let root = unique("tc-gate-policy");
    let home = root.join("home");
    write_home_config(&home, "");

    // 1. Refuse [test].env_isolation = "inherit" strictly on Mode::Test gates, allow Mode::Check.
    let (sess_inh, wt_inh) = setup_session_repo(
        &home,
        &root,
        "g-inh",
        &|repo_id| {
            format!(
                "[workspace]\nschema = 1\nname = \"g-inh-ws\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
                 [test]\nenv_isolation = \"inherit\"\n\n\
                 [gates]\nrequired = [\"test\"]\n\
                 [[gates.checks]]\nname = \"check\"\nargv = [\"xqua\", \"check\", \"--workspace\"]\n\
                 [[gates.checks]]\nname = \"test\"\nargv = [\"xqua\", \"test\", \"--workspace\"]\n"
            )
        },
        &create_simple_ws,
    );
    let check_gate = xqua(
        &home,
        &wt_inh,
        &[
            "run",
            "--in",
            &sess_inh,
            "--gate",
            "check",
            "--json",
            "--",
            "xqua",
            "check",
            "--workspace",
        ],
    );
    ok(
        &check_gate,
        "check gate allowed under env_isolation=inherit",
    );

    let test_gate_inh = xqua(
        &home,
        &wt_inh,
        &[
            "run",
            "--in",
            &sess_inh,
            "--gate",
            "test",
            "--json",
            "--",
            "xqua",
            "test",
            "--workspace",
        ],
    );
    assert_eq!(test_gate_inh.status.code(), Some(2));
    assert_eq!(error_code(&test_gate_inh), "gate.env_inherit_forbidden");

    // 2. Refuse [test].quarantine_mode = "warn" on Mode::Test gates.
    let (sess_warn, wt_warn) = setup_session_repo(
        &home,
        &root,
        "g-warn",
        &|repo_id| {
            format!(
                "[workspace]\nschema = 1\nname = \"g-warn-ws\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
                 [test]\nquarantine_mode = \"warn\"\n\n\
                 [gates]\nrequired = [\"test\"]\n\
                 [[gates.checks]]\nname = \"test\"\nargv = [\"xqua\", \"test\", \"--workspace\"]\n"
            )
        },
        &create_simple_ws,
    );
    let test_gate_warn = xqua(
        &home,
        &wt_warn,
        &[
            "run",
            "--in",
            &sess_warn,
            "--gate",
            "test",
            "--json",
            "--",
            "xqua",
            "test",
            "--workspace",
        ],
    );
    assert_eq!(test_gate_warn.status.code(), Some(2));
    assert_eq!(error_code(&test_gate_warn), "gate.env_inherit_forbidden");

    // 3. Quarantine enforcement in gate (allow_quarantined = false refuses; true allows)
    //    + test_cache = "off" vs "verified_only".
    let (sess_pol, wt_pol) = setup_session_repo(
        &home,
        &root,
        "g-pol",
        &|repo_id| {
            format!(
                "[workspace]\nschema = 1\nname = \"g-pol-ws\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
                 [test]\nsandbox = \"auto\"\nnetwork = false\nenv_isolation = \"strict\"\n\n\
                 [gates]\nrequired = [\"t_off\"]\ntest_cache = \"off\"\n\
                 [[gates.checks]]\nname = \"t_off\"\nargv = [\"xqua\", \"test\", \"--workspace\"]\n\
                 [[gates.checks]]\nname = \"t_ver\"\nargv = [\"xqua\", \"test\", \"--workspace\"]\ntest_cache = \"verified_only\"\n"
            )
        },
        &create_simple_ws,
    );
    settle();

    // Seed portable cache via dev run first, then run gate `t_off` (must execute live)
    // and `t_ver` (replays on Linux, executes fresh on macOS/Windows).
    ok_json(&home, &wt_pol, &["test", "--workspace", "--json"]);
    settle();

    let off_res = ok_json(
        &home,
        &wt_pol,
        &[
            "run",
            "--in",
            &sess_pol,
            "--gate",
            "t_off",
            "--json",
            "--",
            "xqua",
            "test",
            "--workspace",
        ],
    );
    assert_eq!(off_res["data"]["exit"], 0);

    let ver_res = ok_json(
        &home,
        &wt_pol,
        &[
            "run",
            "--in",
            &sess_pol,
            "--gate",
            "t_ver",
            "--json",
            "--",
            "xqua",
            "test",
            "--workspace",
        ],
    );
    assert_eq!(ver_res["data"]["exit"], 0);

    let evs = ok_json(
        &home,
        &wt_pol,
        &[
            "evidence",
            "ls",
            "--session",
            &sess_pol,
            "--kind",
            "gate",
            "--json",
        ],
    );
    let gate_ids: Vec<&str> = evs["data"]["records"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["id"].as_str())
        .collect();
    assert_eq!(gate_ids.len(), 2);

    let g_off_ev = ok_json(&home, &wt_pol, &["evidence", "show", gate_ids[0], "--json"]);
    let g_off_proof = &g_off_ev["data"]["body"]["proof"];
    assert!(
        g_off_proof["replayed_verified"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| !v
                .as_str()
                .unwrap_or("")
                .starts_with("tests:replayed_verified:")),
        "{g_off_proof}"
    );

    let g_ver_ev = ok_json(&home, &wt_pol, &["evidence", "show", gate_ids[1], "--json"]);
    let g_ver_proof = &g_ver_ev["data"]["body"]["proof"];
    if cfg!(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )) {
        assert!(
            g_ver_proof["replayed_verified"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v
                    .as_str()
                    .is_some_and(|s| s.starts_with("tests:replayed_verified:"))),
            "{g_ver_proof}"
        );
    } else {
        assert!(
            g_ver_proof["replayed_verified"]
                .as_array()
                .unwrap()
                .iter()
                .all(|v| !v
                    .as_str()
                    .unwrap_or("")
                    .starts_with("tests:replayed_verified:")),
            "{g_ver_proof}"
        );
    }

    // 4. Pinned quarantine in gate: default allow_quarantined = false fails with gate.quarantined_test.
    let (sess_q, wt_q) = setup_session_repo(
        &home,
        &root,
        "g-quar",
        &|repo_id| {
            format!(
                "[workspace]\nschema = 1\nname = \"g-quar-ws\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
                 [test]\nquarantine = [\"a::lib\"]\n\n\
                 [gates]\nrequired = [\"t_deny\"]\n\
                 [[gates.checks]]\nname = \"t_deny\"\nargv = [\"xqua\", \"test\", \"--workspace\"]\n\
                 [[gates.checks]]\nname = \"t_allow\"\nargv = [\"xqua\", \"test\", \"--workspace\"]\nallow_quarantined = true\n"
            )
        },
        &create_simple_ws,
    );
    let deny_out = xqua(
        &home,
        &wt_q,
        &[
            "run",
            "--in",
            &sess_q,
            "--gate",
            "t_deny",
            "--json",
            "--",
            "xqua",
            "test",
            "--workspace",
        ],
    );
    assert_eq!(deny_out.status.code(), Some(2));
    assert_eq!(error_code(&deny_out), "gate.quarantined_test");

    let allow_out = ok_json(
        &home,
        &wt_q,
        &[
            "run",
            "--in",
            &sess_q,
            "--gate",
            "t_allow",
            "--json",
            "--",
            "xqua",
            "test",
            "--workspace",
        ],
    );
    assert_eq!(allow_out["data"]["exit"], 0);
}

#[test]
fn test_filter_pruning_binary_doctest_and_conservative_macros() {
    let root = unique("tc-filter-prune");
    let home = root.join("home");
    let ws = root.join("ws");
    write_home_config(&home, "");
    write_file(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"alpha\", \"beta\", \"mac\", \"cfgtest\", \"cust\"]\n",
    );
    write_file(
        &ws.join("alpha/Cargo.toml"),
        "[package]\nname = \"alpha\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.join("alpha/src/lib.rs"),
        "/// Doc sample.\n\
         /// ```\n\
         /// assert_eq!(alpha::val(), 1);\n\
         /// ```\n\
         pub fn val() -> i32 { 1 }\n\
         #[cfg(test)]\n\
         mod tests {\n    #[test]\n    fn alpha_target_needle() {}\n}\n",
    );
    write_file(
        &ws.join("beta/Cargo.toml"),
        "[package]\nname = \"beta\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.join("beta/src/lib.rs"),
        "pub fn b() -> i32 { 2 }\n\
         #[cfg(test)]\n\
         mod tests {\n    #[test]\n    fn beta_other() {}\n}\n",
    );
    write_file(
        &ws.join("mac/Cargo.toml"),
        "[package]\nname = \"mac\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.join("mac/src/lib.rs"),
        "macro_rules! gen_test {\n    ($name:ident) => {\n        #[test]\n        fn $name() {}\n    };\n}\n\
         gen_test!(alpha_target_needle);\n",
    );
    write_file(
        &ws.join("cfgtest/Cargo.toml"),
        "[package]\nname = \"cfgtest\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.join("cfgtest/src/lib.rs"),
        "#[cfg_attr(all(), test)]\nfn alpha_target_needle() {}\n",
    );
    write_file(
        &ws.join("cust/Cargo.toml"),
        "[package]\nname = \"cust\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [[test]]\nname = \"cust_it\"\npath = \"tests/cust_it.rs\"\nharness = false\n",
    );
    write_file(&ws.join("cust/src/lib.rs"), "pub fn helper() {}\n");
    write_file(&ws.join("cust/tests/cust_it.rs"), "fn main() {}\n");
    write_file(
        &ws.join("Cargo.lock"),
        "version = 4\n\n\
         [[package]]\nname = \"alpha\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"beta\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"mac\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"cfgtest\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"cust\"\nversion = \"0.1.0\"\n",
    );
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    adopt_toolchain(&home, &ws);
    settle();

    // Filter `alpha_target_needle` prunes `beta::lib` + `alpha` doctest,
    // while keeping `alpha::lib`, `mac::lib` (macro_rules!), `cfgtest::lib` (#[cfg_attr(..., test)]),
    // and `cust::test:cust_it` (harness = false)!
    let filtered = ok_json(
        &home,
        &ws,
        &["test", "--workspace", "--json", "--", "alpha_target_needle"],
    );
    let tests = &filtered["data"]["tests"];
    assert!(
        tests["suites_pruned"].as_u64().unwrap() >= 1,
        "expected beta::lib and/or doctest pruned: {tests}"
    );
    assert_eq!(tests["doctests_passed"], 0, "{tests}");
    assert!(
        tests["passed"].as_u64().unwrap() >= 3,
        "mac and cfgtest must NOT be pruned: {tests}"
    );
    let report_suites: Vec<&str> = tests["suite_reports"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["suite"].as_str())
        .collect();
    assert!(report_suites.contains(&"alpha::lib"), "{report_suites:?}");
    assert!(report_suites.contains(&"mac::lib"), "{report_suites:?}");
    assert!(report_suites.contains(&"cfgtest::lib"), "{report_suites:?}");
    assert!(
        report_suites.contains(&"cust::test:cust_it"),
        "{report_suites:?}"
    );
    let beta_report = tests["suite_reports"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["suite"] == "beta::lib")
        .expect("beta::lib report");
    assert_eq!(beta_report["status"], "pruned", "{beta_report}");

    let ev_id = filtered["data"]["evidence"].as_str().unwrap();
    let ev = ok_json(&home, &ws, &["evidence", "show", ev_id, "--json"]);
    assert!(
        ev["data"]["body"]["proof"]["unverified"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v
                .as_str()
                .is_some_and(|s| s.starts_with("tests:pruned_by_filter="))),
        "{ev}"
    );

    // `--no-test-prune` disables pruning.
    let unpruned = ok_json(
        &home,
        &ws,
        &[
            "test",
            "--workspace",
            "--no-test-prune",
            "--json",
            "--",
            "alpha_target_needle",
        ],
    );
    assert_eq!(unpruned["data"]["tests"]["suites_pruned"], 0, "{unpruned}");
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn strict_test_config() -> &'static str {
    "[test]\nsandbox = \"auto\"\nnetwork = false\nenv_isolation = \"strict\"\n"
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
struct SeedServer {
    child: Child,
    addr: String,
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl SeedServer {
    fn start(data_dir: &Path, read_tok: &str, write_tok: &str) -> Self {
        fs::create_dir_all(data_dir).expect("server dir");
        let mut cmd = Command::new(BIN);
        cmd.args([
            "server",
            "--listen",
            "127.0.0.1:0",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--json",
            "--read-token-env",
            "TEST_READ_TOK",
            "--write-token-env",
            "TEST_WRITE_TOK",
        ])
        .env("TEST_READ_TOK", read_tok)
        .env("TEST_WRITE_TOK", write_tok)
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn xqua server");
        let stdout = child.stdout.take().expect("stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("server readiness");
        let ready: Value = serde_json::from_str(&line).unwrap_or_else(|err| {
            let mut stderr = String::new();
            if let Some(mut err_pipe) = child.stderr.take() {
                use std::io::Read;
                let _ = err_pipe.read_to_string(&mut stderr);
            }
            panic!("bad server readiness ({err}): {line:?} stderr={stderr}");
        });
        assert_eq!(ready["ok"], true, "{ready}");
        let addr = ready["data"]["listen"]
            .as_str()
            .expect("listen")
            .to_string();
        Self { child, addr }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl Drop for SeedServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn git_clone(src: &Path, dst: &Path) {
    let status = Command::new("git")
        .args(["clone", "--quiet"])
        .arg(src)
        .arg(dst)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .status()
        .expect("git clone");
    assert!(
        status.success(),
        "git clone {} -> {}",
        src.display(),
        dst.display()
    );
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn proof_of(home: &Path, cwd: &Path, run: &Value) -> Value {
    let ev_id = run["data"]["evidence"].as_str().expect("evidence id");
    ok_json(home, cwd, &["evidence", "show", ev_id, "--json"])["data"]["body"]["proof"].clone()
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn proof_count(proof: &Value, prefix: &str) -> Option<u64> {
    proof["replayed_verified"]
        .as_array()?
        .iter()
        .find_map(|line| {
            line.as_str()
                .and_then(|text| text.strip_prefix(prefix))?
                .parse()
                .ok()
        })
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn suite_keys(run: &Value) -> BTreeMap<String, String> {
    let mut keys = BTreeMap::new();
    for report in run["data"]["tests"]["suite_reports"].as_array().unwrap() {
        if let (Some(suite), Some(key)) = (report["suite"].as_str(), report["test_key"].as_str()) {
            keys.insert(suite.to_string(), key.to_string());
        }
    }
    keys
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn init_strict_ws(home: &Path, ws: &Path) {
    write_home_config(home, strict_test_config());
    create_simple_ws(ws);
    git(ws, &["init", "-q", "-b", "main"]);
    commit_all(ws, "init");
    adopt_toolchain(home, ws);
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn forge_record_scope(url: &str, key: &str, read_tok: &str, write_tok: &str) {
    let record_url = format!("{url}/v1/records/{key}");
    let got = ureq::get(&record_url)
        .set("Authorization", &format!("Bearer {read_tok}"))
        .call()
        .unwrap_or_else(|err| panic!("get record {key}: {err}"));
    let mut value: Value =
        serde_json::from_str(&got.into_string().expect("record body")).expect("record json");
    assert_eq!(value["key"], key);
    assert_eq!(value["replay_scope"], "portable", "{value}");
    value["replay_scope"] = Value::String("local".into());
    let body = serde_json::to_vec(&value).expect("forged body");
    let digest = xqua_cas::hash::hex_encode(&xqua_cas::hash::hash_bytes(
        xqua_cas::hash::DOMAIN_RECORD,
        &body,
    ));
    match ureq::put(&record_url)
        .set("Authorization", &format!("Bearer {write_tok}"))
        .set("Content-Type", "application/json")
        .set("X-Xqua-Record-Digest", &digest)
        .send_bytes(&body)
    {
        Ok(resp) => assert!(
            matches!(resp.status(), 200 | 201),
            "forge status {}",
            resp.status()
        ),
        Err(ureq::Error::Status(code, resp)) => panic!(
            "forge put {code}: {}",
            resp.into_string().unwrap_or_default()
        ),
        Err(err) => panic!("forge put {err}"),
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn seed_replay_across_homes_and_checkout_paths() {
    let root = unique("tc-seed-cross");
    let read_tok = "seed-read-token-aaa";
    let write_tok = "seed-write-token-bbb";
    let server = SeedServer::start(&root.join("srv"), read_tok, write_tok);
    let url = server.url();
    let home_a = root.join("home-a");
    let home_b = root.join("home-b");
    let ws = root.join("ws");
    let ws2 = root.join("ws-clone");
    init_strict_ws(&home_a, &ws);
    git_clone(&ws, &ws2);
    write_home_config(&home_b, strict_test_config());
    adopt_toolchain(&home_b, &ws2);
    settle();

    let producer_env = [
        ("XQUA_REMOTE_URL", url.as_str()),
        ("XQUA_REMOTE_MODE", "read-write"),
        ("XQUA_REMOTE_TOKEN", write_tok),
        ("XQUA_REMOTE_REQUIRE", "1"),
    ];
    let run_a = ok_env(
        &home_a,
        &ws,
        &["test", "--workspace", "--json"],
        &producer_env,
    );
    assert!(run_a["data"]["tests"]["suites_executed"].as_u64().unwrap() >= 2);
    ok_env(
        &home_a,
        &ws,
        &["remote", "push", "--all", "--json"],
        &producer_env,
    );

    settle();
    let consumer_env = [
        ("XQUA_REMOTE_URL", url.as_str()),
        ("XQUA_REMOTE_MODE", "read"),
        ("XQUA_REMOTE_TOKEN", read_tok),
        ("XQUA_REMOTE_REQUIRE", "1"),
    ];
    let run_b = ok_env(
        &home_b,
        &ws2,
        &["test", "--workspace", "--json"],
        &consumer_env,
    );
    let produced = suite_keys(&run_a);
    let reports = run_b["data"]["tests"]["suite_reports"].as_array().unwrap();
    let mut remote_n = 0usize;
    for report in reports {
        let suite = report["suite"].as_str().unwrap();
        let cache = report["cache_status"].as_str().unwrap();
        let status = report["status"].as_str().unwrap();
        let key = report["test_key"].as_str();
        if cache == "replayed_remote" {
            remote_n += 1;
            assert_eq!(
                produced.get(suite).map(String::as_str),
                key,
                "remote hit key mismatch for {suite}: {report}"
            );
        } else {
            assert_eq!(status, "executed", "{report}");
            if let (Some(prod), Some(got)) = (produced.get(suite), key) {
                assert_ne!(prod, got, "executed suite kept the producer key: {report}");
            }
        }
    }
    let proof = proof_of(&home_b, &ws2, &run_b);
    let hits = proof_count(&proof, "engine:remote_shared_hits=");
    assert!(hits.is_some_and(|n| n > 0), "{proof}");
    assert_eq!(run_b["data"]["remote"]["hits"].as_u64(), hits, "{run_b}");
    let lines: Vec<&str> = proof["replayed_verified"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    if remote_n > 0 {
        let needle = format!("tests:replayed_remote={remote_n}");
        let verified_at = lines
            .iter()
            .position(|s| s.starts_with("tests:replayed_verified:"));
        let remote_at = lines.iter().position(|s| *s == needle);
        assert!(
            verified_at.is_some_and(|v| remote_at.is_some_and(|r| v < r)),
            "{lines:?}"
        );
    } else {
        assert!(
            lines
                .iter()
                .all(|s| !s.starts_with("tests:replayed_remote=")),
            "{lines:?}"
        );
    }
    eprintln!("cross_path_replay={}", remote_n > 0);
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn remote_forged_local_scope_record_under_portable_key_misses() {
    let root = unique("tc-seed-forge");
    let read_tok = "forge-read-token-aaa";
    let write_tok = "forge-write-token-bbb";
    let server = SeedServer::start(&root.join("srv"), read_tok, write_tok);
    let url = server.url();
    let home_a = root.join("home-a");
    let home_b = root.join("home-b");
    let home_c = root.join("home-c");
    let ws = root.join("ws");
    init_strict_ws(&home_a, &ws);
    write_home_config(&home_b, strict_test_config());
    write_home_config(&home_c, strict_test_config());
    adopt_toolchain(&home_b, &ws);
    adopt_toolchain(&home_c, &ws);
    settle();

    let write_env = [
        ("XQUA_REMOTE_URL", url.as_str()),
        ("XQUA_REMOTE_MODE", "read-write"),
        ("XQUA_REMOTE_TOKEN", write_tok),
        ("XQUA_REMOTE_REQUIRE", "1"),
    ];
    ok_env(&home_a, &ws, &["test", "--workspace", "--json"], &write_env);
    ok_env(
        &home_a,
        &ws,
        &["remote", "push", "--all", "--json"],
        &write_env,
    );
    let read_env = [
        ("XQUA_REMOTE_URL", url.as_str()),
        ("XQUA_REMOTE_MODE", "read"),
        ("XQUA_REMOTE_TOKEN", read_tok),
        ("XQUA_REMOTE_REQUIRE", "1"),
    ];
    settle();
    let run_b = ok_env(&home_b, &ws, &["test", "--workspace", "--json"], &read_env);
    let replayed: Vec<(String, String)> = run_b["data"]["tests"]["suite_reports"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["cache_status"] == "replayed_remote")
        .map(|r| {
            (
                r["suite"].as_str().unwrap().to_string(),
                r["test_key"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert!(!replayed.is_empty(), "control replay missed: {run_b}");
    for (_, key) in &replayed {
        forge_record_scope(&url, key, read_tok, write_tok);
    }

    settle();
    let run_c = ok_env(&home_c, &ws, &["test", "--workspace", "--json"], &read_env);
    let reports = run_c["data"]["tests"]["suite_reports"].as_array().unwrap();
    for (suite, key) in &replayed {
        let report = reports
            .iter()
            .find(|r| r["suite"] == suite.as_str())
            .unwrap_or_else(|| panic!("missing {suite} in {run_c}"));
        assert_ne!(report["cache_status"], "replayed_remote", "{report}");
        assert_eq!(report["status"], "executed", "{report}");
        assert_eq!(report["test_key"], key.as_str(), "{report}");
    }
    let proof = proof_of(&home_c, &ws, &run_c);
    let lines = proof["replayed_verified"].as_array().unwrap();
    assert!(
        lines.iter().all(|v| !v
            .as_str()
            .unwrap_or("")
            .starts_with("tests:replayed_remote=")),
        "{proof}"
    );
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn remote_test_auto_push_with_read_token_counts_error_not_silent() {
    let root = unique("tc-seed-read-push");
    let read_tok = "autopush-read-token-aaa";
    let write_tok = "autopush-write-token-bbb";
    let server = SeedServer::start(&root.join("srv"), read_tok, write_tok);
    let url = server.url();
    let home_a = root.join("home-a");
    let home_b = root.join("home-b");
    let ws = root.join("ws");
    init_strict_ws(&home_a, &ws);
    write_home_config(&home_b, strict_test_config());
    settle();

    let run_a = ok_env(
        &home_a,
        &ws,
        &["test", "--workspace", "--json"],
        &[
            ("XQUA_REMOTE_URL", url.as_str()),
            ("XQUA_REMOTE_MODE", "read-write"),
            ("XQUA_REMOTE_TOKEN", read_tok),
        ],
    );
    let errors = run_a["data"]["remote"]["errors"].as_u64().unwrap();
    assert!(errors >= 1, "{run_a}");
    let proof = proof_of(&home_a, &ws, &run_a);
    let needle = format!("remote:errors={errors}");
    assert!(
        proof["unverified"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some(needle.as_str())),
        "{proof}"
    );
    let key = run_a["data"]["tests"]["suite_reports"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|r| r["test_key"].as_str())
        .expect("producer test_key")
        .to_string();
    let pull = xqua_env(
        &home_b,
        &ws,
        &["remote", "pull", "--key", &key, "--json"],
        &[
            ("XQUA_REMOTE_URL", url.as_str()),
            ("XQUA_REMOTE_MODE", "read"),
            ("XQUA_REMOTE_TOKEN", write_tok),
        ],
    );
    assert_eq!(pull.status.code(), Some(2), "{}", stderr_str(&pull));
    assert_eq!(error_code(&pull), "remote.not_found");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
const SANDBOXED: &str = "[test]\nsandbox = \"auto\"\n";

/// Package `p` with one integration test per `(name, body)`; `{outside}` in a body is
/// a directory next to the workspace. The home turns the sandbox on.
#[cfg(any(target_os = "linux", target_os = "macos"))]
struct Suites {
    home: PathBuf,
    ws: PathBuf,
    outside: PathBuf,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Suites {
    /// `test_table` holds more lines of `[test]` in the home.
    fn new(tag: &str, test_table: &str, tests: &[(&str, &str)]) -> Self {
        let root = fs::canonicalize(unique(tag)).expect("canonical");
        let suites = Self {
            home: root.join("home"),
            ws: root.join("ws"),
            outside: root.join("outside"),
        };
        write_home_config(&suites.home, &format!("{SANDBOXED}{test_table}"));
        fs::create_dir_all(&suites.outside).expect("outside");
        suites.file(
            "Cargo.toml",
            "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        suites.file(
            "Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"p\"\nversion = \"0.1.0\"\n",
        );
        suites.file("src/lib.rs", "");
        for (name, body) in tests {
            let body = body.replace("{outside}", suites.outside.to_str().expect("utf8"));
            let text = format!("#[test]\nfn t() {{\n    {body}\n}}\n");
            suites.file(&format!("tests/{name}.rs"), &text);
        }
        adopt_toolchain(&suites.home, &suites.ws);
        settle();
        suites
    }

    fn file(&self, path: &str, text: &str) {
        write_file(&self.ws.join(path), text);
    }

    /// `[test]` of the repository.
    fn repo_table(&self, table: &str) {
        self.file(
            "xqua.toml",
            &format!("[workspace]\nschema = 1\nname = \"p\"\nmembers = []\n\n[test]\n{table}\n"),
        );
    }

    /// The exit code, `data.tests`, and stderr of `xqua test ARGS`.
    fn test(&self, args: &[&str]) -> (Option<i32>, Value, String) {
        let mut argv = vec!["test", "--json"];
        argv.extend(args);
        let out = xqua(&self.home, &self.ws, &argv);
        let tests = json_stdout(&out)["data"]["tests"].clone();
        (out.status.code(), tests, stderr_str(&out))
    }

    /// The note of a run that must fail; stderr shows the same text.
    fn failing_note(&self, args: &[&str]) -> String {
        let (code, tests, stderr) = self.test(args);
        assert_eq!(code, Some(101), "{args:?}: {tests}\n{stderr}");
        let note = tests["sandbox_note"].as_str().unwrap_or_default();
        assert!(
            !note.is_empty() && stderr.contains(note),
            "{tests}\n{stderr}"
        );
        note.to_string()
    }

    fn passes(&self, args: &[&str]) -> Value {
        let (code, tests, stderr) = self.test(args);
        assert_eq!(code, Some(0), "{args:?}: {tests}\n{stderr}");
        tests
    }
}

/// Whether failed suites have a trace that can name a path.
#[cfg(any(target_os = "linux", target_os = "macos"))]
const NAMES_PATHS: bool = cfg!(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
));

#[cfg(any(target_os = "linux", target_os = "macos"))]
const WRITES_OUTSIDE: &str = r#"std::fs::write("{outside}/x", "x").unwrap();"#;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const LISTENS: &str = r#"std::net::TcpListener::bind("127.0.0.1:0").unwrap();"#;

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn auto_denies_write_outside_workspace() {
    let suites = Suites::new("tc-auto-write", "", &[("outside", WRITES_OUTSIDE)]);
    let written = suites.outside.join("x");
    let note = suites.failing_note(&[]);
    assert!(!written.exists());
    if NAMES_PATHS {
        let want = format!("tried to write {},", written.display());
        assert!(note.contains(&want), "{note}");
        assert!(!note.contains("old default"), "{note}");
    } else {
        assert!(note.contains("If they pass with --sandbox trace"), "{note}");
    }

    // A repository cannot open it, and the run says so.
    suites.repo_table("sandbox = \"off\"");
    let note = suites.failing_note(&[]);
    assert!(note.contains("asks for [test] sandbox = \"off\""), "{note}");
    assert!(!written.exists());

    let tests = suites.passes(&["--sandbox", "trace"]);
    assert_eq!(tests["sandbox"], "off", "{tests}");
    assert!(written.exists());
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn auto_allows_loopback_and_tempdir() {
    let body = r#"let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    let file = std::env::temp_dir().join("x");
    std::fs::write(&file, "x").unwrap();
    assert_eq!(std::fs::read(&file).unwrap(), b"x");"#;
    let suites = Suites::new("tc-auto-open", "", &[("local", body)]);
    let tests = suites.passes(&[]);
    assert_ne!(tests["sandbox"], "off", "{tests}");
}

/// By default, tests run in the OS sandbox (`auto`). `trace` and `off` open it, while
/// repositories can only tighten it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn default_is_auto_and_each_setting_controls_the_sandbox() {
    let suites = Suites::new("tc-default", "", &[("outside", WRITES_OUTSIDE)]);
    let written = suites.outside.join("x");
    let open = |args: &[&str]| {
        let tests = suites.passes(args);
        assert_eq!(tests["sandbox"], "off", "{args:?}: {tests}");
        fs::remove_file(&written).expect("written");
    };
    let closed = |args: &[&str]| {
        suites.failing_note(args);
        assert!(!written.exists(), "{args:?}");
    };
    write_home_config(&suites.home, "");
    closed(&[]);
    open(&["--sandbox", "trace"]);
    open(&["--sandbox", "off"]);
    for mode in ["auto", "require"] {
        suites.repo_table(&format!("sandbox = \"{mode}\""));
        closed(&[]);
        open(&["--sandbox", "trace"]);
    }
    // A repository cannot turn the default sandbox off.
    suites.repo_table("sandbox = \"off\"");
    let note = suites.failing_note(&[]);
    assert!(note.contains("Using auto."), "{note}");
    assert!(!written.exists());
    fs::remove_file(suites.ws.join("xqua.toml")).expect("xqua.toml");
    write_home_config(&suites.home, "[test]\nsandbox = \"trace\"\n");
    open(&[]);
    for mode in ["auto", "require"] {
        write_home_config(&suites.home, &format!("[test]\nsandbox = \"{mode}\"\n"));
        closed(&[]);
    }
}

/// `[test]` as 0.5.2 to 0.9.0 wrote it into every new home. 0.10.3 also wrote `confinement`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
const TEST_TABLE_0_5_2: &str = "[test]\ncache = \"auto\"\nsandbox = \"trace\"\n\
     env_isolation = \"fingerprint\"\nenv_allowlist = []\nnetwork = false\n\
     strict_ro_workspace = false\nfilter_prune = true\nflake_detect = \"off\"\n\
     quarantine_threshold = 2\nquarantine_ttl_secs = 604800\nquarantine_mode = \"strict\"\n";

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn sandbox_leaves_the_network_open_unless_a_file_closes_it() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let connects = format!("std::net::TcpStream::connect(\"{addr}\").unwrap();");
    let suites = Suites::new("tc-auto-network", "", &[("connects", &connects)]);
    let tests = suites.passes(&[]);
    let label = tests["sandbox"].as_str().unwrap_or_default();
    let abi = label.strip_prefix("landlock-v").map(str::parse::<u32>);
    if cfg!(target_os = "linux") && !matches!(abi, Some(Ok(4..))) {
        eprintln!("SKIP sandbox_leaves_the_network_open_unless_a_file_closes_it: {label}");
        return;
    }
    let denied = |args: &[&str]| {
        let note = suites.failing_note(args);
        if NAMES_PATHS {
            assert!(note.contains("used the network (socket:af_inet)"), "{note}");
        }
    };
    suites.repo_table("network = false");
    denied(&[]);
    write_home_config(&suites.home, "");
    suites.passes(&["--sandbox", "trace"]);
    denied(&["--sandbox", "auto"]);
    suites.repo_table("sandbox = \"auto\"");
    suites.passes(&[]);

    // The user closed it, and the repository cannot open it.
    suites.repo_table("network = true");
    write_home_config(&suites.home, &format!("{SANDBOXED}network = false\n"));
    denied(&[]);
    // So did the line that older versions wrote.
    write_home_config(&suites.home, TEST_TABLE_0_5_2);
    suites.passes(&[]);
    denied(&["--sandbox", "auto"]);
    let edited = TEST_TABLE_0_5_2.replace("\"trace\"", "\"auto\"");
    write_home_config(&suites.home, &edited);
    denied(&[]);
    write_home_config(&suites.home, &edited.replace("network = false\n", ""));
    suites.passes(&[]);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn generated_config_keeps_its_behavior() {
    let suites = Suites::new("tc-generated", "", &[("outside", WRITES_OUTSIDE)]);
    let config = suites.home.join("config.toml");
    let since_0_10 = format!("{TEST_TABLE_0_5_2}confinement = \"auto\"\n");
    for table in [TEST_TABLE_0_5_2, &since_0_10] {
        write_home_config(&suites.home, table);
        let before = fs::read(&config).expect("config");
        suites.failing_note(&[]);
        assert!(!suites.outside.join("x").exists());
        assert_eq!(fs::read(&config).expect("config"), before);
        let tests = suites.passes(&["--sandbox", "trace"]);
        assert_eq!(tests["sandbox"], "off", "{tests}");
        fs::remove_file(suites.outside.join("x")).expect("written");
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn no_note_when_suite_passes() {
    let body = r#"let _ = std::fs::write("{outside}/x", "x");"#;
    let suites = Suites::new("tc-no-note", "network = true\n", &[("tolerant", body)]);
    let (code, tests, stderr) = suites.test(&[]);
    assert_eq!(code, Some(0), "{tests}\n{stderr}");
    assert!(tests["sandbox_note"].is_null(), "{tests}");
    assert!(!stderr.contains("ran in a sandbox"), "{stderr}");
}

/// Up to 0.10.3, an explicit `auto` closed the network.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn open_network_is_noted_once_where_nobody_set_it() {
    let tests = [("one", ""), ("two", "")];
    let suites = Suites::new("tc-net-note", "", &tests);
    let count = |args: &[&str]| {
        let (code, tests, stderr) = suites.test(args);
        assert_eq!(code, Some(0), "{tests}\n{stderr}");
        let said = stderr.matches("tests can use the network").count();
        let field = tests["sandbox_note"].as_str().unwrap_or_default();
        assert_eq!(field.contains("tests can use the network"), said == 1);
        said
    };
    assert_eq!(count(&[]), 1);
    assert_eq!(count(&["--sandbox", "trace"]), 0);
    write_home_config(&suites.home, "");
    assert_eq!(count(&[]), 0);
    assert_eq!(count(&["--sandbox", "auto"]), 1);
    suites.repo_table("network = true");
    assert_eq!(count(&["--sandbox", "auto"]), 0);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn strict_ro_workspace_applies_in_the_sandbox() {
    let body = r#"std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/made"), "x").unwrap();"#;
    let suites = Suites::new("tc-strict-ro", "", &[("writes", body)]);
    suites.passes(&[]);
    // Under the default `auto` sandbox, strict_ro_workspace keeps the workspace read-only.
    write_home_config(&suites.home, "[test]\nstrict_ro_workspace = true\n");
    suites.failing_note(&["--no-test-cache"]);
    suites.passes(&["--no-test-cache", "--sandbox", "trace"]);

    // A repository cannot make it writable again.
    suites.repo_table("strict_ro_workspace = false");
    let note = suites.failing_note(&["--no-test-cache"]);
    assert!(note.contains("The workspace stays read-only"), "{note}");
}

/// The lookup of `first` succeeds, the read of `second` does not.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn note_names_lookups_and_reads_without_calling_them_denied() {
    let body = r#"assert!(std::path::Path::new("{outside}/first").exists());
    assert!(std::fs::read_dir("{outside}/..").is_err(), "above the workspace");
    std::fs::read("{outside}/second").unwrap();"#;
    let suites = Suites::new("tc-note-reads", "", &[("reads", body)]);
    for name in ["first", "second"] {
        write_file(&suites.outside.join(name), "x");
    }
    let note = suites.failing_note(&[]);
    assert!(note.contains("looked up or read paths"), "{note}");
    for name in ["first", "second"] {
        let path = suites.outside.join(name).display().to_string();
        assert!(note.contains(&path), "{note}");
    }
}

/// `xqua test --json ARGS` of a user whose home is `outside`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn test_with_home(suites: &Suites, args: &[&str], vars: &[(&str, &str)]) -> (Option<i32>, Value) {
    let mut cmd = command(&suites.home, &suites.ws);
    cmd.args(["test", "--json"]).args(args);
    cmd.env_remove("GIT_CONFIG_GLOBAL").env_remove("CARGO_HOME");
    cmd.env("HOME", &suites.outside);
    cmd.env("XDG_CONFIG_HOME", suites.outside.join(".config"));
    cmd.envs(vars.iter().copied());
    trust_toolchain(&mut cmd);
    let out = cmd.output().expect("run");
    let mut tests = json_stdout(&out)["data"]["tests"].clone();
    tests["stderr"] = stderr_str(&out).into();
    (out.status.code(), tests)
}

/// It is empty in every run, and what a suite does there does not keep it from being
/// reused.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn suites_have_an_empty_home_of_their_own() {
    let body = r#"let home = std::path::PathBuf::from(std::env::var_os("HOME").unwrap());
    assert!(!home.starts_with("{outside}"), "{home:?}");
    assert_eq!(std::fs::read_dir(&home).unwrap().count(), 0);
    assert!(!home.join(".gitconfig").exists());
    std::fs::create_dir(home.join(".cache")).unwrap();
    std::fs::write(home.join(".cache/x"), "x").unwrap();
    assert_eq!(std::fs::read(home.join(".cache/x")).unwrap(), b"x");
    assert_eq!(std::env::var_os("XDG_CONFIG_HOME"), None);
    assert_eq!(std::env::var("CARGO_HOME").unwrap(), "{outside}/.cargo");"#;
    let suites = Suites::new("tc-own-home", "", &[("home", body)]);
    fs::create_dir_all(suites.outside.join(".cargo")).expect("cargo home");
    let run = |args: &[&str]| {
        let (code, tests) = test_with_home(&suites, args, &[]);
        assert_eq!(code, Some(0), "{args:?}: {tests}");
        tests
    };
    run(&["--no-test-cache"]);
    let first = run(&[]);
    if NAMES_PATHS {
        assert_eq!(first["cache_withheld"], 0, "{first}");
        // A machine with a git config has the same key.
        write_file(&suites.outside.join(".gitconfig"), "[user]\nname = x\n");
        assert_eq!(run(&[])["suites_executed"], 0);
    }
    let scratch = suites.home.join("build/scratch");
    let left: Vec<_> = fs::read_dir(scratch).expect("scratch").collect();
    assert!(left.is_empty(), "{left:?}");
}

/// The empty home is not the user's, so `git` finds no config that it may not read.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn git_in_tests_does_not_see_the_users_config() {
    let body = r#"let git = |args: &[&str]| {
        let out = std::process::Command::new("git").args(args).output().unwrap();
        assert!(out.status.success(), "{:?}", out);
    };
    let repo = std::env::temp_dir().join("repo");
    git(&["init", "-q", repo.to_str().unwrap()]);
    if std::env::var_os("GIT_CONFIG_GLOBAL").is_none() {
        git(&["config", "--global", "user.name", "y"]);
    }"#;
    let suites = Suites::new("tc-git", "", &[("git", body)]);
    let config = suites.outside.join(".gitconfig");
    write_file(&config, "[user]\nname = x\n");
    let (code, tests) = test_with_home(&suites, &[], &[]);
    assert_eq!(code, Some(0), "{tests}");

    // What the user sets stays.
    let vars = [("GIT_CONFIG_GLOBAL", config.to_str().expect("utf8"))];
    let (code, tests) = test_with_home(&suites, &[], &vars);
    assert_eq!(code, Some(101), "{tests}");
    let note = tests["sandbox_note"].as_str().expect("note");
    assert!(note.contains("set GIT_CONFIG_GLOBAL=/dev/null"), "{note}");

    // Where the tests keep the real home, `git` gets an empty config.
    let table = format!("{SANDBOXED}env_isolation = \"strict\"\nenv_allowlist = [\"HOME\"]\n");
    write_home_config(&suites.home, &table);
    let (code, tests) = test_with_home(&suites, &[], &[]);
    assert_eq!(code, Some(0), "{tests}");
}

/// A test that knows the real home finds it closed, and the note says why.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn note_for_the_real_home_names_the_empty_one() {
    let body = r#"std::fs::read("{outside}/.netrc").unwrap();"#;
    let suites = Suites::new("tc-real-home", "", &[("reads", body)]);
    write_file(&suites.outside.join(".netrc"), "x");
    let (code, tests) = test_with_home(&suites, &[], &[]);
    assert_eq!(code, Some(101), "{tests}");
    let note = tests["sandbox_note"].as_str().expect("note");
    assert!(note.contains("HOME is a new, empty directory"), "{note}");
}

/// Outside Windows, a backslash is a character of the name like any other.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn read_of_a_name_with_backslashes_replays() {
    let body = r#"let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    std::fs::read(dir.join(r"data/\home\x")).unwrap();
    assert!(!dir.join(r"data/no\file").exists());"#;
    let suites = Suites::new("tc-backslash", "", &[("reads", body)]);
    suites.file(r"data/\home\x", "1");
    settle();
    suites.passes(&[]);
    let again = suites.passes(&[]);
    assert_eq!(again["suites_executed"], 0, "{again}");
    suites.file(r"data/\home\x", "2");
    let changed = suites.passes(&[]);
    assert_eq!(changed["suites_executed"], 1, "{changed}");
}

/// `/sys` has facts about the machine and nothing of the user.
#[cfg(target_os = "linux")]
#[test]
fn tests_can_read_sys() {
    let body = r#"assert!(std::fs::read_dir("/sys").unwrap().count() > 0);
    std::fs::read_dir("/sys/fs").unwrap();"#;
    let cpus = r#"std::fs::read("/sys/devices/system/cpu/online").unwrap();"#;
    let suites = Suites::new("tc-sys", "", &[("sys", body), ("cpus", cpus)]);
    suites.passes(&[]);
    if !NAMES_PATHS {
        return;
    }
    // What it says can change at any time, so such a suite runs again. How many CPUs
    // there are is read by too many programs for that.
    let again = suites.passes(&[]);
    let ran = |tests: &Value, suite: &str| {
        let reports = tests["suite_reports"].as_array().expect("reports").clone();
        let report = reports.into_iter().find(|r| r["suite"] == suite);
        report.expect("suite")["cache_status"].clone()
    };
    assert_eq!(ran(&again, "p::test:sys"), "withheld", "{again}");
    assert_eq!(again["suites_executed"], 1, "{again}");
    // Without a sandbox nothing changed since 0.10.
    suites.passes(&["--sandbox", "trace"]);
    let again = suites.passes(&["--sandbox", "trace"]);
    assert_eq!(again["suites_executed"], 0, "{again}");
}

/// Too many programs size their thread pools by the CPU quota. Other facts about the
/// cgroup and the machine count.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn cpu_quota_does_not_count_and_the_memory_limit_does() {
    let quota = "std::thread::available_parallelism().unwrap();";
    let memory = r#"let _ = std::fs::read("/sys/fs/cgroup/memory.max");"#;
    let net = r#"let _ = std::fs::read_dir("/sys/class/net");"#;
    // `available_parallelism` looks these up, also where they are missing.
    let lookups = r#"for name in ["cgroup.controllers", "cgroup.procs", "xqua-none/cgroup.controllers"] {
        let _ = std::path::Path::new("/sys/fs/cgroup").join(name).exists();
    }"#;
    let controllers = r#"let _ = std::fs::read("/sys/fs/cgroup/cgroup.controllers");"#;
    let mut tests = vec![
        ("quota", quota, 0),
        ("memory", memory, 1),
        ("net", net, 1),
        ("lookups", lookups, 0),
    ];
    if Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        tests.push(("controllers", controllers, 1));
    }
    let bodies: Vec<_> = tests.iter().map(|(name, body, _)| (*name, *body)).collect();
    let suites = Suites::new("tc-quota", "", &bodies);
    for (suite, _, count) in tests {
        // The harness reads the quota itself unless it is told a number of threads.
        for args in [&[][..], &["--", "--test-threads=1"]] {
            let tests = suites.passes(&[&["--test", suite], args].concat());
            assert_eq!(tests["cache_withheld"], count, "{suite} {args:?}: {tests}");
        }
    }
}

/// `mkdir` and others look for SELinux when they start.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn suites_that_run_coreutils_are_reused() {
    let tools = r#"let dir = std::env::temp_dir();
    let run = |args: &[&str]| {
        let out = std::process::Command::new(args[0]).args(&args[1..]).current_dir(&dir).output();
        assert!(out.unwrap().status.success(), "{args:?}");
    };
    run(&["mkdir", "a"]);
    run(&["cp", "-r", "a", "b"]);
    run(&["ls"]);"#;
    let enforce = r#"let _ = std::fs::read("/sys/fs/selinux/enforce");"#;
    let list = r#"let _ = std::fs::read_dir("/sys/fs/selinux").map(Iterator::count);"#;
    let tests = [("tools", tools), ("enforce", enforce), ("list", list)];
    let suites = Suites::new("tc-coreutils", "", &tests);
    for (suite, count) in [("tools", 0), ("enforce", 1)] {
        let tests = suites.passes(&["--test", suite]);
        assert_eq!(tests["cache_withheld"], count, "{suite}: {tests}");
    }
    if Path::new("/sys/fs/selinux").exists() {
        let tests = suites.passes(&["--test", "list"]);
        assert_eq!(tests["cache_withheld"], 1, "{tests}");
    }
}

/// Only the temp directory itself is the suite's own, not the one around it.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn trace_run_that_writes_beside_its_temp_directory_is_not_cached() {
    let body = r#"std::fs::write(std::env::temp_dir().join("../x"), "x").unwrap();"#;
    let suites = Suites::new("tc-beside-temp", "", &[("beside", body)]);
    let tests = suites.passes(&["--sandbox", "trace"]);
    assert_eq!(tests["cache_withheld"], 1, "{tests}");
}

/// The home of the user, with a cargo home in a directory that is open to tests as long
/// as nobody knows about the cargo home. It stands for `/opt/cargo`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn hidden_cargo_home(user: &Path) -> PathBuf {
    let cargo = user.join(".rustup/toolchains/cargo");
    write_file(&cargo.join("credentials.toml"), "secret");
    write_file(&cargo.join("registry/index/x"), "");
    cargo
}

/// A test that has an empty home and cannot read the credentials in `cargo`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn checks_home(cargo: &Path) -> String {
    let cargo = cargo.to_str().expect("utf8");
    format!(
        r#"assert!(std::fs::read("{cargo}/credentials.toml").is_err(), "credentials");
    let home = std::env::var_os("HOME").unwrap();
    assert_eq!(std::fs::read_dir(home).unwrap().count(), 0);
    assert_eq!(std::env::var("CARGO_HOME").unwrap(), "{cargo}");
    std::fs::read("{cargo}/registry/index/x").unwrap();"#
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn with_cargo_home(cmd: &mut Command, user: &Path, cargo: &Path) {
    cmd.env("HOME", user).env("CARGO_HOME", cargo);
    cmd.env_remove("RUSTUP_HOME");
    trust_toolchain(cmd);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn task_tests_get_an_empty_home_and_no_credentials() {
    let suites = Suites::new("tc-task-home", "", &[]);
    let cargo = hidden_cargo_home(&suites.outside);
    let body = checks_home(&cargo);
    suites.file(
        "tests/home.rs",
        &format!("#[test]\nfn t() {{\n{body}\n}}\n"),
    );
    suites.file(
        "xqua.toml",
        "[workspace]\nschema = 1\nname = \"p\"\nmembers = []\n\n\
         [[tasks]]\nname = \"t\"\nargv = [\"xqua\", \"test\"]\nsandbox = \"auto\"\n",
    );
    for args in [&["test"][..], &["task", "run", "t"]] {
        let mut cmd = command(&suites.home, &suites.ws);
        with_cargo_home(cmd.args(args), &suites.outside, &cargo);
        ok(&cmd.output().expect("run"), &format!("{args:?}"));
    }
}

/// Suites and doctests of a gate.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn gate_tests_get_an_empty_home_and_no_credentials() {
    let root = fs::canonicalize(unique("tc-gate-home")).expect("canonical");
    let home = root.join("home");
    write_home_config(&home, "");
    let user = root.join("user");
    let cargo = hidden_cargo_home(&user);
    let body = checks_home(&cargo);
    let doc: String = body.lines().map(|line| format!("/// {line}\n")).collect();
    let toml = |repo: &str| {
        format!(
            "[workspace]\nschema = 1\nname = \"gh-ws\"\n\
             members = [{{ repo = \"{repo}\", pin = \"main\" }}]\n\n\
             [test]\nsandbox = \"auto\"\n\n[gates]\nrequired = [\"t\"]\n\
             [[gates.checks]]\nname = \"t\"\nargv = [\"xqua\", \"test\", \"--workspace\"]\n"
        )
    };
    let (session, worktree) = setup_session_repo(&home, &root, "gh", &toml, &|ws| {
        create_simple_ws(ws);
        write_file(
            &ws.join("a/src/lib.rs"),
            &format!("/// ```\n{doc}/// ```\npub fn a() {{}}\n"),
        );
        write_file(
            &ws.join("a/tests/home.rs"),
            &format!("#[test]\nfn t() {{\n{body}\n}}\n"),
        );
    });
    settle();
    let mut cmd = command(&home, &worktree);
    cmd.args(["run", "--in", &session, "--gate", "t", "--"]);
    cmd.args(["xqua", "test", "--workspace"]);
    with_cargo_home(&mut cmd, &user, &cargo);
    ok(&cmd.output().expect("run"), "gate");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn home_that_the_user_cannot_reach_stops_no_suite() {
    use std::os::unix::fs::PermissionsExt;
    let suites = Suites::new("tc-locked-home", "", &[("pure", "")]);
    let locked = suites.outside.join("locked");
    fs::create_dir_all(locked.join("user/.cargo/bin")).expect("home");
    fs::create_dir_all(suites.outside.join("cargo")).expect("cargo home");
    let mode = |mode| fs::set_permissions(&locked, fs::Permissions::from_mode(mode)).expect("mode");
    mode(0o000);
    let mut cmd = command(&suites.home, &suites.ws);
    with_cargo_home(
        cmd.arg("test"),
        &locked.join("user"),
        &suites.outside.join("cargo"),
    );
    let out = cmd.output().expect("run");
    mode(0o755);
    ok(&out, "HOME of somebody else");
}

/// An `[env]` entry yields to the `HOME` that xqua was started with, as in cargo.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn cargo_config_keeps_home_only_where_it_sets_it() {
    let body = r#"let seen = concat!(env!("CARGO_TARGET_TMPDIR"), "/home");
    std::fs::write(seen, std::env::var("HOME").unwrap()).unwrap();"#;
    let suites = Suites::new("tc-config-home", "", &[("home", body)]);
    let chosen = suites.outside.join("chosen").display().to_string();
    suites.file(
        ".cargo/config.toml",
        &format!("[env]\nHOME = \"{chosen}\"\n"),
    );
    let seen = |set: bool| {
        let mut cmd = command(&suites.home, &suites.ws);
        cmd.args(["test", "--no-test-cache"])
            .env("HOME", &suites.outside);
        if !set {
            cmd.env_remove("HOME");
        }
        trust_toolchain(&mut cmd);
        ok(&cmd.output().expect("run"), "test");
        fs::read_to_string(suites.ws.join("target/tmp/home")).expect("home")
    };
    let own = seen(true);
    assert!(
        Path::new(&own).starts_with(suites.home.join("build/scratch")),
        "{own}"
    );
    assert_eq!(seen(false), chosen);
}

/// What a killed run leaves goes with `xqua clean --all`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn clean_removes_the_home_of_a_killed_run() {
    let body = r#"let home = std::path::PathBuf::from(std::env::var_os("HOME").unwrap());
    std::fs::write(home.join("left"), "").unwrap();
    let tmp = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    std::fs::write(tmp.join("started"), "").unwrap();
    for _ in 0..600 {
        if tmp.join("stop").exists() { break; }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }"#;
    let suites = Suites::new("tc-killed", "", &[("waits", body)]);
    let mut run = command(&suites.home, &suites.ws)
        .arg("test")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("run");
    let tmp = suites.ws.join("target/tmp");
    for _ in 0..1200 {
        if tmp.join("started").exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(tmp.join("started").exists(), "the suite did not start");
    run.kill().expect("kill");
    run.wait().expect("wait");
    let scratch = suites.home.join("build/scratch");
    let left = || -> Vec<PathBuf> {
        let runs = fs::read_dir(&scratch).into_iter().flatten().flatten();
        runs.map(|run| run.path().join("home/left"))
            .filter(|path| path.exists())
            .collect()
    };
    let before = left();
    write_file(&tmp.join("stop"), "");
    assert_eq!(before.len(), 1, "control: a killed run leaves its home");
    ok_json(&suites.home, &suites.outside, &["clean", "--all", "--json"]);
    assert!(left().is_empty(), "{:?}", left());
}

/// The proxies of rustup are in the cargo home, next to the user's tokens.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn tests_run_cargo_home_programs_but_cannot_read_its_secrets() {
    use std::os::unix::fs::PermissionsExt;
    let body = r#"let dir = std::path::Path::new("{outside}");
    let run = |name: &str| std::process::Command::new(dir.join(name)).status().unwrap();
    assert!(run("cargo/bin/tool").success());
    std::fs::read(dir.join("rustup/settings.toml")).unwrap();
    std::fs::read(dir.join("rustup/toolchains/t/x")).unwrap();
    std::fs::read(dir.join("cargo/registry/index/x")).unwrap();
    for closed in ["credentials.toml", "credentials", "config.toml", "git/db"] {
        assert!(std::fs::read(dir.join("cargo").join(closed)).is_err(), "{closed}");
    }
    assert!(std::fs::write(dir.join("cargo/bin/new"), "x").is_err());
    assert!(std::fs::write(dir.join("rustup/settings.toml"), "x").is_err());"#;
    let suites = Suites::new("tc-cargo-home", "", &[("tools", body)]);
    for name in [
        "cargo/credentials.toml",
        "cargo/credentials",
        "cargo/config.toml",
        "cargo/git/db",
        "cargo/registry/index/x",
        "rustup/settings.toml",
        "rustup/toolchains/t/x",
    ] {
        write_file(&suites.outside.join(name), "");
    }
    let tool = suites.outside.join("cargo/bin/tool");
    write_file(&tool, "#!/bin/sh\nexit 0\n");
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).expect("mode");
    let mut cmd = command(&suites.home, &suites.ws);
    cmd.args(["test", "--json"]);
    cmd.env("CARGO_HOME", suites.outside.join("cargo"));
    cmd.env("RUSTUP_HOME", suites.outside.join("rustup"));
    trust_toolchain(&mut cmd);
    let out = cmd.output().expect("run");
    ok(&out, "tools of the cargo home");
    if NAMES_PATHS {
        let tests = &json_stdout(&out)["data"]["tests"];
        assert_eq!(tests["cache_withheld"], 1, "{tests}");
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn pure_suite_replays_in_the_sandbox() {
    let suites = Suites::new("tc-auto-replay", "", &[("pure", "assert_eq!(1 + 1, 2);")]);
    let first = suites.passes(&[]);
    assert_eq!(first["cache_withheld"], 0, "{first}");
    let second = suites.passes(&[]);
    assert_eq!(second["suites_executed"], 0, "{second}");
    // Without the sandbox it is another run.
    let traced = suites.passes(&["--sandbox", "trace"]);
    assert_eq!(traced["suites_replayed"], 0, "{traced}");
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn cache_require_works_in_the_sandbox() {
    let table = "cache = \"require\"\n";
    let suites = Suites::new("tc-auto-require", table, &[("pure", "")]);
    suites.passes(&[]);
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn socket_suite_never_stores() {
    let suites = Suites::new("tc-auto-socket", "", &[("listens", LISTENS)]);
    for _ in 0..2 {
        let tests = suites.passes(&[]);
        assert_eq!(tests["cache_withheld"], 1, "{tests}");
        let reports = tests["suite_reports"].as_array().expect("reports");
        let listens = reports.iter().find(|r| r["suite"] == "p::test:listens");
        assert_eq!(listens.expect("suite")["status"], "executed", "{tests}");
    }
}

/// Gate results are always portable, and a portable result needs a denied network.
/// `strict_ro_workspace` of the repository replaces that of the home in a gate.
#[cfg(unix)]
#[test]
fn gate_with_network_passes_and_stores_nothing() {
    let root = unique("tc-gate-network");
    let home = root.join("home");
    write_home_config(&home, "");
    let (session, worktree) = setup_session_repo(
        &home,
        &root,
        "g-net",
        &|repo_id| {
            format!(
                "[workspace]\nschema = 1\nname = \"g-net-ws\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
                 [test]\nstrict_ro_workspace = false\n\n[gates]\nrequired = [\"t\"]\n\
                 [[gates.checks]]\nname = \"t\"\nargv = [\"xqua\", \"test\", \"--workspace\"]\n\
                 network = true\ntest_cache = \"verified_only\"\n"
            )
        },
        &|ws| {
            create_simple_ws(ws);
            let body = r#"let made = concat!(env!("CARGO_MANIFEST_DIR"), "/made");
    std::fs::write(made, "x").unwrap();
    std::fs::remove_file(made).unwrap();"#;
            let text = format!("#[test]\nfn t() {{\n    {body}\n}}\n");
            write_file(&ws.join("a/tests/writes.rs"), &text);
        },
    );
    let ws_root = fs::canonicalize(root.join("g-net-ws")).expect("canonical");
    let ws_root = serde_json::json!(ws_root);
    write_home_config(
        &home,
        &format!(
            "[test]\nstrict_ro_workspace = true\n\n[[grants]]\nworkspace = {ws_root}\nnetwork = [\"gate:t\"]\n"
        ),
    );
    settle();
    for _ in 0..2 {
        let gate = [
            "run",
            "--in",
            &session,
            "--gate",
            "t",
            "--json",
            "--",
            "xqua",
            "test",
            "--workspace",
        ];
        let out = xqua(&home, &worktree, &gate);
        ok(&out, "gate with network");
    }
    let list = [
        "evidence",
        "ls",
        "--session",
        &session,
        "--kind",
        "gate",
        "--json",
    ];
    let listed = ok_json(&home, &worktree, &list);
    let records = listed["data"]["records"].as_array().expect("records");
    assert_eq!(records.len(), 2, "{listed}");
    for record in records {
        let id = record["id"].as_str().expect("id");
        let shown = ok_json(&home, &worktree, &["evidence", "show", id, "--json"]);
        let body = &shown["data"]["body"];
        assert!(body["test_cache_roots"].is_null(), "{body}");
        let proof = body["proof"].to_string();
        assert!(!proof.contains("tests:replayed_verified:"), "{proof}");
    }
}

/// Suites and doctests with a server on loopback pass under `network = false`, also in
/// a gate. Without a private network they fail, and the note says why.
#[cfg(target_os = "linux")]
#[test]
fn gate_with_loopback_suite_passes() {
    let private = Command::new("unshare").args(["-Unr", "true"]).output();
    if !private.is_ok_and(|out| out.status.success()) {
        assert!(std::env::var_os("CI").is_none(), "CI allows them");
        eprintln!("SKIP gate_with_loopback_suite_passes: no private networks here");
        return;
    }
    let root = unique("tc-gate-loopback");
    let home = root.join("home");
    write_home_config(&home, "");
    let serves = r#"let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    server.accept().unwrap();"#;
    let (session, worktree) = setup_session_repo(
        &home,
        &root,
        "g-lo",
        &|repo_id| {
            format!(
                "[workspace]\nschema = 1\nname = \"g-lo-ws\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
                 [gates]\nrequired = [\"t\"]\n\
                 [[gates.checks]]\nname = \"t\"\nargv = [\"xqua\", \"test\", \"--workspace\"]\n\
                 network = false\nsandbox = \"require\"\n"
            )
        },
        &|ws| {
            create_simple_ws(ws);
            let text = format!("#[test]\nfn t() {{\n    {serves}\n}}\n");
            write_file(&ws.join("a/tests/serves.rs"), &text);
            let lib = ws.join("a/src/lib.rs");
            let old = fs::read_to_string(&lib).expect("lib");
            let doc: String = serves
                .lines()
                .map(|l| format!("/// {}\n", l.trim()))
                .collect();
            write_file(
                &lib,
                &format!("{old}\n/// ```\n{doc}/// ```\npub fn served() {{}}\n"),
            );
        },
    );
    settle();
    let gate = ["run", "--in", &session, "--gate", "t", "--json", "--"];
    let argv = ["xqua", "test", "--workspace"];
    let value = ok_json(&home, &worktree, &[&gate[..], &argv[..]].concat());
    assert_eq!(value["data"]["own_loopback"], true, "{value}");

    let closed = "[test]\nsandbox = \"require\"\nnetwork = false\n";
    write_home_config(&home, closed);
    let value = ok_json(&home, &worktree, &["test", "--workspace", "--json"]);
    let tests = &value["data"]["tests"];
    assert_eq!(tests["own_loopback"], true, "{tests}");
    assert!(tests["doctests_passed"].as_u64() > Some(0), "{tests}");

    // The same suite where no network namespace can be made.
    let ids = fs::metadata(&home).expect("home");
    let (user, group) = (
        std::os::unix::fs::MetadataExt::uid(&ids),
        std::os::unix::fs::MetadataExt::gid(&ids),
    );
    let script = format!(
        "echo 0 > /proc/sys/user/max_net_namespaces\n\
         exec unshare -U --map-user={user} --map-group={group} \"$0\" test --workspace --test serves --json"
    );
    let out = Command::new("unshare")
        .args(["-Ur", "sh", "-c", &script, BIN])
        .current_dir(&worktree)
        .env("XQUA_HOME", &home)
        .env_remove("XQUA_IN_SUITE")
        .env_remove("XQUA_IN_ACTION")
        .output()
        .expect("unshare");
    assert_eq!(out.status.code(), Some(101), "{out:?}");
    let tests = json_stdout(&out)["data"]["tests"].clone();
    assert!(tests["own_loopback"].is_null(), "{tests}");
    if NAMES_PATHS {
        let note = tests["sandbox_note"].as_str().unwrap_or_default();
        assert!(
            note.contains("Connections inside the run are refused too"),
            "{note}"
        );
        assert!(note.contains("(unshare: No space left"), "{note}");
    }
}

#[test]
fn sandbox_trace_is_refused_where_it_means_nothing() {
    let root = unique("tc-trace-refused");
    let home = root.join("home");
    write_home_config(&home, "");
    let js = root.join("js");
    write_file(
        &js.join("package.json"),
        "{\"name\":\"j\",\"version\":\"1.0.0\"}\n",
    );
    let refused = xqua(&home, &js, &["test", "--sandbox", "trace", "--json"]);
    assert_eq!(refused.status.code(), Some(2), "{}", stderr_str(&refused));
    assert_eq!(error_code(&refused), "fmt.bad_sandbox");

    let ws = root.join("ws");
    create_simple_ws(&ws);
    for (args, code) in [
        (
            &["test", "--via", "cargo", "--sandbox", "trace", "--json"][..],
            "conformance.unsupported",
        ),
        (
            &["build", "--sandbox", "trace", "--json"],
            "fmt.bad_sandbox",
        ),
        (&["build", "--sandbox=trace", "--json"], "fmt.bad_sandbox"),
    ] {
        let refused = xqua(&home, &ws, args);
        assert_eq!(
            error_code(&refused),
            code,
            "{args:?}: {}",
            stderr_str(&refused)
        );
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn test_kept_undo_ring_replays_when_cas_cleared() {
    let root = unique("test-kept-e2e");
    let home = root.join("home");
    let ws = root.join("ws");
    write_home_config(&home, "");
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"keptprobe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"keptprobe\"\nversion = \"0.1.0\"\n",
    );
    write_file(
        &ws.join("src/lib.rs"),
        "#[test]\nfn it_works() { assert_eq!(2 + 2, 4); }\n",
    );
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    adopt_toolchain(&home, &ws);
    settle();

    let first = ok_json(&home, &ws, &["test", "--json"]);
    assert_eq!(first["data"]["tests"]["suites_replayed"], 0, "{first}");

    // Clear CAS packs and records so only <engine_dir>/test-kept/ remains.
    let _ = fs::remove_dir_all(home.join("cas/packs"));
    let _ = fs::remove_dir_all(home.join("cas/records"));

    let replay = ok_json(&home, &ws, &["test", "--json"]);
    assert!(
        replay["data"]["tests"]["suites_replayed"].as_u64().unwrap() >= 1,
        "{replay}"
    );
}
