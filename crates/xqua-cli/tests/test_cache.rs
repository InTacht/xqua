//! Cross-platform and Linux `seccomp-trace-v1` integration tests for `A3`
//! hermetic `TestResultRecord` caching, impurity sensing, flake quarantine,
//! gate replay policy, `RemoteCas` reuse, and `-- <filter>` AST pruning.

#![cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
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
        .env_remove("DYLD_FALLBACK_LIBRARY_PATH");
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

    // First run executes all 4 impure suites under default `[test].sandbox = "trace"` and withholds caching.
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
             [test]\nsandbox = \"auto\"\nenv_isolation = \"strict\"\n"
        ),
    );
    write_home_config(
        &home_b,
        &format!(
            "[remote]\nurl = {remote_url:?}\nmode = \"read\"\n\n\
             [test]\nsandbox = \"auto\"\nenv_isolation = \"strict\"\n"
        ),
    );
    write_home_config(
        &home_c,
        &format!(
            "[remote]\nurl = {remote_url:?}\nmode = \"read\"\n\n\
             [test]\nsandbox = \"auto\"\nenv_isolation = \"strict\"\n"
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
    assert!(
        run_b["data"]["tests"]["suite_reports"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["cache_status"] == "replayed_remote"),
        "{run_b}"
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
                 [test]\nsandbox = \"auto\"\nenv_isolation = \"strict\"\n\n\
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
