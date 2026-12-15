//! Cross-platform end-to-end tests for `xqua prove` (`fuzz`, `sim`, `formal`,
//! `promote`, `corpus`), `xqua toolchain resolve --lean`, `--affected`, declared
//! gates, and MCP `compact` budgets.

#![cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio},
    time::Duration,
};

use serde_json::{Value, json};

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
             [build]\nsandbox = \"auto\"\n\n\
             [prove]\nsandbox = \"auto\"\n\n{extra}"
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
        .env_remove("LD_LIBRARY_PATH")
        .env_remove("DYLD_LIBRARY_PATH")
        .env_remove("DYLD_FALLBACK_LIBRARY_PATH");
    cmd
}

fn xqua(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    command(home, cwd).args(args).output().expect("run xqua")
}

fn xqua_with_path(home: &Path, cwd: &Path, args: &[&str], path_env: &std::ffi::OsStr) -> Output {
    command(home, cwd)
        .env("PATH", path_env)
        .args(args)
        .output()
        .expect("run xqua")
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

fn json_stdout(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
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
    write_file(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\npath = {escaped}\n"),
    );
    ok_json(home, ws, &["toolchain", "resolve", "--json"]);
}

fn compile_rust_stub(src_dir: &Path, out_bin: &Path, name: &str, source: &str) {
    let sysroot = discover_host_toolchain();
    let rustc = sysroot
        .join("bin")
        .join(format!("rustc{}", std::env::consts::EXE_SUFFIX));
    let rs = src_dir.join(format!("{name}.rs"));
    write_file(&rs, source);
    if let Some(parent) = out_bin.parent() {
        fs::create_dir_all(parent).expect("mkdir stub bin");
    }
    let out = Command::new(&rustc)
        .arg(&rs)
        .arg("-o")
        .arg(out_bin)
        .output()
        .expect("spawn rustc for stub");
    assert!(
        out.status.success(),
        "rustc stub compile failed for {name}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn filtered_path(prepend: Option<&Path>, forbidden_bins: &[&str]) -> std::ffi::OsString {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(dir) = prepend {
        dirs.push(dir.to_path_buf());
    }
    if let Some(existing) = std::env::var_os("PATH") {
        let exe = std::env::consts::EXE_SUFFIX;
        for dir in std::env::split_paths(&existing) {
            #[cfg(unix)]
            let keep_dir = dir.starts_with("/usr/")
                || dir == Path::new("/bin")
                || dir == Path::new("/sbin")
                || dir.starts_with("/opt/homebrew/");
            #[cfg(windows)]
            let keep_dir = true;
            if !keep_dir {
                continue;
            }
            let has_forbidden = forbidden_bins
                .iter()
                .any(|bin| dir.join(format!("{bin}{exe}")).is_file() || dir.join(bin).is_file());
            if !has_forbidden {
                dirs.push(dir);
            }
        }
    }
    std::env::join_paths(dirs).expect("join PATH")
}

struct McpClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: i64,
}

impl McpClient {
    fn spawn(home: &Path, cwd: &Path, extra_args: &[&str]) -> Self {
        let mut cmd = command(home, cwd);
        cmd.arg("mcp")
            .args(extra_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn xqua mcp");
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
        serde_json::from_str::<Value>(line.trim_end_matches('\n')).expect("valid JSON-RPC line")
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
        let out = self.child.wait_with_output().expect("wait mcp");
        out.status.code().unwrap_or(-1)
    }
}

fn create_fuzz_ws(ws: &Path) {
    write_file(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n",
    );
    write_file(&ws.join(".gitignore"), "/target\n/xqua.lock\n");
    write_file(
        &ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.join("app/src/lib.rs"), "pub fn ok() -> u8 { 1 }\n");
    write_file(
        &ws.join("app/src/main.rs"),
        r#"fn main() {
    if std::env::var("XQUA_PROVE_BATCH").ok().as_deref() == Some("1") {
        let in_path = std::env::var("XQUA_PROVE_BATCH_IN").unwrap();
        let out_path = std::env::var("XQUA_PROVE_BATCH_OUT").unwrap();
        let bytes = std::fs::read(&in_path).unwrap();
        assert!(bytes.len() >= 12 && &bytes[0..4] == b"XQB1");
        let count = u64::from_le_bytes(bytes[4..12].try_into().unwrap());
        if count > 1 {
            let crash_hex = "4255472165787472615f747261696c696e675f6a756e6b";
            let lines = format!(
                "{{\"iter\":0,\"status\":\"ok\",\"cov_digest\":\"1111111111111111\"}}\n\
                 {{\"iter\":1,\"status\":\"crash\",\"cov_digest\":\"2222222222222222\",\"input_hex\":\"{crash_hex}\",\"panic_msg\":\"BUG prefix\",\"panic_loc\":\"app/src/main.rs:10\"}}\n"
            );
            std::fs::write(&out_path, lines).unwrap();
            return;
        }
        let len = u32::from_le_bytes(bytes[20..24].try_into().unwrap()) as usize;
        let payload = &bytes[24..24 + len];
        if payload.starts_with(b"BUG!") {
            std::fs::write(
                &out_path,
                "{\"iter\":0,\"status\":\"crash\",\"panic_msg\":\"BUG prefix\",\"panic_loc\":\"app/src/main.rs:10\"}\n",
            )
            .unwrap();
        } else {
            std::fs::write(&out_path, "{\"iter\":0,\"status\":\"ok\"}\n").unwrap();
        }
        return;
    }
    if let Ok(path) = std::env::var("XQUA_PROVE_INPUT") {
        let payload = std::fs::read(path).unwrap();
        if payload.starts_with(b"BUG!") {
            panic!("BUG prefix");
        }
    }
}
"#,
    );
    write_file(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
    );
    write_file(
        &ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"fuzz-ws\"\nmembers = []\n\n\
         [scope]\nprotected = [\"app/tests/protected/**\"]\nhigh_risk = []\n\n\
         [[prove.fuzz]]\n\
         name = \"fuzz_prefix\"\n\
         package = \"app\"\n\
         target_kind = \"bin\"\n\
         target = \"app\"\n\
         engine = \"native\"\n\
         max_runs = 4\n\
         promote_dir = \"app/tests\"\n",
    );
}

#[test]
fn prove_fuzz_shrink_cas_corpus_gc_and_promote() {
    let dir = unique("prove-fuzz-promote");
    let home = dir.join("home");
    let ws = dir.join("ws");
    write_home_config(&home, "");
    create_fuzz_ws(&ws);
    adopt_toolchain(&home, &ws);
    settle();

    // Scenario 1: fuzz discovers `b"BUG!extra_trailing_junk"`, shrinks to `b"BUG!"`, pins CAS corpus.
    let fuzz_out = xqua(&home, &ws, &["prove", "fuzz", "--json"]);
    assert_eq!(fuzz_out.status.code(), Some(101), "{fuzz_out:?}");
    let fuzz_json = json_stdout(&fuzz_out);
    assert_eq!(fuzz_json["ok"], false);
    let data = &fuzz_json["data"];
    assert_eq!(data["failure_code"], "prove.fuzz_crash");
    assert_eq!(data["summary"]["fuzz_crashes"], 1);
    let crash = &data["fuzz"][0]["crashes"][0];
    assert_eq!(crash["raw_size"], 23);
    assert_eq!(crash["minimized_size"], 4);
    assert_eq!(crash["minimized_preview_utf8"], "BUG!");
    let crash_id = crash["crash_id"].as_str().expect("crash_id").to_string();
    let min_blob = crash["minimized_blob"]
        .as_str()
        .expect("minimized_blob")
        .to_string();
    let ws_key = data["ws_key"].as_str().expect("ws_key").to_string();

    assert!(
        home.join("state/roots")
            .join(format!("prove-corpus-{ws_key}"))
            .is_file(),
        "prove-corpus root must be pinned"
    );
    assert!(
        home.join("prove/corpus")
            .join(&ws_key)
            .join("fuzz_prefix.json")
            .is_file(),
        "corpus index must exist"
    );

    // Run `xqua store gc` with grace_secs = 0 and verify corpus & crash blobs survive.
    ok_json(&home, &ws, &["store", "gc", "--json"]);
    let corpus_ls = ok_json(&home, &ws, &["prove", "corpus", "ls", "--json"]);
    assert_eq!(
        corpus_ls["data"]["targets"][0]["entries"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        corpus_ls["data"]["targets"][0]["crashes"][0]["minimized_blob"],
        min_blob
    );

    // Scenario 2a: `[scope].protected` target refused with exit 2 leaving disk untouched.
    let prot_out = xqua(
        &home,
        &ws,
        &[
            "prove",
            "promote",
            &crash_id,
            "--out",
            "app/tests/protected/reg.rs",
            "--json",
        ],
    );
    assert_eq!(prot_out.status.code(), Some(2));
    assert_eq!(error_code(&prot_out), "prove.promote_protected_path");
    assert!(!ws.join("app/tests/protected").exists());

    // Scenario 2b: symlink traversal refused with exit 4 on Unix.
    #[cfg(unix)]
    {
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).expect("outside");
        fs::create_dir_all(ws.join("app/tests")).expect("app/tests");
        std::os::unix::fs::symlink(&outside, ws.join("app/tests/escape_dir"))
            .expect("create symlink");
        let sym_out = xqua(
            &home,
            &ws,
            &[
                "prove",
                "promote",
                &crash_id,
                "--out",
                "app/tests/escape_dir/reg.rs",
                "--json",
            ],
        );
        assert_eq!(sym_out.status.code(), Some(4));
        assert_eq!(error_code(&sym_out), "prove.symlink_refused");
        assert!(!outside.join("reg.rs").exists());

        // Regression check: a pre-spawn `engine.hash` failure on the directory
        // symlink must return promptly instead of deadlocking `ev_rx`.
        let err_test = xqua(&home, &ws, &["test", "--json"]);
        assert!(
            !err_test.status.success(),
            "directory symlink should fail hashing: {err_test:?}"
        );
        assert_eq!(error_code(&err_test), "engine.hash");
        fs::remove_file(ws.join("app/tests/escape_dir")).expect("remove escape_dir symlink");
    }

    // Scenario 2c: clean promote emits `#[test]` file and `xqua test` executes it.
    let promoted = ok_json(&home, &ws, &["prove", "promote", &crash_id, "--json"]);
    let test_rel = promoted["data"]["test_path"]
        .as_str()
        .expect("test_path")
        .to_string();
    assert!(ws.join(&test_rel).is_file(), "promoted test missing");
    settle();
    let test_res = ok_json(&home, &ws, &["test", "--json"]);
    assert_eq!(test_res["data"]["exit"], 0);
}

#[test]
fn prove_dst_unified_and_nondeterminism_catch() {
    let dir = unique("prove-dst");
    let home = dir.join("home");
    let ws = dir.join("ws");
    write_home_config(&home, "");

    write_file(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"simapp\"]\n",
    );
    write_file(&ws.join(".gitignore"), "/target\n/xqua.lock\n");
    write_file(
        &ws.join("simapp/Cargo.toml"),
        "[package]\nname = \"simapp\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.join("simapp/src/bin/det_dst.rs"),
        r#"fn main() {
    let seed = std::env::var("XQUA_SIM_SEED").unwrap_or_default();
    let ticks = std::env::var("XQUA_SIM_TICKS").unwrap_or_default();
    let nodes = std::env::var("XQUA_SIM_NODES").unwrap_or_default();
    let trace_out = std::env::var("XQUA_SIM_TRACE_OUT").unwrap();
    std::fs::write(trace_out, format!("{seed}:{ticks}:{nodes}")).unwrap();
}
"#,
    );
    write_file(
        &ws.join("simapp/src/bin/nondet_dst.rs"),
        r#"fn main() {
    let trace_out = std::env::var("XQUA_SIM_TRACE_OUT").unwrap();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let pid = std::process::id();
    std::fs::write(trace_out, format!("pid={pid}:t={nanos}")).unwrap();
}
"#,
    );
    write_file(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"simapp\"\nversion = \"0.1.0\"\n",
    );
    write_file(
        &ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"dst-ws\"\nmembers = []\n\n\
         [[prove.sim]]\n\
         name = \"builtin_qa\"\n\
         kind = \"builtin\"\n\
         suite = \"qa\"\n\
         seeds = 2\n\
         ticks = 8\n\
         nodes = 2\n\
         check_determinism = true\n\n\
         [[prove.sim]]\n\
         name = \"ws_det\"\n\
         kind = \"workspace\"\n\
         package = \"simapp\"\n\
         target_kind = \"bin\"\n\
         target = \"det_dst\"\n\
         seeds = 2\n\
         ticks = 8\n\
         nodes = 2\n\
         check_determinism = true\n\n\
         [[prove.sim]]\n\
         name = \"ws_nondet\"\n\
         kind = \"workspace\"\n\
         package = \"simapp\"\n\
         target_kind = \"bin\"\n\
         target = \"nondet_dst\"\n\
         seeds = 1\n\
         ticks = 4\n\
         nodes = 2\n\
         check_determinism = true\n",
    );
    adopt_toolchain(&home, &ws);
    settle();

    let builtin_res = ok_json(
        &home,
        &ws,
        &["prove", "sim", "--target", "builtin_qa", "--json"],
    );
    assert_eq!(builtin_res["data"]["sim"][0]["kind"], "builtin");
    assert_eq!(builtin_res["data"]["sim"][0]["passed"], true);

    let ws_res = ok_json(
        &home,
        &ws,
        &["prove", "sim", "--target", "ws_det", "--json"],
    );
    assert_eq!(ws_res["data"]["sim"][0]["kind"], "workspace");
    assert_eq!(ws_res["data"]["sim"][0]["passed"], true);
    assert_eq!(ws_res["data"]["sim"][0]["seeds_passed"], 2);

    let nondet_out = xqua(
        &home,
        &ws,
        &["prove", "sim", "--target", "ws_nondet", "--json"],
    );
    assert_eq!(nondet_out.status.code(), Some(4));
    assert_eq!(error_code(&nondet_out), "prove.nondeterminism_detected");
    let nondet_json = json_stdout(&nondet_out);
    let msg = nondet_json["error"]["message"].as_str().unwrap_or("");
    assert!(
        msg.contains("xqua prove sim --target ws_nondet --seed "),
        "missing repro_cmd in error message: {msg}"
    );
}

#[test]
fn prove_lean_pinned_cas_cache_and_soundness_checks() {
    let dir = unique("prove-lean");
    let home = dir.join("home");
    let ws = dir.join("ws");
    let stub_src = dir.join("stub-src");
    let stub_tc = dir.join("stub-lean");
    let stub_bin = stub_tc.join("bin");
    write_home_config(&home, "");

    write_file(&stub_tc.join("lib/lean/Init.olean"), "stub-init-olean\n");
    let exe = std::env::consts::EXE_SUFFIX;
    let lean_bin = stub_bin.join(format!("lean{exe}"));
    let lake_bin = stub_bin.join(format!("lake{exe}"));

    let lean_stub_src = |tag: &str| {
        format!(
            r#"fn main() {{
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") {{
        println!("Lean (version 4.14.0, host, commit {tag}, Release)");
    }}
}}
"#
        )
    };
    let lake_stub_src = r#"fn walk_lean_texts(dir: &std::path::Path, out: &mut String) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                if p.file_name().and_then(|n| n.to_str()) != Some(".lake") {
                    walk_lean_texts(&p, out);
                }
            } else if p.extension().and_then(|e| e.to_str()) == Some("lean") {
                if let Ok(s) = std::fs::read_to_string(&p) {
                    out.push_str(&s);
                    out.push('\n');
                }
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") {
        println!("Lake version 5.0.0 (Lean version 4.14.0)");
        return;
    }
    if args.get(1).map(String::as_str) == Some("build") {
        let olean_dir = std::path::Path::new(".lake/build/lib/lean");
        std::fs::create_dir_all(olean_dir).unwrap();
        std::fs::write(olean_dir.join("Main.olean"), b"OLEAN_V1").unwrap();
        return;
    }
    if args.get(1).map(String::as_str) == Some("env") {
        let out_path = std::env::var("XQUA_PROVE_AUDIT_OUT").unwrap();
        let cwd = std::env::current_dir().unwrap();
        let mut texts = String::new();
        walk_lean_texts(&cwd, &mut texts);
        let json = if texts.contains("sorry") {
            "{\"schema\":\"xqua.lean_audit.v1\",\"declarations\":[{\"name\":\"Main.thm1\",\"kind\":\"thm\",\"axioms\":[\"sorryAx\"],\"is_unsafe\":false,\"implemented_by\":false}]}"
        } else if texts.contains("CustomAxiom") {
            "{\"schema\":\"xqua.lean_audit.v1\",\"declarations\":[{\"name\":\"Main.thm1\",\"kind\":\"thm\",\"axioms\":[\"CustomAxiom\"],\"is_unsafe\":false,\"implemented_by\":false}]}"
        } else if texts.contains("unsafe ") || texts.contains("@[implemented_by") {
            "{\"schema\":\"xqua.lean_audit.v1\",\"declarations\":[{\"name\":\"Main.bad_def\",\"kind\":\"def\",\"axioms\":[],\"is_unsafe\":true,\"implemented_by\":false}]}"
        } else {
            "{\"schema\":\"xqua.lean_audit.v1\",\"declarations\":[{\"name\":\"Main.sound_thm\",\"kind\":\"thm\",\"axioms\":[\"propext\"],\"is_unsafe\":false,\"implemented_by\":false}]}"
        };
        std::fs::write(out_path, json).unwrap();
    }
}
"#;
    let install_stub_bin = |src: &Path, dst: &Path| {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).expect("mkdir stub bin");
        }
        if dst.exists() && fs::remove_file(dst).is_err() {
            let aside = dst.with_extension("old");
            let _ = fs::remove_file(&aside);
            let _ = fs::rename(dst, &aside);
        }
        fs::copy(src, dst).expect("copy stub bin");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(dst).expect("meta").permissions();
            perms.set_mode(0o755);
            fs::set_permissions(dst, perms).expect("chmod");
        }
    };
    let lean_v1_bin = stub_src.join(format!("lean_v1{exe}"));
    let lean_v2_bin = stub_src.join(format!("lean_v2{exe}"));
    compile_rust_stub(&stub_src, &lean_v1_bin, "lean_v1", &lean_stub_src("stub1"));
    compile_rust_stub(
        &stub_src,
        &lean_v2_bin,
        "lean_v2",
        &lean_stub_src("tampered"),
    );
    install_stub_bin(&lean_v1_bin, &lean_bin);
    compile_rust_stub(&stub_src, &lake_bin, "lake_stub", lake_stub_src);

    write_file(
        &ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"lean-ws\"\nmembers = []\n\n\
         [prove.formal]\n\
         lake_dir = \"lean_proj\"\n\
         lean_targets = [\"Main\"]\n",
    );
    write_file(
        &ws.join("lean_proj/lean-toolchain"),
        "leanprover/lean4:v4.14.0\n",
    );
    write_file(
        &ws.join("lean_proj/lakefile.toml"),
        "name = \"lean_proj\"\n[[lean_lib]]\nname = \"Main\"\n",
    );
    write_file(
        &ws.join("lean_proj/Main.lean"),
        "theorem sound_thm : True := trivial\n",
    );

    let path_env = filtered_path(Some(&stub_bin), &["elan", "lean", "lake"]);

    // 1. Before pinning -> `prove.lean_unpinned` (exit 2).
    let unpinned = xqua_with_path(&home, &ws, &["prove", "formal", "--json"], &path_env);
    assert_eq!(unpinned.status.code(), Some(2), "{unpinned:?}");
    assert_eq!(error_code(&unpinned), "prove.lean_unpinned");

    // 2. Pin stub Lean/Lake in `xqua.lock`.
    let resolved = xqua_with_path(
        &home,
        &ws,
        &["toolchain", "resolve", "--lean", "--json"],
        &path_env,
    );
    ok(&resolved, "toolchain resolve --lean");
    let lock_text = fs::read_to_string(ws.join("xqua.lock")).expect("xqua.lock");
    assert!(lock_text.contains("[[toolchain.lean]]"));

    // 3. Binary tamper triggers `prove.lean_toolchain_mismatch` (exit 4).
    install_stub_bin(&lean_v2_bin, &lean_bin);
    let tampered = xqua_with_path(&home, &ws, &["prove", "formal", "--json"], &path_env);
    assert_eq!(tampered.status.code(), Some(4), "{tampered:?}");
    assert_eq!(error_code(&tampered), "prove.lean_toolchain_mismatch");

    // Restore original `lean` binary.
    install_stub_bin(&lean_v1_bin, &lean_bin);
    settle();

    // 4. Cold `xqua prove formal` caches `.olean` tree and `FormalCertificateRecord`.
    let cold_out = xqua_with_path(&home, &ws, &["prove", "formal", "--json"], &path_env);
    ok(&cold_out, "cold prove formal");
    let cold = json_stdout(&cold_out);
    assert_eq!(cold["data"]["formal"]["lean_passed"], true);
    assert_eq!(cold["data"]["formal"]["replayed"], false);
    assert_eq!(cold["data"]["formal"]["theorems_verified_count"], 1);
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    assert!(cold["data"]["formal"]["cert_record"].is_string());
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    assert!(cold["data"]["formal"]["cert_record"].is_null());
    assert!(cold["data"]["formal"]["olean_tree"].is_string());
    #[cfg(not(windows))]
    assert!(
        cold["data"]["proof"]["proven"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "formal:lean:theorems=1")
    );
    #[cfg(windows)]
    assert!(
        cold["data"]["proof"]["unverified"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "formal:lean:untrusted_posture")
    );

    // 5. Warm repeat replays on Linux x86_64/aarch64 and degrades honestly on macOS/Windows.
    let warm_out = xqua_with_path(&home, &ws, &["prove", "formal", "--json"], &path_env);
    ok(&warm_out, "warm prove formal");
    let warm = json_stdout(&warm_out);
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        assert_eq!(warm["data"]["formal"]["replayed"], true);
        assert_eq!(warm["data"]["summary"]["formal_replayed"], true);
        assert!(
            warm["data"]["proof"]["replayed_verified"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "prove:formal:replayed_verified")
        );
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        assert_eq!(warm["data"]["formal"]["replayed"], false);
        assert_eq!(warm["data"]["summary"]["formal_replayed"], false);
    }

    // 6. `sorry` triggers `prove.lean_sorry_detected` (exit 4).
    write_file(
        &ws.join("lean_proj/Main.lean"),
        "theorem thm1 : False := by sorry\n",
    );
    let sorry_out = xqua_with_path(&home, &ws, &["prove", "formal", "--json"], &path_env);
    assert_eq!(sorry_out.status.code(), Some(4), "{sorry_out:?}");
    assert_eq!(error_code(&sorry_out), "prove.lean_sorry_detected");

    // 7. Custom axiom triggers `prove.lean_untracked_axiom` (exit 4).
    write_file(
        &ws.join("lean_proj/Main.lean"),
        "axiom CustomAxiom : False\ntheorem thm1 : False := CustomAxiom\n",
    );
    let ax_out = xqua_with_path(&home, &ws, &["prove", "formal", "--json"], &path_env);
    assert_eq!(ax_out.status.code(), Some(4), "{ax_out:?}");
    assert_eq!(error_code(&ax_out), "prove.lean_untracked_axiom");

    // 8. `unsafe` / `@[implemented_by]` triggers `prove.lean_unsafe_or_implemented_by` (exit 4).
    write_file(
        &ws.join("lean_proj/Main.lean"),
        "unsafe def bad_def : Nat := 0\n",
    );
    let unsafe_out = xqua_with_path(&home, &ws, &["prove", "formal", "--json"], &path_env);
    assert_eq!(unsafe_out.status.code(), Some(4), "{unsafe_out:?}");
    assert_eq!(
        error_code(&unsafe_out),
        "prove.lean_unsafe_or_implemented_by"
    );
}

#[test]
fn prove_rust_formal_backend_missing_honest_and_require() {
    let dir = unique("prove-rust-formal");
    let home = dir.join("home");
    let ws = dir.join("ws");
    write_home_config(&home, "");
    write_file(
        &ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"rf-ws\"\nmembers = []\n\n\
         [prove.formal]\n\
         rust_backend = \"kani\"\n",
    );

    let path_env = filtered_path(None, &["kani", "cargo-kani"]);
    let default_out = xqua_with_path(&home, &ws, &["prove", "--json"], &path_env);
    ok(&default_out, "prove missing kani default");
    let def_json = json_stdout(&default_out);
    assert!(
        def_json["data"]["proof"]["unverified"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "formal:kani:tool_missing")
    );
    assert_eq!(
        def_json["data"]["formal"]["rust_formal"]["available"],
        false
    );

    let req_out = xqua_with_path(&home, &ws, &["prove", "--require", "--json"], &path_env);
    assert_eq!(req_out.status.code(), Some(2), "{req_out:?}");
    assert_eq!(error_code(&req_out), "prove.formal_backend_missing");
}

#[test]
fn prove_affected_gate_refusal_and_evidence_seal() {
    let dir = unique("prove-affected-gate");
    let home = dir.join("home");
    let ws_dir = dir.join("workspace");
    let repo = dir.join("repo");
    write_home_config(&home, "");

    write_file(
        &repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"a\", \"b\"]\n",
    );
    write_file(&repo.join(".gitignore"), "/target\n/xqua.lock\n");
    write_file(
        &repo.join("a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&repo.join("a/src/lib.rs"), "pub fn a_val() -> i32 { 1 }\n");
    write_file(
        &repo.join("a/src/bin/a_sim.rs"),
        r#"fn main() {
    let trace_out = std::env::var("XQUA_SIM_TRACE_OUT").unwrap();
    std::fs::write(trace_out, format!("a:{}", a::a_val())).unwrap();
}
"#,
    );
    write_file(
        &repo.join("b/Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&repo.join("b/src/lib.rs"), "pub fn b_val() -> i32 { 2 }\n");
    write_file(
        &repo.join("b/src/bin/b_sim.rs"),
        r#"fn main() {
    let trace_out = std::env::var("XQUA_SIM_TRACE_OUT").unwrap();
    std::fs::write(trace_out, format!("b:{}", b::b_val())).unwrap();
}
"#,
    );
    write_file(
        &repo.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"b\"\nversion = \"0.1.0\"\n",
    );
    let sysroot = discover_host_toolchain();
    let escaped = serde_json::to_string(sysroot.to_string_lossy().as_ref()).expect("escape");
    write_file(
        &repo.join("rust-toolchain.toml"),
        &format!("[toolchain]\npath = {escaped}\n"),
    );
    write_file(
        &repo.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"aff-ws\"\nmembers = []\n\n\
         [[prove.sim]]\nname = \"sim_a\"\nkind = \"workspace\"\npackage = \"a\"\ntarget_kind = \"bin\"\ntarget = \"a_sim\"\nseeds = 1\nticks = 4\nnodes = 1\n\n\
         [[prove.sim]]\nname = \"sim_b\"\nkind = \"workspace\"\npackage = \"b\"\ntarget_kind = \"bin\"\ntarget = \"b_sim\"\nseeds = 1\nticks = 4\nnodes = 1\n",
    );
    git(&repo, &["init", "-q", "-b", "main"]);
    commit_all(&repo, "init");

    // 1. Clean repo -> `xqua prove --affected` skips all.
    let skip_res = ok_json(&home, &repo, &["prove", "--affected", "--json"]);
    assert_eq!(skip_res["data"]["skipped_all"], true);
    assert_eq!(skip_res["data"]["affected"]["skipped_all"], true);
    assert_eq!(skip_res["data"]["affected"]["selected_count"], 0);

    // 2. Dirty edit in `a/src/lib.rs` -> selects `sim_a` only.
    write_file(&repo.join("a/src/lib.rs"), "pub fn a_val() -> i32 { 7 }\n");
    settle();
    let sel_res = ok_json(&home, &repo, &["prove", "--affected", "--json"]);
    assert_eq!(sel_res["data"]["skipped_all"], false);
    assert_eq!(sel_res["data"]["affected"]["selected_count"], 1);
    assert_eq!(sel_res["data"]["sim"].as_array().unwrap().len(), 1);
    assert_eq!(sel_res["data"]["sim"][0]["target"], "sim_a");
    assert!(
        sel_res["data"]["proof"]["unverified"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "scope:affected_subset")
    );

    // 3. Register workspace + work session with declared gates.
    git(&repo, &["checkout", "--", "a/src/lib.rs"]);
    fs::create_dir_all(&ws_dir).expect("ws_dir");
    ok_json(
        &home,
        &ws_dir,
        &[
            "workspace",
            "init",
            ws_dir.to_str().unwrap(),
            "--name",
            "aw",
            "--json",
        ],
    );
    ok_json(
        &home,
        &ws_dir,
        &[
            "workspace",
            "add",
            repo.to_str().unwrap(),
            "--pin",
            "main",
            "--json",
        ],
    );
    let written = fs::read_to_string(ws_dir.join("xqua.toml")).expect("ws xqua.toml");
    let repo_id = written
        .split("repo = \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("repo_id")
        .to_string();
    write_file(
        &ws_dir.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"aw\"\n\
             members = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [sessions]\nlanding = \"gated\"\n\n\
             [gates]\nrequired = [\"prove_sim\"]\n\
             [[gates.checks]]\nname = \"prove_sim\"\nargv = [\"xqua\", \"prove\", \"--sim\"]\n\
             [[gates.checks]]\nname = \"bad_aff\"\nargv = [\"xqua\", \"prove\", \"--affected\"]\n\
             [[gates.checks]]\nname = \"bad_ovr\"\nargv = [\"xqua\", \"prove\", \"formal\", \"--allow-unpinned\"]\n"
        ),
    );
    let sess = ok_json(
        &home,
        &ws_dir,
        &[
            "session",
            "new",
            "--kind",
            "work",
            "--workspace",
            "aw",
            "--slug",
            "s1",
            "--json",
        ],
    );
    let sess_id = sess["data"]["id"].as_str().expect("sess_id").to_string();
    let wt = xqua_os::simplify_windows_verbatim(PathBuf::from(
        sess["data"]["repos"][0]["worktree"].as_str().expect("wt"),
    ));
    ok_json(&home, &wt, &["session", "open", &sess_id, "--json"]);

    // Gate with `--affected` refused (`gate.affected_forbidden`).
    let bad_aff = xqua(
        &home,
        &wt,
        &[
            "run",
            "--in",
            &sess_id,
            "--gate",
            "bad_aff",
            "--json",
            "--",
            "xqua",
            "prove",
            "--affected",
        ],
    );
    assert_eq!(bad_aff.status.code(), Some(1));
    assert_eq!(error_code(&bad_aff), "gate.affected_forbidden");

    // Gate with `--allow-unpinned` refused (`gate.override_forbidden`).
    let bad_ovr = xqua(
        &home,
        &wt,
        &[
            "run",
            "--in",
            &sess_id,
            "--gate",
            "bad_ovr",
            "--json",
            "--",
            "xqua",
            "prove",
            "formal",
            "--allow-unpinned",
        ],
    );
    assert_eq!(bad_ovr.status.code(), Some(1));
    assert_eq!(error_code(&bad_ovr), "gate.override_forbidden");

    // Clean committed gate seals Anneal `EvidenceBody.proof` passing `xqua evidence verify`.
    ok_json(&home, &wt, &["toolchain", "resolve", "--json"]);
    settle();
    let gate_res = ok_json(
        &home,
        &wt,
        &[
            "run",
            "--in",
            &sess_id,
            "--gate",
            "prove_sim",
            "--json",
            "--",
            "xqua",
            "prove",
            "--sim",
        ],
    );
    assert_eq!(gate_res["data"]["exit"], 0);

    let ev_ls = ok_json(
        &home,
        &wt,
        &[
            "evidence",
            "ls",
            "--session",
            &sess_id,
            "--kind",
            "gate",
            "--json",
        ],
    );
    let gate_id = ev_ls["data"]["records"].as_array().unwrap().last().unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let shown = ok_json(&home, &wt, &["evidence", "show", &gate_id, "--json"]);
    let proof = &shown["data"]["body"]["proof"];
    assert!(
        proof["proven"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "sim:sim_a:dst_checked")
    );
    assert!(
        proof["witness_digest"]
            .as_str()
            .is_some_and(|s| s.len() == 64)
    );
    assert!(proof["toolchain"].is_string());

    ok_json(&home, &wt, &["evidence", "verify", "--json"]);
}

#[test]
fn prove_mcp_compact_budget_and_promote() {
    let dir = unique("prove-mcp-budget");
    let home = dir.join("home");
    let ws = dir.join("ws");
    write_home_config(&home, "");
    create_fuzz_ws(&ws);
    adopt_toolchain(&home, &ws);
    settle();

    let mut client = McpClient::spawn(&home, &dir, &["--cwd", ws.to_str().unwrap()]);
    client.initialize();

    let listed = client.request("tools/list", None);
    let tools_bytes = serde_json::to_vec(&listed["result"]).unwrap().len();
    assert!(
        tools_bytes <= 8_192,
        "tools/list exceeded 8192: {tools_bytes}"
    );
    assert_eq!(listed["result"]["tools"].as_array().unwrap().len(), 7);

    let prove_resp = client.call_tool(
        "xqua_build",
        json!({"op": "prove", "prove_lane": "fuzz", "detail": "compact"}),
    );
    assert_eq!(prove_resp["result"]["isError"], true);
    let sc = &prove_resp["result"]["structuredContent"];
    let sc_bytes = serde_json::to_vec(sc).unwrap().len();
    assert!(
        sc_bytes <= 32_768,
        "prove structuredContent exceeded 32768 bytes: {sc_bytes}"
    );
    assert_eq!(sc["exit"], 101);
    assert_eq!(sc["data"]["failure_code"], "prove.fuzz_crash");
    let crash = &sc["data"]["fuzz"][0]["crashes"][0];
    assert_eq!(crash["minimized_preview_hex"], "42554721");
    let crash_id = crash["crash_id"].as_str().expect("crash_id").to_string();

    let prom_resp = client.call_tool(
        "xqua_build",
        json!({"op": "prove_promote", "crash_id": crash_id, "detail": "compact"}),
    );
    assert_eq!(prom_resp["result"]["isError"], false, "{prom_resp}");
    let prom_bytes = serde_json::to_vec(&prom_resp["result"]["structuredContent"])
        .unwrap()
        .len();
    assert!(
        prom_bytes <= 32_768,
        "prove_promote structuredContent exceeded 32768 bytes: {prom_bytes}"
    );

    assert_eq!(client.close_and_wait(), 0);
}
