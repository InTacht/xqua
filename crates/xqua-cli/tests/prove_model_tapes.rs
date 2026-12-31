//! Cross-platform end-to-end tests for `xqua prove model` (declarative spec +
//! Rust harness frontier-batched BFS/DFS, CAS cache, counterexamples, gate sealing),
//! streaming fuzz choice tapes (`XQUA_PROVE_TAPE_OUT`, crash recovery, fresh-child
//! shrink verification, 64-entry regression tape ring graduation & replay),
//! `xqua laws check` weakening detection, and MCP `prove_lane = "model"`.

#![cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio},
    time::Duration,
};

use serde_json::{Value, json};

mod common;

use common::{json_out as json_stdout, ok, write as write_file};

fn unique(tag: &str) -> PathBuf {
    let dir = xqua_test_support::scratch(tag);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch");
    dir
}

fn write_home_config(home: &Path) {
    fs::create_dir_all(home).expect("home");
    write_file(
        &home.join("config.toml"),
        "[jobs]\ncpu = 2\nmem_bytes = 1073741824\nmem_per_job = 268435456\n\n\
         [gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n\n\
         [daemon]\nenabled = false\n\n\
         [build]\nsandbox = \"auto\"\n\n\
         [prove]\nsandbox = \"auto\"\n",
    );
}

fn command(home: &Path, cwd: &Path) -> Command {
    let mut cmd = common::command(home, cwd);
    cmd.env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("RUSTC")
        .env_remove("RUSTDOC")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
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

#[test]
fn model_spec_exhaustive_cache_bounded_and_counterexamples() {
    let dir = unique("prove-model-spec");
    let home = dir.join("home");
    let ws = dir.join("ws");
    write_home_config(&home);

    write_file(
        &ws.join("specs/safe_counter.json"),
        &serde_json::to_string_pretty(&json!({
            "schema": "xqua.model_spec.v1",
            "name": "safe_counter",
            "initial_states": [{ "n": 0 }],
            "invariants": [{
                "name": "within_limit",
                "expr": { "le": [{ "var": "n" }, { "lit": 3 }] }
            }],
            "terminal": { "eq": [{ "var": "n" }, { "lit": 3 }] },
            "transitions": [{
                "name": "inc",
                "guard": { "lt": [{ "var": "n" }, { "lit": 3 }] },
                "next": { "obj": { "n": { "add": [{ "var": "n" }, { "lit": 1 }] } } }
            }]
        }))
        .unwrap(),
    );

    write_file(
        &ws.join("specs/inv_bug.json"),
        &serde_json::to_string_pretty(&json!({
            "schema": "xqua.model_spec.v1",
            "name": "inv_bug",
            "initial_states": [{ "n": 0 }],
            "invariants": [{
                "name": "within_limit",
                "expr": { "le": [{ "var": "n" }, { "lit": 2 }] }
            }],
            "terminal": { "eq": [{ "var": "n" }, { "lit": 4 }] },
            "transitions": [{
                "name": "inc",
                "guard": { "lt": [{ "var": "n" }, { "lit": 4 }] },
                "next": { "obj": { "n": { "add": [{ "var": "n" }, { "lit": 1 }] } } }
            }]
        }))
        .unwrap(),
    );

    write_file(
        &ws.join("specs/deadlock_bug.json"),
        &serde_json::to_string_pretty(&json!({
            "schema": "xqua.model_spec.v1",
            "name": "deadlock_bug",
            "initial_states": [{ "n": 0 }],
            "invariants": [],
            "terminal": { "eq": [{ "var": "n" }, { "lit": 5 }] },
            "transitions": [{
                "name": "step_once",
                "guard": { "eq": [{ "var": "n" }, { "lit": 0 }] },
                "next": { "obj": { "n": { "lit": 1 } } }
            }]
        }))
        .unwrap(),
    );

    write_file(
        &ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"model-spec-ws\"\nmembers = []\n\n\
         [[prove.model]]\nname = \"safe\"\nkind = \"spec\"\nspec = \"specs/safe_counter.json\"\n\n\
         [[prove.model]]\nname = \"inv_bug\"\nkind = \"spec\"\nspec = \"specs/inv_bug.json\"\n\n\
         [[prove.model]]\nname = \"deadlock_bug\"\nkind = \"spec\"\nspec = \"specs/deadlock_bug.json\"\n",
    );

    // 1. Exhaustive pass.
    let first = ok_json(
        &home,
        &ws,
        &["prove", "model", "--target", "safe", "--json"],
    );
    assert_eq!(first["data"]["summary"]["passed"], true);
    assert_eq!(first["data"]["summary"]["model_targets"], 1);
    assert_eq!(first["data"]["summary"]["model_counterexamples"], 0);
    assert_eq!(first["data"]["model"][0]["status"], "exhaustive");
    assert_eq!(first["data"]["model"][0]["replayed"], false);
    assert_eq!(first["data"]["model"][0]["states_explored"], 4);

    // 2. CAS cache hit.
    let cached = ok_json(
        &home,
        &ws,
        &["prove", "model", "--target", "safe", "--json"],
    );
    assert_eq!(cached["data"]["model"][0]["replayed"], true);
    assert_eq!(cached["data"]["model"][0]["status"], "exhaustive");

    // 3. `--no-cache` bypasses CAS cache.
    let no_cache = ok_json(
        &home,
        &ws,
        &["prove", "model", "--target", "safe", "--no-cache", "--json"],
    );
    assert_eq!(no_cache["data"]["model"][0]["replayed"], false);

    // 4. Bounded truncation (`--max-states 2`).
    let bounded = ok_json(
        &home,
        &ws,
        &[
            "prove",
            "model",
            "--target",
            "safe",
            "--max-states",
            "2",
            "--json",
        ],
    );
    assert_eq!(bounded["data"]["summary"]["passed"], true);
    assert_eq!(bounded["data"]["model"][0]["status"], "bounded");
    assert_eq!(bounded["data"]["model"][0]["states_explored"], 2);

    // 5. Shortest BFS invariant counterexample.
    let inv_out = xqua(
        &home,
        &ws,
        &["prove", "model", "--target", "inv_bug", "--json"],
    );
    assert_eq!(inv_out.status.code(), Some(101), "{inv_out:?}");
    let inv_json = json_stdout(&inv_out);
    assert_eq!(
        inv_json["data"]["failure_code"],
        "prove.model_counterexample"
    );
    assert_eq!(inv_json["data"]["summary"]["model_counterexamples"], 1);
    assert_eq!(inv_json["data"]["model"][0]["status"], "counterexample");
    let cx = &inv_json["data"]["model"][0]["counterexample"];
    assert_eq!(cx["kind"], "invariant");
    assert_eq!(cx["invariant"], "within_limit");
    assert_eq!(cx["depth"], 3);

    // 6. Shortest BFS deadlock counterexample.
    let dl_out = xqua(
        &home,
        &ws,
        &["prove", "model", "--target", "deadlock_bug", "--json"],
    );
    assert_eq!(dl_out.status.code(), Some(101), "{dl_out:?}");
    let dl_json = json_stdout(&dl_out);
    assert_eq!(
        dl_json["data"]["failure_code"],
        "prove.model_counterexample"
    );
    let dl_cx = &dl_json["data"]["model"][0]["counterexample"];
    assert_eq!(dl_cx["kind"], "deadlock");
    assert_eq!(dl_cx["depth"], 1);
}

fn write_model_harness_repo(repo: &Path, buggy: bool) {
    write_file(
        &repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"m\"]\n",
    );
    write_file(&repo.join(".gitignore"), "/target\n/xqua.lock\n");
    write_file(
        &repo.join("m/Cargo.toml"),
        "[package]\nname = \"m\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let max_n = if buggy { "4" } else { "2" };
    let main_src = r#"fn extract_json_str(s: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let start = s.find(&pat)? + pat.len();
    let rest = &s[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn extract_states_n(s: &str) -> Vec<i64> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(idx) = rest.find("\"n\":") {
        let after = &rest[idx + 4..];
        let digits: String = after
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '-')
            .collect();
        if let Ok(v) = digits.parse::<i64>() {
            out.push(v);
        }
        rest = &rest[idx + 4..];
    }
    out
}

fn main() {
    let req_path = std::env::var("XQUA_PROVE_MODEL_REQ").unwrap();
    let resp_path = std::env::var("XQUA_PROVE_MODEL_RESP").unwrap();
    let req = std::fs::read_to_string(&req_path).unwrap();
    let op = extract_json_str(&req, "op").unwrap_or_default();
    if op == "init" {
        std::fs::write(&resp_path, "{\"states\":[{\"n\":0}]}").unwrap();
        return;
    }
    if op == "step" {
        let states = extract_states_n(&req);
        let mut results = Vec::new();
        for n in states {
            let violated = if n > 2 { "\"le_two\"" } else { "null" };
            let terminal = n >= __MAX_N__;
            let next = if terminal {
                String::new()
            } else {
                format!("{{\"action\":\"inc\",\"state\":{{\"n\":{}}}}}", n + 1)
            };
            results.push(format!(
                "{{\"invariant_violated\":{violated},\"terminal\":{terminal},\"next\":[{next}]}}"
            ));
        }
        let body = format!("{{\"results\":[{}]}}", results.join(","));
        std::fs::write(&resp_path, body).unwrap();
    }
}
"#
    .replace("__MAX_N__", max_n);
    write_file(&repo.join("m/src/main.rs"), &main_src);
    write_file(
        &repo.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"m\"\nversion = \"0.1.0\"\n",
    );
    let sysroot = discover_host_toolchain();
    let escaped = serde_json::to_string(sysroot.to_string_lossy().as_ref()).expect("escape");
    write_file(
        &repo.join("rust-toolchain.toml"),
        &format!("[toolchain]\npath = {escaped}\n"),
    );
    write_file(
        &repo.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"model-harness-ws\"\nmembers = []\n\n\
         [[prove.model]]\n\
         name = \"harness_m\"\n\
         kind = \"harness\"\n\
         package = \"m\"\n\
         target_kind = \"bin\"\n\
         target = \"m\"\n\
         inputs = [\"m/src/**\"]\n\n\
         [gates]\n\
         required = [\"prove_model\"]\n\n\
         [[gates.checks]]\n\
         name = \"prove_model\"\n\
         argv = [\"xqua\", \"prove\", \"--model\"]\n",
    );
}

#[test]
fn model_harness_rust_frontier_batched_and_gate_seal() {
    let dir = unique("prove-model-harness");
    let home = dir.join("home");
    let ws_dir = dir.join("workspace");
    let repo = dir.join("repo");
    write_home_config(&home);

    // 1. Clean harness passes and seals EvidenceBody.proof in a declared gate.
    write_model_harness_repo(&repo, false);
    git(&repo, &["init", "-q", "-b", "main"]);
    commit_all(&repo, "init");

    fs::create_dir_all(&ws_dir).expect("ws_dir");
    ok_json(
        &home,
        &ws_dir,
        &[
            "workspace",
            "init",
            ws_dir.to_str().unwrap(),
            "--name",
            "mh",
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
        .and_then(|s| s.split('"').next())
        .expect("repo id in workspace xqua.toml")
        .to_string();
    write_file(
        &ws_dir.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"mh\"\n\
             members = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [sessions]\nlanding = \"gated\"\n\n\
             [gates]\nrequired = [\"prove_model\"]\n\
             [[gates.checks]]\nname = \"prove_model\"\nargv = [\"xqua\", \"prove\", \"--model\"]\n"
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
            "mh",
            "--slug",
            "s1",
            "--json",
        ],
    );
    let sess_id = sess["data"]["id"].as_str().unwrap().to_string();
    let wt = xqua_os::simplify_windows_verbatim(PathBuf::from(
        sess["data"]["repos"][0]["worktree"].as_str().unwrap(),
    ));
    ok_json(&home, &wt, &["session", "open", &sess_id, "--json"]);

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
            "prove_model",
            "--json",
            "--",
            "xqua",
            "prove",
            "--model",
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
            .any(|v| v == "model:harness_m:exhaustive"),
        "{proof}"
    );
    ok_json(&home, &wt, &["evidence", "verify", "--json"]);

    // 2. Buggy harness returns invariant counterexample.
    write_model_harness_repo(&wt, true);
    settle();
    let bug_out = xqua(&home, &wt, &["prove", "model", "--no-cache", "--json"]);
    assert_eq!(bug_out.status.code(), Some(101), "{bug_out:?}");
    let bug_json = json_stdout(&bug_out);
    assert_eq!(
        bug_json["data"]["failure_code"],
        "prove.model_counterexample"
    );
    assert_eq!(bug_json["data"]["model"][0]["kind"], "harness");
    assert_eq!(
        bug_json["data"]["model"][0]["counterexample"]["invariant"],
        "le_two"
    );
    assert_eq!(bug_json["data"]["model"][0]["counterexample"]["depth"], 3);
}

fn write_tape_fuzz_ws(ws: &Path, bug_active: bool) {
    write_file(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"tape_app\"]\n",
    );
    write_file(&ws.join(".gitignore"), "/target\n/xqua.lock\n");
    write_file(
        &ws.join("tape_app/Cargo.toml"),
        "[package]\nname = \"tape_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let panic_stmt = if bug_active {
        "std::process::abort();"
    } else {
        "// fixed"
    };
    let main_src = r#"use std::io::Write;

fn encode_frame(kind: u8, iter: u64, payload: &[u8]) -> Vec<u8> {
    let frame_len = (1 + 8 + payload.len()) as u32;
    let mut out = Vec::with_capacity(4 + frame_len as usize);
    out.extend_from_slice(&frame_len.to_le_bytes());
    out.push(kind);
    out.extend_from_slice(&iter.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn main() {
    if std::env::var("XQUA_PROVE_BATCH").ok().as_deref() == Some("1") {
        if __BUG_ACTIVE__ {
            if let Ok(tape_path) = std::env::var("XQUA_PROVE_TAPE_OUT") {
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&tape_path)
                    .unwrap();
                f.write_all(b"XQT1").unwrap();
                f.write_all(&encode_frame(0x01, 0, b"ok0")).unwrap();
                f.write_all(&encode_frame(0x03, 0, &[])).unwrap();
                f.write_all(&encode_frame(0x01, 1, &[])).unwrap();
                f.write_all(&encode_frame(0x02, 1, b"TAPE!extra_trailing_junk")).unwrap();
                // Truncated trailing frame header to simulate mid-write crash.
                f.write_all(&[0x20, 0x00, 0x00, 0x00, 0x02]).unwrap();
                f.flush().unwrap();
            }
            // Crash mid-batch BEFORE writing XQUA_PROVE_BATCH_OUT.
            std::process::abort();
        } else {
            let in_path = std::env::var("XQUA_PROVE_BATCH_IN").unwrap();
            let out_path = std::env::var("XQUA_PROVE_BATCH_OUT").unwrap();
            let bytes = std::fs::read(&in_path).unwrap();
            let count = u64::from_le_bytes(bytes[4..12].try_into().unwrap());
            let mut lines = String::new();
            for idx in 0..count {
                lines.push_str(&format!("{{\"iter\":{idx},\"status\":\"ok\"}}\n"));
            }
            std::fs::write(&out_path, lines).unwrap();
            return;
        }
    }
    if let Ok(path) = std::env::var("XQUA_PROVE_INPUT") {
        let payload = std::fs::read(path).unwrap();
        if payload.starts_with(b"TAPE!") {
            __PANIC_STMT__
        }
    }
}
"#
    .replace("__BUG_ACTIVE__", if bug_active { "true" } else { "false" })
    .replace("__PANIC_STMT__", panic_stmt);
    write_file(&ws.join("tape_app/src/main.rs"), &main_src);
    write_file(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"tape_app\"\nversion = \"0.1.0\"\n",
    );
    write_file(
        &ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"tape-fuzz-ws\"\nmembers = []\n\n\
         [[prove.fuzz]]\n\
         name = \"fuzz_tape\"\n\
         package = \"tape_app\"\n\
         target_kind = \"bin\"\n\
         target = \"tape_app\"\n\
         engine = \"native\"\n\
         max_runs = 4\n",
    );
}

#[test]
fn fuzz_streaming_tape_recovery_shrink_verify_and_regression_ring() {
    let dir = unique("prove-fuzz-tape");
    let home = dir.join("home");
    let ws = dir.join("ws");
    write_home_config(&home);
    write_tape_fuzz_ws(&ws, true);
    adopt_toolchain(&home, &ws);
    settle();

    // 1. Mid-batch abort recovers choice stream from `XQUA_PROVE_TAPE_OUT` and shrinks to `b"TAPE!"`.
    let out1 = xqua(&home, &ws, &["prove", "fuzz", "--json"]);
    assert_eq!(out1.status.code(), Some(101), "{out1:?}");
    let j1 = json_stdout(&out1);
    assert_eq!(j1["data"]["failure_code"], "prove.fuzz_crash");
    assert!(
        j1["data"]["fuzz"][0]["tape_recovered_crashes"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "{j1}"
    );
    assert_eq!(
        j1["data"]["fuzz"][0]["crashes"][0]["minimized_preview_hex"],
        "5441504521"
    );

    // 2. Crash-first replay fails fast on open crash before running batch fuzzing.
    let out2 = xqua(&home, &ws, &["prove", "fuzz", "--json"]);
    assert_eq!(out2.status.code(), Some(101), "{out2:?}");
    let j2 = json_stdout(&out2);
    assert_eq!(j2["data"]["fuzz"][0]["runs_executed"], 0);

    // 3. Fix the bug -> open crash graduates into 64-entry regression tape ring.
    write_tape_fuzz_ws(&ws, false);
    settle();
    let j3 = ok_json(&home, &ws, &["prove", "fuzz", "--json"]);
    assert_eq!(j3["data"]["summary"]["passed"], true);
    assert_eq!(j3["data"]["fuzz"][0]["graduated_regression_tapes"], 1);
    assert_eq!(j3["data"]["fuzz"][0]["regression_tapes_retained"], 1);

    // 4. Subsequent clean run replays the retained regression tape.
    let j4 = ok_json(&home, &ws, &["prove", "fuzz", "--json"]);
    assert_eq!(j4["data"]["fuzz"][0]["regression_tapes_replayed"], 1);
    assert_eq!(j4["data"]["fuzz"][0]["regression_tapes_retained"], 1);

    // 5. Reintroduce bug -> Phase 1 regression tape replay catches it immediately.
    write_tape_fuzz_ws(&ws, true);
    settle();
    let out5 = xqua(&home, &ws, &["prove", "fuzz", "--json"]);
    assert_eq!(out5.status.code(), Some(101), "{out5:?}");
    let j5 = json_stdout(&out5);
    assert_eq!(j5["data"]["failure_code"], "prove.fuzz_crash");
    assert_eq!(j5["data"]["fuzz"][0]["regression_tapes_replayed"], 1);
    assert_eq!(j5["data"]["fuzz"][0]["runs_executed"], 0);
}

#[test]
fn model_weakening_laws_check_and_mcp_lane() {
    let dir = unique("prove-model-laws-mcp");
    let home = dir.join("home");
    let repo = dir.join("repo");
    write_home_config(&home);

    write_file(
        &repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"a\"]\n",
    );
    write_file(&repo.join(".gitignore"), "/target\n/xqua.lock\n");
    write_file(
        &repo.join("a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&repo.join("a/src/lib.rs"), "pub fn val() -> i32 { 1 }\n");
    write_file(
        &repo.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n",
    );
    write_file(
        &repo.join("specs/ok.json"),
        &serde_json::to_string_pretty(&json!({
            "schema": "xqua.model_spec.v1",
            "name": "ok_spec",
            "initial_states": [{ "n": 0 }],
            "invariants": [{
                "name": "non_neg",
                "expr": { "ge": [{ "var": "n" }, { "lit": 0 }] }
            }],
            "terminal": { "eq": [{ "var": "n" }, { "lit": 1 }] },
            "transitions": [{
                "name": "step",
                "guard": { "eq": [{ "var": "n" }, { "lit": 0 }] },
                "next": { "obj": { "n": { "lit": 1 } } }
            }]
        }))
        .unwrap(),
    );

    let base_toml = "[workspace]\nschema = 1\nname = \"laws-model-ws\"\nmembers = []\n\n\
                     [laws]\ncheck_mutation = \"deny\"\n\n\
                     [[prove.model]]\nname = \"ok_spec\"\nkind = \"spec\"\nspec = \"specs/ok.json\"\n";
    write_file(&repo.join("xqua.toml"), base_toml);

    git(&repo, &["init", "-q", "-b", "main"]);
    commit_all(&repo, "init");

    // 1. MCP `xqua_build(op="prove", prove_lane="model")` succeeds and stays compact.
    let mut client = McpClient::spawn(&home, &dir, &["--cwd", repo.to_str().unwrap()]);
    client.initialize();
    let resp = client.call_tool(
        "xqua_build",
        json!({"op": "prove", "prove_lane": "model", "detail": "compact"}),
    );
    assert_eq!(resp["result"]["isError"], false, "{resp}");
    let sc = &resp["result"]["structuredContent"];
    let sc_bytes = serde_json::to_vec(sc).unwrap().len();
    assert!(sc_bytes <= 32_768, "exceeded 32768: {sc_bytes}");
    assert_eq!(sc["data"]["summary"]["model_targets"], 1);
    assert_eq!(sc["data"]["model"][0]["status"], "exhaustive");
    assert_eq!(client.close_and_wait(), 0);

    // 2. Removing `[[prove.model]]` triggers `laws.check_mutated`.
    let weakened_toml = "[workspace]\nschema = 1\nname = \"laws-model-ws\"\nmembers = []\n\n\
                         [laws]\ncheck_mutation = \"deny\"\n";
    write_file(&repo.join("xqua.toml"), weakened_toml);
    let laws_out = xqua(&home, &repo, &["laws", "check", "--json"]);
    assert_ne!(laws_out.status.code(), Some(0));
    assert_eq!(error_code(&laws_out), "laws.check_mutated");
}
