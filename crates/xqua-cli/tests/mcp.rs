//! End-to-end stdio integration and adversarial test suite for `xqua mcp`
//! (Section E Item 11 + Binding Gate 1 Rulings M1..M11).

use std::{
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    time::Duration,
};

use serde_json::{Value, json};

mod common;

use common::{
    allow, command, commit_all, fresh_home, git, json_out, ok, printed_entry, write, xqua,
};

fn make_cargo_git_repo(root: &Path, name: &str) -> PathBuf {
    let ws = root.join(name);
    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"a\", \"b\"]\n",
    );
    write(&ws.join(".gitignore"), "/target\n");
    write(
        &ws.join("a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("a/src/lib.rs"),
        "pub fn alpha_value() -> i32 {\n    42\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn a_noisy_test() {\n        println!(\"{{not-rpc-json-line\");\n        println!(\"NOISY_TEST_STDOUT_LINE\");\n        assert_eq!(super::alpha_value(), 42);\n    }\n}\n",
    );
    write(
        &ws.join("b/Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\na = { path = \"../a\" }\n",
    );
    write(
        &ws.join("b/src/lib.rs"),
        "pub fn beta_value() -> i32 {\n    a::alpha_value() + 1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn b_ok() {\n        assert_eq!(super::beta_value(), 43);\n    }\n}\n",
    );
    write(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"b\"\nversion = \"0.1.0\"\ndependencies = [\n \"a\",\n]\n",
    );
    write(
        &ws.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.97.1-x86_64-unknown-linux-gnu\"\n",
    );
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "initial");
    ws
}

struct McpClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: i64,
}

impl McpClient {
    fn spawn(home: &Path, cwd: &Path, extra_args: &[&str]) -> Self {
        Self::spawn_env(home, cwd, extra_args, &[])
    }

    fn spawn_env(home: &Path, cwd: &Path, extra_args: &[&str], env: &[(&str, &str)]) -> Self {
        let mut cmd = command(home, cwd);
        cmd.arg("mcp")
            .args(extra_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in env {
            cmd.env(k, v);
        }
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

    fn initialize(&mut self) -> Value {
        let resp = self.request(
            "initialize",
            Some(json!({ "protocolVersion": "2025-03-26" })),
        );
        assert!(resp.get("result").is_some(), "initialize failed: {resp}");
        self.send_raw(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        }));
        resp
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

    fn close_and_wait(mut self) -> (i32, String, String) {
        drop(self.stdin.take());
        let mut remaining = String::new();
        while let Ok(n) = self.stdout.read_line(&mut remaining) {
            if n == 0 {
                break;
            }
        }
        assert!(
            remaining.is_empty(),
            "unexpected trailing stdout after close: {remaining:?}"
        );
        let output = self.child.wait_with_output().expect("wait child");
        (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }
}

#[test]
fn test_mcp_stdio_handshake_discover_and_workspace() {
    let dir = xqua_test_support::scratch("mcp-handshake");
    let home = fresh_home(&dir);
    let mut client = McpClient::spawn(&home, &dir, &[]);

    // Before initialize, tools/list -> -32002.
    let pre = client.request("tools/list", None);
    assert_eq!(pre["error"]["code"], -32002);

    let init = client.initialize();
    assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init["result"]["serverInfo"]["name"], "xqua");

    // tools/list has 7 tools and <= 8,192 bytes.
    let listed = client.request("tools/list", None);
    let tools_json = serde_json::to_string(&listed["result"]).unwrap();
    assert!(
        tools_json.len() <= 8_192,
        "tools/list exceeded 8192 bytes: {}",
        tools_json.len()
    );
    assert_eq!(listed["result"]["tools"].as_array().unwrap().len(), 7);

    // prompts/list and prompts/get.
    let prompts = client.request("prompts/list", None);
    assert_eq!(prompts["result"]["prompts"].as_array().unwrap().len(), 2);
    let prompt = client.request("prompts/get", Some(json!({"name": "xqua_workflow"})));
    assert!(prompt["result"]["messages"].is_array());

    // xqua_discover index + single tool + M8 op-without-tool refusal (-32602).
    let disc = client.call_tool("xqua_discover", json!({}));
    assert_eq!(disc["result"]["isError"], false);
    assert_eq!(
        disc["result"]["structuredContent"]["data"]["tools"]
            .as_array()
            .unwrap()
            .len(),
        7
    );

    let bad_disc = client.call_tool("xqua_discover", json!({"op": "symbols"}));
    assert_eq!(bad_disc["error"]["code"], -32602);

    // xqua_workspace: ls, status, doctor.
    for op in ["ls", "status", "doctor"] {
        let resp = client.call_tool("xqua_workspace", json!({"op": op}));
        assert_eq!(resp["result"]["isError"], false, "workspace {op}: {resp}");
        let sc = &resp["result"]["structuredContent"];
        assert_eq!(sc["ok"], true);
        assert_eq!(sc["tool"], "xqua_workspace");
        assert_eq!(sc["op"], op);
        assert_eq!(sc["detail"], "compact");
        assert_eq!(sc["truncated"], false);
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text).expect("valid JSON content[0].text");
        assert_eq!(parsed, *sc);
    }

    let (code, _, _) = client.close_and_wait();
    assert_eq!(code, 0);
}

#[test]
fn test_mcp_intel_symbols_and_impact() {
    let dir = xqua_test_support::scratch("mcp-intel");
    let home = fresh_home(&dir);
    let ws = make_cargo_git_repo(&dir, "repo");

    // Dirty overlay edit on crate `a`.
    write(
        &ws.join("a/src/lib.rs"),
        "pub fn alpha_value() -> i32 {\n    42\n}\npub fn overlay_added_fn() -> i32 {\n    7\n}\n",
    );

    let mut client = McpClient::spawn(&home, &dir, &["--cwd", ws.to_str().unwrap()]);
    client.initialize();

    let idx = client.call_tool("xqua_intel", json!({"op": "index"}));
    assert_eq!(idx["result"]["isError"], false, "index: {idx}");
    assert_eq!(idx["result"]["structuredContent"]["data"]["packages"], 2);
    assert_eq!(
        idx["result"]["structuredContent"]["data"]["overlay_files"],
        1
    );

    let syms = client.call_tool(
        "xqua_intel",
        json!({"op": "symbols", "query": "overlay_added_fn", "limit": 5}),
    );
    assert_eq!(syms["result"]["isError"], false, "symbols: {syms}");
    let matched = syms["result"]["structuredContent"]["data"]["symbols"]
        .as_array()
        .unwrap();
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0]["name"], "overlay_added_fn");

    // M8: limit=0 and limit=501 rejected with -32602.
    assert_eq!(
        client.call_tool("xqua_intel", json!({"op": "symbols", "limit": 0}))["error"]["code"],
        -32602
    );
    assert_eq!(
        client.call_tool("xqua_intel", json!({"op": "symbols", "limit": 501}))["error"]["code"],
        -32602
    );

    let impact = client.call_tool("xqua_intel", json!({"op": "impact"}));
    assert_eq!(impact["result"]["isError"], false, "impact: {impact}");
    let pkgs = impact["result"]["structuredContent"]["data"]["affected_packages"]
        .as_array()
        .unwrap();
    assert!(pkgs.iter().any(|p| p == "a"));
    assert!(pkgs.iter().any(|p| p == "b"));
    let check_pkgs = impact["result"]["structuredContent"]["data"]["affected_check_packages"]
        .as_array()
        .unwrap();
    assert!(check_pkgs.iter().any(|p| p == "a"));
    assert!(check_pkgs.iter().any(|p| p == "b"));

    // Context op: validation (-32602 / ToolOutcome::Error) and real cone retrieval.
    assert_eq!(
        client.call_tool(
            "xqua_intel",
            json!({"op": "context", "query": "x", "hops": 3})
        )["error"]["code"],
        -32602
    );
    assert_eq!(
        client.call_tool(
            "xqua_intel",
            json!({"op": "context", "query": "x", "budget_bytes": 512})
        )["error"]["code"],
        -32602
    );
    let missing_sel = client.call_tool("xqua_intel", json!({"op": "context"}));
    assert_eq!(missing_sel["result"]["isError"], true);
    assert_eq!(
        missing_sel["result"]["structuredContent"]["error"]["code"],
        "intel.missing_selector"
    );
    let base_err = client.call_tool(
        "xqua_intel",
        json!({"op": "context", "query": "x", "base": "HEAD"}),
    );
    assert_eq!(base_err["result"]["isError"], true);
    assert_eq!(
        base_err["result"]["structuredContent"]["error"]["code"],
        "intel.base_requires_affected"
    );

    let ctx = client.call_tool(
        "xqua_intel",
        json!({
            "op": "context",
            "query": "alpha_value",
            "hops": 1,
            "budget_bytes": 4096
        }),
    );
    assert_eq!(ctx["result"]["isError"], false, "context: {ctx}");
    let ctx_data = &ctx["result"]["structuredContent"]["data"];
    assert_eq!(ctx_data["budget_bytes"], 4096);
    assert!(ctx_data["used_bytes"].as_u64().unwrap() <= 4096);
    let ctx_items = ctx_data["items"].as_array().unwrap();
    assert!(
        ctx_items
            .iter()
            .any(|i| i["qualified_name"] == "alpha_value" && i["role"] == "primary")
    );
    assert!(
        ctx_items
            .iter()
            .any(|i| i["qualified_name"] == "beta_value" && i["role"] == "caller")
    );

    let aff_ctx = client.call_tool(
        "xqua_intel",
        json!({
            "op": "context",
            "affected": true,
            "include_tests": true
        }),
    );
    assert_eq!(
        aff_ctx["result"]["isError"], false,
        "affected context: {aff_ctx}"
    );
    assert!(
        aff_ctx["result"]["structuredContent"]["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["source"] == "overlay")
    );

    let (code, _, _) = client.close_and_wait();
    assert_eq!(code, 0);
}

#[test]
fn test_mcp_stdout_purity_under_noisy_build_and_test() {
    let dir = xqua_test_support::scratch("mcp-noisy-build");
    let home = fresh_home(&dir);
    let ws = make_cargo_git_repo(&dir, "repo");

    // Modify `a/src/lib.rs` (changing content vs HEAD) so `--affected` selects `a`'s noisy test.
    write(
        &ws.join("a/src/lib.rs"),
        "pub fn alpha_value() -> i32 {\n    42\n}\npub fn touched_for_affected() -> i32 {\n    1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn a_noisy_test() {\n        println!(\"{{not-rpc-json-line\");\n        println!(\"NOISY_TEST_STDOUT_LINE\");\n        assert_eq!(super::alpha_value(), 42);\n    }\n}\n",
    );

    let mut client = McpClient::spawn(&home, &dir, &["--cwd", ws.to_str().unwrap()]);
    client.initialize();

    // 1. Noisy `test` with `affected: true` and `-- --nocapture` printing `{not-rpc` to stdout.
    let test_resp = client.call_tool(
        "xqua_build",
        json!({
            "op": "test",
            "affected": true,
            "extra_args": ["--", "--nocapture"]
        }),
    );
    assert_eq!(test_resp["result"]["isError"], false, "test: {test_resp}");
    assert_eq!(test_resp["result"]["structuredContent"]["ok"], true);
    assert_eq!(test_resp["result"]["structuredContent"]["data"]["exit"], 0);
    assert_eq!(
        test_resp["result"]["structuredContent"]["data"]["affected"]["skipped_all"],
        false
    );
    assert!(
        test_resp["result"]["structuredContent"]["data"]["tests"]["passed"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );

    // 1b. M4: `--via cargo` with typed flags (`packages`) emits `["--via", "cargo"]`
    //     before `-p a` and stays stdout-pure.
    let via_cargo = client.call_tool(
        "xqua_build",
        json!({
            "op": "check",
            "via": "cargo",
            "packages": ["a"]
        }),
    );
    assert_eq!(
        via_cargo["result"]["isError"], false,
        "via cargo: {via_cargo}"
    );
    assert_eq!(via_cargo["result"]["structuredContent"]["ok"], true);
    assert_eq!(via_cargo["result"]["structuredContent"]["data"]["exit"], 0);

    // 1c. affected: true on op: "check" and op: "clippy" (with `a` modified) run affected subset cleanly.
    let aff_check = client.call_tool("xqua_build", json!({"op": "check", "affected": true}));
    assert_eq!(
        aff_check["result"]["isError"], false,
        "aff check: {aff_check}"
    );
    assert_eq!(
        aff_check["result"]["structuredContent"]["data"]["affected"]["skipped_all"],
        false
    );
    assert_eq!(
        aff_check["result"]["structuredContent"]["data"]["affected"]["granularity"],
        "target"
    );
    let aff_clippy = client.call_tool("xqua_build", json!({"op": "clippy", "affected": true}));
    assert_eq!(
        aff_clippy["result"]["isError"], false,
        "aff clippy: {aff_clippy}"
    );
    assert_eq!(
        aff_clippy["result"]["structuredContent"]["data"]["affected"]["skipped_all"],
        false
    );

    // 2. Deliberate compile error in `a/src/lib.rs` -> isError: true, structured diagnostics.errors == 1,
    //    no raw JSONL dumped into stderr_excerpt, and stdout remains 100% pure JSON-RPC.
    write(
        &ws.join("a/src/lib.rs"),
        "pub fn alpha_value() -> i32 { \"not_an_int\" }\n",
    );
    let check_err = client.call_tool(
        "xqua_build",
        json!({
            "op": "check",
            "packages": ["a"]
        }),
    );
    assert_eq!(check_err["result"]["isError"], true, "check: {check_err}");
    let sc = &check_err["result"]["structuredContent"];
    assert_eq!(sc["ok"], false);
    assert_eq!(sc["tool"], "xqua_build");
    assert_eq!(sc["detail"], "compact");
    assert!(sc["exit"].as_i64().unwrap() != 0);
    assert_eq!(
        sc["data"]["diagnostics"]["errors"], 1,
        "expected 1 structured error in diagnostics: {sc}"
    );
    assert!(
        sc["data"].get("stderr_excerpt").is_none(),
        "pure rustc JSONL error must not emit stderr_excerpt: {sc}"
    );
    // Compact mode omits verbose receipt.
    assert!(sc["data"].get("receipt").is_none());

    let (code, _, stderr) = client.close_and_wait();
    assert_eq!(code, 0);
    assert!(
        stderr.contains("NOISY_TEST_STDOUT_LINE"),
        "expected noisy test stdout to route to stderr, got: {stderr}"
    );
}

#[test]
fn test_mcp_extra_args_and_gate_security() {
    let dir = xqua_test_support::scratch("mcp-security");
    let home = fresh_home(&dir);
    let ws = make_cargo_git_repo(&dir, "repo");

    // Register repo, workspace with declared gates, work session, and review session.
    let repo_add = xqua(
        &home,
        &dir,
        &["repo", "add", ws.to_str().unwrap(), "--json"],
    );
    ok(&repo_add, "repo add");
    let repo_id = json_out(&repo_add)["data"]["repo_id"]
        .as_str()
        .unwrap()
        .to_string();

    let wsdir = dir.join("xws");
    ok(
        &xqua(
            &home,
            &dir,
            &[
                "workspace",
                "init",
                wsdir.to_str().unwrap(),
                "--name",
                "sec",
            ],
        ),
        "workspace init",
    );
    let noisy_argv = if cfg!(windows) {
        r#"["cmd", "/C", "echo {not-rpc-gate-stdout && echo NOISY_GATE_STDOUT"]"#
    } else {
        r#"["sh", "-c", "printf '{not-rpc-gate-stdout\\nNOISY_GATE_STDOUT\\n'"]"#
    };
    write(
        &wsdir.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"sec\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [sessions]\nlanding = \"gated\"\n\n\
             [gates]\nrequired = [\"noisy_plain\"]\n\n\
             [[gates.checks]]\nname = \"noisy_plain\"\nargv = {noisy_argv}\n\n\
             [[gates.checks]]\nname = \"bad_affected\"\nargv = [\"xqua\", \"test\", \"--affected\"]\n"
        ),
    );

    let sess_out = xqua(
        &home,
        &wsdir,
        &[
            "session",
            "new",
            "--workspace",
            "sec",
            "--slug",
            "work-1",
            "--json",
        ],
    );
    ok(&sess_out, "session new work");
    let sess_json = json_out(&sess_out);
    let work_id = sess_json["data"]["id"].as_str().unwrap().to_string();
    let wt_path = PathBuf::from(sess_json["data"]["repos"][0]["worktree"].as_str().unwrap());
    ok(
        &xqua(&home, &wt_path, &["session", "open", &work_id]),
        "session open",
    );

    // Create a review session with no workspace to test M5 error precedence (`gate.work_session` before workspace load).
    let rev_out = xqua(
        &home,
        &wsdir,
        &[
            "session", "new", "--slug", "rev-1", "--kind", "review", "--json",
        ],
    );
    ok(&rev_out, "session new review");
    let rev_id = json_out(&rev_out)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let mut client = McpClient::spawn(&home, &dir, &["--cwd", wt_path.to_str().unwrap()]);
    client.initialize();

    // 1. Forbidden flags in extra_args before `--` -> -32602 (Section 5 + M4).
    for flag in [
        "--json",
        "--sandbox=off",
        "--network",
        "--via",
        "--manifest-path=/etc/passwd",
        "--target-dir=/tmp/bad",
        "-V",
        "--version",
    ] {
        let resp = client.call_tool("xqua_build", json!({"op": "check", "extra_args": [flag]}));
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected -32602 for {flag}: {resp}"
        );
    }
    // M4: attached -p<pkg> rejected when affected=true.
    let attached_p = client.call_tool(
        "xqua_build",
        json!({"op": "test", "affected": true, "extra_args": ["-pa"]}),
    );
    assert_eq!(attached_p["error"]["code"], -32602);

    // M4: flag-smuggling in `packages` rejected with -32602.
    for bad_pkg in ["", "--manifest-path", "-p"] {
        let resp = client.call_tool("xqua_build", json!({"op": "check", "packages": [bad_pkg]}));
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected -32602 for packages=[{bad_pkg:?}]: {resp}"
        );
    }

    // 2. affected: true on op: "build" -> intel.unsupported_affected_subcommand (isError: true);
    //    op: "check" / "clippy" with affected: true succeed on clean worktree (skipped_all: true).
    let bad_aff = client.call_tool("xqua_build", json!({"op": "build", "affected": true}));
    assert_eq!(bad_aff["result"]["isError"], true);
    assert_eq!(
        bad_aff["result"]["structuredContent"]["error"]["code"],
        "intel.unsupported_affected_subcommand"
    );
    for op in ["check", "clippy"] {
        let clean_aff = client.call_tool("xqua_build", json!({"op": op, "affected": true}));
        assert_eq!(
            clean_aff["result"]["isError"], false,
            "{op} affected: {clean_aff}"
        );
        assert_eq!(
            clean_aff["result"]["structuredContent"]["data"]["affected"]["skipped_all"],
            true
        );
        let base_err = client.call_tool("xqua_build", json!({"op": op, "base": "HEAD"}));
        assert_eq!(base_err["result"]["isError"], true);
        assert_eq!(
            base_err["result"]["structuredContent"]["error"]["code"],
            "intel.base_requires_affected"
        );
    }

    // 3. M5: review session on xqua_gate op=run returns `gate.work_session` BEFORE workspace load.
    let rev_gate = client.call_tool(
        "xqua_gate",
        json!({"op": "run", "session": rev_id, "gate": "noisy_plain"}),
    );
    assert_eq!(rev_gate["result"]["isError"], true);
    assert_eq!(
        rev_gate["result"]["structuredContent"]["error"]["code"],
        "gate.work_session"
    );

    // 4. Undeclared gate -> gate.undeclared.
    let und = client.call_tool(
        "xqua_gate",
        json!({"op": "run", "session": work_id, "gate": "does_not_exist"}),
    );
    assert_eq!(und["result"]["isError"], true);
    assert_eq!(
        und["result"]["structuredContent"]["error"]["code"],
        "gate.undeclared"
    );

    // 5. Declared gate carrying --affected -> gate.affected_forbidden.
    let aff_gate = client.call_tool(
        "xqua_gate",
        json!({"op": "run", "session": work_id, "gate": "bad_affected"}),
    );
    assert_eq!(aff_gate["result"]["isError"], true);
    assert_eq!(
        aff_gate["result"]["structuredContent"]["error"]["code"],
        "gate.affected_forbidden"
    );

    // 6. Dirty worktree -> gate.dirty_worktree.
    write(&wt_path.join("dirty.txt"), "dirty\n");
    let dirty_gate = client.call_tool(
        "xqua_gate",
        json!({"op": "run", "session": work_id, "gate": "noisy_plain"}),
    );
    assert_eq!(dirty_gate["result"]["isError"], true);
    assert_eq!(
        dirty_gate["result"]["structuredContent"]["error"]["code"],
        "gate.dirty_worktree"
    );
    std::fs::remove_file(wt_path.join("dirty.txt")).unwrap();

    // 7. Clean declared plain-action gate emitting noisy stdout stays 100% pure JSON-RPC on stdout
    //    and seals gate evidence (verifying run.rs EnvelopeSink fix).
    let clean_gate = client.call_tool(
        "xqua_gate",
        json!({"op": "run", "session": work_id, "gate": "noisy_plain"}),
    );
    assert_eq!(clean_gate["result"]["isError"], false, "gate: {clean_gate}");
    assert_eq!(clean_gate["result"]["structuredContent"]["data"]["exit"], 0);

    let ev_ls = client.call_tool(
        "xqua_gate",
        json!({"op": "evidence_ls", "session": work_id, "kind": "gate"}),
    );
    assert_eq!(ev_ls["result"]["isError"], false);
    assert_eq!(
        ev_ls["result"]["structuredContent"]["data"]["records"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let ev_verify = client.call_tool("xqua_gate", json!({"op": "evidence_verify"}));
    assert_eq!(ev_verify["result"]["isError"], false);
    assert_eq!(ev_verify["result"]["structuredContent"]["data"]["ok"], true);

    let (code, _, stderr) = client.close_and_wait();
    assert_eq!(code, 0);
    assert!(
        stderr.contains("NOISY_GATE_STDOUT"),
        "expected noisy gate stdout to route to stderr, got: {stderr}"
    );
}

#[test]
fn test_mcp_session_worktree_escape_refused() {
    let dir = xqua_test_support::scratch("mcp-escape");
    let home = fresh_home(&dir);
    let ws = make_cargo_git_repo(&dir, "repo");
    let outside = dir.join("outside");
    std::fs::create_dir_all(&outside).unwrap();

    let repo_add = xqua(
        &home,
        &dir,
        &["repo", "add", ws.to_str().unwrap(), "--json"],
    );
    ok(&repo_add, "repo add");
    let repo_id = json_out(&repo_add)["data"]["repo_id"]
        .as_str()
        .unwrap()
        .to_string();

    let wsdir = dir.join("xws");
    ok(
        &xqua(
            &home,
            &dir,
            &[
                "workspace",
                "init",
                wsdir.to_str().unwrap(),
                "--name",
                "esc",
            ],
        ),
        "workspace init",
    );
    write(
        &wsdir.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"esc\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n"
        ),
    );
    let sess_out = xqua(
        &home,
        &wsdir,
        &[
            "session",
            "new",
            "--workspace",
            "esc",
            "--slug",
            "esc-1",
            "--json",
        ],
    );
    ok(&sess_out, "session new");
    let sess_json = json_out(&sess_out);
    let sess_id = sess_json["data"]["id"].as_str().unwrap().to_string();
    let wt_path = PathBuf::from(sess_json["data"]["repos"][0]["worktree"].as_str().unwrap());

    let mut client = McpClient::spawn(&home, &dir, &["--cwd", wt_path.to_str().unwrap()]);
    client.initialize();

    // M1: explicit cwd outside a 1-repo session must be refused on xqua_intel.
    let intel_esc = client.call_tool(
        "xqua_intel",
        json!({
            "op": "symbols",
            "session": sess_id,
            "cwd": outside.to_str().unwrap()
        }),
    );
    assert_eq!(intel_esc["result"]["isError"], true);
    assert_eq!(
        intel_esc["result"]["structuredContent"]["error"]["code"],
        "run.cwd_outside_session"
    );

    // M1: symlink inside session pointing outside must be canonicalized and refused.
    #[cfg(unix)]
    {
        let sym = wt_path.join("escape_link");
        std::os::unix::fs::symlink(&outside, &sym).unwrap();
        let sym_esc = client.call_tool(
            "xqua_build",
            json!({
                "op": "check",
                "session": sess_id,
                "cwd": sym.to_str().unwrap()
            }),
        );
        assert_eq!(sym_esc["result"]["isError"], true);
        assert_eq!(
            sym_esc["result"]["structuredContent"]["error"]["code"],
            "run.cwd_outside_session"
        );
        std::fs::remove_file(&sym).unwrap();
    }

    // M1: fmt.rs refuses workspace_root outside active session worktree even when check=false.
    // Place a parent Cargo.toml above the worktree and remove the worktree's Cargo.toml so
    // manifest discovery climbs outside the session worktree.
    let wt_parent = wt_path.parent().expect("wt parent");
    let parent_manifest = wt_parent.join("Cargo.toml");
    write(
        &parent_manifest,
        "[workspace]\nresolver = \"2\"\nmembers = []\n",
    );
    std::fs::remove_file(wt_path.join("Cargo.toml")).unwrap();
    let fmt_esc = client.call_tool(
        "xqua_fmt",
        json!({
            "session": sess_id,
            "check": false
        }),
    );
    let _ = std::fs::remove_file(&parent_manifest);
    assert_eq!(fmt_esc["result"]["isError"], true, "fmt_esc: {fmt_esc}");
    assert_eq!(
        fmt_esc["result"]["structuredContent"]["error"]["code"],
        "fmt.workspace_outside_session"
    );

    let (code, _, _) = client.close_and_wait();
    assert_eq!(code, 0);
}

#[test]
fn test_mcp_session_lifecycle_and_fmt_check() {
    let dir = xqua_test_support::scratch("mcp-session-fmt");
    let home = fresh_home(&dir);
    let ws = make_cargo_git_repo(&dir, "repo");

    let repo_add = xqua(
        &home,
        &dir,
        &["repo", "add", ws.to_str().unwrap(), "--json"],
    );
    ok(&repo_add, "repo add");
    let repo_id = json_out(&repo_add)["data"]["repo_id"]
        .as_str()
        .unwrap()
        .to_string();

    let wsdir = dir.join("xws");
    ok(
        &xqua(
            &home,
            &dir,
            &[
                "workspace",
                "init",
                wsdir.to_str().unwrap(),
                "--name",
                "fmtws",
            ],
        ),
        "workspace init",
    );
    write(
        &wsdir.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"fmtws\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n"
        ),
    );
    let sess_out = xqua(
        &home,
        &wsdir,
        &[
            "session",
            "new",
            "--workspace",
            "fmtws",
            "--slug",
            "fmt-1",
            "--json",
        ],
    );
    ok(&sess_out, "session new");
    let sess_json = json_out(&sess_out);
    let sess_id = sess_json["data"]["id"].as_str().unwrap().to_string();
    let wt_path = PathBuf::from(sess_json["data"]["repos"][0]["worktree"].as_str().unwrap());

    let mut client = McpClient::spawn(&home, &dir, &["--cwd", wt_path.to_str().unwrap()]);
    client.initialize();

    let ls = client.call_tool("xqua_session", json!({"op": "ls"}));
    assert_eq!(ls["result"]["isError"], false);
    assert_eq!(
        ls["result"]["structuredContent"]["data"]["sessions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let st = client.call_tool("xqua_session", json!({"op": "status", "id": sess_id}));
    assert_eq!(st["result"]["isError"], false);
    assert_eq!(
        st["result"]["structuredContent"]["data"]["record"]["id"],
        sess_id
    );

    // Default xqua_fmt runs read-only check=true.
    let fmt_resp = client.call_tool("xqua_fmt", json!({"session": sess_id, "all": true}));
    let sc = &fmt_resp["result"]["structuredContent"];
    assert_eq!(sc["tool"], "xqua_fmt");
    assert_eq!(sc["detail"], "compact");
    // Either fmt passes (ok=true, check=true) or reports toolchain.component_missing on minimal toolchains;
    // in either case stdout stayed pure JSON-RPC and check defaulted to true.
    if sc["ok"] == true {
        assert_eq!(sc["data"]["check"], true);
    }

    let (code, _, _) = client.close_and_wait();
    assert_eq!(code, 0);
}

#[test]
fn test_mcp_invalid_cwd_exits_usage() {
    let dir = xqua_test_support::scratch("mcp-bad-cwd");
    let home = fresh_home(&dir);
    let missing = dir.join("does-not-exist");
    let out = xqua(&home, &dir, &["mcp", "--cwd", missing.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        out.stdout.is_empty(),
        "expected zero stdout on invalid --cwd"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("mcp.invalid_cwd"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(unix)]
#[test]
fn test_mcp_sigterm_wakes_idle_server() {
    let dir = xqua_test_support::scratch("mcp-sigterm");
    let home = fresh_home(&dir);
    let mut client = McpClient::spawn(&home, &dir, &[]);
    client.initialize();

    let pid = client.child.id().to_string();
    let status = Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("send SIGTERM");
    assert!(status.success(), "kill -TERM failed");

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let exit_status = loop {
        if let Some(st) = client.child.try_wait().expect("try_wait") {
            break st;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "xqua mcp did not wake from idle read on SIGTERM (SA_RESTART regression?)"
        );
        std::thread::sleep(Duration::from_millis(25));
    };
    assert_eq!(exit_status.code(), Some(130));
}

#[test]
fn test_mcp_paths_no_raw_stdout() {
    let crates_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mcp_crate_src = crates_root.join("xqua-mcp").join("src");
    let cli_mcp_rs = crates_root.join("xqua-cli").join("src").join("mcp.rs");
    let cli_run_rs = crates_root.join("xqua-cli").join("src").join("run.rs");

    let forbidden_macros = ["println!", "print!"];
    let forbidden_tokens = ["output::finish", "output::print_data", "Stdio::inherit"];

    let mut files = vec![cli_mcp_rs.clone()];
    let mut stack = vec![mcp_crate_src];
    while let Some(path) = stack.pop() {
        if path.is_dir() {
            for entry in std::fs::read_dir(&path).expect("read_dir").flatten() {
                stack.push(entry.path());
            }
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            files.push(path);
        }
    }

    let contains_macro = |code: &str, needle: &str| -> bool {
        let mut rest = code;
        while let Some(pos) = rest.find(needle) {
            let before = rest[..pos].chars().next_back();
            if before.is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_') {
                return true;
            }
            rest = &rest[pos + needle.len()..];
        }
        false
    };

    let mut stdout_bindings = 0usize;
    let mut offenders = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).expect("read source");
        for (idx, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for bad in forbidden_macros {
                if contains_macro(code, bad) {
                    offenders.push(format!("{}:{}: forbidden `{bad}`", file.display(), idx + 1));
                }
            }
            for bad in forbidden_tokens {
                if code.contains(bad) {
                    offenders.push(format!("{}:{}: forbidden `{bad}`", file.display(), idx + 1));
                }
            }
            if code.contains("io::stdout()") {
                stdout_bindings += 1;
                if file != &cli_mcp_rs {
                    offenders.push(format!(
                        "{}:{}: unexpected io::stdout() outside cli/src/mcp.rs",
                        file.display(),
                        idx + 1
                    ));
                }
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "stdout purity static guard failed:\n{}",
        offenders.join("\n")
    );
    assert_eq!(
        stdout_bindings, 1,
        "expected exactly one io::stdout() binding in crates/xqua-cli/src/mcp.rs"
    );

    // Verify run.rs gates Stream::Stdout to std::io::stdout() on `!json` and uses EnvelopeSink when json == true.
    let run_src = std::fs::read_to_string(&cli_run_rs).expect("read run.rs");
    assert!(
        run_src.contains("Stream::Stdout if !json") && run_src.contains("EnvelopeSink"),
        "crates/xqua-cli/src/run.rs must route Stream::Stdout to stderr/EnvelopeSink when json == true"
    );
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn test_mcp_non_json_stderr_excerpt_and_build_fix() {
    let dir = xqua_test_support::scratch("mcp-fix-and-excerpt");
    let home = fresh_home(&dir);
    let ws = make_cargo_git_repo(&dir, "repo");

    let mut client = McpClient::spawn(&home, &dir, &["--cwd", ws.to_str().unwrap()]);
    client.initialize();

    // 1. Parameter validation for lint/clippy/dry_run on non-fix ops and forbidden args on op="fix".
    for bad in [
        json!({"op": "check", "lint": true}),
        json!({"op": "check", "clippy": true}),
        json!({"op": "check", "dry_run": false}),
        json!({"op": "lint", "lint": true}),
        json!({"op": "fix", "no_run": true}),
        json!({"op": "fix", "release": true}),
        json!({"op": "fix", "extra_args": ["--lib"]}),
        json!({"op": "fix", "exclude": ["-bad"]}),
    ] {
        let resp = client.call_tool("xqua_build", bad.clone());
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected -32602 for {bad}: {resp}"
        );
    }

    // 2. xqua_build(op="fix", via="cargo") -> conformance.unsupported.
    let via_cargo = client.call_tool("xqua_build", json!({"op": "fix", "via": "cargo"}));
    assert_eq!(via_cargo["result"]["isError"], true);
    assert_eq!(
        via_cargo["result"]["structuredContent"]["error"]["code"],
        "conformance.unsupported"
    );

    // 3. Dry-run and apply on a clean fixable warning in `a/src/lib.rs`.
    let fixable_src = "pub fn alpha_value() -> i32 {\n    let unused_var = 42;\n    42\n}\n";
    write(&ws.join("a/src/lib.rs"), fixable_src);

    let dry = client.call_tool(
        "xqua_build",
        json!({"op": "fix", "packages": ["a"], "dry_run": true}),
    );
    assert_eq!(dry["result"]["isError"], false, "dry_run: {dry}");
    let dry_data = &dry["result"]["structuredContent"]["data"];
    assert_eq!(dry_data["dry_run"], true);
    assert!(dry_data["planned_fixes"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(
        dry_data["planned_files"],
        json!(["a/src/lib.rs"]),
        "dry_data: {dry_data}"
    );
    assert_eq!(
        std::fs::read_to_string(ws.join("a/src/lib.rs")).unwrap(),
        fixable_src
    );

    let applied = client.call_tool(
        "xqua_build",
        json!({"op": "fix", "packages": ["a"], "dry_run": false}),
    );
    assert_eq!(applied["result"]["isError"], false, "apply: {applied}");
    let app_data = &applied["result"]["structuredContent"]["data"];
    assert_eq!(app_data["dry_run"], false);
    assert!(app_data["fixes_applied"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(app_data["post_warnings"], 0);
    assert_eq!(app_data["post_errors"], 0);
    assert_eq!(app_data["rolled_back"], false);
    assert!(
        std::fs::read_to_string(ws.join("a/src/lib.rs"))
            .unwrap()
            .contains("_unused_var")
    );

    // 4. Rollback via MCP when a real MachineApplicable typeck fix unmasks 2 borrowck errors.
    let rollback_src = "\
pub fn alpha_value() -> i32 {
    let s1 = String::new();
    drop(s1);
    drop(s1);
    let s2 = String::new();
    drop(s2);
    drop(s2);
    42;
}
";
    write(&ws.join("a/src/lib.rs"), rollback_src);
    let rb = client.call_tool("xqua_build", json!({"op": "fix", "packages": ["a"]}));
    assert_eq!(rb["result"]["isError"], true, "rollback: {rb}");
    let rb_sc = &rb["result"]["structuredContent"];
    assert_eq!(rb_sc["ok"], false);
    assert_eq!(rb_sc["exit"], 2);
    assert_eq!(rb_sc["data"]["rolled_back"], true);
    assert_eq!(rb_sc["data"]["error_code"], "fix.rolled_back");
    assert_eq!(rb_sc["data"]["rollback_reason"], "fix_introduced_errors");
    assert_eq!(
        std::fs::read_to_string(ws.join("a/src/lib.rs")).unwrap(),
        rollback_src
    );

    // 5. Non-JSON build.rs panic failure emits non-empty stderr_excerpt without JSONL.
    write(
        &ws.join("a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n",
    );
    write(
        &ws.join("a/build.rs"),
        "fn main() { panic!(\"BOOM_BUILD_SCRIPT_PANIC\"); }\n",
    );
    write(
        &ws.join("a/src/lib.rs"),
        "pub fn alpha_value() -> i32 { 42 }\n",
    );
    let bs_fail = client.call_tool("xqua_build", json!({"op": "check", "packages": ["a"]}));
    assert_eq!(bs_fail["result"]["isError"], true, "bs_fail: {bs_fail}");
    let bs_sc = &bs_fail["result"]["structuredContent"];
    let excerpt = bs_sc["data"]["stderr_excerpt"]
        .as_str()
        .expect("non-empty stderr_excerpt on build.rs panic");
    assert!(
        excerpt.contains("BOOM_BUILD_SCRIPT_PANIC"),
        "excerpt: {excerpt}"
    );
    assert!(!excerpt.contains("$message_type"), "excerpt: {excerpt}");

    // 6. Canonical op="lint", exclude=[...], fix lint=true, and compact build artifacts.
    write(
        &ws.join("a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let _ = std::fs::remove_file(ws.join("a/build.rs"));
    write(
        &ws.join("a/src/lib.rs"),
        "pub fn alpha_value() -> bool {\n    let x = true;\n    x == true\n}\n",
    );
    write(&ws.join("b/src/lib.rs"), "pub fn broken_excluded( {}\n");

    let lint_excl = client.call_tool(
        "xqua_build",
        json!({"op": "lint", "workspace": true, "exclude": ["b"]}),
    );
    assert_eq!(
        lint_excl["result"]["isError"], false,
        "lint_excl: {lint_excl}"
    );

    let fix_lint = client.call_tool(
        "xqua_build",
        json!({
            "op": "fix",
            "lint": true,
            "workspace": true,
            "exclude": ["b"],
            "dry_run": true,
        }),
    );
    assert_eq!(fix_lint["result"]["isError"], false, "fix_lint: {fix_lint}");
    let fix_lint_data = &fix_lint["result"]["structuredContent"]["data"];
    assert_eq!(fix_lint_data["lint"], true);
    assert_eq!(fix_lint_data["clippy"], true);
    assert!(fix_lint_data["planned_fixes"].as_u64().unwrap_or(0) >= 1);

    write(
        &ws.join("a/src/main.rs"),
        "fn main() { println!(\"{}\", a::alpha_value()); }\n",
    );
    let build_art = client.call_tool(
        "xqua_build",
        json!({"op": "build", "workspace": true, "exclude": ["b"]}),
    );
    assert_eq!(
        build_art["result"]["isError"], false,
        "build_art: {build_art}"
    );
    let build_arts = build_art["result"]["structuredContent"]["data"]["artifacts"]
        .as_array()
        .expect("compact build artifacts");
    assert_eq!(build_arts.len(), 1, "build_arts: {build_arts:?}");
    assert_eq!(build_arts[0]["kind"], "bin");
    assert_eq!(build_arts[0]["name"], "a");
    assert_eq!(build_arts[0]["package"], "a");

    let (code, _, _) = client.close_and_wait();
    assert_eq!(code, 0);
}

#[test]
fn test_mcp_failure_context_and_fix_eco_forwarding() {
    let dir = xqua_test_support::scratch("mcp-failure-context");
    let home = fresh_home(&dir);
    let ws = make_cargo_git_repo(&dir, "repo");

    let mut client = McpClient::spawn(&home, &dir, &["--cwd", ws.to_str().unwrap()]);
    client.initialize();

    for bad in [
        json!({"op": "check", "failure_context": false}),
        json!({"op": "build", "context_budget_bytes": 4096}),
        json!({"op": "test", "extra_args": ["--no-failure-context"]}),
        json!({"op": "test", "extra_args": ["--context-budget-bytes", "4096"]}),
        json!({"op": "test", "extra_args": ["--context-budget-bytes=4096"]}),
    ] {
        let resp = client.call_tool("xqua_build", bad.clone());
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected -32602 for {bad}: {resp}"
        );
    }

    let not_python = client.call_tool("xqua_build", json!({"op": "fix", "eco": "python"}));
    assert_eq!(
        not_python["result"]["structuredContent"]["error"]["code"], "eco.not_workspace",
        "fix eco is forwarded: {not_python}"
    );

    write(
        &ws.join("a/src/lib.rs"),
        "pub fn alpha_value() -> i32 {\n    42\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn a_fails() {\n        assert_eq!(super::alpha_value(), 7);\n    }\n}\n",
    );
    let failed = client.call_tool(
        "xqua_build",
        json!({"op": "test", "packages": ["a"], "context_budget_bytes": 4096}),
    );
    assert_eq!(failed["result"]["isError"], true, "failed: {failed}");
    let context = &failed["result"]["structuredContent"]["data"]["failure_context"];
    assert_eq!(context["status"], "ok", "failed: {failed}");
    assert_eq!(context["budget_bytes"], 4096);
    let len = failed["result"]["structuredContent"].to_string().len();
    assert!(len <= 1_750, "{len}: {failed}");
    assert!(
        context["frames"]
            .as_array()
            .is_some_and(|frames| frames.iter().any(|f| f["file"] == "a/src/lib.rs")),
        "context: {context}"
    );

    let quiet = client.call_tool(
        "xqua_build",
        json!({"op": "test", "packages": ["a"], "failure_context": false}),
    );
    assert_eq!(quiet["result"]["isError"], true, "quiet: {quiet}");
    assert!(
        quiet["result"]["structuredContent"]["data"]
            .get("failure_context")
            .is_none(),
        "quiet: {quiet}"
    );

    let (code, _, _) = client.close_and_wait();
    assert_eq!(code, 0);
}

#[test]
fn test_mcp_workspace_tasks_and_secret_redaction() {
    let dir = xqua_test_support::scratch("mcp-workspace-tasks");
    let home = fresh_home(&dir);
    let ws = dir.join("ws");
    let outside = dir.join("outside");
    std::fs::create_dir_all(&outside).unwrap();

    let secret = "mcp_secret_value_xyzzy_999";
    write(
        &ws.join("xqua.toml"),
        r#"[workspace]
schema = 1
name = "mcp-tasks"
members = []

[[tasks]]
name = "noisy_ok"
argv = ["sh", "-c", "printf '{not-rpc-task-line\nNOISY_TASK_STDOUT\n%s\n' \"$1\"", "--", "{{msg}}"]
cache = false

[[tasks.params]]
name = "msg"
type = "string"
default = "hello"

[[tasks]]
name = "secret_fail"
secrets = ["MCP_API_TOKEN"]
argv = ["sh", "-c", "printf 'STDERR_SECRET=%s\n' \"$MCP_API_TOKEN\" >&2; exit 6"]
"#,
    );

    let repo = make_cargo_git_repo(&dir, "repo");
    let repo_add = xqua(
        &home,
        &dir,
        &["repo", "add", repo.to_str().unwrap(), "--json"],
    );
    ok(&repo_add, "repo add");
    let repo_id = json_out(&repo_add)["data"]["repo_id"]
        .as_str()
        .unwrap()
        .to_string();
    let wsdir = dir.join("sess_ws");
    ok(
        &xqua(
            &home,
            &dir,
            &[
                "workspace",
                "init",
                wsdir.to_str().unwrap(),
                "--name",
                "sess-ws",
            ],
        ),
        "workspace init",
    );
    write(
        &wsdir.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"sess-ws\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [[tasks]]\nname = \"ping\"\nargv = [\"true\"]\n"
        ),
    );
    let sess_out = xqua(
        &home,
        &wsdir,
        &[
            "session",
            "new",
            "--workspace",
            "sess-ws",
            "--slug",
            "t1",
            "--json",
        ],
    );
    ok(&sess_out, "session new");
    let sess_id = json_out(&sess_out)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let mut client = McpClient::spawn_env(
        &home,
        &ws,
        &["--cwd", ws.to_str().unwrap()],
        &[("MCP_API_TOKEN", secret)],
    );
    client.initialize();

    // 1. xqua_discover for xqua_workspace task_ls and task_run.
    for op in ["task_ls", "task_run"] {
        let disc = client.call_tool("xqua_discover", json!({"tool": "xqua_workspace", "op": op}));
        assert_eq!(disc["result"]["isError"], false, "discover {op}: {disc}");
        assert_eq!(
            disc["result"]["structuredContent"]["data"]["operation"]["op"],
            op
        );
    }

    // 2. Op prop guards (-32602).
    for bad in [
        json!({"op": "ls", "task": "x"}),
        json!({"op": "status", "params": {"a": "b"}}),
        json!({"op": "doctor", "jobs": 2}),
        json!({"op": "task_ls", "task": "x"}),
        json!({"op": "task_ls", "dry_run": true}),
        json!({"op": "task_run"}),
        json!({"op": "task_run", "task": ""}),
        json!({"op": "task_run", "task": "noisy_ok", "params": {"bad": null}}),
        json!({"op": "task_run", "task": "noisy_ok", "jobs": 0}),
    ] {
        let resp = client.call_tool("xqua_workspace", bad.clone());
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected -32602 for {bad}: {resp}"
        );
    }

    // 3. task_ls via MCP.
    let ls = client.call_tool("xqua_workspace", json!({"op": "task_ls"}));
    assert_eq!(ls["result"]["isError"], false, "task_ls: {ls}");
    let tasks = ls["result"]["structuredContent"]["data"]["tasks"]
        .as_array()
        .unwrap();
    assert_eq!(tasks.len(), 2);

    // 4. resolve_call_cwd session containment on task_ls/task_run.
    let escape = client.call_tool(
        "xqua_workspace",
        json!({"op": "task_ls", "session": sess_id, "cwd": outside.to_str().unwrap()}),
    );
    assert_eq!(escape["result"]["isError"], true);
    assert_eq!(
        escape["result"]["structuredContent"]["error"]["code"],
        "run.cwd_outside_session"
    );

    // 5. task_run with noisy stdout stays pure JSON-RPC on stdout.
    let ok_run = client.call_tool(
        "xqua_workspace",
        json!({"op": "task_run", "task": "noisy_ok", "params": {"msg": "param-ok"}}),
    );
    assert_eq!(ok_run["result"]["isError"], false, "task_run: {ok_run}");
    assert_eq!(ok_run["result"]["structuredContent"]["data"]["exit"], 0);

    // 6. task_run on secret failure redacts secret from stderr_excerpt and waves excerpt.
    let fail_run = client.call_tool(
        "xqua_workspace",
        json!({"op": "task_run", "task": "secret_fail"}),
    );
    assert_eq!(
        fail_run["result"]["isError"], true,
        "secret_fail: {fail_run}"
    );
    let sc = &fail_run["result"]["structuredContent"];
    assert_eq!(sc["exit"], 6);
    assert_eq!(sc["data"]["stderr_excerpt"], "STDERR_SECRET=[REDACTED]\n");
    let full_json = serde_json::to_string(&fail_run).unwrap();
    assert!(!full_json.contains(secret), "secret leaked in MCP response");

    let (code, _, stderr) = client.close_and_wait();
    assert_eq!(code, 0);
    assert!(
        stderr.contains("NOISY_TASK_STDOUT"),
        "expected noisy task stdout routed to stderr: {stderr}"
    );
    assert!(
        !stderr.contains(secret),
        "secret leaked to MCP server stderr: {stderr}"
    );
}

/// The output of a native task is not mixed into the answers of the server.
#[test]
fn test_mcp_task_run_native_keeps_stdout_clean() {
    let dir = xqua_test_support::scratch("mcp-native");
    let home = fresh_home(&dir);
    let ws = dir.join("ws");
    let sim = ["xqua", "sim", "--seeds", "1", "--ticks", "2", "--json"];
    write(
        &ws.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"w\"\nmembers = []\n{}",
            common::task("t", &sim, "")
        ),
    );
    let mut client = McpClient::spawn(&home, &ws, &["--cwd", ws.to_str().unwrap()]);
    client.initialize();
    let ran = client.call_tool("xqua_workspace", json!({"op": "task_run", "task": "t"}));
    assert_eq!(ran["result"]["isError"], false, "{ran}");
    let task = &ran["result"]["structuredContent"]["data"]["waves"][0]["tasks"][0];
    assert_eq!(task["mode"], "native", "{ran}");
    let (code, _, stderr) = client.close_and_wait();
    assert_eq!(code, 0);
    assert!(
        stderr.contains("root_seed_hex"),
        "the output goes to stderr: {stderr}"
    );
}

/// `XQUA_GATE_COMMAND` in the server's environment: a stored result is ignored,
/// and is not mistaken for a run in progress that has to be waited out.
#[cfg(unix)]
#[test]
fn test_mcp_task_run_for_a_gate_executes_once() {
    let dir = xqua_test_support::scratch("mcp-task-gate");
    let home = fresh_home(&dir);
    let ws = dir.join("ws");
    let runs = dir.join("runs");
    write(
        &ws.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"w\"\nmembers = []\n\n\
             [[tasks]]\nname = \"t\"\nargv = [\"sh\", \"-c\", \"echo x >> {}\"]\n\
             sandbox = \"off\"\nread_patch = \"off\"\ncache = true\n",
            runs.display()
        ),
    );
    common::allow(&home, &ws, "sandbox_off = [\"t\"]");
    let count = || std::fs::read_to_string(&runs).unwrap().lines().count();
    for _ in 0..2 {
        ok(&xqua(&home, &ws, &["task", "run", "t"]), "task run");
        assert_eq!(count(), 1, "the second run replays");
    }

    let mut client = McpClient::spawn_env(
        &home,
        &ws,
        &["--cwd", ws.to_str().unwrap()],
        &[("XQUA_GATE_COMMAND", "1")],
    );
    client.initialize();
    // End a server that never answers, so that the test fails instead of hanging.
    let pid = client.child.id().to_string();
    let (answered, wait) = std::sync::mpsc::channel::<()>();
    let watchdog = std::thread::spawn(move || {
        if wait.recv_timeout(Duration::from_secs(60)).is_err() {
            let _ = Command::new("kill").args(["-9", &pid]).status();
        }
    });
    let resp = client.call_tool("xqua_workspace", json!({ "op": "task_run", "task": "t" }));
    answered.send(()).unwrap();
    watchdog.join().unwrap();
    assert_ne!(resp["result"]["isError"], true, "{resp}");
    assert_eq!(count(), 2, "the stored result does not count: {resp}");
    client.close_and_wait();
}

#[test]
fn test_mcp_gate_signed_approval_and_sign_key_guard() {
    let dir = xqua_test_support::scratch("mcp-gate-signing");
    let home = fresh_home(&dir);
    let repo = make_cargo_git_repo(&dir, "repo");

    let key = json_out(&xqua(&home, &dir, &["key", "keygen", "--json"]));
    let key_id = key["data"]["id"].as_str().unwrap().to_string();
    let key_pub = key["data"]["public"].as_str().unwrap().to_string();

    let repo_add = xqua(
        &home,
        &dir,
        &["repo", "add", repo.to_str().unwrap(), "--json"],
    );
    ok(&repo_add, "repo add");
    let repo_id = json_out(&repo_add)["data"]["repo_id"]
        .as_str()
        .unwrap()
        .to_string();

    let ws_dir = dir.join("ws");
    ok(
        &xqua(
            &home,
            &dir,
            &[
                "workspace",
                "init",
                ws_dir.to_str().unwrap(),
                "--name",
                "mcp-sign",
            ],
        ),
        "workspace init",
    );
    write(
        &ws_dir.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"mcp-sign\"\n\
             members = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [sessions]\nlanding = \"gated\"\n\n\
             [gates]\nrequired = [\"check\"]\n\
             [[gates.checks]]\nname = \"check\"\nargv = [\"true\"]\n\n\
             [gates.signing]\nrequired = true\n\
             [[gates.signing.trusted_keys]]\nid = \"{key_id}\"\npublic = \"{key_pub}\"\nlabel = \"mcp\"\n"
        ),
    );

    let work = json_out(&xqua(
        &home,
        &ws_dir,
        &[
            "session",
            "new",
            "--workspace",
            "mcp-sign",
            "--slug",
            "s1",
            "--json",
        ],
    ));
    let work_id = work["data"]["id"].as_str().unwrap().to_string();
    let work_wt = PathBuf::from(work["data"]["repos"][0]["worktree"].as_str().unwrap());
    ok(
        &xqua(&home, &work_wt, &["session", "open", &work_id, "--json"]),
        "session open",
    );
    write(&work_wt.join("README.md"), "signed\n");
    commit_all(&work_wt, "signed edit");
    let head = {
        let out = Command::new("git")
            .current_dir(&work_wt)
            .args(["rev-parse", "HEAD"])
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let rev = json_out(&xqua(
        &home,
        &ws_dir,
        &[
            "session",
            "new",
            "--kind",
            "review",
            "--workspace",
            "mcp-sign",
            "--slug",
            "r1",
            "--base",
            &format!("commit:{head}"),
            "--json",
        ],
    ));
    let rev_id = rev["data"]["id"].as_str().unwrap().to_string();

    let mut client = McpClient::spawn(&home, &ws_dir, &["--cwd", ws_dir.to_str().unwrap()]);
    client.initialize();

    // tools/list stays <= 8192 bytes across exact 7 tools and exposes sign_key on xqua_gate.
    let listed = client.request("tools/list", None);
    let tools_json = serde_json::to_string(&listed["result"]).unwrap();
    assert!(tools_json.len() <= 8_192);
    assert_eq!(listed["result"]["tools"].as_array().unwrap().len(), 7);
    let gate_tool = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "xqua_gate")
        .unwrap();
    assert!(gate_tool["inputSchema"]["properties"]["sign_key"].is_object());

    let gate_run = client.call_tool(
        "xqua_gate",
        json!({"op": "run", "session": work_id, "gate": "check"}),
    );
    assert_eq!(gate_run["result"]["isError"], false, "gate_run: {gate_run}");

    let ev_ls = client.call_tool(
        "xqua_gate",
        json!({"op": "evidence_ls", "session": work_id, "kind": "gate"}),
    );
    let gate_id = ev_ls["result"]["structuredContent"]["data"]["records"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // sign_key is rejected with -32602 on non-approve xqua_gate ops.
    for bad_op in [
        json!({"op": "run", "session": work_id, "gate": "check", "sign_key": key_id}),
        json!({"op": "evidence_ls", "sign_key": key_id}),
        json!({"op": "evidence_show", "evidence_id": gate_id, "sign_key": key_id}),
        json!({"op": "evidence_verify", "sign_key": key_id}),
    ] {
        let resp = client.call_tool("xqua_gate", bad_op.clone());
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected -32602 for {bad_op}: {resp}"
        );
    }

    // xqua_gate(op="evidence_approve", sign_key=...) succeeds and unlocks session gate.
    let app = client.call_tool(
        "xqua_gate",
        json!({
            "op": "evidence_approve",
            "evidence_id": gate_id,
            "reviewer_session": rev_id,
            "sign_key": key_id,
        }),
    );
    assert_eq!(app["result"]["isError"], false, "approve: {app}");
    assert_eq!(app["result"]["structuredContent"]["data"]["key_id"], key_id);

    let ver = client.call_tool("xqua_gate", json!({"op": "evidence_verify"}));
    assert_eq!(ver["result"]["isError"], false);
    assert_eq!(
        ver["result"]["structuredContent"]["data"]["signatures_verified"],
        1
    );

    let gated = client.call_tool("xqua_session", json!({"op": "gate", "id": work_id}));
    assert_eq!(gated["result"]["isError"], false, "gate: {gated}");
    assert_eq!(
        gated["result"]["structuredContent"]["data"]["state"],
        "gated"
    );

    let (code, _, _) = client.close_and_wait();
    assert_eq!(code, 0);
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn test_mcp_manifest_path_containment_and_via_cargo() {
    let dir = xqua_test_support::scratch("mcp-manifest-path");
    let home = fresh_home(&dir);
    let outside = dir.join("outside_pkg");
    write(
        &outside.join("Cargo.toml"),
        "[package]\nname = \"outside_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(&outside.join("src/lib.rs"), "pub fn out_v() -> i32 { 9 }\n");
    write(
        &outside.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"outside_pkg\"\nversion = \"0.1.0\"\n",
    );

    let repo = dir.join("flow");
    write(
        &repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/ext_lib\"]\nexclude = [\"crates/gpui\"]\n\
         [workspace.package]\nversion = \"0.2.0\"\nedition = \"2021\"\n",
    );
    write(&repo.join(".gitignore"), "/target\n/crates/gpui/target\n");
    write(
        &repo.join("crates/ext_lib/Cargo.toml"),
        "[package]\nname = \"ext_lib\"\nversion.workspace = true\nedition.workspace = true\n",
    );
    write(
        &repo.join("crates/ext_lib/src/lib.rs"),
        "pub fn val() -> i32 { 41 }\n",
    );
    write(
        &repo.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"ext_lib\"\nversion = \"0.2.0\"\n",
    );
    write(
        &repo.join("crates/gpui/Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n",
    );
    write(
        &repo.join("crates/gpui/app/Cargo.toml"),
        "[package]\nname = \"gpui_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         [dependencies]\next_lib = { path = \"../../ext_lib\" }\n",
    );
    write(
        &repo.join("crates/gpui/app/src/lib.rs"),
        "mod prot;\npub fn run_app() -> i32 { let unused_m = 1; ext_lib::val() + prot::p() }\n",
    );
    write(
        &repo.join("crates/gpui/app/src/prot.rs"),
        "pub fn p() -> i32 { let unused_prot = 2; 1 }\n",
    );
    write(
        &repo.join("crates/gpui/Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"ext_lib\"\nversion = \"0.2.0\"\n\n\
         [[package]]\nname = \"gpui_app\"\nversion = \"0.1.0\"\ndependencies = [\n \"ext_lib\",\n]\n",
    );

    let toolchain_toml = if let Ok(out) =
        Command::new("rustc").args(["--print", "sysroot"]).output()
        && out.status.success()
    {
        let sysroot = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let escaped = serde_json::to_string(&sysroot).unwrap();
        format!("[toolchain]\npath = {escaped}\n")
    } else {
        "[toolchain]\nchannel = \"1.97.1-x86_64-unknown-linux-gnu\"\n".to_string()
    };
    write(&repo.join("rust-toolchain.toml"), &toolchain_toml);
    ok(
        &xqua(&home, &repo, &["toolchain", "resolve", "--json"]),
        "toolchain resolve",
    );
    git(&repo, &["init", "-q", "-b", "main"]);
    commit_all(&repo, "init");

    // Register repo and create an active work session with protected_globs.
    let added = json_out(&xqua(
        &home,
        &dir,
        &["repo", "add", repo.to_str().unwrap(), "--json"],
    ));
    let repo_id = added["data"]["repo_id"].as_str().unwrap().to_string();
    let xws = dir.join("xws");
    ok(
        &xqua(
            &home,
            &dir,
            &[
                "workspace",
                "init",
                xws.to_str().unwrap(),
                "--name",
                "mcp-mp",
            ],
        ),
        "workspace init",
    );
    write(
        &xws.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"mcp-mp\"\n\
             members = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [sessions]\nlanding = \"gated\"\n\n\
             [scope]\nprotected = [\"crates/gpui/app/src/prot.rs\"]\n\n\
             [gates]\nrequired = []\n"
        ),
    );
    let sess_out = json_out(&xqua(
        &home,
        &xws,
        &[
            "session",
            "new",
            "--workspace",
            "mcp-mp",
            "--slug",
            "s1",
            "--json",
        ],
    ));
    let sess_id = sess_out["data"]["id"].as_str().unwrap().to_string();
    let wt = PathBuf::from(sess_out["data"]["repos"][0]["worktree"].as_str().unwrap());
    ok(&xqua(&home, &wt, &["session", "open", &sess_id]), "open");

    // Standalone workspace depending on truly outside crate for compact `external_path_deps`.
    let standalone = dir.join("standalone");
    write(
        &standalone.join("Cargo.toml"),
        &format!(
            "[package]\nname = \"st_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\noutside_pkg = {{ path = \"{}\" }}\n",
            outside.display()
        ),
    );
    write(
        &standalone.join("src/lib.rs"),
        "pub fn s() -> i32 { outside_pkg::out_v() }\n",
    );
    write(
        &standalone.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"outside_pkg\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"st_app\"\nversion = \"0.1.0\"\ndependencies = [\n \"outside_pkg\",\n]\n",
    );
    write(&standalone.join("rust-toolchain.toml"), &toolchain_toml);
    ok(
        &xqua(&home, &standalone, &["toolchain", "resolve", "--json"]),
        "standalone toolchain resolve",
    );
    std::thread::sleep(Duration::from_millis(1200));

    let neutral_cwd = dir.join("neutral");
    std::fs::create_dir_all(&neutral_cwd).unwrap();
    let mut client = McpClient::spawn(&home, &dir, &["--cwd", neutral_cwd.to_str().unwrap()]);
    client.initialize();

    // 1. tools/list has typed string `manifest_path` on `xqua_build` and stays <= 8,192 bytes.
    let listed = client.request("tools/list", None);
    let tools_json = serde_json::to_string(&listed["result"]).unwrap();
    assert!(tools_json.len() <= 8_192);
    let build_tool = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "xqua_build")
        .unwrap();
    assert_eq!(
        build_tool["inputSchema"]["properties"]["manifest_path"]["type"],
        "string"
    );

    // 2. `--manifest-path` in `extra_args` fails `-32602`.
    for tok in ["--manifest-path", "--manifest-path=foo/Cargo.toml"] {
        let resp = client.call_tool("xqua_build", json!({"op": "check", "extra_args": [tok]}));
        assert_eq!(resp["error"]["code"], -32602);
    }

    // 3. `via: "cargo"` with `manifest_path` checked BEFORE `resolve_manifest_path` -> `conformance.argv_refused`.
    let via_cargo = client.call_tool(
        "xqua_build",
        json!({
            "op": "check",
            "via": "cargo",
            "manifest_path": "does_not_exist/Cargo.toml",
            "cwd": repo.to_str().unwrap(),
        }),
    );
    assert_eq!(via_cargo["result"]["isError"], true);
    assert_eq!(
        via_cargo["result"]["structuredContent"]["error"]["code"],
        "conformance.argv_refused"
    );

    // 4. Standalone dev typed `manifest_path` succeeds + compact `external_path_deps` surface.
    let dev_check = client.call_tool(
        "xqua_build",
        json!({
            "op": "check",
            "manifest_path": repo.join("crates/gpui/Cargo.toml").to_str().unwrap(),
        }),
    );
    assert_eq!(
        dev_check["result"]["isError"], false,
        "dev_check: {dev_check}"
    );

    let ext_check = client.call_tool(
        "xqua_build",
        json!({
            "op": "check",
            "manifest_path": standalone.join("Cargo.toml").to_str().unwrap(),
        }),
    );
    assert_eq!(
        ext_check["result"]["isError"], false,
        "ext_check: {ext_check}"
    );
    assert_eq!(
        ext_check["result"]["structuredContent"]["data"]["external_path_deps"],
        1
    );

    // 5. Session containment: escaping manifest_path fails conformance.external_path_dependency.
    let esc_sess = client.call_tool(
        "xqua_build",
        json!({
            "op": "check",
            "session": sess_id,
            "manifest_path": outside.join("Cargo.toml").to_str().unwrap(),
        }),
    );
    assert_eq!(esc_sess["result"]["isError"], true);
    assert_eq!(
        esc_sess["result"]["structuredContent"]["error"]["code"],
        "conformance.external_path_dependency"
    );

    // 6. Session binding from neutral cwd (session omitted) + fix protected_globs enforcement.
    let fix_sess = client.call_tool(
        "xqua_build",
        json!({
            "op": "fix",
            "manifest_path": wt.join("crates/gpui/Cargo.toml").to_str().unwrap(),
            "dry_run": true,
        }),
    );
    assert_eq!(fix_sess["result"]["isError"], false, "fix_sess: {fix_sess}");
    let fix_data = &fix_sess["result"]["structuredContent"]["data"];
    assert_eq!(fix_data["planned_files"], json!(["app/src/lib.rs"]));
    assert!(fix_data["skipped_protected"].as_u64().unwrap_or(0) >= 1);

    let (code, _, _) = client.close_and_wait();
    assert_eq!(code, 0);
}

#[test]
fn test_mcp_session_snapshots_fork_stats_and_validation() {
    let dir = xqua_test_support::scratch("mcp-session-snap");
    let home = fresh_home(&dir);
    let ws = make_cargo_git_repo(&dir, "repo");

    let repo_add = xqua(
        &home,
        &dir,
        &["repo", "add", ws.to_str().unwrap(), "--json"],
    );
    ok(&repo_add, "repo add");
    let repo_id = json_out(&repo_add)["data"]["repo_id"]
        .as_str()
        .unwrap()
        .to_string();

    let wsdir = dir.join("xws");
    ok(
        &xqua(
            &home,
            &dir,
            &[
                "workspace",
                "init",
                wsdir.to_str().unwrap(),
                "--name",
                "snapws",
            ],
        ),
        "workspace init",
    );
    write(
        &wsdir.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"snapws\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n"
        ),
    );
    let sess_out = xqua(
        &home,
        &wsdir,
        &[
            "session",
            "new",
            "--workspace",
            "snapws",
            "--slug",
            "parent-1",
            "--json",
        ],
    );
    ok(&sess_out, "session new");
    let sess_json = json_out(&sess_out);
    let sess_id = sess_json["data"]["id"].as_str().unwrap().to_string();
    assert!(
        sess_json["data"].get("forked_from").is_none(),
        "non-forked session must omit forked_from"
    );
    let wt_path = xqua_os::simplify_windows_verbatim(PathBuf::from(
        sess_json["data"]["repos"][0]["worktree"].as_str().unwrap(),
    ));
    ok(
        &xqua(&home, &wt_path, &["session", "open", &sess_id]),
        "session open",
    );

    let mut client = McpClient::spawn(&home, &dir, &["--cwd", wt_path.to_str().unwrap()]);
    client.initialize();

    // tools/list <= 8192 across exact 7 tools and exposes new props/ops.
    let listed = client.request("tools/list", None);
    let tools_json = serde_json::to_string(&listed["result"]).unwrap();
    assert!(tools_json.len() <= 8_192);
    let tools = listed["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 7);
    let sess_tool = tools.iter().find(|t| t["name"] == "xqua_session").unwrap();
    for prop in ["snapshot_id", "label", "open"] {
        assert!(
            sess_tool["inputSchema"]["properties"][prop].is_object(),
            "missing xqua_session prop {prop}"
        );
    }
    let build_tool = tools.iter().find(|t| t["name"] == "xqua_build").unwrap();
    assert_eq!(
        build_tool["inputSchema"]["properties"]["why_rerun"]["type"],
        "boolean"
    );

    // Misplaced/missing params on xqua_session ops return -32602.
    for bad in [
        json!({"op": "snapshot"}),
        json!({"op": "snapshot", "id": sess_id, "open": true}),
        json!({"op": "snapshots", "id": sess_id, "label": "nope"}),
        json!({"op": "restore", "id": sess_id}),
        json!({"op": "fork", "id": sess_id}),
        json!({"op": "fork", "id": sess_id, "slug": "x", "label": "nope"}),
        json!({"op": "stats", "id": sess_id, "fetch": true}),
    ] {
        let resp = client.call_tool("xqua_session", bad.clone());
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected -32602 for {bad}: {resp}"
        );
    }

    // Dirty edit -> snapshot -> edit -> restore -> verify restored.
    write(
        &wt_path.join("a/src/lib.rs"),
        "pub fn alpha_value() -> i32 {\n    111\n}\n",
    );
    let snap = client.call_tool(
        "xqua_session",
        json!({
            "op": "snapshot",
            "id": sess_id,
            "snapshot_id": "mcp-cp-1",
            "label": "first-cp",
        }),
    );
    assert_eq!(snap["result"]["isError"], false, "snapshot: {snap}");
    assert_eq!(
        snap["result"]["structuredContent"]["data"]["id"],
        "mcp-cp-1"
    );
    assert_eq!(
        snap["result"]["structuredContent"]["data"]["label"],
        "first-cp"
    );

    let snaps = client.call_tool("xqua_session", json!({"op": "snapshots", "id": sess_id}));
    assert_eq!(snaps["result"]["isError"], false, "snapshots: {snaps}");
    assert_eq!(
        snaps["result"]["structuredContent"]["data"]["snapshots"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    write(
        &wt_path.join("a/src/lib.rs"),
        "pub fn alpha_value() -> i32 {\n    222\n}\n",
    );
    let restored = client.call_tool(
        "xqua_session",
        json!({
            "op": "restore",
            "id": sess_id,
            "snapshot_id": "mcp-cp-1",
        }),
    );
    assert_eq!(restored["result"]["isError"], false, "restore: {restored}");
    assert!(
        std::fs::read_to_string(wt_path.join("a/src/lib.rs"))
            .unwrap()
            .contains("111")
    );

    // Fork from snapshot with open=true.
    let forked = client.call_tool(
        "xqua_session",
        json!({
            "op": "fork",
            "id": sess_id,
            "slug": "cand-mcp",
            "snapshot_id": "mcp-cp-1",
            "open": true,
        }),
    );
    assert_eq!(forked["result"]["isError"], false, "fork: {forked}");
    let fork_data = &forked["result"]["structuredContent"]["data"];
    assert_eq!(fork_data["state"], "active");
    assert_eq!(fork_data["forked_from"]["session_id"], sess_id);
    assert_eq!(fork_data["forked_from"]["snapshot_id"], "mcp-cp-1");
    let fork_wt = xqua_os::simplify_windows_verbatim(PathBuf::from(
        fork_data["repos"][0]["worktree"].as_str().unwrap(),
    ));
    assert!(
        std::fs::read_to_string(fork_wt.join("a/src/lib.rs"))
            .unwrap()
            .contains("111")
    );

    // Read-only stats via MCP.
    let st = client.call_tool("xqua_session", json!({"op": "stats", "id": sess_id}));
    assert_eq!(st["result"]["isError"], false, "stats: {st}");
    let st_data = &st["result"]["structuredContent"]["data"];
    assert_eq!(st_data["session"]["id"], sess_id);
    assert_eq!(st_data["snapshots"]["count"], 1);
    assert!(st_data["events"]["total"].as_u64().unwrap_or(0) >= 2);

    let (code, _, _) = client.close_and_wait();
    assert_eq!(code, 0);
}

#[test]
fn test_mcp_build_why_rerun_and_refusals() {
    let dir = xqua_test_support::scratch("mcp-why-rerun");
    let home = fresh_home(&dir);
    let ws = dir.join("repo");
    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"a\"]\n",
    );
    write(&ws.join(".gitignore"), "/target\n");
    write(
        &ws.join("a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(&ws.join("a/src/lib.rs"), "pub fn v() -> i32 { 7 }\n");
    write(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n",
    );
    let toolchain_toml = if let Ok(out) =
        Command::new("rustc").args(["--print", "sysroot"]).output()
        && out.status.success()
    {
        let sysroot = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let escaped = serde_json::to_string(&sysroot).unwrap();
        format!("[toolchain]\npath = {escaped}\n")
    } else {
        "[toolchain]\nchannel = \"1.97.1-x86_64-unknown-linux-gnu\"\n".to_string()
    };
    write(&ws.join("rust-toolchain.toml"), &toolchain_toml);
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");

    let mut client = McpClient::spawn(&home, &dir, &["--cwd", ws.to_str().unwrap()]);
    client.initialize();

    // 1. why_rerun rejected with -32602 on op="fix" and in extra_args.
    for bad in [
        json!({"op": "fix", "why_rerun": true}),
        json!({"op": "fix", "why_rerun": false}),
        json!({"op": "check", "extra_args": ["--why-rerun"]}),
        json!({"op": "check", "extra_args": ["--why-rerun=1"]}),
    ] {
        let resp = client.call_tool("xqua_build", bad.clone());
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected -32602 for {bad}: {resp}"
        );
    }

    // 2. via="cargo" + why_rerun=true -> conformance.argv_refused (exit 2).
    let via_cargo = client.call_tool(
        "xqua_build",
        json!({"op": "check", "via": "cargo", "why_rerun": true}),
    );
    assert_eq!(via_cargo["result"]["isError"], true);
    assert_eq!(
        via_cargo["result"]["structuredContent"]["error"]["code"],
        "conformance.argv_refused"
    );
    assert_eq!(via_cargo["result"]["structuredContent"]["error"]["exit"], 2);

    // 3. Cold native check with why_rerun=true reports cold_slot in compact data.
    std::thread::sleep(Duration::from_millis(1100));
    let cold = client.call_tool("xqua_build", json!({"op": "check", "why_rerun": true}));
    assert_eq!(cold["result"]["isError"], false, "cold: {cold}");
    let cold_why = cold["result"]["structuredContent"]["data"]["why_rerun"]
        .as_array()
        .expect("why_rerun array in compact data");
    assert!(!cold_why.is_empty());
    assert!(cold_why.iter().any(|e| e["reason"] == "cold_slot"));

    // 4. Warm check with why_rerun=true reports empty array.
    std::thread::sleep(Duration::from_millis(1100));
    let warm = client.call_tool("xqua_build", json!({"op": "check", "why_rerun": true}));
    assert_eq!(warm["result"]["isError"], false, "warm: {warm}");
    assert_eq!(
        warm["result"]["structuredContent"]["data"]["why_rerun"],
        json!([])
    );

    // 5. Without why_rerun, field is omitted.
    let no_why = client.call_tool("xqua_build", json!({"op": "check"}));
    assert_eq!(no_why["result"]["isError"], false);
    assert!(
        no_why["result"]["structuredContent"]["data"]
            .get("why_rerun")
            .is_none()
    );

    let (code, _, _) = client.close_and_wait();
    assert_eq!(code, 0);
}

#[test]
fn test_mcp_build_prove_and_prove_promote_compact_budget() {
    let dir = xqua_test_support::scratch("mcp-prove");
    let home = fresh_home(&dir);
    let ws = dir.join("repo");
    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n",
    );
    write(&ws.join(".gitignore"), "/target\n/xqua.lock\n");
    write(
        &ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(&ws.join("app/src/lib.rs"), "pub fn ok() -> u8 { 1 }\n");
    write(
        &ws.join("app/src/main.rs"),
        r#"fn main() {
    if std::env::var("XQUA_PROVE_BATCH").ok().as_deref() == Some("1") {
        let in_path = std::env::var("XQUA_PROVE_BATCH_IN").unwrap();
        let out_path = std::env::var("XQUA_PROVE_BATCH_OUT").unwrap();
        let bytes = std::fs::read(&in_path).unwrap();
        assert!(bytes.len() >= 12 && &bytes[0..4] == b"XQB1");
        let count = u64::from_le_bytes(bytes[4..12].try_into().unwrap());
        if count > 1 {
            let crash_hex = "425547216578747261";
            let lines = format!(
                "{{\"iter\":0,\"status\":\"ok\",\"cov_digest\":\"1111111111111111\"}}\n\
                 {{\"iter\":1,\"status\":\"crash\",\"cov_digest\":\"2222222222222222\",\"input_hex\":\"{crash_hex}\",\"panic_msg\":\"BUG prefix\",\"panic_loc\":\"app/src/main.rs:9\"}}\n"
            );
            std::fs::write(&out_path, lines).unwrap();
            return;
        }
        let len = u32::from_le_bytes(bytes[20..24].try_into().unwrap()) as usize;
        let payload = &bytes[24..24 + len];
        if payload.starts_with(b"BUG!") {
            std::fs::write(
                &out_path,
                "{\"iter\":0,\"status\":\"crash\",\"panic_msg\":\"BUG prefix\",\"panic_loc\":\"app/src/main.rs:9\"}\n",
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
    write(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
    );
    let toolchain_toml = if let Ok(out) =
        Command::new("rustc").args(["--print", "sysroot"]).output()
        && out.status.success()
    {
        let sysroot = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let escaped = serde_json::to_string(&sysroot).unwrap();
        format!("[toolchain]\npath = {escaped}\n")
    } else {
        "[toolchain]\nchannel = \"1.97.1-x86_64-unknown-linux-gnu\"\n".to_string()
    };
    write(&ws.join("rust-toolchain.toml"), &toolchain_toml);
    write(
        &ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"mcp-prove\"\nmembers = []\n\n\
         [[prove.fuzz]]\nname = \"fuzz_boom\"\npackage = \"app\"\ntarget_kind = \"bin\"\ntarget = \"app\"\nengine = \"native\"\nmax_runs = 4\npromote_dir = \"app/tests\"\n\n\
         [[prove.sim]]\nname = \"builtin_qa\"\nkind = \"builtin\"\nsuite = \"qa\"\nseeds = 1\nticks = 4\nnodes = 2\n",
    );
    ok(
        &xqua(&home, &ws, &["toolchain", "resolve", "--json"]),
        "toolchain resolve",
    );
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    std::thread::sleep(Duration::from_millis(1100));

    let mut client = McpClient::spawn(&home, &dir, &["--cwd", ws.to_str().unwrap()]);
    client.initialize();

    // tools/list stays <= 8,192 bytes across exact 7 tools and exposes prove/prove_promote.
    let listed = client.request("tools/list", None);
    let tools_json = serde_json::to_vec(&listed["result"]).unwrap();
    assert!(
        tools_json.len() <= 8_192,
        "tools/list exceeded 8192 bytes: {}",
        tools_json.len()
    );
    let tools = listed["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 7);
    let build_tool = tools.iter().find(|t| t["name"] == "xqua_build").unwrap();
    let ops = build_tool["inputSchema"]["properties"]["op"]["enum"]
        .as_array()
        .unwrap();
    assert!(ops.contains(&json!("prove")));
    assert!(ops.contains(&json!("prove_promote")));
    for prop in ["prove_lane", "target", "seed", "require", "crash_id"] {
        assert!(
            build_tool["inputSchema"]["properties"][prop].is_object(),
            "missing xqua_build prop {prop}"
        );
    }

    // Argument validation rejections (-32602).
    for bad in [
        json!({"op": "prove", "prove_lane": "bogus"}),
        json!({"op": "prove", "crash_id": "abc"}),
        json!({"op": "prove_promote"}),
        json!({"op": "prove_promote", "crash_id": "abc", "prove_lane": "fuzz"}),
        json!({"op": "check", "prove_lane": "fuzz"}),
    ] {
        let resp = client.call_tool("xqua_build", bad.clone());
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected -32602 for {bad}: {resp}"
        );
    }

    // `op = "prove"` sim lane passes within 32 KiB compact budget.
    let sim_resp = client.call_tool(
        "xqua_build",
        json!({"op": "prove", "prove_lane": "sim", "detail": "compact"}),
    );
    assert_eq!(sim_resp["result"]["isError"], false, "sim: {sim_resp}");
    let sim_sc = &sim_resp["result"]["structuredContent"];
    assert!(serde_json::to_vec(sim_sc).unwrap().len() <= 32_768);
    assert_eq!(sim_sc["data"]["sim"][0]["passed"], true);
    assert!(
        sim_sc["data"]["proof"]["proven"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "sim:builtin_qa:dst_checked")
    );

    // `op = "prove"` fuzz lane returns NonZeroExit 101 with compact crash preview <= 32 KiB.
    let fuzz_resp = client.call_tool(
        "xqua_build",
        json!({"op": "prove", "prove_lane": "fuzz", "detail": "compact"}),
    );
    assert_eq!(fuzz_resp["result"]["isError"], true, "fuzz: {fuzz_resp}");
    let fuzz_sc = &fuzz_resp["result"]["structuredContent"];
    let fuzz_bytes = serde_json::to_vec(fuzz_sc).unwrap().len();
    assert!(
        fuzz_bytes <= 32_768,
        "prove compact exceeded 32768: {fuzz_bytes}"
    );
    assert_eq!(fuzz_sc["exit"], 101);
    assert_eq!(fuzz_sc["data"]["failure_code"], "prove.fuzz_crash");
    let crash = &fuzz_sc["data"]["fuzz"][0]["crashes"][0];
    assert_eq!(crash["minimized_size"], 4);
    assert_eq!(crash["minimized_preview_hex"], "42554721");
    let crash_id = crash["crash_id"].as_str().unwrap().to_string();

    // `op = "prove_promote"` writes regression test within 32 KiB compact budget.
    let prom_resp = client.call_tool(
        "xqua_build",
        json!({"op": "prove_promote", "crash_id": crash_id, "detail": "compact"}),
    );
    assert_eq!(
        prom_resp["result"]["isError"], false,
        "promote: {prom_resp}"
    );
    let prom_sc = &prom_resp["result"]["structuredContent"];
    assert!(serde_json::to_vec(prom_sc).unwrap().len() <= 32_768);
    let test_rel = prom_sc["data"]["test_path"].as_str().unwrap().to_string();
    assert!(ws.join(&test_rel).is_file());

    // Execute promoted regression test via `xqua_build(op="test")`.
    std::thread::sleep(Duration::from_millis(1100));
    let test_resp = client.call_tool("xqua_build", json!({"op": "test"}));
    assert_eq!(test_resp["result"]["isError"], false, "test: {test_resp}");

    let (code, _, _) = client.close_and_wait();
    assert_eq!(code, 0);
}

struct PinWorld {
    dir: PathBuf,
    home: PathBuf,
    wsdir: PathBuf,
}

fn pin_world(tag: &str) -> PinWorld {
    let dir = xqua_test_support::scratch(tag);
    let home = fresh_home(&dir);
    let repo = make_cargo_git_repo(&dir, "repo");
    let repo_add = xqua(
        &home,
        &dir,
        &["repo", "add", repo.to_str().unwrap(), "--json"],
    );
    ok(&repo_add, "repo add");
    let repo_id = json_out(&repo_add)["data"]["repo_id"]
        .as_str()
        .unwrap()
        .to_string();
    let wsdir = dir.join("xws");
    ok(
        &xqua(
            &home,
            &dir,
            &[
                "workspace",
                "init",
                wsdir.to_str().unwrap(),
                "--name",
                "pin",
            ],
        ),
        "workspace init",
    );
    write(
        &wsdir.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"pin\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n"
        ),
    );
    PinWorld { dir, home, wsdir }
}

/// A work session in `namespace`: `(id, worktree)`.
fn pin_session(world: &PinWorld, slug: &str, namespace: &str) -> (String, PathBuf) {
    let out = xqua(
        &world.home,
        &world.wsdir,
        &[
            "session",
            "new",
            "--workspace",
            "pin",
            "--slug",
            slug,
            "--namespace",
            namespace,
            "--json",
        ],
    );
    ok(&out, "session new");
    let data = &json_out(&out)["data"];
    (
        data["id"].as_str().unwrap().to_string(),
        PathBuf::from(data["repos"][0]["worktree"].as_str().unwrap()),
    )
}

fn tool_error_code(resp: &Value) -> Value {
    resp["result"]["structuredContent"]["error"]["code"].clone()
}

fn assert_denied(resp: &Value, what: &str) {
    assert_eq!(resp["result"]["isError"], true, "{what}: {resp}");
    assert_eq!(
        tool_error_code(resp),
        "session.namespace_denied",
        "{what}: {resp}"
    );
}

fn assert_admitted(resp: &Value, what: &str) {
    assert!(resp.get("result").is_some(), "{what}: {resp}");
    assert_ne!(
        tool_error_code(resp),
        "session.namespace_denied",
        "{what}: {resp}"
    );
}

#[test]
fn test_mcp_session_lease_ops_and_tools_list_budget() {
    let world = pin_world("mcp-lease-ops");
    let mut client = McpClient::spawn(&world.home, &world.dir, &[]);
    client.initialize();

    let listed = client.request("tools/list", None);
    let tools_json = serde_json::to_string(&listed["result"]).unwrap();
    assert!(tools_json.len() <= 8_192, "tools/list {}", tools_json.len());
    let tools = listed["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 7);
    let session_tool = tools.iter().find(|t| t["name"] == "xqua_session").unwrap();
    let ops = &session_tool["inputSchema"]["properties"]["op"]["enum"];
    for op in ["lease_claim", "lease_release", "lease_ls"] {
        assert!(ops.as_array().unwrap().iter().any(|v| v == op), "{op}");
    }

    let created = client.call_tool(
        "xqua_session",
        json!({"op": "new", "workspace": "pin", "slug": "lease-a", "namespace": "swarm"}),
    );
    assert_eq!(created["result"]["isError"], false, "{created}");
    let data = &created["result"]["structuredContent"]["data"];
    assert_eq!(data["namespace"], "swarm");
    let id = data["id"].as_str().unwrap().to_string();

    let claim = client.call_tool(
        "xqua_session",
        json!({"op": "lease_claim", "id": id, "paths": ["a/**", "b/src/lib.rs"]}),
    );
    assert_eq!(claim["result"]["isError"], false, "{claim}");
    let claimed = &claim["result"]["structuredContent"]["data"];
    assert_eq!(claimed["namespace"], "swarm");
    assert_eq!(claimed["claimed"], json!(["a/**", "b/src/lib.rs"]));

    let two_repos = client.call_tool(
        "xqua_session",
        json!({"op": "lease_claim", "id": id, "paths": ["c/**"], "repos": ["x", "y"]}),
    );
    assert_eq!(two_repos["error"]["code"], -32602, "{two_repos}");
    let no_paths = client.call_tool("xqua_session", json!({"op": "lease_claim", "id": id}));
    assert_eq!(no_paths["error"]["code"], -32602, "{no_paths}");
    let bad_path = client.call_tool(
        "xqua_session",
        json!({"op": "lease_claim", "id": id, "paths": ["/abs"]}),
    );
    assert_eq!(tool_error_code(&bad_path), "lease.bad_path", "{bad_path}");

    let leases = |client: &mut McpClient, args: Value| {
        let resp = client.call_tool("xqua_session", args);
        assert_eq!(resp["result"]["isError"], false, "{resp}");
        resp["result"]["structuredContent"]["data"]["leases"]
            .as_array()
            .unwrap()
            .len()
    };
    assert_eq!(leases(&mut client, json!({"op": "lease_ls"})), 2);
    assert_eq!(
        leases(
            &mut client,
            json!({"op": "lease_ls", "namespace": "swarm", "id": id})
        ),
        2
    );
    assert_eq!(
        leases(
            &mut client,
            json!({"op": "lease_ls", "namespace": "default"})
        ),
        0
    );

    let status = client.call_tool("xqua_session", json!({"op": "status", "id": id}));
    assert_eq!(
        status["result"]["structuredContent"]["data"]["leases"]
            .as_array()
            .unwrap()
            .len(),
        2,
        "{status}"
    );

    let release = client.call_tool(
        "xqua_session",
        json!({"op": "lease_release", "id": id, "paths": ["a/**", "zz/**"]}),
    );
    let released = &release["result"]["structuredContent"]["data"];
    assert_eq!(released["released"], json!(["a/**"]), "{release}");
    assert_eq!(released["not_held"], json!(["zz/**"]));
    let release_all = client.call_tool("xqua_session", json!({"op": "lease_release", "id": id}));
    assert_eq!(
        release_all["result"]["structuredContent"]["data"]["released"],
        json!(["b/src/lib.rs"]),
        "{release_all}"
    );
    assert_eq!(leases(&mut client, json!({"op": "lease_ls"})), 0);

    let ls = client.call_tool("xqua_session", json!({"op": "ls", "namespace": "swarm"}));
    let rows = ls["result"]["structuredContent"]["data"]["sessions"]
        .as_array()
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["namespace"], "swarm");

    let (code, _, _) = client.close_and_wait();
    assert_eq!(code, 0);
}

#[test]
fn test_mcp_namespace_and_session_pin_denies_foreign_ids_cwd_and_new() {
    let world = pin_world("mcp-pin-deny");
    let (alpha, _) = pin_session(&world, "alpha-1", "alpha");
    let (alpha2, _) = pin_session(&world, "alpha-2", "alpha");
    let (beta, _) = pin_session(&world, "beta-1", "beta");

    for (args, why) in [
        (vec!["mcp", "--namespace", "Bad_NS"], "bad namespace"),
        (
            vec!["mcp", "--session", "0123456789abcdef0123456789abcdef"],
            "unknown session",
        ),
        (vec!["mcp", "--session", "nothex"], "bad session id"),
        (
            vec!["mcp", "--namespace", "beta", "--session", alpha.as_str()],
            "pin mismatch",
        ),
    ] {
        let out = xqua(&world.home, &world.dir, &args);
        assert_eq!(out.status.code(), Some(1), "{why}");
        assert!(out.stdout.is_empty(), "{why}: zero stdout before serving");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("mcp.bad_pin"),
            "{why}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let mut ns = McpClient::spawn(&world.home, &world.dir, &["--namespace", "alpha"]);
    ns.initialize();
    let ls = ns.call_tool("xqua_session", json!({"op": "ls"}));
    let mut ids: Vec<String> = ls["result"]["structuredContent"]["data"]["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap().to_string())
        .collect();
    ids.sort();
    let mut expected = vec![alpha.clone(), alpha2.clone()];
    expected.sort();
    assert_eq!(ids, expected);
    assert_denied(
        &ns.call_tool("xqua_session", json!({"op": "ls", "namespace": "beta"})),
        "ls foreign namespace",
    );
    assert_denied(
        &ns.call_tool("xqua_session", json!({"op": "status", "id": beta})),
        "status foreign id",
    );
    assert_denied(
        &ns.call_tool(
            "xqua_session",
            json!({"op": "status", "id": "0123456789abcdef0123456789abcdef"}),
        ),
        "status unknown id",
    );
    assert_denied(
        &ns.call_tool(
            "xqua_session",
            json!({"op": "lease_claim", "id": beta, "paths": ["a/**"]}),
        ),
        "lease_claim foreign id",
    );
    assert_denied(
        &ns.call_tool("xqua_session", json!({"op": "abandon", "id": beta})),
        "abandon foreign id",
    );
    assert_denied(
        &ns.call_tool(
            "xqua_session",
            json!({"op": "new", "workspace": "pin", "slug": "x", "namespace": "beta"}),
        ),
        "new foreign namespace",
    );
    assert_denied(
        &ns.call_tool(
            "xqua_session",
            json!({"op": "lease_ls", "namespace": "beta"}),
        ),
        "lease_ls foreign namespace",
    );
    let status = ns.call_tool("xqua_session", json!({"op": "status", "id": alpha}));
    assert_eq!(status["result"]["isError"], false, "{status}");
    let created = ns.call_tool(
        "xqua_session",
        json!({"op": "new", "workspace": "pin", "slug": "alpha-3"}),
    );
    assert_eq!(created["result"]["isError"], false, "{created}");
    assert_eq!(
        created["result"]["structuredContent"]["data"]["namespace"],
        "alpha"
    );
    let (code, _, _) = ns.close_and_wait();
    assert_eq!(code, 0);

    let claim = xqua(
        &world.home,
        &world.dir,
        &[
            "session", "lease", "claim", &beta, "--path", "b/**", "--json",
        ],
    );
    ok(&claim, "beta lease claim");

    let mut pinned = McpClient::spawn(&world.home, &world.dir, &["--session", &alpha]);
    pinned.initialize();
    assert_denied(
        &pinned.call_tool("xqua_session", json!({"op": "status", "id": alpha2})),
        "sibling session in pinned namespace",
    );
    assert_denied(
        &pinned.call_tool(
            "xqua_session",
            json!({"op": "new", "workspace": "pin", "slug": "y"}),
        ),
        "new under session pin",
    );
    assert_denied(
        &pinned.call_tool(
            "xqua_session",
            json!({"op": "fork", "id": alpha, "slug": "child"}),
        ),
        "fork under session pin",
    );
    let status = pinned.call_tool("xqua_session", json!({"op": "status", "id": alpha}));
    assert_eq!(status["result"]["isError"], false, "{status}");
    let ls = pinned.call_tool("xqua_session", json!({"op": "ls"}));
    assert!(
        ls["result"]["structuredContent"]["data"]["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["namespace"] == "alpha"),
        "{ls}"
    );
    let lease_ls = pinned.call_tool("xqua_session", json!({"op": "lease_ls"}));
    assert_eq!(
        lease_ls["result"]["structuredContent"]["data"]["leases"],
        json!([]),
        "beta lease must not leak: {lease_ls}"
    );
    let (code, _, _) = pinned.close_and_wait();
    assert_eq!(code, 0);

    let both = McpClient::spawn(
        &world.home,
        &world.dir,
        &["--namespace", "alpha", "--session", &alpha],
    );
    let (code, _, _) = both.close_and_wait();
    assert_eq!(code, 0, "matching --namespace and --session serve");
}

#[test]
fn test_mcp_pin_admits_on_all_tools_but_discover_and_denies_unresolved() {
    let world = pin_world("mcp-pin-tools");
    let (alpha, alpha_wt) = pin_session(&world, "alpha-1", "alpha");
    let (beta, beta_wt) = pin_session(&world, "beta-1", "beta");
    let mut client = McpClient::spawn(&world.home, &world.dir, &["--namespace", "alpha"]);
    client.initialize();

    let disc = client.call_tool("xqua_discover", json!({}));
    assert_eq!(
        disc["result"]["isError"], false,
        "discover is exempt: {disc}"
    );
    let ws_ls = client.call_tool("xqua_workspace", json!({"op": "ls"}));
    assert_eq!(ws_ls["result"]["isError"], false, "{ws_ls}");

    let foreign = [
        ("xqua_intel", json!({"op": "symbols", "session": beta})),
        ("xqua_build", json!({"op": "check", "session": beta})),
        ("xqua_build", json!({"op": "fix", "session": beta})),
        ("xqua_build", json!({"op": "prove", "session": beta})),
        ("xqua_fmt", json!({"session": beta})),
        (
            "xqua_gate",
            json!({"op": "run", "session": beta, "gate": "g"}),
        ),
        ("xqua_gate", json!({"op": "evidence_ls", "session": beta})),
        (
            "xqua_gate",
            json!({"op": "evidence_approve", "evidence_id": "e", "reviewer_session": beta}),
        ),
        ("xqua_workspace", json!({"op": "task_ls", "session": beta})),
        (
            "xqua_workspace",
            json!({"op": "task_run", "task": "t", "session": beta}),
        ),
        ("xqua_session", json!({"op": "status", "id": beta})),
        (
            "xqua_intel",
            json!({"op": "symbols", "cwd": beta_wt.to_str().unwrap()}),
        ),
    ];
    for (tool, args) in foreign {
        let what = format!("{tool} {args}");
        assert_denied(&client.call_tool(tool, args), &what);
    }

    let unresolved = [
        ("xqua_intel", json!({"op": "symbols"})),
        ("xqua_build", json!({"op": "check"})),
        ("xqua_fmt", json!({})),
        ("xqua_gate", json!({"op": "evidence_ls"})),
        ("xqua_gate", json!({"op": "evidence_verify"})),
        ("xqua_workspace", json!({"op": "task_ls"})),
        ("xqua_workspace", json!({"op": "task_run", "task": "t"})),
    ];
    for (tool, args) in unresolved {
        let what = format!("unresolved {tool} {args}");
        assert_denied(&client.call_tool(tool, args), &what);
    }

    let admitted = [
        ("xqua_intel", json!({"op": "symbols", "session": alpha})),
        (
            "xqua_intel",
            json!({"op": "symbols", "cwd": alpha_wt.to_str().unwrap()}),
        ),
        ("xqua_gate", json!({"op": "evidence_ls", "session": alpha})),
        ("xqua_workspace", json!({"op": "task_ls", "session": alpha})),
        ("xqua_session", json!({"op": "stats", "id": alpha})),
    ];
    for (tool, args) in admitted {
        let what = format!("admitted {tool} {args}");
        assert_admitted(&client.call_tool(tool, args), &what);
    }

    let (code, _, _) = client.close_and_wait();
    assert_eq!(code, 0);
}

struct QueueWorld {
    home: PathBuf,
    wsdir: PathBuf,
    repo_id: String,
}

fn git_out(cwd: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_AUTHOR_NAME", "McpTest")
        .env("GIT_AUTHOR_EMAIL", "mcp@example.com")
        .env("GIT_COMMITTER_NAME", "McpTest")
        .env("GIT_COMMITTER_EMAIL", "mcp@example.com")
        .output()
        .expect("git");
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// One repo, workspace `q`, required gate `check` = `true`.
fn queue_world(tag: &str) -> QueueWorld {
    let dir = xqua_test_support::scratch(tag);
    let home = fresh_home(&dir);
    let repo = dir.join("repo");
    write(&repo.join("a.txt"), "0\n");
    write(&repo.join("b.txt"), "0\n");
    git(&repo, &["init", "-q", "-b", "main"]);
    commit_all(&repo, "init");
    let repo_add = xqua(
        &home,
        &dir,
        &["repo", "add", repo.to_str().unwrap(), "--json"],
    );
    ok(&repo_add, "repo add");
    let repo_id = json_out(&repo_add)["data"]["repo_id"]
        .as_str()
        .unwrap()
        .to_string();
    let wsdir = dir.join("ws");
    ok(
        &xqua(
            &home,
            &dir,
            &["workspace", "init", wsdir.to_str().unwrap(), "--name", "q"],
        ),
        "workspace init",
    );
    write(
        &wsdir.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"q\"\n\
             members = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [sessions]\nlanding = \"gated\"\n\n\
             [gates]\nrequired = [\"check\"]\n\
             [[gates.checks]]\nname = \"check\"\nargv = [\"true\"]\n"
        ),
    );
    QueueWorld {
        home,
        wsdir,
        repo_id,
    }
}

/// Gated work session whose one commit writes `file`: `(id, worktree, head)`.
fn queue_gated(
    world: &QueueWorld,
    slug: &str,
    namespace: &str,
    file: &str,
    body: &str,
) -> (String, PathBuf, String) {
    let created = xqua(
        &world.home,
        &world.wsdir,
        &[
            "session",
            "new",
            "--workspace",
            "q",
            "--slug",
            slug,
            "--namespace",
            namespace,
            "--json",
        ],
    );
    ok(&created, "session new");
    let data = &json_out(&created)["data"];
    let id = data["id"].as_str().unwrap().to_string();
    let worktree = PathBuf::from(data["repos"][0]["worktree"].as_str().unwrap());
    ok(
        &xqua(&world.home, &worktree, &["session", "open", &id, "--json"]),
        "open",
    );
    write(&worktree.join(file), body);
    commit_all(&worktree, "edit");
    let head = git_out(&worktree, &["rev-parse", "HEAD"]);
    ok(
        &xqua(
            &world.home,
            &worktree,
            &[
                "run", "--in", &id, "--gate", "check", "--json", "--", "true",
            ],
        ),
        "gate run",
    );
    let review_slug = format!("{slug}-rev");
    let base = format!("commit:{head}");
    let review = xqua(
        &world.home,
        &world.wsdir,
        &[
            "session",
            "new",
            "--kind",
            "review",
            "--workspace",
            "q",
            "--slug",
            &review_slug,
            "--base",
            &base,
            "--json",
        ],
    );
    ok(&review, "review session");
    let review_id = json_out(&review)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let listed = xqua(
        &world.home,
        &world.wsdir,
        &[
            "evidence",
            "ls",
            "--session",
            &id,
            "--kind",
            "gate",
            "--json",
        ],
    );
    ok(&listed, "evidence ls");
    let gate_id = json_out(&listed)["data"]["records"]
        .as_array()
        .and_then(|records| records.last())
        .and_then(|row| row["id"].as_str())
        .expect("gate id")
        .to_string();
    ok(
        &xqua(
            &world.home,
            &world.wsdir,
            &[
                "evidence",
                "approve",
                &gate_id,
                "--session",
                &review_id,
                "--json",
            ],
        ),
        "approve",
    );
    let gated = xqua(&world.home, &worktree, &["session", "gate", &id, "--json"]);
    ok(&gated, "session gate");
    assert_eq!(json_out(&gated)["data"]["state"], "gated", "{gated:?}");
    (id, worktree, head)
}

fn tool_ok(resp: &Value) -> Value {
    assert_eq!(resp["result"]["isError"], false, "{resp}");
    resp["result"]["structuredContent"]["data"].clone()
}

fn record_state(world: &QueueWorld, id: &str) -> String {
    let status = xqua(
        &world.home,
        &world.wsdir,
        &["session", "status", id, "--json"],
    );
    ok(&status, "status");
    json_out(&status)["data"]["record"]["state"]
        .as_str()
        .unwrap()
        .to_string()
}

fn queue_phase(world: &QueueWorld, id: &str) -> Option<String> {
    let listed = xqua(
        &world.home,
        &world.wsdir,
        &["session", "queue", "ls", "--json"],
    );
    ok(&listed, "queue ls");
    json_out(&listed)["data"]["queue"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["session"] == id)
        .and_then(|entry| entry["phase"].as_str().map(str::to_string))
}

#[test]
fn mcp_session_queue_ops_and_tools_list_budget() {
    let world = queue_world("mcp-queue-ops");
    let (id, _, head) = queue_gated(&world, "s", "swarm", "a.txt", "A\n");
    let mut client = McpClient::spawn(&world.home, &world.wsdir, &[]);
    client.initialize();

    let listed = client.request("tools/list", None);
    let tools_json = serde_json::to_string(&listed["result"]).unwrap();
    assert!(tools_json.len() <= 8_192, "tools/list {}", tools_json.len());
    let tools = listed["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 7);
    let ops = &tools
        .iter()
        .find(|tool| tool["name"] == "xqua_session")
        .unwrap()["inputSchema"]["properties"]["op"]["enum"];
    for op in ["queue_enter", "queue_step", "queue_leave", "queue_ls"] {
        assert!(
            ops.as_array().unwrap().iter().any(|value| value == op),
            "{op} missing from {ops}"
        );
    }

    let entered =
        tool_ok(&client.call_tool("xqua_session", json!({"op": "queue_enter", "id": id})));
    assert_eq!(entered["session"], id.as_str());
    assert_eq!(entered["namespace"], "swarm");
    assert_eq!(entered["repo_id"], world.repo_id.as_str());
    assert_eq!(entered["pin"], "main");
    assert_eq!(entered["position"], 0);
    assert_eq!(entered["phase"], "waiting");
    let seq = entered["seq"].clone();
    let again = tool_ok(&client.call_tool("xqua_session", json!({"op": "queue_enter", "id": id})));
    assert_eq!(again["seq"], seq, "a live entry re-enters idempotently");

    let listed = tool_ok(&client.call_tool("xqua_session", json!({"op": "queue_ls"})));
    assert_eq!(listed["queue"].as_array().unwrap().len(), 1);
    assert_eq!(
        tool_ok(&client.call_tool(
            "xqua_session",
            json!({"op": "queue_ls", "namespace": "swarm"}),
        ))["queue"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        tool_ok(&client.call_tool(
            "xqua_session",
            json!({"op": "queue_ls", "namespace": "default", "repos": [world.repo_id]}),
        ))["queue"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    let two_repos = client.call_tool(
        "xqua_session",
        json!({"op": "queue_ls", "repos": ["a", "b"]}),
    );
    assert_eq!(two_repos["error"]["code"], -32602, "{two_repos}");
    let waited = client.call_tool(
        "xqua_session",
        json!({"op": "queue_step", "id": id, "wait": "1s"}),
    );
    assert_eq!(waited["error"]["code"], -32602, "{waited}");

    let ready = tool_ok(&client.call_tool("xqua_session", json!({"op": "queue_step", "id": id})));
    assert_eq!(
        ready["step"], "ready",
        "one MCP step does not land: {ready}"
    );
    assert!(ready.get("helped_land").is_none(), "{ready}");
    assert_eq!(ready["carry"], false);
    assert_eq!(record_state(&world, &id), "gated");

    let landed = tool_ok(&client.call_tool("xqua_session", json!({"op": "queue_step", "id": id})));
    assert_eq!(landed["step"], "landed", "{landed}");
    assert_eq!(landed["landed_commit"], head.as_str());
    assert_eq!(landed["carry"], false);
    assert_eq!(record_state(&world, &id), "landed");
    let bare = world
        .home
        .join("git")
        .join(format!("{}.git", world.repo_id));
    assert_eq!(git_out(&bare, &["rev-parse", "refs/heads/main"]), head);
    assert!(
        tool_ok(&client.call_tool("xqua_session", json!({"op": "queue_ls"})))["queue"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let missing = client.call_tool("xqua_session", json!({"op": "queue_step", "id": id}));
    assert_eq!(tool_error_code(&missing), "queue.not_enqueued", "{missing}");
    let left = client.call_tool("xqua_session", json!({"op": "queue_leave", "id": id}));
    assert_eq!(tool_error_code(&left), "queue.not_enqueued", "{left}");
    let bad_id = client.call_tool("xqua_session", json!({"op": "queue_enter", "id": "nothex"}));
    assert_eq!(tool_error_code(&bad_id), "session.bad_id", "{bad_id}");

    let active = xqua(
        &world.home,
        &world.wsdir,
        &[
            "session",
            "new",
            "--workspace",
            "q",
            "--slug",
            "active",
            "--json",
        ],
    );
    ok(&active, "active new");
    let active_id = json_out(&active)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    ok(
        &xqua(
            &world.home,
            &world.wsdir,
            &["session", "open", &active_id, "--json"],
        ),
        "active open",
    );
    let bad_state = client.call_tool(
        "xqua_session",
        json!({"op": "queue_enter", "id": active_id}),
    );
    assert_eq!(
        tool_error_code(&bad_state),
        "queue.bad_state",
        "{bad_state}"
    );

    let (code, _, _) = client.close_and_wait();
    assert_eq!(code, 0);
}

#[test]
fn mcp_queue_pin_denies_foreign_and_help_land_respects_namespace() {
    let world = queue_world("mcp-queue-pin");
    let (alpha, _, alpha_head) = queue_gated(&world, "alpha", "alpha", "a.txt", "A\n");
    let (beta, _, _) = queue_gated(&world, "beta", "beta", "b.txt", "B\n");
    let bare = world
        .home
        .join("git")
        .join(format!("{}.git", world.repo_id));
    assert_ne!(
        git_out(&bare, &["rev-parse", "refs/heads/main"]),
        alpha_head
    );
    for id in [&alpha, &beta] {
        ok(
            &xqua(
                &world.home,
                &world.wsdir,
                &["session", "queue", "enter", id, "--json"],
            ),
            "queue enter",
        );
    }

    let mut alpha_pin = McpClient::spawn(&world.home, &world.wsdir, &["--namespace", "alpha"]);
    alpha_pin.initialize();
    for (op, id) in [
        ("queue_enter", beta.as_str()),
        ("queue_step", beta.as_str()),
        ("queue_leave", beta.as_str()),
    ] {
        assert_denied(
            &alpha_pin.call_tool("xqua_session", json!({"op": op, "id": id})),
            op,
        );
    }
    assert_denied(
        &alpha_pin.call_tool(
            "xqua_session",
            json!({"op": "queue_ls", "namespace": "beta"}),
        ),
        "queue_ls foreign namespace",
    );
    let visible = tool_ok(&alpha_pin.call_tool("xqua_session", json!({"op": "queue_ls"})));
    let ids: Vec<&str> = visible["queue"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["session"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec![alpha.as_str()]);
    let ready =
        tool_ok(&alpha_pin.call_tool("xqua_session", json!({"op": "queue_step", "id": alpha})));
    assert_eq!(ready["step"], "ready", "{ready}");
    assert!(ready.get("helped_land").is_none(), "{ready}");
    assert_eq!(record_state(&world, &alpha), "gated");
    assert_eq!(queue_phase(&world, &alpha).as_deref(), Some("ready"));
    let (code, _, _) = alpha_pin.close_and_wait();
    assert_eq!(code, 0);

    let mut beta_pin = McpClient::spawn(&world.home, &world.wsdir, &["--namespace", "beta"]);
    beta_pin.initialize();
    let beta_only = tool_ok(&beta_pin.call_tool("xqua_session", json!({"op": "queue_ls"})));
    assert!(
        beta_only["queue"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["session"] == beta.as_str()),
        "namespace pin hides alpha: {beta_only}"
    );
    let parked =
        tool_ok(&beta_pin.call_tool("xqua_session", json!({"op": "queue_step", "id": beta})));
    assert!(parked.get("helped_land").is_none(), "{parked}");
    assert_ne!(parked["step"], "landed", "{parked}");
    assert_eq!(record_state(&world, &alpha), "gated");
    assert_eq!(queue_phase(&world, &alpha).as_deref(), Some("ready"));
    let (code, _, _) = beta_pin.close_and_wait();
    assert_eq!(code, 0);

    let mut session_pin = McpClient::spawn(&world.home, &world.wsdir, &["--session", &beta]);
    session_pin.initialize();
    assert_denied(
        &session_pin.call_tool("xqua_session", json!({"op": "queue_step", "id": alpha})),
        "session pin foreign step",
    );
    let held =
        tool_ok(&session_pin.call_tool("xqua_session", json!({"op": "queue_step", "id": beta})));
    assert!(held.get("helped_land").is_none(), "{held}");
    assert_eq!(record_state(&world, &alpha), "gated");
    assert_eq!(queue_phase(&world, &alpha).as_deref(), Some("ready"));
    let (code, _, _) = session_pin.close_and_wait();
    assert_eq!(code, 0);

    let mut open = McpClient::spawn(&world.home, &world.wsdir, &[]);
    open.initialize();
    let helped = tool_ok(&open.call_tool("xqua_session", json!({"op": "queue_step", "id": beta})));
    assert_eq!(helped["helped_land"], alpha.as_str(), "{helped}");
    assert_ne!(
        helped["step"], "landed",
        "the rebased successor still needs its own approval: {helped}"
    );
    assert_eq!(record_state(&world, &alpha), "landed");
    assert_eq!(
        git_out(&bare, &["rev-parse", "refs/heads/main"]),
        alpha_head
    );
    let (code, _, _) = open.close_and_wait();
    assert_eq!(code, 0);
}

#[test]
fn mcp_task_run_and_gate_need_approval() {
    let world = pin_world("mcp-consent");
    let toml = world.wsdir.join("xqua.toml");
    let text = std::fs::read_to_string(&toml).unwrap();
    write(
        &toml,
        &format!(
            "{text}\n[gates]\nrequired = []\n\n\
             [[gates.checks]]\nname = \"g\"\nargv = [\"true\"]\nsandbox = \"off\"\n\n\
             [[tasks]]\nname = \"t\"\nargv = [\"true\"]\nnetwork = true\ncache = false\n"
        ),
    );
    let (id, worktree) = pin_session(&world, "s", "default");
    ok(
        &xqua(&world.home, &worktree, &["session", "open", &id]),
        "session open",
    );
    let mut client = McpClient::spawn(&world.home, &world.dir, &[]);
    client.initialize();
    for (tool, call, list) in [
        (
            "xqua_workspace",
            json!({"op": "task_run", "task": "t", "session": id}),
            "network = [\"t\"]",
        ),
        (
            "xqua_gate",
            json!({"op": "run", "gate": "g", "session": id}),
            "sandbox_off = [\"gate:g\"]",
        ),
    ] {
        let refused = client.call_tool(tool, call.clone());
        assert_eq!(refused["result"]["isError"], true, "{refused}");
        assert_eq!(tool_error_code(&refused), "grant.not_allowed", "{refused}");
        let entry = printed_entry(&refused["result"]["structuredContent"]);
        assert!(entry.ends_with(list), "{entry}");
        allow(&world.home, &world.wsdir, list);
        let allowed = client.call_tool(tool, call);
        assert_eq!(allowed["result"]["isError"], false, "{allowed}");
    }
}

/// In a session the registered workspace asks for the remote, whatever the worktree
/// says, and the decision through MCP is that of the command line.
#[test]
fn mcp_session_uses_only_the_approved_remote_of_the_registered_workspace() {
    use xqua_test_support::registry::RegistryServer;

    let world = pin_world("mcp-remote-consent");
    let [registered, edited] = [(), ()].map(|()| RegistryServer::start(Vec::new()).unwrap());
    let table = |server: &RegistryServer| {
        format!(
            "\n[gates]\nrequired = []\n\n\
             [[gates.checks]]\nname = \"one\"\nargv = [\"echo\", \"gate-one\"]\n\n\
             [[gates.checks]]\nname = \"two\"\nargv = [\"echo\", \"gate-two\"]\n\n\
             [[tasks]]\nname = \"one\"\nargv = [\"echo\", \"task-one\"]\n\n\
             [[tasks]]\nname = \"two\"\nargv = [\"echo\", \"task-two\"]\n\n\
             [remote]\nurl = \"{}\"\n",
            server.url()
        )
    };
    let toml = world.wsdir.join("xqua.toml");
    let text = std::fs::read_to_string(&toml).unwrap();
    write(&toml, &format!("{text}{}", table(&registered)));
    let (id, worktree) = pin_session(&world, "s", "default");
    ok(
        &xqua(&world.home, &worktree, &["session", "open", &id]),
        "session open",
    );
    write(
        &worktree.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"x\"\nmembers = []\n{}",
            table(&edited)
        ),
    );
    common::commit_all(&worktree, "edit");
    let entry = |server: &RegistryServer| format!("remote = {{ url = \"{}\" }}", server.url());
    allow(&world.home, &worktree, &entry(&edited));

    let mut client = McpClient::spawn(&world.home, &world.dir, &[]);
    client.initialize();
    let calls = |name: &str| {
        [
            (
                "xqua_workspace",
                json!({"op": "task_run", "task": name, "session": id}),
            ),
            (
                "xqua_gate",
                json!({"op": "run", "gate": name, "session": id}),
            ),
        ]
    };
    // Every result says it, although the note on stderr comes once.
    for _ in 0..2 {
        for (tool, call) in calls("one") {
            let done = client.call_tool(tool, call);
            assert_eq!(done["result"]["isError"], false, "{done}");
            let found = &done["result"]["structuredContent"]["data"]["remote_unapproved"];
            assert_eq!(
                found["url"],
                registered.url().trim_end_matches('/'),
                "{done}"
            );
            let root = common::canonical(&world.wsdir);
            assert_eq!(found["workspace"], root.to_str().unwrap(), "{done}");
        }
    }
    assert!(registered.requests().is_empty());
    allow(&world.home, &world.wsdir, &entry(&registered));
    for (tool, call) in calls("two") {
        let done = client.call_tool(tool, call);
        assert_eq!(done["result"]["isError"], false, "{done}");
        assert!(!done.to_string().contains("remote_unapproved"), "{done}");
        assert!(!registered.requests().is_empty(), "{done}");
        registered.clear();
    }
    assert!(
        edited.requests().is_empty(),
        "the worktree chose the remote"
    );
    let (_, _, stderr) = client.close_and_wait();
    assert_eq!(stderr.matches("[[grants]]").count(), 1, "{stderr}");
}
