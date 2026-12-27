//! End-to-end integration tests for `xqua server --exec` and `xqua remote exec` (`exec-v1`).

use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Child, Command, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use xqua_cas::{
    canonical_json,
    hash::{DOMAIN_BLOB, DOMAIN_TREE, hash_bytes, hex_encode},
};

const BIN: &str = env!("CARGO_BIN_EXE_xqua");

fn xqua_env(home: &Path, cwd: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC")
        .env_remove("XQUA_REMOTE_URL")
        .env_remove("XQUA_REMOTE_MODE")
        .env_remove("XQUA_REMOTE_TOKEN")
        .env_remove("XQUA_REMOTE_EXEC_TOKEN")
        .env_remove("XQUA_REMOTE_REQUIRE")
        .env_remove("XQUA_REMOTE_ALLOW_INSECURE_HTTP")
        .args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("run xqua")
}

#[cfg(not(windows))]
fn ok_json(out: &Output, what: &str) -> Value {
    assert!(
        out.status.success(),
        "{what} failed ({:?}):\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "{what}: invalid JSON ({e}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn err_code(out: &Output) -> String {
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    v["error"]["code"].as_str().unwrap_or("").to_string()
}

fn write_file(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    std::fs::write(path, text).expect("write");
}

struct ServerChild {
    child: Child,
    addr: String,
}

impl ServerChild {
    fn start(data_dir: &Path, extra_args: &[&str], env: &[(&str, &str)]) -> Self {
        let mut cmd = Command::new(BIN);
        cmd.args([
            "server",
            "--listen",
            "127.0.0.1:0",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--json",
        ])
        .args(extra_args)
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn xqua server");
        let stdout = child.stdout.take().expect("stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read server readiness");
        let v: Value = serde_json::from_str(&line).unwrap_or_else(|e| {
            let mut stderr = String::new();
            if let Some(mut err) = child.stderr.take() {
                let _ = err.read_to_string(&mut stderr);
            }
            panic!("bad server readiness line ({e}): line={line:?} stderr={stderr}");
        });
        assert_eq!(v["ok"], true, "{v}");
        let addr = v["data"]["listen"].as_str().expect("listen").to_string();
        Self { child, addr }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ServerChild {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_shell_args(script: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        vec!["cmd".to_string(), "/C".to_string(), script.to_string()]
    }
    #[cfg(not(windows))]
    {
        vec!["sh".to_string(), "-c".to_string(), script.to_string()]
    }
}

fn http_get_json(url: &str, token: Option<&str>) -> Value {
    let mut req = ureq::get(url);
    if let Some(tok) = token {
        req = req.set("Authorization", &format!("Bearer {tok}"));
    }
    let resp = req.call().expect("http get");
    let body = resp.into_string().expect("body");
    serde_json::from_str(&body).expect("json")
}

#[test]
fn test_exec_disabled_by_default_and_startup_guards() {
    let tmp = tempfile_dir("disabled-guards");
    let data = tmp.join("server-data");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    std::fs::create_dir_all(&ws).expect("ws");

    // 1. Default server without --exec omits exec-v1 and returns 403 remote.exec_disabled.
    let mut srv = ServerChild::start(&data, &[], &[]);
    let health = http_get_json(&format!("{}/v1/health", srv.url()), None);
    let caps = health["capabilities"].as_array().expect("caps");
    assert!(!caps.iter().any(|c| c == "exec-v1"), "{health}");
    assert_eq!(health["auth"]["exec_enabled"], false, "{health}");

    let post_resp = ureq::post(&format!("{}/v1/exec", srv.url()))
        .set("Content-Type", "application/json")
        .send_bytes(br#"{"v":1,"argv":["echo","hi"]}"#);
    match post_resp {
        Err(ureq::Error::Status(403, resp)) => {
            let body: Value = serde_json::from_str(&resp.into_string().unwrap()).unwrap();
            assert_eq!(body["code"], "remote.exec_disabled", "{body}");
        }
        other => panic!("expected 403 remote.exec_disabled, got {other:?}"),
    }

    let cli_out = xqua_env(
        &home,
        &ws,
        &["remote", "exec", "--json", "--", "echo", "hi"],
        &[("XQUA_REMOTE_URL", &srv.url())],
    );
    assert!(!cli_out.status.success());
    assert_eq!(err_code(&cli_out), "remote.exec_disabled");
    srv.stop();

    // 2. Startup guards: non-loopback without exec token -> server.insecure_exec_bind (exit 2).
    let out = xqua_env(
        &home,
        &ws,
        &[
            "server",
            "--listen",
            "0.0.0.0:0",
            "--data-dir",
            data.to_str().unwrap(),
            "--exec",
            "--exec-sandbox",
            "auto",
            "--json",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(err_code(&out), "server.insecure_exec_bind");

    // 3. Loopback with read/write token but no exec token -> server.insecure_exec_bind (exit 2).
    let out = xqua_env(
        &home,
        &ws,
        &[
            "server",
            "--data-dir",
            data.to_str().unwrap(),
            "--read-token-env",
            "TEST_RT",
            "--exec",
            "--exec-sandbox",
            "auto",
            "--json",
        ],
        &[("TEST_RT", "rt-secret")],
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(err_code(&out), "server.insecure_exec_bind");

    // 4. Conflicting flags: --exec + --read-only, --stdio + --exec, --exec-sandbox without --exec.
    for args in [
        vec!["server", "--exec", "--read-only", "--json"],
        vec![
            "server",
            "--stdio",
            "--data-dir",
            data.to_str().unwrap(),
            "--exec",
            "--json",
        ],
        vec!["server", "--exec-sandbox", "auto", "--json"],
    ] {
        let out = xqua_env(&home, &ws, &args, &[]);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert_eq!(err_code(&out), "server.conflicting_flags", "{args:?}");
    }

    // 5. Duplicate tokens -> server.duplicate_tokens (exit 1).
    let out = xqua_env(
        &home,
        &ws,
        &[
            "server",
            "--data-dir",
            data.to_str().unwrap(),
            "--write-token-env",
            "TEST_WT",
            "--exec",
            "--exec-sandbox",
            "auto",
            "--exec-token-env",
            "TEST_ET",
            "--json",
        ],
        &[("TEST_WT", "same-secret"), ("TEST_ET", "same-secret")],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(err_code(&out), "server.duplicate_tokens");

    // 6. On non-Linux, --exec-sandbox require fails startup with server.exec_sandbox_unsupported (exit 2).
    #[cfg(not(target_os = "linux"))]
    {
        let out = xqua_env(
            &home,
            &ws,
            &[
                "server",
                "--data-dir",
                data.to_str().unwrap(),
                "--exec",
                "--exec-sandbox",
                "require",
                "--json",
            ],
            &[],
        );
        assert_eq!(out.status.code(), Some(2));
        assert_eq!(err_code(&out), "server.exec_sandbox_unsupported");
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_exec_rbac_delta_roundtrip_and_raw_streams() {
    let tmp = tempfile_dir("rbac-roundtrip");
    let data = tmp.join("server-data");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    write_file(&ws.join("src/input.txt"), "hello-from-ws\n");

    let mut srv = ServerChild::start(
        &data,
        &[
            "--read-token-env",
            "TEST_RT",
            "--write-token-env",
            "TEST_WT",
            "--exec",
            "--exec-sandbox",
            "auto",
            "--exec-token-env",
            "TEST_ET",
        ],
        &[
            ("TEST_RT", "read-tok"),
            ("TEST_WT", "write-tok"),
            ("TEST_ET", "exec-tok"),
        ],
    );

    let health = http_get_json(&format!("{}/v1/health", srv.url()), None);
    let caps = health["capabilities"].as_array().expect("caps");
    assert!(caps.iter().any(|c| c == "exec-v1"), "{health}");
    assert_eq!(health["auth"]["exec_enabled"], true, "{health}");
    assert_eq!(health["auth"]["exec_auth_required"], true, "{health}");
    assert_eq!(health["auth"]["write_auth_required"], true, "{health}");
    assert_eq!(health["auth"]["read_only"], false, "{health}");

    // Unauthenticated POST /v1/exec -> 401.
    let res = ureq::post(&format!("{}/v1/exec", srv.url()))
        .set("Content-Type", "application/json")
        .send_bytes(br#"{"v":1,"argv":["echo","hi"]}"#);
    assert!(matches!(res, Err(ureq::Error::Status(401, _))), "{res:?}");

    // Read token and write token -> 403 remote.forbidden.
    for tok in ["read-tok", "write-tok"] {
        let res = ureq::post(&format!("{}/v1/exec", srv.url()))
            .set("Authorization", &format!("Bearer {tok}"))
            .set("Content-Type", "application/json")
            .send_bytes(br#"{"v":1,"argv":["echo","hi"]}"#);
        match res {
            Err(ureq::Error::Status(403, resp)) => {
                let body: Value = serde_json::from_str(&resp.into_string().unwrap()).unwrap();
                assert_eq!(body["code"], "remote.forbidden", "{body}");
            }
            other => panic!("expected 403 remote.forbidden for {tok}, got {other:?}"),
        }
    }

    // First run with XQUA_REMOTE_EXEC_TOKEN overriding XQUA_REMOTE_TOKEN: uploads blobs.
    #[cfg(windows)]
    let script = "mkdir out & type src\\input.txt > out\\result.txt & echo OUT:%FOO% & echo ERR 1>&2 & exit /b 7";
    #[cfg(not(windows))]
    let script = "mkdir -p out && cat src/input.txt > out/result.txt && echo OUT:$FOO && echo ERR >&2 && exit 7";
    let cmd_args = run_shell_args(script);
    let mut cli_args = vec![
        "remote",
        "exec",
        "--out",
        "out/result.txt",
        "--env",
        "FOO=bar-val",
        "--json",
        "--",
    ];
    for a in &cmd_args {
        cli_args.push(a.as_str());
    }

    let out1 = xqua_env(
        &home,
        &ws,
        &cli_args,
        &[
            ("XQUA_REMOTE_URL", &srv.url()),
            ("XQUA_REMOTE_TOKEN", "read-tok"),
            ("XQUA_REMOTE_EXEC_TOKEN", "exec-tok"),
        ],
    );
    assert_eq!(out1.status.code(), Some(7), "{:?}", out1);
    let j1: Value = serde_json::from_slice(&out1.stdout).expect("json1");
    assert_eq!(j1["ok"], false, "{j1}");
    assert_eq!(j1["command"], "remote.exec", "{j1}");
    assert_eq!(j1["data"]["exit_code"], 7, "{j1}");
    assert_eq!(j1["data"]["network"], false, "{j1}");
    assert!(j1["data"]["blobs_uploaded"].as_u64().unwrap() >= 1, "{j1}");
    assert_eq!(j1["data"]["outputs_written"], 1, "{j1}");
    assert_eq!(
        std::fs::read_to_string(ws.join("out/result.txt")).expect("read out"),
        "hello-from-ws\n"
    );

    // Second run with same workspace (remove local out/ so input tree is identical): blobs_uploaded == 0!
    std::fs::remove_dir_all(ws.join("out")).expect("rm out");
    let out2 = xqua_env(
        &home,
        &ws,
        &cli_args,
        &[
            ("XQUA_REMOTE_URL", &srv.url()),
            ("XQUA_REMOTE_EXEC_TOKEN", "exec-tok"),
        ],
    );
    assert_eq!(out2.status.code(), Some(7));
    let j2: Value = serde_json::from_slice(&out2.stdout).expect("json2");
    assert_eq!(j2["data"]["blobs_uploaded"], 0, "{j2}");
    assert!(j2["data"]["blobs_skipped"].as_u64().unwrap() >= 1, "{j2}");

    // Human mode streams raw stdout and stderr cleanly and propagates exit code 0.
    #[cfg(windows)]
    let ok_script = "(echo RAW_STDOUT)& echo RAW_STDERR 1>&2";
    #[cfg(not(windows))]
    let ok_script = "printf 'RAW_STDOUT\\n'; printf 'RAW_STDERR\\n' >&2";
    let ok_cmd = run_shell_args(ok_script);
    let mut human_args = vec!["remote", "exec", "--"];
    for a in &ok_cmd {
        human_args.push(a.as_str());
    }
    let out_h = xqua_env(
        &home,
        &ws,
        &human_args,
        &[
            ("XQUA_REMOTE_URL", &srv.url()),
            ("XQUA_REMOTE_EXEC_TOKEN", "exec-tok"),
        ],
    );
    assert_eq!(out_h.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out_h.stdout).replace("\r\n", "\n"),
        "RAW_STDOUT\n"
    );
    let stderr_text = String::from_utf8_lossy(&out_h.stderr);
    assert!(stderr_text.contains("RAW_STDERR"), "{stderr_text}");
    assert!(stderr_text.contains("remote exec "), "{stderr_text}");

    // Relative ./tool execution inside workspace and git-repo symlink filtering.
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = Command::new("git").arg("init").current_dir(&ws).output();
        write_file(&ws.join("bin/tool.sh"), "#!/bin/sh\necho rel-tool-ok\n");
        std::fs::set_permissions(
            ws.join("bin/tool.sh"),
            std::fs::Permissions::from_mode(0o755),
        )
        .expect("chmod");
        let _ = std::os::unix::fs::symlink("/etc/passwd", ws.join("ignored_link"));

        let out_rel = xqua_env(
            &home,
            &ws,
            &["remote", "exec", "--json", "--", "./bin/tool.sh"],
            &[
                ("XQUA_REMOTE_URL", &srv.url()),
                ("XQUA_REMOTE_EXEC_TOKEN", "exec-tok"),
            ],
        );
        let j_rel = ok_json(&out_rel, "relative tool");
        assert_eq!(j_rel["data"]["exit_code"], 0, "{j_rel}");
    }

    srv.stop();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(target_os = "linux")]
#[test]
fn test_exec_linux_landlock_proc_isolation_and_readpatch() {
    if !xqua_os::require_satisfiable(false) {
        return;
    }
    let tmp = tempfile_dir("linux-landlock");
    let data = tmp.join("server-data");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    let secret_outside = tmp.join("host-secret.txt");
    write_file(&secret_outside, "top-secret-host-data");
    write_file(&ws.join("hello.txt"), "hi");

    let mut srv = ServerChild::start(
        &data,
        &["--exec", "--exec-sandbox", "require"],
        &[("SERVER_ONLY_SECRET", "do-not-leak-via-proc")],
    );

    // 1. Sandbox blocks reading server data_dir and outside secret; /proc/self/environ works, /proc/1 or /proc/<ppid>/environ fails.
    let script = format!(
        "if cat '{}' >/dev/null 2>&1; then exit 10; fi; \
         if cat '{}' >/dev/null 2>&1; then exit 11; fi; \
         if cat /proc/1/environ >/dev/null 2>&1; then exit 12; fi; \
         cat hello.txt > out.txt",
        secret_outside.display(),
        data.display()
    );
    let out = xqua_env(
        &home,
        &ws,
        &[
            "remote",
            "exec",
            "--sandbox",
            "require",
            "--out",
            "out.txt",
            "--json",
            "--",
            "sh",
            "-c",
            &script,
        ],
        &[("XQUA_REMOTE_URL", &srv.url())],
    );
    let j = ok_json(&out, "landlock require");
    let sb = j["data"]["sandbox"].as_str().expect("sandbox");
    assert!(sb.starts_with("landlock-v"), "{j}");
    assert_eq!(j["data"]["network"], false, "{j}");
    assert_eq!(j["data"]["net_enforced"], true, "{j}");

    if xqua_os::probe_read_patch().backend == xqua_os::ReadPatchBackend::SeccompTraceV1 {
        assert_eq!(j["data"]["read_patch_status"], "verified", "{j}");
        assert_eq!(j["data"]["read_patch_backend"], "seccomp-trace-v1", "{j}");
        assert!(j["data"]["read_patch_entries"].as_u64().unwrap() > 0, "{j}");
    }

    // 2. --read-patch off reports readpatch:off honestly in unverified.
    let out_off = xqua_env(
        &home,
        &ws,
        &[
            "remote",
            "exec",
            "--read-patch",
            "off",
            "--json",
            "--",
            "echo",
            "ok",
        ],
        &[("XQUA_REMOTE_URL", &srv.url())],
    );
    let j_off = ok_json(&out_off, "readpatch off");
    assert_eq!(j_off["data"]["read_patch_status"], "off", "{j_off}");
    assert!(
        j_off["data"]["unverified"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "readpatch:off"),
        "{j_off}"
    );

    srv.stop();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_exec_security_caps_symlink_traversal_and_undeclared_output() {
    let tmp = tempfile_dir("security-caps");
    let data = tmp.join("server-data");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    std::fs::create_dir_all(&ws).expect("ws");

    // 1. Client pre-network validation: blocked env and traversal --out.
    for (flag, val) in [("--env", "LD_PRELOAD=/tmp/bad.so"), ("--env", "PATH=/tmp")] {
        let out = xqua_env(
            &home,
            &ws,
            &["remote", "exec", flag, val, "--json", "--", "echo", "hi"],
            &[("XQUA_REMOTE_URL", "http://127.0.0.1:7878")],
        );
        assert_eq!(err_code(&out), "remote.exec_invalid_request");
    }
    let out_trav = xqua_env(
        &home,
        &ws,
        &[
            "remote",
            "exec",
            "--out",
            "../escape.txt",
            "--json",
            "--",
            "echo",
            "hi",
        ],
        &[("XQUA_REMOTE_URL", "http://127.0.0.1:7878")],
    );
    assert_eq!(err_code(&out_trav), "remote.exec_invalid_request");

    // 2. Non-HTTP transport fails closed with remote.exec_unsupported_transport.
    #[cfg(windows)]
    let non_http_url = "file:///C:/xqua-unused";
    #[cfg(not(windows))]
    let non_http_url = "file:///tmp/xqua-unused";
    let out_file = xqua_env(
        &home,
        &ws,
        &["remote", "exec", "--json", "--", "echo", "hi"],
        &[("XQUA_REMOTE_URL", non_http_url)],
    );
    assert_eq!(err_code(&out_file), "remote.exec_unsupported_transport");

    // 3. Server workspace cap 413 (including repeated-blob unpack bomb) and symlink manifest refusal.
    let mut srv = ServerChild::start(
        &data,
        &[
            "--exec",
            "--exec-sandbox",
            "auto",
            "--exec-max-workspace-bytes",
            "1024",
        ],
        &[],
    );
    write_file(&ws.join("a.bin"), &"x".repeat(600));
    write_file(&ws.join("b.bin"), &"x".repeat(600));
    let out_cap = xqua_env(
        &home,
        &ws,
        &["remote", "exec", "--json", "--", "echo", "hi"],
        &[("XQUA_REMOTE_URL", &srv.url())],
    );
    assert_eq!(err_code(&out_cap), "remote.exec_workspace_too_large");

    // Upload a symlink tree manifest directly to server and verify 400 remote.exec_symlink_refused.
    let symlink_tree = canonical_json(&json!({
        "v": 1,
        "entries": [{
            "path": "badlink",
            "kind": "symlink",
            "size": 0,
            "target": "/etc/passwd",
            "exec": false
        }]
    }))
    .unwrap();
    let tree_hex = hex_encode(&hash_bytes(DOMAIN_TREE, &symlink_tree));
    let put_tree = ureq::put(&format!("{}/v1/trees/{tree_hex}", srv.url()))
        .set("Content-Type", "application/json")
        .send_bytes(&symlink_tree);
    assert!(put_tree.is_ok(), "{put_tree:?}");

    let exec_res = ureq::post(&format!("{}/v1/exec", srv.url()))
        .set("Content-Type", "application/json")
        .send_bytes(
            serde_json::to_vec(&json!({
                "v": 1,
                "workspace_tree": tree_hex,
                "argv": ["echo", "hi"],
                "sandbox": "auto",
                "read_patch": "off"
            }))
            .unwrap()
            .as_slice(),
        );
    match exec_res {
        Err(ureq::Error::Status(400, resp)) => {
            let body: Value = serde_json::from_str(&resp.into_string().unwrap()).unwrap();
            assert_eq!(body["code"], "remote.exec_symlink_refused", "{body}");
        }
        other => panic!("expected 400 remote.exec_symlink_refused, got {other:?}"),
    }
    srv.stop();

    // 4. Local symlink refusal on --out (Unix) and mock malicious server undeclared output refusal.
    #[cfg(unix)]
    {
        let mut srv2 = ServerChild::start(&data, &["--exec", "--exec-sandbox", "auto"], &[]);
        let ws2 = tmp.join("ws2");
        std::fs::create_dir_all(&ws2).expect("ws2");
        let outside = tmp.join("outside.txt");
        write_file(&outside, "keep");
        std::os::unix::fs::symlink(&outside, ws2.join("evil.txt")).expect("symlink");
        let out_sym = xqua_env(
            &home,
            &ws2,
            &[
                "remote",
                "exec",
                "--out",
                "evil.txt",
                "--json",
                "--",
                "sh",
                "-c",
                "echo pwn > evil.txt",
            ],
            &[("XQUA_REMOTE_URL", &srv2.url())],
        );
        assert_eq!(out_sym.status.code(), Some(4), "{:?}", out_sym);
        assert_eq!(err_code(&out_sym), "remote.symlink_refused");
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep");
        srv2.stop();
    }

    // 5. Mock server returning undeclared output path -> client fails remote.exec_undeclared_output (exit 4).
    let mock = MockUndeclaredServer::start();
    let ws3 = tmp.join("ws3");
    std::fs::create_dir_all(&ws3).expect("ws3");
    let out_undec = xqua_env(
        &home,
        &ws3,
        &[
            "remote",
            "exec",
            "--out",
            "allowed.txt",
            "--json",
            "--",
            "echo",
            "hi",
        ],
        &[("XQUA_REMOTE_URL", &mock.url())],
    );
    assert_eq!(out_undec.status.code(), Some(4), "{:?}", out_undec);
    assert_eq!(err_code(&out_undec), "remote.exec_undeclared_output");
    assert!(!ws3.join("sneaky.txt").exists());
    mock.stop();

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_exec_concurrency_503_timeout_124_and_clean_tmp() {
    let tmp = tempfile_dir("busy-timeout");
    let data = tmp.join("server-data");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    std::fs::create_dir_all(&ws).expect("ws");

    let mut srv = ServerChild::start(
        &data,
        &[
            "--exec",
            "--exec-sandbox",
            "auto",
            "--exec-max-concurrent",
            "1",
            "--exec-timeout-secs",
            "5",
        ],
        &[],
    );

    // 1. Concurrency 503 with Retry-After: 1.
    let url = srv.url();
    #[cfg(windows)]
    let slow_argv = vec!["ping", "-n", "4", "127.0.0.1"];
    #[cfg(not(windows))]
    let slow_argv = vec!["sh", "-c", "sleep 2"];

    let slow_body = serde_json::to_vec(&json!({
        "v": 1,
        "argv": slow_argv,
        "sandbox": "auto",
        "read_patch": "off"
    }))
    .unwrap();
    let slow_url = format!("{url}/v1/exec");
    // Either request can take the only place first, so both try again until the
    // slow one holds it and the short one is refused.
    let slow_handle = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let res = ureq::post(&slow_url)
                .set("Content-Type", "application/json")
                .send_bytes(&slow_body);
            match res {
                Err(ureq::Error::Status(503, _)) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(5));
                }
                res => return res.map(|r| r.status()).map_err(|e| e.to_string()),
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    let busy_res = loop {
        thread::sleep(Duration::from_millis(250));
        let res = ureq::post(&format!("{url}/v1/exec"))
            .set("Content-Type", "application/json")
            .send_bytes(br#"{"v":1,"argv":["echo","hi"],"sandbox":"auto","read_patch":"off"}"#);
        if res.is_err() || Instant::now() >= deadline {
            break res;
        }
    };
    match busy_res {
        Err(ureq::Error::Status(503, resp)) => {
            assert_eq!(resp.header("Retry-After"), Some("1"));
            let body: Value = serde_json::from_str(&resp.into_string().unwrap()).unwrap();
            assert_eq!(body["code"], "remote.exec_busy", "{body}");
        }
        other => panic!("expected 503 remote.exec_busy, got {other:?}"),
    }
    let slow_res = slow_handle.join().expect("join slow");
    assert!(slow_res.is_ok(), "{slow_res:?}");

    // 2. Timeout -> exit 124, state = "timeout", exec:timeout tag.
    #[cfg(windows)]
    let timeout_cmd = vec![
        "ping".to_string(),
        "-n".to_string(),
        "11".to_string(),
        "127.0.0.1".to_string(),
    ];
    #[cfg(not(windows))]
    let timeout_cmd = run_shell_args("sleep 10");
    let mut timeout_args = vec!["remote", "exec", "--timeout", "1", "--json", "--"];
    for a in &timeout_cmd {
        timeout_args.push(a.as_str());
    }
    let out_to = xqua_env(
        &home,
        &ws,
        &timeout_args,
        &[("XQUA_REMOTE_URL", &srv.url())],
    );
    assert_eq!(out_to.status.code(), Some(124), "{:?}", out_to);
    let j_to: Value = serde_json::from_slice(&out_to.stdout).expect("json timeout");
    assert_eq!(j_to["data"]["state"], "timeout", "{j_to}");
    assert_eq!(j_to["data"]["exit_code"], 124, "{j_to}");
    assert!(
        j_to["data"]["unverified"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "exec:timeout"),
        "{j_to}"
    );

    // 3. Grandchild background process does not hang pipe capture on Unix.
    #[cfg(not(windows))]
    {
        let out_bg = xqua_env(
            &home,
            &ws,
            &[
                "remote",
                "exec",
                "--json",
                "--",
                "sh",
                "-c",
                "sleep 30 & echo done",
            ],
            &[("XQUA_REMOTE_URL", &srv.url())],
        );
        let j_bg = ok_json(&out_bg, "background grandchild");
        assert_eq!(j_bg["data"]["exit_code"], 0, "{j_bg}");
    }

    // 4. Verify v1/exec-tmp is completely empty after all executions.
    let exec_tmp = data.join("v1/exec-tmp");
    if exec_tmp.exists() {
        let count = std::fs::read_dir(&exec_tmp).expect("read exec-tmp").count();
        assert_eq!(count, 0, "stale entries left in v1/exec-tmp");
    }

    srv.stop();
    let _ = std::fs::remove_dir_all(&tmp);
}

struct MockUndeclaredServer {
    addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockUndeclaredServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let empty_hex = hex_encode(&hash_bytes(DOMAIN_BLOB, b""));
        let sneaky_bytes = b"sneaky";
        let sneaky_hex = hex_encode(&hash_bytes(DOMAIN_BLOB, sneaky_bytes));
        let tree_bytes = canonical_json(&json!({
            "v": 1,
            "entries": [{
                "path": "sneaky.txt",
                "kind": "file",
                "size": sneaky_bytes.len() as u64,
                "blob": sneaky_hex,
                "exec": false
            }]
        }))
        .unwrap();
        let tree_hex = hex_encode(&hash_bytes(DOMAIN_TREE, &tree_bytes));

        let mut blobs = BTreeMap::new();
        blobs.insert(empty_hex.clone(), Vec::new());
        blobs.insert(sneaky_hex, sneaky_bytes.to_vec());

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        serve_mock_req(stream, &empty_hex, &tree_hex, &tree_bytes, &blobs);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn serve_mock_req(
    mut stream: TcpStream,
    empty_hex: &str,
    tree_hex: &str,
    tree_bytes: &[u8],
    blobs: &BTreeMap<String, Vec<u8>>,
) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let mut content_len = 0usize;
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h).is_err() || h == "\r\n" || h == "\n" || h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().unwrap_or(0);
        }
    }
    if content_len > 0 {
        let mut body = vec![0u8; content_len];
        let _ = reader.read_exact(&mut body);
    }

    let path = line.split_whitespace().nth(1).unwrap_or("/");
    let (status, ctype, body): (u16, &str, Vec<u8>) = if path == "/v1/health" {
        (
            200,
            "application/json",
            serde_json::to_vec(&json!({
                "v": 1,
                "status": "ok",
                "protocol": "xqua-remote-v1",
                "capabilities": ["cas-v1", "shared-v1", "exec-v1"],
                "exec_timeout_secs": 300,
                "auth": {"read_auth_required": false, "write_auth_required": false, "read_only": false, "exec_enabled": true, "exec_auth_required": false}
            }))
            .unwrap(),
        )
    } else if path == "/v1/objects/find-missing" {
        (200, "application/json", br#"{"v":1,"missing":[]}"#.to_vec())
    } else if path == "/v1/exec" {
        (
            200,
            "application/json",
            serde_json::to_vec(&json!({
                "v": 1,
                "state": "exited",
                "exit_code": 0,
                "duration_ms": 1,
                "stdout_blob": empty_hex,
                "stderr_blob": empty_hex,
                "stdout_truncated": false,
                "stderr_truncated": false,
                "output_tree": tree_hex,
                "worker_host": "x86_64-linux",
                "sandbox": "landlock-v4",
                "network": false,
                "net_enforced": true,
                "read_patch_status": "verified",
                "read_patch_backend": "seccomp-trace-v1",
                "read_patch_entries": 0,
                "unverified": []
            }))
            .unwrap(),
        )
    } else if let Some(bkey) = path.strip_prefix("/v1/blobs/")
        && let Some(data) = blobs.get(bkey)
    {
        (200, "application/octet-stream", data.clone())
    } else if path == format!("/v1/trees/{tree_hex}") {
        (200, "application/json", tree_bytes.to_vec())
    } else {
        (
            404,
            "application/json",
            br#"{"v":1,"code":"remote.not_found","message":"nope"}"#.to_vec(),
        )
    };
    let head = format!(
        "HTTP/1.1 {status} OK\r\nConnection: close\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&body);
    let _ = stream.flush();
}

fn tempfile_dir(label: &str) -> std::path::PathBuf {
    xqua_test_support::scratch(&format!("rexec-{label}"))
}
