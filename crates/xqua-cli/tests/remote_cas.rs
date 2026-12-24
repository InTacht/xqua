//! End-to-end tests for 4-transport `RemoteCas` (`file://`, `http://`, `s3://`, `ssh://`),
//! self-hostable `xqua server`, RBAC, zero-trust tamper rejection, policy monotonicity,
//! cross-home engine shared hits, LRU eviction, and 2-fsync zero-network warm no-op.

use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::Path,
    process::{Child, Command, Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use serde_json::Value;
use xqua_remote::RemoteCas;

mod common;

const BIN: &str = env!("CARGO_BIN_EXE_xqua");

fn command(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("XQUA_IN_ACTION")
        .env_remove("XQUA_ACTION_KEY")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_JOBS")
        .env_remove("XQUA_REMOTE_URL")
        .env_remove("XQUA_REMOTE_MODE")
        .env_remove("XQUA_REMOTE_TOKEN")
        .env_remove("XQUA_REMOTE_REQUIRE")
        .env_remove("XQUA_REMOTE_REQUIRE_ATTESTATION")
        .env_remove("XQUA_REMOTE_SIGN_KEY")
        .env_remove("XQUA_REMOTE_ALLOW_INSECURE_HTTP")
        .env_remove("XQUA_S3_ENDPOINT")
        .env_remove("XQUA_S3_PATH_STYLE")
        .env_remove("XQUA_SSH_BIN")
        .env_remove("AWS_REGION")
        .env_remove("AWS_DEFAULT_REGION")
        .env_remove("AWS_ACCESS_KEY_ID")
        .env_remove("AWS_SECRET_ACCESS_KEY")
        .env_remove("AWS_SESSION_TOKEN");
    cmd
}

fn xqua_env(home: &Path, cwd: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = command(home, cwd);
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("run xqua")
}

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

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    std::fs::write(path, text).expect("write");
}

fn plant_portable_test_record(home_dir: &Path, key: &str, read_patch: &[u8]) -> String {
    let host = xqua_os::Host::real();
    let env = xqua_home::MapEnv::new()
        .with_temp_dir(home_dir.join("unused-temp"))
        .with_var("XQUA_HOME", home_dir.to_string_lossy().as_ref());
    let home = xqua_home::Home::resolve(&env, &host).expect("resolve home");
    home.ensure(&host).expect("ensure home");
    let cas = xqua_cas::Cas::new(&home, &host);
    let blob = cas.put_blob(read_patch).expect("read patch blob");
    let key = key.repeat(32);
    let record = xqua_engine::TestResultRecord {
        schema: xqua_engine::TEST_RESULT_SCHEMA.to_string(),
        v: 1,
        kind: "test_result".to_string(),
        key: key.clone(),
        suite_kind: "bin_test".to_string(),
        unit: "a 0.1.0 (lib test)".to_string(),
        target: "x86_64-unknown-linux-gnu".to_string(),
        replay_scope: "portable".to_string(),
        test_args: Vec::new(),
        env_digest: "b".repeat(64),
        passed: 1,
        failed: 0,
        ignored: 0,
        exit: 0,
        stdout_blob: String::new(),
        stderr_blob: String::new(),
        duration_ms: 1,
        sandbox: "landlock-v4".to_string(),
        net_enforced: true,
        read_patch_status: "verified".to_string(),
        read_patch_backend: "seccomp-trace-v1".to_string(),
        read_patch_blob: blob.as_str().to_string(),
        read_patch_entries: 1,
        created_at_ms: 1,
        session: "cli".to_string(),
        checkout: "c".repeat(32),
        host: "test".to_string(),
    };
    let payload = xqua_cas::canonical_json(&record).expect("canonical record");
    cas.put_record(&key, &payload).expect("put record");
    key
}

/// The key, read patch blob, and bytes of a successful action record.
fn action_record(key: &str, read_patch: &[u8]) -> (String, xqua_cas::BlobKey, Vec<u8>, Vec<u8>) {
    let key = key.repeat(32);
    let hash = xqua_cas::hash::hash_bytes(xqua_cas::hash::DOMAIN_BLOB, read_patch);
    let blob = xqua_cas::BlobKey::parse(xqua_cas::hash::hex_encode(&hash)).expect("blob key");
    let record = serde_json::json!({
        "key": key,
        "platform_key": "p".repeat(64),
        "task_key": "t".repeat(64),
        "tool": {
            "invoked": "rustc",
            "tool_path": "/usr/bin/rustc",
            "file_hash": "0".repeat(64),
            "version_hash": "1".repeat(64),
        },
        "argv": ["rustc"],
        "cwd": ".",
        "env": {},
        "inputs": {},
        "outputs": [],
        "output_tree": "",
        "outcome": { "state": "exited", "exit": 0 },
        "stdout_blob": "",
        "stderr_blob": "",
        "stdout_truncated": false,
        "stderr_truncated": false,
        "started_at": 1,
        "ended_at": 1,
        "duration_ms": 0,
        "session": "s",
        "checkout": "c",
        "host": "h",
        "sandbox": "landlock-v4",
        "network": false,
        "read_patch_status": "verified",
        "read_patch_backend": "seccomp-trace-v1",
        "read_patch_blob": blob.as_str(),
        "read_patch_entries": 1,
    });
    let record: xqua_build::ResultRecord = serde_json::from_value(record).expect("record");
    let payload = xqua_cas::canonical_json(&record).expect("canonical record");
    (key, blob, read_patch.to_vec(), payload)
}

fn plant_action_record(home_dir: &Path, key: &str, read_patch: &[u8]) -> String {
    let host = xqua_os::Host::real();
    let env = xqua_home::MapEnv::new()
        .with_temp_dir(home_dir.join("unused-temp"))
        .with_var("XQUA_HOME", home_dir.to_string_lossy().as_ref());
    let home = xqua_home::Home::resolve(&env, &host).expect("resolve home");
    home.ensure(&host).expect("ensure home");
    let cas = xqua_cas::Cas::new(&home, &host);
    let (key, _, patch, payload) = action_record(key, read_patch);
    cas.put_blob(&patch).expect("read patch blob");
    cas.put_record(&key, &payload).expect("put record");
    key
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

fn file_url(path: &Path) -> String {
    let s = path.to_string_lossy();
    if let Some(unc) = s.strip_prefix(r"\\") {
        format!("file://{}", unc.replace('\\', "/"))
    } else {
        let norm = s.replace('\\', "/");
        if norm.starts_with('/') {
            format!("file://{norm}")
        } else {
            format!("file:///{norm}")
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn http_get_json(url: &str, token: Option<&str>) -> Value {
    let mut req = ureq::get(url);
    if let Some(tok) = token {
        req = req.set("Authorization", &format!("Bearer {tok}"));
    }
    let resp = req.call().expect("http get");
    let body = resp.into_string().expect("body");
    serde_json::from_str(&body).expect("json")
}

type S3Objects = BTreeMap<String, (Vec<u8>, String)>;

struct MockS3 {
    addr: SocketAddr,
    saw_sigv4: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockS3 {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock s3");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let objects = Arc::new(Mutex::new(BTreeMap::new()));
        let saw_sigv4 = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));

        let objs = Arc::clone(&objects);
        let sig = Arc::clone(&saw_sigv4);
        let flag = Arc::clone(&stop);
        let seq = Arc::new(AtomicUsize::new(1));
        let handle = thread::spawn(move || {
            while !flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let o = Arc::clone(&objs);
                        let s = Arc::clone(&sig);
                        let sq = Arc::clone(&seq);
                        thread::spawn(move || handle_mock_s3(stream, &o, &s, &sq));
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
            saw_sigv4,
            stop,
            handle: Some(handle),
        }
    }

    fn endpoint(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for MockS3 {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_mock_s3(
    mut stream: TcpStream,
    objects: &Mutex<S3Objects>,
    saw_sigv4: &AtomicBool,
    seq: &AtomicUsize,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.trim_end().split(' ').collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let target = parts[1];
    let mut content_len = 0usize;
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h).unwrap_or(0) == 0 {
            break;
        }
        let trimmed = h.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.eq_ignore_ascii_case("authorization") && v.trim().starts_with("AWS4-HMAC-SHA256") {
                saw_sigv4.store(true, Ordering::Release);
            }
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        let _ = reader.read_exact(&mut body);
    }

    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let stripped = path.trim_start_matches('/');
    let key = stripped
        .split_once('/')
        .map(|(_, k)| k.to_string())
        .unwrap_or_default();

    if method == "GET" && !query.is_empty() {
        let prefix = query
            .split('&')
            .find_map(|p| p.strip_prefix("prefix="))
            .unwrap_or("")
            .replace("%2F", "/")
            .replace("%2f", "/");
        let guard = objects.lock().unwrap();
        let mut xml = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated>",
        );
        for (k, (_, lm)) in guard.iter() {
            if k.starts_with(&prefix) {
                xml.push_str(&format!(
                    "<Contents><Key>{k}</Key><LastModified>{lm}</LastModified></Contents>"
                ));
            }
        }
        xml.push_str("</ListBucketResult>");
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            xml.len(),
            xml
        );
        let _ = stream.write_all(resp.as_bytes());
        return;
    }

    match method {
        "PUT" => {
            let n = seq.fetch_add(1, Ordering::Relaxed);
            let ts = format!("2026-12-14T12:{:02}:{:02}.000Z", (n / 60) % 60, n % 60);
            objects.lock().unwrap().insert(key, (body, ts));
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
        "HEAD" => {
            let guard = objects.lock().unwrap();
            if let Some((data, _)) = guard.get(&key) {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    data.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            } else {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
        "GET" => {
            let guard = objects.lock().unwrap();
            if let Some((data, _)) = guard.get(&key) {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    data.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(data);
            } else {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
        _ => {
            let _ = stream.write_all(
                b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    }
}

#[test]
fn test_remote_status_precedence_promotion_and_secret_refusal() {
    let dir = xqua_test_support::scratch("rcas-status");
    let home = dir.join("home");
    let ws = dir.join("ws");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&ws).unwrap();
    write(&home.join("config.toml"), "[daemon]\nenabled = false\n");

    // 1. Unconfigured status: 0 network, mode=off.
    let st0 = ok_json(
        &xqua_env(&home, &ws, &["remote", "status", "--json"], &[]),
        "status 0",
    );
    assert_eq!(st0["data"]["configured"], false);
    assert_eq!(st0["data"]["mode"], "off");
    assert_eq!(st0["data"]["source"], "none");

    // 2. Workspace xqua.toml sets url without mode -> promoted to "read".
    let mirror = dir.join("mirror");
    std::fs::create_dir_all(&mirror).unwrap();
    let mirror_url = file_url(&mirror);
    write(
        &ws.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"ws\"\nmembers = []\n\n[remote]\nurl = \"{mirror_url}\"\n"
        ),
    );
    let st1 = ok_json(
        &xqua_env(&home, &ws, &["remote", "status", "--json"], &[]),
        "status 1",
    );
    assert_eq!(st1["data"]["configured"], true);
    assert_eq!(st1["data"]["transport"], "file");
    assert_eq!(st1["data"]["mode"], "read");
    assert_eq!(st1["data"]["source"], "workspace");

    // 3. Env overrides url, mode, and token without ever printing token.
    let secret = "top-secret-bearer-token-value-12345";
    let st2_out = xqua_env(
        &home,
        &ws,
        &["remote", "status", "--json"],
        &[
            ("XQUA_REMOTE_URL", "https://cache.example.test/prefix"),
            ("XQUA_REMOTE_MODE", "read-write"),
            ("XQUA_REMOTE_TOKEN", secret),
        ],
    );
    let st2 = ok_json(&st2_out, "status 2");
    assert_eq!(st2["data"]["mode"], "read-write");
    assert_eq!(st2["data"]["source"], "env");
    assert_eq!(st2["data"]["transport"], "https");
    assert_eq!(st2["data"]["token_configured"], true);
    assert!(!String::from_utf8_lossy(&st2_out.stdout).contains(secret));
    assert!(!String::from_utf8_lossy(&st2_out.stderr).contains(secret));

    // 4. Conflicting --no-remote + --remote-require refused exit 1.
    let conflict = xqua_env(
        &home,
        &ws,
        &[
            "run",
            "--no-remote",
            "--remote-require",
            "--json",
            "--",
            "true",
        ],
        &[],
    );
    assert_eq!(conflict.status.code(), Some(1));
    assert_eq!(err_code(&conflict), "remote.conflicting_flags");

    // 5. Raw token in xqua.toml refused with workspace.remote_token_forbidden.
    write(
        &ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"ws\"\nmembers = []\n\n[remote]\nurl = \"https://cache.example.test\"\ntoken = \"hardcoded\"\n",
    );
    let forbidden = xqua_env(&home, &ws, &["remote", "status", "--json"], &[]);
    assert_eq!(forbidden.status.code(), Some(2));
    assert_eq!(err_code(&forbidden), "workspace.remote_token_forbidden");
}

#[test]
fn test_remote_action_task_rbac_file_http_s3_ssh_and_doctor() {
    let dir = xqua_test_support::scratch("rcas-transports");
    let home_a = dir.join("home-a");
    let home_b = dir.join("home-b");
    let ws = dir.join("ws");
    let srv_dir = dir.join("srv-data");
    let file_mirror = dir.join("file-mirror");
    for d in [&home_a, &home_b, &ws, &srv_dir, &file_mirror] {
        std::fs::create_dir_all(d).unwrap();
    }
    let cfg = "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n";
    write(&home_a.join("config.toml"), cfg);
    write(&home_b.join("config.toml"), cfg);
    // Git bash rewrites any argv that contains `/` before `sh` parses it, so
    // `out/res.txt` never appears and Windows returns path-not-found (os error 3).
    // `cd out` keeps the slash out of the script. Sandbox stays off, same as the
    // `xqua run` calls below: the Windows auto sandbox is a restricted token and
    // is not what this remote test is proving.
    write(
        &ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"ws\"\nmembers = []\n\n[[tasks]]\nname = \"gen\"\nargv = [\"sh\", \"-c\", \"echo task-out && echo task-err >&2 && mkdir -p out && cd out && echo artifact > res.txt\"]\noutputs = [\"out/res.txt\"]\nsandbox = \"off\"\n",
    );
    for home in [&home_a, &home_b] {
        common::allow(home, &ws, "sandbox_off = [\"gen\"]");
    }

    let read_tok = "pr-read-token-xyz-111";
    let write_tok = "main-write-token-xyz-222";
    let server = ServerChild::start(
        &srv_dir,
        &[
            "--read-token-env",
            "TEST_READ_TOK",
            "--write-token-env",
            "TEST_WRITE_TOK",
            "--ui",
        ],
        &[("TEST_READ_TOK", read_tok), ("TEST_WRITE_TOK", write_tok)],
    );
    let url = server.url();

    // 1. Doctor healthy (zero secrets leaked) and xqua remote test.
    let doc_ok_out = xqua_env(
        &home_a,
        &ws,
        &["doctor", "--json"],
        &[
            ("XQUA_REMOTE_URL", &url),
            ("XQUA_REMOTE_MODE", "read"),
            ("XQUA_REMOTE_TOKEN", read_tok),
        ],
    );
    let doc_ok = ok_json(&doc_ok_out, "doctor healthy");
    assert_eq!(doc_ok["data"]["ok"], true, "{doc_ok}");
    let remote_chk = doc_ok["data"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "remote")
        .expect("remote check");
    assert_eq!(remote_chk["ok"], true);
    assert!(!String::from_utf8_lossy(&doc_ok_out.stdout).contains(read_tok));

    let test_res = ok_json(
        &xqua_env(
            &home_a,
            &ws,
            &["remote", "test", "--json"],
            &[
                ("XQUA_REMOTE_URL", &url),
                ("XQUA_REMOTE_MODE", "read"),
                ("XQUA_REMOTE_TOKEN", read_tok),
            ],
        ),
        "remote test",
    );
    assert_eq!(test_res["data"]["protocol"], "xqua-remote-v1");
    assert_eq!(
        test_res["data"]["capabilities"],
        serde_json::json!(["cas-v1", "shared-v1"])
    );

    // 2. Read-only token cannot push (403 remote.forbidden).
    let run_a = ok_json(
        &xqua_env(
            &home_a,
            &ws,
            &[
                "run",
                "--sandbox",
                "off",
                "--read-patch",
                "off",
                "--remote-require",
                "--json",
                "--",
                "sh",
                "-c",
                "echo hello-stdout && echo hello-stderr >&2",
            ],
            &[
                ("XQUA_REMOTE_URL", &url),
                ("XQUA_REMOTE_MODE", "read-write"),
                ("XQUA_REMOTE_TOKEN", write_tok),
            ],
        ),
        "home_a run push",
    );
    assert_eq!(run_a["data"]["replayed"], false);
    let action_key = run_a["data"]["key"].as_str().unwrap().to_string();
    let stdout_blob = run_a["data"]["stdout_blob"].as_str().unwrap().to_string();
    let stderr_blob = run_a["data"]["stderr_blob"].as_str().unwrap().to_string();

    // PR token (even with client mode=read-write) is rejected by server 403 remote.forbidden.
    let rbac_path = dir.join("rbac-check.bin");
    std::fs::write(&rbac_path, b"rbac-unpushed-blob").unwrap();
    let rbac_added = ok_json(
        &xqua_env(
            &home_a,
            &ws,
            &["store", "add", rbac_path.to_str().unwrap(), "--json"],
            &[],
        ),
        "store add rbac",
    );
    let rbac_blob = rbac_added["data"]["hash"].as_str().unwrap();
    let pr_push = xqua_env(
        &home_a,
        &ws,
        &["remote", "push", "--blob", rbac_blob, "--json"],
        &[
            ("XQUA_REMOTE_URL", &url),
            ("XQUA_REMOTE_MODE", "read-write"),
            ("XQUA_REMOTE_TOKEN", read_tok),
        ],
    );
    assert_eq!(pr_push.status.code(), Some(2), "{:?}", pr_push);
    assert_eq!(err_code(&pr_push), "remote.forbidden");

    let test_key = plant_portable_test_record(&home_a, "ab", b"portable-read-patch");
    let test_push = xqua_env(
        &home_a,
        &ws,
        &["remote", "push", "--key", &test_key, "--json"],
        &[
            ("XQUA_REMOTE_URL", &url),
            ("XQUA_REMOTE_MODE", "read-write"),
            ("XQUA_REMOTE_TOKEN", read_tok),
        ],
    );
    assert_eq!(test_push.status.code(), Some(2), "{test_push:?}");
    assert_eq!(err_code(&test_push), "remote.forbidden");

    // 3. Cold home_b (PR read token) pulls action hit + verifies stdout/stderr blobs in local CAS.
    let run_b = ok_json(
        &xqua_env(
            &home_b,
            &ws,
            &[
                "run",
                "--sandbox",
                "off",
                "--read-patch",
                "off",
                "--remote-require",
                "--json",
                "--",
                "sh",
                "-c",
                "echo hello-stdout && echo hello-stderr >&2",
            ],
            &[
                ("XQUA_REMOTE_URL", &url),
                ("XQUA_REMOTE_MODE", "read"),
                ("XQUA_REMOTE_TOKEN", read_tok),
            ],
        ),
        "home_b run pull",
    );
    assert_eq!(run_b["data"]["replayed"], true);
    assert_eq!(run_b["data"]["remote_replayed"], true);
    assert_eq!(run_b["data"]["remote_origin"], url);
    assert_eq!(run_b["data"]["key"], action_key);
    assert_eq!(run_b["data"]["stdout_blob"], stdout_blob);
    assert_eq!(run_b["data"]["stderr_blob"], stderr_blob);

    let out_file = dir.join("b-stdout.txt");
    ok_json(
        &xqua_env(
            &home_b,
            &ws,
            &[
                "store",
                "get",
                &stdout_blob,
                "--out",
                out_file.to_str().unwrap(),
                "--json",
            ],
            &[],
        ),
        "store get stdout",
    );
    assert_eq!(
        std::fs::read_to_string(&out_file).unwrap(),
        "hello-stdout\n"
    );

    // 4. `xqua task run` push on home_a -> cold home_b remote hit + output restoration.
    let task_a = ok_json(
        &xqua_env(
            &home_a,
            &ws,
            &["task", "run", "gen", "--remote-require", "--json"],
            &[
                ("XQUA_REMOTE_URL", &url),
                ("XQUA_REMOTE_MODE", "read-write"),
                ("XQUA_REMOTE_TOKEN", write_tok),
            ],
        ),
        "task a",
    );
    assert_eq!(task_a["data"]["waves"][0]["tasks"][0]["replayed"], false);
    std::fs::remove_dir_all(ws.join("out")).unwrap();

    let task_b = ok_json(
        &xqua_env(
            &home_b,
            &ws,
            &["task", "run", "gen", "--remote-require", "--json"],
            &[
                ("XQUA_REMOTE_URL", &url),
                ("XQUA_REMOTE_MODE", "read"),
                ("XQUA_REMOTE_TOKEN", read_tok),
            ],
        ),
        "task b",
    );
    assert_eq!(task_b["data"]["waves"][0]["tasks"][0]["replayed"], true);
    assert_eq!(
        task_b["data"]["waves"][0]["tasks"][0]["remote_replayed"],
        true
    );
    assert_eq!(
        task_b["data"]["waves"][0]["tasks"][0]["restored_outputs"],
        true
    );
    assert_eq!(
        std::fs::read_to_string(ws.join("out/res.txt")).unwrap(),
        "artifact\n"
    );

    // 5. `file://` transport + `xqua remote push` / `pull`.
    let mirror_url = file_url(&file_mirror);
    let push_res = ok_json(
        &xqua_env(
            &home_a,
            &ws,
            &["remote", "push", "--all", "--json"],
            &[
                ("XQUA_REMOTE_URL", &mirror_url),
                ("XQUA_REMOTE_MODE", "read-write"),
            ],
        ),
        "file push --all",
    );
    assert!(push_res["data"]["records_pushed"].as_u64().unwrap() >= 2);
    let home_c = dir.join("home-c");
    std::fs::create_dir_all(&home_c).unwrap();
    write(&home_c.join("config.toml"), cfg);
    let pull_res = ok_json(
        &xqua_env(
            &home_c,
            &ws,
            &["remote", "pull", "--key", &action_key, "--json"],
            &[
                ("XQUA_REMOTE_URL", &mirror_url),
                ("XQUA_REMOTE_MODE", "read"),
            ],
        ),
        "file pull --key",
    );
    assert_eq!(pull_res["data"]["kind"], "record");
    assert_eq!(pull_res["data"]["key"], action_key);

    // 6. `s3://` transport against mock S3 with SigV4.
    let s3 = MockS3::start();
    let s3_ep = s3.endpoint();
    let s3_env = [
        ("XQUA_REMOTE_URL", "s3://test-bucket/ci-cache"),
        ("XQUA_REMOTE_MODE", "read-write"),
        ("XQUA_S3_ENDPOINT", s3_ep.as_str()),
        ("XQUA_S3_PATH_STYLE", "1"),
        ("XQUA_REMOTE_ALLOW_INSECURE_HTTP", "1"),
        ("AWS_REGION", "us-east-1"),
        ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
        (
            "AWS_SECRET_ACCESS_KEY",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        ),
    ];
    let s3_push = ok_json(
        &xqua_env(
            &home_a,
            &ws,
            &["remote", "push", "--key", &action_key, "--json"],
            &s3_env,
        ),
        "s3 push",
    );
    assert_eq!(s3_push["data"]["records_pushed"], 1);
    assert!(s3.saw_sigv4.load(Ordering::Acquire));
    let home_s3 = dir.join("home-s3");
    std::fs::create_dir_all(&home_s3).unwrap();
    write(&home_s3.join("config.toml"), cfg);
    let s3_run = ok_json(
        &xqua_env(
            &home_s3,
            &ws,
            &[
                "run",
                "--sandbox",
                "off",
                "--read-patch",
                "off",
                "--remote-require",
                "--json",
                "--",
                "sh",
                "-c",
                "echo hello-stdout && echo hello-stderr >&2",
            ],
            &s3_env,
        ),
        "s3 remote hit",
    );
    assert_eq!(s3_run["data"]["remote_replayed"], true);

    // 7. `ssh://` transport via XQUA_SSH_BIN -> `xqua server --stdio`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ssh_dir = dir.join("ssh-store");
        std::fs::create_dir_all(&ssh_dir).unwrap();
        let ssh_wrapper = dir.join("fake-ssh.sh");
        write(
            &ssh_wrapper,
            &format!(
                "#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = \"--\" ]; then shift; shift; break; fi\n  shift\ndone\nshift\nexec \"{BIN}\" \"$@\"\n"
            ),
        );
        std::fs::set_permissions(&ssh_wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let ssh_url = format!("ssh://build@cache.local{}", ssh_dir.display());
        let ssh_env = [
            ("XQUA_REMOTE_URL", ssh_url.as_str()),
            ("XQUA_REMOTE_MODE", "read-write"),
            ("XQUA_SSH_BIN", ssh_wrapper.to_str().unwrap()),
        ];
        let ssh_test = ok_json(
            &xqua_env(&home_a, &ws, &["remote", "test", "--json"], &ssh_env),
            "ssh remote test",
        );
        assert_eq!(ssh_test["data"]["transport"], "ssh");
        ok_json(
            &xqua_env(
                &home_a,
                &ws,
                &["remote", "push", "--key", &action_key, "--json"],
                &ssh_env,
            ),
            "ssh push",
        );
        let home_ssh = dir.join("home-ssh");
        std::fs::create_dir_all(&home_ssh).unwrap();
        write(&home_ssh.join("config.toml"), cfg);
        let ssh_hit = ok_json(
            &xqua_env(
                &home_ssh,
                &ws,
                &[
                    "run",
                    "--sandbox",
                    "off",
                    "--read-patch",
                    "off",
                    "--remote-require",
                    "--json",
                    "--",
                    "sh",
                    "-c",
                    "echo hello-stdout && echo hello-stderr >&2",
                ],
                &ssh_env,
            ),
            "ssh remote hit",
        );
        assert_eq!(ssh_hit["data"]["remote_replayed"], true);
    }

    // 8. Stop server -> doctor reports remote ok=false without leaking secrets.
    drop(server);
    let doc_down_out = xqua_env(
        &home_a,
        &ws,
        &["doctor", "--json"],
        &[
            ("XQUA_REMOTE_URL", &url),
            ("XQUA_REMOTE_MODE", "read"),
            ("XQUA_REMOTE_TOKEN", read_tok),
        ],
    );
    let doc_down = ok_json(&doc_down_out, "doctor unreachable");
    assert_eq!(doc_down["data"]["ok"], false);
    let remote_down = doc_down["data"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "remote")
        .unwrap();
    assert_eq!(remote_down["ok"], false);
    assert!(!String::from_utf8_lossy(&doc_down_out.stdout).contains(read_tok));
    assert!(!String::from_utf8_lossy(&doc_down_out.stderr).contains(read_tok));
}

#[test]
fn test_remote_tamper_zero_local_bytes_and_fail_open_vs_require() {
    let dir = xqua_test_support::scratch("rcas-tamper");
    let home_a = dir.join("home-a");
    let home_b = dir.join("home-b");
    let home_c = dir.join("home-c");
    let ws = dir.join("ws");
    let srv_dir = dir.join("srv-data");
    for d in [&home_a, &home_b, &home_c, &ws, &srv_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    let cfg = "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n";
    write(&home_a.join("config.toml"), cfg);
    write(&home_b.join("config.toml"), cfg);
    write(&home_c.join("config.toml"), cfg);

    let server = ServerChild::start(&srv_dir, &[], &[]);
    let url = server.url();

    let res_a = ok_json(
        &xqua_env(
            &home_a,
            &ws,
            &[
                "run",
                "--sandbox",
                "off",
                "--read-patch",
                "off",
                "--remote-require",
                "--json",
                "--",
                "sh",
                "-c",
                "echo tamper-check-bytes",
            ],
            &[
                ("XQUA_REMOTE_URL", &url),
                ("XQUA_REMOTE_MODE", "read-write"),
            ],
        ),
        "home_a push",
    );
    let stdout_blob = res_a["data"]["stdout_blob"].as_str().unwrap();

    // Tamper the blob directly inside srv-data/v1/blobs/.
    let blob_path = srv_dir
        .join("v1/blobs")
        .join(&stdout_blob[0..2])
        .join(&stdout_blob[2..4])
        .join(stdout_blob);
    let perms = std::fs::metadata(&blob_path).unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&blob_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    #[cfg(not(unix))]
    {
        let mut p = perms.clone();
        #[allow(clippy::permissions_set_readonly_false)]
        p.set_readonly(false);
        std::fs::set_permissions(&blob_path, p).unwrap();
    }
    let _ = perms;
    std::fs::write(&blob_path, b"evil-corrupted-payload").unwrap();

    // 1. --remote-require fails closed with exit 4 and commits ZERO local bytes.
    let fail_b = xqua_env(
        &home_b,
        &ws,
        &[
            "run",
            "--sandbox",
            "off",
            "--read-patch",
            "off",
            "--remote-require",
            "--json",
            "--",
            "sh",
            "-c",
            "echo tamper-check-bytes",
        ],
        &[("XQUA_REMOTE_URL", &url), ("XQUA_REMOTE_MODE", "read")],
    );
    assert_eq!(fail_b.status.code(), Some(4), "{:?}", fail_b);
    assert_eq!(err_code(&fail_b), "remote.hash_mismatch");
    let local_blob_b = home_b
        .join("cas/blobs")
        .join(&stdout_blob[0..2])
        .join(&stdout_blob[2..4])
        .join(stdout_blob);
    assert!(
        !local_blob_b.exists(),
        "corrupt remote blob must never persist locally"
    );

    // 2. Dev fail-open (no --remote-require): warns on stderr, records event, executes locally.
    let ok_c_out = xqua_env(
        &home_c,
        &ws,
        &[
            "run",
            "--sandbox",
            "off",
            "--read-patch",
            "off",
            "--json",
            "--",
            "sh",
            "-c",
            "echo tamper-check-bytes",
        ],
        &[("XQUA_REMOTE_URL", &url), ("XQUA_REMOTE_MODE", "read")],
    );
    let ok_c = ok_json(&ok_c_out, "dev fail-open");
    assert_eq!(ok_c["data"]["replayed"], false);
    assert!(
        String::from_utf8_lossy(&ok_c_out.stderr).contains("remote.hash_mismatch"),
        "stderr={}",
        String::from_utf8_lossy(&ok_c_out.stderr)
    );
    let local_blob_c = home_c
        .join("cas/blobs")
        .join(&stdout_blob[0..2])
        .join(&stdout_blob[2..4])
        .join(stdout_blob);
    assert_eq!(
        std::fs::read(&local_blob_c).unwrap(),
        b"tamper-check-bytes\n"
    );
}

#[test]
fn test_remote_policy_monotonicity_never_replays_weak_entry() {
    let dir = xqua_test_support::scratch("rcas-policy");
    let home_a = dir.join("home-a");
    let home_b = dir.join("home-b");
    let ws = dir.join("ws");
    let mirror = dir.join("mirror");
    for d in [&home_a, &home_b, &ws, &mirror] {
        std::fs::create_dir_all(d).unwrap();
    }
    let cfg = "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n";
    write(&home_a.join("config.toml"), cfg);
    write(&home_b.join("config.toml"), cfg);
    let url = file_url(&mirror);

    // home_a executes with sandbox=off and read-patch=off, pushing weak entry.
    let res_a = ok_json(
        &xqua_env(
            &home_a,
            &ws,
            &[
                "run",
                "--sandbox",
                "off",
                "--read-patch",
                "off",
                "--remote-require",
                "--json",
                "--",
                "sh",
                "-c",
                "echo weak-entry",
            ],
            &[
                ("XQUA_REMOTE_URL", &url),
                ("XQUA_REMOTE_MODE", "read-write"),
            ],
        ),
        "weak push",
    );
    assert_eq!(res_a["data"]["replayed"], false);

    // home_b requires read-patch=require (or sandbox=require) -> must NOT replay weak remote entry!
    let res_b = xqua_env(
        &home_b,
        &ws,
        &[
            "run",
            "--sandbox",
            "off",
            "--read-patch",
            "require",
            "--remote-require",
            "--json",
            "--",
            "sh",
            "-c",
            "echo weak-entry",
        ],
        &[("XQUA_REMOTE_URL", &url), ("XQUA_REMOTE_MODE", "read")],
    );
    if res_b.status.success() {
        let j = ok_json(&res_b, "strong run");
        assert_eq!(j["data"]["replayed"], false);
        assert_ne!(j["data"]["remote_replayed"], true);
    } else {
        // On platforms where seccomp-trace-v1 is unsupported, ReadPatchMode::Require fails closed
        // with `readpatch.unsupported` rather than replaying an untraced remote entry.
        assert_eq!(err_code(&res_b), "readpatch.unsupported");
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn test_remote_shared_engine_cross_home_eviction_and_noop_2fsync() {
    use flate2::{Compression, write::GzEncoder};
    use sha2::{Digest, Sha256};
    use xqua_eco_rust::lock::CargoLock;
    use xqua_test_support::registry::{RegistryEntry, RegistryServer};

    const TOOLCHAIN: &str = "1.97.1-x86_64-unknown-linux-gnu";
    const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        let files = [
            (
                "Cargo.toml",
                "[package]\nname = \"reghelper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            (
                "build.rs",
                "fn main() {\n    let out = std::env::var(\"OUT_DIR\").unwrap();\n    std::fs::write(std::path::Path::new(&out).join(\"magic.rs\"), \"pub fn val() -> u32 { 42 }\").unwrap();\n}\n",
            ),
            (
                "src/lib.rs",
                "include!(concat!(env!(\"OUT_DIR\"), \"/magic.rs\"));\n",
            ),
        ];
        for (path, body) in files {
            let mut header = tar::Header::new_gnu();
            header.set_path(format!("reghelper-0.1.0/{path}")).unwrap();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, body.as_bytes()).unwrap();
        }
        builder.finish().unwrap();
    }
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&tar_bytes).unwrap();
    let krate = enc.finish().unwrap();
    let krate_sha = hex::encode(Sha256::digest(&krate));

    let reg = RegistryServer::start(vec![
        RegistryEntry::new(
            format!("/{}", xqua_fetch::index::index_path("reghelper")),
            format!(
                "{{\"name\":\"reghelper\",\"vers\":\"0.1.0\",\"deps\":[],\"cksum\":\"{krate_sha}\",\"features\":{{}},\"yanked\":false}}\n"
            ),
        ),
        RegistryEntry::new("/crates/reghelper/0.1.0/download", krate),
    ])
    .unwrap();
    let reg_port = reg.port();
    reg.set_entry(RegistryEntry::new(
        "/config.json",
        format!("{{\"dl\":\"http://127.0.0.1:{reg_port}/crates\"}}").into_bytes(),
    ));

    let dir = xqua_test_support::scratch("rcas-engine");
    let home_a = dir.join("home-a");
    let home_b = dir.join("home-b");
    let ws_a = dir.join("ws-a");
    let ws_b = dir.join("ws-b");
    let srv_dir = dir.join("srv-data");
    for d in [&home_a, &home_b, &ws_a, &ws_b, &srv_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    let cfg = "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n";
    write(&home_a.join("config.toml"), cfg);
    write(&home_b.join("config.toml"), cfg);

    let init_ws = |ws: &Path| {
        write(
            &ws.join("Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nreghelper = \"=0.1.0\"\n",
        );
        write(
            &ws.join("src/main.rs"),
            "fn main() { println!(\"{}\", reghelper::val()); }\n",
        );
        let lock = format!(
            "# This file is automatically @generated by Cargo.\nversion = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"reghelper\",\n]\n\n[[package]]\nname = \"reghelper\"\nversion = \"0.1.0\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{krate_sha}\"\n"
        );
        let canonical = CargoLock::parse(lock.as_bytes())
            .unwrap()
            .serialize()
            .unwrap();
        std::fs::write(ws.join("Cargo.lock"), canonical).unwrap();
        write(
            &ws.join("rust-toolchain.toml"),
            &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
        );
    };
    init_ws(&ws_a);
    init_ws(&ws_b);
    std::thread::sleep(Duration::from_millis(1100));

    ok_json(
        &xqua_env(
            &home_a,
            &ws_a,
            &["fetch", "--registry", &reg.url(), "--json"],
            &[],
        ),
        "fetch a",
    );
    ok_json(
        &xqua_env(
            &home_b,
            &ws_b,
            &["fetch", "--registry", &reg.url(), "--json"],
            &[],
        ),
        "fetch b",
    );

    // Use a bounded --max-bytes that triggers eviction of the seeded dummy blob
    // mid-run while keeping the full workspace build (~8.8 MiB) intact.
    let server = ServerChild::start(&srv_dir, &["--max-bytes", "10485760"], &[]);
    let url = server.url();

    // Seed an older 6.5 MB dummy blob first: when build_a pushes reghelper's ~4.2 MB
    // build-script blob, total exceeds 10 MiB mid-run and evicts dummy before any
    // shared envelope is published, keeping all ~8.8 MiB of live shared units intact.
    let dummy = vec![0x55u8; 6_500_000];
    let dummy_path = dir.join("dummy.bin");
    std::fs::write(&dummy_path, &dummy).unwrap();
    let added = ok_json(
        &xqua_env(
            &home_a,
            &ws_a,
            &["store", "add", dummy_path.to_str().unwrap(), "--json"],
            &[],
        ),
        "store add dummy",
    );
    let dummy_hash = added["data"]["hash"].as_str().unwrap();
    ok_json(
        &xqua_env(
            &home_a,
            &ws_a,
            &["remote", "push", "--blob", dummy_hash, "--json"],
            &[
                ("XQUA_REMOTE_URL", &url),
                ("XQUA_REMOTE_MODE", "read-write"),
            ],
        ),
        "push dummy",
    );

    // Build on home_a -> pushes registry compile + build-script + run units to xqua server.
    let build_a = ok_json(
        &xqua_env(
            &home_a,
            &ws_a,
            &["build", "--remote-require", "--json"],
            &[
                ("XQUA_REMOTE_URL", &url),
                ("XQUA_REMOTE_MODE", "read-write"),
            ],
        ),
        "build a",
    );
    assert!(
        build_a["data"]["remote"]["pushes"].as_u64().unwrap() >= 3,
        "{build_a}"
    );
    let stats_mid = http_get_json(&format!("{url}/v1/stats"), None);
    assert!(
        stats_mid["evictions"].as_u64().unwrap() >= 1,
        "expected mid-run LRU eviction of seeded dummy blob: {stats_mid}"
    );

    // Cold home_b builds -> hits home_a's shared registry compile + build-script + run units!
    let build_b = ok_json(
        &xqua_env(
            &home_b,
            &ws_b,
            &["build", "--remote-require", "--json"],
            &[("XQUA_REMOTE_URL", &url), ("XQUA_REMOTE_MODE", "read")],
        ),
        "build b",
    );
    assert!(
        build_b["data"]["remote"]["hits"].as_u64().unwrap() >= 3,
        "{build_b}"
    );
    assert!(
        build_b["data"]["shared_hits"].as_u64().unwrap() >= 3,
        "{build_b}"
    );
    let remote_hit_units = build_b["data"]["receipt"]["units"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|u| u.get("remote_hit").and_then(Value::as_bool) == Some(true))
        .count();
    assert!(remote_hit_units >= 3, "{build_b}");

    // Test `xqua remote pull --shared run <pre>` using the build-script run unit pre.
    let run_pre = build_b["data"]["receipt"]["units"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["kind"] == "run")
        .and_then(|u| u["pre"].as_str())
        .expect("run pre");
    let home_pull = dir.join("home-pull");
    std::fs::create_dir_all(&home_pull).unwrap();
    write(&home_pull.join("config.toml"), cfg);
    let pulled_shared = ok_json(
        &xqua_env(
            &home_pull,
            &ws_b,
            &["remote", "pull", "--shared", "run", run_pre, "--json"],
            &[("XQUA_REMOTE_URL", &url), ("XQUA_REMOTE_MODE", "read")],
        ),
        "pull --shared run",
    );
    assert_eq!(pulled_shared["data"]["kind"], "shared:run");

    // Warm local no-op on home_b with remote configured:
    // 1) First warm build settles any clock sentinel.
    std::thread::sleep(Duration::from_millis(1100));
    ok_json(
        &xqua_env(
            &home_b,
            &ws_b,
            &["build", "--json"],
            &[
                ("XQUA_REMOTE_URL", &url),
                ("XQUA_REMOTE_MODE", "read-write"),
            ],
        ),
        "warm settle build",
    );
    let stats_before = http_get_json(&format!("{url}/v1/stats"), None);
    let reqs_before = stats_before["requests_total"].as_u64().unwrap();

    // 2) Warm no-op issues 0 remote HTTP requests and preserves 2 fsyncs.
    let noop_b = ok_json(
        &xqua_env(
            &home_b,
            &ws_b,
            &["build", "--json"],
            &[
                ("XQUA_REMOTE_URL", &url),
                ("XQUA_REMOTE_MODE", "read-write"),
            ],
        ),
        "warm noop build",
    );
    assert_eq!(noop_b["data"]["executed"], 0);
    assert_eq!(noop_b["data"]["io"]["fsyncs"], 2, "{noop_b}");
    let stats_after = http_get_json(&format!("{url}/v1/stats"), None);
    let reqs_after = stats_after["requests_total"].as_u64().unwrap();
    // Each `GET /v1/stats` itself increments `requests_total` by 1.
    assert_eq!(
        reqs_after,
        reqs_before + 1,
        "warm local no-op must issue 0 remote requests"
    );

    drop(reg);
}

#[test]
fn remote_push_all_reports_test_records_pushed() {
    let dir = xqua_test_support::scratch("rcas-test-records");
    let home = dir.join("home");
    let ws = dir.join("ws");
    let remote = dir.join("remote");
    for path in [&home, &ws, &remote] {
        std::fs::create_dir_all(path).unwrap();
    }
    write(
        &home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    );
    write(
        &ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"ws\"\nmembers = []\n",
    );
    let key = plant_portable_test_record(&home, "ab", b"portable-read-patch");
    let external = plant_portable_test_record(
        &home,
        "cd",
        &xqua_cas::canonical_json(&serde_json::json!({
            "v": xqua_build::READ_PATCH_TRACKED_VERSION,
            "backend": "seccomp-trace-v1",
            "entries": [{ "kind": "absent", "path": dir.join("ext/fixture.txt") }],
            "outside_root": false,
            "racy": false,
        }))
        .unwrap(),
    );
    let url = file_url(&remote);
    let pushed = ok_json(
        &xqua_env(
            &home,
            &ws,
            &["remote", "push", "--all", "--json"],
            &[
                ("XQUA_REMOTE_URL", url.as_str()),
                ("XQUA_REMOTE_MODE", "read-write"),
            ],
        ),
        "push --all test record",
    );
    let records = pushed["data"]["records_pushed"].as_u64().unwrap();
    let test_records = pushed["data"]["test_records_pushed"].as_u64().unwrap();
    assert_eq!(test_records, 1, "{pushed}");
    assert!(test_records <= records, "{pushed}");
    assert!(records >= 1, "{pushed}");
    let again = ok_json(
        &xqua_env(
            &home,
            &ws,
            &["remote", "push", "--all", "--json"],
            &[
                ("XQUA_REMOTE_URL", url.as_str()),
                ("XQUA_REMOTE_MODE", "read-write"),
            ],
        ),
        "push --all again",
    );
    assert_eq!(again["data"]["test_records_pushed"], 0, "{again}");
    assert_eq!(again["data"]["records_pushed"], 0, "{again}");
    let refused = xqua_env(
        &home,
        &ws,
        &["remote", "push", "--key", &external, "--json"],
        &[
            ("XQUA_REMOTE_URL", url.as_str()),
            ("XQUA_REMOTE_MODE", "read-write"),
        ],
    );
    assert_eq!(err_code(&refused), "remote.push_non_portable");
    let home_b = dir.join("home-b");
    std::fs::create_dir_all(&home_b).unwrap();
    write(
        &home_b.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    );
    let pull = ok_json(
        &xqua_env(
            &home_b,
            &ws,
            &["remote", "pull", "--key", &key, "--json"],
            &[
                ("XQUA_REMOTE_URL", url.as_str()),
                ("XQUA_REMOTE_MODE", "read"),
            ],
        ),
        "pull planted record",
    );
    assert_eq!(pull["data"]["kind"], "record");
    assert_eq!(pull["data"]["key"], key);
}

#[test]
fn test_remote_attested_push_pull_and_untrusted_rejection() {
    let dir = xqua_test_support::scratch("remote-attested");
    let home_prod = dir.join("home-prod");
    let home_strict = dir.join("home-strict");
    let home_unpinned = dir.join("home-unpinned");
    let remote_unsigned = dir.join("remote-unsigned");
    let remote_untrusted = dir.join("remote-untrusted");
    let remote_trusted = dir.join("remote-trusted");
    let ws = dir.join("ws");
    let ws_strict = dir.join("ws-strict");
    for d in [
        &home_prod,
        &home_strict,
        &home_unpinned,
        &remote_unsigned,
        &remote_untrusted,
        &remote_trusted,
        &ws,
        &ws_strict,
    ] {
        std::fs::create_dir_all(d).unwrap();
    }
    for h in [&home_prod, &home_strict, &home_unpinned] {
        write(
            &h.join("config.toml"),
            "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
        );
    }
    write(
        &ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"ws\"\nmembers = []\n",
    );

    let trusted_key = ok_json(
        &xqua_env(&home_prod, &ws, &["key", "keygen", "--json"], &[]),
        "generate trusted key",
    );
    let trusted_id = trusted_key["data"]["id"].as_str().unwrap().to_string();
    let trusted_pub = trusted_key["data"]["public"].as_str().unwrap().to_string();

    let untrusted_key = ok_json(
        &xqua_env(&home_prod, &ws, &["key", "keygen", "--json"], &[]),
        "generate untrusted key",
    );
    let untrusted_id = untrusted_key["data"]["id"].as_str().unwrap().to_string();

    write(
        &ws_strict.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"ws\"\nmembers = []\n\n\
             [remote]\nrequire_attestation = true\n\n\
             [[remote.trusted_keys]]\nid = \"{trusted_id}\"\npublic = \"{trusted_pub}\"\nlabel = \"seed\"\n"
        ),
    );

    let key = plant_portable_test_record(&home_prod, "ab", b"portable-read-patch");

    // 1. Unsigned push -> strict consumer rejects with remote.attestation_missing.
    let url_unsigned = file_url(&remote_unsigned);
    let _ = ok_json(
        &xqua_env(
            &home_prod,
            &ws,
            &["remote", "push", "--all", "--json"],
            &[
                ("XQUA_REMOTE_URL", url_unsigned.as_str()),
                ("XQUA_REMOTE_MODE", "read-write"),
            ],
        ),
        "unsigned push",
    );
    let miss_out = xqua_env(
        &home_strict,
        &ws_strict,
        &["remote", "pull", "--key", &key, "--json"],
        &[
            ("XQUA_REMOTE_URL", url_unsigned.as_str()),
            ("XQUA_REMOTE_MODE", "read"),
        ],
    );
    assert!(!miss_out.status.success());
    assert_eq!(err_code(&miss_out), "remote.attestation_missing");

    // 2. Untrusted signer -> strict consumer rejects with remote.attestation_untrusted.
    let url_untrusted = file_url(&remote_untrusted);
    let pushed_bad = ok_json(
        &xqua_env(
            &home_prod,
            &ws,
            &[
                "remote",
                "push",
                "--all",
                "--sign-key",
                &untrusted_id,
                "--json",
            ],
            &[
                ("XQUA_REMOTE_URL", url_untrusted.as_str()),
                ("XQUA_REMOTE_MODE", "read-write"),
            ],
        ),
        "untrusted signed push",
    );
    assert_eq!(pushed_bad["data"]["signed_by"], untrusted_id);
    let bad_pull = xqua_env(
        &home_strict,
        &ws_strict,
        &["remote", "pull", "--key", &key, "--json"],
        &[
            ("XQUA_REMOTE_URL", url_untrusted.as_str()),
            ("XQUA_REMOTE_MODE", "read"),
        ],
    );
    assert!(!bad_pull.status.success());
    assert_eq!(err_code(&bad_pull), "remote.attestation_untrusted");

    // 3. Trusted signer -> both strict consumer and unpinned consumer succeed.
    let url_trusted = file_url(&remote_trusted);
    let pushed_ok = ok_json(
        &xqua_env(
            &home_prod,
            &ws,
            &[
                "remote",
                "push",
                "--all",
                "--sign-key",
                &trusted_id,
                "--json",
            ],
            &[
                ("XQUA_REMOTE_URL", url_trusted.as_str()),
                ("XQUA_REMOTE_MODE", "read-write"),
            ],
        ),
        "trusted signed push",
    );
    assert_eq!(pushed_ok["data"]["signed_by"], trusted_id);

    let strict_pull = ok_json(
        &xqua_env(
            &home_strict,
            &ws_strict,
            &["remote", "pull", "--key", &key, "--json"],
            &[
                ("XQUA_REMOTE_URL", url_trusted.as_str()),
                ("XQUA_REMOTE_MODE", "read"),
            ],
        ),
        "strict pull verified",
    );
    assert_eq!(strict_pull["data"]["key"], key);

    let unpinned_pull = ok_json(
        &xqua_env(
            &home_unpinned,
            &ws,
            &["remote", "pull", "--key", &key, "--json"],
            &[
                ("XQUA_REMOTE_URL", url_trusted.as_str()),
                ("XQUA_REMOTE_MODE", "read"),
            ],
        ),
        "unpinned pull strips attestation",
    );
    assert_eq!(unpinned_pull["data"]["key"], key);
}

/// The record of an engine unit whose read patch holds facts about one root on
/// one machine does not leave it, and is not taken from a remote either.
#[test]
fn remote_refuses_root_bound_action_records() {
    let dir = xqua_test_support::scratch("rcas-root-bound");
    let home = dir.join("home");
    let home_b = dir.join("home-b");
    let ws = dir.join("ws");
    let remote = dir.join("remote");
    std::fs::create_dir_all(&remote).unwrap();
    for home in [&home, &home_b] {
        write(
            &home.join("config.toml"),
            "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
        );
    }
    write(
        &ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"ws\"\nmembers = []\n",
    );
    let read_patch = |v: u32| {
        xqua_cas::canonical_json(&serde_json::json!({
            "v": v,
            "backend": "seccomp-trace-v1",
            "entries": [{ "kind": "absent", "path": dir.join("Cargo.toml") }],
            "root": ws,
            "sandbox": "landlock-v4",
        }))
        .unwrap()
    };
    let task = plant_action_record(
        &home,
        "ab",
        &read_patch(xqua_build::READ_PATCH_TRACKED_VERSION),
    );
    let unit = plant_action_record(
        &home,
        "cd",
        &read_patch(xqua_build::READ_PATCH_PARENTS_VERSION),
    );

    let url = file_url(&remote);
    let run = |home: &Path, args: &[&str]| {
        xqua_env(
            home,
            &ws,
            args,
            &[
                ("XQUA_REMOTE_URL", url.as_str()),
                ("XQUA_REMOTE_MODE", "read-write"),
            ],
        )
    };
    let pushed = ok_json(
        &run(&home, &["remote", "push", "--all", "--json"]),
        "push --all",
    );
    assert_eq!(pushed["data"]["records_pushed"], 1, "{pushed}");
    assert_eq!(pushed["data"]["skipped_missing"], 0, "{pushed}");
    let refused = run(&home, &["remote", "push", "--key", &unit, "--json"]);
    assert_eq!(err_code(&refused), "remote.push_non_portable");
    let pull = |home: &Path, key: &str| run(home, &["remote", "pull", "--key", key, "--json"]);
    ok_json(&pull(&home_b, &task), "pull the task record");
    assert_eq!(err_code(&pull(&home_b, &unit)), "remote.not_found");

    // A remote that holds such a record all the same is not believed.
    let client = xqua_remote::FileTransport::new(remote, &xqua_remote::ClientConfig::default());
    let forged = action_record("ef", &read_patch(xqua_build::READ_PATCH_PARENTS_VERSION));
    client.put_blob(&forged.1, &forged.2).expect("put blob");
    client.put_record(&forged.0, &forged.3).expect("put record");
    let refused = pull(&home_b, &forged.0);
    assert_eq!(err_code(&refused), "remote.pull_non_portable");
}

/// A record whose read patch is gone cannot be judged, so `--all` leaves it
/// out, counts it, and pushes the rest. Asked for by key, it is an error.
#[test]
fn remote_push_all_skips_records_without_their_read_patch() {
    let dir = xqua_test_support::scratch("rcas-missing-patch");
    let home = dir.join("home");
    let ws = dir.join("ws");
    let remote = dir.join("remote");
    std::fs::create_dir_all(&remote).unwrap();
    write(
        &home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    );
    write(
        &ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"ws\"\nmembers = []\n",
    );
    let patch = |name: &str| {
        xqua_cas::canonical_json(&serde_json::json!({
            "v": 1,
            "backend": "seccomp-trace-v1",
            "entries": [{ "kind": "absent", "path": name }],
        }))
        .unwrap()
    };
    let gone = plant_action_record(&home, "ab", &patch("gone"));
    plant_action_record(&home, "cd", &patch("kept"));
    let hash = xqua_cas::hash::hash_bytes(xqua_cas::hash::DOMAIN_BLOB, &patch("gone"));
    let blob = xqua_cas::hash::hex_encode(&hash);
    remove_named(&home.join("cas"), &blob);

    let url = file_url(&remote);
    let push = |args: &[&str]| {
        let args = [&["remote", "push"], args].concat();
        let env = [
            ("XQUA_REMOTE_URL", url.as_str()),
            ("XQUA_REMOTE_MODE", "read-write"),
        ];
        xqua_env(&home, &ws, &args, &env)
    };
    let pushed = ok_json(&push(&["--all", "--json"]), "push --all");
    assert_eq!(pushed["data"]["records_pushed"], 1, "{pushed}");
    assert_eq!(pushed["data"]["skipped_missing"], 1, "{pushed}");
    let human = push(&["--all"]);
    let text = String::from_utf8_lossy(&human.stdout).into_owned();
    // The two objects of the kept record are there by now.
    assert!(text.contains(" skipped=3 "), "{text}");
    let refused = push(&["--key", &gone, "--json"]);
    assert_eq!(err_code(&refused), "cas.missing");
}

/// Remove the CAS object `hex` below `dir`, wherever its shards put it.
fn remove_named(dir: &Path, hex: &str) {
    let mut removed = false;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read cas") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.to_string_lossy().replace('/', "").ends_with(hex) {
                std::fs::remove_file(&path).expect("remove blob");
                removed = true;
            }
        }
    }
    assert!(removed, "no object {hex}");
}
