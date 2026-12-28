//! End-to-end `bridge-v1` coverage: stdio incremental sync, clean of rank-17
//! workspaces, and stale-cache re-bootstrap with vsock fallback.

#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

use std::{
    fs,
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use serde_json::Value;
use xqua_cas::hash::{DOMAIN_BLOB, DOMAIN_BRIDGE_WS, hash, hash_bytes, hex_encode};

const BIN: &str = env!("CARGO_BIN_EXE_xqua");
const LOOPBACK_VM_ID: &str = "00000000-0000-4000-8000-000000000002";

fn command(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
        .env("XQUA_BRIDGE_LOOPBACK", "stdio")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("RUSTC")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER");
    cmd
}

fn output_of(home: &Path, cwd: &Path, args: &[&str]) -> std::process::Output {
    command(home, cwd).args(args).output().expect("run xqua")
}

fn parse_json(output: &std::process::Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        panic!(
            "stdout was not JSON ({err}):\nstdout: {}\nstderr: {}",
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
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("git");
    assert!(status.success(), "git {args:?}");
}

fn commit_all(cwd: &Path, msg: &str) {
    git(cwd, &["add", "-A"]);
    git(
        cwd,
        &[
            "-c",
            "user.name=BridgeTest",
            "-c",
            "user.email=bridge@example.com",
            "commit",
            "-q",
            "-m",
            msg,
        ],
    );
}

fn write_file(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("dir");
    }
    fs::write(path, text).expect("write");
}

fn ws_key(origin: &str) -> String {
    hex_encode(&hash(DOMAIN_BRIDGE_WS, &[b"linux", b"", origin.as_bytes()]))
}

fn hex_key(byte: u8) -> String {
    hex_encode(&[byte; 32])
}

#[cfg(unix)]
#[test]
fn test_bridge_stdio_incremental_sync_stream_and_out() {
    let root = xqua_test_support::scratch("bridge-stdio");
    let home = root.join("home");
    let ws = root.join("ws");
    fs::create_dir_all(&ws).expect("ws");
    git(&ws, &["init", "-q", "-b", "main"]);
    write_file(&ws.join(".gitignore"), "artifact.bin\n");
    write_file(&ws.join("a.txt"), "alpha\n");
    write_file(&ws.join("c.txt"), "see\n");
    commit_all(&ws, "v1");

    let script = "printf stdout-marker; printf stderr-marker >&2; printf artifact-bytes > artifact.bin; sleep 2; printf done-marker";
    let mut child = command(&home, &ws)
        .args([
            "remote",
            "bridge",
            "--target",
            "wsl",
            "--transport",
            "stdio",
            "--timeout",
            "30",
            "--out",
            "artifact.bin",
            "--",
            "/bin/sh",
            "-c",
            script,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bridge");
    let mut stdout = child.stdout.take().expect("stdout");
    let mut stderr = child.stderr.take().expect("stderr");
    let (tx, rx) = mpsc::channel();
    let stdout_thread = thread::spawn(move || {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 256];
        let mut marked = false;
        loop {
            match stdout.read(&mut tmp) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if !marked && buf.windows(13).any(|w| w == b"stdout-marker") {
                        marked = true;
                        let _ = tx.send(Instant::now());
                    }
                }
            }
        }
        buf
    });
    let stderr_thread = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.read_to_end(&mut buf);
        buf
    });
    let marked_at = rx
        .recv_timeout(Duration::from_secs(60))
        .expect("stdout marker did not arrive");
    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "child exited before the streamed marker was observed"
    );
    let status = child.wait().expect("wait");
    let stdout_buf = stdout_thread.join().expect("stdout thread");
    let stderr_buf = stderr_thread.join().expect("stderr thread");
    assert!(
        status.success(),
        "bridge failed ({status:?})\nstdout {}\nstderr {}",
        String::from_utf8_lossy(&stdout_buf),
        String::from_utf8_lossy(&stderr_buf)
    );
    let stdout_text = String::from_utf8_lossy(&stdout_buf);
    let stderr_text = String::from_utf8_lossy(&stderr_buf);
    assert!(stdout_text.contains("stdout-marker"), "{stdout_text}");
    assert!(stdout_text.contains("done-marker"), "{stdout_text}");
    assert!(stderr_text.contains("stderr-marker"), "{stderr_text}");
    let _ = marked_at;
    let artifact = fs::read(ws.join("artifact.bin")).expect("artifact");
    assert_eq!(artifact, b"artifact-bytes");
    let digest = hex_encode(&hash_bytes(DOMAIN_BLOB, &artifact));
    assert_eq!(digest.len(), 64);
    assert!(digest.chars().all(|ch| ch.is_ascii_hexdigit()));

    let origin = fs::canonicalize(&ws).expect("canon");
    let origin = origin.to_str().expect("utf8");
    let key = ws_key(origin);
    let work = home.join("bridge-workspaces").join(&key).join("work");
    assert_eq!(fs::read(work.join("a.txt")).expect("a"), b"alpha\n");
    assert_eq!(fs::read(work.join("c.txt")).expect("c"), b"see\n");
    let root_file = home.join("state/roots").join(format!("bridge-ws-{key}"));
    assert!(
        root_file.is_file(),
        "missing GC root {}",
        root_file.display()
    );
    write_file(&work.join("target/app.o"), "object");

    fs::remove_file(ws.join("c.txt")).expect("rm c");
    write_file(&ws.join("b.txt"), "beta\n");
    commit_all(&ws, "v2");
    let v2 = output_of(
        &home,
        &ws,
        &[
            "remote",
            "bridge",
            "--target",
            "wsl",
            "--transport",
            "stdio",
            "--timeout",
            "30",
            "--json",
            "--",
            "/bin/echo",
            "v2",
        ],
    );
    assert!(
        v2.status.success(),
        "v2 failed: {}\n{}",
        String::from_utf8_lossy(&v2.stdout),
        String::from_utf8_lossy(&v2.stderr)
    );
    let data = parse_json(&v2)["data"].clone();
    assert!(data["blobs_skipped"].as_u64().unwrap_or(0) >= 1, "{data}");
    assert!(data["blobs_uploaded"].as_u64().unwrap_or(0) >= 1, "{data}");
    assert_eq!(data["transport"], "stdio");
    assert_eq!(fs::read(work.join("a.txt")).expect("a2"), b"alpha\n");
    assert_eq!(fs::read(work.join("b.txt")).expect("b"), b"beta\n");
    assert!(!work.join("c.txt").exists(), "deleted file was kept");
    assert_eq!(fs::read(work.join("target/app.o")).expect("obj"), b"object");
    assert!(root_file.is_file(), "GC root dropped during sync");

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("a.txt", ws.join("link.txt")).expect("symlink");
        commit_all(&ws, "link");
        let refused = output_of(
            &home,
            &ws,
            &[
                "remote",
                "bridge",
                "--target",
                "wsl",
                "--transport",
                "stdio",
                "--json",
                "--",
                "/bin/echo",
                "nope",
            ],
        );
        assert_eq!(refused.status.code(), Some(4), "{refused:?}");
        let err = parse_json(&refused);
        assert_eq!(err["error"]["code"], "bridge.symlink_refused");
        assert!(!work.join("link.txt").exists());
    }
}

#[test]
fn test_clean_reclaims_bridge_workspaces_and_skips_busy() {
    let root = xqua_test_support::scratch("bridge-clean");
    let home = root.join("home");
    let cwd = root.join("cwd");
    fs::create_dir_all(&cwd).expect("cwd");
    let init = output_of(&home, &cwd, &["clean", "--all", "--json"]);
    assert!(
        init.status.success(),
        "init clean failed: {}\n{}",
        String::from_utf8_lossy(&init.stdout),
        String::from_utf8_lossy(&init.stderr)
    );

    let idle_a = hex_key(0x11);
    let busy = hex_key(0x22);
    let idle_b = hex_key(0x33);
    for key in [&idle_a, &busy, &idle_b] {
        let dir = home.join("bridge-workspaces").join(key).join("work");
        write_file(&dir.join("keep.txt"), "payload");
        write_file(
            &home.join("state/roots").join(format!("bridge-ws-{key}")),
            "{}\n",
        );
    }
    let lock_path = home
        .join("bridge-workspaces/locks")
        .join(format!("{busy}.lock"));
    let held = xqua_os::try_lock(&lock_path, xqua_os::LockMode::Exclusive)
        .expect("try_lock")
        .expect("rank 17 lock");

    let cleaned = output_of(&home, &cwd, &["clean", "--all", "--json"]);
    let stderr = String::from_utf8_lossy(&cleaned.stderr);
    assert!(
        cleaned.status.success(),
        "clean failed: {}\n{stderr}",
        String::from_utf8_lossy(&cleaned.stdout)
    );
    assert!(
        !stderr.contains("lock.order")
            && !String::from_utf8_lossy(&cleaned.stdout).contains("lock.order"),
        "lock.order abort:\n{stderr}"
    );
    let data = parse_json(&cleaned)["data"].clone();
    assert_eq!(
        data["areas"]["bridge_workspaces"]["skipped_busy"], 1,
        "{data}"
    );
    assert_eq!(data["skipped_busy"], 1, "{data}");
    assert!(
        data["areas"]["bridge_workspaces"]["removed"]
            .as_u64()
            .unwrap_or(0)
            >= 2,
        "{data}"
    );
    assert!(!home.join("bridge-workspaces").join(&idle_a).exists());
    assert!(!home.join("bridge-workspaces").join(&idle_b).exists());
    assert!(
        home.join("bridge-workspaces")
            .join(&busy)
            .join("work/keep.txt")
            .is_file()
    );
    assert!(
        !home
            .join("state/roots")
            .join(format!("bridge-ws-{idle_a}"))
            .exists()
    );
    assert!(
        !home
            .join("state/roots")
            .join(format!("bridge-ws-{idle_b}"))
            .exists()
    );
    assert!(
        home.join("state/roots")
            .join(format!("bridge-ws-{busy}"))
            .is_file()
    );
    drop(held);
}

#[cfg(unix)]
#[test]
fn test_bridge_vm_id_rotation_and_stdio_fallback() {
    let root = xqua_test_support::scratch("bridge-rotate");
    let home = root.join("home");
    let ws = root.join("ws");
    fs::create_dir_all(&ws).expect("ws");
    write_file(&ws.join("note.txt"), "note\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "note");

    let cache = home.join("state/bridge-wsl-default.json");
    write_cache(
        &home,
        &cache,
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "0.0.0-stale",
    );
    let started = Instant::now();
    let stale = output_of(
        &home,
        &ws,
        &[
            "remote",
            "bridge",
            "--target",
            "wsl",
            "--transport",
            "auto",
            "--timeout",
            "30",
            "--json",
            "--",
            "/bin/echo",
            "rotation-ok",
        ],
    );
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "stale cache dialed a dead endpoint"
    );
    assert!(
        stale.status.success(),
        "stale run failed: {}\n{}",
        String::from_utf8_lossy(&stale.stdout),
        String::from_utf8_lossy(&stale.stderr)
    );
    let data = parse_json(&stale)["data"].clone();
    assert_eq!(data["rebootstrap"], true, "{data}");
    assert_eq!(data["transport"], "stdio", "{data}");
    assert_eq!(data["stdout"], "rotation-ok\n", "{data}");
    assert!(!home.join("run/bridge.state.json").exists());

    write_cache(&home, &cache, LOOPBACK_VM_ID, env!("CARGO_PKG_VERSION"));
    let started = Instant::now();
    let fresh = output_of(
        &home,
        &ws,
        &[
            "remote",
            "bridge",
            "--target",
            "wsl",
            "--transport",
            "auto",
            "--timeout",
            "30",
            "--json",
            "--",
            "/bin/echo",
            "fresh-ok",
        ],
    );
    assert!(started.elapsed() < Duration::from_secs(20));
    assert!(
        fresh.status.success(),
        "fresh run failed: {}\n{}",
        String::from_utf8_lossy(&fresh.stdout),
        String::from_utf8_lossy(&fresh.stderr)
    );
    let data = parse_json(&fresh)["data"].clone();
    assert_eq!(data["rebootstrap"], false, "{data}");
    assert_eq!(data["transport"], "stdio", "{data}");
    assert_eq!(data["stdout"], "fresh-ok\n");

    let mut daemon = command(&home, &ws)
        .args(["server", "--bridge", "--json"])
        .env_remove("XQUA_BRIDGE_LOOPBACK")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bridge daemon");
    let mut stdout = daemon.stdout.take().expect("stdout");
    let reader = thread::spawn(move || {
        let mut buf = String::new();
        let _ = stdout.read_to_string(&mut buf);
        buf
    });
    thread::sleep(Duration::from_secs(2));
    let _ = daemon.kill();
    let _ = daemon.wait();
    let text = reader.join().expect("reader");
    assert!(
        !text.contains("nonce"),
        "manual --bridge [--json] leaked nonce: {text}"
    );
}

fn write_cache(home: &Path, path: &Path, vm_id: &str, version: &str) {
    fs::create_dir_all(home.join("state")).expect("state");
    let body = serde_json::json!({
        "v": 1,
        "target": "wsl",
        "distro": null,
        "vm_id": vm_id,
        "port": 1,
        "pid": 1,
        "daemon_version": version,
        "nonce": "ab".repeat(32),
    });
    let mut bytes = serde_json::to_vec(&body).expect("cache");
    bytes.push(b'\n');
    let mut file = fs::File::create(path).expect("cache file");
    file.write_all(&bytes).expect("write cache");
}
