//! Python ecosystem CLI: lock detection, wheel fetch, virtual site-packages, replay.

use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::Duration,
};

use sha2::{Digest, Sha256};

mod common;

const BIN: &str = env!("CARGO_BIN_EXE_xqua");

fn unique(tag: &str) -> PathBuf {
    let dir = xqua_test_support::scratch(tag);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch");
    dir
}

fn init_home(dir: &Path) -> PathBuf {
    let home = dir.join("home");
    fs::create_dir_all(&home).expect("home");
    fs::write(
        home.join("config.toml"),
        "[jobs]\ncpu = 2\nmem_bytes = 1073741824\nmem_per_job = 268435456\n\n\
         [gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    )
    .expect("config");
    home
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
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC");
    cmd
}

fn xqua(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    command(home, cwd).args(args).output().expect("run xqua")
}

fn json_out(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        panic!(
            "stdout was not JSON ({err}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn write(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("dir");
    }
    fs::write(path, text).expect("write");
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
        .env("GIT_AUTHOR_NAME", "xqua")
        .env("GIT_AUTHOR_EMAIL", "xqua@example.com")
        .env("GIT_COMMITTER_NAME", "xqua")
        .env("GIT_COMMITTER_EMAIL", "xqua@example.com")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("git");
    assert!(status.success(), "git {args:?} failed");
}

fn shim_bytes() -> &'static str {
    if cfg!(windows) {
        "@echo off\r\nif \"%1\"==\"--version\" echo tool 1.0.0\r\nif \"%1\"==\"-V\" echo tool 1.0.0\r\nexit /b 0\r\n"
    } else {
        "#!/bin/sh\ncase \"$1\" in --version|-V) echo tool 1.0.0 ;; esac\nexit 0\n"
    }
}

fn shim_name() -> &'static str {
    if cfg!(windows) { "tool.cmd" } else { "tool.sh" }
}

fn install_shim(dir: &Path) -> PathBuf {
    let path = dir.join(shim_name());
    write(&path, shim_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
    }
    path
}

fn adopt(home: &Path, ws: &Path, shim: &Path, tool: &str) {
    let out = xqua(
        home,
        ws,
        &[
            "toolchain",
            "resolve",
            "--python",
            "--tool",
            tool,
            "--path",
            shim.to_str().expect("utf8"),
            "--version",
            "1.0.0",
            "--json",
        ],
    );
    assert!(
        out.status.success(),
        "adopt {tool}: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn project(ws: &Path, deps: &str) {
    write(
        &ws.join("pyproject.toml"),
        &format!("[project]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = [{deps}]\n"),
    );
    write(&ws.join("app.py"), "def answer():\n    return 1\n");
    write(&ws.join("src/pkg/build/keep.py"), "x = 1\n");
}

fn uv_lock(ws: &Path, extra: &str) {
    write(
        &ws.join("uv.lock"),
        &format!(
            "version = 1\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n\
             source = {{ editable = \".\" }}\n{extra}"
        ),
    );
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn b64_nopad(data: &[u8]) -> String {
    const ALPH: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut index = 0;
    while index + 3 <= data.len() {
        let n = (u32::from(data[index]) << 16)
            | (u32::from(data[index + 1]) << 8)
            | u32::from(data[index + 2]);
        out.push(ALPH[((n >> 18) & 63) as usize] as char);
        out.push(ALPH[((n >> 12) & 63) as usize] as char);
        out.push(ALPH[((n >> 6) & 63) as usize] as char);
        out.push(ALPH[(n & 63) as usize] as char);
        index += 3;
    }
    if index < data.len() {
        let mut n = u32::from(data[index]) << 16;
        out.push(ALPH[((n >> 18) & 63) as usize] as char);
        if index + 1 < data.len() {
            n |= u32::from(data[index + 1]) << 8;
            out.push(ALPH[((n >> 12) & 63) as usize] as char);
            out.push(ALPH[((n >> 6) & 63) as usize] as char);
        } else {
            out.push(ALPH[((n >> 12) & 63) as usize] as char);
        }
    }
    out
}

fn push_u16(buf: &mut Vec<u8>, value: u16) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn stored_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut local = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let offset = u32::try_from(local.len()).expect("offset");
        let crc = crc32(data);
        push_u32(&mut local, 0x0403_4b50);
        push_u16(&mut local, 20);
        push_u16(&mut local, 0);
        push_u16(&mut local, 0);
        push_u16(&mut local, 0);
        push_u16(&mut local, 0);
        push_u32(&mut local, crc);
        push_u32(&mut local, data.len() as u32);
        push_u32(&mut local, data.len() as u32);
        push_u16(&mut local, name.len() as u16);
        push_u16(&mut local, 0);
        local.extend_from_slice(name.as_bytes());
        local.extend_from_slice(data);
        push_u32(&mut central, 0x0201_4b50);
        push_u16(&mut central, 20);
        push_u16(&mut central, 20);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u32(&mut central, crc);
        push_u32(&mut central, data.len() as u32);
        push_u32(&mut central, data.len() as u32);
        push_u16(&mut central, name.len() as u16);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u32(&mut central, 0);
        push_u32(&mut central, offset);
        central.extend_from_slice(name.as_bytes());
    }
    finish_zip(local, central, files.len() as u16)
}

fn deflated_zip(name: &str, plain: &[u8]) -> Vec<u8> {
    use flate2::{Compression, write::DeflateEncoder};
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(plain).unwrap();
    let compressed = encoder.finish().unwrap();
    let crc = crc32(plain);
    let mut local = Vec::new();
    let mut central = Vec::new();
    push_u32(&mut local, 0x0403_4b50);
    push_u16(&mut local, 20);
    push_u16(&mut local, 0);
    push_u16(&mut local, 8);
    push_u16(&mut local, 0);
    push_u16(&mut local, 0);
    push_u32(&mut local, crc);
    push_u32(&mut local, compressed.len() as u32);
    push_u32(&mut local, plain.len() as u32);
    push_u16(&mut local, name.len() as u16);
    push_u16(&mut local, 0);
    local.extend_from_slice(name.as_bytes());
    local.extend_from_slice(&compressed);
    push_u32(&mut central, 0x0201_4b50);
    push_u16(&mut central, 20);
    push_u16(&mut central, 20);
    push_u16(&mut central, 0);
    push_u16(&mut central, 8);
    push_u16(&mut central, 0);
    push_u16(&mut central, 0);
    push_u32(&mut central, crc);
    push_u32(&mut central, compressed.len() as u32);
    push_u32(&mut central, plain.len() as u32);
    push_u16(&mut central, name.len() as u16);
    push_u16(&mut central, 0);
    push_u16(&mut central, 0);
    push_u16(&mut central, 0);
    push_u16(&mut central, 0);
    push_u32(&mut central, 0);
    push_u32(&mut central, 0);
    central.extend_from_slice(name.as_bytes());
    finish_zip(local, central, 1)
}

fn finish_zip(local: Vec<u8>, central: Vec<u8>, count: u16) -> Vec<u8> {
    let cd_offset = u32::try_from(local.len()).unwrap();
    let cd_size = u32::try_from(central.len()).unwrap();
    let mut out = local;
    out.extend_from_slice(&central);
    push_u32(&mut out, 0x0605_4b50);
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    push_u16(&mut out, count);
    push_u16(&mut out, count);
    push_u32(&mut out, cd_size);
    push_u32(&mut out, cd_offset);
    push_u16(&mut out, 0);
    out
}

fn wheel(payload: &[u8], record_hash: Option<&str>) -> Vec<u8> {
    let digest = b64_nopad(&Sha256::digest(payload));
    let hash = record_hash.unwrap_or(&digest);
    let record = format!(
        "leftpad/__init__.py,sha256={hash},{}\nleftpad-1.0.0.dist-info/RECORD,,\n",
        payload.len()
    );
    stored_zip(&[
        ("leftpad/__init__.py", payload),
        ("leftpad-1.0.0.dist-info/RECORD", record.as_bytes()),
    ])
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0xf) as usize] as char);
    }
    out
}

fn serve(body: Vec<u8>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for _ in 0..12 {
            let Ok((mut sock, _)) = listener.accept() else {
                break;
            };
            let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf);
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(header.as_bytes());
            let _ = sock.write_all(&body);
        }
    });
    port
}

fn lock_with_wheel(ws: &Path, url: &str, sha: &str) {
    uv_lock(
        ws,
        &format!(
            "\n[[package]]\nname = \"leftpad\"\nversion = \"1.0.0\"\n\
             source = {{ registry = \"https://pypi.org/simple\" }}\n\
             wheels = [{{ url = \"{url}\", hash = \"sha256:{sha}\" }}]\n"
        ),
    );
}

#[test]
fn detects_uv_lock_and_pylock_and_refuses_poetry() {
    let dir = unique("py-detect");
    let home = init_home(&dir);
    let uv = dir.join("uv");
    project(&uv, "");
    uv_lock(&uv, "");
    let checked = xqua(&home, &uv, &["lock", "--check", "--json"]);
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    assert_eq!(json_out(&checked)["data"]["ecosystem"], "python");

    let pylock = dir.join("pylock");
    project(&pylock, "");
    write(
        &pylock.join("pylock.toml"),
        "lock-version = \"1.0\"\n\n[[packages]]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    );
    let checked = xqua(&home, &pylock, &["lock", "--check", "--json"]);
    assert!(
        checked.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&checked.stdout),
        String::from_utf8_lossy(&checked.stderr)
    );
    assert_eq!(json_out(&checked)["data"]["ecosystem"], "python");

    let poetry = dir.join("poetry");
    project(&poetry, "");
    write(&poetry.join("poetry.lock"), "# poetry\n");
    let refused = xqua(&home, &poetry, &["lock", "--check", "--json"]);
    assert!(!refused.status.success());
    assert_eq!(
        json_out(&refused)["error"]["code"],
        "pypi.lockfile_unsupported"
    );
    write(&poetry.join("Pipfile.lock"), "{}\n");
    let pipfile = xqua(&home, &poetry, &["fetch", "--json"]);
    assert_eq!(
        json_out(&pipfile)["error"]["code"],
        "pypi.lockfile_unsupported"
    );
}

#[test]
fn fetch_rejects_bad_wheels_and_replays_offline() {
    let payload = b"def pad():\n    return 1\n";
    let good = wheel(payload, None);
    let good_sha = sha256_hex(&good);
    let mismatch = wheel(payload, None);
    let record_bad = wheel(payload, Some("aaaaaaaa"));
    let record_sha = sha256_hex(&record_bad);
    let slip = stored_zip(&[("../evil.py", b"pwned\n")]);
    let slip_sha = sha256_hex(&slip);
    let bomb_plain = vec![0u8; 1_200_000];
    let bomb = deflated_zip("leftpad/__init__.py", &bomb_plain);
    let bomb_sha = sha256_hex(&bomb);

    let dir = unique("py-fetch");
    let home = init_home(&dir);

    let ok_port = serve(good);
    let ok_ws = dir.join("ok");
    project(&ok_ws, "\"leftpad\"");
    lock_with_wheel(
        &ok_ws,
        &format!("http://127.0.0.1:{ok_port}/leftpad-1.0.0-py3-none-any.whl"),
        &good_sha,
    );
    let fetched = xqua(&home, &ok_ws, &["fetch", "--json"]);
    assert!(
        fetched.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&fetched.stdout),
        String::from_utf8_lossy(&fetched.stderr)
    );
    assert!(
        json_out(&fetched)["data"]["pypi_downloaded"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );
    let offline = xqua(&home, &ok_ws, &["fetch", "--offline", "--json"]);
    assert!(
        offline.status.success(),
        "{}",
        String::from_utf8_lossy(&offline.stderr)
    );
    assert_eq!(json_out(&offline)["data"]["pypi_downloaded"], 0);
    assert!(
        json_out(&offline)["data"]["pypi_cached"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );

    let bad_port = serve(mismatch);
    let bad_ws = dir.join("bad");
    project(&bad_ws, "\"leftpad\"");
    lock_with_wheel(
        &bad_ws,
        &format!("http://127.0.0.1:{bad_port}/leftpad-1.0.0-py3-none-any.whl"),
        &"ab".repeat(32),
    );
    let mismatch_out = xqua(&home, &bad_ws, &["fetch", "--json"]);
    assert_eq!(
        json_out(&mismatch_out)["error"]["code"],
        "pypi.checksum_mismatch"
    );

    let record_port = serve(record_bad);
    let record_ws = dir.join("record");
    project(&record_ws, "\"leftpad\"");
    lock_with_wheel(
        &record_ws,
        &format!("http://127.0.0.1:{record_port}/leftpad-1.0.0-py3-none-any.whl"),
        &record_sha,
    );
    let record_out = xqua(&home, &record_ws, &["fetch", "--json"]);
    assert_eq!(json_out(&record_out)["error"]["code"], "py.record_mismatch");

    let slip_port = serve(slip);
    let slip_ws = dir.join("slip");
    project(&slip_ws, "\"leftpad\"");
    lock_with_wheel(
        &slip_ws,
        &format!("http://127.0.0.1:{slip_port}/leftpad-1.0.0-py3-none-any.whl"),
        &slip_sha,
    );
    let slip_out = xqua(&home, &slip_ws, &["fetch", "--json"]);
    assert_eq!(
        json_out(&slip_out)["error"]["code"],
        "pypi.zip_unsafe_entry"
    );

    let bomb_port = serve(bomb);
    let bomb_ws = dir.join("bomb");
    project(&bomb_ws, "\"leftpad\"");
    lock_with_wheel(
        &bomb_ws,
        &format!("http://127.0.0.1:{bomb_port}/leftpad-1.0.0-py3-none-any.whl"),
        &bomb_sha,
    );
    let bomb_out = xqua(&home, &bomb_ws, &["fetch", "--json"]);
    assert_eq!(json_out(&bomb_out)["error"]["code"], "pypi.zip_too_large");
}

#[test]
fn commands_replay_clean_and_affected() {
    let dir = unique("py-run");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    project(&ws, "");
    uv_lock(&ws, "");
    let shim = install_shim(&dir);
    for tool in ["python", "ruff", "pyright", "pytest"] {
        adopt(&home, &ws, &shim, tool);
    }
    let flags = [
        "--eco",
        "python",
        "--json",
        "--sandbox",
        "off",
        "--read-patch",
        "off",
    ];
    for sub in ["lint", "test", "build"] {
        let mut args = vec![sub];
        args.extend_from_slice(&flags);
        let out = xqua(&home, &ws, &args);
        assert!(
            out.status.success(),
            "{sub} failed: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let body = json_out(&out);
        assert_eq!(body["data"]["ecosystem"], "python");
        assert_eq!(body["data"]["network"], false);
        assert!(
            !body["data"]["source_digest"]
                .as_str()
                .unwrap_or("")
                .is_empty()
        );
        assert!(!ws.join(".venv").exists());
    }
    let fmt = xqua(
        &home,
        &ws,
        &["fmt", "--eco", "python", "--json", "--sandbox", "off"],
    );
    assert!(
        fmt.status.success(),
        "fmt: {}\n{}",
        String::from_utf8_lossy(&fmt.stdout),
        String::from_utf8_lossy(&fmt.stderr)
    );
    let run = xqua(
        &home,
        &ws,
        &[
            "run",
            "--eco",
            "python",
            "--json",
            "--sandbox",
            "off",
            "--read-patch",
            "off",
            "--",
            "app.py",
        ],
    );
    assert!(
        run.status.success(),
        "run: {}\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );

    let first = xqua(
        &home,
        &ws,
        &[
            "check",
            "--eco",
            "python",
            "--json",
            "--sandbox",
            "off",
            "--read-patch",
            "off",
        ],
    );
    assert!(first.status.success());
    assert_eq!(json_out(&first)["data"]["replayed"], false);
    let second = xqua(
        &home,
        &ws,
        &[
            "check",
            "--eco",
            "python",
            "--json",
            "--sandbox",
            "off",
            "--read-patch",
            "off",
        ],
    );
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(json_out(&second)["data"]["replayed"], true);
    // The stamp of 0.10.3, whose passes may be wrong, is not replayed.
    let stamps = home
        .join("build/py/dirs")
        .join(json_out(&second)["data"]["buildkey"].as_str().unwrap());
    fs::rename(
        stamps.join(xqua_engine::REPLAY_STAMP_FILE),
        stamps.join("cli-replay.json"),
    )
    .unwrap();
    let mut args = vec!["check"];
    args.extend_from_slice(&flags);
    let upgraded = json_out(&xqua(&home, &ws, &args));
    assert_eq!(upgraded["data"]["exit"], 0, "{upgraded}");
    assert_eq!(upgraded["data"]["replayed"], false, "{upgraded}");
    let digest = json_out(&second)["data"]["source_digest"]
        .as_str()
        .unwrap()
        .to_string();
    write(&ws.join("app.py"), "def answer():\n    return 2\n");
    let edited = xqua(
        &home,
        &ws,
        &[
            "check",
            "--eco",
            "python",
            "--json",
            "--sandbox",
            "off",
            "--read-patch",
            "off",
        ],
    );
    assert!(edited.status.success());
    assert_eq!(json_out(&edited)["data"]["replayed"], false);
    assert_ne!(json_out(&edited)["data"]["source_digest"], digest);

    let buildkey = json_out(&edited)["data"]["buildkey"]
        .as_str()
        .unwrap()
        .to_string();
    let stamp = home
        .join("build/py/dirs")
        .join(&buildkey)
        .join(xqua_engine::REPLAY_STAMP_FILE);
    let mut stamp_body: serde_json::Value =
        serde_json::from_slice(&fs::read(&stamp).expect("stamp")).unwrap();
    stamp_body["read_patch_status"] = serde_json::json!("verified");
    stamp_body["read_patch_blob"] = serde_json::json!("not-a-blob");
    fs::write(&stamp, serde_json::to_vec(&stamp_body).unwrap()).unwrap();
    write(&ws.join("app.py"), "def answer():\n    return 2\n");
    let rejected = xqua(
        &home,
        &ws,
        &[
            "check",
            "--eco",
            "python",
            "--json",
            "--sandbox",
            "off",
            "--read-patch",
            "off",
        ],
    );
    assert!(rejected.status.success());
    assert_eq!(
        json_out(&rejected)["data"]["replayed"],
        false,
        "stale verified patch must not replay"
    );

    let cleaned = xqua(&home, &ws, &["clean", "--all", "--json"]);
    assert!(
        cleaned.status.success(),
        "{}",
        String::from_utf8_lossy(&cleaned.stderr)
    );
    let areas = &json_out(&cleaned)["data"]["areas"];
    assert!(areas.get("py_envs").is_some());
    assert!(areas.get("py_store").is_some());

    git(&ws, &["init"]);
    git(&ws, &["add", "-A"]);
    git(&ws, &["commit", "-m", "init"]);
    let indexed = xqua(&home, &ws, &["intel", "index", "--json"]);
    assert!(
        indexed.status.success(),
        "index: {}\n{}",
        String::from_utf8_lossy(&indexed.stdout),
        String::from_utf8_lossy(&indexed.stderr)
    );
    write(&ws.join("app.py"), "def answer():\n    return 3\n");
    let affected = xqua(
        &home,
        &ws,
        &[
            "check",
            "--eco",
            "python",
            "--affected",
            "--json",
            "--sandbox",
            "off",
            "--read-patch",
            "off",
        ],
    );
    assert!(
        affected.status.success(),
        "affected: {}\n{}",
        String::from_utf8_lossy(&affected.stdout),
        String::from_utf8_lossy(&affected.stderr)
    );
    assert_eq!(json_out(&affected)["data"]["ecosystem"], "python");
}

/// A source edit selects the Python tests, and their failure is reported.
#[cfg(unix)]
#[test]
fn test_affected_runs_tests_after_source_edit() {
    let dir = unique("py-affected-test");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    project(&ws, "");
    uv_lock(&ws, "");
    let shim = install_shim(&dir);
    for tool in ["python", "ruff", "pyright"] {
        adopt(&home, &ws, &shim, tool);
    }
    let pytest = install_shim(&dir.join("pytest"));
    write(
        &pytest,
        &format!(
            "#!/bin/sh\ncase \"$1\" in --version|-V) echo tool 1.0.0; exit 0 ;; esac\n\
             if grep -q 'return 9' '{}'; then exit 1; fi\nexit 0\n",
            ws.join("app.py").display()
        ),
    );
    adopt(&home, &ws, &pytest, "pytest");
    git(&ws, &["init"]);
    git(&ws, &["add", "-A"]);
    git(&ws, &["commit", "-m", "init"]);
    let args = [
        "test",
        "--eco",
        "python",
        "--affected",
        "--json",
        "--sandbox",
        "off",
        "--read-patch",
        "off",
    ];
    let clean = xqua(&home, &ws, &args);
    assert!(clean.status.success());
    assert_eq!(json_out(&clean)["data"]["skipped"], "affected");
    assert!(json_out(&clean)["data"].get("affected_empty").is_none());

    write(&ws.join(".github/ci.yml"), "name: ci\n");
    let empty = xqua(&home, &ws, &args);
    assert!(empty.status.success());
    let body = json_out(&empty);
    assert_eq!(body["data"]["skipped"], "affected", "{body}");
    assert_eq!(body["data"]["affected_empty"], true, "{body}");
    assert_eq!(body["data"]["changed_files"], 1, "{body}");

    write(&ws.join("app.py"), "def answer():\n    return 9\n");
    let edited = xqua(&home, &ws, &args);
    let body = json_out(&edited);
    assert!(body["data"].get("skipped").is_none(), "{body}");
    assert!(!edited.status.success(), "{body}");
}

/// A second command waits for the first as `XQUA_LOCK_WAIT` says, and one that the tests
/// start does not wait for them.
#[cfg(unix)]
#[test]
fn test_second_command_waits_as_told() {
    let dir = unique("py-wait");
    let (home, ws, ctl) = (init_home(&dir), dir.join("ws"), dir.join("ctl"));
    project(&ws, "");
    uv_lock(&ws, "");
    let shim = install_shim(&dir);
    for tool in ["python", "ruff", "pyright"] {
        adopt(&home, &ws, &shim, tool);
    }
    let pytest = install_shim(&dir.join("pytest"));
    let version = "#!/bin/sh\ncase \"$1\" in --version|-V) echo tool 1.0.0; exit 0 ;; esac\n";
    let hold = common::hold_as_suite(&home, &ws, &ctl, "python");
    write(&pytest, &format!("{version}{hold}"));
    adopt(&home, &ws, &pytest, "pytest");
    git(&ws, &["init"]);
    git(&ws, &["add", "-A"]);
    git(&ws, &["commit", "-m", "init"]);
    common::second_command_waits_as_told(&home, &ws, &ctl, "python");
}

/// Tests never see what an earlier run left in `TMPDIR`, and are not blocked by it
/// when it cannot be removed.
#[cfg(unix)]
#[test]
fn test_runs_start_with_an_empty_temp_dir() {
    let dir = unique("py-temp");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    project(&ws, "");
    uv_lock(&ws, "");
    let shim = install_shim(&dir);
    for tool in ["python", "ruff", "pyright"] {
        adopt(&home, &ws, &shim, tool);
    }
    let pytest = install_shim(&dir.join("pytest"));
    write(
        &pytest,
        &format!(
            "#!/bin/sh\ncase \"$1\" in --version|-V) echo tool 1.0.0; exit 0 ;; esac\n\
             [ -z \"$(ls \"$TMPDIR\")\" ] || exit 1\n{} || exit 1\n",
            xqua_test_support::deep_tree("555")
        ),
    );
    adopt(&home, &ws, &pytest, "pytest");
    git(&ws, &["init"]);
    git(&ws, &["add", "-A"]);
    git(&ws, &["commit", "-m", "init"]);
    for body in ["A = 1\n", "A = 2\n"] {
        write(&ws.join("app.py"), body);
        let run = xqua(&home, &ws, &["test", "--eco", "python", "--json"]);
        let out = json_out(&run);
        assert!(run.status.success(), "{out}");
        assert_eq!(out["data"]["replayed"], false, "{out}");
    }
    xqua_test_support::unlock(&home.join("build"));
}

#[test]
fn fmt_check_passes_check_and_does_not_mutate() {
    let dir = unique("py-fmt-check");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    project(&ws, "");
    uv_lock(&ws, "");
    let source = fs::read_to_string(ws.join("app.py")).expect("source");
    let log = dir.join("argv.log");
    let victim = ws.join("app.py");
    let shim = dir.join(shim_name());
    let log_s = log.display().to_string().replace('\'', "");
    let victim_s = victim.display().to_string().replace('\'', "");
    let body = if cfg!(windows) {
        format!(
            "@echo off\r\nif \"%1\"==\"--version\" echo tool 1.0.0 & exit /b 0\r\nif \"%1\"==\"-V\" echo tool 1.0.0 & exit /b 0\r\necho %*> \"{log_s}\"\r\necho %*| find \"--check\" >nul\r\nif not errorlevel 1 exit /b 0\r\necho mutated> \"{victim_s}\"\r\nexit /b 0\r\n"
        )
    } else {
        format!(
            "#!/bin/sh\ncase \"$1\" in --version|-V) echo tool 1.0.0; exit 0 ;; esac\nprintf '%s\\n' \"$@\" > '{log_s}'\nfor arg in \"$@\"; do\n  if [ \"$arg\" = \"--check\" ]; then exit 0; fi\ndone\nprintf 'mutated\\n' > '{victim_s}'\nexit 0\n"
        )
    };
    write(&shim, &body);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&shim).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&shim, perms).unwrap();
    }
    let plain = install_shim(&dir.join("plain"));
    adopt(&home, &ws, &plain, "python");
    adopt(&home, &ws, &shim, "ruff");
    let fmt = xqua(
        &home,
        &ws,
        &[
            "fmt",
            "--eco",
            "python",
            "--check",
            "--json",
            "--sandbox",
            "off",
        ],
    );
    assert!(
        fmt.status.success(),
        "fmt --check: {}\n{}",
        String::from_utf8_lossy(&fmt.stdout),
        String::from_utf8_lossy(&fmt.stderr)
    );
    let body = json_out(&fmt);
    let argv = body["data"]["argv"]
        .as_array()
        .expect("argv")
        .iter()
        .filter_map(|v| v.as_str())
        .collect::<Vec<_>>();
    assert!(argv.contains(&"--check"), "argv missing --check: {argv:?}");
    let recorded = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        recorded.split_whitespace().any(|arg| arg == "--check"),
        "shim argv missing --check: {recorded:?}"
    );
    assert_eq!(fs::read_to_string(&victim).expect("victim"), source);
}

#[test]
fn mcp_tools_list_stays_within_byte_budget() {
    let dir = unique("py-mcp");
    let home = init_home(&dir);
    let mut child = command(&home, &dir)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("mcp");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = std::io::BufReader::new(child.stdout.take().unwrap());
    let init = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2025-03-26"}
    });
    writeln!(stdin, "{init}").unwrap();
    let mut line = String::new();
    std::io::BufRead::read_line(&mut stdout, &mut line).unwrap();
    writeln!(
        stdin,
        "{}",
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    )
    .unwrap();
    let list = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list"
    });
    writeln!(stdin, "{list}").unwrap();
    line.clear();
    std::io::BufRead::read_line(&mut stdout, &mut line).unwrap();
    assert!(
        line.len() <= 8_192,
        "tools/list exceeded 8192 bytes: {}",
        line.len()
    );
    assert!(line.contains("python"), "eco enum must list python: {line}");
    drop(stdin);
    let _ = child.wait();
}
