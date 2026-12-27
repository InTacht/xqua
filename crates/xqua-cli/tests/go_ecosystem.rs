//! Go ecosystem CLI: lock detection, module proxy fetch, replay, and fmt --check.

use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};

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

fn set_proxy(home: &Path, port: u16) {
    fs::write(
        home.join("config.toml"),
        format!(
            "[jobs]\ncpu = 2\nmem_bytes = 1073741824\nmem_per_job = 268435456\n\n\
             [gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n\n[daemon]\nenabled = false\n\n\
             [registry.go]\ndefault_url = \"http://127.0.0.1:{port}\"\n\
             allowed_hosts = [\"proxy.golang.org\"]\n"
        ),
    )
    .expect("proxy config");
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

fn shim_name() -> &'static str {
    if cfg!(windows) { "tool.cmd" } else { "tool.sh" }
}

fn install_bytes(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    write(&path, body);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
    }
    path
}

fn go_shim_bytes() -> String {
    if cfg!(windows) {
        "@echo off\r\nif \"%1\"==\"env\" (\r\n  echo go1.22.5\r\n  echo windows\r\n  echo amd64\r\n  exit /b 0\r\n)\r\nif \"%1\"==\"version\" (\r\n  echo go version go1.22.5 windows/amd64\r\n  exit /b 0\r\n)\r\nexit /b 0\r\n".to_string()
    } else {
        "#!/bin/sh\nif [ \"$1\" = \"env\" ]; then\n  printf '%s\\n' go1.22.5 linux amd64\n  exit 0\nfi\nif [ \"$1\" = \"version\" ]; then\n  echo go version go1.22.5 linux/amd64\n  exit 0\nfi\nexit 0\n".to_string()
    }
}

fn plain_shim_bytes() -> &'static str {
    if cfg!(windows) {
        "@echo off\r\nif \"%1\"==\"--version\" echo tool 1.0.0\r\nif \"%1\"==\"-V\" echo tool 1.0.0\r\nexit /b 0\r\n"
    } else {
        "#!/bin/sh\ncase \"$1\" in --version|-V) echo tool 1.0.0 ;; esac\nexit 0\n"
    }
}

fn adopt(home: &Path, ws: &Path, shim: &Path, tool: &str) {
    let out = xqua(
        home,
        ws,
        &[
            "toolchain",
            "resolve",
            "--go",
            "--tool",
            tool,
            "--path",
            shim.to_str().expect("utf8"),
            "--version",
            "1.22.5",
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

fn module(ws: &Path, require: &str) {
    write(
        &ws.join("go.mod"),
        &format!("module example.com/app\n\ngo 1.22.0\n{require}"),
    );
    write(&ws.join("main.go"), "package main\n\nfunc main() {}\n");
    write(
        &ws.join("pkg/embed/embed.go"),
        "package embed\n\nimport _ \"embed\"\n\n//go:embed asset.txt\nvar asset string\n",
    );
    write(&ws.join("pkg/embed/asset.txt"), "hello\n");
    write(
        &ws.join("pkg/use/use.go"),
        "package use\n\nimport _ \"example.com/app/pkg/embed\"\n",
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
    let cd_offset = u32::try_from(local.len()).unwrap();
    let cd_size = u32::try_from(central.len()).unwrap();
    let mut out = local;
    out.extend_from_slice(&central);
    push_u32(&mut out, 0x0605_4b50);
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    push_u16(&mut out, files.len() as u16);
    push_u16(&mut out, files.len() as u16);
    push_u32(&mut out, cd_size);
    push_u32(&mut out, cd_offset);
    push_u16(&mut out, 0);
    out
}

fn module_zip(version: &str, mod_bytes: &[u8], go_bytes: &[u8]) -> Vec<u8> {
    let mod_name = format!("example.com/Azure/mod@{version}/go.mod");
    let go_name = format!("example.com/Azure/mod@{version}/mod.go");
    stored_zip(&[(&mod_name, mod_bytes), (&go_name, go_bytes)])
}

fn sum_file(version: &str, zip_h1: &str, mod_h1: &str) -> String {
    format!(
        "example.com/Azure/mod {version} {zip_h1}\n\
         example.com/Azure/mod {version}/go.mod {mod_h1}\n"
    )
}

fn serve_proxy(
    good_zip: Vec<u8>,
    bad_zip: Vec<u8>,
    mod_bytes: Vec<u8>,
) -> (u16, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for _ in 0..48 {
            let Ok((mut sock, _)) = listener.accept() else {
                break;
            };
            let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req.split_whitespace().nth(1).unwrap_or("").to_string();
            log.lock().expect("log").push(path.clone());
            let version = path
                .rsplit("@v/")
                .next()
                .unwrap_or("")
                .trim_end_matches(".info")
                .trim_end_matches(".mod")
                .trim_end_matches(".zip");
            let body = if path.ends_with(".info") {
                format!("{{\"Version\":\"{version}\"}}\n").into_bytes()
            } else if path.ends_with(".mod") {
                mod_bytes.clone()
            } else if path.ends_with(".zip") && version == "v1.0.1" {
                bad_zip.clone()
            } else if path.ends_with(".zip") {
                good_zip.clone()
            } else {
                Vec::new()
            };
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(header.as_bytes());
            let _ = sock.write_all(&body);
        }
    });
    (port, seen)
}

#[test]
fn detects_go_mod_and_go_work_and_refuses_legacy_locks() {
    let dir = unique("go-detect");
    let home = init_home(&dir);
    let gomod = dir.join("mod");
    module(&gomod, "");
    let mod_bytes = b"module example.com/Azure/mod\n";
    let h1 = xqua_eco_go::compute_go_mod_h1(mod_bytes);
    write(
        &gomod.join("go.sum"),
        &format!("example.com/Azure/mod v1.0.0/go.mod {}\n", h1.as_str()),
    );
    let checked = xqua(&home, &gomod, &["lock", "--check", "--json"]);
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    assert_eq!(json_out(&checked)["data"]["ecosystem"], "go");

    let work = dir.join("work");
    write(&work.join("go.work"), "go 1.22\n\nuse ./app\n");
    write(
        &work.join("app/go.mod"),
        "module example.com/app\n\ngo 1.22.0\n",
    );
    write(&work.join("go.work.sum"), "");
    let checked = xqua(&home, &work, &["lock", "--check", "--json"]);
    assert!(
        checked.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&checked.stdout),
        String::from_utf8_lossy(&checked.stderr)
    );
    assert_eq!(json_out(&checked)["data"]["ecosystem"], "go");

    let dep = dir.join("dep");
    write(&dep.join("Gopkg.lock"), "# dep\n");
    let refused = xqua(&home, &dep, &["lock", "--check", "--json"]);
    assert!(!refused.status.success());
    assert_eq!(
        json_out(&refused)["error"]["code"],
        "go.lockfile_unsupported"
    );
    let glide = dir.join("glide");
    write(&glide.join("glide.lock"), "# glide\n");
    let glide_out = xqua(&home, &glide, &["fetch", "--json"]);
    assert_eq!(
        json_out(&glide_out)["error"]["code"],
        "go.lockfile_unsupported"
    );
}

#[test]
fn fetch_rejects_hash_mismatches_and_replays_offline() {
    let mod_bytes = b"module example.com/Azure/mod\n".to_vec();
    let good_go = b"package mod\n";
    let bad_go = b"package mod\n\nfunc extra() {}\n";
    let good_zip = module_zip("v1.0.0", &mod_bytes, good_go);
    let bad_zip = module_zip("v1.0.1", &mod_bytes, bad_go);
    let good_files: &[(&str, &[u8])] = &[("go.mod", &mod_bytes), ("mod.go", good_go)];
    let bad_files: &[(&str, &[u8])] = &[("go.mod", &mod_bytes), ("mod.go", bad_go)];
    let good_zip_h1 =
        xqua_eco_go::compute_go_dirhash_h1("example.com/Azure/mod", "v1.0.0", good_files)
            .expect("zip h1")
            .as_str()
            .to_string();
    let _ = bad_files;
    let mod_h1 = xqua_eco_go::compute_go_mod_h1(&mod_bytes)
        .as_str()
        .to_string();
    let other_h1 = xqua_eco_go::compute_go_mod_h1(b"module other.example/mod\n")
        .as_str()
        .to_string();
    let (port, seen) = serve_proxy(good_zip, bad_zip, mod_bytes);
    let dir = unique("go-fetch");
    let home = init_home(&dir);
    set_proxy(&home, port);

    let ok = dir.join("ok");
    module(&ok, "\nrequire example.com/Azure/mod v1.0.0\n");
    write(
        &ok.join("go.sum"),
        &sum_file("v1.0.0", &good_zip_h1, &mod_h1),
    );
    let fetched = xqua(&home, &ok, &["fetch", "--json"]);
    assert!(
        fetched.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&fetched.stdout),
        String::from_utf8_lossy(&fetched.stderr)
    );
    assert!(
        json_out(&fetched)["data"]["go_downloaded"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );
    let paths = seen.lock().expect("seen").clone();
    assert!(
        paths
            .iter()
            .any(|path| path.contains("example.com/!azure/mod/@v/v1.0.0.zip")),
        "proxy path was not escaped: {paths:?}"
    );
    assert!(!ok.join("vendor").exists());
    let offline = xqua(&home, &ok, &["fetch", "--offline", "--json"]);
    assert!(
        offline.status.success(),
        "{}",
        String::from_utf8_lossy(&offline.stderr)
    );
    assert_eq!(json_out(&offline)["data"]["go_downloaded"], 0);
    assert!(
        json_out(&offline)["data"]["go_cached"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );

    let zip_bad = dir.join("zip");
    module(&zip_bad, "\nrequire example.com/Azure/mod v1.0.1\n");
    write(
        &zip_bad.join("go.sum"),
        &sum_file("v1.0.1", &good_zip_h1, &mod_h1),
    );
    let mismatch = xqua(&home, &zip_bad, &["fetch", "--json"]);
    assert_eq!(json_out(&mismatch)["error"]["code"], "go.sum_mismatch");

    let mod_bad = dir.join("modhash");
    module(&mod_bad, "\nrequire example.com/Azure/mod v1.0.2\n");
    let zip_for_mod = xqua_eco_go::compute_go_dirhash_h1(
        "example.com/Azure/mod",
        "v1.0.2",
        &[
            ("go.mod", b"module example.com/Azure/mod\n"),
            ("mod.go", good_go),
        ],
    )
    .expect("v1.0.2 zip")
    .as_str()
    .to_string();
    write(
        &mod_bad.join("go.sum"),
        &sum_file("v1.0.2", &zip_for_mod, &other_h1),
    );
    let before = seen.lock().expect("seen").len();
    let mod_out = xqua(&home, &mod_bad, &["fetch", "--json"]);
    assert_eq!(json_out(&mod_out)["error"]["code"], "go.sum_mismatch");
    let after = seen.lock().expect("seen").clone();
    let fresh = &after[before..];
    assert!(fresh.iter().any(|path| path.contains("v1.0.2.mod")));
    assert!(
        fresh.iter().all(|path| !path.ends_with("v1.0.2.zip")),
        "mod mismatch must not download the zip: {fresh:?}"
    );
}

/// A Rust workspace whose nested `go.mod` and `uv.lock` are test data (as in
/// bat) is only Rust. With a `[go]` table the nested module is fetched.
#[test]
fn nested_test_data_does_not_add_an_ecosystem() {
    let dir = unique("go-nested-data");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    write(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(&ws.join("src/lib.rs"), "");
    write(
        &ws.join("Cargo.lock"),
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
    );
    let go_sum = ws.join("tests/data/go/go.sum");
    write(
        &ws.join("tests/data/go/go.mod"),
        "module example.com/data\n\ngo 1.22.0\n",
    );
    write(&go_sum, "not a sum file\n");
    write(
        &ws.join("tests/data/py/pyproject.toml"),
        "[project]\nname = \"data\"\nversion = \"0.1.0\"\n",
    );
    write(&ws.join("tests/data/py/uv.lock"), "not a lock\n");
    write(&ws.join("tests/data/js/package.json"), "{}\n");
    for args in [&["fetch", "--json"][..], &["lock", "--check", "--json"]] {
        let out = xqua(&home, &ws, args);
        assert!(
            out.status.success(),
            "{args:?}: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    write(&ws.join("xqua.toml"), "schema = 1\n\n[go]\ncgo = false\n");
    let mod_h1 = xqua_eco_go::compute_go_mod_h1(b"module example.com/dep\n");
    write(
        &go_sum,
        &format!("example.com/dep v1.0.0/go.mod {}\n", mod_h1.as_str()),
    );
    let out = xqua(&home, &ws, &["fetch", "--json"]);
    assert!(
        out.status.success(),
        "nested module: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    // The step reads the nested module: its requirement is looked for.
    write(
        &ws.join("tests/data/go/go.mod"),
        "module example.com/data\n\ngo 1.22.0\n\nrequire example.com/dep v1.0.0\n",
    );
    let out = xqua(&home, &ws, &["fetch", "--offline", "--json"]);
    let code = json_out(&out)["error"]["code"].clone();
    assert!(code.is_string() && code != "eco.not_workspace", "{code}");
}

#[test]
fn commands_replay_clean_and_affected() {
    let dir = unique("go-run");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    module(&ws, "");
    let tools = dir.join("tools");
    let go_bin = install_bytes(&tools, shim_name(), &go_shim_bytes());
    let gofmt = install_bytes(&tools.join("fmt"), shim_name(), plain_shim_bytes());
    adopt(&home, &ws, &go_bin, "go");
    adopt(&home, &ws, &gofmt, "gofmt");
    let flags = [
        "--eco",
        "go",
        "--json",
        "--sandbox",
        "off",
        "--read-patch",
        "off",
    ];
    for sub in ["check", "lint", "test", "build"] {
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
        assert_eq!(body["data"]["ecosystem"], "go");
        assert_eq!(body["data"]["network"], false);
        if sub == "check" {
            assert_eq!(body["data"]["replayed"], false);
        }
        assert!(
            !body["data"]["source_digest"]
                .as_str()
                .unwrap_or("")
                .is_empty()
        );
        assert!(!ws.join("vendor").exists());
    }
    let fmt = xqua(
        &home,
        &ws,
        &["fmt", "--eco", "go", "--json", "--sandbox", "off"],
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
            "go",
            "--json",
            "--sandbox",
            "off",
            "--read-patch",
            "off",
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
            "go",
            "--json",
            "--sandbox",
            "off",
            "--read-patch",
            "off",
        ],
    );
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(json_out(&first)["data"]["replayed"], true);
    let second = xqua(
        &home,
        &ws,
        &[
            "check",
            "--eco",
            "go",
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
        .join("build/go/dirs")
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
    write(
        &ws.join("main.go"),
        "package main\n\nfunc main() { println(1) }\n",
    );
    let edited = xqua(
        &home,
        &ws,
        &[
            "check",
            "--eco",
            "go",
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
        .join("build/go/dirs")
        .join(&buildkey)
        .join(xqua_engine::REPLAY_STAMP_FILE);
    let mut stamp_body: serde_json::Value =
        serde_json::from_slice(&fs::read(&stamp).expect("stamp")).unwrap();
    assert!(stamp_body.get("source_digest").is_some());
    stamp_body["read_patch_status"] = serde_json::json!("verified");
    stamp_body["read_patch_blob"] = serde_json::json!("not-a-blob");
    fs::write(&stamp, serde_json::to_vec(&stamp_body).unwrap()).unwrap();
    let rejected = xqua(
        &home,
        &ws,
        &[
            "check",
            "--eco",
            "go",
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
    assert!(areas.get("go_modcache").is_some());
    assert!(areas.get("go_store").is_some());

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
    assert_eq!(json_out(&indexed)["data"]["schema"], 5);
    write(&ws.join("pkg/embed/asset.txt"), "changed\n");
    let impact = xqua(&home, &ws, &["intel", "impact", "--json"]);
    assert!(
        impact.status.success(),
        "impact: {}\n{}",
        String::from_utf8_lossy(&impact.stdout),
        String::from_utf8_lossy(&impact.stderr)
    );
    let impact_body = json_out(&impact);
    let packages = impact_body["data"]["affected_packages"].to_string();
    assert!(
        packages.contains("example.com/app/pkg/embed"),
        "embed package missing: {packages}"
    );
    assert!(
        packages.contains("example.com/app/pkg/use"),
        "reverse import missing: {packages}"
    );
    let affected = xqua(
        &home,
        &ws,
        &[
            "check",
            "--eco",
            "go",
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
    assert_eq!(json_out(&affected)["data"]["ecosystem"], "go");
    assert!(json_out(&affected)["data"].get("skipped").is_none());
}

/// A source edit selects the Go tests, and their failure is reported.
#[cfg(unix)]
#[test]
fn test_affected_runs_tests_after_source_edit() {
    let dir = unique("go-affected-test");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    module(&ws, "");
    let shim = go_shim_bytes().replace(
        "exit 0\nfi\nexit 0\n",
        &format!(
            "exit 0\nfi\nif [ \"$1\" = \"test\" ] && grep -q broken '{}'; then exit 1; fi\nexit 0\n",
            ws.join("main.go").display()
        ),
    );
    assert!(shim.contains("grep"));
    let go_bin = install_bytes(&dir.join("tools"), shim_name(), &shim);
    adopt(&home, &ws, &go_bin, "go");
    git(&ws, &["init"]);
    git(&ws, &["add", "-A"]);
    git(&ws, &["commit", "-m", "init"]);
    let args = [
        "test",
        "--eco",
        "go",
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

    write(
        &ws.join("main.go"),
        "package main\n\nfunc broken() {}\n\nfunc main() {}\n",
    );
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
    let dir = unique("go-wait");
    let (home, ws, ctl) = (init_home(&dir), dir.join("ws"), dir.join("ctl"));
    module(&ws, "");
    let hold = common::hold_as_suite(&home, &ws, &ctl, "go");
    let test = format!("exit 0\nfi\nif [ \"$1\" = \"test\" ]; then\n{hold}fi\nexit 0\n");
    let shim = go_shim_bytes().replace("exit 0\nfi\nexit 0\n", &test);
    // The module cache is new, so the first command keeps its lock too.
    let go_bin = install_bytes(&dir.join("tools"), shim_name(), &shim);
    adopt(&home, &ws, &go_bin, "go");
    git(&ws, &["init"]);
    git(&ws, &["add", "-A"]);
    git(&ws, &["commit", "-m", "init"]);
    common::second_command_waits_as_told(&home, &ws, &ctl, "go");
}

/// Tests never see what an earlier run left in `TMPDIR`, and are not blocked by it
/// when it cannot be removed.
#[cfg(unix)]
#[test]
fn test_runs_start_with_an_empty_temp_dir() {
    let dir = unique("go-temp");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    module(&ws, "");
    let shim = go_shim_bytes().replace(
        "exit 0\nfi\nexit 0\n",
        &format!(
            "exit 0\nfi\nif [ \"$1\" = \"test\" ]; then\n[ -z \"$(ls \"$TMPDIR\")\" ] || exit 1\n{} || exit 1\nfi\nexit 0\n",
            xqua_test_support::deep_tree("555")
        ),
    );
    assert!(shim.contains("TMPDIR"));
    let go_bin = install_bytes(&dir.join("tools"), shim_name(), &shim);
    adopt(&home, &ws, &go_bin, "go");
    git(&ws, &["init"]);
    git(&ws, &["add", "-A"]);
    git(&ws, &["commit", "-m", "init"]);
    for body in [
        "package main\n\nfunc main() {}\n",
        "package main\n\nfunc a() {}\n\nfunc main() {}\n",
    ] {
        write(&ws.join("main.go"), body);
        let run = xqua(&home, &ws, &["test", "--eco", "go", "--json"]);
        let out = json_out(&run);
        assert!(run.status.success(), "{out}");
        assert_eq!(out["data"]["replayed"], false, "{out}");
    }
    xqua_test_support::unlock(&home.join("build"));
}

#[test]
fn fmt_check_passes_list_and_does_not_mutate() {
    let dir = unique("go-fmt-check");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    module(&ws, "");
    let source = fs::read_to_string(ws.join("main.go")).expect("source");
    let log = dir.join("argv.log");
    let victim = ws.join("main.go");
    let log_s = log.display().to_string().replace('\'', "");
    let victim_s = victim.display().to_string().replace('\'', "");
    let body = if cfg!(windows) {
        format!(
            "@echo off\r\nif \"%1\"==\"--version\" echo tool 1.0.0 & exit /b 0\r\necho %*> \"{log_s}\"\r\necho %*| find \"-l\" >nul\r\nif not errorlevel 1 exit /b 0\r\necho mutated> \"{victim_s}\"\r\nexit /b 0\r\n"
        )
    } else {
        format!(
            "#!/bin/sh\ncase \"$1\" in --version|-V) echo tool 1.0.0; exit 0 ;; esac\nprintf '%s\\n' \"$@\" > '{log_s}'\nfor arg in \"$@\"; do\n  if [ \"$arg\" = \"-l\" ]; then exit 0; fi\ndone\nprintf 'mutated\\n' > '{victim_s}'\nexit 0\n"
        )
    };
    let gofmt = install_bytes(&dir, shim_name(), &body);
    let go_bin = install_bytes(&dir.join("go"), shim_name(), &go_shim_bytes());
    adopt(&home, &ws, &go_bin, "go");
    adopt(&home, &ws, &gofmt, "gofmt");
    let fmt = xqua(
        &home,
        &ws,
        &[
            "fmt",
            "--eco",
            "go",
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
    assert!(argv.contains(&"-l"), "argv missing -l: {argv:?}");
    assert!(!argv.contains(&"-w"), "argv rewrote with -w: {argv:?}");
    let recorded = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        recorded.split_whitespace().any(|arg| arg == "-l"),
        "shim argv missing -l: {recorded:?}"
    );
    assert_eq!(fs::read_to_string(&victim).expect("victim"), source);
}

/// `go` shim for `xqua fix --eco go`. The hermetic env sets no `PATH`, so it
/// uses shell builtins only. `go vet` fails once `main.go` is formatted while
/// the worktree holds `VET_FAIL`.
#[cfg(target_os = "linux")]
const GO_FIX_SHIM: &str = r#"#!/bin/sh
has() { while IFS= read -r line; do case "$line" in *"$2"*) return 0 ;; esac; done < "$1"; return 1; }
case "$1" in
  env) printf '%s\n' go1.22.5 linux amd64; exit 0 ;;
  version) echo go version go1.22.5 linux/amd64; exit 0 ;;
  vet)
    if [ -f VET_FAIL ] && has main.go 'func main() {}'; then
      echo 'main.go:3:1: vet regression' >&2
      exit 1
    fi
    exit 0 ;;
esac
exit 0
"#;

/// `gofmt` shim: tries to write into the worktree, then prints a `main.go`
/// diff only for a clean `-d` argv (no `-w`, `testdata/`, or protected `gen/`).
#[cfg(target_os = "linux")]
const GOFMT_FIX_SHIM: &str = r#"#!/bin/sh
has() { while IFS= read -r line; do case "$line" in *"$2"*) return 0 ;; esac; done < "$1"; return 1; }
case "$1" in --version|-V) echo tool 1.0.0; exit 0 ;; esac
(: > ro-probe) 2>/dev/null
diff=0
for arg in "$@"; do
  case "$arg" in
    -d) diff=1 ;;
    -w|testdata/*|*/testdata/*|gen/*) exit 2 ;;
  esac
done
[ "$diff" = 1 ] || exit 2
for arg in "$@"; do
  if [ "$arg" = main.go ] && has main.go 'main()  {}'; then
    printf '%s\n' 'diff main.go.orig main.go' '--- main.go.orig' '+++ main.go' '@@ -1,3 +1,3 @@' ' package main' ' ' '-func main()  {}' '+func main() {}'
  fi
done
exit 0
"#;

#[cfg(target_os = "linux")]
#[test]
fn test_go_gofmt_fix_readonly_worktree_protected_and_vet_rollback() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let dir = unique("go-fix");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    module(&ws, "");
    let unformatted = "package main\n\nfunc main()  {}\n";
    let protected = "package gen\n\nfunc G()  {}\n";
    let fixture = "package bad\nfunc {\n";
    write(&ws.join("main.go"), unformatted);
    fs::set_permissions(ws.join("main.go"), fs::Permissions::from_mode(0o640)).unwrap();
    write(&ws.join("gen/gen.go"), protected);
    write(&ws.join("testdata/bad.go"), fixture);
    write(
        &ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"gofix\"\nmembers = []\n\n[scope]\nprotected = [\"gen/**\"]\n",
    );
    git(&ws, &["init", "-q", "-b", "main"]);
    let tools = dir.join("tools");
    let go_bin = install_bytes(&tools.join("go"), "go.sh", GO_FIX_SHIM);
    let gofmt = install_bytes(&tools.join("fmt"), "gofmt.sh", GOFMT_FIX_SHIM);
    adopt(&home, &ws, &go_bin, "go");
    adopt(&home, &ws, &gofmt, "gofmt");

    let stamp = |rel: &str| {
        let meta = fs::metadata(ws.join(rel)).expect(rel);
        (meta.ino(), meta.mtime(), meta.mtime_nsec())
    };
    let protected_stamp = stamp("gen/gen.go");
    let fixture_stamp = stamp("testdata/bad.go");
    let fix = |extra: &[&str]| {
        let mut argv = vec![
            "fix",
            "--machine-applicable",
            "--eco",
            "go",
            "--sandbox",
            "require",
            "--json",
        ];
        argv.extend_from_slice(extra);
        let out = xqua(&home, &ws, &argv);
        let body = json_out(&out);
        assert!(
            !ws.join("ro-probe").exists(),
            "gofmt wrote into the read-only worktree"
        );
        assert_eq!(
            stamp("gen/gen.go"),
            protected_stamp,
            "protected file touched"
        );
        assert_eq!(stamp("testdata/bad.go"), fixture_stamp, "testdata touched");
        (out.status.code(), body["data"].clone())
    };

    let (code, dry) = fix(&["--dry-run"]);
    assert_eq!(code, Some(0), "{dry}");
    assert_eq!(dry["ecosystem"], "go", "{dry}");
    assert_eq!(
        dry["planned_files"],
        serde_json::json!(["main.go"]),
        "gofmt argv must be -d without -w, testdata, or protected files: {dry}"
    );
    assert!(dry["skipped_protected"].as_u64().unwrap() >= 1, "{dry}");
    assert_eq!(dry["files_modified"], serde_json::json!([]));
    assert_eq!(fs::read_to_string(ws.join("main.go")).unwrap(), unformatted);

    write(&ws.join("VET_FAIL"), "");
    let (code, rolled) = fix(&[]);
    assert_eq!(code, Some(2), "{rolled}");
    assert_eq!(rolled["rolled_back"], true, "{rolled}");
    assert_eq!(rolled["error_code"], "fix.rolled_back", "{rolled}");
    assert_eq!(
        rolled["rollback_reason"], "fix_introduced_errors",
        "{rolled}"
    );
    assert_eq!(rolled["pre_errors"], 0, "{rolled}");
    assert!(rolled["post_errors"].as_u64().unwrap() >= 1, "{rolled}");
    assert_eq!(rolled["files_modified"], serde_json::json!([]));
    assert_eq!(fs::read_to_string(ws.join("main.go")).unwrap(), unformatted);
    assert_eq!(
        fs::metadata(ws.join("main.go")).unwrap().mode() & 0o777,
        0o640,
        "rollback must keep unix mode"
    );

    fs::remove_file(ws.join("VET_FAIL")).unwrap();
    let main_ino = stamp("main.go").0;
    let (code, applied) = fix(&[]);
    assert_eq!(code, Some(0), "{applied}");
    assert_eq!(applied["rolled_back"], false, "{applied}");
    assert_eq!(applied["files_modified"], serde_json::json!(["main.go"]));
    assert!(
        applied["skipped_protected"].as_u64().unwrap() >= 1,
        "{applied}"
    );
    assert_eq!(
        fs::read_to_string(ws.join("main.go")).unwrap(),
        "package main\n\nfunc main() {}\n"
    );
    let formatted = fs::metadata(ws.join("main.go")).unwrap();
    assert_eq!(formatted.mode() & 0o777, 0o640);
    assert_ne!(
        formatted.ino(),
        main_ino,
        "apply goes through atomic rename"
    );
    assert_eq!(
        fs::read_to_string(ws.join("gen/gen.go")).unwrap(),
        protected
    );
    assert_eq!(
        fs::read_to_string(ws.join("testdata/bad.go")).unwrap(),
        fixture
    );
}

#[test]
fn mcp_tools_list_stays_within_byte_budget() {
    let dir = unique("go-mcp");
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
    writeln!(
        stdin,
        "{}",
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    )
    .unwrap();
    line.clear();
    std::io::BufRead::read_line(&mut stdout, &mut line).unwrap();
    assert!(
        line.len() <= 8_192,
        "tools/list exceeded 8192 bytes: {}",
        line.len()
    );
    assert!(line.contains("\"go\""), "eco enum must list go: {line}");
    drop(stdin);
    let _ = child.wait();
}
