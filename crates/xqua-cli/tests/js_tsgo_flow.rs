//! Loopback npm adoption of `tsgo`, then an offline sandboxed `xqua check`.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    thread,
    time::Duration,
};

use flate2::{Compression, write::GzEncoder};
use serde_json::{Value, json};
use sha2::{Digest, Sha512};
use tar::{Builder, Header};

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

fn xqua(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .current_dir(cwd)
        .args(args)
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
        .env_remove("RUSTC")
        .output()
        .expect("run xqua")
}

fn json_out(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn sri_sha512(bytes: &[u8]) -> String {
    format!("sha512-{}", base64_encode(&Sha512::digest(bytes)))
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn encode_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char);
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn tsgo_package() -> (&'static str, &'static str) {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => ("@typescript/typescript-linux-x64", "lib/tsc"),
        ("linux", "aarch64") => ("@typescript/typescript-linux-arm64", "lib/tsc"),
        ("macos", "aarch64") => ("@typescript/typescript-darwin-arm64", "lib/tsc"),
        ("macos", "x86_64") => ("@typescript/typescript-darwin-x64", "lib/tsc"),
        ("windows", "x86_64") => ("@typescript/typescript-win32-x64", "lib/tsc.exe"),
        ("windows", "aarch64") => ("@typescript/typescript-win32-arm64", "lib/tsc.exe"),
        other => panic!("unsupported host for tsgo fixture: {other:?}"),
    }
}

fn compile_stub(dir: &Path) -> Vec<u8> {
    let src = dir.join("stub.rs");
    fs::write(
        &src,
        "fn main() {\n    \
         let body = std::fs::read_to_string(\"src/app.ts\").unwrap_or_default();\n    \
         if body.contains(\"BROKEN\") {\n        \
         eprintln!(\"type error\");\n        \
         std::process::exit(2);\n    \
         }\n}\n",
    )
    .expect("src");
    let out = dir.join(format!("tsc{}", std::env::consts::EXE_SUFFIX));
    let status = Command::new("rustc")
        .arg("--edition=2021")
        .arg("-o")
        .arg(&out)
        .arg(&src)
        .status()
        .expect("rustc");
    assert!(status.success(), "rustc stub failed");
    let bytes = fs::read(&out).expect("stub bytes");
    // `lib/tsc.exe` is executed as a Windows image. A shell script at that
    // path cannot start. `MZ` is the PE DOS header.
    #[cfg(windows)]
    assert!(
        bytes.starts_with(b"MZ"),
        "windows tsgo fixture must be a PE executable"
    );
    bytes
}

fn make_tgz(entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut tar = Builder::new(&mut gz);
        for (path, mode, body) in entries {
            let mut header = Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(*mode);
            header.set_cksum();
            tar.append_data(&mut header, *path, *body).expect("tar");
        }
        tar.finish().expect("tar finish");
    }
    gz.finish().expect("gz")
}

#[test]
fn tsgo_fetch_then_offline_sandboxed_check_replays() {
    let dir = unique("js-tsgo");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).expect("ws");
    fs::write(
        ws.join("package.json"),
        r#"{"name":"demo","version":"1.0.0"}"#,
    )
    .expect("pkg");
    fs::write(
        ws.join("package-lock.json"),
        r#"{"name":"demo","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"demo","version":"1.0.0"}}}"#,
    )
    .expect("lock");
    fs::create_dir_all(ws.join("src")).expect("src");
    fs::write(ws.join("src/app.ts"), "export const n = 1;\n").expect("ts");

    let (npm_pkg, rel_bin) = tsgo_package();
    let bin_bytes = compile_stub(&dir);
    let entry = format!("package/{rel_bin}");
    let manifest = format!(r#"{{"name":"{npm_pkg}","version":"7.0.2"}}"#);
    let tgz = make_tgz(&[
        ("package/package.json", 0o644, manifest.as_bytes()),
        (entry.as_str(), 0o755, &bin_bytes),
    ]);
    let sri = sri_sha512(&tgz);
    let server = xqua_test_support::registry::RegistryServer::start(vec![]).expect("server");
    let base = server.url();
    let tgz_path = "/tsgo/-/tsgo-7.0.2.tgz";
    let tgz_url = format!("{}{}", base.trim_end_matches('/'), tgz_path);
    let encoded = format!("/{}", encode_segment(npm_pkg));
    let packument = json!({
        "name": npm_pkg,
        "dist-tags": { "latest": "7.0.2" },
        "versions": {
            "7.0.2": { "dist": { "tarball": tgz_url, "integrity": sri } }
        }
    });
    server.set_entry(xqua_test_support::registry::RegistryEntry::new(
        encoded,
        serde_json::to_vec(&packument).expect("packument"),
    ));
    server.set_entry(xqua_test_support::registry::RegistryEntry::new(
        tgz_path, tgz,
    ));

    let resolved = xqua(
        &home,
        &ws,
        &[
            "toolchain",
            "resolve",
            "--tsgo",
            "--fetch",
            "--version",
            "7.0.2",
            "--registry",
            &base,
            "--json",
        ],
    );
    assert!(
        resolved.status.success(),
        "resolve: {}\n{}",
        String::from_utf8_lossy(&resolved.stdout),
        String::from_utf8_lossy(&resolved.stderr)
    );

    let fetched = xqua(&home, &ws, &["fetch", "--offline", "--json"]);
    assert!(
        fetched.status.success(),
        "offline fetch: {}\n{}",
        String::from_utf8_lossy(&fetched.stdout),
        String::from_utf8_lossy(&fetched.stderr)
    );
    assert!(!ws.join("node_modules").exists());

    // The source must sit outside the ReadPatch race window or a verified capture
    // is `racy` and must not replay.
    thread::sleep(Duration::from_millis(2100));
    let sandbox = if cfg!(windows) { "auto" } else { "require" };
    let read_patch = if cfg!(target_os = "linux") {
        "require"
    } else {
        "auto"
    };
    let manifest_path = ws.join("package.json");
    let first = xqua(
        &home,
        &ws,
        &[
            "check",
            "--manifest-path",
            manifest_path.to_str().expect("utf8"),
            "--json",
            "--sandbox",
            sandbox,
            "--read-patch",
            read_patch,
        ],
    );
    assert!(
        first.status.success(),
        "check: {}\n{}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    let body = json_out(&first);
    assert_eq!(body["data"]["network"], false);
    assert_eq!(body["data"]["replayed"], false);
    if cfg!(target_os = "linux") {
        assert_eq!(body["data"]["outside_root"], false);
        assert_eq!(body["data"]["nondet_probes"], false);
    }
    assert!(!ws.join("node_modules").exists());

    let second = xqua(
        &home,
        &ws,
        &[
            "check",
            "--manifest-path",
            manifest_path.to_str().expect("utf8"),
            "--json",
            "--sandbox",
            sandbox,
            "--read-patch",
            read_patch,
        ],
    );
    assert!(
        second.status.success(),
        "warm check: {}\n{}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(json_out(&second)["data"]["replayed"], true);

    fs::write(ws.join("src/app.ts"), "export const n: BROKEN = 1;\n").expect("edit");
    let third = xqua(
        &home,
        &ws,
        &[
            "check",
            "--manifest-path",
            manifest_path.to_str().expect("utf8"),
            "--json",
            "--sandbox",
            sandbox,
            "--read-patch",
            read_patch,
        ],
    );
    assert!(
        !third.status.success(),
        "edited source must fail check: {}\n{}",
        String::from_utf8_lossy(&third.stdout),
        String::from_utf8_lossy(&third.stderr)
    );
    assert_eq!(json_out(&third)["data"]["replayed"], false);
}
