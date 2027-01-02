//! JS/TS ecosystem CLI: lock check, npm fetch, virtual node_modules, and intel.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use flate2::{Compression, write::GzEncoder};
use serde_json::{Value, json};
use sha2::{Digest, Sha512};
use tar::{Builder, Header};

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

fn json_out(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}):\nstdout: {}\nstderr: {}",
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
        .status()
        .expect("git");
    assert!(status.success(), "git {args:?} failed");
}

fn sri_sha512(bytes: &[u8]) -> String {
    let digest = Sha512::digest(bytes);
    format!("sha512-{}", base64_encode(&digest))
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

fn compile_stub(dir: &Path) -> PathBuf {
    let src = dir.join("stub.rs");
    fs::write(
        &src,
        r#"fn main() {
    let arg0 = std::env::args().next().unwrap_or_default();
    let name = std::path::Path::new(&arg0)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if name == "oxlint" {
        println!("[]");
    }
}
"#,
    )
    .expect("stub src");
    let out = dir.join(format!("stub{}", std::env::consts::EXE_SUFFIX));
    let status = Command::new("rustc")
        .arg("--edition=2021")
        .arg("-o")
        .arg(&out)
        .arg(&src)
        .status()
        .expect("rustc");
    assert!(status.success(), "rustc stub failed");
    out
}

fn adopt(home: &Path, ws: &Path, stub: &Path, tool: &str) {
    let out = xqua(
        home,
        ws,
        &[
            "toolchain",
            "resolve",
            "--tool",
            tool,
            "--version",
            "1.0.0",
            "--path",
            stub.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(
        out.status.success(),
        "adopt {tool}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn canonical_lock(version: u32) -> String {
    format!(
        r#"{{
  "lockfileVersion": {version},
  "name": "demo",
  "packages": {{
    "": {{
      "name": "demo",
      "version": "1.0.0"
    }}
  }},
  "version": "1.0.0"
}}
"#
    )
}

#[test]
fn package_lock_v2_v3_check_and_generate_refusal() {
    let dir = unique("js-lock");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    write(
        &ws.join("package.json"),
        r#"{"name":"demo","version":"1.0.0"}"#,
    );
    write(&ws.join("package-lock.json"), &canonical_lock(3));
    let ok = xqua(&home, &ws, &["lock", "--check", "--json"]);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let body = json_out(&ok);
    assert_eq!(body["data"]["lockfile_version"], 3);

    write(&ws.join("package-lock.json"), &canonical_lock(2));
    let v2 = xqua(&home, &ws, &["lock", "--check", "--json"]);
    assert!(
        v2.status.success(),
        "{}",
        String::from_utf8_lossy(&v2.stderr)
    );
    assert_eq!(json_out(&v2)["data"]["lockfile_version"], 2);

    let strong = sri_sha512(b"z");
    write(
        &ws.join("package-lock.json"),
        &format!(
            r#"{{"lockfileVersion":3,"name":"demo","version":"1.0.0","packages":{{"node_modules/z":{{"version":"1.0.0","resolved":"https://registry.npmjs.org/z/-/z-1.0.0.tgz","integrity":"{strong}"}},"":{{"name":"demo","version":"1.0.0"}}}}}}"#
        ),
    );
    let unsorted = xqua(&home, &ws, &["lock", "--check", "--json"]);
    assert_eq!(unsorted.status.code(), Some(2));
    assert_eq!(json_out(&unsorted)["error"]["code"], "js.lock_invalid");

    write(
        &ws.join("package-lock.json"),
        r#"{"name":"demo","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"demo","version":"1.0.0"},"node_modules/z":{"version":"1.0.0","resolved":"https://registry.npmjs.org/z/-/z-1.0.0.tgz","integrity":"sha1-aaaaaaaaaaaaaaaaaaaaaaaaaaa="}}}"#,
    );
    let weak = xqua(&home, &ws, &["lock", "--check", "--json"]);
    assert!(!weak.status.success(), "{}", json_out(&weak));
    let weak_code = json_out(&weak)["error"]["code"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert!(
        weak_code.starts_with("npm.integrity"),
        "sha1 integrity must be refused, got {weak_code}: {}",
        json_out(&weak)
    );

    write(&ws.join("package-lock.json"), &canonical_lock(3));
    let unsupported_flag = xqua(&home, &ws, &["lock", "--update", "--workspace", "--json"]);
    assert_eq!(unsupported_flag.status.code(), Some(1));
    assert_eq!(
        json_out(&unsupported_flag)["error"]["code"],
        "lock.js_flag_unsupported"
    );
    let via_cargo = xqua(
        &home,
        &ws,
        &["lock", "--update", "--via", "cargo", "--json"],
    );
    assert_eq!(via_cargo.status.code(), Some(1));
    assert_eq!(
        json_out(&via_cargo)["error"]["code"],
        "lock.js_flag_unsupported"
    );
}

#[test]
fn js_lock_generate_update_precise_and_offline() {
    let dir = unique("js-lock-resolve");
    let home = init_home(&dir);
    let ws = dir.join("ws");

    let scoped_tgz = make_tgz(&[
        (
            "package/package.json",
            0o644,
            br#"{"name":"@scope/util","version":"1.0.0"}"#,
        ),
        ("package/index.js", 0o644, b"module.exports = 1;\n"),
    ]);
    let scoped_sri = sri_sha512(&scoped_tgz);

    let foo_v1_tgz = make_tgz(&[
        (
            "package/package.json",
            0o644,
            br#"{"name":"foo","version":"1.0.0"}"#,
        ),
        ("package/index.js", 0o644, b"module.exports = 'v1';\n"),
    ]);
    let foo_v1_sri = sri_sha512(&foo_v1_tgz);

    let foo_v2_tgz = make_tgz(&[
        (
            "package/package.json",
            0o644,
            br#"{"name":"foo","version":"1.2.0"}"#,
        ),
        ("package/index.js", 0o644, b"module.exports = 'v2';\n"),
    ]);
    let foo_v2_sri = sri_sha512(&foo_v2_tgz);

    let server = xqua_test_support::registry::RegistryServer::start(vec![]).expect("server");
    let base = server.url();
    let foo_v1_url = format!("{base}foo/-/foo-1.0.0.tgz");
    let foo_v2_url = format!("{base}foo/-/foo-1.2.0.tgz");
    let scoped_url = format!("{base}@scope/util/-/util-1.0.0.tgz");

    let set_foo_packument = |latest: &str, include_v2: bool| {
        let mut versions = serde_json::Map::new();
        versions.insert(
            "1.0.0".to_string(),
            json!({
                "dist": { "tarball": foo_v1_url, "integrity": foo_v1_sri },
                "dependencies": { "@scope/util": "^1.0.0" }
            }),
        );
        if include_v2 {
            versions.insert(
                "1.2.0".to_string(),
                json!({
                    "dist": { "tarball": foo_v2_url, "integrity": foo_v2_sri },
                    "dependencies": { "@scope/util": "^1.0.0" }
                }),
            );
        }
        let body = json!({
            "name": "foo",
            "dist-tags": { "latest": latest },
            "versions": versions
        });
        server.set_entry(xqua_test_support::registry::RegistryEntry::new(
            "/foo",
            serde_json::to_vec(&body).expect("foo packument"),
        ));
    };

    set_foo_packument("1.0.0", false);
    server.set_entry(xqua_test_support::registry::RegistryEntry::new(
        "/foo/-/foo-1.0.0.tgz",
        foo_v1_tgz,
    ));
    server.set_entry(xqua_test_support::registry::RegistryEntry::new(
        "/foo/-/foo-1.2.0.tgz",
        foo_v2_tgz,
    ));
    let scoped_packument = json!({
        "name": "@scope/util",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": { "dist": { "tarball": scoped_url, "integrity": scoped_sri } }
        }
    });
    server.set_entry(xqua_test_support::registry::RegistryEntry::new(
        "/%40scope%2Futil",
        serde_json::to_vec(&scoped_packument).expect("scoped packument"),
    ));
    server.set_entry(xqua_test_support::registry::RegistryEntry::new(
        "/@scope/util/-/util-1.0.0.tgz",
        scoped_tgz,
    ));

    write(
        &ws.join("package.json"),
        r#"{"name":"demo","version":"1.0.0","dependencies":{"foo":"^1.0.0"}}"#,
    );

    // 1. Generate lockfile from scratch -> check -> fetch.
    let generated = xqua(
        &home,
        &ws,
        &["lock", "--generate", "--registry", &base, "--json"],
    );
    assert!(generated.status.success(), "{}", json_out(&generated));
    let gen_json = json_out(&generated);
    assert_eq!(gen_json["data"]["ecosystem"], "js");
    assert_eq!(gen_json["data"]["lockfile_version"], 3);
    assert_eq!(gen_json["data"]["packages"], 2);
    assert_eq!(gen_json["data"]["changed"], true);

    let chk = xqua(&home, &ws, &["lock", "--check", "--json"]);
    assert!(chk.status.success(), "{}", json_out(&chk));
    let fetched = xqua(&home, &ws, &["fetch", "--json"]);
    assert!(fetched.status.success(), "{}", json_out(&fetched));

    // 2. Idempotent second generate reports changed: false.
    let gen2 = xqua(
        &home,
        &ws,
        &["lock", "--generate", "--registry", &base, "--json"],
    );
    assert!(gen2.status.success(), "{}", json_out(&gen2));
    assert_eq!(json_out(&gen2)["data"]["changed"], false);

    // 3. Publish newer 1.2.0; --update without -p keeps 1.0.0.
    set_foo_packument("1.2.0", true);
    let upd_keep = xqua(
        &home,
        &ws,
        &[
            "lock",
            "--update",
            "--refresh",
            "--registry",
            &base,
            "--json",
        ],
    );
    assert!(upd_keep.status.success(), "{}", json_out(&upd_keep));
    assert_eq!(json_out(&upd_keep)["data"]["changed"], false);
    let lock_val: Value =
        serde_json::from_slice(&fs::read(ws.join("package-lock.json")).expect("read"))
            .expect("json");
    assert_eq!(lock_val["packages"]["node_modules/foo"]["version"], "1.0.0");

    // 4. --update -p foo bumps to 1.2.0.
    let upd_bump = xqua(
        &home,
        &ws,
        &[
            "lock",
            "--update",
            "-p",
            "foo",
            "--refresh",
            "--registry",
            &base,
            "--json",
        ],
    );
    assert!(upd_bump.status.success(), "{}", json_out(&upd_bump));
    assert_eq!(json_out(&upd_bump)["data"]["changed"], true);
    let bumped_bytes = fs::read(ws.join("package-lock.json")).expect("read bumped");
    let bumped_val: Value = serde_json::from_slice(&bumped_bytes).expect("json");
    assert_eq!(
        bumped_val["packages"]["node_modules/foo"]["version"],
        "1.2.0"
    );

    // 5. --precise unsatisfiable fails lock.unresolvable and leaves bytes intact.
    let bad_precise = xqua(
        &home,
        &ws,
        &[
            "lock",
            "--update",
            "-p",
            "foo",
            "--precise",
            "9.9.9",
            "--registry",
            &base,
            "--json",
        ],
    );
    assert!(!bad_precise.status.success());
    assert_eq!(json_out(&bad_precise)["error"]["code"], "lock.unresolvable");
    assert_eq!(
        fs::read(ws.join("package-lock.json")).expect("read after fail"),
        bumped_bytes
    );

    // 6. --offline --update succeeds from cache after server clears entries.
    drop(server);
    let off = xqua(
        &home,
        &ws,
        &[
            "lock",
            "--update",
            "--offline",
            "--registry",
            &base,
            "--json",
        ],
    );
    assert!(off.status.success(), "{}", json_out(&off));
    assert_eq!(json_out(&off)["data"]["offline"], true);
    assert_eq!(json_out(&off)["data"]["changed"], false);

    // 7. Unsupported spec (github:) fails closed with lock.js_spec_unsupported.
    let bad_ws = dir.join("bad-spec");
    write(
        &bad_ws.join("package.json"),
        r#"{"name":"bad","version":"1.0.0","dependencies":{"x":"github:org/repo"}}"#,
    );
    let bad_spec = xqua(
        &home,
        &bad_ws,
        &["lock", "--generate", "--registry", &base, "--json"],
    );
    assert!(!bad_spec.status.success());
    assert_eq!(
        json_out(&bad_spec)["error"]["code"],
        "lock.js_spec_unsupported"
    );

    // 8. pnpm-lock.yaml stays refused with lock.js_generate_unsupported.
    let pnpm_ws = dir.join("pnpm-ws");
    write(
        &pnpm_ws.join("package.json"),
        r#"{"name":"pnpm-app","version":"1.0.0"}"#,
    );
    write(
        &pnpm_ws.join("pnpm-lock.yaml"),
        "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies: {}\n",
    );
    let pnpm_gen = xqua(&home, &pnpm_ws, &["lock", "--generate", "--json"]);
    assert_eq!(pnpm_gen.status.code(), Some(1));
    assert_eq!(
        json_out(&pnpm_gen)["error"]["code"],
        "lock.js_generate_unsupported"
    );
}

#[test]
fn npm_fetch_verifies_sha512_refuses_sha1_and_skips_scripts() {
    let dir = unique("js-fetch");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    let sentinel = ws.join("SCRIPT_RAN");
    let pkg = b"console.log(1)\n";
    let tgz = make_tgz(&[
        (
            "package/package.json",
            0o644,
            br#"{"name":"left-pad","version":"1.0.0","scripts":{"postinstall":"echo ran"}}"#,
        ),
        ("package/index.js", 0o644, pkg),
    ]);
    let sri = sri_sha512(&tgz);
    let server = xqua_test_support::registry::RegistryServer::start(vec![]).expect("server");
    let base = server.url();
    let tarball = format!("{base}left-pad/-/left-pad-1.0.0.tgz");
    let packument = json!({
        "name": "left-pad",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": { "dist": { "tarball": tarball, "integrity": sri } }
        }
    });
    server.set_entry(xqua_test_support::registry::RegistryEntry::new(
        "/left-pad",
        serde_json::to_vec(&packument).expect("packument"),
    ));
    server.set_entry(xqua_test_support::registry::RegistryEntry::new(
        "/left-pad/-/left-pad-1.0.0.tgz",
        tgz,
    ));
    write(
        &ws.join("package.json"),
        r#"{"name":"demo","version":"1.0.0","dependencies":{"left-pad":"1.0.0"}}"#,
    );
    write(
        &ws.join("package-lock.json"),
        &json!({
            "name": "demo",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "demo", "version": "1.0.0"},
                "node_modules/left-pad": {
                    "version": "1.0.0",
                    "integrity": sri,
                    "hasInstallScript": true
                }
            }
        })
        .to_string(),
    );
    let fetched = xqua(&home, &ws, &["fetch", "--registry", &base, "--json"]);
    assert!(
        fetched.status.success(),
        "fetch failed: stdout {}\nstderr {}",
        String::from_utf8_lossy(&fetched.stdout),
        String::from_utf8_lossy(&fetched.stderr)
    );
    let body = json_out(&fetched);
    assert!(body["data"]["npm_downloaded"].as_u64().unwrap_or(0) >= 1);
    assert!(!sentinel.exists(), "lifecycle script executed");
    assert!(!ws.join("node_modules").exists());
    let crate_locks = fs::read_dir(home.join("registry/locks/crate")).expect("rank 15 dir");
    assert!(
        crate_locks
            .flatten()
            .any(|e| { e.file_name().to_string_lossy().starts_with("npm-") })
    );
    let index_locks = fs::read_dir(home.join("registry/locks/index")).expect("rank 24 dir");
    assert!(
        index_locks.flatten().next().is_some(),
        "rank 24 index lock missing"
    );
    let root_locks = fs::read_dir(home.join("registry/locks/root")).expect("rank 40 dir");
    assert!(
        root_locks
            .flatten()
            .any(|e| { e.file_name().to_string_lossy().starts_with("fetch-npm-") })
    );

    write(
        &ws.join("package-lock.json"),
        &json!({
            "name": "demo",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "demo", "version": "1.0.0"},
                "node_modules/left-pad": {
                    "version": "1.0.0",
                    "resolved": tarball,
                    "integrity": "sha1-2jmj7l5rSw0yVb/vlWAYkK/YBwk="
                }
            }
        })
        .to_string(),
    );
    let refused = xqua(&home, &ws, &["fetch", "--registry", &base, "--json"]);
    assert!(!refused.status.success());
    assert_eq!(json_out(&refused)["error"]["code"], "npm.integrity_weak");
    assert!(!sentinel.exists());
}

#[test]
fn js_check_build_test_lint_fmt_clean_init_do_not_mutate_worktree() {
    let dir = unique("js-run");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    write(
        &ws.join("package.json"),
        r#"{"name":"demo","version":"1.0.0"}"#,
    );
    write(&ws.join("package-lock.json"), &canonical_lock(3));
    write(&ws.join("src/app.ts"), "export const n = 1;\n");
    write(
        &ws.join("tsconfig.json"),
        r#"{"compilerOptions":{"strict":true}}"#,
    );
    let stub = compile_stub(&dir);
    for tool in ["tsgo", "node", "oxlint", "oxfmt"] {
        adopt(&home, &ws, &stub, tool);
    }
    let sandbox = if cfg!(windows) { "auto" } else { "require" };
    for sub in ["check", "build", "test", "lint"] {
        let out = xqua(
            &home,
            &ws,
            &[sub, "--json", "--sandbox", sandbox, "--read-patch", "off"],
        );
        assert!(
            out.status.success(),
            "{sub} failed: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let body = json_out(&out);
        assert_eq!(body["data"]["network"], false);
        assert!(!ws.join("node_modules").exists());
    }
    // The stamp of 0.10.3, whose passes may be wrong, is not replayed.
    let test = || {
        let args = [
            "test",
            "--json",
            "--sandbox",
            sandbox,
            "--read-patch",
            "off",
        ];
        json_out(&xqua(&home, &ws, &args))
    };
    let current = test();
    assert_eq!(current["data"]["replayed"], true, "{current}");
    let stamps = home
        .join("build/js/dirs")
        .join(current["data"]["buildkey"].as_str().unwrap());
    fs::rename(
        stamps.join(xqua_engine::REPLAY_STAMP_FILE),
        stamps.join("cli-replay.json"),
    )
    .unwrap();
    let upgraded = test();
    assert_eq!(upgraded["data"]["exit"], 0, "{upgraded}");
    assert_eq!(upgraded["data"]["replayed"], false, "{upgraded}");
    let fmt = xqua(
        &home,
        &ws,
        &["fmt", "--check", "--json", "--sandbox", sandbox],
    );
    assert!(
        fmt.status.success(),
        "fmt: {}\n{}",
        String::from_utf8_lossy(&fmt.stdout),
        String::from_utf8_lossy(&fmt.stderr)
    );
    assert_eq!(json_out(&fmt)["data"]["network"], false);
    let via = xqua(&home, &ws, &["check", "--via", "cargo", "--json"]);
    assert_eq!(via.status.code(), Some(1));
    assert_eq!(json_out(&via)["error"]["code"], "eco.unsupported_flag");
    let fixed = xqua(
        &home,
        &ws,
        &[
            "fix",
            "--machine-applicable",
            "--json",
            "--sandbox",
            sandbox,
        ],
    );
    assert!(
        fixed.status.success(),
        "fix: {}\n{}",
        String::from_utf8_lossy(&fixed.stdout),
        String::from_utf8_lossy(&fixed.stderr)
    );
    let fixed = json_out(&fixed);
    assert_eq!(fixed["data"]["ecosystem"], "js");
    assert_eq!(fixed["data"]["files_modified"], serde_json::json!([]));

    let cleaned = xqua(&home, &ws, &["clean", "--all", "--json"]);
    assert!(
        cleaned.status.success(),
        "{}",
        String::from_utf8_lossy(&cleaned.stderr)
    );
    let areas = &json_out(&cleaned)["data"]["areas"];
    assert!(areas.get("js_dirs").is_some());
    assert!(areas.get("js_nm").is_some());
    assert!(areas.get("js_store").is_some());
    assert!(areas.get("js_trash").is_some());

    git(&ws, &["init"]);
    git(&ws, &["add", "-A"]);
    git(&ws, &["commit", "-m", "init"]);
    let init = xqua(&home, &ws, &["init", "--no-agents", "--json"]);
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let intel = &json_out(&init)["data"]["intel"];
    assert_ne!(intel["reason"], "not_rust");
}

/// Inline Oxlint fix deleting `const unused = 1;\n` from `src/app.ts`.
#[cfg(unix)]
const OXLINT_FIXABLE: &str = r#"[{"message":"'unused' is declared but never used","code":"eslint(no-unused-vars)","severity":"warning","filename":"src/app.ts","labels":[{"span":{"offset":6,"length":6,"line":1,"column":7}}],"fix":{"span":{"offset":0,"length":18},"content":""}}]"#;

#[cfg(unix)]
fn sh_shim(path: &Path, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    write(path, body);
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
    path.to_path_buf()
}

#[cfg(unix)]
#[test]
fn test_js_fix_typecheck_regression_rolls_back() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let dir = unique("js-fix-rollback");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    write(
        &ws.join("package.json"),
        r#"{"name":"demo","version":"1.0.0"}"#,
    );
    write(&ws.join("package-lock.json"), &canonical_lock(3));
    write(
        &ws.join("tsconfig.json"),
        r#"{"compilerOptions":{"strict":true}}"#,
    );
    let app = ws.join("src/app.ts");
    let original = "const unused = 1;\nexport const n = 1;\n";
    write(&app, original);
    fs::set_permissions(&app, fs::Permissions::from_mode(0o640)).unwrap();
    let app_s = app.display().to_string();
    let version = "case \"$1\" in --version|-v|-V) echo 1.0.0; exit 0 ;; esac\n";
    let tsgo = sh_shim(
        &dir.join("tools/tsgo.sh"),
        &format!(
            "#!/bin/sh\n{version}if grep -q 'const unused' '{app_s}'; then exit 0; fi\n\
             echo \"src/app.ts(1,14): error TS2304: Cannot find name 'unused'.\"\nexit 2\n"
        ),
    );
    let oxlint = sh_shim(
        &dir.join("tools/oxlint.sh"),
        &format!(
            "#!/bin/sh\n{version}if grep -q 'const unused' '{app_s}'; then printf '%s' '{OXLINT_FIXABLE}'; \
             else printf '[]'; fi\nexit 0\n"
        ),
    );
    adopt(&home, &ws, &tsgo, "tsgo");
    adopt(&home, &ws, &oxlint, "oxlint");

    let out = xqua(
        &home,
        &ws,
        &[
            "fix",
            "--machine-applicable",
            "--eco",
            "js",
            "--sandbox",
            "off",
            "--json",
        ],
    );
    let data = json_out(&out)["data"].clone();
    assert_eq!(out.status.code(), Some(2), "{data}");
    assert_eq!(data["ecosystem"], "js", "{data}");
    assert_eq!(data["pre_errors"], 0, "{data}");
    assert!(data["post_errors"].as_u64().unwrap() >= 1, "{data}");
    assert_eq!(data["rolled_back"], true, "{data}");
    assert_eq!(data["rollback_reason"], "fix_introduced_errors", "{data}");
    assert_eq!(data["error_code"], "fix.rolled_back", "{data}");
    assert_eq!(data["files_modified"], json!([]));
    assert_eq!(fs::read(&app).unwrap(), original.as_bytes());
    assert_eq!(
        fs::metadata(&app).unwrap().mode() & 0o777,
        0o640,
        "rollback must keep unix mode"
    );
}

/// A source edit selects the JS tests, and their failure is reported.
#[cfg(unix)]
#[test]
fn test_affected_runs_tests_after_source_edit() {
    let dir = unique("js-affected-test");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    write(
        &ws.join("package.json"),
        r#"{"name":"demo","version":"1.0.0"}"#,
    );
    write(&ws.join("package-lock.json"), &canonical_lock(3));
    let app = ws.join("src/app.ts");
    write(&app, "export const n = 1;\n");
    write(
        &ws.join("tsconfig.json"),
        r#"{"compilerOptions":{"strict":true}}"#,
    );
    let version = "case \"$1\" in --version|-v|-V) echo 1.0.0; exit 0 ;; esac\n";
    let tsgo = sh_shim(
        &dir.join("tools/tsgo.sh"),
        &format!("#!/bin/sh\n{version}exit 0\n"),
    );
    let node = sh_shim(
        &dir.join("tools/node.sh"),
        &format!(
            "#!/bin/sh\n{version}if grep -q broken '{}'; then exit 1; fi\nexit 0\n",
            app.display()
        ),
    );
    adopt(&home, &ws, &tsgo, "tsgo");
    adopt(&home, &ws, &node, "node");
    git(&ws, &["init"]);
    git(&ws, &["add", "-A"]);
    git(&ws, &["commit", "-m", "init"]);
    let args = [
        "test",
        "--eco",
        "js",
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

    write(&app, "export const broken = 1;\n");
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
    let dir = unique("js-wait");
    let (home, ws, ctl) = (init_home(&dir), dir.join("ws"), dir.join("ctl"));
    write(
        &ws.join("package.json"),
        r#"{"name":"demo","version":"1.0.0"}"#,
    );
    write(&ws.join("package-lock.json"), &canonical_lock(3));
    write(&ws.join("tsconfig.json"), r#"{"compilerOptions":{}}"#);
    write(&ws.join("app.ts"), "export const n = 1;\n");
    let version = "#!/bin/sh\ncase \"$1\" in --version|-v|-V) echo 1.0.0; exit 0 ;; esac\n";
    let tsgo = sh_shim(&dir.join("tools/tsgo.sh"), version);
    let hold = common::hold_as_suite(&home, &ws, &ctl, "js");
    let node = sh_shim(&dir.join("tools/node.sh"), &format!("{version}{hold}"));
    adopt(&home, &ws, &tsgo, "tsgo");
    adopt(&home, &ws, &node, "node");
    git(&ws, &["init"]);
    git(&ws, &["add", "-A"]);
    git(&ws, &["commit", "-m", "init"]);
    common::second_command_waits_as_told(&home, &ws, &ctl, "js");
}

/// Tests never see what an earlier run left in `TMPDIR`, and are not blocked by it
/// when it cannot be removed.
#[cfg(unix)]
#[test]
fn test_runs_start_with_an_empty_temp_dir() {
    let dir = unique("js-temp");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    write(
        &ws.join("package.json"),
        r#"{"name":"demo","version":"1.0.0"}"#,
    );
    write(&ws.join("package-lock.json"), &canonical_lock(3));
    write(&ws.join("tsconfig.json"), r#"{"compilerOptions":{}}"#);
    let version = "case \"$1\" in --version|-v|-V) echo 1.0.0; exit 0 ;; esac\n";
    let tsgo = sh_shim(
        &dir.join("tools/tsgo.sh"),
        &format!("#!/bin/sh\n{version}exit 0\n"),
    );
    let node = sh_shim(
        &dir.join("tools/node.sh"),
        &format!(
            "#!/bin/sh\n{version}[ -z \"$(ls \"$TMPDIR\")\" ] || exit 1\n{} || exit 1\n",
            xqua_test_support::deep_tree("555")
        ),
    );
    adopt(&home, &ws, &tsgo, "tsgo");
    adopt(&home, &ws, &node, "node");
    write(&ws.join("app.ts"), "");
    git(&ws, &["init"]);
    git(&ws, &["add", "-A"]);
    git(&ws, &["commit", "-m", "init"]);
    for body in ["export const n = 1;\n", "export const n = 2;\n"] {
        write(&ws.join("app.ts"), body);
        let run = xqua(&home, &ws, &["test", "--eco", "js", "--json"]);
        let out = json_out(&run);
        assert!(run.status.success(), "{out}");
        assert_eq!(out["data"]["replayed"], false, "{out}");
    }
    xqua_test_support::unlock(&home.join("build"));
}

#[test]
fn intel_prunes_unaffected_packages_and_widens_on_syntax_error() {
    let dir = unique("js-intel");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    write(
        &ws.join("package.json"),
        r#"{"name":"demo","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    write(
        &ws.join("packages/a/package.json"),
        r#"{"name":"@demo/a","version":"1.0.0"}"#,
    );
    write(
        &ws.join("packages/b/package.json"),
        r#"{"name":"@demo/b","version":"1.0.0"}"#,
    );
    write(&ws.join("packages/a/src/index.ts"), "export const a = 1;\n");
    write(&ws.join("packages/b/src/index.ts"), "export const b = 2;\n");
    write(
        &ws.join("packages/a/src/index.test.ts"),
        "import { a } from \"./index\";\nexport const t = a;\n",
    );
    write(
        &ws.join("xqua.toml"),
        "[[tasks]]\nname = \"gen\"\ninputs = [\"src/schema.rs\"]\noutputs = [\"packages/b/src/generated.ts\"]\n",
    );
    write(&ws.join("src/schema.rs"), "pub fn schema() {}\n");
    write(
        &ws.join("packages/b/src/generated.ts"),
        "export const generated = 1;\n",
    );
    write(
        &ws.join("package-lock.json"),
        r#"{"name":"demo","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"demo","version":"1.0.0"},"packages/a":{"name":"@demo/a","version":"1.0.0"},"packages/b":{"name":"@demo/b","version":"1.0.0"}}}"#,
    );
    git(&ws, &["init"]);
    git(&ws, &["add", "-A"]);
    git(&ws, &["commit", "-m", "base"]);
    let indexed = xqua(&home, &ws, &["intel", "index", "--json"]);
    assert!(
        indexed.status.success(),
        "index: {}\n{}",
        String::from_utf8_lossy(&indexed.stdout),
        String::from_utf8_lossy(&indexed.stderr)
    );

    write(&ws.join("packages/a/src/index.ts"), "export const a = 3;\n");
    let impact = xqua(&home, &ws, &["intel", "impact", "--json"]);
    assert!(
        impact.status.success(),
        "{}",
        String::from_utf8_lossy(&impact.stderr)
    );
    let data = json_out(&impact)["data"].clone();
    let packages = data["affected_packages"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let widened = data["widened"].as_str().unwrap_or("");
    if widened != "workspace" {
        assert!(
            !packages
                .iter()
                .any(|p| p.as_str() == Some("@demo/b") || p.as_str() == Some("b")),
            "non-test edit of @demo/a affected downstream: {data}"
        );
    }

    write(
        &ws.join("packages/a/src/index.ts"),
        "export function broken( {\n",
    );
    let wide = xqua(&home, &ws, &["intel", "impact", "--json"]);
    assert!(
        wide.status.success(),
        "{}",
        String::from_utf8_lossy(&wide.stderr)
    );
    let wide_body = json_out(&wide);
    let widened = wide_body["data"]["widened"].as_str().unwrap_or("");
    assert!(
        widened == "package" || widened == "workspace",
        "syntax error should widen conservatively: {wide_body}"
    );
    let reasons = wide_body["data"]["fallback_reasons"].to_string();
    assert!(
        reasons.contains("parse_error"),
        "syntax error should record parse_error: {wide_body}"
    );

    git(&ws, &["checkout", "--", "packages/a/src/index.ts"]);
    write(
        &ws.join("src/schema.rs"),
        "pub fn schema() { let _ = 1; }\n",
    );
    let cross = xqua(&home, &ws, &["intel", "impact", "--json"]);
    assert!(
        cross.status.success(),
        "{}",
        String::from_utf8_lossy(&cross.stderr)
    );
    let cross_data = json_out(&cross);
    let text = cross_data.to_string();
    assert!(
        text.contains("@demo/b") || text.contains("packages/b") || text.contains("generated"),
        "cross-language task output should reach the TS consumer: {cross_data}"
    );
}

#[test]
fn pnpm_lock_v9_workspace_check_and_fetch() {
    let dir = unique("js-pnpm");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    write(
        &ws.join("package.json"),
        r#"{"name":"demo","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    write(
        &ws.join("packages/ui/package.json"),
        r#"{"name":"@demo/ui","version":"0.1.0"}"#,
    );
    let tgz = make_tgz(&[
        (
            "package/package.json",
            0o644,
            br#"{"name":"left-pad","version":"1.0.0"}"#,
        ),
        ("package/index.js", 0o644, b"console.log(1)\n"),
    ]);
    let integrity = sri_sha512(&tgz);
    let server = xqua_test_support::registry::RegistryServer::start(vec![]).expect("server");
    let base = server.url();
    for route in [
        "/tarballs/scope-pkg-1.2.3.tgz",
        "/tarballs/left-pad-1.0.0.tgz",
        "/tarballs/react-18.2.0.tgz",
    ] {
        server.set_entry(xqua_test_support::registry::RegistryEntry::new(
            route,
            tgz.clone(),
        ));
    }
    let scope_url = format!("{base}tarballs/scope-pkg-1.2.3.tgz");
    let left_url = format!("{base}tarballs/left-pad-1.0.0.tgz");
    let react_url = format!("{base}tarballs/react-18.2.0.tgz");
    write(
        &ws.join("pnpm-lock.yaml"),
        &format!(
            r#"lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      '@demo/ui':
        specifier: workspace:*
        version: link:packages/ui
      left-pad:
        specifier: 1.0.0
        version: 1.0.0

  packages/ui:
    dependencies:
      '@scope/pkg':
        specifier: 1.2.3
        version: 1.2.3(react@18.2.0)

packages:
  '@scope/pkg@1.2.3':
    resolution: {{integrity: {integrity}, tarball: {scope_url}}}
    peerDependencies:
      react: ^18.2.0

  left-pad@1.0.0:
    resolution: {{integrity: {integrity}, tarball: {left_url}}}

  react@18.2.0:
    resolution: {{integrity: {integrity}, tarball: {react_url}}}

snapshots:
  '@scope/pkg@1.2.3(react@18.2.0)':
    dependencies:
      react: 18.2.0

  left-pad@1.0.0: {{}}

  react@18.2.0: {{}}
"#
        ),
    );

    let checked = xqua(&home, &ws, &["lock", "--check", "--json"]);
    assert!(
        checked.status.success(),
        "pnpm lock check failed: {}\n{}",
        String::from_utf8_lossy(&checked.stdout),
        String::from_utf8_lossy(&checked.stderr)
    );
    let body = json_out(&checked);
    assert_eq!(body["data"]["lockfile_version"], 9);
    assert_eq!(body["data"]["ecosystem"], "js");
    assert!(
        body["data"]["path"]
            .as_str()
            .unwrap_or("")
            .ends_with("pnpm-lock.yaml")
    );

    let fetched = xqua(&home, &ws, &["fetch", "--registry", &base, "--json"]);
    assert!(
        fetched.status.success(),
        "pnpm fetch failed: {}\n{}",
        String::from_utf8_lossy(&fetched.stdout),
        String::from_utf8_lossy(&fetched.stderr)
    );
    assert!(
        json_out(&fetched)["data"]["npm_downloaded"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );
    assert!(!ws.join("node_modules").exists());

    let before = fs::read(ws.join("pnpm-lock.yaml")).expect("pnpm bytes");
    let rewritten = xqua(&home, &ws, &["lock"]);
    assert!(
        rewritten.status.success(),
        "canonical pnpm lock rewrite refused: {}\n{}",
        String::from_utf8_lossy(&rewritten.stdout),
        String::from_utf8_lossy(&rewritten.stderr)
    );
    assert_eq!(
        fs::read(ws.join("pnpm-lock.yaml")).expect("pnpm bytes after"),
        before,
        "xqua lock rewrote a canonical pnpm-lock.yaml"
    );

    let integrity = sri_sha512(b"pnpm-preserve");
    let unsorted = format!(
        "lockfileVersion: '9.0'\npackages:\n  react@1.0.0:\n    resolution: {{integrity: {integrity}}}\n  left-pad@1.0.0:\n    resolution: {{integrity: {integrity}}}\n"
    );
    write(&ws.join("pnpm-lock.yaml"), &unsorted);
    let refused = xqua(&home, &ws, &["lock"]);
    assert!(!refused.status.success(), "unsorted pnpm lock was accepted");
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("does not rewrite pnpm-lock.yaml"),
        "expected a clean refuse, got {stderr}"
    );
    assert_eq!(
        fs::read(ws.join("pnpm-lock.yaml")).expect("unsorted bytes"),
        unsorted.as_bytes(),
        "xqua lock overwrote pnpm-lock.yaml"
    );
    assert!(
        !unsorted.trim_start().starts_with('{'),
        "fixture itself must stay YAML"
    );
}

#[test]
fn bun_lock_v1_workspace_check_and_fetch() {
    let dir = unique("js-bun");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    write(
        &ws.join("package.json"),
        r#"{"name":"demo","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    write(
        &ws.join("packages/ui/package.json"),
        r#"{"name":"@demo/ui","version":"0.1.0"}"#,
    );
    let tgz = make_tgz(&[
        (
            "package/package.json",
            0o644,
            br#"{"name":"left-pad","version":"1.0.0"}"#,
        ),
        ("package/index.js", 0o644, b"console.log(1)\n"),
    ]);
    let integrity = sri_sha512(&tgz);
    let server = xqua_test_support::registry::RegistryServer::start(vec![]).expect("server");
    let base = server.url();
    for route in [
        "/tarballs/scope-pkg-1.2.3.tgz",
        "/tarballs/left-pad-1.0.0.tgz",
    ] {
        server.set_entry(xqua_test_support::registry::RegistryEntry::new(
            route,
            tgz.clone(),
        ));
    }
    let scope_url = format!("{base}tarballs/scope-pkg-1.2.3.tgz");
    let left_url = format!("{base}tarballs/left-pad-1.0.0.tgz");
    let lock_text = format!(
        r#"{{
  "lockfileVersion": 1,
  "workspaces": {{
    "": {{
      "name": "demo",
      "version": "1.0.0",
    }},
    "packages/ui": {{
      "name": "@demo/ui",
      "version": "0.1.0",
    }},
  }},
  "packages": {{
    "@demo/ui": ["@demo/ui@workspace:packages/ui"],
    "@scope/pkg": ["@scope/pkg@1.2.3", "{scope_url}", {{ "bin": {{ "scope-pkg": "bin/scope.js" }} }}, "{integrity}"],
    "left-pad": ["left-pad@1.0.0", "{left_url}", {{ "bin": "./index.js" }}, "{integrity}"],
  }},
}}
"#
    );
    write(&ws.join("bun.lock"), &lock_text);

    let checked = xqua(&home, &ws, &["lock", "--check", "--json"]);
    assert!(
        checked.status.success(),
        "bun lock check failed: {}\n{}",
        String::from_utf8_lossy(&checked.stdout),
        String::from_utf8_lossy(&checked.stderr)
    );
    let body = json_out(&checked);
    assert_eq!(body["data"]["lockfile_version"], 1);
    assert_eq!(body["data"]["ecosystem"], "js");
    assert!(
        body["data"]["path"]
            .as_str()
            .unwrap_or("")
            .ends_with("bun.lock")
    );

    let fetched = xqua(&home, &ws, &["fetch", "--registry", &base, "--json"]);
    assert!(
        fetched.status.success(),
        "bun fetch failed: {}\n{}",
        String::from_utf8_lossy(&fetched.stdout),
        String::from_utf8_lossy(&fetched.stderr)
    );
    assert!(
        json_out(&fetched)["data"]["npm_downloaded"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );
    assert!(!ws.join("node_modules").exists());

    let before = fs::read(ws.join("bun.lock")).expect("bun bytes");
    let rewritten = xqua(&home, &ws, &["lock"]);
    assert!(
        rewritten.status.success(),
        "bun lock rewrite refused: {}\n{}",
        String::from_utf8_lossy(&rewritten.stdout),
        String::from_utf8_lossy(&rewritten.stderr)
    );
    assert_eq!(
        fs::read(ws.join("bun.lock")).expect("bun bytes after"),
        before,
        "xqua lock rewrote bun.lock"
    );
}

#[test]
fn yarn_lock_v1_check_fetch_and_no_rewrite() {
    let dir = unique("yarn-lock-v1");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    write(
        &ws.join("package.json"),
        r#"{"name":"yarn-demo","version":"1.0.0","private":true}"#,
    );
    let tgz = make_tgz(&[
        (
            "package/package.json",
            0o644,
            br#"{"name":"left-pad","version":"1.0.0"}"#,
        ),
        ("package/index.js", 0o644, b"module.exports = 1;\n"),
    ]);
    let integrity = sri_sha512(&tgz);
    let server = xqua_test_support::registry::RegistryServer::start(vec![]).expect("server");
    let base = server.url();
    server.set_entry(xqua_test_support::registry::RegistryEntry::new(
        "/tarballs/left-pad-1.0.0.tgz",
        tgz,
    ));
    let left_url = format!("{base}tarballs/left-pad-1.0.0.tgz");
    let lock_text = format!(
        "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n\
         # yarn lockfile v1\n\n\
         left-pad@^1.0.0:\n\
         \x20 version \"1.0.0\"\n\
         \x20 resolved \"{left_url}#deadbeef\"\n\
         \x20 integrity {integrity}\n"
    );
    write(&ws.join("yarn.lock"), &lock_text);

    let checked = xqua(&home, &ws, &["lock", "--check", "--json"]);
    assert!(
        checked.status.success(),
        "yarn lock check failed: {}\n{}",
        String::from_utf8_lossy(&checked.stdout),
        String::from_utf8_lossy(&checked.stderr)
    );
    let body = json_out(&checked);
    assert_eq!(body["data"]["lockfile_version"], 1);
    assert_eq!(body["data"]["ecosystem"], "js");
    assert!(
        body["data"]["path"]
            .as_str()
            .unwrap_or("")
            .ends_with("yarn.lock")
    );

    let fetched = xqua(&home, &ws, &["fetch", "--registry", &base, "--json"]);
    assert!(
        fetched.status.success(),
        "yarn fetch failed: {}\n{}",
        String::from_utf8_lossy(&fetched.stdout),
        String::from_utf8_lossy(&fetched.stderr)
    );
    assert!(
        json_out(&fetched)["data"]["npm_downloaded"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );

    let before = fs::read(ws.join("yarn.lock")).expect("yarn bytes");
    let rewritten = xqua(&home, &ws, &["lock"]);
    assert!(rewritten.status.success());
    assert_eq!(fs::read(ws.join("yarn.lock")).expect("yarn after"), before);
}

#[test]
fn deno_lock_v4_check_fetch_and_jsr_refusal() {
    let dir = unique("deno-lock-v4");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    write(
        &ws.join("package.json"),
        r#"{"name":"deno-demo","version":"1.0.0","private":true}"#,
    );
    let tgz = make_tgz(&[
        (
            "package/package.json",
            0o644,
            br#"{"name":"left-pad","version":"1.0.0"}"#,
        ),
        ("package/index.js", 0o644, b"export default 1;\n"),
    ]);
    let integrity = sri_sha512(&tgz);
    let server = xqua_test_support::registry::RegistryServer::start(vec![]).expect("server");
    let base = server.url();
    server.set_entry(xqua_test_support::registry::RegistryEntry::new(
        "/tarballs/left-pad-1.0.0.tgz",
        tgz,
    ));
    let left_url = format!("{base}tarballs/left-pad-1.0.0.tgz");
    let lock_text = format!(
        "{{\n\
           \"version\": \"4\",\n\
           \"npm\": {{\n\
             \"left-pad@1.0.0\": {{\n\
               \"integrity\": \"{integrity}\",\n\
               \"tarball\": \"{left_url}\"\n\
             }}\n\
           }}\n\
         }}\n"
    );
    write(&ws.join("deno.lock"), &lock_text);

    let checked = xqua(&home, &ws, &["lock", "--check", "--json"]);
    assert!(
        checked.status.success(),
        "deno lock check failed: {}\n{}",
        String::from_utf8_lossy(&checked.stdout),
        String::from_utf8_lossy(&checked.stderr)
    );
    let body = json_out(&checked);
    assert_eq!(body["data"]["lockfile_version"], 4);
    assert_eq!(body["data"]["ecosystem"], "js");
    assert!(
        body["data"]["path"]
            .as_str()
            .unwrap_or("")
            .ends_with("deno.lock")
    );

    let fetched = xqua(&home, &ws, &["fetch", "--registry", &base, "--json"]);
    assert!(
        fetched.status.success(),
        "deno fetch failed: {}\n{}",
        String::from_utf8_lossy(&fetched.stdout),
        String::from_utf8_lossy(&fetched.stderr)
    );
    assert!(
        json_out(&fetched)["data"]["npm_downloaded"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );

    // Non-empty JSR map fails closed with js.lockfile_unsupported.
    let jsr_ws = dir.join("jsr-ws");
    write(&jsr_ws.join("package.json"), r#"{"name":"jsr-demo"}"#);
    write(
        &jsr_ws.join("deno.lock"),
        r#"{"version":"4","jsr":{"@std/path@1.0.0":{"integrity":"abc"}}}"#,
    );
    let refused = xqua(&home, &jsr_ws, &["lock", "--check", "--json"]);
    assert!(!refused.status.success());
    assert_eq!(
        json_out(&refused)["error"]["code"],
        "js.lockfile_unsupported"
    );
}

#[test]
fn toolchain_resolve_and_show_expose_binary_path_and_reuse_staged_tsgo() {
    let dir = unique("js-tsgo-bin-path");
    let home = init_home(&dir);
    let ws1 = dir.join("ws1");
    write(
        &ws1.join("package.json"),
        r#"{"name":"ws1","version":"1.0.0"}"#,
    );
    let stub = compile_stub(&dir);

    let resolved = xqua(
        &home,
        &ws1,
        &[
            "toolchain",
            "resolve",
            "--tsgo",
            "--version",
            "0.1.0",
            "--path",
            stub.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(
        resolved.status.success(),
        "resolve --tsgo --path failed: {}\n{}",
        String::from_utf8_lossy(&resolved.stdout),
        String::from_utf8_lossy(&resolved.stderr)
    );
    let resolved_json = json_out(&resolved);
    let bin_path = resolved_json["data"]["tools"][0]["binary_path"]
        .as_str()
        .expect("binary_path in resolve");
    assert!(
        Path::new(bin_path).is_file(),
        "binary_path {bin_path} must exist"
    );
    assert!(Path::new(bin_path).starts_with(&home));

    let shown = xqua(&home, &ws1, &["toolchain", "show", "--tsgo", "--json"]);
    assert!(
        shown.status.success(),
        "show --tsgo failed: {}",
        String::from_utf8_lossy(&shown.stderr)
    );
    let shown_json = json_out(&shown);
    assert_eq!(
        shown_json["data"]["tools"][0]["binary_path"].as_str(),
        Some(bin_path)
    );

    // Fresh workspace without xqua.lock and empty PATH reuses staged tsgo from home.
    let ws2 = dir.join("ws2");
    write(
        &ws2.join("package.json"),
        r#"{"name":"ws2","version":"1.0.0"}"#,
    );
    let reused = command(&home, &ws2)
        .env("PATH", "")
        .args(["toolchain", "resolve", "--tsgo", "--json"])
        .output()
        .expect("xqua resolve --tsgo");
    assert!(
        reused.status.success(),
        "resolve --tsgo without PATH failed: {}\n{}",
        String::from_utf8_lossy(&reused.stdout),
        String::from_utf8_lossy(&reused.stderr)
    );
    let reused_json = json_out(&reused);
    assert_eq!(
        reused_json["data"]["tools"][0]["binary_path"].as_str(),
        Some(bin_path)
    );
    assert!(ws2.join("xqua.lock").is_file());
}

fn contains_bytes_in_tree(root: &Path, needle: &[u8]) -> bool {
    if !root.exists() {
        return false;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file()
                && let Ok(bytes) = fs::read(&path)
                && bytes.windows(needle.len()).any(|w| w == needle)
            {
                return true;
            }
        }
    }
    false
}

fn compile_node_bin_stub(dir: &Path) -> PathBuf {
    let src = dir.join("node_bin_stub.rs");
    fs::write(
        &src,
        r#"fn main() {
    let args: Vec<String> = std::env::args().collect();
    let script = args.get(1).expect("script path");
    let script_body = std::fs::read_to_string(script).expect("read script");
    assert!(
        script_body.contains("WRANGLER_CAS_MARKER_300"),
        "unexpected script body: {script_body}"
    );
    let node_path = std::env::var("NODE_PATH").expect("NODE_PATH");
    let pkg_json = std::path::Path::new(&node_path)
        .join("wrangler")
        .join("package.json");
    assert!(pkg_json.is_file(), "missing {}", pkg_json.display());
    let token = std::env::var("CLOUDFLARE_API_TOKEN").unwrap_or_default();
    let rest = args[2..].join(" ");
    let proof = format!(
        "args={rest}\ntoken_present={}\n",
        !token.is_empty()
    );
    std::fs::write("deploy_proof.txt", proof).expect("write proof");
    if !token.is_empty() {
        println!("DEPLOY_STDOUT={token}");
    }
}
"#,
    )
    .expect("node stub src");
    let out = dir.join(format!("node_stub{}", std::env::consts::EXE_SUFFIX));
    let status = Command::new("rustc")
        .arg("--edition=2021")
        .arg("-o")
        .arg(&out)
        .arg(&src)
        .status()
        .expect("rustc");
    assert!(status.success(), "rustc node stub failed");
    out
}

#[test]
fn js_offline_cas_install_and_locked_bin_task_with_pinned_node_and_scoped_secret() {
    let dir = unique("js-offline-bin-task");
    let home = init_home(&dir);
    let ws = dir.join("ws");

    let wrangler_tgz = make_tgz(&[
        (
            "package/package.json",
            0o644,
            br#"{"name":"wrangler","version":"3.0.0","bin":{"wrangler":"bin/wrangler.js"}}"#,
        ),
        (
            "package/bin/wrangler.js",
            0o644,
            b"#!/usr/bin/env node\n// WRANGLER_CAS_MARKER_300\n",
        ),
    ]);
    let wrangler_sri = sri_sha512(&wrangler_tgz);

    let server = xqua_test_support::registry::RegistryServer::start(vec![]).expect("server");
    let base = server.url();
    let tarball_url = format!("{base}wrangler/-/wrangler-3.0.0.tgz");
    let packument = json!({
        "name": "wrangler",
        "dist-tags": { "latest": "3.0.0" },
        "versions": {
            "3.0.0": {
                "dist": { "tarball": tarball_url, "integrity": wrangler_sri },
                "bin": { "wrangler": "bin/wrangler.js" }
            }
        }
    });
    server.set_entry(xqua_test_support::registry::RegistryEntry::new(
        "/wrangler",
        serde_json::to_vec(&packument).expect("packument"),
    ));
    server.set_entry(xqua_test_support::registry::RegistryEntry::new(
        "/wrangler/-/wrangler-3.0.0.tgz",
        wrangler_tgz,
    ));

    write(
        &ws.join("package.json"),
        r#"{"name":"site","version":"1.0.0","devDependencies":{"wrangler":"3.0.0"}}"#,
    );
    write(
        &ws.join("package-lock.json"),
        &json!({
            "name": "site",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "name": "site",
                    "version": "1.0.0",
                    "devDependencies": { "wrangler": "3.0.0" }
                },
                "node_modules/wrangler": {
                    "version": "3.0.0",
                    "resolved": tarball_url,
                    "integrity": wrangler_sri,
                    "dev": true,
                    "bin": { "wrangler": "bin/wrangler.js" }
                }
            }
        })
        .to_string(),
    );

    let node_stub = compile_node_bin_stub(&dir);
    let adopted = xqua(
        &home,
        &ws,
        &[
            "toolchain",
            "resolve",
            "--tool",
            "node",
            "--version",
            "22.11.0",
            "--path",
            node_stub.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(
        adopted.status.success(),
        "adopt node: {}\n{}",
        String::from_utf8_lossy(&adopted.stdout),
        String::from_utf8_lossy(&adopted.stderr)
    );

    let sandbox = if cfg!(windows) { "auto" } else { "require" };
    let dep_task_toml = if cfg!(windows) {
        format!(
            "[[tasks]]\nname = \"prep\"\n\
             argv = [\"cmd\", \"/C\", \"if defined CLOUDFLARE_API_TOKEN (echo LEAKED>dep_env.txt) else (echo CLEAN>dep_env.txt)\"]\n\
             outputs = [\"dep_env.txt\"]\nsandbox = \"{sandbox}\"\ncache = false\n"
        )
    } else {
        format!(
            "[[tasks]]\nname = \"prep\"\n\
             argv = [\"sh\", \"-c\", \"if [ -n \\\"$CLOUDFLARE_API_TOKEN\\\" ]; then printf LEAKED > dep_env.txt; else printf CLEAN > dep_env.txt; fi\"]\n\
             outputs = [\"dep_env.txt\"]\nsandbox = \"{sandbox}\"\ncache = false\n"
        )
    };
    write(
        &ws.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"site-ws\"\nmembers = []\n\n\
             {dep_task_toml}\n\
             [[tasks]]\nname = \"deploy_dry_run\"\ndepends_on = [\"prep\"]\n\
             argv = [\"wrangler\", \"deploy\", \"--dry-run\"]\n\
             outputs = [\"deploy_proof.txt\"]\nsandbox = \"{sandbox}\"\n\n\
             [[tasks]]\nname = \"deploy_via_node\"\n\
             argv = [\"node\", \"node_modules/.bin/wrangler\", \"versions\", \"upload\"]\n\
             sandbox = \"{sandbox}\"\ncache = false\n"
        ),
    );

    // 1. Populate CAS from loopback registry, then stop the server completely.
    let seeded = xqua(&home, &ws, &["fetch", "--registry", &base, "--json"]);
    assert!(
        seeded.status.success(),
        "seed fetch: {}\n{}",
        String::from_utf8_lossy(&seeded.stdout),
        String::from_utf8_lossy(&seeded.stderr)
    );
    drop(server);

    // 2. Offline CAS-verified fetch succeeds with zero network and zero worktree node_modules.
    let offline_fetch = xqua(&home, &ws, &["fetch", "--offline", "--json"]);
    assert!(
        offline_fetch.status.success(),
        "offline fetch: {}\n{}",
        String::from_utf8_lossy(&offline_fetch.stdout),
        String::from_utf8_lossy(&offline_fetch.stderr)
    );
    assert!(!ws.join("node_modules").exists());

    // 3. Run locked package bin in a sandboxed task with a single-task scoped secret.
    let secret = "cf_api_token_secret_000111222";
    let ran = command(&home, &ws)
        .env("CLOUDFLARE_API_TOKEN", secret)
        .args([
            "task",
            "run",
            "deploy_dry_run",
            "--secret-env",
            "CLOUDFLARE_API_TOKEN",
            "--json",
        ])
        .output()
        .expect("run deploy_dry_run");
    assert!(
        ran.status.success(),
        "deploy_dry_run failed: {}\n{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );
    let ran_json = json_out(&ran);
    assert_eq!(ran_json["data"]["exit"], 0);
    assert_eq!(
        ran_json["data"]["waves"][1]["tasks"][0]["mode"],
        "ephemeral"
    );
    assert_eq!(
        fs::read_to_string(ws.join("dep_env.txt"))
            .expect("dep_env")
            .trim(),
        "CLEAN"
    );
    let proof = fs::read_to_string(ws.join("deploy_proof.txt")).expect("deploy_proof");
    assert!(proof.contains("args=deploy --dry-run"), "{proof}");
    assert!(proof.contains("token_present=true"), "{proof}");
    assert!(!ws.join("node_modules").exists());
    assert!(!String::from_utf8_lossy(&ran.stdout).contains(secret));
    assert!(!String::from_utf8_lossy(&ran.stderr).contains(secret));
    for sub in ["cas", "events", "evidence", "journal"] {
        assert!(
            !contains_bytes_in_tree(&home.join(sub), secret.as_bytes()),
            "secret leaked into home/{sub}"
        );
    }

    // 4. Also verify explicit `node node_modules/.bin/wrangler ...` runs on pinned Node offline.
    let via_node = xqua(&home, &ws, &["task", "run", "deploy_via_node", "--json"]);
    assert!(
        via_node.status.success(),
        "deploy_via_node failed: {}\n{}",
        String::from_utf8_lossy(&via_node.stdout),
        String::from_utf8_lossy(&via_node.stderr)
    );
    let proof2 = fs::read_to_string(ws.join("deploy_proof.txt")).expect("deploy_proof2");
    assert!(proof2.contains("args=versions upload"), "{proof2}");
    assert!(proof2.contains("token_present=false"), "{proof2}");
    assert!(!ws.join("node_modules").exists());

    // 5. Cold home without CAS blobs fails closed offline for both fetch and task run.
    let cold_home = init_home(&dir.join("cold"));
    let cold_adopt = xqua(
        &cold_home,
        &ws,
        &[
            "toolchain",
            "resolve",
            "--tool",
            "node",
            "--version",
            "22.11.0",
            "--path",
            node_stub.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(cold_adopt.status.success());

    let cold_fetch = xqua(&cold_home, &ws, &["fetch", "--offline", "--json"]);
    assert!(!cold_fetch.status.success());
    assert_eq!(
        json_out(&cold_fetch)["error"]["code"],
        "registry.offline_miss"
    );

    let cold_task = xqua(
        &cold_home,
        &ws,
        &["task", "run", "deploy_via_node", "--json"],
    );
    assert!(!cold_task.status.success());
    assert_eq!(
        json_out(&cold_task)["error"]["code"],
        "registry.offline_miss"
    );
}
