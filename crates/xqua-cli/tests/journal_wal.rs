//! Journal and write-ahead barrier process tests over real engine runs:
//! effect ordering, crash views, durable gates, migration, and receipt
//! views rebuilt from the journal.

// These tests drive the real rustc and cargo 1.97.1 for Linux x86_64 and
// compare against that toolchain's exact behaviour. On any other target the
// file compiles to nothing, so the suite reports zero tests there.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::{
    collections::BTreeMap,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{Duration, UNIX_EPOCH},
};

use flate2::{Compression, write::GzEncoder};
use serde_json::Value;
use sha2::{Digest, Sha256};
use xqua_eco_rust::lock::CargoLock;
use xqua_home::{Home, MapEnv};
use xqua_os::{Host, LockMode};
use xqua_record::Receipts;
use xqua_test_support::registry::{RegistryEntry, RegistryServer};

mod common;

const BIN: &str = env!("CARGO_BIN_EXE_xqua");
const TOOLCHAIN: &str = "1.97.1-x86_64-unknown-linux-gnu";
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

fn command(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("XQUA_IN_SUITE")
        .env_remove("XQUA_IN_ACTION")
        .env_remove("XQUA_ACTION_KEY")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_JOBS")
        .env_remove("XQUA_TEST_HOOKS")
        .env_remove("XQUA_TEST_WAL_FAIL")
        .env_remove("XQUA_TEST_PUBLISHERS")
        .env_remove("XQUA_TEST_PUBLISH_HOLD")
        .env_remove("XQUA_TEST_DEV_KILL_AFTER");
    cmd
}

fn xqua(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    command(home, cwd).args(args).output().expect("run xqua")
}

#[cfg(feature = "test-hooks")]
fn xqua_env(home: &Path, cwd: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = command(home, cwd);
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("run xqua")
}

fn ok(output: &Output, what: &str) -> Value {
    assert!(
        output.status.success(),
        "{what} failed ({:?}):\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice::<Value>(&output.stdout)
        .map(|v| v["data"].clone())
        .unwrap_or(Value::Null)
}

fn error_code(output: &Output) -> String {
    let v: Value = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
    v["error"]["code"].as_str().unwrap_or("").to_string()
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    std::fs::write(path, text).expect("write");
}

fn git(cwd: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(cwd)
        .args(["-c", "user.name=T", "-c", "user.email=t@example.com"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdout(Stdio::null())
        .status()
        .expect("git");
    assert!(status.success(), "git {args:?}");
}

fn settle() {
    std::thread::sleep(Duration::from_millis(1100));
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn regdep_with_build(name: &str, with_build_rs: bool) -> Vec<u8> {
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        let mut files = vec![
            (
                "Cargo.toml",
                format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
            ),
            (
                "src/lib.rs",
                "pub fn seven() -> u32 {\n    7\n}\n".to_string(),
            ),
        ];
        if with_build_rs {
            files.push((
                "build.rs",
                "fn main() {\n    let out = std::env::var(\"OUT_DIR\").unwrap();\n    std::fs::write(std::path::Path::new(&out).join(\"gen.txt\"), \"ok\").unwrap();\n}\n".to_string(),
            ));
        }
        for (path, body) in files {
            let mut header = tar::Header::new_gnu();
            header
                .set_path(format!("{name}-0.1.0/{path}"))
                .expect("path");
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, body.as_bytes()).expect("append");
        }
        builder.finish().expect("finish");
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&tar_bytes).expect("gzip");
    encoder.finish().expect("gzip")
}

struct Fx {
    dir: PathBuf,
    home: PathBuf,
    ws: PathBuf,
    server: RegistryServer,
    #[cfg(feature = "test-hooks")]
    krate_sha: String,
}

fn fixture_with_opts(tag: &str, with_app_build_rs: bool) -> Fx {
    fixture_of(tag, with_app_build_rs, false)
}

fn fixture_of(tag: &str, with_app_build_rs: bool, with_dep_build_rs: bool) -> Fx {
    let dir = xqua_test_support::scratch(tag);
    let home = dir.join("home");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::write(
        home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    )
    .expect("config");
    let krate = regdep_with_build("regdep", with_dep_build_rs);
    let krate_sha = sha256(&krate);
    let server = RegistryServer::start(vec![
        RegistryEntry::new(
            format!("/{}", xqua_fetch::index::index_path("regdep")),
            format!(
                "{{\"name\":\"regdep\",\"vers\":\"0.1.0\",\"deps\":[],\"cksum\":\"{krate_sha}\",\"features\":{{}},\"yanked\":false}}\n",
            ),
        ),
        RegistryEntry::new("/crates/regdep/0.1.0/download", krate),
    ])
    .expect("registry");
    let port = server.port();
    server.set_entry(RegistryEntry::new(
        "/config.json",
        format!("{{\"dl\":\"http://127.0.0.1:{port}/crates\"}}").into_bytes(),
    ));
    let ws = dir.join("ws");
    init_checkout(&ws, &krate_sha, with_app_build_rs);
    ok(
        &xqua(&home, &ws, &["fetch", "--registry", &server.url()]),
        "xqua fetch",
    );
    Fx {
        dir,
        home,
        ws,
        server,
        #[cfg(feature = "test-hooks")]
        krate_sha,
    }
}

fn init_checkout(ws: &Path, krate_sha: &str, with_app_build_rs: bool) {
    write(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nregdep = \"=0.1.0\"\n",
    );
    write(
        &ws.join("src/main.rs"),
        "fn main() {\n    println!(\"{}\", regdep::seven());\n}\n",
    );
    if with_app_build_rs {
        write(
            &ws.join("build.rs"),
            "fn main() {\n    let out = std::env::var(\"OUT_DIR\").unwrap();\n    std::fs::write(std::path::Path::new(&out).join(\"stamp.txt\"), \"1\").unwrap();\n}\n",
        );
    }
    let lock = format!(
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"regdep\",\n]\n\n[[package]]\nname = \"regdep\"\nversion = \"0.1.0\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{krate_sha}\"\n",
    );
    let canonical = CargoLock::parse(lock.as_bytes())
        .expect("lock")
        .serialize()
        .expect("lock");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("lock");
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n/xqua.lock\n");
    git(ws, &["init", "-q", "-b", "main"]);
    git(ws, &["add", "-A"]);
    git(ws, &["commit", "-q", "-m", "init"]);
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EntryMeta {
    len: u64,
    mtime_ns: u128,
    mode: u32,
}

fn snapshot_tree(root: &Path, skip_hint: &dyn Fn(&str) -> bool) -> BTreeMap<String, EntryMeta> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if skip_hint(&rel) {
                continue;
            }
            let meta = std::fs::symlink_metadata(&path).expect("meta");
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            out.insert(
                rel,
                EntryMeta {
                    len: meta.len(),
                    mtime_ns,
                    mode: meta.permissions().mode() & 0o777,
                },
            );
        }
    }
    out
}

#[cfg(feature = "test-hooks")]
fn is_home_hint(rel: &str) -> bool {
    rel == ".migrate.lock"
        || rel == "build/shared/flock.probe"
        || rel.ends_with(".lock")
        || rel.starts_with("journal/")
        || rel.starts_with("cas/tmp/")
        || rel.starts_with("run/slots/")
        || rel.starts_with("build/receipts/")
        || rel.starts_with("build/vendor/used/")
        || rel.starts_with("build/engine/cfg/")
        || rel.starts_with("build/engine/owners/")
        || rel.starts_with("build/shared/clock/")
        || rel.starts_with("toolchains/")
        || (rel.starts_with("build/engine/dirs/")
            && (rel.contains("/stat") || rel.contains("/clock") || rel.contains(".clock")))
}

#[cfg(feature = "test-hooks")]
fn is_target_hint(rel: &str) -> bool {
    rel.starts_with(".xqua-engine/clock")
        || rel.starts_with(".xqua-engine/stat")
        || rel.ends_with(".fifo")
}

#[cfg(feature = "test-hooks")]
fn assert_wal_fail_leaves_no_effect(home: &Path, ws: &Path, label: &str) {
    let home_before = snapshot_tree(home, &is_home_hint);
    let target_before = snapshot_tree(&ws.join("target"), &is_target_hint);
    let out = xqua_env(
        home,
        ws,
        &["build", "--json"],
        &[("XQUA_TEST_HOOKS", "1"), ("XQUA_TEST_WAL_FAIL", "1")],
    );
    assert_ne!(out.status.code(), Some(0), "{label}: expected failure");
    assert_eq!(
        error_code(&out),
        "journal.barrier_failed",
        "{label}: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let home_after = snapshot_tree(home, &is_home_hint);
    let target_after = snapshot_tree(&ws.join("target"), &is_target_hint);
    assert_eq!(
        home_before, home_after,
        "{label}: home mutated before requested became durable"
    );
    assert_eq!(
        target_before, target_after,
        "{label}: target mutated before requested became durable"
    );
}

#[cfg(feature = "test-hooks")]
#[test]
fn test_wal_no_effect_before_requested_durable() {
    // 1. Cold build (and input-tree thread CAS put on first build).
    {
        let fx = fixture_with_opts("jw-wal-cold", false);
        assert_wal_fail_leaves_no_effect(&fx.home, &fx.ws, "cold");
    }

    // 2. Edited source (also exercises input-tree hashing thread put).
    {
        let fx = fixture_with_opts("jw-wal-edit", false);
        settle();
        ok(&xqua(&fx.home, &fx.ws, &["build", "--json"]), "warm");
        settle();
        write(
            &fx.ws.join("src/main.rs"),
            "fn main() {\n    println!(\"edited {}\", regdep::seven());\n}\n",
        );
        assert_wal_fail_leaves_no_effect(&fx.home, &fx.ws, "edited_source");
    }

    // 3. Deleted target/debug/<bin> (uplift barrier site).
    {
        let fx = fixture_with_opts("jw-wal-delbin", false);
        settle();
        ok(&xqua(&fx.home, &fx.ws, &["build", "--json"]), "warm");
        let bin = fx.ws.join("target/debug/app");
        assert!(bin.is_file());
        std::fs::remove_file(&bin).expect("remove bin");
        assert_wal_fail_leaves_no_effect(&fx.home, &fx.ws, "deleted_bin");
    }

    // 3b. Custom `--target-dir target/custom` (cold + deleted custom bin).
    {
        let fx = fixture_with_opts("jw-wal-custom-td", false);
        let custom = fx.ws.join("target/custom");
        let td_before = snapshot_tree(&custom, &is_target_hint);
        let out_cold = xqua_env(
            &fx.home,
            &fx.ws,
            &["build", "--target-dir", "target/custom", "--json"],
            &[("XQUA_TEST_HOOKS", "1"), ("XQUA_TEST_WAL_FAIL", "1")],
        );
        assert_eq!(out_cold.status.code(), Some(2));
        assert_eq!(error_code(&out_cold), "journal.barrier_failed");
        assert_eq!(td_before, snapshot_tree(&custom, &is_target_hint));

        settle();
        ok(
            &xqua(
                &fx.home,
                &fx.ws,
                &["build", "--target-dir", "target/custom", "--json"],
            ),
            "warm custom",
        );
        std::fs::remove_file(custom.join("debug/app")).expect("rm custom bin");
        let td_before_del = snapshot_tree(&custom, &is_target_hint);
        let out_del = xqua_env(
            &fx.home,
            &fx.ws,
            &["build", "--target-dir", "target/custom", "--json"],
            &[("XQUA_TEST_HOOKS", "1"), ("XQUA_TEST_WAL_FAIL", "1")],
        );
        assert_eq!(out_del.status.code(), Some(2));
        assert_eq!(error_code(&out_del), "journal.barrier_failed");
        assert_eq!(td_before_del, snapshot_tree(&custom, &is_target_hint));
    }

    // 4. Build-script rerun (OUT_DIR removal & script execution).
    {
        let fx = fixture_with_opts("jw-wal-buildrs", true);
        settle();
        ok(&xqua(&fx.home, &fx.ws, &["build", "--json"]), "warm");
        settle();
        write(
            &fx.ws.join("build.rs"),
            "fn main() {\n    let out = std::env::var(\"OUT_DIR\").unwrap();\n    std::fs::write(std::path::Path::new(&out).join(\"stamp.txt\"), \"2\").unwrap();\n}\n",
        );
        assert_wal_fail_leaves_no_effect(&fx.home, &fx.ws, "build_script_rerun");
    }

    // 5. Over-budget engine dir (engine GC barrier site).
    {
        let fx = fixture_with_opts("jw-wal-enggc", false);
        settle();
        ok(&xqua(&fx.home, &fx.ws, &["build", "--json"]), "warm 1");
        let ws2 = fx.dir.join("ws2");
        init_checkout(&ws2, &fx.krate_sha, false);
        settle();
        ok(&xqua(&fx.home, &ws2, &["build", "--json"]), "warm 2");
        let mut cfg = std::fs::read_to_string(fx.home.join("config.toml")).expect("cfg");
        cfg.push_str("\n[build]\nengine_dir_budget_bytes = 1\n");
        std::fs::write(fx.home.join("config.toml"), cfg).expect("write cfg");
        assert_wal_fail_leaves_no_effect(&fx.home, &fx.ws, "over_budget_engine_dir");
    }

    // 6. Damaged vendor file (vendor trash + rematerialize barrier site).
    {
        let fx = fixture_with_opts("jw-wal-vendor", false);
        settle();
        ok(&xqua(&fx.home, &fx.ws, &["build", "--json"]), "warm");
        let pkg = common::crate_dir(&fx.home, "regdep-0.1.0");
        let lib = pkg.join("src/lib.rs");
        std::fs::set_permissions(&pkg, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        std::fs::set_permissions(pkg.join("src"), std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        std::fs::write(&lib, b"pub fn seven() -> u32 { 99 }\n").expect("tamper");
        std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        std::fs::set_permissions(pkg.join("src"), std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        std::fs::set_permissions(&pkg, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        assert_wal_fail_leaves_no_effect(&fx.home, &fx.ws, "damaged_vendor_file");
    }

    // 7. Shared-store fetch from a second checkout.
    {
        let fx = fixture_with_opts("jw-wal-shared", false);
        settle();
        ok(&xqua(&fx.home, &fx.ws, &["build", "--json"]), "warm 1");
        let ws2 = fx.dir.join("ws2");
        init_checkout(&ws2, &fx.krate_sha, false);
        settle();
        assert_wal_fail_leaves_no_effect(&fx.home, &ws2, "shared_store_second_checkout");
    }
}

#[test]
fn test_write_ahead_single_owner() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut write_ahead_sites = Vec::new();
    let mut wal_fs_sites = Vec::new();
    for entry in std::fs::read_dir(&crates).expect("crates").flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if matches!(
            name.as_str(),
            "xqua-os" | "xqua-os-sim" | "xqua-rs" | "xqua-test-support"
        ) {
            continue;
        }
        let mut stack = vec![entry.path().join("src")];
        while let Some(path) = stack.pop() {
            if path.is_dir() {
                stack.extend(
                    std::fs::read_dir(&path)
                        .expect("dir")
                        .flatten()
                        .map(|e| e.path()),
                );
            } else if path.extension().is_some_and(|x| x == "rs")
                // Unit tests that make a barrier of their own.
                && !path.ends_with("xqua-bridge/src/crate_boot_tests.rs")
            {
                let text = std::fs::read_to_string(&path).expect("src");
                for (idx, line) in text.lines().enumerate() {
                    let code = line.split("//").next().unwrap_or("");
                    if code.contains("WriteAhead::new") {
                        write_ahead_sites.push(format!("{}:{}", path.display(), idx + 1));
                    }
                    if code.contains("WalFs::new") {
                        wal_fs_sites.push(format!("{}:{}", path.display(), idx + 1));
                    }
                }
            }
        }
    }
    assert_eq!(write_ahead_sites.len(), 1, "{write_ahead_sites:?}");
    assert_eq!(wal_fs_sites.len(), 1, "{wal_fs_sites:?}");
    assert!(
        write_ahead_sites[0].ends_with("xqua-cli/src/build.rs")
            || write_ahead_sites[0].contains("xqua-cli/src/build.rs:"),
        "{write_ahead_sites:?}"
    );
    assert!(
        wal_fs_sites[0].contains("xqua-cli/src/build.rs:"),
        "{wal_fs_sites:?}"
    );
}

#[test]
fn test_spawn_sites_enumerated() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let allow = [
        "xqua-os/src/",
        "xqua-build/src/scheduler.rs",
        "xqua-engine/src/cc_shim.rs",
        "xqua-engine/src/splice/mod.rs",
        "xqua-git/src/git.rs",
        "xqua-daemon/src/client.rs",
        "xqua-cli/src/upgrade.rs",
        "xqua-remote/src/ssh.rs",
    ];
    let mut offenders = Vec::new();
    for entry in std::fs::read_dir(&crates).expect("crates").flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if matches!(
            name.as_str(),
            "xqua-os-sim" | "xqua-rs" | "xqua-test-support"
        ) {
            continue;
        }
        let mut stack = vec![entry.path().join("src")];
        while let Some(path) = stack.pop() {
            if path.is_dir() {
                stack.extend(
                    std::fs::read_dir(&path)
                        .expect("dir")
                        .flatten()
                        .map(|e| e.path()),
                );
            } else if path.extension().is_some_and(|x| x == "rs") {
                let norm = path.to_string_lossy().replace('\\', "/");
                if allow.iter().any(|ok| norm.contains(ok)) {
                    continue;
                }
                let text = std::fs::read_to_string(&path).expect("src");
                let has_cmd = text.contains("process::Command") || text.contains("Command::new");
                let uses_probe = text.contains("spawn_probe(");
                for (idx, line) in text.lines().enumerate() {
                    let code = line.split("//").next().unwrap_or("");
                    if (code.contains("Command::new") && !uses_probe)
                        || (has_cmd
                            && !code.contains("scope.spawn")
                            && (code.contains(".spawn(")
                                || code.contains(".output(")
                                || code.contains(".status(")))
                    {
                        offenders.push(format!("{norm}:{}: {}", idx + 1, line.trim()));
                    }
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "unenumerated process spawn sites:\n{}",
        offenders.join("\n")
    );
}

/// The text of a path grant is for output only. A sandbox gets a grant as
/// `PathGrants`, never as a path that someone put into a `SandboxPolicy`.
#[test]
fn test_declared_grant_text_never_feeds_policy() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let allow = [
        "xqua-os/src/grants.rs",
        "xqua-cli/src/grants.rs",
        "xqua-workspace/src/model.rs",
        "xqua-workspace/src/config.rs",
        "xqua-workspace/src/gate.rs",
    ];
    let tests = [
        "xqua-os/src/grants_tests.rs",
        "xqua-home/src/path_grants.rs",
    ];
    let mut found = Vec::new();
    for entry in std::fs::read_dir(&crates).expect("crates").flatten() {
        let mut stack = vec![entry.path().join("src")];
        while let Some(path) = stack.pop() {
            if path.is_dir() {
                let entries = std::fs::read_dir(&path).expect("dir").flatten();
                stack.extend(entries.map(|e| e.path()));
            } else if path.extension().is_some_and(|x| x == "rs") {
                let norm = path.to_string_lossy().replace('\\', "/");
                let mut text = std::fs::read_to_string(&path).expect("src");
                if tests.iter().any(|file| norm.ends_with(file)) {
                    let end = if norm.ends_with("grants_tests.rs") {
                        0
                    } else {
                        text.find("#[cfg(test)]").expect("a test module")
                    };
                    text.truncate(end);
                }
                let reads = [".declared()", ".report()", "GrantSpec::declared"]
                    .iter()
                    .any(|name| text.contains(name));
                if !reads {
                    continue;
                }
                let name = allow.iter().find(|ok| norm.ends_with(*ok));
                let name = name.unwrap_or_else(|| panic!("{norm} reads the text of a grant"));
                assert!(
                    !text.contains("SandboxPolicy"),
                    "{norm} names SandboxPolicy"
                );
                found.push(*name);
            }
        }
    }
    assert!(found.contains(&"xqua-cli/src/grants.rs"), "{found:?}");
}

#[cfg(feature = "test-hooks")]
#[test]
fn test_dev_run_crash_views() {
    for (stage, expect_completed, expect_evidence) in [
        ("f2", false, false),
        ("f4", true, false),
        ("f5", true, true),
    ] {
        let fx = fixture_with_opts(&format!("jw-kill-{stage}"), false);
        settle();
        let out = xqua_env(
            &fx.home,
            &fx.ws,
            &["build", "--json"],
            &[
                ("XQUA_TEST_HOOKS", "1"),
                ("XQUA_TEST_DEV_KILL_AFTER", stage),
            ],
        );
        assert!(
            !out.status.success(),
            "{stage}: process should have aborted"
        );

        let ev_out = ok(&xqua(&fx.home, &fx.ws, &["events", "--json"]), "events");
        let kinds: Vec<&str> = ev_out["events"]
            .as_array()
            .expect("events")
            .iter()
            .filter_map(|e| e["kind"].as_str())
            .collect();
        assert!(
            kinds.contains(&"build.requested"),
            "{stage}: missing build.requested in {kinds:?}"
        );
        assert_eq!(
            kinds.contains(&"build.completed"),
            expect_completed,
            "{stage}: build.completed mismatch in {kinds:?}"
        );

        let rec_out = ok(
            &xqua(&fx.home, &fx.ws, &["evidence", "ls", "--json"]),
            "evidence ls",
        );
        let records = rec_out["records"].as_array().expect("records");
        assert_eq!(
            !records.is_empty(),
            expect_evidence,
            "{stage}: evidence mismatch: {records:?}"
        );
    }
}

#[test]
fn test_gate_appends_stay_durable() {
    let fx = fixture_with_opts("jw-gate-durable", false);
    let repo_add = ok(
        &xqua(
            &fx.home,
            &fx.dir,
            &["repo", "add", fx.ws.to_str().unwrap(), "--json"],
        ),
        "repo add",
    );
    let repo_id = repo_add["repo_id"].as_str().expect("repo_id").to_string();
    let wsdir = fx.dir.join("xws");
    ok(
        &xqua(
            &fx.home,
            &fx.dir,
            &[
                "workspace",
                "init",
                wsdir.to_str().unwrap(),
                "--name",
                "xws",
            ],
        ),
        "ws init",
    );
    let ws_toml = wsdir.join("xqua.toml");
    let text = format!(
        "[workspace]\nschema = 1\nname = \"xws\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n[sessions]\nlanding = \"gated\"\n\n[gates]\nrequired = [\"check\"]\n\n[[gates.checks]]\nname = \"check\"\nargv = [\"xqua\", \"check\"]\n"
    );
    std::fs::write(&ws_toml, text).expect("write xqua.toml");
    let sess = ok(
        &xqua(
            &fx.home,
            &wsdir,
            &[
                "session",
                "new",
                "--workspace",
                "xws",
                "--repo",
                "ws",
                "--slug",
                "s1",
                "--json",
            ],
        ),
        "session new",
    );
    let session_id = sess["id"].as_str().expect("id").to_string();
    let worktree = PathBuf::from(sess["repos"][0]["worktree"].as_str().expect("worktree"));
    ok(
        &xqua(&fx.home, &worktree, &["session", "open", &session_id]),
        "session open",
    );
    settle();

    // Warm gate once, then run a warm no-op gate: gate stays durable on every append
    // (at least 3 fsyncs already recorded before `receipt::write` runs) and leaves
    // `.synced` matching segment length.
    ok(
        &xqua(
            &fx.home,
            &worktree,
            &[
                "run",
                "--gate",
                "check",
                "--in",
                &session_id,
                "--json",
                "--",
                "xqua",
                "check",
            ],
        ),
        "gate 1",
    );
    ok(
        &xqua(
            &fx.home,
            &worktree,
            &[
                "run",
                "--gate",
                "check",
                "--in",
                &session_id,
                "--json",
                "--",
                "xqua",
                "check",
            ],
        ),
        "gate 2",
    );
    let mut receipt_paths: Vec<PathBuf> = std::fs::read_dir(fx.home.join("build/receipts"))
        .expect("receipts dir")
        .flatten()
        .map(|e| e.path())
        .collect();
    receipt_paths.sort();
    let latest_receipt: Value = serde_json::from_slice(
        &std::fs::read(receipt_paths.last().expect("receipt")).expect("read receipt"),
    )
    .expect("receipt json");
    let fsyncs = latest_receipt["io"]["fsyncs"]
        .as_u64()
        .expect("receipt.io.fsyncs");
    assert!(
        fsyncs >= 3,
        "gate appends must stay durable: got {fsyncs} fsyncs"
    );
    let seg_len = std::fs::metadata(fx.home.join("journal/s000001.jnl"))
        .expect("seg")
        .len();
    let synced = std::fs::read_to_string(fx.home.join("journal/s000001.synced")).expect("synced");
    let synced_end: u64 = synced
        .split_whitespace()
        .nth(2)
        .expect("end")
        .parse()
        .expect("u64");
    assert_eq!(synced_end, seg_len, "gate run commits every frame durably");
}

#[test]
fn test_daemon_stop_before_migration() {
    let dir = xqua_test_support::scratch("jw-daemon-v1");
    let home = dir.join("home");
    for sub in ["events", "evidence/records", "cas/tmp", "run"] {
        std::fs::create_dir_all(home.join(sub)).expect("dir");
    }
    std::fs::write(home.join("version"), "1\n").expect("v1");
    std::fs::write(home.join("config.toml"), "[daemon]\nenabled = false\n").expect("cfg");

    // Part A: without a running daemon, `daemon status` and `daemon stop`
    // skip `Home::ensure` and perform zero writes to the home.
    let before = snapshot_tree(&home, &|_| false);
    let st = ok(
        &xqua(&home, &dir, &["daemon", "status", "--json"]),
        "status",
    );
    assert_eq!(st["running"], false);
    let sp = ok(&xqua(&home, &dir, &["daemon", "stop", "--json"]), "stop");
    assert_eq!(sp["running"], false);
    let after = snapshot_tree(&home, &|_| false);
    assert_eq!(before, after, "daemon status/stop wrote to v1 home");
    assert_eq!(
        std::fs::read_to_string(home.join("version")).unwrap(),
        "1\n"
    );

    // Part B: hold `run/xquad.lock` exclusive (simulating a pre-migration
    // daemon); mutating commands like `xqua build` refuse
    // `home.migrate_daemon_running` while `version` stays 1.
    let lock_file = home.join("run/xquad.lock");
    let held = xqua_os::try_lock(&lock_file, LockMode::Exclusive)
        .expect("try_lock")
        .expect("lock free");
    let refused = xqua(&home, &dir, &["build", "--json"]);
    assert_eq!(refused.status.code(), Some(2));
    assert_eq!(error_code(&refused), "home.migrate_daemon_running");
    assert_eq!(
        std::fs::read_to_string(home.join("version")).unwrap(),
        "1\n"
    );
    drop(held);

    // Once released, `xqua events --json` migrates to version 2.
    ok(&xqua(&home, &dir, &["events", "--json"]), "migrate");
    assert_eq!(
        std::fs::read_to_string(home.join("version")).unwrap(),
        "2\n"
    );

    for sub in ["events", "evidence/records"] {
        let _ = std::fs::set_permissions(home.join(sub), std::fs::Permissions::from_mode(0o755));
    }
}

#[test]
fn test_receipt_view_fallback_to_journal() {
    let fx = fixture_with_opts("jw-receipt-fallback", false);
    settle();
    let built = ok(&xqua(&fx.home, &fx.ws, &["build", "--json"]), "build");
    let receipt_path = PathBuf::from(built["receipt_path"].as_str().expect("receipt_path"));
    let expected = built["receipt"].clone();
    assert!(receipt_path.is_file());

    let host = Host::real();
    let env = MapEnv::new().with_var("XQUA_HOME", fx.home.to_string_lossy().into_owned());
    let home = Home::resolve(&env, &host).expect("resolve");
    let receipts = Receipts::new(&home, &host);

    // 1. Missing view falls back to journal.
    std::fs::remove_file(&receipt_path).expect("remove view");
    assert_eq!(
        receipts.read(&receipt_path).expect("read missing"),
        expected
    );

    // 2. Stale/corrupt view falls back to journal.
    std::fs::write(&receipt_path, b"{\"stale\":true}").expect("stale view");
    assert_eq!(receipts.read(&receipt_path).expect("read stale"), expected);

    // 3. Default `xqua doctor` skips receipt rebuild; `xqua doctor --verify-cas` rebuilds stale/missing views.
    let fast_doc = ok(
        &xqua(&fx.home, &fx.ws, &["doctor", "--json"]),
        "doctor fast",
    );
    assert_eq!(fast_doc["ok"], true, "{fast_doc}");
    assert_eq!(
        std::fs::read(&receipt_path).expect("stale kept"),
        b"{\"stale\":true}"
    );
    let doc = ok(
        &xqua(&fx.home, &fx.ws, &["doctor", "--verify-cas", "--json"]),
        "doctor verify-cas",
    );
    assert_eq!(doc["ok"], true, "{doc}");
    let disk: Value =
        serde_json::from_slice(&std::fs::read(&receipt_path).expect("rebuilt")).expect("json");
    assert_eq!(disk, expected);

    // Also keep `_server` alive across the whole test.
    drop(fx.server);
}

#[test]
fn test_doctor_reports_missing_lock() {
    let fx = fixture_with_opts("jw-doctor-lock", false);
    settle();
    ok(&xqua(&fx.home, &fx.ws, &["build", "--json"]), "build");
    let clean = ok(
        &xqua(&fx.home, &fx.ws, &["doctor", "--json"]),
        "doctor clean",
    );
    assert_eq!(clean["ok"], true, "{clean}");

    for rel in ["events/log.lock", "evidence/log.lock", "state/roots.lock"] {
        let p = fx.home.join(rel);
        assert!(p.exists(), "{rel} should exist after build");
        std::fs::remove_file(&p).expect("remove lock");
        let report = ok(
            &xqua(&fx.home, &fx.ws, &["doctor", "--json"]),
            "doctor missing",
        );
        assert_eq!(report["ok"], false, "{rel}: {report}");
        let locks_check = report["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .find(|c| c["name"] == "locks")
            .expect("locks check");
        assert_eq!(locks_check["ok"], false, "{locks_check}");
        assert!(
            locks_check["detail"].as_str().unwrap_or("").contains(rel),
            "{locks_check}"
        );
        std::fs::write(&p, b"").expect("restore lock");
    }
}

/// A build with one job whose publications wait until `hold` is gone.
#[cfg(feature = "test-hooks")]
struct HeldBuild {
    hold: PathBuf,
    child: std::process::Child,
}

#[cfg(feature = "test-hooks")]
impl HeldBuild {
    fn start(fx: &Fx) -> Self {
        let hold = fx.dir.join("hold");
        write(&hold, "");
        let child = command(&fx.home, &fx.ws)
            .args(["build", "-j", "1", "--json"])
            .env("XQUA_TEST_HOOKS", "1")
            .env("XQUA_TEST_PUBLISHERS", "1")
            .env("XQUA_TEST_PUBLISH_HOLD", &hold)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn xqua");
        let mut build = HeldBuild { hold, child };
        let held = build.hold.with_extension("held");
        build.wait_for("a publication", || held.exists());
        build
    }

    /// Wait for `done` while the build still runs.
    fn wait_for(&mut self, what: &str, done: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(120);
        while !done() {
            let ended = self.child.try_wait().expect("wait");
            assert!(ended.is_none(), "the build ended before {what}: {ended:?}");
            if std::time::Instant::now() > deadline {
                let _ = self.child.kill();
                panic!("no {what} while a publication was held");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn release(self) -> Output {
        std::fs::remove_file(&self.hold).expect("release");
        self.child.wait_with_output().expect("wait")
    }
}

/// Whether `dir` holds, at any depth, a file whose name `wanted` accepts.
#[cfg(feature = "test-hooks")]
fn holds_file(dir: &Path, wanted: &dyn Fn(&str) -> bool) -> bool {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .any(|entry| {
            let path = entry.path();
            if path.is_dir() {
                holds_file(&path, wanted)
            } else {
                wanted(&entry.file_name().to_string_lossy())
            }
        })
}

/// With threads of its own, a publication does not keep the next unit from its job
/// slot. The build still ends after it, and with its error.
#[cfg(feature = "test-hooks")]
#[test]
fn test_publish_does_not_hold_a_job() {
    let fx = fixture_with_opts("publish-hold", false);
    let mut build = HeldBuild::start(&fx);
    let engine = fx.home.join("build/engine");
    build.wait_for("compile of app", || {
        holds_file(&engine, &|name| name.starts_with("app-"))
    });
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        build.child.try_wait().expect("wait").is_none(),
        "the build ended before its last publication"
    );
    // The publication cannot write now.
    let stages = fx.home.join("build/shared/tmp");
    std::fs::create_dir_all(&stages).expect("stages");
    let mode = |mode| {
        std::fs::set_permissions(&stages, std::fs::Permissions::from_mode(mode)).expect("chmod");
    };
    mode(0o500);
    let failed = build.release();
    mode(0o700);
    let text = String::from_utf8_lossy(&failed.stderr);
    assert!(!failed.status.success(), "{text}");
    assert!(text.contains("error[build.store_write]: regdep"), "{text}");
    ok(&xqua(&fx.home, &fx.ws, &["build", "--json"]), "next build");
}

/// Ctrl-C ends the publications that wait, with their claims. The next build runs
/// the script again and publishes it.
#[cfg(feature = "test-hooks")]
#[test]
fn test_cancel_drops_waiting_publications() {
    let fx = fixture_of("publish-cancel", false, true);
    let mut build = HeldBuild::start(&fx);
    // The compiled build script is held, and the run of it waits behind.
    let shared = fx.home.join("build/shared");
    build.wait_for("run of the build script", || {
        holds_file(&shared, &|name| name == "gen.txt")
    });
    std::thread::sleep(Duration::from_millis(500));
    let killed = Command::new("kill")
        .args(["-INT", &build.child.id().to_string()])
        .status()
        .expect("kill");
    assert!(killed.success());
    std::thread::sleep(Duration::from_millis(300));
    let cancelled = build.release();
    let text = String::from_utf8_lossy(&cancelled.stderr);
    assert_eq!(cancelled.status.code(), Some(130), "{text}");
    assert!(!text.contains("error["), "{text}");
    let published = || holds_file(&shared.join("r"), &|name| name == "entry.json");
    assert!(!published(), "the run was published after the cancel");
    ok(&xqua(&fx.home, &fx.ws, &["build", "--json"]), "next build");
    assert!(published(), "the next build did not publish the run");
}
