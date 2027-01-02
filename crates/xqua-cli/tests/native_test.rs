//! Process tests for native `xqua test`, test targets, doctests,
//! gates, write-ahead barrier, Cargo 1.97.1 test oracle, and self-dogfooding.

// These tests drive the real rustc and cargo 1.97.1 for Linux x86_64 and
// compare against that toolchain's exact behaviour. On any other target the
// file compiles to nothing, so the suite reports zero tests there.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

use flate2::{Compression, write::GzEncoder};
use serde_json::Value;
use sha2::{Digest, Sha256};
use xqua_eco_rust::lock::CargoLock;
use xqua_test_support::registry::{RegistryEntry, RegistryServer};

mod common;

const BIN: &str = env!("CARGO_BIN_EXE_xqua");
const TOOLCHAIN: &str = "1.97.1-x86_64-unknown-linux-gnu";
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

fn command(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
        // Fixture toolchains sit in the scratch directory beside the home.
        .env("XQUA_TRUSTED_TOOLCHAINS", home.parent().expect("scratch"))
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
        .env_remove("CARGO_TARGET_TMPDIR")
        .env_remove("CARGO_BUILD_JOBS")
        .env_remove("RUST_TEST_THREADS")
        .env_remove("XQUA_TEST_HOOKS")
        .env_remove("XQUA_TEST_WAL_FAIL")
        .env_remove("XQUA_TEST_DEV_KILL_AFTER")
        .env_remove("XQUA_TEST_WORKER_PANIC");
    cmd
}

fn xqua(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    command(home, cwd).args(args).output().expect("run xqua")
}

fn xqua_env(home: &Path, cwd: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = command(home, cwd);
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("run xqua")
}

fn ok(output: &Output, what: &str) {
    assert!(
        output.status.success(),
        "{what} failed ({:?}):\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}): {}\nstderr: {}",
            stdout(output),
            stderr(output)
        )
    })
}

fn error_code(output: &Output) -> String {
    let value: Value = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
    value["error"]["code"].as_str().unwrap_or("").to_string()
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    std::fs::write(path, text).expect("write");
}

fn script(path: &Path, body: &str) {
    write(path, body);
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

fn git(cwd: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdout(Stdio::null())
        .status()
        .expect("git");
    assert!(status.success(), "git {args:?} failed in {}", cwd.display());
}

fn commit_all(cwd: &Path, message: &str) {
    git(cwd, &["add", "-A"]);
    git(
        cwd,
        &[
            "-c",
            "user.name=E2E",
            "-c",
            "user.email=e2e@example.com",
            "commit",
            "-q",
            "-m",
            message,
        ],
    );
}

fn settle() {
    std::thread::sleep(Duration::from_millis(1100));
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn reg_alpha() -> Vec<u8> {
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        let files = [
            (
                "Cargo.toml",
                "[package]\nname = \"alpha\"\nversion = \"1.0.0\"\nedition = \"2021\"\n",
            ),
            (
                "src/lib.rs",
                "pub fn alpha() -> &'static str {\n    \"alpha\"\n}\n",
            ),
        ];
        for (path, body) in files {
            let mut header = tar::Header::new_gnu();
            header
                .set_path(format!("alpha-1.0.0/{path}"))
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
    encoder.finish().expect("finish gzip")
}

struct Fx {
    dir: PathBuf,
    home: PathBuf,
    ws: PathBuf,
    _server: RegistryServer,
}

fn write_test_workspace(ws: &Path, alpha_sha: &str) {
    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\", \"util\", \"devhelper\"]\n\n[profile.test]\nopt-level = 1\n",
    );
    write(
        &ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[features]\nfail_both = [\"util/fail_both\"]\n\n[dependencies]\nalpha = \"=1.0.0\"\nutil = { path = \"../util\" }\n\n[dev-dependencies]\nalpha = \"=1.0.0\"\ndevhelper = { path = \"../devhelper\" }\n\n[[test]]\nname = \"custom_harness\"\npath = \"tests/custom_harness.rs\"\nharness = false\n",
    );
    write(
        &ws.join("app/src/main.rs"),
        "fn main() {\n    println!(\"APP_OK {} {}\", alpha::alpha(), util::add(1, 2));\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn bin_app_ok() {\n        assert_eq!(util::add(3, 4), 7);\n        assert_eq!(devhelper::help(), 9);\n    }\n}\n",
    );
    write(
        &ws.join("app/tests/it.rs"),
        r##"use std::process::Command;

#[test]
fn integration_reads_bin_exe_and_tmpdir() {
    let bin = env!("CARGO_BIN_EXE_app");
    let out = Command::new(bin).output().expect("spawn app");
    assert!(out.status.success(), "app failed: {out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "APP_OK alpha 3");

    let tmp = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    assert!(tmp.is_dir(), "CARGO_TARGET_TMPDIR missing: {}", tmp.display());
    let marker = tmp.join(format!("it-{}.txt", std::process::id()));
    std::fs::write(&marker, "ok").expect("write tmpdir");
    let _ = std::fs::remove_file(&marker);

    assert!(
        std::env::var_os("XQUA_IN_ACTION").is_none(),
        "XQUA_IN_ACTION must not be set on ephemeral test binaries"
    );

    if let Ok(xqua_bin) = std::env::var("XQUA_BIN_FOR_TEST") {
        let sub_root = tmp.join(format!("child-xqua-{}", std::process::id()));
        let sub_home = sub_root.join("home");
        let sub_ws = sub_root.join("ws");
        std::fs::create_dir_all(&sub_home).expect("sub home");
        std::fs::create_dir_all(sub_ws.join("src")).expect("sub ws");
        std::fs::write(
            sub_home.join("config.toml"),
            "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
        )
        .expect("sub config");
        std::fs::write(
            sub_ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\".\"]\n\n[package]\nname = \"sub\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .expect("sub manifest");
        std::fs::write(sub_ws.join("src/lib.rs"), "pub fn sub() -> u32 { 1 }\n").expect("sub lib");
        std::fs::write(
            sub_ws.join("Cargo.lock"),
            "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"sub\"\nversion = \"0.1.0\"\n",
        )
        .expect("sub lock");
        std::fs::write(
            sub_ws.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.97.1-x86_64-unknown-linux-gnu\"\n",
        )
        .expect("sub tc");
        let child = Command::new(&xqua_bin)
            .current_dir(&sub_ws)
            .env("XQUA_HOME", &sub_home)
            .env_remove("RUSTC_WRAPPER")
            .env_remove("RUSTC_WORKSPACE_WRAPPER")
            .env_remove("RUSTFLAGS")
            .args(["check", "--json"])
            .output()
            .expect("spawn child xqua");
        assert!(
            child.status.success(),
            "child xqua check failed ({:?}): stdout={} stderr={}",
            child.status.code(),
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        let _ = std::fs::remove_dir_all(&sub_root);
    }
    if let Ok(wal_marker) = std::env::var("WAL_TEST_MARKER_FILE") {
        std::fs::write(wal_marker, "ran").expect("wal marker");
    }
}

#[cfg(feature = "fail_both")]
#[test]
fn integration_fails() {
    panic!("boom_it");
}
"##,
    );
    write(
        &ws.join("app/tests/custom_harness.rs"),
        r#"fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--check-in-arg") {
        assert!(
            args.windows(2).any(|w| w == ["--in", "foo"]),
            "missing --in foo in {args:?}"
        );
    }
    if args.iter().any(|a| a == "--check-via-arg") {
        assert!(
            args.windows(2).any(|w| w == ["--via", "cargo"]),
            "missing --via cargo in {args:?}"
        );
    }
    println!("CUSTOM_HARNESS_OK");
}
"#,
    );
    write(
        &ws.join("util/Cargo.toml"),
        "[package]\nname = \"util\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[features]\nfail_doc = []\nfail_both = []\n\n[dev-dependencies]\ndevhelper = { path = \"../devhelper\" }\n",
    );
    write(
        &ws.join("app/build.rs"),
        "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n    println!(\"cargo:rustc-link-arg-tests=-Wl,--allow-shlib-undefined\");\n}\n",
    );
    write(
        &ws.join("util/src/lib.rs"),
        r#"/// Adds two numbers.
///
/// ```
/// assert_eq!(util::add(2, 3), 5);
/// ```
///
/// ```compile_fail
/// let x: i32 = "not an int";
/// let _ = x;
/// ```
pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

/// Broken doctest gated on `fail_doc`.
///
/// ```
/// assert_eq!(util::add(1, 1), 99);
/// ```
#[cfg(feature = "fail_doc")]
pub fn broken_doc() {}

#[cfg(test)]
mod tests {
    #[test]
    fn unit_util_ok() {
        println!("NOCAPTURE_MARKER_2T");
        assert_eq!(super::add(2, 2), 4);
        assert_eq!(devhelper::help(), 9);
    }

    #[test]
    fn unit_util_other() {
        assert_eq!(super::add(1, 1), 2);
    }

    #[cfg(feature = "fail_both")]
    #[test]
    fn unit_util_fail() {
        panic!("boom_util");
    }
}
"#,
    );
    write(
        &ws.join("devhelper/Cargo.toml"),
        "[package]\nname = \"devhelper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nutil = { path = \"../util\" }\n",
    );
    write(
        &ws.join("devhelper/src/lib.rs"),
        "pub fn help() -> i32 {\n    util::add(4, 5)\n}\n",
    );

    let lock = format!(
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n\
        [[package]]\nname = \"alpha\"\nversion = \"1.0.0\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{alpha_sha}\"\n\n\
        [[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"alpha\",\n \"devhelper\",\n \"util\",\n]\n\n\
        [[package]]\nname = \"devhelper\"\nversion = \"0.1.0\"\ndependencies = [\n \"util\",\n]\n\n\
        [[package]]\nname = \"util\"\nversion = \"0.1.0\"\ndependencies = [\n \"devhelper\",\n]\n"
    );
    let canonical = CargoLock::parse(lock.as_bytes())
        .expect("fixture lock")
        .serialize()
        .expect("serialize");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("lock");
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");
}

fn fixture(tag: &str) -> Fx {
    let dir = xqua_test_support::scratch(tag);
    let home = dir.join("home");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::write(
        home.join("config.toml"),
        // A test of this workspace starts `xqua`, which reads the user's toolchains.
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n\n[test]\nsandbox = \"trace\"\n",
    )
    .expect("config");
    let alpha = reg_alpha();
    let alpha_sha = sha256(&alpha);
    let server = RegistryServer::start(vec![
        RegistryEntry::new(
            format!("/{}", xqua_fetch::index::index_path("alpha")),
            format!(
                "{{\"name\":\"alpha\",\"vers\":\"1.0.0\",\"deps\":[],\"cksum\":\"{alpha_sha}\",\"features\":{{}},\"yanked\":false}}\n"
            ),
        ),
        RegistryEntry::new("/crates/alpha/1.0.0/download", alpha),
    ])
    .expect("registry");
    let port = server.port();
    server.set_entry(RegistryEntry::new(
        "/config.json",
        format!("{{\"dl\":\"http://127.0.0.1:{port}/crates\"}}").into_bytes(),
    ));
    let ws = dir.join("ws");
    write_test_workspace(&ws, &alpha_sha);
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    ok(
        &xqua(&home, &ws, &["fetch", "--registry", &server.url()]),
        "xqua fetch",
    );
    settle();
    Fx {
        dir,
        home,
        ws,
        _server: server,
    }
}

#[test]
fn test_native_test_targets_and_doctests() {
    let fx = fixture("native-test-targets");

    // 1. `xqua check --all-targets` compiles lib, bin, lib test, bin test, and integration tests.
    let checked = xqua(&fx.home, &fx.ws, &["check", "--all-targets", "--json"]);
    ok(&checked, "check --all-targets");
    let check_units: Vec<String> = json(&checked)["data"]["receipt"]["units"]
        .as_array()
        .expect("units")
        .iter()
        .filter_map(|u| u["unit"].as_str().map(str::to_string))
        .collect();
    for expected in [
        "util 0.1.0 (lib)",
        "util 0.1.0 (lib test)",
        "app 0.1.0 (bin app)",
        "app 0.1.0 (bin app test)",
        "app 0.1.0 (test it)",
        "app 0.1.0 (test custom_harness)",
    ] {
        assert!(
            check_units.iter().any(|u| u == expected),
            "missing {expected} in {check_units:?}"
        );
    }

    // 2. Full `xqua test --json` runs unit, bin unit, integration (CARGO_BIN_EXE + TMPDIR + child xqua),
    //    harness=false, and doctests (including compile_fail).
    let full = xqua_env(
        &fx.home,
        &fx.ws,
        &["test", "--json"],
        &[("XQUA_BIN_FOR_TEST", BIN)],
    );
    ok(&full, "xqua test --json");
    let data = json(&full)["data"].clone();
    assert_eq!(data["engine"], "native");
    let tests = &data["tests"];
    assert_eq!(tests["failed"], 0, "{data}");
    assert_eq!(tests["doctests_failed"], 0, "{data}");
    assert_eq!(tests["no_run"], false, "{data}");
    assert!(
        tests["passed"].as_u64().unwrap_or(0) >= 4,
        "expected lib + bin + it tests: {data}"
    );
    assert!(
        tests["doctests_passed"].as_u64().unwrap_or(0) >= 2,
        "expected passing + compile_fail doctests: {data}"
    );
    assert!(
        stderr(&full).contains("CUSTOM_HARNESS_OK"),
        "harness=false output missing from stderr under --json: {}",
        stderr(&full)
    );

    // 3. Human output (without --json): test output on stdout, summary on stderr.
    let human = xqua(&fx.home, &fx.ws, &["test", "-p", "util", "--lib"]);
    ok(&human, "xqua test human");
    assert!(
        stdout(&human).contains("test result: ok."),
        "stdout: {}",
        stdout(&human)
    );
    assert!(
        stderr(&human).contains("tests:"),
        "stderr: {}",
        stderr(&human)
    );

    // 4. Failing doctest exits 101 and increments doctests_failed.
    let fail_doc = xqua(
        &fx.home,
        &fx.ws,
        &[
            "test",
            "-p",
            "util",
            "--features",
            "fail_doc",
            "--doc",
            "--json",
        ],
    );
    assert_eq!(fail_doc.status.code(), Some(101), "{}", stderr(&fail_doc));
    let fail_doc_env = json(&fail_doc);
    assert_eq!(fail_doc_env["ok"], false, "{fail_doc_env}");
    assert_eq!(fail_doc_env["data"]["exit"], 101, "{fail_doc_env}");
    assert!(fail_doc_env.get("error").is_none(), "{fail_doc_env}");
    let fail_doc_data = fail_doc_env["data"].clone();
    assert!(
        fail_doc_data["tests"]["doctests_failed"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "{fail_doc_data}"
    );

    // 5. Target selectors: --lib, --bins, --bin, --tests, --test, --doc, --all-targets.
    let lib_only = xqua(&fx.home, &fx.ws, &["test", "-p", "util", "--lib", "--json"]);
    ok(&lib_only, "--lib");
    assert_eq!(json(&lib_only)["data"]["tests"]["passed"], 2);
    assert_eq!(json(&lib_only)["data"]["tests"]["doctests_passed"], 0);

    let bins_only = xqua(&fx.home, &fx.ws, &["test", "--bins", "--json"]);
    ok(&bins_only, "--bins");
    assert_eq!(json(&bins_only)["data"]["tests"]["passed"], 1);
    assert_eq!(json(&bins_only)["data"]["tests"]["doctests_passed"], 0);

    let bin_app = xqua(&fx.home, &fx.ws, &["test", "--bin", "app", "--json"]);
    ok(&bin_app, "--bin app");
    assert_eq!(json(&bin_app)["data"]["tests"]["passed"], 1);
    assert_eq!(json(&bin_app)["data"]["tests"]["doctests_passed"], 0);

    let tests_only = xqua(&fx.home, &fx.ws, &["test", "--tests", "--json"]);
    ok(&tests_only, "--tests");
    assert!(
        json(&tests_only)["data"]["tests"]["passed"]
            .as_u64()
            .unwrap_or(0)
            >= 4
    );
    assert_eq!(json(&tests_only)["data"]["tests"]["doctests_passed"], 0);

    let it_only = xqua(&fx.home, &fx.ws, &["test", "--test", "it", "--json"]);
    ok(&it_only, "--test it");
    assert_eq!(json(&it_only)["data"]["tests"]["passed"], 1);
    assert_eq!(json(&it_only)["data"]["tests"]["doctests_passed"], 0);

    let doc_only = xqua(&fx.home, &fx.ws, &["test", "-p", "util", "--doc", "--json"]);
    ok(&doc_only, "--doc");
    assert!(
        json(&doc_only)["data"]["tests"]["doctests_passed"]
            .as_u64()
            .unwrap_or(0)
            >= 2
    );
    assert_eq!(json(&doc_only)["data"]["tests"]["passed"], 0);

    let all_targets = xqua(&fx.home, &fx.ws, &["test", "--all-targets", "--json"]);
    ok(&all_targets, "--all-targets");
    assert!(
        json(&all_targets)["data"]["tests"]["passed"]
            .as_u64()
            .unwrap_or(0)
            >= 4
    );
    assert_eq!(json(&all_targets)["data"]["tests"]["doctests_passed"], 0);

    // 6. TESTNAME filter and `-- --nocapture`.
    let filtered = xqua(
        &fx.home,
        &fx.ws,
        &["test", "-p", "util", "--lib", "unit_util_ok", "--json"],
    );
    ok(&filtered, "TESTNAME filter");
    assert_eq!(json(&filtered)["data"]["tests"]["passed"], 1);

    let nocap = xqua(
        &fx.home,
        &fx.ws,
        &[
            "test",
            "-p",
            "util",
            "--lib",
            "unit_util_ok",
            "--json",
            "--",
            "--nocapture",
        ],
    );
    ok(&nocap, "-- --nocapture");
    assert!(
        stderr(&nocap).contains("NOCAPTURE_MARKER_2T"),
        "{}",
        stderr(&nocap)
    );

    // 7. `-- --in foo` and `-- --via cargo` pass through untouched past `--`.
    let pass_in = xqua(
        &fx.home,
        &fx.ws,
        &[
            "test",
            "--json",
            "--test",
            "custom_harness",
            "--",
            "--check-in-arg",
            "--in",
            "foo",
        ],
    );
    ok(&pass_in, "-- --in foo");

    let pass_via = xqua(
        &fx.home,
        &fx.ws,
        &[
            "test",
            "--json",
            "--test",
            "custom_harness",
            "--",
            "--check-via-arg",
            "--via",
            "cargo",
        ],
    );
    ok(&pass_via, "-- --via cargo");
    assert_eq!(json(&pass_via)["data"]["engine"], "native");

    // 8. Fail-fast vs --no-fail-fast across failing suites (--sequential and default parallel).
    let fail_fast_seq = xqua(
        &fx.home,
        &fx.ws,
        &[
            "test",
            "-p",
            "app",
            "-p",
            "util",
            "--features",
            "fail_both",
            "--tests",
            "--sequential",
            "--json",
        ],
    );
    assert_eq!(
        fail_fast_seq.status.code(),
        Some(101),
        "{}",
        stderr(&fail_fast_seq)
    );
    let fail_fast_seq_env = json(&fail_fast_seq);
    assert_eq!(fail_fast_seq_env["ok"], false, "{fail_fast_seq_env}");
    assert_eq!(
        fail_fast_seq_env["data"]["exit"], 101,
        "{fail_fast_seq_env}"
    );
    assert!(
        fail_fast_seq_env.get("error").is_none(),
        "{fail_fast_seq_env}"
    );
    assert_eq!(fail_fast_seq_env["data"]["tests"]["failed"], 1);

    let fail_fast = xqua(
        &fx.home,
        &fx.ws,
        &[
            "test",
            "-p",
            "app",
            "-p",
            "util",
            "--features",
            "fail_both",
            "--tests",
            "--json",
        ],
    );
    assert_eq!(fail_fast.status.code(), Some(101), "{}", stderr(&fail_fast));
    let fail_fast_env = json(&fail_fast);
    assert_eq!(fail_fast_env["ok"], false, "{fail_fast_env}");
    assert_eq!(fail_fast_env["data"]["exit"], 101, "{fail_fast_env}");
    assert!(fail_fast_env.get("error").is_none(), "{fail_fast_env}");
    let par_failed = fail_fast_env["data"]["tests"]["failed"]
        .as_u64()
        .unwrap_or(0);
    assert!(
        (1..=2).contains(&par_failed),
        "expected 1 or 2 failing tests under parallel fail-fast: {fail_fast_env}"
    );

    let no_fail_fast = xqua(
        &fx.home,
        &fx.ws,
        &[
            "test",
            "-p",
            "app",
            "-p",
            "util",
            "--features",
            "fail_both",
            "--tests",
            "--no-fail-fast",
            "--json",
        ],
    );
    assert_eq!(
        no_fail_fast.status.code(),
        Some(101),
        "{}",
        stderr(&no_fail_fast)
    );
    assert!(
        json(&no_fail_fast)["data"]["tests"]["failed"]
            .as_u64()
            .unwrap_or(0)
            >= 2,
        "{}",
        json(&no_fail_fast)
    );

    // 9. `--no-run`: warm rerun executes 0 units and 0 suites.
    settle();
    let norun_1 = xqua(&fx.home, &fx.ws, &["test", "--no-run", "--json"]);
    ok(&norun_1, "test --no-run 1");
    assert_eq!(json(&norun_1)["data"]["tests"]["no_run"], true);
    assert_eq!(json(&norun_1)["data"]["tests"]["suites"], 0);

    let norun_2 = xqua(&fx.home, &fx.ws, &["test", "--no-run", "--json"]);
    ok(&norun_2, "test --no-run 2");
    let nr2 = json(&norun_2)["data"].clone();
    assert_eq!(nr2["executed"], 0, "{nr2}");
    assert_eq!(nr2["tests"]["no_run"], true, "{nr2}");
    assert_eq!(nr2["tests"]["suites"], 0, "{nr2}");

    // 10. Refused flag combinations exit 2 `conformance.argv_unsupported`.
    for bad in [
        &["test", "--doc", "--lib", "--json"][..],
        &["build", "--doc", "--json"][..],
        &["check", "--no-run", "--json"][..],
        &["build", "--sequential", "--json"][..],
        &["check", "--sequential", "--json"][..],
        &["clippy", "--sequential", "--json"][..],
    ] {
        let out = xqua(&fx.home, &fx.ws, bad);
        assert_eq!(out.status.code(), Some(2), "{bad:?}: {}", stderr(&out));
        assert_eq!(error_code(&out), "conformance.argv_unsupported", "{bad:?}");
    }
}

#[test]
fn test_test_gate_and_write_ahead_barrier() {
    let fx = fixture("native-test-gate");
    let repo_add = xqua(
        &fx.home,
        &fx.dir,
        &["repo", "add", fx.ws.to_str().unwrap(), "--json"],
    );
    ok(&repo_add, "repo add");
    let repo_id = json(&repo_add)["data"]["repo_id"]
        .as_str()
        .expect("repo_id")
        .to_string();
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
                "xws2t",
            ],
        ),
        "workspace init",
    );
    let ws_toml = wsdir.join("xqua.toml");
    write(
        &ws_toml,
        &format!(
            "[workspace]\nschema = 1\nname = \"xws2t\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
            [sessions]\nlanding = \"gated\"\n\n\
            [gates]\nrequired = [\"test\"]\n\n\
            [[gates.checks]]\nname = \"test\"\nargv = [\"xqua\", \"test\"]\n"
        ),
    );
    let created = xqua(
        &fx.home,
        &wsdir,
        &[
            "session",
            "new",
            "--workspace",
            "xws2t",
            "--repo",
            "ws",
            "--slug",
            "s1",
            "--json",
        ],
    );
    ok(&created, "session new");
    let session = json(&created)["data"]["id"]
        .as_str()
        .expect("session id")
        .to_string();
    let worktree = PathBuf::from(
        json(&created)["data"]["repos"][0]["worktree"]
            .as_str()
            .expect("worktree"),
    );
    ok(
        &xqua(&fx.home, &worktree, &["session", "open", &session]),
        "session open",
    );
    settle();

    let gate_records = || -> Vec<Value> {
        let out = xqua(
            &fx.home,
            &worktree,
            &[
                "evidence",
                "ls",
                "--session",
                &session,
                "--kind",
                "gate",
                "--json",
            ],
        );
        ok(&out, "evidence ls gate");
        json(&out)["data"]["records"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    };

    // 1. Passing `xqua run --gate test --in <sess> --json -- xqua test` seals gate evidence
    //    and routes test output to stderr so stdout is pure JSON.
    let pass_gate = xqua(
        &fx.home,
        &worktree,
        &[
            "run", "--gate", "test", "--in", &session, "--json", "--", "xqua", "test",
        ],
    );
    ok(&pass_gate, "passing test gate");
    let gate_json = json(&pass_gate);
    assert_eq!(gate_json["data"]["exit"], 0);
    assert!(
        stderr(&pass_gate).contains("test result: ok."),
        "test output should route to stderr under --json: {}",
        stderr(&pass_gate)
    );
    assert_eq!(gate_records().len(), 1);

    // 2. Failing test exits 101 and seals action evidence only (no new gate evidence).
    let util_lib = worktree.join("util/src/lib.rs");
    let orig_util = std::fs::read_to_string(&util_lib).expect("read util");
    write(
        &util_lib,
        &orig_util.replace(
            "assert_eq!(super::add(2, 2), 4);",
            "assert_eq!(super::add(2, 2), 99);",
        ),
    );
    commit_all(&worktree, "failing test");
    settle();
    let fail_gate = xqua(
        &fx.home,
        &worktree,
        &[
            "run", "--gate", "test", "--in", &session, "--json", "--", "xqua", "test",
        ],
    );
    assert_eq!(fail_gate.status.code(), Some(101), "{}", stderr(&fail_gate));
    let fail_gate_env = json(&fail_gate);
    assert_eq!(fail_gate_env["ok"], false, "{fail_gate_env}");
    assert_eq!(fail_gate_env["data"]["exit"], 101, "{fail_gate_env}");
    assert!(fail_gate_env.get("error").is_none(), "{fail_gate_env}");
    assert_eq!(
        gate_records().len(),
        1,
        "exit 101 must not seal gate evidence"
    );

    // 3. Test mutating a tracked file refuses `gate.tree_changed` and seals no gate evidence.
    write(&util_lib, &orig_util);
    write(&worktree.join("util/stamp.txt"), "original\n");
    write(
        &worktree.join("app/tests/mutate_tree.rs"),
        "#[test]\nfn mutates_tracked() {\n    let p = std::path::Path::new(env!(\"CARGO_MANIFEST_DIR\")).join(\"../util/stamp.txt\");\n    std::fs::write(p, \"mutated\\n\").unwrap();\n}\n",
    );
    commit_all(&worktree, "mutating test");
    settle();
    let dirty_gate = xqua(
        &fx.home,
        &worktree,
        &[
            "run", "--gate", "test", "--in", &session, "--json", "--", "xqua", "test",
        ],
    );
    assert!(!dirty_gate.status.success(), "{}", stderr(&dirty_gate));
    assert_eq!(error_code(&dirty_gate), "gate.tree_changed");
    assert_eq!(
        gate_records().len(),
        1,
        "gate.tree_changed must not seal gate evidence"
    );

    // 4. Write-ahead barrier check: warm `xqua test` with `XQUA_TEST_WAL_FAIL=1` aborts before
    //    spawning any test binary.
    #[cfg(feature = "test-hooks")]
    {
        let warm = xqua(&fx.home, &fx.ws, &["test", "--json"]);
        ok(&warm, "warm test before wal fail");
        let wal_marker = fx.dir.join("wal-ran.marker");
        let _ = std::fs::remove_file(&wal_marker);
        let wal_fail = xqua_env(
            &fx.home,
            &fx.ws,
            &["test", "--json"],
            &[
                ("XQUA_TEST_HOOKS", "1"),
                ("XQUA_TEST_WAL_FAIL", "1"),
                ("WAL_TEST_MARKER_FILE", wal_marker.to_str().unwrap()),
            ],
        );
        assert_ne!(wal_fail.status.code(), Some(0));
        assert_eq!(
            error_code(&wal_fail),
            "journal.barrier_failed",
            "stdout={} stderr={}",
            stdout(&wal_fail),
            stderr(&wal_fail)
        );
        assert!(
            !wal_marker.exists(),
            "test binary ran even though the write-ahead barrier failed"
        );
    }
}

// ---- Cargo 1.97.1 test oracle ----------------------------------------------

fn real_tool(name: &str) -> PathBuf {
    let output = Command::new("rustup")
        .args(["which", name, "--toolchain", TOOLCHAIN])
        .output()
        .expect("rustup which");
    assert!(output.status.success(), "rustup which {name}");
    PathBuf::from(String::from_utf8_lossy(&output.stdout).trim())
}

fn rustup_home() -> PathBuf {
    std::env::var_os("RUSTUP_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".rustup"))
}

fn recorder_body(log: &Path, tool: &str) -> String {
    std::fs::create_dir_all(log).expect("log dir");
    format!(
        "#!/bin/sh\nf={log}/$$\nfor arg in \"$@\"; do printf '%s\\037' \"$arg\" >> \"$f\"; done\nprintf '\\036%s\\036%s\\036' \"$(pwd -P)\" \"$(cat /proc/$PPID/comm)\" >> \"$f\"\nenv | grep -E '^CARGO_(CRATE_NAME|MANIFEST_DIR|MANIFEST_PATH|TARGET_TMPDIR|PKG_)' | sort | tr '\\n' '\\037' >> \"$f\"\nprintf '\\n' >> \"$f\"\nexec {real} \"$@\"\n",
        log = log.display(),
        real = real_tool(tool).display()
    )
}

#[derive(Clone, Debug)]
struct Recorded {
    args: Vec<String>,
    cwd: String,
    parent: String,
    env: Vec<String>,
}

fn read_recorder(log: &Path) -> Vec<Recorded> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(log) else {
        return out;
    };
    for entry in entries.flatten() {
        let text = std::fs::read_to_string(entry.path()).unwrap_or_default();
        for line in text.lines() {
            let mut parts = line.splitn(4, '\u{1e}');
            let argv = parts.next().unwrap_or("");
            let cwd = parts.next().unwrap_or("").to_string();
            let parent = parts.next().unwrap_or("").to_string();
            let env_raw = parts.next().unwrap_or("");
            let args = argv
                .split('\u{1f}')
                .filter(|a| !a.is_empty())
                .map(str::to_string)
                .collect();
            let env = env_raw
                .split('\u{1f}')
                .filter(|e| !e.is_empty())
                .map(str::to_string)
                .collect();
            out.push(Recorded {
                args,
                cwd,
                parent,
                env,
            });
        }
    }
    out
}

fn is_compile(args: &[String]) -> bool {
    args.iter()
        .position(|a| a == "--crate-name")
        .and_then(|at| args.get(at + 1))
        .is_some_and(|name| name != "___")
}

fn parse_vv(text: &str) -> Vec<Vec<String>> {
    let mut commands = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("Running `") {
        let body = &rest[at + "Running `".len()..];
        let mut tokens = Vec::new();
        let mut current = String::new();
        let mut started = false;
        let mut chars = body.char_indices();
        let mut end = body.len();
        while let Some((index, c)) = chars.next() {
            match c {
                '`' => {
                    end = index + 1;
                    break;
                }
                '\'' => {
                    started = true;
                    for (_, q) in chars.by_ref() {
                        if q == '\'' {
                            break;
                        }
                        current.push(q);
                    }
                }
                '"' => {
                    started = true;
                    while let Some((_, q)) = chars.next() {
                        match q {
                            '"' => break,
                            '\\' => {
                                if let Some((_, next)) = chars.next() {
                                    if !matches!(next, '"' | '\\' | '$' | '`' | '\n') {
                                        current.push('\\');
                                    }
                                    if next != '\n' {
                                        current.push(next);
                                    }
                                }
                            }
                            _ => current.push(q),
                        }
                    }
                }
                '\\' => {
                    started = true;
                    if let Some((_, next)) = chars.next()
                        && next != '\n'
                    {
                        current.push(next);
                    }
                }
                c if c.is_whitespace() => {
                    if started {
                        tokens.push(std::mem::take(&mut current));
                        started = false;
                    }
                }
                c => {
                    started = true;
                    current.push(c);
                }
            }
        }
        if started {
            tokens.push(current);
        }
        commands.push(tokens);
        rest = &body[end..];
    }
    commands
}

#[derive(Clone, Debug)]
struct Proc {
    program: String,
    args: Vec<String>,
    cwd: Option<String>,
    env: BTreeMap<String, String>,
}

fn vv_proc(tokens: &[String]) -> Proc {
    let mut env = BTreeMap::new();
    let mut index = 0;
    while let Some(token) = tokens.get(index) {
        match token.split_once('=') {
            Some((name, value))
                if !name.is_empty()
                    && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') =>
            {
                env.insert(name.to_string(), value.to_string());
                index += 1;
            }
            _ => break,
        }
    }
    Proc {
        program: tokens.get(index).cloned().unwrap_or_default(),
        args: tokens
            .get(index + 1..)
            .map(<[String]>::to_vec)
            .unwrap_or_default(),
        cwd: None,
        env,
    }
}

const ENV_DROPPED: [&str; 20] = [
    "PATH",
    "HOME",
    "TERM",
    "LANG",
    "LC_ALL",
    "TZ",
    "TMPDIR",
    "XQUA_IN_ACTION",
    "CFLAGS",
    "CXXFLAGS",
    "CARGO_MAKEFLAGS",
    "CC",
    "CXX",
    "SDKROOT",
    "XQUA_CC_CACHE_DIR",
    "XQUA_CC_MACOS_SKIP_PROBE_DSYM",
    "XQUA_CC_REAL_CC",
    "XQUA_CC_REAL_CC_DIGEST",
    "XQUA_CC_REAL_CXX",
    "XQUA_CC_REAL_CXX_DIGEST",
];

struct Norm {
    tokens: Vec<(String, String)>,
}

impl Norm {
    fn new(pairs: &[(&Path, &str)]) -> Self {
        let mut tokens: Vec<(String, String)> = pairs
            .iter()
            .map(|(path, token)| (path.to_string_lossy().into_owned(), token.to_string()))
            .collect();
        tokens.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        Self { tokens }
    }

    fn text(&self, value: &str, hashes: &mut Vec<String>) -> String {
        let mut out = value.to_string();
        for (path, token) in &self.tokens {
            out = out.replace(path.as_str(), token);
        }
        mask_hashes(&out, hashes)
    }
}

fn mask_hashes(text: &str, hashes: &mut Vec<String>) -> String {
    let bytes = text.as_bytes();
    let mut out = String::new();
    let mut index = 0;
    while index < bytes.len() {
        let preceded = index > 0 && matches!(bytes[index - 1], b'-' | b'=');
        if preceded {
            let run = bytes[index..]
                .iter()
                .take_while(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
                .count();
            let after = bytes.get(index + run);
            if run == 16 && !after.is_some_and(|b| b.is_ascii_alphanumeric()) {
                hashes.push(text[index..index + 16].to_string());
                out.push_str("<H>");
                index += 16;
                continue;
            }
        }
        let c = text[index..].chars().next().expect("char");
        out.push(c);
        index += c.len_utf8();
    }
    out
}

#[derive(Clone, Debug)]
struct Line {
    text: String,
    hashes: Vec<String>,
}

fn normalize_proc(proc: &Proc, norm: &Norm) -> Line {
    let mut hashes = Vec::new();
    let mut parts = vec![format!("prog {}", norm.text(&proc.program, &mut hashes))];
    let mut iter = proc.args.iter();
    let mut args = Vec::new();
    while let Some(arg) = iter.next() {
        if arg == "--color" || arg == "--diagnostic-width" || arg == "--remap-path-prefix" {
            iter.next();
            continue;
        }
        if arg.starts_with("--color=") || arg.starts_with("--diagnostic-width=") {
            continue;
        }
        if arg == "-C"
            && iter
                .clone()
                .next()
                .is_some_and(|v| v.starts_with("incremental="))
        {
            iter.next();
            continue;
        }
        args.push(norm.text(arg, &mut hashes));
    }
    parts.push(format!("args {}", args.join(" ")));
    if let Some(cwd) = &proc.cwd {
        parts.push(format!("cwd {}", norm.text(cwd, &mut hashes)));
    }
    for (name, value) in &proc.env {
        if ENV_DROPPED.contains(&name.as_str()) {
            continue;
        }
        parts.push(format!("env {name}={}", norm.text(value, &mut hashes)));
    }
    Line {
        text: parts.join(" | "),
        hashes,
    }
}

fn bijection(engine: &[Line], cargo: &[Line]) -> Result<BTreeMap<String, String>, String> {
    let mut groups: BTreeMap<&str, (Vec<&Line>, Vec<&Line>)> = BTreeMap::new();
    for line in engine {
        groups.entry(&line.text).or_default().0.push(line);
    }
    for line in cargo {
        groups.entry(&line.text).or_default().1.push(line);
    }
    let mut ordered: Vec<(Vec<&Line>, Vec<&Line>)> = groups.into_values().collect();
    ordered.sort_by_key(|(e, _)| e.len());
    let mut forward = BTreeMap::new();
    let mut reverse = BTreeMap::new();
    fn bind(
        e: &Line,
        c: &Line,
        forward: &mut BTreeMap<String, String>,
        reverse: &mut BTreeMap<String, String>,
    ) -> bool {
        if e.hashes.len() != c.hashes.len() {
            return false;
        }
        for (a, b) in e.hashes.iter().zip(&c.hashes) {
            match (forward.get(a), reverse.get(b)) {
                (Some(x), _) if x != b => return false,
                (_, Some(y)) if y != a => return false,
                _ => {
                    forward.insert(a.clone(), b.clone());
                    reverse.insert(b.clone(), a.clone());
                }
            }
        }
        true
    }
    fn search(
        groups: &[(Vec<&Line>, Vec<&Line>)],
        forward: &mut BTreeMap<String, String>,
        reverse: &mut BTreeMap<String, String>,
    ) -> bool {
        let Some(((engine, cargo), rest)) = groups.split_first() else {
            return true;
        };
        let Some((first, others)) = engine.split_first() else {
            return search(rest, forward, reverse);
        };
        for (index, candidate) in cargo.iter().enumerate() {
            let (mut f, mut r) = (forward.clone(), reverse.clone());
            if bind(first, candidate, &mut f, &mut r) {
                let mut remaining = cargo.clone();
                remaining.remove(index);
                let mut next = vec![(others.to_vec(), remaining)];
                next.extend_from_slice(rest);
                if search(&next, &mut f, &mut r) {
                    *forward = f;
                    *reverse = r;
                    return true;
                }
            }
        }
        false
    }
    if search(&ordered, &mut forward, &mut reverse) {
        Ok(forward)
    } else {
        Err("no pairing keeps the metadata map a bijection".to_string())
    }
}

struct TestEnv(PathBuf);

impl xqua_home::Env for TestEnv {
    fn var(&self, key: &str) -> Option<String> {
        (key == "XQUA_HOME").then(|| self.0.to_string_lossy().into_owned())
    }
    fn temp_dir(&self) -> PathBuf {
        PathBuf::from("/nonexistent-temp-dir")
    }
}

fn engine_records(home: &Path, receipt: &Value) -> Vec<(String, xqua_build::ResultRecord)> {
    let host = xqua_os::Host::real();
    let home = xqua_home::Home::resolve(&TestEnv(home.to_path_buf()), &host).expect("home");
    let cas = xqua_cas::Cas::new(&home, &host);
    let mut out = Vec::new();
    for unit in receipt["units"].as_array().expect("units") {
        let Some(key) = unit["action_key"].as_str() else {
            continue;
        };
        let record = xqua_build::load_result(&cas, key)
            .expect("load result")
            .expect("result present");
        out.push((unit["kind"].as_str().unwrap_or("").to_string(), record));
    }
    out
}

fn recorder_toolchain(dir: &Path, rustc_log: &Path, rustdoc_log: &Path) -> PathBuf {
    let bin = dir.join("bin");
    let _ = std::fs::remove_dir_all(&bin);
    std::fs::create_dir_all(&bin).expect("bin");
    script(&bin.join("rustc"), &recorder_body(rustc_log, "rustc"));
    script(&bin.join("rustdoc"), &recorder_body(rustdoc_log, "rustdoc"));
    symlink(real_tool("cargo"), bin.join("cargo")).expect("cargo link");
    dir.to_path_buf()
}

#[test]
fn test_test_oracle_cargo_1971() {
    let fx = fixture("native-test-oracle");
    // The recorder rustc and rustdoc write argv logs beside the workspace.
    std::fs::write(
        fx.home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n[build]\nsandbox = \"off\"\nlink_splice = \"off\"\n[test]\nsandbox = \"trace\"\n",
    )
    .expect("config");
    let scratch = fx.dir.join("oracle");
    let engine_rustc_log = scratch.join("engine-rustc.log");
    let plain_rustc_log = scratch.join("plain-rustc.log");
    let engine_rustdoc_log = scratch.join("engine-rustdoc.log");
    let plain_rustdoc_log = scratch.join("plain-rustdoc.log");
    let engine_tc = recorder_toolchain(
        &scratch.join("tc-engine"),
        &engine_rustc_log,
        &engine_rustdoc_log,
    );
    let plain_tc = recorder_toolchain(
        &scratch.join("tc-plain"),
        &plain_rustc_log,
        &plain_rustdoc_log,
    );
    let plain_ws = scratch.join("plain-ws");
    let cp_status = Command::new("cp")
        .args(["-a", fx.ws.to_str().unwrap(), plain_ws.to_str().unwrap()])
        .status()
        .expect("cp");
    assert!(cp_status.success());
    let _ = std::fs::remove_dir_all(plain_ws.join("target"));
    write(
        &fx.ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\npath = \"{}\"\n", engine_tc.display()),
    );
    write(
        &plain_ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\npath = \"{}\"\n", plain_tc.display()),
    );
    settle();

    // 1. Compare `xqua test --no-run` against `cargo test --no-run --locked --offline -vv`.
    let out = xqua_env(
        &fx.home,
        &fx.ws,
        &["test", "--no-run", "--json", "-j", "4"],
        &[("XQUA_AUTO_LLD", "0")],
    );
    ok(&out, "oracle xqua test --no-run");
    let receipt = &json(&out)["data"]["receipt"];
    let engine_raw = PathBuf::from(receipt["engine_dir"].as_str().expect("engine_dir"));
    let engine_dir = std::fs::canonicalize(&engine_raw).expect("engine_dir");
    let vendor = common::cargo_source(&fx.home, &scratch.join("cargo-source"));
    let home = std::fs::canonicalize(&fx.home).expect("home");
    let crates: Vec<PathBuf> = [&fx.home, &home]
        .into_iter()
        .flat_map(|home| common::crate_dirs(home))
        .map(|(top, _)| top)
        .collect();
    let plain_target = scratch.join("plain-target");

    let plain = Command::new("cargo")
        .args([
            "test",
            "--no-run",
            "--locked",
            "--offline",
            "-vv",
            "-j",
            "4",
        ])
        .args([
            "--config",
            "source.crates-io.replace-with=\"xqua-vendor\"",
            "--config",
            &format!("source.xqua-vendor.directory=\"{}\"", vendor.display()),
        ])
        .current_dir(&plain_ws)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", scratch.join("plain-home"))
        .env("RUSTUP_HOME", rustup_home())
        .env("CARGO_HOME", scratch.join("plain-cargo-home"))
        .env("CARGO_TARGET_DIR", &plain_target)
        .env("RUSTC", plain_tc.join("bin/rustc"))
        .env("RUSTDOC", plain_tc.join("bin/rustdoc"))
        .output()
        .expect("plain cargo test");
    ok(&plain, "oracle plain cargo test --no-run");

    let sysroot = real_tool("rustc")
        .parent()
        .and_then(Path::parent)
        .expect("sysroot")
        .to_path_buf();
    let ews = std::fs::canonicalize(&fx.ws).expect("ews");
    let pws = std::fs::canonicalize(&plain_ws).expect("pws");
    let ews_target = ews.join("target");
    let fx_target = fx.ws.join("target");
    let mut pairs: Vec<(&Path, &str)> = vec![
        (&ews_target, "<TARGET>"),
        (&fx_target, "<TARGET>"),
        (&plain_target, "<TARGET>"),
        (&engine_dir, "<TARGET>"),
        (&engine_raw, "<TARGET>"),
        (&ews, "<WS>"),
        (&pws, "<WS>"),
        (&vendor, "<VENDOR>"),
        (&engine_tc, "<TOOLCHAIN>"),
        (&plain_tc, "<TOOLCHAIN>"),
        (&sysroot, "<SYSROOT>"),
    ];
    pairs.extend(crates.iter().map(|top| (top.as_path(), "<VENDOR>")));
    let norm = Norm::new(&pairs);

    let commands = parse_vv(&stderr(&plain));
    let recorded = read_recorder(&plain_rustc_log);
    let direct: Vec<&Recorded> = recorded
        .iter()
        .filter(|r| is_compile(&r.args) && !r.parent.starts_with("build-script"))
        .collect();
    let mut cwd_by_args: BTreeMap<Vec<String>, Vec<String>> = BTreeMap::new();
    for r in &direct {
        cwd_by_args
            .entry(r.args.clone())
            .or_default()
            .push(r.cwd.clone());
    }
    let mut cargo_lines = Vec::new();
    let mut cargo_rustc = 0;
    for tokens in &commands {
        let mut proc = vv_proc(tokens);
        if proc.program.ends_with("/rustc") {
            if !is_compile(&proc.args) {
                continue;
            }
            cargo_rustc += 1;
            proc.cwd = cwd_by_args
                .get_mut(&proc.args)
                .and_then(Vec::pop)
                .or_else(|| panic!("no recorded cwd for {:?}", proc.args));
        }
        cargo_lines.push(normalize_proc(&proc, &norm));
    }
    assert_eq!(cargo_rustc, direct.len());

    let records = engine_records(&fx.home, receipt);
    let engine_recorded = read_recorder(&engine_rustc_log);
    let mut engine_cwd: BTreeMap<Vec<String>, Vec<String>> = BTreeMap::new();
    for r in engine_recorded
        .iter()
        .filter(|r| is_compile(&r.args) && !r.parent.starts_with("build-script"))
    {
        engine_cwd
            .entry(r.args.clone())
            .or_default()
            .push(r.cwd.clone());
    }
    let mut engine_lines = Vec::new();
    for (kind, record) in &records {
        let mut proc = Proc {
            program: record.tool.tool_path.to_string_lossy().into_owned(),
            args: record.argv[1..].to_vec(),
            cwd: None,
            env: record.env.clone(),
        };
        if kind != "run" {
            proc.cwd = engine_cwd
                .get_mut(&proc.args)
                .and_then(Vec::pop)
                .or_else(|| panic!("no engine recorder line for {:?}", proc.args));
        }
        engine_lines.push(normalize_proc(&proc, &norm));
    }

    let count = |lines: &[Line]| {
        let mut set: BTreeMap<String, usize> = BTreeMap::new();
        for line in lines {
            *set.entry(line.text.clone()).or_default() += 1;
        }
        set
    };
    let (left, right) = (count(&engine_lines), count(&cargo_lines));
    for (line, n) in &left {
        if right.get(line) != Some(n) {
            eprintln!("test oracle: engine only x{n}: {line}");
        }
    }
    for (line, n) in &right {
        if left.get(line) != Some(n) {
            eprintln!("test oracle: cargo only x{n}: {line}");
        }
    }
    assert!(!engine_lines.is_empty());
    assert_eq!(
        left, right,
        "test oracle: engine and cargo multisets differ"
    );
    let map = bijection(&engine_lines, &cargo_lines).expect("metadata bijection");
    eprintln!(
        "test oracle: {} processes, equal=true, {} metadata values bijective",
        engine_lines.len(),
        map.len()
    );

    // 2. Verify `rustdoc --test` flag and env parity for doctests.
    let doc_engine = xqua(&fx.home, &fx.ws, &["test", "--doc", "--json", "-j", "4"]);
    ok(&doc_engine, "oracle xqua test --doc");
    let doc_plain = Command::new("cargo")
        .args(["test", "--doc", "--locked", "--offline", "-vv", "-j", "4"])
        .args([
            "--config",
            "source.crates-io.replace-with=\"xqua-vendor\"",
            "--config",
            &format!("source.xqua-vendor.directory=\"{}\"", vendor.display()),
        ])
        .current_dir(&plain_ws)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", scratch.join("plain-home"))
        .env("RUSTUP_HOME", rustup_home())
        .env("CARGO_HOME", scratch.join("plain-cargo-home"))
        .env("CARGO_TARGET_DIR", &plain_target)
        .env("RUSTC", plain_tc.join("bin/rustc"))
        .env("RUSTDOC", plain_tc.join("bin/rustdoc"))
        .output()
        .expect("plain cargo test --doc");
    ok(&doc_plain, "oracle plain cargo test --doc");

    let doc_commands: Vec<Proc> = parse_vv(&stderr(&doc_plain))
        .into_iter()
        .map(|tokens| vv_proc(&tokens))
        .filter(|proc| {
            proc.program.ends_with("/rustdoc") && proc.args.iter().any(|a| a == "--test")
        })
        .collect();
    assert!(!doc_commands.is_empty(), "cargo ran no rustdoc --test");
    let doc_crate_name = |rec: &Recorded| -> String {
        rec.args
            .windows(2)
            .find(|w| w[0] == "--crate-name")
            .map(|w| w[1].clone())
            .unwrap_or_default()
    };
    let mut engine_doc_rec: Vec<Recorded> = read_recorder(&engine_rustdoc_log)
        .into_iter()
        .filter(|r| r.args.iter().any(|a| a == "--test"))
        .collect();
    engine_doc_rec.sort_by_key(&doc_crate_name);
    assert_eq!(
        engine_doc_rec.len(),
        doc_commands.len(),
        "rustdoc --test count mismatch"
    );
    let mut plain_doc_rec: Vec<Recorded> = read_recorder(&plain_rustdoc_log)
        .into_iter()
        .filter(|r| r.args.iter().any(|a| a == "--test"))
        .collect();
    plain_doc_rec.sort_by_key(&doc_crate_name);
    assert_eq!(engine_doc_rec.len(), plain_doc_rec.len());
    let normalize_doc_args = |args: &[String]| -> BTreeSet<String> {
        let mut hashes = Vec::new();
        let mut out = BTreeSet::new();
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            if arg == "--color" || arg == "--diagnostic-width" || arg == "--error-format" {
                iter.next();
                continue;
            }
            if arg.starts_with("--color=")
                || arg.starts_with("--diagnostic-width=")
                || arg.starts_with("--error-format=")
            {
                continue;
            }
            out.insert(norm.text(arg, &mut hashes));
        }
        out
    };
    let normalize_doc_env = |env: &[String]| -> BTreeSet<String> {
        let mut hashes = Vec::new();
        env.iter()
            .filter(|e| !e.starts_with("CARGO_PKG_RUST_VERSION="))
            .map(|e| norm.text(e, &mut hashes))
            .collect()
    };
    for (eng, pln) in engine_doc_rec.iter().zip(&plain_doc_rec) {
        assert_eq!(
            normalize_doc_args(&eng.args),
            normalize_doc_args(&pln.args),
            "rustdoc --test flags differ"
        );
        assert_eq!(
            norm.text(&eng.cwd, &mut Vec::new()),
            norm.text(&pln.cwd, &mut Vec::new()),
            "rustdoc --test cwd differs"
        );
        assert_eq!(
            normalize_doc_env(&eng.env),
            normalize_doc_env(&pln.env),
            "rustdoc --test env differs"
        );
    }
}

#[test]
fn test_native_clippy_routes_to_engine() {
    let fx = fixture("native-test-clippy");
    let out = xqua(&fx.home, &fx.ws, &["clippy", "--json"]);
    ok(&out, "native clippy");
    let data = json(&out)["data"].clone();
    assert_eq!(data["engine"], "native");
    assert_eq!(data["receipt"]["sub"], "clippy", "{data}");
}

fn local_ws_fixture(tag: &str, members: &[(&str, &str)]) -> (PathBuf, PathBuf, PathBuf) {
    let dir = xqua_test_support::scratch(tag);
    let home = dir.join("home");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::write(
        home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    )
    .expect("config");
    let ws = dir.join("ws");
    let member_list: Vec<String> = members.iter().map(|(n, _)| format!("\"{n}\"")).collect();
    write(
        &ws.join("Cargo.toml"),
        &format!(
            "[workspace]\nresolver = \"2\"\nmembers = [{}]\n",
            member_list.join(", ")
        ),
    );
    let mut lock = String::from(
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n",
    );
    for (name, lib_src) in members {
        write(
            &ws.join(name).join("Cargo.toml"),
            &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
        );
        write(&ws.join(name).join("src/lib.rs"), lib_src);
        lock.push_str(&format!(
            "\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n"
        ));
    }
    let canonical = CargoLock::parse(lock.as_bytes())
        .expect("local fixture lock")
        .serialize()
        .expect("serialize");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("lock");
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");
    settle();
    (dir, home, ws)
}

fn assert_lines_contiguous(text: &str, prefix_a: &str, prefix_b: &str, count: usize) {
    let lines: Vec<&str> = text.lines().collect();
    let idx_a: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.contains(prefix_a))
        .map(|(i, _)| i)
        .collect();
    let idx_b: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.contains(prefix_b))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(idx_a.len(), count, "missing {prefix_a} lines in:\n{text}");
    assert_eq!(idx_b.len(), count, "missing {prefix_b} lines in:\n{text}");
    let (a_min, a_max) = (*idx_a.first().unwrap(), *idx_a.last().unwrap());
    let (b_min, b_max) = (*idx_b.first().unwrap(), *idx_b.last().unwrap());
    assert!(
        idx_b.iter().all(|&i| i < a_min || i > a_max),
        "{prefix_b} interleaved inside {prefix_a} ({a_min}..={a_max}):\n{text}"
    );
    assert!(
        idx_a.iter().all(|&i| i < b_min || i > b_max),
        "{prefix_a} interleaved inside {prefix_b} ({b_min}..={b_max}):\n{text}"
    );
}

/// `build` emits the `cdylib` of a root lib and `test --test` links the same
/// lib as an rlib only: both stay fresh when the two commands alternate.
/// `CARGO_MANIFEST_DIR` keeps the units out of the shared store, which would
/// hide a recompile.
#[test]
fn test_build_and_test_alternate_fresh_with_cdylib() {
    let (_dir, home, ws) = local_ws_fixture(
        "alternate-cdylib",
        &[(
            "app",
            "pub const DIR: &str = env!(\"CARGO_MANIFEST_DIR\");\n",
        )],
    );
    write(
        &ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [lib]\ncrate-type = [\"cdylib\", \"rlib\"]\n",
    );
    write(
        &ws.join("app/src/main.rs"),
        "fn main() { assert_eq!(app::DIR, env!(\"CARGO_MANIFEST_DIR\")); }\n",
    );
    write(
        &ws.join("app/tests/i.rs"),
        "#[test]\nfn runs() {\n    assert!(app::DIR.ends_with(\"app\"));\n    \
         let bin = env!(\"CARGO_BIN_EXE_app\");\n    \
         assert!(std::process::Command::new(bin).status().unwrap().success());\n}\n",
    );
    settle();
    let build: &[&str] = &["build", "-p", "app", "--json"];
    let test: &[&str] = &["test", "-p", "app", "--test", "i", "--json"];
    let executed: Vec<u64> = [build, test, build, test, build, test]
        .iter()
        .map(|args| {
            let output = xqua(&home, &ws, args);
            ok(&output, &args.join(" "));
            json(&output)["data"]["executed"]
                .as_u64()
                .expect("executed")
        })
        .collect();
    assert!(executed[0] > 0, "{executed:?}");
    assert!(ws.join("target/debug/libapp.so").is_file());
    assert_eq!(
        executed[2..],
        [0, 0, 0, 0],
        "executed per run: {executed:?}"
    );
}

/// `panic = "abort"` applies to the bin that an integration test runs, not to
/// the test and the libs it links. `build` and `test` keep both variants fresh.
#[test]
fn test_panic_abort_profile_runs_tests() {
    let (_dir, home, ws) = local_ws_fixture(
        "panic-abort",
        &[(
            "app",
            "pub const DIR: &str = env!(\"CARGO_MANIFEST_DIR\");\n\
             pub fn aborts() -> bool { cfg!(panic = \"abort\") }\n\
             #[test]\nfn unit() { assert!(!aborts()); }\n",
        )],
    );
    let root = std::fs::read_to_string(ws.join("Cargo.toml")).unwrap();
    write(
        &ws.join("Cargo.toml"),
        &format!("{root}[profile.dev]\npanic = \"abort\"\n[profile.release]\npanic = \"abort\"\n"),
    );
    write(
        &ws.join("app/src/main.rs"),
        "fn main() { assert!(app::aborts() && cfg!(panic = \"abort\")); }\n",
    );
    write(
        &ws.join("app/tests/i.rs"),
        "#[test]\n#[should_panic]\nfn unwinds() {\n    assert!(app::aborts());\n}\n\
         #[test]\nfn bin_aborts() {\n    let bin = env!(\"CARGO_BIN_EXE_app\");\n    \
         assert!(std::process::Command::new(bin).status().unwrap().success());\n}\n",
    );
    settle();
    for args in [
        &["test", "--json"][..],
        &["test", "--release", "--json"],
        &["check", "--all-targets", "--json"],
        &["build", "--all-targets", "--json"],
    ] {
        ok(&xqua(&home, &ws, args), &args.join(" "));
    }
    for args in [&["build", "--json"][..], &["test", "--json"]] {
        let output = xqua(&home, &ws, args);
        ok(&output, &args.join(" "));
        assert_eq!(json(&output)["data"]["executed"], 0, "{args:?}");
    }
}

/// An example with `test = true` runs, one without it does not, and a test with
/// `test = false` runs only when it is named.
#[test]
fn test_example_and_disabled_test_targets() {
    let (_dir, home, ws) = local_ws_fixture("example-tests", &[("app", "")]);
    write(
        &ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         [[example]]\nname = \"on\"\ntest = true\n[[example]]\nname = \"off\"\n\
         [[test]]\nname = \"gui\"\ntest = false\n",
    );
    let body = |name: &str| format!("#[test]\nfn ran_{name}() {{}}\n");
    write(
        &ws.join("app/examples/on.rs"),
        &format!("fn main() {{}}\n{}", body("on")),
    );
    write(&ws.join("app/examples/off.rs"), "not rust\n");
    write(&ws.join("app/tests/gui.rs"), &body("gui"));
    settle();
    let output = xqua(&home, &ws, &["test"]);
    ok(&output, "test");
    let text = stdout(&output) + &stderr(&output);
    assert!(text.contains("ran_on"), "{text}");
    assert!(!text.contains("ran_gui"), "{text}");
    let output = xqua(&home, &ws, &["test", "--test", "gui"]);
    ok(&output, "test --test gui");
    let text = stdout(&output) + &stderr(&output);
    assert!(text.contains("ran_gui"), "{text}");
}

/// A suite that shows whether `other` runs at the same time, without a time
/// limit that a busy machine can miss. In mode `meet` it waits for the other
/// one to start; in mode `alone` it fails when it sees the other one running.
fn overlap_suite(name: &str, other: &str) -> String {
    let upper = name.to_uppercase();
    format!(
        r#"#[test]
fn overlap() {{
    use std::time::{{Duration, Instant}};
    let dir = std::path::PathBuf::from(std::env::var("OVERLAP_DIR").unwrap());
    let (mine, other) = (dir.join("{name}"), dir.join("{other}"));
    std::fs::write(&mine, "").unwrap();
    if std::env::var("OVERLAP_MODE").unwrap() == "meet" {{
        let start = Instant::now();
        while !other.exists() {{
            assert!(start.elapsed() < Duration::from_secs(60), "{other} never started");
            std::thread::sleep(Duration::from_millis(5));
        }}
    }} else {{
        for _ in 0..30 {{
            assert!(!other.exists(), "{other} runs at the same time");
            std::thread::sleep(Duration::from_millis(10));
        }}
        std::fs::remove_file(&mine).unwrap();
        std::fs::write(dir.join("{name}.done"), "").unwrap();
    }}
    for i in 0..5 {{
        println!("{upper}_OUT_{{i}}");
        eprintln!("{upper}_ERR_{{i}}");
    }}
}}
"#
    )
}

#[test]
fn test_parallel_suites_overlap_and_do_not_interleave_output() {
    let (suite_a, suite_b) = (
        overlap_suite("suite_a", "suite_b"),
        overlap_suite("suite_b", "suite_a"),
    );
    let (_, home, ws) = local_ws_fixture(
        "native-par-overlap",
        &[("suite_a", &suite_a), ("suite_b", &suite_b)],
    );
    ok(
        &xqua(&home, &ws, &["test", "--workspace", "--no-run", "--json"]),
        "precompile parallel overlap",
    );
    let run = |mode: &str, flags: &[&str]| {
        let marks = ws.join(mode);
        std::fs::create_dir(&marks).expect("marks");
        let mut args = vec!["test", "--workspace", "-j", "2"];
        args.extend_from_slice(flags);
        args.extend_from_slice(&["--", "--nocapture"]);
        let envs = [
            ("OVERLAP_MODE", mode),
            ("OVERLAP_DIR", marks.to_str().expect("utf-8")),
        ];
        let out = xqua_env(&home, &ws, &args, &envs);
        ok(&out, mode);
        (out, marks)
    };

    let (par, _) = run("meet", &[]);
    assert_lines_contiguous(&stdout(&par), "SUITE_A_OUT_", "SUITE_B_OUT_", 5);
    assert_lines_contiguous(&stderr(&par), "SUITE_A_ERR_", "SUITE_B_ERR_", 5);

    let (_, marks) = run("alone", &["--sequential"]);
    for name in ["suite_a.done", "suite_b.done"] {
        assert!(marks.join(name).is_file(), "{name}: the suite did not run");
    }
}

/// The results of suites wait until all are done, so they must not keep files open.
/// One suite fails and is retried, and one is stopped by a signal.
#[cfg(target_os = "linux")]
#[test]
fn test_many_suites_need_few_open_files() {
    const SUITES: usize = 64;
    let (_, home, ws) = local_ws_fixture("native-open-files", &[("many", "")]);
    for n in 0..SUITES {
        let body = match n {
            0 => "panic!(\"fails\")",
            1 => "std::process::abort()",
            _ => "std::fs::write(std::env::temp_dir().join(\"x\"), \"\").unwrap()",
        };
        write(
            &ws.join(format!("many/tests/s{n:02}.rs")),
            &format!("#[test]\nfn t() {{ {body}; }}\n"),
        );
    }
    let config = home.join("config.toml");
    let settings = std::fs::read_to_string(&config).expect("config");
    let retry = "[test]\nflake_detect = \"on\"\nflake_retries = 1\n";
    write(&config, &format!("{settings}\n{retry}"));
    ok(
        &xqua(&home, &ws, &["test", "--tests", "--no-run", "--json"]),
        "precompile the suites",
    );
    // `ulimit` limits the command only, and it cannot raise the limit again.
    for mode in [&["-j", "2"][..], &["--sequential"]] {
        let mut limited = Command::new("sh");
        let plain = command(&home, &ws);
        for (key, value) in plain.get_envs() {
            match value {
                Some(value) => limited.env(key, value),
                None => limited.env_remove(key),
            };
        }
        let out = limited
            .current_dir(&ws)
            .args(["-c", "ulimit -n 64 && exec \"$0\" \"$@\""])
            .arg(plain.get_program())
            .args(["test", "--tests", "--no-fail-fast", "--no-test-cache"])
            .args(mode)
            .output()
            .expect("run xqua");
        let text = format!("{}{}", stdout(&out), stderr(&out));
        assert_eq!(out.status.code(), Some(101), "{text}");
        let want = format!("passed={} failed=1", SUITES - 2);
        assert!(text.contains(&want), "{want}: {text}");
        assert!(!text.contains("Too many open files"), "{text}");
    }
}

#[test]
fn test_parallel_fail_fast_cancels_slow_sibling() {
    let (_, home, ws) = local_ws_fixture(
        "native-par-ff",
        &[
            (
                "fast_fail",
                r#"#[test]
fn boom() {
    panic!("fast_fail_boom");
}
"#,
            ),
            (
                "slow_wait",
                r#"#[test]
fn sleep_forever() {
    std::thread::sleep(std::time::Duration::from_secs(30));
    if let Ok(p) = std::env::var("TEST_SLOW_MARKER") {
        std::fs::write(p, "finished").unwrap();
    }
}
"#,
            ),
        ],
    );
    ok(
        &xqua(&home, &ws, &["test", "--workspace", "--no-run", "--json"]),
        "precompile fail-fast",
    );
    let marker = ws.join("slow.marker");
    let start = Instant::now();
    let out = xqua_env(
        &home,
        &ws,
        &["test", "--workspace", "-j", "2", "--json"],
        &[("TEST_SLOW_MARKER", marker.to_str().unwrap())],
    );
    let elapsed = start.elapsed();
    assert_eq!(out.status.code(), Some(101), "{}", stderr(&out));
    let env = json(&out);
    assert_eq!(env["ok"], false, "{env}");
    assert_eq!(env["data"]["exit"], 101, "{env}");
    assert_eq!(env["data"]["tests"]["failed"], 1, "{env}");
    // The whole command, on a loaded machine. Half of what the sibling sleeps.
    assert!(
        elapsed < Duration::from_secs(15),
        "slow sibling was not cancelled fast enough: {elapsed:?}"
    );
    assert!(!marker.exists(), "slow sibling wrote marker despite cancel");
    // The summary must say that results are missing: the slow suite was
    // stopped, and the doctests of both packages never started.
    let err = stderr(&out);
    let hint = "after a failure in another suite; run with --no-fail-fast to see all results";
    for want in [
        format!("note: suite slow_wait::lib stopped {hint}"),
        format!("note: suite fast_fail::doctest not started {hint}"),
        format!("note: suite slow_wait::doctest not started {hint}"),
    ] {
        assert!(err.contains(&want), "{want}: {err}");
    }
    assert_eq!(env["data"]["tests"]["suites_cancelled"], 3, "{env}");
    assert_eq!(env["data"]["tests"]["suites"], 1, "{env}");
}

#[test]
fn test_parallel_fail_fast_names_suite_that_never_started() {
    let slow = r#"#[test]
fn sleep_forever() {
    std::thread::sleep(std::time::Duration::from_secs(30));
}
"#;
    let (_, home, ws) = local_ws_fixture(
        "native-par-ff-unstarted",
        &[
            // The largest test binary starts first, so the padding puts the
            // failing suite in the first two and leaves one that never starts.
            (
                "fast_fail",
                r#"#[cfg(test)]
static PAD: [u8; 1 << 20] = [1; 1 << 20];
#[test]
fn boom() {
    std::hint::black_box(&PAD);
    panic!("fast_fail_boom");
}
"#,
            ),
            ("slow_wait", slow),
            ("zz_never", slow),
        ],
    );
    ok(
        &xqua(&home, &ws, &["test", "--workspace", "--no-run"]),
        "precompile fail-fast unstarted",
    );
    let start = Instant::now();
    let out = xqua(&home, &ws, &["test", "--workspace", "--tests", "-j", "2"]);
    let elapsed = start.elapsed();
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(101), "{err}");
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}: {err}");
    let hint = "after a failure in another suite; run with --no-fail-fast to see all results";
    let notes = |how: &str| {
        err.lines()
            .filter(|l| {
                ["slow_wait", "zz_never"]
                    .iter()
                    .any(|s| *l == format!("note: suite {s}::lib {how} {hint}"))
            })
            .count()
    };
    assert_eq!((notes("stopped"), notes("not started")), (1, 1), "{err}");
    let want = "tests: suites=1 passed=0 failed=1 ignored=0 doctests=0/0 cancelled=2";
    assert!(err.contains(want), "{want}: {err}");
}

#[test]
fn test_parallel_no_fail_fast_aggregates_summary() {
    let (_dir, home, ws) = local_ws_fixture(
        "native-par-nff",
        &[
            (
                "s1",
                r#"#[test]
fn ok1() {}
#[test]
fn fail1() { panic!("f1"); }
"#,
            ),
            (
                "s2",
                r#"#[test]
fn ok2a() {}
#[test]
fn ok2b() {}
#[test]
#[ignore]
fn ign2() {}
"#,
            ),
            (
                "s3",
                r#"#[test]
fn fail3a() { panic!("f3a"); }
#[test]
fn fail3b() { panic!("f3b"); }
"#,
            ),
        ],
    );
    let out = xqua(
        &home,
        &ws,
        &[
            "test",
            "--workspace",
            "--tests",
            "--no-fail-fast",
            "-j",
            "3",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(101), "{}", stderr(&out));
    let env = json(&out);
    assert_eq!(env["ok"], false, "{env}");
    assert_eq!(env["data"]["exit"], 101, "{env}");
    let tests = &env["data"]["tests"];
    assert_eq!(tests["suites"], 3, "{env}");
    assert_eq!(tests["passed"], 3, "{env}");
    assert_eq!(tests["failed"], 3, "{env}");
    assert_eq!(tests["ignored"], 1, "{env}");
    assert!(!tests["no_run"].as_bool().unwrap_or(false), "{env}");
    assert_eq!(tests["suites_cancelled"].as_u64().unwrap_or(0), 0, "{env}");
    assert!(!stderr(&out).contains("note: suite"), "{}", stderr(&out));
}

#[test]
fn test_parallel_json_stdout_purity_and_test_threads_policy() {
    let src = r#"#[test]
fn check_env_and_noise() {
    for i in 0..8 {
        println!("NOISY_LINE_{i}");
    }
    let val = std::env::var("RUST_TEST_THREADS").unwrap_or_else(|_| "unset".to_string());
    // One write, so that lines of the other stream cannot split it.
    let line = format!("THREADS={val}\n");
    eprint!("{line}");
}
"#;
    let (_dir, home, ws) = local_ws_fixture("native-par-json", &[("p1", src), ("p2", src)]);
    ok(
        &xqua(&home, &ws, &["test", "--workspace", "--no-run", "--json"]),
        "precompile json policy",
    );

    let out_a = xqua(
        &home,
        &ws,
        &[
            "test",
            "--workspace",
            "-j",
            "2",
            "--json",
            "--",
            "--nocapture",
        ],
    );
    ok(&out_a, "parallel json purity");
    assert_eq!(
        stdout(&out_a).lines().count(),
        1,
        "stdout must be a single JSON line: {}",
        stdout(&out_a)
    );
    assert_eq!(json(&out_a)["ok"], true);
    assert!(!stdout(&out_a).contains("NOISY_LINE"));
    assert!(stderr(&out_a).contains("NOISY_LINE"));
    assert!(stderr(&out_a).contains("THREADS=1"), "{}", stderr(&out_a));
    assert!(
        !stderr(&out_a).contains("THREADS=unset"),
        "{}",
        stderr(&out_a)
    );

    let out_b = xqua(
        &home,
        &ws,
        &[
            "test",
            "--workspace",
            "-j",
            "2",
            "--json",
            "--",
            "--nocapture",
            "--test-threads=3",
        ],
    );
    ok(&out_b, "explicit --test-threads=3");
    assert!(
        stderr(&out_b).contains("THREADS=unset"),
        "{}",
        stderr(&out_b)
    );

    let out_c = xqua_env(
        &home,
        &ws,
        &[
            "test",
            "--workspace",
            "-j",
            "2",
            "--json",
            "--",
            "--nocapture",
        ],
        &[("RUST_TEST_THREADS", "3")],
    );
    ok(&out_c, "caller RUST_TEST_THREADS=3");
    assert!(stderr(&out_c).contains("THREADS=3"), "{}", stderr(&out_c));

    let out_d = xqua(
        &home,
        &ws,
        &[
            "test",
            "--workspace",
            "--sequential",
            "-j",
            "2",
            "--json",
            "--",
            "--nocapture",
        ],
    );
    ok(&out_d, "sequential leaves RUST_TEST_THREADS unset");
    assert!(
        stderr(&out_d).contains("THREADS=unset"),
        "{}",
        stderr(&out_d)
    );
}

#[cfg(feature = "test-hooks")]
#[test]
fn test_parallel_worker_panic_returns_invariant_error() {
    let (_dir, home, ws) = local_ws_fixture(
        "native-par-panic",
        &[
            ("k1", "#[test]\nfn k1_ok() {}\n"),
            ("k2", "#[test]\nfn k2_ok() {}\n"),
        ],
    );
    ok(
        &xqua(&home, &ws, &["test", "--workspace", "--no-run", "--json"]),
        "precompile worker panic",
    );
    let out = xqua_env(
        &home,
        &ws,
        &["test", "--workspace", "-j", "2", "--json"],
        &[
            ("XQUA_TEST_HOOKS", "1"),
            ("XQUA_TEST_WORKER_PANIC", "test_run"),
        ],
    );
    assert_eq!(out.status.code(), Some(4), "{}", stderr(&out));
    assert_eq!(error_code(&out), "engine.worker_panic", "{}", stdout(&out));

    let recovery = xqua(&home, &ws, &["test", "--workspace", "-j", "2", "--json"]);
    ok(&recovery, "recovery after test_run worker panic");
}

#[test]
#[ignore]
fn corpus_dogfood_xqua() {
    let (Some(copy), Some(home)) = (
        std::env::var_os("XQUA_DOGFOOD_CORPUS").map(PathBuf::from),
        std::env::var_os("XQUA_DOGFOOD_HOME").map(PathBuf::from),
    ) else {
        eprintln!(
            "corpus_dogfood_xqua: XQUA_DOGFOOD_CORPUS and XQUA_DOGFOOD_HOME are unset; skipped"
        );
        return;
    };

    let checked = xqua(
        &home,
        &copy,
        &["check", "--workspace", "--all-targets", "--json"],
    );
    ok(&checked, "dogfood check --workspace --all-targets");

    let built = xqua(&home, &copy, &["build", "--workspace", "--json"]);
    ok(&built, "dogfood build --workspace");

    let tested = xqua(&home, &copy, &["test", "--workspace", "--json"]);
    ok(&tested, "dogfood test --workspace");
    let test_data = json(&tested)["data"].clone();
    assert_eq!(test_data["tests"]["failed"], 0, "{test_data}");
    assert!(
        test_data["tests"]["passed"].as_u64().unwrap_or(0) > 0,
        "{test_data}"
    );

    let warm_norun = xqua(&home, &copy, &["test", "--workspace", "--no-run", "--json"]);
    ok(&warm_norun, "dogfood warm test --no-run");
    let nr_data = json(&warm_norun)["data"].clone();
    assert_eq!(nr_data["executed"], 0, "{nr_data}");
    assert_eq!(nr_data["tests"]["no_run"], true, "{nr_data}");
}

#[test]
fn integration_test_can_spawn_sibling_parent_bin() {
    let dir = xqua_test_support::scratch("native-test-sibling-bin");
    let home = dir.join("home");
    let ws = dir.join("ws");
    std::fs::create_dir_all(ws.join("src")).expect("src");
    std::fs::create_dir_all(ws.join("tests")).expect("tests");
    std::fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"sibbin\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("Cargo.toml");
    std::fs::write(
        ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"sibbin\"\nversion = \"0.1.0\"\n",
    )
    .expect("Cargo.lock");
    std::fs::write(
        ws.join("rust-toolchain.toml"),
        format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    )
    .expect("rust-toolchain.toml");
    std::fs::write(
        ws.join("src/main.rs"),
        "fn main() { println!(\"sibling-ok\"); }\n",
    )
    .expect("main.rs");
    std::fs::write(
        ws.join("tests/spawn_sibling.rs"),
        r#"
#[test]
fn spawns_parent_bin() {
    let exe = std::env::current_exe().expect("current_exe");
    let bin_name = format!("sibbin{}", std::env::consts::EXE_SUFFIX);
    let sib = exe.parent().expect("deps").join("..").join(bin_name);
    let out = std::process::Command::new(&sib).output().expect("spawn sibling");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "sibling-ok");
}
"#,
    )
    .expect("integration test");

    let tested = xqua(&home, &ws, &["test", "--json"]);
    ok(&tested, "test with sibling ../bin");
    let data = json(&tested)["data"].clone();
    assert_eq!(data["tests"]["failed"], 0, "{data}");
    assert_eq!(data["tests"]["passed"], 1, "{data}");
}

#[test]
fn integration_test_can_spawn_cross_crate_sibling_bin() {
    let dir = xqua_test_support::scratch("native-test-cross-crate-sib");
    let home = dir.join("home");
    let ws = dir.join("ws");
    std::fs::create_dir_all(ws.join("cli/src")).expect("cli src");
    std::fs::create_dir_all(ws.join("app/src")).expect("app src");
    std::fs::create_dir_all(ws.join("app/tests")).expect("app tests");
    std::fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"cli\", \"app\"]\n",
    )
    .expect("ws Cargo.toml");
    std::fs::write(
        ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"cli\"\nversion = \"0.1.0\"\n",
    )
    .expect("Cargo.lock");
    std::fs::write(
        ws.join("rust-toolchain.toml"),
        format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    )
    .expect("rust-toolchain.toml");
    std::fs::write(
        ws.join("cli/Cargo.toml"),
        "[package]\nname = \"cli\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("cli Cargo.toml");
    std::fs::write(
        ws.join("cli/src/main.rs"),
        "fn main() { println!(\"cross-crate-ok\"); }\n",
    )
    .expect("cli main.rs");
    std::fs::write(
        ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("app Cargo.toml");
    std::fs::write(ws.join("app/src/lib.rs"), "pub fn ok() -> bool { true }\n").expect("app lib");
    std::fs::write(
        ws.join("app/tests/spawn_cli.rs"),
        r#"
#[test]
fn spawns_cross_crate_bin() {
    let exe = std::env::current_exe().expect("current_exe");
    let bin_name = format!("cli{}", std::env::consts::EXE_SUFFIX);
    let sib = exe.parent().expect("deps").join("..").join(bin_name);
    let out = std::process::Command::new(&sib).output().expect("spawn cli");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "cross-crate-ok");
}
"#,
    )
    .expect("app integration test");

    let tested = xqua(&home, &ws, &["test", "--json"]);
    ok(&tested, "cross-crate test with sibling ../cli");
    let data = json(&tested)["data"].clone();
    assert_eq!(data["tests"]["failed"], 0, "{data}");
    assert_eq!(data["tests"]["passed"], 1, "{data}");
}

#[test]
fn integration_test_can_spawn_sibling_bin_under_filtered_p_run() {
    let dir = xqua_test_support::scratch("native-test-sib-filtered-p");
    let home = dir.join("home");
    let ws = dir.join("ws");
    std::fs::create_dir_all(ws.join("cli/src")).expect("cli src");
    std::fs::create_dir_all(ws.join("app/src")).expect("app src");
    std::fs::create_dir_all(ws.join("app/tests")).expect("app tests");
    std::fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"cli\", \"app\"]\n",
    )
    .expect("ws Cargo.toml");
    std::fs::write(
        ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"cli\"\nversion = \"0.1.0\"\n",
    )
    .expect("Cargo.lock");
    std::fs::write(
        ws.join("rust-toolchain.toml"),
        format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    )
    .expect("rust-toolchain.toml");
    std::fs::write(
        ws.join("cli/Cargo.toml"),
        "[package]\nname = \"cli\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("cli Cargo.toml");
    std::fs::write(
        ws.join("cli/src/main.rs"),
        "fn main() { println!(\"cross-crate-ok\"); }\n",
    )
    .expect("cli main.rs");
    std::fs::write(
        ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("app Cargo.toml");
    std::fs::write(ws.join("app/src/lib.rs"), "pub fn ok() -> bool { true }\n").expect("app lib");
    std::fs::write(
        ws.join("app/tests/spawn_cli.rs"),
        r#"
#[test]
fn spawns_cross_crate_bin() {
    let exe = std::env::current_exe().expect("current_exe");
    let bin_name = format!("cli{}", std::env::consts::EXE_SUFFIX);
    let sib = exe.parent().expect("deps").join("..").join(bin_name);
    let out = std::process::Command::new(&sib).output().expect("spawn cli");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "cross-crate-ok");
}
"#,
    )
    .expect("app integration test");

    ok(
        &xqua(&home, &ws, &["build", "--workspace", "--json"]),
        "build ws",
    );
    let tested = xqua(
        &home,
        &ws,
        &[
            "test",
            "--sandbox",
            "auto",
            "-p",
            "app",
            "--test",
            "spawn_cli",
            "--json",
        ],
    );
    ok(&tested, "filtered -p app test with sibling ../cli");
    let data = json(&tested)["data"].clone();
    assert_eq!(data["tests"]["failed"], 0, "{data}");
    assert_eq!(data["tests"]["passed"], 1, "{data}");

    // Rebuilding the sibling binary must invalidate the cached test result.
    std::fs::write(
        ws.join("cli/src/main.rs"),
        "fn main() { println!(\"changed-output\"); }\n",
    )
    .expect("cli main.rs edit");
    ok(
        &xqua(&home, &ws, &["build", "-p", "cli", "--json"]),
        "rebuild cli",
    );
    let retested = xqua(
        &home,
        &ws,
        &[
            "test",
            "--sandbox",
            "auto",
            "-p",
            "app",
            "--test",
            "spawn_cli",
            "--json",
        ],
    );
    assert_ne!(
        retested.status.code(),
        Some(0),
        "expected failure after sibling change"
    );
    let redata = json(&retested)["data"].clone();
    assert_eq!(redata["tests"]["failed"], 1, "{redata}");
}

#[test]
fn integration_test_can_spawn_sibling_bin_under_affected_granularity_test() {
    let dir = xqua_test_support::scratch("native-test-sib-affected-gran");
    let home = dir.join("home");
    let ws = dir.join("ws");
    std::fs::create_dir_all(ws.join("cli/src")).expect("cli src");
    std::fs::create_dir_all(ws.join("app/src")).expect("app src");
    std::fs::create_dir_all(ws.join("app/tests")).expect("app tests");
    std::fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"cli\", \"app\"]\n",
    )
    .expect("ws Cargo.toml");
    std::fs::write(
        ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"cli\"\nversion = \"0.1.0\"\n",
    )
    .expect("Cargo.lock");
    std::fs::write(
        ws.join("rust-toolchain.toml"),
        format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    )
    .expect("rust-toolchain.toml");
    std::fs::write(
        ws.join("cli/Cargo.toml"),
        "[package]\nname = \"cli\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("cli Cargo.toml");
    std::fs::write(
        ws.join("cli/src/main.rs"),
        "fn main() { println!(\"cross-crate-ok\"); }\n",
    )
    .expect("cli main.rs");
    std::fs::write(
        ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("app Cargo.toml");
    std::fs::write(ws.join("app/src/lib.rs"), "pub fn ok() -> bool { true }\n").expect("app lib");
    std::fs::write(
        ws.join("app/tests/spawn_cli.rs"),
        r#"
#[test]
fn spawns_cross_crate_bin() {
    assert!(app::ok());
    let exe = std::env::current_exe().expect("current_exe");
    let bin_name = format!("cli{}", std::env::consts::EXE_SUFFIX);
    let sib = exe.parent().expect("deps").join("..").join(bin_name);
    let out = std::process::Command::new(&sib).output().expect("spawn cli");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "cross-crate-ok");
}
"#,
    )
    .expect("app integration test");

    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(&ws)
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "user.name", "Test"]);
    git(&["add", "-A"]);
    git(&["commit", "-m", "init"]);

    ok(
        &xqua(&home, &ws, &["build", "--workspace", "--json"]),
        "build ws",
    );
    std::fs::write(
        ws.join("app/src/lib.rs"),
        "pub fn ok() -> bool { !false }\n",
    )
    .expect("edit app lib");

    let tested = xqua(
        &home,
        &ws,
        &[
            "test",
            "--sandbox",
            "auto",
            "--affected",
            "--base",
            "main",
            "--granularity",
            "test",
            "--json",
        ],
    );
    ok(&tested, "affected --granularity test with sibling ../cli");
    let data = json(&tested)["data"].clone();
    assert_eq!(data["tests"]["failed"], 0, "{data}");
    assert!(data["tests"]["passed"].as_u64().unwrap_or(0) >= 1, "{data}");
}

#[test]
fn traced_sandboxed_test_can_allocate_private_pty() {
    let dir = xqua_test_support::scratch("native-test-private-pty");
    let home = dir.join("home");
    let ws = dir.join("ws");
    std::fs::create_dir_all(ws.join("src")).expect("src");
    std::fs::create_dir_all(ws.join("tests")).expect("tests");
    std::fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"ptytest\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("Cargo.toml");
    std::fs::write(
        ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"ptytest\"\nversion = \"0.1.0\"\n",
    )
    .expect("Cargo.lock");
    std::fs::write(
        ws.join("rust-toolchain.toml"),
        format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    )
    .expect("rust-toolchain.toml");
    std::fs::write(ws.join("src/lib.rs"), "pub fn ping() -> u8 { 1 }\n").expect("lib.rs");
    std::fs::write(
        ws.join("tests/pty.rs"),
        r#"
#[test]
fn opens_ptmx_and_lists_private_pts() {
    // Open /dev/ptmx directly; if userns/devpts is restricted on the host, skip outside CI.
    let f = std::fs::OpenOptions::new().read(true).write(true).open("/dev/ptmx");
    if let Err(err) = f {
        if err.kind() == std::io::ErrorKind::PermissionDenied && std::env::var_os("CI").is_none() {
            eprintln!("SKIP opens_ptmx_and_lists_private_pts: {err}");
            return;
        }
        panic!("failed to open /dev/ptmx: {err}");
    }
    let entries: Vec<_> = std::fs::read_dir("/dev/pts")
        .expect("read /dev/pts")
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect();
    assert!(entries.iter().any(|n| n == "ptmx"), "{entries:?}");
}
"#,
    )
    .expect("pty test");

    let tested = xqua(&home, &ws, &["test", "--sandbox", "auto", "--json"]);
    ok(&tested, "traced sandboxed test with private pty");
    let data = json(&tested)["data"].clone();
    assert_eq!(data["tests"]["failed"], 0, "{data}");
    assert_eq!(data["tests"]["passed"], 1, "{data}");
    let suite = &data["tests"]["suite_reports"][0];
    if let Some(reason) = suite["withheld_reason"].as_str() {
        assert!(
            !reason.contains("/dev/pt"),
            "unexpected PTY impurity: {data}"
        );
    }
}

#[test]
fn test_examples_and_example_selector() {
    let dir = xqua_test_support::scratch("examples-selector");
    let home = dir.join("home");
    let ws = dir.join("ws");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::create_dir_all(ws.join("examples")).unwrap();
    std::fs::create_dir_all(ws.join("helper/src")).unwrap();
    std::fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\".\", \"helper\"]\n\n\
         [package]\nname = \"exapp\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
         [dev-dependencies]\nhelper = { path = \"helper\" }\n\n\
         [[example]]\nname = \"tested\"\npath = \"examples/tested.rs\"\ntest = true\n\n\
         [[example]]\nname = \"plain\"\npath = \"examples/plain.rs\"\ntest = false\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("helper/Cargo.toml"),
        "[package]\nname = \"helper\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(ws.join("helper/src/lib.rs"), "pub fn val() -> u32 { 42 }\n").unwrap();
    std::fs::write(
        ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"exapp\"\nversion = \"0.1.0\"\n\
         dependencies = [\n \"helper\",\n]\n\n\
         [[package]]\nname = \"helper\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("rust-toolchain.toml"),
        format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    )
    .unwrap();
    std::fs::write(ws.join("src/lib.rs"), "pub fn base() -> u32 { 7 }\n").unwrap();
    std::fs::write(
        ws.join("examples/demo.rs"),
        "fn main() { println!(\"demo:{}:{}\", exapp::base(), helper::val()); }\n\
         #[test]\nfn demo_test() { assert_eq!(exapp::base() + helper::val(), 49); }\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("examples/tested.rs"),
        "fn main() {}\n#[test]\nfn tested_example() { assert_eq!(helper::val(), 42); }\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("examples/plain.rs"),
        "fn main() { let _ = exapp::base(); }\n",
    )
    .unwrap();

    // `xqua build --example demo` uplifts to `target/debug/examples/demo[.exe]`.
    let built = xqua(&home, &ws, &["build", "--example", "demo", "--json"]);
    ok(&built, "xqua build --example demo");
    let build_data = json(&built)["data"].clone();
    let artifacts = build_data["artifacts"].as_array().unwrap();
    assert_eq!(artifacts.len(), 1, "{build_data}");
    assert_eq!(artifacts[0]["kind"], "example");
    assert_eq!(artifacts[0]["name"], "demo");
    let exe_name = if cfg!(windows) { "demo.exe" } else { "demo" };
    assert!(
        ws.join("target/debug/examples").join(exe_name).is_file(),
        "expected uplifted example binary"
    );

    // `xqua check --examples` checks all examples cleanly.
    let checked = xqua(&home, &ws, &["check", "--examples", "--json"]);
    ok(&checked, "xqua check --examples");

    // `xqua test` (default) runs `tested` (`test = true`) and skips `demo`/`plain`.
    let tested_default = xqua(&home, &ws, &["test", "--json"]);
    ok(&tested_default, "xqua test default");
    let td = json(&tested_default)["data"].clone();
    let default_suites: Vec<&str> = td["tests"]["suite_reports"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["suite"].as_str())
        .collect();
    assert!(default_suites.contains(&"exapp::example:tested"), "{td}");
    assert!(
        !default_suites
            .iter()
            .any(|s| s.contains("demo") || s.contains("plain")),
        "{td}"
    );
    assert_eq!(td["tests"]["passed"], 1, "{td}");

    // `xqua test --example demo` runs `demo`.
    let tested_demo = xqua(&home, &ws, &["test", "--example", "demo", "--json"]);
    ok(&tested_demo, "xqua test --example demo");
    let tdemo = json(&tested_demo)["data"].clone();
    assert_eq!(tdemo["tests"]["suites"], 1, "{tdemo}");
    assert_eq!(tdemo["tests"]["passed"], 1, "{tdemo}");

    // Unknown `--example` fails with `build.target_not_found`.
    let missing = xqua(&home, &ws, &["build", "--example", "nope", "--json"]);
    assert_eq!(missing.status.code(), Some(2));
    assert_eq!(json(&missing)["error"]["code"], "build.target_not_found");
}

#[test]
fn test_shared_out_dir_protected_during_test_run() {
    let dir = xqua_test_support::scratch("test-outdir-hold");
    let home = dir.join("home");
    let ws = dir.join("ws");
    let gate_ready = dir.join("ready");
    let gate_go = dir.join("go");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::create_dir_all(ws.join("tests")).unwrap();
    std::fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"outapp\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"outapp\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("rust-toolchain.toml"),
        format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    )
    .unwrap();
    std::fs::write(
        ws.join("build.rs"),
        "fn main() {\n\
         let out = std::env::var_os(\"OUT_DIR\").unwrap();\n\
         std::fs::write(std::path::Path::new(&out).join(\"data.txt\"), \"ok\").unwrap();\n\
         }\n",
    )
    .unwrap();
    std::fs::write(ws.join("src/lib.rs"), "pub fn ok() -> bool { true }\n").unwrap();
    std::fs::write(
        ws.join("tests/out.rs"),
        format!(
            "#[test]\nfn reads_shared_out_dir() {{\n\
             let ready = std::path::Path::new({:?});\n\
             let go = std::path::Path::new({:?});\n\
             std::fs::write(ready, \"1\").unwrap();\n\
             let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);\n\
             while !go.exists() && std::time::Instant::now() < deadline {{\n\
                 std::thread::sleep(std::time::Duration::from_millis(25));\n\
             }}\n\
             assert!(go.exists(), \"timed out waiting for go marker\");\n\
             let text = std::fs::read_to_string(concat!(env!(\"OUT_DIR\"), \"/data.txt\")).unwrap();\n\
             assert_eq!(text, \"ok\");\n\
             }}\n",
            gate_ready, gate_go
        ),
    )
    .unwrap();

    let home_bg = home.clone();
    let ws_bg = ws.clone();
    let handle =
        std::thread::spawn(move || xqua(&home_bg, &ws_bg, &["test", "--sandbox", "off", "--json"]));

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !gate_ready.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(gate_ready.exists(), "test did not reach barrier");

    let cleaned = xqua(&home, &dir, &["clean", "--all", "--json"]);
    ok(&cleaned, "concurrent clean --all");
    let clean_data = json(&cleaned)["data"].clone();
    assert!(
        clean_data["areas"]["shared"]["skipped_busy"]
            .as_u64()
            .unwrap()
            >= 1,
        "{clean_data}"
    );

    std::fs::write(&gate_go, "1").unwrap();
    let test_out = handle.join().unwrap();
    ok(&test_out, "test finishes after clean --all");
    assert_eq!(json(&test_out)["data"]["tests"]["passed"], 1);
}

#[test]
fn test_affected_granularity_test_narrows_widens_and_refuses_bad_flags() {
    let dir = xqua_test_support::scratch("granularity-test");
    let home = dir.join("home");
    write(&home.join("config.toml"), "[daemon]\nenabled = false\n");
    let ws = dir.join("ws");
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"gran\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"gran\"\nversion = \"0.1.0\"\n",
    );
    write(
        &ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"gran\"\nmembers = []\n\n\
         [[gates.checks]]\nname = \"bad\"\nargv = [\"xqua\", \"test\", \"--affected\", \"--granularity\", \"test\"]\n",
    );
    write(
        &ws.join("src/lib.rs"),
        "pub struct Config { pub x: i32 }\n\
         pub fn helper_a() -> i32 { 1 }\n\
         pub fn helper_b() -> i32 { 2 }\n\
         pub fn helper_c() -> i32 { 3 }\n\
         #[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn test_a() { assert_eq!(helper_a(), 1); }\n    #[test]\n    fn test_b() { assert_eq!(helper_b(), 2); }\n    #[test]\n    fn test_c() { assert_eq!(helper_c(), 3); }\n}\n",
    );
    write(&ws.join(".gitignore"), "/target\n");
    git(&ws, &["init", "-b", "main", "-q"]);
    commit_all(&ws, "init");

    // 1. --granularity test without --affected fails closed.
    let bad = xqua(&home, &ws, &["test", "--granularity", "test", "--json"]);
    assert!(!bad.status.success());
    assert_eq!(error_code(&bad), "build.granularity_requires_affected");

    // 2. Declared gate with --granularity refuses gate.affected_forbidden.
    let gate_bad = xqua(&home, &ws, &["run", "--gate", "bad", "--json"]);
    assert!(!gate_bad.status.success());
    assert_eq!(error_code(&gate_bad), "gate.affected_forbidden");

    // 3. Edit helper_a -> only test_a runs (passed == 1).
    settle();
    write(
        &ws.join("src/lib.rs"),
        "pub struct Config { pub x: i32 }\n\
         pub fn helper_a() -> i32 { 1 + 0 }\n\
         pub fn helper_b() -> i32 { 2 }\n\
         pub fn helper_c() -> i32 { 3 }\n\
         #[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn test_a() { assert_eq!(helper_a(), 1); }\n    #[test]\n    fn test_b() { assert_eq!(helper_b(), 2); }\n    #[test]\n    fn test_c() { assert_eq!(helper_c(), 3); }\n}\n",
    );
    let narrow = xqua(
        &home,
        &ws,
        &[
            "test",
            "--affected",
            "--granularity",
            "test",
            "--sandbox",
            "auto",
            "--json",
        ],
    );
    ok(&narrow, "narrow granularity test");
    let narrow_data = json(&narrow)["data"].clone();
    assert_eq!(narrow_data["tests"]["passed"], 1, "{narrow_data}");
    assert_eq!(
        narrow_data["affected"]["granularity"], "test",
        "{narrow_data}"
    );

    // 4. Edit Config struct -> widens conservatively and runs all 3 tests.
    settle();
    write(
        &ws.join("src/lib.rs"),
        "pub struct Config { pub x: i32, pub y: i32 }\n\
         pub fn helper_a() -> i32 { 1 + 0 }\n\
         pub fn helper_b() -> i32 { 2 }\n\
         pub fn helper_c() -> i32 { 3 }\n\
         #[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn test_a() { assert_eq!(helper_a(), 1); }\n    #[test]\n    fn test_b() { assert_eq!(helper_b(), 2); }\n    #[test]\n    fn test_c() { assert_eq!(helper_c(), 3); }\n}\n",
    );
    let wide = xqua(
        &home,
        &ws,
        &[
            "test",
            "--affected",
            "--granularity",
            "test",
            "--sandbox",
            "auto",
            "--json",
        ],
    );
    ok(&wide, "wide granularity test");
    let wide_data = json(&wide)["data"].clone();
    assert_eq!(wide_data["tests"]["passed"], 3, "{wide_data}");
}

#[test]
fn test_streamed_mode_test_stages_bins_before_integration_tests() {
    let dir = xqua_test_support::scratch("streamed-mode-test-bins");
    let home = dir.join("home");
    write(&home.join("config.toml"), "[daemon]\nenabled = false\n");
    let ws = dir.join("ws");
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"fast-lib\", \"slow-cli\"]\n",
    );
    write(
        &ws.join("fast-lib/Cargo.toml"),
        "[package]\nname = \"fast-lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("fast-lib/src/lib.rs"),
        "pub fn val() -> u32 { 7 }\n\
         #[cfg(test)]\nmod tests {\n    #[test]\n    fn fast_unit() { assert_eq!(super::val(), 7); }\n}\n",
    );
    write(
        &ws.join("slow-cli/Cargo.toml"),
        "[package]\nname = \"slow-cli\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         [dependencies]\nfast-lib = { path = \"../fast-lib\" }\n",
    );
    write(
        &ws.join("slow-cli/src/main.rs"),
        "fn main() { println!(\"cli-{}\", fast_lib::val()); }\n",
    );
    write(
        &ws.join("slow-cli/tests/it_bin.rs"),
        "#[test]\nfn runs_uplifted_bin() {\n    \
            let exe = env!(\"CARGO_BIN_EXE_slow-cli\");\n    \
            let out = std::process::Command::new(exe).output().expect(\"run slow-cli\");\n    \
            assert!(out.status.success());\n    \
            assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), \"cli-7\");\n\
         }\n",
    );
    write(
        &ws.join("Cargo.lock"),
        "version = 4\n\n\
         [[package]]\nname = \"fast-lib\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"slow-cli\"\nversion = \"0.1.0\"\ndependencies = [\n \"fast-lib\",\n]\n",
    );
    settle();

    let out = xqua(
        &home,
        &ws,
        &["test", "--workspace", "--sandbox", "auto", "--json"],
    );
    ok(&out, "streamed workspace test");
    let data = json(&out)["data"].clone();
    assert_eq!(data["tests"]["passed"], 2, "{data}");
    assert_eq!(data["tests"]["failed"], 0, "{data}");
}

#[test]
fn test_thin_lto_release_populates_thinlto_cache_while_keeping_incremental_off() {
    let dir = xqua_test_support::scratch("thinlto-release-cache");
    let home = dir.join("home");
    write(
        &home.join("config.toml"),
        "[daemon]\nenabled = false\n\n[build]\nincremental = \"auto\"\n",
    );
    let ws = dir.join("ws");
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"thin-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [profile.release]\nlto = \"thin\"\n",
    );
    write(&ws.join("src/main.rs"), "fn main() { println!(\"v1\"); }\n");
    write(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"thin-app\"\nversion = \"0.1.0\"\n",
    );
    settle();

    let run_rel = || {
        command(&home, &ws)
            .env_remove("CI")
            .env_remove("GITHUB_ACTIONS")
            .env("XQUA_THINLTO_CACHE", "1")
            .args(["build", "--release", "--sandbox", "off", "--json"])
            .output()
            .expect("run xqua")
    };

    let first = run_rel();
    ok(&first, "cold release thinlto build");
    let first_data = json(&first)["data"].clone();
    assert_eq!(
        first_data["receipt"]["incremental"]["on"], false,
        "{first_data}"
    );
    assert_eq!(
        first_data["receipt"]["incremental"]["why"], "release",
        "{first_data}"
    );

    let engine_dirs = home.join("build/engine/dirs");
    let mut found_thinlto = false;
    let mut stack = vec![engine_dirs];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                if p.file_name().is_some_and(|n| n == "thinlto")
                    && std::fs::read_dir(&p)
                        .ok()
                        .is_some_and(|mut it| it.next().is_some())
                {
                    found_thinlto = true;
                    break;
                }
                stack.push(p);
            }
        }
    }
    assert!(
        found_thinlto,
        "expected populated thinlto cache directory under build/engine/dirs"
    );

    settle();
    write(&ws.join("src/main.rs"), "fn main() { println!(\"v2\"); }\n");
    let second = run_rel();
    ok(&second, "warm edit release thinlto build");
    let bin_out = std::process::Command::new(ws.join("target/release/thin-app"))
        .output()
        .expect("run thin-app");
    assert!(bin_out.status.success());
    assert_eq!(String::from_utf8_lossy(&bin_out.stdout).trim(), "v2");
}
