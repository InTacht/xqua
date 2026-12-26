//! Process tests for native `xqua clippy` via `clippy-driver`: Clippy-only
//! warnings, `clippy.toml`/`.clippy.toml` invalidation, slot isolation with
//! `xqua check`, `--no-deps`, `Purpose::Gate` under Landlock `require`, and
//! refusals.

// These tests drive the real rustc, clippy-driver, and cargo 1.97.1 for Linux
// x86_64. On any other target the file compiles to nothing.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::{
    io::Write,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::Duration,
};

use flate2::{Compression, write::GzEncoder};
use serde_json::Value;
use sha2::{Digest, Sha256};
use xqua_eco_rust::lock::CargoLock;
use xqua_test_support::registry::{RegistryEntry, RegistryServer};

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
        .env_remove("CLIPPY_ARGS")
        .env_remove("CLIPPY_CONF_DIR")
        .env_remove("CLIPPY_DISABLE_DOCS_LINKS");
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

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}): {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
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

fn fixture(tag: &str, app_lib: &str, dep_lib: &str, build_rs: &str) -> Fx {
    let dir = xqua_test_support::scratch(tag);
    let home = dir.join("home");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::write(
        home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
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
    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\", \"dep\"]\n",
    );
    write(
        &ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nalpha = \"=1.0.0\"\ndep = { path = \"../dep\" }\n",
    );
    write(&ws.join("app/src/lib.rs"), app_lib);
    write(&ws.join("app/build.rs"), build_rs);
    write(
        &ws.join("dep/Cargo.toml"),
        "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(&ws.join("dep/src/lib.rs"), dep_lib);

    let lock = format!(
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n\
        [[package]]\nname = \"alpha\"\nversion = \"1.0.0\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{alpha_sha}\"\n\n\
        [[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"alpha\",\n \"dep\",\n]\n\n\
        [[package]]\nname = \"dep\"\nversion = \"0.1.0\"\n"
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
fn test_native_clippy_catches_clippy_only_warning() {
    let app_lib = "pub fn is_true(b: bool) -> bool {\n    let _ = alpha::alpha();\n    let _ = dep::val();\n    if b == true {\n        return true;\n    }\n    false\n}\n";
    let dep_lib = "pub fn val() -> i32 {\n    42\n}\n";
    let clean_build_rs = "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n}\n";
    let fx = fixture("clippy-only-warn", app_lib, dep_lib, clean_build_rs);

    // 1. `xqua check` passes on a Clippy-only warning.
    let checked = xqua(&fx.home, &fx.ws, &["check", "--json"]);
    ok(&checked, "xqua check passes on clippy-only warning");

    // 2. `xqua clippy -- -D warnings` fails (exit 101) and names the lint.
    let linted = xqua(
        &fx.home,
        &fx.ws,
        &["clippy", "--json", "--", "-D", "warnings"],
    );
    assert_eq!(linted.status.code(), Some(101), "{}", stderr(&linted));
    let env = json(&linted);
    assert_eq!(env["ok"], false, "{env}");
    assert_eq!(env["data"]["exit"], 101, "{env}");
    assert!(env.get("error").is_none(), "{env}");
    let err = stderr(&linted);
    assert!(
        err.contains("clippy::bool_comparison") || err.contains("bool-comparison"),
        "expected bool_comparison diagnostic in stderr:\n{err}"
    );

    // 3. Fix lib.rs, introduce a Clippy-only warning in build.rs:
    //    `xqua check` still passes, `xqua clippy -- -D warnings` fails on build.rs.
    write(
        &fx.ws.join("app/src/lib.rs"),
        "pub fn is_true(b: bool) -> bool {\n    let _ = alpha::alpha();\n    let _ = dep::val();\n    b\n}\n",
    );
    write(
        &fx.ws.join("app/build.rs"),
        "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n    let b = std::env::var(\"OUT_DIR\").is_ok();\n    if b == true {\n        let _ = 1;\n    }\n}\n",
    );
    settle();
    ok(
        &xqua(&fx.home, &fx.ws, &["check", "--json"]),
        "xqua check passes with clippy-only warning in build.rs",
    );
    let bs_lint = xqua(
        &fx.home,
        &fx.ws,
        &["clippy", "--json", "--", "-D", "warnings"],
    );
    assert_eq!(bs_lint.status.code(), Some(101), "{}", stderr(&bs_lint));
    let bs_err = stderr(&bs_lint);
    assert!(
        bs_err.contains("clippy::bool_comparison") || bs_err.contains("bool-comparison"),
        "expected build.rs bool_comparison diagnostic in stderr:\n{bs_err}"
    );
}

#[test]
fn test_native_clippy_toml_invalidation() {
    let app_lib = "pub fn f(a: i32, b: i32) -> i32 {\n    let _ = alpha::alpha();\n    a + b + dep::val()\n}\n";
    let dep_lib = "pub fn val() -> i32 {\n    1\n}\n";
    let build_rs = "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n}\n";
    let fx = fixture("clippy-toml-inv", app_lib, dep_lib, build_rs);

    // Run 1: passes default threshold (7).
    let run1 = xqua(
        &fx.home,
        &fx.ws,
        &["clippy", "--json", "--", "-D", "warnings"],
    );
    ok(&run1, "clippy run 1");
    let d1 = json(&run1)["data"].clone();
    assert!(d1["executed"].as_u64().unwrap_or(0) > 0, "{d1}");
    assert!(
        d1["receipt"]["clippy_driver"]["path"].is_string()
            && d1["receipt"]["clippy_driver"]["file_hash"].is_string(),
        "receipt must record clippy_driver: {d1}"
    );

    // Run 2: warm no-op (executed == 0).
    settle();
    let run2 = xqua(
        &fx.home,
        &fx.ws,
        &["clippy", "--json", "--", "-D", "warnings"],
    );
    ok(&run2, "clippy run 2");
    assert_eq!(json(&run2)["data"]["executed"], 0);

    // Run 3: create workspace clippy.toml without touching any .rs file -> fails.
    write(
        &fx.ws.join("clippy.toml"),
        "too-many-arguments-threshold = 1\n",
    );
    settle();
    let run3 = xqua(
        &fx.home,
        &fx.ws,
        &["clippy", "--json", "--", "-D", "warnings"],
    );
    assert_eq!(run3.status.code(), Some(101), "{}", stderr(&run3));
    let err3 = stderr(&run3);
    assert!(
        err3.contains("too_many_arguments") || err3.contains("too-many-arguments"),
        "expected too_many_arguments diagnostic:\n{err3}"
    );

    // Run 4: edit clippy.toml to threshold 7 without touching .rs -> passes.
    write(
        &fx.ws.join("clippy.toml"),
        "too-many-arguments-threshold = 7\n",
    );
    settle();
    let run4 = xqua(
        &fx.home,
        &fx.ws,
        &["clippy", "--json", "--", "-D", "warnings"],
    );
    ok(&run4, "clippy run 4 after raising threshold");
    assert!(json(&run4)["data"]["executed"].as_u64().unwrap_or(0) > 0);

    // Run 5: create closer app/.clippy.toml shadowing workspace clippy.toml -> fails.
    write(
        &fx.ws.join("app/.clippy.toml"),
        "too-many-arguments-threshold = 1\n",
    );
    settle();
    let run5 = xqua(
        &fx.home,
        &fx.ws,
        &["clippy", "--json", "--", "-D", "warnings"],
    );
    assert_eq!(run5.status.code(), Some(101), "{}", stderr(&run5));
    let err5 = stderr(&run5);
    assert!(
        err5.contains("too_many_arguments") || err5.contains("too-many-arguments"),
        "expected shadowed .clippy.toml too_many_arguments diagnostic:\n{err5}"
    );
}

#[test]
fn test_native_clippy_and_check_slot_isolation() {
    let app_lib = "pub fn ok_fn() -> i32 {\n    let _ = alpha::alpha();\n    dep::val()\n}\n";
    let dep_lib =
        "pub fn val() -> i32 {\n    let b = true;\n    if b == true { 1 } else { 0 }\n}\n";
    let build_rs = "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n}\n";
    let fx = fixture("clippy-slot-iso", app_lib, dep_lib, build_rs);

    // 1. Cold check (populates check/build/run slots and plan cache).
    let c1 = xqua(&fx.home, &fx.ws, &["check", "--workspace", "--json"]);
    ok(&c1, "cold check");
    assert!(json(&c1)["data"]["executed"].as_u64().unwrap_or(0) > 0);
    settle();
    // Warm check once to record vendor statcache.
    let c_warm = xqua(&fx.home, &fx.ws, &["check", "--workspace", "--json"]);
    ok(&c_warm, "warm check record");
    assert_eq!(json(&c_warm)["data"]["executed"], 0);

    // 2. Clippy reuses dependency check/build/run slots (fresh > 0).
    let l1 = xqua(&fx.home, &fx.ws, &["clippy", "--workspace", "--json"]);
    ok(&l1, "cold clippy");
    let l1_data = json(&l1)["data"].clone();
    assert!(
        l1_data["fresh"].as_u64().unwrap_or(0) > 0,
        "clippy must reuse dep check/build/run slots: {l1_data}"
    );
    settle();
    // Warm clippy once to settle shared-store GC pending from portable clippy scratch.
    let l_warm = xqua(&fx.home, &fx.ws, &["clippy", "--workspace", "--json"]);
    ok(&l_warm, "warm clippy settle");
    assert_eq!(json(&l_warm)["data"]["executed"], 0);

    // 3. Alternating check -> clippy -> check -> clippy does not cross-invalidate
    //    and hits the 2-fsync warm no-op budget!
    let c2 = xqua(&fx.home, &fx.ws, &["check", "--workspace", "--json"]);
    ok(&c2, "repeat check after clippy");
    let c2_data = json(&c2)["data"].clone();
    assert_eq!(c2_data["executed"], 0, "{c2_data}");
    assert_eq!(c2_data["fresh"], c2_data["units"], "{c2_data}");
    assert_eq!(c2_data["io"]["fsyncs"], 2, "{c2_data}");

    let l2 = xqua(&fx.home, &fx.ws, &["clippy", "--workspace", "--json"]);
    ok(&l2, "repeat clippy after check");
    let l2_data = json(&l2)["data"].clone();
    assert_eq!(l2_data["executed"], 0, "{l2_data}");
    assert_eq!(l2_data["fresh"], l2_data["units"], "{l2_data}");
    assert_eq!(l2_data["io"]["fsyncs"], 2, "{l2_data}");

    // 4. --no-deps on `app` skips linting `dep` (reusing `dep`'s UnitMode::Check slot)
    //    so `-D warnings` passes, whereas without `--no-deps` `dep`'s warning fails!
    let no_deps = xqua(
        &fx.home,
        &fx.ws,
        &[
            "clippy",
            "-p",
            "app",
            "--no-deps",
            "--json",
            "--",
            "-D",
            "warnings",
        ],
    );
    ok(&no_deps, "clippy -p app --no-deps -D warnings");
    let nd_data = json(&no_deps)["data"].clone();
    let dep_unit = nd_data["receipt"]["units"]
        .as_array()
        .expect("units")
        .iter()
        .find(|u| u["unit"].as_str().unwrap_or("").starts_with("dep "))
        .expect("dep unit");
    assert_eq!(dep_unit["mode"], "check", "{dep_unit}");
    assert_eq!(dep_unit["fresh"], true, "{dep_unit}");

    let with_deps = xqua(
        &fx.home,
        &fx.ws,
        &["clippy", "-p", "app", "--json", "--", "-D", "warnings"],
    );
    assert_eq!(
        with_deps.status.code(),
        Some(101),
        "without --no-deps, dep's Clippy warning must fail: {}",
        stderr(&with_deps)
    );
}

#[test]
fn test_native_clippy_gate_with_landlock_require() {
    let app_lib = "pub fn ok_fn() -> i32 {\n    let _ = alpha::alpha();\n    dep::val()\n}\n";
    let dep_lib = "pub fn val() -> i32 {\n    7\n}\n";
    let build_rs = "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n}\n";
    let fx = fixture("clippy-gate", app_lib, dep_lib, build_rs);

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
                "xwsclippy",
            ],
        ),
        "workspace init",
    );
    write(
        &wsdir.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"xwsclippy\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
            [sessions]\nlanding = \"gated\"\n\n\
            [gates]\nrequired = [\"clippy\"]\n\n\
            [[gates.checks]]\nname = \"clippy\"\nargv = [\"xqua\", \"clippy\", \"--workspace\", \"--all-targets\", \"--\", \"-D\", \"warnings\"]\nsandbox = \"require\"\nnetwork = false\n"
        ),
    );
    let created = xqua(
        &fx.home,
        &wsdir,
        &[
            "session",
            "new",
            "--workspace",
            "xwsclippy",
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

    let gate = xqua(
        &fx.home,
        &worktree,
        &[
            "run",
            "--gate",
            "clippy",
            "--in",
            &session,
            "--json",
            "--",
            "xqua",
            "clippy",
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
    );
    ok(&gate, "native clippy gate with sandbox = require");
    let gate_data = json(&gate)["data"].clone();
    assert_eq!(gate_data["exit"], 0, "{gate_data}");
    assert!(
        gate_data["sandbox"]
            .as_str()
            .unwrap_or("")
            .starts_with("landlock-v"),
        "expected landlock-v* sandbox: {gate_data}"
    );
    let gate_ev = xqua(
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
    ok(&gate_ev, "evidence ls gate");
    assert_eq!(
        json(&gate_ev)["data"]["records"]
            .as_array()
            .expect("records")
            .len(),
        1
    );
}

#[test]
fn test_native_clippy_refusals_and_missing_component() {
    let app_lib = "pub fn ok_fn() -> i32 {\n    let _ = alpha::alpha();\n    dep::val()\n}\n";
    let dep_lib = "pub fn val() -> i32 {\n    1\n}\n";
    let build_rs = "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n}\n";
    let fx = fixture("clippy-refusals", app_lib, dep_lib, build_rs);

    // 1. Argv refusals.
    for args in [
        &["clippy", "--json", "--fix"][..],
        &["clippy", "--json", "--", "--out-dir", "/tmp"][..],
        &["clippy", "--json", "--", "--emit=link"][..],
    ] {
        let out = xqua(&fx.home, &fx.ws, args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr(&out));
        assert_eq!(error_code(&out), "conformance.argv_unsupported", "{args:?}");
    }

    // 2. CLIPPY_* env var refusals (including empty CLIPPY_CONF_DIR="").
    for env_pair in [
        ("CLIPPY_CONF_DIR", "/tmp"),
        ("CLIPPY_CONF_DIR", ""),
        ("CLIPPY_ARGS", "-Dwarnings"),
    ] {
        let out = xqua_env(&fx.home, &fx.ws, &["clippy", "--json"], &[env_pair]);
        assert_eq!(out.status.code(), Some(2), "{env_pair:?}: {}", stderr(&out));
        assert_eq!(
            error_code(&out),
            "conformance.config_refused",
            "{env_pair:?}"
        );
    }

    // 3. .cargo/config.toml [env] CLIPPY_CONF_DIR = "" refusal.
    let cfg = fx.ws.join(".cargo/config.toml");
    write(&cfg, "[env]\nCLIPPY_CONF_DIR = \"\"\n");
    let cfg_out = xqua(&fx.home, &fx.ws, &["clippy", "--json"]);
    std::fs::remove_dir_all(fx.ws.join(".cargo")).expect("rm .cargo");
    assert_eq!(cfg_out.status.code(), Some(2), "{}", stderr(&cfg_out));
    assert_eq!(error_code(&cfg_out), "conformance.config_refused");

    // 4. --via cargo escape hatch still works.
    let via = xqua(&fx.home, &fx.ws, &["clippy", "--json", "--via", "cargo"]);
    ok(&via, "clippy --via cargo");
    let via_data = json(&via)["data"].clone();
    assert!(via_data["buildkey"].is_string(), "{via_data}");

    // 5. Path toolchain lacking bin/clippy-driver refuses toolchain.component_missing.
    let tc_show = xqua(&fx.home, &fx.ws, &["toolchain", "show", "--json"]);
    ok(&tc_show, "toolchain show");
    let real_rustc = PathBuf::from(
        json(&tc_show)["data"]["rustc"]
            .as_str()
            .expect("rustc path"),
    );
    let real_bin = real_rustc.parent().expect("bin dir");
    let real_root = real_bin.parent().expect("toolchain root");

    let fake_tc = fx.dir.join("no-clippy-tc");
    std::fs::create_dir_all(fake_tc.join("bin")).expect("fake bin");
    for tool in ["rustc", "cargo"] {
        symlink(real_bin.join(tool), fake_tc.join("bin").join(tool)).expect("symlink tool");
    }
    symlink(real_root.join("lib"), fake_tc.join("lib")).expect("symlink lib");
    write(
        &fx.ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\npath = \"{}\"\n", fake_tc.display()),
    );
    let missing = xqua(&fx.home, &fx.ws, &["clippy", "--json"]);
    assert_eq!(missing.status.code(), Some(2), "{}", stderr(&missing));
    assert_eq!(error_code(&missing), "toolchain.component_missing");
}

#[test]
fn test_native_lint_verb_cache_sharing_gate_and_affected() {
    let app_lib = "pub fn ok_fn() -> i32 {\n    let _ = alpha::alpha();\n    dep::val()\n}\n";
    let dep_lib =
        "pub fn val() -> i32 {\n    let b = true;\n    if b == true { 1 } else { 0 }\n}\n";
    let build_rs = "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n}\n";
    let fx = fixture("lint-canonical", app_lib, dep_lib, build_rs);

    // 1. Canonical `xqua lint --json` uses native clippy-driver and emits `"command": "lint"`.
    let l1 = xqua(&fx.home, &fx.ws, &["lint", "--workspace", "--json"]);
    ok(&l1, "cold xqua lint");
    let l1_env = json(&l1);
    assert_eq!(l1_env["command"], "lint");
    assert_eq!(l1_env["data"]["exit"], 0);
    assert!(l1_env["data"]["executed"].as_u64().unwrap_or(0) > 0);
    assert!(
        l1_env["data"]["receipt"]["units"]
            .as_array()
            .expect("units")
            .iter()
            .any(|u| u["mode"] == "clippy")
    );
    settle();
    let l_warm = xqua(&fx.home, &fx.ws, &["lint", "--workspace", "--json"]);
    ok(&l_warm, "warm lint settle");
    assert_eq!(json(&l_warm)["data"]["executed"], 0);

    // 2. `xqua clippy` shares 100% warm slots with `xqua lint` (executed == 0, io.fsyncs == 2).
    let clip = xqua(&fx.home, &fx.ws, &["clippy", "--workspace", "--json"]);
    ok(&clip, "clippy after lint warm");
    let clip_data = &json(&clip)["data"];
    assert_eq!(clip_data["executed"], 0, "{clip_data}");
    assert_eq!(clip_data["fresh"], clip_data["units"], "{clip_data}");
    assert_eq!(clip_data["io"]["fsyncs"], 2, "{clip_data}");

    // 3. `xqua lint -- -D warnings` catches dep's bool comparison warning.
    let strict = xqua(
        &fx.home,
        &fx.ws,
        &["lint", "--workspace", "--json", "--", "-D", "warnings"],
    );
    assert_eq!(strict.status.code(), Some(101), "{}", stderr(&strict));

    // 4. `xqua lint --via cargo --json` routes cleanly through cargo clippy.
    let clean_dep = "pub fn val() -> i32 {\n    7\n}\n";
    write(&fx.ws.join("dep/src/lib.rs"), clean_dep);
    let via = xqua(&fx.home, &fx.ws, &["lint", "--json", "--via", "cargo"]);
    ok(&via, "lint --via cargo");
    assert_eq!(json(&via)["command"], "lint");
    assert_eq!(json(&via)["data"]["receipt"]["sub"], "clippy");

    // 5. `xqua lint --affected --json` prunes unaffected crates after clean commit.
    commit_all(&fx.ws, "clean dep");
    settle();
    write(
        &fx.ws.join("dep/src/lib.rs"),
        "pub fn val() -> i32 {\n    8\n}\n",
    );
    let aff_dirty = xqua(&fx.home, &fx.ws, &["lint", "--affected", "--json"]);
    ok(&aff_dirty, "lint --affected");
    let aff_data = &json(&aff_dirty)["data"]["affected"];
    assert_eq!(aff_data["skipped_all"], false, "{aff_data}");

    // 6. Declared gate running `xqua lint` succeeds and seals gate evidence.
    commit_all(&fx.ws, "commit dep edit");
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
    let wsdir = fx.dir.join("xwslint");
    ok(
        &xqua(
            &fx.home,
            &fx.dir,
            &[
                "workspace",
                "init",
                wsdir.to_str().unwrap(),
                "--name",
                "xwslint",
            ],
        ),
        "workspace init",
    );
    write(
        &wsdir.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"xwslint\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
            [sessions]\nlanding = \"gated\"\n\n\
            [gates]\nrequired = [\"lint\"]\n\n\
            [[gates.checks]]\nname = \"lint\"\nargv = [\"xqua\", \"lint\", \"--workspace\", \"--all-targets\", \"--\", \"-D\", \"warnings\"]\nsandbox = \"require\"\nnetwork = false\n"
        ),
    );
    let created = xqua(
        &fx.home,
        &wsdir,
        &[
            "session",
            "new",
            "--workspace",
            "xwslint",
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
    let gate = xqua(
        &fx.home,
        &worktree,
        &[
            "run",
            "--gate",
            "lint",
            "--in",
            &session,
            "--json",
            "--",
            "xqua",
            "lint",
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
    );
    ok(&gate, "native lint gate");
    assert_eq!(json(&gate)["data"]["exit"], 0);
}
