//! End-to-end process tests for optional `bin/cargo` toolchains:
//! synthetic Cargo-less sysroot adoption, `xqua.lock` round-trip and `--locked`,
//! native `check`/`build`/`test`/`clippy` under Landlock `require` + warm no-op
//! 2-fsync budget, identity preservation when `bin/cargo` is present, and
//! `--via cargo` refusal (`toolchain.component_missing`, exit 2, zero
//! `build.requested` events).

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::{
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::Duration,
};

use serde_json::Value;
use xqua_eco_rust::{
    lock::CargoLock,
    toolchain::{RealProbe, ToolchainIdentity, ToolchainProbe},
};

const BIN: &str = env!("CARGO_BIN_EXE_xqua");
const TOOLCHAIN: &str = "1.97.1-x86_64-unknown-linux-gnu";

fn xqua_restricted(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
        // Fixture toolchains sit in the scratch directory beside the home.
        .env("XQUA_TRUSTED_TOOLCHAINS", home.parent().expect("scratch"))
        .env("PATH", "/usr/bin:/bin")
        .env("CARGO", "/nonexistent/ambient")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("RUSTC")
        .env_remove("RUSTDOC")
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
        .env_remove("CLIPPY_DISABLE_DOCS_LINKS")
        .args(args);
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

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}): {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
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

fn settle() {
    std::thread::sleep(Duration::from_millis(1100));
}

fn build_requested_count(home: &Path, cwd: &Path) -> usize {
    let out = xqua_restricted(
        home,
        cwd,
        &["events", "--kind", "build.requested", "--json"],
    );
    ok(&out, "xqua events");
    json(&out)["data"]["events"]
        .as_array()
        .expect("events array")
        .len()
}

fn real_sysroot() -> PathBuf {
    let rustc = RealProbe
        .which(TOOLCHAIN, "rustc")
        .expect("rustup which rustc for pinned 1.97.1 toolchain");
    rustc
        .parent()
        .and_then(Path::parent)
        .expect("toolchain sysroot")
        .to_path_buf()
}

fn build_synthetic_sysroot(real_root: &Path, dest: &Path, include_cargo: bool) {
    let bin = dest.join("bin");
    std::fs::create_dir_all(&bin).expect("mkdir bin");
    for tool in ["rustc", "rustdoc", "clippy-driver"] {
        symlink(real_root.join("bin").join(tool), bin.join(tool))
            .unwrap_or_else(|e| panic!("symlink {tool}: {e}"));
    }
    if include_cargo {
        symlink(real_root.join("bin/cargo"), bin.join("cargo")).expect("symlink cargo");
    }
    symlink(real_root.join("lib"), dest.join("lib")).expect("symlink lib");
}

#[test]
fn test_cargoless_toolchain_adopt_lock_engine_and_bridge_refusal() {
    let dir = xqua_test_support::scratch("cargoless-e2e");
    let home = dir.join("home");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::write(
        home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n\n[build]\nsandbox = \"require\"\n",
    )
    .expect("config");

    let real_root = real_sysroot();
    let real_rustc = real_root.join("bin/rustc");
    let real_cargo = real_root.join("bin/cargo");
    let rustc_v = RealProbe.rustc_version(&real_rustc).expect("rustc -vV");
    let cargo_v = RealProbe.cargo_version(&real_cargo).expect("cargo -V");
    let expected_withcargo = ToolchainIdentity::new(
        &rustc_v.host,
        &rustc_v.release,
        &rustc_v.commit_hash,
        Some(&cargo_v),
    );
    let expected_cargoless =
        ToolchainIdentity::new(&rustc_v.host, &rustc_v.release, &rustc_v.commit_hash, None);
    assert_ne!(expected_withcargo.id, expected_cargoless.id);

    // 1. Construct synthetic Cargo-less and sibling with-Cargo sysroots.
    let cargoless_tc = dir.join("cargoless-tc");
    let withcargo_tc = dir.join("withcargo-tc");
    build_synthetic_sysroot(&real_root, &cargoless_tc, false);
    build_synthetic_sysroot(&real_root, &withcargo_tc, true);
    assert!(!cargoless_tc.join("bin/cargo").exists());
    assert!(withcargo_tc.join("bin/cargo").exists());

    // Build a self-contained Cargo workspace (lib + bin + build.rs + unit/integration/doctest)
    // where every compilation and test asserts CARGO is unset on the Cargo-less toolchain.
    let ws = dir.join("ws");
    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n",
    );
    write(
        &ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("app/build.rs"),
        "fn main() {\n\
         assert!(std::env::var_os(\"CARGO\").is_none(), \"build.rs must not see CARGO\");\n\
         println!(\"cargo:rerun-if-changed=build.rs\");\n\
         }\n",
    );
    write(
        &ws.join("app/src/lib.rs"),
        "/// Returns the answer.\n\
         ///\n\
         /// ```\n\
         /// assert!(std::env::var_os(\"CARGO\").is_none(), \"doctest must not see CARGO\");\n\
         /// assert_eq!(app::answer(), 42);\n\
         /// ```\n\
         pub fn answer() -> i32 {\n\
             assert!(option_env!(\"CARGO\").is_none(), \"lib compile must not see CARGO\");\n\
             42\n\
         }\n\
         \n\
         #[cfg(test)]\n\
         mod tests {\n\
             #[test]\n\
             fn unit_sees_no_cargo() {\n\
                 assert!(std::env::var_os(\"CARGO\").is_none());\n\
                 assert!(option_env!(\"CARGO\").is_none());\n\
                 assert_eq!(super::answer(), 42);\n\
             }\n\
         }\n",
    );
    write(
        &ws.join("app/src/main.rs"),
        "fn main() {\n\
             assert!(option_env!(\"CARGO\").is_none(), \"bin compile must not see CARGO\");\n\
             assert_eq!(app::answer(), 42);\n\
         }\n",
    );
    write(
        &ws.join("app/tests/it.rs"),
        "#[test]\n\
         fn integration_sees_no_cargo() {\n\
             assert!(std::env::var_os(\"CARGO\").is_none());\n\
             assert!(option_env!(\"CARGO\").is_none());\n\
             assert_eq!(app::answer(), 42);\n\
         }\n",
    );
    let lock_text = "# This file is automatically @generated by Cargo.\n\
        # It is not intended for manual editing.\n\
        version = 4\n\n\
        [[package]]\n\
        name = \"app\"\n\
        version = \"0.1.0\"\n";
    let canonical_lock = CargoLock::parse(lock_text.as_bytes())
        .expect("parse lock")
        .serialize()
        .expect("serialize lock");
    write(&ws.join("Cargo.lock"), &canonical_lock);
    write(&ws.join(".gitignore"), "/target\n");

    // 2. Adopt `withcargo-tc`: id matches standard rustup toolchain_id and xqua.lock has cargo_version.
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\npath = {:?}\n", withcargo_tc.to_string_lossy()),
    );
    git(&ws, &["init", "-q", "-b", "main"]);

    let adopt_with = xqua_restricted(&home, &ws, &["toolchain", "resolve", "--json"]);
    ok(&adopt_with, "adopt withcargo-tc");
    let adopt_with_data = json(&adopt_with)["data"].clone();
    assert_eq!(adopt_with_data["id"], expected_withcargo.id);
    assert_eq!(
        adopt_with_data["cargo_version"],
        Value::String(cargo_v.stdout.clone())
    );
    let xqua_lock_with = std::fs::read_to_string(ws.join("xqua.lock")).expect("read xqua.lock");
    assert!(
        xqua_lock_with.contains("cargo_version = "),
        "withcargo xqua.lock must include cargo_version:\n{xqua_lock_with}"
    );

    // 3. Switch to `cargoless-tc`: resolve/show JSON and human outputs, xqua.lock, and --locked.
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\npath = {:?}\n", cargoless_tc.to_string_lossy()),
    );
    // Before re-resolving, `--locked` must refuse with toolchain.pin_stale.
    let stale = xqua_restricted(&home, &ws, &["toolchain", "resolve", "--locked", "--json"]);
    assert_eq!(stale.status.code(), Some(2));
    assert_eq!(error_code(&stale), "toolchain.pin_stale");

    let adopt_none = xqua_restricted(&home, &ws, &["toolchain", "resolve", "--json"]);
    ok(&adopt_none, "adopt cargoless-tc");
    let adopt_none_data = json(&adopt_none)["data"].clone();
    assert_eq!(adopt_none_data["id"], expected_cargoless.id);
    assert_ne!(adopt_none_data["id"], expected_withcargo.id);
    assert!(adopt_none_data["cargo_version"].is_null());
    assert!(adopt_none_data["cargo_version_hash"].is_null());

    let resolve_human = xqua_restricted(&home, &ws, &["toolchain", "resolve"]);
    ok(&resolve_human, "human resolve cargoless-tc");
    assert!(
        String::from_utf8_lossy(&resolve_human.stdout).contains("cargo: none"),
        "stdout: {}",
        String::from_utf8_lossy(&resolve_human.stdout)
    );

    let show_json = xqua_restricted(&home, &ws, &["toolchain", "show", "--json"]);
    ok(&show_json, "show json cargoless-tc");
    let show_data = json(&show_json)["data"].clone();
    assert!(show_data["cargo_version"].is_null());
    assert!(show_data["cargo"].is_null());

    let show_human = xqua_restricted(&home, &ws, &["toolchain", "show"]);
    ok(&show_human, "show human cargoless-tc");
    assert!(
        String::from_utf8_lossy(&show_human.stdout).contains("cargo none"),
        "stdout: {}",
        String::from_utf8_lossy(&show_human.stdout)
    );

    let xqua_lock_none = std::fs::read_to_string(ws.join("xqua.lock")).expect("read xqua.lock");
    assert!(
        !xqua_lock_none.contains("cargo_version"),
        "cargoless xqua.lock must omit cargo_version:\n{xqua_lock_none}"
    );
    let locked_ok = xqua_restricted(&home, &ws, &["toolchain", "resolve", "--locked", "--json"]);
    ok(&locked_ok, "locked cargoless-tc");

    // 4. Native check, build, test (lib + bin + build.rs + unit/integration/doctest),
    //    and clippy under Landlock `require`, plus warm no-op (executed == 0, io.fsyncs <= 2).
    settle();
    let c1 = xqua_restricted(
        &home,
        &ws,
        &["check", "--workspace", "--all-targets", "--json"],
    );
    ok(&c1, "native check cargoless");

    let b1 = xqua_restricted(&home, &ws, &["build", "--workspace", "--json"]);
    ok(&b1, "native build cargoless");

    let t1 = xqua_restricted(&home, &ws, &["test", "--workspace", "--json"]);
    ok(&t1, "native test cargoless");
    let t1_data = json(&t1)["data"].clone();
    assert_eq!(t1_data["tests"]["doctests_failed"], 0, "{t1_data}");
    assert!(
        t1_data["tests"]["doctests_passed"].as_u64().unwrap_or(0) >= 1,
        "doctest must run and pass on cargoless toolchain: {t1_data}"
    );

    let l1 = xqua_restricted(
        &home,
        &ws,
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--json",
            "--",
            "-D",
            "warnings",
        ],
    );
    ok(&l1, "native clippy cargoless under Landlock require");

    // Record warm statcache, settle, then verify warm no-op check: executed == 0, io.fsyncs <= 2.
    settle();
    let warm_seed = xqua_restricted(
        &home,
        &ws,
        &["check", "--workspace", "--all-targets", "--json"],
    );
    ok(&warm_seed, "warm seed check");
    assert_eq!(json(&warm_seed)["data"]["executed"], 0);

    let warm_noop = xqua_restricted(
        &home,
        &ws,
        &["check", "--workspace", "--all-targets", "--json"],
    );
    ok(&warm_noop, "warm no-op check");
    let warm_data = json(&warm_noop)["data"].clone();
    assert_eq!(warm_data["executed"], 0, "{warm_data}");
    let fsyncs = warm_data["io"]["fsyncs"].as_u64().expect("io.fsyncs");
    assert!(
        fsyncs <= 2,
        "warm no-op fsync budget exceeded: got {fsyncs} ({warm_data})"
    );

    // 5. All `--via cargo` subcommands refuse with `toolchain.component_missing`, exit 2,
    //    and append zero `build.requested` events.
    let before_events = build_requested_count(&home, &ws);
    for sub in ["check", "build", "test", "clippy"] {
        let refused = xqua_restricted(&home, &ws, &[sub, "--json", "--via", "cargo"]);
        assert_eq!(
            refused.status.code(),
            Some(2),
            "{sub} --via cargo must exit 2: stdout={} stderr={}",
            String::from_utf8_lossy(&refused.stdout),
            String::from_utf8_lossy(&refused.stderr)
        );
        assert_eq!(
            error_code(&refused),
            "toolchain.component_missing",
            "{sub} --via cargo wrong error code: {}",
            String::from_utf8_lossy(&refused.stdout)
        );
    }
    let after_events = build_requested_count(&home, &ws);
    assert_eq!(
        after_events, before_events,
        "--via cargo refusal must not append build.requested events"
    );
}
