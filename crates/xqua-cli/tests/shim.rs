//! Integration tests for `xqua shim` and `argv[0] = cargo` multi-call dispatch.

#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::Value;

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
         [gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n\n[daemon]\nenabled = false\n\n\
         [build]\nsandbox = \"auto\"\nread_patch = \"off\"\n",
    )
    .expect("config");
    home
}

fn xqua_cmd(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("XQUA_IN_SUITE")
        .env_remove("XQUA_IN_ACTION")
        .env_remove("XQUA_ACTION_KEY")
        .env_remove("XQUA_SHIM_BYPASS")
        .env_remove("XQUA_SHIM_DEPTH")
        .env_remove("XQUA_SHIM_FALLBACK")
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("RUSTC")
        .env_remove("CARGO")
        .env_remove("CARGO_HOME")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTFLAGS");
    cmd
}

fn shim_cmd(prog: &Path, home: &Path, cwd: &Path, path_env: &str) -> Command {
    let mut cmd = Command::new(prog);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
        .env("PATH", path_env)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("XQUA_IN_SUITE")
        .env_remove("XQUA_IN_ACTION")
        .env_remove("XQUA_ACTION_KEY")
        .env_remove("XQUA_SHIM_BYPASS")
        .env_remove("XQUA_SHIM_DEPTH")
        .env_remove("XQUA_SHIM_FALLBACK")
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("RUSTC")
        .env_remove("CARGO")
        .env_remove("CARGO_HOME")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTFLAGS");
    cmd
}

fn json_stdout(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn write_file(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, body).expect("write");
}

#[cfg(unix)]
fn write_exec(path: &Path, body: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, body).expect("write");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
}

fn discover_real_sysroot() -> Option<PathBuf> {
    if let Ok(output) = Command::new("rustup").args(["which", "rustc"]).output()
        && output.status.success()
    {
        let raw = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !raw.is_empty()
            && let Some(root) = Path::new(&raw).parent().and_then(Path::parent)
            && root.join("bin/cargo").is_file()
        {
            return Some(root.to_path_buf());
        }
    }
    if let Ok(output) = Command::new("rustup").args(["toolchain", "list"]).output()
        && output.status.success()
    {
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let Some(name) = line.split_whitespace().next() else {
                continue;
            };
            let Ok(which) = Command::new("rustup")
                .args(["which", "--toolchain", name, "rustc"])
                .output()
            else {
                continue;
            };
            if which.status.success() {
                let raw = String::from_utf8_lossy(&which.stdout).trim().to_string();
                if let Some(root) = Path::new(&raw).parent().and_then(Path::parent)
                    && root.join("bin/cargo").is_file()
                {
                    return Some(root.to_path_buf());
                }
            }
        }
    }
    None
}

#[cfg(unix)]
#[test]
fn test_shim_install_status_uninstall_cycle_and_guards() {
    let dir = unique("shim-lifecycle");
    let home = init_home(&dir);
    let fake_home_env = dir.join("userhome");
    let cargo_home = dir.join("cargo-home");
    let rustup_home = dir.join("rustup-home");
    fs::create_dir_all(&fake_home_env).expect("mkdir");
    fs::create_dir_all(cargo_home.join("bin")).expect("mkdir");
    fs::create_dir_all(rustup_home.join("bin")).expect("mkdir");
    fs::create_dir_all(fake_home_env.join(".cargo/bin")).expect("mkdir");
    fs::create_dir_all(fake_home_env.join(".rustup/bin")).expect("mkdir");

    // 1. Forbidden directories must refuse with `shim.forbidden_dir` (exit 2).
    for forbidden in [
        cargo_home.join("bin"),
        rustup_home.join("bin"),
        fake_home_env.join(".cargo/bin"),
        fake_home_env.join(".rustup/bin"),
    ] {
        let out = xqua_cmd(&home, &dir)
            .env("HOME", &fake_home_env)
            .env("CARGO_HOME", &cargo_home)
            .env("RUSTUP_HOME", &rustup_home)
            .args([
                "shim",
                "install",
                "--dir",
                &forbidden.to_string_lossy(),
                "--json",
            ])
            .output()
            .expect("install forbidden");
        assert_eq!(out.status.code(), Some(2), "{forbidden:?}");
        assert_eq!(json_stdout(&out)["error"]["code"], "shim.forbidden_dir");
    }

    // 2. Existing non-shim cargo refuses without `--force` and refuses `uninstall`.
    let shim_dir = dir.join("shim-bin");
    let real_cargo = shim_dir.join("cargo");
    write_exec(&real_cargo, b"#!/bin/sh\necho real-cargo\n");

    let refuse_install = xqua_cmd(&home, &dir)
        .args([
            "shim",
            "install",
            "--dir",
            &shim_dir.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("refuse overwrite");
    assert_eq!(refuse_install.status.code(), Some(2));
    assert_eq!(
        json_stdout(&refuse_install)["error"]["code"],
        "shim.target_exists"
    );

    let refuse_uninstall = xqua_cmd(&home, &dir)
        .args([
            "shim",
            "uninstall",
            "--dir",
            &shim_dir.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("refuse uninstall non-shim");
    assert_eq!(refuse_uninstall.status.code(), Some(2));
    assert_eq!(
        json_stdout(&refuse_uninstall)["error"]["code"],
        "shim.not_an_xqua_shim"
    );
    assert!(real_cargo.exists(), "non-shim cargo must be preserved");

    // 3. `--force` installs symlink shim and records `state/shim.json`; `status` sees it.
    let force_install = xqua_cmd(&home, &dir)
        .args([
            "shim",
            "install",
            "--dir",
            &shim_dir.to_string_lossy(),
            "--force",
            "--json",
        ])
        .output()
        .expect("force install");
    assert_eq!(force_install.status.code(), Some(0));
    let inst_json = json_stdout(&force_install);
    assert_eq!(inst_json["ok"], true);
    assert_eq!(inst_json["data"]["installed"], true);
    assert_eq!(inst_json["data"]["mode"], "symlink");
    assert!(home.join("state/shim.json").is_file());

    let path_with_shim = format!("{}:/usr/bin:/bin", shim_dir.display());
    let status_out = xqua_cmd(&home, &dir)
        .env("PATH", &path_with_shim)
        .args([
            "shim",
            "status",
            "--dir",
            &shim_dir.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("status");
    assert_eq!(status_out.status.code(), Some(0));
    let st_json = json_stdout(&status_out);
    assert_eq!(st_json["data"]["installed"], true);
    assert_eq!(st_json["data"]["mode"], "symlink");
    assert_eq!(st_json["data"]["in_path"], true);
    assert_eq!(st_json["data"]["precedes_real_cargo"], true);

    // 4. Reinstall with `--copy`, verify `xqua_os::is_xqua_shim_binary`, then `uninstall`.
    let copy_install = xqua_cmd(&home, &dir)
        .args([
            "shim",
            "install",
            "--dir",
            &shim_dir.to_string_lossy(),
            "--copy",
            "--json",
        ])
        .output()
        .expect("copy install");
    assert_eq!(copy_install.status.code(), Some(0));
    let copy_json = json_stdout(&copy_install);
    assert_eq!(copy_json["data"]["mode"], "copy");
    assert!(
        !fs::symlink_metadata(&real_cargo)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(xqua_os::is_xqua_shim_binary(&real_cargo));

    let uninstall_out = xqua_cmd(&home, &dir)
        .args([
            "shim",
            "uninstall",
            "--dir",
            &shim_dir.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("uninstall");
    assert_eq!(uninstall_out.status.code(), Some(0));
    assert_eq!(json_stdout(&uninstall_out)["data"]["removed"], true);
    assert!(!real_cargo.exists());
    assert!(!home.join("state/shim.json").exists());
}

#[cfg(unix)]
#[test]
fn test_shim_anti_recursion_post_upgrade_copy_and_transparent_fallback() {
    use std::os::unix::process::CommandExt;

    let dir = unique("shim-recursion-fallback");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"shimtest\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.join("src/lib.rs"), "pub fn f() {}\n");

    // Place a synthetic post-upgrade `--copy` shim (different file carrying
    // `XQUA_MULTICALL_SHIM_V1_SENTINEL`), a hardlink, and a symlink FIRST in PATH,
    // ahead of our fixture real `cargo`.
    let old_copy_dir = dir.join("old-copy-bin");
    let link_dir = dir.join("link-bin");
    let hard_dir = dir.join("hard-bin");
    let real_dir = dir.join("real-bin");
    fs::create_dir_all(&link_dir).expect("mkdir");
    fs::create_dir_all(&hard_dir).expect("mkdir");

    let mut old_copy_bytes =
        b"#!/bin/sh\necho 'LOOPED_INTO_OLD_COPY_SHIM' >&2\nexit 99\n# ".to_vec();
    old_copy_bytes.extend_from_slice(xqua_os::XQUA_SHIM_MARKER_PREFIX);
    old_copy_bytes.extend_from_slice(xqua_os::XQUA_SHIM_MARKER_SUFFIX);
    old_copy_bytes.push(b'\n');
    write_exec(&old_copy_dir.join("cargo"), &old_copy_bytes);

    // Adding or removing a hard link changes the ctime of `BIN`. On macOS, native tasks
    // of a suite that runs meanwhile would then refuse it as a changed program.
    let program = if cfg!(target_os = "macos") {
        let own = dir.join("own-xqua");
        fs::copy(BIN, &own).expect("copy xqua");
        own
    } else {
        PathBuf::from(BIN)
    };
    std::os::unix::fs::symlink(&program, link_dir.join("cargo")).expect("symlink");
    let _ = fs::hard_link(&program, hard_dir.join("cargo"));

    write_exec(
        &real_dir.join("cargo"),
        b"#!/bin/sh\n\
          echo \"REAL_STDOUT args=$* bypass=$XQUA_SHIM_BYPASS depth=$XQUA_SHIM_DEPTH\"\n\
          echo \"REAL_STDERR\" >&2\n\
          exit 37\n",
    );

    let path_env = format!(
        "{}:{}:{}:{}:/usr/bin:/bin",
        old_copy_dir.display(),
        link_dir.display(),
        hard_dir.display(),
        real_dir.display()
    );

    // 1. Unsupported subcommands (`tree`, `doc`) and unsupported flags
    //    (`--message-format=json`, `-Z ...`, `+nightly check`) fall back cleanly
    //    past old-copy, symlink, and hardlink shims to `real_dir/cargo`.
    for argv in [
        &["tree"][..],
        &["doc"][..],
        &["check", "--message-format=json"][..],
        &["-Z", "unstable-options", "check"][..],
        &["+nightly", "check"][..],
        &["--version"][..],
    ] {
        let out = shim_cmd(&link_dir.join("cargo"), &home, &ws, &path_env)
            .args(argv)
            .output()
            .expect("run fallback");
        assert_eq!(out.status.code(), Some(37), "argv={argv:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stdout.contains("REAL_STDOUT")
                && stdout.contains("bypass=1")
                && stdout.contains("depth=1"),
            "argv={argv:?} stdout={stdout}"
        );
        assert!(
            stderr.contains("REAL_STDERR"),
            "argv={argv:?} stderr={stderr}"
        );
    }

    // 2. Hardlink shim + `XQUA_SHIM_BYPASS=1` and `XQUA_IN_ACTION=1` bypass cleanly.
    if hard_dir.join("cargo").exists() {
        let out_bypass = shim_cmd(&hard_dir.join("cargo"), &home, &ws, &path_env)
            .env("XQUA_SHIM_BYPASS", "1")
            .args(["check"])
            .output()
            .expect("bypass=1");
        assert_eq!(out_bypass.status.code(), Some(37));
        assert!(String::from_utf8_lossy(&out_bypass.stdout).contains("REAL_STDOUT"));

        let out_action = shim_cmd(&hard_dir.join("cargo"), &home, &ws, &path_env)
            .env("XQUA_IN_ACTION", "1")
            .args(["check"])
            .output()
            .expect("in_action=1");
        assert_eq!(out_action.status.code(), Some(37));
        assert!(String::from_utf8_lossy(&out_action.stdout).contains("REAL_STDOUT"));
    }

    // 3. `XQUA_SHIM_BYPASS=0` does NOT bypass (runs native generate-lockfile instead of real cargo).
    let no_bypass = shim_cmd(&link_dir.join("cargo"), &home, &ws, &path_env)
        .env("XQUA_SHIM_BYPASS", "0")
        .args(["generate-lockfile", "--offline"])
        .output()
        .expect("bypass=0");
    assert_eq!(
        no_bypass.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&no_bypass.stdout),
        String::from_utf8_lossy(&no_bypass.stderr)
    );
    assert!(ws.join("Cargo.lock").is_file());

    // 4. `XQUA_SHIM_DEPTH=4` fails closed with `shim.recursion_detected` (exit 4).
    let depth_fail = shim_cmd(&link_dir.join("cargo"), &home, &ws, &path_env)
        .env("XQUA_SHIM_DEPTH", "4")
        .args(["check"])
        .output()
        .expect("depth 4");
    assert_eq!(depth_fail.status.code(), Some(4));
    assert!(
        String::from_utf8_lossy(&depth_fail.stderr).contains("shim.recursion_detected"),
        "{}",
        String::from_utf8_lossy(&depth_fail.stderr)
    );

    // 5. Unsupported workspace (`[patch]`, `git`) transparently falls back to real cargo
    //    without printing an `xqua:` error envelope.
    let ws_patch = dir.join("ws-patch");
    write_file(
        &ws_patch.join("Cargo.toml"),
        "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [patch.crates-io]\nfoo = { git = \"https://example.com/foo.git\" }\n",
    );
    write_file(&ws_patch.join("src/lib.rs"), "pub fn p() {}\n");
    let patch_fallback = shim_cmd(&link_dir.join("cargo"), &home, &ws_patch, &path_env)
        .args(["generate-lockfile"])
        .output()
        .expect("patch fallback");
    assert_eq!(patch_fallback.status.code(), Some(37));
    let patch_stderr = String::from_utf8_lossy(&patch_fallback.stderr);
    assert!(patch_stderr.contains("REAL_STDERR"));
    assert!(
        !patch_stderr.contains("xqua:"),
        "transparent fallback must not emit xqua errors: {patch_stderr}"
    );

    // 6. Real lock error (`lock.unresolvable` / bad constraint) returns real error without falling back.
    let ws_bad = dir.join("ws-bad-lock");
    write_file(
        &ws_bad.join("Cargo.toml"),
        "[package]\nname = \"bad\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\nnonexistent = \"=99.0.0\"\n",
    );
    write_file(&ws_bad.join("src/lib.rs"), "pub fn b() {}\n");
    let bad_out = shim_cmd(&link_dir.join("cargo"), &home, &ws_bad, &path_env)
        .args(["generate-lockfile", "--offline"])
        .output()
        .expect("bad lock no fallback");
    assert_eq!(bad_out.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&bad_out.stdout).contains("REAL_STDOUT"));

    // 7. Invoking BIN directly with `arg0("cargo")` via `--copy` shim also dispatches natively.
    let mut direct_arg0 = Command::new(&program);
    direct_arg0
        .arg0("cargo")
        .current_dir(&ws)
        .env("XQUA_HOME", &home)
        .env("PATH", &path_env)
        .env_remove("XQUA_SHIM_BYPASS")
        .env_remove("XQUA_SHIM_DEPTH")
        .env_remove("XQUA_IN_SUITE")
        .env_remove("XQUA_IN_ACTION")
        .args(["metadata", "--format-version", "1", "--no-deps"]);
    let meta_out = direct_arg0.output().expect("arg0 metadata");
    assert_eq!(meta_out.status.code(), Some(0));
    let meta_json = json_stdout(&meta_out);
    assert_eq!(meta_json["version"], 1);
    assert_eq!(meta_json["packages"][0]["name"], "shimtest");
}

#[cfg(unix)]
#[test]
fn test_shim_native_dispatch_all_forwarded_subcommands() {
    let Some(sysroot) = discover_real_sysroot() else {
        return;
    };
    let dir = unique("shim-dispatch-all");
    let home = init_home(&dir);
    let shim_dir = dir.join("shim-bin");
    fs::create_dir_all(&shim_dir).expect("mkdir");

    let inst = xqua_cmd(&home, &dir)
        .args([
            "shim",
            "install",
            "--dir",
            &shim_dir.to_string_lossy(),
            "--copy",
            "--json",
        ])
        .output()
        .expect("install copy shim");
    assert_eq!(inst.status.code(), Some(0));
    let shim_cargo = shim_dir.join("cargo");

    let ws = dir.join("ws");
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"fullapp\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\n\
         #[cfg(test)]\nmod tests {\n    #[test]\n    fn it_works() {\n        assert_eq!(super::add(2, 3), 5);\n    }\n}\n",
    );
    write_file(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\npath = {:?}\n", sysroot.to_string_lossy()),
    );

    let path_env = format!(
        "{}:{}:/usr/bin:/bin",
        shim_dir.display(),
        sysroot.join("bin").display()
    );

    // 1. `cargo generate-lockfile --offline`
    let gen_out = shim_cmd(&shim_cargo, &home, &ws, &path_env)
        .args(["generate-lockfile", "--offline"])
        .output()
        .expect("cargo generate-lockfile");
    assert_eq!(
        gen_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&gen_out.stderr)
    );
    assert!(ws.join("Cargo.lock").is_file());

    // 2. `cargo update --offline`
    let upd_out = shim_cmd(&shim_cargo, &home, &ws, &path_env)
        .args(["update", "--offline"])
        .output()
        .expect("cargo update");
    assert_eq!(upd_out.status.code(), Some(0));

    // 3. `cargo fetch --offline`
    let fetch_out = shim_cmd(&shim_cargo, &home, &ws, &path_env)
        .args(["fetch", "--offline"])
        .output()
        .expect("cargo fetch");
    assert_eq!(fetch_out.status.code(), Some(0));

    // 4. `cargo metadata --format-version 1 --no-deps`
    let meta_out = shim_cmd(&shim_cargo, &home, &ws, &path_env)
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .output()
        .expect("cargo metadata");
    assert_eq!(meta_out.status.code(), Some(0));
    assert_eq!(json_stdout(&meta_out)["packages"][0]["name"], "fullapp");

    // 5. `cargo check`, `cargo build`, `cargo test`, `cargo clippy`, `cargo rustc`
    for args in [
        &["c"][..],
        &["b"][..],
        &["t", "it_works", "--", "--exact"][..],
        &["clippy", "--no-deps", "--", "-D", "warnings"][..],
        &["rustc", "--crate-type", "rlib"][..],
    ] {
        let out = shim_cmd(&shim_cargo, &home, &ws, &path_env)
            .args(args)
            .output()
            .expect("run forwarded cmd");
        assert_eq!(
            out.status.code(),
            Some(0),
            "args={args:?} stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("enginekey="),
            "args={args:?} expected native engine execution: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 6. `cargo fmt --check` (only if rustfmt exists in sysroot)
    if sysroot.join("bin/rustfmt").is_file() {
        let fmt_out = shim_cmd(&shim_cargo, &home, &ws, &path_env)
            .args(["fmt", "--check"])
            .output()
            .expect("cargo fmt --check");
        assert_eq!(
            fmt_out.status.code(),
            Some(0),
            "stderr={}",
            String::from_utf8_lossy(&fmt_out.stderr)
        );
    }
}

/// `cargo` through the shim waits for the build lock as `XQUA_LOCK_WAIT` says. What it
/// builds and tests does not see the variable. The real cargo gets it, unless it builds.
#[cfg(target_os = "linux")]
#[test]
fn test_shim_lock_wait() {
    use std::time::{Duration, Instant};
    let Some(sysroot) = discover_real_sysroot() else {
        return;
    };
    let dir = unique("shim-lock-wait");
    let home = init_home(&dir);
    let shim_dir = dir.join("shim-bin");
    fs::create_dir_all(&shim_dir).expect("mkdir");
    let install = ["shim", "install", "--copy", "--dir"];
    let inst = xqua_cmd(&home, &dir)
        .args(install)
        .arg(&shim_dir)
        .output()
        .expect("install shim");
    assert_eq!(inst.status.code(), Some(0));
    let ws = dir.join("ws");
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
    );
    write_file(
        &ws.join("build.rs"),
        "fn main() { println!(\"cargo:rerun-if-env-changed=XQUA_LOCK_WAIT\"); \
         assert!(std::env::var_os(\"XQUA_LOCK_WAIT\").is_none()); }\n",
    );
    write_file(
        &ws.join("src/lib.rs"),
        "pub const SEEN: Option<&str> = option_env!(\"XQUA_LOCK_WAIT\");\n\
         #[test]\nfn unset() { assert!(SEEN.is_none() && std::env::var_os(\"XQUA_LOCK_WAIT\").is_none()); }\n",
    );
    write_file(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\npath = {:?}\n", sysroot.to_string_lossy()),
    );
    let real = dir.join("real");
    write_exec(
        &real.join("cargo"),
        b"#!/bin/sh\necho real=$XQUA_LOCK_WAIT\n",
    );
    let path = format!("{}:{}:/usr/bin:/bin", shim_dir.display(), real.display());
    let run = |wait: &str, args: &[&str]| {
        let out = shim_cmd(&shim_dir.join("cargo"), &home, &ws, &path)
            .env("XQUA_SHIM_FALLBACK", "0")
            .env("XQUA_LOCK_WAIT", wait)
            .args(args)
            .output()
            .expect("cargo");
        let text = [out.stdout, out.stderr].concat();
        (
            out.status.code(),
            String::from_utf8_lossy(&text).into_owned(),
        )
    };
    // What is built from files younger than a second is built once more. Their change time
    // cannot be set back, so repeat until nothing runs.
    let settled = (0..20).any(|_| {
        let (code, text) = run("50", &["test"]);
        assert_eq!(code, Some(0), "{text}");
        text.contains(" executed=0 ")
    });
    assert!(settled, "the build never settles");
    let (code, text) = run("60", &["test"]);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains(" executed=0 "), "nothing runs again: {text}");

    // Only the command counts, not its arguments or the values of global flags.
    for (args, seen) in [
        (&["tree"][..], "real=50\n"),
        (&["xtask", "check"], "real=50\n"),
        (&["nextest", "run"], "real=50\n"),
        (&["--config", "test", "xtask"], "real=50\n"),
        (&["bench"], "real=\n"),
        (&["+nightly", "test"], "real=\n"),
        (
            &["--color", "always", "-Zunstable-options", "bench"],
            "real=\n",
        ),
        (&["-C", "xtask", "--offline", "run"], "real=\n"),
    ] {
        let (_, text) = run("50", args);
        assert!(text.contains(seen), "{args:?}: {text}");
    }
    let (_, text) = run("9999", &["tree"]);
    assert!(text.contains("real=3600\n"), "{text}");

    let locks = fs::read_dir(home.join("build/engine/locks")).expect("locks");
    let lock = locks
        .map(|entry| entry.expect("entry").path())
        .next()
        .expect("one lock");
    let ready = dir.join("held");
    let mut holder = Command::new("flock")
        .arg("-o")
        .arg(lock)
        .args(["sh", "-c", "touch \"$1\"; exec sleep 60", "sh"])
        .arg(&ready)
        .spawn()
        .expect("flock");
    while !ready.exists() {
        std::thread::sleep(Duration::from_millis(20));
    }
    let start = Instant::now();
    let (code, text) = run("1", &["check"]);
    let took = start.elapsed();
    holder.kill().expect("kill");
    holder.wait().expect("wait");
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("engine.busy"), "{text}");
    assert!(took < Duration::from_secs(30), "{took:?}");
}
