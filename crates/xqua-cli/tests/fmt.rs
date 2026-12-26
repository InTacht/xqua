//! Integration tests for `xqua fmt`.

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
         [gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    )
    .expect("config");
    home
}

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
        .env_remove("RUSTUP_TOOLCHAIN");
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

fn rustup_tool_exists(toolchain: &str, tool: &str) -> bool {
    let Ok(output) = Command::new("rustup")
        .args(["which", "--toolchain", toolchain, tool])
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
    !path.is_empty() && Path::new(&path).is_file()
}

fn discover_fmt_toolchain() -> Option<String> {
    let output = Command::new("rustup")
        .args(["toolchain", "list"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let list = String::from_utf8_lossy(&output.stdout);
    let mut candidates = Vec::new();
    for line in list.lines() {
        let name = line.split_whitespace().next().unwrap_or("");
        if name.is_empty() {
            continue;
        }
        if rustup_tool_exists(name, "rustfmt") {
            candidates.push(name.to_string());
        }
    }
    candidates
        .iter()
        .find(|tc| tc.contains("nightly"))
        .or_else(|| candidates.first())
        .cloned()
}

fn write_file(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, body).expect("write file");
}

#[test]
fn test_fmt_bad_toolchain_and_bad_sandbox() {
    let dir = unique("fmt-bad-args");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"badargs\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.join("src/lib.rs"), "pub fn ok() {}\n");

    for bad in ["", "+", "-nightly", "+-nightly"] {
        let out = command(&home, &ws)
            .args(["fmt", "--toolchain", bad, "--json"])
            .output()
            .expect("run xqua fmt");
        assert_eq!(out.status.code(), Some(1), "bad toolchain {bad:?}");
        let body = json_stdout(&out);
        assert_eq!(body["v"], 1);
        assert_eq!(body["ok"], false);
        assert_eq!(body["command"], "fmt");
        assert_eq!(body["error"]["code"], "fmt.bad_toolchain");
    }

    let out = command(&home, &ws)
        .args(["fmt", "--sandbox", "bogus", "--json"])
        .output()
        .expect("run xqua fmt bad sandbox");
    assert_eq!(out.status.code(), Some(1));
    let body = json_stdout(&out);
    assert_eq!(body["ok"], false);
    assert_eq!(body["command"], "fmt");
    assert_eq!(body["error"]["code"], "fmt.bad_sandbox");
}

#[test]
fn test_fmt_check_rewrite_and_no_stale_replay() {
    let Some(tc) = discover_fmt_toolchain() else {
        return;
    };
    let dir = unique("fmt-basic");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"fmtdemo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let unformatted = "pub fn   add(a:i32,b:i32)->i32{a+b}\n";
    let lib_rs = ws.join("src/lib.rs");
    write_file(&lib_rs, unformatted);

    // 1. `--check` fails on unformatted code without modifying the file or writing xqua.lock.
    let check_fail = command(&home, &ws)
        .args(["fmt", "--toolchain", &tc, "--check", "--json"])
        .output()
        .expect("fmt check fail");
    assert!(!check_fail.status.success());
    let fail_json = json_stdout(&check_fail);
    assert_eq!(fail_json["v"], 1);
    assert_eq!(fail_json["ok"], false);
    assert_eq!(fail_json["command"], "fmt");
    assert_eq!(fail_json["data"]["check"], true);
    assert_eq!(fail_json["data"]["all"], false);
    assert_eq!(fail_json["data"]["toolchain"], tc);
    assert_ne!(fail_json["data"]["exit"].as_i64(), Some(0));
    assert!(fail_json["data"]["sandbox"].is_string());
    assert!(fail_json["data"]["duration_ms"].is_u64());
    assert_eq!(fs::read_to_string(&lib_rs).expect("read"), unformatted);
    assert!(
        !ws.join("xqua.lock").exists(),
        "xqua fmt must never mutate xqua.lock"
    );

    // Ephemeral scratch directory must be cleaned up before exit.
    let eph = home.join("build/scratch/ephemeral");
    if eph.exists() {
        assert_eq!(
            fs::read_dir(&eph).expect("read_dir").count(),
            0,
            "TempDirGuard must clean up before exit"
        );
    }

    // 2. Leading `+` on `--toolchain` is stripped and formats in place.
    let plus_tc = format!("+{tc}");
    let edit_ok = command(&home, &ws)
        .args(["fmt", "--toolchain", &plus_tc, "--json"])
        .output()
        .expect("fmt edit");
    assert!(
        edit_ok.status.success(),
        "fmt edit failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&edit_ok.stdout),
        String::from_utf8_lossy(&edit_ok.stderr)
    );
    let edit_json = json_stdout(&edit_ok);
    assert_eq!(edit_json["ok"], true);
    assert_eq!(edit_json["data"]["exit"], 0);
    assert_eq!(edit_json["data"]["check"], false);
    assert_eq!(edit_json["data"]["toolchain"], tc);
    let formatted = fs::read_to_string(&lib_rs).expect("read formatted");
    assert_ne!(formatted, unformatted);
    assert!(formatted.contains("pub fn add(a: i32, b: i32) -> i32"));

    // 3. `--check` now passes, even when `-- --check` is also passed.
    let check_ok = command(&home, &ws)
        .args([
            "fmt",
            "--toolchain",
            &tc,
            "--check",
            "--json",
            "--",
            "--check",
        ])
        .output()
        .expect("fmt check ok");
    assert!(check_ok.status.success());
    let ok_json = json_stdout(&check_ok);
    assert_eq!(ok_json["ok"], true);
    assert_eq!(ok_json["data"]["exit"], 0);

    // 4. Re-breaking the file must fail immediately (zero stale cache replay).
    write_file(&lib_rs, unformatted);
    let check_again = command(&home, &ws)
        .args(["fmt", "--toolchain", &tc, "--check", "--json"])
        .output()
        .expect("fmt check again");
    assert!(!check_again.status.success());
}

#[test]
fn test_fmt_all_from_member_subdir() {
    let Some(tc) = discover_fmt_toolchain() else {
        return;
    };
    let dir = unique("fmt-all");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    write_file(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/a\", \"crates/b\"]\n",
    );
    write_file(
        &ws.join("crates/a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.join("crates/a/src/lib.rs"), "pub fn   a()->i32{1}\n");
    write_file(
        &ws.join("crates/b/Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.join("crates/b/src/lib.rs"), "pub fn   b()->i32{2}\n");

    let member_a = ws.join("crates/a");
    let out = command(&home, &member_a)
        .args(["fmt", "--toolchain", &tc, "--all", "--json"])
        .output()
        .expect("fmt --all");
    assert!(
        out.status.success(),
        "fmt --all failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let body = json_stdout(&out);
    assert_eq!(body["ok"], true);
    assert_eq!(body["data"]["all"], true);

    let check = command(&home, &member_a)
        .args(["fmt", "--toolchain", &tc, "--all", "--check", "--json"])
        .output()
        .expect("fmt --all --check");
    assert!(check.status.success());
    assert!(
        fs::read_to_string(ws.join("crates/b/src/lib.rs"))
            .expect("b")
            .contains("pub fn b() -> i32")
    );
}

#[test]
fn test_fmt_at_root_package_formats_every_member() {
    let Some(tc) = discover_fmt_toolchain() else {
        return;
    };
    let dir = unique("fmt-root-package");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    let package = |name: &str| {
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
    };
    write_file(
        &ws.join("Cargo.toml"),
        &format!("{}[workspace]\nmembers = [\"a\"]\n", package("root")),
    );
    write_file(&ws.join("a/Cargo.toml"), &package("a"));
    let sources = [ws.join("src/lib.rs"), ws.join("a/src/lib.rs")];
    for source in &sources {
        write_file(source, "pub fn   f()->i32{1}\n");
    }
    let out = command(&home, &ws)
        .args(["fmt", "--toolchain", &tc])
        .output()
        .expect("fmt");
    assert!(
        out.status.success(),
        "fmt failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    for source in &sources {
        assert_eq!(
            fs::read_to_string(source).expect("source"),
            "pub fn f() -> i32 {\n    1\n}\n",
            "{}",
            source.display()
        );
    }
}

#[cfg(unix)]
#[test]
fn test_fmt_missing_cargo_or_rustfmt_fails_closed() {
    use std::os::unix::fs::PermissionsExt;

    let write_exec = |path: &Path, body: &str| {
        write_file(path, body);
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
    };

    let dir = unique("fmt-missing-comp");
    let home = init_home(&dir);
    let tc_dir = dir.join("fake-tc");
    write_exec(
        &tc_dir.join("bin/rustc"),
        &format!(
            "#!/bin/sh\necho 'rustc 1.97.1 (000000000 2026-01-01)'\necho 'binary: rustc'\necho 'commit-hash: 000000000'\necho 'commit-date: 2026-01-01'\necho 'host: {}'\necho 'release: 1.97.1'\n",
            xqua_eco_rust::HOST_TRIPLE
        ),
    );

    let ws = dir.join("ws");
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"comp\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.join("src/lib.rs"), "pub fn x() {}\n");
    write_file(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\npath = \"{}\"\n", tc_dir.display()),
    );

    // 1. Cargo-less path toolchain must fail closed with `toolchain.component_missing`.
    let no_cargo = command(&home, &ws)
        .args(["fmt", "--json"])
        .output()
        .expect("fmt no cargo");
    assert_eq!(no_cargo.status.code(), Some(2));
    let body = json_stdout(&no_cargo);
    assert_eq!(body["error"]["code"], "toolchain.component_missing");

    // 2. Path toolchain with `cargo` but no `rustfmt` fails closed. `cargo-fmt` is not required.
    write_exec(
        &tc_dir.join("bin/cargo"),
        "#!/bin/sh\necho 'cargo 1.97.1 (000000000 2026-01-01)'\n",
    );
    let no_rustfmt = command(&home, &ws)
        .args(["fmt", "--json"])
        .output()
        .expect("fmt no rustfmt");
    assert_eq!(no_rustfmt.status.code(), Some(2));
    let body = json_stdout(&no_rustfmt);
    assert_eq!(body["error"]["code"], "toolchain.component_missing");

    // 3. `rustfmt` beside `cargo` is enough. A missing `cargo-fmt` sibling must not fail closed.
    write_exec(&tc_dir.join("bin/rustfmt"), "#!/bin/sh\nexit 0\n");
    let rustfmt_only = command(&home, &ws)
        .args(["fmt", "--json"])
        .output()
        .expect("fmt rustfmt without cargo-fmt");
    assert!(
        rustfmt_only.status.success(),
        "rustfmt without cargo-fmt should format:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&rustfmt_only.stdout),
        String::from_utf8_lossy(&rustfmt_only.stderr)
    );
    assert!(!tc_dir.join("bin/cargo-fmt").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn test_fmt_landlock_require_check_ro_and_edit_rw() {
    use std::os::unix::fs::PermissionsExt;

    let Some(tc) = discover_fmt_toolchain() else {
        return;
    };
    let dir = unique("fmt-landlock");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"llfmt\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let lib_rs = ws.join("src/lib.rs");
    write_file(&lib_rs, "pub fn   hi()->i32{1}\n");

    // Edit mode under Landlock `require` succeeds and reports `landlock-vN`.
    let edit = command(&home, &ws)
        .args([
            "fmt",
            "--toolchain",
            &tc,
            "--sandbox",
            "require",
            "--all",
            "--json",
        ])
        .output()
        .expect("fmt landlock edit");
    assert!(
        edit.status.success(),
        "landlock edit failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&edit.stdout),
        String::from_utf8_lossy(&edit.stderr)
    );
    let edit_json = json_stdout(&edit);
    assert!(
        edit_json["data"]["sandbox"]
            .as_str()
            .unwrap_or("")
            .starts_with("landlock-v"),
        "{edit_json}"
    );

    // Check mode under Landlock `require` succeeds on formatted source.
    let check = command(&home, &ws)
        .args([
            "fmt",
            "--toolchain",
            &tc,
            "--sandbox",
            "require",
            "--check",
            "--all",
            "--json",
        ])
        .output()
        .expect("fmt landlock check");
    assert!(check.status.success());
    let check_json = json_stdout(&check);
    assert!(
        check_json["data"]["sandbox"]
            .as_str()
            .unwrap_or("")
            .starts_with("landlock-v"),
        "{check_json}"
    );

    // Prove `--check` mounts the workspace read-only under Landlock `require`.
    let write_exec = |path: &Path, body: &str| {
        write_file(path, body);
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
    };
    let tc_dir = dir.join("probe-tc");
    write_exec(
        &tc_dir.join("bin/rustc"),
        &format!(
            "#!/bin/sh\necho 'rustc 1.97.1 (000000000 2026-01-01)'\necho 'binary: rustc'\necho 'commit-hash: 000000000'\necho 'commit-date: 2026-01-01'\necho 'host: {}'\necho 'release: 1.97.1'\n",
            xqua_eco_rust::HOST_TRIPLE
        ),
    );
    write_exec(
        &tc_dir.join("bin/cargo"),
        "#!/bin/sh\nif [ \"$1\" = \"-V\" ]; then echo 'cargo 1.97.1 (000000000 2026-01-01)'; exit 0; fi\nexit 0\n",
    );
    write_exec(
        &tc_dir.join("bin/rustfmt"),
        "#!/bin/sh\necho probe > wrote-in-ws.txt\n",
    );
    write_file(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\npath = \"{}\"\n", tc_dir.display()),
    );

    let ro_attempt = command(&home, &ws)
        .args(["fmt", "--sandbox", "require", "--check", "--json"])
        .output()
        .expect("fmt ro check");
    assert!(
        !ro_attempt.status.success(),
        "workspace write under --check --sandbox require must fail"
    );
    assert!(
        !ws.join("wrote-in-ws.txt").exists(),
        "Landlock must block workspace writes in --check mode"
    );

    let rw_attempt = command(&home, &ws)
        .args(["fmt", "--sandbox", "require", "--json"])
        .output()
        .expect("fmt rw edit");
    assert!(
        rw_attempt.status.success(),
        "workspace write in edit mode must succeed: {}",
        String::from_utf8_lossy(&rw_attempt.stderr)
    );
    assert!(ws.join("wrote-in-ws.txt").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn test_fmt_nested_workspace_ancestor_cargo_config() {
    use std::os::unix::fs::PermissionsExt;

    let Some(tc) = discover_fmt_toolchain() else {
        return;
    };
    let dir = unique("fmt-nested-ancestor-cfg");
    let home = init_home(&dir);
    let repo = dir.join("repo");
    let sub = repo.join("crates/sub");
    fs::create_dir_all(repo.join(".git")).expect("git dir");
    write_file(
        &repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = []\nexclude = [\"crates/sub\"]\n",
    );
    write_file(&repo.join(".cargo/config.toml"), "[build]\njobs = 2\n");
    write_file(&repo.join(".rustfmt.toml"), "edition = \"2021\"\n");
    write_file(&repo.join("secret.txt"), "top-secret\n");
    write_file(
        &sub.join("Cargo.toml"),
        "[workspace]\n\n[package]\nname = \"sub\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let lib_rs = sub.join("src/lib.rs");
    write_file(&lib_rs, "pub fn   nested(x:i32)->i32{x+1}\n");

    // 1. `--check` on unformatted nested sub-workspace fails on diff, not Landlock EACCES.
    let check_unfmt = command(&home, &sub)
        .args([
            "fmt",
            "--toolchain",
            &tc,
            "--all",
            "--check",
            "--sandbox",
            "require",
            "--json",
        ])
        .output()
        .expect("nested fmt check unformatted");
    assert!(!check_unfmt.status.success());
    let stderr = String::from_utf8_lossy(&check_unfmt.stderr);
    assert!(
        !stderr.contains("Permission denied")
            && !stderr.contains("could not load Cargo configuration"),
        "ancestor config should be readable under Landlock; stderr:\n{stderr}"
    );

    // 2. Edit mode formats the nested workspace under Landlock `require`.
    let edit = command(&home, &sub)
        .args([
            "fmt",
            "--toolchain",
            &tc,
            "--all",
            "--sandbox",
            "require",
            "--json",
        ])
        .output()
        .expect("nested fmt edit");
    assert!(
        edit.status.success(),
        "nested fmt edit failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&edit.stdout),
        String::from_utf8_lossy(&edit.stderr)
    );
    let edit_json = json_stdout(&edit);
    assert!(
        edit_json["data"]["sandbox"]
            .as_str()
            .unwrap_or("")
            .starts_with("landlock-v"),
        "{edit_json}"
    );
    assert!(
        fs::read_to_string(&lib_rs)
            .expect("read formatted")
            .contains("pub fn nested(x: i32) -> i32")
    );

    // 3. `--check` now passes under Landlock `require`.
    let check_ok = command(&home, &sub)
        .args([
            "fmt",
            "--toolchain",
            &tc,
            "--all",
            "--check",
            "--sandbox",
            "require",
            "--json",
        ])
        .output()
        .expect("nested fmt check ok");
    assert!(
        check_ok.status.success(),
        "nested fmt check failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&check_ok.stdout),
        String::from_utf8_lossy(&check_ok.stderr)
    );

    // 4. Legacy `.cargo/config` and a linked-worktree `.git` file also succeed.
    fs::remove_file(repo.join(".cargo/config.toml")).expect("rm config.toml");
    write_file(&repo.join(".cargo/config"), "[build]\njobs = 2\n");
    fs::remove_dir_all(repo.join(".git")).expect("rm .git dir");
    write_file(&repo.join(".git"), "gitdir: /nonexistent/worktrees/sub\n");
    let check_legacy = command(&home, &sub)
        .args([
            "fmt",
            "--toolchain",
            &tc,
            "--all",
            "--check",
            "--sandbox",
            "require",
            "--json",
        ])
        .output()
        .expect("nested fmt legacy config");
    assert!(
        check_legacy.status.success(),
        "nested fmt with .cargo/config and .git file failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&check_legacy.stdout),
        String::from_utf8_lossy(&check_legacy.stderr)
    );

    // 5. Security boundary: ancestor config stays read-only even in edit mode,
    // sibling files in the repo stay blocked, and configs outside `.git` stay blocked.
    write_file(&dir.join(".cargo/config.toml"), "[build]\njobs = 9\n");
    let write_exec = |path: &Path, body: &str| {
        write_file(path, body);
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
    };
    let tc_dir = dir.join("probe-tc");
    write_exec(
        &tc_dir.join("bin/rustc"),
        &format!(
            "#!/bin/sh\necho 'rustc 1.97.1 (000000000 2026-01-01)'\necho 'binary: rustc'\necho 'commit-hash: 000000000'\necho 'commit-date: 2026-01-01'\necho 'host: {}'\necho 'release: 1.97.1'\n",
            xqua_eco_rust::HOST_TRIPLE
        ),
    );
    let repo_cfg = repo.join(".cargo/config");
    let repo_secret = repo.join("secret.txt");
    let outer_cfg = dir.join(".cargo/config.toml");
    write_exec(
        &tc_dir.join("bin/cargo"),
        "#!/bin/sh\nif [ \"$1\" = \"-V\" ]; then echo 'cargo 1.97.1 (000000000 2026-01-01)'; exit 0; fi\nexit 0\n",
    );
    write_exec(
        &tc_dir.join("bin/rustfmt"),
        &format!(
            "#!/bin/sh\n\
             cat \"{repo_cfg}\" >/dev/null || exit 11\n\
             if echo mutated >> \"{repo_cfg}\" 2>/dev/null; then exit 12; fi\n\
             if cat \"{repo_secret}\" >/dev/null 2>&1; then exit 13; fi\n\
             if cat \"{outer_cfg}\" >/dev/null 2>&1; then exit 14; fi\n\
             exit 0\n",
            repo_cfg = repo_cfg.display(),
            repo_secret = repo_secret.display(),
            outer_cfg = outer_cfg.display(),
        ),
    );
    write_file(
        &sub.join("rust-toolchain.toml"),
        &format!("[toolchain]\npath = \"{}\"\n", tc_dir.display()),
    );

    let probe = command(&home, &sub)
        .args(["fmt", "--sandbox", "require", "--json"])
        .output()
        .expect("nested fmt boundary probe");
    assert!(
        probe.status.success(),
        "boundary probe failed (11=cfg unreadable, 12=cfg writable, 13=secret readable, 14=outer cfg readable):\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&probe.stdout),
        String::from_utf8_lossy(&probe.stderr)
    );
}
