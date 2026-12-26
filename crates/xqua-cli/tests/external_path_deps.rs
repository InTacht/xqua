//! End-to-end integration tests for scoped external path dependencies,
//! excluded sub-workspaces, `--manifest-path`, session/gate containment,
//! `xqua fix`/`exec`/`--affected`, and evidence honesty.

#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

use std::{
    fs,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::Duration,
};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_xqua");

fn unique(tag: &str) -> PathBuf {
    let dir = xqua_test_support::scratch(tag);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch");
    dir
}

fn write_file(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, body).expect("write file");
}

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
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("RUSTC")
        .env_remove("RUSTDOC")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_TARGET_TMPDIR")
        .env_remove("CARGO_BUILD_JOBS")
        .env_remove("CARGO_BUILD_TARGET")
        .env_remove("CARGO_BUILD_WARNINGS");
    cmd
}

fn xqua(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    command(home, cwd).args(args).output().expect("run xqua")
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

fn json_stdout(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn error_code(output: &Output) -> String {
    json_stdout(output)["error"]["code"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

fn write_home_config(home: &Path, extra: &str) {
    fs::create_dir_all(home).expect("home");
    fs::write(
        home.join("config.toml"),
        format!(
            "[jobs]\ncpu = 2\nmem_bytes = 1073741824\nmem_per_job = 268435456\n\n\
             [gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n\n\
             [daemon]\nenabled = false\n{extra}"
        ),
    )
    .expect("config");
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

fn commit_all(cwd: &Path, msg: &str) {
    git(cwd, &["add", "-A"]);
    git(
        cwd,
        &[
            "-c",
            "user.name=ExtPathTest",
            "-c",
            "user.email=ext@example.com",
            "commit",
            "-q",
            "-m",
            msg,
        ],
    );
}

fn settle() {
    std::thread::sleep(Duration::from_millis(1200));
}

fn rustup_has_rustc(toolchain: &str) -> bool {
    let Ok(out) = Command::new("rustup")
        .env_remove("RUSTUP_TOOLCHAIN")
        .args(["which", "--toolchain", toolchain, "rustc"])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let resolved = String::from_utf8_lossy(&out.stdout).trim().to_string();
    !resolved.is_empty() && Path::new(&resolved).is_file()
}

fn discover_host_toolchain_toml() -> String {
    for var in ["RUST_ENGINE", "RUSTUP_TOOLCHAIN"] {
        if let Ok(value) = std::env::var(var) {
            let trimmed = value.trim();
            if !trimmed.is_empty() && rustup_has_rustc(trimmed) {
                return format!("[toolchain]\nchannel = \"{trimmed}\"\n");
            }
        }
    }
    if let Ok(out) = Command::new("rustup")
        .env_remove("RUSTUP_TOOLCHAIN")
        .args(["toolchain", "list"])
        .output()
        && out.status.success()
    {
        let mut entries: Vec<(String, bool)> = Vec::new();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some(name) = trimmed.split_whitespace().next() else {
                continue;
            };
            let is_default = trimmed.contains("(default)");
            if !entries.iter().any(|(seen, _)| seen == name) {
                entries.push((name.to_string(), is_default));
            }
        }
        let picked = entries
            .iter()
            .find(|(name, _)| name.starts_with("1.97.1") && rustup_has_rustc(name))
            .or_else(|| {
                entries
                    .iter()
                    .find(|(name, is_default)| *is_default && rustup_has_rustc(name))
            })
            .or_else(|| {
                entries
                    .iter()
                    .find(|(name, _)| name.starts_with("stable") && rustup_has_rustc(name))
            })
            .or_else(|| entries.iter().find(|(name, _)| rustup_has_rustc(name)));
        if let Some((name, _)) = picked {
            return format!("[toolchain]\nchannel = \"{name}\"\n");
        }
    }
    if let Ok(out) = Command::new("rustc").args(["--print", "sysroot"]).output()
        && out.status.success()
    {
        let sysroot = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if Path::new(&sysroot).is_dir() {
            let escaped = serde_json::to_string(&sysroot).expect("escape sysroot");
            return format!("[toolchain]\npath = {escaped}\n");
        }
    }
    panic!("could not discover an installed host Rust toolchain");
}

fn install_root_toolchain(home: &Path, root: &Path) {
    write_file(
        &root.join("rust-toolchain.toml"),
        &discover_host_toolchain_toml(),
    );
    ok(
        &xqua(home, root, &["toolchain", "resolve", "--json"]),
        "xqua toolchain resolve",
    );
}

fn create_flow_monorepo(repo: &Path, home: &Path) {
    write_file(
        &repo.join("Cargo.toml"),
        "[workspace]\n\
         resolver = \"2\"\n\
         members = [\"crates/ext_lib\", \"crates/ext_leaf\"]\n\
         exclude = [\"crates/gpui\", \".flow/rust\"]\n\n\
         [workspace.package]\n\
         version = \"0.4.2\"\n\
         edition = \"2021\"\n\
         rust-version = \"1.75\"\n\n\
         [workspace.lints.rust]\n\
         unexpected_cfgs = \"warn\"\n\n\
         [workspace.dependencies]\n\
         ext_leaf = { path = \"crates/ext_leaf\" }\n",
    );
    write_file(&repo.join(".gitignore"), "/target\n/crates/gpui/target\n");

    write_file(
        &repo.join("crates/ext_leaf/Cargo.toml"),
        "[package]\n\
         name = \"ext_leaf\"\n\
         version.workspace = true\n\
         edition.workspace = true\n\n\
         [lints]\n\
         workspace = true\n",
    );
    write_file(
        &repo.join("crates/ext_leaf/src/lib.rs"),
        "pub fn leaf_val() -> i32 { 19 }\n",
    );

    write_file(
        &repo.join("crates/ext_lib/Cargo.toml"),
        "[package]\n\
         name = \"ext_lib\"\n\
         version.workspace = true\n\
         edition.workspace = true\n\
         rust-version.workspace = true\n\n\
         [dependencies]\n\
         ext_leaf = { workspace = true }\n\n\
         [lints]\n\
         workspace = true\n",
    );
    write_file(
        &repo.join("crates/ext_lib/src/lib.rs"),
        "pub fn lib_val() -> i32 { ext_leaf::leaf_val() + 23 }\n",
    );

    write_file(
        &repo.join("Cargo.lock"),
        "version = 4\n\n\
         [[package]]\nname = \"ext_leaf\"\nversion = \"0.4.2\"\n\n\
         [[package]]\nname = \"ext_lib\"\nversion = \"0.4.2\"\ndependencies = [\n \"ext_leaf\",\n]\n",
    );

    // Excluded sub-workspace: crates/gpui
    write_file(
        &repo.join("crates/gpui/Cargo.toml"),
        "[workspace]\n\
         resolver = \"2\"\n\
         members = [\"app\", \"ui\"]\n\
         default-members = [\"app\"]\n",
    );
    write_file(
        &repo.join("crates/gpui/.cargo/config.toml"),
        "[build]\ntarget-dir = \"../../target\"\n",
    );
    write_file(
        &repo.join("crates/gpui/ui/Cargo.toml"),
        "[package]\nname = \"gpui_ui\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &repo.join("crates/gpui/ui/src/lib.rs"),
        "pub fn ui_tag() -> &'static str { \"ui\" }\n",
    );
    write_file(
        &repo.join("crates/gpui/app/Cargo.toml"),
        "[package]\nname = \"gpui_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [[bin]]\nname = \"gpui-app\"\npath = \"src/main.rs\"\n\n\
         [dependencies]\n\
         gpui_ui = { path = \"../ui\" }\n\
         ext_lib = { path = \"../../ext_lib\" }\n",
    );
    write_file(
        &repo.join("crates/gpui/app/src/lib.rs"),
        "pub fn app_answer() -> i32 { ext_lib::lib_val() }\n\n\
         #[cfg(test)]\nmod tests {\n    #[test]\n    fn gpui_app_works() {\n        assert_eq!(super::app_answer(), 42);\n        assert_eq!(gpui_ui::ui_tag(), \"ui\");\n    }\n}\n",
    );
    write_file(
        &repo.join("crates/gpui/app/src/main.rs"),
        "fn main() { println!(\"{}:{}\", gpui_app::app_answer(), gpui_ui::ui_tag()); }\n",
    );
    write_file(
        &repo.join("crates/gpui/Cargo.lock"),
        "version = 4\n\n\
         [[package]]\nname = \"ext_leaf\"\nversion = \"0.4.2\"\n\n\
         [[package]]\nname = \"ext_lib\"\nversion = \"0.4.2\"\ndependencies = [\n \"ext_leaf\",\n]\n\n\
         [[package]]\nname = \"gpui_app\"\nversion = \"0.1.0\"\ndependencies = [\n \"ext_lib\",\n \"gpui_ui\",\n]\n\n\
         [[package]]\nname = \"gpui_ui\"\nversion = \"0.1.0\"\n",
    );

    // Excluded standalone package: .flow/rust
    write_file(
        &repo.join(".flow/rust/Cargo.toml"),
        "[package]\nname = \"flow_rust_helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\next_lib = { path = \"../../crates/ext_lib\" }\n",
    );
    write_file(
        &repo.join(".flow/rust/src/lib.rs"),
        "pub fn helper() -> i32 { ext_lib::lib_val() }\n",
    );
    write_file(
        &repo.join(".flow/rust/Cargo.lock"),
        "version = 4\n\n\
         [[package]]\nname = \"ext_leaf\"\nversion = \"0.4.2\"\n\n\
         [[package]]\nname = \"ext_lib\"\nversion = \"0.4.2\"\ndependencies = [\n \"ext_leaf\",\n]\n\n\
         [[package]]\nname = \"flow_rust_helper\"\nversion = \"0.1.0\"\ndependencies = [\n \"ext_lib\",\n]\n",
    );

    install_root_toolchain(home, repo);
}

#[test]
fn test_monorepo_excluded_subws_manifest_path_and_inheritance() {
    let dir = unique("ext-monorepo");
    let home = dir.join("home");
    write_home_config(&home, "");
    let repo = dir.join("flow");
    let outside = dir.join("outside_cwd");
    fs::create_dir_all(&outside).unwrap();
    create_flow_monorepo(&repo, &home);
    git(&repo, &["init", "-q", "-b", "main"]);
    commit_all(&repo, "init monorepo");
    settle();

    let gpui_manifest = repo.join("crates/gpui/Cargo.toml");

    // 1. Check via --manifest-path from repo root.
    let root_check = json_stdout(&xqua(
        &home,
        &repo,
        &[
            "check",
            "--manifest-path",
            "crates/gpui/Cargo.toml",
            "--json",
        ],
    ));
    assert_eq!(root_check["ok"], true, "root_check: {root_check}");
    assert_eq!(root_check["data"]["exit"], 0);
    let key_from_root = root_check["data"]["enginekey"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Check from inside crates/gpui (no --manifest-path): identical enginekey and warm no-op.
    let inner_check = json_stdout(&xqua(
        &home,
        &repo.join("crates/gpui"),
        &["check", "--json"],
    ));
    assert_eq!(inner_check["ok"], true, "inner_check: {inner_check}");
    assert_eq!(inner_check["data"]["enginekey"], key_from_root);
    assert_eq!(inner_check["data"]["executed"], 0);

    // 3. Build from unrelated outside directory via absolute --manifest-path:
    //    identical enginekey, honors crates/gpui/.cargo/config.toml `[build].target-dir = "../../target"`,
    //    and uplifts binary into repo/target/debug/gpui-app (never creates crates/gpui/target).
    let outside_build = json_stdout(&xqua(
        &home,
        &outside,
        &[
            "build",
            "--manifest-path",
            gpui_manifest.to_str().unwrap(),
            "--json",
        ],
    ));
    assert_eq!(outside_build["ok"], true, "outside_build: {outside_build}");
    assert_eq!(outside_build["data"]["exit"], 0);
    assert_eq!(outside_build["data"]["enginekey"], key_from_root);
    let bin_path = repo.join("target/debug/gpui-app");
    assert!(
        bin_path.is_file(),
        "expected uplifted binary at {}",
        bin_path.display()
    );
    assert!(
        !repo.join("crates/gpui/target").exists(),
        "sub-workspace target/ must not be created when [build].target-dir = \"../../target\""
    );

    // 4. Test and lint via --manifest-path.
    let test_out = json_stdout(&xqua(
        &home,
        &repo,
        &[
            "test",
            "--manifest-path",
            "crates/gpui/Cargo.toml",
            "--json",
        ],
    ));
    assert_eq!(test_out["ok"], true, "test_out: {test_out}");
    assert_eq!(test_out["data"]["tests"]["passed"], 1);

    let lint_out = json_stdout(&xqua(
        &home,
        &repo,
        &[
            "lint",
            "--manifest-path",
            "crates/gpui/Cargo.toml",
            "--json",
        ],
    ));
    assert_eq!(lint_out["ok"], true, "lint_out: {lint_out}");

    // 5. Member manifest selection: --manifest-path crates/gpui/ui/Cargo.toml selects only gpui_ui.
    let member_check = json_stdout(&xqua(
        &home,
        &repo,
        &[
            "check",
            "--manifest-path",
            "crates/gpui/ui/Cargo.toml",
            "--json",
        ],
    ));
    assert_eq!(member_check["ok"], true, "member_check: {member_check}");
    assert_eq!(member_check["data"]["units"], 1);

    // 6. Distinct enginekey for root workspace vs crates/gpui vs .flow/rust.
    let top_check = json_stdout(&xqua(&home, &repo, &["check", "--json"]));
    assert_eq!(top_check["ok"], true, "top_check: {top_check}");
    let top_key = top_check["data"]["enginekey"].as_str().unwrap().to_string();
    assert_ne!(top_key, key_from_root);

    let standalone_check = json_stdout(&xqua(
        &home,
        &repo,
        &[
            "check",
            "--manifest-path",
            ".flow/rust/Cargo.toml",
            "--json",
        ],
    ));
    assert_eq!(
        standalone_check["ok"], true,
        "standalone_check: {standalone_check}"
    );
    let standalone_key = standalone_check["data"]["enginekey"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(standalone_key, key_from_root);
    assert_ne!(standalone_key, top_key);

    // 7. Strict --via cargo conformance preserved.
    let via_cargo_mp = xqua(
        &home,
        &repo,
        &[
            "check",
            "--via",
            "cargo",
            "--manifest-path",
            "crates/gpui/Cargo.toml",
            "--json",
        ],
    );
    assert_eq!(via_cargo_mp.status.code(), Some(2));
    assert_eq!(error_code(&via_cargo_mp), "conformance.argv_refused");

    let via_cargo_ext = xqua(
        &home,
        &repo.join("crates/gpui"),
        &["check", "--via", "cargo", "--json"],
    );
    assert_eq!(via_cargo_ext.status.code(), Some(2));
    assert_eq!(
        error_code(&via_cargo_ext),
        "conformance.external_path_dependency"
    );

    // 8. Invalid & missing --manifest-path refusals.
    let dir_mp = xqua(
        &home,
        &repo,
        &["check", "--manifest-path", "crates/gpui", "--json"],
    );
    assert_eq!(dir_mp.status.code(), Some(1));
    assert_eq!(error_code(&dir_mp), "manifest.path_invalid");

    write_file(&repo.join("crates/gpui/foo.toml"), "[package]\n");
    let bad_name = xqua(
        &home,
        &repo,
        &["check", "--manifest-path", "crates/gpui/foo.toml", "--json"],
    );
    assert_eq!(bad_name.status.code(), Some(1));
    assert_eq!(error_code(&bad_name), "manifest.path_invalid");

    let missing_mp = xqua(
        &home,
        &repo,
        &[
            "check",
            "--manifest-path",
            "crates/gpui/nope/Cargo.toml",
            "--json",
        ],
    );
    assert_eq!(missing_mp.status.code(), Some(2));
    assert_eq!(error_code(&missing_mp), "manifest.path_missing");

    // 9. Missing external path dep in standalone dev fails conformance.external_path_dependency.
    let broken_ext = dir.join("broken_ext");
    write_file(
        &broken_ext.join("Cargo.toml"),
        "[package]\nname = \"broken\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         [dependencies]\nmissing = { path = \"../no_such_dep\" }\n",
    );
    write_file(&broken_ext.join("src/lib.rs"), "pub fn f() {}\n");
    write_file(
        &broken_ext.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"broken\"\nversion = \"0.1.0\"\n",
    );
    let missing_dep_out = xqua(&home, &broken_ext, &["check", "--json"]);
    assert_eq!(missing_dep_out.status.code(), Some(2));
    assert_eq!(
        error_code(&missing_dep_out),
        "conformance.external_path_dependency"
    );

    // 10. Escaping member symlink in standalone dev fails conformance.external_path_dependency.
    let esc_ws = dir.join("esc_ws");
    let esc_member_target = dir.join("real_outside_member");
    write_file(
        &esc_member_target.join("Cargo.toml"),
        "[package]\nname = \"esc_m\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&esc_member_target.join("src/lib.rs"), "pub fn f() {}\n");
    write_file(
        &esc_ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"m\"]\n",
    );
    write_file(
        &esc_ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"esc_m\"\nversion = \"0.1.0\"\n",
    );
    symlink(&esc_member_target, esc_ws.join("m")).expect("symlink member");
    let esc_member_out = xqua(&home, &esc_ws, &["check", "--json"]);
    assert_eq!(esc_member_out.status.code(), Some(2));
    assert_eq!(
        error_code(&esc_member_out),
        "conformance.external_path_dependency"
    );

    // 11. Non-member external crate `[dev-dependencies]` are not traversed by caller sub-workspace.
    let ext_lib_toml = repo.join("crates/ext_lib/Cargo.toml");
    let mut updated_toml = fs::read_to_string(&ext_lib_toml).unwrap();
    updated_toml.push_str(
        "\n[dev-dependencies]\nmissing_non_member_dev = { path = \"../does_not_exist\" }\n",
    );
    write_file(&ext_lib_toml, &updated_toml);
    let non_member_dev_ok = json_stdout(&xqua(
        &home,
        &repo,
        &[
            "check",
            "--manifest-path",
            "crates/gpui/Cargo.toml",
            "--json",
        ],
    ));
    assert_eq!(
        non_member_dev_ok["ok"], true,
        "non_member_dev_ok: {non_member_dev_ok}"
    );
}

#[test]
fn test_gate1_containment_root_and_session_binding() {
    let dir = unique("ext-session-gate");
    let home = dir.join("home");
    write_home_config(&home, "");

    let repo = dir.join("repo");
    create_flow_monorepo(&repo, &home);
    // Start WITHOUT ignoring target so we can verify gate.dirty_worktree names `target/`
    // (resolved via crates/gpui/.cargo/config.toml `[build].target-dir = "../../target"`).
    write_file(&repo.join(".gitignore"), "/unrelated\n");
    git(&repo, &["init", "-q", "-b", "main"]);
    commit_all(&repo, "init");

    // Outside crate that session / gate must NOT reach.
    let outside_pkg = dir.join("outside_pkg");
    write_file(
        &outside_pkg.join("Cargo.toml"),
        "[package]\nname = \"outside_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &outside_pkg.join("src/lib.rs"),
        "pub fn out() -> i32 { 1 }\n",
    );
    write_file(
        &outside_pkg.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"outside_pkg\"\nversion = \"0.1.0\"\n",
    );

    let added = json_stdout(&xqua(
        &home,
        &dir,
        &["repo", "add", repo.to_str().unwrap(), "--json"],
    ));
    let repo_id = added["data"]["repo_id"].as_str().unwrap().to_string();

    let ws_dir = dir.join("xws");
    ok(
        &xqua(
            &home,
            &dir,
            &[
                "workspace",
                "init",
                ws_dir.to_str().unwrap(),
                "--name",
                "sess-ws",
            ],
        ),
        "workspace init",
    );
    write_file(
        &ws_dir.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"sess-ws\"\n\
             members = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [sessions]\nlanding = \"gated\"\n\n\
             [scope]\nprotected = [\"crates/gpui/app/src/protected.rs\"]\n\n\
             [gates]\nrequired = [\"gpui_build\"]\n\n\
             [[gates.checks]]\nname = \"gpui_build\"\nargv = [\"xqua\", \"build\", \"--manifest-path\", \"crates/gpui/Cargo.toml\"]\n"
        ),
    );

    let sess = json_stdout(&xqua(
        &home,
        &ws_dir,
        &[
            "session",
            "new",
            "--workspace",
            "sess-ws",
            "--slug",
            "s1",
            "--json",
        ],
    ));
    let sess_id = sess["data"]["id"].as_str().unwrap().to_string();
    let wt = PathBuf::from(sess["data"]["repos"][0]["worktree"].as_str().unwrap());
    ok(&xqua(&home, &wt, &["session", "open", &sess_id]), "open");
    settle();

    // 1. Declared gate refuses gate.dirty_worktree naming `target/` when unignored.
    let unignored_gate = xqua(
        &home,
        &wt,
        &[
            "run",
            "--in",
            &sess_id,
            "--gate",
            "gpui_build",
            "--json",
            "--",
            "xqua",
            "build",
            "--manifest-path",
            "crates/gpui/Cargo.toml",
        ],
    );
    let unign_json = json_stdout(&unignored_gate);
    assert_eq!(
        unignored_gate.status.code(),
        Some(1),
        "unignored_gate: {unign_json}"
    );
    assert_eq!(unign_json["error"]["code"], "gate.dirty_worktree");
    assert!(
        unign_json["error"]["message"]
            .as_str()
            .unwrap()
            .contains("target/"),
        "expected target/ in message: {unign_json}"
    );

    // Ignore /target and commit; gate now succeeds and creates zero crates/gpui/target/.
    write_file(&wt.join(".gitignore"), "/target\n");
    commit_all(&wt, "ignore resolved target");
    let gate_ok = json_stdout(&xqua(
        &home,
        &wt,
        &[
            "run",
            "--in",
            &sess_id,
            "--gate",
            "gpui_build",
            "--json",
            "--",
            "xqua",
            "build",
            "--manifest-path",
            "crates/gpui/Cargo.toml",
        ],
    ));
    assert_eq!(gate_ok["ok"], true, "gate_ok: {gate_ok}");
    assert_eq!(gate_ok["data"]["exit"], 0);
    assert!(
        !wt.join("crates/gpui/target").exists(),
        "gate must not create crates/gpui/target when [build].target-dir = \"../../target\""
    );

    // 2. Inside active session: in-worktree --manifest-path succeeds with zero external_path_deps.
    let in_sess_check = json_stdout(&xqua(
        &home,
        &wt,
        &[
            "check",
            "--manifest-path",
            "crates/gpui/Cargo.toml",
            "--json",
        ],
    ));
    assert_eq!(in_sess_check["ok"], true, "in_sess_check: {in_sess_check}");
    assert!(in_sess_check["data"].get("external_path_deps").is_none());

    // 3. Inside active session: escaping --manifest-path fails before any lock/spawn.
    let esc_mp = xqua(
        &home,
        &wt,
        &[
            "check",
            "--manifest-path",
            outside_pkg.join("Cargo.toml").to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(esc_mp.status.code(), Some(2));
    assert_eq!(error_code(&esc_mp), "conformance.external_path_dependency");

    // 4. Inside active session: symlinked Cargo.toml escaping session worktree fails closed.
    let link_dir = wt.join("crates/esc_symlink");
    fs::create_dir_all(&link_dir).unwrap();
    symlink(outside_pkg.join("Cargo.toml"), link_dir.join("Cargo.toml")).unwrap();
    let sym_mp = xqua(
        &home,
        &wt,
        &[
            "check",
            "--manifest-path",
            "crates/esc_symlink/Cargo.toml",
            "--json",
        ],
    );
    assert_eq!(sym_mp.status.code(), Some(2));
    assert_eq!(error_code(&sym_mp), "conformance.external_path_dependency");

    // 5. Escaping transitive/package.workspace dependency inside active session fails closed.
    let esc_sub = wt.join("crates/esc_sub");
    let outside_ws = dir.join("outside_ws");
    write_file(
        &outside_ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = []\n\
         [workspace.package]\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &esc_sub.join("Cargo.toml"),
        &format!(
            "[package]\nname = \"esc_sub\"\nversion.workspace = true\nedition.workspace = true\n\
             workspace = \"{}\"\n",
            outside_ws.display()
        ),
    );
    write_file(&esc_sub.join("src/lib.rs"), "pub fn e() {}\n");
    write_file(
        &esc_sub.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"esc_sub\"\nversion = \"0.1.0\"\n",
    );
    let esc_ws_out = xqua(
        &home,
        &wt,
        &[
            "check",
            "--manifest-path",
            "crates/esc_sub/Cargo.toml",
            "--json",
        ],
    );
    assert_eq!(esc_ws_out.status.code(), Some(2));
    assert_eq!(
        error_code(&esc_ws_out),
        "conformance.external_path_dependency"
    );

    // 6. From OUTSIDE cwd with no `--in`: `--manifest-path` targeting inside active session
    //    binds that session and enforces session `protected_globs` on `xqua fix`.
    let outside_cwd = dir.join("unrelated_cwd");
    fs::create_dir_all(&outside_cwd).unwrap();
    let from_outside = json_stdout(&xqua(
        &home,
        &outside_cwd,
        &[
            "check",
            "--manifest-path",
            wt.join("crates/gpui/Cargo.toml").to_str().unwrap(),
            "--json",
        ],
    ));
    assert_eq!(from_outside["ok"], true, "from_outside: {from_outside}");
    assert_eq!(from_outside["data"]["receipt"]["session"], sess_id);

    // Write a fixable warning into session-protected file and invoke `xqua fix` from outside_cwd.
    write_file(
        &wt.join("crates/gpui/app/src/lib.rs"),
        "mod protected;\npub fn app_answer() -> i32 { ext_lib::lib_val() }\n",
    );
    let prot_src = "pub fn p() -> i32 { let unused_prot = 1; 7 }\n";
    write_file(&wt.join("crates/gpui/app/src/protected.rs"), prot_src);
    let fix_from_outside = json_stdout(&xqua(
        &home,
        &outside_cwd,
        &[
            "fix",
            "--machine-applicable",
            "--manifest-path",
            wt.join("crates/gpui/Cargo.toml").to_str().unwrap(),
            "--json",
        ],
    ));
    assert_eq!(
        fix_from_outside["ok"], true,
        "fix_from_outside: {fix_from_outside}"
    );
    assert!(
        fix_from_outside["data"]["skipped_protected"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "session protected_globs must be enforced when bound via --manifest-path: {fix_from_outside}"
    );
    assert_eq!(
        fs::read_to_string(wt.join("crates/gpui/app/src/protected.rs")).unwrap(),
        prot_src
    );
}

#[test]
fn test_gate1_cyclic_symlink_and_clippy_ancestor_invalidation() {
    let dir = unique("ext-cycle-clippy");
    let home = dir.join("home");
    write_home_config(&home, "");

    // 1. Cyclic symlink in path dependencies terminates cleanly without hanging.
    let cyc = dir.join("cycle_ws");
    write_file(
        &cyc.join("Cargo.toml"),
        "[package]\nname = \"cyc_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         [dependencies]\ncyc_b = { path = \"b_link\" }\n",
    );
    write_file(&cyc.join("src/lib.rs"), "pub fn a() {}\n");
    write_file(
        &cyc.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"cyc_a\"\nversion = \"0.1.0\"\n",
    );
    symlink(&cyc, cyc.join("b_link")).expect("create cyclic symlink");
    let cyc_out = xqua(&home, &cyc, &["check", "--json"]);
    assert!(
        !cyc_out.status.success(),
        "cyclic path dep must fail cleanly without hanging"
    );

    // 2. Clippy creating ancestor `/repo/clippy.toml` after Run 1 invalidates cache under `--read-patch require`.
    let repo = dir.join("clippy_repo");
    create_flow_monorepo(&repo, &home);
    git(&repo, &["init", "-q", "-b", "main"]);
    // Keep external lib clean and add a multi-arg function in gpui/app triggered by clippy.toml later.
    write_file(
        &repo.join("crates/gpui/app/src/lib.rs"),
        "pub fn app_answer() -> i32 { ext_lib::lib_val() }\npub fn many(a: i32, b: i32, c: i32) -> i32 { a + b + c + ext_lib::lib_val() }\n",
    );
    settle();

    let lint1 = json_stdout(&xqua(
        &home,
        &repo,
        &[
            "lint",
            "--manifest-path",
            "crates/gpui/Cargo.toml",
            "--read-patch",
            "require",
            "--json",
        ],
    ));
    assert_eq!(lint1["ok"], true, "lint1: {lint1}");
    assert_eq!(lint1["data"]["diagnostics"]["warnings"], 0);

    // Add ancestor clippy.toml lowering too-many-arguments-threshold to 1.
    write_file(
        &repo.join("clippy.toml"),
        "too-many-arguments-threshold = 1\n",
    );
    settle();

    let lint2 = json_stdout(&xqua(
        &home,
        &repo,
        &[
            "lint",
            "--manifest-path",
            "crates/gpui/Cargo.toml",
            "--read-patch",
            "require",
            "--json",
        ],
    ));
    assert_eq!(lint2["ok"], true, "lint2: {lint2}");
    assert!(
        lint2["data"]["executed"].as_u64().unwrap_or(0) >= 1,
        "creating ancestor clippy.toml must invalidate cache: {lint2}"
    );
    assert!(
        lint2["data"]["diagnostics"]["warnings"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "new ancestor clippy.toml must trigger clippy warning: {lint2}"
    );
}

#[test]
fn test_fix_exec_affected_and_evidence_honesty_with_manifest_path() {
    let dir = unique("ext-fix-exec-honesty");
    let home = dir.join("home");
    write_home_config(&home, "");

    let repo = dir.join("repo");
    create_flow_monorepo(&repo, &home);
    git(&repo, &["init", "-q", "-b", "main"]);
    commit_all(&repo, "init");
    settle();

    // 1. `xqua fix --manifest-path` fixes inside sub-workspace and NEVER edits `../ext_lib`.
    let ext_warn_src =
        "pub fn lib_val() -> i32 { let unused_ext = 99; ext_leaf::leaf_val() + 23 }\n";
    write_file(&repo.join("crates/ext_lib/src/lib.rs"), ext_warn_src);
    write_file(
        &repo.join("crates/gpui/app/src/lib.rs"),
        "pub fn app_answer() -> i32 { let unused_app = 1; ext_lib::lib_val() }\n",
    );
    let fixed = json_stdout(&xqua(
        &home,
        &repo,
        &[
            "fix",
            "--machine-applicable",
            "--manifest-path",
            "crates/gpui/Cargo.toml",
            "--json",
        ],
    ));
    assert_eq!(fixed["ok"], true, "fixed: {fixed}");
    assert!(
        fs::read_to_string(repo.join("crates/gpui/app/src/lib.rs"))
            .unwrap()
            .contains("_unused_app"),
        "expected fix applied in sub-workspace: {fixed}"
    );
    assert_eq!(
        fs::read_to_string(repo.join("crates/ext_lib/src/lib.rs")).unwrap(),
        ext_warn_src,
        "xqua fix must never modify external path dependency"
    );

    // Restore clean lib.rs files and commit.
    write_file(
        &repo.join("crates/ext_lib/src/lib.rs"),
        "pub fn lib_val() -> i32 { ext_leaf::leaf_val() + 23 }\n",
    );
    write_file(
        &repo.join("crates/gpui/app/src/lib.rs"),
        "pub fn app_answer() -> i32 { ext_lib::lib_val() }\n",
    );
    commit_all(&repo, "clean");
    settle();

    // 2. `xqua exec --manifest-path` from root and from outside dir.
    let outside = dir.join("outside_exec");
    fs::create_dir_all(&outside).unwrap();
    for cwd in [&repo, &outside] {
        let exec_out = json_stdout(&xqua(
            &home,
            cwd,
            &[
                "exec",
                "--manifest-path",
                repo.join("crates/gpui/Cargo.toml").to_str().unwrap(),
                "--bin",
                "gpui-app",
                "--json",
            ],
        ));
        assert_eq!(
            exec_out["ok"],
            true,
            "exec from {}: {exec_out}",
            cwd.display()
        );
        assert_eq!(exec_out["data"]["exit"], 0);
        assert_eq!(exec_out["data"]["stdout"], "42:ui\n");
    }

    // 3. `xqua check --affected --manifest-path` on clean vs dirty sub-workspace.
    let aff_clean = json_stdout(&xqua(
        &home,
        &repo,
        &[
            "check",
            "--affected",
            "--manifest-path",
            "crates/gpui/Cargo.toml",
            "--json",
        ],
    ));
    assert_eq!(aff_clean["ok"], true, "aff_clean: {aff_clean}");
    assert_eq!(aff_clean["data"]["affected"]["skipped_all"], true);
    assert_eq!(aff_clean["data"]["executed"], 0);

    write_file(
        &repo.join("crates/gpui/app/src/lib.rs"),
        "pub fn app_answer() -> i32 { ext_lib::lib_val() }\npub fn touched() -> i32 { 5 }\n",
    );
    let aff_dirty = json_stdout(&xqua(
        &home,
        &repo,
        &[
            "check",
            "--affected",
            "--manifest-path",
            "crates/gpui/Cargo.toml",
            "--json",
        ],
    ));
    assert_eq!(aff_dirty["ok"], true, "aff_dirty: {aff_dirty}");
    assert_eq!(aff_dirty["data"]["affected"]["skipped_all"], false);

    // 4. VerificationSummary honesty when external path dep lies outside `ctx.root`.
    let outside_dep = dir.join("truly_outside_dep");
    write_file(
        &outside_dep.join("Cargo.toml"),
        "[package]\nname = \"truly_outside\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &outside_dep.join("src/lib.rs"),
        "pub fn outside_val() -> i32 { 77 }\n",
    );
    let standalone = dir.join("standalone_ws");
    write_file(
        &standalone.join("Cargo.toml"),
        &format!(
            "[package]\nname = \"standalone_consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\ntruly_outside = {{ path = \"{}\" }}\n",
            outside_dep.display()
        ),
    );
    write_file(
        &standalone.join("src/lib.rs"),
        "pub fn c() -> i32 { truly_outside::outside_val() }\n",
    );
    write_file(
        &standalone.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"standalone_consumer\"\nversion = \"0.1.0\"\n\
         dependencies = [\n \"truly_outside\",\n]\n\n[[package]]\nname = \"truly_outside\"\nversion = \"0.1.0\"\n",
    );
    install_root_toolchain(&home, &standalone);
    settle();

    let honest = json_stdout(&xqua(&home, &standalone, &["check", "--json"]));
    assert_eq!(honest["ok"], true, "honest: {honest}");
    assert_eq!(honest["data"]["external_path_deps"], 1);
    let ev_id = honest["data"]["evidence"].as_str().unwrap();
    let show = json_stdout(&xqua(
        &home,
        &standalone,
        &["evidence", "show", ev_id, "--json"],
    ));
    let proof = &show["data"]["body"]["proof"];
    assert!(
        proof["assumptions"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("external_path_deps:1")),
        "proof assumptions missing external_path_deps:1: {proof}"
    );
    assert_eq!(proof["witnesses"]["external_path_deps"], "1");
    assert!(
        proof["unverified"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!(
                "inputs:external_path_deps_outside_worktree"
            )),
        "proof unverified missing inputs:external_path_deps_outside_worktree: {proof}"
    );
}

/// A test or bin whose file name cannot be a target name matters only to commands that
/// build it, as with cargo.
#[test]
fn test_file_names_of_targets_matter_only_when_built() {
    let dir = unique("ext-file-names");
    let (home, ws) = (dir.join("home"), dir.join("ws"));
    write_home_config(&home, "");
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\ndep = { path = \"../dep\" }\n",
    );
    write_file(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\
         dependencies = [\n \"dep\",\n]\n\n[[package]]\nname = \"dep\"\nversion = \"0.1.0\"\n",
    );
    write_file(&ws.join("src/lib.rs"), "pub fn app() { dep::dep() }\n");
    write_file(&ws.join("tests/a\\b.rs"), "#[test]\nfn t() {}\n");
    write_file(
        &dir.join("dep/Cargo.toml"),
        "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&dir.join("dep/src/lib.rs"), "pub fn dep() {}\n");
    write_file(&dir.join("dep/src/bin/a\\b.rs"), "fn main() {}\n");
    write_file(&dir.join("dep/tests/a\\b.rs"), "");
    install_root_toolchain(&home, &ws);

    ok(&xqua(&home, &ws, &["build"]), "a test that is not built");
    ok(&xqua(&home, &ws, &["test", "--lib"]), "only the lib tests");
    let refused = |args: &[&str], name: &str| {
        let out = xqua(&home, &ws, args);
        assert_eq!(error_code(&out), "manifest.parse", "{args:?}");
        let error = json_stdout(&out)["error"].to_string();
        assert!(error.contains(name), "{error}");
    };
    refused(&["test", "--json"], "test name");
    write_file(&ws.join("src/bin/a\\b.rs"), "fn main() {}\n");
    ok(&xqua(&home, &ws, &["build", "--lib"]), "a bin not selected");
    refused(&["build", "--json"], "bin name");
}
