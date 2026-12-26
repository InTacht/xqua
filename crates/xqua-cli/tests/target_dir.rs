//! Integration, security, and paired Cargo-oracle tests for native `--target-dir`,
//! `[build].target-dir`, `CARGO_TARGET_DIR`, `CARGO_BUILD_TARGET_DIR`, uplift,
//! `xqua exec --target-dir`, `package_tree` exclusion, and gate isolation.

#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

use std::{
    fs,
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

fn unique(tag: &str) -> PathBuf {
    let dir = xqua_test_support::scratch(tag);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch");
    dir
}

fn write_file(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, text).expect("write file");
}

fn settle() {
    std::thread::sleep(Duration::from_millis(1100));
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

fn commit_all(cwd: &Path, msg: &str) {
    git(cwd, &["add", "-A"]);
    git(cwd, &["commit", "-q", "-m", msg]);
}

fn command(home: &Path, cwd: &Path, clean_cargo_home: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
        .env("CARGO_HOME", clean_cargo_home)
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
        .env_remove("CARGO_BUILD_TARGET_DIR")
        .env_remove("CARGO_TARGET_TMPDIR")
        .env_remove("CARGO_BUILD_JOBS");
    cmd
}

fn xqua(home: &Path, cwd: &Path, clean_cargo_home: &Path, args: &[&str]) -> Output {
    command(home, cwd, clean_cargo_home)
        .args(args)
        .output()
        .expect("run xqua")
}

fn ok_json(out: &Output, label: &str) -> Value {
    assert!(
        out.status.success(),
        "{label} failed ({:?}):\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("json stdout")
}

fn error_code(out: &Output) -> String {
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    v["error"]["code"].as_str().unwrap_or("").to_string()
}

fn rustup_has_rustc(channel: &str) -> bool {
    let Ok(out) = Command::new("rustup")
        .env_remove("RUSTUP_TOOLCHAIN")
        .args(["which", "--toolchain", channel, "rustc"])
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

fn setup_basic_ws(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let home = dir.join("home");
    let clean_cargo = dir.join("clean-cargo");
    fs::create_dir_all(&clean_cargo).unwrap();
    write_file(
        &home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    );
    let ws = dir.join("ws");
    write_file(
        &ws.join("rust-toolchain.toml"),
        &discover_host_toolchain_toml(),
    );
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.join("src/lib.rs"), "pub fn val() -> i32 { 42 }\n");
    write_file(
        &ws.join("src/main.rs"),
        "fn main() {\n    let arg = std::env::args().nth(1).unwrap_or_default();\n    println!(\"app:{}:{arg}\", app::val());\n}\n",
    );
    write_file(
        &ws.join("build.rs"),
        "fn main() {\n    println!(\"cargo:rerun-if-changed=src/lib.rs\");\n}\n",
    );
    write_file(
        &ws.join("tests/bin_and_tmp.rs"),
        "#[test]\nfn test_bin_exe_and_tmpdir() {\n    let exe = env!(\"CARGO_BIN_EXE_app\");\n    let tmp = env!(\"CARGO_TARGET_TMPDIR\");\n    assert!(std::path::Path::new(exe).is_file(), \"missing exe: {exe}\");\n    assert!(std::path::Path::new(tmp).is_dir(), \"missing tmp: {tmp}\");\n    let out = std::process::Command::new(exe).arg(\"hi\").output().expect(\"run bin\");\n    assert!(out.status.success());\n    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), \"app:42:hi\");\n}\n",
    );
    write_file(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
    );
    write_file(&ws.join(".gitignore"), "/target\n/xqua.lock\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    (home, ws, clean_cargo)
}

#[test]
fn test_target_dir_precedence_and_relative_anchor() {
    let dir = unique("td-precedence");
    let home = dir.join("home");
    let clean_cargo = dir.join("clean-cargo");
    fs::create_dir_all(&clean_cargo).unwrap();
    write_file(
        &home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    );

    let ws = dir.join("ws");
    write_file(
        &ws.join("rust-toolchain.toml"),
        &discover_host_toolchain_toml(),
    );
    write_file(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/sub\"]\n",
    );
    write_file(
        &ws.join("crates/sub/Cargo.toml"),
        "[package]\nname = \"sub\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.join("crates/sub/src/main.rs"), "fn main() {}\n");
    write_file(
        &ws.join("crates/sub/.cargo/config.toml"),
        "[build]\ntarget-dir = \"../../cfg-target\"\n",
    );
    write_file(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"sub\"\nversion = \"0.1.0\"\n",
    );
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");

    let canon_ws = fs::canonicalize(&ws).unwrap();
    let canon_dir = fs::canonicalize(&dir).unwrap();

    // 1. Config `[build].target-dir = "../../cfg-target"` inside `crates/sub/.cargo/config.toml`
    //    anchors at `crates/sub`, resolving to `ws/cfg-target` even when invoked from `dir`.
    let m_cfg = xqua(
        &home,
        &dir,
        &clean_cargo,
        &[
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
            "ws/crates/sub/Cargo.toml",
        ],
    );
    assert!(m_cfg.status.success());
    let cfg_json: Value = serde_json::from_slice(&m_cfg.stdout).unwrap();
    assert_eq!(
        Path::new(cfg_json["target_directory"].as_str().unwrap()),
        canon_ws.join("cfg-target")
    );

    // 2. `CARGO_BUILD_TARGET_DIR` beats config and anchors relative paths at caller `cwd` (`dir`).
    let m_build_env = command(&home, &dir, &clean_cargo)
        .env("CARGO_BUILD_TARGET_DIR", "rel-build-env")
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
            "ws/crates/sub/Cargo.toml",
        ])
        .output()
        .unwrap();
    let build_env_json: Value = serde_json::from_slice(&m_build_env.stdout).unwrap();
    assert_eq!(
        Path::new(build_env_json["target_directory"].as_str().unwrap()),
        canon_dir.join("rel-build-env")
    );

    // 3. `CARGO_TARGET_DIR` beats `CARGO_BUILD_TARGET_DIR` and anchors at caller `cwd` (`dir`).
    let m_env = command(&home, &dir, &clean_cargo)
        .env("CARGO_BUILD_TARGET_DIR", "rel-build-env")
        .env("CARGO_TARGET_DIR", "rel-target-env")
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
            "ws/crates/sub/Cargo.toml",
        ])
        .output()
        .unwrap();
    let env_json: Value = serde_json::from_slice(&m_env.stdout).unwrap();
    assert_eq!(
        Path::new(env_json["target_directory"].as_str().unwrap()),
        canon_dir.join("rel-target-env")
    );

    // 4. CLI `--target-dir` beats `CARGO_TARGET_DIR` and anchors at caller `cwd` (`dir`).
    let build_cli = ok_json(
        &command(&home, &dir, &clean_cargo)
            .env("CARGO_BUILD_TARGET_DIR", "rel-build-env")
            .env("CARGO_TARGET_DIR", "rel-target-env")
            .args([
                "build",
                "--manifest-path",
                "ws/crates/sub/Cargo.toml",
                "--target-dir",
                "rel-cli",
                "--json",
            ])
            .output()
            .unwrap(),
        "cli precedence build",
    );
    assert_eq!(
        Path::new(build_cli["data"]["target_dir"].as_str().unwrap()),
        canon_dir.join("rel-cli")
    );
    assert_eq!(build_cli["data"]["receipt"]["target_dir_source"], "cli");
    assert!(canon_dir.join("rel-cli/debug/sub").is_file());

    // 5. Paired Cargo oracle parity on relative anchor & precedence.
    if let Ok(cargo_out) = Command::new("cargo")
        .current_dir(&dir)
        .env("CARGO_HOME", &clean_cargo)
        .env("CARGO_BUILD_TARGET_DIR", "rel-build-env")
        .env("CARGO_TARGET_DIR", "rel-target-env")
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--offline",
            "--manifest-path",
            "ws/crates/sub/Cargo.toml",
        ])
        .output()
        && cargo_out.status.success()
    {
        let oracle: Value = serde_json::from_slice(&cargo_out.stdout).unwrap();
        assert_eq!(env_json["target_directory"], oracle["target_directory"]);
    }
}

#[test]
fn test_target_dir_engine_stability_uplift_exec_and_bridge() {
    let dir = unique("td-engine-exec-bridge");
    let (home, ws, clean_cargo) = setup_basic_ws(&dir);
    let canon_ws = fs::canonicalize(&ws).unwrap();
    let canon_dir = fs::canonicalize(&dir).unwrap();

    // 1. Cold build into default target dir (after settle so stat cache entries are non-racy).
    settle();
    let b1 = ok_json(
        &xqua(&home, &ws, &clean_cargo, &["build", "--json"]),
        "default build",
    );
    let key1 = b1["data"]["enginekey"].as_str().unwrap().to_string();
    assert_eq!(
        Path::new(b1["data"]["target_dir"].as_str().unwrap()),
        canon_ws.join("target")
    );
    assert_eq!(
        b1["data"]["receipt"]["target_dir_source"],
        "workspace_default"
    );

    // 2. Switch `--target-dir custom_a`: same enginekey, ZERO recompiles (`executed == 0`),
    //    uplifts into `custom_a/debug/app`, and `artifacts[].path` matches.
    let custom_a = canon_dir.join("custom_a");
    let b2 = ok_json(
        &xqua(
            &home,
            &ws,
            &clean_cargo,
            &[
                "build",
                "--target-dir",
                custom_a.to_str().unwrap(),
                "--json",
            ],
        ),
        "custom_a build",
    );
    assert_eq!(b2["data"]["enginekey"], key1);
    assert_eq!(
        b2["data"]["executed"], 0,
        "switching --target-dir must not recompile units: {b2}"
    );
    assert_eq!(
        Path::new(b2["data"]["target_dir"].as_str().unwrap()),
        custom_a
    );
    assert_eq!(b2["data"]["receipt"]["target_dir_source"], "cli");
    let expected_bin = custom_a.join("debug/app");
    assert!(expected_bin.is_file());
    let artifacts = b2["data"]["artifacts"].as_array().unwrap();
    assert!(
        artifacts
            .iter()
            .any(|a| Path::new(a["path"].as_str().unwrap()) == expected_bin),
        "expected {expected_bin:?} in artifacts: {artifacts:?}"
    );

    // 3. Integration test (`CARGO_BIN_EXE_app` + `CARGO_TARGET_TMPDIR`) with external `--target-dir`.
    let test_out = ok_json(
        &xqua(
            &home,
            &ws,
            &clean_cargo,
            &["test", "--target-dir", custom_a.to_str().unwrap(), "--json"],
        ),
        "test custom_a",
    );
    assert_eq!(test_out["data"]["tests"]["passed"], 1);
    assert!(custom_a.join("tmp").is_dir());

    // 4. `xqua exec --target-dir` (outside workspace_root, sandboxed).
    let custom_exec = canon_dir.join("custom_exec");
    let exec_out = ok_json(
        &xqua(
            &home,
            &ws,
            &clean_cargo,
            &[
                "exec",
                "--target-dir",
                custom_exec.to_str().unwrap(),
                "--json",
                "--",
                "from-exec",
            ],
        ),
        "exec custom_exec",
    );
    assert_eq!(exec_out["data"]["exit"], 0);
    assert_eq!(
        exec_out["data"]["stdout"].as_str().unwrap().trim(),
        "app:42:from-exec"
    );
    assert_eq!(
        Path::new(exec_out["data"]["bin_path"].as_str().unwrap()),
        custom_exec.join("debug/app")
    );

    // 5. In-tree custom target dir (`in-tree-target`) excluded from `package_tree` (`build.rs`
    //    must not self-invalidate on uplift).
    settle();
    let in_tree_1 = ok_json(
        &xqua(
            &home,
            &ws,
            &clean_cargo,
            &["build", "--target-dir", "in-tree-target", "--json"],
        ),
        "in-tree 1",
    );
    assert_eq!(in_tree_1["data"]["enginekey"], key1);
    assert!(ws.join("in-tree-target/debug/app").is_file());
    let in_tree_2 = ok_json(
        &xqua(
            &home,
            &ws,
            &clean_cargo,
            &["build", "--target-dir", "in-tree-target", "--json"],
        ),
        "in-tree 2",
    );
    assert_eq!(
        in_tree_2["data"]["executed"], 0,
        "in-tree target dir must be excluded from package_tree: {in_tree_2}"
    );

    // 6. `--via cargo --target-dir` uplifts into custom target dir and records receipt metadata.
    let custom_bridge = canon_dir.join("custom_bridge");
    let bridge_out = ok_json(
        &xqua(
            &home,
            &ws,
            &clean_cargo,
            &[
                "build",
                "--via",
                "cargo",
                "--target-dir",
                custom_bridge.to_str().unwrap(),
                "--json",
            ],
        ),
        "bridge custom_bridge",
    );
    assert_eq!(bridge_out["data"]["exit"], 0);
    assert_eq!(
        Path::new(
            bridge_out["data"]["receipt"]["target_dir"]
                .as_str()
                .unwrap()
        ),
        custom_bridge
    );
    assert_eq!(bridge_out["data"]["receipt"]["target_dir_source"], "cli");
    assert!(custom_bridge.join("debug/app").is_file());
}

#[test]
fn test_target_dir_security_symlinks_unsafe_roots_and_containment() {
    let dir = unique("td-security");
    let (home, ws, clean_cargo) = setup_basic_ws(&dir);
    let canon_dir = fs::canonicalize(&dir).unwrap();

    // 1. Symlinked cwd parent (`sym_cwd -> real_cwd`): relative `--target-dir out` resolves cleanly.
    let real_cwd = dir.join("real_cwd");
    fs::create_dir_all(&real_cwd).unwrap();
    let sym_cwd = dir.join("sym_cwd");
    symlink(&real_cwd, &sym_cwd).unwrap();
    let sym_parent_out = ok_json(
        &xqua(
            &home,
            &sym_cwd,
            &clean_cargo,
            &[
                "build",
                "--manifest-path",
                ws.join("Cargo.toml").to_str().unwrap(),
                "--target-dir",
                "rel-out",
                "--json",
            ],
        ),
        "symlinked cwd parent",
    );
    assert_eq!(
        Path::new(sym_parent_out["data"]["target_dir"].as_str().unwrap()),
        canon_dir.join("real_cwd/rel-out")
    );

    // 2. Symlink at target_dir itself -> `target_dir.symlink_refused` (exit 2).
    let outside = dir.join("outside");
    fs::create_dir_all(&outside).unwrap();
    let sym_td = dir.join("sym_td");
    symlink(&outside, &sym_td).unwrap();
    let sym_err = xqua(
        &home,
        &ws,
        &clean_cargo,
        &["build", "--target-dir", sym_td.to_str().unwrap(), "--json"],
    );
    assert_eq!(sym_err.status.code(), Some(2));
    assert_eq!(error_code(&sym_err), "target_dir.symlink_refused");

    // 3. In-worktree symlink traversal (`ws/sym_in -> outside`) -> `target_dir.symlink_refused`.
    symlink(&outside, ws.join("sym_in")).unwrap();
    let in_ws_sym = xqua(
        &home,
        &ws,
        &clean_cargo,
        &["build", "--target-dir", "sym_in/sub", "--json"],
    );
    assert_eq!(in_ws_sym.status.code(), Some(2));
    assert_eq!(error_code(&in_ws_sym), "target_dir.symlink_refused");
    fs::remove_file(ws.join("sym_in")).unwrap();

    // 4. Uplift TOCTOU symlink refusal: replace uplifted binary with symlink to victim.
    let toctou_td = dir.join("toctou_td");
    ok_json(
        &xqua(
            &home,
            &ws,
            &clean_cargo,
            &[
                "build",
                "--target-dir",
                toctou_td.to_str().unwrap(),
                "--json",
            ],
        ),
        "initial toctou build",
    );
    let uplifted = toctou_td.join("debug/app");
    let built_bytes = fs::read(&uplifted).unwrap();
    let victim = dir.join("victim");
    fs::write(&victim, &built_bytes).unwrap();
    fs::remove_file(&uplifted).unwrap();
    symlink(&victim, &uplifted).unwrap();
    let toctou_err = xqua(
        &home,
        &ws,
        &clean_cargo,
        &[
            "build",
            "--target-dir",
            toctou_td.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(toctou_err.status.code(), Some(2));
    assert_eq!(error_code(&toctou_err), "target_dir.symlink_refused");
    assert_eq!(fs::read(&victim).unwrap(), built_bytes);

    // 5. Regular file at target_dir -> `target_dir.not_directory` (exit 2).
    let reg_file = dir.join("regular_file");
    fs::write(&reg_file, "not a dir").unwrap();
    let not_dir = xqua(
        &home,
        &ws,
        &clean_cargo,
        &[
            "build",
            "--target-dir",
            reg_file.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(not_dir.status.code(), Some(2));
    assert_eq!(error_code(&not_dir), "target_dir.not_directory");

    // 6. Unsafe roots (`.`, `..`, `$XQUA_HOME/sub`) -> `target_dir.unsafe_root` (exit 2).
    for unsafe_path in [".", "..", home.join("sub").to_str().unwrap()] {
        let out = xqua(
            &home,
            &ws,
            &clean_cargo,
            &["build", "--target-dir", unsafe_path, "--json"],
        );
        assert_eq!(out.status.code(), Some(2), "{unsafe_path}");
        assert_eq!(error_code(&out), "target_dir.unsafe_root", "{unsafe_path}");
    }

    // 7. Session containment + gate isolation (ambient env + poisoned ~/.cargo/config.toml).
    let added = ok_json(
        &xqua(
            &home,
            &dir,
            &clean_cargo,
            &["repo", "add", ws.to_str().unwrap(), "--json"],
        ),
        "repo add",
    );
    let repo_id = added["data"]["repo_id"].as_str().unwrap().to_string();
    let xws = dir.join("xws");
    ok_json(
        &xqua(
            &home,
            &dir,
            &clean_cargo,
            &[
                "workspace",
                "init",
                xws.to_str().unwrap(),
                "--name",
                "td-ws",
                "--json",
            ],
        ),
        "ws init",
    );
    write_file(
        &xws.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"td-ws\"\n\
             members = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [sessions]\nlanding = \"gated\"\n\n\
             [gates]\nrequired = [\"ok_gate\"]\n\n\
             [[gates.checks]]\nname = \"ok_gate\"\nargv = [\"xqua\", \"build\"]\n\n\
             [[gates.checks]]\nname = \"escape_gate\"\nargv = [\"xqua\", \"build\", \"--target-dir\", \"../outside\"]\n"
        ),
    );
    let sess = ok_json(
        &xqua(
            &home,
            &xws,
            &clean_cargo,
            &[
                "session",
                "new",
                "--workspace",
                "td-ws",
                "--slug",
                "s1",
                "--json",
            ],
        ),
        "session new",
    );
    let sess_id = sess["data"]["id"].as_str().unwrap().to_string();
    let wt = PathBuf::from(sess["data"]["repos"][0]["worktree"].as_str().unwrap());
    ok_json(
        &xqua(
            &home,
            &wt,
            &clean_cargo,
            &["session", "open", &sess_id, "--json"],
        ),
        "session open",
    );

    // Session containment escape across build / bridge / exec / metadata.
    for cmd_args in [
        &["build", "--target-dir", "../outside", "--json"][..],
        &[
            "build",
            "--via",
            "cargo",
            "--target-dir",
            "../outside",
            "--json",
        ][..],
        &["exec", "--target-dir", "../outside", "--json"][..],
    ] {
        let esc = xqua(&home, &wt, &clean_cargo, cmd_args);
        assert_eq!(esc.status.code(), Some(2), "{cmd_args:?}");
        assert_eq!(
            error_code(&esc),
            "conformance.target_dir_outside_containment",
            "{cmd_args:?}"
        );
    }
    let meta_esc = command(&home, &wt, &clean_cargo)
        .env("CARGO_TARGET_DIR", outside.to_str().unwrap())
        .args(["metadata", "--no-deps", "--format-version", "1", "--json"])
        .output()
        .unwrap();
    assert_eq!(meta_esc.status.code(), Some(2));
    assert_eq!(
        error_code(&meta_esc),
        "conformance.target_dir_outside_containment"
    );

    // Gate isolation: poisoned `$CARGO_HOME/config.toml` + ambient `CARGO_TARGET_DIR`
    // and `CARGO_BUILD_TARGET_DIR` are completely ignored by `xqua run --gate`.
    let poisoned_cargo_home = dir.join("poisoned-cargo-home");
    write_file(
        &poisoned_cargo_home.join("config.toml"),
        "[build]\nrustc-wrapper = \"/bin/false\"\ntarget-dir = \"/tmp/poisoned\"\n",
    );
    let leak_dir = dir.join("leak");
    let gate_ok = ok_json(
        &command(&home, &wt, &poisoned_cargo_home)
            .env("CARGO_TARGET_DIR", &leak_dir)
            .env("CARGO_BUILD_TARGET_DIR", &leak_dir)
            .args([
                "run", "--in", &sess_id, "--gate", "ok_gate", "--json", "--", "xqua", "build",
            ])
            .output()
            .unwrap(),
        "isolated gate",
    );
    assert_eq!(gate_ok["data"]["exit"], 0);
    assert!(wt.join("target/debug/app").is_file());
    assert!(!leak_dir.exists());

    // Gate escaping `--target-dir ../outside` refuses BEFORE appending `run.requested`.
    let events_before = xqua(&home, &wt, &clean_cargo, &["events", "--json"]);
    let count_before = ok_json(&events_before, "events before")["data"]["events"]
        .as_array()
        .map_or(0, Vec::len);
    let esc_gate = xqua(
        &home,
        &wt,
        &clean_cargo,
        &[
            "run",
            "--in",
            &sess_id,
            "--gate",
            "escape_gate",
            "--json",
            "--",
            "xqua",
            "build",
            "--target-dir",
            "../outside",
        ],
    );
    assert_eq!(esc_gate.status.code(), Some(2));
    assert_eq!(
        error_code(&esc_gate),
        "conformance.target_dir_outside_containment"
    );
    let events_after = xqua(&home, &wt, &clean_cargo, &["events", "--json"]);
    let count_after = ok_json(&events_after, "events after")["data"]["events"]
        .as_array()
        .map_or(0, Vec::len);
    assert_eq!(
        count_before, count_after,
        "escaping gate must refuse before appending run.requested"
    );
}

#[test]
fn test_target_dir_two_fsync_warm_noop() {
    let dir = unique("td-noop-fsync");
    let home = dir.join("home");
    let clean_cargo = dir.join("clean-cargo");
    fs::create_dir_all(&clean_cargo).unwrap();
    write_file(
        &home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    );

    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        for (path, body) in [
            (
                "Cargo.toml",
                "[package]\nname = \"regdep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("src/lib.rs", "pub fn seven() -> u32 { 7 }\n"),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_path(format!("regdep-0.1.0/{path}")).unwrap();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, body.as_bytes()).unwrap();
        }
        builder.finish().unwrap();
    }
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&tar_bytes).unwrap();
    let krate = enc.finish().unwrap();
    let krate_sha = hex::encode(Sha256::digest(&krate));
    let server = RegistryServer::start(vec![
        RegistryEntry::new(
            format!("/{}", xqua_fetch::index::index_path("regdep")),
            format!(
                "{{\"name\":\"regdep\",\"vers\":\"0.1.0\",\"deps\":[],\"cksum\":\"{krate_sha}\",\"features\":{{}},\"yanked\":false}}\n"
            ),
        ),
        RegistryEntry::new("/crates/regdep/0.1.0/download", krate),
    ])
    .unwrap();
    let port = server.port();
    server.set_entry(RegistryEntry::new(
        "/config.json",
        format!("{{\"dl\":\"http://127.0.0.1:{port}/crates\"}}").into_bytes(),
    ));

    let ws = dir.join("ws");
    write_file(
        &ws.join("rust-toolchain.toml"),
        &discover_host_toolchain_toml(),
    );
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nregdep = \"=0.1.0\"\n",
    );
    write_file(
        &ws.join("src/main.rs"),
        "fn main() { println!(\"{}\", regdep::seven()); }\n",
    );
    let raw_lock = format!(
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"regdep\",\n]\n\n[[package]]\nname = \"regdep\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{krate_sha}\"\n"
    );
    let canonical = CargoLock::parse(raw_lock.as_bytes())
        .unwrap()
        .serialize()
        .unwrap();
    fs::write(ws.join("Cargo.lock"), canonical).unwrap();
    write_file(&ws.join(".gitignore"), "/target\n/xqua.lock\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    ok_json(
        &xqua(
            &home,
            &ws,
            &clean_cargo,
            &["fetch", "--registry", &server.url(), "--json"],
        ),
        "fetch",
    );

    let custom_td = dir.join("custom_td");
    let td_str = custom_td.to_str().unwrap();

    // Warm up caches across two settled builds, matching `perf_budget`.
    settle();
    ok_json(
        &xqua(
            &home,
            &ws,
            &clean_cargo,
            &["build", "--target-dir", td_str, "--json"],
        ),
        "cold custom build",
    );
    settle();
    ok_json(
        &xqua(
            &home,
            &ws,
            &clean_cargo,
            &["build", "--target-dir", td_str, "--json"],
        ),
        "second custom build",
    );
    let noop = ok_json(
        &xqua(
            &home,
            &ws,
            &clean_cargo,
            &["build", "--target-dir", td_str, "--json"],
        ),
        "warm noop custom build",
    );
    assert_eq!(noop["data"]["executed"], 0, "{noop}");
    assert_eq!(noop["data"]["io"]["fsyncs"], 2, "{noop}");
    assert_eq!(noop["data"]["io"]["dirs_read"], 1, "{noop}");
    drop(server);
}
