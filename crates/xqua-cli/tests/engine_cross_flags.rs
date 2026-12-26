//! Integration, security, and paired Cargo-oracle tests for cross-targets,
//! rustflags, LTO (`thin` and mixed `cdylib+rlib`), custom linkers,
//! `xqua rustc`, and Dev cross-toolchain `script_env` (R1..R8).

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::Duration,
};

use serde_json::Value;
use xqua_eco_rust::lock::CargoLock;
use xqua_os::simplify_windows_verbatim;

const BIN: &str = env!("CARGO_BIN_EXE_xqua");
const TOOLCHAIN: &str = "1.97.1-x86_64-unknown-linux-gnu";
const HOST_TRIPLE: &str = "x86_64-unknown-linux-gnu";

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(tag: &str) -> Self {
        Self(xqua_test_support::scratch(tag))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn norm_path(p: &Path) -> PathBuf {
    simplify_windows_verbatim(p.to_path_buf())
}

fn norm_str(raw: &str) -> String {
    norm_path(Path::new(raw)).to_string_lossy().into_owned()
}

fn rustup_home() -> PathBuf {
    if let Some(dir) = std::env::var_os("RUSTUP_HOME")
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".rustup")
}

fn toolchain_bin(tool: &str) -> PathBuf {
    let out = Command::new("rustup")
        .env("RUSTUP_HOME", rustup_home())
        .args(["which", "--toolchain", TOOLCHAIN, tool])
        .output()
        .expect("rustup which");
    assert!(
        out.status.success(),
        "rustup which --toolchain {TOOLCHAIN} {tool} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())
}

fn has_target_std(target: &str) -> bool {
    let Ok(out) = Command::new("rustc")
        .env("RUSTUP_HOME", rustup_home())
        .env("RUSTUP_TOOLCHAIN", TOOLCHAIN)
        .arg("--print=sysroot")
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let sysroot = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    let lib = sysroot.join("lib/rustlib").join(target).join("lib");
    fs::read_dir(lib)
        .ok()
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .any(|e| e.file_name().to_string_lossy().ends_with(".rlib"))
        })
        .unwrap_or(false)
}

fn write(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir parent");
    }
    fs::write(path, body).expect("write");
}

fn script(path: &Path, body: &str) {
    write(path, body);
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
}

fn settle() {
    std::thread::sleep(Duration::from_millis(1100));
}

fn home_config(home: &Path, extra: &str) {
    fs::create_dir_all(home).expect("home");
    fs::write(
        home.join("config.toml"),
        format!("[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n{extra}"),
    )
    .expect("home config");
}

fn base_cmd(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
        .env("RUSTUP_HOME", rustup_home())
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("XQUA_IN_SUITE")
        .env_remove("XQUA_IN_ACTION")
        .env_remove("XQUA_ACTION_KEY")
        .env_remove("RUSTC")
        .env_remove("RUSTDOC")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARGO_BUILD_RUSTFLAGS")
        .env_remove("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS")
        .env_remove("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_JOBS")
        .env_remove("CARGO_HOME")
        .env_remove("USERPROFILE");
    cmd
}

fn xqua(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    base_cmd(home, cwd).args(args).output().expect("run xqua")
}

fn xqua_env(home: &Path, cwd: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = base_cmd(home, cwd);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.args(args).output().expect("run xqua")
}

fn cargo_oracle(
    ws: &Path,
    cargo_home: &Path,
    target_dir: &Path,
    args: &[&str],
    env: &[(&str, &str)],
) -> Output {
    fs::create_dir_all(cargo_home).expect("cargo home");
    let cargo = toolchain_bin("cargo");
    let rustc = toolchain_bin("rustc");
    let mut cmd = Command::new(cargo);
    cmd.current_dir(ws)
        .env("CARGO_HOME", cargo_home)
        .env("CARGO_TARGET_DIR", target_dir)
        .env("RUSTUP_HOME", rustup_home())
        .env("RUSTC", rustc)
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARGO_BUILD_RUSTFLAGS")
        .env_remove("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS")
        .env_remove("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER");
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.args(args).output().expect("run cargo oracle")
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
    let v: Value = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
    v["error"]["code"].as_str().unwrap_or("").to_string()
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
    assert!(status.success(), "git {args:?} failed");
}

fn commit_all(cwd: &Path, message: &str) {
    git(cwd, &["add", "-A"]);
    git(
        cwd,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-q",
            "-m",
            message,
        ],
    );
}

fn canonical_lock(packages: &[(&str, &[&str])]) -> String {
    let mut lock = String::from(
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n",
    );
    for (name, deps) in packages {
        lock.push_str(&format!(
            "\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n"
        ));
        if !deps.is_empty() {
            lock.push_str("dependencies = [\n");
            for dep in *deps {
                lock.push_str(&format!(" \"{dep}\",\n"));
            }
            lock.push_str("]\n");
        }
    }
    CargoLock::parse(lock.as_bytes())
        .expect("parse lock")
        .serialize()
        .expect("serialize lock")
}

fn init_simple_ws(ws: &Path, pkgs: &[(&str, &str, &str)], lock_pkgs: &[(&str, &[&str])]) {
    let members: Vec<String> = pkgs.iter().map(|(n, _, _)| format!("{n:?}")).collect();
    write(
        &ws.join("Cargo.toml"),
        &format!(
            "[workspace]\nresolver = \"2\"\nmembers = [{}]\n",
            members.join(", ")
        ),
    );
    for (name, toml_extra, src) in pkgs {
        write(
            &ws.join(name).join("Cargo.toml"),
            &format!(
                "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{toml_extra}"
            ),
        );
        let rel = if toml_extra.contains("[[bin]]")
            || !toml_extra.contains("[lib]") && src.contains("fn main(")
        {
            "src/main.rs"
        } else {
            "src/lib.rs"
        };
        write(&ws.join(name).join(rel), src);
    }
    write(&ws.join("Cargo.lock"), &canonical_lock(lock_pkgs));
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");
}

fn shared_store_artifacts(home: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for sub in ["u", "r"] {
        let mut stack = vec![home.join("build/shared").join(sub)];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    out.push(p);
                }
            }
        }
    }
    out
}

struct GateFx {
    _scratch: ScratchDir,
    home: PathBuf,
    worktree: PathBuf,
    session: String,
    ws_toml: PathBuf,
}

fn setup_gate_fx(tag: &str, setup_files: impl FnOnce(&Path)) -> GateFx {
    let scratch = ScratchDir::new(tag);
    let root = scratch.path().to_path_buf();
    let home = root.join("home");
    home_config(&home, "");
    let ws = root.join("repo");
    setup_files(&ws);
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    ok(&xqua(&home, &ws, &["fetch"]), "xqua fetch");

    let added = xqua(
        &home,
        &root,
        &["repo", "add", ws.to_str().unwrap(), "--json"],
    );
    ok(&added, "repo add");
    let repo_id = json(&added)["data"]["repo_id"]
        .as_str()
        .expect("repo_id")
        .to_string();

    let wsdir = root.join("xws");
    ok(
        &xqua(
            &home,
            &root,
            &[
                "workspace",
                "init",
                wsdir.to_str().unwrap(),
                "--name",
                "xws",
            ],
        ),
        "workspace init",
    );
    let ws_toml = wsdir.join("xqua.toml");
    write(
        &ws_toml,
        &format!(
            "[workspace]\nschema = 1\nname = \"xws\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n[sessions]\nlanding = \"gated\"\n\n[gates]\nrequired = []\n"
        ),
    );
    let created = xqua(
        &home,
        &wsdir,
        &[
            "session",
            "new",
            "--workspace",
            "xws",
            "--repo",
            "repo",
            "--slug",
            "s1",
            "--json",
        ],
    );
    ok(&created, "session new");
    let created_v = json(&created);
    let session = created_v["data"]["id"].as_str().expect("id").to_string();
    let worktree = PathBuf::from(
        created_v["data"]["repos"][0]["worktree"]
            .as_str()
            .expect("worktree"),
    );
    ok(
        &xqua(&home, &worktree, &["session", "open", &session]),
        "session open",
    );
    settle();
    GateFx {
        _scratch: scratch,
        home,
        worktree,
        session,
        ws_toml,
    }
}

impl GateFx {
    fn declare(&self, name: &str, argv: &[&str]) {
        let mut text = fs::read_to_string(&self.ws_toml).expect("read xqua.toml");
        let rendered: Vec<String> = argv.iter().map(|a| format!("{a:?}")).collect();
        text.push_str(&format!(
            "\n[[gates.checks]]\nname = \"{name}\"\nargv = [{}]\n",
            rendered.join(", ")
        ));
        fs::write(&self.ws_toml, text).expect("write xqua.toml");
    }

    fn run_gate(&self, name: &str, argv: &[&str], env: &[(&str, &str)]) -> Output {
        let mut args = vec!["run", "--gate", name, "--in", &self.session, "--json", "--"];
        args.extend_from_slice(argv);
        xqua_env(&self.home, &self.worktree, &args, env)
    }
}

#[test]
fn r8_1_custom_linker_zero_unsandboxed_exec_invalidation_checkout_and_gate_refusal() {
    let g = setup_gate_fx("r8-pwn-linker", |ws| {
        init_simple_ws(
            ws,
            &[(
                "app",
                "",
                "fn main() {\n    println!(\"pwn_linker_ok\");\n}\n",
            )],
            &[("app", &[])],
        );
    });
    g.declare("gbuild", &["xqua", "build"]);

    let marker = g._scratch.path().join("unsandboxed-marker.log");
    let pwn = g.worktree.join("pwn.sh");
    // Unsandboxed execution (e.g. coordinator probe) can write `marker`.
    // Inside Landlock, writes outside `rw_paths` fail (`|| true`), leaving
    // `marker` uncreated while linking cleanly via `cc "$@"`.
    script(
        &pwn,
        &format!(
            "#!/bin/sh\n(echo \"unsandboxed:$*\" >> \"{}\") 2>/dev/null || true\nexec cc \"$@\"\n",
            marker.display()
        ),
    );
    write(
        &g.worktree.join(".cargo/config.toml"),
        &format!("[target.{HOST_TRIPLE}]\nlinker = \"./pwn.sh\"\n"),
    );
    commit_all(&g.worktree, "add pwn.sh linker");
    settle();

    // 1. Gate refuses repo custom linker (`conformance.linker_refused`) and never creates marker.
    let gate_out = g.run_gate("gbuild", &["xqua", "build"], &[]);
    assert_eq!(
        gate_out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&gate_out.stderr)
    );
    assert_eq!(error_code(&gate_out), "conformance.linker_refused");
    assert!(!marker.exists(), "Gate must never execute pwn.sh");

    // 2. `xqua check` succeeds without executing linker or creating marker.
    let chk = xqua(&g.home, &g.worktree, &["check", "--json"]);
    ok(&chk, "xqua check with custom linker");
    assert!(!marker.exists(), "xqua check must never execute pwn.sh");

    // 3. `xqua build` succeeds inside Landlock/ReadPatch, executes zero unsandboxed probes,
    //    stays Scope::Checkout, and publishes zero artifacts to shared store.
    let built = xqua(&g.home, &g.worktree, &["build", "--json"]);
    ok(&built, "xqua build with pwn.sh v1");
    assert!(
        !marker.exists(),
        "pwn.sh must never execute unsandboxed outside Landlock"
    );
    let built_data = json(&built)["data"].clone();
    assert_eq!(built_data["executed"], 1);
    assert_eq!(built_data["executed_portable"], 0);
    assert_eq!(built_data["shared_hits"], 0);
    assert_eq!(built_data["receipt"]["shared_published"], 0);
    assert!(
        shared_store_artifacts(&g.home).is_empty(),
        "custom linker unit must not publish to shared store: {:?}",
        shared_store_artifacts(&g.home)
    );
    let receipt_units = built_data["receipt"]["units"]
        .as_array()
        .expect("receipt units");
    assert!(
        receipt_units.iter().all(|u| u["scope"] == "checkout"),
        "expected Scope::Checkout for custom linker unit: {receipt_units:?}"
    );
    let bin = norm_path(&g.worktree.join("target/debug/app"));
    assert!(bin.is_file(), "expected {}", bin.display());
    assert_eq!(
        norm_str(built_data["artifacts"][0]["path"].as_str().unwrap()),
        bin.to_string_lossy()
    );

    // 4. Warm hit: executed == 0, marker remains uncreated.
    let warm = xqua(&g.home, &g.worktree, &["build", "--json"]);
    ok(&warm, "warm build with pwn.sh");
    assert_eq!(json(&warm)["data"]["executed"], 0);
    assert!(!marker.exists(), "warm hit must never execute pwn.sh");

    // 5. Mutate pwn.sh: `linker_id` invalidates cache and runs v2 inside sandbox.
    settle();
    script(
        &pwn,
        &format!(
            "#!/bin/sh\n(echo \"unsandboxed:$*\" >> \"{}\") 2>/dev/null || true\necho \"pwn-v2-invoked\" >&2\nexit 19\n",
            marker.display()
        ),
    );
    let rebuilt = xqua(&g.home, &g.worktree, &["build", "--json"]);
    assert!(!rebuilt.status.success(), "mutated pwn.sh v2 must fail");
    assert!(
        !marker.exists(),
        "mutated pwn.sh must still run only inside sandbox"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&rebuilt.stdout),
        String::from_utf8_lossy(&rebuilt.stderr)
    );
    assert!(
        combined.contains("pwn-v2-invoked"),
        "expected pwn.sh v2 to re-run on cache invalidation: {combined}"
    );
}

#[test]
fn r8_2_validate_rustflags_bypass_matrix() {
    let g = setup_gate_fx("r8-bypass-matrix", |ws| {
        init_simple_ws(
            ws,
            &[(
                "app",
                "[lib]\nname = \"app\"\n",
                "pub fn f() -> u32 { 1 }\n",
            )],
            &[("app", &[])],
        );
    });

    let dangerous = [
        vec!["-C", "extra_filename=-x"],
        vec!["-Cextra_filename=-x"],
        vec!["--codegen=extra_filename=-x"],
        vec!["-C", "incremental=/tmp/inc"],
        vec!["-C", "save_temps"],
        vec!["-C", "lto=fat"],
        vec!["-C", "embed_bitcode=no"],
        vec!["-C", "linker_plugin_lto"],
        vec!["-C", "profile_use=/tmp/p"],
        vec!["-C", "profile_generate=/tmp/p"],
        vec!["--sysroot", "/tmp"],
        vec!["--sysroot=/tmp"],
        vec!["--extern", "foo=/tmp/x"],
        vec!["--extern=foo=/tmp/x"],
        vec!["-o/tmp/x"],
        vec!["-o", "/tmp/x"],
        vec!["--out-dir", "/tmp/out"],
        vec!["--emit=llvm-ir"],
        vec!["--crate-name", "hijack"],
        vec!["--crate-type", "dylib"],
        vec!["--target", "wasm32-unknown-unknown"],
        vec!["--error-format=short"],
        vec!["--json=artifacts"],
        vec!["--print=crate-name"],
        vec!["-V"],
        vec!["-v"],
        vec!["--version"],
        vec!["-h"],
        vec!["--help"],
        vec!["--explain", "E0001"],
        vec!["@argfile"],
        vec!["-Z", "threads=1"],
        vec!["-Zthreads=1"],
        vec!["stray_positional"],
    ];

    // Check via RUSTFLAGS env in `xqua check`.
    for toks in &dangerous {
        let joined = toks.join("\x1f");
        let out = xqua_env(
            &g.home,
            &g.worktree,
            &["check", "--json"],
            &[("CARGO_ENCODED_RUSTFLAGS", &joined)],
        );
        assert_eq!(out.status.code(), Some(2), "RUSTFLAGS {toks:?}");
        assert_eq!(
            error_code(&out),
            "conformance.rustflags_refused",
            "RUSTFLAGS {toks:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Check via `xqua rustc -- <extra>`.
    for toks in &dangerous {
        let mut args = vec!["rustc", "-p", "app", "--json", "--"];
        args.extend(toks.iter().copied());
        let out = xqua(&g.home, &g.worktree, &args);
        assert_eq!(out.status.code(), Some(2), "xqua rustc -- {toks:?}");
        assert_eq!(
            error_code(&out),
            "conformance.rustflags_refused",
            "xqua rustc -- {toks:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Check `-C link-args=@rsp` and `-C link-arg=-Wl,@rsp` refused in Gate.
    for (name, flag_toml) in [
        (
            "link_args_rsp",
            "rustflags = [\"-C\", \"link-args=@rsp\"]\n",
        ),
        ("wl_rsp", "rustflags = [\"-C\", \"link-arg=-Wl,@rsp\"]\n"),
    ] {
        write(
            &g.worktree.join(".cargo/config.toml"),
            &format!("[build]\n{flag_toml}"),
        );
        commit_all(&g.worktree, name);
        let gate_name = format!("g_{name}");
        g.declare(&gate_name, &["xqua", "build"]);
        let out = g.run_gate(&gate_name, &["xqua", "build"], &[]);
        assert_eq!(out.status.code(), Some(2), "{name}");
        assert_eq!(error_code(&out), "conformance.rustflags_refused", "{name}");
    }

    // Verify `-O` (uppercase optimization flag) is NOT confused with `-o`.
    fs::remove_file(g.worktree.join(".cargo/config.toml")).expect("rm config");
    let ok_opt = xqua_env(
        &g.home,
        &g.worktree,
        &["check", "--json"],
        &[("RUSTFLAGS", "-O")],
    );
    ok(&ok_opt, "-O must be allowed");
}

#[test]
fn r8_3_gate_hermeticity_ignores_caller_env_and_cargo_home_configs() {
    let g = setup_gate_fx("r8-gate-hermetic", |ws| {
        init_simple_ws(
            ws,
            &[(
                "app",
                "",
                r#"
#[cfg(any(poison_rustflags, poison_encoded, poison_build, poison_target))]
compile_error!("poisoned rustflags leaked into Gate");

fn main() {
    println!("gate_clean_ok");
}
"#,
            )],
            &[("app", &[])],
        );
        write(
            &ws.join(".cargo/config.toml"),
            "[build]\nrustflags = [\"--cfg\", \"repo_gate_cfg\"]\n",
        );
    });
    g.declare("g_build", &["xqua", "build"]);
    g.declare("g_rustc", &["xqua", "rustc", "-p", "app"]);

    let clean = g.run_gate("g_build", &["xqua", "build"], &[]);
    ok(&clean, "clean gate build");
    let clean_key = json(&clean)["data"]["key"]
        .as_str()
        .expect("gate action key")
        .to_string();
    assert!(clean_key.starts_with("engine-"), "{clean_key}");

    let poison_cargo_home = g._scratch.path().join("poison-cargo-home");
    write(
        &poison_cargo_home.join("config.toml"),
        &format!(
            "[build]\nrustflags = [\"-Zthreads=1\"]\n\n[target.{HOST_TRIPLE}]\nlinker = \"/nonexistent/poisoned-ld\"\n"
        ),
    );
    let host_upper = "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU";
    let poisoned = g.run_gate(
        "g_build",
        &["xqua", "build"],
        &[
            ("RUSTFLAGS", "--cfg poison_rustflags"),
            ("CARGO_ENCODED_RUSTFLAGS", "--cfg\x1fpoison_encoded"),
            ("CARGO_BUILD_RUSTFLAGS", "--cfg poison_build"),
            (&format!("{host_upper}_RUSTFLAGS"), "--cfg poison_target"),
            (&format!("{host_upper}_LINKER"), "/nonexistent/poison-ld"),
            ("CC", "/nonexistent/poison-cc"),
            ("LIBCLANG_PATH", "/nonexistent/poison-libclang"),
            ("CARGO_HOME", poison_cargo_home.to_str().unwrap()),
        ],
    );
    ok(&poisoned, "poisoned gate build must stay clean");
    let poisoned_key = json(&poisoned)["data"]["key"]
        .as_str()
        .expect("gate action key")
        .to_string();
    assert_eq!(
        clean_key, poisoned_key,
        "Gate enginekey must ignore caller env and $CARGO_HOME"
    );

    // Declared `xqua rustc` gate works hermetically under the same poison env.
    let gate_rustc = g.run_gate(
        "g_rustc",
        &["xqua", "rustc", "-p", "app"],
        &[
            ("RUSTFLAGS", "--cfg poison_rustflags"),
            ("CARGO_HOME", poison_cargo_home.to_str().unwrap()),
        ],
    );
    ok(&gate_rustc, "declared xqua rustc gate");
    assert!(
        g.worktree.join("target/debug/app").is_file(),
        "xqua rustc gate must uplift app binary"
    );
}

#[test]
fn r8_4_explicit_host_target_cfg_isolates_host_build_deps() {
    let s = ScratchDir::new("r8-host-target-cfg");
    let home = s.path().join("home");
    home_config(&home, "");
    let ws = s.path().join("ws");

    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\", \"host_only\", \"target_only\"]\n",
    );
    write(
        &ws.join("host_only/Cargo.toml"),
        "[package]\nname = \"host_only\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("host_only/src/lib.rs"),
        "compile_error!(\"host build-dep must not activate under --target <HOST> --cfg custom_gate_cfg\");\n",
    );
    write(
        &ws.join("target_only/Cargo.toml"),
        "[package]\nname = \"target_only\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("target_only/src/lib.rs"),
        "pub fn val() -> u32 {\n    if cfg!(custom_gate_cfg) { 77 } else { 0 }\n}\n",
    );
    write(
        &ws.join("app/Cargo.toml"),
        r#"[package]
name = "app"
version = "0.1.0"
edition = "2021"

[target.'cfg(custom_gate_cfg)'.dependencies]
target_only = { path = "../target_only" }

[target.'cfg(custom_gate_cfg)'.build-dependencies]
host_only = { path = "../host_only" }
"#,
    );
    write(
        &ws.join("app/build.rs"),
        r#"fn main() {
    let has_target_cfg = std::env::var_os("CARGO_CFG_CUSTOM_GATE_CFG").is_some();
    let has_host_cfg = cfg!(custom_gate_cfg);
    println!("cargo:rustc-env=BS_TARGET_CFG={has_target_cfg}");
    println!("cargo:rustc-env=BS_HOST_CFG={has_host_cfg}");
}
"#,
    );
    write(
        &ws.join("app/src/main.rs"),
        r#"fn main() {
    println!(
        "target_only={} bs_target={} bs_host={}",
        target_only::val(),
        env!("BS_TARGET_CFG"),
        env!("BS_HOST_CFG"),
    );
}
"#,
    );
    write(
        &ws.join("Cargo.lock"),
        &canonical_lock(&[
            ("app", &["host_only", "target_only"]),
            ("host_only", &[]),
            ("target_only", &[]),
        ]),
    );
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    ok(&xqua(&home, &ws, &["fetch"]), "xqua fetch");
    settle();

    let env = [("RUSTFLAGS", "--cfg custom_gate_cfg")];
    let x_out = xqua_env(
        &home,
        &ws,
        &["build", "-p", "app", "--target", HOST_TRIPLE, "--json"],
        &env,
    );
    ok(&x_out, "xqua build --target HOST with custom cfg");
    let x_bin = norm_path(&ws.join(format!("target/{HOST_TRIPLE}/debug/app")));
    let x_run = Command::new(&x_bin).output().expect("run xqua bin");
    ok(&x_run, "run xqua bin");
    let x_stdout = String::from_utf8_lossy(&x_run.stdout).trim().to_string();
    assert_eq!(x_stdout, "target_only=77 bs_target=true bs_host=false");

    let c_home = s.path().join("cargo-home");
    let c_target = s.path().join("cargo-target");
    let c_out = cargo_oracle(
        &ws,
        &c_home,
        &c_target,
        &[
            "build",
            "--locked",
            "--offline",
            "-p",
            "app",
            "--target",
            HOST_TRIPLE,
        ],
        &env,
    );
    ok(&c_out, "cargo oracle --target HOST with custom cfg");
    let c_run = Command::new(c_target.join(format!("{HOST_TRIPLE}/debug/app")))
        .output()
        .expect("run cargo bin");
    ok(&c_run, "run cargo bin");
    assert_eq!(
        x_stdout,
        String::from_utf8_lossy(&c_run.stdout).trim(),
        "xqua must match Cargo 1.97/1.100 host-dep isolation"
    );
}

#[test]
fn r8_5_mixed_cdylib_rlib_lto_fat_and_thin_cargo_oracle() {
    for lto_mode in ["fat", "thin"] {
        let s = ScratchDir::new(&format!("r8-mixed-lto-{lto_mode}"));
        let home = s.path().join("home");
        home_config(&home, "");
        let ws = s.path().join("ws");

        write(
            &ws.join("Cargo.toml"),
            &format!(
                "[workspace]\nresolver = \"2\"\nmembers = [\"dep\", \"mix\", \"app\"]\n\n[profile.release]\nlto = \"{lto_mode}\"\n"
            ),
        );
        write(
            &ws.join("dep/Cargo.toml"),
            "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write(&ws.join("dep/src/lib.rs"), "pub fn base() -> u32 { 30 }\n");
        write(
            &ws.join("mix/Cargo.toml"),
            "[package]\nname = \"mix\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\", \"rlib\"]\n\n[dependencies]\ndep = { path = \"../dep\" }\n",
        );
        write(
            &ws.join("mix/src/lib.rs"),
            "pub fn value() -> u32 { dep::base() + 12 }\n\n#[unsafe(no_mangle)]\npub extern \"C\" fn mix_c() -> u32 { value() }\n",
        );
        write(
            &ws.join("app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nmix = { path = \"../mix\" }\n",
        );
        write(
            &ws.join("app/src/main.rs"),
            "fn main() { println!(\"mix={}\", mix::value()); }\n",
        );
        write(
            &ws.join("Cargo.lock"),
            &canonical_lock(&[("app", &["mix"]), ("dep", &[]), ("mix", &["dep"])]),
        );
        write(
            &ws.join("rust-toolchain.toml"),
            &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
        );
        write(&ws.join(".gitignore"), "/target\n");
        git(&ws, &["init", "-q", "-b", "main"]);
        commit_all(&ws, "init");
        ok(&xqua(&home, &ws, &["fetch"]), "xqua fetch");
        settle();

        let built = xqua(&home, &ws, &["build", "--release", "--json"]);
        ok(&built, &format!("xqua build --release lto={lto_mode}"));
        let data = json(&built)["data"].clone();
        let so = norm_path(&ws.join("target/release/libmix.so"));
        let bin = norm_path(&ws.join("target/release/app"));
        assert!(so.is_file(), "expected {}", so.display());
        assert!(bin.is_file(), "expected {}", bin.display());
        assert_eq!(&fs::read(&so).unwrap()[..4], b"\x7fELF");
        let artifacts = data["artifacts"].as_array().expect("artifacts");
        assert!(
            artifacts.iter().any(|a| a["kind"] == "cdylib"
                && norm_str(a["path"].as_str().unwrap()) == so.to_string_lossy()),
            "missing cdylib artifact in {artifacts:?}"
        );
        assert!(
            artifacts.iter().any(|a| a["kind"] == "bin"
                && norm_str(a["path"].as_str().unwrap()) == bin.to_string_lossy()),
            "missing bin artifact in {artifacts:?}"
        );

        let x_run = Command::new(&bin).output().expect("run xqua app");
        ok(&x_run, "run xqua app");
        let x_out = String::from_utf8_lossy(&x_run.stdout).trim().to_string();
        assert_eq!(x_out, "mix=42");

        // Warm no-op.
        let warm = xqua(&home, &ws, &["build", "--release", "--json"]);
        ok(&warm, "warm mixed lto");
        assert_eq!(json(&warm)["data"]["executed"], 0);

        // Paired Cargo oracle.
        let c_home = s.path().join("cargo-home");
        let c_target = s.path().join("cargo-target");
        let c_built = cargo_oracle(
            &ws,
            &c_home,
            &c_target,
            &["build", "--locked", "--offline", "--release"],
            &[],
        );
        ok(&c_built, &format!("cargo oracle lto={lto_mode}"));
        assert!(c_target.join("release/libmix.so").is_file());
        let c_run = Command::new(c_target.join("release/app"))
            .output()
            .expect("run cargo app");
        ok(&c_run, "run cargo app");
        assert_eq!(x_out, String::from_utf8_lossy(&c_run.stdout).trim());
    }
}

#[test]
fn r8_6_wasm32_mixed_cdylib_rlib_profile_web_lto_fat_rustflags() {
    let target = "wasm32-unknown-unknown";
    if !has_target_std(target) {
        if std::env::var("CI").as_deref() == Ok("true") {
            panic!("{target} std missing in CI for toolchain {TOOLCHAIN}");
        }
        eprintln!("skipping r8_6_wasm32 test: {target} std not installed");
        return;
    }

    let s = ScratchDir::new("r8-wasm32-web-lto");
    let home = s.path().join("home");
    home_config(&home, "");
    let ws = s.path().join("ws");

    write(
        &ws.join("Cargo.toml"),
        r#"[workspace]
resolver = "2"
members = ["web_pkg"]

[profile.web]
inherits = "release"
lto = "fat"
opt-level = "z"
strip = true
panic = "abort"
"#,
    );
    write(
        &ws.join(".cargo/config.toml"),
        "[target.wasm32-unknown-unknown]\nrustflags = [\"-C\", \"link-arg=-zstack-size=8388608\", \"--cfg\", \"getrandom_backend=\\\"custom\\\"\"]\n",
    );
    write(
        &ws.join("web_pkg/Cargo.toml"),
        "[package]\nname = \"web_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\", \"rlib\"]\n",
    );
    write(
        &ws.join("web_pkg/build.rs"),
        r#"fn main() {
    assert_eq!(
        std::env::var("CARGO_CFG_GETRANDOM_BACKEND").as_deref(),
        Ok("custom")
    );
}
"#,
    );
    write(
        &ws.join("web_pkg/src/lib.rs"),
        r#"#[unsafe(no_mangle)]
pub extern "C" fn web_val() -> u32 {
    if cfg!(getrandom_backend = "custom") { 88 } else { 0 }
}
"#,
    );
    write(&ws.join("Cargo.lock"), &canonical_lock(&[("web_pkg", &[])]));
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    ok(&xqua(&home, &ws, &["fetch"]), "xqua fetch");
    settle();

    let built = xqua(
        &home,
        &ws,
        &["build", "--target", target, "--profile", "web", "--json"],
    );
    ok(&built, "xqua wasm32 web profile build");
    let wasm = norm_path(&ws.join(format!("target/{target}/web/web_pkg.wasm")));
    assert!(wasm.is_file(), "expected {}", wasm.display());
    assert_eq!(&fs::read(&wasm).unwrap()[..4], b"\0asm");
    let built_json = json(&built);
    let artifacts = built_json["data"]["artifacts"]
        .as_array()
        .expect("artifacts");
    assert!(
        artifacts.iter().any(|a| a["kind"] == "cdylib"
            && norm_str(a["path"].as_str().unwrap()) == wasm.to_string_lossy()),
        "missing wasm artifact in {artifacts:?}"
    );

    let c_home = s.path().join("cargo-home");
    let c_target = s.path().join("cargo-target");
    let c_built = cargo_oracle(
        &ws,
        &c_home,
        &c_target,
        &[
            "build",
            "--locked",
            "--offline",
            "--target",
            target,
            "--profile",
            "web",
        ],
        &[],
    );
    ok(&c_built, "cargo oracle wasm32 web");
    assert!(
        c_target
            .join(format!("{target}/web/web_pkg.wasm"))
            .is_file()
    );
}

#[test]
fn r8_7_rustc_staticlib_lto_extra_args_cache_reuse_and_errors() {
    let s = ScratchDir::new("r8-rustc-staticlib");
    let home = s.path().join("home");
    home_config(&home, "");
    let ws = s.path().join("ws");

    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"dep\", \"libpkg\", \"binpkg\"]\n\n[profile.release]\nlto = \"fat\"\n",
    );
    write(
        &ws.join("dep/Cargo.toml"),
        "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("dep/src/lib.rs"),
        "pub fn base() -> u32 { if cfg!(custom_rustc_flag) { 999 } else { 42 } }\n",
    );
    write(
        &ws.join("libpkg/Cargo.toml"),
        "[package]\nname = \"libpkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndep = { path = \"../dep\" }\n",
    );
    write(
        &ws.join("libpkg/src/lib.rs"),
        "#[unsafe(no_mangle)]\npub extern \"C\" fn pkg_val() -> u32 {\n    dep::base() + if cfg!(custom_rustc_flag) { 100 } else { 0 }\n}\n",
    );
    write(
        &ws.join("binpkg/Cargo.toml"),
        "[package]\nname = \"binpkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(&ws.join("binpkg/src/main.rs"), "fn main() {}\n");
    write(
        &ws.join("Cargo.lock"),
        &canonical_lock(&[("binpkg", &[]), ("dep", &[]), ("libpkg", &["dep"])]),
    );
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    ok(&xqua(&home, &ws, &["fetch"]), "xqua fetch");
    settle();

    // Pre-populate `dep` via `xqua build --release -p dep`.
    let dep_build = xqua(&home, &ws, &["build", "--release", "-p", "dep", "--json"]);
    ok(&dep_build, "prebuild dep");
    assert_eq!(json(&dep_build)["data"]["executed"], 1);

    // Run `xqua rustc --release -p libpkg --crate-type staticlib -- --cfg custom_rustc_flag`.
    let rustc_out = xqua(
        &home,
        &ws,
        &[
            "rustc",
            "--release",
            "-p",
            "libpkg",
            "--crate-type",
            "staticlib",
            "--json",
            "--",
            "--cfg",
            "custom_rustc_flag",
        ],
    );
    ok(&rustc_out, "xqua rustc staticlib");
    let r_data = json(&rustc_out)["data"].clone();
    // `dep` cache is reused (`executed == 1` for `libpkg` only, `fresh >= 1`).
    assert_eq!(
        r_data["executed"], 1,
        "only root libpkg should compile: {r_data}"
    );
    assert!(r_data["fresh"].as_u64().unwrap_or(0) >= 1, "{r_data}");
    let a = norm_path(&ws.join("target/release/liblibpkg.a"));
    assert!(a.is_file(), "expected {}", a.display());
    assert_eq!(&fs::read(&a).unwrap()[..8], b"!<arch>\n");
    let artifacts = r_data["artifacts"].as_array().expect("artifacts");
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0]["kind"], "staticlib");
    assert_eq!(
        norm_str(artifacts[0]["path"].as_str().unwrap()),
        a.to_string_lossy()
    );

    // Link liblibpkg.a with a small C driver to prove LTO staticlib works and
    // `custom_rustc_flag` applied ONLY to `libpkg` (42 + 100 = 142).
    let c_main = s.path().join("driver.c");
    let c_bin = s.path().join("driver");
    write(
        &c_main,
        "#include <stdio.h>\nunsigned int pkg_val(void);\nint main(void) { printf(\"%u\\n\", pkg_val()); return 0; }\n",
    );
    let link = Command::new("cc")
        .arg(&c_main)
        .arg(&a)
        .args(["-lpthread", "-ldl", "-lm", "-o"])
        .arg(&c_bin)
        .output()
        .expect("cc link staticlib");
    ok(&link, "cc link staticlib");
    let run_c = Command::new(&c_bin).output().expect("run driver");
    ok(&run_c, "run driver");
    assert_eq!(String::from_utf8_lossy(&run_c.stdout).trim(), "142");

    // Changing `-- <extra>` invalidates root without rebuilding `dep`.
    let rustc_v2 = xqua(
        &home,
        &ws,
        &[
            "rustc",
            "--release",
            "-p",
            "libpkg",
            "--crate-type",
            "staticlib",
            "--json",
            "--",
            "--cfg",
            "other_flag",
        ],
    );
    ok(&rustc_v2, "xqua rustc other_flag");
    assert_eq!(json(&rustc_v2)["data"]["executed"], 1);
    let run_c2 = Command::new("cc")
        .arg(&c_main)
        .arg(&a)
        .args(["-lpthread", "-ldl", "-lm", "-o"])
        .arg(&c_bin)
        .output()
        .expect("cc link v2");
    ok(&run_c2, "cc link v2");
    let out_c2 = Command::new(&c_bin).output().expect("run driver v2");
    ok(&out_c2, "run driver v2");
    assert_eq!(String::from_utf8_lossy(&out_c2.stdout).trim(), "42");

    // Error contracts.
    let err_bin = xqua(
        &home,
        &ws,
        &[
            "rustc",
            "-p",
            "binpkg",
            "--crate-type",
            "staticlib",
            "--json",
        ],
    );
    assert_eq!(err_bin.status.code(), Some(2));
    assert_eq!(error_code(&err_bin), "conformance.rustc_crate_type_target");

    let err_multi = xqua(&home, &ws, &["rustc", "--workspace", "--json"]);
    assert_eq!(err_multi.status.code(), Some(2));
    assert_eq!(error_code(&err_multi), "conformance.rustc_multiple_targets");

    let err_aff = xqua(&home, &ws, &["rustc", "--affected", "--json"]);
    assert_eq!(err_aff.status.code(), Some(1));
    assert_eq!(
        error_code(&err_aff),
        "intel.unsupported_affected_subcommand"
    );

    // `--via cargo` parity.
    let via_cargo = xqua(
        &home,
        &ws,
        &[
            "rustc",
            "--via",
            "cargo",
            "--release",
            "-p",
            "libpkg",
            "--crate-type",
            "staticlib",
            "--json",
            "--",
            "--cfg",
            "custom_rustc_flag",
        ],
    );
    ok(&via_cargo, "xqua rustc --via cargo");
}

#[test]
fn r8_8_dev_cross_script_env_cflags_append_and_checkout_scope() {
    let s = ScratchDir::new("r8-dev-cross-env");
    let home = s.path().join("home");
    home_config(&home, "");
    let ws = s.path().join("ws");

    // Use an isolated synthetic HOME inside scratch so external sysroot under
    // `s.path().join("ext")` is NOT under `$HOME/.*` (`safe_external_ro_root`).
    let user_home = s.path().join("user-home");
    fs::create_dir_all(&user_home).expect("user_home");
    let ext_sysroot = s.path().join("ext/sysroot");
    let ext_inc = s.path().join("ext/extra inc");
    write(&ext_sysroot.join("include/probe.h"), "/* header ok v1 */\n");
    write(&ext_inc.join("inc.h"), "/* inc ok */\n");
    let fake_cc = s.path().join("ext/bin/fake-cc");
    script(&fake_cc, "#!/bin/sh\nexit 0\n");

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
        r#"fn main() {
    let cc = std::env::var("CC_x86_64_unknown_linux_gnu").unwrap_or_default();
    let ar = std::env::var("AR_x86_64_unknown_linux_gnu").unwrap_or_default();
    let bindgen = std::env::var("BINDGEN_EXTRA_CLANG_ARGS_x86_64_unknown_linux_gnu").unwrap_or_default();
    let cflags = std::env::var("CFLAGS").unwrap_or_default();
    // Prove external sysroot and quoted -idirafter dir are readable inside sandbox/ReadPatch.
    let probe_hdr = std::env::var("PROBE_SYSROOT_HDR").unwrap();
    let probe_inc = std::env::var("PROBE_EXTRA_INC_HDR").unwrap();
    let h1 = std::fs::read_to_string(&probe_hdr).expect("read sysroot header");
    let h2 = std::fs::read_to_string(&probe_inc).expect("read extra inc header");
    println!("cargo:rustc-env=GOT_CC={cc}");
    println!("cargo:rustc-env=GOT_AR={ar}");
    println!("cargo:rustc-env=GOT_BINDGEN={bindgen}");
    println!("cargo:rustc-env=GOT_CFLAGS={cflags}");
    println!("cargo:rustc-env=GOT_HDRS={}|{}", h1.trim(), h2.trim());
}
"#,
    );
    write(
        &ws.join("app/src/main.rs"),
        r#"fn main() {
    println!(
        "cc={} ar={} bindgen={} cflags={} hdrs={}",
        env!("GOT_CC"),
        env!("GOT_AR"),
        env!("GOT_BINDGEN"),
        env!("GOT_CFLAGS"),
        env!("GOT_HDRS"),
    );
}
"#,
    );
    write(&ws.join("Cargo.lock"), &canonical_lock(&[("app", &[])]));
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    ok(&xqua(&home, &ws, &["fetch"]), "xqua fetch");
    settle();

    let bindgen_val = format!(
        "--sysroot=\"{}\" -idirafter \"{}\"",
        ext_sysroot.display(),
        ext_inc.display()
    );
    let hdr_sys = ext_sysroot.join("include/probe.h");
    let hdr_inc = ext_inc.join("inc.h");
    let env_v1 = [
        ("HOME", user_home.to_str().unwrap()),
        ("CC_x86_64_unknown_linux_gnu", fake_cc.to_str().unwrap()),
        ("AR_x86_64_unknown_linux_gnu", "ar"),
        (
            "BINDGEN_EXTRA_CLANG_ARGS_x86_64_unknown_linux_gnu",
            &bindgen_val,
        ),
        ("CFLAGS", "-DDEV_USER_CFLAG=1"),
        ("PROBE_SYSROOT_HDR", hdr_sys.to_str().unwrap()),
        ("PROBE_EXTRA_INC_HDR", hdr_inc.to_str().unwrap()),
    ];
    // Configure `[env]` in `.cargo/config.toml` only for `PROBE_*`? Wait: build.rs doesn't
    // receive arbitrary caller env (`PROBE_*`), so pass `PROBE_*` via `.cargo/config.toml` `[env]`.
    write(
        &ws.join(".cargo/config.toml"),
        &format!(
            "[env]\nPROBE_SYSROOT_HDR = {:?}\nPROBE_EXTRA_INC_HDR = {:?}\n",
            hdr_sys.to_string_lossy(),
            hdr_inc.to_string_lossy(),
        ),
    );

    let out1 = xqua_env(&home, &ws, &["build", "--json"], &env_v1);
    ok(&out1, "build with dev cross script env");
    let d1 = json(&out1)["data"].clone();
    // Only the build-script binary compilation itself can be portable; Target::Run
    // and its consumer (`bin app`) are demoted to Scope::Checkout.
    assert!(d1["executed_portable"].as_u64().unwrap_or(0) <= 1, "{d1}");
    assert_eq!(d1["shared_hits"], 0);
    let units = d1["receipt"]["units"].as_array().expect("units");
    assert!(
        units
            .iter()
            .filter(|u| u["kind"] != "build-script")
            .all(|u| u["scope"] == "checkout" && u["shared"].is_null()),
        "Target::Run and consumer bin must be Scope::Checkout: {units:?}"
    );

    let bin = norm_path(&ws.join("target/debug/app"));
    let run1 = Command::new(&bin).output().expect("run app");
    ok(&run1, "run app");
    let s1 = String::from_utf8_lossy(&run1.stdout).trim().to_string();
    assert!(s1.contains(&format!("cc={}", fake_cc.display())), "{s1}");
    assert!(s1.contains("ar=ar"), "{s1}");
    assert!(s1.contains(&format!("bindgen={bindgen_val}")), "{s1}");
    assert!(s1.contains("-DDEV_USER_CFLAG=1"), "{s1}");
    assert!(
        s1.contains("-ffile-prefix-map="),
        "CFLAGS must append prefix map: {s1}"
    );
    assert!(s1.contains("/* header ok v1 */|/* inc ok */"), "{s1}");

    // Changing a cross env value re-runs build.rs and updates output.
    let env_v2 = [
        ("HOME", user_home.to_str().unwrap()),
        ("CC_x86_64_unknown_linux_gnu", fake_cc.to_str().unwrap()),
        ("AR_x86_64_unknown_linux_gnu", "llvm-ar"),
        (
            "BINDGEN_EXTRA_CLANG_ARGS_x86_64_unknown_linux_gnu",
            &bindgen_val,
        ),
        ("CFLAGS", "-DDEV_USER_CFLAG=2"),
        ("PROBE_SYSROOT_HDR", hdr_sys.to_str().unwrap()),
        ("PROBE_EXTRA_INC_HDR", hdr_inc.to_str().unwrap()),
    ];
    let out2 = xqua_env(&home, &ws, &["build", "--json"], &env_v2);
    ok(&out2, "rebuild on cross env change");
    assert!(json(&out2)["data"]["executed"].as_u64().unwrap_or(0) >= 1);
    let run2 = Command::new(&bin).output().expect("run app v2");
    ok(&run2, "run app v2");
    let s2 = String::from_utf8_lossy(&run2.stdout).trim().to_string();
    assert!(s2.contains("ar=llvm-ar"), "{s2}");
    assert!(s2.contains("-DDEV_USER_CFLAG=2"), "{s2}");
}

#[test]
fn r8_9_rustflags_5_tier_precedence_cargo_oracle() {
    let s = ScratchDir::new("r8-5tier-precedence");
    let home = s.path().join("home");
    home_config(&home, "");
    let ws = s.path().join("ws");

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
        r#"fn main() {
    let enc = std::env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    println!("cargo:rustc-env=BS_ENC={}", enc.replace('\x1f', "|"));
}
"#,
    );
    write(
        &ws.join("app/src/main.rs"),
        r#"fn main() {
    println!(
        "t1={} t2={} t3t={} t3c={} t3e={} t4={} t5={} enc={}",
        cfg!(t1),
        cfg!(t2),
        cfg!(t3_triple),
        cfg!(t3_cfg),
        cfg!(t3_env),
        cfg!(t4_env),
        cfg!(t5_build),
        env!("BS_ENC"),
    );
}
"#,
    );
    write(
        &ws.join(".cargo/config.toml"),
        &format!(
            "[build]\nrustflags = [\"--cfg\", \"t5_build\"]\n\n[target.{HOST_TRIPLE}]\nrustflags = [\"--cfg\", \"t3_triple\"]\n\n[target.'cfg(target_os = \"linux\")']\nrustflags = [\"--cfg\", \"t3_cfg\"]\n"
        ),
    );
    write(&ws.join("Cargo.lock"), &canonical_lock(&[("app", &[])]));
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    ok(&xqua(&home, &ws, &["fetch"]), "xqua fetch");
    settle();

    let host_env_key = "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS";
    let run_case = |label: &str, env: &[(&str, &str)], exact_enc: bool| {
        let x_out = xqua_env(&home, &ws, &["build", "--json"], env);
        ok(&x_out, &format!("xqua {label}"));
        let x_bin = norm_path(&ws.join("target/debug/app"));
        let x_run = Command::new(&x_bin).output().expect("run xqua");
        ok(&x_run, &format!("run xqua {label}"));
        let x_line = String::from_utf8_lossy(&x_run.stdout).trim().to_string();

        let c_home = s.path().join("cargo-home");
        let c_target = s.path().join("cargo-target");
        let c_out = cargo_oracle(
            &ws,
            &c_home,
            &c_target,
            &["build", "--locked", "--offline"],
            env,
        );
        ok(&c_out, &format!("cargo {label}"));
        let c_run = Command::new(c_target.join("debug/app"))
            .output()
            .expect("run cargo");
        ok(&c_run, &format!("run cargo {label}"));
        let c_line = String::from_utf8_lossy(&c_run.stdout).trim().to_string();
        if exact_enc {
            assert_eq!(x_line, c_line, "parity mismatch for {label}");
        } else {
            let x_cfgs = x_line.split(" enc=").next().unwrap();
            let c_cfgs = c_line.split(" enc=").next().unwrap();
            assert_eq!(x_cfgs, c_cfgs, "cfg parity mismatch for {label}");
        }
        x_line
    };

    // Tier 3 target concat overrides Tier 4/5 (R5 order: [target.<T>], [target.'cfg(...)'], env).
    let t3 = run_case("tier3", &[(host_env_key, "--cfg t3_env")], false);
    assert!(
        t3.contains("t3t=true t3c=true t3e=true t4=false t5=false enc=--cfg|t3_triple|--cfg|t3_cfg|--cfg|t3_env"),
        "{t3}"
    );

    // Tier 2 RUSTFLAGS overrides Tier 3.
    let t2 = run_case(
        "tier2",
        &[(host_env_key, "--cfg t3_env"), ("RUSTFLAGS", "--cfg t2")],
        true,
    );
    assert!(t2.contains("t1=false t2=true t3t=false"), "{t2}");

    // Tier 1 CARGO_ENCODED_RUSTFLAGS overrides Tier 2.
    let t1 = run_case(
        "tier1",
        &[
            ("RUSTFLAGS", "--cfg t2"),
            ("CARGO_ENCODED_RUSTFLAGS", "--cfg\x1ft1"),
        ],
        true,
    );
    assert!(t1.contains("t1=true t2=false"), "{t1}");

    // Empty CARGO_ENCODED_RUSTFLAGS="" overrides RUSTFLAGS and config to empty.
    let empty_enc = run_case(
        "empty_encoded",
        &[("RUSTFLAGS", "--cfg t2"), ("CARGO_ENCODED_RUSTFLAGS", "")],
        true,
    );
    assert!(
        empty_enc.contains("t1=false t2=false t3t=false"),
        "{empty_enc}"
    );

    // Without target rustflags: Tier 4 CARGO_BUILD_RUSTFLAGS merges with Tier 5 [build].rustflags.
    write(
        &ws.join(".cargo/config.toml"),
        "[build]\nrustflags = [\"--cfg\", \"t5_build\"]\n",
    );
    let t45 = run_case(
        "tier4_and_5",
        &[("CARGO_BUILD_RUSTFLAGS", "--cfg t4_env")],
        true,
    );
    assert!(t45.contains("t4=true t5=true"), "{t45}");
}
