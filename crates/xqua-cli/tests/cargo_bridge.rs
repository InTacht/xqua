//! Bridge process tests: `xqua build|check|test --via cargo` through the
//! real binary and the real cargo 1.97.1, over a loopback fixture registry.
//! Every home, workspace, and build dir lives under the cargo target dir.

// These tests drive the real rustc and cargo 1.97.1 for Linux x86_64 and
// compare against that toolchain's exact behaviour. On any other target the
// file compiles to nothing, so the suite reports zero tests there.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::{
    collections::BTreeMap,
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

const BIN: &str = env!("CARGO_BIN_EXE_xqua");
const TOOLCHAIN: &str = "1.97.1-x86_64-unknown-linux-gnu";
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

// ---- process helpers

fn command(home: &Path, cwd: &Path) -> Command {
    let mut command = Command::new(BIN);
    command
        .current_dir(cwd)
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
        .env_remove("CARGO_BUILD_JOBS");
    command
}

fn xqua(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    xqua_env(home, cwd, args, &[])
}

fn xqua_env(home: &Path, cwd: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut command = command(home, cwd);
    command.args(args);
    for (key, value) in env {
        command.env(key, value);
    }
    command.output().expect("run xqua")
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
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn error_code(output: &Output) -> String {
    let value: Value = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
    value["error"]["code"].as_str().unwrap_or("").to_string()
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

fn run_bin(path: &Path) -> String {
    let output = Command::new(path).output().expect("run built binary");
    assert!(output.status.success(), "{} failed", path.display());
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn events(home: &Path) -> Vec<Value> {
    if !home.exists() {
        return Vec::new();
    }
    let output = xqua(home, home, &["events", "--json"]);
    assert!(
        output.status.success(),
        "xqua events failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
    value["data"]["events"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn count_kind(home: &Path, kind: &str) -> usize {
    events(home)
        .iter()
        .filter(|event| event["kind"] == kind)
        .count()
}

fn dir_entries(path: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(path)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

// ---- registry crates

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

struct RegCrate {
    name: &'static str,
    version: &'static str,
    bytes: Vec<u8>,
}

impl RegCrate {
    fn new(name: &'static str, version: &'static str, files: &[(&str, &str)]) -> Self {
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            for (path, body) in files {
                let mut header = tar::Header::new_gnu();
                header
                    .set_path(format!("{name}-{version}/{path}"))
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
        Self {
            name,
            version,
            bytes: encoder.finish().expect("finish gzip"),
        }
    }

    fn manifest(name: &str, version: &str, extra: &str) -> String {
        format!(
            "[package]\nname = \"{name}\"\nversion = \"{version}\"\nedition = \"2021\"\n{extra}"
        )
    }

    fn alpha() -> Self {
        Self::new(
            "alpha",
            "1.0.0",
            &[
                ("Cargo.toml", &Self::manifest("alpha", "1.0.0", "")),
                (
                    "src/lib.rs",
                    "pub fn alpha() -> &'static str {\n    \"alpha\"\n}\n",
                ),
            ],
        )
    }

    /// A registry crate with a harmless build script.
    fn bsreg() -> Self {
        Self::new(
            "bsreg",
            "0.1.0",
            &[
                ("Cargo.toml", &Self::manifest("bsreg", "0.1.0", "")),
                ("src/lib.rs", "pub fn bsreg() {}\n"),
                (
                    "build.rs",
                    "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n}\n",
                ),
            ],
        )
    }

    /// A registry crate whose build script writes into its own source dir.
    fn depw() -> Self {
        Self::new(
            "depw",
            "0.1.0",
            &[
                ("Cargo.toml", &Self::manifest("depw", "0.1.0", "")),
                ("src/lib.rs", "pub fn depw() {}\n"),
                (
                    "build.rs",
                    "fn main() {\n    let dir = std::env::var(\"CARGO_MANIFEST_DIR\").unwrap();\n    std::fs::write(std::path::Path::new(&dir).join(\"generated.rs\"), \"\").unwrap();\n}\n",
                ),
            ],
        )
    }

    /// A registry crate whose build script copies a file from
    /// `CARGO_MANIFEST_DIR` into `OUT_DIR` and overwrites the copy.
    fn copyout() -> Self {
        Self::new(
            "copyout",
            "0.1.0",
            &[
                ("Cargo.toml", &Self::manifest("copyout", "0.1.0", "")),
                ("template.txt", "initial\n"),
                (
                    "src/lib.rs",
                    "pub fn copied() -> &'static str {\n    include_str!(concat!(env!(\"OUT_DIR\"), \"/template.txt\"))\n}\n",
                ),
                (
                    "build.rs",
                    "fn main() {\n    let manifest = std::path::PathBuf::from(std::env::var(\"CARGO_MANIFEST_DIR\").unwrap());\n    let out = std::path::PathBuf::from(std::env::var(\"OUT_DIR\").unwrap());\n    let dst = out.join(\"template.txt\");\n    std::fs::copy(manifest.join(\"template.txt\"), &dst).unwrap();\n    std::fs::write(&dst, \"overwritten\\n\").unwrap();\n}\n",
                ),
            ],
        )
    }

    /// A registry crate whose build script fails with `PermissionDenied` on an
    /// `OUT_DIR` path and formats that path into its error output.
    fn outperm() -> Self {
        Self::new(
            "outperm",
            "0.1.0",
            &[
                ("Cargo.toml", &Self::manifest("outperm", "0.1.0", "")),
                ("src/lib.rs", "pub fn outperm() {}\n"),
                (
                    "build.rs",
                    "use std::os::unix::fs::PermissionsExt;\nfn main() {\n    let out = std::path::PathBuf::from(std::env::var(\"OUT_DIR\").unwrap());\n    let locked = out.join(\"locked.txt\");\n    std::fs::write(&locked, \"v1\").unwrap();\n    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o444)).unwrap();\n    if let Err(err) = std::fs::write(&locked, \"v2\") {\n        panic!(\"failed to write {}: {err:?}\", locked.display());\n    }\n}\n",
                ),
            ],
        )
    }
}

fn registry(crates: &[&RegCrate]) -> RegistryServer {
    let mut entries = Vec::new();
    for krate in crates {
        entries.push(RegistryEntry::new(
            format!("/{}", xqua_fetch::index::index_path(krate.name)),
            format!(
                "{{\"name\":\"{}\",\"vers\":\"{}\",\"deps\":[],\"cksum\":\"{}\",\"features\":{{}},\"yanked\":false}}\n",
                krate.name,
                krate.version,
                sha256(&krate.bytes)
            ),
        ));
        entries.push(RegistryEntry::new(
            format!("/crates/{}/{}/download", krate.name, krate.version),
            krate.bytes.clone(),
        ));
    }
    let server = RegistryServer::start(entries).expect("registry");
    let port = server.port();
    server.set_entry(RegistryEntry::new(
        "/config.json",
        format!("{{\"dl\":\"http://127.0.0.1:{port}/crates\"}}").into_bytes(),
    ));
    server
}

// ---- workspace fixture

const UTIL_V1: &str = "pub fn util() -> &'static str {\n    \"util-v1\"\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn ok() {\n        assert_eq!(super::util(), \"util-v1\");\n    }\n\n    #[test]\n    #[ignore]\n    fn boom() {\n        let cargo = std::os::unix::process::parent_id().to_string();\n        let _ = std::process::Command::new(\"kill\").args([\"-9\", &cargo]).status();\n        std::thread::sleep(std::time::Duration::from_secs(30));\n    }\n}\n";

#[derive(Default)]
struct Opts {
    /// Extra registry crates `app` depends on.
    extra: Vec<RegCrate>,
    /// A build script for the `util` path package.
    util_build_rs: Option<String>,
    /// Extra files written into the workspace before the first commit.
    files: Vec<(String, String)>,
}

struct Fx {
    dir: PathBuf,
    home: PathBuf,
    ws: PathBuf,
    server: RegistryServer,
}

impl Fx {
    fn url(&self) -> String {
        self.server.url()
    }

    fn fetch_in(&self, cwd: &Path) {
        let fetched = xqua(&self.home, cwd, &["fetch", "--registry", &self.url()]);
        ok(&fetched, "xqua fetch");
    }
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    std::fs::write(path, text).expect("write");
}

/// Write the fixture workspace into `ws`: path crates `app` (bin) and `util`
/// (lib), registry crate `alpha`, plus `opts`.
fn write_workspace(ws: &Path, opts: &Opts) {
    let alpha = RegCrate::alpha();
    let mut registry_pkgs: Vec<&RegCrate> = vec![&alpha];
    registry_pkgs.extend(opts.extra.iter());
    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\", \"util\"]\n",
    );
    let mut deps = String::new();
    for krate in &registry_pkgs {
        deps.push_str(&format!("{} = \"={}\"\n", krate.name, krate.version));
    }
    deps.push_str("util = { path = \"../util\" }\n");
    write(
        &ws.join("app/Cargo.toml"),
        &RegCrate::manifest("app", "0.1.0", &format!("[dependencies]\n{deps}")),
    );
    write(
        &ws.join("app/src/main.rs"),
        "fn main() {\n    println!(\"{} {}\", alpha::alpha(), util::util());\n}\n",
    );
    write(
        &ws.join("util/Cargo.toml"),
        &RegCrate::manifest("util", "0.1.0", ""),
    );
    write(&ws.join("util/src/lib.rs"), UTIL_V1);
    if let Some(build_rs) = &opts.util_build_rs {
        write(&ws.join("util/build.rs"), build_rs);
    }
    let mut lock = String::from(
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n",
    );
    let mut app_deps: Vec<&str> = registry_pkgs.iter().map(|krate| krate.name).collect();
    app_deps.push("util");
    app_deps.sort();
    lock.push_str("\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n");
    for dep in app_deps {
        lock.push_str(&format!(" \"{dep}\",\n"));
    }
    lock.push_str("]\n");
    for krate in &registry_pkgs {
        lock.push_str(&format!(
            "\n[[package]]\nname = \"{}\"\nversion = \"{}\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{}\"\n",
            krate.name,
            krate.version,
            sha256(&krate.bytes)
        ));
    }
    lock.push_str("\n[[package]]\nname = \"util\"\nversion = \"0.1.0\"\n");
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
    for (path, text) in &opts.files {
        write(&ws.join(path), text);
    }
}

fn home_config(home: &Path, extra: &str) {
    std::fs::create_dir_all(home).expect("home");
    std::fs::write(
        home.join("config.toml"),
        format!("[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n{extra}"),
    )
    .expect("config");
}

/// A git-initialized fixture workspace with its registry crates fetched.
fn fixture(tag: &str, opts: Opts) -> Fx {
    let dir = xqua_test_support::scratch(tag);
    let home = dir.join("home");
    home_config(&home, "");
    let ws = dir.join("ws");
    write_workspace(&ws, &opts);
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    let alpha = RegCrate::alpha();
    let mut crates: Vec<&RegCrate> = vec![&alpha];
    crates.extend(opts.extra.iter());
    let server = registry(&crates);
    let fx = Fx {
        dir,
        home,
        ws,
        server,
    };
    fx.fetch_in(&fx.ws);
    fx
}

fn build(fx: &Fx, cwd: &Path, extra: &[&str]) -> Output {
    let mut args = vec!["build", "--json", "--via", "cargo"];
    args.extend_from_slice(extra);
    xqua(&fx.home, cwd, &args)
}

// ---- toolchain helpers

fn real_tool(name: &str) -> PathBuf {
    let output = Command::new("rustup")
        .args(["which", name, "--toolchain", TOOLCHAIN])
        .output()
        .expect("rustup which");
    assert!(output.status.success(), "rustup which {name}");
    PathBuf::from(String::from_utf8_lossy(&output.stdout).trim())
}

/// The rustup home in use, so a test that moves `HOME` never makes rustup
/// install a toolchain into the fake one.
fn rustup_home() -> PathBuf {
    std::env::var_os("RUSTUP_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".rustup"))
}

fn script(path: &Path, body: &str) {
    write(path, body);
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

/// A path toolchain under `dir`: `bin/rustc` and `bin/cargo` are the real
/// 1.97.1 binaries unless a script body replaces one.
fn path_toolchain(dir: &Path, rustc: Option<String>, cargo: Option<String>) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).expect("bin");
    match rustc {
        Some(body) => script(&bin.join("rustc"), &body),
        None => symlink(real_tool("rustc"), bin.join("rustc")).expect("rustc link"),
    }
    match cargo {
        Some(body) => script(&bin.join("cargo"), &body),
        None => symlink(real_tool("cargo"), bin.join("cargo")).expect("cargo link"),
    }
    symlink(real_tool("rustdoc"), bin.join("rustdoc")).expect("rustdoc link");
    dir.to_path_buf()
}

fn use_path_toolchain(ws: &Path, toolchain: &Path) {
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\npath = \"{}\"\n", toolchain.display()),
    );
}

// ---- dev runs

#[test]
fn test_build_dir_per_checkout() {
    let fx = fixture("b2b-per-checkout", Opts::default());
    let wt2 = fx.dir.join("wt2");
    git(
        &fx.ws,
        &["worktree", "add", "-q", wt2.to_str().unwrap(), "-b", "two"],
    );
    let first = build(&fx, &fx.ws, &[]);
    ok(&first, "build ws");
    // The second worktree differs only in util's text.
    write(
        &wt2.join("util/src/lib.rs"),
        &UTIL_V1.replace("util-v1", "util-v2"),
    );
    let second = build(&fx, &wt2, &[]);
    ok(&second, "build wt2");
    let (a, b) = (json(&first), json(&second));
    assert_ne!(a["data"]["buildkey"], b["data"]["buildkey"]);
    assert_eq!(a["data"]["vendor_id"], b["data"]["vendor_id"]);
    assert_eq!(dir_entries(&fx.home.join("build/cargo/dirs")).len(), 2);
    assert_eq!(dir_entries(&fx.home.join("build/vendor/dirs")).len(), 1);
    // Rebuilding the first checkout after the second never reports the
    // second's artifact.
    ok(&build(&fx, &fx.ws, &[]), "rebuild ws");
    assert_eq!(run_bin(&fx.ws.join("target/debug/app")), "alpha util-v1");
    assert_eq!(run_bin(&wt2.join("target/debug/app")), "alpha util-v2");
}

#[test]
fn test_bridge_receipt() {
    let fx = fixture(
        "b2b-receipt",
        Opts {
            files: vec![(
                ".cargo/config.toml".into(),
                "[target.x86_64-unknown-linux-gnu]\nlinker = \"cc\"\n\n[build]\nrustflags = [\"--cfg\", \"xqua_receipt\"]\n"
                    .into(),
            )],
            ..Opts::default()
        },
    );
    let out = build(&fx, &fx.ws, &[]);
    ok(&out, "build");
    let data = &json(&out)["data"];
    let receipt = &data["receipt"];
    let on_disk: Value = serde_json::from_slice(
        &std::fs::read(data["receipt_path"].as_str().expect("receipt path")).expect("receipt"),
    )
    .expect("receipt json");
    assert_eq!(&on_disk, receipt);
    assert_eq!(receipt["cargo_net_offline"], true);
    assert_eq!(receipt["wrapper"], "none");
    assert_eq!(receipt["sub"], "build");
    assert_eq!(receipt["purpose"], "dev");
    assert!(
        receipt["rustc_vv"]
            .as_str()
            .unwrap()
            .contains("release: 1.97.1")
    );
    assert!(
        receipt["cargo_v"]
            .as_str()
            .unwrap()
            .starts_with("cargo 1.97.1")
    );
    assert_eq!(receipt["outcome"]["exit"], 0);
    let configs = receipt["configs"].as_array().expect("configs");
    assert_eq!(configs.len(), 1, "{configs:?}");
    assert!(
        configs[0]["path"]
            .as_str()
            .unwrap()
            .ends_with(".cargo/config.toml")
    );
    assert_eq!(configs[0]["sha256"].as_str().unwrap().len(), 64);
    assert!(
        configs[0]["linkers"]
            .to_string()
            .contains("target.x86_64-unknown-linux-gnu.linker = \\\"cc\\\""),
        "{}",
        configs[0]
    );
    assert!(
        configs[0]["rustflags"].to_string().contains("xqua_receipt"),
        "{}",
        configs[0]
    );
    for key in [
        "action_key",
        "argv",
        "checkout_id",
        "root",
        "toolchain_id",
        "target",
        "flags_digest",
        "cargo_home",
        "build_dir",
        "buildkey",
        "vendor_dir",
        "vendor_id",
        "files_digest",
        "vendor_verify_ms",
        "jobs",
        "started_at",
        "ended_at",
    ] {
        assert!(!receipt[key].is_null(), "receipt lacks {key}");
    }
    assert_eq!(count_kind(&fx.home, "build.completed"), 1);
}

#[test]
fn test_bridge_no_false_replay() {
    let fx = fixture("b2b-no-replay", Opts::default());
    let first = build(&fx, &fx.ws, &["-v"]);
    ok(&first, "first");
    let second = build(&fx, &fx.ws, &["-v"]);
    ok(&second, "second");
    let (a, b) = (json(&first), json(&second));
    assert_eq!(a["data"]["key"], b["data"]["key"], "identical action");
    assert_eq!(b["data"]["replayed"], false);
    assert!(stderr(&first).contains("Compiling util"));
    // The second run executed cargo again; cargo reported everything Fresh.
    let text = stderr(&second);
    assert!(text.contains("Fresh util"), "{text}");
    assert!(text.contains("Fresh alpha"), "{text}");
    assert_eq!(count_kind(&fx.home, "build.completed"), 2);
}

#[test]
fn test_bridge_nested_refused() {
    let fx = fixture("b2b-nested", Opts::default());
    // The fetch of the fixture has written the crates under its own locks.
    let vendor_locks = dir_entries(&fx.home.join("build/vendor/locks"));
    let nested = xqua_env(
        &fx.home,
        &fx.ws,
        &["build", "--json", "--via", "cargo"],
        &[("XQUA_IN_ACTION", "1")],
    );
    assert_eq!(nested.status.code(), Some(2));
    assert_eq!(error_code(&nested), "conformance.nested_bridge");
    // Refused before any lock: no new vendor or build-dir lock file exists.
    assert_eq!(
        dir_entries(&fx.home.join("build/vendor/locks")),
        vendor_locks
    );
    assert!(dir_entries(&fx.home.join("build/cargo/locks")).is_empty());
    assert_eq!(count_kind(&fx.home, "build.requested"), 0);
    // XQUA_ACTION_KEY grants nothing and changes nothing.
    let keyed = xqua_env(
        &fx.home,
        &fx.ws,
        &["build", "--json", "--via", "cargo"],
        &[("XQUA_ACTION_KEY", &"0".repeat(64))],
    );
    ok(&keyed, "build with XQUA_ACTION_KEY");
    let plain = build(&fx, &fx.ws, &[]);
    ok(&plain, "plain");
    assert_eq!(json(&keyed)["data"]["key"], json(&plain)["data"]["key"]);
}

#[test]
fn test_bridge_env_hygiene() {
    let fx = fixture("b2b-env", Opts::default());
    // The stand-in cargo writes its env dump beside the workspace.
    home_config(&fx.home, "[build]\nsandbox = \"off\"\n");
    let log = fx.dir.join("cargo-env");
    let real_cargo = real_tool("cargo");
    let toolchain = path_toolchain(
        &fx.dir.join("toolchain"),
        None,
        Some(format!(
            "#!/bin/sh\ncase \"$1\" in -V|--version|-vV) exec {} \"$@\" ;; esac\nenv > {log}.env\nprintf '%s\\n' \"$@\" > {log}.argv\nexit 0\n",
            real_cargo.display(),
            log = log.display()
        )),
    );
    use_path_toolchain(&fx.ws, &toolchain);
    let mut command = command(&fx.home, &fx.ws);
    command
        .env_clear()
        .env("XQUA_HOME", &fx.home)
        .env(
            "XQUA_TRUSTED_TOOLCHAINS",
            fx.home.parent().expect("scratch"),
        )
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", fx.dir.join("fake-home"))
        .env("RUSTUP_HOME", rustup_home())
        .env("LANG", "C.UTF-8")
        .env("RUSTC_WRAPPER", "/bin/false")
        .env("RUSTC_WORKSPACE_WRAPPER", "/bin/false")
        .env("CARGO_HOME", fx.dir.join("ambient-cargo-home"))
        .env("CARGO_TARGET_DIR", fx.dir.join("ambient-target"))
        .env("CARGO_BUILD_BUILD_DIR", fx.dir.join("ambient-build"))
        .env("CARGO_NET_OFFLINE", "false")
        .env("RUSTFLAGS", "--cfg xqua_hygiene")
        .env("SECRET_TOKEN", "leak")
        .args(["build", "--json", "--via", "cargo", "--release"]);
    let out = command.output().expect("run");
    ok(&out, "build with fake cargo");
    let dumped = std::fs::read_to_string(format!("{}.env", log.display())).expect("env dump");
    let mut env: BTreeMap<String, String> = BTreeMap::new();
    for line in dumped.lines() {
        if let Some((key, value)) = line.split_once('=') {
            env.insert(key.to_string(), value.to_string());
        }
    }
    // The shell adds these itself.
    for shell in ["PWD", "SHLVL", "_", "OLDPWD"] {
        env.remove(shell);
    }
    let names: Vec<&str> = env.keys().map(String::as_str).collect();
    assert_eq!(
        names,
        [
            "CARGO",
            "CARGO_BUILD_BUILD_DIR",
            "CARGO_BUILD_JOBS",
            "CARGO_HOME",
            "CARGO_NET_OFFLINE",
            "CARGO_TARGET_DIR",
            "HOME",
            "LANG",
            "PATH",
            "RUSTC",
            "RUSTDOC",
            "RUSTFLAGS",
            "TMPDIR",
            "XQUA_IN_ACTION",
        ],
        "{env:?}"
    );
    assert_eq!(env["CARGO_NET_OFFLINE"], "true");
    assert_eq!(env["RUSTFLAGS"], "--cfg xqua_hygiene");
    assert_eq!(env["XQUA_IN_ACTION"], "1");
    assert_eq!(
        Path::new(&env["CARGO_TARGET_DIR"]),
        std::fs::canonicalize(&fx.dir)
            .unwrap()
            .join("ambient-target")
    );
    assert!(env["CARGO_HOME"].contains("/build/cargo-homes/"));
    assert!(env["CARGO_BUILD_BUILD_DIR"].contains("/build/cargo/dirs/"));
    assert_eq!(Path::new(&env["RUSTC"]), toolchain.join("bin/rustc"));
    assert!(!env.contains_key("RUSTUP_TOOLCHAIN"), "path toolchain");
    assert!(
        env["PATH"].starts_with(&format!("{}:", toolchain.join("bin").display())),
        "the toolchain bin dir does not lead PATH: {}",
        env["PATH"]
    );
    let argv = std::fs::read_to_string(format!("{}.argv", log.display())).expect("argv dump");
    let argv: Vec<&str> = argv.lines().collect();
    assert_eq!(argv[..2], ["build", "--frozen"]);
    assert_eq!(argv[2], "--config");
    assert_eq!(argv[3], "source.crates-io.replace-with=\"xqua-vendor\"");
    assert_eq!(argv[4], "--config");
    assert!(argv[5].starts_with("source.xqua-vendor.directory=\""));
    assert_eq!(argv[6..], ["--release"]);
}

#[test]
fn test_bridge_clippy_pinned() {
    let fx = fixture("b2b-clippy", Opts::default());
    let toolchain = path_toolchain(&fx.dir.join("toolchain"), None, None);
    use_path_toolchain(&fx.ws, &toolchain);
    let pinned = fx.ws.join("target/pinned-ran");
    let decoy = fx.dir.join("decoy-ran");
    let clippy = |marker: &Path, tag: &str| {
        format!(
            "#!/bin/sh\n# {tag}\nprintf '%s\\n' \"$@\" > {}\nexit 0\n",
            marker.display()
        )
    };
    script(&toolchain.join("bin/cargo-clippy"), &clippy(&pinned, "v1"));
    let decoy_bin = fx.dir.join("decoy-bin");
    script(&decoy_bin.join("cargo-clippy"), &clippy(&decoy, "decoy"));
    let path = format!(
        "{}:{}",
        decoy_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let run = || {
        xqua_env(
            &fx.home,
            &fx.ws,
            &["clippy", "--json", "--via", "cargo"],
            &[("PATH", &path)],
        )
    };
    let first = run();
    ok(&first, "clippy");
    assert!(pinned.exists(), "the toolchain's cargo-clippy did not run");
    assert!(!decoy.exists(), "a cargo-clippy from the caller's PATH ran");
    let data = &json(&first)["data"];
    let receipt = &data["receipt"];
    assert_eq!(receipt["sub"], "clippy");
    assert_eq!(
        Path::new(receipt["clippy"]["path"].as_str().expect("clippy path")),
        toolchain.join("bin/cargo-clippy")
    );
    assert_eq!(
        receipt["clippy"]["file_hash"]
            .as_str()
            .expect("clippy hash")
            .len(),
        64
    );
    // A different cargo-clippy is a different tool, so a different action.
    script(&toolchain.join("bin/cargo-clippy"), &clippy(&pinned, "v2"));
    let second = run();
    ok(&second, "clippy v2");
    assert_ne!(data["key"], json(&second)["data"]["key"]);
    assert_ne!(
        receipt["clippy"]["file_hash"],
        json(&second)["data"]["receipt"]["clippy"]["file_hash"]
    );
    // A build run carries no clippy entry.
    let built = build(&fx, &fx.ws, &[]);
    ok(&built, "build");
    assert!(json(&built)["data"]["receipt"]["clippy"].is_null());
}

#[test]
fn test_bridge_offline() {
    let fx = fixture("b2b-offline", Opts::default());
    fx.server.clear();
    let probe = Command::new("unshare")
        .args(["-n", "-r", "true"])
        .stderr(Stdio::null())
        .status();
    if probe.map(|status| status.success()).unwrap_or(false) {
        let out = Command::new("unshare")
            .args(["-n", "-r", BIN, "build", "--json", "--via", "cargo"])
            .current_dir(&fx.ws)
            .env("XQUA_HOME", &fx.home)
            .env(
                "XQUA_TRUSTED_TOOLCHAINS",
                fx.home.parent().expect("scratch"),
            )
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("RUSTC_WRAPPER")
            .output()
            .expect("unshare");
        ok(&out, "build under unshare -n -r");
        eprintln!("offline mode: unshare -n -r");
    } else {
        ok(&build(&fx, &fx.ws, &[]), "build");
        eprintln!("offline mode: registry request counter");
    }
    assert_eq!(
        fx.server.requests().len(),
        0,
        "the build touched the registry"
    );
    assert_eq!(run_bin(&fx.ws.join("target/debug/app")), "alpha util-v1");
}

#[test]
fn test_bridge_output_and_signals() {
    let fx = fixture("b2b-output", Opts::default());
    // Output cap: verbose cargo output is far above 2 KiB.
    home_config(&fx.home, "\n[jobs]\noutput_bytes = 2048\n");
    let capped = build(&fx, &fx.ws, &["-vv"]);
    ok(&capped, "capped build");
    assert_eq!(json(&capped)["data"]["stderr_truncated"], true);
    // Signal: a test kills cargo itself with SIGKILL.
    let killed = xqua(
        &fx.home,
        &fx.ws,
        &[
            "test",
            "--json",
            "--via",
            "cargo",
            "-p",
            "util",
            "--",
            "--ignored",
            "boom",
        ],
    );
    assert_eq!(killed.status.code(), Some(137), "{}", stderr(&killed));
    let data = &json(&killed)["data"];
    assert_eq!(data["state"], "signaled");
    assert_eq!(data["exit"], 137);
    assert_eq!(count_kind(&fx.home, "build.failed"), 1);

    // Cancellation: SIGKILL of the requester kills cargo's group and frees
    // every lock, so the next run proceeds without lock.timeout.
    let flag = fx.dir.join("sleep-flag");
    let started = fx.dir.join("build-started");
    let slow = fixture(
        "b2b-cancel",
        Opts {
            util_build_rs: Some(format!(
                "fn main() {{\n    println!(\"cargo:rerun-if-changed=build.rs\");\n    if std::path::Path::new({flag:?}).exists() {{\n        std::fs::write({started:?}, std::process::id().to_string()).unwrap();\n        std::thread::sleep(std::time::Duration::from_secs(60));\n    }}\n}}\n",
                flag = flag.to_str().unwrap(),
                started = started.to_str().unwrap(),
            )),
            ..Opts::default()
        },
    );
    // The stand-in build script writes a marker beside the workspace.
    home_config(&slow.home, "[build]\nsandbox = \"off\"\n");
    std::fs::write(&flag, "").expect("flag");
    let mut child = command(&slow.home, &slow.ws)
        .args(["build", "--via", "cargo"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let deadline = Instant::now() + Duration::from_secs(120);
    while !started.exists() {
        assert!(Instant::now() < deadline, "build script never started");
        std::thread::sleep(Duration::from_millis(50));
    }
    let pid: u32 = std::fs::read_to_string(&started)
        .expect("pid")
        .trim()
        .parse()
        .expect("pid");
    let _ = Command::new("kill")
        .args(["-9", &child.id().to_string()])
        .status();
    let _ = child.wait();
    let deadline = Instant::now() + Duration::from_secs(20);
    while Path::new(&format!("/proc/{pid}")).exists() {
        let state = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        if state.contains(") Z ") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "build script survived requester death"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    std::fs::remove_file(&flag).expect("unflag");
    let rerun = xqua(
        &slow.home,
        &slow.ws,
        &["--lock-timeout", "20", "build", "--json", "--via", "cargo"],
    );
    ok(&rerun, "rerun after requester death");
}

#[test]
fn test_bridge_vendor_write_named() {
    let fx = fixture(
        "b2b-vendor-write",
        Opts {
            extra: vec![RegCrate::depw()],
            ..Opts::default()
        },
    );
    let out = build(&fx, &fx.ws, &[]);
    assert_ne!(out.status.code(), Some(0));
    assert_eq!(out.status.code(), Some(101), "{}", stderr(&out));
    let env = json(&out);
    assert_eq!(env["ok"], false, "{env}");
    assert_eq!(env["data"]["exit"], 101, "{env}");
    assert!(env.get("error").is_none(), "{env}");
    let data = &env["data"];
    assert_eq!(data["diagnosis"], "conformance.vendor_write");
    assert_eq!(data["receipt"]["diagnosis"], "conformance.vendor_write");
    assert!(stderr(&out).contains("error[conformance.vendor_write]"));
    let failed: Vec<Value> = events(&fx.home)
        .into_iter()
        .filter(|event| event["kind"] == "build.failed")
        .collect();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0]["data"]["diagnosis"], "conformance.vendor_write");
}

#[test]
fn test_bridge_vendor_copy_to_out_dir_writable() {
    let fx = fixture(
        "b2b-vendor-copy-out",
        Opts {
            extra: vec![RegCrate::copyout()],
            ..Opts::default()
        },
    );
    let out = build(&fx, &fx.ws, &[]);
    ok(&out, "copy from vendor to OUT_DIR and overwrite");
}

#[test]
fn test_bridge_vendor_out_dir_permission_denied_not_misdiagnosed() {
    let fx = fixture(
        "b2b-vendor-out-perm",
        Opts {
            extra: vec![RegCrate::outperm()],
            ..Opts::default()
        },
    );
    let out = build(&fx, &fx.ws, &[]);
    assert_eq!(out.status.code(), Some(101), "{}", stderr(&out));
    let data = &json(&out)["data"];
    assert!(
        data["diagnosis"].is_null(),
        "expected null diagnosis, got: {data}"
    );
    assert!(
        data["receipt"]["diagnosis"].is_null(),
        "expected null receipt diagnosis, got: {data}"
    );
    assert!(
        !stderr(&out).contains("conformance.vendor_write"),
        "{}",
        stderr(&out)
    );
}

// ---- refusals

fn refuse(fx: &Fx, cwd: &Path, args: &[&str]) -> String {
    let out = xqua(&fx.home, cwd, args);
    assert!(!out.status.success(), "{args:?} was not refused");
    let code = error_code(&out);
    assert!(!code.is_empty(), "no error code: {}", stderr(&out));
    code
}

const BUILD: [&str; 4] = ["build", "--json", "--via", "cargo"];

/// Rewrite a workspace file and return the refusal code of a build.
fn refused_after(fx: &Fx, path: &str, text: &str) -> String {
    let target = fx.ws.join(path);
    let before = std::fs::read_to_string(&target).ok();
    write(&target, text);
    let code = refuse(fx, &fx.ws, &BUILD);
    match before {
        Some(before) => write(&target, &before),
        None => std::fs::remove_file(&target).expect("remove"),
    }
    code
}

#[test]
fn test_bridge_refusals() {
    let fx = fixture("b2b-refusals", Opts::default());
    let lock = std::fs::read_to_string(fx.ws.join("Cargo.lock")).expect("lock");
    let root = std::fs::read_to_string(fx.ws.join("Cargo.toml")).expect("root");
    // Git dependency in the lock.
    let git_lock = lock.replace(
        "[[package]]\nname = \"util\"",
        "[[package]]\nname = \"gitdep\"\nversion = \"0.1.0\"\nsource = \"git+https://example.com/gitdep?rev=abc#0123456789abcdef0123456789abcdef01234567\"\n\n[[package]]\nname = \"util\"",
    );
    assert_eq!(
        refused_after(&fx, "Cargo.lock", &git_lock),
        "conformance.git_dependency"
    );
    // [patch]
    assert_eq!(
        refused_after(
            &fx,
            "Cargo.toml",
            &format!(
                "{root}\n[patch.crates-io]\nalpha = {{ git = \"https://example.com/alpha.git\" }}\n"
            )
        ),
        "conformance.patch"
    );
    // [replace]
    assert_eq!(
        refused_after(
            &fx,
            "Cargo.toml",
            &format!("{root}\n[replace]\n\"alpha:1.0.0\" = {{ path = \"util\" }}\n")
        ),
        "conformance.replace"
    );
    // Alternate registry source in the lock.
    let alt = lock.replace(CRATES_IO, "registry+https://example.com/other-index");
    assert_eq!(
        refused_after(&fx, "Cargo.lock", &alt),
        "conformance.alternate_registry"
    );
    // Missing lock.
    std::fs::rename(fx.ws.join("Cargo.lock"), fx.dir.join("lock.bak")).expect("hide");
    assert_eq!(refuse(&fx, &fx.ws, &BUILD), "conformance.lock_missing");
    std::fs::rename(fx.dir.join("lock.bak"), fx.ws.join("Cargo.lock")).expect("restore");
    // Stale xqua.lock pin.
    assert_eq!(
        refused_after(
            &fx,
            "xqua.lock",
            "version = 1\n\n[[toolchain.rust]]\nhost = \"x86_64-unknown-linux-gnu\"\nchannel = \"1.97.1\"\nrelease = \"1.97.1\"\ncommit_hash = \"0000000000000000000000000000000000000000\"\ncargo_version = \"cargo 1.97.1 (c980f4866 2026-06-30)\"\nsource = \"rustup\"\n"
        ),
        "toolchain.pin_stale"
    );
    // Unsupported forms: `--via` accepts only `cargo`.
    assert_eq!(
        refuse(&fx, &fx.ws, &["clippy", "--json", "--via", "native"]),
        "conformance.unsupported"
    );
    assert_eq!(
        refuse(&fx, &fx.ws, &["build", "--json", "--via", "native"]),
        "conformance.unsupported"
    );
    // Argv refusals through the CLI.
    for extra in [
        &["--config", "x=1"][..],
        &["--target-dir", "a", "--target-dir", "b"][..],
        &["--manifest-path=app/Cargo.toml"][..],
        &["-Zunstable-options"][..],
        &["+nightly"][..],
    ] {
        let mut args = BUILD.to_vec();
        args.extend_from_slice(extra);
        assert_eq!(
            refuse(&fx, &fx.ws, &args),
            "conformance.argv_refused",
            "{extra:?}"
        );
    }
    // A refused config key in the worktree and in an ancestor.
    assert_eq!(
        refused_after(
            &fx,
            ".cargo/config.toml",
            "[build]\nrustc-wrapper = \"sccache\"\n"
        ),
        "conformance.config_refused"
    );
    write(
        &fx.dir.join(".cargo/config.toml"),
        "[source.crates-io]\nreplace-with = \"mirror\"\n",
    );
    assert_eq!(refuse(&fx, &fx.ws, &BUILD), "conformance.config_refused");
    std::fs::remove_dir_all(fx.dir.join(".cargo")).expect("unconfig");
    // Every refusal happened before cargo ran.
    assert!(!fx.ws.join("target").exists());
    assert_eq!(count_kind(&fx.home, "build.completed"), 0);
}

#[test]
fn test_bridge_sources_missing() {
    let dir = xqua_test_support::scratch("b2b-sources-missing");
    let home = dir.join("home");
    home_config(&home, "");
    let ws = dir.join("ws");
    write_workspace(&ws, &Opts::default());
    let out = xqua(&home, &ws, &BUILD);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_code(&out), "conformance.sources_missing");
    assert!(
        stderr(&out).contains("xqua fetch")
            || String::from_utf8_lossy(&out.stdout).contains("xqua fetch")
    );
}

#[test]
fn test_bridge_external_path_refused() {
    let fx = fixture("b2b-external", Opts::default());
    // A path dependency outside the root: app's util now names a copy of
    // util beside the workspace, so the lock is unchanged.
    copy_tree(&fx.ws.join("util"), &fx.dir.join("outside-util"));
    let app = std::fs::read_to_string(fx.ws.join("app/Cargo.toml")).expect("app");
    assert_eq!(
        refused_after(
            &fx,
            "app/Cargo.toml",
            &app.replace("path = \"../util\"", "path = \"../../outside-util\"")
        ),
        "conformance.external_path_dependency"
    );
    // A member reached through a symlink that leaves the root.
    let util = fx.ws.join("util");
    std::fs::rename(&util, fx.dir.join("util-real")).expect("move util");
    symlink(fx.dir.join("util-real"), &util).expect("symlink");
    assert_eq!(
        refuse(&fx, &fx.ws, &BUILD),
        "conformance.external_path_dependency"
    );
}

// ---- gates

struct GateFx {
    fx: Fx,
    worktree: PathBuf,
    session: String,
    ws_toml: PathBuf,
}

/// A session worktree of a repository holding the fixture workspace, with a
/// registered workspace whose `xqua.toml` gets gate declarations.
fn gate_fixture(tag: &str, opts: Opts) -> GateFx {
    let fx = fixture(tag, opts);
    let home = &fx.home;
    let added = xqua(
        home,
        &fx.dir,
        &["repo", "add", fx.ws.to_str().unwrap(), "--json"],
    );
    ok(&added, "repo add");
    let repo_id = json(&added)["data"]["repo_id"]
        .as_str()
        .expect("repo id")
        .to_string();
    let wsdir = fx.dir.join("xws");
    ok(
        &xqua(
            home,
            &fx.dir,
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
    std::fs::write(
        &ws_toml,
        format!(
            "[workspace]\nschema = 1\nname = \"xws\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n[sessions]\nlanding = \"gated\"\n\n[gates]\nrequired = []\n"
        ),
    )
    .expect("xqua.toml");
    let created = xqua(
        home,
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
    );
    ok(&created, "session new");
    let created = json(&created);
    let session = created["data"]["id"].as_str().expect("id").to_string();
    let worktree = PathBuf::from(
        created["data"]["repos"][0]["worktree"]
            .as_str()
            .expect("worktree"),
    );
    ok(
        &xqua(home, &worktree, &["session", "open", &session]),
        "session open",
    );
    GateFx {
        fx,
        worktree,
        session,
        ws_toml,
    }
}

impl GateFx {
    fn declare(&self, name: &str, argv: &[&str]) {
        let mut text = std::fs::read_to_string(&self.ws_toml).expect("toml");
        let rendered: Vec<String> = argv.iter().map(|arg| format!("{arg:?}")).collect();
        text.push_str(&format!(
            "\n[[gates.checks]]\nname = \"{name}\"\nargv = [{}]\n",
            rendered.join(", ")
        ));
        std::fs::write(&self.ws_toml, text).expect("write toml");
    }

    fn gate(&self, name: &str, argv: &[&str], env: &[(&str, &str)]) -> Output {
        let mut args = vec!["run", "--gate", name, "--in", &self.session, "--json", "--"];
        args.extend_from_slice(argv);
        xqua_env(&self.fx.home, &self.worktree, &args, env)
    }

    fn gate_records(&self) -> Vec<Value> {
        let listed = xqua(
            &self.fx.home,
            &self.worktree,
            &[
                "evidence",
                "ls",
                "--session",
                &self.session,
                "--kind",
                "gate",
                "--json",
            ],
        );
        ok(&listed, "evidence ls");
        json(&listed)["data"]["records"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }
}

const GATE_ARGV: [&str; 5] = ["xqua", "build", "--via", "cargo", "-v"];

#[test]
fn test_bridge_gate_recompiles_path_packages() {
    let g = gate_fixture("b2b-gate-recompile", Opts::default());
    g.declare("build", &GATE_ARGV);
    let dev = xqua(
        &g.fx.home,
        &g.worktree,
        &["build", "--in", &g.session, "--json", "--via", "cargo"],
    );
    ok(&dev, "dev build");
    let app = g.worktree.join("target/debug/app");
    assert_eq!(run_bin(&app), "alpha util-v1");
    // New content with an older mtime fools cargo's freshness.
    let lib = g.worktree.join("util/src/lib.rs");
    write(&lib, &UTIL_V1.replace("util-v1", "util-v2"));
    let touched = Command::new("touch")
        .args(["-d", "2020-01-01", lib.to_str().unwrap()])
        .status()
        .expect("touch");
    assert!(touched.success());
    commit_all(&g.worktree, "v2 with an old mtime");
    let stale = xqua(
        &g.fx.home,
        &g.worktree,
        &["build", "--in", &g.session, "--json", "--via", "cargo"],
    );
    ok(&stale, "dev rebuild");
    assert_eq!(
        run_bin(&app),
        "alpha util-v1",
        "the P7b hazard is reproduced in dev mode"
    );
    let gate1 = g.gate("build", &GATE_ARGV, &[]);
    ok(&gate1, "gate1");
    let text1 = stderr(&gate1);
    assert!(text1.contains("Compiling util"), "{text1}");
    assert!(text1.contains("Compiling app"), "{text1}");
    assert!(text1.contains("Compiling alpha"), "{text1}");
    assert_eq!(run_bin(&app), "alpha util-v2");

    // Second gate run reuses its own isolated gate build dir: registry `alpha`
    // stays Fresh while path packages still recompile.
    let gate2 = g.gate("build", &GATE_ARGV, &[]);
    ok(&gate2, "gate2");
    let text2 = stderr(&gate2);
    assert!(text2.contains("Compiling util"), "{text2}");
    assert!(text2.contains("Compiling app"), "{text2}");
    assert!(text2.contains("Fresh alpha"), "{text2}");
    assert_eq!(run_bin(&app), "alpha util-v2");
    assert_eq!(g.gate_records().len(), 2);
}

#[test]
fn test_gate_bridge_in_process() {
    let g = gate_fixture("b2b-gate-inproc", Opts::default());
    g.declare("build", &GATE_ARGV);
    // A child `xqua` on PATH would leave a marker.
    let fake = g.fx.dir.join("fake-bin");
    let marker = g.fx.dir.join("child-xqua-ran");
    script(
        &fake.join("xqua"),
        &format!("#!/bin/sh\ntouch {}\nexit 3\n", marker.display()),
    );
    let path = format!(
        "{}:{}",
        fake.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let gate = g.gate("build", &GATE_ARGV, &[("PATH", &path)]);
    ok(&gate, "gate");
    assert!(!marker.exists(), "the gate spawned a child xqua");
    let records = g.gate_records();
    assert_eq!(records.len(), 1);
    let id = records[0]["id"].as_str().expect("gate evidence id");
    let shown = xqua(&g.fx.home, &g.worktree, &["evidence", "show", id, "--json"]);
    ok(&shown, "evidence show");
    let body = &json(&shown)["data"]["body"];
    assert_eq!(body["body"]["gate_name"], "build");
    assert_eq!(body["body"]["exit"], 0);
    assert_eq!(body["body"]["input_tree"], body["body"]["commit_tree"]);
    assert_eq!(body["command"]["argv"][0], "cargo", "{body}");
    // The gate's action ran cargo, not xqua.
    let data = &json(&gate)["data"];
    assert_eq!(data["exit"], 0);
    assert!(stderr(&gate).contains("Compiling util"));
}

#[test]
fn test_gate_tree_changed_mid_run() {
    let g = gate_fixture(
        "b2b-gate-tree",
        Opts {
            util_build_rs: Some(
                "fn main() {\n    let dir = std::env::var(\"CARGO_MANIFEST_DIR\").unwrap();\n    std::fs::write(std::path::Path::new(&dir).join(\"stamp.txt\"), \"changed\\n\").unwrap();\n}\n"
                    .into(),
            ),
            files: vec![("util/stamp.txt".into(), "original\n".into())],
            ..Opts::default()
        },
    );
    g.declare("build", &GATE_ARGV);
    let gate = g.gate("build", &GATE_ARGV, &[]);
    assert!(!gate.status.success());
    assert_eq!(error_code(&gate), "gate.tree_changed", "{}", stderr(&gate));
    assert!(g.gate_records().is_empty(), "gate evidence was sealed");
}

#[test]
fn test_gate_bridge_refusals() {
    let g = gate_fixture("b2b-gate-refusals", Opts::default());
    // `--json` before `--via` in a declared gate argv.
    let bad = ["xqua", "build", "--json", "--via", "cargo"];
    g.declare("bad", &bad);
    assert_eq!(error_code(&g.gate("bad", &bad, &[])), "gate.bridge_argv");
    // Build outputs must be git-ignored.
    std::fs::remove_file(g.worktree.join(".gitignore")).expect("unignore");
    commit_all(&g.worktree, "no ignore");
    g.declare("build", &GATE_ARGV);
    let out = g.gate("build", &GATE_ARGV, &[]);
    assert_eq!(error_code(&out), "gate.dirty_worktree", "{}", stderr(&out));
    assert!(g.gate_records().is_empty());
}

// ---- recorder oracle

/// The environment names the recorder captures for every rustc call.
const RECORDED_ENV: [&str; 19] = [
    "OUT_DIR",
    "CARGO_MANIFEST_DIR",
    "RUSTC",
    "RUSTDOC",
    "NUM_JOBS",
    "CARGO_PKG_NAME",
    "CARGO_PKG_VERSION",
    "CARGO_PKG_VERSION_MAJOR",
    "CARGO_PKG_VERSION_MINOR",
    "CARGO_PKG_VERSION_PATCH",
    "CARGO_PKG_VERSION_PRE",
    "CARGO_PKG_AUTHORS",
    "CARGO_PKG_DESCRIPTION",
    "CARGO_PKG_HOMEPAGE",
    "CARGO_PKG_REPOSITORY",
    "CARGO_PKG_LICENSE",
    "CARGO_PKG_LICENSE_FILE",
    "CARGO_PKG_README",
    "CARGO_PKG_RUST_VERSION",
];

/// Normalize one recorded rustc call (argv plus the captured environment) for
/// the oracle, or `None` when it is not a compile (`-vV`, `--print`, or the
/// `___` probe). `-C metadata` and `-C extra-filename` are masked only for a
/// path package: a `build_script_build` crate belongs to the package named by
/// its `CARGO_PKG_NAME`, so a registry build script keeps its metadata.
fn normalize(
    args: &[String],
    env: &BTreeMap<String, String>,
    roots: &[&str],
    path_packages: &[&str],
) -> Option<String> {
    let crate_name = args
        .iter()
        .position(|arg| arg == "--crate-name")
        .and_then(|at| args.get(at + 1))?;
    if crate_name == "___" {
        return None;
    }
    let path_package = if crate_name == "build_script_build" {
        env.get("CARGO_PKG_NAME")
            .is_some_and(|name| path_packages.contains(&name.as_str()))
    } else {
        path_packages.contains(&crate_name.as_str())
    };
    let rooted = |arg: &str| {
        let mut out = arg.to_string();
        for root in roots {
            out = out.replace(root, "<ROOT>");
        }
        out
    };
    let mut out: Vec<String> = Vec::new();
    let mut iter = args.iter().peekable();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json"
            | "--error-format"
            | "--color"
            | "--diagnostic-width"
            | "--remap-path-prefix" => {
                iter.next();
            }
            "--out-dir" | "--sysroot" => {
                iter.next();
                out.push(format!("{arg} <PATH>"));
            }
            "-L" => {
                let value = iter.next().cloned().unwrap_or_default();
                let kind = value.split_once('=').map(|(kind, _)| kind).unwrap_or("all");
                out.push(format!("-L {kind}=<PATH>"));
            }
            "--extern" => {
                let value = iter.next().cloned().unwrap_or_default();
                let name = value
                    .split_once('=')
                    .map(|(name, _)| name)
                    .unwrap_or(&value);
                out.push(format!("--extern {name}=<PATH>"));
            }
            "-C" => {
                let value = iter.next().cloned().unwrap_or_default();
                if value.starts_with("incremental=") {
                    continue;
                }
                if path_package
                    && (value.starts_with("metadata=") || value.starts_with("extra-filename="))
                {
                    let flag = value.split_once('=').map(|(flag, _)| flag).unwrap_or("");
                    out.push(format!("-C {flag}=<meta>"));
                    continue;
                }
                out.push(format!("-C {}", rooted(&value)));
            }
            _ if arg.starts_with("--json=")
                || arg.starts_with("--error-format=")
                || arg.starts_with("--color=")
                || arg.starts_with("--diagnostic-width=") => {}
            _ => out.push(rooted(arg)),
        }
    }
    // The environment: `OUT_DIR` lives in the build dir or the target dir, so
    // only its presence counts; the compiler paths keep their file name; a
    // path package's manifest dir keeps its place under the root; `NUM_JOBS`
    // is pinned; every `CARGO_PKG_*` value is compared verbatim.
    for (name, value) in env {
        let value = match name.as_str() {
            "OUT_DIR" => "<PATH>".to_string(),
            "RUSTC" | "RUSTDOC" => {
                let file = Path::new(value)
                    .file_name()
                    .map(|file| file.to_string_lossy().into_owned())
                    .unwrap_or_default();
                format!("<PATH>/{file}")
            }
            "NUM_JOBS" => "<jobs>".to_string(),
            _ => rooted(value),
        };
        out.push(format!("env {name}={value}"));
    }
    Some(out.join(" "))
}

/// Read a recorder log directory: one file per rustc process id, one line
/// per invocation, arguments separated by 0x1f, then 0x1e and the captured
/// `NAME=value` entries separated by 0x1f.
fn recorded(log: &Path, roots: &[&str], path_packages: &[&str]) -> BTreeMap<String, usize> {
    let mut set = BTreeMap::new();
    for name in dir_entries(log) {
        let text = std::fs::read_to_string(log.join(name)).unwrap_or_default();
        for line in text.lines() {
            let (argv, env) = line.split_once('\u{1e}').unwrap_or((line, ""));
            let args: Vec<String> = argv
                .split('\u{1f}')
                .filter(|arg| !arg.is_empty())
                .map(str::to_string)
                .collect();
            let env: BTreeMap<String, String> = env
                .split('\u{1f}')
                .filter_map(|entry| entry.split_once('='))
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect();
            if let Some(normal) = normalize(&args, &env, roots, path_packages) {
                *set.entry(normal).or_insert(0) += 1;
            }
        }
    }
    set
}

/// The oracle verdict: the bridge saw at least one compile and both
/// normalized multisets are equal. Every difference is printed first.
fn assert_oracle(label: &str, left: &BTreeMap<String, usize>, right: &BTreeMap<String, usize>) {
    eprintln!(
        "{label}: {} bridge compiles, {} plain compiles, equal={}",
        left.values().sum::<usize>(),
        right.values().sum::<usize>(),
        left == right
    );
    for (line, count) in left {
        if right.get(line) != Some(count) {
            eprintln!("bridge only x{count}: {line}");
        }
    }
    for (line, count) in right {
        if left.get(line) != Some(count) {
            eprintln!("plain only x{count}: {line}");
        }
    }
    assert!(!left.is_empty(), "{label}: the recorder saw no compile");
    assert_eq!(
        left, right,
        "{label}: bridge and plain compile multisets differ"
    );
}

#[test]
#[should_panic(expected = "the recorder saw no compile")]
fn test_oracle_refuses_empty() {
    assert_oracle("empty", &BTreeMap::new(), &BTreeMap::new());
}

#[test]
fn test_recorder_normalizer() {
    let args = |s: &str| -> Vec<String> { s.split(' ').map(str::to_string).collect() };
    let roots = ["/a/root", "/b/root"];
    let none = BTreeMap::new();
    let env = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect()
    };
    let path = ["app", "util"];
    // Path differences, the dropped flags, and path-package metadata vanish.
    let left = normalize(
        &args(
            "--crate-name util --edition=2021 /a/root/util/src/lib.rs --error-format=json --json=diagnostic-rendered-ansi -C metadata=aaaa -C extra-filename=-aaaa --out-dir /a/b/deps -L dependency=/a/b/deps -C incremental=/a/inc",
        ),
        &none,
        &roots,
        &path,
    );
    let right = normalize(
        &args(
            "--crate-name util --edition=2021 /b/root/util/src/lib.rs --error-format=json --json=diagnostic-rendered-ansi -C metadata=bbbb -C extra-filename=-bbbb --out-dir /x/deps -L dependency=/x/deps",
        ),
        &none,
        &roots,
        &path,
    );
    assert_eq!(left, right);
    // Registry metadata is kept: a change there is a real difference.
    let reg = |meta: &str| {
        normalize(
            &args(&format!(
                "--crate-name alpha -C metadata={meta} --extern core=/p/libcore.rlib"
            )),
            &none,
            &roots,
            &path,
        )
    };
    assert_ne!(reg("1111"), reg("2222"));
    // Verbatim families: opt-level, cfg, and lint flags are compared.
    assert_ne!(
        normalize(
            &args("--crate-name util -C opt-level=0"),
            &none,
            &roots,
            &path
        ),
        normalize(
            &args("--crate-name util -C opt-level=3"),
            &none,
            &roots,
            &path
        )
    );
    assert_ne!(
        normalize(&args("--crate-name util --cfg a"), &none, &roots, &path),
        normalize(&args("--crate-name util --cfg b"), &none, &roots, &path)
    );
    assert_ne!(
        normalize(&args("--crate-name util -A warnings"), &none, &roots, &path),
        normalize(&args("--crate-name util -D warnings"), &none, &roots, &path)
    );
    // Extern names are kept, paths are not.
    assert_ne!(
        normalize(
            &args("--crate-name app --extern util=/a"),
            &none,
            &roots,
            &path
        ),
        normalize(
            &args("--crate-name app --extern alpha=/a"),
            &none,
            &roots,
            &path
        )
    );
    // Probes are not compiles.
    assert_eq!(normalize(&args("-vV"), &none, &roots, &path), None);
    assert_eq!(
        normalize(
            &args("- --crate-name ___ --print=file-names"),
            &none,
            &roots,
            &path
        ),
        None
    );
    // The environment is compared: paths are tokenized, values are not.
    let with_env =
        |pairs: &[(&str, &str)]| normalize(&args("--crate-name util"), &env(pairs), &roots, &path);
    assert_eq!(
        with_env(&[
            ("OUT_DIR", "/a/build/debug/build/util-1/out"),
            ("CARGO_MANIFEST_DIR", "/a/root/util"),
            ("RUSTC", "/tc-a/bin/rustc"),
            ("RUSTDOC", "/tc-a/bin/rustdoc"),
            ("NUM_JOBS", "6"),
            ("CARGO_PKG_VERSION", "0.1.0"),
        ]),
        with_env(&[
            ("OUT_DIR", "/b/target/debug/build/util-2/out"),
            ("CARGO_MANIFEST_DIR", "/b/root/util"),
            ("RUSTC", "/tc-b/bin/rustc"),
            ("RUSTDOC", "/tc-b/bin/rustdoc"),
            ("NUM_JOBS", "4"),
            ("CARGO_PKG_VERSION", "0.1.0"),
        ])
    );
    for (name, left, right) in [
        ("CARGO_PKG_VERSION", "0.1.0", "0.2.0"),
        ("CARGO_PKG_NAME", "util", "other"),
        ("CARGO_MANIFEST_DIR", "/a/root/util", "/b/root/other"),
        ("RUSTC", "/tc/bin/rustc", "/tc/bin/clippy-driver"),
    ] {
        assert_ne!(
            with_env(&[(name, left)]),
            with_env(&[(name, right)]),
            "{name}"
        );
    }
    assert_ne!(
        with_env(&[]),
        with_env(&[("OUT_DIR", "/a")]),
        "OUT_DIR presence"
    );
    // Build script metadata is masked only for a path package.
    let script = |package: &str, meta: &str| {
        normalize(
            &args(&format!(
                "--crate-name build_script_build -C metadata={meta}"
            )),
            &env(&[("CARGO_PKG_NAME", package)]),
            &roots,
            &path,
        )
    };
    assert_eq!(script("util", "1111"), script("util", "2222"));
    assert_ne!(script("bsreg", "1111"), script("bsreg", "2222"));
    // Multiplicity counts.
    let dir = xqua_test_support::scratch("b2b-normalizer");
    let log = dir.join("log");
    std::fs::create_dir_all(&log).unwrap();
    std::fs::write(
        log.join("1"),
        "--crate-name\u{1f}util\u{1f}\u{1e}NUM_JOBS=6\u{1f}\n",
    )
    .unwrap();
    std::fs::write(
        log.join("2"),
        "--crate-name\u{1f}util\u{1f}\u{1e}NUM_JOBS=4\u{1f}\n",
    )
    .unwrap();
    assert_eq!(
        recorded(&log, &roots, &path)
            .values()
            .copied()
            .collect::<Vec<_>>(),
        [2]
    );
}

/// A recorder `rustc`: appends its argv and the [`RECORDED_ENV`] entries
/// that are set to `<log>/<pid>` and execs the real 1.97.1 rustc. One file
/// per process keeps parallel compiles apart; newlines inside a value become
/// 0x1d so one call stays one line.
fn recorder_body(log: &Path) -> String {
    std::fs::create_dir_all(log).expect("log dir");
    format!(
        "#!/bin/sh\nf={log}/$$\nfor arg in \"$@\"; do printf '%s\\037' \"$arg\" >> \"$f\"; done\nprintf '\\036' >> \"$f\"\nfor name in {names}; do\n  if printenv \"$name\" >/dev/null; then\n    v=$(printenv \"$name\")\n    printf '%s=%s\\037' \"$name\" \"$(printf '%s' \"$v\" | tr '\\n' '\\035')\" >> \"$f\"\n  fi\ndone\nprintf '\\n' >> \"$f\"\nexec {real} \"$@\"\n",
        log = log.display(),
        names = RECORDED_ENV.join(" "),
        real = real_tool("rustc").display()
    )
}

fn copy_tree(from: &Path, to: &Path) {
    let status = Command::new("cp")
        .args(["-a", from.to_str().unwrap(), to.to_str().unwrap()])
        .status()
        .expect("cp");
    assert!(status.success());
}

/// The plain cargo run of the oracle: the same path toolchain and the same
/// vendor directory, through cargo's own `--locked --offline`.
fn plain_cargo(toolchain: &Path, ws: &Path, vendor: &str, scratch: &Path, args: &[&str]) -> Output {
    Command::new(toolchain.join("bin/cargo"))
        .args(args)
        .args(["--locked", "--offline"])
        .args([
            "--config",
            "source.crates-io.replace-with=\"xqua-vendor\"",
            "--config",
            &format!("source.xqua-vendor.directory=\"{vendor}\""),
        ])
        .current_dir(ws)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", scratch.join("plain-home"))
        .env("CARGO_HOME", scratch.join("plain-cargo-home"))
        .env("CARGO_TARGET_DIR", scratch.join("plain-target"))
        .env("CARGO_BUILD_JOBS", "4")
        .env("RUSTC", toolchain.join("bin/rustc"))
        .env("RUSTDOC", toolchain.join("bin/rustdoc"))
        .output()
        .expect("plain cargo")
}

#[test]
fn test_bridge_fixture_oracle() {
    // A path and a registry build script, so `OUT_DIR` and the build-script
    // metadata rule are both exercised.
    let fx = fixture(
        "b2b-oracle",
        Opts {
            extra: vec![RegCrate::bsreg()],
            util_build_rs: Some(
                "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n}\n".to_string(),
            ),
            ..Opts::default()
        },
    );
    // The recorder rustc writes argv logs beside the workspace.
    home_config(&fx.home, "[build]\nsandbox = \"off\"\n");
    let bridge_log = fx.dir.join("bridge.log");
    let plain_log = fx.dir.join("plain.log");
    let bridge_tc = path_toolchain(
        &fx.dir.join("tc-bridge"),
        Some(recorder_body(&bridge_log)),
        None,
    );
    let plain_tc = path_toolchain(
        &fx.dir.join("tc-plain"),
        Some(recorder_body(&plain_log)),
        None,
    );
    let plain_ws = fx.dir.join("plain-ws");
    copy_tree(&fx.ws, &plain_ws);
    use_path_toolchain(&fx.ws, &bridge_tc);
    use_path_toolchain(&plain_ws, &plain_tc);

    for sub in ["build", "test"] {
        for log in [&bridge_log, &plain_log] {
            let _ = std::fs::remove_dir_all(log);
            std::fs::create_dir_all(log).expect("log dir");
        }
        let bridge = xqua(&fx.home, &fx.ws, &[sub, "--json", "--via", "cargo"]);
        ok(&bridge, sub);
        let vendor = json(&bridge)["data"]["receipt"]["vendor_dir"]
            .as_str()
            .expect("vendor dir")
            .to_string();
        let plain = plain_cargo(&plain_tc, &plain_ws, &vendor, &fx.dir, &[sub]);
        ok(&plain, "plain cargo");
        let ws = std::fs::canonicalize(&fx.ws).unwrap();
        let pws = std::fs::canonicalize(&plain_ws).unwrap();
        let roots = [ws.to_str().unwrap(), pws.to_str().unwrap()];
        let path_packages = ["app", "util"];
        let left = recorded(&bridge_log, &roots, &path_packages);
        let right = recorded(&plain_log, &roots, &path_packages);
        assert_oracle(sub, &left, &right);
        // The environment was captured and a path build script was seen.
        assert!(
            left.keys()
                .any(|line| line.contains("env CARGO_PKG_NAME=util")
                    && line.contains("env OUT_DIR=<PATH>")),
            "{sub}: no captured environment: {left:?}"
        );
        // Build scripts compile once, in the first (`build`) round.
        assert!(
            sub != "build"
                || left.keys().any(|line| line.contains("build_script_build")
                    && line.contains("env CARGO_PKG_NAME=bsreg")
                    && !line.contains("metadata=<meta>")),
            "{sub}: the registry build script was masked: {left:?}"
        );
        if sub == "test" {
            let summary = |text: &str| -> Vec<String> {
                let mut lines: Vec<String> = text
                    .lines()
                    .filter(|line| line.starts_with("test result:"))
                    .map(|line| line.split("; finished").next().unwrap_or("").to_string())
                    .collect();
                lines.sort();
                lines
            };
            // Under `--json` the bridge writes cargo's stdout to stderr.
            let bridge_summary = summary(&stderr(&bridge));
            assert_eq!(bridge_summary.len(), 3, "{bridge_summary:?}");
            assert_eq!(
                bridge_summary,
                summary(&String::from_utf8_lossy(&plain.stdout)),
            );
        }
    }
}

// ---- writes

fn snapshot(root: &Path, skip: &[&Path]) -> BTreeMap<PathBuf, (u64, i64)> {
    use std::os::unix::fs::MetadataExt;
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if skip.iter().any(|skip| path.starts_with(skip)) {
                continue;
            }
            let meta = std::fs::symlink_metadata(&path).expect("meta");
            if meta.is_dir() {
                // A directory's own mtime moves when `target/` is created;
                // its entries are compared instead.
                stack.push(path.clone());
                out.insert(path, (0, 0));
                continue;
            }
            out.insert(
                path,
                (meta.len(), meta.mtime_nsec() + meta.mtime() * 1_000_000_000),
            );
        }
    }
    out
}

#[test]
fn test_bridge_no_writes_outside() {
    let fx = fixture("b2b-no-writes", Opts::default());
    let fake_home = fx.dir.join("fake-home");
    std::fs::create_dir_all(&fake_home).expect("fake home");
    let target = fx.ws.join("target");
    let git_dir = fx.ws.join(".git");
    let before = snapshot(&fx.dir, &[&fx.home, &target, &git_dir]);
    let home_before: Vec<String> = dir_entries(&fx.home);
    let out = xqua_env(
        &fx.home,
        &fx.ws,
        &["test", "--json", "--via", "cargo"],
        &[
            ("HOME", fake_home.to_str().unwrap()),
            ("RUSTUP_HOME", rustup_home().to_str().unwrap()),
        ],
    );
    ok(&out, "test");
    let after = snapshot(&fx.dir, &[&fx.home, &target, &git_dir]);
    assert_eq!(
        before, after,
        "the bridge wrote outside the target dir and the home"
    );
    assert!(dir_entries(&fake_home).is_empty(), "HOME was written");
    // Inside the home, cargo writes only under build/.
    let receipt = &json(&out)["data"]["receipt"];
    for key in ["cargo_home", "build_dir", "vendor_dir"] {
        assert!(
            Path::new(receipt[key].as_str().unwrap()).starts_with(fx.home.join("build")),
            "{key}"
        );
    }
    let home_after = dir_entries(&fx.home);
    for name in &home_after {
        assert!(
            home_before.contains(name),
            "a new top-level home entry appeared: {name}"
        );
    }
    let status = Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(&fx.ws)
        .output()
        .expect("git status");
    assert!(
        status.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&status.stdout)
    );
}

// ---- corpus (opt in)

/// `XQUA_BRIDGE_CORPUS=<copy of a workspace>` and `XQUA_BRIDGE_CORPUS_HOME=<home
/// with its crates fetched>`: the recorder oracle over a repository copy (the
/// e2e fixture, xqua itself, or flow). The copy's `rust-toolchain.toml` is
/// replaced by the recorder path toolchain. Reported, not claimed.
#[test]
#[ignore]
fn corpus_oracle() {
    let (Some(copy), Some(home)) = (
        std::env::var_os("XQUA_BRIDGE_CORPUS").map(PathBuf::from),
        std::env::var_os("XQUA_BRIDGE_CORPUS_HOME").map(PathBuf::from),
    ) else {
        eprintln!(
            "corpus_oracle: XQUA_BRIDGE_CORPUS and XQUA_BRIDGE_CORPUS_HOME are unset; skipped"
        );
        return;
    };
    let scratch = copy.parent().expect("parent").join("oracle");
    std::fs::create_dir_all(&scratch).expect("scratch");
    let bridge_log = scratch.join("bridge.log");
    let plain_log = scratch.join("plain.log");
    let _ = std::fs::remove_dir_all(&bridge_log);
    let _ = std::fs::remove_dir_all(&plain_log);
    let bridge_tc = path_toolchain(
        &scratch.join("tc-bridge"),
        Some(recorder_body(&bridge_log)),
        None,
    );
    let plain_tc = path_toolchain(
        &scratch.join("tc-plain"),
        Some(recorder_body(&plain_log)),
        None,
    );
    let plain_ws = scratch.join("plain-ws");
    let _ = std::fs::remove_dir_all(&plain_ws);
    copy_tree(&copy, &plain_ws);
    use_path_toolchain(&copy, &bridge_tc);
    use_path_toolchain(&plain_ws, &plain_tc);
    let started = Instant::now();
    let bridge = xqua(&home, &copy, &BUILD);
    ok(&bridge, "bridge build");
    eprintln!("corpus bridge build: {:?}", started.elapsed());
    let receipt = &json(&bridge)["data"]["receipt"];
    let vendor = receipt["vendor_dir"].as_str().expect("vendor").to_string();
    let plain = plain_cargo(&plain_tc, &plain_ws, &vendor, &scratch, &["build"]);
    ok(&plain, "plain cargo");
    let members: Vec<String> = Command::new(plain_tc.join("bin/cargo"))
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--offline",
        ])
        .current_dir(&plain_ws)
        .env("RUSTC", plain_tc.join("bin/rustc"))
        .output()
        .ok()
        .and_then(|out| serde_json::from_slice::<Value>(&out.stdout).ok())
        .map(|meta| {
            meta["packages"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|pkg| pkg["name"].as_str())
                .flat_map(|name| [name.to_string(), name.replace('-', "_")])
                .collect()
        })
        .unwrap_or_default();
    let members: Vec<&str> = members.iter().map(String::as_str).collect();
    let a = std::fs::canonicalize(&copy).unwrap();
    let b = std::fs::canonicalize(&plain_ws).unwrap();
    let roots = [a.to_str().unwrap(), b.to_str().unwrap()];
    let left = recorded(&bridge_log, &roots, &members);
    let right = recorded(&plain_log, &roots, &members);
    assert_oracle("corpus oracle", &left, &right);
}

/// A repository config that names a rustc wrapper is refused by the bridge.
/// Reads the config path from `XQUA_WRAPPER_CONFIG` when set and copies it
/// into a fixture.
#[test]
#[ignore]
fn corpus_wrapper_config() {
    let Some(config) = std::env::var_os("XQUA_WRAPPER_CONFIG") else {
        eprintln!("corpus_wrapper_config: XQUA_WRAPPER_CONFIG not set; skipped");
        return;
    };
    let config = Path::new(&config);
    let Ok(text) = std::fs::read_to_string(config) else {
        eprintln!(
            "corpus_wrapper_config: {} not found; skipped",
            config.display()
        );
        return;
    };
    let fx = fixture("b2b-corpus-wrapper-config", Opts::default());
    write(&fx.ws.join(".cargo/config.toml"), &text);
    let out = xqua(&fx.home, &fx.ws, &BUILD);
    assert_eq!(
        error_code(&out),
        "conformance.config_refused",
        "{}",
        stderr(&out)
    );
}

#[test]
fn test_bridge_via_cargo_json_error_envelope() {
    let fx = fixture("bridge-json-after-via", Opts::default());

    for sub in ["build", "check", "test", "clippy"] {
        let out = xqua(
            &fx.home,
            &fx.ws,
            &[sub, "--via", "cargo", "--json", "--config", "build.jobs=1"],
        );
        assert_eq!(out.status.code(), Some(2), "{sub}: {}", stderr(&out));
        assert!(
            out.stderr.is_empty(),
            "{sub} emitted stderr under --json: {}",
            stderr(&out)
        );
        let env = json(&out);
        assert_eq!(env["v"], 1, "{sub}: {env}");
        assert_eq!(env["ok"], false, "{sub}: {env}");
        assert_eq!(env["command"], sub, "{sub}: {env}");
        assert_eq!(
            env["error"]["code"], "conformance.argv_refused",
            "{sub}: {env}"
        );
        assert!(env["error"]["message"].is_string(), "{sub}: {env}");
        assert!(env["error"]["detail"].is_object(), "{sub}: {env}");
    }

    // `--via --json` treats `--json` as `--via`'s value, not a CLI flag.
    let bad_via = xqua(&fx.home, &fx.ws, &["check", "--via", "--json"]);
    assert_eq!(bad_via.status.code(), Some(2));
    assert!(
        bad_via.stdout.is_empty(),
        "expected plain-text stderr error, got stdout: {}",
        String::from_utf8_lossy(&bad_via.stdout)
    );
    assert!(
        stderr(&bad_via).contains("conformance.unsupported"),
        "{}",
        stderr(&bad_via)
    );

    // `--json` after `--via cargo` succeeds without leaking `--json` to cargo.
    let ok_out = xqua(
        &fx.home,
        &fx.ws,
        &["check", "--via", "cargo", "--json", "-p", "app"],
    );
    ok(&ok_out, "check --via cargo --json -p app");
    let env = json(&ok_out);
    assert_eq!(env["v"], 1, "{env}");
    assert_eq!(env["ok"], true, "{env}");
    assert_eq!(env["command"], "check", "{env}");
}
