//! Shared store process tests: registry units shared across the checkouts of
//! one home through `<home>/build/shared`, over a loopback fixture registry
//! and the real rustc 1.97.1. Every home and checkout lives under the cargo
//! target dir; no test reads ambient `XQUA_HOME`.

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

const GEN_RUN: &str = "genreg 0.1.0 (build-script run)";
const PM_LIB: &str = "pmreg 0.1.0 (lib)";

// ---- process helpers

fn command(home: &Path, cwd: &Path) -> Command {
    let mut command = Command::new(BIN);
    command
        .current_dir(cwd)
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
        .env_remove("XQ_CALLER");
    command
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

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}): {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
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

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    std::fs::write(path, text).expect("write");
}

fn touch_old(path: &Path) {
    let status = Command::new("touch")
        .args(["-d", "2020-01-01", path.to_str().unwrap()])
        .status()
        .expect("touch");
    assert!(status.success());
}

/// Sources written in the last second are racy, so a fixture settles
/// before its first engine run.
fn settle() {
    std::thread::sleep(Duration::from_millis(1100));
}

fn wait_for(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(120);
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "{} never appeared",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Restore u+w below `dir` so a published tree can be removed.
fn writable_tree(dir: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return;
    };
    if meta.is_dir() {
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755));
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            writable_tree(&entry.path());
        }
    } else if meta.is_file() {
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o644));
    }
}

fn remove_tree(dir: &Path) {
    writable_tree(dir);
    let _ = std::fs::remove_dir_all(dir);
}

/// Empty the store's entries with no run active.
fn clear_store(home: &Path) {
    for part in ["u", "r"] {
        let dir = home.join("build/shared").join(part);
        remove_tree(&dir);
        std::fs::create_dir_all(&dir).expect("store dir");
    }
}

fn events(home: &Path) -> Vec<Value> {
    if !home.exists() {
        return Vec::new();
    }
    let output = xqua(home, home, &["events", "--json"]);
    ok(&output, "xqua events");
    json(&output)["data"]["events"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

// ---- registry crates

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

struct RegCrate {
    name: &'static str,
    bytes: Vec<u8>,
}

impl RegCrate {
    fn new(name: &'static str, files: &[(&str, &str)]) -> Self {
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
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
        Self {
            name,
            bytes: encoder.finish().expect("finish gzip"),
        }
    }

    fn manifest(name: &str, extra: &str) -> String {
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{extra}")
    }

    /// `links = "genreg"`; its script writes `OUT_DIR/gen.rs` (included by
    /// the lib) and records `NUM_JOBS` and `TMPDIR` in `OUT_DIR/env.txt`.
    fn genreg() -> Self {
        let build = "use std::path::Path;\nfn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n    println!(\"cargo:val=7\");\n    let out = std::env::var(\"OUT_DIR\").unwrap();\n    let jobs = std::env::var(\"NUM_JOBS\").unwrap();\n    let tmp = std::env::var(\"TMPDIR\").unwrap_or_default();\n    std::fs::write(Path::new(&out).join(\"gen.rs\"), \"pub const GEN: u32 = 7;\\n\").unwrap();\n    std::fs::write(Path::new(&out).join(\"env.txt\"), format!(\"{jobs}\\n{tmp}\\n\")).unwrap();\n}\n";
        Self::new(
            "genreg",
            &[
                (
                    "Cargo.toml",
                    &Self::manifest("genreg", "links = \"genreg\"\n"),
                ),
                (
                    "src/lib.rs",
                    "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\n\npub fn gen() -> u32 {\n    GEN\n}\n",
                ),
                ("build.rs", build),
            ],
        )
    }

    fn pmreg() -> Self {
        Self::pmreg_with("")
    }

    fn pmreg_with(first: &str) -> Self {
        let lib = format!(
            "use proc_macro::TokenStream;\n\n#[proc_macro]\npub fn answer(_input: TokenStream) -> TokenStream {{\n{first}    \"42\".parse().unwrap()\n}}\n"
        );
        Self::new(
            "pmreg",
            &[
                (
                    "Cargo.toml",
                    &Self::manifest("pmreg", "[lib]\nproc-macro = true\n"),
                ),
                ("src/lib.rs", &lib),
            ],
        )
    }

    /// A lib exposing `env!(name)` through `get()`.
    fn env_lib(crate_name: &'static str, var: &str) -> Self {
        Self::new(
            crate_name,
            &[
                ("Cargo.toml", &Self::manifest(crate_name, "")),
                (
                    "src/lib.rs",
                    &format!("pub fn get() -> &'static str {{\n    env!({var:?})\n}}\n"),
                ),
            ],
        )
    }

    /// A script crate: `rerun_line` is its rerun directive, `value` the
    /// Rust expression it exports as `XQ_SEEN` to its lib.
    fn script_lib(crate_name: &'static str, rerun_line: &str, value: &str) -> Self {
        let build = format!(
            "fn main() {{\n    println!({rerun_line:?});\n    let value: String = {value};\n    println!(\"cargo:rustc-env=XQ_SEEN={{value}}\");\n}}\n"
        );
        Self::new(
            crate_name,
            &[
                ("Cargo.toml", &Self::manifest(crate_name, "")),
                (
                    "src/lib.rs",
                    "pub fn get() -> &'static str {\n    env!(\"XQ_SEEN\")\n}\n",
                ),
                ("build.rs", &build),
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
                "{{\"name\":\"{}\",\"vers\":\"0.1.0\",\"deps\":[],\"cksum\":\"{}\",\"features\":{{}},\"yanked\":false}}\n",
                krate.name,
                sha256(&krate.bytes)
            ),
        ));
        entries.push(RegistryEntry::new(
            format!("/crates/{}/0.1.0/download", krate.name),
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

// ---- fixture: one home, several checkouts of one package `app`

struct Fx {
    dir: PathBuf,
    home: PathBuf,
    ctl: PathBuf,
    url: String,
    crates: Vec<RegCrate>,
    main: String,
    app_build: Option<String>,
    _server: RegistryServer,
}

/// `app` printing `genreg::gen()`, `pmreg::answer!()`, and the `links`
/// value its own script reads from `DEP_GENREG_VAL`.
fn standard(tag: &str) -> Fx {
    let dir = xqua_test_support::scratch(tag);
    let ctl = dir.join("ctl");
    std::fs::create_dir_all(&ctl).expect("ctl");
    let crates = vec![RegCrate::genreg(), RegCrate::pmreg()];
    let main = "fn main() {\n    println!(\"{} {} {}\", genreg::gen(), pmreg::answer!(), env!(\"GENVAL\"));\n}\n";
    let build = "fn main() {\n    println!(\"cargo:rerun-if-env-changed=DEP_GENREG_VAL\");\n    println!(\"cargo:rustc-env=GENVAL={}\", std::env::var(\"DEP_GENREG_VAL\").unwrap());\n}\n";
    Fx::new(dir, ctl, crates, main, Some(build))
}

impl Fx {
    fn new(
        dir: PathBuf,
        ctl: PathBuf,
        crates: Vec<RegCrate>,
        main: &str,
        app_build: Option<&str>,
    ) -> Fx {
        let home = dir.join("home");
        std::fs::create_dir_all(&home).expect("home");
        std::fs::write(
            home.join("config.toml"),
            "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
        )
        .expect("config");
        let server = registry(&crates.iter().collect::<Vec<_>>());
        Fx {
            dir,
            home,
            ctl,
            url: server.url(),
            crates,
            main: main.to_string(),
            app_build: app_build.map(str::to_string),
            _server: server,
        }
    }

    fn config(&self, extra: &str) {
        std::fs::write(
            self.home.join("config.toml"),
            format!("[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n{extra}"),
        )
        .expect("config");
    }

    /// A git checkout of `app` at `<dir>/<rel>`, fetched into the home.
    /// `cargo_config` is written to `.cargo/config.toml` when not empty.
    fn checkout(&self, rel: &str, cargo_config: &str) -> PathBuf {
        let ws = self.dir.join(rel);
        let _ = std::fs::remove_dir_all(&ws);
        let deps: Vec<String> = self
            .crates
            .iter()
            .map(|c| format!("{} = \"=0.1.0\"\n", c.name))
            .collect();
        write(
            &ws.join("Cargo.toml"),
            &RegCrate::manifest("app", &format!("[dependencies]\n{}", deps.concat())),
        );
        write(&ws.join("src/main.rs"), &self.main);
        if let Some(build) = &self.app_build {
            write(&ws.join("build.rs"), build);
        }
        if !cargo_config.is_empty() {
            write(&ws.join(".cargo/config.toml"), cargo_config);
        }
        let mut names: Vec<&str> = self.crates.iter().map(|c| c.name).collect();
        names.sort();
        let mut lock = String::from(
            "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n",
        );
        for name in &names {
            lock.push_str(&format!(" \"{name}\",\n"));
        }
        lock.push_str("]\n");
        for krate in &self.crates {
            lock.push_str(&format!(
                "\n[[package]]\nname = \"{}\"\nversion = \"0.1.0\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{}\"\n",
                krate.name,
                sha256(&krate.bytes)
            ));
        }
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
        git(&ws, &["add", "-A"]);
        git(
            &ws,
            &[
                "-c",
                "user.name=E2E",
                "-c",
                "user.email=e2e@example.com",
                "commit",
                "-q",
                "-m",
                "init",
            ],
        );
        ok(
            &xqua(&self.home, &ws, &["fetch", "--registry", &self.url]),
            "xqua fetch",
        );
        ws
    }

    fn engine(&self, ws: &Path, args: &[&str]) -> Output {
        let mut all = vec![args[0], "--json"];
        all.extend_from_slice(&args[1..]);
        xqua(&self.home, ws, &all)
    }

    /// The `data` of a successful engine run.
    fn engine_ok(&self, ws: &Path, args: &[&str]) -> Value {
        let out = self.engine(ws, args);
        ok(&out, &format!("{} {args:?}", ws.display()));
        let data = json(&out)["data"].clone();
        assert_eq!(data["engine"], "native", "{data}");
        data
    }

    fn spawn(&self, ws: &Path, args: &[&str]) -> std::process::Child {
        command(&self.home, ws)
            .args(args)
            .arg("--json")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn xqua")
    }
}

fn units(data: &Value) -> Vec<Value> {
    data["receipt"]["units"].as_array().expect("units").to_vec()
}

fn unit(data: &Value, label: &str) -> Value {
    units(data)
        .into_iter()
        .find(|u| u["unit"] == label)
        .unwrap_or_else(|| panic!("no unit {label} in {}", data["receipt"]["units"]))
}

fn executed(data: &Value, label: &str) -> bool {
    !unit(data, label)["fresh"].as_bool().expect("fresh") && unit(data, label)["shared"] != "hit"
}

fn run_bin(ws: &Path, profile: &str) -> String {
    let output = Command::new(ws.join("target").join(profile).join("app"))
        .output()
        .expect("run app");
    assert!(output.status.success(), "app in {}", ws.display());
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// Oracle 1 on one copy: every `Shared` unit hit (or, after an earlier
/// command in the same copy, fresh), no portable execution, nothing
/// withheld.
fn assert_all_hits(data: &Value, what: &str) {
    let shared: Vec<Value> = units(data)
        .into_iter()
        .filter(|u| u["placement"] == "shared")
        .collect();
    assert!(!shared.is_empty(), "{what}: no shared unit");
    assert_eq!(data["executed_portable"], 0, "{what}: {data}");
    let hits = shared.iter().filter(|u| u["shared"] == "hit").count();
    let fresh = shared.iter().filter(|u| u["fresh"] == true).count();
    assert_eq!(data["shared_hits"], hits, "{what}: {data}");
    assert_eq!(hits + fresh, shared.len(), "{what}: {data}");
    for u in units(data) {
        assert!(
            !u["shared"].as_str().unwrap_or("").starts_with("withheld"),
            "{what}: {u}"
        );
    }
}

// ---- oracle 1

#[test]
fn test_shared_two_checkouts_equal() {
    let fx = standard("shared-equal");
    let one = fx.checkout("one", "");
    let two = fx.checkout("copies/two", "");
    settle();
    for args in [
        &["build"][..],
        &["check"][..],
        &["build", "--release"][..],
        &["check", "--release"][..],
    ] {
        let first = fx.engine_ok(&one, args);
        assert!(
            first["shared_hits"].as_u64().unwrap() == 0 || args[0] == "check",
            "{args:?}: {first}"
        );
        let second = fx.engine_ok(&two, args);
        assert_all_hits(&second, &format!("copy 2 {args:?}"));
        if args == ["build"] {
            // The first command in copy 2: every shared unit is a hit.
            let shared = units(&second)
                .iter()
                .filter(|u| u["placement"] == "shared")
                .count();
            assert_eq!(second["shared_hits"], shared, "{second}");
        }
    }
    let dev = run_bin(&two, "debug");
    assert_eq!(dev, "7 42 7");
    assert_eq!(run_bin(&one, "debug"), dev);
    let bins: Vec<Vec<u8>> = ["debug", "release"]
        .iter()
        .map(|p| std::fs::read(two.join("target").join(p).join("app")).expect("bin"))
        .collect();
    // With no run active: an empty store and no engine dir for copy 2.
    clear_store(&fx.home);
    remove_tree(&fx.home.join("build/engine/dirs"));
    for (profile, before) in ["debug", "release"].iter().zip(&bins) {
        let mut args = vec!["build"];
        if *profile == "release" {
            args.push("--release");
        }
        let data = fx.engine_ok(&two, &args);
        assert_eq!(data["shared_hits"], 0, "{data}");
        let after = std::fs::read(two.join("target").join(profile).join("app")).expect("bin");
        assert!(
            after == *before,
            "{profile}: the shared build is not byte-identical"
        );
    }
}

// ---- oracles 2a to 2d

#[test]
fn test_shared_foreign_content() {
    // 2a: an `[env]` value read by a registry crate's `env!`.
    {
        let dir = xqua_test_support::scratch("shared-oracle-2a");
        let fx = Fx::new(
            dir.clone(),
            dir.join("ctl"),
            vec![RegCrate::env_lib("greet", "GREETING")],
            "fn main() {\n    println!(\"{}\", greet::get());\n}\n",
            None,
        );
        let a = fx.checkout("a", "[env]\nGREETING = \"alpha\"\n");
        let b = fx.checkout("b", "[env]\nGREETING = \"beta\"\n");
        settle();
        let da = fx.engine_ok(&a, &["build"]);
        let db = fx.engine_ok(&b, &["build"]);
        let label = "greet 0.1.0 (lib)";
        assert_ne!(unit(&da, label)["pre"], unit(&db, label)["pre"]);
        assert_eq!(unit(&db, label)["placement"], "shared");
        assert_eq!(run_bin(&a, "debug"), "alpha");
        assert_eq!(run_bin(&b, "debug"), "beta");
        remove_tree(&fx.home.join("build/engine/dirs"));
        fx.engine_ok(&a, &["build"]);
        assert_eq!(run_bin(&a, "debug"), "alpha");
        assert_eq!(run_bin(&b, "debug"), "beta");
    }
    // 2b: a relative `[env]` entry makes the consumer per-checkout.
    {
        let dir = xqua_test_support::scratch("shared-oracle-2b");
        let fx = Fx::new(
            dir.clone(),
            dir.join("ctl"),
            vec![RegCrate::env_lib("relenv", "RELDIR")],
            "fn main() {\n    println!(\"{}\", relenv::get());\n}\n",
            None,
        );
        let config = "[env]\nRELDIR = { value = \"data\", relative = true }\n";
        let a = fx.checkout("a", config);
        let b = fx.checkout("b", config);
        settle();
        for ws in [&a, &b] {
            let data = fx.engine_ok(ws, &["build"]);
            assert_eq!(unit(&data, "relenv 0.1.0 (lib)")["scope"], "checkout");
            assert_eq!(unit(&data, "app 0.1.0 (bin app)")["scope"], "checkout");
            let want = std::fs::canonicalize(ws).unwrap().join("data");
            assert_eq!(run_bin(ws, "debug"), want.display().to_string());
        }
    }
    // 2c: a script's `rerun-if-env-changed` name set through `[env]`; a
    // caller export with no `[env]` entry is never seen.
    {
        let dir = xqua_test_support::scratch("shared-oracle-2c");
        let fx = Fx::new(
            dir.clone(),
            dir.join("ctl"),
            vec![RegCrate::script_lib(
                "scriptenv",
                "cargo:rerun-if-env-changed=XQ_CALLER",
                "std::env::var(\"XQ_CALLER\").unwrap_or_else(|_| \"unset\".to_string())",
            )],
            "fn main() {\n    println!(\"{}\", scriptenv::get());\n}\n",
            None,
        );
        let a = fx.checkout("a", "[env]\nXQ_CALLER = \"1\"\n");
        let b = fx.checkout("b", "[env]\nXQ_CALLER = \"2\"\n");
        let c = fx.checkout("c", "");
        settle();
        let run = "scriptenv 0.1.0 (build-script run)";
        let da = fx.engine_ok(&a, &["build"]);
        let db = fx.engine_ok(&b, &["build"]);
        assert_ne!(unit(&da, run)["pre"], unit(&db, run)["pre"]);
        assert_eq!(unit(&da, run)["placement"], "shared");
        assert_eq!(unit(&db, run)["placement"], "shared");
        assert_eq!(run_bin(&a, "debug"), "1");
        assert_eq!(run_bin(&b, "debug"), "2");
        let out = command(&fx.home, &c)
            .args(["build", "--json"])
            .env("XQ_CALLER", "9")
            .output()
            .expect("xqua");
        ok(&out, "caller export");
        assert_eq!(run_bin(&c, "debug"), "unset");
        remove_tree(&fx.home.join("build/engine/dirs"));
        fx.engine_ok(&a, &["build"]);
        assert_eq!(run_bin(&a, "debug"), "1");
    }
    // 2d: a script reading a file of the home that is not an input xqua gave
    // it: never shared, although the script declares the file.
    {
        let dir = xqua_test_support::scratch("shared-oracle-2d");
        let input = dir.join("home/ext/input.txt");
        let fx = Fx::new(
            dir.clone(),
            dir.join("ctl"),
            vec![RegCrate::script_lib(
                "extfile",
                &format!("cargo:rerun-if-changed={}", input.display()),
                &format!(
                    "std::fs::read_to_string({:?}).unwrap().trim().to_string()",
                    input.display().to_string()
                ),
            )],
            "fn main() {\n    println!(\"{}\", extfile::get());\n}\n",
            None,
        );
        // The script reads a file outside every checkout. Landlock would deny it.
        fx.config("[build]\nsandbox = \"off\"\n");
        write(&input, "one\n");
        touch_old(&input);
        let a = fx.checkout("a", "");
        let b = fx.checkout("b", "");
        settle();
        let run = "extfile 0.1.0 (build-script run)";
        let da = fx.engine_ok(&a, &["build"]);
        assert_eq!(unit(&da, run)["shared"], "withheld:outside_root");
        assert_eq!(run_bin(&a, "debug"), "one");
        write(&input, "two\n");
        touch_old(&input);
        settle();
        let db = fx.engine_ok(&b, &["build"]);
        assert_eq!(unit(&db, run)["shared"], "withheld:outside_root");
        assert_ne!(unit(&da, run)["key"], unit(&db, run)["key"]);
        assert_eq!(run_bin(&b, "debug"), "two");
        remove_tree(&fx.home.join("build/engine/dirs"));
        fx.engine_ok(&a, &["build"]);
        assert_eq!(run_bin(&a, "debug"), "two");
    }
}

// ---- oracle 4

#[test]
fn test_shared_concurrent_producers() {
    let fx = standard("shared-concurrent");
    let one = fx.checkout("one", "");
    let two = fx.checkout("two", "");
    settle();
    let children = [fx.spawn(&one, &["build"]), fx.spawn(&two, &["build"])];
    let mut portable = 0;
    let mut bypassed = 0;
    let mut count = 0;
    for child in children {
        let out = child.wait_with_output().expect("wait");
        ok(&out, "concurrent build");
        let data = json(&out)["data"].clone();
        portable += data["executed_portable"].as_u64().unwrap();
        let us = units(&data);
        count = us.iter().filter(|u| u["scope"] == "portable").count() as u64;
        bypassed += us.iter().filter(|u| u["claim_bypassed"] == true).count() as u64;
    }
    assert!(
        portable <= count + bypassed,
        "portable executions {portable} > {count} + {bypassed}"
    );
    assert!(
        !events(&fx.home)
            .iter()
            .any(|e| e["kind"] == "build.shared_divergent")
    );
    assert_eq!(run_bin(&one, "debug"), "7 42 7");
    assert_eq!(run_bin(&two, "debug"), "7 42 7");
    // Oracle 1 still holds for a third copy.
    let three = fx.checkout("three", "");
    settle();
    let data = fx.engine_ok(&three, &["build"]);
    assert_all_hits(&data, "copy 3");
}

// ---- unit-flow invariants through the real binary

/// Portable units get the home's `[jobs].cpu` and a store scratch, whatever
/// `-j` and the caller say, and neither is keyed: a copy run with another
/// `-j` and another caller `TMPDIR` still hits.
#[test]
fn test_shared_fixed_env() {
    let fx = standard("shared-fixed-env");
    fx.config("\n[jobs]\ncpu = 3\n");
    let one = fx.checkout("one", "");
    let two = fx.checkout("two", "");
    settle();
    let first = fx.engine_ok(&one, &["build", "-j", "2"]);
    let pre = unit(&first, GEN_RUN)["pre"].as_str().unwrap().to_string();
    let root = std::fs::canonicalize(&fx.home).unwrap();
    let env_txt = root
        .join("build/shared/r")
        .join(&pre[..2])
        .join(&pre)
        .join("root/debug/build");
    let out = std::fs::read_dir(&env_txt)
        .expect("run root")
        .flatten()
        .find(|e| e.file_name().to_string_lossy().starts_with("genreg-"))
        .expect("genreg out")
        .path()
        .join("out/env.txt");
    let text = std::fs::read_to_string(out).expect("env.txt");
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some("3"), "NUM_JOBS is the home cpu");
    let tmp = lines.next().unwrap_or("");
    assert_eq!(
        PathBuf::from(tmp),
        root.join("build/shared/scratch").join(&pre),
        "TMPDIR is the store scratch"
    );
    let out = command(&fx.home, &two)
        .args(["build", "--json", "-j", "1"])
        .env("TMPDIR", fx.dir.join("other-tmp"))
        .output()
        .expect("xqua");
    ok(&out, "copy 2");
    assert_all_hits(&json(&out)["data"], "copy 2");
}

/// Compilers and build scripts get one `TERM` whatever the caller has, so
/// another terminal runs nothing again, not even for a script that watches
/// `TERM`. A declared `[env]` value wins over it, and the program the user
/// runs keeps the caller's own.
#[test]
fn test_unit_term_is_constant() {
    let dir = xqua_test_support::scratch("unit-term");
    let termreg = RegCrate::script_lib(
        "termreg",
        "cargo:rerun-if-env-changed=TERM",
        "std::env::var(\"TERM\").unwrap_or_default()",
    );
    let fx = Fx::new(
        dir.clone(),
        dir.join("ctl"),
        vec![termreg],
        "fn main() {\n    println!(\"{} {} {}\", termreg::get(), option_env!(\"TERM\").unwrap_or(\"none\"), std::env::var(\"TERM\").unwrap_or_default());\n}\n",
        None,
    );
    let run = |ws: &Path, term: Option<&str>| {
        let with_term = |args: &[&str]| {
            let mut cmd = command(&fx.home, ws);
            cmd.args(args);
            match term {
                Some(term) => cmd.env("TERM", term),
                None => cmd.env_remove("TERM"),
            };
            let out = cmd.output().expect("xqua");
            ok(&out, &format!("{args:?} with TERM {term:?}"));
            out
        };
        let data = json(&with_term(&["build", "--json"]))["data"].clone();
        let ran = units(&data)
            .iter()
            .filter(|unit| unit["fresh"] != true && unit["shared"] != "hit")
            .count();
        let out = with_term(&["exec", "--sandbox", "off"]);
        let text = String::from_utf8_lossy(&out.stdout).trim_end().to_string();
        (ran, text)
    };

    let one = fx.checkout("one", "");
    settle();
    let (ran, text) = run(&one, Some("xterm-256color"));
    assert!(ran > 0);
    assert_eq!(text, "dumb dumb xterm-256color");
    assert_eq!(run(&one, Some("vt100")), (0, "dumb dumb vt100".into()));
    assert_eq!(run(&one, None).0, 0, "no TERM at all");

    let two = fx.checkout("two", "[env]\nTERM = \"declared\"\n");
    settle();
    let (ran, text) = run(&two, Some("xterm-256color"));
    assert!(ran > 0);
    assert!(text.starts_with("declared declared "), "{text}");
    let (ran, text) = run(&two, Some("vt100"));
    assert_eq!(ran, 0, "the declared value does not depend on the caller");
    assert!(text.starts_with("declared declared "), "{text}");
}

/// A portable compile sees no caller environment: an exported name its
/// crate reads with `option_env!` keys `UNSET`, so another export in the
/// second copy still hits, and both binaries print `none`.
#[test]
fn test_shared_no_caller_env() {
    let dir = xqua_test_support::scratch("shared-no-caller-env");
    let optenv = RegCrate::new(
        "optenv",
        &[
            ("Cargo.toml", &RegCrate::manifest("optenv", "")),
            (
                "src/lib.rs",
                "pub fn get() -> &'static str {\n    option_env!(\"XQ_OPT\").unwrap_or(\"none\")\n}\n",
            ),
        ],
    );
    let fx = Fx::new(
        dir.clone(),
        dir.join("ctl"),
        vec![optenv],
        "fn main() {\n    println!(\"{}\", optenv::get());\n}\n",
        None,
    );
    let one = fx.checkout("one", "");
    let two = fx.checkout("two", "");
    settle();
    for (ws, value) in [(&one, "1"), (&two, "2")] {
        let out = command(&fx.home, ws)
            .args(["build", "--json"])
            .env("XQ_OPT", value)
            .output()
            .expect("xqua");
        ok(&out, "build with a caller export");
        assert_eq!(run_bin(ws, "debug"), "none");
        if value == "2" {
            let data = json(&out)["data"].clone();
            assert_eq!(unit(&data, "optenv 0.1.0 (lib)")["shared"], "hit", "{data}");
        }
    }
}

/// A shared run's local slot is fresh only while the store's `meta/`
/// carries its key: with `meta/` gone the run executes again.
#[test]
fn test_shared_slot_needs_meta() {
    let fx = standard("shared-slot-meta");
    let one = fx.checkout("one", "");
    settle();
    let first = fx.engine_ok(&one, &["build"]);
    assert_eq!(unit(&first, GEN_RUN)["shared"], "published");
    let warm = fx.engine_ok(&one, &["build"]);
    assert!(!executed(&warm, GEN_RUN), "warm build re-ran the script");
    let pre = unit(&first, GEN_RUN)["pre"].as_str().unwrap().to_string();
    let meta = fx
        .home
        .join("build/shared/r")
        .join(&pre[..2])
        .join(&pre)
        .join("meta");
    remove_tree(&meta);
    // A run holding 23s keeps GC from trashing the root as an orphan, so
    // the root stays with its slot digests intact and only meta/ is gone.
    let store_lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(fx.home.join("build/shared/store.lock"))
        .expect("store lock");
    store_lock.lock_shared().expect("23s");
    let again = fx.engine_ok(&one, &["build"]);
    store_lock.unlock().expect("unlock");
    assert!(
        executed(&again, GEN_RUN),
        "a slot without meta/ was trusted: {}",
        unit(&again, GEN_RUN)
    );
    assert_eq!(run_bin(&one, "debug"), "7 42 7");
}

/// A vendor file inside the window withholds publication while the local
/// slot follows the checkout window rule, and a store-device sentinel decides for home files.
#[test]
fn test_shared_window_rule() {
    let fx = standard("shared-window");
    let one = fx.checkout("one", "");
    let two = fx.checkout("two", "");
    settle();
    let first = fx.engine_ok(&one, &["build"]);
    assert_eq!(unit(&first, GEN_RUN)["shared"], "published");
    // A vendor file of pmreg (no run, read through dep-info) made racy.
    clear_store(&fx.home);
    remove_tree(&fx.home.join("build/engine/dirs"));
    let lib = common::crate_dir(&fx.home, "pmreg-0.1.0").join("src/lib.rs");
    let mode = std::fs::metadata(&lib).unwrap().permissions();
    std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o644)).unwrap();
    // Same bytes, an mtime an hour ahead: the content and keys are
    // unchanged, and the file is inside the window of whatever unit start
    // reads it, however long the run takes to get there under load (a
    // fresh ctime alone is inside it only for about 1 s).
    let bytes = std::fs::read(&lib).unwrap();
    std::fs::write(&lib, &bytes).unwrap();
    // Nobody can tell what a program does that has the file open for writing.
    let writer = std::fs::File::options().write(true).open(&lib).unwrap();
    writer
        .set_modified(std::time::SystemTime::now() + Duration::from_secs(3600))
        .unwrap();
    std::fs::set_permissions(&lib, mode).unwrap();
    let data = fx.engine_ok(&two, &["build"]);
    drop(writer);
    assert_eq!(unit(&data, PM_LIB)["shared"], "withheld:racy_vendor");
    assert_eq!(unit(&data, GEN_RUN)["shared"], "published");
    let warm = fx.engine_ok(&two, &["build"]);
    assert!(
        !executed(&warm, PM_LIB),
        "the withheld unit lost its local slot"
    );
}

/// A build script that looks for a `Cargo.toml` above its package learns
/// something about this machine, so its run stays out of the store. One that
/// only looks at a cargo home on `PATH` is published as before.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn test_shared_store_takes_no_parent_facts() {
    let dir = xqua_test_support::scratch("shared-parent-facts");
    let cargo_home = dir.join(".cargo");
    std::fs::create_dir_all(cargo_home.join("bin")).expect("cargo home");
    let manifest = dir.join("Cargo.toml");
    let looks_at = |path: &Path| format!("std::path::Path::new({path:?}).exists().to_string()");
    let host = Path::new("/opt/rh");
    let with_host = |path: &Path| format!("{{ let _ = {}; {} }}", looks_at(host), looks_at(path));
    let rerun = "cargo:rerun-if-changed=build.rs";
    let fx = Fx::new(
        dir.clone(),
        dir.join("ctl"),
        vec![
            RegCrate::script_lib("homereg", rerun, &looks_at(&cargo_home)),
            RegCrate::script_lib("upreg", rerun, &looks_at(&manifest)),
            RegCrate::script_lib("hosthome", rerun, &with_host(&cargo_home)),
            RegCrate::script_lib("hostup", rerun, &with_host(&manifest)),
        ],
        "fn main() {\n    println!(\"{} {}\", homereg::get(), upreg::get());\n}\n",
        None,
    );
    let ws = fx.checkout("co/ws", "");
    settle();
    let path = std::env::var_os("PATH").expect("PATH");
    let path = std::env::join_paths(
        std::iter::once(cargo_home.join("bin")).chain(std::env::split_paths(&path)),
    )
    .expect("join PATH");
    let out = command(&fx.home, &ws)
        .args(["build", "--json"])
        .env("PATH", path)
        .output()
        .expect("run xqua");
    ok(&out, "build");
    let data = json(&out)["data"].clone();

    let home_run = unit(&data, "homereg 0.1.0 (build-script run)");
    assert_eq!(home_run["shared"], "published", "{home_run}");
    let up_run = unit(&data, "upreg 0.1.0 (build-script run)");
    assert_eq!(up_run["shared"], "withheld:outside_pkg", "{up_run}");
    assert_eq!(
        up_run["shared_withheld_path"].as_str(),
        manifest.to_str(),
        "{up_run}"
    );
    if !host.exists() {
        let home_run = unit(&data, "hosthome 0.1.0 (build-script run)");
        assert_eq!(home_run["shared"], "published", "{home_run}");
        let up_run = unit(&data, "hostup 0.1.0 (build-script run)");
        assert_eq!(up_run["shared"], "withheld:outside_pkg", "{up_run}");
        assert_eq!(
            up_run["shared_withheld_path"].as_str(),
            manifest.to_str(),
            "{up_run}"
        );
    }
    assert_eq!(run_bin(&ws, "debug"), "true false");

    let entries = store_entries(&fx.home);
    assert!(!entries.is_empty());
    for entry in entries {
        let patch = &entry["read_patch"];
        for read in patch["entries"].as_array().into_iter().flatten() {
            let path = read["path"].as_str().expect("path");
            if Path::new(path).is_absolute() {
                let known = path == "/opt/rh" || path == "/include";
                assert!(known && read["kind"] == "absent", "{read} in {entry}");
                assert_eq!(patch["v"], 2, "{entry}");
            }
        }
        assert!(patch["root"].is_null(), "{patch}");
    }
}

/// `xqua build` where `/opt/rh` exists: in a mount namespace of its own, under
/// the user it had before. `None` when the kernel allows no such namespace.
#[cfg(target_os = "linux")]
fn build_with_opt_rh(home: &Path, ws: &Path, path: &std::ffi::OsStr) -> Option<Value> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(ws).expect("checkout");
    let run = |program: &str, args: &[&str]| {
        let script = "mount -t tmpfs none /opt && mkdir /opt/rh && exec unshare --user \
                      --map-user=\"$1\" --map-group=\"$2\" \"$0\" \"$3\" \"$4\"";
        let mut base = command(home, ws);
        base.env("PATH", path);
        let mut command = Command::new("unshare");
        command.current_dir(ws).args(["-rm", "sh", "-c", script]);
        command.args([program, &meta.uid().to_string(), &meta.gid().to_string()]);
        for (name, value) in base.get_envs() {
            match value {
                Some(value) => command.env(name, value),
                None => command.env_remove(name),
            };
        }
        command.args(args).output()
    };
    if !run("test", &["-d", "/opt/rh"]).is_ok_and(|out| out.status.success()) {
        eprintln!("skipped: no unprivileged mount namespace here");
        return None;
    }
    let out = run(BIN, &["build", "--json"]).expect("run xqua");
    ok(&out, "build with /opt/rh");
    Some(json(&out)["data"].clone())
}

/// A build script whose compiler looks for `/opt/rh`, as clang does, learns
/// nothing about this machine: its run is shared and stays fresh until the
/// directory appears.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn test_shared_run_keeps_host_facts() {
    if Path::new("/opt/rh").exists() || !Path::new("/opt").is_dir() {
        eprintln!("skipped: needs /opt without /opt/rh");
        return;
    }
    let dir = xqua_test_support::scratch("shared-host-facts");
    let looks = "std::path::Path::new(\"/opt/rh\").exists().to_string()";
    let rerun = "cargo:rerun-if-changed=build.rs";
    let fx = Fx::new(
        dir.clone(),
        dir.join("ctl"),
        vec![RegCrate::script_lib("hostreg", rerun, looks)],
        "fn main() {\n    println!(\"{}\", hostreg::get());\n}\n",
        None,
    );
    const RUN: &str = "hostreg 0.1.0 (build-script run)";
    let build = |ws: &Path| {
        let out = xqua(&fx.home, ws, &["build", "--json"]);
        ok(&out, "build");
        json(&out)["data"].clone()
    };
    let first = fx.checkout("one/ws", "");
    settle();
    let data = build(&first);
    let run = unit(&data, RUN);
    assert_eq!(run["shared"], "published", "{run}");
    let patches: Vec<Value> = store_entries(&fx.home)
        .into_iter()
        .filter(|entry| entry["unit"] == RUN)
        .map(|entry| entry["read_patch"].clone())
        .collect();
    let [patch] = &patches[..] else {
        panic!("one entry expected: {patches:?}");
    };
    assert_eq!(patch["v"], 2, "{patch}");
    let absent = serde_json::json!({ "kind": "absent", "path": "/opt/rh" });
    assert!(patch["entries"].as_array().unwrap().contains(&absent));
    assert!(patch["root"].is_null() && patch["sandbox"].is_null());

    settle();
    let again = build(&first);
    assert_eq!(again["executed"], 0, "{again}");
    let second = fx.checkout("two/ws", "");
    settle();
    let data = build(&second);
    assert_eq!(unit(&data, RUN)["shared"], "hit", "{data}");

    // The slot of a known checkout and the entry for a new one are both stale.
    let third = fx.checkout("three/ws", "");
    settle();
    let path = std::env::var_os("PATH").expect("PATH");
    let Some(data) = build_with_opt_rh(&fx.home, &first, &path) else {
        return;
    };
    assert!(executed(&data, RUN), "{data}");
    assert_eq!(run_bin(&first, "debug"), "true");
    let data = build_with_opt_rh(&fx.home, &third, &path).expect("namespace");
    let run = unit(&data, RUN);
    assert!(executed(&data, RUN), "{run}");
    assert_eq!(run["shared_reject"]["reason"], "absent_created", "{run}");
    assert_eq!(run_bin(&third, "debug"), "true");

    for ws in [&first, &third] {
        let data = build(ws);
        let run = unit(&data, RUN);
        assert_eq!(run["shared"], "hit", "{run}");
        assert_eq!(run_bin(ws, "debug"), "false");
    }
}

/// clang as `cc` looks for `/opt/rh` and `/include`. A program of the workspace
/// that it links is shared all the same, so an edit that is taken back does not
/// link again.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn test_clang_facts_are_shared() {
    const APP: &str = "app 0.1.0 (bin app)";
    const FACTS: [&str; 2] = ["/include", "/opt/rh"];
    if FACTS.iter().any(|path| Path::new(path).exists()) || !Path::new("/opt").is_dir() {
        eprintln!("skipped: needs /opt without /opt/rh, and no /include");
        return;
    }
    let dir = xqua_test_support::scratch("shared-clang-facts");
    let cc = dir.join("bin/cc");
    write(
        &cc,
        "#!/bin/sh\ntest -e /opt/rh\ntest -e /include\nexec /usr/bin/cc \"$@\"\n",
    );
    std::fs::set_permissions(&cc, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .expect("chmod");
    let path = std::env::var_os("PATH").expect("PATH");
    let path =
        std::env::join_paths(std::iter::once(dir.join("bin")).chain(std::env::split_paths(&path)))
            .expect("join PATH");
    let main = "fn main() {\n    println!(\"{}\", pmreg::answer!());\n}\n";
    let fx = Fx::new(
        dir.clone(),
        dir.join("ctl"),
        vec![RegCrate::pmreg()],
        main,
        None,
    );
    // The sandbox does not open the directories of a compiler behind a script.
    fx.config("\n[build]\nsandbox = \"off\"\n");
    let build = |ws: &Path| {
        let out = command(&fx.home, ws)
            .args(["build", "--json"])
            .env("PATH", &path)
            .output()
            .expect("run xqua");
        ok(&out, "build");
        json(&out)["data"].clone()
    };
    let ws = fx.checkout("one/ws", "");
    settle();
    let app = unit(&build(&ws), APP);
    assert_eq!(app["shared"], "published", "{app}");
    let entries = store_entries(&fx.home);
    let entry = entries.iter().find(|e| e["unit"] == APP).expect("entry");
    let patch = &entry["read_patch"];
    assert_eq!(patch["v"], 2, "{patch}");
    let outside: Vec<&Value> = patch["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .filter(|e| Path::new(e["path"].as_str().unwrap()).is_absolute())
        .collect();
    let absent = FACTS.map(|path| serde_json::json!({ "kind": "absent", "path": path }));
    assert_eq!(outside, absent.iter().collect::<Vec<_>>());

    write(&ws.join("src/main.rs"), &main.replace("{}", "new {}"));
    settle();
    assert!(executed(&build(&ws), APP));
    write(&ws.join("src/main.rs"), main);
    settle();
    let undone = build(&ws);
    assert_eq!(undone["executed"], 0, "{undone}");
    assert_eq!(unit(&undone, APP)["shared"], "hit", "{undone}");

    // 0.10.2 and 0.10.3 would note `//include` in the slot of a checkout that
    // took such an entry. It names the same path.
    let mut stack = vec![fx.home.join("build/engine")];
    let mut rewritten = 0;
    while let Some(dir) = stack.pop() {
        for found in std::fs::read_dir(&dir).expect("read engine dir") {
            let found = found.expect("entry").path();
            if found.is_dir() && !found.is_symlink() {
                stack.push(found);
            } else if let Ok(text) = std::fs::read_to_string(&found)
                && text.contains("\"/include\"")
            {
                let text = text.replace("\"/include\"", "\"//include\"");
                std::fs::write(&found, text.replace("\"/opt/rh\"", "\"//opt/rh\""))
                    .expect("rewrite");
                rewritten += 1;
            }
        }
    }
    assert_ne!(rewritten, 0, "no slot with the facts");
    settle();
    let older = build(&ws);
    assert_eq!(older["executed"], 0, "{older}");
    assert_eq!(unit(&older, APP)["fresh"], true, "{older}");

    // Both the slot and the entry for a new checkout end with the absence.
    let other = fx.checkout("two/ws", "");
    settle();
    let Some(data) = build_with_opt_rh(&fx.home, &ws, &path) else {
        return;
    };
    assert!(executed(&data, APP), "{data}");
    let data = build_with_opt_rh(&fx.home, &other, &path).expect("namespace");
    let app = unit(&data, APP);
    assert!(executed(&data, APP), "{app}");
    assert_eq!(app["shared_reject"]["reason"], "absent_created", "{app}");
    let data = build(&other);
    assert_eq!(unit(&data, APP)["shared"], "hit", "{data}");
}

/// Every `entry.json` in the shared store.
fn store_entries(home: &Path) -> Vec<Value> {
    let mut entries = Vec::new();
    let mut stack = vec![home.join("build/shared")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read store") {
            let path = entry.expect("entry").path();
            if path.is_dir() && !path.is_symlink() {
                stack.push(path);
            } else if path.ends_with("entry.json") {
                let bytes = std::fs::read(&path).expect("entry");
                entries.push(serde_json::from_slice(&bytes).expect("json"));
            }
        }
    }
    entries
}

/// The preflight shared GC reaches the receipt's `shared_gc`, not only the
/// event log.
#[test]
fn test_shared_gc_receipt() {
    let fx = standard("shared-gc-receipt");
    let one = fx.checkout("one", "");
    settle();
    fx.engine_ok(&one, &["build"]);
    fx.config("\n[build]\nshared_budget_bytes = 0\n");
    let data = fx.engine_ok(&one, &["build"]);
    let notes = data["receipt"]["shared_gc"].as_array().expect("shared_gc");
    assert!(
        notes.iter().any(|n| n["kind"] == "build.evicted"
            && n["data"]["kind"] == "shared"
            && n["data"]["reason"] == "over_budget"),
        "{notes:?}"
    );
}

/// An engine dir over the joint ceiling by itself does not cost the shared
/// entries: a rebuild of that checkout hits all of them.
#[test]
fn test_shared_survives_oversized_engine_dir() {
    let fx = standard("shared-joint-floor");
    let one = fx.checkout("one", "");
    settle();
    let first = fx.engine_ok(&one, &["build"]);
    let joint = 4 * first["receipt"]["store_bytes"].as_u64().expect("bytes");
    fx.config(&format!("\n[build]\njoint_dir_budget_bytes = {joint}\n"));
    let key = first["enginekey"].as_str().expect("enginekey");
    remove_tree(&fx.home.join("build/engine/dirs").join(key));
    remove_tree(&one.join("target"));
    let owner = fx.home.join(format!("build/engine/owners/{key}.json"));
    let mut record: Value =
        serde_json::from_slice(&std::fs::read(&owner).expect("owner")).expect("owner json");
    record["bytes"] = (2 * joint).into();
    std::fs::write(&owner, record.to_string()).expect("owner");
    assert_all_hits(
        &fx.engine_ok(&one, &["build"]),
        "engine dir over the ceiling",
    );
}

/// A busy claim defers the unit and returns its token; it runs once the
/// claim frees.
#[test]
fn test_shared_claim_defer() {
    let fx = standard("shared-claim-defer");
    let one = fx.checkout("one", "");
    let two = fx.checkout("two", "");
    settle();
    let first = fx.engine_ok(&one, &["build"]);
    let pre = unit(&first, GEN_RUN)["pre"].as_str().unwrap().to_string();
    clear_store(&fx.home);
    let claim = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(
            fx.home
                .join("build/shared/claims")
                .join(format!("{pre}.lock")),
        )
        .expect("claim");
    claim.lock().expect("hold the claim");
    let mut child = fx.spawn(&two, &["build"]);
    // Hold the claim until the run reports it is blocked on it
    // (an event, however long the units before it take under load), never
    // for a fixed time.
    let (blocked, waiting) = std::sync::mpsc::channel();
    let stderr = child.stderr.take().expect("stderr");
    let reader = std::thread::spawn(move || {
        use std::io::BufRead;
        let mut text = Vec::new();
        let mut lines = std::io::BufReader::new(stderr);
        let mut line = Vec::new();
        while lines.read_until(b'\n', &mut line).unwrap_or(0) > 0 {
            if String::from_utf8_lossy(&line).contains(&format!(
                "Blocking waiting for the shared claim on {GEN_RUN}"
            )) {
                let _ = blocked.send(());
            }
            text.append(&mut line);
        }
        text
    });
    let deferred = waiting.recv_timeout(Duration::from_secs(600));
    claim.unlock().expect("release");
    let mut stdout = Vec::new();
    std::io::Read::read_to_end(&mut child.stdout.take().expect("stdout"), &mut stdout)
        .expect("stdout");
    let status = child.wait().expect("wait");
    let out = std::process::Output {
        status,
        stdout,
        stderr: reader.join().expect("stderr reader"),
    };
    assert!(
        deferred.is_ok(),
        "the run never blocked on the claim: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    ok(&out, "deferred build");
    let data = json(&out)["data"].clone();
    let run = unit(&data, GEN_RUN);
    assert_eq!(run["placement"], "shared", "{run}");
    assert!(run["claim_wait_ms"].as_u64().unwrap() > 0, "{run}");
    assert_eq!(run["shared"], "published", "{run}");
    assert_eq!(run_bin(&two, "debug"), "7 42 7");
}

/// The run never ends with a publication in flight. `pmreg`
/// is the only unit that executes (its output was removed and the store is
/// empty) and every unit after it is fresh, so its publication is still
/// running when the last unit is done; the receipt must carry its result.
#[test]
fn test_shared_publication_drained_before_end() {
    let fx = standard("shared-publish-drain");
    let one = fx.checkout("one", "");
    settle();
    fx.engine_ok(&one, &["build"]);
    clear_store(&fx.home);
    let dirs = fx.home.join("build/engine/dirs");
    let mut removed = 0;
    for dir in std::fs::read_dir(&dirs).expect("engine dirs").flatten() {
        let deps = dir.path().join("debug/deps");
        for entry in std::fs::read_dir(&deps).into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("libpmreg-") && name.ends_with(".so") {
                std::fs::remove_file(entry.path()).expect("remove pmreg");
                removed += 1;
            }
        }
    }
    assert_eq!(removed, 1, "one pmreg proc macro in {}", dirs.display());
    let data = fx.engine_ok(&one, &["build"]);
    let pm = unit(&data, PM_LIB);
    assert!(executed(&data, PM_LIB), "{pm}");
    assert_eq!(pm["shared"], "published", "{pm}");
    let published = units(&data)
        .iter()
        .filter(|u| u["shared"] == "published")
        .count();
    assert_eq!(data["receipt"]["shared_published"], published, "{data}");
    assert_eq!(run_bin(&one, "debug"), "7 42 7");
}

/// A build whose script result is not published still reads the run root until
/// it ends, so a second build must not empty it. The script of `outreg` reads a
/// file of the home that is not an input, which withholds its result; the script
/// of `app` reads the `OUT_DIR` of `outreg` only after the second build runs
/// `outreg`.
#[test]
fn test_shared_unpublished_run_root_stays_for_its_readers() {
    const OUT_RUN: &str = "outreg 0.1.0 (build-script run)";
    let dir = xqua_test_support::scratch("shared-unpublished-root");
    let ctl = dir.join("home/ctl");
    std::fs::create_dir_all(&ctl).expect("ctl");
    let wait = format!(
        "fn ctl(name: &str) -> std::path::PathBuf {{\n    std::path::Path::new({:?}).join(name)\n}}\nfn wait(name: &str) {{\n    for _ in 0..2400 {{\n        if ctl(name).exists() {{\n            return;\n        }}\n        std::thread::sleep(std::time::Duration::from_millis(50));\n    }}\n    panic!(\"{{name}} never appeared\");\n}}\n",
        ctl.display().to_string()
    );
    let script = format!(
        "{wait}fn main() {{\n    println!(\"cargo:rerun-if-changed=build.rs\");\n    let out = std::env::var(\"OUT_DIR\").unwrap();\n    println!(\"cargo:out={{out}}\");\n    if std::fs::read_to_string(ctl(\"step\")).unwrap() == \"2\" {{\n        std::fs::write(ctl(\"second\"), \"\").unwrap();\n        wait(\"second-go\");\n    }}\n    std::fs::write(std::path::Path::new(&out).join(\"gen.txt\"), \"7\").unwrap();\n}}\n"
    );
    let outreg = RegCrate::new(
        "outreg",
        &[
            (
                "Cargo.toml",
                &RegCrate::manifest("outreg", "links = \"outreg\"\n"),
            ),
            ("src/lib.rs", ""),
            ("build.rs", &script),
        ],
    );
    let app_build = format!(
        "{wait}fn main() {{\n    std::fs::write(ctl(\"reading\"), \"\").unwrap();\n    wait(\"reading-go\");\n    let out = std::env::var(\"DEP_OUTREG_OUT\").unwrap();\n    let text = std::fs::read_to_string(std::path::Path::new(&out).join(\"gen.txt\"));\n    println!(\"cargo:rustc-env=GENVAL={{}}\", text.expect(\"gen.txt of outreg\"));\n}}\n"
    );
    let main = "fn main() {\n    println!(\"{}\", env!(\"GENVAL\"));\n}\n";
    let fx = Fx::new(dir, ctl, vec![outreg], main, Some(&app_build));
    // The scripts read and write `ctl`.
    fx.config("\n[build]\nsandbox = \"off\"\n");
    let one = fx.checkout("one", "");
    let two = fx.checkout("two", "");
    settle();

    write(&fx.ctl.join("step"), "1");
    let first = fx.spawn(&one, &["build"]);
    wait_for(&fx.ctl.join("reading"));
    write(&fx.ctl.join("step"), "2");
    let second = fx.spawn(&two, &["build"]);
    wait_for(&fx.ctl.join("second"));
    write(&fx.ctl.join("reading-go"), "");
    let first = first.wait_with_output().expect("first build");
    write(&fx.ctl.join("second-go"), "");
    let second = second.wait_with_output().expect("second build");

    ok(&first, "the build that reads the unpublished root");
    let run = unit(&json(&first)["data"], OUT_RUN);
    assert_eq!(run["placement"], "shared", "{run}");
    assert_eq!(run["shared"], "withheld:outside_root", "{run}");
    ok(&second, "the build beside it");
    let run = unit(&json(&second)["data"], OUT_RUN);
    assert_eq!(run["placement"], "fallback:local", "{run}");
    assert_eq!(run_bin(&one, "debug"), "7");
    assert_eq!(run_bin(&two, "debug"), "7");

    // With no build left, the next one uses the shared store again.
    write(&fx.ctl.join("step"), "1");
    let third = fx.checkout("three", "");
    settle();
    let run = unit(&fx.engine_ok(&third, &["build"]), OUT_RUN);
    assert_eq!(run["placement"], "shared", "{run}");
}

/// Past `shared_claim_wait_secs` a compile bypasses the claim and a run
/// falls back.
#[test]
fn test_shared_claim_bypass() {
    let fx = standard("shared-claim-bypass");
    let one = fx.checkout("one", "");
    let two = fx.checkout("two", "");
    settle();
    let first = fx.engine_ok(&one, &["build"]);
    let mut held = Vec::new();
    for label in [GEN_RUN, PM_LIB] {
        let pre = unit(&first, label)["pre"].as_str().unwrap().to_string();
        let claim = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(
                fx.home
                    .join("build/shared/claims")
                    .join(format!("{pre}.lock")),
            )
            .expect("claim");
        claim.lock().expect("hold the claim");
        held.push(claim);
    }
    clear_store(&fx.home);
    fx.config("\n[build]\nshared_claim_wait_secs = 1\n");
    let data = fx.engine_ok(&two, &["build"]);
    let run = unit(&data, GEN_RUN);
    assert_eq!(run["placement"], "fallback:claim_wait", "{run}");
    let pm = unit(&data, PM_LIB);
    assert_eq!(pm["claim_bypassed"], true, "{pm}");
    assert!(executed(&data, PM_LIB));
    assert_eq!(run_bin(&two, "debug"), "7 42 7");
    drop(held);
}

/// The claim descriptor is inherited by the supervised tree: with the xqua
/// process killed mid-run, the claim stays held by the linker's `setsid`
/// waiter (which escapes the group kill, a known ceiling) until it exits.
#[test]
fn test_shared_claim_inherited_by_supervisor() {
    use std::os::unix::fs::PermissionsExt;

    const APP: &str = "app 0.1.0 (bin app)";
    let dir = xqua_test_support::scratch("shared-claim-inherit");
    let ctl = dir.join("ctl");
    let bin_dir = ctl.join("bin");
    std::fs::create_dir_all(&bin_dir).expect("ctl bin");
    let orig_path = std::env::var_os("PATH").expect("PATH");
    let real_cc = std::env::split_paths(&orig_path)
        .map(|d| d.join("cc"))
        .find(|p| p.is_file())
        .expect("real cc on PATH");
    let cc_wrapper = bin_dir.join("cc");
    write(
        &cc_wrapper,
        &format!(
            "#!/bin/sh\ncase \" $* \" in\n  *\" -o \"*)\n    if [ -e {hold:?} ]; then\n      setsid sh -c 'echo $$ > '\"{waiter}\"' && : > '\"{started}\"' && exec sleep 60' >/dev/null 2>&1 </dev/null &\n      while [ -e {hold:?} ]; do sleep 0.05; done\n    fi\n    ;;\nesac\nexec {real_cc:?} \"$@\"\n",
            hold = ctl.join("hold").display().to_string(),
            waiter = ctl.join("waiter.pid").display(),
            started = ctl.join("started").display(),
            real_cc = real_cc.display().to_string(),
        ),
    );
    let mut perms = std::fs::metadata(&cc_wrapper).expect("meta").permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&cc_wrapper, perms).expect("chmod");
    let wrapped_path =
        std::env::join_paths(std::iter::once(bin_dir).chain(std::env::split_paths(&orig_path)))
            .expect("join PATH");

    let fx = Fx::new(
        dir,
        ctl,
        vec![],
        "fn main() {\n    println!(\"42\");\n}\n",
        None,
    );
    fx.config("[build]\nsandbox = \"off\"\nread_patch = \"auto\"\n");
    let one = fx.checkout("one", "");
    let two = fx.checkout("two", "");
    settle();
    let first_out = command(&fx.home, &one)
        .args(["build", "--link-splice", "off", "--json"])
        .env("PATH", &wrapped_path)
        .output()
        .expect("first build");
    ok(&first_out, "first build");
    let first = json(&first_out)["data"].clone();
    let pre = unit(&first, APP)["pre"].as_str().unwrap().to_string();
    clear_store(&fx.home);
    remove_tree(&fx.home.join("build/engine/dirs"));
    let hold = fx.ctl.join("hold");
    write(&hold, "");
    // Removing `hold` and killing the `setsid` waiter ends the wrapper and its waiter, even on a failure.
    struct Release(PathBuf, PathBuf);
    impl Drop for Release {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
            if let Ok(pid) = std::fs::read_to_string(&self.1) {
                let pid = pid.trim();
                if !pid.is_empty() {
                    let _ = std::process::Command::new("kill")
                        .args(["-9", pid])
                        .output();
                }
            }
        }
    }
    let _release = Release(hold.clone(), fx.ctl.join("waiter.pid"));
    let mut child = command(&fx.home, &two)
        .args(["build", "--link-splice", "off", "--json"])
        .env("PATH", &wrapped_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn xqua");
    wait_for(&fx.ctl.join("started"));
    child.kill().expect("kill xqua");
    let _ = child.wait();
    std::thread::sleep(Duration::from_millis(500));
    // The name also has a hash of the sources.
    let claim = std::fs::read_dir(fx.home.join("build/shared/claims"))
        .expect("claims")
        .map(|entry| entry.expect("claim").path())
        .find(|path| {
            let name = path.file_name().expect("name").to_string_lossy();
            name.starts_with(&format!("{pre}-"))
        })
        .expect("the claim of the app");
    let probe = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(claim)
        .expect("claim");
    assert!(
        matches!(probe.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
        "the claim was released while a holder of its descriptor still ran"
    );
    drop(_release);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match probe.try_lock() {
            Ok(()) => break,
            Err(_) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => panic!("the claim was never released: {e:?}"),
        }
    }
    probe.unlock().expect("unlock");
    let out = command(&fx.home, &two)
        .args(["build", "--link-splice", "off", "--json"])
        .env("PATH", &wrapped_path)
        .output()
        .expect("final build");
    ok(&out, "final build");
    let data = json(&out)["data"].clone();
    assert_eq!(run_bin(&two, "debug"), "42");
    assert_eq!(unit(&data, APP)["shared"], "published");
}

#[test]
fn test_read_patch_off_caches_registry_and_workspace_units_locally() {
    let dir = xqua_test_support::scratch("read-patch-off-local-slot");
    let ctl = dir.join("ctl");
    std::fs::create_dir_all(&ctl).expect("ctl");
    let fx = Fx::new(
        dir,
        ctl,
        vec![RegCrate::pmreg()],
        "fn main() {\n    println!(\"{}\", pmreg::answer!());\n}\n",
        None,
    );
    fx.config("[build]\nread_patch = \"off\"\n");
    let ws = fx.checkout("ws", "");
    settle();

    let first = fx.engine_ok(&ws, &["build", "--read-patch", "off"]);
    assert!(
        first["executed"].as_u64().unwrap_or(0) > 0,
        "first build executes: {first}"
    );
    assert_eq!(run_bin(&ws, "debug"), "42");

    let second = fx.engine_ok(&ws, &["build", "--read-patch", "off"]);
    assert_eq!(
        second["executed"].as_u64().unwrap_or(u64::MAX),
        0,
        "second --read-patch off build must reuse local slots: {second}"
    );
    assert!(
        second["fresh"].as_u64().unwrap_or(0) > 0,
        "second build reports fresh units: {second}"
    );
}

/// `XQUA_ENGINE_CORPUS=<copy of this repository>` and
/// `XQUA_ENGINE_CORPUS_HOME=<home with its crates fetched>`: oracle 1 on the
/// corpus, `build` and `check` in dev and release. A second copy
/// is made beside the first (`corpus-copy2`); copy 2 must execute no
/// portable unit, and every `target/<profile>/<bin>` must equal an
/// empty-store rebuild byte for byte. Run by the shared e2e slice.
#[test]
#[ignore]
fn corpus_shared_engine() {
    let (Some(copy), Some(home)) = (
        std::env::var_os("XQUA_ENGINE_CORPUS").map(PathBuf::from),
        std::env::var_os("XQUA_ENGINE_CORPUS_HOME").map(PathBuf::from),
    ) else {
        eprintln!("corpus_shared_engine: XQUA_ENGINE_CORPUS(_HOME) unset; skipped");
        return;
    };
    // Copy 2 is always recreated, never reused from a prior run.
    let two = copy.parent().expect("parent").join("corpus-copy2");
    remove_tree(&two);
    std::fs::create_dir_all(&two).expect("copy 2");
    for entry in std::fs::read_dir(&copy).expect("corpus").flatten() {
        if entry.file_name() == "target" {
            continue;
        }
        let status = Command::new("cp")
            .arg("-a")
            .arg(entry.path())
            .arg(&two)
            .status()
            .expect("cp");
        assert!(status.success());
    }
    // From an empty store and no engine dirs, so copy 1 publishes every
    // portable unit (a fresh local slot never publishes).
    clear_store(&home);
    remove_tree(&home.join("build/engine/dirs"));
    settle();
    let run = |ws: &Path, args: &[&str]| -> Value {
        let mut all = vec![args[0], "--json"];
        all.extend_from_slice(&args[1..]);
        let out = xqua(&home, ws, &all);
        ok(&out, &format!("corpus {} {args:?}", ws.display()));
        json(&out)["data"].clone()
    };
    let builds: [&[&str]; 2] = [&["build"], &["build", "--release"]];
    for args in [
        builds[0],
        &["check"][..],
        builds[1],
        &["check", "--release"][..],
    ] {
        run(&copy, args);
        let data = run(&two, args);
        assert_all_hits(&data, &format!("corpus copy 2 {args:?}"));
        eprintln!(
            "corpus copy 2 {args:?}: executed_portable={} shared_hits={}",
            data["executed_portable"], data["shared_hits"]
        );
    }
    // Every uplifted bin of both profiles: executable files directly under
    // `target/<profile>`.
    let bins = |ws: &Path| -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        for profile in ["debug", "release"] {
            let dir = ws.join("target").join(profile);
            for entry in std::fs::read_dir(&dir).expect("profile dir").flatten() {
                let meta = entry.metadata().expect("meta");
                if meta.is_file() && meta.permissions().mode() & 0o111 != 0 {
                    let name = format!("{profile}/{}", entry.file_name().to_string_lossy());
                    out.insert(name, std::fs::read(entry.path()).expect("bin"));
                }
            }
        }
        out
    };
    let before = bins(&two);
    for profile in ["debug", "release"] {
        assert!(
            before.contains_key(&format!("{profile}/xqua")),
            "corpus: no {profile} xqua in {:?}",
            before.keys().collect::<Vec<_>>()
        );
    }
    clear_store(&home);
    remove_tree(&home.join("build/engine/dirs"));
    for args in builds {
        let data = run(&two, args);
        assert!(
            data["executed_portable"].as_u64().unwrap_or(0) > 0,
            "corpus: the empty-store rebuild {args:?} executed no portable unit: {data}"
        );
    }
    let after = bins(&two);
    assert_eq!(
        before.keys().collect::<Vec<_>>(),
        after.keys().collect::<Vec<_>>(),
        "corpus: bin sets differ"
    );
    for (name, bytes) in &before {
        assert!(
            after[name] == *bytes,
            "corpus: shared {name} is not byte-identical to an empty-store rebuild"
        );
    }
    eprintln!(
        "corpus: bins byte-identical to an empty-store rebuild ({}): {:?}",
        before.len(),
        before.keys().collect::<Vec<_>>()
    );
}

// ---- cross-worktree path-crate sharing (F.15)

fn setup_path_repo(
    home: &Path,
    repo: &Path,
    files: &[(&str, &str)],
    lock_pkgs: &[(&str, &[&str])],
) {
    let _ = std::fs::remove_dir_all(repo);
    for (rel, body) in files {
        write(&repo.join(rel), body);
    }
    let mut raw_lock = String::from(
        "# This file is automatically @generated by Cargo.\n\
         # It is not intended for manual editing.\nversion = 4\n",
    );
    for (name, deps) in lock_pkgs {
        raw_lock.push_str(&format!(
            "\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n"
        ));
        if !deps.is_empty() {
            raw_lock.push_str("dependencies = [\n");
            for dep in *deps {
                raw_lock.push_str(&format!(" \"{dep}\",\n"));
            }
            raw_lock.push_str("]\n");
        }
    }
    let canonical = CargoLock::parse(raw_lock.as_bytes())
        .expect("path fixture lock")
        .serialize()
        .expect("serialize path fixture lock");
    std::fs::write(repo.join("Cargo.lock"), canonical).expect("Cargo.lock");
    write(
        &repo.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&repo.join(".gitignore"), "/target\n/xqua.lock\n");
    git(repo, &["init", "-q", "-b", "main"]);
    git(repo, &["add", "-A"]);
    git(
        repo,
        &[
            "-c",
            "user.name=PathTest",
            "-c",
            "user.email=path@example.com",
            "commit",
            "-q",
            "-m",
            "init",
        ],
    );
    let _ = home;
}

fn commit_repo(repo: &Path, msg: &str) {
    git(repo, &["add", "-A"]);
    git(
        repo,
        &[
            "-c",
            "user.name=PathTest",
            "-c",
            "user.email=path@example.com",
            "commit",
            "-q",
            "-m",
            msg,
        ],
    );
}

fn path_home(dir: &Path) -> PathBuf {
    let home = dir.join("home");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::write(
        home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    )
    .expect("config");
    home
}

fn run_engine_ok(home: &Path, ws: &Path, args: &[&str]) -> (Value, String) {
    let mut all = vec![args[0], "--json"];
    all.extend_from_slice(&args[1..]);
    let out = xqua(home, ws, &all);
    ok(&out, &format!("{} {args:?}", ws.display()));
    let data = json(&out)["data"].clone();
    assert_eq!(data["engine"], "native", "{data}");
    (data, String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn test_shared_path_crates_transitive_dag() {
    let dir = xqua_test_support::scratch("shared-path-dag");
    let home = path_home(&dir);
    let files: Vec<(&str, &str)> = vec![
        (
            "Cargo.toml",
            "[workspace]\nresolver = \"2\"\nmembers = [\"pm\", \"core\", \"app\"]\n",
        ),
        (
            "pm/Cargo.toml",
            "[package]\nname = \"pm\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [lib]\nproc-macro = true\n",
        ),
        (
            "pm/src/lib.rs",
            "use proc_macro::TokenStream;\n\
             #[proc_macro]\n\
             pub fn answer(_input: TokenStream) -> TokenStream {\n\
                 \"42\".parse().unwrap()\n\
             }\n",
        ),
        (
            "core/Cargo.toml",
            "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\npm = { path = \"../pm\" }\n",
        ),
        ("core/src/data.txt", "hello-path-dag"),
        (
            "core/src/lib.rs",
            "#[deprecated(note = \"warn-replay-check\")]\n\
             pub fn old_helper() -> u32 { 1 }\n\
             pub fn value() -> String {\n\
                 let unused_var = 9;\n\
                 format!(\"{}:{}:{}\", pm::answer!(), include_str!(\"data.txt\"), file!())\n\
             }\n\
             #[cfg(test)]\n\
             mod tests {\n\
                 #[test]\n\
                 fn works() {\n\
                     assert!(super::value().starts_with(\"42:hello-path-dag:\"));\n\
                 }\n\
             }\n",
        ),
        (
            "app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\ncore = { path = \"../core\" }\n",
        ),
        (
            "app/src/main.rs",
            "fn main() {\n\
                 println!(\"{}\", core::value());\n\
             }\n",
        ),
    ];
    let lock_pkgs: &[(&str, &[&str])] = &[("app", &["core"]), ("core", &["pm"]), ("pm", &[])];
    let wt_a = dir.join("wtA");
    let wt_b = dir.join("sessions/nested/wtB");
    setup_path_repo(&home, &wt_a, &files, lock_pkgs);
    setup_path_repo(&home, &wt_b, &files, lock_pkgs);
    settle();

    // Publish in wtA and hit in wtB across build, check, clippy, release, and test --no-run.
    for args in [
        &["build"][..],
        &["check"][..],
        &["clippy"][..],
        &["build", "--release"][..],
    ] {
        let (first, first_err) = run_engine_ok(&home, &wt_a, args);
        assert!(
            first["executed"].as_u64().unwrap() > 0,
            "wtA {args:?}: {first}"
        );
        let (second, second_err) = run_engine_ok(&home, &wt_b, args);
        assert_all_hits(&second, &format!("wtB {args:?}"));
        if args != ["check"] {
            assert!(
                second_err.contains("unused_var") || args == ["clippy"],
                "wtB {args:?} did not replay warning: {second_err}\nwtA: {first_err}"
            );
        }
        if args == ["build"] || args == ["build", "--release"] {
            let core_u = unit(&second, "core 0.1.0 (lib)");
            let app_u = unit(&second, "app 0.1.0 (bin app)");
            assert_eq!(core_u["stable_path_eligible"], true, "{core_u}");
            assert_eq!(app_u["stable_path_eligible"], true, "{app_u}");
        }
    }

    let out_a = run_bin(&wt_a, "debug");
    let out_b = run_bin(&wt_b, "debug");
    assert_eq!(out_a, out_b);
    assert_eq!(out_b, "42:hello-path-dag:core/src/lib.rs");
    let wt_a_str = wt_a.to_string_lossy();
    let wt_b_str = wt_b.to_string_lossy();
    for profile in ["debug", "release"] {
        let bin_bytes = std::fs::read(wt_b.join("target").join(profile).join("app")).expect("bin");
        assert!(
            !bin_bytes
                .windows(wt_a_str.len())
                .any(|w| w == wt_a_str.as_bytes()),
            "{profile} binary leaked wtA path"
        );
        assert!(
            !bin_bytes
                .windows(wt_b_str.len())
                .any(|w| w == wt_b_str.as_bytes()),
            "{profile} binary leaked wtB path"
        );
    }

    // Byte-for-byte identity against an empty-store local rebuild in wtB.
    let fetched_debug = std::fs::read(wt_b.join("target/debug/app")).expect("fetched debug");
    let fetched_release = std::fs::read(wt_b.join("target/release/app")).expect("fetched release");
    clear_store(&home);
    remove_tree(&home.join("build/engine/dirs"));
    let (rebuilt_dbg, _) = run_engine_ok(&home, &wt_b, &["build"]);
    assert_eq!(rebuilt_dbg["shared_hits"], 0);
    let (rebuilt_rel, _) = run_engine_ok(&home, &wt_b, &["build", "--release"]);
    assert_eq!(rebuilt_rel["shared_hits"], 0);
    assert_eq!(
        std::fs::read(wt_b.join("target/debug/app")).expect("rebuilt debug"),
        fetched_debug,
        "debug binary differed from empty-store rebuild"
    );
    assert_eq!(
        std::fs::read(wt_b.join("target/release/app")).expect("rebuilt release"),
        fetched_release,
        "release binary differed from empty-store rebuild"
    );

    // `test --no-run` hits upstream Lib/proc-macro crates in build/shared/ while
    // test targets stay checkout-scoped.
    let (test_a, _) = run_engine_ok(&home, &wt_a, &["test", "--no-run"]);
    assert!(test_a["executed"].as_u64().unwrap() > 0);
    let (test_b, _) = run_engine_ok(&home, &wt_b, &["test", "--no-run"]);
    assert_eq!(test_b["executed_portable"], 0, "{test_b}");
    let core_test = unit(&test_b, "core 0.1.0 (lib test)");
    assert_eq!(core_test["scope"], "checkout", "{core_test}");
}

#[test]
fn test_shared_path_concurrent_two_branches() {
    let dir = xqua_test_support::scratch("shared-path-two-branches");
    let home = path_home(&dir);
    let make_files = |branch_val: &str| -> Vec<(&'static str, String)> {
        vec![
            (
                "Cargo.toml",
                "[workspace]\nresolver = \"2\"\nmembers = [\"shared_lib\", \"branch_lib\", \"app\"]\n".to_string(),
            ),
            (
                "shared_lib/Cargo.toml",
                "[package]\nname = \"shared_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n".to_string(),
            ),
            (
                "shared_lib/src/lib.rs",
                "pub fn common() -> &'static str { \"shared\" }\n".to_string(),
            ),
            (
                "branch_lib/Cargo.toml",
                "[package]\nname = \"branch_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n".to_string(),
            ),
            (
                "branch_lib/src/lib.rs",
                format!("pub fn branch() -> &'static str {{ \"{branch_val}\" }}\n"),
            ),
            (
                "app/Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [dependencies]\nshared_lib = { path = \"../shared_lib\" }\nbranch_lib = { path = \"../branch_lib\" }\n"
                    .to_string(),
            ),
            (
                "app/src/main.rs",
                "fn main() {\n    println!(\"{} {}\", shared_lib::common(), branch_lib::branch());\n}\n".to_string(),
            ),
        ]
    };
    let lock_pkgs: &[(&str, &[&str])] = &[
        ("app", &["branch_lib", "shared_lib"]),
        ("branch_lib", &[]),
        ("shared_lib", &[]),
    ];
    let wt_a = dir.join("wtA");
    let wt_b = dir.join("wtB");
    let wt_c = dir.join("wtC");
    let files_a = make_files("alpha");
    let files_b = make_files("beta");
    let refs_a: Vec<(&str, &str)> = files_a.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let refs_b: Vec<(&str, &str)> = files_b.iter().map(|(k, v)| (*k, v.as_str())).collect();
    setup_path_repo(&home, &wt_a, &refs_a, lock_pkgs);
    setup_path_repo(&home, &wt_b, &refs_b, lock_pkgs);
    setup_path_repo(&home, &wt_c, &refs_b, lock_pkgs);
    settle();

    let children = [
        command(&home, &wt_a)
            .args(["build", "--json"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn wtA"),
        command(&home, &wt_b)
            .args(["build", "--json"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn wtB"),
    ];
    let mut pres = Vec::new();
    for child in children {
        let out = child.wait_with_output().expect("wait");
        ok(&out, "concurrent branch build");
        let data = json(&out)["data"].clone();
        pres.push(
            unit(&data, "branch_lib 0.1.0 (lib)")["pre"]
                .as_str()
                .unwrap()
                .to_string(),
        );
    }
    assert_eq!(
        pres[0], pres[1],
        "branch_lib pre must match across branches"
    );
    assert!(
        !events(&home)
            .iter()
            .any(|e| e["kind"] == "build.shared_divergent"),
        "distinct branches must not collide or poison"
    );
    let pre_dir = home
        .join("build/shared/u")
        .join(&pres[0][..2])
        .join(&pres[0]);
    let key_dirs: Vec<_> = std::fs::read_dir(&pre_dir)
        .expect("pre_dir")
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .collect();
    assert_eq!(
        key_dirs.len(),
        2,
        "both branch keys must coexist under one pre: {key_dirs:?}"
    );
    assert_eq!(run_bin(&wt_a, "debug"), "shared alpha");
    assert_eq!(run_bin(&wt_b, "debug"), "shared beta");

    // Third checkout matching branch B hits every unit (including branch_lib) cleanly.
    let (data_c, _) = run_engine_ok(&home, &wt_c, &["build"]);
    assert_all_hits(&data_c, "wtC matches branch B");
    assert_eq!(run_bin(&wt_c, "debug"), "shared beta");
}

#[test]
fn test_shared_path_attack_manifest_dir_and_outside_inputs() {
    let dir = xqua_test_support::scratch("shared-path-attacks");
    let home = path_home(&dir);
    let make_repo = |ws: &Path, tag: &str| {
        let outside_rs = format!("pub fn ext() -> &'static str {{ \"ext-{tag}\" }}\n");
        let outside_txt = format!("txt-{tag}");
        let files: Vec<(&str, &str)> = vec![
            (
                "Cargo.toml",
                "[workspace]\nresolver = \"2\"\nmembers = [\"env_manifest\", \"opt_manifest\", \"dotdot_path\", \"sym_alias\", \"with_script\"]\n",
            ),
            ("outside.rs", &outside_rs),
            ("outside.txt", &outside_txt),
            (
                "env_manifest/Cargo.toml",
                "[package]\nname = \"env_manifest\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            (
                "env_manifest/src/lib.rs",
                "pub fn dir() -> &'static str { env!(\"CARGO_MANIFEST_DIR\") }\n",
            ),
            (
                "opt_manifest/Cargo.toml",
                "[package]\nname = \"opt_manifest\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            (
                "opt_manifest/src/lib.rs",
                "pub fn path() -> &'static str { option_env!(\"CARGO_MANIFEST_PATH\").unwrap_or(\"\") }\n",
            ),
            (
                "dotdot_path/Cargo.toml",
                "[package]\nname = \"dotdot_path\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            (
                "dotdot_path/src/lib.rs",
                "#[path = \"../../outside.rs\"]\nmod outside;\n\
                 pub fn val() -> String {\n    format!(\"{}:{}\", outside::ext(), include_str!(\"../../outside.txt\"))\n}\n",
            ),
            (
                "sym_alias/Cargo.toml",
                "[package]\nname = \"sym_alias\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("sym_alias/src/real.rs", "pub fn sym() -> u32 { 7 }\n"),
            (
                "sym_alias/src/lib.rs",
                "#[path = \"alias.rs\"]\npub mod alias;\n",
            ),
            (
                "with_script/Cargo.toml",
                "[package]\nname = \"with_script\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            (
                "with_script/build.rs",
                "fn main() {\n\
                     let out = std::env::var(\"OUT_DIR\").unwrap();\n\
                     std::fs::write(std::path::Path::new(&out).join(\"gen.rs\"), \"pub const G: u32 = 11;\\n\").unwrap();\n\
                 }\n",
            ),
            (
                "with_script/src/lib.rs",
                "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\n",
            ),
        ];
        let lock_pkgs: &[(&str, &[&str])] = &[
            ("dotdot_path", &[]),
            ("env_manifest", &[]),
            ("opt_manifest", &[]),
            ("sym_alias", &[]),
            ("with_script", &[]),
        ];
        setup_path_repo(&home, ws, &files, lock_pkgs);
        std::os::unix::fs::symlink(
            ws.join("sym_alias/src/real.rs"),
            ws.join("sym_alias/src/alias.rs"),
        )
        .expect("symlink alias");
        commit_repo(ws, "add symlink");
    };

    let wt_a = dir.join("wtA");
    let wt_b = dir.join("wtB");
    make_repo(&wt_a, "A");
    make_repo(&wt_b, "B");
    settle();

    let (da, _) = run_engine_ok(&home, &wt_a, &["build", "--workspace"]);
    assert_eq!(
        unit(&da, "env_manifest 0.1.0 (lib)")["shared"],
        "withheld:checkout_env"
    );
    assert_eq!(
        unit(&da, "opt_manifest 0.1.0 (lib)")["shared"],
        "withheld:checkout_env"
    );
    let dotdot_a = unit(&da, "dotdot_path 0.1.0 (lib)");
    assert_eq!(dotdot_a["shared"], "withheld:outside_pkg");
    // `include_str!("../../outside.txt")` is named from the workspace root.
    let named = dotdot_a["shared_withheld_path"].as_str();
    assert!(
        matches!(named, Some("outside.rs" | "outside.txt")),
        "{dotdot_a}"
    );
    assert_eq!(dotdot_a["stable_path_eligible"], false);
    let sym_a = unit(&da, "sym_alias 0.1.0 (lib)");
    assert_eq!(sym_a["shared"], "withheld:outside_pkg");
    assert_eq!(sym_a["stable_path_eligible"], false);

    // Build script compile is portable/published; its Target::Run and consumer lib stay checkout.
    assert_eq!(
        unit(&da, "with_script 0.1.0 (build-script)")["shared"],
        "published"
    );
    assert_eq!(
        unit(&da, "with_script 0.1.0 (build-script run)")["scope"],
        "checkout"
    );
    let with_script_lib = unit(&da, "with_script 0.1.0 (lib)");
    assert_eq!(with_script_lib["scope"], "checkout");
    assert_eq!(with_script_lib["stable_path_eligible"], false);

    // Warm no-op in wtA must still be 0 executions (withheld units wrote local slots).
    let (warm_a, _) = run_engine_ok(&home, &wt_a, &["build", "--workspace"]);
    assert_eq!(warm_a["executed"], 0, "{warm_a}");

    // wtB must not hit any withheld unit and must build with_script using shared build-script bin.
    let (db, _) = run_engine_ok(&home, &wt_b, &["build", "--workspace"]);
    for name in [
        "env_manifest 0.1.0 (lib)",
        "opt_manifest 0.1.0 (lib)",
        "dotdot_path 0.1.0 (lib)",
        "sym_alias 0.1.0 (lib)",
    ] {
        let u = unit(&db, name);
        assert_ne!(u["shared"], "hit", "{name} leaked across checkouts: {u}");
    }
    assert_eq!(
        unit(&db, "with_script 0.1.0 (build-script)")["shared"],
        "hit"
    );
}

#[test]
fn test_shared_path_attack_nondeterministic_proc_macro_and_tamper() {
    let dir = xqua_test_support::scratch("shared-path-poison-tamper");
    let home = path_home(&dir);
    let lock_pkgs: &[(&str, &[&str])] = &[("app", &["core", "pm"]), ("core", &[]), ("pm", &[])];

    let nondet_pm_files = vec![
        (
            "Cargo.toml",
            "[workspace]\nresolver = \"2\"\nmembers = [\"pm\", \"core\", \"app\"]\n".to_string(),
        ),
        (
            "pm/Cargo.toml",
            "[package]\nname = \"pm\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [lib]\nproc-macro = true\n"
                .to_string(),
        ),
        (
            "pm/src/lib.rs",
            "use proc_macro::TokenStream;\n\
             #[proc_macro]\n\
             pub fn stamp(_input: TokenStream) -> TokenStream {\n\
                 std::thread::sleep(std::time::Duration::from_secs(2));\n\
                 let ns = std::time::SystemTime::now()\n\
                     .duration_since(std::time::UNIX_EPOCH)\n\
                     .unwrap()\n\
                     .as_nanos();\n\
                 format!(\"\\\"{ns}\\\"\").parse().unwrap()\n\
             }\n"
            .to_string(),
        ),
        (
            "core/Cargo.toml",
            "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n".to_string(),
        ),
        (
            "core/src/lib.rs",
            "pub fn label() -> &'static str { \"alpha\" }\n".to_string(),
        ),
        (
            "app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\npm = { path = \"../pm\" }\ncore = { path = \"../core\" }\n"
                .to_string(),
        ),
        (
            "app/src/main.rs",
            "fn main() {\n    println!(\"{}:{}\", pm::stamp!(), core::label());\n}\n".to_string(),
        ),
    ];
    let wt_a = dir.join("wtA");
    let wt_b = dir.join("wtB");
    let wt_c = dir.join("wtC");
    let wt_d = dir.join("wtD");
    let refs_nondet: Vec<(&str, &str)> = nondet_pm_files
        .iter()
        .map(|(k, v)| (*k, v.as_str()))
        .collect();
    setup_path_repo(&home, &wt_a, &refs_nondet, lock_pkgs);
    setup_path_repo(&home, &wt_b, &refs_nondet, lock_pkgs);
    setup_path_repo(&home, &wt_c, &refs_nondet, lock_pkgs);

    // Sibling branch wtD edits app/src/main.rs (new key under the SAME pre for `app`).
    let mut sibling_files = nondet_pm_files.clone();
    sibling_files[6].1 =
        "fn main() {\n    println!(\"sibling:{}\", core::label());\n}\n".to_string();
    let refs_sib: Vec<(&str, &str)> = sibling_files
        .iter()
        .map(|(k, v)| (*k, v.as_str()))
        .collect();
    setup_path_repo(&home, &wt_d, &refs_sib, lock_pkgs);
    let wt_e = dir.join("wtE");
    setup_path_repo(&home, &wt_e, &refs_sib, lock_pkgs);
    settle();

    let (first_a, _) = run_engine_ok(&home, &wt_a, &["build"]);
    let app_a = unit(&first_a, "app 0.1.0 (bin app)");
    assert_eq!(app_a["shared"], "published", "{app_a}");
    let app_pre = app_a["pre"].as_str().unwrap().to_string();
    let app_key_a = app_a["key"].as_str().unwrap().to_string();
    let app_dir = home
        .join("build/shared/u")
        .join(&app_pre[..2])
        .join(&app_pre);
    let entry = app_dir.join(&app_key_a);
    let poison = app_dir.join(format!("{app_key_a}.poisoned"));

    // wtB finds no entry for `app` and compiles it. The entry of wtA is back before
    // that compile ends, so wtB compares its result with it.
    // Not in `dir`, which is on the way to the sources: a folder and the one above it that
    // both change during a compile count as moved.
    let aside = home.join("entry");
    writable_tree(&entry);
    std::fs::rename(&entry, &aside).expect("move aside");
    let child = command(&home, &wt_b)
        .args(["build", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn wtB");
    wait_for(&home.join("build/shared/scratch").join(&app_pre));
    assert!(!poison.exists());
    std::fs::create_dir_all(&app_dir).expect("emptied by the cleanup");
    std::fs::rename(&aside, &entry).expect("move back");
    let out = child.wait_with_output().expect("wait wtB");
    ok(&out, "wtB");
    let app_b = unit(&json(&out)["data"], "app 0.1.0 (bin app)");
    assert_eq!(app_b["shared"], "divergent", "{app_b}");
    assert!(poison.exists());
    assert!(
        events(&home)
            .iter()
            .any(|e| e["kind"] == "build.shared_divergent")
    );

    // Hold 23s (`store.lock` shared) so preflight GC does not sweep `<keyA>.poisoned`
    // before wtC/wtD/wtE observe per-key poison isolation directly on disk.
    let store_lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(home.join("build/shared/store.lock"))
        .expect("store lock");
    store_lock.lock_shared().expect("23s");

    // wtC (same keyA) sees per-key poison; sibling wtD (keyB under same pre) still publishes,
    // and wtE hits keyB!
    let (dc, _) = run_engine_ok(&home, &wt_c, &["build"]);
    let app_c = unit(&dc, "app 0.1.0 (bin app)");
    assert_eq!(app_c["placement"], "fallback:poisoned", "{app_c}");
    assert_eq!(app_c["shared"], "poisoned", "{app_c}");

    let (dd, _) = run_engine_ok(&home, &wt_d, &["build"]);
    let app_d = unit(&dd, "app 0.1.0 (bin app)");
    assert_eq!(app_d["pre"], app_pre, "sibling shares pre");
    assert_ne!(app_d["key"], app_key_a, "sibling has distinct key");
    assert_eq!(app_d["shared"], "published", "{app_d}");

    let (de, _) = run_engine_ok(&home, &wt_e, &["build"]);
    assert_eq!(unit(&de, "app 0.1.0 (bin app)")["shared"], "hit");
    store_lock.unlock().expect("unlock 23s");

    // Tamper with core's published artifact and verify fetch detects corruption,
    // poisons core's key, falls back locally, and still succeeds.
    let core_u = unit(&de, "core 0.1.0 (lib)");
    let core_pre = core_u["pre"].as_str().unwrap();
    let core_key = core_u["key"].as_str().unwrap();
    let core_link = home
        .join("build/shared/u")
        .join(&core_pre[..2])
        .join(core_pre)
        .join(core_key)
        .join("link");
    std::fs::set_permissions(&core_link, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(&core_link, b"tampered-bytes").unwrap();
    std::fs::set_permissions(&core_link, std::fs::Permissions::from_mode(0o444)).unwrap();

    let wt_tamper = dir.join("wtTamper");
    setup_path_repo(&home, &wt_tamper, &refs_sib, lock_pkgs);
    settle();
    let (dt, _) = run_engine_ok(&home, &wt_tamper, &["build"]);
    assert_eq!(
        unit(&dt, "core 0.1.0 (lib)")["placement"],
        "fallback:corrupt"
    );
    assert_eq!(unit(&dt, "core 0.1.0 (lib)")["shared"], "poisoned");
    assert!(
        events(&home)
            .iter()
            .any(|e| e["kind"] == "build.shared_corrupt"),
        "expected build.shared_corrupt on tampered artifact"
    );
    assert_eq!(run_bin(&wt_tamper, "debug"), "sibling:alpha");
}

#[test]
fn test_shared_path_gate_verifies_bytes() {
    let dir = xqua_test_support::scratch("shared-path-gate");
    let home = path_home(&dir);
    let files: Vec<(&str, &str)> = vec![
        (
            "Cargo.toml",
            "[workspace]\nresolver = \"2\"\nmembers = [\"core\", \"app\"]\n",
        ),
        (
            "core/Cargo.toml",
            "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        (
            "core/src/lib.rs",
            "pub fn msg() -> &'static str { \"v1\" }\n",
        ),
        (
            "app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\ncore = { path = \"../core\" }\n",
        ),
        (
            "app/src/main.rs",
            "fn main() {\n    println!(\"{}\", core::msg());\n}\n",
        ),
    ];
    let lock_pkgs: &[(&str, &[&str])] = &[("app", &["core"]), ("core", &[])];
    let wt_a = dir.join("wtA");
    let origin = dir.join("origin");
    setup_path_repo(&home, &wt_a, &files, lock_pkgs);
    setup_path_repo(&home, &origin, &files, lock_pkgs);
    settle();

    // Producer dev build in wtA populates build/shared/.
    let (dev_a, _) = run_engine_ok(&home, &wt_a, &["build"]);
    let dev_checkout = dev_a["receipt"]["checkout_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(unit(&dev_a, "core 0.1.0 (lib)")["shared"], "published");

    // Set up a workspace + session for `origin` and run `xqua run --gate build`.
    let added = xqua(
        &home,
        &dir,
        &["repo", "add", origin.to_str().unwrap(), "--json"],
    );
    ok(&added, "repo add");
    let repo_id = json(&added)["data"]["repo_id"]
        .as_str()
        .expect("repo_id")
        .to_string();
    let xws = dir.join("xws");
    ok(
        &xqua(
            &home,
            &dir,
            &["workspace", "init", xws.to_str().unwrap(), "--name", "xws"],
        ),
        "workspace init",
    );
    std::fs::write(
        xws.join("xqua.toml"),
        format!(
            "[workspace]\nschema = 1\nname = \"xws\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [sessions]\nlanding = \"gated\"\n\n[gates]\nrequired = []\n\n\
             [[gates.checks]]\nname = \"build\"\nargv = [\"xqua\", \"build\"]\n"
        ),
    )
    .expect("xqua.toml");
    let created = xqua(
        &home,
        &xws,
        &[
            "session",
            "new",
            "--workspace",
            "xws",
            "--repo",
            "origin",
            "--slug",
            "s1",
            "--json",
        ],
    );
    ok(&created, "session new");
    let created_json = json(&created);
    let session = created_json["data"]["id"].as_str().unwrap().to_string();
    let worktree = PathBuf::from(
        created_json["data"]["repos"][0]["worktree"]
            .as_str()
            .unwrap(),
    );
    ok(
        &xqua(&home, &worktree, &["session", "open", &session]),
        "session open",
    );
    settle();

    let gate = xqua(
        &home,
        &worktree,
        &[
            "run", "--gate", "build", "--in", &session, "--json", "--", "xqua", "build",
        ],
    );
    ok(&gate, "gate build hit");

    let receipts_dir = home.join("build/receipts");
    let mut receipts: Vec<Value> = std::fs::read_dir(&receipts_dir)
        .expect("receipts")
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("engine-"))
        .map(|e| serde_json::from_slice(&std::fs::read(e.path()).unwrap()).unwrap())
        .filter(|r: &Value| r["purpose"] == "gate")
        .collect();
    receipts.sort_by_key(|r| r["ended_at_ms"].as_u64().unwrap_or(0));
    let gate_receipt = receipts.pop().expect("gate receipt");
    let gate_units = gate_receipt["units"].as_array().unwrap();
    let core_gate = gate_units
        .iter()
        .find(|u| u["unit"] == "core 0.1.0 (lib)")
        .unwrap();
    assert_eq!(core_gate["fresh"], false);
    assert_eq!(core_gate["placement"], "shared");
    assert_eq!(core_gate["shared"], "hit");
    let from = gate_receipt["shared_from"].as_array().expect("shared_from");
    assert!(
        from.iter().any(|f| {
            f["unit"] == "core 0.1.0 (lib)"
                && f["purpose"] == "dev"
                && f["checkout_id"] == dev_checkout
        }),
        "missing shared_from provenance for path crate in gate: {from:?}"
    );
    assert_eq!(run_bin(&worktree, "debug"), "v1");

    // Edit committed HEAD in worktree: gate re-hashes byte-for-byte, misses wtA's entry,
    // and rebuilds with v2.
    write(
        &worktree.join("core/src/lib.rs"),
        "pub fn msg() -> &'static str { \"v2\" }\n",
    );
    commit_repo(&worktree, "v2");
    settle();
    let gate2 = xqua(
        &home,
        &worktree,
        &[
            "run", "--gate", "build", "--in", &session, "--json", "--", "xqua", "build",
        ],
    );
    ok(&gate2, "gate build v2");
    assert_eq!(run_bin(&worktree, "debug"), "v2");
}

// ---- results of runs under another sandbox

/// Published results of an unconfined build serve other unconfined builds and
/// never a `--sandbox require` run, which publishes its own.
#[test]
fn test_shared_require_takes_no_off_result() {
    let fx = standard("shared-sandbox-flag");
    fx.config("\n[build]\nsandbox = \"off\"\n");
    let [one, two, three, four] = ["one", "two", "three", "four"].map(|c| fx.checkout(c, ""));
    settle();
    let open = fx.engine_ok(&one, &["build"]);
    assert_eq!(open["receipt"]["sandbox"], "off", "{open}");
    assert_eq!(unit(&open, PM_LIB)["shared"], "published", "{open}");
    assert_all_hits(&fx.engine_ok(&two, &["build"]), "control under off");

    let require = ["build", "--sandbox", "require"];
    let confined = fx.engine_ok(&three, &require);
    assert_eq!(confined["shared_hits"], 0, "{confined}");
    assert_eq!(confined["executed"], confined["units"], "{confined}");
    assert_all_hits(&fx.engine_ok(&four, &require), "control under require");
}

/// `(reused, pre)` of the registry proc macro, the unit a gate may take from
/// the store or its checkout.
fn registry_unit(receipt: &Value) -> (bool, String) {
    let units = receipt["units"].as_array().expect("units");
    let pm = units.iter().find(|u| u["unit"] == PM_LIB).expect(PM_LIB);
    let reused = pm["fresh"] == true || pm["shared"] == "hit";
    (reused, pm["pre"].as_str().expect("pre").to_string())
}

/// A gate shares compile results with plain builds unless exactly one of the
/// two runs without a sandbox. Then neither takes the other's.
#[test]
fn test_shared_gate_sandbox_off_on_one_side_only() {
    for (build, gates) in [
        // An entry without `sandbox` is a gate with default settings.
        ("auto", [("", true), ("require", true), ("off", false)]),
        ("off", [("off", true), ("auto", false), ("require", false)]),
    ] {
        // No build scripts: a gate runs those itself, so units that read them
        // differ from a plain build's in any case.
        let dir = xqua_test_support::scratch(&format!("shared-gate-{build}"));
        let main = "fn main() {\n    println!(\"{}\", pmreg::answer!());\n}\n";
        let fx = Fx::new(dir.clone(), dir, vec![RegCrate::pmreg()], main, None);
        fx.config(&format!("\n[build]\nsandbox = \"{build}\"\n"));
        let one = fx.checkout("one", "");
        let origin = fx.checkout("origin", "");
        settle();
        let plain = fx.engine_ok(&one, &["build"]);
        assert_eq!(unit(&plain, PM_LIB)["shared"], "published", "{plain}");
        let (_, plain_pre) = registry_unit(&plain["receipt"]);

        let added = xqua(
            &fx.home,
            &fx.dir,
            &["repo", "add", origin.to_str().unwrap(), "--json"],
        );
        ok(&added, "repo add");
        let xws = fx.dir.join("xws");
        ok(
            &xqua(
                &fx.home,
                &fx.dir,
                &["workspace", "init", xws.to_str().unwrap(), "--name", "xws"],
            ),
            "workspace init",
        );
        let mut toml = format!(
            "[workspace]\nschema = 1\nname = \"xws\"\n\
             members = [{{ repo = {}, pin = \"main\" }}]\n\n\
             [sessions]\nlanding = \"gated\"\n\n[gates]\nrequired = []\n",
            json(&added)["data"]["repo_id"]
        );
        for (mode, _) in gates {
            toml.push_str(&format!(
                "\n[[gates.checks]]\nname = \"g{mode}\"\nargv = [\"xqua\", \"build\"]\n"
            ));
            if !mode.is_empty() {
                toml.push_str(&format!("sandbox = \"{mode}\"\n"));
            }
        }
        std::fs::write(xws.join("xqua.toml"), toml).expect("xqua.toml");
        common::allow(&fx.home, &xws, "sandbox_off = [\"gate:goff\"]");
        let created = xqua(
            &fx.home,
            &xws,
            &[
                "session",
                "new",
                "--workspace",
                "xws",
                "--repo",
                "origin",
                "--slug",
                "s1",
                "--json",
            ],
        );
        ok(&created, "session new");
        let created = json(&created)["data"].clone();
        let session = created["id"].as_str().expect("id");
        let worktree = PathBuf::from(created["repos"][0]["worktree"].as_str().expect("worktree"));
        ok(
            &xqua(&fx.home, &worktree, &["session", "open", session]),
            "session open",
        );
        settle();

        for (mode, shares) in gates {
            let what = format!("build {build}, gate {mode:?}");
            let gate = format!("g{mode}");
            let args = ["run", "--gate", &gate, "--in", session, "--json", "--"];
            let run = xqua(
                &fx.home,
                &worktree,
                &[&args[..], &["xqua", "build"]].concat(),
            );
            ok(&run, &what);
            let receipt = last_gate_receipt(&fx.home);
            let (reused, pre) = registry_unit(&receipt);
            assert_eq!(reused, shares, "{what}: {receipt}");
            assert_eq!(pre == plain_pre, shares, "{what}: {receipt}");

            // The gate left its own `app` in the checkout.
            let after = fx.engine_ok(&worktree, &["build"]);
            let app = unit(&after, "app 0.1.0 (bin app)");
            assert_eq!(app["fresh"], shares, "{what}: {after}");
        }
    }
}

fn last_gate_receipt(home: &Path) -> Value {
    std::fs::read_dir(home.join("build/receipts"))
        .expect("receipts")
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("engine-"))
        .map(|e| serde_json::from_slice(&std::fs::read(e.path()).unwrap()).unwrap())
        .filter(|r: &Value| r["purpose"] == "gate")
        .max_by_key(|r| r["ended_at"].as_u64())
        .expect("gate receipt")
}

// ---- native tasks

/// Remove the sandbox label from the JSON files below `dir` that match, as in
/// files of a version that did not record it. Returns how many had one.
fn strip_labels(dir: &Path, matches: &dyn Fn(&Path) -> bool) -> usize {
    let mut found = 0;
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_symlink() {
            continue;
        }
        if path.is_dir() {
            found += strip_labels(&path, matches);
        } else if matches(&path)
            && let Ok(mut value) =
                serde_json::from_slice::<Value>(&std::fs::read(&path).expect("read"))
            && let Some(map) = value.as_object_mut()
            && map.remove("sandbox").is_some()
        {
            map.remove("sandbox_network");
            let mode = std::fs::metadata(&path).expect("meta").permissions();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
            std::fs::write(&path, value.to_string()).expect("write");
            std::fs::set_permissions(&path, mode).expect("chmod");
            found += 1;
        }
    }
    found
}

/// A native task takes no result of project code without a sandbox label: not from
/// the checkout, not from the shared store, and not from a remote cache. Results of
/// other code stay usable.
#[test]
fn test_native_task_reruns_unlabelled_project_code() {
    const APP: &str = "app 0.1.0 (bin app)";
    const APP_RUN: &str = "app 0.1.0 (build-script run)";
    let mut fx = standard("shared-native");
    let checkout = |fx: &Fx, name: &str| {
        let ws = fx.checkout(name, "");
        write(
            &ws.join("xqua.toml"),
            "[workspace]\nschema = 1\nname = \"n\"\nmembers = []\n\n[[tasks]]\nname = \"t\"\n\
             argv = [\"xqua\", \"build\", \"--json\"]\n",
        );
        ws
    };
    let native = |fx: &Fx, ws: &Path, env: &[(&str, &str)]| {
        let out = command(&fx.home, ws)
            .envs(env.iter().copied())
            .args(["task", "run", "t"])
            .output()
            .expect("run xqua");
        ok(&out, "native build");
        common::first_json(&out)["data"].clone()
    };
    let assert_reran = |data: &Value, what: &str| {
        for label in [GEN_RUN, APP_RUN, APP] {
            assert!(executed(data, label), "{what}: {label}: {data}");
        }
        assert!(!executed(data, PM_LIB), "{what}: {data}");
    };

    let one = checkout(&fx, "one");
    settle();
    fx.engine_ok(&one, &["build"]);
    let labelled = native(&fx, &one, &[]);
    assert_eq!(labelled["executed"], 0, "control: {labelled}");

    let slots = strip_labels(&fx.home.join("build/engine"), &|_| true);
    let store = fx.home.join("build/shared");
    let entries = strip_labels(&store, &|path| path.ends_with("entry.json"));
    assert!(slots > 0 && entries > 0, "{slots} slots, {entries} entries");
    assert_reran(&native(&fx, &one, &[]), "slots");
    let again = native(&fx, &one, &[]);
    assert_eq!(again["executed"], 0, "{again}");

    let two = checkout(&fx, "two");
    settle();
    assert_reran(&native(&fx, &two, &[]), "shared entries");

    let url = format!("file://{}", fx.dir.join("mirror").display());
    std::fs::create_dir_all(fx.dir.join("mirror")).expect("mirror");
    let push = command(&fx.home, &two)
        .env("XQUA_REMOTE_URL", &url)
        .env("XQUA_REMOTE_MODE", "read-write")
        .args(["remote", "push", "--shared", "--json"])
        .output()
        .expect("push");
    ok(&push, "remote push");
    fx.home = fx.dir.join("other");
    std::fs::create_dir_all(&fx.home).expect("home");
    fx.config("");
    let three = checkout(&fx, "three");
    settle();
    let env = [
        ("XQUA_REMOTE_URL", url.as_str()),
        ("XQUA_REMOTE_MODE", "read"),
    ];
    let remote = native(&fx, &three, &env);
    assert_reran(&remote, "remote entries");
    assert!(
        units(&remote).iter().any(|unit| unit["remote_hit"] == true),
        "control: the remote serves other units: {remote}"
    );
}

/// The remote cache is the one that was configured when the first task started, also
/// when a task changes `xqua.toml`, and `--no-remote` asks nobody.
#[test]
fn test_native_task_keeps_the_remote_of_the_start() {
    let fx = standard("shared-native-remote");
    let ws = fx.checkout("one", "");
    let [first, second] = [(), ()].map(|()| RegistryServer::start(Vec::new()).expect("server"));
    let configure = |argv: &str| {
        let point = format!(
            "sed 's|{}|{}|' xqua.toml > new && cat new > xqua.toml",
            first.url(),
            second.url()
        );
        write(
            &ws.join("xqua.toml"),
            &format!(
                "[workspace]\nschema = 1\nname = \"n\"\nmembers = []\n\n\
                 [remote]\nurl = \"{}\"\nmode = \"read\"\n\n\
                 [[tasks]]\nname = \"point\"\nargv = [\"sh\", \"-c\", {:?}]\ncache = false\n\n\
                 [[tasks]]\nname = \"t\"\nargv = {argv}\ndepends_on = [\"point\"]\n",
                first.url(),
                point,
            ),
        );
        let _ = std::fs::remove_dir_all(ws.join("target"));
        clear_store(&fx.home);
        first.clear();
    };
    let run = |args: &[&str]| {
        let out = command(&fx.home, &ws)
            .env("XQUA_REMOTE_TOKEN", "secret-of-the-user")
            .args(["task", "run", "t"])
            .args(args)
            .output()
            .expect("run xqua");
        ok(&out, "native task");
        assert!(second.requests().is_empty(), "the task chose the remote");
        first.requests()
    };
    let entry = format!("remote = {{ url = \"{}\" }}", first.url());
    common::allow(&fx.home, &ws, &entry);
    settle();
    for argv in ["[\"xqua\", \"build\"]", "[\"xqua\", \"exec\"]"] {
        configure(argv);
        assert!(run(&["--no-remote"]).is_empty(), "{argv}: --no-remote");
        configure(argv);
        let asked = run(&[]);
        let changed = std::fs::read_to_string(ws.join("xqua.toml")).expect("xqua.toml");
        assert!(changed.contains(&second.url()), "control: {changed}");
        let token = asked
            .iter()
            .filter_map(|r| r.header("authorization"))
            .next();
        assert_eq!(
            token,
            Some("Bearer secret-of-the-user"),
            "{argv}: {asked:?}"
        );

        configure(argv);
        let dead = command(&fx.home, &ws)
            .env("XQUA_REMOTE_URL", "http://127.0.0.1:9")
            .args(["task", "run", "t", "--remote-require"])
            .output()
            .expect("run xqua");
        assert!(!dead.status.success(), "{argv}: a remote that is not there");
    }
}
