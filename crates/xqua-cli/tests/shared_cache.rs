//! Shared store process tests: registry units shared across the checkouts of
//! one home through `<home>/build/shared`, over a loopback fixture registry
//! and the real rustc 1.97.1. Every home and checkout lives under the cargo
//! target dir; no test reads ambient `XQUA_HOME`.

// These tests drive the real rustc and cargo 1.97.1 for Linux x86_64 and
// compare against that toolchain's exact behaviour. On any other target the
// file compiles to nothing, so the suite reports zero tests there.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::{
    collections::{BTreeMap, BTreeSet},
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
    /// the lib), records `NUM_JOBS` and `TMPDIR` in `OUT_DIR/env.txt`, and
    /// while `<ctl>/hold` exists starts a `setsid` waiter (outside the
    /// supervisor group, so it outlives a group kill with every inherited
    /// descriptor) and sleeps, touching `<ctl>/started`.
    fn genreg(ctl: &Path) -> Self {
        let build = format!(
            "use std::path::Path;\nfn main() {{\n    println!(\"cargo:rerun-if-changed=build.rs\");\n    println!(\"cargo:val=7\");\n    let ctl = Path::new({ctl:?});\n    if ctl.join(\"hold\").exists() {{\n        let wait = format!(\"while [ -e {{}} ]; do sleep 0.05; done\", ctl.join(\"hold\").display());\n        std::process::Command::new(\"setsid\").args([\"sh\", \"-c\", &wait]).spawn().unwrap();\n        std::fs::write(ctl.join(\"started\"), b\"\").unwrap();\n        while ctl.join(\"hold\").exists() {{\n            std::thread::sleep(std::time::Duration::from_millis(50));\n        }}\n    }}\n    let out = std::env::var(\"OUT_DIR\").unwrap();\n    let jobs = std::env::var(\"NUM_JOBS\").unwrap();\n    let tmp = std::env::var(\"TMPDIR\").unwrap_or_default();\n    std::fs::write(Path::new(&out).join(\"gen.rs\"), \"pub const GEN: u32 = 7;\\n\").unwrap();\n    std::fs::write(Path::new(&out).join(\"env.txt\"), format!(\"{{jobs}}\\n{{tmp}}\\n\")).unwrap();\n}}\n",
            ctl = ctl.display().to_string()
        );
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
                ("build.rs", &build),
            ],
        )
    }

    fn pmreg() -> Self {
        Self::new(
            "pmreg",
            &[
                (
                    "Cargo.toml",
                    &Self::manifest("pmreg", "[lib]\nproc-macro = true\n"),
                ),
                (
                    "src/lib.rs",
                    "use proc_macro::TokenStream;\n\n#[proc_macro]\npub fn answer(_input: TokenStream) -> TokenStream {\n    \"42\".parse().unwrap()\n}\n",
                ),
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
    let crates = vec![RegCrate::genreg(&ctl), RegCrate::pmreg()];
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
    // 2d: a script reading a file outside every checkout: two keys under
    // one `bs_pre`, so the second is a fallback.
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
        assert_eq!(unit(&da, run)["placement"], "shared");
        assert_eq!(run_bin(&a, "debug"), "one");
        write(&input, "two\n");
        touch_old(&input);
        let db = fx.engine_ok(&b, &["build"]);
        // `other_key`: B's lookup found A's entry under the same shared
        // `bs_pre` with another key. A fallback run reports its own
        // checkout-scoped pre, since its `OUT_DIR` is in the checkout.
        assert_eq!(unit(&db, run)["placement"], "fallback:other_key");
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
    let vendor = first["receipt"]["vendor_id"]
        .as_str()
        .map(|id| fx.home.join("build/vendor/dirs").join(id))
        .expect("vendor id");
    clear_store(&fx.home);
    remove_tree(&fx.home.join("build/engine/dirs"));
    let lib = vendor.join("pmreg-0.1.0/src/lib.rs");
    let mode = std::fs::metadata(&lib).unwrap().permissions();
    std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o644)).unwrap();
    // Same bytes, an mtime an hour ahead: the content and keys are
    // unchanged, and the file is inside the window of whatever unit start
    // reads it, however long the run takes to get there under load (a
    // fresh ctime alone is inside it only for about 1 s).
    let bytes = std::fs::read(&lib).unwrap();
    std::fs::write(&lib, &bytes).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&lib)
        .unwrap()
        .set_modified(std::time::SystemTime::now() + Duration::from_secs(3600))
        .unwrap();
    std::fs::set_permissions(&lib, mode).unwrap();
    let data = fx.engine_ok(&two, &["build"]);
    assert_eq!(unit(&data, PM_LIB)["shared"], "withheld:racy_vendor");
    assert_eq!(unit(&data, GEN_RUN)["shared"], "published");
    let warm = fx.engine_ok(&two, &["build"]);
    assert!(
        !executed(&warm, PM_LIB),
        "the withheld unit lost its local slot"
    );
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
/// process killed mid-run, the claim stays held by the script's `setsid`
/// waiter (which escapes the group kill, a known ceiling) until it exits.
#[test]
fn test_shared_claim_inherited_by_supervisor() {
    let fx = standard("shared-claim-inherit");
    // The script writes `<ctl>/started` and spawns a waiter outside the sandbox.
    fx.config("[build]\nsandbox = \"off\"\n");
    let one = fx.checkout("one", "");
    let two = fx.checkout("two", "");
    settle();
    let first = fx.engine_ok(&one, &["build"]);
    let pre = unit(&first, GEN_RUN)["pre"].as_str().unwrap().to_string();
    clear_store(&fx.home);
    remove_tree(&fx.home.join("build/engine/dirs"));
    let hold = fx.ctl.join("hold");
    write(&hold, "");
    // Removing `hold` ends the script and its waiter, even on a failure.
    struct Release(PathBuf);
    impl Drop for Release {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _release = Release(hold.clone());
    let mut child = fx.spawn(&two, &["build"]);
    wait_for(&fx.ctl.join("started"));
    child.kill().expect("kill xqua");
    let _ = child.wait();
    std::thread::sleep(Duration::from_millis(500));
    let probe = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(
            fx.home
                .join("build/shared/claims")
                .join(format!("{pre}.lock")),
        )
        .expect("claim");
    assert!(
        matches!(probe.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
        "the claim was released while a holder of its descriptor still ran"
    );
    std::fs::remove_file(&hold).expect("release the script");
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
    let data = fx.engine_ok(&two, &["build"]);
    assert_eq!(run_bin(&two, "debug"), "7 42 7");
    assert!(
        BTreeSet::from(["published", "hit"])
            .contains(unit(&data, GEN_RUN)["shared"].as_str().unwrap_or(""))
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
