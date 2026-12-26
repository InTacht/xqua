//! Process tests for the deterministic counts behind the hot-path bars, over a loopback fixture registry and
//! the real rustc 1.97.1. Every home and checkout lives under the cargo
//! target dir; no test reads ambient `XQUA_HOME`.

// These tests drive the real rustc and cargo 1.97.1 for Linux x86_64 and
// compare against that toolchain's exact behaviour. On any other target the
// file compiles to nothing, so the suite reports zero tests there.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::{
    io::Write,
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

fn xqua(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .current_dir(cwd)
        .args(args)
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
        .output()
        .expect("run xqua")
}

fn ok(output: &Output, what: &str) -> Value {
    assert!(
        output.status.success(),
        "{what} failed ({:?}):\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice::<Value>(&output.stdout)
        .map(|v| v["data"].clone())
        .unwrap_or(Value::Null)
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    std::fs::write(path, text).expect("write");
}

fn git(cwd: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(cwd)
        .args(["-c", "user.name=T", "-c", "user.email=t@example.com"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdout(Stdio::null())
        .status()
        .expect("git");
    assert!(status.success(), "git {args:?}");
}

/// Sources and stat-cache tuples written in the last second are racy.
fn settle() {
    std::thread::sleep(Duration::from_millis(1100));
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// A `.crate` for `regdep 0.1.0`: one lib, and a build script when asked.
fn regdep_bytes(scripts: bool) -> Vec<u8> {
    let mut files = vec![
        (
            "Cargo.toml",
            if scripts {
                "[package]\nname = \"regdep\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n"
            } else {
                "[package]\nname = \"regdep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"
            },
        ),
        ("src/lib.rs", "pub fn seven() -> u32 {\n    7\n}\n"),
    ];
    if scripts {
        files.push(("build.rs", "fn main() {}\n"));
    }
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        for (path, body) in files {
            let mut header = tar::Header::new_gnu();
            header
                .set_path(format!("regdep-0.1.0/{path}"))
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
    encoder.finish().expect("gzip")
}

/// One home, one git checkout of `app` (a path package) depending on the
/// registry crate `regdep`, fetched into the home.
struct Fx {
    home: PathBuf,
    ws: PathBuf,
    _server: RegistryServer,
}

fn fixture(tag: &str) -> Fx {
    fixture_with(tag, false)
}

fn fixture_with(tag: &str, scripts: bool) -> Fx {
    let dir = xqua_test_support::scratch(tag);
    let home = dir.join("home");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::write(
        home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    )
    .expect("config");
    let krate = regdep_bytes(scripts);
    let server = RegistryServer::start(vec![
        RegistryEntry::new(
            format!("/{}", xqua_fetch::index::index_path("regdep")),
            format!(
                "{{\"name\":\"regdep\",\"vers\":\"0.1.0\",\"deps\":[],\"cksum\":\"{}\",\"features\":{{}},\"yanked\":false}}\n",
                sha256(&krate)
            ),
        ),
        RegistryEntry::new("/crates/regdep/0.1.0/download", krate.clone()),
    ])
    .expect("registry");
    let port = server.port();
    server.set_entry(RegistryEntry::new(
        "/config.json",
        format!("{{\"dl\":\"http://127.0.0.1:{port}/crates\"}}").into_bytes(),
    ));
    let ws = dir.join("ws");
    let app_manifest = if scripts {
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n[dependencies]\nregdep = \"=0.1.0\"\n"
    } else {
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nregdep = \"=0.1.0\"\n"
    };
    write(&ws.join("Cargo.toml"), app_manifest);
    write(
        &ws.join("src/main.rs"),
        "fn main() {\n    println!(\"{}\", regdep::seven());\n}\n",
    );
    if scripts {
        write(&ws.join("build.rs"), "fn main() {}\n");
    }
    let lock = format!(
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"regdep\",\n]\n\n[[package]]\nname = \"regdep\"\nversion = \"0.1.0\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{}\"\n",
        sha256(&krate)
    );
    let canonical = CargoLock::parse(lock.as_bytes())
        .expect("lock")
        .serialize()
        .expect("lock");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("lock");
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n/xqua.lock\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    git(&ws, &["add", "-A"]);
    git(&ws, &["commit", "-q", "-m", "init"]);
    ok(
        &xqua(&home, &ws, &["fetch", "--registry", &server.url()]),
        "xqua fetch",
    );
    Fx {
        home,
        ws,
        _server: server,
    }
}

impl Fx {
    fn build(&self) -> Value {
        ok(
            &xqua(&self.home, &self.ws, &["build", "--json"]),
            "xqua build",
        )
    }

    fn check(&self) -> Value {
        ok(
            &xqua(&self.home, &self.ws, &["check", "--json"]),
            "xqua check",
        )
    }

    /// Build, then settle every cache: the second build records the vendor
    /// stat cache and does the full GC pass the first one's scratch use
    /// requested; the third is a plain warm no-op.
    fn warm(&self) {
        settle();
        self.build();
        settle();
        self.build();
        self.noop();
    }

    /// A build that must execute nothing and use both dev-run caches.
    fn noop(&self) -> Value {
        let data = self.build();
        let receipt = &data["receipt"];
        assert_eq!(data["executed"], 0, "{data}");
        assert_eq!(receipt["vendor_verify"], "stat", "{receipt}");
        assert_eq!(receipt["toolchain_probe"], "cached", "{receipt}");
        data
    }
}

#[test]
fn test_shared_walk_independent_of_entries() {
    // A warm no-op reads the same number of directories under
    // `build/shared` with 1 and with 500 store entries (the ledger, not
    // a walk, gives the store's bytes).
    let fx = fixture("e2p-walk");
    fx.warm();
    let before = fx.noop();
    let store = fx.home.join("build/shared/u");
    for n in 0..500u32 {
        let pre = format!("{n:064x}");
        let entry = store.join(&pre[..2]).join(&pre).join("k");
        write(&entry.join("entry.json"), "{}");
    }
    let after = fx.noop();
    assert_eq!(after["receipt"]["store_bytes_source"], "ledger");
    assert_eq!(
        before["io"]["dirs_read"], after["io"]["dirs_read"],
        "a warm no-op walked the store: {} then {}",
        before["io"], after["io"]
    );
}

#[test]
fn test_noop_fsync_budget() {
    // A warm no-op's whole-process fsyncs, read from the
    // envelope printed after every write, are exactly 2 with the toolchain
    // pinned in xqua.lock and 2 unpinned (the deferred build.toolchain_unpinned
    // frame shares the single seal fsync; guards: writing the receipt durably
    // gives 4, routing linker_id through the barrier gives 3).
    let fx = fixture("e2p-fsync");
    ok(
        &xqua(&fx.home, &fx.ws, &["toolchain", "resolve", "--json"]),
        "toolchain resolve",
    );
    assert!(fx.ws.join("xqua.lock").is_file());
    fx.warm();
    let pinned = fx.noop()["io"]["fsyncs"].as_u64().expect("io.fsyncs");
    std::fs::remove_file(fx.ws.join("xqua.lock")).expect("unpin");
    fx.noop();
    let unpinned = fx.noop()["io"]["fsyncs"].as_u64().expect("io.fsyncs");
    eprintln!("warm no-op fsyncs: pinned {pinned}, unpinned {unpinned}");
    assert_eq!(pinned, 2, "pinned warm no-op: {pinned} fsyncs");
    assert_eq!(unpinned, 2, "unpinned warm no-op: {unpinned} fsyncs");
}

#[test]
fn test_fsync_only_through_os() {
    // Every fsync in a production crate goes through the xqua-os helpers,
    // which feed the I/O counter. Comments are skipped.
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut offenders = Vec::new();
    let mut stack: Vec<PathBuf> = std::fs::read_dir(&crates)
        .expect("crates")
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            !matches!(name.as_str(), "xqua-os" | "xqua-os-sim" | "xqua-rs")
        })
        .map(|e| e.path().join("src"))
        .collect();
    while let Some(path) = stack.pop() {
        if path.is_dir() {
            stack.extend(
                std::fs::read_dir(&path)
                    .expect("dir")
                    .flatten()
                    .map(|e| e.path()),
            );
        } else if path.extension().is_some_and(|x| x == "rs") {
            let text = std::fs::read_to_string(&path).expect("source");
            for (n, line) in text.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                if ["sync_all(", "sync_data(", "fdatasync"]
                    .iter()
                    .any(|bad| code.contains(bad))
                {
                    offenders.push(format!("{}:{}: {}", path.display(), n + 1, line.trim()));
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "fsync outside xqua-os:\n{}",
        offenders.join("\n")
    );
}

fn assert_warm_transition(data: &Value, what: &str) {
    assert_eq!(data["executed"], 0, "{what} executed: {data}");
    assert_eq!(data["shared_hits"], 0, "{what} shared_hits: {data}");
    assert_eq!(data["io"]["fsyncs"], 2, "{what} fsyncs: {data}");
    assert_eq!(data["io"]["dirs_read"], 1, "{what} dirs_read: {data}");
}

#[test]
fn test_check_build_alternation_noop() {
    let fx = fixture_with("e2p-alt", true);
    fx.check();
    fx.build();
    settle();
    fx.check();
    fx.build();
    settle();
    for (what, data) in [
        ("check", fx.check()),
        ("build", fx.build()),
        ("check-2", fx.check()),
        ("build-2", fx.build()),
        ("check-3", fx.check()),
    ] {
        assert_warm_transition(&data, what);
    }
}

/// `shared` is both a target dependency and a build dependency, so check and
/// build may keep distinct metadata. A warm return to either mode stays fresh,
/// and a source edit is not a false hit.
#[test]
fn test_alternation_distinct_metadata() {
    let dir = xqua_test_support::scratch("e2p-alt-meta");
    let home = dir.join("home");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::write(
        home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    )
    .expect("config");
    let ws = dir.join("ws");
    write(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         [dependencies]\nshared = { path = \"shared\" }\n\
         [build-dependencies]\nshared = { path = \"shared\" }\n\
         hostonly = { path = \"hostonly\" }\n",
    );
    write(
        &ws.join("src/lib.rs"),
        "pub fn app() -> u32 { shared::n() }\n",
    );
    write(&ws.join("src/main.rs"), "fn main() {}\n");
    write(&ws.join("build.rs"), "fn main() { let _ = shared::n(); }\n");
    write(
        &ws.join("shared/Cargo.toml"),
        "[package]\nname = \"shared\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(&ws.join("shared/src/lib.rs"), "pub fn n() -> u32 { 1 }\n");
    write(
        &ws.join("hostonly/Cargo.toml"),
        "[package]\nname = \"hostonly\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"build.rs\"\n",
    );
    write(&ws.join("hostonly/src/lib.rs"), "pub fn h() {}\n");
    write(&ws.join("hostonly/build.rs"), "fn main() {}\n");
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n/xqua.lock\n");
    let status = Command::new("rustup")
        .current_dir(&ws)
        .args(["run", "1.97.1", "cargo", "generate-lockfile"])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .status()
        .expect("cargo lock");
    assert!(status.success(), "generate-lockfile");
    git(&ws, &["init", "-q", "-b", "main"]);
    git(&ws, &["add", "-A"]);
    git(&ws, &["commit", "-q", "-m", "init"]);
    let check = || ok(&xqua(&home, &ws, &["check", "--json"]), "check");
    let build = || ok(&xqua(&home, &ws, &["build", "--json"]), "build");
    assert!(check()["executed"].as_u64().unwrap() > 0);
    assert!(build()["executed"].as_u64().unwrap() > 0);
    settle();
    check();
    build();
    settle();
    let warm_check = check();
    let warm_build = build();
    assert_eq!(warm_check["executed"], 0, "{warm_check}");
    assert_eq!(warm_build["executed"], 0, "{warm_build}");
    assert_eq!(warm_check["shared_hits"], 0, "{warm_check}");
    assert_eq!(warm_build["shared_hits"], 0, "{warm_build}");
    let key_of = |data: &Value, name: &str| -> String {
        data["receipt"]["units"]
            .as_array()
            .expect("units")
            .iter()
            .find(|unit| unit["unit"].as_str().unwrap_or("").contains(name))
            .map(|unit| unit["key"].as_str().unwrap_or("").to_string())
            .unwrap_or_default()
    };
    let check_key = key_of(&warm_check, "shared");
    let build_key = key_of(&warm_build, "shared");
    assert!(!check_key.is_empty() && !build_key.is_empty());
    write(&ws.join("shared/src/lib.rs"), "pub fn n() -> u32 { 2 }\n");
    git(&ws, &["add", "-A"]);
    git(&ws, &["commit", "-q", "-m", "edit"]);
    settle();
    assert!(check()["executed"].as_u64().unwrap() > 0, "stale check");
    assert!(build()["executed"].as_u64().unwrap() > 0, "stale build");
}

#[test]
fn test_noop_fsync_budget_with_path_deps() {
    let dir = xqua_test_support::scratch("e2p-path-noop");
    let home = dir.join("home");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::write(
        home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    )
    .expect("config");
    let krate = regdep_bytes(false);
    let server = RegistryServer::start(vec![
        RegistryEntry::new(
            format!("/{}", xqua_fetch::index::index_path("regdep")),
            format!(
                "{{\"name\":\"regdep\",\"vers\":\"0.1.0\",\"deps\":[],\"cksum\":\"{}\",\"features\":{{}},\"yanked\":false}}\n",
                sha256(&krate)
            ),
        ),
        RegistryEntry::new("/crates/regdep/0.1.0/download", krate.clone()),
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
        "[workspace]\nresolver = \"2\"\nmembers = [\"helper\", \"core\", \"app\"]\n",
    );
    write(
        &ws.join("helper/Cargo.toml"),
        "[package]\nname = \"helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(&ws.join("helper/src/lib.rs"), "pub fn n() -> u32 { 35 }\n");
    write(
        &ws.join("core/Cargo.toml"),
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         [dependencies]\nhelper = { path = \"../helper\" }\nregdep = \"=0.1.0\"\n",
    );
    write(
        &ws.join("core/src/lib.rs"),
        "pub fn val() -> u32 { helper::n() + regdep::seven() }\n",
    );
    write(
        &ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         [dependencies]\ncore = { path = \"../core\" }\n",
    );
    write(
        &ws.join("app/src/main.rs"),
        "fn main() { println!(\"{}\", core::val()); }\n",
    );
    let raw_lock = format!(
        "# This file is automatically @generated by Cargo.\n\
         # It is not intended for manual editing.\nversion = 4\n\n\
         [[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"core\",\n]\n\n\
         [[package]]\nname = \"core\"\nversion = \"0.1.0\"\ndependencies = [\n \"helper\",\n \"regdep\",\n]\n\n\
         [[package]]\nname = \"helper\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"regdep\"\nversion = \"0.1.0\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{}\"\n",
        sha256(&krate)
    );
    let canonical = CargoLock::parse(raw_lock.as_bytes())
        .expect("lock")
        .serialize()
        .expect("serialize");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("Cargo.lock");
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n/xqua.lock\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    git(&ws, &["add", "-A"]);
    git(&ws, &["commit", "-q", "-m", "init"]);
    ok(
        &xqua(&home, &ws, &["fetch", "--registry", &server.url()]),
        "xqua fetch",
    );

    settle();
    ok(&xqua(&home, &ws, &["build", "--json"]), "first build");
    settle();
    ok(&xqua(&home, &ws, &["build", "--json"]), "second build");
    let warm = ok(&xqua(&home, &ws, &["build", "--json"]), "warm build");
    assert_warm_transition(&warm, "path-deps warm noop");
    drop(server);
}
