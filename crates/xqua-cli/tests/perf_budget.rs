//! Phase 2P process tests: deterministic counts behind the hot-path bars
//! (spec `xqua-phase2p.md` section 5), over a loopback fixture registry and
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

/// A `.crate` for `regdep 0.1.0`: one lib.
fn regdep() -> Vec<u8> {
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        for (path, body) in [
            (
                "Cargo.toml",
                "[package]\nname = \"regdep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("src/lib.rs", "pub fn seven() -> u32 {\n    7\n}\n"),
        ] {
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
    let dir = xqua_test_support::scratch(tag);
    let home = dir.join("home");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::write(
        home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    )
    .expect("config");
    let krate = regdep();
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
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nregdep = \"=0.1.0\"\n",
    );
    write(
        &ws.join("src/main.rs"),
        "fn main() {\n    println!(\"{}\", regdep::seven());\n}\n",
    );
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
    // Bar B7: a warm no-op reads the same number of directories under
    // `build/shared` with 1 and with 500 store entries (P1: the ledger, not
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
    // Bar B6 (2q-b): a warm no-op's whole-process fsyncs, read from the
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
    // which feed the I/O counter (section 4 rule 4). Comments are skipped.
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
