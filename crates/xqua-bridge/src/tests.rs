//! Unit tests for the bridge internals: ids, argv and config refusals, the
//! vendor protocol (layout, verification, crash windows, sharing,
//! escalation, GC races), the build-dir reset and fingerprint rule, and GC.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::Value;
use xqua_build::{RelPath, TreeInput, tree_from_inputs};
use xqua_cas::{Cas, RootId};
use xqua_eco_rust::{
    CargoVersion, RustcVersion, ToolchainIdentity,
    toolchain::{ResolvedToolchain, ToolchainSource},
};
use xqua_fetch::LockedTree;
use xqua_home::{Home, MapEnv};
use xqua_os::{
    DirEntry, Failpoints, Fault, FileMode, Fs, FsKind, Host, LockHandle, LockMode, Meta,
    NoFailpoints, RealClock, RealFs, lock_with, try_lock_with,
};
use xqua_os_sim::SimFaults;

use crate::{
    BridgeContext, PathPolicy, Plan, PlanOptions, Purpose, Sub,
    argv::check_cargo_args,
    build_dir::{self, Fingerprints},
    config, gc, parse_bridge_argv, plan, plan_cache, receipt, vendor,
};

pub(crate) static REAL_FS: RealFs = RealFs;
pub(crate) static CLOCK: RealClock = RealClock;
static NO_FP: NoFailpoints = NoFailpoints;

pub(crate) fn real_host() -> Host<'static> {
    Host::new(&REAL_FS, &CLOCK, &NO_FP)
}

pub(crate) fn home_at(dir: &Path, config: &str) -> Home {
    std::fs::create_dir_all(dir).expect("home dir");
    std::fs::write(dir.join("config.toml"), config).expect("config");
    let host = real_host();
    let env = MapEnv::new().with_var("XQUA_HOME", dir.to_str().expect("utf8"));
    let home = Home::resolve(&env, &host)
        .expect("resolve")
        .with_lock_deadline(Some(CLOCK_DEADLINE.with(|d| *d)));
    home.ensure(&host).expect("ensure");
    home
}

thread_local! {
    static CLOCK_DEADLINE: u64 = {
        use xqua_os::Clock;
        CLOCK.mono_ns() + 30 * 1_000_000_000
    };
}

pub(crate) fn scratch(tag: &str) -> PathBuf {
    xqua_test_support::scratch(&format!("bridge-{tag}"))
}

/// Two fetched-looking packages in the CAS.
pub(crate) fn trees(cas: &Cas<'_>) -> Vec<LockedTree> {
    let make = |name: &str, files: &[(&str, &[u8], bool)]| {
        let inputs: Vec<TreeInput> = files
            .iter()
            .map(|(path, bytes, exec)| TreeInput::File {
                path: RelPath::parse(*path).expect("path"),
                bytes: bytes.to_vec(),
                exec: *exec,
            })
            .collect();
        LockedTree {
            name: name.to_string(),
            version: "1.0.0".to_string(),
            source: "registry+https://github.com/rust-lang/crates.io-index".to_string(),
            checksum: format!("{:0>64}", name.len()),
            tree: tree_from_inputs(cas, &inputs).expect("tree"),
        }
    };
    vec![
        make(
            "alpha",
            &[
                ("Cargo.toml", b"[package]\nname = \"alpha\"\n", false),
                ("src/lib.rs", b"pub fn alpha() {}\n", false),
                ("src/nested/deep.rs", b"// deep\n", false),
            ],
        ),
        make(
            "beta",
            &[
                ("Cargo.toml", b"[package]\nname = \"beta\"\n", false),
                ("run.sh", b"#!/bin/sh\n", true),
            ],
        ),
    ]
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).expect("meta").permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn mode(path: &Path) -> u32 {
    if path.is_dir() { 0o755 } else { 0o644 }
}

#[cfg(unix)]
pub(crate) fn set_mode(path: &Path, bits: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).expect("chmod");
}

#[cfg(not(unix))]
pub(crate) fn set_mode(path: &Path, bits: u32) {
    let mut perms = std::fs::metadata(path).expect("meta").permissions();
    perms.set_readonly(bits & 0o200 == 0);
    std::fs::set_permissions(path, perms).expect("set_permissions");
}

const VID: &str = "0123456789abcdef0123456789abcdef";

pub(crate) fn kinds(notes: &[crate::Note]) -> Vec<&'static str> {
    notes.iter().map(|note| note.kind).collect()
}

#[test]
fn test_buildkey_inputs() {
    let base = crate::buildkey("c1", "t1", "x86_64-unknown-linux-gnu", "f1");
    assert_eq!(base.len(), 32);
    assert_eq!(
        base,
        crate::buildkey("c1", "t1", "x86_64-unknown-linux-gnu", "f1")
    );
    for other in [
        crate::buildkey("c2", "t1", "x86_64-unknown-linux-gnu", "f1"),
        crate::buildkey("c1", "t2", "x86_64-unknown-linux-gnu", "f1"),
        crate::buildkey("c1", "t1", "wasm32-unknown-unknown", "f1"),
        crate::buildkey("c1", "t1", "x86_64-unknown-linux-gnu", "f2"),
    ] {
        assert_ne!(base, other);
    }
    // Field boundaries cannot be forged.
    assert_ne!(
        crate::buildkey("c1t", "1", "x", "f"),
        crate::buildkey("c1", "t1", "x", "f")
    );
    let gate_check =
        crate::gate_buildkey("c1", "t1", "x86_64-unknown-linux-gnu", "f1", "check", &[]);
    let gate_test = crate::gate_buildkey("c1", "t1", "x86_64-unknown-linux-gnu", "f1", "test", &[]);
    assert_ne!(base, gate_check);
    assert_ne!(gate_check, gate_test);
    assert_ne!(
        gate_check,
        crate::gate_buildkey(
            "c1",
            "t1",
            "x86_64-unknown-linux-gnu",
            "f1",
            "check",
            &["--all-targets".to_string()],
        )
    );
    let gate_check =
        crate::gate_buildkey("c1", "t1", "x86_64-unknown-linux-gnu", "f1", "check", &[]);
    let gate_test = crate::gate_buildkey("c1", "t1", "x86_64-unknown-linux-gnu", "f1", "test", &[]);
    assert_ne!(base, gate_check);
    assert_ne!(gate_check, gate_test);
    assert_ne!(
        gate_check,
        crate::gate_buildkey(
            "c1",
            "t1",
            "x86_64-unknown-linux-gnu",
            "f1",
            "check",
            &["--all-targets".to_string()],
        )
    );
    let config = vec![("/w/.cargo/config.toml".to_string(), "a".repeat(64))];
    let flags = crate::flags_digest(None, &config);
    assert_eq!(flags.len(), 64);
    assert_ne!(flags, crate::flags_digest(Some("-C opt-level=1"), &config));
    assert_ne!(flags, crate::flags_digest(Some(""), &[]));
    let changed_byte = vec![("/w/.cargo/config.toml".to_string(), "b".repeat(64))];
    assert_ne!(flags, crate::flags_digest(None, &changed_byte));
    let moved = vec![("/v/.cargo/config.toml".to_string(), "a".repeat(64))];
    assert_ne!(flags, crate::flags_digest(None, &moved));
    // Order of discovery does not matter, the set does.
    let two = vec![
        ("/a/.cargo/config".to_string(), "1".repeat(64)),
        ("/b/.cargo/config".to_string(), "2".repeat(64)),
    ];
    let reversed: Vec<_> = two.iter().cloned().rev().collect();
    assert_eq!(
        crate::flags_digest(None, &two),
        crate::flags_digest(None, &reversed)
    );
    // Any config byte moves the buildkey through the digest.
    let config_scan_a = config::check(
        Path::new("/w/c"),
        b"[build]\nrustflags = [\"-Dwarnings\"]\n",
    )
    .expect("allowed");
    let config_scan_b = config::check(
        Path::new("/w/c"),
        b"[build]\nrustflags = [\"-Dwarnings\" ]\n",
    )
    .expect("allowed");
    assert_ne!(config_scan_a.sha256, config_scan_b.sha256);
}

#[test]
fn test_vendor_id_lock_digest() {
    let lock = b"version = 4\n";
    let id = crate::vendor_id(lock);
    assert_eq!(id.len(), 32);
    // The id is the lock digest: the path the lock lives at is not an input.
    let dir = scratch("vendor-id");
    std::fs::write(dir.join("a.lock"), lock).expect("write");
    std::fs::create_dir_all(dir.join("elsewhere")).expect("dir");
    std::fs::write(dir.join("elsewhere/Cargo.lock"), lock).expect("write");
    assert_eq!(
        crate::vendor_id(&std::fs::read(dir.join("a.lock")).expect("read")),
        crate::vendor_id(&std::fs::read(dir.join("elsewhere/Cargo.lock")).expect("read"))
    );
    assert_ne!(id, crate::vendor_id(b"version = 4\n\n"));
    assert_ne!(
        crate::fallback_checkout_id(Path::new("/a")),
        crate::fallback_checkout_id(Path::new("/b"))
    );
}

#[test]
fn test_bridge_arg_refusals() {
    let s = |items: &[&str]| -> Vec<String> { items.iter().map(|s| s.to_string()).collect() };
    for refused in [
        s(&["--config", "build.jobs=1"]),
        s(&["--config=build.jobs=1"]),
        s(&["--target-dir", "a", "--target-dir", "b"]),
        s(&["--target-dir=a", "--target-dir", "b"]),
        s(&["--target-dir"]),
        s(&["--target-dir", "--", "--nocapture"]),
        s(&["--manifest-path", "Cargo.toml"]),
        s(&["--manifest-path=Cargo.toml"]),
        s(&["-Zunstable-options"]),
        s(&["-Z", "build-std"]),
        s(&["-vZunstable-options"]),
        s(&["-vvZ", "build-std"]),
        s(&["--release", "-qZbuild-std"]),
        s(&["-pappZ"]),
        s(&["+nightly"]),
        s(&["--target", "a", "--target", "b"]),
        s(&["--target=a", "--target", "b"]),
        s(&["--target"]),
    ] {
        let error = check_cargo_args(&refused).expect_err(&format!("{refused:?} must refuse"));
        assert_eq!(error.code, "conformance.argv_refused", "{refused:?}");
        assert_eq!(error.exit, 2);
    }
    for invalid_td in [
        s(&["--target-dir", ""]),
        s(&["--target-dir="]),
        s(&["--target-dir=a\0b"]),
    ] {
        let error = check_cargo_args(&invalid_td).expect_err(&format!("{invalid_td:?} must fail"));
        assert_eq!(error.code, "target_dir.path_invalid", "{invalid_td:?}");
        assert_eq!(error.exit, 1);
    }
    let td_stripped = check_cargo_args(&s(&["--release", "--target-dir", "out/td", "--", "-v"]))
        .expect("target-dir accepted and stripped");
    assert_eq!(td_stripped.target_dir.as_deref(), Some(Path::new("out/td")));
    assert_eq!(td_stripped.passed, s(&["--release", "--", "-v"]));
    let td_eq = check_cargo_args(&s(&["--target-dir=/abs/td"])).expect("target-dir= accepted");
    assert_eq!(td_eq.target_dir.as_deref(), Some(Path::new("/abs/td")));
    assert!(td_eq.passed.is_empty());

    let parsed_td = parse_bridge_argv(&s(&[
        "xqua",
        "build",
        "--via",
        "cargo",
        "--target-dir",
        "custom-td",
    ]))
    .expect("parse")
    .expect("bridge");
    assert_eq!(parsed_td.target_dir(), Some(Path::new("custom-td")));
    // After `--`, every form reaches cargo unchanged.
    let after = s(&[
        "-p",
        "app",
        "--",
        "--config",
        "x",
        "--target-dir=y",
        "--manifest-path",
        "z",
        "-Zunstable-options",
        "-vZbuild-std",
    ]);
    let checked = check_cargo_args(&after).expect("after -- passes");
    assert_eq!(checked.passed, after);
    // --offline, --locked, --frozen are dropped; the bridge adds --frozen.
    let dropped = check_cargo_args(&s(&["--offline", "--locked", "--frozen", "--release"]))
        .expect("accepted");
    assert_eq!(dropped.passed, s(&["--release"]));
    let target = check_cargo_args(&s(&["--target=wasm32-unknown-unknown"])).expect("target");
    assert_eq!(target.target.as_deref(), Some("wasm32-unknown-unknown"));

    // The xqua argv shape.
    let parsed = parse_bridge_argv(&s(&["xqua", "test", "--via", "cargo", "--", "--nocapture"]))
        .expect("parse")
        .expect("bridge");
    assert_eq!(parsed.sub(), Sub::Test);
    assert_eq!(parsed.cargo_args(), s(&["--", "--nocapture"]).as_slice());
    assert!(
        parse_bridge_argv(&s(&["cargo", "build"]))
            .expect("not xqua")
            .is_none()
    );
    assert!(
        parse_bridge_argv(&s(&["xqua", "run"]))
            .expect("not a bridge")
            .is_none()
    );
    // build, check, test, and clippy without --via belong to the native engine.
    for engine in [
        s(&["xqua", "build"]),
        s(&["xqua", "check", "--release", "-p", "x"]),
        s(&["xqua", "test", "--lib", "--", "--nocapture"]),
        s(&["xqua", "test", "--", "--via", "cargo"]),
        s(&["xqua", "clippy"]),
        s(&["xqua", "clippy", "--release", "--", "-D", "warnings"]),
        s(&["xqua", "lint"]),
        s(&["xqua", "lint", "--release", "--", "-D", "warnings"]),
    ] {
        assert!(
            parse_bridge_argv(&engine).expect("engine argv").is_none(),
            "{engine:?}"
        );
    }
    assert_eq!(Sub::parse("lint"), Some(Sub::Clippy));
    assert_eq!(Sub::Clippy.as_str(), "clippy");
    let lint_bridge = parse_bridge_argv(&s(&[
        "xqua", "lint", "--via", "cargo", "--", "-D", "warnings",
    ]))
    .expect("lint bridge")
    .expect("bridge");
    assert_eq!(lint_bridge.sub(), Sub::Clippy);
    assert_eq!(
        lint_bridge.cargo_args(),
        s(&["--", "-D", "warnings"]).as_slice()
    );
    let aff_err = parse_bridge_argv(&s(&["xqua", "lint", "--via", "cargo", "--affected"]))
        .expect_err("affected forbidden");
    assert_eq!(aff_err.code, "gate.affected_forbidden");
    let clippy_bridge = parse_bridge_argv(&s(&[
        "xqua", "clippy", "--via", "cargo", "--", "-D", "warnings",
    ]))
    .expect("clippy bridge")
    .expect("bridge");
    assert_eq!(clippy_bridge.sub(), Sub::Clippy);
    assert_eq!(
        clippy_bridge.cargo_args(),
        s(&["--", "-D", "warnings"]).as_slice()
    );
    for unsupported in [
        s(&["xqua", "build", "--via", "native"]),
        s(&["xqua", "clippy", "--via", "native"]),
        s(&["xqua", "build", "--release", "--via", "cargo"]),
    ] {
        let error = parse_bridge_argv(&unsupported).expect_err("unsupported");
        assert_eq!(error.code, "conformance.unsupported", "{unsupported:?}");
    }
    for gate in [
        s(&["xqua", "build", "--in", "s", "--via", "cargo"]),
        s(&["xqua", "build", "--json", "--via", "cargo"]),
        s(&["xqua", "check", "--in=s", "--via", "cargo"]),
    ] {
        let error = parse_bridge_argv(&gate).expect_err("gate argv");
        assert_eq!(error.code, "gate.bridge_argv", "{gate:?}");
    }
}

#[test]
fn test_bridge_config_refused() {
    let refused: &[(&str, &str)] = &[
        ("[source.crates-io]\nreplace-with = \"x\"\n", "source"),
        ("[registries.x]\nindex = \"https://x\"\n", "registries"),
        ("[patch.crates-io]\nfoo = { path = \"x\" }\n", "patch"),
        ("paths = [\"x\"]\n", "paths"),
        ("include = [\"extra.toml\"]\n", "include"),
        ("[unstable]\nbuild-std = [\"core\"]\n", "unstable"),
        ("[build]\nrustc = \"/bin/false\"\n", "build.rustc"),
        (
            "[build]\nrustc-wrapper = \"sccache\"\n",
            "build.rustc-wrapper",
        ),
        ("build.rustc-wrapper = \"sccache\"\n", "build.rustc-wrapper"),
        (
            "[build]\nrustc-workspace-wrapper = \"w\"\n",
            "build.rustc-workspace-wrapper",
        ),
        ("[build]\nrustdoc = \"r\"\n", "build.rustdoc"),
        (
            "[build]\ntarget = \"wasm32-unknown-unknown\"\n",
            "build.target",
        ),
        (
            "[target.x86_64-unknown-linux-gnu]\nrunner = \"valgrind\"\n",
            "target.x86_64-unknown-linux-gnu.runner",
        ),
        (
            "[target.'cfg(unix)']\nrunner = \"valgrind\"\n",
            "target.cfg(unix).runner",
        ),
        ("[env]\nFOO = { value = \"1\", force = true }\n", "env.FOO"),
        ("[alias]\nbuild = \"run\"\n", "alias.build"),
        ("[alias]\ncheck = \"run\"\n", "alias.check"),
        ("[alias]\ntest = \"run\"\n", "alias.test"),
        ("[alias]\nclippy = \"run -q\"\n", "alias.clippy"),
        ("[alias]\nx = \"!echo hi\"\n", "alias.x"),
        ("[alias]\nx = [\"!echo\", \"hi\"]\n", "alias.x"),
        ("not toml = = =\n", "does not parse"),
    ];
    let dir = scratch("config-refused");
    let worktree = dir.join("outer/ws");
    let cargo_home = dir.join("cargo-home");
    std::fs::create_dir_all(&worktree).expect("ws");
    std::fs::create_dir_all(&cargo_home).expect("cargo home");
    let host = real_host();
    let places = [
        ("worktree", worktree.join(".cargo")),
        ("ancestor", dir.join("outer/.cargo")),
        ("cargo home", cargo_home.clone()),
    ];
    for (place, cargo_dir) in &places {
        for (text, key) in refused {
            std::fs::create_dir_all(cargo_dir).expect("cargo dir");
            let file = if *place == "cargo home" {
                cargo_dir.join("config.toml")
            } else {
                cargo_dir.join("config")
            };
            std::fs::write(&file, text).expect("config");
            let error = config::scan_for_dir(&host, &worktree, Some(&cargo_home))
                .expect_err(&format!("{place}: {key} must refuse"));
            assert_eq!(error.code, "conformance.config_refused", "{place}: {key}");
            assert_eq!(error.exit, 2);
            assert!(
                error.message.contains(key),
                "{place}: {key} not named in {}",
                error.message
            );
            std::fs::remove_file(&file).expect("cleanup");
        }
    }
    // Multi-target config passes: unforced [env], alias.xtask, wasm rustflags,
    // linker, profiles, jobs, target-dir, build-dir.
    std::fs::write(
        worktree.join(".cargo/config.toml"),
        "[env]\nFOO = \"bar\"\nBAZ = { value = \"1\", relative = true }\n\
         [alias]\nxtask = \"run -p xtask --\"\n\
         [target.wasm32-unknown-unknown]\nrustflags = [\"-C\", \"target-feature=+simd128\"]\n\
         [target.x86_64-unknown-linux-gnu]\nlinker = \"clang\"\n\
         [build]\njobs = 2\ntarget-dir = \"../../target\"\nbuild-dir = \"x\"\nrustflags = \"-Dwarnings\"\n\
         [profile.dev]\nopt-level = 1\n",
    )
    .expect("multi-target config");
    let found = config::scan_for_dir(&host, &worktree, Some(&cargo_home))
        .expect("multi-target config passes");
    assert_eq!(found.len(), 1);
    assert_eq!(
        found[0].linkers,
        vec!["target.x86_64-unknown-linux-gnu.linker = \"clang\"".to_string()]
    );
    assert_eq!(found[0].rustflags.len(), 2, "{:?}", found[0].rustflags);
}

// ---- vendor -----------------------------------------------------------------

#[test]
fn test_vendor_layout_and_checksums() {
    let dir = scratch("vendor-layout");
    let home = home_at(&dir.join("home"), "[gc]\ngrace_secs = 0\n");
    let host = real_host();
    let cas = Cas::new(&home, &host);
    let trees = trees(&cas);
    let mut notes = Vec::new();
    let hold =
        vendor::ensure(&host, &home, &cas, VID, &trees, Purpose::Gate, &mut notes).expect("ensure");
    assert_eq!(kinds(&notes), ["vendor.materialized"]);
    let top = vendor::dir(&home, VID);
    assert_eq!(mode(&top), 0o755);
    assert_eq!(mode(&top.join(vendor::MARKER)), 0o644);
    let mut names: Vec<String> = std::fs::read_dir(&top)
        .expect("read")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    assert_eq!(names, [".xqua-vendor.json", "alpha-1.0.0", "beta-1.0.0"]);
    assert_eq!(mode(&top.join("alpha-1.0.0")), 0o755);
    assert_eq!(mode(&top.join("alpha-1.0.0/src/nested")), 0o755);
    assert_eq!(mode(&top.join("alpha-1.0.0/src/lib.rs")), 0o644);
    #[cfg(unix)]
    assert_eq!(mode(&top.join("beta-1.0.0/run.sh")), 0o755);
    assert_eq!(mode(&top.join("beta-1.0.0/.cargo-checksum.json")), 0o644);
    let checksum: Value = serde_json::from_slice(
        &std::fs::read(top.join("alpha-1.0.0/.cargo-checksum.json")).expect("checksum"),
    )
    .expect("json");
    assert_eq!(checksum["package"], Value::from(trees[0].checksum.clone()));
    use sha2::Digest;
    let lib = std::fs::read(top.join("alpha-1.0.0/src/lib.rs")).expect("lib");
    assert_eq!(
        checksum["files"]["src/lib.rs"],
        Value::from(hex::encode(sha2::Sha256::digest(&lib)))
    );
    assert_eq!(checksum["files"].as_object().expect("files").len(), 3);
    let marker: Value =
        serde_json::from_slice(&std::fs::read(top.join(vendor::MARKER)).expect("marker"))
            .expect("json");
    assert_eq!(marker["v"], Value::from(3));
    assert_eq!(marker["vendor_id"], Value::from(VID));
    assert_eq!(
        marker["files_digest"],
        Value::from(hold.files_digest.clone())
    );
    assert_eq!(marker["packages"].as_array().expect("packages").len(), 2);
    // The marker digest covers every file, the checksum files included.
    let (digest, _) = vendor::verify(&host, &home, VID)
        .expect("verify")
        .expect("good");
    assert_eq!(digest, hold.files_digest);
    assert!(
        cas.root_exists(&vendor::root_id(VID).expect("root"))
            .expect("root")
    );
    // Staging is gone.
    assert!(!home.path("build/vendor/staging").join(VID).exists());
}

type Tamper = Box<dyn Fn(&Path)>;

fn tamper_cases() -> Vec<(&'static str, Tamper)> {
    vec![
        (
            "changed file",
            Box::new(|top: &Path| {
                let pkg = top.join("alpha-1.0.0");
                set_mode(&pkg.join("src"), 0o755);
                set_mode(&pkg.join("src/lib.rs"), 0o644);
                std::fs::write(pkg.join("src/lib.rs"), "pub fn evil() {}\n").expect("write");
                set_mode(&pkg.join("src/lib.rs"), 0o644);
            }),
        ),
        (
            "changed checksum file",
            Box::new(|top: &Path| {
                let pkg = top.join("alpha-1.0.0");
                set_mode(&pkg, 0o755);
                let path = pkg.join(".cargo-checksum.json");
                set_mode(&path, 0o644);
                std::fs::write(&path, "{\"files\":{},\"package\":\"x\"}").expect("write");
                set_mode(&path, 0o644);
            }),
        ),
        (
            "extra file",
            Box::new(|top: &Path| {
                let pkg = top.join("beta-1.0.0");
                set_mode(&pkg, 0o755);
                std::fs::write(pkg.join("extra.rs"), "").expect("write");
            }),
        ),
        #[cfg(unix)]
        (
            "changed mode",
            Box::new(|top: &Path| set_mode(&top.join("alpha-1.0.0/Cargo.toml"), 0o755)),
        ),
        #[cfg(unix)]
        (
            "writable dir",
            Box::new(|top: &Path| set_mode(&top.join("alpha-1.0.0/src"), 0o700)),
        ),
        (
            "writable dir plus extra empty dir",
            Box::new(|top: &Path| {
                let pkg = top.join("alpha-1.0.0");
                set_mode(&pkg, 0o755);
                std::fs::create_dir(pkg.join("empty")).expect("mkdir");
            }),
        ),
        (
            "extra empty dir with valid modes",
            Box::new(|top: &Path| {
                let pkg = top.join("beta-1.0.0");
                set_mode(&pkg, 0o755);
                std::fs::create_dir(pkg.join("empty")).expect("mkdir");
                set_mode(&pkg.join("empty"), 0o755);
                set_mode(&pkg, 0o755);
            }),
        ),
        (
            "version 1 marker",
            Box::new(|top: &Path| {
                let path = top.join(vendor::MARKER);
                let mut marker: Value =
                    serde_json::from_slice(&std::fs::read(&path).expect("marker")).expect("json");
                marker["v"] = Value::from(1);
                set_mode(&path, 0o644);
                std::fs::write(&path, serde_json::to_vec(&marker).expect("encode")).expect("write");
                set_mode(&path, 0o644);
            }),
        ),
        (
            "version 2 marker and 0444/0555 modes",
            Box::new(|top: &Path| {
                use sha2::Digest;
                let mut files: Vec<vendor::FileEntry> = Vec::new();
                let mut dirs: Vec<vendor::DirEntryMode> = Vec::new();
                let mut dir_paths: Vec<PathBuf> = Vec::new();
                let mut stack = vec![(top.to_path_buf(), String::new())];
                while let Some((dir, prefix)) = stack.pop() {
                    for entry in std::fs::read_dir(&dir).expect("read_dir") {
                        let entry = entry.expect("entry");
                        let name = entry.file_name().to_string_lossy().into_owned();
                        let rel = if prefix.is_empty() {
                            name.clone()
                        } else {
                            format!("{prefix}/{name}")
                        };
                        let path = entry.path();
                        if path.is_dir() {
                            dirs.push((rel.clone(), 0o555));
                            dir_paths.push(path.clone());
                            stack.push((path, rel));
                        } else if !(prefix.is_empty() && name == vendor::MARKER) {
                            let new_mode = if mode(&path) & 0o111 != 0 {
                                0o555
                            } else {
                                0o444
                            };
                            let sha = hex::encode(sha2::Sha256::digest(
                                std::fs::read(&path).expect("read"),
                            ));
                            set_mode(&path, new_mode);
                            files.push((rel, new_mode, sha));
                        }
                    }
                }
                dir_paths.sort_by_key(|dir| std::cmp::Reverse(dir.components().count()));
                for dir in dir_paths {
                    set_mode(&dir, 0o555);
                }
                let marker_path = top.join(vendor::MARKER);
                let mut marker: Value =
                    serde_json::from_slice(&std::fs::read(&marker_path).expect("marker"))
                        .expect("json");
                marker["v"] = Value::from(2);
                marker["files_digest"] = Value::from(vendor::files_digest(&files, &dirs));
                set_mode(&marker_path, 0o644);
                std::fs::write(&marker_path, serde_json::to_vec(&marker).expect("encode"))
                    .expect("write");
                set_mode(&marker_path, 0o444);
            }),
        ),
        (
            "missing file",
            Box::new(|top: &Path| {
                let pkg = top.join("alpha-1.0.0/src/nested");
                set_mode(&pkg, 0o755);
                std::fs::remove_file(pkg.join("deep.rs")).expect("rm");
            }),
        ),
    ]
}

#[test]
fn test_vendor_reuse_verifies_files() {
    let dir = scratch("vendor-reuse");
    let home = home_at(&dir.join("home"), "[gc]\ngrace_secs = 0\n");
    let host = real_host();
    let cas = Cas::new(&home, &host);
    let trees = trees(&cas);
    let mut notes = Vec::new();
    let good = vendor::ensure(&host, &home, &cas, VID, &trees, Purpose::Gate, &mut notes)
        .expect("ensure")
        .files_digest;
    // A clean reuse rehashes and changes nothing.
    notes.clear();
    let again =
        vendor::ensure(&host, &home, &cas, VID, &trees, Purpose::Gate, &mut notes).expect("reuse");
    assert!(notes.is_empty(), "{:?}", kinds(&notes));
    assert_eq!(again.files_digest, good);
    drop(again);
    for (name, tamper) in tamper_cases() {
        tamper(&vendor::dir(&home, VID));
        assert!(
            vendor::verify(&host, &home, VID).expect("verify").is_none(),
            "{name}: verify accepted a tampered dir"
        );
        notes.clear();
        let hold =
            vendor::ensure(&host, &home, &cas, VID, &trees, Purpose::Gate, &mut notes).expect(name);
        assert_eq!(
            kinds(&notes),
            ["vendor.repaired", "vendor.materialized"],
            "{name}"
        );
        assert_eq!(hold.files_digest, good, "{name}: rematerialized digest");
        let trashed = std::fs::read_dir(crate::trash::trash_root(&home))
            .expect("trash")
            .count();
        assert!(trashed >= 1, "{name}: nothing trashed");
    }
}

/// A walker panic or a failed walker spawn during a dev
/// run is not an error. The run rehashes in full to the same digest, and the
/// next run is served by the stat cache again.
#[cfg(unix)]
#[test]
fn test_vendor_dev_walker_fault_rehashes() {
    use crate::vendor_stat::tests::{FAULT, Fault};
    let dir = scratch("vendor-stat-fault");
    let home = home_at(&dir.join("home"), "[gc]\ngrace_secs = 0\n");
    let host = real_host();
    let cas = Cas::new(&home, &host);
    let trees = trees(&cas);
    let ensure = || {
        let mut notes = Vec::new();
        let hold = vendor::ensure(&host, &home, &cas, VID, &trees, Purpose::Dev, &mut notes);
        let hold = hold.map(|hold| (hold.verify, hold.files_digest.clone()));
        (hold, kinds(&notes).join(","))
    };
    let (first, first_notes) = ensure();
    let (first_verify, good) = first.expect("materialize");
    assert_eq!(first_verify, vendor::Verify::Full);
    assert_eq!(first_notes, "vendor.materialized");
    let stat = (Ok((vendor::Verify::Stat, good.clone())), String::new());
    assert_eq!(ensure(), stat, "the stat cache serves a clean run");
    for fault in [Fault::Panic, Fault::Spawn] {
        FAULT.with(|f| f.set(fault));
        let faulted = ensure();
        FAULT.with(|f| f.set(Fault::None));
        assert_eq!(
            faulted,
            (Ok((vendor::Verify::Full, good.clone())), String::new()),
            "a faulted walk rehashes"
        );
        assert_eq!(ensure(), stat, "the next run is on the stat path");
    }
}

/// Dev runs accept an unchanged vendor dir from the stat cache without
/// rehashing; any changed tuple falls back to the full rehash and repair; a
/// gate always rehashes.
#[test]
fn test_vendor_dev_stat_cache() {
    let dir = scratch("vendor-stat");
    let home = home_at(&dir.join("home"), "[gc]\ngrace_secs = 0\n");
    let host = real_host();
    let cas = Cas::new(&home, &host);
    let trees = trees(&cas);
    let mut notes = Vec::new();
    let settle = || std::thread::sleep(std::time::Duration::from_millis(1100));
    let ensure = |purpose: Purpose, notes: &mut Vec<crate::Note>| {
        notes.clear();
        let hold = vendor::ensure(&host, &home, &cas, VID, &trees, purpose, notes).expect("ensure");
        (hold.verify, hold.files_digest.clone())
    };
    // Cold dev materialize settles and records the stat cache under rank 21,
    // so Invocation 1 reports Verify::Full and Invocation 2 hits Verify::Stat
    // immediately without sleeping.
    let (first_verify, good) = ensure(Purpose::Dev, &mut notes);
    assert_eq!(first_verify, vendor::Verify::Full);
    assert_eq!(kinds(&notes), ["vendor.materialized"]);
    let (verify, digest) = ensure(Purpose::Dev, &mut notes);
    assert_eq!(
        (verify, digest.as_str()),
        (vendor::Verify::Stat, good.as_str()),
        "nothing changed: no rehash"
    );
    assert!(notes.is_empty(), "{:?}", kinds(&notes));
    assert_eq!(
        ensure(Purpose::Gate, &mut notes).0,
        vendor::Verify::Full,
        "a gate always rehashes"
    );
    // A touched file with unchanged bytes rehashes and needs no repair. Its mtime lies
    // ahead, so no run may record it, however slowly the run starts.
    let lib = vendor::dir(&home, VID).join("alpha-1.0.0/src/lib.rs");
    let bytes = std::fs::read(&lib).expect("read");
    set_mode(&lib, 0o644);
    std::fs::write(&lib, &bytes).expect("rewrite");
    set_mode(&lib, 0o644);
    let set_modified = |at: std::time::SystemTime| {
        std::fs::File::options()
            .write(true)
            .open(&lib)
            .and_then(|file| file.set_modified(at))
            .expect("set mtime");
    };
    set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(3600));
    for _ in 0..2 {
        assert_eq!(ensure(Purpose::Dev, &mut notes).0, vendor::Verify::Full);
        assert!(notes.is_empty(), "{:?}", kinds(&notes));
    }
    set_modified(std::time::SystemTime::now());
    // Edits whose size and mtime match the recorded tuple. A
    // rename-replace changes only the inode (and ctimes), with the parent's
    // mtime restored too; a same-size in-place edit changes only the ctime.
    #[cfg(unix)]
    let unix_tampers: Vec<(&'static str, Tamper)> = {
        fn mtime(path: &Path) -> std::time::SystemTime {
            std::fs::metadata(path)
                .expect("meta")
                .modified()
                .expect("mtime")
        }
        fn set_mtime(path: &Path, at: std::time::SystemTime) {
            std::fs::File::open(path)
                .expect("open")
                .set_modified(at)
                .expect("set mtime");
        }
        fn same_size(bytes: &[u8]) -> Vec<u8> {
            let mut out = bytes.to_vec();
            let last = out
                .iter()
                .rposition(|b| b.is_ascii_alphabetic())
                .expect("a letter");
            out[last] = if out[last] == b'x' { b'y' } else { b'x' };
            out
        }
        let rename_replace: Tamper = Box::new(|top: &Path| {
            let src = top.join("alpha-1.0.0/src");
            let (lib, tmp) = (src.join("lib.rs"), src.join("lib.rs.new"));
            let (file_at, dir_at) = (mtime(&lib), mtime(&src));
            set_mode(&src, 0o755);
            std::fs::write(&tmp, same_size(&std::fs::read(&lib).expect("read"))).expect("write");
            set_mode(&tmp, 0o644);
            set_mtime(&tmp, file_at);
            std::fs::rename(&tmp, &lib).expect("rename");
            set_mode(&src, 0o755);
            set_mtime(&src, dir_at);
        });
        let ctime_only: Tamper = Box::new(|top: &Path| {
            let lib = top.join("alpha-1.0.0/src/lib.rs");
            let at = mtime(&lib);
            let bytes = std::fs::read(&lib).expect("read");
            set_mode(&lib, 0o644);
            std::fs::write(&lib, same_size(&bytes)).expect("write");
            set_mtime(&lib, at);
            set_mode(&lib, 0o644);
        });
        vec![
            ("rename-replace", rename_replace),
            ("ctime only", ctime_only),
        ]
    };
    #[cfg(not(unix))]
    let unix_tampers: Vec<(&'static str, Tamper)> = Vec::new();
    // Record the stat cache once after the untouched rewrite above; each
    // tamper repair below records a fresh stat cache immediately.
    settle();
    assert_eq!(ensure(Purpose::Dev, &mut notes).0, vendor::Verify::Full);
    let tampers = unix_tampers.into_iter().chain(tamper_cases());
    for (name, tamper) in tampers {
        assert_eq!(
            ensure(Purpose::Dev, &mut notes).0,
            vendor::Verify::Stat,
            "{name}"
        );
        tamper(&vendor::dir(&home, VID));
        let (verify, digest) = ensure(Purpose::Dev, &mut notes);
        assert_eq!(
            verify,
            vendor::Verify::Full,
            "{name}: stat cache accepted it"
        );
        assert_eq!(
            kinds(&notes),
            ["vendor.repaired", "vendor.materialized"],
            "{name}"
        );
        assert_eq!(digest, good, "{name}: rematerialized digest");
    }
}

#[test]
fn test_vendor_markerless() {
    let dir = scratch("vendor-markerless");
    let home = home_at(&dir.join("home"), "[gc]\ngrace_secs = 0\n");
    let host = real_host();
    let cas = Cas::new(&home, &host);
    let trees = trees(&cas);
    let mut notes = Vec::new();
    drop(
        vendor::ensure(&host, &home, &cas, VID, &trees, Purpose::Gate, &mut notes).expect("ensure"),
    );
    let top = vendor::dir(&home, VID);
    std::fs::remove_file(top.join(vendor::MARKER)).expect("rm marker");
    // Every file is still intact, but without a marker the dir is never used.
    assert!(vendor::verify(&host, &home, VID).expect("verify").is_none());
    notes.clear();
    drop(
        vendor::ensure(&host, &home, &cas, VID, &trees, Purpose::Gate, &mut notes).expect("ensure"),
    );
    assert_eq!(kinds(&notes), ["vendor.repaired", "vendor.materialized"]);
    assert!(top.join(vendor::MARKER).is_file());
    // A bare directory someone created by hand is trashed the same way.
    crate::trash::remove_tree(&top);
    std::fs::create_dir_all(top.join("alpha-1.0.0")).expect("bare");
    notes.clear();
    drop(
        vendor::ensure(&host, &home, &cas, VID, &trees, Purpose::Gate, &mut notes).expect("ensure"),
    );
    assert_eq!(kinds(&notes), ["vendor.repaired", "vendor.materialized"]);
}

/// A real filesystem that logs every durability-relevant operation.
pub(crate) struct RecordingFs {
    log: Mutex<Vec<(String, PathBuf)>>,
}

impl RecordingFs {
    pub(crate) fn new() -> Self {
        Self {
            log: Mutex::new(Vec::new()),
        }
    }

    fn push(&self, op: &str, path: &Path) {
        self.log
            .lock()
            .expect("log")
            .push((op.to_string(), path.to_path_buf()));
    }

    pub(crate) fn take(&self) -> Vec<(String, PathBuf)> {
        std::mem::take(&mut *self.log.lock().expect("log"))
    }
}

impl Fs for RecordingFs {
    fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
        REAL_FS.read(p)
    }
    fn open_read(&self, p: &Path) -> io::Result<Box<dyn Read>> {
        REAL_FS.open_read(p)
    }
    fn read_dir(&self, p: &Path) -> io::Result<Vec<DirEntry>> {
        REAL_FS.read_dir(p)
    }
    fn metadata(&self, p: &Path) -> io::Result<Meta> {
        REAL_FS.metadata(p)
    }
    fn create_dir_all(&self, p: &Path) -> io::Result<()> {
        REAL_FS.create_dir_all(p)
    }
    fn write_new(&self, p: &Path, bytes: &[u8], mode: FileMode) -> io::Result<()> {
        self.push("write", p);
        REAL_FS.write_new(p, bytes, mode)
    }
    fn create_writer(&self, p: &Path, mode: FileMode) -> io::Result<Box<dyn Write>> {
        REAL_FS.create_writer(p, mode)
    }
    fn append(&self, p: &Path, bytes: &[u8]) -> io::Result<()> {
        REAL_FS.append(p, bytes)
    }
    fn sync_file(&self, p: &Path) -> io::Result<()> {
        self.push("sync_file", p);
        REAL_FS.sync_file(p)
    }
    fn sync_dir(&self, p: &Path) -> io::Result<()> {
        self.push("sync_dir", p);
        REAL_FS.sync_dir(p)
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.push("rename", from);
        REAL_FS.rename(from, to)
    }
    fn remove_file(&self, p: &Path) -> io::Result<()> {
        REAL_FS.remove_file(p)
    }
    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
        REAL_FS.hard_link(from, to)
    }
    fn set_readonly(&self, p: &Path, on: bool) -> io::Result<()> {
        REAL_FS.set_readonly(p, on)
    }
    fn fs_kind(&self, p: &Path) -> io::Result<FsKind> {
        REAL_FS.fs_kind(p)
    }
    fn canonicalize(&self, p: &Path) -> io::Result<PathBuf> {
        REAL_FS.canonicalize(p)
    }
    fn open_lock(&self, p: &Path) -> io::Result<Box<dyn LockHandle>> {
        REAL_FS.open_lock(p)
    }
    fn file_mode(&self, p: &Path) -> io::Result<Option<u32>> {
        REAL_FS.file_mode(p)
    }
    fn set_file_mode(&self, p: &Path, bits: u32) -> io::Result<()> {
        REAL_FS.set_file_mode(p, bits)
    }
}

#[test]
fn test_vendor_crash_each_step() {
    let dir = scratch("vendor-crash");
    let home = home_at(&dir.join("home"), "[gc]\ngrace_secs = 0\n");
    let fs = RecordingFs::new();
    // Count every step on a clean run first, and assert the fsync order.
    let counting = SimFaults::new();
    let trees = {
        let host = Host::new(&fs, &CLOCK, &counting);
        let cas = Cas::new(&home, &host);
        let trees = trees(&cas);
        fs.take();
        let mut notes = Vec::new();
        drop(
            vendor::ensure(&host, &home, &cas, VID, &trees, Purpose::Gate, &mut notes)
                .expect("clean"),
        );
        trees
    };
    let log = fs.take();
    let stage = home.path("build/vendor/staging").join(VID);
    let position = |op: &str, path: &Path| {
        log.iter()
            .position(|(o, p)| o == op && p == path)
            .unwrap_or_else(|| panic!("{op} {} missing from {log:?}", path.display()))
    };
    let marker = stage.join(vendor::MARKER);
    let marker_write = position("write", &marker);
    let marker_sync = position("sync_file", &marker);
    let stage_sync = position("sync_dir", &stage);
    let rename = position("rename", &stage);
    for (index, (op, path)) in log.iter().enumerate() {
        if op == "write" && path != &marker && path.starts_with(&stage) {
            let synced = position("sync_file", path);
            assert!(
                synced < marker_write,
                "{} synced after the marker",
                path.display()
            );
        }
        if op == "sync_dir" && path.starts_with(&stage) && path != &stage {
            assert!(
                index < marker_write,
                "{} dir synced after the marker",
                path.display()
            );
        }
    }
    assert!(marker_write < marker_sync && marker_sync < stage_sync && stage_sync < rename);
    let parents: Vec<usize> = log
        .iter()
        .enumerate()
        .filter(|(_, (op, path))| {
            op == "sync_dir"
                && (path == &home.path("build/vendor/staging")
                    || path == &home.path("build/vendor/dirs"))
        })
        .map(|(index, _)| index)
        .collect();
    assert_eq!(parents.len(), 2, "both parents synced: {log:?}");
    assert!(parents.iter().all(|index| *index > rename));

    let points = [
        "write_file",
        "sync_file",
        "sync_dir",
        "marker",
        "marker_sync",
        "staging_sync",
        "rename",
        "parents_sync",
    ];
    let mut crashes = 0;
    for point in points {
        let total = counting.count(&format!("vendor.{point}"));
        assert!(total >= 1, "{point} never checked");
        for occurrence in 1..=total {
            // Start from no vendor dir and no root.
            crate::trash::remove_tree(&vendor::dir(&home, VID));
            let faults = SimFaults::new();
            faults.crash_on(&format!("vendor.{point}"), occurrence);
            let host = Host::new(&fs, &CLOCK, &faults);
            let cas = Cas::new(&home, &host);
            let mut notes = Vec::new();
            let error = vendor::ensure(&host, &home, &cas, VID, &trees, Purpose::Gate, &mut notes)
                .err()
                .unwrap_or_else(|| panic!("{point}#{occurrence} did not crash"));
            assert_eq!(error.code, "os.failpoint_crash");
            crashes += 1;
            // Absent, or complete and verifiable: never a partial final dir.
            let top = vendor::dir(&home, VID);
            if top.exists() {
                let host = real_host();
                assert!(
                    vendor::verify(&host, &home, VID).expect("verify").is_some(),
                    "{point}#{occurrence} left a partial final dir"
                );
            }
            // Recovery: the next run succeeds and verifies.
            let host = real_host();
            let cas = Cas::new(&home, &host);
            drop(
                vendor::ensure(&host, &home, &cas, VID, &trees, Purpose::Gate, &mut notes)
                    .expect("recover"),
            );
            assert!(vendor::verify(&host, &home, VID).expect("verify").is_some());
        }
    }
    assert!(crashes >= points.len());
}

#[test]
fn test_vendor_shared_concurrent() {
    let dir = scratch("vendor-shared");
    let home = home_at(&dir.join("home"), "[gc]\ngrace_secs = 0\n");
    let host = real_host();
    let cas = Cas::new(&home, &host);
    let trees = trees(&cas);
    let mut notes = Vec::new();
    let first =
        vendor::ensure(&host, &home, &cas, VID, &trees, Purpose::Gate, &mut notes).expect("first");
    // While the first session holds shared, a second one with a tiny
    // deadline also gets the directory: nobody waits.
    let home_b = home.clone().with_lock_deadline(Some({
        use xqua_os::Clock;
        CLOCK.mono_ns() + 200_000_000
    }));
    let handle = std::thread::spawn({
        let trees = trees.clone();
        move || {
            let host = real_host();
            let cas = Cas::new(&home_b, &host);
            let mut notes = Vec::new();
            let held = vendor::ensure(&host, &home_b, &cas, VID, &trees, Purpose::Gate, &mut notes)
                .map(|hold| hold.files_digest.clone());
            (held, notes.len())
        }
    });
    let (second, second_notes) = handle.join().expect("thread");
    assert_eq!(second.expect("second shared holder"), first.files_digest);
    assert_eq!(second_notes, 0, "the second session materialized again");
    // An exclusive request is refused while a shared holder lives.
    let lock = crate::vendor_lock_path(&home, VID);
    let busy = std::thread::spawn(move || {
        let host = real_host();
        try_lock_with(host.fs, &lock, LockMode::Exclusive)
            .expect("try")
            .is_none()
    })
    .join()
    .expect("thread");
    assert!(busy, "exclusive succeeded under a shared holder");
    drop(first);
}

/// Failpoints that run a hook when one point is checked.
pub(crate) struct Hook {
    pub(crate) point: &'static str,
    pub(crate) fired: AtomicBool,
    pub(crate) action: Box<dyn Fn() + Send + Sync>,
}

impl Failpoints for Hook {
    fn check(&self, point: &str) -> Result<(), Fault> {
        if point == self.point && !self.fired.swap(true, Ordering::SeqCst) {
            (self.action)();
        }
        Ok(())
    }
}

#[test]
fn test_vendor_escalation_recheck() {
    let dir = scratch("vendor-escalate");
    let home = home_at(&dir.join("home"), "[gc]\ngrace_secs = 0\n");
    let host = real_host();
    let cas = Cas::new(&home, &host);
    let trees = trees(&cas);
    // Between our shared release and our exclusive acquisition, a peer
    // publishes the directory. We must adopt it, not materialize again.
    let peer_home = home.clone();
    let peer_trees = trees.clone();
    let peer_published = Arc::new(Mutex::new(None::<String>));
    let published = Arc::clone(&peer_published);
    let hook = Hook {
        point: "vendor.escalate",
        fired: AtomicBool::new(false),
        action: Box::new(move || {
            let home = peer_home.clone();
            let trees = peer_trees.clone();
            let published = Arc::clone(&published);
            std::thread::spawn(move || {
                let host = real_host();
                let cas = Cas::new(&home, &host);
                let mut notes = Vec::new();
                let hold =
                    vendor::ensure(&host, &home, &cas, VID, &trees, Purpose::Gate, &mut notes)
                        .expect("peer");
                assert_eq!(kinds(&notes), ["vendor.materialized"]);
                *published.lock().expect("published") = Some(hold.files_digest.clone());
            })
            .join()
            .expect("peer thread");
        }),
    };
    let ours = Host::new(&REAL_FS, &CLOCK, &hook);
    let cas_ours = Cas::new(&home, &ours);
    let mut notes = Vec::new();
    let marker_before = None::<std::time::SystemTime>;
    let hold = vendor::ensure(
        &ours,
        &home,
        &cas_ours,
        VID,
        &trees,
        Purpose::Gate,
        &mut notes,
    )
    .expect("ours");
    assert!(
        hook.fired.load(Ordering::SeqCst),
        "escalation never happened"
    );
    assert!(
        notes.is_empty(),
        "the peer's publish was not adopted: {:?}",
        kinds(&notes)
    );
    assert_eq!(
        Some(hold.files_digest.clone()),
        *peer_published.lock().expect("published")
    );
    let _ = marker_before;
    // The root was re-checked after every reacquire: removing it while we
    // wait restarts at step 1 and the root is back when we hold the dir.
    drop(hold);
    let root = vendor::root_id(VID).expect("root");
    let gc_home = home.clone();
    let remover = Hook {
        point: "vendor.after_retain",
        fired: AtomicBool::new(false),
        action: Box::new(move || {
            let host = real_host();
            let cas = Cas::new(&gc_home, &host);
            cas.lock_roots()
                .expect("roots")
                .release(&vendor::root_id(VID).expect("root"))
                .expect("release");
        }),
    };
    let host_r = Host::new(&REAL_FS, &CLOCK, &remover);
    let cas_r = Cas::new(&home, &host_r);
    let hold = vendor::ensure(
        &host_r,
        &home,
        &cas_r,
        VID,
        &trees,
        Purpose::Gate,
        &mut notes,
    )
    .expect("restart");
    assert!(remover.fired.load(Ordering::SeqCst));
    assert!(
        cas.root_exists(&root).expect("root"),
        "held dir without its root"
    );
    drop(hold);
}

#[test]
fn test_vendor_gc_root_race() {
    let dir = scratch("vendor-gc-race");
    let home = home_at(
        &dir.join("home"),
        "[gc]\ngrace_secs = 0\n[build]\nvendor_budget_bytes = 0\n",
    );
    let host = real_host();
    let cas = Cas::new(&home, &host);
    let trees = trees(&cas);
    let root = vendor::root_id(VID).expect("root");
    let mut notes = Vec::new();
    let hold =
        vendor::ensure(&host, &home, &cas, VID, &trees, Purpose::Gate, &mut notes).expect("ensure");
    vendor::touch_used(&host, &home, VID, hold.bytes).expect("used");
    // A GC pass over budget while the dir is in use skips it (rank 21 busy):
    // the dir and its root stay, and a grace 0 CAS sweep keeps every tree.
    // The GC is another process: run it on another thread so the rank
    // tracker sees only its own locks.
    let gc_notes = on_thread(&home, |host, home, cas| {
        gc::collect(host, home, cas, None, None, true)
    })
    .expect("gc");
    assert!(
        !gc_notes.iter().any(|note| note.kind == "build.evicted"),
        "{gc_notes:?}"
    );
    assert!(cas.root_exists(&root).expect("root"));
    assert!(vendor::verify(&host, &home, VID).expect("verify").is_some());
    on_thread(&home, |_, _, cas| cas.gc(false).map(|_| ())).expect("cas gc");
    for tree in &trees {
        cas.get_tree(&tree.tree)
            .expect("tree kept under a used vendor dir");
    }
    drop(hold);
    // A GC that runs between a materializer's retain and its shared lock
    // evicts the dir and its root; the materializer sees the root gone,
    // restarts at step 1, and ends holding a verified dir with its root.
    let gc_home = home.clone();
    let racer = Hook {
        point: "vendor.after_retain",
        fired: AtomicBool::new(false),
        action: Box::new(move || {
            let host = real_host();
            let cas = Cas::new(&gc_home, &host);
            let notes = gc::collect(&host, &gc_home, &cas, None, None, true).expect("racing gc");
            assert!(
                notes.iter().any(|note| note.kind == "build.evicted"),
                "the racing GC evicted nothing: {notes:?}"
            );
            cas.gc(false).expect("racing cas gc");
        }),
    };
    // The fetch root still protects the trees, as `xqua fetch` leaves it.
    let fetch_root = RootId::parse("fetch-test").expect("root");
    let keys: Vec<String> = trees
        .iter()
        .map(|tree| tree.tree.as_str().to_string())
        .collect();
    cas.retain(&fetch_root, &keys).expect("fetch root");
    let host_r = Host::new(&REAL_FS, &CLOCK, &racer);
    let cas_r = Cas::new(&home, &host_r);
    let mut notes = Vec::new();
    let hold = vendor::ensure(
        &host_r,
        &home,
        &cas_r,
        VID,
        &trees,
        Purpose::Gate,
        &mut notes,
    )
    .expect("restart");
    assert!(racer.fired.load(Ordering::SeqCst));
    assert!(
        cas.root_exists(&root).expect("root"),
        "used dir without root"
    );
    assert!(vendor::verify(&host, &home, VID).expect("verify").is_some());
    assert_eq!(
        kinds(&notes),
        ["vendor.materialized"],
        "the evicted dir was rebuilt"
    );
    // With the vendor dir held, a grace 0 sweep keeps every tree even after
    // the fetch root is gone.
    let fetch_root_peer = fetch_root.clone();
    on_thread(&home, move |_, _, cas| cas.release(&fetch_root_peer)).expect("drop fetch root");
    on_thread(&home, |_, _, cas| cas.gc(false).map(|_| ())).expect("cas gc");
    for tree in &trees {
        cas.get_tree(&tree.tree)
            .expect("tree kept by the vendor root");
    }
    drop(hold);
}

#[test]
fn test_vendor_gc_recheck_and_unused() {
    let budget = "[build]\nvendor_budget_bytes = 0\n";
    let evicted = |notes: &[crate::Note]| {
        notes
            .iter()
            .filter(|note| note.kind == "build.evicted")
            .count()
    };
    // A vendor dir with no `used` file (its run died before `finish`) is seen
    // by GC with its mtime as last use, but only after the grace window.
    for (grace, expect_evicted) in [(3600, false), (0, true)] {
        let dir = scratch(&format!("vendor-gc-unused-{grace}"));
        let home = home_at(
            &dir.join("home"),
            &format!("[gc]\ngrace_secs = {grace}\n{budget}"),
        );
        let host = real_host();
        let cas = Cas::new(&home, &host);
        let trees = trees(&cas);
        let mut notes = Vec::new();
        drop(
            vendor::ensure(&host, &home, &cas, VID, &trees, Purpose::Gate, &mut notes)
                .expect("ensure"),
        );
        assert!(!home.path("build/vendor/used").join(VID).exists());
        let notes = on_thread(&home, |host, home, cas| {
            gc::collect(host, home, cas, None, None, true)
        })
        .expect("gc");
        assert_eq!(
            evicted(&notes) == 1,
            expect_evicted,
            "grace {grace}: {notes:?}"
        );
        assert_eq!(
            vendor::dir(&home, VID).exists(),
            !expect_evicted,
            "grace {grace}"
        );
        assert_eq!(
            cas.root_exists(&vendor::root_id(VID).expect("root"))
                .expect("root"),
            !expect_evicted,
            "grace {grace}"
        );
    }
    // Under rank 21 the GC re-checks the candidate: a run that used the dir
    // after the candidates were read keeps it.
    let dir = scratch("vendor-gc-recheck");
    let home = home_at(
        &dir.join("home"),
        &format!("[gc]\ngrace_secs = 0\n{budget}"),
    );
    let host = real_host();
    let cas = Cas::new(&home, &host);
    let trees = trees(&cas);
    let mut notes = Vec::new();
    let hold =
        vendor::ensure(&host, &home, &cas, VID, &trees, Purpose::Gate, &mut notes).expect("ensure");
    let bytes = hold.bytes;
    drop(hold);
    vendor::touch_used(&host, &home, VID, bytes).expect("used");
    let used = home.path("build/vendor/used").join(VID);
    let hook = Hook {
        point: "gc.vendor_locked",
        fired: AtomicBool::new(false),
        action: Box::new(move || {
            let body = format!("{{\"bytes\":{bytes},\"last_used_ms\":{}}}", u64::MAX / 2);
            std::fs::write(&used, body).expect("peer use");
        }),
    };
    let gc_home = home.clone();
    let (notes, fired) = std::thread::spawn(move || {
        let host = Host::new(&REAL_FS, &CLOCK, &hook);
        let cas = Cas::new(&gc_home, &host);
        let notes = gc::collect(&host, &gc_home, &cas, None, None, true).expect("gc");
        (notes, hook.fired.load(Ordering::SeqCst))
    })
    .join()
    .expect("gc thread");
    assert!(fired, "the GC never locked the candidate");
    assert_eq!(evicted(&notes), 0, "{notes:?}");
    assert!(vendor::verify(&host, &home, VID).expect("verify").is_some());
    assert!(
        cas.root_exists(&vendor::root_id(VID).expect("root"))
            .expect("root")
    );
}

// ---- build dir and GC -------------------------------------------------------

fn fake_plan(home: &Home, root: &Path, buildkey: &str, purpose: Purpose) -> Plan {
    let version = RustcVersion {
        release: "1.97.1".to_string(),
        commit_hash: "0".repeat(40),
        host: "x86_64-unknown-linux-gnu".to_string(),
        full: "rustc 1.97.1".to_string(),
    };
    let cargo = CargoVersion {
        stdout: "cargo 1.97.1".to_string(),
        stderr: String::new(),
    };
    let identity = ToolchainIdentity::new(
        "x86_64-unknown-linux-gnu",
        "1.97.1",
        &"0".repeat(40),
        Some(&cargo),
    );
    Plan {
        sub: Sub::Build,
        ctx: BridgeContext {
            root: root.to_path_buf(),
            cwd_rel: RelPath::parse(".").expect("rel"),
            checkout_id: format!("checkout-{buildkey}"),
            session: None,
            purpose,
        },
        workspace_root: root.to_path_buf(),
        toolchain: ResolvedToolchain {
            channel: "path".to_string(),
            source: ToolchainSource::Path,
            rustc: PathBuf::from("/bin/false"),
            cargo: Some(PathBuf::from("/bin/false")),
            version,
            cargo_version: Some("cargo 1.97.1".to_string()),
            identity,
            targets: BTreeSet::new(),
        },
        target: "x86_64-unknown-linux-gnu".to_string(),
        configs: Vec::new(),
        rustflags: None,
        flags_digest: "f".repeat(64),
        buildkey: buildkey.to_string(),
        vendor_id: VID.to_string(),
        trees: Vec::new(),
        path_packages: vec!["app".to_string(), "app-core".to_string()],
        packages: BTreeMap::from([("alpha 1.0.0".to_string(), "a".repeat(64))]),
        cargo_argv: Vec::new(),
        env: BTreeMap::new(),
        cargo_home: home
            .path("build/cargo-homes")
            .join(format!("checkout-{buildkey}")),
        build_dir: home.path("build/cargo/dirs").join(buildkey),
        vendor_dir: vendor::dir(home, VID),
        target_dir: root.join("target"),
        target_dir_source: crate::TargetDirSource::WorkspaceDefault,
        withheld_target_dir: None,
        jobs: 1,
        unpinned: false,
        clippy: None,
    }
}

#[test]
fn test_build_dir_reset_on_checksum_change() {
    let dir = scratch("build-reset");
    let home = home_at(&dir.join("home"), "[gc]\ngrace_secs = 0\n");
    let host = real_host();
    let key = "b".repeat(32);
    let mut plan = fake_plan(&home, &dir, &key, Purpose::Dev);
    let mut notes = Vec::new();
    drop(build_dir::prepare(&host, &home, &plan, &mut notes).expect("first"));
    std::fs::create_dir_all(plan.build_dir.join("debug/deps")).expect("build dir");
    std::fs::write(plan.build_dir.join("debug/deps/libalpha.rlib"), "old").expect("artifact");
    // Same checksum: kept.
    drop(build_dir::prepare(&host, &home, &plan, &mut notes).expect("same"));
    assert!(notes.is_empty());
    assert!(plan.build_dir.join("debug/deps/libalpha.rlib").exists());
    // A changed checksum for the same name and version resets the dir, from
    // a dev run (shared, escalated) and from a gate run (exclusive).
    for purpose in [Purpose::Dev, Purpose::Gate] {
        plan.ctx.purpose = purpose;
        let checksum = if plan.packages["alpha 1.0.0"] == "a".repeat(64) {
            "c".repeat(64)
        } else {
            "a".repeat(64)
        };
        plan.packages.insert("alpha 1.0.0".to_string(), checksum);
        std::fs::create_dir_all(plan.build_dir.join("debug/deps")).expect("build dir");
        std::fs::write(plan.build_dir.join("debug/deps/libalpha.rlib"), "old").expect("artifact");
        notes.clear();
        drop(build_dir::prepare(&host, &home, &plan, &mut notes).expect("reset"));
        assert!(
            notes
                .iter()
                .any(|note| note.kind == "build.dir_reset"
                    && note.data["reason"] == "checksum_changed"),
            "{purpose:?}: {notes:?}"
        );
        assert!(!plan.build_dir.join("debug/deps/libalpha.rlib").exists());
    }
}

#[test]
fn test_gate_fingerprint_rule() {
    let dir = scratch("fingerprints");
    let build = dir.join("build");
    let names = vec!["app".to_string(), "app-core".to_string()];
    assert_eq!(
        build_dir::invalidate_path_fingerprints(&build, &names).expect("absent"),
        Fingerprints::Empty
    );
    let fingerprint = build.join("debug/.fingerprint");
    let triple = build.join("x86_64-unknown-linux-gnu/debug/.fingerprint");
    let populate = || {
        for entry in [
            "app-0123456789abcdef",
            "app-core-0123456789abcdef",
            "alpha-0123456789abcdef",
            "app-core-extra-0123456789abcdef",
        ] {
            std::fs::create_dir_all(fingerprint.join(entry)).expect("fp");
        }
        for entry in ["app-fedcba9876543210", "app-core-fedcba9876543210"] {
            std::fs::create_dir_all(triple.join(entry)).expect("fp");
        }
    };
    populate();
    assert_eq!(
        build_dir::invalidate_path_fingerprints(&build, &names).expect("removed"),
        Fingerprints::Removed(4)
    );
    assert!(
        fingerprint.join("alpha-0123456789abcdef").exists(),
        "a registry dep was touched"
    );
    assert!(fingerprint.join("app-core-extra-0123456789abcdef").exists());
    // A build dir with content but no recognizable path-package entry is an
    // unrecognized layout, never a silent skip.
    assert_eq!(
        build_dir::invalidate_path_fingerprints(&build, &names).expect("unrecognized"),
        Fingerprints::Unrecognized
    );
    // Unrecognized also when only some entries are missing or odd, in the
    // host dir or a --target triple dir; nothing is removed then.
    type Break = fn(&Path, &Path);
    let partial: [(&str, Break); 5] = [
        ("triple dir lacks a path package", |_, triple| {
            std::fs::remove_dir_all(triple.join("app-core-fedcba9876543210")).expect("rm");
        }),
        ("host dir lacks a path package", |host, _| {
            std::fs::remove_dir_all(host.join("app-0123456789abcdef")).expect("rm");
        }),
        ("entry with a short hash", |host, _| {
            std::fs::create_dir_all(host.join("app-0123")).expect("odd");
        }),
        ("entry that is a file", |_, triple| {
            std::fs::write(triple.join("beta-0123456789abcdef"), "").expect("odd");
        }),
        ("empty fingerprint dir beside a full one", |host, _| {
            std::fs::create_dir_all(host.join("../../release/.fingerprint")).expect("odd");
        }),
    ];
    for (case, broken) in partial {
        let _ = std::fs::remove_dir_all(&build);
        populate();
        broken(&fingerprint, &triple);
        assert_eq!(
            build_dir::invalidate_path_fingerprints(&build, &names).expect(case),
            Fingerprints::Unrecognized,
            "{case}"
        );
        assert!(
            triple.join("app-fedcba9876543210").exists(),
            "{case}: removed before deciding"
        );
    }
    // The gate falls back to a fresh build dir.
    let home = home_at(&dir.join("home"), "[gc]\ngrace_secs = 0\n");
    let host = real_host();
    let key = "d".repeat(32);
    let plan = fake_plan(&home, &dir, &key, Purpose::Gate);
    std::fs::create_dir_all(
        plan.build_dir
            .join("debug/.fingerprint/other-0123456789abcdef"),
    )
    .expect("fp");
    let mut notes = Vec::new();
    drop(build_dir::prepare(&host, &home, &plan, &mut notes).expect("gate"));
    assert!(
        notes
            .iter()
            .any(|note| note.kind == "build.dir_reset"
                && note.data["reason"] == "fingerprint_layout"),
        "{notes:?}"
    );
    assert!(
        !plan.build_dir.exists(),
        "the gate kept an unrecognized build dir"
    );
}

/// Run `f` on a fresh thread with its own rank tracker, as a peer process
/// would.
pub(crate) fn on_thread<T: Send + 'static>(
    home: &Home,
    f: impl FnOnce(&Host<'_>, &Home, &Cas<'_>) -> T + Send + 'static,
) -> T {
    let home = home.clone();
    std::thread::spawn(move || {
        let host = real_host();
        let cas = Cas::new(&home, &host);
        f(&host, &home, &cas)
    })
    .join()
    .expect("peer thread")
}

fn write_owner(home: &Home, key: &str, root: &Path, last_used_ms: u64, bytes: u64) {
    let host = real_host();
    build_dir::write_owner(
        &host,
        home,
        key,
        &build_dir::Owner {
            v: 1,
            checkout_id: format!("checkout-{key}"),
            root: root.to_string_lossy().into_owned(),
            session: None,
            toolchain_id: "t".to_string(),
            target: "x".to_string(),
            last_used_ms,
            bytes,
            packages: BTreeMap::new(),
        },
    )
    .expect("owner");
    std::fs::create_dir_all(home.path("build/cargo/dirs").join(key).join("debug")).expect("dir");
    std::fs::create_dir_all(
        home.path("build/cargo-homes")
            .join(format!("checkout-{key}")),
    )
    .expect("cargo home");
}

#[test]
fn test_bridge_gc() {
    let dir = scratch("gc");
    let home = home_at(
        &dir.join("home"),
        "[gc]\ngrace_secs = 0\n[build]\ndir_budget_bytes = 250\n",
    );
    let host = real_host();
    let cas = Cas::new(&home, &host);
    let live = dir.join("live");
    std::fs::create_dir_all(&live).expect("live");
    let gone = dir.join("gone");
    let key = |c: char| c.to_string().repeat(32);
    write_owner(&home, &key('1'), &gone, 10, 100); // released checkout
    write_owner(&home, &key('2'), &live, 20, 100); // oldest live
    write_owner(&home, &key('3'), &live, 30, 100); // locked
    write_owner(&home, &key('4'), &live, 40, 100); // pending
    write_owner(&home, &key('5'), &live, 50, 100); // newest
    let locked = lock_with(
        host.fs,
        &crate::build_lock_path(&home, &key('3')),
        LockMode::Shared,
        None,
        host.clock,
    )
    .expect("hold 3");
    let pending = key('4');
    let notes = on_thread(&home, move |host, home, cas| {
        gc::collect(host, home, cas, None, Some(&pending), true)
    })
    .expect("gc");
    let evicted: Vec<(String, String)> = notes
        .iter()
        .filter(|note| note.kind == "build.evicted")
        .map(|note| {
            (
                note.data["buildkey"].as_str().unwrap_or("").to_string(),
                note.data["reason"].as_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    assert_eq!(
        evicted,
        [
            (key('1'), "released".to_string()),
            (key('2'), "budget".to_string()),
            (key('5'), "budget".to_string()),
        ],
        "{notes:?}"
    );
    for (k, present) in [
        ('1', false),
        ('2', false),
        ('3', true),
        ('4', true),
        ('5', false),
    ] {
        assert_eq!(
            home.path("build/cargo/dirs").join(key(k)).exists(),
            present,
            "build dir {k}"
        );
    }
    // The released checkout's cargo home goes with it; live ones stay.
    assert!(
        !home
            .path("build/cargo-homes")
            .join(format!("checkout-{}", key('1')))
            .exists()
    );
    assert!(
        home.path("build/cargo-homes")
            .join(format!("checkout-{}", key('3')))
            .exists()
    );
    // Trash is purged after the grace window (0 here) on the next pass.
    assert!(
        std::fs::read_dir(crate::trash::trash_root(&home))
            .expect("trash")
            .count()
            > 0
    );
    drop(locked);
    std::thread::sleep(std::time::Duration::from_millis(5));
    gc::collect(&host, &home, &cas, None, Some(&key('4')), true).expect("gc again");
    // Disk pressure that cannot be relieved exits build.disk_full.
    let starved = home_at(
        &dir.join("home2"),
        "[gc]\ngrace_secs = 0\n[build]\nlow_disk_bytes = 9223372036854775807\n",
    );
    let cas2 = Cas::new(&starved, &host);
    let error = gc::collect(&host, &starved, &cas2, None, None, true).expect_err("disk full");
    assert_eq!(error.code, "build.disk_full");
    assert_eq!(error.exit, 2);
}

#[test]
fn test_config_env_typed() {
    use std::path::Path;
    let path = Path::new("/ws/sub/.cargo/config.toml");
    let parsed = config::check(
        path,
        b"[env]\nPLAIN = \"p\"\nREL = { value = \"a/b\", relative = true }\nUNFORCED = { value = \"u\", force = false }\n",
    )
    .expect("typed env");
    let names: Vec<&str> = parsed.env.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(names, ["PLAIN", "REL", "UNFORCED"]);
    let plain = &parsed.env[0];
    assert_eq!(plain.value, "p");
    assert!(!plain.relative && !plain.force);
    assert_eq!(plain.base, Path::new("/ws/sub"));
    let relative = &parsed.env[1];
    assert_eq!(relative.value, "a/b");
    assert!(relative.relative);
    assert_eq!(relative.base, Path::new("/ws/sub"));
    assert!(!parsed.env[2].force);
    // force = true stays refused, now read from the typed field.
    let forced =
        config::check(path, b"[env]\nF = { value = \"1\", force = true }\n").expect_err("force");
    assert_eq!(forced.code, "conformance.config_refused");
    assert!(forced.message.contains("env.F"), "{}", forced.message);
    // Any other shape or key is refused.
    for bad in [
        &b"[env]\nN = 3\n"[..],
        b"[env]\nN = { value = \"1\", other = true }\n",
        b"[env]\nN = { relative = true }\n",
        b"[env]\nN = { value = 1 }\n",
        b"[env]\nN = { value = \"1\", relative = \"yes\" }\n",
    ] {
        let error = config::check(path, bad).expect_err("bad shape");
        assert_eq!(error.code, "conformance.config_refused");
        assert!(error.message.contains("env.N"), "{}", error.message);
    }
}

#[test]
fn test_links_override_refused() {
    use std::path::Path;
    let path = Path::new("/ws/.cargo/config.toml");
    // The scan parses the override; the engine refuses it for the host
    // target, and the bridge leaves it to cargo.
    let parsed = config::check(
        path,
        b"[target.x86_64-unknown-linux-gnu]\nlinker = \"cc\"\nrustflags = [\"-Cx\"]\n\n[target.x86_64-unknown-linux-gnu.foo]\nrustc-link-search = [\"/opt/x\"]\nrustc-link-lib = [\"m\"]\nkey = \"v\"\n\n[target.'cfg(unix)'.bar]\nrustc-link-lib = [\"c\"]\n",
    )
    .expect("parse");
    assert_eq!(
        parsed.links_overrides.len(),
        2,
        "{:?}",
        parsed.links_overrides
    );
    let foo = parsed
        .links_overrides
        .iter()
        .find(|o| o.links == "foo")
        .expect("foo");
    assert_eq!(foo.target, "x86_64-unknown-linux-gnu");
    assert_eq!(foo.keys, ["key", "rustc-link-lib", "rustc-link-search"]);
    let bar = parsed
        .links_overrides
        .iter()
        .find(|o| o.links == "bar")
        .expect("bar");
    assert_eq!(bar.target, "cfg(unix)");
    // Target settings are never links overrides.
    assert_eq!(parsed.linkers.len(), 1);
    assert_eq!(parsed.rustflags.len(), 1);
}

#[test]
fn test_vendor_materialize_dot_dot_filenames_and_rejects_unsafe_or_colliding() {
    let dir = scratch("vendor-dot-dot");
    let home = home_at(&dir.join("home"), "[gc]\ngrace_secs = 0\n");
    let host = real_host();
    let cas = Cas::new(&home, &host);

    let make_tree = |entries: &[(&str, &[u8])]| -> LockedTree {
        let mut json_entries = Vec::new();
        for (path, bytes) in entries {
            let blob = cas.put_blob(bytes).expect("blob");
            json_entries.push(serde_json::json!({
                "path": path,
                "kind": "file",
                "size": bytes.len() as u64,
                "blob": blob.as_str(),
                "exec": false,
            }));
        }
        let manifest = xqua_cas::canonical_json(&serde_json::json!({
            "v": 1,
            "entries": json_entries,
        }))
        .expect("manifest");
        LockedTree {
            name: "rolldown".to_string(),
            version: "1.2.13".to_string(),
            source: "registry+https://github.com/rust-lang/crates.io-index".to_string(),
            checksum: "a".repeat(64),
            tree: cas.put_tree(&manifest).expect("put_tree"),
        }
    };

    // Legitimate `..y.js`, `a..b.rs`, `.cargo_vcs_info.json`, and (on Unix) `dir/a:b`
    // materialize cleanly. Colons are forbidden in Windows filenames.
    #[allow(unused_mut)]
    let mut good_entries: Vec<(&str, &[u8])> = vec![
        ("Cargo.toml", b"[package]\nname = \"rolldown\"\n"),
        (".cargo_vcs_info.json", b"{}"),
        ("src/a..b.rs", b"// ok\n"),
        (
            "tests/rolldown/errors/preserve_modules_dot_dot_name/..y.js",
            b"export default 1;\n",
        ),
    ];
    #[cfg(unix)]
    good_entries.push(("dir/a:b", b"colon"));
    let good = make_tree(&good_entries);
    let (_, bytes, files) =
        vendor::materialize(&host, &home, &cas, VID, &[good]).expect("materialize");
    assert!(bytes > 0);
    assert!(!files.is_empty());
    let top = vendor::dir(&home, VID);
    assert!(
        top.join("rolldown-1.2.13/tests/rolldown/errors/preserve_modules_dot_dot_name/..y.js")
            .exists()
    );
    #[cfg(unix)]
    assert!(top.join("rolldown-1.2.13/dir/a:b").exists());
    assert!(vendor::verify(&host, &home, VID).expect("verify").is_some());

    // Unsafe crate paths, `.cargo-checksum.json`, duplicates, and file/dir collisions in both
    // insertion orders are all rejected with `cas.corrupt`.
    type EntryList = &'static [(&'static str, &'static [u8])];
    let bad_cases: &[(&str, EntryList)] = &[
        ("checksum entry", &[(".cargo-checksum.json", b"{}")]),
        ("reserved device", &[("CON", b"x")]),
        ("trailing dot", &[("bad.", b"x")]),
        ("trailing space", &[("bad ", b"x")]),
        ("duplicate", &[("src/lib.rs", b"a"), ("src/lib.rs", b"b")]),
        (
            "file then dir collision",
            &[("a", b"file"), ("a/b", b"nested")],
        ),
        (
            "dir then file collision",
            &[("a/b", b"nested"), ("a", b"file")],
        ),
    ];
    for (idx, (label, entries)) in bad_cases.iter().enumerate() {
        let vid = format!("{idx:032x}");
        let tree = make_tree(entries);
        let err = vendor::materialize(&host, &home, &cas, &vid, &[tree]).expect_err(label);
        assert_eq!(err.code, "cas.corrupt", "{label}");
        assert_eq!(err.exit, 4, "{label}");
    }
}

#[cfg(unix)]
struct CountingReadFs {
    prefix: PathBuf,
    reads: std::sync::atomic::AtomicUsize,
}

#[cfg(unix)]
impl CountingReadFs {
    fn new(prefix: PathBuf) -> Self {
        Self {
            prefix,
            reads: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn count(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }
}

#[cfg(unix)]
impl Fs for CountingReadFs {
    fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
        if p.starts_with(&self.prefix) {
            self.reads.fetch_add(1, Ordering::SeqCst);
        }
        REAL_FS.read(p)
    }
    fn open_read(&self, p: &Path) -> io::Result<Box<dyn Read>> {
        if p.starts_with(&self.prefix) {
            self.reads.fetch_add(1, Ordering::SeqCst);
        }
        REAL_FS.open_read(p)
    }
    fn read_dir(&self, p: &Path) -> io::Result<Vec<DirEntry>> {
        REAL_FS.read_dir(p)
    }
    fn metadata(&self, p: &Path) -> io::Result<Meta> {
        REAL_FS.metadata(p)
    }
    fn create_dir_all(&self, p: &Path) -> io::Result<()> {
        REAL_FS.create_dir_all(p)
    }
    fn write_new(&self, p: &Path, bytes: &[u8], mode: FileMode) -> io::Result<()> {
        REAL_FS.write_new(p, bytes, mode)
    }
    fn create_writer(&self, p: &Path, mode: FileMode) -> io::Result<Box<dyn Write>> {
        REAL_FS.create_writer(p, mode)
    }
    fn append(&self, p: &Path, bytes: &[u8]) -> io::Result<()> {
        REAL_FS.append(p, bytes)
    }
    fn sync_file(&self, p: &Path) -> io::Result<()> {
        REAL_FS.sync_file(p)
    }
    fn sync_dir(&self, p: &Path) -> io::Result<()> {
        REAL_FS.sync_dir(p)
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        REAL_FS.rename(from, to)
    }
    fn remove_file(&self, p: &Path) -> io::Result<()> {
        REAL_FS.remove_file(p)
    }
    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
        REAL_FS.hard_link(from, to)
    }
    fn set_readonly(&self, p: &Path, on: bool) -> io::Result<()> {
        REAL_FS.set_readonly(p, on)
    }
    fn fs_kind(&self, p: &Path) -> io::Result<FsKind> {
        REAL_FS.fs_kind(p)
    }
    fn canonicalize(&self, p: &Path) -> io::Result<PathBuf> {
        REAL_FS.canonicalize(p)
    }
    fn open_lock(&self, p: &Path) -> io::Result<Box<dyn LockHandle>> {
        REAL_FS.open_lock(p)
    }
    fn file_mode(&self, p: &Path) -> io::Result<Option<u32>> {
        REAL_FS.file_mode(p)
    }
    fn set_file_mode(&self, p: &Path, bits: u32) -> io::Result<()> {
        REAL_FS.set_file_mode(p, bits)
    }
}

#[cfg(unix)]
#[test]
fn test_vendor_dev_cold_zero_rehash_reads() {
    let dir = scratch("vendor-zero-rehash");
    let home = home_at(&dir.join("home"), "[gc]\ngrace_secs = 0\n");
    let real = real_host();
    let seed_cas = Cas::new(&home, &real);
    let trees = trees(&seed_cas);

    let counting = CountingReadFs::new(vendor::dir(&home, VID));
    let host = Host::new(&counting, &CLOCK, &NO_FP);
    let cas = Cas::new(&home, &host);

    // Cold Invocation 1: materializes, settles stat cache under rank 21, and
    // verifies Round 1 via stat cache with zero `verify_files` file reads.
    let mut notes = Vec::new();
    let hold1 = vendor::ensure(&host, &home, &cas, VID, &trees, Purpose::Dev, &mut notes)
        .expect("cold dev");
    assert_eq!(hold1.verify, vendor::Verify::Full);
    assert_eq!(kinds(&notes), ["vendor.materialized"]);
    assert_eq!(
        counting.count(),
        0,
        "cold dev materialize must not run verify_files reads"
    );
    let digest = hold1.files_digest.clone();
    drop(hold1);

    // Warm Invocation 2: hits Verify::Stat immediately with zero file reads.
    notes.clear();
    let hold2 = vendor::ensure(&host, &home, &cas, VID, &trees, Purpose::Dev, &mut notes)
        .expect("warm dev");
    assert_eq!(hold2.verify, vendor::Verify::Stat);
    assert_eq!(hold2.files_digest, digest);
    assert!(notes.is_empty(), "{:?}", kinds(&notes));
    assert_eq!(
        counting.count(),
        0,
        "warm dev run must hit stat cache with zero verify_files reads"
    );
    drop(hold2);

    // Sanity check: Gate still runs full verify_files reads.
    notes.clear();
    let hold3 =
        vendor::ensure(&host, &home, &cas, VID, &trees, Purpose::Gate, &mut notes).expect("gate");
    assert_eq!(hold3.verify, vendor::Verify::Full);
    assert!(
        counting.count() > 0,
        "gate run must rehash vendored files through Host::fs"
    );
}

#[test]
fn test_receipt_diagnose() {
    let dir = scratch("receipt-diagnose");
    let home = home_at(&dir.join("home"), "[gc]\ngrace_secs = 0\n");
    let host = real_host();
    let cas = Cas::new(&home, &host);
    let mut plan = fake_plan(&home, &dir, &"b".repeat(32), Purpose::Dev);
    plan.trees = trees(&cas);

    let build_dir = plan.build_dir.display();
    let target_dir = plan.target_dir.display();
    let vendor_dir = plan.vendor_dir.display();

    // 1. Landlock vendor write -> Some("conformance.vendor_write").
    let vendor_write_stderr = format!(
        "error: failed to run custom build command for `alpha v1.0.0`\n\
         \n\
         Caused by:\n\
           process didn't exit successfully: `{build_dir}/debug/build/alpha-1234/build-script-build` (exit status: 101)\n\
           --- stderr\n\
           thread 'main' panicked at {vendor_dir}/alpha-1.0.0/build.rs:3:5:\n\
           called `Result::unwrap()` on an `Err` value: Os {{ code: 13, kind: PermissionDenied, message: \"Permission denied\" }}\n"
    );
    assert_eq!(
        receipt::diagnose(101, "landlock-v4", vendor_write_stderr.as_bytes(), &plan).as_deref(),
        Some("conformance.vendor_write")
    );

    // 2. OUT_DIR PermissionDenied -> None (build_dir, OUT_DIR, or target_dir in tail).
    let out_dir_build_path = format!(
        "error: failed to run custom build command for `alpha v1.0.0`\n\
         \n\
         Caused by:\n\
           process didn't exit successfully: `{build_dir}/debug/build/alpha-1234/build-script-build` (exit status: 101)\n\
           --- stderr\n\
           thread 'main' panicked at {vendor_dir}/alpha-1.0.0/build.rs:7:9:\n\
           failed to write {build_dir}/debug/build/alpha-1234/out/locked.txt: Os {{ code: 13, kind: PermissionDenied }}\n"
    );
    assert_eq!(
        receipt::diagnose(101, "landlock-v4", out_dir_build_path.as_bytes(), &plan),
        None
    );

    let out_dir_env_name = format!(
        "error: failed to run custom build command for `alpha v1.0.0`\n\
         Caused by:\n\
           process didn't exit successfully: `{build_dir}/debug/build/alpha-1234/build-script-build` (exit status: 101)\n\
           --- stderr\n\
           cannot write OUT_DIR/gen.rs: Permission denied\n"
    );
    assert_eq!(
        receipt::diagnose(101, "landlock-v4", out_dir_env_name.as_bytes(), &plan),
        None
    );

    let target_dir_err = format!(
        "error: failed to run custom build command for `alpha v1.0.0`\n\
         Caused by:\n\
           --- stderr\n\
           failed to write {target_dir}/gen.rs: os error 13\n"
    );
    assert_eq!(
        receipt::diagnose(101, "landlock-v4", target_dir_err.as_bytes(), &plan),
        None
    );

    // 3. sandbox = "off" or "unsupported", or exit == 0 -> None.
    assert_eq!(
        receipt::diagnose(101, "off", vendor_write_stderr.as_bytes(), &plan),
        None
    );
    assert_eq!(
        receipt::diagnose(101, "unsupported", vendor_write_stderr.as_bytes(), &plan),
        None
    );
    assert_eq!(
        receipt::diagnose(0, "landlock-v4", vendor_write_stderr.as_bytes(), &plan),
        None
    );

    // 4. Unrelated member PermissionDenied -> None (alone and across `\nerror:` boundary).
    let member_only = "error: failed to run custom build command for `app v0.1.0 (/ws/app)`\n\
         Caused by:\n\
           --- stderr\n\
           Os { code: 13, kind: PermissionDenied }\n";
    assert_eq!(
        receipt::diagnose(101, "landlock-v4", member_only.as_bytes(), &plan),
        None
    );

    let vendored_then_member = "error: failed to run custom build command for `alpha v1.0.0`\n\
         Caused by:\n\
           --- stderr\n\
           some unrelated compile failure\n\
         error: failed to run custom build command for `app v0.1.0 (/ws/app)`\n\
         Caused by:\n\
           --- stderr\n\
           Os { code: 13, kind: PermissionDenied }\n";
    assert_eq!(
        receipt::diagnose(101, "landlock-v4", vendored_then_member.as_bytes(), &plan),
        None
    );

    // Version boundary check: `v1.0.0-rc.1` must not match `v1.0.0`.
    let version_prefix = "error: failed to run custom build command for `alpha v1.0.0-rc.1`\n\
         Caused by:\n\
           --- stderr\n\
           Os { code: 13, kind: PermissionDenied }\n";
    assert_eq!(
        receipt::diagnose(101, "landlock-v4", version_prefix.as_bytes(), &plan),
        None
    );

    // 5. Multi-block iteration: second block for the same crate diagnoses.
    let multi_block = format!("{out_dir_build_path}\n{vendor_write_stderr}");
    assert_eq!(
        receipt::diagnose(101, "landlock-v4", multi_block.as_bytes(), &plan).as_deref(),
        Some("conformance.vendor_write")
    );

    // 6. Explicit vendor write target outside panic location overrides OUT_DIR mention.
    let explicit_vendor_target = format!(
        "error: failed to run custom build command for `alpha v1.0.0`\n\
         Caused by:\n\
           --- stderr\n\
           thread 'main' panicked at {vendor_dir}/alpha-1.0.0/build.rs:9:5:\n\
           copying OUT_DIR to {vendor_dir}/alpha-1.0.0/generated.rs failed: PermissionDenied\n"
    );
    assert_eq!(
        receipt::diagnose(101, "landlock-v4", explicit_vendor_target.as_bytes(), &plan).as_deref(),
        Some("conformance.vendor_write")
    );
}

#[test]
fn test_path_policy_for_native_and_prelock_containment() {
    assert_eq!(PathPolicy::strict_bridge(), PathPolicy::StrictWorkspace);
    let dev_ctx = BridgeContext {
        root: PathBuf::from("/tmp/repo"),
        cwd_rel: RelPath::parse(".").expect("rel"),
        checkout_id: "c".repeat(32),
        session: None,
        purpose: Purpose::Dev,
    };
    assert_eq!(
        PathPolicy::for_native(&dev_ctx),
        PathPolicy::AllowExternalDeps
    );
    let sess_ctx = BridgeContext {
        session: Some("s1".to_string()),
        ..dev_ctx.clone()
    };
    assert_eq!(
        PathPolicy::for_native(&sess_ctx),
        PathPolicy::ContainmentRoot
    );
    let gate_ctx = BridgeContext {
        purpose: Purpose::Gate,
        ..dev_ctx.clone()
    };
    assert_eq!(
        PathPolicy::for_native(&gate_ctx),
        PathPolicy::ContainmentRoot
    );
    let gate_sess_ctx = BridgeContext {
        session: Some("s1".to_string()),
        purpose: Purpose::Gate,
        ..dev_ctx
    };
    assert_eq!(
        PathPolicy::for_native(&gate_sess_ctx),
        PathPolicy::ContainmentRoot
    );

    // Pre-lock containment checks in plan_inputs_with_options and check_path_roots.
    let dir = scratch("path-policy-containment");
    let home = home_at(&dir.join("home"), "[gc]\ngrace_secs = 0\n");
    let host = real_host();
    let cas = Cas::new(&home, &host);

    let repo = dir.join("repo");
    let gpui = repo.join("crates/gpui");
    let ext = repo.join("crates/ext-lib");
    let outside = dir.join("outside-lib");
    for (p, text) in [
        (
            repo.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/ext-lib\"]\nexclude = [\"crates/gpui\"]\n[workspace.package]\nversion = \"0.1.0\"\n",
        ),
        (
            gpui.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n",
        ),
        (
            gpui.join("app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\next-lib = { path = \"../../../crates/ext-lib\" }\n",
        ),
        (gpui.join("Cargo.lock"), "version = 4\n"),
        (
            ext.join("Cargo.toml"),
            "[package]\nname = \"ext-lib\"\nversion.workspace = true\n[dev-dependencies]\nmissing-dev = { path = \"../does-not-exist\" }\n",
        ),
        (
            outside.join("Cargo.toml"),
            "[package]\nname = \"outside-lib\"\nversion = \"0.1.0\"\n",
        ),
    ] {
        std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        std::fs::write(&p, text).expect("write");
    }

    let repo_ctx = BridgeContext {
        root: repo.clone(),
        cwd_rel: RelPath::parse(".").expect("rel"),
        checkout_id: "d".repeat(32),
        session: Some("sess".to_string()),
        purpose: Purpose::Dev,
    };

    // 1. StrictWorkspace refuses manifest_path with conformance.argv_refused before touching lock.
    let err = plan::plan_inputs_with_options(
        &host,
        &home,
        &cas,
        &repo_ctx,
        None,
        &PlanOptions {
            manifest_path: Some(gpui.join("Cargo.toml")),
            path_policy: PathPolicy::StrictWorkspace,
            caller_cwd: None,
        },
    )
    .expect_err("strict refuses manifest_path");
    assert_eq!(err.code, "conformance.argv_refused");
    assert_eq!(err.exit, 2);

    // 2. ContainmentRoot refuses manifest_path outside ctx.root.
    let err = plan::plan_inputs_with_options(
        &host,
        &home,
        &cas,
        &repo_ctx,
        None,
        &PlanOptions {
            manifest_path: Some(outside.join("Cargo.toml")),
            path_policy: PathPolicy::ContainmentRoot,
            caller_cwd: None,
        },
    )
    .expect_err("containment refuses outside manifest_path");
    assert_eq!(err.code, "conformance.external_path_dependency");
    assert_eq!(err.exit, 2);

    // 3. ContainmentRoot allows in-repo sub-workspace + sibling ext-lib (non-member dev-dep skipped),
    // while StrictWorkspace rejects ext-lib outside ws_root.
    let gpui_ws =
        xqua_eco_rust::manifest::load_workspace_bounded(&host, &gpui.join("Cargo.toml"), true)
            .expect("load gpui");
    plan::check_path_roots(
        &host,
        &repo,
        &gpui_ws,
        PathPolicy::ContainmentRoot,
        Some(&repo),
    )
    .expect("containment allows in-repo external path dep");
    let strict_err = plan::check_path_roots(
        &host,
        &repo,
        &gpui_ws,
        PathPolicy::StrictWorkspace,
        Some(&repo),
    )
    .expect_err("strict rejects external path dep");
    assert_eq!(strict_err.code, "conformance.external_path_dependency");

    // 4. Transitive path dep escaping containment root fails BEFORE validate_lock (Cargo.lock is empty!).
    let esc_ws_dir = repo.join("esc-ws");
    std::fs::create_dir_all(esc_ws_dir.join("m")).expect("mkdir");
    std::fs::write(
        esc_ws_dir.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"m\"]\n",
    )
    .expect("write");
    std::fs::write(
        esc_ws_dir.join("m/Cargo.toml"),
        "[package]\nname = \"m\"\nversion = \"0.1.0\"\n[dependencies]\noutside-lib = { path = \"../../../outside-lib\" }\n",
    )
    .expect("write");
    // Empty Cargo.lock would fail validate_lock with lock.stale if check_path_roots didn't run first.
    std::fs::write(esc_ws_dir.join("Cargo.lock"), "version = 4\n").expect("write");
    let err = plan::plan_inputs_with_options(
        &host,
        &home,
        &cas,
        &repo_ctx,
        None,
        &PlanOptions {
            manifest_path: Some(esc_ws_dir.join("Cargo.toml")),
            path_policy: PathPolicy::ContainmentRoot,
            caller_cwd: None,
        },
    )
    .expect_err("escaping transitive dep refused before validate_lock");
    assert_eq!(err.code, "conformance.external_path_dependency");
    assert_eq!(err.exit, 2);

    // 5. AllowExternalDeps accepts outside-lib in check_path_roots, but still rejects escaping member symlinks.
    let esc_ws = xqua_eco_rust::manifest::load_workspace_bounded(
        &host,
        &esc_ws_dir.join("Cargo.toml"),
        true,
    )
    .expect("load esc_ws");
    plan::check_path_roots(&host, &repo, &esc_ws, PathPolicy::AllowExternalDeps, None)
        .expect("AllowExternalDeps permits outside-lib");

    // 6. plan_cache::load_for_target_at returns None cleanly on uncached sub-workspace.
    assert!(
        plan_cache::load_for_target_at(&host, &home, &gpui, xqua_eco_rust::HOST_TRIPLE).is_none()
    );
}

#[test]
fn test_target_dir_config_precedence_and_safety() {
    #[cfg(unix)]
    use crate::target_dir::validate_target_dir_chain;
    use crate::target_dir::{TargetDirEnv, TargetDirRequest, TargetDirSource, resolve_target_dir};

    let dir = scratch("target-dir-unit");
    let host = real_host();
    let canon =
        |p: &Path| xqua_os::simplify_windows_verbatim(std::fs::canonicalize(p).expect("canon"));
    let ws = dir.join("ws");
    let sub = ws.join("crates/gpui");
    let cargo_home = dir.join("cargo-home");
    let absent_home = dir.join("absent-xqua-home");
    std::fs::create_dir_all(ws.join(".cargo")).expect("mkdir");
    std::fs::create_dir_all(sub.join(".cargo")).expect("mkdir");
    std::fs::create_dir_all(&cargo_home).expect("mkdir");
    std::fs::write(
        ws.join(".cargo/config.toml"),
        "[build]\ntarget-dir = \"ws-cfg-target\"\n",
    )
    .expect("write");
    std::fs::write(
        sub.join(".cargo/config.toml"),
        "[build]\ntarget-dir = \"../../target\"\n",
    )
    .expect("write");
    std::fs::write(
        cargo_home.join("config.toml"),
        "[build]\ntarget-dir = \"home-target\"\n",
    )
    .expect("write");

    // Invalid [build].target-dir in config is refused with conformance.config_refused.
    for bad in ["[build]\ntarget-dir = \"\"\n", "[build]\ntarget-dir = 42\n"] {
        let err = config::check(&ws.join(".cargo/config.toml"), bad.as_bytes())
            .expect_err("bad config target-dir");
        assert_eq!(err.code, "conformance.config_refused");
        assert_eq!(err.exit, 2);
    }

    // Config base fix: $CARGO_HOME/config.toml anchors relative paths at $CARGO_HOME.
    let home_only = config::scan_cargo_home(&host, &cargo_home).expect("scan cargo home");
    assert_eq!(home_only.len(), 1);
    assert!(home_only[0].from_cargo_home);
    assert_eq!(
        home_only[0].target_dir.as_ref().expect("td").base,
        canon(&cargo_home)
    );

    // Bounded config scan stops at ceiling.
    let bounded = config::scan_bounded(&host, &sub, Some(&sub), None).expect("bounded");
    assert_eq!(bounded.len(), 1);
    assert_eq!(
        bounded[0].target_dir.as_ref().expect("td").value,
        "../../target"
    );

    let all_cfgs = config::scan_bounded(&host, &sub, None, Some(&cargo_home)).expect("all cfgs");
    let caller_env = BTreeMap::from([
        ("CARGO_TARGET_DIR".to_string(), "env-ctd".to_string()),
        ("CARGO_BUILD_TARGET_DIR".to_string(), "env-cbtd".to_string()),
    ]);

    // 1. CLI wins over env + config + default.
    let cli_res = resolve_target_dir(
        &host,
        &TargetDirRequest {
            cli_target_dir: Some(Path::new("cli-td")),
            env: TargetDirEnv::Dev(&caller_env),
            configs: &all_cfgs,
            caller_cwd: &ws,
            workspace_root: &ws,
            ctx_root: &ws,
            home_root: &absent_home,
            default_home: None,
            cargo_home: None,
            policy: PathPolicy::AllowExternalDeps,
            in_session_or_gate: false,
        },
    )
    .expect("cli");
    assert_eq!(cli_res.source(), TargetDirSource::Cli);
    assert_eq!(cli_res.path(), canon(&ws).join("cli-td"));

    // 2. CARGO_TARGET_DIR beats CARGO_BUILD_TARGET_DIR.
    let env_res = resolve_target_dir(
        &host,
        &TargetDirRequest {
            cli_target_dir: None,
            env: TargetDirEnv::Dev(&caller_env),
            configs: &all_cfgs,
            caller_cwd: &ws,
            workspace_root: &ws,
            ctx_root: &ws,
            home_root: &absent_home,
            default_home: None,
            cargo_home: None,
            policy: PathPolicy::AllowExternalDeps,
            in_session_or_gate: false,
        },
    )
    .expect("env ctd");
    assert_eq!(env_res.source(), TargetDirSource::EnvCargoTargetDir);
    assert_eq!(env_res.path(), canon(&ws).join("env-ctd"));

    // 3. CARGO_BUILD_TARGET_DIR beats config.
    let env_build_only =
        BTreeMap::from([("CARGO_BUILD_TARGET_DIR".to_string(), "env-cbtd".to_string())]);
    let cbtd_res = resolve_target_dir(
        &host,
        &TargetDirRequest {
            cli_target_dir: None,
            env: TargetDirEnv::Dev(&env_build_only),
            configs: &all_cfgs,
            caller_cwd: &ws,
            workspace_root: &ws,
            ctx_root: &ws,
            home_root: &absent_home,
            default_home: None,
            cargo_home: None,
            policy: PathPolicy::AllowExternalDeps,
            in_session_or_gate: false,
        },
    )
    .expect("env cbtd");
    assert_eq!(cbtd_res.source(), TargetDirSource::EnvCargoBuildTargetDir);

    // 4. Deepest config wins (`crates/gpui/.cargo/config.toml` `../../target` -> `<ws>/target`).
    let cfg_res = resolve_target_dir(
        &host,
        &TargetDirRequest {
            cli_target_dir: None,
            env: TargetDirEnv::GateEmpty,
            configs: &all_cfgs,
            caller_cwd: &ws,
            workspace_root: &ws,
            ctx_root: &ws,
            home_root: &absent_home,
            default_home: None,
            cargo_home: None,
            policy: PathPolicy::ContainmentRoot,
            in_session_or_gate: true,
        },
    )
    .expect("cfg");
    assert_eq!(cfg_res.source(), TargetDirSource::CargoConfig);
    assert_eq!(cfg_res.path(), canon(&ws).join("target"));

    // 5. Gate ignores ambient env and excludes $CARGO_HOME configs.
    let home_cfg_only = config::scan_cargo_home(&host, &cargo_home).expect("home only");
    let gate_res = resolve_target_dir(
        &host,
        &TargetDirRequest {
            cli_target_dir: None,
            env: TargetDirEnv::GateEmpty,
            configs: &home_cfg_only,
            caller_cwd: &ws,
            workspace_root: &ws,
            ctx_root: &ws,
            home_root: &absent_home,
            default_home: None,
            cargo_home: None,
            policy: PathPolicy::ContainmentRoot,
            in_session_or_gate: true,
        },
    )
    .expect("gate ignores cargo home config");
    assert_eq!(gate_res.source(), TargetDirSource::WorkspaceDefault);

    // 6. Unsafe root checks (including absent home_root).
    for unsafe_path in [
        Path::new("."),
        Path::new(".."),
        absent_home.as_path(),
        &absent_home.join("sub"),
    ] {
        let err = resolve_target_dir(
            &host,
            &TargetDirRequest {
                cli_target_dir: Some(unsafe_path),
                env: TargetDirEnv::GateEmpty,
                configs: &[],
                caller_cwd: &ws,
                workspace_root: &ws,
                ctx_root: &ws,
                home_root: &absent_home,
                default_home: None,
                cargo_home: None,
                policy: PathPolicy::AllowExternalDeps,
                in_session_or_gate: false,
            },
        )
        .expect_err(&format!("{unsafe_path:?} must fail unsafe_root"));
        assert_eq!(err.code, "target_dir.unsafe_root", "{unsafe_path:?}");
        assert_eq!(err.exit, 2);
    }

    // 7. Containment outside ctx_root in session/gate.
    let outside_err = resolve_target_dir(
        &host,
        &TargetDirRequest {
            cli_target_dir: Some(Path::new("../outside-target")),
            env: TargetDirEnv::GateEmpty,
            configs: &[],
            caller_cwd: &ws,
            workspace_root: &ws,
            ctx_root: &ws,
            home_root: &absent_home,
            default_home: None,
            cargo_home: None,
            policy: PathPolicy::ContainmentRoot,
            in_session_or_gate: true,
        },
    )
    .expect_err("outside containment");
    assert_eq!(
        outside_err.code,
        "conformance.target_dir_outside_containment"
    );

    // 8. Regular file at target_dir -> target_dir.not_directory.
    let reg_file = ws.join("not-a-dir");
    std::fs::write(&reg_file, "x").expect("write");
    let nd_err = resolve_target_dir(
        &host,
        &TargetDirRequest {
            cli_target_dir: Some(Path::new("not-a-dir")),
            env: TargetDirEnv::GateEmpty,
            configs: &[],
            caller_cwd: &ws,
            workspace_root: &ws,
            ctx_root: &ws,
            home_root: &absent_home,
            default_home: None,
            cargo_home: None,
            policy: PathPolicy::AllowExternalDeps,
            in_session_or_gate: false,
        },
    )
    .expect_err("regular file");
    assert_eq!(nd_err.code, "target_dir.not_directory");

    // 9. Symlink checks (both resolve_target_dir and validate_target_dir_chain).
    #[cfg(unix)]
    {
        let outside_dir = dir.join("outside-dir");
        std::fs::create_dir_all(&outside_dir).expect("mkdir");
        let link_td = ws.join("link-td");
        std::os::unix::fs::symlink(&outside_dir, &link_td).expect("symlink");

        // Final symlink refused in Dev mode.
        let sym_err = resolve_target_dir(
            &host,
            &TargetDirRequest {
                cli_target_dir: Some(Path::new("link-td")),
                env: TargetDirEnv::GateEmpty,
                configs: &[],
                caller_cwd: &ws,
                workspace_root: &ws,
                ctx_root: &ws,
                home_root: &absent_home,
                default_home: None,
                cargo_home: None,
                policy: PathPolicy::AllowExternalDeps,
                in_session_or_gate: false,
            },
        )
        .expect_err("final symlink");
        assert_eq!(sym_err.code, "target_dir.symlink_refused");

        // Intermediate symlink inside root refused even in Dev mode.
        let sym_mid_err = resolve_target_dir(
            &host,
            &TargetDirRequest {
                cli_target_dir: Some(Path::new("link-td/sub")),
                env: TargetDirEnv::GateEmpty,
                configs: &[],
                caller_cwd: &ws,
                workspace_root: &ws,
                ctx_root: &ws,
                home_root: &absent_home,
                default_home: None,
                cargo_home: None,
                policy: PathPolicy::AllowExternalDeps,
                in_session_or_gate: false,
            },
        )
        .expect_err("in-root intermediate symlink");
        assert_eq!(sym_mid_err.code, "target_dir.symlink_refused");

        // Symlinked caller_cwd outside root still canonicalizes anchor first.
        let cwd_link = dir.join("cwd-link");
        std::os::unix::fs::symlink(&ws, &cwd_link).expect("cwd symlink");
        let sym_cwd_res = resolve_target_dir(
            &host,
            &TargetDirRequest {
                cli_target_dir: Some(Path::new("target/from-link")),
                env: TargetDirEnv::GateEmpty,
                configs: &[],
                caller_cwd: &cwd_link,
                workspace_root: &ws,
                ctx_root: &ws,
                home_root: &absent_home,
                default_home: None,
                cargo_home: None,
                policy: PathPolicy::ContainmentRoot,
                in_session_or_gate: true,
            },
        )
        .expect("canonicalizes anchor before containment check");
        assert_eq!(sym_cwd_res.path(), canon(&ws).join("target/from-link"));

        // validate_target_dir_chain catches symlink at target_dir or leaf.
        let real_td = canon(&ws).join("real-td");
        std::fs::create_dir_all(real_td.join("debug")).expect("mkdir");
        let bin_link = real_td.join("debug/app");
        std::os::unix::fs::symlink(outside_dir.join("evil"), &bin_link).expect("symlink");
        let chain_err = validate_target_dir_chain(Some(&canon(&ws)), &real_td, &bin_link, false)
            .expect_err("leaf symlink");
        assert_eq!(chain_err.code, "target_dir.symlink_refused");
    }
}

#[test]
fn test_rustc_sub_typed_rustflags_linkers_lto_thin_and_gate_isolation() {
    use xqua_eco_rust::build_manifest::{Lto, parse_root};

    use crate::{TargetLinker, TargetRustflags, argv::check_cargo_args_for};

    let s = |items: &[&str]| -> Vec<String> { items.iter().map(|v| (*v).to_string()).collect() };

    // 1. Lto::Thin preserves Copy and parses "thin" cleanly.
    let dir = scratch("shard-a-unit");
    let host = real_host();
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).expect("mkdir");
    std::fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nmembers = []\n\n[profile.release]\nlto = \"thin\"\n",
    )
    .expect("write Cargo.toml");
    let root = parse_root(&host, &ws.join("Cargo.toml")).expect("parse_root");
    let lto: Lto = root.profiles.release.lto.expect("lto present");
    let lto_copy: Lto = lto;
    assert_eq!(lto, Lto::Thin);
    assert_eq!(lto_copy, Lto::Thin);

    // 2. Sub::Rustc parsing, bridge argv, and --crate-type pass-through vs non-rustc refusal.
    assert_eq!(Sub::parse("rustc"), Some(Sub::Rustc));
    assert_eq!(Sub::Rustc.as_str(), "rustc");
    assert!(
        parse_bridge_argv(&s(&["xqua", "rustc", "--crate-type", "staticlib"]))
            .expect("native rustc")
            .is_none()
    );
    let bridge_rustc = parse_bridge_argv(&s(&[
        "xqua",
        "rustc",
        "--via",
        "cargo",
        "-p",
        "pkg",
        "--crate-type",
        "staticlib",
        "--",
        "--cfg",
        "custom_flag",
    ]))
    .expect("parse bridge rustc")
    .expect("Some(BridgeArgs)");
    assert_eq!(bridge_rustc.sub(), Sub::Rustc);
    let checked_rustc = check_cargo_args_for(Sub::Rustc, bridge_rustc.cargo_args())
        .expect("rustc allows --crate-type");
    assert_eq!(
        checked_rustc.passed,
        s(&[
            "-p",
            "pkg",
            "--crate-type",
            "staticlib",
            "--",
            "--cfg",
            "custom_flag"
        ])
    );
    let checked_eq = check_cargo_args_for(Sub::Rustc, &s(&["--crate-type=cdylib"]))
        .expect("rustc allows --crate-type=");
    assert_eq!(checked_eq.passed, s(&["--crate-type=cdylib"]));
    for other_sub in [Sub::Build, Sub::Check, Sub::Test, Sub::Clippy] {
        for args in [
            s(&["--crate-type", "staticlib"]),
            s(&["--crate-type=staticlib"]),
        ] {
            let err = check_cargo_args_for(other_sub, &args)
                .expect_err(&format!("{other_sub:?} must refuse {args:?}"));
            assert_eq!(err.code, "conformance.argv_refused");
            assert_eq!(err.exit, 2);
        }
        let after_sep = check_cargo_args_for(other_sub, &s(&["--", "--crate-type", "staticlib"]))
            .expect("after -- passes through");
        assert_eq!(after_sep.passed, s(&["--", "--crate-type", "staticlib"]));
    }
    let missing_val = check_cargo_args_for(Sub::Rustc, &s(&["--crate-type", "--", "-v"]))
        .expect_err("missing --crate-type value");
    assert_eq!(missing_val.code, "conformance.argv_refused");

    // 3. Typed [build].rustflags, [target.*].rustflags, [target.*].linker, and ALIAS_REFUSED "rustc".
    let cfg_path = xqua_os::simplify_windows_verbatim(ws.join(".cargo/config.toml"));
    let expected_base = xqua_os::simplify_windows_verbatim(ws.clone());
    let parsed_str = config::check(
        &cfg_path,
        b"[build]\nrustflags = \" -C opt-level=2\t--cfg  foo \"\n\
          [target.wasm32-unknown-unknown]\nrustflags = [\"-C\", \"link-arg=-zstack-size=8388608\"]\n\
          [target.'cfg(unix)']\nlinker = \"tools/ld.sh\"\n",
    )
    .expect("valid typed config");
    assert_eq!(
        parsed_str.build_rustflags,
        Some(s(&["-C", "opt-level=2", "--cfg", "foo"]))
    );
    assert_eq!(
        parsed_str.target_rustflags,
        vec![TargetRustflags {
            target: "wasm32-unknown-unknown".to_string(),
            flags: s(&["-C", "link-arg=-zstack-size=8388608"]),
        }]
    );
    assert_eq!(
        parsed_str.target_linkers,
        vec![TargetLinker {
            target: "cfg(unix)".to_string(),
            linker: "tools/ld.sh".to_string(),
            base: expected_base,
        }]
    );
    // Serialized JSON omits typed internal fields so ConfigFile JSON remains backward-compatible.
    let serialized = serde_json::to_value(&parsed_str).expect("serialize ConfigFile");
    assert!(serialized.get("build_rustflags").is_none());
    assert!(serialized.get("target_rustflags").is_none());
    assert!(serialized.get("target_linkers").is_none());

    let home_cfg = xqua_os::simplify_windows_verbatim(dir.join("cargo-home/config.toml"));
    let home_base = xqua_os::simplify_windows_verbatim(dir.join("cargo-home"));
    let parsed_home = config::check(
        &home_cfg,
        b"[build]\nrustflags = [\"-D\", \"warnings\"]\n\
          [target.x86_64-unknown-linux-gnu]\nlinker = \"clang\"\n",
    )
    .expect("home config");
    assert_eq!(parsed_home.build_rustflags, Some(s(&["-D", "warnings"])));
    assert_eq!(
        parsed_home.target_linkers,
        vec![TargetLinker {
            target: "x86_64-unknown-linux-gnu".to_string(),
            linker: "clang".to_string(),
            base: home_base,
        }]
    );

    for bad_cfg in [
        b"[build]\nrustflags = 42\n".as_slice(),
        b"[build]\nrustflags = [\"-D\", 1]\n".as_slice(),
        b"[build]\nrustflags = \"-D\\u0000warnings\"\n".as_slice(),
        b"[build]\nrustflags = [\"-D\\u0000warnings\"]\n".as_slice(),
        b"[target.x86_64-unknown-linux-gnu]\nrustflags = true\n".as_slice(),
        b"[target.x86_64-unknown-linux-gnu]\nrustflags = [\"ok\", false]\n".as_slice(),
        b"[target.x86_64-unknown-linux-gnu]\nrustflags = \"a\\u0000b\"\n".as_slice(),
        b"[target.x86_64-unknown-linux-gnu]\nlinker = \"\"\n".as_slice(),
        b"[target.x86_64-unknown-linux-gnu]\nlinker = 123\n".as_slice(),
        b"[target.x86_64-unknown-linux-gnu]\nlinker = \"ld\\u0000\"\n".as_slice(),
        b"[alias]\nrustc = \"build\"\n".as_slice(),
    ] {
        let err = config::check(&cfg_path, bad_cfg).expect_err("invalid config must refuse");
        assert_eq!(err.code, "conformance.config_refused");
        assert_eq!(err.exit, 2);
    }

    // 4. Gate RUSTFLAGS isolation: ambient RUSTFLAGS never enters Gate flags_digest.
    let configs = vec![(
        cfg_path.to_string_lossy().into_owned(),
        parsed_str.sha256.clone(),
    )];
    let gate_rf = plan::effective_rustflags_with(Purpose::Gate, |_| Some("-Dwarnings".to_string()));
    let dev_rf = plan::effective_rustflags_with(Purpose::Dev, |_| Some("-Dwarnings".to_string()));
    assert_eq!(gate_rf, None);
    assert_eq!(dev_rf.as_deref(), Some("-Dwarnings"));
    assert_eq!(
        crate::flags_digest(gate_rf.as_deref(), &configs),
        crate::flags_digest(None, &configs)
    );
    assert_ne!(
        crate::flags_digest(dev_rf.as_deref(), &configs),
        crate::flags_digest(None, &configs)
    );
}

/// A workspace `<dir>/outer/ws` with a config file that names `<dir>/out`.
#[cfg(unix)]
struct TargetFixture {
    dir: PathBuf,
    ws: PathBuf,
}

#[cfg(unix)]
impl TargetFixture {
    fn new(tag: &str) -> Self {
        let dir = std::fs::canonicalize(scratch(tag)).expect("canon");
        let ws = dir.join("outer/ws");
        std::fs::create_dir_all(&ws).expect("mkdir");
        Self { dir, ws }
    }

    fn config(&self, cargo_dir: &Path, target: &Path) -> PathBuf {
        std::fs::create_dir_all(cargo_dir).expect("mkdir");
        let file = cargo_dir.join("config.toml");
        std::fs::write(
            &file,
            format!("[build]\ntarget-dir = \"{}\"\n", target.display()),
        )
        .expect("write");
        file
    }

    fn resolve(
        &self,
        cli: Option<&Path>,
        env: &[(&str, &Path)],
        default_home: Option<&Path>,
    ) -> xqua_os::Result<crate::ResolvedTargetDir> {
        let env = env
            .iter()
            .map(|(name, value)| (name.to_string(), value.display().to_string()))
            .collect();
        let host = real_host();
        let cargo_home = crate::CargoHome::from_env(&env);
        let configs = config::scan_bounded(
            &host,
            &self.ws,
            Some(&self.dir),
            cargo_home.as_ref().map(crate::CargoHome::dir),
        )
        .expect("scan");
        crate::resolve_target_dir(
            &host,
            &crate::TargetDirRequest {
                cli_target_dir: cli,
                env: crate::TargetDirEnv::Dev(&env),
                configs: &configs,
                caller_cwd: &self.ws,
                workspace_root: &self.ws,
                ctx_root: &self.ws,
                home_root: &self.dir.join("active-home"),
                default_home,
                cargo_home: cargo_home.as_ref(),
                policy: PathPolicy::AllowExternalDeps,
                in_session_or_gate: false,
            },
        )
    }
}

#[cfg(unix)]
#[test]
fn test_only_the_user_opens_a_target_dir_outside_the_workspace() {
    let fx = TargetFixture::new("target-dir-choice");
    let out = fx.dir.join("out");
    let usual = fx.dir.join("user");
    let user = [("HOME", usual.as_path())];
    let withheld = |env: &[(&str, &Path)]| {
        let found = fx.resolve(None, env, None).expect("resolve");
        assert_eq!(found.path(), out);
        found.withheld().map(|target| target.config_file)
    };

    // The user's cargo home, in its usual place, elsewhere, or as a link.
    let own = fx.config(&usual.join(".cargo"), &out);
    assert_eq!(withheld(&user), None);
    let other = fx.dir.join("cargo");
    fx.config(&other, &out);
    assert_eq!(withheld(&[("CARGO_HOME", &other)]), None);
    std::fs::create_dir_all(fx.dir.join("dotfiles")).expect("mkdir");
    let real = fx.dir.join("dotfiles/cargo.toml");
    std::fs::rename(&own, &real).expect("move");
    std::os::unix::fs::symlink(&real, &own).expect("symlink");
    assert_eq!(withheld(&user), None);

    // The same directory when a repository can have written the file.
    for (cargo_dir, env) in [
        (fx.ws.join("cargo"), "CARGO_HOME"),
        (fx.dir.join("outer/.cargo"), "CARGO_HOME"),
        (fx.dir.join("outer/.cargo"), "UNUSED"),
        (fx.ws.join(".cargo"), "UNUSED"),
    ] {
        let file = fx.config(&cargo_dir, &out);
        assert_eq!(
            withheld(&[(env, &cargo_dir), ("HOME", &usual)]).as_ref(),
            Some(&file)
        );
        std::fs::remove_file(file).expect("remove");
    }
    let shared = fx.dir.join("outer/shared");
    let file = fx.config(&shared, &out);
    assert_eq!(withheld(&[("CARGO_HOME", &shared)]), None);
    std::fs::create_dir_all(fx.dir.join("outer/.git")).expect("mkdir");
    assert_eq!(withheld(&[("CARGO_HOME", &shared)]), Some(file));

    // The user's flag and variables open it, whatever the repository says.
    let file = fx.config(&fx.ws.join(".cargo"), &out);
    assert_eq!(withheld(&user), Some(file.clone()));
    let cli = fx.resolve(Some(&out), &user, None).expect("flag");
    assert_eq!(cli.withheld(), None);
    for name in ["CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR"] {
        assert_eq!(withheld(&[(name, &out)]), None, "{name}");
    }
    let note = fx
        .resolve(None, &user, None)
        .expect("resolve")
        .withheld()
        .expect("withheld")
        .to_string();
    for part in [
        out.to_str().expect("utf-8"),
        file.to_str().expect("utf-8"),
        "--target-dir",
        "CARGO_TARGET_DIR",
    ] {
        assert!(note.contains(part), "{note}");
    }

    // A repository may choose a directory of its own, but not its metadata.
    for (target, closed) in [("custom", false), (".git/hooks", true)] {
        fx.config(&fx.ws.join(".cargo"), Path::new(target));
        let found = fx.resolve(None, &user, None).expect("resolve");
        assert_eq!(found.path(), fx.ws.join(target));
        assert_eq!(found.withheld().is_some(), closed, "{target}");
    }
}

/// Cargo reads `~/.cargo` for a project below the home directory, also when
/// `CARGO_HOME` names another place, as in the official Rust containers.
#[cfg(unix)]
#[test]
fn test_usual_cargo_home_counts_beside_another_one() {
    let mut fx = TargetFixture::new("target-dir-usual-home");
    let out = fx.dir.join("out");
    let user = fx.dir.join("root");
    fx.ws = user.join("app");
    std::fs::create_dir_all(&fx.ws).expect("mkdir");
    let env = [
        ("CARGO_HOME", &*fx.dir.join("usr/local/cargo")),
        ("HOME", user.as_path()),
    ];
    std::fs::create_dir_all(env[0].1).expect("mkdir");
    let file = fx.config(&user.join(".cargo"), &out);
    let withheld = |env: &[(&str, &Path)]| {
        let found = fx.resolve(None, env, None).expect("resolve");
        assert_eq!(found.path(), out);
        assert_eq!(found.config_file(), Some(file.as_path()));
        found.withheld()
    };
    assert_eq!(withheld(&env), None);
    // The same file is not the user's when the home directory is another one,
    let other = [env[0], ("HOME", fx.dir.as_path())];
    assert_eq!(withheld(&other).map(|t| t.config_file), Some(file.clone()));
    // or when it is a repository. Then the note says why.
    std::fs::create_dir_all(user.join(".git")).expect("mkdir");
    for env in [&env[..], &env[1..]] {
        let target = withheld(env).expect("withheld");
        assert_eq!(target.cargo_home_repo.as_ref(), Some(&user));
        let note = target.to_string();
        let reason = format!("the repository {} contains it", user.display());
        assert!(note.contains(&reason), "{note}");
        assert!(!note.contains("move the setting"), "{note}");
    }
}

/// The note offers the user's cargo home only where the setting would count and
/// is not there already.
#[cfg(unix)]
#[test]
fn test_note_offers_the_cargo_home_only_where_it_helps() {
    let fx = TargetFixture::new("target-dir-note");
    let out = fx.dir.join("out");
    let above = fx.dir.join("outer/.cargo");
    let other = fx.dir.join("cargo");
    let user = fx.dir.join("user");
    std::fs::create_dir_all(&other).expect("mkdir");
    let offers = |cargo_home: &Path| {
        let env = [("CARGO_HOME", cargo_home), ("HOME", user.as_path())];
        let found = fx.resolve(None, &env, None).expect("resolve");
        let note = found.withheld().expect("withheld").to_string();
        assert!(note.contains("--target-dir"), "{note}");
        assert!(note.contains("CARGO_TARGET_DIR"), "{note}");
        note.contains("your cargo home (CARGO_HOME, else ~/.cargo)")
    };
    // The config of a cargo home above the workspace, then the project's own.
    fx.config(&above, &out);
    assert!(!offers(&above));
    assert!(offers(&other));
    fx.config(&fx.ws.join(".cargo"), &out);
    assert!(!offers(&above));
    assert!(offers(&other));
}

#[cfg(unix)]
#[test]
fn test_default_home_is_never_a_target_dir() {
    let mut fx = TargetFixture::new("target-dir-default-home");
    let refused = |fx: &TargetFixture, home: &Path, target: &Path| {
        let found = fx.resolve(Some(target), &[], Some(home));
        let from_env = fx.resolve(None, &[("CARGO_TARGET_DIR", target)], Some(home));
        assert_eq!(found.is_err(), from_env.is_err());
        match found {
            Err(error) => {
                assert_eq!(error.code, "target_dir.unsafe_root", "{}", target.display());
                true
            }
            Ok(_) => false,
        }
    };
    let user = fx.dir.join("user");
    let home = user.join(".xqua");
    // First while neither directory exists, then with both.
    for _ in 0..2 {
        for target in [&home, &user, &home.join("cas/new")] {
            assert!(refused(&fx, &home, target), "{}", target.display());
        }
        assert!(!refused(&fx, &home, &user.join("target")));
        std::fs::create_dir_all(home.join("cas")).expect("mkdir");
    }

    // A link to a directory that does not exist yet protects both ends.
    let linked = fx.dir.join("linked");
    std::fs::create_dir_all(&linked).expect("mkdir");
    let home = linked.join(".xqua");
    let data = fx.dir.join("data");
    std::os::unix::fs::symlink("../data/xqua", &home).expect("symlink");
    for _ in 0..2 {
        for target in [&linked, &data, &data.join("xqua"), &data.join("xqua/out")] {
            assert!(refused(&fx, &home, target), "{}", target.display());
        }
        assert!(!refused(&fx, &home, &data.join("target")));
        std::fs::create_dir_all(data.join("xqua")).expect("mkdir");
    }
    let alias = fx.dir.join("alias");
    std::os::unix::fs::symlink(&data, &alias).expect("symlink");
    assert!(refused(&fx, &home, &alias.join("xqua/out")));

    // A session worktree of that home still builds into its own directory.
    fx.ws = data.join("xqua/sessions/s-1/app");
    std::fs::create_dir_all(&fx.ws).expect("mkdir");
    assert!(!refused(&fx, &home, &fx.ws.join("target")));
    assert!(refused(&fx, &home, &data.join("xqua/sessions/s-2")));
}
