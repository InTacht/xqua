//! End-to-end tests for `xqua clean`, `[gc] budget_bytes` enforcement across
//! build caches, and automatic intra-engine superseded artifact pruning.

use std::{
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
    time::Duration,
};

use flate2::{Compression, write::GzEncoder};
use serde_json::Value;
use sha2::{Digest, Sha256};
use xqua_eco_rust::lock::CargoLock;
use xqua_test_support::registry::{RegistryEntry, RegistryServer};

const BIN: &str = env!("CARGO_BIN_EXE_xqua");
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

fn command(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("XQUA_IN_SUITE")
        .env_remove("XQUA_IN_ACTION")
        .env_remove("XQUA_ACTION_KEY")
        .env_remove("RUSTC")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_TARGET_TMPDIR")
        .env_remove("CARGO_BUILD_JOBS")
        .env_remove("XQUA_TEST_HOOKS");
    cmd
}

fn xqua(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    command(home, cwd).args(args).output().expect("run xqua")
}

fn parse_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn ok_data(output: &Output, what: &str) -> Value {
    assert!(
        output.status.success(),
        "{what} failed ({:?}):\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    parse_json(output)["data"].clone()
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    std::fs::write(path, text).expect("write");
}

fn git(cwd: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdout(Stdio::null())
        .status()
        .expect("git");
    assert!(status.success(), "git {args:?}");
}

fn commit_all(cwd: &Path, msg: &str) {
    git(cwd, &["init", "-q", "-b", "main"]);
    git(cwd, &["add", "-A"]);
    git(
        cwd,
        &[
            "-c",
            "user.name=CleanTest",
            "-c",
            "user.email=clean@example.com",
            "commit",
            "-q",
            "-m",
            msg,
        ],
    );
}

fn settle() {
    std::thread::sleep(Duration::from_millis(1100));
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn regdep_bytes() -> Vec<u8> {
    let files = [
        (
            "Cargo.toml",
            "[package]\nname = \"regdep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        ("src/lib.rs", "pub fn val() -> u32 {\n    42\n}\n"),
    ];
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

fn init_path_ws(ws: &Path, with_features: bool) {
    let manifest = if with_features {
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         [features]\ndefault = []\na = []\nb = []\n"
    } else {
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"
    };
    write(&ws.join("Cargo.toml"), manifest);
    write(
        &ws.join("src/lib.rs"),
        "pub fn greet() -> &'static str {\n    \"hello\"\n}\n",
    );
    let main_src = if with_features {
        "fn main() {\n    let tag = if cfg!(feature = \"b\") { \"b\" } else if cfg!(feature = \"a\") { \"a\" } else { \"base\" };\n    println!(\"{} {tag}\", app::greet());\n}\n"
    } else {
        "fn main() {\n    println!(\"{}\", app::greet());\n}\n"
    };
    write(&ws.join("src/main.rs"), main_src);
    let raw_lock = "# This file is automatically @generated by Cargo.\n\
                    # It is not intended for manual editing.\nversion = 4\n\n\
                    [[package]]\nname = \"app\"\nversion = \"0.1.0\"\n";
    let canonical = CargoLock::parse(raw_lock.as_bytes())
        .expect("lock")
        .serialize()
        .expect("serialize lock");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("Cargo.lock");
    write(
        &ws.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"stable\"\n",
    );
    write(&ws.join(".gitignore"), "/target\n/xqua.lock\n");
    commit_all(ws, "init");
}

fn init_reg_ws(ws: &Path, home: &Path) -> RegistryServer {
    let krate = regdep_bytes();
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
    write(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         [dependencies]\nregdep = \"=0.1.0\"\n",
    );
    write(
        &ws.join("src/main.rs"),
        "fn main() {\n    println!(\"{}\", regdep::val());\n}\n",
    );
    let raw_lock = format!(
        "# This file is automatically @generated by Cargo.\n\
         # It is not intended for manual editing.\nversion = 4\n\n\
         [[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\
         dependencies = [\n \"regdep\",\n]\n\n\
         [[package]]\nname = \"regdep\"\nversion = \"0.1.0\"\n\
         source = \"{CRATES_IO}\"\nchecksum = \"{}\"\n",
        sha256(&krate)
    );
    let canonical = CargoLock::parse(raw_lock.as_bytes())
        .expect("lock")
        .serialize()
        .expect("serialize");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("Cargo.lock");
    write(
        &ws.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"stable\"\n",
    );
    write(&ws.join(".gitignore"), "/target\n/xqua.lock\n");
    commit_all(ws, "init reg");
    ok_data(
        &xqua(home, ws, &["fetch", "--registry", &server.url(), "--json"]),
        "xqua fetch",
    );
    server
}

fn dir_names(path: &Path) -> Vec<String> {
    std::fs::read_dir(path)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect()
}

#[test]
fn test_clean_workspace_dry_run_and_immediate_reclaim_isolated() {
    let dir = xqua_test_support::scratch("clean-ws");
    let home = dir.join("home");
    write(
        &home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    );
    let ws1 = dir.join("ws1");
    let ws2 = dir.join("ws2");
    init_path_ws(&ws1, false);
    init_path_ws(&ws2, false);

    let r1 = ok_data(&xqua(&home, &ws1, &["build", "--json"]), "build ws1");
    let r2 = ok_data(&xqua(&home, &ws2, &["build", "--json"]), "build ws2");
    let key1 = r1["receipt"]["enginekey"]
        .as_str()
        .expect("key1")
        .to_string();
    let key2 = r2["receipt"]["enginekey"]
        .as_str()
        .expect("key2")
        .to_string();
    assert_ne!(key1, key2);

    let engine1 = home.join("build/engine/dirs").join(&key1);
    let engine2 = home.join("build/engine/dirs").join(&key2);
    assert!(engine1.is_dir());
    assert!(engine2.is_dir());
    assert!(ws1.join("target").is_dir());

    // Dry-run reports removals and bytes without deleting anything.
    let dry = ok_data(
        &xqua(&home, &ws1, &["clean", "--dry-run", "--json"]),
        "clean dry-run",
    );
    assert_eq!(dry["scope"], "workspace");
    assert_eq!(dry["dry_run"], true);
    assert!(dry["reclaimed_bytes"].as_u64().unwrap() > 0);
    assert!(dry["areas"]["engine"]["removed"].as_u64().unwrap() >= 1);
    assert_eq!(dry["areas"]["target"]["removed"], 1);
    assert!(engine1.is_dir(), "dry-run must keep engine1");
    assert!(ws1.join("target").is_dir(), "dry-run must keep target");

    // Real workspace clean removes ws1 immediately, leaving ws2 untouched.
    let cleaned = ok_data(&xqua(&home, &ws1, &["clean", "--json"]), "clean ws1");
    assert_eq!(cleaned["scope"], "workspace");
    assert_eq!(cleaned["dry_run"], false);
    assert!(cleaned["reclaimed_bytes"].as_u64().unwrap() > 0);
    assert!(!engine1.exists(), "engine1 must be deleted immediately");
    assert!(
        !home
            .join("build/engine/owners")
            .join(format!("{key1}.json"))
            .exists()
    );
    assert!(!ws1.join("target").exists(), "ws1 target removed");
    assert!(
        dir_names(&home.join("state/trash/build")).is_empty(),
        "clean deletes immediately instead of leaving trashed dirs"
    );
    assert!(engine2.is_dir(), "ws2 engine dir must stay intact");

    // Journal records clean.requested + clean.completed.
    let events = ok_data(&xqua(&home, &home, &["events", "--json"]), "events");
    let kinds: Vec<&str> = events["events"]
        .as_array()
        .expect("events array")
        .iter()
        .filter_map(|ev| ev["kind"].as_str())
        .collect();
    assert!(kinds.contains(&"clean.requested"), "{kinds:?}");
    assert!(kinds.contains(&"clean.completed"), "{kinds:?}");
}

#[test]
fn test_clean_busy_engine_lock_skips() {
    let dir = xqua_test_support::scratch("clean-busy");
    let home = dir.join("home");
    write(
        &home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    );
    let ws = dir.join("ws");
    init_path_ws(&ws, false);

    let r = ok_data(&xqua(&home, &ws, &["build", "--json"]), "build");
    let key = r["receipt"]["enginekey"].as_str().expect("key").to_string();
    let engine_dir = home.join("build/engine/dirs").join(&key);
    let lock_path = home.join("build/engine/locks").join(format!("{key}.lock"));

    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .expect("open lock");
    lock.lock().expect("hold rank 26 lock");

    let busy = ok_data(&xqua(&home, &ws, &["clean", "--json"]), "clean busy");
    assert_eq!(busy["areas"]["engine"]["skipped_busy"], 1);
    assert_eq!(busy["skipped_busy"], 1);
    assert!(engine_dir.is_dir(), "locked engine dir must be skipped");
    assert!(
        ws.join("target").is_dir(),
        "target kept while engine lock busy"
    );

    lock.unlock().expect("unlock");
    drop(lock);

    let ok_clean = ok_data(&xqua(&home, &ws, &["clean", "--json"]), "clean free");
    assert_eq!(ok_clean["skipped_busy"], 0);
    assert!(!engine_dir.exists(), "engine dir removed once lock free");
}

#[test]
fn test_clean_keep_latest_1_prunes_legacy_and_stays_warm() {
    let dir = xqua_test_support::scratch("clean-keep-latest");
    let home = dir.join("home");
    write(
        &home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    );
    let ws = dir.join("ws");
    init_path_ws(&ws, false);

    settle();
    let r = ok_data(&xqua(&home, &ws, &["build", "--json"]), "build");
    ok_data(&xqua(&home, &ws, &["check", "--json"]), "check");
    settle();

    let key = r["receipt"]["enginekey"].as_str().expect("key").to_string();
    let engine_dir = home.join("build/engine/dirs").join(&key);
    let deps_dir = engine_dir.join("debug/deps");
    let build_dir = engine_dir.join("debug/build");

    // Seed older synthetic legacy generations alongside real current ones.
    let bin_ext = std::env::consts::EXE_SUFFIX;
    let stale_bin = deps_dir.join(format!("app-0000000000000001{bin_ext}"));
    let stale_d = deps_dir.join("app-0000000000000001.d");
    let stale_rlib = deps_dir.join("libapp-0000000000000002.rlib");
    let stale_build = build_dir.join("app-0000000000000003");
    let keep_build = build_dir.join("app-ffffffffffffffff");
    write(&stale_bin, &String::from_utf8_lossy(&vec![b'X'; 4096]));
    write(&stale_d, "d");
    write(&stale_rlib, &String::from_utf8_lossy(&vec![b'Y'; 4096]));
    write(&stale_build.join("build-script-build"), "old");
    let old_time = std::time::SystemTime::now() - Duration::from_secs(600);
    for p in [&stale_bin, &stale_d, &stale_rlib] {
        std::fs::File::options()
            .write(true)
            .open(p)
            .expect("open stale")
            .set_modified(old_time)
            .expect("backdate mtime");
    }
    std::thread::sleep(Duration::from_millis(200));
    write(&keep_build.join("build-script-build"), "new");

    let dry = ok_data(
        &xqua(
            &home,
            &ws,
            &["clean", "--keep-latest", "1", "--dry-run", "--json"],
        ),
        "clean keep-latest dry",
    );
    assert!(dry["areas"]["engine"]["removed"].as_u64().unwrap() >= 3);
    assert!(stale_bin.exists());

    let pruned = ok_data(
        &xqua(&home, &ws, &["clean", "--keep-latest", "1", "--json"]),
        "clean keep-latest",
    );
    assert!(pruned["reclaimed_bytes"].as_u64().unwrap() >= 8192);
    assert!(!stale_bin.exists(), "stale legacy binary pruned");
    assert!(!stale_d.exists(), "stale companion depinfo pruned");
    assert!(!stale_rlib.exists(), "stale legacy rlib pruned");
    assert!(
        !stale_build.exists(),
        "older legacy build script dir pruned"
    );
    assert!(keep_build.is_dir(), "newest legacy build script dir kept");

    // Kept live build & check generations must remain warm.
    let warm_build = ok_data(&xqua(&home, &ws, &["build", "--json"]), "warm build");
    let warm_check = ok_data(&xqua(&home, &ws, &["check", "--json"]), "warm check");
    assert_eq!(warm_build["executed"], 0, "{warm_build}");
    assert_eq!(warm_check["executed"], 0, "{warm_check}");
}

#[test]
fn test_clean_all_from_outside_workspace_and_keep_latest_1() {
    let dir = xqua_test_support::scratch("clean-all");
    let home = dir.join("home");
    write(
        &home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    );
    let ws1 = dir.join("ws1");
    let ws2 = dir.join("ws2");
    let outside = dir.join("outside");
    std::fs::create_dir_all(&outside).expect("outside");

    let _server = init_reg_ws(&ws1, &home);
    init_path_ws(&ws2, false);

    // Populate engine dirs, shared store, vendor dir, cargo bridge dir, idle action, scratch, trash.
    ok_data(&xqua(&home, &ws1, &["build", "--json"]), "build ws1");
    ok_data(&xqua(&home, &ws2, &["build", "--json"]), "build ws2");
    ok_data(
        &xqua(&home, &ws2, &["check", "--via", "cargo", "--json"]),
        "bridge check ws2",
    );
    ok_data(
        &xqua(&home, &ws2, &["run", "--json", "--", "rustc", "--version"]),
        "xqua run",
    );
    let orphan_scratch = home.join("build/scratch/orphan-deadbeef");
    let trashed = home.join("state/trash/build/0-old-12345678/stale.txt");
    write(&orphan_scratch.join("tmp.txt"), "scratch");
    write(&trashed, "trash");

    // Conflicting flags are rejected with clean.conflicting_scope (usage exit 1).
    let conflict = xqua(
        &home,
        &outside,
        &["clean", "--all", "--in", "sess", "--json"],
    );
    assert_eq!(conflict.status.code(), Some(1));
    assert_eq!(
        parse_json(&conflict)["error"]["code"],
        "clean.conflicting_scope"
    );

    // `--all --keep-latest 1` keeps 1 newest engine dir and keeps vendor.
    assert_eq!(dir_names(&home.join("build/engine/dirs")).len(), 2);
    assert!(!dir_names(&home.join("build/vendor/c")).is_empty());
    let keep1 = ok_data(
        &xqua(
            &home,
            &outside,
            &["clean", "--all", "--keep-latest", "1", "--json"],
        ),
        "clean all keep 1",
    );
    assert_eq!(keep1["scope"], "all");
    assert_eq!(dir_names(&home.join("build/engine/dirs")).len(), 1);
    assert!(
        !dir_names(&home.join("build/vendor/c")).is_empty(),
        "--keep-latest 1 preserves vendor dir"
    );

    // Full `xqua clean --all` works from outside any workspace and reclaims everything.
    let full = ok_data(
        &xqua(&home, &outside, &["clean", "--all", "--json"]),
        "clean all",
    );
    assert_eq!(full["scope"], "all");
    assert!(full["reclaimed_bytes"].as_u64().unwrap() > 0);
    assert!(dir_names(&home.join("build/engine/dirs")).is_empty());
    assert!(dir_names(&home.join("build/cargo/dirs")).is_empty());
    assert!(dir_names(&home.join("build/vendor/dirs")).is_empty());
    assert!(dir_names(&home.join("build/vendor/c")).is_empty());
    assert_eq!(xqua_bridge::tree_bytes(&home.join("build/shared/u")), 0);
    assert_eq!(xqua_bridge::tree_bytes(&home.join("build/shared/r")), 0);
    assert!(full["areas"]["shared"]["bytes"].as_u64().unwrap() > 0);
    assert!(dir_names(&home.join("build/actions")).is_empty());
    assert!(!orphan_scratch.exists());
    assert!(dir_names(&home.join("state/trash/build")).is_empty());
}

#[test]
fn test_gc_budget_bytes_enforced_across_engine_and_shared_and_single_dir() {
    let dir = xqua_test_support::scratch("gc-budget");
    let home = dir.join("home");
    // Only `[gc] budget_bytes` is configured (no `[build]` overrides).
    write(
        &home.join("config.toml"),
        "[gc]\ngrace_secs = 0\nbudget_bytes = 200000\n\n[daemon]\nenabled = false\n",
    );
    let ws1 = dir.join("ws1");
    let ws2 = dir.join("ws2");
    init_path_ws(&ws1, false);
    init_path_ws(&ws2, false);

    let r1 = ok_data(&xqua(&home, &ws1, &["build", "--json"]), "build ws1");
    let key1 = r1["receipt"]["enginekey"]
        .as_str()
        .expect("key1")
        .to_string();
    let engine1 = home.join("build/engine/dirs").join(&key1);
    assert!(engine1.is_dir());

    // Building ws2 exceeds `[gc] budget_bytes = 200000`, so preflight GC evicts ws1's engine dir.
    let r2 = ok_data(&xqua(&home, &ws2, &["build", "--json"]), "build ws2");
    let key2 = r2["receipt"]["enginekey"]
        .as_str()
        .expect("key2")
        .to_string();
    assert!(!engine1.exists(), "ws1 evicted by [gc] budget_bytes");

    // Seed an oversized untracked artifact in ws2's engine dir and rebuild -> trimmed.
    let engine2 = home.join("build/engine/dirs").join(&key2);
    let big_orphan = engine2.join("debug/deps/libstale-0000000000000099.rlib");
    std::fs::create_dir_all(big_orphan.parent().expect("parent")).expect("dir");
    std::fs::write(&big_orphan, vec![b'Z'; 300_000]).expect("big orphan");
    ok_data(
        &xqua(&home, &ws2, &["build", "--json"]),
        "build ws2 trims self",
    );
    assert!(
        !big_orphan.exists(),
        "oversized untracked artifact in active engine dir trimmed to enforce [gc] budget_bytes"
    );
}

#[test]
fn test_auto_prunes_superseded_binary_while_check_build_stays_warm() {
    let dir = xqua_test_support::scratch("auto-prune");
    let home = dir.join("home");
    write(
        &home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    );
    let ws = dir.join("ws");
    init_path_ws(&ws, true);

    settle();
    ok_data(
        &xqua(&home, &ws, &["check", "--features", "a", "--json"]),
        "check a",
    );
    let b1 = ok_data(
        &xqua(&home, &ws, &["build", "--features", "a", "--json"]),
        "build a",
    );
    let key = b1["receipt"]["enginekey"]
        .as_str()
        .expect("key")
        .to_string();
    let engine_dir = home.join("build/engine/dirs").join(&key);
    assert!(engine_dir.join("generations.json").is_file());

    // Alternating check <-> build on feature a remains 100% fresh.
    settle();
    assert_eq!(
        ok_data(
            &xqua(&home, &ws, &["check", "--features", "a", "--json"]),
            "warm check a",
        )["executed"],
        0
    );
    assert_eq!(
        ok_data(
            &xqua(&home, &ws, &["build", "--features", "a", "--json"]),
            "warm build a",
        )["executed"],
        0
    );

    // Build base, then feature a, then feature b: keeping 2 generations auto-prunes base.
    ok_data(&xqua(&home, &ws, &["build", "--json"]), "build base");
    ok_data(
        &xqua(&home, &ws, &["build", "--features", "b", "--json"]),
        "build b",
    );
    let bin_ext = std::env::consts::EXE_SUFFIX;
    let bin_files: Vec<String> = dir_names(&engine_dir.join("debug/deps"))
        .into_iter()
        .filter(|name| {
            name.starts_with("app-")
                && !name.ends_with(".d")
                && !name.ends_with(".pdb")
                && !name.ends_with(".dwp")
                && !name.ends_with(".dSYM")
                && (bin_ext.is_empty() || name.ends_with(bin_ext))
        })
        .collect();
    assert_eq!(
        bin_files.len(),
        2,
        "third distinct feature build must auto-prune oldest binary (keep 2), found: {bin_files:?}"
    );
    assert_eq!(
        ok_data(
            &xqua(&home, &ws, &["build", "--features", "b", "--json"]),
            "warm build b",
        )["executed"],
        0
    );
}

#[test]
fn test_clean_workspace_preserves_shared_path_entries() {
    let dir = xqua_test_support::scratch("clean-shared-path");
    let home = dir.join("home");
    write(
        &home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    );
    let init_multi = |ws: &Path| {
        write(
            &ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"core\", \"app\"]\n",
        );
        write(
            &ws.join("core/Cargo.toml"),
            "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write(
            &ws.join("core/src/lib.rs"),
            "pub fn greet() -> &'static str { \"preserved\" }\n",
        );
        write(
            &ws.join("app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\ncore = { path = \"../core\" }\n",
        );
        write(
            &ws.join("app/src/main.rs"),
            "fn main() { println!(\"{}\", core::greet()); }\n",
        );
        let raw_lock = "# This file is automatically @generated by Cargo.\n\
                        # It is not intended for manual editing.\nversion = 4\n\n\
                        [[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"core\",\n]\n\n\
                        [[package]]\nname = \"core\"\nversion = \"0.1.0\"\n";
        let canonical = CargoLock::parse(raw_lock.as_bytes())
            .expect("lock")
            .serialize()
            .expect("serialize");
        std::fs::write(ws.join("Cargo.lock"), canonical).expect("Cargo.lock");
        write(
            &ws.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"stable\"\n",
        );
        write(&ws.join(".gitignore"), "/target\n/xqua.lock\n");
        commit_all(ws, "init");
    };

    let ws1 = dir.join("ws1");
    let ws2 = dir.join("ws2");
    init_multi(&ws1);
    init_multi(&ws2);
    settle();

    let b1 = ok_data(&xqua(&home, &ws1, &["build", "--json"]), "build ws1");
    assert!(b1["receipt"]["shared_published"].as_u64().unwrap() >= 2);
    let shared_bytes_before = xqua_bridge::tree_bytes(&home.join("build/shared/u"));
    assert!(shared_bytes_before > 0);

    // `xqua clean` (workspace scope) removes ws1 engine/target but keeps shared path entries.
    ok_data(&xqua(&home, &ws1, &["clean", "--json"]), "clean ws1");
    assert_eq!(
        xqua_bridge::tree_bytes(&home.join("build/shared/u")),
        shared_bytes_before
    );

    // Sibling ws2 hits the preserved shared path entries with zero portable executions.
    let b2 = ok_data(&xqua(&home, &ws2, &["build", "--json"]), "build ws2");
    assert_eq!(b2["executed_portable"], 0, "{b2}");
    assert!(b2["shared_hits"].as_u64().unwrap() >= 2, "{b2}");

    // `xqua clean --all` reclaims the shared path entries.
    ok_data(
        &xqua(&home, &ws2, &["clean", "--all", "--json"]),
        "clean all",
    );
    assert_eq!(xqua_bridge::tree_bytes(&home.join("build/shared/u")), 0);
}

#[test]
fn clean_all_skips_locked_in_use_scratch_and_busy_staged() {
    let dir = xqua_test_support::scratch("clean-busy-scratch");
    let home = dir.join("home");
    let outside = dir.join("outside");
    std::fs::create_dir_all(&outside).unwrap();

    // 1. Active RunTempDir-style scratch with `.xqua-in-use.lock` held exclusively.
    let active_scratch = home.join("build/scratch/active-run-1234");
    write(&active_scratch.join("tmp/data.txt"), "busy");
    let in_use_guard = xqua_os::try_lock_file(
        &active_scratch.join(".xqua-in-use.lock"),
        xqua_os::LockMode::Exclusive,
    )
    .expect("try_lock")
    .expect("lock free");

    // 2. Staged scratch dir with its rank-28 action lock held exclusively.
    let action_key = "0123456789abcdef0123456789abcdef";
    let staged_dir = home.join(format!("build/scratch/staged/{action_key}-deadbeef"));
    write(&staged_dir.join("out.txt"), "staged");
    let action_lock = home.join(format!("build/actions/{action_key}/lock"));
    write(
        &home.join(format!("build/actions/{action_key}/running")),
        "1",
    );
    let action_guard = xqua_os::try_lock_file(&action_lock, xqua_os::LockMode::Exclusive)
        .expect("action try_lock")
        .expect("action lock free");

    // Both dry-run and live `xqua clean --all` must skip both active directories.
    let dry = ok_data(
        &xqua(&home, &outside, &["clean", "--all", "--dry-run", "--json"]),
        "clean all dry-run",
    );
    assert!(
        dry["areas"]["scratch"]["skipped_busy"].as_u64().unwrap() >= 1,
        "{dry}"
    );
    assert!(active_scratch.exists());
    assert!(staged_dir.exists());

    let live = ok_data(
        &xqua(&home, &outside, &["clean", "--all", "--json"]),
        "clean all live",
    );
    assert!(
        live["areas"]["scratch"]["skipped_busy"].as_u64().unwrap() >= 1,
        "{live}"
    );
    assert!(active_scratch.exists());
    assert!(staged_dir.exists());

    drop(in_use_guard);
    drop(action_guard);

    // Once unlocked, `active_scratch` is reclaimed.
    ok_data(
        &xqua(&home, &outside, &["clean", "--all", "--json"]),
        "clean all after unlock",
    );
    assert!(!active_scratch.exists());
}

#[test]
fn test_clean_for_cache_prunes_transient_and_keeps_shared_store() {
    let dir = xqua_test_support::scratch("clean-for-cache");
    let home = dir.join("home");
    write(
        &home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    );
    let ws = dir.join("ws");
    let outside = dir.join("outside");
    std::fs::create_dir_all(&outside).expect("outside");

    let _server = init_reg_ws(&ws, &home);
    ok_data(&xqua(&home, &ws, &["build", "--json"]), "build ws");

    // Seed transient artifacts alongside persistent shared store / vendor / journal.
    write(&home.join("vendor/keep.txt"), "v");
    write(&home.join("state/journal/keep.txt"), "j");
    write(&home.join("build/cargo/tmp.txt"), "cargo");
    write(&home.join("build/receipts/r1.json"), "{}");
    write(&home.join("build/scratch/ephemeral/e1"), "e");
    write(&home.join("build/shared/tmp/t1"), "t");
    write(&home.join("build/shared/claims/stale"), "");
    write(&home.join("state/trash/old"), "trash");

    let dry = ok_data(
        &xqua(
            &home,
            &outside,
            &["clean", "--for-cache", "--dry-run", "--json"],
        ),
        "clean for-cache dry-run",
    );
    assert_eq!(dry["scope"], "for_cache");
    assert!(dry["removed"].as_u64().unwrap() >= 1, "{dry}");
    assert!(home.join("build/engine").exists());

    let live = ok_data(
        &xqua(&home, &outside, &["clean", "--for-cache", "--json"]),
        "clean for-cache",
    );
    assert_eq!(live["scope"], "for_cache");
    assert!(live["removed"].as_u64().unwrap() >= 1, "{live}");

    // Transient dirs are pruned.
    assert!(!home.join("build/engine").exists());
    assert!(!home.join("build/cargo").exists());
    assert!(!home.join("build/receipts").exists());
    assert!(!home.join("build/scratch/ephemeral").exists());
    assert!(!home.join("build/shared/tmp").exists());
    assert!(!home.join("build/shared/claims/stale").exists());

    // Persistent shared store, vendor, journal, and config remain intact.
    assert!(home.join("build/shared/u").exists() || home.join("build/shared/r").exists());
    assert!(home.join("vendor/keep.txt").exists());
    assert!(home.join("state/journal/keep.txt").exists());
    assert!(home.join("config.toml").exists());

    // Conflicting flags are rejected cleanly.
    let conflict = xqua(
        &home,
        &outside,
        &["clean", "--for-cache", "--all", "--json"],
    );
    assert!(!conflict.status.success());
}
