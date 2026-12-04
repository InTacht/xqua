//! End-to-end fetch against the loopback fixture registry.

mod support;

use std::{io::Write, path::Path, thread, time::Duration};

use support::{
    CrateFile, FixtureCrate, FixtureRegistry, RawEntry, fetch_fixture, fixture_home,
    fixture_workspace, gzip, make_crate, raw_tar, scratch, sha256,
};
use xqua_cas::Cas;
use xqua_fetch::fetch::{self, FetchOptions};
use xqua_home::Home;
use xqua_os::{Failpoints, Fault, FileMode, Host, LockMode, RealClock, RealFs, lock_with};

/// A failpoint seam that crashes at exactly one step.
struct CrashAt {
    point: &'static str,
}

impl Failpoints for CrashAt {
    fn check(&self, point: &str) -> std::result::Result<(), Fault> {
        if point == self.point {
            Err(Fault::Crash)
        } else {
            Ok(())
        }
    }
}

fn assert_no_tmp_artifacts(home: &Home) {
    let tmp = home.path("registry/tmp");
    let Ok(entries) = std::fs::read_dir(&tmp) else {
        return;
    };
    let leftovers: Vec<String> = entries
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        leftovers.is_empty(),
        "fetch leaked staging artifacts: {leftovers:?}"
    );
}

fn options(workspace: &support::FixtureWorkspace, url: String, jobs: u32) -> FetchOptions {
    FetchOptions {
        manifest_path: Some(workspace.dir.join("Cargo.toml")),
        registry: Some(url),
        offline: false,
        refresh: false,
        jobs: Some(jobs),
        no_retain: false,
    }
}

fn config(home: &Home, extra: &str) {
    let host = Host::real();
    let mut writer = host
        .fs
        .create_writer(&home.path("config.toml"), FileMode::Private)
        .expect("config");
    writer
        .write_all(format!("[gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n{extra}").as_bytes())
        .expect("write config");
}

fn record_bytes(home: &Home, name: &str, version: &str, checksum: &str) -> Option<Vec<u8>> {
    let key = xqua_eco_rust::ids::package_key(
        "registry+https://github.com/rust-lang/crates.io-index",
        name,
        version,
        checksum,
    );
    std::fs::read(home.path("pkgs").join(&key[..2]).join(key)).ok()
}

fn tree_of(record: &[u8]) -> String {
    let value: serde_json::Value = serde_json::from_slice(record).expect("record json");
    value
        .get("tree")
        .and_then(serde_json::Value::as_str)
        .expect("tree")
        .to_string()
}

#[test]
fn test_fetch_end_to_end_and_offline() {
    let crates = [
        FixtureCrate::simple("alpha", "1.0.0"),
        FixtureCrate::simple("beta", "2.0.0"),
    ];
    let registry = FixtureRegistry::start(&crates);
    let workspace = fixture_workspace("e2e", &crates);
    config(&workspace.home, "");
    let report = fetch_fixture(&workspace, &registry, false).expect("fetch");
    assert_eq!(report.packages, 2);
    assert_eq!(report.downloaded, 2);
    assert_eq!(report.records, 2);
    assert!(report.changed);
    let root = workspace
        .home
        .path("state/roots")
        .join(format!("fetch-{}", report.root));
    assert!(root.is_file(), "the fetch root exists");
    for crate_ in &crates {
        let checksum = sha256(&crate_.bytes);
        let record = record_bytes(&workspace.home, &crate_.name, &crate_.version, &checksum)
            .expect("record");
        let tree = tree_of(&record);
        let tree_path = workspace
            .home
            .path("cas/trees")
            .join(&tree[..2])
            .join(&tree[2..4])
            .join(&tree);
        assert!(tree_path.is_file(), "tree {tree} exists");
    }
    // A second run is fully cached and makes no request.
    registry.server.clear();
    let again = fetch_fixture(&workspace, &registry, false).expect("second fetch");
    assert!(!again.changed);
    assert_eq!(again.downloaded, 0);
    assert_eq!(again.records, 0);
    assert!(
        registry.server.requests().is_empty(),
        "{:?}",
        registry.server.requests()
    );
    // Offline after drop still succeeds because every record is a hit.
    drop(registry);
    let offline =
        fetch_fixture(&workspace, &FixtureRegistry::start(&[]), true).expect("offline cached");
    assert!(!offline.changed);
}

#[test]
fn test_fetch_offline() {
    let crates = [FixtureCrate::simple("alpha", "1.0.0")];
    let registry = FixtureRegistry::start(&crates);
    let workspace = fixture_workspace("offline-miss", &crates);
    fetch_fixture(&workspace, &registry, false).expect("fetch");
    // Delete the package record: the next offline run is a miss.
    let checksum = sha256(&crates[0].bytes);
    let key = xqua_eco_rust::ids::package_key(
        "registry+https://github.com/rust-lang/crates.io-index",
        "alpha",
        "1.0.0",
        &checksum,
    );
    std::fs::remove_file(workspace.home.path("pkgs").join(&key[..2]).join(key))
        .expect("remove record");
    registry.server.clear();
    let error = fetch_fixture(&workspace, &registry, true).expect_err("offline miss");
    assert_eq!(error.code, "registry.offline_miss");
    assert_eq!(error.exit, 2);
    assert!(registry.server.requests().is_empty());
}

#[test]
fn test_fetch_checksum_mismatch() {
    let crates = [FixtureCrate::simple("alpha", "1.0.0")];
    let registry = FixtureRegistry::start(&crates);
    // Override the index with a checksum that does not match the crate.
    let index_path = format!("/{}", crates[0].index_path());
    registry.server.set_entry(xqua_test_support::registry::RegistryEntry::new(
        index_path,
        format!(
            "{{\"name\":\"alpha\",\"vers\":\"1.0.0\",\"deps\":[],\"cksum\":\"{}\",\"features\":{{}},\"yanked\":false}}\n",
            "1".repeat(64)
        )
        .into_bytes(),
    ));
    let workspace = fixture_workspace("checksum-mismatch", &crates);
    let error = fetch_fixture(&workspace, &registry, false).expect_err("mismatch");
    assert_eq!(error.code, "registry.checksum_mismatch");
    assert_eq!(error.exit, 4);
    // The temp crate was deleted.
    let tmp = workspace.home.path("registry/tmp");
    let leftovers: Vec<_> = std::fs::read_dir(&tmp)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "crate"))
                .collect()
        })
        .unwrap_or_default();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn test_fetch_lock_index_mismatch() {
    let crates = [FixtureCrate::simple("alpha", "1.0.0")];
    let registry = FixtureRegistry::start(&crates);
    let mut workspace = fixture_workspace("lock-mismatch", &crates);
    // The index is correct; the lock records a different checksum.
    workspace.lock.packages[1].checksum = Some("2".repeat(64));
    std::fs::write(
        &workspace.lock_path,
        workspace.lock.serialize().expect("serialize"),
    )
    .expect("lock");
    let error = fetch_fixture(&workspace, &registry, false).expect_err("mismatch");
    assert_eq!(error.code, "registry.lock_index_mismatch");
    assert_eq!(error.exit, 4);
}

#[test]
fn test_fetch_yanked() {
    let mut crate_ = FixtureCrate::simple("alpha", "1.0.0");
    crate_.yanked = true;
    let crates = [crate_];
    let registry = FixtureRegistry::start(&crates);
    let workspace = fixture_workspace("yanked", &crates);
    let report = fetch_fixture(&workspace, &registry, false).expect("yanked locked");
    assert_eq!(
        report.yanked,
        vec![("alpha".to_string(), "1.0.0".to_string())]
    );
}

#[test]
fn test_fetch_tree_layout() {
    let shared: &[u8] = b"shared contents\n";
    let alpha = FixtureCrate {
        name: "alpha".to_string(),
        version: "1.0.0".to_string(),
        bytes: make_crate(
            "alpha",
            "1.0.0",
            &[
                CrateFile::new("src/lib.rs", b"pub fn alpha() {}\n"),
                CrateFile {
                    path: "build.sh",
                    bytes: b"#!/bin/sh\n",
                    exec: true,
                },
                CrateFile::new(".cargo_vcs_info.json", b"{}\n"),
                CrateFile::new("shared.txt", shared),
            ],
        ),
        yanked: false,
    };
    let beta = FixtureCrate {
        name: "beta".to_string(),
        version: "2.0.0".to_string(),
        bytes: make_crate("beta", "2.0.0", &[CrateFile::new("shared.txt", shared)]),
        yanked: false,
    };
    let crates = [alpha, beta];
    let registry = FixtureRegistry::start(&crates);
    let workspace = fixture_workspace("tree-layout", &crates);
    fetch_fixture(&workspace, &registry, false).expect("fetch");
    let host = Host::real();
    let cas = Cas::new(&workspace.home, &host);
    let mut shared_blobs = Vec::new();
    for crate_ in &crates {
        let checksum = sha256(&crate_.bytes);
        let record = record_bytes(&workspace.home, &crate_.name, &crate_.version, &checksum)
            .expect("record");
        let tree = tree_of(&record);
        let value = support::tree_manifest(&workspace.home, &tree);
        let entries = value
            .get("entries")
            .and_then(serde_json::Value::as_array)
            .expect("entries");
        let paths: Vec<&str> = entries
            .iter()
            .map(|entry| {
                entry
                    .get("path")
                    .and_then(serde_json::Value::as_str)
                    .unwrap()
            })
            .collect();
        let mut sorted = paths.clone();
        sorted.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        assert_eq!(paths, sorted, "entries are sorted by path bytes");
        for entry in entries {
            let path = entry
                .get("path")
                .and_then(serde_json::Value::as_str)
                .unwrap();
            let blob = entry
                .get("blob")
                .and_then(serde_json::Value::as_str)
                .unwrap();
            let bytes = cas
                .get_blob(&xqua_cas::BlobKey::parse(blob).expect("blob"))
                .expect("blob bytes");
            if path == "build.sh" {
                assert_eq!(
                    entry.get("exec").and_then(serde_json::Value::as_bool),
                    Some(true)
                );
            } else {
                assert_eq!(
                    entry.get("exec").and_then(serde_json::Value::as_bool),
                    Some(false)
                );
            }
            if path == "shared.txt" {
                shared_blobs.push(blob.to_string());
            }
            if path == ".cargo_vcs_info.json" {
                assert_eq!(bytes, b"{}\n");
            }
        }
        if crate_.name == "alpha" {
            assert_eq!(
                paths,
                vec![
                    ".cargo_vcs_info.json",
                    "build.sh",
                    "shared.txt",
                    "src/lib.rs"
                ]
            );
        }
    }
    assert_eq!(shared_blobs.len(), 2);
    assert_eq!(
        shared_blobs[0], shared_blobs[1],
        "identical files deduplicate"
    );
}

#[test]
fn test_fetch_pkgs_idempotent() {
    let crates = [FixtureCrate::simple("alpha", "1.0.0")];
    let registry = FixtureRegistry::start(&crates);
    let workspace = fixture_workspace("idempotent", &crates);
    fetch_fixture(&workspace, &registry, false).expect("first");
    let checksum = sha256(&crates[0].bytes);
    let first = record_bytes(&workspace.home, "alpha", "1.0.0", &checksum).expect("record");
    registry.server.clear();
    let second_report = fetch_fixture(&workspace, &registry, false).expect("second");
    assert!(!second_report.changed);
    let second = record_bytes(&workspace.home, "alpha", "1.0.0", &checksum).expect("record");
    assert_eq!(first, second, "a record hit is not rewritten");
}

#[test]
fn test_fetch_root_blocks_gc() {
    let crates = [
        FixtureCrate::simple("alpha", "1.0.0"),
        FixtureCrate::simple("beta", "2.0.0"),
    ];
    let registry = FixtureRegistry::start(&crates);
    let workspace = fixture_workspace("root-gc", &crates);
    config(&workspace.home, "");
    let report = fetch_fixture(&workspace, &registry, false).expect("fetch");
    let host = Host::real();
    let cas = Cas::new(&workspace.home, &host);
    let before_blobs = cas.list_blobs().expect("blobs");
    let gc = cas.gc(false).expect("gc");
    assert!(
        gc.removed.is_empty(),
        "rooted trees keep every blob: {:?}",
        gc.removed
    );
    let after_blobs = cas.list_blobs().expect("blobs");
    assert_eq!(before_blobs.len(), after_blobs.len());
    assert!(report.changed);
}

#[test]
fn test_fetch_no_writes_outside_home() {
    let crates = [FixtureCrate::simple("alpha", "1.0.0")];
    let registry = FixtureRegistry::start(&crates);
    let workspace = fixture_workspace("no-writes", &crates);
    let lock_before = std::fs::read(&workspace.lock_path).expect("lock");
    let files_before = list_files(&workspace.dir);
    fetch_fixture(&workspace, &registry, false).expect("fetch");
    let files_after = list_files(&workspace.dir);
    assert_eq!(files_before, files_after, "fetch wrote outside the home");
    let lock_after = std::fs::read(&workspace.lock_path).expect("lock");
    assert_eq!(lock_before, lock_after);
}

fn list_files(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                out.push(
                    path.strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
    }
    out.sort();
    out
}

#[test]
fn test_fetch_stream_cap() {
    let crates = [FixtureCrate::simple("alpha", "1.0.0")];
    let registry = FixtureRegistry::start(&crates);
    let workspace = fixture_workspace("stream-cap", &crates);
    config(&workspace.home, "[registry]\nmax_crate_bytes = 32\n");
    let error = fetch_fixture(&workspace, &registry, false).expect_err("cap");
    assert_eq!(error.code, "registry.body_too_large");
    assert_eq!(error.exit, 2);
}

#[test]
fn test_fetch_concurrent_single_download() {
    let crates = [FixtureCrate::simple("alpha", "1.0.0")];
    let registry = FixtureRegistry::start(&crates);
    let workspace = fixture_workspace("concurrent", &crates);
    let home = workspace.home.clone();
    let dir = workspace.dir.clone();
    let url = registry.url();
    let spawn = || {
        let home: Home = home.clone();
        let dir = dir.clone();
        let url = url.clone();
        thread::spawn(move || {
            let host = Host::real();
            let options = FetchOptions {
                manifest_path: Some(dir.join("Cargo.toml")),
                registry: Some(url),
                offline: false,
                refresh: false,
                jobs: Some(2),
                no_retain: false,
            };
            fetch::run(&host, &home, &options)
        })
    };
    let first = spawn();
    let second = spawn();
    first.join().expect("thread").expect("first fetch");
    second.join().expect("thread").expect("second fetch");
    assert_eq!(
        registry.server.count("/crates/"),
        1,
        "two fetchers download one crate once: {:?}",
        registry.server.requests()
    );
}

#[test]
fn test_fetch_gc_race() {
    // A real store gc at grace 0 and a second process's startup cleanup run
    // in a tight loop while the fetch downloads and publishes. GC takes rank
    // 20 shared and the publisher holds it exclusive from its first blob to
    // the root rewrite, so GC never sees a blob or tree before its root.
    // Many files per crate keep each publish window wide enough that an
    // unguarded publish is swept (verified by removing the rank-20 hold).
    let crates: Vec<FixtureCrate> = (0..8)
        .map(|index| {
            let name = format!("crate{index}");
            let bodies: Vec<(String, Vec<u8>)> = (0..40)
                .map(|file| {
                    (
                        format!("src/f{file}.rs"),
                        format!("pub const V: u32 = {};\n", index * 1000 + file).into_bytes(),
                    )
                })
                .collect();
            let files: Vec<CrateFile<'_>> = bodies
                .iter()
                .map(|(path, bytes)| CrateFile::new(path, bytes))
                .collect();
            FixtureCrate {
                bytes: make_crate(&name, "1.0.0", &files),
                name,
                version: "1.0.0".to_string(),
                yanked: false,
            }
        })
        .collect();
    let registry = FixtureRegistry::start_with_delay(&crates, 20);
    let workspace = fixture_workspace("gc-race", &crates);
    config(&workspace.home, "");
    let home = workspace.home.clone();
    let fetch_options = options(&workspace, registry.url(), 2);
    let worker = thread::spawn(move || {
        let host = Host::real();
        fetch::run(&host, &home, &fetch_options)
    });
    let host = Host::real();
    let cas = Cas::new(&workspace.home, &host);
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    let mut gc_runs = 0usize;
    let mut swept = 0usize;
    while !worker.is_finished() && std::time::Instant::now() < deadline {
        // An unrooted blob proves each pass really sweeps at grace 0.
        cas.put_blob(format!("garbage {gc_runs}").as_bytes())
            .expect("garbage blob");
        swept += cas.gc(false).expect("concurrent gc").removed.len();
        fetch::cleanup_staging(&host, &workspace.home);
        gc_runs += 1;
    }
    let report = worker.join().expect("thread").expect("fetch");
    assert_eq!(report.downloaded, crates.len());
    assert!(gc_runs > 0, "gc did not run during the fetch");
    assert_eq!(swept, gc_runs, "every pass swept exactly its garbage blob");
    for crate_ in &crates {
        let checksum = sha256(&crate_.bytes);
        let record = record_bytes(&workspace.home, &crate_.name, &crate_.version, &checksum)
            .expect("record");
        let tree = tree_of(&record);
        assert!(
            cas.key_exists(&tree).expect("exists"),
            "concurrent GC collected published tree {tree}"
        );
        let manifest = support::tree_manifest(&workspace.home, &tree);
        for entry in manifest["entries"].as_array().expect("entries") {
            let blob = entry["blob"].as_str().expect("blob");
            assert!(
                cas.key_exists(blob).expect("exists"),
                "concurrent GC collected blob {blob} of {}",
                crate_.name
            );
        }
    }
    assert_no_tmp_artifacts(&workspace.home);
    // Every package is still a record hit: nothing is downloaded again.
    registry.server.clear();
    let again = fetch_fixture(&workspace, &registry, false).expect("second fetch");
    assert_eq!(again.downloaded, 0, "a published package was lost to GC");
    assert!(registry.server.requests().is_empty());
}

#[test]
fn test_fetch_parallel_downloads_respect_jobs() {
    // The bound comes from `--jobs`, and from `[jobs].cpu` when the flag is
    // absent. The slow fixture keeps downloads in flight long enough to
    // overlap; the server records the high-water mark.
    for (tag, flag, extra) in [
        ("parallel-flag", Some(2), ""),
        ("parallel-config", None, "[jobs]\ncpu = 2\n"),
    ] {
        let crates: Vec<FixtureCrate> = (0..6)
            .map(|index| FixtureCrate::simple(&format!("crate{index}"), "1.0.0"))
            .collect();
        let registry = FixtureRegistry::start_with_delay(&crates, 250);
        let workspace = fixture_workspace(tag, &crates);
        config(&workspace.home, extra);
        let host = Host::real();
        let mut options = options(&workspace, registry.url(), 0);
        options.jobs = flag;
        let report = fetch::run(&host, &workspace.home, &options).expect("fetch");
        assert_eq!(report.downloaded, 6);
        assert_eq!(report.jobs, 2, "{tag}");
        let max = registry.server.max_concurrent_downloads();
        assert!(max > 1, "{tag}: downloads never overlapped: max {max}");
        assert!(max <= 2, "{tag}: the jobs bound was exceeded: max {max}");
    }
}

#[test]
fn test_fetch_unsafe_archive_cleans_staging() {
    let bytes = gzip(&raw_tar(&[RawEntry {
        name: b"alpha-1.0.0/link",
        typeflag: b'2',
        data: b"",
        mode: 0o777,
        linkname: b"target",
    }]));
    let crate_ = FixtureCrate {
        name: "alpha".to_string(),
        version: "1.0.0".to_string(),
        bytes,
        yanked: false,
    };
    let crates = [crate_];
    let registry = FixtureRegistry::start(&crates);
    let workspace = fixture_workspace("unsafe-archive", &crates);
    let error = fetch_fixture(&workspace, &registry, false).expect_err("unsafe");
    assert_eq!(error.code, "crate.unsafe_entry");
    assert_no_tmp_artifacts(&workspace.home);
}

#[test]
fn test_fetch_failpoint_cleans_staging() {
    for point in ["crate.extract.after_file.0", "fetch.publish.after_record"] {
        let crates = [FixtureCrate::simple("alpha", "1.0.0")];
        let registry = FixtureRegistry::start(&crates);
        let workspace = fixture_workspace("failpoint-cleanup", &crates);
        let fs = RealFs;
        let clock = RealClock;
        let faults = CrashAt { point };
        let host = Host::new(&fs, &clock, &faults);
        let options = options(&workspace, registry.url(), 1);
        let error = fetch::run(&host, &workspace.home, &options).expect_err("crash");
        assert_eq!(error.code, "os.failpoint_crash", "{point}");
        assert_no_tmp_artifacts(&workspace.home);
    }
}

#[test]
fn test_fetch_staging_liveness() {
    let (_, home) = fixture_home("staging-liveness");
    let host = Host::real();
    let staging = home.path("registry/tmp/alpha-1.0.0-deadbeef");
    std::fs::create_dir_all(&staging).expect("staging");
    std::fs::write(staging.join(".xqua-staging"), "alpha 1.0.0").expect("marker");
    let old = std::time::SystemTime::now() - Duration::from_secs(2 * 60 * 60);
    std::fs::File::open(&staging)
        .expect("open dir")
        .set_modified(old)
        .expect("mtime");
    // A live download holds rank 15; cleanup must skip it.
    let lock_path = home.path("registry/locks/crate/alpha-1.0.0.lock");
    let hold =
        lock_with(host.fs, &lock_path, LockMode::Exclusive, None, host.clock).expect("crate lock");
    fetch::cleanup_staging(&Host::real(), &home);
    assert!(staging.is_dir(), "cleanup skipped a live download");
    drop(hold);
    fetch::cleanup_staging(&Host::real(), &home);
    assert!(
        !staging.exists(),
        "cleanup removed an unlocked old staging dir"
    );
    // A recent staging dir is never removed, even unlocked.
    let recent = home.path("registry/tmp/alpha-1.0.0-recent");
    std::fs::create_dir_all(&recent).expect("recent");
    std::fs::write(recent.join(".xqua-staging"), "alpha 1.0.0").expect("marker");
    fetch::cleanup_staging(&Host::real(), &home);
    assert!(recent.is_dir());
}

#[test]
fn test_fetch_stale_temp_crate_cleanup() {
    // A killed download leaves `<hex>.crate` and its attribution marker. The
    // next run removes both, but only under the crate's rank-15 lock.
    let (_, home) = fixture_home("stale-temp-crate");
    let host = Host::real();
    let tmp = home.path("registry/tmp");
    let temp_crate = tmp.join("0123456789abcdef.crate");
    let marker = tmp.join("0123456789abcdef.crate.meta");
    std::fs::write(&temp_crate, b"partial").expect("crate");
    std::fs::write(&marker, "alpha 1.0.0").expect("marker");
    let old = std::time::SystemTime::now() - Duration::from_secs(2 * 60 * 60);
    for path in [&temp_crate, &marker] {
        std::fs::File::options()
            .write(true)
            .open(path)
            .expect("open")
            .set_modified(old)
            .expect("mtime");
    }
    let lock_path = home.path("registry/locks/crate/alpha-1.0.0.lock");
    let hold =
        lock_with(host.fs, &lock_path, LockMode::Exclusive, None, host.clock).expect("crate lock");
    fetch::cleanup_staging(&host, &home);
    assert!(temp_crate.is_file(), "cleanup removed a live temp crate");
    assert!(marker.is_file());
    drop(hold);
    fetch::cleanup_staging(&host, &home);
    assert!(!temp_crate.exists(), "a stale temp crate leaked");
    assert!(!marker.exists(), "a stale temp crate marker leaked");
    // A recent temp crate is kept even when its lock is free.
    std::fs::write(&temp_crate, b"partial").expect("crate");
    std::fs::write(&marker, "alpha 1.0.0").expect("marker");
    fetch::cleanup_staging(&host, &home);
    assert!(temp_crate.is_file());
}

#[test]
fn test_fetch_lock_timeout_bounds_one_wait() {
    // `--lock-timeout` bounds one wait, not the whole fetch. The command
    // deadline here has already passed, as it has for any fetch that outlasts
    // the timeout, and rank 20 is contended: the publish must wait for it
    // rather than exit `lock.timeout`.
    let crates = [FixtureCrate::simple("alpha", "1.0.0")];
    let registry = FixtureRegistry::start(&crates);
    let workspace = fixture_workspace("lock-timeout-per-wait", &crates);
    let host = Host::real();
    let home = workspace
        .home
        .clone()
        .with_lock_deadline(Some(host.clock.mono_ns()))
        .with_lock_timeout(Some(60 * 1_000_000_000));
    let roots = home.path("state/roots.lock");
    let (held, wait) = std::sync::mpsc::channel();
    let holder = thread::spawn(move || {
        let host = Host::real();
        let hold =
            lock_with(host.fs, &roots, LockMode::Exclusive, None, host.clock).expect("rank 20");
        held.send(()).expect("signal");
        thread::sleep(Duration::from_millis(600));
        drop(hold);
    });
    wait.recv().expect("holder");
    let report = fetch::run(&host, &home, &options(&workspace, registry.url(), 2))
        .expect("a contended wait inside the timeout succeeds");
    holder.join().expect("join");
    assert_eq!(report.downloaded, 1);

    // The timeout itself still bounds a wait.
    let crates = [FixtureCrate::simple("beta", "1.0.0")];
    let registry = FixtureRegistry::start(&crates);
    let workspace = fixture_workspace("lock-timeout-expires", &crates);
    let home = workspace
        .home
        .clone()
        .with_lock_deadline(Some(host.clock.mono_ns()))
        .with_lock_timeout(Some(50_000_000));
    let roots = home.path("state/roots.lock");
    let (held, wait) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let holder = thread::spawn(move || {
        let host = Host::real();
        let hold =
            lock_with(host.fs, &roots, LockMode::Exclusive, None, host.clock).expect("rank 20");
        held.send(()).expect("signal");
        released.recv().expect("release");
        drop(hold);
    });
    wait.recv().expect("holder");
    let error = fetch::run(&host, &home, &options(&workspace, registry.url(), 2))
        .expect_err("a wait past the timeout fails");
    assert_eq!(error.code, "lock.timeout");
    release.send(()).expect("release");
    holder.join().expect("join");
    assert_no_tmp_artifacts(&home);
}

/// Failpoints that run a hook once when one point is checked.
struct HookAt {
    point: &'static str,
    fired: std::sync::atomic::AtomicBool,
    action: Box<dyn Fn() + Send + Sync>,
}

impl Failpoints for HookAt {
    fn check(&self, point: &str) -> std::result::Result<(), Fault> {
        if point == self.point && !self.fired.swap(true, std::sync::atomic::Ordering::SeqCst) {
            (self.action)();
        }
        Ok(())
    }
}

#[test]
fn test_fetch_publish_renews_deadline_per_cas_wait() {
    // Within one publish window, the rank 50 wait for the second blob gets
    // its own `--lock-timeout` deadline. The first blob's publish is followed
    // by a pause longer than the timeout, then the second blob's hash lock is
    // contended for 300 ms: with one shared deadline that wait would already
    // be expired and fail `lock.timeout`.
    let bytes = make_crate(
        "gamma",
        "1.0.0",
        &[
            CrateFile::new("a.rs", b"A\n"),
            CrateFile::new("b.rs", b"B\n"),
        ],
    );
    let crates = [FixtureCrate {
        name: "gamma".to_string(),
        version: "1.0.0".to_string(),
        bytes,
        yanked: false,
    }];
    let registry = FixtureRegistry::start(&crates);
    let workspace = fixture_workspace("publish-deadline-per-wait", &crates);
    let timeout_ns = 1_000_000_000;
    let host_now = Host::real();
    let home = workspace
        .home
        .clone()
        .with_lock_deadline(Some(host_now.clock.mono_ns()))
        .with_lock_timeout(Some(timeout_ns));
    let key = xqua_cas::hash::hex_encode(&xqua_cas::hash::hash_bytes(
        xqua_cas::hash::DOMAIN_BLOB,
        b"B\n",
    ));
    let blob_lock = home.path("cas/locks").join(&key[..2]).join(&key);
    let holder = std::sync::Arc::new(std::sync::Mutex::new(None::<thread::JoinHandle<()>>));
    let slot = std::sync::Arc::clone(&holder);
    let hook = HookAt {
        point: "fetch.publish.after_blob.0",
        fired: std::sync::atomic::AtomicBool::new(false),
        action: Box::new(move || {
            let (held, wait) = std::sync::mpsc::channel();
            let lock = blob_lock.clone();
            let handle = thread::spawn(move || {
                let host = Host::real();
                std::fs::create_dir_all(lock.parent().expect("parent")).expect("lock dir");
                let hold =
                    lock_with(host.fs, &lock, LockMode::Exclusive, None, host.clock).expect("50");
                held.send(()).expect("signal");
                // Released 300 ms after the pause below ends.
                thread::sleep(Duration::from_millis(1_600));
                drop(hold);
            });
            wait.recv().expect("holder");
            // A pause longer than the timeout inside the publish window.
            thread::sleep(Duration::from_millis(1_300));
            *slot.lock().expect("slot") = Some(handle);
        }),
    };
    let fs = RealFs;
    let clock = RealClock;
    let host = Host::new(&fs, &clock, &hook);
    let report = fetch::run(&host, &home, &options(&workspace, registry.url(), 1))
        .expect("each CAS wait gets its own deadline");
    assert!(hook.fired.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(report.downloaded, 1);
    if let Some(handle) = holder.lock().expect("holder").take() {
        handle.join().expect("join");
    }
}

/// Aborts the process at one failpoint: no destructor runs, exactly as a
/// crash, so the staging guard cannot clean up.
struct AbortAt {
    point: &'static str,
}

impl Failpoints for AbortAt {
    fn check(&self, point: &str) -> std::result::Result<(), Fault> {
        if point == self.point {
            std::process::abort();
        }
        Ok(())
    }
}

/// Child half of [`test_fetch_staging_crash_before_marker`]: fetch into the
/// parent's home and abort right after the staging dir is created.
#[test]
fn staging_crash_child() {
    let (Some(home_root), Some(manifest), Some(url)) = (
        std::env::var_os("XQUA_STAGING_CRASH_HOME"),
        std::env::var_os("XQUA_STAGING_CRASH_MANIFEST"),
        std::env::var("XQUA_STAGING_CRASH_REGISTRY").ok(),
    ) else {
        return;
    };
    let env =
        xqua_home::MapEnv::new().with_var("XQUA_HOME", home_root.to_string_lossy().into_owned());
    let home = Home::resolve(&env, &Host::real()).expect("home");
    let (fs, clock) = (RealFs, RealClock);
    let faults = AbortAt {
        point: "fetch.staging.after_create",
    };
    let host = Host::new(&fs, &clock, &faults);
    let options = FetchOptions {
        manifest_path: Some(std::path::PathBuf::from(manifest)),
        registry: Some(url),
        offline: false,
        refresh: false,
        jobs: Some(1),
        no_retain: false,
    };
    let _ = fetch::run(&host, &home, &options);
    panic!("the failpoint did not abort");
}

#[test]
fn test_fetch_staging_crash_before_marker() {
    // A process killed right after creating its staging dir leaves a dir with
    // nothing inside. Its name attributes it to its crate, so startup cleanup
    // removes it once older than 1 h, and only under the crate's rank-15 lock.
    let crates = [FixtureCrate::simple("alpha", "1.0.0")];
    let registry = FixtureRegistry::start(&crates);
    let workspace = fixture_workspace("staging-crash-before-marker", &crates);
    let output = std::process::Command::new(std::env::current_exe().expect("test exe"))
        .args(["--exact", "staging_crash_child", "--nocapture"])
        .env("XQUA_STAGING_CRASH_HOME", &workspace.home_root)
        .env(
            "XQUA_STAGING_CRASH_MANIFEST",
            workspace.dir.join("Cargo.toml"),
        )
        .env("XQUA_STAGING_CRASH_REGISTRY", registry.url())
        .output()
        .expect("spawn child");
    assert!(
        !output.status.success(),
        "the child did not crash: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let tmp = workspace.home.path("registry/tmp");
    let staged: Vec<std::path::PathBuf> = std::fs::read_dir(&tmp)
        .expect("tmp")
        .flatten()
        .filter(|entry| entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false))
        .map(|entry| entry.path())
        .collect();
    assert_eq!(
        staged.len(),
        1,
        "the crash left one staging dir: {staged:?}"
    );
    let leftover = &staged[0];
    assert_eq!(
        std::fs::read_dir(leftover).expect("leftover").count(),
        0,
        "the crash happened before anything was written inside"
    );
    let host = Host::real();
    // Recent: kept.
    fetch::cleanup_staging(&host, &workspace.home);
    assert!(leftover.is_dir(), "a recent staging dir was removed");
    let old = std::time::SystemTime::now() - Duration::from_secs(2 * 60 * 60);
    std::fs::File::open(leftover)
        .expect("open dir")
        .set_modified(old)
        .expect("mtime");
    // Old but its crate lock is held: kept.
    let lock_path = workspace.home.path("registry/locks/crate/alpha-1.0.0.lock");
    let hold =
        lock_with(host.fs, &lock_path, LockMode::Exclusive, None, host.clock).expect("crate lock");
    fetch::cleanup_staging(&host, &workspace.home);
    assert!(leftover.is_dir(), "cleanup ignored the crate lock");
    drop(hold);
    // Old and unlocked: removed.
    fetch::cleanup_staging(&host, &workspace.home);
    assert!(!leftover.exists(), "a markerless staging dir leaked");
    // The fetch then completes.
    let report = fetch_fixture(&workspace, &registry, false).expect("rerun");
    assert_eq!(report.downloaded, 1);
    // Only the crashed run's recent `.crate.meta` remains; it goes after 1 h
    // like any stale temp crate marker.
    let dirs = std::fs::read_dir(&tmp)
        .expect("tmp")
        .flatten()
        .filter(|entry| entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false))
        .count();
    assert_eq!(dirs, 0, "a staging dir leaked");
}

/// Child half of [`test_suite_isolated_home`]. It runs only when the parent
/// sets the marker, with a decoy ambient `XQUA_HOME`, and performs a whole
/// fetch so any code path that consulted the ambient variable would write
/// into the decoy.
#[test]
fn isolated_home_child() {
    if std::env::var_os("XQUA_ISOLATED_HOME_CHILD").is_none() {
        return;
    }
    let decoy = std::env::var("XQUA_HOME").expect("the parent sets a decoy XQUA_HOME");
    let crates = [FixtureCrate::simple("alpha", "1.0.0")];
    let registry = FixtureRegistry::start(&crates);
    let workspace = fixture_workspace("isolated-child", &crates);
    assert_eq!(workspace.home.root(), workspace.home_root.as_path());
    assert!(
        !workspace.home.root().starts_with(&decoy),
        "the fixture home resolved from the ambient XQUA_HOME"
    );
    let report = fetch_fixture(&workspace, &registry, false).expect("fetch");
    assert_eq!(report.downloaded, 1);
    let checksum = sha256(&crates[0].bytes);
    assert!(
        record_bytes(&workspace.home, "alpha", "1.0.0", &checksum).is_some(),
        "the record is under the explicit fixture home"
    );
}

#[test]
fn test_suite_isolated_home() {
    // Re-run this test binary's child under an ambient decoy XQUA_HOME. The
    // child must fetch into its explicit target-dir home, and the decoy must
    // stay byte-for-byte empty.
    let decoy = scratch("isolated-decoy").join("ambient-home");
    std::fs::create_dir_all(&decoy).expect("decoy");
    let output = std::process::Command::new(std::env::current_exe().expect("test exe"))
        .args(["--exact", "isolated_home_child", "--nocapture"])
        .env("XQUA_HOME", &decoy)
        .env("XQUA_ISOLATED_HOME_CHILD", "1")
        .output()
        .expect("spawn child");
    assert!(
        output.status.success(),
        "the suite read the ambient XQUA_HOME:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "the child test did not run"
    );
    let written: Vec<_> = std::fs::read_dir(&decoy).expect("decoy").collect();
    assert!(
        written.is_empty(),
        "the suite wrote into the ambient XQUA_HOME: {written:?}"
    );
}
