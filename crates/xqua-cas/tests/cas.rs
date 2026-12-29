//! CAS behavior: canonical JSON, crash campaigns, roots, GC, corruption,
//! unsealed visibility, concurrency, and the lock-order table.

use std::{
    io::Write,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use serde_json::json;
use xqua_cas::{
    BlobKey, Cas, PACK_HEADER_BYTES, RootId, canonical_json,
    hash::{blob_key, record_key, tree_key},
};
use xqua_home::{Home, MapEnv};
use xqua_os::{FileMode, Fs, Host};
use xqua_os_sim::{SIM_HOME, SimClock, SimFaults, SimFs, crash_everywhere};

struct SimFixture {
    fs: SimFs,
    clock: SimClock,
    faults: SimFaults,
    home: Home,
}

fn sim_fixture(grace_secs: u64) -> SimFixture {
    let fs = SimFs::new();
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let home = {
        let host = Host {
            fs: &fs,
            clock: &clock,
            fp: &faults,
        };
        let env = MapEnv::new().with_var("XQUA_HOME", SIM_HOME);
        let home = Home::resolve(&env, &host).expect("resolve");
        home.ensure(&host).expect("ensure");
        home
    };
    {
        let mut writer = fs
            .create_writer(&home.path("config.toml"), FileMode::Private)
            .expect("config");
        write!(
            writer,
            "[gc]\nbudget_bytes = 10737418240\ngrace_secs = {grace_secs}\n"
        )
        .expect("write config");
    }
    SimFixture {
        fs,
        clock,
        faults,
        home,
    }
}

fn blob_path(home: &Home, key: &str) -> PathBuf {
    home.path(format!("cas/blobs/{}/{}/{}", &key[0..2], &key[2..4], key))
}

fn tree_path(home: &Home, key: &str) -> PathBuf {
    home.path(format!("cas/trees/{}/{}/{}", &key[0..2], &key[2..4], key))
}

const TREE_MANIFEST: &[u8] = br#"{"v":1,"entries":[]}"#;

/// Every numbered publish step plus the failpoint between `sync_file` and
/// `set_readonly`.
const PUBLISH_STEPS: [&str; 9] = ["1", "2", "3", "4", "4b", "5", "6", "7", "8"];

fn real_scratch(tag: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    let dir = base.join("xqua-cas-tests").join(format!(
        "{}-{}-{}",
        tag,
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

#[test]
fn test_canonical_json_stable() {
    let a = json!({"b": 2, "a": 1, "nested": {"z": 1, "y": [3, 1, 2]}});
    let b = json!({"nested": {"y": [3, 1, 2], "z": 1}, "a": 1, "b": 2});
    let first = canonical_json(&a).expect("encode a");
    let second = canonical_json(&b).expect("encode b");
    assert_eq!(first, second, "two encoders must agree byte for byte");
    assert_eq!(
        String::from_utf8(first).expect("utf8"),
        "{\"a\":1,\"b\":2,\"nested\":{\"y\":[3,1,2],\"z\":1}}"
    );
    assert!(
        canonical_json(&json!({"x": 1.5})).is_err(),
        "canonical JSON forbids floats"
    );
}

#[test]
fn test_pubkey_id_format_and_domain() {
    let key_a = [0x11u8; 32];
    let key_b = [0x22u8; 32];
    let id_a = xqua_cas::hash::pubkey_id(&key_a);
    let id_b = xqua_cas::hash::pubkey_id(&key_b);
    assert!(xqua_cas::hash::is_hex16(&id_a));
    assert!(xqua_cas::hash::is_hex16(&id_b));
    assert_ne!(id_a, id_b);
    assert_eq!(
        id_a,
        xqua_cas::hash::hex_trunc(
            &xqua_cas::hash::hash(xqua_cas::hash::DOMAIN_PUBKEY, &[key_a.as_slice()]),
            8
        )
    );
}

#[test]
fn test_cas_crash_each_step() {
    let blob = blob_key(b"payload");
    for step in PUBLISH_STEPS {
        let f = sim_fixture(3600);
        let host = Host {
            fs: &f.fs,
            clock: &f.clock,
            fp: &f.faults,
        };
        f.faults.crash_on(&format!("cas.blob.{step}"), 1);
        let cas = Cas::new(&f.home, &host);
        assert!(
            cas.put_blob(b"payload").is_err(),
            "blob step {step} must crash"
        );
        if step != "8" {
            assert!(
                f.fs.metadata(&blob_path(&f.home, &blob)).is_err(),
                "blob step {step} published before the rename"
            );
        }
    }

    let tree = tree_key(TREE_MANIFEST);
    for step in PUBLISH_STEPS {
        let f = sim_fixture(3600);
        let host = Host {
            fs: &f.fs,
            clock: &f.clock,
            fp: &f.faults,
        };
        f.faults.crash_on(&format!("cas.tree.{step}"), 1);
        let cas = Cas::new(&f.home, &host);
        assert!(
            cas.put_tree(TREE_MANIFEST).is_err(),
            "tree step {step} must crash"
        );
        if step != "8" {
            assert!(
                f.fs.metadata(&tree_path(&f.home, &tree)).is_err(),
                "tree step {step} published before the rename"
            );
        }
    }
}

#[test]
fn test_cas_pack_crash() {
    let payload = b"record-payload-0123456789";
    let key = record_key(payload);
    // The first append also carries the pack header, so a
    // crash can tear the header too.
    let frame_len = PACK_HEADER_BYTES + 4 + 64 + payload.len();
    for byte in 0..frame_len {
        let f = sim_fixture(3600);
        let host = Host {
            fs: &f.fs,
            clock: &f.clock,
            fp: &f.faults,
        };
        f.faults.crash_on(&format!("cas.pack.byte.{byte}"), 1);
        let cas = Cas::new(&f.home, &host);
        assert!(
            cas.put_record(&key, payload).is_err(),
            "byte {byte} must crash"
        );
        match cas.get_record(&key) {
            Ok(found) => assert_eq!(found, payload),
            Err(error) => assert_eq!(error.code, "cas.record_missing"),
        }
    }
}

#[test]
fn test_cas_pack_reappend_after_crash() {
    let old = b"old-record";
    let new = b"new-record";
    let f = sim_fixture(3600);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    cas.put_record(&record_key(old), old).expect("old record");
    let frame_len = 4 + 64 + new.len();
    let point = format!("cas.pack.byte.{}", frame_len / 2);
    let next = f.faults.count(&point) + 1;
    f.faults.crash_on(&point, next);
    assert!(
        cas.put_record(&record_key(new), new).is_err(),
        "the second append crashes mid-frame"
    );
    // The next append must cut the crash tail and keep the old record.
    cas.put_record(&record_key(new), new)
        .expect("re-append repairs the tail");
    assert_eq!(cas.get_record(&record_key(old)).expect("old survives"), old);
    assert_eq!(cas.get_record(&record_key(new)).expect("new"), new);
    let report = cas.verify(true).expect("verify");
    assert!(report.ok(), "{report:?}");
}

#[test]
fn test_cas_pack_large_frame_chunk_crash() {
    // Frames larger than 4096 bytes are appended in 4096-byte chunks, so the
    // crash failpoints land on chunk boundaries. Recovery still cuts whatever
    // partial frame the crash left, so both records must read back.
    let old = vec![b'o'; 32];
    let large = vec![b'L'; 10_000];
    let frame_len = 4 + 64 + large.len();
    for at in (0..frame_len).step_by(4096) {
        let f = sim_fixture(3600);
        let host = Host {
            fs: &f.fs,
            clock: &f.clock,
            fp: &f.faults,
        };
        let cas = Cas::new(&f.home, &host);
        cas.put_record(&record_key(&old), &old).expect("old record");
        let point = format!("cas.pack.byte.{at}");
        let next = f.faults.count(&point) + 1;
        f.faults.crash_on(&point, next);
        assert!(
            cas.put_record(&record_key(&large), &large).is_err(),
            "chunk boundary {at} must crash"
        );
        cas.put_record(&record_key(&large), &large)
            .expect("re-append recovers the chunk tail");
        assert_eq!(cas.get_record(&record_key(&old)).expect("old"), old);
        assert_eq!(
            cas.get_record(&record_key(&large)).expect("large"),
            large,
            "chunk boundary {at}"
        );
        let report = cas.verify(true).expect("verify");
        assert!(report.ok(), "boundary {at}: {report:?}");
    }
}

/// Crash campaign over the shortened pack critical section: a
/// crash at every step leaves the earlier record readable, the crashed one
/// either whole or missing, the index absent until the fsync step has run,
/// and the next append clean.
#[test]
fn test_cas_pack_step_crash_campaign() {
    let old = b"old-record";
    let new = b"new-record";
    let index = |f: &SimFixture, key: &str| {
        f.home
            .path(format!("cas/packs/index/{}/{}", &key[0..2], key))
    };
    for step in 1..=5 {
        let f = sim_fixture(3600);
        let host = Host {
            fs: &f.fs,
            clock: &f.clock,
            fp: &f.faults,
        };
        let cas = Cas::new(&f.home, &host);
        cas.put_record(&record_key(old), old).expect("old record");
        let point = format!("cas.pack.{step}");
        let next = f.faults.count(&point) + 1;
        f.faults.crash_on(&point, next);
        assert!(
            cas.put_record(&record_key(new), new).is_err(),
            "step {step} must crash"
        );
        // Steps 1 to 3 run before the fsync has made the frame durable.
        assert_eq!(
            f.fs.exists(&index(&f, &record_key(new))),
            step > 3,
            "step {step}: the index exists only after the fsync"
        );
        assert_eq!(cas.get_record(&record_key(old)).expect("old"), old);
        match cas.get_record(&record_key(new)) {
            Ok(found) => assert_eq!(found, new, "step {step}"),
            Err(error) => assert_eq!(error.code, "cas.record_missing", "step {step}"),
        }
        let third = b"third-record";
        cas.put_record(&record_key(third), third)
            .expect("the next append is clean");
        assert_eq!(cas.get_record(&record_key(third)).expect("third"), third);
        assert!(cas.verify(true).expect("verify").ok(), "step {step}");
    }
}

/// An index naming another record's frame (a swept and reused pack id, or a
/// crash before indexing) falls back to the scan instead of failing.
#[test]
fn test_cas_stale_index_falls_back_to_scan() {
    let f = sim_fixture(3600);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    let (a, b) = (b"record-a".as_slice(), b"record-b".as_slice());
    cas.put_record(&record_key(a), a).expect("a");
    cas.put_record(&record_key(b), b).expect("b");
    let key = record_key(b);
    let index = f
        .home
        .path(format!("cas/packs/index/{}/{}", &key[0..2], key));
    f.fs.remove_file(&index).expect("drop index");
    f.fs.write_new(
        &index,
        format!("p0 0 {}", a.len()).as_bytes(),
        FileMode::Private,
    )
    .expect("stale index");
    assert_eq!(cas.get_record(&key).expect("scanned"), b);
}

#[test]
fn test_cas_pack_visible_unsealed() {
    let f = sim_fixture(3600);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let payload = b"unsealed";
    let key = record_key(payload);
    let cas = Cas::new(&f.home, &host);
    cas.put_record(&key, payload).expect("append");
    assert!(
        f.fs.metadata(&f.home.path("cas/packs/p0.sealed")).is_err(),
        "small packs stay unsealed"
    );
    let reader = Cas::new(&f.home, &host);
    assert_eq!(reader.get_record(&key).expect("visible"), payload);
    // Remove the index to force the scan-and-repair path.
    f.fs.remove_file(
        &f.home
            .path(format!("cas/packs/index/{}/{}", &key[0..2], key)),
    )
    .expect("drop index");
    assert_eq!(reader.get_record(&key).expect("repaired"), payload);
    assert!(
        f.fs.metadata(
            &f.home
                .path(format!("cas/packs/index/{}/{}", &key[0..2], key))
        )
        .is_ok(),
        "lookup must repair the index"
    );
}

/// Lose the power at every point of storing an object, a record, and a root. What was
/// reported as stored is there, and nothing is there with wrong bytes.
#[test]
fn test_cas_crash_keeps_order_and_durability() {
    let home_dir = if cfg!(windows) { r"C:\xqua" } else { "/xqua" };
    let env = MapEnv::new().with_var("XQUA_HOME", home_dir);
    let (clock, faults) = (SimClock::new(), SimFaults::new());
    let home = |fs: &SimFs| {
        let host = Host::new(fs, &clock, &faults);
        let home = Home::resolve(&env, &host).expect("resolve");
        home.ensure(&host).expect("ensure");
        home
    };
    let blob = blob_key(b"an object");
    let root = RootId::retained(&blob);
    let store = |fs: &SimFs| -> xqua_os::Result<()> {
        let host = Host::new(fs, &clock, &faults);
        let home = Home::resolve(&env, &host)?;
        let cas = Cas::new(&home, &host);
        cas.put_blob(b"an object")?;
        cas.retain(&root, std::slice::from_ref(&blob))
    };
    crash_everywhere(
        |fs| drop(home(fs)),
        store,
        |fs, crash| {
            let host = Host::new(fs, &clock, &faults);
            let home = Home::resolve(&env, &host).expect("resolve");
            let object = fs.read(&blob_path(&home, &blob)).ok();
            let retained = fs.read(&home.path("state/roots").join(root.as_str())).ok();
            if crash.finished || retained.is_some() {
                assert!(object.is_some(), "lost: {crash:?}");
            }
            assert!(object.is_none_or(|o| o == b"an object"), "{crash:?}");
            assert!(!crash.finished || retained.is_some(), "lost: {crash:?}");
            let whole = |body: Vec<u8>| serde_json::from_slice::<serde_json::Value>(&body).is_ok();
            assert!(retained.is_none_or(whole), "{crash:?}");
        },
    );
    // `retain` also flushes the object, so look at `put_blob` alone, too.
    crash_everywhere(
        |fs| drop(home(fs)),
        |fs| {
            let host = Host::new(fs, &clock, &faults);
            let home = Home::resolve(&env, &host)?;
            Cas::new(&home, &host).put_blob(b"an object").map(drop)
        },
        |fs, crash| {
            let host = Host::new(fs, &clock, &faults);
            let home = Home::resolve(&env, &host).expect("resolve");
            match fs.read(&blob_path(&home, &blob)) {
                Ok(object) => assert_eq!(object, b"an object", "{crash:?}"),
                Err(_) => assert!(!crash.finished, "lost: {crash:?}"),
            }
        },
    );
}

/// A writer that crashed between renaming a root into place and fsyncing
/// its directory leaves an entry a power loss can drop. A second `retain`
/// of identical bytes skips the rewrite, so it must make that entry durable
/// itself before reporting the root retained.
#[test]
fn test_cas_identical_root_skip_is_durable() {
    let f = sim_fixture(0);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    let key = cas.put_blob(b"keep").expect("put");
    let root = RootId::retained(key.as_str());
    let roots_dir = f.home.path("state/roots");
    let root_path = roots_dir.join(root.as_str());
    // Writer A: rename done, directory fsync lost to the crash.
    f.fs.fail_sync_dir_once(&roots_dir);
    assert!(cas.retain(&root, &[key.to_string()]).is_err());
    assert!(f.fs.exists(&root_path), "the rename happened");
    assert!(!f.fs.entry_durable(&root_path));
    // Writer B: identical bytes; the skip must still be durable.
    cas.retain(&root, &[key.to_string()])
        .expect("retain identical");
    assert!(
        f.fs.entry_durable(&root_path),
        "a skipped identical root must survive a power loss"
    );
}

#[test]
fn test_cas_retained_root_blocks_gc() {
    let f = sim_fixture(0);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    let key = cas.put_blob(b"keep").expect("put");
    let path = blob_path(&f.home, key.as_str());
    let root = RootId::retained(key.as_str());
    cas.retain(&root, &[key.to_string()]).expect("retain");
    let report = cas.gc(false).expect("gc");
    assert!(
        f.fs.metadata(&path).is_ok(),
        "a retained key must survive gc"
    );
    assert!(!report.removed.iter().any(|k| k.contains(key.as_str())));

    cas.release(&root).expect("release");
    let report = cas.gc(false).expect("gc after release");
    assert!(
        report.removed.iter().any(|k| k.contains(key.as_str())),
        "released key must be swept: {report:?}"
    );
    assert!(f.fs.metadata(&path).is_err(), "swept blob must leave");
}

#[test]
fn test_cas_late_root() {
    let f = sim_fixture(0);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    let key = cas.put_blob(b"late").expect("put");
    f.fs.advance_ms(10_000_000);
    cas.retain(&RootId::retained(key.as_str()), &[key.to_string()])
        .expect("late retain still verifies existence");
    let report = cas.gc(false).expect("gc");
    assert!(
        f.fs.metadata(&blob_path(&f.home, key.as_str())).is_ok(),
        "a root registered after the grace period still protects"
    );
    assert!(!report.removed.iter().any(|k| k.contains(key.as_str())));
}

#[test]
fn test_cas_root_verifies_keys() {
    let f = sim_fixture(3600);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    let bogus = "0".repeat(64);
    let error = cas
        .retain(&RootId::retained(&bogus), &[bogus])
        .expect_err("missing key refuses");
    assert_eq!(error.code, "cas.root_missing");
}

#[test]
fn test_cas_existing_rehash() {
    let f = sim_fixture(3600);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    let key = cas.put_blob(b"same").expect("put");
    assert_eq!(cas.put_blob(b"same").expect("put again"), key);

    let path = blob_path(&f.home, key.as_str());
    {
        let mut writer =
            f.fs.create_writer(&path, FileMode::Private)
                .expect("corrupt");
        writer.write_all(b"evil").expect("write");
    }
    let error = cas.put_blob(b"same").expect_err("mismatch refuses");
    assert_eq!(error.code, "cas.corrupt");
    let quarantined =
        f.fs.read_dir(&f.home.path("state/quarantine"))
            .expect("dir");
    assert!(!quarantined.is_empty(), "corrupt final must be quarantined");
}

#[test]
fn test_cas_corruption_quarantine() {
    let f = sim_fixture(3600);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    let key = cas.put_blob(b"orig").expect("put");
    let path = blob_path(&f.home, key.as_str());
    {
        let mut writer =
            f.fs.create_writer(&path, FileMode::Private)
                .expect("corrupt");
        writer.write_all(b"bad!").expect("write");
    }
    let error = cas.get_blob(&key).expect_err("corrupt blob");
    assert_eq!(error.code, "cas.corrupt");
    assert!(f.fs.metadata(&path).is_err(), "corrupt blob is not served");
    assert!(
        !f.fs
            .read_dir(&f.home.path("state/quarantine"))
            .expect("dir")
            .is_empty()
    );
}

#[test]
fn test_cas_verify_all() {
    let f = sim_fixture(3600);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    cas.put_blob(b"one").expect("put");
    cas.put_tree(br#"{"v":1,"entries":[]}"#).expect("tree");
    cas.put_record(&record_key(b"r"), b"r").expect("record");
    let report = cas.verify(true).expect("verify");
    assert!(report.ok(), "{report:?}");
    assert!(report.checked >= 2);
}

#[test]
fn test_cas_concurrent_identical_writes() {
    let dir = real_scratch("concurrent");
    let root = dir.join(".xqua");
    let env = MapEnv::new().with_var("XQUA_HOME", root.to_string_lossy().into_owned());
    let host = Host::real();
    let home = Home::resolve(&env, &host).expect("resolve");
    home.ensure(&host).expect("ensure");
    let bytes = vec![7u8; 200_000];
    let keys: Vec<String> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..4 {
            let home_ref = &home;
            let data = bytes.clone();
            handles.push(scope.spawn(move || {
                let host = Host::real();
                let cas = Cas::new(home_ref, &host);
                cas.put_blob(&data).expect("concurrent put").to_string()
            }));
        }
        handles
            .into_iter()
            .map(|handle| handle.join().expect("join"))
            .collect()
    });
    assert!(
        keys.windows(2).all(|pair| pair[0] == pair[1]),
        "identical bytes must converge on one key: {keys:?}"
    );
    let host = Host::real();
    let cas = Cas::new(&home, &host);
    let key = BlobKey::parse(keys[0].clone()).expect("key");
    assert_eq!(cas.get_blob(&key).expect("get"), bytes);
}

#[test]
fn test_lock_order_global() {
    // The xqua-os rank tracker enforces ascending acquisition on every seam
    // lock, so this test drives every slice-A public operation: an operation
    // that acquires out of order fails with `lock.order` instead of deadlocking.
    let f = sim_fixture(0);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    let blob = cas.put_blob(b"ordered").expect("blob");
    let tree = cas.put_tree(TREE_MANIFEST).expect("tree");
    let record = record_key(b"ordered");
    cas.put_record(&record, b"ordered").expect("record");
    assert_eq!(cas.get_blob(&blob).expect("get blob"), b"ordered");
    assert_eq!(cas.get_tree(&tree).expect("get tree"), TREE_MANIFEST);
    assert_eq!(cas.get_record(&record).expect("get record"), b"ordered");
    assert!(cas.key_exists(blob.as_str()).expect("key exists"));
    assert!(!cas.list_blobs().expect("list blobs").is_empty());
    cas.retain(&RootId::retained(blob.as_str()), &[blob.to_string()])
        .expect("root");
    cas.gc(true).expect("gc dry run");
    cas.gc(false).expect("gc");
    cas.release(&RootId::retained(blob.as_str()))
        .expect("release");
    let report = cas.verify(true).expect("verify");
    assert!(report.ok(), "{report:?}");
    // Root operations: the lock-free existence check, one rank 20
    // hold across several removals, and a fresh retain after the guard drops.
    let vendor = RootId::parse("vendor-ordered").expect("root id");
    cas.retain(&vendor, &[blob.to_string()])
        .expect("retain vendor");
    assert!(cas.root_exists(&vendor).expect("exists"));
    {
        let guard = cas.lock_roots().expect("lock roots");
        guard.release(&vendor).expect("release under guard");
        guard.release(&vendor).expect("missing root is success");
    }
    assert!(!cas.root_exists(&vendor).expect("exists"));
    cas.retain(&vendor, &[blob.to_string()])
        .expect("rank 20 is free again after the guard drops");
}

#[test]
fn test_roots_guard_release() {
    let f = sim_fixture(0);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    let blob = cas.put_blob(b"guarded").expect("blob");
    let root = RootId::parse("vendor-guarded").expect("root id");
    cas.retain(&root, &[blob.to_string()]).expect("retain");
    let guard = cas.lock_roots().expect("lock roots");
    // While the guard holds rank 20 exclusive, any second rank 20 request on
    // this thread is a lock order violation: release must not re-lock.
    let again = cas.retain(&root, &[blob.to_string()]).expect_err("nested");
    assert_eq!(again.code, "lock.order");
    guard.release(&root).expect("release");
    assert!(!cas.root_exists(&root).expect("exists"));
    guard.release(&root).expect("a missing root is success");
    drop(guard);
    // Without the root and with grace 0, GC collects the blob.
    cas.gc(false).expect("gc");
    assert!(!cas.key_exists(blob.as_str()).expect("exists"));
}

#[test]
fn test_cas_key_types() {
    let key = blob_key(b"x");
    assert_eq!(BlobKey::parse(key.clone()).expect("key").as_str(), key);
    assert!(BlobKey::parse("short").is_err());
    assert!(RootId::parse("../escape").is_err());
    assert_eq!(RootId::retained(&key).as_str(), format!("retained-{key}"));
}

#[test]
fn test_cas_pack_end_hint_verifies_last_frame() {
    // After a crash the end hint can be durable while the pack's
    // last frame is not (a zero-filled tail of exactly the frame's length).
    // The hint must not be trusted: the next append scans, cuts the zero
    // tail, and appends on the last valid boundary.
    let f = sim_fixture(3600);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    let (a, b) = (b"record-a".as_slice(), b"record-b".as_slice());
    cas.put_record(&record_key(a), a).expect("a");
    let packs = f.home.path("cas/packs");
    let pack =
        f.fs.read_dir(&packs)
            .expect("packs")
            .into_iter()
            .find(|e| e.name.ends_with(".pack"))
            .expect("a pack")
            .name;
    let pack_path = packs.join(&pack);
    let id = pack.trim_end_matches(".pack");
    let before = f.fs.metadata(&pack_path).expect("pack").len;
    let frame_len = (4 + 64 + b.len()) as u64;
    f.fs.append(&pack_path, &vec![0; frame_len as usize])
        .expect("zero tail");
    let after = before + frame_len;
    {
        let mut writer =
            f.fs.create_writer(&packs.join(format!("{id}.end")), FileMode::Private)
                .expect("hint");
        writeln!(writer, "v2 {after} {before}").expect("hint");
    }
    cas.put_record(&record_key(b), b).expect("b");
    assert_eq!(
        f.fs.metadata(&pack_path).expect("pack").len,
        after,
        "b was appended at the last valid boundary, not after the zeros"
    );
    assert_eq!(cas.get_record(&record_key(a)).expect("a"), a);
    assert_eq!(cas.get_record(&record_key(b)).expect("b"), b);
    let report = cas.verify(true).expect("verify");
    assert!(report.ok(), "{report:?}");
}

/// One torn-final-frame case: the damage applied to a pack
/// holding records `a` then `b` (`b` last, starting at `b_start`).
enum Damage {
    /// The second half of `b`'s payload zeroed under the valid v2 hint.
    PayloadHalfZeroed,
    /// `b`'s length header zeroed.
    LengthZeroed,
    /// `b`'s last byte zeroed.
    LastByteZeroed,
    /// A 0xff garbage tail of one frame's length after `b`.
    GarbageTail,
}

#[test]
fn test_cas_torn_final_frame_recovers() {
    let (a, b, c) = (
        b"record-a-payload".as_slice(),
        b"record-b-payload".as_slice(),
        b"record-c-payload".as_slice(),
    );
    for damage in [
        Damage::PayloadHalfZeroed,
        Damage::LengthZeroed,
        Damage::LastByteZeroed,
        Damage::GarbageTail,
    ] {
        let f = sim_fixture(3600);
        let host = Host {
            fs: &f.fs,
            clock: &f.clock,
            fp: &f.faults,
        };
        let cas = Cas::new(&f.home, &host);
        cas.put_record(&record_key(a), a).expect("a");
        cas.put_record(&record_key(b), b).expect("b");
        let packs = f.home.path("cas/packs");
        let id = "p0";
        let pack_path = packs.join(format!("{id}.pack"));
        let mut bytes = f.fs.read(&pack_path).expect("pack");
        // Torn means the crash came before b's index: an
        // indexed frame was fsynced and can never be a crash tail.
        if !matches!(damage, Damage::GarbageTail) {
            drop_index(&f, b);
        }
        let b_start = PACK_HEADER_BYTES + 4 + 64 + a.len();
        let len = bytes.len();
        assert_eq!(len, b_start + 4 + 64 + b.len());
        let hint = f.fs.read(&packs.join(format!("{id}.end"))).expect("hint");
        assert_eq!(hint, format!("v2 {len} {b_start}\n").as_bytes());
        let cut = match damage {
            Damage::PayloadHalfZeroed => {
                bytes[len - b.len() / 2..].fill(0);
                b_start
            }
            Damage::LengthZeroed => {
                bytes[b_start..b_start + 4].fill(0);
                b_start
            }
            Damage::LastByteZeroed => {
                bytes[len - 1] = 0;
                b_start
            }
            Damage::GarbageTail => {
                bytes.extend(std::iter::repeat_n(0xff, 4 + 64 + c.len()));
                len
            }
        };
        let dropped = bytes.len() - cut;
        f.fs.create_writer(&pack_path, FileMode::Private)
            .expect("rewrite")
            .write_all(&bytes)
            .expect("rewrite");
        let report = cas.verify(true).expect("verify torn");
        assert!(
            report.ok(),
            "a torn final frame is not corruption: {report:?}"
        );
        let b_read = cas.get_record(&record_key(b));
        cas.put_record(&record_key(c), c)
            .expect("a put after a torn final frame succeeds");
        assert_eq!(
            f.fs.metadata(&pack_path).expect("pack").len as usize,
            cut + 4 + 64 + c.len()
        );
        assert_eq!(cas.get_record(&record_key(a)).expect("a survives"), a);
        assert_eq!(cas.get_record(&record_key(c)).expect("c"), c);
        if matches!(damage, Damage::GarbageTail) {
            assert_eq!(b_read.expect("b before the tail"), b);
            assert_eq!(cas.get_record(&record_key(b)).expect("b survives"), b);
        } else {
            let missing = |r: xqua_os::Result<Vec<u8>>| r.expect_err("b was torn").code;
            assert_eq!(missing(b_read), "cas.record_missing");
            assert_eq!(
                missing(cas.get_record(&record_key(b))),
                "cas.record_missing"
            );
            // The engine rebuilds a cut record (cache semantics).
            cas.put_record(&record_key(b), b).expect("b rebuilt");
            assert_eq!(cas.get_record(&record_key(b)).expect("b rebuilt"), b);
        }
        let report = cas.verify(true).expect("verify");
        assert!(report.ok(), "{report:?}");
        let notices = cas.notices().expect("notices");
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert_eq!(
            *notices[0].1.as_ref().expect("readable"),
            json!({"kind": "cas.pack_cut", "pack": id, "offset": cut, "dropped_bytes": dropped})
        );
    }
}

#[test]
fn test_cas_torn_final_frame_cut_rewrites_hint() {
    // The cut itself rewrites the end hint, so a crash right after it (no
    // byte of the next frame appended) leaves a hint naming the cut pack.
    let f = sim_fixture(3600);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    let (a, b, c) = (b"aaaa".as_slice(), b"bbbb".as_slice(), b"cccc".as_slice());
    cas.put_record(&record_key(a), a).expect("a");
    cas.put_record(&record_key(b), b).expect("b");
    let packs = f.home.path("cas/packs");
    let pack_path = packs.join("p0.pack");
    let mut bytes = f.fs.read(&pack_path).expect("pack");
    drop_index(&f, b);
    let last = bytes.len() - 1;
    bytes[last] ^= 0x55;
    f.fs.create_writer(&pack_path, FileMode::Private)
        .expect("rewrite")
        .write_all(&bytes)
        .expect("rewrite");
    let point = "cas.pack.byte.0";
    f.faults.crash_on(point, f.faults.count(point) + 1);
    assert!(
        cas.put_record(&record_key(c), c).is_err(),
        "crash before any byte"
    );
    let b_start = PACK_HEADER_BYTES + 4 + 64 + a.len();
    assert_eq!(
        f.fs.metadata(&pack_path).expect("pack").len as usize,
        b_start
    );
    assert_eq!(
        f.fs.read(&packs.join("p0.end")).expect("hint"),
        format!("v2 {b_start} {PACK_HEADER_BYTES}\n").as_bytes()
    );
}

#[test]
fn test_cas_mid_pack_mismatch_quarantines() {
    // A failed frame followed by a valid frame is corruption, not
    // a crash tail: the append refuses and verify quarantines the pack.
    let f = sim_fixture(3600);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    let (a, b, c) = (
        b"record-a".as_slice(),
        b"record-b".as_slice(),
        b"record-c".as_slice(),
    );
    cas.put_record(&record_key(a), a).expect("a");
    cas.put_record(&record_key(b), b).expect("b");
    let pack_path = f.home.path("cas/packs/p0.pack");
    let mut bytes = f.fs.read(&pack_path).expect("pack");
    bytes[PACK_HEADER_BYTES + 4 + 64] ^= 0x01;
    f.fs.create_writer(&pack_path, FileMode::Private)
        .expect("rewrite")
        .write_all(&bytes)
        .expect("rewrite");
    // Without the end hint the append parses the whole pack.
    f.fs.remove_file(&f.home.path("cas/packs/p0.end"))
        .expect("drop hint");
    let error = cas
        .put_record(&record_key(c), c)
        .expect_err("mid-pack corruption");
    assert_eq!(error.code, "cas.corrupt");
    assert!(cas.notices().expect("notices").is_empty());
    let report = cas.verify(true).expect("verify");
    assert_eq!(report.corrupt, vec!["pack:p0".to_string()]);
}

fn drop_index(f: &SimFixture, record: &[u8]) {
    let key = record_key(record);
    f.fs.remove_file(&f.home.path("cas/packs/index").join(&key[..2]).join(&key))
        .expect("drop index");
}

/// Durable-floor attack: put `a` and `b`, damage the pack bytes, optionally drop
/// the end hint, then append `c`. The damage sees the pack bytes after the
/// header (`a` starts at 0). Damage below the durable floor must read
/// as `cas.corrupt` and be quarantined by verify, with no cut and no record
/// dropped.
fn floor_attack(damage: &dyn Fn(&mut Vec<u8>), keep_hint: bool) {
    let f = sim_fixture(3600);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    let (a, b, c) = (
        b"record-a".as_slice(),
        b"record-b".as_slice(),
        b"record-c".as_slice(),
    );
    cas.put_record(&record_key(a), a).expect("a");
    cas.put_record(&record_key(b), b).expect("b");
    let pack_path = f.home.path("cas/packs/p0.pack");
    let mut bytes = f.fs.read(&pack_path).expect("pack");
    let mut frames = bytes.split_off(PACK_HEADER_BYTES);
    damage(&mut frames);
    bytes.extend_from_slice(&frames);
    f.fs.create_writer(&pack_path, FileMode::Private)
        .expect("rewrite")
        .write_all(&bytes)
        .expect("rewrite");
    if !keep_hint {
        f.fs.remove_file(&f.home.path("cas/packs/p0.end"))
            .expect("drop hint");
    }
    let put = cas.put_record(&record_key(c), c);
    if !keep_hint {
        assert_eq!(
            put.expect_err("corrupt below the floor").code,
            "cas.corrupt"
        );
    }
    let len = f.fs.metadata(&pack_path).expect("pack").len as usize;
    assert!(
        len >= bytes.len(),
        "a durable byte was cut: {len} < {}",
        bytes.len()
    );
    assert!(cas.notices().expect("notices").is_empty(), "no pack_cut");
    let report = cas.verify(true).expect("verify");
    assert_eq!(report.corrupt, vec!["pack:p0".to_string()]);
}

#[test]
fn test_cas_floor_mid_pack_length_flip() {
    // a's length header flipped upward past EOF, b a durable frame after it.
    for keep_hint in [false, true] {
        floor_attack(&|bytes| bytes[1] ^= 0x01, keep_hint);
    }
}

#[test]
fn test_cas_floor_mid_pack_length_zero_and_down() {
    floor_attack(&|bytes| bytes[0..4].fill(0), false);
    floor_attack(&|bytes| bytes[3] -= 1, false);
    floor_attack(&|bytes| bytes[0..4].fill(0xff), false);
}

#[test]
fn test_cas_floor_indexed_last_frame_rot_then_unfinished() {
    // b (indexed, so durable) bit-rotted, then a torn unfinished frame.
    floor_attack(
        &|bytes| {
            let len = bytes.len();
            bytes[len - 2] ^= 0x10;
            bytes.extend_from_slice(&100u32.to_be_bytes());
            bytes.extend_from_slice(&[7u8; 30]);
        },
        false,
    );
}

#[test]
fn test_cas_floor_torn_frames_above_floor_cut() {
    // b and c appended without indexes (a crash before both index writes),
    // c's pages flushed and b's lost: everything above a's floor is cut.
    let f = sim_fixture(3600);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    let (a, b, c, d) = (
        b"record-a".as_slice(),
        b"record-b".as_slice(),
        b"record-c".as_slice(),
        b"record-d".as_slice(),
    );
    for r in [a, b, c] {
        cas.put_record(&record_key(r), r).expect("put");
    }
    drop_index(&f, b);
    drop_index(&f, c);
    let pack_path = f.home.path("cas/packs/p0.pack");
    let mut bytes = f.fs.read(&pack_path).expect("pack");
    let b_start = PACK_HEADER_BYTES + 4 + 64 + a.len();
    bytes[b_start + 70] ^= 0x01;
    f.fs.create_writer(&pack_path, FileMode::Private)
        .expect("rewrite")
        .write_all(&bytes)
        .expect("rewrite");
    f.fs.remove_file(&f.home.path("cas/packs/p0.end"))
        .expect("drop hint");
    cas.put_record(&record_key(d), d).expect("d after the cut");
    assert_eq!(
        f.fs.metadata(&pack_path).expect("pack").len as usize,
        b_start + 4 + 64 + d.len()
    );
    assert_eq!(cas.get_record(&record_key(a)).expect("a"), a);
    assert_eq!(cas.notices().expect("notices").len(), 1);
    assert!(cas.verify(true).expect("verify").ok());
}

/// A `SimFs` that counts file writes, fsyncs, and read calls.
struct CountingFs {
    inner: SimFs,
    writes: AtomicU64,
    syncs: AtomicU64,
    read_bytes: AtomicU64,
    roots_read_dirs: AtomicU64,
    tree_reads: AtomicU64,
    /// Pack range reads to let through before `range_faults` apply.
    range_skips: AtomicU64,
    /// Pack range reads that fail next.
    range_faults: AtomicU64,
    /// Whole-pack reads that fail next.
    read_faults: AtomicU64,
}

/// Take one from `counter` when it is above zero.
fn take_one(counter: &AtomicU64) -> bool {
    let mut cur = counter.load(Ordering::SeqCst);
    while let Some(next) = cur.checked_sub(1) {
        match counter.compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
    false
}

fn is_pack(p: &std::path::Path) -> bool {
    p.extension().is_some_and(|ext| ext == "pack")
}

impl CountingFs {
    fn counts(&self) -> (u64, u64) {
        (
            self.writes.load(Ordering::SeqCst),
            self.syncs.load(Ordering::SeqCst),
        )
    }
}

impl Fs for CountingFs {
    fn read(&self, p: &std::path::Path) -> std::io::Result<Vec<u8>> {
        if is_pack(p) && take_one(&self.read_faults) {
            return Err(std::io::Error::other("injected pack read fault"));
        }
        if p.components().any(|c| c.as_os_str() == "trees") {
            self.tree_reads.fetch_add(1, Ordering::SeqCst);
        }
        let bytes = self.inner.read(p)?;
        self.read_bytes
            .fetch_add(bytes.len() as u64, Ordering::SeqCst);
        Ok(bytes)
    }
    fn read_range(&self, p: &std::path::Path, offset: u64, len: usize) -> std::io::Result<Vec<u8>> {
        if is_pack(p) && !take_one(&self.range_skips) && take_one(&self.range_faults) {
            return Err(std::io::Error::other("injected range read fault"));
        }
        self.read_bytes.fetch_add(len as u64, Ordering::SeqCst);
        self.inner.read_range(p, offset, len)
    }
    fn open_read(&self, p: &std::path::Path) -> std::io::Result<Box<dyn std::io::Read>> {
        self.inner.open_read(p)
    }
    fn read_dir(&self, p: &std::path::Path) -> std::io::Result<Vec<xqua_os::DirEntry>> {
        if p.ends_with("state/roots") {
            self.roots_read_dirs.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.read_dir(p)
    }
    fn metadata(&self, p: &std::path::Path) -> std::io::Result<xqua_os::Meta> {
        self.inner.metadata(p)
    }
    fn create_dir_all(&self, p: &std::path::Path) -> std::io::Result<()> {
        self.inner.create_dir_all(p)
    }
    fn write_new(&self, p: &std::path::Path, bytes: &[u8], mode: FileMode) -> std::io::Result<()> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        self.inner.write_new(p, bytes, mode)
    }
    fn create_writer(
        &self,
        p: &std::path::Path,
        mode: FileMode,
    ) -> std::io::Result<Box<dyn std::io::Write>> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        self.inner.create_writer(p, mode)
    }
    fn append(&self, p: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        self.inner.append(p, bytes)
    }
    fn sync_file(&self, p: &std::path::Path) -> std::io::Result<()> {
        self.syncs.fetch_add(1, Ordering::SeqCst);
        self.inner.sync_file(p)
    }
    fn sync_dir(&self, p: &std::path::Path) -> std::io::Result<()> {
        self.syncs.fetch_add(1, Ordering::SeqCst);
        self.inner.sync_dir(p)
    }
    fn rename(&self, from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
        self.inner.rename(from, to)
    }
    fn remove_file(&self, p: &std::path::Path) -> std::io::Result<()> {
        self.inner.remove_file(p)
    }
    fn hard_link(&self, from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
        self.inner.hard_link(from, to)
    }
    fn set_readonly(&self, p: &std::path::Path, on: bool) -> std::io::Result<()> {
        self.inner.set_readonly(p, on)
    }
    fn fs_kind(&self, p: &std::path::Path) -> std::io::Result<xqua_os::FsKind> {
        self.inner.fs_kind(p)
    }
    fn open_lock(&self, p: &std::path::Path) -> std::io::Result<Box<dyn xqua_os::LockHandle>> {
        self.inner.open_lock(p)
    }
}

fn counting_fixture() -> (CountingFs, SimClock, SimFaults, Home) {
    let f = sim_fixture(3600);
    let fs = CountingFs {
        inner: f.fs,
        writes: AtomicU64::new(0),
        syncs: AtomicU64::new(0),
        read_bytes: AtomicU64::new(0),
        roots_read_dirs: AtomicU64::new(0),
        tree_reads: AtomicU64::new(0),
        range_skips: AtomicU64::new(0),
        range_faults: AtomicU64::new(0),
        read_faults: AtomicU64::new(0),
    };
    (fs, f.clock, f.faults, f.home)
}

#[test]
fn test_put_tree_existing_no_write() {
    // An existing tree costs no temp write and no fsync; a corrupted
    // existing tree is quarantined.
    let (fs, clock, faults, home) = counting_fixture();
    let host = Host {
        fs: &fs,
        clock: &clock,
        fp: &faults,
    };
    let cas = Cas::new(&home, &host);
    let manifest = canonical_json(&json!({"entries": []})).expect("manifest");
    let tree = cas.put_tree(&manifest).expect("first put");
    let before = fs.counts();
    assert_eq!(cas.put_tree(&manifest).expect("again"), tree);
    assert_eq!(fs.counts(), before, "an existing tree was rewritten");
    let path = home
        .path("cas/trees")
        .join(&tree.as_str()[0..2])
        .join(&tree.as_str()[2..4])
        .join(tree.as_str());
    fs.inner.set_readonly(&path, false).expect("rw");
    fs.inner
        .create_writer(&path, FileMode::Private)
        .expect("corrupt")
        .write_all(b"{}")
        .expect("corrupt");
    let error = cas.put_tree(&manifest).expect_err("corrupt existing tree");
    assert_eq!(error.code, "cas.corrupt");
    assert!(!fs.inner.exists(&path), "the corrupt tree was quarantined");
    assert_eq!(cas.put_tree(&manifest).expect("republished"), tree);
}

#[test]
fn test_retain_unchanged_no_write() {
    // Identical root bytes are not rewritten; only the
    // directory fsync of the skip path remains.
    let (fs, clock, faults, home) = counting_fixture();
    let host = Host {
        fs: &fs,
        clock: &clock,
        fp: &faults,
    };
    let cas = Cas::new(&home, &host);
    let blob = cas.put_blob(b"payload").expect("blob");
    let root = RootId::parse("dev-root").expect("root");
    cas.retain(&root, &[blob.as_str().to_string()])
        .expect("retain");
    let (writes, syncs) = fs.counts();
    cas.retain(&root, &[blob.as_str().to_string()])
        .expect("again");
    assert_eq!(fs.counts(), (writes, syncs + 1));
}

#[test]
fn test_cas_index_unsynced_crash() {
    // A record put costs exactly one fsync (the pack's);
    // the index is written after it without fsync, so after a crash it may
    // be lost or torn, and the record then reads from the durable frame
    // through the scan.
    let (fs, clock, faults, home) = counting_fixture();
    let host = Host {
        fs: &fs,
        clock: &clock,
        fp: &faults,
    };
    let cas = Cas::new(&home, &host);
    let (a, b) = (b"record-a".as_slice(), b"record-b".as_slice());
    cas.put_record(&record_key(a), a).expect("a");
    let (_, syncs) = fs.counts();
    cas.put_record(&record_key(b), b).expect("b");
    assert_eq!(fs.counts().1, syncs + 1, "a put fsyncs only the pack");
    let key = record_key(b);
    let index = home.path("cas/packs/index").join(&key[..2]).join(&key);
    assert!(!fs.inner.entry_durable(&index), "the index is not fsynced");
    for torn in [
        None,
        Some(&b""[..]),
        Some(&b"p0 7"[..]),
        Some(&b"p0 0 8"[..]),
    ] {
        let _ = fs.inner.remove_file(&index);
        if let Some(bytes) = torn {
            fs.inner
                .write_new(&index, bytes, FileMode::Private)
                .expect("torn index");
        }
        assert_eq!(cas.get_record(&key).expect("b from the scan"), b);
    }
    assert!(cas.verify(true).expect("verify").ok());
}

#[test]
fn test_get_record_reads_frame_only() {
    // An indexed hit reads its index line and its frame, not the pack.
    let (fs, clock, faults, home) = counting_fixture();
    let host = Host {
        fs: &fs,
        clock: &clock,
        fp: &faults,
    };
    let cas = Cas::new(&home, &host);
    let records: Vec<Vec<u8>> = (0..64)
        .map(|n| format!("record-{n:04}").into_bytes())
        .collect();
    for r in &records {
        cas.put_record(&record_key(r), r).expect("put");
    }
    let target = &records[10];
    let before = fs.read_bytes.load(Ordering::SeqCst);
    assert_eq!(cas.get_record(&record_key(target)).expect("hit"), *target);
    let read = fs.read_bytes.load(Ordering::SeqCst) - before;
    // The line carries the 32-hex nonce, and the header is read to match it.
    let offset = PACK_HEADER_BYTES + 10 * (68 + target.len());
    let line = format!("p0 {offset} {} {}", target.len(), "0".repeat(32)).len();
    assert_eq!(
        read as usize,
        line + PACK_HEADER_BYTES + 68 + target.len(),
        "read {read} bytes"
    );
}

fn index_path(f: &SimFixture, record: &[u8]) -> PathBuf {
    let key = record_key(record);
    f.home.path("cas/packs/index").join(&key[..2]).join(&key)
}

fn rewrite(f: &SimFixture, path: &std::path::Path, bytes: &[u8]) {
    f.fs.create_writer(path, FileMode::Private)
        .expect("rewrite")
        .write_all(bytes)
        .expect("rewrite");
}

fn code<T>(r: &xqua_os::Result<T>) -> String {
    match r {
        Ok(_) => "ok".to_string(),
        Err(e) => e.code.to_string(),
    }
}

/// A nonce no pack of the fixture carries: another incarnation's.
const OTHER_NONCE: &str = "0123456789abcdef0123456789abcdef";

#[test]
fn test_cas_incarnation_stale_index_after_pack_reuse() {
    // GC sweeps p0, the same key is re-put
    // into a new p0 at the same offset, and a crash before its index leaves
    // the old incarnation's entry on disk. That entry must not raise the
    // floor: a torn new frame is cut, never quarantined.
    for torn in [false, true] {
        let f = sim_fixture(0);
        let host = Host {
            fs: &f.fs,
            clock: &f.clock,
            fp: &f.faults,
        };
        let cas = Cas::new(&f.home, &host);
        let old = b"k-old-long-payload-xxxxxxxxxxxxxxxx".as_slice();
        let key = record_key(old);
        cas.put_record(&key, old).expect("put");
        let index = index_path(&f, old);
        let stale = f.fs.read(&index).expect("index");
        f.clock.advance_ms(10_000);
        let swept = cas.gc(false).expect("gc");
        assert_eq!(swept.removed, vec!["pack:p0".to_string()]);
        assert!(!f.fs.exists(&index), "GC drops the swept pack's entries");
        cas.put_record(&key, b"k-new").expect("re-put");
        rewrite(&f, &index, &stale);
        let pack = f.home.path("cas/packs/p0.pack");
        if torn {
            let mut bytes = f.fs.read(&pack).expect("pack");
            let last = bytes.len() - 1;
            bytes[last] ^= 0xff;
            rewrite(&f, &pack, &bytes);
            f.fs.remove_file(&f.home.path("cas/packs/p0.end"))
                .expect("hint");
        }
        let read = cas.get_record(&key);
        if torn {
            assert_eq!(code(&read), "cas.record_missing");
        } else {
            assert_eq!(read.expect("new incarnation"), b"k-new");
        }
        cas.put_record(&record_key(b"other"), b"other")
            .expect("append after the stale entry");
        assert_eq!(
            cas.get_record(&record_key(b"other")).expect("other"),
            b"other"
        );
        let report = cas.verify(true).expect("verify");
        assert!(report.ok(), "torn={torn}: {report:?}");
        assert_eq!(cas.notices().expect("notices").len(), usize::from(torn));
    }
}

#[test]
fn test_cas_incarnation_stale_index_at_torn_frame() {
    // c is torn and unindexed, but an
    // entry for c's key naming c's offset survives from another incarnation
    // (or carries no nonce). It must not prove c durable: c is cut, a and b
    // stay, nothing is quarantined.
    for stale_nonce in [Some(OTHER_NONCE), None] {
        let f = sim_fixture(3600);
        let host = Host {
            fs: &f.fs,
            clock: &f.clock,
            fp: &f.faults,
        };
        let cas = Cas::new(&f.home, &host);
        let (a, b, c) = (
            b"rec-a".as_slice(),
            b"rec-b".as_slice(),
            b"rec-c".as_slice(),
        );
        for r in [a, b, c] {
            cas.put_record(&record_key(r), r).expect("put");
        }
        let pack = f.home.path("cas/packs/p0.pack");
        let mut bytes = f.fs.read(&pack).expect("pack");
        let c_start = PACK_HEADER_BYTES + 2 * (68 + a.len());
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        rewrite(&f, &pack, &bytes);
        f.fs.remove_file(&f.home.path("cas/packs/p0.end"))
            .expect("hint");
        let line = match stale_nonce {
            Some(n) => format!("p0 {c_start} {} {n}", c.len()),
            None => format!("p0 {c_start} {}", c.len()),
        };
        rewrite(&f, &index_path(&f, c), line.as_bytes());
        cas.put_record(&record_key(b"rec-z"), b"rec-z")
            .expect("the torn c is cut");
        assert_eq!(
            f.fs.metadata(&pack).expect("pack").len as usize,
            c_start + 68 + 5
        );
        assert_eq!(cas.get_record(&record_key(a)).expect("a"), a);
        assert_eq!(cas.get_record(&record_key(b)).expect("b"), b);
        assert_eq!(code(&cas.get_record(&record_key(c))), "cas.record_missing");
        let report = cas.verify(true).expect("verify");
        assert!(report.ok(), "{stale_nonce:?}: {report:?}");
    }
}

#[test]
fn test_cas_incarnation_index_of_cut_frame() {
    // After b was legitimately cut and c
    // appended at b's offset, stale entries (b at that offset, c with a
    // forged length) from another incarnation never lift the floor.
    for stale_nonce in [Some(OTHER_NONCE), None] {
        let f = sim_fixture(3600);
        let host = Host {
            fs: &f.fs,
            clock: &f.clock,
            fp: &f.faults,
        };
        let cas = Cas::new(&f.home, &host);
        let (a, b, c, d) = (
            b"rec-a".as_slice(),
            b"rec-b".as_slice(),
            b"rec-c".as_slice(),
            b"rec-dddddddddddd".as_slice(),
        );
        for r in [a, b] {
            cas.put_record(&record_key(r), r).expect("put");
        }
        drop_index(&f, b);
        let pack = f.home.path("cas/packs/p0.pack");
        let mut bytes = f.fs.read(&pack).expect("pack");
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        rewrite(&f, &pack, &bytes);
        f.fs.remove_file(&f.home.path("cas/packs/p0.end"))
            .expect("hint");
        cas.put_record(&record_key(c), c).expect("c after the cut");
        let b_start = PACK_HEADER_BYTES + 68 + a.len();
        let line = |len: usize| match stale_nonce {
            Some(n) => format!("p0 {b_start} {len} {n}"),
            None => format!("p0 {b_start} {len}"),
        };
        rewrite(&f, &index_path(&f, b), line(b.len()).as_bytes());
        rewrite(&f, &index_path(&f, c), line(900).as_bytes());
        cas.put_record(&record_key(d), d).expect("d");
        // Verify first: a read of c would repair its entry from the scan.
        let report = cas.verify(true).expect("verify");
        assert!(report.ok(), "{stale_nonce:?}: {report:?}");
        for (r, want) in [(a, "ok"), (b, "cas.record_missing"), (c, "ok"), (d, "ok")] {
            assert_eq!(
                code(&cas.get_record(&record_key(r))),
                want,
                "{stale_nonce:?}"
            );
        }
        assert_eq!(cas.notices().expect("notices").len(), 1, "one cut of b");
    }
}

#[test]
fn test_cas_indexed_length_header_corrupt() {
    // a's length header flipped (a and b indexed, so durable).
    // Reading a is `cas.corrupt`, not a miss; the pack then refuses appends
    // even with a valid end hint; verify quarantines it and drops its
    // index entries.
    for keep_hint in [false, true] {
        let f = sim_fixture(3600);
        let host = Host {
            fs: &f.fs,
            clock: &f.clock,
            fp: &f.faults,
        };
        let cas = Cas::new(&f.home, &host);
        let (a, b, c) = (
            b"record-a".as_slice(),
            b"record-b".as_slice(),
            b"record-c".as_slice(),
        );
        cas.put_record(&record_key(a), a).expect("a");
        cas.put_record(&record_key(b), b).expect("b");
        let pack = f.home.path("cas/packs/p0.pack");
        let mut bytes = f.fs.read(&pack).expect("pack");
        bytes[PACK_HEADER_BYTES + 1] ^= 0x01;
        rewrite(&f, &pack, &bytes);
        if !keep_hint {
            f.fs.remove_file(&f.home.path("cas/packs/p0.end"))
                .expect("hint");
        }
        assert_eq!(code(&cas.get_record(&record_key(a))), "cas.corrupt");
        assert_eq!(cas.get_record(&record_key(b)).expect("b"), b);
        assert_eq!(
            code(&cas.put_record(&record_key(c), c)),
            "cas.corrupt",
            "keep_hint={keep_hint}"
        );
        assert_eq!(
            f.fs.metadata(&pack).expect("pack").len as usize,
            bytes.len()
        );
        let report = cas.verify(true).expect("verify");
        assert_eq!(report.corrupt, vec!["pack:p0".to_string()]);
        assert!(!f.fs.exists(&index_path(&f, a)), "quarantine drops entries");
        assert!(!f.fs.exists(&index_path(&f, b)), "quarantine drops entries");
        cas.put_record(&record_key(c), c).expect("a fresh pack");
        assert_eq!(cas.get_record(&record_key(c)).expect("c"), c);
    }
}

#[test]
fn test_cas_header_damage_quarantines() {
    // A bit flip in the header (nonce byte) with valid frames after it is
    // corruption: never a cut.
    let f = sim_fixture(3600);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    cas.put_record(&record_key(b"rec-a"), b"rec-a").expect("a");
    let pack = f.home.path("cas/packs/p0.pack");
    let mut bytes = f.fs.read(&pack).expect("pack");
    bytes[PACK_HEADER_BYTES - 1] ^= 0x01;
    rewrite(&f, &pack, &bytes);
    f.fs.remove_file(&f.home.path("cas/packs/p0.end"))
        .expect("hint");
    assert_eq!(
        code(&cas.put_record(&record_key(b"rec-b"), b"rec-b")),
        "cas.corrupt"
    );
    assert_eq!(
        f.fs.metadata(&pack).expect("pack").len as usize,
        bytes.len()
    );
    let report = cas.verify(true).expect("verify");
    assert_eq!(report.corrupt, vec!["pack:p0".to_string()]);
}

#[test]
fn test_cas_headerless_legacy_pack() {
    // A pack written before packs had headers (three-field entries)
    // stays readable through its index and appendable, and its entries
    // never raise the floor: a torn indexed last frame is cut.
    let f = sim_fixture(3600);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    let (a, b, c) = (
        b"rec-a".as_slice(),
        b"rec-b".as_slice(),
        b"rec-c".as_slice(),
    );
    cas.put_record(&record_key(a), a).expect("a");
    cas.put_record(&record_key(b), b).expect("b");
    let pack = f.home.path("cas/packs/p0.pack");
    let legacy = f.fs.read(&pack).expect("pack")[PACK_HEADER_BYTES..].to_vec();
    rewrite(&f, &pack, &legacy);
    let frame = 68 + a.len();
    rewrite(
        &f,
        &index_path(&f, a),
        format!("p0 0 {}", a.len()).as_bytes(),
    );
    rewrite(
        &f,
        &index_path(&f, b),
        format!("p0 {frame} {}", b.len()).as_bytes(),
    );
    rewrite(
        &f,
        &f.home.path("cas/packs/p0.end"),
        format!("v2 {} {frame}\n", legacy.len()).as_bytes(),
    );
    assert_eq!(cas.get_record(&record_key(a)).expect("a"), a);
    assert_eq!(cas.get_record(&record_key(b)).expect("b"), b);
    cas.put_record(&record_key(c), c).expect("legacy append");
    assert_eq!(
        f.fs.read(&index_path(&f, c)).expect("index"),
        format!("p0 {} {}", 2 * frame, c.len()).as_bytes(),
        "a legacy pack keeps legacy entries"
    );
    let mut bytes = f.fs.read(&pack).expect("pack");
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    rewrite(&f, &pack, &bytes);
    f.fs.remove_file(&f.home.path("cas/packs/p0.end"))
        .expect("hint");
    let report = cas.verify(true).expect("verify");
    assert!(report.ok(), "a legacy entry proves nothing: {report:?}");
    cas.put_record(&record_key(b"rec-d"), b"rec-d")
        .expect("the torn c is cut");
    assert_eq!(code(&cas.get_record(&record_key(c))), "cas.record_missing");
    for r in [a, b, b"rec-d".as_slice()] {
        assert_eq!(cas.get_record(&record_key(r)).expect("read"), r);
    }
}

#[test]
fn test_cas_header_key_refused() {
    let f = sim_fixture(3600);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    let zero = "0".repeat(64);
    assert_eq!(code(&cas.put_record(&zero, b"x")), "cas.bad_record_key");
    cas.put_record(&record_key(b"rec-a"), b"rec-a").expect("a");
    assert_eq!(code(&cas.get_record(&zero)), "cas.record_missing");
}

#[test]
fn test_cas_scan_never_indexes_past_a_failing_frame() {
    // Crash state: [header][A durable, indexed][T torn, unsynced]
    // [V valid, unsynced], the entries of T and V and the hint lost. A
    // reader that asks for V finds it by scanning. Indexing V would prove
    // everything before it durable and turn the torn T into corruption
    // below the floor: the next append would refuse and verify would
    // quarantine the pack, A included. V is served, never indexed, and the
    // next append still cuts at T and keeps A.
    for read_first in [false, true] {
        let f = sim_fixture(3600);
        let host = Host {
            fs: &f.fs,
            clock: &f.clock,
            fp: &f.faults,
        };
        let cas = Cas::new(&f.home, &host);
        let (a, t, v, z) = (
            b"rec-a".as_slice(),
            b"rec-t".as_slice(),
            b"rec-v".as_slice(),
            b"rec-z".as_slice(),
        );
        for r in [a, t, v] {
            cas.put_record(&record_key(r), r).expect("put");
        }
        let pack = f.home.path("cas/packs/p0.pack");
        let mut bytes = f.fs.read(&pack).expect("pack");
        let frame = 68 + a.len();
        // The last payload byte of T.
        bytes[PACK_HEADER_BYTES + 2 * frame - 1] ^= 0xff;
        rewrite(&f, &pack, &bytes);
        f.fs.remove_file(&index_path(&f, t)).expect("index of t");
        f.fs.remove_file(&index_path(&f, v)).expect("index of v");
        f.fs.remove_file(&f.home.path("cas/packs/p0.end"))
            .expect("hint");
        if read_first {
            assert_eq!(cas.get_record(&record_key(v)).expect("v is served"), v);
            assert!(
                !f.fs.exists(&index_path(&f, v)),
                "a frame after a failing frame is never indexed"
            );
        }
        cas.put_record(&record_key(z), z)
            .expect("the append cuts at the torn frame");
        assert_eq!(
            f.fs.metadata(&pack).expect("pack").len as usize,
            PACK_HEADER_BYTES + 2 * frame,
            "cut at T, then z appended (read_first={read_first})"
        );
        assert!(cas.verify(true).expect("verify").ok());
        for r in [a, z] {
            assert_eq!(cas.get_record(&record_key(r)).expect("read"), r);
        }
        for r in [t, v] {
            assert_eq!(code(&cas.get_record(&record_key(r))), "cas.record_missing");
        }
        assert_eq!(cas.notices().expect("notices").len(), 1, "one cut");
    }
}

#[test]
fn test_cas_scan_indexes_inside_the_verified_prefix() {
    // The repair still indexes a frame every frame before which verifies.
    let f = sim_fixture(3600);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    let (a, b) = (b"rec-a".as_slice(), b"rec-b".as_slice());
    cas.put_record(&record_key(a), a).expect("a");
    cas.put_record(&record_key(b), b).expect("b");
    let line = f.fs.read(&index_path(&f, b)).expect("index of b");
    f.fs.remove_file(&index_path(&f, b)).expect("drop");
    assert_eq!(cas.get_record(&record_key(b)).expect("b"), b);
    assert_eq!(f.fs.read(&index_path(&f, b)).expect("repaired"), line);
}

#[test]
fn test_cas_header_hash_damage_every_byte() {
    // A flip of any header byte (length, key, hash, nonce) on a
    // pack with durable records is corruption. The pack is never cut, never
    // appended to as a legacy pack, and verify quarantines it; the records
    // behind the header still read until then.
    for byte in 0..PACK_HEADER_BYTES {
        for keep_hint in [false, true] {
            let what = format!("header byte {byte}, keep_hint={keep_hint}");
            let f = sim_fixture(3600);
            let host = Host {
                fs: &f.fs,
                clock: &f.clock,
                fp: &f.faults,
            };
            let cas = Cas::new(&f.home, &host);
            let (a, b, c) = (
                b"rec-a".as_slice(),
                b"rec-b".as_slice(),
                b"rec-c".as_slice(),
            );
            cas.put_record(&record_key(a), a).expect("a");
            cas.put_record(&record_key(b), b).expect("b");
            let pack = f.home.path("cas/packs/p0.pack");
            let mut bytes = f.fs.read(&pack).expect("pack");
            bytes[byte] ^= 0x01;
            rewrite(&f, &pack, &bytes);
            if !keep_hint {
                f.fs.remove_file(&f.home.path("cas/packs/p0.end"))
                    .expect("hint");
            }
            assert_eq!(cas.get_record(&record_key(a)).expect("a"), a, "{what}");
            assert_eq!(
                code(&cas.put_record(&record_key(c), c)),
                "cas.corrupt",
                "{what}"
            );
            assert_eq!(
                f.fs.read(&pack).expect("pack"),
                bytes,
                "the pack is untouched: {what}"
            );
            assert!(cas.notices().expect("notices").is_empty(), "{what}");
            let report = cas.verify(true).expect("verify");
            assert_eq!(report.corrupt, vec!["pack:p0".to_string()], "{what}");
            cas.put_record(&record_key(c), c).expect("a fresh pack");
            assert_eq!(cas.get_record(&record_key(c)).expect("c"), c);
        }
    }
}

#[test]
fn test_cas_header_key_flip_then_rot() {
    // A header key bit flips, then the last indexed (durable) frame rots,
    // and the hint is lost. Read as a legacy pack the entries would prove
    // nothing and the rotted record would be cut as a crash tail. With one
    // record no valid frame is left at all: only the entries of this
    // incarnation (matched by the raw nonce) keep the pack from being cut
    // to nothing.
    for records in [&[b"rec-a".as_slice()][..], &[b"rec-a".as_slice(), b"rec-b"]] {
        let f = sim_fixture(3600);
        let host = Host {
            fs: &f.fs,
            clock: &f.clock,
            fp: &f.faults,
        };
        let cas = Cas::new(&f.home, &host);
        for r in records {
            cas.put_record(&record_key(r), r).expect("put");
        }
        let last_record = records[records.len() - 1];
        let pack = f.home.path("cas/packs/p0.pack");
        let mut bytes = f.fs.read(&pack).expect("pack");
        bytes[10] ^= 0x01;
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        rewrite(&f, &pack, &bytes);
        f.fs.remove_file(&f.home.path("cas/packs/p0.end"))
            .expect("hint");
        assert_eq!(
            code(&cas.get_record(&record_key(last_record))),
            "cas.corrupt"
        );
        assert_eq!(
            code(&cas.put_record(&record_key(b"rec-c"), b"rec-c")),
            "cas.corrupt"
        );
        assert_eq!(f.fs.read(&pack).expect("pack"), bytes, "never cut");
        let report = cas.verify(true).expect("verify");
        assert_eq!(report.corrupt, vec!["pack:p0".to_string()]);
    }
}

#[test]
fn test_cas_first_format_header_still_read() {
    // A pack with the first header format: its header hashes only the nonce,
    // as a record frame does. It keeps its incarnation: entries match, and
    // appends carry the same nonce.
    let f = sim_fixture(3600);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    let (a, b) = (b"rec-a".as_slice(), b"rec-b".as_slice());
    cas.put_record(&record_key(a), a).expect("a");
    let pack = f.home.path("cas/packs/p0.pack");
    let mut bytes = f.fs.read(&pack).expect("pack");
    let old_hash = record_key(&bytes[68..PACK_HEADER_BYTES]);
    for (at, pair) in old_hash.as_bytes().chunks(2).enumerate() {
        let hex = std::str::from_utf8(pair).expect("hex");
        bytes[36 + at] = u8::from_str_radix(hex, 16).expect("hex byte");
    }
    rewrite(&f, &pack, &bytes);
    assert_eq!(cas.get_record(&record_key(a)).expect("a"), a);
    cas.put_record(&record_key(b), b).expect("b");
    let nonce = |r: &[u8]| {
        let line = String::from_utf8(f.fs.read(&index_path(&f, r)).expect("index")).expect("utf8");
        line.split_whitespace().nth(3).expect("nonce").to_string()
    };
    assert_eq!(nonce(a), nonce(b));
    assert!(cas.verify(true).expect("verify").ok());
}

#[test]
fn test_cas_io_error_is_not_corruption() {
    // An I/O error on the indexed frame range read is retried
    // once as a full read. If that fails too the read returns the I/O
    // error: never `cas.corrupt`, and the pack keeps its end hint, so it
    // still appends.
    // (range reads let through, range faults, full read faults, outcome)
    for (skips, range_faults, read_faults, want) in [
        // The frame read fails; the full read serves the record.
        (1, 1, 0, "ok"),
        // The header read and the frame read fail; the scan serves it.
        (0, 2, 0, "ok"),
        // The frame read and the full read fail: an I/O error.
        (1, 1, 1, "cas.pack_read"),
    ] {
        let what = format!("skips={skips} range={range_faults} read={read_faults}");
        let (fs, clock, faults, home) = counting_fixture();
        let host = Host {
            fs: &fs,
            clock: &clock,
            fp: &faults,
        };
        let cas = Cas::new(&home, &host);
        let (a, b) = (b"rec-a".as_slice(), b"rec-b".as_slice());
        cas.put_record(&record_key(a), a).expect("a");
        let hint = home.path("cas/packs/p0.end");
        fs.range_skips.store(skips, Ordering::SeqCst);
        fs.range_faults.store(range_faults, Ordering::SeqCst);
        fs.read_faults.store(read_faults, Ordering::SeqCst);
        assert_eq!(code(&cas.get_record(&record_key(a))), want, "{what}");
        for counter in [&fs.range_skips, &fs.range_faults, &fs.read_faults] {
            assert_eq!(
                counter.load(Ordering::SeqCst),
                0,
                "every fault fired: {what}"
            );
        }
        assert!(fs.read(&hint).is_ok(), "the hint stays: {what}");
        assert_eq!(cas.get_record(&record_key(a)).expect("a"), a, "{what}");
        cas.put_record(&record_key(b), b).expect("the pack appends");
        assert!(cas.verify(true).expect("verify").ok(), "{what}");
    }
}

#[test]
fn test_tree_entry_path_validation_and_cas_enforcement() {
    use xqua_cas::{TreeHash, validate_crate_entry_path, validate_tree_entry_path};

    for ok_path in [
        "tests/rolldown/errors/preserve_modules_dot_dot_name/..y.js",
        "..y.js",
        "src/a..b.rs",
        ".cargo_vcs_info.json",
        "dir/a:b",
    ] {
        assert!(validate_tree_entry_path(ok_path).is_ok(), "tree: {ok_path}");
        assert!(
            validate_crate_entry_path(ok_path).is_ok(),
            "crate: {ok_path}"
        );
    }

    for bad_tree_path in [
        "",
        "/abs",
        "dir/",
        "../escape",
        "a/../b",
        "./a",
        "a/./b",
        "a//b",
        "a\\b",
        "a\0b",
        "a\nb",
        "a\x1fb",
        "a\x7fb",
        "C:foo",
        "C:/foo",
    ] {
        assert!(
            validate_tree_entry_path(bad_tree_path).is_err(),
            "tree must reject {bad_tree_path:?}"
        );
        assert!(
            validate_crate_entry_path(bad_tree_path).is_err(),
            "crate must reject {bad_tree_path:?}"
        );
    }

    for bad_crate_path in [
        ".cargo-checksum.json",
        "x.",
        "x ",
        "...",
        "CON",
        "dir/com1.txt",
        "dir/NUL.rs",
    ] {
        assert!(
            validate_crate_entry_path(bad_crate_path).is_err(),
            "crate must reject {bad_crate_path:?}"
        );
    }

    let f = sim_fixture(3600);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    let blob = cas.put_blob(b"ok").expect("blob");

    // Valid manifest with `..y.js`, `a..b.rs`, `.cargo_vcs_info.json`, and `dir/a:b`.
    let good = canonical_json(&json!({
        "v": 1,
        "entries": [
            {"path": ".cargo_vcs_info.json", "kind": "file", "size": 2, "blob": blob.as_str(), "exec": false},
            {"path": "dir/a:b", "kind": "file", "size": 2, "blob": blob.as_str(), "exec": false},
            {"path": "src/a..b.rs", "kind": "file", "size": 2, "blob": blob.as_str(), "exec": false},
            {"path": "tests/rolldown/errors/preserve_modules_dot_dot_name/..y.js", "kind": "file", "size": 2, "blob": blob.as_str(), "exec": false},
        ]
    }))
    .expect("good manifest");
    let good_key = cas.put_tree(&good).expect("put good tree");
    assert_eq!(cas.get_tree(&good_key).expect("get good tree"), good);
    assert!(cas.verify(true).expect("verify good").ok());

    // Invalid entry paths are rejected before publishing or creating `.part` files.
    for bad_path in [
        "../escape",
        "./a",
        "a//b",
        "a\\b",
        "a\0b",
        "a\x07b",
        "C:foo",
    ] {
        let bad = canonical_json(&json!({
            "v": 1,
            "entries": [
                {"path": bad_path, "kind": "file", "size": 2, "blob": blob.as_str(), "exec": false}
            ]
        }))
        .expect("bad manifest");
        let err = cas.put_tree(&bad).expect_err(bad_path);
        assert_eq!(err.code, "cas.corrupt", "{bad_path}");
        assert_eq!(err.exit, 4, "{bad_path}");
        let key = tree_key(&bad);
        assert!(f.fs.metadata(&tree_path(&f.home, &key)).is_err());
    }
    assert!(
        f.fs.read_dir(&f.home.cas_tmp())
            .unwrap_or_default()
            .is_empty(),
        "put_tree must reject invalid manifests before creating .part files"
    );

    // Hash-valid tree on disk with an unsafe entry path is quarantined by get_tree and verify(true).
    let poisoned = canonical_json(&json!({
        "v": 1,
        "entries": [
            {"path": "../escape", "kind": "file", "size": 2, "blob": blob.as_str(), "exec": false}
        ]
    }))
    .expect("poisoned manifest");
    let poisoned_key_str = tree_key(&poisoned);
    let poisoned_key = TreeHash::parse(poisoned_key_str.clone()).expect("tree hash");
    let poisoned_path = tree_path(&f.home, &poisoned_key_str);
    f.fs.create_dir_all(poisoned_path.parent().expect("parent"))
        .expect("dir");
    f.fs.write_new(&poisoned_path, &poisoned, FileMode::Private)
        .expect("write poisoned");
    let err = cas.get_tree(&poisoned_key).expect_err("get poisoned");
    assert_eq!(err.code, "cas.corrupt");
    assert_eq!(err.exit, 4);
    assert!(f.fs.metadata(&poisoned_path).is_err(), "quarantined");

    f.fs.write_new(&poisoned_path, &poisoned, FileMode::Private)
        .expect("rewrite poisoned");
    let report = cas.verify(true).expect("verify");
    assert_eq!(report.corrupt, vec![format!("tree:{poisoned_key_str}")]);
    assert!(
        f.fs.metadata(&poisoned_path).is_err(),
        "quarantined by verify"
    );
}

#[test]
fn test_gc_marks_roots_and_trees_once_across_many_candidates() {
    let (fs, clock, faults, home) = counting_fixture();
    let mut cfg = fs
        .inner
        .create_writer(&home.path("config.toml"), FileMode::Private)
        .expect("cfg");
    cfg.write_all(b"[gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n")
        .expect("write cfg");
    drop(cfg);
    let host = Host {
        fs: &fs,
        clock: &clock,
        fp: &faults,
    };
    let cas = Cas::new(&home, &host);

    // 1 rooted tree referencing 20 live blobs.
    let mut entries = Vec::new();
    let mut live_blobs = Vec::new();
    for i in 0..20u32 {
        let payload = format!("live-blob-{i:04}");
        let key = cas.put_blob(payload.as_bytes()).expect("live blob");
        entries.push(json!({
            "path": format!("f{i:04}.txt"),
            "kind": "file",
            "size": payload.len(),
            "blob": key.as_str(),
            "exec": false,
        }));
        live_blobs.push(key);
    }
    let manifest = canonical_json(&json!({"v": 1, "entries": entries})).expect("manifest");
    let tree = cas.put_tree(&manifest).expect("put tree");
    cas.retain(
        &RootId::parse("live-tree").expect("root id"),
        &[tree.to_string()],
    )
    .expect("retain");

    // 200 unreachable blobs older than grace (grace_secs = 0).
    let mut dead_blobs = Vec::new();
    for i in 0..200u32 {
        let payload = format!("dead-blob-{i:04}");
        dead_blobs.push(cas.put_blob(payload.as_bytes()).expect("dead blob"));
    }

    // Seed an evidence frame in the journal referencing one extra live blob.
    let ev_blob = cas.put_blob(b"evidence-pinned").expect("ev blob");
    let journal = xqua_cas::journal::Journal::new(&home, &host);
    let mut drafted = false;
    let appended = journal
        .append(&mut |tail| {
            if drafted {
                return Ok(None);
            }
            drafted = true;
            let seq = tail.vs + 1;
            Ok(Some(xqua_cas::journal::Draft::evidence(
                "ev-1",
                json!({"id": "ev-1", "seq": seq, "prev": tail.vid, "body": {"blob": ev_blob.as_str()}}),
            )))
        })
        .expect("append evidence");
    xqua_cas::journal::commit(&fs, &appended).expect("commit evidence");

    fs.roots_read_dirs.store(0, Ordering::SeqCst);
    fs.tree_reads.store(0, Ordering::SeqCst);
    clock.advance_ms(1_000);

    let report = cas.gc(false).expect("gc");
    assert_eq!(report.removed.len(), 200, "all 200 dead blobs removed");
    assert_eq!(
        fs.roots_read_dirs.load(Ordering::SeqCst),
        1,
        "roots dir must be scanned once per gc(), not per candidate"
    );
    assert_eq!(
        fs.tree_reads.load(Ordering::SeqCst),
        1,
        "rooted tree manifest must be read once per gc(), not per candidate"
    );
    assert!(cas.get_tree(&tree).is_ok());
    for live in &live_blobs {
        assert!(cas.get_blob(live).is_ok());
    }
    assert!(cas.get_blob(&ev_blob).is_ok());
    for dead in &dead_blobs {
        assert!(cas.get_blob(dead).is_err());
    }
}

#[test]
fn test_retain_trees_verifies_blobs_and_lists_roots_without_json_suffix() {
    let f = sim_fixture(0);
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);

    let missing_tree = xqua_cas::TreeHash::parse(tree_key(b"absent")).expect("tree hash");
    let err = cas.get_tree(&missing_tree).expect_err("missing tree");
    assert_eq!(err.code, "cas.missing");

    let blob = cas.put_blob(b"overlay-data").expect("put blob");
    let manifest = canonical_json(&json!({
        "v": 1,
        "entries": [
            {"kind": "file", "path": "a.txt", "blob": blob.as_str(), "size": 12, "exec": false},
            {"kind": "symlink", "path": "link.txt", "target": "a.txt"},
        ]
    }))
    .expect("manifest");
    let tree = cas.put_tree(&manifest).expect("put tree");

    let r1 = RootId::parse("session-snap-s1-b").expect("r1");
    let r2 = RootId::parse("session-snap-s1-a").expect("r2");
    let r3 = RootId::parse("session-s1").expect("r3");
    cas.retain_trees(&r1, std::slice::from_ref(&tree))
        .expect("retain_trees r1");
    cas.retain_trees(&r2, &[tree.clone(), tree.clone()])
        .expect("retain_trees r2");
    cas.retain(&r3, &[]).expect("retain r3");

    assert!(f.fs.exists(&f.home.path("state/roots/session-snap-s1-a")));
    assert!(
        !f.fs
            .exists(&f.home.path("state/roots/session-snap-s1-a.json"))
    );

    let listed = cas
        .list_roots_with_prefix("session-snap-s1-")
        .expect("list_roots_with_prefix");
    assert_eq!(listed, vec![r2.clone(), r1.clone()]);

    {
        let guard = cas.lock_roots().expect("lock_roots");
        assert_eq!(
            guard
                .list_with_prefix("session-snap-s1-")
                .expect("guard list"),
            vec![r2.clone(), r1.clone()]
        );
        assert!(guard.release_if_exists(&r1).expect("release r1"));
        assert!(!guard.release_if_exists(&r1).expect("release r1 again"));
    }

    // Removing the referenced blob must cause retain_trees to fail closed with cas.root_missing.
    let bp = blob_path(&f.home, blob.as_str());
    f.fs.set_readonly(&bp, false).expect("rw");
    f.fs.remove_file(&bp).expect("remove blob");
    let r4 = RootId::parse("session-snap-s1-c").expect("r4");
    let err = cas
        .retain_trees(&r4, std::slice::from_ref(&tree))
        .expect_err("missing blob fails retain_trees");
    assert_eq!(err.code, "cas.root_missing");
    assert!(!cas.root_exists(&r4).expect("root not created"));
}
