//! Concurrency campaigns over the simulated locks plus real-filesystem
//! multi-thread lock-chain tests. Each campaign pauses one operation at a
//! chosen seam so the other operation provably interleaves there.

use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use xqua_cas::{
    Cas, RootId,
    hash::{blob_key, record_key},
};
use xqua_home::{Home, MapEnv};
use xqua_os::{
    Clock, DirEntry, Fs, FsKind, Host, LockHandle, LockMode, Meta, RealClock, RealFs, lock_with,
    try_lock_with,
};
use xqua_os_sim::{SimClock, SimFaults, SimFs};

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
        #[cfg(windows)]
        let raw_home = r"C:\xqua";
        #[cfg(not(windows))]
        let raw_home = "/xqua";
        let env = MapEnv::new().with_var("XQUA_HOME", raw_home);
        let home = Home::resolve(&env, &host).expect("resolve");
        home.ensure(&host).expect("ensure");
        home
    };
    {
        let mut writer = fs
            .create_writer(&home.path("config.toml"), xqua_os::FileMode::Private)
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

struct PauseState {
    paused: bool,
    released: bool,
}

type PauseShared = Arc<(Mutex<PauseState>, Condvar)>;

fn pause_state() -> PauseShared {
    Arc::new((
        Mutex::new(PauseState {
            paused: false,
            released: false,
        }),
        Condvar::new(),
    ))
}

fn wait_paused(shared: &PauseShared) {
    let (lock, condvar) = &**shared;
    let mut state = lock.lock().expect("pause");
    while !state.paused {
        state = condvar.wait(state).expect("pause wait");
    }
}

fn release_pause(shared: &PauseShared) {
    let (lock, condvar) = &**shared;
    let mut state = lock.lock().expect("pause");
    state.released = true;
    condvar.notify_all();
}

enum Pause {
    Append(PathBuf),
    Sync(PathBuf),
    AfterRename(PathBuf),
    ReadDir(PathBuf),
}

/// Delegates to `SimFs` and blocks once at the chosen seam.
struct HookFs<'a> {
    inner: &'a SimFs,
    pause: Pause,
    shared: PauseShared,
}

impl HookFs<'_> {
    fn hit(&self, kind: &str, path: &Path) {
        let matched = match &self.pause {
            Pause::Append(target) => kind == "append" && path == target,
            Pause::Sync(target) => kind == "sync_file" && path == target,
            Pause::AfterRename(target) => kind == "after_rename" && path == target,
            Pause::ReadDir(target) => kind == "read_dir" && path == target,
        };
        if !matched {
            return;
        }
        let (lock, condvar) = &*self.shared;
        let mut state = lock.lock().expect("pause");
        if state.paused {
            return;
        }
        state.paused = true;
        condvar.notify_all();
        while !state.released {
            state = condvar.wait(state).expect("pause wait");
        }
    }
}

impl Fs for HookFs<'_> {
    fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
        self.hit("read", p);
        self.inner.read(p)
    }
    fn open_read(&self, p: &Path) -> io::Result<Box<dyn Read>> {
        self.hit("open_read", p);
        self.inner.open_read(p)
    }
    fn read_dir(&self, p: &Path) -> io::Result<Vec<DirEntry>> {
        self.hit("read_dir", p);
        self.inner.read_dir(p)
    }
    fn metadata(&self, p: &Path) -> io::Result<Meta> {
        self.hit("metadata", p);
        self.inner.metadata(p)
    }
    fn create_dir_all(&self, p: &Path) -> io::Result<()> {
        self.hit("create_dir_all", p);
        self.inner.create_dir_all(p)
    }
    fn write_new(&self, p: &Path, bytes: &[u8], mode: xqua_os::FileMode) -> io::Result<()> {
        self.hit("write_new", p);
        self.inner.write_new(p, bytes, mode)
    }
    fn create_writer(&self, p: &Path, mode: xqua_os::FileMode) -> io::Result<Box<dyn Write>> {
        self.hit("create_writer", p);
        self.inner.create_writer(p, mode)
    }
    fn append(&self, p: &Path, bytes: &[u8]) -> io::Result<()> {
        self.hit("append", p);
        self.inner.append(p, bytes)
    }
    fn sync_file(&self, p: &Path) -> io::Result<()> {
        self.hit("sync_file", p);
        self.inner.sync_file(p)
    }
    fn sync_dir(&self, p: &Path) -> io::Result<()> {
        self.hit("sync_dir", p);
        self.inner.sync_dir(p)
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.inner.rename(from, to)?;
        self.hit("after_rename", to);
        Ok(())
    }
    fn remove_file(&self, p: &Path) -> io::Result<()> {
        self.hit("remove_file", p);
        self.inner.remove_file(p)
    }
    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.hit("hard_link", to);
        self.inner.hard_link(from, to)
    }
    fn set_readonly(&self, p: &Path, on: bool) -> io::Result<()> {
        self.hit("set_readonly", p);
        self.inner.set_readonly(p, on)
    }
    fn fs_kind(&self, p: &Path) -> io::Result<FsKind> {
        self.inner.fs_kind(p)
    }
    fn open_lock(&self, p: &Path) -> io::Result<Box<dyn LockHandle>> {
        self.inner.open_lock(p)
    }
}

#[test]
fn test_campaign_pack_append_vs_gc() {
    let f = sim_fixture(0);
    let setup = b"setup-record";
    let live = b"live-record";
    {
        let host = Host {
            fs: &f.fs,
            clock: &f.clock,
            fp: &f.faults,
        };
        Cas::new(&f.home, &host)
            .put_record(&record_key(setup), setup)
            .expect("setup record");
    }
    let shared = pause_state();
    let hook = HookFs {
        inner: &f.fs,
        pause: Pause::Append(f.home.path("cas/packs/p0.pack")),
        shared: Arc::clone(&shared),
    };
    let hook_ref = &hook;
    let fs_ref = &f.fs;
    let home = &f.home;
    let clock = &f.clock;
    let faults = &f.faults;
    std::thread::scope(|scope| {
        let append = scope.spawn(move || {
            let host = Host {
                fs: hook_ref,
                clock,
                fp: faults,
            };
            Cas::new(home, &host)
                .put_record(&record_key(live), live)
                .expect("append");
        });
        wait_paused(&shared);
        // The appender holds the pack lock, so GC must skip the busy pack.
        let report = {
            let host = Host {
                fs: fs_ref,
                clock,
                fp: faults,
            };
            Cas::new(home, &host).gc(false).expect("gc")
        };
        assert!(
            !report.removed.iter().any(|entry| entry.contains("pack:p0")),
            "GC must not trash a pack while it is being appended: {report:?}"
        );
        release_pause(&shared);
        append.join().expect("append thread");
    });
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    assert_eq!(cas.get_record(&record_key(setup)).expect("setup"), setup);
    assert_eq!(cas.get_record(&record_key(live)).expect("live"), live);
}

/// The pack lock (rank 60) covers only the append. A writer
/// paused at its pack fsync no longer holds the lock, so a second writer
/// appends meanwhile and both records read back.
#[test]
fn test_campaign_pack_fsync_outside_lock() {
    let f = sim_fixture(3600);
    let first = b"first-record";
    let second = b"second-record";
    let shared = pause_state();
    let hook = HookFs {
        inner: &f.fs,
        pause: Pause::Sync(f.home.path("cas/packs/p0.pack")),
        shared: Arc::clone(&shared),
    };
    let hook_ref = &hook;
    let fs_ref = &f.fs;
    let home = &f.home;
    let clock = &f.clock;
    let faults = &f.faults;
    std::thread::scope(|scope| {
        let paused = scope.spawn(move || {
            let host = Host {
                fs: hook_ref,
                clock,
                fp: faults,
            };
            Cas::new(home, &host)
                .put_record(&record_key(first), first)
                .expect("first append");
        });
        wait_paused(&shared);
        let free = try_lock_with(fs_ref, &home.path("cas/packs/p0.lock"), LockMode::Exclusive)
            .expect("try")
            .is_some();
        if !free {
            release_pause(&shared);
        }
        assert!(free, "the pack lock is held across the fsync");
        let host = Host {
            fs: fs_ref,
            clock,
            fp: faults,
        };
        Cas::new(home, &host)
            .put_record(&record_key(second), second)
            .expect("second append while the first fsyncs");
        release_pause(&shared);
        paused.join().expect("first thread");
    });
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    assert_eq!(cas.get_record(&record_key(first)).expect("first"), first);
    assert_eq!(cas.get_record(&record_key(second)).expect("second"), second);
    assert!(cas.verify(true).expect("verify").ok());
}

/// A reader that finds an unindexed frame by scanning (its writer
/// may not have fsynced yet) fsyncs the pack before it repairs the index or
/// returns the record, so nothing can act on a record a power loss drops.
#[test]
fn test_campaign_scan_syncs_before_serving() {
    let f = sim_fixture(3600);
    let payload = b"scanned-record";
    let key = record_key(payload);
    let index = f
        .home
        .path(format!("cas/packs/index/{}/{}", &key[0..2], key));
    {
        let host = Host {
            fs: &f.fs,
            clock: &f.clock,
            fp: &f.faults,
        };
        Cas::new(&f.home, &host)
            .put_record(&key, payload)
            .expect("record");
    }
    f.fs.remove_file(&index).expect("drop index");
    let shared = pause_state();
    let hook = HookFs {
        inner: &f.fs,
        pause: Pause::Sync(f.home.path("cas/packs/p0.pack")),
        shared: Arc::clone(&shared),
    };
    let (hook_ref, home, clock, faults) = (&hook, &f.home, &f.clock, &f.faults);
    let synced = std::thread::scope(|scope| {
        let reader = scope.spawn(move || {
            let host = Host {
                fs: hook_ref,
                clock,
                fp: faults,
            };
            Cas::new(home, &host).get_record(&key)
        });
        let paused = loop {
            if shared.0.lock().expect("pause").paused {
                break true;
            }
            if reader.is_finished() {
                break false;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        if paused {
            assert!(
                !f.fs.exists(&index),
                "the index was repaired before the fsync"
            );
        }
        release_pause(&shared);
        let found = reader.join().expect("reader").expect("found");
        assert_eq!(found, payload);
        paused
    });
    assert!(synced, "the scan served a record without an fsync");
}

#[test]
fn test_campaign_root_registration_vs_sweep() {
    let f = sim_fixture(0);
    let payload = b"unrooted-blob";
    let key = blob_key(payload);
    {
        let host = Host {
            fs: &f.fs,
            clock: &f.clock,
            fp: &f.faults,
        };
        Cas::new(&f.home, &host).put_blob(payload).expect("blob");
    }
    let shared = pause_state();
    let hook = HookFs {
        inner: &f.fs,
        pause: Pause::ReadDir(f.home.path("state/roots")),
        shared: Arc::clone(&shared),
    };
    let hook_ref = &hook;
    let fs_ref = &f.fs;
    let home = &f.home;
    let clock = &f.clock;
    let faults = &f.faults;
    std::thread::scope(|scope| {
        let gc = scope.spawn(move || {
            let host = Host {
                fs: hook_ref,
                clock,
                fp: faults,
            };
            let _ = Cas::new(home, &host).gc(false).expect("gc");
        });
        wait_paused(&shared);
        let done = Arc::new(AtomicBool::new(false));
        let done_flag = Arc::clone(&done);
        let root = RootId::retained(&key);
        let retain_key = key.clone();
        let retain = scope.spawn(move || {
            let host = Host {
                fs: fs_ref,
                clock,
                fp: faults,
            };
            let result = Cas::new(home, &host).retain(&root, &[retain_key]);
            done_flag.store(true, Ordering::Release);
            result
        });
        // The roots lock is held exclusive by the sweep, so registration blocks.
        std::thread::sleep(Duration::from_millis(30));
        assert!(
            !done.load(Ordering::Acquire),
            "root registration must not interleave with a running sweep"
        );
        release_pause(&shared);
        gc.join().expect("gc thread");
        let result = retain.join().expect("retain thread");
        // The key was already unreachable when the sweep began, so the late
        // registration reports the missing key rather than claiming success.
        assert_eq!(
            result.expect_err("late root must not succeed").code,
            "cas.root_missing"
        );
    });
    assert!(
        f.fs.metadata(&blob_path(&f.home, &key)).is_err(),
        "the unrooted blob was swept"
    );
}

#[test]
fn test_campaign_blob_publish_vs_gc() {
    let f = sim_fixture(0);
    let payload = b"publishing-blob";
    let key = blob_key(payload);
    let shared = pause_state();
    let hook = HookFs {
        inner: &f.fs,
        pause: Pause::AfterRename(blob_path(&f.home, &key)),
        shared: Arc::clone(&shared),
    };
    let hook_ref = &hook;
    let fs_ref = &f.fs;
    let home = &f.home;
    let clock = &f.clock;
    let faults = &f.faults;
    std::thread::scope(|scope| {
        let publish = scope.spawn(move || {
            let host = Host {
                fs: hook_ref,
                clock,
                fp: faults,
            };
            Cas::new(home, &host).put_blob(payload).expect("publish");
        });
        wait_paused(&shared);
        // The publisher still holds the shared hash lock after its rename.
        let report = {
            let host = Host {
                fs: fs_ref,
                clock,
                fp: faults,
            };
            Cas::new(home, &host).gc(false).expect("gc")
        };
        assert!(
            !report
                .removed
                .iter()
                .any(|entry| entry.contains(key.as_str())),
            "GC must not trash a blob whose publish still holds the hash lock: {report:?}"
        );
        release_pause(&shared);
        publish.join().expect("publish thread");
    });
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    assert_eq!(
        cas.get_blob(&xqua_cas::BlobKey::parse(key.clone()).expect("key"))
            .expect("readable"),
        payload
    );
}

fn real_scratch(tag: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    let dir = base.join("xqua-cas-concurrency").join(format!(
        "{}-{}-{}",
        tag,
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

/// True when `path`'s lock is contended from another thread right now.
fn contended(fs: &RealFs, path: &Path, mode: LockMode) -> bool {
    let fs = *fs;
    let path = path.to_path_buf();
    std::thread::scope(|scope| {
        scope
            .spawn(move || try_lock_with(&fs, &path, mode).expect("try").is_none())
            .join()
            .expect("join")
    })
}

#[test]
fn test_chain_gc_locks_real_fs() {
    let dir = real_scratch("gc-chain");
    let fs = RealFs;
    let clock = RealClock;
    let deadline = Some(clock.mono_ns() + 5_000_000_000);
    let roots = dir.join("state/roots.lock");
    let roots_publish = dir.join("state/roots-publish.lock");
    let gc = dir.join("cas/gc.lock");
    let key = "cd".repeat(32);
    let hash = dir.join("cas/locks").join(&key[0..2]).join(&key);
    let pack = dir.join("cas/packs/p0.lock");
    let roots_lock =
        lock_with(&fs, &roots, LockMode::Exclusive, deadline, &clock).expect("rank 20x");
    let roots_publish_lock =
        lock_with(&fs, &roots_publish, LockMode::Exclusive, deadline, &clock).expect("rank 29x");
    let gc_lock = lock_with(&fs, &gc, LockMode::Exclusive, deadline, &clock).expect("rank 30x");
    let hash_lock = lock_with(&fs, &hash, LockMode::Exclusive, deadline, &clock).expect("rank 50");
    let pack_lock = lock_with(&fs, &pack, LockMode::Exclusive, deadline, &clock).expect("rank 60");
    assert!(contended(&fs, &roots_publish, LockMode::Shared));
    assert!(contended(&fs, &pack, LockMode::Exclusive));
    drop(pack_lock);
    drop(hash_lock);
    drop(gc_lock);
    drop(roots_publish_lock);
    drop(roots_lock);
    assert!(!contended(&fs, &roots_publish, LockMode::Shared));
    assert!(!contended(&fs, &pack, LockMode::Exclusive));
}

#[test]
fn test_chain_registry_and_root_real_fs() {
    let dir = real_scratch("registry-chain");
    let fs = RealFs;
    let clock = RealClock;
    let deadline = Some(clock.mono_ns() + 5_000_000_000);
    let roots = dir.join("state/roots.lock");
    let registry = dir.join("state/registry.lock");
    let roots_lock =
        lock_with(&fs, &roots, LockMode::Exclusive, deadline, &clock).expect("rank 20");
    let registry_lock =
        lock_with(&fs, &registry, LockMode::Exclusive, deadline, &clock).expect("rank 25");
    assert!(contended(&fs, &registry, LockMode::Exclusive));
    drop(registry_lock);
    drop(roots_lock);
}

#[test]
fn test_chain_migrate_lock_real_fs() {
    let dir = real_scratch("migrate-chain");
    let fs = RealFs;
    let clock = RealClock;
    let deadline = Some(clock.mono_ns() + 5_000_000_000);
    let path = dir.join(".migrate.lock");
    let held = lock_with(&fs, &path, LockMode::Exclusive, deadline, &clock).expect("rank 10");
    assert!(contended(&fs, &path, LockMode::Exclusive));
    drop(held);
    assert!(!contended(&fs, &path, LockMode::Exclusive));
}

#[test]
fn test_chain_hash_lock_real_fs() {
    let dir = real_scratch("hash-chain");
    let fs = RealFs;
    let clock = RealClock;
    let deadline = Some(clock.mono_ns() + 5_000_000_000);
    let key = "ef".repeat(32);
    let path = dir.join("cas/locks").join(&key[0..2]).join(&key);
    let first = lock_with(&fs, &path, LockMode::Shared, deadline, &clock).expect("shared 1");
    let second = lock_with(&fs, &path, LockMode::Shared, deadline, &clock).expect("shared 2");
    assert!(
        contended(&fs, &path, LockMode::Exclusive),
        "a shared holder blocks an exclusive try"
    );
    drop(first);
    drop(second);
    assert!(!contended(&fs, &path, LockMode::Exclusive));
}

/// `--lock-timeout` bounds each wait: a record append whose home deadline
/// expired long ago (deep into a long engine run) still waits out a peer's
/// pack lock, because every CAS wait renews the deadline from the timeout.
#[test]
fn test_cas_wait_renews_lock_deadline() {
    let dir = real_scratch("renew-deadline");
    let fs = RealFs;
    let clock = RealClock;
    let faults = SimFaults::new();
    let host = Host {
        fs: &fs,
        clock: &clock,
        fp: &faults,
    };
    let env = MapEnv::new().with_var("XQUA_HOME", dir.join("home").to_str().expect("utf-8"));
    let home = Home::resolve(&env, &host)
        .expect("resolve")
        .with_lock_deadline(Some(0))
        .with_lock_timeout(Some(30_000_000_000));
    home.ensure_with(&host, Some(clock.mono_ns() + 30_000_000_000), None)
        .expect("ensure");
    let cas = Cas::new(&home, &host);
    let pack = home.path("cas/packs/p0.lock");
    let held = Arc::new(AtomicBool::new(false));
    let holder = {
        let held = Arc::clone(&held);
        std::thread::spawn(move || {
            let fs = RealFs;
            let lock = try_lock_with(&fs, &pack, LockMode::Exclusive)
                .expect("try")
                .expect("p0 is free");
            held.store(true, Ordering::Release);
            std::thread::sleep(Duration::from_millis(300));
            drop(lock);
        })
    };
    while !held.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(5));
    }
    let key = record_key(b"payload");
    let result = cas.put_record(&key, b"payload");
    holder.join().expect("holder");
    result.expect("the wait renews its deadline");
    assert_eq!(cas.get_record(&key).expect("record"), b"payload");
}

#[test]
fn test_campaign_evidence_append_vs_gc() {
    let f = sim_fixture(0);
    let payload = b"evidence-raced-blob";
    let key = blob_key(payload);
    {
        let host = Host {
            fs: &f.fs,
            clock: &f.clock,
            fp: &f.faults,
        };
        Cas::new(&f.home, &host).put_blob(payload).expect("blob");
    }
    let shared = pause_state();
    // Pause right after mark_initial() finishes, when GC starts listing blobs.
    let hook = HookFs {
        inner: &f.fs,
        pause: Pause::ReadDir(f.home.path("cas/blobs")),
        shared: Arc::clone(&shared),
    };
    let hook_ref = &hook;
    let fs_ref = &f.fs;
    let home = &f.home;
    let clock = &f.clock;
    let faults = &f.faults;
    std::thread::scope(|scope| {
        let gc = scope.spawn(move || {
            let host = Host {
                fs: hook_ref,
                clock,
                fp: faults,
            };
            Cas::new(home, &host).gc(false).expect("gc")
        });
        wait_paused(&shared);
        // Append a durable evidence frame referencing `key` while GC holds rank 20/29/30.
        let host = Host {
            fs: fs_ref,
            clock,
            fp: faults,
        };
        let journal = xqua_cas::journal::Journal::new(home, &host);
        let mut drafted = false;
        let appended = journal
            .append(&mut |tail| {
                if drafted {
                    return Ok(None);
                }
                drafted = true;
                let seq = tail.vs + 1;
                Ok(Some(xqua_cas::journal::Draft::evidence(
                    "ev-race",
                    serde_json::json!({
                        "id": "ev-race",
                        "seq": seq,
                        "prev": tail.vid,
                        "body": {"blob": key.as_str()}
                    }),
                )))
            })
            .expect("append evidence");
        xqua_cas::journal::commit(fs_ref, &appended).expect("commit evidence");
        release_pause(&shared);
        let report = gc.join().expect("gc thread");
        assert!(
            !report.removed.iter().any(|e| e.contains(key.as_str())),
            "GC must retain a blob whose evidence frame appended mid-sweep: {report:?}"
        );
    });
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    assert_eq!(
        cas.get_blob(&xqua_cas::BlobKey::parse(key).expect("key"))
            .expect("blob kept"),
        payload
    );
}

#[test]
fn test_concurrent_same_blob_publish_real_fs() {
    let dir = real_scratch("concurrent-publish");
    let fs = RealFs;
    let clock = RealClock;
    let faults = SimFaults::new();
    let home = {
        let host = Host {
            fs: &fs,
            clock: &clock,
            fp: &faults,
        };
        let env = MapEnv::new().with_var("XQUA_HOME", dir.join("home").to_str().expect("utf-8"));
        let home = Home::resolve(&env, &host).expect("resolve");
        home.ensure(&host).expect("ensure");
        home
    };

    let payload = b"shared-apache-mit-license-payload".repeat(64);
    let expected_blob_key = blob_key(&payload);
    let tree_manifest = format!(
        r#"{{"entries":[{{"blob":"{expected_blob_key}","exec":false,"path":"LICENSE"}},{{"blob":"{expected_blob_key}","exec":false,"path":"README.md"}}],"v":1}}"#
    );

    let barrier = std::sync::Barrier::new(16);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(16);
        for idx in 0..16usize {
            let home_ref = &home;
            let payload_ref = &payload[..];
            let manifest_ref = &tree_manifest;
            let expected_ref = &expected_blob_key;
            let barrier_ref = &barrier;
            handles.push(scope.spawn(move || {
                let host = Host::real();
                let cas = Cas::new(home_ref, &host);
                barrier_ref.wait();
                let mut cursor = io::Cursor::new(payload_ref);
                let streamed = cas.put_blob_stream(&mut cursor).expect("stream publish");
                assert_eq!(streamed.as_str(), expected_ref);
                let direct = cas.put_blob(payload_ref).expect("direct publish");
                assert_eq!(direct.as_str(), expected_ref);
                if idx % 2 == 0 {
                    cas.put_tree(manifest_ref.as_bytes()).expect("tree publish");
                }
            }));
        }
        for handle in handles {
            handle.join().expect("worker joined");
        }
    });

    let host = Host::real();
    let cas = Cas::new(&home, &host);
    let parsed_blob = xqua_cas::BlobKey::parse(expected_blob_key.clone()).expect("blob key");
    assert_eq!(cas.get_blob(&parsed_blob).expect("read blob"), payload);
    let expected_tree = cas.put_tree(tree_manifest.as_bytes()).expect("tree key");
    assert_eq!(
        cas.get_tree(&expected_tree).expect("read tree"),
        tree_manifest.as_bytes()
    );
    let stored_path = blob_path(&home, &expected_blob_key);
    assert!(
        std::fs::metadata(&stored_path)
            .expect("blob meta")
            .permissions()
            .readonly()
    );
    let tmp_entries: Vec<_> = std::fs::read_dir(home.cas_tmp())
        .expect("read cas/tmp")
        .collect();
    assert!(tmp_entries.is_empty(), "stray .part files in cas/tmp");
    let _ = fs.remove_dir_all(&dir);
}

struct RenameRaceFs<'a> {
    inner: &'a SimFs,
    target: PathBuf,
    peer_bytes: Vec<u8>,
    error_kind: io::ErrorKind,
    injected: AtomicBool,
}

impl RenameRaceFs<'_> {
    fn inject_peer_once(&self, to: &Path) -> Option<io::Error> {
        if to == self.target && !self.injected.swap(true, Ordering::SeqCst) {
            if let Some(parent) = to.parent() {
                self.inner.create_dir_all(parent).expect("peer parent");
            }
            if self.inner.metadata(to).is_err() {
                self.inner
                    .write_new(to, &self.peer_bytes, xqua_os::FileMode::Private)
                    .expect("peer write");
                self.inner.set_readonly(to, true).expect("peer readonly");
            }
            return Some(io::Error::new(self.error_kind, "injected peer rename race"));
        }
        None
    }
}

impl Fs for RenameRaceFs<'_> {
    fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
        self.inner.read(p)
    }
    fn open_read(&self, p: &Path) -> io::Result<Box<dyn Read>> {
        self.inner.open_read(p)
    }
    fn read_dir(&self, p: &Path) -> io::Result<Vec<DirEntry>> {
        self.inner.read_dir(p)
    }
    fn metadata(&self, p: &Path) -> io::Result<Meta> {
        self.inner.metadata(p)
    }
    fn create_dir_all(&self, p: &Path) -> io::Result<()> {
        self.inner.create_dir_all(p)
    }
    fn write_new(&self, p: &Path, bytes: &[u8], mode: xqua_os::FileMode) -> io::Result<()> {
        self.inner.write_new(p, bytes, mode)
    }
    fn create_writer(&self, p: &Path, mode: xqua_os::FileMode) -> io::Result<Box<dyn Write>> {
        self.inner.create_writer(p, mode)
    }
    fn append(&self, p: &Path, bytes: &[u8]) -> io::Result<()> {
        self.inner.append(p, bytes)
    }
    fn sync_file(&self, p: &Path) -> io::Result<()> {
        self.inner.sync_file(p)
    }
    fn sync_dir(&self, p: &Path) -> io::Result<()> {
        self.inner.sync_dir(p)
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        if let Some(err) = self.inject_peer_once(to) {
            return Err(err);
        }
        self.inner.rename(from, to)
    }
    fn remove_file(&self, p: &Path) -> io::Result<()> {
        self.inner.remove_file(p)
    }
    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.inner.hard_link(from, to)
    }
    fn set_readonly(&self, p: &Path, on: bool) -> io::Result<()> {
        self.inner.set_readonly(p, on)
    }
    fn fs_kind(&self, p: &Path) -> io::Result<FsKind> {
        self.inner.fs_kind(p)
    }
    fn open_lock(&self, p: &Path) -> io::Result<Box<dyn LockHandle>> {
        self.inner.open_lock(p)
    }
}

#[test]
fn test_publish_rename_permission_denied_dedups_verified_existing() {
    for error_kind in [
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::AlreadyExists,
    ] {
        let f = sim_fixture(0);
        let payload = b"concurrent-identical-blob";
        let key = blob_key(payload);
        let race_fs = RenameRaceFs {
            inner: &f.fs,
            target: blob_path(&f.home, &key),
            peer_bytes: payload.to_vec(),
            error_kind,
            injected: AtomicBool::new(false),
        };
        let host = Host {
            fs: &race_fs,
            clock: &f.clock,
            fp: &f.faults,
        };
        let cas = Cas::new(&f.home, &host);
        let mut cursor = io::Cursor::new(&payload[..]);
        let stored = cas
            .put_blob_stream(&mut cursor)
            .expect("verified peer dedup succeeds");
        assert_eq!(stored.as_str(), key);
        assert!(race_fs.injected.load(Ordering::SeqCst));
        assert!(
            f.fs.read_dir(&f.home.cas_tmp())
                .expect("cas/tmp")
                .is_empty(),
            "temp .part must be cleaned after dedup"
        );
        assert_eq!(cas.get_blob(&stored).expect("read verified blob"), payload);
    }
}

#[test]
fn test_publish_rename_permission_denied_quarantines_corrupt_existing() {
    let f = sim_fixture(0);
    let payload = b"valid-blob-content";
    let key = blob_key(payload);
    let race_fs = RenameRaceFs {
        inner: &f.fs,
        target: blob_path(&f.home, &key),
        peer_bytes: b"corrupt-blob-content".to_vec(),
        error_kind: io::ErrorKind::PermissionDenied,
        injected: AtomicBool::new(false),
    };
    let host = Host {
        fs: &race_fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = Cas::new(&f.home, &host);
    let mut cursor = io::Cursor::new(&payload[..]);
    let err = cas
        .put_blob_stream(&mut cursor)
        .expect_err("corrupt peer file must fail closed");
    assert_eq!(err.code, "cas.corrupt");
    assert!(f.fs.metadata(&blob_path(&f.home, &key)).is_err());
    assert!(
        !f.fs
            .read_dir(&f.home.path("state/quarantine"))
            .expect("quarantine dir")
            .is_empty()
    );
    assert!(
        f.fs.read_dir(&f.home.cas_tmp())
            .expect("cas/tmp")
            .is_empty(),
        "temp .part must be cleaned even on cas.corrupt"
    );
}
