//! The result store of one scheduler execution, counted at the
//! scheduler level. While the action lock (rank 28) is held, an
//! execution fsyncs once for its record (the pack), plus two for each new
//! output blob (the file and its directory); the record index is written
//! strictly after the pack fsync that covers its frame, and never fsynced.

use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    thread,
};

use xqua_build::{
    ActionSpec, Budget, Outcome, RelPath, RunRequest, Scheduler, Sink, Stream, default_env,
    resolve_tool,
};
use xqua_home::{Home, MapEnv};
use xqua_os::{
    DirEntry, FileMode, Fs, FsKind, Host, LockHandle, LockMode, Meta, NoFailpoints, RealClock,
    RealFs, try_lock_file,
};

struct NullSink;

impl Sink for NullSink {
    fn data(&mut self, _stream: Stream, _bytes: &[u8]) {}
}

/// One logged operation: `(op, path, action lock held)`.
type LogLine = (&'static str, PathBuf, bool);

/// Real files with an ordered log of fsyncs, renames, and writes; each entry
/// records whether an action lock was held at that moment, probed from a
/// fresh thread with no ranks.
struct LogFs {
    home: PathBuf,
    log: Mutex<Vec<LogLine>>,
}

impl LogFs {
    fn action_held(&self) -> bool {
        let actions = self.home.join("build/actions");
        thread::scope(|scope| {
            scope
                .spawn(|| {
                    fs::read_dir(&actions)
                        .into_iter()
                        .flatten()
                        .flatten()
                        .any(|e| {
                            let lock = e.path().join("lock");
                            lock.exists()
                                && try_lock_file(&lock, LockMode::Exclusive)
                                    .expect("action probe")
                                    .is_none()
                        })
                })
                .join()
                .expect("probe thread")
        })
    }

    fn note(&self, op: &'static str, p: &Path) {
        let held = self.action_held();
        self.log
            .lock()
            .expect("log")
            .push((op, p.to_path_buf(), held));
    }

    fn take(&self) -> Vec<LogLine> {
        std::mem::take(&mut *self.log.lock().expect("log"))
    }
}

impl Fs for LogFs {
    fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
        RealFs.read(p)
    }
    fn open_read(&self, p: &Path) -> io::Result<Box<dyn Read>> {
        RealFs.open_read(p)
    }
    fn read_range(&self, p: &Path, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        RealFs.read_range(p, offset, len)
    }
    fn read_dir(&self, p: &Path) -> io::Result<Vec<DirEntry>> {
        RealFs.read_dir(p)
    }
    fn metadata(&self, p: &Path) -> io::Result<Meta> {
        RealFs.metadata(p)
    }
    fn create_dir_all(&self, p: &Path) -> io::Result<()> {
        RealFs.create_dir_all(p)
    }
    fn write_new(&self, p: &Path, bytes: &[u8], mode: FileMode) -> io::Result<()> {
        RealFs.write_new(p, bytes, mode)
    }
    fn create_writer(&self, p: &Path, mode: FileMode) -> io::Result<Box<dyn Write>> {
        RealFs.create_writer(p, mode)
    }
    fn append(&self, p: &Path, bytes: &[u8]) -> io::Result<()> {
        self.note("append", p);
        RealFs.append(p, bytes)
    }
    fn sync_file(&self, p: &Path) -> io::Result<()> {
        self.note("sync_file", p);
        RealFs.sync_file(p)
    }
    fn sync_dir(&self, p: &Path) -> io::Result<()> {
        self.note("sync_dir", p);
        RealFs.sync_dir(p)
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.note("rename", to);
        RealFs.rename(from, to)
    }
    fn remove_file(&self, p: &Path) -> io::Result<()> {
        RealFs.remove_file(p)
    }
    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
        RealFs.hard_link(from, to)
    }
    fn set_readonly(&self, p: &Path, on: bool) -> io::Result<()> {
        RealFs.set_readonly(p, on)
    }
    fn fs_kind(&self, p: &Path) -> io::Result<FsKind> {
        RealFs.fs_kind(p)
    }
    fn canonicalize(&self, p: &Path) -> io::Result<PathBuf> {
        RealFs.canonicalize(p)
    }
    fn open_lock(&self, p: &Path) -> io::Result<Box<dyn LockHandle>> {
        RealFs.open_lock(p)
    }
    fn file_mode(&self, p: &Path) -> io::Result<Option<u32>> {
        RealFs.file_mode(p)
    }
    fn set_file_mode(&self, p: &Path, bits: u32) -> io::Result<()> {
        RealFs.set_file_mode(p, bits)
    }
}

fn spec(script: &str) -> ActionSpec {
    let env = default_env(&BTreeMap::new());
    let path = env.get("PATH").cloned().unwrap_or_default();
    ActionSpec {
        tool: resolve_tool("sh", &path).expect("sh resolves"),
        argv: vec!["sh".into(), "-c".into(), script.into()],
        cwd: RelPath::parse(".").unwrap(),
        inputs: BTreeMap::new(),
        env,
        host: "test-host".to_string(),
        target: "test-target".to_string(),
        outputs: Vec::new(),
    }
}

/// Execute `script` once through `fs` and return the record key and the log.
fn execute(dir: &Path, home: &Home, fs: &LogFs, script: &str) -> (String, Vec<LogLine>) {
    let (clock, fp) = (RealClock, NoFailpoints);
    let host = Host {
        fs,
        clock: &clock,
        fp: &fp,
    };
    let scheduler = Scheduler::new(
        home,
        &host,
        Budget {
            cpu: 1,
            mem_bytes: 4 * 1024 * 1024 * 1024,
            mem_per_job: 1024 * 1024 * 1024,
            output_bytes: 1024 * 1024,
        },
    );
    fs.take();
    let outcome = scheduler
        .execute(RunRequest {
            spec: spec(script),
            workdir: dir.to_path_buf(),
            session: "s".to_string(),
            checkout: "c".to_string(),
            no_cache: false,
            cancel: None,
            slot_wait: xqua_build::SlotWait::Deadline,
            base_env: Default::default(),
            scratch: None,
            inherit: Vec::new(),
            sandbox: None,
            sink: Box::new(NullSink),
            read_patch: xqua_os::ReadPatchMode::Auto,
            read_patch_allowed_ro: Vec::new(),
            read_patch_root: None,
            crate_reads: None,
            staged_snapshots: None,
            looks: None,
        })
        .expect("run");
    let Outcome::Executed(record) = outcome else {
        panic!("a new key must execute");
    };
    (record.key, fs.take())
}

fn fixture(tag: &str) -> (PathBuf, Home, LogFs) {
    let dir = xqua_test_support::scratch(tag);
    let home_dir = dir.join("home");
    fs::create_dir_all(&home_dir).expect("home dir");
    let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
    let host = Host::real();
    let home = Home::resolve(&env, &host).expect("resolve home");
    home.ensure(&host).expect("ensure home");
    let fs = LogFs {
        home: home_dir,
        log: Mutex::new(Vec::new()),
    };
    (dir, home, fs)
}

fn held_syncs(log: &[LogLine]) -> usize {
    log.iter()
        .filter(|(op, _, held)| op.starts_with("sync") && *held)
        .count()
}

#[test]
fn test_scheduler_store_fsyncs_under_action_lock() {
    let (dir, home, fs) = fixture("store-fsync");
    // Prime the store with the stdout blob `same\n` and the empty blob.
    execute(&dir, &home, &fs, "echo same");
    // A new stderr blob: its file and directory fsyncs plus the pack's.
    let (_, log) = execute(&dir, &home, &fs, "echo same; echo new-err >&2");
    assert_eq!(held_syncs(&log), 3, "new stderr blob: {log:#?}");
    // Both blobs present: only the pack fsync.
    let (_, log) = execute(&dir, &home, &fs, "echo same; echo new-err >&2; true");
    assert_eq!(held_syncs(&log), 1, "existing blobs: {log:#?}");
}

#[test]
fn test_scheduler_index_after_pack_fsync() {
    let (dir, home, fs) = fixture("store-order");
    let (key, log) = execute(&dir, &home, &fs, "echo order");
    let packs = home.path("cas/packs");
    let index = packs.join("index").join(&key[..2]).join(&key);
    let pos = |want: &dyn Fn(&LogLine) -> bool| log.iter().position(want);
    let append = pos(&|(op, p, _)| *op == "append" && p.starts_with(&packs))
        .unwrap_or_else(|| panic!("no pack append: {log:#?}"));
    let pack = log[append].1.clone();
    let synced = pos(&|(op, p, _)| *op == "sync_file" && *p == pack)
        .unwrap_or_else(|| panic!("no pack fsync: {log:#?}"));
    let indexed = pos(&|(op, p, _)| *op == "rename" && *p == index)
        .unwrap_or_else(|| panic!("no index write: {log:#?}"));
    assert!(append < synced, "{log:#?}");
    assert!(
        synced < indexed,
        "the index preceded the pack fsync: {log:#?}"
    );
    assert!(
        !log[indexed..]
            .iter()
            .any(|(op, p, _)| op.starts_with("sync")
                && (*p == index || p.starts_with(packs.join("index")))),
        "the index is never fsynced: {log:#?}"
    );
    assert!(log[indexed].2, "the index is written under the action lock");
}
