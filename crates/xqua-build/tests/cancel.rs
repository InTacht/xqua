//! Cancellation kills the whole process tree, including grandchildren, and
//! every finished or cancelled execution frees its job slot before storing
//! its result while still holding the action lock.

use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    thread,
    time::Duration,
};

use xqua_build::{
    ActionSpec, Budget, CancelToken, Outcome, ProcessOutcome, RelPath, RunRequest, Scheduler, Sink,
    Stream, default_env, resolve_tool,
};
use xqua_home::{Home, MapEnv};
use xqua_os::{
    DirEntry, FileMode, Fs, FsKind, Host, LockHandle, LockMode, Meta, NoFailpoints, RealClock,
    RealFs, try_lock_file, try_lock_with,
};

struct NullSink;

impl Sink for NullSink {
    fn data(&mut self, _stream: Stream, _bytes: &[u8]) {}
}

fn fixture(tag: &str) -> (PathBuf, Home) {
    let dir = xqua_test_support::scratch(tag);
    let home_dir = dir.join("home");
    fs::create_dir_all(&home_dir).expect("home dir");
    let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
    let host = Host::real();
    let home = Home::resolve(&env, &host).expect("resolve home");
    home.ensure(&host).expect("ensure home");
    (dir, home)
}

fn spec(argv: &[&str]) -> ActionSpec {
    let env = default_env(&BTreeMap::new());
    let path = env.get("PATH").cloned().unwrap_or_default();
    let tool = resolve_tool(argv[0], &path).expect("tool resolves");
    ActionSpec {
        tool,
        argv: argv.iter().map(|arg| arg.to_string()).collect(),
        cwd: RelPath::parse(".").unwrap(),
        inputs: BTreeMap::new(),
        env,
        host: "test-host".to_string(),
        target: "test-target".to_string(),
        outputs: Vec::new(),
    }
}

/// test_scheduler_cancel_tree: cancelling kills the direct child and its
/// grandchildren; the tick file stops growing.
#[test]
fn test_scheduler_cancel_tree() {
    let (dir, home) = fixture("cancel-tree");
    let ticks = dir.join("ticks.txt");
    let inner = "sh -c 'while true; do echo tick >> ticks.txt; sleep 0.05; done' & wait";
    let action = spec(&["sh", "-c", inner]);
    let host = Host::real();
    let scheduler = Scheduler::new(
        &home,
        &host,
        Budget {
            cpu: 2,
            mem_bytes: 4 * 1024 * 1024 * 1024,
            mem_per_job: 1024 * 1024 * 1024,
            output_bytes: 64 * 1024 * 1024,
        },
    );
    let token = CancelToken::new();
    let canceller = token.clone();
    let ticks_wait = ticks.clone();
    let handle = thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            if fs::metadata(&ticks_wait).map(|m| m.len()).unwrap_or(0) > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        canceller.cancel();
    });
    let outcome = scheduler
        .execute(RunRequest {
            spec: action,
            workdir: dir.clone(),
            session: "s".to_string(),
            checkout: "c".to_string(),
            no_cache: false,
            cancel: Some(token),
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
    handle.join().expect("canceller");
    match outcome {
        Outcome::Executed(record) => assert_eq!(record.outcome, ProcessOutcome::Cancelled),
        Outcome::Replayed(_) | Outcome::RemoteReplayed { .. } => {
            panic!("the first run must execute")
        }
    }
    let before = fs::read_to_string(&ticks)
        .unwrap_or_default()
        .lines()
        .count();
    assert!(before > 0, "the grandchild ran before cancellation");
    thread::sleep(Duration::from_millis(400));
    let after = fs::read_to_string(&ticks)
        .unwrap_or_default()
        .lines()
        .count();
    assert_eq!(
        after, before,
        "the grandchild kept running after cancellation"
    );
}

#[cfg(unix)]
#[test]
fn test_cancel_still_kills_within_100_ms() {
    let (dir, home) = fixture("cancel-fast");
    let host = Host::real();
    let budget = Budget {
        cpu: 1,
        mem_bytes: 4 * 1024 * 1024 * 1024,
        mem_per_job: 1024 * 1024 * 1024,
        output_bytes: 1024 * 1024,
    };
    let scheduler = Scheduler::new(&home, &host, budget);
    let fastest = (0..5)
        .map(|_| {
            let token = CancelToken::new();
            let canceller = token.clone();
            let handle = thread::spawn(move || {
                thread::sleep(Duration::from_millis(50));
                canceller.cancel();
                std::time::Instant::now()
            });
            let run = scheduler
                .run_ephemeral(xqua_build::EphemeralRequest {
                    program: spec(&["sleep"]).tool.tool_path,
                    argv: vec!["sleep".to_string(), "30".to_string()],
                    workdir: dir.clone(),
                    env: default_env(&BTreeMap::new()),
                    cancel: Some(token),
                    sink: Box::new(NullSink),
                    sandbox: None,
                    stdio: xqua_build::EphemeralStdio::PipedNullStdin,
                })
                .expect("run");
            assert_eq!(run.outcome, ProcessOutcome::Cancelled);
            let ended = std::time::Instant::now();
            ended.duration_since(handle.join().expect("canceller"))
        })
        .min()
        .expect("runs");
    assert!(fastest < Duration::from_millis(100), "{fastest:?}");
}

/// Real files; at the first write under `cas/` (the stdout blob, the first
/// store step after the group is reaped) a fresh thread, with no ranks held,
/// probes the job slot and the action lock and records which were free.
struct ProbeFs {
    home: PathBuf,
    probed: Mutex<Option<(bool, bool)>>,
}

impl ProbeFs {
    fn probe(&self, p: &Path) {
        if !p.starts_with(self.home.join("cas")) {
            return;
        }
        let mut probed = self.probed.lock().expect("probe");
        if probed.is_some() {
            return;
        }
        let slot = self.home.join("run/slots/0.lock");
        let actions = self.home.join("build/actions");
        *probed = Some(thread::scope(|scope| {
            scope
                .spawn(|| {
                    let slot_free = try_lock_with(&RealFs, &slot, LockMode::Exclusive)
                        .expect("slot probe")
                        .is_some();
                    let key = fs::read_dir(&actions)
                        .expect("actions")
                        .flatten()
                        .next()
                        .expect("one action")
                        .path();
                    let action_free = try_lock_file(&key.join("lock"), LockMode::Exclusive)
                        .expect("action probe")
                        .is_some();
                    (slot_free, action_free)
                })
                .join()
                .expect("probe thread")
        }));
    }
}

impl Fs for ProbeFs {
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
        self.probe(p);
        RealFs.write_new(p, bytes, mode)
    }
    fn create_writer(&self, p: &Path, mode: FileMode) -> io::Result<Box<dyn Write>> {
        self.probe(p);
        RealFs.create_writer(p, mode)
    }
    fn append(&self, p: &Path, bytes: &[u8]) -> io::Result<()> {
        self.probe(p);
        RealFs.append(p, bytes)
    }
    fn sync_file(&self, p: &Path) -> io::Result<()> {
        RealFs.sync_file(p)
    }
    fn sync_dir(&self, p: &Path) -> io::Result<()> {
        RealFs.sync_dir(p)
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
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

/// One single-slot execution through `ProbeFs`, cancelled after `cancel_ms`
/// when given. Returns the outcome and the (slot free, action free) probe.
fn probed_run(tag: &str, argv: &[&str], cancel_ms: Option<u64>) -> (ProcessOutcome, (bool, bool)) {
    let (dir, home) = fixture(tag);
    let fs = ProbeFs {
        home: dir.join("home"),
        probed: Mutex::new(None),
    };
    let (clock, fp) = (RealClock, NoFailpoints);
    let host = Host {
        fs: &fs,
        clock: &clock,
        fp: &fp,
    };
    let scheduler = Scheduler::new(
        &home,
        &host,
        Budget {
            cpu: 1,
            mem_bytes: 4 * 1024 * 1024 * 1024,
            mem_per_job: 1024 * 1024 * 1024,
            output_bytes: 1024 * 1024,
        },
    );
    let token = CancelToken::new();
    let canceller = cancel_ms.map(|ms| {
        let token = token.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(ms));
            token.cancel();
        })
    });
    let outcome = scheduler
        .execute(RunRequest {
            spec: spec(argv),
            workdir: dir.clone(),
            session: "s".to_string(),
            checkout: "c".to_string(),
            no_cache: false,
            cancel: Some(token),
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
    if let Some(handle) = canceller {
        handle.join().expect("canceller");
    }
    let record = match outcome {
        Outcome::Executed(record) => record,
        Outcome::Replayed(_) | Outcome::RemoteReplayed { .. } => {
            panic!("the first run must execute")
        }
    };
    let probed = fs
        .probed
        .lock()
        .expect("probe")
        .expect("the result was stored");
    (record.outcome, probed)
}

#[test]
fn test_scheduler_slot_released_before_store() {
    // An exited group frees its slot (35) before the result
    // blobs are stored; the action lock (28) is still held.
    let (outcome, (slot_free, action_free)) =
        probed_run("slot-store", &["sh", "-c", "echo out"], None);
    assert!(
        matches!(outcome, ProcessOutcome::Exited { .. }),
        "{outcome:?}"
    );
    assert!(slot_free, "the slot was held while storing the result");
    assert!(!action_free, "the action lock was free before the record");
}

#[test]
fn test_scheduler_cancel_slot_released_before_store() {
    // The same for a cancelled tree: its group is killed and reaped first.
    let (outcome, (slot_free, action_free)) =
        probed_run("slot-cancel", &["sh", "-c", "sleep 30 & wait"], Some(300));
    assert_eq!(outcome, ProcessOutcome::Cancelled);
    assert!(slot_free, "the slot was held while storing the result");
    assert!(!action_free, "the action lock was free before the record");
}
