//! `SlotWait::UntilCancelled`: a worker waits for a job slot with no deadline,
//! past the old 120 s `lock.timeout`, and ends only on its cancel token,
//! starting no process and writing no result.

use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

use xqua_build::{
    ActionSpec, Budget, CancelToken, RUN_CANCELLED, RelPath, RunRequest, Scheduler, Sink, SlotWait,
    Stream, default_env, load_result, resolve_tool,
};
use xqua_cas::Cas;
use xqua_home::{Home, MapEnv};
use xqua_os::{Host, LockMode, NoFailpoints, RealFs, try_lock_with};
use xqua_os_sim::SimClock;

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

fn one_slot() -> Budget {
    Budget {
        cpu: 1,
        mem_bytes: 4 * 1024 * 1024 * 1024,
        mem_per_job: 1024 * 1024 * 1024,
        output_bytes: 1024 * 1024,
    }
}

fn spec(marker: &std::path::Path) -> ActionSpec {
    let env = default_env(&BTreeMap::new());
    let path = env.get("PATH").cloned().unwrap_or_default();
    let tool = resolve_tool("sh", &path).expect("sh resolves");
    let script = format!("echo ran > '{}'", marker.to_string_lossy());
    ActionSpec {
        tool,
        argv: vec!["sh".to_string(), "-c".to_string(), script],
        cwd: RelPath::parse(".").unwrap(),
        inputs: BTreeMap::new(),
        env,
        host: "test-host".to_string(),
        target: "test-target".to_string(),
        outputs: Vec::new(),
    }
}

#[test]
fn test_slot_wait_until_cancelled() {
    let (dir, home) = fixture("slot-wait-until-cancelled");
    let slot_path = home.path("run/slots").join("0.lock");
    // Another thread holds the only slot, so its rank never mixes with the
    // requester's tracker.
    let (held_tx, held_rx) = mpsc::channel();
    let (free_tx, free_rx) = mpsc::channel::<()>();
    let holder = {
        let slot_path = slot_path.clone();
        thread::spawn(move || {
            let fs = RealFs;
            let handle = try_lock_with(&fs, &slot_path, LockMode::Exclusive)
                .expect("slot lock")
                .expect("slot is free");
            held_tx.send(()).expect("held");
            let _ = free_rx.recv();
            drop(handle);
        })
    };
    held_rx.recv().expect("slot held");

    let clock = SimClock::new();
    let fs = RealFs;
    let fp = NoFailpoints;
    let host = Host {
        fs: &fs,
        clock: &clock,
        fp: &fp,
    };
    let marker = dir.join("ran.txt");
    let action = spec(&marker);
    let scheduler = Scheduler::new(&home, &host, one_slot());
    let key = scheduler.key(&action).expect("key").key;
    let token = CancelToken::new();
    let finished = Arc::new(AtomicBool::new(false));
    let result = thread::scope(|scope| {
        let canceller = token.clone();
        let observed = Arc::clone(&finished);
        let clock = &clock;
        scope.spawn(move || {
            // Far past the old 120 s deadline on the scheduler's clock.
            thread::sleep(Duration::from_millis(100));
            clock.advance_ms(10 * 60 * 1000);
            thread::sleep(Duration::from_millis(200));
            assert!(
                !observed.load(Ordering::SeqCst),
                "the wait must outlive the old deadline"
            );
            canceller.cancel();
        });
        let result = scheduler.execute(RunRequest {
            spec: action,
            workdir: dir.clone(),
            session: "s".to_string(),
            checkout: "c".to_string(),
            no_cache: true,
            cancel: Some(token.clone()),
            slot_wait: SlotWait::UntilCancelled,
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
        });
        finished.store(true, Ordering::SeqCst);
        result
    });
    let error = match result {
        Ok(_) => panic!("a cancelled slot wait must not run"),
        Err(error) => error,
    };
    assert_eq!(error.code, RUN_CANCELLED);
    assert!(!marker.exists(), "no process started");
    let real = Host::real();
    let cas = Cas::new(&home, &real);
    assert!(
        load_result(&cas, &key).expect("load").is_none(),
        "no result"
    );
    assert!(
        !home
            .path("build/actions")
            .join(&key)
            .join("running")
            .exists(),
        "the running marker is removed"
    );
    free_tx.send(()).expect("free");
    holder.join().expect("holder");
}

#[test]
fn test_slot_wait_until_cancelled_needs_token() {
    let (dir, home) = fixture("slot-wait-needs-token");
    let host = Host::real();
    let scheduler = Scheduler::new(&home, &host, one_slot());
    let error = match scheduler.execute(RunRequest {
        spec: spec(&dir.join("never.txt")),
        workdir: dir.clone(),
        session: "s".to_string(),
        checkout: "c".to_string(),
        no_cache: true,
        cancel: None,
        slot_wait: SlotWait::UntilCancelled,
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
    }) {
        Ok(_) => panic!("an untimed wait without a token is refused"),
        Err(error) => error,
    };
    assert_eq!(error.code, "scheduler.slot_wait");
}

/// `--lock-timeout` bounds each wait, not the whole command: a scheduler
/// whose home deadline expired long ago (a long engine run, many actions in)
/// still waits for a busy action lock instead of failing `lock.timeout`.
#[test]
fn test_execute_renews_lock_deadline() {
    let (dir, home) = fixture("execute-renews-deadline");
    let home = home
        .with_lock_deadline(Some(0))
        .with_lock_timeout(Some(30 * 1_000_000_000));
    let host = Host::real();
    let marker = dir.join("ran.txt");
    let action = spec(&marker);
    let scheduler = Scheduler::new(&home, &host, one_slot());
    let key = scheduler.key(&action).expect("key").key;
    let lock_path = home.path("build/actions").join(&key).join("lock");
    fs::create_dir_all(lock_path.parent().unwrap()).expect("action dir");
    let (held_tx, held_rx) = mpsc::channel();
    let holder = thread::spawn(move || {
        let fs = RealFs;
        let handle = try_lock_with(&fs, &lock_path, LockMode::Exclusive)
            .expect("action lock")
            .expect("action lock is free");
        held_tx.send(()).expect("held");
        thread::sleep(Duration::from_millis(300));
        drop(handle);
    });
    held_rx.recv().expect("action lock held");
    let result = scheduler.execute(RunRequest {
        spec: action,
        workdir: dir.clone(),
        session: "s".to_string(),
        checkout: "c".to_string(),
        no_cache: true,
        cancel: None,
        slot_wait: SlotWait::Deadline,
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
    });
    holder.join().expect("holder");
    let outcome = result.expect("the wait renews its deadline");
    assert_eq!(outcome.record().outcome.exit_code(), 0);
    assert!(marker.exists(), "the action ran after the lock was free");
}
