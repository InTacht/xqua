use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use xqua_build::{
    Budget, CancelToken, EphemeralRequest, ProcessOutcome, Scheduler, Sink, Stream, default_env,
    resolve_tool,
};
use xqua_home::{Home, MapEnv};
use xqua_os::{Host, LockMode, NoFailpoints, RealClock, RealFs, WalFs, WriteAhead};

struct CaptureSink {
    stdout: Arc<Mutex<Vec<u8>>>,
    stderr: Arc<Mutex<Vec<u8>>>,
}

impl Sink for CaptureSink {
    fn data(&mut self, stream: Stream, bytes: &[u8]) {
        let target = match stream {
            Stream::Stdout => &self.stdout,
            Stream::Stderr => &self.stderr,
        };
        target.lock().expect("sink").extend_from_slice(bytes);
    }
}

#[test]
fn test_run_ephemeral_contract() {
    let dir = xqua_test_support::scratch("run-ephemeral");
    let home_dir = dir.join("home");
    std::fs::create_dir_all(&home_dir).expect("home dir");
    let env_map = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
    let real_host = Host::real();
    let home = Home::resolve(&env_map, &real_host).expect("resolve home");
    home.ensure(&real_host).expect("ensure home");

    let sh = resolve_tool("sh", &std::env::var("PATH").unwrap_or_default())
        .expect("sh resolves")
        .tool_path;
    let budget = Budget {
        cpu: 1,
        mem_bytes: 1024 * 1024 * 1024,
        mem_per_job: 1024 * 1024 * 1024,
        output_bytes: 64,
    };

    // 1. Write-ahead barrier: unarmed WriteAhead refuses before spawning.
    let unarmed = WriteAhead::new();
    let real_fs = RealFs;
    let real_clock = RealClock;
    let no_fp = NoFailpoints;
    let wal_fs = WalFs::new(&real_fs, &unarmed);
    let wal_host = Host::new(&wal_fs, &real_clock, &no_fp);
    let marker = dir.join("must-not-exist");
    let err = Scheduler::new(&home, &wal_host, budget)
        .run_ephemeral(EphemeralRequest {
            program: sh.clone(),
            argv: vec![
                "sh".to_string(),
                "-c".to_string(),
                format!("touch {}", marker.display()),
            ],
            workdir: dir.clone(),
            env: default_env(&BTreeMap::new()),
            cancel: None,
            sink: Box::new(CaptureSink {
                stdout: Arc::default(),
                stderr: Arc::default(),
            }),
        })
        .expect_err("unarmed barrier must fail");
    assert_eq!(err.code, "journal.barrier_unarmed");
    assert!(!marker.exists(), "child must not spawn when barrier fails");

    // Armed WriteAhead commits once when run_ephemeral executes.
    let armed = WriteAhead::new();
    let committed = Arc::new(AtomicBool::new(false));
    let committed_flag = Arc::clone(&committed);
    armed
        .defer(|| {
            Ok((
                (),
                Box::new(move |_| {
                    committed_flag.store(true, Ordering::SeqCst);
                    Ok(())
                }),
            ))
        })
        .expect("defer");
    let wal_fs = WalFs::new(&real_fs, &armed);
    let wal_host = Host::new(&wal_fs, &real_clock, &no_fp);

    // 2. Hold all rank-35 job slots exclusively and set a rank floor above
    // every ranked lock: run_ephemeral takes zero ranked locks.
    let slot_lock = xqua_os::try_lock_with(
        &real_fs,
        &home.path("run/slots/0.lock"),
        LockMode::Exclusive,
    )
    .expect("slot lock")
    .expect("slot 0 available");
    let floor = xqua_os::rank_floor(100);

    // 3. Does NOT set XQUA_IN_ACTION and does NOT overwrite TMPDIR.
    let mut child_env = default_env(&BTreeMap::new());
    child_env.insert("TMPDIR".to_string(), "/custom/ephemeral-tmp".to_string());
    let res = Scheduler::new(&home, &wal_host, budget)
        .run_ephemeral(EphemeralRequest {
            program: sh.clone(),
            argv: vec![
                "sh".to_string(),
                "-c".to_string(),
                "printf '%s|%s' \"${XQUA_IN_ACTION:-unset}\" \"${TMPDIR:-unset}\"".to_string(),
            ],
            workdir: dir.clone(),
            env: child_env,
            cancel: None,
            sink: Box::new(CaptureSink {
                stdout: Arc::default(),
                stderr: Arc::default(),
            }),
        })
        .expect("ephemeral env check");
    assert!(
        floor.taken().is_empty(),
        "took ranked locks: {:?}",
        floor.taken()
    );
    drop(floor);
    drop(slot_lock);
    assert!(
        committed.load(Ordering::SeqCst),
        "the write-ahead barrier must commit"
    );
    assert_eq!(res.outcome, ProcessOutcome::Exited { exit: 0 });
    assert_eq!(
        String::from_utf8_lossy(&res.stdout),
        "unset|/custom/ephemeral-tmp"
    );
    // No CAS blobs/trees/packs or build/actions entries created.
    for rel in [
        "build/actions",
        "build/scratch",
        "cas/blobs",
        "cas/trees",
        "cas/packs/index",
    ] {
        let empty = std::fs::read_dir(home.path(rel))
            .expect(rel)
            .next()
            .is_none();
        assert!(empty, "{rel} must stay empty after run_ephemeral");
    }
    let pack_entries: Vec<_> = std::fs::read_dir(home.path("cas/packs"))
        .expect("cas/packs")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(pack_entries, vec!["index".to_string()]);

    // 4. Live streaming to sink AND output_bytes cap on captured stdout/stderr.
    let stream_out = Arc::new(Mutex::new(Vec::new()));
    let stream_err = Arc::new(Mutex::new(Vec::new()));
    let res = Scheduler::new(&home, &real_host, budget)
        .run_ephemeral(EphemeralRequest {
            program: sh.clone(),
            argv: vec![
                "sh".to_string(),
                "-c".to_string(),
                "printf '%0200d' 1; printf '%0200d' 2 >&2".to_string(),
            ],
            workdir: dir.clone(),
            env: default_env(&BTreeMap::new()),
            cancel: None,
            sink: Box::new(CaptureSink {
                stdout: Arc::clone(&stream_out),
                stderr: Arc::clone(&stream_err),
            }),
        })
        .expect("ephemeral cap check");
    assert_eq!(res.outcome, ProcessOutcome::Exited { exit: 0 });
    assert_eq!(res.stdout.len(), 64);
    assert!(res.stdout_truncated);
    assert_eq!(res.stderr.len(), 64);
    assert!(res.stderr_truncated);
    assert_eq!(stream_out.lock().expect("out").len(), 200);
    assert_eq!(stream_err.lock().expect("err").len(), 200);

    // 5. CancelToken kills process group (child + grandchild).
    let ticks = dir.join("ephemeral-ticks.txt");
    let cancel = CancelToken::new();
    let canceller = cancel.clone();
    let killer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(250));
        canceller.cancel();
    });
    let inner = format!(
        "sh -c 'while true; do echo tick >> {}; sleep 0.05; done' & wait",
        ticks.display()
    );
    let res = Scheduler::new(&home, &real_host, budget)
        .run_ephemeral(EphemeralRequest {
            program: sh,
            argv: vec!["sh".to_string(), "-c".to_string(), inner],
            workdir: dir,
            env: default_env(&BTreeMap::new()),
            cancel: Some(cancel),
            sink: Box::new(CaptureSink {
                stdout: Arc::default(),
                stderr: Arc::default(),
            }),
        })
        .expect("ephemeral cancel");
    killer.join().expect("killer");
    assert_eq!(res.outcome, ProcessOutcome::Cancelled);
    let before = std::fs::read_to_string(&ticks)
        .unwrap_or_default()
        .lines()
        .count();
    assert!(before > 0);
    thread::sleep(Duration::from_millis(250));
    let after = std::fs::read_to_string(&ticks)
        .unwrap_or_default()
        .lines()
        .count();
    assert_eq!(after, before, "grandchild must stop after cancel");
}
