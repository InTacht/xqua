use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use xqua_build::{
    Budget, CancelToken, EphemeralRequest, EphemeralStdio, ProcessOutcome, Scheduler, Sink, Stream,
    default_env, resolve_tool,
};
use xqua_home::{Home, MapEnv};
use xqua_os::{
    Fs as _, Host, LockMode, NoFailpoints, RealClock, RealFs, SandboxMode, SandboxPolicy, WalFs,
    WriteAhead,
};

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
            sandbox: None,
            stdio: EphemeralStdio::PipedNullStdin,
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
            sandbox: None,
            stdio: EphemeralStdio::PipedNullStdin,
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
    assert_eq!(res.sandbox, "off");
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
            sandbox: None,
            stdio: EphemeralStdio::PipedNullStdin,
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
    let ticks_wait = ticks.clone();
    let killer = thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            if std::fs::metadata(&ticks_wait).map(|m| m.len()).unwrap_or(0) > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        canceller.cancel();
    });
    let inner = "sh -c 'while true; do echo tick >> ephemeral-ticks.txt; sleep 0.05; done' & wait"
        .to_string();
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
            sandbox: None,
            stdio: EphemeralStdio::PipedNullStdin,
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

#[test]
fn test_run_ephemeral_sandbox_and_stdio() {
    let dir = xqua_test_support::scratch("run-ephemeral-stdio");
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
        output_bytes: 4096,
    };
    // Deliberately point the supervisor at a nonexistent path: unsandboxed
    // ephemeral runs (and Linux/Windows runs) bypass self.supervisor.
    let sched_bad_sup = Scheduler::new(&home, &real_host, budget)
        .with_supervisor(PathBuf::from("/nonexistent/xqua-supervisor"));

    // 1. SandboxPolicy::Off reports "off".
    let off_policy = SandboxPolicy {
        mode: SandboxMode::Off,
        ..SandboxPolicy::default()
    };
    let res = sched_bad_sup
        .run_ephemeral(EphemeralRequest {
            program: sh.clone(),
            argv: vec!["sh".to_string(), "-c".to_string(), "printf ok".to_string()],
            workdir: dir.clone(),
            env: default_env(&BTreeMap::new()),
            cancel: None,
            sink: Box::new(CaptureSink {
                stdout: Arc::default(),
                stderr: Arc::default(),
            }),
            sandbox: Some(off_policy),
            stdio: EphemeralStdio::PipedNullStdin,
        })
        .expect("sandbox off");
    assert_eq!(res.outcome, ProcessOutcome::Exited { exit: 0 });
    assert_eq!(res.sandbox, "off");

    // 2. SandboxMode::Auto / Require cross-platform checks.
    let auto_policy = SandboxPolicy {
        mode: SandboxMode::Auto,
        ro_paths: Vec::new(),
        rw_paths: vec![dir.clone()],
        optional_ro_paths: xqua_os::system_optional_ro(false),
        deny_ro_paths: Vec::new(),
        ro_override_paths: Vec::new(),
        rw_files: vec![xqua_os::dev_null()],
        network: false,
        own_loopback: false,
        own_pty: false,
        held_dirs: Vec::new(),
    };
    let require_policy = SandboxPolicy {
        mode: SandboxMode::Require,
        ..auto_policy.clone()
    };
    let run_sb = |s: &Scheduler<'_>, policy: SandboxPolicy| {
        s.run_ephemeral(EphemeralRequest {
            program: sh.clone(),
            argv: vec!["sh".to_string(), "-c".to_string(), "printf sb".to_string()],
            workdir: dir.clone(),
            env: default_env(&BTreeMap::new()),
            cancel: None,
            sink: Box::new(CaptureSink {
                stdout: Arc::default(),
                stderr: Arc::default(),
            }),
            sandbox: Some(policy),
            stdio: EphemeralStdio::PipedNullStdin,
        })
    };
    #[cfg(target_os = "linux")]
    {
        let res = run_sb(&sched_bad_sup, auto_policy.clone()).expect("sandbox auto");
        assert_eq!(res.outcome, ProcessOutcome::Exited { exit: 0 });
        if xqua_os::probe_landlock_abi().is_some() {
            assert!(
                res.sandbox.starts_with("landlock-v"),
                "expected landlock-vN, got {}",
                res.sandbox
            );
        } else {
            assert_eq!(res.sandbox, "unsupported");
        }
        let req = run_sb(&sched_bad_sup, require_policy);
        if xqua_os::require_satisfiable(false) {
            let res = req.expect("sandbox require");
            assert_eq!(res.outcome, ProcessOutcome::Exited { exit: 0 });
            assert!(res.sandbox.starts_with("landlock-v"));
        } else {
            let err = req.expect_err("sandbox require unsupported");
            assert_eq!(err.code, "sandbox.unsupported");
        }
    }
    #[cfg(target_os = "macos")]
    {
        let sched_no_sup = Scheduler::new(&home, &real_host, budget);
        let res = run_sb(&sched_no_sup, auto_policy.clone())
            .expect("macos auto without supervisor degrades honestly");
        assert_eq!(res.outcome, ProcessOutcome::Exited { exit: 0 });
        assert_eq!(res.sandbox, "unsupported");

        let err = run_sb(&sched_no_sup, require_policy)
            .expect_err("macos require without supervisor fails closed");
        assert_eq!(err.code, "sandbox.unsupported");
    }
    #[cfg(target_os = "windows")]
    {
        let res = run_sb(&sched_bad_sup, auto_policy.clone()).expect("windows auto fallback");
        assert_eq!(res.outcome, ProcessOutcome::Exited { exit: 0 });
        assert_eq!(res.sandbox, xqua_os::WINDOWS_FALLBACK_LABEL);

        let err = run_sb(&sched_bad_sup, require_policy).expect_err("windows require fails closed");
        assert_eq!(err.code, "sandbox.unsupported");
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let res = run_sb(&sched_bad_sup, auto_policy.clone()).expect("unsupported os auto");
        assert_eq!(res.outcome, ProcessOutcome::Exited { exit: 0 });
        assert_eq!(res.sandbox, "unsupported");

        let err = run_sb(&sched_bad_sup, require_policy).expect_err("unsupported os require");
        assert_eq!(err.code, "sandbox.unsupported");
    }

    // 3. Pre-spawn cancellation reports "cancelled" when sandbox is Some and
    // "off" when sandbox is None.
    let pre_cancel = CancelToken::new();
    pre_cancel.cancel();
    let res = sched_bad_sup
        .run_ephemeral(EphemeralRequest {
            program: sh.clone(),
            argv: vec!["sh".to_string(), "-c".to_string(), "exit 0".to_string()],
            workdir: dir.clone(),
            env: default_env(&BTreeMap::new()),
            cancel: Some(pre_cancel.clone()),
            sink: Box::new(CaptureSink {
                stdout: Arc::default(),
                stderr: Arc::default(),
            }),
            sandbox: Some(auto_policy),
            stdio: EphemeralStdio::PipedNullStdin,
        })
        .expect("pre-cancelled sandboxed");
    assert_eq!(res.outcome, ProcessOutcome::Cancelled);
    assert_eq!(res.sandbox, "cancelled");

    let res = sched_bad_sup
        .run_ephemeral(EphemeralRequest {
            program: sh.clone(),
            argv: vec!["sh".to_string(), "-c".to_string(), "exit 0".to_string()],
            workdir: dir.clone(),
            env: default_env(&BTreeMap::new()),
            cancel: Some(pre_cancel),
            sink: Box::new(CaptureSink {
                stdout: Arc::default(),
                stderr: Arc::default(),
            }),
            sandbox: None,
            stdio: EphemeralStdio::PipedNullStdin,
        })
        .expect("pre-cancelled unsandboxed");
    assert_eq!(res.outcome, ProcessOutcome::Cancelled);
    assert_eq!(res.sandbox, "off");

    // 4. PipedInheritStdin captures stdout/stderr and bypasses supervisor.
    let sink_out = Arc::new(Mutex::new(Vec::new()));
    let sink_err = Arc::new(Mutex::new(Vec::new()));
    let res = sched_bad_sup
        .run_ephemeral(EphemeralRequest {
            program: sh.clone(),
            argv: vec![
                "sh".to_string(),
                "-c".to_string(),
                "printf out-data; printf err-data >&2".to_string(),
            ],
            workdir: dir.clone(),
            env: default_env(&BTreeMap::new()),
            cancel: None,
            sink: Box::new(CaptureSink {
                stdout: Arc::clone(&sink_out),
                stderr: Arc::clone(&sink_err),
            }),
            sandbox: None,
            stdio: EphemeralStdio::PipedInheritStdin,
        })
        .expect("piped inherit stdin");
    assert_eq!(res.outcome, ProcessOutcome::Exited { exit: 0 });
    assert_eq!(res.stdout, b"out-data");
    assert_eq!(res.stderr, b"err-data");
    assert_eq!(*sink_out.lock().expect("out"), b"out-data");
    assert_eq!(*sink_err.lock().expect("err"), b"err-data");

    // 5. InheritForeground propagates exit code, leaves captured buffers empty,
    // and cancels cleanly via kill_pid.
    let res = sched_bad_sup
        .run_ephemeral(EphemeralRequest {
            program: sh.clone(),
            argv: vec!["sh".to_string(), "-c".to_string(), "exit 7".to_string()],
            workdir: dir.clone(),
            env: default_env(&BTreeMap::new()),
            cancel: None,
            sink: Box::new(CaptureSink {
                stdout: Arc::default(),
                stderr: Arc::default(),
            }),
            sandbox: None,
            stdio: EphemeralStdio::InheritForeground,
        })
        .expect("inherit foreground exit");
    assert_eq!(res.outcome, ProcessOutcome::Exited { exit: 7 });
    assert!(res.stdout.is_empty());
    assert!(res.stderr.is_empty());
    assert!(!res.stdout_truncated);
    assert!(!res.stderr_truncated);

    let cancel = CancelToken::new();
    let canceller = cancel.clone();
    let killer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(150));
        canceller.cancel();
    });
    let res = sched_bad_sup
        .run_ephemeral(EphemeralRequest {
            program: sh,
            argv: vec![
                "sh".to_string(),
                "-c".to_string(),
                "exec sleep 30".to_string(),
            ],
            workdir: dir,
            env: default_env(&BTreeMap::new()),
            cancel: Some(cancel),
            sink: Box::new(CaptureSink {
                stdout: Arc::default(),
                stderr: Arc::default(),
            }),
            sandbox: None,
            stdio: EphemeralStdio::InheritForeground,
        })
        .expect("inherit foreground cancel");
    killer.join().expect("killer");
    assert_eq!(res.outcome, ProcessOutcome::Cancelled);
}

/// Grants need an active sandbox, and one that denies no paths. An accepted grant
/// leaves the secrets of the xqua home alone.
#[test]
fn test_run_ephemeral_granted_contract() {
    use xqua_os::{GrantAccess, GrantContext, GrantSpec, PathGrants};

    let dir = xqua_test_support::scratch("run-granted");
    let dir = RealFs.canonicalize(&dir).expect("canonical scratch");
    for name in ["home", "ws", "data"] {
        std::fs::create_dir_all(dir.join(name)).expect("dir");
    }
    let env = MapEnv::new().with_var("XQUA_HOME", dir.join("home").to_string_lossy().into_owned());
    let host = Host::real();
    let home = Home::resolve(&env, &host).expect("resolve home");
    home.ensure(&host).expect("ensure home");
    let secret = home.path("run").join(xqua_os::DAEMON_SECRET);
    xqua_os::create_private_file(&secret, "0".repeat(64).as_bytes()).expect("secret");
    let file = dir.join("data/file");
    std::fs::write(&file, "granted").expect("data");

    let spec = GrantSpec::parse(GrantAccess::ReadOnly, &dir.join("data").to_string_lossy());
    let grants = PathGrants::resolve(
        &RealFs,
        &[spec.expect("syntax")],
        &GrantContext {
            tilde_home: None,
            user_homes: &[],
            xqua_homes: &[home.root().to_path_buf()],
            workspace_roots: &[dir.join("ws")],
            git_common_dirs: &[],
            path_dirs: &[],
            env: &|_| None,
        },
    )
    .expect("resolve")
    .expect("one grant");

    let sh = resolve_tool("sh", &std::env::var("PATH").unwrap_or_default()).expect("sh");
    let budget = Budget {
        cpu: 1,
        mem_bytes: 1 << 30,
        mem_per_job: 1 << 30,
        output_bytes: 64,
    };
    let scheduler = Scheduler::new(&home, &host, budget)
        .with_supervisor(std::env::current_exe().expect("test binary"));
    let run = |sandbox: Option<SandboxPolicy>, grants: Option<&PathGrants>| {
        scheduler.run_ephemeral_granted(
            EphemeralRequest {
                program: sh.tool_path.clone(),
                argv: ["sh", "-c", "read -r a < \"$1\"; printf %s \"$a\"", "sh"]
                    .map(String::from)
                    .into_iter()
                    .chain([file.to_string_lossy().into_owned()])
                    .collect(),
                workdir: dir.join("ws"),
                env: default_env(&BTreeMap::new()),
                cancel: None,
                sink: Box::new(CaptureSink {
                    stdout: Arc::default(),
                    stderr: Arc::default(),
                }),
                sandbox,
                stdio: EphemeralStdio::PipedNullStdin,
            },
            grants,
        )
    };
    let policy = |mode| SandboxPolicy {
        mode,
        rw_paths: vec![dir.join("ws")],
        optional_ro_paths: xqua_os::system_optional_ro(false),
        rw_files: vec![xqua_os::dev_null()],
        ..SandboxPolicy::default()
    };
    let refused = |sandbox| run(sandbox, Some(&grants)).expect_err("refused").code;
    assert_eq!(refused(None), "grant.no_sandbox");
    assert_eq!(refused(Some(policy(SandboxMode::Off))), "grant.no_sandbox");
    let mut denying = policy(SandboxMode::Auto);
    denying.deny_ro_paths = vec![dir.join("data")];
    assert_eq!(refused(Some(denying)), "grant.denied_paths");

    if cfg!(target_os = "linux") {
        let plain = run(Some(policy(SandboxMode::Require)), None).expect("run");
        assert_ne!(plain.stdout, b"granted", "not readable without the grant");
        let granted = run(Some(policy(SandboxMode::Require)), Some(&grants)).expect("run");
        assert_eq!(granted.stdout, b"granted");
        assert!(secret.exists() && !xqua_os::home_exposed(home.root()));
    }
}
