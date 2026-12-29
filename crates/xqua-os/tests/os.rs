//! Platform seam tests: atomic write, locks, process trees, sharing honesty,
//! case probing, short paths, and mount classification.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

#[cfg(unix)]
use xqua_os::ProcessTree;
use xqua_os::{
    Clock, FileMode, Fs, FsKind, LockHandle, LockMode, RealClock, RealFs, Sharing, atomic_write,
    classify_mounts, lock, probe, share_file, short_path,
};

fn scratch(tag: &str) -> PathBuf {
    xqua_test_support::scratch(tag)
}

#[test]
fn test_os_fs_kind_mounts() {
    let table = "\
/dev/sda1 / ext4 rw 0 0
server:/export /mnt/nfs nfs4 rw 0 0
//host/share /mnt/smb cifs rw 0 0
C:\\134 /mnt/c drvfs rw 0 0
sshfs#x /mnt/ssh fuse.sshfs rw 0 0
";
    assert_eq!(classify_mounts(table, Path::new("/home/x")), FsKind::Local);
    assert_eq!(
        classify_mounts(table, Path::new("/mnt/nfs/a")),
        FsKind::Network
    );
    assert_eq!(
        classify_mounts(table, Path::new("/mnt/smb/a")),
        FsKind::Network
    );
    assert_eq!(
        classify_mounts(table, Path::new("/mnt/c/Users")),
        FsKind::Network
    );
    assert_eq!(
        classify_mounts(table, Path::new("/mnt/ssh/x")),
        FsKind::Network
    );
}

#[test]
fn test_os_atomic_write_never_partial() {
    let dir = scratch("atomic");
    let tmp = dir.join("tmp");
    let dst = dir.join("dst");
    let fs = RealFs;
    let a = Arc::new(vec![b'A'; 32 * 1024]);
    let b = Arc::new(vec![b'B'; 32 * 1024]);
    atomic_write(&fs, &tmp, &dst, a.as_slice(), FileMode::Private).expect("initial write");

    let stop = Arc::new(AtomicBool::new(false));
    std::thread::scope(|scope| {
        let stop_writer = Arc::clone(&stop);
        let a_writer = Arc::clone(&a);
        let b_writer = Arc::clone(&b);
        let tmp_writer = tmp.clone();
        let dst_writer = dst.clone();
        scope.spawn(move || {
            let mut flip = false;
            while !stop_writer.load(Ordering::Relaxed) {
                let payload: &[u8] = if flip {
                    b_writer.as_slice()
                } else {
                    a_writer.as_slice()
                };
                atomic_write(&fs, &tmp_writer, &dst_writer, payload, FileMode::Private)
                    .expect("write");
                flip = !flip;
            }
        });
        for _ in 0..400 {
            let seen = fs::read(&dst).expect("read");
            assert!(
                seen.as_slice() == a.as_slice() || seen.as_slice() == b.as_slice(),
                "saw a partial file of {} bytes",
                seen.len()
            );
        }
        stop.store(true, Ordering::Relaxed);
    });
}

#[test]
fn test_lock_timeout_releases() {
    let dir = scratch("lock-timeout");
    let path = dir.join("lock");
    let clock = RealClock;
    let held = lock(
        &path,
        LockMode::Exclusive,
        Some(clock.mono_ns() + 2_000_000_000),
        &clock,
    )
    .expect("first lock");
    let probe_path = path.clone();
    let error = std::thread::scope(|scope| {
        let handle = scope.spawn(move || {
            lock(
                &probe_path,
                LockMode::Exclusive,
                Some(clock.mono_ns() + 100_000_000),
                &clock,
            )
            .map(|_| ())
        });
        handle.join().expect("join")
    })
    .expect_err("second lock should time out");
    assert_eq!(error.code, "lock.timeout");
    drop(held);
    lock(
        &path,
        LockMode::Exclusive,
        Some(clock.mono_ns() + 2_000_000_000),
        &clock,
    )
    .expect("reacquire after release");
}

/// A contended `lock_with` on the real filesystem blocks in the
/// kernel (a `->` waiter in `/proc/locks`), so it wakes on release instead of
/// polling past a holder that keeps reacquiring; a timed-out wait leaves no
/// lock behind once the holder releases.
#[cfg(target_os = "linux")]
#[test]
fn test_lock_with_blocks_in_kernel() {
    use std::os::unix::fs::MetadataExt;

    use xqua_os::{lock_with, try_lock_with};
    let dir = scratch("lock-kernel-wait");
    let path = dir.join("wait.lock");
    let fs_seam = RealFs;
    let clock = RealClock;
    let held = try_lock_with(&fs_seam, &path, LockMode::Exclusive)
        .expect("try")
        .expect("free");
    let ino = fs::metadata(&path).expect("meta").ino();
    let blocked = || {
        fs::read_to_string("/proc/locks")
            .unwrap_or_default()
            .lines()
            .any(|line| line.contains("->") && line.contains(&format!(":{ino} ")))
    };
    std::thread::scope(|scope| {
        let waiter = scope.spawn(|| {
            let deadline = Some(clock.mono_ns() + 60_000_000_000);
            let _lock =
                lock_with(&fs_seam, &path, LockMode::Exclusive, deadline, &clock).expect("granted");
            Instant::now()
        });
        let until = Instant::now() + Duration::from_secs(20);
        while !blocked() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(blocked(), "the waiter is not blocked in the kernel");
        let released = Instant::now();
        drop(held);
        let granted = waiter.join().expect("waiter");
        assert!(granted >= released);
    });
    // A wait that times out abandons its kernel waiter, which releases the
    // lock as soon as it is granted.
    let held = try_lock_with(&fs_seam, &path, LockMode::Exclusive)
        .expect("try")
        .expect("free again");
    let error = match lock_with(
        &fs_seam,
        &path,
        LockMode::Exclusive,
        Some(clock.mono_ns() + 100_000_000),
        &clock,
    ) {
        Ok(_) => panic!("the lock is held"),
        Err(error) => error,
    };
    assert_eq!(error.code, "lock.timeout");
    drop(held);
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        if try_lock_with(&fs_seam, &path, LockMode::Exclusive)
            .expect("try")
            .is_some()
        {
            break;
        }
        assert!(Instant::now() < until, "an abandoned waiter kept the lock");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn test_os_lock_cross_process() {
    let dir = scratch("lock-cross");
    let path = dir.join("lock");
    let ready = dir.join("ready");
    let release = dir.join("release");
    let exe = std::env::current_exe().expect("current exe");
    let mut child = std::process::Command::new(exe)
        .env("XQUA_OS_LOCK_CHILD", "1")
        .env("XQUA_OS_LOCK_PATH", &path)
        .env("XQUA_OS_LOCK_READY", &ready)
        .env("XQUA_OS_LOCK_RELEASE", &release)
        .args([
            "--exact",
            "test_os_lock_cross_process_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .spawn()
        .expect("spawn child");

    let wait_start = Instant::now();
    while !ready.exists() {
        assert!(
            wait_start.elapsed() < Duration::from_secs(10),
            "child never acquired the lock"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    let clock = RealClock;
    let error = lock(
        &path,
        LockMode::Exclusive,
        Some(clock.mono_ns() + 200_000_000),
        &clock,
    )
    .expect_err("cross-process lock should time out");
    assert_eq!(error.code, "lock.timeout");

    fs::write(&release, b"go").expect("release child");
    let status = child.wait().expect("wait child");
    assert!(status.success(), "child failed");

    lock(
        &path,
        LockMode::Exclusive,
        Some(clock.mono_ns() + 2_000_000_000),
        &clock,
    )
    .expect("reacquire after child exits");
}

#[test]
fn test_os_lock_cross_process_child() {
    if std::env::var_os("XQUA_OS_LOCK_CHILD").is_none() {
        return;
    }
    let path = PathBuf::from(std::env::var("XQUA_OS_LOCK_PATH").expect("lock path"));
    let ready = PathBuf::from(std::env::var("XQUA_OS_LOCK_READY").expect("ready path"));
    let release = PathBuf::from(std::env::var("XQUA_OS_LOCK_RELEASE").expect("release path"));
    let clock = RealClock;
    let _held = lock(
        &path,
        LockMode::Exclusive,
        Some(clock.mono_ns() + 5_000_000_000),
        &clock,
    )
    .expect("child lock");
    fs::write(&ready, b"ready").expect("ready");
    let start = Instant::now();
    while !release.exists() {
        if start.elapsed() > Duration::from_secs(5) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(unix)]
#[test]
fn test_os_kill_tree() {
    let dir = scratch("kill-tree");
    let marker = dir.join("grandchild-survived");
    let mut cmd = std::process::Command::new("sh");
    cmd.arg("-c")
        .arg(format!("(sleep 1; touch '{}') & wait", marker.display()));
    let mut tree = ProcessTree::spawn(&mut cmd).expect("spawn tree");
    std::thread::sleep(Duration::from_millis(200));
    tree.kill().expect("kill tree");
    let _ = tree.wait();
    std::thread::sleep(Duration::from_millis(1300));
    assert!(
        !marker.exists(),
        "the grandchild survived the process group kill"
    );
}

#[cfg(unix)]
#[test]
fn test_os_wait_killing_leftovers() {
    let dir = scratch("kill-leftovers");
    let marker = dir.join("grandchild-survived");
    let mut cmd = std::process::Command::new("sh");
    cmd.arg("-c")
        .arg(format!("(sleep 1; touch '{}') & exit 7", marker.display()));
    let mut tree = ProcessTree::spawn(&mut cmd).expect("spawn tree");
    let status = tree.wait_killing_leftovers().expect("wait");
    assert_eq!(status.code(), Some(7), "the child's own status is kept");
    std::thread::sleep(Duration::from_millis(1300));
    assert!(!marker.exists(), "a grandchild outlived the child");
}

#[test]
fn test_os_sharing_probe_honest() {
    let dir = scratch("sharing");
    let fs = RealFs;
    let caps = probe(&fs, &dir);
    let src = dir.join("source");
    let dst = dir.join("copy");
    fs::write(&src, b"hello").expect("source");
    let level = share_file(&fs, &src, &dst, Sharing::Reflink).expect("share");
    match level {
        Sharing::Reflink | Sharing::Copy => {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .open(&dst)
                .expect("open copy");
            use std::io::{Seek, SeekFrom, Write};
            file.seek(SeekFrom::Start(0)).expect("seek");
            file.write_all(b"J").expect("mutate copy");
            assert_eq!(
                fs::read(&src).expect("source"),
                b"hello",
                "a {level:?} share must not mutate the source"
            );
        }
        Sharing::Hardlink => {
            fs::write(&dst, b"Jello").expect("mutate link");
            assert_eq!(
                fs::read(&src).expect("source"),
                b"Jello",
                "a hard link shares the inode"
            );
        }
    }
    if caps.reflink {
        let second = dir.join("copy2");
        assert_eq!(
            share_file(&fs, &src, &second, Sharing::Reflink).expect("share"),
            Sharing::Reflink,
            "probe claimed reflink but share fell back"
        );
    }
}

#[test]
fn test_os_share_file_reports_level() {
    let dir = scratch("share-copy");
    let fs = RealFs;
    let src = dir.join("s");
    let dst = dir.join("d");
    fs::write(&src, b"payload").expect("src");
    assert_eq!(
        share_file(&fs, &src, &dst, Sharing::Copy).expect("share"),
        Sharing::Copy
    );
    assert_eq!(fs::read(&dst).expect("dst"), b"payload");
}

#[test]
fn test_os_case_probe() {
    let dir = scratch("case");
    let fs = RealFs;
    let caps = probe(&fs, &dir);
    let lower = dir.join("caseprobe");
    fs::write(&lower, b"x").expect("write lower");
    let upper = dir.join("CASEPROBE");
    if caps.case_sensitive {
        assert!(
            fs::metadata(&upper).is_err(),
            "expected a case-sensitive fs"
        );
    } else {
        assert!(
            fs::metadata(&upper).is_ok(),
            "expected a case-insensitive fs"
        );
    }
}

#[test]
fn test_os_short_path_limit() {
    let home = Path::new("/h");
    let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let path = short_path(home, "blobs", hex).expect("short path");
    assert_eq!(
        path,
        home.join("blobs").join("01").join("23").join(hex),
        "short path must shard two pairs"
    );
    #[cfg(windows)]
    {
        assert!(
            path.as_os_str().len() < 200,
            "short paths must stay under MAX_PATH"
        );
    }
    assert!(
        short_path(home, "blobs", "ab").is_err(),
        "short hex refused"
    );
}

#[test]
fn test_os_try_lock_never_waits() {
    let dir = scratch("try-lock");
    let path = dir.join("lock");
    let clock = RealClock;
    let held = lock(
        &path,
        LockMode::Exclusive,
        Some(clock.mono_ns() + 2_000_000_000),
        &clock,
    )
    .expect("lock");
    assert!(
        xqua_os::try_lock(&path, LockMode::Exclusive)
            .expect("try")
            .is_none(),
        "try_lock must not wait"
    );
    drop(held);
    // Closing `held` releases the lock only once no descriptor refers to its
    // open file description; a sibling test's fork that has not yet reached
    // exec still holds a copy for a moment, so allow that window.
    let until = Instant::now() + Duration::from_secs(5);
    while xqua_os::try_lock(&path, LockMode::Exclusive)
        .expect("try")
        .is_none()
    {
        assert!(Instant::now() < until, "try_lock must succeed when free");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn test_os_open_lock_handle_release() {
    let dir = scratch("handle");
    let path = dir.join("lock");
    let fs = RealFs;
    let mut first: Box<dyn LockHandle> = fs.open_lock(&path).expect("open");
    assert!(first.try_acquire(LockMode::Exclusive).expect("acquire"));
    let mut second = fs.open_lock(&path).expect("open 2");
    assert!(!second.try_acquire(LockMode::Exclusive).expect("busy"));
    first.release().expect("release");
    assert!(second.try_acquire(LockMode::Exclusive).expect("acquire 2"));
}

#[cfg(unix)]
#[test]
fn test_jobserver_fifo() {
    let dir = xqua_test_support::scratch("jobserver-fifo");
    let path = dir.join("jobserver.fifo");
    let jobserver = xqua_os::Jobserver::create(&path, 3).expect("create fifo");
    assert_eq!(jobserver.kind(), "fifo");
    assert_eq!(jobserver.auth(), format!("fifo:{}", path.display()));
    assert_eq!(jobserver.path(), path.as_path());
    assert!(xqua_os::Jobserver::create_named("unused-on-unix", 1).is_err());
    // Tokens bound concurrency: exactly the preloaded count is available.
    for _ in 0..3 {
        assert!(jobserver.try_acquire().expect("acquire"));
    }
    assert!(!jobserver.try_acquire().expect("empty"));
    // A release restores one token.
    jobserver.release().expect("release");
    assert!(jobserver.try_acquire().expect("restored"));
    assert!(!jobserver.try_acquire().expect("empty again"));
    // Waiting ends on cancellation with no token taken.
    assert!(!jobserver.acquire_until(&|| true).expect("cancelled"));
    jobserver.release().expect("release");
    assert!(jobserver.acquire_until(&|| false).expect("token"));
    // A child reaches the FIFO by path: write through a second handle.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .and_then(|mut file| std::io::Write::write_all(&mut file, b"+"))
        .expect("peer release");
    assert!(jobserver.try_acquire().expect("peer token"));
    drop(jobserver);
    assert!(std::fs::symlink_metadata(&path).is_err(), "drop unlinks");
}

#[cfg(unix)]
#[test]
fn test_jobserver_leaked_token() {
    use std::{io::Read, os::unix::fs::OpenOptionsExt};
    let dir = xqua_test_support::scratch("jobserver-leak");
    let path = dir.join("jobserver.fifo");
    let jobserver = xqua_os::Jobserver::create(&path, 2).expect("create fifo");
    // A child takes a token by path and dies without returning it.
    {
        let mut peer = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)
            .expect("peer open");
        let mut byte = [0u8; 1];
        assert_eq!(peer.read(&mut byte).expect("peer token"), 1);
    }
    // One token is left; the next take never blocks, it reports none.
    assert!(jobserver.try_acquire().expect("remaining token"));
    let started = Instant::now();
    assert!(!jobserver.try_acquire().expect("empty"));
    // A bounded wait (the coordinator's cancel) returns with no token.
    let deadline = Instant::now() + Duration::from_millis(50);
    assert!(
        !jobserver
            .acquire_until(&|| Instant::now() >= deadline)
            .expect("cancelled")
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "a leaked token never hangs"
    );
    // A leftover FIFO is refused until removed; a fresh one has every token.
    drop(jobserver);
    let stale = xqua_os::Jobserver::create(&path, 2).expect("recreate");
    std::mem::forget(stale);
    assert!(
        xqua_os::Jobserver::create(&path, 2).is_err(),
        "a leftover path is not reused"
    );
    std::fs::remove_file(&path).expect("remove leftover");
    let fresh = xqua_os::Jobserver::create(&path, 2).expect("fresh fifo");
    assert!(fresh.try_acquire().expect("one"));
    assert!(fresh.try_acquire().expect("two"));
    assert!(!fresh.try_acquire().expect("empty"));
}

#[test]
fn test_write_ahead_states() {
    use std::sync::{
        Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use xqua_os::{Error, WriteAhead};

    let fs = RealFs;

    // Unarmed: barrier refuses with journal.barrier_unarmed and keeps state Unarmed.
    let wal = WriteAhead::new();
    assert!(wal.is_unarmed());
    assert!(wal.failure().is_none());
    let err = wal.barrier(&fs).expect_err("unarmed barrier must fail");
    assert_eq!(err.code, "journal.barrier_unarmed");
    assert!(wal.is_unarmed());

    // Unarmed + defer(Err): error propagates, state stays Unarmed.
    let err = wal
        .defer::<()>(|| Err(Error::operational("journal.append", "disk full")))
        .expect_err("defer error");
    assert_eq!(err.code, "journal.append");
    assert!(wal.is_unarmed());

    // Unarmed + defer(Ok): transitions to Pending(p).
    let ran = Arc::new(AtomicUsize::new(0));
    let ran_p = Arc::clone(&ran);
    let value = wal
        .defer(|| {
            Ok((
                42,
                Box::new(move |_| {
                    ran_p.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }),
            ))
        })
        .expect("arm wal");
    assert_eq!(value, 42);
    assert!(!wal.is_unarmed());

    // Pending(p) + defer(Err): keeps p pending.
    let err = wal
        .defer::<()>(|| Err(Error::operational("journal.append", "boom")))
        .expect_err("defer failure keeps prior pending");
    assert_eq!(err.code, "journal.append");

    // Pending(p) + defer(Ok(c)): c replaces p; p never runs.
    let ran_c = Arc::new(AtomicUsize::new(0));
    let ran_c_clone = Arc::clone(&ran_c);
    wal.defer(|| {
        Ok((
            (),
            Box::new(move |_| {
                ran_c_clone.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }),
        ))
    })
    .expect("replace pending");
    assert_eq!(ran.load(Ordering::SeqCst), 0);

    // Pending(c) + barrier: runs c, transitions to Done.
    wal.barrier(&fs).expect("barrier runs c");
    assert_eq!(ran.load(Ordering::SeqCst), 0);
    assert_eq!(ran_c.load(Ordering::SeqCst), 1);

    // Done + barrier: no-op.
    wal.barrier(&fs).expect("done barrier is no-op");
    assert_eq!(ran_c.load(Ordering::SeqCst), 1);

    // Done + commit_now: runs commit and returns to Done.
    let ran_now = Arc::new(AtomicUsize::new(0));
    let ran_now_clone = Arc::clone(&ran_now);
    wal.commit_now(
        &fs,
        Box::new(move |_| {
            ran_now_clone.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }),
    )
    .expect("commit_now on Done");
    assert_eq!(ran_now.load(Ordering::SeqCst), 1);

    // Pending(p) + commit_now(c): drops p, runs c, transitions to Done.
    let dropped_p = Arc::new(AtomicUsize::new(0));
    let dropped_p_clone = Arc::clone(&dropped_p);
    wal.defer(|| {
        Ok((
            (),
            Box::new(move |_| {
                dropped_p_clone.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }),
        ))
    })
    .expect("defer p");
    let ran_now2 = Arc::new(AtomicUsize::new(0));
    let ran_now2_clone = Arc::clone(&ran_now2);
    wal.commit_now(
        &fs,
        Box::new(move |_| {
            ran_now2_clone.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }),
    )
    .expect("commit_now replaces p");
    assert_eq!(dropped_p.load(Ordering::SeqCst), 0);
    assert_eq!(ran_now2.load(Ordering::SeqCst), 1);

    // Running column: two threads waiting on Running block until commit finishes.
    let wal = Arc::new(WriteAhead::new());
    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let entered_c = Arc::clone(&entered);
    let release_c = Arc::clone(&release);
    wal.defer(|| {
        Ok((
            (),
            Box::new(move |_| {
                {
                    let mut flag = entered_c.0.lock().expect("lock");
                    *flag = true;
                    entered_c.1.notify_all();
                }
                let mut go = release_c.0.lock().expect("lock");
                while !*go {
                    go = release_c.1.wait(go).expect("wait");
                }
                Ok(())
            }),
        ))
    })
    .expect("defer");

    let wal1 = Arc::clone(&wal);
    let t1 = std::thread::spawn(move || wal1.barrier(&RealFs));
    {
        let mut flag = entered.0.lock().expect("lock");
        while !*flag {
            flag = entered.1.wait(flag).expect("wait");
        }
    }
    let waiter_done = Arc::new(AtomicBool::new(false));
    let waiter_done_c = Arc::clone(&waiter_done);
    let wal2 = Arc::clone(&wal);
    let t2 = std::thread::spawn(move || {
        wal2.barrier(&RealFs)?;
        wal2.defer(|| Ok(((), Box::new(|_| Ok(())))))?;
        wal2.commit_now(&RealFs, Box::new(|_| Ok(())))?;
        waiter_done_c.store(true, Ordering::SeqCst);
        Ok::<(), Error>(())
    });
    std::thread::sleep(Duration::from_millis(30));
    assert!(
        !waiter_done.load(Ordering::SeqCst),
        "thread 2 must wait while state is Running"
    );
    {
        let mut go = release.0.lock().expect("lock");
        *go = true;
        release.1.notify_all();
    }
    t1.join().expect("t1").expect("t1 ok");
    t2.join().expect("t2").expect("t2 ok");
    assert!(waiter_done.load(Ordering::SeqCst));

    // Failed state is sticky across defer, barrier, and commit_now.
    let err = wal
        .commit_now(
            &fs,
            Box::new(|_| Err(Error::operational("journal.sync", "io error"))),
        )
        .expect_err("commit fails");
    assert_eq!(err.code, "journal.barrier_failed");
    assert_eq!(
        wal.failure().expect("failure").code,
        "journal.barrier_failed"
    );
    let closure_ran = Arc::new(AtomicBool::new(false));
    let closure_ran_c = Arc::clone(&closure_ran);
    assert_eq!(
        wal.defer(|| {
            closure_ran_c.store(true, Ordering::SeqCst);
            Ok(((), Box::new(|_| Ok(()))))
        })
        .expect_err("defer on Failed")
        .code,
        "journal.barrier_failed"
    );
    assert!(!closure_ran.load(Ordering::SeqCst));
    assert_eq!(
        wal.barrier(&fs).expect_err("barrier on Failed").code,
        "journal.barrier_failed"
    );
    assert_eq!(
        wal.commit_now(
            &fs,
            Box::new(move |_| {
                closure_ran_c.store(true, Ordering::SeqCst);
                Ok(())
            })
        )
        .expect_err("commit_now on Failed")
        .code,
        "journal.barrier_failed"
    );
    assert!(!closure_ran.load(Ordering::SeqCst));

    // Panicking commit transitions to Failed and wakes waiters without hanging.
    let wal = Arc::new(WriteAhead::new());
    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let entered_c = Arc::clone(&entered);
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let release_c = Arc::clone(&release);
    wal.defer(|| {
        Ok((
            (),
            Box::new(move |_| {
                {
                    let mut flag = entered_c.0.lock().expect("lock");
                    *flag = true;
                    entered_c.1.notify_all();
                }
                let mut go = release_c.0.lock().expect("lock");
                while !*go {
                    go = release_c.1.wait(go).expect("wait");
                }
                panic!("simulated commit panic");
            }),
        ))
    })
    .expect("defer panic");
    let wal_p = Arc::clone(&wal);
    let t_panic = std::thread::spawn(move || {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = wal_p.barrier(&RealFs);
        }));
    });
    {
        let mut flag = entered.0.lock().expect("lock");
        while !*flag {
            flag = entered.1.wait(flag).expect("wait");
        }
    }
    let wal_w = Arc::clone(&wal);
    let t_wait = std::thread::spawn(move || wal_w.barrier(&RealFs));
    std::thread::sleep(Duration::from_millis(20));
    {
        let mut go = release.0.lock().expect("lock");
        *go = true;
        release.1.notify_all();
    }
    t_panic.join().expect("panic thread joined");
    let wait_err = t_wait.join().expect("waiter joined").expect_err("failed");
    assert_eq!(wait_err.code, "journal.barrier_failed");
    assert_eq!(
        wal.failure().expect("sticky failure").code,
        "journal.barrier_failed"
    );
}

#[test]
fn test_wal_fs_barriers_sync_only() {
    use std::{
        io::{self, Read, Write},
        sync::Mutex,
    };

    use xqua_os::{DirEntry, Error, Meta, WalFs, WriteAhead};

    struct LogFs {
        inner: RealFs,
        events: Mutex<Vec<&'static str>>,
    }

    impl LogFs {
        fn new() -> Self {
            Self {
                inner: RealFs,
                events: Mutex::new(Vec::new()),
            }
        }
        fn take(&self) -> Vec<&'static str> {
            std::mem::take(&mut *self.events.lock().expect("events"))
        }
    }

    impl Fs for LogFs {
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
        fn write_new(&self, p: &Path, bytes: &[u8], mode: FileMode) -> io::Result<()> {
            self.events.lock().expect("events").push("write_new");
            self.inner.write_new(p, bytes, mode)
        }
        fn create_writer(&self, p: &Path, mode: FileMode) -> io::Result<Box<dyn Write>> {
            self.inner.create_writer(p, mode)
        }
        fn append(&self, p: &Path, bytes: &[u8]) -> io::Result<()> {
            self.inner.append(p, bytes)
        }
        fn sync_file(&self, p: &Path) -> io::Result<()> {
            self.events.lock().expect("events").push("sync_file");
            self.inner.sync_file(p)
        }
        fn sync_dir(&self, p: &Path) -> io::Result<()> {
            self.events.lock().expect("events").push("sync_dir");
            self.inner.sync_dir(p)
        }
        fn sync_file_ordered(&self, p: &Path) -> io::Result<()> {
            self.events
                .lock()
                .expect("events")
                .push("sync_file_ordered");
            self.inner.sync_file_ordered(p)
        }
        fn sync_file_written(&self, p: &Path) -> io::Result<()> {
            self.events
                .lock()
                .expect("events")
                .push("sync_file_written");
            self.inner.sync_file_written(p)
        }
        fn sync_dir_ordered(&self, p: &Path) -> io::Result<()> {
            self.events.lock().expect("events").push("sync_dir_ordered");
            self.inner.sync_dir_ordered(p)
        }
        fn confirm_dir(
            &self,
            dir: &Path,
        ) -> io::Result<Box<dyn FnOnce() -> io::Result<()> + Send>> {
            self.events.lock().expect("events").push("confirm_dir_open");
            self.inner.confirm_dir(dir)
        }
        fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            self.events.lock().expect("events").push("rename");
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

    let dir = scratch("wal-fs");
    let raw = LogFs::new();
    let wal = WriteAhead::new();
    let wfs = WalFs::new(&raw, &wal);

    let a = dir.join("a");
    let b = dir.join("b");

    // Unarmed: sync_file surfaces journal.barrier_unarmed cleanly.
    fs::write(&a, b"hello").expect("seed");
    let err = wfs.sync_file(&a).expect_err("unarmed sync_file fails");
    let inner = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<Error>())
        .expect("typed xqua_os::Error preserved");
    assert_eq!(inner.code, "journal.barrier_unarmed");
    assert!(raw.take().is_empty());

    // confirm_dir does NOT fire the barrier even while Unarmed or Pending.
    let confirm = wfs.confirm_dir(&dir).expect("confirm_dir while unarmed");
    confirm().expect("confirm closure");
    assert_eq!(raw.take(), vec!["confirm_dir_open"]);

    // Arm barrier, then verify write_new, rename, and confirm_dir do NOT fire it.
    let barrier_fires = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let bf1 = Arc::clone(&barrier_fires);
    wal.defer(|| {
        Ok((
            (),
            Box::new(move |_| {
                bf1.lock().expect("bf").push("barrier_commit");
                Ok(())
            }),
        ))
    })
    .expect("defer");

    wfs.write_new(&b, b"data", FileMode::Private)
        .expect("write_new");
    wfs.rename(&b, &a).expect("rename");
    let confirm = wfs.confirm_dir(&dir).expect("confirm_dir while pending");
    confirm().expect("confirm closure");
    assert!(
        barrier_fires.lock().expect("bf").is_empty(),
        "write_new, rename, and confirm_dir must not fire the barrier"
    );
    assert_eq!(raw.take(), vec!["write_new", "rename", "confirm_dir_open"]);

    // sync_file fires the barrier BEFORE raw.sync_file.
    wfs.sync_file(&a).expect("sync_file");
    assert_eq!(*barrier_fires.lock().expect("bf"), vec!["barrier_commit"]);
    assert_eq!(raw.take(), vec!["sync_file"]);

    // Re-arm and verify sync_dir fires the barrier BEFORE raw.sync_dir.
    let bf2 = Arc::clone(&barrier_fires);
    wal.defer(|| {
        Ok((
            (),
            Box::new(move |_| {
                bf2.lock().expect("bf").push("barrier_commit_2");
                Ok(())
            }),
        ))
    })
    .expect("defer 2");
    wfs.sync_dir(&dir).expect("sync_dir");
    assert_eq!(
        *barrier_fires.lock().expect("bf"),
        vec!["barrier_commit", "barrier_commit_2"]
    );
    assert_eq!(raw.take(), vec!["sync_dir"]);

    // The syncs that only order do the same: what they bring to the drive can reach
    // the medium before the journal does.
    type Sync = fn(&WalFs<'_>, &Path) -> io::Result<()>;
    let ordered: [(&str, Sync, &Path); 3] = [
        ("sync_file_ordered", |fs, p| fs.sync_file_ordered(p), &a),
        ("sync_file_written", |fs, p| fs.sync_file_written(p), &a),
        ("sync_dir_ordered", |fs, p| fs.sync_dir_ordered(p), &dir),
    ];
    for (name, sync, path) in ordered {
        let fires = Arc::clone(&barrier_fires);
        wal.defer(|| {
            Ok((
                (),
                Box::new(move |_| {
                    fires.lock().expect("bf").push(name);
                    Ok(())
                }),
            ))
        })
        .expect("defer");
        sync(&wfs, path).expect(name);
        assert_eq!(barrier_fires.lock().expect("bf").last(), Some(&name));
        assert_eq!(raw.take(), vec![name]);
    }

    // Failing commit through WalFs preserves journal.barrier_failed and skips inner sync_file.
    wal.defer(|| {
        Ok((
            (),
            Box::new(|_| Err(Error::operational("journal.sync", "fsync failed"))),
        ))
    })
    .expect("defer fail");
    let err = wfs.sync_file(&a).expect_err("barrier failed");
    let inner = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<Error>())
        .expect("typed Error preserved");
    assert_eq!(inner.code, "journal.barrier_failed");
    assert!(raw.take().is_empty(), "inner sync_file must not run");
}

#[test]
fn test_file_stat() {
    let dir = scratch("file-stat");
    let missing = dir.join("missing");
    assert_eq!(xqua_os::file_stat(&missing).expect("missing"), None);

    let file = dir.join("hello.txt");
    fs::write(&file, b"hello").expect("write");
    assert_eq!(
        xqua_os::file_stat(&file.join("child")).expect("not a dir"),
        None
    );

    let stat = xqua_os::file_stat(&file)
        .expect("stat file")
        .expect("file exists");
    assert_eq!(stat.size, 5);
    assert!(!stat.is_dir);
    assert!(!stat.is_symlink);
    assert!(stat.mtime_ns > 0);
    assert!(stat.ctime_ns > 0);
    #[cfg(unix)]
    assert_ne!(stat.mode & 0o600, 0);
    #[cfg(windows)]
    assert_eq!(stat.mode, 0o644);

    let sub = dir.join("subdir");
    fs::create_dir_all(&sub).expect("mkdir");
    let dir_stat = xqua_os::file_stat(&sub)
        .expect("stat dir")
        .expect("dir exists");
    assert!(dir_stat.is_dir);
    assert!(!dir_stat.is_symlink);

    #[cfg(unix)]
    {
        let link = dir.join("dir-link");
        std::os::unix::fs::symlink(&sub, &link).expect("symlink");
        let link_stat = xqua_os::file_stat(&link)
            .expect("stat link")
            .expect("link exists");
        assert!(link_stat.is_symlink);
        assert!(!link_stat.is_dir);
    }
}

#[test]
fn test_replace_file_and_sync_file_path() {
    let dir = scratch("replace-sync");
    let src = dir.join("src");
    let dst = dir.join("dst");
    fs::write(&dst, b"old").expect("write dst");
    let real_fs = RealFs;
    real_fs.set_readonly(&dst, true).expect("readonly dst");

    fs::write(&src, b"new").expect("write src");
    let before = xqua_os::io_stats().fsyncs;
    xqua_os::sync_file_path(&src).expect("sync_file_path");
    assert!(
        xqua_os::io_stats().fsyncs > before,
        "sync_file_path must increment fsync counter"
    );

    xqua_os::replace_file(&src, &dst).expect("replace_file over readonly");
    assert_eq!(fs::read(&dst).expect("read dst"), b"new");
    assert!(!src.exists());
}

#[test]
fn test_replace_file_readonly_source() {
    let dir = scratch("replace-readonly-src");
    let src = dir.join("src.exe");
    let dst = dir.join("dst.exe");
    fs::write(&dst, b"old-delivery").expect("write dst");
    fs::write(&src, b"built-readonly").expect("write src");
    let mut perms = fs::metadata(&src).expect("meta").permissions();
    perms.set_readonly(true);
    fs::set_permissions(&src, perms).expect("readonly src");

    xqua_os::replace_file(&src, &dst).expect("replace readonly source");
    assert_eq!(fs::read(&dst).expect("read dst"), b"built-readonly");
    assert!(!src.exists(), "source temp must be moved");
}

#[test]
fn test_simplify_windows_verbatim() {
    assert_eq!(
        xqua_os::simplify_windows_verbatim(PathBuf::from(r"\\?\C:\Users\me\proj")),
        PathBuf::from(r"C:\Users\me\proj")
    );
    assert_eq!(
        xqua_os::simplify_windows_verbatim(PathBuf::from(r"\\?\C:\")),
        PathBuf::from(r"C:\")
    );
    assert_eq!(
        xqua_os::simplify_windows_verbatim(PathBuf::from(r"\\?\UNC\server\share\dir")),
        PathBuf::from(r"\\server\share\dir")
    );
    let volume = PathBuf::from(r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\foo");
    assert_eq!(xqua_os::simplify_windows_verbatim(volume.clone()), volume);
    let trailing_dot = PathBuf::from(r"\\?\C:\dir\name.");
    assert_eq!(
        xqua_os::simplify_windows_verbatim(trailing_dot.clone()),
        trailing_dot
    );
    let trailing_space = PathBuf::from(r"\\?\C:\dir\name ");
    assert_eq!(
        xqua_os::simplify_windows_verbatim(trailing_space.clone()),
        trailing_space
    );
    let reserved = PathBuf::from(r"\\?\C:\dir\NUL.txt");
    assert_eq!(
        xqua_os::simplify_windows_verbatim(reserved.clone()),
        reserved
    );
    let too_long = PathBuf::from(format!(r"\\?\C:\{}", "a".repeat(257)));
    assert_eq!(
        xqua_os::simplify_windows_verbatim(too_long.clone()),
        too_long
    );
    let unix_path = PathBuf::from("/home/user/xqua");
    assert_eq!(
        xqua_os::simplify_windows_verbatim(unix_path.clone()),
        unix_path
    );
}

#[test]
fn test_free_bytes_and_touch_mtime() {
    let dir = scratch("free-and-touch");
    let dir_free = xqua_os::free_bytes(&dir)
        .expect("free_bytes on dir")
        .expect("free_bytes measured on host");
    assert!(dir_free > 0, "expected positive free bytes");
    let total = xqua_os::total_bytes(&dir).expect("total_bytes on dir");
    assert!(total >= dir_free, "{total} < {dir_free}");
    assert!(xqua_os::total_bytes(&dir.join("absent")).is_err());

    let clock = dir.join("clock");
    xqua_os::touch_mtime(&clock).expect("initial touch");
    let first = xqua_os::file_stat(&clock)
        .expect("stat first")
        .expect("clock exists");
    let file_free = xqua_os::free_bytes(&clock)
        .expect("free_bytes on file")
        .expect("free_bytes measured on file");
    assert!(file_free > 0, "expected positive free bytes for file");

    std::thread::sleep(Duration::from_millis(50));
    xqua_os::touch_mtime(&clock).expect("second touch");
    let second = xqua_os::file_stat(&clock)
        .expect("stat second")
        .expect("clock exists");
    assert!(
        second.mtime_ns > first.mtime_ns,
        "touch_mtime must advance mtime_ns: first={} second={}",
        first.mtime_ns,
        second.mtime_ns
    );
}

#[test]
fn test_env_helpers() {
    use std::collections::BTreeMap;
    let mut env = BTreeMap::new();
    xqua_os::env_upsert(&mut env, "Path", "a".to_string());
    xqua_os::env_upsert(&mut env, "PATH", "b".to_string());
    assert_eq!(xqua_os::env_get(&env, "PATH"), Some("b"));
    #[cfg(windows)]
    {
        assert_eq!(env.len(), 1);
        assert_eq!(xqua_os::env_get(&env, "path"), Some("b"));
        assert_eq!(xqua_os::env_remove(&mut env, "path").as_deref(), Some("b"));
        assert!(env.is_empty());
    }
    #[cfg(not(windows))]
    {
        assert_eq!(env.len(), 2);
        assert_eq!(xqua_os::env_get(&env, "Path"), Some("a"));
        assert_eq!(xqua_os::env_remove(&mut env, "PATH").as_deref(), Some("b"));
        assert_eq!(env.len(), 1);
    }
}

#[cfg(windows)]
#[test]
fn test_jobserver_semaphore() {
    let name = format!(
        "xqua-os-test-{}",
        &xqua_os::random_16_hex().expect("rand")[..12]
    );
    let js = xqua_os::Jobserver::create_named(&name, 3).expect("create semaphore");
    assert_eq!(js.kind(), "semaphore");
    assert_eq!(js.auth(), name);
    assert!(
        xqua_os::Jobserver::create_named(&name, 1).is_err(),
        "duplicate semaphore name must fail"
    );
    for _ in 0..3 {
        assert!(js.try_acquire().expect("acquire"));
    }
    assert!(!js.try_acquire().expect("empty"));
    js.release().expect("release");
    assert!(js.try_acquire().expect("restored"));
    assert!(!js.try_acquire().expect("empty again"));
    assert!(!js.acquire_until(&|| true).expect("cancelled"));
    js.release().expect("release");
    assert!(js.acquire_until(&|| false).expect("token"));
    drop(js);
    let recreated = xqua_os::Jobserver::create_named(&name, 1).expect("recreate after drop");
    assert!(recreated.try_acquire().expect("recreated token"));
}
