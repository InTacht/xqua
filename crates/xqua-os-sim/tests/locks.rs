//! Simulated lock semantics: shared and exclusive contention, deadlines,
//! release on drop and on a simulated process crash, and the rank tracker.

use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use xqua_os::{Clock, LockMode, RealClock, lock_with, try_lock_with};
use xqua_os_sim::{SimClock, SimFs};

fn pack_lock(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("/xqua/cas/packs/{name}.lock"))
}

fn hash_lock() -> std::path::PathBuf {
    let key = "ab".repeat(32);
    std::path::PathBuf::from(format!("/xqua/cas/locks/{}/{key}", &key[0..2]))
}

/// Try from a fresh thread so the caller's thread-local rank stack does not
/// turn a genuine contention probe into an equal-rank order error.
fn try_elsewhere(fs: &Arc<SimFs>, path: &Path, mode: LockMode) -> bool {
    std::thread::scope(|scope| {
        let fs = Arc::clone(fs);
        let path = path.to_path_buf();
        scope
            .spawn(move || {
                try_lock_with(fs.as_ref(), &path, mode)
                    .expect("try")
                    .is_some()
            })
            .join()
            .expect("join")
    })
}

#[test]
fn test_sim_lock_shared_coexist_exclusive_waits() {
    let fs = Arc::new(SimFs::new());
    let first = lock_with(
        fs.as_ref(),
        &pack_lock("p0"),
        LockMode::Shared,
        None,
        &SimClock::new(),
    )
    .expect("first shared");
    let second = lock_with(
        fs.as_ref(),
        &pack_lock("p0"),
        LockMode::Shared,
        None,
        &SimClock::new(),
    )
    .expect("second shared");
    assert!(
        !try_elsewhere(&fs, &pack_lock("p0"), LockMode::Exclusive),
        "an exclusive lock must not join shared holders"
    );
    drop(first);
    assert!(
        !try_elsewhere(&fs, &pack_lock("p0"), LockMode::Exclusive),
        "the second shared holder still blocks exclusive"
    );
    drop(second);
    assert!(
        try_elsewhere(&fs, &pack_lock("p0"), LockMode::Exclusive),
        "exclusive must win once every shared holder is gone"
    );
}

#[test]
fn test_sim_lock_exclusive_blocks_shared() {
    let fs = Arc::new(SimFs::new());
    let held = lock_with(
        fs.as_ref(),
        &pack_lock("p1"),
        LockMode::Exclusive,
        None,
        &SimClock::new(),
    )
    .expect("exclusive");
    assert!(
        !try_elsewhere(&fs, &pack_lock("p1"), LockMode::Shared),
        "a shared lock must not join an exclusive holder"
    );
    drop(held);
    assert!(
        try_elsewhere(&fs, &pack_lock("p1"), LockMode::Shared),
        "shared acquires after the exclusive holder drops"
    );
}

#[test]
fn test_sim_lock_deadline_times_out() {
    let fs = Arc::new(SimFs::new());
    let clock = RealClock;
    let path = pack_lock("p2");
    let _held =
        lock_with(fs.as_ref(), &path, LockMode::Exclusive, None, &clock).expect("exclusive");
    let error = std::thread::scope(|scope| {
        let fs = Arc::clone(&fs);
        let path = path.clone();
        scope
            .spawn(move || {
                lock_with(
                    fs.as_ref(),
                    &path,
                    LockMode::Exclusive,
                    Some(clock.mono_ns() + 50_000_000),
                    &clock,
                )
                .err()
                .expect("the second exclusive must time out")
            })
            .join()
            .expect("join")
    });
    assert_eq!(error.code, "lock.timeout");
}

#[test]
fn test_sim_lock_blocking_waits_for_release() {
    let fs = Arc::new(SimFs::new());
    let clock = RealClock;
    let path = pack_lock("p3");
    let held = lock_with(fs.as_ref(), &path, LockMode::Exclusive, None, &clock).expect("exclusive");
    let entered = Arc::new(AtomicUsize::new(0));
    let released = std::thread::scope(|scope| {
        let waiter_fs = Arc::clone(&fs);
        let waiter_path = path.clone();
        let waiter_entered = Arc::clone(&entered);
        let waiter = scope.spawn(move || {
            let _waiter = lock_with(
                waiter_fs.as_ref(),
                &waiter_path,
                LockMode::Exclusive,
                None,
                &clock,
            )
            .expect("waiter acquires after release");
            waiter_entered.fetch_add(1, Ordering::AcqRel);
        });
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(
            entered.load(Ordering::Acquire),
            0,
            "the waiter must not enter while the lock is held"
        );
        drop(held);
        waiter.join().expect("join waiter");
        true
    });
    assert!(released);
    assert_eq!(entered.load(Ordering::Acquire), 1);
}

#[test]
fn test_sim_lock_released_on_simulated_crash() {
    let fs = SimFs::new();
    let clock = SimClock::new();
    let path = pack_lock("p4");
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _held = lock_with(&fs, &path, LockMode::Exclusive, None, &clock).expect("exclusive");
        panic!("simulated process death");
    }));
    assert!(outcome.is_err(), "the simulated crash unwinds");
    assert!(
        try_lock_with(&fs, &path, LockMode::Exclusive)
            .expect("try")
            .is_some(),
        "a crash must release the held lock"
    );
}

#[test]
fn test_sim_lock_send_across_threads() {
    let fs = Arc::new(SimFs::new());
    let clock = RealClock;
    let path = pack_lock("p5");
    let held = lock_with(fs.as_ref(), &path, LockMode::Exclusive, None, &clock).expect("exclusive");
    let busy = std::thread::scope(|scope| {
        let fs = Arc::clone(&fs);
        let path = path.clone();
        scope
            .spawn(move || {
                try_lock_with(fs.as_ref(), &path, LockMode::Exclusive)
                    .expect("try")
                    .is_none()
            })
            .join()
            .expect("join")
    });
    assert!(busy, "another thread must see the exclusive holder");
    drop(held);
}

#[test]
fn test_lock_order_tracker_rejects_descending() {
    let fs = SimFs::new();
    let clock = SimClock::new();
    let pack = pack_lock("p6");
    let hash = hash_lock();
    let held = lock_with(&fs, &pack, LockMode::Exclusive, None, &clock).expect("rank 60");
    let error = lock_with(&fs, &hash, LockMode::Exclusive, None, &clock)
        .err()
        .expect("rank 50 after rank 60 must be refused");
    assert_eq!(error.code, "lock.order");
    drop(held);
    // Ascending is accepted.
    let roots = Path::new("/xqua/state/roots.lock");
    let gc = Path::new("/xqua/cas/gc.lock");
    let root_lock = lock_with(&fs, roots, LockMode::Exclusive, None, &clock).expect("rank 20");
    let gc_lock = lock_with(&fs, gc, LockMode::Exclusive, None, &clock).expect("rank 30");
    let pack_lock = lock_with(&fs, &pack, LockMode::Exclusive, None, &clock).expect("rank 60");
    drop(pack_lock);
    drop(gc_lock);
    drop(root_lock);
}

#[test]
fn test_lock_order_tracker_rejects_equal_rank() {
    let fs = SimFs::new();
    let clock = SimClock::new();
    let key_a = "aa".repeat(32);
    let key_b = "bb".repeat(32);
    let first = std::path::PathBuf::from(format!("/xqua/cas/locks/{}/{key_a}", &key_a[0..2]));
    let second = std::path::PathBuf::from(format!("/xqua/cas/locks/{}/{key_b}", &key_b[0..2]));
    let _held = lock_with(&fs, &first, LockMode::Exclusive, None, &clock).expect("rank 50");
    let error = lock_with(&fs, &second, LockMode::Exclusive, None, &clock)
        .err()
        .expect("a second rank 50 while holding one is not ascending");
    assert_eq!(error.code, "lock.order");
}
