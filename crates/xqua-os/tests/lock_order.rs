//! m2: the scheduler's action (28) and slot (35) locks take part in the rank
//! tracker, so a lower-rank acquisition while either is held is refused.

use std::path::PathBuf;

use xqua_os::{Host, LockMode, lock_file, lock_with, try_lock_with};

fn scratch(tag: &str) -> PathBuf {
    xqua_test_support::scratch(&format!("lock-order-{tag}"))
}

#[test]
fn test_action_lock_rank_is_tracked() {
    let dir = scratch("action");
    let host = Host::real();
    let action = dir.join("build/actions/abc/lock");
    let roots = dir.join("state/roots.lock");
    let held = lock_file(&action, LockMode::Exclusive, None, host.clock).expect("action lock");
    let error = match lock_with(host.fs, &roots, LockMode::Exclusive, None, host.clock) {
        Ok(_) => panic!("rank 20 after rank 28 must be refused"),
        Err(error) => error,
    };
    assert_eq!(error.code, "lock.order");
    drop(held);
}

#[test]
fn test_slot_lock_rank_is_tracked() {
    let dir = scratch("slot");
    let host = Host::real();
    let slot = dir.join("run/slots/0.lock");
    let roots = dir.join("state/roots.lock");
    let held = try_lock_with(host.fs, &slot, LockMode::Exclusive)
        .expect("slot try lock")
        .expect("slot is free");
    let error = match lock_with(host.fs, &roots, LockMode::Exclusive, None, host.clock) {
        Ok(_) => panic!("rank 20 after rank 35 must be refused"),
        Err(error) => error,
    };
    assert_eq!(error.code, "lock.order");
    drop(held);
}

#[test]
fn test_engine_lock_order() {
    let dir = scratch("engine");
    let host = Host::real();
    let engine = dir.join("build/engine/locks/0123456789abcdef.lock");
    let vendor = dir.join("build/vendor/locks/0123456789abcdef0123456789abcdef.lock");
    let held = try_lock_with(host.fs, &engine, LockMode::Exclusive)
        .expect("engine try lock")
        .expect("engine lock is free");
    let error = match lock_with(host.fs, &vendor, LockMode::Shared, None, host.clock) {
        Ok(_) => panic!("rank 21 after rank 26 must be refused"),
        Err(error) => error,
    };
    assert_eq!(error.code, "lock.order");
    drop(held);
    // The documented chain: 21 shared, then 26 exclusive.
    let vendor_held =
        lock_with(host.fs, &vendor, LockMode::Shared, None, host.clock).expect("vendor shared");
    let engine_held = try_lock_with(host.fs, &engine, LockMode::Exclusive)
        .expect("engine after vendor")
        .expect("engine lock is free");
    drop(engine_held);
    drop(vendor_held);
}

#[test]
fn test_engine_worker_ranks() {
    // An engine worker thread sets floor 28: 26, 21, and 20 are refused even
    // with nothing held, the action chain (28,35) then (28,50,60) passes, and
    // every rank is recorded.
    let dir = scratch("worker");
    let worker = std::thread::spawn(move || {
        let host = Host::real();
        let floor = xqua_os::rank_floor(28);
        for low in [
            "build/engine/locks/0123456789abcdef.lock",
            "build/vendor/locks/0123456789abcdef0123456789abcdef.lock",
            "state/roots.lock",
        ] {
            let error = match lock_with(host.fs, &dir.join(low), LockMode::Shared, None, host.clock)
            {
                Ok(_) => panic!("{low} must be refused below the floor"),
                Err(error) => error,
            };
            assert_eq!(error.code, "lock.order", "{low}");
        }
        let action = lock_file(
            &dir.join("build/actions/abc/lock"),
            LockMode::Exclusive,
            None,
            host.clock,
        )
        .expect("action lock");
        let slot = try_lock_with(host.fs, &dir.join("run/slots/0.lock"), LockMode::Exclusive)
            .expect("slot try lock")
            .expect("slot is free");
        // The slot is released once the group is reaped; the
        // result store then takes 50 and 60 under the action lock alone.
        drop(slot);
        let object = lock_with(
            host.fs,
            &dir.join("cas/locks/ab/abcdef"),
            LockMode::Exclusive,
            None,
            host.clock,
        )
        .expect("object lock under 28");
        let pack = lock_with(
            host.fs,
            &dir.join("cas/packs/p0.lock"),
            LockMode::Exclusive,
            None,
            host.clock,
        )
        .expect("pack lock under 28");
        drop(pack);
        drop(object);
        drop(action);
        let taken = floor.taken();
        drop(floor);
        // The floor is gone: a low rank is allowed again on this thread.
        let roots = lock_with(
            host.fs,
            &dir.join("state/roots.lock"),
            LockMode::Shared,
            None,
            host.clock,
        )
        .expect("roots after the floor");
        drop(roots);
        taken
    });
    assert_eq!(worker.join().expect("worker"), [28, 35, 50, 60]);
}

#[test]
fn test_engine_lock_order_shared_store() {
    // The shared store prepare chain: 19s, 21s, 23s, release 19, then 26x. A GC's 19x
    // or 23x is never taken under 26, and 19 is refused under 23.
    let dir = scratch("shared-store");
    let host = Host::real();
    let turnstile = dir.join("build/shared/turnstile.lock");
    let store = dir.join("build/shared/store.lock");
    let vendor = dir.join("build/vendor/locks/0123456789abcdef0123456789abcdef.lock");
    let engine = dir.join("build/engine/locks/0123456789abcdef.lock");
    let gate = lock_file(&turnstile, LockMode::Shared, None, host.clock).expect("19s");
    let vendor_held =
        lock_with(host.fs, &vendor, LockMode::Shared, None, host.clock).expect("21s after 19");
    let store_held = lock_file(&store, LockMode::Shared, None, host.clock).expect("23s after 21");
    drop(gate);
    let error = match lock_file(&turnstile, LockMode::Shared, None, host.clock) {
        Ok(_) => panic!("rank 19 after rank 23 must be refused"),
        Err(error) => error,
    };
    assert_eq!(error.code, "lock.order");
    let engine_held = try_lock_with(host.fs, &engine, LockMode::Exclusive)
        .expect("26x after 23")
        .expect("engine lock is free");
    let error = match lock_file(&store, LockMode::Exclusive, None, host.clock) {
        Ok(_) => panic!("rank 23 after rank 26 must be refused"),
        Err(error) => error,
    };
    assert_eq!(error.code, "lock.order");
    drop(engine_held);
    drop(store_held);
    drop(vendor_held);
    // GC alone: 19x then 23x, then 19 released.
    let gate = lock_file(&turnstile, LockMode::Exclusive, None, host.clock).expect("19x");
    let gc = lock_file(&store, LockMode::Exclusive, None, host.clock).expect("23x after 19x");
    drop(gate);
    drop(gc);
}

#[test]
fn test_fetch_publish_ranks_29_and_40() {
    let dir = scratch("fetch-publish-ranks");
    let host = Host::real();
    let deadline = Some(host.clock.mono_ns() + 5_000_000_000);
    let crate_lock = dir.join("registry/locks/crate/serde-1.0.0.lock");
    let roots = dir.join("state/roots.lock");
    let publish = dir.join("state/roots-publish.lock");
    let gc = dir.join("cas/gc.lock");
    let root_lock = dir.join("registry/locks/root/fetch-0123456789abcdef.lock");
    let cas_obj = dir.join("cas/locks/ab/abcdef");

    // Fetch publish chain: 15x -> 20s -> 29s -> drop 20s -> 40x -> 50x.
    let g15 = lock_with(
        host.fs,
        &crate_lock,
        LockMode::Exclusive,
        deadline,
        host.clock,
    )
    .expect("15x");
    let g20 = lock_with(host.fs, &roots, LockMode::Shared, deadline, host.clock).expect("20s");
    let g29 = lock_with(host.fs, &publish, LockMode::Shared, deadline, host.clock)
        .expect("29s after 20s");
    drop(g20);
    // Once 20s is dropped, acquiring 20 again while 29s is held must be refused.
    let err = match lock_with(host.fs, &roots, LockMode::Shared, deadline, host.clock) {
        Ok(_) => panic!("rank 20 after rank 29 must be refused"),
        Err(error) => error,
    };
    assert_eq!(err.code, "lock.order");

    let g40 = lock_with(
        host.fs,
        &root_lock,
        LockMode::Exclusive,
        deadline,
        host.clock,
    )
    .expect("40x after 29s");
    let g50 = lock_with(host.fs, &cas_obj, LockMode::Exclusive, deadline, host.clock)
        .expect("50x after 40x");
    drop(g50);
    drop(g40);
    drop(g29);
    drop(g15);

    // GC chain: 20x -> 29x -> 30x.
    let g20 = lock_with(host.fs, &roots, LockMode::Exclusive, deadline, host.clock).expect("20x");
    let g29 = lock_with(host.fs, &publish, LockMode::Exclusive, deadline, host.clock)
        .expect("29x after 20x");
    let g30 =
        lock_with(host.fs, &gc, LockMode::Exclusive, deadline, host.clock).expect("30x after 29x");
    let err = match try_lock_with(host.fs, &publish, LockMode::Shared) {
        Ok(_) => panic!("rank 29 after rank 30 must be refused"),
        Err(error) => error,
    };
    assert_eq!(err.code, "lock.order");
    drop(g30);
    drop(g29);
    drop(g20);

    // 40x blocks descending 29s, and 50x blocks descending 40x.
    let g40 = lock_with(
        host.fs,
        &root_lock,
        LockMode::Exclusive,
        deadline,
        host.clock,
    )
    .expect("40x");
    let err = match try_lock_with(host.fs, &publish, LockMode::Shared) {
        Ok(_) => panic!("rank 29 after rank 40 must be refused"),
        Err(error) => error,
    };
    assert_eq!(err.code, "lock.order");
    drop(g40);

    let g50 = lock_with(host.fs, &cas_obj, LockMode::Exclusive, deadline, host.clock).expect("50x");
    let err = match try_lock_with(host.fs, &root_lock, LockMode::Exclusive) {
        Ok(_) => panic!("rank 40 after rank 50 must be refused"),
        Err(error) => error,
    };
    assert_eq!(err.code, "lock.order");
    drop(g50);
}

#[test]
fn test_lease_lock_rank_75_orders_after_session_70() {
    let dir = scratch("lease-rank-75");
    let host = Host::real();
    let deadline = Some(host.clock.mono_ns() + 5_000_000_000);
    let session = dir.join("sessions/0123456789abcdef0123456789abcdef/.lock");
    let lease_a = dir.join("state/leases/0123456789abcdef0123456789abcdef.lock");
    let lease_b = dir.join("state/leases/fedcba9876543210fedcba9876543210.lock");
    let evidence = dir.join("evidence/log.lock");
    let events = dir.join("events/log.lock");

    // Claim chain: 70x -> 75x -> 80x -> 90x.
    let g70 = lock_with(host.fs, &session, LockMode::Exclusive, deadline, host.clock).expect("70x");
    let g75 = lock_with(host.fs, &lease_a, LockMode::Exclusive, deadline, host.clock)
        .expect("75x after 70x");
    let g80 = lock_with(
        host.fs,
        &evidence,
        LockMode::Exclusive,
        deadline,
        host.clock,
    )
    .expect("80x after 75x");
    let g90 = lock_with(host.fs, &events, LockMode::Exclusive, deadline, host.clock)
        .expect("90x after 80x");
    drop(g90);
    drop(g80);

    // A second exclusive rank-75 lock (another repo) is refused.
    let err = match try_lock_with(host.fs, &lease_b, LockMode::Exclusive) {
        Ok(_) => panic!("a second exclusive rank 75 must be refused"),
        Err(error) => error,
    };
    assert_eq!(err.code, "lock.order");
    drop(g75);
    drop(g70);

    // Descending 75 -> 70 is refused.
    let g75 = lock_with(host.fs, &lease_a, LockMode::Exclusive, deadline, host.clock).expect("75x");
    let err = match lock_with(host.fs, &session, LockMode::Exclusive, deadline, host.clock) {
        Ok(_) => panic!("rank 70 after rank 75 must be refused"),
        Err(error) => error,
    };
    assert_eq!(err.code, "lock.order");

    // Cleanup release-all: 75x alone, then 90x.
    let g90 = lock_with(host.fs, &events, LockMode::Exclusive, deadline, host.clock)
        .expect("90x after 75x");
    drop(g90);
    drop(g75);
}

#[test]
fn test_queue_multi_lock_rank_74_order() {
    let dir = scratch("queue-multi-rank-74");
    let host = Host::real();
    let deadline = Some(host.clock.mono_ns() + 5_000_000_000);
    let session = dir.join("sessions/0123456789abcdef0123456789abcdef/.lock");
    let multi = dir.join("state/leases/queue-multi.lock");
    let lease_a = dir.join("state/leases/0123456789abcdef0123456789abcdef.lock");

    // Ascending 70 -> 74 -> 75 succeeds.
    let g70 = lock_with(host.fs, &session, LockMode::Exclusive, deadline, host.clock).expect("70x");
    let g74 = lock_with(host.fs, &multi, LockMode::Exclusive, deadline, host.clock)
        .expect("74x after 70x");
    let g75 = lock_with(host.fs, &lease_a, LockMode::Exclusive, deadline, host.clock)
        .expect("75x after 74x");
    drop(g75);
    drop(g74);
    drop(g70);

    // Descending 75 -> 74 fails with lock.order.
    let g75 = lock_with(host.fs, &lease_a, LockMode::Exclusive, deadline, host.clock).expect("75x");
    let err = match lock_with(host.fs, &multi, LockMode::Exclusive, deadline, host.clock) {
        Ok(_) => panic!("rank 74 after rank 75 must be refused"),
        Err(error) => error,
    };
    assert_eq!(err.code, "lock.order");
    assert_eq!(err.exit, xqua_os::EXIT_INVARIANT);
    drop(g75);

    // Descending 74 -> 70 fails with lock.order.
    let g74 = lock_with(host.fs, &multi, LockMode::Exclusive, deadline, host.clock).expect("74x");
    let err = match lock_with(host.fs, &session, LockMode::Exclusive, deadline, host.clock) {
        Ok(_) => panic!("rank 70 after rank 74 must be refused"),
        Err(error) => error,
    };
    assert_eq!(err.code, "lock.order");
    assert_eq!(err.exit, xqua_os::EXIT_INVARIANT);
    drop(g74);
}

#[test]
fn test_queue_drive_lock_unranked() {
    let dir = scratch("queue-drive");
    let host = Host::real();
    let deadline = Some(host.clock.mono_ns() + 5_000_000_000);
    let session = dir.join("sessions/0123456789abcdef0123456789abcdef");
    let drive_path = session.join("queue.lock");
    let events = dir.join("events/log.lock");

    // Taken after rank 90 without lock.order, and never tracked.
    let g90 = lock_with(host.fs, &events, LockMode::Exclusive, deadline, host.clock).expect("90x");
    let drive = try_lock_with(host.fs, &drive_path, LockMode::Exclusive)
        .expect("unranked after 90")
        .expect("drive lock is free");
    assert_eq!(xqua_os::held_ranks(), [90]);
    drop(g90);

    // Held while the session's rank-70 lock is taken and released.
    let g70 = lock_with(
        host.fs,
        &session.join(".lock"),
        LockMode::Exclusive,
        deadline,
        host.clock,
    )
    .expect("70x under the drive lock");
    assert_eq!(xqua_os::held_ranks(), [70]);
    drop(g70);

    // Try-only: a second holder is told busy, never blocked.
    assert!(
        try_lock_with(host.fs, &drive_path, LockMode::Exclusive)
            .expect("second try")
            .is_none()
    );
    drop(drive);
    assert!(xqua_os::held_ranks().is_empty());
}

#[test]
fn test_held_ranks_tracks_ranked_only() {
    let dir = scratch("held-ranks");
    let host = Host::real();
    let deadline = Some(host.clock.mono_ns() + 5_000_000_000);
    assert!(xqua_os::held_ranks().is_empty());

    let g70 = lock_with(
        host.fs,
        &dir.join("sessions/0123456789abcdef0123456789abcdef/.lock"),
        LockMode::Exclusive,
        deadline,
        host.clock,
    )
    .expect("70x");
    let scratch_lock = try_lock_with(host.fs, &dir.join("scratch.lock"), LockMode::Exclusive)
        .expect("unranked")
        .expect("free");
    let g75 = lock_with(
        host.fs,
        &dir.join("state/leases/0123456789abcdef0123456789abcdef.lock"),
        LockMode::Exclusive,
        deadline,
        host.clock,
    )
    .expect("75x");
    let g80 = lock_file(
        &dir.join("evidence/log.lock"),
        LockMode::Shared,
        None,
        host.clock,
    )
    .expect("80s");
    assert_eq!(xqua_os::held_ranks(), [70, 75, 80]);

    // A refused acquisition leaves the tracker unchanged.
    assert!(
        lock_with(
            host.fs,
            &dir.join("state/roots.lock"),
            LockMode::Shared,
            deadline,
            host.clock
        )
        .is_err()
    );
    assert_eq!(xqua_os::held_ranks(), [70, 75, 80]);

    drop(g75);
    assert_eq!(xqua_os::held_ranks(), [70, 80]);
    drop(scratch_lock);
    assert_eq!(xqua_os::held_ranks(), [70, 80]);
    drop(g80);
    drop(g70);
    assert!(xqua_os::held_ranks().is_empty());

    // Per-thread: another thread sees none of this thread's ranks.
    let _g70 = lock_with(
        host.fs,
        &dir.join("sessions/fedcba9876543210fedcba9876543210/.lock"),
        LockMode::Exclusive,
        deadline,
        host.clock,
    )
    .expect("70x again");
    let other = std::thread::spawn(xqua_os::held_ranks)
        .join()
        .expect("thread");
    assert!(other.is_empty());
    assert_eq!(xqua_os::held_ranks(), [70]);
}

#[test]
fn test_lock_with_no_starvation_under_tight_loop_contention() {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    };

    let dir = scratch("no-starvation");
    let path = dir.join("contended.lock");
    let acquired = Arc::new(AtomicBool::new(false));
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let holder_path = path.clone();
    let holder_acquired = Arc::clone(&acquired);

    let holder = std::thread::spawn(move || {
        let host = Host::real();
        let start = Instant::now();
        let mut hold = lock_with(
            host.fs,
            &holder_path,
            LockMode::Exclusive,
            Some(host.clock.mono_ns() + 5_000_000_000),
            host.clock,
        )
        .expect("initial hold");
        ready_tx.send(()).expect("ready");
        while !holder_acquired.load(Ordering::Acquire) && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
            drop(hold);
            std::thread::yield_now();
            hold = lock_with(
                host.fs,
                &holder_path,
                LockMode::Exclusive,
                Some(host.clock.mono_ns() + 5_000_000_000),
                host.clock,
            )
            .expect("reacquire");
        }
        drop(hold);
    });

    ready_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("holder ready");
    let host = Host::real();
    let waiter_guard = lock_with(
        host.fs,
        &path,
        LockMode::Exclusive,
        Some(host.clock.mono_ns() + 5_000_000_000),
        host.clock,
    )
    .expect("waiter must not starve under tight-loop contention");
    acquired.store(true, Ordering::Release);
    drop(waiter_guard);
    holder.join().expect("holder");
}

#[test]
fn test_lock_with_timeout_cleanup_leaves_zero_leaked_lock() {
    use std::time::{Duration, Instant};

    let dir = scratch("timeout-cleanup");
    let path = dir.join("timeout.lock");
    let host = Host::real();
    let held = try_lock_with(host.fs, &path, LockMode::Exclusive)
        .expect("try")
        .expect("lock free");
    let error = match lock_with(
        host.fs,
        &path,
        LockMode::Exclusive,
        Some(host.clock.mono_ns() + 80_000_000),
        host.clock,
    ) {
        Ok(_) => panic!("contended lock must time out"),
        Err(error) => error,
    };
    assert_eq!(error.code, "lock.timeout");
    drop(held);

    let until = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(guard) = try_lock_with(host.fs, &path, LockMode::Exclusive).expect("try") {
            drop(guard);
            break;
        }
        assert!(
            Instant::now() < until,
            "timed-out lock_with leaked an active lock after holder release"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}
