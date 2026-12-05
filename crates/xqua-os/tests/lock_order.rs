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
