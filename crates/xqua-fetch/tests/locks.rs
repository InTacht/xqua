//! Lock rank order for the fetch pipeline: 15, 20, 22, 24, 50, 60 ascend, and
//! the real sequence takes the crate lock (15), the index lock (24), releases
//! 24, then takes the publish lock (20).

use xqua_os::{Host, LockMode, lock_with};

#[test]
fn test_fetch_lock_order() {
    let base = xqua_test_support::scratch("fetch-lock-order");
    let host = Host::real();
    let deadline = Some(host.clock.mono_ns() + 60_000_000_000);
    // A plain ascending acquisition of every rank the pipeline can hold.
    let paths = [
        base.join("registry/locks/crate/serde-1.0.229.lock"),
        base.join("state/roots.lock"),
        base.join("state/xqua-lock.lock"),
        base.join("registry/locks/index/index.crates.io.lock"),
        base.join("cas/locks/ab/abcdef"),
        base.join("cas/packs/p0.lock"),
    ];
    let mut held = Vec::new();
    for path in &paths {
        held.push(
            lock_with(host.fs, path, LockMode::Exclusive, deadline, host.clock)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display())),
        );
    }
    drop(held);

    // The real package order: hold 15, take and release 24, then take 20.
    let crate_lock = lock_with(
        host.fs,
        &base.join("registry/locks/crate/a-1.0.0.lock"),
        LockMode::Exclusive,
        deadline,
        host.clock,
    )
    .expect("crate lock");
    let index_lock = lock_with(
        host.fs,
        &base.join("registry/locks/index/index.crates.io.lock"),
        LockMode::Exclusive,
        deadline,
        host.clock,
    )
    .expect("index lock");
    drop(index_lock);
    let roots = lock_with(
        host.fs,
        &base.join("state/roots.lock"),
        LockMode::Exclusive,
        deadline,
        host.clock,
    )
    .expect("publish lock after the index lock is released");
    drop(roots);
    drop(crate_lock);

    // Holding 24 and then asking for 20 without releasing 24 is refused.
    let index_lock = lock_with(
        host.fs,
        &base.join("registry/locks/index/index.crates.io.lock"),
        LockMode::Exclusive,
        deadline,
        host.clock,
    )
    .expect("index lock");
    let error = match lock_with(
        host.fs,
        &base.join("state/roots.lock"),
        LockMode::Exclusive,
        deadline,
        host.clock,
    ) {
        Ok(_) => panic!("descending acquisition was allowed"),
        Err(error) => error,
    };
    assert_eq!(error.code, "lock.order");
    drop(index_lock);
}
