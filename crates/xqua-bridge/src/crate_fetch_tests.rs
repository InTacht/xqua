//! `xqua fetch` writes the crate directories before a build asks for them.

use std::time::{Duration, Instant};

use xqua_cas::Cas;
use xqua_fetch::LockedTree;
use xqua_home::Home;
use xqua_os::{Host, LockMode, lock_with};
use xqua_os_sim::SimFaults;

use crate::{
    Purpose, VendorVerify,
    crate_boot_tests::{files_below, hold_in, hold_repaired, many, syncs_in_vendor},
    crate_dir::{crates_lock_path, crates_root},
    crate_fetch::CrateWriter,
    crate_gc,
    crate_stat::{self, Validity},
    crate_tests::{NO_GRACE, boot, dirs, held, staged},
    tests::{CLOCK, REAL_FS, RecordingFs, home_at, kinds, on_thread, real_host, scratch},
};

const LOCK: &[u8] = b"the bytes of a Cargo.lock";
const OLD_ENOUGH: Duration = Duration::from_millis(1100);

fn set_id() -> String {
    crate::vendor_id(LOCK)
}

/// Fetch: write `during`, then finish with all of `trees`. Returns the kinds of
/// the events.
fn fetch(
    host: &Host<'_>,
    home: &Home,
    during: &[LockedTree],
    trees: &[LockedTree],
    validity: Option<Validity>,
) -> Vec<&'static str> {
    let writer = CrateWriter::with_validity(host, home, validity);
    during.iter().for_each(|tree| writer.write(tree));
    let (notes, done) = writer.finish(LOCK, trees);
    done.expect("finish");
    kinds(&notes)
}

fn recorded(home: &Home, validity: Validity) -> usize {
    crate_stat::load(home, &set_id(), validity).crates.len()
}

/// A crate that is too young gets no record and costs no wait. Once it is a
/// second old, a fetch or a build compares it, without a wait on any system.
#[test]
fn test_fetch_writes_crates_and_records_the_old_ones() {
    let dir = scratch("fetch-writes");
    let home = home_at(&dir.join("home"), NO_GRACE);
    let host = real_host();
    let trees = many(&Cas::new(&home, &host), 6);
    let here = boot(1);
    let writer = CrateWriter::with_validity(&host, &home, Some(here));
    trees[..4].iter().for_each(|tree| writer.write(tree));
    let there = |home: &Home| {
        let all = dirs(home, &trees);
        all.iter().filter(|krate| krate.top().exists()).count()
    };
    assert_eq!((there(&home), staged(&home)), (4, 0));
    std::thread::sleep(OLD_ENOUGH);
    // Two crates are missing. They are written now, and are young.
    let started = Instant::now();
    let (notes, done) = writer.finish(LOCK, &trees);
    let took = started.elapsed();
    done.expect("finish");
    assert_eq!(kinds(&notes), ["vendor.materialized"; 2]);
    assert_eq!(there(&home), 6);
    if took < Duration::from_millis(900) {
        assert_eq!(recorded(&home, here), 4);
    }

    std::thread::sleep(OLD_ENOUGH);
    let build = held(hold_in(
        &home,
        &set_id(),
        &trees,
        (Purpose::Dev, Some(here)),
    ));
    assert_eq!(build.times().write_ms, 0);
    assert_eq!(build.times().wait_ms, 0);
    assert_eq!(recorded(&home, here), 6);
    drop(build);
    let warm = held(hold_in(
        &home,
        &set_id(),
        &trees,
        (Purpose::Dev, Some(here)),
    ));
    assert_eq!(warm.verify(), VendorVerify::Stat);
    drop(warm);
    let gate = held(hold_in(
        &home,
        &set_id(),
        &trees,
        (Purpose::Gate, Some(here)),
    ));
    assert_eq!(gate.verify(), VendorVerify::Full);
    drop(gate);
    // A fetch with nothing to do changes nothing and tells nothing.
    let none = fetch(&host, &home, &[], &trees, Some(here));
    assert!(none.is_empty(), "{none:?}");
}

/// Old crates are repaired by the fetch, young ones by the next build.
#[test]
fn test_fetch_repairs_damaged_crates() {
    let dir = scratch("fetch-repairs");
    let home = home_at(&dir.join("home"), NO_GRACE);
    let host = real_host();
    let trees = many(&Cas::new(&home, &host), 5);
    let here = boot(1);
    fetch(&host, &home, &trees, &trees, Some(here));
    let good = files_below(&crates_root(&home));
    let all = dirs(&home, &trees);
    let file = |at: usize| all[at].pkg_dir.join("src/a.rs");
    let damage = || {
        std::fs::write(file(0), "").expect("empty");
        let bytes = std::fs::read(file(1)).expect("read");
        std::fs::write(file(1), &bytes[..bytes.len() / 2]).expect("torn");
        std::fs::remove_file(file(2)).expect("missing file");
        std::fs::remove_dir_all(all[3].top()).expect("missing crate");
        std::fs::write(all[4].pkg_dir.join("more.rs"), "").expect("one more");
    };
    damage();
    std::thread::sleep(OLD_ENOUGH);
    let mut notes = fetch(&host, &home, &[], &trees, Some(here));
    notes.sort_unstable();
    let written = notes.iter().filter(|kind| **kind == "vendor.materialized");
    assert_eq!(written.count(), 2, "the missing one, then the others");
    let repaired = notes.iter().filter(|kind| **kind == "vendor.repaired");
    assert_eq!(repaired.count(), 4);
    assert_eq!(files_below(&crates_root(&home)), good);

    damage();
    fetch(&host, &home, &[], &trees, Some(here));
    let (hold, _) = hold_repaired(&home, &trees, (Purpose::Dev, Some(here)));
    drop(hold);
    assert_eq!(files_below(&crates_root(&home)), good);
}

/// No root names a crate until the fetch ends, so a collector can remove it.
#[test]
fn test_crates_swept_during_a_fetch_are_written_again() {
    let dir = scratch("fetch-swept");
    let home = home_at(&dir.join("home"), NO_GRACE);
    let host = real_host();
    let trees = many(&Cas::new(&home, &host), 3);
    let writer = CrateWriter::with_validity(&host, &home, Some(boot(1)));
    trees.iter().for_each(|tree| writer.write(tree));
    let sweep = |home: &Home| {
        on_thread(home, |host, home, cas| {
            let roots = cas.lock_roots().expect("roots");
            crate_gc::sweep(host, home, &roots).expect("sweep").len()
        })
    };
    assert_eq!(sweep(&home), 3);
    writer.finish(LOCK, &trees).1.expect("finish");
    assert_eq!(sweep(&home), 0, "the root protects them now");
    assert!(dirs(&home, &trees).iter().all(|krate| krate.top().exists()));
}

/// Where the kernel names no boot, each crate is synced before it gets its name,
/// and both parents are synced after it.
#[test]
fn test_fetch_syncs_crates_without_a_boot_id() {
    for (validity, synced) in [(Some(boot(1)), false), (None, true)] {
        let dir = scratch("fetch-syncs");
        let home = home_at(&dir.join("home"), NO_GRACE);
        let trees = many(&Cas::new(&home, &real_host()), 2);
        let fs = RecordingFs::new();
        let no_faults = SimFaults::new();
        let host = Host::new(&fs, &CLOCK, &no_faults);
        CrateWriter::with_validity(&host, &home, validity).write(&trees[0]);
        let log = fs.take();
        assert_eq!(syncs_in_vendor(&home, &log) > 0, synced, "{log:?}");
        let last = |op: &str| log.iter().rposition(|(o, _)| o == op);
        if synced {
            assert!(last("rename") < last("sync_dir"));
        }
        fetch(&host, &home, &[], &trees, validity);
        assert!(
            crate_stat::load(&home, &set_id(), boot(1))
                .crates
                .is_empty()
        );
    }
}

/// An error while a crate is written stops the others. The end tries again.
#[test]
fn test_fetch_goes_on_after_a_failed_write() {
    let dir = scratch("fetch-fails");
    let home = home_at(&dir.join("home"), NO_GRACE);
    let trees = many(&Cas::new(&home, &real_host()), 3);
    let faults = SimFaults::new();
    faults.io_on("vendor.marker", 2, std::io::ErrorKind::StorageFull);
    let host = Host::new(&REAL_FS, &CLOCK, &faults);
    let writer = CrateWriter::with_validity(&host, &home, Some(boot(1)));
    trees.iter().for_each(|tree| writer.write(tree));
    let there = dirs(&home, &trees);
    assert_eq!(there.iter().filter(|k| k.top().exists()).count(), 1);
    let (notes, done) = writer.finish(LOCK, &trees);
    done.expect("finish");
    assert_eq!(kinds(&notes), ["vendor.materialized"; 2]);
    assert!(there.iter().all(|krate| krate.top().exists()));
}

/// Another run uses the home, so a repair is left to the next build at once.
#[test]
fn test_fetch_does_not_wait_for_a_repair() {
    let dir = scratch("fetch-busy");
    let home = home_at(&dir.join("home"), NO_GRACE);
    let host = real_host();
    let trees = many(&Cas::new(&home, &host), 2);
    fetch(&host, &home, &trees, &trees, Some(boot(1)));
    std::fs::write(dirs(&home, &trees)[0].pkg_dir.join("src/a.rs"), "").expect("damage");
    std::thread::sleep(OLD_ENOUGH);
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let (locked, is_locked) = std::sync::mpsc::channel();
    let path = crates_lock_path(&home);
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let run = lock_with(&REAL_FS, &path, LockMode::Shared, None, &CLOCK).expect("run");
            locked.send(()).expect("locked");
            let _ = wait.recv();
            drop(run);
        });
        is_locked.recv().expect("locked");
        let writer = CrateWriter::with_validity(&host, &home, Some(boot(1)));
        let started = Instant::now();
        let error = writer.finish(LOCK, &trees).1.expect_err("busy");
        assert_eq!(error.code, "lock.timeout");
        assert!(started.elapsed() < Duration::from_secs(30));
        drop(release);
    });
    let (hold, damaged) = {
        let run = (Purpose::Dev, Some(boot(1)));
        hold_repaired(&home, &trees, run)
    };
    assert_eq!(damaged, 1);
    drop(hold);
}
