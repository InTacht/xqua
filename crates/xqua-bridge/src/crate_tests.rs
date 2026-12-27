//! Tests of the per-crate directories: ids, publication, crash windows,
//! verification, repair, locks, and removal.

#[cfg(unix)]
use std::path::PathBuf;
use std::{
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::{Duration, Instant},
};

use xqua_cas::Cas;
use xqua_fetch::LockedTree;
use xqua_home::Home;
use xqua_os::{BootId, Host, LockMode, Result, lock_with};
use xqua_os_sim::SimFaults;

use crate::{
    Note, Purpose, VendorVerify,
    crate_dir::{
        self, CrateDir, CrateHold, CrateSet, HoldOutcome, crates_held_value, crates_root,
        enter_crates, hold_set, repair_inner,
    },
    crate_gc,
    crate_stat::Validity,
    gc,
    tests::{CLOCK, Hook, REAL_FS, home_at, kinds, on_thread, real_host, scratch, trees},
    vendor,
};
#[cfg(unix)]
use crate::{crate_dir::CRATE_MARKER, tests::set_mode};

pub(crate) const SET_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub(crate) const SET_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
pub(crate) const NO_GRACE: &str = "[gc]\ngrace_secs = 0\n";

/// The records of one boot, the same on every host that runs the tests.
pub(crate) fn boot(number: u8) -> Validity {
    let id = format!("00000000-0000-0000-0000-0000000000{number:02x}");
    Validity::Boot(BootId::parse(&id).expect("boot id"))
}

fn hold_once(
    host: &Host<'_>,
    home: &Home,
    vendor_id: &str,
    trees: &[LockedTree],
    purpose: Purpose,
    notes: &mut Vec<Note>,
) -> Result<HoldOutcome> {
    let run = (purpose, Some(boot(1)));
    hold_as(host, home, vendor_id, trees, run, notes)
}

/// [`hold_once`] on a host with another boot id, or without one.
pub(crate) fn hold_as(
    host: &Host<'_>,
    home: &Home,
    vendor_id: &str,
    trees: &[LockedTree],
    run: (Purpose, Option<Validity>),
    notes: &mut Vec<Note>,
) -> Result<HoldOutcome> {
    let cas = Cas::new(home, host);
    let set = CrateSet::new(crates_root(home), trees).expect("names");
    let guard = enter_crates(host, home)?;
    hold_set(
        guard,
        host,
        home,
        &cas,
        (vendor_id, trees, &set),
        (run.0.into(), run.1),
        notes,
        None,
    )
}

pub(crate) fn held(outcome: HoldOutcome) -> CrateHold {
    match outcome {
        HoldOutcome::Held(hold, confirm) => {
            confirm.join().expect("root is durable");
            hold
        }
        HoldOutcome::NeedsRepair(ids) => panic!("damaged: {ids:?}"),
    }
}

/// A hold of `trees` that must not need a repair, and the kinds of its notes.
fn hold(
    home: &Home,
    id: &str,
    trees: &[LockedTree],
    purpose: Purpose,
) -> (CrateHold, Vec<&'static str>) {
    let mut notes = Vec::new();
    let outcome = hold_once(&real_host(), home, id, trees, purpose, &mut notes).expect("hold");
    (held(outcome), kinds(&notes))
}

pub(crate) fn dirs(home: &Home, trees: &[LockedTree]) -> Vec<CrateDir> {
    CrateSet::new(crates_root(home), trees)
        .expect("names")
        .iter()
        .cloned()
        .collect()
}

pub(crate) fn staged(home: &Home) -> usize {
    std::fs::read_dir(home.path("build/vendor/staging"))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("c-"))
        .count()
}

#[test]
fn test_crate_id_two_sources() {
    let dir = scratch("crate-two-sources");
    let home = home_at(&dir.join("home"), "");
    let host = real_host();
    let one = trees(&Cas::new(&home, &host)).remove(0);
    let mut two = one.clone();
    two.source = "registry+https://example.com/other-index".to_string();
    let mut changed = one.clone();
    changed.checksum = "f".repeat(64);
    let set =
        CrateSet::new(crates_root(&home), &[one.clone(), two.clone(), changed]).expect("names");
    let ids: std::collections::BTreeSet<_> = set.iter().map(|krate| krate.id.clone()).collect();
    assert_eq!(ids.len(), 3, "source and checksum are part of the id");
    let got = set.of_tree(&two).expect("second source");
    assert_ne!(got.id, set.of_tree(&one).expect("first source").id);
    assert_eq!(got.pkg_name(), "alpha-1.0.0");
    assert_eq!(got.top(), crates_root(&home).join(got.id.as_str()));
}

/// The peer publishes while our copy is ready: one copy stays, and ours goes.
#[test]
fn test_crate_dir_concurrent_publish() {
    let dir = scratch("crate-concurrent");
    let home = home_at(&dir.join("home"), NO_GRACE);
    let host = real_host();
    let trees = trees(&Cas::new(&home, &host));
    let (peer_home, peer_trees) = (home.clone(), trees.clone());
    let hook = Hook {
        point: "vendor.staging_sync",
        fired: AtomicBool::new(false),
        action: Box::new(move || {
            let trees = peer_trees.clone();
            on_thread(&peer_home, move |_, home, _| {
                let (_hold, notes) = hold(home, SET_B, &trees, Purpose::Gate);
                assert_eq!(notes, ["vendor.materialized"]);
            });
        }),
    };
    let ours = Host::new(&REAL_FS, &CLOCK, &hook);
    let mut notes = Vec::new();
    let outcome = hold_once(&ours, &home, SET_A, &trees, Purpose::Gate, &mut notes).expect("ours");
    let hold = held(outcome);
    assert!(hook.fired.load(Ordering::SeqCst));
    assert_eq!(staged(&home), 0, "the losing copy is deleted");
    for krate in dirs(&home, &trees) {
        assert!(hold.unchanged(&krate.id));
    }
    let count = std::fs::read_dir(crates_root(&home)).expect("c").count();
    assert_eq!(count, trees.len());
}

#[test]
fn test_crate_dir_crash_points() {
    let dir = scratch("crate-crash");
    let home = home_at(&dir.join("home"), NO_GRACE);
    let trees = trees(&Cas::new(&home, &real_host()));
    let mut left_staging = false;
    for point in [
        "after_retain",
        "write_file",
        "sync_file",
        "sync_dir",
        "marker",
        "marker_sync",
        "staging_sync",
        "rename",
        "parents_sync",
    ] {
        crate::trash::remove_tree(&crates_root(&home));
        let faults = SimFaults::new();
        faults.crash_on(&format!("vendor.{point}"), 1);
        let host = Host::new(&REAL_FS, &CLOCK, &faults);
        let error = hold_once(&host, &home, SET_A, &trees, Purpose::Gate, &mut Vec::new())
            .err()
            .unwrap_or_else(|| panic!("{point} did not crash"));
        assert_eq!(error.code, "os.failpoint_crash", "{point}");
        left_staging |= staged(&home) > 0;
        // A crate that is in place is complete, so nothing needs a repair.
        let (hold, _) = hold(&home, SET_A, &trees, Purpose::Gate);
        for krate in dirs(&home, &trees) {
            assert!(hold.unchanged(&krate.id), "{point}");
        }
        // A live run may be writing there, so its staging stays.
        let before = staged(&home);
        on_thread(&home, |host, home, _| crate_gc::clean_staging(host, home)).expect("busy");
        assert_eq!(staged(&home), before, "{point}");
        drop(hold);
        crate_gc::clean_staging(&real_host(), &home).expect("clean");
        assert_eq!(staged(&home), 0, "{point}");
    }
    assert!(left_staging, "no crash left a staged crate");
}

/// Gates compare with the CAS, so an edited marker cannot hide an edited file.
/// Dev runs notice the same edits by stat. Only the damaged crate goes.
#[cfg(unix)]
#[test]
fn test_crate_damage_is_found_and_repaired() {
    type Damage = (&'static str, fn(&CrateDir));
    fn lib(krate: &CrateDir) -> PathBuf {
        krate.pkg_dir.join("Cargo.toml")
    }
    let damages: [Damage; 7] = [
        ("edited", |krate| {
            std::fs::write(lib(krate), "[package]\nname = \"alphb\"\n").expect("edit");
        }),
        ("edited with its marker", |krate| {
            std::fs::write(lib(krate), "longer than before, by a lot of bytes\n").expect("edit");
            let marker = krate.top().join(CRATE_MARKER);
            let text = std::fs::read_to_string(&marker).expect("marker");
            let mut value: serde_json::Value = serde_json::from_str(&text).expect("JSON");
            value["bytes"] = serde_json::json!(4242);
            std::fs::write(&marker, value.to_string()).expect("marker");
        }),
        ("extra file", |krate| {
            std::fs::write(krate.pkg_dir.join("extra.rs"), "").expect("extra");
        }),
        ("extra directory", |krate| {
            std::fs::create_dir(krate.pkg_dir.join("extra")).expect("extra");
        }),
        ("missing file", |krate| {
            std::fs::remove_file(lib(krate)).expect("remove");
        }),
        ("file mode", |krate| set_mode(&lib(krate), 0o755)),
        ("symlink", |krate| {
            let path = lib(krate);
            let copy = krate.top().with_file_name("copy.toml");
            std::fs::rename(&path, &copy).expect("move");
            std::os::unix::fs::symlink(&copy, &path).expect("symlink");
        }),
    ];
    for purpose in [Purpose::Gate, Purpose::Dev] {
        let dir = scratch("crate-damage");
        let home = home_at(&dir.join("home"), NO_GRACE);
        let host = real_host();
        let cas = Cas::new(&home, &host);
        let trees = trees(&cas);
        let set = CrateSet::new(crates_root(&home), &trees).expect("names");
        let alpha = set.of_tree(&trees[0]).expect("alpha");
        let (first, _) = hold(&home, SET_A, &trees, purpose);
        let good = first.files_digest().to_string();
        drop(first);
        for (name, damage) in &damages {
            damage(alpha);
            let mut notes = Vec::new();
            let outcome =
                hold_once(&host, &home, SET_A, &trees, purpose, &mut notes).expect("hold");
            let HoldOutcome::NeedsRepair(ids) = outcome else {
                panic!("{name}: not found by {purpose:?}");
            };
            assert_eq!(ids, std::slice::from_ref(&alpha.id), "{name}");
            let repaired = repair_inner(&host, &home, &cas, &set, &ids, None).expect("repair");
            assert_eq!(kinds(&repaired), ["vendor.repaired"], "{name}");
            let (again, notes) = hold(&home, SET_A, &trees, purpose);
            assert_eq!(notes, ["vendor.materialized"], "{name}");
            assert_eq!(again.files_digest(), good, "{name}");
        }
    }
}

#[test]
fn test_crate_edit_after_verification_is_seen() {
    let dir = scratch("crate-unchanged");
    let home = home_at(&dir.join("home"), NO_GRACE);
    let trees = trees(&Cas::new(&home, &real_host()));
    let all = dirs(&home, &trees);
    for purpose in [Purpose::Gate, Purpose::Dev, Purpose::Dev] {
        let (hold, _) = hold(&home, SET_A, &trees, purpose);
        assert!(all.iter().all(|krate| hold.unchanged(&krate.id)));
        // The same bytes: only a new change time tells.
        let file = all[0].pkg_dir.join("Cargo.toml");
        let bytes = std::fs::read(&file).expect("read");
        std::fs::write(&file, bytes).expect("rewrite");
        assert!(!hold.unchanged(&all[0].id), "{purpose:?}");
        assert!(hold.unchanged(&all[1].id), "{purpose:?}");
    }
}

/// On an overlay whose layers are on different filesystems, directories have
/// another device than files. That is no damage, and nothing is lost by it:
/// edits are seen, and a warm run takes the stat records.
#[test]
fn test_crate_on_two_devices() {
    let dir = scratch("crate-devices");
    let home = home_at(&dir.join("home"), NO_GRACE);
    let trees = trees(&Cas::new(&home, &real_host()));
    let all = dirs(&home, &trees);
    crate::vendor_stat::tests::TWO_DEVICES
        .lock()
        .unwrap()
        .push(crates_root(&home));
    for (purpose, verify) in [
        (Purpose::Gate, VendorVerify::Full),
        (Purpose::Dev, VendorVerify::Full),
        (Purpose::Dev, VendorVerify::Stat),
    ] {
        let (hold, _) = hold(&home, SET_A, &trees, purpose);
        assert_eq!(hold.verify(), verify, "{purpose:?}");
        assert!(all.iter().all(|krate| hold.unchanged(&krate.id)));
    }
    let (hold, _) = hold(&home, SET_A, &trees, Purpose::Dev);
    let file = all[0].pkg_dir.join("Cargo.toml");
    let bytes = std::fs::read(&file).expect("read");
    std::fs::write(&file, bytes).expect("rewrite");
    assert!(!hold.unchanged(&all[0].id));
}

/// A new lock set takes the stat records of the set used last, so only its new
/// crates are read again.
#[test]
fn test_crate_records_carry_over_to_a_new_lock() {
    let dir = scratch("crate-records");
    records_carry_over(&dir.join("home"));
}

/// Where no file can be leased, the first hold waits and already records.
#[cfg(target_os = "linux")]
#[test]
fn test_crate_records_carry_over_without_leases() {
    let shm = PathBuf::from(format!("/dev/shm/xqua-records-{}", std::process::id()));
    if std::fs::create_dir(&shm).is_err() {
        eprintln!("skipped: no tmpfs");
        return;
    }
    let result = std::panic::catch_unwind(|| {
        assert!(!has_leases(&shm));
        records_carry_over(&shm.join("home"));
    });
    std::fs::remove_dir_all(&shm).expect("remove");
    result.expect("tmpfs");
}

/// Whether a hold of new crates can do without the wait.
fn has_leases(dir: &std::path::Path) -> bool {
    let dir = xqua_os::open_read_nonblocking(dir);
    dir.is_ok_and(|dir| xqua_os::quiet_dir(&dir).expect("fstatfs").is_some())
}

fn records_carry_over(dir: &std::path::Path) {
    let home = home_at(dir, NO_GRACE);
    let trees = trees(&Cas::new(&home, &real_host()));
    // Crates have to be a second old for a record.
    let settle = || std::thread::sleep(Duration::from_millis(1100));
    let (new, _) = hold(&home, SET_A, &trees[..1], Purpose::Dev);
    assert_eq!(new.verify(), VendorVerify::Full, "every crate is new");
    drop(new);
    settle();
    let (first, _) = hold(&home, SET_A, &trees[..1], Purpose::Dev);
    let recorded = match has_leases(dir) {
        true => VendorVerify::Full,
        false => VendorVerify::Stat,
    };
    assert_eq!(first.verify(), recorded);
    first.finish(&real_host(), &home, SET_A).expect("used");
    drop(first);
    let (same, notes) = hold(&home, SET_B, &trees[..1], Purpose::Dev);
    assert_eq!(same.verify(), VendorVerify::Stat, "no crate is new");
    assert!(notes.is_empty());
    drop(same);
    let (wider, _) = hold(&home, SET_B, &trees, Purpose::Dev);
    assert_eq!(wider.verify(), VendorVerify::Full, "one crate is new");
    drop(wider);
    settle();
    drop(hold(&home, SET_B, &trees, Purpose::Dev));
    let (warm, _) = hold(&home, SET_B, &trees, Purpose::Dev);
    assert_eq!(warm.verify(), VendorVerify::Stat);
    drop(warm);
    let (gate, _) = hold(&home, SET_B, &trees, Purpose::Gate);
    assert_eq!(gate.verify(), VendorVerify::Full, "a gate reads every byte");
}

#[test]
fn test_crate_workers_are_bounded() {
    let (now, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let items: Vec<usize> = (0..800).collect();
    let out = crate_dir::pooled(&items, |item| {
        most.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_micros(200));
        now.fetch_sub(1, Ordering::SeqCst);
        item * 2
    })
    .expect("workers");
    assert!(most.load(Ordering::SeqCst) <= 8);
    assert!(
        out.iter()
            .enumerate()
            .all(|(index, value)| *value == index * 2)
    );
}

/// Rank 16 is the first lock of a run: not allowed once the store turnstile
/// (19) is held.
#[test]
fn test_crate_lock_order() {
    let dir = scratch("crate-lock-order");
    let home = home_at(&dir.join("home"), NO_GRACE);
    let host = real_host();
    let turnstile = home.path("build/shared/turnstile.lock");
    let lock = || {
        lock_with(
            host.fs,
            &turnstile,
            LockMode::Shared,
            home.lock_deadline_ns(),
            host.clock,
        )
    };
    let guard = enter_crates(&host, &home).expect("16");
    let inner = lock().expect("19 after 16");
    drop((inner, guard));
    let _outer = lock().expect("19");
    let error = enter_crates(&host, &home).err().expect("16 after 19");
    assert_eq!(error.code, "lock.order");
}

/// A run below another xqua cannot wait for the exclusive lock, because the
/// parent waits for it. Without a parent the repair waits for its deadline.
#[test]
fn test_crate_repair_nested() {
    let dir = scratch("crate-nested");
    let home = home_at(&dir.join("home"), NO_GRACE);
    let host = real_host();
    let trees = trees(&Cas::new(&home, &host));
    let (parent, _) = hold(&home, SET_A, &trees, Purpose::Gate);
    let id = dirs(&home, &trees)[0].id.clone();
    let value = crates_held_value(&host, &crates_root(&home));
    let repair = |held: Option<String>| {
        let (trees, id) = (trees.clone(), id.clone());
        on_thread(&home, move |host, home, cas| {
            let set = CrateSet::new(crates_root(home), &trees).expect("names");
            repair_inner(host, home, cas, &set, &[id], held.as_deref()).map(|notes| notes.len())
        })
    };
    let started = Instant::now();
    let error = repair(Some(value)).expect_err("nested");
    assert_eq!(
        (error.code.as_str(), error.exit),
        ("vendor.repair_nested", 2)
    );
    assert!(error.message.contains("alpha-1.0.0"), "{}", error.message);
    assert!(started.elapsed() < Duration::from_secs(5));
    drop(parent);
    assert_eq!(repair(None).expect("free"), 0, "nothing is damaged");
}

#[test]
fn test_crate_gc_sweep() {
    let dir = scratch("crate-sweep");
    let home = home_at(&dir.join("home"), NO_GRACE);
    let host = real_host();
    let cas = Cas::new(&home, &host);
    let trees = trees(&cas);
    let all = dirs(&home, &trees);
    let present = || -> Vec<bool> { all.iter().map(|krate| krate.top().exists()).collect() };
    drop(hold(&home, SET_A, &trees, Purpose::Gate));
    let (busy, _) = hold(&home, SET_B, &trees[1..], Purpose::Gate);
    let clean = |dry_run: bool| {
        on_thread(&home, move |host, home, cas| {
            gc::clean_bridge(host, home, cas, None, None, dry_run).expect("clean")
        })
    };
    let planned = clean(true);
    assert!(planned.vendor.bytes > 0, "a dry run counts the crates");
    assert_eq!(present(), [true, true]);
    // Set A is free and goes; beta is also in the busy set B.
    clean(false);
    assert_eq!(present(), [false, true]);
    assert!(busy.unchanged(&all[1].id));
    assert!(
        !cas.root_exists(&vendor::root_id(SET_A).expect("root"))
            .expect("root")
    );
    assert!(
        cas.root_exists(&vendor::root_id(SET_B).expect("root"))
            .expect("root")
    );
    drop(busy);
    clean(false);
    assert_eq!(present(), [false, false]);
}

/// The crates count against the vendor budget, also those of a run that was
/// killed right after it registered its lock set.
#[test]
fn test_crate_gc_budget() {
    let dir = scratch("crate-budget");
    let config =
        |budget: u64| format!("[gc]\ngrace_secs = 0\n[build]\nvendor_budget_bytes = {budget}\n");
    let roomy = home_at(&dir.join("home"), &config(1 << 30));
    let host = real_host();
    let cas = Cas::new(&roomy, &host);
    let trees = trees(&cas);
    let all = dirs(&roomy, &trees);
    drop(hold(&roomy, SET_A, &trees[..1], Purpose::Gate));
    let faults = SimFaults::new();
    faults.crash_on("vendor.parents_sync", 1);
    let killed = Host::new(&REAL_FS, &CLOCK, &faults);
    hold_once(
        &killed,
        &roomy,
        SET_B,
        &trees[1..],
        Purpose::Gate,
        &mut Vec::new(),
    )
    .err()
    .expect("killed");
    let total = crate_gc::measure(&host, &roomy);
    assert!(total > 0);
    let collect = |home: &Home| gc::collect(&host, home, &cas, None, None, true).expect("gc");
    assert!(
        collect(&roomy)
            .iter()
            .all(|note| note.kind != "build.evicted")
    );
    assert!(all.iter().all(|krate| krate.top().exists()));
    let tight = home_at(&dir.join("home"), &config(0));
    let notes = collect(&tight);
    let evicted = notes.iter().filter(|note| note.kind == "build.evicted");
    assert_eq!(evicted.count(), 2, "{notes:?}");
    assert!(all.iter().all(|krate| !krate.top().exists()));
    assert_eq!(crate_gc::measure(&host, &tight), 0);
}

/// Crates that no lock set has go first. When that is enough, no set is
/// evicted.
#[test]
fn test_crate_gc_sweeps_before_it_evicts() {
    let dir = scratch("crate-sweep-first");
    let config =
        |budget: u64| format!("[gc]\ngrace_secs = 0\n[build]\nvendor_budget_bytes = {budget}\n");
    let roomy = home_at(&dir.join("home"), &config(1 << 30));
    let host = real_host();
    let cas = Cas::new(&roomy, &host);
    let trees = trees(&cas);
    let all = dirs(&roomy, &trees);
    drop(hold(&roomy, SET_A, &trees[..1], Purpose::Gate));
    let kept = crate_gc::measure(&host, &roomy);
    drop(hold(&roomy, SET_B, &trees[1..], Purpose::Gate));
    // Set B lost its root, as when an eviction stopped half way.
    let guard = cas.lock_roots().expect("roots");
    guard
        .release(&vendor::root_id(SET_B).expect("root"))
        .expect("release");
    drop(guard);
    let tight = home_at(&dir.join("home"), &config(kept));
    let notes = gc::collect(&host, &tight, &cas, None, None, true).expect("gc");
    assert!(
        notes.iter().all(|note| note.kind != "build.evicted"),
        "{notes:?}"
    );
    let present: Vec<bool> = all.iter().map(|krate| krate.top().exists()).collect();
    assert_eq!(present, [true, false]);
}

/// An eviction that stops between the root and the crates leaves no recorded
/// size, so the next run looks for crates that no set has.
#[test]
fn test_crate_gc_stopped_eviction_is_measured_again() {
    let dir = scratch("crate-stopped");
    let config =
        |budget: u64| format!("[gc]\ngrace_secs = 0\n[build]\nvendor_budget_bytes = {budget}\n");
    let roomy = home_at(&dir.join("home"), &config(1 << 30));
    let host = real_host();
    let cas = Cas::new(&roomy, &host);
    let trees = trees(&cas);
    drop(hold(&roomy, SET_A, &trees, Purpose::Gate));
    gc::collect(&host, &roomy, &cas, None, None, true).expect("gc");
    let measured = roomy.path("build/vendor/crates.measured");
    assert!(measured.exists());
    // A directory cannot be removed like a root.
    let root = roomy
        .path("state/roots")
        .join(vendor::root_id(SET_A).expect("root").as_str());
    let root = [root.clone(), root.with_extension("json")]
        .into_iter()
        .find(|path| path.is_file())
        .expect("root file");
    std::fs::remove_file(&root).expect("remove");
    std::fs::create_dir(&root).expect("dir");
    let tight = home_at(&dir.join("home"), &config(0));
    gc::collect(&host, &tight, &cas, None, None, true).expect_err("stopped");
    assert!(!measured.exists());
}

/// The name and version of a crate are part of its path, so neither can lead
/// out of the crate directory.
#[test]
fn test_crate_dir_names_are_plain() {
    let dir = scratch("crate-names");
    let home = home_at(&dir.join("home"), "");
    let good = trees(&Cas::new(&home, &real_host())).remove(0);
    for bad in ["../../x", "/x", "a/b", "a\\b", "..", ""] {
        let mut name = good.clone();
        name.name = bad.to_string();
        let mut version = good.clone();
        version.version = bad.to_string();
        for tree in [name, version] {
            let error = CrateSet::new(crates_root(&home), &[tree]).expect_err(bad);
            assert_eq!(error.code, "manifest.parse", "{bad:?}");
        }
    }
    CrateSet::new(crates_root(&home), &[good]).expect("plain names");
}
