//! Crate directories are not synced where the kernel names its boots, so a
//! crash of the machine can lose any part of them. These tests take parts
//! away, change the boot id, and require that nothing damaged is accepted.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::{Duration, Instant},
};

use xqua_build::{RelPath, TreeInput, tree_from_inputs};
use xqua_cas::Cas;
use xqua_fetch::LockedTree;
use xqua_home::{Home, MapEnv};
use xqua_os::{BootId, Failpoints, Fault, Host, WalFs, WriteAhead};
use xqua_os_sim::SimFaults;

use crate::{
    Purpose, VendorVerify,
    crate_dir::{
        CRATE_MARKER, CrateDir, CrateHold, CrateSet, HoldOutcome, crates_held_value, crates_root,
        repair_inner,
    },
    crate_gc,
    crate_stat::{self, Record, Validity},
    crate_tests::{NO_GRACE, SET_A, SET_B, boot, dirs, held, hold_as, staged},
    tests::{CLOCK, REAL_FS, RecordingFs, home_at, kinds, on_thread, real_host, scratch, trees},
    vendor::Durability,
    vendor_stat::Clock,
};

/// `count` crates of five files each.
pub(crate) fn many(cas: &Cas<'_>, count: usize) -> Vec<LockedTree> {
    (0..count)
        .map(|number| {
            let inputs: Vec<TreeInput> = ["Cargo.toml", "src/a.rs", "src/b.rs", "x/y/z.rs", "run"]
                .iter()
                .map(|path| TreeInput::File {
                    path: RelPath::parse(*path).expect("path"),
                    bytes: format!("// {path} of crate {number:04}\n")
                        .repeat(40)
                        .into_bytes(),
                    exec: *path == "run",
                })
                .collect();
            LockedTree {
                name: format!("crate{number:04}"),
                version: "1.0.0".to_string(),
                source: "registry+https://github.com/rust-lang/crates.io-index".to_string(),
                checksum: format!("{number:064}"),
                tree: tree_from_inputs(cas, &inputs).expect("tree"),
            }
        })
        .collect()
}

pub(crate) fn hold_in(
    home: &Home,
    id: &str,
    trees: &[LockedTree],
    run: (Purpose, Option<Validity>),
) -> HoldOutcome {
    hold_as(&real_host(), home, id, trees, run, &mut Vec::new()).expect("hold")
}

/// How a run that needs no repair checked its crates.
fn verify_of(
    home: &Home,
    id: &str,
    trees: &[LockedTree],
    run: (Purpose, Option<Validity>),
) -> VendorVerify {
    held(hold_in(home, id, trees, run)).verify()
}

/// What the engine does: hold, and repair what is damaged. Returns the hold
/// and how many crates were damaged.
pub(crate) fn hold_repaired(
    home: &Home,
    trees: &[LockedTree],
    run: (Purpose, Option<Validity>),
) -> (CrateHold, usize) {
    let host = real_host();
    let set = CrateSet::new(crates_root(home), trees).expect("names");
    let mut damaged = 0;
    for _ in 0..crate::CRATE_ROUNDS {
        match hold_in(home, SET_A, trees, run) {
            HoldOutcome::Held(hold, confirm) => {
                confirm.join().expect("root");
                return (hold, damaged);
            }
            HoldOutcome::NeedsRepair(ids) => {
                damaged += ids.len();
                let cas = Cas::new(home, &host);
                repair_inner(&host, home, &cas, &set, &ids, None).expect("repair");
            }
        }
    }
    panic!("the crates did not settle");
}

/// Hold the crates until they have records. New ones get theirs from the first
/// run that finds them a second old.
fn hold_recorded(home: &Home, id: &str, trees: &[LockedTree], run: (Purpose, Option<Validity>)) {
    drop(held(hold_in(home, id, trees, run)));
    std::thread::sleep(Duration::from_millis(1100));
    drop(held(hold_in(home, id, trees, run)));
}

/// Every file below `top` with its bytes.
pub(crate) fn files_below(top: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut stack = vec![top.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten() {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let bytes = std::fs::read(&path).expect("read");
                files.insert(path, bytes);
            }
        }
    }
    files
}

/// Make the records of `boot` match the files as they are now: the worst case
/// after a crash, where nothing but the bytes tells of the damage.
fn forge_records(home: &Home, crates: &[CrateDir], validity: Validity) {
    let mut records = crate_stat::load(home, SET_A, validity);
    assert_eq!(records.crates.len(), crates.len(), "records to forge");
    for krate in crates {
        let Some(stats) = crate_stat::walk(krate.top()) else {
            continue;
        };
        let top = xqua_os::file_stat(krate.top()).expect("stat").expect("top");
        let clock = Clock {
            dev: top.dev,
            mtime_ns: i128::from(i64::MAX),
            ctime_ns: i128::from(i64::MAX),
        };
        records
            .crates
            .insert(krate.id.as_str().to_string(), Record::new(stats, &clock));
    }
    crate_stat::store(home, SET_A, &records);
}

type Damage = (&'static str, fn(&CrateDir));

fn lib(krate: &CrateDir) -> PathBuf {
    krate.pkg_dir.join("src/a.rs")
}

/// What a file system can leave of files that were never synced.
const DAMAGES: [Damage; 8] = [
    ("torn", |krate| {
        let bytes = std::fs::read(lib(krate)).expect("read");
        std::fs::write(lib(krate), &bytes[..bytes.len() / 2]).expect("write");
    }),
    ("zeros of the same length", |krate| {
        let len = std::fs::read(lib(krate)).expect("read").len();
        std::fs::write(lib(krate), vec![0; len]).expect("write");
    }),
    ("zero-length", |krate| {
        std::fs::write(lib(krate), "").expect("write");
    }),
    ("missing", |krate| {
        std::fs::remove_file(lib(krate)).expect("remove");
    }),
    ("swapped", |krate| {
        let (a, b) = (lib(krate), krate.pkg_dir.join("src/b.rs"));
        let (in_a, in_b) = (std::fs::read(&a).expect("a"), std::fs::read(&b).expect("b"));
        assert_eq!(in_a.len(), in_b.len());
        std::fs::write(a, in_b).expect("a");
        std::fs::write(b, in_a).expect("b");
    }),
    ("zero-length marker", |krate| {
        std::fs::write(krate.top().join(CRATE_MARKER), "").expect("write");
    }),
    ("missing directory", |krate| {
        std::fs::remove_dir_all(krate.pkg_dir.join("src")).expect("remove");
    }),
    ("empty crate", |krate| {
        std::fs::remove_dir_all(&krate.pkg_dir).expect("remove");
        std::fs::remove_file(krate.top().join(CRATE_MARKER)).expect("remove");
    }),
];

/// The record matches in every size and time, so only the boot id tells that
/// the bytes have to be compared again.
#[test]
fn test_torn_crate_with_equal_stat_is_found() {
    let dir = scratch("boot-torn");
    let home = home_at(&dir.join("home"), NO_GRACE);
    let host = real_host();
    let cas = Cas::new(&home, &host);
    let trees = many(&cas, 3);
    let all = dirs(&home, &trees);
    let set = CrateSet::new(crates_root(&home), &trees).expect("names");
    hold_recorded(&home, SET_A, &trees, (Purpose::Dev, Some(boot(1))));
    let good = files_below(&crates_root(&home));
    for (at, (name, damage)) in DAMAGES.iter().enumerate() {
        let last = boot(at as u8 + 1);
        let next = boot(at as u8 + 2);
        damage(&all[1]);
        forge_records(&home, &all, last);
        // Without a restart this record is accepted, so the test would not
        // notice the damage in any other way.
        let same = verify_of(&home, SET_A, &trees, (Purpose::Dev, Some(last)));
        assert_eq!(same, VendorVerify::Stat, "{name}");
        for run in [
            (Purpose::Gate, Some(last)),
            (Purpose::Dev, None),
            (Purpose::Dev, Some(next)),
        ] {
            let HoldOutcome::NeedsRepair(ids) = hold_in(&home, SET_A, &trees, run) else {
                panic!("{name}: accepted by {run:?}");
            };
            assert_eq!(ids, std::slice::from_ref(&all[1].id), "{name}");
        }
        // Another lock set takes over the records, but not those of a boot
        // that is over.
        drop(held(hold_in(
            &home,
            SET_B,
            &trees[..1],
            (Purpose::Dev, Some(next)),
        )));
        crate::vendor::touch_used(&host, &home, SET_A, 0).expect("used");
        let outcome = hold_in(&home, SET_B, &trees, (Purpose::Dev, Some(next)));
        assert!(matches!(outcome, HoldOutcome::NeedsRepair(_)), "{name}");
        // A nested run cannot repair, because its parent holds the crates.
        let held_by_parent = crates_held_value(&host, &crates_root(&home));
        let parent = crate::crate_dir::enter_crates(&host, &home).expect("parent");
        let (nested, id) = (trees.clone(), all[1].id.clone());
        let error = on_thread(&home, move |host, home, cas| {
            let set = CrateSet::new(crates_root(home), &nested).expect("names");
            repair_inner(host, home, cas, &set, &[id], Some(&held_by_parent)).expect_err("nested")
        });
        assert_eq!(error.code, "vendor.repair_nested", "{name}");
        drop(parent);
        let ids = [all[1].id.clone()];
        let notes = repair_inner(&host, &home, &cas, &set, &ids, None).expect("repair");
        assert_eq!(kinds(&notes), ["vendor.repaired"], "{name}");
        let run = (Purpose::Dev, Some(next));
        hold_recorded(&home, SET_A, &trees, run);
        assert_eq!(verify_of(&home, SET_A, &trees, run), VendorVerify::Stat);
        assert_eq!(files_below(&crates_root(&home)), good, "{name}");
    }
}

#[test]
fn test_crate_stat_record_of_another_boot_is_ignored() {
    let dir = scratch("boot-other");
    let home = home_at(&dir.join("home"), NO_GRACE);
    let trees = trees(&Cas::new(&home, &real_host()));
    drop(held(hold_in(&home, SET_A, &trees, (Purpose::Gate, None))));
    std::thread::sleep(Duration::from_millis(1100));
    for (validity, want) in [
        (Some(boot(1)), VendorVerify::Full),
        (Some(boot(1)), VendorVerify::Stat),
        (Some(boot(2)), VendorVerify::Full),
        (Some(boot(2)), VendorVerify::Stat),
        (None, VendorVerify::Full),
        (None, VendorVerify::Full),
        (Some(boot(2)), VendorVerify::Stat),
        (Some(boot(1)), VendorVerify::Full),
    ] {
        let got = verify_of(&home, SET_A, &trees, (Purpose::Dev, validity));
        assert_eq!(got, want, "{validity:?}");
    }
}

/// 0.11.0 does not say in which boot it made its records, and it must not lose
/// them, because both versions can use the home in turns.
#[test]
fn test_v2_crate_records_are_not_trusted() {
    let dir = scratch("boot-v2");
    let home = home_at(&dir.join("home"), NO_GRACE);
    let trees = trees(&Cas::new(&home, &real_host()));
    let run = (Purpose::Dev, Some(boot(1)));
    hold_recorded(&home, SET_A, &trees, run);
    let ours = crate_stat::path(&home, SET_A);
    let old = crate_stat::path_v2(&home, SET_A);
    assert!(
        std::fs::read(&ours).expect("slab").starts_with(b"XQSB"),
        "expected XQSB slab"
    );
    let loaded = crate_stat::load(&home, SET_A, boot(1));
    let encoded = crate_stat::encode(SET_A, &loaded);
    let text = String::from_utf8(encoded).expect("records");
    let (head, rest) = text.split_once('\n').expect("line");
    let words: Vec<&str> = head.split(' ').collect();
    let [magic, version, _, set, count] = words[..] else {
        panic!("{head}");
    };
    // The 0.11.0 reader wants the version 2 and then the lock set.
    assert_ne!((version, words[2]), ("2", SET_A));
    let v2 = format!("{magic} 2 {set} {count}\n{rest}");
    std::fs::write(&old, &v2).expect("v2");
    std::fs::remove_file(&ours).expect("remove");
    assert_eq!(verify_of(&home, SET_A, &trees, run), VendorVerify::Full);
    assert_eq!(verify_of(&home, SET_A, &trees, run), VendorVerify::Stat);
    assert_eq!(std::fs::read_to_string(&old).expect("v2"), v2);
    // Its records do not count under the new name either.
    std::fs::copy(&old, &ours).expect("copy");
    assert_eq!(verify_of(&home, SET_A, &trees, run), VendorVerify::Full);
    // Both go with the lock set.
    on_thread(&home, |host, home, cas| {
        crate::gc::clean_bridge(host, home, cas, None, None, false).expect("clean")
    });
    assert!(!old.exists() && !ours.exists());
}

pub(crate) fn syncs_in_vendor(home: &Home, log: &[(String, PathBuf)]) -> usize {
    let below = [crates_root(home), home.path("build/vendor/staging")];
    log.iter()
        .filter(|(op, path)| {
            op.starts_with("sync") && below.iter().any(|dir| path.starts_with(dir))
        })
        .count()
}

/// The fsyncs of a first build depend on the lock, not on its crates. macOS,
/// where each one is slow, must get there with the boot id of its own kernel.
#[test]
fn test_first_build_fsync_budget() {
    let validity = match Validity::in_boot(xqua_os::boot_id()) {
        Some(validity @ Validity::Boot(_)) => validity,
        _ if cfg!(target_os = "macos") => panic!("the kernel names no boot"),
        _ => boot(1),
    };
    let mut totals = Vec::new();
    for count in [2, 16] {
        let dir = scratch("boot-budget");
        let home = home_at(&dir.join("home"), NO_GRACE);
        let trees = many(&Cas::new(&home, &real_host()), count);
        let fs = RecordingFs::new();
        let no_faults = SimFaults::new();
        let host = Host::new(&fs, &CLOCK, &no_faults);
        let run = (Purpose::Dev, Some(validity));
        let outcome = hold_as(&host, &home, SET_A, &trees, run, &mut Vec::new()).expect("hold");
        assert_eq!(held(outcome).verify(), VendorVerify::Full);
        let log = fs.take();
        assert_eq!(syncs_in_vendor(&home, &log), 0, "{count} crates: {log:?}");
        assert!(log.iter().filter(|(op, _)| op == "write").count() > count * 6);
        totals.push(log.iter().filter(|(op, _)| op.starts_with("sync")).count());
    }
    assert_eq!(totals[0], totals[1]);
}

/// Without a boot id every byte is durable before a crate gets its name, as in
/// 0.11.0. Only a system where that holds for all versions keeps records.
#[test]
fn test_no_boot_id_keeps_fsyncs() {
    for (validity, again) in [
        (None, VendorVerify::Full),
        (Some(Validity::Synced), VendorVerify::Stat),
    ] {
        let dir = scratch("boot-none");
        let home = home_at(&dir.join("home"), NO_GRACE);
        let trees = many(&Cas::new(&home, &real_host()), 5);
        let fs = RecordingFs::new();
        let no_faults = SimFaults::new();
        let host = Host::new(&fs, &CLOCK, &no_faults);
        let run = (Purpose::Dev, validity);
        drop(held(
            hold_as(&host, &home, SET_A, &trees, run, &mut Vec::new()).expect("hold"),
        ));
        let log = fs.take();
        let at = |op: &str, path: &Path| {
            log.iter()
                .position(|(o, p)| o == op && p == path)
                .unwrap_or_else(|| panic!("no {op} of {}", path.display()))
        };
        let staging = home.path("build/vendor/staging");
        let stages: Vec<&PathBuf> = log
            .iter()
            .filter(|(op, path)| op == "rename" && path.parent() == Some(&staging))
            .map(|(_, path)| path)
            .collect();
        assert_eq!(stages.len(), 5);
        for stage in stages {
            let marker = stage.join(CRATE_MARKER);
            let files: Vec<&PathBuf> = log
                .iter()
                .filter(|(op, path)| op == "write" && path.starts_with(stage))
                .map(|(_, path)| path)
                .collect();
            assert_eq!(files.len(), 6);
            for file in files.into_iter().filter(|file| **file != marker) {
                assert!(at("write", file) < at("sync_file", file));
                let mut parent = file.parent().expect("parent");
                assert!(at("sync_file", file) < at("sync_dir", parent));
                while parent != stage {
                    assert!(at("sync_dir", parent) < at("write", &marker));
                    parent = parent.parent().expect("parent");
                }
            }
            assert!(at("write", &marker) < at("sync_file", &marker));
            assert!(at("sync_file", &marker) < at("sync_dir", stage));
            assert!(at("sync_dir", stage) < at("rename", stage));
            assert!(at("rename", stage) < at("sync_dir", &staging));
            assert!(at("rename", stage) < at("sync_dir", &crates_root(&home)));
        }
        hold_recorded(&home, SET_A, &trees, run);
        assert_eq!(verify_of(&home, SET_A, &trees, run), again, "{validity:?}");
        let recorded = crate_stat::path(&home, SET_A).exists();
        assert_eq!(recorded, validity.is_some());
    }
}

/// With a boot id nothing is synced. Without one everything is, and only
/// Windows, where no version leaves that out, trusts records.
#[test]
fn test_validity_without_boot_id() {
    let id = BootId::parse("00000000-0000-0000-0000-000000000001").expect("id");
    let here = Validity::in_boot(Some(id));
    assert_eq!(here, Some(boot(1)));
    assert_eq!(Validity::durability(here), Durability::BootScoped);
    let unknown = Validity::in_boot(None);
    assert_eq!(unknown, cfg!(windows).then_some(Validity::Synced));
    assert_eq!(Validity::durability(unknown), Durability::Synced);
}

/// Waits in the first step of a crate until another crate is there, too.
struct Meet {
    inside: AtomicUsize,
    met: AtomicBool,
}

impl Failpoints for Meet {
    fn check(&self, point: &str) -> Result<(), Fault> {
        if point == "vendor.marker" {
            self.inside.fetch_add(1, Ordering::SeqCst);
            let started = Instant::now();
            while !self.met.load(Ordering::SeqCst) && started.elapsed() < Duration::from_secs(10) {
                if self.inside.load(Ordering::SeqCst) > 1 {
                    self.met.store(true, Ordering::SeqCst);
                }
                std::thread::yield_now();
            }
            self.inside.fetch_sub(1, Ordering::SeqCst);
        }
        Ok(())
    }
}

#[test]
fn test_crates_are_written_in_parallel() {
    if std::thread::available_parallelism().map_or(1, |n| n.get()) < 2 {
        return;
    }
    let dir = scratch("boot-parallel");
    let home = home_at(&dir.join("home"), NO_GRACE);
    let trees = trees(&Cas::new(&home, &real_host()));
    let meet = Meet {
        inside: AtomicUsize::new(0),
        met: AtomicBool::new(false),
    };
    let host = Host::new(&REAL_FS, &CLOCK, &meet);
    let run = (Purpose::Dev, Some(boot(1)));
    drop(held(
        hold_as(&host, &home, SET_A, &trees, run, &mut Vec::new()).expect("hold"),
    ));
    assert!(meet.met.load(Ordering::SeqCst));
}

/// The run stops at each step while other crates are being written, and then
/// the machine loses every file or a part of it. Nothing of that is accepted
/// in the next boot.
#[test]
fn test_crate_lost_after_power_loss_is_rewritten() {
    let dir = scratch("boot-power");
    let home = home_at(&dir.join("home"), NO_GRACE);
    let trees = many(&Cas::new(&home, &real_host()), 10);
    let (hold, _) = hold_repaired(&home, &trees, (Purpose::Dev, Some(boot(1))));
    drop(hold);
    let good = files_below(&crates_root(&home));
    let all = dirs(&home, &trees);
    let mut lost = 0u64;
    let mut found = 0;
    let mut round = 1;
    for (point, nth) in [
        ("write_file", 21),
        ("sync_file", 26),
        ("sync_dir", 11),
        ("marker", 1),
        ("marker_sync", 5),
        ("staging_sync", 7),
        ("rename", 9),
        ("parents_sync", 1),
        ("none", 1),
    ] {
        crate::trash::remove_tree(&crates_root(&home));
        round += 1;
        let faults = SimFaults::new();
        faults.crash_on(&format!("vendor.{point}"), nth);
        let host = Host::new(&REAL_FS, &CLOCK, &faults);
        let run = (Purpose::Dev, Some(boot(round)));
        let outcome = hold_as(&host, &home, SET_A, &trees, run, &mut Vec::new());
        assert_eq!(outcome.is_err(), point != "none", "{point}");
        drop(outcome);
        if point == "none" {
            hold_recorded(&home, SET_A, &trees, run);
        }
        for path in files_below(&home.path("build/vendor/c")).into_keys() {
            let len = std::fs::metadata(&path).expect("meta").len();
            let file = || std::fs::OpenOptions::new().write(true).open(&path);
            lost += 1;
            match lost % 7 {
                0 => std::fs::remove_file(&path).expect("remove"),
                1 => file().expect("open").set_len(0).expect("cut"),
                2 => file().expect("open").set_len(len / 2).expect("cut"),
                3 => std::fs::write(&path, vec![0; len as usize]).expect("zeros"),
                _ => {}
            }
        }
        if point == "none" {
            // This run came to its end, so the crates have records.
            forge_records(&home, &all, boot(round));
        }
        round += 1;
        let run = (Purpose::Dev, Some(boot(round)));
        let (hold, damaged) = hold_repaired(&home, &trees, run);
        found += damaged;
        assert_eq!(hold.verify(), VendorVerify::Full, "{point}");
        drop(hold);
        assert_eq!(files_below(&crates_root(&home)), good, "{point}");
    }
    assert!(found > 10, "only {found} damaged crates were seen");
}

/// The journal frame of the run is durable before its first crate is written.
#[test]
fn test_crates_are_written_after_the_barrier() {
    let dir = scratch("boot-barrier");
    let home = home_at(&dir.join("home"), NO_GRACE);
    let trees = trees(&Cas::new(&home, &real_host()));
    let run = (Purpose::Dev, Some(boot(1)));
    // The lock set is known, so nothing before the crates needs the barrier.
    drop(held(hold_in(&home, SET_A, &trees, run)));
    crate::trash::remove_tree(&crates_root(&home));
    let raw = RecordingFs::new();
    let wal = WriteAhead::new();
    let journal = dir.join("journal");
    std::fs::write(&journal, "frame").expect("journal");
    let path = journal.clone();
    wal.defer(|| {
        let commit: xqua_os::Commit = Box::new(move |fs| {
            fs.sync_file(&path)
                .map_err(|e| xqua_os::Error::from_io("journal", e))
        });
        Ok(((), commit))
    })
    .expect("defer");
    let fs = WalFs::new(&raw, &wal);
    let no_faults = SimFaults::new();
    let host = Host::new(&fs, &CLOCK, &no_faults);
    drop(held(
        hold_as(&host, &home, SET_A, &trees, run, &mut Vec::new()).expect("hold"),
    ));
    let log = raw.take();
    let staging = home.path("build/vendor/staging");
    let commit = log.iter().position(|(_, path)| *path == journal);
    let write = log.iter().position(|(_, path)| path.starts_with(&staging));
    assert!(commit.expect("commit") < write.expect("write"));
}

const CHILD_HOME: &str = "XQUA_BRIDGE_CHILD_HOME";
const CHILD_SET: &str = "XQUA_BRIDGE_CHILD_SET";
const CHILD_STOP: &str = "XQUA_BRIDGE_CHILD_STOP";
const CHILD_CRATES: usize = 40;

/// Lets a number of steps pass. Then it creates `stopped`, and every thread
/// waits in its next step to be killed.
struct StopAfter {
    steps: usize,
    passed: AtomicUsize,
    stopped: PathBuf,
}

impl Failpoints for StopAfter {
    fn check(&self, _: &str) -> Result<(), Fault> {
        let step = self.passed.fetch_add(1, Ordering::SeqCst) + 1;
        if step == self.steps {
            std::fs::write(&self.stopped, "").expect("stopped");
        }
        if step >= self.steps {
            loop {
                std::thread::park();
            }
        }
        Ok(())
    }
}

/// The other process of the tests below; without its variables it does
/// nothing.
#[test]
fn child_holds_crates() {
    let (Ok(root), Ok(set)) = (std::env::var(CHILD_HOME), std::env::var(CHILD_SET)) else {
        return;
    };
    let host = real_host();
    let stop = StopAfter {
        steps: std::env::var(CHILD_STOP).map_or(usize::MAX, |n| n.parse().expect("steps")),
        passed: AtomicUsize::new(0),
        stopped: Path::new(&root).join("stopped"),
    };
    let home = Home::resolve(&MapEnv::new().with_var("XQUA_HOME", root), &host).expect("home");
    let trees = many(&Cas::new(&home, &host), CHILD_CRATES);
    let host = Host::new(&REAL_FS, &CLOCK, &stop);
    let run = (Purpose::Dev, Some(boot(1)));
    drop(held(
        hold_as(&host, &home, &set, &trees, run, &mut Vec::new()).expect("hold"),
    ));
}

fn start_child(home: &Home, set: &str, stop: Option<usize>) -> xqua_os::DetachedChild {
    let mut command = xqua_os::self_command().expect("self");
    command
        .args(["crate_boot_tests::child_holds_crates", "--exact"])
        .env(CHILD_HOME, home.root())
        .env(CHILD_SET, set);
    if let Some(steps) = stop {
        command.env(CHILD_STOP, steps.to_string());
    }
    xqua_os::spawn_detached(&mut command).expect("child")
}

fn wait(child: &mut xqua_os::DetachedChild) -> bool {
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("wait") {
            return status.success();
        }
        assert!(started.elapsed() < Duration::from_secs(120), "child hangs");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A killed process leaves complete crates and staging, nothing in between.
#[test]
fn test_killed_during_parallel_publish() {
    let dir = scratch("boot-kill");
    let home = home_at(&dir.join("home"), NO_GRACE);
    let host = real_host();
    let trees = many(&Cas::new(&home, &host), CHILD_CRATES);
    let all = dirs(&home, &trees);
    let stopped = home.root().join("stopped");
    // Of about 18 steps for each crate.
    for steps in [2, 90, 300, 600] {
        crate::trash::remove_tree(&crates_root(&home));
        let mut child = start_child(&home, SET_A, Some(steps));
        while !stopped.exists() {
            let ended = child.try_wait().expect("wait");
            assert!(ended.is_none(), "{steps}: the child ended");
            std::thread::sleep(Duration::from_millis(1));
        }
        xqua_os::kill_pid(child.id()).expect("kill");
        wait(&mut child);
        std::fs::remove_file(&stopped).expect("remove");
        let there = all.iter().filter(|krate| krate.top().exists()).count();
        assert!(there < all.len(), "{steps}: the child was done");
        assert!(there > 0 || steps < 300, "{steps}: no crate was done");
        assert!(staged(&home) > 0, "{steps}: no crate was being written");
        // In the same boot, so nothing but the crates themselves can tell.
        let (hold, damaged) = hold_repaired(&home, &trees, (Purpose::Gate, Some(boot(1))));
        assert_eq!(damaged, 0, "{steps}: a partly written crate");
        drop(hold);
        crate_gc::clean_staging(&host, &home).expect("clean");
        assert_eq!(staged(&home), 0, "{steps}");
    }
}

#[test]
fn test_two_runs_publish_the_same_crates() {
    let dir = scratch("boot-two");
    let home = home_at(&dir.join("home"), NO_GRACE);
    let host = real_host();
    let trees = many(&Cas::new(&home, &host), CHILD_CRATES);
    for round in 0..2 {
        crate::trash::remove_tree(&crates_root(&home));
        let mut children = [SET_A, SET_B].map(|set| start_child(&home, set, None));
        for child in &mut children {
            assert!(wait(child), "round {round}");
        }
        assert_eq!(staged(&home), 0, "round {round}");
        let entries = std::fs::read_dir(crates_root(&home)).expect("c").count();
        assert_eq!(entries, trees.len(), "round {round}");
        let gate = (Purpose::Gate, Some(boot(1)));
        assert_eq!(verify_of(&home, SET_A, &trees, gate), VendorVerify::Full);
    }
}
