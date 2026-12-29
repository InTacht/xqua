//! `SimFs::power_loss` and `truncate` tests.

use std::path::Path;

use xqua_os::{FileMode, Fs, atomic_write, atomic_write_mode};
use xqua_os_sim::{Crash, SimFs, Suffix, crash_everywhere};

#[test]
fn test_simfs_power_loss_suffix_plans() {
    for (plan_name, plan, expected) in [
        ("keep", Suffix::Keep, b"hello-tail".to_vec()),
        ("zero", Suffix::Zero, b"hello\0\0\0\0\0".to_vec()),
        ("drop", Suffix::Drop, b"hello".to_vec()),
        (
            "edit",
            Suffix::Edit(b"-cut".to_vec()),
            b"hello-cut".to_vec(),
        ),
    ] {
        let fs = SimFs::new();
        let path = Path::new("/home/file.bin");
        fs.write_new(path, b"hello", FileMode::Private)
            .expect("write");
        fs.sync_dir(Path::new("/home")).expect("sync_dir");
        fs.sync_file(path).expect("sync_file");
        assert_eq!(fs.synced_len(path), 5);
        assert!(fs.entry_durable(path));

        fs.append(path, b"-tail").expect("append");
        assert_eq!(fs.synced_len(path), 5);

        let mut saw_tail = Vec::new();
        fs.power_loss(|p, tail| {
            assert_eq!(p, Path::new("home/file.bin"));
            saw_tail = tail.to_vec();
            plan.clone()
        });
        assert_eq!(saw_tail, b"-tail", "{plan_name}");
        assert_eq!(fs.read(path).expect("read"), expected, "{plan_name}");
        assert_eq!(
            fs.synced_len(path),
            expected.len() as u64,
            "surviving bytes become durable: {plan_name}"
        );
    }
}

#[test]
fn test_simfs_power_loss_drops_pending_dir_entries() {
    let fs = SimFs::new();
    let durable = Path::new("/dir/durable.txt");
    let pending_new = Path::new("/dir/pending_new.txt");
    let tmp = Path::new("/dir/tmp.part");
    let pending_renamed = Path::new("/dir/pending_renamed.txt");

    fs.write_new(durable, b"keep", FileMode::Private)
        .expect("durable");
    fs.sync_dir(Path::new("/dir")).expect("sync_dir");
    fs.sync_file(durable).expect("sync_file");

    fs.write_new(pending_new, b"lost", FileMode::Private)
        .expect("pending_new");
    fs.write_new(tmp, b"renamed", FileMode::Private)
        .expect("tmp");
    fs.sync_file(tmp).expect("sync tmp");
    fs.rename(tmp, pending_renamed).expect("rename");

    assert!(fs.entry_durable(durable));
    assert!(!fs.entry_durable(pending_new));
    assert!(!fs.entry_durable(pending_renamed));

    fs.power_loss(|_, _| Suffix::Keep);

    assert!(fs.exists(durable));
    assert_eq!(fs.read(durable).expect("durable"), b"keep");
    assert!(!fs.exists(pending_new), "unsynced new file must drop");
    assert!(
        !fs.exists(pending_renamed),
        "unsynced renamed entry must drop"
    );
}

#[test]
fn test_simfs_truncate_shortens_and_caps_synced_len() {
    let fs = SimFs::new();
    let path = Path::new("/dir/seg.jnl");
    fs.write_new(path, b"0123456789", FileMode::Private)
        .expect("write");
    fs.sync_dir(Path::new("/dir")).expect("sync_dir");
    fs.sync_file(path).expect("sync_file");
    assert_eq!(fs.synced_len(path), 10);

    // Extending via truncate is refused.
    let err = fs.truncate(path, 20).expect_err("cannot extend");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    // Shortening keeps the durable dir entry and lowers synced_len.
    fs.truncate(path, 6).expect("truncate");
    assert_eq!(fs.synced_len(path), 6);
    assert!(fs.entry_durable(path));
    assert_eq!(fs.read(path).expect("read"), b"012345");

    // Appending after truncate does not resurrect cut bytes across power loss.
    fs.append(path, b"AB").expect("append");
    fs.power_loss(|_, _| Suffix::Drop);
    assert_eq!(fs.read(path).expect("read"), b"012345");
    assert_eq!(fs.synced_len(path), 6);
}

const TMP: &str = "/home/tmp";
const DST: &str = "/home/state/record";

/// `DST` with the bytes `old`, durable.
fn setup_old(fs: &SimFs) {
    let dst = Path::new(DST);
    fs.write_new(dst, b"old", FileMode::Private).expect("old");
    fs.sync_file(dst).expect("sync old");
    fs.sync_dir(Path::new("/home/state")).expect("sync dir");
}

/// The states of `DST` after a crash at any point of `work`: 'o'ld, 'n'ew, 't'orn.
/// After success it is new.
fn states_after(work: impl Fn(&SimFs) -> std::io::Result<()>) -> String {
    let states = std::sync::Mutex::new(std::collections::BTreeSet::new());
    crash_everywhere(setup_old, work, |fs: &SimFs, crash: &Crash| {
        let state = match fs.read(Path::new(DST)).expect("dst").as_slice() {
            b"old" => 'o',
            b"new bytes" => 'n',
            _ => 't',
        };
        assert!(!crash.finished || state != 'o', "lost: {crash:?}");
        states.lock().expect("states").insert(state);
    });
    states.into_inner().expect("states").into_iter().collect()
}

/// Every write that promises the old file or the new one keeps that promise, also on
/// a drive that takes what it has cached in any order between two barriers.
#[test]
fn test_crash_keeps_order_and_durability() {
    let (tmp, dst) = (Path::new(TMP), Path::new(DST));
    let new = b"new bytes";
    let private = states_after(|fs| atomic_write(fs, tmp, dst, new, FileMode::ReadOnly));
    let with_mode = states_after(|fs| atomic_write_mode(fs, tmp, dst, new, 0o644));
    let below = states_after(|fs| fs.write_below(None, dst, new, 0o644));
    assert_eq!([private, with_mode, below], ["no", "no", "no"]);
}

/// The simulated drive finds a missing barrier, a barrier in the wrong place, and a
/// missing flush.
#[test]
fn test_crash_finds_missing_order() {
    let (part, dst) = (Path::new("/home/state/part"), Path::new(DST));
    let dir = Path::new("/home/state");
    type Sync = fn(&SimFs, &Path) -> std::io::Result<()>;
    let replace = |before: Sync, after: Sync| {
        move |fs: &SimFs| {
            fs.write_new(part, b"new bytes", FileMode::Private)?;
            before(fs, part)?;
            fs.rename(part, dst)?;
            after(fs, dst)?;
            fs.sync_dir(dir)
        }
    };
    let nothing: Sync = |_, _| Ok(());
    assert_eq!(states_after(replace(nothing, nothing)), "not");
    let written: Sync = |fs, path| fs.sync_file_written(path);
    assert_eq!(states_after(replace(written, nothing)), "not");
    let ordered: Sync = |fs, path| fs.sync_file_ordered(path);
    assert_eq!(states_after(replace(nothing, ordered)), "not");
    assert_eq!(states_after(replace(ordered, nothing)), "no");
    let written_then_dir: Sync = |fs, path| {
        fs.sync_file_written(path)?;
        fs.sync_dir_ordered(path.parent().expect("parent"))
    };
    assert_eq!(states_after(replace(written_then_dir, nothing)), "no");

    // Ordered is not durable: the last flush is what success stands for.
    let fs = SimFs::new();
    fs.write_new(dst, b"new bytes", FileMode::Private)
        .expect("new");
    fs.sync_file_ordered(dst).expect("file");
    fs.sync_dir_ordered(dir).expect("dir");
    assert!(!fs.entry_durable(dst));
    assert_eq!(fs.synced_len(dst), 0);
    // A flush of anything on the drive makes all of it durable.
    let other = Path::new("/other/file");
    fs.write_new(other, b"x", FileMode::Private).expect("other");
    fs.sync_file(other).expect("flush");
    assert!(fs.entry_durable(dst));
    assert_eq!(fs.synced_len(dst), 9);
}
