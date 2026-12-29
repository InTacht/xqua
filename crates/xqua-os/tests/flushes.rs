//! Counts the flushes of the drive. Alone in its file: the counters belong to the
//! process.

use xqua_os::{FileMode, Fs, IoStats, RealFs, atomic_write, io_stats};

/// The fsyncs and the flushes of `work`.
fn counted(work: impl FnOnce() -> std::io::Result<()>) -> (u64, u64) {
    let before = io_stats();
    work().expect("work");
    let IoStats {
        fsyncs, flushes, ..
    } = io_stats();
    (fsyncs - before.fsyncs, flushes - before.flushes)
}

/// On macOS, where the scratch folder is on APFS, a durable step flushes the drive
/// once. Elsewhere every sync is a full one, as before.
#[test]
fn test_one_flush_for_each_durable_step() {
    let dir = xqua_test_support::scratch("flushes");
    let file = dir.join("file");
    std::fs::write(&file, "x").expect("write");
    let one = |mac: u64| {
        let dir_sync = u64::from(cfg!(unix));
        (
            dir_sync,
            if cfg!(target_os = "macos") {
                mac
            } else {
                dir_sync
            },
        )
    };
    let file_flushes = u64::from(!cfg!(target_os = "macos"));

    assert_eq!(counted(|| RealFs.sync_file(&file)), (1, 1));
    assert_eq!(
        counted(|| RealFs.sync_file_written(&file)),
        (1, file_flushes)
    );
    assert_eq!(
        counted(|| RealFs.sync_file_ordered(&file)),
        (1, file_flushes)
    );
    assert_eq!(counted(|| RealFs.sync_dir_ordered(&dir)), one(0));
    assert_eq!(counted(|| RealFs.sync_dir(&dir)), one(1));

    let whole = (1 + one(1).0, file_flushes + one(1).1);
    let write = || atomic_write(&RealFs, &dir, &dir.join("new"), b"new", FileMode::Private);
    assert_eq!(counted(write), whole);
    let below = || RealFs.write_below(None, &dir.join("below"), b"new", 0o644);
    assert_eq!(counted(below), whole);
    assert_eq!(std::fs::read(dir.join("below")).expect("read"), b"new");
}
