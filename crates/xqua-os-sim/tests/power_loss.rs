//! `SimFs::power_loss` and `truncate` tests (`xqua-phase2qb.md` section 13).

use std::path::Path;

use xqua_os::{FileMode, Fs};
use xqua_os_sim::{SimFs, Suffix};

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
