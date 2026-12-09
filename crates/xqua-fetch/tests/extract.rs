//! The tar safety matrix and extraction limits.

use std::io::Cursor;

use support::{RawEntry, gzip, pax_record, pax_tar, raw_tar, scratch, tar_entry};
use xqua_fetch::extract::{Limits, extract};
use xqua_os::{Host, Result};

mod support;

fn run(entries: &[RawEntry<'_>], name: &str, version: &str, limits: &Limits) -> Result<()> {
    let tar = raw_tar(entries);
    let gz = gzip(&tar);
    let dir = scratch("extract");
    let staging = dir.join("staging");
    let host = Host::real();
    let mut reader = flate2::read::GzDecoder::new(Cursor::new(gz));
    extract(&host, &mut reader, name, version, &staging, limits).map(|_| ())
}

fn base() -> Limits {
    Limits::default()
}

fn entry(name: &'static [u8]) -> RawEntry<'static> {
    RawEntry::file(name, b"x")
}

#[test]
fn test_crate_safety_matrix() {
    let limits = base();
    // Valid regular files and an explicit directory.
    run(
        &[
            RawEntry {
                name: b"alpha-1.0.0",
                typeflag: b'5',
                data: b"",
                mode: 0o755,
                linkname: b"",
            },
            entry(b"alpha-1.0.0/src/lib.rs"),
            entry(b"alpha-1.0.0/.cargo_vcs_info.json"),
        ],
        "alpha",
        "1.0.0",
        &limits,
    )
    .expect("valid archive");

    let cases: &[(&str, RawEntry<'static>, &str)] = &[
        (
            "symlink",
            RawEntry {
                name: b"alpha-1.0.0/link",
                typeflag: b'2',
                data: b"",
                mode: 0o777,
                linkname: b"target",
            },
            "crate.unsafe_entry",
        ),
        (
            "hardlink",
            RawEntry {
                name: b"alpha-1.0.0/link",
                typeflag: b'1',
                data: b"",
                mode: 0o644,
                linkname: b"alpha-1.0.0/src/lib.rs",
            },
            "crate.unsafe_entry",
        ),
        (
            "char device",
            RawEntry {
                name: b"alpha-1.0.0/dev",
                typeflag: b'3',
                data: b"",
                mode: 0o644,
                linkname: b"",
            },
            "crate.unsafe_entry",
        ),
        (
            "block device",
            RawEntry {
                name: b"alpha-1.0.0/dev",
                typeflag: b'4',
                data: b"",
                mode: 0o644,
                linkname: b"",
            },
            "crate.unsafe_entry",
        ),
        (
            "fifo",
            RawEntry {
                name: b"alpha-1.0.0/fifo",
                typeflag: b'6',
                data: b"",
                mode: 0o644,
                linkname: b"",
            },
            "crate.unsafe_entry",
        ),
        (
            "gnu sparse",
            RawEntry {
                name: b"alpha-1.0.0/sparse",
                typeflag: b'S',
                data: b"",
                mode: 0o644,
                linkname: b"",
            },
            "crate.unsafe_entry",
        ),
        ("absolute", entry(b"/alpha-1.0.0/x"), "crate.unsafe_entry"),
        (
            "parent",
            entry(b"alpha-1.0.0/../evil"),
            "crate.unsafe_entry",
        ),
        ("dot", entry(b"alpha-1.0.0/./x"), "crate.unsafe_entry"),
        (
            "empty component",
            entry(b"alpha-1.0.0//x"),
            "crate.unsafe_entry",
        ),
        ("backslash", entry(b"alpha-1.0.0\\x"), "crate.unsafe_entry"),
        // A NUL byte terminates a tar name, so a parsed entry path can never
        // contain one; the guard is unit-tested in the crate itself.
        ("drive", entry(b"C:/alpha-1.0.0/x"), "crate.unsafe_entry"),
        (
            "unc",
            entry(b"//server/alpha-1.0.0/x"),
            "crate.unsafe_entry",
        ),
        (
            "trailing dot",
            entry(b"alpha-1.0.0/x."),
            "crate.unsafe_entry",
        ),
        (
            "trailing space",
            entry(b"alpha-1.0.0/x "),
            "crate.unsafe_entry",
        ),
        (
            "reserved con",
            entry(b"alpha-1.0.0/CON"),
            "crate.unsafe_entry",
        ),
        (
            "reserved com1",
            entry(b"alpha-1.0.0/com1.txt"),
            "crate.unsafe_entry",
        ),
        ("non utf8", entry(b"alpha-1.0.0/\xff"), "crate.unsafe_entry"),
        ("second root", entry(b"beta-1.0.0/x"), "crate.tree_conflict"),
        ("duplicate", entry(b"alpha-1.0.0/x"), "crate.tree_conflict"),
        (
            "case collision",
            entry(b"alpha-1.0.0/X"),
            "crate.tree_conflict",
        ),
    ];
    for (label, raw, code) in cases {
        let entries = if *label == "duplicate" {
            vec![entry(b"alpha-1.0.0/x"), entry(b"alpha-1.0.0/x")]
        } else if *label == "case collision" {
            vec![entry(b"alpha-1.0.0/x"), entry(b"alpha-1.0.0/X")]
        } else {
            vec![*raw]
        };
        let error = match run(&entries, "alpha", "1.0.0", &limits) {
            Ok(()) => panic!("{label} was accepted"),
            Err(error) => error,
        };
        assert_eq!(&error.code, code, "{label}");
        assert_eq!(error.exit, 4, "{label}");
    }
}

#[test]
fn test_crate_file_directory_conflict() {
    let limits = base();
    let file_then_dir = [
        entry(b"alpha-1.0.0/x"),
        RawEntry {
            name: b"alpha-1.0.0/x",
            typeflag: b'5',
            data: b"",
            mode: 0o755,
            linkname: b"",
        },
    ];
    let error = run(&file_then_dir, "alpha", "1.0.0", &limits).expect_err("file then dir");
    assert_eq!(error.code, "crate.tree_conflict");
    let dir_then_file = [
        RawEntry {
            name: b"alpha-1.0.0/x",
            typeflag: b'5',
            data: b"",
            mode: 0o755,
            linkname: b"",
        },
        entry(b"alpha-1.0.0/x"),
    ];
    let error = run(&dir_then_file, "alpha", "1.0.0", &limits).expect_err("dir then file");
    assert_eq!(error.code, "crate.tree_conflict");
    let ancestor_file = [entry(b"alpha-1.0.0/x"), entry(b"alpha-1.0.0/x/y")];
    let error = run(&ancestor_file, "alpha", "1.0.0", &limits).expect_err("ancestor file");
    assert_eq!(error.code, "crate.tree_conflict");
}

#[test]
fn test_crate_unsafe_mode() {
    let mut setuid = entry(b"alpha-1.0.0/x");
    setuid.mode = 0o4755;
    let error = run(&[setuid], "alpha", "1.0.0", &base()).expect_err("setuid");
    assert_eq!(error.code, "crate.unsafe_mode");
    let mut sticky = entry(b"alpha-1.0.0/x");
    sticky.mode = 0o1755;
    let error = run(&[sticky], "alpha", "1.0.0", &base()).expect_err("sticky");
    assert_eq!(error.code, "crate.unsafe_mode");
}

#[test]
fn test_crate_limits() {
    let error = run(
        &[entry(b"alpha-1.0.0/x")],
        "alpha",
        "1.0.0",
        &Limits {
            max_entries: 0,
            ..base()
        },
    )
    .expect_err("entries");
    assert_eq!(error.code, "crate.too_large");
    let error = run(
        &[RawEntry::file(b"alpha-1.0.0/x", b"12345")],
        "alpha",
        "1.0.0",
        &Limits {
            max_file_bytes: 4,
            ..base()
        },
    )
    .expect_err("file bytes");
    assert_eq!(error.code, "crate.too_large");
    let error = run(
        &[
            RawEntry::file(b"alpha-1.0.0/x", b"123"),
            RawEntry::file(b"alpha-1.0.0/y", b"123"),
        ],
        "alpha",
        "1.0.0",
        &Limits {
            max_total_bytes: 5,
            ..base()
        },
    )
    .expect_err("total bytes");
    assert_eq!(error.code, "crate.too_large");
    let error = run(
        &[entry(b"alpha-1.0.0/1234")],
        "alpha",
        "1.0.0",
        &Limits {
            max_path_bytes: 4,
            ..base()
        },
    )
    .expect_err("path bytes");
    assert_eq!(error.code, "crate.too_large");
    let error = run(
        &[entry(b"alpha-1.0.0/a/b")],
        "alpha",
        "1.0.0",
        &Limits {
            max_depth: 1,
            ..base()
        },
    )
    .expect_err("depth");
    assert_eq!(error.code, "crate.too_large");
    let error = run(&[entry(b"alpha-1.0.0")], "alpha", "1.0.0", &base()).expect_err("root file");
    assert_eq!(error.code, "crate.tree_conflict");
}

/// Extract a raw tar and return the staging directory.
fn run_tar(tar: &[u8], tag: &str, limits: &Limits) -> Result<std::path::PathBuf> {
    let staging = scratch(tag).join("staging");
    let host = Host::real();
    let mut reader = flate2::read::GzDecoder::new(Cursor::new(gzip(tar)));
    extract(&host, &mut reader, "alpha", "1.0.0", &staging, limits).map(|_| staging)
}

#[test]
fn test_crate_pax_size_agreement() {
    // The pre-scan and the extraction must use one effective size: the PAX
    // local `size` record when present, else the stored header size.
    let data = b"0123456789";
    let pax = pax_record("size", "10");

    // Stored size 0, PAX size 10: the per-file cap applies to the PAX size.
    let tar = pax_tar(&pax, "alpha-1.0.0/big", 0, data, &[]);
    let error = run_tar(
        &tar,
        "pax-file-cap",
        &Limits {
            max_file_bytes: 9,
            ..base()
        },
    )
    .expect_err("per-file cap");
    assert_eq!(error.code, "crate.too_large");
    // And so does the total cap.
    let error = run_tar(
        &tar,
        "pax-total-cap",
        &Limits {
            max_total_bytes: 9,
            ..base()
        },
    )
    .expect_err("total cap");
    assert_eq!(error.code, "crate.too_large");

    // Within the caps the file and the entry after it both extract exactly.
    let tar = pax_tar(
        &pax,
        "alpha-1.0.0/big",
        0,
        data,
        &tar_entry("alpha-1.0.0/next", b'0', b"next"),
    );
    let staging = run_tar(&tar, "pax-ok", &base()).expect("extract");
    assert_eq!(std::fs::read(staging.join("big")).expect("big"), data);
    assert_eq!(std::fs::read(staging.join("next")).expect("next"), b"next");

    // File content that looks like a symlink header is content, not an
    // entry: the pre-scan skips it by the PAX size exactly as extraction does.
    let disguised = tar_entry("alpha-1.0.0/link", b'2', b"");
    let pax_long = pax_record("size", &disguised.len().to_string());
    let tar = pax_tar(&pax_long, "alpha-1.0.0/blob", 0, &disguised, &[]);
    let staging = run_tar(&tar, "pax-content", &base()).expect("content is not a header");
    assert_eq!(
        std::fs::read(staging.join("blob")).expect("blob"),
        disguised
    );

    // The reverse: a large stored size hides a symlink header from a scan
    // that trusts it, while PAX size 0 makes the tar reader treat that header
    // as the next entry. Both now see the symlink and refuse it.
    let hidden = tar_entry("alpha-1.0.0/link", b'2', b"");
    let tar = pax_tar(
        &pax_record("size", "0"),
        "alpha-1.0.0/empty",
        hidden.len() as u64,
        &[],
        &hidden,
    );
    let error = run_tar(&tar, "pax-hidden", &base()).expect_err("hidden symlink");
    assert_eq!(error.code, "crate.unsafe_entry");

    // A record the two parsers could read differently is refused outright.
    for (tag, malformed) in [
        ("pax-bad-length", &b"99 size=10\n"[..]),
        ("pax-no-newline", &b"10 size=10"[..]),
        ("pax-inner-newline", &b"14 a=b\nsize=10\n"[..]),
        ("pax-no-equals", &b"8 size1\n"[..]),
    ] {
        let tar = pax_tar(malformed, "alpha-1.0.0/big", 0, data, &[]);
        let error = run_tar(&tar, tag, &base()).expect_err(tag);
        assert_eq!(error.code, "crate.unsafe_entry", "{tag}");
    }
}

#[test]
fn test_crate_accepts_dot_dot_filenames_and_rejects_reserved_checksum() {
    let limits = base();
    run(
        &[
            entry(b"alpha-1.0.0/src/lib.rs"),
            entry(b"alpha-1.0.0/src/a..b.rs"),
            entry(b"alpha-1.0.0/.cargo_vcs_info.json"),
            entry(b"alpha-1.0.0/dir/a:b"),
            entry(b"alpha-1.0.0/tests/rolldown/errors/preserve_modules_dot_dot_name/..y.js"),
        ],
        "alpha",
        "1.0.0",
        &limits,
    )
    .expect("legitimate dot-dot and interior-colon filenames must extract");

    for (label, raw) in [
        ("checksum", entry(b"alpha-1.0.0/.cargo-checksum.json")),
        ("nested drive", entry(b"alpha-1.0.0/C:/evil")),
        ("control char", entry(b"alpha-1.0.0/bad\x07name")),
        ("del char", entry(b"alpha-1.0.0/bad\x7fname")),
        ("triple dot", entry(b"alpha-1.0.0/...")),
    ] {
        let error = run(&[raw], "alpha", "1.0.0", &limits).expect_err(label);
        assert_eq!(error.code, "crate.unsafe_entry", "{label}");
        assert_eq!(error.exit, 4, "{label}");
    }
}
