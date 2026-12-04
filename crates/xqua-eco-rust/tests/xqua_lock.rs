//! `xqua.lock` strict schema and `--locked` pin checks.

use std::collections::BTreeSet;

use xqua_eco_rust::{
    toolchain::{
        CargoVersion, ResolvedToolchain, RustcVersion, ToolchainIdentity, ToolchainSource,
        check_locked,
    },
    xqua_lock::{ToolchainPin, XquaLock},
};

fn pin(host: &str, release: &str) -> ToolchainPin {
    ToolchainPin {
        host: host.to_string(),
        channel: "stable".to_string(),
        release: release.to_string(),
        commit_hash: "8bab26f4".to_string(),
        cargo_version: "1.97.1 (c980f4866 2026-06-30)".to_string(),
        source: "rustup".to_string(),
    }
}

fn resolved(release: &str) -> ResolvedToolchain {
    let identity = ToolchainIdentity::new(
        "x86_64-unknown-linux-gnu",
        release,
        "8bab26f4",
        &CargoVersion {
            stdout: "1.97.1 (c980f4866 2026-06-30)".to_string(),
            stderr: String::new(),
        },
    );
    ResolvedToolchain {
        channel: "stable".to_string(),
        source: ToolchainSource::Rustup,
        rustc: "/fake/rustc".into(),
        cargo: "/fake/cargo".into(),
        version: RustcVersion {
            release: release.to_string(),
            commit_hash: "8bab26f4".to_string(),
            host: "x86_64-unknown-linux-gnu".to_string(),
            full: "release: 1.97.1".to_string(),
        },
        cargo_version: "1.97.1 (c980f4866 2026-06-30)".to_string(),
        identity,
        targets: BTreeSet::new(),
    }
}

#[test]
fn test_xqua_lock_schema_and_version() {
    let text = "version = 1\n\n[[toolchain.rust]]\nhost = \"x86_64-unknown-linux-gnu\"\nchannel = \"stable\"\nrelease = \"1.97.1\"\ncommit_hash = \"8bab26f4f68e0e26f0bb7960be334d5b520ea452\"\ncargo_version = \"1.97.1 (c980f4866 2026-06-30)\"\nsource = \"rustup\"\n";
    let lock = XquaLock::parse(text.as_bytes(), std::path::Path::new("xqua.lock")).expect("parse");
    assert_eq!(lock.version, 1);
    assert_eq!(lock.toolchains.len(), 1);
    assert_eq!(lock.render(), text);

    let ahead = "version = 2\n";
    assert_eq!(
        XquaLock::parse(ahead.as_bytes(), std::path::Path::new("xqua.lock"))
            .expect_err("ahead")
            .code,
        "xqua_lock.version_ahead"
    );
    let unknown = "version = 1\nsurprise = true\n";
    assert_eq!(
        XquaLock::parse(unknown.as_bytes(), std::path::Path::new("xqua.lock"))
            .expect_err("unknown")
            .code,
        "xqua_lock.unknown_key"
    );
    let unknown_pin = "version = 1\n[[toolchain.rust]]\nhost = \"h\"\nchannel = \"c\"\nrelease = \"r\"\ncommit_hash = \"x\"\ncargo_version = \"v\"\nsource = \"rustup\"\nextra = 1\n";
    assert_eq!(
        XquaLock::parse(unknown_pin.as_bytes(), std::path::Path::new("xqua.lock"))
            .expect_err("unknown pin")
            .code,
        "xqua_lock.unknown_key"
    );
    let duplicate = "version = 1\n[[toolchain.rust]]\nhost = \"h\"\nchannel = \"c\"\nrelease = \"r\"\ncommit_hash = \"x\"\ncargo_version = \"v\"\nsource = \"rustup\"\n[[toolchain.rust]]\nhost = \"h\"\nchannel = \"c\"\nrelease = \"r\"\ncommit_hash = \"x\"\ncargo_version = \"v\"\nsource = \"rustup\"\n";
    assert_eq!(
        XquaLock::parse(duplicate.as_bytes(), std::path::Path::new("xqua.lock"))
            .expect_err("duplicate")
            .code,
        "xqua_lock.invalid"
    );
}

#[test]
fn test_xqua_lock_locked_refusals() {
    let resolved = resolved("1.97.1");
    assert_eq!(
        check_locked(&resolved, None).expect_err("missing").code,
        "toolchain.pin_missing"
    );
    let mut lock = XquaLock::empty();
    lock.upsert(pin("x86_64-unknown-linux-gnu", "1.96.0"));
    assert_eq!(
        check_locked(&resolved, Some(&lock))
            .expect_err("stale")
            .code,
        "toolchain.pin_stale"
    );
    lock.upsert(pin("x86_64-unknown-linux-gnu", "1.97.1"));
    check_locked(&resolved, Some(&lock)).expect("current pin");
}

#[test]
fn test_xqua_lock_sorted_write() {
    let mut lock = XquaLock::empty();
    lock.upsert(pin("b-host", "1.0.0"));
    lock.upsert(pin("a-host", "1.0.0"));
    let text = lock.render();
    let a = text.find("a-host").expect("a");
    let b = text.find("b-host").expect("b");
    assert!(a < b, "pins are sorted by host");
}

#[cfg(unix)]
#[test]
fn test_xqua_lock_write_preserves_mode() {
    use std::os::unix::fs::PermissionsExt;

    let dir = xqua_test_support::scratch("xqua-lock-mode");
    let tmp = dir.join("tmp");
    let host = xqua_os::Host::real();
    let mut lock = XquaLock::empty();
    lock.upsert(pin("x86_64-unknown-linux-gnu", "1.97.1"));
    let mode = |path: &std::path::Path| {
        std::fs::metadata(path).expect("meta").permissions().mode() & 0o777
    };
    // `xqua.lock` is a checked-in repository file: new files are 0644.
    let fresh = dir.join("fresh/xqua.lock");
    assert!(lock.write_atomic(&host, &tmp, &fresh).expect("write"));
    assert_eq!(mode(&fresh), 0o644);
    let existing = dir.join("existing/xqua.lock");
    std::fs::create_dir_all(existing.parent().expect("parent")).expect("dir");
    std::fs::write(&existing, "version = 1\n").expect("seed");
    std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o660)).expect("chmod");
    assert!(lock.write_atomic(&host, &tmp, &existing).expect("rewrite"));
    assert_eq!(mode(&existing), 0o660);
}
