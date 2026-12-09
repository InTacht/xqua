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
        cargo_version: Some("1.97.1 (c980f4866 2026-06-30)".to_string()),
        source: "rustup".to_string(),
    }
}

fn resolved(release: &str) -> ResolvedToolchain {
    let identity = ToolchainIdentity::new(
        "x86_64-unknown-linux-gnu",
        release,
        "8bab26f4",
        Some(&CargoVersion {
            stdout: "1.97.1 (c980f4866 2026-06-30)".to_string(),
            stderr: String::new(),
        }),
    );
    ResolvedToolchain {
        channel: "stable".to_string(),
        source: ToolchainSource::Rustup,
        rustc: "/fake/rustc".into(),
        cargo: Some("/fake/cargo".into()),
        version: RustcVersion {
            release: release.to_string(),
            commit_hash: "8bab26f4".to_string(),
            host: "x86_64-unknown-linux-gnu".to_string(),
            full: "release: 1.97.1".to_string(),
        },
        cargo_version: Some("1.97.1 (c980f4866 2026-06-30)".to_string()),
        identity,
        targets: BTreeSet::new(),
    }
}

fn resolved_cargoless(release: &str) -> ResolvedToolchain {
    let identity = ToolchainIdentity::new("x86_64-unknown-linux-gnu", release, "8bab26f4", None);
    ResolvedToolchain {
        channel: "path".to_string(),
        source: ToolchainSource::Path,
        rustc: "/fake/rustc".into(),
        cargo: None,
        version: RustcVersion {
            release: release.to_string(),
            commit_hash: "8bab26f4".to_string(),
            host: "x86_64-unknown-linux-gnu".to_string(),
            full: "release: 1.97.1".to_string(),
        },
        cargo_version: None,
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

#[test]
fn test_xqua_lock_cargoless_roundtrip_and_existing_bytes() {
    let existing = "version = 1\n\n[[toolchain.rust]]\nhost = \"x86_64-unknown-linux-gnu\"\nchannel = \"stable\"\nrelease = \"1.97.1\"\ncommit_hash = \"8bab26f4f68e0e26f0bb7960be334d5b520ea452\"\ncargo_version = \"1.97.1 (c980f4866 2026-06-30)\"\nsource = \"rustup\"\n";
    let parsed =
        XquaLock::parse(existing.as_bytes(), std::path::Path::new("xqua.lock")).expect("existing");
    assert_eq!(parsed.render(), existing);

    // Cargo-less pin omits cargo_version and coexists with a host pin that has cargo_version.
    let mut mixed = XquaLock::empty();
    mixed.upsert(pin("aarch64-unknown-linux-gnu", "1.97.1"));
    let nocargo_pin = ToolchainPin {
        host: "x86_64-unknown-linux-gnu".to_string(),
        channel: "path".to_string(),
        release: "1.97.1".to_string(),
        commit_hash: "8bab26f4".to_string(),
        cargo_version: None,
        source: "path".to_string(),
    };
    mixed.upsert(nocargo_pin.clone());
    let rendered = mixed.render();
    let expected_mixed = "version = 1\n\n\
        [[toolchain.rust]]\n\
        host = \"aarch64-unknown-linux-gnu\"\n\
        channel = \"stable\"\n\
        release = \"1.97.1\"\n\
        commit_hash = \"8bab26f4\"\n\
        cargo_version = \"1.97.1 (c980f4866 2026-06-30)\"\n\
        source = \"rustup\"\n\n\
        [[toolchain.rust]]\n\
        host = \"x86_64-unknown-linux-gnu\"\n\
        channel = \"path\"\n\
        release = \"1.97.1\"\n\
        commit_hash = \"8bab26f4\"\n\
        source = \"path\"\n";
    assert_eq!(rendered, expected_mixed);
    let reparsed =
        XquaLock::parse(rendered.as_bytes(), std::path::Path::new("xqua.lock")).expect("reparse");
    assert_eq!(reparsed, mixed);

    // Empty string and non-string cargo_version are rejected with xqua_lock.invalid.
    for bad in [
        "version = 1\n[[toolchain.rust]]\nhost = \"h\"\nchannel = \"c\"\nrelease = \"r\"\ncommit_hash = \"x\"\ncargo_version = \"\"\nsource = \"path\"\n",
        "version = 1\n[[toolchain.rust]]\nhost = \"h\"\nchannel = \"c\"\nrelease = \"r\"\ncommit_hash = \"x\"\ncargo_version = 123\nsource = \"path\"\n",
        "version = 1\n[[toolchain.rust]]\nhost = \"h\"\nchannel = \"c\"\nrelease = \"r\"\ncommit_hash = \"x\"\ncargo_version = false\nsource = \"path\"\n",
    ] {
        assert_eq!(
            XquaLock::parse(bad.as_bytes(), std::path::Path::new("xqua.lock"))
                .expect_err("invalid cargo_version")
                .code,
            "xqua_lock.invalid"
        );
    }

    // check_locked rejects Some vs None and None vs Some, and passes None vs None.
    let with_cargo = resolved("1.97.1");
    let without_cargo = resolved_cargoless("1.97.1");
    let mut lock_with = XquaLock::empty();
    lock_with.upsert(pin("x86_64-unknown-linux-gnu", "1.97.1"));
    let mut lock_without = XquaLock::empty();
    lock_without.upsert(nocargo_pin);

    assert_eq!(
        check_locked(&without_cargo, Some(&lock_with))
            .expect_err("pin has cargo, toolchain lacks cargo")
            .code,
        "toolchain.pin_stale"
    );
    assert_eq!(
        check_locked(&with_cargo, Some(&lock_without))
            .expect_err("pin lacks cargo, toolchain has cargo")
            .code,
        "toolchain.pin_stale"
    );
    check_locked(&without_cargo, Some(&lock_without)).expect("both cargoless match");
}
