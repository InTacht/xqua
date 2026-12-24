//! Toolchain channel grammar, identity, and adoption checks with a fake probe.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use xqua_eco_rust::{
    toolchain::{
        CargoVersion, RustcVersion, ToolchainIdentity, ToolchainInput, ToolchainProbe,
        recorded_channel, resolve, validate_channel,
    },
    xqua_lock::XquaLock,
};
use xqua_os::{Host, Result};

fn host_channel() -> String {
    format!("stable-{}", xqua_eco_rust::HOST_TRIPLE)
}

fn other_triple(host: &str) -> &'static str {
    if host == "x86_64-pc-windows-msvc" {
        "aarch64-apple-darwin"
    } else {
        "x86_64-pc-windows-msvc"
    }
}

struct FakeProbe {
    installed: BTreeSet<String>,
    components: BTreeSet<String>,
    targets: BTreeSet<String>,
    release: String,
    cargo_stderr: String,
    has_cargo: bool,
}

impl FakeProbe {
    fn new() -> Self {
        FakeProbe {
            installed: [host_channel()].into_iter().collect(),
            components: ["rustfmt".to_string()].into_iter().collect(),
            targets: [xqua_eco_rust::HOST_TRIPLE.to_string()]
                .into_iter()
                .collect(),
            release: "1.97.1".to_string(),
            cargo_stderr: String::new(),
            has_cargo: true,
        }
    }
}

impl ToolchainProbe for FakeProbe {
    fn trusted_dir(&self, dir: &Path) -> Option<PathBuf> {
        Some(dir.to_path_buf())
    }
    fn which(&self, _channel: &str, tool: &str) -> Result<PathBuf> {
        Ok(PathBuf::from(format!("/fake/{tool}")))
    }
    fn which_cargo(&self, _channel: &str) -> Result<Option<PathBuf>> {
        Ok(self.has_cargo.then(|| PathBuf::from("/fake/cargo")))
    }
    fn rustc_version(&self, _rustc: &Path) -> Result<RustcVersion> {
        let host = xqua_eco_rust::HOST_TRIPLE;
        Ok(RustcVersion {
            release: self.release.clone(),
            commit_hash: "8bab26f4".to_string(),
            host: host.to_string(),
            full: format!("release: 1.97.1\nhost: {host}"),
        })
    }
    fn cargo_version(&self, _cargo: &Path) -> Result<CargoVersion> {
        Ok(CargoVersion {
            stdout: "1.97.1 (c980f4866 2026-06-30)".to_string(),
            stderr: self.cargo_stderr.clone(),
        })
    }
    fn components(&self, _channel: &str) -> Result<BTreeSet<String>> {
        Ok(self.components.clone())
    }
    fn targets(&self, _channel: &str) -> Result<BTreeSet<String>> {
        Ok(self.targets.clone())
    }
    fn installed(&self) -> Result<BTreeSet<String>> {
        Ok(self.installed.clone())
    }
}

fn write(dir: &Path, rel: &str, text: &str) -> PathBuf {
    let path = dir.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("parent");
    }
    std::fs::write(&path, text).expect("write");
    path
}

#[test]
fn test_toolchain_identity() {
    let probe = FakeProbe::new();
    let triple = xqua_eco_rust::HOST_TRIPLE;
    let channel = host_channel();
    let root = xqua_test_support::scratch("toolchain-identity");
    write(
        &root,
        "rust-toolchain.toml",
        &format!(
            "[toolchain]\nchannel = \"{channel}\"\ncomponents = [\"rustfmt\"]\ntargets = [\"{triple}\"]\nprofile = \"minimal\"\n"
        ),
    );
    let host = Host::real();
    let resolved = resolve(&host, &probe, &root, None, triple).expect("resolve");
    assert_eq!(resolved.identity.release, "1.97.1");
    assert_eq!(
        resolved.identity.id,
        xqua_eco_rust::ids::toolchain_id(
            triple,
            "1.97.1",
            "8bab26f4",
            Some(&xqua_eco_rust::ids::cargo_version_hash(
                "1.97.1 (c980f4866 2026-06-30)",
                ""
            ))
        )
    );
    let pin = resolved.pin();
    assert_eq!(pin.source, "rustup");
    assert_eq!(pin.channel, channel);
}

#[test]
fn test_toolchain_refusals() {
    let probe = FakeProbe::new();
    let host = Host::real();
    let triple = xqua_eco_rust::HOST_TRIPLE;
    let leading = validate_channel(&probe, "-stable", triple).expect_err("leading dash");
    assert_eq!(leading.code, "toolchain.channel_invalid");
    let foreign_channel = format!("stable-{}", other_triple(triple));
    let unknown = validate_channel(&probe, &foreign_channel, triple).expect_err("host mismatch");
    assert_eq!(unknown.code, "toolchain.host_mismatch");
    let not_installed = validate_channel(&probe, "1.99.0", triple).expect_err("not installed");
    assert_eq!(not_installed.code, "toolchain.not_installed");
    let junk = validate_channel(&probe, "stable-foo", triple).expect_err("junk");
    assert_eq!(junk.code, "toolchain.channel_invalid");
    let date = validate_channel(&probe, "stable-2024-01-01", triple).expect_err("missing");
    assert_eq!(date.code, "toolchain.not_installed");

    let root = xqua_test_support::scratch("toolchain-refuse");
    let no_channel = resolve(&host, &probe, &root, None, triple).expect_err("no channel");
    assert_eq!(no_channel.code, "toolchain.no_channel");
    assert!(
        no_channel
            .message
            .contains("xqua toolchain resolve --channel stable"),
        "the refusal names the command to run: {}",
        no_channel.message
    );

    write(
        &root,
        "rust-toolchain.toml",
        "[toolchain]\npath = \"/nope\"\n",
    );
    let bad_path = resolve(&host, &probe, &root, None, triple).expect_err("path");
    assert_eq!(bad_path.code, "toolchain.path_invalid");
}

#[test]
fn test_toolchain_components_and_targets() {
    let probe = FakeProbe::new();
    let host = Host::real();
    let triple = xqua_eco_rust::HOST_TRIPLE;
    let channel = host_channel();
    let missing_target = other_triple(triple);
    let root = xqua_test_support::scratch("toolchain-components");
    write(
        &root,
        "rust-toolchain.toml",
        &format!("[toolchain]\nchannel = \"{channel}\"\ncomponents = [\"clippy\"]\n"),
    );
    assert_eq!(
        resolve(&host, &probe, &root, None, triple)
            .expect_err("component")
            .code,
        "toolchain.component_missing"
    );
    write(
        &root,
        "rust-toolchain.toml",
        &format!("[toolchain]\nchannel = \"{channel}\"\ntargets = [\"{missing_target}\"]\n"),
    );
    assert_eq!(
        resolve(&host, &probe, &root, None, triple)
            .expect_err("target")
            .code,
        "toolchain.target_missing"
    );
}

#[test]
fn test_toolchain_path_adoption() {
    let probe = FakeProbe::new();
    let host = Host::real();
    let root = xqua_test_support::scratch("toolchain-path");
    let toolchain = root.join("tc");
    write(&toolchain, "bin/rustc", "");
    write(&toolchain, "bin/cargo", "");
    write(
        &root,
        "rust-toolchain.toml",
        &format!("[toolchain]\npath = {:?}\n", toolchain.to_string_lossy()),
    );
    // A path toolchain bypasses the rustup probe's `which`, but still runs
    // rustc -vV through the fake.
    let resolved = resolve(&host, &probe, &root, None, xqua_eco_rust::HOST_TRIPLE).expect("path");
    assert_eq!(resolved.channel, "path");
    assert_eq!(resolved.pin().source, "path");
    let _ = ToolchainInput::default();
}

#[test]
fn test_toolchain_cargo_version_hash_frames_stderr() {
    // The spec frames `cargo -V` stdout and stderr into the version hash, so
    // a cargo that differs only on stderr is a different toolchain id.
    let root = xqua_test_support::scratch("toolchain-stderr");
    let channel = host_channel();
    write(
        &root,
        "rust-toolchain.toml",
        &format!("[toolchain]\nchannel = \"{channel}\"\n"),
    );
    let host = Host::real();
    let quiet = resolve(
        &host,
        &FakeProbe::new(),
        &root,
        None,
        xqua_eco_rust::HOST_TRIPLE,
    )
    .expect("quiet");
    let mut probe = FakeProbe::new();
    probe.cargo_stderr = "warning: patched cargo".to_string();
    let noisy = resolve(&host, &probe, &root, None, xqua_eco_rust::HOST_TRIPLE).expect("noisy");
    assert_eq!(
        noisy.identity.cargo_version_hash,
        Some(xqua_eco_rust::ids::cargo_version_hash(
            "1.97.1 (c980f4866 2026-06-30)",
            "warning: patched cargo"
        ))
    );
    assert_ne!(
        noisy.identity.cargo_version_hash,
        quiet.identity.cargo_version_hash
    );
    assert_ne!(noisy.identity.id, quiet.identity.id);
    // The portable pin still records stdout only.
    assert_eq!(noisy.pin().cargo_version, quiet.pin().cargo_version);
}

#[cfg(unix)]
#[test]
fn test_real_probe_captures_cargo_stderr() {
    use std::os::unix::fs::PermissionsExt;

    use xqua_eco_rust::toolchain::RealProbe;
    let root = xqua_test_support::scratch("toolchain-real-stderr");
    let cargo = write(
        &root,
        "bin/cargo",
        "#!/bin/sh\necho 'cargo 9.9.9 (fixture)'\necho 'fixture stderr' >&2\n",
    );
    std::fs::set_permissions(&cargo, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let version = RealProbe.cargo_version(&cargo).expect("probe");
    assert_eq!(version.stdout, "cargo 9.9.9 (fixture)");
    assert_eq!(version.stderr, "fixture stderr");
}

#[test]
fn test_toolchain_shorthand_resolves_for_host() {
    let probe = FakeProbe::new();
    let host = Host::real();
    let triple = xqua_eco_rust::HOST_TRIPLE;
    validate_channel(&probe, "stable", triple).expect("shorthand resolves for host");

    let root = xqua_test_support::scratch("toolchain-shorthand");
    write(
        &root,
        "rust-toolchain.toml",
        "[toolchain]\nchannel = \"stable\"\n",
    );
    let resolved = resolve(&host, &probe, &root, None, triple).expect("resolve shorthand");
    assert_eq!(resolved.pin().channel, "stable");
}

#[test]
fn test_toolchain_recorded_channel() {
    let probe = FakeProbe::new();
    let host = Host::real();
    let triple = xqua_eco_rust::HOST_TRIPLE;
    let channel = host_channel();
    let root = xqua_test_support::scratch("toolchain-recorded");

    // `toolchain resolve --channel` on a project with no toolchain file
    // records the channel; a later plain resolve finds it again.
    let adopted = resolve(&host, &probe, &root, Some(&channel), triple).expect("explicit channel");
    let mut lock = XquaLock::empty();
    lock.upsert(adopted.pin());
    assert_eq!(recorded_channel(&host, &root, None, triple).unwrap(), None);
    let recorded = recorded_channel(&host, &root, Some(&lock), triple).unwrap();
    assert_eq!(recorded.as_deref(), Some(channel.as_str()));
    let again = resolve(&host, &probe, &root, recorded.as_deref(), triple).expect("recorded");
    assert_eq!(again.identity.id, adopted.identity.id);
    assert_eq!(
        recorded_channel(&host, &root, Some(&lock), other_triple(triple)).unwrap(),
        None,
        "a pin for another host selects nothing"
    );

    // A toolchain file that names a channel stays authoritative.
    write(
        &root,
        "rust-toolchain.toml",
        "[toolchain]\nchannel = \"1.99.0\"\n",
    );
    assert_eq!(
        recorded_channel(&host, &root, Some(&lock), triple).unwrap(),
        None
    );
}

#[test]
fn test_toolchain_identity_preserved_with_cargo() {
    let cv = CargoVersion {
        stdout: "cargo 1.97.1 (c980f4866 2026-06-30)".to_string(),
        stderr: String::new(),
    };
    let identity = ToolchainIdentity::new(
        "x86_64-unknown-linux-gnu",
        "1.97.1",
        "8bab26f4f68e0e26f0bb7960be334d5b520ea452",
        Some(&cv),
    );
    let cvh = xqua_eco_rust::ids::cargo_version_hash(&cv.stdout, &cv.stderr);
    let expected = xqua_cas::hash::hex_encode(&xqua_cas::hash::hash(
        "xqua/toolchain/v1",
        &[
            b"x86_64-unknown-linux-gnu",
            b"1.97.1",
            b"8bab26f4f68e0e26f0bb7960be334d5b520ea452",
            cvh.as_bytes(),
        ],
    ));
    assert_eq!(identity.id, expected);
    assert_eq!(identity.cargo_version.as_deref(), Some(cv.stdout.as_str()));
    assert_eq!(identity.cargo_version_hash.as_deref(), Some(cvh.as_str()));
}

#[test]
fn test_toolchain_cargoless_domain_separation() {
    let host = "x86_64-unknown-linux-gnu";
    let release = "1.97.1";
    let commit = "8bab26f4f68e0e26f0bb7960be334d5b520ea452";
    let nocargo = ToolchainIdentity::new(host, release, commit, None);
    assert_eq!(nocargo.cargo_version, None);
    assert_eq!(nocargo.cargo_version_hash, None);
    let empty_cv = CargoVersion {
        stdout: String::new(),
        stderr: String::new(),
    };
    let with_empty_cargo = ToolchainIdentity::new(host, release, commit, Some(&empty_cv));
    assert_ne!(nocargo.id, with_empty_cargo.id);
    assert_eq!(nocargo.id.len(), 64);
}

#[test]
fn test_toolchain_path_cargoless_and_dir_refusal() {
    let probe = FakeProbe::new();
    let host = Host::real();
    let triple = xqua_eco_rust::HOST_TRIPLE;

    // Path toolchain with bin/rustc only succeeds as Cargo-less.
    let root = xqua_test_support::scratch("toolchain-path-cargoless");
    let tc = root.join("tc");
    write(&tc, "bin/rustc", "");
    write(
        &root,
        "rust-toolchain.toml",
        &format!("[toolchain]\npath = {:?}\n", tc.to_string_lossy()),
    );
    let resolved = resolve(&host, &probe, &root, None, triple).expect("cargoless path");
    assert_eq!(resolved.cargo, None);
    assert_eq!(resolved.cargo_version, None);
    assert_eq!(resolved.identity.cargo_version, None);
    assert_eq!(resolved.identity.cargo_version_hash, None);
    assert_eq!(resolved.pin().cargo_version, None);
    let record = xqua_eco_rust::toolchain::adoption_record(&resolved);
    assert!(!record.contains("cargo_version"));
    assert!(!record.contains("cargo ="));

    // bin/cargo as a directory is refused with toolchain.path_invalid.
    let tc_dir_cargo = root.join("tc-dir-cargo");
    write(&tc_dir_cargo, "bin/rustc", "");
    std::fs::create_dir_all(tc_dir_cargo.join("bin/cargo")).expect("mkdir cargo");
    write(
        &root,
        "rust-toolchain.toml",
        &format!("[toolchain]\npath = {:?}\n", tc_dir_cargo.to_string_lossy()),
    );
    assert_eq!(
        resolve(&host, &probe, &root, None, triple)
            .expect_err("cargo dir")
            .code,
        "toolchain.path_invalid"
    );

    // Missing bin/rustc fails with toolchain.path_invalid.
    let tc_no_rustc = root.join("tc-no-rustc");
    write(&tc_no_rustc, "bin/cargo", "");
    write(
        &root,
        "rust-toolchain.toml",
        &format!("[toolchain]\npath = {:?}\n", tc_no_rustc.to_string_lossy()),
    );
    assert_eq!(
        resolve(&host, &probe, &root, None, triple)
            .expect_err("no rustc")
            .code,
        "toolchain.path_invalid"
    );
}

#[test]
fn test_toolchain_rustup_cargoless_vs_requested_component() {
    let mut probe = FakeProbe::new();
    probe.has_cargo = false;
    let host = Host::real();
    let triple = xqua_eco_rust::HOST_TRIPLE;
    let channel = host_channel();
    let root = xqua_test_support::scratch("toolchain-rustup-cargoless");

    // Without components = ["cargo"], a Cargo-less rustup channel resolves cleanly.
    write(
        &root,
        "rust-toolchain.toml",
        &format!("[toolchain]\nchannel = \"{channel}\"\ncomponents = []\n"),
    );
    let resolved = resolve(&host, &probe, &root, None, triple).expect("cargoless rustup");
    assert_eq!(resolved.cargo, None);
    assert_eq!(resolved.identity.cargo_version, None);
    assert_eq!(resolved.pin().cargo_version, None);

    // Explicitly requesting components = ["cargo"] still refuses toolchain.component_missing.
    write(
        &root,
        "rust-toolchain.toml",
        &format!("[toolchain]\nchannel = \"{channel}\"\ncomponents = [\"cargo\"]\n"),
    );
    assert_eq!(
        resolve(&host, &probe, &root, None, triple)
            .expect_err("cargo component missing")
            .code,
        "toolchain.component_missing"
    );
}
