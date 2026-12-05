//! Workspace discovery, the supported manifest scope, and semantic lock validation.

use std::{
    fs,
    path::{Path, PathBuf},
};

use semver::Version;
use xqua_eco_rust::{
    lock::{CargoLock, GitRef, LockPackage, LockSource, LockVersion},
    manifest,
};
use xqua_os::{Host, LockMode, lock_with};

fn write(dir: &Path, rel: &str, text: &str) -> PathBuf {
    let path = dir.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(&path, text).expect("write");
    path
}

fn scratch(tag: &str) -> PathBuf {
    xqua_test_support::scratch(tag)
}

fn path_package(name: &str, version: &str) -> LockPackage {
    LockPackage {
        name: name.to_string(),
        version: Version::parse(version).expect("version"),
        source: None,
        checksum: None,
        dependencies: Vec::new(),
        replace: None,
    }
}

fn lock(packages: Vec<LockPackage>) -> CargoLock {
    CargoLock {
        version: LockVersion::V4,
        packages,
        patch_unused: Vec::new(),
        metadata: None,
        header_comments: Vec::new(),
    }
}

#[test]
fn test_member_globs() {
    let base = scratch("globs");
    let ws = base.join("ws");
    write(
        &ws,
        "Cargo.toml",
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\", \"apps/**\", \"tools/[ab]?\"]\nexclude = [\"crates/skip\"]\n",
    );
    for name in ["a", "b", "skip"] {
        write(
            &ws,
            &format!("crates/{name}/Cargo.toml"),
            &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\n"),
        );
    }
    write(
        &ws,
        "apps/one/Cargo.toml",
        "[package]\nname = \"one\"\nversion = \"0.1.0\"\n",
    );
    write(
        &ws,
        "apps/two/deep/Cargo.toml",
        "[package]\nname = \"deep\"\nversion = \"0.1.0\"\n",
    );
    for name in ["ax", "bz"] {
        write(
            &ws,
            &format!("tools/{name}/Cargo.toml"),
            &format!("[package]\nname = \"tool-{name}\"\nversion = \"0.1.0\"\n"),
        );
    }
    let host = Host::real();
    let (root, manifest_path) = manifest::discover_root(&host, Some(&ws)).expect("discover");
    assert_eq!(root, ws);
    let workspace = manifest::load_workspace(&host, &manifest_path).expect("load");
    let mut names: Vec<&str> = workspace.members.iter().map(|m| m.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, vec!["a", "b", "deep", "one", "tool-ax", "tool-bz"]);
}

#[test]
fn test_manifest_glob_unsupported() {
    let base = scratch("glob-bad");
    let ws = base.join("ws");
    write(
        &ws,
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/{a,b}\"]\n",
    );
    let host = Host::real();
    let (_, manifest_path) = manifest::discover_root(&host, Some(&ws)).expect("discover");
    let error = manifest::load_workspace(&host, &manifest_path).expect_err("brace glob");
    assert_eq!(error.code, "manifest.glob_unsupported");
    assert_eq!(error.exit, 2);
}

#[test]
fn test_manifest_inheritance() {
    let base = scratch("inherit");
    let ws = base.join("ws");
    write(
        &ws,
        "Cargo.toml",
        "[workspace]\nresolver = \"2\"\nmembers = [\"member\"]\n\
         [workspace.package]\nversion = \"1.2.3\"\nedition = \"2024\"\n\
         [workspace.dependencies]\nserde = { version = \"1.0\", features = [\"derive\"] }\n",
    );
    write(
        &ws,
        "member/Cargo.toml",
        "[package]\nname = \"member\"\nversion.workspace = true\nedition.workspace = true\n\
         [dependencies]\nserde = { workspace = true }\n",
    );
    let host = Host::real();
    let (_, manifest_path) = manifest::discover_root(&host, Some(&ws)).expect("discover");
    let workspace = manifest::load_workspace(&host, &manifest_path).expect("load");
    assert_eq!(workspace.members.len(), 1);
    assert_eq!(workspace.members[0].version.to_string(), "1.2.3");
    let serde = workspace.members[0]
        .dependencies
        .iter()
        .find(|dep| dep.name == "serde")
        .expect("serde");
    assert_eq!(
        serde.version_req.as_ref().map(ToString::to_string),
        Some("^1.0".to_string())
    );
}

#[test]
fn test_manifest_refusals() {
    let cases = [
        (
            "cargo-features = [\"x\"]\n[workspace]\nmembers = []\n",
            "manifest.cargo_features_unsupported",
        ),
        (
            "[workspace]\nmembers = []\n[replace]\n\"a\" = \"b\"\n",
            "manifest.replace_unsupported",
        ),
        (
            "[workspace]\nmembers = []\n[patch.crates-io]\nfoo = { path = \"x\" }\n",
            "manifest.patch_unsupported",
        ),
    ];
    for (index, (text, code)) in cases.iter().enumerate() {
        let base = scratch(&format!("refuse-{index}"));
        let ws = base.join("ws");
        write(&ws, "Cargo.toml", text);
        let host = Host::real();
        let (_, manifest_path) = manifest::discover_root(&host, Some(&ws)).expect("discover");
        let error = manifest::load_workspace(&host, &manifest_path).expect_err("must refuse");
        assert_eq!(&error.code, code);
    }
}

#[test]
fn test_duplicate_member_and_nested_workspace() {
    let base = scratch("duplicate");
    let ws = base.join("ws");
    write(&ws, "Cargo.toml", "[workspace]\nmembers = [\"a\", \"b\"]\n");
    write(
        &ws,
        "a/Cargo.toml",
        "[package]\nname = \"same\"\nversion = \"0.1.0\"\n",
    );
    write(
        &ws,
        "b/Cargo.toml",
        "[package]\nname = \"same\"\nversion = \"0.1.0\"\n",
    );
    let host = Host::real();
    let (_, manifest_path) = manifest::discover_root(&host, Some(&ws)).expect("discover");
    assert_eq!(
        manifest::load_workspace(&host, &manifest_path)
            .expect_err("duplicate")
            .code,
        "manifest.duplicate_member"
    );
    write(
        &ws,
        "b/Cargo.toml",
        "[package]\nname = \"other\"\nversion = \"0.1.0\"\n[workspace]\nmembers = []\n",
    );
    assert_eq!(
        manifest::load_workspace(&host, &manifest_path)
            .expect_err("nested")
            .code,
        "manifest.nested_workspace"
    );
}

#[test]
fn test_manifest_version_req() {
    let base = scratch("version-req");
    let ws = base.join("ws");
    write(&ws, "Cargo.toml", "[workspace]\nmembers = [\"a\"]\n");
    write(
        &ws,
        "a/Cargo.toml",
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\n[dependencies]\nserde = \"not a requirement\"\n",
    );
    let host = Host::real();
    let (_, manifest_path) = manifest::discover_root(&host, Some(&ws)).expect("discover");
    assert_eq!(
        manifest::load_workspace(&host, &manifest_path)
            .expect_err("requirement")
            .code,
        "manifest.version_req"
    );
}

#[test]
fn test_manifest_path_missing() {
    let base = scratch("path-missing");
    let ws = base.join("ws");
    write(&ws, "Cargo.toml", "[workspace]\nmembers = [\"a\"]\n");
    write(
        &ws,
        "a/Cargo.toml",
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\n[dependencies]\nfoo = { path = \"../missing\" }\n",
    );
    let host = Host::real();
    let (_, manifest_path) = manifest::discover_root(&host, Some(&ws)).expect("discover");
    let workspace = manifest::load_workspace(&host, &manifest_path).expect("load");
    let error = manifest::path_closure(&host, &workspace).expect_err("missing path");
    assert_eq!(error.code, "manifest.path_missing");
}

#[test]
fn test_lock_members_path_packages() {
    // 2 members, extra path packages reachable only through path dependencies,
    // and an external workspace for inheritance.
    let base = scratch("ext-shape");
    let external = base.join("ext");
    write(
        &external,
        "Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"kernel\"]\n[workspace.package]\nversion = \"0.2.0\"\n",
    );
    write(
        &external,
        "kernel/Cargo.toml",
        "[package]\nname = \"app-kernel\"\nversion.workspace = true\n",
    );
    let ws = base.join("gpui");
    write(
        &ws,
        "Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"host\", \"platform\"]\n",
    );
    write(
        &ws,
        "host/Cargo.toml",
        "[package]\nname = \"gpui-host\"\nversion = \"0.2.0\"\n[dependencies]\napp-kernel = { path = \"../../ext/kernel\" }\n",
    );
    write(
        &ws,
        "platform/Cargo.toml",
        "[package]\nname = \"gpui-platform\"\nversion = \"0.2.0\"\n[dependencies]\ngpui-host = { path = \"../host\" }\n",
    );
    let host = Host::real();
    let (_, manifest_path) = manifest::discover_root(&host, Some(&ws)).expect("discover");
    let workspace = manifest::load_workspace(&host, &manifest_path).expect("load");
    let lockfile = lock(vec![
        path_package("gpui-host", "0.2.0"),
        path_package("gpui-platform", "0.2.0"),
        path_package("app-kernel", "0.2.0"),
    ]);
    workspace
        .validate_lock(&host, &lockfile)
        .expect("ext shape");
    // An unreachable path package is refused.
    let mut with_extra = lockfile.clone();
    with_extra.packages.push(path_package("stray", "0.1.0"));
    assert_eq!(
        workspace
            .validate_lock(&host, &with_extra)
            .expect_err("stray")
            .code,
        "lock.path_unknown"
    );
    // A missing member is refused.
    let missing = lock(vec![path_package("gpui-host", "0.2.0")]);
    assert_eq!(
        workspace
            .validate_lock(&host, &missing)
            .expect_err("member")
            .code,
        "lock.stale"
    );
}

#[test]
fn test_workspace_shape_glob_and_external_path_dep() {
    let base = scratch("ws-shape");
    let ws = base.join("ws");
    write(
        &ws,
        "Cargo.toml",
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\"]\nexclude = [\"vendor/xqua-rs\"]\n[workspace.package]\nversion = \"0.1.0\"\n\
         [workspace.dependencies]\nxqua-rs = { path = \"vendor/xqua-rs\" }\n",
    );
    write(
        &ws,
        "crates/node/Cargo.toml",
        "[package]\nname = \"node-app\"\nversion.workspace = true\n[dependencies]\nxqua-rs = { workspace = true }\n",
    );
    write(
        &ws,
        "vendor/xqua-rs/Cargo.toml",
        "[package]\nname = \"xqua-rs\"\nversion = \"0.2.0\"\n",
    );
    let host = Host::real();
    let (_, manifest_path) = manifest::discover_root(&host, Some(&ws)).expect("discover");
    let workspace = manifest::load_workspace(&host, &manifest_path).expect("load");
    assert_eq!(
        workspace.members.len(),
        1,
        "vendor is excluded from members"
    );
    let lock = lock(vec![
        path_package("node-app", "0.1.0"),
        path_package("xqua-rs", "0.2.0"),
    ]);
    workspace
        .validate_lock(&host, &lock)
        .expect("workspace shape");
}

#[test]
fn test_lock_registry_and_git_validation() {
    let base = scratch("validation");
    let ws = base.join("ws");
    write(&ws, "Cargo.toml", "[workspace]\nmembers = [\"a\"]\n");
    write(
        &ws,
        "a/Cargo.toml",
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\n[dependencies]\nserde = \"1\"\n",
    );
    let host = Host::real();
    let (_, manifest_path) = manifest::discover_root(&host, Some(&ws)).expect("discover");
    let workspace = manifest::load_workspace(&host, &manifest_path).expect("load");
    let mut serde = LockPackage {
        name: "serde".to_string(),
        version: Version::parse("1.0.229").expect("version"),
        source: Some(LockSource::registry(
            "https://github.com/rust-lang/crates.io-index",
        )),
        checksum: Some("0".repeat(64)),
        dependencies: Vec::new(),
        replace: None,
    };
    let good = lock(vec![path_package("a", "0.1.0"), serde.clone()]);
    workspace.validate_lock(&host, &good).expect("registry");
    // A git package is refused.
    let mut git = serde.clone();
    git.source = Some(LockSource::git(
        "https://example.com/serde",
        GitRef::DefaultBranch,
        None,
    ));
    git.checksum = None;
    let with_git = lock(vec![path_package("a", "0.1.0"), git]);
    assert_eq!(
        workspace
            .validate_lock(&host, &with_git)
            .expect_err("git")
            .code,
        "lock.git_source_unsupported"
    );
    // An unknown registry source is refused.
    serde.source = Some(LockSource::registry("https://example.com/index"));
    let unknown = lock(vec![path_package("a", "0.1.0"), serde]);
    assert_eq!(
        workspace
            .validate_lock(&host, &unknown)
            .expect_err("registry")
            .code,
        "lock.registry_unsupported"
    );
    // A locked replacement is refused, even during `xqua lock --check`-only
    // serialization this field is parsed.
    let mut replace = path_package("a", "0.1.0");
    replace.replace = Some(xqua_eco_rust::lock::PackageId {
        name: "b".to_string(),
        version: None,
        source: None,
    });
    let with_replace = lock(vec![replace]);
    assert_eq!(
        workspace
            .validate_lock(&host, &with_replace)
            .expect_err("replace")
            .code,
        "lock.replace_unsupported"
    );
    // `xqua lock --check` is serialization only: the same bytes parse and
    // serialize while validation refuses them.
    let text = with_git.serialize().expect("serialize");
    CargoLock::parse(text.as_bytes()).expect("serialization only");
}

#[test]
fn test_lock_rank_mapping_and_fetch_order() {
    // Ranks 15, 20, 22, 24, 50, 60 acquire in ascending order.
    let base = scratch("locks");
    let host = Host::real();
    let deadline = Some(host.clock.mono_ns() + 60_000_000_000);
    let paths = [
        base.join("registry/locks/crate/serde-1.0.229.lock"),
        base.join("state/roots.lock"),
        base.join("state/xqua-lock.lock"),
        base.join("registry/locks/index/index.crates.io.lock"),
        base.join("cas/locks/ab/abcd"),
        base.join("cas/packs/p0.lock"),
    ];
    let mut held = Vec::new();
    for path in &paths {
        held.push(
            lock_with(host.fs, path, LockMode::Exclusive, deadline, host.clock)
                .unwrap_or_else(|e| panic!("{}: {e}", path.display())),
        );
    }
    drop(held);
}
