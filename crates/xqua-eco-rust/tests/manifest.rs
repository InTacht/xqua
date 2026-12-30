//! Workspace discovery, the supported manifest scope, and semantic lock validation.

use std::{
    fs,
    path::{Path, PathBuf},
};

use semver::Version;
use xqua_eco_rust::{
    build_manifest,
    lock::{CargoLock, GitRef, LockPackage, LockSource, LockVersion},
    manifest, toolchain,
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

/// The member sets below are those of `cargo metadata` (cargo 1.100.1).
#[test]
fn test_members_match_cargo() {
    let base = scratch("members-cargo");
    let host = Host::real();
    let dep_a = "[dependencies]\na = { path = \"a\" }\n";
    let cases: &[(&str, &str, &str, &[&str])] = &[
        // The root package, listed or not, and never twice.
        ("absent", "[workspace]\n", "", &["root"]),
        ("empty", "[workspace]\nmembers = []\n", "", &["root"]),
        (
            "dot",
            "[workspace]\nmembers = [\".\", \"a\"]\n",
            "",
            &["a", "root"],
        ),
        (
            "dot-slash",
            "[workspace]\nmembers = [\"./\", \"./a\", \"a\"]\n",
            "",
            &["a", "root"],
        ),
        (
            "pattern",
            "[workspace]\nmembers = [\"**\"]\n",
            "",
            &["a", "b", "c", "root"],
        ),
        (
            "unlisted",
            "[workspace]\nmembers = [\"a\"]\n",
            "",
            &["a", "root"],
        ),
        // Path dependencies of members, transitive and of every kind.
        ("path-dep", "[workspace]\n", dep_a, &["a", "b", "root"]),
        (
            "optional-target-dep",
            "[workspace]\n",
            "[target.'cfg(windows)'.dependencies]\na = { path = \"a\", optional = true }\n",
            &["a", "b", "root"],
        ),
        (
            "workspace-dep-unused",
            "[workspace]\n[workspace.dependencies]\na = { path = \"a\" }\n",
            "",
            &["root"],
        ),
        (
            "outside",
            "[workspace]\n",
            "[dependencies]\nx = { path = \"../x\" }\n",
            &["root"],
        ),
        // `exclude`, also through a directory above, and its exception for a
        // listed member.
        (
            "excluded-dep",
            "[workspace]\nexclude = [\"a\"]\n",
            dep_a,
            &["root"],
        ),
        (
            "excluded-above",
            "[workspace]\nmembers = [\"c/*\"]\nexclude = [\"c\"]\n",
            "",
            &["root"],
        ),
        (
            "listed-below-excluded",
            "[workspace]\nmembers = [\"c/c\"]\nexclude = [\"c\"]\n",
            "",
            &["c", "root"],
        ),
        (
            "listed-and-excluded",
            "[workspace]\nmembers = [\"a\"]\nexclude = [\"a\", \"b\"]\n",
            "",
            &["a", "root"],
        ),
    ];
    write(
        &base,
        "x/Cargo.toml",
        "[package]\nname = \"x\"\nversion = \"0.1.0\"\n",
    );
    for (tag, workspace, deps, want) in cases {
        let ws = base.join(tag);
        write(
            &ws,
            "Cargo.toml",
            &format!("[package]\nname = \"root\"\nversion = \"0.1.0\"\n{workspace}{deps}"),
        );
        for (dir, name, deps) in [
            ("a", "a", "[dev-dependencies]\nb = { path = \"../b\" }\n"),
            ("b", "b", ""),
            ("c/c", "c", ""),
        ] {
            write(
                &ws,
                &format!("{dir}/Cargo.toml"),
                &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\n{deps}"),
            );
        }
        // Only the path dependency cases follow `a` to `b`.
        if !tag.ends_with("-dep") {
            write(
                &ws,
                "a/Cargo.toml",
                "[package]\nname = \"a\"\nversion = \"0.1.0\"\n",
            );
        }
        let (_, manifest_path) = manifest::discover_root(&host, Some(&ws)).expect("discover");
        let loaded = manifest::load_workspace(&host, &manifest_path).expect("load");
        let names: Vec<&str> = loaded.members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(&names, want, "{tag}");
        // A lock with every member is accepted: the ripgrep case.
        let mut packages: Vec<LockPackage> = names
            .iter()
            .map(|name| path_package(name, "0.1.0"))
            .collect();
        match *tag {
            "outside" => packages.push(path_package("x", "0.1.0")),
            "excluded-dep" => packages.push(path_package("a", "0.1.0")),
            _ => {}
        }
        loaded
            .validate_lock(&host, &lock(packages))
            .unwrap_or_else(|e| panic!("{tag}: {}", e.message));
    }
    // A listed member below an excluded directory finds its workspace from its
    // own directory; an excluded package next to a listed root does not.
    let listed = base.join("listed-below-excluded");
    let (root, _) = manifest::discover_root(&host, Some(&listed.join("c/c"))).expect("listed");
    assert_eq!(root, listed);
    let ws = base.join("dot-excluded");
    write(
        &ws,
        "Cargo.toml",
        "[package]\nname = \"root\"\nversion = \"0.1.0\"\n[workspace]\nmembers = [\".\"]\nexclude = [\"a\"]\n",
    );
    write(
        &ws,
        "a/Cargo.toml",
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\n",
    );
    let (root, _) = manifest::discover_root(&host, Some(&ws.join("a"))).expect("excluded");
    assert_eq!(root, ws.join("a"));
}

/// Cargo reads a package without `version` as 0.0.0, also in `Cargo.lock`.
#[test]
fn test_package_without_version() {
    let ws = scratch("no-version");
    write(
        &ws,
        "Cargo.toml",
        "[workspace]\nmembers = [\"a\"]\nexclude = [\"b\"]\n",
    );
    write(
        &ws,
        "a/Cargo.toml",
        "[package]\nname = \"a\"\n[dependencies]\nb = { path = \"../b\" }\n",
    );
    write(&ws, "b/Cargo.toml", "[package]\nname = \"b\"\n");
    let host = Host::real();
    let workspace = manifest::load_workspace(&host, &ws.join("Cargo.toml")).expect("load");
    assert_eq!(workspace.members[0].version, Version::new(0, 0, 0));
    workspace
        .validate_lock(
            &host,
            &lock(vec![path_package("a", "0.0.0"), path_package("b", "0.0.0")]),
        )
        .expect("lock");
}

/// Cargo refuses a path dependency with its own `[workspace]`; it stays an
/// external package here, as before.
#[test]
fn test_nested_workspace_path_dependency_stays_external() {
    let ws = scratch("nested-path-dep");
    write(
        &ws,
        "Cargo.toml",
        "[package]\nname = \"root\"\nversion = \"0.1.0\"\n[workspace]\n[dependencies]\na = { path = \"a\" }\n",
    );
    write(
        &ws,
        "a/Cargo.toml",
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\n[workspace]\n",
    );
    let host = Host::real();
    let workspace = manifest::load_workspace(&host, &ws.join("Cargo.toml")).expect("load");
    assert_eq!(workspace.members.len(), 1);
    assert_eq!(
        manifest::path_closure(&host, &workspace)
            .expect("closure")
            .len(),
        2
    );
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
            "[workspace]\nmembers = []\n[patch.crates-io]\nfoo = { git = \"https://example.com/foo.git\" }\n",
            "manifest.patch_git_unsupported",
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
    let stale = workspace
        .validate_lock(&host, &missing)
        .expect_err("member");
    assert_eq!(stale.code, "lock.stale");
    assert!(
        stale.message.contains("run `xqua lock --update`"),
        "{}",
        stale.message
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

#[test]
fn test_discover_root_exclude_ancestor_climb_and_ceiling() {
    let base = scratch("discover-exclude-climb");
    let repo = base.join("repo");
    write(
        &repo,
        "Cargo.toml",
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/normal\"]\nexclude = [\"crates/gpui\", \"./.flow/*\"]\n",
    );
    write(
        &repo,
        "crates/normal/Cargo.toml",
        "[package]\nname = \"normal\"\nversion = \"0.1.0\"\n",
    );
    write(
        &repo,
        "crates/gpui/Cargo.toml",
        "[workspace]\nresolver = \"2\"\nmembers = [\"flow-platform-gpui\"]\n",
    );
    write(
        &repo,
        "crates/gpui/flow-platform-gpui/Cargo.toml",
        "[package]\nname = \"flow-platform-gpui\"\nversion = \"0.1.0\"\n",
    );
    // Excluded standalone package with no [workspace] must resolve to itself.
    write(
        &repo,
        ".flow/rust/Cargo.toml",
        "[package]\nname = \"flow-rust\"\nversion = \"0.1.0\"\n",
    );
    // Excluded directory with no Cargo.toml anywhere beneath it must fail with manifest.parse.
    fs::create_dir_all(repo.join("crates/gpui/empty")).expect("empty");
    // Unexcluded nested sub-crate without its own workspace resolves to the outer repo workspace.
    write(
        &repo,
        "crates/other/sub/Cargo.toml",
        "[package]\nname = \"other-sub\"\nversion = \"0.1.0\"\n",
    );
    // Sub-directory inside excluded path without a parent Cargo.toml at crates/gpui_nogroup
    // falls through to its own package when excluded by ancestor.
    write(
        &repo,
        ".flow/rust/nested/Cargo.toml",
        "[package]\nname = \"flow-rust-nested\"\nversion = \"0.1.0\"\n",
    );

    let host = Host::real();
    let (r1, _) =
        manifest::discover_root(&host, Some(&repo.join(".flow/rust"))).expect("flow-rust");
    assert_eq!(r1, repo.join(".flow/rust"));

    let (r2, _) =
        manifest::discover_root(&host, Some(&repo.join("crates/gpui/flow-platform-gpui")))
            .expect("gpui sub");
    assert_eq!(r2, repo.join("crates/gpui"));

    let (r3, _) =
        manifest::discover_root(&host, Some(&repo.join(".flow/rust/nested"))).expect("flow-nested");
    assert_eq!(r3, repo.join(".flow/rust/nested"));

    let (r4, _) =
        manifest::discover_root(&host, Some(&repo.join("crates/other/sub"))).expect("other-sub");
    assert_eq!(r4, repo);

    // Excluded dir with no manifest must not claim the outer workspace.
    let err = manifest::discover_root(&host, Some(&repo.join(".flow/missing")))
        .expect_err("excluded empty dir");
    assert_eq!(err.code, "manifest.parse");

    // Ceiling stops upward walk before touching an outer ancestor workspace.
    let outer = base.join("outer-ceiling");
    write(
        &outer,
        "Cargo.toml",
        "[workspace]\nmembers = [\"inner/pkg\"]\n",
    );
    write(
        &outer,
        "inner/pkg/Cargo.toml",
        "[package]\nname = \"inner-pkg\"\nversion = \"0.1.0\"\n",
    );
    let inner = outer.join("inner");
    let (bounded, _) =
        manifest::discover_root_bounded(&host, Some(&inner.join("pkg")), Some(&inner))
            .expect("bounded");
    assert_eq!(bounded, inner.join("pkg"));

    // package.workspace pointing outside ceiling fails closed with conformance.external_path_dependency.
    write(
        &outer,
        "inner/child/Cargo.toml",
        "[package]\nname = \"child\"\nversion = \"0.1.0\"\nworkspace = \"../..\"\n",
    );
    let esc_err = manifest::discover_root_bounded(&host, Some(&inner.join("child")), Some(&inner))
        .expect_err("escaping package.workspace");
    assert_eq!(esc_err.code, "conformance.external_path_dependency");
    assert_eq!(esc_err.exit, 2);

    // package.workspace within ceiling succeeds.
    let (within, _) =
        manifest::discover_root_bounded(&host, Some(&inner.join("child")), Some(&outer))
            .expect("within ceiling");
    assert_eq!(within, outer);

    #[cfg(unix)]
    {
        let outside_dir = base.join("outside-target");
        write(&outside_dir, "Cargo.toml", "[workspace]\nmembers = []\n");
        let sym_pkg = inner.join("sym-pkg");
        fs::create_dir_all(&sym_pkg).expect("sym_pkg");
        std::os::unix::fs::symlink(outside_dir.join("Cargo.toml"), sym_pkg.join("Cargo.toml"))
            .expect("symlink");
        let sym_err = manifest::discover_root_bounded(&host, Some(&sym_pkg), Some(&inner))
            .expect_err("symlinked Cargo.toml escaping ceiling");
        assert_eq!(sym_err.code, "conformance.external_path_dependency");
    }
}

#[test]
fn test_resolve_manifest_path_validation() {
    let base = scratch("resolve-manifest-path");
    let ws = base.join("ws");
    let mp = write(
        &ws,
        "Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n",
    );
    let other = write(&ws, "Other.toml", "[package]\nname = \"x\"\n");
    fs::create_dir_all(ws.join("dir_named/Cargo.toml")).expect("dir named Cargo.toml");

    let canon = |p: &Path| xqua_os::simplify_windows_verbatim(fs::canonicalize(p).expect("canon"));
    let host = Host::real();
    let canon_mp = manifest::resolve_manifest_path(&host, &ws, Path::new("Cargo.toml"))
        .expect("relative Cargo.toml");
    assert_eq!(canon_mp, canon(&mp));

    let canon_abs = manifest::resolve_manifest_path(&host, Path::new("/nonexistent"), &mp)
        .expect("absolute Cargo.toml");
    assert_eq!(canon_abs, canon_mp);

    for bad in [
        Path::new(""),
        Path::new("a\0b/Cargo.toml"),
        other.as_path(),
        Path::new("dir_named/Cargo.toml"),
    ] {
        let err = manifest::resolve_manifest_path(&host, &ws, bad)
            .expect_err(&format!("must fail: {}", bad.display()));
        assert_eq!(err.code, "manifest.path_invalid", "{}", bad.display());
        assert_eq!(err.exit, 1);
    }

    let missing = manifest::resolve_manifest_path(&host, &ws, Path::new("missing/Cargo.toml"))
        .expect_err("missing");
    assert_eq!(missing.code, "manifest.path_missing");
    assert_eq!(missing.exit, 2);

    #[cfg(unix)]
    {
        let link_dir = ws.join("link-to-other");
        fs::create_dir_all(&link_dir).expect("link_dir");
        std::os::unix::fs::symlink(&other, link_dir.join("Cargo.toml")).expect("symlink");
        let err =
            manifest::resolve_manifest_path(&host, &ws, Path::new("link-to-other/Cargo.toml"))
                .expect_err("symlink to Other.toml");
        assert_eq!(err.code, "manifest.path_invalid");
        assert_eq!(err.exit, 1);
    }
}

#[test]
fn test_load_workspace_bounded_and_path_closure_edges() {
    let base = scratch("bounded-closure");
    let host = Host::real();

    // 1. Reject `..` in workspace.members when check_member_containment is true.
    let ws_dotdot = base.join("dotdot/ws");
    write(
        &ws_dotdot,
        "Cargo.toml",
        "[workspace]\nmembers = [\"../outside\"]\n",
    );
    write(
        &base.join("dotdot/outside"),
        "Cargo.toml",
        "[package]\nname = \"outside\"\nversion = \"0.1.0\"\n",
    );
    let err = manifest::load_workspace_bounded(&host, &ws_dotdot.join("Cargo.toml"), true)
        .expect_err("dotdot member");
    assert_eq!(err.code, "conformance.external_path_dependency");

    // 2. External workspace inheritance + non-member dev-dependencies skipped + parse_build_manifest_with_root.
    let ext_root = base.join("ext-ws");
    write(
        &ext_root,
        "Cargo.toml",
        "[workspace]\nresolver = \"2\"\nmembers = [\"ext-crate\", \"unused-sibling\"]\n\
         [workspace.package]\nversion = \"0.4.2\"\nedition = \"2024\"\nrust-version = \"1.85\"\n\
         [workspace.lints.rust]\nunsafe_code = \"forbid\"\n\
         [workspace.dependencies]\next-leaf = { path = \"ext-leaf\" }\n",
    );
    write(
        &ext_root,
        "ext-crate/Cargo.toml",
        "[package]\nname = \"ext-crate\"\nversion.workspace = true\nedition.workspace = true\nrust-version.workspace = true\n\
         [lints]\nworkspace = true\n\
         [dependencies]\next-leaf = { workspace = true }\n\
         [dev-dependencies]\ndev-missing = { path = \"../does-not-exist\" }\n",
    );
    write(&ext_root, "ext-crate/src/lib.rs", "pub fn ok() {}\n");
    write(
        &ext_root,
        "ext-leaf/Cargo.toml",
        "[package]\nname = \"ext-leaf\"\nversion = \"0.1.0\"\n",
    );
    // Intentionally broken sibling to prove parse_build_manifest_with_root does not load siblings.
    write(
        &ext_root,
        "unused-sibling/Cargo.toml",
        "not valid toml = =\n",
    );

    let caller = base.join("caller");
    write(
        &caller,
        "Cargo.toml",
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n[workspace.package]\nversion = \"9.9.9\"\n",
    );
    write(
        &caller,
        "app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\next-crate = { path = \"../../ext-ws/ext-crate\" }\n",
    );

    let caller_ws =
        manifest::load_workspace_bounded(&host, &caller.join("Cargo.toml"), true).expect("caller");
    let closure = manifest::path_closure(&host, &caller_ws).expect("closure");
    assert!(closure.contains(&("app".to_string(), "0.1.0".to_string())));
    assert!(closure.contains(&("ext-crate".to_string(), "0.4.2".to_string())));
    assert!(closure.contains(&("ext-leaf".to_string(), "0.1.0".to_string())));

    let built = build_manifest::parse_build_manifest_with_root(
        &host,
        &ext_root.join("ext-crate/Cargo.toml"),
        Some(&ext_root.join("Cargo.toml")),
    )
    .expect("build manifest");
    assert_eq!(built.version.to_string(), "0.4.2");
    assert_eq!(built.edition, "2024");
    assert_eq!(built.rust_version.as_deref(), Some("1.85"));
    assert_eq!(built.lints.len(), 1);
    assert_eq!(built.lints[0].name, "unsafe_code");

    // 3. Cyclic symlink path dependencies terminate cleanly in path_closure.
    #[cfg(unix)]
    {
        let cyc = base.join("cycle");
        write(&cyc, "Cargo.toml", "[workspace]\nmembers = [\"a\"]\n");
        write(
            &cyc,
            "a/Cargo.toml",
            "[package]\nname = \"cyc-a\"\nversion = \"0.1.0\"\n[dependencies]\ncyc-b = { path = \"../b\" }\n",
        );
        write(
            &cyc,
            "b/Cargo.toml",
            "[package]\nname = \"cyc-b\"\nversion = \"0.1.0\"\n[dependencies]\ncyc-a = { path = \"link-a\" }\n",
        );
        std::os::unix::fs::symlink(cyc.join("a"), cyc.join("b/link-a")).expect("cycle symlink");
        let cyc_ws = manifest::load_workspace(&host, &cyc.join("Cargo.toml")).expect("cyc ws");
        let cyc_closure = manifest::path_closure(&host, &cyc_ws).expect("cyc closure");
        assert_eq!(cyc_closure.len(), 2);

        // Escaping member symlink fails in load_workspace_bounded(..., true).
        let esc = base.join("esc-member");
        write(&esc, "ws/Cargo.toml", "[workspace]\nmembers = [\"m\"]\n");
        write(
            &esc,
            "real/Cargo.toml",
            "[package]\nname = \"m\"\nversion = \"0.1.0\"\n",
        );
        std::os::unix::fs::symlink(esc.join("real"), esc.join("ws/m")).expect("esc symlink");
        let err = manifest::load_workspace_bounded(&host, &esc.join("ws/Cargo.toml"), true)
            .expect_err("escaping member symlink");
        assert_eq!(err.code, "conformance.external_path_dependency");
    }
}

#[test]
fn test_relative_to_and_bounded_toolchain_discovery() {
    assert_eq!(
        build_manifest::relative_to(Path::new("/a/b"), Path::new("/a/b")),
        Some(PathBuf::from("."))
    );
    assert_eq!(
        build_manifest::relative_to(Path::new("/a/b/c"), Path::new("/a/d")),
        Some(PathBuf::from("../../d"))
    );
    assert_eq!(
        build_manifest::relative_to(Path::new("rel-a/x"), Path::new("rel-b/y")),
        None
    );

    let base = scratch("bounded-toolchain");
    let host = Host::real();
    // Stray toolchain above repo ceiling must never be discovered.
    write(
        &base,
        "rust-toolchain.toml",
        "[toolchain]\nchannel = \"nightly\"\n",
    );
    let repo = base.join("repo");
    fs::create_dir_all(repo.join(".git")).expect(".git");
    let sub = repo.join("crates/gpui");
    fs::create_dir_all(&sub).expect("sub");

    let canon = |p: &Path| xqua_os::simplify_windows_verbatim(fs::canonicalize(p).expect("canon"));
    assert_eq!(toolchain::find_git_root(&host, &sub), Some(canon(&repo)));
    // No toolchain inside [sub ..= repo] -> returns sub unchanged (never reads base/rust-toolchain.toml).
    assert_eq!(toolchain::discover_toolchain_dir(&host, &sub, &repo), sub);

    // Repo root toolchain inherited when sub lacks one.
    write(
        &repo,
        "rust-toolchain.toml",
        "[toolchain]\nchannel = \"1.97.1\"\n",
    );
    assert_eq!(
        toolchain::discover_toolchain_dir(&host, &sub, &repo),
        canon(&repo)
    );

    // Sub-workspace toolchain takes precedence over repo root.
    write(
        &sub,
        "rust-toolchain.toml",
        "[toolchain]\nchannel = \"stable\"\n",
    );
    assert_eq!(
        toolchain::discover_toolchain_dir(&host, &sub, &repo),
        canon(&sub)
    );

    // Gitfile worktree root is also detected by find_git_root.
    let wt = base.join("wt");
    write(&wt, ".git", "gitdir: ../repo/.git/worktrees/wt\n");
    fs::create_dir_all(wt.join("sub")).expect("wt sub");
    assert_eq!(
        toolchain::find_git_root(&host, &wt.join("sub")),
        Some(canon(&wt))
    );
}

#[test]
fn test_external_sibling_workspace_deps_in_target_cfg_succeeds() {
    let base = scratch("gpui-layout-ok");
    let host = Host::real();
    write(
        &base,
        "Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/ext-base\"]\nexclude = [\"crates/gpui\"]\n[workspace.package]\nversion = \"0.3.0\"\nedition = \"2024\"\n",
    );
    write(
        &base,
        "crates/ext-base/Cargo.toml",
        "[package]\nname = \"ext-base\"\nversion.workspace = true\nedition.workspace = true\n",
    );
    write(&base, "crates/ext-base/src/lib.rs", "");
    write(
        &base,
        "crates/gpui/Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"host\"]\n[workspace.package]\nversion = \"0.1.0\"\nedition = \"2024\"\n[workspace.dependencies]\next-base = { version = \"0.3.0\", path = \"../ext-base\", default-features = false }\n",
    );
    write(
        &base,
        "crates/gpui/host/Cargo.toml",
        "[package]\nname = \"host\"\nversion.workspace = true\nedition.workspace = true\n[target.'cfg(any(target_os = \"linux\", target_os = \"macos\", windows))'.dependencies]\next-base.workspace = true\n",
    );
    write(&base, "crates/gpui/host/src/lib.rs", "");
    let lock = CargoLock::parse(
        b"version = 4\n\n[[package]]\nname = \"ext-base\"\nversion = \"0.3.0\"\n\n[[package]]\nname = \"host\"\nversion = \"0.1.0\"\ndependencies = [\n \"ext-base\",\n]\n",
    )
    .expect("parse lock");

    let ws = manifest::load_workspace(&host, &base.join("crates/gpui/Cargo.toml")).expect("ws");
    let closure = manifest::path_closure(&host, &ws).expect("closure");
    assert!(closure.contains(&("ext-base".to_string(), "0.3.0".to_string())));
    assert!(closure.contains(&("host".to_string(), "0.1.0".to_string())));
    ws.validate_lock(&host, &lock).expect("validate_lock");
}

#[test]
fn test_external_sibling_workspace_deps_stale_lock_version_reports_lock_stale() {
    let base = scratch("gpui-layout-stale");
    let host = Host::real();
    write(
        &base,
        "Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/ext-base\"]\nexclude = [\"crates/gpui\"]\n[workspace.package]\nversion = \"0.3.0\"\nedition = \"2024\"\n",
    );
    write(
        &base,
        "crates/ext-base/Cargo.toml",
        "[package]\nname = \"ext-base\"\nversion.workspace = true\nedition.workspace = true\n",
    );
    write(&base, "crates/ext-base/src/lib.rs", "");
    write(
        &base,
        "crates/gpui/Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"host\"]\n[workspace.package]\nversion = \"0.1.0\"\nedition = \"2024\"\n[workspace.dependencies]\next-base = { version = \"0.1.0\", path = \"../ext-base\", default-features = false }\n",
    );
    write(
        &base,
        "crates/gpui/host/Cargo.toml",
        "[package]\nname = \"host\"\nversion.workspace = true\nedition.workspace = true\n[target.'cfg(any(target_os = \"linux\", target_os = \"macos\", windows))'.dependencies]\next-base.workspace = true\n",
    );
    write(&base, "crates/gpui/host/src/lib.rs", "");
    let lock = CargoLock::parse(
        b"version = 4\n\n[[package]]\nname = \"ext-base\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"host\"\nversion = \"0.1.0\"\ndependencies = [\n \"ext-base\",\n]\n",
    )
    .expect("parse lock");

    let ws = manifest::load_workspace(&host, &base.join("crates/gpui/Cargo.toml")).expect("ws");
    let err = ws.validate_lock(&host, &lock).expect_err("stale lock");
    assert_eq!(err.code, "lock.stale");
    assert!(err.message.contains("0.1.0"), "{}", err.message);
    assert!(err.message.contains("0.3.0"), "{}", err.message);
}

#[test]
fn test_patch_crates_io_path_closure_and_validate_lock() {
    let base = scratch("patch-manifest");
    write(
        &base,
        "ws/Cargo.toml",
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n[patch.crates-io]\nfoo = { path = \"../local-foo\" }\nbar = \"=1.2.3\"\n",
    );
    write(
        &base,
        "ws/app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nfoo = \"0.1\"\n",
    );
    write(&base, "ws/app/src/lib.rs", "");
    write(
        &base,
        "local-foo/Cargo.toml",
        "[package]\nname = \"foo\"\nversion = \"0.1.5\"\nedition = \"2021\"\n",
    );
    write(&base, "local-foo/src/lib.rs", "");

    let host = Host::real();
    let ws = manifest::load_workspace(&host, &base.join("ws/Cargo.toml")).expect("load_workspace");
    assert_eq!(ws.patches.len(), 2);
    assert_eq!(ws.patches[0].source, "crates-io");
    assert_eq!(ws.patches[0].package, "foo");
    assert!(ws.patches[0].path.is_some());
    assert_eq!(ws.patches[1].package, "bar");
    assert!(ws.patches[1].version_req.is_some());

    let closure = manifest::path_closure(&host, &ws).expect("path_closure");
    assert!(closure.contains(&("foo".to_string(), "0.1.5".to_string())));

    let lock = CargoLock::parse(
        b"version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"foo\",\n]\n\n[[package]]\nname = \"foo\"\nversion = \"0.1.5\"\n\n[[patch.unused]]\nname = \"bar\"\nversion = \"1.2.3\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .expect("parse lock");
    ws.validate_lock(&host, &lock).expect("validate_lock");
}
