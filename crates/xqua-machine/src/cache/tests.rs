use std::fs;

use super::*;

/// A fresh directory and the caches in it.
fn setup(tag: &str) -> (PathBuf, Caches) {
    let dir = xqua_test_support::scratch(tag);
    let caches = Caches::new(dir.join("caches"));
    (dir, caches)
}

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    fs::write(path, text).expect("write");
}

/// The id of the user that runs the tests, who also owns their files.
fn me(dir: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        Some(fs::metadata(dir).expect("meta").uid())
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        None
    }
}

const CRATE: &str = ".cargo/registry/cache/index/a-1.0.0.crate";

/// Promote a home in which only [`CRATE`] exists.
fn promote(caches: &Caches, dir: &Path, trust: Trust, org: &str, text: &str) {
    let home = dir.join(format!("from-{org}-{trust:?}-{text}"));
    write(&home.join(CRATE), text);
    caches
        .promote(&Host::real(), trust, org, &home, me(dir))
        .expect("promote");
}

/// What a new job finds in place of [`CRATE`].
fn found(caches: &Caches, dir: &Path, trust: Trust, org: &str) -> Option<String> {
    let home = dir.join(xqua_os::random_16_hex().expect("random"));
    fs::create_dir(&home).expect("home");
    caches
        .clone_into(&Host::real(), trust, org, &home)
        .expect("clone");
    fs::read_to_string(home.join(CRATE)).ok()
}

#[test]
fn job_changes_do_not_reach_the_cache() {
    let (dir, caches) = setup("mc-changes");
    assert_eq!(found(&caches, &dir, Trust::Private, "o"), None);
    promote(&caches, &dir, Trust::Private, "o", "one");
    let home = dir.join("job");
    fs::create_dir(&home).expect("home");
    let host = Host::real();
    caches
        .clone_into(&host, Trust::Private, "o", &home)
        .expect("clone");
    fs::write(home.join(CRATE), "two").expect("change");
    write(&home.join(".cargo/registry/cache/index/b.crate"), "b");
    assert_eq!(
        found(&caches, &dir, Trust::Private, "o").as_deref(),
        Some("one")
    );
}

#[test]
fn caches_of_two_orgs_or_classes_never_mix() {
    let (dir, caches) = setup("mc-mix");
    promote(&caches, &dir, Trust::Private, "a", "private");
    assert_eq!(found(&caches, &dir, Trust::Public, "a"), None);
    assert_eq!(found(&caches, &dir, Trust::Private, "b"), None);
    promote(&caches, &dir, Trust::Public, "a", "public");
    promote(&caches, &dir, Trust::Private, "b", "other");
    for (trust, org, text) in [
        (Trust::Private, "a", "private"),
        // GitHub ignores the case of names.
        (Trust::Private, "A", "private"),
        (Trust::Public, "a", "public"),
        (Trust::Private, "b", "other"),
    ] {
        assert_eq!(found(&caches, &dir, trust, org).as_deref(), Some(text));
    }
    let home = dir.join("job");
    fs::create_dir(&home).expect("home");
    let host = Host::real();
    for (trust, org) in [
        (Trust::Untrusted, "a"),
        (Trust::Private, "../private/a"),
        (Trust::Private, ""),
    ] {
        caches
            .clone_into(&host, trust, org, &home)
            .expect_err("clone");
        caches
            .promote(&host, trust, org, &home, me(&dir))
            .expect_err("promote");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(dir.join("caches"))
            .expect("meta")
            .permissions();
        assert_eq!(mode.mode() & 0o777, 0o700, "no job can look into it");
    }
}

#[test]
fn cache_is_promoted_only_after_push_schedule_or_dispatch_success_on_the_default_branch() {
    let job = |event: &str, branch: &str| TakenJob {
        runner: "xq1".to_string(),
        repo: "o/r".to_string(),
        trust: Trust::Private,
        job_id: 1,
        event: Some(event.to_string()),
        branch: Some(branch.to_string()),
        default_branch: Some("trunk".to_string()),
        started: None,
    };
    for (event, allowed) in [
        ("push", true),
        ("schedule", true),
        ("workflow_dispatch", true),
        ("pull_request", false),
        ("pull_request_target", false),
        ("workflow_run", false),
        ("issue_comment", false),
        ("release", false),
        ("merge_group", false),
        ("repository_dispatch", false),
        ("", false),
    ] {
        let job = job(event, "trunk");
        assert_eq!(may_promote(&job, "success"), allowed, "{event}");
        for result in ["failure", "cancelled", "skipped", "neutral", ""] {
            assert!(!may_promote(&job, result), "{event} {result}");
        }
    }
    assert!(!may_promote(&job("push", "main"), "success"));
    let unknown = [
        TakenJob {
            event: None,
            ..job("push", "trunk")
        },
        TakenJob {
            branch: None,
            default_branch: None,
            ..job("push", "trunk")
        },
        TakenJob {
            trust: Trust::Untrusted,
            ..job("push", "trunk")
        },
    ];
    for job in unknown {
        assert!(!may_promote(&job, "success"), "{job:?}");
    }
}

#[test]
fn promotion_skips_settings_and_toolchains() {
    let (dir, caches) = setup("mc-names");
    let home = dir.join("job");
    let kept = [
        CRATE,
        ".cargo/git/db/a/HEAD",
        ".xqua/build/shared/u/x",
        ".xqua/build/vendor/dirs/x",
        ".xqua/cas/blobs/x",
        ".xqua/pkgs/00/x",
        ".xqua/registry/index/x",
    ];
    let dropped = [
        ".bashrc",
        ".cargo/bin/cargo",
        ".cargo/config.toml",
        ".cargo/credentials.toml",
        ".cargo/env",
        ".rustup/toolchains/stable/bin/rustc",
        ".xqua/config.toml",
        ".xqua/keys/k",
        ".xqua/state/roots/r",
        ".xqua/toolchains/rust/t.toml",
        "_work/r/r/secret",
    ];
    for path in kept.iter().chain(&dropped) {
        write(&home.join(path), path);
    }
    let host = Host::real();
    caches
        .promote(&host, Trust::Public, "o", &home, me(&dir))
        .expect("promote");
    let next = dir.join("next");
    fs::create_dir(&next).expect("home");
    caches
        .clone_into(&host, Trust::Public, "o", &next)
        .expect("clone");
    for path in kept {
        assert!(next.join(path).is_file(), "{path}");
    }
    for path in dropped {
        assert!(!next.join(path).exists(), "{path}");
    }
}

#[cfg(unix)]
#[test]
fn promotion_skips_links_setuid_and_toolchains() {
    use std::os::unix::{
        fs::{MetadataExt as _, PermissionsExt as _, symlink},
        net::UnixListener,
    };
    let (dir, caches) = setup("mc-links");
    let host = Host::real();
    let secret = dir.join("secret");
    write(&secret.join("key"), "secret");
    let home = dir.join("job");
    let registry = home.join(".cargo/registry");
    write(&registry.join("tool"), "tool");
    write(&registry.join("read-only/data"), "data");
    fs::hard_link(registry.join("tool"), registry.join("twin")).expect("hard link");
    symlink(secret.join("key"), registry.join("file")).expect("link");
    symlink(&secret, registry.join("dir")).expect("link");
    symlink("tool", registry.join("inside")).expect("link");
    let _socket = UnixListener::bind(registry.join("s")).expect("socket");
    // A whole cache folder, and a folder on the way to one.
    symlink(&secret, home.join(".cargo/git")).expect("link");
    write(&dir.join("elsewhere/cas/blobs/x"), "secret");
    symlink(dir.join("elsewhere"), home.join(".xqua")).expect("link");
    let mode = |path: &Path, mode| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("mode");
    };
    mode(&registry.join("tool"), 0o6755);
    mode(&registry.join("read-only/data"), 0o444);
    mode(&registry.join("read-only"), 0o555);

    caches
        .promote(&host, Trust::Public, "o", &home, me(&dir))
        .expect("promote");
    let next = dir.join("next");
    fs::create_dir(&next).expect("home");
    caches
        .clone_into(&host, Trust::Public, "o", &next)
        .expect("clone");
    let registry = next.join(".cargo/registry");
    let mut names: Vec<_> = fs::read_dir(&registry)
        .expect("list")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    names.sort();
    // The two names of one file of the job became two files.
    assert_eq!(names, ["read-only", "tool", "twin"]);
    let meta = fs::metadata(registry.join("tool")).expect("meta");
    assert_eq!((meta.mode() & 0o7777, meta.nlink()), (0o755, 1));
    let mode_of = |path: &str| fs::metadata(registry.join(path)).expect("meta").mode() & 0o7777;
    assert_eq!(mode_of("read-only"), 0o555);
    assert_eq!(mode_of("read-only/data"), 0o444);
    assert!(!next.join(".cargo/git").exists());
    assert!(!next.join(".xqua").exists());

    // A file of another user, to which the job made a second name.
    let other = me(&dir).map(|id| id + 1);
    caches
        .promote(&host, Trust::Private, "o", &home, other)
        .expect("promote");
    let next = dir.join("other");
    fs::create_dir(&next).expect("home");
    caches
        .clone_into(&host, Trust::Private, "o", &next)
        .expect("clone");
    assert!(!next.join(".cargo/registry/tool").exists());
}

#[cfg(unix)]
#[cfg_attr(
    target_os = "macos",
    ignore = "its file systems have only names that are text"
)]
#[test]
fn failed_promotion_keeps_the_old_cache() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt as _};
    let (dir, caches) = setup("mc-failed");
    promote(&caches, &dir, Trust::Public, "o", "old");
    let home = dir.join("job");
    write(&home.join(CRATE), "new");
    // A name that is not text cannot be copied.
    let bad = home
        .join(".xqua/registry")
        .join(OsStr::from_bytes(b"bad-\xff"));
    write(&home.join(".xqua/registry/x"), "x");
    fs::write(&bad, "x").expect("a name that is not text");
    let host = Host::real();
    caches
        .promote(&host, Trust::Public, "o", &home, me(&dir))
        .expect_err("bad name");
    let now = || found(&caches, &dir, Trust::Public, "o");
    assert_eq!(now().as_deref(), Some("old"));
    fs::remove_file(&bad).expect("remove");
    promote(&caches, &dir, Trust::Public, "o", "newer");
    assert_eq!(now().as_deref(), Some("newer"));
    let versions = fs::read_dir(dir.join("caches/public/o")).expect("list");
    assert_eq!(versions.count(), 2, "the current one and its name");
}

#[cfg(unix)]
#[test]
fn clone_keeps_inner_links_and_refuses_outer_ones() {
    use std::os::unix::fs::symlink;
    let (dir, _) = setup("mc-clone");
    let from = dir.join("prepared");
    write(&from.join(".cargo/bin/rustup"), "rustup");
    symlink("rustup", from.join(".cargo/bin/cargo")).expect("link");
    symlink("../.cargo/bin", from.join(".cargo/again")).expect("link");
    let to = dir.join("job");
    fs::create_dir(&to).expect("dir");
    clone_tree(&from, &to).expect("clone");
    let link = to.join(".cargo/bin/cargo");
    assert_eq!(fs::read_link(&link).expect("link"), Path::new("rustup"));
    assert_eq!(fs::read_to_string(link).expect("read"), "rustup");

    for (n, target) in ["/etc/passwd", "../../../x", "bin/../../../x"]
        .iter()
        .enumerate()
    {
        let bad = from.join(".cargo/bad");
        symlink(target, &bad).expect("link");
        let to = dir.join(format!("bad{n}"));
        fs::create_dir(&to).expect("dir");
        let error = clone_tree(&from, &to).expect_err(target);
        assert_eq!(error.code, "machine.clone_link", "{target}");
        fs::remove_file(bad).expect("remove");
    }
}

#[cfg(unix)]
#[test]
fn a_job_cannot_exhaust_the_helper_with_deep_folders() {
    let (dir, caches) = setup("mc-deep");
    promote(&caches, &dir, Trust::Public, "o", "old");
    let home = dir.join("job");
    write(&home.join(CRATE), "new");
    let deep = "n=$(printf 'd/%.0s' $(seq 100)) && cd \"$TMPDIR\" && for i in 1 2 3 4 5 6 7 8 9 10; do mkdir -p $n && cd -P $n || exit 1; done";
    xqua_test_support::sh_with_tmpdir(deep, &home.join(".cargo/registry"));
    caches
        .promote(&Host::real(), Trust::Public, "o", &home, me(&dir))
        .expect_err("too deep");
    assert_eq!(
        found(&caches, &dir, Trust::Public, "o").as_deref(),
        Some("old")
    );
}

#[test]
fn forgotten_caches_are_not_used_and_then_deleted() {
    let (dir, caches) = setup("mc-forget");
    caches.forget("o").expect("there is none");
    caches.remove_forgotten().expect("there is none");
    for (trust, org) in [
        (Trust::Private, "o"),
        (Trust::Public, "o"),
        (Trust::Private, "p"),
    ] {
        promote(&caches, &dir, trust, org, "warm");
    }
    caches.forget("O").expect("forget");
    assert_eq!(found(&caches, &dir, Trust::Private, "o"), None);
    assert_eq!(found(&caches, &dir, Trust::Public, "o"), None);
    caches.remove_forgotten().expect("delete");
    assert!(!dir.join("caches/private/o").exists());
    assert!(!dir.join("caches/public/o").exists());
    let kept = found(&caches, &dir, Trust::Private, "p");
    assert_eq!(kept.as_deref(), Some("warm"));
    caches.forget("../p").expect_err("not a name");
}
