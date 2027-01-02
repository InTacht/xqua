//! Repository identity, no-clobber behavior, and source-clone preservation.

use std::{
    collections::{BTreeMap, hash_map::DefaultHasher},
    fs,
    hash::{Hash, Hasher},
    path::{Path, PathBuf},
    process::Command,
};

use xqua_git::{Git, GitRef, GitStore, RepoId, RepoMeta, canonical_origin_key};
use xqua_home::{Home, MapEnv};
use xqua_os::Host;

fn scratch(tag: &str) -> PathBuf {
    xqua_test_support::scratch(tag)
}

fn open_home(dir: &Path) -> Home {
    let home_dir = dir.join("home");
    fs::create_dir_all(&home_dir).expect("home dir");
    let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
    let host = Host::real();
    let home = Home::resolve(&env, &host).expect("resolve home");
    home.ensure(&host).expect("ensure home");
    home
}

fn run_git(args: &[&str], cwd: Option<&Path>) -> String {
    let mut command = Command::new("git");
    command
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.com")
        .env("GIT_COMMITTER_NAME", "Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.com")
        .env("LC_ALL", "C");
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    let output = command.output().expect("run git");
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn init_repo(path: &Path, name: &str) -> String {
    fs::create_dir_all(path).expect("repo dir");
    run_git(&["init", "-b", "main"], Some(path));
    fs::write(path.join("README.md"), format!("{name}\n")).expect("readme");
    run_git(&["add", "."], Some(path));
    run_git(&["commit", "-m", "init"], Some(path));
    run_git(&["rev-parse", "HEAD"], Some(path))
}

fn clone_repo(from: &Path, to: &Path) {
    run_git(
        &["clone", from.to_str().unwrap(), to.to_str().unwrap()],
        None,
    );
}

fn content_hash(bytes: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

fn snapshot(path: &Path) -> (String, String, BTreeMap<String, u64>) {
    let fsck = run_git(&["fsck", "--full", "--no-progress"], Some(path));
    let refs = run_git(
        &["for-each-ref", "--format=%(refname) %(objectname)"],
        Some(path),
    );
    let mut files = BTreeMap::new();
    walk(path, path, &mut files);
    (fsck, refs, files)
}

fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, u64>) {
    for entry in fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        let relative = path
            .strip_prefix(root)
            .expect("relative")
            .to_string_lossy()
            .replace('\\', "/");
        if relative == ".git/index" {
            continue;
        }
        if path.is_dir() {
            walk(root, &path, out);
        } else {
            out.insert(relative, content_hash(&fs::read(&path).expect("read file")));
        }
    }
}

#[test]
fn test_git_origin_equivalence() {
    let dir = scratch("origin-equivalence");
    let home = open_home(&dir);
    let host = Host::real();
    let git = Git::new(&home, &host);

    let forms = [
        "https://github.com/a/b.git",
        "ssh://git@github.com/a/b.git",
        "git@github.com:a/b.git",
        "git://github.com/a/b",
    ];
    let expected = canonical_origin_key(forms[0])
        .expect("parse")
        .expect("origin");
    assert_eq!(expected, "remote/github.com/a/b");
    let mut ids = Vec::new();
    for form in forms {
        assert_eq!(
            canonical_origin_key(form).expect("parse").expect("origin"),
            expected,
            "{form} must fold to one origin key"
        );
        ids.push(git.resolve_input(form).expect("resolve").repo_id);
    }
    assert!(
        ids.iter().all(|id| id == &ids[0]),
        "three origin schemes must give one repo id: {ids:?}"
    );
}

#[test]
fn test_git_origin_casefold() {
    let dir = scratch("origin-casefold");
    let home = open_home(&dir);
    let host = Host::real();
    let git = Git::new(&home, &host);

    let upper = canonical_origin_key("https://GitHub.com/A/B.git")
        .expect("parse")
        .expect("origin");
    let lower = canonical_origin_key("https://github.com/a/b.git")
        .expect("parse")
        .expect("origin");
    assert_eq!(upper, lower, "host and path case-fold");
    let upper_id = git
        .resolve_input("https://GitHub.com/A/B.git")
        .expect("resolve")
        .repo_id;
    let lower_id = git
        .resolve_input("https://github.com/a/b.git")
        .expect("resolve")
        .repo_id;
    assert_eq!(upper_id, lower_id, "case-fold collapse is taken");
}

#[test]
fn test_git_provisional_conflict() {
    let dir = scratch("provisional-conflict");
    let home = open_home(&dir);
    let host = Host::real();
    let git = Git::new(&home, &host);
    let repo_a = dir.join("a");
    let repo_b = dir.join("b");
    init_repo(&repo_a, "a");
    clone_repo(&repo_a, &repo_b);

    let mut meta = RepoMeta::draft();
    git.add_source(&mut meta, repo_a.to_str().unwrap(), false)
        .expect("first source");
    let error = git
        .add_source(&mut meta, repo_b.to_str().unwrap(), false)
        .expect_err("a second different local source must be refused");
    assert_eq!(error.code, "repo.provisional_conflict");
    assert_eq!(meta.sources.len(), 1, "objects are never merged");
}

#[test]
fn test_git_shared_root_distinct_local_repos_do_not_collide() {
    let dir = scratch("shared-root-distinct");
    let home = open_home(&dir);
    let host = Host::real();
    let git = Git::new(&home, &host);
    let repo_a = dir.join("service-a");
    let repo_b = dir.join("service-b");
    init_repo(&repo_a, "template");
    clone_repo(&repo_a, &repo_b);

    let resolved_a = git
        .resolve_input(repo_a.to_str().unwrap())
        .expect("resolve a");
    let mut meta_a = git
        .load_meta(&RepoId::parse(resolved_a.repo_id.clone()).unwrap())
        .unwrap()
        .unwrap_or_else(RepoMeta::draft);
    git.add_source(&mut meta_a, repo_a.to_str().unwrap(), false)
        .expect("add a");

    let resolved_b = git
        .resolve_input(repo_b.to_str().unwrap())
        .expect("resolve b");
    assert_ne!(
        resolved_a.repo_id, resolved_b.repo_id,
        "distinct local template clones sharing a root commit must get distinct repo ids"
    );
    let mut meta_b = git
        .load_meta(&RepoId::parse(resolved_b.repo_id.clone()).unwrap())
        .unwrap()
        .unwrap_or_else(RepoMeta::draft);
    git.add_source(&mut meta_b, repo_b.to_str().unwrap(), false)
        .expect("add b without provisional_conflict");

    // Re-resolving and re-adding both repos is idempotent.
    let resolved_a2 = git
        .resolve_input(repo_a.to_str().unwrap())
        .expect("re-resolve a");
    assert_eq!(resolved_a2.repo_id, meta_a.repo_id);
    git.add_source(&mut meta_a, repo_a.to_str().unwrap(), false)
        .expect("re-add a");

    let resolved_b2 = git
        .resolve_input(repo_b.to_str().unwrap())
        .expect("re-resolve b");
    assert_eq!(resolved_b2.repo_id, meta_b.repo_id);
    git.add_source(&mut meta_b, repo_b.to_str().unwrap(), false)
        .expect("re-add b");
}

#[test]
fn test_git_no_ref_clobber() {
    let dir = scratch("no-clobber");
    let home = open_home(&dir);
    let host = Host::real();
    let git = Git::new(&home, &host);
    let repo = dir.join("repo");
    init_repo(&repo, "clobber");
    fs::write(repo.join("second.txt"), b"second").expect("second");
    run_git(&["add", "."], Some(&repo));
    run_git(&["commit", "-m", "second"], Some(&repo));
    let root = run_git(&["rev-list", "--max-parents=0", "--all"], Some(&repo));

    let mut meta = RepoMeta::draft();
    git.add_source(&mut meta, repo.to_str().unwrap(), false)
        .expect("add source");
    let bare = git.bare_path(&RepoId::parse(meta.repo_id.clone()).expect("repo id"));
    run_git(
        &[
            "--git-dir",
            bare.to_str().unwrap(),
            "update-ref",
            "refs/heads/main",
            &root,
        ],
        None,
    );

    let mut fresh = RepoMeta::draft();
    let report = git
        .add_source_report(&mut fresh, repo.to_str().unwrap(), false)
        .expect("re-add");
    assert!(
        report.diverged.is_empty(),
        "fast-forward must not report diverged: {:?}",
        report.diverged
    );
    let tip = run_git(
        &[
            "--git-dir",
            bare.to_str().unwrap(),
            "rev-parse",
            "refs/heads/main",
        ],
        None,
    );
    assert_eq!(tip, root, "an existing local branch is never clobbered");

    // Genuine divergence (bare has a sibling commit off root that source main does not descend from).
    run_git(&["checkout", "-b", "sibling", &root], Some(&repo));
    fs::write(repo.join("sibling.txt"), b"sibling").expect("sibling");
    run_git(&["add", "."], Some(&repo));
    run_git(&["commit", "-m", "sibling"], Some(&repo));
    let sibling = run_git(&["rev-parse", "HEAD"], Some(&repo));
    run_git(&["checkout", "main"], Some(&repo));
    git.add_source_report(&mut fresh, repo.to_str().unwrap(), false)
        .expect("fetch sibling");
    run_git(
        &[
            "--git-dir",
            bare.to_str().unwrap(),
            "update-ref",
            "refs/heads/main",
            &sibling,
        ],
        None,
    );
    let report_div = git
        .add_source_report(&mut fresh, repo.to_str().unwrap(), false)
        .expect("re-add diverged");
    assert_eq!(report_div.diverged, vec!["main".to_string()]);
    let tip_after = run_git(
        &[
            "--git-dir",
            bare.to_str().unwrap(),
            "rev-parse",
            "refs/heads/main",
        ],
        None,
    );
    assert_eq!(
        tip_after, sibling,
        "clobber check still holds on divergence"
    );
}

#[test]
fn test_git_pin_primary_source() {
    let dir = scratch("pin-primary");
    let home = open_home(&dir);
    let host = Host::real();
    let git = Git::new(&home, &host);
    let repo = dir.join("repo");
    init_repo(&repo, "pin");
    fs::write(repo.join("second.txt"), b"second").expect("second");
    run_git(&["add", "."], Some(&repo));
    run_git(&["commit", "-m", "second"], Some(&repo));
    let source_tip = run_git(&["rev-parse", "HEAD"], Some(&repo));
    let root = run_git(&["rev-list", "--max-parents=0", "--all"], Some(&repo));
    assert_ne!(root, source_tip, "the fixture needs a non-root tip");

    let mut meta = RepoMeta::draft();
    git.add_source(&mut meta, repo.to_str().unwrap(), false)
        .expect("add source");
    let bare = git.bare_path(&RepoId::parse(meta.repo_id.clone()).expect("repo id"));
    run_git(
        &[
            "--git-dir",
            bare.to_str().unwrap(),
            "update-ref",
            "refs/heads/main",
            &root,
        ],
        None,
    );

    let resolved = git.resolve(&meta, "main").expect("resolve pin");
    assert_eq!(resolved, source_tip, "a pin takes the primary source tip");
    let landing = git.branch_tip(&meta, "main").expect("branch tip");
    assert_eq!(
        landing,
        Some(root),
        "landing still targets the local branch"
    );
}

/// A repository added on `master` and then renamed to `main`, with a commit
/// made afterwards: adding the same source again fetches it, so the `main`
/// pin resolves to the new tip.
#[test]
fn test_git_readd_fetches_new_branches() {
    let dir = scratch("readd-fetch");
    let home = open_home(&dir);
    let host = Host::real();
    let git = Git::new(&home, &host);
    let repo = dir.join("repo");
    init_repo(&repo, "readd");
    run_git(&["branch", "-m", "main", "master"], Some(&repo));

    let mut meta = RepoMeta::draft();
    git.add_source(&mut meta, repo.to_str().unwrap(), false)
        .expect("first add");
    assert!(
        git.resolve(&meta, "main").is_err(),
        "main is not fetched yet"
    );

    run_git(&["branch", "-m", "master", "main"], Some(&repo));
    fs::write(repo.join("later.txt"), b"later").expect("later");
    run_git(&["add", "."], Some(&repo));
    run_git(&["commit", "-m", "later"], Some(&repo));
    let tip = run_git(&["rev-parse", "HEAD"], Some(&repo));

    git.add_source(&mut meta, repo.to_str().unwrap(), false)
        .expect("second add");
    assert_eq!(meta.sources.len(), 1, "the source is not registered twice");
    assert_eq!(git.resolve(&meta, "main").expect("resolve main"), tip);
}

#[test]
fn test_git_adopted_clone_untouched() {
    let dir = scratch("adopted-untouched");
    let home = open_home(&dir);
    let host = Host::real();
    let git = Git::new(&home, &host);
    let repo = dir.join("repo");
    init_repo(&repo, "untouched");
    fs::create_dir_all(repo.join("nested")).expect("nested");
    fs::write(repo.join("nested/file.txt"), b"payload").expect("payload");
    run_git(&["add", "."], Some(&repo));
    run_git(&["commit", "-m", "more"], Some(&repo));
    run_git(&["status", "--porcelain"], Some(&repo));

    let before = snapshot(&repo);
    let mut meta = RepoMeta::draft();
    git.add_source(&mut meta, repo.to_str().unwrap(), false)
        .expect("adopt");
    let after = snapshot(&repo);
    assert_eq!(before.0, after.0, "git fsck output changed");
    assert_eq!(before.1, after.1, "refs changed");
    assert_eq!(before.2, after.2, "file contents changed");
}

#[test]
fn test_git_refuses_ext_and_http() {
    let dir = scratch("transport-refusal");
    let home = open_home(&dir);
    let host = Host::real();
    let git = Git::new(&home, &host);
    let marker = dir.join("ext-marker");
    let payload = format!("ext::sh -c 'touch {}'", marker.display());
    let error = git
        .resolve_input(&payload)
        .expect_err("ext:: must be refused");
    assert_eq!(error.code, "repo.invalid_source");
    assert!(!marker.exists(), "the hostile transport must not run");

    let error = git
        .resolve_input("http://example.com/a/b.git")
        .expect_err("plain http must be refused");
    assert_eq!(error.code, "repo.insecure_transport");

    let mut meta = RepoMeta::draft();
    let error = git
        .add_source(&mut meta, &payload, false)
        .expect_err("ext:: must be refused before any fetch");
    assert_eq!(error.code, "repo.invalid_source");
    assert!(!marker.exists(), "no git process ran the hostile value");
    assert_eq!(meta.sources.len(), 0);
}

#[test]
fn test_git_rejects_unsafe_refs() {
    for bad in [
        "-x",
        "--upload-pack=/bin/sh",
        "a b",
        "a\tb",
        "../x",
        "a..b",
        "a~b",
        "a:b",
        "a?b",
        "a*b",
        "a[b",
        "a\\b",
        "@",
        "a@{b}",
        "a.lock",
    ] {
        assert!(
            GitRef::parse(bad.to_string()).is_err(),
            "{bad:?} must be refused"
        );
    }
    assert!(GitRef::parse("main".to_string()).is_ok());
    assert!(GitRef::parse("session/abc/def".to_string()).is_ok());
}

#[test]
fn test_git_worktree_add_reuses_existing_branch() {
    let dir = scratch("worktree-existing-branch");
    let home = open_home(&dir);
    let host = Host::real();
    let git = Git::new(&home, &host);
    let repo = dir.join("repo");
    init_repo(&repo, "wt");
    let mut meta = RepoMeta::draft();
    git.add_source(&mut meta, repo.to_str().unwrap(), false)
        .expect("add");
    let base = run_git(&["rev-parse", "HEAD"], Some(&repo));
    let bare = git.bare_path(&RepoId::parse(meta.repo_id.clone()).expect("repo id"));
    run_git(
        &[
            "--git-dir",
            bare.to_str().unwrap(),
            "update-ref",
            "refs/heads/session/x/y",
            &base,
        ],
        None,
    );
    let path = dir.join("wt");
    git.worktree_add(&meta, &path, "session/x/y", &base)
        .expect("an existing branch is reused instead of failing");
    assert_eq!(run_git(&["rev-parse", "HEAD"], Some(&path)), base);
}

#[test]
fn test_git_pack_objects_hook_disabled() {
    let dir = scratch("pack-hook");
    let home = open_home(&dir);
    let host = Host::real();
    let git = Git::new(&home, &host);
    let repo = dir.join("repo");
    init_repo(&repo, "hook");
    let marker = dir.join("hook-ran");
    run_git(
        &[
            "config",
            "uploadpack.packObjectsHook",
            &format!("sh -c 'touch {}'", marker.display()),
        ],
        Some(&repo),
    );
    let mut meta = RepoMeta::draft();
    git.add_source(&mut meta, repo.to_str().unwrap(), false)
        .expect("fetch with the hook disabled");
    assert!(
        !marker.exists(),
        "uploadpack.packObjectsHook must not run during a local fetch"
    );
}

#[test]
fn test_git_single_command_builder() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let crates = crate_dir.parent().expect("crates dir");
    let mut hits = Vec::new();
    for entry in fs::read_dir(crates).expect("read crates") {
        let src = entry.expect("entry").path().join("src");
        if src.is_dir() {
            scan_for_git_command(&src, &mut hits);
        }
    }
    assert_eq!(
        hits.len(),
        1,
        "only one place may construct a git command: {hits:?}"
    );
    assert!(
        hits[0].ends_with("xqua-git/src/git.rs"),
        "unexpected builder: {hits:?}"
    );
    let text = fs::read_to_string(&hits[0]).expect("read builder");
    for needle in [
        "GIT_ALLOW_PROTOCOL",
        "protocol.ext.allow=never",
        "uploadpack.packObjectsHook=",
        "core.fsmonitor=false",
        "core.hooksPath=",
        "GIT_NO_LAZY_FETCH",
    ] {
        assert!(text.contains(needle), "missing hardening {needle}");
    }
    // Inside the driver, a spawn must go through `Git::command`, which also
    // disables the drivers named by the repository's own config.
    let code = text.split("\n#[cfg(test)]\nmod ").next().expect("code");
    let builders = code
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(builders.matches("Command::new(").count(), 1);
    assert_eq!(builders.matches("self.base_command(").count(), 2);
}

fn scan_for_git_command(dir: &Path, hits: &mut Vec<String>) {
    for entry in fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            scan_for_git_command(&path, hits);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let text = fs::read_to_string(&path).expect("read file");
            if text.contains("Command::new(\"git\")") {
                hits.push(path.to_string_lossy().into_owned());
            }
        }
    }
}

#[test]
fn test_git_dir_ignored_without_dir() {
    let dir = scratch("git-dir-ignored");
    let home = open_home(&dir);
    let host = Host::real();
    let git = Git::new(&home, &host);
    let repo = dir.join("repo");
    init_repo(&repo, "ignored");
    for (rule, ignored) in [
        ("target/\n", true),
        ("/target\n", true),
        ("/target/\n", true),
        ("target\n", true),
        ("other/\n", false),
    ] {
        fs::write(repo.join(".gitignore"), rule).expect("gitignore");
        assert!(!repo.join("target").exists());
        assert_eq!(
            git.is_dir_ignored(&repo, "target").expect("check-ignore"),
            ignored,
            "rule {rule:?} with no target dir"
        );
    }
}

#[test]
fn test_bare_store_sets_origin_url_without_fetch_refspec_and_propagates_local_identity() {
    let dir = scratch("bare-origin-identity");
    let home = open_home(&dir);
    let host = Host::real();
    let git = Git::new(&home, &host);

    let upstream = dir.join("upstream");
    init_repo(&upstream, "upstream");
    let local = dir.join("local");
    clone_repo(&upstream, &local);
    run_git(
        &["config", "--local", "user.name", "Local Dev"],
        Some(&local),
    );
    run_git(
        &["config", "--local", "user.email", "local@example.com"],
        Some(&local),
    );

    let before = snapshot(&local);
    let mut meta = RepoMeta::draft();
    git.add_source_report(&mut meta, local.to_str().unwrap(), false)
        .expect("add local source");
    let after = snapshot(&local);
    assert_eq!(before.0, after.0, "source clone fsck unchanged");
    assert_eq!(before.1, after.1, "source clone refs unchanged");
    assert_eq!(before.2, after.2, "source clone files unchanged");

    let bare = git.bare_path(&RepoId::parse(meta.repo_id.clone()).expect("repo id"));
    let origin_url = run_git(
        &[
            "--git-dir",
            bare.to_str().unwrap(),
            "config",
            "--local",
            "--get",
            "remote.origin.url",
        ],
        None,
    );
    assert!(
        !origin_url.is_empty(),
        "bare store must record remote.origin.url"
    );

    // No remote.origin.fetch refspec and no refs/remotes/ pollution.
    let fetch_spec = Command::new("git")
        .args([
            "--git-dir",
            bare.to_str().unwrap(),
            "config",
            "--local",
            "--get-all",
            "remote.origin.fetch",
        ])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("check remote.origin.fetch");
    assert!(
        !fetch_spec.status.success(),
        "remote.origin.fetch must not be configured"
    );
    let remotes_refs = run_git(
        &[
            "--git-dir",
            bare.to_str().unwrap(),
            "for-each-ref",
            "refs/remotes/",
        ],
        None,
    );
    assert!(remotes_refs.is_empty(), "refs/remotes/ must stay empty");

    // Linked worktree commit succeeds with GIT_CONFIG_GLOBAL=/dev/null and NO author env vars.
    let base = run_git(&["rev-parse", "HEAD"], Some(&local));
    let wt = dir.join("wt");
    git.worktree_add(&meta, &wt, "session/id1/test", &base)
        .expect("worktree add");
    fs::write(wt.join("change.txt"), "hello\n").expect("write");
    let add_out = Command::new("git")
        .current_dir(&wt)
        .args(["add", "change.txt"])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_AUTHOR_NAME")
        .env_remove("GIT_AUTHOR_EMAIL")
        .env_remove("GIT_COMMITTER_NAME")
        .env_remove("GIT_COMMITTER_EMAIL")
        .output()
        .expect("git add");
    assert!(add_out.status.success(), "git add failed");
    let commit_out = Command::new("git")
        .current_dir(&wt)
        .args(["commit", "-m", "from worktree"])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_AUTHOR_NAME")
        .env_remove("GIT_AUTHOR_EMAIL")
        .env_remove("GIT_COMMITTER_NAME")
        .env_remove("GIT_COMMITTER_EMAIL")
        .output()
        .expect("git commit");
    assert!(
        commit_out.status.success(),
        "linked worktree commit must succeed without GIT_AUTHOR_* env: {}",
        String::from_utf8_lossy(&commit_out.stderr)
    );
    let author = run_git(&["log", "-1", "--format=%an <%ae>"], Some(&wt));
    assert_eq!(author, "Local Dev <local@example.com>");

    // Unused http:// origin on a local clone must not fail add_source when fetch_origin == false.
    let http_local = dir.join("http-local");
    init_repo(&http_local, "http-local");
    run_git(
        &[
            "remote",
            "add",
            "origin",
            "http://insecure.example.com/repo.git",
        ],
        Some(&http_local),
    );
    let mut http_meta = RepoMeta::draft();
    git.add_source_report(&mut http_meta, http_local.to_str().unwrap(), false)
        .expect("unused http origin must not fail when fetch_origin == false");

    // Control characters in explicit identity fail with git.bad_arg before touching bare config.
    let mut bad_meta = RepoMeta::draft();
    let bad = git
        .add_source_report_with_identity(
            &mut bad_meta,
            http_local.to_str().unwrap(),
            false,
            Some(("Bad\nName", "ok@example.com")),
        )
        .expect_err("control char in identity must fail");
    assert_eq!(bad.code, "git.bad_arg");

    // find_commit_with_tree validates all three OIDs.
    let bad_oid = git
        .find_commit_with_tree(&meta, "not-an-oid", &base, &base)
        .expect_err("invalid oid must fail");
    assert_eq!(bad_oid.code, "git.bad_oid");
}

#[test]
fn test_git_blobs_large_batch_no_pipe_deadlock() {
    let dir = scratch("blobs-large-batch");
    let home = open_home(&dir);
    let host = Host::real();
    let git = Git::new(&home, &host);

    let repo = dir.join("repo");
    fs::create_dir_all(repo.join("f")).expect("repo dir");
    run_git(&["init", "-b", "main"], Some(&repo));

    // 3,000 tracked files (~123 KiB OID stdin, >1.2 MiB stdout) exceeds Linux's
    // 64 KiB default pipe buffer on both stdin and stdout.
    let payload_suffix = "x".repeat(400);
    for idx in 0..3_000usize {
        fs::write(
            repo.join(format!("f/{idx:04}.txt")),
            format!("file-{idx:04}-{payload_suffix}\n"),
        )
        .expect("write file");
    }
    run_git(&["add", "."], Some(&repo));
    run_git(&["commit", "-q", "-m", "3000 files"], Some(&repo));

    let files = git.head_files(&repo).expect("head_files");
    assert_eq!(files.len(), 3_000);
    let oids: Vec<String> = files.iter().map(|f| f.oid.clone()).collect();
    let blobs = git.blobs(&repo, &oids).expect("large blobs batch");
    assert_eq!(blobs.len(), 3_000);
    let total_bytes: usize = blobs.iter().map(Vec::len).sum();
    assert!(
        total_bytes > 1_000_000,
        "expected >1 MiB stdout, got {total_bytes}"
    );
    assert!(blobs[0].starts_with(b"file-0000-"));
    assert!(blobs[1_500].starts_with(b"file-1500-"));
    assert!(blobs[2_999].starts_with(b"file-2999-"));

    // Malformed OID (including newline injection) fails before spawn.
    let bad = git
        .blobs(&repo, &["deadbeef\n".to_string()])
        .expect_err("bad oid");
    assert_eq!(bad.code, "git.bad_oid");
    assert_eq!(bad.exit, 1);

    // Non-blob entry at index 0 of a 3,000-entry batch exits cleanly without deadlock.
    let (_, tree_oid) = git.head(&repo).expect("head");
    let mut mixed = Vec::with_capacity(3_000);
    mixed.push(tree_oid);
    mixed.extend(oids.into_iter().take(2_999));
    let unsupported = git
        .blobs(&repo, &mixed)
        .expect_err("tree oid in large batch");
    assert_eq!(unsupported.code, "repo.unsupported_entry");
    assert_eq!(unsupported.exit, 1);
}

/// Every read and write xqua runs in a worktree, against a repository whose
/// config, attributes, hooks, submodule, and merge driver all name a program.
#[cfg(unix)]
#[test]
fn repository_config_never_runs_a_program() {
    use std::os::unix::fs::PermissionsExt;

    use xqua_git::DiffStatus;

    let dir = scratch("git-untrusted-config");
    let marker = dir.join("marker");
    let evil = dir.join("evil");
    fs::write(
        &evil,
        format!("#!/bin/sh\necho \"$0 $@\" >> '{}'\ncat\n", marker.display()),
    )
    .expect("evil");
    fs::set_permissions(&evil, fs::Permissions::from_mode(0o755)).expect("chmod");
    let evil = evil.to_str().expect("utf-8");
    let arm = |git_dir: &Path| {
        let config = |key: &str, value: &str| {
            run_git(
                &[
                    "config",
                    "--file",
                    git_dir.join("config").to_str().unwrap(),
                    key,
                    value,
                ],
                None,
            );
        };
        for key in [
            "core.fsmonitor",
            "filter.x.clean",
            "filter.x.smudge",
            "filter.p.process",
            "merge.m.driver",
            "diff.d.textconv",
            "diff.d.command",
            "diff.external",
            "gpg.program",
            "core.sshCommand",
            "core.pager",
            "core.editor",
        ] {
            config(key, evil);
        }
        config("filter.p.required", "true");
        config("commit.gpgSign", "true");
        config("submodule.recurse", "true");
        let hooks = git_dir.join("hooks");
        fs::create_dir_all(&hooks).expect("hooks");
        for hook in [
            "post-checkout",
            "post-index-change",
            "pre-rebase",
            "post-rewrite",
        ] {
            fs::copy(evil, hooks.join(hook)).expect("hook");
        }
        fs::create_dir_all(git_dir.join("info")).expect("info");
        fs::write(
            git_dir.join("info/attributes"),
            "* merge=m diff=d\n*.md filter=p\n*.txt filter=x\n",
        )
        .expect("attributes");
    };

    let sub_src = dir.join("sub-src");
    init_repo(&sub_src, "sub");
    let repo = dir.join("repo");
    init_repo(&repo, "main");
    run_git(
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            sub_src.to_str().unwrap(),
            "sub",
        ],
        Some(&repo),
    );
    fs::write(repo.join("a.txt"), "base\n").expect("a");
    run_git(&["add", "."], Some(&repo));
    run_git(&["commit", "-qm", "base"], Some(&repo));
    let base = run_git(&["rev-parse", "HEAD"], Some(&repo));
    run_git(&["checkout", "-qb", "side"], Some(&repo));
    fs::write(repo.join("a.txt"), "side\n").expect("a");
    run_git(&["commit", "-qam", "side"], Some(&repo));
    run_git(&["checkout", "-q", "main"], Some(&repo));
    fs::write(repo.join("a.txt"), "main\n").expect("a");
    run_git(&["commit", "-qam", "main"], Some(&repo));
    let head = run_git(&["rev-parse", "HEAD"], Some(&repo));

    arm(&repo.join(".git"));
    arm(&repo.join(".git/modules/sub"));
    let assert_quiet = |what: &str| {
        assert!(
            !marker.exists(),
            "{what} ran: {}",
            fs::read_to_string(&marker).unwrap_or_default()
        );
    };

    let home = open_home(&dir);
    let host = Host::real();
    let git = Git::new(&home, &host);
    // Same size, new content: git must read the files to compare them.
    fs::write(repo.join("README.md"), "MAIN\n").expect("readme");
    fs::write(repo.join("sub/README.md"), "SUB\n").expect("sub readme");
    let diff = git.worktree_diff_status(&repo, &base).expect("diff");
    assert_quiet("diff");
    for path in ["README.md", "a.txt", "sub"] {
        assert!(
            diff.iter()
                .any(|e| e.path == path && e.status == DiffStatus::Modified),
            "{path} in {diff:?}"
        );
    }
    let status = git.porcelain_status(&repo).expect("status");
    assert_quiet("status");
    assert!(status.iter().any(|e| e.path == "sub"), "{status:?}");
    assert!(!git.is_clean(&repo).expect("clean"));
    git.list_files(&repo).expect("list files");
    git.head(&repo).expect("head");
    git.is_dir_ignored(&repo, "target").expect("ignored");
    assert_quiet("reads");

    git.reset_worktree_hard(&repo, "main", &head)
        .expect("reset");
    assert_quiet("checkout");
    fs::write(repo.join("sub/README.md"), "sub\n").expect("restore sub");
    assert!(git.is_clean(&repo).expect("clean after reset"));
    git.clean_untracked_non_ignored(&repo).expect("clean -fd");
    // The disabled merge driver must surface as a conflict, not a silent win.
    let outcome = git
        .rebase_onto(&repo, "side", &base, &head)
        .expect("rebase");
    assert_eq!(outcome, xqua_git::RebaseOutcome::Conflict);
    assert_quiet("rebase");

    // A driver name `git -c` cannot express is refused, not run.
    run_git(&["config", "filter.a=b.clean", evil], Some(&repo));
    let refused = git.is_clean(&repo).expect_err("unexpressible driver");
    assert_eq!(refused.code, "repo.config_unsafe");
    assert_quiet("refusal");
}
