//! Workspace registration, checkout sharing, schema validation, and editing.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use xqua_cas::hash::argv_digest;
use xqua_git::RepoId;
use xqua_home::{Home, MapEnv};
use xqua_os::Host;
use xqua_workspace::Workspaces;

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

fn git(args: &[&str], cwd: &Path) {
    let output = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.com")
        .env("GIT_COMMITTER_NAME", "Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.com")
        .env("LC_ALL", "C")
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn init_repo(path: &Path, name: &str) {
    fs::create_dir_all(path).expect("repo dir");
    git(&["init", "-b", "main"], path);
    fs::write(path.join("README.md"), format!("{name}\n")).expect("readme");
    git(&["add", "."], path);
    git(&["commit", "-m", "init"], path);
}

fn base_document(required: &str, checks: &str) -> String {
    format!(
        "[workspace]\nschema = 1\nname = \"g\"\nmembers = []\n\n\
         [sessions]\nlanding = \"gated\"\n\n\
         [gates]\nrequired = {required}\n{checks}"
    )
}

#[test]
fn test_workspace_shared_repo() {
    let dir = scratch("shared");
    let home = open_home(&dir);
    let host = Host::real();
    let workspaces = Workspaces::new(&home, &host);
    let repo_a = dir.join("a");
    let repo_b = dir.join("b");
    init_repo(&repo_a, "a");
    init_repo(&repo_b, "b");

    workspaces
        .init(Some(&dir.join("w1")), Some("w1"))
        .expect("init w1");
    workspaces
        .init(Some(&dir.join("w2")), Some("w2"))
        .expect("init w2");
    let a1 = workspaces
        .add_member("w1", repo_a.to_str().unwrap(), Some("main"))
        .expect("w1 a");
    let b1 = workspaces
        .add_member("w1", repo_b.to_str().unwrap(), Some("main"))
        .expect("w1 b");
    let a2 = workspaces
        .add_member("w2", repo_a.to_str().unwrap(), Some("main"))
        .expect("w2 a");

    assert_eq!(a1.repo, a2.repo, "the same path resolves to one repo id");
    assert_ne!(a1.repo, b1.repo);
    assert_eq!(workspaces.load("w1").expect("w1").members.len(), 2);
    assert_eq!(workspaces.load("w2").expect("w2").members.len(), 1);

    let metas = workspaces.git().list_metas().expect("metas");
    assert_eq!(metas.len(), 2, "one meta per repository");
    assert!(
        home.path(format!("git/{}.git", a1.repo)).is_dir(),
        "one bare store for the shared repo"
    );
    let checkouts = workspaces.checkouts().list().expect("checkouts");
    assert_eq!(checkouts.len(), 2, "A and B, shared A registered once");
    assert_eq!(
        workspaces
            .checkouts()
            .for_repo(&RepoId::parse(a1.repo.clone()).expect("repo id"))
            .expect("shared")
            .len(),
        1,
        "one checkout record for the shared repo"
    );
}

/// The files in the registry with their content.
fn registrations(home: &Home) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files: Vec<_> = fs::read_dir(home.path("workspaces"))
        .into_iter()
        .flatten()
        .map(|entry| entry.expect("entry").path())
        .map(|path| (path.clone(), fs::read(path).expect("registration")))
        .collect();
    files.sort();
    files
}

#[test]
fn test_workspace_register_existing() {
    let dir = scratch("existing");
    let home = open_home(&dir);
    let host = Host::real();
    let workspaces = Workspaces::new(&home, &host);
    // The directories are not named after the workspace, and one name is invalid.
    let clone = dir.join("a clone");
    let other = dir.join("other");
    fs::create_dir_all(&clone).expect("clone");
    fs::create_dir_all(&other).expect("other");
    let register = |at: &Path, name| workspaces.register_existing(Some(at), name);
    assert!(register(&clone, None).expect("no file").is_none());

    let toml = clone.join("xqua.toml");
    let text = format!("# kept\n{}", base_document("[]", ""));
    fs::write(&toml, "[workspace]\nschema = 1\n").expect("write");
    let error = register(&clone, None).expect_err("an invalid file");
    assert_eq!(error.code, "workspace.invalid_schema");
    fs::write(&toml, &text).expect("write");
    let error = register(&clone, Some("x")).expect_err("another name");
    assert_eq!(error.code, "workspace.already_initialized");
    assert!(registrations(&home).is_empty());

    let workspace = register(&clone, None).expect("register").expect("file");
    assert_eq!(workspace.name, "g");
    let before = registrations(&home);
    assert_eq!(before.len(), 1);
    assert!(home.path("state/roots/workspace-g").exists());
    // Again, also with the name that the file has.
    register(&clone, None).expect("again");
    register(&clone, Some("g")).expect("again by name");

    fs::write(other.join("xqua.toml"), &text).expect("write");
    let error = register(&other, None).expect_err("the name is taken");
    assert_eq!(error.code, "workspace.name_conflict");
    fs::write(&toml, text.replace("\"g\"", "\"renamed\"")).expect("write");
    let error = register(&clone, None).expect_err("the directory is taken");
    assert_eq!(error.code, "workspace.root_conflict");
    fs::write(&toml, &text).expect("write");
    assert_eq!(registrations(&home), before);
    assert_eq!(fs::read_to_string(&toml).expect("read"), text);

    #[cfg(unix)]
    {
        let linked = dir.join("linked");
        fs::create_dir_all(&linked).expect("linked");
        std::os::unix::fs::symlink(&toml, linked.join("xqua.toml")).expect("symlink");
        let error = register(&linked, None).expect_err("a symlink");
        assert_eq!(error.code, "workspace.invalid_schema");
        assert!(error.message.contains("symlink"), "{}", error.message);
        assert_eq!(registrations(&home), before);
    }
}

#[test]
fn test_workspace_duplicate_name() {
    let dir = scratch("duplicate");
    let home = open_home(&dir);
    let host = Host::real();
    let workspaces = Workspaces::new(&home, &host);
    workspaces
        .init(Some(&dir.join("w1")), Some("w1"))
        .expect("init");
    let error = workspaces
        .registry()
        .register("w1", &dir.join("other"))
        .expect_err("a duplicate name must be refused");
    assert_eq!(error.code, "workspace.name_conflict");
    let error = workspaces
        .registry()
        .register("w2", &dir.join("w1"))
        .expect_err("a duplicate root must be refused");
    assert_eq!(error.code, "workspace.root_conflict");
}

#[test]
fn test_workspace_comment_preserved() {
    let dir = scratch("comment");
    let home = open_home(&dir);
    let host = Host::real();
    let workspaces = Workspaces::new(&home, &host);
    let repo = dir.join("repo");
    init_repo(&repo, "comment");
    let workspace = workspaces
        .init(Some(&dir.join("w")), Some("w"))
        .expect("init");
    let toml_path = workspace.root.join("xqua.toml");
    let mut text = fs::read_to_string(&toml_path).expect("read");
    text.push_str("\n# keep this comment\n");
    fs::write(&toml_path, &text).expect("write");
    workspaces
        .add_member("w", repo.to_str().unwrap(), Some("main"))
        .expect("add");
    let after = fs::read_to_string(&toml_path).expect("read back");
    assert!(
        after.contains("# keep this comment"),
        "comment lost: {after}"
    );
}

#[test]
fn test_workspace_reserved_tables() {
    let dir = scratch("reserved");
    let home = open_home(&dir);
    let host = Host::real();
    let workspaces = Workspaces::new(&home, &host);
    let repo = dir.join("repo");
    init_repo(&repo, "reserved");
    let workspace = workspaces
        .init(Some(&dir.join("w")), Some("w"))
        .expect("init");
    let toml_path = workspace.root.join("xqua.toml");
    let mut text = fs::read_to_string(&toml_path).expect("read");
    text.push_str("\n[toolchains]\nrust = \"1.97\"\n");
    fs::write(&toml_path, &text).expect("write");
    workspaces
        .add_member("w", repo.to_str().unwrap(), Some("main"))
        .expect("add");
    let after = fs::read_to_string(&toml_path).expect("read back");
    assert!(after.contains("[toolchains]"), "reserved table lost");
    workspaces.load("w").expect("reserved tables still parse");
}

#[test]
fn test_workspace_unknown_key() {
    let error = xqua_workspace::parse_toml(
        "[workspace]\nschema = 1\nname = \"g\"\nmembers = []\nbogus = 1\n",
    )
    .expect_err("unknown key refused");
    assert_eq!(error.code, "workspace.unknown_key");

    let error = xqua_workspace::parse_toml(
        "[nope]\nx = 1\n\n[workspace]\nschema = 1\nname = \"g\"\nmembers = []\n",
    )
    .expect_err("unknown table refused");
    assert_eq!(error.code, "workspace.unknown_table");
}

#[test]
fn test_workspace_gate_validation() {
    let valid = base_document(
        "[\"check\", \"test\"]",
        "[[gates.checks]]\nname = \"check\"\nargv = [\"true\", \"check\"]\n\
         [[gates.checks]]\nname = \"test\"\nargv = [\"true\", \"test\"]\n",
    );
    let parsed = xqua_workspace::parse_toml(&valid).expect("valid gates");
    assert_eq!(parsed.gates.len(), 2);
    assert_eq!(
        parsed.required,
        vec!["check".to_string(), "test".to_string()]
    );
    let check = parsed
        .gates
        .iter()
        .find(|gate| gate.name == "check")
        .unwrap();
    assert_eq!(
        check.argv_digest,
        argv_digest(&["true".to_string(), "check".to_string()])
    );

    let missing = base_document("[\"check\"]", "");
    let error = xqua_workspace::parse_toml(&missing).expect_err("missing check");
    assert_eq!(error.code, "workspace.gate_required_missing");

    let empty = base_document(
        "[\"check\"]",
        "[[gates.checks]]\nname = \"check\"\nargv = []\n",
    );
    let error = xqua_workspace::parse_toml(&empty).expect_err("empty argv");
    assert_eq!(error.code, "workspace.invalid_schema");

    let duplicate = base_document(
        "[]",
        "[[gates.checks]]\nname = \"check\"\nargv = [\"true\"]\n\
         [[gates.checks]]\nname = \"check\"\nargv = [\"true\"]\n",
    );
    let error = xqua_workspace::parse_toml(&duplicate).expect_err("duplicate gate");
    assert_eq!(error.code, "workspace.gate_duplicate");
}

#[test]
fn test_workspace_remove() {
    let dir = scratch("remove");
    let home = open_home(&dir);
    let host = Host::real();
    let workspaces = Workspaces::new(&home, &host);
    workspaces
        .init(Some(&dir.join("w")), Some("w"))
        .expect("init");
    let root_file = home.path("state/roots/workspace-w");
    assert!(root_file.exists(), "workspace init retains a CAS root");
    workspaces.remove("w").expect("remove");
    assert!(
        workspaces.registry().list().expect("list").is_empty(),
        "registration is gone"
    );
    assert!(!root_file.exists(), "workspace CAS root is released");
}

#[test]
fn test_workspace_members_required_and_validated() {
    let missing = "[workspace]\nschema = 1\nname = \"g\"\n\n[sessions]\nlanding = \"gated\"\n";
    let error = xqua_workspace::parse_toml(missing).expect_err("members is required");
    assert_eq!(error.code, "workspace.invalid_schema");

    let hostile_repo = "[workspace]\nschema = 1\nname = \"g\"\n\
         members = [{ repo = \"../../../../etc\", pin = \"main\" }]\n";
    let error = xqua_workspace::parse_toml(hostile_repo).expect_err("a path repo is refused");
    assert_eq!(error.code, "repo.bad_id");
    assert!(
        error.message.contains("xqua workspace add"),
        "{}",
        error.message
    );

    let repo = "0".repeat(32);
    let hostile_pin = format!(
        "[workspace]\nschema = 1\nname = \"g\"\n\
         members = [{{ repo = \"{repo}\", pin = \"--upload-pack=/bin/sh\" }}]\n"
    );
    let error = xqua_workspace::parse_toml(&hostile_pin).expect_err("an option pin is refused");
    assert_eq!(error.code, "git.bad_ref");
}

#[cfg(unix)]
#[test]
fn test_workspace_root_symlink_is_one_root() {
    use std::os::unix::fs::symlink;

    let dir = scratch("symlink");
    let home = open_home(&dir);
    let host = Host::real();
    let workspaces = Workspaces::new(&home, &host);
    let real = dir.join("real");
    fs::create_dir_all(&real).expect("real");
    workspaces
        .init(Some(&real), Some("w1"))
        .expect("init real root");
    let alias = dir.join("alias");
    symlink(&real, &alias).expect("symlink");
    let error = workspaces
        .registry()
        .register("w2", &alias)
        .expect_err("a symlink spelling is the same root");
    assert_eq!(error.code, "workspace.root_conflict");
}

#[test]
fn test_gate_network_and_sandbox() {
    use xqua_os::SandboxMode;

    let table = base_document(
        "[\"check\"]",
        "[[gates.checks]]\nname = \"check\"\nargv = [\"true\"]\nnetwork = true\nsandbox = \"require\"\n",
    );
    let parsed = xqua_workspace::parse_toml(&table).expect("table gate");
    let gate = &parsed.gates[0];
    assert!(gate.network);
    assert_eq!(gate.sandbox, SandboxMode::Require);

    let inline = base_document(
        "[]",
        "checks = [{ name = \"check\", argv = [\"true\"], network = false, sandbox = \"off\" }]\n",
    );
    let parsed = xqua_workspace::parse_toml(&inline).expect("inline gate");
    assert!(!parsed.gates[0].network);
    assert_eq!(parsed.gates[0].sandbox, SandboxMode::Off);

    let bad = base_document(
        "[]",
        "[[gates.checks]]\nname = \"check\"\nargv = [\"true\"]\nsandbox = \"maybe\"\n",
    );
    let error = xqua_workspace::parse_toml(&bad).expect_err("bad sandbox");
    assert_eq!(error.code, "workspace.invalid_schema");

    let bad_net = base_document(
        "[]",
        "[[gates.checks]]\nname = \"check\"\nargv = [\"true\"]\nnetwork = \"yes\"\n",
    );
    let error = xqua_workspace::parse_toml(&bad_net).expect_err("bad network");
    assert_eq!(error.code, "workspace.invalid_schema");
}
