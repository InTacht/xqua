//! Integration tests for Ed25519 signed approvals (`xqua key`, `[gates.signing]`),
//! Option A v2 backward compatibility, and structured `EvidenceBody.proof` summaries.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::{Value, json};
use xqua_cas::{
    canonical_json,
    hash::{evidence_id, hex_encode},
};
use xqua_home::{Env, Home};
use xqua_os::Host;
use xqua_record::{Actor, CommandSpec, EvidenceBody, EvidenceLog, KeyStore, Subject};

struct TestHomeEnv(PathBuf);

impl Env for TestHomeEnv {
    fn var(&self, name: &str) -> Option<String> {
        if name == "XQUA_HOME" {
            Some(self.0.to_string_lossy().into_owned())
        } else {
            None
        }
    }

    fn temp_dir(&self) -> PathBuf {
        std::env::temp_dir()
    }
}

fn open_test_home(path: &Path, host: &Host<'_>) -> Home {
    let home = Home::resolve(&TestHomeEnv(path.to_path_buf()), host).expect("resolve home");
    home.ensure(host).expect("ensure home");
    home
}

const BIN: &str = env!("CARGO_BIN_EXE_xqua");

fn command(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("XQUA_IN_ACTION")
        .env_remove("XQUA_ACTION_KEY")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTC")
        .env_remove("RUSTDOC")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_TARGET_TMPDIR")
        .env_remove("CARGO_BUILD_JOBS")
        .env_remove("XQUA_TEST_HOOKS")
        .env_remove("XQUA_TEST_WAL_FAIL")
        .env_remove("XQUA_TEST_DEV_KILL_AFTER");
    cmd
}

fn xqua(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    command(home, cwd).args(args).output().expect("run xqua")
}

fn envelope(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn ok_json(home: &Path, cwd: &Path, args: &[&str]) -> Value {
    let out = xqua(home, cwd, args);
    assert_eq!(
        out.status.code(),
        Some(0),
        "xqua {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    envelope(&out)
}

fn err_code(out: &Output) -> String {
    envelope(out)["error"]["code"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

fn write(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, text).expect("write");
}

fn git(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_AUTHOR_NAME", "SignTester")
        .env("GIT_AUTHOR_EMAIL", "sign@example.com")
        .env("GIT_COMMITTER_NAME", "SignTester")
        .env("GIT_COMMITTER_EMAIL", "sign@example.com")
        .env("LC_ALL", "C")
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn git_dir(bare: &Path, args: &[&str]) -> String {
    let mut full = vec!["--git-dir", bare.to_str().expect("utf8")];
    full.extend_from_slice(args);
    let out = Command::new("git")
        .args(&full)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("LC_ALL", "C")
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {full:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn commit_all(cwd: &Path, message: &str) -> String {
    git(cwd, &["add", "-A"]);
    git(cwd, &["commit", "-q", "-m", message]);
    git(cwd, &["rev-parse", "HEAD"])
}

fn fresh_home(root: &Path) -> PathBuf {
    let home = root.join("home");
    fs::create_dir_all(&home).expect("home");
    fs::write(home.join("config.toml"), "[daemon]\nenabled = false\n").expect("config");
    home
}

fn init_workspace(home: &Path, root: &Path, files: &[(&str, &str)]) -> (PathBuf, String) {
    let repo = root.join("repo");
    let workspace = root.join("ws");
    fs::create_dir_all(&repo).expect("repo");
    fs::create_dir_all(&workspace).expect("workspace");
    git(&repo, &["init", "-q", "-b", "main"]);
    for (rel, body) in files {
        write(&repo.join(rel), body);
    }
    commit_all(&repo, "init");

    ok_json(
        home,
        &workspace,
        &[
            "workspace",
            "init",
            workspace.to_str().expect("utf8"),
            "--name",
            "w",
            "--json",
        ],
    );
    ok_json(
        home,
        &workspace,
        &[
            "workspace",
            "add",
            repo.to_str().expect("utf8"),
            "--pin",
            "main",
            "--json",
        ],
    );
    let written = fs::read_to_string(workspace.join("xqua.toml")).expect("toml");
    let repo_id = written
        .split("repo = \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("member repo id")
        .to_string();
    (workspace, repo_id)
}

fn new_work_session(home: &Path, workspace: &Path, slug: &str) -> (String, PathBuf) {
    let created = ok_json(
        home,
        workspace,
        &[
            "session",
            "new",
            "--kind",
            "work",
            "--workspace",
            "w",
            "--slug",
            slug,
            "--json",
        ],
    );
    let id = created["data"]["id"].as_str().expect("id").to_string();
    let wt = PathBuf::from(
        created["data"]["repos"][0]["worktree"]
            .as_str()
            .expect("worktree"),
    );
    ok_json(home, &wt, &["session", "open", &id, "--json"]);
    (id, wt)
}

fn run_check_gate(home: &Path, work_id: &str, worktree: &Path) -> String {
    let out = xqua(
        home,
        worktree,
        &["run", "--in", work_id, "--gate", "check", "--", "true"],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "gate run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let listed = ok_json(
        home,
        worktree,
        &[
            "evidence",
            "ls",
            "--session",
            work_id,
            "--kind",
            "gate",
            "--json",
        ],
    );
    listed["data"]["records"]
        .as_array()
        .expect("records")
        .last()
        .and_then(|row| row["id"].as_str())
        .expect("gate id")
        .to_string()
}

fn new_review_session(home: &Path, workspace: &Path, worktree: &Path, slug: &str) -> String {
    let head = git(worktree, &["rev-parse", "HEAD"]);
    let rev = ok_json(
        home,
        workspace,
        &[
            "session",
            "new",
            "--kind",
            "review",
            "--workspace",
            "w",
            "--slug",
            slug,
            "--base",
            &format!("commit:{head}"),
            "--json",
        ],
    );
    rev["data"]["id"].as_str().expect("review id").to_string()
}

#[test]
fn test_key_cli_lifecycle_permissions_symlinks_and_corrupt() {
    let root = xqua_test_support::scratch("key-cli-lifecycle");
    let home = fresh_home(&root);

    // Pre-existing home without keys/ lists empty and reports key.not_found on show.
    ok_json(&home, &root, &["doctor", "--json"]);
    if home.join("keys").exists() {
        fs::remove_dir_all(home.join("keys")).unwrap();
    }
    assert!(!home.join("keys").exists());
    let empty_ls = ok_json(&home, &root, &["key", "ls", "--json"]);
    assert_eq!(empty_ls["data"]["keys"], json!([]));
    let missing_id = "0123456789abcdef";
    let missing_show = xqua(&home, &root, &["key", "show", missing_id, "--json"]);
    assert_eq!(missing_show.status.code(), Some(2));
    assert_eq!(err_code(&missing_show), "key.not_found");

    // keygen creates 0700 keys/ and 0600 <id>.key with 32 raw bytes.
    let generated = ok_json(&home, &root, &["key", "keygen", "--json"]);
    let key_id = generated["data"]["id"].as_str().expect("id").to_string();
    let public_hex = generated["data"]["public"]
        .as_str()
        .expect("public")
        .to_string();
    let key_path = PathBuf::from(generated["data"]["path"].as_str().expect("path"));
    assert_eq!(key_id.len(), 16);
    assert_eq!(public_hex.len(), 64);
    assert!(key_path.exists());

    let raw_seed = fs::read(&key_path).expect("read seed");
    assert_eq!(raw_seed.len(), 32);
    let seed_hex = hex_encode(&raw_seed);

    // ls & show (JSON and human) and events never expose the private seed bytes.
    let ls_json = ok_json(&home, &root, &["key", "ls", "--json"]);
    assert_eq!(ls_json["data"]["keys"].as_array().unwrap().len(), 1);
    assert_eq!(ls_json["data"]["keys"][0]["id"], key_id);
    assert_eq!(ls_json["data"]["keys"][0]["public"], public_hex);
    let show_json = ok_json(&home, &root, &["key", "show", &key_id, "--json"]);
    assert_eq!(show_json["data"]["id"], key_id);
    assert_eq!(show_json["data"]["public"], public_hex);

    let show_human = xqua(&home, &root, &["key", "show", &key_id]);
    assert!(show_human.status.success());
    let events_json = ok_json(&home, &root, &["events", "--json"]);
    for haystack in [
        serde_json::to_string(&generated).unwrap(),
        serde_json::to_string(&ls_json).unwrap(),
        serde_json::to_string(&show_json).unwrap(),
        String::from_utf8_lossy(&show_human.stdout).into_owned(),
        serde_json::to_string(&events_json).unwrap(),
    ] {
        assert!(
            !haystack.contains(&seed_hex),
            "private seed leaked in output: {haystack}"
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir_mode = fs::metadata(home.join("keys"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let file_mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);

        // 0644 key file -> key.insecure_perms (exit 4).
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        let bad_file = xqua(&home, &root, &["key", "show", &key_id, "--json"]);
        assert_eq!(bad_file.status.code(), Some(4));
        assert_eq!(err_code(&bad_file), "key.insecure_perms");
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

        // 0755 keys/ dir -> key.insecure_perms (exit 4).
        fs::set_permissions(home.join("keys"), fs::Permissions::from_mode(0o755)).unwrap();
        let bad_dir = xqua(&home, &root, &["key", "ls", "--json"]);
        assert_eq!(bad_dir.status.code(), Some(4));
        assert_eq!(err_code(&bad_dir), "key.insecure_perms");
        fs::set_permissions(home.join("keys"), fs::Permissions::from_mode(0o700)).unwrap();

        // Symlinked key file -> key.insecure_perms (exit 4).
        let target_key = root.join("real.key");
        fs::copy(&key_path, &target_key).unwrap();
        fs::set_permissions(&target_key, fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(&key_path).unwrap();
        symlink(&target_key, &key_path).unwrap();
        let sym_file = xqua(&home, &root, &["key", "show", &key_id, "--json"]);
        assert_eq!(sym_file.status.code(), Some(4));
        assert_eq!(err_code(&sym_file), "key.insecure_perms");
        fs::remove_file(&key_path).unwrap();

        // Corrupt key (wrong length) -> key.corrupt (exit 4).
        fs::write(&key_path, b"too-short").unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        let corrupt = xqua(&home, &root, &["key", "show", &key_id, "--json"]);
        assert_eq!(corrupt.status.code(), Some(4));
        assert_eq!(err_code(&corrupt), "key.corrupt");
        fs::remove_file(&key_path).unwrap();

        // Symlinked keys/ (existing target and dangling) -> key.insecure_perms (exit 4).
        fs::remove_dir_all(home.join("keys")).unwrap();
        let real_keys = root.join("real-keys");
        fs::create_dir_all(&real_keys).unwrap();
        fs::set_permissions(&real_keys, fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&real_keys, home.join("keys")).unwrap();
        for cmd in [
            &["key", "keygen", "--json"][..],
            &["key", "ls", "--json"][..],
            &["key", "show", &key_id, "--json"][..],
        ] {
            let res = xqua(&home, &root, cmd);
            assert_eq!(res.status.code(), Some(4), "cmd {cmd:?}");
            assert_eq!(err_code(&res), "key.insecure_perms");
        }
        fs::remove_file(home.join("keys")).unwrap();

        symlink(root.join("nonexistent-keys"), home.join("keys")).unwrap();
        let dangling = xqua(&home, &root, &["key", "ls", "--json"]);
        assert_eq!(dangling.status.code(), Some(4));
        assert_eq!(err_code(&dangling), "key.insecure_perms");
        fs::remove_file(home.join("keys")).unwrap();
    }
}

#[test]
fn test_option_a_v2_legacy_adoption_and_backward_compat() {
    let root = xqua_test_support::scratch("option-a-legacy-v2");
    let home = fresh_home(&root);
    let (workspace, repo_id) = init_workspace(&home, &root, &[("README.md", "v1\n")]);

    // Legacy xqua.toml without [gates.signing].
    write(
        &workspace.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"w\"\n\
             members = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [sessions]\nlanding = \"gated\"\n\n\
             [gates]\nrequired = [\"check\"]\n\
             [[gates.checks]]\nname = \"check\"\nargv = [\"true\"]\n"
        ),
    );

    // Pre-existing v2 home without keys/, plus legacy EvidenceBody JSON without "proof".
    let legacy_only_home = fresh_home(&root.join("legacy-only"));
    write(&legacy_only_home.join("version"), "2\n");
    let legacy_body = EvidenceBody {
        v: 1,
        kind: "action".to_string(),
        actor: Actor {
            user: "legacy".to_string(),
            session: "cli".to_string(),
            role: "user".to_string(),
            tool: "xqua".to_string(),
        },
        subject: Subject::default(),
        command: CommandSpec {
            tool: "true".to_string(),
            argv: vec!["true".to_string()],
            cwd: ".".to_string(),
        },
        inputs: json!({}),
        outputs: json!([]),
        exit: 0,
        started_at: 1000,
        ended_at: 1001,
        body: json!({"legacy": true}),
        proof: None,
    };
    let legacy_canon = canonical_json(&legacy_body).unwrap();
    assert!(!String::from_utf8_lossy(&legacy_canon).contains("\"proof\""));
    let expected_legacy_id = evidence_id(&legacy_canon);
    let stored_legacy = json!({
        "id": expected_legacy_id,
        "seq": 1,
        "prev": "0",
        "v": legacy_body.v,
        "kind": legacy_body.kind,
        "actor": legacy_body.actor,
        "subject": legacy_body.subject,
        "command": legacy_body.command,
        "inputs": legacy_body.inputs,
        "outputs": legacy_body.outputs,
        "exit": legacy_body.exit,
        "started_at": legacy_body.started_at,
        "ended_at": legacy_body.ended_at,
        "body": legacy_body.body,
    });
    fs::create_dir_all(legacy_only_home.join("evidence/records")).unwrap();
    fs::write(
        legacy_only_home.join(format!("evidence/records/{expected_legacy_id}.json")),
        serde_json::to_vec(&stored_legacy).unwrap(),
    )
    .unwrap();
    fs::write(
        legacy_only_home.join("evidence/log.ndjson"),
        format!("1 0 {expected_legacy_id}\n"),
    )
    .unwrap();

    // Verify legacy record and verify absence of keys/ works seamlessly.
    let verified = ok_json(
        &legacy_only_home,
        &workspace,
        &["evidence", "verify", "--json"],
    );
    assert_eq!(verified["data"]["ok"], true);
    assert_eq!(verified["data"]["signatures_verified"], 0);
    let shown = ok_json(
        &legacy_only_home,
        &workspace,
        &["evidence", "show", &expected_legacy_id, "--json"],
    );
    assert!(shown["data"]["body"].get("proof").is_none());

    // Simulate pre-existing v2 home without keys/ for full session lifecycle.
    ok_json(&home, &workspace, &["doctor", "--json"]);
    if home.join("keys").exists() {
        fs::remove_dir_all(home.join("keys")).unwrap();
    }
    assert!(!home.join("keys").exists());

    // Create work session; legacy render_record omits signing_required and trusted_keys.
    let (work_id, worktree) = new_work_session(&home, &workspace, "legacy-work");
    let session_toml =
        fs::read_to_string(home.join("sessions").join(&work_id).join("session.toml")).unwrap();
    assert!(!session_toml.contains("signing_required"));
    assert!(!session_toml.contains("trusted_keys"));

    let status = ok_json(&home, &worktree, &["session", "status", &work_id, "--json"]);
    assert_eq!(status["data"]["record"]["signing_required"], false);
    assert_eq!(status["data"]["record"]["trusted_keys"], json!([]));

    write(&worktree.join("README.md"), "v2\n");
    commit_all(&worktree, "legacy edit");
    let gate_id = run_check_gate(&home, &work_id, &worktree);
    let rev_id = new_review_session(&home, &workspace, &worktree, "legacy-rev");
    ok_json(
        &home,
        &workspace,
        &[
            "evidence",
            "approve",
            &gate_id,
            "--session",
            &rev_id,
            "--json",
        ],
    );
    ok_json(&home, &worktree, &["session", "gate", &work_id, "--json"]);
    ok_json(&home, &worktree, &["session", "land", &work_id, "--json"]);
}

#[test]
fn test_signed_approval_lifecycle_high_risk_and_tampering() {
    let root = xqua_test_support::scratch("signed-lifecycle");
    let home = fresh_home(&root);
    let (workspace, repo_id) = init_workspace(
        &home,
        &root,
        &[("README.md", "init\n"), ("critical/policy.txt", "v1\n")],
    );

    let k1 = ok_json(&home, &root, &["key", "keygen", "--json"]);
    let k2 = ok_json(&home, &root, &["key", "keygen", "--json"]);
    let k3 = ok_json(&home, &root, &["key", "keygen", "--json"]);
    let (k1_id, k1_pub) = (
        k1["data"]["id"].as_str().unwrap().to_string(),
        k1["data"]["public"].as_str().unwrap().to_string(),
    );
    let (k2_id, k2_pub) = (
        k2["data"]["id"].as_str().unwrap().to_string(),
        k2["data"]["public"].as_str().unwrap().to_string(),
    );
    let k3_id = k3["data"]["id"].as_str().unwrap().to_string();

    let toml_two_keys = format!(
        "[workspace]\nschema = 1\nname = \"w\"\n\
         members = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
         [sessions]\nlanding = \"gated\"\n\n\
         [scope]\nhigh_risk = [\"critical/**\"]\n\n\
         [gates]\nrequired = [\"check\"]\n\
         [[gates.checks]]\nname = \"check\"\nargv = [\"true\"]\n\n\
         [gates.signing]\nrequired = true\n\
         [[gates.signing.trusted_keys]]\nid = \"{k1_id}\"\npublic = \"{k1_pub}\"\nlabel = \"primary\"\n\
         [[gates.signing.trusted_keys]]\nid = \"{k2_id}\"\npublic = \"{k2_pub}\"\nlabel = \"backup\"\n"
    );
    write(&workspace.join("xqua.toml"), &toml_two_keys);

    // 1. Standard signed approval lifecycle: unsigned -> missing, untrusted -> untrusted, k1 -> gate+land ok.
    let (w1, wt1) = new_work_session(&home, &workspace, "w1");
    let st1 = ok_json(&home, &wt1, &["session", "status", &w1, "--json"]);
    assert_eq!(st1["data"]["record"]["signing_required"], true);
    assert_eq!(
        st1["data"]["record"]["trusted_keys"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    write(&wt1.join("README.md"), "w1\n");
    commit_all(&wt1, "w1 edit");
    let g1 = run_check_gate(&home, &w1, &wt1);

    let r_unsigned = new_review_session(&home, &workspace, &wt1, "r-unsigned");
    ok_json(
        &home,
        &workspace,
        &[
            "evidence",
            "approve",
            &g1,
            "--session",
            &r_unsigned,
            "--json",
        ],
    );
    let ver0 = ok_json(&home, &workspace, &["evidence", "verify", "--json"]);
    assert_eq!(ver0["data"]["signatures_verified"], 0);
    let gate_missing = xqua(&home, &wt1, &["session", "gate", &w1, "--json"]);
    assert_eq!(gate_missing.status.code(), Some(4));
    assert_eq!(err_code(&gate_missing), "record.signature_missing");

    let r_untrusted = new_review_session(&home, &workspace, &wt1, "r-untrusted");
    ok_json(
        &home,
        &workspace,
        &[
            "evidence",
            "approve",
            &g1,
            "--session",
            &r_untrusted,
            "--sign-key",
            &k3_id,
            "--json",
        ],
    );
    let ver1 = ok_json(&home, &workspace, &["evidence", "verify", "--json"]);
    assert_eq!(ver1["data"]["signatures_verified"], 1);
    let gate_untrusted = xqua(&home, &wt1, &["session", "gate", &w1, "--json"]);
    assert_eq!(gate_untrusted.status.code(), Some(4));
    assert_eq!(err_code(&gate_untrusted), "record.signature_untrusted");

    let r_k1 = new_review_session(&home, &workspace, &wt1, "r-k1");
    let app1 = ok_json(
        &home,
        &workspace,
        &[
            "evidence",
            "approve",
            &g1,
            "--session",
            &r_k1,
            "--sign-key",
            &k1_id,
            "--json",
        ],
    );
    assert_eq!(app1["data"]["key_id"], k1_id);
    let ver2 = ok_json(&home, &workspace, &["evidence", "verify", "--json"]);
    assert_eq!(ver2["data"]["signatures_verified"], 2);
    ok_json(&home, &wt1, &["session", "gate", &w1, "--json"]);
    ok_json(&home, &wt1, &["session", "land", &w1, "--json"]);

    // 2. High-risk path (min_approvals = 2): two distinct sessions with SAME key_id fail
    //    with record.signature_duplicate_key; adding distinct key k2 succeeds.
    let bare = home.join("git").join(format!("{repo_id}.git"));
    let main_after_w1 = git_dir(&bare, &["rev-parse", "refs/heads/main"]);
    let w2_created = ok_json(
        &home,
        &workspace,
        &[
            "session",
            "new",
            "--kind",
            "work",
            "--workspace",
            "w",
            "--slug",
            "w2",
            "--base",
            &format!("commit:{main_after_w1}"),
            "--json",
        ],
    );
    let w2 = w2_created["data"]["id"].as_str().unwrap().to_string();
    let wt2 = PathBuf::from(w2_created["data"]["repos"][0]["worktree"].as_str().unwrap());
    ok_json(&home, &wt2, &["session", "open", &w2, "--json"]);
    write(&wt2.join("critical/policy.txt"), "v2\n");
    commit_all(&wt2, "w2 high risk");
    let g2 = run_check_gate(&home, &w2, &wt2);

    let hr1 = new_review_session(&home, &workspace, &wt2, "hr1");
    ok_json(
        &home,
        &workspace,
        &[
            "evidence",
            "approve",
            &g2,
            "--session",
            &hr1,
            "--sign-key",
            &k1_id,
            "--json",
        ],
    );
    ok_json(&home, &wt2, &["session", "gate", &w2, "--json"]);

    let hr2 = new_review_session(&home, &workspace, &wt2, "hr2");
    ok_json(
        &home,
        &workspace,
        &[
            "evidence",
            "approve",
            &g2,
            "--session",
            &hr2,
            "--sign-key",
            &k1_id,
            "--json",
        ],
    );
    let dup_land = xqua(&home, &wt2, &["session", "land", &w2, "--json"]);
    assert_eq!(dup_land.status.code(), Some(4));
    assert_eq!(err_code(&dup_land), "record.signature_duplicate_key");

    let hr3 = new_review_session(&home, &workspace, &wt2, "hr3");
    ok_json(
        &home,
        &workspace,
        &[
            "evidence",
            "approve",
            &g2,
            "--session",
            &hr3,
            "--sign-key",
            &k2_id,
            "--json",
        ],
    );
    ok_json(&home, &wt2, &["session", "land", &w2, "--json"]);

    // 3. Post-creation tampering of [gates.signing] in xqua.toml fails gate/land/reconcile
    //    with land.signing_changed (exit 1), and reconcile succeeds once restored.
    let main_after_w2 = git_dir(&bare, &["rev-parse", "refs/heads/main"]);
    let w3_created = ok_json(
        &home,
        &workspace,
        &[
            "session",
            "new",
            "--kind",
            "work",
            "--workspace",
            "w",
            "--slug",
            "w3",
            "--base",
            &format!("commit:{main_after_w2}"),
            "--json",
        ],
    );
    let w3 = w3_created["data"]["id"].as_str().unwrap().to_string();
    let wt3 = PathBuf::from(w3_created["data"]["repos"][0]["worktree"].as_str().unwrap());
    ok_json(&home, &wt3, &["session", "open", &w3, "--json"]);
    write(&wt3.join("README.md"), "w3\n");
    let w3_commit = commit_all(&wt3, "w3 edit");
    let g3 = run_check_gate(&home, &w3, &wt3);
    let r3 = new_review_session(&home, &workspace, &wt3, "r3");
    ok_json(
        &home,
        &workspace,
        &[
            "evidence",
            "approve",
            &g3,
            "--session",
            &r3,
            "--sign-key",
            &k1_id,
            "--json",
        ],
    );
    ok_json(&home, &wt3, &["session", "gate", &w3, "--json"]);

    let (w4, wt4) = new_work_session(&home, &workspace, "w4");
    write(&wt4.join("README.md"), "w4\n");
    commit_all(&wt4, "w4 edit");
    let g4 = run_check_gate(&home, &w4, &wt4);
    let r4 = new_review_session(&home, &workspace, &wt4, "r4");
    ok_json(
        &home,
        &workspace,
        &[
            "evidence",
            "approve",
            &g4,
            "--session",
            &r4,
            "--sign-key",
            &k1_id,
            "--json",
        ],
    );

    // Tamper xqua.toml: remove k2 from trusted_keys.
    let tampered_toml = format!(
        "[workspace]\nschema = 1\nname = \"w\"\n\
         members = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
         [sessions]\nlanding = \"gated\"\n\n\
         [scope]\nhigh_risk = [\"critical/**\"]\n\n\
         [gates]\nrequired = [\"check\"]\n\
         [[gates.checks]]\nname = \"check\"\nargv = [\"true\"]\n\n\
         [gates.signing]\nrequired = true\n\
         [[gates.signing.trusted_keys]]\nid = \"{k1_id}\"\npublic = \"{k1_pub}\"\nlabel = \"primary\"\n"
    );
    write(&workspace.join("xqua.toml"), &tampered_toml);

    let changed_gate = xqua(&home, &wt4, &["session", "gate", &w4, "--json"]);
    assert_eq!(changed_gate.status.code(), Some(1));
    assert_eq!(err_code(&changed_gate), "land.signing_changed");

    let changed_land = xqua(&home, &wt3, &["session", "land", &w3, "--json"]);
    assert_eq!(changed_land.status.code(), Some(1));
    assert_eq!(err_code(&changed_land), "land.signing_changed");

    let changed_reconcile = xqua(&home, &wt3, &["session", "reconcile", &w3, "--json"]);
    assert_eq!(changed_reconcile.status.code(), Some(1));
    assert_eq!(err_code(&changed_reconcile), "land.signing_changed");

    // Restore xqua.toml, advance primary repo main to w3_commit, and reconcile --fetch.
    write(&workspace.join("xqua.toml"), &toml_two_keys);
    let source_repo = root.join("repo");
    git(&source_repo, &["fetch", wt3.to_str().unwrap(), "HEAD"]);
    git(&source_repo, &["merge", "--ff-only", &w3_commit]);
    let reconciled = ok_json(
        &home,
        &wt3,
        &["session", "reconcile", &w3, "--fetch", "--json"],
    );
    assert_eq!(reconciled["data"]["state"], "landed");

    // 4. Tampered signature bytes / swapped key_id / swapped subject / malformed alg fail verify.
    let host = Host::real();
    {
        let thome = fresh_home(&root.join("t-invalid"));
        let h = open_test_home(&thome, &host);
        let meta = KeyStore::new(&h, &host).keygen().unwrap();
        let subj = Subject {
            session: "s1".to_string(),
            repos: Vec::new(),
        };
        let mut sig = KeyStore::new(&h, &host)
            .sign_approval(&meta.id, "gate1", "rev1", &subj)
            .unwrap();
        let mut bytes = sig.sig.as_bytes().to_vec();
        bytes[0] = if bytes[0] == b'a' { b'b' } else { b'a' };
        sig.sig = String::from_utf8(bytes).unwrap();
        let ev = EvidenceBody {
            v: 1,
            kind: "approval".to_string(),
            actor: Actor {
                user: "u".to_string(),
                session: "rev1".to_string(),
                role: "review".to_string(),
                tool: "xqua".to_string(),
            },
            subject: subj,
            command: CommandSpec::default(),
            inputs: json!({}),
            outputs: json!([]),
            exit: 0,
            started_at: 1,
            ended_at: 2,
            body: json!({"gate": "gate1", "signature": sig}),
            proof: None,
        };
        EvidenceLog::new(&h, &host).append(ev).unwrap();
        let out = xqua(&thome, &root, &["evidence", "verify", "--json"]);
        assert_eq!(out.status.code(), Some(4));
        assert_eq!(err_code(&out), "record.signature_invalid");
    }

    // Swapped subject on signed approval -> record.signature_invalid.
    {
        let thome = fresh_home(&root.join("t-subj"));
        let h = open_test_home(&thome, &host);
        let meta = KeyStore::new(&h, &host).keygen().unwrap();
        let subj_a = Subject {
            session: "sa".to_string(),
            repos: Vec::new(),
        };
        let subj_b = Subject {
            session: "sb".to_string(),
            repos: Vec::new(),
        };
        let sig = KeyStore::new(&h, &host)
            .sign_approval(&meta.id, "gate1", "rev1", &subj_a)
            .unwrap();
        let ev = EvidenceBody {
            v: 1,
            kind: "approval".to_string(),
            actor: Actor {
                user: "u".to_string(),
                session: "rev1".to_string(),
                role: "review".to_string(),
                tool: "xqua".to_string(),
            },
            subject: subj_b,
            command: CommandSpec::default(),
            inputs: json!({}),
            outputs: json!([]),
            exit: 0,
            started_at: 1,
            ended_at: 2,
            body: json!({"gate": "gate1", "signature": sig}),
            proof: None,
        };
        EvidenceLog::new(&h, &host).append(ev).unwrap();
        let out = xqua(&thome, &root, &["evidence", "verify", "--json"]);
        assert_eq!(out.status.code(), Some(4));
        assert_eq!(err_code(&out), "record.signature_invalid");
    }

    // Swapped key_id -> record.signature_key_mismatch.
    {
        let thome = fresh_home(&root.join("t-kid"));
        let h = open_test_home(&thome, &host);
        let meta = KeyStore::new(&h, &host).keygen().unwrap();
        let subj = Subject::default();
        let mut sig = KeyStore::new(&h, &host)
            .sign_approval(&meta.id, "gate1", "rev1", &subj)
            .unwrap();
        sig.key_id = "0".repeat(16);
        let ev = EvidenceBody {
            v: 1,
            kind: "approval".to_string(),
            actor: Actor {
                user: "u".to_string(),
                session: "rev1".to_string(),
                role: "review".to_string(),
                tool: "xqua".to_string(),
            },
            subject: subj,
            command: CommandSpec::default(),
            inputs: json!({}),
            outputs: json!([]),
            exit: 0,
            started_at: 1,
            ended_at: 2,
            body: json!({"gate": "gate1", "signature": sig}),
            proof: None,
        };
        EvidenceLog::new(&h, &host).append(ev).unwrap();
        let out = xqua(&thome, &root, &["evidence", "verify", "--json"]);
        assert_eq!(out.status.code(), Some(4));
        assert_eq!(err_code(&out), "record.signature_key_mismatch");
    }

    // Malformed signature algorithm -> record.signature_malformed.
    {
        let thome = fresh_home(&root.join("t-malformed"));
        let h = open_test_home(&thome, &host);
        let meta = KeyStore::new(&h, &host).keygen().unwrap();
        let subj = Subject::default();
        let mut sig = KeyStore::new(&h, &host)
            .sign_approval(&meta.id, "gate1", "rev1", &subj)
            .unwrap();
        sig.alg = "rsa".to_string();
        let ev = EvidenceBody {
            v: 1,
            kind: "approval".to_string(),
            actor: Actor {
                user: "u".to_string(),
                session: "rev1".to_string(),
                role: "review".to_string(),
                tool: "xqua".to_string(),
            },
            subject: subj,
            command: CommandSpec::default(),
            inputs: json!({}),
            outputs: json!([]),
            exit: 0,
            started_at: 1,
            ended_at: 2,
            body: json!({"gate": "gate1", "signature": sig}),
            proof: None,
        };
        EvidenceLog::new(&h, &host).append(ev).unwrap();
        let out = xqua(&thome, &root, &["evidence", "verify", "--json"]);
        assert_eq!(out.status.code(), Some(4));
        assert_eq!(err_code(&out), "record.signature_malformed");
    }
}

fn adopt_host_toolchain(home: &Path, ws: &Path) {
    if let Ok(out) = Command::new("rustup")
        .env_remove("RUSTUP_TOOLCHAIN")
        .args(["toolchain", "list"])
        .output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        let mut names: Vec<String> = text
            .lines()
            .filter_map(|l| l.split_whitespace().next().map(str::to_string))
            .collect();
        names.sort_by_key(|n| {
            if n.starts_with("1.97.1") {
                0
            } else if n.starts_with("stable") {
                1
            } else {
                2
            }
        });
        for name in names {
            let res = xqua(
                home,
                ws,
                &["toolchain", "resolve", "--channel", &name, "--json"],
            );
            if res.status.success() {
                return;
            }
        }
    }
    let sysroot_out = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .expect("rustc sysroot");
    assert!(sysroot_out.status.success());
    let sysroot = String::from_utf8_lossy(&sysroot_out.stdout)
        .trim()
        .to_string();
    ok_json(
        home,
        ws,
        &["toolchain", "resolve", "--path", &sysroot, "--json"],
    );
}

#[test]
fn test_verification_summary_proof_across_run_and_engine() {
    let root = xqua_test_support::scratch("proof-run-engine");
    let home = fresh_home(&root);

    // 1. xqua run --gate seals action + gate EvidenceBody with populated proof.
    let (workspace, repo_id) = init_workspace(&home, &root, &[("README.md", "hello\n")]);
    write(
        &workspace.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"w\"\n\
             members = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [sessions]\nlanding = \"gated\"\n\n\
             [gates]\nrequired = [\"check\"]\n\
             [[gates.checks]]\nname = \"check\"\nargv = [\"true\"]\n"
        ),
    );
    let (work_id, worktree) = new_work_session(&home, &workspace, "gate-proof");
    write(&worktree.join("README.md"), "updated\n");
    commit_all(&worktree, "edit");
    let gate_id = run_check_gate(&home, &work_id, &worktree);

    let all_records = ok_json(
        &home,
        &worktree,
        &["evidence", "ls", "--session", &work_id, "--json"],
    );
    let rows = all_records["data"]["records"].as_array().unwrap();
    let action_id = rows
        .iter()
        .find(|r| r["kind"] == "action")
        .and_then(|r| r["id"].as_str())
        .expect("action record")
        .to_string();

    let action_ev = ok_json(
        &home,
        &worktree,
        &["evidence", "show", &action_id, "--json"],
    );
    let action_proof = &action_ev["data"]["body"]["proof"];
    assert_eq!(action_proof["executed"], json!(["action:true"]));
    assert_eq!(action_proof["replayed_verified"], json!([]));
    assert!(action_proof["witnesses"]["action_key"].is_string());

    let gate_ev = ok_json(&home, &worktree, &["evidence", "show", &gate_id, "--json"]);
    let gate_proof = &gate_ev["data"]["body"]["proof"];
    assert_eq!(gate_proof["executed"], json!(["gate:check"]));
    assert_eq!(gate_proof["replayed_verified"], json!([]));
    assert_eq!(gate_proof["unverified"], json!([]));
    assert_eq!(gate_proof["witnesses"]["action_evidence"], action_id);
    assert!(gate_proof["witnesses"]["argv_digest"].is_string());
    assert!(gate_proof["witnesses"]["commit"].is_string());
    assert!(gate_proof["witnesses"]["commit_tree"].is_string());
    assert!(gate_proof["witnesses"]["input_tree"].is_string());
    assert!(
        gate_proof["assumptions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "gate:head_tree_verified_at_seal")
    );

    // 2. Native engine check / build / clippy / test / warm test / test --no-run / test --affected.
    let ws = root.join("cargo-ws");
    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"a\", \"b\"]\n",
    );
    write(&ws.join(".gitignore"), "/target\n");
    write(
        &ws.join("a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("a/src/lib.rs"),
        "pub fn val() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn a_ok() { assert_eq!(super::val(), 1); }\n}\n",
    );
    write(
        &ws.join("b/Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("b/src/lib.rs"),
        "pub fn b_val() -> i32 { 2 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn b_ok() { assert_eq!(super::b_val(), 2); }\n}\n",
    );
    write(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"b\"\nversion = \"0.1.0\"\n",
    );
    git(&ws, &["init", "-q", "-b", "main"]);
    let base_commit = commit_all(&ws, "init crate");
    adopt_host_toolchain(&home, &ws);

    let chk = ok_json(&home, &ws, &["check", "--workspace", "--json"]);
    let chk_id = chk["data"]["evidence"].as_str().unwrap().to_string();
    let chk_ev = ok_json(&home, &ws, &["evidence", "show", &chk_id, "--json"]);
    let chk_proof = &chk_ev["data"]["body"]["proof"];
    assert!(chk_proof["executed"].as_array().unwrap().iter().any(|s| {
        s.as_str()
            .is_some_and(|v| v.starts_with("engine:check:executed="))
    }));
    assert!(chk_proof["witnesses"]["enginekey"].is_string());
    assert!(chk_proof["witnesses"]["receipt_path"].is_string());
    assert!(chk_proof["witnesses"]["worktree_tree"].is_string());

    let bld = ok_json(&home, &ws, &["build", "--workspace", "--json"]);
    let bld_id = bld["data"]["evidence"].as_str().unwrap().to_string();
    let bld_ev = ok_json(&home, &ws, &["evidence", "show", &bld_id, "--json"]);
    assert!(bld_ev["data"]["body"]["proof"]["witnesses"]["enginekey"].is_string());

    let clp = ok_json(&home, &ws, &["clippy", "--workspace", "--json"]);
    let clp_id = clp["data"]["evidence"].as_str().unwrap().to_string();
    let clp_ev = ok_json(&home, &ws, &["evidence", "show", &clp_id, "--json"]);
    assert!(clp_ev["data"]["body"]["proof"]["witnesses"]["enginekey"].is_string());

    let tst1 = ok_json(&home, &ws, &["test", "--workspace", "--json"]);
    let tst1_id = tst1["data"]["evidence"].as_str().unwrap().to_string();
    let tst1_ev = ok_json(&home, &ws, &["evidence", "show", &tst1_id, "--json"]);
    let tst1_proof = &tst1_ev["data"]["body"]["proof"];
    assert!(
        tst1_proof["executed"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == "tests:suites=4,passed=2,failed=0,doctests=0/0"),
        "unexpected tst1_proof: {tst1_proof}"
    );

    // Warm second run populates replayed_verified (`engine:fresh_slots=...`).
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let tst1_warm_seed = ok_json(&home, &ws, &["test", "--workspace", "--json"]);
    let _ = tst1_warm_seed;
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let tst2 = ok_json(&home, &ws, &["test", "--workspace", "--json"]);
    let tst2_id = tst2["data"]["evidence"].as_str().unwrap().to_string();
    let tst2_ev = ok_json(&home, &ws, &["evidence", "show", &tst2_id, "--json"]);
    assert!(
        tst2_ev["data"]["body"]["proof"]["replayed_verified"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s
                .as_str()
                .is_some_and(|v| v.starts_with("engine:fresh_slots="))),
        "unexpected tst2={tst2} proof={}",
        tst2_ev["data"]["body"]["proof"]
    );

    // `xqua test --no-run` records `"tests:no_run"` in unverified.
    let norun = ok_json(&home, &ws, &["test", "--workspace", "--no-run", "--json"]);
    let norun_id = norun["data"]["evidence"].as_str().unwrap().to_string();
    let norun_ev = ok_json(&home, &ws, &["evidence", "show", &norun_id, "--json"]);
    assert!(
        norun_ev["data"]["body"]["proof"]["unverified"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == "tests:no_run")
    );

    // `xqua test --affected` records affected base/widened assumption + scope:affected_subset.
    write(
        &ws.join("a/src/lib.rs"),
        "pub fn val() -> i32 { 3 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn a_ok() { assert_eq!(super::val(), 3); }\n}\n",
    );
    let aff = ok_json(
        &home,
        &ws,
        &["test", "--affected", "--base", &base_commit, "--json"],
    );
    let aff_id = aff["data"]["evidence"].as_str().unwrap().to_string();
    let aff_ev = ok_json(&home, &ws, &["evidence", "show", &aff_id, "--json"]);
    let aff_proof = &aff_ev["data"]["body"]["proof"];
    assert!(
        aff_proof["assumptions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s.as_str().is_some_and(|v| v.starts_with("affected:base=")))
    );
    assert!(
        aff_proof["unverified"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == "scope:affected_subset")
    );
    assert!(aff_proof["witnesses"]["affected_selected"].is_string());
}

#[cfg(feature = "sim")]
#[test]
fn test_sim_evidence_sealing_and_r5_home_semantics() {
    let root = xqua_test_support::scratch("sim-proof-r5");
    let home = fresh_home(&root);
    ok_json(&home, &root, &["doctor", "--json"]);

    // 1. xqua sim --suite qa --check-determinism --json keeps stdout pure and seals action proof.
    let sim_out = xqua(
        &home,
        &root,
        &[
            "sim",
            "--suite",
            "qa",
            "--seeds",
            "2",
            "--ticks",
            "4",
            "--check-determinism",
            "--json",
        ],
    );
    assert_eq!(sim_out.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&sim_out.stdout).expect("pure CampaignReport JSON");
    assert_eq!(report["suite"], "qa");
    assert_eq!(report["passed"], true);

    let listed = ok_json(
        &home,
        &root,
        &["evidence", "ls", "--kind", "action", "--json"],
    );
    let rows = listed["data"]["records"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    let sim_ev_id = rows[0]["id"].as_str().unwrap().to_string();
    let sim_ev = ok_json(&home, &root, &["evidence", "show", &sim_ev_id, "--json"]);
    assert_eq!(sim_ev["data"]["body"]["actor"]["role"], "sim");
    assert_eq!(sim_ev["data"]["body"]["body"]["check_determinism"], true);
    let proof = &sim_ev["data"]["body"]["proof"];
    assert_eq!(proof["executed"], json!(["sim:qa:check_determinism"]));
    assert_eq!(proof["unverified"], json!([]));
    assert!(proof["witnesses"]["root_seed"].is_string());
    assert_eq!(proof["witnesses"]["suite:qa:passed"], "true");
    let witnesses = proof["witnesses"].as_object().unwrap();
    assert!(
        witnesses
            .keys()
            .filter(|k| k.starts_with("rng_trace:qa:"))
            .count()
            == 2
    );

    // 2. --no-check-determinism does not append evidence.
    let no_det = xqua(
        &home,
        &root,
        &[
            "sim",
            "--suite",
            "qa",
            "--seeds",
            "1",
            "--ticks",
            "2",
            "--no-check-determinism",
            "--json",
        ],
    );
    assert_eq!(no_det.status.code(), Some(0));
    let listed2 = ok_json(
        &home,
        &root,
        &["evidence", "ls", "--kind", "action", "--json"],
    );
    assert_eq!(listed2["data"]["records"].as_array().unwrap().len(), 1);

    // 3. XQUA_IN_ACTION set skips sealing.
    let in_action = command(&home, &root)
        .env("XQUA_IN_ACTION", "1")
        .args([
            "sim",
            "--suite",
            "qa",
            "--seeds",
            "1",
            "--ticks",
            "2",
            "--check-determinism",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(in_action.status.code(), Some(0));
    let listed3 = ok_json(
        &home,
        &root,
        &["evidence", "ls", "--kind", "action", "--json"],
    );
    assert_eq!(listed3["data"]["records"].as_array().unwrap().len(), 1);

    // 4. XQUA_HOME unset + uninitialized HOME skips sealing silently without creating ~/.xqua.
    let fake_user_home = root.join("uninit-user-home");
    fs::create_dir_all(&fake_user_home).unwrap();
    let unset_out = Command::new(BIN)
        .current_dir(&root)
        .env_remove("XQUA_HOME")
        .env("HOME", &fake_user_home)
        .env_remove("XQUA_IN_ACTION")
        .args([
            "sim",
            "--suite",
            "qa",
            "--seeds",
            "1",
            "--ticks",
            "2",
            "--check-determinism",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(unset_out.status.code(), Some(0));
    let _: Value = serde_json::from_slice(&unset_out.stdout).expect("pure JSON");
    assert!(!fake_user_home.join(".xqua").exists());

    // 5. XQUA_HOME set to invalid /tmp path propagates error to stderr and exits 3.
    let bad_home = std::env::temp_dir().join(format!("xqua-sim-bad-{}", std::process::id()));
    let bad_out = Command::new(BIN)
        .current_dir(&root)
        .env("XQUA_HOME", &bad_home)
        .env_remove("XQUA_IN_ACTION")
        .args([
            "sim",
            "--suite",
            "qa",
            "--seeds",
            "1",
            "--ticks",
            "2",
            "--check-determinism",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&bad_out.stderr).contains("home.in_tmp"));
    assert!(!bad_home.exists());
}
