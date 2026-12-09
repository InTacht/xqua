//! CLI integration tests for dogfood ergonomics:
//! - `xqua evidence ls` gate_name projection (JSON and human)
//! - `xqua repo add --user-name / --user-email` validation
//! - `xqua session reconcile` ancestry, rebased-tree, and refusal paths.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_xqua");

fn scratch(tag: &str) -> PathBuf {
    xqua_test_support::scratch(tag)
}

fn command(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0");
    cmd
}

fn run_xqua(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    command(home, cwd).args(args).output().expect("run xqua")
}

fn xqua_ok(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    let out = run_xqua(home, cwd, args);
    assert!(
        out.status.success(),
        "xqua {args:?} failed ({:?}):\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn json_out(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|_| {
        panic!(
            "invalid json:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn git(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_AUTHOR_NAME", "Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.com")
        .env("GIT_COMMITTER_NAME", "Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.com")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

struct CliFixture {
    home: PathBuf,
    source_repo: PathBuf,
    worktree: PathBuf,
    session_id: String,
    head_commit: String,
}

fn setup_gated_cli_session(tag: &str) -> CliFixture {
    let dir = scratch(tag);
    let home = dir.join("home");
    fs::create_dir_all(&home).expect("home");
    fs::write(
        home.join("config.toml"),
        "[jobs]\ncpu = 2\nmem_bytes = 1073741824\nmem_per_job = 268435456\n\n\
         [gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    )
    .expect("config");

    let source_repo = dir.join("repo-a");
    fs::create_dir_all(&source_repo).expect("repo");
    git(&source_repo, &["init", "-b", "main"]);
    fs::write(source_repo.join("README.md"), "init\n").expect("readme");
    git(&source_repo, &["add", "-A"]);
    git(&source_repo, &["commit", "-m", "init"]);

    let added = json_out(&xqua_ok(
        &home,
        &dir,
        &[
            "repo",
            "add",
            "--json",
            "--user-name",
            "CLI Author",
            "--user-email",
            "cli@example.com",
            source_repo.to_str().unwrap(),
        ],
    ));
    let repo_id = added["data"]["repo_id"].as_str().expect("repo_id");

    let ws = dir.join("ws");
    xqua_ok(
        &home,
        &dir,
        &["workspace", "init", ws.to_str().unwrap(), "--name", "ws"],
    );
    fs::write(
        ws.join("xqua.toml"),
        format!(
            "[workspace]\nschema = 1\nname = \"ws\"\n\
             members = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [sessions]\nlanding = \"gated\"\n\n\
             [gates]\nrequired = [\"check\", \"lint\"]\n\n\
             [[gates.checks]]\nname = \"check\"\nargv = [\"true\", \"check\"]\n\n\
             [[gates.checks]]\nname = \"lint\"\nargv = [\"true\", \"lint\"]\n"
        ),
    )
    .expect("xqua.toml");

    let created = json_out(&xqua_ok(
        &home,
        &ws,
        &[
            "session",
            "new",
            "--json",
            "--workspace",
            "ws",
            "--slug",
            "work1",
        ],
    ));
    let session_id = created["data"]["id"]
        .as_str()
        .expect("session id")
        .to_string();
    let worktree = PathBuf::from(
        created["data"]["repos"][0]["worktree"]
            .as_str()
            .expect("worktree"),
    );
    xqua_ok(&home, &worktree, &["session", "open", &session_id]);

    fs::write(worktree.join("feature.txt"), "hello-ergonomics\n").expect("feature");
    // Commit without GIT_AUTHOR_* env to also verify explicit --user-name/--user-email propagated.
    let add_res = Command::new("git")
        .current_dir(&worktree)
        .args(["add", "-A"])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .status()
        .expect("git add");
    assert!(add_res.success());
    let commit_res = Command::new("git")
        .current_dir(&worktree)
        .args(["commit", "-m", "add feature"])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_AUTHOR_NAME")
        .env_remove("GIT_AUTHOR_EMAIL")
        .env_remove("GIT_COMMITTER_NAME")
        .env_remove("GIT_COMMITTER_EMAIL")
        .output()
        .expect("git commit");
    assert!(
        commit_res.status.success(),
        "worktree commit failed: {}",
        String::from_utf8_lossy(&commit_res.stderr)
    );
    let head_commit = git(&worktree, &["rev-parse", "HEAD"]);

    // Run both gates
    xqua_ok(
        &home,
        &worktree,
        &[
            "run",
            "--in",
            &session_id,
            "--gate",
            "check",
            "--",
            "true",
            "check",
        ],
    );
    xqua_ok(
        &home,
        &worktree,
        &[
            "run",
            "--in",
            &session_id,
            "--gate",
            "lint",
            "--",
            "true",
            "lint",
        ],
    );

    // Open review session and approve both gates
    let review = json_out(&xqua_ok(
        &home,
        &ws,
        &[
            "session",
            "new",
            "--json",
            "--kind",
            "review",
            "--workspace",
            "ws",
            "--slug",
            "rev1",
            "--base",
            &format!("commit:{head_commit}"),
        ],
    ));
    let review_id = review["data"]["id"].as_str().expect("review id");

    let gates_json = json_out(&xqua_ok(
        &home,
        &ws,
        &[
            "evidence",
            "ls",
            "--session",
            &session_id,
            "--kind",
            "gate",
            "--json",
        ],
    ));
    let gate_records = gates_json["data"]["records"].as_array().expect("records");
    assert_eq!(gate_records.len(), 2);
    for rec in gate_records {
        let gid = rec["id"].as_str().expect("gate id");
        xqua_ok(
            &home,
            &ws,
            &["evidence", "approve", gid, "--session", review_id],
        );
    }
    xqua_ok(&home, &ws, &["session", "gate", &session_id]);

    CliFixture {
        home,
        source_repo,
        worktree,
        session_id,
        head_commit,
    }
}

#[test]
fn test_evidence_ls_includes_gate_name_for_gates_only() {
    let fx = setup_gated_cli_session("evidence-gate-name");

    // JSON output: gate records carry gate_name; action & approval omit it.
    let all_json = json_out(&xqua_ok(
        &fx.home,
        &fx.worktree,
        &["evidence", "ls", "--json"],
    ));
    let records = all_json["data"]["records"].as_array().expect("records");
    let mut seen_gates = Vec::new();
    let mut seen_non_gates = 0usize;
    for rec in records {
        let kind = rec["kind"].as_str().expect("kind");
        if kind == "gate" {
            let name = rec
                .get("gate_name")
                .and_then(Value::as_str)
                .expect("gate record must include gate_name");
            seen_gates.push(name.to_string());
        } else {
            assert!(
                rec.get("gate_name").is_none(),
                "non-gate record {kind} must omit gate_name: {rec}"
            );
            seen_non_gates += 1;
        }
    }
    seen_gates.sort();
    assert_eq!(seen_gates, vec!["check".to_string(), "lint".to_string()]);
    assert!(seen_non_gates >= 4, "expected action and approval records");

    // Human output: gate rows include gate=<name>, non-gate rows do not.
    let human_out = xqua_ok(&fx.home, &fx.worktree, &["evidence", "ls"]);
    let human = String::from_utf8_lossy(&human_out.stdout);
    for line in human.lines() {
        if line.contains(" gate ") {
            assert!(
                line.contains(" gate=check ") || line.contains(" gate=lint "),
                "gate row missing gate=<name>: {line}"
            );
        } else {
            assert!(
                !line.contains(" gate="),
                "non-gate row must not contain gate=: {line}"
            );
        }
    }

    // Evidence chain integrity remains 100% valid.
    let verify = xqua_ok(&fx.home, &fx.worktree, &["evidence", "verify", "--json"]);
    let verify_json = json_out(&verify);
    assert_eq!(verify_json["data"]["ok"], true);
}

#[test]
fn test_repo_add_incomplete_identity_refused() {
    let dir = scratch("repo-incomplete-identity");
    let home = dir.join("home");
    fs::create_dir_all(&home).expect("home");
    let repo = dir.join("repo");
    fs::create_dir_all(&repo).expect("repo");
    git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("README.md"), "hi\n").expect("readme");
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-m", "init"]);

    let out = run_xqua(
        &home,
        &dir,
        &[
            "repo",
            "add",
            "--json",
            "--user-name",
            "Only Name",
            repo.to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let val = json_out(&out);
    assert_eq!(val["error"]["code"], "repo.incomplete_identity");

    let out2 = run_xqua(
        &home,
        &dir,
        &[
            "repo",
            "add",
            "--json",
            "--user-email",
            "only@example.com",
            repo.to_str().unwrap(),
        ],
    );
    assert_eq!(out2.status.code(), Some(1));
    let val2 = json_out(&out2);
    assert_eq!(val2["error"]["code"], "repo.incomplete_identity");
}

#[test]
fn test_session_reconcile_cli_rebased_tree_and_refusal() {
    // Rebased-tree happy path through CLI --fetch --json
    let fx = setup_gated_cli_session("cli-reconcile-rebased");
    fs::write(fx.source_repo.join("feature.txt"), "hello-ergonomics\n").expect("write");
    git(&fx.source_repo, &["add", "-A"]);
    git(
        &fx.source_repo,
        &[
            "-c",
            "user.name=Merge Bot",
            "-c",
            "user.email=bot@example.com",
            "commit",
            "-m",
            "rebase merge",
        ],
    );
    let rebased_sha = git(&fx.source_repo, &["rev-parse", "HEAD"]);
    assert_ne!(rebased_sha, fx.head_commit);

    let res = xqua_ok(
        &fx.home,
        &fx.source_repo,
        &["session", "reconcile", &fx.session_id, "--fetch", "--json"],
    );
    let body = json_out(&res);
    assert_eq!(body["command"], "session.reconcile");
    assert_eq!(body["data"]["state"], "landed");
    assert_eq!(body["data"]["mode"], "reconcile");
    assert_eq!(
        body["data"]["reconciled"][0]["verification"],
        "rebased-tree"
    );
    assert_eq!(body["data"]["reconciled"][0]["commit_ancestry"], false);
    assert_eq!(body["data"]["reconciled"][0]["matched_commit"], rebased_sha);

    // Refusal path when upstream tree differs (exit 4, reconcile.unverified)
    let fx2 = setup_gated_cli_session("cli-reconcile-refuse");
    fs::write(fx2.source_repo.join("other.txt"), "drift\n").expect("drift");
    git(&fx2.source_repo, &["add", "-A"]);
    git(&fx2.source_repo, &["commit", "-m", "other"]);
    fs::write(fx2.source_repo.join("feature.txt"), "hello-ergonomics\n").expect("patch");
    git(&fx2.source_repo, &["add", "-A"]);
    git(&fx2.source_repo, &["commit", "-m", "rebased on moved base"]);

    let fail = run_xqua(
        &fx2.home,
        &fx2.source_repo,
        &["session", "reconcile", &fx2.session_id, "--fetch", "--json"],
    );
    assert_eq!(fail.status.code(), Some(4));
    let fail_json = json_out(&fail);
    assert_eq!(fail_json["error"]["code"], "reconcile.unverified");
}
