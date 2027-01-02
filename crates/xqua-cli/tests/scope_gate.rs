//! Scope gate: protected refusal, frozen globs, and high_risk approvals.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::{Value, json};

mod common;

use common::{git_out as git, json_out as envelope, xqua};

fn scratch(tag: &str) -> PathBuf {
    xqua_test_support::scratch(tag)
}

fn git_dir(bare: &Path, args: &[&str]) -> String {
    let mut full = vec!["--git-dir", bare.to_str().expect("utf8")];
    full.extend_from_slice(args);
    let output = Command::new("git")
        .args(&full)
        .env("GIT_CONFIG_GLOBAL", common::git_null_config())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("LC_ALL", "C")
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "git {full:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn ok_json(home: &Path, cwd: &Path, args: &[&str]) -> Value {
    let output = xqua(home, cwd, args);
    assert_eq!(
        output.status.code(),
        Some(0),
        "xqua {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    envelope(&output)
}

struct World {
    home: PathBuf,
    workspace: PathBuf,
    repo_id: String,
}

fn init_world(tag: &str, files: &[(&str, &str)], scope: Option<&str>) -> World {
    let root = scratch(tag);
    let home = root.join("home");
    let repo = root.join("repo");
    let workspace = root.join("ws");
    fs::create_dir_all(&home).expect("home");
    fs::write(home.join("config.toml"), "[daemon]\nenabled = false\n").expect("config");
    fs::create_dir_all(&repo).expect("repo");
    fs::create_dir_all(&workspace).expect("workspace");
    git(&repo, &["init", "-b", "main"]);
    for (path, body) in files {
        let full = repo.join(path);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("parent");
        }
        fs::write(&full, body).expect("file");
    }
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-m", "init"]);

    ok_json(
        &home,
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
        &home,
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
    let scope_text = scope.unwrap_or("");
    let toml = format!(
        "[workspace]\nschema = 1\nname = \"w\"\n\
         members = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
         [sessions]\nlanding = \"gated\"\n\n\
         [gates]\nrequired = [\"check\"]\n\
         [[gates.checks]]\nname = \"check\"\nargv = [\"true\"]\n{scope_text}"
    );
    fs::write(workspace.join("xqua.toml"), toml).expect("rewrite toml");
    World {
        home,
        workspace,
        repo_id,
    }
}

fn new_work(world: &World, slug: &str) -> (String, PathBuf) {
    let created = ok_json(
        &world.home,
        &world.workspace,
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
    let worktree = PathBuf::from(
        created["data"]["repos"][0]["worktree"]
            .as_str()
            .expect("worktree"),
    );
    ok_json(&world.home, &worktree, &["session", "open", &id, "--json"]);
    (id, worktree)
}

fn commit_all(worktree: &Path, message: &str) -> String {
    git(worktree, &["add", "-A"]);
    git(worktree, &["commit", "-m", message]);
    git(worktree, &["rev-parse", "HEAD"])
}

fn run_check(world: &World, id: &str, worktree: &Path) {
    let output = xqua(
        &world.home,
        worktree,
        &["run", "--in", id, "--gate", "check", "--", "true"],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "gate run failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn approve_from_review(world: &World, work_id: &str, worktree: &Path, slug: &str) -> String {
    let head = git(worktree, &["rev-parse", "HEAD"]);
    let review = ok_json(
        &world.home,
        &world.workspace,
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
    let review_id = review["data"]["id"]
        .as_str()
        .expect("review id")
        .to_string();
    let listed = ok_json(
        &world.home,
        &world.workspace,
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
    let records = listed["data"]["records"].as_array().expect("records");
    let gate_id = records
        .last()
        .and_then(|row| row["id"].as_str())
        .expect("gate id")
        .to_string();
    ok_json(
        &world.home,
        &world.workspace,
        &[
            "evidence",
            "approve",
            &gate_id,
            "--session",
            &review_id,
            "--json",
        ],
    );
    review_id
}

fn bare_main(world: &World) -> String {
    git_dir(
        &world
            .home
            .join("git")
            .join(format!("{}.git", world.repo_id)),
        &["rev-parse", "refs/heads/main"],
    )
}

fn force_gated(world: &World, id: &str, worktree: &Path) {
    let commit = git(worktree, &["rev-parse", "HEAD"]);
    let tree = git(worktree, &["rev-parse", "HEAD^{tree}"]);
    let path = world.home.join("sessions").join(id).join("session.toml");
    let text = fs::read_to_string(&path).expect("session.toml");
    let mut out = String::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("state = ") {
            out.push_str("state = \"gated\"\n");
        } else if trimmed.starts_with("commit = ") {
            let indent = &line[..line.find("commit").expect("commit key")];
            out.push_str(&format!("{indent}commit = \"{commit}\"\n"));
        } else if trimmed.starts_with("tree = ") {
            let indent = &line[..line.find("tree").expect("tree key")];
            out.push_str(&format!("{indent}tree = \"{tree}\"\n"));
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    fs::write(&path, out).expect("rewrite session");
}

#[test]
fn test_scope_protected_refused_on_gate_and_land() {
    let world = init_world(
        "protected",
        &[
            ("README.md", "hi\n"),
            ("secrets/key.txt", "secret\n"),
            ("public/a.txt", "public\n"),
        ],
        Some("\n[scope]\nprotected = [\"secrets/**\"]\nhigh_risk = []\n"),
    );
    let (id, worktree) = new_work(&world, "s");
    fs::write(worktree.join("secrets/key.txt"), "changed\n").expect("edit");
    commit_all(&worktree, "touch secret");
    run_check(&world, &id, &worktree);
    approve_from_review(&world, &id, &worktree, "rev1");
    let gated = xqua(&world.home, &worktree, &["session", "gate", &id, "--json"]);
    assert_eq!(
        gated.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&gated.stderr)
    );
    let gated = envelope(&gated);
    assert_eq!(gated["error"]["code"], "session.protected_path_modified");
    assert_eq!(
        gated["error"]["detail"]["paths"],
        json!(["secrets/key.txt"])
    );
    let status = ok_json(
        &world.home,
        &worktree,
        &["session", "status", &id, "--json"],
    );
    assert_eq!(status["data"]["record"]["state"], "active");

    git(&worktree, &["mv", "secrets/key.txt", "public/key.txt"]);
    git(&worktree, &["mv", "public/a.txt", "secrets/a.txt"]);
    commit_all(&worktree, "rename across the boundary");
    let renamed = xqua(&world.home, &worktree, &["session", "gate", &id, "--json"]);
    assert_eq!(renamed.status.code(), Some(4));
    let renamed = envelope(&renamed);
    assert_eq!(renamed["error"]["code"], "session.protected_path_modified");
    assert_eq!(
        renamed["error"]["detail"]["paths"],
        json!(["secrets/a.txt", "secrets/key.txt"])
    );

    let before = bare_main(&world);
    force_gated(&world, &id, &worktree);
    let landed = xqua(&world.home, &worktree, &["session", "land", &id, "--json"]);
    assert_eq!(landed.status.code(), Some(4));
    let landed = envelope(&landed);
    assert_eq!(landed["error"]["code"], "session.protected_path_modified");
    assert_eq!(bare_main(&world), before, "land moved a ref");
}

#[test]
fn test_scope_branch_tampering_caught_by_frozen_globs() {
    let world = init_world(
        "tamper",
        &[("README.md", "hi\n"), ("Cargo.lock", "lock-v1\n")],
        Some("\n[scope]\nprotected = [\"Cargo.lock\"]\nhigh_risk = []\n"),
    );
    let (id, worktree) = new_work(&world, "s");
    fs::write(
        worktree.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"w\"\nmembers = []\n",
    )
    .expect("weaken toml in the branch");
    fs::write(worktree.join("Cargo.lock"), "lock-v2\n").expect("lock");
    commit_all(&worktree, "drop scope in the branch and edit the lock");
    run_check(&world, &id, &worktree);
    approve_from_review(&world, &id, &worktree, "rev1");
    let gated = xqua(&world.home, &worktree, &["session", "gate", &id, "--json"]);
    assert_eq!(gated.status.code(), Some(4));
    let gated = envelope(&gated);
    assert_eq!(gated["error"]["code"], "session.protected_path_modified");
    assert_eq!(gated["error"]["detail"]["paths"], json!(["Cargo.lock"]));
    let status = ok_json(
        &world.home,
        &worktree,
        &["session", "status", &id, "--json"],
    );
    assert_eq!(
        status["data"]["record"]["protected_globs"],
        json!(["Cargo.lock"])
    );
}

#[test]
fn test_scope_protected_wins_over_high_risk() {
    let world = init_world(
        "precedence",
        &[("README.md", "hi\n"), ("crates/core/lib.rs", "fn a() {}\n")],
        Some("\n[scope]\nprotected = [\"crates/core/**\"]\nhigh_risk = [\"crates/core/**\"]\n"),
    );
    let (id, worktree) = new_work(&world, "s");
    fs::write(worktree.join("crates/core/lib.rs"), "fn b() {}\n").expect("edit");
    commit_all(&worktree, "edit core");
    run_check(&world, &id, &worktree);
    approve_from_review(&world, &id, &worktree, "rev1");
    let gated = xqua(&world.home, &worktree, &["session", "gate", &id, "--json"]);
    assert_eq!(gated.status.code(), Some(4));
    let gated = envelope(&gated);
    assert_eq!(gated["error"]["code"], "session.protected_path_modified");
    assert_eq!(
        gated["error"]["detail"]["paths"],
        json!(["crates/core/lib.rs"])
    );
}

#[test]
fn test_scope_high_risk_requires_two_distinct_review_sessions() {
    let world = init_world(
        "high-risk",
        &[("README.md", "hi\n"), ("crates/core/lib.rs", "fn a() {}\n")],
        Some("\n[scope]\nprotected = []\nhigh_risk = [\"crates/core/**\"]\n"),
    );
    let (id, worktree) = new_work(&world, "s");
    fs::write(worktree.join("crates/core/lib.rs"), "fn b() {}\n").expect("edit");
    commit_all(&worktree, "edit core");
    run_check(&world, &id, &worktree);
    let rev1 = approve_from_review(&world, &id, &worktree, "rev1");
    let gated = ok_json(&world.home, &worktree, &["session", "gate", &id, "--json"]);
    assert_eq!(gated["data"]["state"], "gated");
    assert_eq!(
        gated["data"]["high_risk_paths"],
        json!(["crates/core/lib.rs"])
    );
    assert_eq!(gated["data"]["extra_approval_required"], true);
    assert_eq!(
        gated["data"]["repos"][0]["high_risk_paths"],
        json!(["crates/core/lib.rs"])
    );
    let events = ok_json(
        &world.home,
        &worktree,
        &["events", "--kind", "session.gate.completed", "--json"],
    );
    let completed = events["data"]["events"]
        .as_array()
        .expect("events")
        .last()
        .expect("gate completed");
    assert_eq!(completed["kind"], "session.gate.completed");
    assert_eq!(
        completed["data"]["high_risk_paths"],
        json!(["crates/core/lib.rs"])
    );
    assert_eq!(completed["data"]["extra_approval_required"], true);

    let landed = xqua(&world.home, &worktree, &["session", "land", &id, "--json"]);
    assert_eq!(landed.status.code(), Some(4));
    let landed = envelope(&landed);
    assert_eq!(
        landed["error"]["code"],
        "session.high_risk_approval_missing"
    );
    assert_eq!(
        landed["error"]["detail"]["paths"],
        json!(["crates/core/lib.rs"])
    );
    let status = ok_json(
        &world.home,
        &worktree,
        &["session", "status", &id, "--json"],
    );
    assert_eq!(status["data"]["record"]["state"], "gated");

    let listed = ok_json(
        &world.home,
        &worktree,
        &[
            "evidence",
            "ls",
            "--session",
            &id,
            "--kind",
            "gate",
            "--json",
        ],
    );
    let gate_id = listed["data"]["records"][0]["id"]
        .as_str()
        .expect("gate")
        .to_string();
    ok_json(
        &world.home,
        &worktree,
        &[
            "evidence",
            "approve",
            &gate_id,
            "--session",
            &rev1,
            "--json",
        ],
    );
    let again = xqua(&world.home, &worktree, &["session", "land", &id, "--json"]);
    assert_eq!(again.status.code(), Some(4));
    assert_eq!(
        envelope(&again)["error"]["code"],
        "session.high_risk_approval_missing"
    );

    let self_approval = xqua(
        &world.home,
        &worktree,
        &["evidence", "approve", &gate_id, "--session", &id, "--json"],
    );
    assert_eq!(self_approval.status.code(), Some(4));
    assert_eq!(
        envelope(&self_approval)["error"]["code"],
        "evidence.self_approval"
    );

    let before = bare_main(&world);
    let head = git(&worktree, &["rev-parse", "HEAD"]);
    approve_from_review(&world, &id, &worktree, "rev2");
    let landed = ok_json(&world.home, &worktree, &["session", "land", &id, "--json"]);
    assert_eq!(landed["data"]["state"], "landed");
    let after = bare_main(&world);
    assert_ne!(after, before);
    assert_eq!(after, head);
}

#[test]
fn test_scope_backward_compat_no_scope_table() {
    for (tag, scope) in [
        ("compat-absent", None),
        (
            "compat-empty",
            Some("\n[scope]\nprotected = []\nhigh_risk = []\n"),
        ),
    ] {
        let world = init_world(tag, &[("README.md", "hi\n")], scope);
        let (id, worktree) = new_work(&world, "s");
        let created = ok_json(
            &world.home,
            &worktree,
            &["session", "status", &id, "--json"],
        );
        assert_eq!(created["data"]["record"]["protected_globs"], json!([]));
        assert_eq!(created["data"]["record"]["high_risk_globs"], json!([]));
        assert_eq!(created["data"]["record"]["extra_approval_required"], false);
        fs::write(worktree.join("README.md"), "changed\n").expect("edit");
        commit_all(&worktree, "change");
        run_check(&world, &id, &worktree);
        approve_from_review(&world, &id, &worktree, "rev1");
        let gated = ok_json(&world.home, &worktree, &["session", "gate", &id, "--json"]);
        assert_eq!(gated["data"]["state"], "gated");
        assert_eq!(gated["data"]["extra_approval_required"], false);
        let before = bare_main(&world);
        let head = git(&worktree, &["rev-parse", "HEAD"]);
        let landed = ok_json(&world.home, &worktree, &["session", "land", &id, "--json"]);
        assert_eq!(landed["data"]["state"], "landed");
        assert_eq!(bare_main(&world), head);
        assert_ne!(head, before);
    }
}

#[test]
fn test_prove_gate_seal_and_refusals() {
    let gates_toml = "\n[gates]\nrequired = [\"prove_qa\"]\n\
        [[gates.checks]]\nname = \"prove_qa\"\nargv = [\"xqua\", \"prove\", \"sim\", \"--builtin\", \"--suite\", \"qa\"]\n\
        [[gates.checks]]\nname = \"aff_check\"\nargv = [\"xqua\", \"prove\", \"--affected\"]\n\
        [[gates.checks]]\nname = \"base_check\"\nargv = [\"xqua\", \"prove\", \"sim\", \"--base\", \"main\"]\n\
        [[gates.checks]]\nname = \"unpinned_check\"\nargv = [\"xqua\", \"prove\", \"formal\", \"--allow-unpinned\"]\n\
        [[gates.checks]]\nname = \"runs_check\"\nargv = [\"xqua\", \"prove\", \"fuzz\", \"--runs\", \"10\"]\n\
        [[gates.checks]]\nname = \"promote_check\"\nargv = [\"xqua\", \"prove\", \"promote\", \"deadbeef\"]\n";
    let root = scratch("prove-gate");
    let home = root.join("home");
    let repo = root.join("repo");
    let workspace = root.join("ws");
    fs::create_dir_all(&home).expect("home");
    fs::write(home.join("config.toml"), "[daemon]\nenabled = false\n").expect("config");
    fs::create_dir_all(&repo).expect("repo");
    fs::create_dir_all(&workspace).expect("workspace");
    git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("README.md"), "hi\n").expect("readme");
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-m", "init"]);

    ok_json(
        &home,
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
        &home,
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
        .expect("repo_id")
        .to_string();
    fs::write(
        workspace.join("xqua.toml"),
        format!(
            "[workspace]\nschema = 1\nname = \"w\"\n\
             members = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [sessions]\nlanding = \"gated\"\n{gates_toml}"
        ),
    )
    .expect("write xqua.toml");
    let world = World {
        home,
        workspace,
        repo_id,
    };
    let (id, worktree) = new_work(&world, "pg");
    fs::write(worktree.join("README.md"), "verified\n").expect("edit");
    let head = commit_all(&worktree, "change");

    // 1. `gate.affected_forbidden`
    for (gate_name, argv) in [
        ("aff_check", vec!["xqua", "prove", "--affected"]),
        ("base_check", vec!["xqua", "prove", "sim", "--base", "main"]),
    ] {
        let mut args = vec!["run", "--in", &id, "--gate", gate_name, "--json", "--"];
        args.extend(argv);
        let out = xqua(&world.home, &worktree, &args);
        assert_eq!(out.status.code(), Some(1), "{gate_name}: {out:?}");
        assert_eq!(envelope(&out)["error"]["code"], "gate.affected_forbidden");
    }

    // 2. `gate.override_forbidden`
    for (gate_name, argv) in [
        (
            "unpinned_check",
            vec!["xqua", "prove", "formal", "--allow-unpinned"],
        ),
        ("runs_check", vec!["xqua", "prove", "fuzz", "--runs", "10"]),
        (
            "promote_check",
            vec!["xqua", "prove", "promote", "deadbeef"],
        ),
    ] {
        let mut args = vec!["run", "--in", &id, "--gate", gate_name, "--json", "--"];
        args.extend(argv);
        let out = xqua(&world.home, &worktree, &args);
        assert_eq!(out.status.code(), Some(1), "{gate_name}: {out:?}");
        assert_eq!(envelope(&out)["error"]["code"], "gate.override_forbidden");
    }

    // 3. Valid `prove_qa` gate seals Anneal-style `EvidenceBody.proof` and lands cleanly.
    let gate_run = ok_json(
        &world.home,
        &worktree,
        &[
            "run",
            "--in",
            &id,
            "--gate",
            "prove_qa",
            "--json",
            "--",
            "xqua",
            "prove",
            "sim",
            "--builtin",
            "--suite",
            "qa",
        ],
    );
    assert_eq!(gate_run["data"]["exit"], 0);

    let listed = ok_json(
        &world.home,
        &worktree,
        &[
            "evidence",
            "ls",
            "--session",
            &id,
            "--kind",
            "gate",
            "--json",
        ],
    );
    let gate_id = listed["data"]["records"]
        .as_array()
        .expect("records")
        .last()
        .and_then(|row| row["id"].as_str())
        .expect("gate_id")
        .to_string();
    let shown = ok_json(
        &world.home,
        &worktree,
        &["evidence", "show", &gate_id, "--json"],
    );
    let proof = &shown["data"]["body"]["proof"];
    assert!(
        proof["proven"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "sim:builtin:qa:dst_checked")
    );
    assert!(
        proof["witness_digest"]
            .as_str()
            .is_some_and(|s| s.len() == 64)
    );
    ok_json(&world.home, &worktree, &["evidence", "verify", "--json"]);

    approve_from_review(&world, &id, &worktree, "rev1");
    let gated = ok_json(&world.home, &worktree, &["session", "gate", &id, "--json"]);
    assert_eq!(gated["data"]["state"], "gated");
    let landed = ok_json(&world.home, &worktree, &["session", "land", &id, "--json"]);
    assert_eq!(landed["data"]["state"], "landed");
    assert_eq!(bare_main(&world), head);
}

#[test]
fn session_exec_runs_confined_program_and_forbids_home_grant() {
    let world = init_world("session-exec-basic", &[("src/a.rs", "fn a() {}\n")], None);
    let created = ok_json(
        &world.home,
        &world.workspace,
        &[
            "session",
            "new",
            "--workspace",
            "w",
            "--slug",
            "exec-s",
            "--json",
        ],
    );
    let sid = created["data"]["id"].as_str().expect("id");
    let wt = PathBuf::from(
        created["data"]["repos"][0]["worktree"]
            .as_str()
            .expect("wt"),
    );
    ok_json(
        &world.home,
        &world.workspace,
        &["session", "open", sid, "--json"],
    );

    let ran = ok_json(
        &world.home,
        &world.workspace,
        &[
            "session",
            "exec",
            "--session",
            sid,
            "--env",
            "GREETING=hello",
            "--json",
            "--",
            "git",
            "--version",
        ],
    );
    assert_eq!(ran["v"], 1);
    assert_eq!(ran["ok"], true);
    assert_eq!(ran["command"], "session.exec");
    assert_eq!(ran["data"]["session"], sid);
    assert_eq!(ran["data"]["exit"], 0);
    assert!(
        ran["data"]["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("git version"),
        "{ran}"
    );

    // Granting ~/.xqua internals via --ro-path or --rw-path is refused.
    let denied_home = xqua(
        &world.home,
        &world.workspace,
        &[
            "session",
            "exec",
            "--session",
            sid,
            "--ro-path",
            world.home.to_str().expect("utf8"),
            "--json",
            "--",
            "git",
            "--version",
        ],
    );
    assert_eq!(denied_home.status.code(), Some(1), "{denied_home:?}");
    let denied_env = envelope(&denied_home);
    assert_eq!(denied_env["ok"], false);
    assert!(
        denied_env["error"]["code"]
            .as_str()
            .unwrap_or("")
            .starts_with("grant."),
        "{denied_env}"
    );

    // Running inside the worktree without --session auto-detects the session.
    let auto_ran = ok_json(
        &world.home,
        &wt,
        &["session", "exec", "--json", "--", "git", "--version"],
    );
    assert_eq!(auto_ran["data"]["session"], sid);
    assert_eq!(auto_ran["data"]["exit"], 0);
}

#[cfg(unix)]
#[test]
fn session_exec_writes_worktree_and_tmpdir_and_honors_ro_path() {
    let world = init_world("session-exec-unix", &[("src/a.rs", "fn a() {}\n")], None);
    let extra_ro = world.workspace.parent().expect("root").join("extra-ro");
    fs::create_dir_all(&extra_ro).expect("extra-ro");
    fs::write(extra_ro.join("note.txt"), "external-ro-ok\n").expect("note");

    let created = ok_json(
        &world.home,
        &world.workspace,
        &[
            "session",
            "new",
            "--workspace",
            "w",
            "--slug",
            "exec-unix",
            "--json",
        ],
    );
    let sid = created["data"]["id"].as_str().expect("id");
    let wt = PathBuf::from(
        created["data"]["repos"][0]["worktree"]
            .as_str()
            .expect("wt"),
    );
    ok_json(
        &world.home,
        &world.workspace,
        &["session", "open", sid, "--json"],
    );

    let script = format!(
        "echo wrote > created.txt && echo tmp > \"$TMPDIR/t.txt\" && cat \"{}/note.txt\"",
        extra_ro.display()
    );
    let ran = ok_json(
        &world.home,
        &world.workspace,
        &[
            "session",
            "exec",
            "--session",
            sid,
            "--ro-path",
            extra_ro.to_str().expect("utf8"),
            "--json",
            "--",
            "sh",
            "-c",
            &script,
        ],
    );
    assert_eq!(ran["data"]["exit"], 0, "{ran}");
    assert_eq!(
        ran["data"]["stdout"].as_str().unwrap_or("").trim(),
        "external-ro-ok"
    );
    assert_eq!(
        fs::read_to_string(wt.join("created.txt")).expect("created.txt"),
        "wrote\n"
    );

    // Non-zero exit code is forwarded directly and ok is false in JSON.
    let fail = xqua(
        &world.home,
        &world.workspace,
        &[
            "session",
            "exec",
            "--session",
            sid,
            "--json",
            "--",
            "sh",
            "-c",
            "exit 7",
        ],
    );
    assert_eq!(fail.status.code(), Some(7), "{fail:?}");
    let fail_env = envelope(&fail);
    assert_eq!(fail_env["ok"], false);
    assert_eq!(fail_env["data"]["exit"], 7);
}

#[cfg(unix)]
#[test]
fn multi_repo_sandboxed_gate_reads_sibling_worktree() {
    let root = scratch("multi-repo-sibling-gate");
    let home = root.join("home");
    let repo_a = root.join("repo-a");
    let repo_b = root.join("repo-b");
    let ws = root.join("ws");
    fs::create_dir_all(&home).expect("home");
    fs::write(home.join("config.toml"), "[daemon]\nenabled = false\n").expect("config");
    fs::create_dir_all(&repo_a).expect("repo-a");
    fs::create_dir_all(&repo_b).expect("repo-b");
    fs::create_dir_all(&ws).expect("ws");

    fs::write(repo_a.join("a.txt"), "a\n").expect("a");
    git(&repo_a, &["init", "-b", "main"]);
    git(&repo_a, &["add", "-A"]);
    git(&repo_a, &["commit", "-m", "init a"]);

    fs::write(repo_b.join("sibling.txt"), "sibling-data\n").expect("sibling");
    git(&repo_b, &["init", "-b", "main"]);
    git(&repo_b, &["add", "-A"]);
    git(&repo_b, &["commit", "-m", "init b"]);

    ok_json(
        &home,
        &ws,
        &[
            "workspace",
            "init",
            ws.to_str().expect("utf8"),
            "--name",
            "w",
            "--json",
        ],
    );
    ok_json(
        &home,
        &ws,
        &[
            "workspace",
            "add",
            repo_a.to_str().expect("utf8"),
            "--pin",
            "main",
            "--json",
        ],
    );
    ok_json(
        &home,
        &ws,
        &[
            "workspace",
            "add",
            repo_b.to_str().expect("utf8"),
            "--pin",
            "main",
            "--json",
        ],
    );

    let mut toml = fs::read_to_string(ws.join("xqua.toml")).expect("xqua.toml");
    if let Some(pos) = toml.find("[gates]") {
        toml.truncate(pos);
    }
    toml.push_str(
        "\n[gates]\nrequired = [\"cross\"]\n\
         [[gates.checks]]\nname = \"cross\"\n\
         argv = [\"sh\", \"-c\", \"test -f ../repo-b/sibling.txt && grep -q sibling-data ../repo-b/sibling.txt\"]\n",
    );
    fs::write(ws.join("xqua.toml"), toml).expect("write xqua.toml");

    let created = ok_json(
        &home,
        &ws,
        &[
            "session",
            "new",
            "--workspace",
            "w",
            "--slug",
            "sibling-ro",
            "--json",
        ],
    );
    let sid = created["data"]["id"].as_str().expect("id");
    ok_json(&home, &ws, &["session", "open", sid, "--json"]);

    let wt_a = created["data"]["repos"]
        .as_array()
        .expect("repos")
        .iter()
        .find_map(|entry| {
            let wt = PathBuf::from(entry["worktree"].as_str()?);
            (wt.file_name().and_then(|n| n.to_str()) == Some("repo-a")).then_some(wt)
        })
        .expect("repo-a worktree");

    let gate = ok_json(
        &home,
        &wt_a,
        &["run", "--in", sid, "--gate", "cross", "--json"],
    );
    assert_eq!(gate["data"]["exit"], 0, "{gate}");
}

#[cfg(unix)]
#[test]
fn run_gate_exports_unkeyed_budget_env_vars() {
    let dir = xqua_test_support::scratch("gate-budget-env");
    let home = common::fresh_home(&dir);
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).expect("mkdir ws");
    fs::write(
        ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"g\"\nmembers = []\n\n\
         [gates]\nrequired = [\"budget\"]\n\
         [[gates.checks]]\nname = \"budget\"\n\
         argv = [\"sh\", \"-c\", \"test -n \\\"$XQUA_EFFECTIVE_JOBS\\\" && test -n \\\"$XQUA_CPU_BUDGET\\\" && test -n \\\"$XQUA_MEMORY_BUDGET_BYTES\\\"\"]\n",
    )
    .expect("write xqua.toml");
    git(&ws, &["init", "-b", "main"]);
    git(&ws, &["add", "-A"]);
    git(&ws, &["commit", "-m", "init"]);

    let mut cmd = common::command(&home, &ws);
    let out = cmd
        .env("XQUA_JOBS", "2")
        .args(["run", "--gate", "budget", "--json"])
        .output()
        .expect("run gate");
    assert!(
        out.status.success(),
        "gate should see budget env vars:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
