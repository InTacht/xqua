//! `xqua session lease claim|release|ls`, `--namespace`, and status leases.

use std::{
    fs,
    path::{Path, PathBuf},
};

use serde_json::Value;

mod common;

use common::{git, json_out as envelope, xqua};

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

fn err_json(home: &Path, cwd: &Path, args: &[&str], exit: i32, code: &str) {
    let output = xqua(home, cwd, args);
    assert_eq!(
        output.status.code(),
        Some(exit),
        "xqua {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(envelope(&output)["error"]["code"], code, "xqua {args:?}");
}

struct World {
    home: PathBuf,
    workspace: PathBuf,
    repo_id: String,
}

fn init_world(tag: &str) -> World {
    let root = xqua_test_support::scratch(tag);
    let home = root.join("home");
    let repo = root.join("repo");
    let workspace = root.join("ws");
    fs::create_dir_all(&home).expect("home");
    fs::write(home.join("config.toml"), "[daemon]\nenabled = false\n").expect("config");
    fs::create_dir_all(repo.join("src")).expect("repo");
    fs::create_dir_all(&workspace).expect("workspace");
    fs::write(repo.join("src/a.rs"), "a\n").expect("file");
    fs::write(repo.join("README.md"), "r\n").expect("file");
    git(&repo, &["init", "-b", "main"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-m", "init"]);
    let ws = workspace.to_str().expect("utf8");
    ok_json(
        &home,
        &workspace,
        &["workspace", "init", ws, "--name", "w", "--json"],
    );
    let added = ok_json(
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
    let repo_id = fs::read_to_string(workspace.join("xqua.toml"))
        .expect("toml")
        .split("repo = \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("member repo id in {added}"))
        .to_string();
    World {
        home,
        workspace,
        repo_id,
    }
}

fn new_session(world: &World, slug: &str, namespace: Option<&str>) -> Value {
    let mut args = vec![
        "session",
        "new",
        "--workspace",
        "w",
        "--slug",
        slug,
        "--json",
    ];
    if let Some(namespace) = namespace {
        args.extend(["--namespace", namespace]);
    }
    ok_json(&world.home, &world.workspace, &args)["data"].clone()
}

fn id_of(record: &Value) -> String {
    record["id"].as_str().expect("id").to_string()
}

fn lease_count(world: &World, extra: &[&str]) -> usize {
    let mut args = vec!["session", "lease", "ls", "--json"];
    args.extend_from_slice(extra);
    ok_json(&world.home, &world.workspace, &args)["data"]["leases"]
        .as_array()
        .expect("leases")
        .len()
}

#[test]
fn cli_session_lease_claim_release_ls_json() {
    let world = init_world("lease-cli");
    let (home, ws) = (&world.home, &world.workspace);
    let a = id_of(&new_session(&world, "a", Some("swarm")));
    let b = id_of(&new_session(&world, "b", None));
    assert!(!home.join("state/leases").exists());
    assert_eq!(lease_count(&world, &[]), 0);

    let claim = ok_json(
        home,
        ws,
        &[
            "session", "lease", "claim", &a, "--path", "src/**", "--json",
        ],
    );
    let data = &claim["data"];
    assert_eq!(data["session"], a.as_str());
    assert_eq!(data["namespace"], "swarm");
    assert_eq!(data["repo_id"], world.repo_id.as_str());
    assert_eq!(data["epoch"], 1);
    assert_eq!(data["claimed"], serde_json::json!(["src/**"]));
    assert_eq!(data["already_held"], serde_json::json!([]));
    assert_eq!(data["reaped"], serde_json::json!([]));

    let again = ok_json(
        home,
        ws,
        &[
            "session", "lease", "claim", &a, "--path", "src/a.rs", "--json",
        ],
    );
    assert_eq!(
        again["data"]["already_held"],
        serde_json::json!(["src/a.rs"])
    );

    err_json(
        home,
        ws,
        &[
            "session", "lease", "claim", &b, "--path", "src/a.rs", "--json",
        ],
        2,
        "lease.conflict",
    );
    err_json(
        home,
        ws,
        &["session", "lease", "claim", &b, "--path", "../x", "--json"],
        1,
        "lease.bad_path",
    );
    err_json(
        home,
        ws,
        &["session", "lease", "claim", &b, "--json"],
        1,
        "lease.bad_path",
    );

    let listed = ok_json(home, ws, &["session", "lease", "ls", "--json"]);
    let leases = listed["data"]["leases"].as_array().expect("leases");
    assert_eq!(leases.len(), 1);
    let lease = &leases[0];
    assert_eq!(lease["repo_id"], world.repo_id.as_str());
    assert_eq!(lease["path"], "src/**");
    assert_eq!(lease["session"], a.as_str());
    assert_eq!(lease["slug"], "a");
    assert_eq!(lease["namespace"], "swarm");
    assert_eq!(lease["seq"], 1);
    assert_eq!(lease["stale"], false);
    assert!(lease["claimed_at"].is_string());
    assert_eq!(lease_count(&world, &["--namespace", "swarm"]), 1);
    assert_eq!(lease_count(&world, &["--namespace", "default"]), 0);
    assert_eq!(lease_count(&world, &["--session", &b]), 0);
    assert_eq!(lease_count(&world, &["--repo", &world.repo_id]), 1);

    let partial = ok_json(
        home,
        ws,
        &[
            "session", "lease", "release", &a, "--path", "docs/**", "--json",
        ],
    );
    assert_eq!(partial["data"]["released"], serde_json::json!([]));
    assert_eq!(partial["data"]["not_held"], serde_json::json!(["docs/**"]));

    let released = ok_json(home, ws, &["session", "lease", "release", &a, "--json"]);
    assert_eq!(released["data"]["session"], a.as_str());
    assert_eq!(released["data"]["released"], serde_json::json!(["src/**"]));
    assert_eq!(
        released["data"]["repo_ids"],
        serde_json::json!([world.repo_id])
    );
    assert_eq!(lease_count(&world, &[]), 0);

    ok_json(
        home,
        ws,
        &[
            "session", "lease", "claim", &b, "--path", "src/a.rs", "--json",
        ],
    );
    assert_eq!(lease_count(&world, &["--session", &b]), 1);
}

#[test]
fn cli_session_new_ls_namespace_filter() {
    let world = init_world("lease-ns");
    let (home, ws) = (&world.home, &world.workspace);
    let alpha = new_session(&world, "alpha-1", Some("alpha"));
    assert_eq!(alpha["namespace"], "alpha");
    let plain = new_session(&world, "plain-1", None);
    assert_eq!(plain["namespace"], "default");

    let all = ok_json(home, ws, &["session", "ls", "--json"]);
    let rows = all["data"]["sessions"].as_array().expect("sessions");
    assert_eq!(rows.len(), 2);
    for row in rows {
        let expected = if row["id"] == alpha["id"] {
            "alpha"
        } else {
            "default"
        };
        assert_eq!(row["namespace"], expected);
    }

    let filtered = ok_json(
        home,
        ws,
        &["session", "ls", "--namespace", "alpha", "--json"],
    );
    let rows = filtered["data"]["sessions"].as_array().expect("sessions");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], alpha["id"]);
    let empty = ok_json(
        home,
        ws,
        &["session", "ls", "--namespace", "beta", "--json"],
    );
    assert_eq!(empty["data"]["sessions"], serde_json::json!([]));

    err_json(
        home,
        ws,
        &["session", "ls", "--namespace", "Bad_NS", "--json"],
        1,
        "session.bad_namespace",
    );
    err_json(
        home,
        ws,
        &[
            "session",
            "new",
            "--workspace",
            "w",
            "--slug",
            "bad-ns",
            "--namespace=-x",
            "--json",
        ],
        1,
        "session.bad_namespace",
    );
}

#[test]
fn cli_session_status_lists_leases_via_sessions_leases() {
    let world = init_world("lease-status");
    let (home, ws) = (&world.home, &world.workspace);
    let a = id_of(&new_session(&world, "a", Some("swarm")));
    let b = id_of(&new_session(&world, "b", Some("swarm")));

    let before = ok_json(home, ws, &["session", "status", &a, "--json"]);
    assert_eq!(before["data"]["leases"], serde_json::json!([]));
    assert_eq!(before["data"]["record"]["namespace"], "swarm");
    assert!(
        !home.join("state/leases").exists(),
        "status must never create lease state"
    );

    ok_json(
        home,
        ws,
        &[
            "session", "lease", "claim", &a, "--path", "src/a.rs", "--path", "docs/**", "--json",
        ],
    );
    ok_json(
        home,
        ws,
        &[
            "session",
            "lease",
            "claim",
            &b,
            "--path",
            "README.md",
            "--json",
        ],
    );

    let status = ok_json(home, ws, &["session", "status", &a, "--json"]);
    let leases = status["data"]["leases"].as_array().expect("leases");
    let mut paths: Vec<&str> = leases
        .iter()
        .map(|lease| {
            assert_eq!(lease["session"], a.as_str());
            assert_eq!(lease["repo_id"], world.repo_id.as_str());
            assert_eq!(lease["stale"], false);
            lease["path"].as_str().expect("path")
        })
        .collect();
    paths.sort_unstable();
    assert_eq!(paths, ["docs/**", "src/a.rs"]);
}

#[test]
fn cli_multi_repo_per_repo_base_and_shared_root_clones() {
    let root = xqua_test_support::scratch("multi-repo-base-shared-root");
    let home = root.join("home");
    let repo_a = root.join("repo-a");
    let repo_b = root.join("repo-b");
    let ws = root.join("ws");
    fs::create_dir_all(&home).expect("home");
    fs::write(home.join("config.toml"), "[daemon]\nenabled = false\n").expect("config");
    fs::create_dir_all(&repo_a).expect("repo-a");
    fs::create_dir_all(&ws).expect("ws");

    // Initialize repo-a and clone it to repo-b so both share an identical root commit.
    fs::write(repo_a.join("README.md"), "template\n").expect("template");
    git(&repo_a, &["init", "-b", "main"]);
    git(&repo_a, &["add", "-A"]);
    git(&repo_a, &["commit", "-m", "template root"]);
    git(
        &root,
        &[
            "clone",
            repo_a.to_str().expect("utf8"),
            repo_b.to_str().expect("utf8"),
        ],
    );

    // Create distinct feature branches in each repo.
    git(&repo_a, &["checkout", "-b", "feat-a"]);
    fs::write(repo_a.join("a.txt"), "from-feat-a\n").expect("a.txt");
    git(&repo_a, &["add", "-A"]);
    git(&repo_a, &["commit", "-m", "feat-a"]);
    git(&repo_a, &["checkout", "main"]);

    git(&repo_b, &["checkout", "-b", "feat-b"]);
    fs::write(repo_b.join("b.txt"), "from-feat-b\n").expect("b.txt");
    git(&repo_b, &["add", "-A"]);
    git(&repo_b, &["commit", "-m", "feat-b"]);
    git(&repo_b, &["checkout", "main"]);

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
    // Both template clones register cleanly without repo.provisional_conflict.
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

    // Per-repo --base <repo>=<ref> selects independent base branches per member.
    let created = ok_json(
        &home,
        &ws,
        &[
            "session",
            "new",
            "--workspace",
            "w",
            "--slug",
            "per-repo-base",
            "--base",
            "repo-a=feat-a",
            "--base",
            "repo-b=feat-b",
            "--json",
        ],
    );
    let repos = created["data"]["repos"].as_array().expect("repos");
    assert_eq!(repos.len(), 2, "{created}");
    let mut saw_a = false;
    let mut saw_b = false;
    for entry in repos {
        let wt = PathBuf::from(entry["worktree"].as_str().expect("worktree"));
        let name = wt.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == "repo-a" {
            assert_eq!(entry["base_ref"], "feat-a");
            assert!(wt.join("a.txt").exists(), "feat-a file must be checked out");
            saw_a = true;
        } else if name == "repo-b" {
            assert_eq!(entry["base_ref"], "feat-b");
            assert!(wt.join("b.txt").exists(), "feat-b file must be checked out");
            saw_b = true;
        }
    }
    assert!(saw_a && saw_b, "expected both repo-a and repo-b: {created}");

    // Uniform --base main continues to work across all members.
    let uniform = ok_json(
        &home,
        &ws,
        &[
            "session",
            "new",
            "--workspace",
            "w",
            "--slug",
            "uniform-base",
            "--base",
            "main",
            "--json",
        ],
    );
    for entry in uniform["data"]["repos"].as_array().expect("repos") {
        assert_eq!(entry["base_ref"], "main");
    }

    // Unknown repo label or malformed --base fails closed.
    err_json(
        &home,
        &ws,
        &[
            "session",
            "new",
            "--workspace",
            "w",
            "--slug",
            "bad-repo",
            "--base",
            "nope=main",
            "--json",
        ],
        1,
        "session.repo_unknown",
    );
    err_json(
        &home,
        &ws,
        &[
            "session",
            "new",
            "--workspace",
            "w",
            "--slug",
            "bad-base",
            "--base",
            "=main",
            "--json",
        ],
        1,
        "session.bad_base",
    );
}
