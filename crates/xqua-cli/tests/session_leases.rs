//! `xqua session lease claim|release|ls`, `--namespace`, and status leases.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::Value;

fn git(cwd: &Path, args: &[&str]) {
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

fn xqua(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xqua"))
        .env("XQUA_HOME", home)
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("run xqua")
}

fn envelope(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout was not JSON ({error}): {} / stderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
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
