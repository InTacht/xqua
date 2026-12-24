//! `xqua session queue enter|step|leave|ls`: gate runs inside `step`, FIFO
//! landing, `--wait`, and post-rebase freshness of warm intel and test
//! records (I7).

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::{Value, json};

mod common;

use common::json_out as envelope;

fn git(cwd: &Path, args: &[&str]) -> String {
    common::git_out(cwd, args)
}

fn command(home: &Path, cwd: &Path, args: &[&str]) -> Command {
    let mut command = common::command(home, cwd);
    command
        .env_remove("CI")
        .env_remove("GITHUB_ACTIONS")
        .env_remove("XQUA_NO_DAEMON")
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("RUSTC")
        .args(args);
    command
}

fn xqua(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    command(home, cwd, args).output().expect("run xqua")
}

fn ok_json(home: &Path, cwd: &Path, args: &[&str]) -> Value {
    let output = xqua(home, cwd, args);
    assert_eq!(
        output.status.code(),
        Some(0),
        "xqua {args:?} failed: {} / {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    envelope(&output)["data"].clone()
}

fn err_json(home: &Path, cwd: &Path, args: &[&str], exit: i32, code: &str) -> Value {
    let output = xqua(home, cwd, args);
    let value = envelope(&output);
    assert_eq!(
        output.status.code(),
        Some(exit),
        "xqua {args:?}: {value} / {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(value["error"]["code"], code, "xqua {args:?}: {value}");
    value
}

struct World {
    home: PathBuf,
    workspace: PathBuf,
    repo_id: String,
    gate_argv: Vec<String>,
}

/// One repo seeded with `files`, a workspace `w` whose single required gate
/// `check` runs `gate_argv`, plus `extra_toml` appended to `xqua.toml`.
fn init_world(
    tag: &str,
    files: &[(&str, &str)],
    gate_argv: &[&str],
    extra_toml: &str,
    daemon: bool,
) -> World {
    let root = xqua_test_support::scratch(tag);
    let home = root.join("home");
    let repo = root.join("repo");
    let workspace = root.join("ws");
    fs::create_dir_all(&home).expect("home");
    if !daemon {
        fs::write(home.join("config.toml"), "[daemon]\nenabled = false\n").expect("config");
    }
    fs::create_dir_all(&repo).expect("repo");
    fs::create_dir_all(&workspace).expect("workspace");
    for (path, body) in files {
        let full = repo.join(path);
        fs::create_dir_all(full.parent().expect("parent")).expect("parent");
        fs::write(&full, body).expect("file");
    }
    git(&repo, &["init", "-b", "main"]);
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
    let repo_id = fs::read_to_string(workspace.join("xqua.toml"))
        .expect("toml")
        .split("repo = \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("member repo id")
        .to_string();
    let argv = serde_json::to_string(gate_argv).expect("argv");
    fs::write(
        workspace.join("xqua.toml"),
        format!(
            "[workspace]\nschema = 1\nname = \"w\"\n\
             members = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [sessions]\nlanding = \"gated\"\n\n\
             [gates]\nrequired = [\"check\"]\n\
             [[gates.checks]]\nname = \"check\"\nargv = {argv}\n{extra_toml}"
        ),
    )
    .expect("rewrite toml");
    World {
        home,
        workspace,
        repo_id,
        gate_argv: gate_argv.iter().map(|arg| arg.to_string()).collect(),
    }
}

/// An opened work session: `(id, worktree)`.
fn new_work(world: &World, slug: &str, namespace: &str) -> (String, PathBuf) {
    let created = ok_json(
        &world.home,
        &world.workspace,
        &[
            "session",
            "new",
            "--workspace",
            "w",
            "--slug",
            slug,
            "--namespace",
            namespace,
            "--json",
        ],
    );
    let id = created["id"].as_str().expect("id").to_string();
    let worktree = PathBuf::from(created["repos"][0]["worktree"].as_str().expect("worktree"));
    ok_json(&world.home, &worktree, &["session", "open", &id, "--json"]);
    (id, worktree)
}

fn edit_commit(worktree: &Path, edits: &[(&str, &str)]) -> String {
    for (path, body) in edits {
        let full = worktree.join(path);
        fs::create_dir_all(full.parent().expect("parent")).expect("parent");
        fs::write(full, body).expect("edit");
        git(worktree, &["add", "--", path]);
    }
    git(worktree, &["commit", "-m", "edit"]);
    git(worktree, &["rev-parse", "HEAD"])
}

fn run_gate(world: &World, id: &str, worktree: &Path) {
    let mut args = vec!["run", "--in", id, "--gate", "check", "--json", "--"];
    args.extend(world.gate_argv.iter().map(String::as_str));
    ok_json(&world.home, worktree, &args);
}

/// Approve the latest gate record of `work_id` from a fresh review session.
fn approve_latest(world: &World, work_id: &str, worktree: &Path, slug: &str) {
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
    let gate_id = listed["records"]
        .as_array()
        .and_then(|records| records.last())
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
            review["id"].as_str().expect("review id"),
            "--json",
        ],
    );
}

/// A Gated session whose single commit applies `edits`: `(id, worktree, head)`.
fn gated_work(
    world: &World,
    slug: &str,
    namespace: &str,
    edits: &[(&str, &str)],
) -> (String, PathBuf, String) {
    let (id, worktree) = new_work(world, slug, namespace);
    let head = edit_commit(&worktree, edits);
    run_gate(world, &id, &worktree);
    approve_latest(world, &id, &worktree, &format!("{slug}-rev"));
    let gated = ok_json(&world.home, &worktree, &["session", "gate", &id, "--json"]);
    assert_eq!(gated["state"], "gated", "{gated}");
    (id, worktree, head)
}

fn bare_main(world: &World) -> String {
    let bare = world
        .home
        .join("git")
        .join(format!("{}.git", world.repo_id));
    git(&bare, &["rev-parse", "refs/heads/main"])
}

fn queue(world: &World, args: &[&str]) -> Value {
    let mut full = vec!["session", "queue"];
    full.extend_from_slice(args);
    full.push("--json");
    ok_json(&world.home, &world.workspace, &full)
}

fn queue_entries(world: &World, extra: &[&str]) -> Vec<Value> {
    let mut args = vec!["ls"];
    args.extend_from_slice(extra);
    queue(world, &args)["queue"]
        .as_array()
        .expect("queue")
        .clone()
}

fn state_of(world: &World, id: &str) -> Value {
    ok_json(
        &world.home,
        &world.workspace,
        &["session", "status", id, "--json"],
    )
}

const TEXT_FILES: &[(&str, &str)] = &[("a.txt", "0\n"), ("b.txt", "0\n"), ("c.txt", "0\n")];

#[test]
fn cli_session_queue_enter_step_ls_leave_json() {
    let world = init_world("queue-cli", TEXT_FILES, &["true"], "", false);
    let (home, ws) = (&world.home, &world.workspace);
    let (id, _worktree, head) = gated_work(&world, "s", "swarm", &[("a.txt", "A\n")]);
    let before = state_of(&world, &id);
    assert_eq!(before["queue"], Value::Null, "{before}");
    assert!(
        !home.join("state/leases").exists(),
        "status of a never-queued session creates no queue state"
    );

    let entered = queue(&world, &["enter", &id]);
    assert_eq!(entered["session"], id.as_str());
    assert_eq!(entered["namespace"], "swarm");
    assert_eq!(entered["repo_id"], world.repo_id.as_str());
    assert_eq!(entered["pin"], "main");
    assert_eq!(entered["position"], 0);
    assert_eq!(entered["phase"], "waiting");
    let seq = entered["seq"].as_u64().expect("seq");
    let again = queue(&world, &["enter", &id]);
    assert_eq!(again["seq"], seq, "a live entry re-enters idempotently");

    let listed = queue_entries(&world, &[]);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["session"], id.as_str());
    assert_eq!(listed[0]["slug"], "s");
    assert_eq!(listed[0]["stale"], false);
    assert_eq!(queue_entries(&world, &["--namespace", "swarm"]).len(), 1);
    assert_eq!(queue_entries(&world, &["--namespace", "default"]).len(), 0);
    assert_eq!(queue_entries(&world, &["--repo", &world.repo_id]).len(), 1);
    err_json(
        home,
        ws,
        &["session", "queue", "ls", "--namespace", "Bad_NS", "--json"],
        1,
        "session.bad_namespace",
    );
    let status = state_of(&world, &id);
    assert_eq!(status["queue"]["phase"], "waiting", "{status}");
    assert_eq!(status["queue"]["seq"], seq);

    err_json(
        home,
        ws,
        &["session", "land", &id, "--json"],
        2,
        "queue.enqueued",
    );
    assert_ne!(bare_main(&world), head, "plain land moved no ref");

    let left = queue(&world, &["leave", &id]);
    assert_eq!(left["session"], id.as_str());
    assert!(queue_entries(&world, &[]).is_empty());
    assert_eq!(state_of(&world, &id)["queue"], Value::Null);
    err_json(
        home,
        ws,
        &["session", "queue", "step", &id, "--json"],
        1,
        "queue.not_enqueued",
    );

    let (active, _) = new_work(&world, "active", "default");
    err_json(
        home,
        ws,
        &["session", "queue", "enter", &active, "--json"],
        1,
        "queue.bad_state",
    );
    err_json(
        home,
        ws,
        &["session", "queue", "enter", "nothex", "--json"],
        1,
        "session.bad_id",
    );

    queue(&world, &["enter", &id]);
    let landed = queue(&world, &["step", &id]);
    assert_eq!(landed["step"], "landed", "{landed}");
    assert_eq!(
        landed["landed_commit"],
        head.as_str(),
        "a head at the tip lands without a rebase; cleanup removes the worktree"
    );
    assert_eq!(landed["session"], id.as_str());
    assert_eq!(landed["repo_id"], world.repo_id.as_str());
    assert_eq!(landed["pin"], "main");
    assert_eq!(landed["carry"], false);
    assert_eq!(bare_main(&world), head);
    assert_eq!(state_of(&world, &id)["record"]["state"], "landed");
    assert!(queue_entries(&world, &[]).is_empty());
}

#[test]
fn cli_queue_step_runs_required_gates_and_lands() {
    let world = init_world(
        "queue-gates",
        TEXT_FILES,
        &["sh", "-c", "! { grep -q A a.txt && grep -q C c.txt; }"],
        "",
        false,
    );
    let (home, ws) = (&world.home, &world.workspace);
    let (a, _, a_head) = gated_work(&world, "a", "default", &[("a.txt", "A\n")]);
    let (b, b_wt, b_head) = gated_work(&world, "b", "default", &[("b.txt", "B\n")]);
    let (c, _, _) = gated_work(&world, "c", "default", &[("c.txt", "C\n")]);
    for (id, position) in [(&a, 0), (&b, 1), (&c, 2)] {
        assert_eq!(queue(&world, &["enter", id])["position"], position);
    }

    let waiting = queue(&world, &["step", &b]);
    assert_eq!(waiting["step"], "waiting", "{waiting}");
    assert_eq!(waiting["ahead"], a.as_str());
    assert_eq!(waiting["position"], 1);

    let landed = queue(&world, &["step", &a]);
    assert_eq!(landed["step"], "landed", "{landed}");
    assert_eq!(landed["landed_commit"], a_head.as_str());
    assert_eq!(bare_main(&world), a_head);

    let parked = queue(&world, &["step", &b]);
    let rebased = git(&b_wt, &["rev-parse", "HEAD"]);
    assert_ne!(rebased, b_head, "the queue rebased b onto a");
    assert_eq!(git(&b_wt, &["rev-parse", "HEAD^"]), a_head);
    assert_eq!(
        parked["step"], "awaiting_approval",
        "fresh policy parks the rebased subject: {parked}"
    );
    assert_eq!(parked["phase"], "approval");
    assert_eq!(parked["head"], rebased.as_str());
    assert_eq!(parked["spec_base"], a_head.as_str());
    assert_eq!(parked["position"], 0);
    assert_eq!(parked["carry"], false);
    assert_eq!(state_of(&world, &b)["record"]["state"], "active");
    let gates = ok_json(
        home,
        ws,
        &[
            "evidence",
            "ls",
            "--session",
            &b,
            "--kind",
            "gate",
            "--json",
        ],
    );
    assert_eq!(
        gates["records"].as_array().expect("records").len(),
        2,
        "step ran the required gate on the rebased head: {gates}"
    );

    let failed = err_json(
        home,
        ws,
        &["session", "queue", "step", &c, "--json"],
        2,
        "queue.gate_failed",
    );
    assert_eq!(
        failed["error"]["detail"]["gate"],
        json!(["check"]),
        "{failed}"
    );
    let tombstone = queue_entries(&world, &[])
        .into_iter()
        .find(|entry| entry["session"] == c.as_str())
        .expect("c tombstone");
    assert_eq!(tombstone["phase"], "ejected");
    assert_eq!(tombstone["reason"], "queue.gate_failed");
    assert_eq!(state_of(&world, &c)["record"]["state"], "active");

    approve_latest(&world, &b, &b_wt, "b-rev2");
    let landed = queue(&world, &["step", &b]);
    assert_eq!(landed["step"], "landed", "{landed}");
    assert_eq!(landed["landed_commit"], rebased.as_str());
    assert_eq!(bare_main(&world), rebased);

    queue(&world, &["leave", &c]);
    assert!(queue_entries(&world, &[]).is_empty());
}

/// Work that is repeated in a queue step shows as more git calls, whatever the
/// load of the machine is.
#[cfg(unix)]
#[test]
fn cli_queue_step_with_a_rebase_and_a_gate_needs_few_git_calls() {
    use std::os::unix::fs::PermissionsExt;

    let world = init_world("queue-git-calls", TEXT_FILES, &["true"], "", false);
    let (a, _, _) = gated_work(&world, "a", "default", &[("a.txt", "A\n")]);
    let (b, _, _) = gated_work(&world, "b", "default", &[("b.txt", "B\n")]);
    for id in [&a, &b] {
        queue(&world, &["enter", id]);
    }
    assert_eq!(queue(&world, &["step", &a])["step"], "landed");

    let bin = world.workspace.with_file_name("bin");
    let calls = world.workspace.with_file_name("git-calls");
    fs::create_dir_all(&bin).expect("bin");
    fs::write(
        bin.join("git"),
        format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\nPATH=${{PATH#*:}}\nexec git \"$@\"\n",
            calls.display()
        ),
    )
    .expect("git wrapper");
    fs::set_permissions(bin.join("git"), fs::Permissions::from_mode(0o755)).expect("chmod");
    let path = std::env::var("PATH").expect("PATH");
    let output = common::command(&world.home, &world.workspace)
        .env("PATH", format!("{}:{path}", bin.display()))
        .args(["session", "queue", "step", &b, "--json"])
        .output()
        .expect("run xqua");
    let step = envelope(&output);
    assert_eq!(step["data"]["step"], "awaiting_approval", "{step}");
    let calls = fs::read_to_string(&calls).expect("calls");
    let count = calls.lines().count();
    // It was 58 when this limit was set.
    assert!((1..=62).contains(&count), "{count} git calls:\n{calls}");
}

/// An entry whose gate the user has not allowed stays in the queue.
#[test]
fn cli_queue_step_waits_for_consent_to_run_a_gate() {
    let world = init_world(
        "queue-consent",
        TEXT_FILES,
        &["true"],
        "network = true\n",
        false,
    );
    let config = world.home.join("config.toml");
    let plain = fs::read_to_string(&config).expect("config");
    common::allow(&world.home, &world.workspace, "network = [\"gate:check\"]");
    let (a, _, _) = gated_work(&world, "a", "default", &[("a.txt", "A\n")]);
    let (b, b_wt, _) = gated_work(&world, "b", "default", &[("b.txt", "B\n")]);
    queue(&world, &["enter", &a]);
    queue(&world, &["enter", &b]);
    fs::write(&config, plain).expect("config");
    // Landing runs nothing, so it needs no consent.
    assert_eq!(queue(&world, &["step", &a])["step"], "landed");

    // The queue rebases b, which then needs its gate again.
    let step = ["session", "queue", "step", &b, "--json"];
    let mut refused = Value::Null;
    for _ in 0..2 {
        refused = err_json(&world.home, &world.workspace, &step, 2, "grant.not_allowed");
        let entries = queue_entries(&world, &[]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0]["session"], b.as_str());
        assert_ne!(entries[0]["phase"], "ejected", "{entries:?}");
    }
    common::append_config(&world.home, &common::printed_entry(&refused));
    let parked = queue(&world, &["step", &b]);
    assert_eq!(parked["step"], "awaiting_approval", "{parked}");
    approve_latest(&world, &b, &b_wt, "b-rev2");
    assert_eq!(queue(&world, &["step", &b])["step"], "landed");
}

/// A path outside the workspaces that a gate can be allowed to read.
#[cfg(unix)]
struct Sdk(PathBuf);

#[cfg(unix)]
impl Drop for Sdk {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
impl Sdk {
    fn new(tag: &str) -> Self {
        Self(xqua_test_support::grantable(tag))
    }

    /// The key that asks for the path, and that allows it in an entry.
    fn key(&self) -> String {
        format!("ro_paths = [{}]", json!(self.0))
    }
}

/// What a gate does is in the file `mode` of its worktree, which git ignores.
#[cfg(unix)]
const MODE_GATE: &[&str] = &[
    "sh",
    "-c",
    "case \"$(cat mode 2>/dev/null)\" in wait) echo $$ > pid; exec sleep 60;; fail) exit 130;; esac",
];

#[cfg(unix)]
const MODE_FILES: &[(&str, &str)] = &[
    (".gitignore", "/mode\n/pid\n"),
    ("a.txt", "0\n"),
    ("b.txt", "0\n"),
];

/// Run one step of `id`, whose gate waits, and end it like Ctrl-C. Returns the
/// error code.
#[cfg(unix)]
fn interrupted_step(world: &World, id: &str, worktree: &Path) -> String {
    use std::{
        process::Stdio,
        time::{Duration, Instant},
    };

    let pid_file = worktree.join("pid");
    let _ = fs::remove_file(&pid_file);
    fs::write(worktree.join("mode"), "wait").expect("mode");
    let step = command(
        &world.home,
        &world.workspace,
        &["session", "queue", "step", id, "--json"],
    )
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .expect("spawn");
    let deadline = Instant::now() + Duration::from_secs(60);
    while !fs::read_to_string(&pid_file).is_ok_and(|text| text.ends_with('\n')) {
        assert!(Instant::now() < deadline, "the gate never ran");
        std::thread::sleep(Duration::from_millis(20));
    }
    let kill = |args: &[&str]| {
        Command::new("kill")
            .args(args)
            .stderr(Stdio::null())
            .status()
            .expect("kill")
            .success()
    };
    let sent = Instant::now();
    assert!(kill(&["-INT", &step.id().to_string()]));
    let output = step.wait_with_output().expect("step");
    assert!(
        sent.elapsed() < Duration::from_secs(30),
        "the step waited for the gate"
    );
    let child = fs::read_to_string(&pid_file).expect("pid");
    assert!(!kill(&["-0", child.trim()]), "the gate still runs");
    let value = envelope(&output);
    assert_eq!(output.status.code(), Some(2), "{value}");
    value["error"]["code"].as_str().expect("code").to_string()
}

#[cfg(unix)]
fn phase_of(world: &World, id: &str) -> Value {
    queue_entries(world, &[])
        .into_iter()
        .find(|entry| entry["session"] == id)
        .expect("entry")["phase"]
        .clone()
}

/// An interrupted gate says nothing about the commit. One that exits 130 by
/// itself failed.
#[test]
#[cfg(unix)]
fn cli_interrupted_queue_step_runs_the_gate_again() {
    let sdk = Sdk::new("queue-interrupt");
    let extra = format!("{}\n", sdk.key());
    let world = init_world("queue-interrupt", MODE_FILES, MODE_GATE, &extra, false);
    common::allow(&world.home, &world.workspace, &sdk.key());
    let (a, _, _) = gated_work(&world, "a", "default", &[("a.txt", "A\n")]);
    let (b, b_wt, _) = gated_work(&world, "b", "default", &[("b.txt", "B\n")]);
    queue(&world, &["enter", &a]);
    queue(&world, &["enter", &b]);
    assert_eq!(queue(&world, &["step", &a])["step"], "landed");

    for _ in 0..2 {
        assert_eq!(interrupted_step(&world, &b, &b_wt), "run.cancelled");
        assert_eq!(phase_of(&world, &b), "gating");
    }
    fs::remove_file(b_wt.join("mode")).expect("mode");
    let parked = queue(&world, &["step", &b]);
    assert_eq!(parked["step"], "awaiting_approval", "{parked}");
    approve_latest(&world, &b, &b_wt, "b-rev2");
    assert_eq!(queue(&world, &["step", &b])["step"], "landed");

    let (c, c_wt, _) = gated_work(&world, "c", "default", &[("c.txt", "C\n")]);
    queue(&world, &["enter", &c]);
    fs::write(c_wt.join("mode"), "fail").expect("mode");
    err_json(
        &world.home,
        &world.workspace,
        &["session", "queue", "step", &c, "--json"],
        2,
        "queue.gate_failed",
    );
    assert_eq!(phase_of(&world, &c), "ejected");
}

/// The gate with path grants handles signals itself. The plain gates after it in
/// the same step, which use the action cache, still end.
#[test]
#[cfg(unix)]
fn cli_interrupt_reaches_a_plain_gate_after_a_granted_one() {
    let sdk = Sdk::new("queue-interrupt-later");
    let world = init_world(
        "queue-interrupt-later",
        MODE_FILES,
        &["true"],
        &format!(
            "{}\n[[gates.checks]]\nname = \"later\"\nargv = {}\n",
            sdk.key(),
            json!(MODE_GATE)
        ),
        false,
    );
    common::allow(&world.home, &world.workspace, &sdk.key());
    let toml = world.workspace.join("xqua.toml");
    let text = fs::read_to_string(&toml).expect("toml");
    let both = text.replace(
        "required = [\"check\"]",
        "required = [\"check\", \"later\"]",
    );
    assert_ne!(both, text);
    fs::write(&toml, both).expect("toml");
    let gated = |slug: &str, path: &str| {
        let (id, worktree) = new_work(&world, slug, "default");
        edit_commit(&worktree, &[(path, "1\n")]);
        run_gate(&world, &id, &worktree);
        approve_latest(&world, &id, &worktree, &format!("{slug}-check"));
        let mut later = vec!["run", "--in", &id, "--gate", "later", "--json", "--"];
        later.extend(MODE_GATE);
        ok_json(&world.home, &worktree, &later);
        approve_latest(&world, &id, &worktree, &format!("{slug}-later"));
        ok_json(&world.home, &worktree, &["session", "gate", &id, "--json"]);
        (id, worktree)
    };
    let (a, _) = gated("a", "a.txt");
    let (b, b_wt) = gated("b", "b.txt");
    queue(&world, &["enter", &a]);
    queue(&world, &["enter", &b]);
    assert_eq!(queue(&world, &["step", &a])["step"], "landed");

    assert_eq!(interrupted_step(&world, &b, &b_wt), "run.cancelled");
    assert_eq!(phase_of(&world, &b), "gating");
}

/// The same for a gate that may not read the paths it asks for.
#[test]
#[cfg(unix)]
fn cli_queue_step_waits_for_consent_to_paths() {
    let sdk = Sdk::new("queue-paths");
    let extra = format!("{}\n", sdk.key());
    let world = init_world("queue-paths", TEXT_FILES, &["true"], &extra, false);
    let config = world.home.join("config.toml");
    let plain = fs::read_to_string(&config).expect("config");
    common::allow(&world.home, &world.workspace, &sdk.key());
    let (a, _, _) = gated_work(&world, "a", "default", &[("a.txt", "A\n")]);
    let (b, b_wt, _) = gated_work(&world, "b", "default", &[("b.txt", "B\n")]);
    queue(&world, &["enter", &a]);
    queue(&world, &["enter", &b]);
    fs::write(&config, plain).expect("config");
    assert_eq!(queue(&world, &["step", &a])["step"], "landed");

    let step = ["session", "queue", "step", &b, "--json"];
    let mut refused = Value::Null;
    for _ in 0..2 {
        refused = err_json(&world.home, &world.workspace, &step, 2, "grant.not_allowed");
        assert_eq!(phase_of(&world, &b), "gating");
    }
    common::append_config(&world.home, &common::printed_entry(&refused));
    let parked = queue(&world, &["step", &b]);
    assert_eq!(parked["step"], "awaiting_approval", "{parked}");
    approve_latest(&world, &b, &b_wt, "b-rev2");
    assert_eq!(queue(&world, &["step", &b])["step"], "landed");
}

#[test]
fn cli_queue_step_wait_timeout_exit_2() {
    let world = init_world("queue-wait", TEXT_FILES, &["true"], "", false);
    let (home, ws) = (&world.home, &world.workspace);
    let (a, _, _) = gated_work(&world, "a", "default", &[("a.txt", "A\n")]);
    let (b, _, _) = gated_work(&world, "b", "default", &[("b.txt", "B\n")]);
    queue(&world, &["enter", &a]);
    queue(&world, &["enter", &b]);

    for bad in ["3601s", "61m", "abc", "s", "1h"] {
        err_json(
            home,
            ws,
            &["session", "queue", "step", &b, "--wait", bad, "--json"],
            1,
            "queue.bad_wait",
        );
    }
    let started = std::time::Instant::now();
    err_json(
        home,
        ws,
        &["session", "queue", "step", &b, "--wait", "1s", "--json"],
        2,
        "queue.wait_timeout",
    );
    assert!(started.elapsed() >= std::time::Duration::from_secs(1));
    let entry = queue_entries(&world, &[])
        .into_iter()
        .find(|entry| entry["session"] == b.as_str())
        .expect("b entry");
    assert_eq!(
        entry["phase"], "waiting",
        "timeout leaves the entry unchanged"
    );
    assert_eq!(entry["position"], 1);

    let landed = queue(&world, &["step", &a, "--wait", "30s"]);
    assert_eq!(landed["step"], "landed", "{landed}");
}

fn rust_files(toolchain: Option<String>) -> Vec<(&'static str, String)> {
    let mut files = vec![
        (
            "Cargo.toml",
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/a\", \"crates/b\"]\n".to_string(),
        ),
        (".gitignore", "/target\n/xqua.lock\n".to_string()),
        (
            "crates/a/Cargo.toml",
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n".to_string(),
        ),
        (
            "crates/a/src/lib.rs",
            "pub fn alpha() -> u32 { 1 }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn alpha_ok() { assert_eq!(super::alpha(), 1); }\n}\n"
                .to_string(),
        ),
        (
            "crates/b/Cargo.toml",
            "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\na = { path = \"../a\" }\n"
                .to_string(),
        ),
        (
            "crates/b/src/lib.rs",
            "pub fn beta() -> u32 { a::alpha() + 1 }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn beta_ok() { assert!(super::beta() > 1); }\n}\n"
                .to_string(),
        ),
        (
            "Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"b\"\nversion = \"0.1.0\"\ndependencies = [\n \"a\",\n]\n"
                .to_string(),
        ),
    ];
    if let Some(toolchain) = toolchain {
        files.push(("rust-toolchain.toml", toolchain));
    }
    files
}

fn symbol_names(data: &Value) -> Vec<String> {
    data["symbols"]
        .as_array()
        .expect("symbols")
        .iter()
        .map(|sym| sym["qualified_name"].as_str().unwrap_or("").to_string())
        .collect()
}

struct DaemonGuard<'a>(&'a World);

impl Drop for DaemonGuard<'_> {
    fn drop(&mut self) {
        let _ = xqua(
            &self.0.home,
            &self.0.workspace,
            &["daemon", "stop", "--json"],
        );
    }
}

#[test]
fn queue_rebase_then_intel_symbols_see_upstream_file() {
    let files = rust_files(None);
    let borrowed: Vec<(&str, &str)> = files.iter().map(|(p, b)| (*p, b.as_str())).collect();
    let world = init_world("queue-intel", &borrowed, &["true"], "", true);
    let _guard = DaemonGuard(&world);
    let (a, _, a_head) = gated_work(
        &world,
        "a",
        "default",
        &[
            (
                "crates/a/src/lib.rs",
                "pub mod up;\n\npub fn alpha() -> u32 { 1 }\n",
            ),
            (
                "crates/a/src/up.rs",
                "pub fn upstream_only_fn() -> u32 { 7 }\n",
            ),
        ],
    );
    let (b, b_wt, _) = gated_work(
        &world,
        "b",
        "default",
        &[(
            "crates/b/src/lib.rs",
            "pub fn beta() -> u32 { a::alpha() + 2 }\n",
        )],
    );
    let before = ok_json(
        &world.home,
        &b_wt,
        &["intel", "symbols", "upstream_only_fn", "--json"],
    );
    assert!(
        !symbol_names(&before)
            .iter()
            .any(|name| name.contains("upstream_only_fn")),
        "{before}"
    );
    let daemon = ok_json(&world.home, &b_wt, &["daemon", "status", "--json"]);
    assert_eq!(
        daemon["running"], true,
        "warm intel serves the query: {daemon}"
    );

    queue(&world, &["enter", &a]);
    queue(&world, &["enter", &b]);
    assert_eq!(queue(&world, &["step", &a])["step"], "landed");
    let parked = queue(&world, &["step", &b]);
    assert_eq!(parked["step"], "awaiting_approval", "{parked}");
    assert_eq!(git(&b_wt, &["rev-parse", "HEAD^"]), a_head);

    let after = ok_json(
        &world.home,
        &b_wt,
        &["intel", "symbols", "upstream_only_fn", "--json"],
    );
    assert!(
        symbol_names(&after)
            .iter()
            .any(|name| name.contains("upstream_only_fn")),
        "warm intel re-validates HEAD after the queue rebase: {after}"
    );
}

/// The host sysroot to adopt as `[toolchain] path`.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn host_sysroot() -> String {
    let out = Command::new("rustc")
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("RUSTC")
        .args(["--print", "sysroot"])
        .output()
        .expect("rustc --print sysroot");
    assert!(out.status.success(), "rustc --print sysroot failed");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn queue_regate_reexecutes_suite_with_changed_inputs_replays_only_verified() {
    let sysroot = serde_json::to_string(&host_sysroot()).expect("sysroot");
    let files = rust_files(Some(format!("[toolchain]\npath = {sysroot}\n")));
    let borrowed: Vec<(&str, &str)> = files.iter().map(|(p, b)| (*p, b.as_str())).collect();
    let world = init_world(
        "queue-tests",
        &borrowed,
        &["xqua", "test", "--workspace"],
        "test_cache = \"verified_only\"\n\n[test]\nsandbox = \"auto\"\nenv_isolation = \"strict\"\n",
        false,
    );
    let (a, a_wt) = new_work(&world, "a", "default");
    ok_json(&world.home, &a_wt, &["toolchain", "resolve", "--json"]);
    let a_head = edit_commit(
        &a_wt,
        &[(
            "crates/a/src/lib.rs",
            "pub fn alpha() -> u32 { 2 }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn alpha_ok() { assert_eq!(super::alpha(), 2); }\n}\n",
        )],
    );
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    run_gate(&world, &a, &a_wt);
    approve_latest(&world, &a, &a_wt, "a-rev");
    ok_json(&world.home, &a_wt, &["session", "gate", &a, "--json"]);

    let (b, b_wt) = new_work(&world, "b", "default");
    ok_json(&world.home, &b_wt, &["toolchain", "resolve", "--json"]);
    edit_commit(
        &b_wt,
        &[(
            "crates/b/src/lib.rs",
            "pub fn beta() -> u32 { a::alpha() + 10 }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn beta_ok() { assert!(super::beta() > 10); }\n}\n",
        )],
    );
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    run_gate(&world, &b, &b_wt);
    approve_latest(&world, &b, &b_wt, "b-rev");
    ok_json(&world.home, &b_wt, &["session", "gate", &b, "--json"]);
    let stats_before = ok_json(&world.home, &b_wt, &["session", "stats", &b, "--json"]);

    queue(&world, &["enter", &a]);
    queue(&world, &["enter", &b]);
    assert_eq!(queue(&world, &["step", &a])["step"], "landed");
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    let parked = queue(&world, &["step", &b]);
    assert_eq!(parked["step"], "awaiting_approval", "{parked}");
    let rebased = git(&b_wt, &["rev-parse", "HEAD"]);
    assert_eq!(git(&b_wt, &["rev-parse", "HEAD^"]), a_head);

    let stats_after = ok_json(&world.home, &b_wt, &["session", "stats", &b, "--json"]);
    let executed = |stats: &Value| {
        stats["tests"]["suites_executed"]
            .as_u64()
            .expect("executed")
    };
    assert!(
        executed(&stats_after) > executed(&stats_before),
        "b's suite has new inputs (a changed upstream) and must re-execute: {stats_before} -> {stats_after}"
    );

    let listed = ok_json(
        &world.home,
        &world.workspace,
        &[
            "evidence",
            "ls",
            "--session",
            &b,
            "--kind",
            "gate",
            "--json",
        ],
    );
    let gate_id = listed["records"]
        .as_array()
        .and_then(|records| records.last())
        .and_then(|row| row["id"].as_str())
        .expect("rebased gate id")
        .to_string();
    let record = ok_json(
        &world.home,
        &world.workspace,
        &["evidence", "show", &gate_id, "--json"],
    );
    assert!(
        record.to_string().contains(&rebased),
        "the newest gate record binds the rebased subject: {record}"
    );
    let proof = &record["body"]["proof"];
    assert!(
        proof["executed"]
            .as_array()
            .expect("executed")
            .iter()
            .any(|entry| entry
                .as_str()
                .is_some_and(|s| s.starts_with("tests:suites="))),
        "{proof}"
    );
    let verify = ok_json(
        &world.home,
        &world.workspace,
        &["evidence", "verify", "--json"],
    );
    assert_eq!(
        verify["proof_checked"].as_u64().map(|n| n > 0),
        Some(true),
        "{verify}"
    );
}

#[test]
fn cli_multi_repo_queue_enter_step_ls_leave_gates_and_lands() {
    let root = xqua_test_support::scratch("cli-mq-e2e");
    let home = root.join("home");
    let repo_a = root.join("repo-a");
    let repo_b = root.join("repo-b");
    let workspace = root.join("ws");
    fs::create_dir_all(&home).expect("home");
    fs::write(home.join("config.toml"), "[daemon]\nenabled = false\n").expect("config");
    fs::create_dir_all(&repo_a).expect("repo_a");
    fs::create_dir_all(&repo_b).expect("repo_b");
    fs::create_dir_all(&workspace).expect("workspace");

    for (repo, name) in [(&repo_a, "a"), (&repo_b, "b")] {
        fs::write(repo.join("README.md"), format!("{name}\n")).expect("readme");
        git(repo, &["init", "-b", "main"]);
        git(repo, &["add", "-A"]);
        git(repo, &["commit", "-m", "init"]);
    }
    ok_json(
        &home,
        &workspace,
        &[
            "workspace",
            "init",
            workspace.to_str().expect("utf8"),
            "--name",
            "mws",
            "--json",
        ],
    );
    ok_json(
        &home,
        &workspace,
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
        &workspace,
        &[
            "workspace",
            "add",
            repo_b.to_str().expect("utf8"),
            "--pin",
            "main",
            "--json",
        ],
    );
    let toml_raw = fs::read_to_string(workspace.join("xqua.toml")).expect("toml");
    let mut repo_ids: Vec<String> = toml_raw
        .split("repo = \"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next().map(str::to_string))
        .collect();
    repo_ids.sort();
    assert_eq!(repo_ids.len(), 2);

    // Gate runs strictly inside each sandboxed repo worktree.
    // It passes before rebase and exits 7 once both v1.txt (from s3) and w1.txt (from s4)
    // coexist in repo 1's rebased worktree, proving first-failure-wins across active repos.
    let gate_cmd = "if [ -f v1.txt ] && [ -f w1.txt ]; then exit 7; fi; exit 0";
    let members = repo_ids
        .iter()
        .map(|id| format!("{{ repo = \"{id}\", pin = \"main\" }}"))
        .collect::<Vec<_>>()
        .join(", ");
    let argv = serde_json::to_string(&["/bin/sh", "-c", gate_cmd]).unwrap();
    fs::write(
        workspace.join("xqua.toml"),
        format!(
            "[workspace]\nschema = 1\nname = \"mws\"\nmembers = [{members}]\n\n\
             [sessions]\nlanding = \"gated\"\nqueue_approvals = \"carry-disjoint\"\n\n\
             [gates]\nrequired = [\"check\"]\n[[gates.checks]]\nname = \"check\"\nargv = {argv}\n"
        ),
    )
    .expect("rewrite toml");

    let run_gate_multi = |id: &str, wt: &Path| {
        ok_json(
            &home,
            wt,
            &[
                "run", "--in", id, "--gate", "check", "--json", "--", "/bin/sh", "-c", gate_cmd,
            ],
        );
    };
    let approve_multi =
        |work_id: &str, slug: &str, wts: &std::collections::BTreeMap<String, PathBuf>| {
            let listed = ok_json(
                &home,
                &workspace,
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
            for (idx, row) in listed["records"]
                .as_array()
                .expect("records")
                .iter()
                .enumerate()
            {
                let gate_id = row["id"].as_str().expect("gate id");
                let full = ok_json(&home, &workspace, &["evidence", "show", gate_id, "--json"]);
                let rid = full["body"]["subject"]["repos"][0]["repo_id"]
                    .as_str()
                    .expect("repo_id");
                let commit = full["body"]["subject"]["repos"][0]["commit"]
                    .as_str()
                    .expect("commit");
                let label = wts[rid]
                    .file_name()
                    .and_then(|n| n.to_str())
                    .expect("label");
                let review = ok_json(
                    &home,
                    &workspace,
                    &[
                        "session",
                        "new",
                        "--kind",
                        "review",
                        "--workspace",
                        "mws",
                        "--repo",
                        label,
                        "--slug",
                        &format!("{slug}-{idx}"),
                        "--base",
                        &format!("commit:{commit}"),
                        "--json",
                    ],
                );
                let rev_id = review["id"].as_str().expect("rev id");
                ok_json(
                    &home,
                    &workspace,
                    &[
                        "evidence",
                        "approve",
                        gate_id,
                        "--session",
                        rev_id,
                        "--json",
                    ],
                );
            }
        };
    let make_gated = |slug: &str,
                      edits: &[(&str, &str, &str)]|
     -> (String, std::collections::BTreeMap<String, PathBuf>) {
        let created = ok_json(
            &home,
            &workspace,
            &[
                "session",
                "new",
                "--workspace",
                "mws",
                "--slug",
                slug,
                "--json",
            ],
        );
        let id = created["id"].as_str().expect("id").to_string();
        let mut wts = std::collections::BTreeMap::new();
        for r in created["repos"].as_array().expect("repos") {
            wts.insert(
                r["repo_id"].as_str().expect("rid").to_string(),
                PathBuf::from(r["worktree"].as_str().expect("wt")),
            );
        }
        ok_json(&home, &workspace, &["session", "open", &id, "--json"]);
        for (rid, file, body) in edits {
            edit_commit(&wts[*rid], &[(file, body)]);
        }
        for rid in &repo_ids {
            run_gate_multi(&id, &wts[rid]);
        }
        approve_multi(&id, &format!("{slug}-rev"), &wts);
        let g = ok_json(&home, &workspace, &["session", "gate", &id, "--json"]);
        assert_eq!(g["state"], "gated", "{g}");
        (id, wts)
    };

    // Enter + ls shows group {ticket, repos} + leave removes both lanes.
    let (s_leave, _) = make_gated("leave", &[(&repo_ids[0], "l0.txt", "1\n")]);
    let entered = ok_json(
        &home,
        &workspace,
        &["session", "queue", "enter", &s_leave, "--json"],
    );
    assert_eq!(entered["group"]["repos"], json!(repo_ids));
    assert!(entered["group"]["ticket"].as_u64().unwrap() >= 1);
    let ls = ok_json(&home, &workspace, &["session", "queue", "ls", "--json"]);
    assert_eq!(ls["queue"].as_array().unwrap().len(), 2);
    for row in ls["queue"].as_array().unwrap() {
        assert_eq!(row["group"]["repos"], json!(repo_ids));
    }
    ok_json(
        &home,
        &workspace,
        &["session", "queue", "leave", &s_leave, "--json"],
    );
    let ls_after = ok_json(&home, &workspace, &["session", "queue", "ls", "--json"]);
    assert!(ls_after["queue"].as_array().unwrap().is_empty());

    // Upstream lands, follower rebases, gates run in ascending repo_id order, and lands.
    let (s1, _) = make_gated(
        "s1",
        &[
            (&repo_ids[0], "u0.txt", "1\n"),
            (&repo_ids[1], "u1.txt", "1\n"),
        ],
    );
    let (s2, _) = make_gated(
        "s2",
        &[
            (&repo_ids[0], "f0.txt", "1\n"),
            (&repo_ids[1], "f1.txt", "1\n"),
        ],
    );
    ok_json(
        &home,
        &workspace,
        &["session", "queue", "enter", &s1, "--json"],
    );
    ok_json(
        &home,
        &workspace,
        &["session", "queue", "enter", &s2, "--json"],
    );
    let l1 = ok_json(
        &home,
        &workspace,
        &["session", "queue", "step", &s1, "--wait", "30s", "--json"],
    );
    assert_eq!(l1["step"], "landed", "{l1}");
    let l2 = ok_json(
        &home,
        &workspace,
        &["session", "queue", "step", &s2, "--wait", "30s", "--json"],
    );
    assert_eq!(l2["step"], "landed", "{l2}");
    // Last two gate evidence records for s2 prove gates ran in ascending repo_id order.
    let s2_gates = ok_json(
        &home,
        &workspace,
        &[
            "evidence",
            "ls",
            "--session",
            &s2,
            "--kind",
            "gate",
            "--json",
        ],
    );
    let recs = s2_gates["records"].as_array().expect("records");
    assert!(recs.len() >= 4, "{recs:?}");
    let last_two: Vec<String> = recs[recs.len() - 2..]
        .iter()
        .map(|row| {
            let gid = row["id"].as_str().expect("gid");
            let full = ok_json(&home, &workspace, &["evidence", "show", gid, "--json"]);
            full["body"]["subject"]["repos"][0]["repo_id"]
                .as_str()
                .expect("repo_id")
                .to_string()
        })
        .collect();
    assert_eq!(last_two, repo_ids, "gates must run ascending by repo_id");

    // First gate failure on second repo ejects whole group.
    let (s3, _) = make_gated(
        "s3",
        &[
            (&repo_ids[0], "v0.txt", "1\n"),
            (&repo_ids[1], "v1.txt", "1\n"),
        ],
    );
    let (s4, _) = make_gated(
        "s4",
        &[
            (&repo_ids[0], "w0.txt", "1\n"),
            (&repo_ids[1], "w1.txt", "1\n"),
        ],
    );
    ok_json(
        &home,
        &workspace,
        &["session", "queue", "enter", &s3, "--json"],
    );
    ok_json(
        &home,
        &workspace,
        &["session", "queue", "enter", &s4, "--json"],
    );
    let l3 = ok_json(
        &home,
        &workspace,
        &["session", "queue", "step", &s3, "--wait", "30s", "--json"],
    );
    assert_eq!(l3["step"], "landed", "{l3}");
    err_json(
        &home,
        &workspace,
        &["session", "queue", "step", &s4, "--json"],
        2,
        "queue.gate_failed",
    );
    let ls_ej = ok_json(&home, &workspace, &["session", "queue", "ls", "--json"]);
    assert_eq!(ls_ej["queue"].as_array().unwrap().len(), 2);
    for row in ls_ej["queue"].as_array().unwrap() {
        assert_eq!(row["phase"], "ejected");
        assert_eq!(row["reason"], "queue.gate_failed");
    }
}
