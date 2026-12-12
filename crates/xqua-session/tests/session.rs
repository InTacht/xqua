//! The session state machine, crash recovery, gate binding, and landing.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::Mutex,
};

use serde_json::json;
use xqua_git::{CheckoutId, Git, RepoId, RepoMeta};
use xqua_home::{Home, MapEnv};
use xqua_os::{Failpoints, Fault, Host};
use xqua_record::{
    Actor, Approval, CommandSpec, EvidenceBody, EvidenceLog, Gate as ApprovalGate, RepoSubject,
    Subject,
};
use xqua_session::{
    EvidenceId, GateEvidenceBody, NewSession, ReconcileMode, Recovery, SessionId, SessionRecord,
    SessionState, Sessions,
};
use xqua_workspace::{GateSpec, Workspace, Workspaces};

static REAL_FS: xqua_os::RealFs = xqua_os::RealFs;
static REAL_CLOCK: xqua_os::RealClock = xqua_os::RealClock;

#[derive(Default)]
struct CrashAt {
    armed: Mutex<BTreeSet<String>>,
}

impl CrashAt {
    fn arm(&self, point: &str) {
        self.armed.lock().expect("lock").insert(point.to_string());
    }

    fn clear(&self) {
        self.armed.lock().expect("lock").clear();
    }
}

impl Failpoints for CrashAt {
    fn check(&self, point: &str) -> std::result::Result<(), Fault> {
        if self.armed.lock().expect("lock").remove(point) {
            Err(Fault::Crash)
        } else {
            Ok(())
        }
    }
}

struct Fixture {
    dir: PathBuf,
    home: Home,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let dir = xqua_test_support::scratch(tag);
        let home_dir = dir.join("home");
        fs::create_dir_all(&home_dir).expect("home dir");
        let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
        let host = Host::real();
        let home = Home::resolve(&env, &host).expect("resolve home");
        home.ensure(&host).expect("ensure home");
        Self { dir, home }
    }

    fn host(&self) -> Host<'static> {
        Host::real()
    }
}

fn run(cwd: Option<&Path>, args: &[&str]) -> (bool, String, String) {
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
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).trim().to_string(),
        String::from_utf8_lossy(&output.stderr).trim().to_string(),
    )
}

fn git_ok(cwd: &Path, args: &[&str]) -> String {
    let (ok, stdout, stderr) = run(Some(cwd), args);
    assert!(ok, "git {args:?} failed: {stderr}");
    stdout
}

fn git_dir_ok(bare: &Path, args: &[&str]) -> String {
    let mut full = vec!["--git-dir".to_string(), bare.to_str().unwrap().to_string()];
    full.extend(args.iter().map(|arg| arg.to_string()));
    let refs: Vec<&str> = full.iter().map(String::as_str).collect();
    let (ok, stdout, stderr) = run(None, &refs);
    assert!(ok, "git {full:?} failed: {stderr}");
    stdout
}

fn init_repo(path: &Path, name: &str) {
    fs::create_dir_all(path).expect("repo dir");
    git_ok(path, &["init", "-b", "main"]);
    fs::write(path.join("README.md"), format!("{name}\n")).expect("readme");
    git_ok(path, &["add", "."]);
    git_ok(path, &["commit", "-m", "init"]);
}

fn gated_toml(name: &str) -> String {
    format!(
        "[workspace]\nschema = 1\nname = \"{name}\"\nmembers = []\n\n\
         [sessions]\nlanding = \"gated\"\n\n\
         [gates]\nrequired = [\"check\"]\n\
         [[gates.checks]]\nname = \"check\"\nargv = [\"true\", \"check\"]\n"
    )
}

fn setup_workspace(fixture: &Fixture, name: &str, gated: bool) -> PathBuf {
    let repo = fixture.dir.join(format!("{name}-repo"));
    init_repo(&repo, name);
    let host = fixture.host();
    let workspaces = Workspaces::new(&fixture.home, &host);
    let workspace = workspaces
        .init(Some(&fixture.dir.join(name)), Some(name))
        .expect("init workspace");
    if gated {
        fs::write(workspace.root.join("xqua.toml"), gated_toml(name)).expect("gated toml");
    }
    workspaces
        .add_member(name, repo.to_str().unwrap(), Some("main"))
        .expect("add member");
    repo
}

fn setup_two_repo_workspace(fixture: &Fixture, name: &str) -> (PathBuf, PathBuf) {
    let repo_a = fixture.dir.join("a-repo");
    let repo_b = fixture.dir.join("b-repo");
    init_repo(&repo_a, "a");
    init_repo(&repo_b, "b");
    let host = fixture.host();
    let workspaces = Workspaces::new(&fixture.home, &host);
    workspaces
        .init(Some(&fixture.dir.join(name)), Some(name))
        .expect("init workspace");
    workspaces
        .add_member(name, repo_a.to_str().unwrap(), Some("main"))
        .expect("add a");
    workspaces
        .add_member(name, repo_b.to_str().unwrap(), Some("main"))
        .expect("add b");
    (repo_a, repo_b)
}

fn create_work(fixture: &Fixture, workspace: &str, slug: &str) -> SessionRecord {
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let mut request = NewSession::work(slug);
    request.workspace = Some(workspace.to_string());
    sessions.create(&request).expect("create session")
}

fn commit_in(worktree: &Path, file: &str, content: &str) {
    fs::write(worktree.join(file), content).expect("write change");
    git_ok(worktree, &["add", "-A"]);
    git_ok(worktree, &["commit", "-m", "change"]);
}

fn head_of(worktree: &Path) -> (String, String) {
    let commit = git_ok(worktree, &["rev-parse", "HEAD"]);
    let tree = git_ok(worktree, &["rev-parse", "HEAD^{tree}"]);
    (commit, tree)
}

fn actor(session: &str) -> Actor {
    Actor {
        user: "tester".to_string(),
        session: session.to_string(),
        role: "user".to_string(),
        tool: "xqua".to_string(),
    }
}

fn evidence_body(
    session: &str,
    kind: &str,
    repo_id: &str,
    commit: &str,
    tree: &str,
    body: serde_json::Value,
) -> EvidenceBody {
    EvidenceBody {
        v: 1,
        kind: kind.to_string(),
        actor: actor(session),
        subject: Subject {
            session: session.to_string(),
            repos: vec![RepoSubject {
                repo_id: repo_id.to_string(),
                commit: commit.to_string(),
                tree: tree.to_string(),
            }],
        },
        command: CommandSpec {
            tool: "xqua".to_string(),
            argv: vec!["xqua".to_string()],
            cwd: "/".to_string(),
        },
        inputs: json!({}),
        outputs: json!({}),
        exit: 0,
        started_at: 1,
        ended_at: 2,
        body,
        proof: None,
    }
}

struct GateInput<'a> {
    session: &'a str,
    repo_id: &'a str,
    commit: &'a str,
    tree: &'a str,
    gate: &'a GateSpec,
    input_tree: &'a str,
    body_exit: i32,
    digest: &'a str,
}

fn seal_gate(fixture: &Fixture, input: GateInput<'_>) -> String {
    let host = fixture.host();
    let body = GateEvidenceBody {
        gate_name: input.gate.name.clone(),
        argv_digest: input.digest.to_string(),
        input_tree: input.input_tree.to_string(),
        commit_tree: input.tree.to_string(),
        exit: input.body_exit,
        action_evidence: EvidenceId::parse("a".repeat(64)).expect("evidence"),
    };
    let evidence = evidence_body(
        input.session,
        "gate",
        input.repo_id,
        input.commit,
        input.tree,
        body.to_value(),
    );
    EvidenceLog::new(&fixture.home, &host)
        .append(evidence)
        .expect("seal gate")
        .id
}

fn seal_approval(
    fixture: &Fixture,
    session: &str,
    repo_id: &str,
    commit: &str,
    tree: &str,
    gate_id: &str,
    approver: &str,
) -> String {
    let host = fixture.host();
    let mut evidence = evidence_body(
        approver,
        "approval",
        repo_id,
        commit,
        tree,
        json!({"gate": gate_id}),
    );
    evidence.subject = Subject {
        session: session.to_string(),
        repos: vec![RepoSubject {
            repo_id: repo_id.to_string(),
            commit: commit.to_string(),
            tree: tree.to_string(),
        }],
    };
    EvidenceLog::new(&fixture.home, &host)
        .append(evidence)
        .expect("seal approval")
        .id
}

fn grant(
    fixture: &Fixture,
    record: &SessionRecord,
    workspace: &Workspace,
    approver: &str,
) -> String {
    let gate = workspace.gate("check").expect("declared gate");
    let repo = &record.repos[0];
    let (commit, tree) = head_of(Path::new(&repo.worktree));
    let gate_id = seal_gate(
        fixture,
        GateInput {
            session: &record.id,
            repo_id: &repo.repo_id,
            commit: &commit,
            tree: &tree,
            gate,
            input_tree: &tree,
            body_exit: 0,
            digest: &gate.argv_digest,
        },
    );
    seal_approval(
        fixture,
        &record.id,
        &repo.repo_id,
        &commit,
        &tree,
        &gate_id,
        approver,
    );
    gate_id
}

/// Create, open, commit, grant, and gate one session. Returns the gated record,
/// its workspace, the landing base commit, and the sealed gate evidence id.
fn gated_session(
    fixture: &Fixture,
    workspace_name: &str,
    content: &str,
) -> (SessionRecord, Workspace, String, String) {
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let workspace = Workspaces::new(&fixture.home, &host)
        .load(workspace_name)
        .expect("workspace");
    let record = create_work(fixture, workspace_name, "s");
    let record = sessions.open(&record.id).expect("open");
    let worktree = PathBuf::from(&record.repos[0].worktree);
    commit_in(&worktree, "file.txt", content);
    let base_commit = record.repos[0].base_commit.clone();
    let gate_id = grant(fixture, &record, &workspace, "reviewer");
    let gated = sessions.gate(&record.id).expect("gate");
    (gated, workspace, base_commit, gate_id)
}

fn error_code(result: xqua_session::Result<SessionRecord>) -> String {
    result.expect_err("expected a failure").code
}

fn session_ids(fixture: &Fixture) -> Vec<String> {
    let dir = fixture.home.path("sessions");
    let mut ids: Vec<String> = fs::read_dir(&dir)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .filter(|entry| entry.path().is_dir())
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    ids.sort();
    ids
}

fn sid(id: &str) -> SessionId {
    SessionId::parse(id.to_string()).expect("session id")
}

fn rid(id: &str) -> RepoId {
    RepoId::parse(id.to_string()).expect("repo id")
}

fn cid(id: &str) -> CheckoutId {
    CheckoutId::parse(id.to_string()).expect("checkout id")
}

fn meta_of(fixture: &Fixture, repo_id: &str) -> RepoMeta {
    let host = fixture.host();
    Git::new(&fixture.home, &host)
        .open_meta(&rid(repo_id))
        .expect("meta")
}

#[test]
fn test_session_crash_each_step() {
    for step in [
        "session.new.1",
        "session.new.2",
        "session.new.3",
        "session.new.4",
    ] {
        let fixture = Fixture::new("crash-new");
        setup_workspace(&fixture, "w", false);
        let faults = CrashAt::default();
        faults.arm(step);
        let host = Host {
            fs: &REAL_FS,
            clock: &REAL_CLOCK,
            fp: &faults,
        };
        let sessions = Sessions::new(&fixture.home, &host);
        let mut request = NewSession::work("s");
        request.workspace = Some("w".to_string());
        let error = sessions.create(&request).expect_err("armed crash");
        assert_eq!(error.code, "os.failpoint_crash", "{step}");
        faults.clear();
        let ids = session_ids(&fixture);
        assert_eq!(ids.len(), 1, "{step}: one session directory");
        let id = &ids[0];
        match sessions.recover(id).expect("recover") {
            Recovery::RemovedPendingNew { .. } => {
                assert!(
                    !fixture.home.path(format!("sessions/{id}")).exists(),
                    "{step}: pending-new removed"
                );
            }
            Recovery::Completed(record) => {
                assert_eq!(record.state, SessionState::Created, "{step}");
                assert!(!record.repos.is_empty(), "{step}: worktrees restored");
            }
        }
    }

    for op in ["open", "gate", "abandon", "land"] {
        for step in 1..=3 {
            let fixture = Fixture::new("crash-step");
            setup_workspace(&fixture, "w", false);
            let host = fixture.host();
            let sessions = Sessions::new(&fixture.home, &host);
            let created = create_work(&fixture, "w", "s");
            let prepared = match op {
                "open" => created,
                "abandon" => sessions.open(&created.id).expect("open"),
                "gate" | "land" => {
                    let opened = sessions.open(&created.id).expect("open");
                    let worktree = PathBuf::from(&opened.repos[0].worktree);
                    commit_in(&worktree, "file.txt", op);
                    if op == "land" {
                        sessions.gate(&opened.id).expect("gate")
                    } else {
                        opened
                    }
                }
                _ => unreachable!(),
            };
            let point = format!("session.{op}.{step}");
            let faults = CrashAt::default();
            faults.arm(&point);
            let crash_host = Host {
                fs: &REAL_FS,
                clock: &REAL_CLOCK,
                fp: &faults,
            };
            let crashed = Sessions::new(&fixture.home, &crash_host);
            let result = match op {
                "open" => crashed.open(&prepared.id),
                "gate" => crashed.gate(&prepared.id),
                "abandon" => crashed.abandon(&prepared.id),
                "land" => crashed.land(&prepared.id),
                _ => unreachable!(),
            };
            let error = result.expect_err("armed crash");
            assert_eq!(error.code, "os.failpoint_crash", "{point}");
            faults.clear();
            sessions.recover(&prepared.id).expect("recover");
            let recovered = sessions.load(&prepared.id).expect("load");
            let expected = match op {
                "open" => SessionState::Active,
                "gate" => SessionState::Gated,
                "abandon" => SessionState::Abandoned,
                "land" => SessionState::Landed,
                _ => unreachable!(),
            };
            assert_eq!(recovered.state, expected, "{point}");
        }
    }
}

#[test]
fn test_session_pending_landed() {
    let fixture = Fixture::new("pending-landed");
    setup_workspace(&fixture, "w", false);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let record = create_work(&fixture, "w", "s");
    let record = sessions.open(&record.id).expect("open");
    let worktree = PathBuf::from(&record.repos[0].worktree);
    commit_in(&worktree, "file.txt", "landed");
    let record = sessions.gate(&record.id).expect("gate");
    let (commit, _tree) = head_of(&worktree);

    let faults = CrashAt::default();
    faults.arm("session.land.3");
    let crash_host = Host {
        fs: &REAL_FS,
        clock: &REAL_CLOCK,
        fp: &faults,
    };
    Sessions::new(&fixture.home, &crash_host)
        .land(&record.id)
        .expect_err("crash after the record rewrite");
    faults.clear();
    let pending = {
        let files = xqua_session::SessionFiles::new(&fixture.home, &host);
        files
            .read_pending(&sid(&record.id))
            .expect("pending")
            .is_some()
    };
    assert!(pending, "pending survives the crash");
    assert_eq!(
        sessions.load(&record.id).expect("load").state,
        SessionState::Landed
    );

    sessions.recover(&record.id).expect("recover");
    let recovered = sessions.load(&record.id).expect("load");
    assert_eq!(recovered.state, SessionState::Landed, "no resurrection");
    assert!(
        xqua_session::SessionFiles::new(&fixture.home, &host)
            .read_pending(&sid(&record.id))
            .expect("pending")
            .is_none(),
        "recover clears the settled pending marker"
    );
    let meta = meta_of(&fixture, &recovered.repos[0].repo_id);
    let bare = Git::new(&fixture.home, &host).bare_path(&rid(&meta.repo_id));
    assert_eq!(git_dir_ok(&bare, &["rev-parse", "refs/heads/main"]), commit);
    assert_eq!(
        error_code(sessions.land(&record.id)),
        "session.invalid_transition"
    );
    assert_eq!(
        error_code(sessions.abandon(&record.id)),
        "session.invalid_transition"
    );
}

#[test]
fn test_session_pending_abandoned() {
    let fixture = Fixture::new("pending-abandoned");
    setup_workspace(&fixture, "w", false);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let record = create_work(&fixture, "w", "s");
    let record = sessions.open(&record.id).expect("open");

    let faults = CrashAt::default();
    faults.arm("session.abandon.3");
    let crash_host = Host {
        fs: &REAL_FS,
        clock: &REAL_CLOCK,
        fp: &faults,
    };
    Sessions::new(&fixture.home, &crash_host)
        .abandon(&record.id)
        .expect_err("crash after the record rewrite");
    faults.clear();
    assert_eq!(
        sessions.load(&record.id).expect("load").state,
        SessionState::Abandoned
    );
    sessions.recover(&record.id).expect("recover");
    let recovered = sessions.load(&record.id).expect("load");
    assert_eq!(recovered.state, SessionState::Abandoned);
    assert!(
        xqua_session::SessionFiles::new(&fixture.home, &host)
            .read_pending(&sid(&record.id))
            .expect("pending")
            .is_none()
    );
    assert_eq!(
        error_code(sessions.land(&record.id)),
        "session.invalid_transition"
    );
}

#[test]
fn test_session_gate_forgery() {
    let fixture = Fixture::new("gate-forgery");
    setup_workspace(&fixture, "w", true);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let workspaces = Workspaces::new(&fixture.home, &host);
    let workspace = workspaces.load("w").expect("workspace");
    let gate = workspace.gate("check").expect("gate").clone();

    let record = create_work(&fixture, "w", "s");
    let record = sessions.open(&record.id).expect("open");
    let worktree = PathBuf::from(&record.repos[0].worktree);
    commit_in(&worktree, "file.txt", "forgery");
    let repo = record.repos[0].clone();

    // True evidence satisfies the gate.
    grant(&fixture, &record, &workspace, "reviewer");
    sessions.gate(&record.id).expect("true evidence satisfies");

    let prepare = || {
        let record = create_work(&fixture, "w", "s");
        let record = sessions.open(&record.id).expect("open");
        let worktree = PathBuf::from(&record.repos[0].worktree);
        commit_in(&worktree, "file.txt", "forgery");
        let (commit, tree) = head_of(&worktree);
        (record, worktree, commit, tree)
    };

    // A `--input` override never matches the committed tree.
    let (record, _wt, commit, tree) = prepare();
    let zero = "0".repeat(64);
    let gate_id = seal_gate(
        &fixture,
        GateInput {
            session: &record.id,
            repo_id: &repo.repo_id,
            commit: &commit,
            tree: &tree,
            gate: &gate,
            input_tree: &zero,
            body_exit: 0,
            digest: &gate.argv_digest,
        },
    );
    seal_approval(
        &fixture,
        &record.id,
        &repo.repo_id,
        &commit,
        &tree,
        &gate_id,
        "reviewer",
    );
    assert_eq!(error_code(sessions.gate(&record.id)), "record.gate_missing");

    // A dirty worktree is refused before any evidence is consulted.
    let (record, worktree, commit, tree) = prepare();
    fs::write(worktree.join("dirty.txt"), b"dirty").expect("dirty");
    let gate_id = seal_gate(
        &fixture,
        GateInput {
            session: &record.id,
            repo_id: &repo.repo_id,
            commit: &commit,
            tree: &tree,
            gate: &gate,
            input_tree: &tree,
            body_exit: 0,
            digest: &gate.argv_digest,
        },
    );
    seal_approval(
        &fixture,
        &record.id,
        &repo.repo_id,
        &commit,
        &tree,
        &gate_id,
        "reviewer",
    );
    assert_eq!(
        error_code(sessions.gate(&record.id)),
        "session.dirty_worktree"
    );

    // A nonzero gate exit never counts.
    let (record, _wt, commit, tree) = prepare();
    let gate_id = seal_gate(
        &fixture,
        GateInput {
            session: &record.id,
            repo_id: &repo.repo_id,
            commit: &commit,
            tree: &tree,
            gate: &gate,
            input_tree: &tree,
            body_exit: 1,
            digest: &gate.argv_digest,
        },
    );
    seal_approval(
        &fixture,
        &record.id,
        &repo.repo_id,
        &commit,
        &tree,
        &gate_id,
        "reviewer",
    );
    assert_eq!(error_code(sessions.gate(&record.id)), "record.gate_missing");

    // A different argv digest never counts.
    let (record, _wt, commit, tree) = prepare();
    let wrong = "f".repeat(64);
    let gate_id = seal_gate(
        &fixture,
        GateInput {
            session: &record.id,
            repo_id: &repo.repo_id,
            commit: &commit,
            tree: &tree,
            gate: &gate,
            input_tree: &tree,
            body_exit: 0,
            digest: &wrong,
        },
    );
    seal_approval(
        &fixture,
        &record.id,
        &repo.repo_id,
        &commit,
        &tree,
        &gate_id,
        "reviewer",
    );
    assert_eq!(error_code(sessions.gate(&record.id)), "record.gate_missing");
}

#[test]
fn test_session_self_approval() {
    let fixture = Fixture::new("self-approval");
    setup_workspace(&fixture, "w", true);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let workspace = Workspaces::new(&fixture.home, &host)
        .load("w")
        .expect("workspace");
    let gate = workspace.gate("check").expect("gate").clone();

    let record = create_work(&fixture, "w", "s");
    let record = sessions.open(&record.id).expect("open");
    let worktree = PathBuf::from(&record.repos[0].worktree);
    commit_in(&worktree, "file.txt", "self");
    let repo = record.repos[0].clone();
    let (commit, tree) = head_of(&worktree);

    let gate_id = seal_gate(
        &fixture,
        GateInput {
            session: &record.id,
            repo_id: &repo.repo_id,
            commit: &commit,
            tree: &tree,
            gate: &gate,
            input_tree: &tree,
            body_exit: 0,
            digest: &gate.argv_digest,
        },
    );
    seal_approval(
        &fixture,
        &record.id,
        &repo.repo_id,
        &commit,
        &tree,
        &gate_id,
        &record.id,
    );
    assert_eq!(
        error_code(sessions.gate(&record.id)),
        "record.approval_missing",
        "a session cannot approve its own gate"
    );

    // The typed constructor refuses the same thing.
    let approval_gate = ApprovalGate {
        id: gate_id.clone(),
        actor: actor(&record.id),
        subject: Subject {
            session: record.id.clone(),
            repos: vec![RepoSubject {
                repo_id: repo.repo_id.clone(),
                commit: commit.clone(),
                tree: tree.clone(),
            }],
        },
    };
    assert!(Approval::new(&approval_gate, &record.id).is_err());

    // A real review session approves.
    let review = sessions
        .create(&NewSession::review("review"))
        .expect("review session");
    seal_approval(
        &fixture,
        &record.id,
        &repo.repo_id,
        &commit,
        &tree,
        &gate_id,
        &review.id,
    );
    sessions
        .gate(&record.id)
        .expect("a different session approves");
}

#[test]
fn test_session_not_fast_forward() {
    let fixture = Fixture::new("not-ff");
    setup_workspace(&fixture, "w", false);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let record = create_work(&fixture, "w", "s");
    let record = sessions.open(&record.id).expect("open");
    let worktree = PathBuf::from(&record.repos[0].worktree);
    commit_in(&worktree, "file.txt", "session");
    let record = sessions.gate(&record.id).expect("gate");
    let repo = record.repos[0].clone();
    let meta = meta_of(&fixture, &repo.repo_id);
    let bare = Git::new(&fixture.home, &host).bare_path(&rid(&meta.repo_id));

    let tmp = fixture.dir.join("other");
    git_dir_ok(
        &bare,
        &[
            "worktree",
            "add",
            tmp.to_str().unwrap(),
            "-b",
            "other",
            &repo.base_commit,
        ],
    );
    commit_in(&tmp, "other.txt", "diverged");
    let divergent = git_ok(&tmp, &["rev-parse", "HEAD"]);
    git_dir_ok(
        &bare,
        &["worktree", "remove", "--force", tmp.to_str().unwrap()],
    );
    git_dir_ok(
        &bare,
        &[
            "update-ref",
            "refs/heads/main",
            &divergent,
            &repo.base_commit,
        ],
    );

    assert_eq!(
        error_code(sessions.land(&record.id)),
        "land.not_fast_forward"
    );
    assert_eq!(
        git_dir_ok(&bare, &["rev-parse", "refs/heads/main"]),
        divergent,
        "a refused land leaves the branch untouched"
    );
}

#[test]
fn test_session_land_idempotent() {
    let fixture = Fixture::new("land-idempotent");
    setup_workspace(&fixture, "w", false);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let record = create_work(&fixture, "w", "s");
    let record = sessions.open(&record.id).expect("open");
    let worktree = PathBuf::from(&record.repos[0].worktree);
    commit_in(&worktree, "file.txt", "idempotent");
    let record = sessions.gate(&record.id).expect("gate");
    let repo = record.repos[0].clone();
    let (commit, _tree) = head_of(&worktree);
    let meta = meta_of(&fixture, &repo.repo_id);
    let bare = Git::new(&fixture.home, &host).bare_path(&rid(&meta.repo_id));
    git_dir_ok(
        &bare,
        &["update-ref", "refs/heads/main", &commit, &repo.base_commit],
    );

    let landed = sessions.land(&record.id).expect("land skips an equal ref");
    assert_eq!(landed.state, SessionState::Landed);
    assert!(landed.landed_repos.contains(&repo.repo_id));
    assert_eq!(git_dir_ok(&bare, &["rev-parse", "refs/heads/main"]), commit);
    let chain = EvidenceLog::new(&fixture.home, &host)
        .records()
        .expect("records");
    assert!(
        chain.iter().any(|record| record.body.kind == "land"),
        "landing seals evidence"
    );
}

#[test]
fn test_session_land_partial() {
    let fixture = Fixture::new("land-partial");
    setup_two_repo_workspace(&fixture, "w");
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let workspace = Workspaces::new(&fixture.home, &host)
        .load("w")
        .expect("workspace");
    let member_a = workspace.members[0].repo.clone();
    let member_b = workspace.members[1].repo.clone();

    let record = create_work(&fixture, "w", "s");
    let record = sessions.open(&record.id).expect("open");
    let repo_a = record
        .repos
        .iter()
        .find(|repo| repo.repo_id == member_a)
        .expect("repo a")
        .clone();
    let repo_b = record
        .repos
        .iter()
        .find(|repo| repo.repo_id == member_b)
        .expect("repo b")
        .clone();
    commit_in(Path::new(&repo_a.worktree), "a.txt", "a");
    commit_in(Path::new(&repo_b.worktree), "b.txt", "b");
    let record = sessions.gate(&record.id).expect("gate");
    let a_commit = head_of(Path::new(&repo_a.worktree)).0;
    let b_commit = head_of(Path::new(&repo_b.worktree)).0;

    // Make B's landing branch diverge so only A can fast-forward.
    let git = Git::new(&fixture.home, &host);
    let meta_b = meta_of(&fixture, &repo_b.repo_id);
    let bare_b = git.bare_path(&rid(&meta_b.repo_id));
    let tmp = fixture.dir.join("other-b");
    git_dir_ok(
        &bare_b,
        &[
            "worktree",
            "add",
            tmp.to_str().unwrap(),
            "-b",
            "other",
            &repo_b.base_commit,
        ],
    );
    commit_in(&tmp, "x.txt", "x");
    let divergent = git_ok(&tmp, &["rev-parse", "HEAD"]);
    git_dir_ok(
        &bare_b,
        &["worktree", "remove", "--force", tmp.to_str().unwrap()],
    );
    git_dir_ok(
        &bare_b,
        &[
            "update-ref",
            "refs/heads/main",
            &divergent,
            &repo_b.base_commit,
        ],
    );

    let error = sessions.land(&record.id).expect_err("partial land");
    assert_eq!(error.code, "land.not_fast_forward");
    let partial = sessions.load(&record.id).expect("load");
    assert_eq!(partial.state, SessionState::Gated);
    assert!(partial.landed_repos.contains(&repo_a.repo_id));
    assert!(!partial.landed_repos.contains(&repo_b.repo_id));
    let meta_a = meta_of(&fixture, &repo_a.repo_id);
    let bare_a = git.bare_path(&rid(&meta_a.repo_id));
    assert_eq!(
        git_dir_ok(&bare_a, &["rev-parse", "refs/heads/main"]),
        a_commit,
        "the first repo landed"
    );
    let event_log = xqua_record::EventLog::new(&fixture.home, &host)
        .read_from(None)
        .expect("events");
    assert!(
        event_log
            .iter()
            .any(|event| event.kind == "session.land_partial"),
        "partial land appends session.land_partial"
    );

    // Repair B and resume; the second run finishes both repos.
    git_dir_ok(
        &bare_b,
        &[
            "update-ref",
            "refs/heads/main",
            &repo_b.base_commit,
            &divergent,
        ],
    );
    let landed = sessions.land(&record.id).expect("resume land");
    assert_eq!(landed.state, SessionState::Landed);
    assert!(landed.landed_repos.contains(&repo_a.repo_id));
    assert!(landed.landed_repos.contains(&repo_b.repo_id));
    assert_eq!(
        git_dir_ok(&bare_b, &["rev-parse", "refs/heads/main"]),
        b_commit
    );
}

fn assert_cleanup(fixture: &Fixture, record: &SessionRecord) {
    let host = fixture.host();
    let git = Git::new(&fixture.home, &host);
    let checkouts = Workspaces::new(&fixture.home, &host).checkouts();
    assert!(
        !fixture
            .home
            .path(format!("state/roots/session-{}", record.id))
            .exists(),
        "session CAS root removed"
    );
    assert!(
        xqua_session::SessionFiles::new(&fixture.home, &host)
            .read_alloc(&sid(&record.id))
            .expect("alloc")
            .is_none(),
        "alloc removed"
    );
    assert!(
        xqua_session::SessionFiles::new(&fixture.home, &host)
            .read_pending(&sid(&record.id))
            .expect("pending")
            .is_none(),
        "pending removed"
    );
    for repo in &record.repos {
        assert!(
            checkouts
                .get(&cid(&repo.checkout_id))
                .expect("checkout")
                .is_none(),
            "checkout record removed"
        );
        assert!(!Path::new(&repo.worktree).exists(), "worktree removed");
        let meta = git.open_meta(&rid(&repo.repo_id)).expect("meta");
        assert!(
            !git.worktrees(&meta)
                .expect("worktrees")
                .iter()
                .any(|path| path.to_string_lossy() == repo.worktree),
            "worktree registration pruned"
        );
        assert!(
            git.branch_tip(&meta, &repo.branch)
                .expect("branch")
                .is_none(),
            "session branch deleted"
        );
    }
}

#[test]
fn test_session_cleanup() {
    let fixture = Fixture::new("cleanup");
    setup_workspace(&fixture, "w", false);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let record = create_work(&fixture, "w", "s");
    let record = sessions.open(&record.id).expect("open");
    let worktree = PathBuf::from(&record.repos[0].worktree);
    commit_in(&worktree, "file.txt", "cleanup");
    let record = sessions.gate(&record.id).expect("gate");
    let landed = sessions.land(&record.id).expect("land");
    assert_cleanup(&fixture, &landed);

    let abandoned = create_work(&fixture, "w", "t");
    let abandoned = sessions.abandon(&abandoned.id).expect("abandon");
    assert_cleanup(&fixture, &abandoned);
}

#[test]
fn test_session_isolation() {
    let fixture = Fixture::new("isolation");
    setup_workspace(&fixture, "w", false);
    let first = create_work(&fixture, "w", "one");
    let second = create_work(&fixture, "w", "two");

    assert_ne!(first.repos[0].worktree, second.repos[0].worktree);
    assert_ne!(first.repos[0].branch, second.repos[0].branch);
    let first_wt = PathBuf::from(&first.repos[0].worktree);
    let second_wt = PathBuf::from(&second.repos[0].worktree);
    commit_in(&first_wt, "one.txt", "one");
    let first_head = head_of(&first_wt).0;
    let second_head = head_of(&second_wt).0;
    assert_ne!(first_head, second_head);
    assert_eq!(
        second_head, second.repos[0].base_commit,
        "a commit in one session leaves the other untouched"
    );
    let first_index = git_ok(&first_wt, &["rev-parse", "--git-path", "index"]);
    let second_index = git_ok(&second_wt, &["rev-parse", "--git-path", "index"]);
    assert_ne!(first_index, second_index, "worktree indexes are distinct");
}

#[test]
fn test_session_transition_matrix() {
    let fixture = Fixture::new("matrix");
    setup_workspace(&fixture, "w", false);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);

    let created = create_work(&fixture, "w", "a");
    assert_eq!(created.state, SessionState::Created);
    assert_eq!(
        error_code(sessions.gate(&created.id)),
        "session.invalid_transition"
    );
    assert_eq!(
        error_code(sessions.land(&created.id)),
        "session.invalid_transition"
    );

    let active = sessions.open(&created.id).expect("created -> active");
    assert_eq!(active.state, SessionState::Active);
    assert_eq!(
        error_code(sessions.open(&active.id)),
        "session.invalid_transition"
    );

    let worktree = PathBuf::from(&active.repos[0].worktree);
    commit_in(&worktree, "file.txt", "matrix");
    let gated = sessions.gate(&active.id).expect("active -> gated");
    assert_eq!(gated.state, SessionState::Gated);
    assert_eq!(
        error_code(sessions.open(&gated.id)),
        "session.invalid_transition"
    );
    assert_eq!(
        error_code(sessions.gate(&gated.id)),
        "session.invalid_transition"
    );

    let landed = sessions.land(&gated.id).expect("gated -> landed");
    assert_eq!(landed.state, SessionState::Landed);
    assert_eq!(
        error_code(sessions.open(&landed.id)),
        "session.invalid_transition"
    );
    assert_eq!(
        error_code(sessions.gate(&landed.id)),
        "session.invalid_transition"
    );
    assert_eq!(
        error_code(sessions.land(&landed.id)),
        "session.invalid_transition"
    );
    assert_eq!(
        error_code(sessions.abandon(&landed.id)),
        "session.invalid_transition"
    );

    let abandoned = create_work(&fixture, "w", "b");
    let abandoned = sessions
        .abandon(&abandoned.id)
        .expect("created -> abandoned");
    assert_eq!(abandoned.state, SessionState::Abandoned);
    assert_eq!(
        error_code(sessions.open(&abandoned.id)),
        "session.invalid_transition"
    );
    assert_eq!(
        error_code(sessions.abandon(&abandoned.id)),
        "session.invalid_transition"
    );
}

fn landing_ref(fixture: &Fixture, record: &SessionRecord) -> String {
    let host = fixture.host();
    let meta = meta_of(fixture, &record.repos[0].repo_id);
    let bare = Git::new(&fixture.home, &host).bare_path(&rid(&meta.repo_id));
    git_dir_ok(&bare, &["rev-parse", "refs/heads/main"])
}

#[test]
fn test_session_land_with_required_gate_positive() {
    let fixture = Fixture::new("gate-land-positive");
    setup_workspace(&fixture, "w", true);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let (record, _workspace, _base, _gate) = gated_session(&fixture, "w", "gated");
    let worktree = PathBuf::from(&record.repos[0].worktree);
    let (commit, _tree) = head_of(&worktree);
    let landed = sessions.land(&record.id).expect("a gated session lands");
    assert_eq!(landed.state, SessionState::Landed);
    assert_eq!(landing_ref(&fixture, &landed), commit);
}

#[test]
fn test_session_land_negative_evidence_removed() {
    let fixture = Fixture::new("gate-land-removed");
    setup_workspace(&fixture, "w", true);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let (record, _workspace, base, _gate_id) = gated_session(&fixture, "w", "removed");
    let seg = fixture.home.path("journal/s000001.jnl");
    let len = std::fs::metadata(&seg).expect("meta").len();
    // Truncating below the durable floor must fail closed on land.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&seg)
        .expect("open")
        .set_len(len.saturating_sub(16))
        .expect("truncate journal");
    let error = sessions
        .land(&record.id)
        .expect_err("land refuses when the journal segment is truncated");
    assert_eq!(error.code, "journal.corrupt");
    assert_eq!(landing_ref(&fixture, &record), base, "no ref moved");
}

#[test]
fn test_session_land_negative_record_body_edited() {
    let fixture = Fixture::new("gate-land-body");
    setup_workspace(&fixture, "w", true);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let (record, _workspace, base, _gate_id) = gated_session(&fixture, "w", "body");
    let seg = fixture.home.path("journal/s000001.jnl");
    let mut bytes = std::fs::read(&seg).expect("read journal");
    let last = bytes.len() - 1;
    bytes[last] ^= 0x55;
    std::fs::write(&seg, bytes).expect("tamper journal");
    let error = sessions
        .land(&record.id)
        .expect_err("land refuses a tampered gate record");
    assert_eq!(error.code, "journal.corrupt");
    assert_eq!(landing_ref(&fixture, &record), base, "no ref moved");
}

#[test]
fn test_session_land_negative_argv_edited() {
    let fixture = Fixture::new("gate-land-argv");
    setup_workspace(&fixture, "w", true);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let (record, workspace, base, _gate) = gated_session(&fixture, "w", "argv");
    let rewritten = "[workspace]\nschema = 1\nname = \"w\"\nmembers = []\n\n\
         [sessions]\nlanding = \"gated\"\n\n\
         [gates]\nrequired = [\"check\"]\n\
         [[gates.checks]]\nname = \"check\"\nargv = [\"true\", \"different\"]\n";
    std::fs::write(workspace.root.join("xqua.toml"), rewritten).expect("rewrite");
    let error = sessions
        .land(&record.id)
        .expect_err("a changed argv is refused");
    assert_eq!(error.code, "land.gates_changed");
    assert_eq!(landing_ref(&fixture, &record), base, "no ref moved");
}

#[test]
fn test_session_land_negative_gates_emptied() {
    let fixture = Fixture::new("gate-land-emptied");
    setup_workspace(&fixture, "w", true);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let (record, workspace, base, _gate) = gated_session(&fixture, "w", "emptied");
    let rewritten = "[workspace]\nschema = 1\nname = \"w\"\nmembers = []\n\n\
         [sessions]\nlanding = \"gated\"\n\n\
         [gates]\nrequired = []\n";
    std::fs::write(workspace.root.join("xqua.toml"), rewritten).expect("rewrite");
    let error = sessions
        .land(&record.id)
        .expect_err("emptied required gates are refused");
    assert_eq!(error.code, "land.gates_changed");
    assert_eq!(landing_ref(&fixture, &record), base, "no ref moved");
}

#[test]
fn test_session_land_negative_commit_after_gating() {
    let fixture = Fixture::new("gate-land-commit");
    setup_workspace(&fixture, "w", true);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let (record, _workspace, base, _gate) = gated_session(&fixture, "w", "early");
    let worktree = PathBuf::from(&record.repos[0].worktree);
    commit_in(&worktree, "late.txt", "late");
    let error = sessions
        .land(&record.id)
        .expect_err("a commit after gating is refused");
    assert_eq!(error.code, "land.stale_gate");
    assert_eq!(landing_ref(&fixture, &record), base, "no ref moved");
    assert_eq!(
        sessions.load(&record.id).expect("load").state,
        SessionState::Active,
        "a stale gate returns the session to active"
    );
}

#[test]
fn test_session_recover_restores_creation_request() {
    let fixture = Fixture::new("recover-request");
    setup_two_repo_workspace(&fixture, "w");
    let faults = CrashAt::default();
    faults.arm("session.new.2");
    let crash_host = Host {
        fs: &REAL_FS,
        clock: &REAL_CLOCK,
        fp: &faults,
    };
    let mut request = NewSession::work("s");
    request.workspace = Some("w".to_string());
    request.repos = vec!["a-repo".to_string()];
    request.base = Some("main".to_string());
    let error = Sessions::new(&fixture.home, &crash_host)
        .create(&request)
        .expect_err("armed crash before alloc");
    assert_eq!(error.code, "os.failpoint_crash");
    faults.clear();
    let ids = session_ids(&fixture);
    assert_eq!(ids.len(), 1);
    let id = &ids[0];
    let host = fixture.host();
    let recovered = Sessions::new(&fixture.home, &host)
        .recover(id)
        .expect("recover");
    let record = match recovered {
        Recovery::Completed(record) => record,
        other => panic!("unexpected recovery {other:?}"),
    };
    let workspace = Workspaces::new(&fixture.home, &host)
        .load("w")
        .expect("workspace");
    assert_eq!(
        record.repos.len(),
        1,
        "only the requested member is planned"
    );
    assert_eq!(
        record.repos[0].repo_id, workspace.members[0].repo,
        "the persisted label a-repo is honored"
    );
    assert_eq!(record.repos[0].base_ref, "main");
}

#[test]
fn test_session_recover_leaves_alloc_orphan_and_empty() {
    let fixture = Fixture::new("alloc-orphan");
    setup_workspace(&fixture, "w", false);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let files = xqua_session::SessionFiles::new(&fixture.home, &host);
    let alloc_only = "a".repeat(32);
    let alloc_id = sid(&alloc_only);
    files.ensure_dir(&alloc_id).expect("dir");
    files
        .write_alloc(
            &alloc_id,
            &xqua_session::Alloc {
                created_at: "0".to_string(),
                worktrees: Vec::new(),
            },
        )
        .expect("alloc");
    let empty = "b".repeat(32);
    files.ensure_dir(&sid(&empty)).expect("empty dir");

    let error = sessions
        .recover(&alloc_only)
        .expect_err("an alloc-only orphan is not trashed");
    assert_eq!(error.code, "session.not_found");
    assert!(
        fixture.home.path(format!("sessions/{alloc_only}")).exists(),
        "alloc orphan remains for inspection"
    );
    let error = sessions
        .recover(&empty)
        .expect_err("an empty directory is not trashed");
    assert_eq!(error.code, "session.not_found");
    assert!(fixture.home.path(format!("sessions/{empty}")).exists());
    let rows = sessions.list().expect("list");
    assert!(
        rows.iter()
            .any(|row| row.id == alloc_only && row.state == "alloc-orphan"),
        "session ls surfaces the alloc orphan"
    );
}

#[test]
fn test_session_recover_rejects_traversal() {
    let fixture = Fixture::new("traversal");
    setup_workspace(&fixture, "w", false);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let victim = fixture.home.path("victim");
    std::fs::create_dir_all(&victim).expect("victim");
    let error = sessions
        .recover("../../..")
        .expect_err("a traversal id is refused");
    assert_eq!(error.code, "session.bad_id");
    assert!(victim.exists(), "nothing was moved to trash");
    let proof = sessions
        .status("../../victim")
        .expect_err("status refuses a traversal id");
    assert_eq!(proof.code, "session.bad_id");
}

#[test]
fn test_session_recover_retries_cleanup_marker() {
    let fixture = Fixture::new("cleanup-retry");
    setup_workspace(&fixture, "w", false);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let record = create_work(&fixture, "w", "s");
    let record = sessions.open(&record.id).expect("open");
    let record = sessions.gate(&record.id).expect("gate");
    let landed = sessions.land(&record.id).expect("land");
    assert_eq!(landed.state, SessionState::Landed);
    let files = xqua_session::SessionFiles::new(&fixture.home, &host);
    let id = sid(&landed.id);
    files.write_cleanup_pending(&id).expect("marker");
    assert!(files.has_cleanup_pending(&id));
    assert!(sessions.status(&landed.id).expect("status").cleanup_pending);
    sessions
        .recover(&landed.id)
        .expect("recover retries cleanup");
    assert!(
        !files.has_cleanup_pending(&id),
        "recover clears the cleanup marker"
    );
    assert!(!sessions.status(&landed.id).expect("status").cleanup_pending);
}

#[test]
fn test_session_reconcile_ancestry_and_rebased_tree() {
    // 1. Ancestry mode (exact session commit merged into upstream main).
    {
        let fixture = Fixture::new("reconcile-ancestry");
        let source_repo = setup_workspace(&fixture, "w", true);
        let host = fixture.host();
        let sessions = Sessions::new(&fixture.home, &host);
        let (gated, _ws, _base, _gate) = gated_session(&fixture, "w", "ancestry-payload\n");
        let worktree = PathBuf::from(&gated.repos[0].worktree);
        let (session_commit, session_tree) = head_of(&worktree);

        // Fetch and fast-forward session commit into source_repo's main (simulating PR merge).
        git_ok(&source_repo, &["fetch", worktree.to_str().unwrap(), "HEAD"]);
        git_ok(&source_repo, &["merge", "--ff-only", "FETCH_HEAD"]);
        let (landed, proofs) = sessions
            .reconcile(&gated.id, true)
            .expect("reconcile ancestry");
        assert_eq!(landed.state, SessionState::Landed);
        assert_eq!(proofs.len(), 1);
        assert_eq!(proofs[0].mode(), ReconcileMode::Ancestry);
        assert!(proofs[0].commit_ancestry());
        assert_eq!(proofs[0].matched_commit(), session_commit);
        assert_eq!(proofs[0].session_tree(), session_tree);
        assert_eq!(landing_ref(&fixture, &landed), session_commit);
        assert_cleanup(&fixture, &landed);

        let records = EvidenceLog::new(&fixture.home, &host)
            .records()
            .expect("evidence");
        let land_ev = records
            .iter()
            .find(|r| r.body.kind == "land")
            .expect("land evidence");
        assert_eq!(land_ev.body.body["mode"], "reconcile");
        assert_eq!(
            land_ev.body.body["reconciled"][0]["verification"],
            "ancestry"
        );
        assert_eq!(land_ev.body.body["reconciled"][0]["commit_ancestry"], true);
    }

    // 2. Rebased-tree mode (different commit SHA, exact gated tree, plus a follow-up commit N on top of M).
    {
        let fixture = Fixture::new("reconcile-rebased-tree");
        let source_repo = setup_workspace(&fixture, "w", true);
        let host = fixture.host();
        let sessions = Sessions::new(&fixture.home, &host);
        let (gated, _ws, _base, _gate) = gated_session(&fixture, "w", "rebased-payload\n");
        let session_commit = gated.repos[0].commit.clone();
        let session_tree = gated.repos[0].tree.clone();

        // Create a different commit SHA on upstream main with the exact same root tree M,
        // then add a subsequent commit N on top of M.
        fs::write(source_repo.join("file.txt"), "rebased-payload\n").expect("write");
        git_ok(&source_repo, &["add", "-A"]);
        git_ok(
            &source_repo,
            &[
                "-c",
                "user.name=GitHub",
                "-c",
                "user.email=merge@example.com",
                "commit",
                "-m",
                "rebased PR commit",
            ],
        );
        let commit_m = git_ok(&source_repo, &["rev-parse", "HEAD"]);
        let tree_m = git_ok(&source_repo, &["rev-parse", "HEAD^{tree}"]);
        assert_ne!(
            commit_m, session_commit,
            "rebased commit must have a new SHA"
        );
        assert_eq!(
            tree_m, session_tree,
            "rebased commit M has identical root tree"
        );

        fs::write(source_repo.join("followup.txt"), "later\n").expect("followup");
        git_ok(&source_repo, &["add", "-A"]);
        git_ok(&source_repo, &["commit", "-m", "follow-up commit N"]);
        let commit_n = git_ok(&source_repo, &["rev-parse", "HEAD"]);

        let (landed, proofs) = sessions
            .reconcile(&gated.id, true)
            .expect("reconcile rebased-tree");
        assert_eq!(landed.state, SessionState::Landed);
        assert_eq!(proofs.len(), 1);
        assert_eq!(proofs[0].mode(), ReconcileMode::RebasedTree);
        assert!(!proofs[0].commit_ancestry());
        assert_eq!(proofs[0].matched_commit(), commit_m);
        assert_eq!(proofs[0].target_commit(), commit_n);
        assert_eq!(landing_ref(&fixture, &landed), commit_n);
        assert_cleanup(&fixture, &landed);

        let records = EvidenceLog::new(&fixture.home, &host)
            .records()
            .expect("evidence");
        let land_ev = records
            .iter()
            .find(|r| r.body.kind == "land")
            .expect("land evidence");
        assert_eq!(land_ev.body.body["mode"], "reconcile");
        assert_eq!(
            land_ev.body.body["reconciled"][0]["verification"],
            "rebased-tree"
        );
        assert_eq!(land_ev.body.body["reconciled"][0]["commit_ancestry"], false);
        assert_eq!(
            land_ev.body.body["reconciled"][0]["matched_commit"],
            commit_m
        );
        assert_eq!(
            land_ev.body.body["reconciled"][0]["target_commit"],
            commit_n
        );
    }
}

#[test]
fn test_session_reconcile_refuses_modified_tree_and_patch_similarity() {
    let fixture = Fixture::new("reconcile-refuse-patch");
    let source_repo = setup_workspace(&fixture, "w", true);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let (gated, _ws, base, _gate) = gated_session(&fixture, "w", "session-change\n");

    // Intervening commit on upstream main modifies an unrelated file, then applies
    // the exact same patch (`file.txt` -> "session-change\n") so git patch-id matches
    // while the root tree OID differs from gated.tree.
    fs::write(source_repo.join("unrelated.txt"), "upstream\n").expect("unrelated");
    git_ok(&source_repo, &["add", "-A"]);
    git_ok(&source_repo, &["commit", "-m", "unrelated upstream commit"]);
    fs::write(source_repo.join("file.txt"), "session-change\n").expect("same patch");
    git_ok(&source_repo, &["add", "-A"]);
    git_ok(&source_repo, &["commit", "-m", "rebased with moved base"]);

    let err = sessions
        .reconcile(&gated.id, true)
        .expect_err("reconcile must refuse modified root tree even with identical patch");
    assert_eq!(err.code, "reconcile.unverified");
    assert_eq!(err.exit, 4);
    assert_eq!(
        sessions.load(&gated.id).expect("load").state,
        SessionState::Gated
    );
    assert_eq!(
        landing_ref(&fixture, &gated),
        base,
        "local ref must not move"
    );
}

#[test]
fn test_session_reconcile_enforces_scope_approvals_and_crash_recovery() {
    // 1. high_risk 2-reviewer floor on reconcile
    {
        let fixture = Fixture::new("reconcile-high-risk");
        let source_repo = setup_workspace(&fixture, "w", true);
        let host = fixture.host();
        let workspace = Workspaces::new(&fixture.home, &host)
            .load("w")
            .expect("workspace");
        let scoped_toml = format!(
            "{}\n[scope]\nhigh_risk = [\"critical/**\"]\n",
            fs::read_to_string(workspace.root.join("xqua.toml")).expect("read toml")
        );
        fs::write(workspace.root.join("xqua.toml"), scoped_toml).expect("write scope");
        let workspace = Workspaces::new(&fixture.home, &host)
            .load("w")
            .expect("reloaded workspace");

        let sessions = Sessions::new(&fixture.home, &host);
        let record = create_work(&fixture, "w", "hr");
        let record = sessions.open(&record.id).expect("open");
        let worktree = PathBuf::from(&record.repos[0].worktree);
        fs::create_dir_all(worktree.join("critical")).expect("critical dir");
        commit_in(&worktree, "critical/auth.rs", "pub fn ok() {}\n");
        let (commit, tree) = head_of(&worktree);
        let gate_id = grant(&fixture, &record, &workspace, "reviewer-1");
        let gated = sessions.gate(&record.id).expect("gate");

        // Upstream main receives exact commit
        git_ok(&source_repo, &["fetch", worktree.to_str().unwrap(), "HEAD"]);
        git_ok(&source_repo, &["merge", "--ff-only", "FETCH_HEAD"]);

        let err = sessions
            .reconcile(&gated.id, true)
            .expect_err("high_risk requires 2 distinct reviewers");
        assert_eq!(err.code, "session.high_risk_approval_missing");
        assert_eq!(err.exit, 4);

        // Add second distinct reviewer approval -> reconcile succeeds
        seal_approval(
            &fixture,
            &gated.id,
            &gated.repos[0].repo_id,
            &commit,
            &tree,
            &gate_id,
            "reviewer-2",
        );
        let (landed, proofs) = sessions
            .reconcile(&gated.id, true)
            .expect("reconcile with 2 approvals");
        assert_eq!(landed.state, SessionState::Landed);
        assert_eq!(proofs[0].mode(), ReconcileMode::Ancestry);
    }

    // 2. Crash recovery across session.reconcile.1, .2, .3 (including idempotent single land evidence seal)
    for point in [
        "session.reconcile.1",
        "session.reconcile.2",
        "session.reconcile.3",
    ] {
        let fixture = Fixture::new(&format!("reconcile-crash-{}", point.replace('.', "-")));
        let source_repo = setup_workspace(&fixture, "w", true);
        let (gated, _ws, _base, _gate) = gated_session(&fixture, "w", "crash-recovery\n");
        fs::write(source_repo.join("file.txt"), "crash-recovery\n").expect("write");
        git_ok(&source_repo, &["add", "-A"]);
        git_ok(
            &source_repo,
            &[
                "-c",
                "user.name=GitHub",
                "-c",
                "user.email=merge@example.com",
                "commit",
                "-m",
                "rebased",
            ],
        );
        let commit_m = git_ok(&source_repo, &["rev-parse", "HEAD"]);

        let faults = CrashAt::default();
        faults.arm(point);
        let crash_host = Host {
            fs: &REAL_FS,
            clock: &REAL_CLOCK,
            fp: &faults,
        };
        let err = Sessions::new(&fixture.home, &crash_host)
            .reconcile(&gated.id, true)
            .expect_err("armed failpoint must crash");
        assert_eq!(err.code, "os.failpoint_crash", "crash point {point}");
        faults.clear();

        let host = fixture.host();
        let sessions = Sessions::new(&fixture.home, &host);
        let recovered = match sessions.recover(&gated.id).expect("recover") {
            Recovery::Completed(rec) => rec,
            other => panic!("unexpected recovery at {point}: {other:?}"),
        };
        assert_eq!(recovered.state, SessionState::Landed, "recovered {point}");
        assert_eq!(landing_ref(&fixture, &recovered), commit_m);
        assert_cleanup(&fixture, &recovered);

        let land_records: Vec<_> = EvidenceLog::new(&fixture.home, &host)
            .records()
            .expect("evidence")
            .into_iter()
            .filter(|r| r.body.kind == "land")
            .collect();
        assert_eq!(
            land_records.len(),
            1,
            "recover after {point} must seal land evidence exactly once"
        );
        assert_eq!(land_records[0].body.body["mode"], "reconcile");
        assert_eq!(
            land_records[0].body.body["reconciled"][0]["verification"],
            "rebased-tree"
        );
    }
}
