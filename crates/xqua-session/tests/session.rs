//! The session state machine, crash recovery, gate binding, and landing.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex, mpsc},
};

use serde_json::json;
use xqua_cas::{Cas, RootConfirm, TreeHash, canonical_json};
use xqua_git::{CheckoutId, Git, RepoId, RepoMeta};
use xqua_home::{Home, MapEnv};
use xqua_os::{Failpoints, Fault, Host};
use xqua_record::{
    Actor, Approval, CommandSpec, EventLog, EvidenceBody, EvidenceLog, Gate as ApprovalGate,
    Receipts, RepoSubject, Subject, VerificationSummary,
};
use xqua_session::{
    EvidenceId, ForkRequest, GateEvidenceBody, NewSession, ReconcileMode, Recovery, SessionFiles,
    SessionId, SessionKind, SessionRecord, SessionSnapshot, SessionState, Sessions,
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
        gate_digest: None,
        input_tree: input.input_tree.to_string(),
        commit_tree: input.tree.to_string(),
        exit: input.body_exit,
        action_evidence: EvidenceId::parse("a".repeat(64)).expect("evidence"),
    };
    let mut evidence = evidence_body(
        input.session,
        "gate",
        input.repo_id,
        input.commit,
        input.tree,
        body.to_value(),
    );
    evidence.proof = Some(VerificationSummary {
        assumptions: vec![
            format!("sandbox:{}", input.gate.sandbox.as_str()),
            format!("network:{}", input.gate.network),
        ],
        ..VerificationSummary::default()
    });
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

    // Pre-flight checks all repos before moving any ref (Bug 13):
    // B fails land.not_fast_forward, so A's main branch stays at base_commit.
    let error = sessions.land(&record.id).expect_err("preflight fails on B");
    assert_eq!(error.code, "land.not_fast_forward");
    let after_fail = sessions.load(&record.id).expect("load");
    assert_eq!(after_fail.state, SessionState::Gated);
    assert!(after_fail.landed_repos.is_empty());
    let meta_a = meta_of(&fixture, &repo_a.repo_id);
    let bare_a = git.bare_path(&rid(&meta_a.repo_id));
    assert_eq!(
        git_dir_ok(&bare_a, &["rev-parse", "refs/heads/main"]),
        repo_a.base_commit,
        "first repo must not move when second repo fails pre-flight"
    );

    // Repair B and land; both repos move together.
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
        git_dir_ok(&bare_a, &["rev-parse", "refs/heads/main"]),
        a_commit
    );
    assert_eq!(
        git_dir_ok(&bare_b, &["rev-parse", "refs/heads/main"]),
        b_commit
    );
}

#[test]
fn test_session_land_after_partial_and_new_commit_in_landed_repo() {
    let fixture = Fixture::new("land-partial-new-commit");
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
    commit_in(Path::new(&repo_a.worktree), "a1.txt", "a1");
    commit_in(Path::new(&repo_b.worktree), "b1.txt", "b1");
    let record = sessions.gate(&record.id).expect("gate");
    let a1_commit = head_of(Path::new(&repo_a.worktree)).0;
    let b1_commit = head_of(Path::new(&repo_b.worktree)).0;

    // Simulate a partial landing where A already moved main and recorded landed_repos,
    // while B stayed unlanded.
    let git = Git::new(&fixture.home, &host);
    let meta_a = meta_of(&fixture, &repo_a.repo_id);
    let bare_a = git.bare_path(&rid(&meta_a.repo_id));
    git_dir_ok(
        &bare_a,
        &[
            "update-ref",
            "refs/heads/main",
            &a1_commit,
            &repo_a.base_commit,
        ],
    );
    let record_path = fixture
        .home
        .path(format!("sessions/{}/session.toml", record.id));
    let raw = fs::read_to_string(&record_path).expect("read session.toml");
    assert!(raw.contains("landed_repos = []"));
    fs::write(
        &record_path,
        raw.replace(
            "landed_repos = []",
            &format!("landed_repos = [{:?}]", repo_a.repo_id),
        ),
    )
    .expect("write partial");

    // Add a new commit in the already-landed repo A (Bug 12).
    commit_in(Path::new(&repo_a.worktree), "a2.txt", "a2");
    let a2_commit = head_of(Path::new(&repo_a.worktree)).0;

    // Ungated land must detect the change and return the session to Active.
    let err = sessions.land(&record.id).expect_err("stale gate");
    assert_eq!(err.code, "land.stale_gate");
    let active = sessions.load(&record.id).expect("load active");
    assert_eq!(active.state, SessionState::Active);

    // Re-gate and land: A's new commit must not be skipped or lost.
    sessions.gate(&record.id).expect("regate");
    let landed = sessions.land(&record.id).expect("land both");
    assert_eq!(landed.state, SessionState::Landed);
    assert_eq!(
        git_dir_ok(&bare_a, &["rev-parse", "refs/heads/main"]),
        a2_commit,
        "new commit in previously landed repo must land on main"
    );
    let meta_b = meta_of(&fixture, &repo_b.repo_id);
    let bare_b = git.bare_path(&rid(&meta_b.repo_id));
    assert_eq!(
        git_dir_ok(&bare_b, &["rev-parse", "refs/heads/main"]),
        b1_commit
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

/// Replace everything from `[gates]` on in the registered `xqua.toml`.
fn set_gates(workspace: &Workspace, gates: &str) {
    let path = workspace.root.join("xqua.toml");
    let text = fs::read_to_string(&path).expect("toml");
    let head = text.split("[gates]").next().expect("head");
    fs::write(
        &path,
        format!("{head}[gates]\nrequired = [\"check\"]\n{gates}"),
    )
    .expect("gates");
}

fn check(argv: &str, rest: &str) -> String {
    let argv: Vec<String> = argv.split(' ').map(|word| format!("{word:?}")).collect();
    format!(
        "[[gates.checks]]\nname = \"check\"\nargv = [{}]\n{rest}",
        argv.join(", ")
    )
}

/// Bind one gate record of `xqua` 0.10.2, and the action record it names, to the
/// HEAD of `record` and the declared argv of gate `check`; then approve it.
fn seal_legacy(fixture: &Fixture, record: &SessionRecord, workspace: &Workspace, name: &str) {
    let all: serde_json::Value = serde_json::from_str(include_str!(
        "../../xqua-record/tests/fixtures/gates-0.10.2.json"
    ))
    .expect("fixture");
    let repo = &record.repos[0];
    let (commit, tree) = head_of(Path::new(&repo.worktree));
    let host = fixture.host();
    let log = EvidenceLog::new(&fixture.home, &host);
    let adopt = |part: &str| -> EvidenceBody {
        let mut body: EvidenceBody =
            serde_json::from_value(all[name][part].clone()).expect("a 0.10.2 record");
        body.actor.session = record.id.clone();
        body.subject = Subject {
            session: record.id.clone(),
            repos: vec![RepoSubject {
                repo_id: repo.repo_id.clone(),
                commit: commit.clone(),
                tree: tree.clone(),
            }],
        };
        body
    };
    let action = log.append(adopt("action")).expect("action").id;
    let mut gate = adopt("gate");
    gate.body["gate_name"] = json!("check");
    gate.body["argv_digest"] = json!(workspace.gate("check").expect("gate").argv_digest);
    gate.body["commit_tree"] = json!(tree);
    gate.body["input_tree"] = json!(tree);
    gate.body["action_evidence"] = json!(action);
    let gate = log.append(gate).expect("gate").id;
    seal_approval(
        fixture,
        &record.id,
        &repo.repo_id,
        &commit,
        &tree,
        &gate,
        "reviewer",
    );
}

/// Evidence of `xqua` 0.10.2 has no gate digest. It satisfies a gate only if it
/// proves the current settings by itself.
#[test]
fn evidence_of_0_10_2_counts_only_under_settings_it_proves() {
    let test = |rest: &str| check("xqua test", rest);
    let build_require = "[build]\nread_patch = \"require\"\n";
    let cases = [
        ("plain", check("true", ""), true),
        ("test", test(""), true),
        // L1
        ("plain", check("true", "sandbox = \"off\"\n"), false),
        ("plain", check("true", "sandbox = \"require\"\n"), false),
        ("plain", check("true", "network = true\n"), false),
        (
            "plain",
            check("true", "ro_paths = [\"/opt/data\"]\n"),
            false,
        ),
        // L2
        ("plain", check("true", "read_patch = \"require\"\n"), true),
        (
            "plain_off",
            check("true", "read_patch = \"require\"\n"),
            false,
        ),
        ("plain_off", check("true", build_require), false),
        ("engine_off", check("xqua check", build_require), false),
        ("engine_require", check("xqua check", build_require), true),
        (
            "plain_off",
            check("xqua check --via cargo", build_require),
            true,
        ),
        // L3
        ("test_replayed", test(""), false),
        (
            "test_replayed",
            test("test_cache = \"verified_only\"\n"),
            true,
        ),
        (
            "test_replayed",
            format!("test_cache = \"verified_only\"\n{}", test("")),
            true,
        ),
        // L4
        ("test_quarantined", test(""), false),
        ("test_quarantined", test("allow_quarantined = true\n"), true),
        // L5
        ("test", test("[test]\nstrict_ro_workspace = true\n"), false),
        ("test", test("[test]\nstrict_ro_workspace = false\n"), true),
        ("test", test("[test]\ncache = \"require\"\n"), false),
        ("test", test("[test]\nconfinement = \"auto\"\n"), false),
        (
            "plain",
            check("true", "[test]\nstrict_ro_workspace = true\n"),
            true,
        ),
        // L6
        (
            "task",
            check(
                "xqua task run verify",
                "sandbox = \"off\"\n[[tasks]]\nname = \"verify\"\nargv = [\"true\"]\n",
            ),
            false,
        ),
        ("prove", check("xqua prove sim", ""), false),
        ("prove", check("xqua prove sim", build_require), false),
    ];
    let fixture = Fixture::new("legacy-gates");
    setup_workspace(&fixture, "w", true);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let workspaces = Workspaces::new(&fixture.home, &host);
    let root = workspaces.load("w").expect("workspace");
    let try_gate = |name: &str, gates: &str, file: &str| {
        set_gates(&root, gates);
        let workspace = workspaces.load("w").expect("workspace");
        let record = create_work(&fixture, "w", "s");
        let record = sessions.open(&record.id).expect("open");
        commit_in(Path::new(&record.repos[0].worktree), file, &record.id);
        seal_legacy(&fixture, &record, &workspace, name);
        sessions
            .gate(&record.id)
            .map(|record| record.id)
            .map_err(|error| error.code)
    };
    for (name, gates, counts) in cases {
        let result = try_gate(name, &gates, "file.txt");
        assert_eq!(result.is_ok(), counts, "{name}: {result:?}\n{gates}");
        if let Err(code) = result {
            assert_eq!(code, "record.gate_missing", "{name}:\n{gates}");
        }
    }
    // L6: the `xqua.toml` of the commit governs `xqua prove`, and no legacy
    // record of a prove gate is held to `read_patch`.
    let mut gated = String::new();
    for rest in ["", build_require] {
        gated = try_gate("prove", &check("xqua prove sim", rest), "xqua.toml").expect("gate");
    }
    let landed = sessions.land(&gated).expect("lands on 0.10.2 evidence");
    assert_eq!(landed.state, SessionState::Landed);
    EvidenceLog::new(&fixture.home, &host)
        .verify()
        .expect("the chain stays valid");
}

/// After gating, a changed setting refuses the landing but keeps the session
/// gated. A new pass and approval of the same commit land it.
#[test]
fn a_gated_session_recovers_on_the_same_commit() {
    let fixture = Fixture::new("gate-land-recover");
    setup_workspace(&fixture, "w", true);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let (record, workspace, base, _gate) = gated_session(&fixture, "w", "settings");
    set_gates(&workspace, &check("true check", "sandbox = \"require\"\n"));
    let error = sessions.land(&record.id).expect_err("changed settings");
    assert_eq!(error.code, "land.gates_changed");
    assert_eq!(landing_ref(&fixture, &record), base, "no ref moved");
    assert_eq!(
        sessions.load(&record.id).expect("load").state,
        SessionState::Gated
    );

    // This pass carries the digest of the current settings, and no proof.
    let changed = Workspaces::new(&fixture.home, &host)
        .load("w")
        .expect("workspace");
    let repo = &record.repos[0];
    let digest = changed.gate_digest("check").expect("digest");
    let body = GateEvidenceBody {
        gate_name: "check".to_string(),
        argv_digest: changed.gate("check").expect("gate").argv_digest.clone(),
        gate_digest: Some(digest.clone()),
        input_tree: repo.tree.clone(),
        commit_tree: repo.tree.clone(),
        exit: 0,
        action_evidence: EvidenceId::parse("a".repeat(64)).expect("evidence"),
    }
    .to_value();
    assert_eq!(body["gate_digest"], digest);
    let gate = EvidenceLog::new(&fixture.home, &host)
        .append(evidence_body(
            &record.id,
            "gate",
            &repo.repo_id,
            &repo.commit,
            &repo.tree,
            body,
        ))
        .expect("gate")
        .id;
    let error = sessions.land(&record.id).expect_err("not approved yet");
    assert_eq!(error.code, "record.approval_missing");
    seal_approval(
        &fixture,
        &record.id,
        &repo.repo_id,
        &repo.commit,
        &repo.tree,
        &gate,
        "reviewer",
    );
    let landed = sessions.land(&record.id).expect("lands");
    assert_eq!(landing_ref(&fixture, &landed), repo.commit);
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

struct BarrierAt {
    point: &'static str,
    entered: Mutex<Option<mpsc::Sender<()>>>,
    release: Mutex<Option<mpsc::Receiver<()>>>,
}

impl Failpoints for BarrierAt {
    fn check(&self, point: &str) -> std::result::Result<(), Fault> {
        if point == self.point {
            if let Some(tx) = self.entered.lock().expect("lock").take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release.lock().expect("lock").take() {
                let _ = rx.recv();
            }
        }
        Ok(())
    }
}

#[test]
fn test_snapshot_capture_dedup_gc_and_restore_preserves_ignored() {
    let fixture = Fixture::new("snap-restore");
    setup_workspace(&fixture, "w", false);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);

    let created = create_work(&fixture, "w", "snap");
    // restore refuses Created with session.invalid_transition (exit 4)
    let err = sessions
        .restore(&created.id, "s-1")
        .expect_err("Created cannot restore");
    assert_eq!(err.code, "session.invalid_transition");
    assert_eq!(err.exit, 4);

    let active = sessions.open(&created.id).expect("open");
    let wt = PathBuf::from(&active.repos[0].worktree);
    let repo_id = active.repos[0].repo_id.clone();

    // Commit a tracked file to delete later, and set up .gitignore for warm target/.
    fs::write(wt.join(".gitignore"), "target/\n.xqua-engine/\n").expect("gitignore");
    fs::write(wt.join("delete_me.txt"), "gone soon\n").expect("del");
    fs::write(wt.join("sub_keep.txt"), "v1\n").expect("sub");
    git_ok(&wt, &["add", "-A"]);
    git_ok(&wt, &["commit", "-m", "base files"]);

    // Make dirty changes: modify tracked, delete tracked, add untracked + exec bit + symlink.
    fs::write(wt.join("sub_keep.txt"), "v2-dirty\n").expect("edit");
    fs::remove_file(wt.join("delete_me.txt")).expect("delete tracked");
    fs::create_dir_all(wt.join("bin")).expect("bin dir");
    fs::write(wt.join("bin/run.sh"), "#!/bin/sh\necho hi\n").expect("script");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(wt.join("bin/run.sh"), fs::Permissions::from_mode(0o755))
            .expect("chmod");
        std::os::unix::fs::symlink("../sub_keep.txt", wt.join("bin/link.txt")).expect("symlink");
    }
    fs::create_dir_all(wt.join("target/debug")).expect("target dir");
    fs::write(wt.join("target/debug/warm.rlib"), "warm-cache").expect("warm");
    fs::create_dir_all(wt.join(".xqua-engine")).expect("engine dir");
    fs::write(wt.join(".xqua-engine/slot.json"), "{}").expect("slot");

    let snap1 = sessions
        .snapshot(&active.id, Some("snap-1"), Some("checkpoint one"))
        .expect("snapshot 1");
    assert_eq!(snap1.id, "snap-1");
    assert_eq!(snap1.label.as_deref(), Some("checkpoint one"));
    let expected_dirty = if cfg!(unix) { 4 } else { 3 };
    assert_eq!(snap1.repos[0].dirty_files, expected_dirty);
    assert_eq!(snap1.repos[0].deleted, vec!["delete_me.txt"]);

    // Second snapshot with identical dirty state deduplicates blobs in CAS.
    let cas = Cas::new(&fixture.home, &host);
    let blobs_before = cas.list_blobs().expect("blobs").len();
    let snap2 = sessions
        .snapshot(&active.id, Some("snap-2"), None)
        .expect("snapshot 2");
    let blobs_after = cas.list_blobs().expect("blobs").len();
    assert_eq!(blobs_before, blobs_after, "unchanged blobs deduplicate");
    assert_eq!(
        snap1.repos[0].overlay_tree, snap2.repos[0].overlay_tree,
        "identical overlay produces identical TreeHash"
    );

    let list = sessions.snapshots(&active.id).expect("snapshots");
    assert_eq!(list.len(), 2);

    // Dirty worktree further WITHOUT advancing HEAD (HEAD == head_commit restore).
    fs::write(wt.join("sub_keep.txt"), "v3-clobber\n").expect("clobber");
    fs::write(wt.join("extra_untracked.txt"), "remove me\n").expect("extra");
    fs::write(wt.join("delete_me.txt"), "recreated\n").expect("recreate");

    let restored_same_head = sessions
        .restore(&active.id, "snap-1")
        .expect("restore at same HEAD");
    assert_eq!(
        restored_same_head.repos[0].commit,
        snap1.repos[0].head_commit
    );
    assert_eq!(
        fs::read_to_string(wt.join("sub_keep.txt")).expect("read"),
        "v2-dirty\n"
    );
    assert!(!wt.join("delete_me.txt").exists(), "deleted file removed");
    assert!(
        !wt.join("extra_untracked.txt").exists(),
        "untracked removed"
    );
    assert_eq!(
        fs::read_to_string(wt.join("target/debug/warm.rlib")).expect("warm preserved"),
        "warm-cache"
    );
    assert_eq!(
        fs::read_to_string(wt.join(".xqua-engine/slot.json")).expect("engine preserved"),
        "{}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(wt.join("bin/run.sh"))
            .expect("meta")
            .permissions()
            .mode();
        assert_ne!(mode & 0o111, 0, "exec bit restored");
        assert_eq!(
            fs::read_link(wt.join("bin/link.txt")).expect("readlink"),
            PathBuf::from("../sub_keep.txt")
        );
    }

    // Advance HEAD to a new commit, run git gc + cas gc, and restore back to snap-1.
    commit_in(&wt, "later.txt", "later\n");
    let bare = Git::new(&fixture.home, &host).bare_path(&rid(&repo_id));
    git_dir_ok(&bare, &["gc", "--prune=now"]);
    cas.gc(false).expect("cas gc");

    let restored_moved_head = sessions
        .restore(&active.id, "snap-1")
        .expect("restore after HEAD moved");
    assert_eq!(
        restored_moved_head.repos[0].commit,
        snap1.repos[0].head_commit
    );
    assert!(!wt.join("later.txt").exists());
    assert_eq!(
        fs::read_to_string(wt.join("target/debug/warm.rlib")).expect("warm preserved"),
        "warm-cache"
    );

    // Pre-flight failure on missing/corrupt CAS tree leaves worktree untouched.
    let tree_hex = snap2.repos[0]
        .overlay_tree
        .as_ref()
        .expect("tree")
        .as_str()
        .to_string();
    let tree_path = fixture.home.path(format!(
        "cas/trees/{}/{}/{tree_hex}",
        &tree_hex[..2],
        &tree_hex[2..4]
    ));
    let saved_tree = fs::read(&tree_path).expect("read tree");
    host.fs.set_readonly(&tree_path, false).expect("writable");
    fs::write(&tree_path, b"corrupt-tree").expect("corrupt tree");
    fs::write(wt.join("sentinel.txt"), "stay").expect("sentinel");
    let err = sessions
        .restore(&active.id, "snap-2")
        .expect_err("corrupt tree must fail preflight");
    assert_eq!(err.code, "cas.corrupt");
    assert_eq!(
        fs::read_to_string(wt.join("sentinel.txt")).expect("sentinel intact"),
        "stay"
    );
    fs::write(&tree_path, saved_tree).expect("restore tree");
    host.fs.set_readonly(&tree_path, true).expect("readonly");
    fs::remove_file(wt.join("sentinel.txt")).expect("clean sentinel");

    // Gated allows restore (transitioning back to Active); Abandoned refuses restore.
    git_ok(&wt, &["add", "-A"]);
    git_ok(&wt, &["commit", "-m", "commit before gate"]);
    let gated = sessions.gate(&active.id).expect("gate");
    let restored_from_gated = sessions
        .restore(&gated.id, "snap-1")
        .expect("restore from gated");
    assert_eq!(restored_from_gated.state, SessionState::Active);
    let abandoned = sessions.abandon(&restored_from_gated.id).expect("abandon");
    assert_eq!(
        error_code(sessions.restore(&abandoned.id, "snap-1")),
        "session.invalid_transition"
    );
    assert_cleanup(&fixture, &abandoned);
    assert!(
        !fixture
            .home
            .path(format!("state/roots/session-snap-{}-snap-1", abandoned.id))
            .exists(),
        "snapshot CAS root released on cleanup"
    );
    let refs = git_dir_ok(
        &bare,
        &[
            "for-each-ref",
            &format!("refs/xqua/snapshots/{}/", abandoned.id),
        ],
    );
    assert!(refs.is_empty(), "snapshot git refs deleted on cleanup");
    // Terminal sessions still list snapshots and refuse restore/fork/snapshot.
    assert_eq!(sessions.snapshots(&abandoned.id).expect("list").len(), 2);
    assert_eq!(
        error_code(sessions.restore(&abandoned.id, "snap-1")),
        "session.invalid_transition"
    );
    assert_eq!(
        sessions
            .snapshot(&abandoned.id, Some("snap-3"), None)
            .expect_err("terminal snapshot")
            .code,
        "session.invalid_transition"
    );
}

#[test]
fn test_snapshot_restore_preserves_newly_ignored_and_refuses_tracked_ignored_overwrite() {
    let fixture = Fixture::new("snap-ignored-protect");
    setup_workspace(&fixture, "w", false);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);

    let created = create_work(&fixture, "w", "ign");
    let active = sessions.open(&created.id).expect("open");
    let wt = PathBuf::from(&active.repos[0].worktree);

    // Snapshot S1 has no .gitignore for secret.env, and tracks tracked_secret.env.
    fs::write(wt.join("code.txt"), "v1\n").expect("code");
    fs::write(wt.join("tracked_secret.env"), "OLD=1\n").expect("tracked secret");
    git_ok(&wt, &["add", "-A"]);
    git_ok(&wt, &["commit", "-m", "s1"]);
    sessions
        .snapshot(&active.id, Some("s1"), None)
        .expect("snap s1");

    // Later commit adds .gitignore for secret.env and stops tracking tracked_secret.env.
    git_ok(&wt, &["rm", "--cached", "tracked_secret.env"]);
    fs::remove_file(wt.join("tracked_secret.env")).expect("rm");
    fs::write(wt.join(".gitignore"), "secret.env\ntracked_secret.env\n").expect("gitignore");
    fs::write(wt.join("code.txt"), "v2\n").expect("code v2");
    git_ok(&wt, &["add", "-A"]);
    git_ok(&wt, &["commit", "-m", "ignore secrets"]);

    // Case A: secret.env is ignored now and was NOT in S1 -> restore must preserve it.
    fs::write(wt.join("secret.env"), "KEEP_ME=1\n").expect("secret");
    sessions
        .restore(&active.id, "s1")
        .expect("restore s1 preserves newly ignored secret.env");
    assert_eq!(
        fs::read_to_string(wt.join("secret.env")).expect("secret preserved"),
        "KEEP_ME=1\n"
    );
    assert_eq!(
        fs::read_to_string(wt.join("code.txt")).expect("code restored"),
        "v1\n"
    );

    // Case B: move back to ignore commit, create ignored tracked_secret.env locally,
    // and try restoring S1 (which tracks tracked_secret.env) -> must refuse without overwriting.
    fs::write(wt.join(".gitignore"), "secret.env\ntracked_secret.env\n").expect("gitignore");
    git_ok(&wt, &["rm", "--cached", "tracked_secret.env"]);
    fs::write(wt.join("tracked_secret.env"), "LIVE_LOCAL=2\n").expect("local ignored");
    git_ok(&wt, &["add", ".gitignore"]);
    git_ok(&wt, &["commit", "-m", "re-ignore"]);

    let err = sessions
        .restore(&active.id, "s1")
        .expect_err("must refuse overwriting ignored file tracked in snapshot");
    assert_eq!(err.code, "session.restore_ignored_conflict");
    assert_eq!(
        fs::read_to_string(wt.join("tracked_secret.env")).expect("local ignored untouched"),
        "LIVE_LOCAL=2\n"
    );
}

#[test]
fn test_snapshot_dir_to_symlink_copy_vs_rename_and_safety_rejects() {
    let fixture = Fixture::new("snap-safety");
    setup_workspace(&fixture, "w", false);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let created = create_work(&fixture, "w", "safety");
    let active = sessions.open(&created.id).expect("open");
    let wt = PathBuf::from(&active.repos[0].worktree);

    // Setup tracked files for rename vs copy and dir->symlink tests.
    fs::create_dir_all(wt.join("dir_slot")).expect("dir_slot");
    fs::write(wt.join("dir_slot/inner.txt"), "inside").expect("inner");
    fs::write(wt.join("orig_mv.txt"), "move me\n").expect("orig_mv");
    fs::write(wt.join("orig_cp.txt"), "copy me\n").expect("orig_cp");
    git_ok(&wt, &["add", "-A"]);
    git_ok(&wt, &["commit", "-m", "tracked"]);

    // Rename vs copy: `git mv` marks old path deleted; copy leaves old path untouched.
    git_ok(&wt, &["mv", "orig_mv.txt", "renamed_mv.txt"]);
    fs::copy(wt.join("orig_cp.txt"), wt.join("copied_cp.txt")).expect("copy");
    let snap_rc = sessions
        .snapshot(&active.id, Some("mv-cp"), None)
        .expect("mv-cp");
    assert!(
        snap_rc.repos[0]
            .deleted
            .contains(&"orig_mv.txt".to_string()),
        "rename marks old path deleted"
    );
    assert!(
        !snap_rc.repos[0]
            .deleted
            .contains(&"orig_cp.txt".to_string()),
        "copy never deletes source"
    );
    commit_in(&wt, "sync.txt", "sync\n");
    sessions
        .restore(&active.id, "mv-cp")
        .expect("restore mv-cp");
    assert!(!wt.join("orig_mv.txt").exists());
    assert!(wt.join("renamed_mv.txt").exists());
    assert!(wt.join("orig_cp.txt").exists());
    assert!(wt.join("copied_cp.txt").exists());

    // dir -> symlink (and empty parent dir pruning) on Unix
    #[cfg(unix)]
    {
        fs::remove_dir_all(wt.join("dir_slot")).expect("rm dir_slot");
        std::os::unix::fs::symlink("orig_cp.txt", wt.join("dir_slot")).expect("dir->symlink");
        sessions
            .snapshot(&active.id, Some("dir-sym"), None)
            .expect("dir->symlink snapshot");
        // Reset back to HEAD where dir_slot is a directory, then restore dir-sym!
        git_ok(&wt, &["checkout", "-f", "HEAD"]);
        git_ok(&wt, &["clean", "-fd"]);
        assert!(wt.join("dir_slot/inner.txt").exists());
        sessions
            .restore(&active.id, "dir-sym")
            .expect("restore dir->symlink");
        assert!(
            fs::symlink_metadata(wt.join("dir_slot"))
                .expect("lstat")
                .file_type()
                .is_symlink(),
            "dir_slot restored as symlink"
        );
        assert_eq!(
            fs::read_link(wt.join("dir_slot")).expect("readlink"),
            PathBuf::from("orig_cp.txt")
        );
    }

    // Reject NTFS short name GIT~1 in worktree
    git_ok(&wt, &["checkout", "-f", "HEAD"]);
    git_ok(&wt, &["clean", "-fd"]);
    fs::create_dir_all(wt.join("GIT~1")).expect("git~1");
    fs::write(wt.join("GIT~1/config"), "bad").expect("bad");
    let err = sessions
        .snapshot(&active.id, Some("bad-ntfs"), None)
        .expect_err("GIT~1 must fail");
    assert_eq!(err.code, "session.snapshot_unsafe_path");
    fs::remove_dir_all(wt.join("GIT~1")).expect("clean git~1");

    // Reject nested git repo with session.snapshot_unsupported_entry
    init_repo(&wt.join("nested"), "nested");
    let err = sessions
        .snapshot(&active.id, Some("nested-git"), None)
        .expect_err("nested git repo must fail");
    assert_eq!(err.code, "session.snapshot_unsupported_entry");
    fs::remove_dir_all(wt.join("nested")).expect("clean nested");

    // Reject escaping/chained symlinks and symlinked parent dirs on Unix
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("../outside", wt.join("escape_link")).expect("escape");
        let err = sessions
            .snapshot(&active.id, Some("bad-sym1"), None)
            .expect_err("escaping symlink");
        assert_eq!(err.code, "session.snapshot_unsafe_path");
        fs::remove_file(wt.join("escape_link")).expect("rm");

        fs::create_dir_all(wt.join("sub")).expect("sub");
        std::os::unix::fs::symlink("inner/../escape", wt.join("sub/chained")).expect("chained");
        let err = sessions
            .snapshot(&active.id, Some("bad-sym2"), None)
            .expect_err("chained symlink");
        assert_eq!(err.code, "session.snapshot_unsafe_path");
        fs::remove_dir_all(wt.join("sub")).expect("rm");

        // Replace tracked dir `dir_slot` (containing tracked `dir_slot/inner.txt`)
        // with a symlink pointing outside, so `dir_slot/inner.txt` has a symlinked parent.
        let outside = fixture.dir.join("outside-dir");
        fs::create_dir_all(&outside).expect("outside");
        fs::remove_dir_all(wt.join("dir_slot")).expect("rm dir_slot");
        std::os::unix::fs::symlink(&outside, wt.join("dir_slot")).expect("sym_parent");
        let err = sessions
            .snapshot(&active.id, Some("bad-sym-parent"), None)
            .expect_err("symlinked parent dir must fail");
        assert_eq!(err.code, "session.snapshot_unsafe_path");
        fs::remove_file(wt.join("dir_slot")).expect("rm");
        git_ok(&wt, &["checkout", "-f", "HEAD"]);
    }

    // Cross-platform crafted overlay manifest rejections via restore Phase A:
    // .GIT, GIT~1, chained `link1/..`, and prefix collision (`a` + `a/b`).
    let cas = Cas::new(&fixture.home, &host);
    let files = SessionFiles::new(&fixture.home, &host);
    let sid_val = sid(&active.id);
    let (head_commit, head_tree) = head_of(&wt);
    let dummy_blob = cas.put_blob(b"x").expect("blob");
    let bad_manifests = [
        json!({
            "v": 1,
            "entries": [{"kind": "file", "path": ".GIT/config", "blob": dummy_blob.as_str(), "size": 1, "exec": false}]
        }),
        json!({
            "v": 1,
            "entries": [{"kind": "file", "path": "git~2/hook", "blob": dummy_blob.as_str(), "size": 1, "exec": false}]
        }),
        json!({
            "v": 1,
            "entries": [{"kind": "symlink", "path": "dir/link1", "target": "sub/../../outside"}]
        }),
        json!({
            "v": 1,
            "entries": [
                {"kind": "file", "path": "a", "blob": dummy_blob.as_str(), "size": 1, "exec": false},
                {"kind": "file", "path": "a/b", "blob": dummy_blob.as_str(), "size": 1, "exec": false}
            ]
        }),
    ];
    for (idx, manifest) in bad_manifests.iter().enumerate() {
        // Write raw tree directly to CAS to bypass put_tree's basic path check and test restore validation.
        let bytes = canonical_json(manifest).expect("canon");
        let hash = TreeHash::parse(xqua_cas::hash::hex_encode(&xqua_cas::hash::hash_bytes(
            xqua_cas::hash::DOMAIN_TREE,
            &bytes,
        )))
        .expect("tree hash");
        let tree_path = fixture.home.path(format!(
            "cas/trees/{}/{}/{}",
            &hash.as_str()[..2],
            &hash.as_str()[2..4],
            hash.as_str()
        ));
        fs::create_dir_all(tree_path.parent().expect("parent")).expect("mkdir");
        fs::write(&tree_path, &bytes).expect("write tree");

        let snap_id_str = format!("crafted-{idx}");
        let snap = SessionSnapshot {
            schema: 1,
            id: snap_id_str.clone(),
            session_id: active.id.clone(),
            label: None,
            created_at: "100".to_string(),
            repos: vec![xqua_session::RepoSnapshot {
                repo_id: active.repos[0].repo_id.clone(),
                head_commit: head_commit.clone(),
                head_tree: head_tree.clone(),
                overlay_tree: Some(hash),
                deleted: Vec::new(),
                dirty_files: 1,
                overlay_bytes: 1,
            }],
        };
        files
            .write_snapshot(&sid_val, &snap)
            .expect("write crafted");
        let err = sessions
            .restore(&active.id, &snap_id_str)
            .expect_err("crafted unsafe manifest must fail");
        assert_eq!(err.code, "session.snapshot_unsafe_path", "case {idx}");
    }

    // Concurrent snapshot --id fails closed with session.snapshot_exists and ZERO rollback.
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let barrier = Arc::new(BarrierAt {
        point: "session.snapshot.2",
        entered: Mutex::new(Some(entered_tx)),
        release: Mutex::new(Some(release_rx)),
    });
    fs::write(wt.join("conc.txt"), "concurrent\n").expect("conc");
    let home_clone = fixture.home.clone();
    let active_id = active.id.clone();
    let barrier_clone = Arc::clone(&barrier);
    let handle = std::thread::spawn(move || {
        let h = Host {
            fs: &REAL_FS,
            clock: &REAL_CLOCK,
            fp: barrier_clone.as_ref(),
        };
        Sessions::new(&home_clone, &h).snapshot(&active_id, Some("conc-id"), None)
    });
    entered_rx.recv().expect("thread 1 reached barrier");
    let err = sessions
        .snapshot(&active.id, Some("conc-id"), None)
        .expect_err("concurrent same id must fail closed");
    assert_eq!(err.code, "session.snapshot_exists");
    release_tx.send(()).expect("release thread 1");
    let committed = handle.join().expect("join").expect("thread 1 commits");
    assert_eq!(committed.id, "conc-id");
    assert!(
        fixture
            .home
            .path(format!("state/roots/session-snap-{}-conc-id", active.id))
            .exists(),
        "loser must not roll back winner CAS root"
    );
}

#[test]
fn test_fork_from_snapshot_and_live_with_pin_lineage() {
    let fixture = Fixture::new("fork-lineage");
    setup_workspace(&fixture, "w", true);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);

    let parent = create_work(&fixture, "w", "parent");
    let parent = sessions.open(&parent.id).expect("open");
    let parent_wt = PathBuf::from(&parent.repos[0].worktree);
    commit_in(&parent_wt, "committed.txt", "c1\n");
    fs::write(parent_wt.join("dirty.txt"), "dirty-v1\n").expect("dirty");
    let snap = sessions
        .snapshot(&parent.id, Some("base-snap"), None)
        .expect("snap");
    fs::write(parent_wt.join("dirty.txt"), "dirty-v2\n").expect("dirty2");
    fs::write(parent_wt.join("live_only.txt"), "live\n").expect("live");

    // 1. Fork from snapshot (default Created)
    let child_snap = sessions
        .fork(
            &parent.id,
            ForkRequest {
                slug: "cand-a".to_string(),
                from_snapshot: Some("base-snap".to_string()),
                open: false,
            },
        )
        .expect("fork from snap");
    assert_eq!(child_snap.state, SessionState::Created);
    assert_eq!(
        child_snap.forked_from,
        Some(xqua_session::ForkOrigin {
            session_id: parent.id.clone(),
            snapshot_id: Some("base-snap".to_string()),
        })
    );
    assert_eq!(
        child_snap.repos[0].base_ref, parent.repos[0].base_ref,
        "base_ref preserved"
    );
    assert_eq!(
        child_snap.repos[0].base_commit, parent.repos[0].base_commit,
        "base_commit preserved"
    );
    assert_eq!(child_snap.repos[0].commit, snap.repos[0].head_commit);
    assert_eq!(child_snap.required_gates, parent.required_gates);
    let child_wt = PathBuf::from(&child_snap.repos[0].worktree);
    assert_eq!(
        fs::read_to_string(child_wt.join("dirty.txt")).expect("read"),
        "dirty-v1\n"
    );
    assert!(!child_wt.join("live_only.txt").exists());
    // Parent untouched
    assert_eq!(
        fs::read_to_string(parent_wt.join("dirty.txt")).expect("parent intact"),
        "dirty-v2\n"
    );

    // 2. Fork from live dirty worktree with --open
    let child_live = sessions
        .fork(
            &parent.id,
            ForkRequest {
                slug: "cand-b".to_string(),
                from_snapshot: None,
                open: true,
            },
        )
        .expect("fork live open");
    assert_eq!(child_live.state, SessionState::Active);
    assert_eq!(
        child_live.forked_from,
        Some(xqua_session::ForkOrigin {
            session_id: parent.id.clone(),
            snapshot_id: None,
        })
    );
    let live_wt = PathBuf::from(&child_live.repos[0].worktree);
    assert_eq!(
        fs::read_to_string(live_wt.join("dirty.txt")).expect("live dirty"),
        "dirty-v2\n"
    );
    assert_eq!(
        fs::read_to_string(live_wt.join("live_only.txt")).expect("live only"),
        "live\n"
    );
    // Parent snapshot count unchanged (zero parent writes on live fork)
    assert_eq!(sessions.snapshots(&parent.id).expect("snaps").len(), 1);
    // Transient fork CAS root released on commit
    assert!(
        !fixture
            .home
            .path(format!("state/roots/session-fork-{}", child_live.id))
            .exists()
    );

    // 3. If `fork --open` fails during trailing `open`, child stays cleanly in `Created`.
    struct IoFailAt {
        armed: Mutex<BTreeSet<String>>,
    }
    impl Failpoints for IoFailAt {
        fn check(&self, point: &str) -> std::result::Result<(), Fault> {
            if self.armed.lock().expect("lock").remove(point) {
                Err(Fault::Io(std::io::ErrorKind::Other))
            } else {
                Ok(())
            }
        }
    }
    let faults = IoFailAt {
        armed: Mutex::new(BTreeSet::from(["session.open.1".to_string()])),
    };
    let fail_host = Host {
        fs: &REAL_FS,
        clock: &REAL_CLOCK,
        fp: &faults,
    };
    let err = Sessions::new(&fixture.home, &fail_host)
        .fork(
            &parent.id,
            ForkRequest {
                slug: "cand-c".to_string(),
                from_snapshot: None,
                open: true,
            },
        )
        .expect_err("trailing open fails");
    assert_eq!(err.code, "os.failpoint_io");
    let all = sessions.list().expect("list");
    let cand_c = all
        .iter()
        .find(|s| s.slug == "cand-c")
        .expect("child created");
    assert_eq!(cand_c.state, "created");
    let opened = sessions.open(&cand_c.id).expect("retry open succeeds");
    assert_eq!(opened.state, SessionState::Active);
}

#[test]
fn test_snapshot_restore_fork_crash_recovery_and_alloc_orphan() {
    // 1. Crash points session.snapshot.1..3
    for point in [
        "session.snapshot.1",
        "session.snapshot.2",
        "session.snapshot.3",
    ] {
        let fixture = Fixture::new("crash-snap");
        setup_workspace(&fixture, "w", false);
        let host = fixture.host();
        let sessions = Sessions::new(&fixture.home, &host);
        let active = sessions
            .open(&create_work(&fixture, "w", "s").id)
            .expect("open");
        let wt = PathBuf::from(&active.repos[0].worktree);
        fs::write(wt.join("dirty.txt"), "x").expect("dirty");

        let faults = CrashAt::default();
        faults.arm(point);
        let crash_host = Host {
            fs: &REAL_FS,
            clock: &REAL_CLOCK,
            fp: &faults,
        };
        let err = Sessions::new(&fixture.home, &crash_host)
            .snapshot(&active.id, Some("crashed"), None)
            .expect_err("snapshot crash");
        assert_eq!(err.code, "os.failpoint_crash");
        faults.clear();

        let rec = sessions.recover(&active.id).expect("recover");
        match rec {
            Recovery::Completed(r) => assert_eq!(r.state, SessionState::Active),
            other => panic!("unexpected {other:?}"),
        }
        assert!(
            !fixture
                .home
                .path(format!("state/roots/session-snap-{}-crashed", active.id))
                .exists(),
            "{point}: orphan snapshot CAS root swept"
        );
        let bare = Git::new(&fixture.home, &host).bare_path(&rid(&active.repos[0].repo_id));
        let refs = git_dir_ok(
            &bare,
            &[
                "for-each-ref",
                &format!("refs/xqua/snapshots/{}/", active.id),
            ],
        );
        assert!(refs.is_empty(), "{point}: orphan snapshot ref swept");
    }

    // 2. Crash points session.restore.1..2
    for point in ["session.restore.1", "session.restore.2"] {
        let fixture = Fixture::new("crash-restore");
        setup_workspace(&fixture, "w", false);
        let host = fixture.host();
        let sessions = Sessions::new(&fixture.home, &host);
        let active = sessions
            .open(&create_work(&fixture, "w", "s").id)
            .expect("open");
        let wt = PathBuf::from(&active.repos[0].worktree);
        fs::write(wt.join("dirty.txt"), "snap-data").expect("dirty");
        sessions
            .snapshot(&active.id, Some("s1"), None)
            .expect("snap");
        commit_in(&wt, "later.txt", "later");

        let faults = CrashAt::default();
        faults.arm(point);
        let crash_host = Host {
            fs: &REAL_FS,
            clock: &REAL_CLOCK,
            fp: &faults,
        };
        let err = Sessions::new(&fixture.home, &crash_host)
            .restore(&active.id, "s1")
            .expect_err("restore crash");
        assert_eq!(err.code, "os.failpoint_crash");
        faults.clear();

        let restored = sessions
            .restore(&active.id, "s1")
            .expect("idempotent retry");
        assert_eq!(restored.state, SessionState::Active);
        assert_eq!(
            fs::read_to_string(wt.join("dirty.txt")).expect("read"),
            "snap-data"
        );
        assert!(!wt.join("later.txt").exists());
    }

    // 3. Crash points session.fork.1..4
    for point in [
        "session.fork.1",
        "session.fork.2",
        "session.fork.3",
        "session.fork.4",
    ] {
        let fixture = Fixture::new("crash-fork");
        setup_workspace(&fixture, "w", false);
        let host = fixture.host();
        let sessions = Sessions::new(&fixture.home, &host);
        let parent = sessions
            .open(&create_work(&fixture, "w", "p").id)
            .expect("open");
        let pwt = PathBuf::from(&parent.repos[0].worktree);
        fs::write(pwt.join("dirty.txt"), "fork-overlay").expect("dirty");

        let faults = CrashAt::default();
        faults.arm(point);
        let crash_host = Host {
            fs: &REAL_FS,
            clock: &REAL_CLOCK,
            fp: &faults,
        };
        let err = Sessions::new(&fixture.home, &crash_host)
            .fork(
                &parent.id,
                ForkRequest {
                    slug: "child".to_string(),
                    from_snapshot: None,
                    open: false,
                },
            )
            .expect_err("fork crash");
        assert_eq!(err.code, "os.failpoint_crash", "{point}");
        faults.clear();

        let child_id = session_ids(&fixture)
            .into_iter()
            .find(|id| id != &parent.id)
            .expect("child dir exists");
        match sessions.recover(&child_id).expect("recover fork") {
            Recovery::RemovedPendingNew { id } => {
                assert_eq!(point, "session.fork.1");
                assert_eq!(id, child_id);
                assert!(!fixture.home.path(format!("sessions/{child_id}")).exists());
            }
            Recovery::Completed(rec) => {
                assert_ne!(point, "session.fork.1");
                assert_eq!(rec.state, SessionState::Created);
                let cwt = PathBuf::from(&rec.repos[0].worktree);
                assert_eq!(
                    fs::read_to_string(cwt.join("dirty.txt")).expect("overlay"),
                    "fork-overlay"
                );
            }
        }
        assert!(
            !fixture
                .home
                .path(format!("state/roots/session-fork-{child_id}"))
                .exists(),
            "{point}: transient fork CAS root released"
        );
        let bare = Git::new(&fixture.home, &host).bare_path(&rid(&parent.repos[0].repo_id));
        let refs = git_dir_ok(
            &bare,
            &["for-each-ref", &format!("refs/xqua/forks/{child_id}/")],
        );
        assert!(refs.is_empty(), "{point}: transient fork git refs deleted");
    }
}

#[test]
fn test_session_stats_readonly_same_ms_receipts_and_evidence() {
    let fixture = Fixture::new("stats");
    setup_workspace(&fixture, "w", true);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let workspace = Workspaces::new(&fixture.home, &host)
        .load("w")
        .expect("workspace");

    let created = create_work(&fixture, "w", "stats");
    let active = sessions.open(&created.id).expect("open");
    let wt = PathBuf::from(&active.repos[0].worktree);
    fs::write(wt.join("a.rs"), "pub fn a() {}\n").expect("a");
    fs::write(wt.join("b.rs"), "pub fn b() {}\n").expect("b");
    sessions
        .snapshot(&active.id, Some("s1"), None)
        .expect("snap 1");
    fs::write(wt.join("c.rs"), "pub fn c() {}\n").expect("c");
    sessions
        .snapshot(&active.id, Some("s2"), None)
        .expect("snap 2");

    // Append two same-ms receipts (colliding path), one test run, one compile-failed test, one --no-run.
    let confirmed = RootConfirm::empty().join().expect("confirm");
    let receipts = Receipts::new(&fixture.home, &host);
    let receipt_path = Path::new("build/receipts/engine-abc-1000.json");
    receipts
        .append(
            &confirmed,
            receipt_path,
            &json!({
                "session": active.id,
                "started_at": 1000,
                "ended_at": 1100,
                "outcome": {"state": "ok", "exit": 0},
                "units": [{"id": "u1"}, {"id": "u2"}, {"id": "u3"}, {"id": "u4"}],
                "executed": 1,
                "fresh": 2,
                "shared_hits": 1,
                "racy": 0,
                "read_patch_verified": 3,
                "read_patch_untraced": 1,
                "read_patch_truncated": 0
            }),
        )
        .expect("receipt 1");
    receipts
        .append(
            &confirmed,
            receipt_path,
            &json!({
                "session": active.id,
                "started_at": 1000,
                "ended_at": 1250,
                "outcome": {"state": "ok", "exit": 0},
                "units": [{"id": "u1"}, {"id": "u2"}],
                "executed": 1,
                "fresh": 1,
                "shared_hits": 0,
                "racy": 0,
                "read_patch_verified": 1,
                "read_patch_untraced": 0,
                "read_patch_truncated": 2,
                "tests": {
                    "suites": 2,
                    "passed": 5,
                    "failed": 1,
                    "ignored": 1,
                    "doctests_passed": 3,
                    "doctests_failed": 0,
                    "no_run": false
                }
            }),
        )
        .expect("receipt 2 same ms");
    // Compile failure with suites=0 must NOT increment tests.runs!
    receipts
        .append(
            &confirmed,
            Path::new("build/receipts/engine-abc-2000.json"),
            &json!({
                "session": active.id,
                "started_at": 2000,
                "ended_at": 2050,
                "outcome": {"state": "failed", "exit": 1},
                "units": [{"id": "u1"}, {"id": "u2"}],
                "executed": 1,
                "fresh": 0,
                "shared_hits": 0,
                "racy": 0,
                "tests": {
                    "suites": 0,
                    "passed": 0,
                    "failed": 0,
                    "ignored": 0,
                    "doctests_passed": 0,
                    "doctests_failed": 0,
                    "no_run": false
                }
            }),
        )
        .expect("receipt 3 compile fail");
    // --no-run must NOT increment tests.runs!
    receipts
        .append(
            &confirmed,
            Path::new("build/receipts/engine-abc-3000.json"),
            &json!({
                "session": active.id,
                "started_at": 3000,
                "ended_at": 3020,
                "outcome": {"state": "ok", "exit": 0},
                "units": [{"id": "u1"}],
                "executed": 0,
                "fresh": 1,
                "shared_hits": 0,
                "racy": 0,
                "tests": {
                    "suites": 1,
                    "passed": 1,
                    "failed": 0,
                    "ignored": 0,
                    "doctests_passed": 0,
                    "doctests_failed": 0,
                    "no_run": true
                }
            }),
        )
        .expect("receipt 4 no_run");

    // Evidence: gate + signed approval (signature object) + unsigned/non-object approval
    let gate_id = grant(&fixture, &active, &workspace, "reviewer-plain");
    let repo = &active.repos[0];
    let (commit, tree) = head_of(&wt);
    let mut signed_ev = evidence_body(
        "reviewer-signed",
        "approval",
        &repo.repo_id,
        &commit,
        &tree,
        json!({"gate": gate_id, "signature": {"alg": "ed25519", "key_id": "0123456789abcdef", "sig": "aa"}}),
    );
    signed_ev.subject = Subject {
        session: active.id.clone(),
        repos: vec![RepoSubject {
            repo_id: repo.repo_id.clone(),
            commit: commit.clone(),
            tree: tree.clone(),
        }],
    };
    EvidenceLog::new(&fixture.home, &host)
        .append(signed_ev)
        .expect("signed approval");

    let mut bogus_sig_ev = evidence_body(
        "reviewer-bogus",
        "approval",
        &repo.repo_id,
        &commit,
        &tree,
        json!({"gate": gate_id, "signature": "not-an-object"}),
    );
    bogus_sig_ev.subject = Subject {
        session: active.id.clone(),
        repos: vec![RepoSubject {
            repo_id: repo.repo_id.clone(),
            commit,
            tree,
        }],
    };
    EvidenceLog::new(&fixture.home, &host)
        .append(bogus_sig_ev)
        .expect("bogus sig approval");

    let stats = sessions.stats(&active.id).expect("stats");
    assert_eq!(stats.snapshots.count, 2);
    assert_eq!(stats.snapshots.unique_overlay_blobs, 3);
    assert_eq!(stats.builds.total_runs, 4);
    assert_eq!(stats.builds.succeeded, 3);
    assert_eq!(stats.builds.failed, 1);
    assert_eq!(stats.builds.units_total, 9);
    assert_eq!(stats.builds.units_executed, 3);
    assert_eq!(stats.builds.units_fresh, 4);
    assert_eq!(stats.builds.units_shared_hits, 1);
    // hits = 4 + 1 = 5; denom = 5 + 3 = 8 => 625_000 ppm
    assert_eq!(stats.builds.cache_hit_rate_ppm, 625_000);
    assert_eq!(stats.builds.total_duration_ms, 100 + 250 + 50 + 20);
    assert_eq!(stats.builds.read_patch_verified, 4);
    assert_eq!(stats.builds.read_patch_untraced, 1);
    assert_eq!(stats.builds.read_patch_truncated, 2);

    assert_eq!(stats.tests.runs, 1);
    assert_eq!(stats.tests.suites, 2);
    assert_eq!(stats.tests.passed, 5);
    assert_eq!(stats.tests.failed, 1);
    assert_eq!(stats.tests.ignored, 1);
    assert_eq!(stats.tests.doctests_passed, 3);
    assert_eq!(stats.tests.doctests_failed, 0);

    assert_eq!(stats.evidence.gates, 1);
    assert_eq!(stats.evidence.approvals, 3);
    assert_eq!(stats.evidence.signed_approvals, 1);
    assert!(stats.events.total >= 4);

    // Read-only home check: stats must perform ZERO writes or lock creations.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fn set_tree_ro(dir: &Path, ro: bool) {
            for entry in fs::read_dir(dir).expect("read_dir") {
                let entry = entry.expect("entry");
                let path = entry.path();
                let meta = fs::symlink_metadata(&path).expect("meta");
                if meta.is_dir() {
                    if !ro {
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))
                            .expect("chmod");
                    }
                    set_tree_ro(&path, ro);
                    if ro {
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o555))
                            .expect("chmod");
                    }
                } else {
                    let mode = if ro { 0o444 } else { 0o644 };
                    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod");
                }
            }
        }
        let home_root = fixture.home.root().to_path_buf();
        set_tree_ro(&home_root, true);
        fs::set_permissions(&home_root, fs::Permissions::from_mode(0o555)).expect("chmod root");
        let ro_stats = sessions.stats(&active.id);
        fs::set_permissions(&home_root, fs::Permissions::from_mode(0o755)).expect("restore root");
        set_tree_ro(&home_root, false);
        assert_eq!(ro_stats.expect("stats on read-only home"), stats);
    }

    // Zero-denominator stats for a fresh review session
    let review = sessions
        .create(&NewSession::review("rev-empty"))
        .expect("review");
    let r_stats = sessions.stats(&review.id).expect("review stats");
    assert_eq!(r_stats.session.kind, SessionKind::Review);
    assert_eq!(r_stats.builds.cache_hit_rate_ppm, 0);
    assert_eq!(r_stats.tests.runs, 0);
    assert!(
        !EventLog::new(&fixture.home, &host)
            .read_all_readonly()
            .expect("ev")
            .is_empty()
    );
}

#[test]
fn session_ergonomics_empty_ws_failed_new_cleanup_and_gated_restore_and_snapshot_rm() {
    let fixture = Fixture::new("sess-ergo-1");
    setup_workspace(&fixture, "w", true);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);

    // 1. Failed session new (bad commit pin) must not leave a Created session behind.
    let mut bad_req = NewSession::work("bad-pin");
    bad_req.workspace = Some("w".to_string());
    bad_req.base = Some("commit:0000000000000000000000000000000000000000".to_string());
    let err = sessions.create(&bad_req).unwrap_err();
    assert_eq!(err.code, "repo.pin_unresolved");
    assert!(sessions.list().expect("list").is_empty());

    // 2. Gated session can be re-gated after a new commit and restored back to Active.
    let (s, workspace, _, _) = gated_session(&fixture, "w", "one\n");
    assert_eq!(s.state, SessionState::Gated);
    let wt = PathBuf::from(&s.repos[0].worktree);
    let snap = sessions
        .snapshot(&s.id, Some("s1"), None)
        .expect("snapshot");

    commit_in(&wt, "file.txt", "two\n");
    grant(&fixture, &s, &workspace, "reviewer");
    let s = sessions.gate(&s.id).expect("re-gate");
    assert_eq!(s.state, SessionState::Gated);

    // Restore from Gated transitions back to Active.
    let s = sessions
        .restore(&s.id, &snap.id)
        .expect("restore from gated");
    assert_eq!(s.state, SessionState::Active);

    // 3. snapshot remove & prune work cleanly.
    let _s2 = sessions
        .snapshot(&s.id, Some("s2"), None)
        .expect("snapshot 2");
    assert_eq!(sessions.snapshots(&s.id).expect("list snaps").len(), 2);
    sessions.remove_snapshot(&s.id, &snap.id).expect("rm snap");
    assert_eq!(sessions.snapshots(&s.id).expect("list snaps").len(), 1);
    let pruned = sessions.prune_snapshots(&s.id, 0).expect("prune");
    assert_eq!(pruned.len(), 1);
    assert!(sessions.snapshots(&s.id).expect("empty snaps").is_empty());
}

#[test]
fn session_new_picks_up_fresh_local_primary_commit() {
    let fixture = Fixture::new("fresh-local-primary");
    let repo = setup_workspace(&fixture, "w", false);

    commit_in(&repo, "fresh.txt", "after workspace add\n");
    let expected = git_ok(&repo, &["rev-parse", "HEAD"]);

    let record = create_work(&fixture, "w", "fresh");
    assert_eq!(record.repos[0].base_commit, expected);
}

#[test]
fn multi_repo_session_skips_gates_on_unchanged_repo() {
    let fixture = Fixture::new("multi-unchanged");
    setup_two_repo_workspace(&fixture, "multi");
    let host = fixture.host();
    let workspaces = Workspaces::new(&fixture.home, &host);
    let sessions = Sessions::new(&fixture.home, &host);
    let workspace = workspaces.load("multi").expect("load multi");
    set_gates(
        &workspace,
        "[[gates.checks]]\nname = \"check\"\nargv = [\"true\"]\n",
    );
    let workspace = workspaces.load("multi").expect("reload multi");

    let s = create_work(&fixture, "multi", "only-a");
    let s = sessions.open(&s.id).expect("open");
    assert_eq!(s.repos.len(), 2);

    // Commit only in repos[0]; leave repos[1] untouched.
    commit_in(
        Path::new(&s.repos[0].worktree),
        "change.txt",
        "only a changed\n",
    );
    // Grant gate ONLY on repos[0].
    grant(&fixture, &s, &workspace, "reviewer");

    let gated = sessions.gate(&s.id).expect("gate multi");
    assert_eq!(gated.state, SessionState::Gated);
    let landed = sessions.land(&s.id).expect("land multi");
    assert_eq!(landed.state, SessionState::Landed);
}

#[test]
fn session_abandon_keep_branch_preserves_unlanded_branch() {
    let fixture = Fixture::new("abandon-keep");
    setup_workspace(&fixture, "w", false);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);
    let git = Git::new(&fixture.home, &host);

    let s = create_work(&fixture, "w", "keep-me");
    let s = sessions.open(&s.id).expect("open");
    commit_in(Path::new(&s.repos[0].worktree), "wip.txt", "wip\n");
    let abandoned = sessions.abandon_with(&s.id, true).expect("abandon keep");
    assert_eq!(abandoned.state, SessionState::Abandoned);

    let repo_id = xqua_git::RepoId::parse(s.repos[0].repo_id.clone()).unwrap();
    let meta = git.open_meta(&repo_id).unwrap();
    assert!(
        git.branch_tip(&meta, &s.repos[0].branch).unwrap().is_some(),
        "branch should be preserved with keep_branch=true"
    );

    let s2 = create_work(&fixture, "w", "drop-me");
    let s2 = sessions.open(&s2.id).expect("open 2");
    commit_in(Path::new(&s2.repos[0].worktree), "wip2.txt", "wip2\n");
    let abandoned2 = sessions.abandon_with(&s2.id, false).expect("abandon drop");
    assert_eq!(abandoned2.state, SessionState::Abandoned);
    assert!(
        git.branch_tip(&meta, &s2.repos[0].branch)
            .unwrap()
            .is_none(),
        "branch should be deleted with keep_branch=false"
    );
}

#[test]
fn land_refreshes_local_primary_and_rejects_diverged_checkout() {
    let fixture = Fixture::new("land-refresh-diverge");
    let repo = setup_workspace(&fixture, "w", false);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);

    let s = create_work(&fixture, "w", "ahead");
    let s = sessions.open(&s.id).expect("open");
    commit_in(
        Path::new(&s.repos[0].worktree),
        "session.txt",
        "from-session\n",
    );
    let s = sessions.gate(&s.id).expect("gate");
    assert_eq!(s.state, SessionState::Gated);

    // Advance `main` directly in the original local checkout after session creation.
    commit_in(&repo, "local.txt", "from-checkout\n");

    let err = sessions
        .land(&s.id)
        .expect_err("diverged local checkout must block land");
    assert_eq!(err.code, "land.not_fast_forward");
}

#[test]
fn land_rejects_base_mismatch_when_started_from_non_pin() {
    let fixture = Fixture::new("land-base-mismatch");
    let repo = setup_workspace(&fixture, "w", false);
    let host = fixture.host();
    let sessions = Sessions::new(&fixture.home, &host);

    // Create a `feature` branch off `main` in the primary checkout.
    git_ok(&repo, &["checkout", "-b", "feature"]);
    commit_in(&repo, "feature.txt", "feat\n");
    git_ok(&repo, &["checkout", "main"]);

    let mut req = NewSession::work("off-feature");
    req.workspace = Some("w".to_string());
    req.base = Some("feature".to_string());
    let s = sessions.create(&req).expect("create off feature");
    let s = sessions.open(&s.id).expect("open");
    commit_in(Path::new(&s.repos[0].worktree), "work.txt", "work\n");
    let s = sessions.gate(&s.id).expect("gate");
    assert_eq!(s.state, SessionState::Gated);

    let err = sessions
        .land(&s.id)
        .expect_err("landing non-pin base onto pin must be refused");
    assert_eq!(err.code, "land.base_mismatch");
}
