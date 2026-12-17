//! Merge queue: enter, rebase, gates, land, crash recovery, and the D4 base check.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::Mutex,
};

use serde_json::json;
use xqua_git::{Git, RepoId};
use xqua_home::{Home, MapEnv};
use xqua_os::{Failpoints, Fault, Host};
use xqua_record::{Actor, CommandSpec, EvidenceBody, EvidenceLog, RepoSubject, Subject};
use xqua_session::{
    ApprovalOrigin, Effect, ForkRequest, GateEvidenceBody, GateFailure, HelpLand, LeaseClaim,
    NewSession, Pending, QueueApprovals, QueueFilter, QueuePhase, QueueStep, SessionFiles,
    SessionId, SessionRecord, SessionState, Sessions,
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
    host: Host<'static>,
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
        Self { dir, home, host }
    }

    fn sessions(&self) -> Sessions<'_> {
        Sessions::new(&self.home, &self.host)
    }

    fn files(&self) -> SessionFiles<'_> {
        SessionFiles::new(&self.home, &self.host)
    }
}

fn git_ok(cwd: &Path, args: &[&str]) -> String {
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
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn init_repo(path: &Path, name: &str) {
    fs::create_dir_all(path).expect("repo dir");
    git_ok(path, &["init", "-b", "main"]);
    fs::write(path.join("README.md"), format!("{name}\n")).expect("readme");
    git_ok(path, &["add", "."]);
    git_ok(path, &["commit", "-m", "init"]);
}

fn toml_for(name: &str, policy: Option<&str>) -> String {
    let policy = match policy {
        Some(policy) => format!("\nqueue_approvals = \"{policy}\""),
        None => String::new(),
    };
    format!(
        "[workspace]\nschema = 1\nname = \"{name}\"\nmembers = []\n\n\
         [sessions]\nlanding = \"gated\"{policy}\n\n\
         [gates]\nrequired = [\"check\"]\n\
         [[gates.checks]]\nname = \"check\"\nargv = [\"true\", \"check\"]\n"
    )
}

fn setup(fixture: &Fixture, name: &str, gated_policy: Option<&str>) -> PathBuf {
    let repo = fixture.dir.join(format!("{name}-repo"));
    init_repo(&repo, name);
    let workspaces = Workspaces::new(&fixture.home, &fixture.host);
    let workspace = workspaces
        .init(Some(&fixture.dir.join(name)), Some(name))
        .expect("init workspace");
    if gated_policy.is_some() || gated_policy == Some("") {
        fs::write(
            workspace.root.join("xqua.toml"),
            toml_for(name, gated_policy),
        )
        .expect("toml");
    }
    workspaces
        .add_member(name, repo.to_str().unwrap(), Some("main"))
        .expect("add member");
    repo
}

fn setup_plain(fixture: &Fixture) -> PathBuf {
    let repo = fixture.dir.join("w-repo");
    init_repo(&repo, "w");
    let workspaces = Workspaces::new(&fixture.home, &fixture.host);
    workspaces
        .init(Some(&fixture.dir.join("w")), Some("w"))
        .expect("init");
    workspaces
        .add_member("w", repo.to_str().unwrap(), Some("main"))
        .expect("member");
    repo
}

fn create_in(fixture: &Fixture, workspace: &str, slug: &str) -> SessionRecord {
    let mut request = NewSession::work(slug);
    request.workspace = Some(workspace.to_string());
    fixture.sessions().create(&request).expect("create")
}

fn committed(
    fixture: &Fixture,
    workspace: &str,
    slug: &str,
    file: &str,
    body: &str,
) -> SessionRecord {
    let sessions = fixture.sessions();
    let record = create_in(fixture, workspace, slug);
    let record = sessions.open(&record.id).expect("open");
    commit_file(&record, file, body);
    record
}

fn prepare(
    fixture: &Fixture,
    workspace: &str,
    slug: &str,
    file: &str,
    body: &str,
) -> SessionRecord {
    let sessions = fixture.sessions();
    let record = committed(fixture, workspace, slug, file, body);
    sessions.gate(&record.id).expect("gate")
}

fn approved(
    fixture: &Fixture,
    workspace: &str,
    slug: &str,
    file: &str,
    body: &str,
) -> SessionRecord {
    let sessions = fixture.sessions();
    let record = committed(fixture, workspace, slug, file, body);
    let loaded = Workspaces::new(&fixture.home, &fixture.host)
        .load(workspace)
        .expect("workspace");
    approve(fixture, &record, &loaded);
    sessions.gate(&record.id).expect("gate")
}

fn head_commit(record: &SessionRecord) -> String {
    git_ok(Path::new(&record.repos[0].worktree), &["rev-parse", "HEAD"])
}

fn bare_tip(fixture: &Fixture, record: &SessionRecord) -> String {
    let repo_id = RepoId::parse(record.repos[0].repo_id.clone()).expect("repo");
    let bare = Git::new(&fixture.home, &fixture.host).bare_path(&repo_id);
    git_ok(
        &fixture.dir,
        &[
            "--git-dir",
            bare.to_str().unwrap(),
            "rev-parse",
            "refs/heads/main",
        ],
    )
}

fn phase_of(sessions: &Sessions<'_>, id: &str) -> QueuePhase {
    let session = SessionId::parse(id.to_string()).expect("id");
    let views = sessions
        .queue_ls(&QueueFilter {
            session: Some(session),
            ..QueueFilter::default()
        })
        .expect("ls");
    views.into_iter().next().expect("entry").entry.phase
}

fn advance(sessions: &Sessions<'_>, id: &str, help: &HelpLand) -> QueueStep {
    let drive = sessions.queue_drive(id).expect("drive").expect("free");
    let (step, _) = sessions.queue_step(&drive, help).expect("step");
    if let QueueStep::RunGates { head, .. } = &step {
        sessions.queue_gated(&drive, head, None).expect("gated")
    } else {
        step
    }
}

fn land_queued(sessions: &Sessions<'_>, id: &str) -> QueueStep {
    let mut last = QueueStep::Retry;
    for _ in 0..8 {
        last = advance(sessions, id, &HelpLand::Off);
        if matches!(last, QueueStep::Landed { .. }) {
            return last;
        }
    }
    panic!("session {id} did not land, last step {last:?}");
}

fn actor(session: &str) -> Actor {
    Actor {
        user: "tester".to_string(),
        session: session.to_string(),
        role: "user".to_string(),
        tool: "xqua".to_string(),
    }
}

fn seal_gate(
    fixture: &Fixture,
    session: &str,
    repo: &str,
    commit: &str,
    tree: &str,
    gate: &GateSpec,
) -> String {
    let body = GateEvidenceBody {
        gate_name: gate.name.clone(),
        argv_digest: gate.argv_digest.clone(),
        input_tree: tree.to_string(),
        commit_tree: tree.to_string(),
        exit: 0,
        action_evidence: xqua_session::EvidenceId::parse("a".repeat(64)).expect("id"),
    };
    let evidence = EvidenceBody {
        v: 1,
        kind: "gate".to_string(),
        actor: actor(session),
        subject: Subject {
            session: session.to_string(),
            repos: vec![RepoSubject {
                repo_id: repo.to_string(),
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
        body: body.to_value(),
        proof: None,
    };
    EvidenceLog::new(&fixture.home, &fixture.host)
        .append(evidence)
        .expect("gate")
        .id
}

fn seal_current(fixture: &Fixture, record: &SessionRecord) {
    let workspace = Workspaces::new(&fixture.home, &fixture.host)
        .load(&record.workspace)
        .expect("workspace");
    let gate = workspace.gate("check").expect("gate spec");
    let repo = &record.repos[0];
    let worktree = Path::new(&repo.worktree);
    let commit = git_ok(worktree, &["rev-parse", "HEAD"]);
    let tree = git_ok(worktree, &["rev-parse", "HEAD^{tree}"]);
    seal_gate(fixture, &record.id, &repo.repo_id, &commit, &tree, gate);
}

fn approve(fixture: &Fixture, record: &SessionRecord, workspace: &Workspace) {
    let gate = workspace.gate("check").expect("gate spec");
    let repo = &record.repos[0];
    let worktree = Path::new(&repo.worktree);
    let commit = git_ok(worktree, &["rev-parse", "HEAD"]);
    let tree = git_ok(worktree, &["rev-parse", "HEAD^{tree}"]);
    let gate_id = seal_gate(fixture, &record.id, &repo.repo_id, &commit, &tree, gate);
    let mut evidence = EvidenceBody {
        v: 1,
        kind: "approval".to_string(),
        actor: actor("reviewer"),
        subject: Subject {
            session: record.id.clone(),
            repos: vec![RepoSubject {
                repo_id: repo.repo_id.clone(),
                commit,
                tree,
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
        body: json!({"gate": gate_id}),
        proof: None,
    };
    evidence.subject.session = record.id.clone();
    EvidenceLog::new(&fixture.home, &fixture.host)
        .append(evidence)
        .expect("approval");
}

#[test]
fn queue_enter_requires_gated_single_repo_branch_pin_idempotent_tombstone_requeues() {
    let fixture = Fixture::new("queue-enter");
    setup_plain(&fixture);
    let sessions = fixture.sessions();
    let active = create_in(&fixture, "w", "active");
    let opened = sessions.open(&active.id).expect("open");
    let error = sessions.queue_enter(&opened.id).expect_err("not gated");
    assert_eq!(error.code, "queue.bad_state");

    let repos = fixture.dir.join("multi");
    fs::create_dir_all(&repos).expect("dir");
    let a = repos.join("a");
    let b = repos.join("b");
    init_repo(&a, "a");
    init_repo(&b, "b");
    let workspaces = Workspaces::new(&fixture.home, &fixture.host);
    workspaces
        .init(Some(&fixture.dir.join("multi-ws")), Some("multi"))
        .expect("multi");
    workspaces
        .add_member("multi", a.to_str().unwrap(), Some("main"))
        .expect("a");
    workspaces
        .add_member("multi", b.to_str().unwrap(), Some("main"))
        .expect("b");
    let multi = create_in(&fixture, "multi", "multi");
    let multi = sessions.open(&multi.id).expect("open");
    commit_file(&multi, "file.txt", "m");
    sessions.gate(&multi.id).expect("gate multi");
    let error = sessions.queue_enter(&multi.id).expect_err("two repos");
    assert_eq!(error.code, "queue.multi_repo_unsupported");

    let pinned = fixture.dir.join("pinned-repo");
    init_repo(&pinned, "pinned");
    let oid = git_ok(&pinned, &["rev-parse", "HEAD"]);
    workspaces
        .init(Some(&fixture.dir.join("pinned-ws")), Some("pinned"))
        .expect("pinned ws");
    workspaces
        .add_member(
            "pinned",
            pinned.to_str().unwrap(),
            Some(&format!("commit:{oid}")),
        )
        .expect("commit pin");
    let pinned_session = create_in(&fixture, "pinned", "pinned");
    let pinned_session = sessions.open(&pinned_session.id).expect("open pin");
    commit_file(&pinned_session, "file.txt", "p");
    sessions.gate(&pinned_session.id).expect("gate pin");
    let error = sessions
        .queue_enter(&pinned_session.id)
        .expect_err("commit pin");
    assert_eq!(error.code, "land.pin_not_branch");

    let first = prepare(&fixture, "w", "first", "a.txt", "a\n");
    let entered = sessions.queue_enter(&first.id).expect("enter");
    let again = sessions.queue_enter(&first.id).expect("idempotent");
    assert_eq!(entered.entry.seq, again.entry.seq);
    assert!(matches!(again.entry.phase, QueuePhase::Waiting));

    let second = prepare(&fixture, "w", "second", "a.txt", "overlap\n");
    sessions.queue_enter(&second.id).expect("enter second");
    advance(&sessions, &first.id, &HelpLand::Off);
    let error = {
        let drive = sessions
            .queue_drive(&second.id)
            .expect("drive")
            .expect("free");
        sessions
            .queue_step(&drive, &HelpLand::Off)
            .expect_err("overlap ejects")
    };
    assert_eq!(error.code, "queue.overlap");
    assert!(matches!(
        phase_of(&sessions, &second.id),
        QueuePhase::Ejected { .. }
    ));
    let before = match phase_of(&sessions, &second.id) {
        QueuePhase::Ejected { .. } => {
            sessions
                .queue_ls(&QueueFilter {
                    session: Some(SessionId::parse(second.id.clone()).unwrap()),
                    ..QueueFilter::default()
                })
                .unwrap()[0]
                .entry
                .seq
        }
        _ => panic!("tombstone"),
    };
    let requeued = sessions.queue_enter(&second.id).expect("requeue tombstone");
    assert!(requeued.entry.seq > before);
    assert!(matches!(requeued.entry.phase, QueuePhase::Waiting));
}

fn commit_file(record: &SessionRecord, file: &str, body: &str) {
    let worktree = PathBuf::from(&record.repos[0].worktree);
    let path = worktree.join(file);
    fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
    fs::write(&path, body).expect("write");
    git_ok(&worktree, &["add", "-A"]);
    git_ok(&worktree, &["commit", "-m", "change"]);
}

#[test]
fn queue_head_at_tip_lands_without_rebase() {
    let fixture = Fixture::new("queue-tip");
    setup_plain(&fixture);
    let sessions = fixture.sessions();
    let record = prepare(&fixture, "w", "solo", "solo.txt", "solo\n");
    let commit = record.repos[0].commit.clone();
    sessions.queue_enter(&record.id).expect("enter");
    let ready = advance(&sessions, &record.id, &HelpLand::Off);
    assert!(matches!(ready, QueueStep::Ready { .. }));
    assert_eq!(head_commit(&sessions.load(&record.id).unwrap()), commit);
    let landed = land_queued(&sessions, &record.id);
    assert!(matches!(landed, QueueStep::Landed { .. }));
    assert_eq!(bare_tip(&fixture, &record), commit);
    assert_eq!(
        sessions.load(&record.id).unwrap().state,
        SessionState::Landed
    );
}

#[test]
fn queue_disjoint_fifo_rebase_regate_land_two_sessions() {
    let fixture = Fixture::new("queue-fifo");
    setup_plain(&fixture);
    let sessions = fixture.sessions();
    let a = prepare(&fixture, "w", "alpha", "a.txt", "alpha\n");
    let b = prepare(&fixture, "w", "beta", "b.txt", "beta\n");
    sessions.queue_enter(&a.id).expect("a");
    sessions.queue_enter(&b.id).expect("b");
    let landed = land_queued(&sessions, &a.id);
    assert!(matches!(landed, QueueStep::Landed { .. }));
    let tip = bare_tip(&fixture, &a);
    let stepped = advance(&sessions, &b.id, &HelpLand::Off);
    assert!(matches!(stepped, QueueStep::Ready { .. }));
    let b_now = sessions.load(&b.id).unwrap();
    assert_eq!(b_now.state, SessionState::Gated);
    assert_ne!(b_now.repos[0].base_commit, a.repos[0].base_commit);
    let landed_b = land_queued(&sessions, &b.id);
    assert!(matches!(landed_b, QueueStep::Landed { .. }));
    let final_tip = bare_tip(&fixture, &a);
    assert_ne!(final_tip, tip);
    let bare = Git::new(&fixture.home, &fixture.host)
        .bare_path(&RepoId::parse(a.repos[0].repo_id.clone()).unwrap());
    git_ok(
        &fixture.dir,
        &[
            "--git-dir",
            bare.to_str().unwrap(),
            "cat-file",
            "-e",
            &format!("{final_tip}:a.txt"),
        ],
    );
    git_ok(
        &fixture.dir,
        &[
            "--git-dir",
            bare.to_str().unwrap(),
            "cat-file",
            "-e",
            &format!("{final_tip}:b.txt"),
        ],
    );
}

#[test]
fn queue_speculative_successor_gates_on_predecessor_head_lands_after() {
    let fixture = Fixture::new("queue-spec");
    setup_plain(&fixture);
    let sessions = fixture.sessions();
    let a = prepare(&fixture, "w", "pred", "p.txt", "pred\n");
    let b = prepare(&fixture, "w", "succ", "s.txt", "succ\n");
    sessions.queue_enter(&a.id).expect("a");
    sessions.queue_enter(&b.id).expect("b");
    let ready = advance(&sessions, &a.id, &HelpLand::Off);
    let QueueStep::Ready { head, .. } = ready else {
        panic!("predecessor should publish a head, got {ready:?}");
    };
    let successor = advance(&sessions, &b.id, &HelpLand::Off);
    let QueueStep::Ready {
        head: successor_head,
        ..
    } = successor
    else {
        panic!("successor should gate on the predecessor, got {successor:?}");
    };
    let b_now = sessions.load(&b.id).unwrap();
    assert_eq!(b_now.repos[0].base_commit, head);
    assert_eq!(
        bare_tip(&fixture, &a),
        a.repos[0].base_commit,
        "predecessor is not landed yet"
    );
    land_queued(&sessions, &a.id);
    let landed = land_queued(&sessions, &b.id);
    let QueueStep::Landed { commit } = landed else {
        panic!("{landed:?}");
    };
    assert_eq!(commit, successor_head);
}

#[test]
fn queue_predecessor_ejected_successor_rerebases_never_lands_predecessor_commits() {
    let fixture = Fixture::new("queue-eject-pred");
    setup_plain(&fixture);
    let sessions = fixture.sessions();
    let a = prepare(&fixture, "w", "gone", "gone.txt", "gone\n");
    let b = prepare(&fixture, "w", "kept", "kept.txt", "kept\n");
    let predecessor = a.repos[0].commit.clone();
    sessions.queue_enter(&a.id).expect("a");
    sessions.queue_enter(&b.id).expect("b");
    advance(&sessions, &a.id, &HelpLand::Off);
    advance(&sessions, &b.id, &HelpLand::Off);
    let worktree = PathBuf::from(&a.repos[0].worktree);
    fs::write(worktree.join("dirty.txt"), "dirty\n").expect("dirty");
    let error = {
        let drive = sessions.queue_drive(&a.id).unwrap().unwrap();
        sessions
            .queue_step(&drive, &HelpLand::Off)
            .expect_err("dirty land")
    };
    assert_eq!(error.code, "session.dirty_worktree");
    assert!(matches!(
        phase_of(&sessions, &a.id),
        QueuePhase::Ejected { .. }
    ));
    let rebased = advance(&sessions, &b.id, &HelpLand::Off);
    assert!(matches!(rebased, QueueStep::Ready { .. }));
    land_queued(&sessions, &b.id);
    let tip = bare_tip(&fixture, &b);
    let bare = Git::new(&fixture.home, &fixture.host)
        .bare_path(&RepoId::parse(b.repos[0].repo_id.clone()).unwrap());
    let ancestor = Command::new("git")
        .args([
            "--git-dir",
            bare.to_str().unwrap(),
            "merge-base",
            "--is-ancestor",
            &predecessor,
            &tip,
        ])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .status()
        .expect("git");
    assert!(!ancestor.success(), "predecessor commit must not land");
    git_ok(
        &fixture.dir,
        &[
            "--git-dir",
            bare.to_str().unwrap(),
            "cat-file",
            "-e",
            &format!("{tip}:kept.txt"),
        ],
    );
}

#[test]
fn queue_overlap_ejects_worktree_untouched() {
    let fixture = Fixture::new("queue-overlap");
    setup_plain(&fixture);
    let sessions = fixture.sessions();
    let a = prepare(&fixture, "w", "left", "README.md", "left\n");
    let b = prepare(&fixture, "w", "right", "README.md", "right\n");
    let untouched = b.repos[0].commit.clone();
    sessions.queue_enter(&a.id).expect("a");
    sessions.queue_enter(&b.id).expect("b");
    advance(&sessions, &a.id, &HelpLand::Off);
    let error = {
        let drive = sessions.queue_drive(&b.id).unwrap().unwrap();
        sessions
            .queue_step(&drive, &HelpLand::Off)
            .expect_err("overlap")
    };
    assert_eq!(error.code, "queue.overlap");
    assert_eq!(error.detail["paths"], vec!["README.md".to_string()]);
    assert_eq!(head_commit(&sessions.load(&b.id).unwrap()), untouched);
}

#[test]
fn queue_conflict_aborts_and_ejects_head_unchanged() {
    let fixture = Fixture::new("queue-conflict");
    setup_plain(&fixture);
    let sessions = fixture.sessions();
    let a = prepare(&fixture, "w", "file", "sub", "file\n");
    let b = prepare(&fixture, "w", "dir", "sub/nested", "dir\n");
    let from = b.repos[0].commit.clone();
    sessions.queue_enter(&a.id).expect("a");
    sessions.queue_enter(&b.id).expect("b");
    advance(&sessions, &a.id, &HelpLand::Off);
    let error = {
        let drive = sessions.queue_drive(&b.id).unwrap().unwrap();
        sessions
            .queue_step(&drive, &HelpLand::Off)
            .expect_err("conflict")
    };
    assert_eq!(error.code, "queue.rebase_conflict");
    assert_eq!(head_commit(&sessions.load(&b.id).unwrap()), from);
    assert!(matches!(
        phase_of(&sessions, &b.id),
        QueuePhase::Ejected { .. }
    ));
}

#[test]
fn queue_fresh_policy_parks_in_approval_until_rebased_subject_approved() {
    let fixture = Fixture::new("queue-fresh");
    setup(&fixture, "w", Some("fresh"));
    let sessions = fixture.sessions();
    let workspace = Workspaces::new(&fixture.home, &fixture.host)
        .load("w")
        .unwrap();
    let a = approved(&fixture, "w", "base", "a.txt", "base\n");
    let b = approved(&fixture, "w", "need", "b.txt", "need\n");
    sessions.queue_enter(&a.id).unwrap();
    sessions.queue_enter(&b.id).unwrap();
    advance(&sessions, &a.id, &HelpLand::Off);
    let drive = sessions.queue_drive(&b.id).unwrap().unwrap();
    let (step, _) = sessions.queue_step(&drive, &HelpLand::Off).unwrap();
    let QueueStep::RunGates { head, .. } = step else {
        panic!("{step:?}");
    };
    seal_current(&fixture, &sessions.load(&b.id).unwrap());
    let parked = sessions.queue_gated(&drive, &head, None).unwrap();
    assert!(matches!(parked, QueueStep::AwaitingApproval { .. }));
    assert!(matches!(
        phase_of(&sessions, &b.id),
        QueuePhase::Approval { .. }
    ));
    drop(drive);
    let current = sessions.load(&b.id).unwrap();
    approve(&fixture, &current, &workspace);
    let ready = advance(&sessions, &b.id, &HelpLand::Off);
    assert!(matches!(ready, QueueStep::Ready { .. }));
}

#[test]
fn queue_carry_policy_carries_origin_approvals_refuses_after_s_path_edit() {
    let fixture = Fixture::new("queue-carry");
    setup(&fixture, "w", Some("carry-disjoint"));
    let sessions = fixture.sessions();
    let a = approved(&fixture, "w", "up", "u.txt", "up\n");
    let b = approved(&fixture, "w", "carried", "s.txt", "session\n");
    assert_eq!(
        sessions.load(&b.id).unwrap().queue_approvals,
        QueueApprovals::CarryDisjoint
    );
    sessions.queue_enter(&a.id).unwrap();
    sessions.queue_enter(&b.id).unwrap();
    advance(&sessions, &a.id, &HelpLand::Off);
    let drive = sessions.queue_drive(&b.id).unwrap().unwrap();
    let (step, _) = sessions.queue_step(&drive, &HelpLand::Off).unwrap();
    let QueueStep::RunGates { head, .. } = step else {
        panic!("{step:?}");
    };
    seal_current(&fixture, &sessions.load(&b.id).unwrap());
    let carried = sessions.queue_gated(&drive, &head, None).unwrap();
    assert!(
        matches!(carried, QueueStep::Ready { .. }),
        "origin approvals must carry, got {carried:?}"
    );
    drop(drive);
    let mut record = sessions.load(&b.id).unwrap();
    commit_file(&record, "s.txt", "edited after review\n");
    seal_current(&fixture, &record);
    record.state = SessionState::Active;
    fixture.files().write(&record).unwrap();
    let error = sessions.gate(&record.id).expect_err("s path edit");
    assert_eq!(error.code, "record.approval_missing");
}

#[test]
fn queue_policy_change_refused() {
    let fixture = Fixture::new("queue-policy");
    setup(&fixture, "w", Some("carry-disjoint"));
    let sessions = fixture.sessions();
    let workspace = Workspaces::new(&fixture.home, &fixture.host)
        .load("w")
        .unwrap();
    let record = approved(&fixture, "w", "policy", "p.txt", "p\n");
    let path = workspace.root.join("xqua.toml");
    let text = fs::read_to_string(&path)
        .unwrap()
        .replace("carry-disjoint", "fresh");
    fs::write(&path, text).unwrap();
    let error = sessions.queue_enter(&record.id).expect_err("policy");
    assert_eq!(error.code, "land.queue_policy_changed");
    assert_eq!(error.exit, 1);
}

#[test]
fn queue_crash_enter_1_rebase_1_2_3_recover_by_next_step() {
    let fixture = Fixture::new("queue-crash");
    setup_plain(&fixture);
    let faults = CrashAt::default();
    let host = Host {
        fs: &REAL_FS,
        clock: &REAL_CLOCK,
        fp: &faults,
    };
    let sessions = Sessions::new(&fixture.home, &host);
    let entered = prepare(&fixture, "w", "enter", "e.txt", "e\n");
    faults.arm("session.queue.enter.1");
    let error = sessions.queue_enter(&entered.id).expect_err("enter crash");
    assert_eq!(error.code, "os.failpoint_crash");
    assert!(matches!(
        phase_of(&sessions, &entered.id),
        QueuePhase::Waiting
    ));
    let recovered = advance(&sessions, &entered.id, &HelpLand::Off);
    assert!(matches!(recovered, QueueStep::Ready { .. }));
    land_queued(&sessions, &entered.id);

    let a = prepare(&fixture, "w", "ahead", "ahead.txt", "ahead\n");
    let b = prepare(&fixture, "w", "rb1", "rb1.txt", "1\n");
    let c = prepare(&fixture, "w", "rb2", "rb2.txt", "2\n");
    let d = prepare(&fixture, "w", "rb3", "rb3.txt", "3\n");
    sessions.queue_enter(&a.id).unwrap();
    sessions.queue_enter(&b.id).unwrap();
    sessions.queue_enter(&c.id).unwrap();
    sessions.queue_enter(&d.id).unwrap();
    advance(&sessions, &a.id, &HelpLand::Off);

    faults.arm("session.queue.rebase.1");
    let from_b = sessions.load(&b.id).unwrap().repos[0].commit.clone();
    let error = {
        let drive = sessions.queue_drive(&b.id).unwrap().unwrap();
        sessions
            .queue_step(&drive, &HelpLand::Off)
            .expect_err("rebase 1")
    };
    assert_eq!(error.code, "os.failpoint_crash");
    assert!(matches!(
        phase_of(&sessions, &b.id),
        QueuePhase::Rebasing { .. }
    ));
    assert_eq!(head_commit(&sessions.load(&b.id).unwrap()), from_b);
    let step = {
        let drive = sessions.queue_drive(&b.id).unwrap().unwrap();
        sessions.queue_step(&drive, &HelpLand::Off).unwrap().0
    };
    assert!(matches!(step, QueueStep::RunGates { .. }));

    faults.arm("session.queue.rebase.2");
    let from_c = sessions.load(&c.id).unwrap().repos[0].commit.clone();
    let error = {
        let drive = sessions.queue_drive(&c.id).unwrap().unwrap();
        sessions
            .queue_step(&drive, &HelpLand::Off)
            .expect_err("rebase 2")
    };
    assert_eq!(error.code, "os.failpoint_crash");
    assert_ne!(head_commit(&sessions.load(&c.id).unwrap()), from_c);
    let step = {
        let drive = sessions.queue_drive(&c.id).unwrap().unwrap();
        sessions.queue_step(&drive, &HelpLand::Off).unwrap().0
    };
    assert!(matches!(step, QueueStep::RunGates { .. }));

    faults.arm("session.queue.rebase.3");
    let error = {
        let drive = sessions.queue_drive(&d.id).unwrap().unwrap();
        sessions
            .queue_step(&drive, &HelpLand::Off)
            .expect_err("rebase 3")
    };
    assert_eq!(error.code, "os.failpoint_crash");
    assert_eq!(sessions.load(&d.id).unwrap().state, SessionState::Active);
    assert!(matches!(
        phase_of(&sessions, &d.id),
        QueuePhase::Rebasing { .. }
    ));
    let step = {
        let drive = sessions.queue_drive(&d.id).unwrap().unwrap();
        sessions.queue_step(&drive, &HelpLand::Off).unwrap().0
    };
    assert!(matches!(step, QueueStep::RunGates { .. }));
    assert_eq!(sessions.load(&d.id).unwrap().state, SessionState::Active);
}

#[test]
fn queue_guards_land_restore_claim_abandon_while_enqueued_or_driven() {
    let fixture = Fixture::new("queue-guards");
    setup_plain(&fixture);
    let sessions = fixture.sessions();
    let record = committed(&fixture, "w", "held", "h.txt", "h\n");
    sessions
        .lease_claim(
            &record.id,
            &LeaseClaim {
                repo: None,
                paths: vec!["**".to_string()],
            },
        )
        .unwrap();
    let record = sessions.gate(&record.id).unwrap();
    let snap = sessions.snapshot(&record.id, None, None).unwrap();
    sessions.queue_enter(&record.id).unwrap();
    assert_eq!(
        sessions.land(&record.id).unwrap_err().code,
        "queue.enqueued"
    );
    let mut stored = sessions.load(&record.id).unwrap();
    stored.state = SessionState::Active;
    fixture.files().write(&stored).unwrap();
    assert_eq!(
        sessions.restore(&record.id, &snap.id).unwrap_err().code,
        "queue.enqueued"
    );
    assert!(
        fixture
            .files()
            .read_pending(&SessionId::parse(record.id.clone()).unwrap())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        sessions
            .lease_claim(
                &record.id,
                &LeaseClaim {
                    repo: None,
                    paths: vec!["src/**".to_string()],
                },
            )
            .unwrap_err()
            .code,
        "queue.enqueued"
    );
    assert_eq!(
        sessions
            .lease_release(&record.id, None, &["**".to_string()])
            .unwrap_err()
            .code,
        "queue.enqueued"
    );
    assert_eq!(
        sessions.load(&record.id).unwrap().state,
        SessionState::Active
    );
    assert!(
        fixture
            .files()
            .read_pending(&SessionId::parse(record.id.clone()).unwrap())
            .unwrap()
            .is_none()
    );
    let drive = sessions.queue_drive(&record.id).unwrap().unwrap();
    assert!(sessions.queue_drive(&record.id).unwrap().is_none());
    let error = sessions.abandon(&record.id).unwrap_err();
    assert_eq!(error.code, "queue.busy");
    assert!(
        fixture
            .files()
            .read_pending(&SessionId::parse(record.id.clone()).unwrap())
            .unwrap()
            .is_none()
    );
    drop(drive);
    let abandoned = sessions.abandon(&record.id).unwrap();
    assert_eq!(abandoned.state, SessionState::Abandoned);
    assert!(
        sessions
            .queue_ls(&QueueFilter {
                session: Some(SessionId::parse(record.id).unwrap()),
                ..QueueFilter::default()
            })
            .unwrap()
            .is_empty()
    );
}

#[test]
fn queue_cleanup_removes_entry_and_intent_reaps_terminal_holder() {
    let fixture = Fixture::new("queue-cleanup");
    setup_plain(&fixture);
    let sessions = fixture.sessions();
    let record = prepare(&fixture, "w", "clean", "c.txt", "c\n");
    sessions.queue_enter(&record.id).unwrap();
    land_queued(&sessions, &record.id);
    let repo_id = record.repos[0].repo_id.clone();
    let bytes =
        fs::read(fixture.home.path(format!("state/leases/{repo_id}.json"))).unwrap_or_default();
    let text = String::from_utf8_lossy(&bytes);
    assert!(!text.contains(&record.id), "landed holder is reaped");
    let other = prepare(&fixture, "w", "other", "o.txt", "o\n");
    sessions.queue_enter(&other.id).unwrap();
    sessions.abandon(&other.id).unwrap();
    let bytes =
        fs::read(fixture.home.path(format!("state/leases/{repo_id}.json"))).unwrap_or_default();
    assert!(!String::from_utf8_lossy(&bytes).contains(&other.id));
}

#[test]
fn queue_lanes_per_pin_and_depth_cap_waits() {
    let fixture = Fixture::new("queue-depth");
    let repo = setup_plain(&fixture);
    git_ok(&repo, &["branch", "dev"]);
    let workspaces = Workspaces::new(&fixture.home, &fixture.host);
    workspaces
        .init(Some(&fixture.dir.join("dev-ws")), Some("devws"))
        .unwrap();
    workspaces
        .add_member("devws", repo.to_str().unwrap(), Some("dev"))
        .unwrap();
    let sessions = fixture.sessions();
    let mut ids = Vec::new();
    for index in 0..5 {
        let record = prepare(
            &fixture,
            "w",
            &format!("d{index}"),
            &format!("f{index}.txt"),
            "x\n",
        );
        sessions.queue_enter(&record.id).unwrap();
        ids.push(record.id);
    }
    let side = prepare(&fixture, "devws", "side", "side.txt", "side\n");
    sessions.queue_enter(&side.id).unwrap();
    let side_view = sessions
        .queue_ls(&QueueFilter {
            session: Some(SessionId::parse(side.id.clone()).unwrap()),
            ..QueueFilter::default()
        })
        .unwrap()
        .remove(0);
    assert_eq!(side_view.entry.pin, "dev");
    assert_eq!(side_view.position, Some(0));
    advance(&sessions, &ids[0], &HelpLand::Off);
    for id in ids.iter().skip(1).take(3) {
        let step = advance(&sessions, id, &HelpLand::Off);
        assert!(matches!(step, QueueStep::Ready { .. }), "{id} {step:?}");
    }
    let waiting = advance(&sessions, &ids[4], &HelpLand::Off);
    assert!(
        matches!(waiting, QueueStep::Waiting { position: 4, .. }),
        "{waiting:?}"
    );
}

#[test]
fn queue_rebase_and_gates_run_with_no_ranked_lock_held() {
    let fixture = Fixture::new("queue-locks");
    setup_plain(&fixture);
    let sessions = fixture.sessions();
    let a = prepare(&fixture, "w", "locka", "la.txt", "a\n");
    let b = prepare(&fixture, "w", "lockb", "lb.txt", "b\n");
    sessions.queue_enter(&a.id).unwrap();
    sessions.queue_enter(&b.id).unwrap();
    advance(&sessions, &a.id, &HelpLand::Off);
    let drive = sessions.queue_drive(&b.id).unwrap().unwrap();
    let (step, _) = sessions.queue_step(&drive, &HelpLand::Off).unwrap();
    assert!(matches!(step, QueueStep::RunGates { .. }));
    assert!(xqua_os::held_ranks().is_empty());
}

#[test]
fn queue_old_gate_evidence_never_satisfies_rebased_subject() {
    let fixture = Fixture::new("queue-old-gate");
    setup(&fixture, "w", Some("fresh"));
    let sessions = fixture.sessions();
    let a = approved(&fixture, "w", "old-a", "oa.txt", "a\n");
    let b = approved(&fixture, "w", "old-b", "ob.txt", "b\n");
    sessions.queue_enter(&a.id).unwrap();
    sessions.queue_enter(&b.id).unwrap();
    advance(&sessions, &a.id, &HelpLand::Off);
    let drive = sessions.queue_drive(&b.id).unwrap().unwrap();
    let (step, _) = sessions.queue_step(&drive, &HelpLand::Off).unwrap();
    let QueueStep::RunGates { head, .. } = step else {
        panic!("{step:?}");
    };
    let error = sessions
        .queue_gated(&drive, &head, None)
        .expect_err("old gate");
    assert_eq!(error.code, "record.gate_missing");
    assert_eq!(sessions.load(&b.id).unwrap().state, SessionState::Active);
}

#[test]
fn land_base_not_landed_for_queue_rebased_session() {
    let fixture = Fixture::new("queue-d4");
    setup_plain(&fixture);
    let sessions = fixture.sessions();
    let (b, tip) = rebase_onto_unlanded(&fixture, &sessions);
    sessions.queue_leave(&b.id).unwrap();
    let error = sessions.land(&b.id).expect_err("base not landed");
    assert_eq!(error.code, "land.base_not_landed");
    assert_eq!(error.exit, 2);
    assert_eq!(bare_tip(&fixture, &b), tip);
}

#[test]
fn queue_base_not_landed_waits_instead_of_ejecting() {
    let fixture = Fixture::new("queue-d4-wait");
    setup_plain(&fixture);
    let sessions = fixture.sessions();
    let record = prepare(&fixture, "w", "d4wait", "d4w.txt", "w\n");
    let tip = bare_tip(&fixture, &record);
    sessions.queue_enter(&record.id).unwrap();
    let ready = advance(&sessions, &record.id, &HelpLand::Off);
    assert!(matches!(ready, QueueStep::Ready { .. }));
    let mut stored = sessions.load(&record.id).unwrap();
    assert!(stored.repos[0].approval_origin.is_some());
    stored.repos[0].base_commit = stored.repos[0].commit.clone();
    fixture.files().write(&stored).unwrap();
    let drive = sessions.queue_drive(&record.id).unwrap().unwrap();
    let (step, _) = sessions.queue_step(&drive, &HelpLand::Off).unwrap();
    assert!(matches!(step, QueueStep::Retry));
    assert!(matches!(
        phase_of(&sessions, &record.id),
        QueuePhase::Waiting
    ));
    assert_eq!(
        sessions.load(&record.id).unwrap().state,
        SessionState::Gated
    );
    assert_eq!(bare_tip(&fixture, &record), tip);
}

#[test]
fn queue_active_rebase_sets_origin_plain_land_hits_d4() {
    let fixture = Fixture::new("queue-active");
    setup_plain(&fixture);
    let sessions = fixture.sessions();
    let a = prepare(&fixture, "w", "act-a", "aa.txt", "a\n");
    let b = prepare(&fixture, "w", "act-b", "ab.txt", "b\n");
    let origin_base = b.repos[0].base_commit.clone();
    let origin_commit = b.repos[0].commit.clone();
    let origin_tree = b.repos[0].tree.clone();
    sessions.queue_enter(&a.id).unwrap();
    sessions.queue_enter(&b.id).unwrap();
    advance(&sessions, &a.id, &HelpLand::Off);
    let mut stored = sessions.load(&b.id).unwrap();
    stored.repos[0].approval_origin = None;
    stored.state = SessionState::Active;
    fixture.files().write(&stored).unwrap();
    let drive = sessions.queue_drive(&b.id).unwrap().unwrap();
    let (step, helped) = sessions.queue_step(&drive, &HelpLand::Off).unwrap();
    assert!(helped.is_none());
    let QueueStep::RunGates { head, .. } = step else {
        panic!("{step:?}");
    };
    let after = sessions.load(&b.id).unwrap();
    assert_eq!(
        after.repos[0].approval_origin,
        Some(ApprovalOrigin {
            base_commit: origin_base,
            commit: origin_commit,
            tree: origin_tree,
        })
    );
    sessions.queue_gated(&drive, &head, None).unwrap();
    drop(drive);
    let tip = bare_tip(&fixture, &b);
    sessions.queue_leave(&b.id).unwrap();
    let error = sessions.land(&b.id).expect_err("d4");
    assert_eq!(error.code, "land.base_not_landed");
    assert_eq!(bare_tip(&fixture, &b), tip);
}

fn rebase_onto_unlanded(fixture: &Fixture, sessions: &Sessions<'_>) -> (SessionRecord, String) {
    let a = prepare(fixture, "w", "d4-a", "d4a.txt", "a\n");
    let b = prepare(fixture, "w", "d4-b", "d4b.txt", "b\n");
    let tip = bare_tip(fixture, &a);
    sessions.queue_enter(&a.id).unwrap();
    sessions.queue_enter(&b.id).unwrap();
    advance(sessions, &a.id, &HelpLand::Off);
    advance(sessions, &b.id, &HelpLand::Off);
    (sessions.load(&b.id).unwrap(), tip)
}

#[test]
fn fork_of_queue_rebased_session_copies_origin_d4_holds() {
    let fixture = Fixture::new("queue-fork");
    setup_plain(&fixture);
    let sessions = fixture.sessions();
    let a = prepare(&fixture, "w", "fork-a", "fa.txt", "a\n");
    let b = prepare(&fixture, "w", "fork-b", "fb.txt", "b\n");
    sessions.queue_enter(&a.id).unwrap();
    sessions.queue_enter(&b.id).unwrap();
    advance(&sessions, &a.id, &HelpLand::Off);
    let drive = sessions.queue_drive(&b.id).unwrap().unwrap();
    let (step, _) = sessions.queue_step(&drive, &HelpLand::Off).unwrap();
    assert!(matches!(step, QueueStep::RunGates { .. }));
    drop(drive);
    let parent = sessions.load(&b.id).unwrap();
    assert_eq!(parent.state, SessionState::Active);
    assert!(parent.repos[0].approval_origin.is_some());
    let child = sessions
        .fork(
            &parent.id,
            ForkRequest {
                slug: "child".to_string(),
                from_snapshot: None,
                open: true,
            },
        )
        .unwrap();
    assert_eq!(
        child.repos[0].approval_origin,
        parent.repos[0].approval_origin
    );
    assert_eq!(child.repos[0].base_commit, parent.repos[0].base_commit);
    sessions.gate(&child.id).unwrap();
    let tip = bare_tip(&fixture, &child);
    let error = sessions.land(&child.id).expect_err("child d4");
    assert_eq!(error.code, "land.base_not_landed");
    assert_eq!(bare_tip(&fixture, &child), tip);
}

#[test]
fn help_land_and_abandon_hold_drive_busy_is_queue_busy_pending_removed() {
    let fixture = Fixture::new("queue-help");
    setup_plain(&fixture);
    let sessions = fixture.sessions();
    let a = prepare(&fixture, "w", "help-a", "ha.txt", "a\n");
    let b = prepare(&fixture, "w", "help-b", "hb.txt", "b\n");
    sessions.queue_enter(&a.id).unwrap();
    sessions.queue_enter(&b.id).unwrap();
    advance(&sessions, &a.id, &HelpLand::Off);
    let held = sessions.queue_drive(&a.id).unwrap().unwrap();
    let (step, helped) = {
        let drive = sessions.queue_drive(&b.id).unwrap().unwrap();
        sessions.queue_step(&drive, &HelpLand::Any).unwrap()
    };
    assert!(helped.is_none(), "a held drive skips help-land");
    assert!(!matches!(step, QueueStep::Landed { .. }));
    drop(held);
    let drive = sessions.queue_drive(&b.id).unwrap().unwrap();
    let (_, helped) = sessions.queue_step(&drive, &HelpLand::Any).unwrap();
    assert_eq!(helped.unwrap().as_str(), a.id);
    assert_eq!(sessions.load(&a.id).unwrap().state, SessionState::Landed);
    drop(drive);
    let busy = sessions.queue_drive(&b.id).unwrap().unwrap();
    let error = sessions.abandon(&b.id).unwrap_err();
    assert_eq!(error.code, "queue.busy");
    assert!(
        fixture
            .files()
            .read_pending(&SessionId::parse(b.id.clone()).unwrap())
            .unwrap()
            .is_none()
    );
    drop(busy);
}

#[test]
fn adopt_and_rebase_refused_while_pending_plain_land_rechecks_enqueued_after_prologue() {
    let fixture = Fixture::new("queue-pending");
    setup_plain(&fixture);
    let sessions = fixture.sessions();
    let a = prepare(&fixture, "w", "pend-a", "pa.txt", "a\n");
    let b = prepare(&fixture, "w", "pend-b", "pb.txt", "b\n");
    let commit = b.repos[0].commit.clone();
    sessions.queue_enter(&a.id).unwrap();
    sessions.queue_enter(&b.id).unwrap();
    advance(&sessions, &a.id, &HelpLand::Off);
    let id = SessionId::parse(b.id.clone()).unwrap();
    fixture
        .files()
        .write_pending(
            &id,
            &Pending {
                target: SessionState::Active,
                effects: vec![Effect::Record],
                started_at: "1".to_string(),
            },
        )
        .unwrap();
    let drive = sessions.queue_drive(&b.id).unwrap().unwrap();
    let (step, _) = sessions.queue_step(&drive, &HelpLand::Off).unwrap();
    assert!(matches!(step, QueueStep::Retry));
    assert!(matches!(phase_of(&sessions, &b.id), QueuePhase::Waiting));
    assert_eq!(sessions.load(&b.id).unwrap().repos[0].commit, commit);
    drop(drive);
    fixture.files().remove_pending(&id).unwrap();
    let error = sessions.land(&b.id).unwrap_err();
    assert_eq!(error.code, "queue.enqueued");
    assert_eq!(sessions.load(&b.id).unwrap().state, SessionState::Gated);
    assert!(fixture.files().read_pending(&id).unwrap().is_none());
}

#[test]
fn queue_enter_spawns_no_git_under_rank_70() {
    let fixture = Fixture::new("queue-enter-git");
    setup_plain(&fixture);
    let sessions = fixture.sessions();
    let record = prepare(&fixture, "w", "nogit", "n.txt", "n\n");
    let commit = head_commit(&record);
    sessions.queue_enter(&record.id).unwrap();
    assert!(xqua_os::held_ranks().is_empty());
    assert_eq!(head_commit(&sessions.load(&record.id).unwrap()), commit);
    assert!(
        sessions.load(&record.id).unwrap().repos[0]
            .approval_origin
            .is_some()
    );
}

#[test]
fn queue_land_with_registry_missing_is_not_enqueued_no_ref_moved() {
    let fixture = Fixture::new("queue-missing-reg");
    setup_plain(&fixture);
    let sessions = fixture.sessions();
    let record = prepare(&fixture, "w", "missing", "m.txt", "m\n");
    let tip = bare_tip(&fixture, &record);
    sessions.queue_enter(&record.id).unwrap();
    advance(&sessions, &record.id, &HelpLand::Off);
    let repo_id = record.repos[0].repo_id.clone();
    fs::remove_file(fixture.home.path(format!("state/leases/{repo_id}.json"))).unwrap();
    let drive = sessions.queue_drive(&record.id).unwrap().unwrap();
    let error = sessions.queue_step(&drive, &HelpLand::Off).unwrap_err();
    assert_eq!(error.code, "queue.not_enqueued");
    assert_eq!(bare_tip(&fixture, &record), tip);
    assert_eq!(
        sessions.load(&record.id).unwrap().state,
        SessionState::Gated
    );
}

#[test]
fn queue_approval_row_gated_verifies_lock_free_recovery_row3_finishes_epilogue_dirty_ejects() {
    let fixture = Fixture::new("queue-row3");
    setup(&fixture, "w", Some("fresh"));
    let faults = CrashAt::default();
    let host = Host {
        fs: &REAL_FS,
        clock: &REAL_CLOCK,
        fp: &faults,
    };
    let sessions = Sessions::new(&fixture.home, &host);
    let workspace = Workspaces::new(&fixture.home, &host).load("w").unwrap();
    let a = approved(&fixture, "w", "row-a", "ra.txt", "a\n");
    let b = approved(&fixture, "w", "row-b", "rb.txt", "b\n");
    sessions.queue_enter(&a.id).unwrap();
    sessions.queue_enter(&b.id).unwrap();
    advance(&sessions, &a.id, &HelpLand::Off);
    let drive = sessions.queue_drive(&b.id).unwrap().unwrap();
    let (step, _) = sessions.queue_step(&drive, &HelpLand::Off).unwrap();
    let QueueStep::RunGates { head, .. } = step else {
        panic!("{step:?}");
    };
    seal_current(&fixture, &sessions.load(&b.id).unwrap());
    let parked = sessions.queue_gated(&drive, &head, None).unwrap();
    assert!(matches!(parked, QueueStep::AwaitingApproval { .. }));
    drop(drive);
    approve(&fixture, &sessions.load(&b.id).unwrap(), &workspace);
    sessions.gate(&b.id).unwrap();
    let drive = sessions.queue_drive(&b.id).unwrap().unwrap();
    let (step, _) = sessions.queue_step(&drive, &HelpLand::Off).unwrap();
    assert!(matches!(step, QueueStep::Ready { .. }));
    assert!(xqua_os::held_ranks().is_empty());
    drop(drive);

    let c = approved(&fixture, "w", "row-c", "rc.txt", "c\n");
    sessions.queue_enter(&c.id).unwrap();
    faults.arm("session.queue.rebased.3");
    let error = {
        let drive = sessions.queue_drive(&c.id).unwrap().unwrap();
        sessions.queue_step(&drive, &HelpLand::Off).unwrap_err()
    };
    assert_eq!(error.code, "os.failpoint_crash");
    let pending = fixture
        .files()
        .read_pending(&SessionId::parse(c.id.clone()).unwrap())
        .unwrap();
    assert_eq!(
        pending.expect("epilogue pending").target,
        SessionState::Active
    );
    let step = {
        let drive = sessions.queue_drive(&c.id).unwrap().unwrap();
        sessions.queue_step(&drive, &HelpLand::Off).unwrap().0
    };
    assert!(matches!(step, QueueStep::RunGates { .. }));
    assert_eq!(sessions.load(&c.id).unwrap().state, SessionState::Active);
    assert!(
        fixture
            .files()
            .read_pending(&SessionId::parse(c.id.clone()).unwrap())
            .unwrap()
            .is_none()
    );

    let d = approved(&fixture, "w", "row-d", "rd.txt", "d\n");
    sessions.queue_enter(&d.id).unwrap();
    faults.arm("session.queue.rebase.1");
    {
        let drive = sessions.queue_drive(&d.id).unwrap().unwrap();
        let error = sessions.queue_step(&drive, &HelpLand::Off).unwrap_err();
        assert_eq!(error.code, "os.failpoint_crash");
    }
    fs::write(
        Path::new(&sessions.load(&d.id).unwrap().repos[0].worktree).join("dirty.txt"),
        "x",
    )
    .unwrap();
    let drive = sessions.queue_drive(&d.id).unwrap().unwrap();
    let error = sessions.queue_step(&drive, &HelpLand::Off).unwrap_err();
    assert_eq!(error.code, "session.dirty_worktree");
    assert!(matches!(
        phase_of(&sessions, &d.id),
        QueuePhase::Ejected { .. }
    ));
}

#[test]
fn queue_gate_failure_ejects_and_keeps_session_active() {
    let fixture = Fixture::new("queue-gate-fail");
    setup_plain(&fixture);
    let sessions = fixture.sessions();
    let a = prepare(&fixture, "w", "gf-a", "gfa.txt", "a\n");
    let b = prepare(&fixture, "w", "gf-b", "gfb.txt", "b\n");
    sessions.queue_enter(&a.id).unwrap();
    sessions.queue_enter(&b.id).unwrap();
    advance(&sessions, &a.id, &HelpLand::Off);
    let drive = sessions.queue_drive(&b.id).unwrap().unwrap();
    let (step, _) = sessions.queue_step(&drive, &HelpLand::Off).unwrap();
    let QueueStep::RunGates { head, .. } = step else {
        panic!("{step:?}");
    };
    let error = sessions
        .queue_gated(
            &drive,
            &head,
            Some(GateFailure {
                gate: "check".to_string(),
                exit: 7,
            }),
        )
        .unwrap_err();
    assert_eq!(error.code, "queue.gate_failed");
    assert_eq!(sessions.load(&b.id).unwrap().state, SessionState::Active);
}
