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
use xqua_record::{
    Actor, CommandSpec, EvidenceBody, EvidenceLog, RepoSubject, Subject, VerificationSummary,
};
use xqua_session::{
    ApprovalOrigin, Effect, ForkRequest, GateEvidenceBody, GateFailure, HelpLand, LeaseClaim,
    MAX_QUEUE_GROUP_REPOS, MAX_QUEUE_PER_REPO, NewSession, Pending, QueueApprovals, QueueFilter,
    QueuePhase, QueueStep, SessionFiles, SessionId, SessionRecord, SessionState, Sessions,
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
    if let QueueStep::RunGates { head, heads, .. } = &step {
        sessions
            .queue_gated(&drive, head, heads, None)
            .expect("gated")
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
        gate_digest: None,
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
        proof: Some(VerificationSummary {
            assumptions: vec![
                format!("sandbox:{}", gate.sandbox.as_str()),
                format!("network:{}", gate.network),
            ],
            ..VerificationSummary::default()
        }),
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
    let multi_view = sessions.queue_enter(&multi.id).expect("multi-repo enters");
    assert!(multi_view.entry.group.is_some());
    sessions.queue_leave(&multi.id).expect("leave multi");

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

/// Edit the registered `xqua.toml` of workspace `w`.
fn edit_toml(fixture: &Fixture, from: &str, to: &str) {
    let path = fixture.dir.join("w").join("xqua.toml");
    let text = fs::read_to_string(&path).expect("toml");
    assert!(text.contains(from), "{text}");
    fs::write(&path, text.replacen(from, to, 1)).expect("edit toml");
}

/// `seal_gate` writes records without a gate digest, as 0.10 did.
#[test]
fn queue_ready_entry_with_legacy_evidence_lands_unless_the_gate_changes() {
    let gate = "argv = [\"true\", \"check\"]\n";
    for (tag, extra) in [
        ("queue-legacy-same", ""),
        ("queue-legacy-tighter", "sandbox = \"require\"\n"),
        ("queue-legacy-looser", "network = true\n"),
    ] {
        let fixture = Fixture::new(tag);
        setup(&fixture, "w", Some("fresh"));
        let sessions = fixture.sessions();
        let record = approved(&fixture, "w", "legacy", "l.txt", "l\n");
        sessions.queue_enter(&record.id).expect("enter");
        let ready = advance(&sessions, &record.id, &HelpLand::Off);
        assert!(matches!(ready, QueueStep::Ready { .. }), "{tag}: {ready:?}");
        edit_toml(&fixture, gate, &format!("{gate}{extra}"));
        if extra.is_empty() {
            let landed = land_queued(&sessions, &record.id);
            assert!(matches!(landed, QueueStep::Landed { .. }));
            continue;
        }
        let drive = sessions.queue_drive(&record.id).unwrap().unwrap();
        let error = sessions
            .queue_step(&drive, &HelpLand::Off)
            .expect_err("changed settings eject the entry");
        assert_eq!(error.code, "land.gates_changed", "{tag}");
        drop(drive);
        let phase = phase_of(&sessions, &record.id);
        assert!(
            matches!(phase, QueuePhase::Ejected { .. }),
            "{tag}: {phase:?}"
        );
        assert_eq!(
            sessions.load(&record.id).unwrap().state,
            SessionState::Gated
        );

        // The same commit recovers with a new pass and a new approval.
        let workspace = Workspaces::new(&fixture.home, &fixture.host)
            .load("w")
            .expect("workspace");
        approve(&fixture, &record, &workspace);
        sessions.queue_enter(&record.id).expect("enter again");
        let landed = land_queued(&sessions, &record.id);
        assert!(matches!(landed, QueueStep::Landed { .. }), "{tag}");
        assert_eq!(bare_tip(&fixture, &record), record.repos[0].commit);
    }
}

/// A rebased session needs a gate that passed under the current settings. The
/// session stays active, and the queue entry is ejected.
#[test]
fn queue_entry_without_a_matching_pass_is_ejected() {
    let fixture = Fixture::new("queue-gate-missing");
    setup(&fixture, "w", Some("fresh"));
    let sessions = fixture.sessions();
    let a = approved(&fixture, "w", "miss-a", "ma.txt", "a\n");
    let b = approved(&fixture, "w", "miss-b", "mb.txt", "b\n");
    sessions.queue_enter(&a.id).unwrap();
    sessions.queue_enter(&b.id).unwrap();
    advance(&sessions, &a.id, &HelpLand::Off);
    let drive = sessions.queue_drive(&b.id).unwrap().unwrap();
    let (step, _) = sessions.queue_step(&drive, &HelpLand::Off).unwrap();
    let QueueStep::RunGates { head, heads, .. } = step else {
        panic!("{step:?}");
    };
    seal_current(&fixture, &sessions.load(&b.id).unwrap());
    edit_toml(
        &fixture,
        "[[gates.checks]]\n",
        "[[gates.checks]]\nnetwork = true\n",
    );
    let error = sessions
        .queue_gated(&drive, &head, &heads, None)
        .expect_err("the pass has other settings");
    assert_eq!(error.code, "record.gate_missing");
    assert!(error.message.contains("other settings"), "{error:?}");
    drop(drive);
    assert!(matches!(
        phase_of(&sessions, &b.id),
        QueuePhase::Ejected { .. }
    ));
    assert_eq!(sessions.load(&b.id).unwrap().state, SessionState::Active);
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
    let QueueStep::RunGates { head, heads, .. } = step else {
        panic!("{step:?}");
    };
    seal_current(&fixture, &sessions.load(&b.id).unwrap());
    let parked = sessions.queue_gated(&drive, &head, &heads, None).unwrap();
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
    let QueueStep::RunGates { head, heads, .. } = step else {
        panic!("{step:?}");
    };
    seal_current(&fixture, &sessions.load(&b.id).unwrap());
    let carried = sessions.queue_gated(&drive, &head, &heads, None).unwrap();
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
    let QueueStep::RunGates { head, heads, .. } = step else {
        panic!("{step:?}");
    };
    let error = sessions
        .queue_gated(&drive, &head, &heads, None)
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
    let QueueStep::RunGates { head, heads, .. } = step else {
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
    sessions.queue_gated(&drive, &head, &heads, None).unwrap();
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
    let QueueStep::RunGates { head, heads, .. } = step else {
        panic!("{step:?}");
    };
    seal_current(&fixture, &sessions.load(&b.id).unwrap());
    let parked = sessions.queue_gated(&drive, &head, &heads, None).unwrap();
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
    let QueueStep::RunGates { head, heads, .. } = step else {
        panic!("{step:?}");
    };
    let error = sessions
        .queue_gated(
            &drive,
            &head,
            &heads,
            Some(GateFailure {
                gate: "check".to_string(),
                exit: 7,
            }),
        )
        .unwrap_err();
    assert_eq!(error.code, "queue.gate_failed");
    assert_eq!(sessions.load(&b.id).unwrap().state, SessionState::Active);
}

// ---------------------------------------------------------------------------
// Multi-repo session merge queue tests (a) to (i)
// ---------------------------------------------------------------------------

fn setup_multi_ws(
    fixture: &Fixture,
    ws_name: &str,
    repo_dirs: &[(&str, &Path)],
    policy: Option<&str>,
) -> Vec<String> {
    let workspaces = Workspaces::new(&fixture.home, &fixture.host);
    let ws = workspaces
        .init(Some(&fixture.dir.join(ws_name)), Some(ws_name))
        .expect("init ws");
    if policy.is_some() {
        fs::write(ws.root.join("xqua.toml"), toml_for(ws_name, policy)).expect("toml");
    }
    let mut ids = Vec::new();
    for (label, path) in repo_dirs {
        let _ = label;
        workspaces
            .add_member(ws_name, path.to_str().unwrap(), Some("main"))
            .expect("add member");
    }
    let loaded = workspaces.load(ws_name).expect("load ws");
    for member in &loaded.members {
        ids.push(member.repo.clone());
    }
    ids.sort();
    ids
}

fn commit_in_repo(wt: &Path, file: &str, body: &str) -> String {
    let full = wt.join(file);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(full, body).expect("write");
    git_ok(wt, &["add", "--", file]);
    git_ok(wt, &["commit", "-m", file]);
    git_ok(wt, &["rev-parse", "HEAD"])
}

fn bare_tip_by_id(fixture: &Fixture, repo_id: &str) -> String {
    let id = RepoId::parse(repo_id.to_string()).expect("repo id");
    let bare = Git::new(&fixture.home, &fixture.host).bare_path(&id);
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

fn repo_wt<'a>(record: &'a SessionRecord, repo_id: &str) -> &'a Path {
    Path::new(
        &record
            .repos
            .iter()
            .find(|r| r.repo_id == repo_id)
            .expect("repo")
            .worktree,
    )
}

fn seal_all_current(fixture: &Fixture, record: &SessionRecord) {
    let workspace = Workspaces::new(&fixture.home, &fixture.host)
        .load(&record.workspace)
        .expect("workspace");
    let Some(gate) = workspace.gate("check") else {
        return;
    };
    for repo in &record.repos {
        let wt = Path::new(&repo.worktree);
        let commit = git_ok(wt, &["rev-parse", "HEAD"]);
        let tree = git_ok(wt, &["rev-parse", "HEAD^{tree}"]);
        seal_gate(fixture, &record.id, &repo.repo_id, &commit, &tree, gate);
    }
}

fn approve_all(fixture: &Fixture, record: &SessionRecord, workspace: &Workspace) {
    let gate = workspace.gate("check").expect("gate spec");
    for repo in &record.repos {
        let wt = Path::new(&repo.worktree);
        let commit = git_ok(wt, &["rev-parse", "HEAD"]);
        let tree = git_ok(wt, &["rev-parse", "HEAD^{tree}"]);
        let gate_id = seal_gate(fixture, &record.id, &repo.repo_id, &commit, &tree, gate);
        let evidence = EvidenceBody {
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
        EvidenceLog::new(&fixture.home, &fixture.host)
            .append(evidence)
            .expect("approval");
    }
}

fn prepare_multi(
    fixture: &Fixture,
    ws: &str,
    slug: &str,
    edits: &[(&str, &str, &str)],
    with_approval: bool,
) -> SessionRecord {
    let sessions = fixture.sessions();
    let rec = create_in(fixture, ws, slug);
    let rec = sessions.open(&rec.id).expect("open");
    for (repo_id, file, body) in edits {
        commit_in_repo(repo_wt(&rec, repo_id), file, body);
    }
    if with_approval {
        let loaded = Workspaces::new(&fixture.home, &fixture.host)
            .load(ws)
            .expect("ws");
        approve_all(fixture, &rec, &loaded);
    }
    sessions.gate(&rec.id).expect("gate")
}

fn views_of(sessions: &Sessions<'_>, id: &str) -> Vec<xqua_session::QueueView> {
    let sid = SessionId::parse(id.to_string()).expect("sid");
    sessions
        .queue_ls(&QueueFilter {
            session: Some(sid),
            ..QueueFilter::default()
        })
        .expect("ls")
}

fn create_subset_session(
    fixture: &Fixture,
    ws: &str,
    slug: &str,
    repo_ids: &[String],
) -> SessionRecord {
    let git = Git::new(&fixture.home, &fixture.host);
    let mut labels = Vec::with_capacity(repo_ids.len());
    for rid in repo_ids {
        let meta = git
            .open_meta(&RepoId::parse(rid.clone()).expect("repo id"))
            .expect("meta");
        let source_val = meta
            .primary_source
            .as_ref()
            .and_then(|sid| meta.sources.iter().find(|s| &s.source_id == sid))
            .map(|s| s.value.as_str())
            .expect("primary source");
        let label = source_val
            .rsplit(['/', '\\'])
            .next()
            .expect("label")
            .to_ascii_lowercase();
        labels.push(label);
    }
    let mut req = NewSession::work(slug);
    req.workspace = Some(ws.to_string());
    req.repos = labels;
    fixture.sessions().create(&req).expect("create subset")
}

#[test]
fn multi_repo_enter_enrolls_all_lanes_caps_at_16_checks_full_and_branch_pin_zero_repo_refused() {
    let fixture = Fixture::new("mq-a");
    let dir_a = fixture.dir.join("repo-a");
    let dir_b = fixture.dir.join("repo-b");
    init_repo(&dir_a, "a");
    init_repo(&dir_b, "b");
    let ids = setup_multi_ws(&fixture, "m", &[("a", &dir_a), ("b", &dir_b)], None);
    let sessions = fixture.sessions();

    // Single-repo enter omits group and never creates queue-multi.{json,lock}.
    let dir_s = fixture.dir.join("repo-s");
    init_repo(&dir_s, "s");
    let s_ids = setup_multi_ws(&fixture, "s", &[("s", &dir_s)], None);
    let single = prepare_multi(
        &fixture,
        "s",
        "single",
        &[(&s_ids[0], "s.txt", "1\n")],
        false,
    );
    let s_view = sessions.queue_enter(&single.id).expect("single enter");
    assert!(s_view.entry.group.is_none());
    let multi_json = fixture.home.path("state/leases/queue-multi.json");
    let multi_lock = fixture.home.path("state/leases/queue-multi.lock");
    assert!(
        !multi_json.exists(),
        "single-repo must not create queue-multi.json"
    );
    assert!(
        !multi_lock.exists(),
        "single-repo must not create queue-multi.lock"
    );
    let reg_text = fs::read_to_string(fixture.home.path(format!("state/leases/{}.json", s_ids[0])))
        .expect("read single reg");
    assert!(!reg_text.contains("\"group\""));

    // Zero-repo session refused with queue.multi_repo_unsupported.
    let mut zero = create_in(&fixture, "s", "zero");
    zero = sessions.open(&zero.id).expect("open");
    zero = sessions.gate(&zero.id).expect("gate");
    zero.repos.clear();
    fixture.files().write(&zero).expect("write zero");
    let err = sessions.queue_enter(&zero.id).expect_err("zero repos");
    assert_eq!(err.code, "queue.multi_repo_unsupported");
    assert_eq!(err.exit, 1);

    // 17-repo session refused with queue.group_too_large (zero writes).
    let mut seventeen_repos = Vec::new();
    let mut seventeen_dirs = Vec::new();
    for i in 0..=MAX_QUEUE_GROUP_REPOS {
        let p = fixture.dir.join(format!("cap-{i}"));
        init_repo(&p, &format!("cap-{i}"));
        seventeen_dirs.push((format!("r{i}"), p));
    }
    let borrowed: Vec<(&str, &Path)> = seventeen_dirs
        .iter()
        .map(|(n, p)| (n.as_str(), p.as_path()))
        .collect();
    let cap_ids = setup_multi_ws(&fixture, "cap", &borrowed, None);
    let mut cap_rec = create_in(&fixture, "cap", "cap17");
    cap_rec = sessions.open(&cap_rec.id).expect("open");
    cap_rec = sessions.gate(&cap_rec.id).expect("gate");
    let err = sessions.queue_enter(&cap_rec.id).expect_err("17 repos");
    assert_eq!(err.code, "queue.group_too_large");
    assert_eq!(err.exit, 1);
    for rid in &cap_ids {
        assert!(
            !fixture
                .home
                .path(format!("state/leases/{rid}.json"))
                .exists()
        );
    }
    seventeen_repos.extend(cap_ids);
    let _ = seventeen_repos;

    // Multi-repo enter enrolls both lanes with ascending group.repos and ticket = 1.
    let m = prepare_multi(
        &fixture,
        "m",
        "multi1",
        &[(&ids[0], "a.txt", "1\n"), (&ids[1], "b.txt", "1\n")],
        false,
    );
    let v0 = sessions.queue_enter(&m.id).expect("enter multi");
    let again = sessions.queue_enter(&m.id).expect("idempotent enter");
    assert_eq!(v0.entry.group, again.entry.group);
    let g = v0.entry.group.expect("group");
    assert_eq!(g.ticket, 1);
    assert_eq!(g.repos, ids);
    let vs = views_of(&sessions, &m.id);
    assert_eq!(vs.len(), 2);
    assert_eq!(vs[0].entry.group, Some(g.clone()));
    assert_eq!(vs[1].entry.group, Some(g));

    // Commit pin in one member refuses with land.pin_not_branch (zero writes).
    let dir_p1 = fixture.dir.join("pin-1");
    let dir_p2 = fixture.dir.join("pin-2");
    init_repo(&dir_p1, "p1");
    init_repo(&dir_p2, "p2");
    let oid2 = git_ok(&dir_p2, &["rev-parse", "HEAD"]);
    let workspaces = Workspaces::new(&fixture.home, &fixture.host);
    workspaces
        .init(Some(&fixture.dir.join("mpin")), Some("mpin"))
        .expect("init");
    workspaces
        .add_member("mpin", dir_p1.to_str().unwrap(), Some("main"))
        .expect("p1");
    workspaces
        .add_member(
            "mpin",
            dir_p2.to_str().unwrap(),
            Some(&format!("commit:{oid2}")),
        )
        .expect("p2");
    let p_rec = create_in(&fixture, "mpin", "pinned-m");
    let p_rec = sessions.open(&p_rec.id).expect("open");
    let p_rec = sessions.gate(&p_rec.id).expect("gate");
    let err = sessions.queue_enter(&p_rec.id).expect_err("commit pin");
    assert_eq!(err.code, "land.pin_not_branch");
    assert_eq!(err.exit, 4);

    // Full check across every lane before any write: fill lane B to MAX_QUEUE_PER_REPO.
    let dir_full_a = fixture.dir.join("full-a");
    let dir_full_b = fixture.dir.join("full-b");
    init_repo(&dir_full_a, "fa");
    init_repo(&dir_full_b, "fb");
    let full_ids = setup_multi_ws(
        &fixture,
        "full",
        &[("fa", &dir_full_a), ("fb", &dir_full_b)],
        None,
    );
    for i in 0..MAX_QUEUE_PER_REPO {
        let s = create_subset_session(
            &fixture,
            "full",
            &format!("f{i}"),
            std::slice::from_ref(&full_ids[1]),
        );
        let s = sessions.open(&s.id).expect("open");
        let s = sessions.gate(&s.id).expect("gate");
        sessions.queue_enter(&s.id).expect("fill b");
    }
    let blocked = prepare_multi(
        &fixture,
        "full",
        "blocked",
        &[
            (&full_ids[0], "a.txt", "1\n"),
            (&full_ids[1], "b.txt", "1\n"),
        ],
        false,
    );
    let err = sessions.queue_enter(&blocked.id).expect_err("lane b full");
    assert_eq!(err.code, "queue.full");
    assert_eq!(err.exit, 2);
    assert!(
        !fixture
            .home
            .path(format!("state/leases/{}.json", full_ids[0]))
            .exists(),
        "lane A must not be written when lane B is full"
    );
}

#[test]
fn multi_repo_ticket_order_consistent_across_shared_lanes_and_no_deadlock() {
    let fixture = Fixture::new("mq-b");
    let da = fixture.dir.join("a");
    let db = fixture.dir.join("b");
    let dc = fixture.dir.join("c");
    init_repo(&da, "a");
    init_repo(&db, "b");
    init_repo(&dc, "c");
    let ids = setup_multi_ws(&fixture, "w", &[("a", &da), ("b", &db), ("c", &dc)], None);
    let sessions = fixture.sessions();

    let m1 = create_subset_session(&fixture, "w", "m1", &[ids[0].clone(), ids[1].clone()]);
    let m1 = sessions.open(&m1.id).unwrap();
    commit_in_repo(repo_wt(&m1, &ids[0]), "m1a.txt", "1\n");
    commit_in_repo(repo_wt(&m1, &ids[1]), "m1b.txt", "1\n");
    let m1 = sessions.gate(&m1.id).unwrap();

    let s_mid = create_subset_session(&fixture, "w", "smid", std::slice::from_ref(&ids[1]));
    let s_mid = sessions.open(&s_mid.id).unwrap();
    commit_in_repo(repo_wt(&s_mid, &ids[1]), "smid.txt", "1\n");
    let s_mid = sessions.gate(&s_mid.id).unwrap();

    let m2 = create_subset_session(&fixture, "w", "m2", &[ids[1].clone(), ids[2].clone()]);
    let m2 = sessions.open(&m2.id).unwrap();
    commit_in_repo(repo_wt(&m2, &ids[1]), "m2b.txt", "1\n");
    commit_in_repo(repo_wt(&m2, &ids[2]), "m2c.txt", "1\n");
    let m2 = sessions.gate(&m2.id).unwrap();

    let v1 = sessions.queue_enter(&m1.id).unwrap();
    sessions.queue_enter(&s_mid.id).unwrap();
    let v2 = sessions.queue_enter(&m2.id).unwrap();
    let t1 = v1.entry.group.unwrap().ticket;
    let t2 = v2.entry.group.unwrap().ticket;
    assert!(t1 < t2);

    // In shared lane B, seq(m1) < seq(s_mid) < seq(m2).
    let lane_b = sessions
        .queue_ls(&QueueFilter {
            repo_id: Some(ids[1].clone()),
            ..QueueFilter::default()
        })
        .unwrap();
    let seq_of = |sid: &str| {
        lane_b
            .iter()
            .find(|v| v.entry.session_id.as_str() == sid)
            .unwrap()
            .entry
            .seq
    };
    assert!(seq_of(&m1.id) < seq_of(&s_mid.id));
    assert!(seq_of(&s_mid.id) < seq_of(&m2.id));

    // Bounded step loop lands all three with zero deadlock.
    let mut landed = BTreeSet::new();
    for _ in 0..20 {
        for rec in [&m1, &s_mid, &m2] {
            if landed.contains(&rec.id) {
                continue;
            }
            if sessions.load(&rec.id).unwrap().state == SessionState::Landed {
                landed.insert(rec.id.clone());
                continue;
            }
            let drive = sessions.queue_drive(&rec.id).unwrap().unwrap();
            let (step, helped) = sessions.queue_step(&drive, &HelpLand::Any).unwrap();
            if let Some(h) = helped {
                landed.insert(h.as_str().to_string());
            }
            let final_step = match step {
                QueueStep::RunGates { head, heads, .. } => {
                    seal_all_current(&fixture, &sessions.load(&rec.id).unwrap());
                    sessions.queue_gated(&drive, &head, &heads, None).unwrap()
                }
                other => other,
            };
            if matches!(final_step, QueueStep::Landed { .. }) {
                landed.insert(rec.id.clone());
            }
        }
        if landed.len() == 3 {
            break;
        }
    }
    assert_eq!(landed.len(), 3, "all three sessions must land");
}

#[test]
fn multi_repo_crash_enter_multi_1_repairs_roll_forward_when_gated_roll_back_otherwise() {
    let fixture = Fixture::new("mq-c");
    let da = fixture.dir.join("a");
    let db = fixture.dir.join("b");
    init_repo(&da, "a");
    init_repo(&db, "b");
    let ids = setup_multi_ws(&fixture, "w", &[("a", &da), ("b", &db)], None);

    let faults: &'static CrashAt = Box::leak(Box::new(CrashAt::default()));
    let host = Host {
        fs: &REAL_FS,
        clock: &REAL_CLOCK,
        fp: faults,
    };
    let sessions = Sessions::new(&fixture.home, &host);

    // Case 1: crash at session.queue.enter.multi.1 while Gated -> rolls forward (creates missing B registry).
    let m1 = prepare_multi(
        &fixture,
        "w",
        "c1",
        &[(&ids[0], "a1.txt", "1\n"), (&ids[1], "b1.txt", "1\n")],
        false,
    );
    faults.arm("session.queue.enter.multi.1");
    let err = sessions.queue_enter(&m1.id).expect_err("crash multi.1");
    assert_eq!(err.code, "os.failpoint_crash");
    assert_eq!(views_of(&sessions, &m1.id).len(), 1, "only lane A written");
    assert!(
        !fixture
            .home
            .path(format!("state/leases/{}.json", ids[1]))
            .exists()
    );
    // Next queue_step repairs pending by rolling forward into lane B.
    let drive = sessions.queue_drive(&m1.id).unwrap().unwrap();
    let (step, _) = sessions.queue_step(&drive, &HelpLand::Off).unwrap();
    assert!(matches!(step, QueueStep::Ready { .. }), "{step:?}");
    assert_eq!(
        views_of(&sessions, &m1.id).len(),
        2,
        "rolled forward to both lanes"
    );
    drop(drive);
    sessions.queue_leave(&m1.id).unwrap();

    // Case 2: crash at session.queue.enter.multi.1, then session leaves Gated -> rolls back.
    let m2 = prepare_multi(
        &fixture,
        "w",
        "c2",
        &[(&ids[0], "a2.txt", "1\n"), (&ids[1], "b2.txt", "1\n")],
        false,
    );
    faults.arm("session.queue.enter.multi.1");
    let err = sessions.queue_enter(&m2.id).expect_err("crash multi.1");
    assert_eq!(err.code, "os.failpoint_crash");
    let mut moved_rec = sessions.load(&m2.id).unwrap();
    moved_rec.state = SessionState::Active;
    fixture.files().write(&moved_rec).unwrap();
    let err = {
        let drive = sessions.queue_drive(&m2.id).unwrap().unwrap();
        sessions.queue_step(&drive, &HelpLand::Off).unwrap_err()
    };
    assert_eq!(err.code, "queue.not_enqueued");
    assert!(
        views_of(&sessions, &m2.id).is_empty(),
        "rolled back all partial lanes"
    );

    // Case 3: crash at multi.1, then racing single-repo fills lane B -> roll-forward switches to roll-back.
    let m3 = prepare_multi(
        &fixture,
        "w",
        "c3",
        &[(&ids[0], "a3.txt", "1\n"), (&ids[1], "b3.txt", "1\n")],
        false,
    );
    faults.arm("session.queue.enter.multi.1");
    let err = sessions.queue_enter(&m3.id).expect_err("crash multi.1");
    assert_eq!(err.code, "os.failpoint_crash");
    for i in 0..MAX_QUEUE_PER_REPO {
        let s = create_subset_session(
            &fixture,
            "w",
            &format!("r{i}"),
            std::slice::from_ref(&ids[1]),
        );
        let s = sessions.open(&s.id).unwrap();
        let s = sessions.gate(&s.id).unwrap();
        sessions.queue_enter(&s.id).unwrap();
    }
    let err = {
        let drive = sessions.queue_drive(&m3.id).unwrap().unwrap();
        sessions.queue_step(&drive, &HelpLand::Off).unwrap_err()
    };
    assert_eq!(err.code, "queue.not_enqueued");
    assert!(
        views_of(&sessions, &m3.id).is_empty(),
        "lane A entry must be rolled back when lane B filled concurrently"
    );
}

#[test]
fn multi_repo_no_speculation_waits_for_position_zero_reports_first_blocking_lane() {
    let fixture = Fixture::new("mq-d");
    let da = fixture.dir.join("a");
    let db = fixture.dir.join("b");
    init_repo(&da, "a");
    init_repo(&db, "b");
    let ids = setup_multi_ws(&fixture, "w", &[("a", &da), ("b", &db)], None);
    let sessions = fixture.sessions();

    // Put a single-repo blocker at position 0 in lane B only.
    let blocker = create_subset_session(&fixture, "w", "blk", std::slice::from_ref(&ids[1]));
    let blocker = sessions.open(&blocker.id).unwrap();
    commit_in_repo(repo_wt(&blocker, &ids[1]), "blk.txt", "1\n");
    let blocker = sessions.gate(&blocker.id).unwrap();
    sessions.queue_enter(&blocker.id).unwrap();
    let _ = advance(&sessions, &blocker.id, &HelpLand::Off);

    // Group is position 0 in lane A, position 1 in lane B.
    let m = prepare_multi(
        &fixture,
        "w",
        "mwait",
        &[(&ids[0], "a.txt", "1\n"), (&ids[1], "b.txt", "1\n")],
        false,
    );
    sessions.queue_enter(&m.id).unwrap();
    let drive = sessions.queue_drive(&m.id).unwrap().unwrap();
    let (step, _) = sessions.queue_step(&drive, &HelpLand::Off).unwrap();
    assert_eq!(
        step,
        QueueStep::Waiting {
            ahead: SessionId::parse(blocker.id.clone()).unwrap(),
            position: 1,
        }
    );
}

#[test]
fn multi_repo_overlap_in_one_repo_ejects_whole_group_worktrees_untouched() {
    let fixture = Fixture::new("mq-e");
    let da = fixture.dir.join("a");
    let db = fixture.dir.join("b");
    init_repo(&da, "a");
    init_repo(&db, "b");
    let ids = setup_multi_ws(&fixture, "w", &[("a", &da), ("b", &db)], None);
    let sessions = fixture.sessions();

    let first = create_subset_session(&fixture, "w", "first", std::slice::from_ref(&ids[1]));
    let first = sessions.open(&first.id).unwrap();
    commit_in_repo(repo_wt(&first, &ids[1]), "shared.txt", "first\n");
    let first = sessions.gate(&first.id).unwrap();
    sessions.queue_enter(&first.id).unwrap();

    let m = prepare_multi(
        &fixture,
        "w",
        "m-ov",
        &[
            (&ids[0], "clean.txt", "1\n"),
            (&ids[1], "SHARED.TXT", "m\n"),
        ],
        false,
    );
    let head_a_before = git_ok(repo_wt(&m, &ids[0]), &["rev-parse", "HEAD"]);
    let head_b_before = git_ok(repo_wt(&m, &ids[1]), &["rev-parse", "HEAD"]);
    sessions.queue_enter(&m.id).unwrap();
    land_queued(&sessions, &first.id);

    let err = {
        let drive = sessions.queue_drive(&m.id).unwrap().unwrap();
        sessions.queue_step(&drive, &HelpLand::Off).unwrap_err()
    };
    assert_eq!(err.code, "queue.overlap");
    assert_eq!(
        git_ok(repo_wt(&m, &ids[0]), &["rev-parse", "HEAD"]),
        head_a_before
    );
    assert_eq!(
        git_ok(repo_wt(&m, &ids[1]), &["rev-parse", "HEAD"]),
        head_b_before
    );
    let vs = views_of(&sessions, &m.id);
    assert_eq!(vs.len(), 2);
    assert!(matches!(vs[0].entry.phase, QueuePhase::Ejected { .. }));
    assert!(matches!(vs[1].entry.phase, QueuePhase::Ejected { .. }));
}

#[test]
fn multi_repo_rebase_gates_all_repos_and_carry_or_fresh_approvals() {
    // Part 1: fresh policy waits for approvals after rebase; validates heads arg.
    let fixture = Fixture::new("mq-f-fresh");
    let da = fixture.dir.join("a");
    let db = fixture.dir.join("b");
    init_repo(&da, "a");
    init_repo(&db, "b");
    let ids = setup_multi_ws(&fixture, "w", &[("a", &da), ("b", &db)], Some("fresh"));
    let sessions = fixture.sessions();
    let workspace = Workspaces::new(&fixture.home, &fixture.host)
        .load("w")
        .unwrap();

    let up = prepare_multi(
        &fixture,
        "w",
        "up",
        &[(&ids[0], "ua.txt", "1\n"), (&ids[1], "ub.txt", "1\n")],
        true,
    );
    let m = prepare_multi(
        &fixture,
        "w",
        "m",
        &[(&ids[0], "ma.txt", "1\n"), (&ids[1], "mb.txt", "1\n")],
        true,
    );
    sessions.queue_enter(&up.id).unwrap();
    sessions.queue_enter(&m.id).unwrap();
    land_queued(&sessions, &up.id);

    let drive = sessions.queue_drive(&m.id).unwrap().unwrap();
    let (step, _) = sessions.queue_step(&drive, &HelpLand::Off).unwrap();
    let QueueStep::RunGates { head, heads, .. } = step else {
        panic!("expected RunGates, got {step:?}");
    };
    assert_eq!(heads.len(), 2);
    assert_eq!(heads[0].0, ids[0]);
    assert_eq!(heads[1].0, ids[1]);
    // Malformed heads rejected with queue.bad_arg (exit 1).
    let err = sessions
        .queue_gated(&drive, &head, &heads[..1], None)
        .expect_err("missing repo head");
    assert_eq!(err.code, "queue.bad_arg");
    assert_eq!(err.exit, 1);

    seal_all_current(&fixture, &sessions.load(&m.id).unwrap());
    let parked = sessions.queue_gated(&drive, &head, &heads, None).unwrap();
    assert!(matches!(parked, QueueStep::AwaitingApproval { .. }));
    drop(drive);
    approve_all(&fixture, &sessions.load(&m.id).unwrap(), &workspace);
    let ready = advance(&sessions, &m.id, &HelpLand::Off);
    assert!(matches!(ready, QueueStep::Ready { .. }));
    assert!(matches!(
        advance(&sessions, &m.id, &HelpLand::Off),
        QueueStep::Landed { .. }
    ));

    // Part 2: recover_rebase with onto != tip_r returns Retry without premature Gating.
    let fixture_r = Fixture::new("mq-f-rec");
    let ra = fixture_r.dir.join("a");
    let rb = fixture_r.dir.join("b");
    init_repo(&ra, "a");
    init_repo(&rb, "b");
    let rids = setup_multi_ws(
        &fixture_r,
        "w",
        &[("a", &ra), ("b", &rb)],
        Some("carry-disjoint"),
    );
    let faults: &'static CrashAt = Box::leak(Box::new(CrashAt::default()));
    let host_r = Host {
        fs: &REAL_FS,
        clock: &REAL_CLOCK,
        fp: faults,
    };
    let rs = Sessions::new(&fixture_r.home, &host_r);
    let u1 = prepare_multi(
        &fixture_r,
        "w",
        "u1",
        &[(&rids[0], "u1a.txt", "1\n"), (&rids[1], "u1b.txt", "1\n")],
        true,
    );
    let u2 = create_subset_session(&fixture_r, "w", "u2", std::slice::from_ref(&rids[0]));
    let u2 = rs.open(&u2.id).unwrap();
    commit_in_repo(repo_wt(&u2, &rids[0]), "u2a.txt", "1\n");
    let ws_r = Workspaces::new(&fixture_r.home, &fixture_r.host)
        .load("w")
        .unwrap();
    approve_all(&fixture_r, &u2, &ws_r);
    let u2 = rs.gate(&u2.id).unwrap();
    let mc = prepare_multi(
        &fixture_r,
        "w",
        "mc",
        &[(&rids[0], "mca.txt", "1\n"), (&rids[1], "mcb.txt", "1\n")],
        true,
    );
    rs.queue_enter(&u1.id).unwrap();
    rs.queue_enter(&mc.id).unwrap();
    land_queued(&rs, &u1.id);
    faults.arm("session.queue.rebase.1");
    {
        let drive = rs.queue_drive(&mc.id).unwrap().unwrap();
        assert_eq!(
            rs.queue_step(&drive, &HelpLand::Off).unwrap_err().code,
            "os.failpoint_crash"
        );
    }
    // Advance bare refs/heads/main on repo A past Rebasing.onto so onto != tip_r.
    let u2_wt = repo_wt(&u2, &rids[0]);
    let tip_after_u1 = bare_tip_by_id(&fixture_r, &rids[0]);
    git_ok(u2_wt, &["rebase", &tip_after_u1]);
    let u2_new_head = git_ok(u2_wt, &["rev-parse", "HEAD"]);
    let bare_a = Git::new(&fixture_r.home, &fixture_r.host)
        .bare_path(&RepoId::parse(rids[0].clone()).unwrap());
    git_ok(
        &fixture_r.dir,
        &[
            "--git-dir",
            bare_a.to_str().unwrap(),
            "update-ref",
            "refs/heads/main",
            &u2_new_head,
            &tip_after_u1,
        ],
    );
    let drive = rs.queue_drive(&mc.id).unwrap().unwrap();
    let (retry, _) = rs.queue_step(&drive, &HelpLand::Off).unwrap();
    assert_eq!(retry, QueueStep::Retry);
    // Next step rebases onto new tip_A and carry-disjoint goes straight to Ready.
    let (step, _) = rs.queue_step(&drive, &HelpLand::Off).unwrap();
    let QueueStep::RunGates { head, heads, .. } = step else {
        panic!("expected RunGates, got {step:?}");
    };
    seal_all_current(&fixture_r, &rs.load(&mc.id).unwrap());
    let carried = rs.queue_gated(&drive, &head, &heads, None).unwrap();
    assert!(matches!(carried, QueueStep::Ready { .. }), "{carried:?}");
}

#[test]
fn multi_repo_inconsistent_sibling_missing_or_ejected_ejects_group() {
    let fixture = Fixture::new("mq-g");
    let da = fixture.dir.join("a");
    let db = fixture.dir.join("b");
    init_repo(&da, "a");
    init_repo(&db, "b");
    let ids = setup_multi_ws(&fixture, "w", &[("a", &da), ("b", &db)], None);
    let sessions = fixture.sessions();

    // Case 1: sibling missing in lane B -> ejects remaining lane A with queue.group_inconsistent.
    let m1 = prepare_multi(
        &fixture,
        "w",
        "g1",
        &[(&ids[0], "a.txt", "1\n"), (&ids[1], "b.txt", "1\n")],
        false,
    );
    sessions.queue_enter(&m1.id).unwrap();
    let path_b = fixture.home.path(format!("state/leases/{}.json", ids[1]));
    fs::remove_file(&path_b).unwrap();
    let err = {
        let drive = sessions.queue_drive(&m1.id).unwrap().unwrap();
        sessions.queue_step(&drive, &HelpLand::Off).unwrap_err()
    };
    assert_eq!(err.code, "queue.group_inconsistent");
    let vs = views_of(&sessions, &m1.id);
    assert_eq!(vs.len(), 1);
    assert!(matches!(
        &vs[0].entry.phase,
        QueuePhase::Ejected { reason } if reason == "queue.group_inconsistent"
    ));

    // Case 2: sibling ejected in lane B -> ejects lane A with queue.group_inconsistent.
    let m2 = prepare_multi(
        &fixture,
        "w",
        "g2",
        &[(&ids[0], "a2.txt", "1\n"), (&ids[1], "b2.txt", "1\n")],
        false,
    );
    sessions.queue_enter(&m2.id).unwrap();
    let reg_b = fs::read_to_string(&path_b).unwrap();
    let mutated = reg_b.replacen(
        "\"phase\":\"waiting\"",
        "\"phase\":\"ejected\",\"reason\":\"queue.overlap\"",
        1,
    );
    fs::write(&path_b, mutated).unwrap();
    let err = {
        let drive = sessions.queue_drive(&m2.id).unwrap().unwrap();
        sessions.queue_step(&drive, &HelpLand::Off).unwrap_err()
    };
    assert_eq!(err.code, "queue.group_inconsistent");
    let vs = views_of(&sessions, &m2.id);
    assert!(matches!(
        &vs[0].entry.phase,
        QueuePhase::Ejected { reason } if reason == "queue.group_inconsistent"
    ));
}

#[test]
fn multi_repo_partial_land_releases_landed_repos_and_retries_remaining_without_inconsistent() {
    let fixture = Fixture::new("mq-h");
    let da = fixture.dir.join("a");
    let db = fixture.dir.join("b");
    init_repo(&da, "a");
    init_repo(&db, "b");
    let ids = setup_multi_ws(&fixture, "w", &[("a", &da), ("b", &db)], None);
    let sessions = fixture.sessions();

    let m = create_in(&fixture, "w", "part");
    let m = sessions.open(&m.id).unwrap();
    commit_in_repo(repo_wt(&m, &ids[0]), "a.txt", "1\n");
    commit_in_repo(repo_wt(&m, &ids[1]), "b.txt", "1\n");
    sessions
        .lease_claim(
            &m.id,
            &LeaseClaim {
                repo: Some(ids[0].clone()),
                paths: vec!["a.txt".into()],
            },
        )
        .unwrap();
    let m = sessions.gate(&m.id).unwrap();
    sessions.queue_enter(&m.id).unwrap();
    // Advance to Ready in both lanes.
    let ready = advance(&sessions, &m.id, &HelpLand::Off);
    assert!(matches!(ready, QueueStep::Ready { .. }));

    // Simulate a partial land where repo A already landed and another session now leases a.txt on A.
    let mut rec = sessions.load(&m.id).unwrap();
    rec.landed_repos.push(ids[0].clone());
    fixture.files().write(&rec).unwrap();
    // Lingering entry in landed repo A must be swept cleanly by queue_step without group_inconsistent.
    let other = create_subset_session(&fixture, "w", "other", std::slice::from_ref(&ids[0]));
    let other = sessions.open(&other.id).unwrap();
    let drive = sessions.queue_drive(&m.id).unwrap().unwrap();
    let (step, _) = sessions.queue_step(&drive, &HelpLand::Off).unwrap();
    assert!(matches!(step, QueueStep::Landed { .. }), "{step:?}");
    // Now verify_leases also skips landed_repos even with foreign lease on A.
    let _ = other;
    assert_eq!(sessions.load(&m.id).unwrap().state, SessionState::Landed);
    assert!(views_of(&sessions, &m.id).is_empty());

    // Explicit check: verify_leases skips landed_repos when a foreign session holds a lease on repo A.
    let m2 = prepare_multi(
        &fixture,
        "w",
        "part2",
        &[(&ids[0], "a2.txt", "2\n"), (&ids[1], "b2.txt", "2\n")],
        false,
    );
    sessions.queue_enter(&m2.id).unwrap();
    let step_m2 = advance(&sessions, &m2.id, &HelpLand::Off);
    let step_m2 = match step_m2 {
        QueueStep::Ready { .. } => step_m2,
        other => panic!("expected Ready after disjoint rebase, got {other:?}"),
    };
    let _ = step_m2;
    let mut rec2 = sessions.load(&m2.id).unwrap();
    rec2.landed_repos.push(ids[0].clone());
    fixture.files().write(&rec2).unwrap();
    // Sweep releases A via queue_step_group; another session holds a lease on a2.txt in repo A.
    let other2 = create_subset_session(&fixture, "w", "other2", std::slice::from_ref(&ids[0]));
    let other2 = sessions.open(&other2.id).unwrap();
    sessions
        .lease_claim(
            &other2.id,
            &LeaseClaim {
                repo: Some(ids[0].clone()),
                paths: vec!["a2.txt".into()],
            },
        )
        .unwrap();
    let landed = advance(&sessions, &m2.id, &HelpLand::Off);
    assert!(matches!(landed, QueueStep::Landed { .. }), "{landed:?}");
    assert_eq!(sessions.load(&m2.id).unwrap().state, SessionState::Landed);
}

#[test]
fn multi_repo_help_land_requires_all_lanes_ready_and_leave_removes_all_lanes() {
    let fixture = Fixture::new("mq-i");
    let da = fixture.dir.join("a");
    let db = fixture.dir.join("b");
    init_repo(&da, "a");
    init_repo(&db, "b");
    let ids = setup_multi_ws(&fixture, "w", &[("a", &da), ("b", &db)], None);
    let sessions = fixture.sessions();

    // Group head at position 0 in both A and B, but only lane A is Ready (lane B is Waiting).
    let m = prepare_multi(
        &fixture,
        "w",
        "half",
        &[(&ids[0], "a.txt", "1\n"), (&ids[1], "b.txt", "1\n")],
        false,
    );
    sessions.queue_enter(&m.id).unwrap();
    let path_a = fixture.home.path(format!("state/leases/{}.json", ids[0]));
    let tip_a = bare_tip_by_id(&fixture, &ids[0]);
    let head_a = git_ok(repo_wt(&m, &ids[0]), &["rev-parse", "HEAD"]);
    let reg_a = fs::read_to_string(&path_a).unwrap();
    let ready_a = reg_a.replacen(
        "\"phase\":\"waiting\"",
        &format!("\"base\":\"{tip_a}\",\"head\":\"{head_a}\",\"phase\":\"ready\""),
        1,
    );
    fs::write(&path_a, ready_a).unwrap();

    // A single-repo follower in lane A calling help_land MUST NOT land the half-ready group.
    let follower = create_subset_session(&fixture, "w", "fol", std::slice::from_ref(&ids[0]));
    let follower = sessions.open(&follower.id).unwrap();
    commit_in_repo(repo_wt(&follower, &ids[0]), "fol.txt", "1\n");
    let follower = sessions.gate(&follower.id).unwrap();
    sessions.queue_enter(&follower.id).unwrap();
    let drive_f = sessions.queue_drive(&follower.id).unwrap().unwrap();
    let (_, helped) = sessions.queue_step(&drive_f, &HelpLand::Any).unwrap();
    assert!(helped.is_none(), "half-ready group must not be help-landed");
    drop(drive_f);

    // Once lane B is also Ready, the single-repo follower DOES help-land the group.
    let path_b = fixture.home.path(format!("state/leases/{}.json", ids[1]));
    let tip_b = bare_tip_by_id(&fixture, &ids[1]);
    let head_b = git_ok(repo_wt(&m, &ids[1]), &["rev-parse", "HEAD"]);
    let reg_b = fs::read_to_string(&path_b).unwrap();
    let ready_b = reg_b.replacen(
        "\"phase\":\"waiting\"",
        &format!("\"base\":\"{tip_b}\",\"head\":\"{head_b}\",\"phase\":\"ready\""),
        1,
    );
    fs::write(&path_b, ready_b).unwrap();
    let drive_f = sessions.queue_drive(&follower.id).unwrap().unwrap();
    let (_, helped) = sessions.queue_step(&drive_f, &HelpLand::Any).unwrap();
    assert_eq!(helped.as_ref().map(SessionId::as_str), Some(m.id.as_str()));
    assert_eq!(sessions.load(&m.id).unwrap().state, SessionState::Landed);
    drop(drive_f);

    // Leave removes all lanes of a multi-repo group.
    let m2 = prepare_multi(
        &fixture,
        "w",
        "leave",
        &[(&ids[0], "la.txt", "1\n"), (&ids[1], "lb.txt", "1\n")],
        false,
    );
    sessions.queue_enter(&m2.id).unwrap();
    assert_eq!(views_of(&sessions, &m2.id).len(), 2);
    sessions.queue_leave(&m2.id).unwrap();
    assert!(views_of(&sessions, &m2.id).is_empty());
}
