//! OwnedPaths leases: claim, release, reap, gate/land/recover checks, cleanup,
//! and the session namespace.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::Mutex,
};

use serde_json::Value;
use xqua_git::{Git, RepoId};
use xqua_home::{Home, MapEnv};
use xqua_os::{Failpoints, Fault, Host};
use xqua_session::{
    ForkRequest, LeaseClaim, LeaseClaimOutcome, LeaseFilter, LeaseView, NewSession, Pending,
    Result, SessionFiles, SessionId, SessionNamespace, SessionRecord, SessionState, Sessions,
};
use xqua_workspace::Workspaces;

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

    fn leases_dir(&self) -> PathBuf {
        self.home.path("state/leases")
    }

    fn registry(&self, repo_id: &str) -> PathBuf {
        self.leases_dir().join(format!("{repo_id}.json"))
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

/// An ungated single-repo workspace `w`. Returns the source repository.
fn setup_workspace(fixture: &Fixture) -> PathBuf {
    let repo = fixture.dir.join("w-repo");
    init_repo(&repo, "w");
    let workspaces = Workspaces::new(&fixture.home, &fixture.host);
    workspaces
        .init(Some(&fixture.dir.join("w")), Some("w"))
        .expect("init workspace");
    workspaces
        .add_member("w", repo.to_str().unwrap(), Some("main"))
        .expect("add member");
    repo
}

fn create(fixture: &Fixture, slug: &str, namespace: &str) -> SessionRecord {
    let mut request = NewSession::work(slug);
    request.workspace = Some("w".to_string());
    request.namespace = SessionNamespace::parse(namespace).expect("namespace");
    fixture.sessions().create(&request).expect("create session")
}

fn open(fixture: &Fixture, slug: &str) -> SessionRecord {
    let record = create(fixture, slug, "default");
    fixture.sessions().open(&record.id).expect("open")
}

fn commit(record: &SessionRecord, files: &[&str]) {
    let worktree = Path::new(&record.repos[0].worktree);
    for file in files {
        let path = worktree.join(file);
        fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        fs::write(&path, format!("{} {file}\n", record.slug)).expect("write");
    }
    git_ok(worktree, &["add", "-A"]);
    git_ok(worktree, &["commit", "-m", "change"]);
}

fn claim(fixture: &Fixture, id: &str, paths: &[&str]) -> Result<LeaseClaimOutcome> {
    fixture.sessions().lease_claim(
        id,
        &LeaseClaim {
            repo: None,
            paths: paths.iter().map(|path| path.to_string()).collect(),
        },
    )
}

fn held(fixture: &Fixture, id: &str) -> Vec<String> {
    fixture
        .sessions()
        .leases(&LeaseFilter {
            session: Some(SessionId::parse(id.to_string()).expect("id")),
            ..LeaseFilter::default()
        })
        .expect("leases")
        .into_iter()
        .map(|view| view.entry.path.spelling())
        .collect()
}

fn all_leases(fixture: &Fixture) -> Vec<LeaseView> {
    fixture
        .sessions()
        .leases(&LeaseFilter::default())
        .expect("leases")
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

fn state(fixture: &Fixture, id: &str) -> SessionState {
    fixture.sessions().load(id).expect("load").state
}

fn landing_ref(fixture: &Fixture, record: &SessionRecord) -> String {
    let repo_id = RepoId::parse(record.repos[0].repo_id.clone()).expect("repo id");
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

fn registry_epoch(fixture: &Fixture, repo_id: &str) -> u64 {
    let bytes = fs::read(fixture.registry(repo_id)).expect("registry");
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    value["epoch"].as_u64().expect("epoch")
}

#[test]
fn lease_claim_conflict_across_sessions_and_namespaces_all_or_nothing() {
    let fixture = Fixture::new("lease-conflict");
    setup_workspace(&fixture);
    let a = create(&fixture, "a", "default");
    let b = create(&fixture, "b", "other");
    let repo_id = a.repos[0].repo_id.clone();

    let outcome = claim(&fixture, &a.id, &["src/**"]).expect("claim a");
    assert_eq!(outcome.claimed, strings(&["src/**"]));
    assert_eq!(outcome.epoch, 1);
    assert_eq!(outcome.repo_id, repo_id);

    let error = claim(&fixture, &b.id, &["docs/**", "src/lib.rs"]).expect_err("conflict");
    assert_eq!(error.code, "lease.conflict");
    assert_eq!(error.exit, 2);
    assert_eq!(error.detail["requested"], strings(&["src/lib.rs"]));
    assert_eq!(error.detail["held"], strings(&["src/**"]));
    assert_eq!(error.detail["holder_session"], vec![a.id.clone()]);
    assert_eq!(error.detail["holder_slug"], strings(&["a"]));
    assert_eq!(error.detail["holder_namespace"], strings(&["default"]));
    assert!(held(&fixture, &b.id).is_empty(), "all or nothing");
    assert_eq!(registry_epoch(&fixture, &repo_id), 1, "zero writes");

    let error = claim(&fixture, &b.id, &["SRC/Main.rs"]).expect_err("case fold");
    assert_eq!(error.code, "lease.conflict");
    let error = claim(&fixture, &b.id, &["**"]).expect_err("whole repo");
    assert_eq!(error.code, "lease.conflict");

    let outcome = claim(&fixture, &b.id, &["docs/**"]).expect("disjoint claim");
    assert_eq!(outcome.epoch, 2);
    let views = all_leases(&fixture);
    assert_eq!(views.len(), 2);
    let b_view = views
        .iter()
        .find(|view| view.entry.session_id.as_str() == b.id)
        .expect("b lease");
    assert_eq!(b_view.entry.namespace.as_str(), "other");
    assert_eq!(b_view.entry.seq, 2);
    assert!(!b_view.stale);
    let other_ns = fixture
        .sessions()
        .leases(&LeaseFilter {
            namespace: Some(SessionNamespace::parse("other").expect("ns")),
            ..LeaseFilter::default()
        })
        .expect("filtered");
    assert_eq!(other_ns.len(), 1);
}

#[test]
fn lease_claim_idempotent_and_subsumes_own_exacts() {
    let fixture = Fixture::new("lease-subsume");
    setup_workspace(&fixture);
    let a = create(&fixture, "a", "default");
    let repo_id = a.repos[0].repo_id.clone();

    claim(&fixture, &a.id, &["a.rs", "b/c.rs"]).expect("claim");
    let outcome = claim(&fixture, &a.id, &["a.rs"]).expect("again");
    assert_eq!(outcome.already_held, strings(&["a.rs"]));
    assert!(outcome.claimed.is_empty());
    assert_eq!(outcome.epoch, 1, "an idempotent claim writes nothing");
    assert_eq!(registry_epoch(&fixture, &repo_id), 1);

    let outcome = claim(&fixture, &a.id, &["b/**"]).expect("widen");
    assert_eq!(outcome.claimed, strings(&["b/**"]));
    assert_eq!(outcome.subsumed, strings(&["b/c.rs"]));

    let outcome = claim(&fixture, &a.id, &["b/x/**", "B/Y.rs"]).expect("covered");
    assert_eq!(outcome.already_held, strings(&["b/x/**", "B/Y.rs"]));
    assert!(outcome.claimed.is_empty());

    let outcome = claim(&fixture, &a.id, &["d/e.rs", "d/**", "d/**"]).expect("same call");
    assert_eq!(outcome.claimed, strings(&["d/**"]));
    assert_eq!(outcome.subsumed, strings(&["d/e.rs"]));

    assert_eq!(held(&fixture, &a.id), strings(&["a.rs", "b/**", "d/**"]));
}

#[test]
fn lease_claim_rejects_review_gated_terminal_and_pending_sessions() {
    let fixture = Fixture::new("lease-reject");
    setup_workspace(&fixture);
    let sessions = fixture.sessions();

    let review = sessions
        .create(&NewSession::review("r"))
        .expect("review session");
    let error = claim(&fixture, &review.id, &["a.rs"]).expect_err("review");
    assert_eq!(
        (error.code.as_str(), error.exit),
        ("lease.session_state", 1)
    );

    let gated = open(&fixture, "g");
    commit(&gated, &["g.rs"]);
    sessions.gate(&gated.id).expect("gate");
    let error = claim(&fixture, &gated.id, &["g.rs"]).expect_err("gated");
    assert_eq!(error.code, "lease.session_state");

    let abandoned = create(&fixture, "x", "default");
    sessions.abandon(&abandoned.id).expect("abandon");
    let error = claim(&fixture, &abandoned.id, &["x.rs"]).expect_err("terminal");
    assert_eq!(error.code, "lease.session_state");

    let busy = open(&fixture, "busy");
    let busy_id = SessionId::parse(busy.id.clone()).expect("id");
    fixture
        .files()
        .write_pending(
            &busy_id,
            &Pending {
                target: SessionState::Gated,
                effects: Vec::new(),
                started_at: "1".to_string(),
            },
        )
        .expect("pending");
    let error = claim(&fixture, &busy.id, &["b.rs"]).expect_err("pending");
    assert_eq!((error.code.as_str(), error.exit), ("lease.session_busy", 2));
    fixture.files().remove_pending(&busy_id).expect("clear");

    let bad_paths: [&[&str]; 3] = [&[], &["a/*.rs"], &["../a"]];
    for bad in bad_paths {
        let error = claim(&fixture, &busy.id, bad).expect_err("bad path");
        assert_eq!((error.code.as_str(), error.exit), ("lease.bad_path", 1));
    }
    let too_many: Vec<String> = (0..=xqua_session::MAX_PATHS_PER_CLAIM)
        .map(|index| format!("f{index}.rs"))
        .collect();
    let error = sessions
        .lease_claim(
            &busy.id,
            &LeaseClaim {
                repo: None,
                paths: too_many,
            },
        )
        .expect_err("too many paths");
    assert_eq!(error.code, "lease.bad_path");

    let error = sessions
        .lease_claim(
            &busy.id,
            &LeaseClaim {
                repo: Some("nope".to_string()),
                paths: strings(&["a.rs"]),
            },
        )
        .expect_err("unknown repo");
    assert_eq!(error.code, "lease.unknown_repo");
    let label = Path::new(&busy.repos[0].worktree)
        .file_name()
        .and_then(|name| name.to_str())
        .expect("label")
        .to_string();
    let outcome = sessions
        .lease_claim(
            &busy.id,
            &LeaseClaim {
                repo: Some(label),
                paths: strings(&["a.rs"]),
            },
        )
        .expect("label selector");
    assert_eq!(outcome.repo_id, busy.repos[0].repo_id);
}

#[test]
fn lease_claim_requires_repo_selector_for_multi_repo_sessions() {
    let fixture = Fixture::new("lease-multi");
    let repo_b = fixture.dir.join("b-repo");
    setup_workspace(&fixture);
    init_repo(&repo_b, "b");
    Workspaces::new(&fixture.home, &fixture.host)
        .add_member("w", repo_b.to_str().unwrap(), Some("main"))
        .expect("add b");
    let record = create(&fixture, "m", "default");
    assert_eq!(record.repos.len(), 2);
    let error = claim(&fixture, &record.id, &["a.rs"]).expect_err("selector");
    assert_eq!(
        (error.code.as_str(), error.exit),
        ("lease.repo_required", 1)
    );
    let second = record.repos[1].repo_id.clone();
    let outcome = fixture
        .sessions()
        .lease_claim(
            &record.id,
            &LeaseClaim {
                repo: Some(second.clone()),
                paths: strings(&["a.rs"]),
            },
        )
        .expect("repo id selector");
    assert_eq!(outcome.repo_id, second);
    assert!(!fixture.registry(&record.repos[0].repo_id).exists());
}

#[test]
fn lease_release_idempotent_not_held_reported() {
    let fixture = Fixture::new("lease-release");
    setup_workspace(&fixture);
    let a = create(&fixture, "a", "default");
    let b = create(&fixture, "b", "default");

    let outcome = fixture
        .sessions()
        .lease_release(&b.id, None, &[])
        .expect("release with no registry");
    assert!(outcome.released.is_empty() && outcome.repo_ids.is_empty());
    assert!(
        !fixture.leases_dir().exists(),
        "release never creates state/leases"
    );

    claim(&fixture, &a.id, &["a.rs", "b/**"]).expect("claim");
    let repo_id = a.repos[0].repo_id.clone();
    let outcome = fixture
        .sessions()
        .lease_release(&a.id, None, &strings(&["a.rs", "zzz.rs", "b/c.rs"]))
        .expect("release");
    assert_eq!(outcome.released, strings(&["a.rs"]));
    assert_eq!(outcome.not_held, strings(&["b/c.rs", "zzz.rs"]));
    assert_eq!(outcome.repo_ids, vec![repo_id.clone()]);
    assert_eq!(registry_epoch(&fixture, &repo_id), 2);

    let outcome = fixture
        .sessions()
        .lease_release(&a.id, None, &strings(&["a.rs"]))
        .expect("idempotent");
    assert!(outcome.released.is_empty() && outcome.repo_ids.is_empty());
    assert_eq!(outcome.not_held, strings(&["a.rs"]));
    assert_eq!(
        registry_epoch(&fixture, &repo_id),
        2,
        "no-op skips the write"
    );

    let outcome = fixture
        .sessions()
        .lease_release(&b.id, None, &[])
        .expect("foreign session releases nothing");
    assert!(outcome.released.is_empty());
    assert_eq!(held(&fixture, &a.id), strings(&["b/**"]));

    let outcome = fixture
        .sessions()
        .lease_release(&a.id, Some(&repo_id), &[])
        .expect("release all");
    assert_eq!(outcome.released, strings(&["b/**"]));
    assert!(held(&fixture, &a.id).is_empty());
    assert!(
        fixture.registry(&repo_id).exists(),
        "registry persists for epoch"
    );
    assert_eq!(registry_epoch(&fixture, &repo_id), 3);
}

#[test]
fn lease_cleanup_on_land_abandon_reconcile_and_recover_retries_cleanup_pending() {
    let fixture = Fixture::new("lease-cleanup");
    let source = setup_workspace(&fixture);
    let sessions = fixture.sessions();

    let reconciled = open(&fixture, "rec");
    claim(&fixture, &reconciled.id, &["rec/**"]).expect("claim");
    commit(&reconciled, &["rec/a.rs"]);
    sessions.gate(&reconciled.id).expect("gate");
    let worktree = &reconciled.repos[0].worktree;
    git_ok(&source, &["pull", "--ff-only", worktree, "HEAD"]);
    sessions.reconcile(&reconciled.id, true).expect("reconcile");
    assert!(
        held(&fixture, &reconciled.id).is_empty(),
        "reconcile releases"
    );

    let landed = open(&fixture, "land");
    claim(&fixture, &landed.id, &["land/**"]).expect("claim");
    commit(&landed, &["land/a.rs"]);
    sessions.gate(&landed.id).expect("gate");
    sessions.land(&landed.id).expect("land");
    assert!(held(&fixture, &landed.id).is_empty(), "land releases");

    let abandoned = open(&fixture, "ab");
    claim(&fixture, &abandoned.id, &["ab/**"]).expect("claim");
    let repo_id = abandoned.repos[0].repo_id.clone();
    let good = fs::read(fixture.registry(&repo_id)).expect("registry");
    fs::write(fixture.registry(&repo_id), b"{corrupt").expect("corrupt");
    let error = sessions
        .abandon(&abandoned.id)
        .expect_err("cleanup pending");
    assert_eq!(error.code, "session.cleanup_pending");
    assert_eq!(state(&fixture, &abandoned.id), SessionState::Abandoned);
    let id = SessionId::parse(abandoned.id.clone()).expect("id");
    assert!(fixture.files().has_cleanup_pending(&id));

    fs::write(fixture.registry(&repo_id), good).expect("restore");
    assert_eq!(held(&fixture, &abandoned.id), strings(&["ab/**"]));
    sessions.recover(&abandoned.id).expect("recover");
    assert!(!fixture.files().has_cleanup_pending(&id));
    assert!(held(&fixture, &abandoned.id).is_empty(), "recover retries");
    assert!(all_leases(&fixture).is_empty());
}

#[test]
fn lease_reaps_terminal_and_missing_holders_keeps_corrupt_holder_live() {
    let fixture = Fixture::new("lease-reap");
    setup_workspace(&fixture);
    let terminal = create(&fixture, "t", "default");
    let missing = create(&fixture, "m", "default");
    let corrupt = create(&fixture, "c", "default");
    let claimer = create(&fixture, "k", "default");
    claim(&fixture, &terminal.id, &["a/**"]).expect("claim");
    claim(&fixture, &missing.id, &["b/**"]).expect("claim");
    claim(&fixture, &corrupt.id, &["c/**"]).expect("claim");

    let files = fixture.files();
    let mut record = fixture.sessions().load(&terminal.id).expect("load");
    record.state = SessionState::Abandoned;
    files
        .write(&record)
        .expect("pre-0.8.0 style terminal holder");
    let missing_id = SessionId::parse(missing.id.clone()).expect("id");
    fs::remove_file(files.record_path(&missing_id)).expect("remove record");
    let corrupt_id = SessionId::parse(corrupt.id.clone()).expect("id");
    fs::write(files.record_path(&corrupt_id), "not = [toml").expect("corrupt record");

    let stale: Vec<(String, bool)> = all_leases(&fixture)
        .into_iter()
        .map(|view| (view.entry.path.spelling(), view.stale))
        .collect();
    assert_eq!(
        stale,
        vec![
            ("a/**".to_string(), true),
            ("b/**".to_string(), true),
            ("c/**".to_string(), false),
        ]
    );

    let error = claim(&fixture, &claimer.id, &["c/x.rs"]).expect_err("corrupt holder is live");
    assert_eq!(error.code, "lease.conflict");

    let outcome = claim(&fixture, &claimer.id, &["a/x.rs"]).expect("reap and claim");
    assert_eq!(outcome.claimed, strings(&["a/x.rs"]));
    let reaped: Vec<String> = outcome
        .reaped
        .iter()
        .map(|entry| entry.path.spelling())
        .collect();
    assert_eq!(reaped, strings(&["a/**", "b/**"]));
    let remaining: Vec<String> = all_leases(&fixture)
        .into_iter()
        .map(|view| view.entry.path.spelling())
        .collect();
    assert_eq!(remaining, strings(&["a/x.rs", "c/**"]));
}

#[test]
fn lease_crash_points_claim_1_and_2_leave_registry_consistent() {
    let fixture = Fixture::new("lease-crash");
    setup_workspace(&fixture);
    let a = create(&fixture, "a", "default");
    let repo_id = a.repos[0].repo_id.clone();
    let faults = CrashAt::default();
    let crash_host = Host {
        fs: &REAL_FS,
        clock: &REAL_CLOCK,
        fp: &faults,
    };
    let crashing = Sessions::new(&fixture.home, &crash_host);
    let request = LeaseClaim {
        repo: None,
        paths: strings(&["src/**"]),
    };

    faults.arm("session.lease.claim.1");
    let error = crashing.lease_claim(&a.id, &request).expect_err("crash 1");
    assert_eq!(error.code, "os.failpoint_crash");
    assert!(!fixture.registry(&repo_id).exists(), "nothing written");
    assert!(all_leases(&fixture).is_empty());

    faults.arm("session.lease.claim.2");
    let error = crashing.lease_claim(&a.id, &request).expect_err("crash 2");
    assert_eq!(error.code, "os.failpoint_crash");
    assert_eq!(held(&fixture, &a.id), strings(&["src/**"]), "lease kept");
    assert_eq!(registry_epoch(&fixture, &repo_id), 1);

    let outcome = crashing.lease_claim(&a.id, &request).expect("retry");
    assert_eq!(outcome.already_held, strings(&["src/**"]));
    assert_eq!(outcome.epoch, 1);
}

#[test]
fn gate_rejects_foreign_and_uncovered_paths_land_rechecks_state_unchanged() {
    let fixture = Fixture::new("lease-gate");
    setup_workspace(&fixture);
    let sessions = fixture.sessions();
    let owner = open(&fixture, "owner");
    let intruder = open(&fixture, "intruder");
    claim(&fixture, &owner.id, &["src/**"]).expect("claim");

    commit(&intruder, &["src/x.rs", "free.md"]);
    let error = sessions.gate(&intruder.id).expect_err("foreign");
    assert_eq!(
        (error.code.as_str(), error.exit),
        ("session.lease_violation", 2)
    );
    assert_eq!(error.detail["foreign"], strings(&["src/x.rs"]));
    assert!(
        !error.detail.contains_key("uncovered"),
        "intruder holds nothing"
    );
    assert_eq!(state(&fixture, &intruder.id), SessionState::Active);

    commit(&owner, &["src/a.rs", "docs/y.md"]);
    let error = sessions.gate(&owner.id).expect_err("uncovered");
    assert_eq!(error.code, "session.lease_violation");
    assert_eq!(error.detail["uncovered"], strings(&["docs/y.md"]));
    assert_eq!(state(&fixture, &owner.id), SessionState::Active);
    claim(&fixture, &owner.id, &["docs/y.md"]).expect("cover docs");
    sessions.gate(&owner.id).expect("covered diff gates");

    let base = landing_ref(&fixture, &owner);
    fixture
        .sessions()
        .lease_release(&owner.id, None, &[])
        .expect("release after gating");
    claim(&fixture, &intruder.id, &["src/a.rs"]).expect("foreign claim");
    let error = sessions.land(&owner.id).expect_err("land recheck");
    assert_eq!(error.code, "session.lease_violation");
    assert_eq!(error.detail["foreign"], strings(&["src/a.rs"]));
    assert_eq!(state(&fixture, &owner.id), SessionState::Gated);
    assert_eq!(landing_ref(&fixture, &owner), base, "no ref moved");

    fixture
        .sessions()
        .lease_release(&intruder.id, None, &[])
        .expect("release");
    sessions.land(&owner.id).expect("land once clear");
}

#[test]
fn gate_and_land_without_leases_identical_to_legacy() {
    let fixture = Fixture::new("lease-legacy-gate");
    setup_workspace(&fixture);
    let sessions = fixture.sessions();
    let holder = create(&fixture, "holder", "default");
    claim(&fixture, &holder.id, &["elsewhere/**"]).expect("claim");
    let repo_id = holder.repos[0].repo_id.clone();
    let before = fs::read(fixture.registry(&repo_id)).expect("registry");

    let plain = open(&fixture, "plain");
    commit(&plain, &["file.txt", "deep/any.rs"]);
    sessions.gate(&plain.id).expect("gate");
    let landed = sessions.land(&plain.id).expect("land");
    assert_eq!(landed.state, SessionState::Landed);
    let after: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.registry(&repo_id)).unwrap()).unwrap();
    let before: serde_json::Value = serde_json::from_slice(&before).unwrap();
    assert_eq!(
        after["leases"], before["leases"],
        "an unleased land adds no lease"
    );
    assert_eq!(after["schema"], 1);
    assert!(after.get("queue").is_none() && after.get("landing").is_none());
}

#[test]
fn legacy_land_and_abandon_never_create_state_leases() {
    let fixture = Fixture::new("lease-legacy-home");
    setup_workspace(&fixture);
    let sessions = fixture.sessions();
    let landed = open(&fixture, "landed");
    commit(&landed, &["file.txt"]);
    sessions.gate(&landed.id).expect("gate");
    sessions.land(&landed.id).expect("land");
    let abandoned = open(&fixture, "abandoned");
    sessions.abandon(&abandoned.id).expect("abandon");
    sessions.recover(&abandoned.id).expect("recover");
    assert!(all_leases(&fixture).is_empty());
    assert!(
        !fixture.leases_dir().exists(),
        "state/leases must not exist on a home that never claimed"
    );
    assert!(
        !fixture
            .home
            .path(format!("sessions/{}/queue.lock", landed.id))
            .exists(),
        "land must not create a queue drive lock"
    );
    assert!(
        !fixture
            .home
            .path(format!("sessions/{}/queue.lock", abandoned.id))
            .exists(),
        "abandon must not create a queue drive lock"
    );
}

#[test]
fn recover_after_land_1_crash_rechecks_leases_no_ref_move() {
    let fixture = Fixture::new("lease-recover-land");
    setup_workspace(&fixture);
    let sessions = fixture.sessions();
    let lander = open(&fixture, "lander");
    let other = open(&fixture, "other");
    claim(&fixture, &other.id, &["elsewhere/**"]).expect("registry already exists");
    commit(&lander, &["file.txt"]);
    sessions.gate(&lander.id).expect("gate");
    let base = landing_ref(&fixture, &lander);

    let faults = CrashAt::default();
    faults.arm("session.land.1");
    let crash_host = Host {
        fs: &REAL_FS,
        clock: &REAL_CLOCK,
        fp: &faults,
    };
    let error = Sessions::new(&fixture.home, &crash_host)
        .land(&lander.id)
        .expect_err("crash");
    assert_eq!(error.code, "os.failpoint_crash");
    claim(&fixture, &other.id, &["file.txt"]).expect("foreign claim in the window");

    let error = sessions.recover(&lander.id).expect_err("recover rechecks");
    assert_eq!(error.code, "session.lease_violation");
    assert_eq!(error.detail["foreign"], strings(&["file.txt"]));
    assert_eq!(landing_ref(&fixture, &lander), base, "no landing ref moved");
    assert_ne!(state(&fixture, &lander.id), SessionState::Landed);
}

#[test]
fn recover_gated_with_foreign_lease_demotes_to_active() {
    let fixture = Fixture::new("lease-recover-gate");
    setup_workspace(&fixture);
    let sessions = fixture.sessions();
    let gater = open(&fixture, "gater");
    let other = open(&fixture, "other");
    commit(&gater, &["file.txt"]);

    let faults = CrashAt::default();
    faults.arm("session.gate.1");
    let crash_host = Host {
        fs: &REAL_FS,
        clock: &REAL_CLOCK,
        fp: &faults,
    };
    let error = Sessions::new(&fixture.home, &crash_host)
        .gate(&gater.id)
        .expect_err("crash");
    assert_eq!(error.code, "os.failpoint_crash");
    claim(&fixture, &other.id, &["file.txt"]).expect("foreign claim");

    sessions.recover(&gater.id).expect("recover");
    assert_eq!(state(&fixture, &gater.id), SessionState::Active);
}

#[test]
fn gate_and_land_corrupt_registry_fail_closed_state_unchanged() {
    let fixture = Fixture::new("lease-corrupt");
    setup_workspace(&fixture);
    let sessions = fixture.sessions();
    let record = open(&fixture, "s");
    let repo_id = record.repos[0].repo_id.clone();
    commit(&record, &["file.txt"]);
    fs::create_dir_all(fixture.leases_dir()).expect("dir");

    fs::write(fixture.registry(&repo_id), b"[]").expect("corrupt");
    let error = sessions.gate(&record.id).expect_err("corrupt at gate");
    assert_eq!(
        (error.code.as_str(), error.exit),
        ("lease.registry_corrupt", 4)
    );
    assert_eq!(state(&fixture, &record.id), SessionState::Active);
    let error = claim(&fixture, &record.id, &["x.rs"]).expect_err("corrupt at claim");
    assert_eq!(error.code, "lease.registry_corrupt");
    let error = fixture
        .sessions()
        .leases(&LeaseFilter::default())
        .expect_err("corrupt at ls");
    assert_eq!(error.code, "lease.registry_corrupt");

    fs::remove_file(fixture.registry(&repo_id)).expect("remove");
    sessions.gate(&record.id).expect("gate");
    let base = landing_ref(&fixture, &record);
    fs::write(fixture.registry(&repo_id), b"{\"schema\":1}").expect("corrupt");
    let error = sessions.land(&record.id).expect_err("corrupt at land");
    assert_eq!(
        (error.code.as_str(), error.exit),
        ("lease.registry_corrupt", 4)
    );
    assert_eq!(state(&fixture, &record.id), SessionState::Gated);
    assert_eq!(landing_ref(&fixture, &record), base);
    assert_eq!(
        fs::read(fixture.registry(&repo_id)).expect("registry"),
        b"{\"schema\":1}",
        "never auto-reset"
    );
}

#[test]
fn namespace_roundtrip_default_omitted_legacy_parses_fork_inherits_without_leases() {
    let fixture = Fixture::new("lease-namespace");
    setup_workspace(&fixture);
    let sessions = fixture.sessions();
    let plain = create(&fixture, "plain", "default");
    let named = create(&fixture, "named", "swarm-7");
    assert!(plain.namespace.is_default());
    assert_eq!(named.namespace.as_str(), "swarm-7");

    let files = fixture.files();
    let plain_toml =
        fs::read_to_string(files.record_path(&SessionId::parse(plain.id.clone()).expect("id")))
            .expect("toml");
    assert!(
        !plain_toml.lines().any(|line| line.starts_with("namespace")),
        "default is omitted"
    );
    let named_toml =
        fs::read_to_string(files.record_path(&SessionId::parse(named.id.clone()).expect("id")))
            .expect("toml");
    assert!(named_toml.contains("namespace = \"swarm-7\""));
    assert_eq!(sessions.load(&named.id).expect("load"), named);

    let summary = sessions
        .list()
        .expect("list")
        .into_iter()
        .find(|summary| summary.id == named.id)
        .expect("summary");
    assert_eq!(summary.namespace.as_str(), "swarm-7");

    let error = SessionNamespace::parse("Swarm").expect_err("grammar");
    assert_eq!(
        (error.code.as_str(), error.exit),
        ("session.bad_namespace", 1)
    );

    claim(&fixture, &named.id, &["a/**"]).expect("claim");
    let child = sessions
        .fork(
            &named.id,
            ForkRequest {
                slug: "child".to_string(),
                from_snapshot: None,
                open: false,
            },
        )
        .expect("fork");
    assert_eq!(child.namespace.as_str(), "swarm-7");
    assert!(
        held(&fixture, &child.id).is_empty(),
        "fork never copies leases"
    );
    assert_eq!(held(&fixture, &named.id), strings(&["a/**"]));
}

#[test]
fn fork_child_sees_parent_leases_as_foreign_until_parent_releases() {
    let fixture = Fixture::new("lease-fork");
    setup_workspace(&fixture);
    let sessions = fixture.sessions();
    let parent = open(&fixture, "parent");
    claim(&fixture, &parent.id, &["owned/**"]).expect("claim");
    commit(&parent, &["owned/p.rs"]);
    let child = sessions
        .fork(
            &parent.id,
            ForkRequest {
                slug: "child".to_string(),
                from_snapshot: None,
                open: true,
            },
        )
        .expect("fork");
    commit(&child, &["child.md"]);

    let error = sessions
        .gate(&child.id)
        .expect_err("inherited diff is foreign");
    assert_eq!(error.code, "session.lease_violation");
    assert_eq!(error.detail["foreign"], strings(&["owned/p.rs"]));
    assert_eq!(state(&fixture, &child.id), SessionState::Active);

    sessions
        .lease_release(&parent.id, None, &[])
        .expect("parent releases");
    sessions.gate(&child.id).expect("gate once parent released");
}

fn crash_host(faults: &CrashAt) -> Host<'_> {
    Host {
        fs: &REAL_FS,
        clock: &REAL_CLOCK,
        fp: faults,
    }
}

fn diverge_main(fixture: &Fixture, record: &SessionRecord) {
    let repo_id = RepoId::parse(record.repos[0].repo_id.clone()).expect("repo");
    let bare = Git::new(&fixture.home, &fixture.host).bare_path(&repo_id);
    let bare = bare.to_str().unwrap();
    let tmp = fixture.dir.join(format!("diverge-{}", record.slug));
    git_ok(
        &fixture.dir,
        &[
            "--git-dir",
            bare,
            "worktree",
            "add",
            tmp.to_str().unwrap(),
            "-b",
            &format!("other-{}", record.slug),
            &record.repos[0].base_commit,
        ],
    );
    fs::write(tmp.join("other.txt"), "diverged\n").expect("write");
    git_ok(&tmp, &["add", "."]);
    git_ok(&tmp, &["commit", "-m", "diverge"]);
    let divergent = git_ok(&tmp, &["rev-parse", "HEAD"]);
    git_ok(
        &fixture.dir,
        &[
            "--git-dir",
            bare,
            "worktree",
            "remove",
            "--force",
            tmp.to_str().unwrap(),
        ],
    );
    git_ok(
        &fixture.dir,
        &[
            "--git-dir",
            bare,
            "update-ref",
            "refs/heads/main",
            &divergent,
            &record.repos[0].base_commit,
        ],
    );
}

#[test]
fn land_intent_blocks_overlapping_claim_at_intent_1_crash_then_recover_lands() {
    let fixture = Fixture::new("intent-crash");
    setup_workspace(&fixture);
    let holder = create(&fixture, "holder", "default");
    claim(&fixture, &holder.id, &["elsewhere/**"]).expect("registry exists");
    let lander = open(&fixture, "lander");
    commit(&lander, &["src/x.rs"]);
    fixture.sessions().gate(&lander.id).expect("gate");
    let before = landing_ref(&fixture, &lander);
    let faults = CrashAt::default();
    faults.arm("session.land.intent.1");
    let host = crash_host(&faults);
    let crashing = Sessions::new(&fixture.home, &host);
    let error = crashing.land(&lander.id).expect_err("intent crash");
    assert_eq!(error.code, "os.failpoint_crash");
    let error = claim(&fixture, &holder.id, &["src/**"]).expect_err("intent blocks");
    assert_eq!(error.code, "lease.landing_in_flight");
    crashing.recover(&lander.id).expect("recover");
    assert_eq!(state(&fixture, &lander.id), SessionState::Landed);
    assert_ne!(landing_ref(&fixture, &lander), before);
}

#[test]
fn first_claim_refused_while_legacy_land_in_flight() {
    let fixture = Fixture::new("intent-legacy");
    setup_workspace(&fixture);
    let lander = open(&fixture, "lander");
    commit(&lander, &["src/x.rs"]);
    fixture.sessions().gate(&lander.id).expect("gate");
    assert!(!fixture.leases_dir().exists());
    let faults = CrashAt::default();
    faults.arm("session.land.intent.1");
    let host = crash_host(&faults);
    let crashing = Sessions::new(&fixture.home, &host);
    let error = crashing
        .land(&lander.id)
        .expect_err("crash before registry");
    assert_eq!(error.code, "os.failpoint_crash");
    let claimer = create(&fixture, "claimer", "default");
    let error = claim(&fixture, &claimer.id, &["src/x.rs"]).expect_err("all intent");
    assert_eq!(error.code, "lease.landing_in_flight");
    assert!(held(&fixture, &claimer.id).is_empty());
    let repo_id = lander.repos[0].repo_id.clone();
    let text = fs::read_to_string(fixture.registry(&repo_id)).expect("registry");
    assert!(
        text.contains("\"all\":true") || text.contains("\"all\": true"),
        "{text}"
    );
}

#[test]
fn stale_intent_after_failed_land_reaped_by_next_claim() {
    let fixture = Fixture::new("intent-stale");
    setup_workspace(&fixture);
    let holder = create(&fixture, "holder", "default");
    claim(&fixture, &holder.id, &["elsewhere/**"]).expect("registry");
    let lander = open(&fixture, "lander");
    commit(&lander, &["file.txt"]);
    fixture.sessions().gate(&lander.id).expect("gate");
    diverge_main(&fixture, &lander);
    let error = fixture.sessions().land(&lander.id).expect_err("not ff");
    assert_eq!(error.code, "land.not_fast_forward");
    assert!(
        fixture
            .files()
            .read_pending(&SessionId::parse(lander.id.clone()).unwrap())
            .unwrap()
            .is_none()
    );
    claim(&fixture, &holder.id, &["file.txt"]).expect("stale intent reaped");
    assert!(held(&fixture, &holder.id).contains(&"file.txt".to_string()));
}

#[test]
fn intent_over_total_byte_cap_becomes_all() {
    let fixture = Fixture::new("intent-cap");
    setup_workspace(&fixture);
    let holder = create(&fixture, "holder", "default");
    claim(&fixture, &holder.id, &["elsewhere/**"]).expect("registry");
    let lander = open(&fixture, "wide");
    let worktree = Path::new(&lander.repos[0].worktree);
    for index in 0..1200 {
        let name = format!("{:0>240}", index);
        fs::write(worktree.join(&name), "x").expect("file");
    }
    git_ok(worktree, &["add", "-A"]);
    git_ok(worktree, &["commit", "-m", "wide"]);
    fixture.sessions().gate(&lander.id).expect("gate");
    let faults = CrashAt::default();
    faults.arm("session.land.intent.1");
    let host = crash_host(&faults);
    let crashing = Sessions::new(&fixture.home, &host);
    let error = crashing.land(&lander.id).expect_err("crash after intent");
    assert_eq!(error.code, "os.failpoint_crash");
    let text = fs::read_to_string(fixture.registry(&lander.repos[0].repo_id)).expect("registry");
    assert!(
        text.contains("\"all\":true") || text.contains("\"all\": true"),
        "{text}"
    );
}

#[test]
fn registry_schema1_bytes_identical_when_queue_empty_schema1_with_queue_corrupt_schema2_roundtrip()
{
    let fixture = Fixture::new("registry-schema");
    setup_workspace(&fixture);
    let holder = create(&fixture, "holder", "default");
    claim(&fixture, &holder.id, &["src/**"]).expect("claim");
    let repo_id = holder.repos[0].repo_id.clone();
    let schema1 = fs::read(fixture.registry(&repo_id)).expect("schema 1");
    let value: Value = serde_json::from_slice(&schema1).unwrap();
    assert_eq!(value["schema"], 1);
    assert!(value.get("queue").is_none());
    assert!(value.get("landing").is_none());
    let queued_session = open(&fixture, "queued");
    commit(&queued_session, &["file.txt"]);
    fixture.sessions().gate(&queued_session.id).expect("gate");
    fixture
        .sessions()
        .queue_enter(&queued_session.id)
        .expect("enter");
    let queued = fs::read(fixture.registry(&repo_id)).unwrap();
    let value: Value = serde_json::from_slice(&queued).unwrap();
    assert_eq!(value["schema"], 2);
    assert!(value["queue"].as_array().unwrap().len() == 1);
    let views = fixture
        .sessions()
        .queue_ls(&xqua_session::QueueFilter {
            repo_id: Some(repo_id.clone()),
            ..xqua_session::QueueFilter::default()
        })
        .unwrap();
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].entry.phase.as_str(), "waiting");
    fixture.sessions().queue_leave(&queued_session.id).unwrap();
    let restored = fs::read(fixture.registry(&repo_id)).unwrap();
    let value: Value = serde_json::from_slice(&restored).unwrap();
    assert_eq!(value["schema"], 1);
    assert!(value.get("queue").is_none());
    let mut corrupt = value.clone();
    corrupt["queue"] = Value::Array(vec![]);
    fs::write(
        fixture.registry(&repo_id),
        serde_json::to_vec(&corrupt).unwrap(),
    )
    .unwrap();
    let error = fixture
        .sessions()
        .queue_ls(&xqua_session::QueueFilter::default())
        .unwrap_err();
    assert_eq!(error.code, "lease.registry_corrupt");
}

#[test]
fn registry_empty_schema2_and_bad_eject_reason_are_corrupt() {
    let fixture = Fixture::new("registry-corrupt");
    setup_workspace(&fixture);
    let holder = create(&fixture, "holder", "default");
    let repo_id = holder.repos[0].repo_id.clone();
    fs::create_dir_all(fixture.leases_dir()).unwrap();
    let empty = serde_json::json!({
        "schema": 2,
        "repo_id": repo_id,
        "epoch": 0,
        "leases": [],
        "queue": [],
        "landing": []
    });
    fs::write(
        fixture.registry(&repo_id),
        serde_json::to_vec(&empty).unwrap(),
    )
    .unwrap();
    let error = fixture
        .sessions()
        .queue_ls(&xqua_session::QueueFilter::default())
        .unwrap_err();
    assert_eq!(error.code, "lease.registry_corrupt");
    let bad = serde_json::json!({
        "schema": 2,
        "repo_id": repo_id,
        "epoch": 1,
        "leases": [],
        "queue": [{
            "session_id": holder.id,
            "slug": holder.slug,
            "namespace": "default",
            "pin": "main",
            "seq": 1,
            "phase": "ejected",
            "reason": "Nope"
        }],
        "landing": []
    });
    fs::write(
        fixture.registry(&repo_id),
        serde_json::to_vec(&bad).unwrap(),
    )
    .unwrap();
    let error = fixture
        .sessions()
        .queue_ls(&xqua_session::QueueFilter::default())
        .unwrap_err();
    assert_eq!(error.code, "lease.registry_corrupt");
}
