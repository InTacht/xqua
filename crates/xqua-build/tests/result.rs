//! Result states: a nonzero finished result replays, a cancelled result never
//! does.

use std::{collections::BTreeMap, fs, path::PathBuf, thread, time::Duration};

use xqua_build::{
    ActionSpec, Budget, CancelToken, Outcome, ProcessOutcome, RelPath, RunRequest, Scheduler, Sink,
    Stream, default_env, resolve_tool,
};
use xqua_home::{Home, MapEnv};
use xqua_os::Host;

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
}

struct NullSink;

impl Sink for NullSink {
    fn data(&mut self, _stream: Stream, _bytes: &[u8]) {}
}

fn spec(argv: &[&str]) -> ActionSpec {
    let env = default_env(&BTreeMap::new());
    let path = env.get("PATH").cloned().unwrap_or_default();
    let tool = resolve_tool(argv[0], &path).expect("tool resolves");
    ActionSpec {
        tool,
        argv: argv.iter().map(|arg| arg.to_string()).collect(),
        cwd: RelPath::parse(".").unwrap(),
        inputs: BTreeMap::new(),
        env,
        host: "test-host".to_string(),
        target: "test-target".to_string(),
        outputs: Vec::new(),
    }
}

fn budget() -> Budget {
    Budget {
        cpu: 4,
        mem_bytes: 8 * 1024 * 1024 * 1024,
        mem_per_job: 2 * 1024 * 1024 * 1024,
        output_bytes: 64 * 1024 * 1024,
    }
}

#[test]
fn test_output_truncation_records_marker() {
    let fixture = Fixture::new("truncate");
    let host = Host::real();
    let scheduler = Scheduler::new(
        &fixture.home,
        &host,
        Budget {
            cpu: 2,
            mem_bytes: 4 * 1024 * 1024 * 1024,
            mem_per_job: 1024 * 1024 * 1024,
            output_bytes: 1024,
        },
    );
    let action = spec(&["sh", "-c", "head -c 4096 /dev/zero"]);
    let outcome = scheduler
        .execute(RunRequest {
            spec: action,
            workdir: fixture.dir.clone(),
            session: "s".to_string(),
            checkout: "c".to_string(),
            no_cache: false,
            cancel: None,
            slot_wait: xqua_build::SlotWait::Deadline,
            base_env: Default::default(),
            scratch: None,
            inherit: Vec::new(),
            sandbox: None,
            sink: Box::new(NullSink),
            read_patch: xqua_os::ReadPatchMode::Auto,
            read_patch_allowed_ro: Vec::new(),
            read_patch_root: None,
            crate_reads: None,
            staged_snapshots: None,
            looks: None,
        })
        .expect("run");
    let record = outcome.record();
    assert!(
        record.stdout_truncated,
        "the truncation marker was not recorded"
    );
    let cas = xqua_cas::Cas::new(&fixture.home, &host);
    let key = xqua_cas::BlobKey::parse(record.stdout_blob.clone()).expect("blob key");
    let blob = cas.get_blob(&key).expect("stdout blob");
    assert_eq!(blob.len(), 1024, "the stored blob exceeded the ceiling");
}

#[test]
fn test_action_result_nonzero_replays() {
    let fixture = Fixture::new("nonzero");
    let host = Host::real();
    let scheduler = Scheduler::new(&fixture.home, &host, budget());
    let action = spec(&["sh", "-c", "echo out; exit 3"]);
    let first = scheduler
        .execute(RunRequest {
            spec: action.clone(),
            workdir: fixture.dir.clone(),
            session: "s".to_string(),
            checkout: "c".to_string(),
            no_cache: false,
            cancel: None,
            slot_wait: xqua_build::SlotWait::Deadline,
            base_env: Default::default(),
            scratch: None,
            inherit: Vec::new(),
            sandbox: None,
            sink: Box::new(NullSink),
            read_patch: xqua_os::ReadPatchMode::Auto,
            read_patch_allowed_ro: Vec::new(),
            read_patch_root: None,
            crate_reads: None,
            staged_snapshots: None,
            looks: None,
        })
        .expect("first run");
    match &first {
        Outcome::Executed(record) => {
            assert_eq!(record.outcome, ProcessOutcome::Exited { exit: 3 })
        }
        Outcome::Replayed(_) | Outcome::RemoteReplayed { .. } => {
            panic!("the first run must execute")
        }
    }
    let second = scheduler
        .execute(RunRequest {
            spec: action,
            workdir: fixture.dir.clone(),
            session: "s".to_string(),
            checkout: "c".to_string(),
            no_cache: false,
            cancel: None,
            slot_wait: xqua_build::SlotWait::Deadline,
            base_env: Default::default(),
            scratch: None,
            inherit: Vec::new(),
            sandbox: None,
            sink: Box::new(NullSink),
            read_patch: xqua_os::ReadPatchMode::Auto,
            read_patch_allowed_ro: Vec::new(),
            read_patch_root: None,
            crate_reads: None,
            staged_snapshots: None,
            looks: None,
        })
        .expect("second run");
    match second {
        Outcome::Replayed(record) | Outcome::RemoteReplayed { record, .. } => {
            assert_eq!(record.outcome, ProcessOutcome::Exited { exit: 3 })
        }
        Outcome::Executed(_) => panic!("a nonzero finished result must replay"),
    }
}

#[test]
fn test_action_result_cancelled_not_replayed() {
    let fixture = Fixture::new("cancelled");
    let counter = fixture.dir.join("counter.txt");
    let action = spec(&["sh", "-c", "echo start >> counter.txt; sleep 5"]);
    let host = Host::real();
    let scheduler = Scheduler::new(&fixture.home, &host, budget());

    let wait_for_lines = |path: PathBuf, want: usize, canceller: CancelToken| {
        thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while std::time::Instant::now() < deadline {
                let count = fs::read_to_string(&path)
                    .map(|s| s.lines().count())
                    .unwrap_or(0);
                if count >= want {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
            canceller.cancel();
        })
    };

    let token = CancelToken::new();
    let handle = wait_for_lines(counter.clone(), 1, token.clone());
    let first = scheduler
        .execute(RunRequest {
            spec: action.clone(),
            workdir: fixture.dir.clone(),
            session: "s".to_string(),
            checkout: "c".to_string(),
            no_cache: false,
            cancel: Some(token),
            slot_wait: xqua_build::SlotWait::Deadline,
            base_env: Default::default(),
            scratch: None,
            inherit: Vec::new(),
            sandbox: None,
            sink: Box::new(NullSink),
            read_patch: xqua_os::ReadPatchMode::Auto,
            read_patch_allowed_ro: Vec::new(),
            read_patch_root: None,
            crate_reads: None,
            staged_snapshots: None,
            looks: None,
        })
        .expect("first run");
    handle.join().expect("canceller");
    match first {
        Outcome::Executed(record) => assert_eq!(
            record.outcome,
            ProcessOutcome::Cancelled,
            "a cancelled run is recorded as cancelled"
        ),
        Outcome::Replayed(_) | Outcome::RemoteReplayed { .. } => {
            panic!("the first run must execute")
        }
    }

    let token = CancelToken::new();
    let handle = wait_for_lines(counter.clone(), 2, token.clone());
    let second = scheduler
        .execute(RunRequest {
            spec: action,
            workdir: fixture.dir.clone(),
            session: "s".to_string(),
            checkout: "c".to_string(),
            no_cache: false,
            cancel: Some(token),
            slot_wait: xqua_build::SlotWait::Deadline,
            base_env: Default::default(),
            scratch: None,
            inherit: Vec::new(),
            sandbox: None,
            sink: Box::new(NullSink),
            read_patch: xqua_os::ReadPatchMode::Auto,
            read_patch_allowed_ro: Vec::new(),
            read_patch_root: None,
            crate_reads: None,
            staged_snapshots: None,
            looks: None,
        })
        .expect("second run");
    handle.join().expect("canceller");
    match second {
        Outcome::Executed(record) => assert_eq!(
            record.outcome,
            ProcessOutcome::Cancelled,
            "the second run executes instead of replaying a cancelled result"
        ),
        Outcome::Replayed(_) | Outcome::RemoteReplayed { .. } => {
            panic!("a cancelled result must never replay")
        }
    }
    let lines = fs::read_to_string(&counter).expect("counter");
    assert_eq!(
        lines.lines().count(),
        2,
        "both executions ran; the cancelled result was not a cache hit"
    );
}
