//! Evidence chain, event log, receipt log, and v1->v2 migration tests.

use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use serde_json::{Value, json};
use xqua_cas::{
    Journal, canonical_json,
    hash::evidence_id,
    journal::{Draft, Kind, Tail},
};
use xqua_home::{HOME_VERSION, Home, MapEnv};
use xqua_os::{
    Clock, FileMode, Fs, Host, LockMode, RealClock, RealFs, WalFs, WriteAhead, atomic_write,
    lock_with, try_lock_with,
};
use xqua_os_sim::{SIM_HOME, SimClock, SimFaults, SimFs};
use xqua_record::{
    Actor, Approval, ApprovalSignature, CarriedGate, CommandSpec, EventLog, Evidence, EvidenceBody,
    EvidenceLog, Gate, GateExpectation, JOURNAL_POISON, JournalUpgrade, KeyId, KeyStore,
    LegacyGate, Receipts, RepoSubject, Subject, TrustedPublicKey, VerificationSummary,
    VerifiedApprovals, legacy_after_base, verify_approval_signature,
};

/// The settings that [`declared_proof`] satisfies, with every reuse forbidden.
const LEGACY: LegacyGate<'static> = LegacyGate {
    sandbox: "auto",
    network: false,
    read_patch_required: false,
    replays: false,
    confined_replays: false,
    quarantined: false,
};

fn declared_proof() -> VerificationSummary {
    VerificationSummary {
        assumptions: vec!["sandbox:auto".to_string(), "network:false".to_string()],
        ..VerificationSummary::default()
    }
}

struct Fixture {
    fs: SimFs,
    clock: SimClock,
    faults: SimFaults,
    home: Home,
}

fn fixture() -> Fixture {
    let fs = SimFs::new();
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let home = {
        let host = Host {
            fs: &fs,
            clock: &clock,
            fp: &faults,
        };
        let env = MapEnv::new().with_var("XQUA_HOME", SIM_HOME);
        let home = Home::resolve(&env, &host).expect("resolve");
        home.ensure_with(&host, None, Some(&JournalUpgrade))
            .expect("ensure");
        home
    };
    Fixture {
        fs,
        clock,
        faults,
        home,
    }
}

fn make_v1_home(fs: &SimFs, clock: &SimClock, faults: &SimFaults) -> Home {
    let host = Host {
        fs,
        clock,
        fp: faults,
    };
    let env = MapEnv::new().with_var("XQUA_HOME", SIM_HOME);
    let home = Home::resolve(&env, &host).expect("resolve");
    for dir in ["events", "evidence/records", "cas/tmp", "run", "journal"] {
        fs.create_dir_all(&home.path(dir)).expect("dir");
    }
    atomic_write(
        fs,
        &home.cas_tmp(),
        &home.path("version"),
        b"1\n",
        FileMode::Private,
    )
    .expect("v1 version");
    home
}

fn write_legacy_event(fs: &dyn Fs, home: &Home, seq: u64, kind: &str) {
    let line = json!({
        "v": 1,
        "seq": seq,
        "ts": seq * 100,
        "kind": kind,
        "actor": actor("legacy"),
        "subject": subject("legacy"),
        "data": {},
    });
    let mut bytes = canonical_json(&line).expect("json");
    bytes.push(b'\n');
    atomic_write(
        fs,
        &home.cas_tmp(),
        &home.path(format!("events/{seq:020}.ndjson")),
        &bytes,
        FileMode::Private,
    )
    .expect("write legacy event");
}

fn write_legacy_evidence(
    fs: &dyn Fs,
    home: &Home,
    seq: u64,
    prev: &str,
    ev_body: EvidenceBody,
) -> String {
    let body_bytes = canonical_json(&ev_body).expect("canonical");
    let id = evidence_id(&body_bytes);
    let stored = json!({
        "id": id,
        "seq": seq,
        "prev": prev,
        "v": ev_body.v,
        "kind": ev_body.kind,
        "actor": ev_body.actor,
        "subject": ev_body.subject,
        "command": ev_body.command,
        "inputs": ev_body.inputs,
        "outputs": ev_body.outputs,
        "exit": ev_body.exit,
        "started_at": ev_body.started_at,
        "ended_at": ev_body.ended_at,
        "body": ev_body.body,
    });
    atomic_write(
        fs,
        &home.cas_tmp(),
        &home.path(format!("evidence/records/{id}.json")),
        &canonical_json(&stored).expect("stored"),
        FileMode::ReadOnly,
    )
    .expect("write legacy record");
    fs.append(
        &home.path("evidence/log.ndjson"),
        format!("{seq} {prev} {id}\n").as_bytes(),
    )
    .expect("append legacy log");
    atomic_write(
        fs,
        &home.cas_tmp(),
        &home.path("evidence/head"),
        &canonical_json(&json!({"seq": seq, "id": id})).expect("head"),
        FileMode::Private,
    )
    .expect("write legacy head");
    id
}

fn actor(session: &str) -> Actor {
    Actor {
        user: "user".to_string(),
        session: session.to_string(),
        role: "builder".to_string(),
        tool: "xqua".to_string(),
    }
}

fn subject(session: &str) -> Subject {
    Subject {
        session: session.to_string(),
        repos: Vec::new(),
    }
}

fn body(kind: &str, session: &str) -> EvidenceBody {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let started_at = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    EvidenceBody {
        v: 1,
        kind: kind.to_string(),
        actor: actor(session),
        subject: subject(session),
        command: CommandSpec {
            tool: "xqua".to_string(),
            argv: vec!["xqua".to_string()],
            cwd: "/".to_string(),
        },
        inputs: json!({}),
        outputs: json!({}),
        exit: 0,
        started_at,
        ended_at: started_at + 1,
        body: json!({}),
        proof: None,
    }
}

fn gate_body(session: &str, gate: &str) -> EvidenceBody {
    let mut record = body("gate", session);
    record.body = json!({"gate": gate});
    record
}

fn real_scratch(tag: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    let dir = base.join("xqua-record-tests").join(format!(
        "{}-{}-{}",
        tag,
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    restore_perms_and_remove(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    std::fs::canonicalize(&dir).expect("canonical scratch")
}

fn restore_perms_and_remove(dir: &Path) {
    #[cfg(unix)]
    if dir.exists() {
        use std::os::unix::fs::PermissionsExt;
        for rel in [
            ".xqua/events",
            ".xqua/evidence/records",
            "events",
            "evidence/records",
        ] {
            let p = dir.join(rel);
            if p.exists() {
                let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755));
            }
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}

trait AmbiguousIfDeserialize<Marker> {
    fn marker() {}
}

impl<T: ?Sized> AmbiguousIfDeserialize<()> for T {}

impl<T: for<'de> serde::Deserialize<'de>> AmbiguousIfDeserialize<u8> for T {}

#[test]
fn test_evidence_no_deserialize() {
    let _ = <Approval as AmbiguousIfDeserialize<_>>::marker;
    let _ = <VerifiedApprovals as AmbiguousIfDeserialize<_>>::marker;
}

#[test]
fn test_evidence_seq_after_crash() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EvidenceLog::new(&f.home, &host);
    let first = log.append(body("action", "s")).expect("first");
    assert_eq!(first.seq, 1);

    let next = f.faults.count("record.evidence.5") + 1;
    f.faults.crash_on("record.evidence.5", next);
    assert!(
        log.append(body("action", "s")).is_err(),
        "crash between commit and index line"
    );

    let third = log.append(body("action", "s")).expect("third");
    assert_eq!(third.seq, 3, "the crashed sequence must not be reused");
    let report = log.verify().expect("verify");
    assert_eq!(report.orphans.len(), 0);
    assert_eq!(report.checked, 3);
}

#[test]
fn test_dev_batch_dedup_still_appends_receipt_and_events() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EvidenceLog::new(&f.home, &host);
    let record = body("action", "s");
    let receipt = json!({"v": 1, "engine": "native"});
    let events = vec![
        (
            "build.completed".to_string(),
            actor("s"),
            subject("s"),
            json!({"executed": 0}),
        ),
        (
            "run.notes".to_string(),
            actor("s"),
            subject("s"),
            json!({"note": "warm"}),
        ),
    ];
    let first = log
        .append_dev_batch(
            "build/receipts/dup.json",
            &receipt,
            events.clone(),
            Some(record.clone()),
        )
        .expect("first batch")
        .expect("evidence");
    let again = log
        .append_dev_batch(
            "build/receipts/dup-again.json",
            &receipt,
            events,
            Some(record),
        )
        .expect("dedup batch")
        .expect("existing evidence");
    assert_eq!(again.id, first.id);
    assert_eq!(again.seq, first.seq);
    assert_eq!(log.records().expect("records").len(), 1);
    let evidence_frames = Journal::new(&f.home, &host)
        .read(None, &|kind| kind == Kind::Evidence)
        .expect("evidence frames")
        .frames
        .iter()
        .filter(|frame| frame.kind == Kind::Evidence)
        .count();
    assert_eq!(evidence_frames, 1, "a colliding body must not append again");
    let kinds: Vec<String> = EventLog::new(&f.home, &host)
        .read_from(None)
        .expect("events")
        .into_iter()
        .map(|event| event.kind)
        .collect();
    assert_eq!(
        kinds,
        [
            "build.completed",
            "run.notes",
            "build.completed",
            "run.notes"
        ]
    );
    let receipts = Receipts::new(&f.home, &host);
    for name in ["build/receipts/dup.json", "build/receipts/dup-again.json"] {
        assert_eq!(
            receipts.read(&f.home.path(name)).expect(name),
            receipt,
            "{name}"
        );
    }
    log.verify().expect("chain still verifies");
}

#[test]
fn test_evidence_duplicate_append_is_idempotent() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EvidenceLog::new(&f.home, &host);
    let first_body = body("action", "s");
    let first = log.append(first_body.clone()).expect("first");
    let again = log.append(first_body).expect("duplicate");
    assert_eq!(again.id, first.id);
    assert_eq!(again.seq, first.seq);
    assert_eq!(again.prev, first.prev);
    let records = log.records().expect("records");
    assert_eq!(records.len(), 1, "one id has one collapsed record");
    let report = log.verify().expect("verify");
    assert_eq!(report.checked, 1);
}

#[test]
fn test_evidence_tamper_detection() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EvidenceLog::new(&f.home, &host);
    log.append(body("action", "s")).expect("append");
    let seg = f.home.path("journal/s000001.jnl");
    let mut bytes = f.fs.read(&seg).expect("read");
    let last = bytes.len() - 1;
    bytes[last] ^= 0x55;
    {
        let mut writer = f.fs.create_writer(&seg, FileMode::Private).expect("open");
        writer.write_all(&bytes).expect("write");
    }
    let error = log.verify().expect_err("tamper must fail closed");
    assert_eq!(error.code, "journal.corrupt");
}

#[test]
fn test_evidence_chain_gap_legacy() {
    let fs = SimFs::new();
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let home = make_v1_home(&fs, &clock, &faults);
    let host = Host {
        fs: &fs,
        clock: &clock,
        fp: &faults,
    };
    let id1 = write_legacy_evidence(&fs, &home, 1, "0", body("action", "s"));
    let _id2 = write_legacy_evidence(&fs, &home, 2, &id1, body("action", "s"));
    home.ensure_with(&host, None, Some(&JournalUpgrade))
        .expect("migrate");

    let log_path = home.path("evidence/log.ndjson");
    let text = String::from_utf8(fs.read(&log_path).expect("read")).expect("utf8");
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let mut parts: Vec<&str> = lines[1].split_whitespace().collect();
    parts[1] = "deadbeef";
    lines[1] = parts.join(" ");
    {
        let mut writer = fs
            .create_writer(&log_path, FileMode::Private)
            .expect("open");
        writer
            .write_all(format!("{}\n", lines.join("\n")).as_bytes())
            .expect("write");
    }
    let log = EvidenceLog::new(&home, &host);
    let error = log.verify().expect_err("gap must break the chain");
    assert_eq!(error.code, "record.chain_break");
}

#[test]
fn test_evidence_orphan_approval_not_counted() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EvidenceLog::new(&f.home, &host);
    let author = actor("me");
    let approved = subject("me");

    // Write an approval-shaped legacy file that never entered the chain.
    let mut orphan = gate_body("other", "check");
    orphan.subject = approved.clone();
    let canonical = canonical_json(&orphan).expect("canonical");
    let id = evidence_id(&canonical);
    let stored = json!({
        "id": id,
        "seq": 99,
        "prev": "0",
        "v": orphan.v,
        "kind": orphan.kind,
        "actor": orphan.actor,
        "subject": orphan.subject,
        "command": orphan.command,
        "inputs": orphan.inputs,
        "outputs": orphan.outputs,
        "exit": orphan.exit,
        "started_at": orphan.started_at,
        "ended_at": orphan.ended_at,
        "body": orphan.body,
    });
    let orphan_path = f.home.path(format!("evidence/records/{id}.json"));
    f.fs.write_new(
        &orphan_path,
        &canonical_json(&stored).expect("canonical"),
        FileMode::ReadOnly,
    )
    .expect("orphan");

    let report = log.verify().expect("verify");
    assert!(
        report.orphans.contains(&id),
        "orphan must be reported: {report:?}"
    );
    let error = log
        .verify_approvals(&author, &approved, &["check".to_string()])
        .expect_err("an orphan approval must not count");
    assert_eq!(error.code, "record.approval_missing");

    // A chain-present approval from another session does count.
    let mut gate = gate_body("other", "check");
    gate.subject = approved.clone();
    log.append(gate).expect("append gate");
    let verified = log
        .verify_approvals(&author, &approved, &["check".to_string()])
        .expect("verified");
    assert_eq!(verified.count(), 1);
}

#[test]
fn test_evidence_concurrent_appends() {
    let dir = real_scratch("evidence-concurrent");
    let root = dir.join(".xqua");
    let env = MapEnv::new().with_var("XQUA_HOME", root.to_string_lossy().into_owned());
    let host = Host::real();
    let home = Home::resolve(&env, &host).expect("resolve");
    home.ensure_with(&host, None, Some(&JournalUpgrade))
        .expect("ensure");
    let seqs: Vec<u64> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..4 {
            let home_ref = &home;
            handles.push(scope.spawn(move || {
                let host = Host::real();
                let log = EvidenceLog::new(home_ref, &host);
                log.append(body("action", "s")).expect("append").seq
            }));
        }
        handles
            .into_iter()
            .map(|handle| handle.join().expect("join"))
            .collect()
    });
    let mut sorted = seqs.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, vec![1, 2, 3, 4], "sequences must be unique");
    let host = Host::real();
    let log = EvidenceLog::new(&home, &host);
    let report = log.verify().expect("verify");
    assert_eq!(report.checked, 4);
    restore_perms_and_remove(&dir);
}

#[test]
fn test_self_approval_refused() {
    let gate = Gate {
        id: "check".to_string(),
        actor: actor("same"),
        subject: subject("same"),
    };
    assert!(
        Approval::new(&gate, "same").is_err(),
        "self approval refused"
    );
    assert!(Approval::new(&gate, "other").is_ok());
}

#[test]
fn test_events_partial_line_and_continuity() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EventLog::new(&f.home, &host);
    let first = log
        .append("store.add.requested", actor("s"), subject("s"), json!({}))
        .expect("first");
    assert_eq!(first, 1);
    // Append a torn tail frame above the floor in the journal segment.
    let seg = f.home.path("journal/s000001.jnl");
    f.fs.append(&seg, b"\x00\x00\x00\x10torn-partial-frame")
        .expect("torn tail");
    assert_eq!(log.read_from(None).expect("read").len(), 1);
    let second = log
        .append("store.add.completed", actor("s"), subject("s"), json!({}))
        .expect("second");
    assert_eq!(second, 2, "torn tail must not consume a sequence");
    let all = log.read_from(None).expect("read all");
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].seq, 1);
    assert_eq!(all[1].seq, 2);
}

#[test]
fn test_events_replay_prefix() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EventLog::new(&f.home, &host);
    for kind in ["a", "b", "c"] {
        log.append(kind, actor("s"), subject("s"), json!({}))
            .expect("append");
    }
    let events = log.read_from(Some("v1:1")).expect("replay");
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].seq, 2);
    assert_eq!(events[1].seq, 3);
    assert!(log.read_from(Some("v1:3")).expect("after last").is_empty());
    assert!(log.read_from(Some("bad")).is_err());

    // Cursor-based incremental reader returns only newly appended events.
    let mut cursor = None;
    let first_batch = log.read_next(None, &mut cursor).expect("first read_next");
    assert_eq!(first_batch.len(), 3);
    assert!(cursor.is_some());
    assert!(
        log.read_next(Some("v1:3"), &mut cursor)
            .expect("empty")
            .is_empty()
    );
    log.append("d", actor("s"), subject("s"), json!({}))
        .expect("append d");
    let next_batch = log.read_next(Some("v1:3"), &mut cursor).expect("next");
    assert_eq!(next_batch.len(), 1);
    assert_eq!(next_batch[0].kind, "d");
    assert_eq!(next_batch[0].seq, 4);
}

#[test]
fn test_events_unknown_kind() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EventLog::new(&f.home, &host);
    log.append(
        "custom.unknown.kind",
        actor("s"),
        subject("s"),
        json!({"x": 1}),
    )
    .expect("append");
    let events = log.read_from(None).expect("read");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, "custom.unknown.kind");
    assert_eq!(events[0].data["x"], json!(1));
}

fn contended(fs: &RealFs, path: &Path, mode: LockMode) -> bool {
    let fs = *fs;
    let path = path.to_path_buf();
    std::thread::scope(|scope| {
        scope
            .spawn(move || try_lock_with(&fs, &path, mode).expect("try").is_none())
            .join()
            .expect("join")
    })
}

#[test]
fn test_evidence_then_events_chain_real_fs() {
    let dir = real_scratch("evidence-events-chain");
    let fs = RealFs;
    let clock = RealClock;
    let deadline = Some(clock.mono_ns() + 5_000_000_000);
    let evidence = dir.join("evidence/log.lock");
    let events = dir.join("events/log.lock");
    let evidence_lock =
        lock_with(&fs, &evidence, LockMode::Exclusive, deadline, &clock).expect("rank 80");
    let events_lock =
        lock_with(&fs, &events, LockMode::Exclusive, deadline, &clock).expect("rank 90");
    assert!(contended(&fs, &events, LockMode::Exclusive));
    drop(events_lock);
    drop(evidence_lock);
    let events_lock =
        lock_with(&fs, &events, LockMode::Exclusive, deadline, &clock).expect("rank 90");
    let error = lock_with(&fs, &evidence, LockMode::Exclusive, deadline, &clock)
        .err()
        .expect("descending ranks must be refused");
    assert_eq!(error.code, "lock.order");
    drop(events_lock);
    restore_perms_and_remove(&dir);
}

#[test]
fn test_evidence_and_events_concurrent_campaign() {
    let dir = real_scratch("evidence-events-concurrent");
    let root = dir.join(".xqua");
    let env = MapEnv::new().with_var("XQUA_HOME", root.to_string_lossy().into_owned());
    let host = Host::real();
    let home = Home::resolve(&env, &host).expect("resolve");
    home.ensure_with(&host, None, Some(&JournalUpgrade))
        .expect("ensure");
    let round = 4;
    let pairs: Vec<(u64, u64)> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..round {
            let home_ref = &home;
            handles.push(scope.spawn(move || {
                let host = Host::real();
                let evidence = EvidenceLog::new(home_ref, &host)
                    .append(body("action", "s"))
                    .expect("evidence")
                    .seq;
                let event = EventLog::new(home_ref, &host)
                    .append("store.add.completed", actor("s"), subject("s"), json!({}))
                    .expect("event");
                (evidence, event)
            }));
        }
        handles
            .into_iter()
            .map(|handle| handle.join().expect("join"))
            .collect()
    });
    let mut evidence_seqs: Vec<u64> = pairs.iter().map(|pair| pair.0).collect();
    let mut event_seqs: Vec<u64> = pairs.iter().map(|pair| pair.1).collect();
    evidence_seqs.sort_unstable();
    event_seqs.sort_unstable();
    assert_eq!(evidence_seqs, (1..=round).collect::<Vec<u64>>());
    assert_eq!(event_seqs, (1..=round).collect::<Vec<u64>>());
    let host = Host::real();
    let report = EvidenceLog::new(&home, &host).verify().expect("verify");
    assert_eq!(report.checked, round as usize);
    let events = EventLog::new(&home, &host).read_from(None).expect("read");
    assert_eq!(events.len(), round as usize);
    restore_perms_and_remove(&dir);
}

#[test]
fn test_events_every_mutation() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EventLog::new(&f.home, &host);
    let ops = ["store.add", "store.release", "store.gc"];
    for op in ops {
        log.append(
            &format!("{op}.requested"),
            actor("s"),
            subject("s"),
            json!({}),
        )
        .expect("requested");
        log.append(
            &format!("{op}.completed"),
            actor("s"),
            subject("s"),
            json!({}),
        )
        .expect("completed");
    }
    log.append(
        "session.land.requested",
        actor("s"),
        subject("s"),
        json!({}),
    )
    .expect("land requested");
    log.append(
        "session.land_partial",
        actor("s"),
        subject("s"),
        json!({"exit": 4}),
    )
    .expect("land partial");
    let events = log.read_from(None).expect("read");
    for op in ops {
        assert!(
            events.iter().any(|e| e.kind == format!("{op}.requested")),
            "{op}.requested missing"
        );
        assert!(
            events.iter().any(|e| e.kind == format!("{op}.completed")),
            "{op}.completed missing"
        );
    }
    assert!(events.iter().any(|e| e.kind == "session.land_partial"));
}

#[test]
fn test_records_rejects_tampered_legacy_body_and_broken_prev() {
    let fs = SimFs::new();
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let home = make_v1_home(&fs, &clock, &faults);
    let host = Host {
        fs: &fs,
        clock: &clock,
        fp: &faults,
    };
    let id1 = write_legacy_evidence(&fs, &home, 1, "0", body("action", "s"));
    let id2 = write_legacy_evidence(&fs, &home, 2, &id1, body("action", "s"));
    home.ensure_with(&host, None, Some(&JournalUpgrade))
        .expect("migrate");
    let log = EvidenceLog::new(&home, &host);

    // Tamper legacy record body.
    let p2 = home.path(format!("evidence/records/{id2}.json"));
    let orig = fs.read(&p2).expect("read");
    let mut v: serde_json::Value = serde_json::from_slice(&orig).expect("json");
    v["exit"] = json!(9);
    fs.create_writer(&p2, FileMode::Private)
        .expect("open")
        .write_all(&canonical_json(&v).expect("canon"))
        .expect("write");
    assert_eq!(
        log.records().expect_err("tampered").code,
        "record.chain_break"
    );

    // Restore valid body but break prev.
    v["exit"] = json!(0);
    v["prev"] = json!("deadbeef");
    fs.create_writer(&p2, FileMode::Private)
        .expect("open")
        .write_all(&canonical_json(&v).expect("canon"))
        .expect("write");
    assert_eq!(
        log.records().expect_err("broken prev").code,
        "record.chain_break"
    );
}

#[test]
fn superseded_gate_reports_a_pass_that_no_longer_matches() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EvidenceLog::new(&f.home, &host);
    let digest = "ab".repeat(32);
    let other = "cd".repeat(32);
    let current = carry_subject("c1", "t1");
    let superseded = |argv: &str, sub: &Subject| {
        log.superseded_gate(&[carry_expectation(argv, sub, None)])
            .expect("lookup")
            .map(str::to_string)
    };
    assert_eq!(superseded(&digest, &current), None, "the gate never ran");
    append_carry_gate(&log, &current, "t1", &other, 1);
    assert_eq!(superseded(&digest, &current), None, "the gate never passed");
    append_carry_gate(&log, &current, "t1", &other, 0);
    assert_eq!(superseded(&digest, &current).as_deref(), Some("check"));
    assert_eq!(superseded(&digest, &subject("other")), None);
    // One pass under the current settings is enough, in any position.
    append_carry_gate(&log, &current, "t1", &digest, 0);
    assert_eq!(superseded(&digest, &current), None);
    assert_eq!(superseded(&other, &current), None);
}

#[test]
fn test_events_drain_cas_pack_cut_notice() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let cas = xqua_cas::Cas::new(&f.home, &host);
    let (a, b) = (b"record-a".as_slice(), b"record-b".as_slice());
    cas.put_record(&xqua_cas::hash::record_key(a), a)
        .expect("a");
    cas.put_record(&xqua_cas::hash::record_key(b), b)
        .expect("b");
    let pack = f.home.path("cas/packs/p0.pack");
    let mut bytes = f.fs.read(&pack).expect("pack");
    let b_key = xqua_cas::hash::record_key(b);
    f.fs.remove_file(
        &f.home
            .path("cas/packs/index")
            .join(&b_key[..2])
            .join(&b_key),
    )
    .expect("drop index");
    let last = bytes.len() - 1;
    bytes[last] ^= 0x55;
    f.fs.create_writer(&pack, FileMode::Private)
        .expect("rewrite")
        .write_all(&bytes)
        .expect("rewrite");
    cas.put_record(&xqua_cas::hash::record_key(b), b)
        .expect("the append cuts the torn frame");

    // A deferred append never drains notices.
    let wal = WriteAhead::new();
    let wal_fs = WalFs::new(&f.fs, &wal);
    let dev_host = Host {
        fs: &wal_fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let deferred = dev_host.deferred().expect("deferred");
    let dev_log = EventLog::new(&f.home, &dev_host);
    let seq1 = dev_log
        .append_deferred(
            &deferred,
            "test.deferred",
            actor("s1"),
            subject("s1"),
            json!({}),
        )
        .expect("deferred append");
    assert_eq!(seq1, 1);
    assert!(
        !cas.notices().expect("notices").is_empty(),
        "deferred append must not drain notices"
    );
    dev_host.barrier().expect("barrier");

    // A durable append drains pending notices before its own event in one commit.
    let log = EventLog::new(&f.home, &host);
    let seq = log
        .append("test.after", actor("s1"), subject("s1"), json!({}))
        .expect("append");
    assert_eq!(seq, 3);
    let events = log.read_from(None).expect("read");
    let kinds: Vec<_> = events.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["test.deferred", "cas.pack_cut", "test.after"]);
    let cut = xqua_cas::PACK_HEADER_BYTES + 4 + 64 + a.len();
    assert_eq!(
        events[1].data,
        json!({"pack": "p0", "offset": cut, "dropped_bytes": 4 + 64 + b.len()})
    );
    assert!(cas.notices().expect("notices").is_empty());
    log.append("test.again", actor("s1"), subject("s1"), json!({}))
        .expect("append");
    assert_eq!(log.read_from(Some("v1:3")).expect("read").len(), 1);
}

struct NoticeFaultFs {
    inner: SimFs,
    fail_list: bool,
    fail_remove: bool,
}

impl NoticeFaultFs {
    fn notice(p: &Path) -> bool {
        p.to_string_lossy().contains("cas/notices")
    }
}

impl Fs for NoticeFaultFs {
    fn read(&self, p: &Path) -> std::io::Result<Vec<u8>> {
        self.inner.read(p)
    }
    fn open_read(&self, p: &Path) -> std::io::Result<Box<dyn std::io::Read>> {
        self.inner.open_read(p)
    }
    fn read_dir(&self, p: &Path) -> std::io::Result<Vec<xqua_os::DirEntry>> {
        if self.fail_list && Self::notice(p) {
            return Err(std::io::Error::other("injected notice listing failure"));
        }
        self.inner.read_dir(p)
    }
    fn metadata(&self, p: &Path) -> std::io::Result<xqua_os::Meta> {
        self.inner.metadata(p)
    }
    fn create_dir_all(&self, p: &Path) -> std::io::Result<()> {
        self.inner.create_dir_all(p)
    }
    fn write_new(&self, p: &Path, bytes: &[u8], mode: FileMode) -> std::io::Result<()> {
        self.inner.write_new(p, bytes, mode)
    }
    fn create_writer(&self, p: &Path, mode: FileMode) -> std::io::Result<Box<dyn std::io::Write>> {
        self.inner.create_writer(p, mode)
    }
    fn append(&self, p: &Path, bytes: &[u8]) -> std::io::Result<()> {
        self.inner.append(p, bytes)
    }
    fn truncate(&self, p: &Path, len: u64) -> std::io::Result<()> {
        self.inner.truncate(p, len)
    }
    fn sync_file(&self, p: &Path) -> std::io::Result<()> {
        self.inner.sync_file(p)
    }
    fn sync_dir(&self, p: &Path) -> std::io::Result<()> {
        self.inner.sync_dir(p)
    }
    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        self.inner.rename(from, to)
    }
    fn remove_file(&self, p: &Path) -> std::io::Result<()> {
        if self.fail_remove && Self::notice(p) {
            return Err(std::io::Error::other("injected notice removal failure"));
        }
        self.inner.remove_file(p)
    }
    fn hard_link(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        self.inner.hard_link(from, to)
    }
    fn set_readonly(&self, p: &Path, on: bool) -> std::io::Result<()> {
        self.inner.set_readonly(p, on)
    }
    fn fs_kind(&self, p: &Path) -> std::io::Result<xqua_os::FsKind> {
        self.inner.fs_kind(p)
    }
    fn open_lock(&self, p: &Path) -> std::io::Result<Box<dyn xqua_os::LockHandle>> {
        self.inner.open_lock(p)
    }
}

#[test]
fn test_events_notice_drain_never_fails_append() {
    for (fail_list, fail_remove) in [(true, false), (false, true)] {
        let f = fixture();
        let fs = NoticeFaultFs {
            inner: f.fs,
            fail_list,
            fail_remove,
        };
        let host = Host {
            fs: &fs,
            clock: &f.clock,
            fp: &f.faults,
        };
        let notice = f.home.path("cas/notices/pack-cut-p0-0.json");
        fs.inner
            .write_new(
                &notice,
                br#"{"dropped_bytes":1,"kind":"cas.pack_cut","offset":0,"pack":"p0"}"#,
                FileMode::Private,
            )
            .expect("notice");
        let log = EventLog::new(&f.home, &host);
        log.append("test.one", actor("s1"), subject("s1"), json!({}))
            .expect("the append succeeds");
        log.append("test.two", actor("s1"), subject("s1"), json!({}))
            .expect("the append succeeds");
        let kinds: Vec<_> = log
            .read_from(None)
            .expect("read")
            .into_iter()
            .map(|e| e.kind)
            .collect();
        if fail_list {
            assert_eq!(kinds, ["test.one", "test.two"]);
        } else {
            assert_eq!(
                kinds,
                ["cas.pack_cut", "test.one", "cas.pack_cut", "test.two"]
            );
        }
        assert!(fs.inner.exists(&notice), "the notice stays");
    }

    // An unparsable notice file warns and never fails the append.
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let bad = f.home.path("cas/notices/pack-cut-bad.json");
    f.fs.write_new(&bad, b"{not json", FileMode::Private)
        .expect("bad notice");
    let log = EventLog::new(&f.home, &host);
    log.append("test.ok", actor("s1"), subject("s1"), json!({}))
        .expect("append succeeds despite corrupt notice");
    assert!(f.fs.exists(&bad), "unparsable notice stays in place");
}

#[test]
fn test_evidence_chain_across_base() {
    let fs = SimFs::new();
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let home = make_v1_home(&fs, &clock, &faults);
    let host = Host {
        fs: &fs,
        clock: &clock,
        fp: &faults,
    };
    write_legacy_event(&fs, &home, 1, "legacy.one");
    write_legacy_event(&fs, &home, 2, "legacy.two");
    let id1 = write_legacy_evidence(&fs, &home, 1, "0", body("action", "s"));
    let id2 = write_legacy_evidence(&fs, &home, 2, &id1, body("action", "s"));

    home.ensure_with(&host, None, Some(&JournalUpgrade))
        .expect("migrate");

    let ev_log = EvidenceLog::new(&home, &host);
    let r3 = ev_log.append(body("action", "s")).expect("third");
    assert_eq!(r3.seq, 3);
    assert_eq!(r3.prev, id2);

    let events = EventLog::new(&home, &host);
    events
        .append("v2.event", actor("s"), subject("s"), json!({}))
        .expect("v2 event");
    let all_events = events.read_from(None).expect("read");
    assert_eq!(
        all_events.iter().map(|e| e.seq).collect::<Vec<_>>(),
        [1, 2, 3]
    );

    let r4 = ev_log.append(body("action", "s")).expect("fourth");
    assert_eq!(r4.seq, 4);
    assert_eq!(r4.prev, r3.id);

    let report = ev_log.verify().expect("verify");
    assert_eq!(report.checked, 4);
    assert_eq!(report.journal_segments, 1);
    assert_eq!(report.journal_gaps, 0);
    assert!(report.orphans.is_empty());

    let records = ev_log.records().expect("records");
    let seqs: Vec<u64> = records.iter().map(|r| r.seq).collect();
    assert_eq!(seqs, [1, 2, 3, 4]);

    // Tamper a journal evidence frame below the floor: must fail closed.
    let seg = home.path("journal/s000001.jnl");
    let mut bytes = fs.read(&seg).expect("read seg");
    let last = bytes.len() - 1;
    bytes[last] ^= 0x55;
    fs.create_writer(&seg, FileMode::Private)
        .expect("open")
        .write_all(&bytes)
        .expect("write");
    assert_eq!(ev_log.verify().expect_err("tamper").code, "journal.corrupt");
    assert_eq!(
        ev_log.records().expect_err("tamper").code,
        "journal.corrupt"
    );

    // Repair across the damaged frame creates a `.gap` and successor segment;
    // subsequent appends and `verify()` succeed across the gap boundary.
    let repaired = xqua_record::repair_journal(&home, &host, actor("s"), subject("s"))
        .expect("repair_journal");
    assert_eq!(repaired.len(), 1);
    let r5 = ev_log.append(body("action", "s")).expect("after repair");
    assert!(r5.seq > 4);
    let after_repair = ev_log.verify().expect("verify after repair");
    assert_eq!(after_repair.journal_segments, 2);
    assert_eq!(after_repair.journal_gaps, 1);
    assert_eq!(after_repair.checked, 4); // 2 legacy + r3 + r5 (r4 was quarantined)
    let recs_after = ev_log.records().expect("records after repair");
    assert_eq!(recs_after.len(), 4);
    assert_eq!(recs_after[3].id, r5.id);
}

#[test]
fn test_evidence_duplicate_id_legal() {
    // Index loss or kill between commit and index line can cause a
    // body to be appended twice; both verify in raw order, readers collapse
    // identical bodies keeping the lowest sequence (first wins).
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EvidenceLog::new(&f.home, &host);

    // Case 1: kill between commit and index_put on a gate record.
    let sub = Subject {
        session: "s1".to_string(),
        repos: vec![RepoSubject {
            repo_id: "r1".to_string(),
            commit: "c1".to_string(),
            tree: "t1".to_string(),
        }],
    };
    let mut gate = body("gate", "s1");
    gate.proof = Some(declared_proof());
    gate.subject = sub.clone();
    gate.body = json!({
        "gate_name": "check",
        "argv_digest": "ab".repeat(32),
        "commit_tree": "t1",
        "input_tree": "t1",
        "exit": 0,
        "gate": "check",
    });
    let gate_id = Evidence {
        id: String::new(),
        seq: 0,
        prev: String::new(),
        body: gate.clone(),
    }
    .compute_id()
    .expect("id");

    let next = f.faults.count("record.evidence.5") + 1;
    f.faults.crash_on("record.evidence.5", next);
    assert!(
        log.append(gate.clone()).is_err(),
        "killed between commit and index_put"
    );
    // Re-append the exact same gate body: misses index, commits at seq 2,
    // and writes index pointing to seq 2.
    let second = log.append(gate).expect("second gate append");
    assert_eq!(second.seq, 2);
    assert_eq!(second.prev, gate_id);

    // Approval from a different session, also duplicated by dropping its index.
    let mut approval = body("approval", "reviewer");
    approval.subject = sub.clone();
    approval.body = json!({"gate": gate_id});
    let app1 = log.append(approval.clone()).expect("approval 1");
    assert_eq!(app1.seq, 3);
    let idx = f.home.path(format!(
        "journal/index/evidence/{}/{}",
        &app1.id[..2],
        app1.id
    ));
    f.fs.remove_file(&idx).expect("drop approval index");
    let app2 = log.append(approval).expect("approval 2");
    assert_eq!(app2.seq, 4);

    // Also append a duplicated legacy-style `gate` approval for `verify_approvals`.
    let mut old_gate = gate_body("reviewer", "check");
    old_gate.subject = sub.clone();
    let g1 = log.append(old_gate.clone()).expect("g1");
    let g_idx = f
        .home
        .path(format!("journal/index/evidence/{}/{}", &g1.id[..2], g1.id));
    f.fs.remove_file(&g_idx).expect("drop g1 index");
    let _g2 = log.append(old_gate).expect("g2");

    // Verify checks all 6 raw frames in order and passes.
    let report = log.verify().expect("verify with duplicates");
    assert_eq!(report.checked, 6);

    // `records()` collapses duplicates keeping lowest sequence.
    let records = log.records().expect("records");
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].seq, 1);
    assert_eq!(records[1].seq, 3);
    assert_eq!(records[2].seq, 5);

    // `read_record` returns the lowest sequence even though the index line
    // points to seq 2!
    let read_gate = log.read_record(&gate_id).expect("read_record");
    assert_eq!(read_gate.seq, 1, "first wins on read_record");
    let read_app = log.read_record(&app1.id).expect("read_record app");
    assert_eq!(read_app.seq, 3, "first wins on approval read_record");

    // `verify_gate_bindings` and `verify_approvals` succeed with duplicates.
    let expected = [GateExpectation {
        gate_name: "check",
        argv_digest: &"ab".repeat(32),
        gate_digest: "",
        legacy: Some(LEGACY),
        commit_tree: "t1",
        session: "s1",
        subject: &sub,
        carried: None,
    }];
    let verified = log
        .verify_gate_bindings(&expected)
        .expect("verify_gate_bindings");
    assert_eq!(verified.count(), 1);
    let legacy_verified = log
        .verify_approvals(&actor("s1"), &sub, &["check".to_string()])
        .expect("verify_approvals");
    assert_eq!(legacy_verified.count(), 1);
}

#[test]
fn test_journal_migration_crash() {
    let failpoints = [
        "home.migrate.1",
        "home.migrate.2",
        "home.migrate.3",
        "journal.migrate.m2",
        "journal.migrate.m3",
        "journal.migrate.m4",
        "home.migrate.m5",
        "home.migrate.4",
    ];
    for fp in failpoints {
        let fs = SimFs::new();
        let clock = SimClock::new();
        let faults = SimFaults::new();
        let home = make_v1_home(&fs, &clock, &faults);
        write_legacy_event(&fs, &home, 1, "a");
        write_legacy_event(&fs, &home, 2, "b");
        let id1 = write_legacy_evidence(&fs, &home, 1, "0", body("action", "s"));
        let ev1_before = fs
            .read(&home.path("events/00000000000000000001.ndjson"))
            .expect("ev1");

        faults.crash_on(fp, 1);
        let host = Host {
            fs: &fs,
            clock: &clock,
            fp: &faults,
        };
        assert!(
            home.ensure_with(&host, None, Some(&JournalUpgrade))
                .is_err(),
            "failpoint {fp} must fail"
        );
        if matches!(fp, "journal.migrate.m4" | "home.migrate.m5") {
            assert_eq!(
                home.version(&host).expect("version"),
                1,
                "version must remain 1 until M5 writes it ({fp})"
            );
        }

        // Rerun without fault finishes cleanly to one effective base.
        home.ensure_with(&host, None, Some(&JournalUpgrade))
            .expect("rerun migrate");
        assert_eq!(home.version(&host).expect("version"), HOME_VERSION);
        assert_eq!(
            fs.read(&home.path("evidence/head")).expect("poison"),
            JOURNAL_POISON
        );
        assert_eq!(
            fs.read(&home.path("events/00000000000000000001.ndjson"))
                .expect("ev1 untouched"),
            ev1_before
        );
        let log = Journal::new(&home, &host)
            .read(None, &|_| false)
            .expect("read");
        assert_eq!(
            log.base,
            Tail {
                es: 2,
                vs: 1,
                vid: id1,
            }
        );
    }

    // A mismatching base with no later frame is superseded; with a
    // later frame it refuses `home.migrate_inconsistent`.
    let fs = SimFs::new();
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let home = make_v1_home(&fs, &clock, &faults);
    write_legacy_event(&fs, &home, 1, "a");
    let host = Host {
        fs: &fs,
        clock: &clock,
        fp: &faults,
    };
    Journal::new(&home, &host)
        .writer()
        .expect("writer")
        .rebase(&Tail {
            es: 0,
            vs: 0,
            vid: "0".to_string(),
        })
        .expect("wrong base");
    home.ensure_with(&host, None, Some(&JournalUpgrade))
        .expect("supersedes mismatching base with no later frame");
    let log = Journal::new(&home, &host)
        .read(None, &|_| false)
        .expect("read");
    assert_eq!(log.base.es, 1);

    // Reset version to 1 and add a non-base frame after a mismatching base.
    let fs = SimFs::new();
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let home = make_v1_home(&fs, &clock, &faults);
    write_legacy_event(&fs, &home, 1, "a");
    let host = Host {
        fs: &fs,
        clock: &clock,
        fp: &faults,
    };
    let j = Journal::new(&home, &host);
    j.writer()
        .expect("writer")
        .rebase(&Tail {
            es: 0,
            vs: 0,
            vid: "0".to_string(),
        })
        .expect("wrong base");
    let mut drafted = false;
    let appended = j
        .append(&mut |tail| {
            if drafted {
                return Ok(None);
            }
            drafted = true;
            Ok(Some(Draft::event(tail.es + 1, json!({"v":1,"seq":1}))))
        })
        .expect("append");
    xqua_cas::journal::commit(&fs, &appended).expect("commit");
    let err = home
        .ensure_with(&host, None, Some(&JournalUpgrade))
        .expect_err("must refuse inconsistent base with later frame");
    assert_eq!(err.code, "home.migrate_inconsistent");
}

#[test]
fn test_journal_legacy_after_base() {
    let fs = SimFs::new();
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let home = make_v1_home(&fs, &clock, &faults);
    let host = Host {
        fs: &fs,
        clock: &clock,
        fp: &faults,
    };
    write_legacy_event(&fs, &home, 1, "legacy.one");
    let id1 = write_legacy_evidence(&fs, &home, 1, "0", body("action", "s"));
    home.ensure_with(&host, None, Some(&JournalUpgrade))
        .expect("migrate");

    // Simulate a stray legacy write after migration base.
    write_legacy_event(&fs, &home, 99, "stray.legacy");
    let _id99 = write_legacy_evidence(&fs, &home, 99, &id1, body("action", "s"));

    let events = EventLog::new(&home, &host).read_from(None).expect("events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].seq, 1);

    let records = EvidenceLog::new(&home, &host).records().expect("records");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].seq, 1);

    assert_eq!(
        legacy_after_base(&home, &host).expect("detect"),
        Some((1, 1))
    );
}

#[cfg(unix)]
#[test]
fn test_migration_poison_real_fs() {
    use std::os::unix::fs::PermissionsExt;

    let dir = real_scratch("migration-poison");
    let root = dir.join(".xqua");
    let env = MapEnv::new().with_var("XQUA_HOME", root.to_string_lossy().into_owned());
    let host = Host::real();
    let home = Home::resolve(&env, &host).expect("resolve");
    for sub in ["events", "evidence/records", "cas/tmp", "run", "journal"] {
        std::fs::create_dir_all(home.path(sub)).expect("dir");
    }
    atomic_write(
        host.fs,
        &home.cas_tmp(),
        &home.path("version"),
        b"1\n",
        FileMode::Private,
    )
    .expect("v1");
    write_legacy_event(host.fs, &home, 1, "legacy.event");
    write_legacy_evidence(host.fs, &home, 1, "0", body("action", "s"));

    home.ensure_with(&host, None, Some(&JournalUpgrade))
        .expect("migrate");

    // Poisoned `evidence/head` is not JSON.
    let head = std::fs::read(home.path("evidence/head")).expect("read head");
    assert_eq!(head, JOURNAL_POISON);
    assert!(serde_json::from_slice::<serde_json::Value>(&head).is_err());

    // `events/` and `evidence/records/` have mode 0555.
    let ev_mode = std::fs::metadata(home.path("events"))
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    let rec_mode = std::fs::metadata(home.path("evidence/records"))
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(ev_mode, 0o555);
    assert_eq!(rec_mode, 0o555);

    // Check if not running as root (permission override).
    let legacy_err = atomic_write(
        host.fs,
        &home.cas_tmp(),
        &home.path("events/00000000000000000002.ndjson"),
        b"{}\n",
        FileMode::Private,
    );
    if let Err(err) = legacy_err {
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    } else {
        eprintln!("skipping permission-denied assert: running with CAP_DAC_OVERRIDE");
    }

    // A v2 append succeeds after M3!
    let seq = EventLog::new(&home, &host)
        .append("v2.after_poison", actor("s"), subject("s"), json!({}))
        .expect("v2 event append after M3 succeeds");
    assert_eq!(seq, 2);
    let rec = EvidenceLog::new(&home, &host)
        .append(body("action", "s"))
        .expect("v2 evidence append after M3 succeeds");
    assert_eq!(rec.seq, 2);

    // Check Receipt read and rebuild_views on the real fs too.
    let receipt_path = home.path("build/receipts/engine-test-1.json");
    let receipt_val = json!({"v": 1, "engine": "native", "ended_at": host.clock.wall_ms()});
    let wal = WriteAhead::new();
    let wal_fs = WalFs::new(host.fs, &wal);
    let dev_host = Host::new(&wal_fs, host.clock, host.fp);
    let deferred = dev_host.deferred().expect("deferred");
    EventLog::new(&home, &dev_host)
        .append_deferred(
            &deferred,
            "build.requested",
            actor("s"),
            subject("s"),
            json!({}),
        )
        .expect("arm barrier");
    let cas = xqua_cas::Cas::new(&home, &dev_host);
    let root_id = xqua_cas::RootId::retained(&"a".repeat(64));
    let confirm = cas.retain_deferred(&root_id, &[]).expect("retain");
    let confirmed = confirm.join().expect("join");
    Receipts::new(&home, &dev_host)
        .append(&confirmed, &receipt_path, &receipt_val)
        .expect("append receipt");
    assert_eq!(
        Receipts::new(&home, &host)
            .read(&receipt_path)
            .expect("read receipt"),
        receipt_val
    );
    assert_eq!(
        Receipts::new(&home, &host)
            .rebuild_views()
            .expect("rebuild views"),
        1
    );
    assert!(receipt_path.exists());

    // Verify journal frames include Receipt kind.
    let j = Journal::new(&home, &host)
        .read(None, &|k| k == Kind::Receipt)
        .expect("read receipts");
    assert!(j.frames.iter().any(|f| f.kind == Kind::Receipt));

    restore_perms_and_remove(&dir);
}

#[test]
fn test_verify_gate_bindings_min_counts_distinct_sessions() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EvidenceLog::new(&f.home, &host);
    let sub = Subject {
        session: "s1".to_string(),
        repos: vec![RepoSubject {
            repo_id: "r".to_string(),
            commit: "c".to_string(),
            tree: "t".to_string(),
        }],
    };
    let digest = "ab".repeat(32);
    let mut gate = body("gate", "s1");
    gate.proof = Some(declared_proof());
    gate.subject = sub.clone();
    gate.body = json!({
        "gate_name": "check",
        "argv_digest": digest,
        "commit_tree": "t",
        "input_tree": "t",
        "exit": 0,
    });
    let gate_id = log.append(gate).expect("gate").id;
    let expected = [GateExpectation {
        gate_name: "check",
        argv_digest: &digest,
        gate_digest: "",
        legacy: Some(LEGACY),
        commit_tree: "t",
        session: "s1",
        subject: &sub,
        carried: None,
    }];

    let mut self_approval = body("approval", "s1");
    self_approval.subject = sub.clone();
    self_approval.body = json!({"gate": gate_id});
    log.append(self_approval).expect("self approval record");
    let missing = log
        .verify_gate_bindings_min(&expected, 2)
        .expect_err("self approval does not count");
    assert_eq!(missing.code, "record.approval_missing");

    for _ in 0..2 {
        let mut approval = body("approval", "rev1");
        approval.subject = sub.clone();
        approval.body = json!({"gate": gate_id});
        log.append(approval).expect("rev1");
    }
    let short = log
        .verify_gate_bindings_min(&expected, 2)
        .expect_err("one session twice is not two approvers");
    assert_eq!(short.code, "record.approvals_insufficient");
    assert!(short.message.contains('1'), "{}", short.message);
    assert_eq!(
        log.verify_gate_bindings(&expected).expect("min 1").count(),
        1
    );

    let mut second = body("approval", "rev2");
    second.subject = sub.clone();
    second.body = json!({"gate": gate_id});
    log.append(second).expect("rev2");
    assert_eq!(
        log.verify_gate_bindings_min(&expected, 2)
            .expect("two sessions")
            .count(),
        1
    );
}

#[test]
fn test_keystore_sim_and_real_perms() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let store = KeyStore::new(&f.home, &host);

    // Bad key id fails with exit 1.
    let bad_id = KeyId::parse("not-hex").expect_err("bad id");
    assert_eq!(bad_id.code, "key.bad_id");
    assert_eq!(bad_id.exit, 1);

    // Absent keys/ dir returns empty list, and show returns key.not_found.
    f.fs.remove_dir_all(&f.home.path("keys"))
        .expect("remove keys dir");
    assert!(store.list().expect("empty list").is_empty());
    let missing = store.show("0123456789abcdef").expect_err("missing");
    assert_eq!(missing.code, "key.not_found");
    assert_eq!(missing.exit, 2);

    // Dangling symlink at keys/ fails list, show, keygen, and sign_approval BEFORE NotFound/create_dir_all.
    f.fs.add_symlink(&f.home.path("keys"), Path::new("/nonexistent-target"))
        .expect("symlink");
    for err in [
        store.list().expect_err("list symlink"),
        store.show("0123456789abcdef").expect_err("show symlink"),
        store.keygen().expect_err("keygen symlink"),
        store
            .sign_approval("0123456789abcdef", "g1", "rev", &subject("s1"))
            .expect_err("sign symlink"),
    ] {
        assert_eq!(err.code, "key.insecure_perms");
        assert_eq!(err.exit, 4);
    }

    // Fresh home keygen, list, show, and symlinked key file check.
    let f2 = fixture();
    let host2 = Host {
        fs: &f2.fs,
        clock: &f2.clock,
        fp: &f2.faults,
    };
    let store2 = KeyStore::new(&f2.home, &host2);
    let meta = store2.keygen().expect("keygen");
    assert!(xqua_cas::hash::is_hex16(&meta.id));
    assert!(xqua_cas::hash::is_hex64(&meta.public));
    assert_eq!(f2.fs.read(&meta.path).expect("seed bytes").len(), 32);
    assert!(
        f2.fs.read_dir(&f2.home.cas_tmp()).expect("tmp").is_empty(),
        "staging .part file must be cleaned up"
    );
    assert_eq!(store2.list().expect("list"), vec![meta.clone()]);
    assert_eq!(store2.show(&meta.id).expect("show"), meta);

    // Corrupt key file (wrong length) fails closed with key.corrupt.
    let bad_path = f2.home.path("keys/0123456789abcdef.key");
    f2.fs
        .write_new(&bad_path, b"too-short", FileMode::Private)
        .expect("write corrupt");
    let corrupt_err = store2.show("0123456789abcdef").expect_err("corrupt");
    assert_eq!(corrupt_err.code, "key.corrupt");
    assert_eq!(corrupt_err.exit, 4);
    assert_eq!(store2.list().expect_err("list corrupt").code, "key.corrupt");
    f2.fs.remove_file(&bad_path).expect("rm bad");

    // Seed mismatch with filename id fails with key.corrupt.
    let mut wrong_seed = [7u8; 32];
    wrong_seed[0] = 9;
    f2.fs
        .write_new(&bad_path, &wrong_seed, FileMode::Private)
        .expect("write wrong id");
    assert_eq!(
        store2.show("0123456789abcdef").expect_err("mismatch").code,
        "key.corrupt"
    );
    f2.fs.remove_file(&bad_path).expect("rm wrong id");

    // Symlinked key file fails with key.insecure_perms.
    let link_id = "fedcba9876543210";
    f2.fs
        .add_symlink(&f2.home.path(format!("keys/{link_id}.key")), &meta.path)
        .expect("link key");
    let link_err = store2.show(link_id).expect_err("symlink key");
    assert_eq!(link_err.code, "key.insecure_perms");
    assert_eq!(link_err.exit, 4);

    // RealFs Unix permission tests (0o755 keys/, 0o644 key, 0o400 key, dangling symlink).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = real_scratch("keystore-real-perms");
        let root = dir.join(".xqua");
        let env = MapEnv::new().with_var("XQUA_HOME", root.to_string_lossy().into_owned());
        let real_host = Host::real();
        let home = Home::resolve(&env, &real_host).expect("resolve");
        home.ensure_with(&real_host, None, Some(&JournalUpgrade))
            .expect("ensure");
        let rstore = KeyStore::new(&home, &real_host);
        let rmeta = rstore.keygen().expect("real keygen");

        // 0o400 on key file is allowed.
        std::fs::set_permissions(&rmeta.path, std::fs::Permissions::from_mode(0o400))
            .expect("chmod 400");
        assert_eq!(rstore.show(&rmeta.id).expect("400 ok"), rmeta);

        // 0o644 on key file is refused.
        std::fs::set_permissions(&rmeta.path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 644");
        let mode_err = rstore.show(&rmeta.id).expect_err("644 refused");
        assert_eq!(mode_err.code, "key.insecure_perms");
        assert_eq!(mode_err.exit, 4);
        std::fs::set_permissions(&rmeta.path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 600");

        // 0o755 on keys/ dir is refused.
        std::fs::set_permissions(home.path("keys"), std::fs::Permissions::from_mode(0o755))
            .expect("chmod 755");
        let dir_err = rstore.list().expect_err("755 dir refused");
        assert_eq!(dir_err.code, "key.insecure_perms");
        assert_eq!(dir_err.exit, 4);
        std::fs::set_permissions(home.path("keys"), std::fs::Permissions::from_mode(0o700))
            .expect("chmod 700");

        restore_perms_and_remove(&dir);
    }
}

#[test]
fn test_evidence_proof_backcompat_and_signature_errors() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    // Legacy JSON without "proof" deserializes with proof: None and re-serializes identically.
    let legacy = body("action", "s1");
    let legacy_bytes = canonical_json(&legacy).expect("canon");
    let legacy_str = std::str::from_utf8(&legacy_bytes).expect("utf8");
    assert!(!legacy_str.contains("\"proof\""));
    let decoded: EvidenceBody = serde_json::from_slice(&legacy_bytes).expect("decode");
    assert_eq!(decoded.proof, None);
    assert_eq!(canonical_json(&decoded).expect("re-encode"), legacy_bytes);

    // Populated VerificationSummary round-trips cleanly.
    let mut with_proof = legacy.clone();
    let mut witnesses = std::collections::BTreeMap::new();
    witnesses.insert("enginekey".to_string(), "ab".repeat(32));
    with_proof.proof = Some(VerificationSummary {
        executed: vec!["engine:check:executed=1".to_string()],
        replayed_verified: vec!["engine:fresh_slots=1".to_string()],
        assumptions: vec!["sandbox:landlock".to_string()],
        unverified: Vec::new(),
        witnesses,
        ..VerificationSummary::default()
    });
    let with_proof_bytes = canonical_json(&with_proof).expect("canon proof");
    let with_proof_str = std::str::from_utf8(&with_proof_bytes).expect("utf8");
    for omitted in [
        "\"proven\"",
        "\"assumed\"",
        "\"witness_digest\"",
        "\"toolchain\"",
    ] {
        assert!(
            !with_proof_str.contains(omitted),
            "empty Anneal field {omitted} must be omitted: {with_proof_str}"
        );
    }
    let decoded_proof: EvidenceBody = serde_json::from_slice(&with_proof_bytes).expect("decode");
    assert_eq!(decoded_proof.proof, with_proof.proof);

    // R1 hex and signature error mapping (all exit 4).
    let store = KeyStore::new(&f.home, &host);
    let key = store.keygen().expect("keygen");
    let sub = subject("s1");
    let valid_sig = store
        .sign_approval(&key.id, "gate-1", "rev1", &sub)
        .expect("sign");
    verify_approval_signature("gate-1", "rev1", &sub, &valid_sig).expect("valid");

    // Malformed alg, key_id, public hex, sig hex -> record.signature_malformed (exit 4).
    let mut bad_alg = valid_sig.clone();
    bad_alg.alg = "rsa".to_string();
    let err = verify_approval_signature("gate-1", "rev1", &sub, &bad_alg).expect_err("alg");
    assert_eq!(
        (err.code.as_str(), err.exit),
        ("record.signature_malformed", 4)
    );

    let mut bad_kid = valid_sig.clone();
    bad_kid.key_id = "xyz".to_string();
    let err = verify_approval_signature("gate-1", "rev1", &sub, &bad_kid).expect_err("kid");
    assert_eq!(
        (err.code.as_str(), err.exit),
        ("record.signature_malformed", 4)
    );

    let mut bad_pub_hex = valid_sig.clone();
    bad_pub_hex.public = "NOTHEX".to_string();
    let err = verify_approval_signature("gate-1", "rev1", &sub, &bad_pub_hex).expect_err("pub hex");
    assert_eq!(
        (err.code.as_str(), err.exit),
        ("record.signature_malformed", 4)
    );

    let mut bad_sig_hex = valid_sig.clone();
    bad_sig_hex.sig = "zz".repeat(64);
    let err = verify_approval_signature("gate-1", "rev1", &sub, &bad_sig_hex).expect_err("sig hex");
    assert_eq!(
        (err.code.as_str(), err.exit),
        ("record.signature_malformed", 4)
    );

    // Key id mismatch -> record.signature_key_mismatch (exit 4).
    let mut mismatch = valid_sig.clone();
    mismatch.key_id = "0000000000000000".to_string();
    let err = verify_approval_signature("gate-1", "rev1", &sub, &mismatch).expect_err("mismatch");
    assert_eq!(
        (err.code.as_str(), err.exit),
        ("record.signature_key_mismatch", 4)
    );

    // Tampered signature byte or swapped gate/session/subject -> record.signature_invalid (exit 4).
    let mut tampered = valid_sig.clone();
    let last_ch = if tampered.sig.ends_with('0') {
        '1'
    } else {
        '0'
    };
    tampered.sig.pop();
    tampered.sig.push(last_ch);
    let err = verify_approval_signature("gate-1", "rev1", &sub, &tampered).expect_err("tampered");
    assert_eq!(
        (err.code.as_str(), err.exit),
        ("record.signature_invalid", 4)
    );

    let err = verify_approval_signature("gate-2", "rev1", &sub, &valid_sig).expect_err("gate");
    assert_eq!(
        (err.code.as_str(), err.exit),
        ("record.signature_invalid", 4)
    );
    let err = verify_approval_signature("gate-1", "rev2", &sub, &valid_sig).expect_err("session");
    assert_eq!(
        (err.code.as_str(), err.exit),
        ("record.signature_invalid", 4)
    );
    let err = verify_approval_signature("gate-1", "rev1", &subject("s2"), &valid_sig)
        .expect_err("subject");
    assert_eq!(
        (err.code.as_str(), err.exit),
        ("record.signature_invalid", 4)
    );
}

#[test]
fn test_verify_gate_bindings_with_signing_and_bipartite() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EvidenceLog::new(&f.home, &host);
    let store = KeyStore::new(&f.home, &host);
    let k1 = store.keygen().expect("k1");
    let k2 = store.keygen().expect("k2");
    let k_untrusted = store.keygen().expect("k_untrusted");

    let trusted = vec![
        TrustedPublicKey {
            id: k1.id.clone(),
            public: k1.public.clone(),
        },
        TrustedPublicKey {
            id: k2.id.clone(),
            public: k2.public.clone(),
        },
    ];

    let sub = Subject {
        session: "s1".to_string(),
        repos: vec![RepoSubject {
            repo_id: "r".to_string(),
            commit: "c".to_string(),
            tree: "t".to_string(),
        }],
    };
    let digest = "ab".repeat(32);
    let mut gate = body("gate", "s1");
    gate.proof = Some(declared_proof());
    gate.subject = sub.clone();
    gate.body = json!({
        "gate_name": "check",
        "argv_digest": digest,
        "commit_tree": "t",
        "input_tree": "t",
        "exit": 0,
    });
    let gate_id = log.append(gate).expect("gate").id;
    let expected = [GateExpectation {
        gate_name: "check",
        argv_digest: &digest,
        gate_digest: "",
        legacy: Some(LEGACY),
        commit_tree: "t",
        session: "s1",
        subject: &sub,
        carried: None,
    }];

    // Unsigned approval passes verify() and non-signing gate bindings, fails signing-required.
    let mut unsigned = body("approval", "rev1");
    unsigned.subject = sub.clone();
    unsigned.body = json!({"gate": gate_id});
    log.append(unsigned).expect("unsigned");
    assert_eq!(
        log.verify().expect("verify unsigned").signatures_verified,
        0
    );
    log.verify_gate_bindings_with_signing(&expected, 1, None)
        .expect("unsigned allowed without signing policy");
    let err = log
        .verify_gate_bindings_with_signing(&expected, 1, Some(&trusted))
        .expect_err("unsigned rejected when signing required");
    assert_eq!(
        (err.code.as_str(), err.exit),
        ("record.signature_missing", 4)
    );

    // Untrusted signed approval fails with record.signature_untrusted.
    let sig_u = store
        .sign_approval(&k_untrusted.id, &gate_id, "rev2", &sub)
        .expect("sign untrusted");
    let mut untrusted_app = body("approval", "rev2");
    untrusted_app.subject = sub.clone();
    untrusted_app.body = json!({"gate": gate_id, "signature": sig_u});
    log.append(untrusted_app).expect("untrusted");
    assert_eq!(
        log.verify().expect("verify untrusted").signatures_verified,
        1
    );
    let err = log
        .verify_gate_bindings_with_signing(&expected, 1, Some(&trusted))
        .expect_err("untrusted");
    assert_eq!(
        (err.code.as_str(), err.exit),
        ("record.signature_untrusted", 4)
    );

    // One trusted signed approval satisfies min_approvals = 1.
    let sig1 = store
        .sign_approval(&k1.id, &gate_id, "rev1", &sub)
        .expect("sign k1 rev1");
    let mut app1 = body("approval", "rev1");
    app1.subject = sub.clone();
    app1.body = json!({"gate": gate_id, "signature": sig1});
    log.append(app1).expect("app1");
    assert_eq!(
        log.verify_gate_bindings_with_signing(&expected, 1, Some(&trusted))
            .expect("min 1 passes")
            .count(),
        1
    );

    // Second distinct session signing with the SAME key fails min_approvals = 2 with duplicate_key.
    let sig1_rev2 = store
        .sign_approval(&k1.id, &gate_id, "rev2", &sub)
        .expect("sign k1 rev2");
    let mut app2_same_key = body("approval", "rev2");
    app2_same_key.subject = sub.clone();
    app2_same_key.body = json!({"gate": gate_id, "signature": sig1_rev2});
    log.append(app2_same_key).expect("app2 same key");
    let err = log
        .verify_gate_bindings_with_signing(&expected, 2, Some(&trusted))
        .expect_err("duplicate key");
    assert_eq!(
        (err.code.as_str(), err.exit),
        ("record.signature_duplicate_key", 4)
    );

    // rev1 ALSO signs with k2: now {(rev1, k1), (rev1, k2), (rev2, k1)} has bipartite matching 2!
    let sig2_rev1 = store
        .sign_approval(&k2.id, &gate_id, "rev1", &sub)
        .expect("sign k2 rev1");
    let mut app1_k2 = body("approval", "rev1");
    app1_k2.subject = sub.clone();
    app1_k2.body = json!({"gate": gate_id, "signature": sig2_rev1});
    log.append(app1_k2).expect("app1 k2");
    assert_eq!(
        log.verify_gate_bindings_with_signing(&expected, 2, Some(&trusted))
            .expect("bipartite matching size 2")
            .count(),
        1
    );
    assert_eq!(
        log.verify().expect("verify all sigs").signatures_verified,
        4
    );

    // Public key mismatch vs trusted list fails with record.signature_key_mismatch.
    let bad_trusted = vec![TrustedPublicKey {
        id: k1.id.clone(),
        public: k2.public.clone(),
    }];
    let err = log
        .verify_gate_bindings_with_signing(&expected, 1, Some(&bad_trusted))
        .expect_err("trusted public mismatch");
    assert_eq!(
        (err.code.as_str(), err.exit),
        ("record.signature_key_mismatch", 4)
    );
}

#[test]
fn test_verify_gate_bindings_bipartite_bottleneck() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EvidenceLog::new(&f.home, &host);
    let store = KeyStore::new(&f.home, &host);
    let k1 = store.keygen().expect("k1");
    let k2 = store.keygen().expect("k2");
    let k3 = store.keygen().expect("k3");
    let trusted = vec![
        TrustedPublicKey {
            id: k1.id.clone(),
            public: k1.public.clone(),
        },
        TrustedPublicKey {
            id: k2.id.clone(),
            public: k2.public.clone(),
        },
        TrustedPublicKey {
            id: k3.id.clone(),
            public: k3.public.clone(),
        },
    ];
    let sub = subject("s1");
    let digest = "cd".repeat(32);
    let mut gate = body("gate", "s1");
    gate.proof = Some(declared_proof());
    gate.subject = sub.clone();
    gate.body = json!({
        "gate_name": "check",
        "argv_digest": digest,
        "commit_tree": "t",
        "input_tree": "t",
        "exit": 0,
    });
    let gate_id = log.append(gate).expect("gate").id;
    let expected = [GateExpectation {
        gate_name: "check",
        argv_digest: &digest,
        gate_digest: "",
        legacy: Some(LEGACY),
        commit_tree: "t",
        session: "s1",
        subject: &sub,
        carried: None,
    }];

    // rev1 -> {k1}, rev2 -> {k1}, rev3 -> {k2, k3}:
    // 3 distinct sessions, 3 distinct keys, but max bipartite matching is only 2 < 3.
    for (sess, key) in [
        ("rev1", &k1.id),
        ("rev2", &k1.id),
        ("rev3", &k2.id),
        ("rev3", &k3.id),
    ] {
        let sig = store
            .sign_approval(key, &gate_id, sess, &sub)
            .expect("sign");
        let mut app = body("approval", sess);
        app.subject = sub.clone();
        app.body = json!({"gate": gate_id, "signature": sig});
        log.append(app).expect("append");
    }
    let err = log
        .verify_gate_bindings_with_signing(&expected, 3, Some(&trusted))
        .expect_err("bipartite bottleneck must fail");
    assert_eq!(
        (err.code.as_str(), err.exit),
        ("record.approvals_insufficient", 4)
    );
}

#[test]
fn test_verify_rejects_malformed_signature_in_chain() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EvidenceLog::new(&f.home, &host);
    let mut bad = body("action", "s1");
    bad.body = json!({"signature": ApprovalSignature {
        alg: "ed25519".to_string(),
        key_id: "0123456789abcdef".to_string(),
        public: "00".repeat(32),
        sig: "00".repeat(64),
    }});
    log.append(bad).expect("append");
    let err = log.verify().expect_err("signature on non-approval fails");
    assert_eq!(
        (err.code.as_str(), err.exit),
        ("record.signature_malformed", 4)
    );
}

#[test]
fn test_verification_summary_anneal_roundtrip_and_consistency() {
    let valid_hex = "ab".repeat(32);
    let cert_hex = "cd".repeat(32);

    // Populated Anneal fields round-trip cleanly.
    let mut populated = body("action", "s1");
    let mut witnesses = std::collections::BTreeMap::new();
    witnesses.insert("formal_cert_record".to_string(), cert_hex.clone());
    populated.proof = Some(VerificationSummary {
        executed: vec!["prove:formal:lean".to_string()],
        replayed_verified: vec!["prove:formal:replayed_verified".to_string()],
        assumptions: vec![
            "sandbox:landlock-v4".to_string(),
            "network:false".to_string(),
            "readpatch:auto".to_string(),
            "readpatch_backend:seccomp-trace-v1".to_string(),
        ],
        unverified: Vec::new(),
        witnesses: witnesses.clone(),
        proven: vec!["formal:Main.ok".to_string(), "dst:smoke".to_string()],
        assumed: vec!["lean_axioms:propext".to_string()],
        witness_digest: Some(valid_hex.clone()),
        toolchain: Some("lean:4.14.0+rust:1.97.1".to_string()),
    });
    let encoded = canonical_json(&populated).expect("canon anneal");
    let encoded_str = std::str::from_utf8(&encoded).expect("utf8");
    for key in [
        "\"proven\"",
        "\"assumed\"",
        "\"witness_digest\"",
        "\"toolchain\"",
    ] {
        assert!(encoded_str.contains(key), "missing {key}: {encoded_str}");
    }
    let decoded: EvidenceBody = serde_json::from_slice(&encoded).expect("decode anneal");
    assert_eq!(decoded.proof, populated.proof);

    // Valid action + gate records with formal proven + formal replay pass verify().
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EvidenceLog::new(&f.home, &host);
    let action_ev = log.append(populated).expect("append valid action");
    let mut gate = body("gate", "s1");
    gate.proof = Some(declared_proof());
    gate.body = json!({"action_evidence": action_ev.id});
    gate.proof = Some(VerificationSummary {
        replayed_verified: vec!["prove:formal:replayed_verified".to_string()],
        assumptions: vec![
            "sandbox:landlock-v4".to_string(),
            "network:false".to_string(),
            "readpatch:require".to_string(),
            "readpatch_backend:seccomp-trace-v1".to_string(),
        ],
        witnesses: witnesses.clone(),
        proven: vec!["formal:Main.ok".to_string()],
        witness_digest: Some(valid_hex.clone()),
        toolchain: Some("lean:4.14.0".to_string()),
        ..VerificationSummary::default()
    });
    log.append(gate).expect("append valid gate");
    let report = log.verify().expect("valid anneal chain");
    assert_eq!(report.proof_checked, 2);
    assert_eq!(report.replayed_verified_records, 2);

    // Non-formal proven under sandbox:off with valid witness_digest is allowed.
    let f_dst = fixture();
    let host_dst = Host {
        fs: &f_dst.fs,
        clock: &f_dst.clock,
        fp: &f_dst.faults,
    };
    let log_dst = EvidenceLog::new(&f_dst.home, &host_dst);
    let mut dst_ev = body("action", "s1");
    dst_ev.proof = Some(VerificationSummary {
        proven: vec!["dst:smoke".to_string()],
        assumptions: vec!["sandbox:off".to_string()],
        witness_digest: Some(valid_hex.clone()),
        ..VerificationSummary::default()
    });
    log_dst.append(dst_ev).expect("append dst");
    log_dst.verify().expect("non-formal proven allowed");

    let assert_inconsistent =
        |kind: &str, rec_body: serde_json::Value, summary: VerificationSummary| {
            let f = fixture();
            let host = Host {
                fs: &f.fs,
                clock: &f.clock,
                fp: &f.faults,
            };
            let log = EvidenceLog::new(&f.home, &host);
            let mut ev = body(kind, "s1");
            ev.body = rec_body;
            ev.proof = Some(summary);
            log.append(ev).expect("append");
            let err = log.verify().expect_err("must reject inconsistent proof");
            assert_eq!(
                (err.code.as_str(), err.exit),
                ("evidence.proof_inconsistent", 4)
            );
        };

    // Missing or invalid witness_digest on non-empty proven fails.
    for bad_digest in [None, Some("short".to_string()), Some("zz".repeat(32))] {
        assert_inconsistent(
            "action",
            json!({}),
            VerificationSummary {
                proven: vec!["fuzz:parser".to_string()],
                witness_digest: bad_digest,
                ..VerificationSummary::default()
            },
        );
    }

    // Uncached or cached formal: proven fails under disallowed assumptions.
    for bad_assumption in [
        "lean:sorry_allowed",
        "lean:unpinned",
        "network:true",
        "sandbox:off",
        "sandbox:unsupported",
        "sandbox:windows-restricted-v1",
        "sandbox:windows-restricted-v2",
        "sandbox:landlock-v1",
        "sandbox:landlock-v2",
        "sandbox:landlock-v3",
    ] {
        assert_inconsistent(
            "action",
            json!({}),
            VerificationSummary {
                proven: vec!["formal:Main.thm".to_string()],
                assumptions: vec![bad_assumption.to_string()],
                witness_digest: Some(valid_hex.clone()),
                ..VerificationSummary::default()
            },
        );
    }

    // prove:formal:replayed_verified fails under disallowed assumptions.
    for bad_assumption in [
        "readpatch:off",
        "readpatch_backend:off",
        "readpatch_backend:unsupported",
        "sandbox:off",
        "sandbox:windows-restricted-v1",
        "sandbox:windows-restricted-v2",
        "sandbox:unsupported",
        "sandbox:landlock-v1",
        "sandbox:landlock-v2",
        "sandbox:landlock-v3",
        "network:true",
        "lean:sorry_allowed",
    ] {
        assert_inconsistent(
            "action",
            json!({}),
            VerificationSummary {
                replayed_verified: vec!["prove:formal:replayed_verified".to_string()],
                assumptions: vec![bad_assumption.to_string()],
                witnesses: witnesses.clone(),
                ..VerificationSummary::default()
            },
        );
    }

    // prove:formal:replayed_verified requires valid 64-hex formal_cert_record witness.
    for bad_witness in [None, Some("not-hex64".to_string())] {
        let mut w = std::collections::BTreeMap::new();
        if let Some(val) = bad_witness {
            w.insert("formal_cert_record".to_string(), val);
        }
        assert_inconsistent(
            "action",
            json!({}),
            VerificationSummary {
                replayed_verified: vec!["prove:formal:replayed_verified".to_string()],
                assumptions: vec!["sandbox:landlock-v4".to_string()],
                witnesses: w,
                ..VerificationSummary::default()
            },
        );
    }

    // Gate prove:formal:replayed_verified requires valid action_evidence and no unverified posture.
    for (g_body, unverified) in [
        (
            json!({"action_evidence": valid_hex.clone()}),
            vec!["readpatch:unverified".to_string()],
        ),
        (
            json!({"action_evidence": valid_hex}),
            vec!["sandbox:unenforced".to_string()],
        ),
        (json!({}), Vec::new()),
        (json!({"action_evidence": "bad"}), Vec::new()),
    ] {
        assert_inconsistent(
            "gate",
            g_body,
            VerificationSummary {
                replayed_verified: vec!["prove:formal:replayed_verified".to_string()],
                assumptions: vec!["sandbox:landlock-v4".to_string()],
                unverified,
                witnesses: witnesses.clone(),
                ..VerificationSummary::default()
            },
        );
    }
}

fn carry_subject(commit: &str, tree: &str) -> Subject {
    Subject {
        session: "s1".to_string(),
        repos: vec![RepoSubject {
            repo_id: "r".to_string(),
            commit: commit.to_string(),
            tree: tree.to_string(),
        }],
    }
}

fn append_carry_gate(
    log: &EvidenceLog,
    sub: &Subject,
    tree: &str,
    digest: &str,
    exit: i32,
) -> String {
    let mut gate = body("gate", "s1");
    gate.proof = Some(declared_proof());
    gate.subject = sub.clone();
    gate.exit = exit;
    gate.body = json!({
        "gate_name": "check",
        "argv_digest": digest,
        "commit_tree": tree,
        "input_tree": tree,
        "exit": exit,
    });
    log.append(gate).expect("gate").id
}

fn append_carry_approval(
    log: &EvidenceLog,
    approver: &str,
    sub: &Subject,
    gate_id: &str,
    signature: Option<ApprovalSignature>,
) {
    let mut approval = body("approval", approver);
    approval.subject = sub.clone();
    approval.body = match signature {
        Some(sig) => json!({"gate": gate_id, "signature": sig}),
        None => json!({"gate": gate_id}),
    };
    log.append(approval).expect("approval");
}

/// The rebased subject (`c1`, `t1`) with an optional carried origin.
fn carry_expectation<'a>(
    digest: &'a str,
    current: &'a Subject,
    origin: Option<(&'a Subject, &'a str)>,
) -> GateExpectation<'a> {
    GateExpectation {
        gate_name: "check",
        argv_digest: digest,
        gate_digest: "",
        legacy: Some(LEGACY),
        commit_tree: "t1",
        session: "s1",
        subject: current,
        carried: origin.map(|(subject, commit_tree)| CarriedGate {
            subject,
            commit_tree,
            legacy: Some(LEGACY),
        }),
    }
}

#[test]
fn carried_approval_requires_current_gate_record() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EvidenceLog::new(&f.home, &host);
    let digest = "ab".repeat(32);
    let origin = carry_subject("c0", "t0");
    let current = carry_subject("c1", "t1");
    let origin_gate = append_carry_gate(&log, &origin, "t0", &digest, 0);
    append_carry_approval(&log, "rev1", &origin, &origin_gate, None);

    // Origin approvals never stand in for the current subject's own gate record.
    let carried = [carry_expectation(&digest, &current, Some((&origin, "t0")))];
    let err = log
        .verify_gate_bindings(&carried)
        .expect_err("no current gate");
    assert_eq!((err.code.as_str(), err.exit), ("record.gate_missing", 4));

    append_carry_gate(&log, &current, "t1", &digest, 0);
    assert_eq!(
        log.verify_gate_bindings(&carried).expect("carried").count(),
        1
    );

    // Without carry, or with the wrong origin tree, the origin approval is ignored.
    for expectation in [
        carry_expectation(&digest, &current, None),
        carry_expectation(&digest, &current, Some((&origin, "tx"))),
    ] {
        let err = log
            .verify_gate_bindings(&[expectation])
            .expect_err("origin approval must not count");
        assert_eq!(
            (err.code.as_str(), err.exit),
            ("record.approval_missing", 4)
        );
    }

    // An origin gate under a different argv digest never carries.
    let other = carry_subject("c9", "t9");
    let other_digest = "cd".repeat(32);
    let other_gate = append_carry_gate(&log, &other, "t9", &other_digest, 0);
    append_carry_approval(&log, "rev9", &other, &other_gate, None);
    let err = log
        .verify_gate_bindings(&[carry_expectation(&digest, &current, Some((&other, "t9")))])
        .expect_err("digest mismatch");
    assert_eq!(
        (err.code.as_str(), err.exit),
        ("record.approval_missing", 4)
    );
}

#[test]
fn carried_approvals_union_distinct_excludes_self() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EvidenceLog::new(&f.home, &host);
    let digest = "ab".repeat(32);
    let origin = carry_subject("c0", "t0");
    let current = carry_subject("c1", "t1");
    let origin_gate = append_carry_gate(&log, &origin, "t0", &digest, 0);
    let current_gate = append_carry_gate(&log, &current, "t1", &digest, 0);
    for approver in ["rev1", "s1"] {
        append_carry_approval(&log, approver, &origin, &origin_gate, None);
    }
    for approver in ["rev1", "rev2", "s1"] {
        append_carry_approval(&log, approver, &current, &current_gate, None);
    }
    let carried = [carry_expectation(&digest, &current, Some((&origin, "t0")))];

    // rev1 counts once across both sides; s1 counts on neither.
    assert_eq!(
        log.verify_gate_bindings_min(&carried, 2)
            .expect("rev1 and rev2")
            .count(),
        1
    );
    let err = log
        .verify_gate_bindings_min(&carried, 3)
        .expect_err("only two distinct approvers");
    assert_eq!(
        (err.code.as_str(), err.exit),
        ("record.approvals_insufficient", 4)
    );

    // A third approver on the origin side alone completes the union.
    append_carry_approval(&log, "rev3", &origin, &origin_gate, None);
    assert_eq!(
        log.verify_gate_bindings_min(&carried, 3)
            .expect("union of three")
            .count(),
        1
    );
    let err = log
        .verify_gate_bindings_min(&[carry_expectation(&digest, &current, None)], 3)
        .expect_err("current side alone has two");
    assert_eq!(
        (err.code.as_str(), err.exit),
        ("record.approvals_insufficient", 4)
    );
}

#[test]
fn carried_signed_approval_verifies_against_origin_subject() {
    let digest = "ab".repeat(32);
    let origin = carry_subject("c0", "t0");
    let current = carry_subject("c1", "t1");

    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EvidenceLog::new(&f.home, &host);
    let store = KeyStore::new(&f.home, &host);
    let key = store.keygen().expect("key");
    let trusted = [TrustedPublicKey {
        id: key.id.clone(),
        public: key.public.clone(),
    }];
    let origin_gate = append_carry_gate(&log, &origin, "t0", &digest, 0);
    append_carry_gate(&log, &current, "t1", &digest, 0);
    let sig = store
        .sign_approval(&key.id, &origin_gate, "rev1", &origin)
        .expect("sign origin");
    append_carry_approval(&log, "rev1", &origin, &origin_gate, Some(sig));
    let carried = [carry_expectation(&digest, &current, Some((&origin, "t0")))];
    assert_eq!(
        log.verify_gate_bindings_with_signing(&carried, 1, Some(&trusted))
            .expect("signed over the origin subject")
            .count(),
        1
    );
    assert_eq!(log.verify().expect("chain").signatures_verified, 1);

    // A signature over the rebased subject, filed as an origin approval, is invalid.
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EvidenceLog::new(&f.home, &host);
    let store = KeyStore::new(&f.home, &host);
    let key = store.keygen().expect("key");
    let trusted = [TrustedPublicKey {
        id: key.id.clone(),
        public: key.public.clone(),
    }];
    let origin_gate = append_carry_gate(&log, &origin, "t0", &digest, 0);
    append_carry_gate(&log, &current, "t1", &digest, 0);
    let forged = store
        .sign_approval(&key.id, &origin_gate, "rev1", &current)
        .expect("sign current");
    append_carry_approval(&log, "rev1", &origin, &origin_gate, Some(forged));
    for keys in [None, Some(&trusted[..])] {
        let err = log
            .verify_gate_bindings_with_signing(&carried, 1, keys)
            .expect_err("signature over the wrong subject");
        assert_eq!(
            (err.code.as_str(), err.exit),
            ("record.signature_invalid", 4)
        );
    }
}

#[test]
fn carried_gate_lookup_scans_every_passing_origin_record() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EvidenceLog::new(&f.home, &host);
    let digest = "ab".repeat(32);
    let origin = carry_subject("c0", "t0");
    let current = carry_subject("c1", "t1");
    let failed = append_carry_gate(&log, &origin, "t0", &digest, 1);
    let first = append_carry_gate(&log, &origin, "t0", &digest, 0);
    let second = append_carry_gate(&log, &origin, "t0", &digest, 0);
    assert_ne!(first, second);
    append_carry_gate(&log, &current, "t1", &digest, 0);
    append_carry_approval(&log, "rev2", &origin, &failed, None);
    append_carry_approval(&log, "rev1", &origin, &second, None);
    let carried = [carry_expectation(&digest, &current, Some((&origin, "t0")))];

    // The approval binds the second passing origin gate, not the first.
    assert_eq!(
        log.verify_gate_bindings(&carried)
            .expect("second origin gate")
            .count(),
        1
    );
    // An approval of a failed origin gate never counts.
    let err = log
        .verify_gate_bindings_min(&carried, 2)
        .expect_err("failed gate approval");
    assert_eq!(
        (err.code.as_str(), err.exit),
        ("record.approvals_insufficient", 4)
    );
    append_carry_approval(&log, "rev3", &origin, &first, None);
    assert_eq!(
        log.verify_gate_bindings_min(&carried, 2)
            .expect("both passing origin gates")
            .count(),
        1
    );
}

/// Seal a passing gate record for (`c1`, `t1`) with the given body field and proof.
fn append_gate_with(
    log: &EvidenceLog,
    gate_digest: Option<Value>,
    proof: Option<VerificationSummary>,
) -> String {
    let mut gate = body("gate", "s1");
    gate.subject = carry_subject("c1", "t1");
    gate.body = json!({
        "gate_name": "check",
        "argv_digest": "ab".repeat(32),
        "commit_tree": "t1",
        "input_tree": "t1",
        "exit": 0,
    });
    if let Some(digest) = gate_digest {
        gate.body["gate_digest"] = digest;
    }
    gate.proof = proof;
    log.append(gate).expect("gate").id
}

#[test]
fn a_recorded_gate_digest_decides_alone() {
    let argv = "ab".repeat(32);
    let current = carry_subject("c1", "t1");
    for (recorded, proof, counts) in [
        (Some(json!("d1")), None, true),
        (Some(json!("d2")), Some(declared_proof()), false),
        (Some(json!(null)), Some(declared_proof()), false),
        (None, Some(declared_proof()), true),
        (None, None, false),
    ] {
        let f = fixture();
        let host = Host {
            fs: &f.fs,
            clock: &f.clock,
            fp: &f.faults,
        };
        let log = EvidenceLog::new(&f.home, &host);
        let what = format!("{recorded:?}, proof {}", proof.is_some());
        let gate = append_gate_with(&log, recorded, proof);
        append_carry_approval(&log, "rev1", &current, &gate, None);
        let expected = [GateExpectation {
            gate_digest: "d1",
            ..carry_expectation(&argv, &current, None)
        }];
        match log.verify_gate_bindings(&expected) {
            Ok(_) => assert!(counts, "{what}"),
            Err(error) => {
                assert!(!counts, "{what}: {error:?}");
                assert_eq!(error.code, "record.gate_missing");
                assert!(error.message.contains("other settings"), "{error:?}");
            }
        }
    }
}

/// Bring one gate record that `xqua` 0.10.2 wrote, and the action record it
/// names, into `log` for the subject (`c1`, `t1`).
fn adopt_legacy_gate(log: &EvidenceLog, name: &str, edit: impl Fn(&mut EvidenceBody)) -> String {
    let all: Value =
        serde_json::from_str(include_str!("fixtures/gates-0.10.2.json")).expect("fixture");
    let adopt = |part: &str| -> EvidenceBody {
        let mut record: EvidenceBody =
            serde_json::from_value(all[name][part].clone()).expect("a 0.10.2 record");
        assert!(record.body.get("gate_digest").is_none());
        record.subject = carry_subject("c1", "t1");
        record.actor.session = "s1".to_string();
        record
    };
    let action = log.append(adopt("action")).expect("action").id;
    let mut gate = adopt("gate");
    gate.body["gate_name"] = json!("check");
    gate.body["argv_digest"] = json!("ab".repeat(32));
    gate.body["commit_tree"] = json!("t1");
    gate.body["input_tree"] = json!("t1");
    gate.body["action_evidence"] = json!(action);
    edit(&mut gate);
    log.append(gate).expect("gate").id
}

#[test]
fn records_of_0_10_2_count_only_if_they_prove_the_current_settings() {
    fn proof(record: &mut EvidenceBody) -> &mut VerificationSummary {
        record.proof.as_mut().expect("proof")
    }
    /// What a gate on macOS records when it replays a confined suite.
    fn confined(record: &mut EvidenceBody) {
        let assumptions = &mut proof(record).assumptions;
        assumptions.retain(|entry| !entry.contains("landlock") && !entry.starts_with("readpatch"));
        for entry in [
            "sandbox:seatbelt-v1",
            "readpatch:auto",
            "readpatch_backend:confined-seatbelt-v1",
            "readpatch:confined",
            "tests:replayed_confined=1",
        ] {
            assumptions.push(entry.to_string());
        }
    }
    let same = |_: &mut EvidenceBody| {};
    let argv = "ab".repeat(32);
    let current = carry_subject("c1", "t1");
    let verified = LegacyGate {
        replays: true,
        ..LEGACY
    };
    let require = LegacyGate {
        read_patch_required: true,
        ..LEGACY
    };
    type Edit<'a> = &'a dyn Fn(&mut EvidenceBody);
    let cases: Vec<(&str, &str, Edit<'_>, Option<LegacyGate<'_>>, bool)> = vec![
        ("unchanged", "plain", &same, Some(LEGACY), true),
        (
            "unchanged engine gate",
            "engine_off",
            &same,
            Some(LEGACY),
            true,
        ),
        ("unchanged test gate", "test", &same, Some(LEGACY), true),
        (
            "L1 sandbox",
            "plain",
            &same,
            Some(LegacyGate {
                sandbox: "require",
                ..LEGACY
            }),
            false,
        ),
        (
            "L1 the declared value counts, not the observed one",
            "engine_off",
            &same,
            Some(LegacyGate {
                sandbox: "landlock-v7",
                ..LEGACY
            }),
            false,
        ),
        (
            "L1 network",
            "plain",
            &same,
            Some(LegacyGate {
                network: true,
                ..LEGACY
            }),
            false,
        ),
        (
            "L1 no proof",
            "plain",
            &|record| record.proof = None,
            Some(LEGACY),
            false,
        ),
        ("L2 required", "engine_require", &same, Some(require), true),
        (
            "L2 turned out verified",
            "plain",
            &same,
            Some(require),
            true,
        ),
        ("L2 plain", "plain_off", &same, Some(require), false),
        ("L2 engine", "engine_off", &same, Some(require), false),
        (
            "L2 unknown action",
            "plain",
            &|record| record.body["action_evidence"] = json!("0".repeat(64)),
            Some(require),
            false,
        ),
        ("L3 off", "test_replayed", &same, Some(LEGACY), false),
        (
            "L3 off, remote",
            "test",
            &|record| {
                proof(record)
                    .replayed_verified
                    .push("tests:replayed_remote=1".to_string());
            },
            Some(LEGACY),
            false,
        ),
        (
            "L3 verified_only",
            "test_replayed",
            &same,
            Some(verified),
            true,
        ),
        ("L3 confined", "test", &confined, Some(verified), false),
        (
            "L3 verified_or_confined",
            "test",
            &confined,
            Some(LegacyGate {
                confined_replays: true,
                ..verified
            }),
            true,
        ),
        ("L4", "test_quarantined", &same, Some(LEGACY), false),
        (
            "L4 allowed",
            "test_quarantined",
            &same,
            Some(LegacyGate {
                quarantined: true,
                ..LEGACY
            }),
            true,
        ),
        (
            "L5 and L6, decided by the caller",
            "plain",
            &same,
            None,
            false,
        ),
    ];
    for (what, name, edit, legacy, counts) in cases {
        let f = fixture();
        let host = Host {
            fs: &f.fs,
            clock: &f.clock,
            fp: &f.faults,
        };
        let log = EvidenceLog::new(&f.home, &host);
        let gate = adopt_legacy_gate(&log, name, edit);
        append_carry_approval(&log, "rev1", &current, &gate, None);
        let expected = [GateExpectation {
            legacy,
            ..carry_expectation(&argv, &current, None)
        }];
        let result = log.verify_gate_bindings(&expected);
        assert_eq!(result.is_ok(), counts, "{what}: {result:?}");
        if let Err(error) = result {
            assert_eq!(error.code, "record.gate_missing", "{what}");
        }
        log.verify().expect("the chain stays valid");
    }
}

#[test]
fn approvals_are_counted_per_gate_record() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EvidenceLog::new(&f.home, &host);
    let digest = "ab".repeat(32);
    let current = carry_subject("c1", "t1");
    let expected = [carry_expectation(&digest, &current, None)];
    let first = append_carry_gate(&log, &current, "t1", &digest, 0);
    let second = append_carry_gate(&log, &current, "t1", &digest, 0);
    append_carry_approval(&log, "revB", &current, &second, None);
    log.verify_gate_bindings(&expected)
        .expect("an approval of the second pass counts");
    append_carry_approval(&log, "revA", &current, &first, None);
    let error = log
        .verify_gate_bindings_min(&expected, 2)
        .expect_err("approvals of two records do not add up");
    assert_eq!(error.code, "record.approvals_insufficient");
    append_carry_approval(&log, "revB", &current, &first, None);
    log.verify_gate_bindings_min(&expected, 2)
        .expect("one record has both");

    // The error is that of the record with the most approvers.
    let third = append_carry_gate(&log, &current, "t1", &digest, 0);
    append_carry_approval(&log, "revC", &current, &third, None);
    let error = log
        .verify_gate_bindings_min(&expected, 3)
        .expect_err("floor 3");
    assert!(error.message.contains("has 2 distinct"), "{error:?}");
}

#[test]
fn distinct_signing_keys_are_counted_per_gate_record() {
    let f = fixture();
    let host = Host {
        fs: &f.fs,
        clock: &f.clock,
        fp: &f.faults,
    };
    let log = EvidenceLog::new(&f.home, &host);
    let store = KeyStore::new(&f.home, &host);
    let keys = [store.keygen().expect("k1"), store.keygen().expect("k2")];
    let trusted = keys.each_ref().map(|key| TrustedPublicKey {
        id: key.id.clone(),
        public: key.public.clone(),
    });
    let digest = "ab".repeat(32);
    let current = carry_subject("c1", "t1");
    let expected = [carry_expectation(&digest, &current, None)];
    let first = append_carry_gate(&log, &current, "t1", &digest, 0);
    let second = append_carry_gate(&log, &current, "t1", &digest, 0);
    let approve = |gate: &str, reviewer: &str, key: usize| {
        let sig = store
            .sign_approval(&keys[key].id, gate, reviewer, &current)
            .expect("sign");
        append_carry_approval(&log, reviewer, &current, gate, Some(sig));
    };
    approve(&first, "revA", 0);
    approve(&first, "revB", 0);
    approve(&second, "revB", 1);
    let error = log
        .verify_gate_bindings_with_signing(&expected, 2, Some(&trusted))
        .expect_err("the second key signed another record");
    assert_eq!(error.code, "record.signature_duplicate_key");
    approve(&first, "revB", 1);
    log.verify_gate_bindings_with_signing(&expected, 2, Some(&trusted))
        .expect("two reviewers and two keys on one record");
}

#[test]
fn carried_gates_follow_the_same_settings_rules() {
    let argv = "ab".repeat(32);
    let origin = carry_subject("c0", "t0");
    let current = carry_subject("c1", "t1");
    for (origin_digest, legacy, counts) in [
        (Some("d1"), None, true),
        (Some("d2"), Some(LEGACY), false),
        (None, Some(LEGACY), true),
        (None, None, false),
    ] {
        let f = fixture();
        let host = Host {
            fs: &f.fs,
            clock: &f.clock,
            fp: &f.faults,
        };
        let log = EvidenceLog::new(&f.home, &host);
        let mut gate = body("gate", "s1");
        gate.subject = origin.clone();
        gate.proof = Some(declared_proof());
        gate.body = json!({
            "gate_name": "check",
            "argv_digest": argv,
            "commit_tree": "t0",
            "input_tree": "t0",
            "exit": 0,
        });
        if let Some(digest) = origin_digest {
            gate.body["gate_digest"] = json!(digest);
        }
        let origin_gate = log.append(gate).expect("origin gate").id;
        append_carry_approval(&log, "rev1", &origin, &origin_gate, None);
        append_gate_with(&log, Some(json!("d1")), None);
        let expected = [GateExpectation {
            gate_digest: "d1",
            carried: Some(CarriedGate {
                subject: &origin,
                commit_tree: "t0",
                legacy,
            }),
            ..carry_expectation(&argv, &current, None)
        }];
        let result = log.verify_gate_bindings(&expected);
        assert_eq!(result.is_ok(), counts, "{origin_digest:?}: {result:?}");
        if let Err(error) = result {
            assert_eq!(error.code, "record.approval_missing");
        }
    }
}
