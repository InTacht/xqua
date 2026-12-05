//! Run journal and deferred root-confirm tests (`xqua-phase2qb.md` section 12).

use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use xqua_cas::{
    Cas, Journal, RootId,
    hash::{hash, hex_encode},
    journal::{self, Draft, Kind, Tail},
};
use xqua_home::{Home, MapEnv};
use xqua_os::{DirEntry, FileMode, Fs, FsKind, Host, LockHandle, Meta, atomic_write};
use xqua_os_sim::{SimClock, SimFaults, SimFs, Suffix};

struct Fixture {
    fs: SimFs,
    clock: SimClock,
    faults: SimFaults,
    home: Home,
}

impl Fixture {
    fn new(grace_secs: u64) -> Self {
        let fs = SimFs::new();
        let clock = SimClock::new();
        let faults = SimFaults::new();
        let host = Host {
            fs: &fs,
            clock: &clock,
            fp: &faults,
        };
        let env = MapEnv::new().with_var("XQUA_HOME", "/xqua");
        let home = Home::resolve(&env, &host).expect("resolve");
        home.ensure(&host).expect("ensure");
        let cfg = format!("[gc]\ngrace_secs = {grace_secs}\n");
        atomic_write(
            &fs,
            &home.cas_tmp(),
            &home.path("config.toml"),
            cfg.as_bytes(),
            FileMode::Private,
        )
        .expect("config");
        Self {
            fs,
            clock,
            faults,
            home,
        }
    }

    fn host(&self) -> Host<'_> {
        Host {
            fs: &self.fs,
            clock: &self.clock,
            fp: &self.faults,
        }
    }
}

fn synced_line(nonce: &[u8; 16], end: u64) -> Vec<u8> {
    let check = hash("xqua/journal-synced/v1", &[nonce, &end.to_le_bytes()]);
    format!(
        "v1 {} {end} {}\n",
        hex_encode(nonce),
        &hex_encode(&check)[..16]
    )
    .into_bytes()
}

fn seg_path(home: &Home, n: u32) -> PathBuf {
    home.path("journal").join(format!("s{n:06}.jnl"))
}

fn marker_path(home: &Home, n: u32, ext: &str) -> PathBuf {
    home.path("journal").join(format!("s{n:06}.{ext}"))
}

fn rewrite_bytes(fs: &dyn Fs, path: &Path, bytes: &[u8]) {
    let mut w = fs
        .create_writer(path, FileMode::Private)
        .expect("create writer");
    w.write_all(bytes).expect("write");
}

fn append_ev(f: &Fixture, j: &Journal<'_>, tag: &str, commit: bool) -> journal::Appended {
    let mut drafted = false;
    let appended = j
        .append(&mut |tail| {
            if drafted {
                return Ok(None);
            }
            drafted = true;
            let seq = tail.es + 1;
            Ok(Some(Draft::event(
                seq,
                json!({"v": 1, "seq": seq, "kind": "test.ev", "tag": tag}),
            )))
        })
        .expect("append event");
    if commit {
        journal::commit(&f.fs, &appended).expect("commit");
    }
    appended
}

fn append_evid(
    f: &Fixture,
    j: &Journal<'_>,
    id: &str,
    blob_key: &str,
    commit: bool,
) -> journal::Appended {
    let mut drafted = false;
    let appended = j
        .append(&mut |tail| {
            if drafted {
                return Ok(None);
            }
            drafted = true;
            let seq = tail.vs + 1;
            Ok(Some(Draft::evidence(
                id,
                json!({"id": id, "seq": seq, "prev": tail.vid, "body": {"blob": blob_key}}),
            )))
        })
        .expect("append evidence");
    if commit {
        journal::commit(&f.fs, &appended).expect("commit");
    }
    appended
}

fn frame_offsets(bytes: &[u8]) -> Vec<(u64, u64)> {
    // Returns (start, end) of every frame after the 92-byte header.
    let mut out = Vec::new();
    let mut pos = 92usize;
    while pos + 68 <= bytes.len() {
        let len = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
        let end = pos + 68 + len;
        if end > bytes.len() {
            break;
        }
        out.push((pos as u64, end as u64));
        pos = end;
    }
    out
}

#[test]
fn test_journal_floor_never_zero() {
    // Part A: delete .synced and .end hint; a damaged base is Corrupt, never cut.
    let f = Fixture::new(3600);
    let host = f.host();
    let j = Journal::new(&f.home, &host);
    append_ev(&f, &j, "one", true);

    f.fs.remove_file(&marker_path(&f.home, 1, "synced"))
        .expect("drop synced");
    f.fs.remove_file(&marker_path(&f.home, 1, "end"))
        .expect("drop hint");

    let seg = seg_path(&f.home, 1);
    let mut bytes = f.fs.read(&seg).expect("read seg");
    // Byte 92 is the start of the base frame; corrupt its payload near the end of frame 0.
    let offsets = frame_offsets(&bytes);
    let (base_start, base_end) = offsets[0];
    assert_eq!(base_start, 92);
    bytes[(base_end - 2) as usize] ^= 0x55;
    rewrite_bytes(&f.fs, &seg, &bytes);

    assert_eq!(j.verify().expect("verify"), Some((1, 92)));
    let err = j
        .read(None, &|_| true)
        .expect_err("damaged base is corrupt");
    assert_eq!(err.code, "journal.corrupt");

    // Part B: delete .synced and .end hint; a torn first frame at H is cut at H, never 0.
    let f2 = Fixture::new(3600);
    let host2 = f2.host();
    let j2 = Journal::new(&f2.home, &host2);
    let a1 = append_ev(&f2, &j2, "first", false);
    let seg2 = seg_path(&f2.home, 1);
    let mut b2 = f2.fs.read(&seg2).expect("read seg2");
    let h = frame_offsets(&b2)[0].1;
    assert_eq!(a1.locs[0].offset, h);
    f2.fs
        .remove_file(&marker_path(&f2.home, 1, "synced"))
        .expect("drop synced");
    f2.fs
        .remove_file(&marker_path(&f2.home, 1, "end"))
        .expect("drop hint");
    // Tear the unsynced frame at H.
    let last = b2.len() - 1;
    b2[last] ^= 0xff;
    rewrite_bytes(&f2.fs, &seg2, &b2);

    let a2 = append_ev(&f2, &j2, "second", true);
    assert!(j2.verify().expect("verify").is_none());
    let log = j2.read(None, &|_| true).expect("read");
    let events: Vec<_> = log
        .frames
        .iter()
        .filter(|fr| fr.kind == Kind::Event)
        .collect();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].body["tag"], "second");
    assert_eq!(events[0].tail.es, 1);
    assert_eq!(a2.end, f2.fs.metadata(&seg2).expect("meta").len);
}

#[test]
fn test_journal_torn_then_valid_above_floor() {
    let f = Fixture::new(3600);
    let host = f.host();
    let j = Journal::new(&f.home, &host);
    // Commit one frame so floor F > H.
    let base_ev = append_ev(&f, &j, "durable", true);
    let floor = base_ev.end;

    // Three unsynced frames A, B, C above floor.
    let a = append_ev(&f, &j, "A", false);
    let b = append_ev(&f, &j, "B", false);
    let c = append_ev(&f, &j, "C", false);
    assert_eq!(a.locs[0].offset, floor);
    assert!(b.locs[0].offset > floor);

    let seg = seg_path(&f.home, 1);
    let mut bytes = f.fs.read(&seg).expect("read");
    // Zero A, keep B and C whole, keep .end hint naming C.
    bytes[a.locs[0].offset as usize..a.end as usize].fill(0);
    rewrite_bytes(&f.fs, &seg, &bytes);
    let hint = f.fs.read(&marker_path(&f.home, 1, "end")).expect("hint");
    assert_eq!(
        hint,
        format!("v2 {} {}\n", c.end, c.locs[0].offset).as_bytes()
    );

    // Next append cuts at A, records a Cut frame, and appends D cleanly.
    let d = append_ev(&f, &j, "D", true);
    assert!(d.end > floor);
    assert!(Cas::new(&f.home, &host).verify(true).expect("verify").ok());
    assert!(j.verify().expect("j verify").is_none());

    let log = j.read(None, &|_| true).expect("read");
    let tags: Vec<_> = log
        .frames
        .iter()
        .filter(|fr| fr.kind == Kind::Event)
        .map(|fr| fr.body["tag"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(tags, vec!["durable", "D"]);
    assert!(log.frames.iter().any(|fr| fr.kind == Kind::Cut));
}

#[test]
fn test_journal_torn_then_valid_at_floor() {
    let f = Fixture::new(3600);
    let host = f.host();
    let j = Journal::new(&f.home, &host);
    let ev0 = append_ev(&f, &j, "0", true);
    let floor = ev0.end;

    // Torn frame starts exactly at F with a valid frame after it -> cut at F.
    let a = append_ev(&f, &j, "A", false);
    let _b = append_ev(&f, &j, "B", false);
    assert_eq!(a.locs[0].offset, floor);

    let seg = seg_path(&f.home, 1);
    let mut bytes = f.fs.read(&seg).expect("read");
    bytes[floor as usize] ^= 0x01;
    rewrite_bytes(&f.fs, &seg, &bytes);

    let c = append_ev(&f, &j, "C", true);
    assert!(c.end > floor);
    assert!(j.verify().expect("verify").is_none());

    // One byte below: damage the last byte of the frame ending at F -> Corrupt.
    let f2 = Fixture::new(3600);
    let host2 = f2.host();
    let j2 = Journal::new(&f2.home, &host2);
    let ev1 = append_ev(&f2, &j2, "durable-1", true);
    let seg2 = seg_path(&f2.home, 1);
    let mut b2 = f2.fs.read(&seg2).expect("read");
    let last_byte_below_floor = (ev1.end - 1) as usize;
    b2[last_byte_below_floor] ^= 0x01;
    rewrite_bytes(&f2.fs, &seg2, &b2);

    assert_eq!(j2.verify().expect("verify"), Some((1, ev1.locs[0].offset)));
    assert_eq!(
        j2.read(None, &|_| true).expect_err("corrupt").code,
        "journal.corrupt"
    );
}

#[test]
fn test_journal_hint_is_not_a_proof() {
    // Case A: durable hint naming full length over a zero-filled tail -> cut.
    let f = Fixture::new(3600);
    let host = f.host();
    let j = Journal::new(&f.home, &host);
    let ev0 = append_ev(&f, &j, "base-ev", true);
    let seg = seg_path(&f.home, 1);
    let mut bytes = f.fs.read(&seg).expect("read");
    let start = bytes.len() as u64;
    bytes.extend_from_slice(&[0u8; 160]);
    let full_len = bytes.len() as u64;
    rewrite_bytes(&f.fs, &seg, &bytes);
    atomic_write(
        &f.fs,
        &f.home.cas_tmp(),
        &marker_path(&f.home, 1, "end"),
        format!("v2 {full_len} {start}\n").as_bytes(),
        FileMode::Private,
    )
    .expect("durable hint");

    let ev1 = append_ev(&f, &j, "after-zeros", true);
    assert!(j.verify().expect("verify").is_none());
    assert!(ev1.end < full_len + 200);
    let log = j.read(None, &|_| true).expect("read");
    let cut = log
        .frames
        .iter()
        .find(|fr| fr.kind == Kind::Cut)
        .expect("cut frame");
    assert_eq!(cut.body["offset"], ev0.end);
    assert_eq!(cut.body["dropped_bytes"], 160);

    // Case B: durable hint naming valid last frame over an earlier torn frame above F -> cut.
    let f2 = Fixture::new(3600);
    let host2 = f2.host();
    let j2 = Journal::new(&f2.home, &host2);
    let d0 = append_ev(&f2, &j2, "d0", true);
    let t1 = append_ev(&f2, &j2, "t1", false);
    let t2 = append_ev(&f2, &j2, "t2", false);
    let seg2 = seg_path(&f2.home, 1);
    let mut b2 = f2.fs.read(&seg2).expect("read");
    b2[t1.locs[0].offset as usize + 5] ^= 0xff;
    rewrite_bytes(&f2.fs, &seg2, &b2);
    atomic_write(
        &f2.fs,
        &f2.home.cas_tmp(),
        &marker_path(&f2.home, 1, "end"),
        format!("v2 {} {}\n", t2.end, t2.locs[0].offset).as_bytes(),
        FileMode::Private,
    )
    .expect("durable hint");

    append_ev(&f2, &j2, "after-torn", true);
    let log2 = j2.read(None, &|_| true).expect("read");
    let cut2 = log2
        .frames
        .iter()
        .find(|fr| fr.kind == Kind::Cut)
        .expect("cut frame");
    assert_eq!(cut2.body["offset"], d0.end);

    // Ruling Y4: missing/bad hint with no frame in F..L scans H..L once and rewrites hint.
    f2.fs
        .remove_file(&marker_path(&f2.home, 1, "end"))
        .expect("drop hint");
    let mut empty = false;
    j2.append(&mut |_| {
        let _ = &mut empty;
        Ok(None)
    })
    .expect("no-op append");
    assert!(
        f2.fs.exists(&marker_path(&f2.home, 1, "end")),
        "Y4 must rewrite missing hint"
    );
}

#[test]
fn test_journal_embedded_synced_end() {
    let f = Fixture::new(3600);
    let host = f.host();
    let j = Journal::new(&f.home, &host);
    let g1 = append_ev(&f, &j, "g1", true);
    let g2 = append_ev(&f, &j, "g2", true);
    let seg = seg_path(&f.home, 1);
    let bytes_orig = f.fs.read(&seg).expect("read");
    let h = frame_offsets(&bytes_orig)[0].1;

    // Make .synced stale by one group (back to H).
    rewrite_bytes(
        &f.fs,
        &marker_path(&f.home, 1, "synced"),
        &synced_line(&g1.nonce, h),
    );
    // Damage g1 (in the older group H..g1.end); g2 still carries se == g1.end!
    let mut bytes = bytes_orig.clone();
    bytes[(g1.locs[0].offset + 70) as usize] ^= 0x22;
    rewrite_bytes(&f.fs, &seg, &bytes);

    // Reader/verify sees g1 below floor F = g2.se = g1.end -> journal.corrupt!
    assert_eq!(j.verify().expect("verify"), Some((1, h)));
    assert_eq!(
        j.read(None, &|_| true).expect_err("corrupt").code,
        "journal.corrupt"
    );
    // Append (ruling Y2) scans F..L = g1.end..g2.end and does NOT cut g1.
    assert_eq!(f.fs.metadata(&seg).expect("meta").len, g2.end);

    // Now ALSO tear g2 (the last frame): hint fails, floor drops to H, and
    // section 5.6 ceiling cuts at H, losing both g1 and g2.
    bytes[(g2.end - 1) as usize] ^= 0x44;
    rewrite_bytes(&f.fs, &seg, &bytes);
    let g3 = append_ev(&f, &j, "g3", true);
    assert!(j.verify().expect("verify").is_none());
    let log = j.read(None, &|_| true).expect("read");
    let cut = log
        .frames
        .iter()
        .find(|fr| fr.kind == Kind::Cut)
        .expect("cut frame");
    assert_eq!(cut.body["offset"], h);
    assert_eq!(cut.body["dropped_bytes"], g2.end - h);
    let tags: Vec<_> = log
        .frames
        .iter()
        .filter(|fr| fr.kind == Kind::Event)
        .map(|fr| fr.body["tag"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(tags, vec!["g3"]);
    assert!(g3.end > h);
}

#[test]
fn test_journal_synced_rejects_torn_and_foreign() {
    let other_nonce = [0xabu8; 16];
    for idx in 0..3 {
        let f = Fixture::new(3600);
        let host = f.host();
        let j = Journal::new(&f.home, &host);
        let ev1 = append_ev(&f, &j, "ev1", true);
        let seg = seg_path(&f.home, 1);
        let h = frame_offsets(&f.fs.read(&seg).expect("read"))[0].1;

        let line = match idx {
            0 => {
                let mut l = synced_line(&ev1.nonce, ev1.end);
                let n = l.len();
                l[n - 2] = if l[n - 2] == b'0' { b'1' } else { b'0' };
                l
            }
            1 => b"v1 trunc".to_vec(),
            _ => synced_line(&other_nonce, ev1.end),
        };
        rewrite_bytes(&f.fs, &marker_path(&f.home, 1, "synced"), &line);
        f.fs.remove_file(&marker_path(&f.home, 1, "end"))
            .expect("drop hint");

        // Tear ev1 (at H): if .synced were trusted, floor would be ev1.end > H and
        // verify would report Corrupt; because .synced is rejected, floor is H
        // and the next append cuts at H cleanly.
        let mut bytes = f.fs.read(&seg).expect("read");
        bytes[(ev1.end - 1) as usize] ^= 0xff;
        rewrite_bytes(&f.fs, &seg, &bytes);

        append_ev(&f, &j, "after", true);
        assert!(j.verify().expect("verify").is_none());
        let log = j.read(None, &|_| true).expect("read");
        let cut = log
            .frames
            .iter()
            .find(|fr| fr.kind == Kind::Cut)
            .expect("cut");
        assert_eq!(cut.body["offset"], h);
    }

    // Ruling Y5: commit after repair truncated or rotated the segment fails journal.commit_lost.
    let f = Fixture::new(3600);
    let host = f.host();
    let j = Journal::new(&f.home, &host);
    let ev1 = append_ev(&f, &j, "before-repair", true);
    let ev2 = append_ev(&f, &j, "lost-under-commit", false);
    // Simulate repair shortening the segment below ev2.end before commit runs.
    let seg = seg_path(&f.home, 1);
    f.fs.truncate(&seg, ev1.end).expect("truncate");
    let err = journal::commit(&f.fs, &ev2).expect_err("commit lost");
    assert_eq!(err.code, "journal.commit_lost");
    let synced_txt = String::from_utf8(
        f.fs.read(&marker_path(&f.home, 1, "synced"))
            .expect("synced"),
    )
    .expect("utf8");
    assert_eq!(
        synced_txt.as_bytes(),
        synced_line(&ev1.nonce, ev1.end).as_slice()
    );
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ServedRecord {
    es: u64,
    vs: u64,
    vid: String,
    kind: &'static str,
    body: Value,
}

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Event => "event",
        Kind::Evidence => "evidence",
        Kind::Receipt => "receipt",
        Kind::Base => "base",
        Kind::Cut => "cut",
    }
}

fn read_ledger(j: &Journal<'_>) -> Vec<ServedRecord> {
    let log = j.read(None, &|_| true).expect("read");
    let mut prev_es = log.base.es;
    let mut prev_vs = log.base.vs;
    let mut prev_vid = log.base.vid.clone();
    let mut out = Vec::new();
    for fr in &log.frames {
        if fr.after_gap {
            assert!(fr.tail.es >= prev_es, "gap es monotonic");
            assert!(fr.tail.vs >= prev_vs, "gap vs monotonic");
        } else {
            match fr.kind {
                Kind::Event => {
                    assert_eq!(fr.tail.es, prev_es + 1, "I3 event dense");
                    assert_eq!(fr.tail.vs, prev_vs);
                }
                Kind::Evidence => {
                    assert_eq!(fr.tail.vs, prev_vs + 1, "I3 evidence dense");
                    assert_eq!(fr.tail.es, prev_es);
                }
                Kind::Receipt | Kind::Cut => {
                    assert_eq!(fr.tail.es, prev_es);
                    assert_eq!(fr.tail.vs, prev_vs);
                    assert_eq!(fr.tail.vid, prev_vid);
                }
                Kind::Base => {}
            }
        }
        prev_es = fr.tail.es;
        prev_vs = fr.tail.vs;
        prev_vid = fr.tail.vid.clone();
        if matches!(fr.kind, Kind::Event | Kind::Evidence) {
            out.push(ServedRecord {
                es: fr.tail.es,
                vs: fr.tail.vs,
                vid: fr.tail.vid.clone(),
                kind: kind_name(fr.kind),
                body: fr.body.clone(),
            });
        }
    }
    out
}

fn assert_prefix_kept(served: &[ServedRecord], recovered: &[ServedRecord]) {
    assert!(
        recovered.len() >= served.len(),
        "I1/Theorem B: served frames lost: served={} recovered={}",
        served.len(),
        recovered.len()
    );
    for (i, s) in served.iter().enumerate() {
        assert_eq!(
            &recovered[i], s,
            "I2: served frame {i} diverged after crash/recovery"
        );
    }
}

#[test]
fn test_journal_crash_points() {
    type SuffixPlan = fn(&[u8]) -> Suffix;
    let plans: &[(&str, SuffixPlan)] = &[
        ("keep", |_| Suffix::Keep),
        ("zero", |_| Suffix::Zero),
        ("drop", |_| Suffix::Drop),
        ("edit-half", |tail| {
            let half = tail.len() / 2;
            Suffix::Edit(vec![0u8; half])
        }),
    ];

    // 1. Byte-level append failpoints across every byte of a small frame.
    let probe = Fixture::new(3600);
    let probe_host = probe.host();
    let probe_j = Journal::new(&probe.home, &probe_host);
    let sample = append_ev(&probe, &probe_j, "x", true);
    let frame_len = (sample.end - sample.locs[0].offset) as usize;
    assert!(frame_len < 512);

    for byte_at in (0..frame_len)
        .step_by(7)
        .chain([0, 1, 67, 68, frame_len - 1])
    {
        for (plan_name, plan_fn) in plans {
            let f = Fixture::new(3600);
            let host = f.host();
            let j = Journal::new(&f.home, &host);
            append_ev(&f, &j, "durable-0", true);
            let served = read_ledger(&j);

            let point = format!("journal.append.byte.{byte_at}");
            f.faults.crash_on(&point, f.faults.count(&point) + 1);
            let mut drafted = false;
            let err = j
                .append(&mut |tail| {
                    if drafted {
                        return Ok(None);
                    }
                    drafted = true;
                    let seq = tail.es + 1;
                    Ok(Some(Draft::event(
                        seq,
                        json!({"v": 1, "seq": seq, "kind": "test.ev", "tag": "x"}),
                    )))
                })
                .expect_err("byte failpoint");
            assert_eq!(err.code, "os.failpoint_crash", "{point} {plan_name}");

            f.fs.power_loss(|_, tail| plan_fn(tail));
            append_ev(&f, &j, "after", true);
            assert!(j.verify().expect("verify").is_none(), "{point} {plan_name}");
            let recovered = read_ledger(&j);
            assert_prefix_kept(&served, &recovered);
            assert_eq!(recovered.last().unwrap().body["tag"], "after");
        }
    }

    let try_append = |j: &Journal<'_>, tag: &str| {
        let mut drafted = false;
        j.append(&mut |tail| {
            if drafted {
                return Ok(None);
            }
            drafted = true;
            let seq = tail.es + 1;
            Ok(Some(Draft::event(
                seq,
                json!({"v": 1, "seq": seq, "kind": "test.ev", "tag": tag}),
            )))
        })
    };

    // 2. Step failpoints across creation, append, cut, and roll (6.1 & 6.3).
    let steps = [
        "create.temp",
        "create.rename",
        "create.dir",
        "create.synced",
        "append.frame",
        "append.hint",
        "cut.before",
        "cut.truncated",
        "prove.synced",
        "cut.synced",
        "roll.synced_file",
        "roll.synced",
        "roll.sealed",
    ];
    for step in steps {
        for (plan_name, plan_fn) in plans {
            let f = Fixture::new(3600);
            let host = f.host();
            let j = Journal::new(&f.home, &host).with_roll_bytes(600);
            let point = format!("journal.step.{step}");

            let served = match step {
                "create.temp" | "create.rename" | "create.dir" | "create.synced" => {
                    f.faults.crash_on(&point, f.faults.count(&point) + 1);
                    let err = try_append(&j, "c").expect_err("create crash");
                    assert_eq!(err.code, "os.failpoint_crash", "{step} {plan_name}");
                    Vec::new()
                }
                "append.frame" | "append.hint" => {
                    append_ev(&f, &j, "base-1", true);
                    let served = read_ledger(&j);
                    f.faults.crash_on(&point, f.faults.count(&point) + 1);
                    let err = try_append(&j, "crashed").expect_err("append crash");
                    assert_eq!(err.code, "os.failpoint_crash", "{step} {plan_name}");
                    served
                }
                "cut.before" | "cut.truncated" | "prove.synced" | "cut.synced" => {
                    append_ev(&f, &j, "base-1", true);
                    let served = read_ledger(&j);
                    let torn = append_ev(&f, &j, "torn", false);
                    let seg = seg_path(&f.home, 1);
                    let bytes = f.fs.read(&seg).expect("read");
                    let mut torn_tail = bytes[torn.locs[0].offset as usize..].to_vec();
                    let last = torn_tail.len() - 1;
                    torn_tail[last] ^= 0xff;
                    f.fs.truncate(&seg, torn.locs[0].offset).expect("truncate");
                    f.fs.append(&seg, &torn_tail).expect("append torn");
                    if step == "prove.synced" {
                        f.fs.remove_file(&marker_path(&f.home, 1, "synced"))
                            .expect("drop synced");
                    }
                    f.faults.crash_on(&point, f.faults.count(&point) + 1);
                    let err = try_append(&j, "next").expect_err("cut crash");
                    assert_eq!(err.code, "os.failpoint_crash", "{step} {plan_name}");
                    served
                }
                "roll.synced_file" | "roll.synced" | "roll.sealed" => {
                    for i in 0..3 {
                        append_ev(&f, &j, &format!("r{i}"), true);
                    }
                    assert!(
                        f.fs.metadata(&seg_path(&f.home, 1)).expect("len").len >= 600,
                        "segment 1 must reach roll threshold"
                    );
                    let served = read_ledger(&j);
                    f.faults.crash_on(&point, f.faults.count(&point) + 1);
                    let err = try_append(&j, "rolled").expect_err("roll crash");
                    assert_eq!(err.code, "os.failpoint_crash", "{step} {plan_name}");
                    served
                }
                _ => unreachable!(),
            };

            f.fs.power_loss(|_, tail| plan_fn(tail));
            append_ev(&f, &j, "recover", true);
            assert!(j.verify().expect("verify").is_none(), "{step} {plan_name}");
            let recovered = read_ledger(&j);
            assert_prefix_kept(&served, &recovered);
            assert_eq!(recovered.last().unwrap().body["tag"], "recover");
        }
    }

    // 3. Ruling X11: kill after rename, second process appends and commits, then
    // power loss dropping pending directory entries, for creation, roll, cut, repair, rebase.
    for scenario in ["creation", "roll", "cut", "repair", "rebase"] {
        let f = Fixture::new(3600);
        let host = f.host();
        let j = Journal::new(&f.home, &host).with_roll_bytes(600);

        match scenario {
            "creation" => {
                let pt = "journal.step.create.rename";
                f.faults.crash_on(pt, f.faults.count(pt) + 1);
                assert_eq!(
                    try_append(&j, "p1").expect_err("p1 crash").code,
                    "os.failpoint_crash"
                );
                // Second process appends and commits (X2 proves the dir entry).
                append_ev(&f, &j, "p2", true);
            }
            "roll" => {
                for i in 0..3 {
                    append_ev(&f, &j, &format!("pre-{i}"), true);
                }
                let pt = "journal.step.create.rename";
                f.faults.crash_on(pt, f.faults.count(pt) + 1);
                assert_eq!(
                    try_append(&j, "p1-roll").expect_err("p1 roll crash").code,
                    "os.failpoint_crash"
                );
                append_ev(&f, &j, "p2-roll", true);
            }
            "cut" => {
                append_ev(&f, &j, "pre", true);
                let torn = append_ev(&f, &j, "torn", false);
                let seg = seg_path(&f.home, 1);
                let bytes = f.fs.read(&seg).expect("read");
                let mut torn_tail = bytes[torn.locs[0].offset as usize..].to_vec();
                let last = torn_tail.len() - 1;
                torn_tail[last] ^= 0xff;
                f.fs.truncate(&seg, torn.locs[0].offset).expect("truncate");
                f.fs.append(&seg, &torn_tail).expect("append torn");
                let pt = "journal.step.cut.truncated";
                f.faults.crash_on(pt, f.faults.count(pt) + 1);
                assert_eq!(
                    try_append(&j, "p1-cut").expect_err("p1 cut crash").code,
                    "os.failpoint_crash"
                );
                append_ev(&f, &j, "p2-cut", true);
            }
            "repair" => {
                let e1 = append_ev(&f, &j, "ok-1", true);
                let _e2 = append_ev(&f, &j, "bad-2", true);
                let seg = seg_path(&f.home, 1);
                let mut bytes = f.fs.read(&seg).expect("read");
                bytes[(e1.end + 70) as usize] ^= 0x33;
                rewrite_bytes(&f.fs, &seg, &bytes);
                let pt = "journal.step.create.rename";
                f.faults.crash_on(pt, f.faults.count(pt) + 1);
                assert_eq!(
                    j.writer()
                        .expect("writer")
                        .repair()
                        .expect_err("repair crash")
                        .code,
                    "os.failpoint_crash"
                );
                append_ev(&f, &j, "p2-repair", true);
            }
            "rebase" => {
                let pt = "journal.step.create.rename";
                f.faults.crash_on(pt, f.faults.count(pt) + 1);
                assert_eq!(
                    j.writer()
                        .expect("writer")
                        .rebase(&Tail {
                            es: 5,
                            vs: 2,
                            vid: "evid-2".to_string(),
                        })
                        .expect_err("rebase crash")
                        .code,
                    "os.failpoint_crash"
                );
                let app = try_append(&j, "p2-rebase").expect("append");
                journal::commit(&f.fs, &app).expect("commit");
            }
            _ => unreachable!(),
        }

        let served = read_ledger(&j);
        // Power loss drops any un-synced dir entries and drops unsynced tails.
        f.fs.power_loss(|_, _| Suffix::Drop);
        assert!(j.verify().expect("verify").is_none(), "{scenario}");
        let recovered = read_ledger(&j);
        assert_prefix_kept(&served, &recovered);
        // Next append never reuses any served sequence.
        let prev_es = recovered.last().map_or(0, |r| r.es);
        append_ev(&f, &j, "post-x11", true);
        let after = read_ledger(&j);
        assert_eq!(after.last().unwrap().es, prev_es + 1, "{scenario}");
    }

    // Failure below the floor is never cut (Guard I4).
    let f_floor = Fixture::new(3600);
    let h_floor = f_floor.host();
    let j_floor = Journal::new(&f_floor.home, &h_floor);
    let ev_d = append_ev(&f_floor, &j_floor, "durable", true);
    let seg_f = seg_path(&f_floor.home, 1);
    let mut b_f = f_floor.fs.read(&seg_f).expect("read");
    b_f[(ev_d.locs[0].offset + 70) as usize] ^= 0x01;
    rewrite_bytes(&f_floor.fs, &seg_f, &b_f);
    assert_eq!(
        j_floor.verify().expect("verify"),
        Some((1, ev_d.locs[0].offset))
    );
    assert_eq!(
        j_floor.read(None, &|_| true).expect_err("corrupt").code,
        "journal.corrupt"
    );
}

struct ReaderTestFs {
    inner: SimFs,
    ops: Mutex<Vec<String>>,
    fail_next_sync_file: AtomicBool,
    roll_on_read_done: AtomicBool,
    roll_action: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl ReaderTestFs {
    fn new(inner: SimFs) -> Self {
        Self {
            inner,
            ops: Mutex::new(Vec::new()),
            fail_next_sync_file: AtomicBool::new(false),
            roll_on_read_done: AtomicBool::new(false),
            roll_action: Mutex::new(None),
        }
    }

    fn take_ops(&self) -> Vec<String> {
        std::mem::take(&mut *self.ops.lock().expect("ops"))
    }
}

impl Fs for ReaderTestFs {
    fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
        self.inner.read(p)
    }
    fn open_read(&self, p: &Path) -> io::Result<Box<dyn Read>> {
        self.inner.open_read(p)
    }
    fn read_range(&self, p: &Path, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let out = self.inner.read_range(p, offset, len)?;
        let action = if p
            .file_name()
            .is_some_and(|n| n.to_string_lossy() == "s000001.jnl")
            && offset >= 92
        {
            self.roll_action.lock().expect("roll").take()
        } else {
            None
        };
        if let Some(action) = action {
            self.roll_on_read_done.store(true, Ordering::SeqCst);
            action();
        }
        Ok(out)
    }
    fn read_dir(&self, p: &Path) -> io::Result<Vec<DirEntry>> {
        self.inner.read_dir(p)
    }
    fn metadata(&self, p: &Path) -> io::Result<Meta> {
        self.inner.metadata(p)
    }
    fn create_dir_all(&self, p: &Path) -> io::Result<()> {
        self.inner.create_dir_all(p)
    }
    fn write_new(&self, p: &Path, bytes: &[u8], mode: FileMode) -> io::Result<()> {
        self.inner.write_new(p, bytes, mode)
    }
    fn create_writer(&self, p: &Path, mode: FileMode) -> io::Result<Box<dyn Write>> {
        self.inner.create_writer(p, mode)
    }
    fn append(&self, p: &Path, bytes: &[u8]) -> io::Result<()> {
        self.inner.append(p, bytes)
    }
    fn truncate(&self, p: &Path, len: u64) -> io::Result<()> {
        self.inner.truncate(p, len)
    }
    fn sync_file(&self, p: &Path) -> io::Result<()> {
        if self.fail_next_sync_file.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("injected sync_file failure"));
        }
        self.ops.lock().expect("ops").push(format!(
            "sync_file:{}",
            p.file_name().unwrap().to_string_lossy()
        ));
        self.inner.sync_file(p)
    }
    fn sync_dir(&self, p: &Path) -> io::Result<()> {
        self.ops.lock().expect("ops").push(format!(
            "sync_dir:{}",
            p.file_name().unwrap().to_string_lossy()
        ));
        self.inner.sync_dir(p)
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.inner.rename(from, to)
    }
    fn remove_file(&self, p: &Path) -> io::Result<()> {
        self.inner.remove_file(p)
    }
    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.inner.hard_link(from, to)
    }
    fn set_readonly(&self, p: &Path, on: bool) -> io::Result<()> {
        self.inner.set_readonly(p, on)
    }
    fn fs_kind(&self, p: &Path) -> io::Result<FsKind> {
        self.inner.fs_kind(p)
    }
    fn open_lock(&self, p: &Path) -> io::Result<Box<dyn LockHandle>> {
        self.inner.open_lock(p)
    }
}

#[test]
fn test_journal_reader_fsyncs_before_serving() {
    let f = Fixture::new(3600);
    let decorator = ReaderTestFs::new(SimFs::new());
    let host = Host {
        fs: &decorator,
        clock: &f.clock,
        fp: &f.faults,
    };
    let env = MapEnv::new().with_var("XQUA_HOME", "/xqua");
    let home = Home::resolve(&env, &host).expect("resolve");
    home.ensure(&host).expect("ensure");
    let j = Journal::new(&home, &host);

    // Append frame 1 unsynced (above floor H).
    let mut drafted = false;
    j.append(&mut |tail| {
        if drafted {
            return Ok(None);
        }
        drafted = true;
        Ok(Some(Draft::event(
            tail.es + 1,
            json!({"v": 1, "seq": 1, "kind": "test.ev", "tag": "unsynced-1"}),
        )))
    })
    .expect("append");
    decorator.take_ops();

    // Reader must sync_file(s000001.jnl) before serving frame 1.
    let log = j.read(None, &|_| true).expect("read");
    assert_eq!(
        log.frames
            .iter()
            .filter(|fr| fr.kind == Kind::Event)
            .count(),
        1
    );
    assert!(
        decorator
            .take_ops()
            .contains(&"sync_file:s000001.jnl".to_string()),
        "reader must fsync segment before serving unsynced frames"
    );

    // Failing fsync returns journal.sync and serves nothing above floor.
    let mut drafted2 = false;
    j.append(&mut |tail| {
        if drafted2 {
            return Ok(None);
        }
        drafted2 = true;
        Ok(Some(Draft::event(
            tail.es + 1,
            json!({"v": 1, "seq": 2, "kind": "test.ev", "tag": "unsynced-2"}),
        )))
    })
    .expect("append 2");
    decorator.fail_next_sync_file.store(true, Ordering::SeqCst);
    let err = j.read(None, &|_| true).expect_err("sync error");
    assert_eq!(err.code, "journal.sync");

    // Ruling X2: missing .synced even when end == floor triggers sync_file + sync_dir.
    let j_sync = Journal::new(&home, &host);
    let log_ok = j_sync.read(None, &|_| true).expect("read ok");
    let _ = log_ok;
    decorator
        .remove_file(&marker_path(&home, 1, "synced"))
        .expect("drop synced");
    decorator.take_ops();
    j_sync.read(None, &|_| true).expect("x2 prove");
    let ops = decorator.take_ops();
    assert!(ops.contains(&"sync_file:s000001.jnl".to_string()));
    assert!(ops.contains(&"sync_dir:journal".to_string()));
    assert!(decorator.read(&marker_path(&home, 1, "synced")).is_ok());

    // Ruling X8: a roll between reading segment 1 and walk exit causes re-read of segment 2.
    let f_x8 = Fixture::new(3600);
    let dec_x8 = Arc::new(ReaderTestFs::new(SimFs::new()));
    let host_x8 = Host {
        fs: dec_x8.as_ref(),
        clock: &f_x8.clock,
        fp: &f_x8.faults,
    };
    let home_x8 = Home::resolve(&env, &host_x8).expect("resolve");
    home_x8.ensure(&host_x8).expect("ensure");
    let j_x8 = Journal::new(&home_x8, &host_x8).with_roll_bytes(600);
    for i in 0..3 {
        let mut d = false;
        let app = j_x8
            .append(&mut |tail| {
                if d {
                    return Ok(None);
                }
                d = true;
                let seq = tail.es + 1;
                Ok(Some(Draft::event(
                    seq,
                    json!({"v": 1, "seq": seq, "kind": "test.ev", "tag": format!("x8-{i}")}),
                )))
            })
            .expect("append");
        journal::commit(dec_x8.as_ref(), &app).expect("commit");
    }
    let home_clone = home_x8.clone();
    let dec_clone = Arc::clone(&dec_x8);
    *dec_x8.roll_action.lock().expect("roll") = Some(Box::new(move || {
        let clock = SimClock::new();
        let faults = SimFaults::new();
        let h = Host {
            fs: dec_clone.as_ref(),
            clock: &clock,
            fp: &faults,
        };
        let j2 = Journal::new(&home_clone, &h).with_roll_bytes(100);
        let mut d = false;
        let app = j2
            .append(&mut |tail| {
                if d {
                    return Ok(None);
                }
                d = true;
                let seq = tail.es + 1;
                Ok(Some(Draft::event(
                    seq,
                    json!({"v": 1, "seq": seq, "kind": "test.ev", "tag": "x8-seg2"}),
                )))
            })
            .expect("roll append");
        journal::commit(dec_clone.as_ref(), &app).expect("commit seg2");
    }));
    let log_x8 = j_x8.read(None, &|_| true).expect("x8 read");
    let tags: Vec<_> = log_x8
        .frames
        .iter()
        .filter(|fr| fr.kind == Kind::Event)
        .map(|fr| fr.body["tag"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(tags, vec!["x8-0", "x8-1", "x8-2", "x8-seg2"]);
}

#[test]
fn test_journal_readers_fail_closed() {
    let f = Fixture::new(0);
    let host = f.host();
    let cas = Cas::new(&f.home, &host);
    let blob = cas.put_blob(b"unreachable-except-corrupt").expect("blob");
    let j = Journal::new(&f.home, &host);
    let ev1 = append_ev(&f, &j, "first", true);
    let _ev2 = append_ev(&f, &j, "second", true);

    // Damage 1 byte of frame 1 below floor.
    let seg = seg_path(&f.home, 1);
    let mut bytes = f.fs.read(&seg).expect("read");
    bytes[(ev1.locs[0].offset + 70) as usize] ^= 0x01;
    rewrite_bytes(&f.fs, &seg, &bytes);

    // Ruling Y2: every reader fails closed; Cas::gc fails closed and sweeps nothing.
    assert_eq!(
        j.read(None, &|_| true).expect_err("read").code,
        "journal.corrupt"
    );
    assert_eq!(
        j.peek(None, &|_| true).expect_err("peek").code,
        "journal.corrupt"
    );
    assert_eq!(j.verify().expect("verify"), Some((1, ev1.locs[0].offset)));
    let report = cas.verify(false).expect("cas verify");
    assert!(!report.ok());
    assert_eq!(report.journal_corrupt, Some((1, ev1.locs[0].offset)));
    let gc_err = cas.gc(false).expect_err("gc fails closed");
    assert_eq!(gc_err.code, "journal.corrupt");
    assert!(cas.key_exists(blob.as_str()).expect("blob not swept"));
}

struct RollOrderFs {
    inner: SimFs,
    events: Mutex<Vec<String>>,
    temps: Mutex<BTreeMap<PathBuf, String>>,
}

impl RollOrderFs {
    fn new() -> Self {
        Self {
            inner: SimFs::new(),
            events: Mutex::new(Vec::new()),
            temps: Mutex::new(BTreeMap::new()),
        }
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.events.lock().expect("events"))
    }
}

impl Fs for RollOrderFs {
    fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
        self.inner.read(p)
    }
    fn open_read(&self, p: &Path) -> io::Result<Box<dyn Read>> {
        self.inner.open_read(p)
    }
    fn read_dir(&self, p: &Path) -> io::Result<Vec<DirEntry>> {
        self.inner.read_dir(p)
    }
    fn metadata(&self, p: &Path) -> io::Result<Meta> {
        self.inner.metadata(p)
    }
    fn create_dir_all(&self, p: &Path) -> io::Result<()> {
        self.inner.create_dir_all(p)
    }
    fn write_new(&self, p: &Path, bytes: &[u8], mode: FileMode) -> io::Result<()> {
        if p.extension().is_some_and(|e| e == "part") {
            let tag = String::from_utf8_lossy(bytes).into_owned();
            self.temps
                .lock()
                .expect("temps")
                .insert(p.to_path_buf(), tag);
        }
        self.inner.write_new(p, bytes, mode)
    }
    fn create_writer(&self, p: &Path, mode: FileMode) -> io::Result<Box<dyn Write>> {
        self.inner.create_writer(p, mode)
    }
    fn append(&self, p: &Path, bytes: &[u8]) -> io::Result<()> {
        self.events.lock().expect("events").push(format!(
            "append:{}",
            p.file_name().unwrap().to_string_lossy()
        ));
        self.inner.append(p, bytes)
    }
    fn truncate(&self, p: &Path, len: u64) -> io::Result<()> {
        self.inner.truncate(p, len)
    }
    fn sync_file(&self, p: &Path) -> io::Result<()> {
        let label = if p.extension().is_some_and(|e| e == "part") {
            "part".to_string()
        } else {
            p.file_name().unwrap().to_string_lossy().into_owned()
        };
        self.events
            .lock()
            .expect("events")
            .push(format!("sync_file:{label}"));
        self.inner.sync_file(p)
    }
    fn sync_dir(&self, p: &Path) -> io::Result<()> {
        self.events.lock().expect("events").push(format!(
            "sync_dir:{}",
            p.file_name().unwrap().to_string_lossy()
        ));
        self.inner.sync_dir(p)
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.events.lock().expect("events").push(format!(
            "rename:{}",
            to.file_name().unwrap().to_string_lossy()
        ));
        self.inner.rename(from, to)
    }
    fn remove_file(&self, p: &Path) -> io::Result<()> {
        self.inner.remove_file(p)
    }
    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.inner.hard_link(from, to)
    }
    fn set_readonly(&self, p: &Path, on: bool) -> io::Result<()> {
        self.inner.set_readonly(p, on)
    }
    fn fs_kind(&self, p: &Path) -> io::Result<FsKind> {
        self.inner.fs_kind(p)
    }
    fn open_lock(&self, p: &Path) -> io::Result<Box<dyn LockHandle>> {
        self.inner.open_lock(p)
    }
}

#[test]
fn test_journal_dir_fsync_before_first_commit() {
    let fs = RollOrderFs::new();
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let host = Host {
        fs: &fs,
        clock: &clock,
        fp: &faults,
    };
    let env = MapEnv::new().with_var("XQUA_HOME", "/xqua");
    let home = Home::resolve(&env, &host).expect("resolve");
    home.ensure(&host).expect("ensure");
    fs.take();

    let j = Journal::new(&home, &host);
    let mut d = false;
    let app = j
        .append(&mut |tail| {
            if d {
                return Ok(None);
            }
            d = true;
            Ok(Some(Draft::event(
                tail.es + 1,
                json!({"v": 1, "seq": 1, "kind": "test.ev"}),
            )))
        })
        .expect("append");
    journal::commit(&fs, &app).expect("commit");
    let events = fs.take();

    let pos_rename = events
        .iter()
        .position(|e| e == "rename:s000001.jnl")
        .expect("rename seg 1");
    let pos_sync_dir = events
        .iter()
        .position(|e| e == "sync_dir:journal")
        .expect("sync_dir journal");
    let pos_synced = events
        .iter()
        .position(|e| e == "rename:s000001.synced")
        .expect("durable .synced");
    let pos_append = events
        .iter()
        .position(|e| e == "append:s000001.jnl")
        .expect("append frame 1");
    let pos_commit = events
        .iter()
        .position(|e| e == "sync_file:s000001.jnl")
        .expect("commit fsync");
    assert!(pos_rename < pos_sync_dir);
    assert!(pos_sync_dir < pos_synced);
    assert!(pos_synced < pos_append);
    assert!(pos_append < pos_commit);
}

#[test]
fn test_journal_roll() {
    let fs = RollOrderFs::new();
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let host = Host {
        fs: &fs,
        clock: &clock,
        fp: &faults,
    };
    let env = MapEnv::new().with_var("XQUA_HOME", "/xqua");
    let home = Home::resolve(&env, &host).expect("resolve");
    home.ensure(&host).expect("ensure");
    let j = Journal::new(&home, &host).with_roll_bytes(600);

    for i in 0..3 {
        let mut d = false;
        let app = j
            .append(&mut |tail| {
                if d {
                    return Ok(None);
                }
                d = true;
                let seq = tail.es + 1;
                Ok(Some(Draft::event(
                    seq,
                    json!({"v": 1, "seq": seq, "kind": "test.ev", "n": i}),
                )))
            })
            .expect("pre-roll append");
        journal::commit(&fs, &app).expect("commit");
    }
    assert!(fs.metadata(&seg_path(&home, 1)).expect("len").len >= 600);
    fs.take();

    // Next append triggers roll from s000001 to s000002.
    let mut d = false;
    let rolled = j
        .append(&mut |tail| {
            if d {
                return Ok(None);
            }
            d = true;
            let seq = tail.es + 1;
            Ok(Some(Draft::event(
                seq,
                json!({"v": 1, "seq": seq, "kind": "test.ev", "n": 99}),
            )))
        })
        .expect("rolled append");
    assert_eq!(rolled.number, 2);
    journal::commit(&fs, &rolled).expect("commit");
    let events = fs.take();

    let expected_subseq = [
        "sync_file:s000001.jnl",
        "rename:s000001.synced",
        "rename:s000001.sealed",
        "sync_file:part",
        "rename:s000002.jnl",
        "sync_dir:journal",
        "rename:s000002.synced",
        "append:s000002.jnl",
        "sync_file:s000002.jnl",
    ];
    let mut cursor = 0usize;
    for want in expected_subseq {
        let found = events[cursor..]
            .iter()
            .position(|e| e == want)
            .unwrap_or_else(|| panic!("missing {want} after {cursor} in {events:?}"));
        cursor += found + 1;
    }

    let log = j.read(None, &|_| true).expect("read across roll");
    let evs: Vec<_> = log
        .frames
        .iter()
        .filter(|fr| fr.kind == Kind::Event)
        .collect();
    assert_eq!(evs.len(), 4);
    assert_eq!(evs[3].seg, 2);
}

#[test]
fn test_journal_repair_keeps_prefix() {
    let f = Fixture::new(3600);
    let host = f.host();
    let j = Journal::new(&f.home, &host);
    let mut apps = Vec::new();
    for i in 1..=9 {
        apps.push(append_ev(&f, &j, &format!("f{i}"), true));
    }

    // Damage frame 5 of 9 below the floor.
    let seg1 = seg_path(&f.home, 1);
    let mut bytes = f.fs.read(&seg1).expect("read");
    let f5_off = apps[4].locs[0].offset as usize;
    bytes[f5_off + 70] ^= 0x5a;
    rewrite_bytes(&f.fs, &seg1, &bytes);
    assert_eq!(j.verify().expect("verify"), Some((1, f5_off as u64)));

    let repaired = j.writer().expect("writer").repair().expect("repair");
    assert_eq!(repaired.len(), 1);
    assert_eq!(repaired[0].seg, 1);
    assert_eq!(repaired[0].at, f5_off as u64);
    assert!(f.fs.exists(&repaired[0].quarantine));
    assert_eq!(
        f.fs.read(&repaired[0].quarantine).expect("q"),
        bytes[f5_off..]
    );

    // Successor segment 2 rotates nonce and carries es >= 9.
    let seg2_bytes = f.fs.read(&seg_path(&f.home, 2)).expect("seg2");
    assert_ne!(
        &bytes[76..92],
        &seg2_bytes[76..92],
        "X10c: successor rotates nonce"
    );

    // Re-running repair skips the already-sealed segment 1.
    assert!(
        j.writer()
            .expect("writer")
            .repair()
            .expect("rerun")
            .is_empty()
    );

    // Frames 1..=4 read back from segment 1; gap reported; next append skips 5..=9.
    let next = append_ev(&f, &j, "after-repair", true);
    assert!(
        next.tail.es > 9,
        "sequences 5..=9 never reused: {}",
        next.tail.es
    );
    let log = j.read(None, &|_| true).expect("read");
    assert_eq!(log.gaps, 1);
    let seg1_tags: Vec<_> = log
        .frames
        .iter()
        .filter(|fr| fr.seg == 1 && fr.kind == Kind::Event)
        .map(|fr| fr.body["tag"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(seg1_tags, vec!["f1", "f2", "f3", "f4"]);
    assert!(
        log.frames
            .iter()
            .any(|fr| fr.seg == 2 && fr.kind == Kind::Base && fr.after_gap)
    );

    // Ruling X5: damage the LAST frame (frame 9 of 9) below the floor; unverified
    // bytes advance es_max and vs_max by ceil(bytes / 68) so 9 is never reused.
    let f_last = Fixture::new(3600);
    let h_last = f_last.host();
    let j_last = Journal::new(&f_last.home, &h_last);
    let mut apps_last = Vec::new();
    for i in 1..=9 {
        apps_last.push(append_ev(&f_last, &j_last, &format!("l{i}"), true));
    }
    let seg_last = seg_path(&f_last.home, 1);
    let mut b_last = f_last.fs.read(&seg_last).expect("read");
    let f9_off = apps_last[8].locs[0].offset as usize;
    b_last[f9_off + 70] ^= 0x77;
    rewrite_bytes(&f_last.fs, &seg_last, &b_last);
    j_last.writer().expect("writer").repair().expect("repair");
    let post = append_ev(&f_last, &j_last, "post-last", true);
    assert!(
        post.tail.es > 9,
        "X5: last damaged frame's sequence 9 must not be reused (got {})",
        post.tail.es
    );

    // A segment cut short below its recorded synced end lost served frames
    // whose bytes are gone: 730 committed events, the file truncated in the
    // middle, and the next event must still take a sequence above 730.
    let f_cut = Fixture::new(3600);
    let h_cut = f_cut.host();
    let j_cut = Journal::new(&f_cut.home, &h_cut);
    let mut apps_cut = Vec::new();
    for i in 1..=730 {
        apps_cut.push(append_ev(&f_cut, &j_cut, &format!("t{i}"), true));
    }
    let served = j_cut.read(None, &|k| k == Kind::Event).expect("served");
    assert_eq!(
        served
            .frames
            .iter()
            .filter(|fr| fr.kind == Kind::Event)
            .count(),
        730
    );
    let seg_cut = seg_path(&f_cut.home, 1);
    // Mid-frame, inside event 322: events 1..=321 stay verified.
    let cut_at = apps_cut[321].locs[0].offset + 40;
    f_cut.fs.truncate(&seg_cut, cut_at).expect("truncate");
    assert!(j_cut.verify().expect("verify").is_some());
    j_cut.writer().expect("writer").repair().expect("repair");
    let post_cut = append_ev(&f_cut, &j_cut, "post-cut", true);
    assert!(
        post_cut.tail.es > 730,
        "served sequences 322..=730 must not be reused (got {})",
        post_cut.tail.es
    );
    let kept = j_cut.read(None, &|k| k == Kind::Event).expect("read");
    let seqs: Vec<u64> = kept
        .frames
        .iter()
        .filter(|fr| fr.kind == Kind::Event)
        .map(|fr| fr.tail.es)
        .collect();
    assert_eq!(seqs[..321], (1..=321).collect::<Vec<u64>>()[..]);
    assert_eq!(seqs.len(), 322);

    // Crashes at each of R1..R5 recover cleanly on rerun.
    for r_step in [
        "repair.r1",
        "repair.r2",
        "repair.r3",
        "repair.r4",
        "repair.r5",
    ] {
        let fc = Fixture::new(3600);
        let hc = fc.host();
        let jc = Journal::new(&fc.home, &hc);
        let a1 = append_ev(&fc, &jc, "c1", true);
        let _a2 = append_ev(&fc, &jc, "c2", true);
        let _a3 = append_ev(&fc, &jc, "c3", true);
        let segc = seg_path(&fc.home, 1);
        let mut bc = fc.fs.read(&segc).expect("read");
        bc[(a1.end + 70) as usize] ^= 0x11;
        rewrite_bytes(&fc.fs, &segc, &bc);

        let point = format!("journal.step.{r_step}");
        fc.faults.crash_on(&point, 1);
        let err = jc
            .writer()
            .expect("writer")
            .repair()
            .expect_err("crash during repair");
        assert_eq!(err.code, "os.failpoint_crash", "{r_step}");

        jc.writer().expect("writer").repair().expect("rerun repair");
        assert!(jc.verify().expect("verify").is_none(), "{r_step}");
        let logc = jc.read(None, &|_| true).expect("read");
        assert_eq!(logc.gaps, 1, "{r_step}");
        let post_c = append_ev(&fc, &jc, "after", true);
        assert!(post_c.tail.es > 3, "{r_step}");
    }
}

#[test]
fn test_cas_gc_marks_journal_evidence() {
    let f = Fixture::new(0);
    let host = f.host();
    let cas = Cas::new(&f.home, &host);
    let kept = cas.put_blob(b"evidence-referenced").expect("blob");
    let swept = cas.put_blob(b"unreferenced").expect("blob");

    // Append an UNSYNCED evidence frame referencing `kept` (no commit, no root).
    let j = Journal::new(&f.home, &host);
    append_evid(&f, &j, "evid-1", kept.as_str(), false);

    let report = cas.gc(false).expect("gc");
    assert!(
        cas.key_exists(kept.as_str()).expect("kept exists"),
        "unsynced evidence frame must protect its referenced key"
    );
    assert!(
        !cas.key_exists(swept.as_str()).expect("swept gone"),
        "unreferenced blob should be collected: {report:?}"
    );
}

#[derive(Clone, Copy)]
enum ConfirmMode {
    Gated,
    Fail,
    Panic,
}

struct ConfirmDecoratorFs {
    inner: SimFs,
    log: Arc<Mutex<Vec<&'static str>>>,
    mode: Mutex<ConfirmMode>,
    gate: Mutex<Option<mpsc::Receiver<()>>>,
}

impl ConfirmDecoratorFs {
    fn new(inner: SimFs) -> Self {
        Self {
            inner,
            log: Arc::new(Mutex::new(Vec::new())),
            mode: Mutex::new(ConfirmMode::Gated),
            gate: Mutex::new(None),
        }
    }
}

impl Fs for ConfirmDecoratorFs {
    fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
        self.inner.read(p)
    }
    fn open_read(&self, p: &Path) -> io::Result<Box<dyn Read>> {
        self.inner.open_read(p)
    }
    fn read_dir(&self, p: &Path) -> io::Result<Vec<DirEntry>> {
        self.inner.read_dir(p)
    }
    fn metadata(&self, p: &Path) -> io::Result<Meta> {
        self.inner.metadata(p)
    }
    fn create_dir_all(&self, p: &Path) -> io::Result<()> {
        self.inner.create_dir_all(p)
    }
    fn write_new(&self, p: &Path, bytes: &[u8], mode: FileMode) -> io::Result<()> {
        self.inner.write_new(p, bytes, mode)
    }
    fn create_writer(&self, p: &Path, mode: FileMode) -> io::Result<Box<dyn Write>> {
        self.inner.create_writer(p, mode)
    }
    fn append(&self, p: &Path, bytes: &[u8]) -> io::Result<()> {
        if p.extension().is_some_and(|e| e == "jnl") {
            self.log.lock().expect("log").push("receipt_append");
        }
        self.inner.append(p, bytes)
    }
    fn truncate(&self, p: &Path, len: u64) -> io::Result<()> {
        self.inner.truncate(p, len)
    }
    fn sync_file(&self, p: &Path) -> io::Result<()> {
        if p.extension().is_some_and(|e| e == "jnl") {
            self.log.lock().expect("log").push("journal_sync");
        }
        self.inner.sync_file(p)
    }
    fn sync_dir(&self, p: &Path) -> io::Result<()> {
        self.inner.sync_dir(p)
    }
    fn confirm_dir(&self, dir: &Path) -> io::Result<Box<dyn FnOnce() -> io::Result<()> + Send>> {
        let mode = *self.mode.lock().expect("mode");
        let log = Arc::clone(&self.log);
        let dir_owned = dir.to_path_buf();
        match mode {
            ConfirmMode::Gated => {
                let rx = self.gate.lock().expect("gate").take();
                self.inner.sync_dir(&dir_owned)?;
                Ok(Box::new(move || {
                    if let Some(rx) = rx {
                        let _ = rx.recv();
                    }
                    log.lock().expect("log").push("confirm_done");
                    Ok(())
                }))
            }
            ConfirmMode::Fail => Ok(Box::new(|| Err(io::Error::other("confirm failed")))),
            ConfirmMode::Panic => Ok(Box::new(|| panic!("confirm panicked"))),
        }
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.inner.rename(from, to)
    }
    fn remove_file(&self, p: &Path) -> io::Result<()> {
        self.inner.remove_file(p)
    }
    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.inner.hard_link(from, to)
    }
    fn set_readonly(&self, p: &Path, on: bool) -> io::Result<()> {
        self.inner.set_readonly(p, on)
    }
    fn fs_kind(&self, p: &Path) -> io::Result<FsKind> {
        self.inner.fs_kind(p)
    }
    fn open_lock(&self, p: &Path) -> io::Result<Box<dyn LockHandle>> {
        self.inner.open_lock(p)
    }
}

#[test]
fn test_retain_confirm_before_commit() {
    let f = Fixture::new(3600);
    let dec = ConfirmDecoratorFs::new(SimFs::new());
    let host = Host {
        fs: &dec,
        clock: &f.clock,
        fp: &f.faults,
    };
    let env = MapEnv::new().with_var("XQUA_HOME", "/xqua");
    let home = Home::resolve(&env, &host).expect("resolve");
    home.ensure(&host).expect("ensure");
    let cas = Cas::new(&home, &host);
    let blob = cas.put_blob(b"vendor-payload").expect("blob");
    let root = RootId::parse("vendor-v1").expect("root");

    // First retain_deferred writes durably inline.
    let first = cas
        .retain_deferred(&root, &[blob.as_str().to_string()])
        .expect("first retain");
    let _confirmed = first.join().expect("first confirmed");

    // Second retain_deferred (identical bytes) runs confirm on helper thread gated on 200ms.
    let (tx, rx) = mpsc::channel();
    *dec.gate.lock().expect("gate") = Some(rx);
    let confirm = cas
        .retain_deferred(&root, &[blob.as_str().to_string()])
        .expect("identical deferred");

    // Prepare journal segment beforehand so only the receipt append + sync happen after join.
    let j = Journal::new(&home, &host);
    let mut d = false;
    let init = j
        .append(&mut |tail| {
            if d {
                return Ok(None);
            }
            d = true;
            Ok(Some(Draft::event(
                tail.es + 1,
                json!({"v": 1, "seq": 1, "kind": "build.requested"}),
            )))
        })
        .expect("init");
    journal::commit(&dec, &init).expect("commit init");
    dec.log.lock().expect("log").clear();

    let started = Instant::now();
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        let _ = tx.send(());
    });
    let _confirmed = confirm.join().expect("confirm join");
    assert!(started.elapsed() >= Duration::from_millis(180));
    releaser.join().expect("releaser");

    let mut d2 = false;
    let receipt = j
        .append(&mut |_| {
            if d2 {
                return Ok(None);
            }
            d2 = true;
            Ok(Some(Draft::receipt("r/1.json", json!({"ok": true}))))
        })
        .expect("append receipt");
    journal::commit(&dec, &receipt).expect("commit receipt");
    assert_eq!(
        *dec.log.lock().expect("log"),
        vec!["confirm_done", "receipt_append", "journal_sync"]
    );

    // Failing confirm_dir closure maps to cas.root_write.
    *dec.mode.lock().expect("mode") = ConfirmMode::Fail;
    let fail_confirm = cas
        .retain_deferred(&root, &[blob.as_str().to_string()])
        .expect("spawn fail confirm");
    assert_eq!(
        fail_confirm.join().expect_err("io error").code,
        "cas.root_write"
    );

    // Panicking confirm_dir closure maps to cas.root_write.
    *dec.mode.lock().expect("mode") = ConfirmMode::Panic;
    let panic_confirm = cas
        .retain_deferred(&root, &[blob.as_str().to_string()])
        .expect("spawn panic confirm");
    assert_eq!(
        panic_confirm.join().expect_err("panic").code,
        "cas.root_write"
    );

    // Forced spawn failure falls back inline via confirm_dir.
    *dec.mode.lock().expect("mode") = ConfirmMode::Gated;
    dec.log.lock().expect("log").clear();
    let count = f.faults.count("cas.confirm.spawn_fail");
    f.faults.io_on(
        "cas.confirm.spawn_fail",
        count + 1,
        io::ErrorKind::WouldBlock,
    );
    let inline_confirm = cas
        .retain_deferred(&root, &[blob.as_str().to_string()])
        .expect("inline fallback");
    assert_eq!(
        *dec.log.lock().expect("log"),
        vec!["confirm_done"],
        "spawn failure must run confirm inline before returning"
    );
    let _confirmed = inline_confirm.join().expect("inline join");
}
