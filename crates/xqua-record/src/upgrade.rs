//! Forward-only home migration from layout version 1 to version 2 (run
//! journal), plus journal repair orchestration (`xqua store verify --repair-journal`)
//! and legacy-after-base detection (`xqua doctor`).

use serde_json::{Value, json};
use xqua_cas::{
    Journal,
    journal::{Repaired, Tail},
};
use xqua_home::{Home, Upgrade};
use xqua_os::{Error, FileMode, Host, LockMode, Result, atomic_write, lock_with};

use crate::{
    events::EventLog,
    evidence::{Actor, EvidenceLog, Subject},
    receipts::Receipts,
};

/// Durable poison written to `evidence/head` during M3.
pub const JOURNAL_POISON: &[u8] = b"xqua-journal-v2\n";

/// Migrates a version-1 home's legacy logs behind a durable journal base.
pub struct JournalUpgrade;

impl Upgrade for JournalUpgrade {
    fn v1_to_v2(&self, home: &Home, host: &Host<'_>) -> Result<()> {
        let fs = host.raw_fs();
        let events_dir = home.path("events");
        let records_dir = home.path("evidence/records");
        if fs.metadata(&events_dir).is_err() {
            fs.create_dir_all(&events_dir)
                .map_err(|e| Error::from_io("home.migrate_dir", e))?;
        }
        if fs.metadata(&records_dir).is_err() {
            fs.create_dir_all(&records_dir)
                .map_err(|e| Error::from_io("home.migrate_dir", e))?;
        }

        // M1: rank 80 then rank 90 exclusive so every in-flight legacy append
        // has finished, and `events/log.lock` exists before M3 sets `0555`.
        let _evidence_lock = lock_with(
            fs,
            &home.path("evidence/log.lock"),
            LockMode::Exclusive,
            home.lock_deadline_ns(),
            host.clock,
        )?;
        let journal = Journal::new(home, host);
        let writer = journal.writer()?;

        // M2: read legacy state.
        let base = legacy_tail(home, host)?;
        host.fp
            .check("journal.migrate.m2")
            .map_err(Error::from_fault)?;

        // M3 (durable before M4): poison `evidence/head` and set
        // `events/` and `evidence/records/` to mode 0555 with parent dir syncs.
        atomic_write(
            fs,
            &home.cas_tmp(),
            &home.path("evidence/head"),
            JOURNAL_POISON,
            FileMode::Private,
        )
        .map_err(|e| Error::from_io("home.migrate_poison", e))?;

        let _ = fs.sync_dir(&events_dir);
        fs.set_file_mode(&events_dir, 0o555)
            .map_err(|e| Error::from_io("home.migrate_chmod", e))?;
        fs.sync_dir(home.root())
            .map_err(|e| Error::from_io("home.migrate_sync", e))?;

        fs.set_file_mode(&records_dir, 0o555)
            .map_err(|e| Error::from_io("home.migrate_chmod", e))?;
        fs.sync_dir(&home.path("evidence"))
            .map_err(|e| Error::from_io("home.migrate_sync", e))?;

        host.fp
            .check("journal.migrate.m3")
            .map_err(Error::from_fault)?;

        // M4: create or supersede the base segment.
        writer.rebase(&base)?;
        host.fp
            .check("journal.migrate.m4")
            .map_err(Error::from_fault)?;

        Ok(())
    }
}

/// Read the legacy event and evidence maxima (`es0`, `vs0`, `vid0`) for M2
/// or repairing a v2 home with legacy logs and a missing base.
pub(crate) fn legacy_tail(home: &Home, host: &Host<'_>) -> Result<Tail> {
    let fs = host.raw_fs();
    let es0 = highest_legacy_event_seq(fs, &home.path("events"))?;
    let evidence = EvidenceLog::new(home, host);
    let lines = evidence.read_complete_log()?;
    let (last_vs, vid0) = match lines.last() {
        Some(line) => (line.seq, line.id.clone()),
        None => (0, "0".to_string()),
    };
    let head_seq = match fs.read(&home.path("evidence/head")) {
        Ok(bytes) => serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|v| v.get("seq").and_then(Value::as_u64))
            .unwrap_or(0),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(Error::from_io("record.head_read", e)),
    };
    Ok(Tail {
        es: es0,
        vs: last_vs.max(head_seq),
        vid: vid0,
    })
}

fn highest_legacy_event_seq(fs: &dyn xqua_os::Fs, events_dir: &std::path::Path) -> Result<u64> {
    let entries = match fs.read_dir(events_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(Error::from_io("events.list", e)),
    };
    let mut max_seq = 0u64;
    for entry in entries {
        if entry.is_dir {
            continue;
        }
        let Some(stem) = entry.name.strip_suffix(".ndjson") else {
            continue;
        };
        let Ok(seq) = stem.parse::<u64>() else {
            continue;
        };
        if seq <= max_seq {
            continue;
        }
        if let Ok(bytes) = fs.read(&events_dir.join(&entry.name))
            && bytes.last() == Some(&b'\n')
        {
            max_seq = seq;
        }
    }
    Ok(max_seq)
}

/// Detect legacy events or evidence lines written past the journal base
/// (`journal.legacy_after_base`). Returns `(extra_events, extra_evidence)`
/// counts when nonzero.
pub fn legacy_after_base(home: &Home, host: &Host<'_>) -> Result<Option<(usize, usize)>> {
    let fs = host.raw_fs();
    let events_dir = home.path("events");
    let mut legacy_event_files = Vec::new();
    if let Ok(entries) = fs.read_dir(&events_dir) {
        for entry in entries {
            if entry.is_dir {
                continue;
            }
            let Some(stem) = entry.name.strip_suffix(".ndjson") else {
                continue;
            };
            if let Ok(seq) = stem.parse::<u64>() {
                legacy_event_files.push((seq, entry.name));
            }
        }
    }
    let has_legacy_evidence = fs.metadata(&home.path("evidence/log.ndjson")).is_ok();
    if legacy_event_files.is_empty() && !has_legacy_evidence {
        return Ok(None);
    }

    let journal = Journal::new(home, host);
    if journal.segments()?.is_empty() {
        return Ok(None);
    }
    let log = journal.peek(None, &|_| false)?;
    let mut extra_events = 0usize;
    for (seq, name) in legacy_event_files {
        if seq > log.base.es
            && let Ok(bytes) = fs.read(&events_dir.join(&name))
            && bytes.last() == Some(&b'\n')
        {
            extra_events += 1;
        }
    }
    let extra_evidence = if has_legacy_evidence {
        EvidenceLog::new(home, host)
            .read_complete_log()?
            .into_iter()
            .filter(|line| line.seq > log.base.vs)
            .count()
    } else {
        0
    };
    if extra_events > 0 || extra_evidence > 0 {
        Ok(Some((extra_events, extra_evidence)))
    } else {
        Ok(None)
    }
}

/// Repair corrupt journal segments (or a v2 home with legacy logs and missing
/// base) under ranks 80 and 90 exclusive, then perform repair step 6: append
/// `journal.repaired`, rebuild missing/stale receipt views, and rebuild missing
/// evidence index lines.
pub fn repair_journal(
    home: &Home,
    host: &Host<'_>,
    actor: Actor,
    subject: Subject,
) -> Result<Vec<Repaired>> {
    let fs = host.raw_fs();
    let repaired = {
        let _evidence_lock = lock_with(
            fs,
            &home.path("evidence/log.lock"),
            LockMode::Exclusive,
            home.lock_deadline_ns(),
            host.clock,
        )?;
        let journal = Journal::new(home, host);
        let writer = journal.writer()?;
        if journal.segments()?.is_empty() {
            let base = legacy_tail(home, host)?;
            if base.es > 0 || base.vs > 0 {
                writer.rebase(&base)?;
            }
        }
        writer.repair()?
    };

    let events = EventLog::new(home, host);
    for item in &repaired {
        events.append(
            "journal.repaired",
            actor.clone(),
            subject.clone(),
            json!({
                "seg": item.seg,
                "at": item.at,
                "bytes": item.bytes,
                "frames_seen": item.frames_seen,
            }),
        )?;
    }
    Receipts::new(home, host).rebuild_views()?;
    EvidenceLog::new(home, host).rebuild_index()?;
    Ok(repaired)
}
