//! The durable event log: frames in the run journal, plus legacy NDJSON
//! events below the journal base.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use xqua_cas::{
    Cas, Journal,
    journal::{self, Appended, Cursor, Draft, Kind},
};
use xqua_home::Home;
use xqua_os::{Commit, Deferred, Error, Host, Result};

use crate::evidence::{Actor, Subject};

/// One durable event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// Schema version.
    pub v: u32,
    /// Event sequence, starting at 1.
    pub seq: u64,
    /// Wall time in Unix milliseconds.
    pub ts: u64,
    /// Event kind, a dotted name.
    pub kind: String,
    /// Who.
    pub actor: Actor,
    /// What.
    pub subject: Subject,
    /// Kind-specific payload.
    pub data: Value,
}

type EventItem = (String, Actor, Subject, Value);

/// The event log for one home.
pub struct EventLog<'a> {
    home: &'a Home,
    host: &'a Host<'a>,
}

impl<'a> EventLog<'a> {
    /// Bind the log to a home and its seams.
    pub fn new(home: &'a Home, host: &'a Host<'a>) -> Self {
        Self { home, host }
    }

    fn events_dir(&self) -> PathBuf {
        self.home.path("events")
    }

    fn event_path(&self, seq: u64) -> PathBuf {
        self.events_dir().join(format!("{seq:020}.ndjson"))
    }

    fn legacy_seqs(&self) -> Result<Vec<u64>> {
        let fs = self.host.raw_fs();
        let entries = match fs.read_dir(&self.events_dir()) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(Error::from_io("events.list", e)),
        };
        let mut seqs = Vec::new();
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
            let path = self.events_dir().join(&entry.name);
            // A file without its trailing newline is a partial write.
            if let Ok(bytes) = fs.read(&path)
                && bytes.last() == Some(&b'\n')
            {
                seqs.push(seq);
            }
        }
        seqs.sort_unstable();
        Ok(seqs)
    }

    fn collect_notices(&self) -> Vec<(PathBuf, String, Value)> {
        let cas = Cas::new(self.home, self.host);
        // Draining store notices never fails this append. A
        // notice that cannot be listed, read, parsed, or cleared stays for the
        // next append (at-least-once).
        let notices = cas.notices().unwrap_or_else(|e| {
            eprintln!(
                "warning[events.notice_drain]: cannot list store notices: {}",
                e.message
            );
            Vec::new()
        });
        let mut out = Vec::new();
        for (path, body) in notices {
            // One unreadable notice warns exactly as an
            // unreadable notices dir does, and stays in place.
            let mut body = match body {
                Ok(body) => body,
                Err(e) => {
                    eprintln!(
                        "warning[events.notice_drain]: cannot read store notice {}: {}",
                        path.display(),
                        e.message
                    );
                    continue;
                }
            };
            let notice_kind = body
                .as_object_mut()
                .and_then(|map| map.remove("kind"))
                .and_then(|kind| kind.as_str().map(str::to_string))
                .unwrap_or_else(|| "cas.notice".to_string());
            out.push((path, notice_kind, body));
        }
        out
    }

    fn clear_notices(&self, paths: &[PathBuf]) {
        let cas = Cas::new(self.home, self.host);
        for path in paths {
            if let Err(e) = cas.clear_notice(path) {
                eprintln!(
                    "warning[events.notice_drain]: {} logged but not removed: {}",
                    path.display(),
                    e.message
                );
            }
        }
    }

    fn commit_appended(&self, appended: Appended) -> Result<()> {
        if let Some(deferred) = self.host.deferred() {
            deferred.wal().commit_now(
                deferred.raw(),
                Box::new(move |raw| journal::commit(raw, &appended)),
            )
        } else {
            journal::commit(self.host.raw_fs(), &appended)
        }
    }

    pub(crate) fn event_draft(
        &self,
        seq: u64,
        kind: &str,
        actor: Actor,
        subject: Subject,
        data: Value,
    ) -> Result<Draft> {
        let event = Event {
            v: 1,
            seq,
            ts: self.host.clock.wall_ms(),
            kind: kind.to_string(),
            actor,
            subject,
            data,
        };
        let body = serde_json::to_value(&event)
            .map_err(|e| Error::operational("events.encode", e.to_string()))?;
        Ok(Draft::event(seq, body))
    }

    fn append_with_writer(
        &self,
        writer: journal::Writer<'_>,
        items: Vec<EventItem>,
        drained: &[PathBuf],
    ) -> Result<u64> {
        let mut iter = items.into_iter();
        let appended = writer.append(&mut |tail| {
            let Some((k, a, s, d)) = iter.next() else {
                return Ok(None);
            };
            Ok(Some(self.event_draft(tail.es + 1, &k, a, s, d)?))
        })?;
        drop(writer);
        let seq = appended.tail.es;
        self.commit_appended(appended)?;
        self.clear_notices(drained);
        Ok(seq)
    }

    /// Append one event under the rank-90 lock, commit it durably, and return
    /// its sequence. Pending store notices (`Cas::notices`, such as
    /// `cas.pack_cut`) are appended in the same commit first and removed only
    /// after the commit succeeds.
    pub fn append(&self, kind: &str, actor: Actor, subject: Subject, data: Value) -> Result<u64> {
        let journal = Journal::new(self.home, self.host);
        let writer = journal.writer()?;
        let (items, drained) = self.notice_items();
        let mut items = items;
        items.push((kind.to_string(), actor, subject, data));
        self.append_with_writer(writer, items, &drained)
    }

    fn notice_items(&self) -> (Vec<EventItem>, Vec<PathBuf>) {
        let notices = self.collect_notices();
        let mut drained = Vec::with_capacity(notices.len());
        let mut items = Vec::with_capacity(notices.len() + 1);
        for (path, notice_kind, body) in notices {
            drained.push(path);
            let store = Actor {
                role: "store".to_string(),
                tool: "xqua".to_string(),
                ..Actor::default()
            };
            items.push((notice_kind, store, Subject::default(), body));
        }
        (items, drained)
    }

    /// Append one event unsynced under rank 90 and register its commit with the
    /// write-ahead barrier. Never drains notices.
    ///
    /// Unreachable without a [`Deferred`] witness from `Host::deferred()`:
    ///
    /// ```compile_fail
    /// use serde_json::json;
    /// use xqua_home::{Home, MapEnv};
    /// use xqua_os::{Host, WriteAhead};
    /// use xqua_record::{Actor, EventLog, Subject};
    ///
    /// let host = Host::real();
    /// let env = MapEnv::new().with_var("XQUA_HOME", "/tmp/xqua-doctest");
    /// let home = Home::resolve(&env, &host).unwrap();
    /// let wal = WriteAhead::new();
    /// let log = EventLog::new(&home, &host);
    /// let deferred = xqua_os::Deferred::new(&wal, host.fs);
    /// let _ = log.append_deferred(&deferred, "x", Actor::default(), Subject::default(), json!({}));
    /// ```
    pub fn append_deferred(
        &self,
        deferred: &Deferred<'_>,
        kind: &str,
        actor: Actor,
        subject: Subject,
        data: Value,
    ) -> Result<u64> {
        let mut item = Some((kind.to_string(), actor, subject, data));
        deferred.wal().defer(|| {
            let journal = Journal::new(self.home, self.host);
            let writer = journal.writer()?;
            let appended = writer.append(&mut |tail| {
                let Some((k, a, s, d)) = item.take() else {
                    return Ok(None);
                };
                Ok(Some(self.event_draft(tail.es + 1, &k, a, s, d)?))
            })?;
            drop(writer);
            let seq = appended.tail.es;
            let commit: Commit = Box::new(move |raw| journal::commit(raw, &appended));
            Ok((seq, commit))
        })
    }

    /// Check `cas/notices` once; if any notice exists, drain pending notices in
    /// one durable append. A no-op when empty.
    pub fn drain_notices_if_any(&self) -> Result<()> {
        let cas = Cas::new(self.home, self.host);
        let initial = match cas.notices() {
            Ok(list) => list,
            Err(e) => {
                eprintln!(
                    "warning[events.notice_drain]: cannot list store notices: {}",
                    e.message
                );
                return Ok(());
            }
        };
        if initial.is_empty() {
            return Ok(());
        }
        let journal = Journal::new(self.home, self.host);
        let writer = journal.writer()?;
        let (items, drained) = self.notice_items();
        if items.is_empty() {
            return Ok(());
        }
        self.append_with_writer(writer, items, &drained)?;
        Ok(())
    }

    /// Read events from a cursor. `v1:<seq>` means the next read starts at
    /// `seq + 1`; `None` starts at 1. Fails closed on `journal.corrupt`.
    pub fn read_from(&self, cursor: Option<&str>) -> Result<Vec<Event>> {
        let mut journal_cursor = None;
        self.read_next(cursor, &mut journal_cursor)
    }

    /// Incremental cursor-based reader for daemon followers.
    /// Resumes from `journal_cursor` when `Some`, updating it to the last
    /// verified segment offset on return. Fails closed on `journal.corrupt`.
    pub fn read_next(
        &self,
        since: Option<&str>,
        journal_cursor: &mut Option<Cursor>,
    ) -> Result<Vec<Event>> {
        let start = next_after_cursor(since)?;
        let journal = Journal::new(self.home, self.host);
        let first_read = journal_cursor.is_none();
        let log = journal.read(journal_cursor.clone(), &|kind| kind == Kind::Event)?;
        *journal_cursor = log.cursor.clone();
        self.collect_events(start, first_read, log)
    }

    /// Read only the tail segment to obtain a resume [`Cursor`] at the current
    /// end of the log and the highest recorded event sequence number.
    pub fn end_cursor(&self) -> Result<(Option<Cursor>, u64)> {
        let journal = Journal::new(self.home, self.host);
        let (cursor, journal_es) = journal.tail_cursor()?;
        let legacy_max = self.legacy_seqs()?.into_iter().max().unwrap_or(0);
        Ok((cursor, journal_es.max(legacy_max)))
    }

    /// Highest recorded event sequence number, or `0` if no events exist.
    pub fn latest_seq(&self) -> Result<u64> {
        Ok(self.end_cursor()?.1)
    }

    /// Read all events using [`Journal::peek`] without writing `.synced`
    /// markers or fsyncing. Combines legacy `.ndjson` files below the journal
    /// base and fails closed on `journal.corrupt` or `events.corrupt`.
    pub fn read_all_readonly(&self) -> Result<Vec<Event>> {
        let journal = Journal::new(self.home, self.host);
        let log = journal.peek(None, &|kind| kind == Kind::Event)?;
        self.collect_events(1, true, log)
    }

    fn collect_events(
        &self,
        start: u64,
        include_legacy: bool,
        log: journal::Log,
    ) -> Result<Vec<Event>> {
        let mut out = Vec::new();
        if include_legacy {
            let legacy_limit = if log.cursor.is_some() {
                log.base.es
            } else {
                u64::MAX
            };
            let fs = self.host.raw_fs();
            for seq in self.legacy_seqs()? {
                if seq < start || seq > legacy_limit {
                    continue;
                }
                let bytes = fs
                    .read(&self.event_path(seq))
                    .map_err(|e| Error::from_io("events.read", e))?;
                let text = String::from_utf8_lossy(&bytes);
                let value: Event = serde_json::from_str(text.trim_end()).map_err(|e| {
                    Error::invariant("events.corrupt", format!("event {seq} is invalid: {e}"))
                })?;
                out.push(value);
            }
        }
        for frame in log.frames {
            if frame.kind != Kind::Event {
                continue;
            }
            let event: Event = serde_json::from_value(frame.body).map_err(|e| {
                Error::invariant(
                    "journal.corrupt",
                    format!(
                        "event frame at s{:06}:{} is invalid: {e}",
                        frame.seg, frame.offset
                    ),
                )
            })?;
            if event.seq >= start {
                out.push(event);
            }
        }
        Ok(out)
    }
}

/// Parse a cursor into the first sequence to read.
pub fn next_after_cursor(cursor: Option<&str>) -> Result<u64> {
    match cursor {
        None => Ok(1),
        Some(text) => {
            let rest = text
                .strip_prefix("v1:")
                .ok_or_else(|| Error::usage("events.cursor", "a cursor is `v1:<seq>`"))?;
            let seq = rest
                .parse::<u64>()
                .map_err(|_| Error::usage("events.cursor", "a cursor sequence is a number"))?;
            Ok(seq.saturating_add(1))
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use xqua_home::{Home, MapEnv};
    use xqua_os_sim::{SIM_HOME, SimClock, SimFaults, SimFs};

    use super::*;
    use crate::test_support::ReadOnlyFs;

    #[test]
    fn read_all_readonly_performs_zero_writes_or_fsyncs() {
        let fs = SimFs::new();
        let clock = SimClock::new();
        let fp = SimFaults::new();
        let host = Host {
            fs: &fs,
            clock: &clock,
            fp: &fp,
        };
        let env = MapEnv::new().with_var("XQUA_HOME", SIM_HOME);
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");

        let log = EventLog::new(&home, &host);
        let seq = log
            .append(
                "session.created",
                Actor::default(),
                Subject::default(),
                json!({}),
            )
            .expect("append");
        assert_eq!(seq, 1);

        let ro_fs = ReadOnlyFs(&fs);
        let ro_host = Host {
            fs: &ro_fs,
            clock: &clock,
            fp: &fp,
        };
        let events = EventLog::new(&home, &ro_host)
            .read_all_readonly()
            .expect("read_all_readonly");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "session.created");
    }

    #[test]
    fn end_cursor_skips_prior_events_on_read_next() {
        let fs = SimFs::new();
        let clock = SimClock::new();
        let fp = SimFaults::new();
        let host = Host {
            fs: &fs,
            clock: &clock,
            fp: &fp,
        };
        let env = MapEnv::new().with_var("XQUA_HOME", SIM_HOME);
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");

        let log = EventLog::new(&home, &host);
        for _ in 0..3 {
            log.append(
                "session.created",
                Actor::default(),
                Subject::default(),
                json!({}),
            )
            .expect("append");
        }

        let (mut cursor, latest) = log.end_cursor().expect("end_cursor");
        assert_eq!(latest, 3);
        assert!(cursor.is_some());

        let since = format!("v1:{latest}");
        let empty = log
            .read_next(Some(&since), &mut cursor)
            .expect("read_next empty");
        assert!(empty.is_empty());

        let fourth = log
            .append(
                "session.closed",
                Actor::default(),
                Subject::default(),
                json!({}),
            )
            .expect("append fourth");
        assert_eq!(fourth, 4);

        let batch = log
            .read_next(Some(&since), &mut cursor)
            .expect("read_next fourth");
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].seq, 4);
        assert_eq!(batch[0].kind, "session.closed");
    }
}
