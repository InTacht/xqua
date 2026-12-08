//! Sealed evidence records: append-only hash chain over legacy record files
//! and `Kind::Evidence` frames in the run journal.

use std::{collections::BTreeSet, fmt, io, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use xqua_cas::{
    Journal, canonical_json,
    hash::{evidence_id, hex_encode},
    journal::{self, Draft, Kind},
};
use xqua_home::Home;
use xqua_os::{Error, Host, LockMode, Result, lock_with, replace_unsynced};

/// Who performed a recorded action. `session` is self-declared.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    /// OS or declared user.
    pub user: String,
    /// Session id.
    pub session: String,
    /// Role name.
    pub role: String,
    /// Tool name.
    pub tool: String,
}

/// One repository pinned by a subject.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoSubject {
    /// Repository id.
    pub repo_id: String,
    /// Commit id.
    pub commit: String,
    /// Tree id.
    pub tree: String,
}

/// The subject an evidence record is about.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    /// Session id.
    pub session: String,
    /// Repositories and their exact commits.
    pub repos: Vec<RepoSubject>,
}

/// The command that produced a record.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    /// Tool name.
    pub tool: String,
    /// Argument vector.
    pub argv: Vec<String>,
    /// Working directory.
    pub cwd: String,
}

/// The canonical body of an evidence record. The id is the hash of this.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct EvidenceBody {
    /// Record schema version.
    pub v: u32,
    /// One of action, gate, approval, land, abandon.
    pub kind: String,
    /// Who.
    pub actor: Actor,
    /// What.
    pub subject: Subject,
    /// How.
    pub command: CommandSpec,
    /// Input keys.
    pub inputs: Value,
    /// Output keys.
    pub outputs: Value,
    /// Process exit code.
    pub exit: i32,
    /// Start time in Unix milliseconds.
    pub started_at: u64,
    /// End time in Unix milliseconds.
    pub ended_at: u64,
    /// Kind-specific payload.
    pub body: Value,
}

/// A stored evidence record.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Evidence {
    /// Canonical body hash.
    pub id: String,
    /// Chain position, starting at 1.
    pub seq: u64,
    /// Previous id, `0` for the first record.
    pub prev: String,
    /// The hashed content.
    pub body: EvidenceBody,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    id: String,
    seq: u64,
    prev: String,
    #[serde(flatten)]
    body: EvidenceBody,
}

impl From<Stored> for Evidence {
    fn from(stored: Stored) -> Self {
        Self {
            id: stored.id,
            seq: stored.seq,
            prev: stored.prev,
            body: stored.body,
        }
    }
}

impl Evidence {
    /// The exact bytes whose hash is the id.
    pub fn canonical_body(&self) -> Result<Vec<u8>> {
        canonical_json(&self.body)
    }

    /// Recompute the id.
    pub fn compute_id(&self) -> Result<String> {
        Ok(evidence_id(&self.canonical_body()?))
    }
}

/// A gate a human can approve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gate {
    /// Gate name.
    pub id: String,
    /// The actor whose session ran the gate.
    pub actor: Actor,
    /// Exact subject approved.
    pub subject: Subject,
}

/// Returned when an approver is the gate author's own session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfApproval;

impl fmt::Display for SelfApproval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an actor cannot approve its own session's gate")
    }
}

impl std::error::Error for SelfApproval {}

/// A separated-duty approval. Private constructor; no deserialization.
#[derive(Clone, Debug)]
pub struct Approval {
    gate: String,
    approver: String,
}

impl Approval {
    /// Build an approval, refusing self approval.
    pub fn new(gate: &Gate, approver: &str) -> std::result::Result<Self, SelfApproval> {
        if approver == gate.actor.session {
            return Err(SelfApproval);
        }
        Ok(Self {
            gate: gate.id.clone(),
            approver: approver.to_string(),
        })
    }

    /// The gate name.
    pub fn gate(&self) -> &str {
        &self.gate
    }

    /// The approver id.
    pub fn approver(&self) -> &str {
        &self.approver
    }
}

/// Proof that the required gates have chain-present, differently-authored
/// approvals. Only `verify_appropriately` can build it.
#[derive(Debug)]
pub struct VerifiedApprovals {
    count: usize,
}

impl VerifiedApprovals {
    /// How many gates were verified.
    pub fn count(&self) -> usize {
        self.count
    }
}

/// One gate the slice-B land or gate step expects to be satisfied.
#[derive(Clone, Debug)]
pub struct GateExpectation<'a> {
    /// Declared gate name.
    pub gate_name: &'a str,
    /// Declared argv digest.
    pub argv_digest: &'a str,
    /// The session repository's HEAD tree.
    pub commit_tree: &'a str,
    /// The session that must have authored the gate evidence.
    pub session: &'a str,
    /// Exact subject approved.
    pub subject: &'a Subject,
}

/// Verify report for the evidence chain.
#[derive(Clone, Debug, Default, Serialize)]
pub struct EvidenceVerifyReport {
    /// Records checked.
    pub checked: usize,
    /// Record files absent from the log.
    pub orphans: Vec<String>,
    /// Journal segments verified.
    pub journal_segments: usize,
    /// Declared repair gaps passed in the journal.
    pub journal_gaps: u64,
}

/// The evidence chain for one home.
pub struct EvidenceLog<'a> {
    home: &'a Home,
    host: &'a Host<'a>,
}

impl<'a> EvidenceLog<'a> {
    /// Bind the chain to a home and its seams.
    pub fn new(home: &'a Home, host: &'a Host<'a>) -> Self {
        Self { home, host }
    }

    fn log_path(&self) -> PathBuf {
        self.home.path("evidence/log.ndjson")
    }

    fn records_dir(&self) -> PathBuf {
        self.home.path("evidence/records")
    }

    fn lock_path(&self) -> PathBuf {
        self.home.path("evidence/log.lock")
    }

    fn step(&self, step: &str) -> Result<()> {
        self.host
            .fp
            .check(&format!("record.evidence.{step}"))
            .map_err(Error::from_fault)
    }

    pub(crate) fn read_complete_log(&self) -> Result<Vec<Line>> {
        let fs = self.host.raw_fs();
        let bytes = match fs.read(&self.log_path()) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(Error::from_io("record.log_read", e)),
        };
        let cut = bytes
            .iter()
            .rposition(|b| *b == b'\n')
            .map(|i| i + 1)
            .unwrap_or(0);
        let text = String::from_utf8_lossy(&bytes[..cut]);
        let mut lines = Vec::new();
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            let (Some(seq), Some(prev), Some(id)) = (parts.next(), parts.next(), parts.next())
            else {
                return Err(Error::invariant(
                    "record.log_corrupt",
                    "a log line is not `seq prev id`",
                ));
            };
            let seq = seq.parse::<u64>().map_err(|_| {
                Error::invariant("record.log_corrupt", "a log sequence is not a number")
            })?;
            lines.push(Line {
                seq,
                prev: prev.to_string(),
                id: id.to_string(),
            });
        }
        Ok(lines)
    }

    fn read_legacy_record(&self, id: &str) -> Result<Evidence> {
        let path = self.records_dir().join(format!("{id}.json"));
        let bytes = self
            .host
            .raw_fs()
            .read(&path)
            .map_err(|e| Error::from_io("record.read", e))?;
        let stored: Stored = serde_json::from_slice(&bytes)
            .map_err(|e| Error::invariant("record.corrupt", e.to_string()))?;
        Ok(stored.into())
    }

    fn legacy_dedup(&self, id: &str, journal: &Journal<'_>) -> Result<Option<Evidence>> {
        let path = self.records_dir().join(format!("{id}.json"));
        if self.host.raw_fs().metadata(&path).is_err() {
            return Ok(None);
        }
        let log = journal.read(None, &|_| false)?;
        let legacy_limit = if log.cursor.is_some() {
            log.base.vs
        } else {
            u64::MAX
        };
        let lines = self.read_complete_log()?;
        if !lines
            .iter()
            .any(|line| line.seq <= legacy_limit && line.id == id)
        {
            return Ok(None);
        }
        let record = self.read_legacy_record(id)?;
        if record.id != id || record.compute_id()? != id {
            return Err(Error::invariant(
                "record.chain_break",
                format!("record {id} was tampered with"),
            ));
        }
        Ok(Some(record))
    }

    /// Append one record under the rank-80 lock (then rank-90 inside the
    /// journal writer), commit it durably, and return it with its id.
    pub fn append(&self, body: EvidenceBody) -> Result<Evidence> {
        let raw_fs = self.host.raw_fs();
        self.step("1")?;
        let _lock = lock_with(
            raw_fs,
            &self.lock_path(),
            LockMode::Exclusive,
            self.home.lock_deadline_ns(),
            self.host.clock,
        )?;
        let id = Evidence {
            id: String::new(),
            seq: 0,
            prev: String::new(),
            body: body.clone(),
        }
        .compute_id()?;

        let journal = Journal::new(self.home, self.host);
        // Check dedup against legacy `evidence/records/<id>.json`.
        if let Some(existing) = self.legacy_dedup(&id, &journal)? {
            return Ok(existing);
        }
        // Check dedup against the journal evidence index; verify frame on hit.
        if let Some(frame) = journal.index_get(&id) {
            let stored: Stored = serde_json::from_value(frame.body).map_err(|e| {
                Error::invariant(
                    "journal.corrupt",
                    format!(
                        "evidence frame at s{:06}:{} is invalid: {e}",
                        frame.seg, frame.offset
                    ),
                )
            })?;
            let existing: Evidence = stored.into();
            if existing.id != id || existing.compute_id()? != id {
                return Err(Error::invariant(
                    "record.chain_break",
                    format!("record {id} was tampered with"),
                ));
            }
            return Ok(existing);
        }

        let writer = journal.writer()?;
        let mut created: Option<Evidence> = None;
        let appended = writer.append(&mut |tail| {
            if created.is_some() {
                return Ok(None);
            }
            let seq = tail.vs + 1;
            let prev = tail.vid.clone();
            let ev = Evidence {
                id: id.clone(),
                seq,
                prev: prev.clone(),
                body: body.clone(),
            };
            let stored = Stored {
                id: ev.id.clone(),
                seq: ev.seq,
                prev: ev.prev.clone(),
                body: ev.body.clone(),
            };
            let val = serde_json::to_value(&stored)
                .map_err(|e| Error::operational("record.encode", e.to_string()))?;
            created = Some(ev);
            Ok(Some(Draft::evidence(&id, val)))
        })?;
        drop(writer);

        let commit_appended = appended.clone();
        if let Some(deferred) = self.host.deferred() {
            deferred.wal().commit_now(
                deferred.raw(),
                Box::new(move |raw| journal::commit(raw, &commit_appended)),
            )?;
        } else {
            journal::commit(raw_fs, &commit_appended)?;
        }
        self.step("5")?;

        if let Some(loc) = appended.locs.first() {
            let _ = journal.index_put(&id, &appended, loc);
        }
        Ok(created.expect("one evidence frame drafted"))
    }

    /// One rank-80 then rank-90 append of a dev run's closing frames.
    /// Order is the receipt, then `events`, then the evidence record when
    /// `body` is `Some` and that id is new. An id already on the chain still
    /// appends the receipt and events, commits them, and returns that record.
    /// `body` is `None` only for the f4 crash split, which must observe
    /// `build.completed` and no evidence.
    pub fn append_dev_batch(
        &self,
        receipt_key: &str,
        receipt: &Value,
        events: Vec<(String, Actor, Subject, Value)>,
        body: Option<EvidenceBody>,
    ) -> Result<Option<Evidence>> {
        let raw_fs = self.host.raw_fs();
        self.step("1")?;
        let _lock = lock_with(
            raw_fs,
            &self.lock_path(),
            LockMode::Exclusive,
            self.home.lock_deadline_ns(),
            self.host.clock,
        )?;
        let journal = Journal::new(self.home, self.host);
        let mut preexisting = None;
        let id = if let Some(body) = &body {
            let id = Evidence {
                id: String::new(),
                seq: 0,
                prev: String::new(),
                body: body.clone(),
            }
            .compute_id()?;
            if let Some(existing) = self.legacy_dedup(&id, &journal)? {
                preexisting = Some(existing);
                None
            } else if let Some(frame) = journal.index_get(&id) {
                let stored: Stored = serde_json::from_value(frame.body).map_err(|e| {
                    Error::invariant(
                        "journal.corrupt",
                        format!(
                            "evidence frame at s{:06}:{} is invalid: {e}",
                            frame.seg, frame.offset
                        ),
                    )
                })?;
                let existing: Evidence = stored.into();
                if existing.id != id || existing.compute_id()? != id {
                    return Err(Error::invariant(
                        "record.chain_break",
                        format!("record {id} was tampered with"),
                    ));
                }
                preexisting = Some(existing);
                None
            } else {
                Some(id)
            }
        } else {
            None
        };

        let writer = journal.writer()?;
        let events_log = crate::EventLog::new(self.home, self.host);
        let mut receipt_left = Some((receipt_key.to_string(), receipt.clone()));
        let mut event_at = 0;
        let mut body_left = if preexisting.is_some() { None } else { body };
        let mut created: Option<Evidence> = None;
        let id_owned = id.clone();
        let appended = writer.append(&mut |tail| {
            if let Some((key, value)) = receipt_left.take() {
                return Ok(Some(Draft::receipt(&key, value)));
            }
            if event_at < events.len() {
                let (kind, actor, subject, data) = events[event_at].clone();
                event_at += 1;
                return Ok(Some(events_log.event_draft(
                    tail.es + 1,
                    &kind,
                    actor,
                    subject,
                    data,
                )?));
            }
            if let Some(body) = body_left.take() {
                let id = id_owned.clone().expect("evidence id");
                let seq = tail.vs + 1;
                let prev = tail.vid.clone();
                let ev = Evidence {
                    id: id.clone(),
                    seq,
                    prev: prev.clone(),
                    body,
                };
                let stored = Stored {
                    id: ev.id.clone(),
                    seq: ev.seq,
                    prev: ev.prev.clone(),
                    body: ev.body.clone(),
                };
                let val = serde_json::to_value(&stored)
                    .map_err(|e| Error::operational("record.encode", e.to_string()))?;
                created = Some(ev);
                return Ok(Some(Draft::evidence(&id, val)));
            }
            Ok(None)
        })?;
        drop(writer);

        let commit_appended = appended.clone();
        if let Some(deferred) = self.host.deferred() {
            deferred.wal().commit_now(
                deferred.raw(),
                Box::new(move |raw| journal::commit(raw, &commit_appended)),
            )?;
        } else {
            journal::commit(raw_fs, &commit_appended)?;
        }
        self.step("5")?;
        if let Some(id) = &id
            && let Some(loc) = appended.locs.last()
        {
            let _ = journal.index_put(id, &appended, loc);
        }
        Ok(created.or(preexisting))
    }

    fn walk_raw_records(&self) -> Result<(Vec<Evidence>, usize, u64, BTreeSet<String>)> {
        let journal = Journal::new(self.home, self.host);
        let segments = journal.segments()?.len();
        let log = journal.read(None, &|kind| kind == Kind::Evidence)?;
        let legacy_limit = if log.cursor.is_some() {
            log.base.vs
        } else {
            u64::MAX
        };

        let mut raw = Vec::new();
        let mut known = BTreeSet::new();
        let mut expected_prev = "0".to_string();
        let mut last_seq = 0u64;

        for line in self.read_complete_log()? {
            if line.seq > legacy_limit {
                continue;
            }
            if line.seq <= last_seq {
                return Err(Error::invariant(
                    "record.chain_break",
                    "evidence sequence did not increase",
                ));
            }
            if line.prev != expected_prev {
                return Err(Error::invariant(
                    "record.chain_break",
                    format!("record {} does not follow the previous id", line.id),
                ));
            }
            let record = self.read_legacy_record(&line.id)?;
            if record.id != line.id
                || record.compute_id()? != line.id
                || record.seq != line.seq
                || record.prev != line.prev
            {
                return Err(Error::invariant(
                    "record.chain_break",
                    format!("record {} was tampered with", line.id),
                ));
            }
            last_seq = line.seq;
            expected_prev = line.id.clone();
            known.insert(line.id);
            raw.push(record);
        }

        let mut saw_gap = false;
        for frame in log.frames {
            if frame.after_gap {
                saw_gap = true;
            }
            if frame.kind != Kind::Evidence {
                continue;
            }
            let stored: Stored = serde_json::from_value(frame.body).map_err(|e| {
                Error::invariant(
                    "journal.corrupt",
                    format!(
                        "evidence frame at s{:06}:{} is invalid: {e}",
                        frame.seg, frame.offset
                    ),
                )
            })?;
            let record: Evidence = stored.into();
            if record.compute_id()? != record.id
                || record.id != frame.tail.vid
                || record.seq != frame.tail.vs
            {
                return Err(Error::invariant(
                    "record.chain_break",
                    format!("record {} was tampered with", record.id),
                ));
            }
            if record.seq <= last_seq {
                return Err(Error::invariant(
                    "record.chain_break",
                    "evidence sequence did not increase",
                ));
            }
            if !saw_gap && record.prev != expected_prev {
                return Err(Error::invariant(
                    "record.chain_break",
                    format!("record {} does not follow the previous id", record.id),
                ));
            }
            saw_gap = false;
            last_seq = record.seq;
            expected_prev = record.id.clone();
            known.insert(record.id.clone());
            raw.push(record);
        }

        Ok((raw, segments, log.gaps, known))
    }

    /// Chain-present record ids in chain order (collapsed by id, first wins).
    pub fn chain_ids(&self) -> Result<Vec<String>> {
        Ok(self.records()?.into_iter().map(|r| r.id).collect())
    }

    /// Read one chain-present record by id, returning the lowest sequence when
    /// duplicates exist. Checks legacy file, then `journal.index_get`, then
    /// scans the journal. Fails closed on `journal.corrupt`.
    pub fn read_record(&self, id: &str) -> Result<Evidence> {
        let journal = Journal::new(self.home, self.host);
        let base_log = journal.read(None, &|_| false)?;
        if let Some(record) = self.legacy_dedup(id, &journal)? {
            return Ok(record);
        }
        if let Some(frame) = journal.index_get(id)
            && frame.tail.vs <= base_log.base.vs + 1
        {
            let stored: Stored = serde_json::from_value(frame.body).map_err(|e| {
                Error::invariant(
                    "journal.corrupt",
                    format!(
                        "evidence frame at s{:06}:{} is invalid: {e}",
                        frame.seg, frame.offset
                    ),
                )
            })?;
            let record: Evidence = stored.into();
            if record.id != id || record.compute_id()? != id {
                return Err(Error::invariant(
                    "record.chain_break",
                    format!("record {id} was tampered with"),
                ));
            }
            return Ok(record);
        }
        let log = journal.read(None, &|kind| kind == Kind::Evidence)?;
        for frame in log.frames {
            if frame.kind != Kind::Evidence {
                continue;
            }
            if frame.tail.vid != id {
                continue;
            }
            let stored: Stored = serde_json::from_value(frame.body).map_err(|e| {
                Error::invariant(
                    "journal.corrupt",
                    format!(
                        "evidence frame at s{:06}:{} is invalid: {e}",
                        frame.seg, frame.offset
                    ),
                )
            })?;
            let record: Evidence = stored.into();
            if record.id != id || record.compute_id()? != id {
                return Err(Error::invariant(
                    "record.chain_break",
                    format!("record {id} was tampered with"),
                ));
            }
            return Ok(record);
        }
        Err(Error::from_io(
            "record.read",
            io::Error::new(io::ErrorKind::NotFound, format!("evidence {id} not found")),
        ))
    }

    /// Walk the chain over raw legacy lines and journal frames, verify linkage
    /// and hashes before deduplicating, and report orphan record files.
    pub fn verify(&self) -> Result<EvidenceVerifyReport> {
        let (raw, journal_segments, journal_gaps, known) = self.walk_raw_records()?;
        let mut report = EvidenceVerifyReport {
            checked: raw.len(),
            orphans: Vec::new(),
            journal_segments,
            journal_gaps,
        };
        if let Ok(entries) = self.host.raw_fs().read_dir(&self.records_dir()) {
            for entry in entries {
                if entry.is_dir {
                    continue;
                }
                if let Some(id) = entry.name.strip_suffix(".json")
                    && !known.contains(id)
                {
                    report.orphans.push(id.to_string());
                }
            }
        }
        Ok(report)
    }

    /// Every chain-present record, in chain order, collapsing identical bodies
    /// by id (lowest sequence wins). Fails closed on
    /// `journal.corrupt` or `record.chain_break`.
    pub fn records(&self) -> Result<Vec<Evidence>> {
        let (raw, _, _, _) = self.walk_raw_records()?;
        let mut seen = BTreeSet::new();
        let mut collapsed = Vec::with_capacity(raw.len());
        for record in raw {
            if seen.insert(record.id.clone()) {
                collapsed.push(record);
            }
        }
        Ok(collapsed)
    }

    /// Rebuild missing evidence index lines from verified `Kind::Evidence`
    /// frames in the journal (repair step 6).
    pub fn rebuild_index(&self) -> Result<usize> {
        let journal = Journal::new(self.home, self.host);
        let log = journal.read(None, &|kind| kind == Kind::Evidence)?;
        let fs = self.host.raw_fs();
        let mut seen = BTreeSet::new();
        let mut rebuilt = 0usize;
        for frame in log.frames {
            if frame.kind != Kind::Evidence {
                continue;
            }
            let id = frame.tail.vid.clone();
            if !seen.insert(id.clone()) {
                continue;
            }
            if journal.index_get(&id).is_some() {
                continue;
            }
            let seg_path = self
                .home
                .path("journal")
                .join(format!("s{:06}.jnl", frame.seg));
            // Segment header is 68-byte frame head + "XQJ1"(4) + seg(4) + nonce(16):
            // nonce sits at byte offset 76..92.
            let nonce_bytes = fs
                .read_range(&seg_path, 76, 16)
                .map_err(|e| Error::from_io("journal.index", e))?;
            let len_bytes = fs
                .read_range(&seg_path, frame.offset, 4)
                .map_err(|e| Error::from_io("journal.index", e))?;
            let len = u32::from_be_bytes(len_bytes.try_into().expect("four bytes")) as usize;
            let line = format!(
                "{} {} {} {}",
                frame.seg,
                frame.offset,
                len,
                hex_encode(&nonce_bytes)
            );
            let index_path = self
                .home
                .path("journal/index/evidence")
                .join(&id[..2.min(id.len())])
                .join(&id);
            replace_unsynced(fs, &self.home.cas_tmp(), &index_path, line.as_bytes())
                .map_err(|e| Error::from_io("journal.index", e))?;
            rebuilt += 1;
        }
        Ok(rebuilt)
    }

    /// The argv digest sealed in the gate evidence for one gate and subject, if
    /// any. Used to detect an argv edited in `xqua.toml` after gating.
    pub fn gate_argv_digest(
        &self,
        gate_name: &str,
        session: &str,
        subject: &Subject,
    ) -> Result<Option<String>> {
        for record in self.records()? {
            if record.body.kind != "gate" || record.body.exit != 0 {
                continue;
            }
            if &record.body.subject != subject || record.body.actor.session != session {
                continue;
            }
            let body = &record.body.body;
            if body.get("gate_name").and_then(Value::as_str) != Some(gate_name) {
                continue;
            }
            if let Some(digest) = body.get("argv_digest").and_then(Value::as_str) {
                return Ok(Some(digest.to_string()));
            }
        }
        Ok(None)
    }

    /// Verify the slice-B gate binding with one distinct approval per expectation.
    ///
    /// Delegates to [`Self::verify_gate_bindings_min`] with `min_approvals = 1`.
    pub fn verify_gate_bindings(
        &self,
        expectations: &[GateExpectation<'_>],
    ) -> Result<VerifiedApprovals> {
        self.verify_gate_bindings_min(expectations, 1)
    }

    /// Verify each expectation has `min_approvals` distinct approver sessions.
    ///
    /// Zero counted approvers is `record.approval_missing`. When more than one
    /// approval is required and at least one distinct approver exists but the
    /// count is still short, the code is `record.approvals_insufficient`.
    /// Callers that know why a higher floor was requested map that code
    /// themselves. This crate does not name sessions or workspaces.
    pub fn verify_gate_bindings_min(
        &self,
        expectations: &[GateExpectation<'_>],
        min_approvals: usize,
    ) -> Result<VerifiedApprovals> {
        let records = self.records()?;
        let mut count = 0;
        for expectation in expectations {
            let gate = records
                .iter()
                .find(|record| gate_matches(record, expectation));
            let Some(gate) = gate else {
                return Err(Error::invariant(
                    "record.gate_missing",
                    format!(
                        "gate {} has no bound evidence in session {}",
                        expectation.gate_name, expectation.session
                    ),
                ));
            };
            let mut approvers = std::collections::BTreeSet::new();
            for record in records
                .iter()
                .filter(|record| approval_matches(record, gate, expectation))
            {
                approvers.insert(record.body.actor.session.as_str());
            }
            let distinct = approvers.len();
            if distinct == 0 {
                return Err(Error::invariant(
                    "record.approval_missing",
                    format!("gate {} has no verified approval", expectation.gate_name),
                ));
            }
            if distinct < min_approvals {
                return Err(Error::invariant(
                    "record.approvals_insufficient",
                    format!(
                        "gate {} has {distinct} distinct approval(s); {min_approvals} required",
                        expectation.gate_name
                    ),
                ));
            }
            count += 1;
        }
        Ok(VerifiedApprovals { count })
    }

    /// Verified, chain-present, differently-authored approvals for `required`.
    pub fn verify_approvals(
        &self,
        author: &Actor,
        subject: &Subject,
        required: &[String],
    ) -> Result<VerifiedApprovals> {
        let records = self.records()?;
        let mut count = 0;
        for gate in required {
            let found = records.iter().any(|record| {
                record.body.kind == "gate"
                    && record.body.exit == 0
                    && record.body.body.get("gate").and_then(Value::as_str) == Some(gate.as_str())
                    && &record.body.subject == subject
                    && record.body.actor.session != author.session
            });
            if !found {
                return Err(Error::operational(
                    "record.approval_missing",
                    format!("gate {gate} has no verified approval"),
                ));
            }
            count += 1;
        }
        Ok(VerifiedApprovals { count })
    }
}

fn body_field<'a>(body: &'a Value, name: &str) -> Option<&'a str> {
    body.get(name).and_then(Value::as_str)
}

fn body_exit(body: &Value) -> Option<i64> {
    body.get("exit").and_then(Value::as_i64)
}

fn gate_matches(record: &Evidence, expectation: &GateExpectation<'_>) -> bool {
    if record.body.kind != "gate" || record.body.exit != 0 {
        return false;
    }
    if &record.body.subject != expectation.subject {
        return false;
    }
    if record.body.actor.session != expectation.session {
        return false;
    }
    let body = &record.body.body;
    body_field(body, "gate_name") == Some(expectation.gate_name)
        && body_field(body, "argv_digest") == Some(expectation.argv_digest)
        && body_field(body, "commit_tree") == Some(expectation.commit_tree)
        && body_field(body, "input_tree") == Some(expectation.commit_tree)
        && body_exit(body) == Some(0)
}

fn approval_matches(record: &Evidence, gate: &Evidence, expectation: &GateExpectation<'_>) -> bool {
    if record.body.kind != "approval" {
        return false;
    }
    if &record.body.subject != expectation.subject {
        return false;
    }
    if record.body.actor.session == expectation.session {
        return false;
    }
    body_field(&record.body.body, "gate") == Some(gate.id.as_str())
}

pub(crate) struct Line {
    pub(crate) seq: u64,
    pub(crate) prev: String,
    pub(crate) id: String,
}
