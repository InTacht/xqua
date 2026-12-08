//! Durable engine receipts in the run journal, with unsynced view files
//! under `build/receipts/`.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use serde::Deserialize;
use serde_json::Value;
use xqua_cas::{
    Confirmed, Journal, canonical_json,
    journal::{self, Appended, Draft, Kind},
};
use xqua_home::Home;
use xqua_os::{Commit, Deferred, Error, Host, Result, replace_unsynced};

const VIEW_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Journal-backed engine receipt log and view rebuilder.
pub struct Receipts<'a> {
    home: &'a Home,
    host: &'a Host<'a>,
}

#[derive(Deserialize)]
struct ReceiptFrame {
    path: String,
    receipt: Value,
}

impl<'a> Receipts<'a> {
    /// Bind receipts to a home and its seams.
    pub fn new(home: &'a Home, host: &'a Host<'a>) -> Self {
        Self { home, host }
    }

    /// Journal path key for a receipt file.
    pub fn path_key(&self, path: &Path) -> String {
        self.key_for(path)
    }

    fn key_for(&self, path: &Path) -> String {
        if let Ok(rel) = path.strip_prefix(self.home.root()) {
            rel.to_string_lossy().into_owned()
        } else {
            path.to_string_lossy().into_owned()
        }
    }

    fn disk_path(&self, path: &Path) -> PathBuf {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.home.path(path)
        }
    }

    fn matches_path(&self, frame_path: &str, target: &Path) -> bool {
        let key = self.key_for(target);
        frame_path == key
            || Path::new(frame_path) == target
            || self.disk_path(Path::new(frame_path)) == self.disk_path(target)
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

    /// Append one receipt frame durably after `RootConfirm::join` produced
    /// `confirmed`.
    pub fn append(&self, _confirmed: &Confirmed, path: &Path, receipt: &Value) -> Result<()> {
        let key = self.key_for(path);
        let journal = Journal::new(self.home, self.host);
        let writer = journal.writer()?;
        let mut draft = Some(Draft::receipt(&key, receipt.clone()));
        let appended = writer.append(&mut |_| Ok(draft.take()))?;
        drop(writer);
        self.commit_appended(appended)
    }

    /// Append one receipt frame unsynced under rank 90 and register its commit
    /// with the write-ahead barrier after `RootConfirm::join` produced
    /// `confirmed`.
    pub fn append_deferred(
        &self,
        deferred: &Deferred<'_>,
        _confirmed: &Confirmed,
        path: &Path,
        receipt: &Value,
    ) -> Result<()> {
        let key = self.key_for(path);
        let receipt = receipt.clone();
        deferred.wal().defer(|| {
            let journal = Journal::new(self.home, self.host);
            let writer = journal.writer()?;
            let mut draft = Some(Draft::receipt(&key, receipt));
            let appended = writer.append(&mut |_| Ok(draft.take()))?;
            drop(writer);
            let commit: Commit = Box::new(move |raw| journal::commit(raw, &appended));
            Ok(((), commit))
        })
    }

    /// Read a receipt by view path, falling back to scanning `Kind::Receipt`
    /// frames in the journal when the view is missing or stale.
    /// Fails closed on `journal.corrupt`.
    pub fn read(&self, path: &Path) -> Result<Value> {
        let journal = Journal::new(self.home, self.host);
        let log = journal.read(None, &|kind| kind == Kind::Receipt)?;
        let mut from_journal: Option<Value> = None;
        for frame in log.frames {
            if frame.kind != Kind::Receipt {
                continue;
            }
            let parsed: ReceiptFrame = serde_json::from_value(frame.body).map_err(|e| {
                Error::invariant(
                    "journal.corrupt",
                    format!(
                        "receipt frame at s{:06}:{} is invalid: {e}",
                        frame.seg, frame.offset
                    ),
                )
            })?;
            if self.matches_path(&parsed.path, path) {
                from_journal = Some(parsed.receipt);
            }
        }
        if let Some(receipt) = from_journal {
            return Ok(receipt);
        }
        let disk = self.disk_path(path);
        let bytes = self
            .host
            .raw_fs()
            .read(&disk)
            .map_err(|e| Error::from_io("receipt.read", e))?;
        serde_json::from_slice(&bytes).map_err(|e| Error::from_io("receipt.read", e.into()))
    }

    /// Rebuild missing or stale receipt view files from the journal, skipping
    /// receipts older than 30 days.
    pub fn rebuild_views(&self) -> Result<usize> {
        let journal = Journal::new(self.home, self.host);
        let log = journal.read(None, &|kind| kind == Kind::Receipt)?;
        let mut latest: BTreeMap<String, Value> = BTreeMap::new();
        for frame in log.frames {
            if frame.kind != Kind::Receipt {
                continue;
            }
            let parsed: ReceiptFrame = serde_json::from_value(frame.body).map_err(|e| {
                Error::invariant(
                    "journal.corrupt",
                    format!(
                        "receipt frame at s{:06}:{} is invalid: {e}",
                        frame.seg, frame.offset
                    ),
                )
            })?;
            latest.insert(parsed.path, parsed.receipt);
        }
        let now_ms = self.host.clock.wall_ms();
        let fs = self.host.raw_fs();
        let mut rebuilt = 0usize;
        for (path_str, receipt) in latest {
            let ts = receipt
                .get("ended_at")
                .or_else(|| receipt.get("started_at"))
                .and_then(Value::as_u64);
            if let Some(ts) = ts
                && now_ms.saturating_sub(ts) > VIEW_RETENTION_MS
            {
                continue;
            }
            let disk = self.disk_path(Path::new(&path_str));
            let up_to_date = fs
                .read(&disk)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                .is_some_and(|existing| existing == receipt);
            if up_to_date {
                continue;
            }
            let bytes = canonical_json(&receipt)?;
            replace_unsynced(fs, &self.home.cas_tmp(), &disk, &bytes)
                .map_err(|e| Error::from_io("receipt.rebuild", e))?;
            rebuilt += 1;
        }
        Ok(rebuilt)
    }
}
