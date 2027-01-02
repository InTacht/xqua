//! Read and write `session.toml`, `pending.json`, and `alloc.json`.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    str::FromStr,
};

use serde_json::{Value as JsonValue, json};
use toml_edit::{Array, ArrayOfTables, DocumentMut, Item, Table, TableLike, Value, value};
use xqua_cas::{
    TreeHash, canonical_json,
    hash::{hex_decode_32, is_hex16, pubkey_id},
};
use xqua_git::{CheckoutId, RepoId, validate_oid};
use xqua_home::Home;
use xqua_os::{
    Error, FileMode, Host, LockHandle, LockMode, Result, atomic_write, lock_with, try_lock_with,
};
use xqua_record::RepoSubject;
use xqua_workspace::{QueueApprovals, TrustedKey, validate_glob};

use crate::model::{
    Alloc, AllocEntry, ApprovalOrigin, Effect, ForkOrigin, Pending, RepoRecord, RepoSnapshot,
    SessionId, SessionKind, SessionNamespace, SessionRecord, SessionSnapshot, SessionState,
    SnapshotId, validate_session_label, validate_snapshot_label,
};

const QUEUE_FRESH: &str = "fresh";
const QUEUE_CARRY_DISJOINT: &str = "carry-disjoint";

/// File operations for one home's sessions.
pub struct SessionFiles<'a> {
    home: &'a Home,
    host: &'a Host<'a>,
}

impl<'a> SessionFiles<'a> {
    /// Bind the files to a home and its seams.
    pub fn new(home: &'a Home, host: &'a Host<'a>) -> Self {
        Self { home, host }
    }

    /// `<home>/sessions`.
    pub fn sessions_dir(&self) -> PathBuf {
        self.home.path("sessions")
    }

    /// `<home>/sessions/<id>`.
    pub fn dir(&self, id: &SessionId) -> PathBuf {
        self.sessions_dir().join(id.as_str())
    }

    /// `<home>/sessions/<id>/session.toml`.
    pub fn record_path(&self, id: &SessionId) -> PathBuf {
        self.dir(id).join("session.toml")
    }

    /// `<home>/sessions/<id>/pending.json`.
    pub fn pending_path(&self, id: &SessionId) -> PathBuf {
        self.dir(id).join("pending.json")
    }

    /// `<home>/sessions/<id>/alloc.json`.
    pub fn alloc_path(&self, id: &SessionId) -> PathBuf {
        self.dir(id).join("alloc.json")
    }

    /// `<home>/sessions/<id>/request.json`, the pre-alloc creation request.
    pub fn request_path(&self, id: &SessionId) -> PathBuf {
        self.dir(id).join("request.json")
    }

    /// `<home>/sessions/<id>/cleanup_pending.json`, a marker for a partial cleanup.
    pub fn cleanup_pending_path(&self, id: &SessionId) -> PathBuf {
        self.dir(id).join("cleanup_pending.json")
    }

    /// `<home>/sessions/<id>/snapshots`.
    pub fn snapshots_dir(&self, id: &SessionId) -> PathBuf {
        self.dir(id).join("snapshots")
    }

    /// `<home>/sessions/<id>/snapshots/<snap_id>.json`.
    pub fn snapshot_path(&self, id: &SessionId, snap_id: &SnapshotId) -> PathBuf {
        self.snapshots_dir(id)
            .join(format!("{}.json", snap_id.as_str()))
    }

    /// Unranked try-only claim lock `<home>/sessions/<id>/snapshots/<snap_id>.inflight.lock`.
    pub fn snapshot_inflight_lock_path(&self, id: &SessionId, snap_id: &SnapshotId) -> PathBuf {
        self.snapshots_dir(id)
            .join(format!("{}.inflight.lock", snap_id.as_str()))
    }

    /// Try to acquire the unranked per-snapshot inflight claim lock without waiting.
    pub fn try_lock_snapshot_inflight(
        &self,
        id: &SessionId,
        snap_id: &SnapshotId,
    ) -> Result<Option<Box<dyn LockHandle>>> {
        try_lock_with(
            self.host.fs,
            &self.snapshot_inflight_lock_path(id, snap_id),
            LockMode::Exclusive,
        )
    }

    /// True when `<home>/sessions/<id>/snapshots/<snap_id>.json` exists.
    pub fn snapshot_exists(&self, id: &SessionId, snap_id: &SnapshotId) -> bool {
        self.host
            .fs
            .metadata(&self.snapshot_path(id, snap_id))
            .is_ok()
    }

    /// Count committed snapshot metadata files for `id`.
    pub fn snapshot_count(&self, id: &SessionId) -> Result<usize> {
        let entries = match self.host.fs.read_dir_strict(&self.snapshots_dir(id)) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(Error::from_io("session.snapshots_list", error)),
        };
        Ok(entries
            .into_iter()
            .filter(|entry| !entry.is_dir && entry.name.ends_with(".json"))
            .count())
    }

    /// Atomically write `<home>/sessions/<id>/snapshots/<snap_id>.json`.
    pub fn write_snapshot(&self, id: &SessionId, snap: &SessionSnapshot) -> Result<()> {
        let snap_id = SnapshotId::parse(snap.id.clone())?;
        let repos: Vec<JsonValue> = snap
            .repos
            .iter()
            .map(|repo| {
                json!({
                    "repo_id": repo.repo_id,
                    "head_commit": repo.head_commit,
                    "head_tree": repo.head_tree,
                    "overlay_tree": repo.overlay_tree.as_ref().map(TreeHash::as_str),
                    "deleted": repo.deleted,
                    "dirty_files": repo.dirty_files,
                    "overlay_bytes": repo.overlay_bytes,
                })
            })
            .collect();
        let mut obj = serde_json::Map::new();
        obj.insert("schema".into(), json!(snap.schema));
        obj.insert("id".into(), json!(snap.id));
        obj.insert("session_id".into(), json!(snap.session_id));
        if let Some(label) = &snap.label {
            obj.insert("label".into(), json!(label));
        }
        obj.insert("created_at".into(), json!(snap.created_at));
        obj.insert("repos".into(), JsonValue::Array(repos));
        let body = canonical_json(&JsonValue::Object(obj))?;
        atomic_write(
            self.host.fs,
            &self.home.cas_tmp(),
            &self.snapshot_path(id, &snap_id),
            &body,
            FileMode::Private,
        )
        .map_err(|error| Error::from_io("session.snapshot_write", error))
    }

    /// Read and validate one snapshot metadata file.
    pub fn read_snapshot(&self, id: &SessionId, snap_id: &SnapshotId) -> Result<SessionSnapshot> {
        let bytes = match self.host.fs.read(&self.snapshot_path(id, snap_id)) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::usage(
                    "session.snapshot_not_found",
                    format!(
                        "snapshot {} does not exist for session {}",
                        snap_id.as_str(),
                        id.as_str()
                    ),
                ));
            }
            Err(error) => return Err(Error::from_io("session.snapshot_read", error)),
        };
        parse_snapshot(&bytes, id, snap_id)
    }

    /// Delete one snapshot metadata file for `id`.
    pub fn delete_snapshot(&self, id: &SessionId, snap_id: &SnapshotId) -> Result<()> {
        let path = self.snapshot_path(id, snap_id);
        match self.host.fs.remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(Error::usage(
                "session.snapshot_not_found",
                format!(
                    "snapshot {} does not exist for session {}",
                    snap_id.as_str(),
                    id.as_str()
                ),
            )),
            Err(error) => Err(Error::from_io("session.snapshot_delete", error)),
        }
    }

    /// Read and validate all snapshots for `id`, sorted chronologically ascending.
    pub fn list_snapshots(&self, id: &SessionId) -> Result<Vec<SessionSnapshot>> {
        let entries = match self.host.fs.read_dir_strict(&self.snapshots_dir(id)) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(Error::from_io("session.snapshots_list", error)),
        };
        let mut out = Vec::new();
        for entry in entries {
            if entry.is_dir {
                continue;
            }
            let Some(stem) = entry.name.strip_suffix(".json") else {
                continue;
            };
            let snap_id = SnapshotId::parse(stem.to_string()).map_err(|error| {
                Error::invariant(
                    "session.snapshot_corrupt",
                    format!(
                        "invalid snapshot filename {}: {}",
                        entry.name, error.message
                    ),
                )
            })?;
            out.push(self.read_snapshot(id, &snap_id)?);
        }
        out.sort_by(|a, b| {
            let ta = a.created_at.parse::<u64>().unwrap_or(0);
            let tb = b.created_at.parse::<u64>().unwrap_or(0);
            ta.cmp(&tb).then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }

    /// Create the session directory.
    pub fn ensure_dir(&self, id: &SessionId) -> Result<()> {
        self.host
            .fs
            .create_dir_all(&self.dir(id))
            .map_err(|error| Error::from_io("session.dir", error))
    }

    /// Acquire the rank-70 session lock.
    pub fn lock(&self, id: &SessionId) -> Result<Box<dyn LockHandle>> {
        lock_with(
            self.host.fs,
            &self.dir(id).join(".lock"),
            LockMode::Exclusive,
            self.home.lock_deadline_ns(),
            self.host.clock,
        )
    }

    /// Try the rank-70 lock without waiting. `None` means busy.
    pub fn try_lock(&self, id: &SessionId) -> Result<Option<Box<dyn LockHandle>>> {
        xqua_os::try_lock_with(
            self.host.fs,
            &self.dir(id).join(".lock"),
            LockMode::Exclusive,
        )
    }

    /// Read a record, or `None` when the session has none.
    pub fn read(&self, id: &SessionId) -> Result<Option<SessionRecord>> {
        match self.host.fs.read(&self.record_path(id)) {
            Ok(bytes) => parse_record(&bytes).map(Some),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(Error::from_io("session.read", error)),
        }
    }

    /// Write a record atomically.
    pub fn write(&self, record: &SessionRecord) -> Result<()> {
        let id = SessionId::parse(record.id.clone())?;
        let bytes = render_record(record);
        atomic_write(
            self.host.fs,
            &self.home.cas_tmp(),
            &self.record_path(&id),
            bytes.as_bytes(),
            FileMode::Private,
        )
        .map_err(|error| Error::from_io("session.write", error))
    }

    /// Read the pending target.
    pub fn read_pending(&self, id: &SessionId) -> Result<Option<Pending>> {
        let bytes = match self.host.fs.read(&self.pending_path(id)) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(Error::from_io("session.pending_read", error)),
        };
        parse_pending(&bytes).map(Some)
    }

    /// Write the pending target atomically.
    pub fn write_pending(&self, id: &SessionId, pending: &Pending) -> Result<()> {
        let effects: Vec<&str> = pending
            .effects
            .iter()
            .map(|effect| effect.as_str())
            .collect();
        let body = canonical_json(&json!({
            "target": pending.target.as_str(),
            "effects": effects,
            "started_at": pending.started_at,
        }))?;
        atomic_write(
            self.host.fs,
            &self.home.cas_tmp(),
            &self.pending_path(id),
            &body,
            FileMode::Private,
        )
        .map_err(|error| Error::from_io("session.pending_write", error))
    }

    /// Remove the pending target.
    pub fn remove_pending(&self, id: &SessionId) -> Result<()> {
        remove_if_present(self.host.fs, &self.pending_path(id))
    }

    /// Read the allocation.
    pub fn read_alloc(&self, id: &SessionId) -> Result<Option<Alloc>> {
        let bytes = match self.host.fs.read(&self.alloc_path(id)) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(Error::from_io("session.alloc_read", error)),
        };
        parse_alloc(&bytes).map(Some)
    }

    /// Write the allocation atomically.
    pub fn write_alloc(&self, id: &SessionId, alloc: &Alloc) -> Result<()> {
        let worktrees: Vec<JsonValue> = alloc
            .worktrees
            .iter()
            .map(|entry| {
                let mut obj = serde_json::Map::new();
                obj.insert("repo_id".into(), json!(entry.repo_id));
                obj.insert("checkout_id".into(), json!(entry.checkout_id));
                obj.insert("path".into(), json!(entry.path));
                obj.insert("branch".into(), json!(entry.branch));
                obj.insert("base_ref".into(), json!(entry.base_ref));
                obj.insert("base_commit".into(), json!(entry.base_commit));
                if let Some(start_commit) = &entry.start_commit {
                    obj.insert("start_commit".into(), json!(start_commit));
                }
                if let Some(overlay_tree) = &entry.overlay_tree {
                    obj.insert("overlay_tree".into(), json!(overlay_tree));
                }
                if !entry.deleted.is_empty() {
                    obj.insert("deleted".into(), json!(entry.deleted));
                }
                JsonValue::Object(obj)
            })
            .collect();
        let body = canonical_json(&json!({
            "created_at": alloc.created_at,
            "worktrees": worktrees,
        }))?;
        atomic_write(
            self.host.fs,
            &self.home.cas_tmp(),
            &self.alloc_path(id),
            &body,
            FileMode::Private,
        )
        .map_err(|error| Error::from_io("session.alloc_write", error))
    }

    /// Remove the allocation.
    pub fn remove_alloc(&self, id: &SessionId) -> Result<()> {
        remove_if_present(self.host.fs, &self.alloc_path(id))
    }

    /// Write the pre-alloc creation request.
    pub fn write_request(&self, id: &SessionId, request: &CreationRequest) -> Result<()> {
        let mut obj = serde_json::Map::new();
        obj.insert("repos".into(), json!(request.repos));
        obj.insert("base".into(), json!(request.base));
        if !request.repo_bases.is_empty() {
            obj.insert("repo_bases".into(), json!(request.repo_bases));
        }
        let body = canonical_json(&JsonValue::Object(obj))?;
        atomic_write(
            self.host.fs,
            &self.home.cas_tmp(),
            &self.request_path(id),
            &body,
            FileMode::Private,
        )
        .map_err(|error| Error::from_io("session.request_write", error))
    }

    /// Read the pre-alloc creation request.
    pub fn read_request(&self, id: &SessionId) -> Result<Option<CreationRequest>> {
        let bytes = match self.host.fs.read(&self.request_path(id)) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(Error::from_io("session.request_read", error)),
        };
        let value: JsonValue = serde_json::from_slice(&bytes)
            .map_err(|error| Error::invariant("session.request_corrupt", error.to_string()))?;
        let mut repos = Vec::new();
        if let Some(array) = value.get("repos").and_then(JsonValue::as_array) {
            for item in array {
                if let Some(text) = item.as_str() {
                    repos.push(text.to_string());
                }
            }
        }
        let base = value
            .get("base")
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        let mut repo_bases = BTreeMap::new();
        if let Some(map) = value.get("repo_bases").and_then(JsonValue::as_object) {
            for (k, v) in map {
                if let Some(text) = v.as_str() {
                    repo_bases.insert(k.clone(), text.to_string());
                }
            }
        }
        Ok(Some(CreationRequest {
            repos,
            base,
            repo_bases,
        }))
    }

    /// Remove the creation request.
    pub fn remove_request(&self, id: &SessionId) -> Result<()> {
        remove_if_present(self.host.fs, &self.request_path(id))
    }

    /// Mark that cleanup of a terminal session did not finish.
    pub fn write_cleanup_pending(&self, id: &SessionId) -> Result<()> {
        atomic_write(
            self.host.fs,
            &self.home.cas_tmp(),
            &self.cleanup_pending_path(id),
            b"true",
            FileMode::Private,
        )
        .map_err(|error| Error::from_io("session.cleanup_pending_write", error))
    }

    /// True when a cleanup marker is present.
    pub fn has_cleanup_pending(&self, id: &SessionId) -> bool {
        self.host
            .fs
            .metadata(&self.cleanup_pending_path(id))
            .is_ok()
    }

    /// Clear the cleanup marker.
    pub fn remove_cleanup_pending(&self, id: &SessionId) -> Result<()> {
        remove_if_present(self.host.fs, &self.cleanup_pending_path(id))
    }

    /// Session directory ids that exist. Names that are not 32-hex ids are not
    /// xqua sessions and are ignored.
    pub fn dirs(&self) -> Result<Vec<SessionId>> {
        let entries = match self.host.fs.read_dir(&self.sessions_dir()) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(Error::from_io("session.list", error)),
        };
        let mut dirs: Vec<SessionId> = entries
            .into_iter()
            .filter(|entry| entry.is_dir)
            .filter_map(|entry| SessionId::parse(entry.name).ok())
            .collect();
        dirs.sort();
        Ok(dirs)
    }

    /// Move a session directory to trash.
    pub fn trash_dir(&self, id: &SessionId) -> Result<()> {
        let path = self.dir(id);
        if self.host.fs.metadata(&path).is_err() {
            return Ok(());
        }
        xqua_os::trash(self.host.fs, &path, &self.home.path("state/trash"))
            .map(|_| ())
            .map_err(|error| {
                Error::new(
                    "session.trash",
                    error.exit,
                    format!("could not trash session {id}: {}", error.message),
                )
            })
    }
}

/// The part of a creation request that is not already in the session record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CreationRequest {
    /// Member labels to include; empty means every member.
    pub repos: Vec<String>,
    /// Uniform base branch or `commit:<hex>`; absent uses the workspace pin.
    pub base: Option<String>,
    /// Per-repo base overrides (`<repo_label> -> <ref>`).
    pub repo_bases: BTreeMap<String, String>,
}

fn remove_if_present(fs: &dyn xqua_os::Fs, path: &std::path::Path) -> Result<()> {
    match fs.remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(Error::from_io("session.remove", error)),
    }
}

fn render_record(record: &SessionRecord) -> String {
    let mut doc = DocumentMut::new();
    doc["schema"] = value(record.schema as i64);
    doc["id"] = value(&record.id);
    doc["slug"] = value(&record.slug);
    doc["kind"] = value(record.kind.as_str());
    doc["state"] = value(record.state.as_str());
    doc["created_at"] = value(&record.created_at);
    doc["updated_at"] = value(&record.updated_at);
    doc["workspace"] = value(&record.workspace);
    if !record.namespace.is_default() {
        doc["namespace"] = value(record.namespace.as_str());
    }
    if let Some(label) = &record.label {
        doc["label"] = value(label.as_str());
    }
    doc["required_gates"] = Item::Value(Value::Array(string_array(&record.required_gates)));
    doc["protected_globs"] = Item::Value(Value::Array(string_array(&record.protected_globs)));
    doc["high_risk_globs"] = Item::Value(Value::Array(string_array(&record.high_risk_globs)));
    if !record.law_globs.is_empty() {
        doc["law_globs"] = Item::Value(Value::Array(string_array(&record.law_globs)));
    }
    if record.signing_required {
        doc["signing_required"] = value(true);
    }
    if record.queue_approvals == QueueApprovals::CarryDisjoint {
        doc["queue_approvals"] = value(QUEUE_CARRY_DISJOINT);
    }
    doc["landed_repos"] = Item::Value(Value::Array(string_array(&record.landed_repos)));
    if let Some(forked) = &record.forked_from {
        let mut table = Table::new();
        table["session_id"] = value(&forked.session_id);
        if let Some(snapshot_id) = &forked.snapshot_id {
            table["snapshot_id"] = value(snapshot_id);
        }
        doc["forked_from"] = Item::Table(table);
    }
    let mut trusted_keys = ArrayOfTables::new();
    for key in &record.trusted_keys {
        let mut table = Table::new();
        table["id"] = value(&key.id);
        table["public"] = value(&key.public);
        table["label"] = value(&key.label);
        trusted_keys.push(table);
    }
    doc["trusted_keys"] = Item::ArrayOfTables(trusted_keys);
    let mut reviewed = ArrayOfTables::new();
    for repo in &record.reviewed {
        let mut table = Table::new();
        table["repo_id"] = value(&repo.repo_id);
        table["commit"] = value(&repo.commit);
        table["tree"] = value(&repo.tree);
        reviewed.push(table);
    }
    doc["reviewed"] = Item::ArrayOfTables(reviewed);
    let mut repos = ArrayOfTables::new();
    for repo in &record.repos {
        let mut table = Table::new();
        table["repo_id"] = value(&repo.repo_id);
        table["checkout_id"] = value(&repo.checkout_id);
        table["base_ref"] = value(&repo.base_ref);
        table["base_commit"] = value(&repo.base_commit);
        table["commit"] = value(&repo.commit);
        table["branch"] = value(&repo.branch);
        table["worktree"] = value(&repo.worktree);
        table["tree"] = value(&repo.tree);
        table["high_risk_paths"] = Item::Value(Value::Array(string_array(&repo.high_risk_paths)));
        if let Some(origin) = &repo.approval_origin {
            table["origin_base"] = value(&origin.base_commit);
            table["origin_commit"] = value(&origin.commit);
            table["origin_tree"] = value(&origin.tree);
        }
        repos.push(table);
    }
    doc["repos"] = Item::ArrayOfTables(repos);
    doc.to_string()
}

fn string_array(values: &[String]) -> Array {
    let mut array = Array::new();
    for value in values {
        array.push(value.as_str());
    }
    array
}

fn parse_record(bytes: &[u8]) -> Result<SessionRecord> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Error::invariant("session.record_corrupt", "session.toml is not UTF-8"))?;
    let doc = DocumentMut::from_str(text)
        .map_err(|error| Error::invariant("session.record_corrupt", error.to_string()))?;
    let schema = doc
        .get("schema")
        .and_then(Item::as_integer)
        .ok_or_else(|| Error::invariant("session.record_corrupt", "schema is required"))?;
    if schema != 1 {
        return Err(Error::invariant(
            "session.record_corrupt",
            format!("unknown session schema {schema}"),
        ));
    }
    let mut required_gates = Vec::new();
    if let Some(item) = doc.get("required_gates") {
        required_gates = strings(item, "required_gates")?;
    }
    let mut landed_repos = Vec::new();
    if let Some(item) = doc.get("landed_repos") {
        landed_repos = strings(item, "landed_repos")?;
    }
    let protected_globs = optional_globs(&doc, "protected_globs")?;
    let high_risk_globs = optional_globs(&doc, "high_risk_globs")?;
    let law_globs = optional_globs(&doc, "law_globs")?;
    let signing_required = match doc.get("signing_required") {
        None => false,
        Some(item) => item.as_bool().ok_or_else(|| {
            Error::invariant(
                "session.record_corrupt",
                "signing_required must be a boolean",
            )
        })?,
    };
    let trusted_keys = parse_trusted_keys(&doc)?;
    if signing_required && trusted_keys.is_empty() {
        return Err(Error::invariant(
            "session.record_corrupt",
            "signing_required is true but trusted_keys is empty",
        ));
    }
    let mut reviewed = Vec::new();
    if let Some(Item::ArrayOfTables(tables)) = doc.get("reviewed") {
        for table in tables.iter() {
            let repo_id = table_string(table, "repo_id")?;
            RepoId::parse(repo_id.clone())?;
            let commit = table_string(table, "commit")?;
            let tree = table_string(table, "tree")?;
            validate_oid(&commit)?;
            validate_oid(&tree)?;
            reviewed.push(RepoSubject {
                repo_id,
                commit,
                tree,
            });
        }
    }
    let mut repos = Vec::new();
    if let Some(Item::ArrayOfTables(tables)) = doc.get("repos") {
        for table in tables.iter() {
            repos.push(repo_from_table(table)?);
        }
    }
    let forked_from = parse_forked_from(&doc)?;
    let namespace = match doc.get("namespace") {
        None => SessionNamespace::default_ns(),
        Some(item) => {
            let text = item.as_str().ok_or_else(|| {
                Error::invariant("session.record_corrupt", "namespace must be a string")
            })?;
            SessionNamespace::parse(text)
                .map_err(|error| Error::invariant("session.record_corrupt", error.message))?
        }
    };
    let label = match doc.get("label") {
        None => None,
        Some(item) => {
            let text = item.as_str().ok_or_else(|| {
                Error::invariant("session.record_corrupt", "label must be a string")
            })?;
            validate_session_label(text)
                .map_err(|error| Error::invariant("session.record_corrupt", error.message))?;
            Some(text.to_string())
        }
    };
    let queue_approvals = match doc.get("queue_approvals") {
        None => QueueApprovals::Fresh,
        Some(item) => match item.as_str() {
            Some(QUEUE_FRESH) => QueueApprovals::Fresh,
            Some(QUEUE_CARRY_DISJOINT) => QueueApprovals::CarryDisjoint,
            _ => {
                return Err(Error::invariant(
                    "session.record_corrupt",
                    "queue_approvals must be \"fresh\" or \"carry-disjoint\"",
                ));
            }
        },
    };
    let id = doc_string(&doc, "id")?;
    SessionId::parse(id.clone())?;
    Ok(SessionRecord {
        schema: schema as u32,
        id,
        slug: doc_string(&doc, "slug")?,
        kind: SessionKind::parse(&doc_string(&doc, "kind")?)?,
        state: SessionState::parse(&doc_string(&doc, "state")?)?,
        created_at: doc_string(&doc, "created_at")?,
        updated_at: doc_string(&doc, "updated_at")?,
        workspace: doc_string(&doc, "workspace")?,
        required_gates,
        protected_globs,
        high_risk_globs,
        law_globs,
        signing_required,
        trusted_keys,
        repos,
        landed_repos,
        reviewed,
        forked_from,
        namespace,
        label,
        queue_approvals,
    })
}

fn parse_forked_from(doc: &DocumentMut) -> Result<Option<ForkOrigin>> {
    let Some(item) = doc.get("forked_from") else {
        return Ok(None);
    };
    let table = item
        .as_table_like()
        .ok_or_else(|| Error::invariant("session.record_corrupt", "forked_from must be a table"))?;
    for (key, _) in table.iter() {
        if !matches!(key, "session_id" | "snapshot_id") {
            return Err(Error::invariant(
                "session.record_corrupt",
                format!("unknown key {key} in forked_from"),
            ));
        }
    }
    let session_id = table
        .get("session_id")
        .and_then(Item::as_str)
        .ok_or_else(|| {
            Error::invariant(
                "session.record_corrupt",
                "forked_from is missing session_id",
            )
        })?
        .to_string();
    SessionId::parse(session_id.clone())
        .map_err(|error| Error::invariant("session.record_corrupt", error.message))?;
    let snapshot_id = match table.get("snapshot_id") {
        None => None,
        Some(item) => {
            let s = item.as_str().ok_or_else(|| {
                Error::invariant(
                    "session.record_corrupt",
                    "forked_from.snapshot_id must be a string",
                )
            })?;
            SnapshotId::parse(s.to_string())
                .map_err(|error| Error::invariant("session.record_corrupt", error.message))?;
            Some(s.to_string())
        }
    };
    Ok(Some(ForkOrigin {
        session_id,
        snapshot_id,
    }))
}

fn parse_trusted_keys(doc: &DocumentMut) -> Result<Vec<TrustedKey>> {
    let Some(item) = doc.get("trusted_keys") else {
        return Ok(Vec::new());
    };
    let mut tables: Vec<&dyn TableLike> = Vec::new();
    match item {
        Item::ArrayOfTables(array) => {
            for table in array.iter() {
                tables.push(table);
            }
        }
        Item::Value(Value::Array(array)) => {
            for value in array.iter() {
                let table = value.as_inline_table().ok_or_else(|| {
                    Error::invariant(
                        "session.record_corrupt",
                        "trusted_keys entries must be tables",
                    )
                })?;
                tables.push(table);
            }
        }
        _ => {
            return Err(Error::invariant(
                "session.record_corrupt",
                "trusted_keys must be an array of tables",
            ));
        }
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(tables.len());
    for table in tables {
        for (key, _) in table.iter() {
            if !matches!(key, "id" | "public" | "label") {
                return Err(Error::invariant(
                    "session.record_corrupt",
                    format!("unknown key {key} in trusted_keys"),
                ));
            }
        }
        let id = table
            .get("id")
            .and_then(Item::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::invariant("session.record_corrupt", "trusted key is missing id"))?
            .to_string();
        if !is_hex16(&id) {
            return Err(Error::invariant(
                "session.record_corrupt",
                format!("trusted key id {id:?} is not 16 lowercase hex characters"),
            ));
        }
        let public = table
            .get("public")
            .and_then(Item::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Error::invariant("session.record_corrupt", "trusted key is missing public")
            })?
            .to_string();
        let pub32 = hex_decode_32(&public).map_err(|_| {
            Error::invariant(
                "session.record_corrupt",
                format!("trusted key {id} public is not 64 lowercase hex characters"),
            )
        })?;
        if pubkey_id(&pub32) != id {
            return Err(Error::invariant(
                "session.record_corrupt",
                format!("trusted key id {id} does not match public key"),
            ));
        }
        let label = match table.get("label") {
            None => String::new(),
            Some(item) => {
                let s = item.as_str().ok_or_else(|| {
                    Error::invariant(
                        "session.record_corrupt",
                        "trusted key label must be a string",
                    )
                })?;
                if s.contains('\0') {
                    return Err(Error::invariant(
                        "session.record_corrupt",
                        "trusted key label must not contain NUL",
                    ));
                }
                s.to_string()
            }
        };
        if !seen.insert(id.clone()) {
            return Err(Error::invariant(
                "session.record_corrupt",
                format!("duplicate trusted key id {id}"),
            ));
        }
        out.push(TrustedKey { id, public, label });
    }
    Ok(out)
}

fn optional_globs(doc: &DocumentMut, name: &str) -> Result<Vec<String>> {
    let Some(item) = doc.get(name) else {
        return Ok(Vec::new());
    };
    let globs = strings(item, name)?;
    for glob in &globs {
        validate_glob(glob).map_err(|error| {
            Error::invariant(
                "session.record_corrupt",
                format!("{name} contains an invalid glob: {}", error.message),
            )
        })?;
    }
    Ok(globs)
}

fn repo_from_table(table: &Table) -> Result<RepoRecord> {
    let repo_id = table_string(table, "repo_id")?;
    RepoId::parse(repo_id.clone())?;
    let checkout_id = table_string(table, "checkout_id")?;
    CheckoutId::parse(checkout_id.clone())?;
    Ok(RepoRecord {
        repo_id,
        checkout_id,
        base_ref: table_string(table, "base_ref")?,
        base_commit: table_string(table, "base_commit")?,
        commit: table_string(table, "commit")?,
        branch: table_string(table, "branch")?,
        worktree: table_string(table, "worktree")?,
        tree: table_string(table, "tree")?,
        high_risk_paths: match table.get("high_risk_paths") {
            Some(item) => strings(item, "high_risk_paths")?,
            None => Vec::new(),
        },
        approval_origin: parse_origin(table)?,
    })
}

fn parse_origin(table: &Table) -> Result<Option<ApprovalOrigin>> {
    let keys = ["origin_base", "origin_commit", "origin_tree"];
    let present = keys.iter().filter(|key| table.contains_key(key)).count();
    if present == 0 {
        return Ok(None);
    }
    if present != keys.len() {
        return Err(Error::invariant(
            "session.record_corrupt",
            "origin_base, origin_commit, and origin_tree are all present or all absent",
        ));
    }
    let oid = |name: &str| -> Result<String> {
        let text = table_string(table, name)?;
        validate_oid(&text)
            .map_err(|error| Error::invariant("session.record_corrupt", error.message))?;
        Ok(text)
    };
    Ok(Some(ApprovalOrigin {
        base_commit: oid("origin_base")?,
        commit: oid("origin_commit")?,
        tree: oid("origin_tree")?,
    }))
}

fn parse_pending(bytes: &[u8]) -> Result<Pending> {
    let value: JsonValue = serde_json::from_slice(bytes)
        .map_err(|error| Error::invariant("session.pending_corrupt", error.to_string()))?;
    let target = value
        .get("target")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| Error::invariant("session.pending_corrupt", "pending.json has no target"))?;
    let mut effects = Vec::new();
    if let Some(array) = value.get("effects").and_then(JsonValue::as_array) {
        for item in array {
            if let Some(text) = item.as_str() {
                effects.push(Effect::parse(text)?);
            }
        }
    }
    Ok(Pending {
        target: SessionState::parse(target)?,
        effects,
        started_at: value
            .get("started_at")
            .and_then(JsonValue::as_str)
            .unwrap_or("0")
            .to_string(),
    })
}

fn parse_alloc(bytes: &[u8]) -> Result<Alloc> {
    let value: JsonValue = serde_json::from_slice(bytes)
        .map_err(|error| Error::invariant("session.alloc_corrupt", error.to_string()))?;
    let mut worktrees = Vec::new();
    if let Some(array) = value.get("worktrees").and_then(JsonValue::as_array) {
        for item in array {
            let repo_id = json_string(item, "repo_id")?;
            RepoId::parse(repo_id.clone())?;
            let checkout_id = json_string(item, "checkout_id")?;
            CheckoutId::parse(checkout_id.clone())?;
            let start_commit = match item.get("start_commit").filter(|v| !v.is_null()) {
                None => None,
                Some(val) => {
                    let s = val.as_str().ok_or_else(|| {
                        Error::invariant(
                            "session.alloc_corrupt",
                            "alloc.json start_commit must be a string",
                        )
                    })?;
                    validate_oid(s).map_err(|error| {
                        Error::invariant("session.alloc_corrupt", error.message)
                    })?;
                    Some(s.to_string())
                }
            };
            let overlay_tree = match item.get("overlay_tree").filter(|v| !v.is_null()) {
                None => None,
                Some(val) => {
                    let s = val.as_str().ok_or_else(|| {
                        Error::invariant(
                            "session.alloc_corrupt",
                            "alloc.json overlay_tree must be a string",
                        )
                    })?;
                    TreeHash::parse(s.to_string()).map_err(|error| {
                        Error::invariant("session.alloc_corrupt", error.message)
                    })?;
                    Some(s.to_string())
                }
            };
            let deleted = match item.get("deleted").filter(|v| !v.is_null()) {
                None => Vec::new(),
                Some(val) => {
                    let arr = val.as_array().ok_or_else(|| {
                        Error::invariant(
                            "session.alloc_corrupt",
                            "alloc.json deleted must be an array",
                        )
                    })?;
                    arr.iter()
                        .map(|entry| {
                            entry.as_str().map(str::to_string).ok_or_else(|| {
                                Error::invariant(
                                    "session.alloc_corrupt",
                                    "alloc.json deleted must contain only strings",
                                )
                            })
                        })
                        .collect::<Result<Vec<String>>>()?
                }
            };
            worktrees.push(AllocEntry {
                repo_id,
                checkout_id,
                path: json_string(item, "path")?,
                branch: json_string(item, "branch")?,
                base_ref: json_string(item, "base_ref")?,
                base_commit: json_string(item, "base_commit")?,
                start_commit,
                overlay_tree,
                deleted,
            });
        }
    }
    Ok(Alloc {
        created_at: value
            .get("created_at")
            .and_then(JsonValue::as_str)
            .unwrap_or("0")
            .to_string(),
        worktrees,
    })
}

fn parse_snapshot(
    bytes: &[u8],
    expected_session: &SessionId,
    expected_id: &SnapshotId,
) -> Result<SessionSnapshot> {
    let corrupt = |msg: String| Error::invariant("session.snapshot_corrupt", msg);
    let value: JsonValue =
        serde_json::from_slice(bytes).map_err(|error| corrupt(error.to_string()))?;
    let schema = value
        .get("schema")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| corrupt("snapshot schema is required".to_string()))?;
    if schema != 1 {
        return Err(corrupt(format!("unsupported snapshot schema {schema}")));
    }
    let id = value
        .get("id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| corrupt("snapshot id is required".to_string()))?
        .to_string();
    SnapshotId::parse(id.clone()).map_err(|e| corrupt(e.message))?;
    if id != expected_id.as_str() {
        return Err(corrupt(format!(
            "snapshot id {id} does not match filename {}",
            expected_id.as_str()
        )));
    }
    let session_id = value
        .get("session_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| corrupt("snapshot session_id is required".to_string()))?
        .to_string();
    SessionId::parse(session_id.clone()).map_err(|e| corrupt(e.message))?;
    if session_id != expected_session.as_str() {
        return Err(corrupt(format!(
            "snapshot session_id {session_id} does not match {}",
            expected_session.as_str()
        )));
    }
    let label = match value.get("label") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) => {
            validate_snapshot_label(s).map_err(|e| corrupt(e.message))?;
            Some(s.clone())
        }
        Some(_) => return Err(corrupt("snapshot label must be a string".to_string())),
    };
    let created_at = value
        .get("created_at")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| corrupt("snapshot created_at must be a decimal timestamp".to_string()))?
        .to_string();
    let repos_arr = value
        .get("repos")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| corrupt("snapshot repos must be an array".to_string()))?;
    let mut repos = Vec::with_capacity(repos_arr.len());
    for item in repos_arr {
        let repo_id = item
            .get("repo_id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| corrupt("snapshot repo_id is required".to_string()))?
            .to_string();
        RepoId::parse(repo_id.clone()).map_err(|e| corrupt(e.message))?;
        let head_commit = item
            .get("head_commit")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| corrupt("snapshot head_commit is required".to_string()))?
            .to_string();
        validate_oid(&head_commit).map_err(|e| corrupt(e.message))?;
        let head_tree = item
            .get("head_tree")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| corrupt("snapshot head_tree is required".to_string()))?
            .to_string();
        validate_oid(&head_tree).map_err(|e| corrupt(e.message))?;
        let overlay_tree = match item.get("overlay_tree") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => {
                Some(TreeHash::parse(s.clone()).map_err(|e| corrupt(e.message))?)
            }
            Some(_) => {
                return Err(corrupt(
                    "snapshot overlay_tree must be a string or null".to_string(),
                ));
            }
        };
        let deleted_arr = item
            .get("deleted")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| corrupt("snapshot deleted must be an array".to_string()))?;
        let mut deleted = Vec::with_capacity(deleted_arr.len());
        for d in deleted_arr {
            let s = d
                .as_str()
                .ok_or_else(|| corrupt("snapshot deleted entries must be strings".to_string()))?;
            deleted.push(s.to_string());
        }
        let dirty_files_u64 = item
            .get("dirty_files")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| corrupt("snapshot dirty_files is required".to_string()))?;
        let dirty_files = usize::try_from(dirty_files_u64)
            .map_err(|_| corrupt("snapshot dirty_files overflows usize".to_string()))?;
        let overlay_bytes = item
            .get("overlay_bytes")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| corrupt("snapshot overlay_bytes is required".to_string()))?;
        repos.push(RepoSnapshot {
            repo_id,
            head_commit,
            head_tree,
            overlay_tree,
            deleted,
            dirty_files,
            overlay_bytes,
        });
    }
    Ok(SessionSnapshot {
        schema: 1,
        id,
        session_id,
        label,
        created_at,
        repos,
    })
}

fn json_string(value: &JsonValue, name: &str) -> Result<String> {
    value
        .get(name)
        .and_then(JsonValue::as_str)
        .map(str::to_string)
        .ok_or_else(|| {
            Error::invariant("session.alloc_corrupt", format!("alloc.json has no {name}"))
        })
}

fn strings(item: &Item, name: &str) -> Result<Vec<String>> {
    let array = item.as_array().ok_or_else(|| {
        Error::invariant("session.record_corrupt", format!("{name} must be an array"))
    })?;
    array
        .iter()
        .map(|value| {
            value.as_str().map(str::to_string).ok_or_else(|| {
                Error::invariant(
                    "session.record_corrupt",
                    format!("{name} must contain only strings"),
                )
            })
        })
        .collect()
}

fn doc_string(doc: &DocumentMut, name: &str) -> Result<String> {
    doc.get(name)
        .and_then(Item::as_str)
        .map(str::to_string)
        .ok_or_else(|| {
            Error::invariant(
                "session.record_corrupt",
                format!("session.toml is missing {name}"),
            )
        })
}

fn table_string(table: &Table, name: &str) -> Result<String> {
    table
        .get(name)
        .and_then(Item::as_str)
        .map(str::to_string)
        .ok_or_else(|| {
            Error::invariant(
                "session.record_corrupt",
                format!("a session repo is missing {name}"),
            )
        })
}

#[cfg(test)]
mod tests {
    use xqua_cas::hash::{hex_encode, pubkey_id};
    use xqua_workspace::QueueApprovals;

    use super::{parse_alloc, parse_record, render_record};
    use crate::model::{
        ApprovalOrigin, ForkOrigin, SessionKind, SessionNamespace, SessionRecord, SessionState,
    };

    #[test]
    fn record_queue_approvals_and_origin_roundtrip_partial_origin_corrupt() {
        let legacy = parse_record(base_toml("").as_bytes()).expect("legacy record");
        assert_eq!(legacy.queue_approvals, QueueApprovals::Fresh);
        let rendered = render_record(&legacy);
        assert!(!rendered.contains("queue_approvals") && !rendered.contains("origin_"));

        let explicit = parse_record(base_toml("queue_approvals = \"fresh\"\n").as_bytes())
            .expect("explicit fresh");
        assert_eq!(explicit, legacy);

        let (commit, tree, base) = ("1".repeat(40), "2".repeat(40), "3".repeat(40));
        let repo = |extra: &str| {
            format!(
                "[[repos]]\nrepo_id = \"{}\"\ncheckout_id = \"{}\"\nbase_ref = \"main\"\n\
                 base_commit = \"{base}\"\ncommit = \"{commit}\"\nbranch = \"b\"\n\
                 worktree = \"/w\"\ntree = \"{tree}\"\n{extra}",
                "c".repeat(32),
                "d".repeat(32)
            )
        };
        let mut carried = parse_record(
            base_toml(&format!(
                "queue_approvals = \"carry-disjoint\"\n{}",
                repo("")
            ))
            .as_bytes(),
        )
        .expect("carry record");
        assert_eq!(carried.queue_approvals, QueueApprovals::CarryDisjoint);
        assert!(carried.repos[0].approval_origin.is_none());
        carried.repos[0].approval_origin = Some(ApprovalOrigin {
            base_commit: base.clone(),
            commit: commit.clone(),
            tree: tree.clone(),
        });
        let rendered = render_record(&carried);
        assert!(rendered.contains("queue_approvals = \"carry-disjoint\""));
        assert!(rendered.contains("origin_tree"));
        assert_eq!(parse_record(rendered.as_bytes()).expect("reparse"), carried);

        for bad in [
            "queue_approvals = \"carry\"\n".to_string(),
            "queue_approvals = 1\n".to_string(),
            repo(&format!("origin_base = \"{base}\"\n")),
            repo(&format!(
                "origin_base = \"{base}\"\norigin_commit = \"{commit}\"\norigin_tree = \"nope\"\n"
            )),
        ] {
            let err = parse_record(base_toml(&bad).as_bytes()).expect_err("corrupt");
            assert_eq!(err.code, "session.record_corrupt", "{bad}");
            assert_eq!(err.exit, 4);
        }
    }

    #[test]
    fn record_namespace_default_omitted_and_corrupt_fails_closed() {
        let legacy_text = base_toml("");
        let legacy = parse_record(legacy_text.as_bytes()).expect("legacy record");
        assert!(legacy.namespace.is_default());
        let rendered = render_record(&legacy);
        assert!(!rendered.contains("namespace"));
        assert_eq!(parse_record(rendered.as_bytes()).expect("reparse"), legacy);

        let mut named = legacy.clone();
        named.namespace = SessionNamespace::parse("swarm-1").expect("namespace");
        let rendered = render_record(&named);
        assert!(rendered.contains("namespace = \"swarm-1\""));
        assert_eq!(parse_record(rendered.as_bytes()).expect("reparse"), named);

        for bad in [
            "namespace = \"Bad\"\n",
            "namespace = 1\n",
            "namespace = \"\"\n",
        ] {
            let err = parse_record(base_toml(bad).as_bytes()).expect_err("bad namespace");
            assert_eq!(err.code, "session.record_corrupt", "{bad}");
            assert_eq!(err.exit, 4);
        }
    }

    fn base_toml(extra: &str) -> String {
        let sid = "a".repeat(32);
        format!(
            "schema = 1\n\
             id = \"{sid}\"\n\
             slug = \"s\"\n\
             kind = \"work\"\n\
             state = \"created\"\n\
             created_at = \"1\"\n\
             updated_at = \"1\"\n\
             workspace = \"w\"\n\
             required_gates = []\n\
             protected_globs = []\n\
             high_risk_globs = []\n\
             landed_repos = []\n\
             {extra}"
        )
    }

    #[test]
    fn record_signing_legacy_and_roundtrip() {
        let legacy = parse_record(base_toml("").as_bytes()).expect("legacy session.toml");
        assert!(!legacy.signing_required);
        assert!(legacy.trusted_keys.is_empty());
        let rendered_legacy = render_record(&legacy);
        assert!(!rendered_legacy.contains("signing_required"));
        assert!(!rendered_legacy.contains("trusted_keys"));

        let pub_bytes = [0x33u8; 32];
        let id = pubkey_id(&pub_bytes);
        let public = hex_encode(&pub_bytes);
        let record = SessionRecord {
            schema: 1,
            id: "a".repeat(32),
            slug: "s".to_string(),
            kind: SessionKind::Work,
            state: SessionState::Created,
            created_at: "1".to_string(),
            updated_at: "1".to_string(),
            workspace: "w".to_string(),
            required_gates: Vec::new(),
            protected_globs: Vec::new(),
            high_risk_globs: Vec::new(),
            law_globs: Vec::new(),
            signing_required: true,
            trusted_keys: vec![xqua_workspace::TrustedKey {
                id: id.clone(),
                public: public.clone(),
                label: "ci".to_string(),
            }],
            repos: Vec::new(),
            landed_repos: Vec::new(),
            reviewed: Vec::new(),
            forked_from: None,
            namespace: SessionNamespace::default_ns(),
            label: None,
            queue_approvals: QueueApprovals::Fresh,
        };
        let rendered = render_record(&record);
        assert!(rendered.contains("signing_required = true"));
        assert!(rendered.contains("[[trusted_keys]]"));
        assert!(!rendered.contains("forked_from"));
        let reparsed = parse_record(rendered.as_bytes()).expect("roundtrip");
        assert_eq!(reparsed, record);

        // Inline array form is also accepted.
        let inline = base_toml(&format!(
            "signing_required = false\n\
             trusted_keys = [{{ id = \"{id}\", public = \"{public}\" }}]\n"
        ));
        let parsed_inline = parse_record(inline.as_bytes()).expect("inline trusted_keys");
        assert!(!parsed_inline.signing_required);
        assert_eq!(parsed_inline.trusted_keys.len(), 1);
        assert_eq!(parsed_inline.trusted_keys[0].label, "");
    }

    #[test]
    fn record_signing_rejects_corrupt_with_exit_4() {
        let pub_bytes = [0xabu8; 32];
        let id = pubkey_id(&pub_bytes);
        let public = hex_encode(&pub_bytes);
        let other_id = pubkey_id(&[0x55u8; 32]);

        let cases = [
            "signing_required = \"true\"\n".to_string(),
            "signing_required = true\n".to_string(),
            "signing_required = true\ntrusted_keys = []\n".to_string(),
            "trusted_keys = \"bad\"\n".to_string(),
            format!(
                "signing_required = true\n\
                 [[trusted_keys]]\nid = \"bad\"\npublic = \"{public}\"\n"
            ),
            format!(
                "signing_required = true\n\
                 [[trusted_keys]]\nid = \"{id}\"\npublic = \"bad-hex\"\n"
            ),
            format!(
                "signing_required = true\n\
                 [[trusted_keys]]\nid = \"{id}\"\npublic = \"{}\"\n",
                public.to_ascii_uppercase()
            ),
            format!(
                "signing_required = true\n\
                 [[trusted_keys]]\nid = \"{other_id}\"\npublic = \"{public}\"\n"
            ),
            format!(
                "signing_required = true\n\
                 [[trusted_keys]]\nid = \"{id}\"\npublic = \"{public}\"\n\
                 [[trusted_keys]]\nid = \"{id}\"\npublic = \"{public}\"\n"
            ),
            format!(
                "signing_required = true\n\
                 [[trusted_keys]]\nid = \"{id}\"\npublic = \"{public}\"\nlabel = \"a\\u0000b\"\n"
            ),
        ];

        for case in cases {
            let err = parse_record(base_toml(&case).as_bytes()).expect_err("corrupt record");
            assert_eq!(err.code, "session.record_corrupt", "case: {case}");
            assert_eq!(err.exit, 4, "case: {case}");
        }
    }

    #[test]
    fn record_forked_from_and_legacy_alloc_roundtrip() {
        let legacy = parse_record(base_toml("").as_bytes()).expect("legacy record");
        assert!(legacy.forked_from.is_none());

        let mut forked = legacy.clone();
        forked.forked_from = Some(ForkOrigin {
            session_id: "b".repeat(32),
            snapshot_id: Some("snap-1".to_string()),
        });
        let rendered = render_record(&forked);
        assert!(rendered.contains("[forked_from]"));
        let reparsed = parse_record(rendered.as_bytes()).expect("forked_from roundtrip");
        assert_eq!(reparsed, forked);

        for bad in [
            "forked_from = \"bad\"\n".to_string(),
            format!(
                "[forked_from]\nsession_id = \"{}\"\nextra = 1\n",
                "b".repeat(32)
            ),
            "[forked_from]\nsession_id = \"not-hex\"\n".to_string(),
            format!(
                "[forked_from]\nsession_id = \"{}\"\nsnapshot_id = \"BAD\"\n",
                "b".repeat(32)
            ),
        ] {
            let err = parse_record(base_toml(&bad).as_bytes()).expect_err("bad forked_from");
            assert_eq!(err.code, "session.record_corrupt");
            assert_eq!(err.exit, 4);
        }

        let repo_id = "c".repeat(32);
        let checkout_id = "d".repeat(32);
        let commit = "e".repeat(40);
        let legacy_alloc = format!(
            "{{\"created_at\":\"1\",\"worktrees\":[{{\"repo_id\":\"{repo_id}\",\"checkout_id\":\"{checkout_id}\",\"path\":\"/tmp/wt\",\"branch\":\"session/a/s\",\"base_ref\":\"main\",\"base_commit\":\"{commit}\"}}]}}"
        );
        let parsed = parse_alloc(legacy_alloc.as_bytes()).expect("legacy alloc");
        assert_eq!(parsed.worktrees.len(), 1);
        assert!(parsed.worktrees[0].start_commit.is_none());
        assert!(parsed.worktrees[0].overlay_tree.is_none());
        assert!(parsed.worktrees[0].deleted.is_empty());
    }
}
