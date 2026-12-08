//! Read and write `session.toml`, `pending.json`, and `alloc.json`.

use std::{path::PathBuf, str::FromStr};

use serde_json::{Value as JsonValue, json};
use toml_edit::{Array, ArrayOfTables, DocumentMut, Item, Table, Value, value};
use xqua_cas::canonical_json;
use xqua_git::{CheckoutId, RepoId, validate_oid};
use xqua_home::Home;
use xqua_os::{Error, FileMode, Host, LockHandle, LockMode, Result, atomic_write, lock_with};
use xqua_record::RepoSubject;
use xqua_workspace::validate_glob;

use crate::model::{
    Alloc, AllocEntry, Effect, Pending, RepoRecord, SessionId, SessionKind, SessionRecord,
    SessionState,
};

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
                json!({
                    "repo_id": entry.repo_id,
                    "checkout_id": entry.checkout_id,
                    "path": entry.path,
                    "branch": entry.branch,
                    "base_ref": entry.base_ref,
                    "base_commit": entry.base_commit,
                })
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
        let body = canonical_json(&json!({
            "repos": request.repos,
            "base": request.base,
        }))?;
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
        Ok(Some(CreationRequest { repos, base }))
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
    /// Base branch or `commit:<hex>`; absent uses the workspace pin.
    pub base: Option<String>,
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
    doc["required_gates"] = Item::Value(Value::Array(string_array(&record.required_gates)));
    doc["protected_globs"] = Item::Value(Value::Array(string_array(&record.protected_globs)));
    doc["high_risk_globs"] = Item::Value(Value::Array(string_array(&record.high_risk_globs)));
    doc["landed_repos"] = Item::Value(Value::Array(string_array(&record.landed_repos)));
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
        repos,
        landed_repos,
        reviewed,
    })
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
    })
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
            worktrees.push(AllocEntry {
                repo_id,
                checkout_id,
                path: json_string(item, "path")?,
                branch: json_string(item, "branch")?,
                base_ref: json_string(item, "base_ref")?,
                base_commit: json_string(item, "base_commit")?,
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
