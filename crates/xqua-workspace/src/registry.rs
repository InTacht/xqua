//! Workspace registrations and checkout records, both under rank 25.

use std::{
    path::{Path, PathBuf},
    str::FromStr,
};

use toml_edit::{DocumentMut, value};
use xqua_git::{CheckoutId, RepoId};
use xqua_home::Home;
use xqua_os::{Error, FileMode, Host, LockHandle, LockMode, Result, atomic_write, lock_with};

use crate::model::{CheckoutKind, CheckoutRecord};

/// One registered workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    /// Workspace name.
    pub name: String,
    /// Directory holding `xqua.toml`.
    pub root: PathBuf,
    /// Wall time in Unix milliseconds, as a decimal string.
    pub registered_at: String,
}

/// The workspace registration table.
pub struct Registry<'a> {
    home: &'a Home,
    host: &'a Host<'a>,
}

impl<'a> Registry<'a> {
    /// Bind the registry to a home and its seams.
    pub fn new(home: &'a Home, host: &'a Host<'a>) -> Self {
        Self { home, host }
    }

    /// `<home>/workspaces`.
    pub fn dir(&self) -> PathBuf {
        self.home.path("workspaces")
    }

    /// `<home>/workspaces/<name>.toml`.
    pub fn path(&self, name: &str) -> PathBuf {
        self.dir().join(format!("{name}.toml"))
    }

    /// Register a name at a root. Idempotent for the same name and root.
    pub fn register(&self, name: &str, root: &Path) -> Result<()> {
        validate_name(name)?;
        let _lock = self.lock()?;
        let root = self.canonical_root(root);
        for registration in self.read_all()? {
            let existing = self.canonical_root(&registration.root);
            if registration.name == name {
                if existing == root {
                    return Ok(());
                }
                return Err(Error::usage(
                    "workspace.name_conflict",
                    format!(
                        "workspace {name} is already registered at {}",
                        registration.root.display()
                    ),
                ));
            }
            if existing == root {
                return Err(Error::usage(
                    "workspace.root_conflict",
                    format!(
                        "{} is already registered as workspace {}",
                        root.display(),
                        registration.name
                    ),
                ));
            }
        }
        let registration = Registration {
            name: name.to_string(),
            root,
            registered_at: self.now(),
        };
        self.write(&registration)
    }

    /// Remove a registration and return it.
    pub fn unregister(&self, name: &str) -> Result<Registration> {
        let _lock = self.lock()?;
        let registration = self.get(name)?;
        self.host
            .fs
            .remove_file(&self.path(name))
            .map_err(|error| Error::from_io("workspace.unregister", error))?;
        Ok(registration)
    }

    /// One registration.
    pub fn get(&self, name: &str) -> Result<Registration> {
        validate_name(name)?;
        self.read_all()?
            .into_iter()
            .find(|registration| registration.name == name)
            .ok_or_else(|| {
                Error::usage(
                    "workspace.not_found",
                    format!("workspace {name} is not registered"),
                )
            })
    }

    /// Every registration, sorted by name.
    pub fn list(&self) -> Result<Vec<Registration>> {
        let mut registrations = self.read_all()?;
        registrations.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(registrations)
    }

    fn read_all(&self) -> Result<Vec<Registration>> {
        let fs = self.host.fs;
        let entries = match fs.read_dir(&self.dir()) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(Error::from_io("workspace.list", error)),
        };
        let mut out = Vec::new();
        for entry in entries {
            if entry.is_dir {
                continue;
            }
            let Some(stem) = entry.name.strip_suffix(".toml") else {
                continue;
            };
            let bytes = fs
                .read(&self.path(stem))
                .map_err(|e| Error::from_io("workspace.read", e))?;
            out.push(parse_registration(&bytes)?);
        }
        Ok(out)
    }

    fn write(&self, registration: &Registration) -> Result<()> {
        let mut doc = DocumentMut::new();
        doc["name"] = value(&registration.name);
        doc["root"] = value(registration.root.to_string_lossy().as_ref());
        doc["registered_at"] = value(&registration.registered_at);
        atomic_write(
            self.host.fs,
            &self.home.cas_tmp(),
            &self.path(&registration.name),
            doc.to_string().as_bytes(),
            FileMode::Private,
        )
        .map_err(|e| Error::from_io("workspace.write", e))
    }

    fn canonical_root(&self, root: &Path) -> PathBuf {
        let lexical = normalize(root);
        self.host.fs.canonicalize(&lexical).unwrap_or(lexical)
    }

    fn lock(&self) -> Result<Box<dyn LockHandle>> {
        lock_with(
            self.host.fs,
            &self.home.path("state/registry.lock"),
            LockMode::Exclusive,
            self.home.lock_deadline_ns(),
            self.host.clock,
        )
    }

    fn now(&self) -> String {
        self.host.clock.wall_ms().to_string()
    }
}

/// Checkout records under `<home>/checkouts`.
pub struct CheckoutStore<'a> {
    home: &'a Home,
    host: &'a Host<'a>,
}

impl<'a> CheckoutStore<'a> {
    /// Bind the store to a home and its seams.
    pub fn new(home: &'a Home, host: &'a Host<'a>) -> Self {
        Self { home, host }
    }

    /// `<home>/checkouts`.
    pub fn dir(&self) -> PathBuf {
        self.home.path("checkouts")
    }

    /// `<home>/checkouts/<id>.toml`.
    pub fn path(&self, checkout_id: &CheckoutId) -> PathBuf {
        self.dir().join(format!("{checkout_id}.toml"))
    }

    /// Register a checkout. Idempotent by id.
    pub fn register(&self, record: &CheckoutRecord) -> Result<()> {
        let checkout_id = CheckoutId::parse(record.checkout_id.clone())?;
        RepoId::parse(record.repo_id.clone())?;
        let _lock = self.lock()?;
        let mut doc = DocumentMut::new();
        doc["checkout_id"] = value(&record.checkout_id);
        doc["repo_id"] = value(&record.repo_id);
        doc["path"] = value(record.path.to_string_lossy().as_ref());
        doc["kind"] = value(record.kind.as_str());
        doc["added_at"] = value(&record.added_at);
        atomic_write(
            self.host.fs,
            &self.home.cas_tmp(),
            &self.path(&checkout_id),
            doc.to_string().as_bytes(),
            FileMode::Private,
        )
        .map_err(|e| Error::from_io("checkout.write", e))
    }

    /// Remove a checkout record; missing is not an error.
    pub fn remove(&self, checkout_id: &CheckoutId) -> Result<()> {
        let _lock = self.lock()?;
        match self.host.fs.remove_file(&self.path(checkout_id)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(Error::from_io("checkout.remove", error)),
        }
    }

    /// One checkout record.
    pub fn get(&self, checkout_id: &CheckoutId) -> Result<Option<CheckoutRecord>> {
        match self.host.fs.read(&self.path(checkout_id)) {
            Ok(bytes) => parse_checkout(&bytes).map(Some),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(Error::from_io("checkout.read", error)),
        }
    }

    /// Every checkout record, sorted by id.
    pub fn list(&self) -> Result<Vec<CheckoutRecord>> {
        let fs = self.host.fs;
        let entries = match fs.read_dir(&self.dir()) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(Error::from_io("checkout.list", error)),
        };
        let mut out = Vec::new();
        for entry in entries {
            if entry.is_dir {
                continue;
            }
            let Some(stem) = entry.name.strip_suffix(".toml") else {
                continue;
            };
            let Ok(id) = CheckoutId::parse(stem) else {
                continue;
            };
            let bytes = fs
                .read(&self.path(&id))
                .map_err(|e| Error::from_io("checkout.read", e))?;
            out.push(parse_checkout(&bytes)?);
        }
        out.sort_by(|a, b| a.checkout_id.cmp(&b.checkout_id));
        Ok(out)
    }

    /// Checkout records for one repository.
    pub fn for_repo(&self, repo_id: &RepoId) -> Result<Vec<CheckoutRecord>> {
        Ok(self
            .list()?
            .into_iter()
            .filter(|record| record.repo_id == repo_id.as_str())
            .collect())
    }

    fn lock(&self) -> Result<Box<dyn LockHandle>> {
        lock_with(
            self.host.fs,
            &self.home.path("state/registry.lock"),
            LockMode::Exclusive,
            self.home.lock_deadline_ns(),
            self.host.clock,
        )
    }
}

/// Validate a workspace name used as a file stem.
pub(crate) fn validate_name(name: &str) -> Result<()> {
    let safe = !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'));
    if !safe {
        return Err(Error::usage(
            "workspace.bad_name",
            "a workspace name is letters, digits, dot, dash, or underscore",
        ));
    }
    Ok(())
}

fn normalize(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            std::path::Component::RootDir => out.push(std::path::MAIN_SEPARATOR.to_string()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::Normal(name) => out.push(name),
        }
    }
    out
}

fn parse_registration(bytes: &[u8]) -> Result<Registration> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Error::invariant("workspace.corrupt", "registration is not UTF-8"))?;
    let doc = DocumentMut::from_str(text)
        .map_err(|error| Error::invariant("workspace.corrupt", error.to_string()))?;
    Ok(Registration {
        name: doc_str(&doc, "name")?,
        root: PathBuf::from(doc_str(&doc, "root")?),
        registered_at: doc_str(&doc, "registered_at")?,
    })
}

fn parse_checkout(bytes: &[u8]) -> Result<CheckoutRecord> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Error::invariant("checkout.corrupt", "checkout record is not UTF-8"))?;
    let doc = DocumentMut::from_str(text)
        .map_err(|error| Error::invariant("checkout.corrupt", error.to_string()))?;
    let checkout_id = doc_str(&doc, "checkout_id")?;
    CheckoutId::parse(checkout_id.clone())?;
    let repo_id = doc_str(&doc, "repo_id")?;
    RepoId::parse(repo_id.clone())?;
    Ok(CheckoutRecord {
        checkout_id,
        repo_id,
        path: PathBuf::from(doc_str(&doc, "path")?),
        kind: CheckoutKind::parse(&doc_str(&doc, "kind")?)?,
        added_at: doc_str(&doc, "added_at")?,
    })
}

fn doc_str(doc: &DocumentMut, name: &str) -> Result<String> {
    doc.get(name)
        .and_then(toml_edit::Item::as_str)
        .map(str::to_string)
        .ok_or_else(|| {
            Error::invariant(
                "workspace.corrupt",
                format!("record is missing string {name}"),
            )
        })
}
