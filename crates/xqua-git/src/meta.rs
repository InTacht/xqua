//! Repository metadata persisted at `<home>/git/<repo_id>.toml`.

use std::str::FromStr;

use toml_edit::{DocumentMut, Item, Table, value};
use xqua_cas::hash::is_hex16;
use xqua_os::{Error, Result};

use crate::ids::RepoId;

/// How a repository id was derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepoKind {
    /// Derived from a canonical remote origin key.
    Origin,
    /// Derived from the lexicographically smallest root commit.
    Root,
    /// Derived from the canonical git common directory.
    Path,
}

impl RepoKind {
    /// The stable lowercase spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            RepoKind::Origin => "origin",
            RepoKind::Root => "root",
            RepoKind::Path => "path",
        }
    }

    /// Parse a stored spelling.
    pub fn parse(text: &str) -> Result<Self> {
        match text {
            "origin" => Ok(RepoKind::Origin),
            "root" => Ok(RepoKind::Root),
            "path" => Ok(RepoKind::Path),
            other => Err(Error::invariant(
                "repo.meta_corrupt",
                format!("unknown repo kind {other}"),
            )),
        }
    }
}

/// One fetched source of a repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceRef {
    /// Sixteen lowercase hex characters.
    pub source_id: String,
    /// Canonical source value (origin key or canonical local path).
    pub value: String,
    /// Wall time in Unix milliseconds, as a decimal string.
    pub fetched_at: String,
}

/// The persistent identity of one repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoMeta {
    /// Thirty-two lowercase hex characters.
    pub repo_id: String,
    /// Canonical origin key when the repository came from a remote.
    pub origin_key: Option<String>,
    /// How the id was derived.
    pub kind: RepoKind,
    /// The kind-specific value (origin key, root commit, or common dir).
    pub value: String,
    /// True when the id is local to one source and never shared.
    pub provisional: bool,
    /// Source id of the first registered source.
    pub primary_source: Option<String>,
    /// Every registered source, in registration order.
    pub sources: Vec<SourceRef>,
    /// The git version observed when the repository was first added.
    pub git_version: String,
    /// Wall time the repository was first added, as a decimal string.
    pub first_added: String,
}

impl RepoMeta {
    /// An empty draft to be filled by `add_source`.
    pub fn draft() -> Self {
        Self {
            repo_id: String::new(),
            origin_key: None,
            kind: RepoKind::Origin,
            value: String::new(),
            provisional: false,
            primary_source: None,
            sources: Vec::new(),
            git_version: String::new(),
            first_added: String::new(),
        }
    }

    /// Render the metadata file.
    pub fn render(&self) -> Result<Vec<u8>> {
        let mut doc = DocumentMut::new();
        doc["repo_id"] = value(&self.repo_id);
        doc["kind"] = value(self.kind.as_str());
        doc["value"] = value(&self.value);
        doc["provisional"] = value(self.provisional);
        doc["git_version"] = value(&self.git_version);
        doc["first_added"] = value(&self.first_added);
        if let Some(primary) = &self.primary_source {
            doc["primary_source"] = value(primary);
        }
        let mut sources = toml_edit::ArrayOfTables::new();
        for source in &self.sources {
            let mut table = Table::new();
            table["source_id"] = value(&source.source_id);
            table["value"] = value(&source.value);
            table["fetched_at"] = value(&source.fetched_at);
            sources.push(table);
        }
        doc["sources"] = Item::ArrayOfTables(sources);
        Ok(doc.to_string().into_bytes())
    }

    /// Parse a metadata file.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| Error::invariant("repo.meta_corrupt", "repo metadata is not UTF-8"))?;
        let doc = DocumentMut::from_str(text)
            .map_err(|e| Error::invariant("repo.meta_corrupt", e.to_string()))?;
        let repo_id = string(&doc, "repo_id")?;
        RepoId::parse(repo_id.clone())?;
        let kind = RepoKind::parse(&string(&doc, "kind")?)?;
        let value = string(&doc, "value")?;
        let provisional = field(&doc, "provisional")?.as_bool().ok_or_else(|| {
            Error::invariant("repo.meta_corrupt", "provisional must be a boolean")
        })?;
        let git_version = string(&doc, "git_version")?;
        let first_added = string(&doc, "first_added")?;
        let primary_source = doc
            .get("primary_source")
            .map(|item| {
                item.as_str().map(str::to_string).ok_or_else(|| {
                    Error::invariant("repo.meta_corrupt", "primary_source must be a string")
                })
            })
            .transpose()?;
        if let Some(source_id) = &primary_source
            && !is_hex16(source_id)
        {
            return Err(Error::invariant(
                "repo.meta_corrupt",
                "primary_source is 16 lowercase hex characters",
            ));
        }
        let mut sources = Vec::new();
        match doc.get("sources") {
            Some(Item::ArrayOfTables(tables)) => {
                for table in tables.iter() {
                    let source_id = table_string(table, "source_id")?;
                    if !is_hex16(&source_id) {
                        return Err(Error::invariant(
                            "repo.meta_corrupt",
                            "a source id is 16 lowercase hex characters",
                        ));
                    }
                    sources.push(SourceRef {
                        source_id,
                        value: table_string(table, "value")?,
                        fetched_at: table_string(table, "fetched_at")?,
                    });
                }
            }
            Some(_) => {
                return Err(Error::invariant(
                    "repo.meta_corrupt",
                    "sources must be an array of tables",
                ));
            }
            None => {}
        }
        Ok(Self {
            repo_id,
            origin_key: if kind == RepoKind::Origin {
                Some(value.clone())
            } else {
                None
            },
            kind,
            value,
            provisional,
            primary_source,
            sources,
            git_version,
            first_added,
        })
    }
}

fn field<'a>(doc: &'a DocumentMut, name: &str) -> Result<&'a Item> {
    doc.get(name).ok_or_else(|| {
        Error::invariant(
            "repo.meta_corrupt",
            format!("repo metadata is missing {name}"),
        )
    })
}

fn string(doc: &DocumentMut, name: &str) -> Result<String> {
    field(doc, name)?
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| {
            Error::invariant(
                "repo.meta_corrupt",
                format!("{name} must be a string in repo metadata"),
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
                "repo.meta_corrupt",
                format!("sources entry is missing {name}"),
            )
        })
}
