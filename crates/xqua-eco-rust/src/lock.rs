//! The `Cargo.lock` v3 and v4 model: parse, validate identity, and serialize
//! byte for byte the way cargo 1.97.1 does.
//!
//! Parsed sources keep their original `wire` string, so a round trip emits the
//! exact bytes cargo wrote. Newly constructed sources render through cargo's
//! two encoders: v3 uses the plain URL and v4 form-encodes the git reference.

use std::{cmp::Ordering, collections::BTreeMap, fmt, path::Path};

use semver::Version;
use serde_json::{Value, json};
use toml_edit::{DocumentMut, Item};
use xqua_os::{Error, Host, Result, atomic_write_mode};

/// The only `Cargo.lock` versions xqua reads and writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LockVersion {
    /// The v3 encoding.
    V3,
    /// The v4 encoding.
    V4,
}

impl LockVersion {
    /// The integer cargo writes in the `version` field.
    pub fn number(self) -> i64 {
        match self {
            LockVersion::V3 => 3,
            LockVersion::V4 => 4,
        }
    }
}

/// A git reference kind and value.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GitRef {
    /// `?tag=<value>`.
    Tag(String),
    /// `?branch=<value>`.
    Branch(String),
    /// `?rev=<value>`.
    Rev(String),
    /// No query parameter: the default branch.
    DefaultBranch,
}

impl GitRef {
    fn query(&self) -> Option<(&'static str, &str)> {
        match self {
            GitRef::Tag(value) => Some(("tag", value)),
            GitRef::Branch(value) => Some(("branch", value)),
            GitRef::Rev(value) => Some(("rev", value)),
            GitRef::DefaultBranch => None,
        }
    }

    fn parse(pairs: &str) -> Self {
        let mut reference = GitRef::DefaultBranch;
        for pair in pairs.split('&') {
            let Some((key, value)) = pair.split_once('=') else {
                continue;
            };
            let value = form_decode(value);
            reference = match key {
                "branch" => GitRef::Branch(value),
                "tag" => GitRef::Tag(value),
                "rev" => GitRef::Rev(value),
                _ => reference,
            };
        }
        reference
    }
}

/// A typed `source` field that keeps cargo's original wire string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockSource {
    /// `registry+...`.
    Registry {
        /// The original wire string, empty for a newly constructed source.
        wire: String,
        /// The canonical index URL after the `registry+` prefix.
        url: String,
    },
    /// `sparse+...`.
    Sparse {
        /// The original wire string, empty for a newly constructed source.
        wire: String,
        /// The canonical index URL after the `sparse+` prefix.
        url: String,
    },
    /// `git+...`.
    Git {
        /// The original wire string, empty for a newly constructed source.
        wire: String,
        /// The base URL without query or fragment.
        url: String,
        /// The branch, tag, revision, or default branch.
        reference: GitRef,
        /// The locked commit OID when present.
        precise: Option<String>,
    },
}

impl LockSource {
    /// Parse a lock `source` string. `path+` is refused: cargo never writes it.
    pub fn parse(wire: &str) -> Result<Self> {
        if let Some(url) = wire.strip_prefix("registry+") {
            return Ok(LockSource::Registry {
                wire: wire.to_string(),
                url: url.to_string(),
            });
        }
        if let Some(url) = wire.strip_prefix("sparse+") {
            return Ok(LockSource::Sparse {
                wire: wire.to_string(),
                url: url.to_string(),
            });
        }
        if let Some(rest) = wire.strip_prefix("git+") {
            let (before_fragment, precise) = match rest.split_once('#') {
                Some((before, fragment)) => (before, Some(fragment.to_string())),
                None => (rest, None),
            };
            let (url, reference) = match before_fragment.split_once('?') {
                Some((url, query)) => (url, GitRef::parse(query)),
                None => (before_fragment, GitRef::DefaultBranch),
            };
            return Ok(LockSource::Git {
                wire: wire.to_string(),
                url: url.to_string(),
                reference,
                precise,
            });
        }
        if wire.starts_with("path+") {
            return Err(Error::operational(
                "lock.path_source",
                format!("{wire}: cargo never writes a path+ source"),
            ));
        }
        Err(Error::operational(
            "lock.registry_unsupported",
            format!("{wire}: unsupported source protocol"),
        ))
    }

    /// A newly constructed registry source.
    pub fn registry(url: impl Into<String>) -> Self {
        LockSource::Registry {
            wire: String::new(),
            url: url.into(),
        }
    }

    /// A newly constructed sparse source.
    pub fn sparse(url: impl Into<String>) -> Self {
        LockSource::Sparse {
            wire: String::new(),
            url: url.into(),
        }
    }

    /// A newly constructed git source.
    pub fn git(url: impl Into<String>, reference: GitRef, precise: Option<String>) -> Self {
        LockSource::Git {
            wire: String::new(),
            url: url.into(),
            reference,
            precise,
        }
    }

    /// The URL cargo sorts and compares on.
    pub fn url(&self) -> &str {
        match self {
            LockSource::Registry { url, .. }
            | LockSource::Sparse { url, .. }
            | LockSource::Git { url, .. } => url,
        }
    }

    /// Cargo's source kind rank: path first, then registry, sparse, and git.
    fn kind_rank(&self) -> u8 {
        match self {
            LockSource::Registry { .. } => 1,
            LockSource::Sparse { .. } => 2,
            LockSource::Git { .. } => 5,
        }
    }

    fn cmp_source(&self, other: &LockSource) -> Ordering {
        self.kind_rank()
            .cmp(&other.kind_rank())
            .then_with(|| {
                if let (
                    LockSource::Git { reference: a, .. },
                    LockSource::Git { reference: b, .. },
                ) = (self, other)
                {
                    a.cmp(b)
                } else {
                    Ordering::Equal
                }
            })
            .then_with(|| self.url().cmp(other.url()))
    }

    /// Re-encode a source the way cargo does for `version`. Parsed sources
    /// serialize their original wire instead, so v3 and v4 round trip exactly.
    pub fn render(&self, version: LockVersion) -> String {
        match self {
            LockSource::Registry { url, .. } => format!("registry+{url}"),
            LockSource::Sparse { url, .. } => format!("sparse+{url}"),
            LockSource::Git {
                url,
                reference,
                precise,
                ..
            } => {
                let mut out = format!("git+{url}");
                if let Some((key, value)) = reference.query() {
                    out.push('?');
                    out.push_str(key);
                    out.push('=');
                    match version {
                        LockVersion::V3 => out.push_str(value),
                        LockVersion::V4 => out.push_str(&form_encode(value)),
                    }
                }
                if let Some(precise) = precise {
                    out.push('#');
                    out.push_str(precise);
                }
                out
            }
        }
    }

    /// The wire string the serializer emits: the parsed bytes when present,
    /// otherwise the version-specific rendering of a constructed source.
    fn wire_for(&self, version: LockVersion) -> String {
        let wire = match self {
            LockSource::Registry { wire, .. }
            | LockSource::Sparse { wire, .. }
            | LockSource::Git { wire, .. } => wire,
        };
        if wire.is_empty() {
            self.render(version)
        } else {
            wire.clone()
        }
    }
}

/// A dependency reference inside a package block.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PackageId {
    /// The package name.
    pub name: String,
    /// The version when more than one package shares the name.
    pub version: Option<String>,
    /// The source when more than one package shares the name and version.
    pub source: Option<LockSource>,
}

impl PackageId {
    /// Parse `name [version] [(source)]`.
    pub fn parse(text: &str) -> Result<Self> {
        let mut split = text.splitn(3, ' ');
        let name = split.next().unwrap_or("").to_string();
        if name.is_empty() {
            return Err(Error::operational("lock.parse", "an empty package id"));
        }
        let mut rest = split.next();
        if let Some(second) = rest
            && second.starts_with('(')
        {
            // No version, source directly after the name.
            let source = parse_parenthesized(second)?;
            return Ok(PackageId {
                name,
                version: None,
                source: Some(source),
            });
        }
        let version = rest.take().map(str::to_string);
        let source = match split.next() {
            Some(third) => Some(parse_parenthesized(third)?),
            None => None,
        };
        Ok(PackageId {
            name,
            version,
            source,
        })
    }

    /// Render the id with cargo's disambiguation counts. `version_total` maps a
    /// name to the number of packages sharing it; `version_counts` maps
    /// `(name, version)` to the number of packages sharing both.
    fn render(&self, state: &Counts, lock_version: LockVersion) -> Result<String> {
        let total = state.by_name.get(&self.name).copied().unwrap_or(0);
        let mut out = self.name.clone();
        if total > 1 {
            let Some(version) = &self.version else {
                return Err(Error::invariant(
                    "lock.model_loss",
                    format!(
                        "dependency {} needs a version because {} packages share the name",
                        self.name, total
                    ),
                ));
            };
            out.push(' ');
            out.push_str(version);
            let shared = state
                .by_name_version
                .get(&(self.name.clone(), version.clone()))
                .copied()
                .unwrap_or(0);
            if shared > 1
                && let Some(source) = &self.source
            {
                out.push_str(" (");
                out.push_str(&source.wire_for(lock_version));
                out.push(')');
            }
        }
        Ok(out)
    }
}

fn parse_parenthesized(text: &str) -> Result<LockSource> {
    let inner = text
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or_else(|| {
            Error::operational(
                "lock.parse",
                format!("{text}: a dependency source must be parenthesized"),
            )
        })?;
    LockSource::parse(inner)
}

/// One `[[package]]` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockPackage {
    /// The crate name.
    pub name: String,
    /// The crate version.
    pub version: Version,
    /// The source, absent for a path package.
    pub source: Option<LockSource>,
    /// The registry checksum, required for registry and sparse sources.
    pub checksum: Option<String>,
    /// Dependency ids, sorted on write.
    pub dependencies: Vec<PackageId>,
    /// The replaced package id when this block carries `replace`.
    pub replace: Option<PackageId>,
}

/// One `[[patch.unused]]` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatchUnused {
    /// The crate name.
    pub name: String,
    /// The crate version.
    pub version: Version,
    /// The source, absent for a path patch.
    pub source: Option<LockSource>,
}

/// A parsed `Cargo.lock`.
#[derive(Clone, Debug)]
pub struct CargoLock {
    /// The lock version.
    pub version: LockVersion,
    /// Every package block, in file order before sorting.
    pub packages: Vec<LockPackage>,
    /// `[[patch.unused]]` entries.
    pub patch_unused: Vec<PatchUnused>,
    /// The original `[metadata]` item, preserved on read and dropped on write.
    pub metadata: Option<Item>,
    /// Leading `#` comment lines from the original file.
    pub header_comments: Vec<String>,
}

impl PartialEq for CargoLock {
    fn eq(&self, other: &Self) -> bool {
        self.version == other.version
            && self.packages == other.packages
            && self.patch_unused == other.patch_unused
            && self.header_comments == other.header_comments
            && match (&self.metadata, &other.metadata) {
                (None, None) => true,
                (Some(left), Some(right)) => left.to_string() == right.to_string(),
                _ => false,
            }
    }
}

const MARKER: &str = "# This file is automatically @generated by Cargo.";
const EXTRA: &str = "# It is not intended for manual editing.";

impl CargoLock {
    /// Read and parse a lockfile. Missing `version`, v1, and v2 are refused;
    /// v5 and above are refused as future.
    pub fn load(host: &Host<'_>, path: &Path) -> Result<Self> {
        Self::parse(&Self::read(host, path)?)
    }

    /// The bytes of a `Cargo.lock`, for [`CargoLock::parse`].
    pub fn read(host: &Host<'_>, path: &Path) -> Result<Vec<u8>> {
        host.fs.read(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Error::operational("lock.missing", format!("{} does not exist", path.display()))
            } else {
                Error::from_io("lock.read", e)
            }
        })
    }

    /// Parse lock bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if text_is_bom(bytes) {
            return Err(Error::operational(
                "lock.parse",
                "Cargo.lock starts with a byte order mark",
            ));
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|_| Error::operational("lock.parse", "Cargo.lock is not UTF-8"))?;
        let doc: DocumentMut = text
            .parse::<DocumentMut>()
            .map_err(|e| Error::operational("lock.parse", e.to_string()))?;
        let version = match doc.get("version").and_then(Item::as_integer) {
            Some(3) => LockVersion::V3,
            Some(4) => LockVersion::V4,
            Some(future) if future > 4 => {
                return Err(Error::operational(
                    "lock.version_future",
                    format!("Cargo.lock version {future} is newer than this binary"),
                ));
            }
            _ => {
                return Err(Error::operational(
                    "lock.version_unsupported",
                    "Cargo.lock must be version 3 or 4",
                ));
            }
        };

        let mut packages = Vec::new();
        if let Some(blocks) = doc.get("package").and_then(Item::as_array_of_tables) {
            for block in blocks.iter() {
                let name = string_field(block, "name")?.ok_or_else(|| {
                    Error::operational("lock.parse", "a [[package]] block has no name")
                })?;
                let version_text = string_field(block, "version")?.ok_or_else(|| {
                    Error::operational("lock.parse", "a [[package]] block has no version")
                })?;
                let version = Version::parse(&version_text).map_err(|e| {
                    Error::operational("lock.parse", format!("{name}: bad version: {e}"))
                })?;
                let source = string_field(block, "source")?
                    .map(|wire| LockSource::parse(&wire))
                    .transpose()?;
                let checksum = string_field(block, "checksum")?;
                if matches!(
                    source,
                    Some(LockSource::Registry { .. } | LockSource::Sparse { .. })
                ) && !checksum.as_deref().is_some_and(xqua_cas::hash::is_hex64)
                {
                    return Err(Error::operational(
                        "lock.checksum_missing",
                        format!("{name} {version} has no 64-lowercase-hex checksum"),
                    ));
                }
                let mut dependencies = Vec::new();
                if let Some(array) = block.get("dependencies").and_then(Item::as_array) {
                    for item in array.iter() {
                        let text = item.as_str().ok_or_else(|| {
                            Error::operational(
                                "lock.parse",
                                format!("{name}: a dependency is not a string"),
                            )
                        })?;
                        dependencies.push(PackageId::parse(text)?);
                    }
                }
                let replace = string_field(block, "replace")?
                    .map(|text| PackageId::parse(&text))
                    .transpose()?;
                packages.push(LockPackage {
                    name,
                    version,
                    source,
                    checksum,
                    dependencies,
                    replace,
                });
            }
        } else if doc.get("package").is_some() {
            return Err(Error::operational(
                "lock.parse",
                "the package field is not an array of tables",
            ));
        }

        let mut patch_unused = Vec::new();
        if let Some(blocks) = doc
            .get("patch")
            .and_then(Item::as_table)
            .and_then(|patch| patch.get("unused"))
            .and_then(Item::as_array_of_tables)
        {
            for block in blocks.iter() {
                let name = string_field(block, "name")?.ok_or_else(|| {
                    Error::operational("lock.parse", "a [[patch.unused]] block has no name")
                })?;
                let version_text = string_field(block, "version")?.ok_or_else(|| {
                    Error::operational("lock.parse", "a [[patch.unused]] block has no version")
                })?;
                let version = Version::parse(&version_text).map_err(|e| {
                    Error::operational("lock.parse", format!("{name}: bad patch version: {e}"))
                })?;
                let source = string_field(block, "source")?
                    .map(|wire| LockSource::parse(&wire))
                    .transpose()?;
                patch_unused.push(PatchUnused {
                    name,
                    version,
                    source,
                });
            }
        }

        let metadata = doc.get("metadata").cloned();
        let header_comments = text
            .lines()
            .take_while(|line| line.starts_with('#'))
            .map(str::to_string)
            .collect();
        Ok(CargoLock {
            version,
            packages,
            patch_unused,
            metadata,
            header_comments,
        })
    }

    /// Serialize exactly as cargo 1.97.1 does. `[metadata]` is dropped, as
    /// cargo drops it on every rewrite.
    pub fn serialize(&self) -> Result<String> {
        let state = Counts::new(&self.packages);
        let mut out = String::new();
        out.push_str(MARKER);
        out.push('\n');
        out.push_str(EXTRA);
        out.push('\n');
        // Cargo writes its two markers, then preserves every other leading `#`
        // line: the first unless it is the marker, the second unless it is the
        // extra line, and every later one verbatim (`serialize_resolve`).
        for (index, line) in self.header_comments.iter().enumerate() {
            let skipped = match index {
                0 => line == MARKER,
                1 => line == EXTRA,
                _ => false,
            };
            if !skipped {
                out.push_str(line);
                out.push('\n');
            }
        }
        out.push_str(&format!("version = {}\n\n", self.version.number()));

        let mut packages: Vec<&LockPackage> = self.packages.iter().collect();
        packages.sort_by(|a, b| cmp_package(a, b));
        for package in packages {
            out.push_str("[[package]]\n");
            emit_package(&mut out, package, &state, self.version)?;
        }

        let mut patches: Vec<&PatchUnused> = self.patch_unused.iter().collect();
        patches.sort_by(|a, b| cmp_patch(a, b));
        for patch in patches {
            out.push_str("[[patch.unused]]\n");
            out.push_str(&format!("name = {}\n", toml_string(&patch.name)));
            out.push_str(&format!(
                "version = {}\n",
                toml_string(&patch.version.to_string())
            ));
            if let Some(source) = &patch.source {
                out.push_str(&format!(
                    "source = {}\n",
                    toml_string(&source.wire_for(self.version))
                ));
            }
            out.push('\n');
        }

        while out.ends_with("\n\n") {
            out.pop();
        }
        Ok(out)
    }

    /// Write the lockfile atomically when its bytes differ. Returns true when
    /// the file changed.
    pub fn write(&self, host: &Host<'_>, tmp_dir: &Path, path: &Path) -> Result<bool> {
        let rendered = self.serialize()?;
        let current = host.fs.read(path).ok();
        if current.as_deref() == Some(rendered.as_bytes()) {
            return Ok(false);
        }
        atomic_write_mode(host.fs, tmp_dir, path, rendered.as_bytes(), 0o644)
            .map_err(|e| Error::from_io("lock.write", e))?;
        Ok(true)
    }

    /// Refresh workspace path-package versions in place without touching the
    /// sparse index or registry/git packages.
    ///
    /// Returns `lock.workspace_missing` if any member in `member_versions` is
    /// absent as a path package (`source == None`).
    pub fn refresh_workspace_versions(
        &self,
        member_versions: &BTreeMap<String, Version>,
    ) -> Result<CargoLock> {
        let mut changed: BTreeMap<String, (String, Version)> = BTreeMap::new();
        for (name, new_ver) in member_versions {
            let Some(pkg) = self
                .packages
                .iter()
                .find(|p| p.source.is_none() && p.name == *name)
            else {
                return Err(Error::operational(
                    "lock.workspace_missing",
                    format!(
                        "workspace member {name} is missing from Cargo.lock; run `xqua lock --update` for a full resolve"
                    ),
                ));
            };
            if pkg.version != *new_ver {
                changed.insert(name.clone(), (pkg.version.to_string(), new_ver.clone()));
            }
        }

        let mut updated = self.clone();
        if changed.is_empty() {
            return Ok(updated);
        }

        for pkg in &mut updated.packages {
            if pkg.source.is_none()
                && let Some((_, new_ver)) = changed.get(&pkg.name)
            {
                pkg.version = new_ver.clone();
            }
        }

        let mut name_counts: BTreeMap<String, usize> = BTreeMap::new();
        for pkg in &updated.packages {
            *name_counts.entry(pkg.name.clone()).or_insert(0) += 1;
        }

        let refresh_dep = |dep: &mut PackageId| {
            if dep.source.is_some() {
                return;
            }
            let Some((old_ver, new_ver)) = changed.get(&dep.name) else {
                return;
            };
            if dep.version.as_deref() == Some(old_ver.as_str())
                || (dep.version.is_none() && name_counts.get(&dep.name).copied().unwrap_or(0) > 1)
            {
                dep.version = Some(new_ver.to_string());
            }
        };

        for pkg in &mut updated.packages {
            for dep in &mut pkg.dependencies {
                refresh_dep(dep);
            }
            if let Some(replace) = pkg.replace.as_mut() {
                refresh_dep(replace);
            }
        }

        Ok(updated)
    }
}

fn text_is_bom(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\xef\xbb\xbf")
}

fn string_field(block: &toml_edit::Table, name: &str) -> Result<Option<String>> {
    match block.get(name) {
        None => Ok(None),
        Some(item) => item
            .as_str()
            .map(|s| Some(s.to_string()))
            .ok_or_else(|| Error::operational("lock.parse", format!("{name} must be a string"))),
    }
}

/// Disambiguation counts over the package set.
struct Counts {
    by_name: std::collections::BTreeMap<String, usize>,
    by_name_version: std::collections::BTreeMap<(String, String), usize>,
}

impl Counts {
    fn new(packages: &[LockPackage]) -> Self {
        let mut by_name = std::collections::BTreeMap::new();
        let mut by_name_version = std::collections::BTreeMap::new();
        for package in packages {
            *by_name.entry(package.name.clone()).or_insert(0) += 1;
            *by_name_version
                .entry((package.name.clone(), package.version.to_string()))
                .or_insert(0) += 1;
        }
        Self {
            by_name,
            by_name_version,
        }
    }
}

fn cmp_package(a: &LockPackage, b: &LockPackage) -> Ordering {
    a.name
        .cmp(&b.name)
        .then_with(|| a.version.cmp(&b.version))
        .then_with(|| match (&a.source, &b.source) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Less,
            (Some(_), None) => Ordering::Greater,
            (Some(left), Some(right)) => left.cmp_source(right),
        })
}

fn cmp_patch(a: &PatchUnused, b: &PatchUnused) -> Ordering {
    a.name
        .cmp(&b.name)
        .then_with(|| a.version.cmp(&b.version))
        .then_with(|| match (&a.source, &b.source) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Less,
            (Some(_), None) => Ordering::Greater,
            (Some(left), Some(right)) => left.cmp_source(right),
        })
}

fn emit_package(
    out: &mut String,
    package: &LockPackage,
    state: &Counts,
    version: LockVersion,
) -> Result<()> {
    out.push_str(&format!("name = {}\n", toml_string(&package.name)));
    out.push_str(&format!(
        "version = {}\n",
        toml_string(&package.version.to_string())
    ));
    if let Some(source) = &package.source {
        out.push_str(&format!(
            "source = {}\n",
            toml_string(&source.wire_for(version))
        ));
    }
    if let Some(checksum) = &package.checksum {
        out.push_str(&format!("checksum = {}\n", toml_string(checksum)));
    }
    if let Some(replace) = &package.replace {
        out.push_str(&format!(
            "replace = {}\n\n",
            toml_string(&replace.render(state, version)?)
        ));
        return Ok(());
    }
    if !package.dependencies.is_empty() {
        let mut deps: Vec<PackageId> = package.dependencies.clone();
        deps.sort();
        out.push_str("dependencies = [\n");
        for dep in &deps {
            out.push_str(&format!(
                " {},\n",
                toml_string(&dep.render(state, version)?)
            ));
        }
        out.push_str("]\n");
    }
    out.push('\n');
    Ok(())
}

/// A TOML basic string, quoted and escaped as `toml_edit` displays one.
fn toml_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `application/x-www-form-urlencoded` byte serialization, as cargo v4 uses
/// for a git reference: alphanumerics and `*-._` stay, space becomes `+`, and
/// everything else is percent-encoded with uppercase hex.
fn form_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
                out.push(byte as char);
            }
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn form_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let high = hex_nibble(bytes[index + 1]);
                let low = hex_nibble(bytes[index + 2]);
                match (high, low) {
                    (Some(high), Some(low)) => {
                        out.push((high << 4) | low);
                        index += 3;
                    }
                    _ => {
                        out.push(bytes[index]);
                        index += 1;
                    }
                }
            }
            other => {
                out.push(other);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

impl PartialOrd for LockSource {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for LockSource {
    fn cmp(&self, other: &Self) -> Ordering {
        self.cmp_source(other)
    }
}

impl fmt::Display for PackageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)?;
        if let Some(version) = &self.version {
            write!(f, " {version}")?;
        }
        if let Some(source) = &self.source {
            write!(f, " ({})", source.render(LockVersion::V4))?;
        }
        Ok(())
    }
}

fn cache_wire(source: &LockSource) -> String {
    match source {
        LockSource::Registry { wire, url }
        | LockSource::Sparse { wire, url }
        | LockSource::Git { wire, url, .. } => {
            if wire.is_empty() {
                url.clone()
            } else {
                wire.clone()
            }
        }
    }
}

fn cache_id(id: &PackageId) -> Value {
    json!({
        "name": id.name,
        "version": id.version,
        "source": id.source.as_ref().map(cache_wire),
    })
}

/// JSON of the lock fields the engine plan reads. Metadata is omitted.
pub fn cache_value(lock: &CargoLock) -> Value {
    json!({
        "version": lock.version.number(),
        "header_comments": lock.header_comments,
        "packages": lock.packages.iter().map(|package| json!({
            "name": package.name,
            "version": package.version.to_string(),
            "source": package.source.as_ref().map(cache_wire),
            "checksum": package.checksum,
            "dependencies": package.dependencies.iter().map(cache_id).collect::<Vec<_>>(),
            "replace": package.replace.as_ref().map(cache_id),
        })).collect::<Vec<_>>(),
        "patch_unused": lock.patch_unused.iter().map(|patch| json!({
            "name": patch.name,
            "version": patch.version.to_string(),
            "source": patch.source.as_ref().map(cache_wire),
        })).collect::<Vec<_>>(),
    })
}

fn cache_source(value: Option<&Value>) -> Option<LockSource> {
    let wire = value.and_then(Value::as_str)?;
    LockSource::parse(wire).ok()
}

fn cache_package_id(value: &Value) -> Option<PackageId> {
    Some(PackageId {
        name: value.get("name")?.as_str()?.to_string(),
        version: value
            .get("version")
            .and_then(Value::as_str)
            .map(str::to_string),
        source: match value.get("source") {
            None | Some(Value::Null) => None,
            Some(source) => Some(cache_source(Some(source))?),
        },
    })
}

/// Inverse of [`cache_value`]. `None` when the JSON is not a lock snapshot.
pub fn from_cache_value(value: Value) -> Option<CargoLock> {
    let version = match value.get("version")?.as_i64()? {
        3 => LockVersion::V3,
        4 => LockVersion::V4,
        _ => return None,
    };
    let mut packages = Vec::new();
    for package in value.get("packages")?.as_array()? {
        let mut dependencies = Vec::new();
        for dep in package.get("dependencies")?.as_array()? {
            dependencies.push(cache_package_id(dep)?);
        }
        packages.push(LockPackage {
            name: package.get("name")?.as_str()?.to_string(),
            version: Version::parse(package.get("version")?.as_str()?).ok()?,
            source: match package.get("source") {
                None | Some(Value::Null) => None,
                Some(source) => Some(cache_source(Some(source))?),
            },
            checksum: match package.get("checksum") {
                None | Some(Value::Null) => None,
                Some(checksum) => Some(checksum.as_str()?.to_string()),
            },
            dependencies,
            replace: match package.get("replace") {
                None | Some(Value::Null) => None,
                Some(replace) => Some(cache_package_id(replace)?),
            },
        });
    }
    let mut patch_unused = Vec::new();
    for patch in value.get("patch_unused")?.as_array()? {
        patch_unused.push(PatchUnused {
            name: patch.get("name")?.as_str()?.to_string(),
            version: Version::parse(patch.get("version")?.as_str()?).ok()?,
            source: match patch.get("source") {
                None | Some(Value::Null) => None,
                Some(source) => Some(cache_source(Some(source))?),
            },
        });
    }
    let header_comments = value
        .get("header_comments")?
        .as_array()?
        .iter()
        .map(|line| line.as_str().map(str::to_string))
        .collect::<Option<Vec<_>>>()?;
    Some(CargoLock {
        version,
        packages,
        patch_unused,
        metadata: None,
        header_comments,
    })
}
