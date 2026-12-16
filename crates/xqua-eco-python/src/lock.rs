//! `uv.lock` and PEP 751 `pylock.toml` parsing, markers, and wheel selection.
//!
//! ceiling: PEP 517 sdist builds disabled for hermetic safety, revisit: F.22 sandboxed wheel builder

use std::{collections::BTreeMap, path::Path};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use toml_edit::{DocumentMut, InlineTable, Item, Value};
use xqua_os::{Error, Host, Result};

use crate::{ids::CanonicalPyName, manifest::PyWorkspace};

/// Maximum `uv.lock` or `pylock.toml` size (`64 MiB`).
pub const MAX_PY_LOCK_BYTES: usize = 64 * 1024 * 1024;

/// Which lockfile grammar produced a [`PyLockfile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PyLockKind {
    UvLock,
    PyLockToml,
}

/// Strong SHA-256 integrity. Constructed only by [`parse_pypi_integrity`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PypiIntegrity {
    sha256: [u8; 32],
}

impl PypiIntegrity {
    /// Raw SHA-256 digest.
    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    /// `sha256:<64 hex>`.
    pub fn as_tagged(&self) -> String {
        format!("sha256:{}", hex::encode(self.sha256))
    }

    /// True when `bytes` hash to this digest.
    pub fn matches(&self, bytes: &[u8]) -> bool {
        sha256_bytes(bytes) == self.sha256
    }
}

/// Hash state of one locked artifact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PyHash {
    Sha256(PypiIntegrity),
    Weak,
    Missing,
}

/// One locked wheel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PyWheel {
    pub filename: String,
    pub url: Option<String>,
    pub integrity: PypiIntegrity,
}

/// One locked wheel or sdist before target selection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PyArtifact {
    filename: String,
    url: Option<String>,
    hash: PyHash,
}

/// Lock identity. Marker-split universal locks stay distinct.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PyLockKey {
    pub name: CanonicalPyName,
    pub version: String,
    pub source: String,
    pub marker: String,
}

/// One locked distribution, possibly with several wheels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PyLockEntry {
    pub name: CanonicalPyName,
    pub version: String,
    pub source: String,
    pub marker: Option<String>,
    /// Candidate wheels. Selection still goes through [`select_wheel_for_target`].
    pub wheels: Vec<PyArtifact>,
    /// Source distributions. Building them is unsupported.
    pub sdists: Vec<PyArtifact>,
}

impl PyLockEntry {
    /// Wheel candidates in file order.
    pub fn wheel_filenames(&self) -> Vec<&str> {
        self.wheels.iter().map(|w| w.filename.as_str()).collect()
    }
}

/// Parsed Python lockfile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PyLockfile {
    pub kind: PyLockKind,
    pub requires_python: Option<String>,
    pub entries: BTreeMap<PyLockKey, PyLockEntry>,
    order: Vec<PyLockKey>,
}

/// Environment used by the PEP 508 marker evaluator and PEP 425 wheel tags.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PyMarkerEnv {
    pub sys_platform: String,
    pub os_name: String,
    pub platform_machine: String,
    pub python_version: String,
    pub python_full_version: String,
    pub implementation_name: String,
    pub libc_name: String,
    pub libc_version: String,
    pub macos_version: String,
}

impl PyLockfile {
    /// Read a lockfile through `host`.
    pub fn load(host: &Host<'_>, path: &Path) -> Result<Self> {
        let bytes = host
            .fs
            .read(path)
            .map_err(|e| Error::from_io("pypi.lock_invalid", e))?;
        Self::parse(&bytes, path)
    }

    /// Parse `uv.lock` (`version = 1`) or `pylock.toml` (`lock-version = "1.0"`).
    pub fn parse(bytes: &[u8], path: &Path) -> Result<Self> {
        if bytes.len() > MAX_PY_LOCK_BYTES {
            return Err(Error::operational(
                "pypi.lock_too_large",
                format!("{} exceeds {MAX_PY_LOCK_BYTES} bytes", path.display()),
            ));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| {
            Error::operational(
                "pypi.lock_invalid",
                format!("{} is not UTF-8", path.display()),
            )
        })?;
        let doc: DocumentMut = text.parse().map_err(|e| {
            Error::operational("pypi.lock_invalid", format!("{}: {e}", path.display()))
        })?;
        let kind = if doc.get("lock-version").is_some() {
            let version = doc
                .get("lock-version")
                .and_then(Item::as_str)
                .ok_or_else(|| {
                    Error::operational("pypi.lock_invalid", "lock-version must be a string")
                })?;
            if version != "1.0" {
                return Err(Error::operational(
                    "pypi.lock_invalid",
                    format!("pylock.toml lock-version must be \"1.0\", found {version}"),
                ));
            }
            PyLockKind::PyLockToml
        } else {
            let version = doc
                .get("version")
                .and_then(Item::as_integer)
                .ok_or_else(|| {
                    Error::operational("pypi.lock_invalid", "uv.lock version must be 1")
                })?;
            if version != 1 {
                return Err(Error::operational(
                    "pypi.lock_invalid",
                    format!("uv.lock version must be 1, found {version}"),
                ));
            }
            PyLockKind::UvLock
        };
        let requires_python = doc
            .get("requires-python")
            .and_then(Item::as_str)
            .map(str::to_string);
        let packages_key = match kind {
            PyLockKind::UvLock => "package",
            PyLockKind::PyLockToml => "packages",
        };
        let mut entries = BTreeMap::new();
        let mut order = Vec::new();
        if let Some(item) = doc.get(packages_key) {
            let tables = item.as_array_of_tables().ok_or_else(|| {
                Error::operational(
                    "pypi.lock_invalid",
                    format!("{packages_key} must be an array of tables"),
                )
            })?;
            for table in tables.iter() {
                let entry = parse_package(table)?;
                let key = PyLockKey {
                    name: entry.name.clone(),
                    version: entry.version.clone(),
                    source: entry.source.clone(),
                    marker: entry.marker.clone().unwrap_or_default(),
                };
                if entries.insert(key.clone(), entry).is_some() {
                    return Err(Error::operational(
                        "pypi.lock_invalid",
                        format!("duplicate package key {}", key.name),
                    ));
                }
                order.push(key);
            }
        }
        Ok(PyLockfile {
            kind,
            requires_python,
            entries,
            order,
        })
    }

    /// Fail when package order is not sorted by `(name, version, source, marker)`.
    pub fn check_canonical(&self) -> Result<()> {
        let mut sorted = self.order.clone();
        sorted.sort();
        if sorted != self.order {
            return Err(Error::operational(
                "pypi.lock_invalid",
                "lockfile package order is not canonical",
            ));
        }
        Ok(())
    }

    /// Every workspace member name and direct dependency must appear in the lock.
    pub fn validate_workspace(&self, workspace: &PyWorkspace) -> Result<()> {
        let mut needed = Vec::new();
        collect_names(&workspace.root_manifest, &mut needed);
        for member in &workspace.members {
            collect_names(member, &mut needed);
        }
        for name in needed {
            let present = self.entries.keys().any(|key| key.name == name);
            if !present {
                return Err(Error::operational(
                    "pypi.lock_drift",
                    format!("{name} is missing from the Python lockfile"),
                ));
            }
        }
        Ok(())
    }

    /// Wheels selected for `env`, skipping marker-inactive packages.
    pub fn select_wheels(&self, env: &PyMarkerEnv) -> Result<Vec<PyWheel>> {
        let mut out = Vec::new();
        for entry in self.entries.values() {
            if let Some(wheel) = select_wheel_for_target(entry, env)? {
                out.push(wheel);
            }
        }
        Ok(out)
    }
}

fn collect_names(manifest: &crate::manifest::PyProjectManifest, out: &mut Vec<CanonicalPyName>) {
    if let Some(name) = &manifest.name {
        out.push(name.clone());
    }
    for dep in &manifest.dependencies {
        out.push(dep.name.clone());
    }
}

fn parse_package(table: &toml_edit::Table) -> Result<PyLockEntry> {
    let name = table
        .get("name")
        .and_then(Item::as_str)
        .ok_or_else(|| Error::operational("pypi.lock_invalid", "package is missing name"))?;
    let version = table
        .get("version")
        .and_then(Item::as_str)
        .unwrap_or("")
        .to_string();
    let source = match table.get("source") {
        Some(item) => source_key(item)?,
        None => "registry:https://pypi.org/simple".to_string(),
    };
    let marker = table
        .get("marker")
        .and_then(Item::as_str)
        .map(str::to_string);
    let mut wheels = Vec::new();
    let mut sdists = Vec::new();
    if let Some(item) = table.get("wheels") {
        wheels.extend(artifacts_from_item(item, false)?);
    }
    if let Some(item) = table.get("sdist") {
        sdists.extend(artifacts_from_item(item, true)?);
    }
    if let Some(item) = table.get("sdists") {
        sdists.extend(artifacts_from_item(item, true)?);
    }
    Ok(PyLockEntry {
        name: CanonicalPyName::parse(name)?,
        version,
        source,
        marker,
        wheels,
        sdists,
    })
}

fn source_key(item: &Item) -> Result<String> {
    let Some(table) = item.as_value().and_then(Value::as_inline_table) else {
        return Err(Error::operational(
            "pypi.lock_invalid",
            "package source must be an inline table",
        ));
    };
    let mut parts: Vec<(String, String)> = table
        .iter()
        .filter_map(|(key, value)| {
            value
                .as_str()
                .map(|text| (key.to_string(), text.to_string()))
        })
        .collect();
    parts.sort();
    if parts.is_empty() {
        return Err(Error::operational(
            "pypi.lock_invalid",
            "empty package source",
        ));
    }
    Ok(parts
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(","))
}

fn artifacts_from_item(item: &Item, sdist: bool) -> Result<Vec<PyArtifact>> {
    if let Some(tables) = item.as_array_of_tables() {
        let mut out = Vec::new();
        for table in tables.iter() {
            out.push(artifact_from_keys(
                table.get("name").and_then(Item::as_str),
                table.get("url").and_then(Item::as_str),
                table.get("hash").and_then(Item::as_str),
                table.get("hashes"),
                sdist,
            )?);
        }
        return Ok(out);
    }
    if let Some(array) = item.as_array() {
        let mut out = Vec::new();
        for value in array.iter() {
            let Some(inline) = value.as_inline_table() else {
                return Err(Error::operational(
                    "pypi.lock_invalid",
                    "wheel entry must be a table",
                ));
            };
            out.push(artifact_from_inline(inline, sdist)?);
        }
        return Ok(out);
    }
    if let Some(inline) = item.as_value().and_then(Value::as_inline_table) {
        return Ok(vec![artifact_from_inline(inline, sdist)?]);
    }
    Err(Error::operational(
        "pypi.lock_invalid",
        "artifact list has an unsupported shape",
    ))
}

fn artifact_from_inline(table: &InlineTable, sdist: bool) -> Result<PyArtifact> {
    if table.get("hash").is_none()
        && let Some(hashes) = table.get("hashes").and_then(Value::as_inline_table)
    {
        if let Some(sha) = hashes.get("sha256").and_then(Value::as_str) {
            let tagged = if sha.starts_with("sha256:") {
                sha.to_string()
            } else {
                format!("sha256:{sha}")
            };
            return artifact_from_parts(
                table.get("name").and_then(Value::as_str),
                table.get("url").and_then(Value::as_str),
                Some(&tagged),
                false,
                sdist,
            );
        }
        if !hashes.is_empty() {
            return artifact_from_parts(
                table.get("name").and_then(Value::as_str),
                table.get("url").and_then(Value::as_str),
                None,
                true,
                sdist,
            );
        }
    }
    artifact_from_keys(
        table.get("name").and_then(Value::as_str),
        table.get("url").and_then(Value::as_str),
        table.get("hash").and_then(Value::as_str),
        None,
        sdist,
    )
}

fn artifact_from_keys(
    name: Option<&str>,
    url: Option<&str>,
    hash: Option<&str>,
    hashes: Option<&Item>,
    sdist: bool,
) -> Result<PyArtifact> {
    if let Some(hash) = hash {
        return artifact_from_parts(name, url, Some(hash), false, sdist);
    }
    if let Some(table) = hashes
        .and_then(Item::as_value)
        .and_then(Value::as_inline_table)
    {
        if let Some(sha) = table.get("sha256").and_then(Value::as_str) {
            let tagged = if sha.starts_with("sha256:") {
                sha.to_string()
            } else {
                format!("sha256:{sha}")
            };
            return artifact_from_parts(name, url, Some(&tagged), false, sdist);
        }
        if !table.is_empty() {
            return artifact_from_parts(name, url, None, true, sdist);
        }
    }
    artifact_from_parts(name, url, None, false, sdist)
}

fn artifact_from_parts(
    name: Option<&str>,
    url: Option<&str>,
    hash: Option<&str>,
    weak: bool,
    _sdist: bool,
) -> Result<PyArtifact> {
    let filename = name
        .map(str::to_string)
        .or_else(|| url.and_then(file_name_from_url).map(str::to_string))
        .ok_or_else(|| Error::operational("pypi.lock_invalid", "artifact is missing a filename"))?;
    let hash = if let Some(hash) = hash {
        match parse_pypi_integrity(hash) {
            Ok(integrity) => PyHash::Sha256(integrity),
            Err(error) if error.code == "pypi.integrity_weak" => PyHash::Weak,
            Err(error) => return Err(error),
        }
    } else if weak {
        PyHash::Weak
    } else {
        PyHash::Missing
    };
    Ok(PyArtifact {
        filename,
        url: url.map(str::to_string),
        hash,
    })
}

fn file_name_from_url(url: &str) -> Option<&str> {
    let path = url.split('?').next().unwrap_or(url);
    let name = path.rsplit('/').next().unwrap_or("");
    if name.is_empty() { None } else { Some(name) }
}

/// Accept `sha256:<64 hex>` and `sha256-<base64>`. Empty is `pypi.integrity_missing`.
/// MD5, SHA-1, and other non-SHA-256 strings are `pypi.integrity_weak`.
pub fn parse_pypi_integrity(raw: &str) -> Result<PypiIntegrity> {
    let text = raw.trim();
    if text.is_empty() {
        return Err(Error::operational(
            "pypi.integrity_missing",
            "wheel hash is empty",
        ));
    }
    if let Some(hex_part) = text.strip_prefix("sha256:") {
        let bytes = hex::decode(hex_part).map_err(|_| {
            Error::operational(
                "pypi.integrity_missing",
                format!("invalid sha256 hex in {text}"),
            )
        })?;
        if bytes.len() != 32 {
            return Err(Error::operational(
                "pypi.integrity_missing",
                format!("sha256 digest must be 32 bytes, found {}", bytes.len()),
            ));
        }
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&bytes);
        return Ok(PypiIntegrity { sha256 });
    }
    if let Some(b64) = text.strip_prefix("sha256-") {
        let bytes = decode_b64(b64).ok_or_else(|| {
            Error::operational(
                "pypi.integrity_missing",
                format!("invalid sha256 base64 in {text}"),
            )
        })?;
        if bytes.len() != 32 {
            return Err(Error::operational(
                "pypi.integrity_missing",
                "sha256 base64 digest must be 32 bytes",
            ));
        }
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&bytes);
        return Ok(PypiIntegrity { sha256 });
    }
    let lower = text.to_ascii_lowercase();
    if lower.starts_with("md5:")
        || lower.starts_with("sha1:")
        || lower.starts_with("blake2b:")
        || lower.starts_with("blake3:")
    {
        return Err(Error::operational(
            "pypi.integrity_weak",
            format!("hash {text} is not sha256"),
        ));
    }
    Err(Error::operational(
        "pypi.integrity_missing",
        format!("no sha256 integrity in {text}"),
    ))
}

fn decode_b64(text: &str) -> Option<Vec<u8>> {
    let mut cleaned: Vec<u8> = text
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| match b {
            b'-' => b'+',
            b'_' => b'/',
            other => other,
        })
        .collect();
    while !cleaned.len().is_multiple_of(4) {
        cleaned.push(b'=');
    }
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::new();
    for chunk in cleaned.chunks(4) {
        if chunk.len() < 4 {
            return None;
        }
        let (a, b, c, d) = (chunk[0], chunk[1], chunk[2], chunk[3]);
        let av = val(a)?;
        let bv = val(b)?;
        out.push((av << 2) | (bv >> 4));
        if c != b'=' {
            let cv = val(c)?;
            out.push((bv << 4) | (cv >> 2));
            if d != b'=' {
                let dv = val(d)?;
                out.push((cv << 6) | dv);
            }
        }
    }
    Some(out)
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// JSON form of a marker environment. Uses `serde_json` so the crate edge stays live.
pub fn marker_env_json(env: &PyMarkerEnv) -> Result<String> {
    serde_json::to_string(env).map_err(|e| Error::operational("pypi.lock_invalid", e.to_string()))
}

/// Evaluate a PEP 508 environment marker. An empty marker matches.
pub fn eval_marker(marker: &str, env: &PyMarkerEnv) -> Result<bool> {
    let marker = marker.trim();
    if marker.is_empty() {
        return Ok(true);
    }
    let mut parser = MarkerParser {
        s: marker.as_bytes(),
        i: 0,
    };
    let value = parser.or_expr(env)?;
    parser.skip();
    if parser.i != parser.s.len() {
        return Err(Error::operational(
            "pypi.lock_invalid",
            format!("trailing marker input {marker:?}"),
        ));
    }
    Ok(value)
}

struct MarkerParser<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> MarkerParser<'a> {
    fn skip(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn keyword(&mut self, word: &str) -> bool {
        let save = self.i;
        self.skip();
        let start = self.i;
        if !self
            .peek()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        {
            self.i = save;
            return false;
        }
        self.i += 1;
        while self
            .peek()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            self.i += 1;
        }
        if &self.s[start..self.i] == word.as_bytes() {
            true
        } else {
            self.i = save;
            false
        }
    }

    fn or_expr(&mut self, env: &PyMarkerEnv) -> Result<bool> {
        let mut value = self.and_expr(env)?;
        while self.keyword("or") {
            let rhs = self.and_expr(env)?;
            value = value || rhs;
        }
        Ok(value)
    }

    fn and_expr(&mut self, env: &PyMarkerEnv) -> Result<bool> {
        let mut value = self.not_expr(env)?;
        while self.keyword("and") {
            let rhs = self.not_expr(env)?;
            value = value && rhs;
        }
        Ok(value)
    }

    fn not_expr(&mut self, env: &PyMarkerEnv) -> Result<bool> {
        if self.starts_with_keyword("not") && !self.starts_with_phrase("not in") {
            let _ = self.keyword("not");
            return Ok(!self.not_expr(env)?);
        }
        self.skip();
        if self.peek() == Some(b'(') {
            self.i += 1;
            let value = self.or_expr(env)?;
            self.skip();
            if self.peek() != Some(b')') {
                return Err(Error::operational(
                    "pypi.lock_invalid",
                    "unclosed marker '('",
                ));
            }
            self.i += 1;
            return Ok(value);
        }
        self.comparison(env)
    }

    fn starts_with_keyword(&self, word: &str) -> bool {
        let mut j = self.i;
        while j < self.s.len() && self.s[j].is_ascii_whitespace() {
            j += 1;
        }
        let rest = &self.s[j..];
        rest.starts_with(word.as_bytes())
            && rest
                .get(word.len())
                .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_')
    }

    fn starts_with_phrase(&self, phrase: &str) -> bool {
        let mut j = self.i;
        while j < self.s.len() && self.s[j].is_ascii_whitespace() {
            j += 1;
        }
        let mut parts = phrase.split(' ');
        let Some(first) = parts.next() else {
            return false;
        };
        if !self.s[j..].starts_with(first.as_bytes()) {
            return false;
        }
        j += first.len();
        for part in parts {
            while j < self.s.len() && self.s[j].is_ascii_whitespace() {
                j += 1;
            }
            if !self.s[j..].starts_with(part.as_bytes()) {
                return false;
            }
            j += part.len();
        }
        true
    }

    fn comparison(&mut self, env: &PyMarkerEnv) -> Result<bool> {
        let left = self.value(env)?;
        let op = self.op()?;
        let right = self.value(env)?;
        compare(&left, &op, &right)
    }

    fn op(&mut self) -> Result<String> {
        if self.keyword("not") {
            if self.keyword("in") {
                return Ok("not in".to_string());
            }
            return Err(Error::operational(
                "pypi.lock_invalid",
                "expected 'in' after 'not'",
            ));
        }
        if self.keyword("in") {
            return Ok("in".to_string());
        }
        self.skip();
        let start = self.i;
        while self
            .peek()
            .is_some_and(|b| matches!(b, b'=' | b'!' | b'<' | b'>' | b'~'))
        {
            self.i += 1;
        }
        if self.i == start {
            return Err(Error::operational(
                "pypi.lock_invalid",
                "missing marker operator",
            ));
        }
        Ok(String::from_utf8_lossy(&self.s[start..self.i]).into_owned())
    }

    fn value(&mut self, env: &PyMarkerEnv) -> Result<MarkerValue> {
        self.skip();
        if matches!(self.peek(), Some(b'\'') | Some(b'"')) {
            return Ok(MarkerValue::Literal(self.string()?));
        }
        let save = self.i;
        self.skip();
        let start = self.i;
        if !self
            .peek()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        {
            self.i = save;
            return Err(Error::operational(
                "pypi.lock_invalid",
                "missing marker value",
            ));
        }
        self.i += 1;
        while self
            .peek()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            self.i += 1;
        }
        let name = std::str::from_utf8(&self.s[start..self.i]).unwrap_or("");
        Ok(MarkerValue::Literal(env_value(name, env)?))
    }

    fn string(&mut self) -> Result<String> {
        self.skip();
        let quote = self
            .peek()
            .ok_or_else(|| Error::operational("pypi.lock_invalid", "unterminated marker string"))?;
        self.i += 1;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.i += 1;
            if b == quote {
                return Ok(out);
            }
            if b == b'\\' {
                if let Some(next) = self.peek() {
                    self.i += 1;
                    out.push(next as char);
                }
            } else {
                out.push(b as char);
            }
        }
        Err(Error::operational(
            "pypi.lock_invalid",
            "unterminated marker string",
        ))
    }
}

enum MarkerValue {
    Literal(String),
}

fn env_value(name: &str, env: &PyMarkerEnv) -> Result<String> {
    let value = match name {
        "sys_platform" => env.sys_platform.as_str(),
        "os_name" => env.os_name.as_str(),
        "platform_machine" => env.platform_machine.as_str(),
        "python_version" => env.python_version.as_str(),
        "python_full_version" => env.python_full_version.as_str(),
        "implementation_name" | "platform_python_implementation" => {
            env.implementation_name.as_str()
        }
        "implementation_version" => env.python_full_version.as_str(),
        "platform_system" => match env.sys_platform.as_str() {
            "linux" => "Linux",
            "darwin" => "Darwin",
            "win32" => "Windows",
            other => other,
        },
        "platform_release" | "extra" => "",
        _ => {
            return Err(Error::operational(
                "pypi.lock_invalid",
                format!("unknown environment marker {name}"),
            ));
        }
    };
    Ok(value.to_string())
}

fn compare(left: &MarkerValue, op: &str, right: &MarkerValue) -> Result<bool> {
    let MarkerValue::Literal(left) = left;
    let MarkerValue::Literal(right) = right;
    let versionish = looks_version(left) && looks_version(right);
    let matched = match op {
        "===" => left == right,
        "==" => {
            if versionish {
                cmp_version(left, right) == std::cmp::Ordering::Equal
            } else {
                left == right
            }
        }
        "!=" => {
            if versionish {
                cmp_version(left, right) != std::cmp::Ordering::Equal
            } else {
                left != right
            }
        }
        "<" => cmp_value(left, right, versionish) == std::cmp::Ordering::Less,
        "<=" => cmp_value(left, right, versionish) != std::cmp::Ordering::Greater,
        ">" => cmp_value(left, right, versionish) == std::cmp::Ordering::Greater,
        ">=" => cmp_value(left, right, versionish) != std::cmp::Ordering::Less,
        "~=" => compatible_release(left, right),
        "in" => right.contains(left.as_str()),
        "not in" => !right.contains(left.as_str()),
        _ => {
            return Err(Error::operational(
                "pypi.lock_invalid",
                format!("unknown marker operator {op}"),
            ));
        }
    };
    Ok(matched)
}

fn cmp_value(left: &str, right: &str, versionish: bool) -> std::cmp::Ordering {
    if versionish {
        cmp_version(left, right)
    } else {
        left.cmp(right)
    }
}

fn looks_version(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'*'))
}

fn cmp_version(left: &str, right: &str) -> std::cmp::Ordering {
    let a = version_parts(left);
    let b = version_parts(right);
    let n = a.len().max(b.len());
    for idx in 0..n {
        let x = a.get(idx).copied().unwrap_or(0);
        let y = b.get(idx).copied().unwrap_or(0);
        if x != y {
            return x.cmp(&y);
        }
    }
    std::cmp::Ordering::Equal
}

fn version_parts(text: &str) -> Vec<u64> {
    text.split('.')
        .filter(|part| !part.is_empty() && *part != "*")
        .map(|part| part.parse().unwrap_or(0))
        .collect()
}

fn compatible_release(left: &str, right: &str) -> bool {
    if cmp_version(left, right) == std::cmp::Ordering::Less {
        return false;
    }
    let prefix: Vec<&str> = right.split('.').collect();
    if prefix.len() < 2 {
        return cmp_version(left, right) == std::cmp::Ordering::Equal;
    }
    let left_parts: Vec<&str> = left.split('.').collect();
    prefix[..prefix.len() - 1]
        .iter()
        .zip(left_parts.iter())
        .all(|(a, b)| a == b)
}

/// Select one wheel for `env`. Marker-inactive packages return `Ok(None)`.
/// A marker-active package with no compatible wheel fails `pypi.sdist_build_unsupported`.
pub fn select_wheel_for_target(entry: &PyLockEntry, env: &PyMarkerEnv) -> Result<Option<PyWheel>> {
    if let Some(marker) = &entry.marker
        && !eval_marker(marker, env)?
    {
        return Ok(None);
    }
    let mut ranked: Vec<(u32, &PyArtifact)> = Vec::new();
    for wheel in &entry.wheels {
        if let Some(score) = wheel_score(&wheel.filename, env) {
            ranked.push((score, wheel));
        }
    }
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.filename.cmp(&b.1.filename)));
    if let Some((_, wheel)) = ranked
        .iter()
        .find(|(_, wheel)| matches!(wheel.hash, PyHash::Sha256(_)))
    {
        let PyHash::Sha256(integrity) = wheel.hash else {
            return Err(Error::operational(
                "pypi.integrity_missing",
                format!("{} {} wheel is missing sha256", entry.name, entry.version),
            ));
        };
        return Ok(Some(PyWheel {
            filename: wheel.filename.clone(),
            url: wheel.url.clone(),
            integrity,
        }));
    }
    if ranked
        .iter()
        .any(|(_, wheel)| matches!(wheel.hash, PyHash::Weak))
    {
        return Err(Error::operational(
            "pypi.integrity_weak",
            format!("{} {} has no sha256 wheel hash", entry.name, entry.version),
        ));
    }
    if !ranked.is_empty() {
        return Err(Error::operational(
            "pypi.integrity_missing",
            format!("{} {} wheel is missing sha256", entry.name, entry.version),
        ));
    }
    let _sdists = &entry.sdists;
    Err(Error::operational(
        "pypi.sdist_build_unsupported",
        format!(
            "{} {} has no wheel compatible with {} / {}",
            entry.name, entry.version, env.python_version, env.sys_platform
        ),
    ))
}

fn wheel_score(filename: &str, env: &PyMarkerEnv) -> Option<u32> {
    let (python, abi, platform) = split_wheel(filename)?;
    let abi3 = abi.split('.').any(|tag| tag.contains("abi3"));
    let py_score = tag_score(python, |tag| python_tag_score(tag, env, abi3))?;
    let abi_score = tag_score(abi, |tag| abi_tag_score(tag, env))?;
    let plat_score = tag_score(platform, |tag| platform_tag_score(tag, env))?;
    Some(py_score + abi_score + plat_score)
}

fn tag_score(compressed: &str, one: impl FnMut(&str) -> Option<u32>) -> Option<u32> {
    compressed.split('.').filter_map(one).max()
}

fn split_wheel(filename: &str) -> Option<(&str, &str, &str)> {
    let stem = filename.strip_suffix(".whl")?;
    let mut parts = stem.rsplitn(4, '-');
    let platform = parts.next()?;
    let abi = parts.next()?;
    let python = parts.next()?;
    let _rest = parts.next()?;
    Some((python, abi, platform))
}

fn python_tag_score(tag: &str, env: &PyMarkerEnv, abi3: bool) -> Option<u32> {
    let (major, minor) = major_minor(&env.python_version)?;
    let cpython = env.implementation_name == "cpython";
    if tag == "py3" && major == 3 {
        return Some(100);
    }
    if tag == "py2" && major == 2 {
        return Some(100);
    }
    if let Some(rest) = tag.strip_prefix("py")
        && rest == format!("{major}{minor}")
    {
        return Some(150);
    }
    if cpython && tag == "cp3" && major == 3 {
        return Some(180);
    }
    if cpython
        && let Some(rest) = tag.strip_prefix("cp")
        && rest == format!("{major}{minor}")
    {
        return Some(300);
    }
    // PEP 425 abi3: an older cp3X tag is usable when X <= the host minor.
    // Exact cp{major}{minor} (300) stays above this (200), which stays above py3 (100).
    if abi3
        && cpython
        && major == 3
        && let Some(rest) = tag.strip_prefix("cp3")
        && let Ok(wheel_minor) = rest.parse::<u32>()
        && wheel_minor <= minor
    {
        return Some(200);
    }
    None
}

fn abi_tag_score(tag: &str, env: &PyMarkerEnv) -> Option<u32> {
    if tag == "none" {
        return Some(10);
    }
    let (major, minor) = major_minor(&env.python_version)?;
    if tag == "abi3" && env.implementation_name == "cpython" {
        return Some(30);
    }
    if env.implementation_name == "cpython" && tag == format!("cp{major}{minor}") {
        return Some(50);
    }
    None
}

fn platform_tag_score(tag: &str, env: &PyMarkerEnv) -> Option<u32> {
    if tag == "any" {
        return Some(5);
    }
    if env.sys_platform == "win32" {
        let ok = match tag {
            "win_amd64" => arch_is(&env.platform_machine, &["x86_64", "amd64"]),
            "win_arm64" => arch_is(&env.platform_machine, &["aarch64", "arm64"]),
            "win32" => arch_is(&env.platform_machine, &["i686", "x86", "win32"]),
            _ => false,
        };
        return ok.then_some(80);
    }
    if env.sys_platform == "darwin"
        && let Some(rest) = tag.strip_prefix("macosx_")
    {
        let mut bits = rest.splitn(3, '_');
        let major: u32 = bits.next()?.parse().ok()?;
        let minor: u32 = bits.next()?.parse().ok()?;
        let arch = bits.next()?;
        if !macos_arch(arch, &env.platform_machine) {
            return None;
        }
        let (host_major, host_minor) = major_minor_u32(&env.macos_version).unwrap_or((0, 0));
        if (host_major, host_minor) >= (major, minor) {
            return Some(80);
        }
        return None;
    }
    if env.sys_platform == "linux" {
        if let Some(rest) = tag.strip_prefix("manylinux_") {
            return manylinux_score(rest, env);
        }
        if let Some(arch) = tag.strip_prefix("manylinux2014_") {
            return (glibc_at_least(env, 2, 17) && arch_is(&env.platform_machine, &[arch]))
                .then_some(60);
        }
        if let Some(arch) = tag.strip_prefix("manylinux2010_") {
            return (glibc_at_least(env, 2, 12) && arch_is(&env.platform_machine, &[arch]))
                .then_some(60);
        }
        if let Some(arch) = tag.strip_prefix("manylinux1_") {
            return (glibc_at_least(env, 2, 5) && arch_is(&env.platform_machine, &[arch]))
                .then_some(60);
        }
        if let Some(rest) = tag.strip_prefix("musllinux_") {
            return musllinux_score(rest, env);
        }
        if let Some(arch) = tag.strip_prefix("linux_") {
            return arch_is(&env.platform_machine, &[arch]).then_some(70);
        }
    }
    None
}

fn manylinux_score(rest: &str, env: &PyMarkerEnv) -> Option<u32> {
    let mut bits = rest.splitn(3, '_');
    let family: u32 = bits.next()?.parse().ok()?;
    let minor: u32 = bits.next()?.parse().ok()?;
    let arch = bits.next()?;
    if family != 2 || !arch_is(&env.platform_machine, &[arch]) {
        return None;
    }
    if env.libc_name != "glibc" && env.libc_name != "gnu" {
        return None;
    }
    glibc_at_least(env, 2, minor).then_some(60)
}

fn musllinux_score(rest: &str, env: &PyMarkerEnv) -> Option<u32> {
    let mut bits = rest.splitn(3, '_');
    let major: u32 = bits.next()?.parse().ok()?;
    let minor: u32 = bits.next()?.parse().ok()?;
    let arch = bits.next()?;
    if major != 1 || env.libc_name != "musl" || !arch_is(&env.platform_machine, &[arch]) {
        return None;
    }
    let (_maj, host_minor) = major_minor_u32(&env.libc_version).unwrap_or((0, 0));
    (host_minor >= minor).then_some(60)
}

fn glibc_at_least(env: &PyMarkerEnv, major: u32, minor: u32) -> bool {
    if env.libc_name != "glibc" && env.libc_name != "gnu" {
        return false;
    }
    let (host_major, host_minor) = major_minor_u32(&env.libc_version).unwrap_or((0, 0));
    (host_major, host_minor) >= (major, minor)
}

fn arch_is(machine: &str, aliases: &[&str]) -> bool {
    let machine = machine.to_ascii_lowercase();
    aliases.iter().any(|alias| {
        let alias = alias.to_ascii_lowercase();
        machine == alias
            || (machine == "amd64" && alias == "x86_64")
            || (machine == "x86_64" && alias == "amd64")
            || (machine == "arm64" && alias == "aarch64")
            || (machine == "aarch64" && alias == "arm64")
    })
}

fn macos_arch(tag: &str, machine: &str) -> bool {
    tag == "universal2" || arch_is(machine, &[tag])
}

fn major_minor(version: &str) -> Option<(u32, u32)> {
    major_minor_u32(version)
}

fn major_minor_u32(version: &str) -> Option<(u32, u32)> {
    let mut parts = version.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn linux_env() -> PyMarkerEnv {
        PyMarkerEnv {
            sys_platform: "linux".into(),
            os_name: "posix".into(),
            platform_machine: "x86_64".into(),
            python_version: "3.12".into(),
            python_full_version: "3.12.8".into(),
            implementation_name: "cpython".into(),
            libc_name: "glibc".into(),
            libc_version: "2.35".into(),
            macos_version: String::new(),
        }
    }

    #[test]
    fn integrity_marker_and_wheel_selection() {
        let digest = [0x11; 32];
        let tagged = format!("sha256:{}", hex::encode(digest));
        let parsed = parse_pypi_integrity(&tagged).expect("hex");
        assert_eq!(parsed.sha256(), &digest);
        assert_eq!(
            parse_pypi_integrity("").expect_err("empty").code,
            "pypi.integrity_missing"
        );
        assert_eq!(
            parse_pypi_integrity("md5:abcd").expect_err("md5").code,
            "pypi.integrity_weak"
        );
        let env = linux_env();
        assert!(eval_marker("sys_platform == 'linux' and python_version >= '3.8'", &env).unwrap());
        assert!(!eval_marker("sys_platform == 'win32' or os_name == 'nt'", &env).unwrap());
        assert!(eval_marker("not (implementation_name != 'cpython')", &env).unwrap());

        let sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let text = format!(
            "version = 1\nrequires-python = \">=3.12\"\n\n[[package]]\nname = \"colorama\"\nversion = \"0.4.6\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\nmarker = \"sys_platform == 'win32'\"\nsdist = {{ url = \"https://files.pythonhosted.org/packages/aa/colorama-0.4.6.tar.gz\", hash = \"sha256:{sha}\" }}\n\n[[package]]\nname = \"onlysdist\"\nversion = \"1.0.0\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\nmarker = \"sys_platform == 'linux'\"\nsdist = {{ url = \"https://files.pythonhosted.org/packages/aa/onlysdist-1.0.0.tar.gz\", hash = \"sha256:{sha}\" }}\n\n[[package]]\nname = \"Requests\"\nversion = \"2.32.3\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\nwheels = [{{ url = \"https://files.pythonhosted.org/packages/ab/requests-2.32.3-py3-none-any.whl\", hash = \"sha256:{sha}\" }}]\n"
        );
        let lock = PyLockfile::parse(text.as_bytes(), Path::new("uv.lock")).expect("lock");
        assert!(lock.check_canonical().is_ok());
        let wheels = lock.select_wheels(&env).expect_err("sdist");
        let _ = wheels;
        assert_eq!(
            lock.select_wheels(&env).expect_err("sdist").code,
            "pypi.sdist_build_unsupported"
        );
        let requests = lock
            .entries
            .values()
            .find(|e| e.name.as_str() == "requests")
            .expect("requests");
        let wheel = select_wheel_for_target(requests, &env)
            .expect("wheel")
            .expect("some");
        assert_eq!(wheel.filename, "requests-2.32.3-py3-none-any.whl");
        let colorama = lock
            .entries
            .values()
            .find(|e| e.name.as_str() == "colorama")
            .expect("colorama");
        assert!(
            select_wheel_for_target(colorama, &env)
                .expect("inactive")
                .is_none()
        );
        assert!(marker_env_json(&env).unwrap().contains("linux"));
    }

    #[test]
    fn wheel_tags_keep_underscored_arch_and_abi3() {
        let env = linux_env();
        let numpy = wheel_score(
            "numpy-2.5.2-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl",
            &env,
        )
        .expect("numpy");
        let cuda = wheel_score(
            "cuda_bindings-13.3.1-cp312-cp312-manylinux_2_24_x86_64.manylinux_2_28_x86_64.whl",
            &env,
        )
        .expect("cuda");
        let bcrypt = wheel_score(
            "bcrypt-4.3.0-cp38-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
            &env,
        )
        .expect("bcrypt abi3");
        let py3 = wheel_score("requests-2.32.3-py3-none-any.whl", &env).expect("py3");
        assert!(numpy > bcrypt);
        assert!(cuda > bcrypt);
        assert!(bcrypt > py3);
        assert!(wheel_score("x-1.0.0-cp38-cp38-manylinux_2_17_x86_64.whl", &env).is_none());
        assert!(wheel_score("x-1.0.0-cp313-abi3-manylinux_2_17_x86_64.whl", &env).is_none());

        let mac = PyMarkerEnv {
            sys_platform: "darwin".into(),
            os_name: "posix".into(),
            platform_machine: "x86_64".into(),
            python_version: "3.12".into(),
            python_full_version: "3.12.8".into(),
            implementation_name: "cpython".into(),
            libc_name: String::new(),
            libc_version: String::new(),
            macos_version: "14.0".into(),
        };
        assert!(wheel_score("pkg-1.0.0-cp312-cp312-macosx_10_13_x86_64.whl", &mac).is_some());
        assert!(wheel_score("pkg-1.0.0-cp312-cp312-macosx_11_0_universal2.whl", &mac).is_some());
    }
}
