//! PEP 621 / PEP 735 / PEP 508 `pyproject.toml` and uv workspaces.

use std::{
    collections::BTreeMap,
    path::{Component, Path, PathBuf},
};

use toml_edit::{DocumentMut, Item, Value};
use xqua_os::{Error, Host, Result};

use crate::ids::CanonicalPyName;

/// Maximum `pyproject.toml` size (`4 MiB`).
pub const MAX_PYPROJECT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum uv workspace members.
pub const MAX_PY_WORKSPACE_PACKAGES: usize = 2_048;

const IGNORED_MEMBER_DIRS: &[&str] = &[
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "target",
    "dist",
];

/// One PEP 508 requirement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PyRequirement {
    /// Canonical distribution name.
    pub name: CanonicalPyName,
    /// Extras inside `name[extra]`.
    pub extras: Vec<String>,
    /// Direct URL after `@`, when present.
    pub url: Option<String>,
    /// Version specifier text, possibly empty.
    pub specifier: String,
    /// Environment marker after `;`, when present.
    pub marker: Option<String>,
    /// Original requirement string.
    pub raw: String,
}

/// Parsed `pyproject.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PyProjectManifest {
    /// Absolute or caller-supplied path.
    pub path: PathBuf,
    /// `[project].name`, when the project is not a virtual workspace root.
    pub name: Option<CanonicalPyName>,
    /// `[project].version`.
    pub version: Option<String>,
    /// `[project].requires-python`.
    pub requires_python: Option<String>,
    /// `[project].dependencies`.
    pub dependencies: Vec<PyRequirement>,
    /// `[project.optional-dependencies]`.
    pub optional_dependencies: BTreeMap<String, Vec<PyRequirement>>,
    /// PEP 735 `[dependency-groups]`.
    pub dependency_groups: BTreeMap<String, Vec<PyRequirement>>,
    /// `[tool.uv.workspace].members` patterns.
    pub uv_workspace_members: Vec<String>,
    /// `[tool.uv.workspace].exclude` patterns.
    pub uv_workspace_exclude: Vec<String>,
    /// `[tool.pytest.ini_options]` values rendered as text.
    pub pytest: BTreeMap<String, String>,
    /// `[tool.ruff]` is present.
    pub ruff: bool,
    /// `[tool.pyright]` is present.
    pub pyright: bool,
    /// `[tool.mypy]` is present.
    pub mypy: bool,
    /// Top-level keys of the tool tables above, stringified.
    pub tool_values: BTreeMap<String, String>,
}

/// A uv or single-package workspace rooted at one `pyproject.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PyWorkspace {
    /// Directory containing the root manifest.
    pub root: PathBuf,
    /// The root manifest.
    pub root_manifest: PyProjectManifest,
    /// Member manifests, not including the root file.
    pub members: Vec<PyProjectManifest>,
}

impl PyProjectManifest {
    /// Load and validate one `pyproject.toml` through `host`.
    pub fn load(host: &Host<'_>, path: &Path) -> Result<Self> {
        let bytes = host
            .fs
            .read(path)
            .map_err(|e| Error::from_io("pyproject.parse", e))?;
        if bytes.len() > MAX_PYPROJECT_BYTES {
            return Err(Error::operational(
                "pyproject.too_large",
                format!("{} exceeds {MAX_PYPROJECT_BYTES} bytes", path.display()),
            ));
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            Error::operational(
                "pyproject.parse",
                format!("{} is not UTF-8", path.display()),
            )
        })?;
        let doc: DocumentMut = text.parse().map_err(|e| {
            Error::operational("pyproject.parse", format!("{}: {e}", path.display()))
        })?;
        parse_document(path.to_path_buf(), &doc)
    }
}

impl PyWorkspace {
    /// Load `path` and any `[tool.uv.workspace]` members under its directory.
    pub fn load(host: &Host<'_>, path: &Path) -> Result<Self> {
        let root_manifest = PyProjectManifest::load(host, path)?;
        let root = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let mut members = Vec::new();
        if !root_manifest.uv_workspace_members.is_empty() {
            for pattern in &root_manifest.uv_workspace_members {
                if pattern.split(['/', '\\']).any(|part| part == "..") || pattern.starts_with('/') {
                    return Err(Error::operational(
                        "pyproject.invalid",
                        format!("workspace member glob {pattern:?} escapes root"),
                    ));
                }
            }
            for rel in walk_member_pyprojects(host, &root)? {
                let dir_rel = rel.trim_end_matches("/pyproject.toml");
                let matched = root_manifest
                    .uv_workspace_members
                    .iter()
                    .any(|pattern| glob_match(pattern, dir_rel));
                let excluded = root_manifest
                    .uv_workspace_exclude
                    .iter()
                    .any(|pattern| glob_match(pattern, dir_rel));
                if !matched || excluded {
                    continue;
                }
                let full = root.join(rel);
                if full == path {
                    continue;
                }
                members.push(PyProjectManifest::load(host, &full)?);
                if members.len() + 1 > MAX_PY_WORKSPACE_PACKAGES {
                    return Err(Error::operational(
                        "pyproject.invalid",
                        format!("workspace exceeds {MAX_PY_WORKSPACE_PACKAGES} packages"),
                    ));
                }
            }
            members.sort_by(|a, b| a.path.cmp(&b.path));
        }
        Ok(PyWorkspace {
            root,
            root_manifest,
            members,
        })
    }
}

fn parse_document(path: PathBuf, doc: &DocumentMut) -> Result<PyProjectManifest> {
    let mut manifest = PyProjectManifest {
        path,
        name: None,
        version: None,
        requires_python: None,
        dependencies: Vec::new(),
        optional_dependencies: BTreeMap::new(),
        dependency_groups: BTreeMap::new(),
        uv_workspace_members: Vec::new(),
        uv_workspace_exclude: Vec::new(),
        pytest: BTreeMap::new(),
        ruff: false,
        pyright: false,
        mypy: false,
        tool_values: BTreeMap::new(),
    };
    if let Some(project) = doc.get("project").and_then(Item::as_table) {
        if let Some(name) = project.get("name") {
            let text = name.as_str().ok_or_else(|| {
                Error::operational("pyproject.invalid", "[project].name must be a string")
            })?;
            manifest.name = Some(CanonicalPyName::parse(text)?);
        }
        manifest.version = optional_string(project.get("version"), "version")?;
        manifest.requires_python =
            optional_string(project.get("requires-python"), "requires-python")?;
        if let Some(deps) = project.get("dependencies") {
            manifest.dependencies = requirement_array(deps, "dependencies")?;
        }
        if let Some(optional) = project
            .get("optional-dependencies")
            .and_then(Item::as_table)
        {
            for (extra, value) in optional.iter() {
                manifest
                    .optional_dependencies
                    .insert(extra.to_string(), requirement_array(value, extra)?);
            }
        }
    }
    if let Some(groups) = doc.get("dependency-groups").and_then(Item::as_table) {
        for (group, value) in groups.iter() {
            manifest
                .dependency_groups
                .insert(group.to_string(), requirement_array(value, group)?);
        }
    }
    if let Some(tool) = doc.get("tool").and_then(Item::as_table) {
        if let Some(uv) = tool.get("uv").and_then(Item::as_table)
            && let Some(ws) = uv.get("workspace").and_then(Item::as_table)
        {
            manifest.uv_workspace_members = string_array(ws.get("members"), "members")?;
            manifest.uv_workspace_exclude = string_array(ws.get("exclude"), "exclude")?;
        }
        if let Some(pytest) = tool.get("pytest").and_then(Item::as_table)
            && let Some(ini) = pytest.get("ini_options").and_then(Item::as_table)
        {
            for (key, value) in ini.iter() {
                manifest.pytest.insert(key.to_string(), item_text(value));
            }
        }
        manifest.ruff = tool.get("ruff").is_some();
        manifest.pyright = tool.get("pyright").is_some();
        manifest.mypy = tool.get("mypy").is_some();
        for name in ["ruff", "pyright", "mypy"] {
            if let Some(table) = tool.get(name).and_then(Item::as_table) {
                for (key, value) in table.iter() {
                    manifest
                        .tool_values
                        .insert(format!("{name}.{key}"), item_text(value));
                }
            }
        }
    }
    Ok(manifest)
}

fn optional_string(item: Option<&Item>, what: &str) -> Result<Option<String>> {
    match item {
        None => Ok(None),
        Some(item) => item.as_str().map(|s| Some(s.to_string())).ok_or_else(|| {
            Error::operational("pyproject.invalid", format!("{what} must be a string"))
        }),
    }
}

fn string_array(item: Option<&Item>, what: &str) -> Result<Vec<String>> {
    let Some(item) = item else {
        return Ok(Vec::new());
    };
    let array = item.as_array().ok_or_else(|| {
        Error::operational(
            "pyproject.invalid",
            format!("{what} must be an array of strings"),
        )
    })?;
    let mut out = Vec::new();
    for value in array.iter() {
        let text = value.as_str().ok_or_else(|| {
            Error::operational(
                "pyproject.invalid",
                format!("{what} must contain only strings"),
            )
        })?;
        out.push(text.to_string());
    }
    Ok(out)
}

fn requirement_array(item: &Item, what: &str) -> Result<Vec<PyRequirement>> {
    let array = item.as_array().ok_or_else(|| {
        Error::operational(
            "pyproject.invalid",
            format!("{what} must be an array of requirements"),
        )
    })?;
    let mut out = Vec::new();
    for value in array.iter() {
        if let Some(text) = value.as_str() {
            out.push(parse_requirement(text)?);
            continue;
        }
        if let Some(table) = value.as_inline_table() {
            if table.get("include-group").is_some() {
                continue;
            }
            return Err(Error::operational(
                "pyproject.invalid",
                format!("{what} contains a requirement table without a string"),
            ));
        }
        return Err(Error::operational(
            "pyproject.invalid",
            format!("{what} contains a non-string requirement"),
        ));
    }
    Ok(out)
}

/// Parse one PEP 508 requirement string.
pub fn parse_requirement(raw: &str) -> Result<PyRequirement> {
    let raw_trim = raw.trim();
    if raw_trim.is_empty() {
        return Err(Error::operational(
            "pyproject.invalid",
            "empty PEP 508 requirement",
        ));
    }
    let (body, marker) = split_marker(raw_trim)?;
    let (name_part, url) = split_url(body);
    let (name_raw, extras, specifier) = split_name_extras(name_part.trim())?;
    Ok(PyRequirement {
        name: CanonicalPyName::parse(name_raw)?,
        extras,
        url,
        specifier: specifier.trim().to_string(),
        marker,
        raw: raw_trim.to_string(),
    })
}

fn split_marker(raw: &str) -> Result<(&str, Option<String>)> {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    for (idx, ch) in raw.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            ';' if depth == 0 => {
                let marker = raw[idx + 1..].trim();
                if marker.is_empty() {
                    return Err(Error::operational(
                        "pyproject.invalid",
                        format!("empty marker in {raw:?}"),
                    ));
                }
                return Ok((raw[..idx].trim(), Some(marker.to_string())));
            }
            _ => {}
        }
    }
    Ok((raw.trim(), None))
}

fn split_url(body: &str) -> (&str, Option<String>) {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '[' => depth += 1,
            ']' => depth -= 1,
            '@' if depth == 0 => {
                return (body[..i].trim(), Some(body[i + 1..].trim().to_string()));
            }
            _ => {}
        }
        i += 1;
    }
    (body, None)
}

fn split_name_extras(body: &str) -> Result<(&str, Vec<String>, &str)> {
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() && is_name_byte(bytes[i]) {
        i += 1;
    }
    if i == 0 {
        return Err(Error::operational(
            "pyproject.invalid",
            format!("missing distribution name in {body:?}"),
        ));
    }
    let name = &body[..i];
    let rest = body[i..].trim_start();
    if let Some(stripped) = rest.strip_prefix('[') {
        let end = stripped.find(']').ok_or_else(|| {
            Error::operational("pyproject.invalid", format!("unclosed extras in {body:?}"))
        })?;
        let extras = stripped[..end]
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        Ok((name, extras, stripped[end + 1..].trim()))
    } else {
        Ok((name, Vec::new(), rest))
    }
}

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

fn item_text(item: &Item) -> String {
    match item {
        Item::Value(value) => value_text(value),
        Item::Table(table) => table.to_string(),
        Item::ArrayOfTables(tables) => tables.to_string(),
        Item::None => String::new(),
    }
    .trim()
    .to_string()
}

fn value_text(value: &Value) -> String {
    value.to_string()
}

fn walk_member_pyprojects(host: &Host<'_>, root: &Path) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > 32 {
            continue;
        }
        let mut entries = host
            .fs
            .read_dir(&dir)
            .map_err(|e| Error::from_io("pyproject.parse", e))?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            let child = dir.join(&entry.name);
            if entry.is_dir {
                if IGNORED_MEMBER_DIRS.contains(&entry.name.as_str()) {
                    continue;
                }
                if host.fs.is_symlink(&child).unwrap_or(false) {
                    continue;
                }
                stack.push((child, depth + 1));
            } else if entry.name == "pyproject.toml"
                && let Some(rel) = rel_posix(root, &child)
            {
                out.push(rel);
            }
        }
    }
    Ok(out)
}

fn rel_posix(root: &Path, target: &Path) -> Option<String> {
    let rel = target.strip_prefix(root).ok()?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => parts.push(seg.to_str()?.to_string()),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(parts.join("/"))
}

fn glob_match(pattern: &str, rel: &str) -> bool {
    let pat: Vec<&str> = pattern.trim_end_matches('/').split('/').collect();
    let path: Vec<&str> = rel
        .trim_end_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    glob_rec(&pat, &path)
}

fn glob_rec(pat: &[&str], path: &[&str]) -> bool {
    if pat.is_empty() {
        return path.is_empty();
    }
    if pat[0] == "**" {
        if glob_rec(&pat[1..], path) {
            return true;
        }
        return !path.is_empty() && glob_rec(pat, &path[1..]);
    }
    if path.is_empty() {
        return false;
    }
    if segment_match(pat[0], path[0]) {
        return glob_rec(&pat[1..], &path[1..]);
    }
    false
}

fn segment_match(pattern: &str, segment: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if !pattern.contains('*') {
        return pattern == segment;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    if !segment.starts_with(parts[0]) {
        return false;
    }
    let mut rest = &segment[parts[0].len()..];
    for (idx, part) in parts.iter().enumerate().skip(1) {
        if idx + 1 == parts.len() {
            return rest.ends_with(part);
        }
        if part.is_empty() {
            continue;
        }
        let Some(pos) = rest.find(part) else {
            return false;
        };
        rest = &rest[pos + part.len()..];
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pep508_and_workspace_tables() {
        let req =
            parse_requirement("Requests[security]>=2.31; sys_platform == 'linux'").expect("req");
        assert_eq!(req.name.as_str(), "requests");
        assert_eq!(req.extras, vec!["security".to_string()]);
        assert_eq!(req.specifier, ">=2.31");
        assert_eq!(req.marker.as_deref(), Some("sys_platform == 'linux'"));

        let text = r#"
[project]
name = "Api_Service"
version = "0.1.0"
requires-python = ">=3.12"
dependencies = ["requests>=2"]

[project.optional-dependencies]
dev = ["pytest>=8"]

[dependency-groups]
lint = ["ruff>=0.8", {include-group = "dev"}]

[tool.uv.workspace]
members = ["packages/*"]
exclude = ["packages/skip"]

[tool.pytest.ini_options]
addopts = "-q"

[tool.ruff]
line-length = 100

[tool.pyright]
typeCheckingMode = "strict"

[tool.mypy]
strict = true
"#;
        let doc: DocumentMut = text.parse().expect("toml");
        let manifest = parse_document(PathBuf::from("pyproject.toml"), &doc).expect("manifest");
        assert_eq!(manifest.name.unwrap().as_str(), "api-service");
        assert_eq!(manifest.dependencies.len(), 1);
        assert!(manifest.optional_dependencies.contains_key("dev"));
        assert_eq!(manifest.dependency_groups["lint"].len(), 1);
        assert_eq!(
            manifest.uv_workspace_members,
            vec!["packages/*".to_string()]
        );
        assert!(manifest.ruff && manifest.pyright && manifest.mypy);
        assert_eq!(
            manifest.pytest.get("addopts").map(String::as_str),
            Some("\"-q\"")
        );
        assert!(glob_match("packages/*", "packages/api"));
        assert!(!glob_match("packages/*", "other/pyproject.toml"));
    }
}
