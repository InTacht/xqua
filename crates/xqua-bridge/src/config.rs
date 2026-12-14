//! The cargo config scan: every `.cargo/config` and `.cargo/config.toml` from
//! the working directory through every ancestor, plus both names in the
//! bridge `CARGO_HOME`. Each file is read once, hashed into `flags_digest`, and
//! checked against a deny list over cargo 1.97.1 keys.
//!
//! `ceiling: config scan is a deny list over cargo 1.97.1 keys, revisit: when
//! the toolchain pin moves`.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    str::FromStr,
};

use serde::Serialize;
use sha2::{Digest, Sha256};
use toml_edit::{DocumentMut, Item, TableLike};
use xqua_os::{Error, Host, Result};

/// A `[build].target-dir` entry parsed from one Cargo config file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TargetDirConfig {
    /// Raw configured path string (validated non-empty, no NUL).
    pub value: String,
    /// Anchor directory for relative paths: parent of `.cargo/`, or `$CARGO_HOME`.
    pub base: PathBuf,
}

/// A typed `[build].rustflags` or `[target.<t>].rustflags` entry parsed from
/// one Cargo config file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetRustflags {
    /// The target key, a triple or `cfg(..)`.
    pub target: String,
    /// Parsed flag tokens (ASCII whitespace-split from string, or string array).
    pub flags: Vec<String>,
}

/// A typed `[target.<t>].linker` entry parsed from one Cargo config file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetLinker {
    /// The target key, a triple or `cfg(..)`.
    pub target: String,
    /// Non-empty linker value without NUL bytes.
    pub linker: String,
    /// Anchor directory for relative paths: parent of `.cargo/`, or `$CARGO_HOME`.
    pub base: PathBuf,
}

/// One config file cargo would load.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ConfigFile {
    /// Canonical path.
    pub path: PathBuf,
    /// SHA-256 of its bytes, 64 hex.
    pub sha256: String,
    /// Every `target.*.linker` as `key = value`.
    pub linkers: Vec<String>,
    /// Every `build.rustflags` and `target.*.rustflags` as `key = value`.
    pub rustflags: Vec<String>,
    /// Every typed `[env]` entry, in file order.
    pub env: Vec<EnvEntry>,
    /// Every `[target.<t>.<links>]` table: a links override.
    pub links_overrides: Vec<LinksOverride>,
    /// Keys cargo honours that change a build but the native engine does
    /// not implement: every `profile.<name>` table and a `build.warnings`
    /// other than `"warn"`. The bridge passes them to cargo; the engine
    /// refuses them (`conformance.config_refused`).
    pub engine_unsupported: Vec<String>,
    /// Parsed `[build].target-dir`, when present in this file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_dir: Option<TargetDirConfig>,
    /// True when loaded from `$CARGO_HOME`.
    #[serde(skip_serializing)]
    pub from_cargo_home: bool,
    /// 0-based precedence rank from `scan` (smaller = higher precedence:
    /// deepest directory `.cargo/config` < `.cargo/config.toml` < parent ... < `$CARGO_HOME`).
    /// Excluded from `flags_digest`; `ConfigFile` Vec remains sorted by `path` for digest stability.
    #[serde(skip_serializing)]
    pub scan_order: usize,
    /// Parsed `[build].rustflags`, when present in this file.
    #[serde(skip_serializing)]
    pub build_rustflags: Option<Vec<String>>,
    /// Every parsed `[target.<name>].rustflags` entry, in file order.
    #[serde(skip_serializing)]
    pub target_rustflags: Vec<TargetRustflags>,
    /// Every parsed `[target.<name>].linker` entry, in file order.
    #[serde(skip_serializing)]
    pub target_linkers: Vec<TargetLinker>,
}

/// One `[env]` entry: a string, or `{ value, relative, force }`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EnvEntry {
    /// The variable name.
    pub name: String,
    /// The configured value, unjoined.
    pub value: String,
    /// Join `value` to `base`.
    pub relative: bool,
    /// Override the caller's value (refused by the scan).
    pub force: bool,
    /// The directory containing `.cargo/`.
    pub base: PathBuf,
}

/// One `[target.<t>.<links>]` table, which replaces that package's build
/// script with fixed directives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LinksOverride {
    /// The target key, a triple or `cfg(..)`.
    pub target: String,
    /// The `links` value the table names.
    pub links: String,
    /// The table's keys, sorted.
    pub keys: Vec<String>,
}

/// `[target.<t>]` keys that are cargo target settings, never links overrides.
const TARGET_KEYS: [&str; 4] = ["linker", "runner", "rustflags", "rustdocflags"];

const TOP_REFUSED: [&str; 6] = [
    "source",
    "registries",
    "patch",
    "paths",
    "include",
    "unstable",
];
const BUILD_REFUSED: [&str; 5] = [
    "rustc",
    "rustc-wrapper",
    "rustc-workspace-wrapper",
    "rustdoc",
    "target",
];
const ALIAS_REFUSED: [&str; 5] = ["build", "check", "test", "clippy", "rustc"];

fn refuse(path: &Path, key: &str, why: &str) -> Error {
    Error::operational(
        "conformance.config_refused",
        format!(
            "{}: `{key}` is refused with --via cargo ({why})",
            path.display()
        ),
    )
}

/// Scan, read, and check every `.cargo/config[.toml]` from `cwd` upward,
/// optionally bounded at `ceiling` and optionally followed by `cargo_home`.
pub fn scan_bounded(
    host: &Host<'_>,
    cwd: &Path,
    ceiling: Option<&Path>,
    cargo_home: Option<&Path>,
) -> Result<Vec<ConfigFile>> {
    let canon_ceil = ceiling.map(|c| {
        host.fs
            .canonicalize(c)
            .map(xqua_os::simplify_windows_verbatim)
            .unwrap_or_else(|_| xqua_eco_rust::manifest::normalize(c))
    });
    let mut candidates = Vec::new();
    for dir in cwd.ancestors() {
        let canon_dir = canon_ceil.as_ref().map(|_| {
            host.fs
                .canonicalize(dir)
                .map(xqua_os::simplify_windows_verbatim)
                .unwrap_or_else(|_| xqua_eco_rust::manifest::normalize(dir))
        });
        if let (Some(ceil), Some(cd)) = (canon_ceil.as_deref(), canon_dir.as_deref())
            && !cd.starts_with(ceil)
        {
            break;
        }
        candidates.push((dir.join(".cargo").join("config"), false));
        candidates.push((dir.join(".cargo").join("config.toml"), false));
        if let (Some(ceil), Some(cd)) = (canon_ceil.as_deref(), canon_dir.as_deref())
            && cd == ceil
        {
            break;
        }
    }
    if let Some(ch) = cargo_home {
        candidates.push((ch.join("config"), true));
        candidates.push((ch.join("config.toml"), true));
    }
    read_checked(host, candidates)
}

/// Scan directory configs from `dir` upward plus optional `cargo_home`.
pub fn scan_for_dir(
    host: &Host<'_>,
    dir: &Path,
    cargo_home: Option<&Path>,
) -> Result<Vec<ConfigFile>> {
    scan_bounded(host, dir, None, cargo_home)
}

/// Scan, read, and check a caller's cargo home config (`config` and
/// `config.toml` in `cargo_home`), which plain cargo loads after every
/// directory config. The native engine refuses it under the same deny list.
pub fn scan_cargo_home(host: &Host<'_>, cargo_home: &Path) -> Result<Vec<ConfigFile>> {
    read_checked(
        host,
        vec![
            (cargo_home.join("config"), true),
            (cargo_home.join("config.toml"), true),
        ],
    )
}

fn read_checked(host: &Host<'_>, candidates: Vec<(PathBuf, bool)>) -> Result<Vec<ConfigFile>> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (scan_order, (candidate, from_cargo_home)) in candidates.into_iter().enumerate() {
        let Ok(meta) = host.fs.metadata(&candidate) else {
            continue;
        };
        if meta.is_dir {
            continue;
        }
        let canonical = host
            .fs
            .canonicalize(&candidate)
            .map(xqua_os::simplify_windows_verbatim)
            .unwrap_or_else(|_| candidate.clone());
        if !seen.insert(canonical.clone()) {
            continue;
        }
        let bytes = host
            .fs
            .read(&candidate)
            .map_err(|e| Error::from_io("conformance.config_read", e))?;
        let mut cfg = check(&canonical, &bytes)?;
        cfg.from_cargo_home = from_cargo_home;
        cfg.scan_order = scan_order;
        out.push(cfg);
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// Check one config file's bytes against the deny list.
pub(crate) fn check(path: &Path, bytes: &[u8]) -> Result<ConfigFile> {
    let sha256 = hex::encode(Sha256::digest(bytes));
    let text = std::str::from_utf8(bytes)
        .map_err(|_| refuse(path, "<file>", "not UTF-8, so it cannot be checked"))?;
    let doc = DocumentMut::from_str(text).map_err(|e| {
        Error::operational(
            "conformance.config_refused",
            format!("{}: does not parse: {e}", path.display()),
        )
    })?;
    for key in TOP_REFUSED {
        if doc.contains_key(key) {
            return Err(refuse(path, key, "changes where code or config comes from"));
        }
    }
    let mut rustflags = Vec::new();
    let mut linkers = Vec::new();
    let mut build_rustflags = None;
    let mut target_rustflags = Vec::new();
    let mut target_linkers = Vec::new();
    let mut env = Vec::new();
    let mut links_overrides = Vec::new();
    let mut engine_unsupported = Vec::new();
    if let Some(profiles) = table_like(doc.get("profile")) {
        for (name, _) in profiles.iter() {
            engine_unsupported.push(format!("profile.{name}"));
        }
    }
    let mut target_dir = None;
    let base = config_base(path);
    if let Some(build) = table_like(doc.get("build")) {
        if let Some(value) = build.get("warnings")
            && value.as_str() != Some("warn")
        {
            engine_unsupported.push(format!("build.warnings = {}", render(value)));
        }
        for key in BUILD_REFUSED {
            if build.contains_key(key) {
                return Err(refuse(
                    path,
                    &format!("build.{key}"),
                    "substitutes the compiler or hides the target; pass --target instead",
                ));
            }
        }
        if let Some(value) = build.get("rustflags") {
            let parsed = parse_rustflags_item(path, "build.rustflags", value)?;
            build_rustflags = Some(parsed);
            rustflags.push(format!("build.rustflags = {}", render(value)));
        }
        if let Some(value) = build.get("target-dir") {
            let raw = value
                .as_str()
                .ok_or_else(|| refuse(path, "build.target-dir", "must be a UTF-8 string"))?;
            if raw.is_empty() || raw.bytes().any(|b| b == 0) {
                return Err(refuse(
                    path,
                    "build.target-dir",
                    "must be non-empty without NUL bytes",
                ));
            }
            target_dir = Some(TargetDirConfig {
                value: raw.to_string(),
                base: base.clone(),
            });
        }
    }
    if let Some(targets) = table_like(doc.get("target")) {
        for (name, item) in targets.iter() {
            let Some(target) = item.as_table_like() else {
                continue;
            };
            if target.contains_key("runner") {
                return Err(refuse(
                    path,
                    &format!("target.{name}.runner"),
                    "runs an arbitrary program around tests",
                ));
            }
            if let Some(value) = target.get("rustflags") {
                let key = format!("target.{name}.rustflags");
                let flags = parse_rustflags_item(path, &key, value)?;
                target_rustflags.push(TargetRustflags {
                    target: name.to_string(),
                    flags,
                });
                rustflags.push(format!("{key} = {}", render(value)));
            }
            if let Some(value) = target.get("linker") {
                let key = format!("target.{name}.linker");
                let raw = value
                    .as_str()
                    .ok_or_else(|| refuse(path, &key, "must be a UTF-8 string"))?;
                if raw.is_empty() || raw.bytes().any(|b| b == 0) {
                    return Err(refuse(path, &key, "must be non-empty without NUL bytes"));
                }
                linkers.push(format!("{key} = {}", render(value)));
                target_linkers.push(TargetLinker {
                    target: name.to_string(),
                    linker: raw.to_string(),
                    base: base.clone(),
                });
            }
            for (links, table) in target.iter() {
                if TARGET_KEYS.contains(&links) {
                    continue;
                }
                let mut keys: Vec<String> = table
                    .as_table_like()
                    .map(|table| table.iter().map(|(key, _)| key.to_string()).collect())
                    .unwrap_or_default();
                keys.sort();
                links_overrides.push(LinksOverride {
                    target: name.to_string(),
                    links: links.to_string(),
                    keys,
                });
            }
        }
    }
    if let Some(table) = table_like(doc.get("env")) {
        for (name, item) in table.iter() {
            let entry = env_entry(path, name, item, &base)?;
            if entry.force {
                return Err(refuse(
                    path,
                    &format!("env.{name}"),
                    "force = true overrides the bridge environment",
                ));
            }
            env.push(entry);
        }
    }
    if let Some(aliases) = table_like(doc.get("alias")) {
        for (name, item) in aliases.iter() {
            if ALIAS_REFUSED.contains(&name) {
                return Err(refuse(
                    path,
                    &format!("alias.{name}"),
                    "replaces the cargo subcommand the bridge runs",
                ));
            }
            let first = match item.as_value() {
                Some(value) => match value {
                    toml_edit::Value::String(text) => Some(text.value().trim_start().to_string()),
                    toml_edit::Value::Array(array) => array
                        .get(0)
                        .and_then(|first| first.as_str())
                        .map(str::to_string),
                    _ => None,
                },
                None => None,
            };
            if first.is_some_and(|first| first.starts_with('!')) {
                return Err(refuse(
                    path,
                    &format!("alias.{name}"),
                    "a `!` alias runs an arbitrary program",
                ));
            }
        }
    }
    Ok(ConfigFile {
        path: path.to_path_buf(),
        sha256,
        linkers,
        rustflags,
        env,
        links_overrides,
        engine_unsupported,
        target_dir,
        from_cargo_home: false,
        scan_order: 0,
        build_rustflags,
        target_rustflags,
        target_linkers,
    })
}

fn parse_rustflags_item(path: &Path, key: &str, item: &Item) -> Result<Vec<String>> {
    if let Some(text) = item.as_str() {
        if text.bytes().any(|b| b == 0) {
            return Err(refuse(path, key, "must not contain NUL bytes"));
        }
        return Ok(text.split_ascii_whitespace().map(str::to_string).collect());
    }
    if let Some(array) = item.as_array() {
        let mut out = Vec::with_capacity(array.len());
        for elem in array.iter() {
            let val = elem
                .as_str()
                .ok_or_else(|| refuse(path, key, "array elements must be UTF-8 strings"))?;
            if val.bytes().any(|b| b == 0) {
                return Err(refuse(path, key, "must not contain NUL bytes"));
            }
            out.push(val.to_string());
        }
        return Ok(out);
    }
    Err(refuse(path, key, "must be a string or array of strings"))
}

/// The directory containing `.cargo/` (grandparent) when nested under `.cargo/`,
/// else the config file's parent directory (`$CARGO_HOME`).
fn config_base(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if parent.file_name() == Some(std::ffi::OsStr::new(".cargo")) => {
            parent.parent().map(Path::to_path_buf).unwrap_or_default()
        }
        Some(parent) => parent.to_path_buf(),
        None => PathBuf::new(),
    }
}

/// Type one `[env]` entry: a string, or a table with only `value`,
/// `relative`, and `force`. Any other shape is refused.
fn env_entry(path: &Path, name: &str, item: &Item, base: &Path) -> Result<EnvEntry> {
    let bad = |why: &str| refuse(path, &format!("env.{name}"), why);
    if let Some(value) = item.as_str() {
        return Ok(EnvEntry {
            name: name.to_string(),
            value: value.to_string(),
            relative: false,
            force: false,
            base: base.to_path_buf(),
        });
    }
    let Some(table) = item.as_table_like() else {
        return Err(bad(
            "an [env] entry is a string or { value, relative, force }",
        ));
    };
    let mut value = None;
    let mut relative = false;
    let mut force = false;
    for (key, field) in table.iter() {
        match key {
            "value" => {
                value = Some(
                    field
                        .as_str()
                        .ok_or_else(|| bad("`value` must be a string"))?
                        .to_string(),
                )
            }
            "relative" => {
                relative = field
                    .as_bool()
                    .ok_or_else(|| bad("`relative` must be a boolean"))?
            }
            "force" => {
                force = field
                    .as_bool()
                    .ok_or_else(|| bad("`force` must be a boolean"))?
            }
            other => return Err(bad(&format!("unknown key `{other}`"))),
        }
    }
    Ok(EnvEntry {
        name: name.to_string(),
        value: value.ok_or_else(|| bad("a table entry needs `value`"))?,
        relative,
        force,
        base: base.to_path_buf(),
    })
}

fn table_like(item: Option<&Item>) -> Option<&dyn TableLike> {
    item.and_then(Item::as_table_like)
}

fn render(item: &Item) -> String {
    match item.as_value() {
        Some(value) => value.to_string().trim().to_string(),
        None => item.to_string().trim().to_string(),
    }
}
