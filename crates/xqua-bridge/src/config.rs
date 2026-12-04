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
const ALIAS_REFUSED: [&str; 4] = ["build", "check", "test", "clippy"];

fn refuse(path: &Path, key: &str, why: &str) -> Error {
    Error::operational(
        "conformance.config_refused",
        format!(
            "{}: `{key}` is refused with --via cargo ({why})",
            path.display()
        ),
    )
}

/// Scan, read, and check every config file cargo would load for a run in
/// `cwd` with `cargo_home`. Sorted by canonical path.
pub(crate) fn scan(host: &Host<'_>, cwd: &Path, cargo_home: &Path) -> Result<Vec<ConfigFile>> {
    let mut candidates = Vec::new();
    for dir in cwd.ancestors() {
        candidates.push(dir.join(".cargo").join("config"));
        candidates.push(dir.join(".cargo").join("config.toml"));
    }
    candidates.push(cargo_home.join("config"));
    candidates.push(cargo_home.join("config.toml"));
    read_checked(host, candidates)
}

/// Scan, read, and check a caller's cargo home config (`config` and
/// `config.toml` in `cargo_home`), which plain cargo loads after every
/// directory config. The native engine refuses it under the same deny list
/// (ruling H2).
pub fn scan_cargo_home(host: &Host<'_>, cargo_home: &Path) -> Result<Vec<ConfigFile>> {
    read_checked(
        host,
        vec![cargo_home.join("config"), cargo_home.join("config.toml")],
    )
}

fn read_checked(host: &Host<'_>, candidates: Vec<PathBuf>) -> Result<Vec<ConfigFile>> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for candidate in candidates {
        let Ok(meta) = host.fs.metadata(&candidate) else {
            continue;
        };
        if meta.is_dir {
            continue;
        }
        let canonical = host
            .fs
            .canonicalize(&candidate)
            .unwrap_or_else(|_| candidate.clone());
        if !seen.insert(canonical.clone()) {
            continue;
        }
        let bytes = host
            .fs
            .read(&candidate)
            .map_err(|e| Error::from_io("conformance.config_read", e))?;
        out.push(check(&canonical, &bytes)?);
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
    let mut env = Vec::new();
    let mut links_overrides = Vec::new();
    let mut engine_unsupported = Vec::new();
    if let Some(profiles) = table_like(doc.get("profile")) {
        for (name, _) in profiles.iter() {
            engine_unsupported.push(format!("profile.{name}"));
        }
    }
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
            rustflags.push(format!("build.rustflags = {}", render(value)));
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
                rustflags.push(format!("target.{name}.rustflags = {}", render(value)));
            }
            if let Some(value) = target.get("linker") {
                linkers.push(format!("target.{name}.linker = {}", render(value)));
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
    let base = config_base(path);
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
    })
}

/// The directory containing `.cargo/`: the config file's grandparent.
fn config_base(path: &Path) -> PathBuf {
    path.parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_default()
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
