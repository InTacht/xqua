//! Multi-ecosystem workspace detection bounded by an optional session worktree ceiling.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use toml_edit::{DocumentMut, Item};
use xqua_os::{Error, Host, Result};

use crate::ids::lexical_join_norm;

const IGNORED_SCAN_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "target",
    ".flow",
    "dist",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "vendor",
];
/// JS lockfiles that are recognized but not installed.
/// `pnpm-lock.yaml` is supported. `package-lock.json` wins when both exist.
const UNSUPPORTED_JS_LOCKS: &[&str] = &["yarn.lock", "bun.lock", "bun.lockb", "deno.lock"];
const UNSUPPORTED_PY_LOCKS: &[&str] =
    &["poetry.lock", "Pipfile.lock", "pdm.lock", "environment.yml"];
const UNSUPPORTED_GO_LOCKS: &[&str] = &["Gopkg.lock", "glide.lock"];

/// Detected workspace ecosystem kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EcosystemKind {
    Rust,
    Js,
    Python,
    Go,
    Polyglot,
}

/// Supported JavaScript lockfile selected for a workspace.
///
/// [`JsLockKind::NpmLock`] is preferred when `package-lock.json` and
/// `pnpm-lock.yaml` are both present.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsLockKind {
    /// `package-lock.json` lockfileVersion 2 or 3.
    NpmLock,
    /// `pnpm-lock.yaml` lockfileVersion `'6.0'`, `'6.1'`, or `'9.0'`.
    PnpmLock,
}

/// CLI / MCP ecosystem selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum EcosystemFilter {
    #[default]
    Auto,
    Rust,
    Js,
    Python,
    Go,
    All,
}

/// Discovered workspace roots, manifests, lockfiles, and `tsconfig.json` projects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectedWorkspace {
    pub kind: EcosystemKind,
    pub root: PathBuf,
    pub cargo_manifest: Option<PathBuf>,
    pub cargo_lock: Option<PathBuf>,
    pub js_manifest: Option<PathBuf>,
    pub js_lock: Option<PathBuf>,
    pub unsupported_js_locks: Vec<PathBuf>,
    pub tsconfigs: Vec<PathBuf>,
    pub py_manifest: Option<PathBuf>,
    pub py_lock: Option<PathBuf>,
    pub unsupported_py_locks: Vec<PathBuf>,
    pub py_projects: Vec<PathBuf>,
    pub go_mod: Option<PathBuf>,
    pub go_sum: Option<PathBuf>,
    pub go_work: Option<PathBuf>,
    pub go_work_sum: Option<PathBuf>,
    pub unsupported_go_locks: Vec<PathBuf>,
    pub go_modules: Vec<PathBuf>,
}

impl DetectedWorkspace {
    /// Which supported JS lockfile [`DetectedWorkspace::js_lock`] points at.
    ///
    /// `None` when the workspace has no supported JS lockfile. `package-lock.json`
    /// is chosen over `pnpm-lock.yaml`.
    pub fn js_lock_kind(&self) -> Option<JsLockKind> {
        let name = self.js_lock.as_ref()?.file_name()?.to_str()?;
        match name {
            "package-lock.json" => Some(JsLockKind::NpmLock),
            "pnpm-lock.yaml" => Some(JsLockKind::PnpmLock),
            _ => None,
        }
    }
}

/// Fail closed with `js.lockfile_unsupported` when an unsupported JS lockfile is
/// present without `package-lock.json` or `pnpm-lock.yaml`.
pub fn check_js_lock_supported(detected: &DetectedWorkspace) -> Result<()> {
    if detected.js_lock.is_none() && !detected.unsupported_js_locks.is_empty() {
        let names: Vec<String> = detected
            .unsupported_js_locks
            .iter()
            .filter_map(|p| p.file_name().and_then(|s| s.to_str()).map(str::to_string))
            .collect();
        return Err(Error::operational(
            "js.lockfile_unsupported",
            format!(
                "unsupported JS lockfile(s) without package-lock.json or pnpm-lock.yaml: {}",
                names.join(", ")
            ),
        ));
    }
    Ok(())
}

/// Fail closed with `pypi.lockfile_unsupported` when an unsupported Python lockfile
/// is present without `uv.lock` or `pylock.toml`.
pub fn check_py_lock_supported(detected: &DetectedWorkspace) -> Result<()> {
    if detected.py_lock.is_none() && !detected.unsupported_py_locks.is_empty() {
        let names: Vec<String> = detected
            .unsupported_py_locks
            .iter()
            .filter_map(|p| p.file_name().and_then(|s| s.to_str()).map(str::to_string))
            .collect();
        return Err(Error::operational(
            "pypi.lockfile_unsupported",
            format!(
                "unsupported Python lockfile(s) without uv.lock or pylock.toml: {}",
                names.join(", ")
            ),
        ));
    }
    Ok(())
}

/// Fail closed with `go.lockfile_unsupported` when a legacy Go lock is present
/// without `go.mod` or `go.work`.
pub fn check_go_lock_supported(detected: &DetectedWorkspace) -> Result<()> {
    if detected.go_mod.is_none()
        && detected.go_work.is_none()
        && !detected.unsupported_go_locks.is_empty()
    {
        let names: Vec<String> = detected
            .unsupported_go_locks
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        return Err(Error::operational(
            "go.lockfile_unsupported",
            format!(
                "unsupported Go lockfile(s) without go.mod: {}",
                names.join(", ")
            ),
        ));
    }
    Ok(())
}

/// Discover Cargo and/or JS/TS workspace starting at `start_dir`, bounded by `ceiling`
/// (or the enclosing `.git` root when `ceiling` is `None`).
pub fn discover_workspace(
    host: &Host<'_>,
    start_dir: &Path,
    ceiling: Option<&Path>,
    explicit_manifest: Option<&Path>,
) -> Result<DetectedWorkspace> {
    let canon_start = host
        .fs
        .canonicalize(start_dir)
        .unwrap_or_else(|_| start_dir.to_path_buf());
    let canon_ceiling =
        ceiling.map(|c| host.fs.canonicalize(c).unwrap_or_else(|_| c.to_path_buf()));

    if let Some(ceil) = &canon_ceiling
        && !canon_start.starts_with(ceil)
    {
        return Err(Error::operational(
            "conformance.external_path_dependency",
            format!(
                "start directory {} escapes ceiling {}",
                canon_start.display(),
                ceil.display()
            ),
        ));
    }

    if let Some(manifest) = explicit_manifest {
        return discover_from_explicit(host, &canon_start, canon_ceiling.as_deref(), manifest);
    }

    let ancestors = collect_ancestors(host, &canon_start, canon_ceiling.as_deref());

    let mut cargo_ws_root: Option<PathBuf> = None;
    let mut nearest_cargo: Option<PathBuf> = None;
    let mut js_ws_root: Option<PathBuf> = None;
    let mut nearest_package_json: Option<PathBuf> = None;
    let mut nearest_tsconfig: Option<PathBuf> = None;
    let mut xqua_js_root: Option<PathBuf> = None;
    let mut py_ws_root: Option<PathBuf> = None;
    let mut nearest_py: Option<PathBuf> = None;
    let mut xqua_py_root: Option<PathBuf> = None;
    let mut go_ws_root: Option<PathBuf> = None;
    let mut nearest_go: Option<PathBuf> = None;
    let mut xqua_go_root: Option<PathBuf> = None;

    for dir in &ancestors {
        let cargo_toml = dir.join("Cargo.toml");
        if is_file(host, &cargo_toml) {
            if nearest_cargo.is_none() {
                nearest_cargo = Some(dir.clone());
            }
            if cargo_is_workspace(host, &cargo_toml) {
                cargo_ws_root = Some(dir.clone());
            }
        }

        let pkg_json = dir.join("package.json");
        let js_lock_here = supported_js_lock(host, dir);
        if is_file(host, &pkg_json) {
            if nearest_package_json.is_none() {
                nearest_package_json = Some(dir.clone());
            }
            if js_lock_here.is_some() || package_has_workspaces(host, &pkg_json) {
                js_ws_root = Some(dir.clone());
            }
        } else if js_lock_here.is_some() || has_any_unsupported_js_lock(host, dir) {
            js_ws_root = Some(dir.clone());
        }

        let tsconfig = dir.join("tsconfig.json");
        if is_file(host, &tsconfig) && nearest_tsconfig.is_none() {
            nearest_tsconfig = Some(dir.clone());
        }

        let xqua_toml = dir.join("xqua.toml");
        if is_file(host, &xqua_toml) && xqua_toml_has_js(host, &xqua_toml) {
            xqua_js_root = Some(dir.clone());
        }
        if is_file(host, &xqua_toml) && xqua_toml_has_python(host, &xqua_toml) {
            xqua_py_root = Some(dir.clone());
        }
        if is_file(host, &xqua_toml) && xqua_toml_has_go(host, &xqua_toml) {
            xqua_go_root = Some(dir.clone());
        }

        let pyproject = dir.join("pyproject.toml");
        let uv_lock = dir.join("uv.lock");
        let pylock = dir.join("pylock.toml");
        if is_file(host, &pyproject) {
            if nearest_py.is_none() {
                nearest_py = Some(dir.clone());
            }
            if is_file(host, &uv_lock)
                || is_file(host, &pylock)
                || pyproject_has_uv_workspace(host, &pyproject)
            {
                py_ws_root = Some(dir.clone());
            }
        } else if is_file(host, &uv_lock)
            || is_file(host, &pylock)
            || has_any_unsupported_py_lock(host, dir)
        {
            py_ws_root = Some(dir.clone());
        }

        let go_mod = dir.join("go.mod");
        let go_work = dir.join("go.work");
        if is_file(host, &go_work) {
            go_ws_root = Some(dir.clone());
        }
        if is_file(host, &go_mod) {
            if nearest_go.is_none() {
                nearest_go = Some(dir.clone());
            }
        } else if has_any_unsupported_go_lock(host, dir) && nearest_go.is_none() {
            nearest_go = Some(dir.clone());
        }
    }

    let cargo_root = cargo_ws_root.or(nearest_cargo);
    let js_root = xqua_js_root
        .clone()
        .or(js_ws_root)
        .or(nearest_package_json)
        .or(nearest_tsconfig);
    let py_root = xqua_py_root.clone().or(py_ws_root).or(nearest_py);
    let go_root = xqua_go_root.clone().or(go_ws_root).or(nearest_go);

    let mut roots = Vec::new();
    if let Some(cr) = &cargo_root {
        roots.push(cr.clone());
    }
    if let Some(jr) = &js_root {
        roots.push(jr.clone());
    }
    if let Some(pr) = &py_root {
        roots.push(pr.clone());
    }
    if let Some(gr) = &go_root {
        roots.push(gr.clone());
    }
    if roots.is_empty() {
        return Err(Error::operational(
            "eco.not_workspace",
            format!(
                "no Cargo.toml, package.json, tsconfig.json, pyproject.toml, pylock.toml, uv.lock, go.mod, or go.work found from {}",
                canon_start.display()
            ),
        ));
    }
    let present = [
        cargo_root.is_some(),
        js_root.is_some(),
        py_root.is_some(),
        go_root.is_some(),
    ];
    let kind = if present.iter().filter(|flag| **flag).count() == 1 {
        match present {
            [true, false, false, false] => EcosystemKind::Rust,
            [false, true, false, false] => EcosystemKind::Js,
            [false, false, true, false] => EcosystemKind::Python,
            [false, false, false, true] => EcosystemKind::Go,
            _ => EcosystemKind::Polyglot,
        }
    } else {
        EcosystemKind::Polyglot
    };
    let root = if let (Some(cr), Some(jr), None, None) = (&cargo_root, &js_root, &py_root, &go_root)
    {
        pick_common_workspace_root(cr, jr, xqua_js_root.as_deref())
    } else {
        pick_multi_root(&roots)
    };
    let cargo_manifest = cargo_root.map(|cr| cr.join("Cargo.toml"));
    build_detected(
        host,
        kind,
        root,
        cargo_manifest,
        canon_ceiling.as_deref(),
        true,
    )
}

fn discover_from_explicit(
    host: &Host<'_>,
    start_dir: &Path,
    ceiling: Option<&Path>,
    explicit_manifest: &Path,
) -> Result<DetectedWorkspace> {
    let joined = if explicit_manifest.is_absolute() {
        explicit_manifest.to_path_buf()
    } else {
        lexical_join_norm(start_dir, explicit_manifest).ok_or_else(|| {
            Error::operational(
                "conformance.external_path_dependency",
                format!("manifest path {} escapes root", explicit_manifest.display()),
            )
        })?
    };
    let canon_manifest = host.fs.canonicalize(&joined).unwrap_or(joined);
    if let Some(ceil) = ceiling
        && !canon_manifest.starts_with(ceil)
    {
        return Err(Error::operational(
            "conformance.external_path_dependency",
            format!(
                "manifest path {} escapes ceiling {}",
                canon_manifest.display(),
                ceil.display()
            ),
        ));
    }
    if !is_file(host, &canon_manifest) {
        return Err(Error::operational(
            "eco.not_workspace",
            format!("manifest {} does not exist", canon_manifest.display()),
        ));
    }

    let file_name = canon_manifest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let parent = canon_manifest
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| start_dir.to_path_buf());

    if file_name == "Cargo.toml" {
        let cargo_lock = find_file_up(host, &parent, ceiling, "Cargo.lock");
        return Ok(DetectedWorkspace {
            kind: EcosystemKind::Rust,
            root: parent,
            cargo_manifest: Some(canon_manifest),
            cargo_lock,
            js_manifest: None,
            js_lock: None,
            unsupported_js_locks: Vec::new(),
            tsconfigs: Vec::new(),
            py_manifest: None,
            py_lock: None,
            unsupported_py_locks: Vec::new(),
            py_projects: Vec::new(),
            go_mod: None,
            go_sum: None,
            go_work: None,
            go_work_sum: None,
            unsupported_go_locks: Vec::new(),
            go_modules: Vec::new(),
        });
    }

    if file_name == "package.json" {
        return build_detected(host, EcosystemKind::Js, parent, None, ceiling, false);
    }

    if file_name == "pyproject.toml" || file_name == "pylock.toml" || file_name == "uv.lock" {
        return build_detected(host, EcosystemKind::Python, parent, None, ceiling, false);
    }

    if file_name == "go.mod" || file_name == "go.work" || file_name == "go.sum" {
        return build_detected(host, EcosystemKind::Go, parent, None, ceiling, false);
    }

    if file_name == "tsconfig.json"
        || (file_name.starts_with("tsconfig.") && file_name.ends_with(".json"))
    {
        let js_root =
            find_enclosing_js_root(host, &parent, ceiling).unwrap_or_else(|| parent.clone());
        let js_manifest = Some(js_root.join("package.json")).filter(|p| is_file(host, p));
        let js_lock = supported_js_lock(host, &js_root);
        let unsupported_js_locks = collect_unsupported_locks(host, &js_root);
        return Ok(DetectedWorkspace {
            kind: EcosystemKind::Js,
            root: js_root,
            cargo_manifest: None,
            cargo_lock: None,
            js_manifest,
            js_lock,
            unsupported_js_locks,
            tsconfigs: vec![canon_manifest],
            py_manifest: None,
            py_lock: None,
            unsupported_py_locks: Vec::new(),
            py_projects: Vec::new(),
            go_mod: None,
            go_sum: None,
            go_work: None,
            go_work_sum: None,
            unsupported_go_locks: Vec::new(),
            go_modules: Vec::new(),
        });
    }

    Err(Error::operational(
        "eco.not_workspace",
        format!(
            "unsupported manifest {} (expected Cargo.toml, package.json, tsconfig.json, pyproject.toml, pylock.toml, uv.lock, go.mod, or go.work)",
            canon_manifest.display()
        ),
    ))
}

fn build_detected(
    host: &Host<'_>,
    mut kind: EcosystemKind,
    root: PathBuf,
    cargo_manifest: Option<PathBuf>,
    ceiling: Option<&Path>,
    upgrade_py: bool,
) -> Result<DetectedWorkspace> {
    let cargo_lock = if cargo_manifest.is_some() {
        let lock = root.join("Cargo.lock");
        is_file(host, &lock).then_some(lock)
    } else {
        None
    };

    let scan_js = matches!(kind, EcosystemKind::Js | EcosystemKind::Polyglot);
    let (js_manifest, js_lock, unsupported_js_locks, tsconfigs) = if scan_js {
        (
            Some(root.join("package.json")).filter(|p| is_file(host, p)),
            supported_js_lock(host, &root),
            collect_unsupported_locks(host, &root),
            discover_tsconfigs(host, &root, ceiling)?,
        )
    } else {
        (None, None, Vec::new(), Vec::new())
    };

    let scan_py = upgrade_py || matches!(kind, EcosystemKind::Python | EcosystemKind::Polyglot);
    let py = if scan_py {
        discover_py(host, &root, ceiling)?
    } else {
        PyFound::default()
    };
    let scan_go = upgrade_py || matches!(kind, EcosystemKind::Go | EcosystemKind::Polyglot);
    let go = if scan_go {
        discover_go(host, &root, ceiling)?
    } else {
        GoFound::default()
    };
    if upgrade_py
        && matches!(
            kind,
            EcosystemKind::Rust | EcosystemKind::Js | EcosystemKind::Go
        )
        && py.present()
    {
        kind = EcosystemKind::Polyglot;
    }
    if upgrade_py
        && !matches!(kind, EcosystemKind::Go)
        && go.present()
        && !matches!(kind, EcosystemKind::Polyglot)
    {
        kind = EcosystemKind::Polyglot;
    }
    if upgrade_py && matches!(kind, EcosystemKind::Go) && py.present() {
        kind = EcosystemKind::Polyglot;
    }

    Ok(DetectedWorkspace {
        kind,
        root,
        cargo_manifest,
        cargo_lock,
        js_manifest,
        js_lock,
        unsupported_js_locks,
        tsconfigs,
        py_manifest: py.manifest,
        py_lock: py.lock,
        unsupported_py_locks: py.unsupported,
        py_projects: py.projects,
        go_mod: go.manifest,
        go_sum: go.sum,
        go_work: go.work,
        go_work_sum: go.work_sum,
        unsupported_go_locks: go.unsupported,
        go_modules: go.modules,
    })
}

#[derive(Default)]
struct GoFound {
    manifest: Option<PathBuf>,
    sum: Option<PathBuf>,
    work: Option<PathBuf>,
    work_sum: Option<PathBuf>,
    unsupported: Vec<PathBuf>,
    modules: Vec<PathBuf>,
}

impl GoFound {
    fn present(&self) -> bool {
        self.manifest.is_some() || self.work.is_some() || !self.modules.is_empty()
    }
}

#[derive(Default)]
struct PyFound {
    manifest: Option<PathBuf>,
    lock: Option<PathBuf>,
    unsupported: Vec<PathBuf>,
    projects: Vec<PathBuf>,
}

impl PyFound {
    fn present(&self) -> bool {
        self.manifest.is_some() || self.lock.is_some() || !self.projects.is_empty()
    }
}

fn collect_ancestors(host: &Host<'_>, start: &Path, ceiling: Option<&Path>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut cur = Some(start.to_path_buf());
    while let Some(dir) = cur {
        out.push(dir.clone());
        if ceiling.is_some_and(|ceil| dir == ceil) {
            break;
        }
        if ceiling.is_none() && host.fs.metadata(&dir.join(".git")).is_ok() {
            break;
        }
        cur = dir.parent().map(Path::to_path_buf);
    }
    out
}

fn pick_common_workspace_root(
    cargo_root: &Path,
    js_root: &Path,
    xqua_js_root: Option<&Path>,
) -> PathBuf {
    if let Some(xr) = xqua_js_root
        && cargo_root == xr
    {
        return xr.to_path_buf();
    }
    if js_root.starts_with(cargo_root) {
        cargo_root.to_path_buf()
    } else if cargo_root.starts_with(js_root) {
        js_root.to_path_buf()
    } else {
        cargo_root.to_path_buf()
    }
}

fn find_file_up(
    host: &Host<'_>,
    start: &Path,
    ceiling: Option<&Path>,
    name: &str,
) -> Option<PathBuf> {
    for dir in collect_ancestors(host, start, ceiling) {
        let cand = dir.join(name);
        if is_file(host, &cand) {
            return Some(cand);
        }
    }
    None
}

fn find_enclosing_js_root(
    host: &Host<'_>,
    start: &Path,
    ceiling: Option<&Path>,
) -> Option<PathBuf> {
    let mut first_pkg = None;
    for dir in collect_ancestors(host, start, ceiling) {
        let pkg = dir.join("package.json");
        let lock = supported_js_lock(host, &dir);
        if is_file(host, &pkg) {
            if first_pkg.is_none() {
                first_pkg = Some(dir.clone());
            }
            if lock.is_some() || package_has_workspaces(host, &pkg) {
                return Some(dir);
            }
        }
    }
    first_pkg
}

fn discover_tsconfigs(
    host: &Host<'_>,
    root: &Path,
    ceiling: Option<&Path>,
) -> Result<Vec<PathBuf>> {
    let mut found = BTreeSet::new();
    let xqua_toml = root.join("xqua.toml");
    if is_file(host, &xqua_toml) {
        for rel in xqua_toml_js_projects(host, &xqua_toml) {
            let joined = lexical_join_norm(root, Path::new(&rel)).ok_or_else(|| {
                Error::operational(
                    "conformance.external_path_dependency",
                    format!("xqua.toml [js].projects entry {rel:?} escapes root"),
                )
            })?;
            let cand = if joined.extension().is_some_and(|e| e == "json") {
                joined
            } else {
                joined.join("tsconfig.json")
            };
            let canon = host.fs.canonicalize(&cand).unwrap_or(cand);
            if let Some(ceil) = ceiling
                && !canon.starts_with(ceil)
            {
                return Err(Error::operational(
                    "conformance.external_path_dependency",
                    format!(
                        "xqua.toml [js].projects path {} escapes ceiling {}",
                        canon.display(),
                        ceil.display()
                    ),
                ));
            }
            if is_file(host, &canon) {
                found.insert(canon);
            }
        }
    }

    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > 32 {
            continue;
        }
        let Ok(mut entries) = host.fs.read_dir(&dir) else {
            continue;
        };
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            let child = dir.join(&entry.name);
            if entry.is_dir {
                if IGNORED_SCAN_DIRS.contains(&entry.name.as_str()) {
                    continue;
                }
                if host.fs.is_symlink(&child).unwrap_or(false) {
                    continue;
                }
                stack.push((child, depth + 1));
            } else if entry.name == "tsconfig.json" {
                found.insert(child);
            }
        }
    }

    Ok(found.into_iter().collect())
}

/// `package-lock.json` first, then `pnpm-lock.yaml`.
fn supported_js_lock(host: &Host<'_>, dir: &Path) -> Option<PathBuf> {
    let npm = dir.join("package-lock.json");
    if is_file(host, &npm) {
        return Some(npm);
    }
    let pnpm = dir.join("pnpm-lock.yaml");
    if is_file(host, &pnpm) {
        return Some(pnpm);
    }
    None
}

fn collect_unsupported_locks(host: &Host<'_>, dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for name in UNSUPPORTED_JS_LOCKS {
        let p = dir.join(name);
        if is_file(host, &p) {
            out.push(p);
        }
    }
    out
}

fn has_any_unsupported_js_lock(host: &Host<'_>, dir: &Path) -> bool {
    UNSUPPORTED_JS_LOCKS
        .iter()
        .any(|name| is_file(host, &dir.join(name)))
}

fn is_file(host: &Host<'_>, path: &Path) -> bool {
    host.fs.metadata(path).is_ok_and(|m| !m.is_dir)
}

fn cargo_is_workspace(host: &Host<'_>, path: &Path) -> bool {
    let Ok(bytes) = host.fs.read(path) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return false;
    };
    let Ok(doc) = text.parse::<DocumentMut>() else {
        return false;
    };
    doc.get("workspace").and_then(Item::as_table).is_some()
}

fn package_has_workspaces(host: &Host<'_>, path: &Path) -> bool {
    let Ok(bytes) = host.fs.read(path) else {
        return false;
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return false;
    };
    val.get("workspaces").is_some()
}

fn xqua_toml_has_js(host: &Host<'_>, path: &Path) -> bool {
    let Ok(bytes) = host.fs.read(path) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return false;
    };
    let Ok(doc) = text.parse::<DocumentMut>() else {
        return false;
    };
    doc.get("js").and_then(Item::as_table).is_some()
}

fn xqua_toml_js_projects(host: &Host<'_>, path: &Path) -> Vec<String> {
    let Ok(bytes) = host.fs.read(path) else {
        return Vec::new();
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Vec::new();
    };
    let Ok(doc) = text.parse::<DocumentMut>() else {
        return Vec::new();
    };
    let Some(arr) = doc
        .get("js")
        .and_then(Item::as_table)
        .and_then(|t| t.get("projects"))
        .and_then(Item::as_array)
    else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect()
}

fn pick_multi_root(paths: &[PathBuf]) -> PathBuf {
    for path in paths {
        if paths.iter().all(|other| other.starts_with(path)) {
            return path.clone();
        }
    }
    paths[0].clone()
}

fn xqua_toml_has_python(host: &Host<'_>, path: &Path) -> bool {
    let Ok(bytes) = host.fs.read(path) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return false;
    };
    let Ok(doc) = text.parse::<DocumentMut>() else {
        return false;
    };
    doc.get("python").and_then(Item::as_table).is_some()
}

fn xqua_toml_py_projects(host: &Host<'_>, path: &Path) -> Vec<String> {
    let Ok(bytes) = host.fs.read(path) else {
        return Vec::new();
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Vec::new();
    };
    let Ok(doc) = text.parse::<DocumentMut>() else {
        return Vec::new();
    };
    let Some(arr) = doc
        .get("python")
        .and_then(Item::as_table)
        .and_then(|t| t.get("projects"))
        .and_then(Item::as_array)
    else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect()
}

fn pyproject_has_uv_workspace(host: &Host<'_>, path: &Path) -> bool {
    let Ok(bytes) = host.fs.read(path) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return false;
    };
    let Ok(doc) = text.parse::<DocumentMut>() else {
        return false;
    };
    doc.get("tool")
        .and_then(Item::as_table)
        .and_then(|tool| tool.get("uv"))
        .and_then(Item::as_table)
        .and_then(|uv| uv.get("workspace"))
        .and_then(Item::as_table)
        .is_some()
}

fn has_any_unsupported_py_lock(host: &Host<'_>, dir: &Path) -> bool {
    UNSUPPORTED_PY_LOCKS
        .iter()
        .any(|name| is_file(host, &dir.join(name)))
}

fn discover_py(host: &Host<'_>, root: &Path, ceiling: Option<&Path>) -> Result<PyFound> {
    let mut projects = BTreeSet::new();
    let xqua_toml = root.join("xqua.toml");
    if is_file(host, &xqua_toml) {
        for rel in xqua_toml_py_projects(host, &xqua_toml) {
            let joined = lexical_join_norm(root, Path::new(&rel)).ok_or_else(|| {
                Error::operational(
                    "conformance.external_path_dependency",
                    format!("xqua.toml [python].projects entry {rel:?} escapes root"),
                )
            })?;
            let cand = if joined
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "pyproject.toml")
            {
                joined
            } else {
                joined.join("pyproject.toml")
            };
            let canon = host.fs.canonicalize(&cand).unwrap_or(cand);
            if let Some(ceil) = ceiling
                && !canon.starts_with(ceil)
            {
                return Err(Error::operational(
                    "conformance.external_path_dependency",
                    format!(
                        "xqua.toml [python].projects path {} escapes ceiling {}",
                        canon.display(),
                        ceil.display()
                    ),
                ));
            }
            if is_file(host, &canon) {
                projects.insert(canon);
            }
        }
    }

    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > 32 {
            continue;
        }
        let Ok(mut entries) = host.fs.read_dir(&dir) else {
            continue;
        };
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            let child = dir.join(&entry.name);
            if entry.is_dir {
                if IGNORED_SCAN_DIRS.contains(&entry.name.as_str()) {
                    continue;
                }
                if host.fs.is_symlink(&child).unwrap_or(false) {
                    continue;
                }
                stack.push((child, depth + 1));
            } else if entry.name == "pyproject.toml" {
                projects.insert(child);
            }
        }
    }

    let root_py = root.join("pyproject.toml");
    let manifest = if is_file(host, &root_py) {
        Some(root_py)
    } else {
        projects.iter().next().cloned()
    };
    let lock_dir = manifest.as_ref().and_then(|p| p.parent()).unwrap_or(root);
    let uv_lock = lock_dir.join("uv.lock");
    let pylock = lock_dir.join("pylock.toml");
    let root_uv = root.join("uv.lock");
    let root_pylock = root.join("pylock.toml");
    let lock = [root_uv, root_pylock, uv_lock, pylock]
        .into_iter()
        .find(|p| is_file(host, p));
    let mut unsupported = Vec::new();
    for dir in [root, lock_dir] {
        for name in UNSUPPORTED_PY_LOCKS {
            let path = dir.join(name);
            if is_file(host, &path) && !unsupported.contains(&path) {
                unsupported.push(path);
            }
        }
    }
    Ok(PyFound {
        manifest,
        lock,
        unsupported,
        projects: projects.into_iter().collect(),
    })
}

fn xqua_toml_has_go(host: &Host<'_>, path: &Path) -> bool {
    let Ok(bytes) = host.fs.read(path) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return false;
    };
    let Ok(doc) = text.parse::<DocumentMut>() else {
        return false;
    };
    doc.get("go").and_then(Item::as_table).is_some()
}

fn has_any_unsupported_go_lock(host: &Host<'_>, dir: &Path) -> bool {
    UNSUPPORTED_GO_LOCKS
        .iter()
        .any(|name| is_file(host, &dir.join(name)))
        || is_file(host, &dir.join("vendor/vendor.json"))
}

fn discover_go(host: &Host<'_>, root: &Path, ceiling: Option<&Path>) -> Result<GoFound> {
    let mut modules = BTreeSet::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > 32 {
            continue;
        }
        let Ok(mut entries) = host.fs.read_dir(&dir) else {
            continue;
        };
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            let child = dir.join(&entry.name);
            if entry.is_dir {
                if IGNORED_SCAN_DIRS.contains(&entry.name.as_str()) {
                    continue;
                }
                if host.fs.is_symlink(&child).unwrap_or(false) {
                    continue;
                }
                stack.push((child, depth + 1));
            } else if entry.name == "go.mod" {
                let canon = host.fs.canonicalize(&child).unwrap_or(child);
                if let Some(ceil) = ceiling
                    && !canon.starts_with(ceil)
                {
                    return Err(Error::operational(
                        "conformance.external_path_dependency",
                        format!(
                            "go.mod {} escapes ceiling {}",
                            canon.display(),
                            ceil.display()
                        ),
                    ));
                }
                modules.insert(canon);
            }
        }
    }
    let root_mod = root.join("go.mod");
    let manifest = if is_file(host, &root_mod) {
        Some(root_mod)
    } else {
        modules.iter().next().cloned()
    };
    let work = Some(root.join("go.work")).filter(|p| is_file(host, p));
    let sum_dir = manifest.as_ref().and_then(|p| p.parent()).unwrap_or(root);
    let sum = [root.join("go.sum"), sum_dir.join("go.sum")]
        .into_iter()
        .find(|p| is_file(host, p));
    let work_sum = Some(root.join("go.work.sum")).filter(|p| is_file(host, p));
    let mut unsupported = Vec::new();
    for name in UNSUPPORTED_GO_LOCKS {
        let path = root.join(name);
        if is_file(host, &path) {
            unsupported.push(path);
        }
    }
    let vendor_json = root.join("vendor/vendor.json");
    if is_file(host, &vendor_json) {
        unsupported.push(vendor_json);
    }
    Ok(GoFound {
        manifest,
        sum,
        work,
        work_sum,
        unsupported,
        modules: modules.into_iter().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_discover_polyglot_and_explicit_tsconfig_and_unsupported_lock() {
        let dir = xqua_test_support::scratch("eco-js-detect");
        let repo = dir.join("repo");
        std::fs::create_dir_all(repo.join(".git")).expect("git");
        std::fs::create_dir_all(repo.join("examples/starter")).expect("starter");
        std::fs::create_dir_all(repo.join("node_modules/ignored")).expect("nm");
        std::fs::write(repo.join("Cargo.toml"), "[workspace]\nmembers=[]\n").expect("cargo");
        std::fs::write(
            repo.join("xqua.toml"),
            "[js]\nprojects = [\"examples/starter/tsconfig.json\"]\n",
        )
        .expect("xqua");
        std::fs::write(repo.join("examples/starter/tsconfig.json"), "{}").expect("ts");
        std::fs::write(repo.join("node_modules/ignored/tsconfig.json"), "{}").expect("nm ts");

        let host = Host::real();
        let detected = discover_workspace(&host, &repo, Some(&repo), None).expect("detect");
        assert_eq!(detected.kind, EcosystemKind::Polyglot);
        assert_eq!(
            detected.tsconfigs,
            vec![repo.join("examples/starter/tsconfig.json")]
        );

        // Explicit tsconfig manifest selects Js.
        let explicit = discover_workspace(
            &host,
            &repo,
            Some(&repo),
            Some(Path::new("examples/starter/tsconfig.json")),
        )
        .expect("explicit");
        assert_eq!(explicit.kind, EcosystemKind::Js);

        // Unsupported lockfile without a supported JS lock fails closed.
        let yarn_dir = dir.join("yarn-ws");
        std::fs::create_dir_all(&yarn_dir).expect("yarn");
        std::fs::write(yarn_dir.join("package.json"), "{}").expect("pkg");
        std::fs::write(yarn_dir.join("yarn.lock"), "# yarn\n").expect("yarn lock");
        let yarn =
            discover_workspace(&host, &yarn_dir, Some(&yarn_dir), None).expect("detect yarn");
        assert_eq!(
            check_js_lock_supported(&yarn)
                .expect_err("unsupported")
                .code,
            "js.lockfile_unsupported"
        );
    }

    #[test]
    fn test_discover_pnpm_lock_and_prefer_package_lock() {
        let dir = xqua_test_support::scratch("eco-js-detect-pnpm");
        let pnpm_dir = dir.join("pnpm-ws");
        std::fs::create_dir_all(&pnpm_dir).expect("pnpm");
        std::fs::write(pnpm_dir.join("package.json"), "{}").expect("pkg");
        std::fs::write(pnpm_dir.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").expect("pnpm");
        let host = Host::real();
        let pnpm =
            discover_workspace(&host, &pnpm_dir, Some(&pnpm_dir), None).expect("detect pnpm");
        assert_eq!(pnpm.js_lock_kind(), Some(JsLockKind::PnpmLock));
        assert_eq!(pnpm.js_lock, Some(pnpm_dir.join("pnpm-lock.yaml")));
        assert!(pnpm.unsupported_js_locks.is_empty());
        assert!(check_js_lock_supported(&pnpm).is_ok());

        std::fs::write(pnpm_dir.join("package-lock.json"), "{}\n").expect("npm");
        let both =
            discover_workspace(&host, &pnpm_dir, Some(&pnpm_dir), None).expect("detect both");
        assert_eq!(both.js_lock_kind(), Some(JsLockKind::NpmLock));
        assert_eq!(both.js_lock, Some(pnpm_dir.join("package-lock.json")));
        assert!(
            both.unsupported_js_locks
                .iter()
                .all(|p| p.file_name().and_then(|s| s.to_str()) != Some("pnpm-lock.yaml"))
        );
    }

    #[test]
    fn test_discover_respects_ceiling() {
        let dir = xqua_test_support::scratch("eco-js-detect-ceil");
        let outer = dir.join("outer");
        let inner = outer.join("inner");
        std::fs::create_dir_all(&inner).expect("inner");
        std::fs::write(outer.join("package.json"), "{}").expect("outer pkg");

        let host = Host::real();
        let err = discover_workspace(&host, &inner, Some(&inner), None).expect_err("ceiling");
        assert_eq!(err.code, "eco.not_workspace");
    }

    #[test]
    fn test_discover_python_and_unsupported_lock() {
        let dir = xqua_test_support::scratch("eco-js-detect-py");
        let repo = dir.join("py");
        std::fs::create_dir_all(repo.join(".venv/lib")).expect("venv");
        std::fs::write(
            repo.join(".venv/lib/pyproject.toml"),
            "[project]\nname='nope'\n",
        )
        .expect("venv py");
        std::fs::write(
            repo.join("pyproject.toml"),
            "[project]\nname = \"api\"\nversion = \"0.1.0\"\n",
        )
        .expect("pyproject");
        std::fs::write(repo.join("uv.lock"), "version = 1\n").expect("uv");
        let host = Host::real();
        let detected = discover_workspace(&host, &repo, Some(&repo), None).expect("py");
        assert_eq!(detected.kind, EcosystemKind::Python);
        assert_eq!(detected.py_manifest, Some(repo.join("pyproject.toml")));
        assert_eq!(detected.py_lock, Some(repo.join("uv.lock")));
        assert_eq!(detected.py_projects, vec![repo.join("pyproject.toml")]);
        assert!(check_py_lock_supported(&detected).is_ok());

        let poetry = dir.join("poetry");
        std::fs::create_dir_all(&poetry).expect("poetry");
        std::fs::write(poetry.join("pyproject.toml"), "[project]\nname='p'\n").expect("p");
        std::fs::write(poetry.join("poetry.lock"), "# poetry\n").expect("lock");
        let found = discover_workspace(&host, &poetry, Some(&poetry), None).expect("poetry");
        assert_eq!(
            check_py_lock_supported(&found).expect_err("poetry").code,
            "pypi.lockfile_unsupported"
        );
    }

    #[test]
    fn test_discover_go_and_unsupported_lock() {
        let dir = xqua_test_support::scratch("eco-js-detect-go");
        let repo = dir.join("go");
        std::fs::create_dir_all(repo.join("vendor")).expect("vendor");
        std::fs::write(repo.join("go.mod"), "module example.com/foo\n\ngo 1.22\n").expect("mod");
        std::fs::write(repo.join("go.sum"), "example.com/bar v1.2.3 h1:abc\n").expect("sum");
        std::fs::write(repo.join("vendor/vendor.json"), "{}\n").expect("vendor json");
        let host = Host::real();
        let detected = discover_workspace(&host, &repo, Some(&repo), None).expect("go");
        assert_eq!(detected.kind, EcosystemKind::Go);
        assert_eq!(detected.go_mod, Some(repo.join("go.mod")));
        assert_eq!(detected.go_sum, Some(repo.join("go.sum")));
        assert!(check_go_lock_supported(&detected).is_ok());

        let legacy = dir.join("dep");
        std::fs::create_dir_all(&legacy).expect("dep");
        std::fs::write(legacy.join("Gopkg.lock"), "# dep\n").expect("lock");
        let found = discover_workspace(&host, &legacy, Some(&legacy), None).expect("dep");
        assert_eq!(found.kind, EcosystemKind::Go);
        assert_eq!(
            check_go_lock_supported(&found).expect_err("dep").code,
            "go.lockfile_unsupported"
        );
    }
}
