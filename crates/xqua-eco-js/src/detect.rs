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
    ".xqua",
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
/// `package-lock.json`, `pnpm-lock.yaml`, text `bun.lock`, `yarn.lock` (v1),
/// and `deno.lock` (v4/v5) are supported.
/// Precedence: `package-lock.json` > `pnpm-lock.yaml` > `bun.lock` > `yarn.lock` > `deno.lock`.
/// Binary `bun.lockb` stays unsupported.
const UNSUPPORTED_JS_LOCKS: &[&str] = &["bun.lockb"];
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
/// [`JsLockKind::NpmLock`] is preferred when `package-lock.json` is present.
/// Otherwise [`JsLockKind::PnpmLock`] wins over [`JsLockKind::BunLock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsLockKind {
    /// `package-lock.json` lockfileVersion 2 or 3.
    NpmLock,
    /// `pnpm-lock.yaml` lockfileVersion `'6.0'`, `'6.1'`, or `'9.0'`.
    PnpmLock,
    /// Text `bun.lock` lockfileVersion 1. Binary `bun.lockb` is unsupported.
    BunLock,
    /// Yarn Classic `yarn.lock` v1.
    YarnLock,
    /// Deno `deno.lock` v4 or v5 (npm packages only).
    DenoLock,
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

impl EcosystemFilter {
    /// Parse `--eco` values advertised by `--help`, including `auto`.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "rust" => Some(Self::Rust),
            "js" => Some(Self::Js),
            "python" => Some(Self::Python),
            "go" => Some(Self::Go),
            "all" => Some(Self::All),
            _ => None,
        }
    }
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
    /// Python is part of the workspace, not only recorded. A nested
    /// `pyproject.toml` can be test data, so it counts only from inside its
    /// directory, with a `[python]` table in the root `xqua.toml`, or with a
    /// `[[toolchain.python]]` pin in `xqua.lock`, without which no Python
    /// command runs.
    pub auto_py: bool,
    /// The same for Go: `go.mod`, `[go]`, and `[[toolchain.go]]`.
    pub auto_go: bool,
}

impl DetectedWorkspace {
    /// Which supported JS lockfile [`DetectedWorkspace::js_lock`] points at.
    ///
    /// `None` when the workspace has no supported JS lockfile. `package-lock.json`
    /// is chosen over `pnpm-lock.yaml`, which is chosen over `bun.lock`.
    pub fn js_lock_kind(&self) -> Option<JsLockKind> {
        let name = self.js_lock.as_ref()?.file_name()?.to_str()?;
        match name {
            "package-lock.json" => Some(JsLockKind::NpmLock),
            "pnpm-lock.yaml" => Some(JsLockKind::PnpmLock),
            "bun.lock" => Some(JsLockKind::BunLock),
            "yarn.lock" => Some(JsLockKind::YarnLock),
            "deno.lock" => Some(JsLockKind::DenoLock),
            _ => None,
        }
    }
}

/// Fail closed with `js.lockfile_unsupported` when an unsupported JS lockfile is
/// present without `package-lock.json`, `pnpm-lock.yaml`, or `bun.lock`.
pub fn check_js_lock_supported(detected: &DetectedWorkspace) -> Result<()> {
    if detected.js_lock.is_none() && !detected.unsupported_js_locks.is_empty() {
        let names: Vec<String> = detected
            .unsupported_js_locks
            .iter()
            .filter_map(|p| p.file_name().and_then(|s| s.to_str()).map(str::to_string))
            .collect();
        let hint = if names.iter().any(|n| n == "bun.lockb") {
            "; run `bun install --save-text-lockfile` to generate text bun.lock"
        } else {
            ""
        };
        return Err(Error::operational(
            "js.lockfile_unsupported",
            format!(
                "unsupported JS lockfile(s) without package-lock.json, pnpm-lock.yaml, bun.lock, yarn.lock, or deno.lock: {}{hint}",
                names.join(", ")
            ),
        ));
    }
    Ok(())
}

/// Fail closed with `pypi.lockfile_unsupported` when an unsupported Python lockfile
/// is present without `uv.lock` or `pylock.toml`.
pub fn check_py_lock_supported(detected: &DetectedWorkspace) -> Result<()> {
    if detected.auto_py && detected.py_lock.is_none() && !detected.unsupported_py_locks.is_empty() {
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

    let mut cargo_root = cargo_ws_root.or(nearest_cargo);
    let js_root = xqua_js_root
        .clone()
        .or(js_ws_root)
        .or(nearest_package_json)
        .or(nearest_tsconfig);
    let mut py_root = xqua_py_root.clone().or(py_ws_root).or(nearest_py);
    let mut go_root = xqua_go_root.clone().or(go_ws_root).or(nearest_go);
    // A plain nested package.json (no lock, no tsconfig, no `[js]` table)
    // is still recorded later by `discover_js`, but it does not change the
    // workspace kind. Auto build/fmt would otherwise run the JS engine and
    // fail closed because there is no lock to materialize.
    let js_counts = js_root.as_ref().is_some_and(|jr| {
        xqua_js_root.as_ref() == Some(jr)
            || supported_js_lock(host, jr).is_some()
            || is_file(host, &jr.join("tsconfig.json"))
            || has_any_unsupported_js_lock(host, jr)
            || (cargo_root.is_none() && py_root.is_none() && go_root.is_none())
    });
    // A JS tree nested under Rust, Python, or Go is its own workspace when
    // the caller is inside it (`xqua/website`). The parent ecosystem stays
    // out of auto detection so `lock --check` reads `package-lock.json`.
    let nested_js = js_root.as_ref().is_some_and(|jr| {
        let under = |parent: &Option<PathBuf>| {
            parent
                .as_ref()
                .is_some_and(|pr| jr.starts_with(pr) && jr != pr)
        };
        under(&cargo_root) || under(&py_root) || under(&go_root)
    });
    if nested_js
        && js_root
            .as_ref()
            .is_some_and(|jr| canon_start.starts_with(jr))
    {
        cargo_root = None;
        py_root = None;
        go_root = None;
    }

    let mut roots = Vec::new();
    if let Some(cr) = &cargo_root {
        roots.push(cr.clone());
    }
    if js_counts && let Some(jr) = &js_root {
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
        js_counts,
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
    let root = if js_counts
        && let (Some(cr), Some(jr), None, None) = (&cargo_root, &js_root, &py_root, &go_root)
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
        js_root.as_deref(),
        (py_root.is_some(), go_root.is_some()),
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
            auto_py: false,
            auto_go: false,
        });
    }

    if file_name == "package.json" {
        return build_detected(
            host,
            EcosystemKind::Js,
            parent,
            None,
            ceiling,
            false,
            None,
            (false, false),
        );
    }

    if file_name == "pyproject.toml" || file_name == "pylock.toml" || file_name == "uv.lock" {
        return build_detected(
            host,
            EcosystemKind::Python,
            parent,
            None,
            ceiling,
            false,
            None,
            (true, false),
        );
    }

    if file_name == "go.mod" || file_name == "go.work" || file_name == "go.sum" {
        return build_detected(
            host,
            EcosystemKind::Go,
            parent,
            None,
            ceiling,
            false,
            None,
            (false, true),
        );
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
            auto_py: false,
            auto_go: false,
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

/// `here` tells whether a Python and a Go project start at or above the
/// directory of the command.
#[allow(clippy::too_many_arguments)]
fn build_detected(
    host: &Host<'_>,
    mut kind: EcosystemKind,
    root: PathBuf,
    cargo_manifest: Option<PathBuf>,
    ceiling: Option<&Path>,
    upgrade_py: bool,
    preferred_js: Option<&Path>,
    here: (bool, bool),
) -> Result<DetectedWorkspace> {
    let cargo_lock = if cargo_manifest.is_some() {
        let lock = root.join("Cargo.lock");
        is_file(host, &lock).then_some(lock)
    } else {
        None
    };

    let entered_js = matches!(kind, EcosystemKind::Js | EcosystemKind::Polyglot);
    let scan_js = upgrade_py || entered_js;
    let js = if scan_js {
        discover_js(host, &root, ceiling, preferred_js)?
    } else {
        JsFound::default()
    };
    // An unlocked nested package.json is recorded, but it must not flip a
    // Rust/Python/Go workspace to Polyglot: auto build, test, and fmt would
    // then run the JS engine and fail closed on the missing lock. A supported
    // lock or an unsupported lockfile at this workspace root does flip it, so
    // root `bun.lockb` / `yarn.lock` fail as `js.lockfile_unsupported` instead
    // of a Cargo manifest error. A lock that lives only in a nested tree
    // (`website/package-lock.json`) stays recorded for `--eco js` and does
    // not change auto kind, so Rust CI `lock --check`, `check`, and
    // `fetch --offline` stay on Cargo.
    let js_at_this_root = js
        .lock
        .as_ref()
        .is_some_and(|path| path.parent() == Some(root.as_path()))
        || js
            .unsupported
            .iter()
            .any(|path| path.parent() == Some(root.as_path()));
    if upgrade_py && !entered_js && js_at_this_root {
        kind = EcosystemKind::Polyglot;
    }
    let tsconfigs = if entered_js || js.present() {
        discover_tsconfigs(host, &root, ceiling)?
    } else {
        Vec::new()
    };
    let js_manifest = js.manifest;
    let js_lock = js.lock;
    let unsupported_js_locks = js.unsupported;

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
    let xqua_toml = root.join("xqua.toml");
    let auto_py = here.0
        || (py.present()
            && (xqua_toml_has_python(host, &xqua_toml) || toolchain_pinned(host, &root, "python")));
    let auto_go = here.1
        || (go.present()
            && (xqua_toml_has_go(host, &xqua_toml) || toolchain_pinned(host, &root, "go")));
    if upgrade_py
        && ((auto_py && py.present() && kind != EcosystemKind::Python)
            || (auto_go && go.present() && kind != EcosystemKind::Go))
    {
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
        auto_py,
        auto_go,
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

/// `package-lock.json` > `pnpm-lock.yaml` > text `bun.lock` > `yarn.lock` > `deno.lock`.
fn supported_js_lock(host: &Host<'_>, dir: &Path) -> Option<PathBuf> {
    for name in [
        "package-lock.json",
        "pnpm-lock.yaml",
        "bun.lock",
        "yarn.lock",
        "deno.lock",
    ] {
        let candidate = dir.join(name);
        if is_file(host, &candidate) {
            return Some(candidate);
        }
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

#[derive(Default)]
struct JsFound {
    manifest: Option<PathBuf>,
    lock: Option<PathBuf>,
    unsupported: Vec<PathBuf>,
}

impl JsFound {
    fn present(&self) -> bool {
        self.manifest.is_some() || self.lock.is_some() || !self.unsupported.is_empty()
    }
}

/// Nested `package.json` scan. Plain JS (no `tsconfig.json`) is a JS project.
/// `[js].projects` entries resolve to `package.json` even when they name a
/// directory or a tsconfig path. `.git`, `.xqua`, `node_modules`, and `target`
/// are not descended into.
fn discover_js(
    host: &Host<'_>,
    root: &Path,
    ceiling: Option<&Path>,
    preferred: Option<&Path>,
) -> Result<JsFound> {
    let mut projects = BTreeSet::new();
    let mut unsupported_set = BTreeSet::new();
    let xqua_toml = root.join("xqua.toml");
    if is_file(host, &xqua_toml) {
        for rel in xqua_toml_js_projects(host, &xqua_toml) {
            let joined = lexical_join_norm(root, Path::new(&rel)).ok_or_else(|| {
                Error::operational(
                    "conformance.external_path_dependency",
                    format!("xqua.toml [js].projects entry {rel:?} escapes root"),
                )
            })?;
            let cand = js_project_manifest_candidate(&joined);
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
            } else if entry.name == "package.json" {
                projects.insert(child);
            } else if UNSUPPORTED_JS_LOCKS.contains(&entry.name.as_str()) {
                unsupported_set.insert(child);
            }
        }
    }

    let manifest = select_js_manifest(host, root, preferred, &projects);
    let lock_dir = manifest.as_ref().and_then(|p| p.parent()).unwrap_or(root);
    let lock = supported_js_lock(host, root).or_else(|| supported_js_lock(host, lock_dir));
    for dir in [root, lock_dir] {
        for name in UNSUPPORTED_JS_LOCKS {
            let path = dir.join(name);
            if is_file(host, &path) {
                unsupported_set.insert(path);
            }
        }
    }
    Ok(JsFound {
        manifest,
        lock,
        unsupported: unsupported_set.into_iter().collect(),
    })
}

fn js_project_manifest_candidate(joined: &Path) -> PathBuf {
    match joined.file_name().and_then(|name| name.to_str()) {
        Some("package.json") => joined.to_path_buf(),
        Some(name) if name.ends_with(".json") => joined
            .parent()
            .map(|parent| parent.join("package.json"))
            .unwrap_or_else(|| joined.to_path_buf()),
        _ => joined.join("package.json"),
    }
}

fn select_js_manifest(
    host: &Host<'_>,
    root: &Path,
    preferred: Option<&Path>,
    projects: &BTreeSet<PathBuf>,
) -> Option<PathBuf> {
    let root_pkg = root.join("package.json");
    if is_file(host, &root_pkg) {
        return Some(root_pkg);
    }
    if let Some(pref) = preferred {
        let pref_pkg = pref.join("package.json");
        if pref.starts_with(root) && is_file(host, &pref_pkg) {
            return Some(pref_pkg);
        }
    }
    projects
        .iter()
        .find(|path| {
            path.parent()
                .is_some_and(|dir| supported_js_lock(host, dir).is_some())
        })
        .cloned()
        .or_else(|| projects.iter().next().cloned())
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

/// Whether `xqua.lock` in `root` pins a tool of the ecosystem `eco`.
fn toolchain_pinned(host: &Host<'_>, root: &Path, eco: &str) -> bool {
    host.fs
        .read(&root.join("xqua.lock"))
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|text| text.parse::<DocumentMut>().ok())
        .is_some_and(|doc| {
            doc.get("toolchain")
                .and_then(Item::as_table)
                .is_some_and(|tools| tools.contains_key(eco))
        })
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

        // yarn.lock and deno.lock are supported lockfiles.
        let yarn_dir = dir.join("yarn-ws");
        std::fs::create_dir_all(&yarn_dir).expect("yarn");
        std::fs::write(yarn_dir.join("package.json"), "{}").expect("pkg");
        std::fs::write(yarn_dir.join("yarn.lock"), "# yarn lockfile v1\n").expect("yarn lock");
        let yarn =
            discover_workspace(&host, &yarn_dir, Some(&yarn_dir), None).expect("detect yarn");
        assert_eq!(yarn.js_lock_kind(), Some(JsLockKind::YarnLock));
        assert!(yarn.unsupported_js_locks.is_empty());
        assert!(check_js_lock_supported(&yarn).is_ok());

        let deno_dir = dir.join("deno-ws");
        std::fs::create_dir_all(&deno_dir).expect("deno");
        std::fs::write(deno_dir.join("package.json"), "{}").expect("pkg");
        std::fs::write(deno_dir.join("deno.lock"), "{\"version\":\"4\"}\n").expect("deno lock");
        let deno =
            discover_workspace(&host, &deno_dir, Some(&deno_dir), None).expect("detect deno");
        assert_eq!(deno.js_lock_kind(), Some(JsLockKind::DenoLock));
        assert!(deno.unsupported_js_locks.is_empty());
        assert!(check_js_lock_supported(&deno).is_ok());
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
    fn test_discover_bun_lock_and_reject_binary_lockb() {
        let dir = xqua_test_support::scratch("eco-js-detect-bun");
        let bun_dir = dir.join("bun-ws");
        std::fs::create_dir_all(&bun_dir).expect("bun");
        std::fs::write(bun_dir.join("package.json"), "{}").expect("pkg");
        std::fs::write(bun_dir.join("bun.lock"), "{\n  \"lockfileVersion\": 1\n}\n").expect("bun");
        let host = Host::real();
        let bun = discover_workspace(&host, &bun_dir, Some(&bun_dir), None).expect("detect bun");
        assert_eq!(bun.js_lock_kind(), Some(JsLockKind::BunLock));
        assert_eq!(bun.js_lock, Some(bun_dir.join("bun.lock")));
        assert!(bun.unsupported_js_locks.is_empty());
        assert!(check_js_lock_supported(&bun).is_ok());

        std::fs::write(bun_dir.join("bun.lockb"), b"\0bun").expect("lockb");
        let with_binary =
            discover_workspace(&host, &bun_dir, Some(&bun_dir), None).expect("detect lockb");
        assert_eq!(with_binary.js_lock_kind(), Some(JsLockKind::BunLock));
        assert!(
            with_binary
                .unsupported_js_locks
                .iter()
                .any(|p| p.file_name().and_then(|s| s.to_str()) == Some("bun.lockb"))
        );

        let only = dir.join("lockb-only");
        std::fs::create_dir_all(&only).expect("only");
        std::fs::write(only.join("package.json"), "{}").expect("pkg");
        std::fs::write(only.join("bun.lockb"), b"\0bun").expect("lockb");
        let binary = discover_workspace(&host, &only, Some(&only), None).expect("detect binary");
        assert_eq!(binary.js_lock_kind(), None);
        let err = check_js_lock_supported(&binary).expect_err("unsupported");
        assert_eq!(err.code, "js.lockfile_unsupported");
        assert!(
            err.message.contains("bun install --save-text-lockfile"),
            "{}",
            err.message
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

    #[test]
    fn test_nested_go_and_python_count_only_when_set_up() {
        let dir = xqua_test_support::scratch("eco-js-detect-nested-data");
        let repo = dir.join("repo");
        let write = |rel: &str, text: &str| {
            let path = repo.join(rel);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
            std::fs::write(path, text).expect("write");
        };
        write("Cargo.toml", "[workspace]\n");
        write("Cargo.lock", "version = 4\n");
        write("tests/go/go.mod", "module example.com/data\n");
        write("tests/go/go.sum", "not a sum file\n");
        write("tests/py/pyproject.toml", "[project]\nname = \"data\"\n");
        write("tests/py/poetry.lock", "# poetry\n");
        write("tests/js/package.json", "{}\n");
        let host = Host::real();
        let find = |start: &Path| {
            let found = discover_workspace(&host, start, Some(&repo), None).expect("detect");
            (found.kind, found.auto_py, found.auto_go)
        };
        let found = discover_workspace(&host, &repo, Some(&repo), None).expect("detect");
        assert_eq!(found.kind, EcosystemKind::Rust);
        assert_eq!(found.root, repo);
        // Still recorded for `--eco go` and `--eco python`.
        assert_eq!(found.go_mod, Some(repo.join("tests/go/go.mod")));
        assert_eq!(
            found.py_manifest,
            Some(repo.join("tests/py/pyproject.toml"))
        );
        assert!(check_py_lock_supported(&found).is_ok());
        assert!(check_go_lock_supported(&found).is_ok());
        assert_eq!(
            find(&repo.join("tests/go")),
            (EcosystemKind::Polyglot, false, true)
        );
        for (file, text, want) in [
            ("xqua.toml", "[go]\n", (false, true)),
            ("xqua.toml", "[python]\n", (true, false)),
            (
                "xqua.lock",
                "[[toolchain.go]]\ntool = \"go\"\n",
                (false, true),
            ),
            (
                "xqua.lock",
                "[[toolchain.python]]\ntool = \"python\"\n",
                (true, false),
            ),
            ("go.mod", "module example.com/root\n", (false, true)),
        ] {
            write(file, text);
            assert_eq!(
                find(&repo),
                (EcosystemKind::Polyglot, want.0, want.1),
                "{text}"
            );
            std::fs::remove_file(repo.join(file)).expect("remove");
        }
        write("xqua.lock", "[[toolchain.rust]]\nchannel = \"stable\"\n");
        assert_eq!(find(&repo), (EcosystemKind::Rust, false, false));
    }

    #[test]
    fn test_discover_nested_js_root_from_cargo_and_website() {
        let dir = xqua_test_support::scratch("eco-js-detect-nested-website");
        let repo = dir.join("repo");
        let site = repo.join("website");
        std::fs::create_dir_all(repo.join(".git")).expect("git");
        std::fs::create_dir_all(site.join("node_modules/ignored")).expect("nm");
        std::fs::create_dir_all(repo.join(".xqua/cache")).expect("xqua home");
        std::fs::write(repo.join("Cargo.toml"), "[workspace]\nmembers = []\n").expect("cargo");
        std::fs::write(site.join("package.json"), "{\"name\":\"site\"}\n").expect("pkg");
        std::fs::write(site.join("package-lock.json"), "{}\n").expect("lock");
        std::fs::write(site.join("node_modules/ignored/package.json"), "{}").expect("nm pkg");
        std::fs::write(repo.join(".xqua/cache/package.json"), "{}").expect("cache pkg");

        let host = Host::real();
        let pkg = site.join("package.json");
        let lock = site.join("package-lock.json");
        let from_repo = discover_workspace(&host, &repo, Some(&repo), None).expect("detect");
        assert_eq!(from_repo.kind, EcosystemKind::Rust);
        assert_eq!(from_repo.cargo_manifest, Some(repo.join("Cargo.toml")));
        assert_eq!(from_repo.js_manifest, Some(pkg.clone()));
        assert_eq!(from_repo.js_lock, Some(lock.clone()));
        assert_eq!(from_repo.js_lock_kind(), Some(JsLockKind::NpmLock));
        assert!(check_js_lock_supported(&from_repo).is_ok());

        let from_site = discover_workspace(&host, &site, Some(&repo), None).expect("detect site");
        assert_eq!(from_site.kind, EcosystemKind::Js);
        assert!(from_site.cargo_manifest.is_none());
        assert_eq!(from_site.root, site);
        assert_eq!(from_site.js_manifest, Some(pkg));
        assert_eq!(from_site.js_lock, Some(lock));
        assert_eq!(from_site.js_lock_kind(), Some(JsLockKind::NpmLock));
        assert!(check_js_lock_supported(&from_site).is_ok());
    }

    #[test]
    fn test_ecosystem_filter_parse_accepts_auto() {
        assert_eq!(EcosystemFilter::parse("auto"), Some(EcosystemFilter::Auto));
        assert_eq!(EcosystemFilter::parse("rust"), Some(EcosystemFilter::Rust));
        assert_eq!(EcosystemFilter::parse("js"), Some(EcosystemFilter::Js));
        assert_eq!(
            EcosystemFilter::parse("python"),
            Some(EcosystemFilter::Python)
        );
        assert_eq!(EcosystemFilter::parse("go"), Some(EcosystemFilter::Go));
        assert_eq!(EcosystemFilter::parse("all"), Some(EcosystemFilter::All));
        assert_eq!(EcosystemFilter::parse("typescript"), None);
    }

    #[test]
    fn test_discover_js_projects_without_tsconfig() {
        let dir = xqua_test_support::scratch("eco-js-detect-plain-js");
        let repo = dir.join("repo");
        let site = repo.join("website");
        std::fs::create_dir_all(&site).expect("site");
        std::fs::write(repo.join("xqua.toml"), "[js]\nprojects = [\"website\"]\n").expect("xqua");
        std::fs::write(site.join("package.json"), "{\"name\":\"site\"}\n").expect("pkg");

        let host = Host::real();
        let detected = discover_workspace(&host, &repo, Some(&repo), None).expect("detect");
        assert_eq!(detected.kind, EcosystemKind::Js);
        assert_eq!(detected.js_manifest, Some(site.join("package.json")));
        assert!(detected.js_lock.is_none());
        assert!(detected.tsconfigs.is_empty());
        assert!(detected.cargo_manifest.is_none());
    }
}
