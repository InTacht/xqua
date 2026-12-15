//! Multi-ecosystem workspace detection bounded by an optional session worktree ceiling.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use toml_edit::{DocumentMut, Item};
use xqua_os::{Error, Host, Result};

use crate::ids::lexical_join_norm;

const IGNORED_SCAN_DIRS: &[&str] = &["node_modules", ".git", "target", ".flow", "dist"];
const UNSUPPORTED_JS_LOCKS: &[&str] = &[
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "deno.lock",
];

/// Detected workspace ecosystem kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EcosystemKind {
    Rust,
    Js,
    Polyglot,
}

/// CLI / MCP ecosystem selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum EcosystemFilter {
    #[default]
    Auto,
    Rust,
    Js,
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
}

/// Fail closed with `js.lockfile_unsupported` when an unsupported JS lockfile is
/// present without `package-lock.json`.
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
                "unsupported JS lockfile(s) without package-lock.json: {}",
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
        let pkg_lock = dir.join("package-lock.json");
        if is_file(host, &pkg_json) {
            if nearest_package_json.is_none() {
                nearest_package_json = Some(dir.clone());
            }
            if is_file(host, &pkg_lock) || package_has_workspaces(host, &pkg_json) {
                js_ws_root = Some(dir.clone());
            }
        } else if is_file(host, &pkg_lock) || has_any_unsupported_js_lock(host, dir) {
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
    }

    let cargo_root = cargo_ws_root.or(nearest_cargo);
    let js_root = xqua_js_root
        .clone()
        .or(js_ws_root)
        .or(nearest_package_json)
        .or(nearest_tsconfig);

    match (cargo_root, js_root) {
        (Some(cr), Some(jr)) => {
            let root = pick_common_workspace_root(&cr, &jr, xqua_js_root.as_deref());
            build_detected(
                host,
                EcosystemKind::Polyglot,
                root,
                Some(cr.join("Cargo.toml")),
                canon_ceiling.as_deref(),
            )
        }
        (Some(cr), None) => build_detected(
            host,
            EcosystemKind::Rust,
            cr.clone(),
            Some(cr.join("Cargo.toml")),
            canon_ceiling.as_deref(),
        ),
        (None, Some(jr)) => {
            build_detected(host, EcosystemKind::Js, jr, None, canon_ceiling.as_deref())
        }
        (None, None) => Err(Error::operational(
            "eco.not_workspace",
            format!(
                "no Cargo.toml, package.json, or tsconfig.json found from {}",
                canon_start.display()
            ),
        )),
    }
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
        });
    }

    if file_name == "package.json" {
        return build_detected(host, EcosystemKind::Js, parent, None, ceiling);
    }

    if file_name == "tsconfig.json"
        || (file_name.starts_with("tsconfig.") && file_name.ends_with(".json"))
    {
        let js_root =
            find_enclosing_js_root(host, &parent, ceiling).unwrap_or_else(|| parent.clone());
        let js_manifest = Some(js_root.join("package.json")).filter(|p| is_file(host, p));
        let js_lock = Some(js_root.join("package-lock.json")).filter(|p| is_file(host, p));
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
        });
    }

    Err(Error::operational(
        "eco.not_workspace",
        format!(
            "unsupported manifest {} (expected Cargo.toml, package.json, or tsconfig.json)",
            canon_manifest.display()
        ),
    ))
}

fn build_detected(
    host: &Host<'_>,
    kind: EcosystemKind,
    root: PathBuf,
    cargo_manifest: Option<PathBuf>,
    ceiling: Option<&Path>,
) -> Result<DetectedWorkspace> {
    let cargo_lock = if cargo_manifest.is_some() {
        let lock = root.join("Cargo.lock");
        is_file(host, &lock).then_some(lock)
    } else {
        None
    };

    if kind == EcosystemKind::Rust {
        return Ok(DetectedWorkspace {
            kind,
            root,
            cargo_manifest,
            cargo_lock,
            js_manifest: None,
            js_lock: None,
            unsupported_js_locks: Vec::new(),
            tsconfigs: Vec::new(),
        });
    }

    let js_manifest = Some(root.join("package.json")).filter(|p| is_file(host, p));
    let js_lock = Some(root.join("package-lock.json")).filter(|p| is_file(host, p));
    let unsupported_js_locks = collect_unsupported_locks(host, &root);
    let tsconfigs = discover_tsconfigs(host, &root, ceiling)?;

    Ok(DetectedWorkspace {
        kind,
        root,
        cargo_manifest,
        cargo_lock,
        js_manifest,
        js_lock,
        unsupported_js_locks,
        tsconfigs,
    })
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
        let lock = dir.join("package-lock.json");
        if is_file(host, &pkg) {
            if first_pkg.is_none() {
                first_pkg = Some(dir.clone());
            }
            if is_file(host, &lock) || package_has_workspaces(host, &pkg) {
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

        // Unsupported lockfile without package-lock.json fails closed.
        let pnpm_dir = dir.join("pnpm-ws");
        std::fs::create_dir_all(&pnpm_dir).expect("pnpm");
        std::fs::write(pnpm_dir.join("package.json"), "{}").expect("pkg");
        std::fs::write(pnpm_dir.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").expect("pnpm");
        let pnpm =
            discover_workspace(&host, &pnpm_dir, Some(&pnpm_dir), None).expect("detect pnpm");
        assert_eq!(
            check_js_lock_supported(&pnpm)
                .expect_err("unsupported")
                .code,
            "js.lockfile_unsupported"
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
}
