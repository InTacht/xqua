//! `package.json` parsing and deterministic npm workspace discovery.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use xqua_os::{Error, Host, Result};

use crate::ids::to_rel_posix;

/// Maximum `package.json` size accepted (`4 MiB`).
pub const MAX_PACKAGE_JSON_BYTES: usize = 4 * 1024 * 1024;

const IGNORED_DIRS: &[&str] = &["node_modules", ".git", "target", ".flow", "dist"];

/// Parsed subset of a `package.json` manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageJson {
    pub name: Option<String>,
    pub version: Option<String>,
    pub private: bool,
    pub package_manager: Option<String>,
    pub scripts: BTreeMap<String, String>,
    pub dependencies: BTreeMap<String, String>,
    pub dev_dependencies: BTreeMap<String, String>,
    pub peer_dependencies: BTreeMap<String, String>,
    #[serde(default)]
    pub optional_peer_dependencies: BTreeSet<String>,
    pub optional_dependencies: BTreeMap<String, String>,
    pub workspaces: Vec<String>,
    pub bin: BTreeMap<String, String>,
}

/// Discovered JS/TS workspace rooted at a `package.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsWorkspace {
    pub root_dir: PathBuf,
    pub root_manifest: PackageJson,
    /// Workspace members keyed by workspace-relative POSIX directory (`"."` for root).
    pub members: BTreeMap<String, JsMember>,
}

/// One workspace member package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsMember {
    pub name: String,
    /// Workspace-relative POSIX path (`"."` for root).
    pub dir: String,
    pub manifest_path: String,
    pub manifest: PackageJson,
    pub tsconfigs: Vec<String>,
    pub local_deps: Vec<String>,
    pub local_dev_deps: Vec<String>,
}

impl PackageJson {
    /// Load and parse a `package.json` file through `host.fs`.
    pub fn load(host: &Host<'_>, path: &Path) -> Result<Self> {
        let bytes = host.fs.read(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Error::operational(
                    "js.manifest_invalid",
                    format!("{} does not exist", path.display()),
                )
            } else {
                Error::from_io("js.manifest_invalid", e)
            }
        })?;
        Self::parse(&bytes, path)
    }

    /// Parse `package.json` bytes, enforcing size limit, UTF-8, and no BOM.
    pub fn parse(bytes: &[u8], path: &Path) -> Result<Self> {
        if bytes.len() > MAX_PACKAGE_JSON_BYTES {
            return Err(Error::operational(
                "js.manifest_too_large",
                format!(
                    "{} is {} bytes, exceeding MAX_PACKAGE_JSON_BYTES ({})",
                    path.display(),
                    bytes.len(),
                    MAX_PACKAGE_JSON_BYTES
                ),
            ));
        }
        if bytes.starts_with(b"\xef\xbb\xbf") {
            return Err(Error::operational(
                "js.manifest_invalid",
                format!("{} starts with a byte order mark", path.display()),
            ));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| {
            Error::operational(
                "js.manifest_invalid",
                format!("{} is not valid UTF-8", path.display()),
            )
        })?;
        let val: Value = serde_json::from_str(text).map_err(|e| {
            Error::operational("js.manifest_invalid", format!("{}: {e}", path.display()))
        })?;
        let obj = val.as_object().ok_or_else(|| {
            Error::operational(
                "js.manifest_invalid",
                format!("{} root must be a JSON object", path.display()),
            )
        })?;

        let name = opt_string(obj.get("name"), "name", path)?;
        let version = opt_string(obj.get("version"), "version", path)?;
        let private = match obj.get("private") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(Error::operational(
                    "js.manifest_invalid",
                    format!("{}: private must be a boolean", path.display()),
                ));
            }
        };
        let package_manager = opt_string(obj.get("packageManager"), "packageManager", path)?;
        let scripts = string_map(obj.get("scripts"), "scripts", path)?;
        let dependencies = string_map(obj.get("dependencies"), "dependencies", path)?;
        let dev_dependencies = string_map(obj.get("devDependencies"), "devDependencies", path)?;
        let peer_dependencies = string_map(obj.get("peerDependencies"), "peerDependencies", path)?;
        let optional_peer_dependencies =
            parse_optional_peer_deps(obj.get("peerDependenciesMeta"), path)?;
        let optional_dependencies = string_map(
            obj.get("optionalDependencies"),
            "optionalDependencies",
            path,
        )?;
        let workspaces = parse_workspaces(obj.get("workspaces"), path)?;
        let bin = parse_bin(obj.get("bin"), name.as_deref(), path)?;

        Ok(PackageJson {
            name,
            version,
            private,
            package_manager,
            scripts,
            dependencies,
            dev_dependencies,
            peer_dependencies,
            optional_peer_dependencies,
            optional_dependencies,
            workspaces,
            bin,
        })
    }
}

impl JsWorkspace {
    /// Load workspace rooted at `root_dir`, expanding `workspaces` globs.
    pub fn load(host: &Host<'_>, root_dir: &Path) -> Result<Self> {
        Self::load_with_ceiling(host, root_dir, None)
    }

    /// Load workspace rooted at `root_dir`, refusing member symlinks escaping `ceiling`.
    pub fn load_with_ceiling(
        host: &Host<'_>,
        root_dir: &Path,
        ceiling: Option<&Path>,
    ) -> Result<Self> {
        let canon_root = host
            .fs
            .canonicalize(root_dir)
            .unwrap_or_else(|_| root_dir.to_path_buf());
        let canon_ceiling =
            ceiling.map(|c| host.fs.canonicalize(c).unwrap_or_else(|_| c.to_path_buf()));
        if let Some(ceil) = &canon_ceiling
            && !canon_root.starts_with(ceil)
        {
            return Err(Error::operational(
                "conformance.external_path_dependency",
                format!(
                    "workspace root {} escapes ceiling {}",
                    canon_root.display(),
                    ceil.display()
                ),
            ));
        }

        let root_manifest_path = canon_root.join("package.json");
        let root_manifest = PackageJson::load(host, &root_manifest_path)?;

        let mut member_dirs = BTreeSet::new();
        member_dirs.insert(".".to_string());
        if !root_manifest.workspaces.is_empty() {
            let expanded = expand_workspace_globs(
                host,
                &canon_root,
                canon_ceiling.as_deref(),
                &root_manifest.workspaces,
            )?;
            member_dirs.extend(expanded);
        }

        let mut raw_members = BTreeMap::new();
        for rel_dir in member_dirs {
            let abs_dir = if rel_dir == "." {
                canon_root.clone()
            } else {
                canon_root.join(&rel_dir)
            };
            let manifest_abs = abs_dir.join("package.json");
            let manifest = if rel_dir == "." {
                root_manifest.clone()
            } else {
                PackageJson::load(host, &manifest_abs)?
            };
            let name = manifest.name.clone().unwrap_or_else(|| {
                if rel_dir == "." {
                    canon_root
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("root")
                        .to_string()
                } else {
                    rel_dir.rsplit('/').next().unwrap_or(&rel_dir).to_string()
                }
            });
            let manifest_path = if rel_dir == "." {
                "package.json".to_string()
            } else {
                format!("{rel_dir}/package.json")
            };
            let tsconfigs = discover_member_tsconfigs(host, &abs_dir, &rel_dir)?;
            raw_members.insert(
                rel_dir.clone(),
                JsMember {
                    name,
                    dir: rel_dir,
                    manifest_path,
                    manifest,
                    tsconfigs,
                    local_deps: Vec::new(),
                    local_dev_deps: Vec::new(),
                },
            );
        }

        let member_names: BTreeSet<String> = raw_members.values().map(|m| m.name.clone()).collect();
        for member in raw_members.values_mut() {
            let mut local_deps = BTreeSet::new();
            for dep in member.manifest.dependencies.keys() {
                if member_names.contains(dep) {
                    local_deps.insert(dep.clone());
                }
            }
            let mut local_dev_deps = BTreeSet::new();
            for dep in member.manifest.dev_dependencies.keys() {
                if member_names.contains(dep) {
                    local_dev_deps.insert(dep.clone());
                }
            }
            member.local_deps = local_deps.into_iter().collect();
            member.local_dev_deps = local_dev_deps.into_iter().collect();
        }

        Ok(JsWorkspace {
            root_dir: canon_root,
            root_manifest,
            members: raw_members,
        })
    }
}

fn opt_string(val: Option<&Value>, key: &str, path: &Path) -> Result<Option<String>> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(Error::operational(
            "js.manifest_invalid",
            format!("{}: {key} must be a string", path.display()),
        )),
    }
}

fn string_map(val: Option<&Value>, key: &str, path: &Path) -> Result<BTreeMap<String, String>> {
    let Some(val) = val else {
        return Ok(BTreeMap::new());
    };
    let obj = val.as_object().ok_or_else(|| {
        Error::operational(
            "js.manifest_invalid",
            format!("{}: {key} must be an object", path.display()),
        )
    })?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let s = v.as_str().ok_or_else(|| {
            Error::operational(
                "js.manifest_invalid",
                format!("{}: {key}.{k} must be a string", path.display()),
            )
        })?;
        out.insert(k.clone(), s.to_string());
    }
    Ok(out)
}

fn parse_optional_peer_deps(val: Option<&Value>, path: &Path) -> Result<BTreeSet<String>> {
    let Some(val) = val else {
        return Ok(BTreeSet::new());
    };
    let obj = val.as_object().ok_or_else(|| {
        Error::operational(
            "js.manifest_invalid",
            format!("{}: peerDependenciesMeta must be an object", path.display()),
        )
    })?;
    let mut out = BTreeSet::new();
    for (name, meta) in obj {
        if let Some(meta_obj) = meta.as_object()
            && meta_obj.get("optional").and_then(Value::as_bool) == Some(true)
        {
            out.insert(name.clone());
        }
    }
    Ok(out)
}

fn parse_workspaces(val: Option<&Value>, path: &Path) -> Result<Vec<String>> {
    let Some(val) = val else {
        return Ok(Vec::new());
    };
    let arr = match val {
        Value::Array(items) => items,
        Value::Object(obj) => match obj.get("packages") {
            Some(Value::Array(items)) => items,
            None => return Ok(Vec::new()),
            Some(_) => {
                return Err(Error::operational(
                    "js.manifest_invalid",
                    format!("{}: workspaces.packages must be an array", path.display()),
                ));
            }
        },
        _ => {
            return Err(Error::operational(
                "js.manifest_invalid",
                format!("{}: workspaces must be an array or object", path.display()),
            ));
        }
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            Error::operational(
                "js.manifest_invalid",
                format!("{}: workspace pattern must be a string", path.display()),
            )
        })?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn parse_bin(
    val: Option<&Value>,
    pkg_name: Option<&str>,
    path: &Path,
) -> Result<BTreeMap<String, String>> {
    let Some(val) = val else {
        return Ok(BTreeMap::new());
    };
    match val {
        Value::String(s) => {
            let mut out = BTreeMap::new();
            if let Some(name) = pkg_name {
                let cmd = name.rsplit('/').next().unwrap_or(name);
                if !cmd.is_empty() {
                    out.insert(cmd.to_string(), s.clone());
                }
            }
            Ok(out)
        }
        Value::Object(_) => string_map(Some(val), "bin", path),
        _ => Err(Error::operational(
            "js.manifest_invalid",
            format!("{}: bin must be a string or object", path.display()),
        )),
    }
}

fn expand_workspace_globs(
    host: &Host<'_>,
    root_dir: &Path,
    ceiling: Option<&Path>,
    patterns: &[String],
) -> Result<BTreeSet<String>> {
    let mut include_pats = Vec::new();
    let mut exclude_pats = Vec::new();
    for raw in patterns {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(neg) = trimmed.strip_prefix('!') {
            exclude_pats.push(normalize_glob_pattern(neg));
        } else {
            include_pats.push(normalize_glob_pattern(trimmed));
        }
    }
    if include_pats.is_empty() {
        return Ok(BTreeSet::new());
    }

    let candidate_dirs = collect_candidate_pkg_dirs(host, root_dir, ceiling)?;
    let mut matched = BTreeSet::new();
    for rel in candidate_dirs {
        if include_pats.iter().any(|p| glob_match(p, &rel))
            && !exclude_pats.iter().any(|p| glob_match(p, &rel))
        {
            matched.insert(rel);
        }
    }
    Ok(matched)
}

fn collect_candidate_pkg_dirs(
    host: &Host<'_>,
    root_dir: &Path,
    ceiling: Option<&Path>,
) -> Result<Vec<String>> {
    let mut found = Vec::new();
    let mut stack = vec![(root_dir.to_path_buf(), 0usize)];
    let bound = ceiling.unwrap_or(root_dir);
    while let Some((dir, depth)) = stack.pop() {
        if depth > 16 {
            continue;
        }
        let Ok(mut entries) = host.fs.read_dir(&dir) else {
            continue;
        };
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            if !entry.is_dir {
                continue;
            }
            if IGNORED_DIRS.contains(&entry.name.as_str()) {
                continue;
            }
            let child = dir.join(&entry.name);
            if host.fs.is_symlink(&child).unwrap_or(false) {
                let target = host
                    .fs
                    .canonicalize(&child)
                    .map_err(|e| Error::from_io("conformance.external_path_dependency", e))?;
                if !target.starts_with(bound) {
                    return Err(Error::operational(
                        "conformance.external_path_dependency",
                        format!(
                            "workspace symlink {} escapes {}",
                            child.display(),
                            bound.display()
                        ),
                    ));
                }
            }
            if host
                .fs
                .metadata(&child.join("package.json"))
                .is_ok_and(|m| !m.is_dir)
                && let Some(rel) = to_rel_posix(root_dir, &child)
            {
                found.push(rel);
            }
            stack.push((child, depth + 1));
        }
    }
    found.sort();
    Ok(found)
}

fn discover_member_tsconfigs(
    host: &Host<'_>,
    member_dir: &Path,
    rel_dir: &str,
) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let Ok(mut entries) = host.fs.read_dir(member_dir) else {
        return Ok(out);
    };
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    for entry in entries {
        if entry.is_dir {
            continue;
        }
        if entry.name == "tsconfig.json" {
            let rel = if rel_dir == "." {
                entry.name
            } else {
                format!("{rel_dir}/{}", entry.name)
            };
            out.push(rel);
        }
    }
    Ok(out)
}

fn normalize_glob_pattern(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    while let Some(rest) = s.strip_suffix('/') {
        s = rest.to_string();
    }
    s
}

/// Deterministic POSIX path glob matcher supporting `*`, `**`, and `?`.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let pat_segs: Vec<&str> = if pattern.is_empty() {
        Vec::new()
    } else {
        pattern.split('/').collect()
    };
    let path_segs: Vec<&str> = if path.is_empty() {
        Vec::new()
    } else {
        path.split('/').collect()
    };
    match_segments(&pat_segs, &path_segs)
}

fn match_segments(pat: &[&str], path: &[&str]) -> bool {
    match (pat.first(), path.first()) {
        (None, None) => true,
        (Some(&"**"), _) => {
            match_segments(&pat[1..], path) || (!path.is_empty() && match_segments(pat, &path[1..]))
        }
        (Some(p), Some(s)) => {
            seg_match(p.as_bytes(), s.as_bytes()) && match_segments(&pat[1..], &path[1..])
        }
        _ => false,
    }
}

fn seg_match(pat: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi = None;
    let mut star_ti = 0usize;
    while ti < text.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_package_json_parses_string_bin_and_object_workspaces() {
        let raw = br#"{
  "name": "@intacht/flow-cli",
  "version": "1.2.3",
  "private": true,
  "packageManager": "npm@10.9.0",
  "workspaces": { "packages": ["packages/*", "!packages/ignored"] },
  "bin": "./dist/cli.js",
  "dependencies": { "@intacht/flow-ui": "workspace:*" },
  "devDependencies": { "typescript": "7.0.2" }
}"#;
        let pkg = PackageJson::parse(raw, Path::new("package.json")).expect("parse");
        assert_eq!(pkg.name.as_deref(), Some("@intacht/flow-cli"));
        assert!(pkg.private);
        assert_eq!(pkg.workspaces, vec!["packages/*", "!packages/ignored"]);
        assert_eq!(
            pkg.bin.get("flow-cli").map(String::as_str),
            Some("./dist/cli.js")
        );
    }

    #[test]
    fn test_package_json_rejects_bom_and_oversized() {
        let bom = b"\xef\xbb\xbf{}";
        assert_eq!(
            PackageJson::parse(bom, Path::new("package.json"))
                .expect_err("bom")
                .code,
            "js.manifest_invalid"
        );
        let big = vec![b' '; MAX_PACKAGE_JSON_BYTES + 1];
        assert_eq!(
            PackageJson::parse(&big, Path::new("package.json"))
                .expect_err("too large")
                .code,
            "js.manifest_too_large"
        );
    }

    #[test]
    fn test_workspace_glob_and_local_deps() {
        let dir = xqua_test_support::scratch("eco-js-ws");
        std::fs::create_dir_all(dir.join("packages/ui")).expect("ui");
        std::fs::create_dir_all(dir.join("packages/app")).expect("app");
        std::fs::create_dir_all(dir.join("packages/ignored")).expect("ignored");
        std::fs::write(
            dir.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*","!packages/ignored"]}"#,
        )
        .expect("root");
        std::fs::write(
            dir.join("packages/ui/package.json"),
            r#"{"name":"@ex/ui","version":"0.1.0"}"#,
        )
        .expect("ui pkg");
        std::fs::write(dir.join("packages/ui/tsconfig.json"), "{}").expect("ui ts");
        std::fs::write(
            dir.join("packages/app/package.json"),
            r#"{"name":"@ex/app","version":"0.1.0","dependencies":{"@ex/ui":"0.1.0"}}"#,
        )
        .expect("app pkg");
        std::fs::write(
            dir.join("packages/ignored/package.json"),
            r#"{"name":"@ex/ignored","version":"0.1.0"}"#,
        )
        .expect("ignored pkg");

        let host = Host::real();
        let ws = JsWorkspace::load(&host, &dir).expect("load ws");
        assert!(ws.members.contains_key("."));
        assert!(ws.members.contains_key("packages/ui"));
        assert!(ws.members.contains_key("packages/app"));
        assert!(!ws.members.contains_key("packages/ignored"));
        let app = ws.members.get("packages/app").expect("app");
        assert_eq!(app.local_deps, vec!["@ex/ui"]);
        let ui = ws.members.get("packages/ui").expect("ui");
        assert_eq!(ui.tsconfigs, vec!["packages/ui/tsconfig.json"]);
    }
}
