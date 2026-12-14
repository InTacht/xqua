//! Single authoritative target directory resolver and symlink/containment guard.

use std::{
    collections::BTreeMap,
    path::{Component, Path, PathBuf},
};

use serde::Serialize;
use xqua_eco_rust::manifest::normalize;
use xqua_os::{Error, Host, Result};

use crate::{PathPolicy, Purpose, config::ConfigFile};

/// How the effective target directory was selected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetDirSource {
    Cli,
    EnvCargoTargetDir,
    EnvCargoBuildTargetDir,
    CargoConfig,
    WorkspaceDefault,
}

impl TargetDirSource {
    /// The receipt and JSON string spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::EnvCargoTargetDir => "env_cargo_target_dir",
            Self::EnvCargoBuildTargetDir => "env_cargo_build_target_dir",
            Self::CargoConfig => "cargo_config",
            Self::WorkspaceDefault => "workspace_default",
        }
    }
}

/// Typed environment input making gate `CARGO_TARGET_DIR` leakage unrepresentable.
#[derive(Clone, Copy, Debug)]
pub enum TargetDirEnv<'a> {
    /// Declared gate run: zero caller environment variables are consulted.
    GateEmpty,
    /// Developer run: consults `CARGO_TARGET_DIR` and `CARGO_BUILD_TARGET_DIR`.
    Dev(&'a BTreeMap<String, String>),
}

impl<'a> TargetDirEnv<'a> {
    /// Construct from [`Purpose`] and caller environment.
    pub fn for_purpose(purpose: Purpose, caller_env: &'a BTreeMap<String, String>) -> Self {
        match purpose {
            Purpose::Gate => Self::GateEmpty,
            Purpose::Dev => Self::Dev(caller_env),
        }
    }
}

/// Validated, normalized, containment-checked target directory.
/// Fields are private: constructible ONLY via [`resolve_target_dir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedTargetDir {
    path: PathBuf,
    source: TargetDirSource,
    config_file: Option<PathBuf>,
}

impl ResolvedTargetDir {
    /// The resolved, normalized target directory path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Which precedence tier supplied this path.
    pub fn source(&self) -> TargetDirSource {
        self.source
    }

    /// Config file path when `source == TargetDirSource::CargoConfig`.
    pub fn config_file(&self) -> Option<&Path> {
        self.config_file.as_deref()
    }
}

/// Inputs to [`resolve_target_dir`].
pub struct TargetDirRequest<'a> {
    pub cli_target_dir: Option<&'a Path>,
    pub env: TargetDirEnv<'a>,
    /// Config files scanned from `config_scan_dir` (and optional `$CARGO_HOME`);
    /// resolved by lowest `(from_cargo_home, scan_order)`.
    pub configs: &'a [ConfigFile],
    /// Anchor directory for relative CLI `--target-dir` and env vars:
    /// actual caller `cwd` in Dev, or `canon(ctx.root)` in Gate.
    pub caller_cwd: &'a Path,
    pub workspace_root: &'a Path,
    pub ctx_root: &'a Path,
    pub home_root: &'a Path,
    pub policy: PathPolicy,
    pub in_session_or_gate: bool,
}

/// Validate raw `--target-dir` token syntax (non-empty, no NUL).
pub fn validate_target_dir_raw(raw: &str) -> Result<PathBuf> {
    if raw.is_empty() || raw.bytes().any(|b| b == 0) {
        return Err(Error::usage(
            "target_dir.path_invalid",
            "target-dir must not be empty or contain NUL bytes",
        ));
    }
    Ok(PathBuf::from(raw))
}

fn validate_path_bytes(path: &Path, allow_empty: bool) -> Result<()> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if (!allow_empty && bytes.is_empty()) || bytes.contains(&0) {
        return Err(Error::usage(
            "target_dir.path_invalid",
            "target-dir must not be empty or contain NUL bytes",
        ));
    }
    Ok(())
}

fn canon_simplified(host: &Host<'_>, path: &Path) -> std::io::Result<PathBuf> {
    host.fs
        .canonicalize(path)
        .map(xqua_os::simplify_windows_verbatim)
}

/// Canonicalize `path` if it exists, or canonicalize its deepest existing
/// ancestor and join the remaining normalized suffix.
fn canon_or_deepest(host: &Host<'_>, path: &Path) -> Result<PathBuf> {
    let norm = normalize(path);
    if let Ok(c) = canon_simplified(host, &norm) {
        return Ok(c);
    }
    for ancestor in norm.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if let Ok(canon_anc) = canon_simplified(host, ancestor) {
            let suffix = norm.strip_prefix(ancestor).unwrap_or(Path::new(""));
            return Ok(normalize(&canon_anc.join(suffix)));
        }
    }
    Ok(norm)
}

/// Resolve, normalize, symlink-check, unsafe-root-check, and containment-check
/// the effective target directory before any lock or write.
pub fn resolve_target_dir(
    host: &Host<'_>,
    req: &TargetDirRequest<'_>,
) -> Result<ResolvedTargetDir> {
    if let Some(cli) = req.cli_target_dir {
        validate_path_bytes(cli, false)?;
    }

    let (env_cargo, env_build) = match req.env {
        TargetDirEnv::GateEmpty => (None, None),
        TargetDirEnv::Dev(map) => {
            let check_env = |name: &str| -> Result<Option<String>> {
                match xqua_os::env_get(map, name) {
                    None => Ok(None),
                    Some(val) if val.bytes().any(|b| b == 0) => Err(Error::usage(
                        "target_dir.path_invalid",
                        format!("{name} must not contain NUL bytes"),
                    )),
                    Some("") => Ok(None),
                    Some(val) => Ok(Some(val.to_string())),
                }
            };
            (
                check_env("CARGO_TARGET_DIR")?,
                check_env("CARGO_BUILD_TARGET_DIR")?,
            )
        }
    };

    let exclude_cargo_home = req.in_session_or_gate || req.policy == PathPolicy::ContainmentRoot;
    let best_cfg = req
        .configs
        .iter()
        .filter(|cfg| cfg.target_dir.is_some() && !(exclude_cargo_home && cfg.from_cargo_home))
        .min_by_key(|cfg| (cfg.from_cargo_home, cfg.scan_order));

    let (raw_candidate, anchor, source, config_file): (
        PathBuf,
        &Path,
        TargetDirSource,
        Option<PathBuf>,
    ) = if let Some(cli) = req.cli_target_dir {
        (
            cli.to_path_buf(),
            req.caller_cwd,
            TargetDirSource::Cli,
            None,
        )
    } else if let Some(val) = env_cargo {
        (
            PathBuf::from(val),
            req.caller_cwd,
            TargetDirSource::EnvCargoTargetDir,
            None,
        )
    } else if let Some(val) = env_build {
        (
            PathBuf::from(val),
            req.caller_cwd,
            TargetDirSource::EnvCargoBuildTargetDir,
            None,
        )
    } else if let Some(cfg) = best_cfg {
        let td = cfg.target_dir.as_ref().expect("filtered target_dir");
        (
            PathBuf::from(&td.value),
            &td.base,
            TargetDirSource::CargoConfig,
            Some(cfg.path.clone()),
        )
    } else {
        (
            req.workspace_root.join("target"),
            req.workspace_root,
            TargetDirSource::WorkspaceDefault,
            None,
        )
    };

    let canon_ctx_root = canon_or_deepest(host, req.ctx_root)?;
    let canon_ws_root = canon_or_deepest(host, req.workspace_root)?;
    let canon_home_root = canon_or_deepest(host, req.home_root)?;

    // Canonicalize the anchor first (R6) before joining relative suffixes.
    let joined = if raw_candidate.is_absolute() {
        raw_candidate
    } else {
        let canon_anchor = canon_or_deepest(host, anchor)?;
        canon_anchor.join(&raw_candidate)
    };
    let norm = normalize(&joined);

    let comps: Vec<Component<'_>> = norm.components().collect();
    let total = comps.len();
    let mut cur = PathBuf::new();
    let mut existing_prefix: Option<PathBuf> = None;
    let mut existing_idx = 0usize;

    for (idx, comp) in comps.iter().enumerate() {
        cur.push(comp.as_os_str());
        if matches!(comp, Component::Prefix(_))
            && comps
                .get(idx + 1)
                .is_some_and(|next| matches!(next, Component::RootDir))
        {
            existing_prefix = Some(cur.clone());
            existing_idx = idx + 1;
            continue;
        }
        let is_final = idx + 1 == total;
        let Some(st) =
            xqua_os::file_stat(&cur).map_err(|e| Error::from_io("target_dir.stat", e))?
        else {
            break;
        };
        if st.is_symlink {
            let in_root = cur
                .parent()
                .and_then(|parent| canon_simplified(host, parent).ok())
                .is_some_and(|cp| {
                    cp.starts_with(&canon_ctx_root) || cp.starts_with(&canon_ws_root)
                });
            if is_final || in_root {
                return Err(Error::operational(
                    "target_dir.symlink_refused",
                    format!(
                        "{} is a symlink, which is refused for target-dir",
                        cur.display()
                    ),
                ));
            }
        } else if !st.is_dir {
            return Err(Error::operational(
                "target_dir.not_directory",
                format!(
                    "{} is not a directory, which is refused for target-dir",
                    cur.display()
                ),
            ));
        }
        existing_prefix = Some(cur.clone());
        existing_idx = idx + 1;
    }

    let resolved = if let Some(existing) = existing_prefix {
        let canon_existing = canon_simplified(host, &existing).map_err(|e| {
            Error::operational(
                "target_dir.not_directory",
                format!("{} cannot be resolved: {e}", existing.display()),
            )
        })?;
        let canon_stat = xqua_os::file_stat(&canon_existing)
            .map_err(|e| Error::from_io("target_dir.stat", e))?;
        if !canon_stat.is_some_and(|st| st.is_dir && !st.is_symlink) {
            return Err(Error::operational(
                "target_dir.not_directory",
                format!("{} is not a directory", canon_existing.display()),
            ));
        }
        let mut out = canon_existing;
        for comp in &comps[existing_idx..] {
            out.push(comp.as_os_str());
        }
        normalize(&out)
    } else {
        norm
    };

    // 1. Refuse target_dir equal to or enclosing ctx_root, workspace_root, or home_root.
    if resolved == canon_ctx_root
        || canon_ctx_root.starts_with(&resolved)
        || resolved == canon_ws_root
        || canon_ws_root.starts_with(&resolved)
        || resolved == canon_home_root
        || canon_home_root.starts_with(&resolved)
    {
        return Err(Error::operational(
            "target_dir.unsafe_root",
            format!(
                "{} is unsafe as target-dir (equals or overlaps root, workspace, or xqua home)",
                resolved.display()
            ),
        ));
    }

    // 2. Session/gate containment check (must run before the `<home>` overlap
    //    check below because session worktrees live under `<home>/sessions/`).
    if (req.in_session_or_gate || req.policy == PathPolicy::ContainmentRoot)
        && !resolved.starts_with(&canon_ctx_root)
    {
        return Err(Error::operational(
            "conformance.target_dir_outside_containment",
            format!(
                "target-dir {} resolves outside containment root {}",
                resolved.display(),
                canon_ctx_root.display()
            ),
        ));
    }

    // 3. Refuse target_dir residing inside <home> unless strictly inside an
    //    active session worktree under `<home>/sessions/`.
    let in_home_session =
        req.in_session_or_gate && canon_ctx_root.starts_with(canon_home_root.join("sessions"));
    if resolved.starts_with(&canon_home_root)
        && !(in_home_session && resolved.starts_with(&canon_ctx_root))
    {
        return Err(Error::operational(
            "target_dir.unsafe_root",
            format!(
                "{} is unsafe as target-dir (resides inside xqua home {})",
                resolved.display(),
                canon_home_root.display()
            ),
        ));
    }

    Ok(ResolvedTargetDir {
        path: resolved,
        source,
        config_file,
    })
}

/// Runtime TOCTOU symlink guard called before touching `.xqua-engine/clock`,
/// creating `<target_dir>/tmp`, creating bridge `target_dir`, or uplifting
/// into `<target_dir>/[<triple>/]<profile>/<dst>`.
///
/// Verifies every existing component from `containment_root` (when `Some` and
/// `target_dir` sits inside it) through `target_dir` through `leaf` is not a
/// symlink, and that non-leaf components (and `leaf` when `leaf_must_be_dir` is
/// `true`) are directories.
pub fn validate_target_dir_chain(
    containment_root: Option<&Path>,
    target_dir: &Path,
    leaf: &Path,
    leaf_must_be_dir: bool,
) -> Result<()> {
    let norm_target = normalize(target_dir);
    let norm_leaf = normalize(leaf);
    if !norm_leaf.starts_with(&norm_target) {
        return Err(Error::usage(
            "target_dir.path_invalid",
            format!(
                "{} is not inside target directory {}",
                leaf.display(),
                target_dir.display()
            ),
        ));
    }

    let root_start = containment_root.and_then(|root| {
        let norm_root = normalize(root);
        if norm_target.starts_with(&norm_root) {
            Some(norm_root)
        } else {
            let canon_root = std::fs::canonicalize(root)
                .map(xqua_os::simplify_windows_verbatim)
                .ok()?;
            norm_target.starts_with(&canon_root).then_some(canon_root)
        }
    });

    let mut cur = match &root_start {
        Some(root) => root.clone(),
        None => norm_target.clone(),
    };

    if root_start.is_none() {
        check_chain_component(&cur, cur == norm_leaf, leaf_must_be_dir)?;
    }

    let suffix = match &root_start {
        Some(root) => norm_leaf.strip_prefix(root).unwrap_or(Path::new("")),
        None => norm_leaf
            .strip_prefix(&norm_target)
            .unwrap_or(Path::new("")),
    };

    for comp in suffix.components() {
        cur.push(comp.as_os_str());
        if !check_chain_component(&cur, cur == norm_leaf, leaf_must_be_dir)? {
            break;
        }
    }

    Ok(())
}

/// Returns `Ok(true)` if the component exists and passed checks, `Ok(false)` if
/// it does not exist yet.
fn check_chain_component(path: &Path, is_leaf: bool, leaf_must_be_dir: bool) -> Result<bool> {
    let Some(st) = xqua_os::file_stat(path).map_err(|e| Error::from_io("target_dir.stat", e))?
    else {
        return Ok(false);
    };
    if st.is_symlink {
        return Err(Error::operational(
            "target_dir.symlink_refused",
            format!("{} is a symlink", path.display()),
        ));
    }
    if (!is_leaf || leaf_must_be_dir) && !st.is_dir {
        return Err(Error::operational(
            "target_dir.not_directory",
            format!("{} is not a directory", path.display()),
        ));
    }
    Ok(true)
}
