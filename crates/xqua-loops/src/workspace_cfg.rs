//! Workspace `xqua.toml` `[loops]` parsing, comment-preserving pinning via
//! `toml_edit`, `loops.workspace.json` fallback, and Cursor model profile
//! resolution.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    str::FromStr,
};

use toml_edit::{Array, DocumentMut, Item, Table, Value, value};
use xqua_os::{Error, Host, Result};

use crate::{
    model::{AgentsMdMode, BudgetOverrides, PackHash, PackName, ProjectionTarget},
    pack::parse_toml_budgets,
};

/// One named Cursor seat profile from `[loops.profiles.<name>]` or `loops.workspace.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeatProfile {
    pub default_model: Option<String>,
    pub allowed_seats: Vec<String>,
    pub forbidden_seats: Vec<String>,
    pub models: BTreeMap<String, String>,
}

/// Parsed workspace `[loops]` configuration from `xqua.toml` plus optional
/// `loops.workspace.json` fallback for Cursor models/profiles.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkspaceLoopsConfig {
    pub name: Option<PackName>,
    pub sha256: Option<PackHash>,
    pub targets: Vec<ProjectionTarget>,
    pub agents_md: Option<AgentsMdMode>,
    pub profile: Option<String>,
    pub budgets: BudgetOverrides,
    pub cursor_models: BTreeMap<String, String>,
    pub profiles: BTreeMap<String, SeatProfile>,
    pub fallback_default_profile: Option<String>,
    pub has_toml_cursor_config: bool,
}

/// Resolved Cursor agent model overrides and active profile name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedCursorModels {
    pub active_profile: Option<String>,
    pub models: BTreeMap<String, String>,
}

/// Normalize a workspace root path and ensure it is not a symlink.
pub fn resolve_workspace_root(host: &Host<'_>, workspace: &Path) -> Result<PathBuf> {
    let root = xqua_os::simplify_windows_verbatim(workspace.to_path_buf());
    if host
        .fs
        .is_symlink(&root)
        .map_err(|e| Error::from_io("loops.io", e))?
    {
        return Err(Error::operational(
            "loops.symlink_forbidden",
            format!("workspace root {} must not be a symlink", root.display()),
        ));
    }
    let meta = host.fs.metadata(&root).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::operational(
                "loops.config_invalid",
                format!("workspace directory {} does not exist", root.display()),
            )
        } else {
            Error::from_io("loops.io", e)
        }
    })?;
    if !meta.is_dir {
        return Err(Error::operational(
            "loops.config_invalid",
            format!("workspace path {} is not a directory", root.display()),
        ));
    }
    Ok(root)
}

/// Pre-validate workspace `xqua.toml` (and check symlinks) before acquiring
/// store locks during `install`. Returns `Ok(Some(cfg))` when `xqua.toml` exists.
pub fn load_workspace_loops_config(
    host: &Host<'_>,
    workspace_root: &Path,
) -> Result<Option<WorkspaceLoopsConfig>> {
    let xqua_toml = workspace_root.join("xqua.toml");
    if host
        .fs
        .is_symlink(&xqua_toml)
        .map_err(|e| Error::from_io("loops.io", e))?
    {
        return Err(Error::operational(
            "loops.symlink_forbidden",
            format!("{} must not be a symlink", xqua_toml.display()),
        ));
    }
    let raw = match host.fs.metadata(&xqua_toml) {
        Ok(m) if !m.is_dir => {
            if !host
                .fs
                .is_regular_file(&xqua_toml)
                .map_err(|e| Error::from_io("loops.io", e))?
            {
                return Err(Error::operational(
                    "loops.invalid_path",
                    format!("{} is not a regular file", xqua_toml.display()),
                ));
            }
            host.fs
                .read(&xqua_toml)
                .map_err(|e| Error::from_io("loops.io", e))?
        }
        Ok(_) => {
            return Err(Error::operational(
                "loops.config_invalid",
                format!("{} is a directory, expected file", xqua_toml.display()),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::from_io("loops.io", e)),
    };
    let text = std::str::from_utf8(&raw).map_err(|_| {
        Error::operational(
            "loops.invalid_utf8",
            format!("{} is not valid UTF-8", xqua_toml.display()),
        )
    })?;
    let doc = DocumentMut::from_str(text).map_err(|e| {
        Error::operational("loops.config_invalid", format!("invalid xqua.toml: {e}"))
    })?;
    let cfg = parse_xqua_toml_loops(&doc)?;
    Ok(Some(cfg))
}

/// Load `xqua.toml` `[loops]` and apply `loops.workspace.json` fallback when
/// neither `[loops.cursor_models]` nor `[loops.profiles]` is set in `xqua.toml`.
pub fn load_effective_workspace_config(
    host: &Host<'_>,
    workspace_root: &Path,
) -> Result<WorkspaceLoopsConfig> {
    let mut cfg = load_workspace_loops_config(host, workspace_root)?.unwrap_or_default();
    if !cfg.has_toml_cursor_config {
        let ws_json = workspace_root.join("loops.workspace.json");
        if host
            .fs
            .is_symlink(&ws_json)
            .map_err(|e| Error::from_io("loops.io", e))?
        {
            return Err(Error::operational(
                "loops.symlink_forbidden",
                format!("{} must not be a symlink", ws_json.display()),
            ));
        }
        match host.fs.metadata(&ws_json) {
            Ok(m) if !m.is_dir => {
                if !host
                    .fs
                    .is_regular_file(&ws_json)
                    .map_err(|e| Error::from_io("loops.io", e))?
                {
                    return Err(Error::operational(
                        "loops.invalid_path",
                        format!("{} is not a regular file", ws_json.display()),
                    ));
                }
                let bytes = host
                    .fs
                    .read(&ws_json)
                    .map_err(|e| Error::from_io("loops.io", e))?;
                let text = std::str::from_utf8(&bytes).map_err(|_| {
                    Error::operational(
                        "loops.invalid_utf8",
                        format!("{} is not valid UTF-8", ws_json.display()),
                    )
                })?;
                apply_loops_workspace_json(text, &mut cfg)?;
            }
            Ok(_) => {
                return Err(Error::operational(
                    "loops.config_invalid",
                    format!("{} is a directory, expected file", ws_json.display()),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::from_io("loops.io", e)),
        }
    }
    Ok(cfg)
}

fn parse_xqua_toml_loops(doc: &DocumentMut) -> Result<WorkspaceLoopsConfig> {
    let Some(item) = doc.get("loops") else {
        return Ok(WorkspaceLoopsConfig::default());
    };
    let table = item.as_table().ok_or_else(|| {
        Error::operational(
            "loops.config_invalid",
            "[loops] in xqua.toml must be a table",
        )
    })?;
    for (key, _) in table.iter() {
        if !matches!(
            key,
            "schema"
                | "name"
                | "sha256"
                | "targets"
                | "agents_md"
                | "profile"
                | "budgets"
                | "cursor_models"
                | "profiles"
        ) {
            return Err(Error::operational(
                "loops.config_invalid",
                format!("unknown key {key:?} in [loops] of xqua.toml"),
            ));
        }
    }

    if let Some(schema_item) = table.get("schema") {
        let schema = schema_item.as_integer().ok_or_else(|| {
            Error::operational("loops.config_invalid", "[loops].schema must be integer 1")
        })?;
        if schema != 1 {
            return Err(Error::operational(
                "loops.config_invalid",
                format!("[loops].schema {schema} is unsupported; only 1 is supported"),
            ));
        }
    } else {
        return Err(Error::operational(
            "loops.config_invalid",
            "[loops] requires schema = 1",
        ));
    }

    let mut cfg = WorkspaceLoopsConfig::default();

    if let Some(name_item) = table.get("name") {
        let raw = name_item.as_str().ok_or_else(|| {
            Error::operational("loops.config_invalid", "[loops].name must be a string")
        })?;
        cfg.name = Some(PackName::parse(raw)?);
    }

    if let Some(sha_item) = table.get("sha256") {
        let raw = sha_item.as_str().ok_or_else(|| {
            Error::operational("loops.config_invalid", "[loops].sha256 must be a string")
        })?;
        cfg.sha256 = Some(PackHash::parse(raw).map_err(|_| {
            Error::operational(
                "loops.config_invalid",
                format!("[loops].sha256 must be 64 lowercase hex chars, got {raw:?}"),
            )
        })?);
    }

    if let Some(targets_item) = table.get("targets") {
        let arr = targets_item.as_array().ok_or_else(|| {
            Error::operational(
                "loops.config_invalid",
                "[loops].targets must be an array of strings",
            )
        })?;
        for elem in arr.iter() {
            let s = elem.as_str().ok_or_else(|| {
                Error::operational(
                    "loops.config_invalid",
                    "[loops].targets entries must be strings",
                )
            })?;
            let parsed = ProjectionTarget::parse(s).map_err(|_| {
                Error::operational(
                    "loops.config_invalid",
                    format!("unknown target {s:?} in [loops].targets"),
                )
            })?;
            if !cfg.targets.contains(&parsed) {
                cfg.targets.push(parsed);
            }
        }
    }

    if let Some(mode_item) = table.get("agents_md") {
        let s = mode_item.as_str().ok_or_else(|| {
            Error::operational("loops.config_invalid", "[loops].agents_md must be a string")
        })?;
        cfg.agents_md = Some(AgentsMdMode::parse(s).map_err(|_| {
            Error::operational(
                "loops.config_invalid",
                format!("invalid [loops].agents_md {s:?}; expected seed or managed"),
            )
        })?);
    }

    if let Some(profile_item) = table.get("profile") {
        let s = profile_item
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Error::operational(
                    "loops.config_invalid",
                    "[loops].profile must be a non-empty string",
                )
            })?;
        cfg.profile = Some(s.to_string());
    }

    if let Some(budgets_item) = table.get("budgets") {
        let btable = budgets_item.as_table().ok_or_else(|| {
            Error::operational("loops.config_invalid", "[loops.budgets] must be a table")
        })?;
        cfg.budgets = parse_toml_budgets(btable, "loops.config_invalid")?;
    }

    if let Some(cm_item) = table.get("cursor_models") {
        let cm_table = cm_item.as_table().ok_or_else(|| {
            Error::operational(
                "loops.config_invalid",
                "[loops.cursor_models] must be a table",
            )
        })?;
        cfg.has_toml_cursor_config = true;
        for (agent, val) in cm_table.iter() {
            let model = val.as_str().ok_or_else(|| {
                Error::operational(
                    "loops.config_invalid",
                    format!("[loops.cursor_models].{agent} must be a string"),
                )
            })?;
            cfg.cursor_models
                .insert(agent.to_string(), model.to_string());
        }
    }

    if let Some(profiles_item) = table.get("profiles") {
        let ptable = profiles_item.as_table().ok_or_else(|| {
            Error::operational("loops.config_invalid", "[loops.profiles] must be a table")
        })?;
        cfg.has_toml_cursor_config = true;
        for (pname, pitem) in ptable.iter() {
            let prof_table = pitem.as_table().ok_or_else(|| {
                Error::operational(
                    "loops.config_invalid",
                    format!("[loops.profiles.{pname}] must be a table"),
                )
            })?;
            cfg.profiles
                .insert(pname.to_string(), parse_toml_profile(pname, prof_table)?);
        }
    }

    Ok(cfg)
}

fn parse_toml_profile(pname: &str, table: &Table) -> Result<SeatProfile> {
    for (key, _) in table.iter() {
        if !matches!(
            key,
            "default_model" | "allowed_seats" | "forbidden_seats" | "models"
        ) {
            return Err(Error::operational(
                "loops.config_invalid",
                format!("unknown key {key:?} in [loops.profiles.{pname}]"),
            ));
        }
    }
    let default_model = match table.get("default_model") {
        None => None,
        Some(item) => Some(
            item.as_str()
                .ok_or_else(|| {
                    Error::operational(
                        "loops.config_invalid",
                        format!("[loops.profiles.{pname}].default_model must be a string"),
                    )
                })?
                .to_string(),
        ),
    };
    let allowed_seats = parse_toml_str_array(
        table.get("allowed_seats"),
        &format!("[loops.profiles.{pname}].allowed_seats"),
    )?;
    let forbidden_seats = parse_toml_str_array(
        table.get("forbidden_seats"),
        &format!("[loops.profiles.{pname}].forbidden_seats"),
    )?;
    let mut models = BTreeMap::new();
    if let Some(mitem) = table.get("models") {
        let mtable = mitem.as_table().ok_or_else(|| {
            Error::operational(
                "loops.config_invalid",
                format!("[loops.profiles.{pname}.models] must be a table"),
            )
        })?;
        for (seat, val) in mtable.iter() {
            let model = val.as_str().ok_or_else(|| {
                Error::operational(
                    "loops.config_invalid",
                    format!("[loops.profiles.{pname}.models].{seat} must be a string"),
                )
            })?;
            models.insert(seat.to_string(), model.to_string());
        }
    }
    Ok(SeatProfile {
        default_model,
        allowed_seats,
        forbidden_seats,
        models,
    })
}

fn parse_toml_str_array(item: Option<&Item>, field: &str) -> Result<Vec<String>> {
    let Some(item) = item else {
        return Ok(Vec::new());
    };
    let arr = item.as_array().ok_or_else(|| {
        Error::operational("loops.config_invalid", format!("{field} must be an array"))
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for elem in arr.iter() {
        let s = elem.as_str().ok_or_else(|| {
            Error::operational(
                "loops.config_invalid",
                format!("{field} must contain only strings"),
            )
        })?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn apply_loops_workspace_json(text: &str, cfg: &mut WorkspaceLoopsConfig) -> Result<()> {
    let root: serde_json::Value = serde_json::from_str(text).map_err(|e| {
        Error::operational(
            "loops.config_invalid",
            format!("invalid loops.workspace.json: {e}"),
        )
    })?;
    let obj = root.as_object().ok_or_else(|| {
        Error::operational(
            "loops.config_invalid",
            "loops.workspace.json root must be a JSON object",
        )
    })?;

    if let Some(dp) = obj.get("defaultProfile")
        && !dp.is_null()
    {
        let s = dp.as_str().ok_or_else(|| {
            Error::operational(
                "loops.config_invalid",
                "loops.workspace.json defaultProfile must be a string",
            )
        })?;
        if !s.trim().is_empty() {
            cfg.fallback_default_profile = Some(s.to_string());
        }
    }

    if let Some(cm) = obj.get("cursorModels")
        && !cm.is_null()
    {
        let map = cm.as_object().ok_or_else(|| {
            Error::operational(
                "loops.config_invalid",
                "loops.workspace.json cursorModels must be an object",
            )
        })?;
        for (agent, val) in map {
            let model = val.as_str().ok_or_else(|| {
                Error::operational(
                    "loops.config_invalid",
                    format!("loops.workspace.json cursorModels.{agent} must be a string"),
                )
            })?;
            cfg.cursor_models.insert(agent.clone(), model.to_string());
        }
    }

    if let Some(profs) = obj.get("profiles")
        && !profs.is_null()
    {
        let map = profs.as_object().ok_or_else(|| {
            Error::operational(
                "loops.config_invalid",
                "loops.workspace.json profiles must be an object",
            )
        })?;
        for (pname, pval) in map {
            let pobj = pval.as_object().ok_or_else(|| {
                Error::operational(
                    "loops.config_invalid",
                    format!("loops.workspace.json profiles.{pname} must be an object"),
                )
            })?;
            let default_model = match pobj.get("defaultModel") {
                None | Some(serde_json::Value::Null) => None,
                Some(v) => Some(
                    v.as_str()
                        .ok_or_else(|| {
                            Error::operational(
                                "loops.config_invalid",
                                format!("profiles.{pname}.defaultModel must be a string"),
                            )
                        })?
                        .to_string(),
                ),
            };
            let allowed_seats = parse_json_str_array(
                pobj.get("allowedSeats"),
                &format!("profiles.{pname}.allowedSeats"),
            )?;
            let forbidden_seats = parse_json_str_array(
                pobj.get("forbiddenSeats"),
                &format!("profiles.{pname}.forbiddenSeats"),
            )?;
            let mut models = BTreeMap::new();
            if let Some(mval) = pobj.get("models")
                && !mval.is_null()
            {
                let mobj = mval.as_object().ok_or_else(|| {
                    Error::operational(
                        "loops.config_invalid",
                        format!("profiles.{pname}.models must be an object"),
                    )
                })?;
                for (seat, mv) in mobj {
                    let s = mv.as_str().ok_or_else(|| {
                        Error::operational(
                            "loops.config_invalid",
                            format!("profiles.{pname}.models.{seat} must be a string"),
                        )
                    })?;
                    models.insert(seat.clone(), s.to_string());
                }
            }
            cfg.profiles.insert(
                pname.clone(),
                SeatProfile {
                    default_model,
                    allowed_seats,
                    forbidden_seats,
                    models,
                },
            );
        }
    }

    Ok(())
}

fn parse_json_str_array(val: Option<&serde_json::Value>, field: &str) -> Result<Vec<String>> {
    let Some(val) = val else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let arr = val.as_array().ok_or_else(|| {
        Error::operational("loops.config_invalid", format!("{field} must be an array"))
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for elem in arr {
        let s = elem.as_str().ok_or_else(|| {
            Error::operational(
                "loops.config_invalid",
                format!("{field} must contain only strings"),
            )
        })?;
        out.push(s.to_string());
    }
    Ok(out)
}

/// Resolve Cursor model assignments per `configure.mjs` and L8 rules.
pub fn resolve_cursor_models(
    cfg: &WorkspaceLoopsConfig,
    cli_profile: Option<&str>,
    known_agents: &[String],
) -> Result<ResolvedCursorModels> {
    let known: BTreeSet<&str> = known_agents.iter().map(String::as_str).collect();
    let explicit_profile = cli_profile.or(cfg.profile.as_deref());
    let profile_name = explicit_profile.or(cfg.fallback_default_profile.as_deref());

    if let Some(req) = explicit_profile
        && !cfg.profiles.contains_key(req)
    {
        return Err(Error::usage(
            "loops.unknown_profile",
            format!("unknown seat profile {req:?}"),
        ));
    }

    let Some(active_name) = profile_name.filter(|p| cfg.profiles.contains_key(*p)) else {
        for agent in cfg.cursor_models.keys() {
            if !known.contains(agent.as_str()) {
                return Err(Error::operational(
                    "loops.unknown_agent",
                    format!("unknown agent {agent:?} in cursor_models"),
                ));
            }
        }
        return Ok(ResolvedCursorModels {
            active_profile: None,
            models: cfg.cursor_models.clone(),
        });
    };

    let profile = &cfg.profiles[active_name];
    for seat in profile
        .allowed_seats
        .iter()
        .chain(profile.forbidden_seats.iter())
        .chain(profile.models.keys())
    {
        if !known.contains(seat.as_str()) {
            return Err(Error::operational(
                "loops.unknown_agent",
                format!("unknown agent {seat:?} in profile {active_name:?}"),
            ));
        }
    }

    let allowed_set: BTreeSet<&str> = profile.allowed_seats.iter().map(String::as_str).collect();
    let forbidden_set: BTreeSet<&str> =
        profile.forbidden_seats.iter().map(String::as_str).collect();

    if let Some(overlap) = allowed_set.intersection(&forbidden_set).next() {
        return Err(Error::operational(
            "loops.config_invalid",
            format!(
                "profile {active_name:?} lists {overlap:?} in both allowed_seats and forbidden_seats"
            ),
        ));
    }

    for (seat, model) in &profile.models {
        if forbidden_set.contains(seat.as_str()) && !model.is_empty() && model != "inherit" {
            return Err(Error::operational(
                "loops.forbidden_seat_override",
                format!("profile {active_name:?} forbids non-inherit model override on {seat:?}"),
            ));
        }
    }

    let mut resolved = BTreeMap::new();
    let default_model = profile.default_model.as_deref().filter(|s| !s.is_empty());
    for name in known_agents {
        if let Some(model) = profile.models.get(name).filter(|m| !m.is_empty()) {
            resolved.insert(name.clone(), model.clone());
        } else if !forbidden_set.contains(name.as_str())
            && let Some(dm) = default_model
        {
            resolved.insert(name.clone(), dm.to_string());
        }
    }

    Ok(ResolvedCursorModels {
        active_profile: Some(active_name.to_string()),
        models: resolved,
    })
}

/// Pin `[loops].schema = 1`, `[loops].name = alias`, and `[loops].sha256 = hash`
/// inside `<workspace>/xqua.toml` atomically (staged in `workspace_root`),
/// preserving comments, sibling tables, and other `[loops]` keys.
pub fn pin_workspace_pack(
    host: &Host<'_>,
    workspace_root: &Path,
    alias: &PackName,
    hash: &PackHash,
) -> Result<PathBuf> {
    let xqua_toml = workspace_root.join("xqua.toml");
    if host
        .fs
        .is_symlink(&xqua_toml)
        .map_err(|e| Error::from_io("loops.io", e))?
    {
        return Err(Error::operational(
            "loops.symlink_forbidden",
            format!("{} must not be a symlink", xqua_toml.display()),
        ));
    }

    let mut doc = match host.fs.read(&xqua_toml) {
        Ok(bytes) => {
            let text = std::str::from_utf8(&bytes).map_err(|_| {
                Error::operational(
                    "loops.invalid_utf8",
                    format!("{} is not valid UTF-8", xqua_toml.display()),
                )
            })?;
            DocumentMut::from_str(text).map_err(|e| {
                Error::operational("loops.config_invalid", format!("invalid xqua.toml: {e}"))
            })?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => minimal_workspace_doc(workspace_root),
        Err(e) => return Err(Error::from_io("loops.io", e)),
    };

    if let Some(existing) = doc.get("loops")
        && !existing.is_table()
    {
        return Err(Error::operational(
            "loops.config_invalid",
            "[loops] in xqua.toml must be a table",
        ));
    }
    if doc.get("loops").is_none() {
        doc["loops"] = Item::Table(Table::new());
    }
    let loops = doc["loops"].as_table_mut().expect("loops table ensured");
    loops["schema"] = value(1);
    loops["name"] = value(alias.as_str());
    loops["sha256"] = value(hash.as_str());

    let mut rendered = doc.to_string();
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    xqua_os::atomic_write_mode(
        host.fs,
        workspace_root,
        &xqua_toml,
        rendered.as_bytes(),
        0o644,
    )
    .map_err(|e| Error::from_io("loops.io", e))?;
    Ok(xqua_toml)
}

fn minimal_workspace_doc(workspace_root: &Path) -> DocumentMut {
    let raw_name = workspace_root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("workspace");
    let sanitized: String = raw_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let ws_name = if sanitized.is_empty() {
        "workspace".to_string()
    } else {
        sanitized
    };

    let mut doc = DocumentMut::new();
    let mut workspace = Table::new();
    workspace["schema"] = value(1);
    workspace["name"] = value(ws_name);
    workspace["members"] = Item::Value(Value::Array(Array::new()));
    doc["workspace"] = Item::Table(workspace);
    doc
}
