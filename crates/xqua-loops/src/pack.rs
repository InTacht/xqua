//! Source pack ingestion, canonical LF normalization, `xqua/loop-pack/v1`
//! SHA-256 digesting, manifest parsing (`loop.toml` / `plugin.json`), and
//! strict layout + frontmatter validation.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    str::FromStr,
};

use sha2::{Digest, Sha256};
use toml_edit::{DocumentMut, Item, Table};
use xqua_os::{Error, Host, Result};

use crate::{
    frontmatter::{ParsedAgent, ParsedRule, parse_agent_doc, parse_rule_doc, validate_skill_doc},
    model::{
        BudgetBytes, BudgetOverrides, ByteBudgets, FileManifestEntry, InstallCounts,
        MAX_CONFIGURABLE_BUDGET, MAX_DIR_DEPTH, MAX_PACK_FILES, MAX_SINGLE_FILE_BYTES,
        PACK_HASH_DOMAIN, PackHash, PackManifest, PackName, RelPosixPath,
    },
};

const TOP_LEVEL_FILES: &[&str] = &["loop.toml", "plugin.json", "AGENTS.md", "README.md"];
const TOP_LEVEL_DIRS: &[&str] = &["rules", "agents", "skills", "prompts", "assets"];

/// Fully validated, canonicalized loop pack held in memory.
#[derive(Clone, Debug)]
pub struct LoadedPack {
    pub manifest: PackManifest,
    pub files: BTreeMap<RelPosixPath, Vec<u8>>,
    pub skills: BTreeSet<String>,
    pub agents: Vec<ParsedAgent>,
    pub rules: Vec<ParsedRule>,
    pub prompts_count: usize,
    pub has_agents_md: bool,
    pub total_bytes: u64,
}

impl LoadedPack {
    /// Item counts for `InstallReport`.
    pub fn counts(&self) -> InstallCounts {
        InstallCounts {
            skills: self.skills.len(),
            agents: self.agents.len(),
            rules: self.rules.len(),
            prompts: self.prompts_count,
            files: self.files.len(),
        }
    }
}

/// Compute lowercase hex SHA-256 of raw bytes.
pub fn sha256_hex(bytes: &[u8]) -> PackHash {
    let digest = hex::encode(Sha256::digest(bytes));
    PackHash::parse(digest).expect("sha256 hex64")
}

/// Compute canonical `xqua/loop-pack/v1` SHA-256 over sorted `(rel_posix_path, bytes)`.
pub fn compute_pack_sha256(files: &BTreeMap<RelPosixPath, Vec<u8>>) -> PackHash {
    let mut hasher = Sha256::new();
    hasher.update(PACK_HASH_DOMAIN.as_bytes());
    hasher.update([0u8]);
    hasher.update((files.len() as u64).to_le_bytes());
    for (rel, bytes) in files {
        let p = rel.as_str().as_bytes();
        hasher.update((p.len() as u64).to_le_bytes());
        hasher.update(p);
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }
    let digest = hex::encode(hasher.finalize());
    PackHash::parse(digest).expect("sha256 hex64")
}

/// True when `rel` must be UTF-8 text (all non-`assets/**` files plus `assets/**/*.svg`).
pub fn is_text_payload_path(rel: &RelPosixPath) -> bool {
    if !rel.under("assets") {
        return true;
    }
    rel.as_str()
        .rsplit('.')
        .next()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("svg"))
}

/// Validate UTF-8 with zero NUL bytes and normalize `\r\n` to `\n`.
pub fn normalize_utf8_lf(path: &str, raw: &[u8]) -> Result<Vec<u8>> {
    if raw.contains(&0) {
        return Err(Error::operational(
            "loops.invalid_utf8",
            format!("{path}: text file contains NUL byte"),
        ));
    }
    let text = std::str::from_utf8(raw).map_err(|_| {
        Error::operational(
            "loops.invalid_utf8",
            format!("{path}: text file is not valid UTF-8"),
        )
    })?;
    if text.contains("\r\n") {
        Ok(text.replace("\r\n", "\n").into_bytes())
    } else {
        Ok(raw.to_vec())
    }
}

/// Walk, validate, normalize, hash, and parse a local source pack directory.
pub fn load_source_pack(host: &Host<'_>, source_root: &Path) -> Result<LoadedPack> {
    let source_root = xqua_os::simplify_windows_verbatim(source_root.to_path_buf());
    if host
        .fs
        .is_symlink(&source_root)
        .map_err(|e| Error::from_io("loops.io", e))?
    {
        return Err(Error::operational(
            "loops.symlink_forbidden",
            format!("pack root {} must not be a symlink", source_root.display()),
        ));
    }
    let root_meta = match host.fs.metadata(&source_root) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::operational(
                "loops.source_not_found",
                format!("pack source {} does not exist", source_root.display()),
            ));
        }
        Err(e) => return Err(Error::from_io("loops.io", e)),
    };
    if !root_meta.is_dir {
        return Err(Error::operational(
            "loops.source_not_found",
            format!("pack source {} is not a directory", source_root.display()),
        ));
    }

    let top_entries = host
        .fs
        .read_dir_strict(&source_root)
        .map_err(|e| map_dir_err("pack root", e))?;

    let mut files: BTreeMap<RelPosixPath, Vec<u8>> = BTreeMap::new();
    let mut folded_paths: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_skill_dirs: BTreeSet<String> = BTreeSet::new();
    let mut cumulative_bytes: u64 = 0;

    for entry in top_entries {
        let name = entry.name.as_str();
        let want_file = TOP_LEVEL_FILES.contains(&name);
        let want_dir = TOP_LEVEL_DIRS.contains(&name);
        if !want_file && !want_dir {
            continue;
        }
        let abs = source_root.join(name);
        if host
            .fs
            .is_symlink(&abs)
            .map_err(|e| Error::from_io("loops.io", e))?
        {
            return Err(Error::operational(
                "loops.symlink_forbidden",
                format!("symlink forbidden in pack source: {name}"),
            ));
        }
        if want_file {
            if entry.is_dir {
                return Err(Error::operational(
                    "loops.invalid_layout",
                    format!("expected file at pack root, found directory: {name}"),
                ));
            }
            if !host
                .fs
                .is_regular_file(&abs)
                .map_err(|e| Error::from_io("loops.io", e))?
            {
                return Err(Error::operational(
                    "loops.invalid_path",
                    format!("special file forbidden in pack source: {name}"),
                ));
            }
            let rel = RelPosixPath::parse(name)?;
            ingest_file(
                host,
                &abs,
                rel,
                &mut files,
                &mut folded_paths,
                &mut cumulative_bytes,
            )?;
        } else {
            if !entry.is_dir {
                return Err(Error::operational(
                    "loops.invalid_layout",
                    format!("expected directory at pack root, found file: {name}"),
                ));
            }
            walk_source_dir(
                host,
                &abs,
                name,
                1,
                &mut files,
                &mut folded_paths,
                &mut seen_skill_dirs,
                &mut cumulative_bytes,
            )?;
        }
    }

    validate_and_build_pack(files, &seen_skill_dirs)
}

#[allow(clippy::too_many_arguments)]
fn walk_source_dir(
    host: &Host<'_>,
    dir_abs: &Path,
    rel_prefix: &str,
    depth: usize,
    files: &mut BTreeMap<RelPosixPath, Vec<u8>>,
    folded_paths: &mut BTreeMap<String, String>,
    seen_skill_dirs: &mut BTreeSet<String>,
    cumulative_bytes: &mut u64,
) -> Result<()> {
    if depth > MAX_DIR_DEPTH {
        return Err(Error::operational(
            "loops.cap_exceeded",
            format!("pack directory depth exceeds {MAX_DIR_DEPTH} at {rel_prefix}"),
        ));
    }
    let entries = host
        .fs
        .read_dir_strict(dir_abs)
        .map_err(|e| map_dir_err(rel_prefix, e))?;
    for entry in entries {
        let abs = dir_abs.join(&entry.name);
        let rel_str = format!("{rel_prefix}/{}", entry.name);
        if host
            .fs
            .is_symlink(&abs)
            .map_err(|e| Error::from_io("loops.io", e))?
        {
            return Err(Error::operational(
                "loops.symlink_forbidden",
                format!("symlink forbidden in pack source: {rel_str}"),
            ));
        }
        let rel = RelPosixPath::parse(&rel_str)?;
        if entry.is_dir {
            if rel_prefix == "agents" || rel_prefix == "rules" {
                return Err(Error::operational(
                    "loops.invalid_layout",
                    format!("nested directory forbidden under {rel_prefix}/: {rel_str}"),
                ));
            }
            if rel_prefix == "skills" {
                seen_skill_dirs.insert(entry.name.clone());
            }
            walk_source_dir(
                host,
                &abs,
                rel.as_str(),
                depth + 1,
                files,
                folded_paths,
                seen_skill_dirs,
                cumulative_bytes,
            )?;
        } else {
            if !host
                .fs
                .is_regular_file(&abs)
                .map_err(|e| Error::from_io("loops.io", e))?
            {
                return Err(Error::operational(
                    "loops.invalid_path",
                    format!("special file forbidden in pack source: {rel_str}"),
                ));
            }
            ingest_file(host, &abs, rel, files, folded_paths, cumulative_bytes)?;
        }
    }
    Ok(())
}

fn ingest_file(
    host: &Host<'_>,
    abs: &Path,
    rel: RelPosixPath,
    files: &mut BTreeMap<RelPosixPath, Vec<u8>>,
    folded_paths: &mut BTreeMap<String, String>,
    cumulative_bytes: &mut u64,
) -> Result<()> {
    if files.len() >= MAX_PACK_FILES {
        return Err(Error::operational(
            "loops.cap_exceeded",
            format!("pack exceeds MAX_PACK_FILES ({MAX_PACK_FILES})"),
        ));
    }
    let folded = rel.as_str().to_lowercase();
    if let Some(prev) = folded_paths.insert(folded, rel.as_str().to_string()) {
        return Err(Error::operational(
            "loops.case_collision",
            format!("case-folding path collision between {prev:?} and {rel:?}"),
        ));
    }
    let meta = host
        .fs
        .metadata(abs)
        .map_err(|e| Error::from_io("loops.io", e))?;
    if meta.len > MAX_SINGLE_FILE_BYTES {
        return Err(Error::operational(
            "loops.cap_exceeded",
            format!(
                "{rel}: size {} exceeds MAX_SINGLE_FILE_BYTES ({MAX_SINGLE_FILE_BYTES})",
                meta.len
            ),
        ));
    }
    if cumulative_bytes.saturating_add(meta.len) > MAX_CONFIGURABLE_BUDGET {
        return Err(Error::operational(
            "loops.cap_exceeded",
            format!(
                "pack cumulative ingest size exceeds MAX_CONFIGURABLE_BUDGET ({MAX_CONFIGURABLE_BUDGET})"
            ),
        ));
    }
    let raw = host
        .fs
        .read(abs)
        .map_err(|e| Error::from_io("loops.io", e))?;
    let raw_len = raw.len() as u64;
    if raw_len > MAX_SINGLE_FILE_BYTES {
        return Err(Error::operational(
            "loops.cap_exceeded",
            format!(
                "{rel}: size {raw_len} exceeds MAX_SINGLE_FILE_BYTES ({MAX_SINGLE_FILE_BYTES})"
            ),
        ));
    }
    *cumulative_bytes = cumulative_bytes.saturating_add(raw_len);
    if *cumulative_bytes > MAX_CONFIGURABLE_BUDGET {
        return Err(Error::operational(
            "loops.cap_exceeded",
            format!(
                "pack cumulative ingest size exceeds MAX_CONFIGURABLE_BUDGET ({MAX_CONFIGURABLE_BUDGET})"
            ),
        ));
    }

    let stored = if is_text_payload_path(&rel) {
        normalize_utf8_lf(rel.as_str(), &raw)?
    } else {
        raw
    };
    files.insert(rel, stored);
    Ok(())
}

fn map_dir_err(ctx: &str, err: std::io::Error) -> Error {
    if err.kind() == std::io::ErrorKind::InvalidData {
        Error::operational(
            "loops.invalid_path",
            format!("{ctx}: directory contains a non-UTF-8 filename"),
        )
    } else {
        Error::from_io("loops.io", err)
    }
}

/// Validate manifest, layout, frontmatter, case collisions, and build a `LoadedPack`
/// from canonical payload bytes (used by both `install` and store `verify`/`sync`).
pub fn validate_and_build_pack(
    files: BTreeMap<RelPosixPath, Vec<u8>>,
    extra_skill_dirs: &BTreeSet<String>,
) -> Result<LoadedPack> {
    if files.len() > MAX_PACK_FILES {
        return Err(Error::operational(
            "loops.cap_exceeded",
            format!("pack exceeds MAX_PACK_FILES ({MAX_PACK_FILES})"),
        ));
    }

    let mut folded_paths: BTreeMap<String, String> = BTreeMap::new();
    let mut total_bytes: u64 = 0;
    let mut manifest_files: BTreeMap<RelPosixPath, FileManifestEntry> = BTreeMap::new();
    let mut skill_dirs: BTreeSet<String> = extra_skill_dirs.clone();
    let mut agents: Vec<ParsedAgent> = Vec::new();
    let mut agent_names: BTreeSet<String> = BTreeSet::new();
    let mut rules: Vec<ParsedRule> = Vec::new();
    let mut prompts_count: usize = 0;
    let mut has_agents_md = false;

    for (rel, bytes) in &files {
        let len = bytes.len() as u64;
        if len > MAX_SINGLE_FILE_BYTES {
            return Err(Error::operational(
                "loops.cap_exceeded",
                format!("{rel}: size {len} exceeds MAX_SINGLE_FILE_BYTES"),
            ));
        }
        total_bytes = total_bytes.saturating_add(len);
        if total_bytes > MAX_CONFIGURABLE_BUDGET {
            return Err(Error::operational(
                "loops.cap_exceeded",
                "pack total size exceeds MAX_CONFIGURABLE_BUDGET",
            ));
        }
        let folded = rel.as_str().to_lowercase();
        if let Some(prev) = folded_paths.insert(folded, rel.as_str().to_string()) {
            return Err(Error::operational(
                "loops.case_collision",
                format!("case-folding path collision between {prev:?} and {rel:?}"),
            ));
        }
        if is_text_payload_path(rel) && (bytes.contains(&0) || std::str::from_utf8(bytes).is_err())
        {
            return Err(Error::operational(
                "loops.invalid_utf8",
                format!("{rel}: invalid UTF-8 or NUL byte in text file"),
            ));
        }
        manifest_files.insert(
            rel.clone(),
            FileManifestEntry {
                len,
                sha256: sha256_hex(bytes),
            },
        );

        let p = rel.as_str();
        let segs: Vec<&str> = rel.segments().collect();
        match segs.first().copied() {
            Some("skills") => {
                if segs.len() < 3 {
                    return Err(Error::operational(
                        "loops.invalid_layout",
                        format!("loose file directly under skills/ is forbidden: {p}"),
                    ));
                }
                skill_dirs.insert(segs[1].to_string());
            }
            Some("agents") => {
                if segs.len() != 2 || !segs[1].ends_with(".md") {
                    return Err(Error::operational(
                        "loops.invalid_layout",
                        format!("agents/ must contain only top-level .md files, found: {p}"),
                    ));
                }
                let text = std::str::from_utf8(bytes).expect("validated utf8");
                let parsed = parse_agent_doc(p, segs[1], text)?;
                if !agent_names.insert(parsed.name.as_str().to_string()) {
                    return Err(Error::operational(
                        "loops.invalid_frontmatter",
                        format!("duplicate agent name {:?} in {p}", parsed.name.as_str()),
                    ));
                }
                agents.push(parsed);
            }
            Some("rules") => {
                if segs.len() != 2 || !segs[1].ends_with(".md") {
                    return Err(Error::operational(
                        "loops.invalid_layout",
                        format!("rules/ must contain only top-level .md files, found: {p}"),
                    ));
                }
                let text = std::str::from_utf8(bytes).expect("validated utf8");
                let parsed = parse_rule_doc(p, segs[1], text)?;
                rules.push(parsed);
            }
            Some("prompts") => {
                if !p.ends_with(".md") {
                    return Err(Error::operational(
                        "loops.invalid_layout",
                        format!("prompts/ must contain only .md files, found: {p}"),
                    ));
                }
                if bytes.is_empty() {
                    return Err(Error::operational(
                        "loops.invalid_layout",
                        format!("prompt file must be non-empty: {p}"),
                    ));
                }
                prompts_count += 1;
            }
            _ => {
                if p == "AGENTS.md" {
                    has_agents_md = true;
                }
            }
        }
    }

    for skill_name in &skill_dirs {
        let skill_md_path = RelPosixPath::parse(format!("skills/{skill_name}/SKILL.md"))?;
        let Some(bytes) = files.get(&skill_md_path) else {
            return Err(Error::operational(
                "loops.invalid_layout",
                format!("missing required skills/{skill_name}/SKILL.md"),
            ));
        };
        let text = std::str::from_utf8(bytes).map_err(|_| {
            Error::operational(
                "loops.invalid_utf8",
                format!("{skill_md_path}: invalid UTF-8"),
            )
        })?;
        validate_skill_doc(skill_md_path.as_str(), skill_name, text)?;
    }

    if skill_dirs.is_empty()
        && agents.is_empty()
        && rules.is_empty()
        && prompts_count == 0
        && !has_agents_md
    {
        return Err(Error::operational(
            "loops.empty_pack",
            "pack contains zero skills, agents, rules, prompts, and no AGENTS.md",
        ));
    }

    let (name, version, description, budgets) = parse_pack_manifest(&files)?;
    let sha256 = compute_pack_sha256(&files);
    let manifest = PackManifest {
        schema: 1,
        name,
        version,
        description,
        sha256,
        budgets,
        files: manifest_files,
    };

    Ok(LoadedPack {
        manifest,
        files,
        skills: skill_dirs,
        agents,
        rules,
        prompts_count,
        has_agents_md,
        total_bytes,
    })
}

fn parse_pack_manifest(
    files: &BTreeMap<RelPosixPath, Vec<u8>>,
) -> Result<(PackName, String, String, ByteBudgets)> {
    let loop_toml_key = RelPosixPath::parse("loop.toml").expect("loop.toml");
    let plugin_json_key = RelPosixPath::parse("plugin.json").expect("plugin.json");

    if let Some(bytes) = files.get(&loop_toml_key) {
        let text = std::str::from_utf8(bytes).map_err(|_| {
            Error::operational("loops.invalid_utf8", "loop.toml is not valid UTF-8")
        })?;
        return parse_loop_toml(text);
    }
    if let Some(bytes) = files.get(&plugin_json_key) {
        let text = std::str::from_utf8(bytes).map_err(|_| {
            Error::operational("loops.invalid_utf8", "plugin.json is not valid UTF-8")
        })?;
        return parse_plugin_json(text);
    }
    Err(Error::operational(
        "loops.manifest_missing",
        "pack must contain loop.toml or plugin.json at its root",
    ))
}

fn parse_loop_toml(text: &str) -> Result<(PackName, String, String, ByteBudgets)> {
    let doc = DocumentMut::from_str(text).map_err(|e| {
        Error::operational("loops.manifest_invalid", format!("invalid loop.toml: {e}"))
    })?;
    for (key, _) in doc.iter() {
        if !matches!(
            key,
            "schema" | "name" | "version" | "description" | "budgets"
        ) {
            return Err(Error::operational(
                "loops.manifest_invalid",
                format!("unknown key {key:?} in loop.toml"),
            ));
        }
    }
    let schema = doc
        .get("schema")
        .and_then(Item::as_integer)
        .ok_or_else(|| {
            Error::operational(
                "loops.manifest_invalid",
                "loop.toml requires integer schema = 1",
            )
        })?;
    if schema != 1 {
        return Err(Error::operational(
            "loops.manifest_invalid",
            format!("loop.toml schema {schema} is unsupported; only 1 is supported"),
        ));
    }
    let name_raw = doc.get("name").and_then(Item::as_str).ok_or_else(|| {
        Error::operational("loops.manifest_invalid", "loop.toml requires string 'name'")
    })?;
    let name = PackName::parse(name_raw)?;
    let version = doc
        .get("version")
        .and_then(Item::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Error::operational(
                "loops.manifest_invalid",
                "loop.toml requires non-empty string 'version'",
            )
        })?
        .to_string();
    let description = match doc.get("description") {
        None => String::new(),
        Some(item) => item
            .as_str()
            .ok_or_else(|| {
                Error::operational(
                    "loops.manifest_invalid",
                    "loop.toml 'description' must be a string",
                )
            })?
            .to_string(),
    };
    let budgets = match doc.get("budgets") {
        None => ByteBudgets::default(),
        Some(item) => {
            let table = item.as_table().ok_or_else(|| {
                Error::operational(
                    "loops.manifest_invalid",
                    "loop.toml [budgets] must be a table",
                )
            })?;
            parse_toml_budgets(table, "loops.manifest_invalid")?.apply(ByteBudgets::default())
        }
    };
    Ok((name, version, description, budgets))
}

fn parse_plugin_json(text: &str) -> Result<(PackName, String, String, ByteBudgets)> {
    let val: serde_json::Value = serde_json::from_str(text).map_err(|e| {
        Error::operational(
            "loops.manifest_invalid",
            format!("invalid plugin.json: {e}"),
        )
    })?;
    let obj = val.as_object().ok_or_else(|| {
        Error::operational(
            "loops.manifest_invalid",
            "plugin.json root must be a JSON object",
        )
    })?;
    let name_raw = obj
        .get("name")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            Error::operational(
                "loops.manifest_invalid",
                "plugin.json requires string 'name'",
            )
        })?;
    let name = PackName::parse(name_raw)?;
    let version = obj
        .get("version")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Error::operational(
                "loops.manifest_invalid",
                "plugin.json requires non-empty string 'version'",
            )
        })?
        .to_string();
    let description = match obj.get("description") {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(v) => v
            .as_str()
            .ok_or_else(|| {
                Error::operational(
                    "loops.manifest_invalid",
                    "plugin.json 'description' must be a string",
                )
            })?
            .to_string(),
    };
    Ok((name, version, description, ByteBudgets::default()))
}

/// Parse a TOML `[budgets]` / `[loops.budgets]` table strictly, rejecting unknown keys,
/// non-integers, negative `i64` values, `0`, and values above `64 MiB`.
pub fn parse_toml_budgets(table: &Table, err_code: &'static str) -> Result<BudgetOverrides> {
    let mut out = BudgetOverrides::default();
    for (key, item) in table.iter() {
        let raw = item.as_integer().ok_or_else(|| {
            Error::operational(err_code, format!("budget {key:?} must be an integer"))
        })?;
        if raw <= 0 {
            return Err(Error::operational(
                err_code,
                format!("budget {key:?} must be >= 1, got {raw}"),
            ));
        }
        let val = BudgetBytes::new(raw as u64).map_err(|msg| Error::operational(err_code, msg))?;
        match key {
            "max_prompt_bytes" => out.max_prompt_bytes = Some(val),
            "max_skill_bytes" => out.max_skill_bytes = Some(val),
            "max_skill_total_bytes" => out.max_skill_total_bytes = Some(val),
            "max_agent_bytes" => out.max_agent_bytes = Some(val),
            "max_rule_bytes" => out.max_rule_bytes = Some(val),
            "max_agents_md_bytes" => out.max_agents_md_bytes = Some(val),
            "max_pack_total_bytes" => out.max_pack_total_bytes = Some(val),
            other => {
                return Err(Error::operational(
                    err_code,
                    format!("unknown budget key {other:?}"),
                ));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn test_windows_verbatim_path_normalization() {
        let normal = PathBuf::from(r"\\?\C:\repo\loops");
        assert_eq!(
            xqua_os::simplify_windows_verbatim(normal),
            PathBuf::from(r"C:\repo\loops")
        );
        let unc = PathBuf::from(r"\\?\UNC\server\share\loops");
        assert_eq!(
            xqua_os::simplify_windows_verbatim(unc),
            PathBuf::from(r"\\server\share\loops")
        );
        // Reserved names or trailing dot stay verbatim.
        let reserved = PathBuf::from(r"\\?\C:\repo\CON");
        assert_eq!(
            xqua_os::simplify_windows_verbatim(reserved.clone()),
            reserved
        );
    }

    #[test]
    fn test_rejects_negative_and_zero_toml_budgets() {
        let neg =
            "schema = 1\nname = \"loops\"\nversion = \"1.0.0\"\n[budgets]\nmax_rule_bytes = -5\n";
        let err = parse_loop_toml(neg).unwrap_err();
        assert_eq!(err.code, "loops.manifest_invalid");

        let zero =
            "schema = 1\nname = \"loops\"\nversion = \"1.0.0\"\n[budgets]\nmax_rule_bytes = 0\n";
        let err = parse_loop_toml(zero).unwrap_err();
        assert_eq!(err.code, "loops.manifest_invalid");
    }

    #[test]
    fn test_lf_normalization_identical_digest() {
        let mut lf_files = BTreeMap::new();
        lf_files.insert(
            RelPosixPath::parse("plugin.json").unwrap(),
            b"{\"name\":\"loops\",\"version\":\"1.0.0\"}\n".to_vec(),
        );
        lf_files.insert(
            RelPosixPath::parse("AGENTS.md").unwrap(),
            normalize_utf8_lf("AGENTS.md", b"# Agents\nLine 2\n").unwrap(),
        );

        let mut crlf_files = BTreeMap::new();
        crlf_files.insert(
            RelPosixPath::parse("plugin.json").unwrap(),
            normalize_utf8_lf(
                "plugin.json",
                b"{\"name\":\"loops\",\"version\":\"1.0.0\"}\r\n",
            )
            .unwrap(),
        );
        crlf_files.insert(
            RelPosixPath::parse("AGENTS.md").unwrap(),
            normalize_utf8_lf("AGENTS.md", b"# Agents\r\nLine 2\r\n").unwrap(),
        );

        assert_eq!(
            compute_pack_sha256(&lf_files),
            compute_pack_sha256(&crlf_files)
        );
    }
}
