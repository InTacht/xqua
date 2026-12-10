//! Deterministic workspace agent projection engine (`xqua agents sync`).
//!
//! Renders byte-identical LF (`\n`) adapters for Claude Code, Cursor,
//! Antigravity/`AGENTS.md`, and Copilot matching `loops/scripts/configure.mjs`.
//! Validates pack integrity, workspace symlinks, Unicode case collisions,
//! frontmatter, and ALL byte budgets in memory before modifying any file.
//!
//! Projected directories are created via `host.fs.create_dir_all` so every
//! workspace write passes through the injected `xqua_os::Host` seam.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use xqua_home::Home;
use xqua_os::{Error, Host, Result};

use crate::{
    budget::{check_one, check_pack_budgets, sort_violations},
    frontmatter::{ParsedAgent, ParsedRule, parse_rule_doc},
    model::{
        AgentsMdMode, BudgetCategory, BudgetViolation, DriftEntry, DriftKind, ProjectionTarget,
        RelPosixPath, RuleTrigger, SyncReport, ToolsProfile,
    },
    pack::{LoadedPack, normalize_utf8_lf, sha256_hex},
    store::{load_verified_pack, resolve_pack_hash},
    workspace_cfg::{
        load_effective_workspace_config, resolve_cursor_models, resolve_workspace_root,
    },
};

/// Request for `xqua agents sync`.
#[derive(Clone, Debug)]
pub struct SyncRequest {
    pub workspace: PathBuf,
    pub targets: Vec<ProjectionTarget>,
    pub pack: Option<String>,
    pub profile: Option<String>,
    pub agents_md_mode: Option<AgentsMdMode>,
    pub check: bool,
}

/// Execute `xqua agents sync` (write mode or `--check`).
pub fn sync_agents(home: &Home, host: &Host<'_>, req: &SyncRequest) -> Result<SyncReport> {
    let workspace_root = resolve_workspace_root(host, &req.workspace)?;
    let ws_cfg = load_effective_workspace_config(host, &workspace_root)?;

    let targets = resolve_targets(&req.targets, &ws_cfg.targets)?;
    let agents_md_mode = req
        .agents_md_mode
        .or(ws_cfg.agents_md)
        .unwrap_or(AgentsMdMode::Seed);

    let (pack_hash, alias_hint) = if let Some(spec) = &req.pack {
        resolve_pack_hash(home, host, spec)?
    } else if let Some(pinned) = &ws_cfg.sha256 {
        (
            pinned.clone(),
            ws_cfg.name.as_ref().map(|n| n.as_str().to_string()),
        )
    } else {
        return Err(Error::operational(
            "loops.not_pinned",
            "no --pack provided and no [loops].sha256 pinned in xqua.toml",
        ));
    };

    let pack = load_verified_pack(home, host, &pack_hash, alias_hint.as_deref())?;
    let pack_name = alias_hint.unwrap_or_else(|| pack.manifest.name.as_str().to_string());

    let known_agents: Vec<String> = pack
        .agents
        .iter()
        .map(|a| a.name.as_str().to_string())
        .collect();
    let cursor_resolved = resolve_cursor_models(&ws_cfg, req.profile.as_deref(), &known_agents)?;

    let has_claude = targets.contains(&ProjectionTarget::Claude);
    let has_cursor = targets.contains(&ProjectionTarget::Cursor);
    let has_agents_md = targets.contains(&ProjectionTarget::AgentsMd);
    let has_copilot = targets.contains(&ProjectionTarget::Copilot);

    // Collect strictly-managed roots and all workspace roots/files to symlink-scan BEFORE any read/write.
    let mut strict_roots: Vec<&'static str> = Vec::new();
    let mut check_paths: BTreeSet<&'static str> = BTreeSet::new();
    let mut scan_roots: BTreeSet<&'static str> = BTreeSet::new();

    if has_claude {
        strict_roots.extend([".claude/skills", ".claude/agents", ".claude/rules"]);
        scan_roots.extend([
            ".claude/skills",
            ".claude/agents",
            ".claude/rules",
            ".agents/rules",
        ]);
        check_paths.extend([
            ".claude",
            ".claude/skills",
            ".claude/agents",
            ".claude/rules",
            "CLAUDE.md",
            "AGENTS.md",
            ".agents",
            ".agents/rules",
        ]);
    }
    if has_cursor {
        strict_roots.extend([".cursor/skills", ".cursor/agents", ".cursor/rules"]);
        scan_roots.extend([
            ".cursor/skills",
            ".cursor/agents",
            ".cursor/rules",
            ".agents/rules",
        ]);
        check_paths.extend([
            ".cursor",
            ".cursor/skills",
            ".cursor/agents",
            ".cursor/rules",
            ".agents",
            ".agents/rules",
        ]);
    }
    if has_agents_md {
        strict_roots.extend([".agents/skills", ".agents/agents"]);
        scan_roots.extend([".agents/skills", ".agents/agents", ".agents/rules"]);
        check_paths.extend([
            ".agents",
            ".agents/skills",
            ".agents/agents",
            ".agents/rules",
            ".agents/specs",
            ".agents/state",
            ".agents/state/.gitignore",
            "AGENTS.md",
        ]);
    }
    if has_copilot {
        check_paths.extend([".github", ".github/copilot-instructions.md"]);
    }

    // L5 + L6: walk every ancestor and every entry under managed roots + .agents/rules/
    // refusing symlinks and special files before reading or writing anything.
    for rel in &check_paths {
        check_ancestors_no_symlink(host, &workspace_root, rel)?;
    }
    for root in &scan_roots {
        scan_tree_no_symlinks_or_special(host, &workspace_root, root)?;
    }

    // Load workspace-authored .agents/rules/*.md (LF-normalized per L6) and check Unicode case collisions.
    let mut effective_rules: BTreeMap<String, ParsedRule> = BTreeMap::new();
    let mut folded_rule_names: BTreeMap<String, String> = BTreeMap::new();
    for rule in &pack.rules {
        let folded = rule.file_name.to_lowercase();
        if let Some(prev) = folded_rule_names.insert(folded, rule.file_name.clone()) {
            return Err(Error::operational(
                "loops.case_collision",
                format!(
                    "case-folding rule collision between {prev:?} and {:?}",
                    rule.file_name
                ),
            ));
        }
        effective_rules.insert(rule.file_name.clone(), rule.clone());
    }

    let mut ws_rule_sizes: Vec<(String, u64)> = Vec::new();
    if has_claude || has_cursor || has_agents_md {
        let ws_rules_dir = workspace_root.join(".agents/rules");
        if matches!(host.fs.metadata(&ws_rules_dir), Ok(m) if m.is_dir) {
            let entries = host
                .fs
                .read_dir_strict(&ws_rules_dir)
                .map_err(|e| map_ws_dir_err(".agents/rules", e))?;
            for entry in entries {
                if entry.is_dir || !entry.name.ends_with(".md") {
                    continue;
                }
                if effective_rules.contains_key(&entry.name) {
                    continue;
                }
                let folded = entry.name.to_lowercase();
                if let Some(prev) = folded_rule_names.insert(folded, entry.name.clone()) {
                    return Err(Error::operational(
                        "loops.case_collision",
                        format!(
                            "case-folding rule collision between {prev:?} and .agents/rules/{}",
                            entry.name
                        ),
                    ));
                }
                let rel_path = format!(".agents/rules/{}", entry.name);
                let abs = ws_rules_dir.join(&entry.name);
                let raw = host
                    .fs
                    .read(&abs)
                    .map_err(|e| Error::from_io("loops.io", e))?;
                let norm = normalize_utf8_lf(&rel_path, &raw)?;
                let text = std::str::from_utf8(&norm).expect("validated utf8");
                let parsed = parse_rule_doc(&rel_path, &entry.name, text)?;
                ws_rule_sizes.push((rel_path, raw.len().max(norm.len()) as u64));
                effective_rules.insert(entry.name, parsed);
            }
        }
    }

    // Build desired files, seed files, and required dirs in memory.
    let mut desired_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut seed_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut required_dirs: BTreeSet<String> = BTreeSet::new();

    if has_claude {
        project_skills(&pack, ".claude/skills", &mut desired_files);
        for agent in &pack.agents {
            let content = render_claude_agent(agent);
            desired_files.insert(
                format!(".claude/agents/{}", agent.file_name),
                content.into_bytes(),
            );
        }
        for (file_name, rule) in &effective_rules {
            let content = render_claude_rule(rule);
            desired_files.insert(format!(".claude/rules/{file_name}"), content.into_bytes());
        }
        let claude_md = render_claude_md(&pack);
        desired_files.insert("CLAUDE.md".to_string(), claude_md.into_bytes());
    }

    if has_cursor {
        project_skills(&pack, ".cursor/skills", &mut desired_files);
        for agent in &pack.agents {
            let model = cursor_resolved
                .models
                .get(agent.name.as_str())
                .map(String::as_str);
            let content = render_cursor_agent(agent, model);
            desired_files.insert(
                format!(".cursor/agents/{}", agent.file_name),
                content.into_bytes(),
            );
        }
        for (file_name, rule) in &effective_rules {
            let stem = file_name.strip_suffix(".md").unwrap_or(file_name);
            let content = render_cursor_rule(rule);
            desired_files.insert(format!(".cursor/rules/{stem}.mdc"), content.into_bytes());
        }
    }

    if has_agents_md {
        project_skills(&pack, ".agents/skills", &mut desired_files);
        for agent in &pack.agents {
            let content = render_antigravity_agent(agent);
            desired_files.insert(
                format!(".agents/agents/{}", agent.file_name),
                content.into_bytes(),
            );
        }
        for rule in &pack.rules {
            let rel_key = RelPosixPath::parse(format!("rules/{}", rule.file_name))?;
            if let Some(bytes) = pack.files.get(&rel_key) {
                desired_files.insert(format!(".agents/rules/{}", rule.file_name), bytes.clone());
            }
        }
        required_dirs.insert(".agents/specs".to_string());
        seed_files.insert(
            ".agents/state/.gitignore".to_string(),
            b"*\n!.gitignore\n".to_vec(),
        );
        // L9: when pack has AGENTS.md, project per mode; when absent, skip projecting AGENTS.md.
        let pack_agents_key = RelPosixPath::parse("AGENTS.md").expect("AGENTS.md");
        if let Some(pack_agents_bytes) = pack.files.get(&pack_agents_key) {
            match agents_md_mode {
                AgentsMdMode::Seed => {
                    seed_files.insert("AGENTS.md".to_string(), pack_agents_bytes.clone());
                }
                AgentsMdMode::Managed => {
                    desired_files.insert("AGENTS.md".to_string(), pack_agents_bytes.clone());
                }
            }
        }
    }

    if has_copilot {
        desired_files.insert(
            ".github/copilot-instructions.md".to_string(),
            render_copilot_instructions().into_bytes(),
        );
    }

    // Check existing workspace AGENTS.md UTF-8 and byte budget (L7: whenever agents-md OR claude runs).
    let effective_budgets = ws_cfg.budgets.apply(pack.manifest.budgets);
    let mut budget_violations: Vec<BudgetViolation> =
        check_pack_budgets(&pack.files, &effective_budgets);

    if has_agents_md || has_claude {
        let ws_agents_path = workspace_root.join("AGENTS.md");
        let managed_override = has_agents_md
            && agents_md_mode == AgentsMdMode::Managed
            && desired_files.contains_key("AGENTS.md");
        if !managed_override {
            match host.fs.metadata(&ws_agents_path) {
                Ok(m) if !m.is_dir => {
                    if !host
                        .fs
                        .is_regular_file(&ws_agents_path)
                        .map_err(|e| Error::from_io("loops.io", e))?
                    {
                        return Err(Error::operational(
                            "loops.invalid_path",
                            "AGENTS.md is not a regular file",
                        ));
                    }
                    let raw = host
                        .fs
                        .read(&ws_agents_path)
                        .map_err(|e| Error::from_io("loops.io", e))?;
                    let _ = normalize_utf8_lf("AGENTS.md", &raw)?;
                    check_one(
                        &mut budget_violations,
                        "AGENTS.md",
                        BudgetCategory::AgentsMd,
                        raw.len() as u64,
                        effective_budgets.max_agents_md_bytes.get(),
                    );
                }
                Ok(_) => {
                    // Directory at AGENTS.md: handled as file-vs-dir drift if managed/seeded.
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(Error::from_io("loops.io", e)),
            }
        }
    }

    for (rel, bytes) in &desired_files {
        let len = bytes.len() as u64;
        if (rel.starts_with(".claude/agents/")
            || rel.starts_with(".cursor/agents/")
            || rel.starts_with(".agents/agents/"))
            && rel.ends_with(".md")
        {
            check_one(
                &mut budget_violations,
                rel,
                BudgetCategory::Agent,
                len,
                effective_budgets.max_agent_bytes.get(),
            );
        } else if (rel.starts_with(".claude/rules/") && rel.ends_with(".md"))
            || (rel.starts_with(".cursor/rules/") && rel.ends_with(".mdc"))
        {
            check_one(
                &mut budget_violations,
                rel,
                BudgetCategory::Rule,
                len,
                effective_budgets.max_rule_bytes.get(),
            );
        } else if rel == "CLAUDE.md" || rel == "AGENTS.md" {
            check_one(
                &mut budget_violations,
                rel,
                BudgetCategory::AgentsMd,
                len,
                effective_budgets.max_agents_md_bytes.get(),
            );
        }
    }
    for (rel, len) in &ws_rule_sizes {
        check_one(
            &mut budget_violations,
            rel,
            BudgetCategory::Rule,
            *len,
            effective_budgets.max_rule_bytes.get(),
        );
    }

    sort_violations(&mut budget_violations);

    // Budget violations fail before touching any workspace file in both --check and write mode.
    if !budget_violations.is_empty() {
        return Ok(SyncReport {
            code: Some("loops.budget_exceeded".to_string()),
            mode: if req.check { "check" } else { "sync" }.to_string(),
            in_sync: false,
            pack_name,
            pack_sha256: pack.manifest.sha256.as_str().to_string(),
            targets,
            agents_md_mode,
            active_profile: cursor_resolved.active_profile,
            written: Vec::new(),
            removed: Vec::new(),
            unchanged: 0,
            drift: Vec::new(),
            budget_violations,
        });
    }

    // Compute drift (including file-vs-dir swaps and stale empty subdirs per L6).
    let mut drift: Vec<DriftEntry> = Vec::new();
    let mut to_write: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut unchanged = 0usize;

    for (rel, expected_bytes) in &desired_files {
        let abs = workspace_root.join(rel);
        match host.fs.metadata(&abs) {
            Ok(meta) if meta.is_dir => {
                drift.push(DriftEntry {
                    kind: DriftKind::Modified,
                    path: rel.clone(),
                    expected_sha256: Some(sha256_hex(expected_bytes).as_str().to_string()),
                    actual_sha256: None,
                });
                to_write.insert(rel.clone(), expected_bytes.clone());
            }
            Ok(_) => {
                if !host
                    .fs
                    .is_regular_file(&abs)
                    .map_err(|e| Error::from_io("loops.io", e))?
                {
                    return Err(Error::operational(
                        "loops.invalid_path",
                        format!("special file forbidden at target path: {rel}"),
                    ));
                }
                let actual = host
                    .fs
                    .read(&abs)
                    .map_err(|e| Error::from_io("loops.io", e))?;
                if &actual == expected_bytes {
                    unchanged += 1;
                } else {
                    drift.push(DriftEntry {
                        kind: DriftKind::Modified,
                        path: rel.clone(),
                        expected_sha256: Some(sha256_hex(expected_bytes).as_str().to_string()),
                        actual_sha256: Some(sha256_hex(&actual).as_str().to_string()),
                    });
                    to_write.insert(rel.clone(), expected_bytes.clone());
                }
            }
            Err(e) if is_missing_path(&e) => {
                drift.push(DriftEntry {
                    kind: DriftKind::Missing,
                    path: rel.clone(),
                    expected_sha256: Some(sha256_hex(expected_bytes).as_str().to_string()),
                    actual_sha256: None,
                });
                to_write.insert(rel.clone(), expected_bytes.clone());
            }
            Err(e) => return Err(Error::from_io("loops.io", e)),
        }
    }

    for (rel, expected_bytes) in &seed_files {
        let abs = workspace_root.join(rel);
        match host.fs.metadata(&abs) {
            Ok(meta) if meta.is_dir => {
                drift.push(DriftEntry {
                    kind: DriftKind::Modified,
                    path: rel.clone(),
                    expected_sha256: Some(sha256_hex(expected_bytes).as_str().to_string()),
                    actual_sha256: None,
                });
                to_write.insert(rel.clone(), expected_bytes.clone());
            }
            Ok(_) => {
                unchanged += 1;
            }
            Err(e) if is_missing_path(&e) => {
                drift.push(DriftEntry {
                    kind: DriftKind::Missing,
                    path: rel.clone(),
                    expected_sha256: Some(sha256_hex(expected_bytes).as_str().to_string()),
                    actual_sha256: None,
                });
                to_write.insert(rel.clone(), expected_bytes.clone());
            }
            Err(e) => return Err(Error::from_io("loops.io", e)),
        }
    }

    let mut dirs_to_create: Vec<String> = Vec::new();
    for dir_rel in &required_dirs {
        let abs = workspace_root.join(dir_rel);
        match host.fs.metadata(&abs) {
            Ok(m) if m.is_dir => {}
            Ok(_) => {
                drift.push(DriftEntry {
                    kind: DriftKind::Modified,
                    path: dir_rel.clone(),
                    expected_sha256: None,
                    actual_sha256: None,
                });
                dirs_to_create.push(dir_rel.clone());
            }
            Err(e) if is_missing_path(&e) => {
                drift.push(DriftEntry {
                    kind: DriftKind::Missing,
                    path: dir_rel.clone(),
                    expected_sha256: None,
                    actual_sha256: None,
                });
                dirs_to_create.push(dir_rel.clone());
            }
            Err(e) => return Err(Error::from_io("loops.io", e)),
        }
    }

    // Collect stale extra files and stale empty subdirs inside strictly-managed roots (L6).
    let mut extra_files: Vec<String> = Vec::new();
    let mut stale_dirs: Vec<String> = Vec::new();
    for root in &strict_roots {
        collect_stale_in_root(
            host,
            &workspace_root,
            root,
            &desired_files,
            &mut extra_files,
            &mut stale_dirs,
            &mut drift,
        )?;
    }

    drift.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.kind.cmp(&b.kind)));

    if req.check {
        let in_sync = drift.is_empty();
        return Ok(SyncReport {
            code: if in_sync {
                None
            } else {
                Some("loops.sync_drift".to_string())
            },
            mode: "check".to_string(),
            in_sync,
            pack_name,
            pack_sha256: pack.manifest.sha256.as_str().to_string(),
            targets,
            agents_md_mode,
            active_profile: cursor_resolved.active_profile,
            written: Vec::new(),
            removed: Vec::new(),
            unchanged,
            drift,
            budget_violations: Vec::new(),
        });
    }

    // Write mode: create required dirs and write all missing/modified files atomically first.
    for dir_rel in &dirs_to_create {
        let abs = workspace_root.join(dir_rel);
        clear_file_blocking_ancestors(host, &workspace_root, dir_rel)?;
        if let Ok(m) = host.fs.metadata(&abs)
            && !m.is_dir
        {
            let _ = host.fs.set_readonly(&abs, false);
            host.fs
                .remove_file(&abs)
                .map_err(|e| Error::from_io("loops.io", e))?;
        }
        host.fs
            .create_dir_all(&abs)
            .map_err(|e| Error::from_io("loops.io", e))?;
    }

    let mut written: Vec<String> = Vec::new();
    for (rel, bytes) in &to_write {
        let abs = workspace_root.join(rel);
        // Handle file-vs-dir type swaps safely: remove blocking file on ancestor or dir at target.
        clear_file_blocking_ancestors(host, &workspace_root, rel)?;
        if let Ok(m) = host.fs.metadata(&abs)
            && m.is_dir
        {
            host.fs
                .remove_dir_all(&abs)
                .map_err(|e| Error::from_io("loops.io", e))?;
        }
        let parent = abs.parent().expect("target file has parent");
        host.fs
            .create_dir_all(parent)
            .map_err(|e| Error::from_io("loops.io", e))?;
        // Stage .part in each target file's own parent dir (avoids EXDEV across filesystems).
        xqua_os::atomic_write_mode(host.fs, parent, &abs, bytes, 0o644)
            .map_err(|e| Error::from_io("loops.io", e))?;
        written.push(rel.clone());
    }

    // Only after all updated files succeed, prune stale files and empty subdirs inside strict roots.
    let mut removed: Vec<String> = Vec::new();
    extra_files.sort();
    for rel in extra_files {
        let abs = workspace_root.join(&rel);
        if let Ok(m) = host.fs.metadata(&abs)
            && !m.is_dir
        {
            let _ = host.fs.set_readonly(&abs, false);
            host.fs
                .remove_file(&abs)
                .map_err(|e| Error::from_io("loops.io", e))?;
            removed.push(rel);
        }
    }

    // Prune stale empty subdirectories bottom-up (deepest first).
    stale_dirs.sort_by(|a, b| {
        b.matches('/')
            .count()
            .cmp(&a.matches('/').count())
            .then_with(|| a.cmp(b))
    });
    stale_dirs.dedup();
    for rel in stale_dirs {
        let abs = workspace_root.join(&rel);
        if let Ok(entries) = host.fs.read_dir(&abs)
            && entries.is_empty()
        {
            host.fs
                .remove_dir_all(&abs)
                .map_err(|e| Error::from_io("loops.io", e))?;
            removed.push(rel);
        }
    }

    written.sort();
    removed.sort();

    Ok(SyncReport {
        code: None,
        mode: "sync".to_string(),
        in_sync: true,
        pack_name,
        pack_sha256: pack.manifest.sha256.as_str().to_string(),
        targets,
        agents_md_mode,
        active_profile: cursor_resolved.active_profile,
        written,
        removed,
        unchanged,
        drift: Vec::new(),
        budget_violations: Vec::new(),
    })
}

fn resolve_targets(
    cli_targets: &[ProjectionTarget],
    cfg_targets: &[ProjectionTarget],
) -> Result<Vec<ProjectionTarget>> {
    let source = if !cli_targets.is_empty() {
        cli_targets
    } else if !cfg_targets.is_empty() {
        cfg_targets
    } else {
        return Err(Error::usage(
            "loops.bad_target",
            "at least one --target (or [loops].targets in xqua.toml) is required",
        ));
    };
    let mut set = BTreeSet::new();
    for &t in source {
        set.insert(t);
    }
    Ok(set.into_iter().collect())
}

fn check_ancestors_no_symlink(host: &Host<'_>, workspace_root: &Path, rel: &str) -> Result<()> {
    let mut cur = workspace_root.to_path_buf();
    for seg in rel.split('/') {
        cur.push(seg);
        if host
            .fs
            .is_symlink(&cur)
            .map_err(|e| Error::from_io("loops.io", e))?
        {
            return Err(Error::operational(
                "loops.symlink_forbidden",
                format!("symlink forbidden in workspace target path: {rel}"),
            ));
        }
    }
    Ok(())
}

fn scan_tree_no_symlinks_or_special(
    host: &Host<'_>,
    workspace_root: &Path,
    rel_root: &str,
) -> Result<()> {
    let root_abs = workspace_root.join(rel_root);
    if host
        .fs
        .is_symlink(&root_abs)
        .map_err(|e| Error::from_io("loops.io", e))?
    {
        return Err(Error::operational(
            "loops.symlink_forbidden",
            format!("symlink forbidden in workspace: {rel_root}"),
        ));
    }
    let meta = match host.fs.metadata(&root_abs) {
        Ok(m) => m,
        Err(e) if is_missing_path(&e) => return Ok(()),
        Err(e) => return Err(Error::from_io("loops.io", e)),
    };
    if !meta.is_dir {
        if !host
            .fs
            .is_regular_file(&root_abs)
            .map_err(|e| Error::from_io("loops.io", e))?
        {
            return Err(Error::operational(
                "loops.invalid_path",
                format!("special file forbidden in workspace: {rel_root}"),
            ));
        }
        return Ok(());
    }

    let mut stack = vec![(root_abs, rel_root.to_string())];
    while let Some((dir_abs, prefix)) = stack.pop() {
        let entries = host
            .fs
            .read_dir_strict(&dir_abs)
            .map_err(|e| map_ws_dir_err(&prefix, e))?;
        for entry in entries {
            let abs = dir_abs.join(&entry.name);
            let rel = format!("{prefix}/{}", entry.name);
            if host
                .fs
                .is_symlink(&abs)
                .map_err(|e| Error::from_io("loops.io", e))?
            {
                return Err(Error::operational(
                    "loops.symlink_forbidden",
                    format!("symlink forbidden in workspace: {rel}"),
                ));
            }
            if entry.is_dir {
                stack.push((abs, rel));
            } else if !host
                .fs
                .is_regular_file(&abs)
                .map_err(|e| Error::from_io("loops.io", e))?
            {
                return Err(Error::operational(
                    "loops.invalid_path",
                    format!("special file forbidden in workspace: {rel}"),
                ));
            }
        }
    }
    Ok(())
}

fn collect_stale_in_root(
    host: &Host<'_>,
    workspace_root: &Path,
    strict_root: &str,
    desired_files: &BTreeMap<String, Vec<u8>>,
    extra_files: &mut Vec<String>,
    stale_dirs: &mut Vec<String>,
    drift: &mut Vec<DriftEntry>,
) -> Result<()> {
    let root_abs = workspace_root.join(strict_root);
    let meta = match host.fs.metadata(&root_abs) {
        Ok(m) => m,
        Err(e) if is_missing_path(&e) => return Ok(()),
        Err(e) => return Err(Error::from_io("loops.io", e)),
    };
    if !meta.is_dir {
        // File occupying a managed directory path (file-vs-dir type swap).
        drift.push(DriftEntry {
            kind: DriftKind::Extra,
            path: strict_root.to_string(),
            expected_sha256: None,
            actual_sha256: None,
        });
        extra_files.push(strict_root.to_string());
        return Ok(());
    }

    // Compute all directories required by desired_files under this strict root.
    let mut wanted_dirs: BTreeSet<String> = BTreeSet::new();
    let root_prefix = format!("{strict_root}/");
    for rel in desired_files.keys() {
        if rel.starts_with(&root_prefix) {
            let mut acc = String::new();
            let segs: Vec<&str> = rel.split('/').collect();
            for seg in &segs[..segs.len() - 1] {
                if !acc.is_empty() {
                    acc.push('/');
                }
                acc.push_str(seg);
                wanted_dirs.insert(acc.clone());
            }
        }
    }

    let mut stack = vec![(root_abs, strict_root.to_string())];
    while let Some((dir_abs, prefix)) = stack.pop() {
        let entries = host
            .fs
            .read_dir_strict(&dir_abs)
            .map_err(|e| map_ws_dir_err(&prefix, e))?;
        for entry in entries {
            let abs = dir_abs.join(&entry.name);
            let rel = format!("{prefix}/{}", entry.name);
            if entry.is_dir {
                if desired_files.contains_key(&rel) {
                    // Already reported as Modified (file-vs-dir swap) above.
                    continue;
                }
                let sub_entries = host
                    .fs
                    .read_dir_strict(&abs)
                    .map_err(|e| map_ws_dir_err(&rel, e))?;
                if !wanted_dirs.contains(&rel) {
                    stale_dirs.push(rel.clone());
                    if sub_entries.is_empty() {
                        // L6: report stale empty subdirectory in --check.
                        drift.push(DriftEntry {
                            kind: DriftKind::Extra,
                            path: rel.clone(),
                            expected_sha256: None,
                            actual_sha256: None,
                        });
                    }
                }
                stack.push((abs, rel));
            } else if !desired_files.contains_key(&rel) {
                extra_files.push(rel.clone());
                drift.push(DriftEntry {
                    kind: DriftKind::Extra,
                    path: rel,
                    expected_sha256: None,
                    actual_sha256: None,
                });
            }
        }
    }
    Ok(())
}

fn clear_file_blocking_ancestors(host: &Host<'_>, workspace_root: &Path, rel: &str) -> Result<()> {
    let segs: Vec<&str> = rel.split('/').collect();
    let mut cur = workspace_root.to_path_buf();
    for seg in &segs[..segs.len() - 1] {
        cur.push(seg);
        if let Ok(m) = host.fs.metadata(&cur)
            && !m.is_dir
        {
            let _ = host.fs.set_readonly(&cur, false);
            host.fs
                .remove_file(&cur)
                .map_err(|e| Error::from_io("loops.io", e))?;
        }
    }
    Ok(())
}

fn map_ws_dir_err(ctx: &str, err: std::io::Error) -> Error {
    if err.kind() == std::io::ErrorKind::InvalidData {
        Error::operational(
            "loops.invalid_path",
            format!("{ctx}: directory contains a non-UTF-8 filename"),
        )
    } else {
        Error::from_io("loops.io", err)
    }
}

fn project_skills(pack: &LoadedPack, dst_root: &str, out: &mut BTreeMap<String, Vec<u8>>) {
    for (rel, bytes) in &pack.files {
        if let Some(rest) = rel.as_str().strip_prefix("skills/") {
            out.insert(format!("{dst_root}/{rest}"), bytes.clone());
        }
    }
}

fn yaml_json_str(s: &str) -> String {
    serde_json::to_string(s).expect("json string")
}

/// Exact match with `loops/scripts/configure.mjs:203-221`.
fn render_antigravity_agent(agent: &ParsedAgent) -> String {
    let tools = match agent.tools_profile {
        ToolsProfile::Readonly => "[read_file, search_web]",
        ToolsProfile::Verify => "[read_file, run_command, search_web]",
        ToolsProfile::Full => {
            "[read_file, edit_file, write_file, run_command, manage_task, search_web]"
        }
    };
    format!(
        "---\nname: {}\ndescription: {}\nsubagent: true\nmainAgent: false\ntools: {}\n---\n\n{}",
        agent.name.as_str(),
        yaml_json_str(&agent.description),
        tools,
        agent.body.trim_start()
    )
}

/// Exact match with `loops/scripts/configure.mjs:223-233`.
fn render_cursor_agent(agent: &ParsedAgent, model: Option<&str>) -> String {
    let mut lines = vec![
        "---".to_string(),
        format!("name: {}", agent.name.as_str()),
        format!("description: {}", yaml_json_str(&agent.description)),
    ];
    if let Some(m) = model
        && !m.is_empty()
    {
        lines.push(format!("model: {m}"));
    }
    if agent.readonly {
        lines.push("readonly: true".to_string());
    }
    lines.push("---".to_string());
    lines.push(String::new());
    lines.push(agent.body.trim_start().to_string());
    lines.join("\n")
}

/// Exact match with `loops/scripts/configure.mjs:235-251`.
fn render_claude_agent(agent: &ParsedAgent) -> String {
    let tools = match agent.tools_profile {
        ToolsProfile::Readonly => "Read, Grep, Glob, WebSearch",
        ToolsProfile::Verify => "Read, Grep, Glob, Bash, WebSearch",
        ToolsProfile::Full => "Read, Edit, Write, Grep, Glob, Bash, WebSearch",
    };
    format!(
        "---\nname: {}\ndescription: {}\ntools: {}\n---\n\n{}",
        agent.name.as_str(),
        yaml_json_str(&agent.description),
        tools,
        agent.body.trim_start()
    )
}

/// Exact match with `loops/scripts/configure.mjs:253-264`.
fn render_cursor_rule(rule: &ParsedRule) -> String {
    let mut lines = vec!["---".to_string()];
    if !rule.description.is_empty() {
        lines.push(format!("description: {}", yaml_json_str(&rule.description)));
    }
    match rule.trigger {
        RuleTrigger::AlwaysOn => {
            lines.push("alwaysApply: true".to_string());
        }
        RuleTrigger::Glob => {
            if let Some(raw_globs) = &rule.raw_globs {
                lines.push(format!("globs: {}", yaml_json_str(raw_globs)));
            }
            lines.push("alwaysApply: false".to_string());
        }
    }
    lines.push("---".to_string());
    lines.push(String::new());
    lines.push(rule.body.trim_start().to_string());
    lines.join("\n")
}

/// Exact match with `loops/scripts/configure.mjs:266-278`.
fn render_claude_rule(rule: &ParsedRule) -> String {
    let Some(globs) = &rule.globs else {
        return rule.body.trim_start().to_string();
    };
    let mut lines = vec!["---".to_string(), "paths:".to_string()];
    for g in globs {
        lines.push(format!("  - {}", yaml_json_str(g)));
    }
    lines.push("---".to_string());
    lines.push(String::new());
    lines.push(rule.body.trim_start().to_string());
    lines.join("\n")
}

/// Exact match with `loops/scripts/configure.mjs:447-458`.
fn render_claude_md(pack: &LoadedPack) -> String {
    let skill_list = pack
        .skills
        .iter()
        .map(|s| format!("`/{s}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let mut agent_names: Vec<&str> = pack.agents.iter().map(|a| a.name.as_str()).collect();
    agent_names.sort();
    let agent_list = agent_names
        .into_iter()
        .map(|a| format!("`{a}`"))
        .collect::<Vec<_>>()
        .join(", ");
    [
        "@AGENTS.md".to_string(),
        String::new(),
        "# Claude Code Loops Bindings".to_string(),
        String::new(),
        format!("- Project-agnostic workflow skills live in `.claude/skills/` ({skill_list})."),
        format!("- Subagents live in `.claude/agents/` ({agent_list})."),
        "- Always-on and path-scoped rules live in `.claude/rules/`.".to_string(),
        String::new(),
    ]
    .join("\n")
}

/// Exact match with `loops/scripts/configure.mjs:461-473`.
fn render_copilot_instructions() -> String {
    [
        "# Copilot Workspace Instructions",
        "",
        "Read and follow `AGENTS.md` at this workspace root (and `<repo>/AGENTS.md` when working inside a child repository).",
        "",
        "Core discipline from `@intacht/loops`:",
        "- **5-Layer Trust Pyramid**: encode fixes into formal specs (`/formal-verify`), types (`/shape`, `/statechart`), AST static checks (`/static-check`), and regression tests (`/harden`).",
        "- **Minimal Complete Craft**: reuse existing helpers, subtract dead code first, mark ceilings with `ceiling: <limit>, revisit: <trigger>`.",
        "- **Prove It Works**: never report done from static inspection alone; run targeted verification and report exact commands and exit codes.",
        "- **Zero Em Dashes**: never use em dashes in agent prose, specs, comments, or responses.",
        "",
    ]
    .join("\n")
}

fn is_missing_path(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

#[cfg(test)]
mod tests {
    use xqua_home::MapEnv;
    use xqua_os::{NoFailpoints, RealClock, RealFs};

    use super::*;
    use crate::store::{InstallRequest, install};

    #[test]
    fn test_real_fs_file_replacing_dir_under_check_and_sync() {
        let dir = xqua_test_support::scratch("loops-sync-file-vs-dir");
        let home_dir = dir.join("home");
        let ws = dir.join("ws");
        let pack = dir.join("pack");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(pack.join("rules")).unwrap();
        std::fs::write(
            pack.join("loop.toml"),
            b"schema = 1\nname = \"swaptest\"\nversion = \"1.0.0\"\n",
        )
        .unwrap();
        std::fs::write(
            pack.join("rules/core.md"),
            b"---\ntrigger: always_on\ndescription: Core rule\n---\n\n# Core\n",
        )
        .unwrap();

        let fs = RealFs;
        let clock = RealClock;
        let fp = NoFailpoints;
        let host = Host::new(&fs, &clock, &fp);
        let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
        let home = Home::resolve(&env, &host).expect("resolve");
        home.ensure(&host).expect("ensure");

        install(
            &home,
            &host,
            &InstallRequest {
                source_path: pack,
                name_override: None,
                workspace: Some(ws.clone()),
                no_pin: false,
            },
        )
        .expect("install");

        let targets = vec![
            ProjectionTarget::Claude,
            ProjectionTarget::Cursor,
            ProjectionTarget::AgentsMd,
        ];
        let base_req = |check| SyncRequest {
            workspace: ws.clone(),
            targets: targets.clone(),
            pack: None,
            profile: None,
            agents_md_mode: None,
            check,
        };

        // Initial clean sync.
        let r0 = sync_agents(&home, &host, &base_req(false)).expect("initial sync");
        assert!(r0.in_sync);

        // 1. Replace leaf managed dir `.claude/rules` with a regular file (triggers ENOTDIR on children).
        std::fs::remove_dir_all(ws.join(".claude/rules")).unwrap();
        std::fs::write(ws.join(".claude/rules"), b"blocking-file").unwrap();

        let chk1 = sync_agents(&home, &host, &base_req(true)).expect("check leaf file-vs-dir");
        assert!(!chk1.in_sync);
        assert_eq!(chk1.code.as_deref(), Some("loops.sync_drift"));
        assert!(
            chk1.drift
                .iter()
                .any(|d| d.kind == DriftKind::Missing && d.path == ".claude/rules/core.md")
        );
        assert!(
            chk1.drift
                .iter()
                .any(|d| d.kind == DriftKind::Extra && d.path == ".claude/rules")
        );
        assert!(ws.join(".claude/rules").is_file(), "--check must not write");

        let heal1 = sync_agents(&home, &host, &base_req(false)).expect("sync heals leaf swap");
        assert!(heal1.in_sync);
        assert!(ws.join(".claude/rules").is_dir());
        assert!(ws.join(".claude/rules/core.md").is_file());
        let ok1 = sync_agents(&home, &host, &base_req(true)).expect("re-check after leaf heal");
        assert!(ok1.in_sync);

        // 2. Replace top-level ancestor dirs `.claude` and `.agents` with regular files
        //    (triggers ENOTDIR across desired_files, seed_files, required_dirs, scan_tree, collect_stale).
        std::fs::remove_dir_all(ws.join(".claude")).unwrap();
        std::fs::write(ws.join(".claude"), b"blocking-claude").unwrap();
        std::fs::remove_dir_all(ws.join(".agents")).unwrap();
        std::fs::write(ws.join(".agents"), b"blocking-agents").unwrap();

        let chk2 = sync_agents(&home, &host, &base_req(true)).expect("check ancestor file-vs-dir");
        assert!(!chk2.in_sync);
        assert_eq!(chk2.code.as_deref(), Some("loops.sync_drift"));
        assert!(
            chk2.drift
                .iter()
                .any(|d| d.kind == DriftKind::Missing && d.path == ".claude/rules/core.md")
        );
        assert!(
            chk2.drift
                .iter()
                .any(|d| d.kind == DriftKind::Missing && d.path == ".agents/state/.gitignore")
        );
        assert!(
            chk2.drift
                .iter()
                .any(|d| d.kind == DriftKind::Missing && d.path == ".agents/specs")
        );
        assert!(ws.join(".claude").is_file(), "--check must not write");
        assert!(ws.join(".agents").is_file(), "--check must not write");

        let heal2 = sync_agents(&home, &host, &base_req(false)).expect("sync heals ancestor swap");
        assert!(heal2.in_sync);
        assert!(ws.join(".claude/rules/core.md").is_file());
        assert!(ws.join(".agents/specs").is_dir());
        assert!(ws.join(".agents/state/.gitignore").is_file());
        let ok2 = sync_agents(&home, &host, &base_req(true)).expect("re-check after ancestor heal");
        assert!(ok2.in_sync);
        assert!(ok2.drift.is_empty());
    }
}
