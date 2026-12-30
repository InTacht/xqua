//! Per-test reachability analysis for `xqua test --affected --granularity test`.
//!
//! Guarantees zero false negatives by conservatively widening to whole-target
//! execution whenever non-function items (`struct`/`enum`/`trait`/`impl`/`macro`/
//! `const`/`static`/`type_alias`), parse errors, dynamic tests/includes, or
//! workspace/package-wide changes occur.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::Path,
};

use xqua_home::Home;
use xqua_os::{Host, Result};

use crate::{
    graph::combine_qualified,
    model::{
        AffectedTarget, AffectedTargetKind, BaseIndexPayload, ImpactReport, Language,
        MAX_SYMBOL_REFS, ParseStatus, SelectedTargetTests, SymbolKind, TargetKind,
        TestReachabilityPlan, WideningScope,
    },
    overlay,
};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct NodeId {
    pkg: String,
    qualified: String,
    bare: String,
}

fn target_kind_to_affected(kind: TargetKind) -> Option<AffectedTargetKind> {
    match kind {
        TargetKind::Lib => Some(AffectedTargetKind::Lib),
        TargetKind::Bin => Some(AffectedTargetKind::Bin),
        TargetKind::Test => Some(AffectedTargetKind::Test),
        TargetKind::BuildScript => None,
    }
}

fn is_rust_path(path: &str) -> bool {
    path.ends_with(".rs")
}

fn is_js_ts_ext(path: &str) -> bool {
    path.ends_with(".ts")
        || path.ends_with(".tsx")
        || path.ends_with(".js")
        || path.ends_with(".jsx")
        || path.ends_with(".mts")
        || path.ends_with(".cts")
        || path.ends_with(".mjs")
        || path.ends_with(".cjs")
}

fn is_py_ext(path: &str) -> bool {
    path.ends_with(".py") || path.ends_with(".pyi")
}

fn is_go_ext(path: &str) -> bool {
    path.ends_with(".go")
}

fn bare_ident(path: &str) -> &str {
    path.rsplit("::").next().unwrap_or(path)
}

fn widen_all_targets(targets: &[AffectedTarget], reason: &str) -> Vec<SelectedTargetTests> {
    targets
        .iter()
        .map(|t| SelectedTargetTests {
            package: t.package.clone(),
            target_kind: t.kind,
            target_name: t.name.clone(),
            tests: Vec::new(),
            wide_target: true,
            wide_reasons: vec![reason.to_string()],
        })
        .collect()
}

/// Compute per-test reachability for an [`ImpactReport`] against the effective workspace.
pub fn compute_test_reachability(
    home: &Home,
    host: &Host<'_>,
    start_dir: &Path,
    impact: &ImpactReport,
) -> Result<TestReachabilityPlan> {
    let config = home.config(host)?;
    let ws_git = overlay::resolve_workspace_git(home, host, start_dir)?;
    let eff = overlay::load_effective_workspace(home, host, &config, &ws_git, false, false)?;
    if eff.file_cap_exceeded {
        return Ok(TestReachabilityPlan {
            per_target: widen_all_targets(&impact.affected_targets, "file_cap_exceeded"),
            ..TestReachabilityPlan::default()
        });
    }
    Ok(compute_test_reachability_with_payload(&eff.payload, impact))
}

/// Pure per-test reachability computation over an indexed [`BaseIndexPayload`].
pub fn compute_test_reachability_with_payload(
    payload: &BaseIndexPayload,
    impact: &ImpactReport,
) -> TestReachabilityPlan {
    let mut plan = TestReachabilityPlan::default();

    // ---- 1. Rust per-test reachability ----
    let global_wide_reason = rust_global_widen_reason(payload, impact);
    if let Some(reason) = global_wide_reason {
        plan.per_target = widen_all_targets(&impact.affected_targets, &reason);
    } else {
        plan.per_target = narrow_rust_targets(payload, impact);
    }

    // ---- 2. Polyglot (JS/TS, Python, Go) per-test reachability ----
    narrow_js_targets(payload, impact, &mut plan.js_test_files);
    narrow_py_targets(payload, impact, &mut plan.py_test_files);
    narrow_go_targets(payload, impact, &mut plan.go_test_patterns);

    plan
}

fn rust_global_widen_reason(payload: &BaseIndexPayload, impact: &ImpactReport) -> Option<String> {
    if impact.widened != WideningScope::None {
        return Some(format!("widened:{}", impact.widened.as_str()));
    }
    let changed_fn_files: BTreeSet<&str> = impact
        .changed_symbols
        .iter()
        .filter(|s| matches!(s.kind, SymbolKind::Fn | SymbolKind::Method))
        .map(|s| s.file.as_str())
        .collect();
    let changed_method_files: BTreeSet<&str> = impact
        .changed_symbols
        .iter()
        .filter(|s| s.kind == SymbolKind::Method)
        .map(|s| s.file.as_str())
        .collect();
    for sym in &impact.changed_symbols {
        if let Some(fi) = payload.files.get(&sym.file)
            && fi.language != Language::Rust
        {
            continue;
        }
        if matches!(sym.kind, SymbolKind::Fn | SymbolKind::Method) {
            continue;
        }
        if sym.kind == SymbolKind::Mod
            && sym.change == "modified"
            && changed_fn_files.contains(sym.file.as_str())
        {
            continue;
        }
        if sym.kind == SymbolKind::Impl
            && sym.change == "modified"
            && !sym.qualified_name.contains(" for ")
            && changed_method_files.contains(sym.file.as_str())
        {
            continue;
        }
        return Some(format!("non_fn_symbol_changed:{}", sym.kind.as_str()));
    }
    let changed_rust_files_with_syms: BTreeSet<&str> = impact
        .changed_symbols
        .iter()
        .map(|s| s.file.as_str())
        .collect();
    for cf in &impact.changed_files {
        if !is_rust_path(&cf.path) {
            continue;
        }
        let Some(fi) = payload.files.get(&cf.path) else {
            return Some("deleted_or_unindexed_rust_file".to_string());
        };
        if fi.parse_status != ParseStatus::Ok {
            return Some(format!("parse_status:{}", fi.parse_status.as_str()));
        }
        if fi.has_dynamic_tests {
            return Some("has_dynamic_tests".to_string());
        }
        if fi.has_dynamic_include {
            return Some("has_dynamic_include".to_string());
        }
        if !changed_rust_files_with_syms.contains(cf.path.as_str()) {
            return Some("non_fn_file_change".to_string());
        }
    }
    None
}

fn narrow_rust_targets(
    payload: &BaseIndexPayload,
    impact: &ImpactReport,
) -> Vec<SelectedTargetTests> {
    // Build reverse reference map across all Rust symbols in owned targets.
    let mut rev_refs: BTreeMap<String, Vec<NodeId>> = BTreeMap::new();
    for pkg in &payload.packages {
        for target in &pkg.targets {
            for rel_file in &target.owned_files {
                let Some(fi) = payload.files.get(rel_file) else {
                    continue;
                };
                if fi.language != Language::Rust {
                    continue;
                }
                let prefix = target
                    .file_mod_paths
                    .get(rel_file)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                for sym in &fi.symbols {
                    let qn = combine_qualified(prefix, &sym.qualified_name);
                    let bare = bare_ident(&sym.qualified_name).to_string();
                    let caller = NodeId {
                        pkg: pkg.name.clone(),
                        qualified: qn,
                        bare,
                    };
                    for r in &sym.refs {
                        rev_refs.entry(r.clone()).or_default().push(caller.clone());
                        let r_bare = bare_ident(r);
                        if r_bare != r {
                            rev_refs
                                .entry(r_bare.to_string())
                                .or_default()
                                .push(caller.clone());
                        }
                    }
                }
            }
        }
    }

    // Seed multi-hop BFS with changed Rust symbols.
    let mut visited_tokens: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    let mut direct_changed_tests: BTreeSet<(String, String)> = BTreeSet::new();

    for sym in &impact.changed_symbols {
        if let Some(fi) = payload.files.get(&sym.file)
            && fi.language != Language::Rust
        {
            continue;
        }
        let bare = bare_ident(&sym.qualified_name).to_string();
        for tok in [
            sym.qualified_name.clone(),
            format!("{}::{}", sym.package, sym.qualified_name),
            bare,
        ] {
            if visited_tokens.insert(tok.clone()) {
                queue.push_back(tok);
            }
        }
        direct_changed_tests.insert((sym.package.clone(), sym.qualified_name.clone()));
    }

    while let Some(tok) = queue.pop_front() {
        if let Some(callers) = rev_refs.get(&tok) {
            for caller in callers {
                for next_tok in [
                    caller.qualified.clone(),
                    format!("{}::{}", caller.pkg, caller.qualified),
                    caller.bare.clone(),
                ] {
                    if visited_tokens.insert(next_tok.clone()) {
                        queue.push_back(next_tok);
                    }
                }
            }
        }
    }

    let mut out = Vec::with_capacity(impact.affected_targets.len());
    for aff in &impact.affected_targets {
        if aff.kind == AffectedTargetKind::Doctest {
            out.push(SelectedTargetTests {
                package: aff.package.clone(),
                target_kind: aff.kind,
                target_name: aff.name.clone(),
                tests: Vec::new(),
                wide_target: true,
                wide_reasons: vec!["doctest".to_string()],
            });
            continue;
        }

        let Some(target) = payload
            .packages
            .iter()
            .find(|p| p.name == aff.package)
            .and_then(|p| {
                p.targets.iter().find(|t| {
                    target_kind_to_affected(t.kind) == Some(aff.kind) && t.name == aff.name
                })
            })
        else {
            out.push(SelectedTargetTests {
                package: aff.package.clone(),
                target_kind: aff.kind,
                target_name: aff.name.clone(),
                tests: Vec::new(),
                wide_target: true,
                wide_reasons: vec!["target_missing_in_index".to_string()],
            });
            continue;
        };

        if target.conservative_wide {
            out.push(SelectedTargetTests {
                package: aff.package.clone(),
                target_kind: aff.kind,
                target_name: aff.name.clone(),
                tests: Vec::new(),
                wide_target: true,
                wide_reasons: target.wide_reasons.clone(),
            });
            continue;
        }

        let mut selected: BTreeSet<String> = BTreeSet::new();
        for rel_file in &target.owned_files {
            let Some(fi) = payload.files.get(rel_file) else {
                continue;
            };
            if fi.has_dynamic_tests || fi.parse_status != ParseStatus::Ok {
                out.push(SelectedTargetTests {
                    package: aff.package.clone(),
                    target_kind: aff.kind,
                    target_name: aff.name.clone(),
                    tests: Vec::new(),
                    wide_target: true,
                    wide_reasons: vec!["target_file_dynamic_or_error".to_string()],
                });
                selected.clear();
                break;
            }
            let prefix = target
                .file_mod_paths
                .get(rel_file)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            for sym in &fi.symbols {
                if !sym.is_test_fn {
                    continue;
                }
                let qn = combine_qualified(prefix, &sym.qualified_name);
                let direct = direct_changed_tests
                    .contains(&(aff.package.clone(), sym.qualified_name.clone()))
                    || direct_changed_tests.contains(&(aff.package.clone(), qn.clone()));
                let truncated = sym.refs.len() >= MAX_SYMBOL_REFS;
                let reached = visited_tokens.contains(&qn)
                    || visited_tokens.contains(&sym.qualified_name)
                    || sym.refs.iter().any(|r| {
                        visited_tokens.contains(r) || visited_tokens.contains(bare_ident(r))
                    });
                if direct || truncated || reached {
                    selected.insert(qn);
                }
            }
        }
        if out.last().is_some_and(|prev| {
            prev.package == aff.package
                && prev.target_kind == aff.kind
                && prev.target_name == aff.name
        }) {
            continue;
        }
        out.push(SelectedTargetTests {
            package: aff.package.clone(),
            target_kind: aff.kind,
            target_name: aff.name.clone(),
            tests: selected.into_iter().collect(),
            wide_target: false,
            wide_reasons: Vec::new(),
        });
    }
    out
}

fn narrow_js_targets(
    payload: &BaseIndexPayload,
    impact: &ImpactReport,
    out: &mut BTreeMap<String, Vec<String>>,
) {
    let changed_js_files: BTreeSet<&str> = impact
        .changed_files
        .iter()
        .filter(|cf| is_js_ts_ext(&cf.path))
        .map(|cf| cf.path.as_str())
        .collect();
    if changed_js_files.is_empty() {
        return;
    }
    let changed_syms: BTreeSet<&str> = impact
        .changed_symbols
        .iter()
        .filter(|s| is_js_ts_ext(&s.file))
        .map(|s| bare_ident(&s.qualified_name))
        .collect();

    for proj in &payload.ts_projects {
        if proj.test_files.is_empty() {
            continue;
        }
        let proj_changed = proj
            .owned_files
            .iter()
            .chain(proj.test_files.iter())
            .any(|f| changed_js_files.contains(f.as_str()));
        if !proj_changed {
            continue;
        }
        let wide = proj.conservative_wide
            || proj.owned_files.iter().any(|f| {
                changed_js_files.contains(f.as_str())
                    && payload.files.get(f).is_some_and(|fi| {
                        fi.has_dynamic_import || fi.parse_status != ParseStatus::Ok
                    })
            });
        let selected: Vec<String> = if wide {
            proj.test_files.clone()
        } else {
            let mut hits = BTreeSet::new();
            for tf in &proj.test_files {
                if changed_js_files.contains(tf.as_str()) {
                    hits.insert(tf.clone());
                    continue;
                }
                if let Some(fi) = payload.files.get(tf) {
                    let imports_changed = fi.js_imports.iter().any(|imp| {
                        changed_js_files
                            .iter()
                            .any(|cf| cf.contains(imp.trim_start_matches("./")))
                    });
                    let refs_changed = fi
                        .symbols
                        .iter()
                        .flat_map(|s| s.refs.iter())
                        .any(|r| changed_syms.contains(bare_ident(r)));
                    if imports_changed || refs_changed || fi.has_dynamic_import {
                        hits.insert(tf.clone());
                    }
                }
            }
            if hits.is_empty() {
                proj.test_files.clone()
            } else {
                hits.into_iter().collect()
            }
        };
        out.insert(proj.dir.clone(), selected);
    }
}

fn narrow_py_targets(
    payload: &BaseIndexPayload,
    impact: &ImpactReport,
    out: &mut BTreeMap<String, Vec<String>>,
) {
    let changed_py_files: BTreeSet<&str> = impact
        .changed_files
        .iter()
        .filter(|cf| is_py_ext(&cf.path))
        .map(|cf| cf.path.as_str())
        .collect();
    if changed_py_files.is_empty() {
        return;
    }
    let changed_syms: BTreeSet<&str> = impact
        .changed_symbols
        .iter()
        .filter(|s| is_py_ext(&s.file))
        .map(|s| bare_ident(&s.qualified_name))
        .collect();

    for pkg in &payload.py_packages {
        if pkg.test_files.is_empty() {
            continue;
        }
        let pkg_changed = pkg
            .owned_files
            .iter()
            .chain(pkg.test_files.iter())
            .any(|f| changed_py_files.contains(f.as_str()));
        if !pkg_changed {
            continue;
        }
        if pkg.conservative_wide {
            out.insert(pkg.name.clone(), pkg.test_files.clone());
            continue;
        }
        let mut hits = BTreeSet::new();
        for tf in &pkg.test_files {
            if changed_py_files.contains(tf.as_str()) {
                hits.insert(tf.clone());
                continue;
            }
            if let Some(fi) = payload.files.get(tf) {
                let refs_changed = fi
                    .symbols
                    .iter()
                    .flat_map(|s| s.refs.iter())
                    .any(|r| changed_syms.contains(bare_ident(r)));
                if refs_changed {
                    hits.insert(tf.clone());
                }
            }
        }
        out.insert(
            pkg.name.clone(),
            if hits.is_empty() {
                pkg.test_files.clone()
            } else {
                hits.into_iter().collect()
            },
        );
    }
}

fn narrow_go_targets(
    payload: &BaseIndexPayload,
    impact: &ImpactReport,
    out: &mut BTreeMap<String, Vec<String>>,
) {
    let changed_go_files: BTreeSet<&str> = impact
        .changed_files
        .iter()
        .filter(|cf| is_go_ext(&cf.path))
        .map(|cf| cf.path.as_str())
        .collect();
    if changed_go_files.is_empty() {
        return;
    }
    let non_fn_changed = impact
        .changed_symbols
        .iter()
        .any(|s| is_go_ext(&s.file) && !matches!(s.kind, SymbolKind::Fn | SymbolKind::Method));
    if non_fn_changed {
        return;
    }
    let changed_syms: BTreeSet<&str> = impact
        .changed_symbols
        .iter()
        .filter(|s| is_go_ext(&s.file))
        .map(|s| bare_ident(&s.qualified_name))
        .collect();
    if changed_syms.is_empty() {
        return;
    }

    for pkg in &payload.go_packages {
        if pkg.test_files.is_empty() || pkg.conservative_wide {
            continue;
        }
        let pkg_changed = pkg
            .owned_files
            .iter()
            .chain(pkg.test_files.iter())
            .any(|f| changed_go_files.contains(f.as_str()));
        if !pkg_changed {
            continue;
        }
        let mut tests = BTreeSet::new();
        for tf in &pkg.test_files {
            let Some(fi) = payload.files.get(tf) else {
                continue;
            };
            for sym in &fi.symbols {
                let is_go_test = sym.name.starts_with("Test") && sym.kind == SymbolKind::Fn;
                if !is_go_test {
                    continue;
                }
                let direct = changed_syms.contains(sym.name.as_str());
                let refs = sym
                    .refs
                    .iter()
                    .any(|r| changed_syms.contains(bare_ident(r)));
                if direct || refs {
                    tests.insert(sym.name.clone());
                }
            }
        }
        if !tests.is_empty() {
            out.insert(pkg.import_path.clone(), tests.into_iter().collect());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        model::{
            BaseSource, ChangedFile, ChangedSymbol, FileIndex, FileSymbol, IndexedGoPackage,
            IndexedPackage, IndexedPyPackage, IndexedTarget, IndexedTsProject, ParseStatus,
            Visibility,
        },
        parse::parse_rust_bytes,
    };

    fn mk_impact(
        files: Vec<ChangedFile>,
        symbols: Vec<ChangedSymbol>,
        targets: Vec<AffectedTarget>,
        widened: WideningScope,
    ) -> ImpactReport {
        ImpactReport {
            workspace_root: "/ws".to_string(),
            base_commit: None,
            base_source: BaseSource::Head,
            widened,
            fallback_reasons: Vec::new(),
            changed_files: files,
            changed_symbols: symbols,
            affected_packages: vec!["a".to_string()],
            affected_targets: targets,
            disabled_targets: Vec::new(),
            affected_check_packages: Vec::new(),
            affected_check_targets: Vec::new(),
        }
    }

    #[test]
    fn direct_and_transitive_rust_test_narrowing_and_widening() {
        let src = br#"
pub fn helper_a() -> i32 { 1 }
pub fn helper_b() -> i32 { helper_a() + 1 }
pub fn unrelated() -> i32 { 9 }
pub struct Config { pub x: i32 }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_direct_a() { assert_eq!(helper_a(), 1); }
    #[test]
    fn test_transitive_b() { assert_eq!(helper_b(), 2); }
    #[test]
    fn test_unrelated() { assert_eq!(unrelated(), 9); }
}
"#;
        let fi = parse_rust_bytes("a/src/lib.rs", src, 1024 * 1024);
        let mut files = BTreeMap::new();
        files.insert("a/src/lib.rs".to_string(), fi);
        let payload = BaseIndexPayload {
            packages: vec![IndexedPackage {
                name: "a".to_string(),
                version: "0.1.0".to_string(),
                dir: "a".to_string(),
                manifest_path: "a/Cargo.toml".to_string(),
                proc_macro: false,
                build_script: None,
                targets: vec![IndexedTarget {
                    kind: TargetKind::Lib,
                    name: "a".to_string(),
                    root_path: "a/src/lib.rs".to_string(),
                    test: true,
                    doctest: false,
                    rust_linkable: true,
                    owned_files: vec!["a/src/lib.rs".to_string()],
                    file_mod_paths: BTreeMap::new(),
                    conservative_wide: false,
                    wide_reasons: Vec::new(),
                }],
                normal_deps: Vec::new(),
                dev_deps: Vec::new(),
                build_deps: Vec::new(),
                normal_dep_dirs: Vec::new(),
                dev_dep_dirs: Vec::new(),
                build_dep_dirs: Vec::new(),
            }],
            files,
            ..BaseIndexPayload::default()
        };

        let target = AffectedTarget {
            package: "a".to_string(),
            kind: AffectedTargetKind::Lib,
            name: "a".to_string(),
        };

        // 1. Editing helper_a selects test_direct_a and test_transitive_b, skips test_unrelated.
        let imp = mk_impact(
            vec![ChangedFile {
                path: "a/src/lib.rs".to_string(),
                status: "modified".to_string(),
                cfg_test_only: false,
            }],
            vec![ChangedSymbol {
                package: "a".to_string(),
                qualified_name: "helper_a".to_string(),
                kind: SymbolKind::Fn,
                change: "modified".to_string(),
                file: "a/src/lib.rs".to_string(),
            }],
            vec![target.clone()],
            WideningScope::None,
        );
        let plan = compute_test_reachability_with_payload(&payload, &imp);
        assert_eq!(plan.per_target.len(), 1);
        assert!(!plan.per_target[0].wide_target);
        assert_eq!(
            plan.per_target[0].tests,
            vec![
                "tests::test_direct_a".to_string(),
                "tests::test_transitive_b".to_string()
            ]
        );

        // 2. Editing a struct widens conservatively to the whole target.
        let imp_struct = mk_impact(
            vec![ChangedFile {
                path: "a/src/lib.rs".to_string(),
                status: "modified".to_string(),
                cfg_test_only: false,
            }],
            vec![ChangedSymbol {
                package: "a".to_string(),
                qualified_name: "Config".to_string(),
                kind: SymbolKind::Struct,
                change: "modified".to_string(),
                file: "a/src/lib.rs".to_string(),
            }],
            vec![target.clone()],
            WideningScope::None,
        );
        let plan_struct = compute_test_reachability_with_payload(&payload, &imp_struct);
        assert!(plan_struct.per_target[0].wide_target);

        // 3. Editing a #[test] inside `mod tests` (where `mod tests` is also modified) still narrows.
        let imp_mod_and_test = mk_impact(
            vec![ChangedFile {
                path: "a/src/lib.rs".to_string(),
                status: "modified".to_string(),
                cfg_test_only: true,
            }],
            vec![
                ChangedSymbol {
                    package: "a".to_string(),
                    qualified_name: "tests".to_string(),
                    kind: SymbolKind::Mod,
                    change: "modified".to_string(),
                    file: "a/src/lib.rs".to_string(),
                },
                ChangedSymbol {
                    package: "a".to_string(),
                    qualified_name: "tests::test_direct_a".to_string(),
                    kind: SymbolKind::Fn,
                    change: "modified".to_string(),
                    file: "a/src/lib.rs".to_string(),
                },
            ],
            vec![target.clone()],
            WideningScope::None,
        );
        let plan_mod = compute_test_reachability_with_payload(&payload, &imp_mod_and_test);
        assert!(!plan_mod.per_target[0].wide_target);
        assert_eq!(
            plan_mod.per_target[0].tests,
            vec!["tests::test_direct_a".to_string()]
        );

        // 4. Editing a trait impl widens conservatively.
        let imp_trait_impl = mk_impact(
            vec![ChangedFile {
                path: "a/src/lib.rs".to_string(),
                status: "modified".to_string(),
                cfg_test_only: false,
            }],
            vec![
                ChangedSymbol {
                    package: "a".to_string(),
                    qualified_name: "Display for Config".to_string(),
                    kind: SymbolKind::Impl,
                    change: "modified".to_string(),
                    file: "a/src/lib.rs".to_string(),
                },
                ChangedSymbol {
                    package: "a".to_string(),
                    qualified_name: "Config::fmt".to_string(),
                    kind: SymbolKind::Method,
                    change: "modified".to_string(),
                    file: "a/src/lib.rs".to_string(),
                },
            ],
            vec![target],
            WideningScope::None,
        );
        let plan_trait = compute_test_reachability_with_payload(&payload, &imp_trait_impl);
        assert!(plan_trait.per_target[0].wide_target);
    }

    #[test]
    fn truncated_refs_and_polyglot_narrowing() {
        let mut big_refs = Vec::new();
        for i in 0..MAX_SYMBOL_REFS {
            big_refs.push(format!("sym_{i}"));
        }
        let fi = FileIndex {
            content_hash: "h".to_string(),
            parse_status: ParseStatus::Ok,
            symbols: vec![
                FileSymbol {
                    qualified_name: "target_fn".to_string(),
                    name: "target_fn".to_string(),
                    kind: SymbolKind::Fn,
                    visibility: Visibility::Public,
                    start_line: 1,
                    end_line: 1,
                    is_test: false,
                    is_test_fn: false,
                    token_hash: "t1".to_string(),
                    sig_end_line: 1,
                    refs: Vec::new(),
                },
                FileSymbol {
                    qualified_name: "test_truncated".to_string(),
                    name: "test_truncated".to_string(),
                    kind: SymbolKind::Fn,
                    visibility: Visibility::Private,
                    start_line: 2,
                    end_line: 2,
                    is_test: true,
                    is_test_fn: true,
                    token_hash: "t2".to_string(),
                    sig_end_line: 2,
                    refs: big_refs,
                },
            ],
            mod_decls: Vec::new(),
            static_includes: Vec::new(),
            has_dynamic_include: false,
            non_test_hash: None,
            test_fns: Vec::new(),
            has_dynamic_tests: false,
            has_doc_blocks: false,
            has_dynamic_doctests: false,
            doc_test_candidates: Vec::new(),
            language: Language::Rust,
            js_imports: Vec::new(),
            has_dynamic_import: false,
        };
        let mut files = BTreeMap::new();
        files.insert("a/src/lib.rs".to_string(), fi);
        files.insert(
            "web/a.test.ts".to_string(),
            FileIndex {
                content_hash: "j1".to_string(),
                parse_status: ParseStatus::Ok,
                symbols: vec![FileSymbol {
                    qualified_name: "t".to_string(),
                    name: "t".to_string(),
                    kind: SymbolKind::Fn,
                    visibility: Visibility::Public,
                    start_line: 1,
                    end_line: 1,
                    is_test: true,
                    is_test_fn: true,
                    token_hash: "j".to_string(),
                    sig_end_line: 1,
                    refs: vec!["foo".to_string()],
                }],
                mod_decls: Vec::new(),
                static_includes: Vec::new(),
                has_dynamic_include: false,
                non_test_hash: None,
                test_fns: Vec::new(),
                has_dynamic_tests: false,
                has_doc_blocks: false,
                has_dynamic_doctests: false,
                doc_test_candidates: Vec::new(),
                language: Language::Ts,
                js_imports: vec!["./foo".to_string()],
                has_dynamic_import: false,
            },
        );
        files.insert(
            "web/b.test.ts".to_string(),
            FileIndex {
                content_hash: "j2".to_string(),
                parse_status: ParseStatus::Ok,
                symbols: Vec::new(),
                mod_decls: Vec::new(),
                static_includes: Vec::new(),
                has_dynamic_include: false,
                non_test_hash: None,
                test_fns: Vec::new(),
                has_dynamic_tests: false,
                has_doc_blocks: false,
                has_dynamic_doctests: false,
                doc_test_candidates: Vec::new(),
                language: Language::Ts,
                js_imports: vec!["./bar".to_string()],
                has_dynamic_import: false,
            },
        );
        files.insert(
            "go/pkg_test.go".to_string(),
            FileIndex {
                content_hash: "g1".to_string(),
                parse_status: ParseStatus::Ok,
                symbols: vec![
                    FileSymbol {
                        qualified_name: "TestFoo".to_string(),
                        name: "TestFoo".to_string(),
                        kind: SymbolKind::Fn,
                        visibility: Visibility::Public,
                        start_line: 1,
                        end_line: 3,
                        is_test: true,
                        is_test_fn: true,
                        token_hash: "g".to_string(),
                        sig_end_line: 1,
                        refs: vec!["GoHelper".to_string()],
                    },
                    FileSymbol {
                        qualified_name: "TestOther".to_string(),
                        name: "TestOther".to_string(),
                        kind: SymbolKind::Fn,
                        visibility: Visibility::Public,
                        start_line: 5,
                        end_line: 7,
                        is_test: true,
                        is_test_fn: true,
                        token_hash: "g2".to_string(),
                        sig_end_line: 5,
                        refs: vec!["OtherHelper".to_string()],
                    },
                ],
                mod_decls: Vec::new(),
                static_includes: Vec::new(),
                has_dynamic_include: false,
                non_test_hash: None,
                test_fns: Vec::new(),
                has_dynamic_tests: false,
                has_doc_blocks: false,
                has_dynamic_doctests: false,
                doc_test_candidates: Vec::new(),
                language: Language::Go,
                js_imports: Vec::new(),
                has_dynamic_import: false,
            },
        );

        let payload = BaseIndexPayload {
            packages: vec![IndexedPackage {
                name: "a".to_string(),
                version: "0.1.0".to_string(),
                dir: "a".to_string(),
                manifest_path: "a/Cargo.toml".to_string(),
                proc_macro: false,
                build_script: None,
                targets: vec![IndexedTarget {
                    kind: TargetKind::Lib,
                    name: "a".to_string(),
                    root_path: "a/src/lib.rs".to_string(),
                    test: true,
                    doctest: false,
                    rust_linkable: true,
                    owned_files: vec!["a/src/lib.rs".to_string()],
                    file_mod_paths: BTreeMap::new(),
                    conservative_wide: false,
                    wide_reasons: Vec::new(),
                }],
                normal_deps: Vec::new(),
                dev_deps: Vec::new(),
                build_deps: Vec::new(),
                normal_dep_dirs: Vec::new(),
                dev_dep_dirs: Vec::new(),
                build_dep_dirs: Vec::new(),
            }],
            ts_projects: vec![IndexedTsProject {
                path: "web/tsconfig.json".to_string(),
                dir: "web".to_string(),
                package: "web".to_string(),
                extends: Vec::new(),
                references: Vec::new(),
                base_url: None,
                paths: BTreeMap::new(),
                owned_files: vec!["web/foo.ts".to_string()],
                test_files: vec!["web/a.test.ts".to_string(), "web/b.test.ts".to_string()],
                conservative_wide: false,
                wide_reasons: Vec::new(),
            }],
            py_packages: vec![IndexedPyPackage {
                name: "pypkg".to_string(),
                import_name: "pypkg".to_string(),
                dir: "py".to_string(),
                manifest_path: "py/pyproject.toml".to_string(),
                src_root: "py".to_string(),
                local_deps: Vec::new(),
                owned_files: vec!["py/mod.py".to_string()],
                test_files: vec!["py/test_mod.py".to_string()],
                conservative_wide: false,
                wide_reasons: Vec::new(),
            }],
            go_packages: vec![IndexedGoPackage {
                name: "example.com/pkg".to_string(),
                import_path: "example.com/pkg".to_string(),
                module_path: "example.com".to_string(),
                dir: "go".to_string(),
                manifest_path: "go/go.mod".to_string(),
                local_deps: Vec::new(),
                owned_files: vec!["go/pkg.go".to_string()],
                test_files: vec!["go/pkg_test.go".to_string()],
                embed_patterns: Vec::new(),
                test_embed_patterns: Vec::new(),
                conservative_wide: false,
                wide_reasons: Vec::new(),
            }],
            files,
            ..BaseIndexPayload::default()
        };

        let imp = mk_impact(
            vec![
                ChangedFile {
                    path: "a/src/lib.rs".to_string(),
                    status: "modified".to_string(),
                    cfg_test_only: false,
                },
                ChangedFile {
                    path: "web/foo.ts".to_string(),
                    status: "modified".to_string(),
                    cfg_test_only: false,
                },
                ChangedFile {
                    path: "go/pkg.go".to_string(),
                    status: "modified".to_string(),
                    cfg_test_only: false,
                },
            ],
            vec![
                ChangedSymbol {
                    package: "a".to_string(),
                    qualified_name: "target_fn".to_string(),
                    kind: SymbolKind::Fn,
                    change: "modified".to_string(),
                    file: "a/src/lib.rs".to_string(),
                },
                ChangedSymbol {
                    package: "example.com/pkg".to_string(),
                    qualified_name: "GoHelper".to_string(),
                    kind: SymbolKind::Fn,
                    change: "modified".to_string(),
                    file: "go/pkg.go".to_string(),
                },
            ],
            vec![AffectedTarget {
                package: "a".to_string(),
                kind: AffectedTargetKind::Lib,
                name: "a".to_string(),
            }],
            WideningScope::None,
        );
        let plan = compute_test_reachability_with_payload(&payload, &imp);
        assert_eq!(plan.per_target[0].tests, vec!["test_truncated".to_string()]);
        assert_eq!(plan.js_test_files["web"], vec!["web/a.test.ts".to_string()]);
        assert_eq!(
            plan.go_test_patterns["example.com/pkg"],
            vec!["TestFoo".to_string()]
        );
    }
}
