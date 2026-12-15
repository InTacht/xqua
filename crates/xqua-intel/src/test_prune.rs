//! AST-backed `-- <filter>` test binary and doctest pruning (zero false negatives).

use std::{collections::BTreeSet, path::Path};

use serde::{Deserialize, Serialize};
use xqua_home::Home;
use xqua_os::{Host, Result};

use crate::{
    graph::{combine_qualified, path_inside_dir, project_doc_candidate},
    model::{
        BaseIndexPayload, IndexedJsPackage, IndexedPackage, IndexedTarget, Language, ParseStatus,
        TargetKind,
    },
    overlay,
};

/// Cargo test target kind evaluated by `-- <filter>` pruning.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PruneTargetKind {
    Lib,
    Bin,
    Test,
    Doctest,
}

/// One candidate test target supplied by the engine for `-- <filter>` pruning.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PruneCandidateTarget {
    pub pkg: String,
    pub kind: PruneTargetKind,
    pub name: String,
    pub harness: bool,
}

/// Request for AST-backed `-- <filter>` test target and doctest pruning.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestFilterPruneRequest {
    pub filters: Vec<String>,
    pub exact: bool,
    pub skips: Vec<String>,
    pub list_only: bool,
    pub unknown_flag: bool,
    pub include_doctests: bool,
    pub candidates: Vec<PruneCandidateTarget>,
}

/// Conservative pruning outcome for `-- <filter>`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestFilterPrunePlan {
    pub kept_targets: Vec<PruneCandidateTarget>,
    pub pruned_targets: Vec<PruneCandidateTarget>,
    pub conservative_keeps: Vec<PruneCandidateTarget>,
    pub kept_doctests: Vec<String>,
}

/// Evaluate `-- <filter>` binary and doctest pruning against the effective workspace
/// (`HEAD` base index + live in-memory worktree overlay).
///
/// Guarantees zero false negatives: any parse error, dynamic `mod`/`include!`,
/// `macro_rules!`/macro outside a `#[test]` body, `#[cfg_attr(..., test)]`,
/// non-allowlisted attribute macro, custom `harness = false`, `--list`, or
/// unknown flag keeps affected targets conservatively.
pub fn prune_test_targets_for_filter(
    home: &Home,
    host: &Host<'_>,
    start_dir: &Path,
    req: &TestFilterPruneRequest,
) -> Result<TestFilterPrunePlan> {
    if req.candidates.is_empty() {
        return Ok(TestFilterPrunePlan::default());
    }
    if req.filters.is_empty() && req.skips.is_empty() {
        return Ok(keep_all_plan(req, false));
    }
    if req.list_only || req.unknown_flag {
        return Ok(keep_all_plan(req, true));
    }
    if !req.include_doctests
        && req
            .candidates
            .iter()
            .all(|c| !c.harness && c.kind != PruneTargetKind::Doctest)
    {
        return Ok(keep_all_plan(req, true));
    }

    let config = home.config(host)?;
    let ws_git = overlay::resolve_workspace_git(home, host, start_dir)?;
    let eff = overlay::load_effective_workspace(home, host, &config, &ws_git, false, false)?;
    if eff.file_cap_exceeded {
        return Ok(keep_all_plan(req, true));
    }
    Ok(prune_test_targets_with_payload(&eff.payload, req))
}

/// Pure payload evaluator for `-- <filter>` pruning (used by [`prune_test_targets_for_filter`]
/// and unit tests).
pub fn prune_test_targets_with_payload(
    payload: &BaseIndexPayload,
    req: &TestFilterPruneRequest,
) -> TestFilterPrunePlan {
    if req.candidates.is_empty() {
        return TestFilterPrunePlan::default();
    }
    if req.filters.is_empty() && req.skips.is_empty() {
        return keep_all_with_payload(payload, req, false);
    }
    if req.list_only || req.unknown_flag {
        return keep_all_with_payload(payload, req, true);
    }

    let mut plan = TestFilterPrunePlan::default();
    let mut kept_doctest_set: BTreeSet<String> = BTreeSet::new();
    let mut explicit_doctest_pkgs: BTreeSet<String> = BTreeSet::new();
    let mut candidate_pkgs: Vec<String> = Vec::new();
    let mut seen_pkgs: BTreeSet<String> = BTreeSet::new();

    for cand in &req.candidates {
        if seen_pkgs.insert(cand.pkg.clone()) {
            candidate_pkgs.push(cand.pkg.clone());
        }
        let pkg = payload.packages.iter().find(|p| p.name == cand.pkg);

        match cand.kind {
            PruneTargetKind::Lib | PruneTargetKind::Bin | PruneTargetKind::Test => {
                if !cand.harness {
                    plan.kept_targets.push(cand.clone());
                    plan.conservative_keeps.push(cand.clone());
                    continue;
                }
                let Some(pkg) = pkg else {
                    if let Some(js_pkg) = payload.js_packages.iter().find(|p| p.name == cand.pkg) {
                        match eval_js_tests(payload, js_pkg, cand, req) {
                            TargetDecision::Keep => plan.kept_targets.push(cand.clone()),
                            TargetDecision::KeepConservative => {
                                plan.kept_targets.push(cand.clone());
                                plan.conservative_keeps.push(cand.clone());
                            }
                            TargetDecision::Prune => plan.pruned_targets.push(cand.clone()),
                        }
                        continue;
                    }
                    plan.kept_targets.push(cand.clone());
                    plan.conservative_keeps.push(cand.clone());
                    continue;
                };
                let Some(target) = find_indexed_target(pkg, cand) else {
                    plan.kept_targets.push(cand.clone());
                    plan.conservative_keeps.push(cand.clone());
                    continue;
                };
                match eval_binary_target(payload, target, req) {
                    TargetDecision::Keep => plan.kept_targets.push(cand.clone()),
                    TargetDecision::KeepConservative => {
                        plan.kept_targets.push(cand.clone());
                        plan.conservative_keeps.push(cand.clone());
                    }
                    TargetDecision::Prune => plan.pruned_targets.push(cand.clone()),
                }
            }
            PruneTargetKind::Doctest => {
                explicit_doctest_pkgs.insert(cand.pkg.clone());
                let Some(pkg) = pkg else {
                    plan.kept_targets.push(cand.clone());
                    plan.conservative_keeps.push(cand.clone());
                    push_kept_doctest(&mut plan.kept_doctests, &mut kept_doctest_set, &cand.pkg);
                    continue;
                };
                match eval_pkg_doctest(payload, pkg, req, true) {
                    TargetDecision::Keep => {
                        plan.kept_targets.push(cand.clone());
                        push_kept_doctest(
                            &mut plan.kept_doctests,
                            &mut kept_doctest_set,
                            &pkg.name,
                        );
                    }
                    TargetDecision::KeepConservative => {
                        plan.kept_targets.push(cand.clone());
                        plan.conservative_keeps.push(cand.clone());
                        push_kept_doctest(
                            &mut plan.kept_doctests,
                            &mut kept_doctest_set,
                            &pkg.name,
                        );
                    }
                    TargetDecision::Prune => {
                        plan.pruned_targets.push(cand.clone());
                    }
                }
            }
        }
    }

    if req.include_doctests {
        for pkg_name in candidate_pkgs {
            if explicit_doctest_pkgs.contains(&pkg_name) {
                continue;
            }
            let Some(pkg) = payload.packages.iter().find(|p| p.name == pkg_name) else {
                push_kept_doctest(&mut plan.kept_doctests, &mut kept_doctest_set, &pkg_name);
                continue;
            };
            match eval_pkg_doctest(payload, pkg, req, false) {
                TargetDecision::Keep | TargetDecision::KeepConservative => {
                    push_kept_doctest(&mut plan.kept_doctests, &mut kept_doctest_set, &pkg.name);
                }
                TargetDecision::Prune => {}
            }
        }
    }

    plan
}

enum TargetDecision {
    Keep,
    KeepConservative,
    Prune,
}

fn keep_all_plan(req: &TestFilterPruneRequest, conservative: bool) -> TestFilterPrunePlan {
    let mut plan = TestFilterPrunePlan {
        kept_targets: req.candidates.clone(),
        pruned_targets: Vec::new(),
        conservative_keeps: if conservative {
            req.candidates.clone()
        } else {
            Vec::new()
        },
        kept_doctests: Vec::new(),
    };
    let mut seen = BTreeSet::new();
    for cand in &req.candidates {
        if (req.include_doctests || cand.kind == PruneTargetKind::Doctest)
            && seen.insert(cand.pkg.clone())
        {
            plan.kept_doctests.push(cand.pkg.clone());
        }
    }
    plan
}

fn keep_all_with_payload(
    payload: &BaseIndexPayload,
    req: &TestFilterPruneRequest,
    conservative: bool,
) -> TestFilterPrunePlan {
    let mut plan = TestFilterPrunePlan {
        kept_targets: req.candidates.clone(),
        pruned_targets: Vec::new(),
        conservative_keeps: if conservative {
            req.candidates.clone()
        } else {
            Vec::new()
        },
        kept_doctests: Vec::new(),
    };
    let mut seen = BTreeSet::new();
    for cand in &req.candidates {
        let should_add = if cand.kind == PruneTargetKind::Doctest {
            true
        } else if req.include_doctests {
            match payload.packages.iter().find(|p| p.name == cand.pkg) {
                Some(pkg) => pkg
                    .targets
                    .iter()
                    .any(|t| t.kind == TargetKind::Lib && t.doctest && t.rust_linkable),
                None => true,
            }
        } else {
            false
        };
        if should_add && seen.insert(cand.pkg.clone()) {
            plan.kept_doctests.push(cand.pkg.clone());
        }
    }
    plan
}

fn push_kept_doctest(out: &mut Vec<String>, seen: &mut BTreeSet<String>, pkg: &str) {
    if seen.insert(pkg.to_string()) {
        out.push(pkg.to_string());
    }
}

fn find_indexed_target<'a>(
    pkg: &'a IndexedPackage,
    cand: &PruneCandidateTarget,
) -> Option<&'a IndexedTarget> {
    pkg.targets.iter().find(|t| match cand.kind {
        PruneTargetKind::Lib => t.kind == TargetKind::Lib,
        PruneTargetKind::Bin => t.kind == TargetKind::Bin && t.name == cand.name,
        PruneTargetKind::Test => t.kind == TargetKind::Test && t.name == cand.name,
        PruneTargetKind::Doctest => false,
    })
}

fn eval_binary_target(
    payload: &BaseIndexPayload,
    target: &IndexedTarget,
    req: &TestFilterPruneRequest,
) -> TargetDecision {
    if target.conservative_wide || target.owned_files.is_empty() {
        return TargetDecision::KeepConservative;
    }

    for file_path in &target.owned_files {
        let Some(fidx) = payload.files.get(file_path) else {
            return TargetDecision::KeepConservative;
        };
        if fidx.parse_status != ParseStatus::Ok || fidx.has_dynamic_tests {
            return TargetDecision::KeepConservative;
        }
    }

    for file_path in &target.owned_files {
        let fidx = &payload.files[file_path];
        let mod_prefix = target
            .file_mod_paths
            .get(file_path)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        for test_fn in &fidx.test_fns {
            let full_path = combine_qualified(mod_prefix, &test_fn.path);
            let matches_filter = req.filters.is_empty()
                || req
                    .filters
                    .iter()
                    .any(|f| matches_libtest(&full_path, f, req.exact));
            let matches_skip = req
                .skips
                .iter()
                .any(|s| matches_libtest(&full_path, s, req.exact));
            if matches_filter && !matches_skip {
                return TargetDecision::Keep;
            }
        }
    }

    TargetDecision::Prune
}

fn eval_pkg_doctest(
    payload: &BaseIndexPayload,
    pkg: &IndexedPackage,
    req: &TestFilterPruneRequest,
    explicit_candidate: bool,
) -> TargetDecision {
    let Some(lib) = pkg.targets.iter().find(|t| t.kind == TargetKind::Lib) else {
        return if explicit_candidate {
            TargetDecision::KeepConservative
        } else {
            TargetDecision::Prune
        };
    };
    if !lib.doctest || !lib.rust_linkable {
        return if explicit_candidate {
            TargetDecision::KeepConservative
        } else {
            TargetDecision::Prune
        };
    }
    if lib.conservative_wide || lib.owned_files.is_empty() {
        return TargetDecision::KeepConservative;
    }

    let mut any_doc_blocks = false;
    for file_path in &lib.owned_files {
        let Some(fidx) = payload.files.get(file_path) else {
            return TargetDecision::KeepConservative;
        };
        if fidx.parse_status != ParseStatus::Ok || fidx.has_dynamic_doctests {
            return TargetDecision::KeepConservative;
        }
        if fidx.has_doc_blocks {
            any_doc_blocks = true;
        }
    }

    if !any_doc_blocks {
        return TargetDecision::Prune;
    }
    if req.filters.is_empty() {
        // Never prune doctests on `--skip` alone without positional filters.
        return TargetDecision::Keep;
    }

    let mut any_candidate = false;
    for file_path in &lib.owned_files {
        let fidx = &payload.files[file_path];
        let mod_prefix = lib
            .file_mod_paths
            .get(file_path)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        for raw_cand in &fidx.doc_test_candidates {
            any_candidate = true;
            let projected = project_doc_candidate(mod_prefix, raw_cand);
            if req
                .filters
                .iter()
                .any(|f| matches_libtest(&projected, f, req.exact))
            {
                return TargetDecision::Keep;
            }
        }
    }

    if !any_candidate {
        return TargetDecision::KeepConservative;
    }
    TargetDecision::Prune
}

fn eval_js_tests(
    payload: &BaseIndexPayload,
    pkg: &IndexedJsPackage,
    cand: &PruneCandidateTarget,
    req: &TestFilterPruneRequest,
) -> TargetDecision {
    let mut files: Vec<String> = payload
        .ts_projects
        .iter()
        .filter(|proj| proj.package == pkg.name)
        .flat_map(|proj| proj.test_files.iter().cloned())
        .collect();
    if files.is_empty() {
        for (path, idx) in &payload.files {
            if idx.language != Language::Rust
                && xqua_eco_js::is_js_test_file(path)
                && path_inside_dir(path, &pkg.dir)
            {
                files.push(path.clone());
            }
        }
    }
    files.sort();
    files.dedup();
    if cand.name != pkg.name && cand.name != "test" {
        let narrowed: Vec<String> = files
            .iter()
            .filter(|path| path.ends_with(&cand.name) || path.contains(&cand.name))
            .cloned()
            .collect();
        if !narrowed.is_empty() {
            files = narrowed;
        }
    }
    if files.is_empty() {
        return TargetDecision::KeepConservative;
    }
    for file_path in &files {
        let Some(fidx) = payload.files.get(file_path) else {
            return TargetDecision::KeepConservative;
        };
        if fidx.parse_status != ParseStatus::Ok || fidx.has_dynamic_import || fidx.has_dynamic_tests
        {
            return TargetDecision::KeepConservative;
        }
    }
    for file_path in &files {
        let fidx = &payload.files[file_path];
        let file_hit = req.filters.is_empty()
            || req
                .filters
                .iter()
                .any(|filter| matches_libtest(file_path, filter, req.exact));
        let file_skip = req
            .skips
            .iter()
            .any(|skip| matches_libtest(file_path, skip, req.exact));
        if file_hit && !file_skip && !fidx.test_fns.is_empty() {
            return TargetDecision::Keep;
        }
        for test_fn in &fidx.test_fns {
            let matches_filter = req.filters.is_empty()
                || req
                    .filters
                    .iter()
                    .any(|filter| matches_libtest(&test_fn.path, filter, req.exact));
            let matches_skip = req
                .skips
                .iter()
                .any(|skip| matches_libtest(&test_fn.path, skip, req.exact));
            if matches_filter && !matches_skip {
                return TargetDecision::Keep;
            }
        }
    }
    TargetDecision::Prune
}

fn matches_libtest(test_name: &str, pattern: &str, exact: bool) -> bool {
    if exact {
        test_name == pattern
    } else {
        test_name.contains(pattern)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::{
        model::{IndexedPackage, IndexedTarget},
        parse::parse_rust_bytes,
    };

    fn make_pkg(name: &str, targets: Vec<IndexedTarget>) -> IndexedPackage {
        IndexedPackage {
            name: name.to_string(),
            version: "0.1.0".to_string(),
            dir: name.to_string(),
            manifest_path: format!("{name}/Cargo.toml"),
            proc_macro: false,
            build_script: None,
            targets,
            normal_deps: Vec::new(),
            dev_deps: Vec::new(),
            build_deps: Vec::new(),
            normal_dep_dirs: Vec::new(),
            dev_dep_dirs: Vec::new(),
            build_dep_dirs: Vec::new(),
        }
    }

    fn make_target(
        kind: TargetKind,
        name: &str,
        root_path: &str,
        owned: Vec<(&str, Vec<&str>)>,
        doctest: bool,
        conservative_wide: bool,
    ) -> IndexedTarget {
        let mut owned_files = Vec::new();
        let mut file_mod_paths = BTreeMap::new();
        for (path, prefix) in owned {
            owned_files.push(path.to_string());
            file_mod_paths.insert(
                path.to_string(),
                prefix.into_iter().map(str::to_string).collect(),
            );
        }
        IndexedTarget {
            kind,
            name: name.to_string(),
            root_path: root_path.to_string(),
            test: true,
            doctest,
            rust_linkable: kind == TargetKind::Lib,
            owned_files,
            file_mod_paths,
            conservative_wide,
            wide_reasons: Vec::new(),
        }
    }

    fn parse_into(files: &mut BTreeMap<String, crate::model::FileIndex>, path: &str, src: &str) {
        files.insert(
            path.to_string(),
            parse_rust_bytes(path, src.as_bytes(), 1024 * 1024),
        );
    }

    #[test]
    fn test_prune_exact_substring_and_any_skip_semantics() {
        let mut files = BTreeMap::new();
        parse_into(
            &mut files,
            "a/src/lib.rs",
            r#"
#[cfg(test)]
mod tests {
    #[test]
    fn alpha_one() {}
    #[test]
    fn beta_two() {}
}
"#,
        );
        parse_into(
            &mut files,
            "a/tests/it.rs",
            r#"
mod sub;
#[test]
fn integration_alpha() {}
"#,
        );
        parse_into(
            &mut files,
            "a/tests/sub.rs",
            r#"
#[test]
fn gamma_only() {}
"#,
        );
        parse_into(
            &mut files,
            "a/src/bin/cli.rs",
            r#"
fn main() {}
#[test]
fn cli_smoke() {}
"#,
        );

        let pkg_a = make_pkg(
            "a",
            vec![
                make_target(
                    TargetKind::Lib,
                    "a",
                    "a/src/lib.rs",
                    vec![("a/src/lib.rs", vec![])],
                    true,
                    false,
                ),
                make_target(
                    TargetKind::Test,
                    "it",
                    "a/tests/it.rs",
                    vec![("a/tests/it.rs", vec![]), ("a/tests/sub.rs", vec!["sub"])],
                    false,
                    false,
                ),
                make_target(
                    TargetKind::Bin,
                    "cli",
                    "a/src/bin/cli.rs",
                    vec![("a/src/bin/cli.rs", vec![])],
                    false,
                    false,
                ),
            ],
        );
        let payload = BaseIndexPayload {
            packages: vec![pkg_a],
            external_deps: Vec::new(),
            files,
            ..BaseIndexPayload::default()
        };
        let candidates = vec![
            PruneCandidateTarget {
                pkg: "a".into(),
                kind: PruneTargetKind::Lib,
                name: "a".into(),
                harness: true,
            },
            PruneCandidateTarget {
                pkg: "a".into(),
                kind: PruneTargetKind::Test,
                name: "it".into(),
                harness: true,
            },
            PruneCandidateTarget {
                pkg: "a".into(),
                kind: PruneTargetKind::Bin,
                name: "cli".into(),
                harness: true,
            },
        ];

        // Substring filter matching submodule `sub::gamma_only` keeps `it` and prunes `lib` & `cli`.
        let sub_plan = prune_test_targets_with_payload(
            &payload,
            &TestFilterPruneRequest {
                filters: vec!["sub::gamma".into()],
                exact: false,
                skips: Vec::new(),
                list_only: false,
                unknown_flag: false,
                include_doctests: true,
                candidates: candidates.clone(),
            },
        );
        assert_eq!(sub_plan.kept_targets, vec![candidates[1].clone()]);
        assert_eq!(
            sub_plan.pruned_targets,
            vec![candidates[0].clone(), candidates[2].clone()]
        );
        assert!(sub_plan.kept_doctests.is_empty());

        // Exact filter requires full `tests::alpha_one`, not `"alpha_one"`.
        let exact_miss = prune_test_targets_with_payload(
            &payload,
            &TestFilterPruneRequest {
                filters: vec!["alpha_one".into()],
                exact: true,
                ..TestFilterPruneRequest {
                    candidates: candidates.clone(),
                    ..Default::default()
                }
            },
        );
        assert!(exact_miss.kept_targets.is_empty());
        assert_eq!(exact_miss.pruned_targets.len(), 3);

        let exact_hit = prune_test_targets_with_payload(
            &payload,
            &TestFilterPruneRequest {
                filters: vec!["tests::alpha_one".into()],
                exact: true,
                candidates: candidates.clone(),
                ..Default::default()
            },
        );
        assert_eq!(exact_hit.kept_targets, vec![candidates[0].clone()]);

        // Multiple `--skip` flags use ANY skip logic: skipping `alpha_one` OR `beta_two` prunes `lib`.
        let multi_skip = prune_test_targets_with_payload(
            &payload,
            &TestFilterPruneRequest {
                filters: Vec::new(),
                exact: false,
                skips: vec!["alpha".into(), "beta".into(), "cli".into()],
                candidates: candidates.clone(),
                ..Default::default()
            },
        );
        assert_eq!(multi_skip.kept_targets, vec![candidates[1].clone()]);
        assert_eq!(
            multi_skip.pruned_targets,
            vec![candidates[0].clone(), candidates[2].clone()]
        );
    }

    #[test]
    fn test_prune_conservative_keeps_for_macros_attrs_harness_and_errors() {
        let mut files = BTreeMap::new();
        parse_into(
            &mut files,
            "a/tests/with_macro.rs",
            r#"
macro_rules! gen_test {
    ($name:ident) => { #[test] fn $name() {} };
}
gen_test!(generated);
"#,
        );
        parse_into(
            &mut files,
            "a/tests/with_cfg_attr.rs",
            r#"
#[cfg_attr(feature = "extra", test)]
fn conditional() {}
"#,
        );
        parse_into(
            &mut files,
            "a/tests/with_attr_macro.rs",
            r#"
#[tokio::test]
async fn async_it() {}
"#,
        );
        parse_into(
            &mut files,
            "a/tests/custom_harness.rs",
            r#"
fn main() {}
"#,
        );
        parse_into(
            &mut files,
            "a/tests/broken.rs",
            r#"
fn invalid_syntax( {
"#,
        );
        parse_into(
            &mut files,
            "a/tests/safe_macro_in_body.rs",
            r#"
#[test]
#[ignore = "slow"]
#[should_panic(expected = "boom")]
#[allow(dead_code)]
fn only_body_macro() {
    macro_rules! check { ($x:expr) => { assert_eq!($x, 1); }; }
    check!(1);
}
"#,
        );

        let pkg_a = make_pkg(
            "a",
            vec![
                make_target(
                    TargetKind::Test,
                    "with_macro",
                    "a/tests/with_macro.rs",
                    vec![("a/tests/with_macro.rs", vec![])],
                    false,
                    false,
                ),
                make_target(
                    TargetKind::Test,
                    "with_cfg_attr",
                    "a/tests/with_cfg_attr.rs",
                    vec![("a/tests/with_cfg_attr.rs", vec![])],
                    false,
                    false,
                ),
                make_target(
                    TargetKind::Test,
                    "with_attr_macro",
                    "a/tests/with_attr_macro.rs",
                    vec![("a/tests/with_attr_macro.rs", vec![])],
                    false,
                    false,
                ),
                make_target(
                    TargetKind::Test,
                    "custom_harness",
                    "a/tests/custom_harness.rs",
                    vec![("a/tests/custom_harness.rs", vec![])],
                    false,
                    false,
                ),
                make_target(
                    TargetKind::Test,
                    "broken",
                    "a/tests/broken.rs",
                    vec![("a/tests/broken.rs", vec![])],
                    false,
                    false,
                ),
                make_target(
                    TargetKind::Test,
                    "safe_macro_in_body",
                    "a/tests/safe_macro_in_body.rs",
                    vec![("a/tests/safe_macro_in_body.rs", vec![])],
                    false,
                    false,
                ),
            ],
        );
        let payload = BaseIndexPayload {
            packages: vec![pkg_a],
            external_deps: Vec::new(),
            files,
            ..BaseIndexPayload::default()
        };
        let candidates = vec![
            PruneCandidateTarget {
                pkg: "a".into(),
                kind: PruneTargetKind::Test,
                name: "with_macro".into(),
                harness: true,
            },
            PruneCandidateTarget {
                pkg: "a".into(),
                kind: PruneTargetKind::Test,
                name: "with_cfg_attr".into(),
                harness: true,
            },
            PruneCandidateTarget {
                pkg: "a".into(),
                kind: PruneTargetKind::Test,
                name: "with_attr_macro".into(),
                harness: true,
            },
            PruneCandidateTarget {
                pkg: "a".into(),
                kind: PruneTargetKind::Test,
                name: "custom_harness".into(),
                harness: false,
            },
            PruneCandidateTarget {
                pkg: "a".into(),
                kind: PruneTargetKind::Test,
                name: "broken".into(),
                harness: true,
            },
            PruneCandidateTarget {
                pkg: "a".into(),
                kind: PruneTargetKind::Test,
                name: "safe_macro_in_body".into(),
                harness: true,
            },
        ];

        let plan = prune_test_targets_with_payload(
            &payload,
            &TestFilterPruneRequest {
                filters: vec!["completely_unrelated".into()],
                candidates: candidates.clone(),
                ..Default::default()
            },
        );
        // Only `safe_macro_in_body` is safely pruned; all 5 conservative cases are kept.
        assert_eq!(plan.pruned_targets, vec![candidates[5].clone()]);
        assert_eq!(plan.kept_targets, candidates[0..5].to_vec());
        assert_eq!(plan.conservative_keeps, candidates[0..5].to_vec());

        // `list_only` or `unknown_flag` keeps everything conservatively.
        let list_plan = prune_test_targets_with_payload(
            &payload,
            &TestFilterPruneRequest {
                filters: vec!["completely_unrelated".into()],
                list_only: true,
                candidates: candidates.clone(),
                ..Default::default()
            },
        );
        assert!(list_plan.pruned_targets.is_empty());
        assert_eq!(list_plan.kept_targets.len(), 6);
        assert_eq!(list_plan.conservative_keeps.len(), 6);
    }

    #[test]
    fn test_prune_doctest_line_matching_skip_and_dynamic_docs() {
        let mut files = BTreeMap::new();
        // Crate with doctest on line 2 (crate-level) and line 7 (`fn alpha`) and submod line 6.
        parse_into(
            &mut files,
            "doc_pkg/src/lib.rs",
            "//! Crate doc\n//! ```\n//! let _ = 1;\n//! ```\npub mod sub;\n/// Alpha\n/// ```\n/// let _ = 2;\n/// ```\npub fn alpha() {}\n",
        );
        parse_into(
            &mut files,
            "doc_pkg/src/sub.rs",
            "//! Submod\n//! ```\n//! let _ = 3;\n//! ```\n/// Beta\n/// ```\n/// let _ = 4;\n/// ```\npub fn beta() {}\n",
        );
        // Crate with zero doc blocks (only #[cfg(test)] doc comment does not count).
        parse_into(
            &mut files,
            "nodoc_pkg/src/lib.rs",
            "/// Just prose, no code block.\npub fn plain() {}\n#[cfg(test)]\nmod t {\n/// ```\n/// let _ = 1;\n/// ```\nfn helper() {}\n}\n",
        );
        // Crate with #[doc = include_str!(...)] dynamic doctests.
        parse_into(
            &mut files,
            "dyndoc_pkg/src/lib.rs",
            "#![doc = include_str!(\"../README.md\")]\npub fn dyn_doc() {}\n",
        );

        let doc_pkg = make_pkg(
            "doc_pkg",
            vec![make_target(
                TargetKind::Lib,
                "doc_pkg",
                "doc_pkg/src/lib.rs",
                vec![
                    ("doc_pkg/src/lib.rs", vec![]),
                    ("doc_pkg/src/sub.rs", vec!["sub"]),
                ],
                true,
                false,
            )],
        );
        let nodoc_pkg = make_pkg(
            "nodoc_pkg",
            vec![make_target(
                TargetKind::Lib,
                "nodoc_pkg",
                "nodoc_pkg/src/lib.rs",
                vec![("nodoc_pkg/src/lib.rs", vec![])],
                true,
                false,
            )],
        );
        let dyndoc_pkg = make_pkg(
            "dyndoc_pkg",
            vec![make_target(
                TargetKind::Lib,
                "dyndoc_pkg",
                "dyndoc_pkg/src/lib.rs",
                vec![("dyndoc_pkg/src/lib.rs", vec![])],
                true,
                false,
            )],
        );
        let payload = BaseIndexPayload {
            packages: vec![doc_pkg, nodoc_pkg, dyndoc_pkg],
            external_deps: Vec::new(),
            files,
            ..BaseIndexPayload::default()
        };
        let candidates = vec![
            PruneCandidateTarget {
                pkg: "doc_pkg".into(),
                kind: PruneTargetKind::Doctest,
                name: "doc_pkg".into(),
                harness: true,
            },
            PruneCandidateTarget {
                pkg: "nodoc_pkg".into(),
                kind: PruneTargetKind::Doctest,
                name: "nodoc_pkg".into(),
                harness: true,
            },
            PruneCandidateTarget {
                pkg: "dyndoc_pkg".into(),
                kind: PruneTargetKind::Doctest,
                name: "dyndoc_pkg".into(),
                harness: true,
            },
        ];

        // Exact line match on submodule function `doc_pkg/src/sub.rs - sub::beta (line 6)`.
        let line_hit = prune_test_targets_with_payload(
            &payload,
            &TestFilterPruneRequest {
                filters: vec!["doc_pkg/src/sub.rs - sub::beta (line 6)".into()],
                exact: true,
                include_doctests: true,
                candidates: candidates.clone(),
                ..Default::default()
            },
        );
        assert_eq!(line_hit.kept_doctests, vec!["doc_pkg", "dyndoc_pkg"]);
        assert_eq!(line_hit.pruned_targets, vec![candidates[1].clone()]);

        // Substring match by `(line 2)` matches crate-level doc in `doc_pkg/src/lib.rs - (line 2)`.
        let line_sub = prune_test_targets_with_payload(
            &payload,
            &TestFilterPruneRequest {
                filters: vec!["(line 2)".into()],
                include_doctests: true,
                candidates: candidates.clone(),
                ..Default::default()
            },
        );
        assert_eq!(line_sub.kept_doctests, vec!["doc_pkg", "dyndoc_pkg"]);

        // `--skip` alone without filters keeps `doc_pkg` doctest (and still skips `nodoc_pkg`!).
        let skip_only = prune_test_targets_with_payload(
            &payload,
            &TestFilterPruneRequest {
                filters: Vec::new(),
                skips: vec!["alpha".into()],
                include_doctests: true,
                candidates: candidates.clone(),
                ..Default::default()
            },
        );
        assert_eq!(skip_only.kept_doctests, vec!["doc_pkg", "dyndoc_pkg"]);
        assert_eq!(skip_only.pruned_targets, vec![candidates[1].clone()]);
    }

    #[test]
    fn test_prune_js_test_file_keeps_rust_rules_intact() {
        let test_src = "test(\"adds numbers\", () => {\n    return 1;\n});\n";
        let mut files = BTreeMap::new();
        files.insert(
            "app/src/math.test.ts".into(),
            crate::parse_js::parse_js_file_bytes(
                "app/src/math.test.ts",
                test_src.as_bytes(),
                1024 * 1024,
            ),
        );
        let payload = BaseIndexPayload {
            packages: Vec::new(),
            external_deps: Vec::new(),
            files,
            js_packages: vec![IndexedJsPackage {
                name: "@acme/app".into(),
                dir: "app".into(),
                manifest_path: "app/package.json".into(),
                local_deps: Vec::new(),
                local_dev_deps: Vec::new(),
                tsconfigs: vec!["app/tsconfig.json".into()],
            }],
            ..BaseIndexPayload::default()
        };
        let cand = PruneCandidateTarget {
            pkg: "@acme/app".into(),
            kind: PruneTargetKind::Test,
            name: "@acme/app".into(),
            harness: true,
        };
        let kept = prune_test_targets_with_payload(
            &payload,
            &TestFilterPruneRequest {
                filters: vec!["adds numbers".into()],
                candidates: vec![cand.clone()],
                ..TestFilterPruneRequest::default()
            },
        );
        assert_eq!(kept.kept_targets.len(), 1);
        assert!(kept.pruned_targets.is_empty());

        let pruned = prune_test_targets_with_payload(
            &payload,
            &TestFilterPruneRequest {
                filters: vec!["missing".into()],
                candidates: vec![cand],
                ..TestFilterPruneRequest::default()
            },
        );
        assert_eq!(pruned.pruned_targets.len(), 1);
        assert!(pruned.kept_targets.is_empty());
    }
}
