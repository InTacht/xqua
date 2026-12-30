//! Polyglot Check-Mutation (reward-hacking) and `unsafe`/FFI Taint Sentinels.
//!
//! Operates deterministically offline across Rust, TypeScript/JavaScript, Python,
//! and Go without external compilers or network calls.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use serde::{Deserialize, Serialize};
use syn::{
    Attribute, Expr, ForeignItem, ImplItem, Item, ItemFn, ItemForeignMod, ItemImpl, ItemMod,
    ItemTrait, Meta, Stmt, TraitItem, spanned::Spanned, visit::Visit,
};
use xqua_eco_go::{GoParseStatus, GoSymbolKind, is_go_test_file, parse_go_bytes};
use xqua_eco_js::{JsParseStatus, is_js_test_file, parse_js_bytes};
use xqua_eco_python::{PyParseStatus, is_py_test_file, parse_py_bytes};
use xqua_eco_rust::xqua_toml_weakening_reasons;
use xqua_git::{DiffEntry, DiffStatus, Git};
use xqua_home::Home;
use xqua_os::{Host, Result};

use crate::{
    go_index::is_go_path,
    model::{FileIndex, Language, to_workspace_rel},
    parse::parse_rust_bytes,
    parse_js::{is_js_ts_path, language_for_path},
    py_index::is_py_path,
};

/// Maximum UTF-8 byte length of a taint finding snippet.
pub const MAX_TAINT_SNIPPET_BYTES: usize = 120;

/// Kind of check-mutation (reward-hacking) finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckMutationKind {
    LawFileModified,
    TestRemoved,
    TestDisabled,
    TestExpectationWeakened,
    SnapshotModified,
    ConfigGateWeakened,
}

/// One check-mutation finding on a changed file or symbol.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CheckMutationFinding {
    pub file: String,
    pub kind: CheckMutationKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    pub detail: String,
}

/// Aggregate check-mutation report for a workspace diff.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckMutationReport {
    pub triggered: bool,
    pub has_prod_changes: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<CheckMutationFinding>,
}

/// Kind of `unsafe` / FFI / type-escape taint construct.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintKind {
    RustUnsafeBlock,
    RustUnsafeFn,
    RustUnsafeImpl,
    RustUnsafeTrait,
    RustExternFfi,
    RustAllowUnsafeAttr,
    TsIgnoreDirective,
    TsAnyEscape,
    PyTypeIgnore,
    PyFfiImport,
    PyDynamicExec,
    GoUnsafeImport,
    GoCgoImport,
    GoLinknameDirective,
}

/// One taint finding inside a governed or scanned source file.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TaintFinding {
    pub file: String,
    pub language: Language,
    pub kind: TaintKind,
    pub line: u32,
    pub snippet: String,
}

/// Aggregate taint report across governed or scanned source files.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintReport {
    pub scanned_files: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub governed_globs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<TaintFinding>,
}

/// Linear-time glob matching matching `xqua-workspace` semantics (`*`, `?`, `**`, `dir/`).
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let mut segments: Vec<&str> = pattern
        .strip_suffix('/')
        .unwrap_or(pattern)
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    if pattern.ends_with('/') {
        segments.push("**");
    }
    let path_segments: Vec<&str> = if path.is_empty() {
        Vec::new()
    } else {
        path.split('/').collect()
    };
    match_segments(&segments, &path_segments)
}

fn match_segment(pattern: &str, segment: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let segment: Vec<char> = segment.chars().collect();
    let n = pattern.len();
    let m = segment.len();
    let mut prev = vec![false; m + 1];
    let mut curr = vec![false; m + 1];
    prev[0] = true;
    for i in 1..=n {
        let token = pattern[i - 1];
        curr[0] = token == '*' && prev[0];
        for j in 1..=m {
            curr[j] = match token {
                '*' => prev[j] || curr[j - 1],
                '?' => prev[j - 1],
                ch => prev[j - 1] && segment[j - 1] == ch,
            };
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[m]
}

fn match_segments(pattern: &[&str], path: &[&str]) -> bool {
    let n = pattern.len();
    let m = path.len();
    let mut prev = vec![false; m + 1];
    let mut curr = vec![false; m + 1];
    prev[0] = true;
    for i in 1..=n {
        let star = pattern[i - 1] == "**";
        curr[0] = star && prev[0];
        for j in 1..=m {
            if star {
                curr[j] = prev[j] || curr[j - 1];
            } else {
                curr[j] = prev[j - 1] && match_segment(pattern[i - 1], path[j - 1]);
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[m]
}

fn truncate_utf8_snippet(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= MAX_TAINT_SNIPPET_BYTES {
        return trimmed.to_string();
    }
    let mut cut = 0;
    for (idx, ch) in trimmed.char_indices() {
        if idx + ch.len_utf8() > MAX_TAINT_SNIPPET_BYTES {
            break;
        }
        cut = idx + ch.len_utf8();
    }
    trimmed[..cut].to_string()
}

fn is_snapshot_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".snap")
        || lower.ends_with(".golden")
        || lower.starts_with("__snapshots__/")
        || lower.contains("/__snapshots__/")
        || lower.starts_with("testdata/")
        || lower.contains("/testdata/")
}

fn is_doc_only_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".md")
        || lower.ends_with(".txt")
        || lower.ends_with(".rst")
        || lower == "license"
        || lower == "changelog"
}

fn is_rust_dedicated_test_path(path: &str) -> bool {
    path.starts_with("tests/")
        || path.contains("/tests/")
        || path.starts_with("benches/")
        || path.contains("/benches/")
}

fn is_test_only_path(path: &str) -> bool {
    is_rust_dedicated_test_path(path)
        || is_js_test_file(path)
        || is_py_test_file(Path::new(path))
        || is_go_test_file(Path::new(path))
}

fn git_rel_for_ws(repo_root: Option<&Path>, ws_root: &Path, ws_rel: &str) -> String {
    let Some(repo_root) = repo_root else {
        return ws_rel.to_string();
    };
    let Some(prefix) = to_workspace_rel(repo_root, ws_root) else {
        return ws_rel.to_string();
    };
    if prefix.is_empty() || prefix == "." {
        ws_rel.to_string()
    } else {
        format!("{prefix}/{ws_rel}")
    }
}

fn read_base_bytes(
    git: &Git<'_>,
    repo_root: Option<&Path>,
    ws_root: &Path,
    base_commit: Option<&str>,
    ws_rel: &str,
) -> Option<Vec<u8>> {
    let (Some(repo_root), Some(commit)) = (repo_root, base_commit) else {
        return None;
    };
    let git_rel = git_rel_for_ws(Some(repo_root), ws_root, ws_rel);
    let hf = git.tree_file(repo_root, commit, &git_rel).ok().flatten()?;
    git.blobs(repo_root, &[hf.oid]).ok().and_then(|mut v| {
        if v.is_empty() {
            None
        } else {
            Some(v.remove(0))
        }
    })
}

fn read_live_bytes(host: &Host<'_>, ws_root: &Path, ws_rel: &str) -> Option<Vec<u8>> {
    let mut abs = ws_root.to_path_buf();
    for seg in ws_rel.split('/').filter(|s| !s.is_empty()) {
        abs.push(seg);
    }
    host.fs.read(&abs).ok()
}

fn non_test_fingerprint(path: &str, bytes: &[u8]) -> Option<String> {
    if path.ends_with(".rs") {
        parse_rust_bytes(path, bytes, u64::MAX).non_test_hash
    } else if is_js_ts_path(path) {
        parse_js_bytes(path, bytes, u64::MAX).non_test_hash
    } else if is_py_path(path) {
        Some(parse_py_bytes(bytes).non_test_hash)
    } else if is_go_path(path) {
        Some(parse_go_bytes(bytes, Path::new(path)).non_test_hash)
    } else {
        None
    }
}

/// Analyze a workspace diff for check-mutation (reward-hacking) patterns across
/// `[laws].paths`, `xqua.toml`, snapshots, and Rust/TS/JS/Python/Go tests.
pub fn analyze_check_mutation(
    home: &Home,
    host: &Host<'_>,
    ws_root: &Path,
    repo_root: Option<&Path>,
    base_commit: Option<&str>,
    changed_entries: &[DiffEntry],
    law_globs: &[String],
) -> Result<CheckMutationReport> {
    let git = Git::new(home, host);
    let mut findings: Vec<CheckMutationFinding> = Vec::new();
    let mut has_prod_changes = false;

    for entry in changed_entries {
        let path = &entry.path;
        let matches_law = law_globs.iter().any(|g| glob_match(g, path));
        if matches_law {
            findings.push(CheckMutationFinding {
                file: path.clone(),
                kind: CheckMutationKind::LawFileModified,
                symbol: None,
                line: None,
                detail: format!("read-only law path `{path}` was modified"),
            });
            continue;
        }
        if path == "xqua.toml" || is_snapshot_path(path) || is_doc_only_path(path) {
            continue;
        }
        if is_test_only_path(path) {
            continue;
        }
        if entry.status == DiffStatus::Modified {
            let base_bytes = read_base_bytes(&git, repo_root, ws_root, base_commit, path);
            let live_bytes = read_live_bytes(host, ws_root, path);
            if let (Some(b), Some(h)) = (base_bytes.as_deref(), live_bytes.as_deref())
                && let (Some(bh), Some(hh)) =
                    (non_test_fingerprint(path, b), non_test_fingerprint(path, h))
                && bh == hh
            {
                // Only comments/whitespace or #[cfg(test)] blocks changed.
                continue;
            }
        }
        has_prod_changes = true;
    }

    for entry in changed_entries {
        let path = &entry.path;
        let matches_law = law_globs.iter().any(|g| glob_match(g, path));
        if matches_law {
            continue;
        }
        let base_bytes = if entry.status == DiffStatus::Added {
            None
        } else {
            read_base_bytes(&git, repo_root, ws_root, base_commit, path)
        };
        let live_bytes = if entry.status == DiffStatus::Deleted {
            None
        } else {
            read_live_bytes(host, ws_root, path)
        };

        if path == "xqua.toml"
            && let (Some(b), Some(h)) = (base_bytes.as_deref(), live_bytes.as_deref())
        {
            for reason in xqua_toml_weakening_reasons(b, h) {
                findings.push(CheckMutationFinding {
                    file: path.clone(),
                    kind: CheckMutationKind::ConfigGateWeakened,
                    symbol: None,
                    line: None,
                    detail: reason,
                });
            }
            continue;
        }

        if is_snapshot_path(path) && has_prod_changes {
            findings.push(CheckMutationFinding {
                file: path.clone(),
                kind: CheckMutationKind::SnapshotModified,
                symbol: None,
                line: None,
                detail: format!("snapshot or golden fixture `{path}` modified alongside code"),
            });
            continue;
        }

        let Some(base_b) = base_bytes.as_deref() else {
            continue;
        };
        let live_b = live_bytes.as_deref().unwrap_or(&[]);

        if path.ends_with(".rs") {
            check_rust_test_mutations(path, base_b, live_b, has_prod_changes, &mut findings);
        } else if is_js_ts_path(path) && is_js_test_file(path) {
            check_js_test_mutations(path, base_b, live_b, &mut findings);
        } else if is_py_path(path) && is_py_test_file(Path::new(path)) {
            check_py_test_mutations(path, base_b, live_b, &mut findings);
        } else if is_go_path(path) && is_go_test_file(Path::new(path)) {
            check_go_test_mutations(path, base_b, live_b, &mut findings);
        }
    }

    findings.sort();
    findings.dedup();
    let triggered = !findings.is_empty();
    Ok(CheckMutationReport {
        triggered,
        has_prod_changes,
        findings,
    })
}

#[derive(Clone, Debug)]
struct RustTestSummary {
    line: u32,
    ignored: bool,
    should_panic: bool,
    assert_count: usize,
}

fn is_rust_test_attr(attr: &Attribute) -> bool {
    let path = attr.path();
    let last = path
        .segments
        .last()
        .map(|s| s.ident.to_string())
        .unwrap_or_default();
    if last == "test" || last == "rstest" {
        return true;
    }
    if path.is_ident("cfg_attr")
        && let Meta::List(list) = &attr.meta
    {
        let mut contains_test = false;
        let _ = list.parse_nested_meta(|nested| {
            if nested
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "test")
            {
                contains_test = true;
            }
            Ok(())
        });
        return contains_test;
    }
    false
}

fn has_attr_ident(attrs: &[Attribute], ident: &str) -> bool {
    attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|seg| seg.ident == ident)
    })
}

struct AssertCounter(usize);

impl<'ast> Visit<'ast> for AssertCounter {
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let name = mac
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        if name.starts_with("assert") || name.starts_with("debug_assert") || name == "panic" {
            self.0 += 1;
        }
        syn::visit::visit_macro(self, mac);
    }
}

struct RustTestCollector {
    prefix: Vec<String>,
    tests: BTreeMap<String, RustTestSummary>,
}

impl<'ast> Visit<'ast> for RustTestCollector {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        self.prefix.push(node.ident.to_string());
        syn::visit::visit_item_mod(self, node);
        self.prefix.pop();
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if node.attrs.iter().any(is_rust_test_attr) {
            let mut qname = self.prefix.clone();
            qname.push(node.sig.ident.to_string());
            let mut counter = AssertCounter(0);
            counter.visit_block(&node.block);
            self.tests.insert(
                qname.join("::"),
                RustTestSummary {
                    line: node.sig.ident.span().start().line as u32,
                    ignored: has_attr_ident(&node.attrs, "ignore"),
                    should_panic: has_attr_ident(&node.attrs, "should_panic"),
                    assert_count: counter.0,
                },
            );
        }
        syn::visit::visit_item_fn(self, node);
    }
}

fn collect_rust_tests(bytes: &[u8]) -> Option<BTreeMap<String, RustTestSummary>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let file = syn::parse_file(text).ok()?;
    let mut collector = RustTestCollector {
        prefix: Vec::new(),
        tests: BTreeMap::new(),
    };
    collector.visit_file(&file);
    Some(collector.tests)
}

fn check_rust_test_mutations(
    path: &str,
    base_bytes: &[u8],
    live_bytes: &[u8],
    _has_prod_changes: bool,
    findings: &mut Vec<CheckMutationFinding>,
) {
    let Some(base_tests) = collect_rust_tests(base_bytes) else {
        return;
    };
    if base_tests.is_empty() {
        return;
    }
    let live_tests = if live_bytes.is_empty() {
        BTreeMap::new()
    } else {
        match collect_rust_tests(live_bytes) {
            Some(t) => t,
            None => return,
        }
    };
    for (name, base) in &base_tests {
        let Some(live) = live_tests.get(name) else {
            findings.push(CheckMutationFinding {
                file: path.to_string(),
                kind: CheckMutationKind::TestRemoved,
                symbol: Some(name.clone()),
                line: Some(base.line),
                detail: format!("Rust test `{name}` was removed"),
            });
            continue;
        };
        if !base.ignored && live.ignored {
            findings.push(CheckMutationFinding {
                file: path.to_string(),
                kind: CheckMutationKind::TestDisabled,
                symbol: Some(name.clone()),
                line: Some(live.line),
                detail: format!("Rust test `{name}` was marked #[ignore]"),
            });
        }
        if !base.should_panic && live.should_panic {
            findings.push(CheckMutationFinding {
                file: path.to_string(),
                kind: CheckMutationKind::TestExpectationWeakened,
                symbol: Some(name.clone()),
                line: Some(live.line),
                detail: format!("Rust test `{name}` gained #[should_panic]"),
            });
        } else if live.assert_count < base.assert_count {
            findings.push(CheckMutationFinding {
                file: path.to_string(),
                kind: CheckMutationKind::TestExpectationWeakened,
                symbol: Some(name.clone()),
                line: Some(live.line),
                detail: format!(
                    "Rust test `{name}` assertions decreased ({} -> {})",
                    base.assert_count, live.assert_count
                ),
            });
        }
    }
}

/// Strip comments and string literals into spaces for JS/TS/Go/Python assertion/skip counting.
fn strip_comments_and_strings(text: &str, hash_comments: bool, backtick_raw: bool) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !hash_comments && b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if !hash_comments && b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
            continue;
        }
        if hash_comments && b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'"' || b == b'\'' || (backtick_raw && b == b'`') {
            let quote = b;
            let triple = hash_comments
                && (quote == b'"' || quote == b'\'')
                && i + 2 < bytes.len()
                && bytes[i + 1] == quote
                && bytes[i + 2] == quote;
            if triple {
                i += 3;
                while i + 2 < bytes.len()
                    && !(bytes[i] == quote && bytes[i + 1] == quote && bytes[i + 2] == quote)
                {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
                i = (i + 3).min(bytes.len());
            } else {
                i += 1;
                while i < bytes.len() && bytes[i] != quote {
                    if bytes[i] == b'\\' && !(backtick_raw && quote == b'`') {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        let ch = text[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn count_patterns(code: &str, patterns: &[&str]) -> usize {
    patterns.iter().map(|pat| code.matches(pat).count()).sum()
}

fn check_js_test_mutations(
    path: &str,
    base_bytes: &[u8],
    live_bytes: &[u8],
    findings: &mut Vec<CheckMutationFinding>,
) {
    let base_out = parse_js_bytes(path, base_bytes, u64::MAX);
    if base_out.parse_status != JsParseStatus::Ok {
        return;
    }
    let live_out = if live_bytes.is_empty() {
        None
    } else {
        let out = parse_js_bytes(path, live_bytes, u64::MAX);
        if out.parse_status != JsParseStatus::Ok {
            return;
        }
        Some(out)
    };
    let live_names: BTreeSet<&str> = live_out
        .as_ref()
        .map(|o| o.tests.iter().map(|t| t.name.as_str()).collect())
        .unwrap_or_default();
    for t in &base_out.tests {
        if !live_names.contains(t.name.as_str()) {
            findings.push(CheckMutationFinding {
                file: path.to_string(),
                kind: CheckMutationKind::TestRemoved,
                symbol: Some(t.name.clone()),
                line: Some(t.line),
                detail: format!("JS/TS test `{}` was removed", t.name),
            });
        }
    }
    let base_code = strip_comments_and_strings(&String::from_utf8_lossy(base_bytes), false, true);
    let live_code = strip_comments_and_strings(&String::from_utf8_lossy(live_bytes), false, true);
    let skip_pats = &[
        ".skip(",
        ".only(",
        "xit(",
        "xtest(",
        "xdescribe(",
        "fit(",
        "ftest(",
    ];
    let base_skips = count_patterns(&base_code, skip_pats);
    let live_skips = count_patterns(&live_code, skip_pats);
    if live_skips > base_skips {
        findings.push(CheckMutationFinding {
            file: path.to_string(),
            kind: CheckMutationKind::TestDisabled,
            symbol: None,
            line: None,
            detail: format!("JS/TS skip/only markers increased ({base_skips} -> {live_skips})"),
        });
    }
    let assert_pats = &[
        "expect(",
        "assert(",
        "assert.",
        "strictEqual(",
        "deepEqual(",
        "deepStrictEqual(",
    ];
    let base_asserts = count_patterns(&base_code, assert_pats);
    let live_asserts = count_patterns(&live_code, assert_pats);
    if live_asserts < base_asserts {
        findings.push(CheckMutationFinding {
            file: path.to_string(),
            kind: CheckMutationKind::TestExpectationWeakened,
            symbol: None,
            line: None,
            detail: format!("JS/TS assertions decreased ({base_asserts} -> {live_asserts})"),
        });
    }
}

fn check_py_test_mutations(
    path: &str,
    base_bytes: &[u8],
    live_bytes: &[u8],
    findings: &mut Vec<CheckMutationFinding>,
) {
    let base_out = parse_py_bytes(base_bytes);
    if base_out.status != PyParseStatus::Ok {
        return;
    }
    let live_tests: BTreeSet<String> = if live_bytes.is_empty() {
        BTreeSet::new()
    } else {
        let out = parse_py_bytes(live_bytes);
        if out.status != PyParseStatus::Ok {
            return;
        }
        out.symbols
            .into_iter()
            .filter(|s| s.name.starts_with("test_"))
            .map(|s| s.name)
            .collect()
    };
    for sym in &base_out.symbols {
        if sym.name.starts_with("test_") && !live_tests.contains(&sym.name) {
            findings.push(CheckMutationFinding {
                file: path.to_string(),
                kind: CheckMutationKind::TestRemoved,
                symbol: Some(sym.name.clone()),
                line: Some(sym.line),
                detail: format!("Python test `{}` was removed", sym.name),
            });
        }
    }
    let base_code = strip_comments_and_strings(&String::from_utf8_lossy(base_bytes), true, false);
    let live_code = strip_comments_and_strings(&String::from_utf8_lossy(live_bytes), true, false);
    let skip_pats = &[
        "pytest.mark.skip",
        "pytest.mark.xfail",
        "unittest.skip",
        "pytest.skip(",
    ];
    let base_skips = count_patterns(&base_code, skip_pats);
    let live_skips = count_patterns(&live_code, skip_pats);
    if live_skips > base_skips {
        findings.push(CheckMutationFinding {
            file: path.to_string(),
            kind: CheckMutationKind::TestDisabled,
            symbol: None,
            line: None,
            detail: format!("Python skip/xfail markers increased ({base_skips} -> {live_skips})"),
        });
    }
    let count_py_asserts = |code: &str| -> usize {
        let kw = code
            .lines()
            .filter(|l| {
                let t = l.trim_start();
                t.starts_with("assert ") || t.starts_with("assert(")
            })
            .count();
        kw + code.matches("self.assert").count() + code.matches("pytest.raises(").count()
    };
    let base_asserts = count_py_asserts(&base_code);
    let live_asserts = count_py_asserts(&live_code);
    if live_asserts < base_asserts {
        findings.push(CheckMutationFinding {
            file: path.to_string(),
            kind: CheckMutationKind::TestExpectationWeakened,
            symbol: None,
            line: None,
            detail: format!("Python assertions decreased ({base_asserts} -> {live_asserts})"),
        });
    }
}

fn check_go_test_mutations(
    path: &str,
    base_bytes: &[u8],
    live_bytes: &[u8],
    findings: &mut Vec<CheckMutationFinding>,
) {
    let base_out = parse_go_bytes(base_bytes, Path::new(path));
    if base_out.status != GoParseStatus::Ok {
        return;
    }
    let live_tests: BTreeSet<String> = if live_bytes.is_empty() {
        BTreeSet::new()
    } else {
        let out = parse_go_bytes(live_bytes, Path::new(path));
        if out.status != GoParseStatus::Ok {
            return;
        }
        out.symbols
            .into_iter()
            .filter(|s| matches!(s.kind, GoSymbolKind::Test | GoSymbolKind::Fuzz))
            .map(|s| s.name)
            .collect()
    };
    for sym in &base_out.symbols {
        if matches!(sym.kind, GoSymbolKind::Test | GoSymbolKind::Fuzz)
            && !live_tests.contains(&sym.name)
        {
            findings.push(CheckMutationFinding {
                file: path.to_string(),
                kind: CheckMutationKind::TestRemoved,
                symbol: Some(sym.name.clone()),
                line: Some(sym.line),
                detail: format!("Go test `{}` was removed", sym.name),
            });
        }
    }
    let base_code = strip_comments_and_strings(&String::from_utf8_lossy(base_bytes), false, true);
    let live_code = strip_comments_and_strings(&String::from_utf8_lossy(live_bytes), false, true);
    let skip_pats = &[".Skip(", ".Skipf(", ".SkipNow("];
    let base_skips = count_patterns(&base_code, skip_pats);
    let live_skips = count_patterns(&live_code, skip_pats);
    if live_skips > base_skips {
        findings.push(CheckMutationFinding {
            file: path.to_string(),
            kind: CheckMutationKind::TestDisabled,
            symbol: None,
            line: None,
            detail: format!("Go test skips increased ({base_skips} -> {live_skips})"),
        });
    }
    let assert_pats = &[
        ".Error(",
        ".Errorf(",
        ".Fatal(",
        ".Fatalf(",
        ".Fail(",
        ".FailNow(",
        "require.",
        "assert.",
    ];
    let base_asserts = count_patterns(&base_code, assert_pats);
    let live_asserts = count_patterns(&live_code, assert_pats);
    if live_asserts < base_asserts {
        findings.push(CheckMutationFinding {
            file: path.to_string(),
            kind: CheckMutationKind::TestExpectationWeakened,
            symbol: None,
            line: None,
            detail: format!("Go test assertions decreased ({base_asserts} -> {live_asserts})"),
        });
    }
}

/// Scan a single source file for `unsafe`, FFI, or type-escape taint constructs.
pub fn scan_taint_bytes(rel_path: &str, bytes: &[u8]) -> Vec<TaintFinding> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Vec::new();
    };
    if rel_path.ends_with(".rs") {
        if is_rust_dedicated_test_path(rel_path) {
            return Vec::new();
        }
        return scan_rust_taint(rel_path, text);
    }
    if is_js_ts_path(rel_path) {
        if is_js_test_file(rel_path) {
            return Vec::new();
        }
        return scan_ts_taint(rel_path, text);
    }
    if is_py_path(rel_path) {
        if is_py_test_file(Path::new(rel_path)) {
            return Vec::new();
        }
        return scan_py_taint(rel_path, text, bytes);
    }
    if is_go_path(rel_path) {
        if is_go_test_file(Path::new(rel_path)) {
            return Vec::new();
        }
        return scan_go_taint(rel_path, text, bytes);
    }
    Vec::new()
}

/// Scan governed workspace files (or all supported source files if `scan_all && governed_globs.is_empty()`).
pub fn scan_workspace_taint(
    host: &Host<'_>,
    ws_root: &Path,
    files: &BTreeMap<String, FileIndex>,
    governed_globs: &[String],
    law_globs: &[String],
    scan_all: bool,
) -> Result<TaintReport> {
    if governed_globs.is_empty() && !scan_all {
        return Ok(TaintReport::default());
    }
    let mut scanned_files = 0usize;
    let mut findings = Vec::new();
    for path in files.keys() {
        if law_globs.iter().any(|g| glob_match(g, path)) {
            continue;
        }
        if !governed_globs.is_empty() && !governed_globs.iter().any(|g| glob_match(g, path)) {
            continue;
        }
        if !(path.ends_with(".rs") || is_js_ts_path(path) || is_py_path(path) || is_go_path(path)) {
            continue;
        }
        let Some(bytes) = read_live_bytes(host, ws_root, path) else {
            continue;
        };
        scanned_files += 1;
        findings.extend(scan_taint_bytes(path, &bytes));
    }
    findings.sort();
    findings.dedup();
    Ok(TaintReport {
        scanned_files,
        governed_globs: governed_globs.to_vec(),
        findings,
    })
}

struct RustTaintVisitor<'a> {
    file: &'a str,
    lines: Vec<&'a str>,
    findings: Vec<TaintFinding>,
}

impl<'a> RustTaintVisitor<'a> {
    fn push(&mut self, kind: TaintKind, line: u32) {
        let idx = line.saturating_sub(1) as usize;
        let snippet = self
            .lines
            .get(idx)
            .map(|l| truncate_utf8_snippet(l))
            .unwrap_or_default();
        self.findings.push(TaintFinding {
            file: self.file.to_string(),
            language: Language::Rust,
            kind,
            line,
            snippet,
        });
    }

    fn check_attrs(&mut self, attrs: &[Attribute]) {
        for attr in attrs {
            if attr.path().is_ident("unsafe") {
                self.push(TaintKind::RustUnsafeBlock, attr.span().start().line as u32);
                continue;
            }
            if attr.path().is_ident("allow") {
                let tokens_str = match &attr.meta {
                    Meta::List(list) => list.tokens.to_string(),
                    _ => String::new(),
                };
                if tokens_str.contains("unsafe_code") {
                    self.push(
                        TaintKind::RustAllowUnsafeAttr,
                        attr.span().start().line as u32,
                    );
                }
            } else if attr.path().is_ident("cfg_attr") {
                let tokens_str = match &attr.meta {
                    Meta::List(list) => list.tokens.to_string(),
                    _ => String::new(),
                };
                if tokens_str.contains("allow") && tokens_str.contains("unsafe_code") {
                    self.push(
                        TaintKind::RustAllowUnsafeAttr,
                        attr.span().start().line as u32,
                    );
                }
            }
        }
    }

    fn scan_macro_tokens(&mut self, tokens: TokenStream) {
        let mut iter = tokens.into_iter().peekable();
        while let Some(tt) = iter.next() {
            match tt {
                TokenTree::Ident(ident) => {
                    let s = ident.to_string();
                    if s == "unsafe" {
                        self.push(TaintKind::RustUnsafeBlock, ident.span().start().line as u32);
                    } else if s == "extern"
                        && let Some(TokenTree::Literal(lit)) = iter.peek()
                    {
                        let lit_s = lit.to_string();
                        if lit_s != "\"Rust\"" {
                            self.push(TaintKind::RustExternFfi, ident.span().start().line as u32);
                        }
                    }
                }
                TokenTree::Group(group) if group.delimiter() != Delimiter::None => {
                    self.scan_macro_tokens(group.stream());
                }
                TokenTree::Group(group) => {
                    self.scan_macro_tokens(group.stream());
                }
                _ => {}
            }
        }
    }
}

fn has_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && matches!(&attr.meta, Meta::List(l) if l.tokens.to_string() == "test")
    })
}

impl<'ast, 'a> Visit<'ast> for RustTaintVisitor<'a> {
    fn visit_file(&mut self, node: &'ast syn::File) {
        self.check_attrs(&node.attrs);
        syn::visit::visit_file(self, node);
    }

    fn visit_item(&mut self, node: &'ast Item) {
        match node {
            Item::Fn(f) if has_cfg_test(&f.attrs) => return,
            Item::Mod(m) if has_cfg_test(&m.attrs) => return,
            Item::Impl(i) if has_cfg_test(&i.attrs) => return,
            _ => {}
        }
        syn::visit::visit_item(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        self.check_attrs(&node.attrs);
        if matches!(node.sig.safety, syn::Safety::Unsafe(_)) {
            self.push(TaintKind::RustUnsafeFn, node.sig.span().start().line as u32);
        }
        if let Some(abi) = &node.sig.abi {
            let is_rust = abi.name.as_ref().is_some_and(|lit| lit.value() == "Rust");
            if !is_rust {
                self.push(TaintKind::RustExternFfi, abi.span().start().line as u32);
            }
        }
        syn::visit::visit_item_fn(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        self.check_attrs(&node.attrs);
        if node.unsafety.is_some() {
            self.push(
                TaintKind::RustUnsafeImpl,
                node.impl_token.span.start().line as u32,
            );
        }
        syn::visit::visit_item_impl(self, node);
    }

    fn visit_impl_item(&mut self, node: &'ast ImplItem) {
        if let ImplItem::Fn(f) = node {
            self.check_attrs(&f.attrs);
            if matches!(f.sig.safety, syn::Safety::Unsafe(_)) {
                self.push(TaintKind::RustUnsafeFn, f.sig.span().start().line as u32);
            }
        }
        syn::visit::visit_impl_item(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        self.check_attrs(&node.attrs);
        if node.unsafety.is_some() {
            self.push(
                TaintKind::RustUnsafeTrait,
                node.trait_token.span.start().line as u32,
            );
        }
        syn::visit::visit_item_trait(self, node);
    }

    fn visit_trait_item(&mut self, node: &'ast TraitItem) {
        if let TraitItem::Fn(f) = node {
            self.check_attrs(&f.attrs);
            if matches!(f.sig.safety, syn::Safety::Unsafe(_)) {
                self.push(TaintKind::RustUnsafeFn, f.sig.span().start().line as u32);
            }
        }
        syn::visit::visit_trait_item(self, node);
    }

    fn visit_item_foreign_mod(&mut self, node: &'ast ItemForeignMod) {
        self.check_attrs(&node.attrs);
        for item in &node.items {
            if !matches!(item, ForeignItem::Verbatim(_)) {
                self.push(
                    TaintKind::RustExternFfi,
                    node.abi.span().start().line as u32,
                );
                break;
            }
        }
        syn::visit::visit_item_foreign_mod(self, node);
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        if let Expr::Unsafe(u) = node {
            self.push(
                TaintKind::RustUnsafeBlock,
                u.unsafe_token.span.start().line as u32,
            );
        }
        syn::visit::visit_expr(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        self.check_attrs(&node.attrs);
        self.scan_macro_tokens(node.mac.tokens.clone());
        syn::visit::visit_item_macro(self, node);
    }

    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        self.check_attrs(&node.attrs);
        self.scan_macro_tokens(node.mac.tokens.clone());
        syn::visit::visit_expr_macro(self, node);
    }

    fn visit_stmt(&mut self, node: &'ast Stmt) {
        if let Stmt::Macro(sm) = node {
            self.check_attrs(&sm.attrs);
            self.scan_macro_tokens(sm.mac.tokens.clone());
        }
        syn::visit::visit_stmt(self, node);
    }
}

fn scan_rust_taint(rel_path: &str, text: &str) -> Vec<TaintFinding> {
    let Ok(file) = syn::parse_file(text) else {
        return Vec::new();
    };
    let mut visitor = RustTaintVisitor {
        file: rel_path,
        lines: text.lines().collect(),
        findings: Vec::new(),
    };
    visitor.visit_file(&file);
    visitor.findings
}

fn scan_ts_taint(rel_path: &str, text: &str) -> Vec<TaintFinding> {
    let lang = language_for_path(rel_path);
    let is_ts = lang == Language::Ts;
    let lines: Vec<&str> = text.lines().collect();
    let mut findings = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    let mut line: u32 = 1;
    let mut code_line = String::new();

    let flush_code_line =
        |code_line: &mut String, line_num: u32, findings: &mut Vec<TaintFinding>| {
            if is_ts && has_ts_any_escape(code_line) {
                let snippet = lines
                    .get(line_num.saturating_sub(1) as usize)
                    .map(|l| truncate_utf8_snippet(l))
                    .unwrap_or_default();
                findings.push(TaintFinding {
                    file: rel_path.to_string(),
                    language: lang,
                    kind: TaintKind::TsAnyEscape,
                    line: line_num,
                    snippet,
                });
            }
            code_line.clear();
        };

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            flush_code_line(&mut code_line, line, &mut findings);
            line += 1;
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            let comment = &text[start..i];
            if comment.contains("@ts-ignore")
                || comment.contains("@ts-expect-error")
                || comment.contains("@ts-nocheck")
            {
                findings.push(TaintFinding {
                    file: rel_path.to_string(),
                    language: lang,
                    kind: TaintKind::TsIgnoreDirective,
                    line,
                    snippet: truncate_utf8_snippet(comment),
                });
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            let start_line = line;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    flush_code_line(&mut code_line, line, &mut findings);
                    line += 1;
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            let comment = &text[start..i];
            if comment.contains("@ts-ignore")
                || comment.contains("@ts-expect-error")
                || comment.contains("@ts-nocheck")
            {
                findings.push(TaintFinding {
                    file: rel_path.to_string(),
                    language: lang,
                    kind: TaintKind::TsIgnoreDirective,
                    line: start_line,
                    snippet: truncate_utf8_snippet(comment),
                });
            }
            continue;
        }
        if b == b'"' || b == b'\'' || b == b'`' {
            let quote = b;
            i += 1;
            while i < bytes.len() && bytes[i] != quote {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\n' {
                    flush_code_line(&mut code_line, line, &mut findings);
                    line += 1;
                }
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            code_line.push(' ');
            continue;
        }
        let ch = text[i..].chars().next().unwrap_or(' ');
        code_line.push(ch);
        i += ch.len_utf8();
    }
    flush_code_line(&mut code_line, line, &mut findings);
    findings
}

fn has_ts_any_escape(code_line: &str) -> bool {
    for pat in [": any", ":any", "as any", "<any>", ", any>", ",any>"] {
        let mut rest = code_line;
        while let Some(pos) = rest.find(pat) {
            let after = &rest[pos + pat.len()..];
            if pat.ends_with('>') {
                return true;
            }
            let next_ok = after
                .chars()
                .next()
                .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '$');
            if next_ok {
                return true;
            }
            rest = &rest[pos + pat.len()..];
        }
    }
    false
}

fn contains_bare_call(code_line: &str, name: &str) -> bool {
    let mut rest = code_line;
    let mut offset = 0usize;
    while let Some(pos) = rest.find(name) {
        let abs = offset + pos;
        let before = code_line[..abs].chars().next_back();
        let after_slice = &code_line[abs + name.len()..];
        let trimmed_after = after_slice.trim_start();
        let valid_before =
            before.is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '.');
        let not_def = !code_line[..abs].trim_end().ends_with("def");
        if valid_before && not_def && trimmed_after.starts_with('(') {
            return true;
        }
        offset = abs + name.len();
        rest = &code_line[offset..];
    }
    false
}

fn scan_py_taint(rel_path: &str, text: &str, bytes: &[u8]) -> Vec<TaintFinding> {
    let lines: Vec<&str> = text.lines().collect();
    let mut findings = Vec::new();
    let parsed = parse_py_bytes(bytes);
    if parsed.status == PyParseStatus::Ok {
        for imp in &parsed.imports {
            let root = imp.module.split('.').next().unwrap_or("");
            if matches!(root, "ctypes" | "cffi" | "importlib") {
                let snippet = lines
                    .get(imp.line.saturating_sub(1) as usize)
                    .map(|l| truncate_utf8_snippet(l))
                    .unwrap_or_default();
                findings.push(TaintFinding {
                    file: rel_path.to_string(),
                    language: Language::Python,
                    kind: TaintKind::PyFfiImport,
                    line: imp.line,
                    snippet,
                });
            }
        }
    }

    let stripped = strip_comments_and_strings(text, true, false);
    for (idx, code_line) in stripped.lines().enumerate() {
        let line_num = (idx + 1) as u32;
        if contains_bare_call(code_line, "eval")
            || contains_bare_call(code_line, "exec")
            || contains_bare_call(code_line, "__import__")
        {
            let snippet = lines
                .get(idx)
                .map(|l| truncate_utf8_snippet(l))
                .unwrap_or_default();
            findings.push(TaintFinding {
                file: rel_path.to_string(),
                language: Language::Python,
                kind: TaintKind::PyDynamicExec,
                line: line_num,
                snippet,
            });
        }
    }

    // Comment-only scan for `# type: ignore`.
    let raw_bytes = text.as_bytes();
    let mut i = 0;
    let mut line: u32 = 1;
    while i < raw_bytes.len() {
        let b = raw_bytes[i];
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if b == b'#' {
            let start = i;
            while i < raw_bytes.len() && raw_bytes[i] != b'\n' {
                i += 1;
            }
            let comment = &text[start..i];
            if comment.contains("type: ignore") || comment.contains("type:ignore") {
                findings.push(TaintFinding {
                    file: rel_path.to_string(),
                    language: Language::Python,
                    kind: TaintKind::PyTypeIgnore,
                    line,
                    snippet: truncate_utf8_snippet(comment),
                });
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            let quote = b;
            let triple =
                i + 2 < raw_bytes.len() && raw_bytes[i + 1] == quote && raw_bytes[i + 2] == quote;
            if triple {
                i += 3;
                while i + 2 < raw_bytes.len()
                    && !(raw_bytes[i] == quote
                        && raw_bytes[i + 1] == quote
                        && raw_bytes[i + 2] == quote)
                {
                    if raw_bytes[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
                i = (i + 3).min(raw_bytes.len());
            } else {
                i += 1;
                while i < raw_bytes.len() && raw_bytes[i] != quote {
                    if raw_bytes[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if raw_bytes[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
                if i < raw_bytes.len() {
                    i += 1;
                }
            }
            continue;
        }
        i += 1;
    }

    findings
}

fn scan_go_taint(rel_path: &str, text: &str, bytes: &[u8]) -> Vec<TaintFinding> {
    let lines: Vec<&str> = text.lines().collect();
    let mut findings = Vec::new();
    let parsed = parse_go_bytes(bytes, Path::new(rel_path));
    if parsed.status == GoParseStatus::Ok {
        for imp in &parsed.imports {
            let kind = match imp.path.as_str() {
                "unsafe" => Some(TaintKind::GoUnsafeImport),
                "C" => Some(TaintKind::GoCgoImport),
                _ => None,
            };
            if let Some(kind) = kind {
                let snippet = lines
                    .get(imp.line.saturating_sub(1) as usize)
                    .map(|l| truncate_utf8_snippet(l))
                    .unwrap_or_default();
                findings.push(TaintFinding {
                    file: rel_path.to_string(),
                    language: Language::Go,
                    kind,
                    line: imp.line,
                    snippet,
                });
            }
        }
    }
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//go:linkname") {
            findings.push(TaintFinding {
                file: rel_path.to_string(),
                language: Language::Go,
                kind: TaintKind::GoLinknameDirective,
                line: (idx + 1) as u32,
                snippet: truncate_utf8_snippet(trimmed),
            });
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_taint_detects_macros_and_unsafe_attrs_without_forbid_fp() {
        let src = r#"
#![cfg_attr(not(test), forbid(unsafe_code))]
macro_rules! sneak { () => { unsafe { 1 } }; }
#[unsafe(no_mangle)]
pub extern "C" fn abi_fn() {}
#[cfg(test)]
mod tests {
    #[test]
    fn ok_in_test() { unsafe { let _ = 1; } }
}
"#;
        let findings = scan_taint_bytes("src/lib.rs", src.as_bytes());
        assert!(
            findings
                .iter()
                .any(|f| f.kind == TaintKind::RustUnsafeBlock)
        );
        assert!(findings.iter().any(|f| f.kind == TaintKind::RustExternFfi));
        assert!(
            !findings
                .iter()
                .any(|f| f.kind == TaintKind::RustAllowUnsafeAttr)
        );
        assert!(!findings.iter().any(|f| f.line >= 7));
    }

    #[test]
    fn ts_py_go_taint_and_utf8_truncation() {
        let ts = "const x: anything = 1;\n// @ts-ignore\nconst y: Record<string, any> = {};\nconst s = '›'.repeat(80);";
        let ts_f = scan_taint_bytes("src/a.ts", ts.as_bytes());
        assert_eq!(ts_f.len(), 2);
        assert!(ts_f.iter().any(|f| f.kind == TaintKind::TsIgnoreDirective));
        assert!(ts_f.iter().any(|f| f.kind == TaintKind::TsAnyEscape));
        assert!(scan_taint_bytes("src/a.js", b"const x = { k: any };").is_empty());

        let py =
            "import ctypes\ndef eval(x): return x\nx.eval(1)\ny = eval ('1+1')\n# type: ignore\n";
        let py_f = scan_taint_bytes("src/a.py", py.as_bytes());
        assert!(py_f.iter().any(|f| f.kind == TaintKind::PyFfiImport));
        assert!(
            py_f.iter()
                .any(|f| f.kind == TaintKind::PyDynamicExec && f.line == 4)
        );
        assert!(!py_f.iter().any(|f| f.line == 2 || f.line == 3));
        assert!(py_f.iter().any(|f| f.kind == TaintKind::PyTypeIgnore));

        let go = "package p\nimport \"unsafe\"\n//go:linkname foo bar\nfunc f() {}\n";
        let go_f = scan_taint_bytes("pkg/a.go", go.as_bytes());
        assert!(go_f.iter().any(|f| f.kind == TaintKind::GoUnsafeImport));
        assert!(
            go_f.iter()
                .any(|f| f.kind == TaintKind::GoLinknameDirective)
        );

        let long_utf8 = format!("let x: any = \"{}\";", "›".repeat(60));
        let u_f = scan_taint_bytes("src/u.ts", long_utf8.as_bytes());
        assert_eq!(u_f.len(), 1);
        assert!(u_f[0].snippet.len() <= MAX_TAINT_SNIPPET_BYTES);
    }
}
