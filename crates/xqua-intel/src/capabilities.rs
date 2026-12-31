//! Static polyglot capability analyzer across Rust, TS/JS, Python, and Go.
//!
//! Operates deterministically offline using `syn` for Rust and comment/string-aware
//! lexers for TypeScript/JavaScript, Python, and Go.

use std::{collections::BTreeSet, path::Path};

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use serde::{Deserialize, Serialize};
use syn::{Attribute, Item, Meta, Stmt, TypePath, UseTree, spanned::Spanned, visit::Visit};
use xqua_eco_go::is_go_test_file;
use xqua_eco_js::is_js_test_file;
use xqua_eco_python::is_py_test_file;
use xqua_home::Home;
use xqua_os::{Host, Result};

use crate::{
    go_index::is_go_path,
    model::Language,
    overlay,
    parse_js::{is_js_ts_path, language_for_path},
    py_index::is_py_path,
    sentinel::glob_match,
};

/// Maximum UTF-8 byte length of a capability finding snippet.
pub const MAX_CAPABILITY_SNIPPET_BYTES: usize = 120;

/// Coarse capability category checked against `[capabilities.profiles]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityKind {
    Fs,
    Net,
    Clock,
    Env,
    Process,
}

impl CapabilityKind {
    /// Canonical snake_case string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fs => "fs",
            Self::Net => "net",
            Self::Clock => "clock",
            Self::Env => "env",
            Self::Process => "process",
        }
    }
}

/// One capability profile rule mapping path globs to an allowed capability set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityRule {
    pub name: String,
    pub allow: BTreeSet<CapabilityKind>,
    pub paths: Vec<String>,
}

/// One disallowed capability usage found in a governed source file.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CapabilityFinding {
    pub profile: String,
    pub file: String,
    pub language: Language,
    pub capability: CapabilityKind,
    pub line: u32,
    pub symbol: String,
    pub snippet: String,
}

/// Aggregate capability scan report across governed workspace files.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityReport {
    pub scanned_files: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unparsed_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles_checked: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<CapabilityFinding>,
}

fn truncate_utf8_snippet(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= MAX_CAPABILITY_SNIPPET_BYTES {
        return trimmed.to_string();
    }
    let mut cut = 0;
    for (idx, ch) in trimmed.char_indices() {
        if idx + ch.len_utf8() > MAX_CAPABILITY_SNIPPET_BYTES {
            break;
        }
        cut = idx + ch.len_utf8();
    }
    trimmed[..cut].to_string()
}

fn is_rust_dedicated_test_path(path: &str) -> bool {
    path.starts_with("tests/")
        || path.contains("/tests/")
        || path.starts_with("benches/")
        || path.contains("/benches/")
}

fn is_test_only_source(rel_path: &str) -> bool {
    if rel_path.ends_with(".rs") {
        is_rust_dedicated_test_path(rel_path)
    } else if is_js_ts_path(rel_path) {
        is_js_test_file(rel_path)
    } else if is_py_path(rel_path) {
        is_py_test_file(Path::new(rel_path))
    } else if is_go_path(rel_path) {
        is_go_test_file(Path::new(rel_path))
    } else {
        false
    }
}

fn language_for_source(rel_path: &str) -> Option<Language> {
    if rel_path.ends_with(".rs") {
        Some(Language::Rust)
    } else if is_js_ts_path(rel_path) {
        Some(language_for_path(rel_path))
    } else if is_py_path(rel_path) {
        Some(Language::Python)
    } else if is_go_path(rel_path) {
        Some(Language::Go)
    } else {
        None
    }
}

/// Scan a single source file for capability usages.
///
/// Returns `Err` if a governed `.rs` file fails `syn::parse_file` or is not valid UTF-8.
pub fn scan_capabilities_bytes(
    rel_path: &str,
    bytes: &[u8],
) -> std::result::Result<Vec<(CapabilityKind, u32, String, String)>, String> {
    if is_test_only_source(rel_path) {
        return Ok(Vec::new());
    }
    if rel_path.ends_with(".rs") {
        let text =
            std::str::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 in {rel_path}: {e}"))?;
        return scan_rust_capabilities(text);
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Ok(Vec::new());
    };
    if is_js_ts_path(rel_path) {
        return Ok(scan_ts_capabilities(text));
    }
    if is_py_path(rel_path) {
        return Ok(scan_py_capabilities(text));
    }
    if is_go_path(rel_path) {
        return Ok(scan_go_capabilities(text));
    }
    Ok(Vec::new())
}

/// Scan governed workspace files against declared capability rules.
///
/// If a file matches multiple `CapabilityRule`s, every matching rule is checked
/// independently. Governed `.rs` files that fail `syn::parse_file` are recorded
/// in `unparsed_files` rather than silently passing.
pub fn compute_capabilities(
    home: &Home,
    host: &Host<'_>,
    start_dir: &Path,
    rules: &[CapabilityRule],
    profile_filter: Option<&str>,
) -> Result<CapabilityReport> {
    let active_rules: Vec<&CapabilityRule> = rules
        .iter()
        .filter(|r| profile_filter.is_none_or(|name| r.name == name))
        .collect();
    if active_rules.is_empty() {
        return Ok(CapabilityReport::default());
    }

    let mut profiles_checked: Vec<String> = active_rules.iter().map(|r| r.name.clone()).collect();
    profiles_checked.sort();
    profiles_checked.dedup();

    let config = home.config(host)?;
    let ws_git = overlay::resolve_workspace_git(home, host, start_dir)?;
    let eff = overlay::load_effective_workspace(home, host, &config, &ws_git, false, false)?;

    let mut scanned_files = 0usize;
    let mut unparsed_files = Vec::new();
    let mut findings = Vec::new();

    for path in eff.payload.files.keys() {
        let Some(language) = language_for_source(path) else {
            continue;
        };
        if is_test_only_source(path) {
            continue;
        }
        let matching_rules: Vec<&&CapabilityRule> = active_rules
            .iter()
            .filter(|rule| rule.paths.iter().any(|g| glob_match(g, path)))
            .collect();
        if matching_rules.is_empty() {
            continue;
        }

        let abs = overlay::join_ws_path(&ws_git.ws_root, path);
        let Ok(bytes) = host.fs.read(&abs) else {
            continue;
        };
        scanned_files += 1;

        match scan_capabilities_bytes(path, &bytes) {
            Err(_) => {
                unparsed_files.push(path.clone());
            }
            Ok(raw) => {
                for rule in matching_rules {
                    for (cap, line, symbol, snippet) in &raw {
                        if !rule.allow.contains(cap) {
                            findings.push(CapabilityFinding {
                                profile: rule.name.clone(),
                                file: path.clone(),
                                language,
                                capability: *cap,
                                line: *line,
                                symbol: symbol.clone(),
                                snippet: snippet.clone(),
                            });
                        }
                    }
                }
            }
        }
    }

    unparsed_files.sort();
    unparsed_files.dedup();
    findings.sort();
    findings.dedup();

    Ok(CapabilityReport {
        scanned_files,
        unparsed_files,
        profiles_checked,
        findings,
    })
}

// ---------------------------------------------------------------------------
// Rust (`syn` AST)
// ---------------------------------------------------------------------------

fn has_test_or_cfg_test_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if attr.path().is_ident("test") {
            return true;
        }
        attr.path().is_ident("cfg")
            && matches!(&attr.meta, Meta::List(l) if l.tokens.to_string().trim() == "test")
    })
}

fn classify_rust_path(segments: &[&str]) -> Option<CapabilityKind> {
    match segments {
        // Pure exemptions first.
        ["std", "time", "Duration", ..] => None,
        ["std", "env", "consts", ..] => None,

        // Fs
        ["std", "fs", ..]
        | ["tokio", "fs", ..]
        | ["async_std", "fs", ..]
        | ["tempfile", ..]
        | ["fs_err", ..]
        | ["std", "os", "unix", "fs", ..]
        | ["std", "os", "windows", "fs", ..] => Some(CapabilityKind::Fs),

        // Net
        ["std", "net", ..]
        | ["tokio", "net", ..]
        | ["async_std", "net", ..]
        | ["reqwest", ..]
        | ["ureq", ..]
        | ["hyper", ..]
        | ["isahc", ..]
        | ["surf", ..]
        | ["tungstenite", ..]
        | ["std", "os", "unix", "net", ..] => Some(CapabilityKind::Net),

        // Clock
        ["std", "time", "SystemTime", ..]
        | ["std", "time", "Instant", ..]
        | ["tokio", "time", "Instant", ..]
        | ["tokio", "time", "sleep", ..]
        | ["tokio", "time", "interval", ..]
        | ["std", "thread", "sleep", ..]
        | ["chrono", "Utc", ..]
        | ["chrono", "Local", ..]
        | ["time", "OffsetDateTime", ..] => Some(CapabilityKind::Clock),

        // Env
        ["std", "env", ..] => Some(CapabilityKind::Env),

        // Process
        ["std", "process", ..] | ["tokio", "process", ..] | ["async_std", "process", ..] => {
            Some(CapabilityKind::Process)
        }

        _ => None,
    }
}

struct RustCapabilityVisitor<'a> {
    lines: Vec<&'a str>,
    findings: Vec<(CapabilityKind, u32, String, String)>,
}

impl<'a> RustCapabilityVisitor<'a> {
    fn push_segments(&mut self, segments: &[String], line: u32) {
        let refs: Vec<&str> = segments.iter().map(String::as_str).collect();
        if let Some(cap) = classify_rust_path(&refs) {
            let symbol = segments.join("::");
            let snippet = self
                .lines
                .get(line.saturating_sub(1) as usize)
                .map(|l| truncate_utf8_snippet(l))
                .unwrap_or_default();
            self.findings.push((cap, line, symbol, snippet));
        }
    }

    fn collect_use_tree(&mut self, prefix: &mut Vec<String>, tree: &UseTree) {
        match tree {
            UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                self.collect_use_tree(prefix, &p.tree);
                prefix.pop();
            }
            UseTree::Name(n) => {
                let name = n.ident.to_string();
                if name == "self" {
                    self.push_segments(prefix, n.ident.span().start().line as u32);
                } else {
                    prefix.push(name);
                    self.push_segments(prefix, n.ident.span().start().line as u32);
                    prefix.pop();
                }
            }
            UseTree::Rename(r) => {
                let name = r.ident.to_string();
                if name == "self" {
                    self.push_segments(prefix, r.ident.span().start().line as u32);
                } else {
                    prefix.push(name);
                    self.push_segments(prefix, r.ident.span().start().line as u32);
                    prefix.pop();
                }
            }
            UseTree::Glob(g) => {
                self.push_segments(prefix, g.star_token.span.start().line as u32);
            }
            UseTree::Group(g) => {
                for item in &g.items {
                    self.collect_use_tree(prefix, item);
                }
            }
        }
    }

    fn scan_macro_tokens(&mut self, tokens: TokenStream) {
        let mut iter = tokens.into_iter().peekable();
        while let Some(tt) = iter.next() {
            match tt {
                TokenTree::Ident(ident) => {
                    let line = ident.span().start().line as u32;
                    let mut segments = vec![ident.to_string()];
                    while let Some(TokenTree::Punct(p1)) = iter.peek() {
                        if p1.as_char() != ':' {
                            break;
                        }
                        let _ = iter.next();
                        if let Some(TokenTree::Punct(p2)) = iter.peek()
                            && p2.as_char() == ':'
                        {
                            let _ = iter.next();
                            if let Some(TokenTree::Ident(next_ident)) = iter.peek() {
                                segments.push(next_ident.to_string());
                                let _ = iter.next();
                                continue;
                            }
                        }
                        break;
                    }
                    self.push_segments(&segments, line);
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

impl<'ast, 'a> Visit<'ast> for RustCapabilityVisitor<'a> {
    fn visit_item(&mut self, node: &'ast Item) {
        let attrs = match node {
            Item::Fn(i) => Some(i.attrs.as_slice()),
            Item::Mod(i) => Some(i.attrs.as_slice()),
            Item::Impl(i) => Some(i.attrs.as_slice()),
            Item::Struct(i) => Some(i.attrs.as_slice()),
            Item::Enum(i) => Some(i.attrs.as_slice()),
            Item::Static(i) => Some(i.attrs.as_slice()),
            Item::Const(i) => Some(i.attrs.as_slice()),
            Item::Use(i) => Some(i.attrs.as_slice()),
            Item::Macro(i) => Some(i.attrs.as_slice()),
            _ => None,
        };
        if attrs.is_some_and(has_test_or_cfg_test_attr) {
            return;
        }
        syn::visit::visit_item(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        let mut prefix = Vec::new();
        self.collect_use_tree(&mut prefix, &node.tree);
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        let segments: Vec<String> = node
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        self.push_segments(&segments, node.path.span().start().line as u32);
        syn::visit::visit_expr_path(self, node);
    }

    fn visit_type_path(&mut self, node: &'ast TypePath) {
        let segments: Vec<String> = node
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        self.push_segments(&segments, node.path.span().start().line as u32);
        syn::visit::visit_type_path(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        self.scan_macro_tokens(node.mac.tokens.clone());
        syn::visit::visit_item_macro(self, node);
    }

    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        self.scan_macro_tokens(node.mac.tokens.clone());
        syn::visit::visit_expr_macro(self, node);
    }

    fn visit_stmt(&mut self, node: &'ast Stmt) {
        if let Stmt::Macro(sm) = node {
            if !has_test_or_cfg_test_attr(&sm.attrs) {
                self.scan_macro_tokens(sm.mac.tokens.clone());
            } else {
                return;
            }
        }
        syn::visit::visit_stmt(self, node);
    }
}

fn scan_rust_capabilities(
    text: &str,
) -> std::result::Result<Vec<(CapabilityKind, u32, String, String)>, String> {
    let file = syn::parse_file(text).map_err(|e| format!("syn::parse_file failed: {e}"))?;
    let mut visitor = RustCapabilityVisitor {
        lines: text.lines().collect(),
        findings: Vec::new(),
    };
    visitor.visit_file(&file);
    visitor.findings.sort();
    visitor.findings.dedup();
    Ok(visitor.findings)
}

// ---------------------------------------------------------------------------
// Shared identifier-boundary helpers
// ---------------------------------------------------------------------------

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn find_pattern_with_boundary(line: &str, pattern: &str) -> bool {
    let bytes = line.as_bytes();
    let mut offset = 0;
    while let Some(pos) = line[offset..].find(pattern) {
        let abs = offset + pos;
        let left_ok = abs == 0 || !is_ident_byte(bytes[abs - 1]);
        if left_ok {
            return true;
        }
        offset = abs + 1;
    }
    false
}

fn find_pattern_not_dot_or_ident(line: &str, pattern: &str) -> bool {
    let bytes = line.as_bytes();
    let mut offset = 0;
    while let Some(pos) = line[offset..].find(pattern) {
        let abs = offset + pos;
        let left_ok = abs == 0 || (!is_ident_byte(bytes[abs - 1]) && bytes[abs - 1] != b'.');
        if left_ok {
            return true;
        }
        offset = abs + 1;
    }
    false
}

// ---------------------------------------------------------------------------
// TypeScript / JavaScript
// ---------------------------------------------------------------------------

fn classify_ts_import(spec: &str) -> Option<CapabilityKind> {
    match spec {
        "fs" | "node:fs" | "fs/promises" | "node:fs/promises" | "fs-extra" => {
            Some(CapabilityKind::Fs)
        }
        "http" | "node:http" | "https" | "node:https" | "net" | "node:net" | "dgram"
        | "node:dgram" | "tls" | "node:tls" | "dns" | "node:dns" | "undici" | "axios"
        | "node-fetch" => Some(CapabilityKind::Net),
        "child_process" | "node:child_process" => Some(CapabilityKind::Process),
        _ => None,
    }
}

const TS_CALL_RULES: &[(CapabilityKind, &str)] = &[
    // Fs
    (CapabilityKind::Fs, "Deno.readFile"),
    (CapabilityKind::Fs, "Deno.writeFile"),
    (CapabilityKind::Fs, "Deno.open"),
    (CapabilityKind::Fs, "Bun.file"),
    (CapabilityKind::Fs, "Bun.write"),
    // Net
    (CapabilityKind::Net, "fetch("),
    (CapabilityKind::Net, "new WebSocket("),
    (CapabilityKind::Net, "new XMLHttpRequest("),
    // Clock
    (CapabilityKind::Clock, "Date.now("),
    (CapabilityKind::Clock, "new Date("),
    (CapabilityKind::Clock, "performance.now("),
    (CapabilityKind::Clock, "process.hrtime"),
    (CapabilityKind::Clock, "setTimeout("),
    (CapabilityKind::Clock, "setInterval("),
    // Env
    (CapabilityKind::Env, "process.env"),
    (CapabilityKind::Env, "process.argv"),
    (CapabilityKind::Env, "process.cwd("),
    (CapabilityKind::Env, "Deno.env"),
    (CapabilityKind::Env, "Bun.env"),
    (CapabilityKind::Env, "import.meta.env"),
    // Process
    (CapabilityKind::Process, "Deno.Command"),
    (CapabilityKind::Process, "Bun.spawn"),
    (CapabilityKind::Process, "Bun.spawnSync"),
    (CapabilityKind::Process, "process.exit("),
    (CapabilityKind::Process, "process.kill("),
];

fn preceding_is_import_or_require(code_before: &str) -> bool {
    let trimmed = code_before.trim_end();
    if trimmed.ends_with("from") || trimmed.ends_with("import") {
        let kw_len = if trimmed.ends_with("from") { 4 } else { 6 };
        let prefix_len = trimmed.len() - kw_len;
        return prefix_len == 0 || !is_ident_byte(trimmed.as_bytes()[prefix_len - 1]);
    }
    if let Some(before_paren) = trimmed.strip_suffix('(') {
        let inner = before_paren.trim_end();
        if inner.ends_with("require") {
            let prefix_len = inner.len() - 7;
            return prefix_len == 0 || !is_ident_byte(inner.as_bytes()[prefix_len - 1]);
        }
        if inner.ends_with("import") {
            let prefix_len = inner.len() - 6;
            return prefix_len == 0 || !is_ident_byte(inner.as_bytes()[prefix_len - 1]);
        }
    }
    false
}

fn scan_ts_capabilities(text: &str) -> Vec<(CapabilityKind, u32, String, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut findings = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    let mut line: u32 = 1;
    let mut code_line = String::new();

    let flush_line =
        |code: &mut String,
         line_num: u32,
         findings: &mut Vec<(CapabilityKind, u32, String, String)>| {
            if !code.is_empty() {
                let snippet = lines
                    .get(line_num.saturating_sub(1) as usize)
                    .map(|l| truncate_utf8_snippet(l))
                    .unwrap_or_default();
                for &(cap, pat) in TS_CALL_RULES {
                    if find_pattern_with_boundary(code, pat) {
                        findings.push((
                            cap,
                            line_num,
                            pat.trim_end_matches('(').to_string(),
                            snippet.clone(),
                        ));
                    }
                }
                code.clear();
            }
        };

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            flush_line(&mut code_line, line, &mut findings);
            line += 1;
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    flush_line(&mut code_line, line, &mut findings);
                    line += 1;
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'"' || b == b'\'' || b == b'`' {
            let quote = b;
            let start_line = line;
            let str_start = i + 1;
            i += 1;
            while i < bytes.len() && bytes[i] != quote {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\n' {
                    flush_line(&mut code_line, line, &mut findings);
                    line += 1;
                }
                i += 1;
            }
            let str_end = i.min(bytes.len());
            if quote != b'`' && start_line == line && preceding_is_import_or_require(&code_line) {
                let spec = &text[str_start..str_end];
                if let Some(cap) = classify_ts_import(spec) {
                    let snippet = lines
                        .get(start_line.saturating_sub(1) as usize)
                        .map(|l| truncate_utf8_snippet(l))
                        .unwrap_or_default();
                    findings.push((cap, start_line, spec.to_string(), snippet));
                }
            }
            if i < bytes.len() {
                i += 1;
            }
            code_line.push(' ');
            continue;
        }
        let ch = text[i..].chars().next().unwrap();
        code_line.push(ch);
        i += ch.len_utf8();
    }
    flush_line(&mut code_line, line, &mut findings);
    findings.sort();
    findings.dedup();
    findings
}

// ---------------------------------------------------------------------------
// Python
// ---------------------------------------------------------------------------

fn classify_py_import(module: &str) -> Option<CapabilityKind> {
    match module {
        "pathlib" | "shutil" | "tempfile" | "glob" => Some(CapabilityKind::Fs),
        "socket" | "http" | "http.client" | "urllib" | "urllib.request" | "requests" | "httpx"
        | "aiohttp" | "ssl" | "ftplib" | "smtplib" => Some(CapabilityKind::Net),
        "subprocess" | "multiprocessing" => Some(CapabilityKind::Process),
        _ => None,
    }
}

const PY_CALL_RULES: &[(CapabilityKind, &str, bool)] = &[
    // (cap, pattern, disallow_preceding_dot)
    (CapabilityKind::Fs, "open(", true),
    (CapabilityKind::Fs, "os.open(", false),
    (CapabilityKind::Fs, "os.remove(", false),
    (CapabilityKind::Fs, "os.unlink(", false),
    (CapabilityKind::Fs, "os.mkdir(", false),
    (CapabilityKind::Fs, "os.makedirs(", false),
    (CapabilityKind::Fs, "os.listdir(", false),
    (CapabilityKind::Fs, "os.scandir(", false),
    (CapabilityKind::Fs, "os.walk(", false),
    (CapabilityKind::Fs, "os.stat(", false),
    (CapabilityKind::Fs, "os.rename(", false),
    (CapabilityKind::Fs, "os.replace(", false),
    (CapabilityKind::Fs, "os.path.exists(", false),
    (CapabilityKind::Fs, "os.path.isfile(", false),
    (CapabilityKind::Fs, "os.path.isdir(", false),
    // Clock
    (CapabilityKind::Clock, "time.time(", false),
    (CapabilityKind::Clock, "time.monotonic(", false),
    (CapabilityKind::Clock, "time.perf_counter(", false),
    (CapabilityKind::Clock, "time.sleep(", false),
    (CapabilityKind::Clock, "datetime.now(", false),
    (CapabilityKind::Clock, "datetime.utcnow(", false),
    (CapabilityKind::Clock, "datetime.today(", false),
    (CapabilityKind::Clock, "date.today(", false),
    // Env
    (CapabilityKind::Env, "os.environ", false),
    (CapabilityKind::Env, "os.getenv(", false),
    (CapabilityKind::Env, "os.getcwd(", false),
    (CapabilityKind::Env, "os.chdir(", false),
    (CapabilityKind::Env, "sys.argv", false),
    // Process
    (CapabilityKind::Process, "os.system(", false),
    (CapabilityKind::Process, "os.popen(", false),
    (CapabilityKind::Process, "os.exec", false),
    (CapabilityKind::Process, "os.spawn", false),
    (CapabilityKind::Process, "os.fork(", false),
    (CapabilityKind::Process, "os.kill(", false),
    (CapabilityKind::Process, "os.exit(", false),
];

fn scan_py_import_line(
    code: &str,
    line_num: u32,
    snippet: &str,
    findings: &mut Vec<(CapabilityKind, u32, String, String)>,
) {
    let trimmed = code.trim();
    if let Some(rest) = trimmed.strip_prefix("import ") {
        for part in rest.split(',') {
            let mod_name = part.split_whitespace().next().unwrap_or("").trim();
            if let Some(cap) = classify_py_import(mod_name) {
                findings.push((cap, line_num, mod_name.to_string(), snippet.to_string()));
            } else if let Some((root, _)) = mod_name.split_once('.')
                && let Some(cap) = classify_py_import(root)
            {
                findings.push((cap, line_num, mod_name.to_string(), snippet.to_string()));
            }
        }
    } else if let Some(rest) = trimmed.strip_prefix("from ")
        && let Some((mod_part, _)) = rest.split_once(" import ")
    {
        let mod_name = mod_part.trim();
        if let Some(cap) = classify_py_import(mod_name) {
            findings.push((cap, line_num, mod_name.to_string(), snippet.to_string()));
        } else if let Some((root, _)) = mod_name.split_once('.')
            && let Some(cap) = classify_py_import(root)
        {
            findings.push((cap, line_num, mod_name.to_string(), snippet.to_string()));
        }
    }
}

fn scan_py_capabilities(text: &str) -> Vec<(CapabilityKind, u32, String, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut findings = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    let mut line: u32 = 1;
    let mut code_line = String::new();

    let flush_line =
        |code: &mut String,
         line_num: u32,
         findings: &mut Vec<(CapabilityKind, u32, String, String)>| {
            if !code.is_empty() {
                let snippet = lines
                    .get(line_num.saturating_sub(1) as usize)
                    .map(|l| truncate_utf8_snippet(l))
                    .unwrap_or_default();
                scan_py_import_line(code, line_num, &snippet, findings);
                for &(cap, pat, no_dot) in PY_CALL_RULES {
                    let matched = if no_dot {
                        find_pattern_not_dot_or_ident(code, pat)
                    } else {
                        find_pattern_with_boundary(code, pat)
                    };
                    if matched {
                        findings.push((
                            cap,
                            line_num,
                            pat.trim_end_matches('(').to_string(),
                            snippet.clone(),
                        ));
                    }
                }
                code.clear();
            }
        };

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            flush_line(&mut code_line, line, &mut findings);
            line += 1;
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if (b == b'"' || b == b'\'')
            && i + 2 < bytes.len()
            && bytes[i + 1] == b
            && bytes[i + 2] == b
        {
            let quote = b;
            i += 3;
            while i + 2 < bytes.len()
                && !(bytes[i] == quote && bytes[i + 1] == quote && bytes[i + 2] == quote)
            {
                if bytes[i] == b'\\' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                        flush_line(&mut code_line, line, &mut findings);
                        line += 1;
                    }
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\n' {
                    flush_line(&mut code_line, line, &mut findings);
                    line += 1;
                }
                i += 1;
            }
            i = (i + 3).min(bytes.len());
            code_line.push(' ');
            continue;
        }
        if b == b'"' || b == b'\'' {
            let quote = b;
            i += 1;
            while i < bytes.len() && bytes[i] != quote {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\n' {
                    flush_line(&mut code_line, line, &mut findings);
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
        let ch = text[i..].chars().next().unwrap();
        code_line.push(ch);
        i += ch.len_utf8();
    }
    flush_line(&mut code_line, line, &mut findings);
    findings.sort();
    findings.dedup();
    findings
}

// ---------------------------------------------------------------------------
// Go
// ---------------------------------------------------------------------------

fn classify_go_import(pkg: &str) -> Option<CapabilityKind> {
    match pkg {
        "io/fs" | "io/ioutil" => Some(CapabilityKind::Fs),
        "net" | "net/http" | "net/rpc" | "net/smtp" | "crypto/tls" => Some(CapabilityKind::Net),
        "os/exec" => Some(CapabilityKind::Process),
        // "net/url" is pure and MUST NOT be flagged.
        _ => None,
    }
}

const GO_CALL_RULES: &[(CapabilityKind, &str)] = &[
    // Fs
    (CapabilityKind::Fs, "os.Open("),
    (CapabilityKind::Fs, "os.Create("),
    (CapabilityKind::Fs, "os.ReadFile("),
    (CapabilityKind::Fs, "os.WriteFile("),
    (CapabilityKind::Fs, "os.Remove("),
    (CapabilityKind::Fs, "os.Mkdir("),
    (CapabilityKind::Fs, "os.Stat("),
    (CapabilityKind::Fs, "os.ReadDir("),
    (CapabilityKind::Fs, "os.Rename("),
    (CapabilityKind::Fs, "os.OpenFile("),
    (CapabilityKind::Fs, "os.CreateTemp("),
    (CapabilityKind::Fs, "os.MkdirTemp("),
    // Clock (`time.Duration` and `time.Second` are pure)
    (CapabilityKind::Clock, "time.Now("),
    (CapabilityKind::Clock, "time.Sleep("),
    (CapabilityKind::Clock, "time.After("),
    (CapabilityKind::Clock, "time.NewTimer("),
    (CapabilityKind::Clock, "time.NewTicker("),
    (CapabilityKind::Clock, "time.Tick("),
    (CapabilityKind::Clock, "time.Since("),
    (CapabilityKind::Clock, "time.Until("),
    // Env
    (CapabilityKind::Env, "os.Getenv("),
    (CapabilityKind::Env, "os.LookupEnv("),
    (CapabilityKind::Env, "os.Environ("),
    (CapabilityKind::Env, "os.Setenv("),
    (CapabilityKind::Env, "os.Unsetenv("),
    (CapabilityKind::Env, "os.Getwd("),
    (CapabilityKind::Env, "os.Chdir("),
    (CapabilityKind::Env, "os.Args"),
    // Process
    (CapabilityKind::Process, "os.StartProcess("),
    (CapabilityKind::Process, "os.Exit("),
    (CapabilityKind::Process, "syscall.Exec("),
    (CapabilityKind::Process, "syscall.ForkExec("),
];

fn scan_go_capabilities(text: &str) -> Vec<(CapabilityKind, u32, String, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut findings = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    let mut line: u32 = 1;
    let mut code_line = String::new();
    let mut in_import_block = false;

    let flush_line =
        |code: &mut String,
         line_num: u32,
         in_import_block: &mut bool,
         findings: &mut Vec<(CapabilityKind, u32, String, String)>| {
            let trimmed = code.trim();
            if trimmed.starts_with("import (") || trimmed == "import(" {
                *in_import_block = true;
            } else if *in_import_block && trimmed.contains(')') {
                *in_import_block = false;
            }
            if !trimmed.is_empty() {
                let snippet = lines
                    .get(line_num.saturating_sub(1) as usize)
                    .map(|l| truncate_utf8_snippet(l))
                    .unwrap_or_default();
                for &(cap, pat) in GO_CALL_RULES {
                    if find_pattern_with_boundary(code, pat) {
                        findings.push((
                            cap,
                            line_num,
                            pat.trim_end_matches('(').to_string(),
                            snippet.clone(),
                        ));
                    }
                }
            }
            code.clear();
        };

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            flush_line(&mut code_line, line, &mut in_import_block, &mut findings);
            line += 1;
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    flush_line(&mut code_line, line, &mut in_import_block, &mut findings);
                    line += 1;
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'"' {
            let str_start = i + 1;
            let start_line = line;
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\n' {
                    flush_line(&mut code_line, line, &mut in_import_block, &mut findings);
                    line += 1;
                }
                i += 1;
            }
            let str_end = i.min(bytes.len());
            let trimmed_code = code_line.trim();
            let is_import_ctx = in_import_block
                || trimmed_code == "import"
                || trimmed_code.starts_with("import ")
                || trimmed_code.starts_with("import\t");
            if is_import_ctx && start_line == line {
                let pkg = &text[str_start..str_end];
                if let Some(cap) = classify_go_import(pkg) {
                    let snippet = lines
                        .get(start_line.saturating_sub(1) as usize)
                        .map(|l| truncate_utf8_snippet(l))
                        .unwrap_or_default();
                    findings.push((cap, start_line, pkg.to_string(), snippet));
                }
            }
            if i < bytes.len() {
                i += 1;
            }
            code_line.push(' ');
            continue;
        }
        if b == b'`' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'`' {
                if bytes[i] == b'\n' {
                    flush_line(&mut code_line, line, &mut in_import_block, &mut findings);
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
        if b == b'\'' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'\'' {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            code_line.push(' ');
            continue;
        }
        let ch = text[i..].chars().next().unwrap();
        code_line.push(ch);
        i += ch.len_utf8();
    }
    flush_line(&mut code_line, line, &mut in_import_block, &mut findings);
    findings.sort();
    findings.dedup();
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_capabilities_and_pure_exemptions() {
        let src = concat!(
            r#"
use std::time::Duration;
use std::env::consts;
use std::env::consts::OS;
use std::fs::{self, File};
use std::net::TcpStream;
use std::time::{Instant, SystemTime};
use std::env::var;
use std::process::Command;

pub fn pure_fn() -> (Duration, &'static str) {
    let _ = std::time::Duration::from_secs(1);
    let _ = std::env::consts::ARCH;
    (Duration::from_millis(5), OS)
}

pub fn impure_fn() {
    let _ = std::fs::read_to_string("a.txt");
    let _ = std::env::var("HOME");
    let _ = Instant::now();
    let _ = SystemTime::now();
    let _ = Command::"#,
            r#"new("echo");
    let _ = TcpStream::connect("127.0.0.1:80");
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_only_fs_is_skipped() {
        let _ = std::fs::write("x", "y");
        let _ = std::process::Command::"#,
            r#"new("ls");
    }
}

#[test]
fn standalone_test_fn_is_skipped() {
    let _ = std::net::TcpListener::bind("127.0.0.1:0");
}
"#,
        );
        let findings = scan_capabilities_bytes("src/lib.rs", src.as_bytes()).unwrap();
        let caps: BTreeSet<CapabilityKind> = findings.iter().map(|f| f.0).collect();
        assert_eq!(
            caps,
            BTreeSet::from([
                CapabilityKind::Fs,
                CapabilityKind::Net,
                CapabilityKind::Clock,
                CapabilityKind::Env,
                CapabilityKind::Process,
            ])
        );
        // Pure exemptions must not appear.
        assert!(!findings.iter().any(|f| f.2.contains("Duration")));
        assert!(!findings.iter().any(|f| f.2.contains("consts")));
        // #[cfg(test)] and #[test] lines must not appear.
        assert!(!findings.iter().any(|f| f.3.contains("std::fs::write")));
        assert!(!findings.iter().any(|f| f.3.contains("TcpListener")));
    }

    #[test]
    fn rust_test_files_and_unparsed_files() {
        assert!(
            scan_capabilities_bytes("tests/it.rs", b"fn f() { let _ = std::fs::read(\"a\"); }")
                .unwrap()
                .is_empty()
        );
        assert!(
            scan_capabilities_bytes("benches/b.rs", b"fn f() { let _ = std::fs::read(\"a\"); }")
                .unwrap()
                .is_empty()
        );
        let err = scan_capabilities_bytes("src/broken.rs", b"fn broken( {");
        assert!(err.is_err());
    }

    #[test]
    fn ts_js_capabilities_and_comment_string_isolation() {
        let src = r#"
import fs from "node:fs";
import { get } from 'axios';
const cp = require("child_process");

// fetch("https://comment.example")
const doc = "process.env.SECRET Date.now()";

export function run() {
  const t = Date.now();
  const e = process.env.NODE_ENV;
  return fetch("https://api.example.com");
}
"#;
        let findings = scan_capabilities_bytes("src/app.ts", src.as_bytes()).unwrap();
        let caps: BTreeSet<CapabilityKind> = findings.iter().map(|f| f.0).collect();
        assert_eq!(
            caps,
            BTreeSet::from([
                CapabilityKind::Fs,
                CapabilityKind::Net,
                CapabilityKind::Clock,
                CapabilityKind::Env,
                CapabilityKind::Process,
            ])
        );
        // Comment and string-only occurrences must not be flagged.
        assert!(!findings.iter().any(|f| f.3.contains("comment.example")));
        assert!(!findings.iter().any(|f| f.3.contains("const doc")));
        // Test file skipped.
        assert!(
            scan_capabilities_bytes("src/app.test.ts", src.as_bytes())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn py_capabilities_and_comment_string_isolation() {
        let src = r#"
import pathlib
from urllib.request import urlopen
import subprocess

# open("comment.txt")
DOC = """
os.system("ls")
time.time()
"""

def run():
    f = open("data.txt")
    t = time.sleep(1)
    v = os.environ.get("FOO")
    return f, t, v
"#;
        let findings = scan_capabilities_bytes("pkg/mod.py", src.as_bytes()).unwrap();
        let caps: BTreeSet<CapabilityKind> = findings.iter().map(|f| f.0).collect();
        assert_eq!(
            caps,
            BTreeSet::from([
                CapabilityKind::Fs,
                CapabilityKind::Net,
                CapabilityKind::Clock,
                CapabilityKind::Env,
                CapabilityKind::Process,
            ])
        );
        assert!(!findings.iter().any(|f| f.3.contains("comment.txt")));
        assert!(!findings.iter().any(|f| f.3.contains("os.system")));
        assert!(
            scan_capabilities_bytes("pkg/test_mod.py", src.as_bytes())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn go_capabilities_and_pure_exemptions() {
        let src = r#"
package main

import (
    "net/url"
    "net/http"
    "os/exec"
    "time"
)

func pure(u *url.URL) time.Duration {
    return 5 * time.Second
}

func impure() {
    _, _ = os.ReadFile("x.txt")
    _ = time.Now()
    _ = os.Getenv("HOME")
    _ = http.MethodGet
    _ = exec.ErrNotFound
}
"#;
        let findings = scan_capabilities_bytes("cmd/app.go", src.as_bytes()).unwrap();
        let caps: BTreeSet<CapabilityKind> = findings.iter().map(|f| f.0).collect();
        assert_eq!(
            caps,
            BTreeSet::from([
                CapabilityKind::Fs,
                CapabilityKind::Net,
                CapabilityKind::Clock,
                CapabilityKind::Env,
                CapabilityKind::Process,
            ])
        );
        assert!(!findings.iter().any(|f| f.2 == "net/url"));
        assert!(!findings.iter().any(|f| f.3.contains("time.Second")));
        assert!(
            scan_capabilities_bytes("cmd/app_test.go", src.as_bytes())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn utf8_snippet_truncation_is_safe() {
        let long_ident = "é".repeat(80);
        let src = format!("fn f() {{ let _{long_ident} = std::fs::read(\"a\"); }}");
        let findings = scan_capabilities_bytes("src/lib.rs", src.as_bytes()).unwrap();
        assert!(!findings.is_empty());
        for f in findings {
            assert!(f.3.len() <= MAX_CAPABILITY_SNIPPET_BYTES);
            assert!(std::str::from_utf8(f.3.as_bytes()).is_ok());
        }
    }

    #[test]
    fn multi_profile_intersection_and_unparsed_workspace_check() {
        let scratch = xqua_test_support::scratch("intel-caps");
        let home_dir = scratch.join("home");
        let repo = scratch.join("ws");
        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname = \"capws\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            repo.join("src/lib.rs"),
            "pub fn f() { let _ = std::fs::read(\"a\"); let _ = std::env::var(\"X\"); }\n",
        )
        .unwrap();
        std::fs::write(repo.join("src/bad.rs"), "pub fn broken( {\n").unwrap();

        let rules = vec![
            CapabilityRule {
                name: "allow_fs".to_string(),
                allow: BTreeSet::from([CapabilityKind::Fs]),
                paths: vec!["src/**".to_string()],
            },
            CapabilityRule {
                name: "pure".to_string(),
                allow: BTreeSet::new(),
                paths: vec!["src/**".to_string()],
            },
        ];
        let fs = xqua_os::RealFs;
        let clock = xqua_os::RealClock;
        let fp = xqua_os::NoFailpoints;
        let host = xqua_os::Host::new(&fs, &clock, &fp);
        let env =
            xqua_home::MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().as_ref());
        let home = xqua_home::Home::resolve(&env, &host).unwrap();
        home.ensure(&host).unwrap();
        let report = compute_capabilities(&home, &host, &repo, &rules, None).unwrap();
        assert_eq!(report.scanned_files, 2);
        assert_eq!(report.unparsed_files, vec!["src/bad.rs".to_string()]);
        assert_eq!(
            report.profiles_checked,
            vec!["allow_fs".to_string(), "pure".to_string()]
        );
        // allow_fs flags Env only; pure flags both Fs and Env.
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.profile == "allow_fs" && f.capability == CapabilityKind::Env)
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.profile == "allow_fs" && f.capability == CapabilityKind::Fs)
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.profile == "pure" && f.capability == CapabilityKind::Fs)
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.profile == "pure" && f.capability == CapabilityKind::Env)
        );
    }
}
