//! Language-agnostic compiler diagnostic compression and test failure diff parsing.

use std::{collections::BTreeMap, path::Path};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use xqua_os::{Error, Result};

/// Maximum diagnostic items retained in a compressed [`DiagnosticsReport`].
pub const MAX_DIAGNOSTIC_ITEMS: usize = 64;
/// Maximum UTF-8 byte length of `DiagnosticSummary::suggested_replacement`.
pub const MAX_SUGGESTION_BYTES: usize = 256;
/// Maximum UTF-8 byte length of primary messages, span labels, and diff messages.
pub const MAX_PRIMARY_MESSAGE_BYTES: usize = 512;
/// Maximum UTF-8 byte length of `TestFailureDiff::left` and `TestFailureDiff::right`.
pub const MAX_DIFF_SIDE_BYTES: usize = 512;
/// Maximum diagnostics retained per `(file, code)` pair before cascade collapse.
pub const MAX_PER_FILE_CODE_CASCADE: usize = 3;

/// Severity level of a compressed diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticLevel {
    Error,
    Warning,
}

/// Primary source location for a diagnostic.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DiagnosticSpan {
    pub file: String,
    pub line_start: u32,
    pub col_start: u32,
    pub line_end: u32,
    pub col_end: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Structured assertion or panic failure extracted from test output.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TestFailureDiff {
    pub suite: String,
    pub test: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panic_location: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right: Option<String>,
}

/// Normalized, deduplicated summary of a single compiler or test diagnostic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticSummary {
    pub level: DiagnosticLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_span: Option<DiagnosticSpan>,
    pub primary_message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix_applicability: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_replacement: Option<String>,
    pub secondary_count: usize,
    pub duplicate_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_diff: Option<TestFailureDiff>,
}

/// Bounded, deduplicated diagnostic report emitted by builds and tests.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsReport {
    pub total_raw: usize,
    pub errors: usize,
    pub warnings: usize,
    pub deduplicated: usize,
    pub suppressed_cascade: usize,
    pub machine_applicable_fixes: usize,
    pub items: Vec<DiagnosticSummary>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct TestDiffKey {
    suite: String,
    test: String,
    panic_location: Option<String>,
    message: String,
    left: Option<String>,
    right: Option<String>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct DedupKey {
    level: DiagnosticLevel,
    code: Option<String>,
    primary_span_loc: Option<(String, u32, u32, u32, u32)>,
    primary_message: String,
    test_diff: Option<TestDiffKey>,
}

/// Truncate `text` to at most `max_bytes` on a valid UTF-8 char boundary.
pub fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

/// Strip ANSI CSI (`\x1b[...m` / `\x1b[...<letter>`) escape sequences cleanly.
pub fn strip_ansi_escapes(text: &str) -> String {
    if !text.contains('\x1b') {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            out.push_str(&text[last..i]);
            let mut j = i + 2;
            while j < bytes.len() && (0x20..=0x3f).contains(&bytes[j]) {
                j += 1;
            }
            if j < bytes.len() && (0x40..=0x7e).contains(&bytes[j]) {
                j += 1;
            }
            i = j;
            last = j;
        } else {
            i += 1;
        }
    }
    out.push_str(&text[last..]);
    out
}

/// Compress raw diagnostics using default priority (`Error` before `Warning`).
pub fn compress_diagnostics(raw: Vec<DiagnosticSummary>) -> DiagnosticsReport {
    compress_diagnostics_ranked(raw, &|_| 0)
}

/// Compress raw diagnostics using a caller-supplied root-cause priority function
/// (lower `u8` sorts first within the same `DiagnosticLevel`).
pub fn compress_diagnostics_ranked(
    raw: Vec<DiagnosticSummary>,
    rank_fn: &dyn Fn(&DiagnosticSummary) -> u8,
) -> DiagnosticsReport {
    let mut total_raw: usize = 0;
    let mut deduped: BTreeMap<DedupKey, DiagnosticSummary> = BTreeMap::new();

    for mut item in raw {
        normalize_summary(&mut item);
        total_raw = total_raw.saturating_add(item.duplicate_count);

        let key = dedup_key(&item);
        if let Some(existing) = deduped.get_mut(&key) {
            existing.duplicate_count = existing
                .duplicate_count
                .saturating_add(item.duplicate_count);
            existing.unit = merge_unit(existing.unit.take(), item.unit);
            if applicability_rank(item.fix_applicability.as_deref())
                > applicability_rank(existing.fix_applicability.as_deref())
            {
                existing.fix_applicability = item.fix_applicability;
                existing.suggested_replacement = item.suggested_replacement;
            }
            existing.secondary_count = existing.secondary_count.max(item.secondary_count);
        } else {
            deduped.insert(key, item);
        }
    }

    let unique_count = deduped.len();
    let deduplicated = total_raw.saturating_sub(unique_count);
    let mut unique: Vec<DiagnosticSummary> = deduped.into_values().collect();

    let errors = unique
        .iter()
        .filter(|d| d.level == DiagnosticLevel::Error)
        .count();
    let warnings = unique
        .iter()
        .filter(|d| d.level == DiagnosticLevel::Warning)
        .count();

    unique.sort_by(|a, b| {
        (
            a.level,
            rank_fn(a),
            span_sort_key(&a.primary_span),
            a.code.as_deref(),
            a.primary_message.as_str(),
            a.unit.as_deref(),
        )
            .cmp(&(
                b.level,
                rank_fn(b),
                span_sort_key(&b.primary_span),
                b.code.as_deref(),
                b.primary_message.as_str(),
                b.unit.as_deref(),
            ))
    });

    let mut cascade_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut suppressed_cascade: usize = 0;
    let mut items: Vec<DiagnosticSummary> =
        Vec::with_capacity(unique.len().min(MAX_DIAGNOSTIC_ITEMS));

    for item in unique {
        if item.test_diff.is_none()
            && let Some(span) = &item.primary_span
            && let Some(code) = &item.code
        {
            let count = cascade_counts
                .entry((span.file.clone(), code.clone()))
                .or_insert(0);
            *count += 1;
            if *count > MAX_PER_FILE_CODE_CASCADE {
                suppressed_cascade += 1;
                continue;
            }
        }
        items.push(item);
    }

    if items.len() > MAX_DIAGNOSTIC_ITEMS {
        suppressed_cascade += items.len() - MAX_DIAGNOSTIC_ITEMS;
        items.truncate(MAX_DIAGNOSTIC_ITEMS);
    }

    let machine_applicable_fixes = items
        .iter()
        .filter(|d| d.fix_applicability.as_deref() == Some("machine_applicable"))
        .count();

    DiagnosticsReport {
        total_raw,
        errors,
        warnings,
        deduplicated,
        suppressed_cascade,
        machine_applicable_fixes,
        items,
    }
}

fn normalize_summary(item: &mut DiagnosticSummary) {
    item.primary_message = truncate_utf8_bytes(
        item.primary_message.trim_end_matches(['\r', '\n']),
        MAX_PRIMARY_MESSAGE_BYTES,
    );
    if let Some(replacement) = &mut item.suggested_replacement {
        *replacement = truncate_utf8_bytes(
            replacement.trim_end_matches(['\r', '\n']),
            MAX_SUGGESTION_BYTES,
        );
    }
    if let Some(span) = &mut item.primary_span
        && let Some(label) = &mut span.label
    {
        *label = truncate_utf8_bytes(
            label.trim_end_matches(['\r', '\n']),
            MAX_PRIMARY_MESSAGE_BYTES,
        );
    }
    if let Some(diff) = &mut item.test_diff {
        diff.message = truncate_utf8_bytes(
            diff.message.trim_end_matches(['\r', '\n']),
            MAX_PRIMARY_MESSAGE_BYTES,
        );
        if let Some(left) = &mut diff.left {
            *left = truncate_utf8_bytes(left.trim_end_matches(['\r', '\n']), MAX_DIFF_SIDE_BYTES);
        }
        if let Some(right) = &mut diff.right {
            *right = truncate_utf8_bytes(right.trim_end_matches(['\r', '\n']), MAX_DIFF_SIDE_BYTES);
        }
    }
    item.duplicate_count = item.duplicate_count.max(1);
}

fn dedup_key(item: &DiagnosticSummary) -> DedupKey {
    DedupKey {
        level: item.level,
        code: item.code.clone(),
        primary_span_loc: item.primary_span.as_ref().map(|s| {
            (
                s.file.clone(),
                s.line_start,
                s.col_start,
                s.line_end,
                s.col_end,
            )
        }),
        primary_message: item.primary_message.clone(),
        test_diff: item.test_diff.as_ref().map(|t| TestDiffKey {
            suite: t.suite.clone(),
            test: t.test.clone(),
            panic_location: t.panic_location.clone(),
            message: t.message.clone(),
            left: t.left.clone(),
            right: t.right.clone(),
        }),
    }
}

fn applicability_rank(applicability: Option<&str>) -> u8 {
    match applicability {
        Some("machine_applicable") => 2,
        Some(_) => 1,
        None => 0,
    }
}

fn merge_unit(existing: Option<String>, incoming: Option<String>) -> Option<String> {
    match (existing, incoming) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}

fn span_sort_key(span: &Option<DiagnosticSpan>) -> (u8, &str, u32, u32, u32, u32) {
    match span {
        Some(s) => (
            0,
            s.file.as_str(),
            s.line_start,
            s.col_start,
            s.line_end,
            s.col_end,
        ),
        None => (1, "", 0, 0, 0, 0),
    }
}

/// Extract structured `TestFailureDiff` entries from `libtest` or `rustdoc --test`
/// stdout/stderr output. Returns empty `Vec` when no `---- <name> stdout ----`
/// failure blocks are present.
pub fn parse_libtest_failure_diffs(
    suite: &str,
    stdout: &[u8],
    stderr: &[u8],
) -> Vec<TestFailureDiff> {
    let stdout_lossy = String::from_utf8_lossy(stdout);
    let stdout_clean = strip_ansi_escapes(&stdout_lossy);
    let source = if has_section_header(&stdout_clean) {
        stdout_clean
    } else {
        let stderr_lossy = String::from_utf8_lossy(stderr);
        let stderr_clean = strip_ansi_escapes(&stderr_lossy);
        if !has_section_header(&stderr_clean) {
            return Vec::new();
        }
        stderr_clean
    };

    let mut diffs = Vec::new();
    let mut current_test: Option<String> = None;
    let mut current_lines: Vec<&str> = Vec::new();

    for line in source.lines() {
        let trimmed = line.trim();
        if let Some(name) = extract_section_test_name(trimmed) {
            if let Some(test_name) = current_test.take() {
                diffs.push(parse_failure_block(suite, test_name, &current_lines));
                current_lines.clear();
            }
            current_test = Some(name.to_string());
        } else if current_test.is_some() {
            if trimmed == "failures:"
                || trimmed.starts_with("test result:")
                || (trimmed.starts_with("---- ") && trimmed.ends_with(" ----"))
            {
                if let Some(test_name) = current_test.take() {
                    diffs.push(parse_failure_block(suite, test_name, &current_lines));
                    current_lines.clear();
                }
            } else {
                current_lines.push(line);
            }
        }
    }

    if let Some(test_name) = current_test.take() {
        diffs.push(parse_failure_block(suite, test_name, &current_lines));
    }

    diffs
}

fn has_section_header(text: &str) -> bool {
    text.lines()
        .any(|line| extract_section_test_name(line.trim()).is_some())
}

fn extract_section_test_name(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix("---- ")?;
    let name = rest
        .strip_suffix(" stdout ----")
        .or_else(|| rest.strip_suffix(" stderr ----"))?;
    Some(name.trim())
}

enum DiffSection {
    Body,
    Left,
    Right,
    AfterDiff,
}

struct PanicHeader {
    location: String,
    inline_message: Option<String>,
}

fn parse_panic_header(trimmed: &str) -> Option<PanicHeader> {
    if let Some(idx) = trimmed.find("panicked at ")
        && trimmed.ends_with(':')
    {
        let after = trimmed[idx + "panicked at ".len()..trimmed.len() - 1].trim();
        if !after.is_empty() && !after.starts_with('\'') {
            return Some(PanicHeader {
                location: after.replace('\\', "/"),
                inline_message: None,
            });
        }
    }

    if let Some(idx) = trimmed.find("panicked at '") {
        let after = &trimmed[idx + "panicked at '".len()..];
        if let Some((msg_part, loc_part)) = after.rsplit_once("', ") {
            let loc = loc_part.trim();
            if !loc.is_empty() && loc.contains(':') {
                return Some(PanicHeader {
                    location: loc.replace('\\', "/"),
                    inline_message: Some(msg_part.to_string()),
                });
            }
        }
    }

    None
}

fn parse_failure_block(suite: &str, test: String, lines: &[&str]) -> TestFailureDiff {
    let mut panic_location: Option<String> = None;
    let mut seen_panic = false;
    let mut message_lines: Vec<String> = Vec::new();
    let mut left_lines: Vec<String> = Vec::new();
    let mut right_lines: Vec<String> = Vec::new();
    let mut saw_left = false;
    let mut saw_right = false;
    let mut section = DiffSection::Body;

    for &raw_line in lines {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();

        if !seen_panic && let Some(header) = parse_panic_header(trimmed) {
            seen_panic = true;
            panic_location = Some(header.location);
            message_lines.clear();
            left_lines.clear();
            right_lines.clear();
            saw_left = false;
            saw_right = false;
            section = DiffSection::Body;
            if let Some(inline_msg) = header.inline_message
                && !inline_msg.is_empty()
            {
                message_lines.push(inline_msg);
            }
            continue;
        }

        match section {
            DiffSection::Left => {
                if trimmed.starts_with("note: run with `RUST_BACKTRACE=") {
                    section = DiffSection::AfterDiff;
                } else if let Some(rest) = trimmed.strip_prefix("right:") {
                    section = DiffSection::Right;
                    saw_right = true;
                    right_lines.clear();
                    let first = rest.trim();
                    if !first.is_empty() {
                        right_lines.push(first.to_string());
                    }
                } else {
                    left_lines.push(line.to_string());
                }
            }
            DiffSection::Right => {
                if trimmed.is_empty() || trimmed.starts_with("note:") {
                    section = DiffSection::AfterDiff;
                } else {
                    right_lines.push(line.to_string());
                }
            }
            DiffSection::Body | DiffSection::AfterDiff => {
                if trimmed.starts_with("note: run with `RUST_BACKTRACE=") {
                    continue;
                }
                if let Some(rest) = trimmed.strip_prefix("left:") {
                    section = DiffSection::Left;
                    saw_left = true;
                    left_lines.clear();
                    let first = rest.trim();
                    if !first.is_empty() {
                        left_lines.push(first.to_string());
                    }
                } else if let Some(rest) = trimmed.strip_prefix("right:") {
                    section = DiffSection::Right;
                    saw_right = true;
                    right_lines.clear();
                    let first = rest.trim();
                    if !first.is_empty() {
                        right_lines.push(first.to_string());
                    }
                } else if matches!(section, DiffSection::Body) {
                    message_lines.push(line.to_string());
                }
            }
        }
    }

    let left = if saw_left {
        let joined = left_lines.join("\n");
        Some(truncate_utf8_bytes(
            joined.trim_end_matches(['\r', '\n']),
            MAX_DIFF_SIDE_BYTES,
        ))
    } else {
        None
    };

    let right = if saw_right {
        let joined = right_lines.join("\n");
        Some(truncate_utf8_bytes(
            joined.trim_end_matches(['\r', '\n']),
            MAX_DIFF_SIDE_BYTES,
        ))
    } else {
        None
    };

    let joined_msg = message_lines.join("\n");
    let trimmed_msg = joined_msg.trim();
    let message = if trimmed_msg.is_empty() {
        if left.is_some() || right.is_some() {
            "assertion failed".to_string()
        } else {
            "test failed".to_string()
        }
    } else {
        truncate_utf8_bytes(trimmed_msg, MAX_PRIMARY_MESSAGE_BYTES)
    };

    TestFailureDiff {
        suite: suite.to_string(),
        test,
        panic_location,
        message,
        left,
        right,
    }
}

/// Supported JS/TS linters emitting JSON diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum JsLintTool {
    Oxlint,
    Biome,
    Eslint,
}

/// Supported JS/TS test runners.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum JsTestRunner {
    Node,
    Bun,
    Deno,
    Vitest,
}

/// Python linters that emit JSON diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PyLintTool {
    Ruff,
}

/// Python typecheckers. `ty` and `mypy` share a text parser.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PyTypecheckTool {
    Pyright,
    Ty,
    Mypy,
}

/// Python test runners.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PyTestRunner {
    Pytest,
    Unittest,
}

/// Normalize a tool-reported path to a worktree-relative POSIX path.
///
/// `shadow_root` is stripped before `ws_root` because the shadow workspace lives
/// under the xqua home, which may itself sit inside the worktree.
fn normalize_js_diag_path(ws_root: &Path, shadow_root: Option<&Path>, raw: &str) -> String {
    let unwrapped = strip_file_url(raw.trim());
    if unwrapped.is_empty() {
        return String::new();
    }
    let cleaned = lexical_clean_posix(&unwrapped.replace('\\', "/"));
    for root in shadow_root.into_iter().chain(std::iter::once(ws_root)) {
        if let Some(rel) = strip_root_dir(&cleaned, root) {
            return rel;
        }
    }
    cleaned
}

fn strip_root_dir(cleaned: &str, root: &Path) -> Option<String> {
    let rel_or_dot = |rest: &str| {
        if rest.is_empty() {
            ".".to_string()
        } else {
            rest.to_string()
        }
    };
    let posix = root.to_string_lossy().replace('\\', "/");
    let trimmed = posix.trim_end_matches('/');
    if !trimmed.is_empty()
        && let Some(rest) = strip_prefix_dir(cleaned, trimmed)
    {
        return Some(rel_or_dot(rest));
    }
    let canon = std::fs::canonicalize(root).ok()?;
    let canon_posix = canon.to_string_lossy().replace('\\', "/");
    strip_prefix_dir(cleaned, canon_posix.trim_end_matches('/')).map(rel_or_dot)
}

/// Strip a `file://` URL scheme (Deno, Node ESM stacks) and percent-decode it.
fn strip_file_url(raw: &str) -> String {
    let Some(rest) = raw.strip_prefix("file://") else {
        return raw.to_string();
    };
    let rest = rest.strip_prefix("localhost").unwrap_or(rest);
    let bytes = rest.as_bytes();
    let rest = if bytes.len() >= 3 && bytes[0] == b'/' && has_drive_prefix(&rest[1..]) {
        &rest[1..]
    } else {
        rest
    };
    percent_decode(rest).unwrap_or_else(|| rest.to_string())
}

fn percent_decode(text: &str) -> Option<String> {
    if !text.contains('%') {
        return Some(text.to_string());
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = text.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn has_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Parse a worktree-relative [`DiagnosticSpan`] from a test failure `panic_location`
/// (`path:line:col` or `path:line`, optionally a `file://` URL or a parenthesized
/// stack frame), stripping `shadow_root` (e.g. `<home>/build/js/dirs/<key>/ws`) and
/// `workspace_root` prefixes.
///
/// Returns `None` for NUL bytes, a missing or zero line, or a path that escapes
/// `workspace_root` (`..` or an absolute path outside both roots).
pub fn span_from_failure_location(
    workspace_root: &Path,
    shadow_root: Option<&Path>,
    raw_location: &str,
) -> Option<DiagnosticSpan> {
    if raw_location.contains('\0') {
        return None;
    }
    let mut raw = raw_location.trim();
    if raw.ends_with(')')
        && let Some(open) = raw.rfind('(')
    {
        raw = &raw[open + 1..raw.len() - 1];
    }
    let raw = raw
        .trim()
        .trim_start_matches("at ")
        .trim_matches(['\'', '"']);
    let (path, line, col) = split_failure_location(raw)?;
    if line == 0 {
        return None;
    }
    let file = normalize_js_diag_path(workspace_root, shadow_root, path);
    if file.is_empty()
        || file == "."
        || file == ".."
        || file.starts_with('/')
        || file.starts_with("../")
        || has_drive_prefix(&file)
    {
        return None;
    }
    Some(DiagnosticSpan {
        file,
        line_start: line,
        col_start: col,
        line_end: line,
        col_end: col,
        label: None,
    })
}

fn split_failure_location(raw: &str) -> Option<(&str, u32, u32)> {
    let (head, last) = raw.rsplit_once(':')?;
    let last: u32 = last.trim().parse().ok()?;
    if let Some((path, mid)) = head.rsplit_once(':')
        && let Ok(line) = mid.trim().parse::<u32>()
        && !path.is_empty()
    {
        return Some((path, line, last.max(1)));
    }
    if head.is_empty() {
        return None;
    }
    Some((head, last, 1))
}

fn strip_prefix_dir<'a>(path: &'a str, base: &str) -> Option<&'a str> {
    if path == base {
        return Some("");
    }
    if base == "/" {
        return path.strip_prefix('/');
    }
    path.strip_prefix(base)?.strip_prefix('/')
}

fn lexical_clean_posix(posix: &str) -> String {
    let is_abs = posix.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in posix.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if is_abs || stack.last().is_some_and(|last| *last != "..") {
                    let _ = stack.pop();
                } else {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }
    if is_abs {
        format!("/{}", stack.join("/"))
    } else if stack.is_empty() {
        ".".to_string()
    } else {
        stack.join("/")
    }
}

/// Parse `tsc` / `tsgo` `--pretty false` diagnostics into [`DiagnosticSummary`] items
/// ready for [`compress_diagnostics`].
pub fn parse_tsc_diagnostics(output: &str, workspace_root: &Path) -> Vec<DiagnosticSummary> {
    parse_tsc_diagnostics_with_shadow(output, workspace_root, None)
}

/// [`parse_tsc_diagnostics`] for a tool run whose cwd is the shadow workspace
/// `shadow_root`; shadow paths normalize to worktree-relative paths.
pub fn parse_tsc_diagnostics_with_shadow(
    output: &str,
    workspace_root: &Path,
    shadow_root: Option<&Path>,
) -> Vec<DiagnosticSummary> {
    let clean = strip_ansi_escapes(output);
    let mut out: Vec<DiagnosticSummary> = Vec::new();

    for raw_line in clean.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        if (line.starts_with(' ') || line.starts_with('\t'))
            && let Some(prev) = out.last_mut()
        {
            prev.primary_message.push('\n');
            prev.primary_message.push_str(line.trim());
            continue;
        }

        if let Some(diag) = parse_tsc_header_line(line, workspace_root, shadow_root) {
            out.push(diag);
        }
    }
    out
}

fn parse_tsc_header_line(
    line: &str,
    workspace_root: &Path,
    shadow_root: Option<&Path>,
) -> Option<DiagnosticSummary> {
    if let Some((loc_part, msg_part)) = line.split_once("): ")
        && let Some((file_part, coords_part)) = loc_part.rsplit_once('(')
        && let Some((line_str, col_str)) = coords_part.split_once(',')
        && let (Ok(line_num), Ok(col_num)) = (
            line_str.trim().parse::<u32>(),
            col_str.trim().parse::<u32>(),
        )
    {
        let (level, code, msg) = parse_tsc_severity_code_msg(msg_part.trim())?;
        let file = normalize_js_diag_path(workspace_root, shadow_root, file_part);
        return Some(DiagnosticSummary {
            level,
            code,
            primary_span: Some(DiagnosticSpan {
                file,
                line_start: line_num,
                col_start: col_num,
                line_end: line_num,
                col_end: col_num,
                label: None,
            }),
            primary_message: msg,
            fix_applicability: None,
            suggested_replacement: None,
            secondary_count: 0,
            duplicate_count: 1,
            unit: None,
            test_diff: None,
        });
    }

    let trimmed = line.trim_start();
    if trimmed.starts_with("error TS") || trimmed.starts_with("warning TS") {
        let (level, code, msg) = parse_tsc_severity_code_msg(trimmed)?;
        return Some(DiagnosticSummary {
            level,
            code,
            primary_span: None,
            primary_message: msg,
            fix_applicability: None,
            suggested_replacement: None,
            secondary_count: 0,
            duplicate_count: 1,
            unit: None,
            test_diff: None,
        });
    }
    None
}

fn tsc_level_rest(text: &str) -> Option<(DiagnosticLevel, &str)> {
    if let Some(rest) = text.strip_prefix("error") {
        return Some((DiagnosticLevel::Error, rest.trim_start()));
    }
    if let Some(rest) = text.strip_prefix("warning") {
        return Some((DiagnosticLevel::Warning, rest.trim_start()));
    }
    None
}

fn parse_tsc_severity_code_msg(text: &str) -> Option<(DiagnosticLevel, Option<String>, String)> {
    let (level, rest) = tsc_level_rest(text)?;
    if let Some((code_part, msg_part)) = rest.split_once(':') {
        let code_trim = code_part.trim();
        let code = if code_trim.is_empty() {
            None
        } else {
            Some(code_trim.to_string())
        };
        Some((level, code, msg_part.trim().to_string()))
    } else {
        Some((level, None, rest.to_string()))
    }
}

/// Coordinate system of a parsed linter fix edit before file-byte validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RawEditRange {
    /// Zero-based UTF-8 byte offsets `[byte_start, byte_end)` into the file.
    ByteSpan { byte_start: usize, byte_end: usize },
    /// One-based `(row, col)` Unicode scalar offsets `[start, end)` as emitted by
    /// `ruff`. A missing tool coordinate is carried as `0`, which never resolves,
    /// so the consumer counts it as an invalid span instead of dropping it.
    OneBasedChar {
        row_start: u32,
        col_start: u32,
        row_end: u32,
        col_end: u32,
    },
}

/// One unvalidated replacement targeting a worktree-relative file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawFixEdit {
    pub file: String,
    pub range: RawEditRange,
    pub replacement: String,
}

/// One safe linter fix; its edits apply together or not at all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawFixCandidate {
    pub code: Option<String>,
    pub message: String,
    pub edits: Vec<RawFixEdit>,
}

/// Lint diagnostics plus safe fix candidates parsed from one tool run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedLintOutput {
    pub diagnostics: Vec<DiagnosticSummary>,
    pub fix_candidates: Vec<RawFixCandidate>,
    /// Diagnostics that advertise a fix (Biome `fixable` tag, or a fix object
    /// without usable inline spans) but carry no extractable edits. These can
    /// only be recovered by a read-only-worktree tool-write staging pass.
    pub fixable_without_edits: usize,
}

/// Parse JSON output from `oxlint`, `biome`, or `eslint` into [`DiagnosticSummary`] items.
pub fn parse_js_lint_json(
    tool: JsLintTool,
    stdout: &str,
    workspace_root: &Path,
) -> Result<Vec<DiagnosticSummary>> {
    parse_js_lint_json_with_fixes(tool, stdout, workspace_root, None).map(|out| out.diagnostics)
}

/// Parse `oxlint --format json`, `biome lint --reporter json`, or `eslint` JSON
/// into diagnostics plus safe inline fix candidates. Paths under `shadow_root`
/// (the linter cwd) or `workspace_root` normalize to worktree-relative POSIX
/// paths. `eslint` never yields candidates.
pub fn parse_js_lint_json_with_fixes(
    tool: JsLintTool,
    stdout: &str,
    workspace_root: &Path,
    shadow_root: Option<&Path>,
) -> Result<ParsedLintOutput> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(ParsedLintOutput::default());
    }
    let val: Value = serde_json::from_str(trimmed).map_err(|e| {
        Error::operational("js.diag_parse", format!("invalid lint JSON output: {e}"))
    })?;
    let roots = (workspace_root, shadow_root);
    Ok(match tool {
        JsLintTool::Oxlint => parse_oxlint_value(&val, roots),
        JsLintTool::Biome => parse_biome_value(&val, roots),
        JsLintTool::Eslint => ParsedLintOutput {
            diagnostics: parse_eslint_value(&val, roots),
            ..ParsedLintOutput::default()
        },
    })
}

/// Outcome of inspecting one diagnostic's fix payload.
enum LintFix {
    Absent,
    /// A fix exists but its applicability is not safe; carries the tool label.
    Gated(String),
    NoEdits,
    Candidates(Vec<RawFixCandidate>),
}

impl LintFix {
    fn record(self, diag: &mut DiagnosticSummary, out: &mut ParsedLintOutput) {
        match self {
            Self::Absent => {}
            Self::Gated(applicability) => diag.fix_applicability = Some(applicability),
            Self::NoEdits => out.fixable_without_edits += 1,
            Self::Candidates(candidates) => {
                diag.fix_applicability = Some("machine_applicable".to_string());
                out.fix_candidates.extend(candidates);
            }
        }
    }
}

fn json_replacement<'a>(obj: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|key| obj.get(*key).and_then(Value::as_str))
}

fn json_usize(value: Option<&Value>) -> Option<usize> {
    usize::try_from(value?.as_u64()?).ok()
}

fn oxlint_fix(
    obj: &serde_json::Map<String, Value>,
    file: &str,
    code: Option<&String>,
    message: &str,
) -> LintFix {
    let fixes: Vec<&serde_json::Map<String, Value>> = match (obj.get("fix"), obj.get("fixes")) {
        (Some(Value::Object(fix)), _) => vec![fix],
        (_, Some(Value::Array(list))) => list.iter().filter_map(Value::as_object).collect(),
        _ => return LintFix::Absent,
    };
    if fixes.is_empty() {
        return LintFix::Absent;
    }
    if file.is_empty() {
        return LintFix::NoEdits;
    }
    let mut candidates = Vec::with_capacity(fixes.len());
    for fix in fixes {
        if let Some(applicability) = fix.get("applicability").and_then(Value::as_str)
            && !matches!(applicability, "safe" | "machine_applicable" | "always")
        {
            return LintFix::Gated(applicability.to_string());
        }
        let parts: Vec<&serde_json::Map<String, Value>> =
            match fix.get("edits").and_then(Value::as_array) {
                Some(list) => list.iter().filter_map(Value::as_object).collect(),
                None => vec![fix],
            };
        let mut edits = Vec::with_capacity(parts.len());
        for part in parts {
            let Some(span) = part.get("span").and_then(Value::as_object) else {
                return LintFix::NoEdits;
            };
            let (Some(byte_start), Some(length), Some(replacement)) = (
                json_usize(span.get("offset")),
                json_usize(span.get("length")).or(Some(0)),
                json_replacement(part, &["content", "replacement"]),
            ) else {
                return LintFix::NoEdits;
            };
            let Some(byte_end) = byte_start.checked_add(length) else {
                return LintFix::NoEdits;
            };
            edits.push(RawFixEdit {
                file: file.to_string(),
                range: RawEditRange::ByteSpan {
                    byte_start,
                    byte_end,
                },
                replacement: replacement.to_string(),
            });
        }
        if edits.is_empty() {
            return LintFix::NoEdits;
        }
        candidates.push(RawFixCandidate {
            code: code.cloned(),
            message: json_str(fix, &["message"]).unwrap_or(message).to_string(),
            edits,
        });
    }
    LintFix::Candidates(candidates)
}

fn biome_fix(
    obj: &serde_json::Map<String, Value>,
    file: &str,
    code: Option<&String>,
    message: &str,
) -> LintFix {
    let tagged_fixable = match obj.get("tags") {
        Some(Value::Array(tags)) => tags.iter().any(|t| t.as_str() == Some("fixable")),
        Some(Value::Object(tags)) => tags.get("fixable").and_then(Value::as_bool) == Some(true),
        _ => false,
    };
    let Some(fix) = obj.get("fix").and_then(Value::as_object) else {
        return if tagged_fixable {
            LintFix::NoEdits
        } else {
            LintFix::Absent
        };
    };
    match fix.get("applicability").and_then(Value::as_str) {
        Some("safe" | "always" | "machine_applicable") => {}
        Some(other) if !other.is_empty() => return LintFix::Gated(other.to_string()),
        _ => return LintFix::NoEdits,
    }
    let Some(parts) = fix.get("edits").and_then(Value::as_array) else {
        return LintFix::NoEdits;
    };
    if parts.is_empty() || file.is_empty() {
        return LintFix::NoEdits;
    }
    let mut edits = Vec::with_capacity(parts.len());
    for part in parts {
        let Some(part) = part.as_object() else {
            return LintFix::NoEdits;
        };
        let span = part.get("span").and_then(Value::as_array);
        let (Some(byte_start), Some(byte_end), Some(replacement)) = (
            json_usize(span.and_then(|s| s.first())),
            json_usize(span.and_then(|s| s.get(1))),
            json_replacement(part, &["content", "replacement"]),
        ) else {
            return LintFix::NoEdits;
        };
        edits.push(RawFixEdit {
            file: file.to_string(),
            range: RawEditRange::ByteSpan {
                byte_start,
                byte_end,
            },
            replacement: replacement.to_string(),
        });
    }
    LintFix::Candidates(vec![RawFixCandidate {
        code: code.cloned(),
        message: json_str(fix, &["message"]).unwrap_or(message).to_string(),
        edits,
    }])
}

fn parse_oxlint_value(val: &Value, roots: (&Path, Option<&Path>)) -> ParsedLintOutput {
    let (workspace_root, shadow_root) = roots;
    let mut out = ParsedLintOutput::default();
    let arr = if let Some(items) = val.get("diagnostics").and_then(Value::as_array) {
        items
    } else if let Some(items) = val.as_array() {
        items
    } else {
        return out;
    };
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let message = obj
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if message.is_empty() {
            continue;
        }
        let level = match obj.get("severity").and_then(Value::as_str) {
            Some("warning" | "advice" | "info") => DiagnosticLevel::Warning,
            _ => DiagnosticLevel::Error,
        };
        let code = obj
            .get("code")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let raw_file = obj.get("filename").and_then(Value::as_str).unwrap_or("");
        let first_label = obj
            .get("labels")
            .and_then(Value::as_array)
            .and_then(|l| l.first())
            .and_then(Value::as_object);
        let span_obj = first_label
            .and_then(|l| l.get("span"))
            .and_then(Value::as_object)
            .or_else(|| obj.get("span").and_then(Value::as_object));
        let line_start = span_obj
            .and_then(|s| s.get("line"))
            .and_then(Value::as_u64)
            .map_or(1, |v| v as u32);
        let col_start = span_obj
            .and_then(|s| s.get("column"))
            .and_then(Value::as_u64)
            .map_or(1, |v| v as u32);
        let file = if raw_file.is_empty() {
            String::new()
        } else {
            normalize_js_diag_path(workspace_root, shadow_root, raw_file)
        };
        let fix = oxlint_fix(obj, &file, code.as_ref(), &message);
        let primary_span = (!file.is_empty()).then(|| DiagnosticSpan {
            file,
            line_start,
            col_start,
            line_end: line_start,
            col_end: col_start,
            label: first_label
                .and_then(|l| l.get("message"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
        });
        let mut diag = DiagnosticSummary {
            level,
            code,
            primary_span,
            primary_message: message,
            fix_applicability: None,
            suggested_replacement: None,
            secondary_count: 0,
            duplicate_count: 1,
            unit: None,
            test_diff: None,
        };
        fix.record(&mut diag, &mut out);
        out.diagnostics.push(diag);
    }
    out
}

fn parse_biome_value(val: &Value, roots: (&Path, Option<&Path>)) -> ParsedLintOutput {
    let (workspace_root, shadow_root) = roots;
    let mut out = ParsedLintOutput::default();
    let arr = if let Some(items) = val.get("diagnostics").and_then(Value::as_array) {
        items
    } else if let Some(items) = val.as_array() {
        items
    } else {
        return out;
    };
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let level = match obj.get("severity").and_then(Value::as_str) {
            Some("error" | "fatal") => DiagnosticLevel::Error,
            _ => DiagnosticLevel::Warning,
        };
        let code = obj
            .get("category")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let message = extract_biome_message(obj);
        if message.is_empty() {
            continue;
        }
        let loc = obj.get("location").and_then(Value::as_object);
        let raw_file = loc
            .and_then(|l| {
                l.get("path")
                    .and_then(|p| p.get("file").and_then(Value::as_str).or_else(|| p.as_str()))
            })
            .unwrap_or("");
        let (line_start, col_start, line_end, col_end) = loc
            .and_then(|l| {
                let span = l.get("span").and_then(Value::as_array)?;
                let start = span.first().and_then(Value::as_u64)? as usize;
                let end = span.get(1).and_then(Value::as_u64).unwrap_or(start as u64) as usize;
                let src = l.get("sourceCode").and_then(Value::as_str).unwrap_or("");
                let (ls, cs) = byte_offset_to_line_col(src, start);
                let (le, ce) = byte_offset_to_line_col(src, end);
                Some((ls, cs, le, ce))
            })
            .unwrap_or((1, 1, 1, 1));
        let file = if raw_file.is_empty() {
            String::new()
        } else {
            normalize_js_diag_path(workspace_root, shadow_root, raw_file)
        };
        let fix = biome_fix(obj, &file, code.as_ref(), &message);
        let primary_span = (!file.is_empty()).then_some(DiagnosticSpan {
            file,
            line_start,
            col_start,
            line_end,
            col_end,
            label: None,
        });
        let mut diag = DiagnosticSummary {
            level,
            code,
            primary_span,
            primary_message: message,
            fix_applicability: None,
            suggested_replacement: None,
            secondary_count: 0,
            duplicate_count: 1,
            unit: None,
            test_diff: None,
        };
        fix.record(&mut diag, &mut out);
        out.diagnostics.push(diag);
    }
    out
}

fn extract_biome_message(obj: &serde_json::Map<String, Value>) -> String {
    if let Some(desc) = obj.get("description").and_then(Value::as_str)
        && !desc.is_empty()
    {
        return desc.to_string();
    }
    match obj.get("message") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(nodes)) => {
            let mut buf = String::new();
            for node in nodes {
                if let Some(c) = node.get("content").and_then(Value::as_str) {
                    buf.push_str(c);
                }
            }
            buf
        }
        _ => String::new(),
    }
}

fn byte_offset_to_line_col(src: &str, offset: usize) -> (u32, u32) {
    if src.is_empty() {
        return (1, 1);
    }
    let clamped = offset.min(src.len());
    let mut line = 1u32;
    let mut col = 1u32;
    for &b in &src.as_bytes()[..clamped] {
        if b == b'\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    (line, col)
}

fn parse_eslint_value(val: &Value, roots: (&Path, Option<&Path>)) -> Vec<DiagnosticSummary> {
    let (workspace_root, shadow_root) = roots;
    let Some(files) = val.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for file_entry in files {
        let Some(file_obj) = file_entry.as_object() else {
            continue;
        };
        let raw_file = file_obj
            .get("filePath")
            .and_then(Value::as_str)
            .unwrap_or("");
        let norm_file = normalize_js_diag_path(workspace_root, shadow_root, raw_file);
        let Some(messages) = file_obj.get("messages").and_then(Value::as_array) else {
            continue;
        };
        for msg_val in messages {
            let Some(msg_obj) = msg_val.as_object() else {
                continue;
            };
            let sev = msg_obj.get("severity").and_then(Value::as_u64).unwrap_or(0);
            if sev == 0 {
                continue;
            }
            let level = if sev >= 2 {
                DiagnosticLevel::Error
            } else {
                DiagnosticLevel::Warning
            };
            let message = msg_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if message.is_empty() {
                continue;
            }
            let code = msg_obj
                .get("ruleId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let line_start = msg_obj
                .get("line")
                .and_then(Value::as_u64)
                .map_or(1, |v| v as u32);
            let col_start = msg_obj
                .get("column")
                .and_then(Value::as_u64)
                .map_or(1, |v| v as u32);
            let line_end = msg_obj
                .get("endLine")
                .and_then(Value::as_u64)
                .map_or(line_start, |v| v as u32);
            let col_end = msg_obj
                .get("endColumn")
                .and_then(Value::as_u64)
                .map_or(col_start, |v| v as u32);
            let primary_span = if norm_file.is_empty() {
                None
            } else {
                Some(DiagnosticSpan {
                    file: norm_file.clone(),
                    line_start,
                    col_start,
                    line_end,
                    col_end,
                    label: None,
                })
            };
            out.push(DiagnosticSummary {
                level,
                code,
                primary_span,
                primary_message: message,
                fix_applicability: None,
                suggested_replacement: None,
                secondary_count: 0,
                duplicate_count: 1,
                unit: None,
                test_diff: None,
            });
        }
    }
    out
}

/// Extract structured [`TestFailureDiff`] entries from `node --test`, `vitest`,
/// `bun test`, or `deno test` output.
pub fn parse_js_test_failures(
    runner: JsTestRunner,
    stdout: &str,
    stderr: &str,
) -> Vec<TestFailureDiff> {
    let out_clean = strip_ansi_escapes(stdout);
    let err_clean = strip_ansi_escapes(stderr);
    match runner {
        JsTestRunner::Node => parse_node_tap_failures(&out_clean, &err_clean),
        JsTestRunner::Vitest => parse_vitest_json_failures(&out_clean, &err_clean),
        JsTestRunner::Bun => parse_bun_test_failures(&out_clean, &err_clean),
        JsTestRunner::Deno => parse_deno_test_failures(&out_clean, &err_clean),
    }
}

fn parse_node_tap_failures(stdout: &str, stderr: &str) -> Vec<TestFailureDiff> {
    let source = if stdout.contains("not ok ") {
        stdout
    } else if stderr.contains("not ok ") {
        stderr
    } else {
        return Vec::new();
    };
    let mut diffs = Vec::new();
    let lines: Vec<&str> = source.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim_start();
        if let Some(rest) = trimmed.strip_prefix("not ok ") {
            let test_name = parse_tap_test_name(rest);
            let mut location: Option<String> = None;
            let mut actual: Option<String> = None;
            let mut expected: Option<String> = None;
            let mut error_lines: Vec<String> = Vec::new();
            let mut failure_type: Option<String> = None;

            let mut j = i + 1;
            while j < lines.len() && lines[j].trim().is_empty() {
                j += 1;
            }
            if j < lines.len() && lines[j].trim() == "---" {
                j += 1;
                let mut in_error_block = false;
                let mut error_indent = 0usize;
                while j < lines.len() {
                    let raw = lines[j].trim_end_matches('\r');
                    let t = raw.trim();
                    if t == "..." {
                        j += 1;
                        break;
                    }
                    if in_error_block {
                        let indent = raw.len() - raw.trim_start().len();
                        if !t.is_empty() && indent < error_indent {
                            in_error_block = false;
                        } else {
                            if !t.is_empty() {
                                error_lines.push(t.to_string());
                            }
                            j += 1;
                            continue;
                        }
                    }
                    if let Some(val) = t.strip_prefix("location:") {
                        location = Some(unquote_yaml_scalar(val));
                    } else if let Some(val) = t.strip_prefix("actual:") {
                        let v = unquote_yaml_scalar(val);
                        if !v.is_empty() {
                            actual = Some(truncate_utf8_bytes(&v, MAX_DIFF_SIDE_BYTES));
                        }
                    } else if let Some(val) = t.strip_prefix("expected:") {
                        let v = unquote_yaml_scalar(val);
                        if !v.is_empty() {
                            expected = Some(truncate_utf8_bytes(&v, MAX_DIFF_SIDE_BYTES));
                        }
                    } else if let Some(val) = t.strip_prefix("failureType:") {
                        failure_type = Some(unquote_yaml_scalar(val));
                    } else if let Some(val) = t.strip_prefix("error:") {
                        let v = val.trim();
                        if v == "|-" || v == "|" || v == ">-" || v == ">" {
                            in_error_block = true;
                            error_indent = (raw.len() - raw.trim_start().len()) + 2;
                        } else if !v.is_empty() {
                            error_lines.push(unquote_yaml_scalar(v));
                        }
                    }
                    j += 1;
                }
            }
            let message = if !error_lines.is_empty() {
                truncate_utf8_bytes(&error_lines.join("\n"), MAX_PRIMARY_MESSAGE_BYTES)
            } else if let Some(ft) = failure_type {
                truncate_utf8_bytes(&ft, MAX_PRIMARY_MESSAGE_BYTES)
            } else {
                "test failed".to_string()
            };
            diffs.push(TestFailureDiff {
                suite: "node".to_string(),
                test: test_name,
                panic_location: location,
                message,
                left: actual,
                right: expected,
            });
            i = j;
            continue;
        }
        i += 1;
    }
    diffs
}

fn parse_tap_test_name(after_not_ok: &str) -> String {
    let mut s = after_not_ok.trim();
    if let Some((num, rest)) = s.split_once(char::is_whitespace)
        && num.bytes().all(|b| b.is_ascii_digit())
    {
        s = rest.trim_start();
    }
    if let Some(rest) = s.strip_prefix("- ") {
        s = rest.trim_start();
    }
    if let Some((head, _)) = s.split_once(" # ") {
        s = head.trim_end();
    }
    if s.is_empty() {
        "unknown".to_string()
    } else {
        s.to_string()
    }
}

fn unquote_yaml_scalar(val: &str) -> String {
    let t = val.trim();
    if t.len() >= 2
        && ((t.starts_with('\'') && t.ends_with('\'')) || (t.starts_with('"') && t.ends_with('"')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_vitest_json_failures(stdout: &str, stderr: &str) -> Vec<TestFailureDiff> {
    let raw = if let Some(val) = parse_json_payload(stdout) {
        Some(val)
    } else {
        parse_json_payload(stderr)
    };
    let Some(val) = raw else {
        return Vec::new();
    };
    let Some(suites) = val.get("testResults").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut diffs = Vec::new();
    for suite in suites {
        let suite_name = suite
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("vitest")
            .to_string();
        let Some(assertions) = suite.get("assertionResults").and_then(Value::as_array) else {
            continue;
        };
        for assertion in assertions {
            let status = assertion
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("");
            if status != "failed" {
                continue;
            }
            let test_name = assertion
                .get("fullName")
                .or_else(|| assertion.get("title"))
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            let loc = assertion
                .get("location")
                .and_then(Value::as_object)
                .and_then(|l| {
                    let line = l.get("line").and_then(Value::as_u64)?;
                    let col = l.get("column").and_then(Value::as_u64).unwrap_or(1);
                    Some(format!("{suite_name}:{line}:{col}"))
                });
            let msgs: Vec<String> = assertion
                .get("failureMessages")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let joined = msgs.join("\n");
            let (left, right) = extract_expected_received(&joined);
            let message = if joined.trim().is_empty() {
                "test failed".to_string()
            } else {
                truncate_utf8_bytes(joined.trim(), MAX_PRIMARY_MESSAGE_BYTES)
            };
            diffs.push(TestFailureDiff {
                suite: suite_name.clone(),
                test: test_name,
                panic_location: loc,
                message,
                left,
                right,
            });
        }
    }
    diffs
}

fn parse_json_payload(text: &str) -> Option<Value> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        return Some(val);
    }
    let start = trimmed.find('{')?;
    let end = trimmed.rfind('}')?;
    (end > start)
        .then(|| serde_json::from_str::<Value>(&trimmed[start..=end]).ok())
        .flatten()
}

fn parse_bun_test_failures(stdout: &str, stderr: &str) -> Vec<TestFailureDiff> {
    let combined = if stderr.contains("(fail) ") {
        stderr
    } else if stdout.contains("(fail) ") {
        stdout
    } else {
        return Vec::new();
    };
    let mut diffs = Vec::new();
    let lines: Vec<&str> = combined.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if let Some(rest) = trimmed.strip_prefix("(fail) ") {
            let test_name = rest
                .rsplit_once(" [")
                .map_or(rest, |(head, _)| head)
                .trim()
                .to_string();
            let mut msg_lines = Vec::new();
            let mut expected = None;
            let mut received = None;
            let mut location = None;
            let mut j = i + 1;
            while j < lines.len() {
                let t = lines[j].trim();
                if t.starts_with("(fail) ") || t.starts_with("(pass) ") || t.starts_with("Ran ") {
                    break;
                }
                if let Some(val) = t.strip_prefix("Expected:") {
                    expected = Some(truncate_utf8_bytes(val.trim(), MAX_DIFF_SIDE_BYTES));
                } else if let Some(val) = t.strip_prefix("Received:") {
                    received = Some(truncate_utf8_bytes(val.trim(), MAX_DIFF_SIDE_BYTES));
                } else if let Some(val) = t.strip_prefix("at ")
                    && location.is_none()
                    && val.contains(':')
                {
                    location = Some(val.trim().to_string());
                } else if !t.is_empty() {
                    msg_lines.push(t.to_string());
                }
                j += 1;
            }
            let message = if msg_lines.is_empty() {
                "test failed".to_string()
            } else {
                truncate_utf8_bytes(&msg_lines.join("\n"), MAX_PRIMARY_MESSAGE_BYTES)
            };
            diffs.push(TestFailureDiff {
                suite: "bun".to_string(),
                test: test_name,
                panic_location: location,
                message,
                left: received,
                right: expected,
            });
            i = j;
            continue;
        }
        i += 1;
    }
    diffs
}

fn parse_deno_test_failures(stdout: &str, stderr: &str) -> Vec<TestFailureDiff> {
    let combined = if stdout.contains(" => ") {
        stdout
    } else if stderr.contains(" => ") {
        stderr
    } else {
        return Vec::new();
    };
    let mut diffs = Vec::new();
    let lines: Vec<&str> = combined.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if let Some((name, loc)) = trimmed.split_once(" => ")
            && !name.is_empty()
            && loc.contains(':')
            && !trimmed.starts_with("at ")
        {
            let mut msg_lines = Vec::new();
            let mut j = i + 1;
            while j < lines.len() {
                let t = lines[j].trim();
                if t == "FAILURES" || (t.contains(" => ") && !t.starts_with("at ")) {
                    break;
                }
                if !t.is_empty() {
                    msg_lines.push(t.to_string());
                }
                j += 1;
            }
            let joined = msg_lines.join("\n");
            let (left, right) = extract_expected_received(&joined);
            let message = if joined.is_empty() {
                "test failed".to_string()
            } else {
                truncate_utf8_bytes(&joined, MAX_PRIMARY_MESSAGE_BYTES)
            };
            diffs.push(TestFailureDiff {
                suite: "deno".to_string(),
                test: name.trim().to_string(),
                panic_location: Some(loc.trim().to_string()),
                message,
                left,
                right,
            });
            i = j;
            continue;
        }
        i += 1;
    }
    diffs
}

/// Parse `ruff --output-format json` into summaries for [`compress_diagnostics`].
///
/// A `safe` fix is reported as `machine_applicable`.
pub fn parse_ruff_json(stdout: &str, workspace_root: &Path) -> Result<Vec<DiagnosticSummary>> {
    parse_ruff_json_with_fixes(stdout, workspace_root).map(|out| out.diagnostics)
}

/// Parse `ruff check --output-format json` into diagnostics plus one
/// [`RawFixCandidate`] per `safe` fix. Edits keep Ruff's one-based
/// `(row, column)` codepoint coordinates verbatim (including the EOF position
/// `(last_row + 1, 1)`); byte conversion and validation belong to the consumer.
/// `unsafe` and `display` fixes never become candidates.
pub fn parse_ruff_json_with_fixes(stdout: &str, workspace_root: &Path) -> Result<ParsedLintOutput> {
    let mut out = ParsedLintOutput::default();
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(out);
    }
    let val: Value = serde_json::from_str(trimmed).map_err(|err| {
        Error::operational("py.diag_parse", format!("invalid ruff JSON output: {err}"))
    })?;
    let items = if let Some(list) = val.as_array() {
        list
    } else if let Some(list) = val.get("diagnostics").and_then(Value::as_array) {
        list
    } else {
        return Ok(out);
    };
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let message = obj
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if message.is_empty() {
            continue;
        }
        let level = match obj.get("severity").and_then(Value::as_str) {
            Some("warning" | "info" | "information" | "hint") => DiagnosticLevel::Warning,
            _ => DiagnosticLevel::Error,
        };
        let code = obj
            .get("code")
            .and_then(Value::as_str)
            .filter(|code| !code.is_empty())
            .map(str::to_string);
        let raw_file = obj
            .get("filename")
            .or_else(|| obj.get("file"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let (line_start, col_start) = json_row_col(obj, "location").unwrap_or((1, 1));
        let (line_end, col_end) =
            json_row_col(obj, "end_location").unwrap_or((line_start, col_start));
        let file = if raw_file.is_empty() {
            String::new()
        } else {
            normalize_js_diag_path(workspace_root, None, raw_file)
        };
        if let Some(candidate) = ruff_candidate(obj, &file, code.as_ref(), &message) {
            out.fix_candidates.push(candidate);
        }
        let primary_span = (!file.is_empty()).then_some(DiagnosticSpan {
            file,
            line_start,
            col_start,
            line_end,
            col_end,
            label: None,
        });
        let (fix_applicability, suggested_replacement) = ruff_fix(obj);
        out.diagnostics.push(DiagnosticSummary {
            level,
            code,
            primary_span,
            primary_message: message,
            fix_applicability,
            suggested_replacement,
            secondary_count: 0,
            duplicate_count: 1,
            unit: None,
            test_diff: None,
        });
    }
    Ok(out)
}

fn ruff_candidate(
    obj: &serde_json::Map<String, Value>,
    file: &str,
    code: Option<&String>,
    message: &str,
) -> Option<RawFixCandidate> {
    let fix = obj.get("fix")?.as_object()?;
    if !matches!(
        fix.get("applicability").and_then(Value::as_str),
        Some("safe" | "machine_applicable")
    ) || file.is_empty()
    {
        return None;
    }
    let edits: Vec<RawFixEdit> = fix
        .get("edits")?
        .as_array()?
        .iter()
        .filter_map(Value::as_object)
        .map(|edit| {
            let (row_start, col_start) = json_row_col(edit, "location").unwrap_or((0, 0));
            let (row_end, col_end) = json_row_col(edit, "end_location").unwrap_or((0, 0));
            RawFixEdit {
                file: file.to_string(),
                range: RawEditRange::OneBasedChar {
                    row_start,
                    col_start,
                    row_end,
                    col_end,
                },
                replacement: edit
                    .get("content")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            }
        })
        .collect();
    if edits.is_empty() {
        return None;
    }
    Some(RawFixCandidate {
        code: code.cloned(),
        message: json_str(fix, &["message"]).unwrap_or(message).to_string(),
        edits,
    })
}

fn json_row_col(obj: &serde_json::Map<String, Value>, key: &str) -> Option<(u32, u32)> {
    let loc = obj.get(key)?.as_object()?;
    let row = loc.get("row")?.as_u64()?;
    let col = loc.get("column")?.as_u64()?;
    Some((u32_from_u64(row), u32_from_u64(col)))
}

fn u32_from_u64(value: u64) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

fn ruff_fix(obj: &serde_json::Map<String, Value>) -> (Option<String>, Option<String>) {
    let Some(fix) = obj.get("fix").and_then(Value::as_object) else {
        return (None, None);
    };
    let applicability = match fix.get("applicability").and_then(Value::as_str) {
        Some("safe" | "machine_applicable") => Some("machine_applicable".to_string()),
        Some(other) if !other.is_empty() => Some(other.to_string()),
        _ => None,
    };
    let replacement = fix.get("edits").and_then(Value::as_array).map(|edits| {
        let mut buf = String::new();
        for edit in edits {
            if let Some(content) = edit.get("content").and_then(Value::as_str) {
                buf.push_str(content);
            }
        }
        buf
    });
    (applicability, replacement)
}

/// Parse `pyright --outputjson`. Ranges are converted from 0-based to 1-based.
pub fn parse_pyright_json(stdout: &str, workspace_root: &Path) -> Result<Vec<DiagnosticSummary>> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let val: Value = serde_json::from_str(trimmed).map_err(|err| {
        Error::operational(
            "py.diag_parse",
            format!("invalid pyright JSON output: {err}"),
        )
    })?;
    let Some(items) = val.get("generalDiagnostics").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let message = obj
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if message.is_empty() {
            continue;
        }
        let level = match obj.get("severity").and_then(Value::as_str) {
            Some("warning" | "information" | "info" | "hint") => DiagnosticLevel::Warning,
            _ => DiagnosticLevel::Error,
        };
        let code = obj
            .get("rule")
            .and_then(Value::as_str)
            .filter(|rule| !rule.is_empty())
            .map(str::to_string);
        let raw_file = obj.get("file").and_then(Value::as_str).unwrap_or("");
        let range = obj.get("range").and_then(Value::as_object);
        let (line_start, col_start) = pyright_point(range, "start");
        let (line_end, col_end) = pyright_point(range, "end");
        let primary_span = if raw_file.is_empty() {
            None
        } else {
            Some(DiagnosticSpan {
                file: normalize_js_diag_path(workspace_root, None, raw_file),
                line_start,
                col_start,
                line_end,
                col_end,
                label: None,
            })
        };
        out.push(DiagnosticSummary {
            level,
            code,
            primary_span,
            primary_message: message,
            fix_applicability: None,
            suggested_replacement: None,
            secondary_count: 0,
            duplicate_count: 1,
            unit: None,
            test_diff: None,
        });
    }
    Ok(out)
}

fn pyright_point(range: Option<&serde_json::Map<String, Value>>, key: &str) -> (u32, u32) {
    let Some(point) = range
        .and_then(|span| span.get(key))
        .and_then(Value::as_object)
    else {
        return (1, 1);
    };
    let line = point.get("line").and_then(Value::as_u64).unwrap_or(0);
    let character = point.get("character").and_then(Value::as_u64).unwrap_or(0);
    (
        u32_from_u64(line.saturating_add(1)),
        u32_from_u64(character.saturating_add(1)),
    )
}

/// Parse `mypy` text and `ty` text (concise `path:line:col:` or `error[code]:` plus `-->`).
pub fn parse_mypy_or_ty_text(output: &str, workspace_root: &Path) -> Vec<DiagnosticSummary> {
    let clean = strip_ansi_escapes(output);
    let mut out = Vec::new();
    let mut pending: Option<(DiagnosticLevel, Option<String>, String)> = None;
    for raw in clean.lines() {
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        if let Some(held) = pending.take() {
            if let Some((file, line_no, col)) = parse_ty_arrow(line) {
                out.push(py_text_diag(
                    held.0,
                    held.1,
                    held.2,
                    Some((file, line_no, col)),
                    workspace_root,
                ));
                continue;
            }
            out.push(py_text_diag(held.0, held.1, held.2, None, workspace_root));
        }
        let trimmed = line.trim();
        if trimmed.starts_with("= note:") || trimmed.starts_with("= help:") {
            if let Some(last) = out.last_mut() {
                last.secondary_count = last.secondary_count.saturating_add(1);
            }
            continue;
        }
        if let Some(header) = parse_ty_header(trimmed) {
            pending = Some(header);
            continue;
        }
        if let Some((file, line_no, col, level, code, message)) = parse_ty_concise(trimmed) {
            out.push(py_text_diag(
                level,
                code,
                message,
                Some((file, line_no, col)),
                workspace_root,
            ));
            continue;
        }
        match parse_mypy_line(trimmed, workspace_root) {
            Some(MypyHit::Note) => {
                if let Some(last) = out.last_mut() {
                    last.secondary_count = last.secondary_count.saturating_add(1);
                }
            }
            Some(MypyHit::Diag(diag)) => out.push(*diag),
            None => {}
        }
    }
    if let Some(held) = pending {
        out.push(py_text_diag(held.0, held.1, held.2, None, workspace_root));
    }
    out
}

enum MypyHit {
    Note,
    Diag(Box<DiagnosticSummary>),
}

fn parse_ty_header(line: &str) -> Option<(DiagnosticLevel, Option<String>, String)> {
    let (level, rest) = if let Some(rest) = line.strip_prefix("error") {
        (DiagnosticLevel::Error, rest)
    } else {
        let rest = line.strip_prefix("warning")?;
        (DiagnosticLevel::Warning, rest)
    };
    let rest = rest.trim_start();
    if let Some(rest) = rest.strip_prefix('[') {
        let (code, after) = rest.split_once(']')?;
        if code.is_empty() {
            return None;
        }
        let message = after
            .trim_start()
            .strip_prefix(':')
            .unwrap_or(after)
            .trim()
            .to_string();
        if message.is_empty() {
            return None;
        }
        return Some((level, Some(code.to_string()), message));
    }
    let message = rest.strip_prefix(':')?.trim().to_string();
    if message.is_empty() {
        None
    } else {
        Some((level, None, message))
    }
}

fn parse_ty_arrow(line: &str) -> Option<(String, u32, u32)> {
    let rest = line.trim().strip_prefix("-->")?.trim();
    split_path_line_col(rest)
}

fn parse_ty_concise(
    line: &str,
) -> Option<(String, u32, u32, DiagnosticLevel, Option<String>, String)> {
    let (loc, rest) = if let Some(idx) = line.rfind(": error[") {
        (&line[..idx], &line[idx + 2..])
    } else {
        let idx = line.rfind(": warning[")?;
        (&line[..idx], &line[idx + 2..])
    };
    let (file, line_no, col) = split_path_line_col(loc)?;
    let (level, code, message) = parse_ty_header(rest)?;
    Some((file, line_no, col, level, code, message))
}

fn parse_mypy_line(line: &str, workspace_root: &Path) -> Option<MypyHit> {
    let (loc, rest) = split_mypy_severity(line)?;
    let (kind, message) = mypy_level_message(rest)?;
    let level = match kind {
        MypyKind::Note => return Some(MypyHit::Note),
        MypyKind::Error => DiagnosticLevel::Error,
        MypyKind::Warning => DiagnosticLevel::Warning,
    };
    let (file, line_no, col) = split_path_line_col(loc)?;
    let (message, code) = peel_bracket_code(&message);
    Some(MypyHit::Diag(Box::new(py_text_diag(
        level,
        code,
        message,
        Some((file, line_no, col)),
        workspace_root,
    ))))
}

enum MypyKind {
    Error,
    Warning,
    Note,
}

fn split_mypy_severity(line: &str) -> Option<(&str, &str)> {
    for token in [": error: ", ": warning: ", ": note: "] {
        if let Some(idx) = line.rfind(token) {
            return Some((&line[..idx], &line[idx + 2..]));
        }
    }
    None
}

fn mypy_level_message(rest: &str) -> Option<(MypyKind, String)> {
    let (kind, message) = if let Some(message) = rest.strip_prefix("error:") {
        (MypyKind::Error, message.trim())
    } else if let Some(message) = rest.strip_prefix("warning:") {
        (MypyKind::Warning, message.trim())
    } else if rest.strip_prefix("note:").is_some() {
        return Some((MypyKind::Note, String::new()));
    } else {
        return None;
    };
    if message.is_empty() {
        return None;
    }
    Some((kind, message.to_string()))
}

fn peel_bracket_code(message: &str) -> (String, Option<String>) {
    let Some(start) = message.rfind(" [") else {
        return (message.to_string(), None);
    };
    let Some(code) = message[start + 2..].strip_suffix(']') else {
        return (message.to_string(), None);
    };
    if code.is_empty()
        || !code
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        return (message.to_string(), None);
    }
    (
        message[..start].trim_end().to_string(),
        Some(code.to_string()),
    )
}

fn split_path_line_col(loc: &str) -> Option<(String, u32, u32)> {
    let (head, last) = loc.rsplit_once(':')?;
    if let Some((path, line_text)) = head.rsplit_once(':')
        && let Ok(col) = last.parse::<u32>()
        && let Ok(line_no) = line_text.parse::<u32>()
        && !path.is_empty()
    {
        return Some((path.to_string(), line_no, col.max(1)));
    }
    let line_no = last.parse::<u32>().ok()?;
    if head.is_empty() {
        None
    } else {
        Some((head.to_string(), line_no, 1))
    }
}

fn py_text_diag(
    level: DiagnosticLevel,
    code: Option<String>,
    message: String,
    loc: Option<(String, u32, u32)>,
    workspace_root: &Path,
) -> DiagnosticSummary {
    let primary_span = loc.map(|(file, line_no, col)| DiagnosticSpan {
        file: normalize_js_diag_path(workspace_root, None, &file),
        line_start: line_no,
        col_start: col,
        line_end: line_no,
        col_end: col,
        label: None,
    });
    DiagnosticSummary {
        level,
        code,
        primary_span,
        primary_message: message,
        fix_applicability: None,
        suggested_replacement: None,
        secondary_count: 0,
        duplicate_count: 1,
        unit: None,
        test_diff: None,
    }
}

/// Extract [`TestFailureDiff`] entries from `pytest` or `unittest` output.
pub fn parse_pytest_failures(
    runner: PyTestRunner,
    stdout: &str,
    stderr: &str,
) -> Vec<TestFailureDiff> {
    let out_clean = strip_ansi_escapes(stdout);
    let err_clean = strip_ansi_escapes(stderr);
    let text = if err_clean.trim().is_empty() {
        out_clean
    } else if out_clean.trim().is_empty() {
        err_clean
    } else {
        format!("{out_clean}\n{err_clean}")
    };
    match runner {
        PyTestRunner::Pytest => parse_pytest_text(&text),
        PyTestRunner::Unittest => parse_unittest_text(&text),
    }
}

fn parse_pytest_text(text: &str) -> Vec<TestFailureDiff> {
    let lines: Vec<&str> = text
        .lines()
        .map(|line| line.trim_end_matches('\r'))
        .collect();
    let mut diffs = Vec::new();
    let mut in_summary = false;
    for line in &lines {
        let trimmed = line.trim();
        if trimmed.contains("short test summary info") {
            in_summary = true;
            continue;
        }
        if in_summary && trimmed.starts_with('=') {
            break;
        }
        if in_summary && let Some(diff) = pytest_status_line(trimmed) {
            diffs.push(diff);
        }
    }
    let mut index = 0usize;
    while index < lines.len() {
        let Some(name) = pytest_case_name(lines[index]) else {
            index += 1;
            continue;
        };
        let mut body = Vec::new();
        index += 1;
        while index < lines.len() {
            let trimmed = lines[index].trim();
            if pytest_case_name(lines[index]).is_some()
                || trimmed.contains("short test summary info")
                || (trimmed.starts_with("===") && trimmed.ends_with("==="))
            {
                break;
            }
            body.push(lines[index]);
            index += 1;
        }
        enrich_pytest_section(&mut diffs, &name, &body);
    }
    diffs
}

fn pytest_status_line(line: &str) -> Option<TestFailureDiff> {
    let rest = line
        .strip_prefix("FAILED ")
        .or_else(|| line.strip_prefix("ERROR "))?;
    let (node, message) = rest
        .split_once(" - ")
        .map(|(node, message)| (node.trim(), message.trim()))
        .unwrap_or((rest.trim(), ""));
    let (suite, test) = node.split_once("::")?;
    if suite.is_empty() || test.is_empty() {
        return None;
    }
    Some(TestFailureDiff {
        suite: suite.to_string(),
        test: test.to_string(),
        panic_location: None,
        message: message.to_string(),
        left: None,
        right: None,
    })
}

fn pytest_case_name(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.len() < 8 || !trimmed.starts_with("___") || !trimmed.ends_with("___") {
        return None;
    }
    let name = trimmed.trim_matches('_').trim();
    if name.is_empty() || name.contains(' ') {
        return None;
    }
    Some(name.to_string())
}

fn enrich_pytest_section(diffs: &mut Vec<TestFailureDiff>, name: &str, body: &[&str]) {
    let (message, left, right, location) = pytest_section_parts(body);
    let matches = diffs.iter_mut().find(|diff| {
        diff.test == name
            || diff.test.ends_with(&format!("::{name}"))
            || diff.test.rsplit("::").next() == Some(name)
    });
    if let Some(diff) = matches {
        if diff.message.is_empty() {
            diff.message = message;
        }
        if diff.left.is_none() {
            diff.left = left;
        }
        if diff.right.is_none() {
            diff.right = right;
        }
        if diff.panic_location.is_none() {
            diff.panic_location = location;
        }
        return;
    }
    diffs.push(TestFailureDiff {
        suite: "pytest".to_string(),
        test: name.to_string(),
        panic_location: location,
        message,
        left,
        right,
    });
}

fn pytest_section_parts(body: &[&str]) -> (String, Option<String>, Option<String>, Option<String>) {
    let mut message = String::new();
    let mut left = None;
    let mut right = None;
    let mut location = None;
    for line in body {
        let trimmed = line.trim();
        if let Some(loc) = py_failure_location(trimmed) {
            location = Some(loc);
        }
        let Some(text) = strip_pytest_e(trimmed) else {
            continue;
        };
        if let Some(value) = text.strip_prefix("- ") {
            left = Some(truncate_utf8_bytes(value.trim(), MAX_DIFF_SIDE_BYTES));
        } else if let Some(value) = text.strip_prefix("+ ") {
            right = Some(truncate_utf8_bytes(value.trim(), MAX_DIFF_SIDE_BYTES));
        } else if message.is_empty() && !text.is_empty() {
            message = text;
        }
    }
    (message, left, right, location)
}

fn strip_pytest_e(line: &str) -> Option<String> {
    let rest = line.strip_prefix('E')?;
    if rest.is_empty() {
        return Some(String::new());
    }
    if rest.starts_with(' ') || rest.starts_with('\t') {
        return Some(rest.trim().to_string());
    }
    None
}

fn py_failure_location(line: &str) -> Option<String> {
    let (path_line, tail) = line.rsplit_once(':')?;
    if tail.trim().is_empty() || tail.trim().chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    let (path, line_no) = path_line.rsplit_once(':')?;
    if path.is_empty() || line_no.parse::<u32>().is_err() {
        return None;
    }
    if !path.contains('/') && !path.contains('\\') && !path.ends_with(".py") {
        return None;
    }
    Some(format!("{path}:{line_no}"))
}

fn parse_unittest_text(text: &str) -> Vec<TestFailureDiff> {
    let lines: Vec<&str> = text
        .lines()
        .map(|line| line.trim_end_matches('\r'))
        .collect();
    let mut diffs = Vec::new();
    let mut index = 0usize;
    while index < lines.len() {
        let Some((name, suite, is_error)) = unittest_header(lines[index].trim()) else {
            index += 1;
            continue;
        };
        let mut body = Vec::new();
        index += 1;
        while index < lines.len() {
            let trimmed = lines[index].trim();
            if unittest_header(trimmed).is_some()
                || (trimmed.starts_with("====") && trimmed.ends_with("===="))
            {
                break;
            }
            body.push(lines[index]);
            index += 1;
        }
        diffs.push(unittest_diff(&name, &suite, is_error, &body));
    }
    diffs
}

fn unittest_header(line: &str) -> Option<(String, String, bool)> {
    let (is_error, rest) = if let Some(rest) = line.strip_prefix("FAIL: ") {
        (false, rest)
    } else {
        let rest = line.strip_prefix("ERROR: ")?;
        (true, rest)
    };
    let rest = rest.trim();
    if rest.is_empty() {
        return None;
    }
    if let Some((name, qual)) = rest.split_once(" (") {
        let qual = qual.trim_end_matches(')').trim();
        if name.trim().is_empty() {
            return None;
        }
        return Some((
            name.trim().to_string(),
            if qual.is_empty() {
                "unittest".to_string()
            } else {
                qual.to_string()
            },
            is_error,
        ));
    }
    Some((rest.to_string(), "unittest".to_string(), is_error))
}

fn unittest_diff(name: &str, suite: &str, is_error: bool, body: &[&str]) -> TestFailureDiff {
    let mut location = None;
    let mut message = String::new();
    let mut left = None;
    let mut right = None;
    for line in body {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("File \"")
            && let Some((path, after)) = rest.split_once("\", line ")
        {
            let line_no = after
                .split(|ch: char| !ch.is_ascii_digit())
                .next()
                .unwrap_or("");
            if !path.is_empty() && !line_no.is_empty() {
                location = Some(format!("{path}:{line_no}"));
            }
        }
        if let Some(value) = trimmed.strip_prefix("- ") {
            left = Some(truncate_utf8_bytes(value.trim(), MAX_DIFF_SIDE_BYTES));
            continue;
        }
        if let Some(value) = trimmed.strip_prefix("+ ") {
            right = Some(truncate_utf8_bytes(value.trim(), MAX_DIFF_SIDE_BYTES));
            continue;
        }
        if trimmed.contains("Error")
            || trimmed.contains("Exception")
            || trimmed.starts_with("assert")
        {
            message = trimmed.to_string();
        }
    }
    if message.is_empty() {
        message = if is_error {
            "ERROR".to_string()
        } else {
            "FAIL".to_string()
        };
    }
    TestFailureDiff {
        suite: suite.to_string(),
        test: name.to_string(),
        panic_location: location,
        message,
        left,
        right,
    }
}

fn extract_expected_received(text: &str) -> (Option<String>, Option<String>) {
    let mut received = None;
    let mut expected = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(val) = t.strip_prefix("Expected:") {
            expected = Some(truncate_utf8_bytes(val.trim(), MAX_DIFF_SIDE_BYTES));
        } else if let Some(val) = t.strip_prefix("Received:") {
            received = Some(truncate_utf8_bytes(val.trim(), MAX_DIFF_SIDE_BYTES));
        } else if let Some(val) = t.strip_prefix("- Expected")
            && !val.trim().is_empty()
        {
            expected = Some(truncate_utf8_bytes(val.trim(), MAX_DIFF_SIDE_BYTES));
        } else if let Some(val) = t.strip_prefix("+ Received")
            && !val.trim().is_empty()
        {
            received = Some(truncate_utf8_bytes(val.trim(), MAX_DIFF_SIDE_BYTES));
        }
    }
    (received, expected)
}

/// Parse `go build -json` / `go vet -json` events and classic `file:line:col:` lines.
///
/// Invalid `{` / `[` lines fail closed with `go.diag_parse`. Package headers (`# pkg`)
/// are ignored. A trailing ` (CODE)` becomes [`DiagnosticSummary::code`].
pub fn parse_go_compiler_and_vet_output(
    output: &str,
    workspace_root: &Path,
) -> Result<Vec<DiagnosticSummary>> {
    parse_go_mixed(output, workspace_root, "go build/vet")
}

/// Parse `staticcheck -f json` (JSONL or one document) and `file:line:col:` text.
pub fn parse_staticcheck_json(
    stdout: &str,
    workspace_root: &Path,
) -> Result<Vec<DiagnosticSummary>> {
    parse_go_mixed(stdout, workspace_root, "staticcheck")
}

/// Parse `golangci-lint run --out-format json` (`Issues` or a bare array).
///
/// A present fix is kept on `suggested_replacement`. `applicability = "safe"`
/// is reported as `machine_applicable`.
pub fn parse_golangci_lint_json(
    stdout: &str,
    workspace_root: &Path,
) -> Result<Vec<DiagnosticSummary>> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let value: Value =
        serde_json::from_str(trimmed).map_err(|err| go_diag_error("golangci-lint", err))?;
    let items = golangci_items(&value)?;
    Ok(items
        .iter()
        .filter_map(|item| {
            item.as_object()
                .and_then(|obj| summary_from_go_object(obj, workspace_root))
        })
        .collect())
}

/// Parse `go test -json` events into [`TestFailureDiff`] rows for failed tests.
///
/// `stdout` and `stderr` are both read. Package-level failures (no `Test`) use
/// the test name `(package)`. `build-*` events are ignored here; feed those to
/// [`parse_go_compiler_and_vet_output`].
pub fn parse_go_test_json(stdout: &str, stderr: &str) -> Result<Vec<TestFailureDiff>> {
    let mut events = go_json_events(&strip_ansi_escapes(stdout), "go test")?;
    if !stderr.trim().is_empty() {
        events.extend(go_json_events(&strip_ansi_escapes(stderr), "go test")?);
    }
    let mut buckets = Vec::new();
    for event in &events {
        apply_go_test_event(&mut buckets, event);
    }
    Ok(buckets
        .iter()
        .filter(|bucket| bucket.failed)
        .map(|bucket| go_test_failure(&bucket.package, &bucket.test, &bucket.lines))
        .collect())
}

fn go_diag_error(tool: &str, detail: impl std::fmt::Display) -> Error {
    Error::operational(
        "go.diag_parse",
        format!("invalid {tool} JSON output: {detail}"),
    )
}

fn parse_go_mixed(
    output: &str,
    workspace_root: &Path,
    tool: &str,
) -> Result<Vec<DiagnosticSummary>> {
    let clean = strip_ansi_escapes(output);
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
        return Ok(diagnostics_from_go_value(&value, workspace_root));
    }
    let mut out = Vec::new();
    for raw in clean.lines() {
        let line = raw.trim_end_matches('\r');
        let trimmed_line = line.trim();
        if trimmed_line.is_empty() {
            continue;
        }
        if trimmed_line.starts_with('{') || trimmed_line.starts_with('[') {
            let value: Value =
                serde_json::from_str(trimmed_line).map_err(|err| go_diag_error(tool, err))?;
            out.extend(diagnostics_from_go_value(&value, workspace_root));
            continue;
        }
        if push_go_text_line(&mut out, line, workspace_root, None) {
            continue;
        }
        if (line.starts_with(' ') || line.starts_with('\t'))
            && let Some(prev) = out.last_mut()
        {
            prev.primary_message.push('\n');
            prev.primary_message.push_str(trimmed_line);
        }
    }
    Ok(out)
}

fn diagnostics_from_go_value(value: &Value, workspace_root: &Path) -> Vec<DiagnosticSummary> {
    match value {
        Value::Array(items) => items
            .iter()
            .flat_map(|item| diagnostics_from_go_value(item, workspace_root))
            .collect(),
        Value::Object(obj) => {
            if obj.get("Action").and_then(Value::as_str) == Some("build-output") {
                let unit = obj.get("ImportPath").and_then(Value::as_str);
                let output = obj.get("Output").and_then(Value::as_str).unwrap_or("");
                return parse_go_text_blob(output, workspace_root, unit);
            }
            if obj.get("Action").and_then(Value::as_str) == Some("build-fail") {
                return Vec::new();
            }
            if let Some(list) = obj
                .get("diagnostics")
                .or_else(|| obj.get("Diagnostics"))
                .and_then(Value::as_array)
            {
                return list
                    .iter()
                    .flat_map(|item| diagnostics_from_go_value(item, workspace_root))
                    .collect();
            }
            if let Some(list) = obj
                .get("Issues")
                .or_else(|| obj.get("issues"))
                .and_then(Value::as_array)
            {
                return list
                    .iter()
                    .flat_map(|item| diagnostics_from_go_value(item, workspace_root))
                    .collect();
            }
            summary_from_go_object(obj, workspace_root)
                .into_iter()
                .collect()
        }
        _ => Vec::new(),
    }
}

fn parse_go_text_blob(
    text: &str,
    workspace_root: &Path,
    unit: Option<&str>,
) -> Vec<DiagnosticSummary> {
    let mut out = Vec::new();
    for line in text.lines() {
        let _ = push_go_text_line(&mut out, line.trim_end_matches('\r'), workspace_root, unit);
    }
    out
}

fn push_go_text_line(
    out: &mut Vec<DiagnosticSummary>,
    line: &str,
    workspace_root: &Path,
    unit: Option<&str>,
) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return true;
    }
    let Some(mut diag) = parse_go_text_diagnostic(trimmed, workspace_root) else {
        return false;
    };
    if diag.unit.is_none()
        && let Some(unit) = unit.filter(|unit| !unit.is_empty())
    {
        diag.unit = Some(unit.to_string());
    }
    out.push(diag);
    true
}

fn parse_go_text_diagnostic(line: &str, workspace_root: &Path) -> Option<DiagnosticSummary> {
    let (loc, message) = line.split_once(": ")?;
    let (file, line_no, col) = split_path_line_col(loc)?;
    if !is_go_diag_file(&file) {
        return None;
    }
    let (level, body) = go_text_level(message)?;
    let (peeled, code) = peel_go_paren_code(body);
    if peeled.is_empty() {
        return None;
    }
    let line_no = line_no.max(1);
    let col = col.max(1);
    Some(DiagnosticSummary {
        level,
        code,
        primary_span: Some(DiagnosticSpan {
            file: normalize_js_diag_path(workspace_root, None, &file),
            line_start: line_no,
            col_start: col,
            line_end: line_no,
            col_end: col,
            label: None,
        }),
        primary_message: peeled,
        fix_applicability: None,
        suggested_replacement: None,
        secondary_count: 0,
        duplicate_count: 1,
        unit: None,
        test_diff: None,
    })
}

fn go_text_level(message: &str) -> Option<(DiagnosticLevel, &str)> {
    let trimmed = message.trim();
    if let Some(rest) = trimmed.strip_prefix("warning:") {
        let body = rest.trim();
        if body.is_empty() {
            None
        } else {
            Some((DiagnosticLevel::Warning, body))
        }
    } else if trimmed.is_empty() {
        None
    } else {
        Some((DiagnosticLevel::Error, trimmed))
    }
}

fn is_go_diag_file(file: &str) -> bool {
    matches!(
        Path::new(file).extension().and_then(|ext| ext.to_str()),
        Some("go" | "s" | "S")
    )
}

fn peel_go_paren_code(message: &str) -> (String, Option<String>) {
    let Some(start) = message.rfind(" (") else {
        return (message.to_string(), None);
    };
    let Some(code) = message[start + 2..].strip_suffix(')') else {
        return (message.to_string(), None);
    };
    if code.is_empty()
        || !code
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    {
        return (message.to_string(), None);
    }
    (
        message[..start].trim_end().to_string(),
        Some(code.to_string()),
    )
}

fn summary_from_go_object(
    obj: &serde_json::Map<String, Value>,
    workspace_root: &Path,
) -> Option<DiagnosticSummary> {
    if let Some(action) = obj.get("Action").and_then(Value::as_str)
        && (action.starts_with("build-")
            || matches!(
                action,
                "output" | "fail" | "pass" | "skip" | "run" | "start" | "bench" | "pause" | "cont"
            ))
    {
        return None;
    }
    let raw_message = json_str(obj, &["message", "Message", "Text", "text"])?;
    let (text_level, body) = go_text_level(raw_message)?;
    let (peeled_message, peeled_code) = peel_go_paren_code(body);
    if peeled_message.is_empty() {
        return None;
    }
    let level = match json_str(obj, &["severity", "Severity"]).unwrap_or("") {
        "warning" | "info" | "information" | "hint" | "ignored" => DiagnosticLevel::Warning,
        "" => text_level,
        _ => DiagnosticLevel::Error,
    };
    let code = json_str(obj, &["code", "Code"])
        .map(str::to_string)
        .or(peeled_code)
        .or_else(|| {
            json_str(obj, &["analyzer", "Analyzer", "FromLinter", "fromLinter"]).map(str::to_string)
        });
    let (fix_applicability, suggested_replacement) = go_fix(obj);
    Some(DiagnosticSummary {
        level,
        code,
        primary_span: go_primary_span(obj, workspace_root),
        primary_message: peeled_message,
        fix_applicability,
        suggested_replacement,
        secondary_count: 0,
        duplicate_count: 1,
        unit: go_unit(obj),
        test_diff: None,
    })
}

fn json_str<'a>(obj: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(text) = obj.get(*key).and_then(Value::as_str)
            && !text.is_empty()
        {
            return Some(text);
        }
    }
    None
}

fn json_u32(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<u32> {
    for key in keys {
        if let Some(value) = obj.get(*key).and_then(Value::as_u64) {
            return Some(u32_from_u64(value));
        }
    }
    None
}

fn go_unit(obj: &serde_json::Map<String, Value>) -> Option<String> {
    if let Some(text) = json_str(obj, &["ImportPath", "package", "Package"]) {
        return Some(text.to_string());
    }
    let pkg = obj.get("pkg").or_else(|| obj.get("Pkg"))?;
    if let Some(text) = pkg.as_str() {
        return if text.is_empty() {
            None
        } else {
            Some(text.to_string())
        };
    }
    pkg.as_object()
        .and_then(|pkg| json_str(pkg, &["path", "Path", "id", "ID"]))
        .map(str::to_string)
}

fn go_primary_span(
    obj: &serde_json::Map<String, Value>,
    workspace_root: &Path,
) -> Option<DiagnosticSpan> {
    if let Some(start) = obj
        .get("location")
        .or_else(|| obj.get("Location"))
        .and_then(Value::as_object)
    {
        let end = obj
            .get("end")
            .or_else(|| obj.get("End"))
            .and_then(Value::as_object);
        return span_from_point(start, end, workspace_root);
    }
    if let Some(pos) = obj
        .get("Pos")
        .or_else(|| obj.get("pos"))
        .and_then(Value::as_object)
        && (json_str(pos, &["Filename", "filename", "file", "File"]).is_some()
            || json_u32(pos, &["Line", "line"]).is_some())
    {
        return span_from_point(pos, None, workspace_root);
    }
    if let Some(posn) = json_str(obj, &["posn", "Posn"]) {
        return span_from_posn(posn, workspace_root);
    }
    if let Some(pos) = obj.get("pos").and_then(Value::as_str) {
        return span_from_posn(pos, workspace_root);
    }
    None
}

fn span_from_point(
    start: &serde_json::Map<String, Value>,
    end: Option<&serde_json::Map<String, Value>>,
    workspace_root: &Path,
) -> Option<DiagnosticSpan> {
    let file = json_str(start, &["file", "File", "filename", "Filename"])?;
    let line_start = json_u32(start, &["line", "Line"]).unwrap_or(1).max(1);
    let col_start = json_u32(start, &["column", "Column", "col"])
        .unwrap_or(1)
        .max(1);
    let line_end = end
        .and_then(|end| json_u32(end, &["line", "Line"]))
        .unwrap_or(line_start)
        .max(1);
    let col_end = end
        .and_then(|end| json_u32(end, &["column", "Column", "col"]))
        .unwrap_or(col_start)
        .max(1);
    Some(DiagnosticSpan {
        file: normalize_js_diag_path(workspace_root, None, file),
        line_start,
        col_start,
        line_end,
        col_end,
        label: None,
    })
}

fn span_from_posn(posn: &str, workspace_root: &Path) -> Option<DiagnosticSpan> {
    let (file, line_no, col) = split_path_line_col(posn.trim())?;
    if file.is_empty() {
        return None;
    }
    let line_no = line_no.max(1);
    let col = col.max(1);
    Some(DiagnosticSpan {
        file: normalize_js_diag_path(workspace_root, None, &file),
        line_start: line_no,
        col_start: col,
        line_end: line_no,
        col_end: col,
        label: None,
    })
}

fn go_fix(obj: &serde_json::Map<String, Value>) -> (Option<String>, Option<String>) {
    let Some(replacement) = go_replacement(obj) else {
        return (None, None);
    };
    let applicability = match json_str(obj, &["applicability", "Applicability"]) {
        Some("safe" | "machine_applicable") => Some("machine_applicable".to_string()),
        Some(other) => Some(other.to_string()),
        None => None,
    };
    (applicability, Some(replacement))
}

fn go_replacement(obj: &serde_json::Map<String, Value>) -> Option<String> {
    let mut buf = String::new();
    let mut found = false;
    for key in [
        "SuggestedFixes",
        "suggested_fixes",
        "suggestedFixes",
        "Replacement",
        "replacement",
    ] {
        if let Some(value) = obj.get(key) {
            append_fix_text(&mut buf, &mut found, value);
        }
    }
    found.then_some(buf)
}

fn append_fix_text(buf: &mut String, found: &mut bool, value: &Value) {
    match value {
        Value::String(text) => {
            *found = true;
            buf.push_str(text);
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                if let Some(line) = item.as_str() {
                    if index > 0 && !buf.is_empty() {
                        buf.push('\n');
                    }
                    *found = true;
                    buf.push_str(line);
                } else {
                    append_fix_text(buf, found, item);
                }
            }
        }
        Value::Object(map) => {
            if let Some(text) = json_str(map, &["NewText", "new", "newText", "replacement"]) {
                *found = true;
                buf.push_str(text);
                return;
            }
            for key in [
                "TextEdits",
                "textEdits",
                "edits",
                "Edits",
                "NewLines",
                "newLines",
            ] {
                if let Some(child) = map.get(key) {
                    append_fix_text(buf, found, child);
                }
            }
        }
        _ => {}
    }
}

fn golangci_items(value: &Value) -> Result<Vec<&Value>> {
    if let Some(list) = value.as_array() {
        return Ok(list.iter().collect());
    }
    let Some(obj) = value.as_object() else {
        return Ok(Vec::new());
    };
    for key in ["Issues", "issues", "Diagnostics", "diagnostics"] {
        if let Some(item) = obj.get(key) {
            let Some(list) = item.as_array() else {
                return Err(go_diag_error(
                    "golangci-lint",
                    format!("{key} is not an array"),
                ));
            };
            return Ok(list.iter().collect());
        }
    }
    Ok(Vec::new())
}

fn go_json_events(text: &str, tool: &str) -> Result<Vec<Value>> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
        return Ok(match value {
            Value::Array(items) => items,
            other => vec![other],
        });
    }
    let mut events = Vec::new();
    for raw in text.lines() {
        let line = raw.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        if !line.starts_with('{') && !line.starts_with('[') {
            return Err(go_diag_error(
                tool,
                format!("expected a JSON object, got {line:?}"),
            ));
        }
        events.push(serde_json::from_str(line).map_err(|err| go_diag_error(tool, err))?);
    }
    Ok(events)
}

struct GoTestBucket {
    package: String,
    test: String,
    lines: Vec<String>,
    failed: bool,
}

fn apply_go_test_event(buckets: &mut Vec<GoTestBucket>, event: &Value) {
    let Some(obj) = event.as_object() else {
        return;
    };
    let Some(action) = obj.get("Action").and_then(Value::as_str) else {
        return;
    };
    if action.starts_with("build-")
        || matches!(action, "start" | "run" | "pause" | "cont" | "bench")
    {
        return;
    }
    let package = obj.get("Package").and_then(Value::as_str).unwrap_or("");
    let test = obj.get("Test").and_then(Value::as_str).unwrap_or("");
    match action {
        "pass" | "skip" => {
            buckets.retain(|bucket| bucket.package != package || bucket.test != test);
        }
        "output" => {
            let idx = ensure_go_test_bucket(buckets, package, test);
            if let Some(line) = obj.get("Output").and_then(Value::as_str) {
                buckets[idx].lines.push(line.to_string());
            }
        }
        "fail" => {
            let idx = ensure_go_test_bucket(buckets, package, test);
            buckets[idx].failed = true;
        }
        _ => {}
    }
}

fn ensure_go_test_bucket(buckets: &mut Vec<GoTestBucket>, package: &str, test: &str) -> usize {
    if let Some(idx) = buckets
        .iter()
        .position(|bucket| bucket.package == package && bucket.test == test)
    {
        return idx;
    }
    buckets.push(GoTestBucket {
        package: package.to_string(),
        test: test.to_string(),
        lines: Vec::new(),
        failed: false,
    });
    buckets.len() - 1
}

fn go_test_failure(package: &str, test: &str, lines: &[String]) -> TestFailureDiff {
    let raw = lines.join("");
    let kept: Vec<&str> = raw.lines().filter(|line| go_test_keep_line(line)).collect();
    let joined = kept.join("\n");
    let trimmed = joined.trim();
    let message = if trimmed.is_empty() {
        "test failed".to_string()
    } else {
        truncate_utf8_bytes(trimmed, MAX_PRIMARY_MESSAGE_BYTES)
    };
    let (left, right) = go_failure_sides(&raw);
    TestFailureDiff {
        suite: if package.is_empty() {
            "go".to_string()
        } else {
            package.to_string()
        },
        test: if test.is_empty() {
            "(package)".to_string()
        } else {
            test.to_string()
        },
        panic_location: first_go_location(&raw),
        message,
        left,
        right,
    }
}

fn go_test_keep_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    !(trimmed.starts_with("=== ")
        || trimmed.starts_with("--- ")
        || trimmed.starts_with("PASS")
        || trimmed == "FAIL"
        || trimmed.starts_with("FAIL\t")
        || trimmed.starts_with("FAIL ")
        || trimmed.starts_with("ok\t")
        || trimmed.starts_with("ok ")
        || trimmed.starts_with("?\t")
        || trimmed.starts_with("? "))
}

fn go_failure_sides(text: &str) -> (Option<String>, Option<String>) {
    for line in text.lines() {
        if let Some((left, right)) = go_inline_sides(line) {
            return (Some(left), Some(right));
        }
    }
    let mut got = None;
    let mut want = None;
    for line in text.lines() {
        if let Some(value) = strip_word_label(line, "got")
            .or_else(|| strip_word_label(line, "actual"))
            .or_else(|| strip_word_label(line, "received"))
        {
            got = Some(truncate_utf8_bytes(value, MAX_DIFF_SIDE_BYTES));
        } else if let Some(value) =
            strip_word_label(line, "want").or_else(|| strip_word_label(line, "expected"))
        {
            want = Some(truncate_utf8_bytes(value, MAX_DIFF_SIDE_BYTES));
        }
    }
    if got.is_some() || want.is_some() {
        return (got, want);
    }
    let (received, expected) = extract_expected_received(text);
    if received.is_some() || expected.is_some() {
        return (received, expected);
    }
    let mut left = None;
    let mut right = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(value) = trimmed.strip_prefix("- ") {
            left = Some(truncate_utf8_bytes(value.trim(), MAX_DIFF_SIDE_BYTES));
        } else if let Some(value) = trimmed.strip_prefix("+ ") {
            right = Some(truncate_utf8_bytes(value.trim(), MAX_DIFF_SIDE_BYTES));
        }
    }
    (left, right)
}

fn go_inline_sides(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    let body = trimmed
        .rsplit_once(": ")
        .map_or(trimmed, |(_, message)| message);
    if let Some(pair) = inline_got_want(body) {
        return Some(pair);
    }
    inline_got_want(trimmed)
}

fn inline_got_want(trimmed: &str) -> Option<(String, String)> {
    if let Some(rest) = strip_ci_prefix(trimmed, "got ")
        && let Some((left, right)) =
            split_ci_mid(rest, ", want ").or_else(|| split_ci_mid(rest, " want "))
    {
        return side_pair(left, right);
    }
    if let Some(rest) = strip_ci_prefix(trimmed, "want ")
        && let Some((right, left)) =
            split_ci_mid(rest, ", got ").or_else(|| split_ci_mid(rest, " got "))
    {
        return side_pair(left, right);
    }
    if let Some(rest) = strip_ci_prefix(trimmed, "expected ")
        && let Some((right, left)) =
            split_ci_mid(rest, ", got ").or_else(|| split_ci_mid(rest, " got "))
    {
        return side_pair(left, right);
    }
    None
}

fn side_pair(left: &str, right: &str) -> Option<(String, String)> {
    Some((side_text(left)?, side_text(right)?))
}

fn side_text(text: &str) -> Option<String> {
    let trimmed = text
        .trim()
        .trim_matches(|ch: char| ch == ',' || ch == '"' || ch == '\'');
    let trimmed = trimmed.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(truncate_utf8_bytes(trimmed, MAX_DIFF_SIDE_BYTES))
    }
}

fn strip_ci_prefix<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    if text.len() >= prefix.len() && text[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&text[prefix.len()..])
    } else {
        None
    }
}

fn split_ci_mid<'a>(text: &'a str, mid: &str) -> Option<(&'a str, &'a str)> {
    let lower = text.to_ascii_lowercase();
    let mid_lower = mid.to_ascii_lowercase();
    let idx = lower.find(&mid_lower)?;
    Some((&text[..idx], &text[idx + mid.len()..]))
}

fn strip_word_label<'a>(line: &'a str, word: &str) -> Option<&'a str> {
    let trimmed = line.trim();
    if trimmed.len() < word.len() || !trimmed[..word.len()].eq_ignore_ascii_case(word) {
        return None;
    }
    let rest = trimmed[word.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim();
    if rest.is_empty() { None } else { Some(rest) }
}

fn first_go_location(text: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(idx) = trimmed.find(".go:") else {
            continue;
        };
        let start = match trimmed[..idx].rfind(|ch: char| ch.is_whitespace() || ch == '(') {
            Some(pos) => {
                let Some(ch) = trimmed[pos..].chars().next() else {
                    continue;
                };
                pos + ch.len_utf8()
            }
            None => 0,
        };
        let rest = &trimmed[idx + 4..];
        let mut line_no: u32 = 0;
        let mut saw = false;
        for ch in rest.chars() {
            let Some(digit) = ch.to_digit(10) else {
                break;
            };
            saw = true;
            line_no = line_no.saturating_mul(10).saturating_add(digit);
        }
        if !saw {
            continue;
        }
        let file = &trimmed[start..idx + 3];
        if file.is_empty() || !is_go_diag_file(file) {
            continue;
        }
        return Some(format!("{file}:{line_no}"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span(file: &str, line: u32, label: Option<&str>) -> DiagnosticSpan {
        DiagnosticSpan {
            file: file.to_string(),
            line_start: line,
            col_start: 1,
            line_end: line,
            col_end: 5,
            label: label.map(str::to_string),
        }
    }

    fn diag(
        level: DiagnosticLevel,
        code: Option<&str>,
        file: Option<&str>,
        line: u32,
        msg: &str,
        unit: Option<&str>,
    ) -> DiagnosticSummary {
        DiagnosticSummary {
            level,
            code: code.map(str::to_string),
            primary_span: file.map(|f| span(f, line, None)),
            primary_message: msg.to_string(),
            fix_applicability: None,
            suggested_replacement: None,
            secondary_count: 0,
            duplicate_count: 1,
            unit: unit.map(str::to_string),
            test_diff: None,
        }
    }

    #[test]
    fn truncate_utf8_respects_multibyte_boundaries() {
        let text = "a\u{00e9}\u{2603}\u{1f600}";
        assert_eq!(truncate_utf8_bytes(text, 0), "");
        assert_eq!(truncate_utf8_bytes(text, 1), "a");
        assert_eq!(truncate_utf8_bytes(text, 2), "a");
        assert_eq!(truncate_utf8_bytes(text, 3), "a\u{00e9}");
        assert_eq!(truncate_utf8_bytes(text, 5), "a\u{00e9}");
        assert_eq!(truncate_utf8_bytes(text, 6), "a\u{00e9}\u{2603}");
        assert_eq!(truncate_utf8_bytes(text, 9), "a\u{00e9}\u{2603}");
        assert_eq!(truncate_utf8_bytes(text, 10), text);
        assert_eq!(truncate_utf8_bytes(text, 100), text);
    }

    #[test]
    fn strip_ansi_removes_csi_and_preserves_utf8() {
        let input = "\x1b[1;31merror[E0425]\x1b[0m: \u{2603} missing\x1b[2K\x1b[1G!";
        assert_eq!(strip_ansi_escapes(input), "error[E0425]: \u{2603} missing!");
        assert_eq!(strip_ansi_escapes("plain text"), "plain text");
        assert_eq!(strip_ansi_escapes("dangling\x1b[31"), "dangling");
        assert_eq!(strip_ansi_escapes("esc\x1b]0;title"), "esc\x1b]0;title");
    }

    #[test]
    fn dedup_conservation_and_r5_applicability_pair_upgrade() {
        let mut d1 = diag(
            DiagnosticLevel::Warning,
            Some("unused_imports"),
            Some("src/lib.rs"),
            2,
            "unused import: `std::fmt`\n",
            Some("crate (lib test)"),
        );
        d1.fix_applicability = Some("maybe_incorrect".to_string());
        d1.suggested_replacement = Some("/* maybe */".to_string());
        d1.secondary_count = 1;

        let mut d2 = diag(
            DiagnosticLevel::Warning,
            Some("unused_imports"),
            Some("src/lib.rs"),
            2,
            "unused import: `std::fmt`",
            Some("crate (lib)"),
        );
        d2.fix_applicability = Some("machine_applicable".to_string());
        d2.suggested_replacement = Some("".to_string());
        d2.secondary_count = 3;

        let mut d3 = diag(
            DiagnosticLevel::Warning,
            Some("unused_imports"),
            Some("src/lib.rs"),
            2,
            "unused import: `std::fmt`",
            None,
        );
        d3.fix_applicability = Some("unspecified".to_string());
        d3.suggested_replacement = Some("/* lower rank should not overwrite */".to_string());

        let mut d4 = diag(
            DiagnosticLevel::Error,
            Some("E0425"),
            Some("src/lib.rs"),
            10,
            "cannot find value `x`",
            Some("crate (lib)"),
        );
        d4.duplicate_count = 2;

        let report = compress_diagnostics(vec![d1, d2, d3, d4]);
        assert_eq!(report.total_raw, 5);
        assert_eq!(report.errors, 1);
        assert_eq!(report.warnings, 1);
        assert_eq!(report.deduplicated, 3);
        assert_eq!(
            report.total_raw,
            report.errors + report.warnings + report.deduplicated
        );
        assert_eq!(report.machine_applicable_fixes, 1);
        assert_eq!(report.items.len(), 2);

        assert_eq!(report.items[0].level, DiagnosticLevel::Error);
        assert_eq!(report.items[0].duplicate_count, 2);

        let w = &report.items[1];
        assert_eq!(w.duplicate_count, 3);
        assert_eq!(w.unit.as_deref(), Some("crate (lib test)"));
        assert_eq!(w.fix_applicability.as_deref(), Some("machine_applicable"));
        assert_eq!(w.suggested_replacement.as_deref(), Some(""));
        assert_eq!(w.secondary_count, 3);
    }

    #[test]
    fn r5_upgrades_from_none_to_some_and_never_downgrades() {
        let mut first = diag(
            DiagnosticLevel::Warning,
            Some("dead_code"),
            Some("src/lib.rs"),
            5,
            "function is never used",
            Some("u1"),
        );
        first.fix_applicability = None;
        first.suggested_replacement = Some("stale".to_string());

        let mut second = diag(
            DiagnosticLevel::Warning,
            Some("dead_code"),
            Some("src/lib.rs"),
            5,
            "function is never used",
            Some("u2"),
        );
        second.fix_applicability = Some("has_placeholders".to_string());
        second.suggested_replacement = Some("#[allow(dead_code)]".to_string());

        let mut third = diag(
            DiagnosticLevel::Warning,
            Some("dead_code"),
            Some("src/lib.rs"),
            5,
            "function is never used",
            Some("u3"),
        );
        third.fix_applicability = None;
        third.suggested_replacement = None;

        let report = compress_diagnostics(vec![first, second, third]);
        assert_eq!(report.items.len(), 1);
        assert_eq!(
            report.items[0].fix_applicability.as_deref(),
            Some("has_placeholders")
        );
        assert_eq!(
            report.items[0].suggested_replacement.as_deref(),
            Some("#[allow(dead_code)]")
        );
    }

    #[test]
    fn ranked_sort_per_file_code_cascade_and_global_cap() {
        let mut raw = Vec::new();
        for line in 1..=6 {
            raw.push(diag(
                DiagnosticLevel::Error,
                Some("E0308"),
                Some("src/a.rs"),
                line,
                &format!("mismatched types {line}"),
                None,
            ));
        }
        raw.push(diag(
            DiagnosticLevel::Error,
            Some("E0425"),
            Some("src/a.rs"),
            50,
            "root missing value",
            None,
        ));
        for idx in 0..70 {
            raw.push(diag(
                DiagnosticLevel::Warning,
                Some("W_MISC"),
                Some(&format!("src/f_{idx:02}.rs")),
                1,
                "warn",
                None,
            ));
        }
        let mut no_code_item = diag(
            DiagnosticLevel::Error,
            None,
            Some("src/a.rs"),
            2,
            "syntax error",
            None,
        );
        no_code_item.fix_applicability = Some("machine_applicable".to_string());
        raw.push(no_code_item);

        let report = compress_diagnostics_ranked(raw, &|d| match d.code.as_deref() {
            None => 0,
            Some("E0425") => 0,
            Some("E0308") => 2,
            _ => 3,
        });

        assert_eq!(report.total_raw, 78);
        assert_eq!(report.errors, 8);
        assert_eq!(report.warnings, 70);
        assert_eq!(report.deduplicated, 0);
        assert_eq!(report.items.len(), MAX_DIAGNOSTIC_ITEMS);
        // 3 dropped from E0308 cascade (6 -> 3), leaving 75, then 11 dropped by global cap 64.
        assert_eq!(report.suppressed_cascade, 14);
        assert_eq!(report.machine_applicable_fixes, 1);
        assert_eq!(report.items[0].primary_message, "syntax error");
        assert_eq!(report.items[1].code.as_deref(), Some("E0425"));
        assert_eq!(report.items[2].code.as_deref(), Some("E0308"));
        assert_eq!(report.items[4].code.as_deref(), Some("E0308"));
        assert_eq!(report.items[5].level, DiagnosticLevel::Warning);
    }

    #[test]
    fn normalizes_long_strings_and_newlines() {
        let mut d = diag(
            DiagnosticLevel::Error,
            Some("E0001"),
            Some("src/lib.rs"),
            1,
            &format!("{}\r\n", "x".repeat(600)),
            None,
        );
        d.primary_span.as_mut().unwrap().label = Some(format!("{}\n", "l".repeat(600)));
        d.fix_applicability = Some("machine_applicable".to_string());
        d.suggested_replacement = Some(format!("{}\n", "s".repeat(400)));
        d.test_diff = Some(TestFailureDiff {
            suite: "suite".to_string(),
            test: "t".to_string(),
            panic_location: None,
            message: format!("{}\n", "m".repeat(600)),
            left: Some(format!("{}\n", "a".repeat(600))),
            right: Some(format!("{}\n", "b".repeat(600))),
        });

        let report = compress_diagnostics(vec![d]);
        let item = &report.items[0];
        assert_eq!(item.primary_message.len(), MAX_PRIMARY_MESSAGE_BYTES);
        assert_eq!(
            item.primary_span
                .as_ref()
                .unwrap()
                .label
                .as_ref()
                .unwrap()
                .len(),
            MAX_PRIMARY_MESSAGE_BYTES
        );
        assert_eq!(
            item.suggested_replacement.as_ref().unwrap().len(),
            MAX_SUGGESTION_BYTES
        );
        let diff = item.test_diff.as_ref().unwrap();
        assert_eq!(diff.message.len(), MAX_PRIMARY_MESSAGE_BYTES);
        assert_eq!(diff.left.as_ref().unwrap().len(), MAX_DIFF_SIDE_BYTES);
        assert_eq!(diff.right.as_ref().unwrap().len(), MAX_DIFF_SIDE_BYTES);
    }

    #[test]
    fn parse_libtest_diffs_197_multiline_and_custom_panics() {
        let stdout = b"\
\x1b[1mrunning 3 tests\x1b[0m
test tests::adds_two ... FAILED
test tests::struct_diff ... FAILED
test tests::custom ... FAILED

failures:

---- tests::adds_two stdout ----

thread 'tests::adds_two' panicked at a/src/lib.rs:10:9:
assertion `left == right` failed
  left: 4
 right: 5
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

---- tests::struct_diff stdout ----
debug stdout before panic
thread 'tests::struct_diff' panicked at a/src/lib.rs:20:5:
assertion `left == right` failed: custom context
  left: Foo {
    a: 1,

    b: 2,
}
 right: Foo {
    a: 1,
    b: 3,
}

note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

---- tests::custom stdout ----
thread 'tests::custom' panicked at a\\src\\lib.rs:33:13:
boom line 1
boom line 2
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

failures:
    tests::adds_two

test result: FAILED. 0 passed; 3 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
";

        let diffs = parse_libtest_failure_diffs("a 0.1.0 (lib test)", stdout, b"");
        assert_eq!(diffs.len(), 3);

        assert_eq!(diffs[0].suite, "a 0.1.0 (lib test)");
        assert_eq!(diffs[0].test, "tests::adds_two");
        assert_eq!(
            diffs[0].panic_location.as_deref(),
            Some("a/src/lib.rs:10:9")
        );
        assert_eq!(diffs[0].message, "assertion `left == right` failed");
        assert_eq!(diffs[0].left.as_deref(), Some("4"));
        assert_eq!(diffs[0].right.as_deref(), Some("5"));

        assert_eq!(diffs[1].test, "tests::struct_diff");
        assert_eq!(
            diffs[1].message,
            "assertion `left == right` failed: custom context"
        );
        assert_eq!(
            diffs[1].left.as_deref(),
            Some("Foo {\n    a: 1,\n\n    b: 2,\n}")
        );
        assert_eq!(
            diffs[1].right.as_deref(),
            Some("Foo {\n    a: 1,\n    b: 3,\n}")
        );

        assert_eq!(diffs[2].test, "tests::custom");
        assert_eq!(
            diffs[2].panic_location.as_deref(),
            Some("a/src/lib.rs:33:13")
        );
        assert_eq!(diffs[2].message, "boom line 1\nboom line 2");
        assert_eq!(diffs[2].left, None);
        assert_eq!(diffs[2].right, None);
    }

    #[test]
    fn parse_libtest_legacy_rustdoc_stderr_fallback_and_harness_false() {
        let rustdoc_out = b"\
---- src/lib.rs - add (line 5) stdout ----
Test executable failed (exit status: 101).

stderr:
thread 'main' panicked at 'legacy failure', src\\lib.rs:8:1
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
";
        let diffs = parse_libtest_failure_diffs("doctest", b"no sections here", rustdoc_out);
        assert_eq!(diffs.len(), 1);
        assert_eq!(diffs[0].test, "src/lib.rs - add (line 5)");
        assert_eq!(diffs[0].panic_location.as_deref(), Some("src/lib.rs:8:1"));
        assert_eq!(diffs[0].message, "legacy failure");

        let harness_false = b"running custom harness\nFAILED check 1\n";
        assert!(parse_libtest_failure_diffs("custom", harness_false, harness_false).is_empty());

        let long_side = "z".repeat(700);
        let long_msg = "m".repeat(700);
        let capped_out = format!(
            "---- tests::capped stderr ----\n\
             thread 'tests::capped' panicked at src/lib.rs:9:1:\n\
             {long_msg}\n  left: {long_side}\n right: {long_side}\n"
        );
        let capped = parse_libtest_failure_diffs("suite", capped_out.as_bytes(), b"");
        assert_eq!(capped.len(), 1);
        assert_eq!(capped[0].test, "tests::capped");
        assert_eq!(capped[0].message.len(), MAX_PRIMARY_MESSAGE_BYTES);
        assert_eq!(capped[0].left.as_ref().unwrap().len(), MAX_DIFF_SIDE_BYTES);
        assert_eq!(capped[0].right.as_ref().unwrap().len(), MAX_DIFF_SIDE_BYTES);
    }

    #[test]
    fn parse_tsc_diagnostics_handles_multiline_and_compression() {
        let ws = Path::new("/repo/ws");
        let output = "\
\x1b[31m/repo/ws/src/app.ts(12,5): error TS2322: Type 'string' is not assignable to type 'number'.\x1b[0m
  Type 'string' is not assignable to type 'number'.
src/util.ts(3,1): warning TS6133: 'unused' is declared but its value is never read.
error TS5023: Unknown compiler option '--bogus'.
";
        let diags = parse_tsc_diagnostics(output, ws);
        assert_eq!(diags.len(), 3);
        assert_eq!(diags[0].level, DiagnosticLevel::Error);
        assert_eq!(diags[0].code.as_deref(), Some("TS2322"));
        assert_eq!(
            diags[0]
                .primary_span
                .as_ref()
                .map(|s| (s.file.as_str(), s.line_start, s.col_start)),
            Some(("src/app.ts", 12, 5))
        );
        assert!(diags[0].primary_message.contains('\n'));
        assert_eq!(diags[1].level, DiagnosticLevel::Warning);
        assert_eq!(diags[1].code.as_deref(), Some("TS6133"));
        assert_eq!(diags[2].primary_span, None);
        assert_eq!(diags[2].code.as_deref(), Some("TS5023"));

        let report = compress_diagnostics(diags);
        assert_eq!(report.errors, 2);
        assert_eq!(report.warnings, 1);
    }

    #[test]
    fn parse_js_lint_json_supports_oxlint_biome_eslint() {
        let ws = Path::new("/ws");

        let oxlint = r#"{
  "diagnostics": [
    {
      "message": "unused variable `x`",
      "code": "eslint(no-unused-vars)",
      "severity": "warning",
      "filename": "/ws/src/a.ts",
      "labels": [{"span": {"line": 4, "column": 7}, "message": "declared here"}]
    }
  ]
}"#;
        let ox = parse_js_lint_json(JsLintTool::Oxlint, oxlint, ws).expect("oxlint");
        assert_eq!(ox.len(), 1);
        assert_eq!(ox[0].level, DiagnosticLevel::Warning);
        assert_eq!(ox[0].code.as_deref(), Some("eslint(no-unused-vars)"));
        assert_eq!(ox[0].primary_span.as_ref().unwrap().file, "src/a.ts");
        assert_eq!(ox[0].primary_span.as_ref().unwrap().line_start, 4);

        let biome = r#"{
  "diagnostics": [
    {
      "category": "lint/suspicious/noDebugger",
      "severity": "error",
      "description": "Unexpected debugger statement",
      "location": {
        "path": {"file": "/ws/src/b.ts"},
        "span": [13, 21],
        "sourceCode": "const a = 1;\ndebugger;\n"
      }
    }
  ]
}"#;
        let bio = parse_js_lint_json(JsLintTool::Biome, biome, ws).expect("biome");
        assert_eq!(bio.len(), 1);
        assert_eq!(bio[0].level, DiagnosticLevel::Error);
        assert_eq!(bio[0].primary_span.as_ref().unwrap().line_start, 2);
        assert_eq!(bio[0].primary_span.as_ref().unwrap().col_start, 1);

        let eslint = r#"[
  {
    "filePath": "/ws/src/c.ts",
    "messages": [
      {"ruleId": "semi", "severity": 2, "message": "Missing semicolon", "line": 7, "column": 15, "endLine": 7, "endColumn": 16}
    ]
  }
]"#;
        let es = parse_js_lint_json(JsLintTool::Eslint, eslint, ws).expect("eslint");
        assert_eq!(es.len(), 1);
        assert_eq!(es[0].level, DiagnosticLevel::Error);
        assert_eq!(es[0].code.as_deref(), Some("semi"));
        assert_eq!(es[0].primary_span.as_ref().unwrap().file, "src/c.ts");

        assert!(
            parse_js_lint_json(JsLintTool::Oxlint, "   ", ws)
                .expect("empty")
                .is_empty()
        );
        assert_eq!(
            parse_js_lint_json(JsLintTool::Eslint, "{not json", ws)
                .expect_err("bad json")
                .code,
            "js.diag_parse"
        );
    }

    #[test]
    fn parse_js_test_failures_supports_node_vitest_bun_deno() {
        let node_tap = "\
TAP version 13
not ok 1 - adds numbers
  ---
  duration_ms: 1.1
  location: '/ws/test/add.test.mjs:4:3'
  failureType: 'testCodeFailure'
  error: |-
    Expected values to be strictly equal:
    4 !== 5
  actual: 4
  expected: 5
  ...
";
        let node_diffs = parse_js_test_failures(JsTestRunner::Node, node_tap, "");
        assert_eq!(node_diffs.len(), 1);
        assert_eq!(node_diffs[0].test, "adds numbers");
        assert_eq!(
            node_diffs[0].panic_location.as_deref(),
            Some("/ws/test/add.test.mjs:4:3")
        );
        assert_eq!(node_diffs[0].left.as_deref(), Some("4"));
        assert_eq!(node_diffs[0].right.as_deref(), Some("5"));

        let vitest_json = r#"{"testResults":[{"name":"test/v.test.ts","assertionResults":[{"fullName":"math adds","status":"failed","location":{"line":9,"column":5},"failureMessages":["AssertionError\nExpected: 5\nReceived: 4"]}]}]}"#;
        let vitest_diffs = parse_js_test_failures(JsTestRunner::Vitest, vitest_json, "");
        assert_eq!(vitest_diffs.len(), 1);
        assert_eq!(vitest_diffs[0].test, "math adds");
        assert_eq!(
            vitest_diffs[0].panic_location.as_deref(),
            Some("test/v.test.ts:9:5")
        );
        assert_eq!(vitest_diffs[0].left.as_deref(), Some("4"));
        assert_eq!(vitest_diffs[0].right.as_deref(), Some("5"));

        let bun_out = "\
(fail) math > sub [0.20ms]
error: expect(received).toBe(expected)
Expected: 10
Received: 7
      at /ws/test/b.test.ts:5:3
";
        let bun_diffs = parse_js_test_failures(JsTestRunner::Bun, bun_out, "");
        assert_eq!(bun_diffs.len(), 1);
        assert_eq!(bun_diffs[0].test, "math > sub");
        assert_eq!(bun_diffs[0].left.as_deref(), Some("7"));
        assert_eq!(bun_diffs[0].right.as_deref(), Some("10"));
        assert_eq!(
            bun_diffs[0].panic_location.as_deref(),
            Some("/ws/test/b.test.ts:5:3")
        );

        let deno_out = "\
adds => ./math_test.ts:3:6
error: AssertionError: Values are not equal.
Expected: 2
Received: 1
";
        let deno_diffs = parse_js_test_failures(JsTestRunner::Deno, deno_out, "");
        assert_eq!(deno_diffs.len(), 1);
        assert_eq!(deno_diffs[0].test, "adds");
        assert_eq!(
            deno_diffs[0].panic_location.as_deref(),
            Some("./math_test.ts:3:6")
        );
        assert_eq!(deno_diffs[0].left.as_deref(), Some("1"));
        assert_eq!(deno_diffs[0].right.as_deref(), Some("2"));
    }

    #[test]
    fn python_diagnostics_feed_compress_and_failure_diffs() {
        let ws = Path::new("/ws");
        let ruff = r#"[
  {
    "code": "F401",
    "message": "`os` imported but unused",
    "filename": "/ws/src/app.py",
    "location": {"row": 1, "column": 8},
    "end_location": {"row": 1, "column": 10},
    "fix": {
      "applicability": "safe",
      "edits": [{"content": "", "location": {"row": 1, "column": 1}, "end_location": {"row": 1, "column": 10}}]
    }
  }
]"#;
        let ruff_diags = parse_ruff_json(ruff, ws).expect("ruff");
        assert_eq!(ruff_diags.len(), 1);
        assert_eq!(ruff_diags[0].code.as_deref(), Some("F401"));
        assert_eq!(
            ruff_diags[0].fix_applicability.as_deref(),
            Some("machine_applicable")
        );
        assert_eq!(
            ruff_diags[0].primary_span.as_ref().unwrap().file,
            "src/app.py"
        );
        assert_eq!(ruff_diags[0].primary_span.as_ref().unwrap().col_start, 8);
        let report = compress_diagnostics(ruff_diags);
        assert_eq!(report.errors, 1);
        assert_eq!(report.machine_applicable_fixes, 1);

        let pyright = r#"{
  "generalDiagnostics": [
    {
      "file": "/ws/src/app.py",
      "severity": "error",
      "message": "Type mismatch",
      "rule": "reportGeneralTypeIssues",
      "range": {"start": {"line": 9, "character": 4}, "end": {"line": 9, "character": 8}}
    }
  ]
}"#;
        let py = parse_pyright_json(pyright, ws).expect("pyright");
        assert_eq!(py[0].primary_span.as_ref().unwrap().line_start, 10);
        assert_eq!(py[0].primary_span.as_ref().unwrap().col_start, 5);
        assert_eq!(py[0].code.as_deref(), Some("reportGeneralTypeIssues"));
        assert_eq!(
            parse_pyright_json("{", ws).expect_err("bad").code,
            "py.diag_parse"
        );

        let mypy = "src/app.py:10:5: error: Incompatible types  [assignment]\n\
src/app.py:10:5: note: See https://mypy.example/assignment\n";
        let mypy_diags = parse_mypy_or_ty_text(mypy, ws);
        assert_eq!(mypy_diags.len(), 1);
        assert_eq!(mypy_diags[0].code.as_deref(), Some("assignment"));
        assert_eq!(mypy_diags[0].secondary_count, 1);
        assert_eq!(mypy_diags[0].primary_span.as_ref().unwrap().line_start, 10);

        let ty = "error[invalid-assignment]: Type mismatch\n --> src/app.py:4:1\n";
        let ty_diags = parse_mypy_or_ty_text(ty, ws);
        assert_eq!(ty_diags.len(), 1);
        assert_eq!(ty_diags[0].code.as_deref(), Some("invalid-assignment"));
        assert_eq!(
            ty_diags[0].primary_span.as_ref().unwrap().file,
            "src/app.py"
        );
        let concise = "src/app.py:4:1: error[invalid-assignment] Type mismatch\n";
        let concise_diags = parse_mypy_or_ty_text(concise, ws);
        assert_eq!(concise_diags[0].primary_span.as_ref().unwrap().col_start, 1);

        let pytest_out = "\
=================================== FAILURES ===================================
_________________________________ test_add _____________________________________

    def test_add():
>       assert left == right
E       AssertionError: assert 'a' == 'b'
E         - a
E         + b

tests/test_a.py:10: AssertionError
=========================== short test summary info ============================
FAILED tests/test_a.py::test_add - assert 'a' == 'b'
";
        let pytest_diffs = parse_pytest_failures(PyTestRunner::Pytest, pytest_out, "");
        assert_eq!(pytest_diffs.len(), 1);
        assert_eq!(pytest_diffs[0].suite, "tests/test_a.py");
        assert_eq!(pytest_diffs[0].test, "test_add");
        assert_eq!(pytest_diffs[0].left.as_deref(), Some("a"));
        assert_eq!(pytest_diffs[0].right.as_deref(), Some("b"));
        assert_eq!(
            pytest_diffs[0].panic_location.as_deref(),
            Some("tests/test_a.py:10")
        );
        let mut wrapped = diag(
            DiagnosticLevel::Error,
            Some("pytest"),
            Some("tests/test_a.py"),
            10,
            "assert 'a' == 'b'",
            None,
        );
        wrapped.test_diff = Some(pytest_diffs[0].clone());
        let compressed = compress_diagnostics(vec![wrapped]);
        assert_eq!(
            compressed.items[0].test_diff.as_ref().unwrap().test,
            "test_add"
        );

        let unittest_out = "\
FAIL: test_add (pkg.mod.TestCase.test_add)
----------------------------------------------------------------------
Traceback (most recent call last):
  File \"pkg/mod.py\", line 12, in test_add
    self.assertEqual('a', 'b')
AssertionError: 'a' != 'b'
- a
+ b
";
        let unit = parse_pytest_failures(PyTestRunner::Unittest, "", unittest_out);
        assert_eq!(unit.len(), 1);
        assert_eq!(unit[0].test, "test_add");
        assert_eq!(unit[0].suite, "pkg.mod.TestCase.test_add");
        assert_eq!(unit[0].panic_location.as_deref(), Some("pkg/mod.py:12"));
        assert_eq!(unit[0].left.as_deref(), Some("a"));
        assert_eq!(unit[0].right.as_deref(), Some("b"));
        assert!(unit[0].message.contains("AssertionError"));
    }

    #[test]
    fn go_diagnostics_feed_compress_and_failure_diffs() {
        let ws = Path::new("/ws");
        let compiler = "\
# example.com/pkg
\u{1b}[1m/ws/bar.go:2:1: warning: unused var (SA4006)\u{1b}[0m
{\"ImportPath\":\"example.com/pkg\",\"Action\":\"build-output\",\"Output\":\"/ws/foo.go:3:5: undefined: Bar\\n\"}
{\"ImportPath\":\"example.com/pkg\",\"Action\":\"build-fail\"}
{\"posn\":\"vet.go:4:2\",\"message\":\"fmt.Printf format %s reads arg #1, but call has 0 args\",\"analyzer\":\"printf\"}
";
        let diags = parse_go_compiler_and_vet_output(compiler, ws).expect("go build/vet");
        assert_eq!(diags.len(), 3);
        assert_eq!(diags[0].level, DiagnosticLevel::Warning);
        assert_eq!(diags[0].code.as_deref(), Some("SA4006"));
        assert_eq!(diags[0].primary_span.as_ref().unwrap().file, "bar.go");
        assert_eq!(diags[0].primary_message, "unused var");
        assert_eq!(diags[1].level, DiagnosticLevel::Error);
        assert_eq!(diags[1].unit.as_deref(), Some("example.com/pkg"));
        assert_eq!(diags[1].primary_span.as_ref().unwrap().file, "foo.go");
        assert_eq!(diags[1].primary_span.as_ref().unwrap().line_start, 3);
        assert_eq!(diags[1].primary_span.as_ref().unwrap().col_start, 5);
        assert_eq!(diags[1].primary_message, "undefined: Bar");
        assert_eq!(diags[2].code.as_deref(), Some("printf"));
        assert_eq!(diags[2].primary_span.as_ref().unwrap().file, "vet.go");
        assert_eq!(diags[2].primary_span.as_ref().unwrap().col_start, 2);
        assert_eq!(
            parse_go_compiler_and_vet_output("{", ws)
                .expect_err("bad build json")
                .code,
            "go.diag_parse"
        );

        let staticcheck = "{\"code\":\"SA4010\",\"severity\":\"warning\",\"location\":{\"file\":\"/ws/a.go\",\"line\":8,\"column\":2},\"end\":{\"file\":\"/ws/a.go\",\"line\":8,\"column\":14},\"message\":\"this result of append is never used\"}\n";
        let static_diags = parse_staticcheck_json(staticcheck, ws).expect("staticcheck json");
        assert_eq!(static_diags.len(), 1);
        assert_eq!(static_diags[0].level, DiagnosticLevel::Warning);
        assert_eq!(static_diags[0].code.as_deref(), Some("SA4010"));
        assert_eq!(static_diags[0].primary_span.as_ref().unwrap().file, "a.go");
        assert_eq!(static_diags[0].primary_span.as_ref().unwrap().col_end, 14);
        let static_text = parse_staticcheck_json(
            "src/a.go:8:2: this result of append is never used (SA4010)\n",
            ws,
        )
        .expect("staticcheck text");
        assert_eq!(static_text[0].code.as_deref(), Some("SA4010"));
        assert_eq!(
            static_text[0].primary_span.as_ref().unwrap().file,
            "src/a.go"
        );
        assert_eq!(
            parse_staticcheck_json("{", ws)
                .expect_err("bad staticcheck")
                .code,
            "go.diag_parse"
        );

        let golangci = r#"{
  "Issues": [
    {
      "FromLinter": "staticcheck",
      "Text": "should use strings.Contains",
      "Severity": "warning",
      "Pos": {"Filename": "/ws/a.go", "Line": 4, "Column": 6},
      "applicability": "safe",
      "SuggestedFixes": [{"TextEdits": [{"NewText": "strings.Contains(s, sub)"}]}]
    }
  ]
}"#;
        let lint = parse_golangci_lint_json(golangci, ws).expect("golangci-lint");
        assert_eq!(lint.len(), 1);
        assert_eq!(lint[0].level, DiagnosticLevel::Warning);
        assert_eq!(lint[0].code.as_deref(), Some("staticcheck"));
        assert_eq!(lint[0].primary_span.as_ref().unwrap().line_start, 4);
        assert_eq!(lint[0].primary_span.as_ref().unwrap().col_start, 6);
        assert_eq!(
            lint[0].fix_applicability.as_deref(),
            Some("machine_applicable")
        );
        assert_eq!(
            lint[0].suggested_replacement.as_deref(),
            Some("strings.Contains(s, sub)")
        );
        let report = compress_diagnostics(lint);
        assert_eq!(report.warnings, 1);
        assert_eq!(report.machine_applicable_fixes, 1);
        assert_eq!(
            parse_golangci_lint_json("{", ws)
                .expect_err("bad golangci")
                .code,
            "go.diag_parse"
        );
        assert_eq!(
            parse_golangci_lint_json(r#"{"Issues":{}}"#, ws)
                .expect_err("issues type")
                .code,
            "go.diag_parse"
        );

        let gotest = "\
{\"Action\":\"run\",\"Package\":\"example.com/pkg\",\"Test\":\"TestOk\"}
{\"Action\":\"output\",\"Package\":\"example.com/pkg\",\"Test\":\"TestOk\",\"Output\":\"--- PASS: TestOk (0.00s)\\n\"}
{\"Action\":\"pass\",\"Package\":\"example.com/pkg\",\"Test\":\"TestOk\"}
{\"Action\":\"run\",\"Package\":\"example.com/pkg\",\"Test\":\"TestAdd\"}
{\"Action\":\"output\",\"Package\":\"example.com/pkg\",\"Test\":\"TestAdd\",\"Output\":\"=== RUN   TestAdd\\n\"}
{\"Action\":\"output\",\"Package\":\"example.com/pkg\",\"Test\":\"TestAdd\",\"Output\":\"--- FAIL: TestAdd (0.00s)\\n\"}
{\"Action\":\"output\",\"Package\":\"example.com/pkg\",\"Test\":\"TestAdd\",\"Output\":\"    add_test.go:12: got 1, want 2\\n\"}
{\"Action\":\"fail\",\"Package\":\"example.com/pkg\",\"Test\":\"TestAdd\"}
{\"Action\":\"build-output\",\"ImportPath\":\"example.com/pkg\",\"Output\":\"/ws/foo.go:1:1: ignored by test parser\\n\"}
";
        let diffs = parse_go_test_json(gotest, "").expect("go test");
        assert_eq!(diffs.len(), 1);
        assert_eq!(diffs[0].suite, "example.com/pkg");
        assert_eq!(diffs[0].test, "TestAdd");
        assert_eq!(diffs[0].left.as_deref(), Some("1"));
        assert_eq!(diffs[0].right.as_deref(), Some("2"));
        assert_eq!(diffs[0].panic_location.as_deref(), Some("add_test.go:12"));
        assert!(diffs[0].message.contains("got 1, want 2"));
        assert!(!diffs[0].message.contains("=== RUN"));

        let pkg_fail = "\
{\"Action\":\"output\",\"Package\":\"example.com/pkg\",\"Output\":\"foo.go:1:1: undefined: Bar\\n\"}
{\"Action\":\"fail\",\"Package\":\"example.com/pkg\"}
";
        let pkg = parse_go_test_json(pkg_fail, "").expect("package fail");
        assert_eq!(pkg.len(), 1);
        assert_eq!(pkg[0].test, "(package)");
        assert_eq!(pkg[0].panic_location.as_deref(), Some("foo.go:1"));
        assert!(pkg[0].message.contains("undefined: Bar"));

        let from_err = parse_go_test_json(
            "",
            r#"{"Action":"fail","Package":"example.com/pkg","Test":"TestFromErr"}"#,
        )
        .expect("stderr");
        assert_eq!(from_err[0].test, "TestFromErr");
        assert_eq!(from_err[0].message, "test failed");
        assert_eq!(
            parse_go_test_json("{", "").expect_err("bad test json").code,
            "go.diag_parse"
        );
    }

    fn span_of(ws: &Path, shadow: Option<&Path>, raw: &str) -> Option<(String, u32, u32)> {
        span_from_failure_location(ws, shadow, raw).map(|s| (s.file, s.line_start, s.col_start))
    }

    #[test]
    fn test_span_from_failure_location_strips_roots_and_rejects_escapes() {
        let ws = Path::new("/ws");
        let shadow = Path::new("/home/u/.xqua/build/js/dirs/abc/ws");
        let hit = |file: &str, line, col| Some((file.to_string(), line, col));

        assert_eq!(
            span_of(ws, None, "/ws/test/add.test.mjs:4:3"),
            hit("test/add.test.mjs", 4, 3)
        );
        assert_eq!(
            span_of(
                ws,
                Some(shadow),
                "/home/u/.xqua/build/js/dirs/abc/ws/test/a.test.ts:9:5"
            ),
            hit("test/a.test.ts", 9, 5)
        );
        assert_eq!(
            span_of(
                ws,
                Some(shadow),
                "file:///home/u/.xqua/build/js/dirs/abc/ws/my%20dir/a.ts:3"
            ),
            hit("my dir/a.ts", 3, 1)
        );
        assert_eq!(
            span_of(ws, None, "./math_test.ts:3:6"),
            hit("math_test.ts", 3, 6)
        );
        assert_eq!(span_of(ws, None, "pkg/mod.py:12"), hit("pkg/mod.py", 12, 1));
        assert_eq!(
            span_of(ws, None, "at Object.<anonymous> (/ws/src/x.js:7:11)"),
            hit("src/x.js", 7, 11)
        );
        assert_eq!(
            span_of(ws, None, "  at /ws/b.test.ts:5:3"),
            hit("b.test.ts", 5, 3)
        );
        assert_eq!(
            span_of(ws, None, "'src/lib.rs:8:1'"),
            hit("src/lib.rs", 8, 1)
        );

        for bad in [
            "../outside.rs:1:1",
            "src/../../outside.rs:1",
            "/etc/passwd:1:1",
            "C:/Windows/x.ts:3:4",
            "src/a.rs:0:1",
            "src/a.rs",
            ":12",
            "/ws:3",
            "src/a\0.rs:1:1",
        ] {
            assert_eq!(span_of(ws, Some(shadow), bad), None, "{bad}");
        }
    }

    #[test]
    fn test_tsc_shadow_paths_normalize_to_worktree() {
        let ws = Path::new("/ws");
        let shadow = Path::new("/ws/.xqua/build/js/dirs/k/ws");
        let out = "/ws/.xqua/build/js/dirs/k/ws/src/a.ts(3,7): error TS2322: Type mismatch.\n";
        let diags = parse_tsc_diagnostics_with_shadow(out, ws, Some(shadow));
        assert_eq!(diags[0].primary_span.as_ref().unwrap().file, "src/a.ts");
        let legacy = parse_tsc_diagnostics(out, ws);
        assert_eq!(
            legacy[0].primary_span.as_ref().unwrap().file,
            ".xqua/build/js/dirs/k/ws/src/a.ts"
        );
    }

    fn byte_edit(file: &str, byte_start: usize, byte_end: usize, text: &str) -> RawFixEdit {
        RawFixEdit {
            file: file.to_string(),
            range: RawEditRange::ByteSpan {
                byte_start,
                byte_end,
            },
            replacement: text.to_string(),
        }
    }

    #[test]
    fn test_oxlint_and_biome_fix_extraction_and_shadow_strip() {
        let ws = Path::new("/ws");
        let shadow = Path::new("/sh/ws");
        let oxlint = r#"{"diagnostics":[
  {"message":"debugger","code":"eslint(no-debugger)","severity":"error","filename":"/sh/ws/src/a.ts",
   "labels":[{"span":{"offset":10,"length":9,"line":2,"column":1}}],
   "fix":{"span":{"offset":10,"length":9},"content":""}},
  {"message":"multi","code":"m","severity":"warning","filename":"src/b.ts",
   "fix":{"applicability":"safe","message":"rewrite","edits":[
     {"span":{"offset":0,"length":1},"content":"x"},{"span":{"offset":4,"length":0},"content":";"}]}},
  {"message":"risky","code":"r","severity":"error","filename":"src/c.ts",
   "fix":{"applicability":"dangerous","span":{"offset":0,"length":1},"content":""}},
  {"message":"no span","code":"n","severity":"error","filename":"src/d.ts","fix":{"content":""}},
  {"message":"plain","code":"p","severity":"error","filename":"src/e.ts"}
]}"#;
        let out =
            parse_js_lint_json_with_fixes(JsLintTool::Oxlint, oxlint, ws, Some(shadow)).unwrap();
        assert_eq!(out.diagnostics.len(), 5);
        assert_eq!(
            out.diagnostics[0].primary_span.as_ref().unwrap().file,
            "src/a.ts"
        );
        let apps: Vec<Option<&str>> = out
            .diagnostics
            .iter()
            .map(|d| d.fix_applicability.as_deref())
            .collect();
        assert_eq!(
            apps,
            [
                Some("machine_applicable"),
                Some("machine_applicable"),
                Some("dangerous"),
                None,
                None
            ]
        );
        assert_eq!(out.fixable_without_edits, 1);
        assert_eq!(
            out.fix_candidates,
            [
                RawFixCandidate {
                    code: Some("eslint(no-debugger)".to_string()),
                    message: "debugger".to_string(),
                    edits: vec![byte_edit("src/a.ts", 10, 19, "")],
                },
                RawFixCandidate {
                    code: Some("m".to_string()),
                    message: "rewrite".to_string(),
                    edits: vec![
                        byte_edit("src/b.ts", 0, 1, "x"),
                        byte_edit("src/b.ts", 4, 4, ";")
                    ],
                },
            ]
        );
        assert_eq!(
            compress_diagnostics(out.diagnostics).machine_applicable_fixes,
            2
        );

        let biome = r#"{"diagnostics":[
  {"category":"lint/style/useConst","severity":"error","description":"use const",
   "location":{"path":{"file":"/sh/ws/src/a.ts"},"span":[0,3],"sourceCode":"let x = 1;"},
   "fix":{"applicability":"safe","edits":[{"span":[0,3],"content":"const"}]}},
  {"category":"lint/x","severity":"error","description":"unsafe one",
   "location":{"path":{"file":"src/b.ts"}},
   "fix":{"applicability":"unsafe","edits":[{"span":[0,1],"content":""}]}},
  {"category":"lint/y","severity":"warning","description":"tagged",
   "location":{"path":{"file":"src/c.ts"}},"tags":["fixable"]}
]}"#;
        let out =
            parse_js_lint_json_with_fixes(JsLintTool::Biome, biome, ws, Some(shadow)).unwrap();
        assert_eq!(
            out.diagnostics[0].primary_span.as_ref().unwrap().file,
            "src/a.ts"
        );
        assert_eq!(
            out.diagnostics[1].fix_applicability.as_deref(),
            Some("unsafe")
        );
        assert_eq!(out.fixable_without_edits, 1);
        assert_eq!(out.fix_candidates.len(), 1);
        assert_eq!(
            out.fix_candidates[0].edits,
            [byte_edit("src/a.ts", 0, 3, "const")]
        );

        let eslint = r#"[{"filePath":"/sh/ws/src/a.js","messages":[{"severity":2,"message":"m","ruleId":"r","line":1,"column":1}]}]"#;
        let out =
            parse_js_lint_json_with_fixes(JsLintTool::Eslint, eslint, ws, Some(shadow)).unwrap();
        assert_eq!(
            out.diagnostics[0].primary_span.as_ref().unwrap().file,
            "src/a.js"
        );
        assert!(out.fix_candidates.is_empty());

        let legacy = parse_js_lint_json(JsLintTool::Oxlint, oxlint, ws).unwrap();
        assert_eq!(legacy.len(), 5);
    }

    #[test]
    fn test_ruff_fix_candidates_keep_one_based_coords_and_gate_safe() {
        let ws = Path::new("/ws");
        let ruff = r#"[
  {"code":"W292","message":"no newline","filename":"/ws/src/app.py",
   "location":{"row":3,"column":5},"end_location":{"row":3,"column":5},
   "fix":{"applicability":"safe","message":"Add newline","edits":[
     {"content":"\n","location":{"row":3,"column":5},"end_location":{"row":3,"column":5}}]}},
  {"code":"W391","message":"trailing blank","filename":"/ws/src/app.py",
   "location":{"row":4,"column":1},"end_location":{"row":5,"column":1},
   "fix":{"applicability":"safe","edits":[
     {"content":null,"location":{"row":4,"column":1},"end_location":{"row":5,"column":1}},
     {"content":"","location":{"row":1,"column":1}}]}},
  {"code":"F841","message":"unused","filename":"/ws/src/app.py",
   "location":{"row":2,"column":1},"end_location":{"row":2,"column":4},
   "fix":{"applicability":"unsafe","edits":[
     {"content":"","location":{"row":2,"column":1},"end_location":{"row":2,"column":4}}]}},
  {"code":"E999","message":"display","filename":"/ws/src/app.py",
   "fix":{"applicability":"display","edits":[]}}
]"#;
        let out = parse_ruff_json_with_fixes(ruff, ws).unwrap();
        assert_eq!(out.diagnostics.len(), 4);
        assert_eq!(out.fix_candidates.len(), 2);
        let first = &out.fix_candidates[0];
        assert_eq!(first.code.as_deref(), Some("W292"));
        assert_eq!(first.message, "Add newline");
        assert_eq!(
            first.edits,
            [RawFixEdit {
                file: "src/app.py".to_string(),
                range: RawEditRange::OneBasedChar {
                    row_start: 3,
                    col_start: 5,
                    row_end: 3,
                    col_end: 5
                },
                replacement: "\n".to_string(),
            }]
        );
        let eof = &out.fix_candidates[1];
        assert_eq!(eof.message, "trailing blank");
        assert_eq!(
            eof.edits[0].range,
            RawEditRange::OneBasedChar {
                row_start: 4,
                col_start: 1,
                row_end: 5,
                col_end: 1
            }
        );
        assert_eq!(eof.edits[0].replacement, "");
        assert_eq!(
            eof.edits[1].range,
            RawEditRange::OneBasedChar {
                row_start: 1,
                col_start: 1,
                row_end: 0,
                col_end: 0
            }
        );
        assert_eq!(
            out.diagnostics[2].fix_applicability.as_deref(),
            Some("unsafe")
        );
        assert_eq!(parse_ruff_json(ruff, ws).unwrap(), out.diagnostics);
    }
}
