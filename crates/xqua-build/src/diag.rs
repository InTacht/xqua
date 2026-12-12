//! Language-agnostic compiler diagnostic compression and test failure diff parsing.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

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
}
