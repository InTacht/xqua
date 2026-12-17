//! Rust/Clippy diagnostic JSONL parsing, path normalization, root-cause error
//! ranking, and safe `MachineApplicable` fix candidate extraction.

use std::path::Path;

use serde::Deserialize;
use serde_json::Value;
use xqua_build::{
    DiagnosticLevel, DiagnosticSpan, DiagnosticSummary, DiagnosticsReport,
    compress_diagnostics_ranked, strip_ansi_escapes,
};

/// Maximum retained bytes for `fallback_stderr` when `exit != 0`.
pub(crate) const MAX_FALLBACK_STDERR_BYTES: usize = 65_536;

/// One byte-range replacement targeting a normalized workspace-relative file.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SpanEdit {
    pub file: String,
    pub byte_start: usize,
    pub byte_end: usize,
    pub replacement: String,
}

/// Deterministic skip reason for an unusable `MachineApplicable` suggestion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FixSkipReason {
    MacroExpansion,
    OutsideWorkspace,
    Symlink,
    Protected,
    Conflict,
    InvalidSpan,
}

/// Atomic group of `SpanEdit`s representing one compiler/clippy suggestion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FixCandidate {
    pub code: Option<String>,
    pub message: String,
    pub edits: Vec<SpanEdit>,
    pub unsafe_reason: Option<FixSkipReason>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ParsedUnitDiag {
    pub(crate) diagnostics: Vec<DiagnosticSummary>,
    pub(crate) fix_candidates: Vec<FixCandidate>,
}

#[derive(Deserialize)]
struct RustcDiagnostic {
    #[serde(rename = "$message_type", default)]
    message_type: Option<String>,
    #[serde(default)]
    message: String,
    #[serde(default)]
    code: Option<RustcCode>,
    #[serde(default)]
    level: String,
    #[serde(default)]
    spans: Vec<RustcSpan>,
    #[serde(default)]
    children: Vec<RustcDiagnostic>,
}

#[derive(Deserialize)]
struct RustcCode {
    #[serde(default)]
    code: String,
}

#[derive(Deserialize)]
struct RustcSpan {
    #[serde(default)]
    file_name: String,
    #[serde(default)]
    byte_start: usize,
    #[serde(default)]
    byte_end: usize,
    #[serde(default)]
    line_start: u32,
    #[serde(default)]
    line_end: u32,
    #[serde(default)]
    column_start: u32,
    #[serde(default)]
    column_end: u32,
    #[serde(default)]
    is_primary: bool,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    suggested_replacement: Option<String>,
    #[serde(default)]
    suggestion_applicability: Option<String>,
    #[serde(default)]
    expansion: Option<Box<RustcExpansion>>,
}

#[derive(Deserialize)]
struct RustcExpansion {
    span: RustcSpan,
    #[serde(default)]
    macro_decl_name: String,
    #[serde(default)]
    def_site_span: Option<RustcSpan>,
}

/// Append ANSI-stripped fallback stderr output up to [`MAX_FALLBACK_STDERR_BYTES`]
/// on a valid UTF-8 boundary.
pub(crate) fn append_fallback_stderr(buf: &mut String, chunk: &str) {
    if buf.len() >= MAX_FALLBACK_STDERR_BYTES || chunk.is_empty() {
        return;
    }
    let clean = strip_ansi_escapes(chunk);
    if clean.is_empty() {
        return;
    }
    if !buf.is_empty() && !buf.ends_with('\n') && buf.len() + 1 < MAX_FALLBACK_STDERR_BYTES {
        buf.push('\n');
    }
    let remaining = MAX_FALLBACK_STDERR_BYTES.saturating_sub(buf.len());
    if clean.len() <= remaining {
        buf.push_str(&clean);
    } else {
        let mut end = remaining;
        while end > 0 && !clean.is_char_boundary(end) {
            end -= 1;
        }
        buf.push_str(&clean[..end]);
    }
}

fn strip_verbatim_posix(raw: &str) -> String {
    let mut posix = raw.replace('\\', "/");
    if let Some(rest) = posix.strip_prefix("//?/UNC/") {
        posix = format!("//{rest}");
    } else if let Some(rest) = posix.strip_prefix("//?/") {
        posix = rest.to_string();
    }
    posix
}

fn path_to_posix(path: &Path) -> String {
    let simplified = xqua_os::simplify_windows_verbatim(path.to_path_buf());
    let mut posix = strip_verbatim_posix(&simplified.to_string_lossy());
    while posix.len() > 1 && posix.ends_with('/') {
        posix.pop();
    }
    posix
}

fn is_windows_drive_abs(posix: &str) -> bool {
    let b = posix.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/'
}

fn collapse_rel(rel: &str) -> Option<String> {
    let mut stack: Vec<&str> = Vec::new();
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        Some(".".to_string())
    } else {
        Some(stack.join("/"))
    }
}

fn lexical_clean_abs_posix(posix: &str) -> String {
    let (prefix, rest) = if let Some(after) = posix.strip_prefix("//") {
        ("//", after)
    } else if let Some(after) = posix.strip_prefix('/') {
        ("/", after)
    } else if is_windows_drive_abs(posix) {
        (&posix[..3], &posix[3..])
    } else {
        ("", posix)
    };
    let mut stack: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        if prefix.len() > 1 && prefix.ends_with('/') {
            prefix[..prefix.len() - 1].to_string()
        } else {
            prefix.to_string()
        }
    } else {
        format!("{prefix}{}", stack.join("/"))
    }
}

fn strip_ws_prefix<'a>(cleaned: &'a str, ws_posix: &str) -> Option<&'a str> {
    if cleaned == ws_posix {
        return Some("");
    }
    if ws_posix == "/" {
        return cleaned.strip_prefix('/');
    }
    let rest = cleaned.strip_prefix(ws_posix)?;
    rest.strip_prefix('/')
}

fn pkg_base_display(ws_root: &Path, dir: &Path) -> String {
    let ws_clean = xqua_os::simplify_windows_verbatim(ws_root.to_path_buf());
    let dir_clean = xqua_os::simplify_windows_verbatim(dir.to_path_buf());
    match xqua_eco_rust::build_manifest::relative_to(&ws_clean, &dir_clean) {
        Some(rel) => strip_verbatim_posix(&rel.to_string_lossy()),
        None => path_to_posix(&dir_clean),
    }
}

fn join_pkg_display(base: &str, rel: &str) -> String {
    if rel.is_empty() || rel == "." {
        return base.to_string();
    }
    if base == "." {
        return rel.to_string();
    }
    if base == "/" {
        return format!("/{rel}");
    }
    format!("{}/{rel}", base.trim_end_matches('/'))
}

/// Normalize a compiler/test diagnostic file path relative to `ws_root`,
/// optionally anchoring an external path package's `/xq/pkg` and relative
/// spans at `pkg_dir` (always returning `inside_workspace = false` for
/// external package paths).
pub fn normalize_diag_file_with_pkg(
    ws_root: &Path,
    pkg_dir: Option<&Path>,
    raw: &str,
) -> (String, bool) {
    if raw.is_empty() {
        return (String::new(), false);
    }
    let posix = strip_verbatim_posix(raw);
    if posix.starts_with('<') {
        return (posix, false);
    }

    if posix == "/xq/ws" {
        return (".".to_string(), true);
    }
    if let Some(rest) = posix.strip_prefix("/xq/ws/") {
        return match collapse_rel(rest) {
            Some(rel) => (rel, true),
            None => (posix, false),
        };
    }

    if posix == "/xq/pkg" {
        return match pkg_dir {
            Some(dir) => (pkg_base_display(ws_root, dir), false),
            None => (posix, false),
        };
    }
    if let Some(rest) = posix.strip_prefix("/xq/pkg/") {
        return match (collapse_rel(rest), pkg_dir) {
            (Some(rel), Some(dir)) => (
                join_pkg_display(&pkg_base_display(ws_root, dir), &rel),
                false,
            ),
            _ => (posix, false),
        };
    }

    let is_abs = posix.starts_with('/')
        || is_windows_drive_abs(&posix)
        || (posix.len() >= 2
            && posix.as_bytes()[0].is_ascii_alphabetic()
            && posix.as_bytes()[1] == b':');
    if is_abs {
        let cleaned = lexical_clean_abs_posix(&posix);
        let ws_posix = path_to_posix(ws_root);
        if let Some(rest) = strip_ws_prefix(&cleaned, &ws_posix) {
            let rel = if rest.is_empty() { "." } else { rest };
            return (rel.to_string(), true);
        }
        if let Ok(canon) = std::fs::canonicalize(ws_root) {
            let canon_posix = path_to_posix(&canon);
            if let Some(rest) = strip_ws_prefix(&cleaned, &canon_posix) {
                let rel = if rest.is_empty() { "." } else { rest };
                return (rel.to_string(), true);
            }
        }
        return (posix, false);
    }

    if let Some(dir) = pkg_dir {
        return match collapse_rel(&posix) {
            Some(rel) => (
                join_pkg_display(&pkg_base_display(ws_root, dir), &rel),
                false,
            ),
            None => (posix, false),
        };
    }

    match collapse_rel(&posix) {
        Some(rel) => (rel, true),
        None => (posix, false),
    }
}

/// Normalize a compiler/test diagnostic file path relative to `ws_root`.
/// Returns `(normalized_path, inside_workspace)`.
pub fn normalize_diag_file(ws_root: &Path, raw: &str) -> (String, bool) {
    normalize_diag_file_with_pkg(ws_root, None, raw)
}

fn is_summary_noise(msg: &str) -> bool {
    msg.starts_with("aborting due to ")
        || msg.starts_with("For more information about ")
        || msg.starts_with("Some errors have detailed explanations:")
        || msg.starts_with("could not compile ")
        || msg.ends_with("warning emitted")
        || msg.ends_with("warnings emitted")
        || msg.ends_with("error emitted")
        || msg.ends_with("errors emitted")
}

fn map_applicability(raw: &str) -> Option<(&'static str, u8)> {
    match raw {
        "MachineApplicable" => Some(("machine_applicable", 2)),
        "MaybeIncorrect" => Some(("maybe_incorrect", 1)),
        "HasPlaceholders" => Some(("has_placeholders", 1)),
        "Unspecified" => Some(("unspecified", 1)),
        _ => None,
    }
}

fn has_macro_backtrace(children: &[RustcDiagnostic], depth: usize) -> bool {
    if depth > 4 {
        return false;
    }
    for child in children {
        if strip_ansi_escapes(&child.message).contains("macro_backtrace") {
            return true;
        }
        if has_macro_backtrace(&child.children, depth + 1) {
            return true;
        }
    }
    false
}

fn pick_best_suggestion(
    children: &[RustcDiagnostic],
    depth: usize,
    best: &mut Option<(u8, &'static str, String)>,
) {
    if depth > 4 {
        return;
    }
    for child in children {
        for span in &child.spans {
            if let (Some(app_raw), Some(repl)) = (
                span.suggestion_applicability.as_deref(),
                span.suggested_replacement.as_deref(),
            ) && let Some((mapped, rank)) = map_applicability(app_raw)
                && best
                    .as_ref()
                    .is_none_or(|(cur_rank, _, _)| rank > *cur_rank)
            {
                *best = Some((rank, mapped, strip_ansi_escapes(repl)));
            }
        }
        if best.as_ref().is_some_and(|(rank, _, _)| *rank == 2) {
            return;
        }
        pick_best_suggestion(&child.children, depth + 1, best);
        if best.as_ref().is_some_and(|(rank, _, _)| *rank == 2) {
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_fix_candidates_with_pkg(
    ws_root: &Path,
    pkg_dir: Option<&Path>,
    code: &Option<String>,
    parent_msg: &str,
    macro_backtrace_in_tree: bool,
    children: &[RustcDiagnostic],
    depth: usize,
    out: &mut Vec<FixCandidate>,
) {
    if depth > 4 {
        return;
    }
    for child in children {
        let child_msg_clean = strip_ansi_escapes(&child.message);
        let child_msg_trimmed = child_msg_clean.trim();
        if !child.spans.is_empty()
            && child.spans.iter().all(|s| {
                s.suggestion_applicability.as_deref() == Some("MachineApplicable")
                    && s.suggested_replacement.is_some()
            })
        {
            let mut edits = Vec::with_capacity(child.spans.len());
            let mut unsafe_reason: Option<FixSkipReason> = None;
            let has_macro_msg =
                macro_backtrace_in_tree || child_msg_clean.contains("macro_backtrace");

            for span in &child.spans {
                let (norm_file, inside_ws) =
                    normalize_diag_file_with_pkg(ws_root, pkg_dir, &span.file_name);
                let mut span_is_macro = has_macro_msg || span.file_name.starts_with('<');
                if !span_is_macro && let Some(exp) = &span.expansion {
                    if exp.macro_decl_name.starts_with("#[") {
                        span_is_macro = true;
                    } else if let Some(def) = &exp.def_site_span
                        && !normalize_diag_file_with_pkg(ws_root, pkg_dir, &def.file_name).1
                    {
                        span_is_macro = true;
                    } else {
                        let exp_norm =
                            normalize_diag_file_with_pkg(ws_root, pkg_dir, &exp.span.file_name);
                        if (norm_file.as_str(), inside_ws) != (exp_norm.0.as_str(), exp_norm.1)
                            || span.byte_start < exp.span.byte_start
                            || span.byte_end > exp.span.byte_end
                            || (span.byte_start == 0 && span.byte_end == 0)
                        {
                            span_is_macro = true;
                        }
                    }
                }
                if span_is_macro {
                    unsafe_reason = Some(FixSkipReason::MacroExpansion);
                } else if !inside_ws && unsafe_reason != Some(FixSkipReason::MacroExpansion) {
                    unsafe_reason = Some(FixSkipReason::OutsideWorkspace);
                }
                edits.push(SpanEdit {
                    file: norm_file,
                    byte_start: span.byte_start,
                    byte_end: span.byte_end,
                    replacement: span.suggested_replacement.clone().unwrap_or_default(),
                });
            }

            out.push(FixCandidate {
                code: code.clone(),
                message: if child_msg_trimmed.is_empty() {
                    parent_msg.to_string()
                } else {
                    child_msg_trimmed.to_string()
                },
                edits,
                unsafe_reason,
            });
        }
        collect_fix_candidates_with_pkg(
            ws_root,
            pkg_dir,
            code,
            parent_msg,
            macro_backtrace_in_tree,
            &child.children,
            depth + 1,
            out,
        );
    }
}

/// Parse one deserialized `rustc` / `clippy-driver` JSON value into structured
/// diagnostics and `MachineApplicable` fix candidates, resolving external path
/// package spans against `pkg_dir` when provided.
pub(crate) fn parse_rustc_diagnostic_value_with_pkg(
    ws_root: &Path,
    pkg_dir: Option<&Path>,
    unit_label: &str,
    value: &Value,
    is_registry: bool,
    failed: bool,
) -> Option<(ParsedUnitDiag, Option<&'static str>)> {
    if value.get("$message_type").and_then(Value::as_str) != Some("diagnostic") {
        return None;
    }
    let diag: RustcDiagnostic = serde_json::from_value(value.clone()).ok()?;
    parse_rustc_diagnostic(ws_root, pkg_dir, unit_label, &diag, is_registry, failed)
}

/// Parse one deserialized `rustc` / `clippy-driver` JSON value into structured
/// diagnostics and `MachineApplicable` fix candidates.
#[allow(dead_code)]
pub(crate) fn parse_rustc_diagnostic_value(
    ws_root: &Path,
    unit_label: &str,
    value: &Value,
    is_registry: bool,
    failed: bool,
) -> Option<(ParsedUnitDiag, Option<&'static str>)> {
    parse_rustc_diagnostic_value_with_pkg(ws_root, None, unit_label, value, is_registry, failed)
}

/// Parse one raw `rustc` / `clippy-driver` JSONL line into structured
/// diagnostics and `MachineApplicable` fix candidates, resolving external path
/// package spans against `pkg_dir` when provided.
#[allow(dead_code)]
pub(crate) fn parse_rustc_jsonl_line_with_pkg(
    ws_root: &Path,
    pkg_dir: Option<&Path>,
    unit_label: &str,
    line: &str,
    is_registry: bool,
    failed: bool,
) -> Option<(ParsedUnitDiag, Option<&'static str>)> {
    let diag: RustcDiagnostic = serde_json::from_str(line).ok()?;
    if diag.message_type.as_deref() != Some("diagnostic") {
        return None;
    }
    parse_rustc_diagnostic(ws_root, pkg_dir, unit_label, &diag, is_registry, failed)
}

/// Parse one raw `rustc` / `clippy-driver` JSONL line into structured
/// diagnostics and `MachineApplicable` fix candidates.
#[allow(dead_code)]
pub(crate) fn parse_rustc_jsonl_line(
    ws_root: &Path,
    unit_label: &str,
    line: &str,
    is_registry: bool,
    failed: bool,
) -> Option<(ParsedUnitDiag, Option<&'static str>)> {
    parse_rustc_jsonl_line_with_pkg(ws_root, None, unit_label, line, is_registry, failed)
}

fn parse_rustc_diagnostic(
    ws_root: &Path,
    pkg_dir: Option<&Path>,
    unit_label: &str,
    diag: &RustcDiagnostic,
    is_registry: bool,
    failed: bool,
) -> Option<(ParsedUnitDiag, Option<&'static str>)> {
    if diag.level == "failure-note" {
        return None;
    }
    let msg_clean = strip_ansi_escapes(&diag.message);
    let msg_trimmed = msg_clean.trim();
    let code = diag
        .code
        .as_ref()
        .map(|c| c.code.clone())
        .filter(|c| !c.is_empty());
    if code.is_none() && diag.spans.is_empty() && is_summary_noise(msg_trimmed) {
        return None;
    }
    let (level, level_str) = match diag.level.as_str() {
        "warning" => (DiagnosticLevel::Warning, "warning"),
        "error" | "error: internal compiler error" => (DiagnosticLevel::Error, "error"),
        _ => return None,
    };
    if is_registry && level == DiagnosticLevel::Warning && !failed {
        return None;
    }

    let primary_span = diag
        .spans
        .iter()
        .find(|s| s.is_primary)
        .or_else(|| diag.spans.first())
        .map(|s| {
            let (file, _) = normalize_diag_file_with_pkg(ws_root, pkg_dir, &s.file_name);
            DiagnosticSpan {
                file,
                line_start: s.line_start,
                col_start: s.column_start,
                line_end: s.line_end,
                col_end: s.column_end,
                label: s.label.as_deref().map(strip_ansi_escapes),
            }
        });
    let secondary_count = diag.spans.len().saturating_sub(1);

    let mut best_suggestion: Option<(u8, &'static str, String)> = None;
    pick_best_suggestion(&diag.children, 1, &mut best_suggestion);
    let (fix_applicability, suggested_replacement) = match best_suggestion {
        Some((_, app, repl)) => (Some(app.to_string()), Some(repl)),
        None => (None, None),
    };

    let summary = DiagnosticSummary {
        level,
        code: code.clone(),
        primary_span,
        primary_message: msg_trimmed.to_string(),
        fix_applicability,
        suggested_replacement,
        secondary_count,
        duplicate_count: 1,
        unit: Some(unit_label.to_string()),
        test_diff: None,
    };

    let mut fix_candidates = Vec::new();
    if !is_registry {
        let macro_backtrace_in_tree =
            msg_clean.contains("macro_backtrace") || has_macro_backtrace(&diag.children, 1);
        collect_fix_candidates_with_pkg(
            ws_root,
            pkg_dir,
            &code,
            msg_trimmed,
            macro_backtrace_in_tree,
            &diag.children,
            1,
            &mut fix_candidates,
        );
    }

    Some((
        ParsedUnitDiag {
            diagnostics: vec![summary],
            fix_candidates,
        },
        Some(level_str),
    ))
}

/// Root-cause priority ranking for Rust compiler and test diagnostics.
/// Lower rank sorts first within the same `DiagnosticLevel`.
pub(crate) fn rust_root_error_rank(diag: &DiagnosticSummary) -> u8 {
    if diag.level == DiagnosticLevel::Warning {
        return 3;
    }
    if diag.test_diff.is_some() {
        return 1;
    }
    match diag.code.as_deref() {
        None
        | Some(
            "E0432" | "E0433" | "E0412" | "E0425" | "E0405" | "E0422" | "E0437" | "E0438" | "E0583"
            | "E0601" | "E0658" | "E0753",
        ) => 0,
        Some(
            "E0308" | "E0599" | "E0277" | "E0282" | "E0283" | "E0284" | "E0618" | "E0596" | "E0594"
            | "E0382" | "E0507",
        ) => 2,
        Some(_) => 1,
    }
}

/// Compress raw diagnostics using Rust root-cause priority ranking.
pub(crate) fn finalize_report(raw: Vec<DiagnosticSummary>) -> DiagnosticsReport {
    compress_diagnostics_ranked(raw, &rust_root_error_rank)
}

/// Error diagnostic for one structured test failure, anchored at `span`.
pub(crate) fn test_failure_diagnostic(
    diff: xqua_build::TestFailureDiff,
    span: Option<DiagnosticSpan>,
) -> DiagnosticSummary {
    DiagnosticSummary {
        level: DiagnosticLevel::Error,
        code: None,
        primary_span: span,
        primary_message: diff.message.clone(),
        fix_applicability: None,
        suggested_replacement: None,
        secondary_count: 0,
        duplicate_count: 1,
        unit: Some(diff.test.clone()),
        test_diff: Some(diff),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn test_normalize_diag_file_paths() {
        let ws = Path::new("/work/repo");
        assert_eq!(normalize_diag_file(ws, "/xq/ws"), (".".to_string(), true));
        assert_eq!(
            normalize_diag_file(ws, "/xq/ws/a/src/lib.rs"),
            ("a/src/lib.rs".to_string(), true)
        );
        assert_eq!(
            normalize_diag_file(ws, "/xq/ws/a/src/../lib.rs"),
            ("a/lib.rs".to_string(), true)
        );
        assert_eq!(
            normalize_diag_file(ws, "/xq/ws/../outside.rs"),
            ("/xq/ws/../outside.rs".to_string(), false)
        );
        assert_eq!(
            normalize_diag_file(ws, "/work/repo/crates/foo/src/main.rs"),
            ("crates/foo/src/main.rs".to_string(), true)
        );
        assert_eq!(
            normalize_diag_file(ws, "/other/vendor/bar/src/lib.rs"),
            ("/other/vendor/bar/src/lib.rs".to_string(), false)
        );
        assert_eq!(
            normalize_diag_file(ws, "<anon>"),
            ("<anon>".to_string(), false)
        );
        assert_eq!(
            normalize_diag_file(ws, "src/lib.rs"),
            ("src/lib.rs".to_string(), true)
        );
        assert_eq!(
            normalize_diag_file(ws, "../escape.rs"),
            ("../escape.rs".to_string(), false)
        );

        let win_ws = Path::new(r"C:\work\repo");
        assert_eq!(
            normalize_diag_file(win_ws, r"\\?\C:\work\repo\src\lib.rs"),
            ("src/lib.rs".to_string(), true)
        );
    }

    #[test]
    fn test_normalize_diag_file_with_pkg_and_fix_safety() {
        let ws = Path::new("/work/repo");
        let ext = Path::new("/work/ext");
        assert_eq!(
            normalize_diag_file_with_pkg(ws, Some(ext), "/xq/pkg/src/lib.rs"),
            ("../ext/src/lib.rs".to_string(), false)
        );
        assert_eq!(
            normalize_diag_file_with_pkg(ws, Some(ext), "/xq/pkg"),
            ("../ext".to_string(), false)
        );
        assert_eq!(
            normalize_diag_file_with_pkg(ws, Some(ext), "/xq/pkg/../escape.rs"),
            ("/xq/pkg/../escape.rs".to_string(), false)
        );
        assert_eq!(
            normalize_diag_file_with_pkg(ws, None, "/xq/pkg/src/lib.rs"),
            ("/xq/pkg/src/lib.rs".to_string(), false)
        );
        assert_eq!(
            normalize_diag_file_with_pkg(ws, Some(ext), "src/lib.rs"),
            ("../ext/src/lib.rs".to_string(), false)
        );
        assert_eq!(
            normalize_diag_file_with_pkg(ws, Some(ext), "../escape.rs"),
            ("../escape.rs".to_string(), false)
        );

        for span_path in ["/xq/pkg/src/lib.rs", "src/lib.rs"] {
            let ext_diag = json!({
                "$message_type": "diagnostic",
                "message": "unused variable",
                "code": {"code": "unused_variables"},
                "level": "warning",
                "spans": [{
                    "file_name": span_path,
                    "line_start": 1,
                    "line_end": 1,
                    "column_start": 9,
                    "column_end": 10,
                    "is_primary": true
                }],
                "children": [{
                    "message": "prefix with underscore",
                    "level": "help",
                    "spans": [{
                        "file_name": span_path,
                        "byte_start": 10,
                        "byte_end": 11,
                        "line_start": 1,
                        "line_end": 1,
                        "column_start": 9,
                        "column_end": 10,
                        "is_primary": true,
                        "suggested_replacement": "_x",
                        "suggestion_applicability": "MachineApplicable"
                    }],
                    "children": []
                }]
            });
            let (parsed, _) = parse_rustc_diagnostic_value_with_pkg(
                ws,
                Some(ext),
                "ext 0.1.0 (lib)",
                &ext_diag,
                false,
                false,
            )
            .unwrap();
            assert_eq!(
                parsed.diagnostics[0]
                    .primary_span
                    .as_ref()
                    .map(|s| s.file.as_str()),
                Some("../ext/src/lib.rs"),
                "{span_path}"
            );
            assert_eq!(parsed.fix_candidates.len(), 1, "{span_path}");
            assert_eq!(
                parsed.fix_candidates[0].unsafe_reason,
                Some(FixSkipReason::OutsideWorkspace),
                "{span_path}"
            );
        }
    }

    #[test]
    fn test_noise_stripping_and_registry_suppression() {
        let ws = Path::new("/work/repo");
        let noise_lines = [
            json!({
                "$message_type": "diagnostic",
                "message": "aborting due to 2 previous errors",
                "code": null,
                "level": "error",
                "spans": [],
                "children": []
            }),
            json!({
                "$message_type": "diagnostic",
                "message": "For more information about an error, try `rustc --explain E0425`.",
                "code": null,
                "level": "failure-note",
                "spans": [],
                "children": []
            }),
            json!({
                "$message_type": "diagnostic",
                "message": "3 warnings emitted",
                "code": null,
                "level": "warning",
                "spans": [],
                "children": []
            }),
            json!({
                "$message_type": "diagnostic",
                "message": "could not compile `foo` (lib) due to 1 previous error",
                "code": null,
                "level": "error",
                "spans": [],
                "children": []
            }),
        ];
        for line in noise_lines {
            assert!(
                parse_rustc_jsonl_line(ws, "a 0.1.0 (lib)", &line.to_string(), false, true)
                    .is_none(),
                "expected noise line to be filtered: {line}"
            );
        }

        let reg_warn = json!({
            "$message_type": "diagnostic",
            "message": "unused variable: `x`",
            "code": {"code": "unused_variables"},
            "level": "warning",
            "spans": [{"file_name": "/vendor/dep/src/lib.rs", "line_start": 1, "line_end": 1, "column_start": 5, "column_end": 6, "is_primary": true}],
            "children": []
        });
        assert!(
            parse_rustc_jsonl_line(ws, "dep 0.1.0 (lib)", &reg_warn.to_string(), true, false)
                .is_none()
        );
        assert!(
            parse_rustc_jsonl_line(ws, "dep 0.1.0 (lib)", &reg_warn.to_string(), true, true)
                .is_some()
        );
    }

    #[test]
    fn test_macro_expansion_and_outside_workspace_filtering() {
        let ws = Path::new("/work/repo");
        // Derive / attribute macro expansion is rejected as MacroExpansion.
        let derive_diag = json!({
            "$message_type": "diagnostic",
            "message": "cannot find trait `Clone`",
            "code": {"code": "E0405"},
            "level": "error",
            "spans": [],
            "children": [{
                "message": "consider importing",
                "level": "help",
                "spans": [{
                    "file_name": "/xq/ws/src/lib.rs",
                    "byte_start": 10,
                    "byte_end": 15,
                    "line_start": 2,
                    "line_end": 2,
                    "column_start": 3,
                    "column_end": 8,
                    "is_primary": true,
                    "suggested_replacement": "use std::clone::Clone;\n",
                    "suggestion_applicability": "MachineApplicable",
                    "expansion": {
                        "span": {"file_name": "/xq/ws/src/lib.rs", "byte_start": 0, "byte_end": 20},
                        "macro_decl_name": "#[derive]",
                        "def_site_span": null
                    }
                }],
                "children": []
            }]
        });
        let (parsed, level) =
            parse_rustc_jsonl_line(ws, "a 0.1.0 (lib)", &derive_diag.to_string(), false, true)
                .unwrap();
        assert_eq!(level, Some("error"));
        assert_eq!(parsed.fix_candidates.len(), 1);
        assert_eq!(
            parsed.fix_candidates[0].unsafe_reason,
            Some(FixSkipReason::MacroExpansion)
        );

        // External crate def_site_span is rejected as MacroExpansion.
        let ext_macro_diag = json!({
            "$message_type": "diagnostic",
            "message": "unnecessary return",
            "code": {"code": "clippy::needless_return"},
            "level": "warning",
            "spans": [],
            "children": [{
                "message": "remove `return`",
                "level": "help",
                "spans": [{
                    "file_name": "/xq/ws/src/lib.rs",
                    "byte_start": 25,
                    "byte_end": 32,
                    "line_start": 4,
                    "line_end": 4,
                    "column_start": 5,
                    "column_end": 12,
                    "is_primary": true,
                    "suggested_replacement": "1",
                    "suggestion_applicability": "MachineApplicable",
                    "expansion": {
                        "span": {"file_name": "/xq/ws/src/lib.rs", "byte_start": 20, "byte_end": 40},
                        "macro_decl_name": "my_macro!",
                        "def_site_span": {"file_name": "/vendor/other/src/lib.rs", "byte_start": 1, "byte_end": 5}
                    }
                }],
                "children": []
            }]
        });
        let (parsed, _) = parse_rustc_jsonl_line(
            ws,
            "a 0.1.0 (lib)",
            &ext_macro_diag.to_string(),
            false,
            false,
        )
        .unwrap();
        assert_eq!(
            parsed.fix_candidates[0].unsafe_reason,
            Some(FixSkipReason::MacroExpansion)
        );

        // Outside-workspace path without macro expansion is marked OutsideWorkspace.
        let outside_diag = json!({
            "$message_type": "diagnostic",
            "message": "unused variable",
            "code": {"code": "unused_variables"},
            "level": "warning",
            "spans": [],
            "children": [{
                "message": "prefix with underscore",
                "level": "help",
                "spans": [{
                    "file_name": "/external/path/src/lib.rs",
                    "byte_start": 10,
                    "byte_end": 11,
                    "line_start": 1,
                    "line_end": 1,
                    "column_start": 9,
                    "column_end": 10,
                    "is_primary": true,
                    "suggested_replacement": "_x",
                    "suggestion_applicability": "MachineApplicable"
                }],
                "children": []
            }]
        });
        let (parsed, _) =
            parse_rustc_jsonl_line(ws, "a 0.1.0 (lib)", &outside_diag.to_string(), false, false)
                .unwrap();
        assert_eq!(
            parsed.fix_candidates[0].unsafe_reason,
            Some(FixSkipReason::OutsideWorkspace)
        );

        // Clean workspace MachineApplicable multi-span candidate has unsafe_reason == None.
        let clean_diag = json!({
            "$message_type": "diagnostic",
            "message": "unused imports",
            "code": {"code": "unused_imports"},
            "level": "warning",
            "spans": [{"file_name": "/xq/ws/src/lib.rs", "line_start": 1, "line_end": 1, "column_start": 5, "column_end": 10, "is_primary": true}],
            "children": [{
                "message": "remove unused imports",
                "level": "help",
                "spans": [
                    {
                        "file_name": "/xq/ws/src/lib.rs",
                        "byte_start": 0,
                        "byte_end": 12,
                        "line_start": 1,
                        "line_end": 1,
                        "column_start": 1,
                        "column_end": 13,
                        "is_primary": true,
                        "suggested_replacement": "",
                        "suggestion_applicability": "MachineApplicable"
                    },
                    {
                        "file_name": "/xq/ws/src/lib.rs",
                        "byte_start": 13,
                        "byte_end": 25,
                        "line_start": 2,
                        "line_end": 2,
                        "column_start": 1,
                        "column_end": 13,
                        "is_primary": true,
                        "suggested_replacement": "",
                        "suggestion_applicability": "MachineApplicable"
                    }
                ],
                "children": []
            }]
        });
        let (parsed, _) =
            parse_rustc_jsonl_line(ws, "a 0.1.0 (lib)", &clean_diag.to_string(), false, false)
                .unwrap();
        assert_eq!(parsed.fix_candidates.len(), 1);
        assert_eq!(parsed.fix_candidates[0].unsafe_reason, None);
        assert_eq!(parsed.fix_candidates[0].edits.len(), 2);
    }

    #[test]
    fn test_root_cause_ranking_order() {
        let mk = |code: Option<&str>, level: DiagnosticLevel, line: u32| DiagnosticSummary {
            level,
            code: code.map(str::to_string),
            primary_span: Some(DiagnosticSpan {
                file: "src/lib.rs".to_string(),
                line_start: line,
                col_start: 1,
                line_end: line,
                col_end: 2,
                label: None,
            }),
            primary_message: format!("msg {line}"),
            fix_applicability: None,
            suggested_replacement: None,
            secondary_count: 0,
            duplicate_count: 1,
            unit: Some("a 0.1.0 (lib)".to_string()),
            test_diff: None,
        };
        let report = finalize_report(vec![
            mk(Some("unused_variables"), DiagnosticLevel::Warning, 1),
            mk(Some("E0308"), DiagnosticLevel::Error, 2),
            mk(Some("E0425"), DiagnosticLevel::Error, 3),
            mk(None, DiagnosticLevel::Error, 4),
        ]);
        let codes: Vec<Option<&str>> = report.items.iter().map(|d| d.code.as_deref()).collect();
        assert_eq!(
            codes,
            vec![Some("E0425"), None, Some("E0308"), Some("unused_variables")]
        );
    }
}
