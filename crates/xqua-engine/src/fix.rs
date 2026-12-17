//! Transactional `xqua fix --machine-applicable` execution engine.
//!
//! Runs language-neutral check/lint passes via caller-injected `pass_runner`
//! (which owns WAL framing and lock-deadline renewal), validates and applies
//! non-overlapping machine-applicable edits atomically, verifies the result,
//! and rolls back the shared [`WorkspaceFixTransaction`] on any regression,
//! apply error, snapshot budget overflow, pass failure, or cancellation.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use xqua_build::{DiagnosticsReport, ProcessOutcome, RawEditRange, RawFixCandidate};
use xqua_os::{Error, Host, Result, SandboxMode};

use crate::{
    diag::{FixCandidate, FixSkipReason, SpanEdit},
    exec::EngineRun,
};

/// Maximum edit batches per `xqua fix` invocation (plus at most one final
/// verification check pass).
pub const MAX_FIX_ITERATIONS: usize = 4;

/// Maximum total pre-modification bytes retained in a single `xqua fix` snapshot ledger.
pub const MAX_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;

/// Language-neutral outcome of one check/lint pass inside `xqua fix`.
#[derive(Clone, Debug)]
pub struct FixPassOutcome {
    pub exit: i32,
    /// `"ok"`, `"failed"`, `"cancelled"`, or `"signaled"` (Rust passes keep the engine state).
    pub state: String,
    pub diagnostics: DiagnosticsReport,
    pub fix_candidates: Vec<FixCandidate>,
}

impl From<EngineRun> for FixPassOutcome {
    fn from(run: EngineRun) -> Self {
        Self {
            exit: run.exit,
            state: run.state.to_string(),
            diagnostics: run.diagnostics,
            fix_candidates: run.fix_candidates,
        }
    }
}

impl FixPassOutcome {
    /// Fold the tool outcomes of one non-Rust pass into a pass result.
    ///
    /// A pending termination request wins over every tool outcome so the
    /// transaction rolls back even when the child itself exited cleanly.
    pub(crate) fn from_tools(
        outcomes: &[ProcessOutcome],
        diagnostics: DiagnosticsReport,
        mut fix_candidates: Vec<FixCandidate>,
    ) -> Self {
        let cancelled = xqua_os::termination_requested()
            || outcomes
                .iter()
                .any(|o| matches!(o, ProcessOutcome::Cancelled));
        let signaled = outcomes
            .iter()
            .find(|o| matches!(o, ProcessOutcome::Signaled { .. }));
        let tool_exit = outcomes
            .iter()
            .map(|o| o.exit_code())
            .find(|&code| code != 0)
            .unwrap_or(0);
        let (state, exit) = if cancelled {
            ("cancelled", 130)
        } else if let Some(sig) = signaled {
            ("signaled", sig.exit_code())
        } else if diagnostics.errors > 0 {
            ("failed", 101)
        } else if tool_exit != 0 && diagnostics.items.is_empty() {
            ("failed", tool_exit)
        } else {
            ("ok", 0)
        };
        if state != "ok" && state != "failed" {
            fix_candidates.clear();
        }
        let mut diagnostics = diagnostics;
        diagnostics.machine_applicable_fixes = fix_candidates
            .iter()
            .filter(|c| c.unsafe_reason.is_none())
            .count();
        Self {
            exit,
            state: state.to_string(),
            diagnostics,
            fix_candidates,
        }
    }
}

/// Sum two compressed reports without recompressing (item caps would undercount).
pub(crate) fn merge_reports(mut a: DiagnosticsReport, b: DiagnosticsReport) -> DiagnosticsReport {
    a.total_raw += b.total_raw;
    a.errors += b.errors;
    a.warnings += b.warnings;
    a.deduplicated += b.deduplicated;
    a.suppressed_cascade += b.suppressed_cascade;
    a.machine_applicable_fixes += b.machine_applicable_fixes;
    a.items.extend(b.items);
    a
}

/// Shared multi-phase snapshot ledger so polyglot `xqua fix --eco all` rolls back
/// all modified files atomically if any later ecosystem phase rolls back or errors.
///
/// The first pre-modification snapshot per canonical path wins across every
/// iteration and ecosystem phase.
#[derive(Debug, Default)]
pub struct WorkspaceFixTransaction {
    snapshots: BTreeMap<PathBuf, FileSnapshot>,
    total_bytes: usize,
}

impl WorkspaceFixTransaction {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.snapshots.is_empty()
    }

    /// Original bytes retained so far.
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Record `bytes` as the original content of `abs_path` unless already recorded.
    pub fn record_original(
        &mut self,
        abs_path: PathBuf,
        bytes: &[u8],
        unix_mode: u32,
    ) -> Result<()> {
        if self.snapshots.contains_key(&abs_path) {
            return Ok(());
        }
        let total = self.total_bytes.saturating_add(bytes.len());
        if total > MAX_SNAPSHOT_BYTES {
            return Err(Error::operational(
                "fix.snapshot_budget_exceeded",
                format!(
                    "snapshot ledger would retain {total} bytes (cap {MAX_SNAPSHOT_BYTES}) at {}",
                    abs_path.display()
                ),
            ));
        }
        self.total_bytes = total;
        self.snapshots.insert(
            abs_path,
            FileSnapshot {
                bytes: bytes.to_vec(),
                unix_mode,
            },
        );
        Ok(())
    }

    /// Bytes a batch would add to the ledger (files already recorded are free).
    fn pending_bytes<'a>(&self, batch: impl Iterator<Item = &'a CachedFile>) -> usize {
        batch
            .filter(|c| !self.snapshots.contains_key(&c.abs_path))
            .map(|c| c.bytes.len())
            .fold(0usize, usize::saturating_add)
    }

    /// Restore every recorded file to its original bytes and mode.
    pub fn rollback_all(&self, host: &Host<'_>) -> Result<()> {
        restore_snapshot(host, &self.snapshots)
    }
}

/// Maps ecosystem-relative paths onto `[scope].protected` globs.
///
/// Protected globs match paths relative to `scope_root` (repo or session
/// ceiling), while linters and formatters report paths relative to the
/// ecosystem root (`frontend/` for `frontend/src/a.ts`).
pub struct FixScope<'a> {
    protected: &'a dyn Fn(&str) -> bool,
    prefix: String,
}

impl<'a> FixScope<'a> {
    pub fn new(
        host: &Host<'_>,
        eco_ws_root: &Path,
        scope_root: &Path,
        protected: &'a dyn Fn(&str) -> bool,
    ) -> Result<Self> {
        let canon = |p: &Path, code: &'static str| {
            host.fs
                .canonicalize(p)
                .map(xqua_os::simplify_windows_verbatim)
                .map_err(|e| Error::from_io(code, e))
        };
        let eco = canon(eco_ws_root, "fix.ws_root")?;
        let scope = canon(scope_root, "fix.scope_root")?;
        let prefix = eco
            .strip_prefix(&scope)
            .ok()
            .and_then(path_rel_posix)
            .ok_or_else(|| {
                Error::operational(
                    "fix.scope_root",
                    format!(
                        "{} is outside the fix scope {}",
                        eco.display(),
                        scope.display()
                    ),
                )
            })?;
        Ok(Self { protected, prefix })
    }

    /// `eco_rel` (POSIX, relative to the ecosystem root) matches `[scope].protected`.
    pub fn is_protected(&self, eco_rel: &str) -> bool {
        if self.prefix.is_empty() {
            (self.protected)(eco_rel)
        } else {
            (self.protected)(&format!("{}/{eco_rel}", self.prefix))
        }
    }
}

/// Candidate that only counts a protected file toward `skipped_protected`.
pub(crate) fn protected_placeholder(rel: &str) -> FixCandidate {
    FixCandidate {
        code: None,
        message: format!("protected: {rel}"),
        edits: Vec::new(),
        unsafe_reason: Some(FixSkipReason::Protected),
    }
}

/// Candidate that only counts an unusable file toward `skipped_invalid`.
pub(crate) fn invalid_placeholder(rel: &str) -> FixCandidate {
    FixCandidate {
        code: None,
        message: format!("skipped: {rel}"),
        edits: Vec::new(),
        unsafe_reason: Some(FixSkipReason::InvalidSpan),
    }
}

/// Single minimal `SpanEdit` turning `old` into `new`, or `None` when equal.
///
/// Trims the common prefix and suffix on UTF-8 char boundaries.
pub(crate) fn minimal_edit(rel: &str, old: &str, new: &str) -> Option<SpanEdit> {
    if old == new {
        return None;
    }
    let mut start = old
        .bytes()
        .zip(new.bytes())
        .take_while(|(a, b)| a == b)
        .count();
    while !old.is_char_boundary(start) || !new.is_char_boundary(start) {
        start -= 1;
    }
    let max_suffix = (old.len() - start).min(new.len() - start);
    let mut suffix = old.as_bytes()[start..]
        .iter()
        .rev()
        .zip(new.as_bytes()[start..].iter().rev())
        .take(max_suffix)
        .take_while(|(a, b)| a == b)
        .count();
    while !old.is_char_boundary(old.len() - suffix) || !new.is_char_boundary(new.len() - suffix) {
        suffix -= 1;
    }
    Some(SpanEdit {
        file: rel.to_string(),
        byte_start: start,
        byte_end: old.len() - suffix,
        replacement: new[start..new.len() - suffix].to_string(),
    })
}

/// Byte offset of every line start: `0`, then the byte after each `\n`,
/// `\r\n`, or standalone `\r`. A trailing terminator yields an empty last line.
fn line_starts(text: &str) -> Vec<usize> {
    let bytes = text.as_bytes();
    let mut starts = vec![0];
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\n' => starts.push(i + 1),
            b'\r' => {
                if bytes.get(i + 1) == Some(&b'\n') {
                    i += 1;
                }
                starts.push(i + 1);
            }
            _ => {}
        }
        i += 1;
    }
    starts
}

fn char_coord_with_index(text: &str, starts: &[usize], row: u32, col: u32) -> Option<usize> {
    let (row, col) = (row as usize, col as usize);
    if row == 0 || col == 0 {
        return None;
    }
    let start = *starts.get(row - 1)?;
    let end = match starts.get(row) {
        Some(&next) => {
            let head = &text.as_bytes()[..next];
            if head.ends_with(b"\r\n") {
                next - 2
            } else {
                next - 1
            }
        }
        None => text.len(),
    };
    text[start..end]
        .char_indices()
        .map(|(i, _)| start + i)
        .chain(std::iter::once(end))
        .nth(col - 1)
}

/// Convert a Ruff `1`-based `(row, column)` Unicode scalar coordinate into a UTF-8
/// byte offset. `column == chars + 1` addresses the line terminator (or `text.len()`
/// on the last line); `(N + 1, 1)` after a trailing newline addresses `text.len()`.
/// Any other out-of-range coordinate returns `None`.
pub fn resolve_char_coord_to_byte_offset(text: &str, row: u32, col: u32) -> Option<usize> {
    char_coord_with_index(text, &line_starts(text), row, col)
}

/// Resolve parsed linter edits into validated UTF-8 byte-span [`FixCandidate`]s.
///
/// Paths are relative to `eco_ws_root`. Char coordinates are converted against
/// the current file bytes; a candidate with any unresolvable edit or with
/// pairwise-overlapping edits is marked [`FixSkipReason::InvalidSpan`] so raw
/// tool coordinates never reach `String::replace_range`.
pub fn resolve_raw_fix_candidates(
    host: &Host<'_>,
    eco_ws_root: &Path,
    raw: Vec<RawFixCandidate>,
) -> Vec<FixCandidate> {
    let mut texts: BTreeMap<String, Option<(String, Vec<usize>)>> = BTreeMap::new();
    let mut out = Vec::with_capacity(raw.len());
    for cand in raw {
        let mut edits = Vec::with_capacity(cand.edits.len());
        let mut reason: Option<FixSkipReason> = None;
        for edit in cand.edits {
            if !is_valid_rel_posix(&edit.file) {
                reason = pick_higher_reject(reason, FixSkipReason::InvalidSpan);
                continue;
            }
            let (byte_start, byte_end) = match edit.range {
                RawEditRange::ByteSpan {
                    byte_start,
                    byte_end,
                } => (byte_start, byte_end),
                RawEditRange::OneBasedChar {
                    row_start,
                    col_start,
                    row_end,
                    col_end,
                } => {
                    let entry = texts.entry(edit.file.clone()).or_insert_with(|| {
                        let abs = join_rel(eco_ws_root, &edit.file);
                        if host.fs.is_symlink(&abs).unwrap_or(true) {
                            return None;
                        }
                        let text = String::from_utf8(host.fs.read(&abs).ok()?).ok()?;
                        let starts = line_starts(&text);
                        Some((text, starts))
                    });
                    let resolved = entry.as_ref().and_then(|(text, starts)| {
                        Some((
                            char_coord_with_index(text, starts, row_start, col_start)?,
                            char_coord_with_index(text, starts, row_end, col_end)?,
                        ))
                    });
                    match resolved {
                        Some(pair) => pair,
                        None => {
                            reason = pick_higher_reject(reason, FixSkipReason::InvalidSpan);
                            continue;
                        }
                    }
                }
            };
            if byte_start > byte_end {
                reason = pick_higher_reject(reason, FixSkipReason::InvalidSpan);
                continue;
            }
            edits.push(SpanEdit {
                file: edit.file,
                byte_start,
                byte_end,
                replacement: edit.replacement,
            });
        }
        let self_overlap = edits.iter().enumerate().any(|(i, a)| {
            edits[i + 1..].iter().any(|b| {
                a.file == b.file
                    && intervals_conflict(a.byte_start, a.byte_end, b.byte_start, b.byte_end)
            })
        });
        if self_overlap {
            reason = pick_higher_reject(reason, FixSkipReason::InvalidSpan);
        }
        out.push(FixCandidate {
            code: cand.code,
            message: cand.message,
            edits,
            unsafe_reason: reason,
        });
    }
    out
}

/// Final report returned by [`run_fix`] and serialized into `--json` / MCP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixReport {
    pub dry_run: bool,
    #[serde(default)]
    pub lint: bool,
    pub clippy: bool,
    pub iterations: usize,
    pub pre_errors: usize,
    pub pre_warnings: usize,
    pub post_errors: usize,
    pub post_warnings: usize,
    pub fixes_applied: usize,
    pub planned_fixes: usize,
    pub files_modified: Vec<String>,
    pub planned_files: Vec<String>,
    pub skipped_protected: usize,
    pub skipped_conflicts: usize,
    pub skipped_macro: usize,
    pub skipped_invalid: usize,
    pub rolled_back: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub exit: i32,
    pub diagnostics: DiagnosticsReport,
}

/// Options controlling transactional [`run_fix`].
#[derive(Clone, Debug)]
pub struct FixOptions {
    pub machine_applicable: bool,
    pub clippy: bool,
    pub dry_run: bool,
    pub json_output: bool,
    pub sandbox_mode: SandboxMode,
}

#[derive(Clone, Debug)]
struct FileSnapshot {
    bytes: Vec<u8>,
    unix_mode: u32,
}

#[derive(Clone, Debug)]
struct CachedFile {
    abs_path: PathBuf,
    bytes: Vec<u8>,
    unix_mode: u32,
    protected: bool,
}

fn restore_snapshot(host: &Host<'_>, snapshot: &BTreeMap<PathBuf, FileSnapshot>) -> Result<()> {
    for (abs_path, snap) in snapshot {
        let tmp_dir = abs_path.parent().unwrap_or_else(|| Path::new("."));
        xqua_os::atomic_write_mode(host.fs, tmp_dir, abs_path, &snap.bytes, snap.unix_mode)
            .map_err(|e| {
                Error::invariant(
                    "fix.rollback_failed",
                    format!("failed to restore {}: {e}", abs_path.display()),
                )
            })?;
    }
    Ok(())
}

fn intervals_conflict(s1: usize, e1: usize, s2: usize, e2: usize) -> bool {
    if s1 == e1 && s2 == e2 {
        s1 == s2
    } else if s1 == e1 {
        s2 <= s1 && s1 <= e2
    } else if s2 == e2 {
        s1 <= s2 && s2 <= e1
    } else {
        s1 < e2 && s2 < e1
    }
}

pub(crate) fn is_valid_rel_posix(rel: &str) -> bool {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\0')
        || rel.contains('\\')
        || (rel.len() >= 2 && rel.as_bytes()[0].is_ascii_alphabetic() && rel.as_bytes()[1] == b':')
    {
        return false;
    }
    !rel.split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

fn join_rel(base: &Path, rel: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for seg in rel.split('/') {
        out.push(seg);
    }
    out
}

fn path_rel_posix(rel: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => {
                parts.push(seg.to_str()?.to_string());
            }
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    Some(parts.join("/"))
}

fn reject_rank(reason: FixSkipReason) -> u8 {
    match reason {
        FixSkipReason::Protected => 3,
        FixSkipReason::InvalidSpan | FixSkipReason::Symlink | FixSkipReason::OutsideWorkspace => 2,
        FixSkipReason::Conflict => 1,
        FixSkipReason::MacroExpansion => 0,
    }
}

fn pick_higher_reject(
    current: Option<FixSkipReason>,
    next: FixSkipReason,
) -> Option<FixSkipReason> {
    match current {
        Some(existing) if reject_rank(existing) >= reject_rank(next) => Some(existing),
        _ => Some(next),
    }
}

fn cancelled_err(rolled_back: bool) -> Error {
    if rolled_back {
        Error::new(
            "run.cancelled",
            130,
            "cancelled during xqua fix; workspace changes rolled back",
        )
    } else {
        Error::new("run.cancelled", 130, "cancelled during xqua fix")
    }
}

fn cancel_and_rollback(host: &Host<'_>, tx: &WorkspaceFixTransaction) -> Result<FixReport> {
    let had_changes = !tx.is_empty();
    if had_changes {
        tx.rollback_all(host)?;
    }
    Err(cancelled_err(had_changes))
}

fn run_checked_pass(
    host: &Host<'_>,
    tx: &WorkspaceFixTransaction,
    pass_runner: &mut dyn FnMut() -> Result<FixPassOutcome>,
) -> Result<FixPassOutcome> {
    match pass_runner() {
        Ok(run) => {
            if run.state == "cancelled" || xqua_os::termination_requested() {
                let had_changes = !tx.is_empty();
                if had_changes {
                    tx.rollback_all(host)?;
                }
                return Err(cancelled_err(had_changes));
            }
            if run.state == "signaled" {
                if !tx.is_empty() {
                    tx.rollback_all(host)?;
                }
                return Err(Error::new(
                    "run.signaled",
                    run.exit,
                    format!("check pass terminated with signal exit {}", run.exit),
                ));
            }
            Ok(run)
        }
        Err(err) => {
            if !tx.is_empty() {
                tx.rollback_all(host)?;
            }
            Err(err)
        }
    }
}

type CandidateDedupKey = (Vec<(String, usize, usize, String)>, Option<String>, String);

fn dedup_and_sort_candidates(raw: Vec<FixCandidate>) -> Vec<FixCandidate> {
    let mut seen: BTreeSet<CandidateDedupKey> = BTreeSet::new();
    let mut unique = Vec::with_capacity(raw.len());
    for cand in raw {
        let key = (
            cand.edits
                .iter()
                .map(|e| {
                    (
                        e.file.clone(),
                        e.byte_start,
                        e.byte_end,
                        e.replacement.clone(),
                    )
                })
                .collect(),
            cand.code.clone(),
            cand.message.clone(),
        );
        if seen.insert(key) {
            unique.push(cand);
        }
    }
    unique.sort_by(|a, b| {
        let a_key = a
            .edits
            .first()
            .map(|e| {
                (
                    e.file.as_str(),
                    e.byte_start,
                    e.byte_end,
                    e.replacement.as_str(),
                )
            })
            .unwrap_or(("", 0, 0, ""));
        let b_key = b
            .edits
            .first()
            .map(|e| {
                (
                    e.file.as_str(),
                    e.byte_start,
                    e.byte_end,
                    e.replacement.as_str(),
                )
            })
            .unwrap_or(("", 0, 0, ""));
        a_key
            .cmp(&b_key)
            .then_with(|| a.message.cmp(&b.message))
            .then_with(|| a.code.cmp(&b.code))
    });
    unique
}

#[allow(clippy::too_many_arguments)]
fn load_cached_file<'a>(
    host: &Host<'_>,
    ws_root: &Path,
    canon_ws_root: &Path,
    canon_scope_root: &Path,
    protected_checker: &dyn Fn(&str) -> bool,
    file_cache: &'a mut BTreeMap<String, std::result::Result<CachedFile, FixSkipReason>>,
    rel: &str,
) -> std::result::Result<&'a CachedFile, FixSkipReason> {
    if !file_cache.contains_key(rel) {
        let loaded = (|| -> std::result::Result<CachedFile, FixSkipReason> {
            if !is_valid_rel_posix(rel) {
                return Err(FixSkipReason::InvalidSpan);
            }
            let abs_path = join_rel(ws_root, rel);
            match host.fs.is_symlink(&abs_path) {
                Ok(true) => return Err(FixSkipReason::Symlink),
                Ok(false) => {}
                Err(_) => return Err(FixSkipReason::InvalidSpan),
            }
            match host.fs.is_regular_file(&abs_path) {
                Ok(true) => {}
                Ok(false) | Err(_) => return Err(FixSkipReason::InvalidSpan),
            }
            let canon_abs = host
                .fs
                .canonicalize(&abs_path)
                .map(xqua_os::simplify_windows_verbatim)
                .map_err(|_| FixSkipReason::InvalidSpan)?;
            let expected_canon = xqua_os::simplify_windows_verbatim(join_rel(canon_ws_root, rel));
            if canon_abs != expected_canon {
                return Err(FixSkipReason::OutsideWorkspace);
            }
            let Ok(scope_rel_path) = canon_abs.strip_prefix(canon_scope_root) else {
                return Err(FixSkipReason::OutsideWorkspace);
            };
            let Some(scope_rel) = path_rel_posix(scope_rel_path) else {
                return Err(FixSkipReason::OutsideWorkspace);
            };
            let meta = host
                .fs
                .metadata(&abs_path)
                .map_err(|_| FixSkipReason::InvalidSpan)?;
            if meta.readonly {
                return Err(FixSkipReason::InvalidSpan);
            }
            let protected = protected_checker(&scope_rel);
            let bytes = host
                .fs
                .read(&abs_path)
                .map_err(|_| FixSkipReason::InvalidSpan)?;
            let unix_mode = host.fs.file_mode(&abs_path).ok().flatten().unwrap_or(0o644);
            Ok(CachedFile {
                abs_path,
                bytes,
                unix_mode,
                protected,
            })
        })();
        file_cache.insert(rel.to_string(), loaded);
    }
    file_cache
        .get(rel)
        .expect("cached entry inserted")
        .as_ref()
        .map_err(|r| *r)
}

#[allow(clippy::too_many_arguments)]
fn build_rollback_report(
    opts: &FixOptions,
    iterations: usize,
    pre_errors: usize,
    pre_warnings: usize,
    post_errors: usize,
    post_warnings: usize,
    skipped_protected: usize,
    skipped_conflicts: usize,
    skipped_macro: usize,
    skipped_invalid: usize,
    reason: &'static str,
    error_code: &'static str,
    diagnostics: DiagnosticsReport,
) -> FixReport {
    FixReport {
        dry_run: opts.dry_run,
        lint: opts.clippy,
        clippy: opts.clippy,
        iterations,
        pre_errors,
        pre_warnings,
        post_errors,
        post_warnings,
        fixes_applied: 0,
        planned_fixes: 0,
        files_modified: Vec::new(),
        planned_files: Vec::new(),
        skipped_protected,
        skipped_conflicts,
        skipped_macro,
        skipped_invalid,
        rolled_back: true,
        rollback_reason: Some(reason.to_string()),
        error_code: Some(error_code.to_string()),
        exit: 2,
        diagnostics,
    }
}

/// Execute transactional Rust `xqua fix` over `pass_runner` (`Mode::Check` or `Mode::Clippy`)
/// with a fresh [`WorkspaceFixTransaction`].
pub fn run_fix(
    host: &Host<'_>,
    ws_root: &Path,
    scope_root: &Path,
    opts: &FixOptions,
    protected_checker: &dyn Fn(&str) -> bool,
    pass_runner: &mut dyn FnMut() -> Result<EngineRun>,
) -> Result<FixReport> {
    let mut tx = WorkspaceFixTransaction::new();
    run_fix_with_transaction(
        host,
        ws_root,
        scope_root,
        opts,
        &mut tx,
        protected_checker,
        &mut || pass_runner().map(FixPassOutcome::from),
    )
}

/// Execute one transactional `xqua fix` ecosystem phase over `pass_runner`.
///
/// Lock-ordering invariant:
/// - Caller must hold zero intel (`31`/`32`) or engine (`19..35`) locks on entry.
/// - Each pass drops all engine/ecosystem locks before returning, before any
///   workspace file is read for patching, snapshotted, written, or rolled back.
/// - `ws_root` is the ecosystem root that candidate paths are relative to;
///   `protected_checker` receives the path relative to `scope_root` (the session
///   or repo ceiling) using POSIX `/` separators.
/// - Every rollback (regression, apply failure, snapshot budget, pass error,
///   signal, cancellation) restores the whole shared `tx`, including files
///   modified by earlier ecosystem phases of the same invocation.
pub fn run_fix_with_transaction(
    host: &Host<'_>,
    ws_root: &Path,
    scope_root: &Path,
    opts: &FixOptions,
    tx: &mut WorkspaceFixTransaction,
    protected_checker: &dyn Fn(&str) -> bool,
    pass_runner: &mut dyn FnMut() -> Result<FixPassOutcome>,
) -> Result<FixReport> {
    if !opts.machine_applicable {
        return Err(Error::usage(
            "fix.mode_unsupported",
            "xqua fix requires --machine-applicable in this release",
        ));
    }
    xqua_os::install_termination_flag();
    let canon_ws_root = xqua_os::simplify_windows_verbatim(
        host.fs
            .canonicalize(ws_root)
            .map_err(|e| Error::from_io("fix.ws_root", e))?,
    );
    let canon_scope_root = xqua_os::simplify_windows_verbatim(
        host.fs
            .canonicalize(scope_root)
            .map_err(|e| Error::from_io("fix.scope_root", e))?,
    );

    let mut modified_rel_set: BTreeSet<String> = BTreeSet::new();
    let mut pre_errors = 0usize;
    let mut prev_errors = 0usize;
    let mut pre_warnings = 0usize;
    let mut fixes_applied = 0usize;
    let mut planned_fixes = 0usize;
    let mut planned_files: Vec<String> = Vec::new();
    let mut applied_iterations = 0usize;
    let mut skipped_protected = 0usize;
    let mut skipped_conflicts = 0usize;
    let mut skipped_macro = 0usize;
    let mut skipped_invalid = 0usize;
    let mut last_run: Option<FixPassOutcome> = None;

    for iter in 1..=MAX_FIX_ITERATIONS {
        if xqua_os::termination_requested() {
            return cancel_and_rollback(host, tx);
        }

        let mut run = run_checked_pass(host, tx, pass_runner)?;
        if iter == 1 {
            pre_errors = run.diagnostics.errors;
            prev_errors = pre_errors;
            pre_warnings = run.diagnostics.warnings;
        } else {
            if run.diagnostics.errors > pre_errors || run.diagnostics.errors > prev_errors {
                tx.rollback_all(host)?;
                return Ok(build_rollback_report(
                    opts,
                    applied_iterations,
                    pre_errors,
                    pre_warnings,
                    run.diagnostics.errors,
                    run.diagnostics.warnings,
                    skipped_protected,
                    skipped_conflicts,
                    skipped_macro,
                    skipped_invalid,
                    "fix_introduced_errors",
                    "fix.rolled_back",
                    run.diagnostics,
                ));
            }
            prev_errors = run.diagnostics.errors;
        }

        let candidates = dedup_and_sort_candidates(std::mem::take(&mut run.fix_candidates));
        let mut file_cache: BTreeMap<String, std::result::Result<CachedFile, FixSkipReason>> =
            BTreeMap::new();
        let mut accepted_intervals: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
        let mut accepted: Vec<FixCandidate> = Vec::new();

        for candidate in candidates {
            match candidate.unsafe_reason {
                Some(FixSkipReason::MacroExpansion) => {
                    skipped_macro += 1;
                    continue;
                }
                Some(FixSkipReason::Protected) => {
                    skipped_protected += 1;
                    continue;
                }
                Some(FixSkipReason::Conflict) => {
                    skipped_conflicts += 1;
                    continue;
                }
                Some(
                    FixSkipReason::OutsideWorkspace
                    | FixSkipReason::Symlink
                    | FixSkipReason::InvalidSpan,
                ) => {
                    skipped_invalid += 1;
                    continue;
                }
                None => {}
            }
            if candidate.edits.is_empty() {
                skipped_invalid += 1;
                continue;
            }

            let mut scratch_intervals: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
            let mut reject_reason: Option<FixSkipReason> = None;

            for edit in &candidate.edits {
                let cached = match load_cached_file(
                    host,
                    ws_root,
                    &canon_ws_root,
                    &canon_scope_root,
                    protected_checker,
                    &mut file_cache,
                    &edit.file,
                ) {
                    Ok(c) => c,
                    Err(reason) => {
                        reject_reason = pick_higher_reject(reject_reason, reason);
                        continue;
                    }
                };
                if cached.protected {
                    reject_reason = pick_higher_reject(reject_reason, FixSkipReason::Protected);
                }
                let Ok(text) = std::str::from_utf8(&cached.bytes) else {
                    reject_reason = pick_higher_reject(reject_reason, FixSkipReason::InvalidSpan);
                    continue;
                };
                if edit.byte_start > edit.byte_end
                    || edit.byte_end > cached.bytes.len()
                    || !text.is_char_boundary(edit.byte_start)
                    || !text.is_char_boundary(edit.byte_end)
                {
                    reject_reason = pick_higher_reject(reject_reason, FixSkipReason::InvalidSpan);
                    continue;
                }
                let conflicts_accepted = accepted_intervals.get(&edit.file).is_some_and(|spans| {
                    spans
                        .iter()
                        .any(|&(s, e)| intervals_conflict(s, e, edit.byte_start, edit.byte_end))
                });
                let conflicts_scratch = scratch_intervals.get(&edit.file).is_some_and(|spans| {
                    spans
                        .iter()
                        .any(|&(s, e)| intervals_conflict(s, e, edit.byte_start, edit.byte_end))
                });
                if conflicts_accepted || conflicts_scratch {
                    reject_reason = pick_higher_reject(reject_reason, FixSkipReason::Conflict);
                }
                scratch_intervals
                    .entry(edit.file.clone())
                    .or_default()
                    .push((edit.byte_start, edit.byte_end));
            }

            if let Some(reason) = reject_reason {
                match reason {
                    FixSkipReason::Protected => skipped_protected += 1,
                    FixSkipReason::Conflict => skipped_conflicts += 1,
                    FixSkipReason::MacroExpansion => skipped_macro += 1,
                    FixSkipReason::OutsideWorkspace
                    | FixSkipReason::Symlink
                    | FixSkipReason::InvalidSpan => skipped_invalid += 1,
                }
                continue;
            }

            for (file, spans) in scratch_intervals {
                accepted_intervals.entry(file).or_default().extend(spans);
            }
            accepted.push(candidate);
        }

        if accepted.is_empty() {
            last_run = Some(run);
            break;
        }
        if opts.dry_run {
            planned_fixes = accepted.len();
            let mut files = BTreeSet::new();
            for cand in &accepted {
                for edit in &cand.edits {
                    files.insert(edit.file.clone());
                }
            }
            planned_files = files.into_iter().collect();
            last_run = Some(run);
            break;
        }

        let mut edits_by_file: BTreeMap<String, Vec<&SpanEdit>> = BTreeMap::new();
        for cand in &accepted {
            for edit in &cand.edits {
                edits_by_file
                    .entry(edit.file.clone())
                    .or_default()
                    .push(edit);
            }
        }

        let batch: Vec<(String, &CachedFile, Vec<&SpanEdit>)> = edits_by_file
            .into_iter()
            .map(|(file_rel, edits)| {
                let cached = file_cache
                    .get(&file_rel)
                    .and_then(|res| res.as_ref().ok())
                    .expect("accepted edit file must be cached");
                (file_rel, cached, edits)
            })
            .collect();
        let pending = tx.pending_bytes(batch.iter().map(|(_, cached, _)| *cached));
        if tx.total_bytes().saturating_add(pending) > MAX_SNAPSHOT_BYTES {
            tx.rollback_all(host)?;
            return Ok(build_rollback_report(
                opts,
                applied_iterations,
                pre_errors,
                pre_warnings,
                run.diagnostics.errors,
                run.diagnostics.warnings,
                skipped_protected,
                skipped_conflicts,
                skipped_macro,
                skipped_invalid,
                "snapshot_budget_exceeded",
                "fix.snapshot_budget_exceeded",
                run.diagnostics,
            ));
        }

        for (file_rel, cached, mut edits) in batch {
            if xqua_os::termination_requested() {
                return cancel_and_rollback(host, tx);
            }
            let mut text = String::from_utf8(cached.bytes.clone())
                .expect("accepted file bytes already validated as UTF-8");
            edits.sort_by(|a, b| {
                b.byte_start
                    .cmp(&a.byte_start)
                    .then_with(|| b.byte_end.cmp(&a.byte_end))
            });
            for edit in edits {
                text.replace_range(edit.byte_start..edit.byte_end, &edit.replacement);
            }
            if let Err(err) =
                tx.record_original(cached.abs_path.clone(), &cached.bytes, cached.unix_mode)
            {
                tx.rollback_all(host)?;
                return Err(err);
            }
            let tmp_dir = cached.abs_path.parent().unwrap_or(ws_root);
            if xqua_os::atomic_write_mode(
                host.fs,
                tmp_dir,
                &cached.abs_path,
                text.as_bytes(),
                cached.unix_mode,
            )
            .is_err()
            {
                tx.rollback_all(host)?;
                return Ok(build_rollback_report(
                    opts,
                    applied_iterations,
                    pre_errors,
                    pre_warnings,
                    run.diagnostics.errors,
                    run.diagnostics.warnings,
                    skipped_protected,
                    skipped_conflicts,
                    skipped_macro,
                    skipped_invalid,
                    "apply_failed",
                    "fix.apply_failed",
                    run.diagnostics,
                ));
            }
            modified_rel_set.insert(file_rel);
        }

        applied_iterations = iter;
        fixes_applied += accepted.len();
        last_run = Some(run);
    }

    if applied_iterations == MAX_FIX_ITERATIONS {
        if xqua_os::termination_requested() {
            return cancel_and_rollback(host, tx);
        }
        let verify_run = run_checked_pass(host, tx, pass_runner)?;
        if verify_run.diagnostics.errors > pre_errors || verify_run.diagnostics.errors > prev_errors
        {
            tx.rollback_all(host)?;
            return Ok(build_rollback_report(
                opts,
                applied_iterations,
                pre_errors,
                pre_warnings,
                verify_run.diagnostics.errors,
                verify_run.diagnostics.warnings,
                skipped_protected,
                skipped_conflicts,
                skipped_macro,
                skipped_invalid,
                "fix_introduced_errors",
                "fix.rolled_back",
                verify_run.diagnostics,
            ));
        }
        last_run = Some(verify_run);
    }

    let final_run = last_run.expect("at least one check pass");
    let exit = if final_run.diagnostics.errors > 0 {
        101
    } else if final_run.exit != 0 {
        final_run.exit
    } else {
        0
    };
    Ok(FixReport {
        dry_run: opts.dry_run,
        lint: opts.clippy,
        clippy: opts.clippy,
        iterations: applied_iterations,
        pre_errors,
        pre_warnings,
        post_errors: final_run.diagnostics.errors,
        post_warnings: final_run.diagnostics.warnings,
        fixes_applied,
        planned_fixes,
        files_modified: modified_rel_set.into_iter().collect(),
        planned_files,
        skipped_protected,
        skipped_conflicts,
        skipped_macro,
        skipped_invalid,
        rolled_back: false,
        rollback_reason: None,
        error_code: None,
        exit,
        diagnostics: final_run.diagnostics,
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::json;
    use xqua_build::{DiagnosticLevel, DiagnosticSummary};
    use xqua_cas::RootConfirm;

    use super::*;

    fn mock_run(errors: usize, warnings: usize, fix_candidates: Vec<FixCandidate>) -> EngineRun {
        let mut items = Vec::new();
        for idx in 0..errors {
            items.push(DiagnosticSummary {
                level: DiagnosticLevel::Error,
                code: Some("E0425".to_string()),
                primary_span: None,
                primary_message: format!("err {idx}"),
                fix_applicability: None,
                suggested_replacement: None,
                secondary_count: 0,
                duplicate_count: 1,
                unit: None,
                test_diff: None,
            });
        }
        for idx in 0..warnings {
            items.push(DiagnosticSummary {
                level: DiagnosticLevel::Warning,
                code: Some("unused_variables".to_string()),
                primary_span: None,
                primary_message: format!("warn {idx}"),
                fix_applicability: None,
                suggested_replacement: None,
                secondary_count: 0,
                duplicate_count: 1,
                unit: None,
                test_diff: None,
            });
        }
        EngineRun {
            exit: if errors > 0 { 101 } else { 0 },
            state: "exited",
            units: Vec::new(),
            executed: 0,
            fresh: 0,
            racy: 0,
            receipt: json!({}),
            receipt_path: PathBuf::new(),
            diagnosis: None,
            started_at: 0,
            ended_at: 0,
            notes: Vec::new(),
            shared_hits: 0,
            executed_portable: 0,
            shared_from: Vec::new(),
            confirmed: RootConfirm::empty().join().unwrap(),
            tests: None,
            sandbox: "off".to_string(),
            uplifted_bins: Vec::new(),
            uplifted_artifacts: None,
            target_dir: PathBuf::new(),
            rustc: PathBuf::new(),
            diagnostics: DiagnosticsReport {
                total_raw: errors + warnings,
                errors,
                warnings,
                deduplicated: 0,
                suppressed_cascade: 0,
                machine_applicable_fixes: fix_candidates.len(),
                items,
            },
            fallback_stderr: None,
            fix_candidates,
            read_patch_mode: "auto".to_string(),
            read_patch_backend: "unsupported".to_string(),
            read_patch_verified: 0,
            read_patch_untraced: 0,
            read_patch_truncated: 0,
            external_path_deps: 0,
            why_rerun: None,
            remote: None,
        }
    }

    fn default_opts(dry_run: bool) -> FixOptions {
        FixOptions {
            machine_applicable: true,
            clippy: false,
            dry_run,
            json_output: true,
            sandbox_mode: SandboxMode::Off,
        }
    }

    #[test]
    fn test_requires_machine_applicable_mode() {
        let dir = xqua_test_support::scratch("fix-mode");
        let host = Host::real();
        let mut opts = default_opts(false);
        opts.machine_applicable = false;
        let err = run_fix(&host, &dir, &dir, &opts, &|_| false, &mut || {
            Ok(mock_run(0, 0, Vec::new()))
        })
        .unwrap_err();
        assert_eq!(err.code, "fix.mode_unsupported");
        assert_eq!(err.exit, 1);
    }

    #[test]
    fn test_descending_utf8_apply_and_clean_convergence() {
        let dir = xqua_test_support::scratch("fix-utf8");
        let file = dir.join("src/lib.rs");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let initial = "pub fn f() -> &'static str {\n    let x = \"caf\u{00E9}\";\n    let y = \"hi\";\n    y\n}\n";
        std::fs::write(&file, initial).unwrap();
        let x_pos = initial.find("x =").unwrap();
        let y_pos = initial.find("y =").unwrap();

        let host = Host::real();
        let mut pass = 0usize;
        let report = run_fix(
            &host,
            &dir,
            &dir,
            &default_opts(false),
            &|_| false,
            &mut || {
                pass += 1;
                if pass == 1 {
                    Ok(mock_run(
                        0,
                        2,
                        vec![
                            FixCandidate {
                                code: Some("unused_variables".to_string()),
                                message: "prefix x".to_string(),
                                edits: vec![SpanEdit {
                                    file: "src/lib.rs".to_string(),
                                    byte_start: x_pos,
                                    byte_end: x_pos + 1,
                                    replacement: "_x".to_string(),
                                }],
                                unsafe_reason: None,
                            },
                            FixCandidate {
                                code: Some("unused_variables".to_string()),
                                message: "prefix y".to_string(),
                                edits: vec![SpanEdit {
                                    file: "src/lib.rs".to_string(),
                                    byte_start: y_pos,
                                    byte_end: y_pos + 1,
                                    replacement: "_y".to_string(),
                                }],
                                unsafe_reason: None,
                            },
                        ],
                    ))
                } else {
                    Ok(mock_run(0, 0, Vec::new()))
                }
            },
        )
        .unwrap();

        assert!(!report.rolled_back);
        assert_eq!(report.exit, 0);
        assert_eq!(report.iterations, 1);
        assert_eq!(report.pre_warnings, 2);
        assert_eq!(report.post_warnings, 0);
        assert_eq!(report.fixes_applied, 2);
        assert_eq!(report.files_modified, vec!["src/lib.rs"]);
        let updated = std::fs::read_to_string(&file).unwrap();
        assert!(updated.contains("let _x = \"caf\u{00E9}\";"));
        assert!(updated.contains("let _y = \"hi\";"));
    }

    #[test]
    fn test_conflict_intervals_scratch_isolation_and_utf8_boundaries() {
        let dir = xqua_test_support::scratch("fix-conflicts");
        let file = dir.join("src/lib.rs");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let initial = "let \u{00E9} = 12345;\n";
        std::fs::write(&file, initial).unwrap();
        let e_byte = initial.find('\u{00E9}').unwrap();
        let num_byte = initial.find("12345").unwrap();

        let host = Host::real();
        let mut pass = 0usize;
        let report = run_fix(
            &host,
            &dir,
            &dir,
            &default_opts(false),
            &|_| false,
            &mut || {
                pass += 1;
                if pass == 1 {
                    Ok(mock_run(
                        0,
                        1,
                        vec![
                            // Invalid mid-UTF-8 byte boundary
                            FixCandidate {
                                code: None,
                                message: "bad utf8".to_string(),
                                edits: vec![SpanEdit {
                                    file: "src/lib.rs".to_string(),
                                    byte_start: e_byte + 1,
                                    byte_end: e_byte + 2,
                                    replacement: "a".to_string(),
                                }],
                                unsafe_reason: None,
                            },
                            // Multi-span candidate: first edit valid at num_byte, second invalid -> must NOT poison num_byte!
                            FixCandidate {
                                code: None,
                                message: "partial invalid".to_string(),
                                edits: vec![
                                    SpanEdit {
                                        file: "src/lib.rs".to_string(),
                                        byte_start: num_byte,
                                        byte_end: num_byte + 2,
                                        replacement: "99".to_string(),
                                    },
                                    SpanEdit {
                                        file: "src/lib.rs".to_string(),
                                        byte_start: 9999,
                                        byte_end: 10000,
                                        replacement: "x".to_string(),
                                    },
                                ],
                                unsafe_reason: None,
                            },
                            // Valid candidate at num_byte..num_byte+5 (would conflict if scratch leaked!)
                            FixCandidate {
                                code: None,
                                message: "replace 12345".to_string(),
                                edits: vec![SpanEdit {
                                    file: "src/lib.rs".to_string(),
                                    byte_start: num_byte,
                                    byte_end: num_byte + 5,
                                    replacement: "42".to_string(),
                                }],
                                unsafe_reason: None,
                            },
                            // Conflicting zero-width insertion inside accepted [num_byte, num_byte+5)
                            FixCandidate {
                                code: None,
                                message: "zero width inside".to_string(),
                                edits: vec![SpanEdit {
                                    file: "src/lib.rs".to_string(),
                                    byte_start: num_byte + 2,
                                    byte_end: num_byte + 2,
                                    replacement: "0".to_string(),
                                }],
                                unsafe_reason: None,
                            },
                        ],
                    ))
                } else {
                    Ok(mock_run(0, 0, Vec::new()))
                }
            },
        )
        .unwrap();

        assert_eq!(report.fixes_applied, 1);
        assert_eq!(report.skipped_invalid, 2);
        assert_eq!(report.skipped_conflicts, 1);
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "let \u{00E9} = 42;\n"
        );
    }

    #[test]
    fn test_protected_globs_and_scope_containment() {
        let root = xqua_test_support::scratch("fix-protected");
        let ws = root.join("sub");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::create_dir_all(root.join("outside")).unwrap();
        std::fs::write(ws.join("src/protected.rs"), "let x = 1;\n").unwrap();
        std::fs::write(ws.join("src/open.rs"), "let y = 1;\n").unwrap();
        std::fs::write(root.join("outside/leak.rs"), "let z = 1;\n").unwrap();

        let host = Host::real();
        let mut pass = 0usize;
        let report = run_fix(
            &host,
            &ws,
            &root,
            &default_opts(false),
            &|scope_rel| scope_rel == "sub/src/protected.rs",
            &mut || {
                pass += 1;
                if pass == 1 {
                    Ok(mock_run(
                        0,
                        1,
                        vec![
                            FixCandidate {
                                code: None,
                                message: "protected".to_string(),
                                edits: vec![SpanEdit {
                                    file: "src/protected.rs".to_string(),
                                    byte_start: 4,
                                    byte_end: 5,
                                    replacement: "_x".to_string(),
                                }],
                                unsafe_reason: None,
                            },
                            FixCandidate {
                                code: None,
                                message: "escape ws".to_string(),
                                edits: vec![SpanEdit {
                                    file: "../outside/leak.rs".to_string(),
                                    byte_start: 4,
                                    byte_end: 5,
                                    replacement: "_z".to_string(),
                                }],
                                unsafe_reason: None,
                            },
                            FixCandidate {
                                code: None,
                                message: "open".to_string(),
                                edits: vec![SpanEdit {
                                    file: "src/open.rs".to_string(),
                                    byte_start: 4,
                                    byte_end: 5,
                                    replacement: "_y".to_string(),
                                }],
                                unsafe_reason: None,
                            },
                        ],
                    ))
                } else {
                    Ok(mock_run(0, 0, Vec::new()))
                }
            },
        )
        .unwrap();

        assert_eq!(report.skipped_protected, 1);
        assert_eq!(report.skipped_invalid, 1);
        assert_eq!(report.fixes_applied, 1);
        assert_eq!(
            std::fs::read_to_string(ws.join("src/protected.rs")).unwrap(),
            "let x = 1;\n"
        );
        assert_eq!(
            std::fs::read_to_string(ws.join("src/open.rs")).unwrap(),
            "let _y = 1;\n"
        );

        // If scope_root is narrower than ws_root, files outside scope_root are rejected.
        let narrow_scope = ws.join("src");
        let report2 = run_fix(
            &host,
            &root,
            &narrow_scope,
            &default_opts(true),
            &|_| false,
            &mut || {
                Ok(mock_run(
                    0,
                    1,
                    vec![FixCandidate {
                        code: None,
                        message: "outside scope".to_string(),
                        edits: vec![SpanEdit {
                            file: "outside/leak.rs".to_string(),
                            byte_start: 4,
                            byte_end: 5,
                            replacement: "_z".to_string(),
                        }],
                        unsafe_reason: None,
                    }],
                ))
            },
        )
        .unwrap();
        assert_eq!(report2.skipped_invalid, 1);
        assert_eq!(report2.planned_fixes, 0);
    }

    #[test]
    fn test_non_monotonic_regression_rollback_preserves_bytes_and_mode() {
        let dir = xqua_test_support::scratch("fix-rollback-regression");
        let file = dir.join("src/lib.rs");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let original = "fn main() { let a = 1; let b = 2; }\n";
        std::fs::write(&file, original).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o750)).unwrap();
        }

        let host = Host::real();
        let mut pass = 0usize;
        // R6: pre_errors = 2 -> iter 2 errors = 1 -> iter 3 errors = 2 (regression vs prev_errors = 1!)
        let report = run_fix(
            &host,
            &dir,
            &dir,
            &default_opts(false),
            &|_| false,
            &mut || {
                pass += 1;
                match pass {
                    1 => Ok(mock_run(
                        2,
                        0,
                        vec![FixCandidate {
                            code: Some("E0001".to_string()),
                            message: "fix 1".to_string(),
                            edits: vec![SpanEdit {
                                file: "src/lib.rs".to_string(),
                                byte_start: 16,
                                byte_end: 17,
                                replacement: "_a".to_string(),
                            }],
                            unsafe_reason: None,
                        }],
                    )),
                    2 => Ok(mock_run(
                        1,
                        0,
                        vec![FixCandidate {
                            code: Some("E0002".to_string()),
                            message: "fix 2".to_string(),
                            edits: vec![SpanEdit {
                                file: "src/lib.rs".to_string(),
                                byte_start: 28,
                                byte_end: 29,
                                replacement: "_b".to_string(),
                            }],
                            unsafe_reason: None,
                        }],
                    )),
                    _ => Ok(mock_run(2, 0, Vec::new())),
                }
            },
        )
        .unwrap();

        assert!(report.rolled_back);
        assert_eq!(
            report.rollback_reason.as_deref(),
            Some("fix_introduced_errors")
        );
        assert_eq!(report.error_code.as_deref(), Some("fix.rolled_back"));
        assert_eq!(report.exit, 2);
        assert_eq!(report.iterations, 2);
        assert_eq!(report.pre_errors, 2);
        assert_eq!(report.post_errors, 2);
        assert_eq!(report.fixes_applied, 0);
        assert!(report.files_modified.is_empty());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o750);
        }
    }

    #[test]
    fn test_post_edit_err_triggers_snapshot_rollback() {
        let dir = xqua_test_support::scratch("fix-post-edit-err");
        let file = dir.join("src/lib.rs");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let original = "let x = 1;\n";
        std::fs::write(&file, original).unwrap();

        let host = Host::real();
        let mut pass = 0usize;
        let err = run_fix(
            &host,
            &dir,
            &dir,
            &default_opts(false),
            &|_| false,
            &mut || {
                pass += 1;
                if pass == 1 {
                    Ok(mock_run(
                        0,
                        1,
                        vec![FixCandidate {
                            code: None,
                            message: "fix".to_string(),
                            edits: vec![SpanEdit {
                                file: "src/lib.rs".to_string(),
                                byte_start: 4,
                                byte_end: 5,
                                replacement: "_x".to_string(),
                            }],
                            unsafe_reason: None,
                        }],
                    ))
                } else {
                    Err(Error::operational("engine.busy", "busy on verify pass"))
                }
            },
        )
        .unwrap_err();

        assert_eq!(err.code, "engine.busy");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
    }

    #[test]
    fn test_max_fix_iterations_and_final_verify_pass() {
        let dir = xqua_test_support::scratch("fix-max-iters");
        let file = dir.join("src/lib.rs");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "let x = 0;\n").unwrap();

        let host = Host::real();
        let mut pass = 0usize;
        let report = run_fix(
            &host,
            &dir,
            &dir,
            &default_opts(false),
            &|_| false,
            &mut || {
                pass += 1;
                if pass <= MAX_FIX_ITERATIONS {
                    Ok(mock_run(
                        0,
                        1,
                        vec![FixCandidate {
                            code: None,
                            message: format!("iter {pass}"),
                            edits: vec![SpanEdit {
                                file: "src/lib.rs".to_string(),
                                byte_start: 8,
                                byte_end: 9,
                                replacement: pass.to_string(),
                            }],
                            unsafe_reason: None,
                        }],
                    ))
                } else {
                    Ok(mock_run(0, 0, Vec::new()))
                }
            },
        )
        .unwrap();

        assert_eq!(pass, MAX_FIX_ITERATIONS + 1);
        assert_eq!(report.iterations, MAX_FIX_ITERATIONS);
        assert_eq!(report.fixes_applied, MAX_FIX_ITERATIONS);
        assert!(!report.rolled_back);
        assert_eq!(report.exit, 0);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "let x = 4;\n");
    }

    fn outcome(errors: usize, fix_candidates: Vec<FixCandidate>) -> FixPassOutcome {
        FixPassOutcome::from(mock_run(errors, 0, fix_candidates))
    }

    fn edit(file: &str, start: usize, end: usize, replacement: &str) -> FixCandidate {
        FixCandidate {
            code: None,
            message: format!("{file}:{start}"),
            edits: vec![SpanEdit {
                file: file.to_string(),
                byte_start: start,
                byte_end: end,
                replacement: replacement.to_string(),
            }],
            unsafe_reason: None,
        }
    }

    #[test]
    fn test_ruff_unicode_char_col_to_utf8_byte_span() {
        let text = "caf\u{e9} = 1\r\n\u{1F600}x = 2\rlast\n";
        let row1 = resolve_char_coord_to_byte_offset(text, 1, 5).unwrap();
        assert_eq!(&text[row1..row1 + 1], " ");
        let eol1 = resolve_char_coord_to_byte_offset(text, 1, 9).unwrap();
        assert_eq!(&text[eol1..eol1 + 2], "\r\n");
        assert_eq!(resolve_char_coord_to_byte_offset(text, 1, 10), None);
        let x = resolve_char_coord_to_byte_offset(text, 2, 2).unwrap();
        assert_eq!(&text[x..x + 1], "x");
        let lone_cr_line = resolve_char_coord_to_byte_offset(text, 3, 1).unwrap();
        assert_eq!(&text[lone_cr_line..lone_cr_line + 4], "last");
        assert_eq!(
            resolve_char_coord_to_byte_offset(text, 4, 1),
            Some(text.len())
        );
        assert_eq!(resolve_char_coord_to_byte_offset(text, 4, 2), None);
        assert_eq!(resolve_char_coord_to_byte_offset(text, 5, 1), None);
        assert_eq!(resolve_char_coord_to_byte_offset(text, 0, 1), None);
        assert_eq!(resolve_char_coord_to_byte_offset("a", 1, 2), Some(1));
        assert_eq!(resolve_char_coord_to_byte_offset("a", 2, 1), None);
    }

    #[test]
    fn test_raw_candidates_resolve_eof_and_reject_self_overlap() {
        let dir = xqua_test_support::scratch("fix-raw-resolve");
        std::fs::write(dir.join("m.py"), "import os\n\u{e9} = 1\n").unwrap();
        let raw = |range: RawEditRange, replacement: &str| xqua_build::RawFixEdit {
            file: "m.py".to_string(),
            range,
            replacement: replacement.to_string(),
        };
        let char_range = |rs, cs, re, ce| RawEditRange::OneBasedChar {
            row_start: rs,
            col_start: cs,
            row_end: re,
            col_end: ce,
        };
        let host = Host::real();
        let out = resolve_raw_fix_candidates(
            &host,
            &dir,
            vec![
                RawFixCandidate {
                    code: Some("F401".to_string()),
                    message: "drop import".to_string(),
                    edits: vec![raw(char_range(1, 1, 2, 1), "")],
                },
                RawFixCandidate {
                    code: Some("W292".to_string()),
                    message: "eof".to_string(),
                    edits: vec![raw(char_range(2, 6, 3, 1), "")],
                },
                RawFixCandidate {
                    code: None,
                    message: "overlap".to_string(),
                    edits: vec![
                        raw(char_range(1, 1, 1, 5), "a"),
                        raw(char_range(1, 3, 1, 8), "b"),
                    ],
                },
                RawFixCandidate {
                    code: None,
                    message: "escape".to_string(),
                    edits: vec![xqua_build::RawFixEdit {
                        file: "../m.py".to_string(),
                        range: RawEditRange::ByteSpan {
                            byte_start: 0,
                            byte_end: 1,
                        },
                        replacement: String::new(),
                    }],
                },
                RawFixCandidate {
                    code: None,
                    message: "out of range".to_string(),
                    edits: vec![raw(char_range(9, 1, 9, 2), "")],
                },
            ],
        );
        assert_eq!(out[0].unsafe_reason, None);
        assert_eq!(
            (out[0].edits[0].byte_start, out[0].edits[0].byte_end),
            (0, 10)
        );
        let text = "import os\n\u{e9} = 1\n";
        assert_eq!(out[1].unsafe_reason, None);
        assert_eq!(
            (out[1].edits[0].byte_start, out[1].edits[0].byte_end),
            (text.len() - 1, text.len())
        );
        assert_eq!(out[2].unsafe_reason, Some(FixSkipReason::InvalidSpan));
        assert_eq!(out[3].unsafe_reason, Some(FixSkipReason::InvalidSpan));
        assert_eq!(out[4].unsafe_reason, Some(FixSkipReason::InvalidSpan));
    }

    #[test]
    fn test_minimal_edit_trims_on_char_boundaries() {
        let e = minimal_edit("a.go", "x := \u{e9}1\n", "x := \u{e8}1\n").unwrap();
        assert_eq!((e.byte_start, e.byte_end), (5, 7));
        assert_eq!(e.replacement, "\u{e8}");
        let e = minimal_edit("a.go", "aaa", "aaaa").unwrap();
        assert_eq!(
            (e.byte_start, e.byte_end, e.replacement.as_str()),
            (3, 3, "a")
        );
        assert!(minimal_edit("a.go", "same", "same").is_none());
    }

    #[test]
    fn test_polyglot_fix_cross_ecosystem_atomic_rollback() {
        let root = xqua_test_support::scratch("fix-polyglot-tx");
        std::fs::create_dir_all(root.join("svc")).unwrap();
        std::fs::write(root.join("a.rs"), "let a = 1;\n").unwrap();
        std::fs::write(root.join("svc/b.py"), "b = 1\n").unwrap();
        let host = Host::real();
        let mut tx = WorkspaceFixTransaction::new();

        let mut pass = 0usize;
        let first = run_fix_with_transaction(
            &host,
            &root,
            &root,
            &default_opts(false),
            &mut tx,
            &|_| false,
            &mut || {
                pass += 1;
                Ok(if pass == 1 {
                    outcome(0, vec![edit("a.rs", 4, 5, "_a")])
                } else {
                    outcome(0, Vec::new())
                })
            },
        )
        .unwrap();
        assert!(!first.rolled_back);
        assert_eq!(first.files_modified, vec!["a.rs"]);

        let mut pass = 0usize;
        let second = run_fix_with_transaction(
            &host,
            &root.join("svc"),
            &root,
            &default_opts(false),
            &mut tx,
            &|scope_rel| {
                assert_eq!(scope_rel, "svc/b.py");
                false
            },
            &mut || {
                pass += 1;
                Ok(if pass == 1 {
                    outcome(0, vec![edit("b.py", 0, 1, "bb")])
                } else {
                    outcome(1, Vec::new())
                })
            },
        )
        .unwrap();
        assert!(second.rolled_back);
        assert_eq!(second.error_code.as_deref(), Some("fix.rolled_back"));
        assert_eq!(
            std::fs::read_to_string(root.join("a.rs")).unwrap(),
            "let a = 1;\n"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("svc/b.py")).unwrap(),
            "b = 1\n"
        );
    }

    #[test]
    fn test_snapshot_budget_precheck_rolls_back_before_any_write() {
        let dir = xqua_test_support::scratch("fix-snapshot-budget");
        std::fs::write(dir.join("big.txt"), b"big\n").unwrap();
        std::fs::write(dir.join("small.rs"), "let s = 1;\n").unwrap();
        let host = Host::real();
        let mut tx = WorkspaceFixTransaction::new();
        let padding = vec![b'x'; MAX_SNAPSHOT_BYTES - 4];
        tx.record_original(dir.join("big.txt"), &padding, 0o644)
            .unwrap();
        let over = tx
            .record_original(dir.join("other"), b"12345", 0o644)
            .unwrap_err();
        assert_eq!(over.code, "fix.snapshot_budget_exceeded");

        let report = run_fix_with_transaction(
            &host,
            &dir,
            &dir,
            &default_opts(false),
            &mut tx,
            &|_| false,
            &mut || Ok(outcome(0, vec![edit("small.rs", 4, 5, "_s")])),
        )
        .unwrap();
        assert!(report.rolled_back);
        assert_eq!(report.exit, 2);
        assert_eq!(
            report.rollback_reason.as_deref(),
            Some("snapshot_budget_exceeded")
        );
        assert_eq!(
            report.error_code.as_deref(),
            Some("fix.snapshot_budget_exceeded")
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("small.rs")).unwrap(),
            "let s = 1;\n"
        );
        assert_eq!(
            std::fs::metadata(dir.join("big.txt")).unwrap().len() as usize,
            padding.len()
        );
    }

    #[test]
    fn test_pass_outcome_states_and_placeholders() {
        let ok = FixPassOutcome::from_tools(
            &[ProcessOutcome::Exited { exit: 1 }],
            DiagnosticsReport::default(),
            vec![protected_placeholder("p.go")],
        );
        assert_eq!((ok.state.as_str(), ok.exit), ("failed", 1));
        assert_eq!(ok.diagnostics.machine_applicable_fixes, 0);
        let sig = FixPassOutcome::from_tools(
            &[ProcessOutcome::Signaled { signal: 9 }],
            DiagnosticsReport::default(),
            vec![edit("a.go", 0, 0, "x")],
        );
        assert_eq!((sig.state.as_str(), sig.exit), ("signaled", 137));
        assert!(sig.fix_candidates.is_empty());

        let dir = xqua_test_support::scratch("fix-placeholders");
        std::fs::write(dir.join("p.go"), "package p\n").unwrap();
        let host = Host::real();
        let report = run_fix(
            &host,
            &dir,
            &dir,
            &default_opts(false),
            &|_| false,
            &mut || {
                let mut run = mock_run(0, 0, Vec::new());
                run.fix_candidates =
                    vec![protected_placeholder("p.go"), invalid_placeholder("q.go")];
                Ok(run)
            },
        )
        .unwrap();
        assert_eq!(report.skipped_protected, 1);
        assert_eq!(report.skipped_invalid, 1);
        assert_eq!(report.fixes_applied, 0);
    }

    #[test]
    fn test_fix_scope_rebases_eco_paths_onto_scope_root() {
        let root = xqua_test_support::scratch("fix-scope");
        std::fs::create_dir_all(root.join("frontend/src")).unwrap();
        let host = Host::real();
        let protected = |rel: &str| rel == "frontend/src/a.ts";
        let scope = FixScope::new(&host, &root.join("frontend"), &root, &protected).unwrap();
        assert!(scope.is_protected("src/a.ts"));
        assert!(!scope.is_protected("src/b.ts"));
        let same = FixScope::new(&host, &root, &root, &protected).unwrap();
        assert!(same.is_protected("frontend/src/a.ts"));
        let outside = FixScope::new(&host, &root, &root.join("frontend"), &protected);
        assert!(outside.is_err());
    }
}
