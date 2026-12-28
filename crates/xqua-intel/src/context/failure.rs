//! One-shot failure context: failing test frames plus 1-hop production callee
//! signatures, packed under a strict raw-content byte budget.
//!
//! All intel locks (`31`/`32`) are released before any source file is read.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use xqua_home::{Config, Home};
use xqua_os::{Error, Host, Result};

use super::{
    MIN_REMAINING_PACK_BYTES, PkgReachability, ProjectedSymbol, format_symbol_slice,
    project_context_symbols, read_safe_lines, resolve_ref_candidates, truncate_utf8,
};
use crate::{
    model::{
        BaseIndexPayload, ContextRepresentation, FALLBACK_SNIPPET_RADIUS_LINES, FailureCalleeSlice,
        FailureContextReport, FailureContextRequest, FailureFrameContext, FailureFrameKind,
        FailureSeed, MAX_FAILURE_CONTEXT_ITEMS, SymbolKind, clamp_failure_budget,
        normalize_fs_path, to_workspace_rel, validate_rel_input,
    },
    overlay,
};

const MIN_PER_FRAME_BYTES: usize = 512;

type FileCache = BTreeMap<String, Option<Vec<String>>>;
type SeedKey<'a> = (&'a str, &'a str, Option<&'a str>, Option<u32>);

/// Assemble a byte-budgeted failure context for failing test seeds.
///
/// Callers must hold no engine (`19..35`), evidence (`80`), or event (`90`)
/// locks. Any deferred write-ahead frames on `host` are flushed before intel
/// touches the home, so a dev `WalFs` host can never reorder intel I/O ahead
/// of its journal.
pub fn build_failure_context(
    home: &Home,
    host: &Host<'_>,
    start_dir: &Path,
    request: &FailureContextRequest,
) -> Result<FailureContextReport> {
    if request.seeds.is_empty() {
        return Ok(empty_report(request.budget_bytes, None, 0));
    }
    host.barrier()?;
    let config = home.config(host)?;
    let ws_git = overlay::resolve_workspace_git(home, host, start_dir)?;
    let eff = overlay::load_effective_workspace(home, host, &config, &ws_git, false, true)?;
    finish_failure_context(
        host,
        &config,
        &ws_git.ws_root,
        &eff.payload,
        eff.base_commit,
        &eff.overlay_replaced,
        request,
    )
}

/// Pack a failure context from an already loaded effective workspace.
pub(crate) fn finish_failure_context(
    host: &Host<'_>,
    config: &Config,
    ws_root: &Path,
    payload: &BaseIndexPayload,
    base_commit: Option<String>,
    overlay_replaced: &BTreeSet<String>,
    request: &FailureContextRequest,
) -> Result<FailureContextReport> {
    let (seeds, omitted_failures) = select_seeds(&request.seeds);
    let mut report = empty_report(request.budget_bytes, base_commit, overlay_replaced.len());
    report.omitted_failures = omitted_failures;
    if seeds.is_empty() {
        return Ok(report);
    }
    let budget_bytes = report.budget_bytes;

    let canon_ws_root = normalize_fs_path(
        &host
            .fs
            .canonicalize(ws_root)
            .map_err(|e| Error::from_io("intel.read_failed", e))?,
    );
    let ctx = PackCtx {
        host,
        config,
        ws_root,
        canon_ws_root: &canon_ws_root,
        projected: project_context_symbols(payload, overlay_replaced, true),
        reach: PkgReachability::build(payload),
    };
    let mut cache = FileCache::new();
    let per_frame_cap = (budget_bytes / seeds.len()).max(MIN_PER_FRAME_BYTES);

    let mut primaries = Vec::with_capacity(seeds.len());
    for seed in seeds {
        let cap = per_frame_cap.min(budget_bytes - report.used_bytes);
        let (frame, primary, truncated) = ctx.resolve_frame(seed, cap, &mut cache);
        report.used_bytes += frame.content_bytes;
        report.truncated |= truncated;
        report.frames.push(frame);
        primaries.push(primary);
    }

    ctx.pack_callees(&primaries, &mut report, &mut cache);

    debug_assert_eq!(
        report.used_bytes,
        report
            .frames
            .iter()
            .map(|f| f.content_bytes + f.callees.iter().map(|c| c.content_bytes).sum::<usize>())
            .sum::<usize>()
    );
    debug_assert!(report.used_bytes <= budget_bytes);
    Ok(report)
}

fn empty_report(
    budget_bytes: usize,
    base_commit: Option<String>,
    overlay_files: usize,
) -> FailureContextReport {
    FailureContextReport {
        status: "ok".to_string(),
        reason_code: None,
        base_commit,
        overlay_files,
        budget_bytes: clamp_failure_budget(budget_bytes),
        used_bytes: 0,
        truncated: false,
        omitted_failures: 0,
        omitted_callees: 0,
        frames: Vec::new(),
    }
}

/// Dedupe by `(suite, test, file, line)` in that order, keeping at most
/// [`MAX_FAILURE_CONTEXT_ITEMS`]. Returns the kept seeds and the overflow count.
fn select_seeds(raw: &[FailureSeed]) -> (Vec<&FailureSeed>, usize) {
    let mut unique: BTreeMap<SeedKey<'_>, &FailureSeed> = BTreeMap::new();
    for seed in raw {
        unique
            .entry((&seed.suite, &seed.test, seed.file.as_deref(), seed.line))
            .or_insert(seed);
    }
    let total = unique.len();
    let kept = unique
        .into_values()
        .take(MAX_FAILURE_CONTEXT_ITEMS)
        .collect();
    (kept, total.saturating_sub(MAX_FAILURE_CONTEXT_ITEMS))
}

struct PackCtx<'a, 'h> {
    host: &'a Host<'h>,
    config: &'a Config,
    ws_root: &'a Path,
    canon_ws_root: &'a Path,
    projected: Vec<ProjectedSymbol>,
    reach: PkgReachability,
}

impl PackCtx<'_, '_> {
    /// Read a workspace file through the safe OS-seam reader. Per-file refusals
    /// (symlink, escape, oversize, non-UTF-8, I/O) degrade this frame only and
    /// are cached as unreadable.
    fn read_lines<'c>(&self, rel: &str, cache: &'c mut FileCache) -> Option<&'c [String]> {
        if read_safe_lines(
            self.host,
            self.ws_root,
            self.canon_ws_root,
            self.config,
            rel,
            cache,
        )
        .is_err()
        {
            cache.insert(rel.to_string(), None);
        }
        cache.get(rel).and_then(|v| v.as_deref())
    }

    /// Map a raw seed path (relative, absolute, or `file://`) onto a
    /// workspace-relative POSIX path, or `None` when it escapes the workspace.
    fn seed_rel_file(&self, raw: &str) -> Option<String> {
        let raw = raw.strip_prefix("file://").unwrap_or(raw);
        let path = Path::new(raw);
        let rel = if path.is_absolute() {
            to_workspace_rel(self.canon_ws_root, path)
                .or_else(|| to_workspace_rel(self.ws_root, path))?
        } else {
            validate_rel_input(raw).ok()?
        };
        (!rel.is_empty() && rel != "." && !rel.starts_with("../")).then_some(rel)
    }

    fn resolve_frame(
        &self,
        seed: &FailureSeed,
        cap: usize,
        cache: &mut FileCache,
    ) -> (FailureFrameContext, Option<usize>, bool) {
        let mut frame = FailureFrameContext {
            suite: seed.suite.clone(),
            test: seed.test.clone(),
            frame_kind: FailureFrameKind::AssertionOnly,
            package: None,
            symbol: None,
            file: None,
            focus_line: None,
            start_line: None,
            end_line: None,
            message: seed.message.clone(),
            left: seed.left.clone(),
            right: seed.right.clone(),
            content: None,
            content_bytes: 0,
            callees: Vec::new(),
        };

        let seed_file = seed.file.as_deref().and_then(|raw| self.seed_rel_file(raw));
        let seed_total = seed_file
            .as_deref()
            .and_then(|rel| self.read_lines(rel, cache))
            .map(|lines| lines.len() as u32);
        let seed_line = seed
            .line
            .filter(|line| seed_total.is_some_and(|total| *line >= 1 && *line <= total));
        frame.file = seed_file.clone();

        let primary = match (seed_file.as_deref(), seed_line) {
            (Some(rel), Some(line)) => self
                .innermost_enclosing(rel, line)
                .or_else(|| self.match_test_name(seed, Some(rel))),
            (Some(rel), None) if seed_total.is_some() => self
                .match_test_name(seed, Some(rel))
                .or_else(|| self.match_test_name(seed, None)),
            _ => self.match_test_name(seed, None),
        };

        let (start, end, focus, rel) = match primary {
            Some(idx) => {
                let sym = &self.projected[idx];
                let focus = seed_line.filter(|_| seed_file.as_deref() == Some(sym.file.as_str()));
                frame.frame_kind = FailureFrameKind::EnclosingSymbol;
                frame.package = Some(sym.package.clone());
                frame.symbol = Some(sym.qualified_name.clone());
                frame.file = Some(sym.file.clone());
                (sym.start_line, sym.end_line, focus, sym.file.clone())
            }
            None => match (seed_file, seed_line) {
                (Some(rel), Some(line)) => {
                    frame.frame_kind = FailureFrameKind::LineWindow;
                    (
                        line.saturating_sub(FALLBACK_SNIPPET_RADIUS_LINES).max(1),
                        line.saturating_add(FALLBACK_SNIPPET_RADIUS_LINES),
                        Some(line),
                        rel,
                    )
                }
                _ => return (frame, None, false),
            },
        };
        frame.focus_line = focus;

        if cap < MIN_REMAINING_PACK_BYTES {
            return (frame, primary, true);
        }
        let Some(lines) = self.read_lines(&rel, cache) else {
            frame.frame_kind = FailureFrameKind::AssertionOnly;
            return (frame, None, false);
        };
        let Some(packed) = pack_window(lines, start, end, focus, cap) else {
            return (frame, primary, false);
        };
        frame.start_line = Some(packed.start);
        frame.end_line = Some(packed.end);
        frame.content_bytes = packed.content.len();
        frame.content = Some(packed.content);
        (frame, primary, packed.truncated)
    }

    /// Innermost indexed symbol in `rel` spanning `line` (smallest span, then
    /// latest start).
    fn innermost_enclosing(&self, rel: &str, line: u32) -> Option<usize> {
        self.projected
            .iter()
            .enumerate()
            .filter(|(_, sym)| sym.file == rel && sym.start_line <= line && line <= sym.end_line)
            .min_by_key(|(_, sym)| (sym.end_line - sym.start_line, Reverse(sym.start_line)))
            .map(|(idx, _)| idx)
    }

    /// Match an indexed test symbol by the leaf segments of `seed.test`
    /// (`::`, ` > `, `/`, `.`), last segment first. Only test symbols qualify
    /// so a production function never masquerades as the failing test.
    fn match_test_name(&self, seed: &FailureSeed, only_file: Option<&str>) -> Option<usize> {
        let head = seed.test.split(" (").next().unwrap_or(&seed.test);
        let segments: Vec<&str> = head
            .split([':', '/', '.', '>'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let suite = seed.suite.replace('-', "_");
        for seg in segments.into_iter().rev() {
            let best = self
                .projected
                .iter()
                .enumerate()
                .filter(|(_, sym)| sym.is_test && sym.name == seg)
                .filter(|(_, sym)| only_file.is_none_or(|rel| sym.file == rel))
                .min_by(|(_, a), (_, b)| {
                    let rank = |sym: &ProjectedSymbol| {
                        let pkg = sym.package.replace('-', "_");
                        let suite_hit = suite == pkg || suite.ends_with(&format!("/{pkg}"));
                        (
                            !suite_hit,
                            sym.package.clone(),
                            sym.file.clone(),
                            sym.start_line,
                            sym.qualified_name.clone(),
                        )
                    };
                    rank(a).cmp(&rank(b))
                })
                .map(|(idx, _)| idx);
            if best.is_some() {
                return best;
            }
        }
        None
    }

    /// Non-test, non-module 1-hop callees of `idx`, same package first.
    fn callee_candidates(&self, idx: usize) -> Vec<usize> {
        let src = &self.projected[idx];
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for r in &src.refs {
            for cand in resolve_ref_candidates(r, src, &self.projected, &self.reach, true) {
                let sym = &self.projected[cand];
                if cand != idx && !sym.is_test && sym.kind != SymbolKind::Mod && seen.insert(cand) {
                    out.push(cand);
                }
            }
        }
        out.sort_by(|a, b| {
            let key = |i: &usize| {
                let s = &self.projected[*i];
                (
                    s.package != src.package,
                    &s.package,
                    &s.file,
                    s.start_line,
                    &s.qualified_name,
                )
            };
            key(a).cmp(&key(b))
        });
        out
    }

    /// Round-robin callee signatures across frames, deduped report-wide by
    /// `(package, file, start_line, qualified_name)`.
    fn pack_callees(
        &self,
        primaries: &[Option<usize>],
        report: &mut FailureContextReport,
        cache: &mut FileCache,
    ) {
        let lists: Vec<Vec<usize>> = primaries
            .iter()
            .map(|p| p.map(|idx| self.callee_candidates(idx)).unwrap_or_default())
            .collect();
        let mut cursor = vec![0usize; lists.len()];
        let mut seen: BTreeSet<(&str, &str, u32, &str)> = BTreeSet::new();
        loop {
            let mut progressed = false;
            for (fi, list) in lists.iter().enumerate() {
                let Some(&cidx) = list.get(cursor[fi]) else {
                    continue;
                };
                cursor[fi] += 1;
                progressed = true;
                let sym = &self.projected[cidx];
                if !seen.insert((&sym.package, &sym.file, sym.start_line, &sym.qualified_name)) {
                    continue;
                }
                let remaining = report.budget_bytes - report.used_bytes;
                if remaining < MIN_REMAINING_PACK_BYTES {
                    report.omitted_callees += 1;
                    report.truncated = true;
                    continue;
                }
                let Some(lines) = self.read_lines(&sym.file, cache) else {
                    continue;
                };
                let content = format_symbol_slice(sym, lines, ContextRepresentation::Signature);
                if content.is_empty() {
                    continue;
                }
                if content.len() > remaining {
                    report.omitted_callees += 1;
                    report.truncated = true;
                    continue;
                }
                report.used_bytes += content.len();
                report.frames[fi].callees.push(FailureCalleeSlice {
                    package: sym.package.clone(),
                    qualified_name: sym.qualified_name.clone(),
                    kind: sym.kind,
                    file: sym.file.clone(),
                    start_line: sym.start_line,
                    sig_end_line: sym.sig_end_line,
                    content_bytes: content.len(),
                    content,
                });
            }
            if !progressed {
                break;
            }
        }
    }
}

struct PackedWindow {
    start: u32,
    end: u32,
    content: String,
    truncated: bool,
}

/// Emit `start..=end` (1-based, clamped to the file) when it fits `cap`;
/// otherwise shrink a window centered on `focus` (or `start`) from
/// [`FALLBACK_SNIPPET_RADIUS_LINES`] down to the single focus line, which is
/// UTF-8 truncated as a last resort.
fn pack_window(
    lines: &[String],
    start: u32,
    end: u32,
    focus: Option<u32>,
    cap: usize,
) -> Option<PackedWindow> {
    if lines.is_empty() || cap == 0 {
        return None;
    }
    let max_line = lines.len() as u32;
    let start = start.clamp(1, max_line);
    let end = end.clamp(start, max_line);
    let join = |s: u32, e: u32| lines[(s as usize - 1)..=(e as usize - 1)].join("\n");

    let full = join(start, end);
    if full.len() <= cap {
        return Some(PackedWindow {
            start,
            end,
            content: full,
            truncated: false,
        });
    }
    let focus = focus.unwrap_or(start).clamp(start, end);
    for radius in (0..=FALLBACK_SNIPPET_RADIUS_LINES).rev() {
        let s = focus.saturating_sub(radius).max(start);
        let e = focus.saturating_add(radius).min(end);
        let text = join(s, e);
        if text.len() <= cap {
            return Some(PackedWindow {
                start: s,
                end: e,
                content: text,
                truncated: true,
            });
        }
    }
    Some(PackedWindow {
        start: focus,
        end: focus,
        content: truncate_utf8(&lines[focus as usize - 1], cap).to_string(),
        truncated: true,
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use xqua_home::MapEnv;
    use xqua_os::{NoFailpoints, RealClock, RealFs};

    use super::*;
    use crate::model::{
        DEFAULT_FAILURE_CONTEXT_BUDGET_BYTES, MAX_FAILURE_CONTEXT_BUDGET_BYTES,
        MIN_FAILURE_CONTEXT_BUDGET_BYTES,
    };

    const LIB_RS: &str = "\
pub fn add(a: i32, b: i32) -> i32 {
    a + b + 1
}
pub fn mul(a: i32, b: i32) -> i32 {
    a * b
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adds() {
        assert_eq!(add(1, 2), 3);
    }
    #[test]
    fn adds_twice() {
        assert_eq!(add(add(1, 1), 0), 2);
        let _ = mul(1, 1);
    }
}
";

    fn workspace(tag: &str, lib: &str) -> (PathBuf, PathBuf) {
        let scratch = xqua_test_support::scratch(tag);
        let ws = scratch.join("ws");
        std::fs::create_dir_all(ws.join("src")).expect("mkdir");
        std::fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .expect("manifest");
        std::fs::write(ws.join("src/lib.rs"), lib).expect("lib.rs");
        (scratch, ws)
    }

    fn run(
        scratch: &Path,
        ws: &Path,
        seeds: Vec<FailureSeed>,
        budget: usize,
    ) -> FailureContextReport {
        let (fs, clock, fp) = (RealFs, RealClock, NoFailpoints);
        let host = Host::new(&fs, &clock, &fp);
        let env =
            MapEnv::new().with_var("XQUA_HOME", scratch.join("home").to_string_lossy().as_ref());
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");
        build_failure_context(
            &home,
            &host,
            ws,
            &FailureContextRequest {
                seeds,
                budget_bytes: budget,
            },
        )
        .expect("failure context")
    }

    fn seed(test: &str, file: Option<&str>, line: Option<u32>) -> FailureSeed {
        FailureSeed {
            suite: "demo".into(),
            test: test.into(),
            file: file.map(str::to_string),
            line,
            column: None,
            message: "assertion failed".into(),
            left: Some("4".into()),
            right: Some("3".into()),
        }
    }

    fn assert_accounting(report: &FailureContextReport) {
        let sum: usize = report
            .frames
            .iter()
            .map(|f| f.content_bytes + f.callees.iter().map(|c| c.content_bytes).sum::<usize>())
            .sum();
        assert_eq!(report.used_bytes, sum);
        assert!(report.used_bytes <= report.budget_bytes);
    }

    #[test]
    fn test_failure_context_enclosing_and_callee_budget() {
        let (scratch, ws) = workspace("intel-fc-enclosing", LIB_RS);
        let seeds = vec![
            seed("tests::adds_twice", Some("src/lib.rs"), Some(17)),
            seed("tests::adds", Some("src/lib.rs"), Some(13)),
            seed("tests::adds", Some("src/lib.rs"), Some(13)),
        ];
        for budget in [
            MIN_FAILURE_CONTEXT_BUDGET_BYTES,
            DEFAULT_FAILURE_CONTEXT_BUDGET_BYTES,
            MAX_FAILURE_CONTEXT_BUDGET_BYTES,
        ] {
            let report = run(&scratch, &ws, seeds.clone(), budget);
            assert_eq!(report.status, "ok");
            assert_eq!(report.budget_bytes, budget);
            assert_eq!(report.omitted_failures, 0);
            assert_accounting(&report);
            assert_eq!(report.frames.len(), 2);

            let adds = &report.frames[0];
            assert_eq!(adds.test, "tests::adds");
            assert_eq!(adds.frame_kind, FailureFrameKind::EnclosingSymbol);
            assert_eq!(adds.symbol.as_deref(), Some("tests::adds"));
            assert_eq!(adds.focus_line, Some(13));
            assert_eq!((adds.start_line, adds.end_line), (Some(11), Some(14)));
            assert!(adds.content.as_deref().unwrap().contains("add(1, 2)"));
            let adds_callees: Vec<&str> = adds
                .callees
                .iter()
                .map(|c| c.qualified_name.as_str())
                .collect();
            assert_eq!(adds_callees, vec!["add"]);
            assert_eq!(
                adds.callees[0].content,
                "pub fn add(a: i32, b: i32) -> i32 {"
            );

            let twice = &report.frames[1];
            assert_eq!(twice.symbol.as_deref(), Some("tests::adds_twice"));
            let twice_callees: Vec<&str> = twice
                .callees
                .iter()
                .map(|c| c.qualified_name.as_str())
                .collect();
            assert_eq!(twice_callees, vec!["mul"], "shared `add` is emitted once");
        }

        let by_name = run(
            &scratch,
            &ws,
            vec![seed("demo::tests::adds", None, None)],
            0,
        );
        assert_eq!(by_name.budget_bytes, MIN_FAILURE_CONTEXT_BUDGET_BYTES);
        assert_eq!(
            by_name.frames[0].frame_kind,
            FailureFrameKind::EnclosingSymbol
        );
        assert_eq!(by_name.frames[0].symbol.as_deref(), Some("tests::adds"));
        assert_eq!(by_name.frames[0].focus_line, None);
    }

    #[test]
    fn test_failure_context_line_window_and_symlink_containment() {
        let (scratch, ws) = workspace("intel-fc-window", LIB_RS);
        let abs = ws.join("src/lib.rs").to_string_lossy().into_owned();
        #[allow(unused_mut)]
        let mut seeds = vec![
            seed("gap", Some("src/lib.rs"), Some(7)),
            seed("outside", Some("../secret.rs"), Some(1)),
            seed("absolute", Some(&abs), Some(13)),
            seed("past_eof", Some("src/lib.rs"), Some(999)),
        ];
        #[cfg(unix)]
        {
            std::fs::write(scratch.join("secret.rs"), "pub fn secret() {}\n").expect("secret");
            std::os::unix::fs::symlink(scratch.join("secret.rs"), ws.join("src/link.rs"))
                .expect("symlink");
            seeds.push(seed("linked", Some("src/link.rs"), Some(1)));
        }
        let report = run(&scratch, &ws, seeds, DEFAULT_FAILURE_CONTEXT_BUDGET_BYTES);
        assert_accounting(&report);
        let frame = |name: &str| report.frames.iter().find(|f| f.test == name).expect(name);

        let gap = frame("gap");
        assert_eq!(gap.frame_kind, FailureFrameKind::LineWindow);
        assert_eq!((gap.start_line, gap.end_line), (Some(1), Some(19)));
        assert_eq!(gap.focus_line, Some(7));

        let outside = frame("outside");
        assert_eq!(outside.frame_kind, FailureFrameKind::AssertionOnly);
        assert_eq!((outside.file.as_deref(), outside.content_bytes), (None, 0));
        assert_eq!(outside.left.as_deref(), Some("4"));

        let absolute = frame("absolute");
        assert_eq!(absolute.frame_kind, FailureFrameKind::EnclosingSymbol);
        assert_eq!(absolute.file.as_deref(), Some("src/lib.rs"));

        let past_eof = frame("past_eof");
        assert_eq!(past_eof.frame_kind, FailureFrameKind::AssertionOnly);
        assert!(past_eof.content.is_none());

        #[cfg(unix)]
        {
            let linked = frame("linked");
            assert_eq!(linked.frame_kind, FailureFrameKind::AssertionOnly);
            assert!(linked.content.is_none());
        }
    }

    #[test]
    fn test_failure_context_caps_seeds_and_windows_giant_tests() {
        let mut lib = String::from("#[test]\nfn giant() {\n");
        for i in 0..200 {
            lib.push_str(&format!("    let value_number_{i} = {i};\n"));
        }
        lib.push_str("}\n");
        let (scratch, ws) = workspace("intel-fc-giant", &lib);

        let report = run(
            &scratch,
            &ws,
            vec![seed("giant", Some("src/lib.rs"), Some(100))],
            MIN_FAILURE_CONTEXT_BUDGET_BYTES,
        );
        assert_accounting(&report);
        let giant = &report.frames[0];
        assert_eq!(giant.frame_kind, FailureFrameKind::EnclosingSymbol);
        assert!(report.truncated);
        let (start, end) = (giant.start_line.unwrap(), giant.end_line.unwrap());
        assert!(start <= 100 && 100 <= end && end - start <= 24);
        assert!(
            giant
                .content
                .as_deref()
                .unwrap()
                .contains("value_number_97 ")
        );

        let many: Vec<FailureSeed> = (0..10)
            .map(|i| seed(&format!("t{i:02}"), None, None))
            .collect();
        let capped = run(&scratch, &ws, many, DEFAULT_FAILURE_CONTEXT_BUDGET_BYTES);
        assert_eq!(capped.frames.len(), MAX_FAILURE_CONTEXT_ITEMS);
        assert_eq!(capped.omitted_failures, 2);
        assert_eq!(capped.frames[0].test, "t00");
        assert!(
            capped
                .frames
                .iter()
                .all(|f| f.frame_kind == FailureFrameKind::AssertionOnly)
        );
    }

    #[test]
    fn test_pack_window_shrinks_around_focus_and_truncates_utf8() {
        let lines: Vec<String> = (1..=30).map(|i| format!("line-{i:02}")).collect();
        let whole = pack_window(&lines, 1, 30, Some(15), 10_000).expect("whole");
        assert_eq!((whole.start, whole.end, whole.truncated), (1, 30, false));
        let narrow = pack_window(&lines, 1, 30, Some(15), 23).expect("narrow");
        assert_eq!((narrow.start, narrow.end), (14, 16));
        assert_eq!(narrow.content, "line-14\nline-15\nline-16");
        let emoji = vec!["\u{1F600}\u{1F600}".to_string()];
        let cut = pack_window(&emoji, 1, 1, None, 6).expect("cut");
        assert_eq!(cut.content, "\u{1F600}");
        assert!(pack_window(&lines, 1, 30, None, 0).is_none());
    }
}
