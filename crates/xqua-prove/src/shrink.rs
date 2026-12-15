//! Deterministic 3-phase crash input minimizer (`ddmin` + prefix/suffix trim + byte simplify).

use xqua_build::{parse_libtest_failure_diffs, strip_ansi_escapes, truncate_utf8_bytes};
use xqua_cas::hash::{hash, hex_encode};
use xqua_os::{Clock, Result};

use crate::model::{MAX_CRASH_PREVIEW_BYTES, MAX_SHRINK_STEPS};

/// Canonical signature of a crash/failure used to keep shrinking faithful to the same bug.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailureSignature {
    pub tag: String,
    pub panic_message: Option<String>,
    pub panic_location: Option<String>,
}

fn is_libtest_noise_line(trimmed: &str) -> bool {
    if trimmed.is_empty()
        || trimmed == "failures:"
        || trimmed.starts_with("test result:")
        || trimmed.starts_with("note: run with `RUST_BACKTRACE=")
    {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("running ") {
        let mut parts = rest.split_whitespace();
        if let (Some(count), Some(unit), None) = (parts.next(), parts.next(), parts.next())
            && count.bytes().all(|b| b.is_ascii_digit())
            && matches!(unit, "test" | "tests")
        {
            return true;
        }
    }
    false
}

fn normalize_output_lines(raw: &[u8]) -> Vec<String> {
    let text = strip_ansi_escapes(&String::from_utf8_lossy(raw));
    let mut lines = Vec::new();
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if is_libtest_noise_line(trimmed) {
            continue;
        }
        lines.push(trimmed.to_string());
    }
    lines
}

fn extract_panic_info(lines: &[String]) -> (Option<String>, Option<String>) {
    for (idx, line) in lines.iter().enumerate() {
        if let Some(pos) = line.find("panicked at ") {
            let after = &line[pos + "panicked at ".len()..];
            if let Some(body) = after.strip_prefix('\'')
                && let Some((msg, loc)) = body.rsplit_once("', ")
            {
                return (
                    Some(truncate_utf8_bytes(msg.trim(), 256)),
                    Some(loc.trim().replace('\\', "/")),
                );
            }
            let loc = after.trim_end_matches(':').trim().replace('\\', "/");
            let msg = lines
                .get(idx + 1)
                .map(|next| truncate_utf8_bytes(next.trim(), 256))
                .filter(|m| !m.is_empty());
            return (msg, (!loc.is_empty()).then_some(loc));
        }
    }
    (None, None)
}

/// Compute a canonical failure signature from exit/signal and output streams.
///
/// Strips ANSI escapes and libtest headers (`"running N test"`, `"test result:"`)
/// so empty `libtest` diffs never collapse unrelated panics into boilerplate lines.
pub fn compute_failure_signature(
    exit_code: Option<i32>,
    signal: Option<i32>,
    stdout: &[u8],
    stderr: &[u8],
) -> FailureSignature {
    let diffs = parse_libtest_failure_diffs("prove", stdout, stderr);
    let out_lines = normalize_output_lines(stdout);
    let err_lines = normalize_output_lines(stderr);

    let (panic_message, panic_location) = if let Some(first) = diffs.first() {
        (
            Some(truncate_utf8_bytes(&first.message, 256)),
            first.panic_location.clone(),
        )
    } else {
        let (msg, loc) = extract_panic_info(&err_lines);
        if msg.is_some() || loc.is_some() {
            (msg, loc)
        } else {
            extract_panic_info(&out_lines)
        }
    };

    let exit_label = exit_code.map_or_else(|| "none".to_string(), |c| c.to_string());
    let sig_label = signal.map_or_else(|| "none".to_string(), |s| s.to_string());

    let mut payload = Vec::new();
    for diff in &diffs {
        payload.extend_from_slice(diff.test.as_bytes());
        payload.push(0);
        if let Some(loc) = &diff.panic_location {
            payload.extend_from_slice(loc.as_bytes());
        }
        payload.push(0);
        payload.extend_from_slice(diff.message.as_bytes());
        payload.push(0);
        if let Some(left) = &diff.left {
            payload.extend_from_slice(left.as_bytes());
        }
        payload.push(0);
        if let Some(right) = &diff.right {
            payload.extend_from_slice(right.as_bytes());
        }
        payload.push(b'\n');
    }
    if diffs.is_empty() {
        for line in err_lines.iter().chain(out_lines.iter()) {
            if payload.len() >= 8_192 {
                break;
            }
            payload.extend_from_slice(line.as_bytes());
            payload.push(b'\n');
        }
    }

    let digest = hex_encode(&hash(
        "xqua/prove-failure-sig/v1",
        &[exit_label.as_bytes(), sig_label.as_bytes(), &payload],
    ));
    FailureSignature {
        tag: format!("exit={exit_label}|sig={sig_label}|hash={digest}"),
        panic_message,
        panic_location,
    }
}

/// Deterministic 3-phase minimizer bounded by `max_steps` (`<= MAX_SHRINK_STEPS`) and `timeout_ms`.
pub fn shrink_input<F>(
    initial: &[u8],
    initial_sig: &FailureSignature,
    max_steps: usize,
    timeout_ms: u64,
    clock: &dyn Clock,
    mut test_fn: F,
) -> Result<Vec<u8>>
where
    F: FnMut(&[u8]) -> Result<Option<FailureSignature>>,
{
    let mut current = initial.to_vec();
    if current.is_empty() {
        return Ok(current);
    }

    let budget = max_steps.min(MAX_SHRINK_STEPS);
    let mut steps = 0usize;
    let start_ns = clock.mono_ns();
    let deadline_ns = start_ns.saturating_add(timeout_ms.saturating_mul(1_000_000));

    let within_budget = |steps: usize, clock: &dyn Clock| -> bool {
        steps < budget && clock.mono_ns() < deadline_ns && !xqua_os::termination_requested()
    };

    // Phase 1 & Phase 2 only run when `current.len() > 1` so `len / 2 == 0` can never spin.
    if current.len() > 1 {
        // Phase 1: deterministic `ddmin` chunk deletion.
        let mut chunk = current.len() / 2;
        while chunk >= 1 && current.len() > 1 && within_budget(steps, clock) {
            let mut offset = 0usize;
            let mut reduced = false;
            while offset < current.len() && current.len() > 1 && within_budget(steps, clock) {
                let end = (offset + chunk).min(current.len());
                if end - offset >= current.len() {
                    break;
                }
                let mut candidate = Vec::with_capacity(current.len() - (end - offset));
                candidate.extend_from_slice(&current[..offset]);
                candidate.extend_from_slice(&current[end..]);
                steps += 1;
                if test_fn(&candidate)?.as_ref() == Some(initial_sig) {
                    current = candidate;
                    reduced = true;
                } else {
                    offset += chunk;
                }
            }
            if reduced {
                if current.len() <= 1 {
                    break;
                }
                chunk = chunk.min(current.len() / 2);
            } else {
                chunk /= 2;
            }
        }

        // Phase 2a: check empty input once, then binary-search shortest prefix.
        if current.len() > 1 && within_budget(steps, clock) {
            steps += 1;
            if test_fn(&[])?.as_ref() == Some(initial_sig) {
                return Ok(Vec::new());
            }
        }
        if current.len() > 1 {
            let mut lo = 1usize;
            let mut hi = current.len();
            while lo < hi && within_budget(steps, clock) {
                let mid = lo + (hi - lo) / 2;
                steps += 1;
                if test_fn(&current[..mid])?.as_ref() == Some(initial_sig) {
                    hi = mid;
                } else {
                    lo = mid + 1;
                }
            }
            if hi < current.len() {
                current.truncate(hi);
            }
        }
        // Phase 2b: binary-search longest leading byte drop.
        if current.len() > 1 {
            let mut lo = 0usize;
            let mut hi = current.len() - 1;
            let mut best_start = 0usize;
            while lo < hi && within_budget(steps, clock) {
                let mid = lo + (hi - lo).div_ceil(2);
                steps += 1;
                if test_fn(&current[mid..])?.as_ref() == Some(initial_sig) {
                    best_start = mid;
                    lo = mid;
                } else {
                    hi = mid - 1;
                }
            }
            if best_start > 0 {
                current.drain(0..best_start);
            }
        }
    }

    // Phase 3: byte simplification (`0x00`, `'a'`, `'0'`, `b / 2`, `b - 1`).
    for idx in 0..current.len() {
        if !within_budget(steps, clock) {
            break;
        }
        let orig = current[idx];
        let mut candidates = [0u8; 5];
        let mut cand_len = 0usize;
        for cand in [0x00, b'a', b'0', orig / 2, orig.saturating_sub(1)] {
            if cand != orig && !candidates[..cand_len].contains(&cand) {
                candidates[cand_len] = cand;
                cand_len += 1;
            }
        }
        for &cand in &candidates[..cand_len] {
            if !within_budget(steps, clock) {
                break;
            }
            let mut trial = current.clone();
            trial[idx] = cand;
            steps += 1;
            if test_fn(&trial)?.as_ref() == Some(initial_sig) {
                current[idx] = cand;
                break;
            }
        }
    }

    Ok(current)
}

/// Format bounded hex and optional UTF-8 previews (`<= MAX_CRASH_PREVIEW_BYTES`) for `CrashArtifact`.
pub fn format_crash_previews(bytes: &[u8]) -> (String, Option<String>) {
    let max_raw_for_hex = MAX_CRASH_PREVIEW_BYTES / 2;
    let hex_slice = &bytes[..bytes.len().min(max_raw_for_hex)];
    let preview_hex = hex_encode(hex_slice);
    let preview_utf8 = if bytes.is_empty() {
        Some(String::new())
    } else {
        let lossy = String::from_utf8_lossy(bytes);
        let cleaned: String = lossy
            .chars()
            .map(|c| {
                if c.is_control() && c != '\n' && c != '\t' {
                    '.'
                } else {
                    c
                }
            })
            .collect();
        Some(truncate_utf8_bytes(&cleaned, MAX_CRASH_PREVIEW_BYTES))
    };
    (preview_hex, preview_utf8)
}
