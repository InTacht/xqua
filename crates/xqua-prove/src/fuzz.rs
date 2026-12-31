//! Pure-Rust stable fuzzing runner (`"native"` and optional `"libfuzzer"`).

use std::{
    collections::BTreeSet,
    io::Write,
    path::{Path, PathBuf},
};

use serde::Deserialize;
use xqua_build::{ProcessOutcome, TracedEphemeralOutcome, default_env};
use xqua_cas::{
    BlobKey, Cas,
    hash::{hash, hex_trunc},
};
use xqua_home::Home;
use xqua_os::{Error, FileMode, Host, ReadPatchStatus, Result};
use xqua_workspace::{ProveFuzzEngine, ProveFuzzSpec, ProveTargetKind};

use crate::{
    corpus::{commit_fuzz_target_with_tapes, load_corpus_index, target_slug},
    model::{
        CorpusEntry, CrashArtifact, FuzzTargetReport, MAX_PROVE_FUZZ_RUNS, MAX_PROVE_TIMEOUT_MS,
        MAX_SHRINK_STEPS, MIN_PROVE_TIMEOUT_MS, ProveEnv, RegressionTape, SplitMix64,
        binary_ro_paths, format_seed_hex, materialize_prove_read_patch, parse_seed_u64,
        run_traced_with_timeout,
    },
    shrink::{FailureSignature, compute_failure_signature, format_crash_previews, shrink_input},
    tape::{TAPE_MAGIC, recover_inflight_tape},
};

#[derive(Debug, Deserialize)]
struct BatchOutLine {
    iter: u64,
    status: String,
    #[serde(default)]
    cov_digest: Option<String>,
    #[serde(default)]
    input_hex: Option<String>,
    #[serde(default)]
    panic_msg: Option<String>,
    #[serde(default)]
    panic_loc: Option<String>,
}

const INTERESTING_U8: &[u8] = &[0x00, 0x01, 0x7f, 0x80, 0xff];
const INTERESTING_I16: &[i16] = &[i16::MIN, -1, 0, 1, i16::MAX];
const INTERESTING_I32: &[i32] = &[i32::MIN, -1, 0, 1, i32::MAX];
const INTERESTING_I64: &[i64] = &[i64::MIN, -1, 0, 1, i64::MAX];

/// Deterministic 8-operator fuzz mutator driven by [`SplitMix64`].
pub fn fuzz_mutator(
    rng: &mut SplitMix64,
    input: &[u8],
    corpus: &[Vec<u8>],
    max_input_bytes: usize,
) -> Vec<u8> {
    let max_len = max_input_bytes.max(1);
    let mut buf = input.to_vec();
    if buf.is_empty() {
        let len = (rng.next_usize(16) + 1).min(max_len);
        buf.resize(len, 0);
        rng.fill_bytes(&mut buf);
        return buf;
    }

    let op = rng.next_usize(8);
    match op {
        // 1. Single bit flip.
        0 => {
            let idx = rng.next_usize(buf.len());
            let bit = (rng.next_u64() % 8) as u8;
            buf[idx] ^= 1u8 << bit;
        }
        // 2. Byte flip / XOR with non-zero byte.
        1 => {
            let idx = rng.next_usize(buf.len());
            let mask = ((rng.next_u64() % 255) + 1) as u8;
            buf[idx] ^= mask;
        }
        // 3. Interesting byte/word constants.
        2 => {
            let idx = rng.next_usize(buf.len());
            let choice = rng.next_usize(4);
            let big_endian = (rng.next_u64() & 1) == 1;
            match choice {
                0 => {
                    buf[idx] = INTERESTING_U8[rng.next_usize(INTERESTING_U8.len())];
                }
                1 if buf.len() >= 2 => {
                    let pos = rng.next_usize(buf.len() - 1);
                    let val = INTERESTING_I16[rng.next_usize(INTERESTING_I16.len())];
                    let bytes = if big_endian {
                        val.to_be_bytes()
                    } else {
                        val.to_le_bytes()
                    };
                    buf[pos..pos + 2].copy_from_slice(&bytes);
                }
                2 if buf.len() >= 4 => {
                    let pos = rng.next_usize(buf.len() - 3);
                    let val = INTERESTING_I32[rng.next_usize(INTERESTING_I32.len())];
                    let bytes = if big_endian {
                        val.to_be_bytes()
                    } else {
                        val.to_le_bytes()
                    };
                    buf[pos..pos + 4].copy_from_slice(&bytes);
                }
                3 if buf.len() >= 8 => {
                    let pos = rng.next_usize(buf.len() - 7);
                    let val = INTERESTING_I64[rng.next_usize(INTERESTING_I64.len())];
                    let bytes = if big_endian {
                        val.to_be_bytes()
                    } else {
                        val.to_le_bytes()
                    };
                    buf[pos..pos + 8].copy_from_slice(&bytes);
                }
                _ => {
                    buf[idx] = INTERESTING_U8[rng.next_usize(INTERESTING_U8.len())];
                }
            }
        }
        // 4. Small integer arithmetic (+/- 1..=35).
        3 => {
            let idx = rng.next_usize(buf.len());
            let delta = ((rng.next_u64() % 35) + 1) as u8;
            if (rng.next_u64() & 1) == 0 {
                buf[idx] = buf[idx].wrapping_add(delta);
            } else {
                buf[idx] = buf[idx].wrapping_sub(delta);
            }
        }
        // 5. Random byte overwrite or insert (bounded by max_input_bytes).
        4 => {
            let insert = (rng.next_u64() & 1) == 0 && buf.len() < max_len;
            let count = rng.next_usize(16) + 1;
            if insert {
                let avail = max_len - buf.len();
                let ins_len = count.min(avail).max(1);
                let pos = rng.next_usize(buf.len() + 1);
                let mut patch = vec![0u8; ins_len];
                rng.fill_bytes(&mut patch);
                buf.splice(pos..pos, patch);
            } else {
                let pos = rng.next_usize(buf.len());
                let ov_len = count.min(buf.len() - pos).max(1);
                rng.fill_bytes(&mut buf[pos..pos + ov_len]);
            }
        }
        // 6. Slice deletion (preserving >= 1 byte or allowing empty input).
        5 => {
            if buf.len() == 1 {
                if (rng.next_u64() & 3) == 0 {
                    buf.clear();
                }
            } else {
                let start = rng.next_usize(buf.len());
                let max_del = buf.len() - start;
                let del_len = (rng.next_usize(max_del) + 1).min(max_del);
                buf.drain(start..start + del_len);
            }
        }
        // 7. Intra-input block duplication.
        6 => {
            if buf.len() < max_len {
                let start = rng.next_usize(buf.len());
                let max_blk = (buf.len() - start).min(max_len - buf.len()).min(32);
                if max_blk > 0 {
                    let blk_len = rng.next_usize(max_blk) + 1;
                    let slice = buf[start..start + blk_len].to_vec();
                    let dst = rng.next_usize(buf.len() + 1);
                    buf.splice(dst..dst, slice);
                }
            } else {
                let idx = rng.next_usize(buf.len());
                buf[idx] ^= 0x55;
            }
        }
        // 8. Cross-seed splice from active CAS corpus.
        _ => {
            if let Some(other) = (!corpus.is_empty()).then(|| &corpus[rng.next_usize(corpus.len())])
                && !other.is_empty()
            {
                let cut_a = rng.next_usize(buf.len() + 1);
                let cut_b = rng.next_usize(other.len());
                let mut spliced = Vec::with_capacity((cut_a + (other.len() - cut_b)).min(max_len));
                spliced.extend_from_slice(&buf[..cut_a]);
                let rem = max_len.saturating_sub(spliced.len());
                let take = (other.len() - cut_b).min(rem);
                spliced.extend_from_slice(&other[cut_b..cut_b + take]);
                buf = spliced;
            } else {
                let idx = rng.next_usize(buf.len());
                buf[idx] = buf[idx].wrapping_add(1);
            }
        }
    }
    if buf.len() > max_len {
        buf.truncate(max_len);
    }
    buf
}

fn target_argv(spec: &ProveFuzzSpec, binary: &Path) -> Vec<String> {
    let mut argv = vec![binary.to_string_lossy().into_owned()];
    match spec.target_kind {
        ProveTargetKind::Bin => {}
        ProveTargetKind::Test | ProveTargetKind::Lib => {
            if let Some(entry) = &spec.entry {
                argv.push("--exact".to_string());
                argv.push(entry.clone());
            }
            argv.push("--nocapture".to_string());
        }
    }
    argv
}

fn write_scratch_file(host: &Host<'_>, path: &Path, bytes: &[u8]) -> Result<()> {
    let mut writer = host
        .fs
        .create_writer(path, FileMode::Private)
        .map_err(|e| Error::from_io("prove.fuzz_write", e))?;
    writer
        .write_all(bytes)
        .map_err(|e| Error::from_io("prove.fuzz_write", e))
}

fn encode_batch_in(items: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + items.len() * 16);
    out.extend_from_slice(b"XQB1");
    out.extend_from_slice(&(items.len() as u64).to_le_bytes());
    for (seed, bytes) in items {
        out.extend_from_slice(&seed.to_le_bytes());
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&bytes[..len as usize]);
    }
    out
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let trimmed = text.trim();
    if !trimmed.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn behavioral_cov_digest(outcome: &TracedEphemeralOutcome) -> String {
    let exit_le = outcome.outcome.outcome.evidence_exit().to_le_bytes();
    let digest = hash(
        "xqua/prove-cov/v1",
        &[&exit_le, &outcome.outcome.stdout, &outcome.outcome.stderr],
    );
    hex_trunc(&digest, 8)
}

fn failure_sig_from_outcome(outcome: &TracedEphemeralOutcome) -> Option<FailureSignature> {
    match outcome.outcome.outcome {
        ProcessOutcome::Exited { exit: 0 } => None,
        ProcessOutcome::Exited { exit } => Some(compute_failure_signature(
            Some(exit),
            None,
            &outcome.outcome.stdout,
            &outcome.outcome.stderr,
        )),
        ProcessOutcome::Signaled { signal } => Some(compute_failure_signature(
            None,
            Some(signal),
            &outcome.outcome.stdout,
            &outcome.outcome.stderr,
        )),
        ProcessOutcome::Cancelled => Some(compute_failure_signature(
            Some(130),
            None,
            &outcome.outcome.stdout,
            &outcome.outcome.stderr,
        )),
    }
}

fn build_crash_artifact(
    cas: &Cas<'_>,
    target: &str,
    raw_bytes: &[u8],
    minimized_bytes: &[u8],
    sig: &FailureSignature,
    seed_hex: &str,
    now_ms: u64,
) -> Result<CrashArtifact> {
    let raw_blob = cas.put_blob(raw_bytes)?;
    let minimized_blob = cas.put_blob(minimized_bytes)?;
    let crash_id = hex_trunc(
        &hash(
            "xqua/prove-crash/v1",
            &[
                target.as_bytes(),
                minimized_blob.as_str().as_bytes(),
                sig.tag.as_bytes(),
            ],
        ),
        8,
    );
    let (minimized_preview_hex, minimized_preview_utf8) = format_crash_previews(minimized_bytes);
    Ok(CrashArtifact {
        crash_id,
        target: target.to_string(),
        raw_blob: raw_blob.as_str().to_string(),
        minimized_blob: minimized_blob.as_str().to_string(),
        raw_size: raw_bytes.len() as u64,
        minimized_size: minimized_bytes.len() as u64,
        minimized_preview_hex,
        minimized_preview_utf8,
        failure_sig: sig.tag.clone(),
        panic_message: sig.panic_message.clone(),
        panic_location: sig.panic_location.clone(),
        repro_cmd: format!("xqua prove fuzz --target {target} --seed {seed_hex}"),
        seed_hex: seed_hex.to_string(),
        added_at_ms: now_ms,
        promoted_path: None,
    })
}

struct TraceSummary {
    sandbox: String,
    net_enforced: bool,
    read_patch_status: String,
    read_patch_backend: String,
    read_patch_blob: Option<String>,
    impurities: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn record_trace_summary(
    home: &Home,
    cas: &Cas<'_>,
    env: &ProveEnv,
    scratch_dir: &Path,
    ro_paths: &[PathBuf],
    t0: xqua_build::CaptureClock,
    traced: &TracedEphemeralOutcome,
    summary: &mut TraceSummary,
) -> Result<()> {
    summary.sandbox = traced.outcome.sandbox.clone();
    summary.net_enforced = traced.sandbox_status.net_enforced();
    let allowed_rw = [scratch_dir];
    let (captured, impurities) = materialize_prove_read_patch(
        home,
        &env.ws_root,
        scratch_dir,
        ro_paths,
        &allowed_rw,
        t0,
        env.read_patch,
        traced,
        true,
    )?;
    summary.read_patch_status = captured.status.as_str().to_string();
    summary.read_patch_backend = captured.backend.label().to_string();
    for imp in impurities {
        if !summary.impurities.contains(&imp) {
            summary.impurities.push(imp);
        }
    }
    if captured.status == ReadPatchStatus::Verified
        && summary.read_patch_blob.is_none()
        && let Some(patch) = &captured.patch
    {
        let json_bytes = xqua_cas::canonical_json(patch)?;
        let blob = cas.put_blob(&json_bytes)?;
        summary.read_patch_blob = Some(blob.as_str().to_string());
    }
    Ok(())
}

/// Execute one `[[prove.fuzz]]` target (`"native"` or `"libfuzzer"`), shrink any crash,
/// and commit CAS corpus & crash artifacts under rank 18.
#[allow(clippy::too_many_arguments)]
pub fn run_fuzz_target(
    home: &Home,
    host: &Host<'_>,
    env: &ProveEnv,
    spec: &ProveFuzzSpec,
    binary: &Path,
    runs_override: Option<u64>,
    seed_override: Option<&str>,
    timeout_ms_override: Option<u64>,
    _no_cache: bool,
) -> Result<FuzzTargetReport> {
    let start_ns = host.clock.mono_ns();
    let max_runs = runs_override
        .unwrap_or(spec.max_runs)
        .clamp(1, MAX_PROVE_FUZZ_RUNS);
    let timeout_ms = timeout_ms_override
        .unwrap_or(spec.timeout_ms)
        .clamp(MIN_PROVE_TIMEOUT_MS, MAX_PROVE_TIMEOUT_MS);
    let root_seed = match seed_override.or(spec.seed.as_deref()) {
        Some(raw) => parse_seed_u64(raw)?,
        None => 1u64,
    };

    let cas = Cas::new(home, host);
    let initial_index = load_corpus_index(home, host, &env.ws_key, &spec.name)?;
    let mut seed_pool: Vec<Vec<u8>> = Vec::new();
    let mut known_cov: BTreeSet<String> = BTreeSet::new();
    for entry in &initial_index.entries {
        if !entry.cov_digest.is_empty() {
            known_cov.insert(entry.cov_digest.clone());
        }
        if seed_pool.len() < 256
            && let Ok(key) = BlobKey::parse(&entry.blob_key)
            && let Ok(bytes) = cas.get_blob(&key)
        {
            seed_pool.push(bytes);
        }
    }

    let slug = target_slug(&spec.name)?;
    let scratch_dir = home
        .path("build/scratch")
        .join(format!("prove-fuzz-{}-{slug}", env.ws_key));
    host.fs
        .create_dir_all(&scratch_dir)
        .map_err(|e| Error::from_io("prove.scratch", e))?;

    let ro_paths = binary_ro_paths(env, binary);
    let mut trace_summary = TraceSummary {
        sandbox: env.sandbox.as_str().to_string(),
        net_enforced: false,
        read_patch_status: env.read_patch.as_str().to_string(),
        read_patch_backend: "unsupported".to_string(),
        read_patch_blob: None,
        impurities: Vec::new(),
    };

    let mut new_entries = Vec::new();
    let mut new_crashes = Vec::new();
    let mut runs_executed = 0u64;
    let mut regression_tapes_replayed = 0usize;
    let mut graduated_regression_tapes = 0usize;
    let mut tape_recovered_crashes = 0usize;
    let mut graduated_tapes: Vec<RegressionTape> = Vec::new();
    let mut replace_crashes: Option<Vec<CrashArtifact>> = None;
    let mut replace_tapes: Option<Vec<RegressionTape>> = None;

    match spec.engine {
        ProveFuzzEngine::Libfuzzer => {
            let corpus_dir = scratch_dir.join("corpus");
            let _ = host.fs.remove_dir_all(&corpus_dir);
            host.fs
                .create_dir_all(&corpus_dir)
                .map_err(|e| Error::from_io("prove.fuzz_corpus_dir", e))?;
            for entry in &initial_index.entries {
                if let Ok(key) = BlobKey::parse(&entry.blob_key)
                    && let Ok(bytes) = cas.get_blob(&key)
                {
                    let seed_file = corpus_dir.join(format!("{}.bin", entry.blob_key));
                    write_scratch_file(host, &seed_file, &bytes)?;
                }
            }
            let secs = timeout_ms.div_ceil(1_000).max(1);
            let mut argv = vec![
                binary.to_string_lossy().into_owned(),
                format!("-seed={root_seed}"),
                format!("-runs={max_runs}"),
                format!("-max_len={}", spec.max_input_bytes),
                format!("-timeout={secs}"),
                format!("-artifact_prefix={}/artifact-", scratch_dir.display()),
                corpus_dir.to_string_lossy().into_owned(),
            ];
            if matches!(
                spec.target_kind,
                ProveTargetKind::Test | ProveTargetKind::Lib
            ) && let Some(entry) = &spec.entry
            {
                argv.insert(1, entry.clone());
                argv.insert(1, "--exact".to_string());
            }
            let child_env = default_env(&env.extra_env);
            let (traced, t0) = run_traced_with_timeout(
                home,
                host,
                env,
                binary,
                &argv,
                &env.ws_root,
                &child_env,
                &scratch_dir,
                &ro_paths,
                std::slice::from_ref(&scratch_dir),
                timeout_ms,
                true,
            )?;
            record_trace_summary(
                home,
                &cas,
                env,
                &scratch_dir,
                &ro_paths,
                t0,
                &traced,
                &mut trace_summary,
            )?;

            let mut artifact_files = Vec::new();
            if let Ok(dir_entries) = host.fs.read_dir(&scratch_dir) {
                for de in dir_entries {
                    if !de.is_dir && de.name.starts_with("artifact-") {
                        artifact_files.push(scratch_dir.join(&de.name));
                    }
                }
            }
            if artifact_files.is_empty()
                && !matches!(traced.outcome.outcome, ProcessOutcome::Exited { exit: 0 })
            {
                let stderr_text = String::from_utf8_lossy(&traced.outcome.stderr);
                let stdout_text = String::from_utf8_lossy(&traced.outcome.stdout);
                return Err(Error::operational(
                    "prove.fuzz_backend_unsupported",
                    format!(
                        "fuzz target {:?} configured engine = \"libfuzzer\", which is unsupported by this binary/toolchain (exit {}): {}{}",
                        spec.name,
                        traced.outcome.outcome.exit_code(),
                        stderr_text.trim(),
                        stdout_text.trim(),
                    ),
                ));
            }
            runs_executed = max_runs;

            if let Ok(corpus_entries) = host.fs.read_dir(&corpus_dir) {
                for ce in corpus_entries {
                    if ce.is_dir {
                        continue;
                    }
                    let path = corpus_dir.join(&ce.name);
                    if let Ok(bytes) = host.fs.read(&path) {
                        let blob = cas.put_blob(&bytes)?;
                        let cov_digest =
                            hex_trunc(&hash("xqua/prove-libfuzz-cov/v1", &[&bytes]), 8);
                        if known_cov.insert(cov_digest.clone()) {
                            new_entries.push(CorpusEntry {
                                blob_key: blob.as_str().to_string(),
                                size_bytes: bytes.len() as u64,
                                cov_digest,
                                declared_seed: false,
                                added_at_ms: host.clock.wall_ms(),
                            });
                        }
                    }
                }
            }
            for art_path in artifact_files {
                let raw_bytes = host
                    .fs
                    .read(&art_path)
                    .map_err(|e| Error::from_io("prove.fuzz_artifact_read", e))?;
                let sig = failure_sig_from_outcome(&traced).unwrap_or_else(|| {
                    compute_failure_signature(
                        Some(1),
                        None,
                        &traced.outcome.stdout,
                        &traced.outcome.stderr,
                    )
                });
                let seed_hex = format_seed_hex(root_seed);
                let crash = build_crash_artifact(
                    &cas,
                    &spec.name,
                    &raw_bytes,
                    &raw_bytes,
                    &sig,
                    &seed_hex,
                    host.clock.wall_ms(),
                )?;
                new_crashes.push(crash);
            }
        }
        ProveFuzzEngine::Native => {
            let mut rng = SplitMix64::new(root_seed);
            let argv = target_argv(spec, binary);
            let input_path = scratch_dir.join("input.bin");
            let tape_in_path = scratch_dir.join("tape.in");
            let active_tape_path = scratch_dir.join("active.tape");
            let batch_in_path = scratch_dir.join("batch.in");
            let batch_out_path = scratch_dir.join("batch.out");
            let _ = host.fs.remove_file(&batch_in_path);
            let _ = host.fs.remove_file(&batch_out_path);

            // Phase 0: Crash-first replay of open crashes & auto-graduation on fix.
            let mut remaining_open_crashes = Vec::new();
            for crash in &initial_index.crashes {
                if let Ok(key) = BlobKey::parse(&crash.minimized_blob)
                    && let Ok(min_bytes) = cas.get_blob(&key)
                {
                    let (traced, t0) = run_replay_with_tape_in(
                        home,
                        host,
                        env,
                        binary,
                        &argv,
                        &scratch_dir,
                        &ro_paths,
                        &spec.name,
                        &crash.seed_hex,
                        &input_path,
                        &tape_in_path,
                        &min_bytes,
                        timeout_ms,
                        true,
                    )?;
                    record_trace_summary(
                        home,
                        &cas,
                        env,
                        &scratch_dir,
                        &ro_paths,
                        t0,
                        &traced,
                        &mut trace_summary,
                    )?;
                    if failure_sig_from_outcome(&traced).is_some() {
                        let duration_ms = host.clock.mono_ns().saturating_sub(start_ns) / 1_000_000;
                        return Ok(FuzzTargetReport {
                            target: spec.name.clone(),
                            package: spec.package.clone(),
                            engine: spec.engine.as_str().to_string(),
                            runs_executed: 0,
                            corpus_size: initial_index.entries.len(),
                            new_corpus_entries: 0,
                            unique_cov_digests: known_cov.len(),
                            crashes: vec![crash.clone()],
                            passed: false,
                            duration_ms,
                            corpus_tree: initial_index.tree_hash.clone(),
                            sandbox: trace_summary.sandbox,
                            net_enforced: trace_summary.net_enforced,
                            read_patch_status: trace_summary.read_patch_status,
                            read_patch_backend: trace_summary.read_patch_backend,
                            read_patch_blob: trace_summary.read_patch_blob,
                            impurities: trace_summary.impurities,
                            regression_tapes_replayed,
                            regression_tapes_retained: initial_index.regression_tapes.len(),
                            graduated_regression_tapes,
                            tape_recovered_crashes,
                        });
                    }
                    let now_ms = host.clock.wall_ms();
                    let tape_id = hex_trunc(
                        &hash(
                            "xqua/prove-tape/v1",
                            &[spec.name.as_bytes(), crash.minimized_blob.as_bytes()],
                        ),
                        8,
                    );
                    graduated_tapes.push(RegressionTape {
                        tape_id,
                        blob_key: crash.minimized_blob.clone(),
                        size_bytes: crash.minimized_size,
                        original_failure_sig: crash.failure_sig.clone(),
                        added_at_ms: now_ms,
                        last_verified_ms: now_ms,
                    });
                    graduated_regression_tapes += 1;
                } else {
                    remaining_open_crashes.push(crash.clone());
                }
            }

            // Phase 1: Replay 64-entry regression tape ring before new exploration.
            let mut updated_tapes = initial_index.regression_tapes.clone();
            let root_seed_hex = format_seed_hex(root_seed);
            for tape in &mut updated_tapes {
                if let Ok(key) = BlobKey::parse(&tape.blob_key)
                    && let Ok(tape_bytes) = cas.get_blob(&key)
                {
                    let (traced, t0) = run_replay_with_tape_in(
                        home,
                        host,
                        env,
                        binary,
                        &argv,
                        &scratch_dir,
                        &ro_paths,
                        &spec.name,
                        &root_seed_hex,
                        &input_path,
                        &tape_in_path,
                        &tape_bytes,
                        timeout_ms,
                        true,
                    )?;
                    regression_tapes_replayed += 1;
                    record_trace_summary(
                        home,
                        &cas,
                        env,
                        &scratch_dir,
                        &ro_paths,
                        t0,
                        &traced,
                        &mut trace_summary,
                    )?;
                    if let Some(sig) = failure_sig_from_outcome(&traced) {
                        let crash = build_crash_artifact(
                            &cas,
                            &spec.name,
                            &tape_bytes,
                            &tape_bytes,
                            &sig,
                            &root_seed_hex,
                            host.clock.wall_ms(),
                        )?;
                        new_crashes.push(crash);
                        let committed = commit_fuzz_target_with_tapes(
                            home,
                            host,
                            &env.ws_key,
                            &spec.name,
                            Vec::new(),
                            new_crashes.clone(),
                            Some(remaining_open_crashes),
                            graduated_tapes,
                            Some(updated_tapes),
                        )?;
                        let duration_ms = host.clock.mono_ns().saturating_sub(start_ns) / 1_000_000;
                        return Ok(FuzzTargetReport {
                            target: spec.name.clone(),
                            package: spec.package.clone(),
                            engine: spec.engine.as_str().to_string(),
                            runs_executed,
                            corpus_size: committed.entries.len(),
                            new_corpus_entries: 0,
                            unique_cov_digests: known_cov.len(),
                            crashes: new_crashes,
                            passed: false,
                            duration_ms,
                            corpus_tree: committed.tree_hash,
                            sandbox: trace_summary.sandbox,
                            net_enforced: trace_summary.net_enforced,
                            read_patch_status: trace_summary.read_patch_status,
                            read_patch_backend: trace_summary.read_patch_backend,
                            read_patch_blob: trace_summary.read_patch_blob,
                            impurities: trace_summary.impurities,
                            regression_tapes_replayed,
                            regression_tapes_retained: committed.regression_tapes.len(),
                            graduated_regression_tapes,
                            tape_recovered_crashes,
                        });
                    }
                    tape.last_verified_ms = host.clock.wall_ms();
                }
            }

            replace_crashes = Some(remaining_open_crashes);
            replace_tapes = Some(updated_tapes);

            // Phase 2: Streaming tape capture & fresh-child shrink verification.

            let gen_next_input =
                |rng: &mut SplitMix64, seed_pool: &[Vec<u8>], iter_idx: u64| -> (u64, Vec<u8>) {
                    let iter_seed = rng.next_u64();
                    let bytes = if seed_pool.is_empty() && iter_idx == 0 {
                        vec![0u8; 4.min(spec.max_input_bytes)]
                    } else if !seed_pool.is_empty() && (iter_idx as usize) < seed_pool.len() {
                        seed_pool[iter_idx as usize].clone()
                    } else {
                        let base = if seed_pool.is_empty() {
                            &[][..]
                        } else {
                            &seed_pool[rng.next_usize(seed_pool.len())]
                        };
                        fuzz_mutator(rng, base, seed_pool, spec.max_input_bytes)
                    };
                    (iter_seed, bytes)
                };

            let first_chunk = max_runs.min(1_024);
            let mut batch_items = Vec::with_capacity(first_chunk as usize);
            for idx in 0..first_chunk {
                batch_items.push(gen_next_input(&mut rng, &seed_pool, idx));
            }
            let iter0_seed = batch_items[0].0;
            let iter0_bytes = batch_items[0].1.clone();
            write_scratch_file(host, &input_path, &iter0_bytes)?;
            write_scratch_file(host, &batch_in_path, &encode_batch_in(&batch_items))?;
            write_scratch_file(host, &active_tape_path, TAPE_MAGIC)?;

            let mut probe_env = default_env(&env.extra_env);
            xqua_os::env_upsert(&mut probe_env, "XQUA_PROVE_BATCH", "1".to_string());
            xqua_os::env_upsert(
                &mut probe_env,
                "XQUA_PROVE_BATCH_IN",
                batch_in_path.to_string_lossy().into_owned(),
            );
            xqua_os::env_upsert(
                &mut probe_env,
                "XQUA_PROVE_BATCH_OUT",
                batch_out_path.to_string_lossy().into_owned(),
            );
            xqua_os::env_upsert(
                &mut probe_env,
                "XQUA_PROVE_INPUT",
                input_path.to_string_lossy().into_owned(),
            );
            xqua_os::env_upsert(
                &mut probe_env,
                "XQUA_PROVE_TAPE_OUT",
                active_tape_path.to_string_lossy().into_owned(),
            );
            xqua_os::env_upsert(
                &mut probe_env,
                "XQUA_PROVE_TAPE_MAX_BYTES",
                spec.max_input_bytes.to_string(),
            );
            xqua_os::env_upsert(
                &mut probe_env,
                "XQUA_PROVE_SEED",
                format_seed_hex(iter0_seed),
            );
            xqua_os::env_upsert(&mut probe_env, "XQUA_PROVE_TARGET", spec.name.clone());

            let (first_traced, first_t0) = run_traced_with_timeout(
                home,
                host,
                env,
                binary,
                &argv,
                &env.ws_root,
                &probe_env,
                &scratch_dir,
                &ro_paths,
                std::slice::from_ref(&scratch_dir),
                timeout_ms,
                true,
            )?;
            record_trace_summary(
                home,
                &cas,
                env,
                &scratch_dir,
                &ro_paths,
                first_t0,
                &first_traced,
                &mut trace_summary,
            )?;

            let batch_out_bytes = host.fs.read(&batch_out_path).ok();
            let supports_batch = batch_out_bytes.as_ref().is_some_and(|b| !b.is_empty());

            if supports_batch {
                let mut current_items = batch_items;
                let mut current_out = batch_out_bytes.unwrap_or_default();
                let mut current_traced = first_traced;
                let mut batch_offset = 0u64;

                'batch_loop: loop {
                    let text = String::from_utf8_lossy(&current_out);
                    let mut parsed_any = false;
                    for line in text.lines() {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let parsed: BatchOutLine = serde_json::from_str(trimmed).map_err(|e| {
                            Error::invariant(
                                "prove.fuzz_batch_corrupt",
                                format!("invalid XQUA_PROVE_BATCH output line: {e}"),
                            )
                        })?;
                        parsed_any = true;
                        runs_executed += 1;
                        let item_idx = usize::try_from(parsed.iter).unwrap_or(0);
                        let raw_bytes = parsed
                            .input_hex
                            .as_deref()
                            .and_then(decode_hex)
                            .or_else(|| current_items.get(item_idx).map(|(_, b)| b.clone()))
                            .unwrap_or_default();
                        let iter_seed = current_items
                            .get(item_idx)
                            .map(|(s, _)| *s)
                            .unwrap_or(root_seed.wrapping_add(batch_offset + parsed.iter));

                        if parsed.status == "crash" {
                            let sig = FailureSignature {
                                tag: format!(
                                    "batch|{}|{}",
                                    parsed.panic_loc.as_deref().unwrap_or(""),
                                    parsed.panic_msg.as_deref().unwrap_or("")
                                ),
                                panic_message: parsed.panic_msg.clone(),
                                panic_location: parsed.panic_loc.clone(),
                            };
                            let shrunk = shrink_input(
                                &raw_bytes,
                                &sig,
                                MAX_SHRINK_STEPS,
                                timeout_ms,
                                host.clock,
                                |candidate| {
                                    shrink_batch_or_single(
                                        home,
                                        host,
                                        env,
                                        binary,
                                        &argv,
                                        &scratch_dir,
                                        &ro_paths,
                                        &spec.name,
                                        iter_seed,
                                        candidate,
                                        timeout_ms,
                                    )
                                },
                            )?;
                            let verified = verify_shrunk_in_fresh_child(
                                home,
                                host,
                                env,
                                binary,
                                &argv,
                                &scratch_dir,
                                &ro_paths,
                                &spec.name,
                                &format_seed_hex(iter_seed),
                                &input_path,
                                &tape_in_path,
                                &raw_bytes,
                                &shrunk,
                                timeout_ms,
                            )?;
                            let crash = build_crash_artifact(
                                &cas,
                                &spec.name,
                                &raw_bytes,
                                &verified,
                                &sig,
                                &format_seed_hex(iter_seed),
                                host.clock.wall_ms(),
                            )?;
                            new_crashes.push(crash);
                            break 'batch_loop;
                        } else if let Some(cov) = parsed.cov_digest
                            && !cov.is_empty()
                            && known_cov.insert(cov.clone())
                        {
                            let blob = cas.put_blob(&raw_bytes)?;
                            new_entries.push(CorpusEntry {
                                blob_key: blob.as_str().to_string(),
                                size_bytes: raw_bytes.len() as u64,
                                cov_digest: cov,
                                declared_seed: false,
                                added_at_ms: host.clock.wall_ms(),
                            });
                            if seed_pool.len() < 256 {
                                seed_pool.push(raw_bytes);
                            }
                        }
                    }

                    if !parsed_any && let Some(sig) = failure_sig_from_outcome(&current_traced) {
                        let (raw_bytes, iter_seed) = if let Ok(tape_bytes) =
                            host.fs.read(&active_tape_path)
                            && let Some((rec_iter, rec_bytes)) =
                                recover_inflight_tape(&tape_bytes, spec.max_input_bytes)
                        {
                            tape_recovered_crashes += 1;
                            let seed = current_items
                                .get(rec_iter as usize)
                                .map(|(s, _)| *s)
                                .unwrap_or(root_seed.wrapping_add(batch_offset + rec_iter));
                            (rec_bytes, seed)
                        } else {
                            let bytes = current_items
                                .first()
                                .map(|(_, b)| b.clone())
                                .unwrap_or_default();
                            (bytes, root_seed)
                        };
                        let shrunk = shrink_input(
                            &raw_bytes,
                            &sig,
                            MAX_SHRINK_STEPS,
                            timeout_ms,
                            host.clock,
                            |candidate| {
                                run_single_for_shrink(
                                    home,
                                    host,
                                    env,
                                    binary,
                                    &argv,
                                    &scratch_dir,
                                    &ro_paths,
                                    &spec.name,
                                    iter_seed,
                                    candidate,
                                    timeout_ms,
                                )
                            },
                        )?;
                        let verified = verify_shrunk_in_fresh_child(
                            home,
                            host,
                            env,
                            binary,
                            &argv,
                            &scratch_dir,
                            &ro_paths,
                            &spec.name,
                            &format_seed_hex(iter_seed),
                            &input_path,
                            &tape_in_path,
                            &raw_bytes,
                            &shrunk,
                            timeout_ms,
                        )?;
                        let crash = build_crash_artifact(
                            &cas,
                            &spec.name,
                            &raw_bytes,
                            &verified,
                            &sig,
                            &format_seed_hex(iter_seed),
                            host.clock.wall_ms(),
                        )?;
                        new_crashes.push(crash);
                        break;
                    }

                    batch_offset += current_items.len() as u64;
                    if runs_executed >= max_runs || xqua_os::termination_requested() {
                        break;
                    }
                    let next_chunk = (max_runs - runs_executed).min(1_024);
                    current_items.clear();
                    for i in 0..next_chunk {
                        current_items.push(gen_next_input(&mut rng, &seed_pool, batch_offset + i));
                    }
                    write_scratch_file(host, &batch_in_path, &encode_batch_in(&current_items))?;
                    let _ = host.fs.remove_file(&batch_out_path);
                    write_scratch_file(host, &active_tape_path, TAPE_MAGIC)?;
                    xqua_os::env_upsert(
                        &mut probe_env,
                        "XQUA_PROVE_SEED",
                        format_seed_hex(current_items[0].0),
                    );
                    let (next_traced, next_t0) = run_traced_with_timeout(
                        home,
                        host,
                        env,
                        binary,
                        &argv,
                        &env.ws_root,
                        &probe_env,
                        &scratch_dir,
                        &ro_paths,
                        std::slice::from_ref(&scratch_dir),
                        timeout_ms,
                        true,
                    )?;
                    record_trace_summary(
                        home,
                        &cas,
                        env,
                        &scratch_dir,
                        &ro_paths,
                        next_t0,
                        &next_traced,
                        &mut trace_summary,
                    )?;
                    current_traced = next_traced;
                    current_out = host.fs.read(&batch_out_path).unwrap_or_default();
                }
            } else {
                // Universal single-input protocol: iteration 0 already ran inside `first_traced`.
                runs_executed = 1;
                if let Some(sig) = failure_sig_from_outcome(&first_traced) {
                    let raw_bytes = if let Ok(tape_bytes) = host.fs.read(&active_tape_path)
                        && let Some((_, rec_bytes)) =
                            recover_inflight_tape(&tape_bytes, spec.max_input_bytes)
                        && !rec_bytes.is_empty()
                    {
                        tape_recovered_crashes += 1;
                        rec_bytes
                    } else {
                        iter0_bytes
                    };
                    let shrunk = shrink_input(
                        &raw_bytes,
                        &sig,
                        MAX_SHRINK_STEPS,
                        timeout_ms,
                        host.clock,
                        |candidate| {
                            run_single_for_shrink(
                                home,
                                host,
                                env,
                                binary,
                                &argv,
                                &scratch_dir,
                                &ro_paths,
                                &spec.name,
                                iter0_seed,
                                candidate,
                                timeout_ms,
                            )
                        },
                    )?;
                    let verified = verify_shrunk_in_fresh_child(
                        home,
                        host,
                        env,
                        binary,
                        &argv,
                        &scratch_dir,
                        &ro_paths,
                        &spec.name,
                        &format_seed_hex(iter0_seed),
                        &input_path,
                        &tape_in_path,
                        &raw_bytes,
                        &shrunk,
                        timeout_ms,
                    )?;
                    let crash = build_crash_artifact(
                        &cas,
                        &spec.name,
                        &raw_bytes,
                        &verified,
                        &sig,
                        &format_seed_hex(iter0_seed),
                        host.clock.wall_ms(),
                    )?;
                    new_crashes.push(crash);
                } else {
                    let cov = behavioral_cov_digest(&first_traced);
                    if known_cov.insert(cov.clone()) {
                        let blob = cas.put_blob(&iter0_bytes)?;
                        new_entries.push(CorpusEntry {
                            blob_key: blob.as_str().to_string(),
                            size_bytes: iter0_bytes.len() as u64,
                            cov_digest: cov,
                            declared_seed: false,
                            added_at_ms: host.clock.wall_ms(),
                        });
                        if seed_pool.len() < 256 {
                            seed_pool.push(iter0_bytes);
                        }
                    }

                    let mut single_env = default_env(&env.extra_env);
                    xqua_os::env_upsert(
                        &mut single_env,
                        "XQUA_PROVE_INPUT",
                        input_path.to_string_lossy().into_owned(),
                    );
                    xqua_os::env_upsert(
                        &mut single_env,
                        "XQUA_PROVE_TAPE_OUT",
                        active_tape_path.to_string_lossy().into_owned(),
                    );
                    xqua_os::env_upsert(
                        &mut single_env,
                        "XQUA_PROVE_TAPE_MAX_BYTES",
                        spec.max_input_bytes.to_string(),
                    );
                    xqua_os::env_upsert(&mut single_env, "XQUA_PROVE_TARGET", spec.name.clone());

                    for iter in 1..max_runs {
                        if xqua_os::termination_requested() {
                            break;
                        }
                        let (iter_seed, cand_bytes) = gen_next_input(&mut rng, &seed_pool, iter);
                        write_scratch_file(host, &input_path, &cand_bytes)?;
                        write_scratch_file(host, &active_tape_path, TAPE_MAGIC)?;
                        xqua_os::env_upsert(
                            &mut single_env,
                            "XQUA_PROVE_SEED",
                            format_seed_hex(iter_seed),
                        );

                        let (traced, t0) = run_traced_with_timeout(
                            home,
                            host,
                            env,
                            binary,
                            &argv,
                            &env.ws_root,
                            &single_env,
                            &scratch_dir,
                            &ro_paths,
                            std::slice::from_ref(&scratch_dir),
                            timeout_ms,
                            true,
                        )?;
                        runs_executed += 1;
                        record_trace_summary(
                            home,
                            &cas,
                            env,
                            &scratch_dir,
                            &ro_paths,
                            t0,
                            &traced,
                            &mut trace_summary,
                        )?;

                        if let Some(sig) = failure_sig_from_outcome(&traced) {
                            let raw_bytes = if let Ok(tape_bytes) = host.fs.read(&active_tape_path)
                                && let Some((_, rec_bytes)) =
                                    recover_inflight_tape(&tape_bytes, spec.max_input_bytes)
                                && !rec_bytes.is_empty()
                            {
                                tape_recovered_crashes += 1;
                                rec_bytes
                            } else {
                                cand_bytes
                            };
                            let shrunk = shrink_input(
                                &raw_bytes,
                                &sig,
                                MAX_SHRINK_STEPS,
                                timeout_ms,
                                host.clock,
                                |candidate| {
                                    run_single_for_shrink(
                                        home,
                                        host,
                                        env,
                                        binary,
                                        &argv,
                                        &scratch_dir,
                                        &ro_paths,
                                        &spec.name,
                                        iter_seed,
                                        candidate,
                                        timeout_ms,
                                    )
                                },
                            )?;
                            let verified = verify_shrunk_in_fresh_child(
                                home,
                                host,
                                env,
                                binary,
                                &argv,
                                &scratch_dir,
                                &ro_paths,
                                &spec.name,
                                &format_seed_hex(iter_seed),
                                &input_path,
                                &tape_in_path,
                                &raw_bytes,
                                &shrunk,
                                timeout_ms,
                            )?;
                            let crash = build_crash_artifact(
                                &cas,
                                &spec.name,
                                &raw_bytes,
                                &verified,
                                &sig,
                                &format_seed_hex(iter_seed),
                                host.clock.wall_ms(),
                            )?;
                            new_crashes.push(crash);
                            break;
                        }
                        let cov = behavioral_cov_digest(&traced);
                        if known_cov.insert(cov.clone()) {
                            let blob = cas.put_blob(&cand_bytes)?;
                            new_entries.push(CorpusEntry {
                                blob_key: blob.as_str().to_string(),
                                size_bytes: cand_bytes.len() as u64,
                                cov_digest: cov,
                                declared_seed: false,
                                added_at_ms: host.clock.wall_ms(),
                            });
                            if seed_pool.len() < 256 {
                                seed_pool.push(cand_bytes);
                            }
                        }
                    }
                }
            }
        }
    }

    let new_corpus_entries = new_entries.len();
    let passed = new_crashes.is_empty();
    let committed = commit_fuzz_target_with_tapes(
        home,
        host,
        &env.ws_key,
        &spec.name,
        new_entries,
        new_crashes.clone(),
        replace_crashes,
        graduated_tapes,
        replace_tapes,
    )?;

    let duration_ms = host.clock.mono_ns().saturating_sub(start_ns) / 1_000_000;
    Ok(FuzzTargetReport {
        target: spec.name.clone(),
        package: spec.package.clone(),
        engine: spec.engine.as_str().to_string(),
        runs_executed,
        corpus_size: committed.entries.len(),
        new_corpus_entries,
        unique_cov_digests: known_cov.len(),
        crashes: new_crashes,
        passed,
        duration_ms,
        corpus_tree: committed.tree_hash,
        sandbox: trace_summary.sandbox,
        net_enforced: trace_summary.net_enforced,
        read_patch_status: trace_summary.read_patch_status,
        read_patch_backend: trace_summary.read_patch_backend,
        read_patch_blob: trace_summary.read_patch_blob,
        impurities: trace_summary.impurities,
        regression_tapes_replayed,
        regression_tapes_retained: committed.regression_tapes.len(),
        graduated_regression_tapes,
        tape_recovered_crashes,
    })
}

#[allow(clippy::too_many_arguments)]
fn run_replay_with_tape_in(
    home: &Home,
    host: &Host<'_>,
    env: &ProveEnv,
    binary: &Path,
    argv: &[String],
    scratch_dir: &Path,
    ro_paths: &[PathBuf],
    target_name: &str,
    seed_hex: &str,
    input_path: &Path,
    tape_in_path: &Path,
    bytes: &[u8],
    timeout_ms: u64,
    sense_impurities: bool,
) -> Result<(TracedEphemeralOutcome, xqua_build::CaptureClock)> {
    write_scratch_file(host, input_path, bytes)?;
    write_scratch_file(host, tape_in_path, bytes)?;
    let mut child_env = default_env(&env.extra_env);
    xqua_os::env_upsert(
        &mut child_env,
        "XQUA_PROVE_INPUT",
        input_path.to_string_lossy().into_owned(),
    );
    xqua_os::env_upsert(
        &mut child_env,
        "XQUA_PROVE_TAPE_IN",
        tape_in_path.to_string_lossy().into_owned(),
    );
    xqua_os::env_upsert(&mut child_env, "XQUA_PROVE_SEED", seed_hex.to_string());
    xqua_os::env_upsert(&mut child_env, "XQUA_PROVE_TARGET", target_name.to_string());

    run_traced_with_timeout(
        home,
        host,
        env,
        binary,
        argv,
        &env.ws_root,
        &child_env,
        scratch_dir,
        ro_paths,
        &[scratch_dir.to_path_buf()],
        timeout_ms,
        sense_impurities,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_shrunk_in_fresh_child(
    home: &Home,
    host: &Host<'_>,
    env: &ProveEnv,
    binary: &Path,
    argv: &[String],
    scratch_dir: &Path,
    ro_paths: &[PathBuf],
    target_name: &str,
    seed_hex: &str,
    input_path: &Path,
    tape_in_path: &Path,
    raw_bytes: &[u8],
    shrunk_bytes: &[u8],
    timeout_ms: u64,
) -> Result<Vec<u8>> {
    if shrunk_bytes == raw_bytes {
        return Ok(shrunk_bytes.to_vec());
    }
    let (traced, _) = run_replay_with_tape_in(
        home,
        host,
        env,
        binary,
        argv,
        scratch_dir,
        ro_paths,
        target_name,
        seed_hex,
        input_path,
        tape_in_path,
        shrunk_bytes,
        timeout_ms,
        false,
    )?;
    if failure_sig_from_outcome(&traced).is_some() {
        Ok(shrunk_bytes.to_vec())
    } else {
        Ok(raw_bytes.to_vec())
    }
}

#[allow(clippy::too_many_arguments)]
fn run_single_for_shrink(
    home: &Home,
    host: &Host<'_>,
    env: &ProveEnv,
    binary: &Path,
    argv: &[String],
    scratch_dir: &Path,
    ro_paths: &[PathBuf],
    target_name: &str,
    seed: u64,
    candidate: &[u8],
    timeout_ms: u64,
) -> Result<Option<FailureSignature>> {
    let input_path = scratch_dir.join("input.bin");
    write_scratch_file(host, &input_path, candidate)?;
    let mut child_env = default_env(&env.extra_env);
    xqua_os::env_upsert(
        &mut child_env,
        "XQUA_PROVE_INPUT",
        input_path.to_string_lossy().into_owned(),
    );
    xqua_os::env_upsert(&mut child_env, "XQUA_PROVE_SEED", format_seed_hex(seed));
    xqua_os::env_upsert(&mut child_env, "XQUA_PROVE_TARGET", target_name.to_string());

    let (traced, _) = run_traced_with_timeout(
        home,
        host,
        env,
        binary,
        argv,
        &env.ws_root,
        &child_env,
        scratch_dir,
        ro_paths,
        &[scratch_dir.to_path_buf()],
        timeout_ms,
        false,
    )?;
    Ok(failure_sig_from_outcome(&traced))
}

#[allow(clippy::too_many_arguments)]
fn shrink_batch_or_single(
    home: &Home,
    host: &Host<'_>,
    env: &ProveEnv,
    binary: &Path,
    argv: &[String],
    scratch_dir: &Path,
    ro_paths: &[PathBuf],
    target_name: &str,
    seed: u64,
    candidate: &[u8],
    timeout_ms: u64,
) -> Result<Option<FailureSignature>> {
    let input_path = scratch_dir.join("input.bin");
    let batch_in = scratch_dir.join("batch.in");
    let batch_out = scratch_dir.join("batch.out");
    write_scratch_file(host, &input_path, candidate)?;
    write_scratch_file(
        host,
        &batch_in,
        &encode_batch_in(&[(seed, candidate.to_vec())]),
    )?;
    let _ = host.fs.remove_file(&batch_out);

    let mut child_env = default_env(&env.extra_env);
    xqua_os::env_upsert(&mut child_env, "XQUA_PROVE_BATCH", "1".to_string());
    xqua_os::env_upsert(
        &mut child_env,
        "XQUA_PROVE_BATCH_IN",
        batch_in.to_string_lossy().into_owned(),
    );
    xqua_os::env_upsert(
        &mut child_env,
        "XQUA_PROVE_BATCH_OUT",
        batch_out.to_string_lossy().into_owned(),
    );
    xqua_os::env_upsert(
        &mut child_env,
        "XQUA_PROVE_INPUT",
        input_path.to_string_lossy().into_owned(),
    );
    xqua_os::env_upsert(&mut child_env, "XQUA_PROVE_SEED", format_seed_hex(seed));
    xqua_os::env_upsert(&mut child_env, "XQUA_PROVE_TARGET", target_name.to_string());

    let (traced, _) = run_traced_with_timeout(
        home,
        host,
        env,
        binary,
        argv,
        &env.ws_root,
        &child_env,
        scratch_dir,
        ro_paths,
        &[scratch_dir.to_path_buf()],
        timeout_ms,
        false,
    )?;

    if let Ok(bytes) = host.fs.read(&batch_out)
        && !bytes.is_empty()
    {
        for line in String::from_utf8_lossy(&bytes).lines() {
            if let Ok(parsed) = serde_json::from_str::<BatchOutLine>(line.trim())
                && parsed.status == "crash"
            {
                return Ok(Some(FailureSignature {
                    tag: format!(
                        "batch|{}|{}",
                        parsed.panic_loc.as_deref().unwrap_or(""),
                        parsed.panic_msg.as_deref().unwrap_or("")
                    ),
                    panic_message: parsed.panic_msg,
                    panic_location: parsed.panic_loc,
                }));
            }
        }
        return Ok(None);
    }

    Ok(failure_sig_from_outcome(&traced))
}
