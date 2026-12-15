//! Deterministic simulation testing (DST) runner for workspace and built-in targets.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Instant,
};

use xqua_build::{ProcessOutcome, TracedEphemeralOutcome, default_env};
use xqua_cas::{
    Cas, canonical_json,
    hash::{DOMAIN_BLOB, hash, hash_bytes, hex_encode},
};
use xqua_home::Home;
use xqua_os::{Error, Host, ReadPatchStatus, Result, SandboxStatus};
use xqua_workspace::{ProveSimKind, ProveSimSpec, ProveTargetKind};

use crate::{
    corpus::target_slug,
    model::{
        BuiltinSimOutcome, BuiltinSimQuery, MAX_PROVE_SIM_NODES, MAX_PROVE_SIM_SEEDS,
        MAX_PROVE_SIM_TICKS, ProveEnv, SimSeedFailure, SimTargetReport, SplitMix64,
        format_seed_hex, materialize_prove_read_patch, parse_seed_u64, run_traced_with_timeout,
    },
};

const DEFAULT_DST_TIMEOUT_MS: u64 = 60_000;

struct DstRunOutcome {
    exit_code: i32,
    outcome: ProcessOutcome,
    stdout_bytes: Vec<u8>,
    stderr_bytes: Vec<u8>,
    stdout_digest: String,
    stderr_digest: String,
    trace_present: bool,
    trace_digest: String,
}

fn target_argv(spec: &ProveSimSpec, binary: &Path) -> Vec<String> {
    let mut argv = vec![binary.to_string_lossy().into_owned()];
    match spec.target_kind {
        ProveTargetKind::Bin => {}
        ProveTargetKind::Test | ProveTargetKind::Lib => {
            if let Some(target) = &spec.target
                && spec.target_kind == ProveTargetKind::Lib
            {
                argv.push("--exact".to_string());
                argv.push(target.clone());
            }
            argv.push("--nocapture".to_string());
        }
    }
    argv
}

fn dst_ro_paths(env: &ProveEnv, binary: &Path) -> Vec<PathBuf> {
    let mut ro = vec![env.ws_root.clone()];
    if let Some(parent) = binary.parent() {
        ro.push(parent.to_path_buf());
    }
    if let Ok(canon) = std::fs::canonicalize(binary)
        && let Some(parent) = canon.parent()
    {
        ro.push(parent.to_path_buf());
    }
    ro
}

#[allow(clippy::too_many_arguments)]
fn record_trace_metadata(
    home: &Home,
    cas: &Cas<'_>,
    env: &ProveEnv,
    scratch_dir: &Path,
    ro_paths: &[PathBuf],
    t0: xqua_build::CaptureClock,
    traced: &TracedEphemeralOutcome,
    report: &mut SimTargetReport,
) -> Result<()> {
    report.sandbox = traced.outcome.sandbox.clone();
    report.net_enforced = matches!(
        traced.sandbox_status,
        SandboxStatus::Enforced {
            net_enforced: true,
            ..
        }
    );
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
    report.read_patch_status = captured.status.as_str().to_string();
    report.read_patch_backend = captured.backend.label().to_string();
    for imp in impurities {
        if !report.impurities.contains(&imp) {
            report.impurities.push(imp);
        }
    }
    if captured.status == ReadPatchStatus::Verified
        && let Some(patch) = &captured.patch
    {
        let json_bytes = canonical_json(patch)?;
        let blob = cas.put_blob(&json_bytes)?;
        let key = blob.as_str().to_string();
        if !report.read_patch_blobs.contains(&key) {
            report.read_patch_blobs.push(key);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn execute_single_dst_run(
    home: &Home,
    host: &Host<'_>,
    env: &ProveEnv,
    cas: &Cas<'_>,
    _spec: &ProveSimSpec,
    binary: &Path,
    argv: &[String],
    ro_paths: &[PathBuf],
    scratch_dir: &Path,
    seed_hex: &str,
    ticks: u64,
    nodes: usize,
    check_determinism: bool,
    timeout_ms: u64,
    report: &mut SimTargetReport,
) -> Result<DstRunOutcome> {
    let _ = host.fs.remove_dir_all(scratch_dir);
    host.fs
        .create_dir_all(scratch_dir)
        .map_err(|e| Error::from_io("prove.scratch", e))?;

    let trace_out = scratch_dir.join("sim_trace.json");
    let mut child_env = default_env(&env.extra_env);
    xqua_os::env_upsert(&mut child_env, "XQUA_SIM_SEED", seed_hex.to_string());
    xqua_os::env_upsert(&mut child_env, "XQUA_SIM_TICKS", ticks.to_string());
    xqua_os::env_upsert(&mut child_env, "XQUA_SIM_NODES", nodes.to_string());
    xqua_os::env_upsert(
        &mut child_env,
        "XQUA_SIM_CHECK_DETERMINISM",
        if check_determinism { "1" } else { "0" }.to_string(),
    );
    xqua_os::env_upsert(
        &mut child_env,
        "XQUA_SIM_TRACE_OUT",
        trace_out.to_string_lossy().into_owned(),
    );

    let (traced, t0) = run_traced_with_timeout(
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
        true,
    )?;

    record_trace_metadata(home, cas, env, scratch_dir, ro_paths, t0, &traced, report)?;

    let stdout_digest = hex_encode(&hash_bytes(DOMAIN_BLOB, &traced.outcome.stdout));
    let stderr_digest = hex_encode(&hash_bytes(DOMAIN_BLOB, &traced.outcome.stderr));
    let trace_bytes = host.fs.read(&trace_out).ok();
    let trace_present = trace_bytes.is_some();
    let trace_digest = match &trace_bytes {
        Some(bytes) => hex_encode(&hash_bytes(DOMAIN_BLOB, bytes)),
        None => hex_encode(&hash(
            "xqua/prove-sim-trace/v1",
            &[stdout_digest.as_bytes(), stderr_digest.as_bytes()],
        )),
    };

    Ok(DstRunOutcome {
        exit_code: traced.outcome.outcome.exit_code(),
        outcome: traced.outcome.outcome,
        stdout_bytes: traced.outcome.stdout,
        stderr_bytes: traced.outcome.stderr,
        stdout_digest,
        stderr_digest,
        trace_present,
        trace_digest,
    })
}

/// Execute a workspace `[[prove.sim]]` binary/test target over a SplitMix64 seed stream
/// with optional double-run determinism verification (`prove.nondeterminism_detected`, exit 4).
#[allow(clippy::too_many_arguments)]
pub fn run_workspace_dst_target(
    home: &Home,
    host: &Host<'_>,
    env: &ProveEnv,
    spec: &ProveSimSpec,
    binary: &Path,
    seed_override: Option<&str>,
    seeds_override: Option<usize>,
    ticks_override: Option<u64>,
    nodes_override: Option<usize>,
    check_determinism_override: Option<bool>,
) -> Result<SimTargetReport> {
    let start_ns = host.clock.mono_ns();
    let seeds = seeds_override
        .unwrap_or(spec.seeds)
        .clamp(1, MAX_PROVE_SIM_SEEDS);
    let ticks = ticks_override
        .unwrap_or(spec.ticks)
        .clamp(1, MAX_PROVE_SIM_TICKS);
    let nodes = nodes_override
        .unwrap_or(spec.nodes)
        .clamp(1, MAX_PROVE_SIM_NODES);
    let check_determinism = check_determinism_override.unwrap_or(spec.check_determinism);
    let root_seed = match seed_override.or(spec.seed.as_deref()) {
        Some(raw) => parse_seed_u64(raw)?,
        None => 1u64,
    };
    let root_seed_hex = format_seed_hex(root_seed);

    let slug = target_slug(&spec.name)?;
    let base_scratch = home
        .path("build/scratch")
        .join(format!("prove-sim-{}-{slug}", env.ws_key));
    let cas = Cas::new(home, host);
    let argv = target_argv(spec, binary);
    let ro_paths = dst_ro_paths(env, binary);
    let timeout_ms = env.prove_config.fuzz_timeout_ms.max(DEFAULT_DST_TIMEOUT_MS);

    let mut report = SimTargetReport {
        target: spec.name.clone(),
        kind: ProveSimKind::Workspace.as_str().to_string(),
        passed: true,
        check_determinism,
        root_seed_hex,
        seeds_total: seeds,
        seeds_passed: 0,
        ticks,
        nodes,
        rng_trace_digests: BTreeMap::new(),
        failed_seeds: Vec::new(),
        nondeterminism_detected: false,
        suites_passed: Vec::new(),
        repro_banner: None,
        sandbox: env.sandbox.as_str().to_string(),
        net_enforced: false,
        read_patch_status: env.read_patch.as_str().to_string(),
        read_patch_backend: "unsupported".to_string(),
        read_patch_blobs: Vec::new(),
        impurities: Vec::new(),
        duration_ms: 0,
    };

    let mut rng = SplitMix64::new(root_seed);
    for idx in 0..seeds {
        if xqua_os::termination_requested() {
            break;
        }
        let iter_seed = if idx == 0 { root_seed } else { rng.next_u64() };
        let seed_hex = format_seed_hex(iter_seed);
        let repro_cmd = format!(
            "xqua prove sim --target {} --seed {seed_hex} --ticks {ticks} --nodes {nodes}",
            spec.name
        );

        let scratch_1 = base_scratch.join(format!("seed-{idx}-run1"));
        let run1 = execute_single_dst_run(
            home,
            host,
            env,
            &cas,
            spec,
            binary,
            &argv,
            &ro_paths,
            &scratch_1,
            &seed_hex,
            ticks,
            nodes,
            check_determinism,
            timeout_ms,
            &mut report,
        )?;

        if check_determinism {
            let scratch_2 = base_scratch.join(format!("seed-{idx}-run2"));
            let run2 = execute_single_dst_run(
                home,
                host,
                env,
                &cas,
                spec,
                binary,
                &argv,
                &ro_paths,
                &scratch_2,
                &seed_hex,
                ticks,
                nodes,
                check_determinism,
                timeout_ms,
                &mut report,
            )?;

            if run1.exit_code != run2.exit_code
                || run1.stdout_digest != run2.stdout_digest
                || run1.stderr_digest != run2.stderr_digest
                || run1.trace_present != run2.trace_present
                || run1.trace_digest != run2.trace_digest
            {
                return Err(Error::invariant(
                    "prove.nondeterminism_detected",
                    format!(
                        "nondeterminism detected in DST target {:?} on seed {seed_hex}; repro: {repro_cmd}",
                        spec.name
                    ),
                ));
            }
        }

        report
            .rng_trace_digests
            .insert(seed_hex.clone(), run1.trace_digest.clone());

        if matches!(run1.outcome, ProcessOutcome::Exited { exit: 0 }) {
            report.seeds_passed += 1;
        } else {
            let stdout_blob = if run1.stdout_bytes.is_empty() {
                None
            } else {
                Some(cas.put_blob(&run1.stdout_bytes)?.as_str().to_string())
            };
            let stderr_blob = if run1.stderr_bytes.is_empty() {
                None
            } else {
                Some(cas.put_blob(&run1.stderr_bytes)?.as_str().to_string())
            };
            let reason = match run1.outcome {
                ProcessOutcome::Exited { exit } => format!("exited with code {exit}"),
                ProcessOutcome::Signaled { signal } => {
                    format!("terminated by signal {signal}")
                }
                ProcessOutcome::Cancelled => "cancelled (timeout or signal)".to_string(),
            };
            report.passed = false;
            report.repro_banner = Some(repro_cmd.clone());
            report.failed_seeds.push(SimSeedFailure {
                target: spec.name.clone(),
                seed_hex,
                reason,
                exit_code: run1.exit_code,
                rng_trace_digest: Some(run1.trace_digest),
                repro_cmd,
                stdout_blob,
                stderr_blob,
            });
            break;
        }
    }

    report.duration_ms = host.clock.mono_ns().saturating_sub(start_ns) / 1_000_000;
    Ok(report)
}

/// Execute a built-in `xqua-sim` suite through the caller-supplied callback.
pub fn run_builtin_dst_target(
    _env: &ProveEnv,
    spec: Option<&ProveSimSpec>,
    query: &BuiltinSimQuery,
    run_builtin: &mut dyn FnMut(&BuiltinSimQuery) -> Result<BuiltinSimOutcome>,
) -> Result<SimTargetReport> {
    let start = Instant::now();
    let outcome = run_builtin(query)?;
    let target = spec
        .map(|s| s.name.clone())
        .unwrap_or_else(|| format!("builtin:{}", query.suite.as_deref().unwrap_or("all")));
    let passed = outcome.exit == 0 && outcome.suites_failed.is_empty();
    let suite_label = query.suite.as_deref().unwrap_or("all");
    let default_repro = format!(
        "xqua prove sim --builtin --suite {suite_label} --seed {} --seeds {} --ticks {} --nodes {}",
        outcome.root_seed_hex, outcome.seeds, outcome.ticks, outcome.nodes
    );
    let repro_banner = outcome
        .repro_banner
        .clone()
        .or_else(|| (!passed).then(|| default_repro.clone()));

    let mut failed_seeds = Vec::new();
    if !passed {
        if outcome.suites_failed.is_empty() {
            failed_seeds.push(SimSeedFailure {
                target: target.clone(),
                seed_hex: outcome.root_seed_hex.clone(),
                reason: format!("built-in simulation exited with status {}", outcome.exit),
                exit_code: outcome.exit,
                rng_trace_digest: outcome.rng_trace_digests.values().next().cloned(),
                repro_cmd: repro_banner.clone().unwrap_or(default_repro),
                stdout_blob: None,
                stderr_blob: None,
            });
        } else {
            for suite_name in &outcome.suites_failed {
                failed_seeds.push(SimSeedFailure {
                    target: target.clone(),
                    seed_hex: outcome.root_seed_hex.clone(),
                    reason: format!("built-in suite `{suite_name}` failed"),
                    exit_code: outcome.exit,
                    rng_trace_digest: outcome.rng_trace_digests.get(suite_name).cloned(),
                    repro_cmd: repro_banner
                        .clone()
                        .unwrap_or_else(|| default_repro.clone()),
                    stdout_blob: None,
                    stderr_blob: None,
                });
            }
        }
    }

    Ok(SimTargetReport {
        target,
        kind: ProveSimKind::Builtin.as_str().to_string(),
        passed,
        check_determinism: outcome.check_determinism,
        root_seed_hex: outcome.root_seed_hex,
        seeds_total: outcome.seeds,
        seeds_passed: if passed { outcome.seeds } else { 0 },
        ticks: outcome.ticks,
        nodes: outcome.nodes,
        rng_trace_digests: outcome.rng_trace_digests,
        failed_seeds,
        nondeterminism_detected: false,
        suites_passed: outcome.suites_passed,
        repro_banner,
        sandbox: "in_process".to_string(),
        net_enforced: false,
        read_patch_status: "off".to_string(),
        read_patch_backend: "in_process".to_string(),
        read_patch_blobs: Vec::new(),
        impurities: Vec::new(),
        duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}
