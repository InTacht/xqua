#![forbid(unsafe_code)]
//! Guided fuzzing, deterministic simulation, and pinned formal verification (`xqua prove`).

pub mod corpus;
pub mod dst;
pub mod formal;
pub mod fuzz;
pub mod model;
pub mod model_check;
pub mod promote;
pub mod proof_summary;
pub mod rust_formal;
pub mod shrink;
pub mod tape;

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

pub use model::{
    BuiltinSimOutcome, BuiltinSimQuery, CorpusEntry, CorpusReport, CorpusSubcommand, CrashArtifact,
    FormalCertificateRecord, FormalIndex, FormalIndexEntry, FormalReport, FormalRunOptions,
    FuzzTargetReport, LeanGoalExcerpt, MAX_CORPUS_ENTRIES_PER_TARGET,
    MAX_CRASH_ARTIFACTS_PER_TARGET, MAX_CRASH_PREVIEW_BYTES, MAX_EVIDENCE_PROVE_KEYS,
    MAX_FORMAL_CERT_ENTRIES_PER_WORKSPACE, MAX_GOAL_EXCERPT_BYTES, MAX_GOAL_EXCERPTS,
    MAX_INLINE_PROMOTE_BYTES, MAX_MODEL_BATCH_STATES, MAX_MODEL_CERT_ENTRIES_PER_WORKSPACE,
    MAX_MODEL_DEPTH, MAX_MODEL_STATES, MAX_PROVE_FUZZ_RUNS, MAX_PROVE_SIM_NODES,
    MAX_PROVE_SIM_SEEDS, MAX_PROVE_SIM_TICKS, MAX_PROVE_TIMEOUT_MS,
    MAX_REGRESSION_TAPES_PER_TARGET, MAX_SHRINK_STEPS, MIN_PROVE_TIMEOUT_MS,
    ModelCertificateRecord, ModelCounterexample, ModelIndex, ModelIndexEntry, ModelOutcomeStatus,
    ModelTargetReport, ModelTraceStep, PromoteReport, ProveCommand, ProveCorpusIndex, ProveEnv,
    ProveLane, ProveProofSummary, ProveReport, ProveRequest, ProveRoots, ProveSummary,
    RegressionTape, RustFormalReport, SimSeedFailure, SimTargetReport, formal_is_configured,
    fuzz_target_key, lean_is_configured, model_target_key, parse_seed_u64, sim_target_key,
};
use xqua_home::Home;
use xqua_os::{Error, Host, ReadPatchMode, Result, SandboxMode};
use xqua_workspace::{ProveModelKind, ProveModelSearch, ProveSimKind, RustFormalBackend};

/// Reject forbidden `xqua prove` flags and subcommands inside declared `[[gates.checks]]`.
pub fn reject_gate_prove_overrides(argv: &[String]) -> Result<()> {
    if argv.len() < 2 || argv[0] != "xqua" || argv[1] != "prove" {
        return Ok(());
    }
    let rest = &argv[2..];
    let before_sep = match rest.iter().position(|token| token == "--") {
        Some(pos) => &rest[..pos],
        None => rest,
    };
    for token in before_sep {
        if token == "--affected" || token == "--base" || token.starts_with("--base=") {
            return Err(Error::usage(
                "gate.affected_forbidden",
                "a gate run never accepts --affected or --base; gates must prove the full declared scope",
            ));
        }
        let is_forbidden_subcommand = matches!(token.as_str(), "promote" | "corpus");
        let is_forbidden_flag = matches!(
            token.as_str(),
            "--allow-unpinned"
                | "--allow-missing"
                | "--sandbox"
                | "--read-patch"
                | "--no-check-determinism"
                | "--runs"
                | "--seeds"
                | "--ticks"
                | "--max-states"
                | "--max-depth"
                | "--search"
                | "--no-check-deadlock"
        ) || token.starts_with("--sandbox=")
            || token.starts_with("--read-patch=")
            || token.starts_with("--runs=")
            || token.starts_with("--seeds=")
            || token.starts_with("--ticks=")
            || token.starts_with("--max-states=")
            || token.starts_with("--max-depth=")
            || token.starts_with("--search=");
        if is_forbidden_subcommand || is_forbidden_flag {
            return Err(Error::usage(
                "gate.override_forbidden",
                format!("gate argv forbids `xqua prove` override `{token}`"),
            ));
        }
    }
    Ok(())
}

fn take_flag_value<'a>(tokens: &[&'a str], idx: &mut usize, flag: &str) -> Result<&'a str> {
    let cur = tokens[*idx];
    if let Some((_, val)) = cur.split_once('=') {
        if val.is_empty() {
            return Err(Error::usage(
                "prove.invalid_arg",
                format!("flag {flag} requires a non-empty value"),
            ));
        }
        return Ok(val);
    }
    if *idx + 1 >= tokens.len() {
        return Err(Error::usage(
            "prove.invalid_arg",
            format!("flag {flag} requires a value"),
        ));
    }
    *idx += 1;
    Ok(tokens[*idx])
}

fn parse_u64_range(raw: &str, flag: &str, min: u64, max: u64) -> Result<u64> {
    let val = raw.parse::<u64>().map_err(|_| {
        Error::usage(
            "prove.invalid_arg",
            format!("invalid integer {raw:?} for {flag}"),
        )
    })?;
    if val < min || val > max {
        return Err(Error::usage(
            "prove.invalid_arg",
            format!("{flag} value {val} must be in {min}..={max}"),
        ));
    }
    Ok(val)
}

fn parse_usize_range(raw: &str, flag: &str, min: usize, max: usize) -> Result<usize> {
    let val = raw.parse::<usize>().map_err(|_| {
        Error::usage(
            "prove.invalid_arg",
            format!("invalid integer {raw:?} for {flag}"),
        )
    })?;
    if val < min || val > max {
        return Err(Error::usage(
            "prove.invalid_arg",
            format!("{flag} value {val} must be in {min}..={max}"),
        ));
    }
    Ok(val)
}

/// Parse an `xqua prove ...` argv slice into a typed [`ProveRequest`].
///
/// Enforces [`reject_gate_prove_overrides`] first when `in_gate` is true.
pub fn parse_prove_argv(argv: &[String], in_gate: bool) -> Result<ProveRequest> {
    if in_gate {
        reject_gate_prove_overrides(argv)?;
    }
    let slice: Vec<&str> = match argv {
        [first, second, rest @ ..] if first == "xqua" && second == "prove" => {
            rest.iter().map(String::as_str).collect()
        }
        [first, rest @ ..] if first == "prove" => rest.iter().map(String::as_str).collect(),
        _ => argv.iter().map(String::as_str).collect(),
    };

    let (subcmd, rest) = match slice.first().copied() {
        Some("fuzz") => (Some("fuzz"), &slice[1..]),
        Some("sim") => (Some("sim"), &slice[1..]),
        Some("formal") => (Some("formal"), &slice[1..]),
        Some("model") => (Some("model"), &slice[1..]),
        Some("promote") => (Some("promote"), &slice[1..]),
        Some("corpus") => (Some("corpus"), &slice[1..]),
        _ => (None, slice.as_slice()),
    };

    let mut session: Option<String> = None;
    let mut affected = false;
    let mut base: Option<String> = None;
    let mut require = false;
    let mut sandbox: Option<SandboxMode> = None;
    let mut read_patch: Option<ReadPatchMode> = None;
    let mut no_cache = false;
    let mut json = false;

    let mut lanes: BTreeSet<ProveLane> = BTreeSet::new();
    let mut target: Option<String> = None;
    let mut seed: Option<String> = None;
    let mut runs: Option<u64> = None;
    let mut timeout_ms: Option<u64> = None;
    let mut suite: Option<String> = None;
    let mut builtin = false;
    let mut seeds: Option<usize> = None;
    let mut ticks: Option<u64> = None;
    let mut nodes: Option<usize> = None;
    let mut check_determinism: Option<bool> = None;
    let mut lake_dir: Option<String> = None;
    let mut backend: Option<RustFormalBackend> = None;
    let mut allow_unpinned = false;
    let mut allow_missing = false;
    let mut materialize_olean = false;
    let mut max_states: Option<usize> = None;
    let mut max_depth: Option<usize> = None;
    let mut search: Option<ProveModelSearch> = None;
    let mut check_deadlock: Option<bool> = None;
    let mut out: Option<String> = None;
    let mut force = false;
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < rest.len() {
        let tok = rest[i];
        if tok == "--in" || tok.starts_with("--in=") {
            session = Some(take_flag_value(rest, &mut i, "--in")?.to_string());
        } else if tok == "--affected" {
            affected = true;
        } else if tok == "--base" || tok.starts_with("--base=") {
            base = Some(take_flag_value(rest, &mut i, "--base")?.to_string());
        } else if tok == "--require" {
            require = true;
        } else if tok == "--sandbox" || tok.starts_with("--sandbox=") {
            let val = take_flag_value(rest, &mut i, "--sandbox")?;
            sandbox = Some(SandboxMode::parse(val).ok_or_else(|| {
                Error::usage(
                    "prove.invalid_arg",
                    format!("invalid --sandbox {val:?}; expected auto, require, or off"),
                )
            })?);
        } else if tok == "--read-patch" || tok.starts_with("--read-patch=") {
            let val = take_flag_value(rest, &mut i, "--read-patch")?;
            read_patch = Some(ReadPatchMode::parse(val).ok_or_else(|| {
                Error::usage(
                    "prove.invalid_arg",
                    format!("invalid --read-patch {val:?}; expected auto, require, or off"),
                )
            })?);
        } else if tok == "--no-cache" {
            no_cache = true;
        } else if tok == "--json" {
            json = true;
        } else if tok == "--target" || tok.starts_with("--target=") {
            target = Some(take_flag_value(rest, &mut i, "--target")?.to_string());
        } else if tok == "--seed" || tok.starts_with("--seed=") {
            let raw = take_flag_value(rest, &mut i, "--seed")?;
            let _ = parse_seed_u64(raw)?;
            seed = Some(raw.to_string());
        } else if tok == "--fuzz" && subcmd.is_none() {
            lanes.insert(ProveLane::Fuzz);
        } else if tok == "--sim" && subcmd.is_none() {
            lanes.insert(ProveLane::Sim);
        } else if (tok == "--lean" || tok == "--formal") && subcmd.is_none() {
            lanes.insert(ProveLane::Formal);
        } else if tok == "--model" && subcmd.is_none() {
            lanes.insert(ProveLane::Model);
        } else if (tok == "--max-states" || tok.starts_with("--max-states="))
            && subcmd == Some("model")
        {
            let raw = take_flag_value(rest, &mut i, "--max-states")?;
            max_states = Some(parse_usize_range(raw, "--max-states", 1, MAX_MODEL_STATES)?);
        } else if (tok == "--max-depth" || tok.starts_with("--max-depth="))
            && subcmd == Some("model")
        {
            let raw = take_flag_value(rest, &mut i, "--max-depth")?;
            max_depth = Some(parse_usize_range(raw, "--max-depth", 1, MAX_MODEL_DEPTH)?);
        } else if (tok == "--search" || tok.starts_with("--search=")) && subcmd == Some("model") {
            let val = take_flag_value(rest, &mut i, "--search")?;
            search = Some(ProveModelSearch::parse(val).ok_or_else(|| {
                Error::usage(
                    "prove.invalid_arg",
                    format!("invalid --search {val:?}; expected bfs or dfs"),
                )
            })?);
        } else if tok == "--no-check-deadlock" && subcmd == Some("model") {
            check_deadlock = Some(false);
        } else if (tok == "--runs" || tok.starts_with("--runs=")) && subcmd == Some("fuzz") {
            let raw = take_flag_value(rest, &mut i, "--runs")?;
            runs = Some(parse_u64_range(raw, "--runs", 1, MAX_PROVE_FUZZ_RUNS)?);
        } else if (tok == "--timeout-ms" || tok.starts_with("--timeout-ms="))
            && subcmd == Some("fuzz")
        {
            let raw = take_flag_value(rest, &mut i, "--timeout-ms")?;
            timeout_ms = Some(parse_u64_range(
                raw,
                "--timeout-ms",
                MIN_PROVE_TIMEOUT_MS,
                MAX_PROVE_TIMEOUT_MS,
            )?);
        } else if (tok == "--suite" || tok.starts_with("--suite=")) && subcmd == Some("sim") {
            let val = take_flag_value(rest, &mut i, "--suite")?;
            if !matches!(val, "qa" | "integration" | "security" | "all") {
                return Err(Error::usage(
                    "prove.invalid_arg",
                    format!("invalid --suite {val:?}; expected qa, integration, security, or all"),
                ));
            }
            suite = Some(val.to_string());
        } else if tok == "--builtin" && subcmd == Some("sim") {
            builtin = true;
        } else if (tok == "--seeds" || tok.starts_with("--seeds=")) && subcmd == Some("sim") {
            let raw = take_flag_value(rest, &mut i, "--seeds")?;
            seeds = Some(parse_usize_range(raw, "--seeds", 1, MAX_PROVE_SIM_SEEDS)?);
        } else if (tok == "--ticks" || tok.starts_with("--ticks=")) && subcmd == Some("sim") {
            let raw = take_flag_value(rest, &mut i, "--ticks")?;
            ticks = Some(parse_u64_range(raw, "--ticks", 1, MAX_PROVE_SIM_TICKS)?);
        } else if (tok == "--nodes" || tok.starts_with("--nodes=")) && subcmd == Some("sim") {
            let raw = take_flag_value(rest, &mut i, "--nodes")?;
            nodes = Some(parse_usize_range(raw, "--nodes", 1, MAX_PROVE_SIM_NODES)?);
        } else if tok == "--check-determinism" && subcmd == Some("sim") {
            check_determinism = Some(true);
        } else if tok == "--no-check-determinism" && subcmd == Some("sim") {
            check_determinism = Some(false);
        } else if (tok == "--lake-dir" || tok.starts_with("--lake-dir="))
            && subcmd == Some("formal")
        {
            lake_dir = Some(take_flag_value(rest, &mut i, "--lake-dir")?.to_string());
        } else if (tok == "--backend" || tok.starts_with("--backend=")) && subcmd == Some("formal")
        {
            let val = take_flag_value(rest, &mut i, "--backend")?;
            backend = Some(RustFormalBackend::parse(val).ok_or_else(|| {
                Error::usage(
                    "prove.invalid_arg",
                    format!("invalid --backend {val:?}; expected none, kani, anneal, or smt"),
                )
            })?);
        } else if tok == "--allow-unpinned" && subcmd == Some("formal") {
            allow_unpinned = true;
        } else if tok == "--allow-missing" && subcmd == Some("formal") {
            allow_missing = true;
        } else if tok == "--materialize-olean" && subcmd == Some("formal") {
            materialize_olean = true;
        } else if (tok == "--out" || tok.starts_with("--out=")) && subcmd == Some("promote") {
            out = Some(take_flag_value(rest, &mut i, "--out")?.to_string());
        } else if tok == "--force" && subcmd == Some("promote") {
            force = true;
        } else if !tok.starts_with('-') {
            positionals.push(tok.to_string());
        } else {
            return Err(Error::usage(
                "prove.invalid_arg",
                format!("unexpected flag {tok:?} for xqua prove"),
            ));
        }
        i += 1;
    }

    let command = match subcmd {
        None => {
            if !positionals.is_empty() {
                return Err(Error::usage(
                    "prove.invalid_arg",
                    format!("unexpected positional argument {:?}", positionals[0]),
                ));
            }
            ProveCommand::Run {
                lanes: lanes.into_iter().collect(),
                target,
                seed,
            }
        }
        Some("fuzz") => {
            if !positionals.is_empty() {
                return Err(Error::usage(
                    "prove.invalid_arg",
                    format!("unexpected positional argument {:?}", positionals[0]),
                ));
            }
            ProveCommand::Fuzz {
                target,
                runs,
                seed,
                timeout_ms,
            }
        }
        Some("sim") => {
            if !positionals.is_empty() {
                return Err(Error::usage(
                    "prove.invalid_arg",
                    format!("unexpected positional argument {:?}", positionals[0]),
                ));
            }
            ProveCommand::Sim {
                target,
                suite,
                builtin,
                seed,
                seeds,
                ticks,
                nodes,
                check_determinism,
            }
        }
        Some("formal") => {
            if !positionals.is_empty() {
                return Err(Error::usage(
                    "prove.invalid_arg",
                    format!("unexpected positional argument {:?}", positionals[0]),
                ));
            }
            ProveCommand::Formal {
                lake_dir,
                backend,
                allow_unpinned,
                allow_missing,
                materialize_olean,
            }
        }
        Some("model") => {
            if !positionals.is_empty() {
                return Err(Error::usage(
                    "prove.invalid_arg",
                    format!("unexpected positional argument {:?}", positionals[0]),
                ));
            }
            ProveCommand::Model {
                target,
                max_states,
                max_depth,
                search,
                check_deadlock,
            }
        }
        Some("promote") => {
            if positionals.len() != 1 {
                return Err(Error::usage(
                    "prove.invalid_arg",
                    "xqua prove promote requires exactly one <CRASH_ID_OR_BLOB>",
                ));
            }
            ProveCommand::Promote {
                crash_id: positionals.remove(0),
                target,
                out,
                force,
            }
        }
        Some("corpus") => {
            if positionals.len() != 1 {
                return Err(Error::usage(
                    "prove.invalid_arg",
                    "xqua prove corpus requires `ls` or `clean`",
                ));
            }
            let action = match positionals[0].as_str() {
                "ls" => CorpusSubcommand::Ls,
                "clean" => CorpusSubcommand::Clean,
                other => {
                    return Err(Error::usage(
                        "prove.invalid_arg",
                        format!("unknown corpus subcommand {other:?}; expected ls or clean"),
                    ));
                }
            };
            ProveCommand::Corpus { action, target }
        }
        Some(other) => {
            return Err(Error::usage(
                "prove.invalid_arg",
                format!("unknown prove subcommand {other:?}"),
            ));
        }
    };

    Ok(ProveRequest {
        command,
        session,
        affected,
        base,
        require,
        sandbox,
        read_patch,
        no_cache,
        json,
        in_gate,
    })
}

fn compiled_binary<'a>(
    compiled_targets: &'a BTreeMap<String, PathBuf>,
    key: String,
    name: &str,
) -> Result<&'a PathBuf> {
    compiled_targets
        .get(&key)
        .or_else(|| compiled_targets.get(name))
        .ok_or_else(|| {
            Error::operational(
                "prove.missing_binary",
                format!("compiled binary for prove target {name:?} was not provided"),
            )
        })
}

/// Execute `xqua prove` across the requested lanes (`fuzz` -> `sim` -> `formal`) and
/// produce a unified [`ProveReport`] with CAS witness roots and Anneal-style proof summary.
pub fn run_prove<F>(
    home: &Home,
    host: &Host<'_>,
    env: &ProveEnv,
    request: &ProveRequest,
    compiled_targets: &BTreeMap<String, PathBuf>,
    mut builtin_sim: Option<F>,
) -> Result<ProveReport>
where
    F: FnMut(&BuiltinSimQuery) -> Result<BuiltinSimOutcome>,
{
    let start_ns = host.clock.mono_ns();
    let mut fallback_builtin = |_query: &BuiltinSimQuery| -> Result<BuiltinSimOutcome> {
        Err(Error::operational(
            "conformance.unsupported",
            "built-in xqua-sim suites require `xqua` built with the `sim` feature",
        ))
    };

    let mut fuzz_reports: Vec<FuzzTargetReport> = Vec::new();
    let mut sim_reports: Vec<SimTargetReport> = Vec::new();
    let mut formal_report: Option<FormalReport> = None;
    let mut model_reports: Vec<ModelTargetReport> = Vec::new();
    let mut lanes_executed: Vec<ProveLane> = Vec::new();

    match &request.command {
        ProveCommand::Promote { .. } | ProveCommand::Corpus { .. } => {
            return Err(Error::usage(
                "prove.invalid_command",
                "`promote` and `corpus` must be dispatched through promote::promote_crash / corpus::run_corpus_command",
            ));
        }
        ProveCommand::Fuzz {
            target,
            runs,
            seed,
            timeout_ms,
        } => {
            let selected: Vec<_> = match target {
                Some(name) => {
                    let found = env
                        .prove_spec
                        .fuzz
                        .iter()
                        .find(|s| &s.name == name)
                        .ok_or_else(|| {
                            Error::usage(
                                "prove.unknown_target",
                                format!("unknown fuzz target {name:?}"),
                            )
                        })?;
                    vec![found]
                }
                None => env.prove_spec.fuzz.iter().collect(),
            };
            if selected.is_empty() {
                if !request.affected {
                    return Err(Error::operational(
                        "prove.no_targets",
                        "no [[prove.fuzz]] targets declared in xqua.toml",
                    ));
                }
            } else {
                lanes_executed.push(ProveLane::Fuzz);
                for spec in selected {
                    let bin =
                        compiled_binary(compiled_targets, fuzz_target_key(&spec.name), &spec.name)?;
                    fuzz_reports.push(fuzz::run_fuzz_target(
                        home,
                        host,
                        env,
                        spec,
                        bin,
                        *runs,
                        seed.as_deref(),
                        *timeout_ms,
                        request.no_cache,
                    )?);
                }
            }
        }
        ProveCommand::Sim {
            target,
            suite,
            builtin,
            seed,
            seeds,
            ticks,
            nodes,
            check_determinism,
        } => {
            let mut ran_any = false;
            if let Some(name) = target {
                let spec = env
                    .prove_spec
                    .sim
                    .iter()
                    .find(|s| &s.name == name)
                    .ok_or_else(|| {
                        Error::usage(
                            "prove.unknown_target",
                            format!("unknown sim target {name:?}"),
                        )
                    })?;
                lanes_executed.push(ProveLane::Sim);
                ran_any = true;
                match spec.kind {
                    ProveSimKind::Workspace => {
                        let bin = compiled_binary(
                            compiled_targets,
                            sim_target_key(&spec.name),
                            &spec.name,
                        )?;
                        sim_reports.push(dst::run_workspace_dst_target(
                            home,
                            host,
                            env,
                            spec,
                            bin,
                            seed.as_deref(),
                            *seeds,
                            *ticks,
                            *nodes,
                            *check_determinism,
                        )?);
                    }
                    ProveSimKind::Builtin => {
                        let query = BuiltinSimQuery {
                            suite: suite.clone().or_else(|| spec.suite.clone()),
                            seed: seed.clone().or_else(|| spec.seed.clone()),
                            seeds: (*seeds).or(Some(spec.seeds)),
                            ticks: (*ticks).or(Some(spec.ticks)),
                            nodes: (*nodes).or(Some(spec.nodes)),
                            check_determinism: (*check_determinism)
                                .or(Some(spec.check_determinism)),
                        };
                        let cb: &mut dyn FnMut(&BuiltinSimQuery) -> Result<BuiltinSimOutcome> =
                            match builtin_sim.as_mut() {
                                Some(f) => f,
                                None => &mut fallback_builtin,
                            };
                        sim_reports.push(dst::run_builtin_dst_target(env, Some(spec), &query, cb)?);
                    }
                }
            } else if *builtin || suite.is_some() {
                lanes_executed.push(ProveLane::Sim);
                ran_any = true;
                let query = BuiltinSimQuery {
                    suite: suite.clone(),
                    seed: seed.clone(),
                    seeds: *seeds,
                    ticks: *ticks,
                    nodes: *nodes,
                    check_determinism: *check_determinism,
                };
                let cb: &mut dyn FnMut(&BuiltinSimQuery) -> Result<BuiltinSimOutcome> =
                    match builtin_sim.as_mut() {
                        Some(f) => f,
                        None => &mut fallback_builtin,
                    };
                sim_reports.push(dst::run_builtin_dst_target(env, None, &query, cb)?);
            } else if !env.prove_spec.sim.is_empty() {
                lanes_executed.push(ProveLane::Sim);
                ran_any = true;
                for spec in &env.prove_spec.sim {
                    match spec.kind {
                        ProveSimKind::Workspace => {
                            let bin = compiled_binary(
                                compiled_targets,
                                sim_target_key(&spec.name),
                                &spec.name,
                            )?;
                            sim_reports.push(dst::run_workspace_dst_target(
                                home,
                                host,
                                env,
                                spec,
                                bin,
                                seed.as_deref(),
                                *seeds,
                                *ticks,
                                *nodes,
                                *check_determinism,
                            )?);
                        }
                        ProveSimKind::Builtin => {
                            let query = BuiltinSimQuery {
                                suite: spec.suite.clone(),
                                seed: seed.clone().or_else(|| spec.seed.clone()),
                                seeds: (*seeds).or(Some(spec.seeds)),
                                ticks: (*ticks).or(Some(spec.ticks)),
                                nodes: (*nodes).or(Some(spec.nodes)),
                                check_determinism: (*check_determinism)
                                    .or(Some(spec.check_determinism)),
                            };
                            let cb: &mut dyn FnMut(&BuiltinSimQuery) -> Result<BuiltinSimOutcome> =
                                match builtin_sim.as_mut() {
                                    Some(f) => f,
                                    None => &mut fallback_builtin,
                                };
                            sim_reports.push(dst::run_builtin_dst_target(
                                env,
                                Some(spec),
                                &query,
                                cb,
                            )?);
                        }
                    }
                }
            }
            if !ran_any && !request.affected {
                return Err(Error::operational(
                    "prove.no_targets",
                    "no [[prove.sim]] targets declared in xqua.toml; pass --builtin or --suite",
                ));
            }
        }
        ProveCommand::Formal {
            lake_dir,
            backend,
            allow_unpinned,
            allow_missing,
            materialize_olean,
        } => {
            lanes_executed.push(ProveLane::Formal);
            let effective_backend = backend.unwrap_or(env.prove_spec.formal.rust_backend);
            let run_lean = lean_is_configured(&env.prove_spec.formal)
                || lake_dir.is_some()
                || effective_backend == RustFormalBackend::None;
            let mut report = if run_lean {
                formal::run_lean_formal(
                    home,
                    host,
                    env,
                    &env.ws_key,
                    &env.prove_spec.formal,
                    &FormalRunOptions {
                        lake_dir_override: lake_dir.clone(),
                        require: request.require,
                        explicit_formal_cmd: true,
                        allow_unpinned: *allow_unpinned,
                        allow_missing: *allow_missing,
                        no_cache: request.no_cache,
                        materialize_olean: *materialize_olean,
                    },
                )?
            } else {
                FormalReport {
                    lean_configured: false,
                    lean_available: false,
                    lean_passed: true,
                    ..FormalReport::default()
                }
            };
            report.rust_formal = rust_formal::run_rust_formal(
                home,
                host,
                env,
                &env.prove_spec.formal,
                *backend,
                request.require,
            )?;
            formal_report = Some(report);
        }
        ProveCommand::Model {
            target,
            max_states,
            max_depth,
            search,
            check_deadlock,
        } => {
            let selected: Vec<_> = match target {
                Some(name) => {
                    let found = env
                        .prove_spec
                        .model
                        .iter()
                        .find(|s| &s.name == name)
                        .ok_or_else(|| {
                            Error::usage(
                                "prove.unknown_target",
                                format!("unknown model target {name:?}"),
                            )
                        })?;
                    vec![found]
                }
                None => env.prove_spec.model.iter().collect(),
            };
            if selected.is_empty() {
                if !request.affected {
                    return Err(Error::operational(
                        "prove.no_targets",
                        "no [[prove.model]] targets declared in xqua.toml",
                    ));
                }
            } else {
                lanes_executed.push(ProveLane::Model);
                for spec in selected {
                    let bin: Option<&Path> = match spec.kind {
                        ProveModelKind::Spec => None,
                        ProveModelKind::Harness => Some(
                            compiled_binary(
                                compiled_targets,
                                model_target_key(&spec.name),
                                &spec.name,
                            )?
                            .as_path(),
                        ),
                    };
                    model_reports.push(model_check::run_model_target(
                        home,
                        host,
                        env,
                        spec,
                        bin,
                        *max_states,
                        *max_depth,
                        *search,
                        *check_deadlock,
                        request.no_cache,
                    )?);
                }
            }
        }
        ProveCommand::Run {
            lanes,
            target,
            seed,
        } => {
            if let Some(name) = target {
                let in_fuzz = env.prove_spec.fuzz.iter().any(|s| &s.name == name);
                let in_sim = env.prove_spec.sim.iter().any(|s| &s.name == name);
                let in_model = env.prove_spec.model.iter().any(|s| &s.name == name);
                if !in_fuzz && !in_sim && !in_model {
                    return Err(Error::usage(
                        "prove.unknown_target",
                        format!("unknown prove target {name:?}"),
                    ));
                }
            }
            let active_lanes: BTreeSet<ProveLane> = if lanes.is_empty() {
                let mut auto = BTreeSet::new();
                if !env.prove_spec.fuzz.is_empty() {
                    auto.insert(ProveLane::Fuzz);
                }
                if !env.prove_spec.sim.is_empty() {
                    auto.insert(ProveLane::Sim);
                }
                if target.is_none() && formal_is_configured(&env.prove_spec.formal) {
                    auto.insert(ProveLane::Formal);
                }
                if !env.prove_spec.model.is_empty() {
                    auto.insert(ProveLane::Model);
                }
                auto
            } else {
                lanes.iter().copied().collect()
            };

            if active_lanes.contains(&ProveLane::Fuzz) {
                let selected: Vec<_> = env
                    .prove_spec
                    .fuzz
                    .iter()
                    .filter(|s| target.as_ref().is_none_or(|t| &s.name == t))
                    .collect();
                if !selected.is_empty() {
                    lanes_executed.push(ProveLane::Fuzz);
                    for spec in selected {
                        let bin = compiled_binary(
                            compiled_targets,
                            fuzz_target_key(&spec.name),
                            &spec.name,
                        )?;
                        fuzz_reports.push(fuzz::run_fuzz_target(
                            home,
                            host,
                            env,
                            spec,
                            bin,
                            None,
                            seed.as_deref(),
                            None,
                            request.no_cache,
                        )?);
                    }
                }
            }

            if active_lanes.contains(&ProveLane::Sim) {
                let selected: Vec<_> = env
                    .prove_spec
                    .sim
                    .iter()
                    .filter(|s| target.as_ref().is_none_or(|t| &s.name == t))
                    .collect();
                if !selected.is_empty() {
                    lanes_executed.push(ProveLane::Sim);
                    for spec in selected {
                        match spec.kind {
                            ProveSimKind::Workspace => {
                                let bin = compiled_binary(
                                    compiled_targets,
                                    sim_target_key(&spec.name),
                                    &spec.name,
                                )?;
                                sim_reports.push(dst::run_workspace_dst_target(
                                    home,
                                    host,
                                    env,
                                    spec,
                                    bin,
                                    seed.as_deref(),
                                    None,
                                    None,
                                    None,
                                    None,
                                )?);
                            }
                            ProveSimKind::Builtin => {
                                let query = BuiltinSimQuery {
                                    suite: spec.suite.clone(),
                                    seed: seed.clone().or_else(|| spec.seed.clone()),
                                    seeds: Some(spec.seeds),
                                    ticks: Some(spec.ticks),
                                    nodes: Some(spec.nodes),
                                    check_determinism: Some(spec.check_determinism),
                                };
                                let cb: &mut dyn FnMut(
                                    &BuiltinSimQuery,
                                )
                                    -> Result<BuiltinSimOutcome> = match builtin_sim.as_mut() {
                                    Some(f) => f,
                                    None => &mut fallback_builtin,
                                };
                                sim_reports.push(dst::run_builtin_dst_target(
                                    env,
                                    Some(spec),
                                    &query,
                                    cb,
                                )?);
                            }
                        }
                    }
                }
            }

            if active_lanes.contains(&ProveLane::Formal)
                && target.is_none()
                && formal_is_configured(&env.prove_spec.formal)
            {
                lanes_executed.push(ProveLane::Formal);
                let mut report = if lean_is_configured(&env.prove_spec.formal) {
                    formal::run_lean_formal(
                        home,
                        host,
                        env,
                        &env.ws_key,
                        &env.prove_spec.formal,
                        &FormalRunOptions {
                            lake_dir_override: None,
                            require: request.require,
                            explicit_formal_cmd: false,
                            allow_unpinned: false,
                            allow_missing: false,
                            no_cache: request.no_cache,
                            materialize_olean: false,
                        },
                    )?
                } else {
                    FormalReport {
                        lean_configured: false,
                        lean_available: false,
                        lean_passed: true,
                        ..FormalReport::default()
                    }
                };
                report.rust_formal = rust_formal::run_rust_formal(
                    home,
                    host,
                    env,
                    &env.prove_spec.formal,
                    None,
                    request.require,
                )?;
                formal_report = Some(report);
            }

            if active_lanes.contains(&ProveLane::Model) {
                let selected: Vec<_> = env
                    .prove_spec
                    .model
                    .iter()
                    .filter(|s| target.as_ref().is_none_or(|t| &s.name == t))
                    .collect();
                if !selected.is_empty() {
                    lanes_executed.push(ProveLane::Model);
                    for spec in selected {
                        let bin: Option<&Path> = match spec.kind {
                            ProveModelKind::Spec => None,
                            ProveModelKind::Harness => Some(
                                compiled_binary(
                                    compiled_targets,
                                    model_target_key(&spec.name),
                                    &spec.name,
                                )?
                                .as_path(),
                            ),
                        };
                        model_reports.push(model_check::run_model_target(
                            home,
                            host,
                            env,
                            spec,
                            bin,
                            None,
                            None,
                            None,
                            None,
                            request.no_cache,
                        )?);
                    }
                }
            }

            if fuzz_reports.is_empty()
                && sim_reports.is_empty()
                && formal_report.is_none()
                && model_reports.is_empty()
                && !request.affected
            {
                return Err(Error::operational(
                    "prove.no_targets",
                    "no prove targets configured in xqua.toml [prove]",
                ));
            }
        }
    }

    let skipped_all = request.affected
        && fuzz_reports.is_empty()
        && sim_reports.is_empty()
        && formal_report.is_none()
        && model_reports.is_empty();
    let duration_ms = host.clock.mono_ns().saturating_sub(start_ns) / 1_000_000;
    let (mut summary, roots, proof) = proof_summary::finalize_prove_summary(
        env,
        request,
        &lanes_executed,
        &fuzz_reports,
        &sim_reports,
        formal_report.as_ref(),
        &model_reports,
        duration_ms,
    )?;

    let mut failure_code: Option<String> = None;
    let mut failure_message: Option<String> = None;
    if fuzz_reports.iter().any(|r| !r.passed) {
        failure_code = Some("prove.fuzz_crash".to_string());
        failure_message = Some("fuzz target discovered one or more crashing inputs".to_string());
    } else if sim_reports.iter().any(|r| !r.passed) {
        failure_code = Some("prove.dst_failed".to_string());
        failure_message = Some("deterministic simulation target failed".to_string());
    } else if formal_report
        .as_ref()
        .is_some_and(|f| !f.lean_passed || f.rust_formal.as_ref().is_some_and(|rf| !rf.passed))
    {
        failure_code = Some("prove.formal_failed".to_string());
        failure_message = Some("formal verification check failed".to_string());
    } else if model_reports.iter().any(|r| !r.passed) {
        failure_code = Some("prove.model_counterexample".to_string());
        failure_message = Some("model checker discovered a counterexample".to_string());
    }

    if failure_code.is_none()
        && !skipped_all
        && (request.require
            || env.prove_spec.fail_on_unverified
            || env.prove_spec.formal.require_verified)
        && !proof.unverified.is_empty()
    {
        return Err(Error::operational(
            "prove.unverified_required",
            format!(
                "unverified obligations remain under --require: {}",
                proof.unverified.join(", ")
            ),
        ));
    }

    let exit_code = if failure_code.is_some() {
        summary.passed = false;
        101
    } else {
        0
    };

    Ok(ProveReport {
        schema: "xqua.prove_report.v1".to_string(),
        ws_key: env.ws_key.clone(),
        summary,
        fuzz: fuzz_reports,
        sim: sim_reports,
        formal: formal_report,
        model: model_reports,
        roots,
        proof,
        skipped_all,
        exit_code,
        failure_code,
        failure_message,
    })
}
