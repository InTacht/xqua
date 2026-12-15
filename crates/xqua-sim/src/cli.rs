//! Campaign CLI used by `xqua sim`.
//!
//! Flags sit on `xqua sim` itself. The nearest `xqua.config.json` supplies
//! `sim` defaults when present. Exit codes: 0 pass, 1 campaign or determinism
//! failure, 2 preflight or encode failure.

use std::{collections::BTreeMap, path::Path};

use clap::{Args, ValueEnum};
use xqua_rs::{ExecutionBackend, SimSeed};

use crate::{
    CampaignConfig, CampaignReport,
    campaign::SuiteKind,
    config::{ConfigBackend, ConfigSuite, SimDefaults},
    integration, qa,
    report::MultiSuiteReport,
    runner::{CampaignRunner, SimError},
    security,
};

/// Arguments for `xqua sim`. Each flag overrides the same `sim` field.
#[derive(Args, Debug)]
#[command(
    after_help = "Built-in defaults apply when neither a flag nor xqua.config.json sets a value: suite all, seeds 4, ticks 16, tick-ns 1000000, nodes 2, backend instrumented. The nearest xqua.config.json (working directory, then parents) supplies sim defaults. Flags override that file. A missing file is fine. Invalid JSON or invalid sim fields exit 2."
)]
pub struct SimArgs {
    /// Suite: qa, integration, security, or all.
    #[arg(long, value_enum)]
    suite: Option<SuiteArg>,
    /// Root seed, decimal or 0x hex. Overrides sim.seed.
    #[arg(long)]
    seed: Option<String>,
    /// Seeds per suite.
    #[arg(long)]
    seeds: Option<usize>,
    /// Ticks per seed.
    #[arg(long)]
    ticks: Option<u64>,
    /// Nanoseconds per tick.
    #[arg(long)]
    tick_ns: Option<u64>,
    /// Stop a seed when virtual time would pass this many nanoseconds.
    #[arg(long)]
    time_limit_ns: Option<u64>,
    /// Simulated nodes.
    #[arg(long)]
    nodes: Option<usize>,
    /// Execution backend: instrumented or blackbox.
    #[arg(long, value_enum)]
    backend: Option<BackendArg>,
    /// Print the report as JSON. This flag is not read from xqua.config.json.
    #[arg(long)]
    json: bool,
    /// Run each seed twice and compare traces. Overrides sim.check_determinism.
    #[arg(
        long = "check-determinism",
        action = clap::ArgAction::SetTrue,
        overrides_with = "no_check_determinism"
    )]
    check_determinism: bool,
    /// Skip the double-run check. Overrides sim.check_determinism.
    #[arg(
        long = "no-check-determinism",
        action = clap::ArgAction::SetTrue,
        overrides_with = "check_determinism"
    )]
    no_check_determinism: bool,
}

impl SimArgs {
    /// CLI override for `sim.check_determinism`. `None` means use config / default.
    fn check_determinism_override(&self) -> Option<bool> {
        if self.check_determinism {
            Some(true)
        } else if self.no_check_determinism {
            Some(false)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum SuiteArg {
    Qa,
    Integration,
    Security,
    All,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum BackendArg {
    Instrumented,
    Blackbox,
}

impl From<ConfigSuite> for SuiteArg {
    fn from(value: ConfigSuite) -> Self {
        match value {
            ConfigSuite::Qa => Self::Qa,
            ConfigSuite::Integration => Self::Integration,
            ConfigSuite::Security => Self::Security,
            ConfigSuite::All => Self::All,
        }
    }
}

impl From<ConfigBackend> for BackendArg {
    fn from(value: ConfigBackend) -> Self {
        match value {
            ConfigBackend::Instrumented => Self::Instrumented,
            ConfigBackend::Blackbox => Self::Blackbox,
        }
    }
}

impl From<BackendArg> for ExecutionBackend {
    fn from(value: BackendArg) -> Self {
        match value {
            BackendArg::Instrumented => ExecutionBackend::Instrumented,
            BackendArg::Blackbox => ExecutionBackend::Blackbox,
        }
    }
}

struct Resolved {
    suite: SuiteArg,
    seed: Option<String>,
    seeds: usize,
    ticks: u64,
    tick_ns: u64,
    nodes: usize,
    time_limit_ns: Option<u64>,
    backend: BackendArg,
    json: bool,
    check_determinism: bool,
}

const DEFAULT_MAX_SKEW_MS: i64 = 1_000;
const DEFAULT_SEEDS: usize = 4;
const DEFAULT_TICKS: u64 = 16;
const DEFAULT_TICK_NS: u64 = 1_000_000;
const DEFAULT_NODES: usize = 2;

/// Summary of one simulated suite run returned by [`execute_with_report`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimSuiteSummary {
    pub suite: String,
    pub root_seed_hex: String,
    pub seeds_total: usize,
    pub seeds_passed: usize,
    pub passed: bool,
    pub rng_trace_digests: BTreeMap<String, String>,
}

/// Request parameters for executing built-in `xqua-sim` suites from an explicit directory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BuiltinSimRequest {
    pub suite: Option<String>,
    pub seed: Option<String>,
    pub seeds: Option<usize>,
    pub ticks: Option<u64>,
    pub nodes: Option<usize>,
    pub check_determinism: Option<bool>,
}

/// Outcome and suite summaries returned by [`execute_with_report`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimOutcome {
    pub exit: i32,
    pub check_determinism: bool,
    pub backend: String,
    pub seeds: usize,
    pub ticks: u64,
    pub nodes: usize,
    pub root_seed_hex: String,
    pub suites: Vec<SimSuiteSummary>,
}

/// Run `xqua sim`. Returns process exit code 0, 1, or 2.
pub fn execute(args: SimArgs) -> i32 {
    execute_with_report(args).exit
}

/// Run `xqua sim` and return structured outcome metadata alongside the exit code.
pub fn execute_with_report(args: SimArgs) -> SimOutcome {
    let start = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("xqua sim: cannot read the working directory: {err}");
            return preflight_error_outcome(&args, 2);
        }
    };
    let defaults = match crate::config::load_from(&start) {
        Ok(defaults) => defaults,
        Err(err) => {
            eprintln!("{err}");
            return preflight_error_outcome(&args, 2);
        }
    };
    run(&resolve(&args, &defaults))
}

fn parse_suite_arg(raw: Option<&str>) -> Result<Option<SuiteArg>, String> {
    match raw {
        None => Ok(None),
        Some("qa") => Ok(Some(SuiteArg::Qa)),
        Some("integration") => Ok(Some(SuiteArg::Integration)),
        Some("security") => Ok(Some(SuiteArg::Security)),
        Some("all") => Ok(Some(SuiteArg::All)),
        Some(other) => Err(format!(
            "invalid sim suite `{other}`; expected qa, integration, security, or all"
        )),
    }
}

/// Execute built-in `xqua-sim` suites using `xqua.config.json` resolved from `dir`.
pub fn execute_builtin_in_dir(dir: &Path, req: BuiltinSimRequest) -> Result<SimOutcome, String> {
    let suite = parse_suite_arg(req.suite.as_deref())?;
    let defaults = crate::config::load_from(dir).map_err(|err| err.to_string())?;
    let args = SimArgs {
        suite,
        seed: req.seed,
        seeds: req.seeds,
        ticks: req.ticks,
        tick_ns: None,
        time_limit_ns: None,
        nodes: req.nodes,
        backend: None,
        json: false,
        check_determinism: req.check_determinism == Some(true),
        no_check_determinism: req.check_determinism == Some(false),
    };
    let resolved = resolve(&args, &defaults);
    let root_seed = resolve_seed(&resolved).map_err(|err| err.to_string())?;
    let root_seed_hex = xqua_rs::hex_seed(root_seed);
    let template = campaign_template(&resolved, root_seed);
    let (passed, _encoded, suites) =
        run_suites(&template, resolved.suite, resolved.check_determinism)
            .map_err(|err| err.to_string())?;
    Ok(SimOutcome {
        exit: if passed { 0 } else { 1 },
        check_determinism: resolved.check_determinism,
        backend: template.backend.to_string(),
        seeds: resolved.seeds,
        ticks: resolved.ticks,
        nodes: resolved.nodes,
        root_seed_hex,
        suites,
    })
}

fn preflight_error_outcome(args: &SimArgs, exit: i32) -> SimOutcome {
    let backend = args
        .backend
        .map(ExecutionBackend::from)
        .unwrap_or(ExecutionBackend::Instrumented)
        .to_string();
    SimOutcome {
        exit,
        check_determinism: args.check_determinism_override().unwrap_or(false),
        backend,
        seeds: args.seeds.unwrap_or(DEFAULT_SEEDS),
        ticks: args.ticks.unwrap_or(DEFAULT_TICKS),
        nodes: args.nodes.unwrap_or(DEFAULT_NODES),
        root_seed_hex: String::new(),
        suites: Vec::new(),
    }
}

fn resolve(args: &SimArgs, defaults: &SimDefaults) -> Resolved {
    Resolved {
        suite: args
            .suite
            .or(defaults.suite.map(SuiteArg::from))
            .unwrap_or(SuiteArg::All),
        seed: args.seed.clone().or_else(|| defaults.seed.clone()),
        seeds: args.seeds.or(defaults.seeds).unwrap_or(DEFAULT_SEEDS),
        ticks: args.ticks.or(defaults.ticks).unwrap_or(DEFAULT_TICKS),
        tick_ns: args.tick_ns.or(defaults.tick_ns).unwrap_or(DEFAULT_TICK_NS),
        nodes: args.nodes.or(defaults.nodes).unwrap_or(DEFAULT_NODES),
        time_limit_ns: args.time_limit_ns.or(defaults.time_limit_ns),
        backend: args
            .backend
            .or(defaults.backend.map(BackendArg::from))
            .unwrap_or(BackendArg::Instrumented),
        json: args.json,
        check_determinism: args
            .check_determinism_override()
            .unwrap_or_else(|| defaults.check_determinism.unwrap_or(false)),
    }
}

fn campaign_template(args: &Resolved, root_seed: SimSeed) -> CampaignConfig {
    CampaignConfig {
        suite: SuiteKind::Qa,
        backend: ExecutionBackend::from(args.backend),
        root_seed,
        seed_count: args.seeds,
        ticks_per_seed: args.ticks,
        tick_ns: args.tick_ns,
        nodes: args.nodes,
        max_skew_ms: DEFAULT_MAX_SKEW_MS,
        time_limit_ns: args.time_limit_ns,
    }
}

fn run(args: &Resolved) -> SimOutcome {
    let backend = ExecutionBackend::from(args.backend);
    let backend_str = backend.to_string();
    let root_seed = match resolve_seed(args) {
        Ok(seed) => seed,
        Err(err) => {
            eprintln!("{err}");
            return SimOutcome {
                exit: 2,
                check_determinism: args.check_determinism,
                backend: backend_str,
                seeds: args.seeds,
                ticks: args.ticks,
                nodes: args.nodes,
                root_seed_hex: String::new(),
                suites: Vec::new(),
            };
        }
    };
    let root_seed_hex = xqua_rs::hex_seed(root_seed);
    let template = campaign_template(args, root_seed);
    let (exit, suites) = match run_suites(&template, args.suite, args.check_determinism) {
        Ok((passed, encoded_json, suites)) => {
            let exit = emit_json_str(args.json, &encoded_json, passed);
            (exit, suites)
        }
        Err(err @ SimError::NondeterminismDetected { .. }) => {
            eprintln!("{err}");
            if !args.json {
                println!("failed");
            }
            (1, Vec::new())
        }
        Err(err) => {
            eprintln!("{err}");
            (2, Vec::new())
        }
    };
    SimOutcome {
        exit,
        check_determinism: args.check_determinism,
        backend: backend_str,
        seeds: args.seeds,
        ticks: args.ticks,
        nodes: args.nodes,
        root_seed_hex,
        suites,
    }
}

fn with_suite(template: &CampaignConfig, suite: SuiteKind) -> CampaignConfig {
    let mut config = template.clone();
    config.suite = suite;
    config
}

fn resolve_seed(args: &Resolved) -> Result<SimSeed, SimError> {
    match &args.seed {
        Some(raw) => SimSeed::parse_str(raw).map_err(SimError::SeedParse),
        None => SimSeed::from_env_or(1).map_err(SimError::SeedParse),
    }
}

fn dispatch(config: &CampaignConfig, check_determinism: bool) -> Result<CampaignReport, SimError> {
    match (config.suite, check_determinism) {
        (SuiteKind::Qa, false) => CampaignRunner::run(config, qa::default_smoke_harness),
        (SuiteKind::Qa, true) => {
            CampaignRunner::check_determinism(config, qa::default_smoke_harness)
        }
        (SuiteKind::Integration, false) => {
            CampaignRunner::run(config, integration::default_smoke_harness)
        }
        (SuiteKind::Integration, true) => {
            CampaignRunner::check_determinism(config, integration::default_smoke_harness)
        }
        (SuiteKind::Security, false) => {
            CampaignRunner::run(config, security::default_smoke_harness)
        }
        (SuiteKind::Security, true) => {
            CampaignRunner::check_determinism(config, security::default_smoke_harness)
        }
        (SuiteKind::Custom(name), _) => Err(SimError::InvalidConfig(format!(
            "custom suite {name} has no built-in harness"
        ))),
    }
}

fn summarize_report(report: &CampaignReport) -> SimSuiteSummary {
    let rng_trace_digests = report
        .runs
        .iter()
        .map(|run| (run.seed_hex.clone(), run.rng_trace_digest.clone()))
        .collect();
    SimSuiteSummary {
        suite: report.suite.as_str().to_string(),
        root_seed_hex: report.root_seed_hex.to_string(),
        seeds_total: report.seeds_total,
        seeds_passed: report.seeds_passed,
        passed: report.passed,
        rng_trace_digests,
    }
}

fn run_suites(
    template: &CampaignConfig,
    suite: SuiteArg,
    check_determinism: bool,
) -> Result<(bool, String, Vec<SimSuiteSummary>), SimError> {
    let single_kind = match suite {
        SuiteArg::All => None,
        SuiteArg::Qa => Some(SuiteKind::Qa),
        SuiteArg::Integration => Some(SuiteKind::Integration),
        SuiteArg::Security => Some(SuiteKind::Security),
    };
    if let Some(kind) = single_kind {
        return match dispatch(&with_suite(template, kind), check_determinism) {
            Ok(report) => {
                let summary = summarize_report(&report);
                Ok((report.passed, report.to_json_string(), vec![summary]))
            }
            Err(SimError::CampaignFailed(report)) => {
                let summary = summarize_report(&report);
                Ok((false, report.to_json_string(), vec![summary]))
            }
            Err(err) => Err(err),
        };
    }

    let mut suites = Vec::with_capacity(SuiteKind::ALL.len());
    for kind in SuiteKind::ALL {
        match dispatch(&with_suite(template, kind), check_determinism) {
            Ok(report) => suites.push(report),
            Err(SimError::CampaignFailed(report)) => suites.push(report),
            Err(err) => return Err(err),
        }
    }
    let summaries = suites.iter().map(summarize_report).collect();
    let report = MultiSuiteReport::from_reports(suites);
    let passed = report.passed;
    Ok((passed, report.to_json_string(), summaries))
}

fn emit_json_str(json: bool, encoded_json: &str, passed: bool) -> i32 {
    if json {
        println!("{encoded_json}");
    } else if passed {
        println!("passed");
    } else {
        println!("failed");
    }
    if passed { 0 } else { 1 }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Parser, Debug)]
    struct ParseHarness {
        #[command(flatten)]
        sim: SimArgs,
    }

    fn blank_args() -> SimArgs {
        SimArgs {
            suite: None,
            seed: None,
            seeds: None,
            ticks: None,
            tick_ns: None,
            nodes: None,
            time_limit_ns: None,
            backend: None,
            json: false,
            check_determinism: false,
            no_check_determinism: false,
        }
    }

    fn parse_sim(argv: &[&str]) -> SimArgs {
        let mut args = vec!["sim"];
        args.extend_from_slice(argv);
        ParseHarness::try_parse_from(args).expect("parse").sim
    }

    #[test]
    fn neither_source_uses_builtin_defaults() {
        let resolved = resolve(&blank_args(), &SimDefaults::default());
        assert_eq!(resolved.suite, SuiteArg::All);
        assert_eq!(resolved.seeds, 4);
        assert_eq!(resolved.ticks, 16);
        assert_eq!(resolved.tick_ns, 1_000_000);
        assert_eq!(resolved.nodes, 2);
        assert_eq!(resolved.time_limit_ns, None);
        assert_eq!(resolved.backend, BackendArg::Instrumented);
        assert_eq!(resolved.seed, None);
        assert!(!resolved.json);
        assert!(!resolved.check_determinism);
    }

    #[test]
    fn flags_override_config_and_config_fills_gaps() {
        let mut args = blank_args();
        args.suite = Some(SuiteArg::Security);
        args.ticks = Some(8);
        args.time_limit_ns = Some(5);
        args.json = true;
        let defaults = SimDefaults {
            suite: Some(ConfigSuite::Qa),
            seeds: Some(9),
            ticks: Some(3),
            backend: Some(ConfigBackend::Blackbox),
            seed: Some("7".to_string()),
            time_limit_ns: Some(9),
            check_determinism: Some(true),
            ..SimDefaults::default()
        };
        let resolved = resolve(&args, &defaults);
        assert_eq!(resolved.suite, SuiteArg::Security);
        assert_eq!(resolved.seeds, 9);
        assert_eq!(resolved.ticks, 8);
        assert_eq!(resolved.tick_ns, 1_000_000);
        assert_eq!(resolved.nodes, 2);
        assert_eq!(resolved.time_limit_ns, Some(5));
        assert_eq!(resolved.backend, BackendArg::Blackbox);
        assert_eq!(resolved.seed.as_deref(), Some("7"));
        assert!(resolved.json);
        assert!(resolved.check_determinism);
    }

    #[test]
    fn check_determinism_flag_forces_the_check_on() {
        let mut args = blank_args();
        args.check_determinism = true;
        let defaults = SimDefaults {
            check_determinism: Some(false),
            ..SimDefaults::default()
        };
        assert!(resolve(&args, &defaults).check_determinism);
    }

    #[test]
    fn no_check_determinism_flag_forces_the_check_off() {
        let mut args = blank_args();
        args.no_check_determinism = true;
        let defaults = SimDefaults {
            check_determinism: Some(true),
            ..SimDefaults::default()
        };
        assert!(!resolve(&args, &defaults).check_determinism);
    }

    #[test]
    fn absent_check_determinism_flag_keeps_config_value() {
        let defaults = SimDefaults {
            check_determinism: Some(true),
            ..SimDefaults::default()
        };
        assert!(resolve(&blank_args(), &defaults).check_determinism);
    }

    #[test]
    fn clap_parses_check_determinism_pair_as_tri_state() {
        assert_eq!(parse_sim(&[]).check_determinism_override(), None);
        assert_eq!(
            parse_sim(&["--check-determinism"]).check_determinism_override(),
            Some(true)
        );
        assert_eq!(
            parse_sim(&["--no-check-determinism"]).check_determinism_override(),
            Some(false)
        );
        assert_eq!(
            parse_sim(&["--check-determinism", "--no-check-determinism"])
                .check_determinism_override(),
            Some(false)
        );
        assert_eq!(
            parse_sim(&["--no-check-determinism", "--check-determinism"])
                .check_determinism_override(),
            Some(true)
        );
        let defaults = SimDefaults {
            check_determinism: Some(true),
            ..SimDefaults::default()
        };
        assert!(!resolve(&parse_sim(&["--no-check-determinism"]), &defaults).check_determinism);
        assert!(resolve(&parse_sim(&["--check-determinism"]), &defaults).check_determinism);
        assert!(resolve(&parse_sim(&[]), &defaults).check_determinism);
    }

    #[test]
    fn execute_with_report_returns_suite_summaries_and_rng_digests() {
        let mut qa_args = parse_sim(&[
            "--suite",
            "qa",
            "--seeds",
            "2",
            "--ticks",
            "4",
            "--seed",
            "0x11",
            "--check-determinism",
            "--json",
        ]);
        let qa_resolved = resolve(&qa_args, &SimDefaults::default());
        let qa_outcome = run(&qa_resolved);
        assert_eq!(qa_outcome.exit, 0);
        assert!(qa_outcome.check_determinism);
        assert_eq!(qa_outcome.backend, "instrumented");
        assert_eq!(qa_outcome.seeds, 2);
        assert_eq!(qa_outcome.ticks, 4);
        assert_eq!(qa_outcome.nodes, 2);
        assert_eq!(qa_outcome.root_seed_hex, "0x0000000000000011");
        assert_eq!(qa_outcome.suites.len(), 1);
        let qa_suite = &qa_outcome.suites[0];
        assert_eq!(qa_suite.suite, "qa");
        assert_eq!(qa_suite.root_seed_hex, "0x0000000000000011");
        assert_eq!(qa_suite.seeds_total, 2);
        assert_eq!(qa_suite.seeds_passed, 2);
        assert!(qa_suite.passed);
        assert_eq!(qa_suite.rng_trace_digests.len(), 2);

        let all_args = parse_sim(&[
            "--suite",
            "all",
            "--seeds",
            "1",
            "--ticks",
            "4",
            "--seed",
            "0x22",
            "--check-determinism",
            "--json",
        ]);
        let all_outcome = run(&resolve(&all_args, &SimDefaults::default()));
        assert_eq!(all_outcome.exit, 0);
        assert_eq!(all_outcome.root_seed_hex, "0x0000000000000022");
        let suite_names: Vec<&str> = all_outcome
            .suites
            .iter()
            .map(|s| s.suite.as_str())
            .collect();
        assert_eq!(suite_names, ["qa", "integration", "security"]);
        assert!(
            all_outcome
                .suites
                .iter()
                .all(|s| s.passed && s.rng_trace_digests.len() == 1)
        );

        let bad_seed = resolve(
            &parse_sim(&["--seed", "not-a-seed"]),
            &SimDefaults::default(),
        );
        let bad_seed_outcome = run(&bad_seed);
        assert_eq!(bad_seed_outcome.exit, 2);
        assert!(bad_seed_outcome.root_seed_hex.is_empty());
        assert!(bad_seed_outcome.suites.is_empty());

        qa_args.nodes = Some(0);
        let bad_cfg_outcome = run(&resolve(&qa_args, &SimDefaults::default()));
        assert_eq!(bad_cfg_outcome.exit, 2);
        assert!(bad_cfg_outcome.suites.is_empty());

        let cli_outcome = execute_with_report(parse_sim(&[
            "--suite", "qa", "--seeds", "1", "--ticks", "4", "--seed", "0x11", "--json",
        ]));
        assert_eq!(cli_outcome.exit, 0);
        assert_eq!(cli_outcome.suites.len(), 1);
        assert_eq!(
            execute(parse_sim(&[
                "--suite", "qa", "--seeds", "1", "--ticks", "4", "--seed", "0x11", "--json",
            ])),
            0
        );
    }

    #[test]
    fn execute_builtin_in_dir_loads_config_and_overrides_cleanly() {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "xqua-sim-builtin-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(
            dir.join(crate::config::FILE_NAME),
            r#"{"sim":{"suite":"security","seeds":2,"ticks":3,"nodes":2,"seed":"0x15","check_determinism":true}}"#,
        )
        .expect("write config");

        let from_cfg = execute_builtin_in_dir(&dir, BuiltinSimRequest::default())
            .expect("config defaults run");
        assert_eq!(from_cfg.exit, 0);
        assert!(from_cfg.check_determinism);
        assert_eq!(from_cfg.seeds, 2);
        assert_eq!(from_cfg.ticks, 3);
        assert_eq!(from_cfg.root_seed_hex, "0x0000000000000015");
        assert_eq!(from_cfg.suites.len(), 1);
        assert_eq!(from_cfg.suites[0].suite, "security");

        let overridden = execute_builtin_in_dir(
            &dir,
            BuiltinSimRequest {
                suite: Some("qa".to_string()),
                seed: Some("0x2a".to_string()),
                seeds: Some(1),
                ticks: Some(4),
                nodes: Some(2),
                check_determinism: Some(false),
            },
        )
        .expect("overridden run");
        assert_eq!(overridden.exit, 0);
        assert!(!overridden.check_determinism);
        assert_eq!(overridden.seeds, 1);
        assert_eq!(overridden.ticks, 4);
        assert_eq!(overridden.root_seed_hex, "0x000000000000002a");
        assert_eq!(overridden.suites[0].suite, "qa");

        assert!(
            execute_builtin_in_dir(
                &dir,
                BuiltinSimRequest {
                    suite: Some("bogus".to_string()),
                    ..BuiltinSimRequest::default()
                }
            )
            .is_err()
        );
        assert!(
            execute_builtin_in_dir(
                &dir,
                BuiltinSimRequest {
                    seed: Some("not-a-seed".to_string()),
                    ..BuiltinSimRequest::default()
                }
            )
            .is_err()
        );
        assert!(
            execute_builtin_in_dir(
                &dir,
                BuiltinSimRequest {
                    nodes: Some(0),
                    ..BuiltinSimRequest::default()
                }
            )
            .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
