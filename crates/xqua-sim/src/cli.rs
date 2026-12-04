//! Campaign CLI used by `xqua sim`.
//!
//! Flags sit on `xqua sim` itself. The nearest `xqua.config.json` supplies
//! `sim` defaults when present. Exit codes: 0 pass, 1 campaign or determinism
//! failure, 2 preflight or encode failure.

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

/// Run `xqua sim`. Returns process exit code 0, 1, or 2.
pub fn execute(args: SimArgs) -> i32 {
    let start = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("xqua sim: cannot read the working directory: {err}");
            return 2;
        }
    };
    let defaults = match crate::config::load_from(&start) {
        Ok(defaults) => defaults,
        Err(err) => {
            eprintln!("{err}");
            return 2;
        }
    };
    run(&resolve(&args, &defaults))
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

fn run(args: &Resolved) -> i32 {
    let root_seed = match resolve_seed(args) {
        Ok(seed) => seed,
        Err(err) => {
            eprintln!("{err}");
            return 2;
        }
    };
    let template = CampaignConfig {
        suite: SuiteKind::Qa,
        backend: args.backend.into(),
        root_seed,
        seed_count: args.seeds,
        ticks_per_seed: args.ticks,
        tick_ns: args.tick_ns,
        nodes: args.nodes,
        max_skew_ms: DEFAULT_MAX_SKEW_MS,
        time_limit_ns: args.time_limit_ns,
    };
    match args.suite {
        SuiteArg::All => run_all(&template, args.json, args.check_determinism),
        SuiteArg::Qa => run_one(
            with_suite(&template, SuiteKind::Qa),
            args.json,
            args.check_determinism,
        ),
        SuiteArg::Integration => run_one(
            with_suite(&template, SuiteKind::Integration),
            args.json,
            args.check_determinism,
        ),
        SuiteArg::Security => run_one(
            with_suite(&template, SuiteKind::Security),
            args.json,
            args.check_determinism,
        ),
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

fn run_one(config: CampaignConfig, json: bool, check_determinism: bool) -> i32 {
    match dispatch(&config, check_determinism) {
        Ok(report) => emit_json_str(json, &report.to_json_string(), report.passed),
        Err(SimError::CampaignFailed(report)) => {
            emit_json_str(json, &report.to_json_string(), false)
        }
        Err(err @ SimError::NondeterminismDetected { .. }) => {
            eprintln!("{err}");
            if !json {
                println!("failed");
            }
            1
        }
        Err(err) => {
            eprintln!("{err}");
            2
        }
    }
}

fn run_all(template: &CampaignConfig, json: bool, check_determinism: bool) -> i32 {
    let mut suites = Vec::with_capacity(SuiteKind::ALL.len());
    for kind in SuiteKind::ALL {
        match dispatch(&with_suite(template, kind), check_determinism) {
            Ok(report) => suites.push(report),
            Err(SimError::CampaignFailed(report)) => suites.push(report),
            Err(err @ SimError::NondeterminismDetected { .. }) => {
                eprintln!("{err}");
                if !json {
                    println!("failed");
                }
                return 1;
            }
            Err(err) => {
                eprintln!("{err}");
                return 2;
            }
        }
    }
    let report = MultiSuiteReport::from_reports(suites);
    let passed = report.passed;
    emit_json_str(json, &report.to_json_string(), passed)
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
}
