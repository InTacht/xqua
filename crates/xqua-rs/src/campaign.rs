//! Std-only multi-seed campaign runtime. No serde.

use std::{
    fmt,
    ops::{Deref, DerefMut},
};

use crate::{
    assert::{AssertionCatalog, AssertionKind},
    backend::ExecutionBackend,
    banner::ReproBanner,
    driver::{DriveOutcome, DriverError, NodeEvent, RuntimeDriver, StdRuntimeDriver},
    entropy::{
        CampaignSeeds, DEFAULT_SEED_ENV, ParseSeedError, RngTraceLog, RngTraceMode, SimSeed,
    },
    fault::{FaultKind, FaultSchedule, NoopFaultSchedule},
    kernel::{SimConfig, SimKernel},
    net::{EndpointId, LinkPolicy},
    node::{NodeId, SimSignal},
};

fn push_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) <= 0x1F => {
                out.push_str("\\u00");
                let byte = c as u32;
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.push(HEX[(byte >> 4) as usize] as char);
                out.push(HEX[(byte & 0x0f) as usize] as char);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_bool(out: &mut String, value: bool) {
    out.push_str(if value { "true" } else { "false" });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SuiteKind {
    Qa,
    Integration,
    Security,
    Custom(&'static str),
}

impl SuiteKind {
    pub const ALL: [SuiteKind; 3] = [SuiteKind::Qa, SuiteKind::Integration, SuiteKind::Security];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Qa => "qa",
            Self::Integration => "integration",
            Self::Security => "security",
            Self::Custom("") => "custom",
            Self::Custom(name) => name,
        }
    }

    pub fn to_json_string(self) -> String {
        let mut out = String::new();
        push_json_string(&mut out, self.as_str());
        out
    }
}

impl fmt::Display for SuiteKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CampaignConfig {
    pub suite: SuiteKind,
    pub backend: ExecutionBackend,
    pub root_seed: SimSeed,
    pub seed_count: usize,
    pub ticks_per_seed: u64,
    pub tick_ns: u64,
    pub nodes: usize,
    pub max_skew_ms: i64,
    pub time_limit_ns: Option<u64>,
}

impl CampaignConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.seed_count == 0 {
            return Err("seed_count must be >= 1".to_string());
        }
        if self.ticks_per_seed == 0 {
            return Err("ticks_per_seed must be >= 1".to_string());
        }
        if self.tick_ns == 0 {
            return Err("tick_ns must be >= 1".to_string());
        }
        if self.nodes == 0 {
            return Err("nodes must be >= 1".to_string());
        }
        if self.time_limit_ns == Some(0) {
            return Err("time_limit_ns must be >= 1".to_string());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedRunReport {
    pub seed_hex: String,
    pub ticks_executed: u64,
    pub passed: bool,
    pub repro_banner: Option<String>,
    pub failures: Vec<String>,
    pub rng_trace_digest: String,
}

impl SeedRunReport {
    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        out.push('{');
        out.push_str("\"seed_hex\":");
        push_json_string(&mut out, &self.seed_hex);
        out.push_str(",\"ticks_executed\":");
        out.push_str(&self.ticks_executed.to_string());
        out.push_str(",\"passed\":");
        push_bool(&mut out, self.passed);
        out.push_str(",\"repro_banner\":");
        match &self.repro_banner {
            Some(banner) => push_json_string(&mut out, banner),
            None => out.push_str("null"),
        }
        out.push_str(",\"failures\":[");
        for (index, failure) in self.failures.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            push_json_string(&mut out, failure);
        }
        out.push_str("],\"rng_trace_digest\":");
        push_json_string(&mut out, &self.rng_trace_digest);
        out.push('}');
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CampaignReport {
    pub suite: SuiteKind,
    pub backend: Box<str>,
    pub root_seed_hex: Box<str>,
    pub seeds_total: usize,
    pub seeds_passed: usize,
    pub seeds_failed: usize,
    pub passed: bool,
    pub driver: String,
    // Boxed so `SimError::CampaignFailed(CampaignReport)` stays below the
    // clippy large-error threshold while keeping the report by value.
    pub runs: Box<Vec<SeedRunReport>>,
}

impl CampaignReport {
    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        out.push('{');
        out.push_str("\"suite\":");
        out.push_str(&self.suite.to_json_string());
        out.push_str(",\"backend\":");
        push_json_string(&mut out, &self.backend);
        out.push_str(",\"root_seed_hex\":");
        push_json_string(&mut out, &self.root_seed_hex);
        out.push_str(",\"seeds_total\":");
        out.push_str(&self.seeds_total.to_string());
        out.push_str(",\"seeds_passed\":");
        out.push_str(&self.seeds_passed.to_string());
        out.push_str(",\"seeds_failed\":");
        out.push_str(&self.seeds_failed.to_string());
        out.push_str(",\"passed\":");
        push_bool(&mut out, self.passed);
        out.push_str(",\"driver\":");
        push_json_string(&mut out, &self.driver);
        out.push_str(",\"runs\":[");
        for (index, run) in self.runs.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(&run.to_json_string());
        }
        out.push_str("]}");
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiSuiteReport {
    pub passed: bool,
    pub suites: Vec<CampaignReport>,
}

impl MultiSuiteReport {
    pub fn from_reports(suites: Vec<CampaignReport>) -> Self {
        let passed = !suites.is_empty() && suites.iter().all(|suite| suite.passed);
        Self { passed, suites }
    }

    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        out.push('{');
        out.push_str("\"passed\":");
        push_bool(&mut out, self.passed);
        out.push_str(",\"suites\":[");
        for (index, suite) in self.suites.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(&suite.to_json_string());
        }
        out.push_str("]}");
        out
    }
}

pub fn hex_seed(seed: SimSeed) -> String {
    format!("0x{:016x}", seed.0)
}

#[derive(Debug)]
pub enum SimError {
    UnsupportedBackend(ExecutionBackend),
    InvalidConfig(String),
    SeedParse(ParseSeedError),
    WorkloadIo {
        banner: ReproBanner,
        source: std::io::Error,
    },
    HarnessStep {
        detail: String,
    },
    CampaignFailed(CampaignReport),
    NondeterminismDetected {
        seed_hex: String,
        detail: String,
    },
}

impl fmt::Display for SimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedBackend(backend) => write!(f, "unsupported backend: {backend}"),
            Self::InvalidConfig(message) => write!(f, "invalid config: {message}"),
            Self::SeedParse(err) => write!(f, "invalid seed: {err}"),
            Self::WorkloadIo { banner, source } => {
                write!(f, "workload io: {source} ({banner})")
            }
            Self::HarnessStep { detail } => write!(f, "harness step: {detail}"),
            Self::CampaignFailed(report) => write!(
                f,
                "campaign failed: suite={} seeds_failed={}/{}",
                report.suite.as_str(),
                report.seeds_failed,
                report.seeds_total
            ),
            Self::NondeterminismDetected { seed_hex, detail } => {
                write!(f, "nondeterminism detected for seed {seed_hex}: {detail}")
            }
        }
    }
}

impl std::error::Error for SimError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SeedParse(err) => Some(err),
            Self::WorkloadIo { source, .. } => Some(source),
            _ => None,
        }
    }
}

pub struct SimContext {
    pub kernel: SimKernel,
    pub assertions: AssertionCatalog,
    pub faults: Box<dyn FaultSchedule>,
}

impl SimContext {
    pub fn new(seed: SimSeed, nodes: usize, max_skew_ms: i64) -> Self {
        let config = SimConfig {
            nodes,
            max_skew_ms,
            ..SimConfig::default()
        };
        Self::with_config(seed, config, RngTraceMode::Disabled)
    }

    pub fn with_config(seed: SimSeed, config: SimConfig, mode: RngTraceMode) -> Self {
        Self {
            kernel: SimKernel::with_seed_and_config_traced(seed, config, mode),
            assertions: AssertionCatalog::default(),
            faults: Box::new(NoopFaultSchedule),
        }
    }
}

impl Deref for SimContext {
    type Target = SimKernel;

    fn deref(&self) -> &Self::Target {
        &self.kernel
    }
}

impl DerefMut for SimContext {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.kernel
    }
}

impl fmt::Debug for SimContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimContext")
            .field("seed", &self.kernel.seed)
            .field("scheduler", &self.kernel.scheduler)
            .field("net", &self.kernel.net)
            .field("nodes", &self.kernel.nodes)
            .finish()
    }
}

pub trait SimHarness {
    fn setup(&mut self, ctx: &mut SimContext);
    fn step(&mut self, ctx: &mut SimContext, tick: u64) -> Result<(), SimError>;
}

pub fn check_assertion(
    ctx: &mut SimContext,
    id: &str,
    kind: AssertionKind,
    cond: bool,
    detail: &str,
) -> Result<(), SimError> {
    ctx.assertions
        .record(id, kind, cond, detail)
        .map_err(|failure| SimError::HarnessStep {
            detail: failure.to_string(),
        })
}

pub fn workload_io_error(
    ctx: &SimContext,
    suite: &str,
    tick: u64,
    fault_label: &str,
    source: std::io::Error,
) -> SimError {
    SimError::WorkloadIo {
        banner: ReproBanner::xqua(ctx.kernel.seed, suite, tick.saturating_add(1), fault_label),
        source,
    }
}

pub struct CampaignRunner;

enum TracePlan {
    Disabled,
    Record,
    Verify(Vec<RngTraceLog>),
}

struct Executed {
    result: Result<CampaignReport, SimError>,
    logs: Vec<RngTraceLog>,
}

impl CampaignRunner {
    pub fn run<H, F>(
        config: &CampaignConfig,
        harness_factory: F,
    ) -> Result<CampaignReport, SimError>
    where
        H: SimHarness,
        F: FnMut() -> H,
    {
        Self::run_with_driver(config, || StdRuntimeDriver, harness_factory)
    }

    pub fn run_with_driver<H, F, D, DF>(
        config: &CampaignConfig,
        driver_factory: DF,
        harness_factory: F,
    ) -> Result<CampaignReport, SimError>
    where
        H: SimHarness,
        F: FnMut() -> H,
        D: RuntimeDriver,
        DF: FnMut() -> D,
    {
        Self::run_with_driver_and_env(config, DEFAULT_SEED_ENV, driver_factory, harness_factory)
    }

    pub fn run_with_driver_and_env<H, F, D, DF>(
        config: &CampaignConfig,
        seed_env: &str,
        mut driver_factory: DF,
        mut harness_factory: F,
    ) -> Result<CampaignReport, SimError>
    where
        H: SimHarness,
        F: FnMut() -> H,
        D: RuntimeDriver,
        DF: FnMut() -> D,
    {
        let executed = Self::execute(
            config,
            seed_env,
            &mut driver_factory,
            &mut harness_factory,
            &TracePlan::Disabled,
        )?;
        executed.result
    }

    pub fn check_determinism<H, F>(
        config: &CampaignConfig,
        harness_factory: F,
    ) -> Result<CampaignReport, SimError>
    where
        H: SimHarness,
        F: FnMut() -> H,
    {
        Self::check_determinism_with_driver(config, || StdRuntimeDriver, harness_factory)
    }

    pub fn check_determinism_with_driver<H, F, D, DF>(
        config: &CampaignConfig,
        driver_factory: DF,
        harness_factory: F,
    ) -> Result<CampaignReport, SimError>
    where
        H: SimHarness,
        F: FnMut() -> H,
        D: RuntimeDriver,
        DF: FnMut() -> D,
    {
        Self::check_determinism_with_driver_and_env(
            config,
            DEFAULT_SEED_ENV,
            driver_factory,
            harness_factory,
        )
    }

    pub fn check_determinism_with_driver_and_env<H, F, D, DF>(
        config: &CampaignConfig,
        seed_env: &str,
        mut driver_factory: DF,
        mut harness_factory: F,
    ) -> Result<CampaignReport, SimError>
    where
        H: SimHarness,
        F: FnMut() -> H,
        D: RuntimeDriver,
        DF: FnMut() -> D,
    {
        let first = Self::execute(
            config,
            seed_env,
            &mut driver_factory,
            &mut harness_factory,
            &TracePlan::Record,
        )?;
        let second = Self::execute(
            config,
            seed_env,
            &mut driver_factory,
            &mut harness_factory,
            &TracePlan::Verify(first.logs.clone()),
        )?;
        let left = report_of(&first.result).map_err(|_| {
            SimError::InvalidConfig("determinism check produced a non-campaign error".to_string())
        })?;
        let right = report_of(&second.result).map_err(|_| {
            SimError::InvalidConfig("determinism check produced a non-campaign error".to_string())
        })?;
        if left != right || left.to_json_string() != right.to_json_string() {
            return Err(SimError::NondeterminismDetected {
                seed_hex: left.root_seed_hex.to_string(),
                detail: "campaign report diverged across identical root seed replay".into(),
            });
        }
        first.result
    }

    fn execute<H, F, D, DF>(
        config: &CampaignConfig,
        seed_env: &str,
        driver_factory: &mut DF,
        harness_factory: &mut F,
        traces: &TracePlan,
    ) -> Result<Executed, SimError>
    where
        H: SimHarness,
        F: FnMut() -> H,
        D: RuntimeDriver,
        DF: FnMut() -> D,
    {
        if config.backend != ExecutionBackend::Instrumented {
            return Err(SimError::UnsupportedBackend(config.backend));
        }
        config.validate().map_err(SimError::InvalidConfig)?;

        let sim = SimConfig {
            nodes: config.nodes,
            max_skew_ms: config.max_skew_ms,
            time_limit_ns: config.time_limit_ns,
            ..SimConfig::default()
        };
        let mut runs = Vec::with_capacity(config.seed_count);
        let mut logs = Vec::with_capacity(config.seed_count);
        let mut driver_label = String::from("std");
        for (index, seed) in CampaignSeeds::new(config.root_seed, config.seed_count).enumerate() {
            let mode = match traces {
                TracePlan::Disabled => RngTraceMode::Disabled,
                TracePlan::Record => RngTraceLog::new_record().into_mode(),
                TracePlan::Verify(recorded) => recorded
                    .get(index)
                    .and_then(RngTraceLog::new_verify_from)
                    .map(RngTraceLog::into_mode)
                    .unwrap_or(RngTraceMode::Disabled),
            };
            let mut ctx = SimContext::with_config(seed, sim.clone(), mode);
            let mut driver = driver_factory();
            driver_label = driver.driver_name().to_string();
            let mut harness = harness_factory();
            let mut ticks_executed = 0u64;
            let mut failures = Vec::new();
            let mut repro_banner = None;
            let mut skip_ticks = false;
            if let Err(err) = driver.on_seed_start(&mut ctx.kernel) {
                failures.push(err.to_string());
                let banner = banner_at(seed_env, seed, config, 0, "driver_init_error");
                eprintln!("{banner}");
                repro_banner = Some(banner.to_string());
                skip_ticks = true;
            } else {
                for idx in 0..config.nodes {
                    let event = NodeEvent::Spawned {
                        node: NodeId(format!("n{idx}")),
                        generation: 1,
                    };
                    if let Err(err) = driver.on_node_event(&mut ctx.kernel, event) {
                        failures.push(err.to_string());
                        let banner = banner_at(seed_env, seed, config, 0, "driver_init_error");
                        eprintln!("{banner}");
                        repro_banner = Some(banner.to_string());
                        skip_ticks = true;
                        break;
                    }
                }
            }
            harness.setup(&mut ctx);
            if !skip_ticks {
                for tick in 0..config.ticks_per_seed {
                    let active = ctx.faults.poll_faults(tick, &mut ctx.kernel.rng);
                    if let Err(detail) = apply_faults(&mut ctx, &mut driver, active) {
                        failures.push(detail);
                        let banner = banner_at(seed_env, seed, config, tick + 1, "fault_error");
                        eprintln!("{banner}");
                        repro_banner = Some(banner.to_string());
                        ticks_executed = tick + 1;
                        break;
                    }
                    let horizon_ns = (tick + 1).saturating_mul(config.tick_ns);
                    match driver.drive_tick(&mut ctx.kernel, tick, horizon_ns) {
                        Ok(DriveOutcome::Quiescent) | Ok(DriveOutcome::Yielded { .. }) => {
                            if let Err(err) = harness.step(&mut ctx, tick) {
                                failures.push(err.to_string());
                                let banner =
                                    banner_at(seed_env, seed, config, tick + 1, "step_error");
                                eprintln!("{banner}");
                                repro_banner = Some(banner.to_string());
                                ticks_executed = tick + 1;
                                break;
                            }
                            ticks_executed = tick + 1;
                        }
                        Ok(DriveOutcome::AllNodesExited) => {
                            if let Err(err) = harness.step(&mut ctx, tick) {
                                failures.push(err.to_string());
                                let banner =
                                    banner_at(seed_env, seed, config, tick + 1, "step_error");
                                eprintln!("{banner}");
                                repro_banner = Some(banner.to_string());
                            }
                            ticks_executed = tick + 1;
                            break;
                        }
                        Err(err) => {
                            failures.push(err.to_string());
                            let label = match &err {
                                DriverError::TimeLimitExceeded(_) => "time_limit_exceeded",
                                DriverError::TaskPanicked { .. } => "task_panicked",
                                _ => "driver_error",
                            };
                            let banner = banner_at(seed_env, seed, config, tick + 1, label);
                            eprintln!("{banner}");
                            repro_banner = Some(banner.to_string());
                            ticks_executed = tick + 1;
                            break;
                        }
                    }
                }
            }
            if let Err(err) = driver.on_seed_end(&mut ctx.kernel)
                && failures.is_empty()
            {
                failures.push(err.to_string());
                let banner = banner_at(seed_env, seed, config, ticks_executed, "driver_end_error");
                eprintln!("{banner}");
                repro_banner = Some(banner.to_string());
            }
            if let Err(list) = ctx.assertions.evaluate() {
                for failure in list {
                    failures.push(failure.to_string());
                }
            }
            if !failures.is_empty() && repro_banner.is_none() {
                let banner = banner_at(seed_env, seed, config, ticks_executed, "assertion_failed");
                eprintln!("{banner}");
                repro_banner = Some(banner.to_string());
            }
            let trace = ctx.kernel.rng_trace_snapshot();
            if matches!(traces, TracePlan::Verify(_))
                && let Err(div) = trace.finish_verify()
            {
                return Err(SimError::NondeterminismDetected {
                    seed_hex: hex_seed(seed),
                    detail: format!(
                        "rng stream diverged at draw {}: expected {:?}, observed {:?}",
                        div.draw_index, div.expected_word, div.observed_word
                    ),
                });
            }
            logs.push(trace.clone());
            runs.push(SeedRunReport {
                seed_hex: hex_seed(seed),
                ticks_executed,
                passed: failures.is_empty(),
                repro_banner,
                failures,
                rng_trace_digest: trace.digest_hex(),
            });
        }

        let seeds_failed = runs.iter().filter(|run| !run.passed).count();
        let report = CampaignReport {
            suite: config.suite,
            backend: config.backend.to_string().into(),
            root_seed_hex: hex_seed(config.root_seed).into(),
            seeds_total: runs.len(),
            seeds_passed: runs.len() - seeds_failed,
            seeds_failed,
            passed: seeds_failed == 0,
            driver: driver_label,
            runs: Box::new(runs),
        };
        let result = if seeds_failed == 0 {
            Ok(report)
        } else {
            Err(SimError::CampaignFailed(report))
        };
        Ok(Executed { result, logs })
    }
}

fn banner_at(
    seed_env: &str,
    seed: SimSeed,
    config: &CampaignConfig,
    op_step: u64,
    fault_label: &str,
) -> ReproBanner {
    ReproBanner::with_env(seed_env, seed, config.suite.as_str(), op_step, fault_label)
}

fn report_of(result: &Result<CampaignReport, SimError>) -> Result<&CampaignReport, ()> {
    match result {
        Ok(report) => Ok(report),
        Err(SimError::CampaignFailed(report)) => Ok(report),
        Err(_) => Err(()),
    }
}

fn apply_faults<D: RuntimeDriver>(
    ctx: &mut SimContext,
    driver: &mut D,
    faults: Vec<FaultKind>,
) -> Result<(), String> {
    for fault in faults {
        apply_fault(ctx, driver, fault)?;
    }
    Ok(())
}

fn forward<D: RuntimeDriver>(
    driver: &mut D,
    ctx: &mut SimContext,
    event: Option<NodeEvent>,
) -> Result<(), String> {
    if let Some(event) = event {
        driver
            .on_node_event(&mut ctx.kernel, event)
            .map_err(|err| err.to_string())?;
    }
    Ok(())
}

fn apply_fault<D: RuntimeDriver>(
    ctx: &mut SimContext,
    driver: &mut D,
    fault: FaultKind,
) -> Result<(), String> {
    match fault {
        FaultKind::NetPartition { a, b, partitioned } => {
            let policy =
                LinkPolicy::try_new(partitioned, 0, 0, 0).map_err(|err| err.to_string())?;
            let a = EndpointId(a);
            let b = EndpointId(b);
            ctx.kernel.net.set_link(&a, &b, policy.clone());
            ctx.kernel.net.set_link(&b, &a, policy);
            Ok(())
        }
        FaultKind::NetLink {
            from,
            to,
            drop_ppm,
            delay_ns,
            jitter_ns,
        } => {
            let policy = LinkPolicy::try_new(false, drop_ppm, delay_ns, jitter_ns)
                .map_err(|err| err.to_string())?;
            ctx.kernel
                .net
                .set_link(&EndpointId(from), &EndpointId(to), policy);
            Ok(())
        }
        FaultKind::ClockSkew { node, skew_ms } => {
            ctx.kernel.scheduler.clock_mut().inject_skew(&node, skew_ms);
            Ok(())
        }
        FaultKind::NodeKill { node } => {
            let id = NodeId(node);
            let event = ctx.kill_node(&id);
            forward(driver, ctx, event)
        }
        FaultKind::NodeRestart { node } => {
            let id = NodeId(node);
            let event = ctx.restart_node(&id);
            forward(driver, ctx, event)
        }
        FaultKind::NodePause { node } => {
            let id = NodeId(node);
            let event = ctx.pause_node(&id);
            forward(driver, ctx, event)
        }
        FaultKind::NodeResume { node } => {
            let id = NodeId(node);
            let event = ctx.resume_node(&id);
            forward(driver, ctx, event)
        }
        FaultKind::SignalCtrlC { node } => {
            let id = NodeId(node);
            let event = ctx.signal_node(&id, SimSignal::CtrlC);
            forward(driver, ctx, event)
        }
        FaultKind::NodeSignal { node, signal } => {
            let id = NodeId(node);
            let event = ctx.signal_node(&id, signal);
            forward(driver, ctx, event)
        }
        FaultKind::BuggifyToggle { enabled } => {
            ctx.kernel.buggify.set_enabled(enabled);
            Ok(())
        }
        FaultKind::NetClogNode {
            node,
            clog_in,
            clog_out,
        } => {
            let ep = EndpointId(node);
            if clog_in {
                ctx.kernel.net.clog_node_in(&ep);
            } else {
                ctx.kernel.net.unclog_node_in(&ep);
            }
            if clog_out {
                ctx.kernel.net.clog_node_out(&ep);
            } else {
                ctx.kernel.net.unclog_node_out(&ep);
            }
            Ok(())
        }
        FaultKind::RingErrnoFault {
            node,
            thread_index,
            op_count,
            errno,
        } => {
            #[cfg(feature = "kimojio_shim")]
            {
                ctx.kernel
                    .inject_ring_errno(&NodeId(node), thread_index, op_count, errno);
            }
            #[cfg(not(feature = "kimojio_shim"))]
            {
                let _ = (node, thread_index, op_count, errno);
            }
            Ok(())
        }
        FaultKind::Crash { .. } | FaultKind::IoError { .. } | FaultKind::Custom { .. } => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        cell::Cell,
        rc::Rc,
        sync::{Arc, Mutex},
    };

    use super::*;
    use crate::{
        AssertionKind, CampaignSeeds, Clock, EndpointId, EphemeralFsConfig, EphemeralFsPolicy,
        ExecutionBackend, FaultKind, FrameTransport, NetConfig, NodeId, NodeState, ReproBanner,
        ScheduledFault, SimConfig, SimKernel, SimSeed, SimTcpListener, SimTcpStream,
        StaticFaultSchedule, TcpConfig, VirtualFs, WallMillis,
    };

    fn config(backend: ExecutionBackend) -> CampaignConfig {
        CampaignConfig {
            suite: SuiteKind::Qa,
            backend,
            root_seed: SimSeed(0x11),
            seed_count: 2,
            ticks_per_seed: 4,
            tick_ns: 1_000_000,
            nodes: 2,
            max_skew_ms: 1_000,
            time_limit_ns: None,
        }
    }

    struct Untouched;

    impl SimHarness for Untouched {
        fn setup(&mut self, _ctx: &mut SimContext) {
            panic!("setup ran during preflight");
        }

        fn step(&mut self, _ctx: &mut SimContext, _tick: u64) -> Result<(), SimError> {
            panic!("step ran during preflight");
        }
    }

    struct Boom;

    impl SimHarness for Boom {
        fn setup(&mut self, _ctx: &mut SimContext) {}

        fn step(&mut self, ctx: &mut SimContext, tick: u64) -> Result<(), SimError> {
            if tick == 0 {
                return Err(SimError::WorkloadIo {
                    banner: ReproBanner::xqua(ctx.kernel.seed, "qa", 1, "disk"),
                    source: std::io::Error::other("disk"),
                });
            }
            Ok(())
        }
    }

    struct Vacuous;

    impl SimHarness for Vacuous {
        fn setup(&mut self, ctx: &mut SimContext) {
            ctx.assertions
                .declare("reached", AssertionKind::Sometimes)
                .unwrap();
        }

        fn step(&mut self, _ctx: &mut SimContext, _tick: u64) -> Result<(), SimError> {
            Ok(())
        }
    }

    struct Probe {
        tick_ns: u64,
    }

    impl SimHarness for Probe {
        fn setup(&mut self, ctx: &mut SimContext) {
            assert!(Arc::ptr_eq(
                &ctx.kernel.net.clock(),
                &ctx.kernel.scheduler.clock().base()
            ));
        }

        fn step(&mut self, ctx: &mut SimContext, tick: u64) -> Result<(), SimError> {
            let base = ctx.kernel.scheduler.clock().base().mono_now();
            if ctx.kernel.net.clock().mono_now() != base {
                return Err(SimError::HarnessStep {
                    detail: "net clock diverged from scheduler base".into(),
                });
            }
            if ctx.kernel.scheduler.clock().mono("n0") != Some(base)
                || ctx.kernel.scheduler.clock().mono("n1") != Some(base)
            {
                return Err(SimError::HarnessStep {
                    detail: "node clocks diverged from scheduler base".into(),
                });
            }
            let expect = tick.saturating_add(1).saturating_mul(self.tick_ns);
            if base.0 != expect {
                return Err(SimError::HarnessStep {
                    detail: format!("mono {} != {expect}", base.0),
                });
            }
            Ok(())
        }
    }

    struct SkewHarness;

    impl SimHarness for SkewHarness {
        fn setup(&mut self, ctx: &mut SimContext) {
            let mut faults = StaticFaultSchedule::new();
            faults.push(ScheduledFault {
                trigger_step: 0,
                kind: FaultKind::ClockSkew {
                    node: "n0".to_string(),
                    skew_ms: 25,
                },
            });
            ctx.faults = Box::new(faults);
        }

        fn step(&mut self, ctx: &mut SimContext, tick: u64) -> Result<(), SimError> {
            if tick == 0 {
                let clock = ctx.kernel.scheduler.clock_mut().ensure("n0");
                if clock.wall_now() != WallMillis(25) {
                    return Err(SimError::HarnessStep {
                        detail: format!("wall {}", clock.wall_now().0),
                    });
                }
            }
            Ok(())
        }
    }

    #[test]
    fn network_stays_lockstep_with_scheduler() {
        let cfg = config(ExecutionBackend::Instrumented);
        let tick_ns = cfg.tick_ns;
        let report = CampaignRunner::run(&cfg, move || Probe { tick_ns }).unwrap();
        assert!(report.passed);
        assert_eq!(report.runs[0].ticks_executed, cfg.ticks_per_seed);
    }

    #[test]
    fn workload_io_fails_the_seed_with_repro_banner() {
        let mut cfg = config(ExecutionBackend::Instrumented);
        cfg.seed_count = 1;
        cfg.root_seed = SimSeed(7);
        let err = CampaignRunner::run(&cfg, || Boom).unwrap_err();
        let SimError::CampaignFailed(report) = err else {
            panic!("expected campaign failure");
        };
        assert!(!report.passed);
        assert_eq!(report.seeds_failed, 1);
        let child = CampaignSeeds::seed_at(SimSeed(7), 0);
        let banner = ReproBanner::xqua(child, "qa", 1, "step_error");
        assert_eq!(
            report.runs[0].repro_banner.as_deref(),
            Some(banner.to_string().as_str())
        );
        assert!(report.runs[0].failures[0].contains("disk"));
    }

    #[test]
    fn assertion_failure_stamps_banner_and_keeps_running_seeds() {
        let mut cfg = config(ExecutionBackend::Instrumented);
        cfg.seed_count = 2;
        cfg.ticks_per_seed = 3;
        cfg.root_seed = SimSeed(0x2A);
        let err = CampaignRunner::run(&cfg, || Vacuous).unwrap_err();
        let SimError::CampaignFailed(report) = err else {
            panic!("expected campaign failure");
        };
        assert_eq!(report.runs.len(), 2);
        assert_eq!(report.seeds_failed, 2);
        let child = CampaignSeeds::seed_at(SimSeed(0x2A), 0);
        let banner = ReproBanner::xqua(child, "qa", 3, "assertion_failed");
        assert_eq!(
            report.runs[0].repro_banner.as_deref(),
            Some(banner.to_string().as_str())
        );
    }

    #[test]
    fn blackbox_and_zero_config_fail_preflight() {
        let err =
            CampaignRunner::run(&config(ExecutionBackend::Blackbox), || Untouched).unwrap_err();
        assert!(matches!(
            err,
            SimError::UnsupportedBackend(ExecutionBackend::Blackbox)
        ));
        assert!(err.to_string().contains("unsupported backend"));

        for (label, mut cfg) in [
            ("seed_count", config(ExecutionBackend::Instrumented)),
            ("ticks_per_seed", config(ExecutionBackend::Instrumented)),
            ("tick_ns", config(ExecutionBackend::Instrumented)),
            ("nodes", config(ExecutionBackend::Instrumented)),
        ] {
            match label {
                "seed_count" => cfg.seed_count = 0,
                "ticks_per_seed" => cfg.ticks_per_seed = 0,
                "tick_ns" => cfg.tick_ns = 0,
                "nodes" => cfg.nodes = 0,
                _ => unreachable!(),
            }
            let err = CampaignRunner::run(&cfg, || Untouched).unwrap_err();
            assert!(
                matches!(err, SimError::InvalidConfig(_)),
                "{label} produced {err}"
            );
        }
    }

    #[test]
    fn clock_skew_fault_is_applied() {
        let mut cfg = config(ExecutionBackend::Instrumented);
        cfg.seed_count = 1;
        CampaignRunner::run(&cfg, || SkewHarness).unwrap();
    }

    fn push_fault(ctx: &mut SimContext, step: u64, kind: FaultKind) {
        let mut faults = StaticFaultSchedule::new();
        faults.push(ScheduledFault {
            trigger_step: step,
            kind,
        });
        ctx.faults = Box::new(faults);
    }

    struct KillHarness {
        ran: Rc<Cell<u32>>,
    }

    impl SimHarness for KillHarness {
        fn setup(&mut self, ctx: &mut SimContext) {
            let ran = Rc::clone(&self.ran);
            ctx.kernel
                .scheduler
                .schedule_on_node_after_ns(NodeId("n0".into()), 1, move |_| {
                    ran.set(ran.get().saturating_add(1));
                })
                .unwrap();
            ctx.kernel
                .net
                .send_frame(&EndpointId("n0".into()), &EndpointId("n1".into()), b"die")
                .unwrap();
            push_fault(ctx, 0, FaultKind::NodeKill { node: "n0".into() });
        }

        fn step(&mut self, ctx: &mut SimContext, tick: u64) -> Result<(), SimError> {
            if tick == 0 {
                assert_eq!(
                    ctx.kernel.nodes.state(&NodeId("n0".into())),
                    Some(NodeState::Killed)
                );
                assert_eq!(
                    ctx.kernel.scheduler.node_state(&NodeId("n0".into())),
                    NodeState::Killed
                );
                assert_eq!(ctx.kernel.scheduler.pending_len(), 0);
                assert_eq!(ctx.kernel.scheduler.paused_len(), 0);
                assert!(
                    ctx.net
                        .poll_frames(&EndpointId("n1".into()))
                        .unwrap()
                        .is_empty()
                );
                assert_eq!(self.ran.get(), 0);
            }
            Ok(())
        }
    }

    struct PauseRestart {
        ran: Rc<Cell<u32>>,
    }

    impl SimHarness for PauseRestart {
        fn setup(&mut self, ctx: &mut SimContext) {
            let ran = Rc::clone(&self.ran);
            ctx.kernel
                .scheduler
                .schedule_on_node_after_ns(NodeId("n0".into()), 1, move |_| {
                    ran.set(ran.get().saturating_add(1));
                })
                .unwrap();
            let mut faults = StaticFaultSchedule::new();
            faults.push(ScheduledFault {
                trigger_step: 0,
                kind: FaultKind::NodePause { node: "n0".into() },
            });
            faults.push(ScheduledFault {
                trigger_step: 1,
                kind: FaultKind::NodeRestart { node: "n0".into() },
            });
            ctx.faults = Box::new(faults);
        }

        fn step(&mut self, ctx: &mut SimContext, tick: u64) -> Result<(), SimError> {
            let id = NodeId("n0".into());
            if tick == 0 {
                assert_eq!(ctx.kernel.nodes.state(&id), Some(NodeState::Paused));
                assert_eq!(ctx.kernel.scheduler.paused_len(), 1);
                assert_eq!(ctx.kernel.scheduler.pending_len(), 0);
                assert_eq!(self.ran.get(), 0);
            }
            if tick == 1 {
                assert_eq!(ctx.kernel.nodes.state(&id), Some(NodeState::Running));
                assert_eq!(ctx.kernel.nodes.info(&id).unwrap().generation, 2);
                assert_eq!(ctx.kernel.scheduler.node_state(&id), NodeState::Running);
                assert_eq!(ctx.kernel.scheduler.paused_len(), 0);
                assert_eq!(ctx.kernel.scheduler.pending_len(), 0);
                assert_eq!(self.ran.get(), 0);
            }
            Ok(())
        }
    }

    struct PauseResume {
        ran: Rc<Cell<u32>>,
        tick_ns: u64,
    }

    impl SimHarness for PauseResume {
        fn setup(&mut self, ctx: &mut SimContext) {
            let ran = Rc::clone(&self.ran);
            let delay = self.tick_ns.saturating_mul(2);
            ctx.kernel
                .scheduler
                .schedule_on_node_after_ns(NodeId("n0".into()), delay, move |_| {
                    ran.set(ran.get().saturating_add(1));
                })
                .unwrap();
            let mut faults = StaticFaultSchedule::new();
            faults.push(ScheduledFault {
                trigger_step: 0,
                kind: FaultKind::NodePause { node: "n0".into() },
            });
            faults.push(ScheduledFault {
                trigger_step: 1,
                kind: FaultKind::NodeResume { node: "n0".into() },
            });
            ctx.faults = Box::new(faults);
        }

        fn step(&mut self, ctx: &mut SimContext, tick: u64) -> Result<(), SimError> {
            let id = NodeId("n0".into());
            if tick == 0 {
                assert_eq!(ctx.kernel.nodes.state(&id), Some(NodeState::Paused));
                assert_eq!(self.ran.get(), 0);
                assert_eq!(ctx.kernel.scheduler.paused_len(), 1);
            }
            if tick == 1 {
                assert_eq!(ctx.kernel.nodes.state(&id), Some(NodeState::Running));
                assert_eq!(self.ran.get(), 1);
                assert_eq!(ctx.kernel.scheduler.paused_len(), 0);
            }
            Ok(())
        }
    }

    struct CtrlC;

    impl SimHarness for CtrlC {
        fn setup(&mut self, ctx: &mut SimContext) {
            push_fault(ctx, 0, FaultKind::SignalCtrlC { node: "n0".into() });
        }

        fn step(&mut self, ctx: &mut SimContext, tick: u64) -> Result<(), SimError> {
            if tick == 0 {
                let id = NodeId("n0".into());
                assert!(ctx.kernel.nodes.poll_ctrl_c(&id));
                assert!(!ctx.kernel.nodes.poll_ctrl_c(&id));
                assert!(ctx.kernel.nodes.is_running(&id));
            }
            Ok(())
        }
    }

    struct Clog;

    impl SimHarness for Clog {
        fn setup(&mut self, ctx: &mut SimContext) {
            push_fault(
                ctx,
                0,
                FaultKind::NetClogNode {
                    node: "n0".into(),
                    clog_in: true,
                    clog_out: false,
                },
            );
        }

        fn step(&mut self, ctx: &mut SimContext, tick: u64) -> Result<(), SimError> {
            if tick == 0 {
                let n0 = EndpointId("n0".into());
                let n1 = EndpointId("n1".into());
                ctx.kernel.net.send_frame(&n1, &n0, b"in").unwrap();
                assert!(ctx.kernel.net.poll_frames(&n0).unwrap().is_empty());
                ctx.kernel.net.send_frame(&n0, &n1, b"out").unwrap();
                assert_eq!(ctx.kernel.net.poll_frames(&n1).unwrap().len(), 1);
            }
            Ok(())
        }
    }

    struct Ghost;

    impl SimHarness for Ghost {
        fn setup(&mut self, ctx: &mut SimContext) {
            let mut faults = StaticFaultSchedule::new();
            for kind in [
                FaultKind::NodeKill {
                    node: "ghost".into(),
                },
                FaultKind::NodePause {
                    node: "ghost".into(),
                },
                FaultKind::NodeResume {
                    node: "ghost".into(),
                },
                FaultKind::SignalCtrlC {
                    node: "ghost".into(),
                },
            ] {
                faults.push(ScheduledFault {
                    trigger_step: 0,
                    kind,
                });
            }
            ctx.faults = Box::new(faults);
        }

        fn step(&mut self, ctx: &mut SimContext, tick: u64) -> Result<(), SimError> {
            if tick == 0 {
                assert!(ctx.kernel.nodes.is_running(&NodeId("n0".into())));
                assert_eq!(ctx.kernel.nodes.state(&NodeId("ghost".into())), None);
                assert!(!ctx.kernel.nodes.poll_ctrl_c(&NodeId("n0".into())));
            }
            Ok(())
        }
    }

    struct Stamp {
        stamp: u64,
    }

    impl SimHarness for Stamp {
        fn setup(&mut self, ctx: &mut SimContext) {
            ctx.assertions
                .declare("stamp", AssertionKind::Always)
                .unwrap();
        }

        fn step(&mut self, ctx: &mut SimContext, tick: u64) -> Result<(), SimError> {
            if tick == 0 {
                check_assertion(
                    ctx,
                    "stamp",
                    AssertionKind::Always,
                    false,
                    &format!("stamp={}", self.stamp),
                )?;
            }
            Ok(())
        }
    }

    #[test]
    fn node_faults_ctrl_c_clog_and_isolated_rng() {
        let mut cfg = config(ExecutionBackend::Instrumented);
        cfg.seed_count = 1;
        let ran = Rc::new(Cell::new(0));
        let ran_kill = Rc::clone(&ran);
        CampaignRunner::run(&cfg, move || KillHarness {
            ran: Rc::clone(&ran_kill),
        })
        .unwrap();
        assert_eq!(ran.get(), 0);

        let ran = Rc::new(Cell::new(0));
        let ran_restart = Rc::clone(&ran);
        CampaignRunner::run(&cfg, move || PauseRestart {
            ran: Rc::clone(&ran_restart),
        })
        .unwrap();
        assert_eq!(ran.get(), 0);

        let ran = Rc::new(Cell::new(0));
        let tick_ns = cfg.tick_ns;
        let ran_resume = Rc::clone(&ran);
        CampaignRunner::run(&cfg, move || PauseResume {
            ran: Rc::clone(&ran_resume),
            tick_ns,
        })
        .unwrap();
        assert_eq!(ran.get(), 1);

        CampaignRunner::run(&cfg, || CtrlC).unwrap();
        CampaignRunner::run(&cfg, || Clog).unwrap();
        CampaignRunner::run(&cfg, || Ghost).unwrap();

        let mut left = SimContext::new(SimSeed(9), 2, 0);
        let mut right = SimContext::new(SimSeed(9), 2, 0);
        let n0 = NodeId("n0".into());
        let n1 = NodeId("n1".into());
        for _ in 0..20 {
            let _ = left.node_rng(&n0).next_u64();
        }
        assert_eq!(
            left.node_rng(&n1).next_u64(),
            right.node_rng(&n1).next_u64()
        );
        let ghost = NodeId("ghost".into());
        assert_eq!(
            left.node_rng(&ghost).next_u64(),
            right.node_rng(&ghost).next_u64()
        );
    }

    struct RngLeak {
        extra: bool,
    }

    impl SimHarness for RngLeak {
        fn setup(&mut self, ctx: &mut SimContext) {
            ctx.assertions
                .declare("held", AssertionKind::Always)
                .unwrap();
            if self.extra {
                let _ = ctx.kernel.rng.next_u64();
            }
        }

        fn step(&mut self, ctx: &mut SimContext, tick: u64) -> Result<(), SimError> {
            if tick == 0 {
                check_assertion(ctx, "held", AssertionKind::Always, true, "held")?;
            }
            Ok(())
        }
    }

    #[test]
    fn check_determinism_catches_a_single_rng_draw_leak() {
        let mut cfg = config(ExecutionBackend::Instrumented);
        cfg.seed_count = 1;
        cfg.ticks_per_seed = 1;
        let calls = Rc::new(Cell::new(0u32));
        let calls_factory = Rc::clone(&calls);
        let err = CampaignRunner::check_determinism(&cfg, move || {
            let n = calls_factory.get();
            calls_factory.set(n.saturating_add(1));
            RngLeak { extra: n >= 1 }
        })
        .unwrap_err();
        let SimError::NondeterminismDetected { detail, .. } = &err else {
            panic!("expected rng divergence, got {err}");
        };
        assert!(detail.contains("rng stream diverged at draw"), "{detail}");
    }

    #[test]
    fn l2_tcp_and_fs_stay_deterministic_across_partition_heal_and_restart() {
        fn transcript(seed: u64) -> Vec<u8> {
            let mut kernel = SimKernel::with_seed_and_config(
                SimSeed(seed),
                SimConfig {
                    nodes: 2,
                    fs: EphemeralFsConfig {
                        policy: EphemeralFsPolicy::RevertUnsyncedOnKill,
                    },
                    net: NetConfig {
                        tcp: TcpConfig {
                            rto_initial_ns: 5_000,
                            connect_timeout_ns: 5_000_000,
                            ..TcpConfig::default()
                        },
                        ..NetConfig::default()
                    },
                    ..SimConfig::default()
                },
            );
            let n0 = NodeId("n0".into());
            let n1 = NodeId("n1".into());
            let log = Arc::new(Mutex::new(Vec::<u8>::new()));
            let net = Arc::clone(&kernel.net);
            kernel
                .spawn_on_node(n1.clone(), {
                    let net = Arc::clone(&net);
                    let log = Arc::clone(&log);
                    async move {
                        let listener = SimTcpListener::bind(&net, "10.0.0.2:7000").unwrap();
                        let stream = std::future::poll_fn(|cx| listener.poll_accept(cx))
                            .await
                            .unwrap();
                        let mut buf = [0u8; 16];
                        let n = stream.read(&mut buf).await.unwrap();
                        log.lock().expect("log").extend_from_slice(&buf[..n]);
                        stream.write_all(&buf[..n]).await.unwrap();
                        stream.shutdown_write().unwrap();
                        let mut discard = [0u8; 16];
                        let _ = stream.read(&mut discard).await;
                    }
                })
                .unwrap();
            kernel
                .spawn_on_node(n0.clone(), {
                    let net = Arc::clone(&net);
                    let log = Arc::clone(&log);
                    async move {
                        let stream = SimTcpStream::connect(&net, "10.0.0.2:7000").await.unwrap();
                        stream.write_all(b"echo-bytes").await.unwrap();
                        let mut buf = [0u8; 16];
                        let n = stream.read(&mut buf).await.unwrap();
                        log.lock().expect("log").extend_from_slice(&buf[..n]);
                        stream.shutdown_write().unwrap();
                    }
                })
                .unwrap();
            let left = EndpointId(n0.0.clone());
            let right = EndpointId(n1.0.clone());
            kernel.net.clog_link(&left, &right);
            kernel.net.clog_link(&right, &left);
            kernel.step_until_ns(5_000).unwrap();
            kernel.net.unclog_link(&left, &right);
            kernel.net.unclog_link(&right, &left);
            kernel.step_until_ns(5_000_000).unwrap();
            kernel.fs.write(&n0, "/note", b"dirty").unwrap();
            kernel.kill_node(&n0);
            kernel.restart_node(&n0);
            assert!(kernel.fs.read(&n0, "/note").is_err());
            kernel.fs.write(&n0, "/note", b"kept").unwrap();
            kernel
                .fs
                .open_rw(&n0, "/note", false, false)
                .unwrap()
                .sync_all()
                .unwrap();
            kernel.fs.sync_dir(&n0).unwrap();
            kernel.kill_node(&n0);
            kernel.restart_node(&n0);
            let durable = kernel.fs.read(&n0, "/note").unwrap();
            let mut out = log.lock().expect("log").clone();
            out.extend_from_slice(&durable);
            out
        }

        let first = transcript(0x2a);
        let second = transcript(0x2a);
        assert_eq!(first, second);
        assert_eq!(&first[first.len() - 4..], b"kept");
        assert!(first.windows(10).any(|window| window == b"echo-bytes"));
    }

    #[test]
    fn stateful_stamp_is_nondeterministic() {
        let mut cfg = config(ExecutionBackend::Instrumented);
        cfg.seed_count = 1;
        let stamp = Rc::new(Cell::new(0u64));
        let stamp_factory = Rc::clone(&stamp);
        let err = CampaignRunner::check_determinism(&cfg, move || {
            let next = stamp_factory.get().saturating_add(1);
            stamp_factory.set(next);
            Stamp { stamp: next }
        })
        .unwrap_err();
        let SimError::NondeterminismDetected { seed_hex, detail } = &err else {
            panic!("expected nondeterminism, got {err}");
        };
        assert_eq!(
            err.to_string(),
            format!("nondeterminism detected for seed {seed_hex}: {detail}")
        );
        assert_eq!(
            detail,
            "campaign report diverged across identical root seed replay"
        );
    }

    #[test]
    fn suite_names_and_validation() {
        assert_eq!(
            SuiteKind::ALL.map(SuiteKind::as_str),
            ["qa", "integration", "security"]
        );
        assert_eq!(SuiteKind::Integration.to_json_string(), "\"integration\"");
        assert_eq!(SuiteKind::Qa.to_json_string(), "\"qa\"");
        assert_eq!(SuiteKind::Security.to_json_string(), "\"security\"");
        assert_eq!(SuiteKind::Custom("lemma_lb").as_str(), "lemma_lb");
        assert_eq!(SuiteKind::Custom("").as_str(), "custom");
        assert_eq!(
            SuiteKind::Custom("lemma_lb").to_json_string(),
            "\"lemma_lb\""
        );
        assert_eq!(SuiteKind::Custom("").to_json_string(), "\"custom\"");
        assert!(!SuiteKind::ALL.contains(&SuiteKind::Custom("lemma_lb")));
        let mut config = CampaignConfig {
            suite: SuiteKind::Qa,
            backend: ExecutionBackend::Instrumented,
            root_seed: SimSeed(1),
            seed_count: 1,
            ticks_per_seed: 1,
            tick_ns: 1,
            nodes: 1,
            max_skew_ms: 0,
            time_limit_ns: None,
        };
        assert!(config.validate().is_ok());
        config.seed_count = 0;
        assert!(config.validate().unwrap_err().contains("seed_count"));
        config.seed_count = 1;
        config.ticks_per_seed = 0;
        assert!(config.validate().unwrap_err().contains("ticks_per_seed"));
        config.ticks_per_seed = 1;
        config.tick_ns = 0;
        assert!(config.validate().unwrap_err().contains("tick_ns"));
        config.tick_ns = 1;
        config.nodes = 0;
        assert!(config.validate().unwrap_err().contains("nodes"));
        config.nodes = 1;
        config.time_limit_ns = Some(0);
        assert!(config.validate().unwrap_err().contains("time_limit_ns"));
    }

    fn bare_report(passed: bool) -> CampaignReport {
        CampaignReport {
            suite: SuiteKind::Qa,
            backend: "instrumented".into(),
            root_seed_hex: "0x0000000000000001".into(),
            seeds_total: 1,
            seeds_passed: usize::from(passed),
            seeds_failed: usize::from(!passed),
            passed,
            driver: "std".to_string(),
            runs: Box::new(Vec::new()),
        }
    }

    #[test]
    fn empty_multi_suite_is_not_a_pass() {
        assert!(!MultiSuiteReport::from_reports(Vec::new()).passed);
        let mixed = MultiSuiteReport::from_reports(vec![bare_report(true), bare_report(false)]);
        assert!(!mixed.passed);
        assert!(MultiSuiteReport::from_reports(vec![bare_report(true), bare_report(true)]).passed);
        assert_eq!(
            MultiSuiteReport::from_reports(Vec::new()).to_json_string(),
            "{\"passed\":false,\"suites\":[]}"
        );
    }

    #[test]
    fn json_escaping_matches_serde_json_wire() {
        let nasty = "quote\"slash\\line\ncr\r\ttab\u{0008}ff\u{000c}ctl\u{000f}";
        let run = SeedRunReport {
            seed_hex: "0x0000000000000001".to_string(),
            ticks_executed: 3,
            passed: false,
            repro_banner: Some(nasty.to_string()),
            failures: vec!["a\"b".to_string(), "c\\d".to_string()],
            rng_trace_digest: "digest".to_string(),
        };
        let encoded = run.to_json_string();
        assert_eq!(
            encoded,
            "{\"seed_hex\":\"0x0000000000000001\",\"ticks_executed\":3,\"passed\":false,\"repro_banner\":\"quote\\\"slash\\\\line\\ncr\\r\\ttab\\bff\\fctl\\u000f\",\"failures\":[\"a\\\"b\",\"c\\\\d\"],\"rng_trace_digest\":\"digest\"}"
        );
        let quiet = SeedRunReport {
            repro_banner: None,
            passed: true,
            failures: Vec::new(),
            ..run
        };
        assert!(quiet.to_json_string().contains("\"repro_banner\":null"));
        assert!(!quiet.to_json_string().contains("\"repro_banner\":\"\""));
        let report = CampaignReport {
            suite: SuiteKind::Custom("lemma_lb"),
            backend: "instrumented".into(),
            root_seed_hex: "0x0000000000000001".into(),
            seeds_total: 1,
            seeds_passed: 0,
            seeds_failed: 1,
            passed: false,
            driver: "std".to_string(),
            runs: Box::new(vec![quiet]),
        };
        let report_json = report.to_json_string();
        assert!(report_json.starts_with("{\"suite\":\"lemma_lb\",\"backend\":\"instrumented\""));
        assert!(report_json.contains("\"repro_banner\":null"));
        let multi = MultiSuiteReport::from_reports(vec![report]);
        assert!(
            multi
                .to_json_string()
                .starts_with("{\"passed\":false,\"suites\":[")
        );
        assert_eq!(
            bare_report(true).to_json_string(),
            "{\"suite\":\"qa\",\"backend\":\"instrumented\",\"root_seed_hex\":\"0x0000000000000001\",\"seeds_total\":1,\"seeds_passed\":1,\"seeds_failed\":0,\"passed\":true,\"driver\":\"std\",\"runs\":[]}"
        );
    }
}
