use xqua_rs::AssertionKind;
pub use xqua_rs::campaign::{CampaignRunner, SimContext, SimError, SimHarness};

pub(crate) fn check(
    ctx: &mut SimContext,
    id: &str,
    kind: AssertionKind,
    cond: bool,
    detail: &str,
) -> Result<(), SimError> {
    xqua_rs::check_assertion(ctx, id, kind, cond, detail)
}

pub(crate) fn io_step(
    ctx: &SimContext,
    suite: &str,
    tick: u64,
    source: std::io::Error,
) -> SimError {
    xqua_rs::workload_io_error(ctx, suite, tick, "send", source)
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, rc::Rc};

    use xqua_rs::{AssertionKind, ExecutionBackend, SimSeed};

    use super::{CampaignRunner, SimContext, SimError, SimHarness, check};
    use crate::{CampaignConfig, SuiteKind, integration, qa, security};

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

    struct Vacuous;

    impl SimHarness for Vacuous {
        fn setup(&mut self, ctx: &mut SimContext) {
            ctx.assertions
                .declare("reached", AssertionKind::Sometimes)
                .expect("declare");
        }

        fn step(&mut self, _ctx: &mut SimContext, _tick: u64) -> Result<(), SimError> {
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
                check(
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
    fn repeated_runs_serialize_identically() {
        let cfg = config(ExecutionBackend::Instrumented);
        let first = CampaignRunner::run(&cfg, qa::default_smoke_harness).unwrap();
        let second = CampaignRunner::run(&cfg, qa::default_smoke_harness).unwrap();
        let left = first.to_json_string();
        let right = second.to_json_string();
        assert_eq!(left, right);
        assert!(first.passed);
        assert!(left.contains("\"passed\":true"));
        assert_eq!(first.seeds_total, 2);
        let value: serde_json::Value = serde_json::from_str(&left).unwrap();
        assert_eq!(value["suite"], "qa");
        assert_eq!(value["backend"], "instrumented");
        assert_eq!(value["passed"], true);
        assert_eq!(value["seeds_total"], 2);
        assert_eq!(value["seeds_passed"], 2);
        assert_eq!(value["seeds_failed"], 0);
        assert_eq!(value["driver"], "std");
        assert_eq!(value["root_seed_hex"], "0x0000000000000011");
        let runs = value["runs"].as_array().unwrap();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0]["passed"], true);
        assert!(runs[0]["repro_banner"].is_null());
        assert!(runs[0]["failures"].as_array().unwrap().is_empty());
        assert!(runs[0]["seed_hex"].as_str().unwrap().starts_with("0x"));
        assert!(!runs[0]["rng_trace_digest"].as_str().unwrap().is_empty());
        assert!(runs[0]["ticks_executed"].is_u64());
    }

    #[test]
    fn default_smoke_suites_pass() {
        for suite in SuiteKind::ALL {
            let mut cfg = config(ExecutionBackend::Instrumented);
            cfg.suite = suite;
            cfg.seed_count = 1;
            let result = match suite {
                SuiteKind::Qa => CampaignRunner::run(&cfg, qa::default_smoke_harness),
                SuiteKind::Integration => {
                    CampaignRunner::run(&cfg, integration::default_smoke_harness)
                }
                SuiteKind::Security => CampaignRunner::run(&cfg, security::default_smoke_harness),
                SuiteKind::Custom(_) => unreachable!(),
            };
            let report = result.unwrap_or_else(|err| panic!("{suite:?}: {err}"));
            assert!(report.passed, "{suite:?}");
        }
    }

    #[test]
    fn check_determinism_passes_smoke_and_flags_stateful_counters() {
        let mut cfg = config(ExecutionBackend::Instrumented);
        cfg.seed_count = 1;
        let report = CampaignRunner::check_determinism(&cfg, qa::default_smoke_harness).unwrap();
        assert!(report.passed);

        // Every built-in suite draws from the seeded RNG, so the double run
        // compares a real draw stream: the digest is not the empty one and
        // differs between seeds.
        cfg.seed_count = 2;
        for (suite, report) in [
            (
                SuiteKind::Qa,
                CampaignRunner::check_determinism(&cfg, qa::default_smoke_harness),
            ),
            (
                SuiteKind::Integration,
                CampaignRunner::check_determinism(&cfg, integration::default_smoke_harness),
            ),
            (
                SuiteKind::Security,
                CampaignRunner::check_determinism(&cfg, security::default_smoke_harness),
            ),
        ] {
            let report = report.unwrap_or_else(|err| panic!("{suite:?}: {err}"));
            let digests: Vec<&str> = report
                .runs
                .iter()
                .map(|run| run.rng_trace_digest.as_str())
                .collect();
            assert!(
                digests.iter().all(|d| *d != "0x0000000000000000"),
                "{suite:?} drew nothing: {digests:?}"
            );
            assert_ne!(digests[0], digests[1], "{suite:?}");
        }
        cfg.seed_count = 1;

        let err = CampaignRunner::check_determinism(&cfg, || Vacuous).unwrap_err();
        assert!(matches!(err, SimError::CampaignFailed(_)));

        cfg.nodes = 0;
        let err = CampaignRunner::check_determinism(&cfg, || Untouched).unwrap_err();
        assert!(matches!(err, SimError::InvalidConfig(_)));

        cfg.nodes = 2;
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
}
