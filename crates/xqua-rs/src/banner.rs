use std::fmt;

use crate::entropy::{DEFAULT_SEED_ENV, SimSeed};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReproBanner {
    pub env_var: String,
    pub seed: SimSeed,
    pub suite: String,
    pub op_step: u64,
    pub fault_label: String,
}

impl ReproBanner {
    pub fn with_env(
        env_var: impl Into<String>,
        seed: SimSeed,
        suite: impl Into<String>,
        op_step: u64,
        fault_label: impl Into<String>,
    ) -> Self {
        Self {
            env_var: env_var.into(),
            seed,
            suite: suite.into(),
            op_step,
            fault_label: fault_label.into(),
        }
    }

    pub fn xqua(
        seed: SimSeed,
        suite: impl Into<String>,
        op_step: u64,
        fault_label: impl Into<String>,
    ) -> Self {
        Self::with_env(DEFAULT_SEED_ENV, seed, suite, op_step, fault_label)
    }
}

impl fmt::Display for ReproBanner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}=0x{:016x} suite={} op_step={} fault={}",
            self.env_var, self.seed.0, self.suite, self.op_step, self.fault_label
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xqua_banner_is_stable() {
        let banner = ReproBanner::xqua(SimSeed(0x2A), "qa", 7, "assertion_failed");
        assert_eq!(
            banner.to_string(),
            "XQUA_SIM_SEED=0x000000000000002a suite=qa op_step=7 fault=assertion_failed"
        );
    }

    #[test]
    fn with_env_banner_uses_the_caller_variable() {
        let banner =
            ReproBanner::with_env("IGI_SIM_SEED", SimSeed(0x2A), "lemma_lb", 7, "step_error");
        assert_eq!(
            banner.to_string(),
            "IGI_SIM_SEED=0x000000000000002a suite=lemma_lb op_step=7 fault=step_error"
        );
    }
}
