use std::time::Duration;

use crate::entropy::SimSeed;

/// Deterministic busy-poll mode. Stored on the shard. The host thread never spins.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum BusyPoll {
    #[default]
    Never,
    Always,
    Until(Duration),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ExitBehavior {
    #[default]
    WhenEmpty,
    WhenMainTaskCompletes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Configuration {
    pub busy_poll: BusyPoll,
    pub exit_behavior: ExitBehavior,
    pub strict_io_scope: bool,
    pub unscoped_drop_stall_ns: u64,
}

impl Default for Configuration {
    fn default() -> Self {
        Self::new()
    }
}

impl Configuration {
    pub fn new() -> Self {
        Self {
            busy_poll: BusyPoll::Never,
            exit_behavior: ExitBehavior::WhenEmpty,
            strict_io_scope: false,
            unscoped_drop_stall_ns: 0,
        }
    }

    pub fn set_busy_poll(mut self, busy_poll: BusyPoll) -> Self {
        self.busy_poll = busy_poll;
        self
    }

    pub fn set_exit_behavior(mut self, exit_behavior: ExitBehavior) -> Self {
        self.exit_behavior = exit_behavior;
        self
    }

    pub fn set_strict_io_scope(mut self, strict_io_scope: bool) -> Self {
        self.strict_io_scope = strict_io_scope;
        self
    }

    pub fn set_unscoped_drop_stall(mut self, stall: Duration) -> Self {
        self.unscoped_drop_stall_ns = u64::try_from(stall.as_nanos()).unwrap_or(u64::MAX);
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KimojioShimConfig {
    pub seed: SimSeed,
    pub shards_per_node: u8,
    pub max_poll_budget: u32,
    pub strict_io_scope: bool,
    pub unscoped_drop_stall_ns: u64,
}

impl KimojioShimConfig {
    pub const DEFAULT_POLL_BUDGET: u32 = 1_024;

    pub fn new(seed: SimSeed) -> Self {
        Self {
            seed,
            shards_per_node: 1,
            max_poll_budget: Self::DEFAULT_POLL_BUDGET,
            strict_io_scope: false,
            unscoped_drop_stall_ns: 0,
        }
    }

    pub fn configuration(self) -> Configuration {
        Configuration {
            busy_poll: BusyPoll::Never,
            exit_behavior: ExitBehavior::WhenEmpty,
            strict_io_scope: self.strict_io_scope,
            unscoped_drop_stall_ns: self.unscoped_drop_stall_ns,
        }
    }
}
