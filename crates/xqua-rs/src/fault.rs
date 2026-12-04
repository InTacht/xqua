use std::{collections::BTreeMap, fmt, io::ErrorKind};

use crate::entropy::SimRng;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FaultKind {
    Crash {
        label: String,
    },
    IoError {
        kind: ErrorKind,
    },
    NetPartition {
        a: String,
        b: String,
        partitioned: bool,
    },
    NetLink {
        from: String,
        to: String,
        drop_ppm: u32,
        delay_ns: u64,
        jitter_ns: u64,
    },
    ClockSkew {
        node: String,
        skew_ms: i64,
    },
    NodeKill {
        node: String,
    },
    NodeRestart {
        node: String,
    },
    NodePause {
        node: String,
    },
    NodeResume {
        node: String,
    },
    SignalCtrlC {
        node: String,
    },
    BuggifyToggle {
        enabled: bool,
    },
    NodeSignal {
        node: String,
        signal: crate::node::SimSignal,
    },
    NetClogNode {
        node: String,
        clog_in: bool,
        clog_out: bool,
    },
    Custom {
        tag: String,
    },
    RingErrnoFault {
        node: String,
        thread_index: u8,
        op_count: usize,
        errno: i32,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledFault {
    pub trigger_step: u64,
    pub kind: FaultKind,
}

pub trait FaultSchedule: Send + Sync + fmt::Debug {
    fn poll_faults(&mut self, step: u64, rng: &mut SimRng) -> Vec<FaultKind>;
}

#[derive(Clone, Debug, Default)]
pub struct StaticFaultSchedule {
    by_step: BTreeMap<u64, Vec<FaultKind>>,
}

impl StaticFaultSchedule {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, fault: ScheduledFault) {
        self.by_step
            .entry(fault.trigger_step)
            .or_default()
            .push(fault.kind);
    }
}

impl FaultSchedule for StaticFaultSchedule {
    fn poll_faults(&mut self, step: u64, _rng: &mut SimRng) -> Vec<FaultKind> {
        self.by_step.remove(&step).unwrap_or_default()
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NoopFaultSchedule;

impl FaultSchedule for NoopFaultSchedule {
    fn poll_faults(&mut self, _step: u64, _rng: &mut SimRng) -> Vec<FaultKind> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entropy::{SimRng, SimSeed};

    #[test]
    fn static_schedule_fires_once_and_noop_is_empty() {
        let mut schedule = StaticFaultSchedule::new();
        schedule.push(ScheduledFault {
            trigger_step: 2,
            kind: FaultKind::Custom {
                tag: "once".to_string(),
            },
        });
        let mut rng = SimRng::new(SimSeed(1));
        assert!(schedule.poll_faults(1, &mut rng).is_empty());
        let hit = schedule.poll_faults(2, &mut rng);
        assert_eq!(hit.len(), 1);
        assert!(schedule.poll_faults(2, &mut rng).is_empty());
        assert!(NoopFaultSchedule.poll_faults(2, &mut rng).is_empty());
    }
}
