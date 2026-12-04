use std::fmt;

use crate::{
    kernel::{SimKernel, SimTimeLimitExceeded},
    node::SimSignal,
    sched::TaskId,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriveOutcome {
    /// All due timers <= horizon_ns ran and executor reached quiescence at horizon_ns.
    Quiescent,
    /// Cohort budget reached with ready futures still queued for the next tick.
    Yielded { remaining_ready: usize },
    /// Every registered node in `NodeRegistry` is in `NodeState::Killed` or `NodeState::Exited`.
    AllNodesExited,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DriverError {
    TimeLimitExceeded(SimTimeLimitExceeded),
    SystemThreadForbidden,
    TaskPanicked {
        task_id: TaskId,
        node: Option<crate::node::NodeId>,
        message: String,
    },
    Custom(String),
}

impl fmt::Display for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TimeLimitExceeded(err) => write!(f, "{err}"),
            Self::SystemThreadForbidden => {
                f.write_str("system threads are forbidden inside ExecutionBackend::Instrumented")
            }
            Self::TaskPanicked {
                task_id,
                node,
                message,
            } => match node {
                Some(node) => write!(
                    f,
                    "task {} on node {} panicked: {message}",
                    task_id.0, node.0
                ),
                None => write!(f, "task {} panicked: {message}", task_id.0),
            },
            Self::Custom(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for DriverError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TimeLimitExceeded(err) => Some(err),
            _ => None,
        }
    }
}

impl From<SimTimeLimitExceeded> for DriverError {
    fn from(err: SimTimeLimitExceeded) -> Self {
        Self::TimeLimitExceeded(err)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeEvent {
    Spawned {
        node: crate::node::NodeId,
        generation: u64,
    },
    Killed {
        node: crate::node::NodeId,
        killed_generation: u64,
        next_generation: u64,
    },
    Restarted {
        node: crate::node::NodeId,
        generation: u64,
    },
    Paused {
        node: crate::node::NodeId,
        generation: u64,
    },
    Resumed {
        node: crate::node::NodeId,
        generation: u64,
    },
    Signaled {
        node: crate::node::NodeId,
        generation: u64,
        signal: SimSignal,
    },
    Exited {
        node: crate::node::NodeId,
        generation: u64,
    },
}

pub trait RuntimeDriver {
    fn driver_name(&self) -> &str;
    fn on_seed_start(&mut self, kernel: &mut SimKernel) -> Result<(), DriverError>;
    fn on_node_event(
        &mut self,
        _kernel: &mut SimKernel,
        _event: NodeEvent,
    ) -> Result<(), DriverError> {
        Ok(())
    }
    fn drive_tick(
        &mut self,
        kernel: &mut SimKernel,
        tick: u64,
        horizon_ns: u64,
    ) -> Result<DriveOutcome, DriverError>;
    fn on_seed_end(&mut self, _kernel: &mut SimKernel) -> Result<(), DriverError> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct StdRuntimeDriver;

impl RuntimeDriver for StdRuntimeDriver {
    fn driver_name(&self) -> &str {
        "std"
    }

    fn on_seed_start(&mut self, kernel: &mut SimKernel) -> Result<(), DriverError> {
        if kernel.config.allow_system_thread {
            Err(DriverError::SystemThreadForbidden)
        } else {
            kernel.executor.set_plane_drain_budgets(u32::MAX, u32::MAX);
            Ok(())
        }
    }

    fn drive_tick(
        &mut self,
        kernel: &mut SimKernel,
        _tick: u64,
        horizon_ns: u64,
    ) -> Result<DriveOutcome, DriverError> {
        kernel.step_until_ns(horizon_ns)
    }
}
