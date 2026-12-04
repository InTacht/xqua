use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use super::{
    configuration::{BusyPoll, Configuration, ExitBehavior, KimojioShimConfig},
    errno::SimErrno,
    stream::ShardJoinHandle,
    sync::PipeEndpointGuard,
};
use crate::{
    clock::Clock,
    driver::{DriveOutcome, DriverError, NodeEvent, RuntimeDriver},
    entropy::SimSeed,
    executor::SimHandle,
    kernel::{SimConfig, SimKernel},
    node::{NodeId, ShardId},
    plugin::current_shard_id,
    shard_state::{BusyPollMode, ShardExitMode, ShardParams, SimURingStats},
};

const BARE_NODE: &str = "n0";

fn params_of(config: &Configuration) -> ShardParams {
    let busy = match config.busy_poll {
        BusyPoll::Never => BusyPollMode::Never,
        BusyPoll::Always => BusyPollMode::Always,
        BusyPoll::Until(duration) => {
            BusyPollMode::Until(u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX))
        }
    };
    let exit = match config.exit_behavior {
        ExitBehavior::WhenEmpty => ShardExitMode::WhenEmpty,
        ExitBehavior::WhenMainTaskCompletes => ShardExitMode::WhenMainTaskCompletes,
    };
    ShardParams {
        strict_io_scope: config.strict_io_scope,
        unscoped_drop_stall_ns: config.unscoped_drop_stall_ns,
        busy,
        exit,
    }
}

fn bare_node() -> NodeId {
    NodeId(BARE_NODE.to_string())
}

pub fn run<F>(seed: SimSeed, thread_index: u8, main: F) -> Option<Result<F::Output, String>>
where
    F: Future + 'static,
    F::Output: 'static,
{
    run_with_configuration(seed, thread_index, Configuration::new(), main)
}

pub fn run_with_configuration<F>(
    seed: SimSeed,
    thread_index: u8,
    configuration: Configuration,
    main: F,
) -> Option<Result<F::Output, String>>
where
    F: Future + 'static,
    F::Output: 'static,
{
    match try_run_with_configuration(seed, thread_index, configuration, main) {
        Ok(value) => value,
        Err(err) => panic!("{err}"),
    }
}

pub fn try_run_with_configuration<F>(
    seed: SimSeed,
    thread_index: u8,
    configuration: Configuration,
    main: F,
) -> Result<Option<Result<F::Output, String>>, DriverError>
where
    F: Future + 'static,
    F::Output: 'static,
{
    let mut kernel = SimKernel::with_seed_and_config(seed, SimConfig::default());
    kernel.executor.set_plane_drain_budgets(u32::MAX, u32::MAX);
    run_on_node(&mut kernel, bare_node(), thread_index, configuration, main)
}

pub fn run_on_node<F>(
    kernel: &mut SimKernel,
    node: NodeId,
    thread_index: u8,
    configuration: Configuration,
    main: F,
) -> Result<Option<Result<F::Output, String>>, DriverError>
where
    F: Future + 'static,
    F::Output: 'static,
{
    let shard = ShardId {
        node: node.clone(),
        thread_index,
    };
    let generation = kernel.nodes.generation(&node).unwrap_or(1);
    kernel
        .handle()
        .ensure_shard(shard.clone(), generation, Some(params_of(&configuration)));
    kernel.executor.set_plane_drain_budgets(u32::MAX, u32::MAX);
    let mut join = kernel
        .spawn_on_shard(shard.clone(), main)
        .map_err(|err| DriverError::Custom(err.to_string()))?;
    drive_shard(kernel, &shard, &mut join)
}

fn drive_shard<T>(
    kernel: &mut SimKernel,
    shard: &ShardId,
    join: &mut crate::executor::JoinHandle<T>,
) -> Result<Option<Result<T, String>>, DriverError> {
    let waker = Waker::noop();
    let mut main_value: Option<T> = None;
    loop {
        if shard_shutdown(kernel, shard) {
            kernel.executor.abort_shard(&shard.node, shard.thread_index);
            return Ok(None);
        }
        let now = kernel.scheduler.clock().base().mono_now().0;
        match kernel.step_until_ns(now) {
            Ok(DriveOutcome::Yielded { .. }) => continue,
            Ok(_) => {}
            Err(DriverError::TaskPanicked { message, .. }) => return Ok(Some(Err(message))),
            Err(err) => return Err(err),
        }
        if shard_shutdown(kernel, shard) {
            kernel.executor.abort_shard(&shard.node, shard.thread_index);
            return Ok(None);
        }
        if main_value.is_none() {
            let mut cx = Context::from_waker(waker);
            match Pin::new(&mut *join).poll(&mut cx) {
                Poll::Ready(Ok(value)) => main_value = Some(value),
                Poll::Ready(Err(err)) => return Ok(Some(Err(err.to_string()))),
                Poll::Pending => {}
            }
        }
        let exit = kernel
            .handle()
            .with_shard_mut(
                shard,
                kernel.nodes.generation(&shard.node).unwrap_or(1),
                |state| state.exit,
            )
            .unwrap_or(ShardExitMode::WhenEmpty);
        if let Some(value) = main_value.take() {
            let live = kernel
                .executor
                .shard_live_tasks(&shard.node, shard.thread_index);
            match exit {
                ShardExitMode::WhenMainTaskCompletes => {
                    kernel.executor.abort_shard(&shard.node, shard.thread_index);
                    return Ok(Some(Ok(value)));
                }
                ShardExitMode::WhenEmpty if live == 0 => return Ok(Some(Ok(value))),
                ShardExitMode::WhenEmpty => main_value = Some(value),
            }
        }
        match kernel.next_wakeup_ns() {
            Some(due) => match kernel.step_until_ns(due) {
                Ok(_) => {}
                Err(DriverError::TaskPanicked { message, .. }) => return Ok(Some(Err(message))),
                Err(err) => return Err(err),
            },
            None => {
                let live = kernel
                    .executor
                    .shard_live_tasks(&shard.node, shard.thread_index);
                if main_value.is_none() || live > 0 {
                    return Err(DriverError::Custom(
                        "kimojio_shim run deadlocked: pending with zero remaining wakeups"
                            .to_string(),
                    ));
                }
            }
        }
    }
}

fn shard_shutdown(kernel: &SimKernel, shard: &ShardId) -> bool {
    let generation = kernel.nodes.generation(&shard.node).unwrap_or(1);
    kernel
        .handle()
        .with_shard_mut(shard, generation, |state| state.shutdown_requested)
        .unwrap_or(false)
}

pub fn shard_stats(kernel: &SimKernel, shard: &ShardId) -> SimURingStats {
    let generation = kernel.nodes.generation(&shard.node).unwrap_or(1);
    kernel
        .handle()
        .shard_stats(shard, generation)
        .unwrap_or_default()
}

pub fn shard_busy(kernel: &SimKernel, shard: &ShardId) -> BusyPoll {
    let generation = kernel.nodes.generation(&shard.node).unwrap_or(1);
    let mode = kernel
        .handle()
        .with_shard_mut(shard, generation, |state| state.busy)
        .unwrap_or(BusyPollMode::Never);
    match mode {
        BusyPollMode::Never => BusyPoll::Never,
        BusyPollMode::Always => BusyPoll::Always,
        BusyPollMode::Until(ns) => BusyPoll::Until(std::time::Duration::from_nanos(ns)),
    }
}

#[derive(Clone)]
pub struct RuntimeHandle {
    inner: SimHandle,
}

impl RuntimeHandle {
    pub fn try_current() -> Result<Self, crate::executor::TryCurrentError> {
        Ok(Self {
            inner: SimHandle::try_current()?,
        })
    }

    pub fn current() -> Self {
        Self::try_current().unwrap_or_else(|err| panic!("{err}"))
    }

    pub fn shard_id(&self) -> Option<ShardId> {
        current_shard_id()
    }

    pub fn spawn_on_shard<F>(
        &self,
        shard: ShardId,
        future: F,
    ) -> Result<ShardJoinHandle<F::Output>, crate::sched::ScheduleNodeError>
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        self.inner
            .spawn_on_shard(shard, future)
            .map(ShardJoinHandle::from_join)
    }

    pub fn stats(&self) -> Result<SimURingStats, SimErrno> {
        let shard = current_shard_id().ok_or(SimErrno::ENOTCONN)?;
        let generation = crate::executor::current_task_generation().ok_or(SimErrno::ENOTCONN)?;
        self.inner
            .shard_stats(&shard, generation)
            .ok_or(SimErrno::ENOTCONN)
    }

    pub fn inject_fault(&self, op_count: usize, errno: SimErrno) -> Result<(), SimErrno> {
        super::operations::inject_fault(op_count, errno)
    }

    pub fn pipe_endpoint_guard(&self) -> Result<PipeEndpointGuard, SimErrno> {
        let shard = current_shard_id().ok_or(SimErrno::ENOTCONN)?;
        let generation = crate::executor::current_task_generation().ok_or(SimErrno::ENOTCONN)?;
        Ok(PipeEndpointGuard::install(shard.node, generation))
    }
}

fn arm_node_shards(
    kernel: &mut SimKernel,
    node: &NodeId,
    generation: u64,
    config: &KimojioShimConfig,
) {
    let params = params_of(&config.configuration());
    let count = config.shards_per_node.max(1);
    for thread_index in 0..count {
        kernel.handle().ensure_shard(
            ShardId {
                node: node.clone(),
                thread_index,
            },
            generation,
            Some(params),
        );
    }
}

fn arm_all(kernel: &mut SimKernel, config: &KimojioShimConfig) {
    let nodes = kernel.nodes.node_ids();
    for node in nodes {
        let generation = kernel.nodes.generation(&node).unwrap_or(1);
        arm_node_shards(kernel, &node, generation, config);
    }
}

#[derive(Clone, Debug)]
pub struct KimojioShimDriver {
    config: KimojioShimConfig,
}

impl KimojioShimDriver {
    pub fn new(config: KimojioShimConfig) -> Self {
        Self { config }
    }

    pub fn from_seed(seed: SimSeed) -> Self {
        Self::new(KimojioShimConfig::new(seed))
    }

    pub fn config(&self) -> KimojioShimConfig {
        self.config
    }
}

impl RuntimeDriver for KimojioShimDriver {
    fn driver_name(&self) -> &str {
        "kimojio_shim"
    }

    fn on_seed_start(&mut self, kernel: &mut SimKernel) -> Result<(), DriverError> {
        if kernel.config.allow_system_thread {
            return Err(DriverError::SystemThreadForbidden);
        }
        let budget = self.config.max_poll_budget.max(1);
        kernel.config.poll_budget_per_step = budget;
        kernel.executor.set_poll_budget(budget);
        kernel.executor.set_plane_drain_budgets(u32::MAX, u32::MAX);
        arm_all(kernel, &self.config);
        Ok(())
    }

    fn on_node_event(
        &mut self,
        kernel: &mut SimKernel,
        event: NodeEvent,
    ) -> Result<(), DriverError> {
        match event {
            NodeEvent::Spawned { node, generation } | NodeEvent::Restarted { node, generation } => {
                arm_node_shards(kernel, &node, generation, &self.config);
            }
            NodeEvent::Killed { .. } | NodeEvent::Exited { .. } => {}
            _ => {}
        }
        Ok(())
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

#[cfg(all(feature = "tokio_shim", feature = "kimojio_shim"))]
#[derive(Clone, Debug)]
pub struct DualPlaneDriver {
    tokio: crate::tokio_shim::TokioShimConfig,
    kimojio: KimojioShimConfig,
}

#[cfg(all(feature = "tokio_shim", feature = "kimojio_shim"))]
impl DualPlaneDriver {
    pub fn new(tokio: crate::tokio_shim::TokioShimConfig, kimojio: KimojioShimConfig) -> Self {
        Self { tokio, kimojio }
    }

    pub fn from_seed(seed: SimSeed) -> Self {
        Self::new(
            crate::tokio_shim::TokioShimConfig::new(seed),
            KimojioShimConfig::new(seed),
        )
    }
}

#[cfg(all(feature = "tokio_shim", feature = "kimojio_shim"))]
impl RuntimeDriver for DualPlaneDriver {
    fn driver_name(&self) -> &str {
        "dual"
    }

    fn on_seed_start(&mut self, kernel: &mut SimKernel) -> Result<(), DriverError> {
        if kernel.config.allow_system_thread {
            return Err(DriverError::SystemThreadForbidden);
        }
        kernel
            .executor
            .set_plane_drain_budgets(self.tokio.max_poll_budget, self.kimojio.max_poll_budget);
        arm_all(kernel, &self.kimojio);
        Ok(())
    }

    fn on_node_event(
        &mut self,
        kernel: &mut SimKernel,
        event: NodeEvent,
    ) -> Result<(), DriverError> {
        match event {
            NodeEvent::Spawned { node, generation } | NodeEvent::Restarted { node, generation } => {
                arm_node_shards(kernel, &node, generation, &self.kimojio);
            }
            _ => {}
        }
        Ok(())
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
