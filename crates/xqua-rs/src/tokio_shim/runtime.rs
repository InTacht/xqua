use std::{future::Future, net::IpAddr};

use super::{TokioShimConfig, task::JoinHandle};
use crate::{
    driver::{DriverError, RuntimeDriver},
    entropy::SimSeed,
    executor::{KernelCtrlCmd, SimHandle, TryCurrentError},
    kernel::{SimConfig, SimKernel},
    node::{NodeId, NodeSpec, NodeState},
    sched::ScheduleNodeError,
};

pub struct Builder {
    seed: SimSeed,
    config: SimConfig,
    shim: TokioShimConfig,
}

impl Default for Builder {
    fn default() -> Self {
        Self::new()
    }
}

impl Builder {
    pub fn new() -> Self {
        let seed = SimSeed(1);
        Self {
            seed,
            config: SimConfig::default(),
            shim: TokioShimConfig::new(seed),
        }
    }

    pub fn seed(mut self, seed: SimSeed) -> Self {
        self.seed = seed;
        self.shim.seed = seed;
        self
    }

    pub fn nodes(mut self, nodes: usize) -> Self {
        self.config.nodes = nodes;
        self
    }

    pub fn sim_config(mut self, config: SimConfig) -> Self {
        self.config = config;
        self
    }

    pub fn shim(mut self, shim: TokioShimConfig) -> Self {
        self.seed = shim.seed;
        self.shim = shim;
        self
    }

    pub fn build(self) -> Runtime {
        Runtime::with_seed_and_config(self.seed, self.config, self.shim)
    }
}

pub struct Runtime {
    kernel: SimKernel,
    shim: TokioShimConfig,
}

impl Runtime {
    pub fn new() -> Self {
        Builder::new().build()
    }

    pub fn with_seed_and_config(seed: SimSeed, config: SimConfig, shim: TokioShimConfig) -> Self {
        let mut kernel = SimKernel::with_seed_and_config(seed, config);
        kernel.executor.set_poll_budget(shim.max_poll_budget.max(1));
        kernel.config.poll_budget_per_step = shim.max_poll_budget.max(1);
        Self { kernel, shim }
    }

    pub fn shim_config(&self) -> TokioShimConfig {
        self.shim
    }

    pub fn seed(&self) -> SimSeed {
        self.kernel.seed
    }

    pub fn handle(&self) -> Handle {
        Handle {
            inner: self.kernel.handle(),
        }
    }

    pub fn block_on<F>(&mut self, future: F) -> F::Output
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        match self.try_block_on(future) {
            Ok(value) => value,
            Err(err) => panic!("{err}"),
        }
    }

    pub fn try_block_on<F>(&mut self, future: F) -> Result<F::Output, DriverError>
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        self.kernel.try_block_on(future)
    }

    pub fn create_node(&mut self, spec: NodeSpec) -> std::io::Result<NodeHandle> {
        let id = spec.id.clone();
        let _ = self.kernel.try_spawn_node(spec)?;
        Ok(NodeHandle {
            id,
            handle: self.handle(),
        })
    }

    #[allow(dead_code)]
    pub(crate) fn enter<R>(&mut self, body: impl FnOnce() -> R) -> R {
        self.kernel.with_current(body)
    }

    #[allow(dead_code)]
    pub(crate) fn kill_node(&mut self, id: &NodeId) -> Option<crate::driver::NodeEvent> {
        self.kernel.kill_node(id)
    }

    #[allow(dead_code)]
    pub(crate) fn paused_timer_count(&self, node: &NodeId) -> usize {
        self.kernel.handle().paused_timer_count(node)
    }

    #[allow(dead_code)]
    pub(crate) fn active_timer_count(&self, node: &NodeId) -> usize {
        self.kernel.handle().active_timer_count(node)
    }
}

impl Default for Runtime {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
pub struct Handle {
    inner: SimHandle,
}

impl Handle {
    pub fn try_current() -> Result<Self, TryCurrentError> {
        Ok(Self {
            inner: SimHandle::try_current()?,
        })
    }

    pub fn current() -> Self {
        Self::try_current().unwrap_or_else(|err| panic!("{err}"))
    }

    pub fn seed(&self) -> SimSeed {
        self.inner.seed()
    }

    pub fn node_id(&self) -> Option<NodeId> {
        self.inner.node_id()
    }

    pub fn spawn_on<F>(
        &self,
        node: NodeId,
        future: F,
    ) -> Result<JoinHandle<F::Output>, ScheduleNodeError>
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        self.inner.spawn_on_node(node, future)
    }

    pub fn kill(&self, node: &NodeId) -> bool {
        if !matches!(
            self.inner.node_state(node),
            Some(NodeState::Running | NodeState::Paused)
        ) {
            return false;
        }
        self.inner.enqueue_ctrl(KernelCtrlCmd::Kill(node.clone()));
        true
    }

    pub fn restart(&self, node: &NodeId) -> bool {
        if self.inner.node_state(node).is_none() {
            return false;
        }
        self.inner
            .enqueue_ctrl(KernelCtrlCmd::Restart(node.clone()));
        true
    }

    pub fn pause(&self, node: &NodeId) -> bool {
        if self.inner.node_state(node) != Some(NodeState::Running) {
            return false;
        }
        self.inner.enqueue_ctrl(KernelCtrlCmd::Pause(node.clone()));
        true
    }

    pub fn resume(&self, node: &NodeId) -> bool {
        if self.inner.node_state(node) != Some(NodeState::Paused) {
            return false;
        }
        self.inner.enqueue_ctrl(KernelCtrlCmd::Resume(node.clone()));
        true
    }

    pub fn send_ctrl_c(&self, node: &NodeId) -> bool {
        self.inner.send_ctrl_c(node)
    }

    pub fn create_node(&self, spec: NodeSpec) -> NodeHandle {
        let id = spec.id.clone();
        self.inner.enqueue_ctrl(KernelCtrlCmd::SpawnNode(spec));
        NodeHandle {
            id,
            handle: self.clone(),
        }
    }
}

pub struct NodeBuilder {
    inner: crate::node::NodeBuilder,
}

impl NodeBuilder {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            inner: crate::node::NodeBuilder::new(name),
        }
    }

    pub fn ip(mut self, ip: IpAddr) -> Self {
        self.inner = self.inner.ip(ip);
        self
    }

    pub fn cores(mut self, cores: usize) -> Self {
        self.inner = self.inner.cores(cores);
        self
    }

    pub fn restart_on_panic(mut self) -> Self {
        self.inner = self.inner.restart_on_panic();
        self
    }

    pub fn restart_on_panic_matching(mut self, pattern: impl Into<String>) -> Self {
        self.inner = self.inner.restart_on_panic_matching(pattern);
        self
    }

    pub fn init<F>(mut self, init: F) -> Self
    where
        F: Fn(&NodeId, u64) + Send + Sync + 'static,
    {
        self.inner = self.inner.init(init);
        self
    }

    pub fn build(self, handle: &Handle) -> NodeHandle {
        handle.create_node(self.inner.build_spec())
    }
}

#[derive(Clone)]
pub struct NodeHandle {
    id: NodeId,
    handle: Handle,
}

impl NodeHandle {
    pub fn id(&self) -> &NodeId {
        &self.id
    }

    pub fn spawn<F>(&self, future: F) -> Result<JoinHandle<F::Output>, ScheduleNodeError>
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        self.handle.spawn_on(self.id.clone(), future)
    }

    pub fn kill(&self) -> bool {
        self.handle.kill(&self.id)
    }

    pub fn restart(&self) -> bool {
        self.handle.restart(&self.id)
    }

    pub fn pause(&self) -> bool {
        self.handle.pause(&self.id)
    }

    pub fn resume(&self) -> bool {
        self.handle.resume(&self.id)
    }

    pub fn send_ctrl_c(&self) -> bool {
        self.handle.send_ctrl_c(&self.id)
    }
}

#[derive(Clone, Debug)]
pub struct TokioShimDriver {
    config: TokioShimConfig,
}

impl TokioShimDriver {
    pub fn new(config: TokioShimConfig) -> Self {
        Self { config }
    }

    pub fn from_seed(seed: SimSeed) -> Self {
        Self::new(TokioShimConfig::new(seed))
    }

    pub fn config(&self) -> TokioShimConfig {
        self.config
    }
}

impl RuntimeDriver for TokioShimDriver {
    fn driver_name(&self) -> &str {
        "tokio_shim"
    }

    fn on_seed_start(&mut self, kernel: &mut SimKernel) -> Result<(), DriverError> {
        if kernel.config.allow_system_thread {
            return Err(DriverError::SystemThreadForbidden);
        }
        let budget = self.config.max_poll_budget.max(1);
        kernel.config.poll_budget_per_step = budget;
        kernel.executor.set_poll_budget(budget);
        kernel.executor.set_plane_drain_budgets(u32::MAX, u32::MAX);
        Ok(())
    }

    fn drive_tick(
        &mut self,
        kernel: &mut SimKernel,
        _tick: u64,
        horizon_ns: u64,
    ) -> Result<crate::driver::DriveOutcome, DriverError> {
        kernel.step_until_ns(horizon_ns)
    }
}
