use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    future::Future,
    io::{self, ErrorKind},
    pin::Pin,
    rc::Rc,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use crate::{
    buggify::BuggifyRegistry,
    clock::{Clock, TimeHandle},
    driver::{DriveOutcome, DriverError, NodeEvent},
    entropy::{RngTraceLog, RngTraceMode, SimRng, SimSeed},
    executor::{
        DrainStatus, KernelCtrlCmd, PanicOutcome, SimExecutor, SimHandle, bind_handle,
        unbind_handle,
    },
    fs::{EphemeralFsConfig, SimEphemeralFs},
    net::{
        EndpointId, MAX_DEFAULT_NODE_INDEX, NetConfig, SimNetwork, default_node_ip,
        try_default_node_ip,
    },
    node::{NodeId, NodeRegistry, NodeSpec, NodeState, SimSignal},
    plugin::{PluginRegistry, current_node_id, set_current_node},
    sched::SimScheduler,
    trace::{SimTraceSink, TraceLevel},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimTimeLimitExceeded {
    pub limit_ns: u64,
    pub observed_ns: u64,
}

impl fmt::Display for SimTimeLimitExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "simulation time limit exceeded: limit_ns={} observed_ns={}",
            self.limit_ns, self.observed_ns
        )
    }
}

impl std::error::Error for SimTimeLimitExceeded {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimConfig {
    pub nodes: usize,
    pub max_skew_ms: i64,
    pub time_limit_ns: Option<u64>,
    pub check_determinism: bool,
    pub poll_budget_per_step: u32,
    pub allow_system_thread: bool,
    pub trace_capacity: usize,
    pub net: NetConfig,
    pub fs: EphemeralFsConfig,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            nodes: 1,
            max_skew_ms: 1_000,
            time_limit_ns: None,
            check_determinism: false,
            poll_budget_per_step: 1_024,
            allow_system_thread: false,
            trace_capacity: crate::trace::DEFAULT_TRACE_CAPACITY,
            net: NetConfig::default(),
            fs: EphemeralFsConfig::default(),
        }
    }
}

pub struct SimKernel {
    pub seed: SimSeed,
    pub config: SimConfig,
    pub rng: SimRng,
    pub scheduler: SimScheduler,
    pub executor: SimExecutor,
    pub net: Arc<SimNetwork>,
    pub fs: Arc<SimEphemeralFs>,
    pub nodes: NodeRegistry,
    pub buggify: BuggifyRegistry,
    pub plugins: PluginRegistry,
    pub traces: SimTraceSink,
    node_rngs: BTreeMap<NodeId, SimRng>,
    rng_trace: Arc<Mutex<RngTraceLog>>,
    bridge: Rc<crate::executor::Bridge>,
    next_ip_index: usize,
}

impl SimKernel {
    pub fn with_seed_and_config(seed: SimSeed, config: SimConfig) -> Self {
        Self::with_seed_and_config_traced(seed, config, RngTraceMode::Disabled)
    }

    pub fn with_seed_and_config_traced(
        seed: SimSeed,
        config: SimConfig,
        trace_mode: RngTraceMode,
    ) -> Self {
        let tracing = !matches!(trace_mode, RngTraceMode::Disabled);
        let rng_trace = Arc::new(Mutex::new(RngTraceLog::from_mode(trace_mode)));
        let mut rng = SimRng::new(seed);
        if tracing {
            rng.attach_trace(Arc::clone(&rng_trace));
        }
        let mut scheduler = SimScheduler::new(config.max_skew_ms);
        let mut nodes = NodeRegistry::new();
        for idx in 0..config.nodes {
            let name = format!("n{idx}");
            scheduler.clock_mut().ensure(&name);
            nodes.register(NodeId(name), 1);
        }
        let fs = Arc::new(SimEphemeralFs::new(config.fs));
        let net = Arc::new(SimNetwork::with_config(
            scheduler.clock().base(),
            rng.fork(),
            config.net.clone(),
        ));
        let mut node_rngs = BTreeMap::new();
        for idx in 0..config.nodes {
            node_rngs.insert(NodeId(format!("n{idx}")), rng.fork());
        }
        for idx in 0..config.nodes {
            let id = NodeId(format!("n{idx}"));
            let ip = default_node_ip(idx);
            net.register_node(&id, ip, 1)
                .expect("initial node ip is free");
            fs.on_node_create(&id, 1);
        }
        let next_ip_index = config.nodes;
        let trace_capacity = config.trace_capacity;
        let executor = SimExecutor::new(config.poll_budget_per_step.max(1));
        let bridge = Rc::new(crate::executor::Bridge::new(
            seed,
            scheduler.clock().base(),
            config.allow_system_thread,
            executor.wake_tx(),
            executor.inbox(),
            Arc::clone(&net),
            Arc::clone(&fs),
        ));
        #[cfg(feature = "kimojio_shim")]
        let mut executor = executor;
        #[cfg(feature = "kimojio_shim")]
        executor.attach_bridge(Rc::clone(&bridge));
        bridge.sync_from(&nodes);
        Self {
            seed,
            config,
            rng,
            scheduler,
            executor,
            net,
            fs,
            nodes,
            buggify: BuggifyRegistry::default(),
            plugins: PluginRegistry::default(),
            traces: SimTraceSink::new(trace_capacity),
            node_rngs,
            rng_trace,
            bridge,
            next_ip_index,
        }
    }

    pub fn node_rng(&mut self, node: &NodeId) -> &mut SimRng {
        if !self.node_rngs.contains_key(node) {
            let forked = self.rng.fork();
            self.node_rngs.insert(node.clone(), forked);
        }
        self.node_rngs.get_mut(node).expect("node rng")
    }

    pub fn time_handle(&self) -> TimeHandle {
        TimeHandle::new(self.scheduler.clock().base())
    }

    pub fn rng_trace_snapshot(&self) -> RngTraceLog {
        self.rng_trace.lock().expect("rng trace").clone()
    }

    pub fn rng_trace_digest_hex(&self) -> String {
        self.rng_trace.lock().expect("rng trace").digest_hex()
    }

    pub fn handle(&self) -> SimHandle {
        SimHandle::new(Rc::clone(&self.bridge))
    }

    pub fn with_current<R>(&mut self, body: impl FnOnce() -> R) -> R {
        self.sync_flags();
        bind_handle(self.handle());
        let result = body();
        self.executor.flush_spawns(&self.nodes);
        self.apply_signals();
        unbind_handle();
        result
    }

    pub fn spawn_local<F>(&mut self, future: F) -> crate::executor::JoinHandle<F::Output>
    where
        F: std::future::Future + 'static,
        F::Output: 'static,
    {
        self.sync_flags();
        self.bridge.sync_from(&self.nodes);
        let handle = self.handle().spawn_local(future);
        self.executor.flush_spawns(&self.nodes);
        handle
    }

    pub fn spawn_on_shard<F>(
        &mut self,
        shard: crate::node::ShardId,
        future: F,
    ) -> Result<crate::executor::JoinHandle<F::Output>, crate::sched::ScheduleNodeError>
    where
        F: std::future::Future + 'static,
        F::Output: 'static,
    {
        self.sync_flags();
        self.bridge.sync_from(&self.nodes);
        let handle = self.handle().spawn_on_shard(shard, future)?;
        self.executor.flush_spawns(&self.nodes);
        Ok(handle)
    }

    #[cfg(feature = "kimojio_shim")]
    pub fn inject_ring_errno(&self, node: &NodeId, thread_index: u8, op_count: usize, errno: i32) {
        let generation = self.nodes.generation(node).unwrap_or(1);
        let shard = crate::node::ShardId {
            node: node.clone(),
            thread_index,
        };
        self.handle().ensure_shard(shard.clone(), generation, None);
        let _ = self.handle().with_shard_mut(&shard, generation, |state| {
            state.inject_fault(op_count, errno);
        });
    }

    pub fn spawn_on_node<F>(
        &mut self,
        node: NodeId,
        future: F,
    ) -> Result<crate::executor::JoinHandle<F::Output>, crate::sched::ScheduleNodeError>
    where
        F: std::future::Future + 'static,
        F::Output: 'static,
    {
        self.sync_flags();
        self.bridge.sync_from(&self.nodes);
        let handle = self.handle().spawn_on_node(node, future)?;
        self.executor.flush_spawns(&self.nodes);
        Ok(handle)
    }

    pub fn try_spawn_node(&mut self, mut spec: NodeSpec) -> io::Result<Option<NodeEvent>> {
        if self.nodes.info(&spec.id).is_some() {
            return Ok(None);
        }
        let ip = if let Some(ip) = spec.ip {
            if self.net.ip_owner(&ip).is_some() {
                return Err(io::Error::new(ErrorKind::AddrInUse, "ip already bound"));
            }
            ip
        } else {
            let ip = self.reserve_default_ip()?;
            spec.ip = Some(ip);
            ip
        };
        let id = spec.id.clone();
        self.scheduler.clock_mut().ensure(&id.0);
        self.bridge.publish(&id, NodeState::Running, 1);
        let created = self.with_init_scope(&id, |kernel| {
            let (_, created) = kernel.nodes.register_spec(spec);
            if created {
                kernel.plugins.on_node_create(&id, 1);
            }
            created
        });
        if !created {
            return Ok(None);
        }
        self.net.register_node(&id, ip, 1)?;
        self.fs.on_node_create(&id, 1);
        self.bridge.sync_from(&self.nodes);
        self.log_node(&id, 1, "node spawned");
        Ok(Some(NodeEvent::Spawned {
            node: id,
            generation: 1,
        }))
    }

    pub fn spawn_node(&mut self, spec: NodeSpec) -> Option<NodeEvent> {
        self.try_spawn_node(spec).expect("spawn node")
    }

    fn reserve_default_ip(&mut self) -> io::Result<std::net::IpAddr> {
        let mut index = self.next_ip_index;
        loop {
            let ip = try_default_node_ip(index)?;
            if self.net.ip_owner(&ip).is_none() {
                self.next_ip_index = index.saturating_add(1);
                return Ok(ip);
            }
            if index >= MAX_DEFAULT_NODE_INDEX {
                return Err(io::Error::new(
                    ErrorKind::AddrNotAvailable,
                    "node ip space exhausted",
                ));
            }
            index = index.saturating_add(1);
        }
    }

    pub fn kill_node(&mut self, id: &NodeId) -> Option<NodeEvent> {
        if !self.nodes.kill(id) {
            return None;
        }
        let next_generation = self.nodes.generation(id).unwrap_or(1);
        let killed_generation = next_generation.saturating_sub(1);
        self.scheduler.purge_node(id);
        self.executor.purge_node(id, killed_generation);
        self.wake_closed_signals(id);
        self.bridge.purge_node_timers(id);
        self.bridge.purge_node_shards(id);
        self.net.on_node_kill(id, next_generation);
        self.fs.on_node_kill(id);
        self.plugins.on_node_kill(id, killed_generation);
        self.bridge.sync_from(&self.nodes);
        self.log_node(id, killed_generation, "node killed");
        Some(NodeEvent::Killed {
            node: id.clone(),
            killed_generation,
            next_generation,
        })
    }

    pub fn restart_node(&mut self, id: &NodeId) -> Option<NodeEvent> {
        let known = self.nodes.info(id).is_some();
        self.scheduler.purge_node(id);
        self.executor.purge_all_for_node(id);
        self.wake_closed_signals(id);
        self.bridge.purge_node_timers(id);
        self.bridge.purge_node_shards(id);
        self.scheduler.activate_node(id);
        if !known {
            self.net.reset_node(&EndpointId(id.0.clone()));
            return None;
        }
        let next = self.nodes.generation(id).unwrap_or(0).saturating_add(1);
        self.net.on_node_restart(id, next);
        self.fs.on_node_restart(id, next);
        self.bridge.publish(id, NodeState::Running, next);
        let generation = self.with_init_scope(id, |kernel| {
            let generation = kernel.nodes.restart(id)?;
            kernel.plugins.on_node_restart(id, generation);
            Some(generation)
        })?;
        self.bridge.sync_from(&self.nodes);
        self.log_node(id, generation, "node restarted");
        Some(NodeEvent::Restarted {
            node: id.clone(),
            generation,
        })
    }

    pub fn pause_node(&mut self, id: &NodeId) -> Option<NodeEvent> {
        if !self.nodes.pause(id) {
            return None;
        }
        self.scheduler.pause_node(id);
        self.executor.flush_spawns(&self.nodes);
        self.executor.pause_node(id);
        self.bridge.pause_node_timers(id);
        let generation = self.nodes.generation(id).unwrap_or(1);
        self.bridge.sync_from(&self.nodes);
        self.log_node(id, generation, "node paused");
        Some(NodeEvent::Paused {
            node: id.clone(),
            generation,
        })
    }

    pub fn resume_node(&mut self, id: &NodeId) -> Option<NodeEvent> {
        if !self.nodes.resume(id) {
            return None;
        }
        self.scheduler.resume_node(id);
        self.executor.resume_node(id);
        let now = self.scheduler.clock().base().mono_now().0;
        self.bridge.resume_node_timers(id, now);
        self.deliver_due_sleeps();
        let generation = self.nodes.generation(id).unwrap_or(1);
        self.bridge.sync_from(&self.nodes);
        self.log_node(id, generation, "node resumed");
        Some(NodeEvent::Resumed {
            node: id.clone(),
            generation,
        })
    }

    pub fn signal_node(&mut self, id: &NodeId, signal: SimSignal) -> Option<NodeEvent> {
        if !self.nodes.send_signal(id, signal) {
            return None;
        }
        let generation = self.nodes.generation(id).unwrap_or(1);
        self.bridge.sync_from(&self.nodes);
        Some(NodeEvent::Signaled {
            node: id.clone(),
            generation,
            signal,
        })
    }

    pub fn exit_node(&mut self, id: &NodeId) -> Option<NodeEvent> {
        let generation = self.nodes.mark_exited(id)?;
        self.scheduler.purge_node(id);
        self.executor.purge_node(id, generation);
        self.wake_closed_signals(id);
        self.bridge.purge_node_timers(id);
        self.bridge.purge_node_shards(id);
        self.net.on_node_exit(id, generation);
        self.fs.on_node_exit(id, generation);
        self.bridge.sync_from(&self.nodes);
        self.log_node(id, generation, "node exited");
        Some(NodeEvent::Exited {
            node: id.clone(),
            generation,
        })
    }

    pub fn step_until_ns(&mut self, horizon_ns: u64) -> Result<DriveOutcome, DriverError> {
        if self.config.allow_system_thread {
            return Err(DriverError::SystemThreadForbidden);
        }
        self.sync_flags();
        bind_handle(self.handle());
        let outcome = self.step_bound(horizon_ns);
        unbind_handle();
        outcome
    }

    fn step_bound(&mut self, horizon_ns: u64) -> Result<DriveOutcome, DriverError> {
        let status = self.drain_for_panic()?;
        if let DrainStatus::Yielded { remaining_ready } = status {
            return Ok(DriveOutcome::Yielded { remaining_ready });
        }
        while let Some(next) = self.next_wakeup_ns().filter(|next| *next <= horizon_ns) {
            self.enforce_limit(next)?;
            let now = self.scheduler.clock().base().mono_now().0;
            if next > now {
                self.scheduler.clock_mut().tick_all(next - now);
            }
            self.net.deliver_due();
            if let Some((due, node)) = self.scheduler.peek_next()
                && due <= self.scheduler.clock().base().mono_now().0
            {
                set_current_node(node);
                self.scheduler.step_next();
                set_current_node(None);
            }
            let status = self.drain_for_panic()?;
            if let DrainStatus::Yielded { remaining_ready } = status {
                return Ok(DriveOutcome::Yielded { remaining_ready });
            }
        }
        self.enforce_limit(horizon_ns)?;
        let now = self.scheduler.clock().base().mono_now().0;
        if horizon_ns > now {
            self.scheduler.clock_mut().tick_all(horizon_ns - now);
        }
        self.net.deliver_due();
        let last = self.drain_for_panic()?;
        if self.all_exited() {
            return Ok(DriveOutcome::AllNodesExited);
        }
        match last {
            DrainStatus::Yielded { remaining_ready } => {
                Ok(DriveOutcome::Yielded { remaining_ready })
            }
            DrainStatus::Quiescent => Ok(DriveOutcome::Quiescent),
            DrainStatus::Panicked(_) => unreachable!("panic is returned as DriverError"),
        }
    }

    pub fn next_wakeup_ns(&self) -> Option<u64> {
        let sched_due = self.scheduler.peek_next().map(|(due, _)| due);
        let net_due = self.net.next_wakeup_ns();
        let sleep_due = self.bridge.next_sleep_due_ns();
        [sched_due, net_due, sleep_due].into_iter().flatten().min()
    }

    pub fn try_block_on<F>(&mut self, future: F) -> Result<F::Output, DriverError>
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        if self.config.allow_system_thread {
            return Err(DriverError::SystemThreadForbidden);
        }
        self.sync_flags();
        bind_handle(self.handle());
        let spawned = self.spawn_block_target(future);
        let result = match spawned {
            Ok(mut join) => self.drive_join(&mut join),
            Err(err) => Err(err),
        };
        unbind_handle();
        result
    }

    fn spawn_block_target<F>(
        &mut self,
        future: F,
    ) -> Result<crate::executor::JoinHandle<F::Output>, DriverError>
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        let ids = self.nodes.node_ids();
        let node = ids
            .iter()
            .find(|id| self.nodes.is_running(id))
            .cloned()
            .or_else(|| {
                ids.into_iter()
                    .find(|id| matches!(self.nodes.state(id), Some(NodeState::Paused)))
            });
        match node {
            Some(node) => self
                .spawn_on_node(node, future)
                .map_err(|err| DriverError::Custom(err.to_string())),
            None => Ok(self.spawn_local(future)),
        }
    }

    fn drive_join<T>(
        &mut self,
        join: &mut crate::executor::JoinHandle<T>,
    ) -> Result<T, DriverError> {
        let waker = Waker::noop();
        loop {
            let status = self.drain_for_panic()?;
            let mut cx = Context::from_waker(waker);
            match Pin::new(&mut *join).poll(&mut cx) {
                Poll::Ready(Ok(value)) => return Ok(value),
                Poll::Ready(Err(err)) => return Err(DriverError::Custom(err.to_string())),
                Poll::Pending => {
                    if matches!(status, DrainStatus::Yielded { .. }) {
                        continue;
                    }
                    let Some(due) = self.next_wakeup_ns() else {
                        return Err(DriverError::Custom(
                            "block_on deadlocked: future pending with zero remaining wakeups"
                                .to_string(),
                        ));
                    };
                    self.step_bound(due)?;
                }
            }
        }
    }

    fn drain_for_panic(&mut self) -> Result<DrainStatus, DriverError> {
        loop {
            self.apply_signals();
            self.flush_ctrl()?;
            self.deliver_due_sleeps();
            self.deliver_signal_waiters();
            self.executor.flush_spawns(&self.nodes);
            let status = self.executor.drain_ready(&self.nodes);
            self.apply_signals();
            self.flush_ctrl()?;
            self.deliver_due_sleeps();
            self.deliver_signal_waiters();
            self.net.deliver_due();
            match status {
                DrainStatus::Panicked(panic) => {
                    if self.should_restart(&panic) {
                        if let Some(node) = panic.node.clone() {
                            self.restart_node(&node);
                        }
                        continue;
                    }
                    return Err(DriverError::TaskPanicked {
                        task_id: panic.task_id,
                        node: panic.node,
                        message: panic.message,
                    });
                }
                DrainStatus::Yielded { .. } => return Ok(status),
                DrainStatus::Quiescent => {
                    if self.executor.wake_pending() {
                        continue;
                    }
                    return Ok(status);
                }
            }
        }
    }

    fn should_restart(&self, panic: &PanicOutcome) -> bool {
        let Some(node) = &panic.node else {
            return false;
        };
        let Some(info) = self.nodes.info(node) else {
            return false;
        };
        info.generation == panic.generation && info.restart_policy.matches(&panic.message)
    }

    fn enforce_limit(&mut self, target_ns: u64) -> Result<(), DriverError> {
        let Some(limit_ns) = self.config.time_limit_ns else {
            return Ok(());
        };
        if target_ns <= limit_ns {
            return Ok(());
        }
        let now = self.scheduler.clock().base().mono_now().0;
        let dest = limit_ns.max(now);
        if dest > now {
            self.scheduler.clock_mut().tick_all(dest - now);
        }
        Err(DriverError::TimeLimitExceeded(SimTimeLimitExceeded {
            limit_ns,
            observed_ns: target_ns,
        }))
    }

    fn all_exited(&self) -> bool {
        let ids = self.nodes.node_ids();
        !ids.is_empty() && ids.iter().all(|id| self.nodes.is_exit(id))
    }

    fn with_init_scope<R>(&mut self, node: &NodeId, body: impl FnOnce(&mut Self) -> R) -> R {
        self.sync_flags();
        bind_handle(self.handle());
        let prev = current_node_id();
        set_current_node(Some(node.clone()));
        let result = body(self);
        self.executor.flush_spawns(&self.nodes);
        self.apply_signals();
        set_current_node(prev);
        unbind_handle();
        result
    }

    fn apply_signals(&mut self) {
        for (node, signal) in self.bridge.take_signals() {
            self.nodes.send_signal(&node, signal);
        }
    }

    fn deliver_due_sleeps(&mut self) {
        let now = self.scheduler.clock().base().mono_now().0;
        for waker in self.bridge.deliver_due_sleeps(now) {
            waker.wake();
        }
    }

    fn deliver_signal_waiters(&mut self) {
        let waiting = self.bridge.waiting_signals();
        let mut fired = Vec::new();
        let mut closed = Vec::new();
        let mut consume: BTreeSet<(NodeId, SimSignal)> = BTreeSet::new();
        for waiter in waiting {
            let generation = self.nodes.generation(&waiter.node);
            let state = self.nodes.state(&waiter.node);
            let alive = generation == Some(waiter.generation)
                && matches!(state, Some(NodeState::Running | NodeState::Paused));
            if !alive {
                closed.push(waiter.id);
                continue;
            }
            if self.nodes.contains_signal(&waiter.node, waiter.kind) {
                consume.insert((waiter.node, waiter.kind));
                fired.push(waiter.id);
            }
        }
        for (node, kind) in consume {
            let _ = self.nodes.poll_signal(&node, kind);
        }
        for waker in self.bridge.complete_signals(&fired, &closed) {
            waker.wake();
        }
    }

    fn wake_closed_signals(&mut self, node: &NodeId) {
        for waker in self.bridge.close_node_signals(node) {
            waker.wake();
        }
    }

    fn flush_ctrl(&mut self) -> Result<(), DriverError> {
        let mut advance_wakers = Vec::new();
        loop {
            let cmds = self.bridge.take_ctrl();
            if cmds.is_empty() {
                break;
            }
            for cmd in cmds {
                match cmd {
                    KernelCtrlCmd::Kill(id) => {
                        let _ = self.kill_node(&id);
                    }
                    KernelCtrlCmd::Restart(id) => {
                        let _ = self.restart_node(&id);
                    }
                    KernelCtrlCmd::Pause(id) => {
                        let _ = self.pause_node(&id);
                    }
                    KernelCtrlCmd::Resume(id) => {
                        let _ = self.resume_node(&id);
                    }
                    KernelCtrlCmd::SpawnNode(spec) => {
                        let _ = self.try_spawn_node(spec);
                    }
                    KernelCtrlCmd::AdvanceClock { delta_ns, epoch } => {
                        let now = self.scheduler.clock().base().mono_now().0;
                        let target = now.saturating_add(delta_ns);
                        self.enforce_limit(target)?;
                        if delta_ns > 0 {
                            self.scheduler.clock_mut().tick_all(delta_ns);
                        }
                        let now = self.scheduler.clock().base().mono_now().0;
                        let wakers = self.bridge.deliver_due_sleeps(now);
                        let fired = wakers.len();
                        for waker in wakers {
                            waker.wake();
                        }
                        self.bridge.note_advance_fired(epoch, fired);
                        if let Some(waker) = self.bridge.ack_advance(epoch) {
                            advance_wakers.push(waker);
                        }
                    }
                }
            }
        }
        for waker in advance_wakers {
            waker.wake();
        }
        Ok(())
    }

    fn sync_flags(&self) {
        self.bridge
            .set_allow_system_thread(self.config.allow_system_thread);
    }

    fn log_node(&mut self, node: &NodeId, generation: u64, message: &str) {
        let at = self.scheduler.clock().base().mono_now();
        self.traces.emit(
            at,
            Some(node.clone()),
            generation,
            TraceLevel::Info,
            "xqua_rs::kernel",
            message,
        );
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        pin::Pin,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
        task::{Context, Poll, Waker},
    };

    use super::*;
    use crate::{
        RuntimeDriver,
        clock::MonoNanos,
        driver::{DriverError, StdRuntimeDriver},
        executor::{JoinError, JoinHandle, spawn_blocking, yield_now},
        node::{NodeBuilder, NodeState, SimSignal},
        plugin::SimPlugin,
    };

    fn kernel_with(nodes: usize) -> SimKernel {
        SimKernel::with_seed_and_config(
            SimSeed(1),
            SimConfig {
                nodes,
                ..SimConfig::default()
            },
        )
    }

    fn block_on<T>(mut handle: JoinHandle<T>) -> Result<T, JoinError> {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        match Pin::new(&mut handle).poll(&mut cx) {
            Poll::Ready(result) => result,
            Poll::Pending => panic!("join still pending"),
        }
    }

    struct Gate {
        polls: Arc<AtomicU64>,
        waker: Arc<Mutex<Option<Waker>>>,
        release: Arc<AtomicBool>,
    }

    impl Future for Gate {
        type Output = ();

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            let this = self.as_ref().get_ref();
            this.polls.fetch_add(1, Ordering::SeqCst);
            *this.waker.lock().expect("waker") = Some(cx.waker().clone());
            if this.release.load(Ordering::SeqCst) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }
    }

    struct CountPending {
        polls: Arc<AtomicU64>,
    }

    impl Future for CountPending {
        type Output = ();

        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
            self.as_ref().get_ref().polls.fetch_add(1, Ordering::SeqCst);
            Poll::Pending
        }
    }

    #[derive(Debug)]
    struct NamePlugin {
        hits: Arc<AtomicU64>,
    }

    impl SimPlugin for NamePlugin {
        fn name(&self) -> &'static str {
            "name"
        }

        fn on_node_create(&mut self, _node: &NodeId, _generation: u64) {
            self.hits.fetch_add(1, Ordering::SeqCst);
        }

        fn as_any(&self) -> &dyn std::any::Any {
            self
        }

        fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
            self
        }
    }

    #[test]
    fn kill_and_restart_fence_stale_wakers_and_duplicate_spawn_is_idempotent() {
        let mut kernel = kernel_with(1);
        let hits = Arc::new(AtomicU64::new(0));
        kernel.plugins.register(NamePlugin {
            hits: Arc::clone(&hits),
        });
        let n0 = NodeId("n0".into());
        let polls = Arc::new(AtomicU64::new(0));
        let slot = Arc::new(Mutex::new(None));
        let release = Arc::new(AtomicBool::new(false));
        let join = kernel
            .spawn_on_node(
                n0.clone(),
                Gate {
                    polls: Arc::clone(&polls),
                    waker: Arc::clone(&slot),
                    release: Arc::clone(&release),
                },
            )
            .unwrap();
        assert!(matches!(
            kernel.step_until_ns(0).unwrap(),
            DriveOutcome::Quiescent
        ));
        assert_eq!(polls.load(Ordering::SeqCst), 1);
        let killed = kernel.kill_node(&n0).unwrap();
        assert!(matches!(
            killed,
            NodeEvent::Killed {
                killed_generation: 1,
                next_generation: 2,
                ..
            }
        ));
        match block_on(join) {
            Err(JoinError::NodeKilled { generation, .. }) => assert_eq!(generation, 1),
            other => panic!("unexpected join {other:?}"),
        }
        let stale = slot.lock().expect("waker").clone().expect("waker");
        stale.wake_by_ref();
        kernel.step_until_ns(0).unwrap();
        assert_eq!(polls.load(Ordering::SeqCst), 1);
        let restarted = kernel.restart_node(&n0).unwrap();
        assert!(matches!(
            restarted,
            NodeEvent::Restarted { generation: 3, .. }
        ));
        assert_eq!(kernel.nodes.generation(&n0), Some(3));
        stale.wake_by_ref();
        kernel.step_until_ns(0).unwrap();
        assert_eq!(polls.load(Ordering::SeqCst), 1);

        let spec = NodeBuilder::new("n0")
            .init({
                let hits = Arc::clone(&hits);
                move |_, _| {
                    hits.fetch_add(10, Ordering::SeqCst);
                }
            })
            .build_spec();
        assert!(kernel.spawn_node(spec).is_none());
        assert_eq!(kernel.nodes.generation(&n0), Some(3));
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn paused_wakes_wait_for_resume_and_kill_purges_them() {
        let mut kernel = kernel_with(1);
        let n0 = NodeId("n0".into());
        let polls = Arc::new(AtomicU64::new(0));
        let slot = Arc::new(Mutex::new(None));
        let release = Arc::new(AtomicBool::new(false));
        let join = kernel
            .spawn_on_node(
                n0.clone(),
                Gate {
                    polls: Arc::clone(&polls),
                    waker: Arc::clone(&slot),
                    release: Arc::clone(&release),
                },
            )
            .unwrap();
        kernel.step_until_ns(0).unwrap();
        assert_eq!(polls.load(Ordering::SeqCst), 1);
        assert!(kernel.pause_node(&n0).is_some());
        let waker = slot.lock().expect("waker").clone().expect("waker");
        waker.wake_by_ref();
        waker.wake_by_ref();
        waker.wake_by_ref();
        kernel.step_until_ns(1_000).unwrap();
        assert_eq!(polls.load(Ordering::SeqCst), 1);
        release.store(true, Ordering::SeqCst);
        assert!(kernel.resume_node(&n0).is_some());
        assert_eq!(kernel.nodes.generation(&n0), Some(1));
        kernel.step_until_ns(2_000).unwrap();
        assert_eq!(polls.load(Ordering::SeqCst), 2);
        assert!(block_on(join).is_ok());

        let polls = Arc::new(AtomicU64::new(0));
        let slot = Arc::new(Mutex::new(None));
        let join = kernel
            .spawn_on_node(
                n0.clone(),
                Gate {
                    polls: Arc::clone(&polls),
                    waker: Arc::clone(&slot),
                    release: Arc::new(AtomicBool::new(false)),
                },
            )
            .unwrap();
        kernel.step_until_ns(2_000).unwrap();
        assert_eq!(polls.load(Ordering::SeqCst), 1);
        assert!(kernel.pause_node(&n0).is_some());
        slot.lock().expect("waker").clone().expect("waker").wake();
        assert!(kernel.kill_node(&n0).is_some());
        match block_on(join) {
            Err(JoinError::NodeKilled { generation, .. }) => assert_eq!(generation, 1),
            other => panic!("unexpected join {other:?}"),
        }
        assert!(kernel.restart_node(&n0).is_some());
        assert!(kernel.resume_node(&n0).is_none());
        kernel.step_until_ns(3_000).unwrap();
        assert_eq!(polls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn matching_panic_restarts_and_reruns_init_fatal_does_not() {
        let recovered = Arc::new(AtomicU64::new(0));
        let hits = Arc::new(AtomicU64::new(0));
        let mut kernel = kernel_with(0);
        let spec = NodeBuilder::new("n0")
            .restart_on_panic_matching("transient")
            .init({
                let recovered = Arc::clone(&recovered);
                let hits = Arc::clone(&hits);
                move |_id, generation| {
                    hits.fetch_add(1, Ordering::SeqCst);
                    if generation >= 2 {
                        let recovered = Arc::clone(&recovered);
                        SimHandle::current().spawn_local(async move {
                            recovered.fetch_add(1, Ordering::SeqCst);
                        });
                    }
                }
            })
            .build_spec();
        assert!(kernel.spawn_node(spec).is_some());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        let n0 = NodeId("n0".into());
        let sibling_polls = Arc::new(AtomicU64::new(0));
        let sibling = kernel
            .spawn_on_node(
                n0.clone(),
                CountPending {
                    polls: Arc::clone(&sibling_polls),
                },
            )
            .unwrap();
        kernel
            .spawn_on_node(n0.clone(), async { panic!("transient: disk busy") })
            .unwrap();
        kernel.step_until_ns(0).unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(recovered.load(Ordering::SeqCst), 1);
        assert_eq!(kernel.nodes.generation(&n0), Some(2));
        assert_eq!(kernel.nodes.state(&n0), Some(NodeState::Running));
        assert!(matches!(
            block_on(sibling),
            Err(JoinError::NodeKilled { .. })
        ));
        assert_eq!(sibling_polls.load(Ordering::SeqCst), 1);

        let mut kernel = kernel_with(0);
        let spec = NodeBuilder::new("n0")
            .restart_on_panic_matching("transient")
            .build_spec();
        kernel.spawn_node(spec).unwrap();
        let n0 = NodeId("n0".into());
        kernel
            .spawn_on_node(n0.clone(), async { panic!("fatal: corrupt") })
            .unwrap();
        let err = kernel.step_until_ns(0).unwrap_err();
        match err {
            DriverError::TaskPanicked { message, node, .. } => {
                assert_eq!(message, "fatal: corrupt");
                assert_eq!(node.unwrap(), n0);
            }
            other => panic!("unexpected {other}"),
        }
        assert_eq!(kernel.nodes.generation(&n0), Some(1));
    }

    #[test]
    fn yield_budget_system_threads_and_time_limit() {
        let mut kernel = kernel_with(1);
        kernel.spawn_local(async {
            loop {
                yield_now().await;
            }
        });
        assert!(matches!(
            kernel.step_until_ns(0).unwrap(),
            DriveOutcome::Yielded {
                remaining_ready: 1..
            }
        ));

        let mut blocked = kernel_with(1);
        blocked.config.allow_system_thread = true;
        assert!(matches!(
            blocked.step_until_ns(1).unwrap_err(),
            DriverError::SystemThreadForbidden
        ));
        let mut driver = StdRuntimeDriver;
        assert!(matches!(
            driver.on_seed_start(&mut blocked).unwrap_err(),
            DriverError::SystemThreadForbidden
        ));
        let err = blocked.with_current(|| spawn_blocking(|| 1));
        assert!(matches!(err, Err(DriverError::SystemThreadForbidden)));

        let mut kernel = kernel_with(1);
        let join = kernel.spawn_local(async { spawn_blocking(|| 21 + 21).unwrap().await.unwrap() });
        assert!(matches!(
            kernel.step_until_ns(0).unwrap(),
            DriveOutcome::Quiescent
        ));
        assert_eq!(block_on(join).unwrap(), 42);

        let mut limited = SimKernel::with_seed_and_config(
            SimSeed(1),
            SimConfig {
                time_limit_ns: Some(50),
                ..SimConfig::default()
            },
        );
        match limited.step_until_ns(1_000).unwrap_err() {
            DriverError::TimeLimitExceeded(exceeded) => {
                assert_eq!(exceeded.limit_ns, 50);
                assert_eq!(exceeded.observed_ns, 1_000);
            }
            other => panic!("unexpected {other}"),
        }
        assert_eq!(limited.time_handle().now(), MonoNanos(50));
    }

    #[test]
    fn signals_plugins_and_all_nodes_exited() {
        let mut kernel = kernel_with(1);
        let n0 = NodeId("n0".into());
        assert!(kernel.signal_node(&n0, SimSignal::CtrlC).is_some());
        assert!(kernel.nodes.poll_ctrl_c(&n0));
        assert!(!kernel.nodes.poll_signal(&n0, SimSignal::CtrlC));
        assert!(kernel.nodes.send_ctrl_c(&n0));
        assert!(
            kernel
                .nodes
                .info(&n0)
                .unwrap()
                .pending_signals
                .contains(&SimSignal::CtrlC)
        );
        assert!(kernel.nodes.poll_ctrl_c(&n0));
        assert!(kernel.signal_node(&n0, SimSignal::SigUsr2).is_some());
        assert!(kernel.nodes.poll_signal(&n0, SimSignal::SigUsr2));
        assert!(kernel.exit_node(&n0).is_some());
        assert_eq!(
            kernel.step_until_ns(10).unwrap(),
            DriveOutcome::AllNodesExited
        );
        assert!(
            kernel
                .traces
                .events()
                .iter()
                .any(|event| event.message == "node exited")
        );
    }
}
