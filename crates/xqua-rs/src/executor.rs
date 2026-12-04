use std::{
    any::Any,
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt,
    future::Future,
    pin::Pin,
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use crate::{
    clock::{Clock, MonoNanos, SimClock},
    driver::DriverError,
    entropy::SimSeed,
    fs::SimEphemeralFs,
    net::SimNetwork,
    node::{NodeId, NodeRegistry, NodeSpec, NodeState, ShardId, SimSignal},
    plugin::{current_node_id, current_shard_id, set_current_node, set_current_shard},
    sched::{ScheduleNodeError, TaskId},
};

const MAX_COHORTS_PER_TICK: u64 = 1_024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinError {
    Cancelled {
        task_id: TaskId,
    },
    NodeKilled {
        task_id: TaskId,
        node: NodeId,
        generation: u64,
    },
    Panicked {
        task_id: TaskId,
        message: String,
    },
}

impl fmt::Display for JoinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled { task_id } => write!(f, "task {} cancelled", task_id.0),
            Self::NodeKilled {
                task_id,
                node,
                generation,
            } => write!(
                f,
                "task {} killed with node {} generation {generation}",
                task_id.0, node.0
            ),
            Self::Panicked { task_id, message } => {
                write!(f, "task {} panicked: {message}", task_id.0)
            }
        }
    }
}

impl std::error::Error for JoinError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TryCurrentError;

impl fmt::Display for TryCurrentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("no active xqua-rs simulation runtime context")
    }
}

impl std::error::Error for TryCurrentError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskMeta {
    pub id: TaskId,
    pub node: Option<NodeId>,
    pub generation: u64,
    pub shard: Option<u8>,
    pub activity_id: u128,
    pub tenant_id: u128,
}

#[derive(Clone, Debug)]
pub struct AbortHandle {
    task_id: TaskId,
    cancelled: Arc<AtomicBool>,
    finished: Arc<AtomicBool>,
    wake_tx: Arc<Mutex<VecDeque<WakeNotice>>>,
    node: Option<NodeId>,
    generation: u64,
    shard: Option<u8>,
    activity_id: u128,
    tenant_id: u128,
}

impl AbortHandle {
    pub fn abort(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.wake_tx.lock().expect("wake").push_back(WakeNotice {
            task_id: self.task_id,
            node: self.node.clone(),
            generation: self.generation,
        });
    }

    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::SeqCst)
    }

    pub fn id(&self) -> TaskId {
        self.task_id
    }
}

pub struct JoinHandle<T> {
    slot: Arc<JoinSlot<T>>,
    abort: AbortHandle,
}

impl<T> JoinHandle<T> {
    pub fn abort(&self) {
        self.abort.abort();
    }

    pub fn abort_handle(&self) -> AbortHandle {
        self.abort.clone()
    }

    pub fn is_finished(&self) -> bool {
        self.abort.is_finished()
    }

    pub fn id(&self) -> TaskId {
        self.abort.id()
    }

    pub fn meta(&self) -> TaskMeta {
        TaskMeta {
            id: self.abort.task_id,
            node: self.abort.node.clone(),
            generation: self.abort.generation,
            shard: self.abort.shard,
            activity_id: self.abort.activity_id,
            tenant_id: self.abort.tenant_id,
        }
    }
}

impl<T> Future for JoinHandle<T> {
    type Output = Result<T, JoinError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut().slot.poll_join(cx.waker())
    }
}

#[derive(Clone, Copy)]
pub(crate) struct NodeSnap {
    pub state: NodeState,
    pub generation: u64,
}

#[derive(Debug)]
pub(crate) struct WakeNotice {
    task_id: TaskId,
    node: Option<NodeId>,
    generation: u64,
}

pub(crate) struct SpawnCmd {
    task_id: TaskId,
    node: Option<NodeId>,
    generation: u64,
    shard: Option<u8>,
    activity_id: u128,
    tenant_id: u128,
    future: Pin<Box<dyn Future<Output = ()> + 'static>>,
    cancelled: Arc<AtomicBool>,
    control: Arc<dyn JoinControl>,
}

pub enum KernelCtrlCmd {
    Kill(NodeId),
    Restart(NodeId),
    Pause(NodeId),
    Resume(NodeId),
    SpawnNode(NodeSpec),
    AdvanceClock { delta_ns: u64, epoch: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "tokio_shim"), allow(dead_code))]
pub(crate) enum SignalPoll {
    Pending,
    Fired,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "tokio_shim"), allow(dead_code))]
pub(crate) enum SleepPoll {
    Pending,
    Fired,
    Gone,
}

pub(crate) struct SignalInterest {
    pub id: u64,
    pub node: NodeId,
    pub generation: u64,
    pub kind: SimSignal,
}

struct SleepEntry {
    timer_id: u64,
    node: Option<NodeId>,
    #[allow(dead_code)]
    generation: u64,
    original_due_ns: u64,
    waker: Waker,
}

#[derive(Clone)]
#[cfg_attr(not(feature = "tokio_shim"), allow(dead_code))]
enum TimerLoc {
    Active { due_ns: u64 },
    Paused { node: NodeId, original_due_ns: u64 },
    Fired,
}

struct SleepTable {
    active: BTreeMap<(u64, u64), SleepEntry>,
    by_id: BTreeMap<u64, TimerLoc>,
    paused: BTreeMap<NodeId, BTreeMap<(u64, u64), SleepEntry>>,
}

impl SleepTable {
    fn new() -> Self {
        Self {
            active: BTreeMap::new(),
            by_id: BTreeMap::new(),
            paused: BTreeMap::new(),
        }
    }
}

struct AdvanceSlot {
    acked: bool,
    waker: Option<Waker>,
    #[cfg_attr(not(feature = "kimojio_shim"), allow(dead_code))]
    fired: usize,
}

struct SignalWaiter {
    node: NodeId,
    generation: u64,
    kind: SimSignal,
    waker: Waker,
    state: SignalPoll,
}

pub(crate) struct Bridge {
    seed: SimSeed,
    clock: Arc<SimClock>,
    allow_system_thread: AtomicBool,
    snaps: Mutex<BTreeMap<NodeId, NodeSnap>>,
    wake_tx: Arc<Mutex<VecDeque<WakeNotice>>>,
    inbox: Rc<Mutex<VecDeque<SpawnCmd>>>,
    signals: Mutex<Vec<(NodeId, SimSignal)>>,
    next_task: AtomicU64,
    #[cfg_attr(not(feature = "tokio_shim"), allow(dead_code))]
    net: Arc<SimNetwork>,
    #[cfg_attr(not(feature = "tokio_shim"), allow(dead_code))]
    fs: Arc<SimEphemeralFs>,
    sleeps: Mutex<SleepTable>,
    next_timer: AtomicU64,
    ctrl: Mutex<VecDeque<KernelCtrlCmd>>,
    advances: Mutex<BTreeMap<u64, AdvanceSlot>>,
    #[cfg_attr(not(feature = "tokio_shim"), allow(dead_code))]
    next_advance: AtomicU64,
    signal_waiters: Mutex<BTreeMap<u64, SignalWaiter>>,
    #[cfg_attr(not(feature = "tokio_shim"), allow(dead_code))]
    next_signal: AtomicU64,
    #[cfg(feature = "kimojio_shim")]
    shards: Mutex<crate::shard_state::ShardTable>,
}

#[cfg_attr(not(feature = "tokio_shim"), allow(dead_code))]
impl Bridge {
    pub(crate) fn new(
        seed: SimSeed,
        clock: Arc<SimClock>,
        allow_system_thread: bool,
        wake_tx: Arc<Mutex<VecDeque<WakeNotice>>>,
        inbox: Rc<Mutex<VecDeque<SpawnCmd>>>,
        net: Arc<SimNetwork>,
        fs: Arc<SimEphemeralFs>,
    ) -> Self {
        Self {
            seed,
            clock,
            allow_system_thread: AtomicBool::new(allow_system_thread),
            snaps: Mutex::new(BTreeMap::new()),
            wake_tx,
            inbox,
            signals: Mutex::new(Vec::new()),
            next_task: AtomicU64::new(0),
            net,
            fs,
            sleeps: Mutex::new(SleepTable::new()),
            next_timer: AtomicU64::new(1),
            ctrl: Mutex::new(VecDeque::new()),
            advances: Mutex::new(BTreeMap::new()),
            next_advance: AtomicU64::new(1),
            signal_waiters: Mutex::new(BTreeMap::new()),
            next_signal: AtomicU64::new(1),
            #[cfg(feature = "kimojio_shim")]
            shards: Mutex::new(crate::shard_state::ShardTable::new()),
        }
    }

    pub(crate) fn set_allow_system_thread(&self, allow: bool) {
        self.allow_system_thread.store(allow, Ordering::SeqCst);
    }

    pub(crate) fn allow_system_thread(&self) -> bool {
        self.allow_system_thread.load(Ordering::SeqCst)
    }

    pub(crate) fn publish(&self, id: &NodeId, state: NodeState, generation: u64) {
        self.snaps
            .lock()
            .expect("snaps")
            .insert(id.clone(), NodeSnap { state, generation });
    }

    pub(crate) fn sync_from(&self, nodes: &NodeRegistry) {
        let mut snaps = BTreeMap::new();
        for id in nodes.node_ids() {
            if let Some(info) = nodes.info(&id) {
                snaps.insert(
                    id,
                    NodeSnap {
                        state: info.state,
                        generation: info.generation,
                    },
                );
            }
        }
        *self.snaps.lock().expect("snaps") = snaps;
    }

    pub(crate) fn take_signals(&self) -> Vec<(NodeId, SimSignal)> {
        std::mem::take(&mut *self.signals.lock().expect("signals"))
    }

    pub(crate) fn net(&self) -> Arc<SimNetwork> {
        Arc::clone(&self.net)
    }

    pub(crate) fn fs(&self) -> Arc<SimEphemeralFs> {
        Arc::clone(&self.fs)
    }

    pub(crate) fn node_state(&self, node: &NodeId) -> Option<NodeState> {
        self.snaps
            .lock()
            .expect("snaps")
            .get(node)
            .map(|snap| snap.state)
    }

    pub(crate) fn node_generation(&self, node: &NodeId) -> Option<u64> {
        self.snaps
            .lock()
            .expect("snaps")
            .get(node)
            .map(|snap| snap.generation)
    }

    #[allow(dead_code)]
    pub(crate) fn arm_sleep(&self, delay_ns: u64, waker: Waker) -> Option<u64> {
        let now = self.clock.mono_now().0;
        self.arm_sleep_until(now.saturating_add(delay_ns), waker)
    }

    pub(crate) fn arm_sleep_until(&self, due_ns: u64, waker: Waker) -> Option<u64> {
        let node = current_node_id();
        let task_gen = current_task_generation();
        let (generation, paused) = if let Some(node) = &node {
            let snap = self.snaps.lock().expect("snaps").get(node).copied()?;
            if let Some(task_gen) = task_gen
                && snap.generation != task_gen
            {
                return None;
            }
            match snap.state {
                NodeState::Killed | NodeState::Exited => return None,
                NodeState::Paused => (snap.generation, true),
                NodeState::Running => (snap.generation, false),
            }
        } else {
            (0, false)
        };
        let id = self.next_timer.fetch_add(1, Ordering::Relaxed);
        let entry = SleepEntry {
            timer_id: id,
            node: node.clone(),
            generation,
            original_due_ns: due_ns,
            waker,
        };
        let mut table = self.sleeps.lock().expect("sleeps");
        if paused {
            let node = node.expect("paused sleep has a node");
            table.by_id.insert(
                id,
                TimerLoc::Paused {
                    node: node.clone(),
                    original_due_ns: due_ns,
                },
            );
            table
                .paused
                .entry(node)
                .or_default()
                .insert((due_ns, id), entry);
        } else {
            table.by_id.insert(id, TimerLoc::Active { due_ns });
            table.active.insert((due_ns, id), entry);
        }
        Some(id)
    }

    pub(crate) fn cancel_sleep(&self, id: u64) {
        let mut table = self.sleeps.lock().expect("sleeps");
        let Some(loc) = table.by_id.remove(&id) else {
            return;
        };
        match loc {
            TimerLoc::Active { due_ns } => {
                table.active.remove(&(due_ns, id));
            }
            TimerLoc::Paused {
                node,
                original_due_ns,
            } => {
                if let Some(bucket) = table.paused.get_mut(&node) {
                    bucket.remove(&(original_due_ns, id));
                    if bucket.is_empty() {
                        table.paused.remove(&node);
                    }
                }
            }
            TimerLoc::Fired => {}
        }
    }

    pub(crate) fn poll_sleep(&self, id: u64, waker: &Waker) -> SleepPoll {
        let mut table = self.sleeps.lock().expect("sleeps");
        match table.by_id.get(&id).cloned() {
            None => SleepPoll::Gone,
            Some(TimerLoc::Fired) => {
                table.by_id.remove(&id);
                SleepPoll::Fired
            }
            Some(TimerLoc::Active { due_ns }) => {
                if let Some(entry) = table.active.get_mut(&(due_ns, id)) {
                    entry.waker = waker.clone();
                }
                SleepPoll::Pending
            }
            Some(TimerLoc::Paused {
                node,
                original_due_ns,
            }) => {
                if let Some(entry) = table
                    .paused
                    .get_mut(&node)
                    .and_then(|bucket| bucket.get_mut(&(original_due_ns, id)))
                {
                    entry.waker = waker.clone();
                }
                SleepPoll::Pending
            }
        }
    }

    pub(crate) fn next_sleep_due_ns(&self) -> Option<u64> {
        self.sleeps
            .lock()
            .expect("sleeps")
            .active
            .first_key_value()
            .map(|(key, _)| key.0)
    }

    pub(crate) fn deliver_due_sleeps(&self, now_ns: u64) -> Vec<Waker> {
        let mut table = self.sleeps.lock().expect("sleeps");
        let mut wakers = Vec::new();
        while let Some((&(due, id), _)) = table.active.first_key_value() {
            if due > now_ns {
                break;
            }
            let entry = table.active.remove(&(due, id)).expect("due sleep");
            table.by_id.insert(id, TimerLoc::Fired);
            wakers.push(entry.waker);
        }
        wakers
    }

    pub(crate) fn pause_node_timers(&self, node: &NodeId) {
        let mut table = self.sleeps.lock().expect("sleeps");
        let keys: Vec<(u64, u64)> = table
            .active
            .iter()
            .filter(|(_, entry)| entry.node.as_ref() == Some(node))
            .map(|(key, _)| *key)
            .collect();
        for key in keys {
            let Some(entry) = table.active.remove(&key) else {
                continue;
            };
            let id = entry.timer_id;
            let original = entry.original_due_ns;
            table.by_id.insert(
                id,
                TimerLoc::Paused {
                    node: node.clone(),
                    original_due_ns: original,
                },
            );
            table
                .paused
                .entry(node.clone())
                .or_default()
                .insert((original, id), entry);
        }
    }

    pub(crate) fn resume_node_timers(&self, node: &NodeId, now_ns: u64) {
        let mut table = self.sleeps.lock().expect("sleeps");
        let Some(bucket) = table.paused.remove(node) else {
            return;
        };
        for ((original, id), entry) in bucket {
            let due = original.max(now_ns);
            table.by_id.insert(id, TimerLoc::Active { due_ns: due });
            table.active.insert((due, id), entry);
        }
    }

    pub(crate) fn purge_node_timers(&self, node: &NodeId) {
        let mut table = self.sleeps.lock().expect("sleeps");
        let keys: Vec<(u64, u64)> = table
            .active
            .iter()
            .filter(|(_, entry)| entry.node.as_ref() == Some(node))
            .map(|(key, _)| *key)
            .collect();
        for key in keys {
            if let Some(entry) = table.active.remove(&key) {
                table.by_id.remove(&entry.timer_id);
            }
        }
        if let Some(bucket) = table.paused.remove(node) {
            for (_, entry) in bucket {
                table.by_id.remove(&entry.timer_id);
            }
        }
    }

    #[allow(dead_code)]
    pub(crate) fn paused_timer_count(&self, node: &NodeId) -> usize {
        self.sleeps
            .lock()
            .expect("sleeps")
            .paused
            .get(node)
            .map(BTreeMap::len)
            .unwrap_or(0)
    }

    #[allow(dead_code)]
    pub(crate) fn active_timer_count(&self, node: &NodeId) -> usize {
        self.sleeps
            .lock()
            .expect("sleeps")
            .active
            .values()
            .filter(|entry| entry.node.as_ref() == Some(node))
            .count()
    }

    pub(crate) fn enqueue_ctrl(&self, cmd: KernelCtrlCmd) {
        self.ctrl.lock().expect("ctrl").push_back(cmd);
    }

    pub(crate) fn take_ctrl(&self) -> Vec<KernelCtrlCmd> {
        self.ctrl.lock().expect("ctrl").drain(..).collect()
    }

    pub(crate) fn enqueue_advance(&self, delta_ns: u64, waker: &Waker) -> u64 {
        let epoch = self.next_advance.fetch_add(1, Ordering::Relaxed);
        self.advances.lock().expect("advance").insert(
            epoch,
            AdvanceSlot {
                acked: false,
                waker: Some(waker.clone()),
                fired: 0,
            },
        );
        self.enqueue_ctrl(KernelCtrlCmd::AdvanceClock { delta_ns, epoch });
        epoch
    }

    pub(crate) fn advance_ready(&self, epoch: u64, waker: &Waker) -> bool {
        let mut map = self.advances.lock().expect("advance");
        let Some(slot) = map.get_mut(&epoch) else {
            return false;
        };
        if slot.acked {
            true
        } else {
            slot.waker = Some(waker.clone());
            false
        }
    }

    pub(crate) fn ack_advance(&self, epoch: u64) -> Option<Waker> {
        let mut map = self.advances.lock().expect("advance");
        let slot = map.get_mut(&epoch)?;
        slot.acked = true;
        slot.waker.take()
    }

    pub(crate) fn take_advance(&self, epoch: u64) {
        self.advances.lock().expect("advance").remove(&epoch);
    }

    pub(crate) fn note_advance_fired(&self, epoch: u64, fired: usize) {
        if let Some(slot) = self.advances.lock().expect("advance").get_mut(&epoch) {
            slot.fired = fired;
        }
    }

    #[cfg(feature = "kimojio_shim")]
    pub(crate) fn advance_fired(&self, epoch: u64) -> usize {
        self.advances
            .lock()
            .expect("advance")
            .get(&epoch)
            .map(|slot| slot.fired)
            .unwrap_or(0)
    }

    pub(crate) fn purge_node_shards(&self, node: &NodeId) {
        #[cfg(feature = "kimojio_shim")]
        {
            self.shards.lock().expect("shards").purge_node(node);
        }
        #[cfg(not(feature = "kimojio_shim"))]
        {
            let _ = node;
        }
    }

    pub(crate) fn poll_node_signal(
        &self,
        slot: &mut Option<u64>,
        node: &NodeId,
        generation: u64,
        kind: SimSignal,
        waker: &Waker,
    ) -> SignalPoll {
        let mut map = self.signal_waiters.lock().expect("signal");
        if let Some(id) = *slot {
            if let Some(waiter) = map.get_mut(&id) {
                match waiter.state {
                    SignalPoll::Fired => {
                        map.remove(&id);
                        *slot = None;
                        return SignalPoll::Fired;
                    }
                    SignalPoll::Closed => {
                        map.remove(&id);
                        *slot = None;
                        return SignalPoll::Closed;
                    }
                    SignalPoll::Pending => {
                        waiter.waker = waker.clone();
                    }
                }
            } else {
                *slot = None;
            }
        }
        let alive = self
            .snaps
            .lock()
            .expect("snaps")
            .get(node)
            .is_some_and(|snap| {
                snap.generation == generation
                    && matches!(snap.state, NodeState::Running | NodeState::Paused)
            });
        if !alive {
            if let Some(id) = slot.take() {
                map.remove(&id);
            }
            return SignalPoll::Closed;
        }
        if slot.is_none() {
            let id = self.next_signal.fetch_add(1, Ordering::Relaxed);
            map.insert(
                id,
                SignalWaiter {
                    node: node.clone(),
                    generation,
                    kind,
                    waker: waker.clone(),
                    state: SignalPoll::Pending,
                },
            );
            *slot = Some(id);
        }
        SignalPoll::Pending
    }

    pub(crate) fn cancel_signal(&self, id: u64) {
        self.signal_waiters.lock().expect("signal").remove(&id);
    }

    pub(crate) fn waiting_signals(&self) -> Vec<SignalInterest> {
        self.signal_waiters
            .lock()
            .expect("signal")
            .iter()
            .filter(|(_, waiter)| matches!(waiter.state, SignalPoll::Pending))
            .map(|(id, waiter)| SignalInterest {
                id: *id,
                node: waiter.node.clone(),
                generation: waiter.generation,
                kind: waiter.kind,
            })
            .collect()
    }

    pub(crate) fn complete_signals(&self, fired: &[u64], closed: &[u64]) -> Vec<Waker> {
        let mut map = self.signal_waiters.lock().expect("signal");
        let mut wakers = Vec::new();
        for id in fired {
            if let Some(waiter) = map.get_mut(id)
                && matches!(waiter.state, SignalPoll::Pending)
            {
                waiter.state = SignalPoll::Fired;
                wakers.push(waiter.waker.clone());
            }
        }
        for id in closed {
            if let Some(waiter) = map.get_mut(id)
                && matches!(waiter.state, SignalPoll::Pending)
            {
                waiter.state = SignalPoll::Closed;
                wakers.push(waiter.waker.clone());
            }
        }
        wakers
    }

    pub(crate) fn close_node_signals(&self, node: &NodeId) -> Vec<Waker> {
        let mut map = self.signal_waiters.lock().expect("signal");
        let ids: Vec<u64> = map
            .iter()
            .filter(|(_, waiter)| {
                waiter.node == *node && matches!(waiter.state, SignalPoll::Pending)
            })
            .map(|(id, _)| *id)
            .collect();
        let mut wakers = Vec::new();
        for id in ids {
            if let Some(waiter) = map.get_mut(&id) {
                waiter.state = SignalPoll::Closed;
                wakers.push(waiter.waker.clone());
            }
        }
        wakers
    }
}

#[derive(Clone)]
pub struct SimHandle {
    bridge: Rc<Bridge>,
}

impl fmt::Debug for SimHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimHandle")
            .field("seed", &self.bridge.seed)
            .finish()
    }
}

#[cfg_attr(not(feature = "tokio_shim"), allow(dead_code))]
impl SimHandle {
    pub(crate) fn new(bridge: Rc<Bridge>) -> Self {
        Self { bridge }
    }

    pub fn try_current() -> Result<Self, TryCurrentError> {
        HANDLE.with(|slot| slot.borrow().clone().ok_or(TryCurrentError))
    }

    pub fn current() -> Self {
        Self::try_current().unwrap_or_else(|err| panic!("{err}"))
    }

    pub fn seed(&self) -> SimSeed {
        self.bridge.seed
    }

    pub fn now(&self) -> MonoNanos {
        self.bridge.clock.mono_now()
    }

    pub fn node_id(&self) -> Option<NodeId> {
        current_node_id()
    }

    pub fn spawn_local<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        match self.node_id() {
            Some(node) => match self.spawn_on_node(node, future) {
                Ok(handle) => handle,
                Err(ScheduleNodeError::NodeKilled(node)) => self.rejected(node),
            },
            None => self.enqueue(None, 0, None, 0, 0, future),
        }
    }

    pub fn spawn_on_node<F>(
        &self,
        node: NodeId,
        future: F,
    ) -> Result<JoinHandle<F::Output>, ScheduleNodeError>
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        let snap = self.bridge.snaps.lock().expect("snaps").get(&node).copied();
        match snap {
            Some(NodeSnap {
                state: NodeState::Running,
                generation,
            }) => Ok(self.enqueue(Some(node), generation, None, 0, 0, future)),
            Some(NodeSnap {
                state: NodeState::Paused,
                generation,
            }) => Ok(self.enqueue(Some(node), generation, None, 0, 0, future)),
            _ => Err(ScheduleNodeError::NodeKilled(node)),
        }
    }

    pub fn spawn_on_shard<F>(
        &self,
        shard: ShardId,
        future: F,
    ) -> Result<JoinHandle<F::Output>, ScheduleNodeError>
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        let snap = self
            .bridge
            .snaps
            .lock()
            .expect("snaps")
            .get(&shard.node)
            .copied();
        match snap {
            Some(NodeSnap {
                state: NodeState::Running | NodeState::Paused,
                generation,
            }) => {
                #[cfg(feature = "kimojio_shim")]
                self.bridge
                    .shards
                    .lock()
                    .expect("shards")
                    .ensure(shard.clone(), generation, None);
                let (activity_id, tenant_id) = current_task_identity();
                Ok(self.enqueue(
                    Some(shard.node),
                    generation,
                    Some(shard.thread_index),
                    activity_id,
                    tenant_id,
                    future,
                ))
            }
            _ => Err(ScheduleNodeError::NodeKilled(shard.node)),
        }
    }

    pub fn is_exit(&self, node: &NodeId) -> bool {
        self.bridge
            .snaps
            .lock()
            .expect("snaps")
            .get(node)
            .is_some_and(|snap| matches!(snap.state, NodeState::Killed | NodeState::Exited))
    }

    pub fn send_signal(&self, node: &NodeId, signal: SimSignal) -> bool {
        let allowed = self
            .bridge
            .snaps
            .lock()
            .expect("snaps")
            .get(node)
            .is_some_and(|snap| matches!(snap.state, NodeState::Running | NodeState::Paused));
        if !allowed {
            return false;
        }
        self.bridge
            .signals
            .lock()
            .expect("signals")
            .push((node.clone(), signal));
        true
    }

    pub fn send_ctrl_c(&self, node: &NodeId) -> bool {
        self.send_signal(node, SimSignal::CtrlC)
    }

    pub(crate) fn net(&self) -> Arc<SimNetwork> {
        self.bridge.net()
    }

    pub(crate) fn fs(&self) -> Arc<SimEphemeralFs> {
        self.bridge.fs()
    }

    pub(crate) fn node_state(&self, node: &NodeId) -> Option<NodeState> {
        self.bridge.node_state(node)
    }

    pub(crate) fn node_generation(&self, node: &NodeId) -> Option<u64> {
        self.bridge.node_generation(node)
    }

    pub(crate) fn arm_sleep_until(&self, due_ns: u64, waker: Waker) -> Option<u64> {
        self.bridge.arm_sleep_until(due_ns, waker)
    }

    pub(crate) fn cancel_sleep(&self, id: u64) {
        self.bridge.cancel_sleep(id);
    }

    pub(crate) fn poll_sleep(&self, id: u64, waker: &Waker) -> SleepPoll {
        self.bridge.poll_sleep(id, waker)
    }

    pub(crate) fn enqueue_ctrl(&self, cmd: KernelCtrlCmd) {
        self.bridge.enqueue_ctrl(cmd);
    }

    pub(crate) fn enqueue_advance(&self, delta_ns: u64, waker: &Waker) -> u64 {
        self.bridge.enqueue_advance(delta_ns, waker)
    }

    pub(crate) fn advance_ready(&self, epoch: u64, waker: &Waker) -> bool {
        self.bridge.advance_ready(epoch, waker)
    }

    pub(crate) fn take_advance(&self, epoch: u64) {
        self.bridge.take_advance(epoch);
    }

    #[cfg(feature = "kimojio_shim")]
    pub(crate) fn advance_fired(&self, epoch: u64) -> usize {
        self.bridge.advance_fired(epoch)
    }

    #[cfg(feature = "kimojio_shim")]
    pub(crate) fn ensure_shard(
        &self,
        shard: ShardId,
        generation: u64,
        params: Option<crate::shard_state::ShardParams>,
    ) {
        self.bridge
            .shards
            .lock()
            .expect("shards")
            .ensure(shard, generation, params);
    }

    #[cfg(feature = "kimojio_shim")]
    pub(crate) fn with_shard_mut<R>(
        &self,
        shard: &ShardId,
        generation: u64,
        f: impl FnOnce(&mut crate::shard_state::ShardState) -> R,
    ) -> Option<R> {
        self.bridge
            .shards
            .lock()
            .expect("shards")
            .with_mut(shard, generation, f)
    }

    #[cfg(feature = "kimojio_shim")]
    pub(crate) fn shard_stats(
        &self,
        shard: &ShardId,
        generation: u64,
    ) -> Option<crate::shard_state::SimURingStats> {
        self.bridge
            .shards
            .lock()
            .expect("shards")
            .stats(shard, generation)
    }

    #[cfg(feature = "kimojio_shim")]
    pub(crate) fn register_pipe(&self, node: NodeId, close: Arc<dyn Fn() + Send + Sync>) {
        self.bridge
            .shards
            .lock()
            .expect("shards")
            .register_pipe(node, close);
    }

    pub(crate) fn poll_node_signal(
        &self,
        slot: &mut Option<u64>,
        node: &NodeId,
        generation: u64,
        kind: SimSignal,
        waker: &Waker,
    ) -> SignalPoll {
        self.bridge
            .poll_node_signal(slot, node, generation, kind, waker)
    }

    pub(crate) fn cancel_signal(&self, id: u64) {
        self.bridge.cancel_signal(id);
    }

    #[allow(dead_code)]
    pub(crate) fn paused_timer_count(&self, node: &NodeId) -> usize {
        self.bridge.paused_timer_count(node)
    }

    #[allow(dead_code)]
    pub(crate) fn active_timer_count(&self, node: &NodeId) -> usize {
        self.bridge.active_timer_count(node)
    }

    fn enqueue<T, F>(
        &self,
        node: Option<NodeId>,
        generation: u64,
        shard: Option<u8>,
        activity_id: u128,
        tenant_id: u128,
        future: F,
    ) -> JoinHandle<T>
    where
        F: Future<Output = T> + 'static,
        T: 'static,
    {
        let task_id = TaskId(self.bridge.next_task.fetch_add(1, Ordering::Relaxed));
        let finished = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicBool::new(false));
        let slot = Arc::new(JoinSlot::new(Arc::clone(&finished)));
        let control: Arc<dyn JoinControl> = Arc::clone(&slot) as Arc<dyn JoinControl>;
        let slot_for_future = Arc::clone(&slot);
        let wrapped: Pin<Box<dyn Future<Output = ()> + 'static>> = Box::pin(async move {
            let value = future.await;
            slot_for_future.succeed(value);
        });
        self.bridge
            .inbox
            .lock()
            .expect("inbox")
            .push_back(SpawnCmd {
                task_id,
                node: node.clone(),
                generation,
                shard,
                activity_id,
                tenant_id,
                future: wrapped,
                cancelled: Arc::clone(&cancelled),
                control,
            });
        JoinHandle {
            slot,
            abort: AbortHandle {
                task_id,
                cancelled,
                finished,
                wake_tx: Arc::clone(&self.bridge.wake_tx),
                node,
                generation,
                shard,
                activity_id,
                tenant_id,
            },
        }
    }

    fn rejected<T>(&self, node: NodeId) -> JoinHandle<T> {
        let generation = self
            .bridge
            .snaps
            .lock()
            .expect("snaps")
            .get(&node)
            .map(|snap| snap.generation)
            .unwrap_or(0);
        let task_id = TaskId(self.bridge.next_task.fetch_add(1, Ordering::Relaxed));
        let finished = Arc::new(AtomicBool::new(false));
        let slot = Arc::new(JoinSlot::new(Arc::clone(&finished)));
        slot.fail(JoinError::NodeKilled {
            task_id,
            node: node.clone(),
            generation,
        });
        JoinHandle {
            slot,
            abort: AbortHandle {
                task_id,
                cancelled: Arc::new(AtomicBool::new(false)),
                finished,
                wake_tx: Arc::clone(&self.bridge.wake_tx),
                node: Some(node),
                generation,
                shard: None,
                activity_id: 0,
                tenant_id: 0,
            },
        }
    }
}

pub fn spawn_blocking<F, R>(f: F) -> Result<JoinHandle<R>, DriverError>
where
    F: FnOnce() -> R + 'static,
    R: 'static,
{
    let handle = SimHandle::try_current().map_err(|_| {
        DriverError::Custom("no active xqua-rs simulation runtime context".to_string())
    })?;
    if handle.bridge.allow_system_thread() {
        return Err(DriverError::SystemThreadForbidden);
    }
    let node = handle.node_id();
    let future = async move { f() };
    match node {
        Some(node) => handle
            .spawn_on_node(node, future)
            .map_err(|err| DriverError::Custom(err.to_string())),
        None => Ok(handle.spawn_local(future)),
    }
}

struct YieldNow {
    polled: bool,
}

struct ConsumeBudget {
    polled: bool,
}

pub fn yield_now() -> impl Future<Output = ()> {
    YieldNow { polled: false }
}

pub fn consume_budget() -> impl Future<Output = ()> {
    ConsumeBudget { polled: false }
}

const OUTSIDE_POLL: &str =
    "xqua-rs yield_now/consume_budget polled outside active SimExecutor context";

impl Future for YieldNow {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        with_poll_ctx(|ctx| {
            if this.polled {
                return Poll::Ready(());
            }
            this.polled = true;
            ctx.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        })
    }
}

impl Future for ConsumeBudget {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        with_poll_ctx(|ctx| {
            if this.polled {
                return Poll::Ready(());
            }
            if ctx.budget_remaining == 0 {
                this.polled = true;
                ctx.yielded = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            ctx.budget_remaining -= 1;
            if ctx.budget_remaining == 0 {
                this.polled = true;
                ctx.yielded = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
    }
}

pub(crate) struct PanicOutcome {
    pub task_id: TaskId,
    pub node: Option<NodeId>,
    pub generation: u64,
    pub message: String,
}

pub(crate) enum DrainStatus {
    Quiescent,
    Yielded { remaining_ready: usize },
    Panicked(PanicOutcome),
}

struct TaskEntry {
    node: Option<NodeId>,
    generation: u64,
    shard: Option<u8>,
    activity_id: u128,
    tenant_id: u128,
    future: Pin<Box<dyn Future<Output = ()> + 'static>>,
    cancelled: Arc<AtomicBool>,
    control: Arc<dyn JoinControl>,
    locals: BTreeMap<u64, Box<dyn Any>>,
}

struct PollCtx {
    budget_remaining: u32,
    yielded: bool,
}

thread_local! {
    static HANDLE: RefCell<Option<SimHandle>> = const { RefCell::new(None) };
    static HANDLE_DEPTH: Cell<u32> = const { Cell::new(0) };
    static POLL_CTX: RefCell<Option<PollCtx>> = const { RefCell::new(None) };
    static CURRENT_TASK_GEN: Cell<Option<u64>> = const { Cell::new(None) };
    static ACTIVE_TASK_LOCALS: RefCell<Option<BTreeMap<u64, Box<dyn Any>>>> = const { RefCell::new(None) };
    static ACTIVE_TASK_IDENTITY: Cell<(u128, u128)> = const { Cell::new((0, 0)) };
    static RING_IO_POLL: Cell<bool> = const { Cell::new(false) };
    static CURRENT_TASK: Cell<Option<u64>> = const { Cell::new(None) };
}

pub(crate) fn current_task_generation() -> Option<u64> {
    CURRENT_TASK_GEN.with(|cell| cell.get())
}

pub(crate) fn current_task_identity() -> (u128, u128) {
    ACTIVE_TASK_IDENTITY.with(|cell| cell.get())
}

#[cfg(feature = "kimojio_shim")]
pub(crate) fn set_current_task_identity(identity: (u128, u128)) {
    ACTIVE_TASK_IDENTITY.with(|cell| cell.set(identity));
}

#[cfg(feature = "kimojio_shim")]
pub(crate) fn note_ring_io_poll() {
    RING_IO_POLL.with(|cell| cell.set(true));
}

#[cfg(feature = "kimojio_shim")]
pub(crate) fn current_task_id() -> Option<TaskId> {
    CURRENT_TASK.with(|cell| cell.get().map(TaskId))
}

pub fn with_active_task_locals<R>(
    f: impl FnOnce(&mut BTreeMap<u64, Box<dyn Any>>) -> R,
) -> Option<R> {
    ACTIVE_TASK_LOCALS.with(|slot| {
        let mut borrowed = slot.borrow_mut();
        borrowed.as_mut().map(f)
    })
}

pub(crate) fn bind_handle(handle: SimHandle) {
    HANDLE_DEPTH.with(|depth| depth.set(depth.get().saturating_add(1)));
    HANDLE.with(|slot| *slot.borrow_mut() = Some(handle));
}

pub(crate) fn unbind_handle() {
    HANDLE_DEPTH.with(|depth| {
        let next = depth.get().saturating_sub(1);
        depth.set(next);
        if next == 0 {
            HANDLE.with(|slot| *slot.borrow_mut() = None);
        }
    });
}

fn with_poll_ctx<R>(f: impl FnOnce(&mut PollCtx) -> R) -> R {
    POLL_CTX.with(|slot| {
        let mut borrowed = slot.borrow_mut();
        let Some(ctx) = borrowed.as_mut() else {
            panic!("{OUTSIDE_POLL}");
        };
        f(ctx)
    })
}

struct SimTaskWaker {
    task_id: TaskId,
    node: Option<NodeId>,
    generation: u64,
    wake_tx: Arc<Mutex<VecDeque<WakeNotice>>>,
}

impl SimTaskWaker {
    fn push(&self) {
        self.wake_tx.lock().expect("wake").push_back(WakeNotice {
            task_id: self.task_id,
            node: self.node.clone(),
            generation: self.generation,
        });
    }
}

impl Wake for SimTaskWaker {
    fn wake(self: Arc<Self>) {
        self.push();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.push();
    }
}

pub struct SimExecutor {
    tasks: BTreeMap<TaskId, TaskEntry>,
    ready_current: VecDeque<WakeNotice>,
    ready_next: VecDeque<WakeNotice>,
    paused_wakes: BTreeMap<NodeId, VecDeque<(TaskId, u64)>>,
    shared_wake_rx: Arc<Mutex<VecDeque<WakeNotice>>>,
    inbox: Rc<Mutex<VecDeque<SpawnCmd>>>,
    cohort_epoch: u64,
    poll_budget_per_step: u32,
    plane_a_drain_budget: u32,
    plane_b_drain_budget: u32,
    #[cfg(feature = "kimojio_shim")]
    bridge: Option<Rc<Bridge>>,
}

impl SimExecutor {
    pub fn new(poll_budget_per_step: u32) -> Self {
        Self {
            tasks: BTreeMap::new(),
            ready_current: VecDeque::new(),
            ready_next: VecDeque::new(),
            paused_wakes: BTreeMap::new(),
            shared_wake_rx: Arc::new(Mutex::new(VecDeque::new())),
            inbox: Rc::new(Mutex::new(VecDeque::new())),
            cohort_epoch: 0,
            poll_budget_per_step: poll_budget_per_step.max(1),
            plane_a_drain_budget: u32::MAX,
            plane_b_drain_budget: u32::MAX,
            #[cfg(feature = "kimojio_shim")]
            bridge: None,
        }
    }

    pub fn set_poll_budget(&mut self, poll_budget_per_step: u32) {
        self.poll_budget_per_step = poll_budget_per_step.max(1);
    }

    pub fn set_plane_drain_budgets(&mut self, plane_a: u32, plane_b: u32) {
        self.plane_a_drain_budget = plane_a.max(1);
        self.plane_b_drain_budget = plane_b.max(1);
    }

    #[cfg(feature = "kimojio_shim")]
    pub(crate) fn attach_bridge(&mut self, bridge: Rc<Bridge>) {
        self.bridge = Some(bridge);
    }

    pub(crate) fn wake_tx(&self) -> Arc<Mutex<VecDeque<WakeNotice>>> {
        Arc::clone(&self.shared_wake_rx)
    }

    pub(crate) fn inbox(&self) -> Rc<Mutex<VecDeque<SpawnCmd>>> {
        Rc::clone(&self.inbox)
    }

    pub fn pause_node(&mut self, node: &NodeId) -> usize {
        self.relocate_shared_to_next();
        self.park_queue(true, node);
        self.park_queue(false, node);
        self.paused_wakes.get(node).map_or(0, VecDeque::len)
    }

    pub fn resume_node(&mut self, node: &NodeId) -> usize {
        let parked = self.paused_wakes.remove(node).unwrap_or_default();
        let resumed = parked.len();
        for (task_id, generation) in parked {
            self.ready_next.push_back(WakeNotice {
                task_id,
                node: Some(node.clone()),
                generation,
            });
        }
        resumed
    }

    pub fn purge_node(&mut self, node: &NodeId, killed_generation: u64) -> usize {
        let removed = self.purge_all_for_node(node);
        let _ = killed_generation;
        removed
    }

    pub fn purge_all_for_node(&mut self, node: &NodeId) -> usize {
        self.paused_wakes.remove(node);
        self.ready_current
            .retain(|wake| wake.node.as_ref() != Some(node));
        self.ready_next
            .retain(|wake| wake.node.as_ref() != Some(node));
        {
            let mut shared = self.shared_wake_rx.lock().expect("wake");
            shared.retain(|wake| wake.node.as_ref() != Some(node));
        }
        self.fail_inbox(node);
        let ids: Vec<TaskId> = self
            .tasks
            .iter()
            .filter(|(_, entry)| entry.node.as_ref() == Some(node))
            .map(|(id, _)| *id)
            .collect();
        let mut removed = 0usize;
        for id in ids {
            if let Some(entry) = self.tasks.remove(&id) {
                entry.control.fail(JoinError::NodeKilled {
                    task_id: id,
                    node: node.clone(),
                    generation: entry.generation,
                });
                removed += 1;
            }
        }
        removed
    }

    pub(crate) fn flush_spawns(&mut self, nodes: &NodeRegistry) {
        let pending = std::mem::take(&mut *self.inbox.lock().expect("inbox"));
        for cmd in pending {
            self.admit(cmd, nodes);
        }
    }

    pub(crate) fn wake_pending(&self) -> bool {
        if !self.ready_current.is_empty() || !self.ready_next.is_empty() {
            return true;
        }
        !self.shared_wake_rx.lock().expect("wake").is_empty()
    }

    pub(crate) fn drain_ready(&mut self, nodes: &NodeRegistry) -> DrainStatus {
        self.flush_spawns(nodes);
        self.cohort_epoch = 0;
        loop {
            if self.ready_current.is_empty() {
                self.fill_current();
            }
            if self.ready_current.is_empty() {
                return DrainStatus::Quiescent;
            }
            let cohort = std::mem::take(&mut self.ready_current);
            let (plane_a, plane_b) = self.partition_planes(cohort);
            if let Some(status) = self.drain_plane(plane_a, self.plane_a_drain_budget, nodes) {
                return status;
            }
            if let Some(status) = self.drain_plane(plane_b, self.plane_b_drain_budget, nodes) {
                return status;
            }
            self.relocate_shared_to_next();
            if self.ready_next.is_empty() {
                return DrainStatus::Quiescent;
            }
            self.cohort_epoch = self.cohort_epoch.saturating_add(1);
            if self.cohort_epoch >= MAX_COHORTS_PER_TICK {
                self.fill_current();
                return DrainStatus::Yielded {
                    remaining_ready: self.ready_current.len(),
                };
            }
            self.fill_current();
        }
    }

    fn partition_planes(
        &self,
        cohort: VecDeque<WakeNotice>,
    ) -> (VecDeque<WakeNotice>, VecDeque<WakeNotice>) {
        let mut plane_a = VecDeque::new();
        let mut groups: BTreeMap<(NodeId, u8), VecDeque<WakeNotice>> = BTreeMap::new();
        for wake in cohort {
            let shard = self.tasks.get(&wake.task_id).and_then(|entry| entry.shard);
            match (shard, wake.node.clone()) {
                (Some(thread), Some(node)) => {
                    groups.entry((node, thread)).or_default().push_back(wake);
                }
                _ => plane_a.push_back(wake),
            }
        }
        let mut plane_b = VecDeque::new();
        for queue in groups.into_values() {
            plane_b.extend(queue);
        }
        (plane_a, plane_b)
    }

    fn drain_plane(
        &mut self,
        mut queue: VecDeque<WakeNotice>,
        budget: u32,
        nodes: &NodeRegistry,
    ) -> Option<DrainStatus> {
        let mut polled = 0u32;
        while let Some(wake) = queue.pop_front() {
            if !self.should_poll(&wake, nodes) {
                continue;
            }
            if polled >= budget {
                queue.push_front(wake);
                self.ready_next.append(&mut queue);
                return None;
            }
            polled = polled.saturating_add(1);
            if let Some(outcome) = self.poll_task(wake.task_id) {
                self.flush_spawns(nodes);
                self.ready_next.append(&mut queue);
                return Some(DrainStatus::Panicked(outcome));
            }
            self.flush_spawns(nodes);
        }
        None
    }

    fn should_poll(&mut self, wake: &WakeNotice, nodes: &NodeRegistry) -> bool {
        if !self.tasks.contains_key(&wake.task_id) {
            return false;
        }
        if self.task_cancelled(wake.task_id) {
            self.finish_cancel(wake.task_id);
            return false;
        }
        if let Some(ref node) = wake.node {
            if nodes.generation(node) != Some(wake.generation) {
                return false;
            }
            match nodes.state(node) {
                Some(NodeState::Paused) => {
                    self.park_paused_wake(node, wake.task_id, wake.generation);
                    return false;
                }
                Some(NodeState::Killed | NodeState::Exited) | None => return false,
                Some(NodeState::Running) => {}
            }
        }
        true
    }

    fn park_queue(&mut self, current: bool, node: &NodeId) {
        let drained: Vec<WakeNotice> = if current {
            self.ready_current.drain(..).collect()
        } else {
            self.ready_next.drain(..).collect()
        };
        let mut kept = VecDeque::new();
        let mut parked = Vec::new();
        for wake in drained {
            if wake.node.as_ref() == Some(node) {
                parked.push((wake.task_id, wake.generation));
            } else {
                kept.push_back(wake);
            }
        }
        if current {
            self.ready_current = kept;
        } else {
            self.ready_next = kept;
        }
        for (task_id, generation) in parked {
            self.park_paused_wake(node, task_id, generation);
        }
    }

    fn park_paused_wake(&mut self, node: &NodeId, task_id: TaskId, wake_gen: u64) {
        let queue = self.paused_wakes.entry(node.clone()).or_default();
        if queue
            .iter()
            .any(|(id, generation)| *id == task_id && *generation == wake_gen)
        {
            return;
        }
        queue.push_back((task_id, wake_gen));
    }

    fn fill_current(&mut self) {
        let mut incoming = VecDeque::new();
        incoming.append(&mut self.ready_next);
        {
            let mut shared = self.shared_wake_rx.lock().expect("wake");
            incoming.append(&mut *shared);
        }
        let mut seen: BTreeSet<TaskId> =
            self.ready_current.iter().map(|wake| wake.task_id).collect();
        for wake in incoming {
            if seen.insert(wake.task_id) {
                self.ready_current.push_back(wake);
            }
        }
    }

    fn relocate_shared_to_next(&mut self) {
        let mut shared = self.shared_wake_rx.lock().expect("wake");
        self.ready_next.append(&mut *shared);
    }

    fn task_cancelled(&self, task_id: TaskId) -> bool {
        self.tasks
            .get(&task_id)
            .is_some_and(|entry| entry.cancelled.load(Ordering::SeqCst))
    }

    fn finish_cancel(&mut self, task_id: TaskId) {
        if let Some(entry) = self.tasks.remove(&task_id) {
            entry.control.fail(JoinError::Cancelled { task_id });
        }
    }

    fn admit(&mut self, cmd: SpawnCmd, nodes: &NodeRegistry) {
        if cmd.cancelled.load(Ordering::SeqCst) {
            cmd.control.fail(JoinError::Cancelled {
                task_id: cmd.task_id,
            });
            return;
        }
        if let Some(node) = cmd.node.clone() {
            let state = nodes.state(&node);
            let live = nodes.generation(&node);
            if live != Some(cmd.generation)
                || !matches!(state, Some(NodeState::Running | NodeState::Paused))
            {
                cmd.control.fail(JoinError::NodeKilled {
                    task_id: cmd.task_id,
                    node,
                    generation: cmd.generation,
                });
                return;
            }
            let park = matches!(state, Some(NodeState::Paused));
            self.insert(cmd, park);
            return;
        }
        self.insert(cmd, false);
    }

    fn insert(&mut self, cmd: SpawnCmd, park: bool) {
        let wake = WakeNotice {
            task_id: cmd.task_id,
            node: cmd.node.clone(),
            generation: cmd.generation,
        };
        self.tasks.insert(
            cmd.task_id,
            TaskEntry {
                node: cmd.node,
                generation: cmd.generation,
                shard: cmd.shard,
                activity_id: cmd.activity_id,
                tenant_id: cmd.tenant_id,
                future: cmd.future,
                cancelled: cmd.cancelled,
                control: cmd.control,
                locals: BTreeMap::new(),
            },
        );
        if park {
            if let Some(node) = wake.node.clone() {
                self.park_paused_wake(&node, wake.task_id, wake.generation);
            }
        } else {
            self.ready_next.push_back(wake);
        }
    }

    fn fail_inbox(&self, node: &NodeId) {
        let mut inbox = self.inbox.lock().expect("inbox");
        let pending = std::mem::take(&mut *inbox);
        for cmd in pending {
            if cmd.node.as_ref() == Some(node) {
                cmd.control.fail(JoinError::NodeKilled {
                    task_id: cmd.task_id,
                    node: node.clone(),
                    generation: cmd.generation,
                });
            } else {
                inbox.push_back(cmd);
            }
        }
    }

    fn poll_task(&mut self, task_id: TaskId) -> Option<PanicOutcome> {
        let (node, generation, locals, shard, activity_id, tenant_id) = {
            let entry = self.tasks.get_mut(&task_id)?;
            (
                entry.node.clone(),
                entry.generation,
                std::mem::take(&mut entry.locals),
                entry.shard,
                entry.activity_id,
                entry.tenant_id,
            )
        };
        let waker = Waker::from(Arc::new(SimTaskWaker {
            task_id,
            node: node.clone(),
            generation,
            wake_tx: Arc::clone(&self.shared_wake_rx),
        }));
        let mut cx = Context::from_waker(&waker);
        let prev = current_node_id();
        set_current_node(node.clone());
        let shard_id = match (&node, shard) {
            (Some(node), Some(thread_index)) => Some(ShardId {
                node: node.clone(),
                thread_index,
            }),
            _ => None,
        };
        let prev_shard = current_shard_id();
        set_current_shard(shard_id.clone());
        let prev_gen = CURRENT_TASK_GEN.with(|cell| cell.replace(Some(generation)));
        let prev_ident = ACTIVE_TASK_IDENTITY.with(|cell| cell.replace((activity_id, tenant_id)));
        let prev_task = CURRENT_TASK.with(|cell| cell.replace(Some(task_id.0)));
        ACTIVE_TASK_LOCALS.with(|slot| *slot.borrow_mut() = Some(locals));
        RING_IO_POLL.with(|cell| cell.set(false));
        POLL_CTX.with(|slot| {
            *slot.borrow_mut() = Some(PollCtx {
                budget_remaining: self.poll_budget_per_step,
                yielded: false,
            });
        });
        let polled = {
            let entry = self.tasks.get_mut(&task_id).expect("task");
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                entry.future.as_mut().poll(&mut cx)
            }))
        };
        let ring_io = RING_IO_POLL.with(|cell| cell.replace(false));
        let identity_after = ACTIVE_TASK_IDENTITY.with(|cell| cell.get());
        let _yielded = POLL_CTX.with(|slot| {
            let yielded = slot
                .borrow()
                .as_ref()
                .map(|ctx| ctx.yielded)
                .unwrap_or(false);
            *slot.borrow_mut() = None;
            yielded
        });
        let locals = ACTIVE_TASK_LOCALS.with(|slot| slot.borrow_mut().take().unwrap_or_default());
        #[cfg(feature = "kimojio_shim")]
        if let Some(shard_id) = shard_id.clone() {
            let shutdown = self.bridge.as_ref().and_then(|bridge| {
                bridge
                    .shards
                    .lock()
                    .expect("shards")
                    .with_mut(&shard_id, generation, |state| state.shutdown_requested)
            });
            if shutdown == Some(true) {
                self.abort_shard(&shard_id.node, shard_id.thread_index);
            }
        }
        CURRENT_TASK.with(|cell| cell.set(prev_task));
        ACTIVE_TASK_IDENTITY.with(|cell| cell.set(prev_ident));
        CURRENT_TASK_GEN.with(|cell| cell.set(prev_gen));
        set_current_shard(prev_shard);
        set_current_node(prev);
        if let Some(entry) = self.tasks.get_mut(&task_id) {
            entry.locals = locals;
            entry.activity_id = identity_after.0;
            entry.tenant_id = identity_after.1;
        }
        #[cfg(feature = "kimojio_shim")]
        if shard_id.is_some()
            && !ring_io
            && let Some(bridge) = self.bridge.clone()
            && let Some(shard_id) = shard_id.clone()
        {
            bridge
                .shards
                .lock()
                .expect("shards")
                .bump_cpu(&shard_id, generation);
        }
        #[cfg(not(feature = "kimojio_shim"))]
        {
            let _ = (shard_id, ring_io);
        }
        self.relocate_shared_to_next();
        match polled {
            Ok(Poll::Ready(())) => {
                self.tasks.remove(&task_id);
                None
            }
            Ok(Poll::Pending) => None,
            Err(payload) => {
                let message = panic_message(payload);
                if let Some(entry) = self.tasks.remove(&task_id) {
                    entry.control.fail(JoinError::Panicked {
                        task_id,
                        message: message.clone(),
                    });
                }
                Some(PanicOutcome {
                    task_id,
                    node,
                    generation,
                    message,
                })
            }
        }
    }

    #[cfg(feature = "kimojio_shim")]
    pub(crate) fn abort_shard(&mut self, node: &NodeId, thread_index: u8) {
        let current = current_task_id();
        let ids: Vec<TaskId> = self
            .tasks
            .iter()
            .filter(|(_, entry)| {
                entry.node.as_ref() == Some(node) && entry.shard == Some(thread_index)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if Some(id) == current {
                if let Some(entry) = self.tasks.get(&id) {
                    entry.cancelled.store(true, Ordering::SeqCst);
                }
                continue;
            }
            self.finish_cancel(id);
        }
    }

    #[cfg(feature = "kimojio_shim")]
    pub(crate) fn shard_live_tasks(&self, node: &NodeId, thread_index: u8) -> usize {
        self.tasks
            .values()
            .filter(|entry| entry.node.as_ref() == Some(node) && entry.shard == Some(thread_index))
            .count()
    }
}

fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_string()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "box<dyn Any>".to_string()
    }
}

struct JoinSlot<T> {
    state: Mutex<SlotState<T>>,
    finished: Arc<AtomicBool>,
}

enum SlotState<T> {
    Pending { waker: Option<Waker> },
    Ready(Option<Result<T, JoinError>>),
}

impl<T> JoinSlot<T> {
    fn new(finished: Arc<AtomicBool>) -> Self {
        Self {
            state: Mutex::new(SlotState::Pending { waker: None }),
            finished,
        }
    }

    fn succeed(&self, value: T) {
        self.complete(Ok(value));
    }

    fn complete(&self, result: Result<T, JoinError>) {
        let mut guard = self.state.lock().expect("join");
        if let SlotState::Pending { waker } = &mut *guard {
            let waker = waker.take();
            *guard = SlotState::Ready(Some(result));
            self.finished.store(true, Ordering::SeqCst);
            drop(guard);
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }

    fn poll_join(&self, waker: &Waker) -> Poll<Result<T, JoinError>> {
        let mut guard = self.state.lock().expect("join");
        match &mut *guard {
            SlotState::Pending { waker: slot } => {
                *slot = Some(waker.clone());
                Poll::Pending
            }
            SlotState::Ready(slot) => match slot.take() {
                Some(result) => Poll::Ready(result),
                None => panic!("JoinHandle polled after completion"),
            },
        }
    }
}

trait JoinControl {
    fn fail(&self, err: JoinError);
}

impl<T> JoinControl for JoinSlot<T> {
    fn fail(&self, err: JoinError) {
        self.complete(Err(err));
    }
}

#[cfg(test)]
mod tests {
    use std::task::Context;

    use super::*;

    fn poll_once(future: impl Future<Output = ()>) {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut future = std::pin::pin!(future);
        let _ = future.as_mut().poll(&mut cx);
    }

    #[test]
    #[should_panic(
        expected = "xqua-rs yield_now/consume_budget polled outside active SimExecutor context"
    )]
    fn yield_now_outside_executor_panics() {
        poll_once(yield_now());
    }

    #[test]
    #[should_panic(
        expected = "xqua-rs yield_now/consume_budget polled outside active SimExecutor context"
    )]
    fn consume_budget_outside_executor_panics() {
        poll_once(consume_budget());
    }
}
