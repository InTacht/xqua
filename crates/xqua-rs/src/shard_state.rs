//! Per-shard ring state. Compiled only with `kimojio_shim`. No `SimRng` draws.

use std::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
};

use crate::{
    fs::VirtualFile,
    net::{SimTcpListener, SimTcpStream, SimUdpSocket, SimUnixListener, SimUnixStream},
    node::{NodeId, ShardId},
};

pub const MAX_SHARD_FDS: usize = 4_096;
pub const FD_FLOOR: u32 = 3;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SimURingStats {
    pub in_flight_io: u64,
    pub max_in_flight_io: u64,
    pub tasks_polled_io: u64,
    pub tasks_polled_cpu: u64,
    pub faults_injected: u64,
    pub dropped_unscoped_io: u64,
    pub unscoped_drop_stall_ns_total: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum BusyPollMode {
    #[default]
    Never,
    Always,
    Until(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ShardExitMode {
    #[default]
    WhenEmpty,
    WhenMainTaskCompletes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardParams {
    pub strict_io_scope: bool,
    pub unscoped_drop_stall_ns: u64,
    pub busy: BusyPollMode,
    pub exit: ShardExitMode,
}

impl Default for ShardParams {
    fn default() -> Self {
        Self {
            strict_io_scope: false,
            unscoped_drop_stall_ns: 0,
            busy: BusyPollMode::Never,
            exit: ShardExitMode::WhenEmpty,
        }
    }
}

struct FaultArm {
    remaining_polls: usize,
    errno: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdClass {
    File,
    Dir,
    Socket,
}

pub enum FdBody {
    File(Arc<dyn VirtualFile>),
    Dir(Arc<dyn VirtualFile>),
    TcpListener(SimTcpListener),
    TcpStream(SimTcpStream),
    Udp(SimUdpSocket),
    UnixListener(SimUnixListener),
    UnixStream(SimUnixStream),
    TcpUnbound,
    UdpUnbound,
    UnixUnbound,
}

impl FdBody {
    pub fn class(&self) -> FdClass {
        match self {
            Self::File(_) => FdClass::File,
            Self::Dir(_) => FdClass::Dir,
            Self::TcpUnbound
            | Self::UdpUnbound
            | Self::UnixUnbound
            | Self::TcpListener(_)
            | Self::TcpStream(_)
            | Self::Udp(_)
            | Self::UnixListener(_)
            | Self::UnixStream(_) => FdClass::Socket,
        }
    }
}

pub struct FdEntry {
    pub generation: u64,
    pub body: FdBody,
}

pub struct ShardState {
    generation: u64,
    pub stats: SimURingStats,
    faults: VecDeque<FaultArm>,
    fds: BTreeMap<u32, FdEntry>,
    pub virtual_clock_enabled: bool,
    pub io_scope_depth: u32,
    pub shutdown_requested: bool,
    pub strict_io_scope: bool,
    pub unscoped_drop_stall_ns: u64,
    pub busy: BusyPollMode,
    pub exit: ShardExitMode,
}

impl ShardState {
    fn new(generation: u64, params: ShardParams) -> Self {
        Self {
            generation,
            stats: SimURingStats::default(),
            faults: VecDeque::new(),
            fds: BTreeMap::new(),
            virtual_clock_enabled: false,
            io_scope_depth: 0,
            shutdown_requested: false,
            strict_io_scope: params.strict_io_scope,
            unscoped_drop_stall_ns: params.unscoped_drop_stall_ns,
            busy: params.busy,
            exit: params.exit,
        }
    }

    pub fn apply_params(&mut self, params: ShardParams) {
        self.strict_io_scope = params.strict_io_scope;
        self.unscoped_drop_stall_ns = params.unscoped_drop_stall_ns;
        self.busy = params.busy;
        self.exit = params.exit;
    }

    pub fn inject_fault(&mut self, op_count: usize, errno: i32) {
        self.faults.push_back(FaultArm {
            remaining_polls: op_count,
            errno,
        });
    }

    pub fn alloc_fd(&mut self, generation: u64, body: FdBody) -> Result<u32, i32> {
        if self.fds.len() >= MAX_SHARD_FDS {
            return Err(24);
        }
        let mut candidate = FD_FLOOR;
        loop {
            if let std::collections::btree_map::Entry::Vacant(e) = self.fds.entry(candidate) {
                e.insert(FdEntry { generation, body });
                return Ok(candidate);
            }
            candidate = candidate.saturating_add(1);
            if candidate == u32::MAX {
                return Err(24);
            }
        }
    }

    pub fn fd_mut(&mut self, fd: u32) -> Option<&mut FdEntry> {
        let generation = self.generation;
        let entry = self.fds.get_mut(&fd)?;
        if entry.generation != generation {
            return None;
        }
        Some(entry)
    }

    pub fn remove_fd(&mut self, fd: u32) -> Option<FdEntry> {
        self.fds.remove(&fd)
    }

    pub fn enter_inflight(&mut self) {
        self.stats.in_flight_io = self.stats.in_flight_io.saturating_add(1);
        if self.stats.in_flight_io > self.stats.max_in_flight_io {
            self.stats.max_in_flight_io = self.stats.in_flight_io;
        }
    }

    /// `Some(errno)` consumes a fired fault and the caller must not touch the op.
    pub fn consume_fault_poll(&mut self) -> Option<i32> {
        let front = self.faults.front_mut()?;
        if front.remaining_polls == 0 {
            let errno = self.faults.pop_front().map(|arm| arm.errno).unwrap_or(5);
            self.stats.faults_injected = self.stats.faults_injected.saturating_add(1);
            self.stats.in_flight_io = self.stats.in_flight_io.saturating_sub(1);
            Some(errno)
        } else {
            front.remaining_polls -= 1;
            None
        }
    }

    pub fn complete_io(&mut self) {
        self.stats.in_flight_io = self.stats.in_flight_io.saturating_sub(1);
        self.stats.tasks_polled_io = self.stats.tasks_polled_io.saturating_add(1);
    }

    /// Returns true when strict mode must panic (caller checks `panicking` too).
    pub fn drop_inflight(&mut self) -> bool {
        self.stats.in_flight_io = self.stats.in_flight_io.saturating_sub(1);
        if self.io_scope_depth == 0 {
            self.stats.dropped_unscoped_io = self.stats.dropped_unscoped_io.saturating_add(1);
            self.stats.unscoped_drop_stall_ns_total = self
                .stats
                .unscoped_drop_stall_ns_total
                .saturating_add(self.unscoped_drop_stall_ns);
            return self.strict_io_scope;
        }
        false
    }

    pub fn enter_scope(&mut self) {
        self.io_scope_depth = self.io_scope_depth.saturating_add(1);
    }

    pub fn leave_scope(&mut self) {
        self.io_scope_depth = self.io_scope_depth.saturating_sub(1);
    }
}

struct PipeReg {
    node: NodeId,
    close: Arc<dyn Fn() + Send + Sync>,
}

pub struct ShardTable {
    shards: BTreeMap<(ShardId, u64), ShardState>,
    pipes: Vec<PipeReg>,
}

impl ShardTable {
    pub fn new() -> Self {
        Self {
            shards: BTreeMap::new(),
            pipes: Vec::new(),
        }
    }

    pub fn ensure(&mut self, shard: ShardId, generation: u64, params: Option<ShardParams>) {
        let key = (shard, generation);
        if let Some(state) = self.shards.get_mut(&key) {
            if let Some(params) = params {
                state.apply_params(params);
            }
            return;
        }
        self.shards
            .insert(key, ShardState::new(generation, params.unwrap_or_default()));
    }

    pub fn with_mut<R>(
        &mut self,
        shard: &ShardId,
        generation: u64,
        f: impl FnOnce(&mut ShardState) -> R,
    ) -> Option<R> {
        self.shards.get_mut(&(shard.clone(), generation)).map(f)
    }

    pub fn stats(&self, shard: &ShardId, generation: u64) -> Option<SimURingStats> {
        self.shards
            .get(&(shard.clone(), generation))
            .map(|state| state.stats)
    }

    pub fn bump_cpu(&mut self, shard: &ShardId, generation: u64) {
        if let Some(state) = self.shards.get_mut(&(shard.clone(), generation)) {
            state.stats.tasks_polled_cpu = state.stats.tasks_polled_cpu.saturating_add(1);
        }
    }

    pub fn register_pipe(&mut self, node: NodeId, close: Arc<dyn Fn() + Send + Sync>) {
        self.pipes.push(PipeReg { node, close });
    }

    pub fn purge_node(&mut self, node: &NodeId) {
        self.shards.retain(|(shard, _), _| shard.node != *node);
        let pipes = std::mem::take(&mut self.pipes);
        let mut keep = Vec::new();
        for pipe in pipes {
            if pipe.node == *node {
                (pipe.close)();
            } else {
                keep.push(pipe);
            }
        }
        self.pipes = keep;
    }
}
