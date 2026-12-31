//! Portable deterministic simulation primitives. `std` only by default.
#![forbid(unsafe_code)]

pub mod assert;
pub mod backend;
pub mod banner;
pub mod buggify;
pub mod campaign;
pub mod clock;
pub mod driver;
pub mod entropy;
pub mod executor;
pub mod fault;
pub mod fs;
pub mod kernel;
pub mod macros;
pub mod net;
pub mod node;
pub mod plugin;
pub mod sched;
pub mod sync;
pub mod trace;

#[cfg(test)]
mod l2_tests;

#[cfg(feature = "tokio_shim")]
pub mod tokio_shim;

#[cfg(feature = "kimojio_shim")]
pub mod kimojio_shim;

#[cfg(feature = "kimojio_shim")]
pub(crate) mod shard_state;

pub use assert::{AssertionCatalog, AssertionFailure, AssertionKind, AssertionRecord};
pub use backend::ExecutionBackend;
pub use banner::ReproBanner;
pub use buggify::{BuggifyRegistry, BuggifyStats, DEFAULT_BUGGIFY_PPM, InvalidPpmError};
pub use campaign::{
    CampaignConfig, CampaignReport, CampaignRunner, MultiSuiteReport, SeedRunReport, SimContext,
    SimError, SimHarness, SuiteKind, check_assertion, hex_seed, workload_io_error,
};
pub use clock::{
    Clock, Deadline, ElapsedError, InvalidPeriodError, MissedTickPolicy, MonoNanos, OsClock,
    SimClock, SimClusterClock, SimInterval, TimeHandle, VIRTUAL_CLOCK_ENV, WallMillis,
};
pub use driver::{DriveOutcome, DriverError, NodeEvent, RuntimeDriver, StdRuntimeDriver};
pub use entropy::{
    CampaignSeeds, DEFAULT_SEED_ENV, EntropySource, InvalidRatioError, OsEntropy, ParseSeedError,
    RngDivergence, RngTraceLog, RngTraceMode, SharedSimRng, SimRng, SimSeed,
};
pub use executor::{
    AbortHandle, JoinError, JoinHandle, SimExecutor, SimHandle, TaskMeta, TryCurrentError,
    consume_budget, spawn_blocking, yield_now,
};
pub use fault::{FaultKind, FaultSchedule, NoopFaultSchedule, ScheduledFault, StaticFaultSchedule};
pub use fs::{
    EphemeralFsConfig, EphemeralFsPolicy, MAX_EPHEMERAL_FILE_BYTES, MAX_EPHEMERAL_NODE_BYTES,
    SimEphemeralFile, SimEphemeralFs, SimFileMeta, VirtualFile, VirtualFs,
};
pub use kernel::{SimConfig, SimKernel, SimTimeLimitExceeded};
pub use net::{
    CallId, ConnId, EndpointId, FrameId, FrameTransport, InboundFrame, InvalidLinkPolicy,
    IpvsProtocol, IpvsScheduler, LinkPolicy, MAX_DEFAULT_NODE_INDEX, MAX_ENDPOINT_MAILBOX_MESSAGES,
    MAX_FRAME_BYTES, MAX_RPC_PAYLOAD_BYTES, MAX_UDP_MAILBOX_DATAGRAMS, MAX_UNIX_ACCEPT_BACKLOG,
    MAX_UNIX_DATAGRAM_MAILBOX, MethodId, NetConfig, NetStat, NodeNetFilter, OsTcpFrameTransport,
    RPC_DEFAULT_TAG, RPC_HEADER_BYTES, RpcError, RpcFrame, RpcRouter, RpcStatus, ServiceAddr,
    SimBiPipe, SimDns, SimEndpoint, SimIpvs, SimNetwork, SimSocketAddr, SimTcpListener,
    SimTcpReadHalf, SimTcpStream, SimTcpWriteHalf, SimUdpSocket, SimUnixDatagram, SimUnixListener,
    SimUnixStream, Tag, TaggedMessage, TcpConfig, TcpState, ToSimSocketAddrs, bipipe,
    default_node_ip, try_default_node_ip,
};
pub use node::{
    NodeBuilder, NodeId, NodeInfo, NodeInitFn, NodeLifecycleHook, NodeRegistry, NodeSpec,
    NodeState, RestartOnPanicPolicy, ShardId, SimSignal,
};
pub use plugin::{PluginRegistry, SimPlugin, current_node_id, current_shard_id};
pub use sched::{ScheduleNodeError, SimMetrics, SimScheduler, TaskId};
pub use trace::{DEFAULT_TRACE_CAPACITY, SimTraceEvent, SimTraceSink, TraceLevel};
