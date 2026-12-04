//! Tokio-shaped async surface over the deterministic simulator. `std` only.
//! Disabled by default. Intended only for Tokio-shaped application SUTs.

pub mod fs;
pub mod io;
pub mod net;
pub mod runtime;
pub mod signal;
pub mod sync;
pub mod task;
pub mod time;

pub use fs::{File, metadata, read, write};
pub use io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, split};
pub use net::{
    Endpoint, TcpListener, TcpStream, UdpSocket, UnixDatagram, UnixListener, UnixStream,
    lookup_host,
};
pub use runtime::{Builder, Handle, NodeBuilder, NodeHandle, Runtime, TokioShimDriver};
pub use signal::{Signal, ctrl_c, signal};
pub use task::{
    AbortHandle, JoinError, JoinHandle, JoinSet, LocalKey, consume_budget, spawn, spawn_blocking,
    spawn_local, yield_now,
};
pub use time::{
    Elapsed, Instant, Interval, MissedTickBehavior, Sleep, Timeout, advance, interval, interval_at,
    sleep, sleep_until, timeout, timeout_at,
};

use crate::entropy::SimSeed;
pub use crate::{sim_join as join, sim_select as select};

/// Configuration marker for the optional Tokio-shaped SUT adapter (`P1`).
/// Off by default; never enabled on `std`-only kernel paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokioShimConfig {
    pub seed: SimSeed,
    pub max_poll_budget: u32,
}

impl TokioShimConfig {
    pub const DEFAULT_POLL_BUDGET: u32 = 1_024;

    pub fn new(seed: SimSeed) -> Self {
        Self {
            seed,
            max_poll_budget: Self::DEFAULT_POLL_BUDGET,
        }
    }
}

#[cfg(test)]
mod tests;
