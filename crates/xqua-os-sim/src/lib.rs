#![forbid(unsafe_code)]
//! Dev-only deterministic implementations of the xqua OS seam.
//!
//! This crate is a `dev-dependency` only. No production crate may depend on it
//! or on `xqua-rs`; `test_dag_no_sim_in_production` enforces that edge.

mod clock;
mod crash;
mod fault;
mod fs;
pub mod watch;

pub use clock::SimClock;
pub use crash::{Crash, crash_everywhere};
pub use fault::SimFaults;
pub use fs::{SimFs, Suffix};
pub use watch::{SimWatcher, SimWatcherControl};
pub use xqua_os::{ReadPatchBackend, ReadPatchProbe};

/// The `XQUA_HOME` of tests on [`SimFs`]: an absolute path on this system. On
/// Windows, `/xqua` is not one, and `Home::resolve` refuses it.
pub const SIM_HOME: &str = if cfg!(windows) { r"C:\xqua" } else { "/xqua" };
