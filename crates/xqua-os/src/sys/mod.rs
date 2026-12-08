//! Platform code. This is the only module tree allowed `unsafe`.

mod landlock;
pub use landlock::{
    PreparedSandbox, predict_status, prepare_sandbox, probe_landlock_abi, require_satisfiable,
};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;
