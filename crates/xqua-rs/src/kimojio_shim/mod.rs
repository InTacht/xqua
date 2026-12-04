//! Pure-`std` simulation of a kimojio 0.19 thread-per-core `!Send` shard runtime.
//! No external crates. No `SimRng` draws.

pub mod configuration;
pub mod errno;
pub mod operations;
pub mod runtime;
pub mod stats;
pub mod stream;
pub mod sync;

pub use configuration::*;
pub use errno::*;
pub use runtime::*;
pub use stats::*;
pub use stream::*;
pub use sync::*;

#[cfg(test)]
mod tests;
