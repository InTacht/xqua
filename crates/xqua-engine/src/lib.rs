//! The native build engine: `xqua build`, `xqua check`, and `xqua test` without cargo.
//!
//! xqua plans units from the manifests plus the existing `Cargo.lock`, runs
//! `rustc`, build scripts, and tests itself through the phase 1C scheduler, and
//! decides freshness by content keys (spec `xqua-phase2d.md`, `xqua-phase2t.md`).

#![forbid(unsafe_code)]

mod argv;
mod capacity;
mod clock;
mod depinfo;
mod exec;
mod features;
mod gc;
mod graph;
mod keys;
mod lints;
mod plan;
mod profile;
mod receipt;
mod rustc_args;
mod script;
mod shared;
mod statcache;
mod test_run;
#[cfg(test)]
mod testkit;
mod uplift;

pub use argv::{EngineArgs, parse_engine_argv};
pub use exec::{EngineRun, PreparedEngine, UnitReport, prepare};
pub use gc::preflight_gc;
pub use graph::UnitGraph;
pub use plan::{EnginePlan, enginekey, plan};
pub use test_run::TestSummary;

/// Check, build, or test.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Mode {
    /// `xqua check`: metadata only for target units.
    Check,
    /// `xqua build`: linked artifacts, bins uplifted.
    Build,
    /// `xqua test`: linked artifacts, bins uplifted, test binaries and doctests executed.
    Test,
}

impl Mode {
    /// `check`, `build`, or `test`.
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Check => "check",
            Mode::Build => "build",
            Mode::Test => "test",
        }
    }
}
