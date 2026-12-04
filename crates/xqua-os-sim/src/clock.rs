//! `SimClock`: the xqua `Clock` seam over `xqua_rs::SimClock`.

use std::sync::atomic::{AtomicI64, Ordering};

use xqua_rs::{Clock as RsClock, SimClock as RsSimClock};

/// Virtual monotonic and wall clock.
pub struct SimClock {
    inner: RsSimClock,
    wall_offset_ms: AtomicI64,
}

impl SimClock {
    /// Start at the zero monotonic instant and a fixed wall epoch.
    pub fn new() -> Self {
        Self {
            inner: RsSimClock::with_wall_base_ms(1_700_000_000_000),
            wall_offset_ms: AtomicI64::new(0),
        }
    }

    /// Advance both clocks by `ns` nanoseconds.
    pub fn advance_ns(&self, ns: u64) {
        self.inner.advance_ns(ns);
        let delta = (ns / 1_000_000) as i64;
        let offset = self.wall_offset_ms.fetch_add(delta, Ordering::AcqRel) + delta;
        self.inner.set_wall_skew_ms(offset);
    }

    /// Advance both clocks by `ms` milliseconds.
    pub fn advance_ms(&self, ms: u64) {
        self.advance_ns(ms.saturating_mul(1_000_000));
    }
}

impl Default for SimClock {
    fn default() -> Self {
        Self::new()
    }
}

impl xqua_os::Clock for SimClock {
    fn mono_ns(&self) -> u64 {
        RsClock::mono_now(&self.inner).0
    }

    fn wall_ms(&self) -> u64 {
        RsClock::wall_now(&self.inner).0
    }
}
