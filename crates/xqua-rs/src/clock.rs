use std::{
    collections::BTreeMap,
    fmt,
    sync::{
        Arc,
        atomic::{AtomicI64, AtomicU64, Ordering},
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};

pub const VIRTUAL_CLOCK_ENV: &str = "XQUA_VIRTUAL_CLOCK_MS";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MonoNanos(pub u64);

impl MonoNanos {
    pub fn from_duration(duration: std::time::Duration) -> Self {
        Self(u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX))
    }

    pub fn as_duration(self) -> std::time::Duration {
        std::time::Duration::from_nanos(self.0)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WallMillis(pub u64);

pub trait Clock: Send + Sync + std::fmt::Debug {
    fn mono_now(&self) -> MonoNanos;
    fn wall_now(&self) -> WallMillis;
}

#[derive(Debug)]
pub struct OsClock {
    mono_base: Instant,
}

impl OsClock {
    pub fn new() -> Self {
        Self {
            mono_base: Instant::now(),
        }
    }
}

impl Default for OsClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for OsClock {
    fn mono_now(&self) -> MonoNanos {
        MonoNanos(self.mono_base.elapsed().as_nanos() as u64)
    }

    fn wall_now(&self) -> WallMillis {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        WallMillis(ms)
    }
}

#[derive(Debug)]
pub struct SimClock {
    mono_ns: AtomicU64,
    wall_base_ms: AtomicU64,
    wall_skew_ms: AtomicI64,
}

impl SimClock {
    pub fn new() -> Self {
        Self {
            mono_ns: AtomicU64::new(0),
            wall_base_ms: AtomicU64::new(0),
            wall_skew_ms: AtomicI64::new(0),
        }
    }

    pub fn with_wall_base_ms(wall_base_ms: u64) -> Self {
        let clock = Self::new();
        clock.wall_base_ms.store(wall_base_ms, Ordering::Release);
        clock
    }

    pub(crate) fn from_virtual_clock_str(raw: &str) -> Option<Self> {
        let ms = raw.trim().parse::<u64>().ok()?;
        Some(Self::with_wall_base_ms(ms))
    }

    /// Construct a `SimClock` seeded from `XQUA_VIRTUAL_CLOCK_MS` when set to
    /// a valid `u64` millisecond timestamp.
    pub fn from_virtual_clock_env() -> Option<Self> {
        let raw = std::env::var(VIRTUAL_CLOCK_ENV).ok()?;
        Self::from_virtual_clock_str(&raw)
    }

    /// Construct a `SimClock` seeded from `XQUA_VIRTUAL_CLOCK_MS`, or `0` if
    /// unset or invalid.
    pub fn from_virtual_clock_env_or_default() -> Self {
        Self::from_virtual_clock_env().unwrap_or_default()
    }

    /// Strictly non-decreasing. `delta_ns == 0` leaves the clock unchanged.
    pub fn advance_ns(&self, delta_ns: u64) -> MonoNanos {
        let mut cur = self.mono_ns.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_add(delta_ns);
            match self
                .mono_ns
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return MonoNanos(next),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Perturbs wall time only. The resulting wall reading saturates at 0.
    pub fn set_wall_skew_ms(&self, skew_ms: i64) {
        self.wall_skew_ms.store(skew_ms, Ordering::Release);
    }
}

impl Default for SimClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SimClock {
    fn mono_now(&self) -> MonoNanos {
        MonoNanos(self.mono_ns.load(Ordering::Acquire))
    }

    fn wall_now(&self) -> WallMillis {
        let base = self.wall_base_ms.load(Ordering::Acquire);
        let skew = self.wall_skew_ms.load(Ordering::Acquire);
        let wall = if skew >= 0 {
            base.saturating_add(skew as u64)
        } else {
            base.saturating_sub(skew.unsigned_abs())
        };
        WallMillis(wall)
    }
}

/// Per-node virtual clocks stepped in lockstep, with a shared base clock the
/// network uses for delivery order.
#[derive(Debug)]
pub struct SimClusterClock {
    base: Arc<SimClock>,
    nodes: BTreeMap<String, Arc<SimClock>>,
    max_skew_ms: i64,
}

impl SimClusterClock {
    pub fn new(max_skew_ms: i64) -> Self {
        // Negative bounds are magnitudes. `i64::MIN` saturates instead of panicking.
        Self {
            base: Arc::new(SimClock::new()),
            nodes: BTreeMap::new(),
            max_skew_ms: max_skew_ms.checked_abs().unwrap_or(i64::MAX),
        }
    }

    pub fn base(&self) -> Arc<SimClock> {
        Arc::clone(&self.base)
    }

    pub fn ensure(&mut self, id: &str) -> Arc<SimClock> {
        if let Some(clock) = self.nodes.get(id) {
            return Arc::clone(clock);
        }
        let clock = Arc::new(SimClock::new());
        self.nodes.insert(id.to_string(), Arc::clone(&clock));
        clock
    }

    pub fn tick_all(&self, delta_ns: u64) {
        self.base.advance_ns(delta_ns);
        for clock in self.nodes.values() {
            clock.advance_ns(delta_ns);
        }
    }

    /// Wall skew is clamped to the cluster bound and never moves `MonoNanos`.
    pub fn inject_skew(&mut self, id: &str, skew_ms: i64) -> WallMillis {
        let bound = self.max_skew_ms;
        let skew = skew_ms.clamp(-bound, bound);
        let clock = self.ensure(id);
        let mono_before = clock.mono_now();
        clock.set_wall_skew_ms(skew);
        assert_eq!(clock.mono_now(), mono_before);
        clock.wall_now()
    }

    pub fn mono(&self, id: &str) -> Option<MonoNanos> {
        self.nodes.get(id).map(|clock| clock.mono_now())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElapsedError {
    pub deadline: MonoNanos,
    pub observed: MonoNanos,
}

impl fmt::Display for ElapsedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "deadline elapsed: deadline={} observed={}",
            self.deadline.0, self.observed.0
        )
    }
}

impl std::error::Error for ElapsedError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Deadline {
    pub at: MonoNanos,
}

impl Deadline {
    pub fn after_ns(now: MonoNanos, timeout_ns: u64) -> Self {
        Self {
            at: MonoNanos(now.0.saturating_add(timeout_ns)),
        }
    }

    pub fn is_expired(&self, now: MonoNanos) -> bool {
        now >= self.at
    }

    pub fn check(&self, now: MonoNanos) -> Result<(), ElapsedError> {
        if now >= self.at {
            Err(ElapsedError {
                deadline: self.at,
                observed: now,
            })
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidPeriodError;

impl fmt::Display for InvalidPeriodError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("period_ns must be non-zero")
    }
}

impl std::error::Error for InvalidPeriodError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissedTickPolicy {
    Burst,
    Delay,
    Skip,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimInterval {
    next_due_ns: u64,
    period_ns: u64,
    policy: MissedTickPolicy,
}

impl SimInterval {
    pub fn try_new(
        start_at: MonoNanos,
        period_ns: u64,
        policy: MissedTickPolicy,
    ) -> Result<Self, InvalidPeriodError> {
        if period_ns == 0 {
            return Err(InvalidPeriodError);
        }
        Ok(Self {
            next_due_ns: start_at.0,
            period_ns,
            policy,
        })
    }

    pub fn at(
        start_at: MonoNanos,
        period: std::time::Duration,
        policy: MissedTickPolicy,
    ) -> Result<Self, InvalidPeriodError> {
        let period_ns = u64::try_from(period.as_nanos()).unwrap_or(u64::MAX);
        Self::try_new(start_at, period_ns, policy)
    }

    pub fn next_due(&self) -> MonoNanos {
        MonoNanos(self.next_due_ns)
    }

    pub fn poll_tick(&mut self, now: MonoNanos) -> Option<MonoNanos> {
        if now.0 < self.next_due_ns {
            return None;
        }
        let fired = MonoNanos(self.next_due_ns);
        self.next_due_ns = match self.policy {
            MissedTickPolicy::Burst => self.next_due_ns.saturating_add(self.period_ns),
            MissedTickPolicy::Delay => now.0.saturating_add(self.period_ns),
            MissedTickPolicy::Skip => {
                let missed = (now.0 - self.next_due_ns) / self.period_ns + 1;
                self.next_due_ns
                    .saturating_add(missed.saturating_mul(self.period_ns))
            }
        };
        Some(fired)
    }
}

#[derive(Clone, Debug)]
pub struct TimeHandle {
    clock: Arc<SimClock>,
}

impl TimeHandle {
    pub fn new(clock: Arc<SimClock>) -> Self {
        Self { clock }
    }

    pub fn now(&self) -> MonoNanos {
        self.clock.mono_now()
    }

    pub fn wall_now(&self) -> WallMillis {
        self.clock.wall_now()
    }

    pub fn deadline_after(&self, duration: std::time::Duration) -> Deadline {
        Deadline::after_ns(self.now(), MonoNanos::from_duration(duration).0)
    }

    pub fn advance(&self, duration: std::time::Duration) -> MonoNanos {
        self.clock.advance_ns(MonoNanos::from_duration(duration).0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sim_clock_mono_never_moves_backward_and_wall_skew_saturates() {
        let clock = SimClock::with_wall_base_ms(1_000);
        assert_eq!(clock.advance_ns(0), MonoNanos(0));
        assert_eq!(clock.advance_ns(5), MonoNanos(5));
        assert_eq!(clock.advance_ns(1), MonoNanos(6));
        assert_eq!(clock.mono_now(), MonoNanos(6));
        clock.set_wall_skew_ms(-50);
        assert_eq!(clock.wall_now(), WallMillis(950));
        clock.set_wall_skew_ms(-10_000);
        assert_eq!(clock.wall_now(), WallMillis(0));
        clock.set_wall_skew_ms(7);
        assert_eq!(clock.wall_now(), WallMillis(1_007));
        assert_eq!(clock.mono_now(), MonoNanos(6));
    }

    #[test]
    fn tick_is_lockstep_and_skew_is_bounded() {
        let mut cluster = SimClusterClock::new(50);
        cluster.ensure("a");
        cluster.ensure("b");
        cluster.tick_all(25);
        assert_eq!(cluster.mono("a"), Some(MonoNanos(25)));
        assert_eq!(cluster.mono("b"), Some(MonoNanos(25)));
        assert_eq!(cluster.base().mono_now(), MonoNanos(25));
        assert_eq!(cluster.inject_skew("a", -1_000), WallMillis(0));
        assert_eq!(cluster.mono("a"), Some(MonoNanos(25)));
        assert_eq!(cluster.inject_skew("a", 1_000), WallMillis(50));
        cluster.tick_all(5);
        assert_eq!(cluster.mono("a"), Some(MonoNanos(30)));
        assert_eq!(cluster.mono("b"), Some(MonoNanos(30)));
    }

    #[test]
    fn negative_max_skew_is_a_magnitude() {
        let mut cluster = SimClusterClock::new(-50);
        assert_eq!(cluster.inject_skew("a", 1_000), WallMillis(50));
        assert_eq!(cluster.mono("a"), Some(MonoNanos(0)));
    }

    #[test]
    fn deadline_check_is_strictly_before_the_instant() {
        let deadline = Deadline::after_ns(MonoNanos(10), 5);
        assert_eq!(deadline.at, MonoNanos(15));
        assert!(!deadline.is_expired(MonoNanos(14)));
        assert!(deadline.check(MonoNanos(14)).is_ok());
        let at = deadline.check(MonoNanos(15)).unwrap_err();
        assert_eq!(
            at,
            ElapsedError {
                deadline: MonoNanos(15),
                observed: MonoNanos(15),
            }
        );
        let after = deadline.check(MonoNanos(16)).unwrap_err();
        assert_eq!(after.observed, MonoNanos(16));
        assert!(deadline.is_expired(MonoNanos(16)));
        assert!(at.to_string().contains("deadline elapsed"));
    }

    #[test]
    fn interval_burst_delay_and_skip_follow_nanosecond_boundaries() {
        assert!(SimInterval::try_new(MonoNanos(0), 0, MissedTickPolicy::Burst).is_err());

        let mut burst = SimInterval::try_new(MonoNanos(0), 10, MissedTickPolicy::Burst).unwrap();
        assert_eq!(burst.poll_tick(MonoNanos(0)), Some(MonoNanos(0)));
        assert_eq!(burst.next_due(), MonoNanos(10));
        assert_eq!(burst.poll_tick(MonoNanos(9)), None);
        assert_eq!(burst.poll_tick(MonoNanos(10)), Some(MonoNanos(10)));
        assert_eq!(burst.next_due(), MonoNanos(20));
        assert_eq!(burst.poll_tick(MonoNanos(25)), Some(MonoNanos(20)));
        assert_eq!(burst.next_due(), MonoNanos(30));
        assert_eq!(burst.poll_tick(MonoNanos(25)), None);

        let mut delay = SimInterval::try_new(MonoNanos(0), 10, MissedTickPolicy::Delay).unwrap();
        assert_eq!(delay.poll_tick(MonoNanos(25)), Some(MonoNanos(0)));
        assert_eq!(delay.next_due(), MonoNanos(35));
        assert_eq!(delay.poll_tick(MonoNanos(35)), Some(MonoNanos(35)));
        assert_eq!(delay.next_due(), MonoNanos(45));

        let mut skip = SimInterval::try_new(MonoNanos(0), 10, MissedTickPolicy::Skip).unwrap();
        assert_eq!(skip.poll_tick(MonoNanos(25)), Some(MonoNanos(0)));
        assert_eq!(skip.next_due(), MonoNanos(30));
        assert_eq!(skip.poll_tick(MonoNanos(30)), Some(MonoNanos(30)));
        assert_eq!(skip.next_due(), MonoNanos(40));
        assert_eq!(skip.poll_tick(MonoNanos(30)), None);
    }

    #[test]
    fn duration_helpers_time_handle_and_interval_at() {
        assert_eq!(
            MonoNanos::from_duration(std::time::Duration::from_nanos(25)),
            MonoNanos(25)
        );
        assert_eq!(
            MonoNanos(25).as_duration(),
            std::time::Duration::from_nanos(25)
        );
        let interval = SimInterval::at(
            MonoNanos(5),
            std::time::Duration::from_nanos(10),
            MissedTickPolicy::Burst,
        )
        .unwrap();
        assert_eq!(interval.next_due(), MonoNanos(5));
        assert!(
            SimInterval::at(
                MonoNanos(0),
                std::time::Duration::ZERO,
                MissedTickPolicy::Burst
            )
            .is_err()
        );
        let clock = Arc::new(SimClock::new());
        let handle = TimeHandle::new(Arc::clone(&clock));
        assert_eq!(handle.now(), MonoNanos(0));
        assert_eq!(
            handle.advance(std::time::Duration::from_nanos(8)),
            MonoNanos(8)
        );
        assert_eq!(handle.now(), MonoNanos(8));
        assert_eq!(
            handle.deadline_after(std::time::Duration::from_nanos(2)).at,
            MonoNanos(10)
        );
        assert_eq!(handle.wall_now(), WallMillis(0));
    }

    #[test]
    fn virtual_clock_env_parsing_and_default() {
        assert_eq!(VIRTUAL_CLOCK_ENV, "XQUA_VIRTUAL_CLOCK_MS");
        let parsed = SimClock::from_virtual_clock_str(" 1700000000123 ").expect("valid u64");
        assert_eq!(parsed.wall_now(), WallMillis(1_700_000_000_123));
        assert_eq!(parsed.mono_now(), MonoNanos(0));
        assert!(SimClock::from_virtual_clock_str("-5").is_none());
        assert!(SimClock::from_virtual_clock_str("not-a-number").is_none());
        assert!(SimClock::from_virtual_clock_str("").is_none());

        if std::env::var_os(VIRTUAL_CLOCK_ENV).is_none() {
            assert!(SimClock::from_virtual_clock_env().is_none());
            assert_eq!(
                SimClock::from_virtual_clock_env_or_default().wall_now(),
                WallMillis(0)
            );
        }
    }
}
