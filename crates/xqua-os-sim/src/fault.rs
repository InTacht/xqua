//! `SimFaults`: the xqua `Failpoints` seam over `xqua_rs::StaticFaultSchedule`.

use std::{collections::BTreeMap, io, sync::Mutex};

use xqua_os::{Failpoints, Fault};
use xqua_rs::{FaultKind, FaultSchedule, ScheduledFault, SimRng, SimSeed, StaticFaultSchedule};

struct Inner {
    schedule: StaticFaultSchedule,
    rng: SimRng,
    step: u64,
    counts: BTreeMap<String, usize>,
    armed: BTreeMap<(String, usize), Fault>,
}

/// Named failpoints with per-occurrence arming plus a step schedule.
pub struct SimFaults {
    inner: Mutex<Inner>,
}

impl SimFaults {
    /// No armed faults.
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                schedule: StaticFaultSchedule::new(),
                rng: SimRng::new(SimSeed(1)),
                step: 0,
                counts: BTreeMap::new(),
                armed: BTreeMap::new(),
            }),
        }
    }

    /// Crash on the `occurrence`th check of `point` (1-based).
    pub fn crash_on(&self, point: &str, occurrence: usize) {
        self.inner
            .lock()
            .expect("faults")
            .armed
            .insert((point.to_string(), occurrence), Fault::Crash);
    }

    /// Return an I/O fault on the `occurrence`th check of `point`.
    pub fn io_on(&self, point: &str, occurrence: usize, kind: io::ErrorKind) {
        self.inner
            .lock()
            .expect("faults")
            .armed
            .insert((point.to_string(), occurrence), Fault::Io(kind));
    }

    /// Crash when the global check counter reaches `step` while checking
    /// `point`, through the xqua-rs static schedule.
    pub fn schedule_crash(&self, step: u64, point: &str) {
        self.inner
            .lock()
            .expect("faults")
            .schedule
            .push(ScheduledFault {
                trigger_step: step,
                kind: FaultKind::Custom {
                    tag: point.to_string(),
                },
            });
    }

    /// How many times `point` has been checked.
    pub fn count(&self, point: &str) -> usize {
        self.inner
            .lock()
            .expect("faults")
            .counts
            .get(point)
            .copied()
            .unwrap_or(0)
    }
}

impl Default for SimFaults {
    fn default() -> Self {
        Self::new()
    }
}

impl Failpoints for SimFaults {
    fn check(&self, point: &str) -> Result<(), Fault> {
        let mut inner = self.inner.lock().expect("faults");
        let count = {
            let counter = inner.counts.entry(point.to_string()).or_insert(0);
            *counter += 1;
            *counter
        };
        if let Some(fault) = inner.armed.remove(&(point.to_string(), count)) {
            return Err(fault);
        }
        inner.step += 1;
        let step = inner.step;
        let Inner { schedule, rng, .. } = &mut *inner;
        let faults = schedule.poll_faults(step, rng);
        for fault in faults {
            if let FaultKind::Custom { tag } = fault
                && tag == point
            {
                return Err(Fault::Crash);
            }
        }
        Ok(())
    }
}
