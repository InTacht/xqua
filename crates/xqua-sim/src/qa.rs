use std::{cell::RefCell, rc::Rc};

use xqua_rs::{AssertionKind, Clock};

use crate::runner::{SimContext, SimError, SimHarness, check};

struct QaHarness {
    log: Rc<RefCell<Vec<u8>>>,
    last_mono: u64,
}

impl SimHarness for QaHarness {
    fn setup(&mut self, ctx: &mut SimContext) {
        ctx.assertions
            .declare("mono_non_decreasing", AssertionKind::Always)
            .expect("declare mono");
        ctx.assertions
            .declare("task_order", AssertionKind::Always)
            .expect("declare order");
        ctx.assertions
            .declare("task_completion", AssertionKind::Sometimes)
            .expect("declare completion");
        // The delays come from the seeded RNG, so each seed schedules its own
        // pair and a replay of the seed must draw the same stream.
        let early_ns = 1 + ctx.kernel.rng.gen_range_u64(0..2);
        let late_ns = early_ns + 1 + ctx.kernel.rng.gen_range_u64(0..2);
        let late = Rc::clone(&self.log);
        ctx.kernel
            .scheduler
            .schedule_after_ns(late_ns, move |_clock| {
                late.borrow_mut().push(2);
            });
        let early = Rc::clone(&self.log);
        ctx.kernel
            .scheduler
            .schedule_after_ns(early_ns, move |_clock| {
                early.borrow_mut().push(1);
            });
    }

    fn step(&mut self, ctx: &mut SimContext, _tick: u64) -> Result<(), SimError> {
        let mono = ctx.kernel.scheduler.clock().base().mono_now().0;
        let advanced = mono >= self.last_mono;
        self.last_mono = mono;
        check(
            ctx,
            "mono_non_decreasing",
            AssertionKind::Always,
            advanced,
            "clock moved backward",
        )?;
        let log = self.log.borrow().clone();
        let order_ok =
            log.len() <= 2 && log.iter().zip([1u8, 2]).all(|(got, expect)| *got == expect);
        check(
            ctx,
            "task_order",
            AssertionKind::Always,
            order_ok,
            "delayed tasks ran out of order",
        )?;
        if log == [1, 2] {
            check(
                ctx,
                "task_completion",
                AssertionKind::Sometimes,
                true,
                "delayed tasks completed",
            )?;
        }
        Ok(())
    }
}

pub fn default_smoke_harness() -> impl SimHarness {
    QaHarness {
        log: Rc::new(RefCell::new(Vec::new())),
        last_mono: 0,
    }
}
