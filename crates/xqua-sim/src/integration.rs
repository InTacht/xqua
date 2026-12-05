use xqua_rs::{
    AssertionKind, EndpointId, FaultKind, FrameTransport, ScheduledFault, StaticFaultSchedule,
};

use crate::runner::{SimContext, SimError, SimHarness, check, io_step};

struct IntegrationHarness {
    delivered: bool,
    /// The frame sent after the heal, drawn from the seeded RNG.
    payload: [u8; 8],
}

impl SimHarness for IntegrationHarness {
    fn setup(&mut self, ctx: &mut SimContext) {
        ctx.assertions
            .declare("frame_integrity", AssertionKind::Always)
            .expect("declare integrity");
        ctx.assertions
            .declare("post_heal_delivery", AssertionKind::Sometimes)
            .expect("declare delivery");
        let mut faults = StaticFaultSchedule::new();
        faults.push(ScheduledFault {
            trigger_step: 0,
            kind: FaultKind::NetPartition {
                a: "n0".to_string(),
                b: "n1".to_string(),
                partitioned: true,
            },
        });
        faults.push(ScheduledFault {
            trigger_step: 1,
            kind: FaultKind::NetPartition {
                a: "n0".to_string(),
                b: "n1".to_string(),
                partitioned: false,
            },
        });
        ctx.faults = Box::new(faults);
        self.payload = ctx.kernel.rng.next_u64().to_le_bytes();
    }

    fn step(&mut self, ctx: &mut SimContext, tick: u64) -> Result<(), SimError> {
        let n0 = EndpointId("n0".to_string());
        let n1 = EndpointId("n1".to_string());
        if tick == 0 {
            ctx.kernel
                .net
                .send_frame(&n0, &n1, b"blocked")
                .map_err(|source| io_step(ctx, "integration", tick, source))?;
            let frames = ctx
                .net
                .poll_frames(&n1)
                .map_err(|source| io_step(ctx, "integration", tick, source))?;
            check(
                ctx,
                "frame_integrity",
                AssertionKind::Always,
                frames.is_empty(),
                "frame delivered during partition",
            )?;
            return Ok(());
        }
        if self.delivered {
            return Ok(());
        }
        ctx.kernel
            .net
            .send_frame(&n0, &n1, &self.payload)
            .map_err(|source| io_step(ctx, "integration", tick, source))?;
        let frames = ctx
            .net
            .poll_frames(&n1)
            .map_err(|source| io_step(ctx, "integration", tick, source))?;
        let good = frames.len() == 1 && frames[0].payload == self.payload && frames[0].from == n0;
        check(
            ctx,
            "frame_integrity",
            AssertionKind::Always,
            good,
            "payload mismatch after heal",
        )?;
        if good {
            check(
                ctx,
                "post_heal_delivery",
                AssertionKind::Sometimes,
                true,
                "delivered after heal",
            )?;
            self.delivered = true;
        }
        Ok(())
    }
}

pub fn default_smoke_harness() -> impl SimHarness {
    IntegrationHarness {
        delivered: false,
        payload: [0; 8],
    }
}
