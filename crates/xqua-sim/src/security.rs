use std::io::ErrorKind;

use xqua_rs::{AssertionKind, EndpointId, FrameTransport, MAX_FRAME_BYTES};

use crate::runner::{SimContext, SimError, SimHarness, check, io_step};

struct SecurityHarness {
    checked: bool,
}

impl SimHarness for SecurityHarness {
    fn setup(&mut self, ctx: &mut SimContext) {
        ctx.assertions
            .declare("oversize_rejected", AssertionKind::Always)
            .expect("declare reject");
        ctx.assertions
            .declare("oversize_accepted", AssertionKind::Unreachable)
            .expect("declare unreachable");
        ctx.assertions
            .declare("bounded_frame", AssertionKind::Sometimes)
            .expect("declare bounded");
    }

    fn step(&mut self, ctx: &mut SimContext, tick: u64) -> Result<(), SimError> {
        if self.checked {
            return Ok(());
        }
        self.checked = true;
        let n0 = EndpointId("n0".to_string());
        let n1 = EndpointId("n1".to_string());
        {
            let oversize = vec![0u8; MAX_FRAME_BYTES + 1];
            match ctx.kernel.net.send_frame(&n0, &n1, &oversize) {
                Err(err) if err.kind() == ErrorKind::InvalidData => {
                    check(
                        ctx,
                        "oversize_rejected",
                        AssertionKind::Always,
                        true,
                        "rejected",
                    )?;
                }
                Ok(()) => {
                    check(
                        ctx,
                        "oversize_accepted",
                        AssertionKind::Unreachable,
                        true,
                        "oversize frame was accepted",
                    )?;
                    check(
                        ctx,
                        "oversize_rejected",
                        AssertionKind::Always,
                        false,
                        "oversize frame was accepted",
                    )?;
                }
                Err(err) => {
                    check(
                        ctx,
                        "oversize_rejected",
                        AssertionKind::Always,
                        false,
                        &err.to_string(),
                    )?;
                }
            }
        }
        // A bounded frame of seeded bytes must pass where the oversize one
        // was refused.
        let bounded = ctx.kernel.rng.next_u64().to_le_bytes();
        ctx.kernel
            .net
            .send_frame(&n0, &n1, &bounded)
            .map_err(|source| io_step(ctx, "security", tick, source))?;
        let frames = ctx
            .net
            .poll_frames(&n1)
            .map_err(|source| io_step(ctx, "security", tick, source))?;
        let good = frames.iter().any(|frame| frame.payload == bounded);
        check(
            ctx,
            "bounded_frame",
            AssertionKind::Sometimes,
            good,
            "bounded frame accepted",
        )?;
        Ok(())
    }
}

pub fn default_smoke_harness() -> impl SimHarness {
    SecurityHarness { checked: false }
}
