//! Loses the power at every point of a piece of work.

use std::{fmt::Debug, path::PathBuf};

use crate::{SimFs, Suffix};

/// One way in which the power was lost.
#[derive(Debug)]
pub struct Crash {
    /// The changes that were made before.
    pub step: u64,
    /// The work had reported success.
    pub finished: bool,
    /// The interval between barriers that the drive was working on.
    pub interval: u64,
    /// The undecided entries that the drive has.
    pub kept: Vec<PathBuf>,
    /// What is left of bytes that were not synced.
    pub bytes: Suffix,
}

/// Run `work` on what `setup` leaves, lose the power after each of its changes in
/// every way that a drive with a cache allows, and give the rest to `check`. Of the
/// entries that the drive may have or not, it has none, all, or one.
pub fn crash_everywhere<E: Debug>(
    setup: impl Fn(&SimFs),
    work: impl Fn(&SimFs) -> Result<(), E>,
    check: impl Fn(&SimFs, &Crash),
) {
    // Up to a crash after `step` changes, or until the work is done.
    let run = |step: Option<u64>| {
        let fs = SimFs::new();
        setup(&fs);
        let before = fs.steps();
        if let Some(step) = step {
            fs.stop_after(step);
        }
        let result = work(&fs);
        assert!(step.is_some() || result.is_ok(), "{result:?}");
        fs.restart();
        (fs.steps() - before, fs)
    };
    let (steps, _) = run(None);
    assert!(steps > 0, "the work changes nothing");
    for step in (0..steps).map(Some).chain([None]) {
        for interval in run(step).1.intervals() {
            let undecided = run(step).1.undecided(interval).len();
            for choice in 0..undecided + 2 {
                for bytes in [Suffix::Keep, Suffix::Zero, Suffix::Drop] {
                    let (_, fs) = run(step);
                    // Names of temporary files differ from run to run.
                    let mut kept = fs.undecided(interval);
                    if choice < undecided {
                        kept = vec![kept.swap_remove(choice)];
                    } else if choice == undecided {
                        kept.clear();
                    }
                    fs.power_loss_in(
                        interval,
                        |path| kept.iter().any(|kept| kept == path),
                        |_, _| bytes.clone(),
                    );
                    let crash = Crash {
                        step: step.unwrap_or(steps),
                        finished: step.is_none(),
                        interval,
                        kept,
                        bytes,
                    };
                    check(&fs, &crash);
                }
            }
        }
    }
}
