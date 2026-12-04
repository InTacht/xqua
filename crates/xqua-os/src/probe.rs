//! Read-only probe spawns (spec `xqua-phase2qb.md` section 4.4).

use std::{
    io,
    process::{Command, Output},
};

/// Run a read-only probe (`rustc --print`, `cc --version`, `rustup which`)
/// and collect its output. A probe changes nothing a crash could lose, so it
/// is exempt from the write-ahead barrier; anything that builds, writes, or
/// links goes through the scheduler instead.
pub fn spawn_probe(command: &mut Command) -> io::Result<Output> {
    command.output()
}
