//! Read-only probe spawns, which bypass the write-ahead barrier.

use std::{
    io,
    process::{Command, Output},
};

/// Run a read-only probe (`rustc --print`, `cc --version`, `rustup which`)
/// and collect its output. A probe changes nothing a crash could lose, so it
/// is exempt from the write-ahead barrier; anything that builds, writes, or
/// links goes through the scheduler instead.
pub fn spawn_probe(command: &mut Command) -> io::Result<Output> {
    #[cfg(windows)]
    {
        use std::process::Stdio;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = crate::sys::spawn_serialized(command)?;
        child.wait_with_output()
    }
    #[cfg(not(windows))]
    {
        command.output()
    }
}
