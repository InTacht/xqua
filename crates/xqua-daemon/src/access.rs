//! The secret that proves a client may use the daemon.
//!
//! A request names its own sandbox policy, so the daemon must not serve a
//! process that runs in an xqua sandbox. A client proves that it does not by
//! sending the content of a file that no sandbox may read. See
//! `xqua_os::protect_home` for policies that would cover the file.

use std::{io::Read, path::PathBuf};

use xqua_home::Home;
use xqua_os::{Error, Result};

const HEX_LEN: usize = 64;

/// The secret of one daemon start. It has no `Debug`, so it cannot reach a log.
pub(crate) struct AccessSecret(String);

fn path(home: &Home) -> PathBuf {
    home.run_dir().join(xqua_os::DAEMON_SECRET)
}

fn remove(home: &Home) -> std::io::Result<()> {
    match std::fs::remove_file(path(home)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Why the daemon stays off for this home, if it does.
pub(crate) fn check_home(home: &Home) -> Result<()> {
    if xqua_os::home_exposed(home.root()) {
        return Err(Error::operational(
            "daemon.home_exposed",
            format!(
                "a sandboxed process may read {}, so no daemon runs there; see run/sandbox-readable in it",
                home.root().display()
            ),
        ));
    }
    Ok(())
}

/// The secret on disk. `None` when it is missing or not a secret.
pub(crate) fn read(home: &Home) -> Option<String> {
    let file = xqua_os::open_read_nonblocking(&path(home)).ok()?;
    let mut text = String::new();
    file.take(HEX_LEN as u64 + 1)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() == HEX_LEN).then_some(text)
}

impl AccessSecret {
    /// Replace the secret of an earlier daemon. The caller holds the daemon
    /// locks and does not serve yet.
    pub(crate) fn create(home: &Home) -> Result<Self> {
        let io = |error| Error::from_io("daemon.secret", error);
        let secret = Self(format!(
            "{}{}",
            xqua_os::random_16_hex().map_err(io)?,
            xqua_os::random_16_hex().map_err(io)?
        ));
        remove(home).map_err(io)?;
        xqua_os::create_private_file(&path(home), secret.0.as_bytes()).map_err(io)?;
        if let Err(error) = check_home(home) {
            let _ = remove(home);
            return Err(error);
        }
        Ok(secret)
    }

    /// False once the home was closed to daemons or the file was removed.
    pub(crate) fn is_current(&self, home: &Home) -> bool {
        check_home(home).is_ok() && read(home).is_some_and(|text| self.matches(&text))
    }

    /// Compare without an early exit, so timing tells nothing about the secret.
    pub(crate) fn matches(&self, presented: &str) -> bool {
        presented.len() == self.0.len()
            && std::hint::black_box(
                presented
                    .bytes()
                    .zip(self.0.bytes())
                    .fold(0, |diff, (a, b)| diff | (a ^ b)),
            ) == 0
    }

    /// Delete the file when the daemon stops.
    pub(crate) fn retire(&self, home: &Home) {
        let _ = remove(home);
    }
}
