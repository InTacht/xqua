//! The executable this process started from, and how to start it again.

use std::{
    io,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

static SELF_EXE: OnceLock<SelfExe> = OnceLock::new();

/// The running program. Linux pins it through `/proc/self/exe`; elsewhere it is
/// a path whose file is compared with the one seen at the start.
pub struct SelfExe {
    path: Option<PathBuf>,
    #[cfg(not(target_os = "linux"))]
    started: Option<crate::FileStat>,
    unchanged: AtomicBool,
}

/// Capture the running executable on the first call, which `main` makes before
/// anything else.
pub fn self_exe() -> &'static SelfExe {
    SELF_EXE.get_or_init(|| {
        let path = std::env::current_exe().ok();
        SelfExe {
            #[cfg(not(target_os = "linux"))]
            started: path.as_deref().and_then(stat_target),
            path,
            unchanged: AtomicBool::new(false),
        }
    })
}

/// The captured executable, or `None` in a process that is not `xqua` itself
/// (a library test).
#[cfg(unix)]
pub(crate) fn captured() -> Option<&'static SelfExe> {
    SELF_EXE.get()
}

#[cfg(not(target_os = "linux"))]
fn stat_target(path: &Path) -> Option<crate::FileStat> {
    let path = std::fs::canonicalize(path).ok()?;
    crate::file_stat(&path).ok().flatten()
}

impl SelfExe {
    /// The path at the start, for names, messages and location checks only.
    pub fn startup_path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// From now on, refuse to start the program again when its file differs in
    /// any way from the one this process started from. Linux needs no check.
    pub fn require_unchanged(&self) {
        self.unchanged.store(true, Ordering::Relaxed);
    }

    /// A path that executes the running program, never a file that has taken
    /// its place on disk.
    #[cfg(target_os = "linux")]
    pub fn program(&self) -> io::Result<PathBuf> {
        Ok(PathBuf::from("/proc/self/exe"))
    }

    /// `ceiling: without /proc/self/exe the file is checked, then executed by
    /// path, so a swap between the two is not seen, revisit: when macOS can
    /// execute an open descriptor`.
    /// `ceiling: on Windows only native tasks make the check, because a running
    /// program can be renamed and another file put at its path, revisit: when
    /// the daemon start verifies the file it launches`.
    #[cfg(not(target_os = "linux"))]
    pub fn program(&self) -> io::Result<PathBuf> {
        let path = self
            .path
            .as_ref()
            .ok_or_else(|| io::Error::other("the path of the running program is unknown"))?;
        let strict = self.unchanged.load(Ordering::Relaxed);
        let now = stat_target(path);
        let same = match (&self.started, &now) {
            (Some(old), Some(now)) if strict => old == now,
            (Some(old), Some(now)) => (old.dev, old.ino) == (now.dev, now.ino),
            _ => false,
        };
        if same || (cfg!(windows) && !strict) {
            return Ok(path.clone());
        }
        Err(io::Error::other(if strict {
            "native.exe_changed: the running xqua binary was replaced or changed; run the command again"
        } else {
            "supervisor.replaced: the running xqua binary was replaced or removed; run the command again (and `xqua daemon stop` if a daemon is running)"
        }))
    }
}

/// A command that starts this same program again.
pub fn self_command() -> io::Result<Command> {
    let exe = self_exe();
    #[cfg_attr(windows, allow(unused_mut))]
    let mut command = Command::new(exe.program()?);
    #[cfg(unix)]
    if let Some(path) = exe.startup_path() {
        std::os::unix::process::CommandExt::arg0(&mut command, path);
    }
    Ok(command)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_starts_this_executable() {
        let exe = self_exe();
        exe.require_unchanged();
        let program = exe.program().expect("program");
        assert_eq!(
            std::fs::canonicalize(program).expect("program path"),
            std::fs::canonicalize(exe.startup_path().expect("startup path")).expect("startup")
        );
    }
}
