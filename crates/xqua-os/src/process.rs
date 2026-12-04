//! Process trees. A spawned tree gets its own group on Unix and a kill-on-close
//! Job Object on Windows, so killing the tree stops every descendant.
//!
//! An action tree is spawned behind an intermediate supervisor that is the
//! group leader. On Unix the requester holds a death pipe to it; when the
//! requester dies the supervisor kills the whole group, so no descendant can
//! outlive the requester and keep the inherited action lock.

use std::{
    collections::BTreeMap,
    io,
    path::Path,
    process::{Command, ExitStatus},
};

/// A command and its exact environment, to be run behind a supervisor.
pub struct SupervisedCommand<'a> {
    /// Full argv; `argv[0]` is the invoked name passed to `arg0`.
    pub argv: &'a [String],
    /// The resolved executable path.
    pub tool_path: &'a Path,
    /// Working directory for the command.
    pub cwd: &'a Path,
    /// Exact environment; the supervisor inherits it for the command.
    pub env: &'a BTreeMap<String, String>,
    /// The binary re-executed in supervisor mode (`xqua` or `xquad`).
    pub supervisor: &'a Path,
    /// Descriptors the supervisor and the command inherit (the action lock,
    /// and a shared-store claim), made inheritable in the child only.
    pub inherit: &'a [&'a std::fs::File],
}

/// A child process plus the group or job that owns its descendants.
pub struct ProcessTree {
    inner: crate::sys::SysChild,
}

impl ProcessTree {
    /// Spawn `cmd` as a new process tree.
    pub fn spawn(cmd: &mut Command) -> io::Result<Self> {
        Ok(Self {
            inner: crate::sys::SysChild::spawn(cmd)?,
        })
    }

    /// Spawn `spec` behind an intermediate supervisor.
    ///
    /// On Unix the supervisor is the group leader and the returned tree holds
    /// the write end of a death pipe: killing the requester kills the whole
    /// group. On Windows the caller's Job Object already has kill-on-close
    /// semantics, so the command is spawned directly.
    pub fn spawn_supervised(spec: &SupervisedCommand<'_>) -> io::Result<Self> {
        if spec.argv.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an action needs a non-empty argv",
            ));
        }
        #[cfg(unix)]
        {
            Ok(Self {
                inner: crate::sys::SysChild::spawn_supervised(spec)?,
            })
        }
        #[cfg(not(unix))]
        {
            let mut cmd = Command::new(spec.tool_path);
            cmd.args(&spec.argv[1..])
                .current_dir(spec.cwd)
                .env_clear()
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            for (name, value) in spec.env {
                cmd.env(name, value);
            }
            for file in spec.inherit {
                crate::sys::inherit_in_child(&mut cmd, file);
            }
            Self::spawn(&mut cmd)
        }
    }

    /// The direct child process id, which is the group leader for a supervised
    /// tree.
    pub fn id(&self) -> u32 {
        self.inner.id()
    }

    /// Take the piped standard output, when stdout was piped.
    pub fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.inner.take_stdout()
    }

    /// Take the piped standard error, when stderr was piped.
    pub fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
        self.inner.take_stderr()
    }

    /// Non-blocking wait.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.inner.try_wait()
    }

    /// Blocking wait.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        self.inner.wait()
    }

    /// Kill the whole tree.
    pub fn kill(&mut self) -> io::Result<()> {
        self.inner.kill_tree()
    }
}
