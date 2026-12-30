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

/// Standard I/O and process-group mode for [`SupervisedCommand`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SupervisedStdio {
    /// Stdin is `/dev/null`, stdout and stderr are piped, new process group on Unix.
    #[default]
    PipedNullStdin,
    /// Stdin is inherited, stdout and stderr are piped, new process group on Unix.
    PipedInheritStdin,
    /// Stdin, stdout, and stderr are inherited in the caller's foreground process group.
    InheritForeground,
}

/// A command and its exact environment, to be run behind a supervisor.
pub struct SupervisedCommand<'a> {
    /// Full argv; `argv[0]` is the invoked name passed to `arg0`.
    pub argv: &'a [String],
    /// The resolved executable path.
    pub tool_path: &'a Path,
    /// Working directory for the command.
    pub cwd: &'a Path,
    /// Exact environment of the command. The supervisor itself runs with an
    /// empty one, because it starts before the command is confined.
    pub env: &'a BTreeMap<String, String>,
    /// The binary re-executed in supervisor mode (`xqua` or `xquad`). Those two
    /// always re-execute themselves, whatever this path names by now.
    pub supervisor: &'a Path,
    /// Descriptors the supervisor and the command inherit (the action lock,
    /// and a shared-store claim), made inheritable in the child only.
    pub inherit: &'a [&'a std::fs::File],
    /// OS sandbox policy applied to the supervisor and the command. `None`
    /// spawns without a sandbox.
    pub sandbox: Option<&'a crate::sandbox::SandboxPolicy>,
    /// Paths the user granted on top of `sandbox`, which must then be active.
    pub grants: Option<&'a crate::PathGrants>,
    /// Standard I/O and foreground process-group mode.
    pub stdio: SupervisedStdio,
    /// Optional ReadPatch syscall tracing request. `None` runs without tracing.
    pub trace: Option<crate::readpatch::TraceRequest>,
    /// Optional canonical directory inside the engine dir to skip tracing during
    /// incremental builds (must contain zero symlinks; ignored if a symlink is created).
    pub trace_skip_dir: Option<&'a Path>,
    /// Optional second canonical directory inside the engine dir to skip tracing
    /// (e.g. local differential splicer cache; must contain zero symlinks).
    pub trace_skip_dir_extra: Option<&'a Path>,
    /// Prefer `SECCOMP_RET_USER_NOTIF` + `SYNC_WAKE_UP` on Linux x86_64 >= 6.6
    /// for repeatable native build units.
    pub trace_prefer_notify: bool,
}

/// A command with exact environment and stdio mode, spawned without an
/// intermediate supervisor.
pub struct DirectCommand<'a> {
    /// Full argv; `argv[0]` is passed as `arg0` on Unix when `invoked` is empty.
    pub argv: &'a [String],
    /// Resolved executable path.
    pub tool_path: &'a Path,
    /// Invoked binary name passed to `arg0` on Unix.
    pub invoked: &'a str,
    /// Working directory for the command.
    pub cwd: &'a Path,
    /// Exact environment (equivalent to `env_clear()` + inserting every pair).
    pub env: &'a BTreeMap<String, String>,
    /// File handles inherited by the child (e.g., action lock, shared-store claim).
    pub inherit: &'a [&'a std::fs::File],
    /// OS sandbox policy; `None` spawns without sandbox (`SandboxStatus::Off`).
    pub sandbox: Option<&'a crate::sandbox::SandboxPolicy>,
    /// Paths the user granted on top of `sandbox`, which must then be active.
    pub grants: Option<&'a crate::PathGrants>,
    /// Standard I/O and foreground process-group mode.
    pub stdio: SupervisedStdio,
}

/// A child process plus the group or job that owns its descendants.
pub struct ProcessTree {
    inner: crate::sys::SysChild,
    sandbox: crate::sandbox::SandboxStatus,
}

impl ProcessTree {
    /// Spawn `cmd` as a new process tree, with no sandbox.
    ///
    /// Callers needing piped stdio or `env_clear()` isolation on Windows must
    /// use [`ProcessTree::spawn_direct`] or [`ProcessTree::spawn_supervised_traced`].
    pub fn spawn(cmd: &mut Command) -> io::Result<Self> {
        Self::spawn_with_sandbox(cmd, Path::new(""), None)
    }

    /// Spawn `cmd` under `sandbox`. `tool_path` is the file the child executes.
    ///
    /// Where an own loopback fails after a good probe, this and the other functions
    /// that take a `Command` return the error, because the hooks of a `Command`
    /// cannot be taken back for a second start.
    ///
    /// Callers needing piped stdio or `env_clear()` isolation on Windows must
    /// use [`ProcessTree::spawn_direct`] or [`ProcessTree::spawn_supervised_traced`].
    pub fn spawn_with_sandbox(
        cmd: &mut Command,
        tool_path: &Path,
        sandbox: Option<&crate::sandbox::SandboxPolicy>,
    ) -> io::Result<Self> {
        Self::spawn_inner(cmd, tool_path, sandbox, None, &[], false, None)
    }

    /// Spawn `cmd` under `sandbox`, letting the child inherit `inherit`.
    /// On Windows handle inheritance is serialized under `SPAWN_INHERIT_LOCK`
    /// and reset before the lock is released.
    ///
    /// Callers needing piped stdio or `env_clear()` isolation on Windows must
    /// use [`ProcessTree::spawn_direct`] or [`ProcessTree::spawn_supervised_traced`].
    pub fn spawn_with_inherit(
        cmd: &mut Command,
        tool_path: &Path,
        sandbox: Option<&crate::sandbox::SandboxPolicy>,
        inherit: &[&std::fs::File],
    ) -> io::Result<Self> {
        Self::spawn_inner(cmd, tool_path, sandbox, None, inherit, false, None)
    }

    /// Spawn `cmd` in the caller's foreground process group under `sandbox`,
    /// without creating a new process group on Unix. `tool_path` is the file
    /// the child executes.
    ///
    /// Callers needing piped stdio or `env_clear()` isolation on Windows must
    /// use [`ProcessTree::spawn_direct`] or [`ProcessTree::spawn_supervised_traced`].
    pub fn spawn_foreground(
        cmd: &mut Command,
        tool_path: &Path,
        sandbox: Option<&crate::sandbox::SandboxPolicy>,
    ) -> io::Result<Self> {
        Self::spawn_inner(cmd, tool_path, sandbox, None, &[], true, None)
    }

    /// Spawn `cmd` in the caller's foreground process group under `sandbox`,
    /// letting the child inherit `inherit`.
    ///
    /// Callers needing piped stdio or `env_clear()` isolation on Windows must
    /// use [`ProcessTree::spawn_direct`] or [`ProcessTree::spawn_supervised_traced`].
    pub fn spawn_foreground_with_inherit(
        cmd: &mut Command,
        tool_path: &Path,
        sandbox: Option<&crate::sandbox::SandboxPolicy>,
        inherit: &[&std::fs::File],
    ) -> io::Result<Self> {
        Self::spawn_inner(cmd, tool_path, sandbox, None, inherit, true, None)
    }

    fn spawn_inner(
        cmd: &mut Command,
        tool_path: &Path,
        sandbox: Option<&crate::sandbox::SandboxPolicy>,
        grants: Option<&crate::PathGrants>,
        inherit: &[&std::fs::File],
        foreground: bool,
        failed: Option<crate::sandbox::LoopbackError>,
    ) -> io::Result<Self> {
        let prepared = match sandbox {
            Some(policy) => crate::sys::prepare_sandbox(policy, grants, tool_path, None, failed)?,
            None if grants.is_some() => return Err(crate::sys::grants_without_sandbox()),
            None => crate::sys::PreparedSandbox::inactive(),
        };
        let status = prepared.status();
        #[cfg(target_os = "linux")]
        if status.is_enforced() {
            crate::sys::close_unpassed(cmd);
        }
        prepared.install(cmd);
        let inner = crate::sys::SysChild::spawn_with_inherit(
            cmd,
            inherit,
            foreground,
            prepared.restrict_job(),
        )
        .map_err(|error| prepared.start_error(error))?;
        #[allow(clippy::drop_non_drop)]
        drop(prepared);
        Ok(Self {
            inner,
            sandbox: status,
        })
    }

    /// The sandbox status recorded for this tree.
    pub fn sandbox_status(&self) -> &crate::sandbox::SandboxStatus {
        &self.sandbox
    }

    /// Spawn a command directly with exact environment and stdio mode.
    pub fn spawn_direct(spec: &DirectCommand<'_>) -> io::Result<Self> {
        if spec.argv.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an action needs a non-empty argv",
            ));
        }
        #[cfg(unix)]
        return crate::sys::or_without_loopback(|failed| {
            use std::{os::unix::process::CommandExt, process::Stdio};

            // A new command for each start: the hooks of the first stay in it.
            let mut cmd = Command::new(spec.tool_path);
            let arg0 = if spec.invoked.is_empty() {
                &spec.argv[0]
            } else {
                spec.invoked
            };
            cmd.arg0(arg0)
                .args(&spec.argv[1..])
                .current_dir(spec.cwd)
                .env_clear();
            match spec.stdio {
                SupervisedStdio::PipedNullStdin => {
                    cmd.stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped());
                }
                SupervisedStdio::PipedInheritStdin => {
                    cmd.stdin(Stdio::inherit())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped());
                }
                SupervisedStdio::InheritForeground => {
                    cmd.stdin(Stdio::inherit())
                        .stdout(Stdio::inherit())
                        .stderr(Stdio::inherit());
                }
            }
            for (name, value) in spec.env {
                cmd.env(name, value);
            }
            Self::spawn_inner(
                &mut cmd,
                spec.tool_path,
                spec.sandbox,
                spec.grants,
                spec.inherit,
                spec.stdio == SupervisedStdio::InheritForeground,
                failed,
            )
        });
        #[cfg(windows)]
        {
            let prepared = match spec.sandbox {
                Some(policy) => {
                    crate::sys::prepare_sandbox(policy, spec.grants, spec.tool_path, None, None)?
                }
                None if spec.grants.is_some() => return Err(crate::sys::grants_without_sandbox()),
                None => crate::sys::PreparedSandbox::inactive(),
            };
            let status = prepared.status();
            let args: Vec<&std::ffi::OsStr> =
                spec.argv[1..].iter().map(std::ffi::OsStr::new).collect();
            let cwd = (!spec.cwd.as_os_str().is_empty()).then_some(spec.cwd);
            let win_spec = crate::sys::WinSpawnSpec {
                program: spec.tool_path.as_os_str(),
                args,
                cwd,
                env: crate::sys::EnvSpec::Exact(spec.env),
                inherit: spec.inherit,
                stdio: spec.stdio,
                restrict_job: prepared.restrict_job(),
            };
            let inner = crate::sys::SysChild::spawn_win(&win_spec)?;
            Ok(Self {
                inner,
                sandbox: status,
            })
        }
    }

    /// Spawn `spec` behind an intermediate supervisor.
    ///
    /// On Unix the supervisor is the group leader and the returned tree holds
    /// the write end of a death pipe: killing the requester kills the whole
    /// group. On Windows the caller's Job Object already has kill-on-close
    /// semantics, so the command is spawned directly.
    pub fn spawn_supervised(spec: &SupervisedCommand<'_>) -> io::Result<Self> {
        let (tree, _status, _trace) = Self::spawn_supervised_traced(spec)?;
        Ok(tree)
    }

    /// Spawn `spec` behind an intermediate supervisor, capturing a `ReadPatch`
    /// syscall trace when `spec.trace` is `Some` and mode is not `Off`.
    pub fn spawn_supervised_traced(
        spec: &SupervisedCommand<'_>,
    ) -> io::Result<(
        Self,
        crate::sandbox::SandboxStatus,
        crate::readpatch::TraceHandle,
    )> {
        if spec.argv.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an action needs a non-empty argv",
            ));
        }
        #[cfg(unix)]
        {
            let (inner, sandbox, trace) = crate::sys::SysChild::spawn_supervised_traced(spec)?;
            let status = sandbox.clone();
            Ok((Self { inner, sandbox }, status, trace))
        }
        #[cfg(not(unix))]
        {
            use crate::readpatch::{
                ReadPatchBackend, ReadPatchMode, TraceHandle, TraceOutcome, TraceRequest,
            };

            let trace_mode = spec.trace.map(|TraceRequest { mode, .. }| mode);
            if trace_mode == Some(ReadPatchMode::Require) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "readpatch.unsupported: seccomp-trace-v1 is only supported on Linux x86_64/aarch64; use --read-patch auto or --read-patch off",
                ));
            }
            let tree = Self::spawn_direct(&DirectCommand {
                argv: spec.argv,
                tool_path: spec.tool_path,
                invoked: &spec.argv[0],
                cwd: spec.cwd,
                env: spec.env,
                inherit: spec.inherit,
                sandbox: spec.sandbox,
                grants: spec.grants,
                stdio: spec.stdio,
            })?;
            let status = tree.sandbox_status().clone();
            let trace = if trace_mode == Some(ReadPatchMode::Auto) {
                TraceHandle::immediate(TraceOutcome::Untraced {
                    backend: ReadPatchBackend::Unsupported,
                    reason: format!(
                        "seccomp-trace-v1 is only supported on Linux x86_64/aarch64 (host: {}/{})",
                        std::env::consts::OS,
                        std::env::consts::ARCH
                    ),
                })
            } else {
                TraceHandle::off()
            };
            Ok((tree, status, trace))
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

    /// Blocking wait that also kills what the child left running in its tree. On
    /// Unix the group is signalled before the child is reaped, while its id
    /// cannot be reused. Not for a foreground child.
    pub fn wait_killing_leftovers(&mut self) -> io::Result<ExitStatus> {
        self.inner.wait_exited()?;
        let _ = self.kill();
        self.wait()
    }

    /// Kill the whole tree.
    pub fn kill(&mut self) -> io::Result<()> {
        self.inner.kill_tree()
    }
}

/// Signal a single process by id, for a foreground child that shares the
/// caller's process group.
pub fn kill_pid(pid: u32) -> io::Result<()> {
    crate::sys::kill_pid(pid)
}

/// Detached child handle returned by [`spawn_detached`].
pub struct DetachedChild {
    #[cfg(unix)]
    inner: std::process::Child,
    #[cfg(windows)]
    inner: crate::sys::WinDetachedChild,
}

impl DetachedChild {
    /// Non-blocking status poll.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.inner.try_wait()
    }

    /// OS process identifier.
    pub fn id(&self) -> u32 {
        self.inner.id()
    }
}

/// Spawn `command` detached from the caller's session or console with
/// stdin, stdout, and stderr redirected to null (and an isolated
/// `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` on Windows so caller pipes are never
/// inherited).
pub fn spawn_detached(command: &mut Command) -> io::Result<DetachedChild> {
    #[cfg(unix)]
    {
        use std::process::Stdio;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        crate::sys::configure_detached(command);
        let inner = command.spawn()?;
        Ok(DetachedChild { inner })
    }
    #[cfg(windows)]
    {
        let inner = crate::sys::spawn_detached(command)?;
        Ok(DetachedChild { inner })
    }
}
