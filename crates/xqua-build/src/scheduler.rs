//! The daemon-free scheduler.
//!
//! Honest guarantee: at most one concurrent execution per action key while any
//! member of the execution's process group holds the inherited action lock; a
//! finished or cancelled result is published at most once per key; a new
//! execution can start only after the entire group that held the lock is dead.
//! This is not "executes exactly once forever": if the supervisor dies before
//! writing a result, the next requester may execute once the group is dead.
//!
//! `ceiling: no fairness without daemon, revisit: when the daemon defaults on`;
//! `ceiling: result re-execution after supervisor death, revisit: when durable
//! supervision is required`.

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use xqua_cas::{BlobKey, Cas, canonical_json};
use xqua_home::Home;
use xqua_os::{
    Clock, Error, FileMode, Fs, Host, LockHandle, LockMode, ProcessTree, RankedFile,
    ReadPatchBackend, ReadPatchMode, ReadPatchStatus, Result, SandboxMode, SandboxPolicy,
    SandboxStatus, SupervisedStdio, TraceHandle, TraceOutcome, TraceRequest, TraceSetupErrorKind,
};

use crate::{
    action::{ActionKey, ActionSpec, Budget, ProcessOutcome, RelPath, build_key},
    readpatch::{
        CaptureClock, DirDigestResult, NormalizeConfig, ReadPatch, ReadPatchVerification,
        ReplayPolicy, collect_output_parent_stats, hash_dir_listing, hash_regular_file_blob,
        materialize_read_patch, read_patch_status_allows_replay, verify_read_patch,
    },
    result::{ResultRecord, load_result, store_result},
    tree::outputs_tree,
};

/// Set to `1` in every action's environment, outside the action key. A
/// `--via cargo` bridge that sees it refuses `conformance.nested_bridge`.
pub const IN_ACTION_ENV: &str = "XQUA_IN_ACTION";

/// Which output stream a chunk came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    /// Standard output.
    Stdout,
    /// Standard error.
    Stderr,
}

/// A live consumer of an action's output. The CLI writes to its own streams;
/// the daemon frames chunks to its client.
pub trait Sink: Send {
    /// Deliver one chunk.
    fn data(&mut self, stream: Stream, bytes: &[u8]);
}

/// A cancellation request shared with a running scheduler.
#[derive(Clone, Debug)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    /// A fresh, uncancelled token.
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    /// Request cancellation of the process tree.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// True when cancellation was requested.
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

impl Default for CancelToken {
    fn default() -> Self {
        Self::new()
    }
}

/// How a request waits for a job slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotWait {
    /// Wait until the home's `--lock-timeout` deadline, then exit 2
    /// `lock.timeout`.
    Deadline,
    /// Wait with no deadline until a slot frees or the request's cancel token
    /// is set; a cancelled wait starts no process and writes no result and
    /// returns `run.cancelled`. Requires `cancel: Some`.
    UntilCancelled,
}

/// The code a request cancelled while waiting for a slot returns. No process
/// started and no result was written.
pub const RUN_CANCELLED: &str = "run.cancelled";

/// One request to run an action.
pub struct RunRequest {
    /// The action to run.
    pub spec: ActionSpec,
    /// Absolute root the relative cwd and outputs are resolved against.
    pub workdir: PathBuf,
    /// Requesting session id.
    pub session: String,
    /// Checkout or worktree label.
    pub checkout: String,
    /// Ignore a stored result but still attach to a running execution.
    pub no_cache: bool,
    /// Cancellation handle, if the caller can cancel.
    pub cancel: Option<CancelToken>,
    /// How to wait for a job slot.
    pub slot_wait: SlotWait,
    /// Inherited environment beneath `spec.env`: it reaches the child but
    /// never the key or the record (the native engine forwards the caller's
    /// environment to rustc as cargo does).
    pub base_env: BTreeMap<String, String>,
    /// A fixed `TMPDIR` replacing the key-derived scratch (a shared engine
    /// unit's `<store>/scratch/<pre>`). Outside the key, like the default.
    pub scratch: Option<PathBuf>,
    /// Extra lock descriptors the supervisor group inherits beside the action
    /// lock (a shared-store claim), so the OS holds them until every member
    /// of the group is dead. `FD_CLOEXEC` is cleared in the child only.
    pub inherit: Vec<std::fs::File>,
    /// Output consumer.
    pub sink: Box<dyn Sink>,
    /// OS sandbox policy for this spawn. `None` does not sandbox and does not
    /// constrain cache replay.
    pub sandbox: Option<SandboxPolicy>,
    /// Input verification mode for this action. Defaults to `ReadPatchMode::Auto`.
    pub read_patch: ReadPatchMode,
    /// Additional absolute or root-relative paths to treat as allowed read-only
    /// external inputs (e.g., toolchain sysroot, engine dir) when materializing `ReadPatch`.
    pub read_patch_allowed_ro: Vec<PathBuf>,
    /// Optional override root for normalizing/verifying `ReadPatch` (defaults to
    /// `workdir`; `xqua-engine` sets `workspace_root` for path units and
    /// `vendor_pkg_dir` for registry units).
    pub read_patch_root: Option<PathBuf>,
}

/// Standard I/O and process-group wiring for an ephemeral child process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EphemeralStdio {
    /// Null stdin; piped stdout/stderr captured into the outcome and sink.
    #[default]
    PipedNullStdin,
    /// Inherit caller stdin; piped stdout/stderr captured into the outcome and sink.
    PipedInheritStdin,
    /// Inherit stdin/stdout/stderr in the caller's foreground process group.
    InheritForeground,
}

/// One request to run an ephemeral (non-cached, lock-free) process such as a
/// compiled test binary, `rustdoc --test`, `cargo fmt`, or `xqua exec`.
pub struct EphemeralRequest {
    /// Executable path.
    pub program: PathBuf,
    /// Full argv (`argv[0]` is passed as `arg0` on Unix).
    pub argv: Vec<String>,
    /// Working directory for the process.
    pub workdir: PathBuf,
    /// Complete environment for the process (never augmented with
    /// `XQUA_IN_ACTION` or a scheduler-assigned `TMPDIR`).
    pub env: BTreeMap<String, String>,
    /// Optional cancellation handle.
    pub cancel: Option<CancelToken>,
    /// Live output consumer.
    pub sink: Box<dyn Sink>,
    /// Optional OS sandbox policy for this spawn.
    pub sandbox: Option<SandboxPolicy>,
    /// Standard I/O and process-group wiring.
    pub stdio: EphemeralStdio,
}

/// Captured result of an ephemeral execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EphemeralOutcome {
    /// Exit, signal, or cancellation outcome.
    pub outcome: ProcessOutcome,
    /// Captured standard output (up to `budget.output_bytes`).
    pub stdout: Vec<u8>,
    /// Captured standard error (up to `budget.output_bytes`).
    pub stderr: Vec<u8>,
    /// True when standard output exceeded `budget.output_bytes`.
    pub stdout_truncated: bool,
    /// True when standard error exceeded `budget.output_bytes`.
    pub stderr_truncated: bool,
    /// Elapsed monotonic milliseconds.
    pub duration_ms: u64,
    /// `"off"` when `sandbox` was `None`, `"cancelled"` if cancelled pre-spawn
    /// with a sandbox policy, else [`SandboxStatus::label`].
    pub sandbox: String,
}

struct SpawnParams<'a> {
    tool_path: &'a Path,
    #[cfg_attr(not(unix), allow(dead_code))]
    invoked: &'a str,
    argv: &'a [String],
    cwd: &'a Path,
    env: &'a BTreeMap<String, String>,
    inherit: &'a [&'a std::fs::File],
    sandbox: Option<SandboxPolicy>,
    use_supervisor: bool,
    stdio: EphemeralStdio,
    trace: Option<TraceRequest>,
}

struct Collected {
    outcome: EphemeralOutcome,
    sandbox: SandboxStatus,
    trace: TraceOutcome,
}

/// What an execution did.
#[derive(Clone, Debug)]
pub enum Outcome {
    /// A stored finished result was returned without executing.
    Replayed(ResultRecord),
    /// The action executed and its result was stored.
    Executed(ResultRecord),
}

impl Outcome {
    /// The result record in either case.
    pub fn record(&self) -> &ResultRecord {
        match self {
            Outcome::Replayed(record) | Outcome::Executed(record) => record,
        }
    }
}

/// The scheduler bound to one home.
pub struct Scheduler<'a> {
    home: &'a Home,
    host: &'a Host<'a>,
    budget: Budget,
    supervisor: Option<PathBuf>,
}

impl<'a> Scheduler<'a> {
    /// Bind the scheduler to a home, its seams, and the fixed job budget.
    pub fn new(home: &'a Home, host: &'a Host<'a>, budget: Budget) -> Self {
        Self {
            home,
            host,
            budget,
            supervisor: None,
        }
    }

    /// Run each action behind a supervisor process re-executed from `exe`.
    ///
    /// The `xqua` and `xquad` binaries pass their own path so a killed
    /// requester takes its whole action tree with it. A scheduler left
    /// without a supervisor spawns the command directly.
    pub fn with_supervisor(mut self, exe: PathBuf) -> Self {
        self.supervisor = Some(exe);
        self
    }

    /// The key of `spec`, using the PATH in its environment.
    pub fn key(&self, spec: &ActionSpec) -> Result<ActionKey> {
        let path = xqua_os::env_get(&spec.env, "PATH").unwrap_or("");
        build_key(spec, path)
    }

    /// Run or attach to one action.
    pub fn execute(&self, request: RunRequest) -> Result<Outcome> {
        self.host.barrier()?;
        let RunRequest {
            spec,
            workdir,
            session,
            checkout,
            no_cache,
            cancel,
            slot_wait,
            base_env,
            scratch,
            inherit,
            sink,
            sandbox,
            read_patch,
            read_patch_allowed_ro,
            read_patch_root,
        } = request;
        let rp_root = read_patch_root.as_deref().unwrap_or(&workdir);
        if slot_wait == SlotWait::UntilCancelled && cancel.is_none() {
            return Err(Error::invariant(
                "scheduler.slot_wait",
                "a slot wait with no deadline needs a cancel token",
            ));
        }
        let clock = self.host.clock;
        // `--lock-timeout` bounds each wait, not a long run of many actions:
        // the deadline restarts here and again before the result is published.
        let home = self.home.renew_lock_deadline(clock.mono_ns());
        let deadline = home.lock_deadline_ns();
        let key = self.key(&spec)?;
        let request_wall_ms = clock.wall_ms();

        let action_dir = self.home.path("build/actions").join(&key.key);
        let lock_path = action_dir.join("lock");

        // `--no-cache` ignores a stored result, but attaches to an execution
        // that is already running: only a non-blocking miss counts as busy.
        // The action lock keeps its descriptor (the child group inherits it),
        // so it is acquired through the rank-tracked file variant.
        let marker = action_dir.join("running");
        let mut attached = false;
        let mut marker_before = None;
        let lock_file: RankedFile = if no_cache {
            match xqua_os::try_lock_file(&lock_path, LockMode::Exclusive)? {
                Some(file) => file,
                None => {
                    attached = true;
                    // If the holder is executing it advertised the marker; a
                    // holder that merely replays clears it.
                    marker_before = read_marker(self.host.fs, &marker);
                    #[cfg(feature = "test-hooks")]
                    attach_notify(self.host.fs);
                    xqua_os::lock_file(&lock_path, LockMode::Exclusive, deadline, clock)?
                }
            }
        } else {
            xqua_os::lock_file(&lock_path, LockMode::Exclusive, deadline, clock)?
        };
        // Clear any stale marker before deciding, so a holder always leaves a
        // marker only while it is executing.
        let _ = self.host.fs.remove_file(&marker);

        // A detached no-cache request never replays, so it skips the lookup
        // (a miss scans every record pack).
        if !(no_cache && !attached)
            && let Some(record) = load_result(&Cas::new(&home, self.host), &key.key)?
            && should_replay(
                &record,
                no_cache,
                attached,
                marker_before,
                request_wall_ms,
                sandbox.as_ref(),
            )
            && self.read_patch_replay_ok(&home, &record, read_patch, rp_root)?
        {
            return Ok(Outcome::Replayed(record));
        }

        if read_patch == ReadPatchMode::Require && !self.read_patch_supported() {
            return Err(Error::operational(
                "readpatch.unsupported",
                "read-patch require cannot trace on this host/scheduler; pass --read-patch auto or --read-patch off",
            ));
        }

        // Advertise the execution before any slot wait, using the same start
        // time the result records. A blocked --no-cache caller that saw this
        // marker attaches; one that only saw a replay executes fresh.
        let started_at = clock.wall_ms();
        {
            let mut marker_file = self
                .host
                .fs
                .create_writer(&marker, FileMode::Private)
                .map_err(|e| Error::from_io("run.marker", e))?;
            marker_file
                .write_all(started_at.to_string().as_bytes())
                .map_err(|e| Error::from_io("run.marker", e))?;
        }
        let slot = match slot_wait {
            SlotWait::Deadline => self.acquire_slot(deadline).map(Some),
            SlotWait::UntilCancelled => self.acquire_slot_until(cancel.as_ref()),
        };
        let slot: Box<dyn LockHandle> = match slot {
            Ok(Some(slot)) => slot,
            Ok(None) => {
                let _ = self.host.fs.remove_file(&marker);
                return Err(Error::operational(
                    RUN_CANCELLED,
                    "cancelled while waiting for a job slot; nothing ran",
                ));
            }
            Err(error) => {
                let _ = self.host.fs.remove_file(&marker);
                return Err(error);
            }
        };

        // TMPDIR is key-derived, or fixed by the caller, and never enters the
        // key. When the scheduler owns the directory, reclaim it after the run.
        let (owned_scratch, scratch) = match scratch {
            Some(path) => (None, path),
            None => {
                let dir = self.home.path("build/scratch").join(&key.key);
                let tmp = dir.join("tmp");
                (Some(dir), tmp)
            }
        };
        self.host
            .fs
            .create_dir_all(&scratch)
            .map_err(|e| Error::from_io("run.scratch", e))?;
        let canonical_scratch = std::fs::canonicalize(&scratch).unwrap_or_else(|_| scratch.clone());
        let t0 = capture_clock(&scratch, clock);
        let pre_output_parent_stats = collect_output_parent_stats(rp_root, &workdir, &spec.outputs);
        // The scratch directory exists before the OS sandbox sees it. A missing
        // TMPDIR would fail closed.
        let mut sandbox = sandbox;
        if let Some(policy) = sandbox.as_mut() {
            policy.rw_paths.push(scratch.clone());
        }

        let mut child_env = BTreeMap::new();
        for (name, value) in &base_env {
            xqua_os::env_upsert(&mut child_env, name, value.clone());
        }
        for (name, value) in &spec.env {
            xqua_os::env_upsert(&mut child_env, name, value.clone());
        }
        let scratch_str = scratch.to_string_lossy().into_owned();
        #[cfg(windows)]
        {
            xqua_os::env_upsert(&mut child_env, "TEMP", scratch_str.clone());
            xqua_os::env_upsert(&mut child_env, "TMP", scratch_str.clone());
        }
        xqua_os::env_upsert(&mut child_env, "TMPDIR", scratch_str);
        // Outside the key like TMPDIR. It only ever makes a nested `--via
        // cargo` bridge refuse; it grants nothing and names no path.
        xqua_os::env_upsert(&mut child_env, IN_ACTION_ENV, "1".to_string());

        // The child and its descendants inherit this descriptor, so the OS
        // holds the action lock until the whole group is dead. It is made
        // inheritable in the child only, never in this process, where other
        // workers fork their own units concurrently.

        let mut inherited: Vec<&std::fs::File> = vec![lock_file.file()];
        inherited.extend(inherit.iter());
        let cwd = workdir.join(spec.cwd.as_str());
        let run = self.spawn_and_collect(
            SpawnParams {
                tool_path: &spec.tool.tool_path,
                invoked: &spec.tool.invoked,
                argv: &spec.argv,
                cwd: &cwd,
                env: &child_env,
                inherit: &inherited,
                sandbox: sandbox.clone(),
                use_supervisor: true,
                stdio: EphemeralStdio::PipedNullStdin,
                trace: Some(TraceRequest { mode: read_patch }),
            },
            cancel,
            sink,
        );
        if let Some(dir) = owned_scratch {
            let _ = std::fs::remove_dir_all(dir);
        }
        let run = run?;
        // The group is reaped and both pipes reached EOF,
        // so the CPU slot (rank 35) is released before the result is stored.
        // The action lock (rank 28) stays held until the record is durable
        // and the marker is gone, which keeps publication at most once.
        drop(slot);

        // Inspect trace/sandbox setup errors before hashing outputs or storing
        // a result so a failed Require setup never masquerades as run.output_missing.
        if let TraceOutcome::SetupError {
            kind,
            errno,
            ref reason,
        } = run.trace
        {
            let _ = self.host.fs.remove_file(&marker);
            return Err(map_trace_setup_error(kind, errno, reason));
        }

        let home = self.home.renew_lock_deadline(clock.mono_ns());
        let cas = Cas::new(&home, self.host);
        let stdout_blob = cas.put_blob(&run.outcome.stdout)?.as_str().to_string();
        let stderr_blob = cas.put_blob(&run.outcome.stderr)?.as_str().to_string();
        let output_tree = if spec.outputs.is_empty() {
            String::new()
        } else {
            outputs_tree(self.host.fs, &cas, &workdir, &spec.outputs)?
                .as_str()
                .to_string()
        };

        let (read_patch_status, read_patch_backend, read_patch_blob, read_patch_entries) =
            if matches!(run.outcome.outcome, ProcessOutcome::Exited { .. }) {
                let exclude_under_root: Vec<PathBuf> = spec
                    .outputs
                    .iter()
                    .map(|out| PathBuf::from(out.as_str()))
                    .collect();
                let mut allowed_ro = read_patch_allowed_ro;
                if allowed_ro.is_empty()
                    && let Some(policy) = sandbox.as_ref()
                {
                    allowed_ro.extend(policy.ro_paths.iter().cloned());
                    allowed_ro.extend(policy.optional_ro_paths.iter().cloned());
                }
                if let Some(root_dir) = xqua_os::toolchain_root(&spec.tool.tool_path) {
                    allowed_ro.push(root_dir);
                }
                if let Some(link_dir) = xqua_os::toolchain_link_root(&spec.tool.tool_path) {
                    allowed_ro.push(link_dir);
                }
                for env_map in [&spec.env, &base_env] {
                    if let Some(path_val) = xqua_os::env_get(env_map, "PATH") {
                        for dir in std::env::split_paths(path_val) {
                            if dir.is_absolute()
                                && !dir.starts_with("/tmp")
                                && !dir.starts_with("/var/tmp")
                            {
                                allowed_ro.push(dir);
                            }
                        }
                    }
                }
                let captured = materialize_read_patch(
                    run.trace,
                    read_patch,
                    &NormalizeConfig {
                        root: rp_root,
                        scratch_dir: &canonical_scratch,
                        home_root: home.root(),
                        exclude_under_root: &exclude_under_root,
                        allowed_external_ro: &allowed_ro,
                        pre_output_parent_stats: &pre_output_parent_stats,
                        t0,
                    },
                )?;
                if read_patch == ReadPatchMode::Require
                    && captured.status != ReadPatchStatus::Verified
                {
                    let _ = self.host.fs.remove_file(&marker);
                    return Err(if captured.backend == ReadPatchBackend::Unsupported {
                        Error::operational(
                            "readpatch.unsupported",
                            format!(
                                "{}; pass --read-patch auto or --read-patch off",
                                captured.detail
                            ),
                        )
                    } else {
                        Error::operational("readpatch.trace_failed", captured.detail)
                    });
                }
                let (blob, entries) = if let Some(ref patch) = captured.patch {
                    let bytes = canonical_json(patch)?;
                    let blob = cas.put_blob(&bytes)?;
                    (blob.as_str().to_string(), patch.entries.len() as u32)
                } else {
                    (String::new(), 0)
                };
                (
                    captured.status.as_str().to_string(),
                    captured.backend.label().to_string(),
                    blob,
                    entries,
                )
            } else {
                non_exited_read_patch_fields(&run.trace, read_patch)
            };

        let ended_at = clock.wall_ms();
        let record = ResultRecord {
            key: key.key.clone(),
            platform_key: key.platform_key,
            task_key: key.task_key,
            tool: spec.tool.clone(),
            argv: spec.argv.clone(),
            cwd: spec.cwd.as_str().to_string(),
            env: spec.env.clone(),
            inputs: spec
                .inputs
                .iter()
                .map(|(mount, tree)| (mount.as_str().to_string(), tree.as_str().to_string()))
                .collect(),
            outputs: spec
                .outputs
                .iter()
                .map(|out| out.as_str().to_string())
                .collect(),
            output_tree,
            outcome: run.outcome.outcome,
            stdout_blob,
            stderr_blob,
            stdout_truncated: run.outcome.stdout_truncated,
            stderr_truncated: run.outcome.stderr_truncated,
            started_at,
            ended_at,
            duration_ms: run.outcome.duration_ms,
            session,
            checkout,
            host: spec.host.clone(),
            sandbox: if sandbox.is_some() {
                run.sandbox.label()
            } else {
                String::new()
            },
            network: sandbox.as_ref().is_some_and(|policy| policy.network),
            read_patch_status,
            read_patch_backend,
            read_patch_blob,
            read_patch_entries,
        };
        // Test-only window between child exit and result publication, so a
        // crash test can kill the supervisor exactly there. Compiled only with
        // the `test-hooks` feature, so a release binary has no hook.
        #[cfg(feature = "test-hooks")]
        if std::env::var("XQUA_TEST_HOOKS").ok().as_deref() == Some("1")
            && let Ok(ms) = std::env::var("XQUA_TEST_RESULT_WINDOW_MS")
            && let Ok(ms) = ms.parse::<u64>()
            && ms > 0
        {
            thread::sleep(Duration::from_millis(ms));
        }
        store_result(&cas, &record)?;
        let _ = self.host.fs.remove_file(&marker);
        Ok(Outcome::Executed(record))
    }

    /// Run a non-cached, lock-free child process (e.g. a compiled test binary,
    /// `rustdoc --test`, `cargo fmt`, or `xqua exec`) after enforcing the
    /// write-ahead barrier. Bypasses `self.supervisor` unless macOS Seatbelt
    /// enforcement requires supervisor supervision (`sandbox` is `Some(p)`
    /// with `p.mode != SandboxMode::Off`).
    pub fn run_ephemeral(&self, request: EphemeralRequest) -> Result<EphemeralOutcome> {
        self.host.barrier()?;
        let Some(invoked) = request.argv.first() else {
            return Err(Error::operational(
                "run.spawn",
                "an ephemeral execution needs a non-empty argv",
            ));
        };
        if request
            .cancel
            .as_ref()
            .is_some_and(CancelToken::is_cancelled)
        {
            return Ok(EphemeralOutcome {
                outcome: ProcessOutcome::Cancelled,
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: 0,
                sandbox: if request.sandbox.is_none() {
                    "off".to_string()
                } else {
                    "cancelled".to_string()
                },
            });
        }
        Ok(self
            .spawn_and_collect(
                SpawnParams {
                    tool_path: &request.program,
                    invoked,
                    argv: &request.argv,
                    cwd: &request.workdir,
                    env: &request.env,
                    inherit: &[],
                    sandbox: request.sandbox,
                    use_supervisor: false,
                    stdio: request.stdio,
                    trace: None,
                },
                request.cancel,
                request.sink,
            )?
            .outcome)
    }

    fn read_patch_supported(&self) -> bool {
        self.supervisor.is_some()
            && self.host.fs.read_patch_probe().backend == ReadPatchBackend::SeccompTraceV1
    }

    fn read_patch_replay_ok(
        &self,
        home: &Home,
        record: &ResultRecord,
        mode: ReadPatchMode,
        rp_root: &Path,
    ) -> Result<bool> {
        if mode == ReadPatchMode::Off {
            return Ok(true);
        }
        let policy = match record.read_patch_status.as_str() {
            "verified" => ReplayPolicy::VerifyBlob,
            "untraced" | "" if mode == ReadPatchMode::Auto => {
                let backend = if self.supervisor.is_some() {
                    self.host.fs.read_patch_probe().backend
                } else {
                    ReadPatchBackend::Unsupported
                };
                read_patch_status_allows_replay(&record.read_patch_status, mode, backend)
            }
            other => read_patch_status_allows_replay(other, mode, ReadPatchBackend::Unsupported),
        };
        match policy {
            ReplayPolicy::SkipPhase2 => Ok(true),
            ReplayPolicy::MustReexecute => Ok(false),
            ReplayPolicy::VerifyBlob => {
                if record.read_patch_blob.is_empty() {
                    return Ok(false);
                }
                let blob_key = BlobKey::parse(record.read_patch_blob.clone()).map_err(|e| {
                    Error::invariant(
                        "readpatch.corrupt",
                        format!("invalid read_patch_blob key: {}", e.message),
                    )
                })?;
                let cas = Cas::new(home, self.host);
                let bytes = match cas.get_blob(&blob_key) {
                    Ok(bytes) => bytes,
                    Err(e) if e.code == "cas.missing" => return Ok(false),
                    Err(e) => return Err(e),
                };
                let patch: ReadPatch = serde_json::from_slice(&bytes)
                    .map_err(|e| Error::invariant("readpatch.corrupt", e.to_string()))?;
                let verification = verify_read_patch(
                    rp_root,
                    &patch,
                    &mut |path| hash_regular_file_blob(path),
                    &mut |path| match hash_dir_listing(path) {
                        Ok(DirDigestResult::Digest(digest)) => Ok(Some(digest)),
                        Ok(DirDigestResult::Truncated) => Ok(None),
                        Err(e) if e.code == "io.not_found" => Ok(None),
                        Err(e) => Err(e),
                    },
                )?;
                Ok(verification == ReadPatchVerification::Fresh)
            }
        }
    }

    fn spawn_and_collect(
        &self,
        params: SpawnParams<'_>,
        cancel: Option<CancelToken>,
        sink: Box<dyn Sink>,
    ) -> Result<Collected> {
        let started_ns = self.host.clock.mono_ns();
        let foreground = params.stdio == EphemeralStdio::InheritForeground;
        let needs_macos_sb_supervisor = cfg!(target_os = "macos")
            && params
                .sandbox
                .as_ref()
                .is_some_and(|policy| policy.mode != SandboxMode::Off);
        let route_supervised = params.use_supervisor || needs_macos_sb_supervisor;
        let supervised_spawn = self.supervisor.is_some() && route_supervised;
        let stdio = match params.stdio {
            EphemeralStdio::PipedNullStdin => SupervisedStdio::PipedNullStdin,
            EphemeralStdio::PipedInheritStdin => SupervisedStdio::PipedInheritStdin,
            EphemeralStdio::InheritForeground => SupervisedStdio::InheritForeground,
        };
        let (mut tree, trace_handle) = match (&self.supervisor, route_supervised) {
            (Some(supervisor), true) => {
                let active_trace = params.trace.filter(|req| req.mode != ReadPatchMode::Off);
                let supervised = xqua_os::SupervisedCommand {
                    argv: params.argv,
                    tool_path: params.tool_path,
                    cwd: params.cwd,
                    env: params.env,
                    supervisor,
                    inherit: params.inherit,
                    sandbox: params.sandbox.as_ref(),
                    stdio,
                    trace: active_trace,
                };
                let (tree, _status, handle) =
                    ProcessTree::spawn_supervised_traced(&supervised).map_err(map_spawn)?;
                (tree, handle)
            }
            _ => {
                let mut command = Command::new(params.tool_path);
                #[cfg(unix)]
                {
                    use std::os::unix::process::CommandExt;
                    command.arg0(params.invoked);
                }
                if params.argv.len() > 1 {
                    command.args(&params.argv[1..]);
                }
                command.current_dir(params.cwd).env_clear();
                match params.stdio {
                    EphemeralStdio::PipedNullStdin => {
                        command
                            .stdin(Stdio::null())
                            .stdout(Stdio::piped())
                            .stderr(Stdio::piped());
                    }
                    EphemeralStdio::PipedInheritStdin => {
                        command
                            .stdin(Stdio::inherit())
                            .stdout(Stdio::piped())
                            .stderr(Stdio::piped());
                    }
                    EphemeralStdio::InheritForeground => {
                        command
                            .stdin(Stdio::inherit())
                            .stdout(Stdio::inherit())
                            .stderr(Stdio::inherit());
                    }
                }
                for (name, value) in params.env {
                    command.env(name, value);
                }
                let tree = if foreground {
                    ProcessTree::spawn_foreground_with_inherit(
                        &mut command,
                        params.tool_path,
                        params.sandbox.as_ref(),
                        params.inherit,
                    )
                } else {
                    ProcessTree::spawn_with_inherit(
                        &mut command,
                        params.tool_path,
                        params.sandbox.as_ref(),
                        params.inherit,
                    )
                }
                .map_err(map_spawn)?;
                let handle = match params.trace {
                    None
                    | Some(TraceRequest {
                        mode: ReadPatchMode::Off,
                    }) => TraceHandle::off(),
                    Some(TraceRequest {
                        mode: ReadPatchMode::Auto,
                    }) => TraceHandle::immediate(TraceOutcome::Untraced {
                        backend: ReadPatchBackend::Unsupported,
                        reason: "no supervisor configured".to_string(),
                    }),
                    Some(TraceRequest {
                        mode: ReadPatchMode::Require,
                    }) => TraceHandle::immediate(TraceOutcome::SetupError {
                        kind: TraceSetupErrorKind::Unsupported,
                        errno: 0,
                        reason: "read-patch require needs a supervisor".to_string(),
                    }),
                };
                (tree, handle)
            }
        };
        let sandbox_status = tree.sandbox_status().clone();
        let pid = tree.id();

        let sink = Arc::new(Mutex::new(sink));
        let limit = self.budget.output_bytes;
        let stdout_handle = tree
            .take_stdout()
            .map(|reader| reader_thread(reader, Stream::Stdout, Arc::clone(&sink), limit));
        let stderr_handle = tree
            .take_stderr()
            .map(|reader| reader_thread(reader, Stream::Stderr, Arc::clone(&sink), limit));
        let trace_thread = thread::spawn(move || trace_handle.collect());

        let killed = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicBool::new(false));
        let watcher = cancel.map(|token| {
            let killed = Arc::clone(&killed);
            let done = Arc::clone(&done);
            thread::spawn(move || {
                while !done.load(Ordering::SeqCst) {
                    if token.is_cancelled() {
                        if foreground {
                            if supervised_spawn {
                                let _ = xqua_os::terminate_pid(pid);
                            } else {
                                let _ = xqua_os::kill_pid(pid);
                            }
                        } else {
                            let _ = xqua_os::kill_group(pid);
                        }
                        killed.store(true, Ordering::SeqCst);
                        break;
                    }
                    thread::sleep(Duration::from_millis(20));
                }
            })
        });

        let status = tree
            .wait()
            .map_err(|e| Error::operational("run.wait", e.to_string()))?;
        done.store(true, Ordering::SeqCst);
        if let Some(handle) = watcher {
            let _ = handle.join();
        }
        // A cancel that arrived just before the child exited may still have
        // left descendants alive; never let them outlive a cancelled result.
        // Terminate the whole tree (Job Object on Windows) and drop `tree`
        // before joining pipe readers so inherited grandchild pipes close.
        if killed.load(Ordering::SeqCst) {
            if !foreground {
                let _ = tree.kill();
            }
            let _ = tree.try_wait();
        }
        drop(tree);

        let (stdout, stdout_truncated) = stdout_handle
            .map(|handle| handle.join().unwrap_or_default())
            .unwrap_or_default();
        let (stderr, stderr_truncated) = stderr_handle
            .map(|handle| handle.join().unwrap_or_default())
            .unwrap_or_default();
        let trace = trace_thread
            .join()
            .unwrap_or_else(|_| TraceOutcome::Aborted {
                reason: "trace reader thread panicked".to_string(),
            });
        let outcome = if killed.load(Ordering::SeqCst) {
            ProcessOutcome::Cancelled
        } else {
            exit_outcome(&status)
        };
        let duration_ms = self.host.clock.mono_ns().saturating_sub(started_ns) / 1_000_000;
        let sandbox = if params.sandbox.is_some() {
            sandbox_status.label()
        } else {
            "off".to_string()
        };
        Ok(Collected {
            outcome: EphemeralOutcome {
                outcome,
                stdout,
                stderr,
                stdout_truncated,
                stderr_truncated,
                duration_ms,
                sandbox,
            },
            sandbox: sandbox_status,
            trace,
        })
    }

    /// Poll the slots with no deadline. `None` once `cancel` is set.
    fn acquire_slot_until(
        &self,
        cancel: Option<&CancelToken>,
    ) -> Result<Option<Box<dyn LockHandle>>> {
        let max = self.budget.max_jobs();
        let dir = self.home.path("run/slots");
        loop {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Ok(None);
            }
            for slot in 0..max {
                let path = dir.join(format!("{slot}.lock"));
                if let Some(handle) =
                    xqua_os::try_lock_with(self.host.fs, &path, LockMode::Exclusive)?
                {
                    return Ok(Some(handle));
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
    }

    fn acquire_slot(&self, deadline: Option<u64>) -> Result<Box<dyn LockHandle>> {
        let max = self.budget.max_jobs();
        let dir = self.home.path("run/slots");
        let deadline = deadline
            .unwrap_or_else(|| self.host.clock.mono_ns() + xqua_os::DEFAULT_LOCK_TIMEOUT_NS);
        loop {
            for slot in 0..max {
                let path = dir.join(format!("{slot}.lock"));
                if let Some(handle) =
                    xqua_os::try_lock_with(self.host.fs, &path, LockMode::Exclusive)?
                {
                    return Ok(handle);
                }
            }
            if self.host.clock.mono_ns() >= deadline {
                return Err(Error::operational(
                    "lock.timeout",
                    format!("timed out waiting for a job slot (max {max})"),
                ));
            }
            thread::sleep(Duration::from_millis(2));
        }
    }
}

/// Test-only barrier: a `--no-cache` requester that found the action busy
/// touches `<dir>/<pid>` after reading the marker, so a test can hold the
/// execution until every requester is known to be attached. Compiled only
/// with the `test-hooks` feature, so a release binary has no hook.
#[cfg(feature = "test-hooks")]
fn attach_notify(fs: &dyn Fs) {
    if std::env::var("XQUA_TEST_HOOKS").ok().as_deref() == Some("1")
        && let Some(dir) = std::env::var_os("XQUA_TEST_ATTACH_NOTIFY_DIR")
    {
        let path = PathBuf::from(dir).join(std::process::id().to_string());
        let _ = fs.create_writer(&path, FileMode::Private);
    }
}

fn read_marker(fs: &dyn Fs, path: &Path) -> Option<u64> {
    let bytes = fs.read(path).ok()?;
    std::str::from_utf8(&bytes).ok()?.trim().parse().ok()
}

fn capture_clock(scratch: &Path, clock: &dyn Clock) -> CaptureClock {
    let t0_path = scratch.join(".xqua-t0");
    let wall_ns = i128::from(clock.wall_ms()) * 1_000_000;
    if xqua_os::touch_mtime(&t0_path).is_ok()
        && let Ok(Some(st)) = xqua_os::file_stat(&t0_path)
    {
        return CaptureClock {
            dev: st.dev,
            mtime_ns: st.mtime_ns,
            t0_wall_ns: wall_ns,
        };
    }
    CaptureClock {
        dev: 0,
        mtime_ns: 0,
        t0_wall_ns: wall_ns,
    }
}

fn map_trace_setup_error(kind: TraceSetupErrorKind, errno: i32, reason: &str) -> Error {
    match kind {
        TraceSetupErrorKind::SandboxFailed => {
            Error::operational("sandbox.setup_failed", reason.to_string())
        }
        TraceSetupErrorKind::Unsupported => Error::operational(
            "readpatch.unsupported",
            format!("{reason} (errno {errno}); pass --read-patch auto or --read-patch off"),
        ),
        TraceSetupErrorKind::SetupFailed => Error::operational(
            "readpatch.setup_failed",
            format!("{reason} (errno {errno})"),
        ),
    }
}

fn non_exited_read_patch_fields(
    trace: &TraceOutcome,
    mode: ReadPatchMode,
) -> (String, String, String, u32) {
    if mode == ReadPatchMode::Off {
        return ("off".to_string(), "off".to_string(), String::new(), 0);
    }
    match trace {
        TraceOutcome::Off => ("off".to_string(), "off".to_string(), String::new(), 0),
        TraceOutcome::Truncated { backend, .. } => (
            "truncated".to_string(),
            backend.label().to_string(),
            String::new(),
            0,
        ),
        TraceOutcome::Aborted { .. } => (
            "truncated".to_string(),
            ReadPatchBackend::SeccompTraceV1.label().to_string(),
            String::new(),
            0,
        ),
        TraceOutcome::Untraced { backend, .. } => (
            "untraced".to_string(),
            backend.label().to_string(),
            String::new(),
            0,
        ),
        TraceOutcome::Captured { backend, .. } => (
            "untraced".to_string(),
            backend.label().to_string(),
            String::new(),
            0,
        ),
        TraceOutcome::SetupError { .. } => (
            "untraced".to_string(),
            ReadPatchBackend::Unsupported.label().to_string(),
            String::new(),
            0,
        ),
    }
}

fn map_spawn(error: std::io::Error) -> Error {
    let message = error.to_string();
    if error.kind() == std::io::ErrorKind::Unsupported || message.contains("sandbox.unsupported") {
        Error::operational(
            "sandbox.unsupported",
            "OS sandbox cannot enforce the requested policy",
        )
    } else if message.contains("sandbox.setup_failed") {
        Error::operational("sandbox.setup_failed", message)
    } else {
        Error::operational("run.spawn", message)
    }
}

fn should_replay(
    record: &ResultRecord,
    no_cache: bool,
    attached: bool,
    marker_before: Option<u64>,
    request_wall_ms: u64,
    sandbox: Option<&SandboxPolicy>,
) -> bool {
    if !record.outcome.is_replayable() {
        return false;
    }
    if !crate::policy::replay_ok(record, sandbox) {
        return false;
    }
    if !no_cache {
        return true;
    }
    if !attached {
        return false;
    }
    let started_after_request = record.started_at >= request_wall_ms;
    let concurrent_result = marker_before == Some(record.started_at);
    started_after_request || concurrent_result
}

/// Map a child exit status to a distinct outcome. A signal death is never an
/// exercised exit code.
fn exit_outcome(status: &ExitStatus) -> ProcessOutcome {
    if let Some(exit) = status.code() {
        return ProcessOutcome::Exited { exit };
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        ProcessOutcome::Signaled {
            signal: status.signal().unwrap_or(0),
        }
    }
    #[cfg(not(unix))]
    {
        ProcessOutcome::Exited { exit: 1 }
    }
}

fn reader_thread(
    mut reader: impl Read + Send + 'static,
    stream: Stream,
    sink: Arc<Mutex<Box<dyn Sink>>>,
    limit: u64,
) -> thread::JoinHandle<(Vec<u8>, bool)> {
    thread::spawn(move || {
        let limit = limit.min(usize::MAX as u64) as usize;
        let mut all = Vec::new();
        let mut truncated = false;
        let mut buffer = [0u8; 8192];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => {
                    if all.len() < limit {
                        let room = limit - all.len();
                        let take = read.min(room);
                        all.extend_from_slice(&buffer[..take]);
                        if take < read {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                    if let Ok(mut sink) = sink.lock() {
                        sink.data(stream, &buffer[..read]);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        (all, truncated)
    })
}

/// The environment an action runs with: the fixed forwarding set plus declared
/// `--env` values. Volatile names are not forwarded. `TMPDIR` is added by the
/// scheduler from the action key and is not part of this map.
pub fn default_env(declared: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for name in ["PATH", "HOME", "TERM", "LANG", "LC_ALL", "TZ"] {
        if let Ok(value) = std::env::var(name) {
            xqua_os::env_upsert(&mut env, name, value);
        }
    }
    #[cfg(windows)]
    for name in [
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "USERPROFILE",
        "SYSTEMDRIVE",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMDATA",
        "PROCESSOR_ARCHITECTURE",
        "VCINSTALLDIR",
        "VCTOOLSINSTALLDIR",
        "VSINSTALLDIR",
        "WINDOWSSDKDIR",
        "WINDOWSSDKVER",
        "LIB",
        "LIBPATH",
        "INCLUDE",
        "VSCMD_ARG_TGT_ARCH",
        "VSCMD_ARG_HOST_ARCH",
    ] {
        if let Ok(value) = std::env::var(name) {
            xqua_os::env_upsert(&mut env, name, value);
        }
    }
    for name in ["PWD", "SHLVL", "_", "RANDOM"] {
        xqua_os::env_remove(&mut env, name);
    }
    for (name, value) in declared {
        xqua_os::env_upsert(&mut env, name, value.clone());
    }
    env
}

/// Parse a `K=V` environment declaration.
pub fn parse_env(text: &str) -> Result<(String, String)> {
    let (name, value) = text
        .split_once('=')
        .ok_or_else(|| Error::usage("run.bad_env", format!("{text} is not K=V")))?;
    if name.is_empty() {
        return Err(Error::usage("run.bad_env", "--env needs a name"));
    }
    Ok((name.to_string(), value.to_string()))
}

/// Parse a `mount=path` input declaration into a mount name and a relative
/// path.
pub fn parse_input(text: &str) -> Result<(crate::action::Mount, RelPath)> {
    let (mount, path) = text
        .split_once('=')
        .ok_or_else(|| Error::usage("run.bad_input", format!("{text} is not mount=path")))?;
    Ok((crate::action::Mount::parse(mount)?, RelPath::parse(path)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action::ToolId;

    fn record(outcome: ProcessOutcome, started_at: u64) -> ResultRecord {
        ResultRecord {
            key: "k".to_string(),
            platform_key: "p".to_string(),
            task_key: "t".to_string(),
            tool: ToolId {
                invoked: "true".to_string(),
                tool_path: PathBuf::from("/usr/bin/true"),
                file_hash: "0".repeat(64),
                version_hash: "0".repeat(64),
            },
            argv: vec!["true".to_string()],
            cwd: ".".to_string(),
            env: BTreeMap::new(),
            inputs: BTreeMap::new(),
            outputs: Vec::new(),
            output_tree: String::new(),
            outcome,
            stdout_blob: String::new(),
            stderr_blob: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            started_at,
            ended_at: started_at,
            duration_ms: 0,
            session: "s".to_string(),
            checkout: "c".to_string(),
            host: "h".to_string(),
            sandbox: String::new(),
            network: false,
            read_patch_status: String::new(),
            read_patch_backend: String::new(),
            read_patch_blob: String::new(),
            read_patch_entries: 0,
        }
    }

    #[test]
    fn test_no_cache_does_not_replay_an_older_result() {
        let older = record(ProcessOutcome::Exited { exit: 0 }, 100);
        // A peer that only replayed this result held the lock, so the caller
        // attached, but no execution marker was present and the execution
        // started before the request.
        assert!(!should_replay(&older, true, true, None, 200, None));
        // A real attach to an execution that started after the request does
        // replay its result.
        let newer = record(ProcessOutcome::Exited { exit: 0 }, 300);
        assert!(should_replay(&newer, true, true, None, 200, None));
        // A marker matching the stored start means the caller observed the
        // holder executing.
        assert!(should_replay(&older, true, true, Some(100), 200, None));
        // A stale marker that does not match the stored result means the
        // execution crashed before publishing, so the caller executes fresh.
        assert!(!should_replay(&older, true, true, Some(150), 200, None));
        // Without an attach, --no-cache always executes.
        assert!(!should_replay(&newer, true, false, None, 200, None));
        // A normal request replays a finished result.
        assert!(should_replay(&older, false, false, None, 200, None));
    }

    #[test]
    fn test_signaled_result_never_replays() {
        let signaled = record(ProcessOutcome::Signaled { signal: 9 }, 300);
        assert!(!should_replay(&signaled, false, false, None, 0, None));
        assert!(!should_replay(&signaled, true, true, Some(300), 0, None));
        assert_eq!(signaled.outcome.exit_code(), 137);
        assert_eq!(signaled.outcome.as_str(), "signaled");
    }

    #[test]
    fn test_cancelled_result_never_exits_zero() {
        let cancelled = record(ProcessOutcome::Cancelled, 0);
        assert!(!should_replay(&cancelled, false, false, None, 0, None));
        assert_ne!(cancelled.outcome.exit_code(), 0);
    }

    #[test]
    fn test_replay_refuses_off_and_open_network() {
        use xqua_os::{SandboxMode, SandboxPolicy};
        let mut off = record(ProcessOutcome::Exited { exit: 0 }, 1);
        off.sandbox = "off".to_string();
        off.network = false;
        let mut empty = record(ProcessOutcome::Exited { exit: 0 }, 1);
        empty.sandbox = String::new();
        let auto = SandboxPolicy {
            mode: SandboxMode::Auto,
            ..SandboxPolicy::default()
        };
        let require = SandboxPolicy {
            mode: SandboxMode::Require,
            ..SandboxPolicy::default()
        };
        assert!(!should_replay(&off, false, false, None, 0, Some(&auto)));
        assert!(!should_replay(&off, false, false, None, 0, Some(&require)));
        assert!(!should_replay(&empty, false, false, None, 0, Some(&auto)));
        assert!(!should_replay(
            &empty,
            false,
            false,
            None,
            0,
            Some(&require)
        ));
        assert!(should_replay(
            &off,
            false,
            false,
            None,
            0,
            Some(&off_policy())
        ));
        let mut open = record(ProcessOutcome::Exited { exit: 0 }, 1);
        open.sandbox = "landlock-v4".to_string();
        open.network = true;
        let closed = SandboxPolicy {
            mode: SandboxMode::Auto,
            network: false,
            ..SandboxPolicy::default()
        };
        assert!(!should_replay(&open, false, false, None, 0, Some(&closed)));
        let same = SandboxPolicy {
            mode: SandboxMode::Auto,
            network: true,
            ..SandboxPolicy::default()
        };
        assert!(should_replay(&open, false, false, None, 0, Some(&same)));
        let mut seatbelt = record(ProcessOutcome::Exited { exit: 0 }, 1);
        seatbelt.sandbox = "seatbelt-v1".to_string();
        seatbelt.network = false;
        assert!(should_replay(&seatbelt, false, false, None, 0, Some(&auto)));
        assert!(should_replay(
            &seatbelt,
            false,
            false,
            None,
            0,
            Some(&require)
        ));
        seatbelt.network = true;
        assert!(!should_replay(
            &seatbelt,
            false,
            false,
            None,
            0,
            Some(&closed)
        ));

        let mut win_fallback = record(ProcessOutcome::Exited { exit: 0 }, 1);
        win_fallback.sandbox = "windows-restricted-v1".to_string();
        let mut unsupported = record(ProcessOutcome::Exited { exit: 0 }, 1);
        unsupported.sandbox = "unsupported".to_string();
        assert!(!should_replay(
            &win_fallback,
            false,
            false,
            None,
            0,
            Some(&require)
        ));
        assert!(!should_replay(
            &unsupported,
            false,
            false,
            None,
            0,
            Some(&require)
        ));
        let host_enforces_auto =
            xqua_os::predict_status(&auto).is_ok_and(|status| status.is_enforced());
        assert_eq!(
            should_replay(&win_fallback, false, false, None, 0, Some(&auto)),
            !host_enforces_auto
        );
        assert_eq!(
            should_replay(&unsupported, false, false, None, 0, Some(&auto)),
            !host_enforces_auto
        );

        assert!(!crate::policy::inflight_ok(
            Some(&off_policy()),
            Some(&auto)
        ));
        assert!(!crate::policy::inflight_ok(Some(&same), Some(&closed)));
    }

    fn off_policy() -> xqua_os::SandboxPolicy {
        xqua_os::SandboxPolicy {
            mode: xqua_os::SandboxMode::Off,
            ..xqua_os::SandboxPolicy::default()
        }
    }

    #[test]
    fn test_default_env_merges_declared_without_case_collision() {
        let mut declared = BTreeMap::new();
        declared.insert("Path".to_string(), "/custom/bin".to_string());
        declared.insert("CUSTOM_VAR".to_string(), "ok".to_string());
        let env = default_env(&declared);
        assert_eq!(xqua_os::env_get(&env, "CUSTOM_VAR"), Some("ok"));
        #[cfg(windows)]
        {
            assert_eq!(xqua_os::env_get(&env, "PATH"), Some("/custom/bin"));
            let path_keys = env
                .keys()
                .filter(|key| key.eq_ignore_ascii_case("PATH"))
                .count();
            assert_eq!(path_keys, 1);
        }
        #[cfg(not(windows))]
        {
            assert_eq!(xqua_os::env_get(&env, "Path"), Some("/custom/bin"));
        }
    }

    #[test]
    fn test_read_patch_supervisor_none_behavior() {
        let dir = xqua_test_support::scratch("sched-no-sup");
        let home_dir = dir.join("home");
        std::fs::create_dir_all(&home_dir).expect("home");
        let env_map =
            xqua_home::MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
        let host = Host::real();
        let home = Home::resolve(&env_map, &host).expect("resolve");
        home.ensure(&host).expect("ensure");
        let env = default_env(&BTreeMap::new());
        let path = env.get("PATH").cloned().unwrap_or_default();
        let spec = ActionSpec {
            tool: crate::action::resolve_tool("sh", &path).expect("sh"),
            argv: vec!["sh".into(), "-c".into(), "true".into()],
            cwd: RelPath::parse(".").unwrap(),
            inputs: BTreeMap::new(),
            env,
            host: "h".to_string(),
            target: "t".to_string(),
            outputs: vec![RelPath::parse("never_created.txt").unwrap()],
        };
        struct NullSink;
        impl Sink for NullSink {
            fn data(&mut self, _stream: Stream, _bytes: &[u8]) {}
        }
        let sched = Scheduler::new(
            &home,
            &host,
            Budget {
                cpu: 1,
                mem_bytes: 1 << 30,
                mem_per_job: 1 << 30,
                output_bytes: 1 << 20,
            },
        );
        // Require without supervisor fails closed with readpatch.unsupported before outputs_tree.
        let err = sched
            .execute(RunRequest {
                spec: spec.clone(),
                workdir: dir.clone(),
                session: "s".to_string(),
                checkout: "c".to_string(),
                no_cache: true,
                cancel: None,
                slot_wait: SlotWait::Deadline,
                base_env: BTreeMap::new(),
                scratch: None,
                inherit: Vec::new(),
                sink: Box::new(NullSink),
                sandbox: None,
                read_patch: ReadPatchMode::Require,
                read_patch_allowed_ro: Vec::new(),
                read_patch_root: None,
            })
            .expect_err("require without supervisor must fail");
        assert_eq!(err.code, "readpatch.unsupported");

        // Auto without supervisor degrades honestly to untraced/unsupported.
        let mut auto_spec = spec;
        auto_spec.outputs.clear();
        let out = sched
            .execute(RunRequest {
                spec: auto_spec,
                workdir: dir,
                session: "s".to_string(),
                checkout: "c".to_string(),
                no_cache: true,
                cancel: None,
                slot_wait: SlotWait::Deadline,
                base_env: BTreeMap::new(),
                scratch: None,
                inherit: Vec::new(),
                sink: Box::new(NullSink),
                sandbox: None,
                read_patch: ReadPatchMode::Auto,
                read_patch_allowed_ro: Vec::new(),
                read_patch_root: None,
            })
            .expect("auto without supervisor runs");
        assert_eq!(out.record().read_patch_status, "untraced");
        assert_eq!(out.record().read_patch_backend, "unsupported");
    }

    #[test]
    fn test_read_patch_replay_corrupt_and_missing_blob() {
        let dir = xqua_test_support::scratch("sched-rp-blob");
        let home_dir = dir.join("home");
        std::fs::create_dir_all(&home_dir).expect("home");
        let env_map =
            xqua_home::MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
        let host = Host::real();
        let home = Home::resolve(&env_map, &host).expect("resolve");
        home.ensure(&host).expect("ensure");
        let sched = Scheduler::new(
            &home,
            &host,
            Budget {
                cpu: 1,
                mem_bytes: 1 << 30,
                mem_per_job: 1 << 30,
                output_bytes: 1 << 20,
            },
        );
        let cas = Cas::new(&home, &host);

        // Missing blob -> miss (Ok(false)).
        let mut rec = record(ProcessOutcome::Exited { exit: 0 }, 1);
        rec.read_patch_status = "verified".to_string();
        rec.read_patch_blob = "a".repeat(64);
        assert!(
            !sched
                .read_patch_replay_ok(&home, &rec, ReadPatchMode::Auto, &dir)
                .expect("missing blob")
        );

        // Invalid JSON blob -> readpatch.corrupt (Invariant, exit 4).
        let bad_blob = cas.put_blob(b"{not valid readpatch").expect("put bad blob");
        rec.read_patch_blob = bad_blob.as_str().to_string();
        let err = sched
            .read_patch_replay_ok(&home, &rec, ReadPatchMode::Auto, &dir)
            .expect_err("corrupt blob");
        assert_eq!(err.code, "readpatch.corrupt");
        assert_eq!(err.exit, xqua_os::EXIT_INVARIANT);
    }
}
