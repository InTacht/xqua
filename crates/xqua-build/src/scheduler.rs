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
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::ExitStatus,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use xqua_cas::{
    BlobKey, Cas, TreeHash, canonical_json,
    hash::{DOMAIN_BLOB, DOMAIN_TREE, hash_bytes, hex_encode},
    validate_tree_entry_path,
};
use xqua_home::Home;
use xqua_os::{
    Clock, Error, FileMode, Fs, Host, LockHandle, LockMode, PathGrants, ProcessTree, RankedFile,
    ReadPatchBackend, ReadPatchMode, ReadPatchStatus, Result, SandboxMode, SandboxPolicy,
    SandboxStatus, SupervisedStdio, TraceHandle, TraceOutcome, TraceRequest, TraceSetupErrorKind,
};

use crate::{
    action::{ActionKey, ActionSpec, Budget, ProcessOutcome, RelPath, build_key},
    looks::Looks,
    readpatch::{
        CaptureClock, CrateReads, DirDigestResult, NormalizeConfig, READ_PATCH_TRACKED_VERSION,
        ReadPatch, ReadPatchVerification, ReplayPolicy, StagedSnapshot, UnitSandbox,
        collect_output_parent_stats, hash_dir_listing, hash_regular_file_blob,
        is_immutable_system_tree, materialize_read_patch_tracked,
        materialize_read_patch_with_parents, record_replay_policy, verify_read_patch,
    },
    remote::{RemoteActionStore, RemoteObjKind, RemoteObjRef},
    result::{ResultRecord, load_result, store_result},
    tree::outputs_tree,
    writepatch::{
        ERR_BAD_PATH, ERR_IO, ERR_TOO_LARGE, MAX_WRITE_PATCH_ENTRIES, MaterializeOptions,
        MaterializeReport, WritePatch, WritePatchEntry, WritePatchPayload, load_write_patch,
        materialize_write_patch, store_write_patch,
    },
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
    /// A `TMPDIR` replacing the key-derived scratch (a shared engine unit's
    /// `<store>/scratch/<name>`). Outside the key, like the default. It is
    /// emptied before the run, so the caller makes sure that no other run
    /// uses it.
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
    /// The crate directories a registry unit may read. With it, the rest of
    /// the home is not exempt.
    pub crate_reads: Option<CrateReads>,
    /// Optional pre-spawn snapshots for staged task inputs keyed by
    /// slash-separated relative path under `read_patch_root` (or `workdir`).
    pub staged_snapshots: Option<BTreeMap<String, StagedSnapshot>>,
    /// Looks at inputs that changed right before this request. Without them, such an
    /// input makes the `ReadPatch` racy.
    pub looks: Option<Arc<Looks>>,
}

/// How often a [`CancelWatch`] looks at its token.
const CANCEL_POLL: Duration = Duration::from_millis(20);

/// A thread that acts once when a token is cancelled, until it is stopped.
struct CancelWatch {
    stopped: Arc<AtomicBool>,
    thread: thread::JoinHandle<()>,
}

impl CancelWatch {
    fn start(token: CancelToken, on_cancel: impl FnOnce() + Send + 'static) -> Self {
        let stopped = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&stopped);
        let thread = thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                if token.is_cancelled() {
                    return on_cancel();
                }
                thread::park_timeout(CANCEL_POLL);
            }
        });
        CancelWatch { stopped, thread }
    }

    /// Wakes the thread and waits for its end, so it does not act any more.
    fn stop(self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.thread.thread().unpark();
        let _ = self.thread.join();
    }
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

/// One request to run a traced, sandboxed, slot-governed ephemeral process
/// (e.g. a compiled test binary or `rustdoc --test` doctest).
pub struct TracedEphemeralRequest {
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
    /// Optional `ReadPatch` syscall tracing request.
    pub trace: Option<TraceRequest>,
}

/// Captured result of a traced ephemeral execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TracedEphemeralOutcome {
    /// Process exit/signal/cancel outcome, captured output, and sandbox label.
    pub outcome: EphemeralOutcome,
    /// Detailed sandbox status recorded at spawn.
    pub sandbox_status: SandboxStatus,
    /// Raw `XQT1` trace outcome (`Off`, `Captured`, `Untraced`, `Truncated`, or `Aborted`).
    pub trace: TraceOutcome,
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
    /// Whether the child had its own loopback while the network was off. `None` when
    /// the child is an `xqua` that did not say what its suites or binary had.
    pub own_loopback: Option<bool>,
}

struct SpawnParams<'a> {
    tool_path: &'a Path,
    invoked: &'a str,
    argv: &'a [String],
    cwd: &'a Path,
    env: &'a BTreeMap<String, String>,
    inherit: &'a [&'a std::fs::File],
    sandbox: Option<SandboxPolicy>,
    grants: Option<&'a PathGrants>,
    use_supervisor: bool,
    stdio: EphemeralStdio,
    trace: Option<TraceRequest>,
    trace_skip_dir: Option<&'a Path>,
    trace_skip_dir_extra: Option<&'a Path>,
    trace_prefer_notify: bool,
}

struct Collected {
    outcome: EphemeralOutcome,
    sandbox: SandboxStatus,
    trace: TraceOutcome,
    /// How long it took to start the process.
    spawn_ns: u64,
}

/// What an execution did.
#[derive(Clone, Debug)]
pub enum Outcome {
    /// A stored finished result was returned without executing.
    Replayed(ResultRecord),
    /// A finished result was pulled from remote CAS, verified, stored locally, and replayed.
    RemoteReplayed {
        record: ResultRecord,
        remote: String,
    },
    /// The action executed and its result was stored.
    Executed(ResultRecord),
}

impl Outcome {
    /// The result record in any case.
    pub fn record(&self) -> &ResultRecord {
        match self {
            Outcome::Replayed(record)
            | Outcome::RemoteReplayed { record, .. }
            | Outcome::Executed(record) => record,
        }
    }

    /// True when the result was replayed from local or remote CAS without executing.
    pub fn is_replayed(&self) -> bool {
        matches!(self, Outcome::Replayed(_) | Outcome::RemoteReplayed { .. })
    }

    /// True when the result was pulled from remote CAS.
    pub fn is_remote_replayed(&self) -> bool {
        matches!(self, Outcome::RemoteReplayed { .. })
    }

    /// Sanitized remote URL when replayed from remote CAS.
    pub fn remote_origin(&self) -> Option<&str> {
        match self {
            Outcome::RemoteReplayed { remote, .. } => Some(remote.as_str()),
            _ => None,
        }
    }
}

/// Sleeps between MSVC `LNK1104` relinks. Four attempts, 1.12s total.
const LNK1104_BACKOFF_MS: [u64; 4] = [40, 120, 320, 640];

fn tool_base(name: &str) -> String {
    name.rsplit(['/', '\\'])
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase()
}

fn is_msvc_link_driver(base: &str) -> bool {
    matches!(
        base,
        "rustc" | "rustc.exe" | "clippy-driver" | "clippy-driver.exe"
    )
}

fn tool_drives_msvc_link(tool_path: &Path, argv0: &str) -> bool {
    let tool = tool_path.to_string_lossy();
    is_msvc_link_driver(&tool_base(&tool)) || is_msvc_link_driver(&tool_base(argv0))
}

fn is_transient_msvc_lnk1104(tool_path: &Path, argv0: &str, failed: bool, stderr: &[u8]) -> bool {
    if !cfg!(windows) || !failed || !tool_drives_msvc_link(tool_path, argv0) {
        return false;
    }
    String::from_utf8_lossy(stderr).contains("LNK1104")
}

/// External directories one action may read, split by whether a change there
/// has to stop a replay.
struct ExternalReads {
    /// Never recorded.
    exempt: Vec<PathBuf>,
    /// Can change without changing the action key: every read is recorded and
    /// revalidated before a replay.
    tracked: Vec<PathBuf>,
    /// The action has declared outputs in the caller's tree, which may hold
    /// files the action did not make.
    outputs: bool,
    /// A native engine unit: what cargo looks up above the root is recorded.
    parents: bool,
}

impl ExternalReads {
    fn classify(
        spec: &ActionSpec,
        base_env: &BTreeMap<String, String>,
        sandbox: Option<&SandboxPolicy>,
        declared: Vec<PathBuf>,
    ) -> Self {
        let tool_path = &spec.tool.tool_path;
        let tool_roots = [
            xqua_os::toolchain_root(tool_path),
            xqua_os::toolchain_link_root(tool_path),
        ]
        .into_iter()
        .flatten();
        // Reads under `/tmp` and `/var/tmp` stay `outside_root`, so an action
        // that makes them is never replayed.
        let path_dirs = [&spec.env, base_env]
            .into_iter()
            .filter_map(|env| xqua_os::env_get(env, "PATH"))
            .flat_map(std::env::split_paths)
            .filter(|dir| {
                dir.is_absolute() && !dir.starts_with("/tmp") && !dir.starts_with("/var/tmp")
            });

        if !declared.is_empty() {
            // ceiling: native engine units keep `PATH` directories and the
            // roots they declare exempt. An enforced build sandbox denies
            // reading `PATH` content, so a build script can replay a stale
            // read only with `[build] sandbox = "off"`, an unsupported
            // sandbox, or files under an explicit linker, `-I`, or sysroot
            // directory, revisit: when the shared unit store can replace an
            // entry whose ReadPatch is rejected instead of poisoning its key.
            let mut exempt = declared;
            exempt.extend(tool_roots);
            exempt.extend(path_dirs);
            return Self {
                exempt,
                tracked: Vec::new(),
                outputs: false,
                parents: true,
            };
        }

        // The key holds this file's hash, so a large tool binary is not hashed
        // again on every replay.
        let mut exempt = vec![tool_path.clone()];
        let mut tracked: Vec<PathBuf> = path_dirs.collect();
        if let Some(policy) = sandbox {
            tracked.extend(policy.ro_paths.iter().cloned());
            tracked.extend(policy.optional_ro_paths.iter().cloned());
        }
        for root in tool_roots {
            // ceiling: a rustup toolchain is identified by its tool hash and
            // version output, so `rustup component add` into the same
            // toolchain goes unseen, revisit: when a toolchain digest enters
            // `ToolId`.
            let rustup_layout = root
                .parent()
                .is_some_and(|parent| parent.ends_with("toolchains"));
            if rustup_layout && spec.tool.has_version() {
                exempt.push(root);
            } else {
                tracked.push(root);
            }
        }
        tracked.retain(|path| {
            !is_immutable_system_tree(path) && !exempt.iter().any(|root| path.starts_with(root))
        });
        Self {
            exempt,
            tracked,
            outputs: !spec.outputs.is_empty(),
            parents: false,
        }
    }

    /// False for a capture from a binary that dropped reads under `tracked` or
    /// in declared outputs. Actions with neither keep replaying old records.
    fn recorded_by(&self, patch: &ReadPatch) -> bool {
        (self.tracked.is_empty() || patch.v >= READ_PATCH_TRACKED_VERSION)
            && (!self.outputs || patch.output_reads)
    }
}

/// The scheduler bound to one home.
pub struct Scheduler<'a> {
    home: &'a Home,
    host: &'a Host<'a>,
    budget: Budget,
    supervisor: Option<PathBuf>,
    remote: Option<Arc<dyn RemoteActionStore>>,
    kill_leftovers: bool,
    /// Keys whose remote record was refused by [`ExternalReads::recorded_by`].
    refused_remote: Mutex<BTreeSet<String>>,
}

impl<'a> Scheduler<'a> {
    /// Bind the scheduler to a home, its seams, and the fixed job budget.
    pub fn new(home: &'a Home, host: &'a Host<'a>, budget: Budget) -> Self {
        Self {
            home,
            host,
            budget,
            supervisor: None,
            remote: None,
            kill_leftovers: false,
            refused_remote: Mutex::new(BTreeSet::new()),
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

    /// Kill what a piped child left running in its process group (its Job Object
    /// on Windows) as soon as the child itself exits. Foreground children share
    /// the caller's group and are never affected.
    ///
    /// `ceiling: on Unix a descendant that moved to another process group
    /// (setsid, setpgid) survives, revisit: cgroup or subreaper containment`.
    pub fn with_leftovers_killed(mut self) -> Self {
        self.kill_leftovers = true;
        self
    }

    /// Attach a remote action CAS store for pull-on-miss and push-on-exit-0.
    pub fn with_remote(mut self, remote: Arc<dyn RemoteActionStore>) -> Self {
        self.remote = Some(remote);
        self
    }

    /// The key of `spec`, using the PATH in its environment.
    pub fn key(&self, spec: &ActionSpec) -> Result<ActionKey> {
        let path = xqua_os::env_get(&spec.env, "PATH").unwrap_or("");
        build_key(spec, path)
    }

    /// Run or attach to one action.
    pub fn execute(&self, request: RunRequest) -> Result<Outcome> {
        self.execute_inner(request, false, true, None, None)
            .map(|(outcome, _)| outcome)
    }

    /// As [`Self::execute`], for a result that must not leave this checkout: a success
    /// gets no record, so nothing can push it to a remote, an older `xqua` included.
    pub fn execute_local(&self, request: RunRequest) -> Result<Outcome> {
        self.execute_local_with_trace_skip_dir(request, None)
    }

    /// As [`Self::execute_local`], optionally skipping ReadPatch tracing inside
    /// `trace_skip_dir` (e.g. a symlink-free incremental compilation directory).
    pub fn execute_local_with_trace_skip_dir(
        &self,
        request: RunRequest,
        trace_skip_dir: Option<PathBuf>,
    ) -> Result<Outcome> {
        self.execute_inner(request, false, false, trace_skip_dir, None)
            .map(|(outcome, _)| outcome)
    }

    /// As [`Self::execute_local_with_trace_skip_dir`], with an optional second
    /// symlink-free skip directory (e.g. local differential splicer directory).
    pub fn execute_local_with_trace_skip_dirs(
        &self,
        request: RunRequest,
        trace_skip_dir: Option<PathBuf>,
        trace_skip_dir_extra: Option<PathBuf>,
    ) -> Result<Outcome> {
        self.execute_inner(request, false, false, trace_skip_dir, trace_skip_dir_extra)
            .map(|(outcome, _)| outcome)
    }

    /// Run or attach to one action, returning the held rank-28 action lock so
    /// staged callers can finish atomic output promotion before GC sweeps the
    /// staged directory. Call [`Self::push_remote_record`] after dropping the
    /// lock if remote push is desired.
    pub fn execute_holding_lock(
        &self,
        request: RunRequest,
    ) -> Result<(Outcome, Option<RankedFile>)> {
        self.execute_inner(request, true, true, None, None)
    }

    /// Push a finished result record to the configured remote cache (if any).
    pub fn push_remote_record(&self, record: &ResultRecord) -> Result<()> {
        if !matches!(record.outcome, ProcessOutcome::Exited { exit: 0 }) {
            return Ok(());
        }
        let Some(ref remote) = self.remote else {
            return Ok(());
        };
        if !remote.can_write() {
            return Ok(());
        }
        let cas = Cas::new(self.home, self.host);
        let refused = self
            .refused_remote
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&record.key);
        if let Err(error) = try_remote_push(&cas, remote.as_ref(), record, refused) {
            if remote.is_required() {
                return Err(error);
            }
            remote.record_warning(&error.code, &error.message);
        }
        Ok(())
    }

    /// Materialize declared outputs from `record.write_patch_blob` into
    /// `dst_root` when a `WritePatch` manifest is attached. Returns `Ok(None)`
    /// when `record.write_patch_blob` is `None`.
    pub fn materialize_outputs(
        &self,
        record: &ResultRecord,
        dst_root: &Path,
        opts: MaterializeOptions,
    ) -> Result<Option<MaterializeReport>> {
        let Some(ref blob_str) = record.write_patch_blob else {
            return Ok(None);
        };
        let key = BlobKey::parse(blob_str.clone())?;
        let cas = Cas::new(self.home, self.host);
        let patch = load_write_patch(&cas, &key)?;
        let report = materialize_write_patch(self.host, &cas, &patch, dst_root, opts)?;
        Ok(Some(report))
    }

    fn execute_inner(
        &self,
        request: RunRequest,
        hold_lock: bool,
        record_success: bool,
        trace_skip_dir: Option<PathBuf>,
        trace_skip_dir_extra: Option<PathBuf>,
    ) -> Result<(Outcome, Option<RankedFile>)> {
        let entered_ns = self.host.clock.mono_ns();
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
            crate_reads,
            staged_snapshots,
            looks,
        } = request;
        let looks_present = looks.is_some();
        let rp_root = read_patch_root.as_deref().unwrap_or(&workdir);
        let external =
            ExternalReads::classify(&spec, &base_env, sandbox.as_ref(), read_patch_allowed_ro);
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
            && self.read_patch_replay_ok(&home, &record, read_patch, rp_root, &external)?
        {
            return Ok((Outcome::Replayed(record), hold_lock.then_some(lock_file)));
        }

        if !no_cache
            && let Some(ref remote) = self.remote
            && remote.can_read()
        {
            match self.try_remote_pull(
                &home,
                remote.as_ref(),
                &key,
                &spec,
                sandbox.as_ref(),
                read_patch,
                rp_root,
                &external,
            ) {
                Ok(Some(outcome)) => return Ok((outcome, hold_lock.then_some(lock_file))),
                Ok(None) => {}
                Err(error) => {
                    if remote.is_required() {
                        return Err(error);
                    }
                    remote.record_warning(&error.code, &error.message);
                }
            }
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
        let slot_asked_ns = clock.mono_ns();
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

        let slot_wait_ns = clock.mono_ns().saturating_sub(slot_asked_ns);

        // TMPDIR is key-derived, or fixed by the caller, and never enters the
        // key. Reads in there are not recorded, so what another run left must be
        // gone. The action lock, or the caller's for its own directory, passes to
        // the process group, so no process of such a run is alive. When the
        // scheduler owns the directory, reclaim it after the run.
        let made = match scratch {
            Some(path) => renew_dir(self.host.fs, &path).map(|()| (None, path)),
            None => {
                let dir = self.home.path("build/scratch").join(&key.key);
                let tmp = dir.join("tmp");
                renew_dir(self.host.fs, &dir)
                    .and_then(|()| self.host.fs.create_dir_all(&tmp))
                    .map(|()| (Some(dir), tmp))
            }
        };
        let (owned_scratch, scratch) = match made {
            Ok(made) => made,
            Err(error) => {
                let _ = self.host.fs.remove_file(&marker);
                return Err(Error::from_io("run.scratch", error));
            }
        };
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
        let prepared_ns = clock
            .mono_ns()
            .saturating_sub(entered_ns)
            .saturating_sub(slot_wait_ns);
        let shared_sink = Arc::new(Mutex::new(sink));
        struct RetrySink(Arc<Mutex<Box<dyn Sink>>>);
        impl Sink for RetrySink {
            fn data(&mut self, stream: Stream, bytes: &[u8]) {
                self.0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .data(stream, bytes);
            }
        }
        let mut prefer_notify = looks_present && read_patch != ReadPatchMode::Off;
        let run = loop {
            let attempt = self.spawn_and_collect(
                SpawnParams {
                    tool_path: &spec.tool.tool_path,
                    invoked: &spec.tool.invoked,
                    argv: &spec.argv,
                    cwd: &cwd,
                    env: &child_env,
                    inherit: &inherited,
                    sandbox: sandbox.clone(),
                    grants: None,
                    use_supervisor: true,
                    stdio: EphemeralStdio::PipedNullStdin,
                    trace: Some(TraceRequest {
                        mode: read_patch,
                        sense_impurities: false,
                    }),
                    trace_skip_dir: trace_skip_dir.as_deref(),
                    trace_skip_dir_extra: trace_skip_dir_extra.as_deref(),
                    trace_prefer_notify: prefer_notify,
                },
                cancel.clone(),
                Box::new(RetrySink(Arc::clone(&shared_sink))),
            );
            match attempt {
                Ok(collected)
                    if prefer_notify
                        && matches!(
                            &collected.trace,
                            TraceOutcome::Untraced { reason, .. } if reason == "needs_ptrace"
                        ) =>
                {
                    prefer_notify = false;
                    if let Some(ref dir) = owned_scratch {
                        let _ = self.host.fs.remove_dir_all(dir);
                        let _ = self.host.fs.create_dir_all(dir);
                    }
                    continue;
                }
                other => break other,
            }
        };
        if let Some(dir) = owned_scratch {
            let _ = self.host.fs.remove_dir_all(&dir);
        }
        let run = run?;
        let setup_ms = prepared_ns.saturating_add(run.spawn_ns) / 1_000_000;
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

        if let Some(ref snaps) = staged_snapshots
            && let Err(err) = verify_staged_snapshots(rp_root, snaps)
        {
            let _ = self.host.fs.remove_file(&marker);
            return Err(err);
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
        let (write_patch_blob, write_patch_entries) = if !spec.outputs.is_empty()
            && matches!(run.outcome.outcome, ProcessOutcome::Exited { exit: 0 })
        {
            match build_outputs_write_patch(self.host.fs, &cas, &workdir, &spec.outputs)? {
                Some((blob, entries)) => (Some(blob.as_str().to_string()), Some(entries)),
                None => (None, None),
            }
        } else {
            (None, None)
        };

        let trace_stops = match &run.trace {
            TraceOutcome::Captured { stops, .. } => *stops,
            _ => 0,
        };
        let (read_patch_status, read_patch_backend, read_patch_blob, read_patch_entries) =
            if matches!(run.outcome.outcome, ProcessOutcome::Exited { .. }) {
                let exclude_under_root: Vec<PathBuf> = spec
                    .outputs
                    .iter()
                    .map(|out| PathBuf::from(out.as_str()))
                    .collect();
                let config = NormalizeConfig {
                    root: rp_root,
                    scratch_dir: &canonical_scratch,
                    home_root: home.root(),
                    exclude_under_root: &exclude_under_root,
                    record_output_reads: external.outputs,
                    allowed_external_ro: &external.exempt,
                    allowed_rw_dirs: &[],
                    exempt_home_root: crate_reads.is_none(),
                    sense_impurities: false,
                    sysfs: crate::readpatch::SysfsReads::Dropped,
                    pre_output_parent_stats: &pre_output_parent_stats,
                    t0,
                    staged_snapshots: staged_snapshots.as_ref(),
                    crate_reads: crate_reads.as_ref(),
                    looks: looks.as_deref(),
                };
                let captured = if external.parents {
                    let label = run.sandbox.label();
                    let git_configs = crate::readpatch::user_git_config_paths(&child_env);
                    let worktree_git_dirs = crate::readpatch::worktree_git_dirs(config.root);
                    let unit_sandbox = UnitSandbox {
                        label: &label,
                        policy: sandbox.as_ref(),
                        git_configs: &git_configs,
                        worktree_git_dirs: &worktree_git_dirs,
                    };
                    materialize_read_patch_with_parents(
                        run.trace,
                        read_patch,
                        &config,
                        unit_sandbox,
                    )?
                } else {
                    materialize_read_patch_tracked(
                        run.trace,
                        read_patch,
                        &config,
                        &external.tracked,
                    )?
                };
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
            setup_ms,
            trace_stops,
            session,
            checkout,
            host: spec.host.clone(),
            sandbox: if sandbox.is_some() {
                run.sandbox.label()
            } else {
                String::new()
            },
            network: sandbox.as_ref().is_some_and(|policy| policy.network),
            own_loopback: run.sandbox.own_loopback(),
            read_patch_status,
            read_patch_backend,
            read_patch_blob,
            read_patch_entries,
            write_patch_blob,
            write_patch_entries,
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
        let success = matches!(record.outcome, ProcessOutcome::Exited { exit: 0 });
        if record_success || !success {
            store_result(&cas, &record)?;
        }
        let _ = self.host.fs.remove_file(&marker);
        if hold_lock {
            return Ok((Outcome::Executed(record), Some(lock_file)));
        }
        // Release rank 28 before remote push so waiting local peers can replay immediately.
        drop(lock_file);
        if record_success {
            self.push_remote_record(&record)?;
        }
        Ok((Outcome::Executed(record), None))
    }

    /// Run a non-cached, lock-free child process (e.g. a compiled test binary,
    /// `rustdoc --test`, `cargo fmt`, or `xqua exec`) after enforcing the
    /// write-ahead barrier. Bypasses `self.supervisor` unless macOS Seatbelt
    /// enforcement requires supervisor supervision (`sandbox` is `Some(p)`
    /// with `p.mode != SandboxMode::Off`).
    pub fn run_ephemeral(&self, request: EphemeralRequest) -> Result<EphemeralOutcome> {
        self.run_ephemeral_granted(request, None)
    }

    /// Like [`Scheduler::run_ephemeral`], with paths that the user granted on top of
    /// the sandbox policy. This is the only entry that takes grants, so a run that
    /// has them is never cached, replayed, or sent to a daemon or remote.
    pub fn run_ephemeral_granted(
        &self,
        request: EphemeralRequest,
        grants: Option<&PathGrants>,
    ) -> Result<EphemeralOutcome> {
        if grants.is_some() {
            let Some(policy) = request
                .sandbox
                .as_ref()
                .filter(|policy| policy.mode != SandboxMode::Off)
            else {
                return Err(Error::invariant(
                    "grant.no_sandbox",
                    "path grants need a sandbox",
                ));
            };
            if !policy.deny_ro_paths.is_empty() || !policy.ro_override_paths.is_empty() {
                return Err(Error::invariant(
                    "grant.denied_paths",
                    "path grants cannot be combined with a policy that denies paths",
                ));
            }
        }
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
                own_loopback: Some(false),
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
                    grants,
                    use_supervisor: false,
                    stdio: request.stdio,
                    trace: None,
                    trace_skip_dir: None,
                    trace_skip_dir_extra: None,
                    trace_prefer_notify: false,
                },
                request.cancel,
                request.sink,
            )?
            .outcome)
    }

    /// Run a non-cached, slot-governed ephemeral child process (such as a compiled
    /// test binary or `rustdoc --test` doctest) with optional sandboxing and
    /// `ReadPatch` syscall tracing after enforcing the write-ahead barrier.
    pub fn run_ephemeral_traced(
        &self,
        request: TracedEphemeralRequest,
    ) -> Result<TracedEphemeralOutcome> {
        self.host.barrier()?;
        let Some(invoked) = request.argv.first() else {
            return Err(Error::operational(
                "run.spawn",
                "an ephemeral execution needs a non-empty argv",
            ));
        };
        let cancelled_outcome = |sandbox: &Option<SandboxPolicy>| TracedEphemeralOutcome {
            outcome: EphemeralOutcome {
                outcome: ProcessOutcome::Cancelled,
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: 0,
                sandbox: if sandbox.is_none() {
                    "off".to_string()
                } else {
                    "cancelled".to_string()
                },
                own_loopback: Some(false),
            },
            sandbox_status: SandboxStatus::Off,
            trace: TraceOutcome::Off,
        };
        if request
            .cancel
            .as_ref()
            .is_some_and(CancelToken::is_cancelled)
        {
            return Ok(cancelled_outcome(&request.sandbox));
        }
        if request
            .trace
            .is_some_and(|req| req.mode == ReadPatchMode::Require)
            && !self.read_patch_supported()
        {
            return Err(Error::operational(
                "readpatch.unsupported",
                "read-patch require cannot trace on this host/scheduler; pass --read-patch auto or --read-patch off",
            ));
        }
        let slot = match request.cancel.as_ref() {
            Some(token) => match self.acquire_slot_until(Some(token))? {
                Some(slot) => slot,
                None => return Ok(cancelled_outcome(&request.sandbox)),
            },
            None => {
                let home = self.home.renew_lock_deadline(self.host.clock.mono_ns());
                self.acquire_slot(home.lock_deadline_ns())?
            }
        };
        let trace_active = request
            .trace
            .is_some_and(|req| req.mode != ReadPatchMode::Off);
        let collected = self.spawn_and_collect(
            SpawnParams {
                tool_path: &request.program,
                invoked,
                argv: &request.argv,
                cwd: &request.workdir,
                env: &request.env,
                inherit: &[],
                sandbox: request.sandbox,
                grants: None,
                use_supervisor: trace_active,
                stdio: request.stdio,
                trace: request.trace,
                trace_skip_dir: None,
                trace_skip_dir_extra: None,
                trace_prefer_notify: false,
            },
            request.cancel,
            request.sink,
        );
        drop(slot);
        let collected = collected?;
        if let TraceOutcome::SetupError {
            kind,
            errno,
            ref reason,
        } = collected.trace
        {
            return Err(map_trace_setup_error(kind, errno, reason));
        }
        Ok(TracedEphemeralOutcome {
            outcome: collected.outcome,
            sandbox_status: collected.sandbox,
            trace: collected.trace,
        })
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
        external: &ExternalReads,
    ) -> Result<bool> {
        match record_replay_policy(record, mode, || self.tracer()) {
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
                if !external.recorded_by(&patch) {
                    return Ok(false);
                }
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

    /// The tracer that a new run of this scheduler would use.
    fn tracer(&self) -> ReadPatchBackend {
        if self.supervisor.is_some() {
            self.host.fs.read_patch_probe().backend
        } else {
            ReadPatchBackend::Unsupported
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn try_remote_pull(
        &self,
        home: &Home,
        remote: &dyn RemoteActionStore,
        key: &ActionKey,
        spec: &ActionSpec,
        sandbox: Option<&SandboxPolicy>,
        read_patch: ReadPatchMode,
        rp_root: &Path,
        external: &ExternalReads,
    ) -> Result<Option<Outcome>> {
        let Some(payload) = remote.get_record(&key.key)? else {
            return Ok(None);
        };
        let mut bytes_down = payload.len() as u64;
        let record: ResultRecord = serde_json::from_slice(&payload).map_err(|e| {
            Error::invariant("remote.corrupt", format!("invalid remote record JSON: {e}"))
        })?;
        let expected_outputs: Vec<&str> = spec.outputs.iter().map(RelPath::as_str).collect();
        let actual_outputs: Vec<&str> = record.outputs.iter().map(String::as_str).collect();
        if record.key != key.key
            || record.platform_key != key.platform_key
            || record.task_key != key.task_key
            || record.tool.version_hash != spec.tool.version_hash
            || actual_outputs != expected_outputs
        {
            return Err(Error::invariant(
                "remote.corrupt",
                format!("remote record {} metadata mismatch", key.key),
            ));
        }
        if !record.outcome.is_replayable() || !crate::policy::replay_ok(&record, sandbox) {
            return Ok(None);
        }
        let policy = record_replay_policy(&record, read_patch, || self.tracer());
        if policy == ReplayPolicy::MustReexecute
            || policy == ReplayPolicy::VerifyBlob && record.read_patch_blob.is_empty()
        {
            return Ok(None);
        }
        let cas = Cas::new(home, self.host);

        let read_patch_bytes = if !record.read_patch_blob.is_empty() {
            let rp_key = BlobKey::parse(record.read_patch_blob.clone()).map_err(|e| {
                Error::invariant(
                    "remote.corrupt",
                    format!("invalid read_patch_blob key: {}", e.message),
                )
            })?;
            let (bytes, from_remote) = match cas.get_blob(&rp_key) {
                Ok(b) => (b, false),
                Err(e) if e.code == "cas.missing" => {
                    let b = remote.get_blob(&rp_key)?.ok_or_else(|| {
                        Error::invariant(
                            "remote.corrupt",
                            format!("missing remote read_patch_blob {rp_key}"),
                        )
                    })?;
                    verify_remote_blob(&rp_key, &b)?;
                    bytes_down = bytes_down.saturating_add(b.len() as u64);
                    (b, true)
                }
                Err(e) => return Err(e),
            };
            let patch: ReadPatch = serde_json::from_slice(&bytes).map_err(|e| {
                Error::invariant(
                    "remote.corrupt",
                    format!("corrupt remote read_patch_blob {rp_key}: {e}"),
                )
            })?;
            if patch.is_root_bound() || policy == ReplayPolicy::VerifyBlob {
                if patch.is_root_bound() || !external.recorded_by(&patch) {
                    self.refused_remote
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(key.key.clone());
                    return Ok(None);
                }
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
                if verification != ReadPatchVerification::Fresh {
                    return Ok(None);
                }
            }
            from_remote.then_some(bytes)
        } else {
            if read_patch == ReadPatchMode::Require {
                return Ok(None);
            }
            None
        };

        let mut blobs_to_commit: Vec<Vec<u8>> = Vec::new();
        for blob_str in [&record.stdout_blob, &record.stderr_blob] {
            if blob_str.is_empty() {
                continue;
            }
            let blob_key = BlobKey::parse(blob_str.clone()).map_err(|e| {
                Error::invariant("remote.corrupt", format!("invalid blob key: {}", e.message))
            })?;
            if let Some(bytes) = fetch_and_verify_blob(&cas, remote, &blob_key, &mut bytes_down)? {
                blobs_to_commit.push(bytes);
            }
        }
        if let Some(bytes) = read_patch_bytes {
            blobs_to_commit.push(bytes);
        }

        if !spec.outputs.is_empty()
            && matches!(record.outcome, ProcessOutcome::Exited { exit: 0 })
            && record.output_tree.is_empty()
        {
            return Err(Error::invariant(
                "remote.corrupt",
                format!("remote record {} missing output_tree", key.key),
            ));
        }
        let tree_to_commit = if !record.output_tree.is_empty() {
            let tree_key = TreeHash::parse(record.output_tree.clone()).map_err(|e| {
                Error::invariant("remote.corrupt", format!("invalid tree key: {}", e.message))
            })?;
            let (tree_bytes, tree_from_remote) = match cas.get_tree(&tree_key) {
                Ok(b) => (b, false),
                Err(e) if e.code == "cas.missing" => {
                    let b = remote.get_tree(&tree_key)?.ok_or_else(|| {
                        Error::invariant(
                            "remote.corrupt",
                            format!("missing remote output_tree {tree_key}"),
                        )
                    })?;
                    if hex_encode(&hash_bytes(DOMAIN_TREE, &b)) != tree_key.as_str() {
                        return Err(Error::invariant(
                            "remote.hash_mismatch",
                            format!("remote output_tree {tree_key} failed BLAKE3 check"),
                        ));
                    }
                    bytes_down = bytes_down.saturating_add(b.len() as u64);
                    (b, true)
                }
                Err(e) => return Err(e),
            };
            let tree_blobs = parse_and_validate_tree_blobs(&tree_bytes)?;
            for blob_key in tree_blobs {
                if let Some(bytes) =
                    fetch_and_verify_blob(&cas, remote, &blob_key, &mut bytes_down)?
                {
                    blobs_to_commit.push(bytes);
                }
            }
            tree_from_remote.then_some(tree_bytes)
        } else {
            None
        };

        for bytes in blobs_to_commit {
            cas.put_blob(&bytes)?;
        }
        if let Some(tree_bytes) = tree_to_commit {
            cas.put_tree(&tree_bytes)?;
        }
        store_result(&cas, &record)?;
        remote.record_hit(bytes_down);
        Ok(Some(Outcome::RemoteReplayed {
            record,
            remote: remote.sanitized_url(),
        }))
    }

    fn spawn_and_collect(
        &self,
        params: SpawnParams<'_>,
        cancel: Option<CancelToken>,
        sink: Box<dyn Sink>,
    ) -> Result<Collected> {
        let sink = Arc::new(Mutex::new(sink));
        let mut attempt = 0usize;
        loop {
            let collected = self.spawn_once(&params, cancel.clone(), &sink)?;
            let failed = matches!(
                collected.outcome.outcome,
                ProcessOutcome::Exited { exit } if exit != 0
            );
            let argv0 = params.argv.first().map(String::as_str).unwrap_or("");
            if attempt >= LNK1104_BACKOFF_MS.len()
                || !is_transient_msvc_lnk1104(
                    params.tool_path,
                    argv0,
                    failed,
                    &collected.outcome.stderr,
                )
                || cancel.as_ref().is_some_and(CancelToken::is_cancelled)
            {
                return Ok(collected);
            }
            thread::sleep(Duration::from_millis(LNK1104_BACKOFF_MS[attempt]));
            attempt += 1;
        }
    }

    fn spawn_once(
        &self,
        params: &SpawnParams<'_>,
        cancel: Option<CancelToken>,
        sink: &Arc<Mutex<Box<dyn Sink>>>,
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
                    grants: params.grants,
                    stdio,
                    trace: active_trace,
                    trace_skip_dir: params.trace_skip_dir,
                    trace_skip_dir_extra: params.trace_skip_dir_extra,
                    trace_prefer_notify: params.trace_prefer_notify,
                };
                let (tree, _status, handle) =
                    ProcessTree::spawn_supervised_traced(&supervised).map_err(map_spawn)?;
                (tree, handle)
            }
            _ => {
                let direct = xqua_os::DirectCommand {
                    argv: params.argv,
                    tool_path: params.tool_path,
                    invoked: params.invoked,
                    cwd: params.cwd,
                    env: params.env,
                    inherit: params.inherit,
                    sandbox: params.sandbox.as_ref(),
                    grants: params.grants,
                    stdio,
                };
                let tree = ProcessTree::spawn_direct(&direct).map_err(map_spawn)?;
                let handle = match params.trace {
                    None
                    | Some(TraceRequest {
                        mode: ReadPatchMode::Off,
                        ..
                    }) => TraceHandle::off(),
                    Some(TraceRequest {
                        mode: ReadPatchMode::Auto,
                        ..
                    }) => TraceHandle::immediate(TraceOutcome::Untraced {
                        backend: ReadPatchBackend::Unsupported,
                        reason: "no supervisor configured".to_string(),
                    }),
                    Some(TraceRequest {
                        mode: ReadPatchMode::Require,
                        ..
                    }) => TraceHandle::immediate(TraceOutcome::SetupError {
                        kind: TraceSetupErrorKind::Unsupported,
                        errno: 0,
                        reason: "read-patch require needs a supervisor".to_string(),
                    }),
                };
                (tree, handle)
            }
        };
        let spawn_ns = self.host.clock.mono_ns().saturating_sub(started_ns);
        let sandbox_status = tree.sandbox_status().clone();
        let pid = tree.id();

        let sink = Arc::clone(sink);
        let limit = self.budget.output_bytes;
        let stdout_handle = tree
            .take_stdout()
            .map(|reader| reader_thread(reader, Stream::Stdout, Arc::clone(&sink), limit));
        let stderr_handle = tree
            .take_stderr()
            .map(|reader| reader_thread(reader, Stream::Stderr, Arc::clone(&sink), limit));
        let trace_thread = thread::spawn(move || trace_handle.collect());

        let killed = Arc::new(AtomicBool::new(false));
        let watch = cancel.map(|token| {
            let killed = Arc::clone(&killed);
            CancelWatch::start(token, move || {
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
            })
        });

        let status = if self.kill_leftovers && !foreground {
            tree.wait_killing_leftovers()
        } else {
            tree.wait()
        };
        if let Some(watch) = watch {
            watch.stop();
        }
        let status = status.map_err(|e| Error::operational("run.wait", e.to_string()))?;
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
                own_loopback: Some(sandbox_status.own_loopback()),
            },
            sandbox: sandbox_status,
            trace,
            spawn_ns,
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

/// Make `path` an empty directory. Whatever is there is removed, read-only or
/// not, without following a link.
fn empty_dir(fs: &dyn Fs, path: &Path) -> std::io::Result<()> {
    match fs.file_stat(path)? {
        None => {}
        Some(stat) if stat.is_dir || stat.is_symlink => fs.remove_dir_all(path)?,
        Some(_) => fs.remove_file(path)?,
    }
    fs.create_dir_all(path)
}

/// Make `path`, which has to stay the same between runs because a result can
/// contain it, an empty directory. What cannot be removed is moved aside, to
/// `<path>.<random>`.
/// ceiling: a directory that cannot be moved either (an immutable flag on
/// `path` itself, a file still open on Windows) is an error, revisit: when it
/// is seen outside of tests.
pub fn renew_dir(fs: &dyn Fs, path: &Path) -> std::io::Result<()> {
    empty_dir(fs, path).or_else(|_| {
        fs.rename(path, &path.with_extension(xqua_os::random_16_hex()?))?;
        fs.create_dir_all(path)
    })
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
    if let Some((code, rest)) = message.split_once(": ")
        && (code.starts_with("grant.") || code.starts_with("native."))
    {
        Error::operational(code, rest)
    } else if let Some(rest) = message.strip_prefix("readpatch.unsupported:") {
        Error::operational("readpatch.unsupported", rest.trim().to_string())
    } else if message.contains("readpatch.unsupported:") {
        Error::operational("readpatch.unsupported", message)
    } else if error.kind() == std::io::ErrorKind::Unsupported
        || message.contains("sandbox.unsupported")
    {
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

fn verify_remote_blob(key: &BlobKey, bytes: &[u8]) -> Result<()> {
    if hex_encode(&hash_bytes(DOMAIN_BLOB, bytes)) != key.as_str() {
        return Err(Error::invariant(
            "remote.hash_mismatch",
            format!("remote blob {key} failed BLAKE3 check"),
        ));
    }
    Ok(())
}

fn fetch_and_verify_blob(
    cas: &Cas<'_>,
    remote: &dyn RemoteActionStore,
    key: &BlobKey,
    bytes_down: &mut u64,
) -> Result<Option<Vec<u8>>> {
    match cas.get_blob(key) {
        Ok(_) => Ok(None),
        Err(e) if e.code == "cas.missing" => {
            let bytes = remote.get_blob(key)?.ok_or_else(|| {
                Error::invariant("remote.corrupt", format!("missing remote blob {key}"))
            })?;
            verify_remote_blob(key, &bytes)?;
            *bytes_down = bytes_down.saturating_add(bytes.len() as u64);
            Ok(Some(bytes))
        }
        Err(e) => Err(e),
    }
}

fn parse_and_validate_tree_blobs(manifest: &[u8]) -> Result<Vec<BlobKey>> {
    let value: serde_json::Value = serde_json::from_slice(manifest).map_err(|e| {
        Error::invariant("remote.corrupt", format!("tree manifest is not JSON: {e}"))
    })?;
    let entries = value
        .get("entries")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| Error::invariant("remote.corrupt", "tree manifest has no entries array"))?;
    let mut blobs = Vec::new();
    for entry in entries {
        let path = entry
            .get("path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| Error::invariant("remote.corrupt", "tree manifest entry has no path"))?;
        validate_tree_entry_path(path).map_err(|why| {
            Error::invariant(
                "remote.corrupt",
                format!("tree manifest entry {path:?}: {why}"),
            )
        })?;
        let kind = entry
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| Error::invariant("remote.corrupt", "tree manifest entry has no kind"))?;
        match kind {
            "file" => {
                let blob_str = entry
                    .get("blob")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| Error::invariant("remote.corrupt", "file entry has no blob"))?;
                let blob_key = BlobKey::parse(blob_str.to_string()).map_err(|e| {
                    Error::invariant(
                        "remote.corrupt",
                        format!("invalid tree blob key: {}", e.message),
                    )
                })?;
                blobs.push(blob_key);
            }
            "symlink" => {
                if entry
                    .get("target")
                    .and_then(serde_json::Value::as_str)
                    .is_none()
                {
                    return Err(Error::invariant(
                        "remote.corrupt",
                        "symlink entry has no target",
                    ));
                }
            }
            other => {
                return Err(Error::invariant(
                    "remote.corrupt",
                    format!("unsupported tree entry kind {other:?}"),
                ));
            }
        }
    }
    Ok(blobs)
}

/// True when another home can replay `record` where an older one is refused.
fn replaces_refused(cas: &Cas<'_>, record: &ResultRecord) -> Result<bool> {
    if record.read_patch_blob.is_empty() {
        return Ok(false);
    }
    let blob = cas.get_blob(&BlobKey::parse(record.read_patch_blob.clone())?)?;
    let patch: ReadPatch = serde_json::from_slice(&blob)
        .map_err(|e| Error::invariant("result.corrupt", format!("read patch JSON: {e}")))?;
    let complete = patch.v >= READ_PATCH_TRACKED_VERSION || patch.output_reads;
    Ok(complete && !patch.racy && !patch.outside_root)
}

fn try_remote_push(
    cas: &Cas<'_>,
    remote: &dyn RemoteActionStore,
    record: &ResultRecord,
    refused: bool,
) -> Result<()> {
    const MAX_BATCH: usize = 256;
    let mut blob_keys: BTreeSet<String> = BTreeSet::new();
    for blob_str in [
        &record.stdout_blob,
        &record.stderr_blob,
        &record.read_patch_blob,
    ] {
        if !blob_str.is_empty() {
            blob_keys.insert(blob_str.clone());
        }
    }
    let tree_bytes = if !record.output_tree.is_empty() {
        let tree_key = TreeHash::parse(record.output_tree.clone())?;
        let bytes = cas.get_tree(&tree_key)?;
        for blob in parse_and_validate_tree_blobs(&bytes)? {
            blob_keys.insert(blob.as_str().to_string());
        }
        Some((tree_key, bytes))
    } else {
        None
    };
    let mut refs: Vec<RemoteObjRef> = blob_keys
        .iter()
        .map(|k| RemoteObjRef {
            kind: RemoteObjKind::Blob,
            key: k.clone(),
        })
        .collect();
    if let Some((ref tree_key, _)) = tree_bytes {
        refs.push(RemoteObjRef {
            kind: RemoteObjKind::Tree,
            key: tree_key.as_str().to_string(),
        });
    }
    refs.push(RemoteObjRef {
        kind: RemoteObjKind::Record,
        key: record.key.clone(),
    });

    let mut missing = Vec::new();
    for chunk in refs.chunks(MAX_BATCH) {
        missing.extend(remote.find_missing(chunk)?);
    }

    let mut bytes_up = 0u64;
    let missing_blobs: BTreeSet<&str> = missing
        .iter()
        .filter(|r| r.kind == RemoteObjKind::Blob)
        .map(|r| r.key.as_str())
        .collect();
    for key_str in &missing_blobs {
        let key = BlobKey::parse((*key_str).to_string())?;
        let bytes = cas.get_blob(&key)?;
        remote.put_blob(&key, &bytes)?;
        bytes_up = bytes_up.saturating_add(bytes.len() as u64);
    }
    if let Some((ref tree_key, ref bytes)) = tree_bytes
        && missing
            .iter()
            .any(|r| r.kind == RemoteObjKind::Tree && r.key == tree_key.as_str())
    {
        remote.put_tree(tree_key, bytes)?;
        bytes_up = bytes_up.saturating_add(bytes.len() as u64);
    }
    if missing
        .iter()
        .any(|r| r.kind == RemoteObjKind::Record && r.key == record.key)
    {
        let payload = canonical_json(record)?;
        remote.put_record(&record.key, &payload)?;
        bytes_up = bytes_up.saturating_add(payload.len() as u64);
    } else if refused && replaces_refused(cas, record)? {
        let payload = canonical_json(record)?;
        if remote.replace_record(&record.key, &payload)? {
            bytes_up = bytes_up.saturating_add(payload.len() as u64);
        }
    }
    remote.record_push(bytes_up);
    Ok(())
}

fn verify_staged_snapshots(root: &Path, snaps: &BTreeMap<String, StagedSnapshot>) -> Result<()> {
    for (rel, snap) in snaps {
        let full = root.join(rel);
        let st = match xqua_os::file_stat(&full) {
            Ok(Some(st)) => st,
            Ok(None) => {
                return Err(Error::operational(
                    "task.stage_mutated",
                    format!("staged input {rel:?} disappeared during execution"),
                ));
            }
            Err(e) => {
                return Err(Error::operational(
                    "task.stage_mutated",
                    format!("staged input {rel:?} could not be stat'd post-exit: {e}"),
                ));
            }
        };
        if st.is_symlink || st.is_dir {
            return Err(Error::operational(
                "task.stage_mutated",
                format!("staged input {rel:?} changed type during execution"),
            ));
        }
        let Some(blob) = hash_regular_file_blob(&full)? else {
            return Err(Error::operational(
                "task.stage_mutated",
                format!("staged input {rel:?} ceased to be a regular file during execution"),
            ));
        };
        // Compare stat + digest directly (not `matches_unchanged`, which
        // gates on `unshared` for racy_read suppression) so unmutated ext4
        // hardlink fallbacks pass while any mutation triggers stage_mutated.
        let unchanged = snap.dev == st.dev
            && snap.ino == st.ino
            && snap.size == st.size
            && snap.mtime_ns == st.mtime_ns
            && snap.ctime_ns == st.ctime_ns
            && snap.blob == blob;
        if !unchanged {
            return Err(Error::operational(
                "task.stage_mutated",
                format!("staged input {rel:?} was mutated during execution"),
            ));
        }
    }
    Ok(())
}

/// Return `true` when `record` carries a `ReadPatch` blob whose `racy` flag is set.
///
/// Returns `false` when `record` has no `ReadPatch` blob, the blob is missing,
/// or the blob cannot be decoded as a [`ReadPatch`].
pub fn last_read_patch_racy(cas: &Cas<'_>, record: &ResultRecord) -> bool {
    if record.read_patch_blob.is_empty() {
        return false;
    }
    let Ok(key) = BlobKey::parse(record.read_patch_blob.clone()) else {
        return false;
    };
    let Ok(bytes) = cas.get_blob(&key) else {
        return false;
    };
    serde_json::from_slice::<ReadPatch>(&bytes).is_ok_and(|patch| patch.racy)
}

fn build_outputs_write_patch(
    fs: &dyn Fs,
    cas: &Cas<'_>,
    workdir: &Path,
    outputs: &[RelPath],
) -> Result<Option<(BlobKey, u32)>> {
    if outputs.is_empty() {
        return Ok(None);
    }
    // BTreeSet deduplicates overlapping declared outputs and orders by UTF-8 path bytes.
    let mut collected: BTreeSet<String> = BTreeSet::new();
    for rel in outputs {
        let abs = workdir.join(rel.as_str());
        let Some(stat) = fs.file_stat(&abs).map_err(|e| Error::from_io(ERR_IO, e))? else {
            return Err(Error::operational(
                "run.output_missing",
                format!("{}: missing output", rel.as_str()),
            ));
        };
        if stat.is_dir {
            let mut stack = vec![(abs, rel.as_str().to_string())];
            while let Some((dir, dir_rel)) = stack.pop() {
                let dir_entries = fs.read_dir(&dir).map_err(|e| Error::from_io(ERR_IO, e))?;
                for entry in dir_entries {
                    let child_rel = format!("{dir_rel}/{}", entry.name);
                    let child_abs = dir.join(&entry.name);
                    let Some(child_stat) = fs
                        .file_stat(&child_abs)
                        .map_err(|e| Error::from_io(ERR_IO, e))?
                    else {
                        continue;
                    };
                    if child_stat.is_dir {
                        stack.push((child_abs, child_rel));
                    } else {
                        collected.insert(child_rel);
                        if collected.len() > MAX_WRITE_PATCH_ENTRIES {
                            return Ok(None);
                        }
                    }
                }
            }
        } else {
            collected.insert(rel.as_str().to_string());
            if collected.len() > MAX_WRITE_PATCH_ENTRIES {
                return Ok(None);
            }
        }
    }

    let mut entries = Vec::with_capacity(collected.len());
    for rel_str in collected {
        let abs = workdir.join(&rel_str);
        let Some(stat) = fs.file_stat(&abs).map_err(|e| Error::from_io(ERR_IO, e))? else {
            return Err(Error::operational(
                "run.output_missing",
                format!("{rel_str}: missing output"),
            ));
        };
        if stat.is_symlink {
            let target = fs.read_link(&abs).map_err(|e| Error::from_io(ERR_IO, e))?;
            let target_str = target
                .to_str()
                .ok_or_else(|| {
                    Error::invariant(
                        ERR_BAD_PATH,
                        format!("non-UTF-8 symlink target at {rel_str:?}"),
                    )
                })?
                .to_string();
            entries.push(WritePatchEntry::Created {
                path: rel_str,
                payload: WritePatchPayload::Symlink { target: target_str },
            });
        } else if !stat.is_dir {
            let bytes = fs.read(&abs).map_err(|e| Error::from_io(ERR_IO, e))?;
            let blob = cas.put_blob(&bytes)?;
            let mode = stat.mode & 0o777;
            let size = bytes.len() as u64;
            entries.push(WritePatchEntry::Created {
                path: rel_str,
                payload: WritePatchPayload::File { blob, mode, size },
            });
        }
    }

    let count = entries.len();
    if count > MAX_WRITE_PATCH_ENTRIES {
        return Ok(None);
    }
    let patch = match WritePatch::new(entries) {
        Ok(patch) => patch,
        Err(err) if err.code == ERR_TOO_LARGE => return Ok(None),
        Err(err) => return Err(err),
    };
    let manifest_key = match store_write_patch(cas, &patch) {
        Ok(key) => key,
        Err(err) if err.code == ERR_TOO_LARGE => return Ok(None),
        Err(err) => return Err(err),
    };
    Ok(Some((manifest_key, count as u32)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NO_EXTERNAL: ExternalReads = ExternalReads {
        exempt: Vec::new(),
        tracked: Vec::new(),
        outputs: false,
        parents: false,
    };
    use crate::action::ToolId;

    /// Every run ends with this, so it must not wait for the next poll.
    #[test]
    fn test_cancel_watch_stops_at_once() {
        let fastest = (0..20)
            .map(|_| {
                let watch = CancelWatch::start(CancelToken::new(), || panic!("not cancelled"));
                thread::sleep(CANCEL_POLL / 4);
                let started = std::time::Instant::now();
                watch.stop();
                started.elapsed()
            })
            .min()
            .expect("runs");
        assert!(fastest < CANCEL_POLL / 4, "{fastest:?}");
    }

    #[test]
    fn test_transient_msvc_lnk1104_matches_rustc_only() {
        let rustc = Path::new("/toolchain/bin/rustc");
        let stderr = b"error: linking with `link.exe` failed: exit code: 1104\nLINK : fatal error LNK1104: cannot open file 'deps/pkg.pdb'\n";
        assert!(tool_drives_msvc_link(rustc, "rustc"));
        assert!(tool_drives_msvc_link(
            Path::new(r"C:\rust\clippy-driver.exe"),
            "clippy-driver.exe"
        ));
        assert!(!tool_drives_msvc_link(
            Path::new("/deps/app.exe"),
            "app.exe"
        ));
        assert!(String::from_utf8_lossy(stderr).contains("LNK1104"));
        if cfg!(windows) {
            assert!(is_transient_msvc_lnk1104(rustc, "rustc", true, stderr));
            assert!(!is_transient_msvc_lnk1104(rustc, "rustc", false, stderr));
            assert!(!is_transient_msvc_lnk1104(
                Path::new("/deps/app.exe"),
                "app.exe",
                true,
                stderr
            ));
        } else {
            assert!(!is_transient_msvc_lnk1104(rustc, "rustc", true, stderr));
        }
        let total: u64 = LNK1104_BACKOFF_MS.iter().copied().sum();
        assert!(
            total <= 2_000,
            "LNK1104 retry must stay bounded, got {total}ms"
        );
        assert!(LNK1104_BACKOFF_MS.len() >= 3);
    }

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
            setup_ms: 0,
            trace_stops: 0,
            session: "s".to_string(),
            checkout: "c".to_string(),
            host: "h".to_string(),
            sandbox: String::new(),
            network: false,
            own_loopback: false,
            read_patch_status: String::new(),
            read_patch_backend: String::new(),
            read_patch_blob: String::new(),
            read_patch_entries: 0,
            write_patch_blob: None,
            write_patch_entries: None,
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

        let mut win_v1 = record(ProcessOutcome::Exited { exit: 0 }, 1);
        win_v1.sandbox = "windows-restricted-v1".to_string();
        let mut win_v2 = record(ProcessOutcome::Exited { exit: 0 }, 1);
        win_v2.sandbox = xqua_os::WINDOWS_FALLBACK_LABEL.to_string();
        let mut unsupported = record(ProcessOutcome::Exited { exit: 0 }, 1);
        unsupported.sandbox = "unsupported".to_string();
        assert!(!should_replay(
            &win_v1,
            false,
            false,
            None,
            0,
            Some(&require)
        ));
        assert!(!should_replay(
            &win_v2,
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
        let predicted = xqua_os::predict_status(&auto).ok();
        let expect_auto_replay = |label: &str| {
            matches!(
                predicted.as_ref(),
                Some(SandboxStatus::Unsupported | SandboxStatus::Off)
            ) || matches!(
                predicted.as_ref(),
                Some(SandboxStatus::Fallback { kind }) if *kind == label
            )
        };
        assert_eq!(
            should_replay(&win_v1, false, false, None, 0, Some(&auto)),
            expect_auto_replay("windows-restricted-v1")
        );
        assert_eq!(
            should_replay(&win_v2, false, false, None, 0, Some(&auto)),
            expect_auto_replay(xqua_os::WINDOWS_FALLBACK_LABEL)
        );
        assert_eq!(
            should_replay(&unsupported, false, false, None, 0, Some(&auto)),
            expect_auto_replay("unsupported")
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
                crate_reads: None,
                staged_snapshots: None,
                looks: None,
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
                crate_reads: None,
                staged_snapshots: None,
                looks: None,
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
                .read_patch_replay_ok(&home, &rec, ReadPatchMode::Auto, &dir, &NO_EXTERNAL)
                .expect("missing blob")
        );

        // Invalid JSON blob -> readpatch.corrupt (Invariant, exit 4).
        let bad_blob = cas.put_blob(b"{not valid readpatch").expect("put bad blob");
        rec.read_patch_blob = bad_blob.as_str().to_string();
        let err = sched
            .read_patch_replay_ok(&home, &rec, ReadPatchMode::Auto, &dir, &NO_EXTERNAL)
            .expect_err("corrupt blob");
        assert_eq!(err.code, "readpatch.corrupt");
        assert_eq!(err.exit, xqua_os::EXIT_INVARIANT);
        assert!(!last_read_patch_racy(&cas, &rec));

        // Clean vs racy ReadPatch blobs report exact racy flag.
        let clean_patch = ReadPatch {
            v: crate::readpatch::READ_PATCH_VERSION,
            backend: "seccomp-trace-v1".to_string(),
            entries: Vec::new(),
            outside_root: false,
            outside_root_samples: Vec::new(),
            output_reads: false,
            root: None,
            sandbox: None,
            sandbox_roots: None,
            racy: false,
            unexpected_writes: false,
            unexpected_write_samples: Vec::new(),
            network_attempts: false,
            network_attempt_samples: Vec::new(),
            nondet_probes: false,
            nondet_probe_samples: Vec::new(),
        };
        let clean_blob = cas
            .put_blob(&canonical_json(&clean_patch).unwrap())
            .expect("put clean");
        rec.read_patch_blob = clean_blob.as_str().to_string();
        assert!(!last_read_patch_racy(&cas, &rec));

        let racy_patch = ReadPatch {
            racy: true,
            ..clean_patch
        };
        let racy_blob = cas
            .put_blob(&canonical_json(&racy_patch).unwrap())
            .expect("put racy");
        rec.read_patch_blob = racy_blob.as_str().to_string();
        assert!(last_read_patch_racy(&cas, &rec));

        rec.read_patch_blob.clear();
        assert!(!last_read_patch_racy(&cas, &rec));
    }

    #[derive(Default)]
    struct FakeRemoteState {
        blobs: BTreeMap<String, Vec<u8>>,
        trees: BTreeMap<String, Vec<u8>>,
        records: BTreeMap<String, Vec<u8>>,
        calls: usize,
        hits: usize,
        pushes: usize,
        warnings: Vec<(String, String)>,
    }

    struct FakeRemote {
        url: String,
        read: bool,
        write: bool,
        required: bool,
        state: Mutex<FakeRemoteState>,
    }

    impl FakeRemote {
        fn new(read: bool, write: bool, required: bool) -> Arc<Self> {
            Arc::new(Self {
                url: "https://cache.example.invalid".to_string(),
                read,
                write,
                required,
                state: Mutex::new(FakeRemoteState::default()),
            })
        }

        fn calls(&self) -> usize {
            self.state.lock().unwrap().calls
        }

        fn reset_calls(&self) {
            self.state.lock().unwrap().calls = 0;
        }
    }

    impl RemoteActionStore for FakeRemote {
        fn sanitized_url(&self) -> String {
            self.url.clone()
        }
        fn can_read(&self) -> bool {
            self.read
        }
        fn can_write(&self) -> bool {
            self.write
        }
        fn is_required(&self) -> bool {
            self.required
        }
        fn find_missing(&self, refs: &[RemoteObjRef]) -> Result<Vec<RemoteObjRef>> {
            let mut st = self.state.lock().unwrap();
            st.calls += 1;
            Ok(refs
                .iter()
                .filter(|r| match r.kind {
                    RemoteObjKind::Blob => !st.blobs.contains_key(&r.key),
                    RemoteObjKind::Tree => !st.trees.contains_key(&r.key),
                    RemoteObjKind::Record => !st.records.contains_key(&r.key),
                })
                .cloned()
                .collect())
        }
        fn get_blob(&self, key: &BlobKey) -> Result<Option<Vec<u8>>> {
            let mut st = self.state.lock().unwrap();
            st.calls += 1;
            Ok(st.blobs.get(key.as_str()).cloned())
        }
        fn put_blob(&self, key: &BlobKey, bytes: &[u8]) -> Result<()> {
            let mut st = self.state.lock().unwrap();
            st.calls += 1;
            st.blobs.insert(key.as_str().to_string(), bytes.to_vec());
            Ok(())
        }
        fn get_tree(&self, key: &TreeHash) -> Result<Option<Vec<u8>>> {
            let mut st = self.state.lock().unwrap();
            st.calls += 1;
            Ok(st.trees.get(key.as_str()).cloned())
        }
        fn put_tree(&self, key: &TreeHash, bytes: &[u8]) -> Result<()> {
            let mut st = self.state.lock().unwrap();
            st.calls += 1;
            st.trees.insert(key.as_str().to_string(), bytes.to_vec());
            Ok(())
        }
        fn get_record(&self, key: &str) -> Result<Option<Vec<u8>>> {
            let mut st = self.state.lock().unwrap();
            st.calls += 1;
            Ok(st.records.get(key).cloned())
        }
        fn put_record(&self, key: &str, payload: &[u8]) -> Result<()> {
            let mut st = self.state.lock().unwrap();
            st.calls += 1;
            st.records.insert(key.to_string(), payload.to_vec());
            Ok(())
        }
        fn record_hit(&self, _bytes_down: u64) {
            self.state.lock().unwrap().hits += 1;
        }
        fn record_push(&self, _bytes_up: u64) {
            self.state.lock().unwrap().pushes += 1;
        }
        fn record_warning(&self, code: &str, message: &str) {
            self.state
                .lock()
                .unwrap()
                .warnings
                .push((code.to_string(), message.to_string()));
        }
    }

    struct NullSink;
    impl Sink for NullSink {
        fn data(&mut self, _stream: Stream, _bytes: &[u8]) {}
    }

    fn test_home_and_spec(tag: &str, cmd: &str) -> (PathBuf, Home, ActionSpec) {
        let dir = xqua_test_support::scratch(tag);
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
            argv: vec!["sh".into(), "-c".into(), cmd.into()],
            cwd: RelPath::parse(".").unwrap(),
            inputs: BTreeMap::new(),
            env,
            host: "h".to_string(),
            target: "t".to_string(),
            outputs: Vec::new(),
        };
        (dir, home, spec)
    }

    fn test_budget() -> Budget {
        Budget {
            cpu: 1,
            mem_bytes: 1 << 30,
            mem_per_job: 1 << 30,
            output_bytes: 1 << 20,
        }
    }

    fn run_req(spec: ActionSpec, workdir: &Path, no_cache: bool) -> RunRequest {
        RunRequest {
            spec,
            workdir: workdir.to_path_buf(),
            session: "s".to_string(),
            checkout: "c".to_string(),
            no_cache,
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
            crate_reads: None,
            staged_snapshots: None,
            looks: None,
        }
    }

    /// A killed run leaves files in the temporary directory. The next one never
    /// sees them, also when they are read-only, and a link in there is removed
    /// without what it leads to.
    #[cfg(unix)]
    #[test]
    fn test_scratch_is_empty_at_start() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, home, spec) = test_home_and_spec("sched-scratch", "ls \"$TMPDIR\"");
        let host = Host::real();
        let sched = Scheduler::new(&home, &host, test_budget());
        let key = sched.key(&spec).expect("key").key;
        let kept = dir.join("kept");
        std::fs::create_dir_all(&kept).expect("kept");
        std::fs::write(kept.join("f"), "").expect("file");
        let set_mode = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("mode");
        };
        set_mode(&kept.join("f"), 0o444);
        let owned = home.path("build/scratch").join(&key);
        let fixed = home.path("build/shared/scratch/fixed");
        let run = |scratch: Option<&PathBuf>| {
            let mut request = run_req(spec.clone(), &dir, true);
            request.scratch = scratch.cloned();
            let outcome = sched.execute(request).expect("run");
            let out = BlobKey::parse(outcome.record().stdout_blob.clone()).expect("key");
            let out = Cas::new(&home, &host).get_blob(&out).expect("stdout");
            assert_eq!(String::from_utf8_lossy(&out), "");
            assert!(!owned.exists());
            let meta = std::fs::metadata(kept.join("f")).expect("the link was followed");
            assert_eq!(meta.permissions().mode() & 0o777, 0o444);
        };
        for (scratch, tmp) in [(None, owned.join("tmp")), (Some(&fixed), fixed.clone())] {
            for mode in [0o755, 0o555, 0o300, 0o000] {
                let old = tmp.join("old");
                std::fs::create_dir_all(&old).expect("old");
                std::fs::write(old.join("f"), "").expect("file");
                std::fs::hard_link(kept.join("f"), old.join("hard")).expect("hard link");
                std::os::unix::fs::symlink(&kept, old.join("link")).expect("link");
                set_mode(&old, mode);
                run(scratch);
            }
        }
        // Something that is no directory is replaced as well.
        std::fs::create_dir_all(&owned).expect("dir");
        std::os::unix::fs::symlink(&kept, owned.join("tmp")).expect("link");
        run(None);
        std::fs::remove_dir_all(&fixed).expect("remove");
        std::os::unix::fs::symlink(&kept, &fixed).expect("link");
        run(Some(&fixed));
        assert!(!std::fs::symlink_metadata(&fixed).expect("dir").is_symlink());
    }

    /// What a run leaves never blocks the next one, which does not see it. If it
    /// cannot be removed, it is moved aside, so the path stays the same.
    #[cfg(unix)]
    #[test]
    fn test_scratch_that_cannot_be_removed_does_not_block() {
        let left = |home: &Home| {
            let dir = std::fs::read_dir(home.path("build/scratch")).expect("scratch");
            dir.count()
        };
        for (mode, kept) in [("755", 0), ("555", 1)] {
            let cmd = format!(
                "ls \"$TMPDIR\"; echo \"$TMPDIR\" >> seen; if [ ! -e keep ]; then {}; fi",
                xqua_test_support::deep_tree(mode)
            );
            let (dir, home, spec) = test_home_and_spec("sched-deep", &cmd);
            let host = Host::real();
            let sched = Scheduler::new(&home, &host, test_budget());
            for run in 0..4 {
                // The last run leaves nothing itself.
                if run == 3 {
                    std::fs::write(dir.join("keep"), "").expect("keep");
                }
                let before = left(&home);
                let outcome = sched
                    .execute(run_req(spec.clone(), &dir, true))
                    .expect("run");
                let record = outcome.record();
                assert_eq!(record.outcome, ProcessOutcome::Exited { exit: 0 });
                let out = BlobKey::parse(record.stdout_blob.clone()).expect("key");
                let out = Cas::new(&home, &host).get_blob(&out).expect("stdout");
                assert_eq!(String::from_utf8_lossy(&out), "", "{mode} {run}");
                let more = if run == 3 { 0 } else { kept };
                assert_eq!(left(&home), before + more, "{mode} {run}");
            }
            let seen = std::fs::read_to_string(dir.join("seen")).expect("seen");
            let paths: std::collections::BTreeSet<&str> = seen.lines().collect();
            assert_eq!(paths.len(), 1, "{mode}: {seen}");
            xqua_test_support::unlock(&home.path("build/scratch"));
        }
    }

    #[test]
    fn test_remote_push_pull_stdout_stderr_and_warm_zero_calls() {
        let (dir_a, home_a, spec) =
            test_home_and_spec("sched-rem-a", "echo hello-out; echo hello-err >&2");
        let (dir_b, home_b, _) =
            test_home_and_spec("sched-rem-b", "echo hello-out; echo hello-err >&2");
        let host = Host::real();
        let remote = FakeRemote::new(true, true, true);

        let sched_a = Scheduler::new(&home_a, &host, test_budget()).with_remote(remote.clone());
        let out_a = sched_a
            .execute(run_req(spec.clone(), &dir_a, false))
            .expect("run a");
        assert!(matches!(out_a, Outcome::Executed(_)));
        assert_eq!(remote.state.lock().unwrap().pushes, 1);

        let sched_b = Scheduler::new(&home_b, &host, test_budget()).with_remote(remote.clone());
        let out_b = sched_b
            .execute(run_req(spec.clone(), &dir_b, false))
            .expect("run b");
        assert!(out_b.is_remote_replayed());
        assert!(out_b.is_replayed());
        assert_eq!(out_b.remote_origin(), Some("https://cache.example.invalid"));
        let cas_b = Cas::new(&home_b, &host);
        let rec_b = out_b.record();
        assert_eq!(
            cas_b
                .get_blob(&BlobKey::parse(rec_b.stdout_blob.clone()).unwrap())
                .unwrap(),
            b"hello-out\n"
        );
        assert_eq!(
            cas_b
                .get_blob(&BlobKey::parse(rec_b.stderr_blob.clone()).unwrap())
                .unwrap(),
            b"hello-err\n"
        );

        // Warm local hit on home_b makes zero remote calls.
        remote.reset_calls();
        let out_warm = sched_b
            .execute(run_req(spec, &dir_b, false))
            .expect("warm run b");
        assert!(matches!(out_warm, Outcome::Replayed(_)));
        assert!(!out_warm.is_remote_replayed());
        assert_eq!(remote.calls(), 0);
    }

    /// Facts of another machine are refused in every mode, also when nothing
    /// else would check them.
    #[test]
    fn test_remote_pull_refuses_a_root_bound_patch() {
        let (dir_a, home_a, spec) = test_home_and_spec("sched-rem-v3-a", "echo ok");
        let (_, home_b, _) = test_home_and_spec("sched-rem-v3-b", "echo ok");
        let (_, home_c, _) = test_home_and_spec("sched-rem-v3-c", "echo ok");
        let host = Host::real();
        let remote = FakeRemote::new(true, true, true);
        let sched = |home| Scheduler::new(home, &host, test_budget()).with_remote(remote.clone());
        let mut record = sched(&home_a)
            .execute(run_req(spec.clone(), &dir_a, false))
            .expect("seed")
            .record()
            .clone();
        let publish = |record: &mut ResultRecord, v: u32| {
            let bytes = canonical_json(&serde_json::json!({
                "v": v,
                "backend": "seccomp-trace-v1",
                "entries": [],
                "root": std::fs::canonicalize(&dir_a).unwrap(),
                "sandbox": "off",
            }))
            .unwrap();
            let key = hex_encode(&hash_bytes(xqua_cas::hash::DOMAIN_BLOB, &bytes));
            record.read_patch_status = "verified".to_string();
            record.read_patch_blob = key.clone();
            let mut st = remote.state.lock().unwrap();
            st.blobs.insert(key, bytes);
            st.records
                .insert(record.key.clone(), canonical_json(record).unwrap());
        };
        for (v, home, executes) in [
            (READ_PATCH_TRACKED_VERSION, &home_b, false),
            (crate::READ_PATCH_PARENTS_VERSION, &home_c, true),
        ] {
            publish(&mut record, v);
            let mut request = run_req(spec.clone(), &dir_a, false);
            request.read_patch = ReadPatchMode::Off;
            let outcome = sched(home).execute(request).expect("run");
            assert_eq!(matches!(outcome, Outcome::Executed(_)), executes, "{v}");
        }
    }

    #[test]
    fn test_remote_push_replaces_a_refused_version_1_record() {
        let (dir_a, home_a, mut spec) = test_home_and_spec("sched-rem-v1-a", "echo ok");
        let (_, home_b, _) = test_home_and_spec("sched-rem-v1-b", "echo ok");
        let (_, home_c, _) = test_home_and_spec("sched-rem-v1-c", "echo ok");
        let tools = dir_a.join("tools");
        spec.env
            .insert("PATH".to_string(), tools.to_string_lossy().into_owned());
        let host = Host::real();
        let remote = FakeRemote::new(true, true, true);
        let cas_a = Cas::new(&home_a, &host);
        let patch = |v: u32, racy: bool| ReadPatch {
            v,
            backend: "seccomp-trace-v1".to_string(),
            entries: Vec::new(),
            outside_root: false,
            outside_root_samples: Vec::new(),
            output_reads: false,
            root: None,
            sandbox: None,
            sandbox_roots: None,
            racy,
            unexpected_writes: false,
            unexpected_write_samples: Vec::new(),
            network_attempts: false,
            network_attempt_samples: Vec::new(),
            nondet_probes: false,
            nondet_probe_samples: Vec::new(),
        };
        let sched = |home| Scheduler::new(home, &host, test_budget()).with_remote(remote.clone());
        let sched_a = sched(&home_a);
        let mut old = sched_a
            .execute(run_req(spec.clone(), &dir_a, false))
            .expect("seed")
            .record()
            .clone();
        let with_patch = |mut record: ResultRecord, cas: &Cas<'_>, patch: &ReadPatch| {
            let bytes = canonical_json(patch).unwrap();
            record.read_patch_status = "verified".to_string();
            record.read_patch_backend = patch.backend.clone();
            record.read_patch_blob = cas.put_blob(&bytes).unwrap().as_str().to_string();
            (record, bytes)
        };
        let (planted, bytes) = with_patch(
            old.clone(),
            &cas_a,
            &patch(crate::READ_PATCH_VERSION, false),
        );
        old = planted;
        let publish = |record: &ResultRecord, bytes: &[u8]| {
            let mut st = remote.state.lock().unwrap();
            st.blobs
                .insert(record.read_patch_blob.clone(), bytes.to_vec());
            st.records
                .insert(record.key.clone(), canonical_json(record).unwrap());
        };
        let remote_patch = || {
            let st = remote.state.lock().unwrap();
            let record: ResultRecord = serde_json::from_slice(&st.records[&old.key]).unwrap();
            record.read_patch_blob
        };
        publish(&old, &bytes);

        let sched_b = sched(&home_b);
        let fresh = sched_b
            .execute(run_req(spec.clone(), &dir_a, false))
            .expect("refused, so executed");
        assert!(matches!(fresh, Outcome::Executed(_)));
        assert_eq!(remote_patch(), old.read_patch_blob, "untraced: kept");
        let cas_b = Cas::new(&home_b, &host);
        let (racy, _) = with_patch(
            old.clone(),
            &cas_b,
            &patch(READ_PATCH_TRACKED_VERSION, true),
        );
        sched_b.push_remote_record(&racy).expect("push racy");
        assert_eq!(remote_patch(), old.read_patch_blob, "racy: kept");
        let (new, _) = with_patch(
            old.clone(),
            &cas_b,
            &patch(READ_PATCH_TRACKED_VERSION, false),
        );
        sched_b.push_remote_record(&new).expect("push new");
        assert_eq!(remote_patch(), new.read_patch_blob, "version 1: replaced");

        let hit = sched(&home_c)
            .execute(run_req(spec, &dir_a, false))
            .expect("new home");
        assert!(hit.is_remote_replayed());
    }

    #[test]
    fn test_remote_no_cache_skips_pull() {
        let (dir_a, home_a, spec) = test_home_and_spec("sched-rem-nc-a", "echo ran");
        let (dir_b, home_b, _) = test_home_and_spec("sched-rem-nc-b", "echo ran");
        let host = Host::real();
        let remote = FakeRemote::new(true, true, false);
        let sched_a = Scheduler::new(&home_a, &host, test_budget()).with_remote(remote.clone());
        sched_a
            .execute(run_req(spec.clone(), &dir_a, false))
            .expect("run a");

        // Read-only remote + no_cache=true => 0 remote calls and executes locally.
        let (blobs, trees, records) = {
            let st = remote.state.lock().unwrap();
            (st.blobs.clone(), st.trees.clone(), st.records.clone())
        };
        let ro_remote = FakeRemote::new(true, false, true);
        {
            let mut st = ro_remote.state.lock().unwrap();
            st.blobs = blobs;
            st.trees = trees;
            st.records = records;
        }
        let sched_b = Scheduler::new(&home_b, &host, test_budget()).with_remote(ro_remote.clone());
        let out = sched_b
            .execute(run_req(spec, &dir_b, true))
            .expect("no_cache run");
        assert!(matches!(out, Outcome::Executed(_)));
        assert_eq!(ro_remote.calls(), 0);
    }

    #[test]
    fn test_remote_rejects_weak_sandbox_and_readpatch_require() {
        let (dir_a, home_a, spec) = test_home_and_spec("sched-rem-pol-a", "echo ok");
        let (dir_b, home_b, _) = test_home_and_spec("sched-rem-pol-b", "echo ok");
        let host = Host::real();
        let remote = FakeRemote::new(true, true, true);
        let sched_a = Scheduler::new(&home_a, &host, test_budget()).with_remote(remote.clone());
        let out_a = sched_a
            .execute(run_req(spec.clone(), &dir_a, false))
            .expect("seed");
        assert!(matches!(out_a, Outcome::Executed(_)));

        // SandboxMode::Require rejects remote record with sandbox="off"/"".
        let sched_b = Scheduler::new(&home_b, &host, test_budget()).with_remote(remote.clone());
        let mut req_sb = run_req(spec.clone(), &dir_b, false);
        req_sb.sandbox = Some(SandboxPolicy {
            mode: SandboxMode::Require,
            ..SandboxPolicy::default()
        });
        let key = sched_b.key(&spec).unwrap();
        let res_sb = sched_b
            .try_remote_pull(
                &home_b,
                remote.as_ref(),
                &key,
                &spec,
                req_sb.sandbox.as_ref(),
                ReadPatchMode::Auto,
                &dir_b,
                &NO_EXTERNAL,
            )
            .expect("policy rejection is Ok(None)");
        assert!(res_sb.is_none());

        // ReadPatchMode::Require rejects remote untraced record.
        let res_rp = sched_b
            .try_remote_pull(
                &home_b,
                remote.as_ref(),
                &key,
                &spec,
                None,
                ReadPatchMode::Require,
                &dir_b,
                &NO_EXTERNAL,
            )
            .expect("policy rejection is Ok(None)");
        assert!(res_rp.is_none());
        assert!(
            load_result(&Cas::new(&home_b, &host), &key.key)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn test_remote_corrupt_readpatch_and_hash_mismatch_write_zero_local_cas_bytes() {
        let (dir_a, home_a, spec) = test_home_and_spec("sched-rem-cor-a", "echo ok");
        let (dir_b, home_b, _) = test_home_and_spec("sched-rem-cor-b", "echo ok");
        let host = Host::real();
        let remote = FakeRemote::new(true, true, true);
        let sched_a = Scheduler::new(&home_a, &host, test_budget()).with_remote(remote.clone());
        let out_a = sched_a
            .execute(run_req(spec.clone(), &dir_a, false))
            .expect("seed");
        let mut rec = out_a.record().clone();

        // Corrupt read_patch_blob (valid BLAKE3 hash of invalid JSON).
        let bad_rp_bytes = b"{not-valid-readpatch".to_vec();
        let bad_rp_key = hex_encode(&hash_bytes(DOMAIN_BLOB, &bad_rp_bytes));
        rec.read_patch_status = "verified".to_string();
        rec.read_patch_blob = bad_rp_key.clone();
        {
            let mut st = remote.state.lock().unwrap();
            st.blobs.insert(bad_rp_key, bad_rp_bytes);
            st.records
                .insert(rec.key.clone(), canonical_json(&rec).unwrap());
        }
        let sched_b = Scheduler::new(&home_b, &host, test_budget()).with_remote(remote.clone());
        let err = sched_b
            .execute(run_req(spec.clone(), &dir_b, false))
            .expect_err("corrupt read_patch_blob must fail closed");
        assert_eq!(err.code, "remote.corrupt");
        assert!(
            Cas::new(&home_b, &host)
                .get_blob(&BlobKey::parse(rec.stdout_blob.clone()).unwrap())
                .is_err()
        );
        assert!(
            load_result(&Cas::new(&home_b, &host), &rec.key)
                .unwrap()
                .is_none()
        );

        // Tamper stdout_blob bytes to trigger remote.hash_mismatch with 0 local CAS writes.
        rec.read_patch_status.clear();
        rec.read_patch_blob.clear();
        {
            let mut st = remote.state.lock().unwrap();
            st.records
                .insert(rec.key.clone(), canonical_json(&rec).unwrap());
            st.blobs
                .insert(rec.stdout_blob.clone(), b"tampered-stdout".to_vec());
        }
        let err = sched_b
            .execute(run_req(spec, &dir_b, false))
            .expect_err("hash mismatch must fail closed");
        assert_eq!(err.code, "remote.hash_mismatch");
        assert!(
            Cas::new(&home_b, &host)
                .get_blob(&BlobKey::parse(rec.stderr_blob.clone()).unwrap())
                .is_err()
        );
        assert!(
            load_result(&Cas::new(&home_b, &host), &rec.key)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn test_map_spawn_preserves_readpatch_unsupported() {
        let rp_err = map_spawn(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "readpatch.unsupported: seccomp-trace-v1 is only supported on Linux x86_64/aarch64",
        ));
        assert_eq!(rp_err.code, "readpatch.unsupported");

        let sb_err = map_spawn(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "sandbox unsupported",
        ));
        assert_eq!(sb_err.code, "sandbox.unsupported");
    }

    #[test]
    fn test_run_ephemeral_traced_slot_cancel_env_and_trace() {
        let (dir, home, _spec) = test_home_and_spec("sched-eph-traced", "echo ok");
        let host = Host::real();
        let sh = crate::action::resolve_tool("sh", &std::env::var("PATH").unwrap_or_default())
            .expect("sh")
            .tool_path;

        // 1. Require without supervisor fails closed with readpatch.unsupported.
        let sched = Scheduler::new(&home, &host, test_budget());
        let err = sched
            .run_ephemeral_traced(TracedEphemeralRequest {
                program: sh.clone(),
                argv: vec!["sh".into(), "-c".into(), "echo ok".into()],
                workdir: dir.clone(),
                env: default_env(&BTreeMap::new()),
                cancel: None,
                sink: Box::new(NullSink),
                sandbox: None,
                stdio: EphemeralStdio::PipedNullStdin,
                trace: Some(TraceRequest {
                    mode: ReadPatchMode::Require,
                    sense_impurities: true,
                }),
            })
            .expect_err("require without supervisor must fail");
        assert_eq!(err.code, "readpatch.unsupported");

        // 2. Auto without supervisor takes and releases rank 35, preserves env, returns Untraced.
        let mut child_env = default_env(&BTreeMap::new());
        child_env.insert("TMPDIR".to_string(), "/custom/test-tmp".to_string());
        let floor = xqua_os::rank_floor(35);
        let out = sched
            .run_ephemeral_traced(TracedEphemeralRequest {
                program: sh.clone(),
                argv: vec![
                    "sh".into(),
                    "-c".into(),
                    "printf '%s|%s' \"${XQUA_IN_ACTION:-unset}\" \"${TMPDIR:-unset}\"".into(),
                ],
                workdir: dir.clone(),
                env: child_env,
                cancel: Some(CancelToken::new()),
                sink: Box::new(NullSink),
                sandbox: None,
                stdio: EphemeralStdio::PipedNullStdin,
                trace: Some(TraceRequest {
                    mode: ReadPatchMode::Auto,
                    sense_impurities: true,
                }),
            })
            .expect("run_ephemeral_traced auto");
        assert_eq!(floor.taken(), vec![35]);
        drop(floor);
        assert_eq!(out.outcome.outcome, ProcessOutcome::Exited { exit: 0 });
        assert_eq!(
            String::from_utf8_lossy(&out.outcome.stdout),
            "unset|/custom/test-tmp"
        );
        assert!(matches!(
            out.trace,
            TraceOutcome::Untraced {
                backend: ReadPatchBackend::Unsupported,
                ..
            }
        ));

        // 3. Slot held on another thread + CancelToken cancels slot wait cleanly without spawning.
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let slot_path = home.path("run/slots/0.lock");
        let holder_fs = host.fs;
        std::thread::scope(|s| {
            let slot_path_ref = &slot_path;
            let h = s.spawn(move || {
                let slot_lock =
                    xqua_os::try_lock_with(holder_fs, slot_path_ref, LockMode::Exclusive)
                        .expect("try lock")
                        .expect("slot 0 free after run_ephemeral_traced");
                locked_tx.send(()).expect("send locked");
                let _ = release_rx.recv();
                drop(slot_lock);
            });
            locked_rx.recv().expect("recv locked");

            let cancel = CancelToken::new();
            let canceller = cancel.clone();
            let marker = dir.join("must-not-run");
            let killer = thread::spawn(move || {
                thread::sleep(Duration::from_millis(30));
                canceller.cancel();
            });
            let cancelled = sched
                .run_ephemeral_traced(TracedEphemeralRequest {
                    program: sh,
                    argv: vec![
                        "sh".into(),
                        "-c".into(),
                        format!("touch {}", marker.display()),
                    ],
                    workdir: dir,
                    env: default_env(&BTreeMap::new()),
                    cancel: Some(cancel),
                    sink: Box::new(NullSink),
                    sandbox: None,
                    stdio: EphemeralStdio::PipedNullStdin,
                    trace: None,
                })
                .expect("cancelled slot wait");
            killer.join().expect("killer");
            let _ = release_tx.send(());
            h.join().expect("holder");
            assert_eq!(cancelled.outcome.outcome, ProcessOutcome::Cancelled);
            assert!(!marker.exists(), "cancelled slot wait must not spawn");
        });
    }

    #[test]
    fn test_scheduler_write_patch_execute_materialize_and_gc_retain() {
        let cmd = if cfg!(unix) {
            "mkdir -p out/sub && printf 'hello' > out/hello.txt && printf 'nested' > out/sub/nested.txt && ln -s hello.txt out/link.txt"
        } else {
            "mkdir -p out/sub && printf 'hello' > out/hello.txt && printf 'nested' > out/sub/nested.txt"
        };
        let expected_entries: u32 = if cfg!(unix) { 3 } else { 2 };
        let expected_symlinks: usize = if cfg!(unix) { 1 } else { 0 };
        let (dir, home, mut spec) = test_home_and_spec("sched-wp-ok", cmd);
        // Overlapping outputs ("out" and "out/hello.txt") must deduplicate cleanly.
        spec.outputs = vec![
            RelPath::parse("out").unwrap(),
            RelPath::parse("out/hello.txt").unwrap(),
        ];
        let workdir = dir.join("work");
        std::fs::create_dir_all(&workdir).expect("workdir");

        let host = Host::real();
        let sched = Scheduler::new(&home, &host, test_budget());
        let outcome = sched
            .execute(run_req(spec, &workdir, false))
            .expect("execute");
        let Outcome::Executed(record) = outcome else {
            panic!("expected executed outcome");
        };
        assert_eq!(record.outcome, ProcessOutcome::Exited { exit: 0 });
        assert_eq!(record.write_patch_entries, Some(expected_entries));
        let manifest_hex = record
            .write_patch_blob
            .as_ref()
            .expect("write_patch_blob recorded");
        let manifest_key = BlobKey::parse(manifest_hex.clone()).expect("manifest key");

        let dst_root = dir.join("dst");
        std::fs::create_dir_all(&dst_root).expect("dst_root");
        let report = sched
            .materialize_outputs(&record, &dst_root, MaterializeOptions::default())
            .expect("materialize")
            .expect("some report");
        assert_eq!(report.applied, expected_entries as usize);
        assert_eq!(report.symlinks, expected_symlinks);
        assert_eq!(
            std::fs::read(dst_root.join("out/hello.txt")).expect("read hello"),
            b"hello"
        );
        assert_eq!(
            std::fs::read(dst_root.join("out/sub/nested.txt")).expect("read nested"),
            b"nested"
        );
        #[cfg(unix)]
        assert_eq!(
            std::fs::read_link(dst_root.join("out/link.txt")).expect("read link"),
            PathBuf::from("hello.txt")
        );

        std::fs::write(home.path("config.toml"), "[gc]\ngrace_secs = 0\n").expect("write config");
        let cas = Cas::new(&home, &host);
        let patch = load_write_patch(&cas, &manifest_key).expect("load manifest");
        let file_blobs: Vec<BlobKey> = patch
            .entries
            .iter()
            .filter_map(|e| match e.payload() {
                Some(WritePatchPayload::File { blob, .. }) => Some(blob.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(file_blobs.len(), 2);

        let orphan = cas.put_blob(b"orphan-wp-blob").expect("put orphan");
        let root = xqua_cas::RootId::parse("sched-wp-root").expect("root id");
        cas.retain_write_patch_keys(&root, std::slice::from_ref(&manifest_key))
            .expect("retain write patch");
        cas.gc(false).expect("gc while retained");

        assert!(cas.get_blob(&manifest_key).is_ok());
        for blob in &file_blobs {
            assert!(cas.get_blob(blob).is_ok());
        }
        assert_eq!(
            cas.get_blob(&orphan).expect_err("orphan swept").code,
            "cas.missing"
        );

        cas.release(&root).expect("release root");
        cas.gc(false).expect("gc after release");
        assert_eq!(
            cas.get_blob(&manifest_key)
                .expect_err("manifest swept")
                .code,
            "cas.missing"
        );
        for blob in &file_blobs {
            assert_eq!(
                cas.get_blob(blob).expect_err("child blob swept").code,
                "cas.missing"
            );
        }
    }

    #[test]
    fn test_scheduler_write_patch_skips_nonzero_exit_and_none_materialize() {
        let (dir, home, mut spec) =
            test_home_and_spec("sched-wp-fail", "printf 'partial' > out.txt; exit 1");
        spec.outputs = vec![RelPath::parse("out.txt").unwrap()];
        let workdir = dir.join("work");
        std::fs::create_dir_all(&workdir).expect("workdir");

        let host = Host::real();
        let sched = Scheduler::new(&home, &host, test_budget());
        let outcome = sched
            .execute(run_req(spec, &workdir, false))
            .expect("execute");
        let Outcome::Executed(record) = outcome else {
            panic!("expected executed outcome");
        };
        assert_eq!(record.outcome, ProcessOutcome::Exited { exit: 1 });
        assert_eq!(record.write_patch_blob, None);
        assert_eq!(record.write_patch_entries, None);

        let dst_root = dir.join("dst");
        std::fs::create_dir_all(&dst_root).expect("dst_root");
        let report = sched
            .materialize_outputs(&record, &dst_root, MaterializeOptions::default())
            .expect("materialize");
        assert_eq!(report, None);
    }
}
