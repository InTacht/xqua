//! The daemon process: one exclusive lock, one local-IPC listener, a bounded
//! worker pool with round-robin fairness across sessions, and cancellation.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

use serde_json::{Value, json};
use xqua_build::{
    ActionSpec, Budget, CancelToken, DirDigestResult, Outcome, RUN_CANCELLED, ReadPatch,
    ReadPatchVerification, ReplayPolicy, RunRequest, Scheduler, Sink, SlotWait, Stream,
    hash_dir_listing, inflight_ok, inflight_read_patch_ok, record_replay_policy, replay_ok,
    verify_read_patch,
};
use xqua_home::{Home, RealEnv};
#[cfg(unix)]
use xqua_os::MAX_UNIX_SOCKET_PATH;
use xqua_os::{
    Error, Host, IpcEndpoint, LocalIpcListener, LocalIpcStream, ReadPatchBackend, ReadPatchMode,
    Result, SandboxPolicy,
};
use xqua_record::EventLog;

use crate::{
    access::AccessSecret,
    proto::{
        FrameError, MAX_HASH_BATCH, PROTO_MAX, PROTO_MIN, Request, encode_hex, parse_request,
        read_frame, write_frame,
    },
    watch::DaemonWatchService,
};

/// How long a finished job's result stays available to a racing attach. The
/// result is also in the CAS, so this only covers the attach window.
const RESULT_TTL_MS: u64 = 60_000;

/// Concurrent intel RPCs above this cap receive `daemon.intel_busy`.
const MAX_CONCURRENT_INTEL_REQUESTS: u32 = 32;

/// Run `xquad` until shutdown or idle expiry. Returns the process exit code.
pub fn serve() -> i32 {
    xqua_os::install_termination_flag();
    let host = Host::real();
    let home = match Home::resolve(&RealEnv, &host).and_then(|home| {
        home.ensure_with(&host, None, Some(&xqua_record::JournalUpgrade))?;
        Ok(home)
    }) {
        Ok(home) => home,
        Err(error) => {
            eprintln!("xquad: {}: {}", error.code, error.message);
            return error.exit;
        }
    };
    match run(&home, &host, std::env::current_exe().ok()) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("xquad: {}: {}", error.code, error.message);
            error.exit
        }
    }
}

/// Serve `xquad` in-process for an already-resolved home with an explicit
/// action supervisor executable (used by CLI integration tests).
pub fn serve_in(home: &Home, host: &Host<'_>, supervisor: Option<PathBuf>) -> Result<()> {
    run(home, host, supervisor)
}

/// The path of the daemon Unix domain socket under `home`.
#[cfg(unix)]
pub fn socket_path(home: &Home) -> Result<PathBuf> {
    let path = home.run_dir().join("xquad.sock");
    if path.as_os_str().len() > MAX_UNIX_SOCKET_PATH {
        return Err(Error::operational(
            "daemon.socket_path_too_long",
            format!(
                "{} is longer than the {}-byte unix socket limit; set a shorter XQUA_HOME",
                path.display(),
                MAX_UNIX_SOCKET_PATH
            ),
        ));
    }
    Ok(path)
}

/// Derive the normalized Windows named pipe name for a home root path.
#[cfg(any(windows, test))]
pub(crate) fn windows_pipe_name_for_path(root: &Path) -> String {
    let simplified = xqua_os::simplify_windows_verbatim(root.to_path_buf());
    let mut norm = simplified
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    while norm.ends_with('\\') {
        let bytes = norm.as_bytes();
        if bytes.len() == 1
            || (bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        {
            break;
        }
        norm.pop();
    }
    let digest = xqua_cas::hash::hash_bytes("xqua/daemon-pipe/v1", norm.as_bytes());
    format!(r"\\.\pipe\xqua-d-{}", xqua_cas::hash::hex_trunc(&digest, 8))
}

#[cfg(windows)]
fn windows_pipe_name(home: &Home) -> String {
    windows_pipe_name_for_path(home.root())
}

/// The local-IPC endpoint for `home`.
pub fn endpoint(home: &Home) -> Result<IpcEndpoint> {
    #[cfg(unix)]
    {
        Ok(IpcEndpoint::UnixSocket(socket_path(home)?))
    }
    #[cfg(windows)]
    {
        Ok(IpcEndpoint::NamedPipe(windows_pipe_name(home)))
    }
}

/// The path of the daemon liveness lock under `home`. The daemon holds it
/// exclusive; probes only try it shared.
pub fn lock_path(home: &Home) -> PathBuf {
    home.run_dir().join("xquad.lock")
}

/// The single-instance lock, taken only by daemons and never by probes.
fn instance_lock_path(home: &Home) -> PathBuf {
    home.run_dir().join("xquad.instance.lock")
}

/// How long a starting daemon waits for probes to release the liveness lock.
const LIVENESS_WAIT: Duration = Duration::from_secs(2);

/// Take the liveness lock exclusive, retrying for up to [`LIVENESS_WAIT`]
/// while probes hold it shared. `None` means another holder kept it.
fn acquire_liveness(home: &Home) -> Result<Option<std::fs::File>> {
    let deadline = std::time::Instant::now() + LIVENESS_WAIT;
    loop {
        if let Some(file) = xqua_os::try_lock(&lock_path(home), xqua_os::LockMode::Exclusive)? {
            return Ok(Some(file));
        }
        if std::time::Instant::now() >= deadline {
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(1));
    }
}

#[derive(Clone)]
struct JobResult {
    record: xqua_build::ResultRecord,
    replayed: bool,
}

/// One action outcome delivered to a submitter or an attached waiter.
type JobOutcome = std::result::Result<JobResult, Error>;

struct Job {
    key: String,
    spec: ActionSpec,
    workdir: PathBuf,
    session: String,
    checkout: String,
    no_cache: bool,
    token: CancelToken,
    done: mpsc::Sender<JobOutcome>,
    sandbox: Option<SandboxPolicy>,
    read_patch: ReadPatchMode,
}

/// Everything about one action key, guarded by a single mutex: whether it is
/// active, its cancel token, its attached waiters and live-output subscribers,
/// and its completed result. Keeping all of it under one lock is what closes
/// the attach race: a request either sees the completion and returns it, or
/// registers before the completion drains the waiters.
struct JobState {
    running: bool,
    token: Option<CancelToken>,
    waiters: Vec<mpsc::Sender<JobOutcome>>,
    subscribers: Vec<Arc<Mutex<LocalIpcStream>>>,
    result: Option<JobOutcome>,
    started_ms: u64,
    finished_ms: u64,
    /// Policy this execution was started with. `None` does not constrain attach.
    policy: Option<SandboxPolicy>,
    /// Read-patch mode this execution was started with.
    read_patch: ReadPatchMode,
    /// Working directory this execution was started with.
    workdir: PathBuf,
    /// Waiters that must not receive this execution's result.
    idle_waiters: Vec<mpsc::Sender<()>>,
}

struct Shared {
    home: Home,
    access: AccessSecret,
    /// Set when the secret was withdrawn. No client can connect any more, so
    /// the daemon stops once it is idle.
    withdrawn: AtomicBool,
    daemon_id: String,
    transport: &'static str,
    idle_timeout_secs: u64,
    max_jobs: u32,
    stop: AtomicBool,
    running_sessions: Mutex<BTreeMap<String, u32>>,
    running_total: AtomicU32,
    queued: AtomicU32,
    active_connections: AtomicU32,
    active_intel: AtomicU32,
    last_activity_mono_ns: AtomicU64,
    jobs: Mutex<BTreeMap<String, JobState>>,
    queue: Mutex<VecDeque<Job>>,
    supervisor: Option<PathBuf>,
    intel: Arc<xqua_intel::WarmIntelEngine>,
    watch: Arc<DaemonWatchService>,
}

impl Shared {
    /// Whether a client that presented `secret` may be served.
    fn admits(&self, secret: Option<&str>) -> bool {
        if !self.access.is_current(&self.home) {
            self.withdrawn.store(true, Ordering::SeqCst);
            return false;
        }
        secret.is_some_and(|secret| self.access.matches(secret))
    }

    fn touch_activity(&self) {
        self.last_activity_mono_ns
            .store(now_mono_ns(), Ordering::SeqCst);
    }

    fn is_idle_expired(&self) -> bool {
        self.is_idle_expired_at(now_mono_ns())
    }

    fn is_idle_expired_at(&self, now_ns: u64) -> bool {
        let withdrawn = self.withdrawn.load(Ordering::SeqCst);
        if self.idle_timeout_secs == 0 && !withdrawn {
            return false;
        }
        // Load all activity counters strictly before loading last_activity_mono_ns
        // so we pair with writers that update last_activity_mono_ns before
        // decrementing running_total / active_connections / queued / active_intel.
        if self.active_connections.load(Ordering::SeqCst) != 0
            || self.running_total.load(Ordering::SeqCst) != 0
            || self.queued.load(Ordering::SeqCst) != 0
            || self.active_intel.load(Ordering::SeqCst) != 0
            || self.intel.is_bg_running()
        {
            return false;
        }
        if withdrawn {
            return true;
        }
        let last = self.last_activity_mono_ns.load(Ordering::SeqCst);
        let idle_ns = now_ns.saturating_sub(last);
        let limit_ns = self.idle_timeout_secs.saturating_mul(1_000_000_000);
        idle_ns >= limit_ns
    }
}

struct ConnGuard {
    shared: Arc<Shared>,
    activity: bool,
}

impl ConnGuard {
    fn new(shared: Arc<Shared>) -> Self {
        Self {
            shared,
            activity: false,
        }
    }

    fn record_activity(&mut self) {
        self.activity = true;
        self.shared.touch_activity();
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if self.activity {
            self.shared.touch_activity();
        }
        self.shared
            .active_connections
            .fetch_sub(1, Ordering::SeqCst);
    }
}

fn now_ms() -> u64 {
    Host::real().clock.wall_ms()
}

fn now_mono_ns() -> u64 {
    Host::real().clock.mono_ns()
}

/// Drop completed entries older than the attach window.
fn prune_jobs(jobs: &mut BTreeMap<String, JobState>) {
    let now = now_ms();
    jobs.retain(|_, state| {
        state.running
            || state.result.is_none()
            || now.saturating_sub(state.finished_ms) < RESULT_TTL_MS
    });
}

fn drain_connections(shared: &Shared) {
    let deadline = std::time::Instant::now() + Duration::from_millis(500);
    while (shared.active_connections.load(Ordering::SeqCst) > 0 || shared.intel.is_bg_running())
        && std::time::Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(10));
    }
}

struct IntelWorkGuard<'a> {
    shared: &'a Shared,
}

impl Drop for IntelWorkGuard<'_> {
    fn drop(&mut self) {
        self.shared.touch_activity();
        self.shared.active_intel.fetch_sub(1, Ordering::SeqCst);
    }
}

fn begin_intel(shared: &Shared) -> bool {
    shared
        .active_intel
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
            if current < MAX_CONCURRENT_INTEL_REQUESTS {
                Some(current.saturating_add(1))
            } else {
                None
            }
        })
        .is_ok()
}

fn run(home: &Home, host: &Host<'_>, supervisor: Option<PathBuf>) -> Result<()> {
    let fs = host.fs;
    fs.create_dir_all(&home.run_dir())
        .map_err(|e| Error::from_io("daemon.run_dir", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(home.run_dir(), std::fs::Permissions::from_mode(0o700));
    }

    // Daemons alone race for the instance lock, so a probe can never make a
    // starting daemon believe another instance owns the home.
    let Some(_instance) =
        xqua_os::try_lock(&instance_lock_path(home), xqua_os::LockMode::Exclusive)?
    else {
        // Another instance owns the home. Never remove its endpoint.
        eprintln!("xquad: another daemon is already running");
        return Ok(());
    };
    // Probes hold the liveness lock shared only for one try, so waiting them
    // out is short. A holder that outlasts the wait is not proof of a running
    // daemon (it may be a stuck probe or a daemon from an older release that
    // does not take the instance lock), so this start fails instead of
    // reporting success.
    let Some(_lock) = acquire_liveness(home)? else {
        return Err(Error::operational(
            "daemon.start_contended",
            format!(
                "{} stayed held for {} s; no daemon was started",
                lock_path(home).display(),
                LIVENESS_WAIT.as_secs()
            ),
        ));
    };

    let ep = endpoint(home)?;
    #[cfg(unix)]
    if let IpcEndpoint::UnixSocket(ref path) = ep
        && fs.metadata(path).is_ok()
    {
        // We own the lock, so any existing socket is stale.
        fs.remove_file(path)
            .map_err(|e| Error::from_io("daemon.stale_socket", e))?;
    }

    // Before the endpoint exists, so a client that connects finds this secret.
    let access = AccessSecret::create(home)?;
    let mut listener = LocalIpcListener::bind(&ep).map_err(|e| {
        #[cfg(windows)]
        if e.kind() == std::io::ErrorKind::AddrInUse {
            return Error::operational(
                "daemon.pipe_squatted",
                format!(
                    "named pipe {} is already owned by another process",
                    ep.display_addr()
                ),
            );
        }
        Error::operational("daemon.bind", e.to_string())
    })?;

    let config = home.config(host)?;
    let budget = Budget::from_config(&config);
    let daemon_id = xqua_os::random_16_hex().map_err(|e| Error::from_io("daemon.id", e))?;
    let watch = DaemonWatchService::start(config.watch.clone());
    let shared = Arc::new(Shared {
        home: home.clone(),
        access,
        withdrawn: AtomicBool::new(false),
        daemon_id,
        transport: ep.transport_label(),
        idle_timeout_secs: config.daemon_idle_timeout_secs,
        max_jobs: budget.max_jobs(),
        stop: AtomicBool::new(false),
        running_sessions: Mutex::new(BTreeMap::new()),
        running_total: AtomicU32::new(0),
        queued: AtomicU32::new(0),
        active_connections: AtomicU32::new(0),
        active_intel: AtomicU32::new(0),
        last_activity_mono_ns: AtomicU64::new(now_mono_ns()),
        jobs: Mutex::new(BTreeMap::new()),
        queue: Mutex::new(VecDeque::new()),
        supervisor,
        intel: {
            let intel = Arc::new(xqua_intel::WarmIntelEngine::new());
            intel.bind_shared();
            intel
        },
        watch,
    });
    let dispatcher_handle = {
        let dispatcher = Arc::clone(&shared);
        thread::spawn(move || dispatch(dispatcher))
    };

    let mut accept_err: Option<Error> = None;
    while !shared.stop.load(Ordering::SeqCst) {
        if xqua_os::termination_requested() {
            shared.stop.store(true, Ordering::SeqCst);
            break;
        }
        match listener.accept_timeout(Duration::from_millis(50)) {
            Ok(Some(stream)) => {
                shared.active_connections.fetch_add(1, Ordering::SeqCst);
                let shared_conn = Arc::clone(&shared);
                let guard = ConnGuard::new(Arc::clone(&shared));
                thread::spawn(move || handle(stream, shared_conn, guard));
            }
            Ok(None) => {
                if xqua_os::home_exposed(home.root()) {
                    shared.withdrawn.store(true, Ordering::SeqCst);
                }
                if shared.is_idle_expired() {
                    shared.stop.store(true, Ordering::SeqCst);
                    break;
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::Interrupted
                ) =>
            {
                if shared.is_idle_expired() {
                    shared.stop.store(true, Ordering::SeqCst);
                    break;
                }
            }
            Err(error) => {
                accept_err = Some(Error::operational("daemon.accept", error.to_string()));
                break;
            }
        }
    }

    shared.stop.store(true, Ordering::SeqCst);
    shared.watch.notify_shutdown();
    shared.intel.notify_shutdown();
    drop(listener);
    let _ = dispatcher_handle.join();
    drain_connections(&shared);
    shared.watch.join();
    shared.intel.join_bg();
    shared.access.retire(home);
    drop(_lock);
    drop(_instance);
    if let Some(err) = accept_err {
        return Err(err);
    }
    Ok(())
}

fn dispatch(shared: Arc<Shared>) {
    while !shared.stop.load(Ordering::SeqCst) {
        if shared.queued.load(Ordering::SeqCst) > 0 {
            drain_cancelled_queued(&shared);
        }
        if shared.running_total.load(Ordering::SeqCst) < shared.max_jobs
            && let Some(job) = pop_fair(&shared)
        {
            start_worker(Arc::clone(&shared), job);
            continue;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

/// Remove any queued jobs whose cancel token has already fired, respecting lock
/// order (`queue` is never held while acquiring `jobs`).
fn drain_cancelled_queued(shared: &Shared) {
    let mut cancelled = Vec::new();
    if let Ok(mut queue) = shared.queue.lock() {
        let mut idx = 0;
        while idx < queue.len() {
            if queue[idx].token.is_cancelled() {
                if let Some(job) = queue.remove(idx) {
                    cancelled.push(job);
                }
            } else {
                idx += 1;
            }
        }
    }
    if cancelled.is_empty() {
        return;
    }
    for job in cancelled {
        shared.touch_activity();
        shared.queued.fetch_sub(1, Ordering::SeqCst);
        let outcome: JobOutcome = Err(Error::operational(
            RUN_CANCELLED,
            "cancelled while queued; nothing ran",
        ));
        let (waiters, idle_waiters) = match shared.jobs.lock() {
            Ok(mut jobs) => {
                let res = if let Some(state) = jobs.get_mut(&job.key) {
                    state.running = false;
                    state.token = None;
                    state.result = Some(outcome.clone());
                    state.finished_ms = now_ms();
                    state.subscribers.clear();
                    let idle = std::mem::take(&mut state.idle_waiters);
                    let waiters = std::mem::take(&mut state.waiters);
                    (waiters, idle)
                } else {
                    (Vec::new(), Vec::new())
                };
                prune_jobs(&mut jobs);
                res
            }
            Err(_) => (Vec::new(), Vec::new()),
        };
        for waiter in idle_waiters {
            let _ = waiter.send(());
        }
        for waiter in waiters {
            let _ = waiter.send(outcome.clone());
        }
        let _ = job.done.send(outcome);
    }
}

/// Pick the next job: FIFO within a session, round-robin across sessions, and
/// no session above `max(1, max_jobs / active_sessions)` while a peer waits.
fn pop_fair(shared: &Shared) -> Option<Job> {
    let mut queue = shared.queue.lock().ok()?;
    if queue.is_empty() {
        return None;
    }
    let sessions: BTreeSet<&str> = queue.iter().map(|job| job.session.as_str()).collect();
    let active = sessions.len().max(1) as u32;
    let cap = (shared.max_jobs / active).max(1);
    let running = shared.running_sessions.lock().ok()?;
    for index in 0..queue.len() {
        let session = &queue[index].session;
        if running.get(session).copied().unwrap_or(0) < cap {
            return queue.remove(index);
        }
    }
    queue.pop_front()
}

fn start_worker(shared: Arc<Shared>, job: Job) {
    // Increment running_total strictly before decrementing queued so an idle
    // check never observes queued == 0 && running_total == 0 mid-handoff.
    shared.running_total.fetch_add(1, Ordering::SeqCst);
    shared.queued.fetch_sub(1, Ordering::SeqCst);
    if let Ok(mut running) = shared.running_sessions.lock() {
        *running.entry(job.session.clone()).or_insert(0) += 1;
    }
    thread::spawn(move || run_job(shared, job));
}

fn run_job(shared: Arc<Shared>, job: Job) {
    if let Ok(mut jobs) = shared.jobs.lock()
        && let Some(state) = jobs.get_mut(&job.key)
    {
        state.started_ms = now_ms();
    }
    let home = shared.home.clone();
    let host = Host::real();
    let budget = home
        .config(&host)
        .map(|config| Budget::for_jobs(&config, None))
        .unwrap_or(Budget {
            cpu: 1,
            mem_bytes: 1,
            mem_per_job: 1,
            output_bytes: 1,
        });
    let mut scheduler = Scheduler::new(&home, &host, budget);
    // Re-execute xquad as the action supervisor so killing the daemon takes the
    // whole action tree with it.
    if let Some(exe) = shared.supervisor.clone() {
        scheduler = scheduler.with_supervisor(exe);
    }
    let sink = Box::new(FrameSink {
        shared: Arc::clone(&shared),
        key: job.key.clone(),
    });
    let mut base_env = std::collections::BTreeMap::new();
    budget.export_unkeyed_env(&mut base_env, Some(&job.spec.env));
    let request = RunRequest {
        spec: job.spec,
        workdir: job.workdir,
        session: job.session.clone(),
        checkout: job.checkout,
        no_cache: job.no_cache,
        cancel: Some(job.token.clone()),
        slot_wait: SlotWait::UntilCancelled,
        base_env,
        scratch: None,
        inherit: Vec::new(),
        sandbox: job.sandbox.clone(),
        sink,
        read_patch: job.read_patch,
        read_patch_allowed_ro: Vec::new(),
        read_patch_root: None,
        crate_reads: None,
        staged_snapshots: None,
        looks: None,
    };
    let outcome = scheduler.execute(request);
    let message: JobOutcome = match outcome {
        Ok(Outcome::Replayed(record) | Outcome::RemoteReplayed { record, .. }) => Ok(JobResult {
            record,
            replayed: true,
        }),
        Ok(Outcome::Executed(record)) => Ok(JobResult {
            record,
            replayed: false,
        }),
        Err(error) => Err(error),
    };

    // Test-only window between the action result and its publication to the
    // submitter, so a crash test can kill the daemon exactly there. Compiled
    // only with the `test-hooks` feature.
    #[cfg(feature = "test-hooks")]
    if std::env::var("XQUA_TEST_HOOKS").ok().as_deref() == Some("1")
        && let Ok(ms) = std::env::var("XQUA_TEST_DAEMON_RESULT_WINDOW_MS")
        && let Ok(ms) = ms.parse::<u64>()
        && ms > 0
    {
        thread::sleep(Duration::from_millis(ms));
    }

    // Completion, waiter drain, and subscriber clear happen under the one jobs
    // lock, so a concurrent submit either sees this result or registered its
    // waiter before the drain. There is no window that orphans a waiter.
    let waiters = match shared.jobs.lock() {
        Ok(mut jobs) => {
            if let Some(state) = jobs.get_mut(&job.key) {
                state.running = false;
                state.token = None;
                state.result = Some(message.clone());
                state.finished_ms = now_ms();
                state.subscribers.clear();
                let idle = std::mem::take(&mut state.idle_waiters);
                for waiter in idle {
                    let _ = waiter.send(());
                }
                std::mem::take(&mut state.waiters)
            } else {
                Vec::new()
            }
        }
        Err(_) => Vec::new(),
    };
    for waiter in waiters {
        let waiter_msg = match &message {
            Ok(res) => Ok(JobResult {
                record: res.record.clone(),
                replayed: res.record.outcome.is_replayable(),
            }),
            Err(err) => Err(err.clone()),
        };
        let _ = waiter.send(waiter_msg);
    }
    let _ = job.done.send(message);
    shared.touch_activity();
    shared.running_total.fetch_sub(1, Ordering::SeqCst);
    if let Ok(mut running) = shared.running_sessions.lock()
        && let Some(count) = running.get_mut(&job.session)
    {
        *count = count.saturating_sub(1);
        if *count == 0 {
            running.remove(&job.session);
        }
    }
    if let Ok(mut jobs) = shared.jobs.lock() {
        prune_jobs(&mut jobs);
    }
}

/// Broadcasts live raw output chunks to every subscriber of one action key.
struct FrameSink {
    shared: Arc<Shared>,
    key: String,
}

impl Sink for FrameSink {
    fn data(&mut self, stream: Stream, bytes: &[u8]) {
        let subscribers = match self.shared.jobs.lock() {
            Ok(jobs) => jobs
                .get(&self.key)
                .map(|state| state.subscribers.clone())
                .unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        let kind = match stream {
            Stream::Stdout => "stdout",
            Stream::Stderr => "stderr",
        };
        // Hex keeps invalid UTF-8 and split multi-byte characters intact.
        let frame = json!({"type": kind, "data_hex": encode_hex(bytes)});
        for writer in subscribers {
            if let Ok(mut writer) = writer.lock() {
                let _ = write_frame(&mut *writer, &frame);
            }
        }
    }
}

fn handle(mut stream: LocalIpcStream, shared: Arc<Shared>, mut guard: ConnGuard) {
    let writer = match stream.try_clone() {
        Ok(clone) => Arc::new(Mutex::new(clone)),
        Err(_) => return,
    };
    if handshake(&mut stream, &writer, &shared).is_err() {
        return;
    }
    loop {
        let frame = match read_frame(&mut stream) {
            Ok(frame) => frame,
            Err(FrameError::TooLarge) => {
                let _ = send_error(&writer, "daemon.frame_too_large", "a frame exceeds 8 MiB");
                break;
            }
            Err(_) => break,
        };
        let request = match parse_request(&frame) {
            Ok(request) => request,
            Err(error) => {
                let _ = send_error_value(&writer, &error);
                continue;
            }
        };
        match request {
            Request::Submit {
                spec,
                workdir,
                session,
                checkout,
                no_cache,
                sandbox,
                read_patch,
            } => {
                guard.record_activity();
                submit(
                    *spec, workdir, session, checkout, no_cache, writer, shared, sandbox,
                    read_patch,
                );
                break;
            }
            Request::Cancel { key } => {
                guard.record_activity();
                if let Ok(jobs) = shared.jobs.lock()
                    && let Some(state) = jobs.get(&key)
                    && let Some(token) = &state.token
                {
                    token.cancel();
                }
                drain_cancelled_queued(&shared);
                let _ = write_frame(
                    &mut *writer.lock().expect("writer"),
                    &json!({"type": "status", "cancelled": key}),
                );
            }
            Request::Subscribe { since } => {
                guard.record_activity();
                subscribe(since, &writer, &shared);
                break;
            }
            Request::Status => {
                let frame = status_frame(&shared);
                let _ = write_frame(&mut *writer.lock().expect("writer"), &frame);
            }
            Request::WatchRegister { workdir } => {
                guard.record_activity();
                if !workdir.is_absolute() {
                    let _ = send_error_value(
                        &writer,
                        &Error::usage(
                            "daemon.bad_request",
                            "watch_register workdir must be absolute",
                        ),
                    );
                    continue;
                }
                let host = Host::real();
                match shared.watch.register_repo(&host, &workdir) {
                    Ok(_) => {
                        let frame = json!({
                            "type": "watch_registered",
                            "watch": shared.watch.stats(),
                        });
                        let _ = write_frame(&mut *writer.lock().expect("writer"), &frame);
                    }
                    Err(error) => {
                        let _ = send_error_value(&writer, &error);
                    }
                }
            }
            Request::WatchHashFiles { workdir, paths } => {
                guard.record_activity();
                if !workdir.is_absolute() {
                    let _ = send_error_value(
                        &writer,
                        &Error::usage(
                            "daemon.bad_request",
                            "watch_hash_files workdir must be absolute",
                        ),
                    );
                    continue;
                }
                if paths.len() > MAX_HASH_BATCH {
                    let _ = send_error_value(
                        &writer,
                        &Error::usage(
                            "daemon.bad_request",
                            format!(
                                "watch_hash_files accepts at most {MAX_HASH_BATCH} paths (got {})",
                                paths.len()
                            ),
                        ),
                    );
                    continue;
                }
                let host = Host::real();
                let mut hashes = Vec::with_capacity(paths.len());
                let mut failed = None;
                for path in &paths {
                    let resolved = if path.is_absolute() {
                        path.clone()
                    } else {
                        workdir.join(path)
                    };
                    match shared
                        .watch
                        .hash_file_for_workdir(&host, &workdir, &resolved)
                    {
                        Ok(digest) => hashes.push(digest),
                        Err(error) => {
                            failed = Some(error);
                            break;
                        }
                    }
                }
                if let Some(error) = failed {
                    let _ = send_error_value(&writer, &error);
                } else {
                    let frame = json!({
                        "type": "watch_hashes",
                        "hashes": hashes,
                    });
                    let _ = write_frame(&mut *writer.lock().expect("writer"), &frame);
                }
            }
            Request::WatchStatus => {
                let frame = json!({
                    "type": "watch_status",
                    "watch": shared.watch.stats(),
                });
                let _ = write_frame(&mut *writer.lock().expect("writer"), &frame);
            }
            Request::Intel(req) => {
                guard.record_activity();
                if !begin_intel(&shared) {
                    let _ = send_error(
                        &writer,
                        "daemon.intel_busy",
                        "daemon intel worker cap reached",
                    );
                    continue;
                }
                let work = IntelWorkGuard { shared: &shared };
                let host = Host::real();
                match shared
                    .intel
                    .execute(&shared.home, &host, &req, &shared.stop)
                {
                    Ok(resp) => {
                        let frame = json!({"type": "intel_result", "response": resp});
                        let write_result =
                            write_frame(&mut *writer.lock().expect("writer"), &frame);
                        if let Err(err) = write_result {
                            if err.kind() == std::io::ErrorKind::InvalidData
                                && err.to_string().contains("exceeds 8 MiB")
                            {
                                let _ = send_error(
                                    &writer,
                                    "daemon.frame_too_large",
                                    "intel result frame exceeds 8 MiB",
                                );
                            }
                            break;
                        }
                    }
                    Err(error) => {
                        let _ = send_error_value(&writer, &error);
                    }
                }
                drop(work);
            }
            Request::Shutdown { if_idle } => {
                if if_idle
                    && (shared.running_total.load(Ordering::SeqCst) > 0
                        || shared.queued.load(Ordering::SeqCst) > 0
                        || shared.active_intel.load(Ordering::SeqCst) > 0
                        || shared.intel.is_bg_running()
                        || shared.active_connections.load(Ordering::SeqCst) > 1)
                {
                    let mut frame = status_frame(&shared);
                    frame["stopped"] = json!(false);
                    let _ = write_frame(&mut *writer.lock().expect("writer"), &frame);
                } else {
                    shared.stop.store(true, Ordering::SeqCst);
                    let mut frame = status_frame(&shared);
                    frame["stopped"] = json!(true);
                    let _ = write_frame(&mut *writer.lock().expect("writer"), &frame);
                    break;
                }
            }
        }
    }
}

fn handshake(
    stream: &mut LocalIpcStream,
    writer: &Arc<Mutex<LocalIpcStream>>,
    shared: &Shared,
) -> std::result::Result<(), ()> {
    let hello = match read_frame(stream) {
        Ok(frame) => frame,
        Err(FrameError::TooLarge) => {
            let _ = send_error(writer, "daemon.frame_too_large", "a frame exceeds 8 MiB");
            return Err(());
        }
        Err(_) => return Err(()),
    };
    if hello.get("type").and_then(Value::as_str) != Some("hello") {
        let _ = send_error(
            writer,
            "daemon.bad_handshake",
            "the first frame must be hello",
        );
        return Err(());
    }
    // See `access`. Clients since 0.10 take this code as "work without the
    // daemon".
    if !shared.admits(hello.get("access").and_then(Value::as_str)) {
        let _ = send_error(
            writer,
            "daemon.peer_mismatch",
            "the client did not prove that it runs outside an xqua sandbox",
        );
        return Err(());
    }
    let proto = hello.get("proto").and_then(Value::as_u64).unwrap_or(0) as u32;
    if !(PROTO_MIN..=PROTO_MAX).contains(&proto) {
        let _ = send_error(
            writer,
            "daemon.incompatible_protocol",
            &format!("protocol {proto} is outside {PROTO_MIN}..={PROTO_MAX}"),
        );
        return Err(());
    }
    let welcome = json!({
        "type": "welcome",
        "v": 1,
        "daemon_id": shared.daemon_id,
        "daemon_version": env!("CARGO_PKG_VERSION"),
        "transport": shared.transport,
        "idle_timeout_secs": shared.idle_timeout_secs,
        "proto_min": PROTO_MIN,
        "proto_max": PROTO_MAX,
        "capabilities": crate::proto::WELCOME_CAPABILITIES,
    });
    let _ = write_frame(&mut *writer.lock().expect("writer"), &welcome);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn submit(
    spec: ActionSpec,
    workdir: PathBuf,
    session: String,
    checkout: String,
    no_cache: bool,
    writer: Arc<Mutex<LocalIpcStream>>,
    shared: Arc<Shared>,
    sandbox: Option<SandboxPolicy>,
    read_patch: Option<ReadPatchMode>,
) {
    // This work would close the home to daemons while it runs, so the client does
    // it. The code makes every client run the action locally.
    let host = Host::real();
    let root = shared.home.root();
    let root = host
        .fs
        .canonicalize(root)
        .unwrap_or_else(|_| root.to_path_buf());
    let covers_home = host
        .fs
        .canonicalize(&workdir)
        .is_ok_and(|workdir| root.starts_with(workdir));
    if covers_home {
        let _ = send_error(
            &writer,
            "daemon.connection",
            "the workspace contains the xqua home",
        );
        return;
    }
    let read_patch = read_patch.unwrap_or_else(|| {
        shared
            .home
            .config(&host)
            .map(|config| config.build_read_patch)
            .unwrap_or_default()
    });
    let scheduler = Scheduler::new(
        &shared.home,
        &host,
        Budget {
            cpu: shared.max_jobs,
            mem_bytes: 1,
            mem_per_job: 1,
            output_bytes: u64::MAX,
        },
    );
    let key = match scheduler.key(&spec) {
        Ok(key) => key.key,
        Err(error) => {
            let _ = send_error_value(&writer, &error);
            return;
        }
    };
    let request_wall_ms = now_ms();

    // One lock covers running, waiters, subscribers, and the completed result.
    loop {
        let mut jobs = match shared.jobs.lock() {
            Ok(jobs) => jobs,
            Err(_) => {
                let _ = send_error(&writer, "daemon.state", "the job table is poisoned");
                return;
            }
        };
        prune_jobs(&mut jobs);
        if let Some(state) = jobs.get_mut(&key) {
            let candidate = state.result.as_ref().and_then(|result| match result {
                Ok(res)
                    if res.record.outcome.is_replayable()
                        && replay_ok(&res.record, sandbox.as_ref())
                        && (!no_cache || state.started_ms >= request_wall_ms) =>
                {
                    Some(res.record.clone())
                }
                _ => None,
            });
            if let Some(record) = candidate {
                drop(jobs);
                match verify_cached_record(
                    &shared.home,
                    &host,
                    &record,
                    read_patch,
                    &workdir,
                    &shared.watch,
                ) {
                    Ok(true) => {
                        deliver(
                            &writer,
                            Ok(JobResult {
                                record,
                                replayed: true,
                            }),
                        );
                        return;
                    }
                    Ok(false) => {
                        if let Ok(mut jobs) = shared.jobs.lock()
                            && let Some(state) = jobs.get_mut(&key)
                            && matches!(
                                &state.result,
                                Some(Ok(r))
                                    if r.record.started_at == record.started_at
                                        && r.record.ended_at == record.ended_at
                            )
                        {
                            state.result = None;
                        }
                        continue;
                    }
                    Err(error) => {
                        let _ = send_error_value(&writer, &error);
                        return;
                    }
                }
            }
            if state.running
                && state.workdir == workdir
                && inflight_ok(state.policy.as_ref(), sandbox.as_ref())
                && inflight_read_patch_ok(state.read_patch, read_patch)
            {
                let (sender, receiver) = mpsc::channel();
                state.waiters.push(sender);
                state.subscribers.push(Arc::clone(&writer));
                drop(jobs);
                let _ = write_frame(
                    &mut *writer.lock().expect("writer"),
                    &json!({"type": "attached", "key": key}),
                );
                match receiver.recv_timeout(Duration::from_secs(3600)) {
                    Ok(result) => deliver(&writer, result),
                    Err(_) => {
                        let _ = send_error(&writer, "daemon.timeout", "the action did not finish");
                    }
                }
                return;
            }
            if state.running {
                let (sender, receiver) = mpsc::channel();
                state.idle_waiters.push(sender);
                drop(jobs);
                let _ = receiver.recv_timeout(Duration::from_secs(3600));
                continue;
            }
        }

        // No active or retained job: start a fresh one. Its subscriber list starts
        // with this connection so the submitter sees live output.
        let token = CancelToken::new();
        jobs.insert(
            key.clone(),
            JobState {
                running: true,
                token: Some(token.clone()),
                waiters: Vec::new(),
                subscribers: vec![Arc::clone(&writer)],
                result: None,
                started_ms: 0,
                finished_ms: 0,
                policy: sandbox.clone(),
                read_patch,
                workdir: workdir.clone(),
                idle_waiters: Vec::new(),
            },
        );
        drop(jobs);
        let _ = write_frame(
            &mut *writer.lock().expect("writer"),
            &json!({"type": "queued", "key": key}),
        );
        let (done, receiver) = mpsc::channel();
        shared.queued.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut queue) = shared.queue.lock() {
            queue.push_back(Job {
                key: key.clone(),
                spec,
                workdir,
                session,
                checkout,
                no_cache,
                token,
                done,
                sandbox: sandbox.clone(),
                read_patch,
            });
        }
        match receiver.recv_timeout(Duration::from_secs(3600)) {
            Ok(result) => deliver(&writer, result),
            Err(_) => {
                let _ = send_error(&writer, "daemon.timeout", "the action did not finish");
            }
        }
        return;
    }
}

fn verify_cached_record(
    home: &Home,
    host: &Host<'_>,
    record: &xqua_build::ResultRecord,
    mode: ReadPatchMode,
    workdir: &Path,
    watch: &DaemonWatchService,
) -> Result<bool> {
    let tracer = || {
        if std::env::current_exe().is_ok() {
            host.fs.read_patch_probe().backend
        } else {
            ReadPatchBackend::Unsupported
        }
    };
    match record_replay_policy(record, mode, tracer) {
        ReplayPolicy::SkipPhase2 => Ok(true),
        ReplayPolicy::MustReexecute => Ok(false),
        ReplayPolicy::VerifyBlob => {
            if record.read_patch_blob.is_empty() {
                return Ok(false);
            }
            let key = xqua_cas::BlobKey::parse(record.read_patch_blob.clone()).map_err(|e| {
                Error::invariant(
                    "readpatch.corrupt",
                    format!("invalid read_patch_blob: {}", e.message),
                )
            })?;
            let cas = xqua_cas::Cas::new(home, host);
            let bytes = match cas.get_blob(&key) {
                Ok(bytes) => bytes,
                Err(e) if e.code == "cas.missing" => return Ok(false),
                Err(e) => return Err(e),
            };
            let patch: ReadPatch = serde_json::from_slice(&bytes)
                .map_err(|e| Error::invariant("readpatch.corrupt", e.to_string()))?;
            let verification = verify_read_patch(
                workdir,
                &patch,
                &mut |path| watch.hash_file_for_workdir(host, workdir, path),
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

fn deliver(writer: &Arc<Mutex<LocalIpcStream>>, outcome: JobOutcome) {
    match outcome {
        Ok(res) => send_result(writer, &res.record, res.replayed),
        Err(error) => {
            let _ = send_error_value(writer, &error);
        }
    }
}

fn send_result(
    writer: &Arc<Mutex<LocalIpcStream>>,
    record: &xqua_build::ResultRecord,
    replayed: bool,
) {
    let frame = json!({"type": "result", "record": record, "replayed": replayed});
    let _ = write_frame(&mut *writer.lock().expect("writer"), &frame);
}

fn subscribe(since: Option<String>, writer: &Arc<Mutex<LocalIpcStream>>, shared: &Shared) {
    let host = Host::real();
    let events = EventLog::new(&shared.home, &host);
    let mut cursor = since;
    let mut journal_cursor = None;
    loop {
        if shared.stop.load(Ordering::SeqCst) {
            break;
        }
        match events.read_next(cursor.as_deref(), &mut journal_cursor) {
            Ok(batch) => {
                for event in batch {
                    let frame = json!({"type": "event", "event": event});
                    if write_frame(&mut *writer.lock().expect("writer"), &frame).is_err() {
                        return;
                    }
                    cursor = Some(format!("v1:{}", event.seq));
                }
            }
            Err(error) => {
                let _ = send_error_value(writer, &error);
                return;
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn status_frame(shared: &Shared) -> Value {
    let running = shared.running_total.load(Ordering::SeqCst);
    let queued = shared.queued.load(Ordering::SeqCst);
    let active_intel = shared.active_intel.load(Ordering::SeqCst);
    let idle_secs = if running > 0 || queued > 0 || active_intel > 0 || shared.intel.is_bg_running()
    {
        0
    } else {
        let last = shared.last_activity_mono_ns.load(Ordering::SeqCst);
        now_mono_ns().saturating_sub(last) / 1_000_000_000
    };
    json!({
        "type": "status",
        "daemon_id": shared.daemon_id,
        "daemon_version": env!("CARGO_PKG_VERSION"),
        "transport": shared.transport,
        "pid": std::process::id(),
        "running": running,
        "queued": queued,
        "active_intel": active_intel,
        "max_jobs": shared.max_jobs,
        "idle_timeout_secs": shared.idle_timeout_secs,
        "idle_secs": idle_secs,
        "intel": shared.intel.stats(),
        "watch": shared.watch.stats(),
    })
}

fn send_error(
    writer: &Arc<Mutex<LocalIpcStream>>,
    code: &str,
    message: &str,
) -> std::io::Result<()> {
    send_error_value(writer, &Error::operational(code, message))
}

fn send_error_value(writer: &Arc<Mutex<LocalIpcStream>>, error: &Error) -> std::io::Result<()> {
    let frame = json!({
        "type": "error",
        "code": error.code,
        "message": error.message,
        "exit": error.exit,
    });
    let mut guard = writer.lock().expect("writer");
    let result = write_frame(&mut *guard, &frame);
    let _ = guard.flush();
    result
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use xqua_build::{
        ActionSpec, RelPath, ToolId, default_env, hash_regular_file_blob, resolve_tool,
    };
    use xqua_home::MapEnv;
    use xqua_os::SandboxMode;

    use super::*;

    fn portable_noop_action() -> ActionSpec {
        let env = default_env(&BTreeMap::new());
        let path = env.get("PATH").cloned().unwrap_or_default();
        #[cfg(unix)]
        let (invoked, argv) = (
            "sh",
            vec!["sh".to_string(), "-c".to_string(), "exit 0".to_string()],
        );
        #[cfg(windows)]
        let (invoked, argv) = (
            "cmd",
            vec![
                "cmd".to_string(),
                "/C".to_string(),
                "exit".to_string(),
                "0".to_string(),
            ],
        );
        let tool = resolve_tool(invoked, &path).expect("tool");
        ActionSpec {
            tool,
            argv,
            cwd: RelPath::parse(".").unwrap(),
            inputs: BTreeMap::new(),
            env,
            host: "h".to_string(),
            target: "t".to_string(),
            outputs: Vec::new(),
        }
    }

    fn fixture(tag: &str) -> (PathBuf, Home, ActionSpec) {
        let dir = xqua_test_support::scratch(&format!("server-unit-{tag}"));
        let home_dir = dir.join("home");
        std::fs::create_dir_all(&home_dir).expect("home dir");
        let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
        let host = Host::real();
        let home = Home::resolve(&env, &host).expect("resolve home");
        home.ensure(&host).expect("ensure home");
        let spec = portable_noop_action();
        // The daemon declines a workspace that contains its home.
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).expect("ws dir");
        (ws, home, spec)
    }

    fn shared(home: Home) -> Arc<Shared> {
        home.ensure(&Host::real()).expect("ensure home");
        Arc::new(Shared {
            access: AccessSecret::create(&home).expect("secret"),
            withdrawn: AtomicBool::new(false),
            home,
            daemon_id: "test".to_string(),
            transport: "local",
            idle_timeout_secs: 900,
            max_jobs: 4,
            stop: AtomicBool::new(false),
            running_sessions: Mutex::new(BTreeMap::new()),
            running_total: AtomicU32::new(0),
            queued: AtomicU32::new(0),
            active_connections: AtomicU32::new(0),
            active_intel: AtomicU32::new(0),
            last_activity_mono_ns: AtomicU64::new(now_mono_ns()),
            jobs: Mutex::new(BTreeMap::new()),
            queue: Mutex::new(VecDeque::new()),
            supervisor: None,
            intel: {
                let intel = Arc::new(xqua_intel::WarmIntelEngine::new());
                intel.bind_shared();
                intel
            },
            watch: DaemonWatchService::disabled(),
        })
    }

    #[test]
    fn test_idle_expired_blocks_on_active_intel() {
        let (_dir, home, _) = fixture("idle-intel");
        let mut shared = shared(home);
        Arc::get_mut(&mut shared).expect("unique").idle_timeout_secs = 1;
        shared.last_activity_mono_ns.store(0, Ordering::SeqCst);
        let after_timeout_ns = 2_000_000_000;
        assert!(shared.is_idle_expired_at(after_timeout_ns));
        shared.active_intel.store(1, Ordering::SeqCst);
        assert!(!shared.is_idle_expired_at(after_timeout_ns));
        shared.active_intel.store(0, Ordering::SeqCst);
        assert!(shared.is_idle_expired_at(after_timeout_ns));
        assert!(!shared.intel.is_bg_running());
    }

    fn wait_for_queued_job(shared: &Shared) -> Job {
        let start = Instant::now();
        loop {
            if let Some(job) = pop_fair(shared) {
                return job;
            }
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "queued job did not arrive"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn record() -> xqua_build::ResultRecord {
        xqua_build::ResultRecord {
            key: "k".to_string(),
            platform_key: "p".to_string(),
            task_key: "t".to_string(),
            tool: ToolId {
                invoked: "sh".to_string(),
                tool_path: PathBuf::from("/bin/sh"),
                file_hash: "0".repeat(64),
                version_hash: "0".repeat(64),
            },
            argv: vec!["sh".to_string()],
            cwd: ".".to_string(),
            env: BTreeMap::new(),
            inputs: BTreeMap::new(),
            outputs: Vec::new(),
            output_tree: String::new(),
            outcome: xqua_build::ProcessOutcome::Exited { exit: 0 },
            stdout_blob: String::new(),
            stderr_blob: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            started_at: 1,
            ended_at: 2,
            duration_ms: 1,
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

    fn job_result() -> JobResult {
        JobResult {
            record: record(),
            replayed: false,
        }
    }

    fn verified_record(home: &Home, workdir: &Path, file_rel: &str) -> xqua_build::ResultRecord {
        let host = Host::real();
        let cas = xqua_cas::Cas::new(home, &host);
        let blob = hash_regular_file_blob(&workdir.join(file_rel))
            .expect("hash")
            .expect("file");
        let patch = ReadPatch {
            v: xqua_build::READ_PATCH_VERSION,
            backend: "seccomp-trace-v1".to_string(),
            entries: vec![xqua_build::ReadPatchEntry::File {
                path: file_rel.to_string(),
                blob,
            }],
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
        let bytes = xqua_cas::canonical_json(&patch).expect("json");
        let patch_blob = cas.put_blob(&bytes).expect("put patch blob");
        let mut rec = record();
        rec.read_patch_status = "verified".to_string();
        rec.read_patch_backend = "seccomp-trace-v1".to_string();
        rec.read_patch_blob = patch_blob.as_str().to_string();
        rec.read_patch_entries = 1;
        rec
    }

    fn key_of(home: &Home, spec: &ActionSpec) -> String {
        let host = Host::real();
        let scheduler = Scheduler::new(
            home,
            &host,
            Budget {
                cpu: 4,
                mem_bytes: 1,
                mem_per_job: 1,
                output_bytes: 1,
            },
        );
        scheduler.key(spec).expect("key").key
    }

    #[test]
    fn test_windows_pipe_name_normalization() {
        let a = windows_pipe_name_for_path(Path::new(r"C:\Foo\Bar"));
        let b = windows_pipe_name_for_path(Path::new(r"c:\foo\bar\"));
        let c = windows_pipe_name_for_path(Path::new(r"\\?\C:\Foo\Bar"));
        let d = windows_pipe_name_for_path(Path::new("C:/Foo/Bar/"));
        assert_eq!(a, b);
        assert_eq!(a, c);
        assert_eq!(a, d);
        assert!(a.starts_with(r"\\.\pipe\xqua-d-"), "{a}");
        assert_eq!(a.len(), r"\\.\pipe\xqua-d-".len() + 16);

        let root_a = windows_pipe_name_for_path(Path::new(r"C:\"));
        let root_b = windows_pipe_name_for_path(Path::new(r"\\?\c:\"));
        let root_c = windows_pipe_name_for_path(Path::new("c://"));
        assert_eq!(root_a, root_b);
        assert_eq!(root_a, root_c);
        assert_ne!(root_a, a);
    }

    /// Deterministic channel-stepped interleaving: a request registers while
    /// the key is active, then completion drains the waiters under the same
    /// lock. The request must get the result, never hang.
    #[test]
    fn test_attach_registration_is_drained() {
        let (dir, home, spec) = fixture("drain");
        let shared = shared(home.clone());
        let key = key_of(&home, &spec);
        shared.jobs.lock().unwrap().insert(
            key.clone(),
            JobState {
                running: true,
                token: Some(CancelToken::new()),
                waiters: Vec::new(),
                subscribers: Vec::new(),
                result: None,
                started_ms: 1,
                finished_ms: 0,
                policy: None,
                read_patch: ReadPatchMode::Auto,
                workdir: dir.clone(),
                idle_waiters: Vec::new(),
            },
        );
        let (server, mut client) = LocalIpcStream::pair().expect("pair");
        let writer = Arc::new(Mutex::new(server));
        let shared_for_submit = Arc::clone(&shared);
        let handle = thread::spawn(move || {
            submit(
                spec,
                dir,
                "s".to_string(),
                "c".to_string(),
                false,
                writer,
                shared_for_submit,
                None,
                None,
            )
        });
        let start = Instant::now();
        loop {
            let registered = shared
                .jobs
                .lock()
                .unwrap()
                .get(&key)
                .map(|state| state.waiters.len())
                .unwrap_or(0);
            if registered == 1 {
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "no waiter registered"
            );
            thread::sleep(Duration::from_millis(5));
        }
        let waiters = {
            let mut jobs = shared.jobs.lock().unwrap();
            let state = jobs.get_mut(&key).expect("state");
            state.running = false;
            state.token = None;
            state.result = Some(Ok(job_result()));
            state.finished_ms = now_ms();
            std::mem::take(&mut state.waiters)
        };
        for waiter in waiters {
            let _ = waiter.send(Ok(JobResult {
                record: record(),
                replayed: true,
            }));
        }
        handle.join().expect("submit");
        let attached = read_frame(&mut client).expect("attached");
        assert_eq!(attached["type"].as_str(), Some("attached"));
        let result = read_frame(&mut client).expect("result");
        assert_eq!(result["type"].as_str(), Some("result"));
        assert_eq!(result["replayed"].as_bool(), Some(true));
    }

    /// A link can appear on the way to the home after its path was resolved.
    #[cfg(unix)]
    #[test]
    fn test_workspace_that_contains_a_linked_home_is_declined() {
        let dir = xqua_test_support::scratch("server-unit-linked-home");
        let env = MapEnv::new().with_var("XQUA_HOME", dir.join("link/home").to_string_lossy());
        let home = Home::resolve(&env, &Host::real()).expect("home");
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).expect("ws");
        std::os::unix::fs::symlink(&ws, dir.join("link")).expect("link");
        let shared = shared(home);
        let (server, mut client) = LocalIpcStream::pair().expect("pair");
        // Nothing serves the queue here, so an accepted action never ends.
        let handle = thread::spawn(move || {
            submit(
                portable_noop_action(),
                ws,
                "s".to_string(),
                "c".to_string(),
                false,
                Arc::new(Mutex::new(server)),
                shared,
                None,
                None,
            )
        });
        let reply = read_frame(&mut client).expect("reply");
        assert_eq!(reply["code"], "daemon.connection", "{reply}");
        handle.join().expect("submit");
    }

    /// A completion stored before a request arrives is returned immediately
    /// when its `ReadPatch` verifies fresh.
    #[test]
    fn test_completed_result_is_returned() {
        let (dir, home, spec) = fixture("completed");
        std::fs::write(dir.join("input.txt"), b"v1").expect("write");
        let shared = shared(home.clone());
        let key = key_of(&home, &spec);
        let rec = verified_record(&home, &dir, "input.txt");
        shared.jobs.lock().unwrap().insert(
            key,
            JobState {
                running: false,
                token: None,
                waiters: Vec::new(),
                subscribers: Vec::new(),
                result: Some(Ok(JobResult {
                    record: rec,
                    replayed: false,
                })),
                started_ms: 1,
                finished_ms: now_ms(),
                policy: None,
                read_patch: ReadPatchMode::Auto,
                workdir: dir.clone(),
                idle_waiters: Vec::new(),
            },
        );
        let (server, mut client) = LocalIpcStream::pair().expect("pair");
        let writer = Arc::new(Mutex::new(server));
        submit(
            spec,
            dir,
            "s".to_string(),
            "c".to_string(),
            false,
            writer,
            shared,
            None,
            None,
        );
        let result = read_frame(&mut client).expect("result");
        assert_eq!(result["type"].as_str(), Some("result"));
        assert_eq!(result["replayed"].as_bool(), Some(true));
    }

    /// A 60s cached `JobState.result` is invalidated when an observed
    /// `ReadPatch` file mutates, queuing a fresh execution instead of replaying.
    #[test]
    fn test_cached_result_invalidated_on_readpatch_mutation() {
        let (dir, home, spec) = fixture("rp-ttl-invalidate");
        std::fs::write(dir.join("secret.txt"), b"v1").expect("write v1");
        let shared = shared(home.clone());
        let key = key_of(&home, &spec);
        let rec = verified_record(&home, &dir, "secret.txt");
        shared.jobs.lock().unwrap().insert(
            key.clone(),
            JobState {
                running: false,
                token: None,
                waiters: Vec::new(),
                subscribers: Vec::new(),
                result: Some(Ok(JobResult {
                    record: rec,
                    replayed: false,
                })),
                started_ms: 1,
                finished_ms: now_ms(),
                policy: None,
                read_patch: ReadPatchMode::Auto,
                workdir: dir.clone(),
                idle_waiters: Vec::new(),
            },
        );
        std::fs::write(dir.join("secret.txt"), b"v2").expect("mutate v2");
        let (server, mut client) = LocalIpcStream::pair().expect("pair");
        let writer = Arc::new(Mutex::new(server));
        let shared_for_submit = Arc::clone(&shared);
        let handle = thread::spawn(move || {
            submit(
                spec,
                dir,
                "s".to_string(),
                "c".to_string(),
                false,
                writer,
                shared_for_submit,
                None,
                Some(ReadPatchMode::Auto),
            )
        });
        let queued = read_frame(&mut client).expect("queued");
        assert_eq!(
            queued["type"].as_str(),
            Some("queued"),
            "mutated ReadPatch must miss 60s cache and queue fresh execution"
        );
        // Drain the queued job so the submit thread terminates cleanly.
        let job = wait_for_queued_job(&shared);
        let _ = job.done.send(Ok(job_result()));
        handle.join().expect("submit");
    }

    /// An in-flight `off` read-patch execution or different `workdir` must not
    /// be attached by an `auto` request.
    #[test]
    fn test_incompatible_read_patch_or_workdir_not_attached() {
        let (dir, home, spec) = fixture("rp-no-attach");
        let shared = shared(home.clone());
        let key = key_of(&home, &spec);
        shared.jobs.lock().unwrap().insert(
            key.clone(),
            JobState {
                running: true,
                token: Some(CancelToken::new()),
                waiters: Vec::new(),
                subscribers: Vec::new(),
                result: None,
                started_ms: 1,
                finished_ms: 0,
                policy: None,
                read_patch: ReadPatchMode::Off,
                workdir: dir.clone(),
                idle_waiters: Vec::new(),
            },
        );
        let (server, mut client) = LocalIpcStream::pair().expect("pair");
        let writer = Arc::new(Mutex::new(server));
        let shared_for_submit = Arc::clone(&shared);
        let dir_clone = dir.clone();
        let handle = thread::spawn(move || {
            submit(
                spec,
                dir_clone,
                "s".to_string(),
                "c".to_string(),
                false,
                writer,
                shared_for_submit,
                None,
                Some(ReadPatchMode::Auto),
            )
        });
        let start = Instant::now();
        loop {
            let (waiters, idle) = shared
                .jobs
                .lock()
                .unwrap()
                .get(&key)
                .map(|state| (state.waiters.len(), state.idle_waiters.len()))
                .unwrap_or((0, 0));
            assert_eq!(waiters, 0, "Auto must not attach to Off execution");
            if idle == 1 {
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(5), "no idle waiter");
            thread::sleep(Duration::from_millis(5));
        }
        let idle = {
            let mut jobs = shared.jobs.lock().unwrap();
            let state = jobs.get_mut(&key).expect("state");
            state.running = false;
            state.token = None;
            let mut off_rec = record();
            off_rec.read_patch_status = "off".to_string();
            state.result = Some(Ok(JobResult {
                record: off_rec,
                replayed: false,
            }));
            state.finished_ms = now_ms();
            std::mem::take(&mut state.idle_waiters)
        };
        for waiter in idle {
            let _ = waiter.send(());
        }
        let queued = read_frame(&mut client).expect("queued");
        assert_eq!(queued["type"].as_str(), Some("queued"));
        let job = wait_for_queued_job(&shared);
        let _ = job.done.send(Ok(job_result()));
        handle.join().expect("submit");
    }

    /// An in-flight `off` or open-network execution is not attached. The
    /// requester waits, then runs under its own policy.
    #[test]
    fn test_incompatible_inflight_is_not_attached() {
        let (dir, home, spec) = fixture("no-attach");
        let shared = shared(home.clone());
        let key = key_of(&home, &spec);
        let off = SandboxPolicy {
            mode: SandboxMode::Off,
            network: true,
            ..SandboxPolicy::default()
        };
        shared.jobs.lock().unwrap().insert(
            key.clone(),
            JobState {
                running: true,
                token: Some(CancelToken::new()),
                waiters: Vec::new(),
                subscribers: Vec::new(),
                result: None,
                started_ms: 1,
                finished_ms: 0,
                policy: Some(off),
                read_patch: ReadPatchMode::Auto,
                workdir: dir.clone(),
                idle_waiters: Vec::new(),
            },
        );
        let request = SandboxPolicy {
            mode: SandboxMode::Auto,
            rw_paths: vec![dir.clone()],
            optional_ro_paths: xqua_os::system_optional_ro(false),
            rw_files: vec![xqua_os::dev_null()],
            network: false,
            ..SandboxPolicy::default()
        };
        let (server, mut client) = LocalIpcStream::pair().expect("pair");
        let writer = Arc::new(Mutex::new(server));
        let shared_for_submit = Arc::clone(&shared);
        let handle = thread::spawn(move || {
            submit(
                spec,
                dir,
                "s".to_string(),
                "c".to_string(),
                false,
                writer,
                shared_for_submit,
                Some(request),
                None,
            )
        });
        let start = Instant::now();
        loop {
            let (waiters, idle) = shared
                .jobs
                .lock()
                .unwrap()
                .get(&key)
                .map(|state| (state.waiters.len(), state.idle_waiters.len()))
                .unwrap_or((0, 0));
            assert_eq!(waiters, 0, "incompatible request must not attach");
            if idle == 1 {
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(5), "no idle waiter");
            thread::sleep(Duration::from_millis(5));
        }
        let idle = {
            let mut jobs = shared.jobs.lock().unwrap();
            let state = jobs.get_mut(&key).expect("state");
            state.running = false;
            state.token = None;
            let mut done = record();
            done.sandbox = "off".to_string();
            done.network = true;
            state.result = Some(Ok(JobResult {
                record: done,
                replayed: false,
            }));
            state.finished_ms = now_ms();
            std::mem::take(&mut state.idle_waiters)
        };
        for waiter in idle {
            let _ = waiter.send(());
        }
        let start = Instant::now();
        loop {
            if handle.is_finished() {
                break;
            }
            if let Some(job) = pop_fair(&shared) {
                start_worker(Arc::clone(&shared), job);
            }
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "fresh execution did not finish"
            );
            thread::sleep(Duration::from_millis(10));
        }
        handle.join().expect("submit");
        let mut saw_attached = false;
        let mut sandbox = String::new();
        let mut network = true;
        while let Ok(frame) = read_frame(&mut client) {
            if frame["type"].as_str() == Some("attached") {
                saw_attached = true;
            }
            if frame["type"].as_str() == Some("result") {
                sandbox = frame["record"]["sandbox"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                network = frame["record"]["network"].as_bool().unwrap_or(true);
            }
        }
        assert!(!saw_attached, "must not attach to the off execution");
        assert_ne!(sandbox, "off");
        assert!(!network);
    }

    #[test]
    fn test_drain_cancelled_queued_delivers_run_cancelled() {
        let (dir, home, spec) = fixture("drain-cancel-queue");
        let shared = shared(home.clone());
        let key = key_of(&home, &spec);
        let token = CancelToken::new();
        shared.jobs.lock().unwrap().insert(
            key.clone(),
            JobState {
                running: true,
                token: Some(token.clone()),
                waiters: Vec::new(),
                subscribers: Vec::new(),
                result: None,
                started_ms: 0,
                finished_ms: 0,
                policy: None,
                read_patch: ReadPatchMode::Auto,
                workdir: dir.clone(),
                idle_waiters: Vec::new(),
            },
        );
        let (done, rx) = mpsc::channel();
        shared.queued.fetch_add(1, Ordering::SeqCst);
        shared.queue.lock().unwrap().push_back(Job {
            key: key.clone(),
            spec,
            workdir: dir,
            session: "s".to_string(),
            checkout: "c".to_string(),
            no_cache: false,
            token: token.clone(),
            done,
            sandbox: None,
            read_patch: ReadPatchMode::Auto,
        });
        token.cancel();
        drain_cancelled_queued(&shared);
        assert_eq!(shared.queued.load(Ordering::SeqCst), 0);
        let outcome = rx.recv_timeout(Duration::from_secs(1)).expect("outcome");
        let err = outcome.err().expect("expected error");
        assert_eq!(err.code, RUN_CANCELLED);
        assert!(!shared.jobs.lock().unwrap().get(&key).unwrap().running);
    }

    #[test]
    fn test_watch_rpc_register_hash_hit_miss_invalidation_and_batch_cap() {
        let (dir, home, _) = fixture("watch-rpc");
        let workdir = dir.join("ws");
        std::fs::create_dir_all(&workdir).expect("ws");
        let file_a = workdir.join("a.txt");
        std::fs::write(&file_a, b"alpha-v1").expect("write a");
        // Wait past the 2s racy-stat window so `ctime_ns` and `mtime_ns` settle.
        std::thread::sleep(Duration::from_millis(2100));

        let mut shared = shared(home);
        Arc::get_mut(&mut shared).expect("unique").watch =
            DaemonWatchService::start(xqua_home::WatchConfig::default());

        let (server, mut client) = LocalIpcStream::pair().expect("pair");
        let shared_for_conn = Arc::clone(&shared);
        let conn = thread::spawn(move || {
            let guard = ConnGuard::new(Arc::clone(&shared_for_conn));
            handle(server, shared_for_conn, guard);
        });

        write_frame(
            &mut client,
            &json!({
                "type": "hello",
                "v": 1,
                "client_version": "0.0.0",
                "proto": PROTO_MIN,
                "access": crate::access::read(&shared.home),
            }),
        )
        .expect("hello");
        let welcome = read_frame(&mut client).expect("welcome");
        assert_eq!(welcome["type"].as_str(), Some("welcome"));
        assert!(
            welcome["capabilities"]
                .as_array()
                .expect("caps")
                .iter()
                .any(|c| c.as_str() == Some(crate::proto::CAP_WATCH_V1))
        );

        write_frame(
            &mut client,
            &json!({"type": "watch_register", "workdir": workdir}),
        )
        .expect("watch_register");
        let reg = read_frame(&mut client).expect("watch_registered");
        assert_eq!(reg["type"].as_str(), Some("watch_registered"));
        assert_eq!(reg["watch"]["enabled"].as_bool(), Some(true));

        write_frame(
            &mut client,
            &json!({
                "type": "watch_hash_files",
                "workdir": workdir,
                "paths": ["a.txt", "missing.txt"],
            }),
        )
        .expect("first batch");
        let first = read_frame(&mut client).expect("watch_hashes 1");
        assert_eq!(first["type"].as_str(), Some("watch_hashes"));
        let h1 = first["hashes"][0].as_str().expect("a.txt hash").to_string();
        assert!(first["hashes"][1].is_null());

        write_frame(
            &mut client,
            &json!({
                "type": "watch_hash_files",
                "workdir": workdir,
                "paths": [file_a],
            }),
        )
        .expect("second batch");
        let second = read_frame(&mut client).expect("watch_hashes 2");
        assert_eq!(second["hashes"][0].as_str(), Some(h1.as_str()));

        write_frame(&mut client, &json!({"type": "watch_status"})).expect("watch_status");
        let st = read_frame(&mut client).expect("watch_status reply");
        assert_eq!(st["type"].as_str(), Some("watch_status"));
        assert!(st["watch"]["hash_cache"]["misses"].as_u64().unwrap_or(0) >= 1);
        assert!(st["watch"]["hash_cache"]["hits"].as_u64().unwrap_or(0) >= 1);

        std::fs::write(&file_a, b"alpha-v2-modified-length").expect("rewrite a");
        write_frame(
            &mut client,
            &json!({
                "type": "watch_hash_files",
                "workdir": workdir,
                "paths": ["a.txt"],
            }),
        )
        .expect("third batch");
        let third = read_frame(&mut client).expect("watch_hashes 3");
        let h2 = third["hashes"][0].as_str().expect("updated hash");
        assert_ne!(h2, h1);

        let too_many: Vec<String> = (0..=MAX_HASH_BATCH).map(|i| format!("f{i}.txt")).collect();
        write_frame(
            &mut client,
            &json!({
                "type": "watch_hash_files",
                "workdir": workdir,
                "paths": too_many,
            }),
        )
        .expect("oversized batch");
        let err = read_frame(&mut client).expect("error frame");
        assert_eq!(err["type"].as_str(), Some("error"));
        assert_eq!(err["code"].as_str(), Some("daemon.bad_request"));
        assert_eq!(err["exit"].as_i64(), Some(1));

        drop(client);
        conn.join().expect("conn");
        shared.watch.notify_shutdown();
        shared.watch.join();
    }
}
