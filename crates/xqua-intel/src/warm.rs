//! Always-warm commit graph and stat-validated worktree overlay.
//!
//! `WarmIntelEngine` keeps a bounded RAM cache of immutable commit indexes and
//! dirty-file parses. Every query re-checks `HEAD`, the worktree diff, and
//! nanosecond [`xqua_os::FileStat`] stamps through `host.fs.file_stat` before
//! a cached snapshot is reused. In-memory locks are never held across git or
//! filesystem I/O.

#[cfg(test)]
use std::sync::atomic::{AtomicU32, AtomicU64};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, Weak,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use xqua_git::{DiffEntry, DiffStatus, Git};
use xqua_home::{Config, Home};
use xqua_os::{Error, FileStat, Host, Result, termination_requested};

use crate::{
    BaseSource, ContextReport, ContextRequest, FailureContextReport, FailureContextRequest,
    GO_INDEX_SCHEMA, PY_INDEX_SCHEMA, SymbolsReport, TestFilterPrunePlan, TestFilterPruneRequest,
    context,
    go_index::is_go_config_path,
    graph::{self, build_payload_from_fs},
    model::{
        BaseIndexFile, BaseIndexPayload, FileIndex, FileSymbol, INDEX_SCHEMA, ImpactReport,
        ImpactRequest, IndexReport, PARSER_VERSION, ParseErrorEntry, ParseStatus, SymbolQuery,
        WideningScope, normalize_fs_path,
    },
    overlay::{self, EffectiveWorkspace, WorkspaceGit},
    parse_js::is_js_ts_path,
    py_index::is_py_path,
    store,
    test_prune::prune_test_targets_with_payload,
};

pub const MAX_WARM_REPOS: usize = 16;
pub const MAX_WARM_COMMITS: usize = 32;
pub const MAX_WARM_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_SINGLE_WARM_ENTRY_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_DIRTY_FILE_ENTRIES_PER_REPO: usize = 8_192;
pub const MAX_DIRTY_BYTES_PER_REPO: usize = 32 * 1024 * 1024;
/// Cross-host margin for sub-granularity mtime/ctime races (Gate 1 pin G1-1).
pub const RACY_STAT_WINDOW_NS: i128 = 2_000_000_000;

const FLIGHT_WAIT_SLICE: Duration = Duration::from_millis(250);
const INTEL_FLIGHT_WAIT_CAP: Duration = Duration::from_secs(120);

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmIntelStats {
    pub warm_repos: usize,
    pub warm_commits: usize,
    pub warm_bytes: u64,
    pub max_warm_repos: usize,
    pub max_warm_commits: usize,
    pub max_warm_bytes: u64,
    pub commit_hits: u64,
    pub commit_misses: u64,
    pub snapshot_hits: u64,
    pub snapshot_rebuilds: u64,
    pub singleflight_waits: u64,
    pub evictions: u64,
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IntelRpcRequest {
    Index {
        start_dir: PathBuf,
        rev: Option<String>,
        rebuild: bool,
    },
    Symbols {
        start_dir: PathBuf,
        query: SymbolQuery,
    },
    Impact {
        start_dir: PathBuf,
        request: ImpactRequest,
    },
    Context {
        start_dir: PathBuf,
        request: ContextRequest,
    },
    PruneTestTargets {
        start_dir: PathBuf,
        request: TestFilterPruneRequest,
    },
    /// Requires the daemon `intel_v2` capability.
    FailureContext {
        start_dir: PathBuf,
        request: FailureContextRequest,
    },
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", content = "report", rename_all = "snake_case")]
pub enum IntelRpcResponse {
    Index(IndexReport),
    Symbols(SymbolsReport),
    Impact(ImpactReport),
    Context(ContextReport),
    PruneTestTargets(TestFilterPrunePlan),
    FailureContext(FailureContextReport),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CommitCacheKey {
    canon_ws_root: PathBuf,
    index_key: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FileStatStamp {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_ns: i128,
    ctime_ns: i128,
    mode: u32,
    is_symlink: bool,
}

impl FileStatStamp {
    fn from_stat(stat: &FileStat) -> Self {
        Self {
            dev: stat.dev,
            ino: stat.ino,
            size: stat.size,
            mtime_ns: stat.mtime_ns,
            ctime_ns: stat.ctime_ns,
            mode: stat.mode,
            is_symlink: stat.is_symlink,
        }
    }
}

struct CachedCommitEntry {
    file: Arc<BaseIndexFile>,
    disk_stat: FileStatStamp,
    approx_bytes: usize,
    last_tick: u64,
}

struct CachedDirtyFile {
    stamp: FileStatStamp,
    max_file_bytes: u64,
    parsed: Arc<FileIndex>,
    approx_bytes: usize,
    last_tick: u64,
}

struct CachedEffectiveSnapshot {
    head_commit: String,
    head_tree: String,
    index_key: String,
    workspace_rel: String,
    intel_max_files: u32,
    intel_max_file_bytes: u64,
    head_diff: Vec<DiffEntry>,
    watched_stamps: BTreeMap<PathBuf, Option<FileStatStamp>>,
    payload: Arc<BaseIndexPayload>,
    overlay_replaced: Arc<BTreeSet<String>>,
    worktree_symlinks: Arc<BTreeSet<String>>,
    file_cap_exceeded: bool,
    approx_bytes: usize,
}

struct RepoWarmState {
    canon_ws_root: PathBuf,
    last_seen_head: Option<(String, String)>,
    dirty_files: BTreeMap<String, CachedDirtyFile>,
    dirty_bytes: usize,
    effective: Option<CachedEffectiveSnapshot>,
    last_tick: u64,
}

impl RepoWarmState {
    fn new(canon_ws_root: PathBuf) -> Self {
        Self {
            canon_ws_root,
            last_seen_head: None,
            dirty_files: BTreeMap::new(),
            dirty_bytes: 0,
            effective: None,
            last_tick: 0,
        }
    }
}

struct WarmCacheState {
    lru_clock: u64,
    total_bytes: usize,
    commits: BTreeMap<CommitCacheKey, CachedCommitEntry>,
    repos: BTreeMap<PathBuf, RepoWarmState>,
    /// Monotonic generation per commit key. `rebuild: true` bumps this and
    /// drops the cached commit before the rebuild starts (Gate 1 pin G1-4).
    key_epochs: BTreeMap<CommitCacheKey, u64>,
    stats: WarmIntelStats,
}

impl WarmCacheState {
    fn new() -> Self {
        Self {
            lru_clock: 0,
            total_bytes: 0,
            commits: BTreeMap::new(),
            repos: BTreeMap::new(),
            key_epochs: BTreeMap::new(),
            stats: WarmIntelStats {
                max_warm_repos: MAX_WARM_REPOS,
                max_warm_commits: MAX_WARM_COMMITS,
                max_warm_bytes: MAX_WARM_BYTES as u64,
                ..WarmIntelStats::default()
            },
        }
    }
}

#[derive(Clone)]
enum CommitBuildOutcome {
    Loaded {
        file: Arc<BaseIndexFile>,
        cached: bool,
        rebuilt_from_corrupt: bool,
    },
    FileCapExceeded,
}

enum FlightStatus {
    InProgress,
    Ready(Result<CommitBuildOutcome>),
}

struct CommitFlight {
    state: Mutex<FlightStatus>,
    cv: Condvar,
}

struct WarmView {
    payload: Arc<BaseIndexPayload>,
    base_commit: Option<String>,
    base_tree: Option<String>,
    index_key: Option<String>,
    cached: bool,
    rebuilt_from_corrupt: bool,
    overlay_replaced: Arc<BTreeSet<String>>,
    worktree_symlinks: Arc<BTreeSet<String>>,
    file_cap_exceeded: bool,
}

pub struct WarmIntelEngine {
    flights: Mutex<BTreeMap<CommitCacheKey, Arc<CommitFlight>>>,
    state: Mutex<WarmCacheState>,
    bg_running: AtomicBool,
    bg_handle: Mutex<Option<JoinHandle<()>>>,
    shutdown: AtomicBool,
    self_weak: Mutex<Weak<WarmIntelEngine>>,
    #[cfg(test)]
    parse_calls: AtomicU64,
    #[cfg(test)]
    load_entered: AtomicU32,
    #[cfg(test)]
    release_load: AtomicBool,
    #[cfg(test)]
    fail_loads: AtomicU32,
    #[cfg(test)]
    panic_leader: AtomicBool,
}

impl Default for WarmIntelEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl WarmIntelEngine {
    pub fn new() -> Self {
        Self {
            flights: Mutex::new(BTreeMap::new()),
            state: Mutex::new(WarmCacheState::new()),
            bg_running: AtomicBool::new(false),
            bg_handle: Mutex::new(None),
            shutdown: AtomicBool::new(false),
            self_weak: Mutex::new(Weak::new()),
            #[cfg(test)]
            parse_calls: AtomicU64::new(0),
            #[cfg(test)]
            load_entered: AtomicU32::new(0),
            #[cfg(test)]
            release_load: AtomicBool::new(true),
            #[cfg(test)]
            fail_loads: AtomicU32::new(0),
            #[cfg(test)]
            panic_leader: AtomicBool::new(false),
        }
    }

    /// Remember `engine` so a later query can spawn [`Self::prewarm_head_async`]
    /// after an explicit `--rev` without the caller holding the `Arc`.
    pub fn bind_shared(self: &Arc<Self>) {
        *lock_mutex(&self.self_weak) = Arc::downgrade(self);
    }

    pub fn execute(
        &self,
        home: &Home,
        host: &Host<'_>,
        req: &IntelRpcRequest,
        stop_flag: &AtomicBool,
    ) -> Result<IntelRpcResponse> {
        if stop_flag.load(Ordering::SeqCst) || self.shutdown.load(Ordering::SeqCst) {
            return Err(shutting_down_error());
        }
        let config = home.config(host)?;
        if !cache_enabled(&config) {
            self.evict_all_for_disabled_config();
            return execute_uncached(home, host, req);
        }
        match req {
            IntelRpcRequest::Index {
                start_dir,
                rev,
                rebuild,
            } => {
                let report =
                    self.exec_index(home, host, start_dir, rev.as_deref(), *rebuild, stop_flag)?;
                Ok(IntelRpcResponse::Index(report))
            }
            IntelRpcRequest::Symbols { start_dir, query } => {
                let report = self.exec_symbols(home, host, start_dir, query, stop_flag)?;
                Ok(IntelRpcResponse::Symbols(report))
            }
            IntelRpcRequest::Impact { start_dir, request } => {
                let (report, _) =
                    self.exec_impact(home, host, start_dir, request, false, stop_flag)?;
                Ok(IntelRpcResponse::Impact(report))
            }
            IntelRpcRequest::Context { start_dir, request } => {
                let report = self.exec_context(home, host, start_dir, request, stop_flag)?;
                Ok(IntelRpcResponse::Context(report))
            }
            IntelRpcRequest::PruneTestTargets { start_dir, request } => {
                let plan = self.exec_prune(home, host, start_dir, request, stop_flag)?;
                Ok(IntelRpcResponse::PruneTestTargets(plan))
            }
            IntelRpcRequest::FailureContext { start_dir, request } => {
                let report =
                    self.exec_failure_context(home, host, start_dir, request, stop_flag)?;
                Ok(IntelRpcResponse::FailureContext(report))
            }
        }
    }

    pub fn stats(&self) -> WarmIntelStats {
        let mut st = lock_mutex(&self.state);
        st.stats.warm_repos = st.repos.len();
        st.stats.warm_commits = st.commits.len();
        st.stats.warm_bytes = u64::try_from(st.total_bytes).unwrap_or(u64::MAX);
        st.stats.max_warm_repos = MAX_WARM_REPOS;
        st.stats.max_warm_commits = MAX_WARM_COMMITS;
        st.stats.max_warm_bytes = MAX_WARM_BYTES as u64;
        st.stats.clone()
    }

    pub fn is_bg_running(&self) -> bool {
        self.bg_running.load(Ordering::SeqCst)
    }

    pub fn notify_shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let flights: Vec<Arc<CommitFlight>> = lock_mutex(&self.flights).values().cloned().collect();
        for flight in flights {
            flight.cv.notify_all();
        }
    }

    pub fn join_bg(&self) {
        self.notify_shutdown();
        let started = Instant::now();
        loop {
            let handle = lock_mutex(&self.bg_handle).take();
            if let Some(handle) = handle {
                let _ = handle.join();
                return;
            }
            if !self.bg_running.load(Ordering::SeqCst) || started.elapsed() > Duration::from_secs(5)
            {
                // ceiling: 5s wait for the prewarm handle to be published, revisit: prewarm start exceeds this
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Spawn at most one background `HEAD` commit load. Excess calls are dropped.
    pub fn prewarm_head_async(
        engine: Arc<Self>,
        home: Home,
        start_dir: PathBuf,
        stop: Arc<AtomicBool>,
    ) {
        *lock_mutex(&engine.self_weak) = Arc::downgrade(&engine);
        if engine.shutdown.load(Ordering::SeqCst) || stop.load(Ordering::SeqCst) {
            return;
        }
        if engine
            .bg_running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let worker = Arc::clone(&engine);
        let handle = std::thread::spawn(move || {
            let _clear = BgClear(Arc::clone(&worker));
            worker.prewarm_head_blocking(&home, &start_dir, &stop);
        });
        *lock_mutex(&engine.bg_handle) = Some(handle);
    }

    fn prewarm_head_blocking(&self, home: &Home, start_dir: &Path, stop: &AtomicBool) {
        if self.shutdown.load(Ordering::SeqCst) || stop.load(Ordering::SeqCst) {
            return;
        }
        let host = Host::real();
        let Ok(config) = home.config(&host) else {
            return;
        };
        if !cache_enabled(&config) {
            return;
        }
        let Ok(ws) = overlay::resolve_workspace_git(home, &host, start_dir) else {
            return;
        };
        let (Some(repo_root), Some((commit, tree))) = (ws.repo_root.as_ref(), ws.head.as_ref())
        else {
            return;
        };
        let _ = self.get_or_load_commit(
            home,
            &host,
            &config,
            repo_root,
            &ws.ws_root,
            &ws.workspace_rel,
            commit,
            tree,
            false,
            stop,
        );
    }

    fn maybe_prewarm_rev(
        &self,
        home: &Home,
        ws: &WorkspaceGit,
        start_dir: &Path,
        stop: &AtomicBool,
    ) {
        let Some(head) = ws.head.clone() else {
            return;
        };
        let previous = {
            let st = lock_mutex(&self.state);
            st.repos
                .get(&ws.ws_root)
                .and_then(|repo| repo.last_seen_head.clone())
        };
        {
            let mut st = lock_mutex(&self.state);
            let repo = st
                .repos
                .entry(ws.ws_root.clone())
                .or_insert_with(|| RepoWarmState::new(ws.ws_root.clone()));
            repo.last_seen_head = Some(head.clone());
        }
        // First sighting records HEAD. Pre-warm only after a later move.
        if previous.is_some() && previous.as_ref() != Some(&head) {
            let Some(engine) = lock_mutex(&self.self_weak).upgrade() else {
                return;
            };
            let flag = Arc::new(AtomicBool::new(
                stop.load(Ordering::SeqCst) || self.shutdown.load(Ordering::SeqCst),
            ));
            Self::prewarm_head_async(engine, home.clone(), start_dir.to_path_buf(), flag);
        }
    }

    fn evict_all_for_disabled_config(&self) {
        let mut st = lock_mutex(&self.state);
        st.commits.clear();
        st.repos.clear();
        st.key_epochs.clear();
        st.total_bytes = 0;
        st.stats.warm_repos = 0;
        st.stats.warm_commits = 0;
        st.stats.warm_bytes = 0;
    }

    fn exec_index(
        &self,
        home: &Home,
        host: &Host<'_>,
        start_dir: &Path,
        rev: Option<&str>,
        rebuild: bool,
        stop: &AtomicBool,
    ) -> Result<IndexReport> {
        let config = home.config(host)?;
        let ws = overlay::resolve_workspace_git(home, host, start_dir)?;
        let ws_root_str = ws.ws_root.to_string_lossy().into_owned();
        if let Some(spec) = rev {
            let report =
                self.index_rev(home, host, &config, &ws, &ws_root_str, spec, rebuild, stop)?;
            self.maybe_prewarm_rev(home, &ws, start_dir, stop);
            return Ok(report);
        }
        let view = self.load_view(home, host, &config, &ws, rebuild, true, stop)?;
        Ok(index_report(&ws_root_str, &view))
    }

    #[allow(clippy::too_many_arguments)]
    fn index_rev(
        &self,
        home: &Home,
        host: &Host<'_>,
        config: &Config,
        ws: &WorkspaceGit,
        ws_root_str: &str,
        spec: &str,
        rebuild: bool,
        stop: &AtomicBool,
    ) -> Result<IndexReport> {
        let Some(repo_root) = ws.repo_root.as_ref() else {
            return Err(Error::usage(
                "intel.bad_base_ref",
                format!("cannot resolve --rev {spec:?} outside a git repository"),
            ));
        };
        let git = Git::new(home, host);
        let Some((commit_oid, tree_oid)) = git
            .rev_parse_commit(repo_root, spec)
            .map_err(|_| Error::usage("intel.bad_base_ref", format!("invalid git ref {spec:?}")))?
        else {
            return Err(Error::usage(
                "intel.bad_base_ref",
                format!("git ref {spec:?} does not resolve to a commit"),
            ));
        };
        let outcome = self.get_or_load_commit(
            home,
            host,
            config,
            repo_root,
            &ws.ws_root,
            &ws.workspace_rel,
            &commit_oid,
            &tree_oid,
            rebuild,
            stop,
        )?;
        let (file, cached, rebuilt_from_corrupt) = map_loaded(outcome, config, true)?;
        let file = file.ok_or_else(|| file_cap_error(config))?;
        Ok(IndexReport {
            workspace_root: ws_root_str.to_string(),
            base_commit: Some(commit_oid),
            base_tree: Some(tree_oid),
            index_key: Some(file.key.clone()),
            schema: INDEX_SCHEMA,
            parser: PARSER_VERSION.to_string(),
            cached,
            rebuilt_from_corrupt,
            packages: package_count(&file.payload),
            files: file.payload.files.len(),
            overlay_files: 0,
            symbols: graph::count_projected_symbols(&file.payload),
            parse_errors: collect_parse_errors(&file.payload),
            fallback_reasons: Vec::new(),
        })
    }

    fn exec_symbols(
        &self,
        home: &Home,
        host: &Host<'_>,
        start_dir: &Path,
        query: &SymbolQuery,
        stop: &AtomicBool,
    ) -> Result<SymbolsReport> {
        if query.limit == 0 {
            return Err(Error::usage(
                "intel.bad_limit",
                "--limit must be at least 1",
            ));
        }
        let mut clamped = query.clone();
        clamped.limit = clamped.limit.min(crate::MAX_SYMBOLS_LIMIT);
        let config = home.config(host)?;
        let ws = overlay::resolve_workspace_git(home, host, start_dir)?;
        let view = self.load_view(home, host, &config, &ws, false, true, stop)?;
        Ok(graph::project_symbols(
            &view.payload,
            &view.overlay_replaced,
            view.base_commit,
            &clamped,
        ))
    }

    fn exec_context(
        &self,
        home: &Home,
        host: &Host<'_>,
        start_dir: &Path,
        request: &ContextRequest,
        stop: &AtomicBool,
    ) -> Result<ContextReport> {
        let prepared = context::prepare_context_request(request)?;
        let config = home.config(host)?;
        let ws = overlay::resolve_workspace_git(home, host, start_dir)?;
        if request.affected {
            let impact_req = ImpactRequest {
                base_ref: request.base_ref.clone(),
                session_base_commit: request.session_base_commit.clone(),
                files: None,
            };
            let (impact, view) =
                self.exec_impact(home, host, start_dir, &impact_req, true, stop)?;
            return context::finish_context(
                host,
                &config,
                &ws.ws_root,
                &view.payload,
                view.base_commit,
                &view.overlay_replaced,
                &view.worktree_symlinks,
                Some(&impact),
                request,
                &prepared,
            );
        }
        let view = self.load_view(home, host, &config, &ws, false, true, stop)?;
        context::finish_context(
            host,
            &config,
            &ws.ws_root,
            &view.payload,
            view.base_commit,
            &view.overlay_replaced,
            &view.worktree_symlinks,
            None,
            request,
            &prepared,
        )
    }

    fn exec_failure_context(
        &self,
        home: &Home,
        host: &Host<'_>,
        start_dir: &Path,
        request: &FailureContextRequest,
        stop: &AtomicBool,
    ) -> Result<FailureContextReport> {
        if request.seeds.is_empty() {
            return context::build_failure_context(home, host, start_dir, request);
        }
        host.barrier()?;
        let config = home.config(host)?;
        let ws = overlay::resolve_workspace_git(home, host, start_dir)?;
        let view = self.load_view(home, host, &config, &ws, false, true, stop)?;
        context::finish_failure_context(
            host,
            &config,
            &ws.ws_root,
            &view.payload,
            view.base_commit,
            &view.overlay_replaced,
            request,
        )
    }

    fn exec_prune(
        &self,
        home: &Home,
        host: &Host<'_>,
        start_dir: &Path,
        req: &TestFilterPruneRequest,
        stop: &AtomicBool,
    ) -> Result<TestFilterPrunePlan> {
        if req.candidates.is_empty() {
            return Ok(TestFilterPrunePlan::default());
        }
        if req.filters.is_empty() && req.skips.is_empty() {
            return Ok(prune_keep_all(req, false));
        }
        if req.list_only || req.unknown_flag {
            return Ok(prune_keep_all(req, true));
        }
        if !req.include_doctests
            && req
                .candidates
                .iter()
                .all(|cand| !cand.harness && cand.kind != crate::PruneTargetKind::Doctest)
        {
            return Ok(prune_keep_all(req, true));
        }
        let config = home.config(host)?;
        let ws = overlay::resolve_workspace_git(home, host, start_dir)?;
        let view = self.load_view(home, host, &config, &ws, false, false, stop)?;
        if view.file_cap_exceeded {
            return Ok(prune_keep_all(req, true));
        }
        Ok(prune_test_targets_with_payload(&view.payload, req))
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::cognitive_complexity
    )]
    fn exec_impact(
        &self,
        home: &Home,
        host: &Host<'_>,
        start_dir: &Path,
        request: &ImpactRequest,
        fail_on_file_cap: bool,
        stop: &AtomicBool,
    ) -> Result<(ImpactReport, WarmView)> {
        if request.base_ref.is_some() && request.files.is_some() {
            return Err(Error::usage(
                "intel.conflicting_args",
                "--base and --files are mutually exclusive",
            ));
        }
        let config = home.config(host)?;
        let ws = overlay::resolve_workspace_git(home, host, start_dir)?;
        let ws_root_str = ws.ws_root.to_string_lossy().into_owned();
        let git = Git::new(home, host);

        if let Some(raw_files) = &request.files {
            let mut validated = BTreeSet::new();
            for raw in raw_files {
                validated.insert(crate::validate_rel_input(raw)?);
            }
            let view = self.load_view(home, host, &config, &ws, false, fail_on_file_cap, stop)?;
            if view.file_cap_exceeded {
                let report = graph::evaluate_impact(
                    ws_root_str,
                    view.base_commit.clone(),
                    BaseSource::Files,
                    &view.payload,
                    None,
                    &[],
                    &view.worktree_symlinks,
                    true,
                    Some((WideningScope::Workspace, "file_cap_exceeded")),
                    None,
                );
                return Ok((report, view));
            }
            let mut symlinks = (*view.worktree_symlinks).clone();
            let diff_entries: Vec<DiffEntry> = validated
                .into_iter()
                .map(|path| {
                    let abs = overlay::join_ws_path(&ws.ws_root, &path);
                    if overlay::is_worktree_symlink(host, &abs) {
                        symlinks.insert(path.clone());
                    }
                    DiffEntry {
                        path,
                        status: DiffStatus::Modified,
                    }
                })
                .collect();
            let report = graph::evaluate_impact(
                ws_root_str,
                view.base_commit.clone(),
                BaseSource::Files,
                &view.payload,
                None,
                &diff_entries,
                &symlinks,
                true,
                None,
                None,
            );
            return Ok((report, view));
        }

        let (base_source, resolved_base, initial_widening) =
            resolve_impact_base(&git, &ws, request)?;
        let view = self.load_view(home, host, &config, &ws, false, fail_on_file_cap, stop)?;
        if view.file_cap_exceeded {
            let report = graph::evaluate_impact(
                ws_root_str,
                resolved_base.as_ref().map(|(commit, _)| commit.clone()),
                base_source,
                &view.payload,
                None,
                &[],
                &view.worktree_symlinks,
                false,
                Some((WideningScope::Workspace, "file_cap_exceeded")),
                None,
            );
            return Ok((report, view));
        }
        let Some((base_commit, base_tree)) = resolved_base else {
            let report = graph::evaluate_impact(
                ws_root_str,
                None,
                base_source,
                &view.payload,
                None,
                &[],
                &view.worktree_symlinks,
                false,
                initial_widening,
                None,
            );
            return Ok((report, view));
        };
        let repo_root = ws
            .repo_root
            .as_ref()
            .expect("resolved impact base implies repo_root");
        let base_outcome = self.get_or_load_commit(
            home,
            host,
            &config,
            repo_root,
            &ws.ws_root,
            &ws.workspace_rel,
            &base_commit,
            &base_tree,
            false,
            stop,
        )?;
        let (base_file, _, _) = map_loaded(base_outcome, &config, fail_on_file_cap)?;
        let Some(base_file) = base_file else {
            let report = graph::evaluate_impact(
                ws_root_str,
                Some(base_commit),
                base_source,
                &view.payload,
                None,
                &[],
                &view.worktree_symlinks,
                false,
                Some((WideningScope::Workspace, "file_cap_exceeded")),
                None,
            );
            return Ok((report, view));
        };
        let raw_diff = git
            .worktree_diff_status(repo_root, &base_commit)
            .map_err(|err| Error::operational("intel.git_failed", err.message))?;
        let mut symlinks = (*view.worktree_symlinks).clone();
        let diff_entries = overlay::relativize_diff_entries(
            host,
            repo_root,
            &ws.ws_root,
            &ws.workspace_rel,
            &view.payload.external_deps,
            &base_file.payload.external_deps,
            &raw_diff,
            &mut symlinks,
        );
        let cargo_lock = crate::lock_delta::cargo_lock_from_diff(
            &git,
            host,
            repo_root,
            &ws.ws_root,
            &ws.workspace_rel,
            &base_commit,
            &diff_entries,
            &symlinks,
            &view.payload,
        );
        let report = graph::evaluate_impact(
            ws_root_str,
            Some(base_commit),
            base_source,
            &view.payload,
            Some(&base_file.payload),
            &diff_entries,
            &symlinks,
            false,
            initial_widening,
            cargo_lock.as_ref(),
        );
        Ok((report, view))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn load_view(
        &self,
        home: &Home,
        host: &Host<'_>,
        config: &Config,
        ws: &WorkspaceGit,
        rebuild: bool,
        fail_on_file_cap: bool,
        stop: &AtomicBool,
    ) -> Result<WarmView> {
        let (Some(repo_root), Some((head_commit, head_tree))) =
            (ws.repo_root.as_ref(), ws.head.as_ref())
        else {
            let eff = overlay::load_effective_workspace(
                home,
                host,
                config,
                ws,
                rebuild,
                fail_on_file_cap,
            )?;
            return Ok(view_from_effective(eff));
        };
        let outcome = self.get_or_load_commit(
            home,
            host,
            config,
            repo_root,
            &ws.ws_root,
            &ws.workspace_rel,
            head_commit,
            head_tree,
            rebuild,
            stop,
        )?;
        let (file, cached, rebuilt_from_corrupt) = map_loaded(outcome, config, fail_on_file_cap)?;
        let Some(file) = file else {
            let empty = build_payload_from_fs(host, &ws.ws_root, BTreeMap::new())?;
            return Ok(WarmView {
                payload: Arc::new(empty),
                base_commit: Some(head_commit.clone()),
                base_tree: Some(head_tree.clone()),
                index_key: Some(store::base_index_key(head_tree, &ws.workspace_rel)),
                cached: false,
                rebuilt_from_corrupt: false,
                overlay_replaced: Arc::new(BTreeSet::new()),
                worktree_symlinks: Arc::new(BTreeSet::new()),
                file_cap_exceeded: true,
            });
        };

        let git = Git::new(home, host);
        let head_diff = git
            .worktree_diff_status(repo_root, head_commit)
            .map_err(|err| Error::operational("intel.git_failed", err.message))?;
        let query_wall_ns = i128::from(host.clock.wall_ms()).saturating_mul(1_000_000);
        let (watched_stamps, any_racy) =
            collect_watched_stamps(host, repo_root, &head_diff, query_wall_ns)?;
        let manifest_link = manifest_symlink_guard(host, &ws.ws_root, &file.payload)?;
        let outside = deps_escape_repo(repo_root, &ws.ws_root, &file.payload);

        if !rebuild
            && let Some(hit) = self.snapshot_hit(
                &ws.ws_root,
                head_commit,
                head_tree,
                &file.key,
                &ws.workspace_rel,
                config,
                fail_on_file_cap,
                &head_diff,
                &watched_stamps,
                any_racy,
            )
        {
            return Ok(WarmView {
                payload: hit.payload,
                base_commit: Some(head_commit.clone()),
                base_tree: Some(head_tree.clone()),
                index_key: Some(file.key.clone()),
                cached,
                rebuilt_from_corrupt,
                overlay_replaced: hit.overlay_replaced,
                worktree_symlinks: hit.worktree_symlinks,
                file_cap_exceeded: hit.file_cap_exceeded,
            });
        }

        self.rebuild_snapshot(
            host,
            config,
            ws,
            repo_root,
            head_commit,
            head_tree,
            &file,
            cached,
            rebuilt_from_corrupt,
            &head_diff,
            watched_stamps,
            any_racy,
            manifest_link,
            outside,
            fail_on_file_cap,
            query_wall_ns,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn snapshot_hit(
        &self,
        canon_ws: &Path,
        head_commit: &str,
        head_tree: &str,
        index_key: &str,
        workspace_rel: &str,
        config: &Config,
        fail_on_file_cap: bool,
        head_diff: &[DiffEntry],
        watched_stamps: &BTreeMap<PathBuf, Option<FileStatStamp>>,
        any_racy: bool,
    ) -> Option<CachedEffectiveSnapshot> {
        if any_racy {
            return None;
        }
        let mut st = lock_mutex(&self.state);
        let cloned = {
            let repo = st.repos.get_mut(canon_ws)?;
            if repo.canon_ws_root.as_path() != canon_ws {
                return None;
            }
            let snap = repo.effective.as_ref()?;
            let hit = snap.head_commit == head_commit
                && snap.head_tree == head_tree
                && snap.index_key == index_key
                && snap.workspace_rel == workspace_rel
                && snap.intel_max_files == config.intel_max_files
                && snap.intel_max_file_bytes == config.intel_max_file_bytes
                && !(fail_on_file_cap && snap.file_cap_exceeded)
                && snap.head_diff == head_diff
                && snap.watched_stamps == *watched_stamps;
            if !hit {
                return None;
            }
            CachedEffectiveSnapshot {
                head_commit: snap.head_commit.clone(),
                head_tree: snap.head_tree.clone(),
                index_key: snap.index_key.clone(),
                workspace_rel: snap.workspace_rel.clone(),
                intel_max_files: snap.intel_max_files,
                intel_max_file_bytes: snap.intel_max_file_bytes,
                head_diff: snap.head_diff.clone(),
                watched_stamps: snap.watched_stamps.clone(),
                payload: Arc::clone(&snap.payload),
                overlay_replaced: Arc::clone(&snap.overlay_replaced),
                worktree_symlinks: Arc::clone(&snap.worktree_symlinks),
                file_cap_exceeded: snap.file_cap_exceeded,
                approx_bytes: snap.approx_bytes,
            }
        };
        let tick = bump_clock(&mut st);
        if let Some(repo) = st.repos.get_mut(canon_ws) {
            repo.last_tick = tick;
            repo.last_seen_head = Some((head_commit.to_string(), head_tree.to_string()));
        }
        st.stats.snapshot_hits = st.stats.snapshot_hits.saturating_add(1);
        Some(cloned)
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::cognitive_complexity
    )]
    fn rebuild_snapshot(
        &self,
        host: &Host<'_>,
        config: &Config,
        ws: &WorkspaceGit,
        repo_root: &Path,
        head_commit: &str,
        head_tree: &str,
        base: &BaseIndexFile,
        cached: bool,
        rebuilt_from_corrupt: bool,
        head_diff: &[DiffEntry],
        watched_stamps: BTreeMap<PathBuf, Option<FileStatStamp>>,
        any_racy: bool,
        mut manifest_link: bool,
        mut outside: bool,
        fail_on_file_cap: bool,
        query_wall_ns: i128,
    ) -> Result<WarmView> {
        let reusable = self.reusable_dirty(&ws.ws_root);
        let mut files = base.payload.files.clone();
        let mut overlay_replaced = BTreeSet::new();
        let mut worktree_symlinks = BTreeSet::new();
        let mut need_manifest_reload = manifest_link || outside;
        let mut need_module_rewalk = false;
        let mut dirty_upsert: Vec<(String, FileStatStamp, Arc<FileIndex>)> = Vec::new();
        let mut dirty_remove: Vec<String> = Vec::new();

        for entry in head_diff {
            let clean_repo = entry.path.replace('\\', "/");
            if overlay::is_in_node_modules(&clean_repo) || overlay::is_in_vendor(&clean_repo) {
                continue;
            }
            if clean_repo == "Cargo.toml" || clean_repo.ends_with("/Cargo.toml") {
                need_manifest_reload = true;
                continue;
            }
            let Some(ws_rel) = overlay::repo_path_to_workspace_rel(&entry.path, &ws.workspace_rel)
            else {
                continue;
            };
            if overlay::is_js_or_workspace_manifest_path(&ws_rel)
                || overlay::is_py_config_path(&ws_rel)
                || is_go_config_path(&ws_rel)
            {
                need_manifest_reload = true;
                continue;
            }
            let abs = overlay::join_ws_path(&ws.ws_root, &ws_rel);
            if entry.status != DiffStatus::Deleted && overlay::is_worktree_symlink(host, &abs) {
                worktree_symlinks.insert(ws_rel.clone());
                if rel_is_manifest_config(&ws_rel) {
                    manifest_link = true;
                    need_manifest_reload = true;
                }
            }
            if !ws_rel.ends_with(".rs")
                && !is_js_ts_path(&ws_rel)
                && !is_py_path(&ws_rel)
                && !crate::is_go_path(&ws_rel)
            {
                continue;
            }
            if is_py_path(&ws_rel) || crate::is_go_path(&ws_rel) {
                need_manifest_reload = true;
            }
            match entry.status {
                DiffStatus::Deleted => {
                    files.remove(&ws_rel);
                    dirty_remove.push(ws_rel);
                    need_manifest_reload = true;
                }
                DiffStatus::Added | DiffStatus::Untracked | DiffStatus::TypeChanged => {
                    let (parsed, stamp, racy) =
                        self.parse_dirty(host, config, &abs, &ws_rel, &reusable, query_wall_ns)?;
                    files.insert(ws_rel.clone(), (*parsed).clone());
                    overlay_replaced.insert(ws_rel.clone());
                    remember_dirty(
                        &mut dirty_upsert,
                        &mut dirty_remove,
                        ws_rel,
                        stamp,
                        racy,
                        parsed,
                    );
                    need_manifest_reload = true;
                }
                DiffStatus::Modified => {
                    let (parsed, stamp, racy) =
                        self.parse_dirty(host, config, &abs, &ws_rel, &reusable, query_wall_ns)?;
                    files.insert(ws_rel.clone(), (*parsed).clone());
                    overlay_replaced.insert(ws_rel.clone());
                    remember_dirty(
                        &mut dirty_upsert,
                        &mut dirty_remove,
                        ws_rel,
                        stamp,
                        racy,
                        parsed,
                    );
                    need_module_rewalk = true;
                }
            }
        }

        if worktree_symlinks
            .iter()
            .any(|path| rel_is_manifest_config(path))
        {
            manifest_link = true;
            need_manifest_reload = true;
        }

        let file_cap_exceeded = files.len() > config.intel_max_files as usize;
        if file_cap_exceeded && fail_on_file_cap {
            return Err(Error::operational(
                "intel.workspace_too_large",
                format!(
                    "workspace has {} source files, exceeding intel.max_files ({})",
                    files.len(),
                    config.intel_max_files
                ),
            ));
        }

        let payload = if file_cap_exceeded {
            build_payload_from_fs(host, &ws.ws_root, BTreeMap::new())?
        } else if need_manifest_reload {
            build_payload_from_fs(host, &ws.ws_root, files)?
        } else {
            let mut payload = base.payload.clone();
            payload.files = files;
            if need_module_rewalk {
                graph::refresh_target_ownership(&mut payload.packages, &payload.files);
                graph::refresh_js_project_status(&mut payload);
            }
            payload
        };
        if deps_escape_repo(repo_root, &ws.ws_root, &payload) {
            outside = true;
        }
        let snapshot_cacheable = !outside && !manifest_link && !any_racy;

        let payload = Arc::new(payload);
        let overlay_replaced = Arc::new(overlay_replaced);
        let worktree_symlinks = Arc::new(worktree_symlinks);
        self.store_repo_state(
            &ws.ws_root,
            head_commit,
            head_tree,
            &base.key,
            &ws.workspace_rel,
            config,
            head_diff,
            watched_stamps,
            Arc::clone(&payload),
            Arc::clone(&overlay_replaced),
            Arc::clone(&worktree_symlinks),
            file_cap_exceeded,
            snapshot_cacheable,
            dirty_upsert,
            dirty_remove,
        );
        Ok(WarmView {
            payload,
            base_commit: Some(head_commit.to_string()),
            base_tree: Some(head_tree.to_string()),
            index_key: Some(base.key.clone()),
            cached,
            rebuilt_from_corrupt,
            overlay_replaced,
            worktree_symlinks,
            file_cap_exceeded,
        })
    }

    fn reusable_dirty(
        &self,
        canon_ws: &Path,
    ) -> BTreeMap<String, (FileStatStamp, u64, Arc<FileIndex>)> {
        let st = lock_mutex(&self.state);
        let Some(repo) = st.repos.get(canon_ws) else {
            return BTreeMap::new();
        };
        repo.dirty_files
            .iter()
            .map(|(rel, entry)| {
                (
                    rel.clone(),
                    (entry.stamp, entry.max_file_bytes, Arc::clone(&entry.parsed)),
                )
            })
            .collect()
    }

    fn parse_dirty(
        &self,
        host: &Host<'_>,
        config: &Config,
        abs: &Path,
        ws_rel: &str,
        reusable: &BTreeMap<String, (FileStatStamp, u64, Arc<FileIndex>)>,
        query_wall_ns: i128,
    ) -> Result<(Arc<FileIndex>, Option<FileStatStamp>, bool)> {
        let stamp = stat_stamp(host, abs)?;
        let racy = stamp
            .as_ref()
            .is_some_and(|item| is_racy(item, query_wall_ns));
        if !racy
            && let Some(current) = stamp
            && let Some((cached_stamp, max_bytes, parsed)) = reusable.get(ws_rel)
            && current == *cached_stamp
            && *max_bytes == config.intel_max_file_bytes
        {
            return Ok((Arc::clone(parsed), Some(current), false));
        }
        self.note_parse();
        let parsed = Arc::new(overlay::read_and_parse_worktree_source(
            host, abs, ws_rel, config,
        ));
        Ok((parsed, stamp, racy))
    }

    #[allow(clippy::too_many_arguments)]
    fn store_repo_state(
        &self,
        canon_ws: &Path,
        head_commit: &str,
        head_tree: &str,
        index_key: &str,
        workspace_rel: &str,
        config: &Config,
        head_diff: &[DiffEntry],
        watched_stamps: BTreeMap<PathBuf, Option<FileStatStamp>>,
        payload: Arc<BaseIndexPayload>,
        overlay_replaced: Arc<BTreeSet<String>>,
        worktree_symlinks: Arc<BTreeSet<String>>,
        file_cap_exceeded: bool,
        snapshot_cacheable: bool,
        dirty_upsert: Vec<(String, FileStatStamp, Arc<FileIndex>)>,
        dirty_remove: Vec<String>,
    ) {
        let mut st = lock_mutex(&self.state);
        let tick = bump_clock(&mut st);
        let repo = st
            .repos
            .entry(canon_ws.to_path_buf())
            .or_insert_with(|| RepoWarmState::new(canon_ws.to_path_buf()));
        repo.last_tick = tick;
        repo.last_seen_head = Some((head_commit.to_string(), head_tree.to_string()));
        for rel in &dirty_remove {
            repo.dirty_files.remove(rel);
        }
        for (rel, stamp, parsed) in dirty_upsert {
            let approx = approx_file_index(&parsed);
            if approx > MAX_DIRTY_BYTES_PER_REPO {
                repo.dirty_files.remove(&rel);
                continue;
            }
            repo.dirty_files.insert(
                rel,
                CachedDirtyFile {
                    stamp,
                    max_file_bytes: config.intel_max_file_bytes,
                    parsed,
                    approx_bytes: approx,
                    last_tick: tick,
                },
            );
        }
        trim_dirty(repo);
        let snap_bytes =
            approx_payload_bytes(&payload).saturating_add(head_diff.len().saturating_mul(64));
        if snapshot_cacheable && snap_bytes <= MAX_SINGLE_WARM_ENTRY_BYTES {
            repo.effective = Some(CachedEffectiveSnapshot {
                head_commit: head_commit.to_string(),
                head_tree: head_tree.to_string(),
                index_key: index_key.to_string(),
                workspace_rel: workspace_rel.to_string(),
                intel_max_files: config.intel_max_files,
                intel_max_file_bytes: config.intel_max_file_bytes,
                head_diff: head_diff.to_vec(),
                watched_stamps,
                payload,
                overlay_replaced,
                worktree_symlinks,
                file_cap_exceeded,
                approx_bytes: snap_bytes,
            });
        } else {
            repo.effective = None;
        }
        st.stats.snapshot_rebuilds = st.stats.snapshot_rebuilds.saturating_add(1);
        recompute_total(&mut st);
        evict(&mut st, Some(canon_ws));
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::cognitive_complexity
    )]
    fn get_or_load_commit(
        &self,
        home: &Home,
        host: &Host<'_>,
        config: &Config,
        repo_root: &Path,
        canon_ws: &Path,
        workspace_rel: &str,
        commit_oid: &str,
        tree_oid: &str,
        rebuild: bool,
        stop: &AtomicBool,
    ) -> Result<CommitBuildOutcome> {
        let index_key = store::base_index_key(tree_oid, workspace_rel);
        let key = CommitCacheKey {
            canon_ws_root: canon_ws.to_path_buf(),
            index_key: index_key.clone(),
        };
        let commit_path = home.path("intel/commits").join(format!("{index_key}.json"));
        if rebuild {
            let start_epoch = {
                let mut st = lock_mutex(&self.state);
                let epoch = st.key_epochs.entry(key.clone()).or_insert(0);
                *epoch = epoch.saturating_add(1);
                let start = *epoch;
                st.commits.remove(&key);
                recompute_total(&mut st);
                start
            };
            let outcome = self.load_commit(
                home,
                host,
                config,
                repo_root,
                canon_ws,
                workspace_rel,
                commit_oid,
                tree_oid,
                true,
            )?;
            self.remember_commit(config, host, &key, &commit_path, &outcome, start_epoch)?;
            return Ok(outcome);
        }

        if cache_enabled(config) {
            let current = stat_stamp(host, &commit_path)?;
            let hit = {
                let mut st = lock_mutex(&self.state);
                let fresh = st.commits.get(&key).and_then(|entry| {
                    if current.is_some()
                        && Some(entry.disk_stat) == current
                        && commit_schema_ok(&entry.file)
                    {
                        Some(Arc::clone(&entry.file))
                    } else {
                        None
                    }
                });
                if let Some(file) = fresh {
                    let tick = bump_clock(&mut st);
                    if let Some(entry) = st.commits.get_mut(&key) {
                        entry.last_tick = tick;
                    }
                    st.stats.commit_hits = st.stats.commit_hits.saturating_add(1);
                    Some(file)
                } else if st.commits.contains_key(&key) {
                    st.commits.remove(&key);
                    recompute_total(&mut st);
                    None
                } else {
                    None
                }
            };
            if let Some(file) = hit {
                return Ok(CommitBuildOutcome::Loaded {
                    file,
                    cached: true,
                    rebuilt_from_corrupt: false,
                });
            }
        }

        let start_epoch = {
            let st = lock_mutex(&self.state);
            st.key_epochs.get(&key).copied().unwrap_or(0)
        };
        let (flight, leader) = {
            let mut flights = lock_mutex(&self.flights);
            if let Some(existing) = flights.get(&key) {
                (Arc::clone(existing), false)
            } else {
                let flight = Arc::new(CommitFlight {
                    state: Mutex::new(FlightStatus::InProgress),
                    cv: Condvar::new(),
                });
                flights.insert(key.clone(), Arc::clone(&flight));
                (flight, true)
            }
        };
        if !leader {
            {
                let mut st = lock_mutex(&self.state);
                st.stats.singleflight_waits = st.stats.singleflight_waits.saturating_add(1);
            }
            let waited = self.wait_flight(&flight, stop)?;
            return Ok(map_follower(waited));
        }

        let mut guard = FlightLeaderGuard {
            engine: self,
            key: key.clone(),
            flight: Arc::clone(&flight),
            finished: false,
        };
        let outcome = self.load_commit(
            home,
            host,
            config,
            repo_root,
            canon_ws,
            workspace_rel,
            commit_oid,
            tree_oid,
            false,
        );
        let outcome = match outcome {
            Ok(outcome) => {
                match self.remember_commit(config, host, &key, &commit_path, &outcome, start_epoch)
                {
                    Ok(()) => Ok(outcome),
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(err),
        };
        guard.publish(outcome.clone());
        outcome
    }

    #[allow(clippy::too_many_arguments)]
    fn load_commit(
        &self,
        home: &Home,
        host: &Host<'_>,
        config: &Config,
        repo_root: &Path,
        canon_ws: &Path,
        workspace_rel: &str,
        commit_oid: &str,
        tree_oid: &str,
        rebuild: bool,
    ) -> Result<CommitBuildOutcome> {
        self.test_gate()?;
        match overlay::load_commit_index(
            home,
            host,
            config,
            repo_root,
            canon_ws,
            workspace_rel,
            commit_oid,
            tree_oid,
            rebuild,
            false,
        )? {
            Some(loaded) => Ok(CommitBuildOutcome::Loaded {
                file: Arc::new(loaded.file),
                cached: loaded.cached,
                rebuilt_from_corrupt: loaded.rebuilt_from_corrupt,
            }),
            None => Ok(CommitBuildOutcome::FileCapExceeded),
        }
    }

    fn remember_commit(
        &self,
        config: &Config,
        host: &Host<'_>,
        key: &CommitCacheKey,
        commit_path: &Path,
        outcome: &CommitBuildOutcome,
        start_epoch: u64,
    ) -> Result<()> {
        let CommitBuildOutcome::Loaded { file, .. } = outcome else {
            return Ok(());
        };
        {
            let mut st = lock_mutex(&self.state);
            st.stats.commit_misses = st.stats.commit_misses.saturating_add(1);
        }
        if !cache_enabled(config) {
            return Ok(());
        }
        let Some(disk) = stat_stamp(host, commit_path)? else {
            return Ok(());
        };
        let approx = approx_commit(file);
        if approx > MAX_SINGLE_WARM_ENTRY_BYTES {
            return Ok(());
        }
        let mut st = lock_mutex(&self.state);
        if st.key_epochs.get(key).copied().unwrap_or(0) != start_epoch {
            return Ok(());
        }
        let tick = bump_clock(&mut st);
        st.commits.insert(
            key.clone(),
            CachedCommitEntry {
                file: Arc::clone(file),
                disk_stat: disk,
                approx_bytes: approx,
                last_tick: tick,
            },
        );
        recompute_total(&mut st);
        evict(&mut st, None);
        Ok(())
    }

    fn wait_flight(&self, flight: &CommitFlight, stop: &AtomicBool) -> Result<CommitBuildOutcome> {
        let deadline = Instant::now() + INTEL_FLIGHT_WAIT_CAP;
        loop {
            let status = lock_mutex(&flight.state);
            if let FlightStatus::Ready(result) = &*status {
                return result.clone();
            }
            if stop.load(Ordering::SeqCst)
                || self.shutdown.load(Ordering::SeqCst)
                || termination_requested()
            {
                return Err(shutting_down_error());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(Error::operational(
                    "intel.git_failed",
                    "commit flight wait exceeded 120s",
                ));
            }
            let slice = FLIGHT_WAIT_SLICE.min(deadline.saturating_duration_since(now));
            let (guard, _) = match flight.cv.wait_timeout(status, slice) {
                Ok(pair) => pair,
                Err(poison) => poison.into_inner(),
            };
            drop(guard);
        }
    }

    #[cfg(test)]
    fn test_gate(&self) -> Result<()> {
        self.load_entered.fetch_add(1, Ordering::SeqCst);
        while !self.release_load.load(Ordering::SeqCst) {
            if self.shutdown.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        if self.shutdown.load(Ordering::SeqCst) {
            return Err(shutting_down_error());
        }
        if self.panic_leader.swap(false, Ordering::SeqCst) {
            panic!("injected flight leader panic");
        }
        if self
            .fail_loads
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |value| {
                value.checked_sub(1)
            })
            .is_ok()
        {
            return Err(Error::operational(
                "intel.index_write",
                "injected commit load failure",
            ));
        }
        Ok(())
    }

    #[cfg(not(test))]
    fn test_gate(&self) -> Result<()> {
        Ok(())
    }

    #[cfg(test)]
    fn note_parse(&self) {
        self.parse_calls.fetch_add(1, Ordering::SeqCst);
    }

    #[cfg(not(test))]
    fn note_parse(&self) {}
}

struct BgClear(Arc<WarmIntelEngine>);

impl Drop for BgClear {
    fn drop(&mut self) {
        self.0.bg_running.store(false, Ordering::SeqCst);
    }
}

struct FlightLeaderGuard<'a> {
    engine: &'a WarmIntelEngine,
    key: CommitCacheKey,
    flight: Arc<CommitFlight>,
    finished: bool,
}

impl FlightLeaderGuard<'_> {
    fn publish(&mut self, result: Result<CommitBuildOutcome>) {
        if self.finished {
            return;
        }
        {
            let mut status = lock_mutex(&self.flight.state);
            *status = FlightStatus::Ready(result);
        }
        {
            let mut flights = lock_mutex(&self.engine.flights);
            if flights
                .get(&self.key)
                .is_some_and(|existing| Arc::ptr_eq(existing, &self.flight))
            {
                flights.remove(&self.key);
            }
        }
        self.flight.cv.notify_all();
        self.finished = true;
    }
}

impl Drop for FlightLeaderGuard<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.publish(Err(Error::operational(
            "intel.index_write",
            "commit flight aborted",
        )));
    }
}

fn lock_mutex<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn cache_enabled(config: &Config) -> bool {
    config.intel_budget_bytes > 0 && config.intel_max_commits > 0
}

fn shutting_down_error() -> Error {
    Error::operational("daemon.shutting_down", "daemon is shutting down")
}

fn file_cap_error(config: &Config) -> Error {
    Error::operational(
        "intel.workspace_too_large",
        format!(
            "workspace source files exceed intel.max_files ({})",
            config.intel_max_files
        ),
    )
}

fn bump_clock(st: &mut WarmCacheState) -> u64 {
    st.lru_clock = st.lru_clock.saturating_add(1);
    st.lru_clock
}

fn commit_schema_ok(file: &BaseIndexFile) -> bool {
    const PY_EPOCH_PRESENT: bool = PY_INDEX_SCHEMA >= 4;
    file.schema == INDEX_SCHEMA
        && file.schema == GO_INDEX_SCHEMA
        && file.parser == PARSER_VERSION
        && PY_EPOCH_PRESENT
}

fn map_follower(outcome: CommitBuildOutcome) -> CommitBuildOutcome {
    match outcome {
        CommitBuildOutcome::Loaded { file, .. } => CommitBuildOutcome::Loaded {
            file,
            cached: true,
            rebuilt_from_corrupt: false,
        },
        other => other,
    }
}

fn map_loaded(
    outcome: CommitBuildOutcome,
    config: &Config,
    fail_on_file_cap: bool,
) -> Result<(Option<Arc<BaseIndexFile>>, bool, bool)> {
    match outcome {
        CommitBuildOutcome::Loaded {
            file,
            cached,
            rebuilt_from_corrupt,
        } => Ok((Some(file), cached, rebuilt_from_corrupt)),
        CommitBuildOutcome::FileCapExceeded if fail_on_file_cap => Err(file_cap_error(config)),
        CommitBuildOutcome::FileCapExceeded => Ok((None, false, false)),
    }
}

fn execute_uncached(
    home: &Home,
    host: &Host<'_>,
    req: &IntelRpcRequest,
) -> Result<IntelRpcResponse> {
    match req {
        IntelRpcRequest::Index {
            start_dir,
            rev,
            rebuild,
        } => Ok(IntelRpcResponse::Index(crate::index_workspace(
            home,
            host,
            start_dir,
            rev.as_deref(),
            *rebuild,
        )?)),
        IntelRpcRequest::Symbols { start_dir, query } => Ok(IntelRpcResponse::Symbols(
            crate::query_symbols(home, host, start_dir, query)?,
        )),
        IntelRpcRequest::Impact { start_dir, request } => Ok(IntelRpcResponse::Impact(
            crate::compute_impact(home, host, start_dir, request)?,
        )),
        IntelRpcRequest::Context { start_dir, request } => Ok(IntelRpcResponse::Context(
            crate::build_context(home, host, start_dir, request)?,
        )),
        IntelRpcRequest::PruneTestTargets { start_dir, request } => {
            Ok(IntelRpcResponse::PruneTestTargets(
                crate::prune_test_targets_for_filter(home, host, start_dir, request)?,
            ))
        }
        IntelRpcRequest::FailureContext { start_dir, request } => {
            Ok(IntelRpcResponse::FailureContext(
                crate::build_failure_context(home, host, start_dir, request)?,
            ))
        }
    }
}

fn view_from_effective(eff: EffectiveWorkspace) -> WarmView {
    WarmView {
        payload: Arc::new(eff.payload),
        base_commit: eff.base_commit,
        base_tree: eff.base_tree,
        index_key: eff.index_key,
        cached: eff.cached,
        rebuilt_from_corrupt: eff.rebuilt_from_corrupt,
        overlay_replaced: Arc::new(eff.overlay_replaced),
        worktree_symlinks: Arc::new(eff.worktree_symlinks),
        file_cap_exceeded: eff.file_cap_exceeded,
    }
}

fn index_report(ws_root: &str, view: &WarmView) -> IndexReport {
    let fallback_reasons = if view.base_commit.is_none() {
        vec!["no_git_head".to_string()]
    } else {
        Vec::new()
    };
    IndexReport {
        workspace_root: ws_root.to_string(),
        base_commit: view.base_commit.clone(),
        base_tree: view.base_tree.clone(),
        index_key: view.index_key.clone(),
        schema: INDEX_SCHEMA,
        parser: PARSER_VERSION.to_string(),
        cached: view.cached,
        rebuilt_from_corrupt: view.rebuilt_from_corrupt,
        packages: package_count(&view.payload),
        files: view.payload.files.len(),
        overlay_files: view.overlay_replaced.len(),
        symbols: graph::count_projected_symbols(&view.payload),
        parse_errors: collect_parse_errors(&view.payload),
        fallback_reasons,
    }
}

fn package_count(payload: &BaseIndexPayload) -> usize {
    payload.packages.len()
        + payload.js_packages.len()
        + payload.py_packages.len()
        + payload.go_packages.len()
}

fn collect_parse_errors(payload: &BaseIndexPayload) -> Vec<ParseErrorEntry> {
    let mut out = Vec::new();
    for (file, idx) in &payload.files {
        if idx.parse_status != ParseStatus::Ok {
            out.push(ParseErrorEntry {
                file: file.clone(),
                status: idx.parse_status,
            });
        }
    }
    out
}

#[allow(clippy::type_complexity)]
fn resolve_impact_base(
    git: &Git<'_>,
    ws: &WorkspaceGit,
    request: &ImpactRequest,
) -> Result<(
    BaseSource,
    Option<(String, String)>,
    Option<(WideningScope, &'static str)>,
)> {
    if let Some(spec) = &request.base_ref {
        let Some(repo_root) = &ws.repo_root else {
            return Err(Error::usage(
                "intel.bad_base_ref",
                format!("cannot resolve --base {spec:?} outside a git repository"),
            ));
        };
        let parsed = git
            .rev_parse_commit(repo_root, spec)
            .map_err(|_| Error::usage("intel.bad_base_ref", format!("invalid git ref {spec:?}")))?;
        let Some(pair) = parsed else {
            return Err(Error::usage(
                "intel.bad_base_ref",
                format!("--base {spec:?} does not resolve to a commit"),
            ));
        };
        return Ok((BaseSource::Flag, Some(pair), None));
    }
    if let Some(session_commit) = &request.session_base_commit {
        return match &ws.repo_root {
            Some(repo_root) => match git.rev_parse_commit(repo_root, session_commit)? {
                Some(pair) => Ok((BaseSource::Session, Some(pair), None)),
                None => Ok((
                    BaseSource::Session,
                    None,
                    Some((WideningScope::Workspace, "base_commit_unavailable")),
                )),
            },
            None => Ok((
                BaseSource::None,
                None,
                Some((WideningScope::Workspace, "no_git_head")),
            )),
        };
    }
    if let Some(head_pair) = &ws.head {
        return Ok((BaseSource::Head, Some(head_pair.clone()), None));
    }
    Ok((
        BaseSource::None,
        None,
        Some((WideningScope::Workspace, "no_git_head")),
    ))
}

fn collect_watched_stamps(
    host: &Host<'_>,
    repo_root: &Path,
    head_diff: &[DiffEntry],
    query_wall_ns: i128,
) -> Result<(BTreeMap<PathBuf, Option<FileStatStamp>>, bool)> {
    let mut watched = BTreeMap::new();
    let mut any_racy = false;
    for entry in head_diff {
        let clean = entry.path.replace('\\', "/");
        if overlay::is_in_node_modules(&clean) || overlay::is_in_vendor(&clean) {
            continue;
        }
        if entry.status == DiffStatus::Deleted {
            continue;
        }
        let abs = normalize_fs_path(&join_repo_path(repo_root, &clean));
        let stamp = stat_stamp(host, &abs)?;
        if stamp
            .as_ref()
            .is_some_and(|item| is_racy(item, query_wall_ns))
        {
            any_racy = true;
        }
        watched.insert(abs, stamp);
    }
    Ok((watched, any_racy))
}

fn join_repo_path(repo_root: &Path, repo_rel: &str) -> PathBuf {
    let mut out = repo_root.to_path_buf();
    for seg in repo_rel
        .split(['/', '\\'])
        .filter(|seg| !seg.is_empty() && *seg != ".")
    {
        out.push(seg);
    }
    out
}

fn manifest_symlink_guard(
    host: &Host<'_>,
    ws_root: &Path,
    payload: &BaseIndexPayload,
) -> Result<bool> {
    for rel in manifest_rels(payload) {
        let abs = overlay::join_ws_path(ws_root, &rel);
        if let Some(stamp) = stat_stamp(host, &abs)?
            && stamp.is_symlink
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn manifest_rels(payload: &BaseIndexPayload) -> Vec<String> {
    let mut out = vec![
        "Cargo.toml".to_string(),
        "xqua.toml".to_string(),
        ".cargo/config".to_string(),
        ".cargo/config.toml".to_string(),
        "package.json".to_string(),
        "pyproject.toml".to_string(),
        "go.mod".to_string(),
        "go.work".to_string(),
        "tsconfig.json".to_string(),
    ];
    for pkg in &payload.packages {
        out.push(pkg.manifest_path.clone());
    }
    for pkg in &payload.js_packages {
        out.push(pkg.manifest_path.clone());
    }
    for pkg in &payload.py_packages {
        out.push(pkg.manifest_path.clone());
    }
    for module in &payload.go_modules {
        out.push(module.manifest_path.clone());
    }
    for project in &payload.ts_projects {
        out.push(project.path.clone());
    }
    out.sort();
    out.dedup();
    out
}

fn rel_is_manifest_config(path: &str) -> bool {
    let clean = path.replace('\\', "/");
    let base = clean.rsplit('/').next().unwrap_or(clean.as_str());
    if matches!(
        base,
        "Cargo.toml"
            | "package.json"
            | "pyproject.toml"
            | "go.mod"
            | "go.work"
            | "xqua.toml"
            | "tsconfig.json"
    ) {
        return true;
    }
    if base.starts_with("tsconfig.") && base.ends_with(".json") {
        return true;
    }
    clean == ".cargo/config"
        || clean.ends_with("/.cargo/config")
        || clean == ".cargo/config.toml"
        || clean.ends_with("/.cargo/config.toml")
}

fn deps_escape_repo(repo_root: &Path, ws_root: &Path, payload: &BaseIndexPayload) -> bool {
    let mut dirs: Vec<&str> = Vec::new();
    for pkg in &payload.packages {
        dirs.extend(pkg.normal_dep_dirs.iter().map(String::as_str));
        dirs.extend(pkg.dev_dep_dirs.iter().map(String::as_str));
        dirs.extend(pkg.build_dep_dirs.iter().map(String::as_str));
    }
    for ext in &payload.external_deps {
        dirs.push(ext.dir.as_str());
        dirs.extend(ext.normal_dep_dirs.iter().map(String::as_str));
        dirs.extend(ext.dev_dep_dirs.iter().map(String::as_str));
        dirs.extend(ext.build_dep_dirs.iter().map(String::as_str));
    }
    dirs.into_iter()
        .any(|dir| !dir.is_empty() && !path_is_inside(repo_root, &resolve_dep_dir(ws_root, dir)))
}

fn resolve_dep_dir(ws_root: &Path, dir: &str) -> PathBuf {
    let clean = dir.replace('\\', "/");
    let as_path = Path::new(&clean);
    if as_path.is_absolute() {
        return normalize_fs_path(as_path);
    }
    let mut out = ws_root.to_path_buf();
    for seg in clean
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
    {
        if seg == ".." {
            out.pop();
        } else {
            out.push(seg);
        }
    }
    normalize_fs_path(&out)
}

fn path_is_inside(root: &Path, path: &Path) -> bool {
    let root = normalize_fs_path(root);
    let path = normalize_fs_path(path);
    path == root || path.starts_with(&root)
}

fn stat_stamp(host: &Host<'_>, path: &Path) -> Result<Option<FileStatStamp>> {
    match host.fs.file_stat(path) {
        Ok(Some(stat)) => Ok(Some(FileStatStamp::from_stat(&stat))),
        Ok(None) => Ok(None),
        Err(err) => Err(Error::from_io("intel.read_failed", err)),
    }
}

fn is_racy(stamp: &FileStatStamp, query_wall_ns: i128) -> bool {
    let window = RACY_STAT_WINDOW_NS;
    stamp.mtime_ns >= query_wall_ns.saturating_sub(window)
        || stamp.ctime_ns >= query_wall_ns.saturating_sub(window)
        || stamp.mtime_ns > query_wall_ns.saturating_add(window)
}

fn remember_dirty(
    upsert: &mut Vec<(String, FileStatStamp, Arc<FileIndex>)>,
    remove: &mut Vec<String>,
    rel: String,
    stamp: Option<FileStatStamp>,
    racy: bool,
    parsed: Arc<FileIndex>,
) {
    let Some(stamp) = stamp else {
        remove.push(rel);
        return;
    };
    if racy {
        remove.push(rel);
        return;
    }
    upsert.push((rel, stamp, parsed));
}

fn trim_dirty(repo: &mut RepoWarmState) {
    loop {
        repo.dirty_bytes = repo
            .dirty_files
            .values()
            .fold(0usize, |acc, item| acc.saturating_add(item.approx_bytes));
        let over_count = repo.dirty_files.len() > MAX_DIRTY_FILE_ENTRIES_PER_REPO;
        let over_bytes = repo.dirty_bytes > MAX_DIRTY_BYTES_PER_REPO;
        if !over_count && !over_bytes {
            return;
        }
        let Some(oldest) = repo
            .dirty_files
            .iter()
            .min_by(|left, right| {
                (left.1.last_tick, left.0.as_str()).cmp(&(right.1.last_tick, right.0.as_str()))
            })
            .map(|(key, _)| key.clone())
        else {
            repo.dirty_bytes = 0;
            return;
        };
        repo.dirty_files.remove(&oldest);
    }
}

fn recompute_total(st: &mut WarmCacheState) {
    let mut total = 0usize;
    for entry in st.commits.values() {
        total = total.saturating_add(entry.approx_bytes);
    }
    for repo in st.repos.values() {
        total = total.saturating_add(repo.dirty_bytes);
        if let Some(snap) = &repo.effective {
            total = total.saturating_add(snap.approx_bytes);
        }
    }
    st.total_bytes = total;
}

#[allow(clippy::cognitive_complexity)]
fn evict(st: &mut WarmCacheState, protect: Option<&Path>) {
    while st.repos.len() > MAX_WARM_REPOS {
        let Some(victim) = oldest_repo(st, protect).map(Path::to_path_buf) else {
            break;
        };
        st.repos.remove(&victim);
        st.stats.evictions = st.stats.evictions.saturating_add(1);
        recompute_total(st);
    }
    while st.commits.len() > MAX_WARM_COMMITS {
        let Some(victim) = oldest_commit(st) else {
            break;
        };
        st.commits.remove(&victim);
        st.stats.evictions = st.stats.evictions.saturating_add(1);
        recompute_total(st);
    }
    while st.total_bytes > MAX_WARM_BYTES && (!st.commits.is_empty() || !st.repos.is_empty()) {
        let commit = oldest_commit(st).map(|key| {
            let tick = st
                .commits
                .get(&key)
                .map(|entry| entry.last_tick)
                .unwrap_or(0);
            (tick, EvictKind::Commit(key))
        });
        let repo = oldest_repo(st, None).map(|path| {
            let tick = st.repos.get(path).map(|entry| entry.last_tick).unwrap_or(0);
            (tick, EvictKind::Repo(path.to_path_buf()))
        });
        let pick = match (commit, repo) {
            (Some((left_tick, left)), Some((right_tick, right))) => {
                if left_tick <= right_tick {
                    left
                } else {
                    right
                }
            }
            (Some((_, item)), None) | (None, Some((_, item))) => item,
            (None, None) => break,
        };
        match pick {
            EvictKind::Commit(key) => {
                st.commits.remove(&key);
            }
            EvictKind::Repo(path) => {
                st.repos.remove(&path);
            }
        }
        st.stats.evictions = st.stats.evictions.saturating_add(1);
        recompute_total(st);
    }
}

enum EvictKind {
    Commit(CommitCacheKey),
    Repo(PathBuf),
}

fn oldest_commit(st: &WarmCacheState) -> Option<CommitCacheKey> {
    st.commits
        .iter()
        .min_by(|left, right| (left.1.last_tick, left.0).cmp(&(right.1.last_tick, right.0)))
        .map(|(key, _)| key.clone())
}

fn oldest_repo<'a>(st: &'a WarmCacheState, protect: Option<&Path>) -> Option<&'a Path> {
    let skip_protect = protect.is_some() && st.repos.len() > 1;
    st.repos
        .iter()
        .filter(|(path, _)| !(skip_protect && protect.is_some_and(|root| path.as_path() == root)))
        .min_by(|left, right| {
            (left.1.last_tick, left.0.as_path()).cmp(&(right.1.last_tick, right.0.as_path()))
        })
        .map(|(path, _)| path.as_path())
}

fn approx_commit(file: &BaseIndexFile) -> usize {
    std::mem::size_of::<BaseIndexFile>()
        .saturating_add(file.key.len())
        .saturating_add(file.commit_oid.len())
        .saturating_add(file.tree_oid.len())
        .saturating_add(file.workspace_rel.len())
        .saturating_add(file.payload_hash.len())
        .saturating_add(approx_payload_bytes(&file.payload))
}

fn approx_payload_bytes(payload: &BaseIndexPayload) -> usize {
    let mut total = std::mem::size_of::<BaseIndexPayload>();
    for (path, file) in &payload.files {
        total = total.saturating_add(path.len());
        total = total.saturating_add(approx_file_index(file));
    }
    for pkg in &payload.packages {
        total = total
            .saturating_add(pkg.name.len())
            .saturating_add(pkg.dir.len())
            .saturating_add(pkg.manifest_path.len());
        for target in &pkg.targets {
            total = total.saturating_add(target.name.len());
            for owned in &target.owned_files {
                total = total.saturating_add(owned.len());
            }
        }
    }
    for edge in &payload.cross_lang_edges {
        total = total.saturating_add(edge.task_name.len());
        for path in edge
            .producer_files
            .iter()
            .chain(edge.consumer_outputs.iter())
            .chain(edge.target_packages.iter())
        {
            total = total.saturating_add(path.len());
        }
    }
    total
}

fn approx_file_index(file: &FileIndex) -> usize {
    let mut total = 256usize.saturating_add(file.symbols.len().saturating_mul(96));
    for sym in &file.symbols {
        total = total.saturating_add(sym_bytes(sym)).saturating_add(
            sym.refs
                .iter()
                .map(String::len)
                .fold(0, usize::saturating_add),
        );
    }
    for import in &file.js_imports {
        total = total.saturating_add(import.len());
    }
    total
}

fn sym_bytes(sym: &FileSymbol) -> usize {
    sym.name
        .len()
        .saturating_add(sym.qualified_name.len())
        .saturating_add(sym.token_hash.len())
}

fn prune_keep_all(req: &TestFilterPruneRequest, conservative: bool) -> TestFilterPrunePlan {
    let mut plan = TestFilterPrunePlan {
        kept_targets: req.candidates.clone(),
        pruned_targets: Vec::new(),
        conservative_keeps: if conservative {
            req.candidates.clone()
        } else {
            Vec::new()
        },
        kept_doctests: Vec::new(),
    };
    let mut seen = BTreeSet::new();
    for cand in &req.candidates {
        if (req.include_doctests || cand.kind == crate::PruneTargetKind::Doctest)
            && seen.insert(cand.pkg.clone())
        {
            plan.kept_doctests.push(cand.pkg.clone());
        }
    }
    plan
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::{Path, PathBuf},
        sync::{
            Arc, Barrier, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    use xqua_git::Git;
    use xqua_home::{Home, MapEnv};
    use xqua_os::{
        Clock, DirEntry, FileMode, Fs, FsKind, Host, LockHandle, Meta, NoFailpoints, RealFs,
    };

    use super::*;

    struct TestClock {
        wall_ms: AtomicU64,
    }

    impl Clock for TestClock {
        fn mono_ns(&self) -> u64 {
            self.wall_ms
                .load(Ordering::SeqCst)
                .saturating_mul(1_000_000)
        }
        fn wall_ms(&self) -> u64 {
            self.wall_ms.load(Ordering::SeqCst)
        }
    }

    struct StampFs {
        inner: RealFs,
        overrides: Mutex<BTreeMap<PathBuf, i128>>,
    }

    impl StampFs {
        fn set(&self, path: &Path, mtime_ns: i128) {
            self.overrides
                .lock()
                .expect("overrides")
                .insert(normalize_fs_path(path), mtime_ns);
        }
    }

    impl Fs for StampFs {
        fn read(&self, p: &Path) -> std::io::Result<Vec<u8>> {
            self.inner.read(p)
        }
        fn open_read(&self, p: &Path) -> std::io::Result<Box<dyn std::io::Read>> {
            self.inner.open_read(p)
        }
        fn read_dir(&self, p: &Path) -> std::io::Result<Vec<DirEntry>> {
            self.inner.read_dir(p)
        }
        fn metadata(&self, p: &Path) -> std::io::Result<Meta> {
            self.inner.metadata(p)
        }
        fn file_stat(&self, path: &Path) -> std::io::Result<Option<FileStat>> {
            let mut stat = self.inner.file_stat(path)?;
            if let Some(stat) = stat.as_mut()
                && let Some(ns) = self
                    .overrides
                    .lock()
                    .expect("overrides")
                    .get(&normalize_fs_path(path))
            {
                stat.mtime_ns = *ns;
                stat.ctime_ns = *ns;
            }
            Ok(stat)
        }
        fn is_symlink(&self, p: &Path) -> std::io::Result<bool> {
            self.inner.is_symlink(p)
        }
        fn is_regular_file(&self, p: &Path) -> std::io::Result<bool> {
            self.inner.is_regular_file(p)
        }
        fn read_link(&self, p: &Path) -> std::io::Result<PathBuf> {
            self.inner.read_link(p)
        }
        fn create_symlink(&self, target: &Path, link: &Path) -> std::io::Result<()> {
            self.inner.create_symlink(target, link)
        }
        fn create_dir_link(&self, src: &Path, dst: &Path) -> std::io::Result<xqua_os::DirLink> {
            self.inner.create_dir_link(src, dst)
        }
        fn create_dir_all(&self, p: &Path) -> std::io::Result<()> {
            self.inner.create_dir_all(p)
        }
        fn write_new(&self, p: &Path, bytes: &[u8], mode: FileMode) -> std::io::Result<()> {
            self.inner.write_new(p, bytes, mode)
        }
        fn create_writer(
            &self,
            p: &Path,
            mode: FileMode,
        ) -> std::io::Result<Box<dyn std::io::Write>> {
            self.inner.create_writer(p, mode)
        }
        fn append(&self, p: &Path, bytes: &[u8]) -> std::io::Result<()> {
            self.inner.append(p, bytes)
        }
        fn truncate(&self, p: &Path, len: u64) -> std::io::Result<()> {
            self.inner.truncate(p, len)
        }
        fn sync_file(&self, p: &Path) -> std::io::Result<()> {
            self.inner.sync_file(p)
        }
        fn sync_dir(&self, p: &Path) -> std::io::Result<()> {
            self.inner.sync_dir(p)
        }
        fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
            self.inner.rename(from, to)
        }
        fn remove_file(&self, p: &Path) -> std::io::Result<()> {
            self.inner.remove_file(p)
        }
        fn remove_dir_all(&self, p: &Path) -> std::io::Result<()> {
            self.inner.remove_dir_all(p)
        }
        fn hard_link(&self, from: &Path, to: &Path) -> std::io::Result<()> {
            self.inner.hard_link(from, to)
        }
        fn set_readonly(&self, p: &Path, on: bool) -> std::io::Result<()> {
            self.inner.set_readonly(p, on)
        }
        fn fs_kind(&self, p: &Path) -> std::io::Result<FsKind> {
            self.inner.fs_kind(p)
        }
        fn canonicalize(&self, p: &Path) -> std::io::Result<PathBuf> {
            self.inner.canonicalize(p)
        }
        fn open_lock(&self, p: &Path) -> std::io::Result<Box<dyn LockHandle>> {
            self.inner.open_lock(p)
        }
        fn file_mode(&self, p: &Path) -> std::io::Result<Option<u32>> {
            self.inner.file_mode(p)
        }
        fn set_file_mode(&self, p: &Path, bits: u32) -> std::io::Result<()> {
            self.inner.set_file_mode(p, bits)
        }
    }

    struct Fixture {
        home: Home,
        ws: PathBuf,
        host_fs: RealFs,
        clock: xqua_os::RealClock,
        fp: NoFailpoints,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let dir = xqua_test_support::scratch(tag);
            let home_dir = dir.join("home");
            let ws = dir.join("ws");
            fs::create_dir_all(ws.join("src")).expect("mkdir");
            let host_fs = RealFs;
            let clock = xqua_os::RealClock;
            let fp = NoFailpoints;
            let host = Host::new(&host_fs, &clock, &fp);
            let env = MapEnv::new()
                .with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned())
                .with_temp_dir(std::env::temp_dir().join("unrelated-tmp"));
            let home = Home::resolve(&env, &host).expect("home");
            home.ensure(&host).expect("ensure");
            fs::write(
                ws.join("Cargo.toml"),
                "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .expect("manifest");
            fs::write(ws.join("src/lib.rs"), "pub fn alpha() -> u32 { 1 }\n").expect("lib");
            git(&home, &host, &ws, &["init", "-q"]);
            git(
                &home,
                &host,
                &ws,
                &["config", "user.email", "test@example.com"],
            );
            git(&home, &host, &ws, &["config", "user.name", "Test"]);
            git(&home, &host, &ws, &["add", "-A"]);
            git(&home, &host, &ws, &["commit", "-q", "-m", "init"]);
            Self {
                home,
                ws,
                host_fs,
                clock,
                fp,
            }
        }

        fn host(&self) -> Host<'_> {
            Host::new(&self.host_fs, &self.clock, &self.fp)
        }
    }

    fn git(home: &Home, host: &Host<'_>, dir: &Path, args: &[&str]) {
        let out = Git::new(home, host).run_in(dir, args).expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn symbols(engine: &WarmIntelEngine, fx: &Fixture, name: &str) -> SymbolsReport {
        let stop = AtomicBool::new(false);
        let req = IntelRpcRequest::Symbols {
            start_dir: fx.ws.clone(),
            query: SymbolQuery {
                query: Some(name.to_string()),
                limit: 50,
                ..SymbolQuery::default()
            },
        };
        match engine
            .execute(&fx.home, &fx.host(), &req, &stop)
            .expect("symbols")
        {
            IntelRpcResponse::Symbols(report) => report,
            other => panic!("unexpected {other:?}"),
        }
    }

    fn blank_file(key: &str) -> BaseIndexFile {
        BaseIndexFile {
            schema: INDEX_SCHEMA,
            parser: PARSER_VERSION.to_string(),
            key: key.to_string(),
            commit_oid: "c".into(),
            tree_oid: "t".into(),
            workspace_rel: ".".into(),
            payload_hash: "h".into(),
            payload: BaseIndexPayload::default(),
        }
    }

    #[test]
    fn racy_window_rejects_near_and_future_stamps() {
        let wall = 5_000_000_000_i128;
        let mut stamp = FileStatStamp {
            dev: 1,
            ino: 1,
            size: 4,
            mtime_ns: wall - RACY_STAT_WINDOW_NS,
            ctime_ns: 0,
            mode: 0o644,
            is_symlink: false,
        };
        assert!(is_racy(&stamp, wall));
        stamp.mtime_ns = wall - RACY_STAT_WINDOW_NS - 1;
        stamp.ctime_ns = wall - RACY_STAT_WINDOW_NS - 1;
        assert!(!is_racy(&stamp, wall));
        stamp.mtime_ns = wall + RACY_STAT_WINDOW_NS + 1;
        assert!(is_racy(&stamp, wall));
    }

    #[test]
    fn out_of_repo_dep_dirs_and_manifest_names() {
        let root = Path::new("/work/repo");
        let mut payload = BaseIndexPayload::default();
        assert!(!deps_escape_repo(root, root, &payload));
        payload.packages.push(crate::IndexedPackage {
            name: "demo".into(),
            version: "0.1.0".into(),
            dir: ".".into(),
            manifest_path: "Cargo.toml".into(),
            proc_macro: false,
            build_script: None,
            targets: Vec::new(),
            normal_deps: Vec::new(),
            dev_deps: Vec::new(),
            build_deps: Vec::new(),
            normal_dep_dirs: vec!["../sibling".into()],
            dev_dep_dirs: Vec::new(),
            build_dep_dirs: Vec::new(),
        });
        assert!(deps_escape_repo(root, root, &payload));
        assert!(rel_is_manifest_config("crates/app/Cargo.toml"));
        assert!(rel_is_manifest_config("tsconfig.app.json"));
        assert!(rel_is_manifest_config(".cargo/config.toml"));
        assert!(!rel_is_manifest_config("src/lib.rs"));
    }

    #[test]
    fn rpc_request_roundtrip() {
        let req = IntelRpcRequest::Impact {
            start_dir: PathBuf::from("/tmp/demo"),
            request: ImpactRequest {
                base_ref: Some("HEAD~1".into()),
                session_base_commit: None,
                files: None,
            },
        };
        let text = serde_json::to_string(&req).expect("ser");
        let back: IntelRpcRequest = serde_json::from_str(&text).expect("de");
        assert_eq!(req, back);

        let fc = IntelRpcRequest::FailureContext {
            start_dir: PathBuf::from("/tmp/demo"),
            request: crate::FailureContextRequest {
                seeds: Vec::new(),
                budget_bytes: crate::DEFAULT_FAILURE_CONTEXT_BUDGET_BYTES,
            },
        };
        let value = serde_json::to_value(&fc).expect("ser fc");
        assert_eq!(value["op"], "failure_context");
        assert_eq!(
            serde_json::from_value::<IntelRpcRequest>(value).expect("de fc"),
            fc
        );
        let resp =
            IntelRpcResponse::FailureContext(FailureContextReport::unavailable("git.not_repo", 0));
        let value = serde_json::to_value(&resp).expect("ser resp");
        assert_eq!(value["op"], "failure_context");
        assert_eq!(value["report"]["status"], "unavailable");
        assert_eq!(value["report"]["budget_bytes"], 1_024);
        assert_eq!(
            serde_json::from_value::<IntelRpcResponse>(value).expect("de resp"),
            resp
        );
    }

    #[test]
    fn failure_context_warm_matches_cold_and_reuses_commit() {
        let fx = Fixture::new("warm-failure-context");
        fs::write(
            fx.ws.join("src/lib.rs"),
            "pub fn alpha() -> u32 {\n    1\n}\n#[test]\nfn alpha_is_two() {\n    assert_eq!(alpha(), 2);\n}\n",
        )
        .expect("lib");
        let host = fx.host();
        let req = IntelRpcRequest::FailureContext {
            start_dir: fx.ws.clone(),
            request: crate::FailureContextRequest {
                seeds: vec![crate::FailureSeed {
                    suite: "demo".into(),
                    test: "alpha_is_two".into(),
                    file: Some("src/lib.rs".into()),
                    line: Some(6),
                    column: Some(5),
                    message: "assertion `left == right` failed".into(),
                    left: Some("1".into()),
                    right: Some("2".into()),
                }],
                budget_bytes: crate::DEFAULT_FAILURE_CONTEXT_BUDGET_BYTES,
            },
        };
        let stop = AtomicBool::new(false);
        let engine = WarmIntelEngine::new();
        let first = engine
            .execute(&fx.home, &host, &req, &stop)
            .expect("warm 1");
        let second = engine
            .execute(&fx.home, &host, &req, &stop)
            .expect("warm 2");
        let cold = execute_uncached(&fx.home, &host, &req).expect("cold");
        assert_eq!(first, second);
        assert_eq!(first, cold);
        let IntelRpcResponse::FailureContext(report) = first else {
            panic!("unexpected response");
        };
        assert_eq!(report.status, "ok");
        assert_eq!(report.overlay_files, 1);
        let frame = &report.frames[0];
        assert_eq!(frame.frame_kind, crate::FailureFrameKind::EnclosingSymbol);
        assert_eq!(frame.symbol.as_deref(), Some("alpha_is_two"));
        assert_eq!(frame.callees[0].qualified_name, "alpha");
        let stats = engine.stats();
        assert_eq!((stats.commit_misses, stats.commit_hits), (1, 1));
    }

    #[test]
    fn lru_evicts_oldest_and_conserves_bytes() {
        let engine = WarmIntelEngine::new();
        {
            let mut st = lock_mutex(&engine.state);
            for idx in 0..MAX_WARM_COMMITS + 1 {
                let key = CommitCacheKey {
                    canon_ws_root: PathBuf::from("/ws"),
                    index_key: format!("k{idx:02}"),
                };
                st.commits.insert(
                    key,
                    CachedCommitEntry {
                        file: Arc::new(blank_file("k")),
                        disk_stat: FileStatStamp {
                            dev: 1,
                            ino: idx as u64,
                            size: 1,
                            mtime_ns: 1,
                            ctime_ns: 1,
                            mode: 0o644,
                            is_symlink: false,
                        },
                        approx_bytes: 8,
                        last_tick: idx as u64,
                    },
                );
            }
            recompute_total(&mut st);
            evict(&mut st, None);
            assert_eq!(st.commits.len(), MAX_WARM_COMMITS);
            assert!(st.stats.evictions > 0);
            assert!(st.commits.keys().all(|key| key.index_key != "k00"));
            let sum: usize = st.commits.values().map(|entry| entry.approx_bytes).sum();
            assert_eq!(st.total_bytes, sum);
        }
        {
            let mut st = lock_mutex(&engine.state);
            st.commits.clear();
            st.repos.clear();
            st.stats.evictions = 0;
            for idx in 0..MAX_WARM_REPOS + 1 {
                let path = PathBuf::from(format!("/repo-{idx:02}"));
                let mut repo = RepoWarmState::new(path.clone());
                repo.last_tick = idx as u64;
                repo.dirty_bytes = 4;
                st.repos.insert(path, repo);
            }
            recompute_total(&mut st);
            evict(&mut st, Some(Path::new("/repo-16")));
            assert!(st.repos.len() <= MAX_WARM_REPOS);
            assert!(st.repos.contains_key(Path::new("/repo-16")));
            assert!(!st.repos.contains_key(Path::new("/repo-00")));
            let sum: usize = st
                .commits
                .values()
                .map(|entry| entry.approx_bytes)
                .sum::<usize>()
                .saturating_add(
                    st.repos
                        .values()
                        .map(|repo| {
                            repo.dirty_bytes
                                + repo
                                    .effective
                                    .as_ref()
                                    .map(|snap| snap.approx_bytes)
                                    .unwrap_or(0)
                        })
                        .sum::<usize>(),
                );
            assert_eq!(st.total_bytes, sum);
        }
        {
            let mut st = lock_mutex(&engine.state);
            st.commits.clear();
            st.repos.clear();
            let key = CommitCacheKey {
                canon_ws_root: PathBuf::from("/ws"),
                index_key: "huge".into(),
            };
            st.commits.insert(
                key,
                CachedCommitEntry {
                    file: Arc::new(blank_file("huge")),
                    disk_stat: FileStatStamp {
                        dev: 1,
                        ino: 9,
                        size: 1,
                        mtime_ns: 1,
                        ctime_ns: 1,
                        mode: 0o644,
                        is_symlink: false,
                    },
                    approx_bytes: MAX_WARM_BYTES + 1,
                    last_tick: 1,
                },
            );
            recompute_total(&mut st);
            evict(&mut st, None);
            assert!(st.commits.is_empty());
            assert_eq!(st.total_bytes, 0);
        }
    }

    #[test]
    fn commit_hit_then_snapshot_hit_and_used_sidecar_stays_put() {
        let fx = Fixture::new("warm-hit");
        let engine = WarmIntelEngine::new();
        let first = symbols(&engine, &fx, "alpha");
        assert!(first.symbols.iter().any(|sym| sym.name == "alpha"));
        let stats = engine.stats();
        assert_eq!(stats.commit_misses, 1);
        assert_eq!(stats.snapshot_rebuilds, 1);
        let key = {
            let st = lock_mutex(&engine.state);
            st.commits
                .keys()
                .next()
                .expect("commit cached")
                .index_key
                .clone()
        };
        let used = fx.home.path("intel/used").join(&key);
        fs::write(&used, b"sentinel-no-touch").expect("sentinel");
        let second = symbols(&engine, &fx, "alpha");
        assert_eq!(first.symbols, second.symbols);
        let stats = engine.stats();
        assert_eq!(stats.commit_hits, 1);
        assert!(stats.snapshot_hits >= 1);
        assert_eq!(fs::read(&used).expect("used"), b"sentinel-no-touch");
    }

    #[test]
    fn racy_rewrite_is_reread_then_settles() {
        let fx = Fixture::new("warm-racy");
        let fs_stamp = StampFs {
            inner: RealFs,
            overrides: Mutex::new(BTreeMap::new()),
        };
        let real = fx.host();
        let cargo_stat = real
            .fs
            .file_stat(&fx.ws.join("Cargo.toml"))
            .expect("stat")
            .expect("cargo");
        let clock = TestClock {
            wall_ms: AtomicU64::new((cargo_stat.mtime_ns / 1_000_000) as u64 + 10_000),
        };
        let host = Host::new(&fs_stamp, &clock, &fx.fp);
        let engine = WarmIntelEngine::new();
        let stop = AtomicBool::new(false);
        let lib = fx.ws.join("src/lib.rs");
        fs::write(&lib, "pub fn beta() -> u32 { 2 }\n").expect("beta");
        let wall = clock.wall_ms() as i128 * 1_000_000;
        let lib_key = real.fs.canonicalize(&lib).unwrap_or(lib.clone());
        fs_stamp.set(&lib, wall - 200_000_000);
        fs_stamp.set(&lib_key, wall - 200_000_000);
        let req = |name: &str| IntelRpcRequest::Symbols {
            start_dir: fx.ws.clone(),
            query: SymbolQuery {
                query: Some(name.into()),
                limit: 20,
                ..SymbolQuery::default()
            },
        };
        let beta = engine
            .execute(&fx.home, &host, &req("beta"), &stop)
            .expect("beta");
        match &beta {
            IntelRpcResponse::Symbols(report) => {
                assert!(report.symbols.iter().any(|sym| sym.name == "beta"));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(engine.stats().snapshot_hits, 0);
        fs::write(&lib, "pub fn gamma() -> u32 { 3 }\n").expect("gamma");
        let gamma = engine
            .execute(&fx.home, &host, &req("gamma"), &stop)
            .expect("gamma");
        match gamma {
            IntelRpcResponse::Symbols(report) => {
                assert!(report.symbols.iter().any(|sym| sym.name == "gamma"));
                assert!(report.symbols.iter().all(|sym| sym.name != "beta"));
            }
            other => panic!("{other:?}"),
        }
        clock
            .wall_ms
            .store(clock.wall_ms() + 5_000, Ordering::SeqCst);
        let _ = engine
            .execute(&fx.home, &host, &req("gamma"), &stop)
            .expect("settle");
        let before = engine.stats().snapshot_hits;
        let _ = engine
            .execute(&fx.home, &host, &req("gamma"), &stop)
            .expect("hit");
        assert!(engine.stats().snapshot_hits > before);
    }

    #[test]
    fn incremental_dirty_reuses_unchanged_files() {
        let fx = Fixture::new("warm-dirty");
        for name in ["a", "b", "c", "d", "e"] {
            fs::write(
                fx.ws.join(format!("src/{name}.rs")),
                format!("pub fn {name}_v1() -> u32 {{ 1 }}\n"),
            )
            .expect("write");
        }
        git(&fx.home, &fx.host(), &fx.ws, &["add", "-A"]);
        git(
            &fx.home,
            &fx.host(),
            &fx.ws,
            &["commit", "-q", "-m", "files"],
        );
        for name in ["a", "b", "c", "d", "e"] {
            fs::write(
                fx.ws.join(format!("src/{name}.rs")),
                format!("pub fn {name}_v2() -> u32 {{ 2 }}\n"),
            )
            .expect("dirty");
        }
        let fs_stamp = StampFs {
            inner: RealFs,
            overrides: Mutex::new(BTreeMap::new()),
        };
        let clock = TestClock {
            wall_ms: AtomicU64::new(2_000_000_000),
        };
        let settled = (clock.wall_ms() as i128) * 1_000_000 - 10_000_000_000;
        let real = fx.host();
        for name in ["a", "b", "c", "d", "e"] {
            let path = fx.ws.join(format!("src/{name}.rs"));
            let key = real.fs.canonicalize(&path).unwrap_or(path.clone());
            fs_stamp.set(&path, settled);
            fs_stamp.set(&key, settled);
        }
        let host = Host::new(&fs_stamp, &clock, &fx.fp);
        let engine = WarmIntelEngine::new();
        let stop = AtomicBool::new(false);
        let req = IntelRpcRequest::Symbols {
            start_dir: fx.ws.clone(),
            query: SymbolQuery {
                limit: 20,
                ..SymbolQuery::default()
            },
        };
        engine.execute(&fx.home, &host, &req, &stop).expect("first");
        let parsed = engine.parse_calls.load(Ordering::SeqCst);
        assert!(parsed >= 5, "parsed {parsed}");
        let c_path = fx.ws.join("src/c.rs");
        fs::write(&c_path, "pub fn c_v3() -> u32 { 3 }\n").expect("c");
        let c_key = real.fs.canonicalize(&c_path).unwrap_or(c_path.clone());
        fs_stamp.set(&c_path, settled + 1_000_000);
        fs_stamp.set(&c_key, settled + 1_000_000);
        engine
            .execute(&fx.home, &host, &req, &stop)
            .expect("second");
        let delta = engine.parse_calls.load(Ordering::SeqCst) - parsed;
        assert_eq!(delta, 1, "reparsed {delta}");
    }

    #[test]
    fn singleflight_builds_once() {
        let fx = Fixture::new("warm-flight");
        let engine = Arc::new(WarmIntelEngine::new());
        engine.release_load.store(false, Ordering::SeqCst);
        let barrier = Arc::new(Barrier::new(8));
        let mut threads = Vec::new();
        for _ in 0..8 {
            let engine = Arc::clone(&engine);
            let barrier = Arc::clone(&barrier);
            let home = fx.home.clone();
            let ws = fx.ws.clone();
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                let fs = RealFs;
                let clock = xqua_os::RealClock;
                let fp = NoFailpoints;
                let host = Host::new(&fs, &clock, &fp);
                let stop = AtomicBool::new(false);
                let req = IntelRpcRequest::Symbols {
                    start_dir: ws,
                    query: SymbolQuery {
                        query: Some("alpha".into()),
                        limit: 10,
                        ..SymbolQuery::default()
                    },
                };
                engine.execute(&home, &host, &req, &stop).expect("query")
            }));
        }
        let start = std::time::Instant::now();
        while engine.stats().singleflight_waits < 7
            || engine.load_entered.load(Ordering::SeqCst) < 1
        {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "followers did not queue"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        engine.release_load.store(true, Ordering::SeqCst);
        let mut reports = Vec::new();
        for thread in threads {
            reports.push(thread.join().expect("join"));
        }
        assert_eq!(engine.stats().commit_misses, 1);
        assert!(engine.stats().singleflight_waits >= 7);
        assert!(reports.windows(2).all(|pair| pair[0] == pair[1]));
        assert!(lock_mutex(&engine.flights).is_empty());
    }

    #[test]
    fn flight_leader_panic_wakes_followers_and_retry_works() {
        let fx = Fixture::new("warm-panic");
        let engine = Arc::new(WarmIntelEngine::new());
        engine.release_load.store(false, Ordering::SeqCst);
        engine.panic_leader.store(true, Ordering::SeqCst);
        let barrier = Arc::new(Barrier::new(4));
        let mut threads = Vec::new();
        for _ in 0..4 {
            let engine = Arc::clone(&engine);
            let barrier = Arc::clone(&barrier);
            let home = fx.home.clone();
            let ws = fx.ws.clone();
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                let fs = RealFs;
                let clock = xqua_os::RealClock;
                let fp = NoFailpoints;
                let host = Host::new(&fs, &clock, &fp);
                let stop = AtomicBool::new(false);
                let req = IntelRpcRequest::Symbols {
                    start_dir: ws,
                    query: SymbolQuery {
                        limit: 5,
                        ..SymbolQuery::default()
                    },
                };
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    engine.execute(&home, &host, &req, &stop)
                }))
            }));
        }
        let start = std::time::Instant::now();
        while engine.stats().singleflight_waits < 3
            || engine.load_entered.load(Ordering::SeqCst) < 1
        {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "panic followers did not queue"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        engine.release_load.store(true, Ordering::SeqCst);
        for thread in threads {
            let finished = thread.join().expect("join");
            match finished {
                Ok(Err(err)) => assert_eq!(err.code, "intel.index_write"),
                Err(_) => {}
                Ok(Ok(_)) => panic!("leader panic must not return a report"),
            }
        }
        assert!(lock_mutex(&engine.flights).is_empty());
        let report = symbols(&engine, &fx, "alpha");
        assert!(report.symbols.iter().any(|sym| sym.name == "alpha"));
    }

    #[test]
    fn disabled_config_clears_ram_and_deleted_commit_rebuilds() {
        let fx = Fixture::new("warm-disable");
        let engine = WarmIntelEngine::new();
        let _ = symbols(&engine, &fx, "alpha");
        assert!(engine.stats().warm_commits >= 1);
        let commits = fx.home.path("intel/commits");
        let before: Vec<_> = fs::read_dir(&commits)
            .expect("commits")
            .map(|entry| entry.expect("entry").path())
            .collect();
        assert!(!before.is_empty());
        let lens: Vec<_> = before
            .iter()
            .map(|path| fs::metadata(path).expect("meta").len())
            .collect();
        fs::write(
            fx.home.path("config.toml"),
            "[intel]\nbudget_bytes = 0\nmax_commits = 0\n",
        )
        .expect("config");
        let _ = symbols(&engine, &fx, "alpha");
        assert_eq!(engine.stats().warm_commits, 0);
        assert_eq!(engine.stats().warm_repos, 0);
        let after: Vec<_> = before
            .iter()
            .map(|path| fs::metadata(path).expect("meta").len())
            .collect();
        assert_eq!(lens, after);
        fs::write(
            fx.home.path("config.toml"),
            "[intel]\nbudget_bytes = 536870912\nmax_commits = 64\n",
        )
        .expect("reenable");
        for path in &before {
            fs::remove_file(path).expect("delete index");
        }
        let misses = engine.stats().commit_misses;
        let _ = symbols(&engine, &fx, "alpha");
        assert!(engine.stats().commit_misses > misses);
        assert!(engine.stats().warm_commits >= 1);
        let epochs = {
            let st = lock_mutex(&engine.state);
            st.key_epochs.values().copied().sum::<u64>()
        };
        let stop = AtomicBool::new(false);
        let req = IntelRpcRequest::Index {
            start_dir: fx.ws.clone(),
            rev: None,
            rebuild: true,
        };
        engine
            .execute(&fx.home, &fx.host(), &req, &stop)
            .expect("rebuild");
        let next = {
            let st = lock_mutex(&engine.state);
            st.key_epochs.values().copied().sum::<u64>()
        };
        assert!(next > epochs);
        engine
            .execute(&fx.home, &fx.host(), &req, &stop)
            .expect("rebuild again");
        let later = {
            let st = lock_mutex(&engine.state);
            st.key_epochs.values().copied().sum::<u64>()
        };
        assert!(later > next);
    }

    #[test]
    fn file_cap_is_mapped_per_caller() {
        let fx = Fixture::new("warm-cap");
        fs::write(fx.ws.join("src/extra.rs"), "pub fn extra() -> u32 { 2 }\n").expect("extra");
        git(&fx.home, &fx.host(), &fx.ws, &["add", "-A"]);
        git(
            &fx.home,
            &fx.host(),
            &fx.ws,
            &["commit", "-q", "-m", "extra"],
        );
        fs::write(fx.home.path("config.toml"), "[intel]\nmax_files = 1\n").expect("cap");
        let engine = WarmIntelEngine::new();
        let stop = AtomicBool::new(false);
        let err = engine
            .execute(
                &fx.home,
                &fx.host(),
                &IntelRpcRequest::Index {
                    start_dir: fx.ws.clone(),
                    rev: None,
                    rebuild: false,
                },
                &stop,
            )
            .expect_err("cap");
        assert_eq!(err.code, "intel.workspace_too_large");
        let plan = engine
            .execute(
                &fx.home,
                &fx.host(),
                &IntelRpcRequest::PruneTestTargets {
                    start_dir: fx.ws.clone(),
                    request: TestFilterPruneRequest {
                        filters: vec!["alpha".into()],
                        include_doctests: true,
                        candidates: vec![crate::PruneCandidateTarget {
                            pkg: "demo".into(),
                            kind: crate::PruneTargetKind::Lib,
                            name: "demo".into(),
                            harness: true,
                        }],
                        ..TestFilterPruneRequest::default()
                    },
                },
                &stop,
            )
            .expect("prune");
        assert!(matches!(plan, IntelRpcResponse::PruneTestTargets(_)));
    }

    #[test]
    fn prewarm_sets_bg_flag_until_join() {
        let fx = Fixture::new("warm-bg");
        let engine = Arc::new(WarmIntelEngine::new());
        engine.release_load.store(false, Ordering::SeqCst);
        let stop = Arc::new(AtomicBool::new(false));
        WarmIntelEngine::prewarm_head_async(
            Arc::clone(&engine),
            fx.home.clone(),
            fx.ws.clone(),
            Arc::clone(&stop),
        );
        let start = std::time::Instant::now();
        while !engine.is_bg_running() || engine.load_entered.load(Ordering::SeqCst) < 1 {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "prewarm did not start"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(engine.is_bg_running());
        engine.release_load.store(true, Ordering::SeqCst);
        engine.join_bg();
        assert!(!engine.is_bg_running());
    }
}
