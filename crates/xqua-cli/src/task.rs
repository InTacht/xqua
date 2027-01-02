//! `xqua task`: declarative typed task pipelines with `WAIT` wave barriers,
//! CAS-restored outputs, `[scope].protected` enforcement, and ephemeral secrets.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use clap::{Args, Subcommand};
use serde_json::{Map, Value, json};
use xqua_build::{
    ActionSpec, Budget, CancelToken, EphemeralOutcome, EphemeralRequest, EphemeralStdio, Mount,
    Outcome, ProcessOutcome, RelPath, RunRequest, Scheduler, Sink, SlotWait, StagedSnapshot,
    Stream, default_env, hash_regular_file_blob, last_read_patch_racy, load_result, outputs_tree,
    tree_from_paths,
};
use xqua_cas::{BlobKey, Cas, TreeHash, validate_tree_entry_path};
use xqua_engine::NativeCeiling;
use xqua_home::Home;
use xqua_mcp::truncate_utf8;
use xqua_os::{
    Error, Host, PathGrants, ReadPatchMode, Result, SandboxMode, SandboxPolicy, Sharing,
};
use xqua_record::EventLog;
use xqua_workspace::{
    TaskSpec, Workspaces, glob_match, render_task_template, validate_task_param_value,
};

use crate::{
    build::sandbox_enforced,
    fmt::TempDirGuard,
    grants::{self, Ask, TaskGrants},
    native::{self, Lane, NativeCommand, NativeRequest, NativeVerb},
    output::Output,
    run::{
        Context, action_sandbox, actor_for, list_files, resolve_action_tool, resolve_context,
        seal_action_with_remote, subject_for, validate_paths,
    },
};

const MAX_TASK_JOBS: u32 = 256;
const DEFAULT_EXCERPT_CAP_BYTES: usize = 65_536;
const MAX_STAGE_FILES: usize = 65_536;
const MAX_STAGE_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Clone, Debug, serde::Serialize, PartialEq, Eq)]
struct WhyRerunEntry {
    unit: String,
    reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    details: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    shared_hit: bool,
}

/// `xqua task` arguments.
#[derive(Args, Debug)]
pub struct TaskArgs {
    /// Subcommand.
    #[command(subcommand)]
    pub cmd: TaskCmd,
}

/// `xqua task` subcommands.
#[derive(Subcommand, Debug)]
pub enum TaskCmd {
    /// List typed tasks declared in xqua.toml.
    Ls {
        /// Session (or checkout) whose workspace xqua.toml to inspect.
        #[arg(long = "in")]
        in_session: Option<String>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Run a typed task and its dependency waves (WAIT barriers).
    Run {
        /// Task name declared in xqua.toml.
        name: String,
        /// Session (or checkout) to run in.
        #[arg(long = "in")]
        in_session: Option<String>,
        /// Parameter override, `K=V`.
        #[arg(long = "param", value_name = "K=V")]
        params: Vec<String>,
        /// Caller environment variable injected ephemerally ONLY into the target task. Repeatable.
        #[arg(long = "secret-env", value_name = "VAR")]
        secret_env: Vec<String>,
        /// Validate, resolve parameters, and plan waves without executing.
        #[arg(long)]
        dry_run: bool,
        /// Ignore cached CAS results for this run.
        #[arg(long)]
        no_cache: bool,
        /// Maximum parallel tasks per wave (1..=256).
        #[arg(short = 'j', long = "jobs", value_name = "N")]
        jobs: Option<u32>,
        /// Input verification mode: auto, require, or off.
        #[arg(long = "read-patch", value_name = "MODE")]
        read_patch: Option<String>,
        /// Disable remote CAS for this invocation.
        #[arg(long = "no-remote")]
        no_remote: bool,
        /// Fail closed on any remote CAS error or unavailability.
        #[arg(long = "remote-require")]
        remote_require: bool,
        /// Explain why cached tasks executed instead of replaying.
        #[arg(long = "why-rerun")]
        why_rerun: bool,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
}

impl TaskArgs {
    /// The dotted command name for the JSON envelope.
    pub fn command(&self) -> &'static str {
        match self.cmd {
            TaskCmd::Ls { .. } => "task.ls",
            TaskCmd::Run { .. } => "task.run",
        }
    }

    /// Whether JSON output was requested.
    pub fn json(&self) -> bool {
        match self.cmd {
            TaskCmd::Ls { json, .. } | TaskCmd::Run { json, .. } => json,
        }
    }
}

/// Outcome returned to `main.rs` for CLI rendering and exit handling.
pub enum TaskRunOutput {
    /// Output from `xqua task ls`.
    List(Output),
    /// Output from `xqua task run`.
    Run {
        /// JSON `data` payload.
        data: Value,
        /// Human summary line for stderr when `--json` is off.
        human: String,
        /// Process exit code (primary failing task exit code on failure).
        exit: i32,
    },
}

/// Input parameters for programmatic/MCP `task run` invocation.
pub struct TaskRunRequest<'a> {
    pub name: &'a str,
    pub in_session: Option<&'a str>,
    pub params: BTreeMap<String, String>,
    pub dry_run: bool,
    pub no_cache: bool,
    pub jobs: Option<u32>,
    pub read_patch: Option<ReadPatchMode>,
    pub no_remote: bool,
    pub remote_require: bool,
    pub json: bool,
    pub why_rerun: bool,
    pub excerpt_budget: usize,
    pub allow_daemon_auto_start: bool,
}

/// Detailed result returned to MCP `xqua_workspace` `task_run`.
pub struct TaskRunDetail {
    pub data: Value,
    pub human: String,
    pub exit: i32,
    pub primary_stderr_excerpt: Option<(String, usize)>,
}

struct TaskContext {
    workspace_name: String,
    ws_root: PathBuf,
    /// The directory of the `xqua.toml` that the tasks come from.
    config_root: PathBuf,
    tasks: Vec<TaskSpec>,
    protected_globs: Vec<String>,
    ws_build_read_patch: Option<ReadPatchMode>,
    context: Context,
}

#[derive(Clone, Debug)]
struct RenderedTask {
    argv: Vec<String>,
    env: BTreeMap<String, String>,
    cwd_str: String,
    cwd_rel: RelPath,
    output_rels: Vec<RelPath>,
}

/// Run `xqua task` from the current process directory.
pub fn run(home: &Home, host: &Host<'_>, args: &TaskArgs) -> Result<TaskRunOutput> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("run.cwd", e))?;
    match &args.cmd {
        TaskCmd::Ls { in_session, .. } => Ok(TaskRunOutput::List(run_ls_in(
            home,
            host,
            in_session.as_deref(),
            &cwd,
        )?)),
        TaskCmd::Run {
            name,
            in_session,
            params,
            secret_env,
            dry_run,
            no_cache,
            jobs,
            read_patch,
            no_remote,
            remote_require,
            why_rerun,
            json,
        } => {
            let cli_read_patch = match read_patch {
                Some(text) => Some(ReadPatchMode::parse(text).ok_or_else(|| {
                    Error::usage(
                        "run.bad_read_patch",
                        "read-patch must be auto, require, or off",
                    )
                })?),
                None => None,
            };
            let parsed_params = resolve_cli_params(params)?;
            let detail = run_task_in_with_secrets(
                home,
                host,
                TaskRunRequest {
                    name,
                    in_session: in_session.as_deref(),
                    params: parsed_params,
                    dry_run: *dry_run,
                    no_cache: *no_cache,
                    jobs: *jobs,
                    read_patch: cli_read_patch,
                    no_remote: *no_remote,
                    remote_require: *remote_require,
                    json: *json,
                    why_rerun: *why_rerun,
                    excerpt_budget: DEFAULT_EXCERPT_CAP_BYTES,
                    allow_daemon_auto_start: true,
                },
                secret_env,
                &cwd,
            )?;
            Ok(TaskRunOutput::Run {
                data: detail.data,
                human: detail.human,
                exit: detail.exit,
            })
        }
    }
}

/// Execute `task ls` rooted at `cwd`.
pub fn run_ls_in(
    home: &Home,
    host: &Host<'_>,
    in_session: Option<&str>,
    cwd: &Path,
) -> Result<Output> {
    let tc = resolve_task_workspace(home, host, in_session, cwd)?;
    let tasks_json: Vec<Value> = tc
        .tasks
        .iter()
        .map(|t| {
            let mut entry = json!({
                "name": t.name,
                "description": t.description,
                "depends_on": t.depends_on,
                "inputs": t.inputs,
                "outputs": t.outputs,
                "secrets": t.secrets,
                "cache": t.cache,
                "stage_inputs": t.stage_inputs,
                "side_effect": t.side_effect,
                "network": t.network,
                "sandbox": t.sandbox.as_str(),
                "params": t.params,
            });
            if matches!(native::classify_task(t), Lane::Native { .. }) {
                entry["native"] = json!(true);
            }
            for (key, paths) in [("ro_paths", &t.ro_paths), ("rw_paths", &t.rw_paths)] {
                if !paths.is_empty() {
                    entry[key] = grants::declared_json(paths);
                }
            }
            entry
        })
        .collect();
    let data = json!({
        "workspace": tc.workspace_name,
        "root": tc.ws_root.to_string_lossy(),
        "tasks": tasks_json,
    });
    let human = if tc.tasks.is_empty() {
        format!("workspace {} (0 tasks)", tc.workspace_name)
    } else {
        tc.tasks
            .iter()
            .map(|t| {
                let deps = if t.depends_on.is_empty() {
                    "-".to_string()
                } else {
                    t.depends_on.join(",")
                };
                let desc = t.description.as_deref().unwrap_or("");
                let stage_tag = if t.stage_inputs {
                    "\tstage_inputs=true"
                } else {
                    ""
                };
                let tags = format!("{stage_tag}{}", grants::ls_tag(t));
                if desc.is_empty() {
                    format!("{}\tdeps=[{}]\tcache={}{tags}", t.name, deps, t.cache)
                } else {
                    format!(
                        "{}\tdeps=[{}]\tcache={}{tags}\t{}",
                        t.name, deps, t.cache, desc
                    )
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    Ok(Output::new(data, human))
}

fn resolve_task_workspace(
    home: &Home,
    host: &Host<'_>,
    in_session: Option<&str>,
    cwd: &Path,
) -> Result<TaskContext> {
    let context = resolve_context(home, host, in_session, cwd)?;
    if let Some(rec) = &context.session {
        if rec.workspace.is_empty() {
            return Err(Error::usage(
                "workspace.no_workspace",
                format!("session {} is not bound to a workspace", rec.id),
            ));
        }
        let ws = Workspaces::new(home, host).load(&rec.workspace)?;
        let ws_root = host
            .fs
            .canonicalize(&context.worktree)
            .unwrap_or_else(|_| context.worktree.clone());
        let wt_toml = ws_root.join("xqua.toml");
        let (tasks, ws_build_read_patch) = match host.fs.read(&wt_toml) {
            Ok(bytes) => {
                let text = std::str::from_utf8(&bytes).map_err(|_| {
                    Error::operational("workspace.utf8", "xqua.toml is not valid UTF-8")
                })?;
                let cfg = xqua_workspace::parse_toml(text)?;
                (cfg.tasks, cfg.build.read_patch)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (ws.tasks, ws.build.read_patch),
            Err(e) => return Err(Error::from_io("workspace.read", e)),
        };
        let mut protected_globs = rec.protected_globs.clone();
        protected_globs.extend(rec.law_globs.iter().cloned());
        return Ok(TaskContext {
            workspace_name: ws.name,
            ws_root,
            config_root: ws.root,
            tasks,
            protected_globs,
            ws_build_read_patch,
            context,
        });
    }

    let mut dir = host
        .fs
        .canonicalize(cwd)
        .unwrap_or_else(|_| cwd.to_path_buf());
    loop {
        let candidate = dir.join("xqua.toml");
        if host
            .fs
            .is_symlink(&candidate)
            .map_err(|e| Error::from_io("workspace.read", e))?
        {
            return Err(Error::operational(
                "workspace.invalid_schema",
                format!("{} must not be a symlink", candidate.display()),
            ));
        }
        match host.fs.read(&candidate) {
            Ok(bytes) => {
                let text = std::str::from_utf8(&bytes).map_err(|_| {
                    Error::operational("workspace.utf8", "xqua.toml is not valid UTF-8")
                })?;
                let cfg = xqua_workspace::parse_toml(text)?;
                let mut protected_globs = cfg.scope.protected;
                protected_globs.extend(cfg.laws.paths);
                return Ok(TaskContext {
                    workspace_name: cfg.name,
                    ws_root: dir.clone(),
                    config_root: dir,
                    tasks: cfg.tasks,
                    protected_globs,
                    ws_build_read_patch: cfg.build.read_patch,
                    context,
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !dir.pop() {
                    break;
                }
            }
            Err(e) => return Err(Error::from_io("workspace.read", e)),
        }
    }

    Err(Error::usage(
        "workspace.no_workspace",
        "no active session workspace or xqua.toml found",
    ))
}

/// Give each native task that builds a wave of its own, after the others of its
/// wave. Windows and macOS need this: there `xqua` writes build output or makes
/// sandbox rules by path, so no other task may change the workspace meanwhile.
fn isolate_native_builds(waves: Vec<Vec<&TaskSpec>>) -> Vec<Vec<&TaskSpec>> {
    let builds = |task: &TaskSpec| match native::classify_task(task) {
        Lane::Native { verb, .. } => verb.builds(),
        Lane::Sandboxed { .. } => false,
    };
    let mut out = Vec::new();
    for wave in waves {
        let (alone, others): (Vec<_>, Vec<_>) = wave.into_iter().partition(|task| builds(task));
        out.extend([others].into_iter().filter(|wave| !wave.is_empty()));
        out.extend(alone.into_iter().map(|task| vec![task]));
    }
    out
}

/// Partition the reachable dependency closure of `root_name` into topological
/// `WAIT` waves (`wave 0` leaves .. `wave k` root), sorted deterministically by
/// task name within each wave.
pub(crate) fn build_waves<'a>(
    tasks: &'a [TaskSpec],
    root_name: &str,
) -> Result<Vec<Vec<&'a TaskSpec>>> {
    let mut by_name: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, t) in tasks.iter().enumerate() {
        by_name.insert(t.name.as_str(), idx);
    }
    let Some(&root_idx) = by_name.get(root_name) else {
        return Err(Error::usage(
            "task.unknown_task",
            format!("unknown task {root_name:?}"),
        ));
    };

    let mut closure_set = BTreeSet::new();
    let mut stack = vec![root_idx];
    while let Some(idx) = stack.pop() {
        if closure_set.insert(idx) {
            for dep in &tasks[idx].depends_on {
                let Some(&dep_idx) = by_name.get(dep.as_str()) else {
                    return Err(Error::operational(
                        "workspace.task_unknown_dep",
                        format!("task {} depends on unknown task {dep}", tasks[idx].name),
                    ));
                };
                stack.push(dep_idx);
            }
        }
    }

    let mut in_deg: BTreeMap<usize, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &idx in &closure_set {
        let mut uniq_deps = BTreeSet::new();
        for dep in &tasks[idx].depends_on {
            let dep_idx = by_name[dep.as_str()];
            if dep_idx == idx {
                return Err(Error::operational(
                    "workspace.task_cycle",
                    format!("task {} depends on itself", tasks[idx].name),
                ));
            }
            if uniq_deps.insert(dep_idx) {
                dependents.entry(dep_idx).or_default().push(idx);
            }
        }
        in_deg.insert(idx, uniq_deps.len());
    }

    let mut current: Vec<usize> = in_deg
        .iter()
        .filter_map(|(&idx, &deg)| (deg == 0).then_some(idx))
        .collect();
    current.sort_by(|&a, &b| tasks[a].name.cmp(&tasks[b].name));

    let mut waves = Vec::new();
    let mut placed = 0usize;
    while !current.is_empty() {
        placed += current.len();
        let wave_specs: Vec<&'a TaskSpec> = current.iter().map(|&idx| &tasks[idx]).collect();
        waves.push(wave_specs);

        let mut next = Vec::new();
        for idx in current {
            if let Some(children) = dependents.get(&idx) {
                for &child in children {
                    if let Some(deg) = in_deg.get_mut(&child) {
                        *deg -= 1;
                        if *deg == 0 {
                            next.push(child);
                        }
                    }
                }
            }
        }
        next.sort_by(|&a, &b| tasks[a].name.cmp(&tasks[b].name));
        current = next;
    }

    if placed != closure_set.len() {
        return Err(Error::operational(
            "workspace.task_cycle",
            "task dependency graph contains a cycle",
        ));
    }

    Ok(waves)
}

/// Parse CLI `--param K=V` pairs, failing on bad syntax, NUL bytes, or
/// duplicate keys.
pub(crate) fn resolve_cli_params(raw_params: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for raw in raw_params {
        if raw.as_bytes().contains(&0) {
            return Err(Error::usage(
                "task.bad_param",
                "parameter must not contain NUL bytes",
            ));
        }
        let Some((key, val)) = raw.split_once('=') else {
            return Err(Error::usage(
                "task.bad_param",
                format!("parameter {raw:?} must have form K=V"),
            ));
        };
        if key.is_empty() {
            return Err(Error::usage(
                "task.bad_param",
                format!("parameter {raw:?} has an empty key"),
            ));
        }
        if map.contains_key(key) {
            return Err(Error::usage(
                "task.duplicate_param",
                format!("duplicate parameter {key:?}"),
            ));
        }
        map.insert(key.to_string(), val.to_string());
    }
    Ok(map)
}

fn resolve_closure_params(
    closure: &[&TaskSpec],
    provided: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, RenderedTask>> {
    for key in provided.keys() {
        let declared = closure
            .iter()
            .any(|t| t.params.iter().any(|p| &p.name == key));
        if !declared {
            return Err(Error::usage(
                "task.unknown_param",
                format!("parameter {key:?} is not declared by any task in closure"),
            ));
        }
    }

    let mut rendered_by_task = BTreeMap::new();
    for &task in closure {
        let mut resolved = BTreeMap::new();
        for p in &task.params {
            let val = if let Some(raw) = provided.get(&p.name) {
                validate_task_param_value(p, raw)?
            } else if let Some(def) = &p.default {
                def.clone()
            } else {
                return Err(Error::usage(
                    "task.missing_param",
                    format!("task {} requires parameter {}", task.name, p.name),
                ));
            };
            resolved.insert(p.name.clone(), val);
        }

        let mut argv = Vec::with_capacity(task.argv.len());
        for arg in &task.argv {
            let r = render_task_template(arg, &resolved)?;
            if r.as_bytes().contains(&0) {
                return Err(Error::usage(
                    "task.bad_param",
                    format!("task {} rendered NUL byte in argv", task.name),
                ));
            }
            argv.push(r);
        }
        if argv.is_empty() || argv[0].is_empty() {
            return Err(Error::usage(
                "task.bad_param",
                format!("task {} rendered empty program argv[0]", task.name),
            ));
        }

        let mut env = BTreeMap::new();
        for (k, v) in &task.env {
            let r = render_task_template(v, &resolved)?;
            if r.as_bytes().contains(&0) {
                return Err(Error::usage(
                    "task.bad_param",
                    format!("task {} rendered NUL byte in env {k}", task.name),
                ));
            }
            env.insert(k.clone(), r);
        }

        let cwd_str = match &task.cwd {
            Some(c) => render_task_template(c, &resolved)?,
            None => ".".to_string(),
        };
        if cwd_str.is_empty()
            || cwd_str.starts_with('/')
            || cwd_str.contains('\\')
            || cwd_str.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(Error::usage(
                "task.bad_param",
                format!(
                    "task {} rendered invalid cwd {:?}: must be non-empty relative path without control chars",
                    task.name, cwd_str
                ),
            ));
        }
        let cwd_rel = RelPath::parse(&cwd_str).map_err(|e| {
            Error::usage(
                "task.bad_param",
                format!(
                    "task {} rendered invalid cwd {:?}: {}",
                    task.name, cwd_str, e.message
                ),
            )
        })?;

        let mut output_rels = Vec::with_capacity(task.outputs.len());
        for out in &task.outputs {
            let trimmed = out.strip_suffix('/').unwrap_or(out);
            output_rels.push(RelPath::parse(trimmed)?);
        }

        rendered_by_task.insert(
            task.name.clone(),
            RenderedTask {
                argv,
                env,
                cwd_str,
                cwd_rel,
                output_rels,
            },
        );
    }

    Ok(rendered_by_task)
}

fn check_declared_protected_outputs(
    closure: &[&TaskSpec],
    protected_globs: &[String],
) -> Result<()> {
    if protected_globs.is_empty() {
        return Ok(());
    }
    let mut hits = Vec::new();
    for &task in closure {
        for out in &task.outputs {
            let trimmed = out.strip_suffix('/').unwrap_or(out);
            let dir_form = format!("{trimmed}/");
            if protected_globs
                .iter()
                .any(|g| glob_match(g, trimmed) || glob_match(g, &dir_form))
            {
                hits.push(out.clone());
            }
        }
    }
    if !hits.is_empty() {
        hits.sort();
        hits.dedup();
        return Err(Error::invariant(
            "task.protected_output",
            format!(
                "declared task outputs match [scope].protected: {}",
                hits.join(", ")
            ),
        )
        .with_detail_list("paths", hits));
    }
    Ok(())
}

fn collect_closure_secrets(
    closure: &[&TaskSpec],
) -> Result<(BTreeMap<String, String>, Vec<String>)> {
    let mut names = BTreeSet::new();
    for &task in closure {
        for s in &task.secrets {
            names.insert(s.clone());
        }
    }
    let mut secret_map = BTreeMap::new();
    for name in names {
        let val = std::env::var(&name).map_err(|_| {
            Error::usage(
                "task.missing_secret",
                format!("required secret environment variable {name} is not set"),
            )
        })?;
        secret_map.insert(name, val);
    }
    let mut redact_values: Vec<String> = secret_map
        .values()
        .filter(|v| !v.is_empty())
        .cloned()
        .collect();
    redact_values.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    redact_values.dedup();
    Ok((secret_map, redact_values))
}

fn validate_jobs(requested: Option<u32>, config_max: u32) -> Result<u32> {
    match requested {
        Some(0) => Err(Error::usage(
            "task.bad_jobs",
            "jobs must be between 1 and 256",
        )),
        Some(n) if n > MAX_TASK_JOBS => Err(Error::usage(
            "task.bad_jobs",
            format!("jobs {n} exceeds maximum 256"),
        )),
        Some(n) => Ok(n),
        None => Ok(config_max.clamp(1, MAX_TASK_JOBS)),
    }
}

/// Sliding-tail secret redactor buffering stdout/stderr independently up to
/// `budget` bytes AFTER scrubbing exact secret matches across chunk
/// boundaries.
struct StreamRedactor {
    pending: Vec<u8>,
    out: Vec<u8>,
    truncated: bool,
    budget: usize,
}

impl StreamRedactor {
    fn new(budget: usize) -> Self {
        Self {
            pending: Vec::new(),
            out: Vec::new(),
            truncated: false,
            budget,
        }
    }

    fn push(&mut self, bytes: &[u8], secrets: &[String]) {
        if self.out.len() >= self.budget && self.truncated {
            return;
        }
        self.pending.extend_from_slice(bytes);
        self.drain(false, secrets);
    }

    fn finish(&mut self, secrets: &[String]) {
        if !(self.out.len() >= self.budget && self.truncated) {
            self.drain(true, secrets);
        }
        self.pending.clear();
    }

    fn reset(&mut self) {
        self.pending.clear();
        self.out.clear();
        self.truncated = false;
    }

    fn drain(&mut self, final_flush: bool, secrets: &[String]) {
        let max_len = secrets.first().map_or(0, String::len);
        let mut i = 0usize;
        while i < self.pending.len() {
            if max_len > 0 {
                if let Some(matched) = secrets
                    .iter()
                    .find(|s| self.pending[i..].starts_with(s.as_bytes()))
                {
                    self.push_out(b"[REDACTED]");
                    i += matched.len();
                    continue;
                }
                if !final_flush && self.pending.len() - i < max_len {
                    break;
                }
            }
            let byte = self.pending[i];
            self.push_out(&[byte]);
            i += 1;
            if self.out.len() >= self.budget && self.truncated {
                i = self.pending.len();
                break;
            }
        }
        self.pending.drain(..i);
    }

    fn push_out(&mut self, bytes: &[u8]) {
        if self.out.len() < self.budget {
            let room = self.budget - self.out.len();
            let take = bytes.len().min(room);
            self.out.extend_from_slice(&bytes[..take]);
            if take < bytes.len() {
                self.truncated = true;
            }
        } else if !bytes.is_empty() {
            self.truncated = true;
        }
    }
}

struct RedactingBufferState {
    secrets: Vec<String>,
    stdout: StreamRedactor,
    stderr: StreamRedactor,
}

impl RedactingBufferState {
    fn new(secrets: Vec<String>, budget: usize) -> Self {
        Self {
            secrets,
            stdout: StreamRedactor::new(budget),
            stderr: StreamRedactor::new(budget),
        }
    }

    fn push(&mut self, stream: Stream, bytes: &[u8]) {
        match stream {
            Stream::Stdout => self.stdout.push(bytes, &self.secrets),
            Stream::Stderr => self.stderr.push(bytes, &self.secrets),
        }
    }

    fn finish(&mut self) {
        self.stdout.finish(&self.secrets);
        self.stderr.finish(&self.secrets);
    }

    fn reset(&mut self) {
        self.stdout.reset();
        self.stderr.reset();
    }
}

struct RedactingBufferSink {
    state: Arc<Mutex<RedactingBufferState>>,
}

impl RedactingBufferSink {
    fn new(secrets: Vec<String>, budget: usize) -> (Self, Arc<Mutex<RedactingBufferState>>) {
        let state = Arc::new(Mutex::new(RedactingBufferState::new(secrets, budget)));
        (
            Self {
                state: Arc::clone(&state),
            },
            state,
        )
    }
}

impl Sink for RedactingBufferSink {
    fn data(&mut self, stream: Stream, bytes: &[u8]) {
        if let Ok(mut guard) = self.state.lock() {
            guard.push(stream, bytes);
        }
    }
}

fn scrub_bytes_slice(bytes: &[u8], secrets: &[String], budget: usize) -> Vec<u8> {
    let mut redactor = StreamRedactor::new(budget);
    redactor.push(bytes, secrets);
    redactor.finish(secrets);
    redactor.out
}

/// Cancels a token when this process is asked to end, until it is dropped.
pub(crate) struct SignalBridge {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl SignalBridge {
    /// A token for a run that otherwise leaves signals to the system. `None`
    /// unless something in this process already turned them into a flag, for
    /// example an earlier gate of the same queue step.
    pub(crate) fn if_installed() -> Option<(CancelToken, Self)> {
        xqua_os::termination_flag_installed().then(|| {
            let cancel = CancelToken::new();
            (cancel.clone(), Self::new(cancel))
        })
    }

    pub(crate) fn new(cancel: CancelToken) -> Self {
        if xqua_os::termination_requested() {
            cancel.cancel();
        }
        let stop = Arc::new(AtomicBool::new(false));
        let poll_stop = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !poll_stop.load(Ordering::SeqCst) {
                if xqua_os::termination_requested() {
                    cancel.cancel();
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        Self {
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for SignalBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct WorkerPanicGuard<'a> {
    armed: bool,
    cancel: &'a CancelToken,
}

impl Drop for WorkerPanicGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.cancel.cancel();
        }
    }
}

#[derive(Clone)]
struct TaskExecutionResult {
    name: String,
    json_entry: Value,
    exit: i32,
    cancelled: bool,
    output_tree: String,
    executed_without_output_tree: bool,
    redacted_stdout: Vec<u8>,
    redacted_stderr: Vec<u8>,
    streamed_live: bool,
    why_rerun: Option<WhyRerunEntry>,
}

fn validate_secret_env_names(names: &[String]) -> Result<()> {
    for name in names {
        if name.is_empty()
            || name.contains('=')
            || name.as_bytes().contains(&0)
            || name.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(Error::usage(
                "task.bad_secret_env",
                format!("invalid --secret-env variable name {name:?}"),
            ));
        }
    }
    Ok(())
}

/// Execute `task run` rooted at `cwd`.
pub fn run_task_in(
    home: &Home,
    host: &Host<'_>,
    req: TaskRunRequest<'_>,
    cwd: &Path,
) -> Result<TaskRunDetail> {
    run_task_in_with_secrets(home, host, req, &[], cwd)
}

fn run_task_in_with_secrets(
    home: &Home,
    host: &Host<'_>,
    req: TaskRunRequest<'_>,
    extra_secrets: &[String],
    cwd: &Path,
) -> Result<TaskRunDetail> {
    validate_secret_env_names(extra_secrets)?;
    let req = TaskRunRequest {
        // The key of a task does not cover `stage_inputs` or its sandbox: for a
        // gate, every task executes.
        no_cache: req.no_cache || crate::run::is_gate_command(),
        ..req
    };
    let mut tc = resolve_task_workspace(home, host, req.in_session, cwd)?;
    if !extra_secrets.is_empty()
        && let Some(target) = tc.tasks.iter_mut().find(|t| t.name == req.name)
    {
        for name in extra_secrets {
            if !target.secrets.contains(name) {
                target.secrets.push(name.clone());
            }
        }
    }
    let tc = tc;
    let mut waves = build_waves(&tc.tasks, req.name)?;
    if cfg!(any(windows, target_os = "macos")) {
        waves = isolate_native_builds(waves);
    }
    let closure: Vec<&TaskSpec> = waves.iter().flat_map(|w| w.iter().copied()).collect();
    let rendered = resolve_closure_params(&closure, &req.params)?;
    check_declared_protected_outputs(&closure, &tc.protected_globs)?;
    // The tasks stay in memory, so this check holds for the whole run.
    let asks: Vec<Ask> = closure
        .iter()
        .filter_map(|task| Ask::of_task(task))
        .collect();
    let dirs = [tc.ws_root.clone(), tc.config_root.clone()];
    grants::require_consent(home, host, &tc.context, &dirs, &tc.config_root, &asks)?;
    // Every request in the closure is checked before the first task starts. A task
    // that has one is checked again just before it starts.
    let mut requested = Vec::new();
    let mut granted: BTreeMap<&str, PathGrants> = BTreeMap::new();
    for &task in &closure {
        let r = &rendered[&task.name];
        let asks = TaskGrants::of(task, &r.argv, &r.env)?;
        requested.extend(grants::event_entries(&task.name, &asks));
        if let Some(found) = check_task_grants(home, host, &tc, &asks)? {
            granted.insert(&task.name, found);
        }
    }
    let (secret_map, redact_values) = collect_closure_secrets(&closure)?;

    let config = home.config(host)?;
    let remote_resolved = crate::remote::resolve_remote(
        home,
        host,
        Some(&tc.context),
        &tc.ws_root,
        &config,
        crate::remote::RemoteFlags {
            no_remote: req.no_remote,
            remote_require: req.remote_require,
        },
    )?;
    let remote_adapter = crate::remote::open_remote_adapter(&remote_resolved)?;
    // Every native command is checked before the first task starts, and again just
    // before it starts itself.
    let mut natives: BTreeMap<&str, NativeVerb> = BTreeMap::new();
    for &task in &closure {
        match native::classify_task(task) {
            Lane::Native { verb, ceiling } => {
                let rendered = &rendered[&task.name];
                check_native(
                    home,
                    host,
                    &tc,
                    task,
                    rendered,
                    (verb, ceiling),
                    &req,
                    &remote_resolved,
                )?;
                natives.insert(&task.name, verb);
            }
            Lane::Sandboxed { note } => {
                if let Some(note) = note {
                    eprintln!("{note}");
                }
            }
        }
    }
    let budget = Budget::for_jobs(&config, req.jobs);
    let jobs = validate_jobs(req.jobs, budget.max_jobs())?;

    if req.dry_run {
        let mut wave_json = Vec::with_capacity(waves.len());
        for (w_idx, wave) in waves.iter().enumerate() {
            let mut tasks_json = Vec::with_capacity(wave.len());
            for &t in wave {
                let r = &rendered[&t.name];
                let cached = t.is_cacheable();
                let mut entry = json!({
                    "name": t.name,
                    "mode": if natives.contains_key(t.name.as_str()) {
                        "native"
                    } else if cached {
                        "cached"
                    } else {
                        "ephemeral"
                    },
                    "argv": r.argv,
                    "cwd": r.cwd_str,
                    "depends_on": t.depends_on,
                    "outputs": t.outputs,
                    "stage_inputs": t.stage_inputs,
                    "sandbox": t.sandbox.as_str(),
                    "network": t.network,
                    "read_patch": req.read_patch.or(t.read_patch).or(tc.ws_build_read_patch).unwrap_or(config.build_read_patch).as_str(),
                    "state": "dry_run",
                });
                if let Some(found) = granted.get(t.name.as_str()) {
                    let predicted = sandbox_enforced(t.sandbox, t.network);
                    entry["path_grants"] = grants::predicted_json(found, predicted);
                }
                tasks_json.push(entry);
            }
            wave_json.push(json!({
                "wave": w_idx,
                "tasks": tasks_json,
            }));
        }
        let mut data = json!({
            "task": req.name,
            "dry_run": true,
            "exit": 0,
            "waves": wave_json,
        });
        crate::remote::insert_unapproved(&mut data, remote_resolved.unapproved.as_ref());
        let human = format!(
            "task={} dry_run=true waves={} jobs={jobs}",
            req.name,
            waves.len()
        );
        return Ok(TaskRunDetail {
            data,
            human,
            exit: 0,
            primary_stderr_excerpt: None,
        });
    }

    drop(granted);
    if req.remote_require {
        for (name, verb) in &natives {
            native::note_no_remote(name, *verb);
        }
    }
    xqua_os::install_termination_flag();
    let cancel = CancelToken::new();
    let _signal_bridge = SignalBridge::new(cancel.clone());

    let actor = actor_for(&tc.context);
    let subject = subject_for(&tc.context);
    let home_req = home.renew_lock_deadline(host.clock.mono_ns());
    let events = EventLog::new(&home_req, host);
    let mut body = json!({"task": req.name, "waves": waves.len()});
    if !requested.is_empty() {
        body["path_grants"] = Value::Array(requested);
    }
    events
        .append("task.requested", actor.clone(), subject.clone(), body)
        .map_err(|error| {
            Error::operational(
                "event.append_failed",
                format!("task aborted, requested event failed: {}", error.message),
            )
        })?;

    let session_id = tc
        .context
        .session
        .as_ref()
        .map(|s| s.id.clone())
        .unwrap_or_else(|| "cli".to_string());
    let mut dep_output_trees: BTreeMap<String, String> = BTreeMap::new();
    let mut dep_no_output_tree: BTreeSet<String> = BTreeSet::new();
    let mut wave_json = Vec::with_capacity(waves.len());
    let mut why_rerun_entries: Vec<WhyRerunEntry> = Vec::new();
    let mut final_exit = 0i32;
    let mut primary_excerpt: Option<(String, usize)> = None;
    let mut fatal_err: Option<Error> = None;

    let has_cacheable = closure
        .iter()
        .any(|t| t.is_cacheable() && !natives.contains_key(t.name.as_str()));
    let use_daemon = if remote_adapter.is_some() {
        false
    } else if has_cacheable {
        if req.allow_daemon_auto_start {
            matches!(
                xqua_daemon::ensure_auto(home, &config),
                xqua_daemon::DaemonAvailability::Ready
            )
        } else {
            !matches!(
                xqua_daemon::auto_start_policy(&config),
                xqua_daemon::DaemonPolicy::DisabledByEnv { .. }
            ) && xqua_daemon::is_running(home)
                && xqua_daemon::status(home)
                    .is_ok_and(|s| s.running && s.version == env!("CARGO_PKG_VERSION"))
        }
    } else {
        false
    };

    'waves: for (w_idx, wave) in waves.iter().enumerate() {
        if cancel.is_cancelled() || xqua_os::termination_requested() {
            final_exit = 130;
            break;
        }
        let wave_home = home.renew_lock_deadline(host.clock.mono_ns());
        let wave_len = wave.len();
        let workers = jobs.min(wave_len as u32).max(1) as usize;
        let queue = Mutex::new((0..wave_len).collect::<VecDeque<usize>>());
        let results: Mutex<Vec<Option<Result<TaskExecutionResult>>>> =
            Mutex::new(vec![None; wave_len]);

        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    loop {
                        if cancel.is_cancelled() {
                            break;
                        }
                        let next_idx = match queue.lock() {
                            Ok(mut q) => q.pop_front(),
                            Err(_) => break,
                        };
                        let Some(idx) = next_idx else {
                            break;
                        };
                        let task = wave[idx];
                        let task_rendered = &rendered[&task.name];
                        let res = run_worker_guarded(
                            &wave_home,
                            host,
                            &tc,
                            task,
                            task_rendered,
                            wave_len,
                            &req,
                            &budget,
                            config.build_read_patch,
                            &session_id,
                            &actor,
                            &subject,
                            &secret_map,
                            &redact_values,
                            &dep_output_trees,
                            &dep_no_output_tree,
                            &cancel,
                            use_daemon,
                            remote_adapter.clone(),
                            &remote_resolved,
                        );
                        let trigger_cancel = match &res {
                            Ok(r) => r.exit != 0,
                            Err(_) => true,
                        };
                        if trigger_cancel {
                            cancel.cancel();
                        }
                        if let Ok(mut guard) = results.lock() {
                            guard[idx] = Some(res);
                        }
                    }
                });
            }
        });

        let slots = results
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut tasks_json = Vec::new();
        let mut wave_primary_err: Option<Error> = None;
        let mut wave_cancelled_err: Option<Error> = None;
        let mut wave_primary_exit: Option<(i32, Option<(String, usize)>)> = None;
        let mut wave_had_cancelled = false;

        for slot in slots.into_iter().flatten() {
            match slot {
                Ok(done) => {
                    if !done.streamed_live {
                        flush_redacted_output(
                            req.json,
                            &done.redacted_stdout,
                            &done.redacted_stderr,
                        );
                    }
                    if done.exit == 0 {
                        if !done.output_tree.is_empty() {
                            dep_output_trees.insert(done.name.clone(), done.output_tree.clone());
                        }
                        if done.executed_without_output_tree {
                            dep_no_output_tree.insert(done.name.clone());
                        }
                    } else if done.cancelled {
                        wave_had_cancelled = true;
                    } else if wave_primary_exit.is_none() {
                        let ex = excerpt_from_redacted(
                            &done.redacted_stderr,
                            &done.redacted_stdout,
                            req.excerpt_budget,
                        );
                        wave_primary_exit = Some((done.exit, ex));
                    }
                    tasks_json.push(done.json_entry);
                    if let Some(entry) = done.why_rerun {
                        why_rerun_entries.push(entry);
                    }
                }
                Err(err) => {
                    if err.code == xqua_build::RUN_CANCELLED {
                        wave_had_cancelled = true;
                        if wave_cancelled_err.is_none() {
                            wave_cancelled_err = Some(err);
                        }
                    } else if wave_primary_err.is_none() {
                        wave_primary_err = Some(err);
                    }
                }
            }
        }

        if !tasks_json.is_empty() {
            wave_json.push(json!({
                "wave": w_idx,
                "tasks": tasks_json,
            }));
        }

        if let Some(err) = wave_primary_err {
            fatal_err = Some(err);
            break 'waves;
        }
        if let Some((exit_code, ex)) = wave_primary_exit {
            final_exit = exit_code;
            primary_excerpt = ex;
            break 'waves;
        }
        if wave_had_cancelled || wave_cancelled_err.is_some() {
            final_exit = 130;
            break 'waves;
        }
    }

    let home_end = home.renew_lock_deadline(host.clock.mono_ns());
    let events = EventLog::new(&home_end, host);
    if let Some(ref adapter) = remote_adapter {
        for (code, message) in adapter.take_warnings() {
            let kind = if code == "remote.hash_mismatch" || code == "remote.corrupt" {
                "remote.hash_mismatch"
            } else {
                "remote.degraded"
            };
            let _ = events.append(
                kind,
                actor.clone(),
                subject.clone(),
                json!({"task": req.name, "code": code, "message": message}),
            );
        }
    }
    if let Some(err) = fatal_err {
        let _ = events.append(
            "task.failed",
            actor,
            subject,
            json!({"task": req.name, "code": err.code, "exit": err.exit}),
        );
        return Err(err);
    }

    if final_exit == 0 {
        events
            .append(
                "task.completed",
                actor,
                subject,
                json!({"task": req.name, "exit": 0, "waves": waves.len()}),
            )
            .map_err(crate::output::event_after_change)?;
    } else {
        events
            .append(
                "task.failed",
                actor,
                subject,
                json!({"task": req.name, "exit": final_exit}),
            )
            .map_err(crate::output::event_after_change)?;
    }

    let mut data = json!({
        "task": req.name,
        "dry_run": false,
        "exit": final_exit,
        "waves": wave_json,
    });
    if let Some(ref adapter) = remote_adapter
        && let Some(map) = data.as_object_mut()
    {
        map.insert("remote".to_string(), json!(adapter.stats_snapshot()));
    }
    crate::remote::insert_unapproved(&mut data, remote_resolved.unapproved.as_ref());
    if req.why_rerun
        && let Some(map) = data.as_object_mut()
    {
        map.insert("why_rerun".to_string(), json!(why_rerun_entries));
    }
    let human = format!(
        "task={} exit={} waves={}",
        req.name,
        final_exit,
        wave_json.len()
    );
    Ok(TaskRunDetail {
        data,
        human,
        exit: final_exit,
        primary_stderr_excerpt: primary_excerpt,
    })
}

/// Check everything that one task requests, and return the grants for its own
/// sandbox.
fn check_task_grants(
    home: &Home,
    host: &Host<'_>,
    tc: &TaskContext,
    asks: &TaskGrants,
) -> Result<Option<PathGrants>> {
    if asks.is_empty() {
        return Ok(None);
    }
    let dirs = [tc.ws_root.clone(), tc.config_root.clone()];
    let roots = grants::Roots::find(home, host, &tc.context, &dirs)?;
    grants::resolve_requested(home, host, &roots, &tc.config_root, &asks.typed)?;
    grants::resolve_requested(home, host, &roots, &tc.config_root, &asks.own)
}

/// Check a native task as it would run now.
#[allow(clippy::too_many_arguments)]
fn check_native(
    home: &Home,
    host: &Host<'_>,
    tc: &TaskContext,
    task: &TaskSpec,
    rendered: &RenderedTask,
    (verb, ceiling): (NativeVerb, NativeCeiling),
    req: &TaskRunRequest<'_>,
    remote: &crate::remote::ResolvedRemote,
) -> Result<NativeCommand> {
    native::check(
        home,
        host,
        verb,
        ceiling,
        &NativeRequest {
            rendered: &rendered.argv,
            ws_root: &tc.ws_root,
            cwd: &tc.ws_root.join(rendered.cwd_rel.as_str()),
            read_patch: req.read_patch.or(task.read_patch),
            remote,
            flags: crate::remote::RemoteFlags {
                no_remote: req.no_remote,
                remote_require: req.remote_require,
            },
            allow_daemon: req.allow_daemon_auto_start,
            lock_timeout: crate::lock_wait::explicit(),
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn run_worker_guarded(
    home: &Home,
    host: &Host<'_>,
    tc: &TaskContext,
    task: &TaskSpec,
    rendered: &RenderedTask,
    wave_len: usize,
    req: &TaskRunRequest<'_>,
    budget: &Budget,
    config_read_patch: ReadPatchMode,
    session_id: &str,
    actor: &xqua_record::Actor,
    subject: &xqua_record::Subject,
    secret_map: &BTreeMap<String, String>,
    redact_values: &[String],
    dep_output_trees: &BTreeMap<String, String>,
    dep_no_output_tree: &BTreeSet<String>,
    cancel: &CancelToken,
    use_daemon: bool,
    remote_adapter: Option<Arc<crate::remote::CliRemoteAdapter>>,
    remote_resolved: &crate::remote::ResolvedRemote,
) -> Result<TaskExecutionResult> {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut guard = WorkerPanicGuard {
            armed: true,
            cancel,
        };
        // `ceiling: no limit on the attempts, as for the gate itself, revisit: a
        // no-attach mode in the scheduler`.
        let res = loop {
            let attempt = execute_single_task(
                home,
                host,
                tc,
                task,
                rendered,
                wave_len,
                req,
                budget,
                config_read_patch,
                session_id,
                actor,
                subject,
                secret_map,
                redact_values,
                dep_output_trees,
                dep_no_output_tree,
                cancel,
                use_daemon,
                remote_adapter.clone(),
                remote_resolved,
            );
            if let Some(res) = attempt.transpose() {
                break res;
            }
        };
        guard.armed = false;
        res
    }));
    match outcome {
        Ok(res) => res,
        Err(_) => {
            cancel.cancel();
            Err(Error::invariant(
                "task.worker_panic",
                format!("worker panicked while running task {}", task.name),
            ))
        }
    }
}

/// Run one task once. `None`: a gate attached to a run that is not its own, and
/// has to try again.
#[allow(clippy::too_many_arguments)]
fn execute_single_task(
    home: &Home,
    host: &Host<'_>,
    tc: &TaskContext,
    task: &TaskSpec,
    rendered: &RenderedTask,
    wave_len: usize,
    req: &TaskRunRequest<'_>,
    budget: &Budget,
    config_read_patch: ReadPatchMode,
    session_id: &str,
    actor: &xqua_record::Actor,
    subject: &xqua_record::Subject,
    secret_map: &BTreeMap<String, String>,
    redact_values: &[String],
    dep_output_trees: &BTreeMap<String, String>,
    dep_no_output_tree: &BTreeSet<String>,
    cancel: &CancelToken,
    use_daemon: bool,
    remote_adapter: Option<Arc<crate::remote::CliRemoteAdapter>>,
    remote_resolved: &crate::remote::ResolvedRemote,
) -> Result<Option<TaskExecutionResult>> {
    let use_cache = task.is_cacheable();
    let buffer_output = wave_len > 1 || req.json || !task.secrets.is_empty();
    let cwd_abs = tc.ws_root.join(rendered.cwd_rel.as_str());

    let cap = budget.output_bytes.min(usize::MAX as u64) as usize;
    let (sink_box, sink_state): (Box<dyn Sink>, Option<Arc<Mutex<RedactingBufferState>>>) =
        if buffer_output {
            let (sink, state) = RedactingBufferSink::new(redact_values.to_vec(), cap);
            (Box::new(sink), Some(state))
        } else {
            (Box::new(crate::run::CliSink), None)
        };

    if let Lane::Native { verb, ceiling } = native::classify_task(task) {
        let asks = TaskGrants::of(task, &rendered.argv, &rendered.env)?;
        check_task_grants(home, host, tc, &asks)?;
        let command = check_native(
            home,
            host,
            tc,
            task,
            rendered,
            (verb, ceiling),
            req,
            remote_resolved,
        )?;
        native::warn_unenforced(&format!("task {}", task.name), &command);
        let ran = native::run(home, host, *budget, &command, cancel.clone(), sink_box)?;
        return finish_uncached_task(
            home, host, tc, task, rendered, req, "native", &ran, sink_state,
        )
        .map(Some);
    }

    let mut env = default_env(&rendered.env);
    let js_ctx = resolve_js_task_context(
        home,
        host,
        &tc.ws_root,
        &cwd_abs,
        &rendered.argv,
        task.sandbox,
        &mut env,
    )?;
    let effective_argv: Vec<String> = match &js_ctx {
        Some(ctx) => ctx.argv.clone(),
        None => rendered.argv.clone(),
    };
    let tool_invoked = match &js_ctx {
        Some(ctx) => ctx.program_str.as_str(),
        None => rendered.argv[0].as_str(),
    };
    let tool = resolve_action_tool(tool_invoked, &cwd_abs, &mut env, &rendered.env)?;
    let mut sandbox = action_sandbox(&tc.ws_root, &tool.tool_path, task.sandbox, task.network);
    if let Some(ref mut sb) = sandbox {
        allow_managed_js_toolchains_ro(home, host, sb);
        if let Some(ref ctx) = js_ctx {
            for ro in &ctx.extra_ro_paths {
                if !sb.ro_paths.contains(ro) {
                    sb.ro_paths.push(ro.clone());
                }
            }
        }
    }

    let mut scheduler = Scheduler::new(home, host, *budget);
    if let Ok(exe) = std::env::current_exe() {
        scheduler = scheduler.with_supervisor(exe);
    }
    if let Some(remote) = remote_adapter {
        scheduler = scheduler.with_remote(remote);
    }

    if use_cache {
        debug_assert!(task.secrets.is_empty());
        let cas = Cas::new(home, host);
        let (inputs, input_files) =
            collect_task_inputs_with_files(home, host, &cas, &tc.ws_root, task, dep_output_trees)?;
        let any_dep_without_tree = task
            .depends_on
            .iter()
            .any(|d| dep_no_output_tree.contains(d));
        let effective_no_cache = req.no_cache || any_dep_without_tree;
        let host_label = format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS);
        let spec = ActionSpec {
            tool: tool.clone(),
            argv: effective_argv.clone(),
            cwd: rendered.cwd_rel.clone(),
            inputs,
            env,
            host: host_label.clone(),
            target: host_label,
            outputs: rendered.output_rels.clone(),
        };

        let effective_read_patch = req
            .read_patch
            .or(task.read_patch)
            .or(tc.ws_build_read_patch)
            .unwrap_or(config_read_patch);
        let action_key = scheduler.key(&spec)?.key;
        let prev_record = if req.why_rerun && !effective_no_cache {
            load_result(&cas, &action_key)?
        } else {
            None
        };
        let prev_racy = prev_record
            .as_ref()
            .is_some_and(|r| last_read_patch_racy(&cas, r));

        // Bypass daemon IPC when staging inputs or holding JS materialization locks
        // so rank-21/26/28 locks stay held in-process.
        let use_task_daemon = use_daemon && !task.stage_inputs && js_ctx.is_none();
        // `ceiling: a cached task gets no longer wait for the build lock, because it keeps a
        // job slot meanwhile, revisit: when a cached task that builds JS, Python, or Go has
        // to wait longer than 120 s`.
        let mut daemon_outcome: Option<Outcome> = None;
        if use_task_daemon {
            let mut daemon_sink = |stream: Stream, bytes: &[u8]| {
                if let Some(ref state) = sink_state {
                    if let Ok(mut guard) = state.lock() {
                        guard.push(stream, bytes);
                    }
                } else {
                    match stream {
                        Stream::Stdout => {
                            let mut out = std::io::stdout();
                            let _ = out.write_all(bytes);
                            let _ = out.flush();
                        }
                        Stream::Stderr => {
                            let mut err = std::io::stderr();
                            let _ = err.write_all(bytes);
                            let _ = err.flush();
                        }
                    }
                }
            };
            let opts = xqua_daemon::SubmitOptions {
                workdir: &tc.ws_root,
                session: session_id,
                checkout: &tc.context.checkout,
                no_cache: effective_no_cache,
                sandbox: sandbox.as_ref(),
                read_patch: Some(effective_read_patch),
                cancel: Some(cancel),
            };
            match xqua_daemon::submit_outcome(home, &spec, &opts, &mut daemon_sink) {
                Ok(outcome) => daemon_outcome = Some(outcome),
                Err(error) if xqua_daemon::is_connection_error(&error) => {
                    if let Some(ref state) = sink_state
                        && let Ok(mut guard) = state.lock()
                    {
                        guard.reset();
                    }
                    eprintln!("warning: daemon connection lost, running locally");
                }
                Err(error) => return Err(error),
            }
        }
        let mut staged_guard: Option<StagedTaskGuard> = None;
        let mut held_lock: Option<xqua_os::RankedFile> = None;
        let outcome = match daemon_outcome {
            Some(outcome) => outcome,
            None if task.stage_inputs => {
                let stage = StagedTaskGuard::create(
                    home,
                    host,
                    &action_key,
                    &tc.ws_root,
                    &input_files,
                    &rendered.cwd_rel,
                    &task.outputs,
                    &rendered.output_rels,
                )?;
                let mut base_env = BTreeMap::new();
                budget.export_unkeyed_env(&mut base_env, Some(&spec.env));
                xqua_os::env_upsert(
                    &mut base_env,
                    "XQUA_STAGE_IN",
                    stage.in_dir.to_string_lossy().into_owned(),
                );
                xqua_os::env_upsert(
                    &mut base_env,
                    "XQUA_STAGE_OUT",
                    stage.out_dir.to_string_lossy().into_owned(),
                );
                let mut staged_sandbox = staged_action_sandbox(
                    &tool.tool_path,
                    &stage.in_dir,
                    &stage.out_dir,
                    &stage.tmp_dir,
                    task.sandbox,
                    task.network,
                );
                if let Some(ref mut sb) = staged_sandbox {
                    allow_managed_js_toolchains_ro(home, host, sb);
                    if let Some(ref ctx) = js_ctx {
                        for ro in &ctx.extra_ro_paths {
                            if !sb.ro_paths.contains(ro) {
                                sb.ro_paths.push(ro.clone());
                            }
                        }
                    }
                }
                let snapshots = stage.snapshots.clone();
                let req_run = RunRequest {
                    spec: spec.clone(),
                    workdir: stage.out_dir.clone(),
                    session: session_id.to_string(),
                    checkout: tc.context.checkout.clone(),
                    no_cache: effective_no_cache,
                    cancel: Some(cancel.clone()),
                    slot_wait: SlotWait::UntilCancelled,
                    base_env,
                    scratch: Some(stage.tmp_dir.clone()),
                    inherit: Vec::new(),
                    sink: sink_box,
                    sandbox: staged_sandbox,
                    read_patch: effective_read_patch,
                    read_patch_allowed_ro: Vec::new(),
                    read_patch_root: Some(stage.in_dir.clone()),
                    crate_reads: None,
                    staged_snapshots: Some(snapshots),
                    looks: None,
                };
                staged_guard = Some(stage);
                let (outcome, lock) = scheduler.execute_holding_lock(req_run)?;
                held_lock = lock;
                outcome
            }
            None => {
                let mut base_env = BTreeMap::new();
                budget.export_unkeyed_env(&mut base_env, Some(&spec.env));
                scheduler.execute(RunRequest {
                    spec: spec.clone(),
                    workdir: tc.ws_root.clone(),
                    session: session_id.to_string(),
                    checkout: tc.context.checkout.clone(),
                    no_cache: effective_no_cache,
                    cancel: Some(cancel.clone()),
                    slot_wait: SlotWait::UntilCancelled,
                    base_env,
                    scratch: None,
                    inherit: Vec::new(),
                    sink: sink_box,
                    sandbox,
                    read_patch: effective_read_patch,
                    read_patch_allowed_ro: Vec::new(),
                    read_patch_root: None,
                    crate_reads: None,
                    staged_snapshots: None,
                    looks: None,
                })?
            }
        };

        let (mut redacted_stdout, mut redacted_stderr) = finish_sink_state(sink_state);
        drop(js_ctx);
        let replayed = outcome.is_replayed();
        // With `no_cache`, only a run in progress can be replayed. A gate does not
        // take over the run of another requester.
        if replayed && req.no_cache && crate::run::is_gate_command() {
            drop(held_lock);
            drop(staged_guard);
            return Ok(None);
        }
        let remote_origin = outcome.remote_origin().map(str::to_string);
        let record = outcome.record().clone();
        let exit = record.outcome.exit_code();
        let cancelled = matches!(record.outcome, ProcessOutcome::Cancelled);

        // If a failing cached action replayed from CAS, read its excerpt from CAS
        // (secrets is empty) and scrub through StreamRedactor.
        if exit != 0 && replayed && redacted_stderr.is_empty() && redacted_stdout.is_empty() {
            if !record.stderr_blob.is_empty()
                && let Ok(key) = BlobKey::parse(&record.stderr_blob)
                && let Ok(bytes) = cas.get_blob(&key)
            {
                redacted_stderr = scrub_bytes_slice(&bytes, redact_values, cap);
            }
            if !record.stdout_blob.is_empty()
                && let Ok(key) = BlobKey::parse(&record.stdout_blob)
                && let Ok(bytes) = cas.get_blob(&key)
            {
                redacted_stdout = scrub_bytes_slice(&bytes, redact_values, cap);
            }
        }

        let mut restored_outputs = false;
        if let Some(stage) = staged_guard.as_ref() {
            // Rank-28 lock stays held through atomic output promotion so GC
            // cannot sweep the staged directory mid-promotion.
            if matches!(record.outcome, ProcessOutcome::Exited { exit: 0 })
                && !record.output_tree.is_empty()
            {
                if replayed {
                    drop(held_lock.take());
                    restore_output_tree(
                        host,
                        &cas,
                        &tc.ws_root,
                        &record.output_tree,
                        &tc.protected_globs,
                    )?;
                    restored_outputs = true;
                } else {
                    promote_staged_outputs(
                        host,
                        &stage.out_dir,
                        &tc.ws_root,
                        &rendered.output_rels,
                        &tc.protected_globs,
                    )?;
                    drop(held_lock.take());
                    scheduler.push_remote_record(&record)?;
                }
            } else {
                drop(held_lock.take());
                if !replayed {
                    scheduler.push_remote_record(&record)?;
                }
            }
        } else if matches!(record.outcome, ProcessOutcome::Exited { exit: 0 })
            && !record.output_tree.is_empty()
        {
            if replayed {
                restore_output_tree(
                    host,
                    &cas,
                    &tc.ws_root,
                    &record.output_tree,
                    &tc.protected_globs,
                )?;
                restored_outputs = true;
            } else {
                validate_cas_output_tree(
                    &cas,
                    &tc.ws_root,
                    host.fs,
                    &record.output_tree,
                    &tc.protected_globs,
                )?;
            }
        }
        drop(held_lock);
        drop(staged_guard);

        let why_rerun = if req.why_rerun && !replayed {
            let cur_racy = last_read_patch_racy(&cas, &record);
            if effective_no_cache {
                let details = if any_dep_without_tree {
                    vec!["dep_without_output_tree".to_string()]
                } else {
                    Vec::new()
                };
                Some(WhyRerunEntry {
                    unit: task.name.clone(),
                    reason: "no_cache".to_string(),
                    details,
                    shared_hit: false,
                })
            } else if prev_racy || cur_racy {
                let hint = if !task.stage_inputs {
                    vec!["hint: set stage_inputs = true on task".to_string()]
                } else {
                    vec!["stage_inputs_unshared_fallback".to_string()]
                };
                Some(WhyRerunEntry {
                    unit: task.name.clone(),
                    reason: "racy_read".to_string(),
                    details: hint,
                    shared_hit: false,
                })
            } else if prev_record.is_none() {
                Some(WhyRerunEntry {
                    unit: task.name.clone(),
                    reason: "no_cached_result".to_string(),
                    details: Vec::new(),
                    shared_hit: false,
                })
            } else if prev_record
                .as_ref()
                .is_some_and(|p| p.read_patch_status != "verified")
            {
                Some(WhyRerunEntry {
                    unit: task.name.clone(),
                    reason: "read_patch_untraced".to_string(),
                    details: Vec::new(),
                    shared_hit: false,
                })
            } else {
                Some(WhyRerunEntry {
                    unit: task.name.clone(),
                    reason: "cache_miss".to_string(),
                    details: Vec::new(),
                    shared_hit: false,
                })
            }
        } else {
            None
        };

        let seal_home = home.renew_lock_deadline(host.clock.mono_ns());
        let evidence_id = seal_action_with_remote(
            &seal_home,
            host,
            actor,
            subject,
            &spec,
            &record,
            replayed,
            remote_origin.as_deref(),
        )?;
        let sandbox_label = if record.sandbox.is_empty() {
            "off".to_string()
        } else {
            record.sandbox.clone()
        };
        let executed_without_output_tree =
            matches!(record.outcome, ProcessOutcome::Exited { exit: 0 })
                && !task.outputs.is_empty()
                && record.output_tree.is_empty();

        let mut json_entry = json!({
            "name": task.name,
            "mode": "cached",
            "stage_inputs": task.stage_inputs,
            "exit": exit,
            "state": record.outcome.as_str(),
            "replayed": replayed,
            "restored_outputs": restored_outputs,
            "key": record.key,
            "output_tree": record.output_tree,
            "evidence": evidence_id,
            "duration_ms": record.duration_ms,
            "sandbox": sandbox_label,
            "own_loopback": record.own_loopback,
            "read_patch_status": record.read_patch_status,
            "read_patch_backend": record.read_patch_backend,
            "read_patch_blob": record.read_patch_blob,
            "read_patch_entries": record.read_patch_entries,
            "stdout_blob": record.stdout_blob,
            "stderr_blob": record.stderr_blob,
        });
        if let Some(ref origin) = remote_origin
            && let Some(map) = json_entry.as_object_mut()
        {
            map.insert("remote_replayed".to_string(), json!(true));
            map.insert("remote_origin".to_string(), json!(origin));
        }

        return Ok(Some(TaskExecutionResult {
            name: task.name.clone(),
            json_entry,
            exit,
            cancelled,
            output_tree: record.output_tree,
            executed_without_output_tree,
            redacted_stdout,
            redacted_stderr,
            streamed_live: !buffer_output,
            why_rerun,
        }));
    }

    // Ephemeral path: the task is not cacheable.
    for secret_name in &task.secrets {
        if let Some(secret_val) = secret_map.get(secret_name) {
            xqua_os::env_upsert(&mut env, secret_name, secret_val.clone());
        }
    }

    crate::lock_wait::hand_to_task(&mut env);
    budget.export_unkeyed_env(&mut env, None);

    let temp_dir = TempDirGuard::new(home, host)?;
    temp_dir.set_in(&mut env);
    let mut eph_sandbox = sandbox;
    if let Some(ref mut sb) = eph_sandbox {
        sb.rw_paths.push(temp_dir.path().to_path_buf());
    }

    let asks = TaskGrants::of(task, &rendered.argv, &rendered.env)?;
    let path_grants = check_task_grants(home, host, tc, &asks)?;
    let command = format!("task {}", task.name);
    if let Some(path_grants) = path_grants.as_ref().filter(|_| !req.json) {
        grants::announce(&command, path_grants);
    }

    let eph_res = scheduler.run_ephemeral_granted(
        EphemeralRequest {
            program: tool.tool_path,
            argv: effective_argv,
            workdir: cwd_abs,
            env,
            cancel: Some(cancel.clone()),
            sink: sink_box,
            sandbox: eph_sandbox,
            stdio: EphemeralStdio::PipedNullStdin,
        },
        path_grants.as_ref(),
    );
    drop(temp_dir);
    drop(js_ctx);
    let eph = eph_res?;
    let mut done = finish_uncached_task(
        home,
        host,
        tc,
        task,
        rendered,
        req,
        "ephemeral",
        &eph,
        sink_state,
    )?;
    if let Some(path_grants) = &path_grants {
        grants::warn_unenforced(&command, &eph.sandbox);
        done.json_entry["path_grants"] = grants::to_json(path_grants, &eph.sandbox);
    }
    Ok(Some(done))
}

struct JsTaskContext {
    _prepared: xqua_engine::js::JsPrepared,
    program_str: String,
    argv: Vec<String>,
    extra_ro_paths: Vec<PathBuf>,
}

fn allow_managed_js_toolchains_ro(home: &Home, host: &Host<'_>, policy: &mut SandboxPolicy) {
    let js_tc = home.path("toolchains/js");
    if host.fs.metadata(&js_tc).is_ok_and(|m| m.is_dir) {
        if !policy.ro_paths.contains(&js_tc) {
            policy.ro_paths.push(js_tc.clone());
        }
        if let Ok(canon) = host.fs.canonicalize(&js_tc)
            && !policy.ro_paths.contains(&canon)
        {
            policy.ro_paths.push(canon);
        }
    }
}

fn strip_node_modules_bin(arg: &str) -> Option<&str> {
    let rest = arg
        .strip_prefix("./node_modules/.bin/")
        .or_else(|| arg.strip_prefix("node_modules/.bin/"))?;
    if rest.is_empty() || rest.contains('/') || rest.contains('\\') {
        return None;
    }
    Some(rest)
}

fn is_js_script_path(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("js")
                || ext.eq_ignore_ascii_case("mjs")
                || ext.eq_ignore_ascii_case("cjs")
        })
}

fn prepend_env_path(env: &mut BTreeMap<String, String>, key: &str, dirs: &[&Path]) {
    let sep = if cfg!(windows) { ';' } else { ':' };
    let mut parts: Vec<String> = dirs
        .iter()
        .map(|d| d.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if let Some(existing) = xqua_os::env_get(env, key)
        && !existing.is_empty()
    {
        parts.push(existing.to_string());
    }
    if !parts.is_empty() {
        xqua_os::env_upsert(env, key, parts.join(&sep.to_string()));
    }
}

fn resolve_js_task_context(
    home: &Home,
    host: &Host<'_>,
    ws_root: &Path,
    cwd_abs: &Path,
    rendered_argv: &[String],
    sandbox_mode: SandboxMode,
    env: &mut BTreeMap<String, String>,
) -> Result<Option<JsTaskContext>> {
    let Some(first) = rendered_argv.first() else {
        return Ok(None);
    };
    let Ok(detected) = xqua_eco_js::discover_workspace(host, cwd_abs, Some(ws_root), None) else {
        return Ok(None);
    };
    let (Some(js_manifest), Some(lock_path)) = (&detected.js_manifest, &detected.js_lock) else {
        return Ok(None);
    };
    let Ok(lock_bytes) = host.fs.read(lock_path) else {
        return Ok(None);
    };
    let Ok(pkg_lock) = xqua_eco_js::PackageLock::parse(&lock_bytes, lock_path) else {
        return Ok(None);
    };
    let mut top_bins: BTreeMap<String, (String, String)> = BTreeMap::new();
    for pkg in pkg_lock.packages.values() {
        let Some(after_nm) = pkg.install_path.strip_prefix("node_modules/") else {
            continue;
        };
        if after_nm.contains("node_modules/") {
            continue;
        }
        for (bin_name, bin_rel) in &pkg.bin {
            top_bins
                .entry(bin_name.clone())
                .or_insert_with(|| (pkg.install_path.clone(), bin_rel.clone()));
        }
    }

    let js_dir = js_manifest
        .parent()
        .unwrap_or(detected.root.as_path())
        .to_path_buf();
    let invoked_bin = strip_node_modules_bin(first)
        .filter(|name| top_bins.contains_key(*name))
        .or_else(|| {
            top_bins
                .contains_key(first.as_str())
                .then_some(first.as_str())
        });

    let has_node_pin = first == "node" && {
        let lock_file = js_dir.join("xqua.lock");
        let root_lock = detected.root.join("xqua.lock");
        let check = |p: &Path| {
            xqua_eco_rust::xqua_lock::XquaLock::load(host, p)
                .ok()
                .flatten()
                .is_some_and(|l| l.js_pin_for("node", xqua_eco_rust::HOST_TRIPLE).is_some())
        };
        check(&lock_file) || (root_lock != lock_file && check(&root_lock))
    };

    if invoked_bin.is_none() && !has_node_pin {
        return Ok(None);
    }

    let cas = Cas::new(home, host);
    let mut opts = xqua_engine::js::JsRunOptions::new(xqua_engine::js::JsMode::Test, &js_dir);
    opts.ceiling = Some(ws_root.to_path_buf());
    opts.sandbox = sandbox_mode;
    let prepared = xqua_engine::js::prepare_js(host, home, &cas, &opts)?;

    let pinned_node = prepared.action_spec().tool.tool_path.clone();
    let pinned_node_str = pinned_node.to_string_lossy().into_owned();
    let nm_dir = prepared.nm_dir().to_path_buf();
    let nm_modules = nm_dir.join("node_modules");
    let nm_bin = nm_modules.join(".bin");

    let mut path_dirs: Vec<&Path> = Vec::new();
    if let Some(parent) = pinned_node.parent() {
        path_dirs.push(parent);
    }
    path_dirs.push(&nm_bin);
    prepend_env_path(env, "PATH", &path_dirs);
    prepend_env_path(env, "NODE_PATH", &[&nm_modules]);

    let (program_str, argv) = if let Some(bin_name) = invoked_bin {
        let (install_path, bin_rel) = &top_bins[bin_name];
        let clean_rel = bin_rel.strip_prefix("./").unwrap_or(bin_rel);
        let target_abs = nm_dir.join(install_path).join(clean_rel);
        if is_js_script_path(&target_abs) {
            let mut argv = Vec::with_capacity(rendered_argv.len() + 1);
            argv.push(pinned_node_str.clone());
            argv.push(target_abs.to_string_lossy().into_owned());
            argv.extend(rendered_argv[1..].iter().cloned());
            (pinned_node_str, argv)
        } else {
            let shim = {
                #[cfg(windows)]
                {
                    let cmd = nm_bin.join(format!("{bin_name}.cmd"));
                    if host.fs.metadata(&cmd).is_ok_and(|m| !m.is_dir) {
                        cmd
                    } else {
                        nm_bin.join(bin_name)
                    }
                }
                #[cfg(not(windows))]
                {
                    nm_bin.join(bin_name)
                }
            };
            let shim_str = shim.to_string_lossy().into_owned();
            let mut argv = Vec::with_capacity(rendered_argv.len());
            argv.push(shim_str.clone());
            argv.extend(rendered_argv[1..].iter().cloned());
            (shim_str, argv)
        }
    } else {
        let mut argv = Vec::with_capacity(rendered_argv.len());
        argv.push(pinned_node_str.clone());
        for (idx, arg) in rendered_argv[1..].iter().enumerate() {
            if idx == 0
                && let Some(bin_name) = strip_node_modules_bin(arg)
                && let Some((install_path, bin_rel)) = top_bins.get(bin_name)
            {
                let clean_rel = bin_rel.strip_prefix("./").unwrap_or(bin_rel);
                let target_abs = nm_dir.join(install_path).join(clean_rel);
                argv.push(target_abs.to_string_lossy().into_owned());
            } else {
                argv.push(arg.clone());
            }
        }
        (pinned_node_str, argv)
    };

    let extra_ro_paths = prepared.read_patch().allowed_external_ro.clone();
    Ok(Some(JsTaskContext {
        _prepared: prepared,
        program_str,
        argv,
        extra_ro_paths,
    }))
}

/// Check the declared outputs of a task that ran past the action cache, and report
/// the run as `mode`.
#[allow(clippy::too_many_arguments)]
fn finish_uncached_task(
    home: &Home,
    host: &Host<'_>,
    tc: &TaskContext,
    task: &TaskSpec,
    rendered: &RenderedTask,
    req: &TaskRunRequest<'_>,
    mode: &str,
    eph: &EphemeralOutcome,
    sink_state: Option<Arc<Mutex<RedactingBufferState>>>,
) -> Result<TaskExecutionResult> {
    let streamed_live = sink_state.is_none();
    // Read captured output EXCLUSIVELY from RedactingBufferSink, never `eph.stdout`/`eph.stderr`.
    let (redacted_stdout, redacted_stderr) = finish_sink_state(sink_state);
    let exit = eph.outcome.exit_code();
    let cancelled = matches!(eph.outcome, ProcessOutcome::Cancelled);

    let mut output_tree_hex = String::new();
    let mut executed_without_output_tree = false;

    if matches!(eph.outcome, ProcessOutcome::Exited { exit: 0 }) {
        if !task.secrets.is_empty() {
            if !rendered.output_rels.is_empty() {
                validate_ephemeral_outputs(
                    host.fs,
                    &tc.ws_root,
                    &rendered.output_rels,
                    &tc.protected_globs,
                )?;
            }
            executed_without_output_tree = true;
        } else if !rendered.output_rels.is_empty() {
            validate_ephemeral_outputs(
                host.fs,
                &tc.ws_root,
                &rendered.output_rels,
                &tc.protected_globs,
            )?;
            let cas = Cas::new(home, host);
            let hash = outputs_tree(host.fs, &cas, &tc.ws_root, &rendered.output_rels)?;
            output_tree_hex = hash.as_str().to_string();
            if output_tree_hex.is_empty() {
                executed_without_output_tree = true;
            }
        } else {
            executed_without_output_tree = true;
        }
    }

    let mut entry = Map::new();
    entry.insert("name".to_string(), json!(task.name));
    entry.insert("mode".to_string(), json!(mode));
    entry.insert("exit".to_string(), json!(exit));
    entry.insert("state".to_string(), json!(eph.outcome.as_str()));
    entry.insert("restored_outputs".to_string(), json!(false));
    entry.insert("output_tree".to_string(), json!(output_tree_hex));
    entry.insert("duration_ms".to_string(), json!(eph.duration_ms));
    entry.insert("sandbox".to_string(), json!(eph.sandbox));
    if let Some(own) = eph.own_loopback {
        entry.insert("own_loopback".to_string(), json!(own));
    }
    if exit != 0 {
        let stdout_lossy = String::from_utf8_lossy(&redacted_stdout);
        let (out_ex, _) = truncate_utf8(&stdout_lossy, req.excerpt_budget);
        if !out_ex.is_empty() {
            entry.insert("stdout_excerpt".to_string(), json!(out_ex));
        }
        let stderr_lossy = String::from_utf8_lossy(&redacted_stderr);
        let (err_ex, _) = truncate_utf8(&stderr_lossy, req.excerpt_budget);
        if !err_ex.is_empty() {
            entry.insert("stderr_excerpt".to_string(), json!(err_ex));
        }
    }

    Ok(TaskExecutionResult {
        name: task.name.clone(),
        json_entry: Value::Object(entry),
        exit,
        cancelled,
        output_tree: output_tree_hex,
        executed_without_output_tree,
        redacted_stdout,
        redacted_stderr,
        streamed_live,
        why_rerun: None,
    })
}

fn finish_sink_state(state: Option<Arc<Mutex<RedactingBufferState>>>) -> (Vec<u8>, Vec<u8>) {
    let Some(state) = state else {
        return (Vec::new(), Vec::new());
    };
    let mut guard = state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.finish();
    (guard.stdout.out.clone(), guard.stderr.out.clone())
}

fn flush_redacted_output(json: bool, stdout_bytes: &[u8], stderr_bytes: &[u8]) {
    if json {
        if !stdout_bytes.is_empty() || !stderr_bytes.is_empty() {
            let mut err = std::io::stderr().lock();
            if !stdout_bytes.is_empty() {
                let _ = err.write_all(stdout_bytes);
            }
            if !stderr_bytes.is_empty() {
                let _ = err.write_all(stderr_bytes);
            }
            let _ = err.flush();
        }
    } else {
        if !stdout_bytes.is_empty() {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(stdout_bytes);
            let _ = out.flush();
        }
        if !stderr_bytes.is_empty() {
            let mut err = std::io::stderr().lock();
            let _ = err.write_all(stderr_bytes);
            let _ = err.flush();
        }
    }
}

fn excerpt_from_redacted(
    stderr_bytes: &[u8],
    stdout_bytes: &[u8],
    max_bytes: usize,
) -> Option<(String, usize)> {
    let source = if !stderr_bytes.is_empty() {
        stderr_bytes
    } else if !stdout_bytes.is_empty() {
        stdout_bytes
    } else {
        return None;
    };
    let text = String::from_utf8_lossy(source);
    let (prefix, omitted) = truncate_utf8(&text, max_bytes);
    Some((prefix.to_string(), omitted))
}

struct StagedTaskGuard {
    root: PathBuf,
    in_dir: PathBuf,
    out_dir: PathBuf,
    tmp_dir: PathBuf,
    snapshots: BTreeMap<String, StagedSnapshot>,
}

impl StagedTaskGuard {
    #[allow(clippy::too_many_arguments)]
    fn create(
        home: &Home,
        host: &Host<'_>,
        action_key: &str,
        ws_root: &Path,
        input_files: &[String],
        cwd_rel: &RelPath,
        raw_outputs: &[String],
        output_rels: &[RelPath],
    ) -> Result<Self> {
        if input_files.len() > MAX_STAGE_FILES {
            return Err(Error::operational(
                "task.stage_cap_exceeded",
                format!(
                    "staged input file count {} exceeds cap {MAX_STAGE_FILES}",
                    input_files.len()
                ),
            ));
        }
        let rand_hex =
            xqua_os::random_16_hex().map_err(|e| Error::from_io("task.stage_failed", e))?;
        let root = xqua_os::staged_scratch_root(home.root())
            .join(format!("{action_key}-{}", &rand_hex[..16]));
        let in_dir = root.join("in");
        let out_dir = root.join("out");
        let tmp_dir = root.join("tmp");
        for dir in [&in_dir, &out_dir, &tmp_dir] {
            host.fs
                .create_dir_all(dir)
                .map_err(|e| Error::from_io("task.stage_failed", e))?;
        }
        let guard = Self {
            root,
            in_dir,
            out_dir,
            tmp_dir,
            snapshots: BTreeMap::new(),
        };
        let mut this = guard;
        if cwd_rel.as_str() != "." {
            host.fs
                .create_dir_all(&this.out_dir.join(cwd_rel.as_str()))
                .map_err(|e| Error::from_io("task.stage_failed", e))?;
        }
        for (raw, rel) in raw_outputs.iter().zip(output_rels.iter()) {
            let target = this.out_dir.join(rel.as_str());
            let dir_to_make = if raw.ends_with('/') {
                Some(target.as_path())
            } else {
                target.parent()
            };
            if let Some(dir) = dir_to_make {
                host.fs
                    .create_dir_all(dir)
                    .map_err(|e| Error::from_io("task.stage_failed", e))?;
            }
        }
        let canon_ws = host
            .fs
            .canonicalize(ws_root)
            .map_err(|e| Error::from_io("task.stage_failed", e))?;
        let mut total_bytes = 0u64;
        for rel in input_files {
            check_rel_path_symlinks_and_containment(host.fs, ws_root, &canon_ws, rel, true)
                .map_err(|_| {
                    Error::operational(
                        "task.stage_failed",
                        format!("staged input {rel:?} is a symlink or escapes workspace root"),
                    )
                })?;
            let src = ws_root.join(rel);
            let src_meta = std::fs::symlink_metadata(&src)
                .map_err(|e| Error::from_io("task.stage_failed", e))?;
            if src_meta.file_type().is_symlink() || !src_meta.is_file() {
                return Err(Error::operational(
                    "task.stage_failed",
                    format!("staged input {rel:?} is not a regular file"),
                ));
            }
            total_bytes = total_bytes.saturating_add(src_meta.len());
            if total_bytes > MAX_STAGE_BYTES {
                return Err(Error::operational(
                    "task.stage_cap_exceeded",
                    format!("staged input bytes {total_bytes} exceed cap {MAX_STAGE_BYTES}"),
                ));
            }
            let dst = this.in_dir.join(rel);
            if let Some(parent) = dst.parent() {
                host.fs
                    .create_dir_all(parent)
                    .map_err(|e| Error::from_io("task.stage_failed", e))?;
            }
            let sharing = xqua_os::share_file(host.fs, &src, &dst, Sharing::Reflink)
                .map_err(|e| Error::from_io("task.stage_failed", e))?;
            let unshared = match sharing {
                Sharing::Reflink | Sharing::Copy => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::{MetadataExt, PermissionsExt};
                        let dst_meta = std::fs::symlink_metadata(&dst)
                            .map_err(|e| Error::from_io("task.stage_failed", e))?;
                        if dst_meta.nlink() == 1 {
                            let ro_mode = if (src_meta.permissions().mode() & 0o111) != 0 {
                                0o555
                            } else {
                                0o444
                            };
                            std::fs::set_permissions(
                                &dst,
                                std::fs::Permissions::from_mode(ro_mode),
                            )
                            .map_err(|e| Error::from_io("task.stage_failed", e))?;
                            true
                        } else {
                            false
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        true
                    }
                }
                // Hardlink fallback (e.g. ext4): never chmod, keep unshared = false
                // so normal MARGIN_NS racy_read checks run (ext4 A->B->A ABA safety).
                Sharing::Hardlink => false,
            };
            let st = xqua_os::file_stat(&dst)
                .map_err(|e| Error::from_io("task.stage_failed", e))?
                .ok_or_else(|| {
                    Error::operational(
                        "task.stage_failed",
                        format!("staged input {rel:?} disappeared immediately after staging"),
                    )
                })?;
            let blob = hash_regular_file_blob(&dst)?.ok_or_else(|| {
                Error::operational(
                    "task.stage_failed",
                    format!("staged input {rel:?} ceased to be a regular file after staging"),
                )
            })?;
            this.snapshots.insert(
                rel.clone(),
                StagedSnapshot {
                    blob,
                    dev: st.dev,
                    ino: st.ino,
                    size: st.size,
                    mtime_ns: st.mtime_ns,
                    ctime_ns: st.ctime_ns,
                    unshared,
                },
            );
        }
        Ok(this)
    }
}

impl Drop for StagedTaskGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        make_tree_removable(&self.root);
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[cfg(unix)]
fn make_tree_removable(path: &Path) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_dir() {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
        let Ok(entries) = std::fs::read_dir(path) else {
            return;
        };
        for entry in entries.flatten() {
            make_tree_removable(&entry.path());
        }
    } else if meta.is_file() && meta.nlink() == 1 {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
}

fn staged_action_sandbox(
    tool: &Path,
    in_dir: &Path,
    out_dir: &Path,
    tmp_dir: &Path,
    mode: SandboxMode,
    network: bool,
) -> Option<SandboxPolicy> {
    if mode == SandboxMode::Off {
        return None;
    }
    let mut ro = vec![in_dir.to_path_buf()];
    if let Some(dir) = xqua_os::toolchain_root(tool) {
        ro.push(dir);
    }
    if let Some(dir) = xqua_os::toolchain_link_root(tool) {
        ro.push(dir);
    }
    Some(SandboxPolicy {
        mode,
        ro_paths: ro,
        rw_paths: vec![out_dir.to_path_buf(), tmp_dir.to_path_buf()],
        optional_ro_paths: xqua_os::system_optional_ro(network),
        deny_ro_paths: Vec::new(),
        ro_override_paths: Vec::new(),
        rw_files: vec![xqua_os::dev_null()],
        network,
        own_loopback: true,
        own_pty: true,
        held_dirs: Vec::new(),
    })
}

fn promote_staged_outputs(
    host: &Host<'_>,
    stage_out: &Path,
    ws_root: &Path,
    output_rels: &[RelPath],
    protected_globs: &[String],
) -> Result<()> {
    let canon_out = host
        .fs
        .canonicalize(stage_out)
        .map_err(|e| Error::from_io("task.stage_out", e))?;
    let canon_ws = host
        .fs
        .canonicalize(ws_root)
        .map_err(|e| Error::from_io("task.ws_root", e))?;
    let mut files_to_promote: Vec<(String, PathBuf, bool)> = Vec::new();
    for rel in output_rels {
        let rel_str = rel.as_str();
        check_rel_path_symlinks_and_containment(host.fs, stage_out, &canon_out, rel_str, true)?;
        let abs = stage_out.join(rel_str);
        let meta = host
            .fs
            .metadata(&abs)
            .map_err(|e| Error::operational("run.output_missing", format!("{rel_str}: {e}")))?;
        if meta.is_dir {
            let mut stack = vec![(abs, rel_str.to_string())];
            while let Some((dir, cur_rel)) = stack.pop() {
                let entries = host
                    .fs
                    .read_dir(&dir)
                    .map_err(|e| Error::from_io("run.output_dir", e))?;
                for entry in entries {
                    let child_rel = format!("{cur_rel}/{}", entry.name);
                    let child_abs = dir.join(&entry.name);
                    if host
                        .fs
                        .is_symlink(&child_abs)
                        .map_err(|e| Error::from_io("task.output_check", e))?
                    {
                        return Err(Error::invariant(
                            "task.output_symlink_forbidden",
                            format!("output {child_rel:?} is a symlink"),
                        ));
                    }
                    let canon_child = host.fs.canonicalize(&child_abs).map_err(|_| {
                        Error::invariant(
                            "task.output_escape",
                            format!("failed to canonicalize output {child_rel:?}"),
                        )
                    })?;
                    if !canon_child.starts_with(&canon_out) {
                        return Err(Error::invariant(
                            "task.output_escape",
                            format!("output {child_rel:?} escapes staged output root"),
                        ));
                    }
                    if entry.is_dir {
                        stack.push((child_abs, child_rel));
                    } else if is_path_protected(&child_rel, protected_globs) {
                        return Err(Error::invariant(
                            "task.protected_output",
                            format!("output {child_rel:?} matches [scope].protected"),
                        )
                        .with_detail_list("paths", vec![child_rel]));
                    } else {
                        let exec = is_exec_file(&child_abs);
                        files_to_promote.push((child_rel, child_abs, exec));
                    }
                }
            }
        } else if is_path_protected(rel_str, protected_globs) {
            return Err(Error::invariant(
                "task.protected_output",
                format!("output {rel_str:?} matches [scope].protected"),
            )
            .with_detail_list("paths", vec![rel_str.to_string()]));
        } else {
            let exec = is_exec_file(&abs);
            files_to_promote.push((rel_str.to_string(), abs, exec));
        }
    }
    files_to_promote.sort_by(|a, b| a.0.cmp(&b.0));
    for (rel, _, _) in &files_to_promote {
        check_rel_path_symlinks_and_containment(host.fs, ws_root, &canon_ws, rel, false)?;
    }
    for (rel, src_abs, exec) in files_to_promote {
        let bytes = host
            .fs
            .read(&src_abs)
            .map_err(|e| Error::from_io("task.promote", e))?;
        let dst = ws_root.join(&rel);
        let mode = if exec { 0o755 } else { 0o644 };
        host.fs
            .write_below(Some(ws_root), &dst, &bytes, mode)
            .map_err(|e| Error::from_io("task.promote", e))?;
    }
    Ok(())
}

fn is_exec_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(path).is_ok_and(|m| (m.permissions().mode() & 0o111) != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn collect_task_inputs_with_files(
    home: &Home,
    host: &Host<'_>,
    cas: &Cas<'_>,
    ws_root: &Path,
    task: &TaskSpec,
    dep_output_trees: &BTreeMap<String, String>,
) -> Result<(BTreeMap<Mount, TreeHash>, Vec<String>)> {
    let mut inputs = BTreeMap::new();
    let tracked = list_files(home, host, ws_root);
    let mut files = if task.inputs.is_empty() {
        tracked
            .into_iter()
            .filter(|f| !is_excluded_output(f, &task.outputs))
            .collect::<Vec<_>>()
    } else {
        let mut selected: Vec<String> = tracked
            .into_iter()
            .filter(|f| {
                task.inputs.iter().any(|pat| glob_match(pat, f))
                    && !is_excluded_output(f, &task.outputs)
            })
            .collect();
        walk_matching_inputs(host.fs, ws_root, &task.inputs, &task.outputs, &mut selected)?;
        selected
    };
    files.sort();
    files.dedup();
    let rels = validate_paths(&files)?;
    let worktree_tree = tree_from_paths(host.fs, cas, ws_root, &rels)?;
    inputs.insert(Mount::parse("worktree")?, worktree_tree);

    for dep in &task.depends_on {
        if let Some(tree_hex) = dep_output_trees.get(dep)
            && !tree_hex.is_empty()
        {
            inputs.insert(
                Mount::parse(format!("dep.{dep}"))?,
                TreeHash::parse(tree_hex.clone())?,
            );
        }
    }
    Ok((inputs, files))
}

fn is_excluded_output(rel: &str, outputs: &[String]) -> bool {
    outputs.iter().any(|out| {
        let body = out.strip_suffix('/').unwrap_or(out);
        rel == body
            || (rel.len() > body.len()
                && rel.as_bytes()[body.len()] == b'/'
                && rel.starts_with(body))
    })
}

fn walk_matching_inputs(
    fs: &dyn xqua_os::Fs,
    ws_root: &Path,
    input_globs: &[String],
    outputs: &[String],
    out: &mut Vec<String>,
) -> Result<()> {
    let mut stack = vec![(ws_root.to_path_buf(), String::new())];
    while let Some((dir, rel_dir)) = stack.pop() {
        let entries = match fs.read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(Error::from_io("task.inputs_walk", e)),
        };
        for entry in entries {
            if entry.name == ".git" {
                continue;
            }
            let abs = dir.join(&entry.name);
            if fs.is_symlink(&abs).unwrap_or(true) {
                continue;
            }
            let rel = if rel_dir.is_empty() {
                entry.name.clone()
            } else {
                format!("{rel_dir}/{}", entry.name)
            };
            if entry.is_dir {
                stack.push((abs, rel));
            } else if fs.is_regular_file(&abs).unwrap_or(false)
                && input_globs.iter().any(|pat| glob_match(pat, &rel))
                && !is_excluded_output(&rel, outputs)
            {
                out.push(rel);
            }
        }
    }
    Ok(())
}

struct ValidatedTreeEntry {
    path: String,
    blob: BlobKey,
    exec: bool,
}

fn parse_and_validate_tree_entries(
    cas: &Cas<'_>,
    ws_root: &Path,
    fs: &dyn xqua_os::Fs,
    tree_hex: &str,
    protected_globs: &[String],
    require_existing_files: bool,
) -> Result<Vec<ValidatedTreeEntry>> {
    let tree_hash = TreeHash::parse(tree_hex.to_string())?;
    let manifest_bytes = cas.get_tree(&tree_hash)?;
    let manifest: Value = serde_json::from_slice(&manifest_bytes).map_err(|e| {
        Error::invariant("cas.corrupt", format!("invalid output tree manifest: {e}"))
    })?;
    let entries = manifest
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::invariant("cas.corrupt", "output tree missing entries array"))?;

    let canon_root = fs
        .canonicalize(ws_root)
        .map_err(|e| Error::from_io("task.ws_root", e))?;
    let mut validated = Vec::with_capacity(entries.len());

    for entry in entries {
        let path = entry
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::invariant("cas.corrupt", "output tree entry missing path"))?;
        let kind = entry
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::invariant("cas.corrupt", "output tree entry missing kind"))?;

        if let Err(reason) = validate_tree_entry_path(path) {
            return Err(Error::invariant(
                "task.output_escape",
                format!("output tree entry {path:?} rejected: {reason}"),
            ));
        }
        if kind != "file" {
            return Err(Error::invariant(
                "task.output_symlink_forbidden",
                format!("non-file output entry {path:?} (kind={kind}) is forbidden"),
            ));
        }
        if is_path_protected(path, protected_globs) {
            return Err(Error::invariant(
                "task.protected_output",
                format!("output {path:?} matches [scope].protected"),
            )
            .with_detail_list("paths", vec![path.to_string()]));
        }

        check_rel_path_symlinks_and_containment(
            fs,
            ws_root,
            &canon_root,
            path,
            require_existing_files,
        )?;

        let blob_hex = entry
            .get("blob")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::invariant("cas.corrupt", "output tree entry missing blob"))?;
        let exec = entry.get("exec").and_then(Value::as_bool).unwrap_or(false);
        validated.push(ValidatedTreeEntry {
            path: path.to_string(),
            blob: BlobKey::parse(blob_hex.to_string())?,
            exec,
        });
    }

    Ok(validated)
}

fn validate_cas_output_tree(
    cas: &Cas<'_>,
    ws_root: &Path,
    fs: &dyn xqua_os::Fs,
    tree_hex: &str,
    protected_globs: &[String],
) -> Result<()> {
    let _ = parse_and_validate_tree_entries(cas, ws_root, fs, tree_hex, protected_globs, true)?;
    Ok(())
}

fn restore_output_tree(
    host: &Host<'_>,
    cas: &Cas<'_>,
    ws_root: &Path,
    tree_hex: &str,
    protected_globs: &[String],
) -> Result<()> {
    let entries =
        parse_and_validate_tree_entries(cas, ws_root, host.fs, tree_hex, protected_globs, false)?;
    for entry in entries {
        let bytes = cas.get_blob(&entry.blob)?;
        let dst = ws_root.join(&entry.path);
        let mode = if entry.exec { 0o755 } else { 0o644 };
        let already_matches = match xqua_os::file_stat(&dst) {
            Ok(Some(st)) if !st.is_dir && !st.is_symlink && st.size == bytes.len() as u64 => {
                let mode_ok = {
                    #[cfg(unix)]
                    {
                        (st.mode & 0o777) == mode
                    }
                    #[cfg(not(unix))]
                    {
                        true
                    }
                };
                mode_ok
                    && host
                        .fs
                        .read(&dst)
                        .ok()
                        .is_some_and(|existing| existing == bytes)
            }
            _ => false,
        };
        if already_matches {
            continue;
        }
        host.fs
            .write_below(Some(ws_root), &dst, &bytes, mode)
            .map_err(|e| Error::from_io("task.restore", e))?;
    }
    Ok(())
}

fn validate_ephemeral_outputs(
    fs: &dyn xqua_os::Fs,
    ws_root: &Path,
    output_rels: &[RelPath],
    protected_globs: &[String],
) -> Result<()> {
    let canon_root = fs
        .canonicalize(ws_root)
        .map_err(|e| Error::from_io("task.ws_root", e))?;

    for rel in output_rels {
        let rel_str = rel.as_str();
        check_rel_path_symlinks_and_containment(fs, ws_root, &canon_root, rel_str, true)?;

        let abs = ws_root.join(rel_str);
        let meta = fs
            .metadata(&abs)
            .map_err(|e| Error::operational("run.output_missing", format!("{rel_str}: {e}")))?;
        if meta.is_dir {
            let mut stack = vec![(abs, rel_str.to_string())];
            while let Some((dir, cur_rel)) = stack.pop() {
                let entries = fs
                    .read_dir(&dir)
                    .map_err(|e| Error::from_io("run.output_dir", e))?;
                for entry in entries {
                    let child_rel = format!("{cur_rel}/{}", entry.name);
                    let child_abs = dir.join(&entry.name);
                    match fs.is_symlink(&child_abs) {
                        Ok(true) => {
                            return Err(Error::invariant(
                                "task.output_symlink_forbidden",
                                format!("output {child_rel:?} is a symlink"),
                            ));
                        }
                        Ok(false) => {}
                        Err(e) => return Err(Error::from_io("task.output_check", e)),
                    }
                    let canon_child = fs.canonicalize(&child_abs).map_err(|_| {
                        Error::invariant(
                            "task.output_escape",
                            format!("failed to canonicalize output {child_rel:?}"),
                        )
                    })?;
                    if !canon_child.starts_with(&canon_root) {
                        return Err(Error::invariant(
                            "task.output_escape",
                            format!("output {child_rel:?} escapes workspace root"),
                        ));
                    }
                    if entry.is_dir {
                        stack.push((child_abs, child_rel));
                    } else if is_path_protected(&child_rel, protected_globs) {
                        return Err(Error::invariant(
                            "task.protected_output",
                            format!("output {child_rel:?} matches [scope].protected"),
                        )
                        .with_detail_list("paths", vec![child_rel]));
                    }
                }
            }
        } else if is_path_protected(rel_str, protected_globs) {
            return Err(Error::invariant(
                "task.protected_output",
                format!("output {rel_str:?} matches [scope].protected"),
            )
            .with_detail_list("paths", vec![rel_str.to_string()]));
        }
    }
    Ok(())
}

fn check_rel_path_symlinks_and_containment(
    fs: &dyn xqua_os::Fs,
    ws_root: &Path,
    canon_root: &Path,
    rel: &str,
    require_target_exists: bool,
) -> Result<()> {
    let mut cur = ws_root.to_path_buf();
    let mut deepest_existing = ws_root.to_path_buf();
    let parts: Vec<&str> = rel.split('/').collect();
    for (idx, part) in parts.iter().enumerate() {
        cur.push(part);
        let is_last = idx + 1 == parts.len();
        if fs
            .is_symlink(&cur)
            .map_err(|e| Error::from_io("task.output_check", e))?
        {
            return Err(Error::invariant(
                "task.output_symlink_forbidden",
                format!(
                    "output path {rel:?} traverses or targets symlink {}",
                    cur.display()
                ),
            ));
        }
        match fs.metadata(&cur) {
            Ok(_) => {
                deepest_existing = cur.clone();
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if is_last && require_target_exists {
                    return Err(Error::operational(
                        "run.output_missing",
                        format!("declared output {rel:?} is missing"),
                    ));
                }
                break;
            }
            Err(e) => return Err(Error::from_io("task.output_check", e)),
        }
    }
    let canon_existing = fs.canonicalize(&deepest_existing).map_err(|_| {
        Error::invariant(
            "task.output_escape",
            format!("failed to canonicalize ancestor of {rel:?}"),
        )
    })?;
    if !canon_existing.starts_with(canon_root) {
        return Err(Error::invariant(
            "task.output_escape",
            format!("output {rel:?} escapes workspace root"),
        ));
    }
    Ok(())
}

fn is_path_protected(path: &str, protected_globs: &[String]) -> bool {
    let trimmed = path.strip_suffix('/').unwrap_or(path);
    protected_globs.iter().any(|g| glob_match(g, trimmed))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use xqua_build::{CancelToken, Sink, Stream};
    use xqua_os::SandboxMode;
    use xqua_workspace::{TaskParamSpec, TaskParamType, TaskSpec};

    use super::{
        RedactingBufferSink, StreamRedactor, WorkerPanicGuard, build_waves, finish_sink_state,
        isolate_native_builds, resolve_cli_params, resolve_closure_params,
    };

    fn task(name: &str, deps: &[&str]) -> TaskSpec {
        TaskSpec {
            name: name.to_string(),
            description: None,
            argv: vec!["true".to_string()],
            depends_on: deps.iter().map(|s| (*s).to_string()).collect(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            secrets: Vec::new(),
            cache: true,
            stage_inputs: false,
            side_effect: false,
            network: false,
            sandbox: SandboxMode::Auto,
            read_patch: None,
            params: Vec::new(),
            ro_paths: Vec::new(),
            rw_paths: Vec::new(),
        }
    }

    #[test]
    fn redacting_buffer_sink_handles_split_chunks_overlap_and_budget() {
        let mut secrets = vec!["SECRET123".to_string(), "SEC".to_string()];
        secrets.sort_by_key(|a| std::cmp::Reverse(a.len()));
        let (mut sink, state) = RedactingBufferSink::new(secrets, 28);
        sink.data(Stream::Stdout, b"prefix SECR");
        sink.data(Stream::Stdout, b"ET123 mid SEC tail");
        sink.data(Stream::Stderr, b"err SEC");
        sink.data(Stream::Stderr, b"RET123 end");
        let (out, err) = finish_sink_state(Some(state));
        let out_str = String::from_utf8(out).unwrap();
        let err_str = String::from_utf8(err).unwrap();
        assert!(!out_str.contains("SECRET123"), "{out_str}");
        assert!(!out_str.contains("SEC"), "{out_str}");
        assert!(
            out_str.starts_with("prefix [REDACTED] mid [REDAC"),
            "{out_str}"
        );
        assert!(out_str.len() <= 28);
        assert_eq!(err_str, "err [REDACTED] end");
    }

    #[test]
    fn stream_redactor_never_leaks_partial_secret_at_cap() {
        let secrets = vec!["ABCD".to_string()];
        let mut redactor = StreamRedactor::new(8);
        redactor.push(b"123456AB", &secrets);
        redactor.push(b"CD78", &secrets);
        redactor.finish(&secrets);
        let text = String::from_utf8(redactor.out).unwrap();
        assert!(redactor.truncated);
        assert_eq!(text, "123456[R");
        assert!(!text.contains("ABCD"));
        assert!(!text.contains("AB"));
    }

    #[test]
    fn build_waves_orders_diamond_dag() {
        let tasks = vec![
            task("root", &["left", "right"]),
            task("right", &["leaf"]),
            task("left", &["leaf"]),
            task("leaf", &[]),
            task("unrelated", &[]),
        ];
        let waves = build_waves(&tasks, "root").unwrap();
        let names: Vec<Vec<&str>> = waves
            .iter()
            .map(|w| w.iter().map(|t| t.name.as_str()).collect())
            .collect();
        assert_eq!(
            names,
            vec![vec!["leaf"], vec!["left", "right"], vec!["root"]]
        );
        assert_eq!(
            build_waves(&tasks, "missing").unwrap_err().code,
            "task.unknown_task"
        );
    }

    #[test]
    fn isolate_native_builds_runs_them_alone() {
        let mut tasks = vec![
            task("root", &["a", "b", "build", "fmt", "test"]),
            task("a", &[]),
            task("b", &[]),
            task("build", &[]),
            task("fmt", &[]),
            task("test", &[]),
        ];
        for verb in [3, 4, 5] {
            tasks[verb].argv = vec!["xqua".to_string(), tasks[verb].name.clone()];
        }
        let waves = isolate_native_builds(build_waves(&tasks, "root").unwrap());
        let names: Vec<Vec<&str>> = waves
            .iter()
            .map(|wave| wave.iter().map(|task| task.name.as_str()).collect())
            .collect();
        assert_eq!(
            names,
            vec![
                vec!["a", "b", "fmt"],
                vec!["build"],
                vec!["test"],
                vec!["root"]
            ]
        );
    }

    #[test]
    fn resolve_params_and_post_render_guards() {
        let cli = resolve_cli_params(&["a=1".to_string(), "b=x=y".to_string()]).unwrap();
        assert_eq!(cli.get("a").map(String::as_str), Some("1"));
        assert_eq!(cli.get("b").map(String::as_str), Some("x=y"));
        assert_eq!(
            resolve_cli_params(&["a=1".to_string(), "a=2".to_string()])
                .unwrap_err()
                .code,
            "task.duplicate_param"
        );

        let mut t = task("build", &[]);
        t.argv = vec!["{{bin}}".to_string()];
        t.cwd = Some("{{dir}}".to_string());
        t.params = vec![
            TaskParamSpec {
                name: "bin".to_string(),
                kind: TaskParamType::String,
                values: Vec::new(),
                default: Some("echo".to_string()),
                required: false,
            },
            TaskParamSpec {
                name: "dir".to_string(),
                kind: TaskParamType::String,
                values: Vec::new(),
                default: Some(".".to_string()),
                required: false,
            },
        ];

        let mut bad_argv = BTreeMap::new();
        bad_argv.insert("bin".to_string(), String::new());
        assert_eq!(
            resolve_closure_params(&[&t], &bad_argv).unwrap_err().code,
            "task.bad_param"
        );

        let mut bad_cwd = BTreeMap::new();
        bad_cwd.insert("dir".to_string(), "../escape".to_string());
        assert_eq!(
            resolve_closure_params(&[&t], &bad_cwd).unwrap_err().code,
            "task.bad_param"
        );

        let mut ctrl_cwd = BTreeMap::new();
        ctrl_cwd.insert("dir".to_string(), "sub\ndir".to_string());
        assert_eq!(
            resolve_closure_params(&[&t], &ctrl_cwd).unwrap_err().code,
            "task.bad_param"
        );
    }

    #[test]
    fn worker_panic_guard_cancels_only_when_armed() {
        let c1 = CancelToken::new();
        {
            let _g = WorkerPanicGuard {
                armed: true,
                cancel: &c1,
            };
        }
        assert!(c1.is_cancelled());

        let c2 = CancelToken::new();
        {
            let mut g = WorkerPanicGuard {
                armed: true,
                cancel: &c2,
            };
            g.armed = false;
        }
        assert!(!c2.is_cancelled());
    }

    /// Outputs written while another task changes the workspace.
    #[cfg(unix)]
    mod changed_workspace {
        use std::{
            fs, io,
            path::{Path, PathBuf},
            sync::atomic::{AtomicBool, Ordering},
        };

        use xqua_build::RelPath;
        use xqua_cas::Cas;
        use xqua_home::Home;
        use xqua_os::{DirEntry, FileMode, Fs, FsKind, Host, LockHandle, Meta, RealFs};

        use super::super::{promote_staged_outputs, restore_output_tree};

        /// The real files, where `ws/dir` becomes a link to `other` when a file with
        /// `trigger` in its path is read.
        struct SwapFs {
            dir: PathBuf,
            trigger: &'static str,
            done: AtomicBool,
        }

        #[rustfmt::skip]
        impl Fs for SwapFs {
            fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
                if p.to_string_lossy().contains(self.trigger) && !self.done.swap(true, Ordering::SeqCst) {
                    fs::rename(self.dir.join("ws/dir"), self.dir.join("moved"))?;
                    std::os::unix::fs::symlink(self.dir.join("other"), self.dir.join("ws/dir"))?;
                }
                RealFs.read(p)
            }
            fn open_read(&self, p: &Path) -> io::Result<Box<dyn io::Read>> { RealFs.open_read(p) }
            fn read_dir(&self, p: &Path) -> io::Result<Vec<DirEntry>> { RealFs.read_dir(p) }
            fn metadata(&self, p: &Path) -> io::Result<Meta> { RealFs.metadata(p) }
            fn is_symlink(&self, p: &Path) -> io::Result<bool> { RealFs.is_symlink(p) }
            fn is_regular_file(&self, p: &Path) -> io::Result<bool> { RealFs.is_regular_file(p) }
            fn create_dir_all(&self, p: &Path) -> io::Result<()> { RealFs.create_dir_all(p) }
            fn write_new(&self, p: &Path, bytes: &[u8], mode: FileMode) -> io::Result<()> { RealFs.write_new(p, bytes, mode) }
            fn create_writer(&self, p: &Path, mode: FileMode) -> io::Result<Box<dyn io::Write>> { RealFs.create_writer(p, mode) }
            fn append(&self, p: &Path, bytes: &[u8]) -> io::Result<()> { RealFs.append(p, bytes) }
            fn sync_file(&self, p: &Path) -> io::Result<()> { RealFs.sync_file(p) }
            fn sync_dir(&self, p: &Path) -> io::Result<()> { RealFs.sync_dir(p) }
            fn rename(&self, from: &Path, to: &Path) -> io::Result<()> { RealFs.rename(from, to) }
            fn remove_file(&self, p: &Path) -> io::Result<()> { RealFs.remove_file(p) }
            fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> { RealFs.hard_link(from, to) }
            fn set_readonly(&self, p: &Path, on: bool) -> io::Result<()> { RealFs.set_readonly(p, on) }
            fn fs_kind(&self, p: &Path) -> io::Result<FsKind> { RealFs.fs_kind(p) }
            fn canonicalize(&self, p: &Path) -> io::Result<PathBuf> { RealFs.canonicalize(p) }
            fn open_lock(&self, p: &Path) -> io::Result<Box<dyn LockHandle>> { RealFs.open_lock(p) }
            fn file_mode(&self, p: &Path) -> io::Result<Option<u32>> { RealFs.file_mode(p) }
            fn set_file_mode(&self, p: &Path, bits: u32) -> io::Result<()> { RealFs.set_file_mode(p, bits) }
            fn write_below(&self, root: Option<&Path>, dst: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
                RealFs.write_below(root, dst, bytes, mode)
            }
        }

        fn swapping(tag: &str, trigger: &'static str) -> SwapFs {
            let dir = fs::canonicalize(xqua_test_support::scratch(tag)).expect("scratch");
            for name in ["ws/dir", "other", "staged/dir"] {
                fs::create_dir_all(dir.join(name)).expect("directory");
            }
            fs::write(dir.join("other/file"), "kept").expect("kept");
            SwapFs {
                dir,
                trigger,
                done: AtomicBool::new(false),
            }
        }

        fn assert_kept(swap: &SwapFs, result: xqua_os::Result<()>, code: &str) {
            assert!(swap.done.load(Ordering::SeqCst), "control: the change ran");
            let other = swap.dir.join("other");
            assert_eq!(fs::read(other.join("file")).expect("file"), b"kept");
            assert_eq!(fs::read_dir(other).expect("list").count(), 1);
            assert_eq!(result.expect_err("a link in the path").code, code);
        }

        #[test]
        fn promotion_stays_in_the_workspace() {
            let swap = swapping("task-promote-swap", "staged");
            fs::write(swap.dir.join("staged/dir/file"), "new").expect("output");
            let host = Host {
                fs: &swap,
                ..Host::real()
            };
            let result = promote_staged_outputs(
                &host,
                &swap.dir.join("staged"),
                &swap.dir.join("ws"),
                &[RelPath::parse("dir/file").expect("path")],
                &[],
            );
            assert_kept(&swap, result, "task.promote");
        }

        #[test]
        fn restore_stays_in_the_workspace() {
            let swap = swapping("task-restore-swap", "/blobs/");
            let host = Host {
                fs: &swap,
                ..Host::real()
            };
            let env = xqua_home::MapEnv::new()
                .with_var("XQUA_HOME", swap.dir.join("home").to_str().expect("UTF-8"));
            let home = Home::resolve(&env, &host).expect("home");
            let cas = Cas::new(&home, &host);
            let blob = cas.put_blob(b"new").expect("blob");
            let entry = serde_json::json!({
                "path": "dir/file", "kind": "file", "blob": blob.as_str(), "exec": false,
            });
            let manifest = serde_json::json!({ "entries": [entry] }).to_string();
            let tree = cas.put_tree(manifest.as_bytes()).expect("tree");
            let ws = swap.dir.join("ws");
            let result = restore_output_tree(&host, &cas, &ws, tree.as_str(), &[]);
            assert_kept(&swap, result, "task.restore");
        }
    }
}
