//! `xqua mcp`: synchronous single-client stdio MCP server facade.
//!
//! All JSON-RPC 2.0 responses are written exclusively through the single
//! `BufWriter<StdoutLock<'_>>` owned by [`run`]. Every dispatched tool handler
//! runs in-process with `json: true`, routing diagnostics and child stdout to
//! `stderr`. For non-engine `Scheduler` runs (`fmt`, `--via cargo`, `run`),
//! termination signals exit `130` once the in-flight call finishes.

use std::{
    collections::BTreeMap,
    io::BufWriter,
    path::{Path, PathBuf},
};

use clap::Args;
use serde_json::{Map, Value, json};
use xqua_cas::{BlobKey, Cas};
use xqua_home::{Home, RealEnv};
use xqua_mcp::{
    DEFAULT_INTEL_SYMBOLS_LIMIT, DetailLevel, ExitReason, McpHandler, Server, ToolCallError,
    ToolName, ToolOutcome,
    catalog::{
        DEFAULT_INTEL_CONTEXT_BUDGET_BYTES, DEFAULT_INTEL_CONTEXT_HOPS, MAX_INTEL_CONTEXT_HOPS,
    },
    truncate_utf8,
};
use xqua_os::{Error, Host, ReadPatchMode, Result};
use xqua_session::{
    HelpLand, SessionFiles, SessionId, SessionKind, SessionNamespace, SessionRecord, Sessions,
};
use xqua_workspace::Workspaces;

use crate::{
    build::{self, BridgeCli},
    capabilities::{self, CapabilitiesArgs, CapabilitiesCmd},
    doctor::{self, DoctorArgs},
    evidence::{self, EvidenceArgs, EvidenceCmd},
    failure_output::shorten_failed_test,
    fix::{self, FixArgs},
    fmt::{self, FmtArgs},
    intel::{self, IntelArgs, IntelCmd},
    laws::{self, LawsArgs, LawsCmd},
    prove,
    run::{self, path_contains},
    session::{self, LeaseCmd, QueueCmd, SessionArgs, SessionCmd},
    task::{self, TaskRunRequest},
    workspace::{self, WorkspaceArgs, WorkspaceCmd},
};

/// `xqua mcp` arguments.
#[derive(Args, Debug)]
pub struct McpArgs {
    /// Base working directory for tool calls (defaults to current directory).
    #[arg(long, value_name = "DIR")]
    pub cwd: Option<PathBuf>,
    /// Confine every tool call except `xqua_discover` to sessions in this namespace.
    #[arg(long, value_name = "NS")]
    pub namespace: Option<String>,
    /// Confine every tool call except `xqua_discover` to this session.
    #[arg(long, value_name = "ID")]
    pub session: Option<String>,
}

/// Entrypoint for `xqua mcp [--cwd <DIR>] [--namespace <NS>] [--session <ID>]`.
/// Returns the process exit code.
pub fn run(args: &McpArgs, lock_timeout_secs: u64) -> i32 {
    let base_cwd = match resolve_startup_cwd(args.cwd.as_deref()) {
        Ok(dir) => dir,
        Err(error) => {
            eprintln!("xqua: {}: {}", error.code, error.message);
            return error.exit;
        }
    };

    let mut handler = CliMcpHandler {
        base_cwd,
        lock_timeout_secs,
        pin: None,
    };
    match handler.resolve_pin(args.namespace.as_deref(), args.session.as_deref()) {
        Ok(pin) => handler.pin = pin,
        Err(error) => {
            eprintln!("xqua: {}: {}", error.code, error.message);
            return error.exit;
        }
    }

    xqua_os::install_termination_flag();

    let stdin = std::io::stdin().lock();
    let stdout = BufWriter::new(std::io::stdout().lock());
    let mut server = Server::new(&mut handler);
    match server.run(stdin, stdout, &xqua_os::termination_requested) {
        Ok(ExitReason::Eof | ExitReason::Disconnected) => 0,
        Ok(ExitReason::Interrupted) => 130,
        Err(error) => {
            eprintln!("xqua mcp: transport error: {error}");
            xqua_os::EXIT_OPERATIONAL
        }
    }
}

fn resolve_startup_cwd(explicit: Option<&Path>) -> Result<PathBuf> {
    let host = Host::real();
    let raw = match explicit {
        Some(dir) => dir.to_path_buf(),
        None => std::env::current_dir().map_err(|e| Error::from_io("mcp.invalid_cwd", e))?,
    };
    // Canonicalize before metadata because `RealFs::metadata` uses
    // `symlink_metadata`, which reports `is_dir == false` for directory symlinks.
    let canon = host.fs.canonicalize(&raw).map_err(|_| {
        Error::usage(
            "mcp.invalid_cwd",
            format!("--cwd {} does not exist", raw.display()),
        )
    })?;
    let meta = host.fs.metadata(&canon).map_err(|_| {
        Error::usage(
            "mcp.invalid_cwd",
            format!("--cwd {} does not exist", raw.display()),
        )
    })?;
    if !meta.is_dir {
        return Err(Error::usage(
            "mcp.invalid_cwd",
            format!("--cwd {} is not a directory", raw.display()),
        ));
    }
    Ok(canon)
}

struct CliMcpHandler {
    base_cwd: PathBuf,
    lock_timeout_secs: u64,
    pin: Option<McpPin>,
}

/// Server confinement from `--namespace` and `--session`. A session pin also
/// pins that session's namespace.
struct McpPin {
    namespace: SessionNamespace,
    session: Option<SessionId>,
}

impl McpPin {
    fn admits(&self, record: &SessionRecord) -> bool {
        record.namespace == self.namespace
            && self
                .session
                .as_ref()
                .is_none_or(|id| record.id == id.as_str())
    }

    /// Default `namespace` to the pinned one; deny any other.
    fn scope(&self, namespace: &mut Option<String>) -> Result<()> {
        match namespace.as_deref() {
            Some(requested) if requested != self.namespace.as_str() => {
                Err(namespace_denied(format!(
                    "namespace {requested} is outside the pinned namespace {}",
                    self.namespace
                )))
            }
            _ => {
                *namespace = Some(self.namespace.as_str().to_string());
                Ok(())
            }
        }
    }

    fn deny_new_session(&self) -> Result<()> {
        match &self.session {
            Some(id) => Err(namespace_denied(format!(
                "this server is pinned to session {id}; new and fork are denied"
            ))),
            None => Ok(()),
        }
    }
}

fn namespace_denied(message: String) -> Error {
    Error::usage("session.namespace_denied", message)
}

fn bad_pin(message: String) -> Error {
    Error::usage("mcp.bad_pin", message)
}

impl CliMcpHandler {
    fn timeout_ns(&self) -> u64 {
        self.lock_timeout_secs.saturating_mul(1_000_000_000)
    }

    fn open_home(&self, host: &Host<'_>) -> Result<Home> {
        let timeout_ns = self.timeout_ns();
        let deadline = Some(host.clock.mono_ns().saturating_add(timeout_ns));
        let home = Home::resolve(&RealEnv, host)?
            .with_lock_deadline(deadline)
            .with_lock_timeout(Some(timeout_ns));
        home.ensure_with(host, deadline, Some(&xqua_record::JournalUpgrade))?;
        Ok(home)
    }

    /// Validate `--namespace` / `--session` before serving.
    fn resolve_pin(
        &self,
        namespace: Option<&str>,
        session: Option<&str>,
    ) -> Result<Option<McpPin>> {
        let namespace = namespace
            .map(|raw| SessionNamespace::parse(raw).map_err(|error| bad_pin(error.message)))
            .transpose()?;
        let Some(raw) = session else {
            return Ok(namespace.map(|namespace| McpPin {
                namespace,
                session: None,
            }));
        };
        let id = SessionId::parse(raw).map_err(|error| bad_pin(error.message))?;
        let host = Host::real();
        let home = self.open_home(&host)?;
        let record = SessionFiles::new(&home, &host)
            .read(&id)?
            .ok_or_else(|| bad_pin(format!("--session {id} does not exist")))?;
        if let Some(namespace) = &namespace
            && *namespace != record.namespace
        {
            return Err(bad_pin(format!(
                "--session {id} is in namespace {}, not {namespace}",
                record.namespace
            )));
        }
        Ok(Some(McpPin {
            namespace: record.namespace,
            session: Some(id),
        }))
    }

    /// The `key` argument, defaulting to the pinned session.
    fn session_arg(&self, args: &BTreeMap<String, Value>, key: &str) -> Option<String> {
        opt_str(args, key).or_else(|| {
            let id = self.pin.as_ref()?.session.as_ref()?;
            Some(id.as_str().to_string())
        })
    }

    /// Pin admission: no-op when unpinned. Otherwise `session` (or the session
    /// whose worktree contains `cwd`) must exist and sit inside the pin.
    fn admit(&self, home: &Home, host: &Host<'_>, session: Option<&str>, cwd: &Path) -> Result<()> {
        let Some(pin) = &self.pin else {
            return Ok(());
        };
        let record = match session {
            Some(raw) => SessionFiles::new(home, host).read(&SessionId::parse(raw)?)?,
            None => run::resolve_context(home, host, None, cwd)?.session,
        };
        match record {
            Some(record) if pin.admits(&record) => Ok(()),
            Some(record) => Err(namespace_denied(format!(
                "session {} is outside this server's pin",
                record.id
            ))),
            None => Err(namespace_denied(match session {
                Some(raw) => format!("session {raw} is outside this server's pin"),
                None => format!(
                    "{} is not inside a session worktree and this server is pinned",
                    cwd.display()
                ),
            })),
        }
    }

    /// [`resolve_call_cwd`] followed by [`Self::admit`].
    fn admitted_cwd(
        &self,
        home: &Home,
        host: &Host<'_>,
        explicit_cwd: Option<&str>,
        session: Option<&str>,
    ) -> Result<PathBuf> {
        let call_cwd = resolve_call_cwd(home, host, &self.base_cwd, explicit_cwd, session)?;
        self.admit(home, host, session, &call_cwd)?;
        Ok(call_cwd)
    }

    /// Which ready lane heads a `queue_step` may land: any unpinned, the
    /// pinned namespace's, or none under a session pin.
    fn help_land(&self) -> HelpLand {
        match &self.pin {
            None => HelpLand::Any,
            Some(McpPin {
                session: Some(_), ..
            }) => HelpLand::Off,
            Some(pin) => HelpLand::Namespace(pin.namespace.clone()),
        }
    }

    /// Apply the pin to a session op: scope `ls`/`new`/`lease_ls`/`queue_ls`
    /// namespaces, deny `new`/`fork` under a session pin, and admit the id.
    fn confine(&self, home: &Home, host: &Host<'_>, cmd: &mut SessionCmd) -> Result<()> {
        let Some(pin) = &self.pin else {
            return Ok(());
        };
        let id = match cmd {
            SessionCmd::Ls { namespace, .. }
            | SessionCmd::Queue {
                cmd: QueueCmd::Ls { namespace, .. },
            } => return pin.scope(namespace),
            SessionCmd::New { namespace, .. } => {
                pin.deny_new_session()?;
                return pin.scope(namespace);
            }
            SessionCmd::Lease {
                cmd: LeaseCmd::Ls {
                    namespace, session, ..
                },
            } => {
                pin.scope(namespace)?;
                match session {
                    Some(id) => id,
                    None => return Ok(()),
                }
            }
            SessionCmd::Fork { id, .. } => {
                pin.deny_new_session()?;
                id
            }
            SessionCmd::Open { id, .. }
            | SessionCmd::Status { id, .. }
            | SessionCmd::Snapshot { id, .. }
            | SessionCmd::Snapshots { id, .. }
            | SessionCmd::SnapshotRm { id, .. }
            | SessionCmd::SnapshotPrune { id, .. }
            | SessionCmd::Restore { id, .. }
            | SessionCmd::Stats { id, .. }
            | SessionCmd::Gate { id, .. }
            | SessionCmd::Land { id, .. }
            | SessionCmd::Reconcile { id, .. }
            | SessionCmd::Abandon { id, .. }
            | SessionCmd::Recover { id, .. }
            | SessionCmd::Lease {
                cmd: LeaseCmd::Claim { id, .. } | LeaseCmd::Release { id, .. },
            }
            | SessionCmd::Queue {
                cmd:
                    QueueCmd::Enter { id, .. } | QueueCmd::Step { id, .. } | QueueCmd::Leave { id, .. },
            } => id,
            SessionCmd::Exec { session, .. } => match session {
                Some(id) => id,
                None => return self.admit(home, host, None, &self.base_cwd),
            },
        };
        self.admit(home, host, Some(id.as_str()), &self.base_cwd)
    }
}

impl McpHandler for CliMcpHandler {
    fn call_tool(
        &mut self,
        tool: ToolName,
        op: Option<&'static str>,
        detail: DetailLevel,
        arguments: &BTreeMap<String, Value>,
    ) -> std::result::Result<ToolOutcome, ToolCallError> {
        let host = Host::real();
        let outcome_res = match tool {
            ToolName::XquaDiscover => {
                return Err(ToolCallError::Internal(
                    "xqua_discover is served statically by xqua-mcp".to_string(),
                ));
            }
            ToolName::XquaIntel => self.dispatch_intel(&host, op, arguments),
            ToolName::XquaBuild => self.dispatch_build(&host, op, detail, arguments),
            ToolName::XquaFmt => self.dispatch_fmt(&host, arguments),
            ToolName::XquaSession => self.dispatch_session(&host, op, arguments),
            ToolName::XquaGate => self.dispatch_gate(&host, op, detail, arguments),
            ToolName::XquaWorkspace => self.dispatch_workspace(&host, op, detail, arguments),
        };
        match outcome_res {
            Ok(Ok(outcome)) => Ok(outcome),
            Ok(Err(error)) => Ok(error_to_outcome(error)),
            Err(proto_err) => Err(proto_err),
        }
    }
}

fn error_to_outcome(error: Error) -> ToolOutcome {
    ToolOutcome::Error {
        code: error.code,
        message: error.message,
        exit: error.exit,
        detail: error.detail,
    }
}

type DispatchResult = std::result::Result<Result<ToolOutcome>, ToolCallError>;

impl CliMcpHandler {
    fn dispatch_intel(
        &self,
        host: &Host<'_>,
        op: Option<&'static str>,
        args: &BTreeMap<String, Value>,
    ) -> DispatchResult {
        let op = op.ok_or_else(|| ToolCallError::InvalidParams("missing `op`".to_string()))?;
        let session = self.session_arg(args, "session");
        let explicit_cwd = opt_str(args, "cwd");
        if op == "laws_check" {
            let base = opt_str(args, "base");
            return Ok((|| {
                let home = self.open_home(host)?;
                let call_cwd =
                    self.admitted_cwd(&home, host, explicit_cwd.as_deref(), session.as_deref())?;
                let res = laws::run_in(
                    &home,
                    host,
                    &LawsArgs {
                        cmd: LawsCmd::Check {
                            input: session,
                            base,
                            all: false,
                            json: true,
                        },
                    },
                    &call_cwd,
                )?;
                Ok(ToolOutcome::Ok { data: res.data })
            })());
        }
        if op == "capabilities_check" {
            let profile = opt_str(args, "profile");
            return Ok((|| {
                let home = self.open_home(host)?;
                let call_cwd =
                    self.admitted_cwd(&home, host, explicit_cwd.as_deref(), session.as_deref())?;
                let res = capabilities::run_in(
                    &home,
                    host,
                    &CapabilitiesArgs {
                        cmd: CapabilitiesCmd::Check {
                            input: session,
                            profile,
                            json: true,
                        },
                    },
                    &call_cwd,
                )?;
                Ok(ToolOutcome::Ok { data: res.data })
            })());
        }
        let cmd = match op {
            "index" => IntelCmd::Index {
                input: session.clone(),
                rev: opt_str(args, "rev"),
                rebuild: opt_bool(args, "rebuild").unwrap_or(false),
                json: true,
            },
            "symbols" => IntelCmd::Symbols {
                query: opt_str(args, "query"),
                input: session.clone(),
                packages: opt_str_vec(args, "packages"),
                kinds: opt_str_vec(args, "kinds"),
                file: opt_str(args, "file"),
                lang: opt_str(args, "language"),
                public_only: opt_bool(args, "public_only").unwrap_or(false),
                limit: opt_usize(args, "limit").unwrap_or(DEFAULT_INTEL_SYMBOLS_LIMIT),
                json: true,
            },
            "impact" => IntelCmd::Impact {
                input: session.clone(),
                base: opt_str(args, "base"),
                files: opt_str_vec_opt(args, "files"),
                json: true,
            },
            "context" => {
                let hops = match opt_u8(args, "hops") {
                    Some(h) if h <= MAX_INTEL_CONTEXT_HOPS => h,
                    Some(h) => {
                        return Err(ToolCallError::InvalidParams(format!(
                            "hops must be between 0 and {MAX_INTEL_CONTEXT_HOPS}, got {h}"
                        )));
                    }
                    None if args.contains_key("hops") => {
                        return Err(ToolCallError::InvalidParams(format!(
                            "hops must be an integer between 0 and {MAX_INTEL_CONTEXT_HOPS}"
                        )));
                    }
                    None => DEFAULT_INTEL_CONTEXT_HOPS,
                };
                IntelCmd::Context {
                    query: opt_str(args, "query"),
                    input: session.clone(),
                    file: opt_str(args, "file"),
                    packages: opt_str_vec(args, "packages"),
                    affected: opt_bool(args, "affected").unwrap_or(false),
                    base: opt_str(args, "base"),
                    budget_bytes: opt_usize(args, "budget_bytes")
                        .unwrap_or(DEFAULT_INTEL_CONTEXT_BUDGET_BYTES),
                    hops,
                    include_tests: opt_bool(args, "include_tests").unwrap_or(false),
                    json: true,
                }
            }
            other => {
                return Err(ToolCallError::InvalidParams(format!(
                    "unknown xqua_intel op `{other}`"
                )));
            }
        };
        Ok((|| {
            let home = self.open_home(host)?;
            let call_cwd =
                self.admitted_cwd(&home, host, explicit_cwd.as_deref(), session.as_deref())?;
            let output = intel::run_in_with_daemon(
                &home,
                host,
                &IntelArgs { cmd },
                &call_cwd,
                explicit_cwd.is_some(),
                false,
            )?;
            let data = filter_intel_language(output.data, opt_str(args, "language").as_deref());
            Ok(ToolOutcome::Ok { data })
        })())
    }

    fn dispatch_build(
        &self,
        host: &Host<'_>,
        op: Option<&'static str>,
        detail: DetailLevel,
        args: &BTreeMap<String, Value>,
    ) -> DispatchResult {
        let op = op.ok_or_else(|| ToolCallError::InvalidParams("missing `op`".to_string()))?;
        if op != "fix"
            && (args.contains_key("lint")
                || args.contains_key("clippy")
                || args.contains_key("dry_run"))
        {
            return Err(ToolCallError::InvalidParams(format!(
                "`lint`, `clippy`, and `dry_run` are only supported for op `fix`, not `{op}`"
            )));
        }
        if op != "test" && (args.contains_key("no_test_cache") || args.contains_key("rerun_flaky"))
        {
            return Err(ToolCallError::InvalidParams(format!(
                "`no_test_cache` and `rerun_flaky` are only supported for op `test`, not `{op}`"
            )));
        }
        let session = self.session_arg(args, "session");
        let explicit_cwd = opt_str(args, "cwd");
        let manifest_path = opt_str(args, "manifest_path");
        let packages = opt_str_vec(args, "packages");
        let exclude = opt_str_vec(args, "exclude");
        let workspace = opt_bool(args, "workspace").unwrap_or(false);
        let release = opt_bool(args, "release").unwrap_or(false);
        let affected = opt_bool(args, "affected").unwrap_or(false);
        let base = opt_str(args, "base");
        let no_run = opt_bool(args, "no_run").unwrap_or(false);
        let no_test_cache = opt_bool(args, "no_test_cache").unwrap_or(false);
        let rerun_flaky = opt_bool(args, "rerun_flaky").unwrap_or(false);
        let why_rerun = opt_bool(args, "why_rerun").unwrap_or(false);
        let via = opt_str(args, "via").unwrap_or_else(|| "native".to_string());
        let read_patch = match opt_str(args, "read_patch") {
            Some(raw) => Some(ReadPatchMode::parse(&raw).ok_or_else(|| {
                ToolCallError::InvalidParams(format!(
                    "invalid value `{raw}` for `read_patch`; allowed: auto, require, off"
                ))
            })?),
            None => None,
        };
        let extra_args = opt_str_vec(args, "extra_args");

        // M4: reject empty or leading-`-` package and exclude entries.
        for pkg in &packages {
            if pkg.is_empty() || pkg.starts_with('-') {
                return Err(ToolCallError::InvalidParams(format!(
                    "invalid package name `{pkg}`: must be non-empty and must not start with `-`"
                )));
            }
        }
        for spec in &exclude {
            if spec.is_empty() || spec.starts_with('-') {
                return Err(ToolCallError::InvalidParams(format!(
                    "invalid exclude package `{spec}`: must be non-empty and must not start with `-`"
                )));
            }
        }

        if op == "fix" {
            if read_patch.is_some() {
                return Err(ToolCallError::InvalidParams(
                    "`read_patch` is not supported for op `fix`".to_string(),
                ));
            }
            if no_run {
                return Err(ToolCallError::InvalidParams(
                    "`no_run` is not supported for op `fix`".to_string(),
                ));
            }
            if release {
                return Err(ToolCallError::InvalidParams(
                    "`release` is not supported for op `fix`".to_string(),
                ));
            }
            if !extra_args.is_empty() {
                return Err(ToolCallError::InvalidParams(
                    "`extra_args` is not supported for op `fix`".to_string(),
                ));
            }
            if args.contains_key("why_rerun") {
                return Err(ToolCallError::InvalidParams(
                    "`why_rerun` is not supported for op `fix`".to_string(),
                ));
            }
            if via == "cargo" {
                return Ok(Err(Error::operational(
                    "conformance.unsupported",
                    "xqua fix requires native engine",
                )));
            }
            let lint = opt_bool(args, "lint").unwrap_or(false);
            let clippy = opt_bool(args, "clippy").unwrap_or(false);
            let dry_run = opt_bool(args, "dry_run").unwrap_or(false);
            let eco = eco_arg(args);
            return Ok((|| {
                let home = self.open_home(host)?;
                let call_cwd =
                    self.admitted_cwd(&home, host, explicit_cwd.as_deref(), session.as_deref())?;
                let (_, canon_mp) = build::resolve_context_for_manifest(
                    &home,
                    host,
                    session.as_deref(),
                    &call_cwd,
                    manifest_path.as_deref().map(Path::new),
                )?;
                let fix_args = FixArgs {
                    input: session,
                    manifest_path: canon_mp,
                    machine_applicable: true,
                    lint,
                    clippy,
                    affected,
                    base,
                    dry_run,
                    packages,
                    excludes: exclude,
                    workspace,
                    all_targets: false,
                    lib: false,
                    bins: false,
                    tests: false,
                    eco,
                    sandbox: None,
                    json: true,
                };
                let (data, exit) =
                    fix::run_in_with_daemon(&home, host, &fix_args, &call_cwd, false)?;
                if exit == 0 {
                    Ok(ToolOutcome::Ok { data })
                } else {
                    Ok(ToolOutcome::NonZeroExit { exit, data })
                }
            })());
        }

        if op == "prove" {
            let prove_lane = opt_str(args, "prove_lane");
            let target = opt_str(args, "target");
            let seed = opt_str(args, "seed");
            let require = opt_bool(args, "require").unwrap_or(false);
            let mut argv = vec!["xqua".to_string(), "prove".to_string()];
            match prove_lane.as_deref() {
                None | Some("all") => {}
                Some("fuzz") => argv.push("fuzz".to_string()),
                Some("sim") => argv.push("sim".to_string()),
                Some("formal") => argv.push("formal".to_string()),
                Some("model") => argv.push("model".to_string()),
                Some(other) => {
                    return Err(ToolCallError::InvalidParams(format!(
                        "invalid `prove_lane` value `{other}`; expected all, fuzz, sim, formal, or model"
                    )));
                }
            }
            if let Some(s) = &session {
                argv.push("--in".to_string());
                argv.push(s.clone());
            }
            if let Some(t) = &target {
                argv.push("--target".to_string());
                argv.push(t.clone());
            }
            if let Some(sd) = &seed {
                argv.push("--seed".to_string());
                argv.push(sd.clone());
            }
            if affected {
                argv.push("--affected".to_string());
            }
            if let Some(b) = &base {
                argv.push("--base".to_string());
                argv.push(b.clone());
            }
            if require {
                argv.push("--require".to_string());
            }
            if let Some(rp) = read_patch {
                argv.push("--read-patch".to_string());
                argv.push(rp.as_str().to_string());
            }
            argv.push("--json".to_string());
            return Ok((|| {
                let home = self.open_home(host)?;
                let call_cwd =
                    self.admitted_cwd(&home, host, explicit_cwd.as_deref(), session.as_deref())?;
                let out = prove::run_argv_with_daemon(&home, host, &call_cwd, &argv, false, false)?;
                let data = project_prove_data(out.data, detail);
                if out.exit == 0 {
                    Ok(ToolOutcome::Ok { data })
                } else {
                    Ok(ToolOutcome::NonZeroExit {
                        exit: out.exit,
                        data,
                    })
                }
            })());
        }

        if op == "prove_promote" {
            let crash_id = opt_str(args, "crash_id")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ToolCallError::InvalidParams("missing required `crash_id`".to_string())
                })?;
            let target = opt_str(args, "target");
            let mut argv = vec![
                "xqua".to_string(),
                "prove".to_string(),
                "promote".to_string(),
                crash_id,
            ];
            if let Some(s) = &session {
                argv.push("--in".to_string());
                argv.push(s.clone());
            }
            if let Some(t) = &target {
                argv.push("--target".to_string());
                argv.push(t.clone());
            }
            argv.push("--json".to_string());
            return Ok((|| {
                let home = self.open_home(host)?;
                let call_cwd =
                    self.admitted_cwd(&home, host, explicit_cwd.as_deref(), session.as_deref())?;
                let out = prove::run_argv_with_daemon(&home, host, &call_cwd, &argv, false, false)?;
                if out.exit == 0 {
                    Ok(ToolOutcome::Ok { data: out.data })
                } else {
                    Ok(ToolOutcome::NonZeroExit {
                        exit: out.exit,
                        data: out.data,
                    })
                }
            })());
        }

        // M4 + Section 5: reject reserved flags in extra_args before `--`.
        validate_build_extra_args(&extra_args, affected)?;

        let mut argv = vec!["xqua".to_string(), op.to_string()];
        // M4: when via == "cargo", emit ["--via", "cargo"] before all typed flags.
        if via == "cargo" {
            argv.push("--via".to_string());
            argv.push("cargo".to_string());
        }
        for pkg in &packages {
            argv.push("-p".to_string());
            argv.push(pkg.clone());
        }
        for spec in &exclude {
            argv.push("--exclude".to_string());
            argv.push(spec.clone());
        }
        if workspace {
            argv.push("--workspace".to_string());
        }
        if release {
            argv.push("--release".to_string());
        }
        if no_run {
            argv.push("--no-run".to_string());
        }
        if no_test_cache {
            argv.push("--no-test-cache".to_string());
        }
        if rerun_flaky {
            argv.push("--rerun-flaky".to_string());
        }
        if why_rerun {
            argv.push("--why-rerun".to_string());
        }
        if via == "cargo"
            && let Some(raw) = &manifest_path
        {
            argv.push("--manifest-path".to_string());
            argv.push(raw.clone());
        }

        Ok((|| {
            let home = self.open_home(host)?;
            let call_cwd =
                self.admitted_cwd(&home, host, explicit_cwd.as_deref(), session.as_deref())?;
            let mut argv = argv;
            if via != "cargo"
                && let Some(raw) = &manifest_path
            {
                let (_, canon_mp) = build::resolve_context_for_manifest(
                    &home,
                    host,
                    session.as_deref(),
                    &call_cwd,
                    Some(Path::new(raw)),
                )?;
                if let Some(mp) = canon_mp {
                    let mp_str = mp.to_str().ok_or_else(|| {
                        Error::usage("manifest.path_invalid", "manifest-path must be valid UTF-8")
                    })?;
                    argv.push("--manifest-path".to_string());
                    argv.push(mp_str.to_string());
                }
            }
            let eco = eco_arg(args);
            let eco_filter = match eco.as_deref() {
                Some("rust") => xqua_eco_js::EcosystemFilter::Rust,
                Some("js") => xqua_eco_js::EcosystemFilter::Js,
                Some("python") => xqua_eco_js::EcosystemFilter::Python,
                Some("go") => xqua_eco_js::EcosystemFilter::Go,
                Some("all") => xqua_eco_js::EcosystemFilter::All,
                _ => xqua_eco_js::EcosystemFilter::Auto,
            };
            if let Some(eco) = &eco {
                argv.push("--eco".to_string());
                argv.push(eco.clone());
            }
            argv.extend(extra_args);
            let cli = BridgeCli {
                argv,
                input: session,
                json: true,
                lock_timeout: Some(self.lock_timeout_secs),
                affected,
                granularity: None,
                base,
                parse_error: None,
                read_patch,
                incremental: None,
                no_remote: false,
                remote_require: false,
                cwd: Some(call_cwd),
                eco: eco_filter,
                sandbox: None,
                allow_daemon_auto_start: false,
                no_failure_context: opt_bool(args, "failure_context") == Some(false),
                context_budget_bytes: opt_usize(args, "context_budget_bytes"),
                ceiling: None,
                dev_codegen: None,
                link_splice: None,
                capability_profile: None,
            };
            let (raw_data, exit) = build::run_bridge(&home, host, &cli)?;
            let home = home.renew_lock_deadline(host.clock.mono_ns());
            let data = project_build_data(&home, host, raw_data, exit, detail);
            if exit == 0 {
                Ok(ToolOutcome::Ok { data })
            } else {
                Ok(ToolOutcome::NonZeroExit { exit, data })
            }
        })())
    }

    fn dispatch_fmt(&self, host: &Host<'_>, args: &BTreeMap<String, Value>) -> DispatchResult {
        let check = opt_bool(args, "check").unwrap_or(true);
        let all = opt_bool(args, "all").unwrap_or(false);
        let session = self.session_arg(args, "session");
        let explicit_cwd = opt_str(args, "cwd");
        let toolchain = opt_str(args, "toolchain");

        Ok((|| {
            let home = self.open_home(host)?;
            let call_cwd =
                self.admitted_cwd(&home, host, explicit_cwd.as_deref(), session.as_deref())?;
            let fmt_args = FmtArgs {
                in_session: session,
                toolchain,
                check,
                all,
                sandbox: None,
                eco: opt_str(args, "eco"),
                json: true,
                rustfmt_args: Vec::new(),
                ceiling: None,
            };
            let (data, exit) = fmt::run_in(&home, host, &fmt_args, &call_cwd)?;
            if exit == 0 {
                Ok(ToolOutcome::Ok { data })
            } else {
                Ok(ToolOutcome::NonZeroExit { exit, data })
            }
        })())
    }

    fn dispatch_session(
        &self,
        host: &Host<'_>,
        op: Option<&'static str>,
        args: &BTreeMap<String, Value>,
    ) -> DispatchResult {
        let op = op.ok_or_else(|| ToolCallError::InvalidParams("missing `op`".to_string()))?;
        let mut cmd = match op {
            "ls" => SessionCmd::Ls {
                namespace: opt_str(args, "namespace"),
                json: true,
            },
            "status" => SessionCmd::Status {
                id: req_str(args, "id", "status")?,
                json: true,
            },
            "new" => SessionCmd::New {
                workspace: opt_str(args, "workspace"),
                slug: req_str(args, "slug", "new")?,
                repos: opt_str_vec(args, "repos"),
                kind: opt_str(args, "kind").unwrap_or_else(|| "work".to_string()),
                bases: opt_str(args, "base").into_iter().collect(),
                namespace: opt_str(args, "namespace"),
                label: opt_str(args, "label"),
                json: true,
            },
            "open" => SessionCmd::Open {
                id: req_str(args, "id", "open")?,
                json: true,
            },
            "snapshot" => SessionCmd::Snapshot {
                id: req_str(args, "id", "snapshot")?,
                snapshot_id: opt_str(args, "snapshot_id"),
                label: opt_str(args, "label"),
                json: true,
            },
            "snapshots" => SessionCmd::Snapshots {
                id: req_str(args, "id", "snapshots")?,
                json: true,
            },
            "restore" => SessionCmd::Restore {
                id: req_str(args, "id", "restore")?,
                snapshot_id: req_str(args, "snapshot_id", "restore")?,
                json: true,
            },
            "fork" => SessionCmd::Fork {
                id: req_str(args, "id", "fork")?,
                slug: req_str(args, "slug", "fork")?,
                from_snapshot: opt_str(args, "snapshot_id"),
                open: opt_bool(args, "open").unwrap_or(false),
                json: true,
            },
            "stats" => SessionCmd::Stats {
                id: req_str(args, "id", "stats")?,
                json: true,
            },
            "gate" => SessionCmd::Gate {
                id: req_str(args, "id", "gate")?,
                json: true,
            },
            "land" => SessionCmd::Land {
                id: req_str(args, "id", "land")?,
                json: true,
            },
            "reconcile" => SessionCmd::Reconcile {
                id: req_str(args, "id", "reconcile")?,
                fetch: opt_bool(args, "fetch").unwrap_or(false),
                json: true,
            },
            "abandon" => SessionCmd::Abandon {
                id: req_str(args, "id", "abandon")?,
                keep_branch: opt_bool(args, "keep_branch").unwrap_or(false),
                json: true,
            },
            "recover" => SessionCmd::Recover {
                id: req_str(args, "id", "recover")?,
                json: true,
            },
            "lease_claim" => SessionCmd::Lease {
                cmd: LeaseCmd::Claim {
                    id: req_str(args, "id", "lease_claim")?,
                    paths: opt_str_vec(args, "paths"),
                    repo: lease_repo(args)?,
                    json: true,
                },
            },
            "lease_release" => SessionCmd::Lease {
                cmd: LeaseCmd::Release {
                    id: req_str(args, "id", "lease_release")?,
                    paths: opt_str_vec(args, "paths"),
                    repo: lease_repo(args)?,
                    json: true,
                },
            },
            "lease_ls" => SessionCmd::Lease {
                cmd: LeaseCmd::Ls {
                    namespace: opt_str(args, "namespace"),
                    repo: lease_repo(args)?,
                    session: opt_str(args, "id"),
                    json: true,
                },
            },
            "queue_enter" => SessionCmd::Queue {
                cmd: QueueCmd::Enter {
                    id: req_str(args, "id", "queue_enter")?,
                    json: true,
                },
            },
            "queue_step" => SessionCmd::Queue {
                cmd: QueueCmd::Step {
                    id: req_str(args, "id", "queue_step")?,
                    wait: "0s".to_string(),
                    json: true,
                },
            },
            "queue_leave" => SessionCmd::Queue {
                cmd: QueueCmd::Leave {
                    id: req_str(args, "id", "queue_leave")?,
                    json: true,
                },
            },
            "queue_ls" => SessionCmd::Queue {
                cmd: QueueCmd::Ls {
                    repo: lease_repo(args)?,
                    namespace: opt_str(args, "namespace"),
                    json: true,
                },
            },
            other => {
                return Err(ToolCallError::InvalidParams(format!(
                    "unknown xqua_session op `{other}`"
                )));
            }
        };
        Ok((|| {
            let home = self.open_home(host)?;
            self.confine(&home, host, &mut cmd)?;
            let step_id = match &cmd {
                SessionCmd::Queue {
                    cmd: QueueCmd::Step { id, .. },
                } => Some(SessionId::parse(id.clone())?),
                _ => None,
            };
            let output = match step_id {
                Some(id) => session::queue_step(&home, host, &id, None, &self.help_land(), false)?,
                None => session::run(&home, host, &SessionArgs { cmd })?,
            };
            Ok(ToolOutcome::Ok { data: output.data })
        })())
    }

    fn dispatch_gate(
        &self,
        host: &Host<'_>,
        op: Option<&'static str>,
        detail: DetailLevel,
        args: &BTreeMap<String, Value>,
    ) -> DispatchResult {
        let op = op.ok_or_else(|| ToolCallError::InvalidParams("missing `op`".to_string()))?;
        if matches!(
            op,
            "run" | "evidence_ls" | "evidence_show" | "evidence_verify" | "laws_eval"
        ) && args.contains_key("sign_key")
        {
            return Err(ToolCallError::InvalidParams(
                "`sign_key` is only supported for op `evidence_approve`".to_string(),
            ));
        }
        match op {
            "run" => {
                let session = req_str(args, "session", "run")?;
                let gate = req_str(args, "gate", "run")?;
                let explicit_cwd = opt_str(args, "cwd");
                let no_cache = opt_bool(args, "no_cache").unwrap_or(false);

                Ok((|| {
                    let home = self.open_home(host)?;
                    self.admit(&home, host, Some(&session), &self.base_cwd)?;
                    // M5: check SessionKind::Work BEFORE loading workspace so
                    // `gate.work_session` takes precedence over `workspace.not_found`.
                    let session_id = SessionId::parse(session.clone())?;
                    let status = Sessions::new(&home, host).status(session_id.as_str())?;
                    if status.record.kind != SessionKind::Work {
                        return Err(Error::usage(
                            "gate.work_session",
                            "a gate run needs a work session",
                        ));
                    }
                    let call_cwd = resolve_call_cwd(
                        &home,
                        host,
                        &self.base_cwd,
                        explicit_cwd.as_deref(),
                        Some(session_id.as_str()),
                    )?;
                    let workspace = Workspaces::new(&home, host).load(&status.record.workspace)?;
                    let gate_spec = workspace.gate(&gate).ok_or_else(|| {
                        Error::usage(
                            "gate.undeclared",
                            format!("the workspace does not declare gate {gate}"),
                        )
                    })?;

                    let run_args = run::gate_run_args(session_id.as_str(), gate_spec, no_cache);
                    let res = run::run_in_with_daemon(&home, host, &run_args, &call_cwd, false)?;
                    let exit = res.exit_code();
                    let mut data = run::result_value(&res);
                    if exit != 0 {
                        let home = home.renew_lock_deadline(host.clock.mono_ns());
                        let cas = Cas::new(&home, host);
                        let blob_key = if !res.record.stderr_blob.is_empty() {
                            res.record.stderr_blob.as_str()
                        } else {
                            res.record.stdout_blob.as_str()
                        };
                        if let Some((excerpt, omitted)) =
                            read_cas_excerpt(&cas, blob_key, detail.excerpt_budget())
                            && let Some(map) = data.as_object_mut()
                        {
                            map.insert("stderr_excerpt".to_string(), json!(excerpt));
                            if omitted > 0 {
                                map.insert(
                                    "stderr_excerpt_omitted_bytes".to_string(),
                                    json!(omitted),
                                );
                            }
                        }
                        Ok(ToolOutcome::NonZeroExit { exit, data })
                    } else {
                        Ok(ToolOutcome::Ok { data })
                    }
                })())
            }
            "evidence_ls" | "evidence_show" | "evidence_verify" | "evidence_approve" => {
                let mut session = self.session_arg(args, "session");
                let cmd = match op {
                    "evidence_ls" => EvidenceCmd::Ls {
                        session: session.clone(),
                        kind: opt_str(args, "kind"),
                        json: true,
                    },
                    "evidence_show" => EvidenceCmd::Show {
                        id: req_str(args, "evidence_id", "evidence_show")?,
                        json: true,
                    },
                    "evidence_verify" => EvidenceCmd::Verify {
                        from: opt_str(args, "from"),
                        json: true,
                    },
                    _ => {
                        let reviewer = req_str(args, "reviewer_session", "evidence_approve")?;
                        session = Some(reviewer.clone());
                        EvidenceCmd::Approve {
                            gate_id: req_str(args, "evidence_id", "evidence_approve")?,
                            session: reviewer,
                            sign_key: opt_str(args, "sign_key"),
                            json: true,
                        }
                    }
                };
                Ok((|| {
                    let home = self.open_home(host)?;
                    self.admit(&home, host, session.as_deref(), &self.base_cwd)?;
                    let output = evidence::run(&home, host, &EvidenceArgs { cmd })?;
                    Ok(ToolOutcome::Ok { data: output.data })
                })())
            }
            "laws_eval" => {
                let session = self.session_arg(args, "session");
                let explicit_cwd = opt_str(args, "cwd");
                Ok((|| {
                    let home = self.open_home(host)?;
                    let call_cwd = self.admitted_cwd(
                        &home,
                        host,
                        explicit_cwd.as_deref(),
                        session.as_deref(),
                    )?;
                    let res = laws::run_in(
                        &home,
                        host,
                        &LawsArgs {
                            cmd: LawsCmd::Eval {
                                input: session,
                                base: None,
                                baseline: None,
                                compare_best: false,
                                snapshot_on_keep: false,
                                label: None,
                                json: true,
                            },
                        },
                        &call_cwd,
                    )?;
                    if res.exit == 0 {
                        Ok(ToolOutcome::Ok { data: res.data })
                    } else {
                        Ok(ToolOutcome::NonZeroExit {
                            exit: res.exit,
                            data: res.data,
                        })
                    }
                })())
            }
            other => Err(ToolCallError::InvalidParams(format!(
                "unknown xqua_gate op `{other}`"
            ))),
        }
    }

    fn dispatch_workspace(
        &self,
        host: &Host<'_>,
        op: Option<&'static str>,
        detail: DetailLevel,
        args: &BTreeMap<String, Value>,
    ) -> DispatchResult {
        let op = op.ok_or_else(|| ToolCallError::InvalidParams("missing `op`".to_string()))?;
        if matches!(
            op,
            "run" | "evidence_ls" | "evidence_show" | "evidence_verify" | "laws_eval"
        ) && args.contains_key("sign_key")
        {
            return Err(ToolCallError::InvalidParams(
                "`sign_key` is only supported for op `evidence_approve`".to_string(),
            ));
        }
        match op {
            "ls" | "status" | "doctor" => {
                for key in [
                    "task",
                    "params",
                    "dry_run",
                    "no_cache",
                    "session",
                    "cwd",
                    "jobs",
                    "read_patch",
                ] {
                    if args.contains_key(key) {
                        return Err(ToolCallError::InvalidParams(format!(
                            "`{key}` is not supported for xqua_workspace op `{op}`"
                        )));
                    }
                }
                match op {
                    "ls" => Ok((|| {
                        let home = self.open_home(host)?;
                        let output = workspace::run(
                            &home,
                            host,
                            &WorkspaceArgs {
                                cmd: WorkspaceCmd::Ls { json: true },
                            },
                        )?;
                        Ok(ToolOutcome::Ok { data: output.data })
                    })()),
                    "status" => Ok((|| {
                        let home = self.open_home(host)?;
                        let output = workspace::run(
                            &home,
                            host,
                            &WorkspaceArgs {
                                cmd: WorkspaceCmd::Status { json: true },
                            },
                        )?;
                        Ok(ToolOutcome::Ok { data: output.data })
                    })()),
                    "doctor" => Ok((|| {
                        let output = doctor::run_in(
                            host,
                            &DoctorArgs {
                                json: true,
                                verify_cas: false,
                            },
                            self.timeout_ns(),
                            Some(&self.base_cwd),
                        )?;
                        Ok(ToolOutcome::Ok { data: output.data })
                    })()),
                    _ => unreachable!(),
                }
            }
            "task_ls" => {
                for key in [
                    "task",
                    "params",
                    "dry_run",
                    "no_cache",
                    "jobs",
                    "read_patch",
                ] {
                    if args.contains_key(key) {
                        return Err(ToolCallError::InvalidParams(format!(
                            "`{key}` is not supported for xqua_workspace op `task_ls`"
                        )));
                    }
                }
                let session = self.session_arg(args, "session");
                let explicit_cwd = opt_str(args, "cwd");
                Ok((|| {
                    let home = self.open_home(host)?;
                    let call_cwd = self.admitted_cwd(
                        &home,
                        host,
                        explicit_cwd.as_deref(),
                        session.as_deref(),
                    )?;
                    let output = task::run_ls_in(&home, host, session.as_deref(), &call_cwd)?;
                    Ok(ToolOutcome::Ok { data: output.data })
                })())
            }
            "task_run" => {
                let task_name = req_str(args, "task", "task_run")?;
                let session = self.session_arg(args, "session");
                let explicit_cwd = opt_str(args, "cwd");
                let dry_run = opt_bool(args, "dry_run").unwrap_or(false);
                let no_cache = opt_bool(args, "no_cache").unwrap_or(false);
                let jobs = opt_usize(args, "jobs").map(|j| j as u32);
                let read_patch = match opt_str(args, "read_patch") {
                    Some(raw) => Some(ReadPatchMode::parse(&raw).ok_or_else(|| {
                        ToolCallError::InvalidParams(format!(
                            "invalid value `{raw}` for `read_patch`; allowed: auto, require, off"
                        ))
                    })?),
                    None => None,
                };
                let parsed_params = parse_mcp_task_params(args.get("params"))?;

                Ok((|| {
                    let home = self.open_home(host)?;
                    let call_cwd = self.admitted_cwd(
                        &home,
                        host,
                        explicit_cwd.as_deref(),
                        session.as_deref(),
                    )?;
                    let mut res = task::run_task_in(
                        &home,
                        host,
                        TaskRunRequest {
                            name: &task_name,
                            in_session: session.as_deref(),
                            params: parsed_params,
                            dry_run,
                            no_cache,
                            jobs,
                            read_patch,
                            no_remote: false,
                            remote_require: false,
                            json: true,
                            why_rerun: false,
                            excerpt_budget: detail.excerpt_budget(),
                            allow_daemon_auto_start: false,
                        },
                        &call_cwd,
                    )?;
                    if res.exit != 0 {
                        if let Some((excerpt, omitted)) = res.primary_stderr_excerpt
                            && let Some(map) = res.data.as_object_mut()
                        {
                            map.insert("stderr_excerpt".to_string(), json!(excerpt));
                            if omitted > 0 {
                                map.insert(
                                    "stderr_excerpt_omitted_bytes".to_string(),
                                    json!(omitted),
                                );
                            }
                        }
                        Ok(ToolOutcome::NonZeroExit {
                            exit: res.exit,
                            data: res.data,
                        })
                    } else {
                        Ok(ToolOutcome::Ok { data: res.data })
                    }
                })())
            }
            other => Err(ToolCallError::InvalidParams(format!(
                "unknown xqua_workspace op `{other}`"
            ))),
        }
    }
}

/// Resolve effective `cwd` for one MCP tool call without mutating process `cwd`.
///
/// Enforces M1: canonicalizes `explicit_cwd` (verifying `is_dir()`) and rejects
/// any `explicit_cwd` outside the session's canonical worktrees (even for 1-repo
/// sessions).
fn resolve_call_cwd(
    home: &Home,
    host: &Host<'_>,
    base_cwd: &Path,
    explicit_cwd: Option<&str>,
    session: Option<&str>,
) -> Result<PathBuf> {
    if let Some(raw) = explicit_cwd {
        let p = Path::new(raw);
        let candidate = if p.is_absolute() {
            p.to_path_buf()
        } else {
            base_cwd.join(p)
        };
        // Canonicalize before metadata so symlinks to directories resolve to
        // their real target directory (and outside-session symlinks fail with
        // `run.cwd_outside_session` instead of `mcp.invalid_cwd`).
        let canon = host.fs.canonicalize(&candidate).map_err(|_| {
            Error::usage(
                "mcp.invalid_cwd",
                format!("cwd {} does not exist", candidate.display()),
            )
        })?;
        let meta = host.fs.metadata(&canon).map_err(|_| {
            Error::usage(
                "mcp.invalid_cwd",
                format!("cwd {} does not exist", candidate.display()),
            )
        })?;
        if !meta.is_dir {
            return Err(Error::usage(
                "mcp.invalid_cwd",
                format!("cwd {} is not a directory", candidate.display()),
            ));
        }
        if let Some(id_str) = session {
            let id = SessionId::parse(id_str.to_string())?;
            let status = Sessions::new(home, host).status(id.as_str())?;
            let inside = status
                .record
                .repos
                .iter()
                .any(|r| path_contains(host, Path::new(&r.worktree), &canon));
            if !inside {
                return Err(Error::usage(
                    "run.cwd_outside_session",
                    format!(
                        "{} is not inside a worktree of session {}",
                        canon.display(),
                        status.record.id
                    ),
                ));
            }
        }
        return Ok(canon);
    }

    if let Some(id_str) = session {
        let id = SessionId::parse(id_str.to_string())?;
        let status = Sessions::new(home, host).status(id.as_str())?;
        let inside = status
            .record
            .repos
            .iter()
            .any(|r| path_contains(host, Path::new(&r.worktree), base_cwd));
        if inside {
            return Ok(base_cwd.to_path_buf());
        }
        if status.record.repos.len() == 1 {
            let wt = Path::new(&status.record.repos[0].worktree);
            return Ok(host
                .fs
                .canonicalize(wt)
                .unwrap_or_else(|_| wt.to_path_buf()));
        }
        return Err(Error::usage(
            "run.cwd_outside_session",
            format!(
                "{} is not inside a worktree of session {}",
                base_cwd.display(),
                status.record.id
            ),
        ));
    }

    Ok(base_cwd.to_path_buf())
}

fn validate_build_extra_args(
    extra_args: &[String],
    affected: bool,
) -> std::result::Result<(), ToolCallError> {
    const FORBIDDEN_EXACT: &[&str] = &[
        "--json",
        "--in",
        "--lock-timeout",
        "--via",
        "--affected",
        "--base",
        "--progress",
        "-h",
        "--help",
        "--sandbox",
        "--network",
        "--read-patch",
        "--why-rerun",
        "--no-remote",
        "--remote-require",
        "--manifest-path",
        "--target-dir",
        "-V",
        "--version",
        "--no-failure-context",
        "--context-budget-bytes",
    ];
    const FORBIDDEN_PREFIX: &[&str] = &[
        "--in=",
        "--lock-timeout=",
        "--via=",
        "--base=",
        "--progress=",
        "--sandbox=",
        "--read-patch=",
        "--why-rerun=",
        "--no-remote=",
        "--remote-require=",
        "--manifest-path=",
        "--target-dir=",
        "--context-budget-bytes=",
    ];

    for token in extra_args {
        if token == "--" {
            break;
        }
        if FORBIDDEN_EXACT.contains(&token.as_str())
            || FORBIDDEN_PREFIX.iter().any(|p| token.starts_with(p))
        {
            return Err(ToolCallError::InvalidParams(format!(
                "forbidden flag `{token}` in extra_args before `--`"
            )));
        }
        if affected && token.starts_with("-p") && token.len() > 2 {
            return Err(ToolCallError::InvalidParams(format!(
                "attached package flag `{token}` is forbidden in extra_args with affected=true; use `packages`"
            )));
        }
    }
    Ok(())
}

/// Compact per-ecosystem summary keys of a polyglot run (the sealed phase
/// summary shape; nested `receipt` and `units` never reach compact output).
const POLYGLOT_PHASE_KEYS: [(&str, &[&str]); 4] = [
    ("rust", &["exit", "evidence", "state"]),
    ("js", &["exit", "buildkey", "nm_key", "network"]),
    ("python", &["exit", "buildkey", "env_key", "network"]),
    ("go", &["exit", "buildkey", "modcache_key", "network"]),
];

/// Compact `xqua_build` data for a JS, Python, Go, or polyglot run.
fn compact_eco_data(raw: &Value, eco: &str) -> Value {
    let mut out = Map::new();
    for key in [
        "ecosystem",
        "engine",
        "state",
        "exit",
        "evidence",
        "replayed",
        "skipped",
        "widened",
        "buildkey",
        "nm_key",
        "env_key",
        "modcache_key",
        "diagnostics",
        "tests",
        "failure_context",
        "artifacts",
        "affected",
        "affected_empty",
        "changed_files",
    ] {
        if let Some(v) = raw.get(key) {
            out.insert(key.to_string(), v.clone());
        }
    }
    if eco == "polyglot" {
        for (phase, keys) in POLYGLOT_PHASE_KEYS {
            if let Some(sub) = raw.get(phase).and_then(Value::as_object) {
                let summary: Map<String, Value> = keys
                    .iter()
                    .filter_map(|key| sub.get(*key).map(|v| (key.to_string(), v.clone())))
                    .collect();
                out.insert(phase.to_string(), Value::Object(summary));
            }
        }
    }
    Value::Object(out)
}

fn project_build_data(
    home: &Home,
    host: &Host<'_>,
    mut raw: Value,
    exit: i32,
    detail: DetailLevel,
) -> Value {
    let is_native = raw.get("engine").and_then(Value::as_str) == Some("native");
    let cas = Cas::new(home, host);
    let cap = detail.excerpt_budget();

    if is_native {
        let fallback_stderr = raw
            .as_object_mut()
            .and_then(|map| map.remove("fallback_stderr"))
            .and_then(|v| v.as_str().map(str::to_string))
            .filter(|s| !s.is_empty());
        let mut failed_units = Vec::new();
        let mut failed_keys = Vec::new();
        if let Some(units) = raw
            .get("receipt")
            .and_then(|r| r.get("units"))
            .and_then(Value::as_array)
        {
            for u in units {
                if u.get("state").and_then(Value::as_str) == Some("failed") {
                    if let Some(name) = u.get("unit").and_then(Value::as_str) {
                        failed_units.push(name.to_string());
                    }
                    if let Some(key) = u.get("action_key").and_then(Value::as_str) {
                        failed_keys.push(key.to_string());
                    }
                }
            }
        }
        let excerpt = if exit != 0 {
            if let Some(fb) = fallback_stderr {
                let (prefix, omitted) = truncate_utf8(&fb, cap);
                Some((prefix.to_string(), omitted))
            } else {
                collect_native_stderr_excerpt(&cas, &failed_keys, cap)
            }
        } else {
            None
        };

        if detail == DetailLevel::Compact {
            let mut out = Map::new();
            for key in [
                "engine",
                "state",
                "exit",
                "evidence",
                "enginekey",
                "units",
                "executed",
                "fresh",
                "racy",
                "shared_hits",
                "executed_portable",
                "external_path_deps",
                "ecosystem",
                "diagnosis",
                "diagnostics",
                "artifacts",
                "tests",
                "failure_context",
                "affected",
                "affected_empty",
                "changed_files",
                "why_rerun",
                "remote",
                "remote_unapproved",
            ] {
                if let Some(v) = raw.get(key) {
                    out.insert(key.to_string(), v.clone());
                }
            }
            if !failed_units.is_empty() {
                out.insert("failed_units".to_string(), json!(failed_units));
            }
            if let Some((text, omitted)) = excerpt {
                out.insert("stderr_excerpt".to_string(), json!(text));
                if omitted > 0 {
                    out.insert("stderr_excerpt_omitted_bytes".to_string(), json!(omitted));
                }
            }
            let mut out = Value::Object(out);
            shorten_failed_test(&mut out);
            out
        } else {
            if let Some(map) = raw.as_object_mut() {
                if !failed_units.is_empty() {
                    map.insert("failed_units".to_string(), json!(failed_units));
                }
                if let Some((text, omitted)) = excerpt {
                    map.insert("stderr_excerpt".to_string(), json!(text));
                    if omitted > 0 {
                        map.insert("stderr_excerpt_omitted_bytes".to_string(), json!(omitted));
                    }
                }
            }
            raw
        }
    } else if let Some(eco) = raw
        .get("ecosystem")
        .and_then(Value::as_str)
        .filter(|eco| matches!(*eco, "js" | "python" | "go" | "polyglot"))
    {
        if detail == DetailLevel::Full {
            return raw;
        }
        compact_eco_data(&raw, eco)
    } else {
        let excerpt = if exit != 0 {
            let stderr_key = raw.get("stderr_blob").and_then(Value::as_str).unwrap_or("");
            let stdout_key = raw.get("stdout_blob").and_then(Value::as_str).unwrap_or("");
            read_cas_excerpt(&cas, stderr_key, cap)
                .or_else(|| read_cas_excerpt(&cas, stdout_key, cap))
        } else {
            None
        };

        if detail == DetailLevel::Compact {
            let mut out = Map::new();
            for key in [
                "key",
                "replayed",
                "state",
                "exit",
                "session",
                "checkout",
                "evidence",
                "buildkey",
                "vendor_id",
                "diagnosis",
                "affected",
                "affected_empty",
                "changed_files",
            ] {
                if let Some(v) = raw.get(key) {
                    out.insert(key.to_string(), v.clone());
                }
            }
            if let Some((text, omitted)) = excerpt {
                out.insert("stderr_excerpt".to_string(), json!(text));
                if omitted > 0 {
                    out.insert("stderr_excerpt_omitted_bytes".to_string(), json!(omitted));
                }
            }
            Value::Object(out)
        } else {
            if let Some(map) = raw.as_object_mut()
                && let Some((text, omitted)) = excerpt
            {
                map.insert("stderr_excerpt".to_string(), json!(text));
                if omitted > 0 {
                    map.insert("stderr_excerpt_omitted_bytes".to_string(), json!(omitted));
                }
            }
            raw
        }
    }
}

const COMPACT_PROVE_MAX_BYTES: usize = 32_768;
const COMPACT_CRASH_PREVIEW_BYTES: usize = 512;
const COMPACT_GOAL_EXCERPTS_MAX: usize = 4;
const COMPACT_GOAL_EXCERPT_BYTES: usize = 2_048;

fn project_prove_data(raw: Value, detail: DetailLevel) -> Value {
    if detail == DetailLevel::Full {
        return raw;
    }

    let mut out = Map::new();
    for key in [
        "schema",
        "ws_key",
        "evidence",
        "skipped_all",
        "exit_code",
        "failure_code",
        "failure_message",
        "affected",
        "remote_unapproved",
    ] {
        if let Some(val) = raw.get(key) {
            out.insert(key.to_string(), val.clone());
        }
    }
    if let Some(summary) = raw.get("summary") {
        out.insert("summary".to_string(), summary.clone());
        if let Some(lanes) = summary.get("lanes_executed") {
            out.insert("lanes".to_string(), lanes.clone());
        }
    }

    if let Some(fuzz_arr) = raw.get("fuzz").and_then(Value::as_array) {
        let projected: Vec<Value> = fuzz_arr
            .iter()
            .take(16)
            .map(|entry| {
                let mut obj = Map::new();
                for k in [
                    "target",
                    "package",
                    "engine",
                    "runs_executed",
                    "corpus_size",
                    "new_corpus_entries",
                    "unique_cov_digests",
                    "passed",
                    "duration_ms",
                    "corpus_tree",
                    "sandbox",
                    "net_enforced",
                    "read_patch_status",
                    "impurities",
                ] {
                    if let Some(v) = entry.get(k) {
                        obj.insert(k.to_string(), v.clone());
                    }
                }
                if let Some(crashes) = entry.get("crashes").and_then(Value::as_array) {
                    let proj_crashes: Vec<Value> = crashes
                        .iter()
                        .take(8)
                        .map(|c| {
                            let mut co = Map::new();
                            for ck in [
                                "crash_id",
                                "target",
                                "raw_blob",
                                "minimized_blob",
                                "raw_size",
                                "minimized_size",
                                "failure_sig",
                                "panic_location",
                                "repro_cmd",
                                "seed_hex",
                                "promoted_path",
                            ] {
                                if let Some(cv) = c.get(ck) {
                                    co.insert(ck.to_string(), cv.clone());
                                }
                            }
                            if let Some(hex) =
                                c.get("minimized_preview_hex").and_then(Value::as_str)
                            {
                                let (prefix, _) = truncate_utf8(hex, COMPACT_CRASH_PREVIEW_BYTES);
                                co.insert("minimized_preview_hex".to_string(), json!(prefix));
                            }
                            if let Some(msg) = c.get("panic_message").and_then(Value::as_str) {
                                let (prefix, _) = truncate_utf8(msg, COMPACT_CRASH_PREVIEW_BYTES);
                                co.insert("panic_message".to_string(), json!(prefix));
                            }
                            Value::Object(co)
                        })
                        .collect();
                    obj.insert("crashes".to_string(), Value::Array(proj_crashes));
                }
                Value::Object(obj)
            })
            .collect();
        out.insert("fuzz".to_string(), Value::Array(projected));
    }

    if let Some(sim_arr) = raw.get("sim").and_then(Value::as_array) {
        let projected: Vec<Value> = sim_arr
            .iter()
            .take(16)
            .map(|entry| {
                let mut obj = Map::new();
                for k in [
                    "target",
                    "kind",
                    "passed",
                    "check_determinism",
                    "root_seed_hex",
                    "seeds_total",
                    "seeds_passed",
                    "ticks",
                    "nodes",
                    "nondeterminism_detected",
                    "suites_passed",
                    "repro_banner",
                    "sandbox",
                    "net_enforced",
                    "read_patch_status",
                    "impurities",
                    "duration_ms",
                ] {
                    if let Some(v) = entry.get(k) {
                        obj.insert(k.to_string(), v.clone());
                    }
                }
                if let Some(failed) = entry.get("failed_seeds").and_then(Value::as_array) {
                    let proj_failed: Vec<Value> = failed
                        .iter()
                        .take(16)
                        .map(|f| {
                            let mut fo = Map::new();
                            for fk in [
                                "target",
                                "seed_hex",
                                "reason",
                                "exit_code",
                                "rng_trace_digest",
                                "repro_cmd",
                                "stdout_blob",
                                "stderr_blob",
                            ] {
                                if let Some(fv) = f.get(fk) {
                                    fo.insert(fk.to_string(), fv.clone());
                                }
                            }
                            Value::Object(fo)
                        })
                        .collect();
                    obj.insert("failed_seeds".to_string(), Value::Array(proj_failed));
                }
                Value::Object(obj)
            })
            .collect();
        out.insert("sim".to_string(), Value::Array(projected));
    }

    if let Some(formal) = raw.get("formal").and_then(Value::as_object) {
        let mut fobj = Map::new();
        for k in [
            "lean_configured",
            "lean_available",
            "lean_passed",
            "replayed",
            "toolchain",
            "lake_dir",
            "targets",
            "theorems_verified_count",
            "sorry_count",
            "untracked_axioms",
            "cert_record",
            "olean_tree",
            "audit_blob",
            "log_blob",
            "read_patch_blob",
            "read_patch_status",
            "sandbox",
            "net_enforced",
            "assumptions",
            "rust_formal",
        ] {
            if let Some(v) = formal.get(k) {
                fobj.insert(k.to_string(), v.clone());
            }
        }
        if let Some(excerpts) = formal.get("goal_excerpts").and_then(Value::as_array) {
            let capped: Vec<Value> = excerpts
                .iter()
                .take(COMPACT_GOAL_EXCERPTS_MAX)
                .map(|g| {
                    let mut go = Map::new();
                    for gk in ["file", "line", "declaration"] {
                        if let Some(gv) = g.get(gk) {
                            go.insert(gk.to_string(), gv.clone());
                        }
                    }
                    if let Some(txt) = g.get("excerpt").and_then(Value::as_str) {
                        let (prefix, _) = truncate_utf8(txt, COMPACT_GOAL_EXCERPT_BYTES);
                        go.insert("excerpt".to_string(), json!(prefix));
                    }
                    Value::Object(go)
                })
                .collect();
            fobj.insert("goal_excerpts".to_string(), Value::Array(capped));
        }
        out.insert("formal".to_string(), Value::Object(fobj));
    }

    if let Some(model_arr) = raw.get("model").and_then(Value::as_array) {
        let projected: Vec<Value> = model_arr
            .iter()
            .take(16)
            .map(|entry| {
                let mut obj = Map::new();
                for k in [
                    "target",
                    "kind",
                    "search",
                    "status",
                    "passed",
                    "replayed",
                    "states_explored",
                    "transitions_taken",
                    "max_depth_reached",
                    "max_states_bound",
                    "max_depth_bound",
                    "check_deadlock",
                    "cert_record",
                    "trace_blob",
                    "sandbox",
                    "net_enforced",
                    "read_patch_status",
                    "impurities",
                    "duration_ms",
                ] {
                    if let Some(v) = entry.get(k) {
                        obj.insert(k.to_string(), v.clone());
                    }
                }
                if let Some(cx) = entry.get("counterexample").and_then(Value::as_object) {
                    let mut cxo = Map::new();
                    for ck in ["kind", "invariant", "depth"] {
                        if let Some(cv) = cx.get(ck) {
                            cxo.insert(ck.to_string(), cv.clone());
                        }
                    }
                    if let Some(trace) = cx.get("trace").and_then(Value::as_array) {
                        let proj_trace: Vec<Value> = trace.iter().take(16).cloned().collect();
                        cxo.insert("trace".to_string(), Value::Array(proj_trace));
                    }
                    obj.insert("counterexample".to_string(), Value::Object(cxo));
                }
                Value::Object(obj)
            })
            .collect();
        out.insert("model".to_string(), Value::Array(projected));
    }

    if let Some(proof) = raw.get("proof") {
        out.insert("proof".to_string(), proof.clone());
    }

    let mut result = Value::Object(out);
    if serde_json::to_vec(&result).map_or(0, |b| b.len()) > COMPACT_PROVE_MAX_BYTES
        && let Some(obj) = result.as_object_mut()
    {
        if let Some(proof) = obj.get_mut("proof").and_then(Value::as_object_mut) {
            proof.remove("witnesses");
            for list_key in ["executed", "replayed_verified", "proven", "assumed"] {
                if let Some(arr) = proof.get_mut(list_key).and_then(Value::as_array_mut) {
                    arr.truncate(16);
                }
            }
        }
        if serde_json::to_vec(obj).map_or(0, |b| b.len()) > COMPACT_PROVE_MAX_BYTES {
            if let Some(f) = obj.get_mut("formal").and_then(Value::as_object_mut) {
                f.remove("goal_excerpts");
                f.remove("targets");
            }
            if let Some(arr) = obj.get_mut("fuzz").and_then(Value::as_array_mut) {
                arr.truncate(4);
            }
            if let Some(arr) = obj.get_mut("sim").and_then(Value::as_array_mut) {
                arr.truncate(4);
            }
            if let Some(arr) = obj.get_mut("model").and_then(Value::as_array_mut) {
                arr.truncate(4);
            }
            obj.insert("truncated".to_string(), json!(true));
        }
    }
    result
}

fn is_rustc_json_message(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.starts_with('{')
        && serde_json::from_str::<Value>(trimmed)
            .ok()
            .and_then(|v| v.get("$message_type").and_then(Value::as_str).map(|_| ()))
            .is_some()
}

fn collect_native_stderr_excerpt(
    cas: &Cas<'_>,
    action_keys: &[String],
    max_bytes: usize,
) -> Option<(String, usize)> {
    let mut combined = String::new();
    for key in action_keys {
        let Ok(Some(record)) = xqua_build::load_result(cas, key) else {
            continue;
        };
        if !record.stderr_blob.is_empty()
            && let Ok(blob_key) = BlobKey::parse(&record.stderr_blob)
            && let Ok(bytes) = cas.get_blob(&blob_key)
            && !bytes.is_empty()
        {
            let text = String::from_utf8_lossy(&bytes);
            for line in text.lines() {
                if is_rustc_json_message(line) {
                    continue;
                }
                let clean = xqua_build::strip_ansi_escapes(line);
                if clean.trim().is_empty() && combined.is_empty() {
                    continue;
                }
                if !combined.is_empty() {
                    combined.push('\n');
                }
                combined.push_str(&clean);
            }
        }
    }
    if combined.trim().is_empty() {
        return None;
    }
    let (prefix, omitted) = truncate_utf8(&combined, max_bytes);
    Some((prefix.to_string(), omitted))
}

fn read_cas_excerpt(cas: &Cas<'_>, blob_hex: &str, max_bytes: usize) -> Option<(String, usize)> {
    if blob_hex.is_empty() {
        return None;
    }
    let key = BlobKey::parse(blob_hex).ok()?;
    let bytes = cas.get_blob(&key).ok()?;
    if bytes.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(&bytes);
    let (prefix, omitted) = truncate_utf8(&text, max_bytes);
    Some((prefix.to_string(), omitted))
}

fn filter_intel_language(mut data: Value, language: Option<&str>) -> Value {
    let Some(language) = language else {
        return data;
    };
    let Some(map) = data.as_object_mut() else {
        return data;
    };
    for key in [
        "symbols",
        "items",
        "affected_targets",
        "affected_check_targets",
    ] {
        if let Some(Value::Array(items)) = map.get_mut(key) {
            items.retain(|item| match item.get("language").and_then(Value::as_str) {
                Some(found) => found == language,
                None => true,
            });
        }
    }
    data
}

fn opt_str(args: &BTreeMap<String, Value>, key: &str) -> Option<String> {
    args.get(key).and_then(Value::as_str).map(str::to_string)
}

fn req_str(
    args: &BTreeMap<String, Value>,
    key: &str,
    op: &str,
) -> std::result::Result<String, ToolCallError> {
    match opt_str(args, key) {
        Some(s) if !s.is_empty() => Ok(s),
        _ => Err(ToolCallError::InvalidParams(format!(
            "op `{op}` requires non-empty string `{key}`"
        ))),
    }
}

/// `eco`, else the ecosystem of `language`.
fn eco_arg(args: &BTreeMap<String, Value>) -> Option<String> {
    opt_str(args, "eco").or_else(|| {
        opt_str(args, "language").and_then(|language| match language.as_str() {
            "rust" => Some("rust".to_string()),
            "js" | "ts" => Some("js".to_string()),
            "py" | "python" => Some("python".to_string()),
            "go" => Some("go".to_string()),
            _ => None,
        })
    })
}

fn opt_bool(args: &BTreeMap<String, Value>, key: &str) -> Option<bool> {
    args.get(key).and_then(Value::as_bool)
}

fn opt_usize(args: &BTreeMap<String, Value>, key: &str) -> Option<usize> {
    args.get(key)
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
}

fn opt_u8(args: &BTreeMap<String, Value>, key: &str) -> Option<u8> {
    args.get(key)
        .and_then(Value::as_u64)
        .and_then(|v| u8::try_from(v).ok())
}

fn opt_str_vec(args: &BTreeMap<String, Value>, key: &str) -> Vec<String> {
    opt_str_vec_opt(args, key).unwrap_or_default()
}

/// The lease repo selector: `repos` with at most one element.
fn lease_repo(
    args: &BTreeMap<String, Value>,
) -> std::result::Result<Option<String>, ToolCallError> {
    let mut repos = opt_str_vec(args, "repos");
    if repos.len() > 1 {
        return Err(ToolCallError::InvalidParams(
            "lease and queue ops take at most one `repos` entry".to_string(),
        ));
    }
    Ok(repos.pop())
}

fn parse_mcp_task_params(
    value: Option<&Value>,
) -> std::result::Result<BTreeMap<String, String>, ToolCallError> {
    let mut out = BTreeMap::new();
    let Some(val) = value else {
        return Ok(out);
    };
    let Some(map) = val.as_object() else {
        return Err(ToolCallError::InvalidParams(
            "`params` must be a JSON object".to_string(),
        ));
    };
    for (k, v) in map {
        if k.is_empty() || k.contains('=') || k.as_bytes().contains(&0) {
            return Err(ToolCallError::InvalidParams(format!(
                "invalid parameter name `{k}`"
            )));
        }
        let s = match v {
            Value::String(s) => s.clone(),
            Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            Value::Number(n) => {
                let Some(i) = n.as_i64() else {
                    return Err(ToolCallError::InvalidParams(format!(
                        "parameter `{k}` must be a signed 64-bit integer"
                    )));
                };
                i.to_string()
            }
            _ => {
                return Err(ToolCallError::InvalidParams(format!(
                    "parameter `{k}` must be a string, boolean, or signed 64-bit integer"
                )));
            }
        };
        out.insert(k.clone(), s);
    }
    Ok(out)
}

fn opt_str_vec_opt(args: &BTreeMap<String, Value>, key: &str) -> Option<Vec<String>> {
    args.get(key).and_then(Value::as_array).map(|items| {
        items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::compact_eco_data;

    #[test]
    fn polyglot_compact_keeps_phase_summaries_without_receipts() {
        let raw = json!({
            "ecosystem": "polyglot",
            "exit": 101,
            "evidence": "ev1",
            "units": [{"name": "u"}],
            "failure_context": {"status": "ok"},
            "rust": {"exit": 101, "evidence": "ev0", "state": "failed", "receipt": "r", "units": 3},
            "js": {"exit": 0, "buildkey": "jk", "nm_key": "nk", "network": false, "receipt": "r"},
            "python": {"exit": 0, "buildkey": "pk", "env_key": "ek", "network": false},
            "go": {"exit": 0, "buildkey": "gk", "modcache_key": "mk", "network": false, "units": []},
        });
        let out = compact_eco_data(&raw, "polyglot");
        assert!(!out.to_string().contains("receipt"), "{out}");
        assert!(out.get("units").is_none());
        assert_eq!(out["failure_context"]["status"], "ok");
        assert_eq!(
            out["rust"],
            json!({"exit": 101, "evidence": "ev0", "state": "failed"})
        );
        assert_eq!(
            out["js"],
            json!({"exit": 0, "buildkey": "jk", "nm_key": "nk", "network": false})
        );
        assert_eq!(out["go"]["modcache_key"], "mk");
        assert!(out["go"].get("units").is_none());

        let js = compact_eco_data(
            &json!({"ecosystem": "js", "exit": 1, "tests": {"failed": 1}, "receipt": "r"}),
            "js",
        );
        assert_eq!(
            js,
            json!({"ecosystem": "js", "exit": 1, "tests": {"failed": 1}})
        );
    }
}
