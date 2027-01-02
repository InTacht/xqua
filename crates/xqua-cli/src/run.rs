//! `xqua run`: execute one action through the scheduler and seal evidence.
//!
//! A normal run defaults its input tree to the worktree's `git ls-files` set. A
//! gate run (`--gate <name>`) takes its argv only from the declared gate,
//! refuses `--input` and a dirty worktree, and seals gate evidence only for
//! exit 0 at the committed HEAD tree.

use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
};

use clap::Args;
use serde_json::{Value, json};
use xqua_build::{
    ActionSpec, Budget, CancelToken, EphemeralOutcome, EphemeralRequest, EphemeralStdio,
    IN_ACTION_ENV, Mount, Outcome, ProcessOutcome, RUSTUP_PROXIED_TOOLS, RelPath, RunRequest,
    Scheduler, Sink, Stream, ToolId, TreeInput, default_env, parse_env, parse_input,
    resolve_tool_in_env, tree_from_inputs, tree_from_paths,
};
use xqua_cas::Cas;
use xqua_engine::NativeCeiling;
use xqua_git::Git;
use xqua_home::{Config, Home};
use xqua_os::{Error, Host, PathGrants, ReadPatchMode, Result, SandboxMode, SandboxPolicy};
use xqua_record::{
    Actor, CommandSpec, EventLog, EvidenceBody, EvidenceLog, Subject, VerificationSummary,
};
use xqua_session::{
    GateEvidenceBody, SessionId, SessionKind, SessionRecord, Sessions, repo_subject,
};
use xqua_workspace::{GateKind, GateSpec, RepoMay, Workspace, Workspaces};

use crate::{
    fmt::TempDirGuard,
    grants::{self, Ask},
    native::{self, Lane, NativeRequest, NativeVerb},
    task::SignalBridge,
};

/// `xqua run` arguments.
#[derive(Args, Debug)]
pub struct RunArgs {
    /// Session (or checkout) to run in; defaults to the session whose worktree
    /// contains the working directory.
    #[arg(long = "in")]
    pub input: Option<String>,
    /// Working directory relative to the action root.
    #[arg(long)]
    pub cwd: Option<String>,
    /// Run a workspace-declared gate by name.
    #[arg(long)]
    pub gate: Option<String>,
    /// Declare an environment value, `K=V`.
    #[arg(long = "env")]
    pub envs: Vec<String>,
    /// Replace the default input tree, `mount=path`.
    #[arg(long = "input")]
    pub inputs: Vec<String>,
    /// Declare an output path.
    #[arg(long = "out")]
    pub outs: Vec<String>,
    /// Ignore a stored result but still attach to a running execution.
    #[arg(long)]
    pub no_cache: bool,
    /// Sandbox mode: auto, require, or off. Refused with --gate.
    #[arg(long, value_name = "MODE")]
    pub sandbox: Option<String>,
    /// Input verification mode: auto, require, or off. Refused with --gate.
    #[arg(long = "read-patch", value_name = "MODE")]
    pub read_patch: Option<String>,
    /// Allow network access outside the run. Without it, the sandbox refuses TCP, and
    /// also UDP and DNS on macOS and where Linux gives the run its own loopback.
    /// Refused with --gate.
    #[arg(long)]
    pub network: bool,
    /// Disable remote CAS for this invocation.
    #[arg(long = "no-remote")]
    pub no_remote: bool,
    /// Fail closed on any remote CAS error or unavailability.
    #[arg(long = "remote-require")]
    pub remote_require: bool,
    /// Optional human-readable label persisted on run events and surfaced in JSON output.
    #[arg(long)]
    pub label: Option<String>,
    /// Print the JSON envelope.
    #[arg(long)]
    pub json: bool,
    /// Command and arguments, after `--`. With --gate it can be left out; a typed
    /// command must be the one that the gate declares.
    #[arg(last = true, required_unless_present = "gate", value_name = "CMD")]
    pub command: Vec<String>,
}

/// What a run produced.
pub struct RunResult {
    /// The result record.
    pub record: xqua_build::ResultRecord,
    /// True when a stored result was replayed (local or remote).
    pub replayed: bool,
    /// Sanitized remote URL when replayed from remote CAS.
    pub remote_origin: Option<String>,
    /// Remote CAS statistics when remote CAS was active.
    pub remote: Option<xqua_engine::RemoteRunStats>,
    /// The path grants of a gate that has some, for output.
    pub path_grants: Option<Value>,
    /// The remote cache that was not used, because it is not approved.
    pub remote_unapproved: Option<crate::remote::UnapprovedRemote>,
    /// Optional human-readable label attached to this run.
    pub label: Option<String>,
}

impl RunResult {
    /// The exit code the process should use. Only `Exited(0)` is zero; a
    /// signal death is `128 + signal` and a cancellation is 130.
    pub fn exit_code(&self) -> i32 {
        self.record.outcome.exit_code()
    }
}

/// Set for the command of a gate that is itself an `xqua` command and does not
/// run in this process, which could not know otherwise that it runs for a gate.
const GATE_COMMAND_ENV: &str = "XQUA_GATE_COMMAND";

/// Whether this process is the command of a gate.
pub(crate) fn is_gate_command() -> bool {
    std::env::var_os(GATE_COMMAND_ENV).is_some_and(|value| value == "1")
}

pub(crate) struct Context {
    pub(crate) session: Option<SessionRecord>,
    pub(crate) repo_id: String,
    pub(crate) worktree: PathBuf,
    pub(crate) checkout: String,
    /// The workspace of the session as a gate run loaded it. `prepare_gate` sets
    /// it, so that every part of the run applies the settings it will seal.
    pub(crate) gate_workspace: Option<Workspace>,
}

impl Context {
    /// The context of a command in `cwd` that belongs to no session.
    pub(crate) fn outside_session(cwd: &Path) -> Self {
        Self {
            session: None,
            repo_id: String::new(),
            worktree: cwd.to_path_buf(),
            checkout: String::new(),
            gate_workspace: None,
        }
    }

    /// The registered workspace of the session, if there is one.
    pub(crate) fn session_workspace(
        &self,
        home: &Home,
        host: &Host<'_>,
    ) -> Result<Option<Workspace>> {
        if self.gate_workspace.is_some() {
            return Ok(self.gate_workspace.clone());
        }
        match &self.session {
            Some(record) if !record.workspace.is_empty() => Workspaces::new(home, host)
                .load(&record.workspace)
                .map(Some),
            _ => Ok(None),
        }
    }
}

pub(crate) struct CliSink;

impl Sink for CliSink {
    fn data(&mut self, stream: Stream, bytes: &[u8]) {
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
}

/// Run `xqua run`.
pub fn run(home: &Home, host: &Host<'_>, args: &RunArgs) -> Result<RunResult> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("run.cwd", e))?;
    run_in_with_daemon(home, host, args, &cwd, true)
}

/// The `xqua run --in <session> --gate <name> --json` arguments for a declared
/// gate. JSON mode routes child stdout to stderr.
pub(crate) fn gate_run_args(session: &str, gate: &GateSpec, no_cache: bool) -> RunArgs {
    RunArgs {
        input: Some(session.to_string()),
        cwd: None,
        gate: Some(gate.name.clone()),
        envs: Vec::new(),
        inputs: Vec::new(),
        outs: Vec::new(),
        no_cache,
        sandbox: None,
        read_patch: None,
        network: false,
        no_remote: false,
        remote_require: false,
        label: None,
        json: true,
        command: gate.argv.clone(),
    }
}

/// Run `xqua run` with an explicit caller working directory and daemon auto-start policy.
pub fn run_in_with_daemon(
    home: &Home,
    host: &Host<'_>,
    args: &RunArgs,
    cwd: &Path,
    allow_auto_start: bool,
) -> Result<RunResult> {
    if args.command.is_empty() && args.gate.is_none() {
        return Err(Error::usage(
            "run.empty_command",
            "xqua run needs a command after --",
        ));
    }
    if let Some(label) = &args.label {
        validate_run_label(label)?;
    }
    if args.gate.is_some()
        && (args.cwd.is_some()
            || !args.envs.is_empty()
            || !args.outs.is_empty()
            || args.sandbox.is_some()
            || args.read_patch.is_some()
            || args.network)
    {
        return Err(Error::usage(
            "gate.override_forbidden",
            "a gate run never accepts --cwd, --env, --out, --sandbox, --read-patch, or --network",
        ));
    }
    let cli_mode = match &args.sandbox {
        Some(text) => SandboxMode::parse(text).ok_or_else(|| {
            Error::usage("run.bad_sandbox", "sandbox must be auto, require, or off")
        })?,
        None => SandboxMode::Auto,
    };
    let cli_read_patch = match &args.read_patch {
        Some(text) => Some(ReadPatchMode::parse(text).ok_or_else(|| {
            Error::usage(
                "run.bad_read_patch",
                "read-patch must be auto, require, or off",
            )
        })?),
        None => None,
    };
    let mut context = resolve_context(home, host, args.input.as_deref(), cwd)?;

    let cas = Cas::new(home, host);
    let (inputs, gate_info) = match &args.gate {
        Some(name) => {
            let prepared = prepare_gate(home, host, &mut context, name, args)?;
            (prepared.inputs.clone(), Some(prepared))
        }
        None => {
            let mut inputs = BTreeMap::new();
            if args.inputs.is_empty() {
                let files = list_files(home, host, &context.worktree);
                let rels = validate_paths(&files)?;
                let tree = tree_from_paths(host.fs, &cas, &context.worktree, &rels)?;
                inputs.insert(Mount::parse("worktree")?, tree);
            } else {
                for text in &args.inputs {
                    let (mount, path) = parse_input(text)?;
                    let prefix = path.as_str().trim_end_matches('/').to_string();
                    let files: Vec<String> = list_files(home, host, &context.worktree)
                        .into_iter()
                        .filter(|file| {
                            file == &prefix
                                || file.starts_with(&format!("{prefix}/"))
                                || prefix == "."
                        })
                        .collect();
                    let rels = validate_paths(&files)?;
                    let tree = tree_from_paths(host.fs, &cas, &context.worktree, &rels)?;
                    inputs.insert(mount, tree);
                }
            }
            (inputs, None)
        }
    };
    let command = match &gate_info {
        Some(gate) => &gate.spec.argv,
        None => &args.command,
    };

    // A declared gate whose argv is `xqua <sub> --via cargo ...` never spawns
    // `xqua`: the bridge runs in this process and cargo is the gate's own
    // action, so no action ever nests inside another.
    // Likewise a declared `xqua build|check|test|clippy ...` without `--via`
    // runs the native engine in this process.
    // A declared `xqua exec ...` builds its binary the same way, then runs it as
    // the gate's own command.
    let exec_gate = match &gate_info {
        Some(_) => crate::exec::parse_gate_argv(command)?,
        None => None,
    };
    let engine = match (&gate_info, &exec_gate) {
        (Some(_), Some(exec)) => Some(exec.engine_args()?),
        (Some(_), None) => {
            xqua_engine::parse_engine_argv_for_purpose(command, xqua_bridge::Purpose::Gate)?
        }
        (None, _) => None,
    };
    let bridge = match (&gate_info, &engine) {
        (Some(_), None) => xqua_bridge::parse_bridge_argv(command)?,
        _ => None,
    };
    let is_prove_gate = gate_info.is_some()
        && engine.is_none()
        && bridge.is_none()
        && matches!(command.as_slice(), [a, b, ..] if a == "xqua" && b == "prove");
    let is_laws_gate = gate_info.is_some()
        && engine.is_none()
        && bridge.is_none()
        && !is_prove_gate
        && matches!(command.as_slice(), [a, b, ..] if a == "xqua" && b == "laws");
    let is_capabilities_gate = gate_info.is_some()
        && engine.is_none()
        && bridge.is_none()
        && !is_prove_gate
        && !is_laws_gate
        && matches!(command.as_slice(), [a, b, ..] if a == "xqua" && b == "capabilities");
    let prove_needs_rust = if is_prove_gate {
        crate::prove::gate_needs_rust_build(home, host, &context, command)?
    } else {
        false
    };
    let prove_lake_dir = if is_prove_gate {
        crate::prove::gate_materialize_lake_dir(home, host, &context, command)?
    } else {
        None
    };
    let rel_target = if let Some((cli_target_dir, raw_manifest_path)) = engine
        .as_ref()
        .map(|eng| (eng.target_dir(), eng.manifest_path()))
        .or_else(|| bridge.as_ref().map(|br| (br.target_dir(), None)))
        .or_else(|| prove_needs_rust.then_some((None, None)))
    {
        let canon_wt = crate::build::canon_simplified(host, &context.worktree);
        let (canon_ws, config_scan_dir) = if let Some(raw_mp) = raw_manifest_path {
            let canon_mp = xqua_eco_rust::manifest::resolve_manifest_path(host, &canon_wt, raw_mp)?;
            if !canon_mp.starts_with(&canon_wt) {
                return Err(Error::operational(
                    "conformance.external_path_dependency",
                    format!(
                        "gate manifest path {} is outside session worktree {}",
                        canon_mp.display(),
                        canon_wt.display()
                    ),
                ));
            }
            let (ws_root_raw, _) = xqua_eco_rust::manifest::discover_root_bounded(
                host,
                Some(&canon_mp),
                Some(&canon_wt),
            )?;
            let canon_ws = crate::build::canon_simplified(host, &ws_root_raw);
            if !canon_ws.starts_with(&canon_wt) {
                return Err(Error::operational(
                    "conformance.external_path_dependency",
                    format!(
                        "gate workspace root {} is outside session worktree {}",
                        canon_ws.display(),
                        canon_wt.display()
                    ),
                ));
            }
            let scan_dir = canon_mp.parent().unwrap_or(&canon_wt).to_path_buf();
            (canon_ws, scan_dir)
        } else {
            let (ws_root_raw, _) = xqua_eco_rust::manifest::discover_root_bounded(
                host,
                Some(&canon_wt),
                Some(&canon_wt),
            )?;
            let canon_ws = crate::build::canon_simplified(host, &ws_root_raw);
            if !canon_ws.starts_with(&canon_wt) {
                return Err(Error::operational(
                    "conformance.external_path_dependency",
                    format!(
                        "gate workspace root {} is outside session worktree {}",
                        canon_ws.display(),
                        canon_wt.display()
                    ),
                ));
            }
            (canon_ws, canon_wt.clone())
        };
        let configs = xqua_bridge::scan_bounded(host, &config_scan_dir, Some(&canon_wt), None)?;
        let resolved = xqua_bridge::resolve_target_dir(
            host,
            &xqua_bridge::TargetDirRequest {
                cli_target_dir,
                env: xqua_bridge::TargetDirEnv::GateEmpty,
                configs: &configs,
                caller_cwd: &canon_wt,
                workspace_root: &canon_ws,
                ctx_root: &canon_wt,
                home_root: home.root(),
                default_home: home.default_root(),
                cargo_home: None,
                policy: xqua_bridge::PathPolicy::ContainmentRoot,
                in_session_or_gate: true,
            },
        )?;
        let rel = resolved.path().strip_prefix(&canon_wt).map_err(|_| {
            Error::operational(
                "conformance.target_dir_outside_containment",
                format!(
                    "target-dir {} resolves outside containment root {}",
                    resolved.path().display(),
                    canon_wt.display()
                ),
            )
        })?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if rel_str.is_empty() || rel_str == "." {
            return Err(Error::operational(
                "target_dir.unsafe_root",
                "target-dir must not equal the worktree root",
            ));
        }
        rel_str
    } else {
        String::new()
    };
    if (bridge.is_some() || engine.is_some() || prove_needs_rust)
        && !Git::new(home, host).is_dir_ignored(&context.worktree, &rel_target)?
    {
        return Err(Error::usage(
            "gate.dirty_worktree",
            format!(
                "a build gate writes {rel_target}/, which git does not ignore here; add `/{rel_target}` to .gitignore and commit it"
            ),
        ));
    }
    if let Some(rel_lake) = &prove_lake_dir
        && !Git::new(home, host).is_dir_ignored(&context.worktree, rel_lake)?
    {
        return Err(Error::usage(
            "gate.dirty_worktree",
            format!(
                "a prove formal gate with --materialize-olean writes {rel_lake}/, which git does not ignore here; add `/{rel_lake}` to .gitignore and commit it"
            ),
        ));
    }

    // The action key does not cover the tables of `xqua.toml` that such a command
    // reads: it always executes. Most run in this process instead; what remains
    // is `xqua task run`, and `xqua` named by a path or with `--lock-timeout`.
    let is_xqua_gate = gate_info
        .as_ref()
        .is_some_and(|gate| gate.spec.kind() != GateKind::Other);
    // A plain action resolves its tool before anything is recorded.
    let native_gate = match gate_info
        .as_ref()
        .map(|gate| native::classify_gate(&gate.spec))
    {
        Some(Lane::Native { verb, ceiling }) => Some((verb, ceiling)),
        Some(Lane::Sandboxed { .. }) | None => None,
    };
    let runs_here = is_prove_gate || is_laws_gate || is_capabilities_gate || native_gate.is_some();
    let plain_spec = match (&bridge, &engine, runs_here) {
        (Some(_), _, _) | (_, Some(_), _) | (_, _, true) => None,
        (None, None, false) => {
            let mut declared = BTreeMap::new();
            for text in &args.envs {
                let (name, value) = parse_env(text)?;
                declared.insert(name, value);
            }
            let mut env = default_env(&declared);
            let tool = resolve_action_tool(&command[0], &context.worktree, &mut env, &declared)?;
            if is_xqua_gate {
                xqua_os::env_upsert(&mut env, GATE_COMMAND_ENV, "1".to_string());
            }
            // A gate always runs from the repository root of the session
            // worktree.
            let cwd_rel = if args.gate.is_some() {
                RelPath::parse(".")?
            } else {
                let canon_wt = host
                    .fs
                    .canonicalize(&context.worktree)
                    .unwrap_or_else(|_| context.worktree.clone());
                let canon_cwd = host
                    .fs
                    .canonicalize(cwd)
                    .unwrap_or_else(|_| cwd.to_path_buf());
                relative_cwd(&canon_wt, &canon_cwd, args.cwd.as_deref())?
            };
            let host_label = format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS);
            let mut outputs = Vec::new();
            for out in &args.outs {
                outputs.push(RelPath::parse(out.clone())?);
            }
            Some(ActionSpec {
                tool: ToolId {
                    invoked: tool.invoked,
                    tool_path: tool.tool_path,
                    file_hash: tool.file_hash,
                    version_hash: tool.version_hash,
                },
                argv: command.clone(),
                cwd: cwd_rel,
                inputs: inputs.clone(),
                env,
                host: host_label.clone(),
                target: host_label,
                outputs,
            })
        }
    };

    if let (Some(engine), Some(gate)) = (&engine, &gate_info)
        && engine.mode() == xqua_engine::Mode::Test
    {
        let config = home.config(host)?;
        let test_cfg = gate.ws_test.resolve(&config.test, None, RepoMay::Override);
        if test_cfg.env_isolation == xqua_home::TestEnvIsolation::Inherit {
            return Err(Error::operational(
                "gate.env_inherit_forbidden",
                "a test gate must not run with [test].env_isolation = \"inherit\"",
            ));
        }
        if test_cfg.quarantine_mode == xqua_home::QuarantineMode::Warn {
            return Err(Error::operational(
                "gate.env_inherit_forbidden",
                "a test gate must not run with [test].quarantine_mode = \"warn\"",
            ));
        }
    }

    if let Some(gate) = &gate_info
        && (exec_gate.is_some()
            || native_gate.is_some()
            || is_laws_gate
            || is_capabilities_gate
            || !gate.spec.ro_paths.is_empty())
    {
        let read_patch = match gate.spec.read_patch.or(gate.ws_read_patch) {
            Some(mode) => mode,
            None => home.config(host)?.build_read_patch,
        };
        if read_patch == ReadPatchMode::Require {
            return Err(Error::operational(
                "readpatch.unsupported",
                if exec_gate.is_some() {
                    "read_patch = \"require\" cannot cover an xqua exec gate: the run of the binary is not traced"
                } else if is_laws_gate {
                    "read_patch = \"require\" cannot cover an xqua laws gate: its run is not traced"
                } else if is_capabilities_gate {
                    "read_patch = \"require\" cannot cover an xqua capabilities gate: its run is not traced"
                } else if native_gate.is_some() {
                    "read_patch = \"require\" cannot cover an xqua fmt or xqua sim gate: its run is not traced"
                } else {
                    "read_patch = \"require\" cannot cover a gate with ro_paths: its run is not traced"
                },
            ));
        }
    }

    let actor = actor_for(&context);
    let subject = subject_for(&context);
    let events = EventLog::new(home, host);
    let mut request = json!({"argv": command, "gate": args.gate});
    if let Some(label) = &args.label {
        request["label"] = json!(label);
    }
    if let Some(gate) = gate_info
        .as_ref()
        .filter(|gate| !gate.spec.ro_paths.is_empty())
    {
        request["path_grants"] = gate
            .spec
            .ro_paths
            .iter()
            .map(grants::requested_json)
            .collect();
    }
    events
        .append("run.requested", actor.clone(), subject.clone(), request)
        .map_err(|error| {
            Error::operational(
                "event.append_failed",
                format!("run aborted, requested event failed: {}", error.message),
            )
        })?;

    let session_id = context
        .session
        .as_ref()
        .map(|record| record.id.clone())
        .unwrap_or_else(|| "cli".to_string());
    if let (Some(engine), Some(gate)) = (&engine, &gate_info) {
        return run_engine_gate(
            home,
            host,
            &context,
            gate,
            engine,
            exec_gate.as_ref(),
            inputs,
            &actor,
            &subject,
            &events,
            command,
            args.json,
            args.no_cache,
            cwd,
            crate::remote::RemoteFlags {
                no_remote: args.no_remote,
                remote_require: args.remote_require,
            },
        );
    }
    if let (true, Some(gate)) = (is_prove_gate, &gate_info) {
        return run_prove_gate(
            home,
            host,
            &context,
            gate,
            &actor,
            &subject,
            &events,
            command,
            args.no_cache,
        );
    }
    if let (true, Some(gate)) = (is_laws_gate, &gate_info) {
        return run_laws_gate(
            home,
            host,
            &context,
            gate,
            &actor,
            &subject,
            &events,
            command,
            args.no_cache,
        );
    }
    if let (true, Some(gate)) = (is_capabilities_gate, &gate_info) {
        return run_capabilities_gate(
            home,
            host,
            &context,
            gate,
            &actor,
            &subject,
            &events,
            command,
            args.no_cache,
        );
    }
    if let (Some(gate), Some((verb, ceiling))) = (&gate_info, native_gate) {
        return run_native_gate(
            home,
            host,
            &context,
            gate,
            verb,
            ceiling,
            &actor,
            &subject,
            &events,
            args.json,
            crate::remote::RemoteFlags {
                no_remote: args.no_remote,
                remote_require: args.remote_require,
            },
        );
    }
    if let (Some(gate), Some(spec)) = (&gate_info, &plain_spec)
        && !gate.spec.ro_paths.is_empty()
    {
        return run_granted_gate(
            home, host, &context, gate, spec, &actor, &subject, &events, args.json,
        );
    }
    let no_cache = args.no_cache || is_xqua_gate;
    let config = home.config(host)?;
    let remote_flags = crate::remote::RemoteFlags {
        no_remote: args.no_remote,
        remote_require: args.remote_require,
    };
    let remote_resolved =
        crate::remote::resolve_remote(home, host, Some(&context), cwd, &config, remote_flags)?;
    let remote_adapter = crate::remote::open_remote_adapter(&remote_resolved)?;
    let (mode, network, read_patch) = match gate_info.as_ref() {
        Some(gate) => {
            let rp = gate
                .spec
                .read_patch
                .or(gate.ws_read_patch)
                .unwrap_or(config.build_read_patch);
            (gate.spec.sandbox, gate.spec.network, rp)
        }
        None => {
            let ws_rp = resolve_workspace_build_read_patch(home, host, &context, cwd)?;
            let rp = cli_read_patch.or(ws_rp).unwrap_or(config.build_read_patch);
            (cli_mode, args.network, rp)
        }
    };
    let executed = match (bridge, plain_spec) {
        (Some(bridge), _) => crate::build::execute_bridge(
            home,
            host,
            &context,
            &bridge,
            xqua_bridge::Purpose::Gate,
            Some(inputs),
            args.json,
            mode,
            network,
            cwd,
        )
        .map(|done| (done.spec, Outcome::Executed(done.record))),
        (None, Some(spec)) => {
            let mut policy = action_sandbox(&context.worktree, &spec.tool.tool_path, mode, network)
                .unwrap_or(SandboxPolicy {
                    mode: SandboxMode::Off,
                    network,
                    ..SandboxPolicy::default()
                });
            if gate_info.is_some() && policy.mode != SandboxMode::Off {
                policy
                    .ro_paths
                    .extend(sibling_worktrees(host, &context, &context.worktree));
            }
            loop {
                let outcome = execute(
                    home,
                    host,
                    &config,
                    &spec,
                    &context,
                    no_cache,
                    &session_id,
                    &context.checkout,
                    &policy,
                    read_patch,
                    args.json,
                    allow_auto_start,
                    remote_adapter.clone(),
                );
                // `no_cache` still attaches to a run in progress, which can have
                // started under other settings.
                // `ceiling: no limit on the attempts, only a steady stream of
                // competing runs of the same command can starve a gate,
                // revisit: a no-attach mode in the scheduler`.
                if !(is_xqua_gate && outcome.as_ref().is_ok_and(Outcome::is_replayed)) {
                    break outcome;
                }
            }
            .map(|outcome| (spec, outcome))
        }
        (None, None) => Err(Error::invariant(
            "run.no_spec",
            "a plain run resolved no action spec",
        )),
    };
    let (spec, outcome) = match executed {
        Ok(executed) => executed,
        Err(error) => {
            let _ = events.append(
                "run.failed",
                actor.clone(),
                subject.clone(),
                with_label(json!({"code": error.code}), args.label.as_deref()),
            );
            return Err(error);
        }
    };
    let record = outcome.record().clone();
    let replayed = outcome.is_replayed();
    let remote_origin = outcome.remote_origin().map(str::to_string);
    // The action may have outlasted `--lock-timeout`; it bounds each wait.
    let home = &home.renew_lock_deadline(host.clock.mono_ns());
    let events = EventLog::new(home, host);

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
                json!({"key": record.key, "code": code, "message": message}),
            );
        }
    }

    let action_evidence = seal_action_with_remote_and_label(
        home,
        host,
        &actor,
        &subject,
        &spec,
        &record,
        replayed,
        remote_origin.as_deref(),
        args.label.as_deref(),
    )?;

    if let Some(gate) = gate_info {
        let command = GateCommand {
            tool: spec.tool.invoked.clone(),
            argv: spec.argv.clone(),
            cwd: spec.cwd.as_str().to_string(),
            started_at: record.started_at,
            ended_at: record.ended_at,
            outcome: record.outcome,
        };
        seal_gate(
            home,
            host,
            &context,
            &gate,
            &actor,
            &subject,
            &command,
            action_evidence,
            no_cache,
            GateExtra::None,
        )?;
    }

    events
        .append(
            "run.completed",
            actor,
            subject,
            with_label(
                json!({
                    "key": record.key,
                    "exit": record.outcome.exit_code(),
                    "state": record.outcome.as_str(),
                    "sandbox": record.sandbox,
                    "replayed": replayed,
                    "remote_origin": remote_origin,
                }),
                args.label.as_deref(),
            ),
        )
        .map_err(crate::output::event_after_change)?;

    Ok(RunResult {
        record,
        replayed,
        remote_origin,
        remote: remote_adapter.as_deref().map(|a| a.stats_snapshot()),
        path_grants: None,
        remote_unapproved: remote_resolved.unapproved,
        label: args.label.clone(),
    })
}

fn action_proof_summary(
    spec: &ActionSpec,
    record: &xqua_build::ResultRecord,
    replayed: bool,
    remote_origin: Option<&str>,
) -> VerificationSummary {
    let sandbox = if record.sandbox.is_empty() {
        "off"
    } else {
        record.sandbox.as_str()
    };
    let rp_status = if record.read_patch_status.is_empty() {
        "untraced"
    } else {
        record.read_patch_status.as_str()
    };
    let rp_backend = if record.read_patch_backend.is_empty() {
        "unsupported"
    } else {
        record.read_patch_backend.as_str()
    };
    let (executed, mut replayed_verified) = if replayed {
        let label = if remote_origin.is_some() {
            format!("action:remote_cas_replay:{}", spec.tool.invoked)
        } else {
            format!("action:cas_replay:{}", spec.tool.invoked)
        };
        (Vec::new(), vec![label])
    } else {
        (vec![format!("action:{}", spec.tool.invoked)], Vec::new())
    };
    if replayed && rp_status == "verified" {
        replayed_verified.push(format!("readpatch:entries={}", record.read_patch_entries));
    }
    let mut assumptions = vec![
        format!("sandbox:{sandbox}"),
        format!("network:{}", record.network),
        format!("readpatch:{rp_status}"),
        format!("readpatch_backend:{rp_backend}"),
    ];
    if let Some(origin) = remote_origin {
        assumptions.push(format!("remote:{origin}"));
    }
    let mut unverified = Vec::new();
    let exit = record.outcome.evidence_exit();
    if exit != 0 {
        unverified.push(format!("exit:{exit}"));
    }
    if !xqua_os::is_enforced_sandbox_label(sandbox) {
        unverified.push("sandbox:unenforced".to_string());
    }
    match rp_status {
        "verified" => {}
        "truncated" => unverified.push("readpatch:truncated".to_string()),
        "off" => unverified.push("readpatch:off".to_string()),
        _ => unverified.push("readpatch:unverified".to_string()),
    }
    let mut witnesses = BTreeMap::new();
    witnesses.insert("action_key".to_string(), record.key.clone());
    if !record.stdout_blob.is_empty() {
        witnesses.insert("stdout_blob".to_string(), record.stdout_blob.clone());
    }
    if !record.stderr_blob.is_empty() {
        witnesses.insert("stderr_blob".to_string(), record.stderr_blob.clone());
    }
    if !record.output_tree.is_empty() {
        witnesses.insert("output_tree".to_string(), record.output_tree.clone());
    }
    if !record.read_patch_blob.is_empty() {
        witnesses.insert(
            "read_patch_blob".to_string(),
            record.read_patch_blob.clone(),
        );
    }
    if let Some(origin) = remote_origin {
        witnesses.insert("remote_origin".to_string(), origin.to_string());
    }
    VerificationSummary {
        executed,
        replayed_verified,
        assumptions,
        unverified,
        witnesses,
        ..VerificationSummary::default()
    }
}

#[derive(Clone, Copy)]
enum GateExtra<'a> {
    None,
    Engine(&'a crate::build::EngineDone),
    Exec(&'a crate::build::EngineDone, &'a ExecGateRun),
    /// A command that ran past the action cache.
    Uncached(&'a UncachedRun),
    Prove(&'a crate::prove::ProveGateDone),
    Laws,
    Capabilities,
}

fn push_unique_items(target: &mut Vec<String>, items: Vec<String>) {
    for item in items {
        if !target.contains(&item) {
            target.push(item);
        }
    }
}

fn gate_proof_summary(
    gate: &PreparedGate,
    action_evidence: &str,
    command: &GateCommand,
    extra: GateExtra<'_>,
) -> VerificationSummary {
    let mut witnesses = BTreeMap::new();
    witnesses.insert("action_evidence".to_string(), action_evidence.to_string());
    witnesses.insert("argv_digest".to_string(), gate.spec.argv_digest.clone());
    witnesses.insert("gate_digest".to_string(), gate.digest.clone());
    witnesses.insert("commit".to_string(), gate.commit.clone());
    witnesses.insert("commit_tree".to_string(), gate.commit_tree.clone());
    witnesses.insert(
        "input_tree".to_string(),
        gate.head_tree.as_str().to_string(),
    );
    let mut executed = vec![format!("gate:{}", gate.spec.name)];
    let mut replayed_verified = Vec::new();
    let mut assumptions = vec![
        format!("sandbox:{}", gate.spec.sandbox.as_str()),
        format!("network:{}", gate.spec.network),
        "gate:head_tree_verified_at_seal".to_string(),
    ];
    // For reviewers; the digest is what counts. The argv is a witness.
    assumptions.extend(
        gate.settings
            .iter()
            .filter(|(name, value)| {
                // Each path grant has its own entry.
                *name != "argv" && !name.starts_with("grant.") && value != "n/a"
            })
            .map(|(name, value)| format!("gate:{name}={value}")),
    );
    let mut unverified = Vec::new();
    let mut proven = Vec::new();
    let mut assumed = Vec::new();
    let mut witness_digest = None;
    let mut toolchain = None;
    match extra {
        GateExtra::None => {}
        GateExtra::Engine(done) => {
            let eng = crate::build::engine_proof_summary(&command.argv, done);
            push_unique_items(&mut executed, eng.executed);
            push_unique_items(&mut replayed_verified, eng.replayed_verified);
            push_unique_items(&mut assumptions, eng.assumptions);
            push_unique_items(&mut unverified, eng.unverified);
            for (k, v) in eng.witnesses {
                witnesses.entry(k).or_insert(v);
            }
        }
        GateExtra::Uncached(run) => {
            push_unique_items(&mut assumptions, run.proof.assumptions.clone());
            push_unique_items(&mut unverified, run.proof.unverified.clone());
        }
        GateExtra::Exec(done, ran) => {
            // `sandbox:`, `network:`, and `readpatch:` describe the run of the
            // binary; the same facts about its build carry a `build:` prefix.
            let run = ran.run.proof.clone();
            let eng = crate::build::engine_proof_summary(&ran.build_argv, done);
            push_unique_items(&mut executed, run.executed);
            push_unique_items(&mut executed, eng.executed);
            push_unique_items(&mut replayed_verified, eng.replayed_verified);
            push_unique_items(&mut assumptions, run.assumptions);
            for item in eng.assumptions {
                push_unique_items(&mut assumptions, vec![format!("build:{item}")]);
            }
            push_unique_items(&mut unverified, run.unverified);
            push_unique_items(&mut unverified, eng.unverified);
            for (k, v) in run.witnesses.into_iter().chain(eng.witnesses) {
                witnesses.entry(k).or_insert(v);
            }
        }
        GateExtra::Prove(done) => {
            let p = crate::prove::prove_proof_to_verification(&done.proof);
            push_unique_items(&mut executed, p.executed);
            push_unique_items(&mut replayed_verified, p.replayed_verified);
            push_unique_items(&mut assumptions, p.assumptions);
            push_unique_items(&mut unverified, p.unverified);
            for (k, v) in p.witnesses {
                witnesses.entry(k).or_insert(v);
            }
            proven = p.proven;
            assumed = p.assumed;
            witness_digest = p.witness_digest;
            toolchain = p.toolchain;
        }
        GateExtra::Laws => {
            push_unique_items(&mut executed, vec!["laws".to_string()]);
            push_unique_items(
                &mut assumptions,
                vec![
                    "laws:in_process".to_string(),
                    "readpatch:untraced".to_string(),
                ],
            );
        }
        GateExtra::Capabilities => {
            push_unique_items(&mut executed, vec!["capabilities".to_string()]);
            push_unique_items(
                &mut assumptions,
                vec![
                    "capabilities:in_process".to_string(),
                    "readpatch:untraced".to_string(),
                ],
            );
        }
    }
    VerificationSummary {
        executed,
        replayed_verified,
        assumptions,
        unverified,
        witnesses,
        proven,
        assumed,
        witness_digest,
        toolchain,
    }
}

/// Seal one action evidence record for an executed or replayed action and
/// return its id.
pub(crate) fn seal_action(
    home: &Home,
    host: &Host<'_>,
    actor: &Actor,
    subject: &Subject,
    spec: &ActionSpec,
    record: &xqua_build::ResultRecord,
    replayed: bool,
) -> Result<String> {
    seal_action_with_remote(home, host, actor, subject, spec, record, replayed, None)
}

/// Seal one action evidence record with optional remote CAS replay origin.
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_action_with_remote(
    home: &Home,
    host: &Host<'_>,
    actor: &Actor,
    subject: &Subject,
    spec: &ActionSpec,
    record: &xqua_build::ResultRecord,
    replayed: bool,
    remote_origin: Option<&str>,
) -> Result<String> {
    seal_action_with_remote_and_label(
        home,
        host,
        actor,
        subject,
        spec,
        record,
        replayed,
        remote_origin,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn seal_action_with_remote_and_label(
    home: &Home,
    host: &Host<'_>,
    actor: &Actor,
    subject: &Subject,
    spec: &ActionSpec,
    record: &xqua_build::ResultRecord,
    replayed: bool,
    remote_origin: Option<&str>,
    label: Option<&str>,
) -> Result<String> {
    let proof = action_proof_summary(spec, record, replayed, remote_origin);
    seal_action_with_proof(
        home,
        host,
        actor,
        subject,
        spec,
        record,
        remote_origin,
        proof,
        label,
    )
}

/// Seal one action evidence record under an already built proof summary.
#[allow(clippy::too_many_arguments)]
fn seal_action_with_proof(
    home: &Home,
    host: &Host<'_>,
    actor: &Actor,
    subject: &Subject,
    spec: &ActionSpec,
    record: &xqua_build::ResultRecord,
    remote_origin: Option<&str>,
    proof: VerificationSummary,
    label: Option<&str>,
) -> Result<String> {
    let evidence = EvidenceLog::new(home, host);
    let mut body = json!({
        "key": record.key,
        "state": record.outcome.as_str(),
        "exit": record.outcome.exit_code(),
        "stdout_blob": record.stdout_blob,
        "stderr_blob": record.stderr_blob,
        "stdout_truncated": record.stdout_truncated,
        "stderr_truncated": record.stderr_truncated,
        "output_tree": record.output_tree,
        "session": record.session,
        "checkout": record.checkout,
        "sandbox": record.sandbox,
        "network": record.network,
        "read_patch_status": record.read_patch_status,
        "read_patch_backend": record.read_patch_backend,
        "read_patch_blob": record.read_patch_blob,
        "read_patch_entries": record.read_patch_entries,
    });
    if let Some(origin) = remote_origin
        && let Some(map) = body.as_object_mut()
    {
        map.insert("remote_origin".to_string(), json!(origin));
    }
    if let Some(label) = label
        && let Some(map) = body.as_object_mut()
    {
        map.insert("label".to_string(), json!(label));
    }
    let action_body = EvidenceBody {
        v: 1,
        kind: "action".to_string(),
        actor: actor.clone(),
        subject: subject.clone(),
        command: CommandSpec {
            tool: spec.tool.invoked.clone(),
            argv: spec.argv.clone(),
            cwd: spec.cwd.as_str().to_string(),
        },
        inputs: json!(
            spec.inputs
                .iter()
                .map(|(mount, tree)| (mount.as_str().to_string(), tree.as_str().to_string()))
                .collect::<BTreeMap<String, String>>()
        ),
        outputs: json!(
            spec.outputs
                .iter()
                .map(|out| out.as_str())
                .collect::<Vec<_>>()
        ),
        exit: record.outcome.evidence_exit(),
        started_at: record.started_at,
        ended_at: record.ended_at,
        body,
        proof: Some(proof),
    };
    Ok(evidence.append(action_body)?.id)
}

/// Seal gate evidence after the action ended. The worktree tree is
/// recomputed over the HEAD path list before the session lock (rank 50 work
/// cannot run under rank 70); under the session lock HEAD is re-read and the
/// recomputed tree must equal the content form of the commit tree. Either
/// change refuses the seal; the action evidence remains. So does a change of the
/// gate's settings, which are read again there.
///
/// `ceiling: gate tree and settings checks are two point-in-time reads, revisit:
/// sandboxed materialized inputs`.
#[allow(clippy::too_many_arguments)]
fn seal_gate(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    gate: &PreparedGate,
    actor: &Actor,
    subject: &Subject,
    command: &GateCommand,
    action_evidence: String,
    no_cache: bool,
    extra: GateExtra<'_>,
) -> Result<()> {
    if let GateExtra::Engine(done) = extra
        && let Some(tests) = done.run.tests.as_ref()
    {
        enforce_gate_test_cache_policy(gate.effective_test_cache, no_cache, tests)?;
    }
    let Some(session) = context.session.as_ref() else {
        return Ok(());
    };
    let cas = Cas::new(home, host);
    let tree_changed = || {
        Error::usage(
            "gate.tree_changed",
            "a tracked file changed during the gate run; no gate evidence was sealed",
        )
    };
    let now_tree = tree_from_paths(host.fs, &cas, &context.worktree, &gate.rels)
        .map_err(|_| tree_changed())?;
    let session_id = SessionId::parse(session.id.clone())?;
    let files = xqua_session::SessionFiles::new(home, host);
    let _session_lock = files.lock(&session_id)?;
    // The gate is bound to the commit checked before the run. Re-read HEAD
    // under the session lock so a racing commit cannot slip between the
    // pre-run tree check and the seal.
    let (now_commit, _) = Git::new(home, host).head(&context.worktree)?;
    if now_commit != gate.commit {
        return Err(Error::usage(
            "gate.head_changed",
            format!(
                "HEAD moved from {} to {now_commit} during the gate run",
                gate.commit
            ),
        ));
    }
    if now_tree != gate.head_tree {
        return Err(tree_changed());
    }
    let live = Workspaces::new(home, host).load(&session.workspace)?;
    if live.gate(&gate.spec.name).is_none() || live.gate_digest(&gate.spec.name)? != gate.digest {
        return Err(Error::usage(
            "gate.settings_changed",
            format!(
                "the settings of gate {} changed in xqua.toml during the gate run; no gate evidence was sealed",
                gate.spec.name
            ),
        ));
    }
    if matches!(command.outcome, ProcessOutcome::Exited { exit: 0 }) {
        let proof = gate_proof_summary(gate, &action_evidence, command, extra);
        let body = GateEvidenceBody {
            gate_name: gate.spec.name.clone(),
            argv_digest: gate.argv_digest.clone(),
            gate_digest: Some(gate.digest.clone()),
            input_tree: gate.commit_tree.clone(),
            commit_tree: gate.commit_tree.clone(),
            exit: 0,
            action_evidence: xqua_session::EvidenceId::parse(action_evidence)?,
        };
        let mut body_val = body.to_value();
        match extra {
            GateExtra::None
            | GateExtra::Exec(..)
            | GateExtra::Uncached(_)
            | GateExtra::Laws
            | GateExtra::Capabilities => {}
            GateExtra::Engine(done) => {
                if let Some(roots) = done.run.test_cache_roots()
                    && (!roots.records.is_empty() || !roots.blobs.is_empty())
                    && let Some(map) = body_val.as_object_mut()
                {
                    map.insert(
                        "test_cache_roots".to_string(),
                        json!({
                            "records": roots.records,
                            "blobs": roots.blobs,
                        }),
                    );
                }
            }
            GateExtra::Prove(done) => {
                if (!done.roots.records.is_empty()
                    || !done.roots.blobs.is_empty()
                    || !done.roots.trees.is_empty())
                    && let Some(map) = body_val.as_object_mut()
                {
                    map.insert("prove_roots".to_string(), json!(done.roots));
                }
            }
        }
        let gate_body = EvidenceBody {
            v: 1,
            kind: "gate".to_string(),
            actor: actor.clone(),
            subject: subject.clone(),
            command: CommandSpec {
                tool: command.tool.clone(),
                argv: command.argv.clone(),
                cwd: command.cwd.clone(),
            },
            inputs: json!({"input_tree": gate.commit_tree}),
            outputs: json!([]),
            exit: 0,
            started_at: command.started_at,
            ended_at: command.ended_at,
            body: body_val,
            proof: Some(proof),
        };
        EvidenceLog::new(home, host).append(gate_body)?;
    }
    Ok(())
}

/// The command a gate ran, whichever path ran it: a plain action, the
/// in-process bridge, or the in-process engine.
pub(crate) struct GateCommand {
    pub(crate) tool: String,
    pub(crate) argv: Vec<String>,
    pub(crate) cwd: String,
    pub(crate) started_at: u64,
    pub(crate) ended_at: u64,
    pub(crate) outcome: ProcessOutcome,
}

/// The command of a gate that ran past the action cache: it was not looked up
/// there, stored, attached to, or sent to a daemon or remote.
struct UncachedRun {
    spec: ActionSpec,
    record: xqua_build::ResultRecord,
    proof: VerificationSummary,
    path_grants: Option<Value>,
    remote_unapproved: Option<crate::remote::UnapprovedRemote>,
}

impl UncachedRun {
    /// Record how `spec` ran. `key`, `platform_key`, and `task_key` name the run
    /// only; nothing is stored under them.
    #[allow(clippy::too_many_arguments)]
    fn new(
        home: &Home,
        host: &Host<'_>,
        context: &Context,
        gate: &PreparedGate,
        spec: ActionSpec,
        [key, platform_key, task_key]: [String; 3],
        [started_at, ended_at]: [u64; 2],
        ran: &EphemeralOutcome,
        path_grants: Option<&PathGrants>,
    ) -> Result<Self> {
        let home = &home.renew_lock_deadline(host.clock.mono_ns());
        let cas = Cas::new(home, host);
        let record = xqua_build::ResultRecord {
            key,
            platform_key,
            task_key,
            tool: spec.tool.clone(),
            argv: spec.argv.clone(),
            cwd: spec.cwd.as_str().to_string(),
            env: spec.env.clone(),
            inputs: spec
                .inputs
                .iter()
                .map(|(mount, tree)| (mount.as_str().to_string(), tree.as_str().to_string()))
                .collect(),
            outputs: Vec::new(),
            output_tree: String::new(),
            outcome: ran.outcome,
            stdout_blob: cas.put_blob(&ran.stdout)?.as_str().to_string(),
            stderr_blob: cas.put_blob(&ran.stderr)?.as_str().to_string(),
            stdout_truncated: ran.stdout_truncated,
            stderr_truncated: ran.stderr_truncated,
            started_at,
            ended_at,
            duration_ms: ran.duration_ms,
            setup_ms: 0,
            trace_stops: 0,
            session: context
                .session
                .as_ref()
                .map(|s| s.id.clone())
                .unwrap_or_default(),
            checkout: context.checkout.clone(),
            host: spec.host.clone(),
            sandbox: ran.sandbox.clone(),
            network: gate.spec.network,
            own_loopback: ran.own_loopback == Some(true),
            read_patch_status: "untraced".to_string(),
            read_patch_backend: String::new(),
            read_patch_blob: String::new(),
            read_patch_entries: 0,
            write_patch_blob: None,
            write_patch_entries: None,
        };
        let mut proof = action_proof_summary(&spec, &record, false, None);
        if let Some(path_grants) = path_grants {
            grants::add_to_proof(path_grants, &mut proof)?;
            grants::warn_unenforced(&gate.title(), &ran.sandbox);
        }
        Ok(Self {
            path_grants: path_grants.map(|granted| grants::to_json(granted, &ran.sandbox)),
            spec,
            record,
            proof,
            remote_unapproved: None,
        })
    }
}

/// The run of the binary an `xqua exec` gate built.
struct ExecGateRun {
    run: UncachedRun,
    /// Argv of the build that produced the binary.
    build_argv: Vec<String>,
}

/// Run the binary a gate build just produced as the gate's own command: from
/// the worktree root, with `default_env` (as a plain gate) and the gate's sandbox
/// and network settings. It is never looked up in, stored to, or attached through the
/// action cache.
///
/// `ceiling: the binary is bound by comparing its digest, device, inode, and
/// change time before and after the run, revisit: execution from a sealed
/// descriptor`.
#[allow(clippy::too_many_arguments)]
fn run_gate_binary(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    gate: &PreparedGate,
    exec: &crate::exec::ExecArgs,
    engine: &xqua_engine::EngineArgs,
    done: &crate::build::EngineDone,
    build_evidence: &str,
    json: bool,
) -> Result<ExecGateRun> {
    let bin = crate::exec::sole_bin(&done.run)?;
    let binary_blob = done
        .run
        .uplifted_artifacts
        .iter()
        .flatten()
        .find(|artifact| artifact.kind == "bin" && artifact.path == bin.path)
        .and_then(|artifact| artifact.blob.clone())
        .ok_or_else(|| {
            Error::invariant(
                "gate.binary_unbound",
                "the gate build reported no digest for its binary",
            )
        })?;
    // The digest alone misses a binary swapped and restored during the run; a
    // restore cannot bring back the inode's change time.
    let identity = || -> Result<Option<(u64, u64, i128)>> {
        Ok(xqua_os::file_stat(&bin.path)
            .map_err(|e| Error::from_io("gate.binary_stat", e))?
            .map(|stat| (stat.dev, stat.ino, stat.ctime_ns)))
    };
    let built = identity()?;
    let check_binary = || -> Result<()> {
        if xqua_build::hash_regular_file_blob(&bin.path)?.as_ref() == Some(&binary_blob)
            && identity()? == built
        {
            return Ok(());
        }
        Err(Error::usage(
            "gate.binary_changed",
            format!(
                "{} changed or was touched during the run; no gate evidence was sealed",
                bin.path.display()
            ),
        ))
    };
    check_binary()?;

    // Like any gate action, the command may not start another engine run.
    let mut env = default_env(&BTreeMap::new());
    xqua_os::env_upsert(&mut env, xqua_build::IN_ACTION_ENV, "1".to_string());
    let host_label = format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS);
    let mut argv = vec![bin.path.to_string_lossy().into_owned()];
    argv.extend(exec.args.iter().cloned());
    let spec = ActionSpec {
        tool: ToolId {
            invoked: bin
                .path
                .strip_prefix(&done.root)
                .unwrap_or(&bin.path)
                .to_string_lossy()
                .replace('\\', "/"),
            tool_path: bin.path.clone(),
            file_hash: binary_blob.clone(),
            version_hash: String::new(),
        },
        argv,
        cwd: RelPath::parse(".")?,
        inputs: gate.inputs.clone(),
        env,
        host: host_label.clone(),
        target: host_label.clone(),
        outputs: Vec::new(),
    };
    // Keyed like a plain gate action, with the binary's digest as the tool hash.
    // Only `TMPDIR` and the `CARGO_*` names `run_bin` derives from the binary
    // are left out.
    let action_key =
        Scheduler::new(home, host, Budget::from_config(&home.config(host)?)).key(&spec)?;
    let path_grants = gate.resolve_grants(home, host, context, json)?;
    let started_at = host.clock.wall_ms();
    let ran = crate::exec::run_bin(
        home,
        host,
        done,
        bin,
        crate::exec::BinRun {
            args: &exec.args,
            cwd: done.root.clone(),
            env: spec.env.clone(),
            sandbox: gate.spec.sandbox,
            network: gate.spec.network,
            stdio: xqua_build::EphemeralStdio::PipedNullStdin,
            sink: if json {
                Box::new(crate::build::EnvelopeSink)
            } else {
                Box::new(CliSink)
            },
            kill_leftovers: true,
            grants: path_grants.as_ref(),
            jobs: exec.jobs,
        },
    )?;
    let ended_at = host.clock.wall_ms();
    check_binary()?;

    let key = format!("exec-{}", action_key.key);
    let mut run = UncachedRun::new(
        home,
        host,
        context,
        gate,
        spec,
        [key, action_key.platform_key, action_key.task_key],
        [started_at, ended_at],
        &ran,
        path_grants.as_ref(),
    )?;
    let witnesses = &mut run.proof.witnesses;
    witnesses.insert("binary_blob".to_string(), binary_blob);
    witnesses.insert("build_evidence".to_string(), build_evidence.to_string());
    Ok(ExecGateRun {
        run,
        build_argv: engine.argv().to_vec(),
    })
}

/// Run a plain gate that has path grants, and seal it. Unlike other plain gates it
/// is never cached or replayed, and it takes no job slot.
/// ceiling: such runs do not count against the job budget, like those of
/// `xqua exec`, revisit: when gates with path grants run in parallel.
#[allow(clippy::too_many_arguments)]
fn run_granted_gate(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    gate: &PreparedGate,
    spec: &ActionSpec,
    actor: &Actor,
    subject: &Subject,
    events: &EventLog<'_>,
    json: bool,
) -> Result<RunResult> {
    let run = execute_granted(home, host, context, gate, spec, json).inspect_err(|error| {
        let _ = events.append(
            "run.failed",
            actor.clone(),
            subject.clone(),
            json!({"code": error.code}),
        );
    })?;
    let command = GateCommand {
        tool: spec.tool.invoked.clone(),
        argv: spec.argv.clone(),
        cwd: spec.cwd.as_str().to_string(),
        started_at: run.record.started_at,
        ended_at: run.record.ended_at,
        outcome: run.record.outcome,
    };
    finish_uncached_gate(
        home,
        host,
        context,
        gate,
        &run,
        &command,
        actor,
        subject,
        true,
        GateExtra::Uncached(&run),
        None,
    )
}

fn execute_granted(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    gate: &PreparedGate,
    spec: &ActionSpec,
    json: bool,
) -> Result<UncachedRun> {
    let scratch = TempDirGuard::new(home, host)?;
    let tmp = scratch.path().to_string_lossy().into_owned();
    let mut env = spec.env.clone();
    #[cfg(windows)]
    {
        xqua_os::env_upsert(&mut env, "TEMP", tmp.clone());
        xqua_os::env_upsert(&mut env, "TMP", tmp.clone());
    }
    xqua_os::env_upsert(&mut env, "TMPDIR", tmp);
    xqua_os::env_upsert(&mut env, IN_ACTION_ENV, "1".to_string());
    let mut sandbox = action_sandbox(
        &context.worktree,
        &spec.tool.tool_path,
        gate.spec.sandbox,
        gate.spec.network,
    );
    if let Some(policy) = &mut sandbox {
        policy.rw_paths.push(scratch.path().to_path_buf());
        policy
            .ro_paths
            .extend(sibling_worktrees(host, context, &context.worktree));
    }
    let budget = Budget::for_jobs(&home.config(host)?, None);
    budget.export_unkeyed_env(&mut env, None);
    let mut scheduler = Scheduler::new(home, host, budget).with_leftovers_killed();
    if let Ok(exe) = std::env::current_exe() {
        scheduler = scheduler.with_supervisor(exe);
    }
    // Ctrl-C ends the command, and the scratch directory is removed.
    xqua_os::install_termination_flag();
    let cancel = CancelToken::new();
    let _signals = SignalBridge::new(cancel.clone());
    let path_grants = gate.resolve_grants(home, host, context, json)?;
    let started_at = host.clock.wall_ms();
    let ran = scheduler.run_ephemeral_granted(
        EphemeralRequest {
            program: spec.tool.tool_path.clone(),
            argv: spec.argv.clone(),
            workdir: context.worktree.clone(),
            env,
            cancel: Some(cancel),
            sandbox,
            stdio: EphemeralStdio::PipedNullStdin,
            sink: if json {
                Box::new(crate::build::EnvelopeSink)
            } else {
                Box::new(CliSink)
            },
        },
        path_grants.as_ref(),
    )?;
    let ended_at = host.clock.wall_ms();
    let key = format!("granted-{}", &gate.digest[..16]);
    UncachedRun::new(
        home,
        host,
        context,
        gate,
        spec.clone(),
        [key, String::new(), String::new()],
        [started_at, ended_at],
        &ran,
        path_grants.as_ref(),
    )
}

/// Run an `xqua fmt` or `xqua sim` gate natively, and seal it. It is never cached or
/// replayed. The assumption `native:<verb>` tells its evidence apart from that of a
/// gate that ran inside its sandbox.
#[allow(clippy::too_many_arguments)]
fn run_native_gate(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    gate: &PreparedGate,
    verb: NativeVerb,
    ceiling: NativeCeiling,
    actor: &Actor,
    subject: &Subject,
    events: &EventLog<'_>,
    json: bool,
    flags: crate::remote::RemoteFlags,
) -> Result<RunResult> {
    let run = execute_native(home, host, context, gate, verb, ceiling, json, flags).inspect_err(
        |error| {
            let _ = events.append(
                "run.failed",
                actor.clone(),
                subject.clone(),
                json!({"code": error.code}),
            );
        },
    )?;
    let command = GateCommand {
        tool: "xqua".to_string(),
        argv: run.spec.argv.clone(),
        cwd: ".".to_string(),
        started_at: run.record.started_at,
        ended_at: run.record.ended_at,
        outcome: run.record.outcome,
    };
    finish_uncached_gate(
        home,
        host,
        context,
        gate,
        &run,
        &command,
        actor,
        subject,
        true,
        GateExtra::Uncached(&run),
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_native(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    gate: &PreparedGate,
    verb: NativeVerb,
    ceiling: NativeCeiling,
    json: bool,
    flags: crate::remote::RemoteFlags,
) -> Result<UncachedRun> {
    let config = home.config(host)?;
    let remote = crate::remote::resolve_remote(
        home,
        host,
        Some(context),
        &context.worktree,
        &config,
        flags,
    )?;
    let command = native::check(
        home,
        host,
        verb,
        ceiling,
        &NativeRequest {
            rendered: &gate.spec.argv,
            ws_root: &context.worktree,
            cwd: &context.worktree,
            // Checked with the settings of the workspace and the user before.
            read_patch: None,
            remote: &remote,
            flags,
            allow_daemon: false,
            lock_timeout: crate::lock_wait::explicit(),
        },
    )?;
    if flags.remote_require {
        native::note_no_remote(&gate.title(), verb);
    }
    xqua_os::install_termination_flag();
    let cancel = CancelToken::new();
    let _signals = SignalBridge::new(cancel.clone());
    native::warn_unenforced(&gate.title(), &command);
    let started_at = host.clock.wall_ms();
    let ran = native::run(
        home,
        host,
        Budget::from_config(&config),
        &command,
        cancel,
        if json {
            Box::new(crate::build::EnvelopeSink)
        } else {
            Box::new(CliSink)
        },
    )?;
    let ended_at = host.clock.wall_ms();
    let platform = format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS);
    let spec = ActionSpec {
        tool: ToolId {
            invoked: "xqua".to_string(),
            tool_path: std::env::current_exe().unwrap_or_default(),
            file_hash: String::new(),
            version_hash: String::new(),
        },
        argv: gate.spec.argv.clone(),
        cwd: RelPath::parse(".")?,
        inputs: gate.inputs.clone(),
        env: BTreeMap::new(),
        host: platform.clone(),
        target: platform,
        outputs: Vec::new(),
    };
    let key = format!("native-{}", &gate.digest[..16]);
    let mut run = UncachedRun::new(
        home,
        host,
        context,
        gate,
        spec,
        [key, String::new(), String::new()],
        [started_at, ended_at],
        &ran,
        None,
    )?;
    run.remote_unapproved = remote.unapproved;
    let proof = &mut run.proof;
    proof.assumptions.push(format!("native:{}", verb.as_str()));
    if !verb.runs_project_code() {
        proof
            .assumptions
            .push("sandbox:no_project_code".to_string());
        proof.unverified.retain(|item| item != "sandbox:unenforced");
    }
    Ok(run)
}

/// Seal the action evidence of `run` and then the gate.
#[allow(clippy::too_many_arguments)]
fn finish_uncached_gate(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    gate: &PreparedGate,
    run: &UncachedRun,
    command: &GateCommand,
    actor: &Actor,
    subject: &Subject,
    no_cache: bool,
    extra: GateExtra<'_>,
    remote: Option<xqua_engine::RemoteRunStats>,
) -> Result<RunResult> {
    // The command may have outlasted `--lock-timeout`; it bounds each wait.
    let home = &home.renew_lock_deadline(host.clock.mono_ns());
    let events = EventLog::new(home, host);
    let action_evidence = seal_action_with_proof(
        home,
        host,
        actor,
        subject,
        &run.spec,
        &run.record,
        None,
        run.proof.clone(),
        gate.label.as_deref(),
    )?;
    seal_gate(
        home,
        host,
        context,
        gate,
        actor,
        subject,
        command,
        action_evidence.clone(),
        no_cache,
        extra,
    )?;
    let record = run.record.clone();
    events
        .append(
            "run.completed",
            actor.clone(),
            subject.clone(),
            with_label(
                json!({
                    "key": record.key,
                    "exit": record.outcome.exit_code(),
                    "state": record.outcome.as_str(),
                    "sandbox": record.sandbox,
                    "evidence": action_evidence,
                }),
                gate.label.as_deref(),
            ),
        )
        .map_err(crate::output::event_after_change)?;
    Ok(RunResult {
        record,
        replayed: false,
        remote_origin: None,
        remote,
        path_grants: run.path_grants.clone(),
        remote_unapproved: run.remote_unapproved.clone(),
        label: gate.label.clone(),
    })
}

/// A declared engine gate: the engine runs in process with the committed
/// HEAD input tree; one action evidence record, then the gate seal. An `xqua
/// exec` gate (`exec`) then runs the built binary and seals a second action
/// evidence record, which is the one the gate record names.
#[allow(clippy::too_many_arguments)]
fn run_engine_gate(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    gate: &PreparedGate,
    engine: &xqua_engine::EngineArgs,
    exec: Option<&crate::exec::ExecArgs>,
    inputs: BTreeMap<Mount, xqua_cas::TreeHash>,
    actor: &Actor,
    subject: &Subject,
    events: &EventLog<'_>,
    argv: &[String],
    json: bool,
    no_cache: bool,
    cwd: &Path,
    remote_flags: crate::remote::RemoteFlags,
) -> Result<RunResult> {
    let mut effective_engine = engine.clone();
    let gate_test_cache = match gate.effective_test_cache {
        xqua_workspace::GateTestCachePolicy::Off => xqua_engine::GateTestCacheMode::Off,
        xqua_workspace::GateTestCachePolicy::VerifiedOnly => {
            xqua_engine::GateTestCacheMode::VerifiedOnly
        }
        xqua_workspace::GateTestCachePolicy::VerifiedOrConfined => {
            xqua_engine::GateTestCacheMode::VerifiedOrConfined
        }
    };
    effective_engine.set_gate_test_cache(gate_test_cache);
    effective_engine.set_test_inputs(gate.ws_test.inputs.clone());
    effective_engine.set_gate_allow_quarantined(gate.spec.allow_quarantined);
    if let Some(profile) = &gate.capability_profile {
        effective_engine.set_capability_profile(Some(profile.clone()));
    }
    if gate_test_cache == xqua_engine::GateTestCacheMode::Off || no_cache {
        effective_engine.set_no_test_cache(true);
    }
    let done = match crate::build::execute_engine_with_opts(
        home,
        host,
        context,
        &effective_engine,
        xqua_bridge::Purpose::Gate,
        Some(inputs),
        json,
        gate.spec.sandbox,
        gate.spec.network,
        cwd,
        gate.spec.read_patch.or(gate.ws_read_patch),
        remote_flags,
        false,
    ) {
        Ok(done) => done,
        Err(error) => {
            let _ = events.append(
                "run.failed",
                actor.clone(),
                subject.clone(),
                with_label(json!({"code": error.code}), gate.label.as_deref()),
            );
            return Err(error);
        }
    };
    // The build may have outlasted `--lock-timeout`; it bounds each wait.
    let home = &home.renew_lock_deadline(host.clock.mono_ns());
    let build_argv = if exec.is_some() { engine.argv() } else { argv };
    let action_evidence =
        crate::build::seal_engine_run(home, host, actor, subject, build_argv, &done)?;
    if let Some(exec) = exec
        && done.run.exit == 0
    {
        return finish_exec_gate(
            home,
            host,
            context,
            gate,
            exec,
            engine,
            &done,
            &action_evidence,
            actor,
            subject,
            events,
            argv,
            json,
            no_cache,
        );
    }
    let outcome = match done.run.state {
        "cancelled" => ProcessOutcome::Cancelled,
        "signaled" => ProcessOutcome::Signaled {
            signal: done.run.exit - 128,
        },
        _ => ProcessOutcome::Exited {
            exit: done.run.exit,
        },
    };
    let command = GateCommand {
        tool: "xqua".to_string(),
        argv: argv.to_vec(),
        cwd: ".".to_string(),
        started_at: done.run.started_at,
        ended_at: done.run.ended_at,
        outcome,
    };
    seal_gate(
        home,
        host,
        context,
        gate,
        actor,
        subject,
        &command,
        action_evidence.clone(),
        no_cache,
        GateExtra::Engine(&done),
    )?;
    let record = xqua_build::ResultRecord {
        key: format!("engine-{}", done.enginekey),
        platform_key: String::new(),
        task_key: String::new(),
        tool: ToolId {
            invoked: "xqua".to_string(),
            tool_path: std::env::current_exe().unwrap_or_default(),
            file_hash: String::new(),
            version_hash: String::new(),
        },
        argv: argv.to_vec(),
        cwd: ".".to_string(),
        env: BTreeMap::new(),
        inputs: done
            .inputs
            .iter()
            .map(|(mount, tree)| (mount.as_str().to_string(), tree.as_str().to_string()))
            .collect(),
        outputs: Vec::new(),
        output_tree: String::new(),
        outcome,
        stdout_blob: String::new(),
        stderr_blob: String::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        started_at: done.run.started_at,
        ended_at: done.run.ended_at,
        duration_ms: done.run.ended_at.saturating_sub(done.run.started_at),
        setup_ms: 0,
        trace_stops: 0,
        session: context
            .session
            .as_ref()
            .map(|s| s.id.clone())
            .unwrap_or_default(),
        checkout: context.checkout.clone(),
        host: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
        sandbox: done.run.sandbox.clone(),
        network: gate.spec.network,
        own_loopback: done.run.tests.as_ref().is_some_and(|t| t.own_loopback),
        read_patch_status: gate_read_patch_status(
            &done.run.read_patch_mode,
            &done.run.read_patch_backend,
            done.run.read_patch_verified,
            done.run.read_patch_untraced,
            done.run.read_patch_truncated,
            done.run.tests.as_ref(),
        ),
        read_patch_backend: done.run.read_patch_backend.clone(),
        read_patch_blob: String::new(),
        read_patch_entries: 0,
        write_patch_blob: None,
        write_patch_entries: None,
    };
    events
        .append(
            "run.completed",
            actor.clone(),
            subject.clone(),
            with_label(
                json!({
                    "key": record.key,
                    "exit": done.run.exit,
                    "state": record.outcome.as_str(),
                    "sandbox": record.sandbox,
                    "evidence": action_evidence,
                }),
                gate.label.as_deref(),
            ),
        )
        .map_err(crate::output::event_after_change)?;
    Ok(RunResult {
        record,
        replayed: false,
        remote_origin: None,
        remote: done.run.remote,
        path_grants: None,
        remote_unapproved: done.remote_unapproved,
        label: gate.label.clone(),
    })
}

/// Run the binary of a successful `xqua exec` gate build, then seal its action
/// evidence and the gate.
#[allow(clippy::too_many_arguments)]
fn finish_exec_gate(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    gate: &PreparedGate,
    exec: &crate::exec::ExecArgs,
    engine: &xqua_engine::EngineArgs,
    done: &crate::build::EngineDone,
    build_evidence: &str,
    actor: &Actor,
    subject: &Subject,
    events: &EventLog<'_>,
    argv: &[String],
    json: bool,
    no_cache: bool,
) -> Result<RunResult> {
    let mut ran = run_gate_binary(
        home,
        host,
        context,
        gate,
        exec,
        engine,
        done,
        build_evidence,
        json,
    )
    .inspect_err(|error| {
        let _ = events.append(
            "run.failed",
            actor.clone(),
            subject.clone(),
            json!({"code": error.code}),
        );
    })?;
    ran.run.remote_unapproved = done.remote_unapproved.clone();
    let command = GateCommand {
        tool: "xqua".to_string(),
        argv: argv.to_vec(),
        cwd: ".".to_string(),
        started_at: done.run.started_at,
        ended_at: ran.run.record.ended_at,
        outcome: ran.run.record.outcome,
    };
    finish_uncached_gate(
        home,
        host,
        context,
        gate,
        &ran.run,
        &command,
        actor,
        subject,
        no_cache,
        GateExtra::Exec(done, &ran),
        done.run.remote.clone(),
    )
}

/// Run an in-process `xqua prove` declared gate against the verified HEAD
/// input tree, sealing both the prove action evidence and the gate seal.
#[allow(clippy::too_many_arguments)]
fn run_prove_gate(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    gate: &PreparedGate,
    actor: &Actor,
    subject: &Subject,
    events: &EventLog<'_>,
    argv: &[String],
    no_cache: bool,
) -> Result<RunResult> {
    let mut effective_argv = argv.to_vec();
    if no_cache && !effective_argv.iter().any(|tok| tok == "--no-cache") {
        effective_argv.push("--no-cache".to_string());
    }
    let started_at = host.clock.wall_ms();
    let done = match crate::prove::run_gate_prove(
        home,
        host,
        context,
        &effective_argv,
        gate.spec.sandbox,
        gate.spec.network,
    ) {
        Ok(done) => done,
        Err(error) => {
            let _ = events.append(
                "run.failed",
                actor.clone(),
                subject.clone(),
                with_label(json!({"code": error.code}), gate.label.as_deref()),
            );
            return Err(error);
        }
    };
    let ended_at = host.clock.wall_ms();
    let home = &home.renew_lock_deadline(host.clock.mono_ns());
    let outcome = ProcessOutcome::Exited { exit: done.exit };
    let command = GateCommand {
        tool: "xqua".to_string(),
        argv: effective_argv,
        cwd: ".".to_string(),
        started_at,
        ended_at,
        outcome,
    };
    seal_gate(
        home,
        host,
        context,
        gate,
        actor,
        subject,
        &command,
        done.action_evidence_id.clone(),
        no_cache,
        GateExtra::Prove(&done),
    )?;
    let record = xqua_build::ResultRecord {
        key: format!("prove-{}", done.action_evidence_id),
        platform_key: String::new(),
        task_key: String::new(),
        tool: ToolId {
            invoked: "xqua".to_string(),
            tool_path: std::env::current_exe().unwrap_or_default(),
            file_hash: String::new(),
            version_hash: String::new(),
        },
        argv: argv.to_vec(),
        cwd: ".".to_string(),
        env: BTreeMap::new(),
        inputs: gate
            .inputs
            .iter()
            .map(|(mount, tree)| (mount.as_str().to_string(), tree.as_str().to_string()))
            .collect(),
        outputs: Vec::new(),
        output_tree: String::new(),
        outcome,
        stdout_blob: String::new(),
        stderr_blob: String::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        started_at,
        ended_at,
        duration_ms: ended_at.saturating_sub(started_at),
        setup_ms: 0,
        trace_stops: 0,
        session: context
            .session
            .as_ref()
            .map(|s| s.id.clone())
            .unwrap_or_default(),
        checkout: context.checkout.clone(),
        host: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
        sandbox: gate.spec.sandbox.as_str().to_string(),
        network: gate.spec.network,
        own_loopback: false,
        read_patch_status: "verified".to_string(),
        read_patch_backend: "xqua-prove".to_string(),
        read_patch_blob: String::new(),
        read_patch_entries: 0,
        write_patch_blob: None,
        write_patch_entries: None,
    };
    events
        .append(
            "run.completed",
            actor.clone(),
            subject.clone(),
            with_label(
                json!({
                    "key": record.key,
                    "exit": done.exit,
                    "state": record.outcome.as_str(),
                    "sandbox": record.sandbox,
                    "evidence": done.action_evidence_id,
                }),
                gate.label.as_deref(),
            ),
        )
        .map_err(crate::output::event_after_change)?;
    Ok(RunResult {
        record,
        replayed: false,
        remote_origin: None,
        remote: None,
        path_grants: None,
        remote_unapproved: done.remote_unapproved,
        label: gate.label.clone(),
    })
}

#[allow(clippy::too_many_arguments)]
fn run_laws_gate(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    gate: &PreparedGate,
    actor: &Actor,
    subject: &Subject,
    events: &EventLog<'_>,
    argv: &[String],
    no_cache: bool,
) -> Result<RunResult> {
    let started_at = host.clock.wall_ms();
    let done = match crate::laws::run_gate_laws(
        home,
        host,
        context,
        argv,
        gate.spec.sandbox,
        gate.spec.network,
    ) {
        Ok(done) => done,
        Err(error) => {
            let _ = events.append(
                "run.failed",
                actor.clone(),
                subject.clone(),
                with_label(json!({"code": error.code}), gate.label.as_deref()),
            );
            return Err(error);
        }
    };
    let ended_at = host.clock.wall_ms();
    let home = &home.renew_lock_deadline(host.clock.mono_ns());
    let outcome = ProcessOutcome::Exited { exit: done.exit };
    let command = GateCommand {
        tool: "xqua".to_string(),
        argv: argv.to_vec(),
        cwd: ".".to_string(),
        started_at,
        ended_at,
        outcome,
    };
    seal_gate(
        home,
        host,
        context,
        gate,
        actor,
        subject,
        &command,
        done.action_evidence_id.clone(),
        no_cache,
        GateExtra::Laws,
    )?;
    let record = xqua_build::ResultRecord {
        key: format!("laws-{}", done.action_evidence_id),
        platform_key: String::new(),
        task_key: String::new(),
        tool: ToolId {
            invoked: "xqua".to_string(),
            tool_path: std::env::current_exe().unwrap_or_default(),
            file_hash: String::new(),
            version_hash: String::new(),
        },
        argv: argv.to_vec(),
        cwd: ".".to_string(),
        env: BTreeMap::new(),
        inputs: gate
            .inputs
            .iter()
            .map(|(mount, tree)| (mount.as_str().to_string(), tree.as_str().to_string()))
            .collect(),
        outputs: Vec::new(),
        output_tree: String::new(),
        outcome,
        stdout_blob: String::new(),
        stderr_blob: String::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        started_at,
        ended_at,
        duration_ms: ended_at.saturating_sub(started_at),
        setup_ms: 0,
        trace_stops: 0,
        session: context
            .session
            .as_ref()
            .map(|s| s.id.clone())
            .unwrap_or_default(),
        checkout: context.checkout.clone(),
        host: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
        sandbox: gate.spec.sandbox.as_str().to_string(),
        network: gate.spec.network,
        own_loopback: false,
        read_patch_status: "untraced".to_string(),
        read_patch_backend: String::new(),
        read_patch_blob: String::new(),
        read_patch_entries: 0,
        write_patch_blob: None,
        write_patch_entries: None,
    };
    events
        .append(
            "run.completed",
            actor.clone(),
            subject.clone(),
            with_label(
                json!({
                    "key": record.key,
                    "exit": done.exit,
                    "state": record.outcome.as_str(),
                    "sandbox": record.sandbox,
                    "evidence": done.action_evidence_id,
                }),
                gate.label.as_deref(),
            ),
        )
        .map_err(crate::output::event_after_change)?;
    Ok(RunResult {
        record,
        replayed: false,
        remote_origin: None,
        remote: None,
        path_grants: None,
        remote_unapproved: None,
        label: gate.label.clone(),
    })
}

#[allow(clippy::too_many_arguments)]
fn run_capabilities_gate(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    gate: &PreparedGate,
    actor: &Actor,
    subject: &Subject,
    events: &EventLog<'_>,
    argv: &[String],
    no_cache: bool,
) -> Result<RunResult> {
    let started_at = host.clock.wall_ms();
    let done = match crate::capabilities::run_gate_capabilities(
        home,
        host,
        context,
        argv,
        gate.spec.sandbox,
        gate.spec.network,
    ) {
        Ok(done) => done,
        Err(error) => {
            let _ = events.append(
                "run.failed",
                actor.clone(),
                subject.clone(),
                with_label(json!({"code": error.code}), gate.label.as_deref()),
            );
            return Err(error);
        }
    };
    let ended_at = host.clock.wall_ms();
    let home = &home.renew_lock_deadline(host.clock.mono_ns());
    let outcome = ProcessOutcome::Exited { exit: done.exit };
    let command = GateCommand {
        tool: "xqua".to_string(),
        argv: argv.to_vec(),
        cwd: ".".to_string(),
        started_at,
        ended_at,
        outcome,
    };
    seal_gate(
        home,
        host,
        context,
        gate,
        actor,
        subject,
        &command,
        done.action_evidence_id.clone(),
        no_cache,
        GateExtra::Capabilities,
    )?;
    let record = xqua_build::ResultRecord {
        key: format!("capabilities-{}", done.action_evidence_id),
        platform_key: String::new(),
        task_key: String::new(),
        tool: ToolId {
            invoked: "xqua".to_string(),
            tool_path: std::env::current_exe().unwrap_or_default(),
            file_hash: String::new(),
            version_hash: String::new(),
        },
        argv: argv.to_vec(),
        cwd: ".".to_string(),
        env: BTreeMap::new(),
        inputs: gate
            .inputs
            .iter()
            .map(|(mount, tree)| (mount.as_str().to_string(), tree.as_str().to_string()))
            .collect(),
        outputs: Vec::new(),
        output_tree: String::new(),
        outcome,
        stdout_blob: String::new(),
        stderr_blob: String::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        started_at,
        ended_at,
        duration_ms: ended_at.saturating_sub(started_at),
        setup_ms: 0,
        trace_stops: 0,
        session: context
            .session
            .as_ref()
            .map(|s| s.id.clone())
            .unwrap_or_default(),
        checkout: context.checkout.clone(),
        host: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
        sandbox: gate.spec.sandbox.as_str().to_string(),
        network: gate.spec.network,
        own_loopback: false,
        read_patch_status: "untraced".to_string(),
        read_patch_backend: String::new(),
        read_patch_blob: String::new(),
        read_patch_entries: 0,
        write_patch_blob: None,
        write_patch_entries: None,
    };
    events
        .append(
            "run.completed",
            actor.clone(),
            subject.clone(),
            with_label(
                json!({
                    "key": record.key,
                    "exit": done.exit,
                    "state": record.outcome.as_str(),
                    "sandbox": record.sandbox,
                    "evidence": done.action_evidence_id,
                }),
                gate.label.as_deref(),
            ),
        )
        .map_err(crate::output::event_after_change)?;
    Ok(RunResult {
        record,
        replayed: false,
        remote_origin: None,
        remote: None,
        path_grants: None,
        remote_unapproved: None,
        label: gate.label.clone(),
    })
}

#[allow(clippy::too_many_arguments)]
fn execute(
    home: &Home,
    host: &Host<'_>,
    config: &Config,
    spec: &ActionSpec,
    context: &Context,
    no_cache: bool,
    session: &str,
    checkout: &str,
    sandbox: &SandboxPolicy,
    read_patch: ReadPatchMode,
    json: bool,
    allow_auto_start: bool,
    remote_adapter: Option<std::sync::Arc<crate::remote::CliRemoteAdapter>>,
) -> Result<Outcome> {
    let policy = xqua_daemon::auto_start_policy(config);
    // Bypass xquad when remote CAS is active (credentials stay in-process).
    let can_try_daemon = if remote_adapter.is_some()
        || matches!(policy, xqua_daemon::DaemonPolicy::DisabledByEnv { .. })
    {
        false
    } else if allow_auto_start {
        matches!(
            xqua_daemon::ensure_auto(home, config),
            xqua_daemon::DaemonAvailability::Ready
        )
    } else {
        xqua_daemon::is_running(home)
            && xqua_daemon::status(home)
                .is_ok_and(|s| s.running && s.version == env!("CARGO_PKG_VERSION"))
    };

    let signals = SignalBridge::if_installed();
    let cancel = signals.as_ref().map(|(cancel, _)| cancel);
    // Prefer a ready daemon; fall back to the in-process scheduler when the
    // connection fails, never on an action error.
    if can_try_daemon {
        let mut sink = |stream: Stream, bytes: &[u8]| match stream {
            Stream::Stdout if !json => {
                let mut out = std::io::stdout();
                let _ = out.write_all(bytes);
                let _ = out.flush();
            }
            Stream::Stdout | Stream::Stderr => {
                let mut err = std::io::stderr();
                let _ = err.write_all(bytes);
                let _ = err.flush();
            }
        };
        let opts = xqua_daemon::SubmitOptions {
            workdir: &context.worktree,
            session,
            checkout,
            no_cache,
            sandbox: Some(sandbox),
            read_patch: Some(read_patch),
            cancel,
        };
        match xqua_daemon::submit_outcome(home, spec, &opts, &mut sink) {
            Ok(outcome) => return Ok(outcome),
            Err(error) if xqua_daemon::is_connection_error(&error) => {
                eprintln!("warning: daemon connection lost, running locally");
            }
            Err(error) => return Err(error),
        }
    }
    let budget = Budget::for_jobs(config, None);
    let mut scheduler = Scheduler::new(home, host, budget);
    // Re-execute this binary as the action supervisor so a killed requester
    // takes its whole process tree with it.
    if let Ok(exe) = std::env::current_exe() {
        scheduler = scheduler.with_supervisor(exe);
    }
    if let Some(remote) = remote_adapter {
        scheduler = scheduler.with_remote(remote);
    }
    let mut base_env = BTreeMap::new();
    budget.export_unkeyed_env(&mut base_env, Some(&spec.env));
    scheduler.execute(RunRequest {
        spec: spec.clone(),
        workdir: context.worktree.clone(),
        session: session.to_string(),
        checkout: checkout.to_string(),
        no_cache,
        cancel: cancel.cloned(),
        slot_wait: xqua_build::SlotWait::Deadline,
        base_env,
        scratch: None,
        inherit: Vec::new(),
        sandbox: Some(sandbox.clone()),
        read_patch,
        read_patch_allowed_ro: Vec::new(),
        read_patch_root: None,
        crate_reads: None,
        staged_snapshots: None,
        looks: None,
        sink: if json {
            Box::new(crate::build::EnvelopeSink)
        } else {
            Box::new(CliSink)
        },
    })
}

/// Resolve workspace `[build].read_patch` from the session workspace or
/// nearest enclosing `xqua.toml` outside sessions.
pub(crate) fn resolve_workspace_build_read_patch(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    cwd: &Path,
) -> Result<Option<ReadPatchMode>> {
    let workspace = match context.session_workspace(home, host)? {
        Some(workspace) => Some(workspace),
        None => Workspaces::new(home, host).find_nearest(cwd)?,
    };
    Ok(workspace.and_then(|ws| ws.build.read_patch))
}

/// What a gate run checked before executing.
struct PreparedGate {
    spec: GateSpec,
    /// `Workspace::gate_settings` before the run, and their digest.
    settings: Vec<(&'static str, String)>,
    digest: String,
    /// `Workspace::gate_argv_digest`.
    argv_digest: String,
    /// The directory of the `xqua.toml` that declares the gate.
    root: PathBuf,
    ws_read_patch: Option<ReadPatchMode>,
    ws_test: xqua_workspace::WorkspaceTestSpec,
    effective_test_cache: xqua_workspace::GateTestCachePolicy,
    capability_profile: Option<xqua_engine::RuntimeCapabilityProfile>,
    inputs: BTreeMap<Mount, xqua_cas::TreeHash>,
    commit: String,
    commit_tree: String,
    /// The HEAD path list, recomputed against the worktree before sealing.
    rels: Vec<RelPath>,
    /// The content tree of HEAD, the content form of `commit_tree`.
    head_tree: xqua_cas::TreeHash,
    /// Optional human-readable run label.
    label: Option<String>,
}

impl PreparedGate {
    /// The gate as messages name it.
    fn title(&self) -> String {
        format!("gate {:?}", self.spec.name)
    }

    /// Check the path grants again, right before the command starts.
    fn resolve_grants(
        &self,
        home: &Home,
        host: &Host<'_>,
        context: &Context,
        json: bool,
    ) -> Result<Option<PathGrants>> {
        let granted = resolve_gate_grants(home, host, context, &self.spec, &self.root)?;
        if let Some(granted) = granted.as_ref().filter(|_| !json) {
            grants::announce(&self.title(), granted);
        }
        Ok(granted)
    }
}

/// Check the paths that `gate` of the `xqua.toml` in `root` asks for, and that the
/// user allowed them.
fn resolve_gate_grants(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    gate: &GateSpec,
    root: &Path,
) -> Result<Option<PathGrants>> {
    if gate.ro_paths.is_empty() {
        return Ok(None);
    }
    let dirs = [context.worktree.clone(), root.to_path_buf()];
    let roots = grants::Roots::find(home, host, context, &dirs)?;
    grants::resolve_requested(home, host, &roots, root, &gate.ro_paths)
}

fn gate_argv_carries_affected(argv: &[String]) -> bool {
    if argv.len() < 2 || argv[0] != "xqua" {
        return false;
    }
    if !matches!(
        argv[1].as_str(),
        "build" | "check" | "test" | "lint" | "clippy" | "rustc" | "prove"
    ) {
        return false;
    }
    argv[2..]
        .iter()
        .take_while(|token| token.as_str() != "--")
        .any(|token| {
            token == "--affected"
                || token == "--base"
                || token.starts_with("--base=")
                || token == "--granularity"
                || token.starts_with("--granularity=")
        })
}

fn gate_argv_carries_why_rerun(argv: &[String]) -> bool {
    if argv.len() < 2 || argv[0] != "xqua" {
        return false;
    }
    if !matches!(
        argv[1].as_str(),
        "build" | "check" | "test" | "lint" | "clippy" | "rustc" | "prove"
    ) {
        return false;
    }
    argv[2..]
        .iter()
        .take_while(|token| token.as_str() != "--")
        .any(|token| token == "--why-rerun" || token.starts_with("--why-rerun="))
}

fn gate_argv_carries_remote_override(argv: &[String]) -> bool {
    if argv.len() < 2 || argv[0] != "xqua" {
        return false;
    }
    if !matches!(
        argv[1].as_str(),
        "build" | "check" | "test" | "lint" | "clippy" | "rustc" | "run" | "task"
    ) {
        return false;
    }
    argv[2..]
        .iter()
        .take_while(|token| token.as_str() != "--")
        .any(|token| {
            token == "--no-remote"
                || token == "--remote-require"
                || token.starts_with("--no-remote=")
                || token.starts_with("--remote-require=")
        })
}

/// Check a gate run, and hold `context` to the workspace it was checked with.
fn prepare_gate(
    home: &Home,
    host: &Host<'_>,
    context: &mut Context,
    name: &str,
    args: &RunArgs,
) -> Result<PreparedGate> {
    if !args.inputs.is_empty() {
        return Err(Error::usage(
            "gate.input_forbidden",
            "a gate run never accepts --input",
        ));
    }
    let workspace = if let Some(record) = context.session.as_ref() {
        if record.kind != SessionKind::Work {
            return Err(Error::usage(
                "gate.work_session",
                "a gate run needs a work session",
            ));
        }
        Workspaces::new(home, host).load(&record.workspace)?
    } else {
        let mut dir = host
            .fs
            .canonicalize(&context.worktree)
            .unwrap_or_else(|_| context.worktree.clone());
        let ws_dir = loop {
            let candidate = dir.join("xqua.toml");
            match host.fs.metadata(&candidate) {
                Ok(_) => break dir,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if !dir.pop() {
                        return Err(Error::usage(
                            "workspace.no_workspace",
                            "run inside a workspace directory containing xqua.toml",
                        ));
                    }
                }
                Err(e) => return Err(Error::from_io("workspace.read", e)),
            }
        };
        Workspaces::new(home, host).load_at(&ws_dir)?
    };
    let gate = workspace.gate(name).ok_or_else(|| {
        Error::usage(
            "gate.undeclared",
            format!("the workspace does not declare gate {name}"),
        )
    })?;
    if !args.command.is_empty() && args.command != gate.argv {
        return Err(Error::usage(
            "gate.argv_mismatch",
            format!(
                "gate {name} is declared as {:?}, not {:?}",
                gate.argv, args.command
            ),
        ));
    }
    let asks: Vec<Ask> = Ask::of_gate(gate).into_iter().collect();
    let dirs = [context.worktree.clone(), workspace.root.clone()];
    grants::require_consent(home, host, context, &dirs, &workspace.root, &asks)?;
    if args.remote_require && !gate.ro_paths.is_empty() {
        return Err(Error::usage(
            "grant.remote_require",
            "a gate with ro_paths never uses the remote cache for its command, so it cannot run with --remote-require",
        ));
    }
    resolve_gate_grants(home, host, context, gate, &workspace.root)?;
    // R9: centrally refuse --affected or --base before `--` on any declared gate argv.
    if gate_argv_carries_affected(&gate.argv) {
        return Err(Error::usage(
            "gate.affected_forbidden",
            "a gate run never accepts --affected or --base; gates must test the full declared scope",
        ));
    }
    if gate_argv_carries_why_rerun(&gate.argv) {
        return Err(Error::usage(
            "gate.override_forbidden",
            "--why-rerun is forbidden in declared gate argvs",
        ));
    }
    if gate_argv_carries_remote_override(&gate.argv) {
        return Err(Error::usage(
            "gate.override_forbidden",
            "--no-remote and --remote-require are forbidden in declared gate argvs",
        ));
    }
    xqua_engine::reject_gate_test_overrides(&gate.argv)?;
    xqua_prove::reject_gate_prove_overrides(&gate.argv)?;
    let git = Git::new(home, host);
    if !git.is_clean(&context.worktree)? {
        return Err(Error::usage(
            "gate.dirty_worktree",
            "a gate run needs a clean worktree",
        ));
    }
    if !workspace.laws.is_empty()
        && !matches!(gate.argv.as_slice(), [a, b, ..] if a == "xqua" && b == "laws")
    {
        let (_, laws_report) =
            crate::laws::evaluate_laws(home, host, context, &context.worktree, None, false)?;
        crate::laws::enforce_laws_report(&laws_report)?;
    }
    if workspace.capabilities.enforce == xqua_workspace::CapabilityEnforcement::Deny
        && !matches!(gate.argv.as_slice(), [a, b, ..] if a == "xqua" && b == "capabilities")
    {
        let (_, cap_report) = crate::capabilities::evaluate_capabilities(
            home,
            host,
            context,
            &context.worktree,
            None,
        )?;
        crate::capabilities::enforce_capabilities_report(&cap_report)?;
    }
    let (commit, commit_tree) = git.head(&context.worktree)?;
    if context.session.is_none()
        && let Ok(rel_toml) = workspace
            .root
            .join("xqua.toml")
            .strip_prefix(&context.worktree)
    {
        let rel_str = rel_toml.to_string_lossy().replace('\\', "/");
        if git
            .tree_file(&context.worktree, &commit, &rel_str)?
            .is_none()
        {
            return Err(Error::usage(
                "gate.uncommitted_config",
                "xqua.toml in the worktree is not committed in HEAD",
            ));
        }
    }
    // The action input tree comes from committed blob content, never from the
    // worktree. The worktree tree is computed separately from actual bytes and
    // must be identical: a status-clean worktree can still differ from HEAD
    // through eol normalization, skip-worktree, or assume-unchanged bits.
    let head_files = git.head_files(&context.worktree)?;
    let oids: Vec<String> = head_files.iter().map(|file| file.oid.clone()).collect();
    let blobs = git.blobs(&context.worktree, &oids)?;
    if blobs.len() != head_files.len() {
        return Err(Error::invariant(
            "repo.git_failed",
            "git cat-file returned the wrong number of blobs",
        ));
    }
    let mut entries = Vec::with_capacity(head_files.len());
    let mut rels = Vec::with_capacity(head_files.len());
    for (file, bytes) in head_files.iter().zip(blobs) {
        let path = RelPath::parse(file.path.clone())?;
        rels.push(path.clone());
        match file.mode.as_str() {
            "100644" => entries.push(TreeInput::File {
                path,
                bytes,
                exec: false,
            }),
            "100755" => entries.push(TreeInput::File {
                path,
                bytes,
                exec: true,
            }),
            "120000" => entries.push(TreeInput::Symlink {
                path,
                target: String::from_utf8_lossy(&bytes).into_owned(),
            }),
            other => {
                return Err(Error::usage(
                    "gate.unsupported_entry",
                    format!("HEAD entry {} has git mode {other}", file.path),
                ));
            }
        }
    }
    let cas = Cas::new(home, host);
    let head_tree = tree_from_inputs(&cas, &entries)?;
    let worktree_tree = tree_from_paths(host.fs, &cas, &context.worktree, &rels)?;
    if head_tree != worktree_tree {
        return Err(Error::usage(
            "gate.tree_mismatch",
            "the worktree bytes differ from the committed HEAD tree",
        ));
    }
    let mut inputs = BTreeMap::new();
    inputs.insert(Mount::parse("worktree")?, head_tree.clone());
    let effective_test_cache = workspace.effective_test_cache(name);
    let capability_profile = if let Some(profile_name) = &gate.capability_profile {
        workspace
            .capabilities
            .profile(profile_name)
            .map(crate::capabilities::to_runtime_capability_profile)
    } else if gate.kind() == GateKind::Test {
        workspace
            .capabilities
            .effective_default_profile()
            .map(crate::capabilities::to_runtime_capability_profile)
    } else {
        None
    };
    let prepared = PreparedGate {
        spec: gate.clone(),
        settings: workspace.gate_settings(name)?,
        digest: workspace.gate_digest(name)?,
        argv_digest: workspace.gate_argv_digest(name)?,
        root: workspace.root.clone(),
        ws_read_patch: workspace.build.read_patch,
        ws_test: workspace.test.clone(),
        effective_test_cache,
        capability_profile,
        inputs,
        commit,
        commit_tree,
        rels,
        head_tree,
        label: args.label.clone(),
    };
    context.gate_workspace = Some(workspace);
    Ok(prepared)
}

pub(crate) fn resolve_context(
    home: &Home,
    host: &Host<'_>,
    input: Option<&str>,
    cwd: &Path,
) -> Result<Context> {
    let sessions = Sessions::new(home, host);
    if let Some(id) = input {
        let id = SessionId::parse(id.to_string())?;
        let status = sessions.status(id.as_str())?;
        return context_from_record(home, host, status.record, cwd);
    }
    for summary in sessions.list()? {
        let Ok(id) = SessionId::parse(summary.id.clone()) else {
            continue;
        };
        let Ok(status) = sessions.status(id.as_str()) else {
            continue;
        };
        if status.record.kind != SessionKind::Work {
            continue;
        }
        if let Ok(context) = context_from_record(home, host, status.record, cwd) {
            return Ok(context);
        }
    }
    Ok(Context::outside_session(cwd))
}

fn context_from_record(
    home: &Home,
    host: &Host<'_>,
    mut record: SessionRecord,
    cwd: &Path,
) -> Result<Context> {
    let position = record
        .repos
        .iter()
        .position(|repo| path_contains(host, Path::new(&repo.worktree), cwd))
        .ok_or_else(|| {
            Error::usage(
                "run.cwd_outside_session",
                format!(
                    "{} is not inside a worktree of session {}",
                    cwd.display(),
                    record.id
                ),
            )
        })?;
    let worktree = PathBuf::from(&record.repos[position].worktree);
    let (commit, tree) = Git::new(home, host).head(&worktree)?;
    record.repos[position].commit = commit;
    record.repos[position].tree = tree;
    let repo = &record.repos[position];
    Ok(Context {
        repo_id: repo.repo_id.clone(),
        worktree,
        checkout: repo.checkout_id.clone(),
        session: Some(record),
        gate_workspace: None,
    })
}

pub(crate) fn list_files(home: &Home, host: &Host<'_>, worktree: &Path) -> Vec<String> {
    // A bare action outside any repository has no default input tree.
    // `git ls-files` exits 128 there; skip the subprocess when no ancestor
    // has a `.git` entry. A gate session worktree always has one.
    if !inside_git(host, worktree) {
        return Vec::new();
    }
    Git::new(home, host)
        .list_files(worktree)
        .unwrap_or_default()
}

pub(crate) fn inside_git(host: &Host<'_>, start: &Path) -> bool {
    let mut dir = Some(start);
    while let Some(current) = dir {
        if host.fs.metadata(&current.join(".git")).is_ok() {
            return true;
        }
        dir = current.parent();
    }
    false
}

pub(crate) fn validate_paths(files: &[String]) -> Result<Vec<RelPath>> {
    let mut out = Vec::new();
    for file in files {
        if let Ok(path) = RelPath::parse(file.clone()) {
            out.push(path);
        }
    }
    out.sort();
    Ok(out)
}

pub(crate) fn relative_cwd(worktree: &Path, cwd: &Path, declared: Option<&str>) -> Result<RelPath> {
    if let Some(declared) = declared {
        return RelPath::parse(declared.to_string());
    }
    let relative = cwd.strip_prefix(worktree).unwrap_or(Path::new(""));
    let text = relative.to_string_lossy().replace('\\', "/");
    if text.is_empty() {
        return RelPath::parse(".");
    }
    RelPath::parse(text)
}

pub(crate) fn path_contains(host: &Host<'_>, root: &Path, path: &Path) -> bool {
    let Ok(canon_root) = host.fs.canonicalize(root) else {
        return false;
    };
    let Ok(canon_path) = host.fs.canonicalize(path) else {
        return false;
    };
    canon_path == canon_root || canon_path.starts_with(&canon_root)
}

pub(crate) fn actor_for(context: &Context) -> Actor {
    Actor {
        user: std::env::var("USER").unwrap_or_else(|_| "unknown".to_string()),
        session: context
            .session
            .as_ref()
            .map(|record| record.id.clone())
            .unwrap_or_else(|| "cli".to_string()),
        role: context
            .session
            .as_ref()
            .map(|record| record.kind.as_str().to_string())
            .unwrap_or_else(|| "user".to_string()),
        tool: "xqua".to_string(),
    }
}

pub(crate) fn subject_for(context: &Context) -> Subject {
    if let Some(record) = &context.session
        && let Some(subject) = repo_subject(record, &context.repo_id)
    {
        return subject;
    }
    Subject {
        session: "cli".to_string(),
        repos: Vec::new(),
    }
}

/// Render a run result as the JSON envelope payload.
pub fn result_value(result: &RunResult) -> Value {
    let sandbox = if result.record.sandbox.is_empty() {
        "off"
    } else {
        result.record.sandbox.as_str()
    };
    let read_patch_status = if result.record.read_patch_status.is_empty() {
        "untraced"
    } else {
        result.record.read_patch_status.as_str()
    };
    let read_patch_backend = if result.record.read_patch_backend.is_empty() {
        "unsupported"
    } else {
        result.record.read_patch_backend.as_str()
    };
    let mut value = json!({
        "key": result.record.key,
        "replayed": result.replayed,
        "state": result.record.outcome.as_str(),
        "exit": result.record.outcome.exit_code(),
        "stdout_blob": result.record.stdout_blob,
        "stderr_blob": result.record.stderr_blob,
        "stdout_truncated": result.record.stdout_truncated,
        "stderr_truncated": result.record.stderr_truncated,
        "session": result.record.session,
        "checkout": result.record.checkout,
        "sandbox": sandbox,
        "network": result.record.network,
        "own_loopback": result.record.own_loopback,
        "read_patch_status": read_patch_status,
        "read_patch_backend": read_patch_backend,
        "read_patch_blob": result.record.read_patch_blob,
        "read_patch_entries": result.record.read_patch_entries,
    });
    if let Some(ref origin) = result.remote_origin
        && let Some(map) = value.as_object_mut()
    {
        map.insert("remote_replayed".to_string(), json!(true));
        map.insert("remote_origin".to_string(), json!(origin));
    }
    if let Some(ref remote) = result.remote
        && let Some(map) = value.as_object_mut()
    {
        map.insert("remote".to_string(), json!(remote));
    }
    if let Some(path_grants) = &result.path_grants {
        value["path_grants"] = path_grants.clone();
    }
    if let Some(ref label) = result.label
        && let Some(map) = value.as_object_mut()
    {
        map.insert("label".to_string(), json!(label));
    }
    crate::remote::insert_unapproved(&mut value, result.remote_unapproved.as_ref());
    value
}

/// Human summary for a run result, printed to stderr so action output stays
/// clean.
pub fn human_summary(result: &RunResult) -> String {
    let sandbox = if result.record.sandbox.is_empty() {
        "off"
    } else {
        result.record.sandbox.as_str()
    };
    let mut line = match &result.remote_origin {
        Some(origin) => format!(
            "exit={} state={} sandbox={} key={} remote={origin}",
            result.exit_code(),
            result.record.outcome.as_str(),
            sandbox,
            result.record.key
        ),
        None => format!(
            "exit={} state={} sandbox={} key={}",
            result.exit_code(),
            result.record.outcome.as_str(),
            sandbox,
            result.record.key
        ),
    };
    if let Some(ref label) = result.label {
        line.push_str(&format!(" label={label}"));
    }
    line
}

fn validate_run_label(label: &str) -> Result<()> {
    if label.is_empty() || label.len() > 256 || label.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::usage(
            "run.bad_label",
            "a run label must be 1..=256 bytes without control characters",
        ));
    }
    Ok(())
}

fn with_label(mut payload: Value, label: Option<&str>) -> Value {
    if let Some(label) = label
        && let Some(map) = payload.as_object_mut()
    {
        map.insert("label".to_string(), json!(label));
    }
    payload
}

/// Canonical worktree paths of sibling repositories in the same multi-repo
/// session, excluding `current_worktree`.
pub(crate) fn sibling_worktrees(
    host: &Host<'_>,
    context: &Context,
    current_worktree: &Path,
) -> Vec<PathBuf> {
    let Some(session) = &context.session else {
        return Vec::new();
    };
    if session.repos.len() <= 1 {
        return Vec::new();
    }
    let current = crate::build::canon_simplified(host, current_worktree);
    let mut siblings = Vec::new();
    for repo in &session.repos {
        let path = crate::build::canon_simplified(host, Path::new(&repo.worktree));
        if path != current && host.fs.metadata(&path).is_ok() {
            siblings.push(path);
        }
    }
    siblings.sort();
    siblings.dedup();
    siblings
}

pub(crate) fn resolve_action_tool(
    invoked: &str,
    cwd_abs: &Path,
    env: &mut BTreeMap<String, String>,
    declared: &BTreeMap<String, String>,
) -> Result<ToolId> {
    let path = xqua_os::env_get(env, "PATH").unwrap_or("").to_string();
    let mut tool = match resolve_tool_in_env(invoked, &path, declared) {
        Ok(tool) => tool,
        Err(first_err) => {
            if (invoked.contains('/') || invoked.contains('\\')) && Path::new(invoked).is_relative()
            {
                let candidate = cwd_abs.join(invoked);
                let mut resolved =
                    resolve_tool_in_env(&candidate.to_string_lossy(), &path, declared)
                        .map_err(|_| first_err)?;
                resolved.invoked = invoked.to_string();
                resolved
            } else {
                return Err(first_err);
            }
        }
    };
    if RUSTUP_PROXIED_TOOLS.contains(&tool.invoked.as_str())
        && let Some(tc_root) = xqua_os::toolchain_root(&tool.tool_path)
    {
        let canon_tool =
            std::fs::canonicalize(&tool.tool_path).unwrap_or_else(|_| tool.tool_path.clone());
        if let Some(tc_bin) = canon_tool.parent()
            && tc_bin.starts_with(&tc_root)
        {
            let sep = if cfg!(windows) { ';' } else { ':' };
            let lead = tc_bin.to_string_lossy().into_owned();
            let current = xqua_os::env_get(env, "PATH").unwrap_or("").to_string();
            let already_leading = current.split(sep).next().is_some_and(|first| first == lead);
            if !already_leading {
                xqua_os::env_upsert(
                    env,
                    "PATH",
                    if current.is_empty() {
                        lead
                    } else {
                        format!("{lead}{sep}{current}")
                    },
                );
            }
        }
    }
    tool.invoked = invoked.to_string();
    Ok(tool)
}

pub(crate) fn action_sandbox(
    workdir: &Path,
    tool: &Path,
    mode: SandboxMode,
    network: bool,
) -> Option<SandboxPolicy> {
    if mode == SandboxMode::Off {
        return None;
    }
    let mut ro = Vec::new();
    if let Some(dir) = xqua_os::toolchain_root(tool) {
        ro.push(dir);
    }
    if let Some(dir) = xqua_os::toolchain_link_root(tool) {
        ro.push(dir);
    }
    Some(SandboxPolicy {
        mode,
        ro_paths: ro,
        rw_paths: vec![workdir.to_path_buf()],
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

fn enforce_gate_test_cache_policy(
    policy: xqua_workspace::GateTestCachePolicy,
    no_cache: bool,
    tests: &xqua_engine::TestSummary,
) -> Result<()> {
    let replayed_verified = tests.suites_replayed > 0 || tests.doctests_replayed > 0;
    let replayed_confined =
        tests.suites_replayed_confined > 0 || tests.doctests_replayed_confined > 0;
    if (policy == xqua_workspace::GateTestCachePolicy::Off || no_cache)
        && (replayed_verified || replayed_confined)
    {
        return Err(Error::invariant(
            "gate.cached_test_forbidden",
            "a gate with test_cache = \"off\" (or --no-cache) must not replay cached test suites",
        ));
    }
    if policy == xqua_workspace::GateTestCachePolicy::VerifiedOnly && replayed_confined {
        return Err(Error::invariant(
            "gate.cached_test_forbidden",
            "a gate with test_cache = \"verified_only\" must not replay Seatbelt-confined test suites",
        ));
    }
    Ok(())
}

fn gate_read_patch_status(
    read_patch_mode: &str,
    read_patch_backend: &str,
    read_patch_verified: usize,
    read_patch_untraced: usize,
    read_patch_truncated: usize,
    tests: Option<&xqua_engine::TestSummary>,
) -> String {
    if read_patch_mode == "off" {
        "off".to_string()
    } else if read_patch_truncated > 0 {
        "truncated".to_string()
    } else if read_patch_untraced > 0 {
        "untraced".to_string()
    } else if tests.is_some_and(|t| {
        t.suites_replayed_confined > 0
            || t.doctests_replayed_confined > 0
            || t.suite_reports
                .iter()
                .any(|r| r.read_patch_status == "confined")
    }) || read_patch_backend == "confined-seatbelt-v1"
    {
        "confined".to_string()
    } else if read_patch_verified > 0 {
        "verified".to_string()
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An edit of `xqua.toml` during a gate run reaches no part of the run.
    #[test]
    fn a_gate_run_keeps_the_workspace_it_was_prepared_with() {
        let dir = xqua_test_support::scratch("gate-workspace");
        let host = Host::real();
        let env = xqua_home::MapEnv::new()
            .with_var("XQUA_HOME", dir.join("home").to_str().expect("utf8"));
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure home");
        let ws = dir.join("ws");
        Workspaces::new(&home, &host)
            .init(Some(&ws), Some("w"))
            .expect("init");
        let head = "[workspace]\nschema = 1\nname = \"w\"\nmembers = []\n";
        let strict = "[build]\nread_patch = \"require\"\n[test]\nstrict_ro_workspace = true\n\
                      [prove]\nfail_on_unverified = true\n[remote]\nmode = \"off\"\n";
        std::fs::write(ws.join("xqua.toml"), format!("{head}{strict}")).expect("toml");
        let prepared = Workspaces::new(&home, &host).load("w").expect("load");
        std::fs::write(ws.join("xqua.toml"), head).expect("edit");

        let context = Context {
            session: None,
            repo_id: String::new(),
            worktree: ws.clone(),
            checkout: String::new(),
            gate_workspace: Some(prepared.clone()),
        };
        let policy = crate::build::resolve_workspace_for_policy(&home, &host, Some(&context), &ws)
            .expect("policy");
        assert_eq!(policy.as_ref(), Some(&prepared));
        assert_eq!(
            resolve_workspace_build_read_patch(&home, &host, &context, &ws).expect("read patch"),
            Some(ReadPatchMode::Require)
        );
        assert_eq!(
            crate::remote::remote_workspace(&home, &host, &context, &ws).expect("remote"),
            Some(prepared.clone())
        );
        let elsewhere = dir.join("worktree");
        std::fs::create_dir_all(&elsewhere).expect("worktree");
        let (prove, _) =
            crate::prove::load_prove_and_scope(&home, &host, Some(&context), &elsewhere)
                .expect("prove");
        assert!(prove.fail_on_unverified);
    }

    /// On a host without a sandbox, the gate record says that nothing limited the
    /// run.
    #[test]
    fn granted_gate_record_shows_an_unenforced_sandbox() {
        let dir = xqua_test_support::scratch("granted-proof");
        let host = Host::real();
        let env = xqua_home::MapEnv::new()
            .with_var("XQUA_HOME", dir.join("home").to_str().expect("utf8"));
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure home");
        let ws = dir.join("ws");
        Workspaces::new(&home, &host)
            .init(Some(&ws), Some("w"))
            .expect("init");
        std::fs::write(
            ws.join("xqua.toml"),
            "[workspace]\nschema = 1\nname = \"w\"\nmembers = []\n\
             [[gates.checks]]\nname = \"g\"\nargv = [\"make\"]\nro_paths = [\"/opt/data\"]\n",
        )
        .expect("toml");
        let workspace = Workspaces::new(&home, &host).load("w").expect("load");
        let tree = xqua_cas::TreeHash::parse("a".repeat(64)).expect("tree");
        let gate = PreparedGate {
            spec: workspace.gates[0].clone(),
            settings: workspace.gate_settings("g").expect("settings"),
            digest: workspace.gate_digest("g").expect("digest"),
            argv_digest: workspace.gate_argv_digest("g").expect("digest"),
            root: ws.clone(),
            ws_read_patch: None,
            ws_test: workspace.test.clone(),
            effective_test_cache: workspace.effective_test_cache("g"),
            capability_profile: None,
            inputs: BTreeMap::new(),
            commit: String::new(),
            commit_tree: String::new(),
            rels: Vec::new(),
            head_tree: tree,
            label: None,
        };
        let context = Context {
            session: None,
            repo_id: String::new(),
            worktree: ws,
            checkout: String::new(),
            gate_workspace: None,
        };
        let spec = ActionSpec {
            tool: ToolId {
                invoked: "make".to_string(),
                tool_path: PathBuf::from("/usr/bin/make"),
                file_hash: String::new(),
                version_hash: String::new(),
            },
            argv: gate.spec.argv.clone(),
            cwd: RelPath::parse(".").expect("cwd"),
            inputs: BTreeMap::new(),
            env: BTreeMap::new(),
            host: String::new(),
            target: String::new(),
            outputs: Vec::new(),
        };
        let ran = EphemeralOutcome {
            outcome: ProcessOutcome::Exited { exit: 0 },
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: 0,
            sandbox: "unsupported".to_string(),
            own_loopback: Some(false),
        };
        let keys = ["granted-x".to_string(), String::new(), String::new()];
        let run = UncachedRun::new(
            &home,
            &host,
            &context,
            &gate,
            spec,
            keys,
            [0, 0],
            &ran,
            None,
        )
        .expect("run");
        let command = GateCommand {
            tool: "make".to_string(),
            argv: gate.spec.argv.clone(),
            cwd: ".".to_string(),
            started_at: 0,
            ended_at: 0,
            outcome: ran.outcome,
        };
        let proof = gate_proof_summary(&gate, "", &command, GateExtra::Uncached(&run));
        assert!(proof.unverified.contains(&"sandbox:unenforced".to_string()));
        assert_eq!(proof.assumptions[0], "sandbox:auto", "the declared mode");
        assert!(
            proof
                .assumptions
                .contains(&"sandbox:unsupported".to_string())
        );
    }

    fn test_summary(
        suites_replayed: usize,
        suites_replayed_confined: usize,
    ) -> xqua_engine::TestSummary {
        xqua_engine::TestSummary {
            suites: suites_replayed + suites_replayed_confined,
            passed: suites_replayed + suites_replayed_confined,
            failed: 0,
            ignored: 0,
            doctests_passed: 0,
            doctests_failed: 0,
            no_run: false,
            sandbox: String::new(),
            own_loopback: false,
            sandbox_note: None,
            suites_executed: 0,
            suites_replayed,
            suites_replayed_confined,
            suites_pruned: 0,
            suites_quarantined: 0,
            suites_cancelled: 0,
            quarantined_failed: 0,
            flaky_suites: 0,
            doctests_executed: 0,
            doctests_replayed: 0,
            doctests_replayed_confined: 0,
            cache_withheld: 0,
            suite_reports: Vec::new(),
            test_cache_roots: None,
            test_witness_cap_exceeded: false,
            capabilities_runtime: None,
        }
    }

    #[test]
    fn test_gate_test_cache_policy_and_status_precedence() {
        use xqua_workspace::GateTestCachePolicy::{Off, VerifiedOnly, VerifiedOrConfined};
        let verified = test_summary(1, 0);
        let confined = test_summary(0, 2);
        let mixed = test_summary(1, 1);

        // Off forbids both verified and confined.
        assert_eq!(
            enforce_gate_test_cache_policy(Off, false, &verified)
                .unwrap_err()
                .code,
            "gate.cached_test_forbidden"
        );
        assert_eq!(
            enforce_gate_test_cache_policy(Off, false, &confined)
                .unwrap_err()
                .code,
            "gate.cached_test_forbidden"
        );
        // --no-cache forbids even under VerifiedOrConfined.
        assert_eq!(
            enforce_gate_test_cache_policy(VerifiedOrConfined, true, &confined)
                .unwrap_err()
                .code,
            "gate.cached_test_forbidden"
        );
        // VerifiedOnly allows verified, rejects confined and mixed.
        enforce_gate_test_cache_policy(VerifiedOnly, false, &verified).unwrap();
        assert_eq!(
            enforce_gate_test_cache_policy(VerifiedOnly, false, &confined)
                .unwrap_err()
                .code,
            "gate.cached_test_forbidden"
        );
        assert_eq!(
            enforce_gate_test_cache_policy(VerifiedOnly, false, &mixed)
                .unwrap_err()
                .code,
            "gate.cached_test_forbidden"
        );
        // VerifiedOrConfined allows verified, confined, and mixed.
        enforce_gate_test_cache_policy(VerifiedOrConfined, false, &verified).unwrap();
        enforce_gate_test_cache_policy(VerifiedOrConfined, false, &confined).unwrap();
        enforce_gate_test_cache_policy(VerifiedOrConfined, false, &mixed).unwrap();

        // Status precedence: off > truncated > untraced > confined > verified.
        assert_eq!(
            gate_read_patch_status("off", "confined-seatbelt-v1", 1, 1, 1, Some(&confined)),
            "off"
        );
        assert_eq!(
            gate_read_patch_status("auto", "confined-seatbelt-v1", 1, 1, 1, Some(&confined)),
            "truncated"
        );
        assert_eq!(
            gate_read_patch_status("auto", "confined-seatbelt-v1", 1, 1, 0, Some(&confined)),
            "untraced"
        );
        assert_eq!(
            gate_read_patch_status("auto", "confined-seatbelt-v1", 1, 0, 0, Some(&mixed)),
            "confined"
        );
        assert_eq!(
            gate_read_patch_status("auto", "seccomp-trace-v1", 1, 0, 0, Some(&mixed)),
            "confined"
        );
        assert_eq!(
            gate_read_patch_status("auto", "seccomp-trace-v1", 1, 0, 0, Some(&verified)),
            "verified"
        );
    }
}
