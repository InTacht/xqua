//! `xqua capabilities {check, list}`: static polyglot capability checking,
//! profile listing, and runtime posture reporting.

use std::{collections::BTreeMap, path::Path};

use clap::{Args, Subcommand};
use serde::Serialize;
use serde_json::{Value, json};
use xqua_engine::RuntimeCapabilityProfile;
use xqua_home::Home;
use xqua_intel::CapabilityReport;
use xqua_os::{Error, Host, Result, SandboxMode, SandboxPolicy, is_enforced_sandbox_label};
use xqua_record::{CommandSpec, EvidenceBody, EvidenceLog, VerificationSummary};
use xqua_workspace::{
    CapabilityEnforcement, CapabilityKind, CapabilityProfile, Workspace, Workspaces,
};

use crate::run::{Context, actor_for, resolve_context, subject_for};

/// `xqua capabilities` arguments.
#[derive(Args, Debug)]
pub struct CapabilitiesArgs {
    #[command(subcommand)]
    pub cmd: CapabilitiesCmd,
}

#[derive(Subcommand, Debug)]
pub enum CapabilitiesCmd {
    /// Verify governed source files against `[capabilities]` profiles.
    Check {
        /// Session to inspect; defaults to the session containing cwd or cwd itself.
        #[arg(long = "in")]
        input: Option<String>,
        /// Check only the named capability profile from `[capabilities.profiles]`.
        #[arg(long)]
        profile: Option<String>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// List declared `[capabilities.profiles]` and effective OS runtime enforcement posture.
    List {
        /// Session to inspect; defaults to the session containing cwd or cwd itself.
        #[arg(long = "in")]
        input: Option<String>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
}

impl CapabilitiesArgs {
    /// Whether `--json` was requested.
    pub fn json(&self) -> bool {
        match &self.cmd {
            CapabilitiesCmd::Check { json, .. } | CapabilitiesCmd::List { json, .. } => *json,
        }
    }

    /// Envelope command string.
    pub fn command(&self) -> &'static str {
        match &self.cmd {
            CapabilitiesCmd::Check { .. } => "capabilities.check",
            CapabilitiesCmd::List { .. } => "capabilities.list",
        }
    }
}

/// Output payload of `xqua capabilities check`.
#[derive(Clone, Debug, Serialize)]
pub struct CapabilitiesCheckReport {
    pub verdict: String,
    pub enforce: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_filter: Option<String>,
    pub scanned_files: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unparsed_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles_checked: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<xqua_intel::CapabilityFinding>,
    #[serde(skip)]
    pub failure: Option<(String, String, Vec<String>)>,
}

/// Outcome of `xqua capabilities` commands.
pub(crate) struct CapabilitiesResult {
    pub data: Value,
    pub human: String,
    pub exit: i32,
}

/// Outcome of an in-process `xqua capabilities ...` gate execution.
pub(crate) struct CapabilitiesGateOutcome {
    pub action_evidence_id: String,
    pub exit: i32,
}

/// Convert a workspace `[capabilities.profiles]` entry into the engine runtime profile.
pub(crate) fn to_runtime_capability_profile(p: &CapabilityProfile) -> RuntimeCapabilityProfile {
    RuntimeCapabilityProfile {
        name: p.name.clone(),
        allow_fs: p.allow.contains(&CapabilityKind::Fs),
        allow_net: p.allow.contains(&CapabilityKind::Net),
        allow_clock: p.allow.contains(&CapabilityKind::Clock),
        allow_env: p.allow.contains(&CapabilityKind::Env),
        allow_process: p.allow.contains(&CapabilityKind::Process),
        virtual_clock_ms: p.virtual_clock_ms,
        env_overrides: p.env_overrides.clone(),
    }
}

fn to_intel_kind(kind: CapabilityKind) -> xqua_intel::CapabilityKind {
    match kind {
        CapabilityKind::Fs => xqua_intel::CapabilityKind::Fs,
        CapabilityKind::Net => xqua_intel::CapabilityKind::Net,
        CapabilityKind::Clock => xqua_intel::CapabilityKind::Clock,
        CapabilityKind::Env => xqua_intel::CapabilityKind::Env,
        CapabilityKind::Process => xqua_intel::CapabilityKind::Process,
    }
}

fn resolve_workspace_for_capabilities(
    home: &Home,
    host: &Host<'_>,
    context: Option<&Context>,
    dir: &Path,
) -> Result<Option<Workspace>> {
    if let Some(ctx) = context {
        if let Some(ws) = ctx.gate_workspace.as_ref() {
            return Ok(Some(ws.clone()));
        }
        if let Some(ws) = ctx.session_workspace(home, host)? {
            return Ok(Some(ws));
        }
    }
    Workspaces::new(home, host).find_nearest(dir)
}

/// Resolve an explicit `--capability-profile` (failing closed if undeclared) or
/// `[capabilities].default_profile` into a [`RuntimeCapabilityProfile`].
pub(crate) fn resolve_runtime_capability_profile(
    home: &Home,
    host: &Host<'_>,
    context: Option<&Context>,
    dir: &Path,
    explicit_profile: Option<&str>,
) -> Result<Option<RuntimeCapabilityProfile>> {
    let ws = resolve_workspace_for_capabilities(home, host, context, dir)?;
    if let Some(name) = explicit_profile {
        let profile = ws
            .as_ref()
            .and_then(|w| w.capabilities.profile(name))
            .ok_or_else(|| {
                Error::operational(
                    "workspace.unknown_capability_profile",
                    format!(
                        "capability profile {name:?} is not declared in [[capabilities.profiles]]"
                    ),
                )
            })?;
        return Ok(Some(to_runtime_capability_profile(profile)));
    }
    Ok(ws
        .as_ref()
        .and_then(|w| w.capabilities.effective_default_profile())
        .map(to_runtime_capability_profile))
}

/// Evaluate `[capabilities]` against governed source files in `cwd`.
pub(crate) fn evaluate_capabilities(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    cwd: &Path,
    profile_filter: Option<&str>,
) -> Result<(Option<Workspace>, CapabilitiesCheckReport)> {
    let workspace = resolve_workspace_for_capabilities(home, host, Some(context), cwd)?;
    if let Some(name) = profile_filter
        && workspace
            .as_ref()
            .and_then(|ws| ws.capabilities.profile(name))
            .is_none()
    {
        return Err(Error::operational(
            "workspace.unknown_capability_profile",
            format!("capability profile {name:?} is not declared in [[capabilities.profiles]]"),
        ));
    }

    let enforce = workspace
        .as_ref()
        .map(|ws| ws.capabilities.enforce)
        .unwrap_or(CapabilityEnforcement::Off);
    let rules: Vec<xqua_intel::CapabilityRule> = workspace
        .as_ref()
        .map(|ws| {
            ws.capabilities
                .profiles
                .iter()
                .map(|p| xqua_intel::CapabilityRule {
                    name: p.name.clone(),
                    allow: p.allow.iter().copied().map(to_intel_kind).collect(),
                    paths: p.paths.clone(),
                })
                .collect()
        })
        .unwrap_or_default();

    let scan: CapabilityReport = if rules.is_empty() {
        CapabilityReport::default()
    } else {
        xqua_intel::compute_capabilities(home, host, cwd, &rules, profile_filter)?
    };

    let has_issues = !scan.findings.is_empty() || !scan.unparsed_files.is_empty();
    let failure = if enforce == CapabilityEnforcement::Deny && has_issues {
        let mut paths: Vec<String> = scan
            .findings
            .iter()
            .map(|f| format!("{}:{}", f.file, f.line))
            .collect();
        paths.extend(scan.unparsed_files.iter().cloned());
        Some((
            "capabilities.violation".to_string(),
            format!(
                "capabilities check denied {} finding(s) and {} unparsed file(s)",
                scan.findings.len(),
                scan.unparsed_files.len()
            ),
            paths,
        ))
    } else {
        None
    };

    let verdict = if failure.is_some() {
        "fail"
    } else if has_issues {
        "warn"
    } else {
        "pass"
    }
    .to_string();

    Ok((
        workspace,
        CapabilitiesCheckReport {
            verdict,
            enforce: enforce.as_str().to_string(),
            profile_filter: profile_filter.map(str::to_string),
            scanned_files: scan.scanned_files,
            unparsed_files: scan.unparsed_files,
            profiles_checked: scan.profiles_checked,
            findings: scan.findings,
            failure,
        },
    ))
}

/// Fail closed if `report` has an active `[capabilities]` policy violation.
pub(crate) fn enforce_capabilities_report(report: &CapabilitiesCheckReport) -> Result<()> {
    if let Some((_, msg, paths)) = &report.failure {
        return Err(Error::invariant("capabilities.violation", msg.clone())
            .with_detail_list("paths", paths.clone()));
    }
    Ok(())
}

/// Run `xqua capabilities ...` with the caller's cwd.
pub fn run(home: &Home, host: &Host<'_>, args: &CapabilitiesArgs) -> Result<CapabilitiesResult> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("capabilities.cwd", e))?;
    run_in(home, host, args, &cwd)
}

/// Run `xqua capabilities ...` in `cwd`.
pub(crate) fn run_in(
    home: &Home,
    host: &Host<'_>,
    args: &CapabilitiesArgs,
    cwd: &Path,
) -> Result<CapabilitiesResult> {
    match &args.cmd {
        CapabilitiesCmd::Check {
            input,
            profile,
            json: _,
        } => {
            let context = resolve_context(home, host, input.as_deref(), cwd)?;
            let target_dir = if input.is_some() {
                &context.worktree
            } else {
                cwd
            };
            let (_, report) =
                evaluate_capabilities(home, host, &context, target_dir, profile.as_deref())?;
            enforce_capabilities_report(&report)?;
            let human = format!(
                "capabilities: verdict={} scanned={} findings={} unparsed={}",
                report.verdict,
                report.scanned_files,
                report.findings.len(),
                report.unparsed_files.len(),
            );
            Ok(CapabilitiesResult {
                data: json!(report),
                human,
                exit: 0,
            })
        }
        CapabilitiesCmd::List { input, json: _ } => {
            let context = resolve_context(home, host, input.as_deref(), cwd)?;
            let target_dir = if input.is_some() {
                &context.worktree
            } else {
                cwd
            };
            let ws = resolve_workspace_for_capabilities(home, host, Some(&context), target_dir)?;
            let sandbox_backend = xqua_os::predict_status(&SandboxPolicy {
                mode: SandboxMode::Auto,
                network: false,
                ..SandboxPolicy::default()
            })
            .map(|status| status.label())
            .unwrap_or_else(|_| "unsupported".to_string());
            let runtime_posture = if is_enforced_sandbox_label(&sandbox_backend) {
                "enforced"
            } else {
                "degraded"
            };
            let (enforce, default_profile, profiles) = match ws {
                Some(ws) => (
                    ws.capabilities.enforce.as_str().to_string(),
                    ws.capabilities.default_profile,
                    ws.capabilities.profiles,
                ),
                None => (
                    CapabilityEnforcement::Off.as_str().to_string(),
                    None,
                    Vec::new(),
                ),
            };
            let human = format!(
                "capabilities: enforce={enforce} posture={runtime_posture} ({sandbox_backend}) profiles={}",
                profiles.len()
            );
            Ok(CapabilitiesResult {
                data: json!({
                    "enforce": enforce,
                    "default_profile": default_profile,
                    "runtime_posture": runtime_posture,
                    "sandbox_backend": sandbox_backend,
                    "os": std::env::consts::OS,
                    "profiles": profiles,
                }),
                human,
                exit: 0,
            })
        }
    }
}

fn parse_gate_profile_arg(argv: &[String]) -> Result<Option<String>> {
    let mut profile = None;
    let mut i = 3;
    while i < argv.len() {
        let arg = &argv[i];
        if arg == "--profile" {
            let next = argv.get(i + 1).ok_or_else(|| {
                Error::usage(
                    "gate.unsupported_capabilities_argv",
                    "--profile requires a profile name",
                )
            })?;
            profile = Some(next.clone());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--profile=") {
            profile = Some(val.to_string());
            i += 1;
        } else if arg == "--json" {
            i += 1;
        } else {
            return Err(Error::usage(
                "gate.unsupported_capabilities_argv",
                format!("unsupported capabilities gate argv: {argv:?}"),
            ));
        }
    }
    Ok(profile)
}

/// Run an in-process `xqua capabilities check` declared gate and seal action evidence.
pub(crate) fn run_gate_capabilities(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    argv: &[String],
    _sandbox: SandboxMode,
    _network: bool,
) -> Result<CapabilitiesGateOutcome> {
    let started_at = host.clock.wall_ms();
    if argv.get(2).map(String::as_str) != Some("check") {
        return Err(Error::usage(
            "gate.unsupported_capabilities_argv",
            format!("unsupported capabilities gate argv: {argv:?}"),
        ));
    }
    let profile = parse_gate_profile_arg(argv)?;
    let out = run_in(
        home,
        host,
        &CapabilitiesArgs {
            cmd: CapabilitiesCmd::Check {
                input: context.session.as_ref().map(|s| s.id.clone()),
                profile,
                json: true,
            },
        },
        &context.worktree,
    )?;
    let ended_at = host.clock.wall_ms();
    let evidence_body = EvidenceBody {
        v: 1,
        kind: "action".to_string(),
        actor: actor_for(context),
        subject: subject_for(context),
        command: CommandSpec {
            tool: "xqua".to_string(),
            argv: argv.to_vec(),
            cwd: ".".to_string(),
        },
        inputs: json!({}),
        outputs: json!([]),
        exit: out.exit,
        started_at,
        ended_at,
        body: out.data,
        proof: Some(VerificationSummary {
            executed: vec!["capabilities".to_string()],
            replayed_verified: Vec::new(),
            assumptions: vec![
                "capabilities:in_process".to_string(),
                "readpatch:untraced".to_string(),
            ],
            unverified: Vec::new(),
            witnesses: BTreeMap::new(),
            proven: Vec::new(),
            assumed: Vec::new(),
            witness_digest: None,
            toolchain: None,
        }),
    };
    let rec = EvidenceLog::new(home, host).append(evidence_body)?;
    Ok(CapabilitiesGateOutcome {
        action_evidence_id: rec.id,
        exit: out.exit,
    })
}
