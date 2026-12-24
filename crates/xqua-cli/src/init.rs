//! `xqua init`: one-shot workspace bootstrap, agentic MCP/rules configuration,
//! and warm offline code-intelligence indexing.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path, PathBuf},
};

use clap::Args;
use serde::Serialize;
use serde_json::{Map, Value, json};
use xqua_cas::{Cas, RootId};
use xqua_home::Home;
use xqua_intel::{index_status, index_workspace};
use xqua_loops::workspace_cfg::load_effective_workspace_config;
use xqua_os::{Error, FileMode, Host, Result, atomic_write};
use xqua_record::EventLog;
use xqua_workspace::{Workspaces, parse_toml, validate_name};

use crate::{
    events,
    grants::{self, Ask},
};

const START_MARKER: &str = "<!-- xqua:start -->";
const END_MARKER: &str = "<!-- xqua:end -->";
const MAX_GENERATED_GUIDANCE_BYTES: usize = 2048;
const MAX_PACKAGE_JSON_BYTES: u64 = 4 * 1024 * 1024;

/// `xqua init` arguments.
#[derive(Args, Debug)]
pub struct InitArgs {
    /// Target directory to initialize (defaults to the current directory).
    pub dir: Option<PathBuf>,
    /// Workspace name override when creating `xqua.toml`.
    #[arg(long)]
    pub name: Option<String>,
    /// Comma-separated or repeatable agent targets: all, mcp, antigravity,
    /// agents-md, cursor, claude, vscode, copilot, windsurf.
    #[arg(long = "agents", value_name = "TARGETS")]
    pub agents: Vec<String>,
    /// Skip configuring agentic MCP servers and rule files.
    #[arg(long = "no-agents", visible_alias = "skip-agents")]
    pub no_agents: bool,
    /// Skip warming the offline `xqua intel` symbol index.
    #[arg(long = "no-index")]
    pub no_index: bool,
    /// Check drift without modifying any workspace files or warming indexes.
    #[arg(long)]
    pub check: bool,
    /// Print the JSON envelope.
    #[arg(long)]
    pub json: bool,
}

impl InitArgs {
    /// Envelope command string.
    pub fn command(&self) -> &'static str {
        "init"
    }

    /// Whether `--json` was requested.
    pub fn json(&self) -> bool {
        self.json
    }
}

/// Outcome of `xqua init`.
pub enum InitResult {
    /// Structured report carrying explicit exit code (`0` ok, `2` drift in `--check`).
    Exit {
        data: Value,
        human: String,
        exit: i32,
    },
}

/// Supported coding-agent integration targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentTarget {
    Mcp,
    Antigravity,
    AgentsMd,
    Cursor,
    Claude,
    Vscode,
    Copilot,
    Windsurf,
}

impl AgentTarget {
    fn parse(raw: &str) -> Result<Vec<Self>> {
        let norm = raw.trim().to_ascii_lowercase();
        let list = match norm.as_str() {
            "all" => vec![
                Self::Mcp,
                Self::Antigravity,
                Self::AgentsMd,
                Self::Cursor,
                Self::Claude,
                Self::Vscode,
                Self::Copilot,
                Self::Windsurf,
            ],
            "mcp" => vec![Self::Mcp],
            "antigravity" => vec![Self::Antigravity],
            "agents-md" => vec![Self::AgentsMd],
            "cursor" => vec![Self::Cursor],
            "claude" => vec![Self::Claude],
            "vscode" => vec![Self::Vscode],
            "copilot" => vec![Self::Copilot],
            "windsurf" => vec![Self::Windsurf],
            _ => {
                return Err(Error::usage(
                    "init.bad_agent",
                    format!(
                        "unknown agent target {raw:?}; expected all, mcp, antigravity, agents-md, cursor, claude, vscode, copilot, or windsurf"
                    ),
                ));
            }
        };
        Ok(list)
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Mcp => "mcp",
            Self::Antigravity => "antigravity",
            Self::AgentsMd => "agents-md",
            Self::Cursor => "cursor",
            Self::Claude => "claude",
            Self::Vscode => "vscode",
            Self::Copilot => "copilot",
            Self::Windsurf => "windsurf",
        }
    }
}

/// Detected repository toolchain and structure markers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DetectedStack {
    pub rust_cargo: bool,
    pub rust_workspace: bool,
    pub rust_lock: bool,
    pub rust_toolchain: bool,
    pub github_workflows: bool,
    pub git_repo: bool,
    #[serde(default)]
    pub js_package: bool,
    #[serde(default)]
    pub js_lock: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub js_package_manager: Option<String>,
    #[serde(default)]
    pub js_tsconfig: bool,
    #[serde(default)]
    pub tsgo_locked: bool,
    #[serde(default)]
    pub py_project: bool,
    #[serde(default)]
    pub py_lock: bool,
    #[serde(default)]
    pub go_mod: bool,
    #[serde(default)]
    pub go_work: bool,
    #[serde(default)]
    pub go_sum: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum FileStatus {
    Created,
    Updated,
    Unchanged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum FileAction {
    Create,
    Update,
    Unchanged,
}

#[derive(Clone, Debug, Serialize)]
struct FileRecord {
    path: String,
    status: FileStatus,
}

struct PlannedWrite {
    rel: String,
    bytes: Vec<u8>,
    action: FileAction,
}

/// Execute `xqua init`.
pub fn run(home: &Home, host: &Host<'_>, args: &InitArgs) -> Result<InitResult> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("init.cwd", e))?;
    run_in(home, host, args, &cwd)
}

/// Execute `xqua init` relative to an explicit `cwd`.
pub fn run_in(home: &Home, host: &Host<'_>, args: &InitArgs, cwd: &Path) -> Result<InitResult> {
    if args.no_agents && !args.agents.is_empty() {
        return Err(Error::usage(
            "init.conflicting_flags",
            "--agents and --no-agents cannot be combined",
        ));
    }
    if let Some(explicit_name) = &args.name {
        validate_name(explicit_name)?;
    }

    let raw_dir = match &args.dir {
        Some(dir) if dir.is_absolute() => dir.clone(),
        Some(dir) => cwd.join(dir),
        None => cwd.to_path_buf(),
    };
    let explicit_targets = if args.no_agents || args.agents.is_empty() {
        None
    } else {
        Some(parse_agent_targets(&args.agents)?)
    };

    if args.check && host.fs.metadata(&raw_dir).is_err() {
        let data = json!({
            "root": raw_dir.display().to_string(),
            "check": true,
            "in_sync": false,
            "missing_root": true,
        });
        let human = format!(
            "init check out of sync: {} does not exist",
            raw_dir.display()
        );
        return Ok(InitResult::Exit {
            data,
            human,
            exit: 2,
        });
    }

    let root = if host.fs.metadata(&raw_dir).is_ok() {
        host.fs.canonicalize(&raw_dir).unwrap_or(raw_dir)
    } else {
        raw_dir
    };

    let events = EventLog::new(home, host);
    if !args.check {
        events::begin(&events, "init")?;
    }

    let res = execute_init(home, host, args, &root, explicit_targets);
    match res {
        Ok(outcome) => {
            if !args.check {
                events::complete(&events, "init")?;
            }
            Ok(outcome)
        }
        Err(err) => {
            if !args.check {
                events::fail_note(&events, "init");
            }
            Err(err)
        }
    }
}

fn execute_init(
    home: &Home,
    host: &Host<'_>,
    args: &InitArgs,
    root: &Path,
    explicit_targets: Option<BTreeSet<AgentTarget>>,
) -> Result<InitResult> {
    check_rel_path_safe(host, root, "xqua.toml")?;
    let stack = detect_stack(host, root);
    let targets = if args.no_agents {
        BTreeSet::new()
    } else if let Some(explicit) = explicit_targets {
        explicit
    } else {
        auto_detect_targets(host, root)
    };

    let toml_path = root.join("xqua.toml");
    let mut asks = Vec::new();
    let (ws_name, xqua_toml_write, loops_managed) = match host.fs.read(&toml_path) {
        Ok(existing) => {
            let text = std::str::from_utf8(&existing).map_err(|_| {
                Error::operational("workspace.parse", "xqua.toml is not valid UTF-8")
            })?;
            let parsed = parse_toml(text)?;
            let loops = load_effective_workspace_config(host, root)
                .map(|cfg| cfg.sha256.is_some())
                .unwrap_or(false);
            (
                parsed.name,
                PlannedWrite {
                    rel: "xqua.toml".to_string(),
                    bytes: existing,
                    action: FileAction::Unchanged,
                },
                loops,
            )
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let name = match &args.name {
                Some(n) => n.clone(),
                None => derive_workspace_name(root),
            };
            let rendered = render_xqua_toml(&name, &stack);
            let parsed = parse_toml(&rendered)?;
            asks.extend(parsed.tasks.iter().filter_map(Ask::of_task));
            (
                name,
                PlannedWrite {
                    rel: "xqua.toml".to_string(),
                    bytes: rendered.into_bytes(),
                    action: FileAction::Create,
                },
                false,
            )
        }
        Err(err) => return Err(Error::from_io("init.read", err)),
    };

    let (planned_agent_writes, skipped_loops_managed) =
        plan_agent_writes(host, root, &targets, &stack, loops_managed)?;

    let mut all_plans = Vec::with_capacity(1 + planned_agent_writes.len());
    all_plans.push(xqua_toml_write);
    all_plans.extend(planned_agent_writes);

    if args.check {
        let mut drift: Vec<String> = Vec::new();
        let mut unchanged = 0usize;
        for item in &all_plans {
            if item.action == FileAction::Unchanged {
                unchanged += 1;
            } else {
                drift.push(item.rel.clone());
            }
        }
        let intel = if args.no_index {
            json!({"status": "skipped", "reason": "no_index"})
        } else {
            json!(index_status(home, host, root)?)
        };
        let registered = Workspaces::new(home, host)
            .registry()
            .get(&ws_name)
            .is_ok_and(|r| {
                let lhs = host.fs.canonicalize(&r.root).unwrap_or(r.root);
                lhs == root
            });
        let in_sync = drift.is_empty();
        let exit = if in_sync { 0 } else { 2 };
        let data = json!({
            "root": root.display().to_string(),
            "workspace": ws_name,
            "registered": registered,
            "check": true,
            "in_sync": in_sync,
            "stack": stack,
            "targets": targets.iter().map(|t| t.as_str()).collect::<Vec<_>>(),
            "unchanged": unchanged,
            "drift": drift,
            "skipped_loops_managed": skipped_loops_managed,
            "intel": intel,
        });
        let human = if in_sync {
            format!("init in sync ({unchanged} files, workspace={ws_name})")
        } else {
            format!("init out of sync: {}", drift.join(", "))
        };
        return Ok(InitResult::Exit { data, human, exit });
    }

    if host.fs.metadata(root).is_err() {
        host.fs
            .create_dir_all(root)
            .map_err(|e| Error::from_io("init.dir", e))?;
    }

    let mut files = Vec::with_capacity(all_plans.len());
    let mut created_count = 0usize;
    let mut updated_count = 0usize;
    let mut unchanged_count = 0usize;
    for item in &all_plans {
        let status = match item.action {
            FileAction::Create => {
                write_workspace_file(home, host, root, &item.rel, &item.bytes)?;
                created_count += 1;
                FileStatus::Created
            }
            FileAction::Update => {
                write_workspace_file(home, host, root, &item.rel, &item.bytes)?;
                updated_count += 1;
                FileStatus::Updated
            }
            FileAction::Unchanged => {
                unchanged_count += 1;
                FileStatus::Unchanged
            }
        };
        files.push(FileRecord {
            path: item.rel.clone(),
            status,
        });
    }

    let (registered, registration_note) =
        register_workspace_best_effort(home, host, &ws_name, root)?;
    let intel = warm_intel_index(home, host, root, &stack, args.no_index);

    let mut data = json!({
        "root": root.display().to_string(),
        "workspace": ws_name,
        "registered": registered,
        "registration_note": registration_note,
        "check": false,
        "in_sync": true,
        "stack": stack,
        "targets": targets.iter().map(|t| t.as_str()).collect::<Vec<_>>(),
        "files": files,
        "skipped_loops_managed": skipped_loops_managed,
        "intel": intel,
    });
    let target_summary = if targets.is_empty() {
        "none".to_string()
    } else {
        targets
            .iter()
            .map(|t| t.as_str())
            .collect::<Vec<_>>()
            .join(",")
    };
    let intel_label = intel["status"].as_str().unwrap_or("unknown");
    let mut human = format!(
        "initialized workspace {ws_name} (created={created_count}, updated={updated_count}, unchanged={unchanged_count}, agents={target_summary}, intel={intel_label})"
    );
    if !asks.is_empty() {
        let root = host
            .fs
            .canonicalize(root)
            .map(xqua_os::simplify_windows_verbatim)
            .map_err(|e| Error::from_io("init.dir", e))?;
        // An entry cannot name another path.
        if root.to_str().is_some() {
            let entry = grants::entry_for(&root, &asks.iter().collect::<Vec<_>>());
            human.push_str(&format!(
                "\n\nSome tasks in the new xqua.toml run without a sandbox. {} To allow them on this machine, add the entry below to {}. {}\n\n{entry}",
                grants::NO_SANDBOX_WARNING,
                home.path("config.toml").display(),
                grants::LATER_VERSIONS_WARNING,
            ));
            data["grants_entry"] = json!(entry);
        }
    }
    Ok(InitResult::Exit {
        data,
        human,
        exit: 0,
    })
}

fn parse_agent_targets(raw_args: &[String]) -> Result<BTreeSet<AgentTarget>> {
    let mut out = BTreeSet::new();
    for arg in raw_args {
        if arg.trim().is_empty() {
            return Err(Error::usage(
                "init.bad_agent",
                "empty --agents value; expected all, mcp, antigravity, agents-md, cursor, claude, vscode, copilot, or windsurf",
            ));
        }
        for part in arg.split(',') {
            if part.trim().is_empty() {
                return Err(Error::usage(
                    "init.bad_agent",
                    format!("empty entry in --agents list {arg:?}"),
                ));
            }
            for target in AgentTarget::parse(part)? {
                out.insert(target);
            }
        }
    }
    Ok(out)
}

fn detect_stack(host: &Host<'_>, root: &Path) -> DetectedStack {
    let cargo_toml = root.join("Cargo.toml");
    let cargo_bytes = host.fs.read(&cargo_toml).ok();
    let rust_cargo = cargo_bytes.is_some();
    let rust_workspace = cargo_bytes
        .as_deref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .is_some_and(has_cargo_workspace_section);
    let rust_lock = host.fs.metadata(&root.join("Cargo.lock")).is_ok();
    let rust_toolchain = host.fs.metadata(&root.join("rust-toolchain.toml")).is_ok()
        || host.fs.metadata(&root.join("rust-toolchain")).is_ok();
    let github_workflows =
        matches!(host.fs.metadata(&root.join(".github/workflows")), Ok(m) if m.is_dir);
    let git_repo = host.fs.metadata(&root.join(".git")).is_ok();
    let js_package = host.fs.metadata(&root.join("package.json")).is_ok();
    let (js_lock, js_package_manager) = if host.fs.metadata(&root.join("package-lock.json")).is_ok()
    {
        (true, Some("npm".to_string()))
    } else if host.fs.metadata(&root.join("pnpm-lock.yaml")).is_ok() {
        (true, Some("pnpm".to_string()))
    } else if host.fs.metadata(&root.join("bun.lock")).is_ok() {
        (true, Some("bun".to_string()))
    } else if host.fs.metadata(&root.join("yarn.lock")).is_ok() {
        (true, Some("yarn".to_string()))
    } else if host.fs.metadata(&root.join("deno.lock")).is_ok() {
        (true, Some("deno".to_string()))
    } else {
        let pm = if js_package {
            detect_package_json_manager(host, &root.join("package.json"))
        } else {
            None
        };
        (false, pm)
    };
    let js_tsconfig = host.fs.metadata(&root.join("tsconfig.json")).is_ok();
    let tsgo_locked = host
        .fs
        .read(&root.join("xqua.lock"))
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .is_some_and(|text| text.contains("tool = \"tsgo\""));
    let py_project = host.fs.metadata(&root.join("pyproject.toml")).is_ok();
    let py_lock = host.fs.metadata(&root.join("uv.lock")).is_ok()
        || host.fs.metadata(&root.join("pylock.toml")).is_ok();
    let go_mod = host.fs.metadata(&root.join("go.mod")).is_ok();
    let go_work = host.fs.metadata(&root.join("go.work")).is_ok();
    let go_sum = host.fs.metadata(&root.join("go.sum")).is_ok()
        || host.fs.metadata(&root.join("go.work.sum")).is_ok();
    DetectedStack {
        rust_cargo,
        rust_workspace,
        rust_lock,
        rust_toolchain,
        github_workflows,
        git_repo,
        js_package,
        js_lock,
        js_package_manager,
        js_tsconfig,
        tsgo_locked,
        py_project,
        py_lock,
        go_mod,
        go_work,
        go_sum,
    }
}

fn detect_package_json_manager(host: &Host<'_>, path: &Path) -> Option<String> {
    let meta = host.fs.metadata(path).ok()?;
    if meta.len > MAX_PACKAGE_JSON_BYTES {
        return None;
    }
    let bytes = host.fs.read(path).ok()?;
    let doc: Value = serde_json::from_slice(&bytes).ok()?;
    let raw = doc.get("packageManager")?.as_str()?;
    let name = raw.split('@').next()?.trim().to_ascii_lowercase();
    match name.as_str() {
        "npm" | "pnpm" | "bun" | "yarn" | "deno" => Some(name),
        _ => None,
    }
}

fn has_cargo_workspace_section(text: &str) -> bool {
    text.lines().any(|line| {
        let trimmed = line.trim();
        trimmed == "[workspace]" || trimmed.starts_with("[workspace.")
    })
}

fn auto_detect_targets(host: &Host<'_>, root: &Path) -> BTreeSet<AgentTarget> {
    let mut targets = BTreeSet::new();
    targets.insert(AgentTarget::Mcp);
    targets.insert(AgentTarget::Antigravity);
    targets.insert(AgentTarget::AgentsMd);

    let has_dir = |rel: &str| matches!(host.fs.metadata(&root.join(rel)), Ok(m) if m.is_dir);
    let has_file = |rel: &str| host.fs.metadata(&root.join(rel)).is_ok();

    if has_dir(".cursor") || has_file(".cursorrules") {
        targets.insert(AgentTarget::Cursor);
    }
    if has_dir(".claude") || has_file("CLAUDE.md") {
        targets.insert(AgentTarget::Claude);
    }
    if has_dir(".vscode") {
        targets.insert(AgentTarget::Vscode);
        targets.insert(AgentTarget::Copilot);
    }
    if has_file(".github/copilot-instructions.md") {
        targets.insert(AgentTarget::Copilot);
    }
    if has_dir(".windsurf") || has_file(".windsurfrules") {
        targets.insert(AgentTarget::Windsurf);
    }
    targets
}

fn derive_workspace_name(root: &Path) -> String {
    let raw = root
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    sanitize_workspace_name(&raw)
}

fn sanitize_workspace_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_') {
            out.push(byte as char);
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches(|c| c == '.' || c == '-');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." || validate_name(trimmed).is_err() {
        "workspace".to_string()
    } else {
        trimmed.to_string()
    }
}

fn render_xqua_toml(name: &str, stack: &DetectedStack) -> String {
    let quoted_name = serde_json::to_string(name).expect("serialize workspace name");
    let mut out = String::new();
    out.push_str(&format!(
        "[workspace]\nschema = 1\nname = {quoted_name}\nmembers = []\n\n[sessions]\nlanding = \"gated\"\n\n[scope]\n"
    ));

    let mut protected: Vec<&str> = Vec::new();
    if stack.rust_cargo {
        protected.push("\"Cargo.lock\"");
    }
    if stack.js_lock {
        match stack.js_package_manager.as_deref() {
            Some("pnpm") => protected.push("\"pnpm-lock.yaml\""),
            Some("bun") => protected.push("\"bun.lock\""),
            Some("yarn") => protected.push("\"yarn.lock\""),
            Some("deno") => protected.push("\"deno.lock\""),
            Some("npm") | None => protected.push("\"package-lock.json\""),
            Some(_) => {}
        }
    }
    protected.push("\"xqua.toml\"");
    if stack.github_workflows {
        protected.push("\".github/workflows/**\"");
    }
    out.push_str(&format!(
        "protected = [{}]\nhigh_risk = []\n\n[gates]\n",
        protected.join(", ")
    ));

    if stack.rust_cargo {
        let (lint_argv, test_argv, check_eff_argv, lint_eff_argv, test_eff_argv) = if stack
            .rust_workspace
        {
            (
                "[\"xqua\", \"lint\", \"--workspace\", \"--all-targets\", \"--\", \"-D\", \"warnings\"]",
                "[\"xqua\", \"test\", \"--workspace\"]",
                "[\"xqua\", \"check\", \"--workspace\", \"--all-targets\", \"--affected\"]",
                "[\"xqua\", \"lint\", \"--workspace\", \"--all-targets\", \"--affected\"]",
                "[\"xqua\", \"test\", \"--workspace\", \"--affected\"]",
            )
        } else {
            (
                "[\"xqua\", \"lint\", \"--all-targets\", \"--\", \"-D\", \"warnings\"]",
                "[\"xqua\", \"test\"]",
                "[\"xqua\", \"check\", \"--all-targets\", \"--affected\"]",
                "[\"xqua\", \"lint\", \"--all-targets\", \"--affected\"]",
                "[\"xqua\", \"test\", \"--affected\"]",
            )
        };
        out.push_str("required = [\"fmt\", \"lint\", \"test\"]\n\n");
        out.push_str(
            "[[gates.checks]]\nname = \"fmt\"\nargv = [\"xqua\", \"fmt\", \"--all\", \"--check\"]\nsandbox = \"auto\"\nnetwork = false\n\n",
        );
        out.push_str(&format!(
            "[[gates.checks]]\nname = \"lint\"\nargv = {lint_argv}\nsandbox = \"auto\"\nnetwork = false\n\n"
        ));
        out.push_str(&format!(
            "[[gates.checks]]\nname = \"test\"\nargv = {test_argv}\nsandbox = \"auto\"\nnetwork = false\n\n"
        ));
        out.push_str(&format!(
            "[[tasks]]\nname = \"check-affected\"\ndescription = \"Typecheck targets affected by current workspace edits\"\nargv = {check_eff_argv}\ncache = false\nsandbox = \"off\"\nnetwork = false\n\n"
        ));
        out.push_str(&format!(
            "[[tasks]]\nname = \"lint-affected\"\ndescription = \"Lint targets affected by current workspace edits\"\nargv = {lint_eff_argv}\ncache = false\nsandbox = \"off\"\nnetwork = false\n\n"
        ));
        out.push_str(&format!(
            "[[tasks]]\nname = \"test-affected\"\ndescription = \"Run tests affected by current workspace edits\"\nargv = {test_eff_argv}\ncache = false\nsandbox = \"off\"\nnetwork = false\n"
        ));
    } else {
        out.push_str("required = []\n");
    }
    if let Some(pm) = stack.js_package_manager.as_deref() {
        out.push_str(&format!("\n[js]\npackage_manager = \"{pm}\"\n"));
    }
    out
}

fn plan_agent_writes(
    host: &Host<'_>,
    root: &Path,
    targets: &BTreeSet<AgentTarget>,
    stack: &DetectedStack,
    loops_managed: bool,
) -> Result<(Vec<PlannedWrite>, Vec<String>)> {
    let mut desired: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut skipped_loops = BTreeSet::new();

    if targets.contains(&AgentTarget::Mcp) || targets.contains(&AgentTarget::Claude) {
        insert_mcp_plan(
            host,
            root,
            ".mcp.json",
            "mcpServers",
            mcp_stdio_entry(),
            &mut desired,
        )?;
    }
    if targets.contains(&AgentTarget::Cursor) {
        insert_mcp_plan(
            host,
            root,
            ".cursor/mcp.json",
            "mcpServers",
            mcp_stdio_entry(),
            &mut desired,
        )?;
    }
    if targets.contains(&AgentTarget::Vscode) {
        insert_mcp_plan(
            host,
            root,
            ".vscode/mcp.json",
            "servers",
            vscode_mcp_entry(),
            &mut desired,
        )?;
    }

    let guidance_section = render_guidance_section(stack);
    debug_assert!(guidance_section.len() <= MAX_GENERATED_GUIDANCE_BYTES);
    debug_assert!(!guidance_section.contains('\u{2014}'));

    if targets.contains(&AgentTarget::Antigravity) {
        desired.insert(
            ".agents/rules/xqua.md".to_string(),
            render_antigravity_rule(&guidance_section).into_bytes(),
        );
        if loops_managed {
            skipped_loops.insert(".agents/skills/xqua/SKILL.md".to_string());
        } else {
            desired.insert(
                ".agents/skills/xqua/SKILL.md".to_string(),
                render_antigravity_skill(stack).into_bytes(),
            );
        }
    }

    if targets.contains(&AgentTarget::Cursor) {
        if loops_managed {
            skipped_loops.insert(".cursor/rules/xqua.mdc".to_string());
        } else {
            desired.insert(
                ".cursor/rules/xqua.mdc".to_string(),
                render_cursor_rule(&guidance_section).into_bytes(),
            );
        }
    }

    if targets.contains(&AgentTarget::Claude) {
        if loops_managed {
            skipped_loops.insert(".claude/rules/xqua.md".to_string());
            skipped_loops.insert("CLAUDE.md".to_string());
        } else {
            desired.insert(
                ".claude/rules/xqua.md".to_string(),
                render_claude_rule(&guidance_section).into_bytes(),
            );
            insert_fenced_plan(host, root, "CLAUDE.md", &guidance_section, &mut desired)?;
        }
    }

    if targets.contains(&AgentTarget::AgentsMd) {
        insert_fenced_plan(host, root, "AGENTS.md", &guidance_section, &mut desired)?;
    }

    if targets.contains(&AgentTarget::Copilot) {
        if loops_managed {
            skipped_loops.insert(".github/copilot-instructions.md".to_string());
        } else {
            insert_fenced_plan(
                host,
                root,
                ".github/copilot-instructions.md",
                &guidance_section,
                &mut desired,
            )?;
        }
    }

    if targets.contains(&AgentTarget::Windsurf) {
        insert_fenced_plan(
            host,
            root,
            ".windsurfrules",
            &guidance_section,
            &mut desired,
        )?;
    }

    let mut out = Vec::with_capacity(desired.len());
    for (rel, bytes) in desired {
        check_rel_path_safe(host, root, &rel)?;
        let abs = root.join(&rel);
        let action = match host.fs.read(&abs) {
            Ok(existing) if existing == bytes => FileAction::Unchanged,
            Ok(_) => FileAction::Update,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => FileAction::Create,
            Err(err) => return Err(Error::from_io("init.read", err)),
        };
        out.push(PlannedWrite { rel, bytes, action });
    }
    Ok((out, skipped_loops.into_iter().collect()))
}

fn insert_mcp_plan(
    host: &Host<'_>,
    root: &Path,
    rel: &str,
    container_key: &str,
    entry: Value,
    desired: &mut BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    check_rel_path_safe(host, root, rel)?;
    let abs = root.join(rel);
    let existing = match host.fs.read(&abs) {
        Ok(bytes) => Some(bytes),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(Error::from_io("init.read", err)),
    };
    let merged = merge_mcp_json(rel, existing.as_deref(), container_key, entry)?;
    desired.insert(rel.to_string(), merged);
    Ok(())
}

fn insert_fenced_plan(
    host: &Host<'_>,
    root: &Path,
    rel: &str,
    section: &str,
    desired: &mut BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    check_rel_path_safe(host, root, rel)?;
    let abs = root.join(rel);
    let existing = match host.fs.read(&abs) {
        Ok(bytes) => Some(bytes),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(Error::from_io("init.read", err)),
    };
    let merged = merge_fenced_markdown(rel, existing.as_deref(), section)?;
    desired.insert(rel.to_string(), merged);
    Ok(())
}

fn mcp_stdio_entry() -> Value {
    json!({
        "command": "xqua",
        "args": ["mcp"],
    })
}

fn vscode_mcp_entry() -> Value {
    json!({
        "type": "stdio",
        "command": "xqua",
        "args": ["mcp"],
    })
}

fn merge_mcp_json(
    rel: &str,
    existing: Option<&[u8]>,
    container_key: &str,
    entry: Value,
) -> Result<Vec<u8>> {
    let mut root_map = match existing {
        None => Map::new(),
        Some(raw) => {
            let text = std::str::from_utf8(raw).map_err(|_| {
                Error::operational("init.invalid_json", format!("{rel} is not valid UTF-8"))
            })?;
            let parsed: Value = serde_json::from_str(text).map_err(|e| {
                Error::operational("init.invalid_json", format!("{rel}: invalid JSON: {e}"))
            })?;
            match parsed {
                Value::Object(map) => map,
                _ => {
                    return Err(Error::operational(
                        "init.invalid_json",
                        format!("{rel} root JSON value must be an object"),
                    ));
                }
            }
        }
    };

    let servers_val = root_map
        .entry(container_key.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let servers_map = servers_val.as_object_mut().ok_or_else(|| {
        Error::operational(
            "init.invalid_json",
            format!("{rel} field {container_key:?} must be a JSON object"),
        )
    })?;
    servers_map.insert("xqua".to_string(), entry);

    let mut rendered = serde_json::to_string_pretty(&Value::Object(root_map))
        .map_err(|e| Error::operational("init.invalid_json", format!("{rel}: {e}")))?;
    rendered.push('\n');
    Ok(rendered.into_bytes())
}

fn merge_fenced_markdown(rel: &str, existing: Option<&[u8]>, section: &str) -> Result<Vec<u8>> {
    let body = section.trim();
    let fenced = format!("{START_MARKER}\n{body}\n{END_MARKER}");
    let Some(raw) = existing else {
        return Ok(format!("{fenced}\n").into_bytes());
    };
    let text = std::str::from_utf8(raw).map_err(|_| {
        Error::operational(
            "init.malformed_markers",
            format!("{rel} is not valid UTF-8"),
        )
    })?;
    let norm = text.replace("\r\n", "\n");
    let starts: Vec<usize> = norm.match_indices(START_MARKER).map(|(i, _)| i).collect();
    let ends: Vec<usize> = norm.match_indices(END_MARKER).map(|(i, _)| i).collect();

    if starts.len() != ends.len() || starts.len() > 1 {
        return Err(Error::operational(
            "init.malformed_markers",
            format!("{rel} has unbalanced or duplicate {START_MARKER}/{END_MARKER} markers"),
        ));
    }
    if starts.is_empty() {
        let trimmed = norm.trim_end_matches('\n');
        let out = if trimmed.is_empty() {
            format!("{fenced}\n")
        } else {
            format!("{trimmed}\n\n{fenced}\n")
        };
        return Ok(out.into_bytes());
    }
    let start_idx = starts[0];
    let end_idx = ends[0];
    if end_idx < start_idx + START_MARKER.len() {
        return Err(Error::operational(
            "init.malformed_markers",
            format!("{rel} has inverted {END_MARKER} before {START_MARKER}"),
        ));
    }
    let end_after = end_idx + END_MARKER.len();
    let prefix = &norm[..start_idx];
    let suffix = &norm[end_after..];
    let mut out = String::with_capacity(prefix.len() + fenced.len() + suffix.len() + 1);
    out.push_str(prefix);
    out.push_str(&fenced);
    out.push_str(suffix);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out.into_bytes())
}

fn render_guidance_section(stack: &DetectedStack) -> String {
    let mut lines = vec![
        "## xqua Agentic Workflow".to_string(),
        String::new(),
        "Use `xqua` (CLI or stdio `xqua mcp`) as the primary build, code-intelligence, test, task, session, and verification toolchain in this workspace:".to_string(),
        String::new(),
        "- **MCP facade**: Call `xqua_discover` first in `xqua mcp` (`xqua_intel`, `xqua_build`, `xqua_workspace`, `xqua_session`, `xqua_gate`) for token-bounded structured JSON instead of verbose shell logs.".to_string(),
    ];
    if stack.rust_cargo {
        lines.extend([
            "- **Code intelligence before reading**: Run `xqua intel context <symbol_or_file> --budget-bytes 4096 --json`, `xqua intel symbols <query> --json`, or `xqua intel impact --json`.".to_string(),
            "- **Affected inner loop**: Run `xqua check --affected --json`, `xqua lint --affected --json`, `xqua fix --machine-applicable --affected --json`, and `xqua test --affected` (use `--why-rerun` when inspecting cache misses).".to_string(),
            "- **No raw `cargo` gates**: Never shell out to `cargo check`/`build`/`test`/`clippy`, and do not set `RUSTC_WRAPPER` or `RUSTC` on `xqua` gates.".to_string(),
        ]);
    } else {
        lines.push("- **Verification & discovery**: Run `xqua doctor --json` and declared workspace tasks before modifying files.".to_string());
    }
    lines.extend([
        "- **Task DAGs, isolated sessions & determinism**: Run `xqua task ls` / `xqua task run <name> --json`, isolate parallel edits with `xqua session create|snapshot|restore|fork|stats|gate|land`, and run `xqua sim --suite all` where enabled.".to_string(),
    ]);
    lines.join("\n")
}

fn render_antigravity_rule(section: &str) -> String {
    format!(
        "---\ntrigger: always_on\ndescription: \"xqua toolchain workflow, MCP facade, code intel, affected checks, and session isolation\"\n---\n\n{}\n",
        section.trim()
    )
}

fn render_antigravity_skill(stack: &DetectedStack) -> String {
    let mut steps = vec![
        "Start via `xqua mcp` (`xqua_discover` -> `xqua_intel` / `xqua_build` / `xqua_workspace` / `xqua_session` / `xqua_gate`) or CLI `--json` commands.",
    ];
    if stack.rust_cargo {
        steps.push(
            "For Rust edits, prefer `--affected --json` on `check`, `lint`, `fix`, and `test`, and query `xqua intel context` before opening large files.",
        );
    }
    steps.extend([
        "Check `xqua task ls` for declared `xqua.toml` pipelines.",
        "Use `xqua session create|snapshot|restore|fork|stats|gate|land` for isolated agent work.",
        "Inspect `xqua doctor --json` if home, sandbox, daemon, or index health is unclear.",
    ]);
    let numbered = steps
        .into_iter()
        .enumerate()
        .map(|(i, s)| format!("{}. {s}", i + 1))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "---\nname: xqua\ndescription: \"Run xqua MCP tools, offline code intelligence, affected checks/tests, transactional fix, tasks, sessions, and simulation.\"\n---\n\n# xqua Workflow\n\n{numbered}\n"
    )
}

fn render_cursor_rule(section: &str) -> String {
    format!(
        "---\ndescription: \"xqua toolchain workflow, MCP facade, code intel, affected checks, and session isolation\"\nalwaysApply: true\n---\n\n{}\n",
        section.trim()
    )
}

fn render_claude_rule(section: &str) -> String {
    format!("{}\n", section.trim())
}

fn check_rel_path_safe(host: &Host<'_>, root: &Path, rel: &str) -> Result<()> {
    let mut cur = root.to_path_buf();
    let components: Vec<&str> = Path::new(rel)
        .components()
        .filter_map(|c| match c {
            Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .collect();
    if components.is_empty() {
        return Err(Error::operational(
            "init.invalid_path",
            format!("invalid relative path {rel:?}"),
        ));
    }
    if host.fs.is_symlink(root).unwrap_or(false) {
        return Err(Error::operational(
            "init.symlink_refused",
            format!("workspace root {} must not be a symlink", root.display()),
        ));
    }
    for (idx, part) in components.iter().enumerate() {
        cur.push(part);
        let is_last = idx + 1 == components.len();
        if host.fs.is_symlink(&cur).unwrap_or(false) {
            return Err(Error::operational(
                "init.symlink_refused",
                format!("{} must not be a symlink", cur.display()),
            ));
        }
        if let Ok(meta) = host.fs.metadata(&cur) {
            if is_last && meta.is_dir {
                return Err(Error::operational(
                    "init.invalid_path",
                    format!("{} is a directory", cur.display()),
                ));
            }
            if !is_last && !meta.is_dir {
                return Err(Error::operational(
                    "init.invalid_path",
                    format!("{} must be a directory", cur.display()),
                ));
            }
        }
    }
    Ok(())
}

fn write_workspace_file(
    home: &Home,
    host: &Host<'_>,
    root: &Path,
    rel: &str,
    bytes: &[u8],
) -> Result<()> {
    check_rel_path_safe(host, root, rel)?;
    let abs = root.join(rel);
    if let Some(parent) = abs.parent() {
        host.fs
            .create_dir_all(parent)
            .map_err(|e| Error::from_io("init.dir", e))?;
    }
    atomic_write(host.fs, &home.cas_tmp(), &abs, bytes, FileMode::Private)
        .map_err(|e| Error::from_io("init.write", e))
}

fn register_workspace_best_effort(
    home: &Home,
    host: &Host<'_>,
    ws_name: &str,
    root: &Path,
) -> Result<(bool, Option<String>)> {
    let ws = Workspaces::new(home, host);
    match ws.registry().register(ws_name, root) {
        Ok(()) => {
            let root_id = RootId::parse(format!("workspace-{ws_name}"))?;
            Cas::new(home, host).retain(&root_id, &[])?;
            Ok((true, None))
        }
        Err(err) if err.code == "workspace.name_conflict" => Ok((false, Some(err.message))),
        Err(err) => Err(err),
    }
}

fn warm_intel_index(
    home: &Home,
    host: &Host<'_>,
    root: &Path,
    stack: &DetectedStack,
    no_index: bool,
) -> Value {
    if no_index {
        return json!({"status": "skipped", "reason": "no_index"});
    }
    if !stack.rust_cargo
        && !stack.js_package
        && !stack.js_tsconfig
        && !stack.js_lock
        && !stack.py_project
        && !stack.py_lock
        && !stack.go_mod
        && !stack.go_work
        && !stack.go_sum
    {
        return json!({"status": "skipped", "reason": "not_indexed"});
    }
    match index_workspace(home, host, root, None, false) {
        Ok(rep) => {
            let status = if rep.cached { "cached" } else { "indexed" };
            json!({
                "status": status,
                "packages": rep.packages,
                "files": rep.files,
                "overlay_files": rep.overlay_files,
                "symbols": rep.symbols,
                "base_commit": rep.base_commit,
                "index_key": rep.index_key,
            })
        }
        Err(err) => json!({
            "status": "warning",
            "code": err.code,
            "detail": err.message,
        }),
    }
}

#[cfg(test)]
mod tests {
    use xqua_loops::frontmatter::{parse_frontmatter, parse_rule_doc};

    use super::*;

    #[test]
    fn test_templates_parse_and_have_no_em_dash_and_fit_budgets() {
        for rust in [false, true] {
            let stack = DetectedStack {
                rust_cargo: rust,
                rust_workspace: rust,
                rust_lock: rust,
                rust_toolchain: rust,
                github_workflows: rust,
                git_repo: rust,
                js_package: false,
                js_lock: false,
                js_package_manager: None,
                js_tsconfig: false,
                tsgo_locked: false,
                py_project: false,
                py_lock: false,
                go_mod: false,
                go_work: false,
                go_sum: false,
            };
            let section = render_guidance_section(&stack);
            assert!(
                section.len() <= MAX_GENERATED_GUIDANCE_BYTES,
                "guidance exceeded budget: {}",
                section.len()
            );
            assert!(!section.contains('\u{2014}'));

            let ag_rule = render_antigravity_rule(&section);
            assert!(ag_rule.len() <= MAX_GENERATED_GUIDANCE_BYTES);
            assert!(!ag_rule.contains('\u{2014}'));
            let parsed_rule = parse_rule_doc(".agents/rules/xqua.md", "xqua.md", &ag_rule)
                .expect("parse antigravity rule");
            assert_eq!(parsed_rule.globs, None);

            let ag_skill = render_antigravity_skill(&stack);
            assert!(ag_skill.len() <= MAX_GENERATED_GUIDANCE_BYTES);
            assert!(!ag_skill.contains('\u{2014}'));
            let parsed_skill =
                parse_frontmatter(".agents/skills/xqua/SKILL.md", &ag_skill).expect("skill fm");
            assert!(parsed_skill.has_frontmatter);
            assert_eq!(
                parsed_skill.meta.get("name").and_then(|v| v.as_str()),
                Some("xqua")
            );

            let cursor_rule = render_cursor_rule(&section);
            assert!(cursor_rule.len() <= MAX_GENERATED_GUIDANCE_BYTES);
            assert!(!cursor_rule.contains('\u{2014}'));

            let claude_rule = render_claude_rule(&section);
            assert!(claude_rule.len() <= MAX_GENERATED_GUIDANCE_BYTES);
            assert!(!claude_rule.contains('\u{2014}'));

            let toml = render_xqua_toml("demo-ws", &stack);
            assert!(!toml.contains('\u{2014}'));
            parse_toml(&toml).expect("rendered xqua.toml must validate");
        }
        for (pm, lock_file) in [
            ("npm", "package-lock.json"),
            ("pnpm", "pnpm-lock.yaml"),
            ("bun", "bun.lock"),
            ("yarn", "yarn.lock"),
            ("deno", "deno.lock"),
        ] {
            let stack = DetectedStack {
                js_package: true,
                js_lock: true,
                js_package_manager: Some(pm.to_string()),
                ..DetectedStack::default()
            };
            let toml = render_xqua_toml("js-ws", &stack);
            assert!(!toml.contains('\u{2014}'));
            assert!(toml.contains(&format!("\"{lock_file}\"")));
            assert!(toml.contains(&format!("[js]\npackage_manager = \"{pm}\"")));
            let parsed = parse_toml(&toml).expect("rendered js xqua.toml must validate");
            assert_eq!(parsed.js.package_manager.as_deref(), Some(pm));
        }
    }

    #[test]
    fn test_merge_mcp_json_preserves_other_keys_and_fails_on_invalid() {
        let existing = br#"{
  "mcpServers": {
    "other": { "command": "npx", "args": ["foo"] }
  },
  "extraFlag": true
}
"#;
        let merged = merge_mcp_json(".mcp.json", Some(existing), "mcpServers", mcp_stdio_entry())
            .expect("merge mcp");
        let parsed: Value = serde_json::from_slice(&merged).expect("json");
        assert_eq!(parsed["extraFlag"], true);
        assert_eq!(parsed["mcpServers"]["other"]["command"], "npx");
        assert_eq!(parsed["mcpServers"]["xqua"]["command"], "xqua");
        assert_eq!(parsed["mcpServers"]["xqua"]["args"], json!(["mcp"]));

        let err_bad = merge_mcp_json(
            ".mcp.json",
            Some(b"{broken"),
            "mcpServers",
            mcp_stdio_entry(),
        )
        .unwrap_err();
        assert_eq!(err_bad.code, "init.invalid_json");

        let err_root =
            merge_mcp_json(".mcp.json", Some(b"[]"), "mcpServers", mcp_stdio_entry()).unwrap_err();
        assert_eq!(err_root.code, "init.invalid_json");

        let err_map = merge_mcp_json(
            ".mcp.json",
            Some(br#"{"mcpServers": []}"#),
            "mcpServers",
            mcp_stdio_entry(),
        )
        .unwrap_err();
        assert_eq!(err_map.code, "init.invalid_json");
    }

    #[test]
    fn test_merge_fenced_markdown_appends_updates_and_rejects_broken_markers() {
        let fresh = merge_fenced_markdown("AGENTS.md", None, "hello").expect("fresh");
        assert_eq!(
            String::from_utf8(fresh).unwrap(),
            "<!-- xqua:start -->\nhello\n<!-- xqua:end -->\n"
        );

        let appended = merge_fenced_markdown("AGENTS.md", Some(b"# Project\n\nRule 1.\n"), "hello")
            .expect("append");
        assert_eq!(
            String::from_utf8(appended.clone()).unwrap(),
            "# Project\n\nRule 1.\n\n<!-- xqua:start -->\nhello\n<!-- xqua:end -->\n"
        );

        let updated = merge_fenced_markdown("AGENTS.md", Some(&appended), "v2").expect("update");
        assert_eq!(
            String::from_utf8(updated).unwrap(),
            "# Project\n\nRule 1.\n\n<!-- xqua:start -->\nv2\n<!-- xqua:end -->\n"
        );

        let unclosed = merge_fenced_markdown("AGENTS.md", Some(b"<!-- xqua:start -->\nhi\n"), "v2")
            .unwrap_err();
        assert_eq!(unclosed.code, "init.malformed_markers");

        let inverted = merge_fenced_markdown(
            "AGENTS.md",
            Some(b"<!-- xqua:end -->\n<!-- xqua:start -->\n"),
            "v2",
        )
        .unwrap_err();
        assert_eq!(inverted.code, "init.malformed_markers");
    }

    #[test]
    fn test_sanitize_workspace_name_and_parse_targets() {
        assert_eq!(sanitize_workspace_name("My App!"), "My-App");
        assert_eq!(sanitize_workspace_name(".."), "workspace");
        assert_eq!(sanitize_workspace_name("xqua_rs"), "xqua_rs");

        let parsed =
            parse_agent_targets(&["cursor,vscode".to_string(), "mcp".to_string()]).unwrap();
        assert!(parsed.contains(&AgentTarget::Cursor));
        assert!(parsed.contains(&AgentTarget::Vscode));
        assert!(parsed.contains(&AgentTarget::Mcp));

        let bad = parse_agent_targets(&["unknown-tool".to_string()]).unwrap_err();
        assert_eq!(bad.code, "init.bad_agent");
    }
}
