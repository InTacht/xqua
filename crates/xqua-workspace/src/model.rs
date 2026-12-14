//! Workspace, member, gate, task, and checkout shapes.

use std::{collections::BTreeMap, path::PathBuf};

use serde::{Serialize, Serializer};
use xqua_os::{ReadPatchMode, SandboxMode};

use crate::scope::ScopePolicy;

/// A loaded workspace: its registration root plus the shareable declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Workspace {
    /// Workspace name, unique across the home.
    pub name: String,
    /// The directory holding `xqua.toml`.
    pub root: PathBuf,
    /// Declared repository members.
    pub members: Vec<Member>,
    /// Declared gate checks.
    pub gates: Vec<GateSpec>,
    /// Names that must have evidence and an approval before landing.
    pub required: Vec<String>,
    /// Path policy frozen into work sessions at creation.
    pub scope: ScopePolicy,
    /// Gate approval signing policy frozen into work sessions at creation.
    pub signing: SigningPolicy,
    /// Declared typed tasks.
    pub tasks: Vec<TaskSpec>,
    /// Build configuration declared under `[build]`.
    pub build: BuildConfig,
    /// Remote CAS configuration declared under `[remote]`.
    pub remote: RemoteWorkspaceConfig,
}

/// Workspace-wide `[build]` configuration declared in `xqua.toml`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct BuildConfig {
    /// Optional read-patch input verification mode override.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_read_patch_mode"
    )]
    pub read_patch: Option<ReadPatchMode>,
}

/// Workspace-wide `[remote]` configuration declared in `xqua.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RemoteWorkspaceConfig {
    /// Optional remote CAS URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Optional remote CAS access mode (`"off"`, `"read"`, or `"read-write"`).
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_remote_mode"
    )]
    pub mode: Option<xqua_home::RemoteMode>,
    /// Optional environment variable name holding the bearer token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_env: Option<String>,
}

/// One trusted Ed25519 public key declared under `[[gates.signing.trusted_keys]]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TrustedKey {
    /// Sixteen lowercase hex key id (`pubkey_id(public)`).
    pub id: String,
    /// Sixty-four lowercase hex Ed25519 public key bytes.
    pub public: String,
    /// Optional human-readable label.
    pub label: String,
}

/// Gate approval signing policy declared under `[gates.signing]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SigningPolicy {
    /// True when required gates must carry trusted Ed25519 approval signatures.
    pub required: bool,
    /// Trusted public keys frozen into new work sessions.
    pub trusted_keys: Vec<TrustedKey>,
}

impl Workspace {
    /// The check declared for `name`, if any.
    pub fn gate(&self, name: &str) -> Option<&GateSpec> {
        self.gates.iter().find(|gate| gate.name == name)
    }

    /// The task declared for `name`, if any.
    pub fn task(&self, name: &str) -> Option<&TaskSpec> {
        self.tasks.iter().find(|task| task.name == name)
    }

    /// The member whose repository id is `repo`.
    pub fn member(&self, repo: &str) -> Option<&Member> {
        self.members.iter().find(|member| member.repo == repo)
    }

    /// Every declared check name.
    pub fn gate_names(&self) -> Vec<String> {
        self.gates.iter().map(|gate| gate.name.clone()).collect()
    }
}

/// Supported parameter types for typed `[[tasks]]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskParamType {
    /// Arbitrary UTF-8 string without NUL bytes.
    String,
    /// Canonical `"true"` or `"false"`.
    Bool,
    /// Signed 64-bit integer.
    Int,
    /// Exact membership in `TaskParamSpec::values`.
    Enum,
}

/// One typed parameter declared under `[[tasks.params]]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TaskParamSpec {
    /// Parameter identifier (`[A-Za-z0-9_-]+`).
    pub name: String,
    /// Declared value type.
    #[serde(rename = "type")]
    pub kind: TaskParamType,
    /// Allowed values when `kind == TaskParamType::Enum`.
    pub values: Vec<String>,
    /// Canonical default value when optional.
    pub default: Option<String>,
    /// Whether callers must supply a value.
    pub required: bool,
}

/// One `[[tasks]]` entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TaskSpec {
    /// Unique task identifier.
    pub name: String,
    /// Optional human summary.
    pub description: Option<String>,
    /// Argument vector, executed without a shell.
    pub argv: Vec<String>,
    /// Prerequisite task names (deduplicated, acyclic).
    pub depends_on: Vec<String>,
    /// Repo-relative input globs.
    pub inputs: Vec<String>,
    /// Repo-relative concrete output paths or directory prefixes.
    pub outputs: Vec<String>,
    /// Optional relative working directory template.
    pub cwd: Option<String>,
    /// Declared static or templated environment variables.
    pub env: BTreeMap<String, String>,
    /// Caller environment variable names injected ephemerally at runtime.
    pub secrets: Vec<String>,
    /// Whether CAS caching is enabled.
    pub cache: bool,
    /// Whether the task has external side effects.
    pub side_effect: bool,
    /// Allow TCP bind and connect for this task. Default false.
    pub network: bool,
    /// Sandbox mode for this task. Default `auto`.
    #[serde(serialize_with = "serialize_sandbox_mode")]
    pub sandbox: SandboxMode,
    /// Optional read-patch input verification mode override for this task.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_read_patch_mode"
    )]
    pub read_patch: Option<ReadPatchMode>,
    /// Typed parameters accepted by this task.
    pub params: Vec<TaskParamSpec>,
}

/// One `[workspace].members` entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Member {
    /// Repository id (32 lowercase hex characters).
    pub repo: String,
    /// Branch pin or `commit:<hex>`.
    pub pin: String,
}

/// One `[[gates.checks]]` entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GateSpec {
    /// Gate name.
    pub name: String,
    /// Argument vector, run without a shell.
    pub argv: Vec<String>,
    /// `argv_digest(argv)` under `xqua/argv/v1`.
    pub argv_digest: String,
    /// Allow TCP bind and connect for this gate. Default false.
    pub network: bool,
    /// Sandbox mode for this gate. Default `auto`.
    #[serde(serialize_with = "serialize_sandbox_mode")]
    pub sandbox: SandboxMode,
    /// Optional read-patch input verification mode override for this gate.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_read_patch_mode"
    )]
    pub read_patch: Option<ReadPatchMode>,
}

fn serialize_sandbox_mode<S: Serializer>(
    mode: &SandboxMode,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(mode.as_str())
}

fn serialize_opt_read_patch_mode<S: Serializer>(
    mode: &Option<ReadPatchMode>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match mode {
        Some(mode) => serializer.serialize_str(mode.as_str()),
        None => serializer.serialize_none(),
    }
}

fn serialize_opt_remote_mode<S: Serializer>(
    mode: &Option<xqua_home::RemoteMode>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match mode {
        Some(mode) => serializer.serialize_str(mode.as_str()),
        None => serializer.serialize_none(),
    }
}

/// How a checkout record came to exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckoutKind {
    /// An existing clone added with `repo add`.
    Adopted,
    /// A worktree created for a session.
    SessionWorktree,
    /// A checkout xqua created itself.
    Created,
}

impl CheckoutKind {
    /// The stable lowercase spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            CheckoutKind::Adopted => "adopted",
            CheckoutKind::SessionWorktree => "session-worktree",
            CheckoutKind::Created => "created",
        }
    }

    /// Parse a stored spelling.
    pub fn parse(text: &str) -> crate::Result<Self> {
        match text {
            "adopted" => Ok(CheckoutKind::Adopted),
            "session-worktree" => Ok(CheckoutKind::SessionWorktree),
            "created" => Ok(CheckoutKind::Created),
            other => Err(crate::Error::invariant(
                "checkout.corrupt",
                format!("unknown checkout kind {other}"),
            )),
        }
    }
}

/// One record under `<home>/checkouts`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CheckoutRecord {
    /// Thirty-two lowercase hex characters.
    pub checkout_id: String,
    /// Target repository id.
    pub repo_id: String,
    /// Canonical worktree path.
    pub path: PathBuf,
    /// How the checkout exists.
    pub kind: CheckoutKind,
    /// Wall time in Unix milliseconds, as a decimal string.
    pub added_at: String,
}

/// One member's live status.
#[derive(Clone, Debug, Serialize)]
pub struct MemberStatus {
    /// Repository id.
    pub repo: String,
    /// Declared pin.
    pub pin: String,
    /// The resolved local branch tip, when the pin resolves.
    pub tip: Option<String>,
    /// Checkout records for this repository.
    pub checkouts: Vec<CheckoutRecord>,
    /// True when every adopted checkout is clean; `None` without a checkout.
    pub clean: Option<bool>,
}

/// One workspace's live status.
#[derive(Clone, Debug, Serialize)]
pub struct WorkspaceStatus {
    /// Workspace name.
    pub name: String,
    /// Registration root.
    pub root: String,
    /// Member statuses.
    pub members: Vec<MemberStatus>,
    /// Session ids bound to this workspace.
    pub sessions: Vec<String>,
}
