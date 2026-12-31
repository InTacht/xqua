#![forbid(unsafe_code)]
//! Workspaces, the shareable `xqua.toml`, and checkout records.
//!
//! A workspace is a named registration plus a `xqua.toml` at its root. The
//! registry lives under `<home>/workspaces`, checkout records under
//! `<home>/checkouts`, and both are written under the rank-25 lock. The same
//! repository may belong to several workspaces and still resolve to one bare
//! store and one checkout record.

mod config;
mod gate;
mod model;
mod registry;
mod scope;
mod service;

pub use config::{
    RESERVED_TABLES, WorkspaceConfig, init_text, insert_member, parse as parse_toml,
    parse_document, render_task_template, validate_task_param_value,
};
pub use gate::GateKind;
pub use model::{
    AutoresearchDirection, AutoresearchSpec, BuildConfig, CapabilitiesPolicy,
    CapabilityEnforcement, CapabilityKind, CapabilityProfile, CheckoutKind, CheckoutRecord,
    DEFAULT_PROVE_ALLOWED_AXIOMS, GateSpec, GateTestCachePolicy, LawEnforcement, LawsPolicy,
    Member, MemberStatus, MetricDecimal, ProveFormalSpec, ProveFuzzEngine, ProveFuzzSpec,
    ProveModelKind, ProveModelSearch, ProveModelSpec, ProveSimKind, ProveSimSpec, ProveSpec,
    ProveTargetKind, QueueApprovals, REPO_MAY, RemoteWorkspaceConfig, RepoMay, RustFormalBackend,
    SigningPolicy, TaskParamSpec, TaskParamType, TaskSpec, TrustedKey, Workspace, WorkspaceStatus,
    WorkspaceTestSpec, merge_posture, merge_sandbox,
};
pub use registry::{CheckoutStore, Registration, Registry, validate_name};
pub use scope::{ScopeClassification, ScopePolicy, classify_paths, glob_match, validate_glob};
pub use service::Workspaces;
/// The crate's stable failure codes are constructed with [`xqua_os::Error`].
pub use xqua_os::{Error, Result};
