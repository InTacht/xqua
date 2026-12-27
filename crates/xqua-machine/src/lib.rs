#![forbid(unsafe_code)]
//! Runs GitHub Actions jobs of any number of organizations on one machine, each as an
//! operating system user of its organization and class, with a new home every time.
//!
//! State lives under `<home>/machine/`. Nothing here writes `config.toml`.

mod cache;
mod check;
mod config;
mod connect;
mod github;
#[cfg(unix)]
mod helper;
mod host;
mod identity;
#[cfg(unix)]
mod macos;
mod program;
#[cfg(unix)]
mod service;
mod slots;
mod supervisor;
mod tools;

pub use cache::{Caches, clone_tree, may_promote};
pub use check::{Finding, findings, hook_script, read_key, verdict};
pub use config::{GithubOrg, JoinRequest, MachineConfig, join, load, store, upsert_org};
pub use connect::{ConnectRequest, Connected, connect, leave};
pub use github::{
    Github, Group, Groups, Jit, JitRequest, Poll, Release, RemoteRunner, Removal, Secret, TakenJob,
    Token, app_jwt,
};
#[cfg(unix)]
pub use helper::{Helper, HelperClient, run_job};
pub use host::{HostFacts, HostStatus, JobHost, JobUser, Phase, check_system};
pub use identity::{JobIdentity, Source, Trust, UserIdentity};
#[cfg(unix)]
pub use macos::{EJECT, RUN_JOB, eject};
pub use program::{Program, current_program, refresh_program, unpack_program};
#[cfg(unix)]
pub use service::{
    AddedXcode, Caller, MachineInfo, Removed, Service, Status, attention, become_supervisor,
    caller, given_listener, host_name, listen, read_status, run_supervisor, unblock,
};
pub use slots::{LiveJob, Untaken, WaitingJob, next_job};
pub use supervisor::{JobReport, OrgReport, Refusal, Report, State, Supervisor, set_drain};
pub use tools::{Tools, Xcode, check_read_only, missing_labels};
