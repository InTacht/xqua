#![forbid(unsafe_code)]
//! Runs GitHub Actions jobs of any number of organizations on one machine, each as an
//! operating system user of its organization and class, with a new home every time.
//!
//! State lives under `<home>/machine/`. Nothing here writes `config.toml`.

mod cache;
mod config;
mod github;
mod host;
mod identity;
mod program;
mod slots;
mod tools;

pub use cache::{Caches, clone_tree, may_promote};
pub use config::{GithubOrg, MachineConfig, load, store, upsert_org};
pub use github::{
    Github, Group, Jit, JitRequest, Poll, Release, RemoteRunner, Removal, Secret, TakenJob, Token,
    app_jwt,
};
pub use host::{HostFacts, HostStatus, JobHost, JobUser, Phase};
pub use identity::{JobIdentity, Source, Trust, UserIdentity};
pub use program::{Program, current_program, refresh_program, unpack_program};
pub use slots::{LiveJob, Untaken, WaitingJob, next_job};
pub use tools::{Tools, Xcode, check_read_only, missing_labels};
