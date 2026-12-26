#![forbid(unsafe_code)]
//! Runs GitHub Actions jobs of any number of organizations on one machine, each
//! job as its own operating system user that is removed afterwards.
//!
//! State lives under `<home>/machine/`. Nothing here writes `config.toml`.

mod config;
mod github;
mod identity;
mod slots;

pub use config::{GithubOrg, MachineConfig, load, store, upsert_org};
pub use github::{
    Github, Group, Jit, JitRequest, Poll, RemoteRunner, Removal, Secret, Token, app_jwt,
};
pub use identity::{JobIdentity, Source, Trust};
pub use slots::{LiveJob, Untaken, WaitingJob, next_job};
