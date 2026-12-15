//! Instrumented-first deterministic campaign runner.
#![forbid(unsafe_code)]

pub mod campaign;
pub mod cli;
mod config;
pub mod integration;
pub mod qa;
pub mod report;
pub mod runner;
pub mod security;

pub use campaign::{CampaignConfig, SuiteKind};
pub use cli::{BuiltinSimRequest, SimOutcome, SimSuiteSummary, execute_builtin_in_dir};
pub use report::{CampaignReport, MultiSuiteReport, SeedRunReport};
pub use runner::{CampaignRunner, SimContext, SimError, SimHarness};
