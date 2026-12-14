//! `xqua metadata`: native Cargo metadata v1 output with zero `cargo` execution.

use std::path::PathBuf;

use clap::Args;
use xqua_bridge::Purpose;
use xqua_cas::Cas;
use xqua_eco_rust::metadata::CargoMetadataV1;
use xqua_home::Home;
use xqua_os::{Error, Host, Result};

use crate::build;

/// `xqua metadata` arguments (Cargo metadata v1 compatible).
#[derive(Args, Debug)]
pub struct MetadataArgs {
    /// Format version (only `1` is supported).
    #[arg(long = "format-version", value_name = "VERSION")]
    pub format_version: Option<u32>,
    /// Output information only about workspace members and do not fetch/resolve dependencies.
    #[arg(long = "no-deps")]
    pub no_deps: bool,
    /// Path to Cargo.toml.
    #[arg(long = "manifest-path", value_name = "PATH")]
    pub manifest_path: Option<PathBuf>,
    /// Only include resolve dependencies matching the given target-triple (repeatable).
    #[arg(long = "filter-platform", value_name = "TRIPLE", action = clap::ArgAction::Append)]
    pub filter_platform: Vec<String>,
    /// Space- or comma-separated list of features to activate.
    #[arg(short = 'F', long = "features", value_name = "FEATURES")]
    pub features: Vec<String>,
    /// Activate all available features.
    #[arg(long = "all-features")]
    pub all_features: bool,
    /// Do not activate the `default` feature.
    #[arg(long = "no-default-features")]
    pub no_default_features: bool,
    /// Run without accessing the network (always offline; accepted for Cargo compatibility).
    #[arg(long)]
    pub offline: bool,
    /// Accepted for Cargo CLI compatibility (lockfile is always strictly validated).
    #[arg(long)]
    pub locked: bool,
    /// Accepted for Cargo CLI compatibility.
    #[arg(long)]
    pub frozen: bool,
    /// Session to inspect in; defaults to the session whose worktree contains cwd/manifest.
    #[arg(long = "in", value_name = "SESSION")]
    pub in_session: Option<String>,
    /// Wrap output in the standard xqua v1 JSON envelope instead of raw Cargo metadata JSON.
    #[arg(long)]
    pub json: bool,
}

/// Validate CLI flags before opening or resolving the xqua home.
pub fn validate_args(args: &MetadataArgs) -> Result<()> {
    match args.format_version {
        None => {
            if !args.json {
                eprintln!(
                    "warning: please specify `--format-version` flag explicitly to avoid compatibility problems"
                );
            }
            Ok(())
        }
        Some(1) => Ok(()),
        Some(other) => Err(Error::usage(
            "metadata.bad_format_version",
            format!("unsupported --format-version `{other}`; only `1` is supported"),
        )),
    }
}

/// Run `xqua metadata` natively (zero `cargo` subprocess).
pub fn run(home: &Home, host: &Host<'_>, args: &MetadataArgs) -> Result<CargoMetadataV1> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("run.cwd", e))?;
    let (context, canon_mp) = build::resolve_context_for_manifest(
        home,
        host,
        args.in_session.as_deref(),
        &cwd,
        args.manifest_path.as_deref(),
    )?;
    let (ctx, effective_mp) = build::build_context_for_manifest(
        home,
        host,
        &context,
        Purpose::Dev,
        &cwd,
        canon_mp.as_deref(),
    )?;
    let cas = Cas::new(home, host);
    let mode = if args.no_deps {
        xqua_engine::MetadataMode::NoDeps
    } else {
        xqua_engine::MetadataMode::Resolved {
            filter_platforms: args.filter_platform.clone(),
            features: args.features.clone(),
            all_features: args.all_features,
            no_default_features: args.no_default_features,
        }
    };
    let opts = xqua_engine::MetadataOptions {
        manifest_path: effective_mp.or(canon_mp),
        caller_cwd: cwd,
        mode,
    };
    xqua_engine::run_metadata(host, home, &cas, &ctx, &opts)
}
