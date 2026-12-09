//! `xqua repo add|ls`: repository identity and bare stores.

use clap::{Args, Subcommand};
use serde_json::json;
use xqua_cas::hash::checkout_id;
use xqua_git::{Git, GitStore, RepoId, RepoMeta};
use xqua_home::Home;
use xqua_os::{Error, Host, Result};
use xqua_record::EventLog;
use xqua_workspace::{CheckoutKind, CheckoutRecord, Workspaces};

use crate::{events, output::Output};

/// `xqua repo` arguments.
#[derive(Args, Debug)]
pub struct RepoArgs {
    /// Subcommand.
    #[command(subcommand)]
    pub cmd: RepoCmd,
}

/// `xqua repo` subcommands.
#[derive(Subcommand, Debug)]
pub enum RepoCmd {
    /// Add a local path or remote URL and mirror it into a bare store.
    Add {
        /// Local path or remote URL.
        path: String,
        /// Fetch the path's `origin` remote instead of the path itself.
        #[arg(long)]
        fetch: bool,
        /// Treat the input as a remote URL and register no checkout.
        #[arg(long)]
        url: bool,
        /// Set `user.name` in the bare store config (create-only; requires `--user-email`).
        #[arg(long)]
        user_name: Option<String>,
        /// Set `user.email` in the bare store config (create-only; requires `--user-name`).
        #[arg(long)]
        user_email: Option<String>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// List registered repositories.
    Ls {
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
}

impl RepoArgs {
    /// The dotted command name for the envelope.
    pub fn command(&self) -> &'static str {
        match self.cmd {
            RepoCmd::Add { .. } => "repo.add",
            RepoCmd::Ls { .. } => "repo.ls",
        }
    }

    /// Whether the output is JSON.
    pub fn json(&self) -> bool {
        match self.cmd {
            RepoCmd::Add { json, .. } | RepoCmd::Ls { json } => json,
        }
    }
}

/// Run `xqua repo`.
pub fn run(home: &Home, host: &Host<'_>, args: &RepoArgs) -> Result<Output> {
    match &args.cmd {
        RepoCmd::Add {
            path,
            fetch,
            url,
            user_name,
            user_email,
            ..
        } => add(
            home,
            host,
            path,
            *fetch,
            *url,
            user_name.as_deref(),
            user_email.as_deref(),
        ),
        RepoCmd::Ls { .. } => list(home, host),
    }
}

fn add(
    home: &Home,
    host: &Host<'_>,
    path: &str,
    fetch_origin: bool,
    url: bool,
    user_name: Option<&str>,
    user_email: Option<&str>,
) -> Result<Output> {
    let identity = match (user_name, user_email) {
        (Some(name), Some(email)) => Some((name, email)),
        (None, None) => None,
        _ => {
            return Err(Error::usage(
                "repo.incomplete_identity",
                "--user-name and --user-email must be provided together",
            ));
        }
    };
    let events = EventLog::new(home, host);
    events::begin(&events, "repo.add")?;
    let git = Git::new(home, host);
    let result = (|| {
        let resolved = git.resolve_input(path)?;
        let resolved_id = RepoId::parse(resolved.repo_id.clone())?;
        let mut meta = git.load_meta(&resolved_id)?.unwrap_or_else(RepoMeta::draft);
        let report =
            git.add_source_report_with_identity(&mut meta, path, fetch_origin, identity)?;
        let mut checkout = None;
        if !url && let Some(local) = &resolved.local_path {
            let canonical = local.to_string_lossy().into_owned();
            let record = CheckoutRecord {
                checkout_id: checkout_id(&meta.repo_id, &canonical),
                repo_id: meta.repo_id.clone(),
                path: local.clone(),
                kind: CheckoutKind::Adopted,
                added_at: host.clock.wall_ms().to_string(),
            };
            Workspaces::new(home, host).checkouts().register(&record)?;
            checkout = Some(canonical);
        }
        Ok((meta, report.diverged, checkout))
    })();
    let (meta, diverged, checkout) = match result {
        Ok(value) => value,
        Err(error) => {
            events::fail_note(&events, "repo.add");
            return Err(error);
        }
    };
    events::complete(&events, "repo.add")?;
    for branch in &diverged {
        eprintln!("warning: repo.diverged: landing branch {branch} kept at its local tip");
    }
    let sources: Vec<serde_json::Value> = meta
        .sources
        .iter()
        .map(|source| {
            json!({
                "source_id": source.source_id,
                "value": source.value,
                "fetched_at": source.fetched_at,
            })
        })
        .collect();
    let data = json!({
        "repo_id": meta.repo_id,
        "kind": meta.kind.as_str(),
        "provisional": meta.provisional,
        "primary_source": meta.primary_source,
        "sources": sources,
        "checkout": checkout,
        "diverged": diverged,
    });
    let human = format!(
        "{} {} provisional={} sources={}",
        meta.repo_id,
        meta.kind.as_str(),
        meta.provisional,
        meta.sources.len()
    );
    Ok(Output::new(data, human))
}

fn list(home: &Home, host: &Host<'_>) -> Result<Output> {
    let git = Git::new(home, host);
    let checkouts = Workspaces::new(home, host).checkouts();
    let metas = git.list_metas()?;
    let mut rows = Vec::new();
    let mut human = Vec::new();
    for meta in &metas {
        let branches = git.list_branches(meta)?.len();
        let records = checkouts.for_repo(&RepoId::parse(meta.repo_id.clone())?)?;
        let paths: Vec<String> = records
            .iter()
            .map(|record| record.path.to_string_lossy().into_owned())
            .collect();
        rows.push(json!({
            "repo_id": meta.repo_id,
            "kind": meta.kind.as_str(),
            "provisional": meta.provisional,
            "primary_source": meta.primary_source,
            "branches": branches,
            "checkouts": paths,
        }));
        human.push(format!(
            "{} {} provisional={} branches={} checkouts={}",
            meta.repo_id,
            meta.kind.as_str(),
            meta.provisional,
            branches,
            paths.len()
        ));
    }
    Ok(Output::new(json!({"repos": rows}), human.join("\n")))
}
