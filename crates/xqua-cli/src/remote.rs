//! `xqua remote status|test|push|pull`, config resolution, and CAS adapters.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use clap::{Args, Subcommand};
use serde_json::{Value, json};
use xqua_build::{
    ProcessOutcome, RemoteActionStore, RemoteObjKind, RemoteObjRef, ResultRecord, store_result,
};
use xqua_cas::{
    BlobKey, Cas, TreeHash, canonical_json,
    hash::{DOMAIN_BLOB, DOMAIN_TREE, hash_bytes, hex_encode, is_hex64},
    validate_tree_entry_path, validate_tree_manifest,
};
use xqua_engine::{
    RemoteRunStats, RemoteSharedEnvelope, RemoteSharedKind, RemoteSharedStore, TEST_RESULT_SCHEMA,
    TestResultRecord, list_entries_for_push,
};
use xqua_git::Git;
use xqua_home::{Config, Home, RemoteMode};
use xqua_os::{Error, Host, Result, atomic_write_mode};
use xqua_remote::{
    ClientConfig, DEFAULT_EXEC_TIMEOUT_SECS, ExecReadPatchMode, ExecRequest, ExecSandboxMode,
    MAX_BATCH_KEYS, MAX_EXEC_ARGV, MAX_EXEC_ARGV_BYTES, MAX_EXEC_ENV_BYTES, MAX_EXEC_ENV_VARS,
    MAX_EXEC_OUTPUTS, MAX_EXEC_WORKSPACE_FILES, ObjectKind, ObjectRef, RedactedSecret, RemoteCas,
    RemoteUrl, SharedKind, SharedUnitEnvelope, open_http, parse_url, validate_exec_env_pair,
    validate_record_key, validate_record_payload, verify_shared_envelope,
};
use xqua_workspace::{RemoteWorkspaceConfig, Workspaces};

use crate::{output::Output, run::Context};

/// `xqua remote` arguments.
#[derive(Args, Debug)]
pub struct RemoteArgs {
    /// Subcommand.
    #[command(subcommand)]
    pub cmd: RemoteCmd,
}

/// `xqua remote` subcommands.
#[derive(Subcommand, Debug)]
pub enum RemoteCmd {
    /// Print resolved remote CAS configuration without network calls or secrets.
    Status {
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Probe the configured remote CAS endpoint via `health()`.
    Test {
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Push local CAS objects, action records, or shared units to remote CAS.
    Push {
        /// Push one action record and its transitive blobs/tree by 64-hex key.
        #[arg(long, value_name = "KEY")]
        key: Option<String>,
        /// Push one blob by 64-hex hash.
        #[arg(long, value_name = "BLOB")]
        blob: Option<String>,
        /// Push all portable shared build units under `<home>/build/shared`.
        #[arg(long)]
        shared: bool,
        /// Push all local exited-0 action records and portable shared units.
        #[arg(long)]
        all: bool,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Pull one action record, blob, or shared unit from remote CAS into local CAS.
    Pull {
        /// Pull one action record and its transitive blobs/tree by 64-hex key.
        #[arg(long, value_name = "KEY", conflicts_with_all = ["blob", "shared"])]
        key: Option<String>,
        /// Pull one blob by 64-hex hash.
        #[arg(long, value_name = "BLOB", conflicts_with_all = ["key", "shared"])]
        blob: Option<String>,
        /// Pull one shared unit: `--shared <compile|run> <pre> [<key>]`.
        #[arg(
            long,
            num_args = 2..=3,
            value_names = ["KIND", "PRE", "KEY"],
            conflicts_with_all = ["key", "blob"]
        )]
        shared: Option<Vec<String>>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Execute a command inside a sandboxed `xqua server --exec` workspace.
    Exec {
        /// Relative output file path(s) to fetch back after execution.
        #[arg(long = "out", value_name = "PATH")]
        out: Vec<String>,
        /// Remote execution timeout in seconds.
        #[arg(long, value_name = "SECS")]
        timeout: Option<u64>,
        /// Remote sandbox enforcement (`auto` or `require`, default `auto`).
        #[arg(long, default_value = "auto", value_name = "MODE")]
        sandbox: String,
        /// Remote ReadPatch verification mode (`auto`, `require`, or `off`, default `auto`).
        #[arg(long = "read-patch", default_value = "auto", value_name = "MODE")]
        read_patch: String,
        /// Environment variable(s) passed to the remote command (`KEY=VAL`).
        #[arg(long = "env", value_name = "KEY=VAL")]
        env: Vec<String>,
        /// Print the JSON envelope instead of streaming raw stdout/stderr.
        #[arg(long)]
        json: bool,
        /// Command and arguments to execute remotely after `--`.
        #[arg(
            last = true,
            required = true,
            allow_hyphen_values = true,
            value_name = "CMD"
        )]
        cmd: Vec<String>,
    },
}

/// Outcome of `xqua remote`.
pub enum RemoteResult {
    Output(Output),
    Exit {
        data: Value,
        human: String,
        exit: i32,
    },
}

impl RemoteArgs {
    /// The dotted command name for the JSON envelope.
    pub fn command(&self) -> &'static str {
        match self.cmd {
            RemoteCmd::Status { .. } => "remote.status",
            RemoteCmd::Test { .. } => "remote.test",
            RemoteCmd::Push { .. } => "remote.push",
            RemoteCmd::Pull { .. } => "remote.pull",
            RemoteCmd::Exec { .. } => "remote.exec",
        }
    }

    /// Whether the output is JSON.
    pub fn json(&self) -> bool {
        match &self.cmd {
            RemoteCmd::Status { json }
            | RemoteCmd::Test { json }
            | RemoteCmd::Push { json, .. }
            | RemoteCmd::Pull { json, .. }
            | RemoteCmd::Exec { json, .. } => *json,
        }
    }
}

/// CLI override flags accepted by build, run, and task commands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RemoteFlags {
    pub no_remote: bool,
    pub remote_require: bool,
}

/// Resolved effective remote CAS configuration.
#[derive(Clone, Debug)]
pub struct ResolvedRemote {
    pub parsed_url: Option<RemoteUrl>,
    pub mode: RemoteMode,
    pub require: bool,
    pub source: &'static str,
    pub missing_token_env: Option<String>,
    pub connect_timeout_secs: u64,
    pub read_timeout_secs: u64,
    pub request_timeout_secs: u64,
    pub retries: u32,
    pub max_blob_bytes: u64,
    pub max_concurrency: u32,
    pub client_config: ClientConfig,
}

impl ResolvedRemote {
    /// True when a remote URL is configured and mode is not `Off`.
    pub fn is_active(&self) -> bool {
        self.parsed_url.is_some() && self.mode != RemoteMode::Off
    }

    fn token_configured(&self) -> bool {
        match &self.parsed_url {
            Some(RemoteUrl::S3 { .. }) => {
                self.client_config.aws_access_key_id.is_some()
                    && self.client_config.aws_secret_access_key.is_some()
            }
            _ => self.client_config.token.is_some(),
        }
    }
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn parse_env_bool(name: &str) -> Option<bool> {
    let val = std::env::var(name).ok()?;
    match val.trim().to_ascii_lowercase().as_str() {
        "1" | "true" => Some(true),
        "0" | "false" => Some(false),
        _ => None,
    }
}

fn transport_label(url: &RemoteUrl) -> &'static str {
    match url {
        RemoteUrl::File { .. } => "file",
        RemoteUrl::Http { tls: true, .. } => "https",
        RemoteUrl::Http { tls: false, .. } => "http",
        RemoteUrl::S3 { .. } => "s3",
        RemoteUrl::Ssh { .. } => "ssh",
    }
}

/// Resolve workspace `[remote]` from the active session workspace or nearest `xqua.toml`.
pub(crate) fn resolve_workspace_remote(
    home: &Home,
    host: &Host<'_>,
    context: Option<&Context>,
    cwd: &Path,
) -> Result<Option<RemoteWorkspaceConfig>> {
    let workspaces = Workspaces::new(home, host);
    if let Some(ctx) = context {
        if let Some(rec) = &ctx.session
            && !rec.workspace.is_empty()
        {
            return Ok(Some(workspaces.load(&rec.workspace)?.remote));
        }
    } else if let Ok(ctx) = crate::run::resolve_context(home, host, None, cwd)
        && let Some(rec) = &ctx.session
        && !rec.workspace.is_empty()
    {
        return Ok(Some(workspaces.load(&rec.workspace)?.remote));
    }
    Ok(workspaces.find_nearest(cwd)?.map(|ws| ws.remote))
}

/// Resolve effective remote configuration following precedence:
/// `--no-remote`/`--remote-require` -> env -> workspace `xqua.toml` -> home `config.toml`.
pub fn resolve_remote(
    home: &Home,
    host: &Host<'_>,
    context: Option<&Context>,
    cwd: &Path,
    config: &Config,
    flags: RemoteFlags,
) -> Result<ResolvedRemote> {
    if flags.no_remote && flags.remote_require {
        return Err(Error::usage(
            "remote.conflicting_flags",
            "--no-remote cannot be combined with --remote-require",
        ));
    }

    let env_mode = match std::env::var("XQUA_REMOTE_MODE") {
        Ok(val) if !val.trim().is_empty() => {
            let parsed = RemoteMode::parse(val.trim()).ok_or_else(|| {
                Error::usage(
                    "remote.bad_mode",
                    format!(
                        "invalid XQUA_REMOTE_MODE {:?}; expected off, read, or read-write",
                        val.trim()
                    ),
                )
            })?;
            Some(parsed)
        }
        _ => None,
    };

    let env_url = match std::env::var("XQUA_REMOTE_URL") {
        Ok(val) => {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                Some(None)
            } else {
                Some(Some(trimmed.to_string()))
            }
        }
        Err(_) => None,
    };

    let env_require = parse_env_bool("XQUA_REMOTE_REQUIRE");
    let allow_insecure_http = parse_env_bool("XQUA_REMOTE_ALLOW_INSECURE_HTTP")
        .unwrap_or(config.remote_allow_insecure_http);
    let s3_path_style = parse_env_bool("XQUA_S3_PATH_STYLE").unwrap_or(config.remote_s3_path_style);

    let ws_remote = resolve_workspace_remote(home, host, context, cwd)?;

    let (raw_url, source, url_from_env_or_ws) = if let Some(opt) = env_url {
        let is_some = opt.is_some();
        (opt, if is_some { "env" } else { "none" }, is_some)
    } else if let Some(url) = ws_remote.as_ref().and_then(|w| w.url.as_ref()) {
        (Some(url.clone()), "workspace", true)
    } else if let Some(url) = config.remote_url.as_ref() {
        (Some(url.clone()), "config", false)
    } else {
        (None, "none", false)
    };

    let mode = if flags.no_remote || raw_url.is_none() {
        RemoteMode::Off
    } else if let Some(m) = env_mode {
        m
    } else if let Some(m) = ws_remote.as_ref().and_then(|w| w.mode) {
        m
    } else if config.remote_mode != RemoteMode::Off {
        config.remote_mode
    } else if url_from_env_or_ws {
        RemoteMode::ReadOnly
    } else {
        RemoteMode::Off
    };

    let require = !flags.no_remote && (flags.remote_require || env_require.unwrap_or(false));

    let parsed_url = match raw_url.as_deref() {
        Some(url) if !flags.no_remote => Some(parse_url(url, allow_insecure_http)?),
        _ => None,
    };

    if require && (parsed_url.is_none() || mode == RemoteMode::Off) {
        return Err(Error::operational(
            "remote.not_configured",
            "remote CAS is required (--remote-require) but remote URL or mode is not configured",
        ));
    }

    let token_env = ws_remote
        .as_ref()
        .and_then(|w| w.token_env.clone())
        .or_else(|| config.remote_token_env.clone());

    let (token, missing_token_env) = if let Some(raw) = env_nonempty("XQUA_REMOTE_TOKEN") {
        (RedactedSecret::new(raw), None)
    } else if let Some(ref var) = token_env {
        match env_nonempty(var).and_then(RedactedSecret::new) {
            Some(tok) => (Some(tok), None),
            None => (None, Some(var.clone())),
        }
    } else {
        (None, None)
    };

    let max_concurrency = config.remote_max_concurrency.clamp(1, 32);
    let client_config = ClientConfig {
        allow_insecure_http,
        connect_timeout: Duration::from_secs(config.remote_connect_timeout_secs),
        read_timeout: Duration::from_secs(config.remote_read_timeout_secs),
        request_timeout: Duration::from_secs(config.remote_request_timeout_secs),
        retries: config.remote_retries,
        max_blob_bytes: config.remote_max_blob_bytes,
        max_concurrency: max_concurrency as usize,
        s3_path_style,
        token,
        s3_endpoint: env_nonempty("XQUA_S3_ENDPOINT"),
        aws_region: env_nonempty("AWS_REGION").or_else(|| env_nonempty("AWS_DEFAULT_REGION")),
        aws_access_key_id: env_nonempty("AWS_ACCESS_KEY_ID"),
        aws_secret_access_key: env_nonempty("AWS_SECRET_ACCESS_KEY").and_then(RedactedSecret::new),
        aws_session_token: env_nonempty("AWS_SESSION_TOKEN").and_then(RedactedSecret::new),
        ssh_bin: env_nonempty("XQUA_SSH_BIN").map(PathBuf::from),
    };

    Ok(ResolvedRemote {
        parsed_url,
        mode,
        require,
        source,
        missing_token_env,
        connect_timeout_secs: config.remote_connect_timeout_secs,
        read_timeout_secs: config.remote_read_timeout_secs,
        request_timeout_secs: config.remote_request_timeout_secs,
        retries: config.remote_retries,
        max_blob_bytes: config.remote_max_blob_bytes,
        max_concurrency,
        client_config,
    })
}

/// Bridge adapter between `xqua_remote::RemoteCas` and `xqua-build` / `xqua-engine`.
pub struct CliRemoteAdapter {
    client: Arc<dyn RemoteCas>,
    mode: RemoteMode,
    require: bool,
    missing_token_env: Option<String>,
    hits: AtomicUsize,
    pushes: AtomicUsize,
    errors: AtomicUsize,
    bytes_down: AtomicU64,
    bytes_up: AtomicU64,
    warnings: Mutex<Vec<(String, String)>>,
}

impl CliRemoteAdapter {
    fn open(resolved: &ResolvedRemote) -> Result<Option<Arc<Self>>> {
        if !resolved.is_active() {
            return Ok(None);
        }
        let Some(ref url) = resolved.parsed_url else {
            return Ok(None);
        };
        let client = xqua_remote::open(url, resolved.client_config.clone())?;
        Ok(Some(Arc::new(Self {
            client,
            mode: resolved.mode,
            require: resolved.require,
            missing_token_env: resolved.missing_token_env.clone(),
            hits: AtomicUsize::new(0),
            pushes: AtomicUsize::new(0),
            errors: AtomicUsize::new(0),
            bytes_down: AtomicU64::new(0),
            bytes_up: AtomicU64::new(0),
            warnings: Mutex::new(Vec::new()),
        })))
    }

    fn check_token_env(&self) -> Result<()> {
        if let Some(ref var) = self.missing_token_env {
            return Err(Error::operational(
                "remote.auth_missing",
                format!("remote token environment variable {var} is unset or empty"),
            ));
        }
        Ok(())
    }

    /// Take recorded `(code, message)` warnings emitted during a run.
    pub fn take_warnings(&self) -> Vec<(String, String)> {
        self.warnings
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    }

    /// Snapshot remote action stats (`url`, `hits`, `pushes`, `errors`, `bytes_down`, `bytes_up`).
    pub fn stats_snapshot(&self) -> RemoteRunStats {
        RemoteRunStats {
            url: self.client.sanitized_url(),
            hits: self.hits.load(Ordering::Relaxed),
            pushes: self.pushes.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            bytes_down: self.bytes_down.load(Ordering::Relaxed),
            bytes_up: self.bytes_up.load(Ordering::Relaxed),
        }
    }
}

/// Lazily open a [`CliRemoteAdapter`] if remote CAS is active.
pub fn open_remote_adapter(resolved: &ResolvedRemote) -> Result<Option<Arc<CliRemoteAdapter>>> {
    CliRemoteAdapter::open(resolved)
}

fn to_remote_kind(kind: RemoteObjKind) -> ObjectKind {
    match kind {
        RemoteObjKind::Blob => ObjectKind::Blob,
        RemoteObjKind::Tree => ObjectKind::Tree,
        RemoteObjKind::Record => ObjectKind::Record,
    }
}

fn from_remote_kind(kind: ObjectKind) -> RemoteObjKind {
    match kind {
        ObjectKind::Blob => RemoteObjKind::Blob,
        ObjectKind::Tree => RemoteObjKind::Tree,
        ObjectKind::Record => RemoteObjKind::Record,
    }
}

fn to_shared_kind(kind: RemoteSharedKind) -> SharedKind {
    match kind {
        RemoteSharedKind::Compile => SharedKind::Compile,
        RemoteSharedKind::Run => SharedKind::Run,
    }
}

fn from_shared_kind(kind: SharedKind) -> RemoteSharedKind {
    match kind {
        SharedKind::Compile => RemoteSharedKind::Compile,
        SharedKind::Run => RemoteSharedKind::Run,
    }
}

impl RemoteActionStore for CliRemoteAdapter {
    fn sanitized_url(&self) -> String {
        self.client.sanitized_url()
    }

    fn can_read(&self) -> bool {
        self.mode.can_read()
    }

    fn can_write(&self) -> bool {
        self.mode.can_write()
    }

    fn is_required(&self) -> bool {
        self.require
    }

    fn find_missing(&self, refs: &[RemoteObjRef]) -> Result<Vec<RemoteObjRef>> {
        self.check_token_env()?;
        let mapped: Vec<ObjectRef> = refs
            .iter()
            .map(|r| ObjectRef {
                kind: to_remote_kind(r.kind),
                key: r.key.clone(),
            })
            .collect();
        let missing = self.client.find_missing(&mapped)?;
        Ok(missing
            .into_iter()
            .map(|r| RemoteObjRef {
                kind: from_remote_kind(r.kind),
                key: r.key,
            })
            .collect())
    }

    fn get_blob(&self, key: &BlobKey) -> Result<Option<Vec<u8>>> {
        self.check_token_env()?;
        self.client.get_blob(key)
    }

    fn put_blob(&self, key: &BlobKey, bytes: &[u8]) -> Result<()> {
        self.check_token_env()?;
        self.client.put_blob(key, bytes)
    }

    fn get_tree(&self, key: &TreeHash) -> Result<Option<Vec<u8>>> {
        self.check_token_env()?;
        self.client.get_tree(key)
    }

    fn put_tree(&self, key: &TreeHash, bytes: &[u8]) -> Result<()> {
        self.check_token_env()?;
        self.client.put_tree(key, bytes)
    }

    fn get_record(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.check_token_env()?;
        self.client.get_record(key)
    }

    fn put_record(&self, key: &str, payload: &[u8]) -> Result<()> {
        self.check_token_env()?;
        self.client.put_record(key, payload)
    }

    fn record_hit(&self, bytes_down: u64) {
        self.hits.fetch_add(1, Ordering::Relaxed);
        self.bytes_down.fetch_add(bytes_down, Ordering::Relaxed);
    }

    fn record_push(&self, bytes_up: u64) {
        self.pushes.fetch_add(1, Ordering::Relaxed);
        self.bytes_up.fetch_add(bytes_up, Ordering::Relaxed);
    }

    fn record_warning(&self, code: &str, message: &str) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        eprintln!("warning[{code}]: {message}");
        if let Ok(mut guard) = self.warnings.lock() {
            guard.push((code.to_string(), message.to_string()));
        }
    }
}

impl RemoteSharedStore for CliRemoteAdapter {
    fn sanitized_url(&self) -> String {
        self.client.sanitized_url()
    }

    fn can_read(&self) -> bool {
        self.mode.can_read()
    }

    fn can_write(&self) -> bool {
        self.mode.can_write()
    }

    fn is_required(&self) -> bool {
        self.require
    }

    fn find_missing_blobs(&self, keys: &[BlobKey]) -> Result<Vec<BlobKey>> {
        self.check_token_env()?;
        let refs: Vec<ObjectRef> = keys
            .iter()
            .map(|k| ObjectRef {
                kind: ObjectKind::Blob,
                key: k.as_str().to_string(),
            })
            .collect();
        let missing = self.client.find_missing(&refs)?;
        missing
            .into_iter()
            .filter(|r| r.kind == ObjectKind::Blob)
            .map(|r| BlobKey::parse(r.key))
            .collect()
    }

    fn find_missing_trees(&self, keys: &[TreeHash]) -> Result<Vec<TreeHash>> {
        self.check_token_env()?;
        let refs: Vec<ObjectRef> = keys
            .iter()
            .map(|k| ObjectRef {
                kind: ObjectKind::Tree,
                key: k.as_str().to_string(),
            })
            .collect();
        let missing = self.client.find_missing(&refs)?;
        missing
            .into_iter()
            .filter(|r| r.kind == ObjectKind::Tree)
            .map(|r| TreeHash::parse(r.key))
            .collect()
    }

    fn get_blob(&self, key: &BlobKey) -> Result<Option<Vec<u8>>> {
        self.check_token_env()?;
        self.client.get_blob(key)
    }

    fn put_blob(&self, key: &BlobKey, bytes: &[u8]) -> Result<()> {
        self.check_token_env()?;
        self.client.put_blob(key, bytes)
    }

    fn get_tree(&self, key: &TreeHash) -> Result<Option<Vec<u8>>> {
        self.check_token_env()?;
        self.client.get_tree(key)
    }

    fn put_tree(&self, key: &TreeHash, bytes: &[u8]) -> Result<()> {
        self.check_token_env()?;
        self.client.put_tree(key, bytes)
    }

    fn list_shared(&self, kind: RemoteSharedKind, pre: &str) -> Result<Vec<String>> {
        self.check_token_env()?;
        self.client.list_shared(to_shared_kind(kind), pre)
    }

    fn get_shared(
        &self,
        kind: RemoteSharedKind,
        pre: &str,
        key: &str,
    ) -> Result<Option<RemoteSharedEnvelope>> {
        self.check_token_env()?;
        let Some(env) = self.client.get_shared(to_shared_kind(kind), pre, key)? else {
            return Ok(None);
        };
        Ok(Some(RemoteSharedEnvelope {
            v: env.v,
            kind: from_shared_kind(env.kind),
            pre: env.pre,
            key: env.key,
            entry: env.entry,
            out_dir_tree: env.out_dir_tree,
            blobs: env.blobs,
            digest: env.digest,
        }))
    }

    fn put_shared(&self, envelope: &RemoteSharedEnvelope) -> Result<()> {
        self.check_token_env()?;
        let wire = SharedUnitEnvelope {
            v: envelope.v,
            kind: to_shared_kind(envelope.kind),
            pre: envelope.pre.clone(),
            key: envelope.key.clone(),
            entry: envelope.entry.clone(),
            out_dir_tree: envelope.out_dir_tree.clone(),
            blobs: envelope.blobs.clone(),
            digest: envelope.digest.clone(),
        };
        self.client.put_shared(&wire)
    }
}

/// Run `xqua doctor`'s read-only remote CAS health check (bounded `<= 5s`, `retries = 1`).
pub(crate) fn doctor_check(
    home: &Home,
    host: &Host<'_>,
    config: &Config,
    cwd: Option<&Path>,
) -> (bool, String) {
    let cwd_buf = cwd
        .map(Path::to_path_buf)
        .unwrap_or_else(|| home.root().to_path_buf());
    let mut resolved =
        match resolve_remote(home, host, None, &cwd_buf, config, RemoteFlags::default()) {
            Ok(resolved) => resolved,
            Err(err) => return (false, format!("{}: {}", err.code, err.message)),
        };
    if !resolved.is_active() {
        if let Some(url) = resolved.parsed_url.as_ref() {
            return (true, format!("off ({})", url.sanitized()));
        }
        return (true, "unconfigured (mode=off)".to_string());
    }
    if let Some(ref var) = resolved.missing_token_env {
        return (
            false,
            format!("remote.auth_missing: environment variable {var} is unset or empty"),
        );
    }
    resolved.client_config.connect_timeout = resolved
        .client_config
        .connect_timeout
        .min(Duration::from_secs(5));
    resolved.client_config.read_timeout = resolved
        .client_config
        .read_timeout
        .min(Duration::from_secs(5));
    resolved.client_config.request_timeout = resolved
        .client_config
        .request_timeout
        .min(Duration::from_secs(5));
    resolved.client_config.retries = 1;

    let Some(ref url) = resolved.parsed_url else {
        return (true, "unconfigured (mode=off)".to_string());
    };
    let client = match xqua_remote::open(url, resolved.client_config.clone()) {
        Ok(client) => client,
        Err(err) => return (false, format!("{}: {}", err.code, err.message)),
    };
    match client.health() {
        Ok(caps) => (
            true,
            format!(
                "{} mode={} protocol={} writable={}",
                client.sanitized_url(),
                resolved.mode.as_str(),
                caps.protocol,
                caps.writable
                    .map(|w| w.to_string())
                    .unwrap_or_else(|| "unknown".to_string())
            ),
        ),
        Err(err) => (
            false,
            format!("{} ({}: {})", client.sanitized_url(), err.code, err.message),
        ),
    }
}

/// Run `xqua remote`.
pub fn run(home: &Home, host: &Host<'_>, args: &RemoteArgs) -> Result<RemoteResult> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("run.cwd", e))?;
    let config = home.config(host)?;
    let resolved = resolve_remote(home, host, None, &cwd, &config, RemoteFlags::default())?;

    match &args.cmd {
        RemoteCmd::Status { .. } => run_status(&resolved).map(RemoteResult::Output),
        RemoteCmd::Test { .. } => run_test(host, &resolved).map(RemoteResult::Output),
        RemoteCmd::Push {
            key,
            blob,
            shared,
            all,
            ..
        } => run_push(
            home,
            host,
            &resolved,
            key.as_deref(),
            blob.as_deref(),
            *shared,
            *all,
        )
        .map(RemoteResult::Output),
        RemoteCmd::Pull {
            key, blob, shared, ..
        } => run_pull(
            home,
            host,
            &resolved,
            key.as_deref(),
            blob.as_deref(),
            shared.as_deref(),
        )
        .map(RemoteResult::Output),
        RemoteCmd::Exec {
            out,
            timeout,
            sandbox,
            read_patch,
            env,
            json,
            cmd,
        } => run_exec(
            home, host, &cwd, &resolved, out, *timeout, sandbox, read_patch, env, *json, cmd,
        ),
    }
}

fn run_status(resolved: &ResolvedRemote) -> Result<Output> {
    let url = resolved.parsed_url.as_ref().map(|u| u.sanitized());
    let transport = resolved.parsed_url.as_ref().map(transport_label);
    let data = json!({
        "configured": resolved.is_active(),
        "url": url,
        "transport": transport,
        "mode": resolved.mode.as_str(),
        "require": resolved.require,
        "source": resolved.source,
        "token_configured": resolved.token_configured(),
        "allow_insecure_http": resolved.client_config.allow_insecure_http,
        "connect_timeout_secs": resolved.connect_timeout_secs,
        "read_timeout_secs": resolved.read_timeout_secs,
        "request_timeout_secs": resolved.request_timeout_secs,
        "retries": resolved.retries,
        "max_blob_bytes": resolved.max_blob_bytes,
        "max_concurrency": resolved.max_concurrency,
    });
    let human = match url {
        Some(url) => format!(
            "configured={} url={} transport={} mode={} require={} source={}",
            resolved.is_active(),
            url,
            transport.unwrap_or("unknown"),
            resolved.mode.as_str(),
            resolved.require,
            resolved.source
        ),
        None => format!(
            "configured=false mode={} require={} source={}",
            resolved.mode.as_str(),
            resolved.require,
            resolved.source
        ),
    };
    Ok(Output::new(data, human))
}

fn require_client(resolved: &ResolvedRemote) -> Result<Arc<dyn RemoteCas>> {
    if !resolved.is_active() {
        return Err(Error::operational(
            "remote.not_configured",
            "no active remote CAS configured (set url and mode != off)",
        ));
    }
    if let Some(ref var) = resolved.missing_token_env {
        return Err(Error::operational(
            "remote.auth_missing",
            format!("remote token environment variable {var} is unset or empty"),
        ));
    }
    let Some(ref url) = resolved.parsed_url else {
        return Err(Error::operational(
            "remote.not_configured",
            "no remote CAS URL configured",
        ));
    };
    xqua_remote::open(url, resolved.client_config.clone())
}

fn run_test(host: &Host<'_>, resolved: &ResolvedRemote) -> Result<Output> {
    let client = require_client(resolved)?;
    let start_ns = host.clock.mono_ns();
    let caps = client.health()?;
    let latency_ms = host.clock.mono_ns().saturating_sub(start_ns) / 1_000_000;
    let data = json!({
        "url": client.sanitized_url(),
        "transport": caps.transport,
        "mode": resolved.mode.as_str(),
        "protocol": caps.protocol,
        "capabilities": caps.capabilities,
        "server_version": caps.server_version,
        "writable": caps.writable,
        "latency_ms": latency_ms,
    });
    let human = format!(
        "ok url={} transport={} mode={} protocol={} latency_ms={latency_ms}",
        client.sanitized_url(),
        caps.transport,
        resolved.mode.as_str(),
        caps.protocol
    );
    Ok(Output::new(data, human))
}

#[derive(Default)]
struct PushStats {
    blobs_pushed: usize,
    trees_pushed: usize,
    records_pushed: usize,
    shared_pushed: usize,
    skipped_existing: usize,
    bytes_up: u64,
}

fn run_push(
    home: &Home,
    host: &Host<'_>,
    resolved: &ResolvedRemote,
    key: Option<&str>,
    blob: Option<&str>,
    shared: bool,
    all: bool,
) -> Result<Output> {
    if !resolved.is_active() {
        return Err(Error::operational(
            "remote.not_configured",
            "no active remote CAS configured",
        ));
    }
    if !resolved.mode.can_write() {
        return Err(Error::operational(
            "remote.read_only",
            "remote CAS is in read-only mode; set mode = \"read-write\" to push",
        ));
    }
    if key.is_none() && blob.is_none() && !shared && !all {
        return Err(Error::usage(
            "remote.push_target_required",
            "specify at least one of --key, --blob, --shared, or --all",
        ));
    }
    let client = require_client(resolved)?;
    let cas = Cas::new(home, host);
    let mut stats = PushStats::default();

    if let Some(blob_hex) = blob {
        let blob_key = BlobKey::parse(blob_hex)?;
        let bytes = cas.get_blob(&blob_key)?;
        let missing = client.find_missing(&[ObjectRef {
            kind: ObjectKind::Blob,
            key: blob_key.as_str().to_string(),
        }])?;
        if missing.is_empty() {
            stats.skipped_existing += 1;
        } else {
            client.put_blob(&blob_key, &bytes)?;
            stats.blobs_pushed += 1;
            stats.bytes_up = stats.bytes_up.saturating_add(bytes.len() as u64);
        }
    }

    if let Some(record_key) = key {
        let _ = validate_record_key(record_key)?;
        let bytes = match cas.get_record(record_key) {
            Ok(bytes) => bytes,
            Err(err) if err.code == "cas.record_missing" || err.code == "cas.missing" => {
                return Err(Error::operational(
                    "cas.record_missing",
                    format!("record {record_key} is not in local CAS"),
                ));
            }
            Err(err) => return Err(err),
        };
        let record = decode_cas_record(record_key, &bytes, "result.corrupt")?;
        push_cas_record(&cas, client.as_ref(), &record, &mut stats)?;
    }

    if all {
        for rec in list_exited_zero_records(home, host, &cas)? {
            push_cas_record(&cas, client.as_ref(), &rec, &mut stats)?;
        }
    }

    if shared || all {
        let items = list_entries_for_push(home)?;
        for item in items {
            push_shared_item(client.as_ref(), item, &mut stats)?;
        }
    }

    let url = client.sanitized_url();
    let data = json!({
        "url": url,
        "blobs_pushed": stats.blobs_pushed,
        "trees_pushed": stats.trees_pushed,
        "records_pushed": stats.records_pushed,
        "shared_pushed": stats.shared_pushed,
        "skipped_existing": stats.skipped_existing,
        "bytes_up": stats.bytes_up,
    });
    let human = format!(
        "pushed url={} blobs={} trees={} records={} shared={} skipped={} bytes={}",
        url,
        stats.blobs_pushed,
        stats.trees_pushed,
        stats.records_pushed,
        stats.shared_pushed,
        stats.skipped_existing,
        stats.bytes_up
    );
    Ok(Output::new(data, human))
}

enum CasRecord {
    Action(ResultRecord),
    Test(TestResultRecord),
}

fn decode_cas_record(key: &str, bytes: &[u8], corrupt_code: &'static str) -> Result<CasRecord> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|e| Error::invariant(corrupt_code, format!("invalid record JSON: {e}")))?;
    if value.get("schema").and_then(Value::as_str) == Some(TEST_RESULT_SCHEMA) {
        let record: TestResultRecord = serde_json::from_slice(bytes).map_err(|e| {
            Error::invariant(
                corrupt_code,
                format!("invalid test result record JSON: {e}"),
            )
        })?;
        record.validate(key, corrupt_code)?;
        return Ok(CasRecord::Test(record));
    }
    let record: ResultRecord = serde_json::from_slice(bytes)
        .map_err(|e| Error::invariant(corrupt_code, format!("invalid record JSON: {e}")))?;
    if record.key != key {
        return Err(Error::invariant(
            corrupt_code,
            format!("record key mismatch for {key}"),
        ));
    }
    Ok(CasRecord::Action(record))
}

fn push_cas_record(
    cas: &Cas<'_>,
    client: &dyn RemoteCas,
    record: &CasRecord,
    stats: &mut PushStats,
) -> Result<()> {
    match record {
        CasRecord::Action(action) => push_action_record(cas, client, action, stats),
        CasRecord::Test(test) => push_test_result_record(cas, client, test, stats),
    }
}

fn push_test_result_record(
    cas: &Cas<'_>,
    client: &dyn RemoteCas,
    record: &TestResultRecord,
    stats: &mut PushStats,
) -> Result<()> {
    record.validate(&record.key, "result.corrupt")?;
    if record.replay_scope != "portable" {
        return Err(Error::operational(
            "remote.push_non_portable",
            format!(
                "refusing to push non-portable test result record {}",
                record.key
            ),
        ));
    }
    let mut blob_keys = BTreeSet::new();
    for s in [
        &record.stdout_blob,
        &record.stderr_blob,
        &record.read_patch_blob,
    ] {
        if !s.is_empty() {
            blob_keys.insert(s.clone());
        }
    }
    let mut refs: Vec<ObjectRef> = blob_keys
        .iter()
        .map(|k| ObjectRef {
            kind: ObjectKind::Blob,
            key: k.clone(),
        })
        .collect();
    refs.push(ObjectRef {
        kind: ObjectKind::Record,
        key: record.key.clone(),
    });
    let mut missing_set = BTreeSet::new();
    for chunk in refs.chunks(MAX_BATCH_KEYS) {
        for r in client.find_missing(chunk)? {
            missing_set.insert(r);
        }
    }
    stats.skipped_existing += refs.len().saturating_sub(missing_set.len());
    for bkey in &blob_keys {
        let obj = ObjectRef {
            kind: ObjectKind::Blob,
            key: bkey.clone(),
        };
        if missing_set.contains(&obj) {
            let key = BlobKey::parse(bkey.clone())?;
            let bytes = cas.get_blob(&key)?;
            client.put_blob(&key, &bytes)?;
            stats.blobs_pushed += 1;
            stats.bytes_up = stats.bytes_up.saturating_add(bytes.len() as u64);
        }
    }
    let rec_obj = ObjectRef {
        kind: ObjectKind::Record,
        key: record.key.clone(),
    };
    if missing_set.contains(&rec_obj) {
        let payload = canonical_json(record)?;
        client.put_record(&record.key, &payload)?;
        stats.records_pushed += 1;
        stats.bytes_up = stats.bytes_up.saturating_add(payload.len() as u64);
    }
    Ok(())
}

fn push_action_record(
    cas: &Cas<'_>,
    client: &dyn RemoteCas,
    record: &ResultRecord,
    stats: &mut PushStats,
) -> Result<()> {
    if !matches!(record.outcome, ProcessOutcome::Exited { exit: 0 }) {
        return Err(Error::operational(
            "remote.push_non_zero",
            format!(
                "refusing to push non-zero/incomplete action record {}",
                record.key
            ),
        ));
    }
    let mut blob_keys = BTreeSet::new();
    for s in [
        &record.stdout_blob,
        &record.stderr_blob,
        &record.read_patch_blob,
    ] {
        if !s.is_empty() {
            blob_keys.insert(s.clone());
        }
    }
    let tree_bytes = if !record.output_tree.is_empty() {
        let tree_key = TreeHash::parse(record.output_tree.clone())?;
        let bytes = cas.get_tree(&tree_key)?;
        for blob in parse_tree_file_blobs(&bytes, false)? {
            blob_keys.insert(blob.as_str().to_string());
        }
        Some((tree_key, bytes))
    } else {
        None
    };

    let mut refs: Vec<ObjectRef> = blob_keys
        .iter()
        .map(|k| ObjectRef {
            kind: ObjectKind::Blob,
            key: k.clone(),
        })
        .collect();
    if let Some((ref tree_key, _)) = tree_bytes {
        refs.push(ObjectRef {
            kind: ObjectKind::Tree,
            key: tree_key.as_str().to_string(),
        });
    }
    refs.push(ObjectRef {
        kind: ObjectKind::Record,
        key: record.key.clone(),
    });

    let mut missing_set = BTreeSet::new();
    for chunk in refs.chunks(MAX_BATCH_KEYS) {
        for r in client.find_missing(chunk)? {
            missing_set.insert(r);
        }
    }
    stats.skipped_existing += refs.len().saturating_sub(missing_set.len());

    for bkey in &blob_keys {
        let obj = ObjectRef {
            kind: ObjectKind::Blob,
            key: bkey.clone(),
        };
        if missing_set.contains(&obj) {
            let key = BlobKey::parse(bkey.clone())?;
            let bytes = cas.get_blob(&key)?;
            client.put_blob(&key, &bytes)?;
            stats.blobs_pushed += 1;
            stats.bytes_up = stats.bytes_up.saturating_add(bytes.len() as u64);
        }
    }
    if let Some((ref tree_key, ref bytes)) = tree_bytes {
        let obj = ObjectRef {
            kind: ObjectKind::Tree,
            key: tree_key.as_str().to_string(),
        };
        if missing_set.contains(&obj) {
            client.put_tree(tree_key, bytes)?;
            stats.trees_pushed += 1;
            stats.bytes_up = stats.bytes_up.saturating_add(bytes.len() as u64);
        }
    }
    let rec_obj = ObjectRef {
        kind: ObjectKind::Record,
        key: record.key.clone(),
    };
    if missing_set.contains(&rec_obj) {
        let payload = canonical_json(record)?;
        client.put_record(&record.key, &payload)?;
        stats.records_pushed += 1;
        stats.bytes_up = stats.bytes_up.saturating_add(payload.len() as u64);
    }
    Ok(())
}

fn push_shared_item(
    client: &dyn RemoteCas,
    item: xqua_engine::SharedPushItem,
    stats: &mut PushStats,
) -> Result<()> {
    let mut refs: Vec<ObjectRef> = item
        .blobs
        .keys()
        .map(|k| ObjectRef {
            kind: ObjectKind::Blob,
            key: k.as_str().to_string(),
        })
        .collect();
    if let Some((ref tree_hash, _)) = item.tree {
        refs.push(ObjectRef {
            kind: ObjectKind::Tree,
            key: tree_hash.as_str().to_string(),
        });
    }
    let mut missing = BTreeSet::new();
    for chunk in refs.chunks(MAX_BATCH_KEYS) {
        for r in client.find_missing(chunk)? {
            missing.insert(r);
        }
    }
    stats.skipped_existing += refs.len().saturating_sub(missing.len());

    for (key, path) in &item.blobs {
        let obj = ObjectRef {
            kind: ObjectKind::Blob,
            key: key.as_str().to_string(),
        };
        if missing.contains(&obj) {
            let bytes = std::fs::read(path).map_err(|e| Error::from_io("build.store_read", e))?;
            client.put_blob(key, &bytes)?;
            stats.blobs_pushed += 1;
            stats.bytes_up = stats.bytes_up.saturating_add(bytes.len() as u64);
        }
    }
    if let Some((ref tree_hash, ref tree_bytes)) = item.tree {
        let obj = ObjectRef {
            kind: ObjectKind::Tree,
            key: tree_hash.as_str().to_string(),
        };
        if missing.contains(&obj) {
            client.put_tree(tree_hash, tree_bytes)?;
            stats.trees_pushed += 1;
            stats.bytes_up = stats.bytes_up.saturating_add(tree_bytes.len() as u64);
        }
    }

    let wire = SharedUnitEnvelope {
        v: item.envelope.v,
        kind: to_shared_kind(item.envelope.kind),
        pre: item.envelope.pre,
        key: item.envelope.key,
        entry: item.envelope.entry,
        out_dir_tree: item.envelope.out_dir_tree,
        blobs: item.envelope.blobs,
        digest: item.envelope.digest,
    };
    let env_bytes = serde_json::to_vec(&wire)
        .map(|v| v.len() as u64)
        .unwrap_or(0);
    client.put_shared(&wire)?;
    stats.shared_pushed += 1;
    stats.bytes_up = stats.bytes_up.saturating_add(env_bytes);
    Ok(())
}

fn list_exited_zero_records(home: &Home, host: &Host<'_>, cas: &Cas<'_>) -> Result<Vec<CasRecord>> {
    let index_root = home.path("cas/packs/index");
    let mut keys = Vec::new();
    let buckets = match host.fs.read_dir(&index_root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(Error::from_io("cas.list", e)),
    };
    for bucket in buckets {
        if !bucket.is_dir {
            continue;
        }
        let bucket_dir = index_root.join(&bucket.name);
        let Ok(entries) = host.fs.read_dir(&bucket_dir) else {
            continue;
        };
        for entry in entries {
            if !entry.is_dir && is_hex64(&entry.name) && decode_record_frame_key_ok(&entry.name) {
                keys.push(entry.name);
            }
        }
    }
    keys.sort();
    let mut records = Vec::new();
    for key in keys {
        let Ok(bytes) = cas.get_record(&key) else {
            continue;
        };
        match decode_cas_record(&key, &bytes, "result.corrupt") {
            Ok(CasRecord::Action(record))
                if matches!(record.outcome, ProcessOutcome::Exited { exit: 0 }) =>
            {
                records.push(CasRecord::Action(record));
            }
            Ok(CasRecord::Test(record)) if record.replay_scope == "portable" => {
                records.push(CasRecord::Test(record));
            }
            _ => {}
        }
    }
    Ok(records)
}

fn decode_record_frame_key_ok(key: &str) -> bool {
    validate_record_key(key).is_ok()
}

fn run_pull(
    home: &Home,
    host: &Host<'_>,
    resolved: &ResolvedRemote,
    key: Option<&str>,
    blob: Option<&str>,
    shared: Option<&[String]>,
) -> Result<Output> {
    if !resolved.is_active() || !resolved.mode.can_read() {
        return Err(Error::operational(
            "remote.not_configured",
            "no readable remote CAS configured",
        ));
    }
    let client = require_client(resolved)?;
    let cas = Cas::new(home, host);
    let url = client.sanitized_url();

    if let Some(blob_hex) = blob {
        let blob_key = BlobKey::parse(blob_hex)?;
        let (pulled, bytes_down) = match cas.get_blob(&blob_key) {
            Ok(_) => (0usize, 0u64),
            Err(e) if e.code == "cas.missing" => {
                let bytes = client.get_blob(&blob_key)?.ok_or_else(|| {
                    Error::operational(
                        "remote.not_found",
                        format!("remote blob {blob_key} not found"),
                    )
                })?;
                verify_blob_bytes(&blob_key, &bytes)?;
                let len = bytes.len() as u64;
                cas.put_blob(&bytes)?;
                (1usize, len)
            }
            Err(e) => return Err(e),
        };
        let data = json!({
            "url": url,
            "kind": "blob",
            "key": blob_key.as_str(),
            "blobs_pulled": pulled,
            "trees_pulled": 0,
            "bytes_down": bytes_down,
        });
        return Ok(Output::new(
            data,
            format!(
                "pulled blob {} from {} (blobs={} bytes={})",
                blob_key, url, pulled, bytes_down
            ),
        ));
    }

    if let Some(record_key) = key {
        let _ = validate_record_key(record_key)?;
        let payload = client.get_record(record_key)?.ok_or_else(|| {
            Error::operational(
                "remote.not_found",
                format!("remote record {record_key} not found"),
            )
        })?;
        let _ = validate_record_payload(record_key, &payload, None)?;
        let mut bytes_down = payload.len() as u64;
        let decoded = decode_cas_record(record_key, &payload, "remote.corrupt")?;
        let mut blobs_to_commit: Vec<Vec<u8>> = Vec::new();
        let mut tree_to_commit: Option<Vec<u8>> = None;
        match decoded {
            CasRecord::Action(record) => {
                for blob_str in [
                    &record.stdout_blob,
                    &record.stderr_blob,
                    &record.read_patch_blob,
                ] {
                    if blob_str.is_empty() {
                        continue;
                    }
                    let blob_key = BlobKey::parse(blob_str.clone()).map_err(|e| {
                        Error::invariant(
                            "remote.corrupt",
                            format!("invalid blob key: {}", e.message),
                        )
                    })?;
                    if let Some(bytes) =
                        fetch_and_verify_blob(&cas, client.as_ref(), &blob_key, &mut bytes_down)?
                    {
                        blobs_to_commit.push(bytes);
                    }
                }
                if !record.output_tree.is_empty() {
                    let tree_key = TreeHash::parse(record.output_tree.clone()).map_err(|e| {
                        Error::invariant(
                            "remote.corrupt",
                            format!("invalid tree key: {}", e.message),
                        )
                    })?;
                    let (tree_bytes, tree_pulled) =
                        fetch_and_verify_tree(&cas, client.as_ref(), &tree_key, &mut bytes_down)?;
                    for blob_key in parse_tree_file_blobs(&tree_bytes, false)? {
                        if let Some(bytes) = fetch_and_verify_blob(
                            &cas,
                            client.as_ref(),
                            &blob_key,
                            &mut bytes_down,
                        )? {
                            blobs_to_commit.push(bytes);
                        }
                    }
                    if tree_pulled {
                        tree_to_commit = Some(tree_bytes);
                    }
                }
                let blobs_pulled = blobs_to_commit.len();
                let trees_pulled = usize::from(tree_to_commit.is_some());
                for bytes in blobs_to_commit {
                    cas.put_blob(&bytes)?;
                }
                if let Some(tree_bytes) = tree_to_commit {
                    cas.put_tree(&tree_bytes)?;
                }
                store_result(&cas, &record)?;
                let data = json!({
                    "url": url,
                    "kind": "record",
                    "key": record_key,
                    "blobs_pulled": blobs_pulled,
                    "trees_pulled": trees_pulled,
                    "bytes_down": bytes_down,
                });
                return Ok(Output::new(
                    data,
                    format!(
                        "pulled record {} from {} (blobs={} trees={} bytes={})",
                        record_key, url, blobs_pulled, trees_pulled, bytes_down
                    ),
                ));
            }
            CasRecord::Test(record) => {
                if record.replay_scope != "portable" {
                    return Err(Error::invariant(
                        "remote.corrupt",
                        format!("remote test result record {} is not portable", record.key),
                    ));
                }
                for blob_str in [
                    &record.stdout_blob,
                    &record.stderr_blob,
                    &record.read_patch_blob,
                ] {
                    if blob_str.is_empty() {
                        continue;
                    }
                    let blob_key = BlobKey::parse(blob_str.clone()).map_err(|e| {
                        Error::invariant(
                            "remote.corrupt",
                            format!("invalid blob key: {}", e.message),
                        )
                    })?;
                    if let Some(bytes) =
                        fetch_and_verify_blob(&cas, client.as_ref(), &blob_key, &mut bytes_down)?
                    {
                        blobs_to_commit.push(bytes);
                    }
                }
                let blobs_pulled = blobs_to_commit.len();
                for bytes in blobs_to_commit {
                    cas.put_blob(&bytes)?;
                }
                let encoded = canonical_json(&record)?;
                cas.put_record(&record.key, &encoded)?;
                let data = json!({
                    "url": url,
                    "kind": "record",
                    "key": record_key,
                    "blobs_pulled": blobs_pulled,
                    "trees_pulled": 0,
                    "bytes_down": bytes_down,
                });
                return Ok(Output::new(
                    data,
                    format!(
                        "pulled record {} from {} (blobs={} trees=0 bytes={})",
                        record_key, url, blobs_pulled, bytes_down
                    ),
                ));
            }
        }
    }

    if let Some(parts) = shared {
        if parts.len() < 2 || parts.len() > 3 {
            return Err(Error::usage(
                "remote.bad_shared_args",
                "--shared requires <compile|run> <pre> [<key>]",
            ));
        }
        let kind = match parts[0].as_str() {
            "compile" => SharedKind::Compile,
            "run" => SharedKind::Run,
            other => {
                return Err(Error::usage(
                    "remote.bad_shared_kind",
                    format!("invalid shared kind {other:?}; expected compile or run"),
                ));
            }
        };
        let pre = &parts[1];
        if !is_hex64(pre) {
            return Err(Error::usage(
                "remote.bad_shared_key",
                "shared pre must be 64 lowercase hex characters",
            ));
        }
        let target_key = if let Some(k) = parts.get(2) {
            if !is_hex64(k) {
                return Err(Error::usage(
                    "remote.bad_shared_key",
                    "shared key must be 64 lowercase hex characters",
                ));
            }
            k.clone()
        } else {
            let keys = client.list_shared(kind, pre)?;
            keys.into_iter().next().ok_or_else(|| {
                Error::operational(
                    "remote.not_found",
                    format!(
                        "no remote shared {} entries found for pre {pre}",
                        kind.as_str()
                    ),
                )
            })?
        };
        let env = client.get_shared(kind, pre, &target_key)?.ok_or_else(|| {
            Error::operational(
                "remote.not_found",
                format!(
                    "remote shared {}/{pre}/{target_key} not found",
                    kind.as_str()
                ),
            )
        })?;
        verify_shared_envelope(&env, kind, pre, &target_key)?;
        let mut bytes_down = serde_json::to_vec(&env)
            .map(|v| v.len() as u64)
            .unwrap_or(0);

        let mut blobs_to_commit = Vec::new();
        let mut seen_blobs = BTreeSet::new();
        for blob_hex in &env.blobs {
            let blob_key = BlobKey::parse(blob_hex.clone()).map_err(|e| {
                Error::invariant("remote.corrupt", format!("invalid blob key: {}", e.message))
            })?;
            if seen_blobs.insert(blob_key.clone())
                && let Some(bytes) =
                    fetch_and_verify_blob(&cas, client.as_ref(), &blob_key, &mut bytes_down)?
            {
                blobs_to_commit.push(bytes);
            }
        }
        let tree_to_commit = if kind == SharedKind::Run && !env.out_dir_tree.is_empty() {
            let tree_key = TreeHash::parse(env.out_dir_tree.clone()).map_err(|e| {
                Error::invariant("remote.corrupt", format!("invalid tree key: {}", e.message))
            })?;
            let (tree_bytes, tree_pulled) =
                fetch_and_verify_tree(&cas, client.as_ref(), &tree_key, &mut bytes_down)?;
            for blob_key in parse_tree_file_blobs(&tree_bytes, true)? {
                if seen_blobs.insert(blob_key.clone())
                    && let Some(bytes) =
                        fetch_and_verify_blob(&cas, client.as_ref(), &blob_key, &mut bytes_down)?
                {
                    blobs_to_commit.push(bytes);
                }
            }
            tree_pulled.then_some(tree_bytes)
        } else {
            None
        };

        let blobs_pulled = blobs_to_commit.len();
        let trees_pulled = usize::from(tree_to_commit.is_some());
        for bytes in blobs_to_commit {
            cas.put_blob(&bytes)?;
        }
        if let Some(tree_bytes) = tree_to_commit {
            cas.put_tree(&tree_bytes)?;
        }

        let kind_label = if kind == SharedKind::Compile {
            "shared:compile"
        } else {
            "shared:run"
        };
        let data = json!({
            "url": url,
            "kind": kind_label,
            "key": target_key,
            "blobs_pulled": blobs_pulled,
            "trees_pulled": trees_pulled,
            "bytes_down": bytes_down,
        });
        return Ok(Output::new(
            data,
            format!(
                "pulled {kind_label} {pre}/{target_key} from {url} (blobs={blobs_pulled} trees={trees_pulled} bytes={bytes_down})"
            ),
        ));
    }

    Err(Error::usage(
        "remote.pull_target_required",
        "specify --key, --blob, or --shared",
    ))
}

#[allow(clippy::too_many_arguments)]
fn run_exec(
    home: &Home,
    host: &Host<'_>,
    cwd: &Path,
    resolved: &ResolvedRemote,
    outs: &[String],
    timeout: Option<u64>,
    sandbox_str: &str,
    read_patch_str: &str,
    env_pairs: &[String],
    json_mode: bool,
    cmd: &[String],
) -> Result<RemoteResult> {
    let sandbox_mode = ExecSandboxMode::parse(sandbox_str).ok_or_else(|| {
        Error::usage(
            "remote.exec_invalid_request",
            format!("invalid --sandbox {sandbox_str:?}; expected auto or require"),
        )
    })?;
    let read_patch_mode = ExecReadPatchMode::parse(read_patch_str).ok_or_else(|| {
        Error::usage(
            "remote.exec_invalid_request",
            format!("invalid --read-patch {read_patch_str:?}; expected auto, require, or off"),
        )
    })?;
    if let Some(t) = timeout
        && !(1..=3600).contains(&t)
    {
        return Err(Error::usage(
            "remote.exec_invalid_request",
            format!("--timeout {t} must be between 1 and 3600"),
        ));
    }
    if cmd.is_empty() || cmd.len() > MAX_EXEC_ARGV || cmd[0].is_empty() {
        return Err(Error::usage(
            "remote.exec_invalid_request",
            format!("command must have 1..={MAX_EXEC_ARGV} non-empty arguments"),
        ));
    }
    let mut argv_bytes = 0usize;
    for arg in cmd {
        if arg.contains('\0') {
            return Err(Error::usage(
                "remote.exec_invalid_request",
                "command argument contains NUL byte",
            ));
        }
        argv_bytes = argv_bytes.saturating_add(arg.len());
        if argv_bytes > MAX_EXEC_ARGV_BYTES {
            return Err(Error::usage(
                "remote.exec_invalid_request",
                "command arguments exceed 64 KiB cap",
            ));
        }
    }
    if outs.len() > MAX_EXEC_OUTPUTS {
        return Err(Error::usage(
            "remote.exec_invalid_request",
            format!("--out exceeds {MAX_EXEC_OUTPUTS} paths"),
        ));
    }
    let mut declared_outs = BTreeSet::new();
    for out in outs {
        validate_tree_entry_path(out).map_err(|why| {
            Error::usage(
                "remote.exec_invalid_request",
                format!("invalid --out {out:?}: {why}"),
            )
        })?;
        declared_outs.insert(out.clone());
    }
    if env_pairs.len() > MAX_EXEC_ENV_VARS {
        return Err(Error::usage(
            "remote.exec_invalid_request",
            format!("--env exceeds {MAX_EXEC_ENV_VARS} variables"),
        ));
    }
    let mut env_map = BTreeMap::new();
    let mut env_bytes = 0usize;
    for pair in env_pairs {
        let Some((key, val)) = pair.split_once('=') else {
            return Err(Error::usage(
                "remote.exec_invalid_request",
                format!("invalid --env {pair:?}; expected KEY=VAL"),
            ));
        };
        validate_exec_env_pair(key, val)?;
        env_bytes = env_bytes
            .saturating_add(key.len())
            .saturating_add(val.len());
        if env_bytes > MAX_EXEC_ENV_BYTES {
            return Err(Error::usage(
                "remote.exec_invalid_request",
                "--env exceeds 64 KiB byte cap",
            ));
        }
        env_map.insert(key.to_string(), val.to_string());
    }

    if !resolved.is_active() {
        return Err(Error::operational(
            "remote.not_configured",
            "no active remote CAS configured",
        ));
    }
    let Some(ref parsed_url) = resolved.parsed_url else {
        return Err(Error::operational(
            "remote.not_configured",
            "no remote URL configured",
        ));
    };
    if !matches!(parsed_url, RemoteUrl::Http { .. }) {
        return Err(Error::operational(
            "remote.exec_unsupported_transport",
            "xqua remote exec requires an http:// or https:// remote URL",
        ));
    }

    let mut client_config = resolved.client_config.clone();
    if let Some(exec_tok) = env_nonempty("XQUA_REMOTE_EXEC_TOKEN").and_then(RedactedSecret::new) {
        client_config.token = Some(exec_tok);
    } else if client_config.token.is_none()
        && let Some(ref var) = resolved.missing_token_env
    {
        return Err(Error::operational(
            "remote.auth_missing",
            format!("remote token environment variable {var} is unset or empty"),
        ));
    }

    let http = open_http(parsed_url, client_config)?;
    let url = http.sanitized_url();
    let (caps, server_exec_timeout_secs) = http.exec_health()?;
    if !caps.capabilities.iter().any(|c| c == "exec-v1") {
        return Err(Error::operational(
            "remote.exec_disabled",
            format!("remote server {url} does not advertise exec-v1"),
        ));
    }
    let default_timeout_secs = server_exec_timeout_secs.unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS);

    let snapshot = snapshot_workspace_and_upload(home, host, cwd, &http, resolved.max_blob_bytes)?;

    let req = ExecRequest {
        v: 1,
        workspace_tree: snapshot.tree_hash.clone(),
        argv: cmd.to_vec(),
        cwd: ".".to_string(),
        env: env_map,
        outputs: declared_outs.iter().cloned().collect(),
        timeout_secs: timeout,
        sandbox: sandbox_mode,
        read_patch: read_patch_mode,
    };
    let resp = http.exec(&req, default_timeout_secs)?;

    if sandbox_mode == ExecSandboxMode::Require {
        let abi_ok = parse_landlock_abi(&resp.sandbox).is_some_and(|abi| abi >= 4);
        let tags_bad = resp
            .unverified
            .iter()
            .any(|t| t == "sandbox:unenforced" || t == "network:unenforced");
        if !abi_ok || !resp.net_enforced || resp.network || tags_bad {
            return Err(Error::invariant(
                "remote.exec_sandbox_unverified",
                format!(
                    "remote exec did not enforce Landlock ABI >= 4 without network (sandbox={}, net_enforced={}, network={})",
                    resp.sandbox, resp.net_enforced, resp.network
                ),
            ));
        }
    }
    if read_patch_mode == ExecReadPatchMode::Require {
        let rp_bad = resp.read_patch_status != "verified"
            || resp
                .unverified
                .iter()
                .any(|t| t == "readpatch:unverified" || t == "readpatch:truncated");
        if rp_bad {
            return Err(Error::invariant(
                "remote.exec_readpatch_unverified",
                format!(
                    "remote exec did not return verified ReadPatch trace (status={})",
                    resp.read_patch_status
                ),
            ));
        }
    }

    let mut bytes_down = 0u64;
    let stdout_key = BlobKey::parse(&resp.stdout_blob)?;
    let stdout_bytes = http.get_blob(&stdout_key)?.ok_or_else(|| {
        Error::invariant(
            "remote.corrupt",
            format!("missing remote stdout_blob {}", resp.stdout_blob),
        )
    })?;
    bytes_down = bytes_down.saturating_add(stdout_bytes.len() as u64);

    let stderr_key = BlobKey::parse(&resp.stderr_blob)?;
    let stderr_bytes = http.get_blob(&stderr_key)?.ok_or_else(|| {
        Error::invariant(
            "remote.corrupt",
            format!("missing remote stderr_blob {}", resp.stderr_blob),
        )
    })?;
    bytes_down = bytes_down.saturating_add(stderr_bytes.len() as u64);

    let pending_outputs = if resp.output_tree.is_empty() {
        Vec::new()
    } else {
        let tree_key = TreeHash::parse(&resp.output_tree)?;
        let tree_bytes = http.get_tree(&tree_key)?.ok_or_else(|| {
            Error::invariant(
                "remote.corrupt",
                format!("missing remote output_tree {}", resp.output_tree),
            )
        })?;
        bytes_down = bytes_down.saturating_add(tree_bytes.len() as u64);
        verify_and_fetch_outputs(
            host,
            cwd,
            &http,
            &tree_bytes,
            &declared_outs,
            &mut bytes_down,
        )?
    };

    let outputs_written = pending_outputs.len();
    for out in pending_outputs {
        let parent = out.dst.parent().unwrap_or(cwd);
        let mode = if out.exec { 0o755 } else { 0o644 };
        atomic_write_mode(host.fs, parent, &out.dst, &out.bytes, mode)
            .map_err(|e| Error::from_io("remote.exec_write_output", e))?;
    }

    if !json_mode {
        if !stdout_bytes.is_empty() {
            let mut out = io::stdout().lock();
            out.write_all(&stdout_bytes)
                .map_err(|e| Error::from_io("remote.stdout", e))?;
            out.flush()
                .map_err(|e| Error::from_io("remote.stdout", e))?;
        }
        if !stderr_bytes.is_empty() {
            let mut err = io::stderr().lock();
            err.write_all(&stderr_bytes)
                .map_err(|e| Error::from_io("remote.stderr", e))?;
            err.flush()
                .map_err(|e| Error::from_io("remote.stderr", e))?;
        }
    }

    let data = json!({
        "url": url,
        "state": resp.state,
        "exit_code": resp.exit_code,
        "duration_ms": resp.duration_ms,
        "worker_host": resp.worker_host,
        "sandbox": resp.sandbox,
        "network": resp.network,
        "net_enforced": resp.net_enforced,
        "read_patch_status": resp.read_patch_status,
        "read_patch_backend": resp.read_patch_backend,
        "read_patch_entries": resp.read_patch_entries,
        "unverified": resp.unverified,
        "workspace_tree": snapshot.tree_hash,
        "stdout_blob": resp.stdout_blob,
        "stderr_blob": resp.stderr_blob,
        "stdout_truncated": resp.stdout_truncated,
        "stderr_truncated": resp.stderr_truncated,
        "output_tree": resp.output_tree,
        "outputs_written": outputs_written,
        "blobs_uploaded": snapshot.blobs_uploaded,
        "blobs_skipped": snapshot.blobs_skipped,
        "bytes_up": snapshot.bytes_up,
        "bytes_down": bytes_down,
    });
    let human = format!(
        "remote exec {} state={} exit={} duration_ms={} sandbox={} read_patch={} outputs={}",
        url,
        resp.state,
        resp.exit_code,
        resp.duration_ms,
        resp.sandbox,
        resp.read_patch_status,
        outputs_written
    );
    Ok(RemoteResult::Exit {
        data,
        human,
        exit: resp.exit_code,
    })
}

fn parse_landlock_abi(label: &str) -> Option<u32> {
    label
        .strip_prefix("landlock-v")
        .and_then(|s| s.parse::<u32>().ok())
}

struct WorkspaceSnapshot {
    tree_hash: String,
    blobs_uploaded: usize,
    blobs_skipped: usize,
    bytes_up: u64,
}

fn collect_workspace_files(home: &Home, host: &Host<'_>, cwd: &Path) -> Result<Vec<String>> {
    let candidates = match Git::new(home, host).list_files(cwd) {
        Ok(paths) => paths,
        Err(_) => walk_workspace_files(host, cwd)?,
    };
    let mut files = BTreeSet::new();
    for rel in candidates {
        let Ok(segments) = validate_tree_entry_path(&rel) else {
            continue;
        };
        let mut cur = cwd.to_path_buf();
        let mut symlink_hit = false;
        for seg in segments {
            cur.push(seg);
            if host.fs.is_symlink(&cur).unwrap_or(true) {
                symlink_hit = true;
                break;
            }
        }
        if symlink_hit {
            continue;
        }
        if host.fs.is_regular_file(&cur).unwrap_or(false) {
            files.insert(rel);
            if files.len() > MAX_EXEC_WORKSPACE_FILES {
                return Err(Error::operational(
                    "remote.exec_workspace_too_large",
                    format!("workspace exceeds {MAX_EXEC_WORKSPACE_FILES} files"),
                ));
            }
        }
    }
    Ok(files.into_iter().collect())
}

fn walk_workspace_files(host: &Host<'_>, root: &Path) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        if host.fs.is_symlink(&dir).unwrap_or(true) {
            continue;
        }
        let entries = host
            .fs
            .read_dir(&dir)
            .map_err(|e| Error::from_io("remote.snapshot", e))?;
        for entry in entries {
            if entry.name == ".git" || entry.name == "target" {
                continue;
            }
            let full = dir.join(&entry.name);
            if host.fs.is_symlink(&full).unwrap_or(true) {
                continue;
            }
            let rel = if prefix.is_empty() {
                entry.name.clone()
            } else {
                format!("{prefix}/{}", entry.name)
            };
            if entry.is_dir {
                stack.push((full, rel));
            } else if host.fs.is_regular_file(&full).unwrap_or(false) {
                out.push(rel);
                if out.len() > MAX_EXEC_WORKSPACE_FILES {
                    return Err(Error::operational(
                        "remote.exec_workspace_too_large",
                        format!("workspace exceeds {MAX_EXEC_WORKSPACE_FILES} files"),
                    ));
                }
            }
        }
    }
    Ok(out)
}

fn snapshot_workspace_and_upload(
    home: &Home,
    host: &Host<'_>,
    cwd: &Path,
    http: &xqua_remote::HttpTransport,
    max_blob_bytes: u64,
) -> Result<WorkspaceSnapshot> {
    let files = collect_workspace_files(home, host, cwd)?;
    if files.is_empty() {
        return Ok(WorkspaceSnapshot {
            tree_hash: String::new(),
            blobs_uploaded: 0,
            blobs_skipped: 0,
            bytes_up: 0,
        });
    }

    let mut entries = Vec::with_capacity(files.len());
    let mut blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for rel in files {
        let mut full = cwd.to_path_buf();
        for seg in rel.split('/') {
            full.push(seg);
        }
        let meta = host
            .fs
            .metadata(&full)
            .map_err(|e| Error::from_io("remote.snapshot", e))?;
        if meta.len > max_blob_bytes {
            return Err(Error::operational(
                "remote.exec_workspace_too_large",
                format!("file {rel:?} exceeds max_blob_bytes ({max_blob_bytes})"),
            ));
        }
        let bytes = host
            .fs
            .read(&full)
            .map_err(|e| Error::from_io("remote.snapshot", e))?;
        let blob_hex = hex_encode(&hash_bytes(DOMAIN_BLOB, &bytes));
        let exec = host
            .fs
            .file_mode(&full)
            .ok()
            .flatten()
            .is_some_and(|m| m & 0o111 != 0);
        entries.push(json!({
            "path": rel,
            "kind": "file",
            "size": bytes.len() as u64,
            "blob": blob_hex,
            "exec": exec,
        }));
        blobs.entry(blob_hex).or_insert(bytes);
    }

    entries.sort_by(|a, b| {
        let left = a.get("path").and_then(Value::as_str).unwrap_or("");
        let right = b.get("path").and_then(Value::as_str).unwrap_or("");
        left.as_bytes().cmp(right.as_bytes())
    });
    let manifest = canonical_json(&json!({"v": 1, "entries": entries}))?;
    let tree_hex = hex_encode(&hash_bytes(DOMAIN_TREE, &manifest));

    let mut refs: Vec<ObjectRef> = blobs
        .keys()
        .map(|k| ObjectRef {
            kind: ObjectKind::Blob,
            key: k.clone(),
        })
        .collect();
    refs.push(ObjectRef {
        kind: ObjectKind::Tree,
        key: tree_hex.clone(),
    });

    let mut missing_set = BTreeSet::new();
    for chunk in refs.chunks(MAX_BATCH_KEYS) {
        for r in http.find_missing(chunk)? {
            missing_set.insert(r);
        }
    }

    let mut blobs_uploaded = 0usize;
    let mut blobs_skipped = 0usize;
    let mut bytes_up = 0u64;
    for (blob_hex, bytes) in &blobs {
        let obj = ObjectRef {
            kind: ObjectKind::Blob,
            key: blob_hex.clone(),
        };
        if missing_set.contains(&obj) {
            let key = BlobKey::parse(blob_hex.clone())?;
            http.put_blob(&key, bytes)?;
            blobs_uploaded += 1;
            bytes_up = bytes_up.saturating_add(bytes.len() as u64);
        } else {
            blobs_skipped += 1;
        }
    }
    let tree_obj = ObjectRef {
        kind: ObjectKind::Tree,
        key: tree_hex.clone(),
    };
    if missing_set.contains(&tree_obj) {
        let key = TreeHash::parse(tree_hex.clone())?;
        http.put_tree(&key, &manifest)?;
        bytes_up = bytes_up.saturating_add(manifest.len() as u64);
    }

    Ok(WorkspaceSnapshot {
        tree_hash: tree_hex,
        blobs_uploaded,
        blobs_skipped,
        bytes_up,
    })
}

struct PendingOutput {
    dst: PathBuf,
    bytes: Vec<u8>,
    exec: bool,
}

fn verify_and_fetch_outputs(
    host: &Host<'_>,
    cwd: &Path,
    http: &xqua_remote::HttpTransport,
    tree_bytes: &[u8],
    declared_outs: &BTreeSet<String>,
    bytes_down: &mut u64,
) -> Result<Vec<PendingOutput>> {
    validate_tree_manifest(tree_bytes).map_err(|e| {
        Error::invariant(
            "remote.corrupt",
            format!("invalid output_tree: {}", e.message),
        )
    })?;
    let doc: Value = serde_json::from_slice(tree_bytes)
        .map_err(|e| Error::invariant("remote.corrupt", format!("output_tree JSON error: {e}")))?;
    let entries = doc
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::invariant("remote.corrupt", "output_tree missing entries"))?;

    let canon_cwd = host
        .fs
        .canonicalize(cwd)
        .map_err(|e| Error::from_io("remote.exec_output_escape", e))?;

    let mut pending = Vec::with_capacity(entries.len());
    for entry in entries {
        let path = entry
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::invariant("remote.corrupt", "output entry missing path"))?;
        let segments = validate_tree_entry_path(path).map_err(|why| {
            Error::invariant(
                "remote.corrupt",
                format!("invalid output path {path:?}: {why}"),
            )
        })?;
        if !declared_outs.contains(path) {
            return Err(Error::invariant(
                "remote.exec_undeclared_output",
                format!("server returned undeclared output {path:?}"),
            ));
        }
        let kind = entry.get("kind").and_then(Value::as_str).unwrap_or("");
        if kind != "file" {
            return Err(Error::invariant(
                "remote.corrupt",
                format!("output entry {path:?} has non-file kind {kind:?}"),
            ));
        }
        let expected_size = entry
            .get("size")
            .and_then(Value::as_u64)
            .ok_or_else(|| Error::invariant("remote.corrupt", "output entry missing size"))?;
        let blob_hex = entry
            .get("blob")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::invariant("remote.corrupt", "output entry missing blob"))?;
        let exec = entry.get("exec").and_then(Value::as_bool).unwrap_or(false);
        let blob_key = BlobKey::parse(blob_hex.to_string())?;
        let bytes = http.get_blob(&blob_key)?.ok_or_else(|| {
            Error::invariant(
                "remote.corrupt",
                format!("missing remote output blob {blob_hex} for {path:?}"),
            )
        })?;
        if bytes.len() as u64 != expected_size {
            return Err(Error::invariant(
                "remote.corrupt",
                format!("output {path:?} size mismatch"),
            ));
        }
        *bytes_down = bytes_down.saturating_add(bytes.len() as u64);

        let mut cur = cwd.to_path_buf();
        let mut deepest_existing = canon_cwd.clone();
        for seg in segments {
            cur.push(seg);
            if host.fs.is_symlink(&cur).unwrap_or(false) {
                return Err(Error::invariant(
                    "remote.symlink_refused",
                    format!(
                        "local output path {} traverses or targets a symlink",
                        cur.display()
                    ),
                ));
            }
            if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    return Err(Error::invariant(
                        "remote.symlink_refused",
                        format!("local output path {} is a symlink", cur.display()),
                    ));
                }
                let canon_cur = host
                    .fs
                    .canonicalize(&cur)
                    .map_err(|e| Error::from_io("remote.exec_output_escape", e))?;
                if !canon_cur.starts_with(&canon_cwd) {
                    return Err(Error::invariant(
                        "remote.exec_output_escape",
                        format!("local output path {} escapes workspace", cur.display()),
                    ));
                }
                deepest_existing = canon_cur;
            }
        }
        if !deepest_existing.starts_with(&canon_cwd) {
            return Err(Error::invariant(
                "remote.exec_output_escape",
                format!("local output path {path:?} escapes workspace"),
            ));
        }
        if let Ok(meta) = std::fs::symlink_metadata(&cur)
            && meta.file_type().is_dir()
        {
            return Err(Error::invariant(
                "remote.exec_output_escape",
                format!(
                    "local output target {} is an existing directory",
                    cur.display()
                ),
            ));
        }
        pending.push(PendingOutput {
            dst: cur,
            bytes,
            exec,
        });
    }
    Ok(pending)
}

fn verify_blob_bytes(key: &BlobKey, bytes: &[u8]) -> Result<()> {
    if hex_encode(&hash_bytes(DOMAIN_BLOB, bytes)) != key.as_str() {
        return Err(Error::invariant(
            "remote.hash_mismatch",
            format!("remote blob {key} failed BLAKE3 verification"),
        ));
    }
    Ok(())
}

fn fetch_and_verify_blob(
    cas: &Cas<'_>,
    client: &dyn RemoteCas,
    key: &BlobKey,
    bytes_down: &mut u64,
) -> Result<Option<Vec<u8>>> {
    match cas.get_blob(key) {
        Ok(_) => Ok(None),
        Err(e) if e.code == "cas.missing" => {
            let bytes = client.get_blob(key)?.ok_or_else(|| {
                Error::invariant("remote.corrupt", format!("missing remote blob {key}"))
            })?;
            verify_blob_bytes(key, &bytes)?;
            *bytes_down = bytes_down.saturating_add(bytes.len() as u64);
            Ok(Some(bytes))
        }
        Err(e) => Err(e),
    }
}

fn fetch_and_verify_tree(
    cas: &Cas<'_>,
    client: &dyn RemoteCas,
    key: &TreeHash,
    bytes_down: &mut u64,
) -> Result<(Vec<u8>, bool)> {
    match cas.get_tree(key) {
        Ok(bytes) => Ok((bytes, false)),
        Err(e) if e.code == "cas.missing" => {
            let bytes = client.get_tree(key)?.ok_or_else(|| {
                Error::invariant("remote.corrupt", format!("missing remote tree {key}"))
            })?;
            if hex_encode(&hash_bytes(DOMAIN_TREE, &bytes)) != key.as_str() {
                return Err(Error::invariant(
                    "remote.hash_mismatch",
                    format!("remote tree {key} failed BLAKE3 verification"),
                ));
            }
            validate_tree_manifest(&bytes).map_err(|err| {
                Error::invariant(
                    "remote.corrupt",
                    format!("invalid remote tree manifest {key}: {}", err.message),
                )
            })?;
            *bytes_down = bytes_down.saturating_add(bytes.len() as u64);
            Ok((bytes, true))
        }
        Err(e) => Err(e),
    }
}

fn parse_tree_file_blobs(tree_bytes: &[u8], file_only: bool) -> Result<Vec<BlobKey>> {
    validate_tree_manifest(tree_bytes).map_err(|err| {
        Error::invariant(
            "remote.corrupt",
            format!("invalid tree manifest: {}", err.message),
        )
    })?;
    let doc: Value = serde_json::from_slice(tree_bytes)
        .map_err(|e| Error::invariant("remote.corrupt", format!("tree JSON error: {e}")))?;
    let entries = doc
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::invariant("remote.corrupt", "tree missing entries array"))?;
    let mut blobs = Vec::new();
    for entry in entries {
        let kind = entry.get("kind").and_then(Value::as_str).unwrap_or("");
        if file_only && kind != "file" {
            return Err(Error::invariant(
                "remote.corrupt",
                format!("shared run OUT_DIR tree must contain files only, found {kind:?}"),
            ));
        }
        if kind == "file" {
            let hex = entry
                .get("blob")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::invariant("remote.corrupt", "tree file missing blob"))?;
            blobs.push(BlobKey::parse(hex.to_string()).map_err(|e| {
                Error::invariant(
                    "remote.corrupt",
                    format!("invalid tree blob: {}", e.message),
                )
            })?);
        }
    }
    Ok(blobs)
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use crate::{Cli, Cmd};

    #[test]
    fn test_remote_pull_shared_cli_parse_with_and_without_key() {
        let cli2 = Cli::try_parse_from([
            "xqua",
            "remote",
            "pull",
            "--shared",
            "compile",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--json",
        ])
        .expect("parse 2-arg --shared");
        match cli2.cmd {
            Cmd::Remote(args) => match args.cmd {
                super::RemoteCmd::Pull { shared, json, .. } => {
                    assert!(json);
                    assert_eq!(shared.as_ref().map(Vec::len), Some(2));
                }
                _ => panic!("expected Pull"),
            },
            _ => panic!("expected Remote"),
        }

        let cli3 = Cli::try_parse_from([
            "xqua",
            "remote",
            "pull",
            "--shared",
            "run",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "--json",
        ])
        .expect("parse 3-arg --shared");
        match cli3.cmd {
            Cmd::Remote(args) => match args.cmd {
                super::RemoteCmd::Pull { shared, json, .. } => {
                    assert!(json);
                    assert_eq!(shared.as_ref().map(Vec::len), Some(3));
                }
                _ => panic!("expected Pull"),
            },
            _ => panic!("expected Remote"),
        }
    }
}
