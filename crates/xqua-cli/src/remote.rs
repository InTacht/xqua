//! `xqua remote status|test|push|pull`, config resolution, and CAS adapters.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{ChildStdin, ChildStdout},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use xqua_build::{
    ProcessOutcome, ReadPatch, RemoteActionStore, RemoteObjKind, RemoteObjRef, ResultRecord,
    store_result,
};
use xqua_cas::{
    BlobKey, Cas, TreeHash, canonical_json,
    hash::{
        DOMAIN_BLOB, DOMAIN_BRIDGE_WS, DOMAIN_TREE, hash, hash_bytes, hex_decode_32, hex_encode,
        hex_trunc, is_hex64,
    },
    validate_tree_entry_path, validate_tree_manifest,
};
use xqua_engine::{
    RemoteRunStats, RemoteSharedEnvelope, RemoteSharedKind, RemoteSharedStore, TEST_RESULT_SCHEMA,
    TestResultRecord, list_entries_for_push,
};
use xqua_git::Git;
use xqua_home::{Config, Home, RemoteMode};
use xqua_os::{Error, FileMode, Host, Result, atomic_write, mode_or};
use xqua_record::KeyStore;
use xqua_remote::{
    ClientConfig, DEFAULT_EXEC_TIMEOUT_SECS, ExecReadPatchMode, ExecRequest, ExecSandboxMode,
    MAX_BATCH_KEYS, MAX_EXEC_ARGV, MAX_EXEC_ARGV_BYTES, MAX_EXEC_ENV_BYTES, MAX_EXEC_ENV_VARS,
    MAX_EXEC_OUTPUTS, MAX_EXEC_WORKSPACE_FILES, ObjectKind, ObjectRef, RedactedSecret,
    RemoteAttestation, RemoteCas, RemoteUrl, SharedKind, SharedUnitEnvelope,
    attach_record_attestation, open_http, parse_url, record_attestation_payload,
    shared_attestation_payload, strip_record_attestation, validate_exec_env_pair,
    validate_record_key, validate_record_payload, verify_record_attestation,
    verify_shared_attestation, verify_shared_envelope,
};
use xqua_workspace::{Workspace, Workspaces};

use crate::{
    grants::{self, RemoteDecision},
    output::Output,
    run::Context,
};

/// `xqua remote` arguments.
#[derive(Args, Debug)]
pub struct RemoteArgs {
    /// Subcommand.
    #[command(subcommand)]
    pub cmd: RemoteCmd,
}

/// `xqua remote bridge` arguments.
#[derive(Args, Debug)]
pub struct BridgeArgs {
    /// Target OS (`auto`, `wsl`, or `windows`).
    #[arg(long, default_value = "auto", value_name = "TARGET")]
    pub target: String,
    /// WSL distribution name. Refused with `--target windows`.
    #[arg(long, value_name = "NAME")]
    pub distro: Option<String>,
    /// Transport (`auto`, `vsock`, or `stdio`).
    #[arg(long, default_value = "auto", value_name = "TRANSPORT")]
    pub transport: String,
    /// Relative output path to pull back after the command exits.
    #[arg(long = "out", value_name = "PATH")]
    pub out: Vec<String>,
    /// Environment variable forwarded to the target command (`KEY=VAL`).
    #[arg(long = "env", value_name = "KEY=VAL")]
    pub env: Vec<String>,
    /// Target command timeout in seconds (`1..=3600`, default 600).
    #[arg(long, value_name = "SECS")]
    pub timeout: Option<u64>,
    /// Rank-17 workspace lock wait in seconds (default 120).
    #[arg(long = "lock-timeout", value_name = "SECS")]
    pub lock_timeout: Option<u64>,
    /// Delete untracked target files that collide with the snapshot.
    #[arg(long)]
    pub clean: bool,
    /// Print bridge daemon status and do not run a command.
    #[arg(long)]
    pub status: bool,
    /// Stop the bridge daemon and reclaim unlocked bridge workspaces.
    #[arg(long)]
    pub stop: bool,
    /// Print the JSON envelope instead of streaming raw stdout and stderr.
    #[arg(long)]
    pub json: bool,
    /// Command and arguments to run on the target after `--`.
    #[arg(last = true, allow_hyphen_values = true, value_name = "CMD")]
    pub cmd: Vec<String>,
}

/// Shared flags for `xqua remote wsl` and `xqua remote win`.
#[derive(Args, Debug)]
pub struct BridgeShortcutArgs {
    /// WSL distribution name. Refused by `xqua remote win`.
    #[arg(long, value_name = "NAME")]
    pub distro: Option<String>,
    /// Transport (`auto`, `vsock`, or `stdio`).
    #[arg(long, default_value = "auto", value_name = "TRANSPORT")]
    pub transport: String,
    /// Relative output path to pull back after the command exits.
    #[arg(long = "out", value_name = "PATH")]
    pub out: Vec<String>,
    /// Environment variable forwarded to the target command (`KEY=VAL`).
    #[arg(long = "env", value_name = "KEY=VAL")]
    pub env: Vec<String>,
    /// Target command timeout in seconds (`1..=3600`, default 600).
    #[arg(long, value_name = "SECS")]
    pub timeout: Option<u64>,
    /// Rank-17 workspace lock wait in seconds (default 120).
    #[arg(long = "lock-timeout", value_name = "SECS")]
    pub lock_timeout: Option<u64>,
    /// Delete untracked target files that collide with the snapshot.
    #[arg(long)]
    pub clean: bool,
    /// Print bridge daemon status and do not run a command.
    #[arg(long)]
    pub status: bool,
    /// Stop the bridge daemon and reclaim unlocked bridge workspaces.
    #[arg(long)]
    pub stop: bool,
    /// Print the JSON envelope instead of streaming raw stdout and stderr.
    #[arg(long)]
    pub json: bool,
    /// Command and arguments to run on the target after `--`.
    #[arg(last = true, allow_hyphen_values = true, value_name = "CMD")]
    pub cmd: Vec<String>,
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
        /// Ed25519 local key id (16 lowercase hex) used to sign pushed records and shared units.
        #[arg(long = "sign-key", value_name = "KEY_ID")]
        sign_key: Option<String>,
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
    /// Sync the current workspace into local WSL or Windows and run a command.
    Bridge(BridgeArgs),
    /// Run a command in local WSL (`--target wsl`).
    Wsl(BridgeShortcutArgs),
    /// Run a command on the Windows host (`--target windows`).
    Win(BridgeShortcutArgs),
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
            RemoteCmd::Bridge(_) => "remote.bridge",
            RemoteCmd::Wsl(_) => "remote.wsl",
            RemoteCmd::Win(_) => "remote.win",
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
            RemoteCmd::Bridge(args) => args.json,
            RemoteCmd::Wsl(args) | RemoteCmd::Win(args) => args.json,
        }
    }
}

/// CLI override flags accepted by build, run, and task commands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RemoteFlags {
    pub no_remote: bool,
    pub remote_require: bool,
}

/// [`ResolvedRemote`] as a task passes it to a native run of the same program.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeRemote {
    url: Option<String>,
    mode: String,
    require: bool,
    source: String,
    missing_token_env: Option<String>,
    connect_timeout_secs: u64,
    read_timeout_secs: u64,
    request_timeout_secs: u64,
    retries: u32,
    max_blob_bytes: u64,
    max_concurrency: u32,
    require_attestation: bool,
    /// Key id and public key in hex.
    trusted_keys: Vec<(String, String)>,
    allow_insecure_http: bool,
    s3_path_style: bool,
    token: Option<String>,
    s3_endpoint: Option<String>,
    aws_region: Option<String>,
    aws_access_key_id: Option<String>,
    aws_secret_access_key: Option<String>,
    aws_session_token: Option<String>,
    ssh_bin: Option<PathBuf>,
    unapproved: Option<UnapprovedRemote>,
    unused_token_env: Option<UnusedTokenEnv>,
}

/// The `token_env` of an `xqua.toml` that is not used, because the remote is one that
/// the user configured, and that has no other token.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnusedTokenEnv {
    workspace: String,
    name: String,
    /// The config of the user.
    config: String,
}

impl UnusedTokenEnv {
    fn note(&self) {
        note_once(
            &self.workspace,
            &self.name,
            &format!(
                "xqua sends no token to the remote cache. token_env = {:?} in the xqua.toml in {:?} is not used, because you configured this cache yourself. If it needs a token, set XQUA_REMOTE_TOKEN, or token_env under [remote] in {}",
                self.name, self.workspace, self.config
            ),
        );
    }
}

/// The remote cache that the `xqua.toml` of a workspace names and the user did not
/// allow. It is not used.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnapprovedRemote {
    /// The directory of the `xqua.toml`.
    pub workspace: String,
    pub url: String,
    pub why: String,
    /// The `[[grants]]` entry that would allow it, unless something else has to be
    /// solved first, which `why` names.
    pub entry: Option<String>,
    /// The file for the entry.
    pub config: String,
}

/// What everyone has to know who allows a remote cache.
const REMOTE_WARNING: &str = "Results of this cache are used without running the command, also in your other workspaces. It receives XQUA_REMOTE_TOKEN if that is set, else the token that the entry names; s3 uses your AWS variables, and ssh your ssh identity. With mode \"read-write\" it also receives your results.";

impl UnapprovedRemote {
    fn request(&self) -> String {
        format!(
            "the xqua.toml in {:?} asks for the remote cache {:?}, which is not approved: {}",
            self.workspace, self.url, self.why
        )
    }

    fn how_to_allow(&self) -> String {
        match &self.entry {
            Some(entry) => format!(
                "If you trust this cache, add the entry below to {}. {REMOTE_WARNING}\n\n{entry}",
                self.config
            ),
            None => "Until then no entry can allow it.".to_string(),
        }
    }

    /// The refusal of a command that asks for the remote.
    fn refusal(&self) -> Error {
        Error::operational(
            "grant.not_allowed",
            format!("{}. {}", self.request(), self.how_to_allow()),
        )
    }

    fn note(&self) {
        note_once(
            &self.workspace,
            &self.url,
            &format!(
                "{}. The command goes on without it. {}",
                self.request(),
                self.how_to_allow()
            ),
        );
    }
}

/// Print `text` unless this process did so before for the same workspace and
/// `subject`. `xqua mcp` serves many calls.
fn note_once(workspace: &str, subject: &str, text: &str) {
    static PRINTED: Mutex<BTreeSet<(String, String)>> = Mutex::new(BTreeSet::new());
    let key = (workspace.to_string(), subject.to_string());
    if PRINTED.lock().is_ok_and(|mut printed| printed.insert(key)) {
        eprintln!("note: {text}");
    }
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
    pub require_attestation: bool,
    pub trusted_keys: Vec<(String, [u8; 32])>,
    pub client_config: ClientConfig,
    /// Set when the workspace names a remote that is therefore not used.
    pub unapproved: Option<UnapprovedRemote>,
    /// Said only to who asks for the remote, or when it refuses a request.
    pub unused_token_env: Option<UnusedTokenEnv>,
}

impl ResolvedRemote {
    /// True when a remote URL is configured and mode is not `Off`.
    pub fn is_active(&self) -> bool {
        self.parsed_url.is_some() && self.mode != RemoteMode::Off
    }

    /// The settings as JSON for a native run. Without an active remote they hold no
    /// credentials.
    pub(crate) fn to_native(&self) -> Result<String> {
        let active = self.is_active();
        let client = &self.client_config;
        let secret = |value: &Option<RedactedSecret>| {
            value
                .as_ref()
                .filter(|_| active)
                .map(|secret| secret.expose().to_string())
        };
        let native = NativeRemote {
            url: self
                .parsed_url
                .as_ref()
                .filter(|_| active)
                .map(ToString::to_string),
            mode: self.mode.as_str().to_string(),
            require: self.require,
            source: self.source.to_string(),
            missing_token_env: self.missing_token_env.clone(),
            connect_timeout_secs: self.connect_timeout_secs,
            read_timeout_secs: self.read_timeout_secs,
            request_timeout_secs: self.request_timeout_secs,
            retries: self.retries,
            max_blob_bytes: self.max_blob_bytes,
            max_concurrency: self.max_concurrency,
            require_attestation: self.require_attestation,
            trusted_keys: self
                .trusted_keys
                .iter()
                .map(|(id, key)| (id.clone(), hex_encode(key)))
                .collect(),
            allow_insecure_http: client.allow_insecure_http,
            s3_path_style: client.s3_path_style,
            token: secret(&client.token),
            s3_endpoint: client.s3_endpoint.clone(),
            aws_region: client.aws_region.clone(),
            aws_access_key_id: client.aws_access_key_id.clone().filter(|_| active),
            aws_secret_access_key: secret(&client.aws_secret_access_key),
            aws_session_token: secret(&client.aws_session_token),
            ssh_bin: client.ssh_bin.clone(),
            unapproved: self.unapproved.clone(),
            unused_token_env: self.unused_token_env.clone(),
        };
        serde_json::to_string(&native).map_err(|error| {
            Error::operational(
                "native.remote",
                format!("encoding remote settings: {error}"),
            )
        })
    }

    /// Read what [`ResolvedRemote::to_native`] wrote.
    pub(crate) fn from_native(text: &str) -> Result<Self> {
        // The text can hold a token, so no message repeats it.
        let malformed = || Error::usage("native.bad_prefix", "the remote settings are malformed");
        let native: NativeRemote = serde_json::from_str(text).map_err(|_| malformed())?;
        let trusted_keys = native
            .trusted_keys
            .into_iter()
            .map(|(id, key)| Ok((id, hex_decode_32(&key).map_err(|_| malformed())?)))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            parsed_url: native
                .url
                .map(|url| parse_url(&url, native.allow_insecure_http))
                .transpose()?,
            mode: RemoteMode::parse(&native.mode).ok_or_else(malformed)?,
            require: native.require,
            source: match native.source.as_str() {
                "env" => "env",
                "workspace" => "workspace",
                "config" => "config",
                _ => "none",
            },
            missing_token_env: native.missing_token_env,
            connect_timeout_secs: native.connect_timeout_secs,
            read_timeout_secs: native.read_timeout_secs,
            request_timeout_secs: native.request_timeout_secs,
            retries: native.retries,
            max_blob_bytes: native.max_blob_bytes,
            max_concurrency: native.max_concurrency,
            require_attestation: native.require_attestation,
            trusted_keys,
            client_config: ClientConfig {
                allow_insecure_http: native.allow_insecure_http,
                connect_timeout: Duration::from_secs(native.connect_timeout_secs),
                read_timeout: Duration::from_secs(native.read_timeout_secs),
                request_timeout: Duration::from_secs(native.request_timeout_secs),
                retries: native.retries,
                max_blob_bytes: native.max_blob_bytes,
                max_concurrency: native.max_concurrency as usize,
                s3_path_style: native.s3_path_style,
                token: native.token.and_then(RedactedSecret::new),
                s3_endpoint: native.s3_endpoint,
                aws_region: native.aws_region,
                aws_access_key_id: native.aws_access_key_id,
                aws_secret_access_key: native.aws_secret_access_key.and_then(RedactedSecret::new),
                aws_session_token: native.aws_session_token.and_then(RedactedSecret::new),
                ssh_bin: native.ssh_bin,
            },
            unapproved: native.unapproved,
            unused_token_env: native.unused_token_env,
        })
    }

    /// The settings after `--no-remote` or `--remote-require`.
    fn with_flags(mut self, flags: RemoteFlags) -> Result<Self> {
        if flags.no_remote {
            self.parsed_url = None;
            self.mode = RemoteMode::Off;
            self.require = false;
            self.unapproved = None;
        }
        self.require |= flags.remote_require;
        if self.require {
            self.refuse_unapproved()?;
            if !self.is_active() {
                return Err(not_configured());
            }
        }
        Ok(self)
    }

    /// For a command that needs the remote: another one must not take its place.
    fn refuse_unapproved(&self) -> Result<()> {
        match &self.unapproved {
            Some(unapproved) => Err(unapproved.refusal()),
            None => Ok(()),
        }
    }

    fn note_unused_token(&self) {
        if let Some(unused) = &self.unused_token_env {
            unused.note();
        }
    }

    fn token_configured(&self) -> bool {
        match &self.parsed_url {
            Some(RemoteUrl::S3 { .. }) => {
                self.client_config.aws_access_key_id.is_some()
                    && self.client_config.aws_secret_access_key.is_some()
            }
            Some(RemoteUrl::Gha { .. }) => env_nonempty("ACTIONS_RUNTIME_TOKEN").is_some(),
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
        RemoteUrl::Gha { .. } => "gha",
    }
}

/// The workspace whose `[remote]` counts: that of the active session, else the nearest
/// `xqua.toml`.
pub(crate) fn remote_workspace(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    cwd: &Path,
) -> Result<Option<Workspace>> {
    match context.session_workspace(home, host)? {
        Some(workspace) => Ok(Some(workspace)),
        None => Workspaces::new(home, host).find_nearest(cwd),
    }
}

/// Resolve effective remote configuration following precedence:
/// `--no-remote`/`--remote-require` -> env -> workspace `xqua.toml` -> home `config.toml`.
///
/// A URL in `xqua.toml` counts only if the user allowed it. Otherwise this prints a
/// note and goes on as if there were none, or fails if the remote is required.
pub fn resolve_remote(
    home: &Home,
    host: &Host<'_>,
    context: Option<&Context>,
    cwd: &Path,
    config: &Config,
    flags: RemoteFlags,
) -> Result<ResolvedRemote> {
    let resolved = inspect_remote(home, host, context, cwd, config, flags)?;
    if resolved.require {
        resolved.refuse_unapproved()?;
        resolved.note_unused_token();
    }
    if let Some(unapproved) = &resolved.unapproved
        && crate::native::child().is_none()
    {
        unapproved.note();
    }
    Ok(resolved)
}

/// Like [`resolve_remote`], but leave it to the caller what to do about a remote that
/// is not approved.
fn inspect_remote(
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
    if let Some(child) = crate::native::child() {
        // A task that ran before may have changed the `[remote]` table since.
        let resolved = child.remote.clone().ok_or_else(|| {
            Error::invariant(
                "native.no_remote",
                "this native command was started without remote settings",
            )
        })?;
        return resolved.with_flags(flags);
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
    let env_require_att = parse_env_bool("XQUA_REMOTE_REQUIRE_ATTESTATION");
    let allow_insecure_http = parse_env_bool("XQUA_REMOTE_ALLOW_INSECURE_HTTP")
        .unwrap_or(config.remote_allow_insecure_http);
    let s3_path_style = parse_env_bool("XQUA_S3_PATH_STYLE").unwrap_or(config.remote_s3_path_style);

    let owned;
    let context = match context {
        Some(context) => context,
        None => {
            owned = crate::run::resolve_context(home, host, None, cwd)
                .unwrap_or_else(|_| Context::outside_session(cwd));
            &owned
        }
    };
    let workspace = remote_workspace(home, host, context, cwd)?;
    let ws_remote = workspace.as_ref().map(|workspace| &workspace.remote);
    let ws_mode = ws_remote.and_then(|w| w.mode);
    let off = flags.no_remote || env_mode.or(ws_mode) == Some(RemoteMode::Off);

    let parse = |url: &str| {
        (!flags.no_remote)
            .then(|| parse_url(url, allow_insecure_http))
            .transpose()
    };
    // The URL of the workspace if it counts, with the highest mode it may have. When
    // the remote is off anyway, nothing needs the consent of the user.
    let mut unapproved = None;
    let mut from_workspace = None;
    if env_url.is_none()
        && let Some(workspace) = &workspace
        && let Some(raw) = &workspace.remote.url
    {
        let url = parse(raw)?;
        match &url {
            Some(asked) if !off => {
                match grants::remote_consent(home, host, context, cwd, workspace, asked)? {
                    RemoteDecision::Allowed { write: true } => {
                        from_workspace = Some((url, ws_mode.unwrap_or(RemoteMode::ReadOnly)));
                    }
                    RemoteDecision::Allowed { write: false } => {
                        from_workspace = Some((url, RemoteMode::ReadOnly));
                    }
                    RemoteDecision::NotAllowed { why, entry } => {
                        unapproved = Some(UnapprovedRemote {
                            workspace: workspace.root.to_string_lossy().into_owned(),
                            url: asked.sanitized(),
                            why,
                            entry,
                            config: home.path("config.toml").display().to_string(),
                        });
                    }
                }
            }
            _ => from_workspace = Some((url, RemoteMode::Off)),
        }
    }

    let (parsed_url, source, highest) = if let Some(opt) = env_url {
        let source = if opt.is_some() { "env" } else { "none" };
        let highest = match config.remote_mode {
            RemoteMode::Off => RemoteMode::ReadOnly,
            mode => mode,
        };
        let url = opt.as_deref().map(parse).transpose()?.flatten();
        (url, source, highest)
    } else if let Some((url, highest)) = from_workspace {
        (url, "workspace", highest)
    } else if let Some(url) = config.remote_url.as_deref() {
        (parse(url)?, "config", config.remote_mode)
    } else {
        (None, "none", RemoteMode::Off)
    };

    // The workspace can lower the mode, but not raise it.
    let mode = if parsed_url.is_none() {
        RemoteMode::Off
    } else {
        env_mode.unwrap_or_else(|| ws_mode.map_or(highest, |mode| mode.min(highest)))
    };

    let require = !flags.no_remote && (flags.remote_require || env_require.unwrap_or(false));

    if require && unapproved.is_none() && (parsed_url.is_none() || mode == RemoteMode::Off) {
        return Err(not_configured());
    }

    // The variable that the workspace names is for its own remote, once approved.
    let ws_token_env = ws_remote.and_then(|w| w.token_env.clone());
    let token_env = if source == "workspace" {
        ws_token_env.clone().filter(|_| !off)
    } else {
        config.remote_token_env.clone()
    };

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

    let unused_token_env = ws_token_env
        .filter(|_| {
            matches!(parsed_url, Some(RemoteUrl::Http { .. }))
                && source != "workspace"
                && mode != RemoteMode::Off
                && token.is_none()
                && missing_token_env.is_none()
        })
        .zip(workspace.as_ref())
        .map(|(name, workspace)| UnusedTokenEnv {
            workspace: workspace.root.to_string_lossy().into_owned(),
            name,
            config: home.path("config.toml").display().to_string(),
        });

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

    let trusted_keys = ws_remote
        .map(|w| {
            w.trusted_keys
                .iter()
                .map(|tk| {
                    let pub32 = hex_decode_32(&tk.public).map_err(|_| {
                        Error::invariant(
                            "remote.attestation_invalid",
                            format!("trusted remote key {} public hex is invalid", tk.id),
                        )
                    })?;
                    Ok((tk.id.clone(), pub32))
                })
                .collect::<Result<Vec<_>>>()
        })
        .transpose()?
        .unwrap_or_default();
    let require_attestation =
        env_require_att.unwrap_or_else(|| ws_remote.is_some_and(|w| w.require_attestation));
    if require_attestation && trusted_keys.is_empty() && !flags.no_remote {
        return Err(Error::operational(
            "remote.attestation_no_trusted_keys",
            "remote attestation is required but no [[remote.trusted_keys]] are configured in xqua.toml",
        ));
    }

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
        require_attestation,
        trusted_keys,
        client_config,
        unapproved,
        unused_token_env,
    })
}

fn not_configured() -> Error {
    Error::operational(
        "remote.not_configured",
        "remote CAS is required (--remote-require) but remote URL or mode is not configured",
    )
}

/// Bridge adapter between `xqua_remote::RemoteCas` and `xqua-build` / `xqua-engine`.
pub struct CliRemoteAdapter {
    client: Arc<dyn RemoteCas>,
    mode: RemoteMode,
    require: bool,
    require_attestation: bool,
    trusted_keys: Vec<(String, [u8; 32])>,
    missing_token_env: Option<String>,
    unused_token_env: Option<UnusedTokenEnv>,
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
            require_attestation: resolved.require_attestation,
            trusted_keys: resolved.trusted_keys.clone(),
            missing_token_env: resolved.missing_token_env.clone(),
            unused_token_env: resolved.unused_token_env.clone(),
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

    /// Pass on the answer of the remote. If it asks for a token, say why it got none.
    fn answer<T>(&self, answer: Result<T>) -> Result<T> {
        if let Err(error) = &answer
            && matches!(
                error.code.as_str(),
                "remote.unauthorized" | "remote.forbidden"
            )
            && let Some(unused) = &self.unused_token_env
        {
            unused.note();
        }
        answer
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
        let missing = self.answer(self.client.find_missing(&mapped))?;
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
        self.answer(self.client.get_blob(key))
    }

    fn put_blob(&self, key: &BlobKey, bytes: &[u8]) -> Result<()> {
        self.check_token_env()?;
        self.answer(self.client.put_blob(key, bytes))
    }

    fn get_tree(&self, key: &TreeHash) -> Result<Option<Vec<u8>>> {
        self.check_token_env()?;
        self.answer(self.client.get_tree(key))
    }

    fn put_tree(&self, key: &TreeHash, bytes: &[u8]) -> Result<()> {
        self.check_token_env()?;
        self.answer(self.client.put_tree(key, bytes))
    }

    fn get_record(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.check_token_env()?;
        let Some(payload) = self.answer(self.client.get_record(key))? else {
            return Ok(None);
        };
        let normalized = if self.require_attestation {
            verify_record_attestation(key, &payload, &self.trusted_keys)?
        } else {
            strip_record_attestation(&payload)?
        };
        Ok(Some(normalized))
    }

    fn put_record(&self, key: &str, payload: &[u8]) -> Result<()> {
        self.check_token_env()?;
        self.answer(self.client.put_record(key, payload))
    }

    fn replace_record(&self, key: &str, payload: &[u8]) -> Result<bool> {
        self.check_token_env()?;
        // ceiling: a signed record is kept, because this push is unsigned and
        // clients that require attestation would fail on it instead of missing,
        // revisit: when the automatic push can sign.
        if let Some(existing) = self.answer(self.client.get_record(key))?
            && existing != strip_record_attestation(&existing)?
        {
            return Ok(false);
        }
        self.answer(self.client.put_record(key, payload))?;
        Ok(true)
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
        let missing = self.answer(self.client.find_missing(&refs))?;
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
        let missing = self.answer(self.client.find_missing(&refs))?;
        missing
            .into_iter()
            .filter(|r| r.kind == ObjectKind::Tree)
            .map(|r| TreeHash::parse(r.key))
            .collect()
    }

    fn get_blob(&self, key: &BlobKey) -> Result<Option<Vec<u8>>> {
        self.check_token_env()?;
        self.answer(self.client.get_blob(key))
    }

    fn put_blob(&self, key: &BlobKey, bytes: &[u8]) -> Result<()> {
        self.check_token_env()?;
        self.answer(self.client.put_blob(key, bytes))
    }

    fn get_tree(&self, key: &TreeHash) -> Result<Option<Vec<u8>>> {
        self.check_token_env()?;
        self.answer(self.client.get_tree(key))
    }

    fn put_tree(&self, key: &TreeHash, bytes: &[u8]) -> Result<()> {
        self.check_token_env()?;
        self.answer(self.client.put_tree(key, bytes))
    }

    fn list_shared(&self, kind: RemoteSharedKind, pre: &str) -> Result<Vec<String>> {
        self.check_token_env()?;
        self.answer(self.client.list_shared(to_shared_kind(kind), pre))
    }

    fn get_shared(
        &self,
        kind: RemoteSharedKind,
        pre: &str,
        key: &str,
    ) -> Result<Option<RemoteSharedEnvelope>> {
        self.check_token_env()?;
        let Some(env) = self.answer(self.client.get_shared(to_shared_kind(kind), pre, key))? else {
            return Ok(None);
        };
        if self.require_attestation {
            verify_shared_attestation(&env, &self.trusted_keys)?;
        }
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
            attestation: None,
        };
        self.answer(self.client.put_shared(&wire))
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
    let resolved = match inspect_remote(home, host, None, &cwd_buf, config, RemoteFlags::default())
    {
        Ok(resolved) => resolved,
        Err(err) => return (false, format!("{}: {}", err.code, err.message)),
    };
    let unapproved = resolved.unapproved.clone();
    let (ok, detail) = check_health(resolved);
    match unapproved {
        Some(unapproved) => (ok, format!("{detail}; {}", unapproved.request())),
        None => (ok, detail),
    }
}

fn check_health(mut resolved: ResolvedRemote) -> (bool, String) {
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
    let inspect = || inspect_remote(home, host, None, &cwd, &config, RemoteFlags::default());
    let resolve = || -> Result<ResolvedRemote> {
        let resolved = inspect()?;
        resolved.refuse_unapproved()?;
        resolved.note_unused_token();
        Ok(resolved)
    };

    match &args.cmd {
        RemoteCmd::Status { .. } => run_status(&inspect()?).map(RemoteResult::Output),
        RemoteCmd::Test { .. } => run_test(host, &resolve()?).map(RemoteResult::Output),
        RemoteCmd::Push {
            key,
            blob,
            shared,
            all,
            sign_key,
            ..
        } => run_push(
            home,
            host,
            &resolve()?,
            key.as_deref(),
            blob.as_deref(),
            *shared,
            *all,
            sign_key.as_deref(),
        )
        .map(RemoteResult::Output),
        RemoteCmd::Pull {
            key, blob, shared, ..
        } => run_pull(
            home,
            host,
            &resolve()?,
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
            home,
            host,
            &cwd,
            &resolve()?,
            out,
            *timeout,
            sandbox,
            read_patch,
            env,
            *json,
            cmd,
        ),
        RemoteCmd::Bridge(args) => run_bridge(home, host, &cwd, BridgeRequest::from_bridge(args)),
        RemoteCmd::Wsl(args) => run_bridge(
            home,
            host,
            &cwd,
            BridgeRequest::from_shortcut(BridgePin::Wsl, args),
        ),
        RemoteCmd::Win(args) => run_bridge(
            home,
            host,
            &cwd,
            BridgeRequest::from_shortcut(BridgePin::Windows, args),
        ),
    }
}

/// Tell a reader of JSON or an MCP client, who sees no note, what is not approved.
pub(crate) fn insert_unapproved(data: &mut Value, unapproved: Option<&UnapprovedRemote>) {
    if let (Some(map), Some(unapproved)) = (data.as_object_mut(), unapproved) {
        map.insert("remote_unapproved".to_string(), json!(unapproved));
    }
}

fn run_status(resolved: &ResolvedRemote) -> Result<Output> {
    let url = resolved.parsed_url.as_ref().map(|u| u.sanitized());
    let transport = resolved.parsed_url.as_ref().map(transport_label);
    let mut data = json!({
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
    resolved.note_unused_token();
    let mut human = match url {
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
    insert_unapproved(&mut data, resolved.unapproved.as_ref());
    if let Some(unapproved) = &resolved.unapproved {
        human.push_str(&format!(
            "\n{}. {}",
            unapproved.request(),
            unapproved.how_to_allow()
        ));
    }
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
    /// Portable `TestResultRecord` uploads included in `records_pushed`.
    test_records_pushed: u64,
    shared_pushed: usize,
    skipped_existing: usize,
    /// Records whose read patch is not in the local CAS.
    skipped_missing: usize,
    bytes_up: u64,
}

#[allow(clippy::too_many_arguments)]
fn run_push(
    home: &Home,
    host: &Host<'_>,
    resolved: &ResolvedRemote,
    key: Option<&str>,
    blob: Option<&str>,
    shared: bool,
    all: bool,
    sign_key: Option<&str>,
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
    let env_sign_key = env_nonempty("XQUA_REMOTE_SIGN_KEY");
    let effective_sign_key = sign_key.or(env_sign_key.as_deref());
    let key_store = effective_sign_key.map(|_| KeyStore::new(home, host));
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
        push_cas_record(
            &cas,
            client.as_ref(),
            &record,
            &mut stats,
            key_store.as_ref().zip(effective_sign_key),
        )?;
    }

    if all {
        let (records, skipped) = list_exited_zero_records(home, host, &cas)?;
        stats.skipped_missing += skipped;
        for rec in records {
            push_cas_record(
                &cas,
                client.as_ref(),
                &rec,
                &mut stats,
                key_store.as_ref().zip(effective_sign_key),
            )?;
        }
    }

    if shared || all {
        let items = list_entries_for_push(home)?;
        for item in items {
            push_shared_item(
                client.as_ref(),
                item,
                &mut stats,
                key_store.as_ref().zip(effective_sign_key),
            )?;
        }
    }

    let url = client.sanitized_url();
    let mut data = json!({
        "url": url,
        "blobs_pushed": stats.blobs_pushed,
        "trees_pushed": stats.trees_pushed,
        "records_pushed": stats.records_pushed,
        "test_records_pushed": stats.test_records_pushed,
        "shared_pushed": stats.shared_pushed,
        "skipped_existing": stats.skipped_existing,
        "skipped_missing": stats.skipped_missing,
        "bytes_up": stats.bytes_up,
    });
    if let Some(kid) = effective_sign_key
        && let Some(map) = data.as_object_mut()
    {
        map.insert("signed_by".to_string(), json!(kid));
    }
    let human = format!(
        "pushed url={} blobs={} trees={} records={} shared={} skipped={} bytes={}",
        url,
        stats.blobs_pushed,
        stats.trees_pushed,
        stats.records_pushed,
        stats.shared_pushed,
        stats.skipped_existing + stats.skipped_missing,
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
    signer: Option<(&KeyStore<'_>, &str)>,
) -> Result<()> {
    match record {
        CasRecord::Action(action) => push_action_record(cas, client, action, stats, signer),
        CasRecord::Test(test) => push_test_result_record(cas, client, test, stats, signer),
    }
}

/// True when the record vouches for absolute paths of this machine.
fn has_external_reads(cas: &Cas<'_>, record: &TestResultRecord) -> Result<bool> {
    let blob = cas.get_blob(&BlobKey::parse(record.read_patch_blob.clone())?)?;
    Ok(serde_json::from_slice::<ReadPatch>(&blob).is_ok_and(|patch| patch.has_external_reads()))
}

/// True when the record of a native engine unit holds only for one root on this
/// machine. Records of tasks name absolute paths too, but stay portable.
fn is_root_bound(cas: &Cas<'_>, record: &ResultRecord) -> Result<bool> {
    if record.read_patch_blob.is_empty() {
        return Ok(false);
    }
    let blob = cas.get_blob(&BlobKey::parse(record.read_patch_blob.clone())?)?;
    Ok(is_root_bound_patch(&blob))
}

fn is_root_bound_patch(blob: &[u8]) -> bool {
    serde_json::from_slice::<ReadPatch>(blob).is_ok_and(|patch| patch.is_root_bound())
}

fn push_test_result_record(
    cas: &Cas<'_>,
    client: &dyn RemoteCas,
    record: &TestResultRecord,
    stats: &mut PushStats,
    signer: Option<(&KeyStore<'_>, &str)>,
) -> Result<()> {
    record.validate(&record.key, "result.corrupt")?;
    if record.replay_scope != "portable" || has_external_reads(cas, record)? {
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
        let mut payload = canonical_json(record)?;
        if let Some((ks, key_id)) = signer {
            let msg = record_attestation_payload(&record.key, &payload)?;
            let signature = ks.sign_payload(key_id, &msg)?;
            payload = attach_record_attestation(
                &record.key,
                &payload,
                &RemoteAttestation {
                    key_id: key_id.to_string(),
                    signature,
                },
            )?;
        }
        client.put_record(&record.key, &payload)?;
        stats.records_pushed += 1;
        stats.test_records_pushed = stats.test_records_pushed.saturating_add(1);
        stats.bytes_up = stats.bytes_up.saturating_add(payload.len() as u64);
    }
    Ok(())
}

fn push_action_record(
    cas: &Cas<'_>,
    client: &dyn RemoteCas,
    record: &ResultRecord,
    stats: &mut PushStats,
    signer: Option<(&KeyStore<'_>, &str)>,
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
    if is_root_bound(cas, record)? {
        return Err(Error::operational(
            "remote.push_non_portable",
            format!("refusing to push non-portable action record {}", record.key),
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
        let mut payload = canonical_json(record)?;
        if let Some((ks, key_id)) = signer {
            let msg = record_attestation_payload(&record.key, &payload)?;
            let signature = ks.sign_payload(key_id, &msg)?;
            payload = attach_record_attestation(
                &record.key,
                &payload,
                &RemoteAttestation {
                    key_id: key_id.to_string(),
                    signature,
                },
            )?;
        }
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
    signer: Option<(&KeyStore<'_>, &str)>,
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

    let mut wire = SharedUnitEnvelope {
        v: item.envelope.v,
        kind: to_shared_kind(item.envelope.kind),
        pre: item.envelope.pre,
        key: item.envelope.key,
        entry: item.envelope.entry,
        out_dir_tree: item.envelope.out_dir_tree,
        blobs: item.envelope.blobs,
        digest: item.envelope.digest,
        attestation: None,
    };
    if let Some((ks, key_id)) = signer {
        let msg = shared_attestation_payload(&wire);
        let signature = ks.sign_payload(key_id, &msg)?;
        wire.attestation = Some(RemoteAttestation {
            key_id: key_id.to_string(),
            signature,
        });
    }
    let env_bytes = serde_json::to_vec(&wire)
        .map(|v| v.len() as u64)
        .unwrap_or(0);
    client.put_shared(&wire)?;
    stats.shared_pushed += 1;
    stats.bytes_up = stats.bytes_up.saturating_add(env_bytes);
    Ok(())
}

/// The records that `push --all` sends, and how many it leaves out because
/// nothing can tell what they read.
fn list_exited_zero_records(
    home: &Home,
    host: &Host<'_>,
    cas: &Cas<'_>,
) -> Result<(Vec<CasRecord>, usize)> {
    let index_root = home.path("cas/packs/index");
    let mut keys = Vec::new();
    let buckets = match host.fs.read_dir(&index_root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), 0)),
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
    let mut skipped = 0;
    for key in keys {
        let Ok(bytes) = cas.get_record(&key) else {
            continue;
        };
        let Ok(record) = decode_cas_record(&key, &bytes, "result.corrupt") else {
            continue;
        };
        let stays_local = match &record {
            CasRecord::Action(record)
                if matches!(record.outcome, ProcessOutcome::Exited { exit: 0 }) =>
            {
                is_root_bound(cas, record)
            }
            CasRecord::Test(record) if record.replay_scope == "portable" => {
                has_external_reads(cas, record)
            }
            _ => continue,
        };
        match stays_local {
            Ok(true) => {}
            Ok(false) => records.push(record),
            Err(err) if err.code == "cas.missing" => skipped += 1,
            Err(err) => return Err(err),
        }
    }
    Ok((records, skipped))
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
        let raw_payload = client.get_record(record_key)?.ok_or_else(|| {
            Error::operational(
                "remote.not_found",
                format!("remote record {record_key} not found"),
            )
        })?;
        let _ = validate_record_payload(record_key, &raw_payload, None)?;
        let payload = if resolved.require_attestation {
            verify_record_attestation(record_key, &raw_payload, &resolved.trusted_keys)?
        } else {
            strip_record_attestation(&raw_payload)?
        };
        let mut bytes_down = raw_payload.len() as u64;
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
                    let fetched =
                        fetch_and_verify_blob(&cas, client.as_ref(), &blob_key, &mut bytes_down)?;
                    if *blob_str == record.read_patch_blob
                        && match &fetched {
                            Some(bytes) => is_root_bound_patch(bytes),
                            None => is_root_bound(&cas, &record)?,
                        }
                    {
                        return Err(Error::operational(
                            "remote.pull_non_portable",
                            format!("refusing to pull non-portable action record {record_key}"),
                        ));
                    }
                    blobs_to_commit.extend(fetched);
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
        if resolved.require_attestation {
            verify_shared_attestation(&env, &resolved.trusted_keys)?;
        }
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
        let mode = mode_or(host.fs, &out.dst, if out.exec { 0o755 } else { 0o644 });
        host.fs
            .write_below(Some(cwd), &out.dst, &out.bytes, mode)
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

#[derive(Clone, Copy, Debug)]
enum BridgePin {
    Wsl,
    Windows,
}

#[derive(Clone, Copy, Debug)]
enum TargetChoice {
    Auto,
    Wsl,
    Windows,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BridgeTransport {
    Auto,
    Vsock,
    Stdio,
}

struct BridgeRequest {
    bad_target: Option<String>,
    choice: TargetChoice,
    distro: Option<String>,
    transport: String,
    out: Vec<String>,
    env: Vec<String>,
    timeout: Option<u64>,
    lock_timeout: Option<u64>,
    clean: bool,
    status: bool,
    stop: bool,
    json: bool,
    cmd: Vec<String>,
}

impl BridgeRequest {
    fn from_bridge(args: &BridgeArgs) -> Self {
        let bad_target = match args.target.as_str() {
            "auto" | "wsl" | "windows" => None,
            _ => Some(args.target.clone()),
        };
        let choice = match args.target.as_str() {
            "wsl" => TargetChoice::Wsl,
            "windows" => TargetChoice::Windows,
            _ => TargetChoice::Auto,
        };
        Self {
            bad_target,
            choice,
            distro: args.distro.clone(),
            transport: args.transport.clone(),
            out: args.out.clone(),
            env: args.env.clone(),
            timeout: args.timeout,
            lock_timeout: args.lock_timeout,
            clean: args.clean,
            status: args.status,
            stop: args.stop,
            json: args.json,
            cmd: args.cmd.clone(),
        }
    }

    fn from_shortcut(pin: BridgePin, args: &BridgeShortcutArgs) -> Self {
        Self {
            bad_target: None,
            choice: match pin {
                BridgePin::Wsl => TargetChoice::Wsl,
                BridgePin::Windows => TargetChoice::Windows,
            },
            distro: args.distro.clone(),
            transport: args.transport.clone(),
            out: args.out.clone(),
            env: args.env.clone(),
            timeout: args.timeout,
            lock_timeout: args.lock_timeout,
            clean: args.clean,
            status: args.status,
            stop: args.stop,
            json: args.json,
            cmd: args.cmd.clone(),
        }
    }
}

#[derive(Clone, Debug)]
enum BridgeDest {
    Wsl { distro: Option<String> },
    Windows,
}

impl BridgeDest {
    fn label(&self) -> &'static str {
        match self {
            BridgeDest::Wsl { .. } => "wsl",
            BridgeDest::Windows => "windows",
        }
    }

    fn distro(&self) -> Option<&str> {
        match self {
            BridgeDest::Wsl { distro } => distro.as_deref(),
            BridgeDest::Windows => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BridgeCache {
    v: u32,
    target: String,
    #[serde(default)]
    distro: Option<String>,
    vm_id: String,
    port: u32,
    pid: u32,
    daemon_version: String,
    nonce: String,
}

fn run_bridge(
    home: &Home,
    host: &Host<'_>,
    cwd: &Path,
    request: BridgeRequest,
) -> Result<RemoteResult> {
    if let Some(target) = &request.bad_target {
        return Err(Error::usage(
            "bridge.bad_args",
            format!("invalid --target {target:?}; expected auto, wsl, or windows"),
        ));
    }
    let transport = parse_bridge_transport(&request.transport)?;
    if request.status && request.stop {
        return Err(Error::usage(
            "bridge.bad_args",
            "--status cannot be combined with --stop",
        ));
    }
    if (request.status || request.stop) && !request.cmd.is_empty() {
        return Err(Error::usage(
            "bridge.bad_args",
            "--status and --stop cannot be combined with a command",
        ));
    }
    if !request.status && !request.stop && (request.cmd.is_empty() || request.cmd[0].is_empty()) {
        return Err(Error::usage(
            "bridge.bad_args",
            "command is required unless --status or --stop is set",
        ));
    }
    if let Some(timeout) = request.timeout
        && !(1..=3600).contains(&timeout)
    {
        return Err(Error::usage(
            "bridge.bad_args",
            format!("--timeout {timeout} must be between 1 and 3600"),
        ));
    }
    let dest = resolve_bridge_dest(request.choice, request.distro.clone())?;
    if request.status {
        return bridge_status(home, host, &dest, transport);
    }
    if request.stop {
        return bridge_stop(home, host, &dest, transport);
    }
    validate_bridge_command(&request)?;
    let canonical = host
        .fs
        .canonicalize(cwd)
        .map_err(|err| Error::from_io("bridge.snapshot", err))?;
    let origin = canonical
        .to_str()
        .ok_or_else(|| Error::usage("bridge.bad_args", "workspace path is not valid UTF-8"))?;
    let ws_key = bridge_ws_key(&dest, origin);
    let mut opened = open_bridge_session(home, host, &dest, transport)?;
    let lock_timeout = request.lock_timeout.unwrap_or(120);
    let snapshot = bridge_snapshot(
        home,
        host,
        cwd,
        &mut opened.client,
        &ws_key,
        origin,
        request.clean,
        lock_timeout,
    )?;
    let spec = xqua_remote::bridge::BridgeExecSpec {
        ws_key: ws_key.clone(),
        argv: request.cmd.clone(),
        env: bridge_env_map(&request.env)?,
        rel_cwd: ".".to_string(),
        timeout_secs: request
            .timeout
            .unwrap_or(xqua_remote::bridge::DEFAULT_BRIDGE_EXEC_TIMEOUT_SECS),
        lock_timeout_secs: lock_timeout,
        outputs: request.out.clone(),
    };
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let capture = request.json;
    let result = opened.client.exec_streaming(
        &spec,
        &mut |bytes| {
            if capture {
                stdout_buf.extend_from_slice(bytes);
            } else {
                let mut out = io::stdout().lock();
                let _ = out.write_all(bytes);
                let _ = out.flush();
            }
            Ok(())
        },
        &mut |bytes| {
            if capture {
                stderr_buf.extend_from_slice(bytes);
            } else {
                let mut err = io::stderr().lock();
                let _ = err.write_all(bytes);
                let _ = err.flush();
            }
            Ok(())
        },
    )?;
    let outputs_written = pull_bridge_outputs(host, cwd, &mut opened.client, &result.outputs)?;
    let data = json!({
        "target": dest.label(),
        "distro": dest.distro(),
        "transport": opened.transport,
        "rebootstrap": opened.rebootstrap,
        "ws_key": ws_key,
        "tree_hash": snapshot.tree_hash,
        "exit_code": result.exit_code,
        "outputs_written": outputs_written,
        "blobs_uploaded": snapshot.blobs_uploaded,
        "blobs_skipped": snapshot.blobs_skipped,
        "bytes_up": snapshot.bytes_up,
        "stdout": String::from_utf8_lossy(&stdout_buf),
        "stderr": String::from_utf8_lossy(&stderr_buf),
    });
    let human = format!(
        "bridge target={} exit={} outputs={} blobs_up={} blobs_skipped={}",
        dest.label(),
        result.exit_code,
        outputs_written,
        snapshot.blobs_uploaded,
        snapshot.blobs_skipped
    );
    Ok(RemoteResult::Exit {
        data,
        human,
        exit: result.exit_code,
    })
}

fn parse_bridge_transport(text: &str) -> Result<BridgeTransport> {
    match text {
        "auto" => Ok(BridgeTransport::Auto),
        "vsock" => Ok(BridgeTransport::Vsock),
        "stdio" => Ok(BridgeTransport::Stdio),
        _ => Err(Error::usage(
            "bridge.bad_args",
            format!("invalid --transport {text:?}; expected auto, vsock, or stdio"),
        )),
    }
}

fn resolve_bridge_dest(choice: TargetChoice, distro: Option<String>) -> Result<BridgeDest> {
    match choice {
        TargetChoice::Auto if cfg!(windows) => Ok(BridgeDest::Wsl { distro }),
        TargetChoice::Auto if cfg!(target_os = "linux") && wsl_interop_present() => {
            if distro.is_some() {
                return Err(Error::usage(
                    "bridge.bad_args",
                    "--distro cannot be combined with --target windows",
                ));
            }
            Ok(BridgeDest::Windows)
        }
        TargetChoice::Wsl if cfg!(windows) || bridge_loopback().is_some() => {
            Ok(BridgeDest::Wsl { distro })
        }
        TargetChoice::Windows if distro.is_some() => Err(Error::usage(
            "bridge.bad_args",
            "--distro cannot be combined with --target windows",
        )),
        TargetChoice::Windows if cfg!(target_os = "linux") && wsl_interop_present() => {
            Ok(BridgeDest::Windows)
        }
        TargetChoice::Wsl => Err(Error::operational(
            "bridge.unsupported_host",
            "--target wsl requires a Windows host",
        )),
        TargetChoice::Windows | TargetChoice::Auto => Err(Error::operational(
            "bridge.unsupported_host",
            "bridge requires Windows targeting WSL2, or WSL2 targeting Windows",
        )),
    }
}

fn wsl_interop_present() -> bool {
    if std::env::var_os("WSL_DISTRO_NAME").is_some() || std::env::var_os("WSL_INTEROP").is_some() {
        return true;
    }
    let dir = Path::new("/proc/sys/fs/binfmt_misc");
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with("WSLInterop")
            {
                return true;
            }
        }
    }
    false
}

fn validate_bridge_command(request: &BridgeRequest) -> Result<()> {
    if request.cmd.len() > MAX_EXEC_ARGV || request.cmd.iter().any(|arg| arg.is_empty()) {
        return Err(Error::operational(
            "bridge.limit_exceeded",
            format!("command must have 1..={MAX_EXEC_ARGV} non-empty arguments"),
        ));
    }
    let mut argv_bytes = 0usize;
    for arg in &request.cmd {
        if arg.contains('\0') {
            return Err(Error::usage(
                "bridge.bad_args",
                "command argument contains NUL byte",
            ));
        }
        argv_bytes = argv_bytes.saturating_add(arg.len());
        if argv_bytes > MAX_EXEC_ARGV_BYTES {
            return Err(Error::operational(
                "bridge.limit_exceeded",
                "command arguments exceed 64 KiB cap",
            ));
        }
    }
    if request.out.len() > MAX_EXEC_OUTPUTS {
        return Err(Error::operational(
            "bridge.limit_exceeded",
            format!("--out exceeds {MAX_EXEC_OUTPUTS} paths"),
        ));
    }
    let mut seen = BTreeSet::new();
    for out in &request.out {
        validate_tree_entry_path(out).map_err(|why| {
            Error::invariant(
                "bridge.path_escape",
                format!("invalid --out {out:?}: {why}"),
            )
        })?;
        if !seen.insert(out.clone()) {
            return Err(Error::usage(
                "bridge.bad_args",
                format!("duplicate --out {out:?}"),
            ));
        }
    }
    if request.env.len() > MAX_EXEC_ENV_VARS {
        return Err(Error::operational(
            "bridge.limit_exceeded",
            format!("--env exceeds {MAX_EXEC_ENV_VARS} variables"),
        ));
    }
    Ok(())
}

fn bridge_env_map(pairs: &[String]) -> Result<BTreeMap<String, String>> {
    let mut env = BTreeMap::new();
    let mut env_bytes = 0usize;
    for pair in pairs {
        let Some((key, val)) = pair.split_once('=') else {
            return Err(Error::usage(
                "bridge.bad_args",
                format!("invalid --env {pair:?}; expected KEY=VAL"),
            ));
        };
        validate_exec_env_pair(key, val)
            .map_err(|err| Error::usage("bridge.bad_args", err.message))?;
        env_bytes = env_bytes
            .saturating_add(key.len())
            .saturating_add(val.len());
        if env_bytes > MAX_EXEC_ENV_BYTES {
            return Err(Error::operational(
                "bridge.limit_exceeded",
                "--env exceeds 64 KiB byte cap",
            ));
        }
        env.insert(key.to_string(), val.to_string());
    }
    Ok(env)
}

fn bridge_ws_key(dest: &BridgeDest, origin: &str) -> String {
    let (os_name, distro) = match dest {
        BridgeDest::Wsl { distro } => ("linux", distro.as_deref().unwrap_or("")),
        BridgeDest::Windows => ("windows", ""),
    };
    hex_encode(&hash(
        DOMAIN_BRIDGE_WS,
        &[os_name.as_bytes(), distro.as_bytes(), origin.as_bytes()],
    ))
}

fn bridge_cache_path(home: &Home, dest: &BridgeDest) -> PathBuf {
    let target = match dest {
        BridgeDest::Windows => "windows".to_string(),
        BridgeDest::Wsl { distro: None } => "wsl-default".to_string(),
        BridgeDest::Wsl { distro: Some(name) } => {
            let digest = hex_trunc(&hash(DOMAIN_BRIDGE_WS, &[name.as_bytes()]), 8);
            format!("wsl-{digest}")
        }
    };
    home.path(xqua_os::bridge_cache_path(&target))
}

fn load_bridge_cache(host: &Host<'_>, path: &Path) -> Option<BridgeCache> {
    let bytes = host.fs.read(path).ok()?;
    let cache: BridgeCache = serde_json::from_slice(&bytes).ok()?;
    if cache.v != 1 || cache.port == 0 || cache.nonce.len() != 64 {
        None
    } else {
        Some(cache)
    }
}

fn write_bridge_cache(
    host: &Host<'_>,
    home: &Home,
    path: &Path,
    cache: &BridgeCache,
) -> Result<()> {
    let mut bytes = serde_json::to_vec(cache).expect("encode bridge cache");
    bytes.push(b'\n');
    let io = |err| Error::from_io("bridge.state_write", err);
    // The old file can hold the nonce of a bridge that still runs.
    xqua_os::erase_private_file(path).map_err(io)?;
    atomic_write(host.fs, &home.cas_tmp(), path, &bytes, FileMode::Private).map_err(io)?;
    // A sandboxed process may read this home, so do not keep the nonce in it.
    if xqua_os::home_exposed(home.root()) {
        xqua_os::erase_private_file(path).map_err(io)?;
    }
    Ok(())
}

fn bridge_status(
    home: &Home,
    host: &Host<'_>,
    dest: &BridgeDest,
    transport: BridgeTransport,
) -> Result<RemoteResult> {
    if transport == BridgeTransport::Stdio {
        let data = json!({
            "running": false,
            "target": dest.label(),
            "transport": "stdio",
        });
        return Ok(RemoteResult::Output(Output::new(
            data,
            format!(
                "bridge target={} running=false transport=stdio",
                dest.label()
            ),
        )));
    }
    let path = bridge_cache_path(home, dest);
    let running = load_bridge_cache(host, &path).and_then(|cache| {
        let mut client = dial_bridge(dest, &cache).ok()?;
        let status = client.session_status().ok()?;
        Some((cache, status))
    });
    let data = match running {
        Some((cache, status)) => json!({
            "running": true,
            "target": dest.label(),
            "transport": "vsock",
            "port": cache.port,
            "pid": cache.pid,
            "daemon_version": status.server_version,
            "active_conns": status.active_conns,
            "active_execs": status.active_execs,
            "idle_timeout_secs": xqua_remote::bridge::DEFAULT_BRIDGE_IDLE_TIMEOUT_SECS,
        }),
        None => json!({
            "running": false,
            "target": dest.label(),
            "transport": "vsock",
        }),
    };
    let human = format!(
        "bridge target={} running={} transport={}",
        dest.label(),
        data.get("running")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        data.get("transport")
            .and_then(|v| v.as_str())
            .unwrap_or("vsock")
    );
    Ok(RemoteResult::Output(Output::new(data, human)))
}

fn bridge_stop(
    home: &Home,
    host: &Host<'_>,
    dest: &BridgeDest,
    transport: BridgeTransport,
) -> Result<RemoteResult> {
    let path = bridge_cache_path(home, dest);
    if transport != BridgeTransport::Stdio
        && let Some(cache) = load_bridge_cache(host, &path)
        && let Ok(mut client) = dial_bridge(dest, &cache)
    {
        client.shutdown(false, true)?;
    }
    xqua_os::erase_private_file(&path).map_err(|err| Error::from_io("bridge.state_write", err))?;
    Ok(RemoteResult::Output(Output::new(
        json!({
            "running": false,
            "target": dest.label(),
            "stopped": true,
        }),
        format!("bridge target={} stopped", dest.label()),
    )))
}

struct StdioBridge {
    client: xqua_remote::bridge::BridgeClient<BufReader<ChildStdout>, ChildStdin>,
    child: xqua_os::PipedChild,
}

impl Drop for StdioBridge {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

enum LiveBridge {
    Vsock(xqua_remote::bridge::BridgeClient<BufReader<xqua_os::VsockStream>, xqua_os::VsockStream>),
    Stdio(StdioBridge),
}

impl LiveBridge {
    fn exec_streaming(
        &mut self,
        spec: &xqua_remote::bridge::BridgeExecSpec,
        on_stdout: &mut dyn FnMut(&[u8]) -> Result<()>,
        on_stderr: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<xqua_remote::bridge::BridgeExecOutcome> {
        match self {
            Self::Vsock(client) => client.exec_streaming(spec, on_stdout, on_stderr),
            Self::Stdio(stdio) => stdio.client.exec_streaming(spec, on_stdout, on_stderr),
        }
    }

    fn session_status(&mut self) -> Result<xqua_remote::bridge::BridgeResponse> {
        match self {
            Self::Vsock(client) => client.session_status(),
            Self::Stdio(stdio) => stdio.client.session_status(),
        }
    }

    fn shutdown(
        &mut self,
        if_idle: bool,
        reclaim_workspaces: bool,
    ) -> Result<xqua_remote::bridge::BridgeResponse> {
        match self {
            Self::Vsock(client) => client.shutdown(if_idle, reclaim_workspaces),
            Self::Stdio(stdio) => stdio.client.shutdown(if_idle, reclaim_workspaces),
        }
    }

    fn has_blobs(&mut self, keys: &[String]) -> Result<Vec<String>> {
        match self {
            Self::Vsock(client) => client.has_blobs(keys),
            Self::Stdio(stdio) => stdio.client.has_blobs(keys),
        }
    }

    fn put_blob(&mut self, key: &str, bytes: &[u8]) -> Result<()> {
        match self {
            Self::Vsock(client) => client.put_blob(key, bytes),
            Self::Stdio(stdio) => stdio.client.put_blob(key, bytes),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn materialize(
        &mut self,
        ws_key: &str,
        tree_hash: &str,
        origin: &str,
        manifest: &[u8],
        lock_timeout_secs: u64,
        clean: bool,
    ) -> Result<()> {
        match self {
            Self::Vsock(client) => materialize_request(
                client,
                ws_key,
                tree_hash,
                origin,
                manifest,
                lock_timeout_secs,
                clean,
            ),
            Self::Stdio(stdio) => materialize_request(
                &mut stdio.client,
                ws_key,
                tree_hash,
                origin,
                manifest,
                lock_timeout_secs,
                clean,
            ),
        }
    }

    fn get_blob(&mut self, key: &str) -> Result<Option<Vec<u8>>> {
        match self {
            Self::Vsock(client) => client.get_blob(key),
            Self::Stdio(stdio) => stdio.client.get_blob(key),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn materialize_request<R: BufRead, W: Write>(
    client: &mut xqua_remote::bridge::BridgeClient<R, W>,
    ws_key: &str,
    tree_hash: &str,
    origin: &str,
    manifest: &[u8],
    lock_timeout_secs: u64,
    clean: bool,
) -> Result<()> {
    client.materialize(
        ws_key,
        tree_hash,
        origin,
        manifest,
        lock_timeout_secs,
        clean,
    )
}

struct OpenedBridge {
    client: LiveBridge,
    transport: &'static str,
    rebootstrap: bool,
}

fn open_bridge_session(
    home: &Home,
    host: &Host<'_>,
    dest: &BridgeDest,
    transport: BridgeTransport,
) -> Result<OpenedBridge> {
    if transport == BridgeTransport::Stdio {
        return Ok(OpenedBridge {
            client: spawn_stdio_client(dest)?,
            transport: "stdio",
            rebootstrap: false,
        });
    }
    let vm_id = match query_vm_id(dest) {
        Ok(vm_id) => vm_id,
        Err(err)
            if transport == BridgeTransport::Auto && err.code == "bridge.vm_id_unavailable" =>
        {
            return Ok(OpenedBridge {
                client: spawn_stdio_client(dest)?,
                transport: "stdio",
                rebootstrap: false,
            });
        }
        Err(err) => return Err(err),
    };
    let path = bridge_cache_path(home, dest);
    let cached = load_bridge_cache(host, &path);
    let version = env!("CARGO_PKG_VERSION");
    let fresh = cached.as_ref().is_some_and(|cache| {
        cache.vm_id == vm_id && cache.daemon_version == version && cache.target == dest.label()
    });
    if fresh && let Some(cache) = cached.as_ref() {
        match dial_bridge(dest, cache) {
            Ok(client) => {
                return Ok(OpenedBridge {
                    client,
                    transport: "vsock",
                    rebootstrap: false,
                });
            }
            Err(err) if bridge_should_fallback(&err) && transport == BridgeTransport::Auto => {
                return Ok(OpenedBridge {
                    client: spawn_stdio_client(dest)?,
                    transport: "stdio",
                    rebootstrap: false,
                });
            }
            Err(err) if bridge_should_fallback(&err) => return Err(err),
            Err(err) if err.code != "bridge.auth_failed" && err.code != "bridge.timeout" => {
                return Err(err);
            }
            Err(_) => {}
        }
    } else if let Some(cache) = cached.as_ref() {
        best_effort_idle_shutdown(dest, cache);
    }
    let ready = match bootstrap_bridge(dest) {
        Ok(ready) => ready,
        Err(err) if bridge_should_fallback(&err) && transport == BridgeTransport::Auto => {
            return Ok(OpenedBridge {
                client: spawn_stdio_client(dest)?,
                transport: "stdio",
                rebootstrap: true,
            });
        }
        Err(err) => return Err(err),
    };
    if ready.daemon_version != version {
        return Err(Error::operational(
            "bridge.bootstrap_failed",
            format!(
                "fresh daemon version {} does not match {version}",
                ready.daemon_version
            ),
        ));
    }
    let cache = BridgeCache {
        v: 1,
        target: dest.label().to_string(),
        distro: dest.distro().map(str::to_string),
        vm_id,
        port: ready.port,
        pid: ready.pid,
        daemon_version: ready.daemon_version,
        nonce: ready.nonce,
    };
    write_bridge_cache(host, home, &path, &cache)?;
    match dial_bridge(dest, &cache) {
        Ok(client) => Ok(OpenedBridge {
            client,
            transport: "vsock",
            rebootstrap: true,
        }),
        Err(err) if bridge_should_fallback(&err) && transport == BridgeTransport::Auto => {
            Ok(OpenedBridge {
                client: spawn_stdio_client(dest)?,
                transport: "stdio",
                rebootstrap: true,
            })
        }
        Err(err) => Err(err),
    }
}

fn bridge_should_fallback(err: &Error) -> bool {
    matches!(
        err.code.as_str(),
        "bridge.vsock_unavailable" | "bridge.vm_id_unavailable"
    )
}

/// Fixed VM id for `XQUA_BRIDGE_LOOPBACK`. Clients compare it to the cache.
const LOOPBACK_VM_ID: &str = "00000000-0000-4000-8000-000000000002";

/// `1` uses a local AF_VSOCK peer. `stdio` reports `bridge.vsock_unavailable`
/// so `--transport auto` falls back to `xqua server --bridge-stdio`.
fn bridge_loopback() -> Option<&'static str> {
    match std::env::var("XQUA_BRIDGE_LOOPBACK").ok().as_deref() {
        Some("1") => Some("vsock"),
        Some("stdio") => Some("stdio"),
        _ => None,
    }
}

fn query_vm_id(dest: &BridgeDest) -> Result<String> {
    if bridge_loopback().is_some() && matches!(dest, BridgeDest::Wsl { .. }) {
        return Ok(LOOPBACK_VM_ID.to_string());
    }
    match dest {
        BridgeDest::Windows => Ok(xqua_os::VMADDR_CID_HOST.to_string()),
        BridgeDest::Wsl { distro } => {
            let mut args = wsl_exec_prefix(distro.as_deref());
            args.push("wslinfo".into());
            args.push("--vm-id".into());
            let output = probe_output(Path::new("wsl.exe"), &args).map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    Error::operational("bridge.unsupported_host", "wsl.exe was not found on PATH")
                } else {
                    Error::operational(
                        "bridge.vm_id_unavailable",
                        format!("wslinfo --vm-id failed: {err}"),
                    )
                }
            })?;
            if !output.status.success() {
                return Err(Error::operational(
                    "bridge.vm_id_unavailable",
                    format!("wslinfo --vm-id exited {}", output.status),
                ));
            }
            let text = String::from_utf8_lossy(&output.stdout);
            normalize_vm_guid(&text).ok_or_else(|| {
                Error::operational(
                    "bridge.vm_id_unavailable",
                    format!("unparseable wslinfo vm id {text:?}"),
                )
            })
        }
    }
}

fn normalize_vm_guid(text: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line
            .trim()
            .trim_matches(|ch| ch == '{' || ch == '}' || ch == '"');
        if let Some(id) = xqua_os::HvVmId::parse_guid(trimmed) {
            return Some(id.to_guid_string());
        }
    }
    None
}

fn wsl_exec_prefix(distro: Option<&str>) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(name) = distro {
        args.push("-d".into());
        args.push(name.to_string());
    }
    args.push("--exec".into());
    args
}

struct BridgeReadiness {
    port: u32,
    pid: u32,
    daemon_version: String,
    nonce: String,
}

fn bootstrap_bridge(dest: &BridgeDest) -> Result<BridgeReadiness> {
    let (program, args) = bootstrap_command(dest)?;
    let output = probe_output(&program, &args).map_err(|err| {
        Error::operational(
            "bridge.bootstrap_failed",
            format!("failed to spawn {}: {err}", program.display()),
        )
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let combined = format!("{stderr}{stdout}");
        if combined.contains("bridge.vsock_unavailable") {
            return Err(Error::operational(
                "bridge.vsock_unavailable",
                combined.trim().to_string(),
            ));
        }
        return Err(Error::operational(
            "bridge.bootstrap_failed",
            format!("bootstrap exited {} {}", output.status, stderr.trim()),
        ));
    }
    parse_bridge_readiness(&String::from_utf8_lossy(&output.stdout))
}

fn bootstrap_command(dest: &BridgeDest) -> Result<(PathBuf, Vec<String>)> {
    if bridge_loopback() == Some("stdio") {
        return Err(Error::operational(
            "bridge.vsock_unavailable",
            "loopback stdio seam skips the vsock daemon",
        ));
    }
    if bridge_loopback().is_some() {
        let program = std::env::current_exe().map_err(|err| {
            Error::operational(
                "bridge.bootstrap_failed",
                format!("current exe unavailable: {err}"),
            )
        })?;
        return Ok((
            program,
            vec!["server".into(), "--bridge".into(), "--bootstrap".into()],
        ));
    }
    match dest {
        BridgeDest::Wsl { distro } => {
            let mut args = wsl_exec_prefix(distro.as_deref());
            args.extend([
                "xqua".into(),
                "server".into(),
                "--bridge".into(),
                "--bootstrap".into(),
            ]);
            Ok((PathBuf::from("wsl.exe"), args))
        }
        BridgeDest::Windows => {
            let program = resolve_windows_xqua()?;
            Ok((
                program,
                vec!["server".into(), "--bridge".into(), "--bootstrap".into()],
            ))
        }
    }
}

fn parse_bridge_readiness(text: &str) -> Result<BridgeReadiness> {
    for line in text.lines() {
        let line = line.trim();
        if !line.starts_with('{') {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let port = value.get("port").and_then(Value::as_u64).unwrap_or(0) as u32;
        let pid = value.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32;
        let daemon_version = value
            .get("daemon_version")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let nonce = value
            .get("nonce")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if port == 0 || nonce.len() != 64 || daemon_version.is_empty() {
            continue;
        }
        return Ok(BridgeReadiness {
            port,
            pid,
            daemon_version,
            nonce,
        });
    }
    Err(Error::operational(
        "bridge.bootstrap_failed",
        "bootstrap readiness line was missing",
    ))
}

fn dial_bridge(dest: &BridgeDest, cache: &BridgeCache) -> Result<LiveBridge> {
    let addr = bridge_connect_addr(dest, &cache.vm_id, cache.port)?;
    let mut stream = xqua_os::VsockStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(map_vsock_connect)?;
    stream
        .set_io_timeout(Some(Duration::from_secs(30)))
        .map_err(map_vsock_connect)?;
    let writer = stream.try_clone().map_err(map_vsock_connect)?;
    let nonce = RedactedSecret::new(cache.nonce.clone())
        .ok_or_else(|| Error::operational("bridge.auth_failed", "cached bridge nonce is empty"))?;
    let mut client = xqua_remote::bridge::BridgeClient::new(BufReader::new(stream), writer);
    let hello = client.hello("vsock", Some(&nonce))?;
    if hello.server_version != env!("CARGO_PKG_VERSION") {
        return Err(Error::operational(
            "bridge.bootstrap_failed",
            format!(
                "daemon version {} does not match {}",
                hello.server_version,
                env!("CARGO_PKG_VERSION")
            ),
        ));
    }
    Ok(LiveBridge::Vsock(client))
}

fn bridge_connect_addr(dest: &BridgeDest, vm_id: &str, port: u32) -> Result<xqua_os::VsockAddr> {
    if bridge_loopback() == Some("stdio") {
        return Err(Error::operational(
            "bridge.vsock_unavailable",
            "loopback stdio seam skips AF_VSOCK",
        ));
    }
    if bridge_loopback().is_some() {
        return Ok(xqua_os::VsockAddr::Linux {
            cid: xqua_os::VMADDR_CID_LOCAL,
            port,
        });
    }
    match dest {
        BridgeDest::Windows => Ok(xqua_os::VsockAddr::Linux {
            cid: xqua_os::VMADDR_CID_HOST,
            port,
        }),
        BridgeDest::Wsl { .. } => {
            let vm_id = xqua_os::HvVmId::parse_guid(vm_id).ok_or_else(|| {
                Error::operational(
                    "bridge.vm_id_unavailable",
                    format!("cached vm id {vm_id:?} is not a GUID"),
                )
            })?;
            Ok(xqua_os::VsockAddr::HyperV {
                vm_id: Some(vm_id),
                port,
            })
        }
    }
}

fn map_vsock_connect(err: std::io::Error) -> Error {
    if matches!(
        err.kind(),
        std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied
    ) || matches!(
        err.raw_os_error(),
        Some(97) | Some(1) | Some(10047) | Some(10013)
    ) {
        Error::operational("bridge.vsock_unavailable", err.to_string())
    } else {
        Error::operational("bridge.timeout", err.to_string())
    }
}

fn best_effort_idle_shutdown(dest: &BridgeDest, cache: &BridgeCache) {
    if let Ok(mut client) = dial_bridge(dest, cache) {
        let _ = client.shutdown(true, false);
    }
}

fn spawn_stdio_client(dest: &BridgeDest) -> Result<LiveBridge> {
    let (program, args) = stdio_command(dest)?;
    let env: &[(String, String)] = &[];
    let mut child = xqua_os::spawn_piped_bridge(&program, &args, env).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            Error::operational(
                "bridge.unsupported_host",
                format!("{} was not found", program.display()),
            )
        } else {
            Error::operational(
                "bridge.bootstrap_failed",
                format!("failed to spawn {}: {err}", program.display()),
            )
        }
    })?;
    let stdout = child.take_stdout().ok_or_else(|| {
        Error::operational(
            "bridge.bootstrap_failed",
            "bridge stdio child has no stdout",
        )
    })?;
    let stdin = child.take_stdin().ok_or_else(|| {
        Error::operational("bridge.bootstrap_failed", "bridge stdio child has no stdin")
    })?;
    let mut client = xqua_remote::bridge::BridgeClient::new(BufReader::new(stdout), stdin);
    let hello = match client.hello("stdio", None) {
        Ok(hello) => hello,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    };
    if hello.server_version != env!("CARGO_PKG_VERSION") {
        let _ = child.kill();
        let _ = child.wait();
        return Err(Error::operational(
            "bridge.bootstrap_failed",
            format!(
                "stdio bridge version {} does not match {}",
                hello.server_version,
                env!("CARGO_PKG_VERSION")
            ),
        ));
    }
    Ok(LiveBridge::Stdio(StdioBridge { client, child }))
}

fn stdio_command(dest: &BridgeDest) -> Result<(PathBuf, Vec<String>)> {
    if bridge_loopback().is_some() {
        let program = std::env::current_exe().map_err(|err| {
            Error::operational(
                "bridge.bootstrap_failed",
                format!("current exe unavailable: {err}"),
            )
        })?;
        return Ok((program, vec!["server".into(), "--bridge-stdio".into()]));
    }
    match dest {
        BridgeDest::Wsl { distro } => {
            let mut args = wsl_exec_prefix(distro.as_deref());
            args.extend(["xqua".into(), "server".into(), "--bridge-stdio".into()]);
            Ok((PathBuf::from("wsl.exe"), args))
        }
        BridgeDest::Windows => {
            let program = resolve_windows_xqua()?;
            Ok((program, vec!["server".into(), "--bridge-stdio".into()]))
        }
    }
}

fn resolve_windows_xqua() -> Result<PathBuf> {
    if cfg!(windows) {
        return std::env::current_exe()
            .map_err(|err| Error::from_io("bridge.bootstrap_failed", err));
    }
    if let Some(path) = program_on_path("xqua.exe") {
        return Ok(path);
    }
    if let Some(profile) = windows_env_var("USERPROFILE") {
        let cargo = PathBuf::from(&profile)
            .join(".cargo")
            .join("bin")
            .join("xqua.exe");
        if cargo.is_file() {
            return Ok(cargo);
        }
    }
    if let Some(local) = windows_env_var("LOCALAPPDATA") {
        let installed = PathBuf::from(&local)
            .join("xqua")
            .join("bin")
            .join("xqua.exe");
        if installed.is_file() {
            return Ok(installed);
        }
    }
    Err(Error::operational(
        "bridge.unsupported_host",
        "xqua.exe was not found on the Windows host",
    ))
}

fn program_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).find_map(|dir| {
        let candidate = dir.join(name);
        candidate.is_file().then_some(candidate)
    })
}

fn windows_env_var(name: &str) -> Option<String> {
    if let Ok(value) = std::env::var(name)
        && !value.trim().is_empty()
    {
        return Some(value);
    }
    if cfg!(windows) {
        return None;
    }
    let args = vec!["/c".into(), format!("echo %{name}%")];
    let output = probe_output(Path::new("cmd.exe"), &args).ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() || text.contains('%') {
        None
    } else {
        Some(text)
    }
}

fn probe_output(program: &Path, args: &[String]) -> std::io::Result<std::process::Output> {
    let mut command = std::process::Command::new(program);
    command.args(args);
    xqua_os::spawn_probe(&mut command)
}

struct BridgeSnapshot {
    tree_hash: String,
    blobs_uploaded: usize,
    blobs_skipped: usize,
    bytes_up: u64,
}

#[allow(clippy::too_many_arguments)]
fn bridge_snapshot(
    home: &Home,
    host: &Host<'_>,
    cwd: &Path,
    client: &mut LiveBridge,
    ws_key: &str,
    origin: &str,
    clean: bool,
    lock_timeout_secs: u64,
) -> Result<BridgeSnapshot> {
    let files = bridge_file_list(home, host, cwd)?;
    if files.len() > xqua_remote::bridge::MAX_BRIDGE_WORKSPACE_FILES {
        return Err(Error::operational(
            "bridge.limit_exceeded",
            format!(
                "workspace exceeds {} files",
                xqua_remote::bridge::MAX_BRIDGE_WORKSPACE_FILES
            ),
        ));
    }
    let mut entries = Vec::with_capacity(files.len());
    let mut blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total = 0u64;
    for rel in files {
        let full = workspace_file(cwd, &rel)?;
        refuse_symlink(host, &full)?;
        let bytes = host
            .fs
            .read(&full)
            .map_err(|err| Error::from_io("bridge.snapshot", err))?;
        if bytes.len() as u64 > xqua_remote::bridge::MAX_BRIDGE_BLOB_BYTES {
            return Err(Error::operational(
                "bridge.limit_exceeded",
                format!("file {rel:?} exceeds the bridge blob cap"),
            ));
        }
        total = total.checked_add(bytes.len() as u64).ok_or_else(|| {
            Error::operational("bridge.limit_exceeded", "workspace byte count overflowed")
        })?;
        if total > xqua_remote::bridge::MAX_BRIDGE_WORKSPACE_BYTES {
            return Err(Error::operational(
                "bridge.limit_exceeded",
                "workspace exceeds 2 GiB",
            ));
        }
        let blob_hex = hex_encode(&hash_bytes(DOMAIN_BLOB, &bytes));
        let exec = host
            .fs
            .file_mode(&full)
            .ok()
            .flatten()
            .is_some_and(|mode| mode & 0o111 != 0);
        entries.push(json!({
            "path": rel,
            "kind": "file",
            "size": bytes.len() as u64,
            "blob": blob_hex,
            "exec": exec,
        }));
        blobs.entry(blob_hex).or_insert(bytes);
    }
    entries.sort_by(|left, right| {
        left.get("path")
            .and_then(Value::as_str)
            .unwrap_or("")
            .as_bytes()
            .cmp(
                right
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .as_bytes(),
            )
    });
    let manifest = canonical_json(&json!({"v": 1, "entries": entries}))?;
    let tree_hash = hex_encode(&hash_bytes(DOMAIN_TREE, &manifest));
    let keys: Vec<String> = blobs.keys().cloned().collect();
    let mut missing = BTreeSet::new();
    for chunk in keys.chunks(xqua_remote::bridge::MAX_BRIDGE_BATCH_BLOBS) {
        for key in client.has_blobs(chunk)? {
            missing.insert(key);
        }
    }
    let mut blobs_uploaded = 0usize;
    let mut blobs_skipped = 0usize;
    let mut bytes_up = 0u64;
    for (key, bytes) in &blobs {
        if missing.contains(key) {
            client.put_blob(key, bytes)?;
            blobs_uploaded += 1;
            bytes_up = bytes_up.saturating_add(bytes.len() as u64);
        } else {
            blobs_skipped += 1;
        }
    }
    client.materialize(
        ws_key,
        &tree_hash,
        origin,
        &manifest,
        lock_timeout_secs,
        clean,
    )?;
    Ok(BridgeSnapshot {
        tree_hash,
        blobs_uploaded,
        blobs_skipped,
        bytes_up,
    })
}

fn bridge_file_list(home: &Home, host: &Host<'_>, cwd: &Path) -> Result<Vec<String>> {
    let candidates = match Git::new(home, host).list_files(cwd) {
        Ok(paths) => paths,
        Err(_) => walk_bridge_files(host, cwd)?,
    };
    let mut files = BTreeSet::new();
    for rel in candidates {
        validate_tree_entry_path(&rel).map_err(|why| {
            Error::invariant(
                "bridge.path_escape",
                format!("invalid workspace path {rel:?}: {why}"),
            )
        })?;
        let full = workspace_file(cwd, &rel)?;
        refuse_symlink(host, &full)?;
        if host
            .fs
            .is_regular_file(&full)
            .map_err(|err| Error::from_io("bridge.snapshot", err))?
        {
            files.insert(rel);
        }
    }
    Ok(files.into_iter().collect())
}

fn walk_bridge_files(host: &Host<'_>, root: &Path) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        refuse_symlink(host, &dir)?;
        let entries = host
            .fs
            .read_dir(&dir)
            .map_err(|err| Error::from_io("bridge.snapshot", err))?;
        for entry in entries {
            if entry.name == ".git" || entry.name == "target" {
                continue;
            }
            let full = dir.join(&entry.name);
            refuse_symlink(host, &full)?;
            let rel = if prefix.is_empty() {
                entry.name.clone()
            } else {
                format!("{prefix}/{}", entry.name)
            };
            validate_tree_entry_path(&rel).map_err(|why| {
                Error::invariant(
                    "bridge.path_escape",
                    format!("invalid workspace path {rel:?}: {why}"),
                )
            })?;
            if entry.is_dir {
                stack.push((full, rel));
            } else if host
                .fs
                .is_regular_file(&full)
                .map_err(|err| Error::from_io("bridge.snapshot", err))?
            {
                out.push(rel);
            }
        }
    }
    Ok(out)
}

fn workspace_file(cwd: &Path, rel: &str) -> Result<PathBuf> {
    let mut full = cwd.to_path_buf();
    for segment in rel.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(Error::invariant(
                "bridge.path_escape",
                format!("invalid workspace path {rel:?}"),
            ));
        }
        full.push(segment);
    }
    Ok(full)
}

fn refuse_symlink(host: &Host<'_>, path: &Path) -> Result<()> {
    if host
        .fs
        .is_symlink(path)
        .map_err(|err| Error::from_io("bridge.snapshot", err))?
    {
        Err(Error::invariant(
            "bridge.symlink_refused",
            format!("{} is a symlink", path.display()),
        ))
    } else {
        Ok(())
    }
}

fn pull_bridge_outputs(
    host: &Host<'_>,
    cwd: &Path,
    client: &mut LiveBridge,
    outputs: &[xqua_remote::bridge::BridgeOutputEntry],
) -> Result<usize> {
    let mut written = 0usize;
    for output in outputs {
        validate_tree_entry_path(&output.path).map_err(|why| {
            Error::invariant(
                "bridge.path_escape",
                format!("invalid output {:?}: {why}", output.path),
            )
        })?;
        if !is_hex64(&output.blob) {
            return Err(Error::invariant(
                "bridge.hash_mismatch",
                format!("output {:?} has a bad blob key", output.path),
            ));
        }
        let bytes = client.get_blob(&output.blob)?.ok_or_else(|| {
            Error::invariant(
                "bridge.hash_mismatch",
                format!("output {:?} is missing from the target CAS", output.path),
            )
        })?;
        let actual = hex_encode(&hash_bytes(DOMAIN_BLOB, &bytes));
        if actual != output.blob {
            return Err(Error::invariant(
                "bridge.hash_mismatch",
                format!("output {:?} blob hash mismatch", output.path),
            ));
        }
        let dst = workspace_file(cwd, &output.path)?;
        refuse_symlink(host, cwd)?;
        if let Some(parent) = dst.parent() {
            refuse_symlink(host, parent)?;
        }
        let mode = mode_or(host.fs, &dst, 0o644);
        host.fs
            .write_below(Some(cwd), &dst, &bytes, mode)
            .map_err(|err| Error::from_io("bridge.output_write", err))?;
        written += 1;
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::{BridgeCache, BridgeDest, Home, Host, bridge_cache_path, write_bridge_cache};
    use crate::{Cli, Cmd};

    #[test]
    fn test_replaced_bridge_cache_leaves_no_nonce_in_a_link() {
        let dir = xqua_test_support::scratch("bridge-cache-link");
        let host = Host::real();
        let env = xqua_home::MapEnv::new().with_var("XQUA_HOME", dir.to_str().expect("utf8"));
        let home = Home::resolve(&env, &host).expect("resolve home");
        home.ensure(&host).expect("ensure home");
        for distro in [None, Some("a \"b\" \\".to_string())] {
            let dest = BridgeDest::Wsl { distro };
            let path = bridge_cache_path(&home, &dest);
            let cache = BridgeCache {
                v: 1,
                target: dest.label().to_string(),
                distro: dest.distro().map(str::to_string),
                vm_id: "00000000-0000-4000-8000-000000000001".to_string(),
                port: 1,
                pid: 2,
                daemon_version: "0.1.0".to_string(),
                nonce: "0123456789abcdef".repeat(4),
            };
            write_bridge_cache(&host, &home, &path, &cache).expect("first");
            let link = path.with_extension("link");
            std::fs::hard_link(&path, &link).expect("link");
            write_bridge_cache(&host, &home, &path, &cache).expect("second");
            assert_eq!(std::fs::read(&link).expect("link"), b"");
            assert!(super::load_bridge_cache(&host, &path).is_some());

            // A file of the user that is linked there keeps its content.
            std::fs::remove_file(&path).expect("remove");
            std::fs::write(&link, "my notes").expect("notes");
            std::fs::hard_link(&link, &path).expect("link");
            write_bridge_cache(&host, &home, &path, &cache).expect("third");
            assert_eq!(std::fs::read(&link).expect("link"), b"my notes");
            std::fs::remove_file(&link).expect("remove");
        }
    }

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
