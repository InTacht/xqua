#![forbid(unsafe_code)]
//! `bridge-v1` framed protocol: incremental CAS workspace sync and live exec.
//!
//! Vsock accept/read/write uses the safe `xqua_os` socket types from Shard S1.
//! Process trees go through `ProcessTree::spawn_direct`. Workspace files are
//! written with `atomic_write_mode` (copy or reflink), never a shared inode.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, BufRead, BufReader, Read, Write},
    marker::PhantomData,
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use xqua_cas::{
    BlobKey, RootId, TreeHash, canonical_json,
    hash::{DOMAIN_BLOB, DOMAIN_BRIDGE_WS, DOMAIN_TREE, hash, hash_bytes, hex_encode, is_hex64},
    validate_crate_entry_path, validate_tree_manifest,
};
use xqua_os::{
    DirectCommand, Error, FileMode, Fs, Host, LockMode, ProcessTree, Result, SupervisedStdio,
    VsockListener, VsockStream, atomic_write, atomic_write_mode, env_upsert, lock_with,
    termination_requested, try_lock_with,
};

use crate::{
    exec::{
        MAX_EXEC_ARGV, MAX_EXEC_ARGV_BYTES, MAX_EXEC_ENV_BYTES, MAX_EXEC_ENV_VARS,
        MAX_EXEC_OUTPUTS, is_ancestor_or_descendant, is_executable_regular_file, map_spawn_error,
        resolve_cwd_dir, validate_exec_env_pair,
    },
    secret::{RedactedSecret, constant_time_secrets_eq},
};

/// Wire protocol name.
pub const BRIDGE_PROTOCOL: &str = "xqua-bridge-v1";
/// Maximum JSON header line length, including the trailing newline (64 KiB).
pub const MAX_BRIDGE_HEADER_BYTES: usize = 65_536;
/// Maximum blob keys in one `has_blobs` request.
pub const MAX_BRIDGE_BATCH_BLOBS: usize = 1_024;
/// Maximum blob payload (256 MiB).
pub const MAX_BRIDGE_BLOB_BYTES: u64 = 268_435_456;
/// Maximum files in one materialized workspace.
pub const MAX_BRIDGE_WORKSPACE_FILES: usize = 50_000;
/// Maximum total file bytes in one materialized workspace (2 GiB).
pub const MAX_BRIDGE_WORKSPACE_BYTES: u64 = 2_147_483_648;
/// Maximum bytes in one stdout or stderr frame (64 KiB).
pub const MAX_BRIDGE_STREAM_CHUNK: usize = 65_536;
/// Idle daemon exit when no connection is active (30 minutes).
pub const DEFAULT_BRIDGE_IDLE_TIMEOUT_SECS: u64 = 1_800;
/// Default `exec` wall clock when the request omits `timeout_secs`.
pub const DEFAULT_BRIDGE_EXEC_TIMEOUT_SECS: u64 = 600;
/// Maximum accepted bridge connections.
pub const MAX_BRIDGE_CONNS: usize = 16;
/// Maximum concurrent `exec` calls on one daemon.
pub const MAX_BRIDGE_CONCURRENT_EXEC: usize = 4;

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
const EXEC_POLL: Duration = Duration::from_millis(10);
const CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_LOCK_TIMEOUT_SECS: u64 = 120;
const STREAM_QUEUE: usize = 8;

const PRESERVE_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "XQUA_HOME",
    "TERM",
    "LANG",
    "TMPDIR",
    "SYSTEMROOT",
    "COMSPEC",
    "PATHEXT",
    "LOCALAPPDATA",
    "APPDATA",
    "USERPROFILE",
    "TEMP",
    "TMP",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "VCINSTALLDIR",
];

/// Which machine the bridge client is driving.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BridgeTargetKind {
    Wsl,
    Windows,
}

/// Cached client endpoint (`<home>/state/bridge-<key>.json`).
pub struct BridgeEndpointState {
    pub v: u32,
    pub target: BridgeTargetKind,
    pub distro: Option<String>,
    pub vm_id: Option<String>,
    pub port: u32,
    pub pid: u32,
    pub daemon_version: String,
    pub nonce: RedactedSecret,
}

impl std::fmt::Debug for BridgeEndpointState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeEndpointState")
            .field("v", &self.v)
            .field("target", &self.target)
            .field("distro", &self.distro)
            .field("vm_id", &self.vm_id)
            .field("port", &self.port)
            .field("pid", &self.pid)
            .field("daemon_version", &self.daemon_version)
            .field("nonce", &self.nonce)
            .finish()
    }
}

impl BridgeEndpointState {
    /// Encode the `0600` client cache, including the nonce.
    pub fn to_json(&self) -> Result<Vec<u8>> {
        canonical_json(&json!({
            "v": self.v,
            "target": self.target,
            "distro": self.distro,
            "vm_id": self.vm_id,
            "port": self.port,
            "pid": self.pid,
            "daemon_version": self.daemon_version,
            "nonce": self.nonce.expose(),
        }))
    }

    /// Decode a client cache file.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let value: Value = serde_json::from_slice(bytes).map_err(|err| {
            bridge_err(
                "bridge.protocol",
                format!("bridge state is not JSON: {err}"),
            )
        })?;
        reject_floats(&value)?;
        let nonce = value
            .get("nonce")
            .and_then(Value::as_str)
            .and_then(RedactedSecret::new)
            .ok_or_else(|| bridge_err("bridge.auth_failed", "bridge state is missing a nonce"))?;
        let target = match value.get("target").and_then(Value::as_str) {
            Some("wsl") => BridgeTargetKind::Wsl,
            Some("windows") => BridgeTargetKind::Windows,
            _ => {
                return Err(bridge_err(
                    "bridge.protocol",
                    "bridge state has an unknown target",
                ));
            }
        };
        Ok(Self {
            v: value.get("v").and_then(Value::as_u64).unwrap_or(0) as u32,
            target,
            distro: value
                .get("distro")
                .and_then(Value::as_str)
                .map(str::to_string),
            vm_id: value
                .get("vm_id")
                .and_then(Value::as_str)
                .map(str::to_string),
            port: value.get("port").and_then(Value::as_u64).unwrap_or(0) as u32,
            pid: value.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32,
            daemon_version: value
                .get("daemon_version")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            nonce,
        })
    }
}

/// Daemon readiness record (`<target_home>/run/bridge.state.json`).
pub struct BridgeServerState {
    pub v: u32,
    pub port: u32,
    pub pid: u32,
    pub daemon_version: String,
    pub nonce: RedactedSecret,
}

impl std::fmt::Debug for BridgeServerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeServerState")
            .field("v", &self.v)
            .field("port", &self.port)
            .field("pid", &self.pid)
            .field("daemon_version", &self.daemon_version)
            .field("nonce", &self.nonce)
            .finish()
    }
}

impl BridgeServerState {
    /// Encode the daemon state file, including the nonce.
    pub fn to_json(&self) -> Result<Vec<u8>> {
        canonical_json(&json!({
            "v": self.v,
            "port": self.port,
            "pid": self.pid,
            "daemon_version": self.daemon_version,
            "nonce": self.nonce.expose(),
        }))
    }

    /// Decode a daemon state file.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let value: Value = serde_json::from_slice(bytes).map_err(|err| {
            bridge_err(
                "bridge.protocol",
                format!("bridge state is not JSON: {err}"),
            )
        })?;
        reject_floats(&value)?;
        let nonce = value
            .get("nonce")
            .and_then(Value::as_str)
            .and_then(RedactedSecret::new)
            .ok_or_else(|| bridge_err("bridge.auth_failed", "bridge state is missing a nonce"))?;
        Ok(Self {
            v: value.get("v").and_then(Value::as_u64).unwrap_or(0) as u32,
            port: value.get("port").and_then(Value::as_u64).unwrap_or(0) as u32,
            pid: value.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32,
            daemon_version: value
                .get("daemon_version")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            nonce,
        })
    }
}

/// Directories the bridge daemon uses under the target home.
#[derive(Clone, Debug)]
pub struct BridgeServerPaths {
    pub workspaces_dir: PathBuf,
    pub workspace_locks_dir: PathBuf,
    pub cas_tmp: PathBuf,
    pub xqua_home: PathBuf,
    pub idle_timeout_secs: u64,
}

impl BridgeServerPaths {
    /// Paths with [`DEFAULT_BRIDGE_IDLE_TIMEOUT_SECS`].
    pub fn new(
        workspaces_dir: PathBuf,
        workspace_locks_dir: PathBuf,
        cas_tmp: PathBuf,
        xqua_home: PathBuf,
    ) -> Self {
        Self {
            workspaces_dir,
            workspace_locks_dir,
            cas_tmp,
            xqua_home,
            idle_timeout_secs: DEFAULT_BRIDGE_IDLE_TIMEOUT_SECS,
        }
    }

    fn idle_timeout(&self) -> Duration {
        let secs = if self.idle_timeout_secs == 0 {
            DEFAULT_BRIDGE_IDLE_TIMEOUT_SECS
        } else {
            self.idle_timeout_secs
        };
        Duration::from_secs(secs)
    }
}

/// One framed request header. `nonce` is redacted in `Debug`.
#[derive(Clone, Serialize, Deserialize)]
pub struct BridgeRequest {
    pub v: u32,
    pub id: u64,
    pub op: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub transport: String,
    #[serde(default)]
    pub nonce: String,
    #[serde(default)]
    pub keys: Vec<String>,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub payload_len: u64,
    #[serde(default)]
    pub ws_key: String,
    #[serde(default)]
    pub tree_hash: String,
    #[serde(default)]
    pub ws_root_origin: String,
    #[serde(default)]
    pub lock_timeout_secs: u64,
    #[serde(default)]
    pub spec: Option<BridgeExecSpec>,
    #[serde(default)]
    pub if_idle: bool,
    /// Delete untracked workspace files after the tracked snapshot is applied.
    #[serde(default)]
    pub clean: bool,
    /// On `shutdown`, reclaim rank-17-unlocked bridge workspaces.
    #[serde(default)]
    pub reclaim_workspaces: bool,
}

impl std::fmt::Debug for BridgeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeRequest")
            .field("v", &self.v)
            .field("id", &self.id)
            .field("op", &self.op)
            .field("protocol", &self.protocol)
            .field("transport", &self.transport)
            .field("nonce", &"[REDACTED]")
            .field("ws_key", &self.ws_key)
            .field("tree_hash", &self.tree_hash)
            .finish()
    }
}

/// One JSON response or stream header.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BridgeResponse {
    pub v: u32,
    pub id: u64,
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub op: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub payload_len: u64,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub server_version: String,
    #[serde(default)]
    pub found: bool,
    #[serde(default)]
    pub active_conns: u64,
    #[serde(default)]
    pub active_execs: u64,
    #[serde(default)]
    pub stopped: bool,
    #[serde(default)]
    pub exit_code: i32,
    #[serde(default)]
    pub outputs: Vec<BridgeOutputEntry>,
}

/// Command to run inside `<ws_key>/work`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeExecSpec {
    pub ws_key: String,
    #[serde(default)]
    pub argv: Vec<String>,
    #[serde(default = "default_rel_cwd")]
    pub rel_cwd: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub outputs: Vec<String>,
    #[serde(default = "default_exec_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_lock_timeout")]
    pub lock_timeout_secs: u64,
}

fn default_rel_cwd() -> String {
    ".".to_string()
}

fn default_exec_timeout() -> u64 {
    DEFAULT_BRIDGE_EXEC_TIMEOUT_SECS
}

fn default_lock_timeout() -> u64 {
    DEFAULT_LOCK_TIMEOUT_SECS
}

/// One live exec frame. Stdout and stderr payloads are at most 64 KiB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecStreamFrame {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Heartbeat,
    Exit {
        code: i32,
        outputs: Vec<BridgeOutputEntry>,
    },
}

/// A declared `--out` file hashed into the target CAS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeOutputEntry {
    pub path: String,
    pub blob: String,
    pub size: u64,
}

/// Result of a reaped exec that was not killed for timeout or disconnect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeExecOutcome {
    pub exit_code: i32,
    pub pid: u32,
    pub outputs: Vec<BridgeOutputEntry>,
}

/// Session phase before `hello` succeeds.
#[derive(Debug)]
pub struct Unauthenticated;

/// Session phase after `hello` succeeds. Ops exist only on this phase.
#[derive(Debug)]
pub struct Verified;

/// Typestate gate. Vsock `hello` checks the 256-bit nonce in constant time.
/// Stdio `hello` checks the protocol version only.
#[derive(Debug)]
pub struct AuthenticatedSession<Phase> {
    _phase: PhantomData<Phase>,
}

impl AuthenticatedSession<Unauthenticated> {
    /// Start an unauthenticated connection.
    pub fn new() -> Self {
        Self {
            _phase: PhantomData,
        }
    }

    /// Vsock handshake. Always compares digests before looking at the opcode.
    pub fn hello_vsock(
        self,
        presented: &str,
        expected: &RedactedSecret,
    ) -> Result<AuthenticatedSession<Verified>> {
        let fallback = RedactedSecret::new(" ").expect("placeholder secret is non-empty");
        let presented_secret = RedactedSecret::new(presented).unwrap_or(fallback);
        let matches = constant_time_secrets_eq(&presented_secret, expected);
        if matches && is_hex64(presented) {
            Ok(AuthenticatedSession {
                _phase: PhantomData,
            })
        } else {
            Err(bridge_err("bridge.auth_failed", "bridge nonce mismatch"))
        }
    }

    /// Stdio handshake. The pipe already identifies the caller.
    pub fn hello_stdio(
        self,
        version: u32,
        protocol: &str,
    ) -> Result<AuthenticatedSession<Verified>> {
        if version != 1 || protocol != BRIDGE_PROTOCOL {
            return Err(bridge_err(
                "bridge.protocol",
                "unsupported bridge protocol version",
            ));
        }
        Ok(AuthenticatedSession {
            _phase: PhantomData,
        })
    }
}

impl Default for AuthenticatedSession<Unauthenticated> {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthenticatedSession<Verified> {
    /// True once `hello` has moved the session to [`Verified`].
    pub fn is_verified(&self) -> bool {
        true
    }
}

/// Workspace id: `hex(BLAKE3("xqua/bridge-ws/v1", host_os, distro, canonical root))`.
pub fn compute_ws_key(host_os: &str, distro: Option<&str>, canonical_root: &str) -> String {
    let distro = distro.unwrap_or("");
    hex_encode(&hash(
        DOMAIN_BRIDGE_WS,
        &[
            host_os.as_bytes(),
            distro.as_bytes(),
            canonical_root.as_bytes(),
        ],
    ))
}

/// Slot guard for [`MAX_BRIDGE_CONCURRENT_EXEC`].
pub struct ExecSlotGuard {
    active: Arc<AtomicUsize>,
}

impl ExecSlotGuard {
    /// Take one exec slot, or `bridge.limit_exceeded` when all four are busy.
    pub fn try_acquire(active: &Arc<AtomicUsize>) -> Result<Self> {
        let mut current = active.load(Ordering::Acquire);
        loop {
            if current >= MAX_BRIDGE_CONCURRENT_EXEC {
                return Err(bridge_err(
                    "bridge.limit_exceeded",
                    "bridge exec concurrency limit is full",
                ));
            }
            match active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(Self {
                        active: Arc::clone(active),
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for ExecSlotGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

trait BridgeStore {
    fn blob_exists(&self, key: &str) -> Result<bool>;
    fn store_blob(&self, bytes: &[u8]) -> Result<BlobKey>;
    fn load_blob(&self, key: &BlobKey) -> Result<Vec<u8>>;
    fn store_tree(&self, manifest: &[u8]) -> Result<TreeHash>;
    fn pin_workspace(&self, ws_key: &str, tree: &TreeHash) -> Result<()>;
    fn release_workspace(&self, ws_key: &str) -> Result<()>;
}

impl BridgeStore for xqua_cas::Cas<'_> {
    fn blob_exists(&self, key: &str) -> Result<bool> {
        self.key_exists(key).map_err(map_store)
    }

    fn store_blob(&self, bytes: &[u8]) -> Result<BlobKey> {
        if bytes.len() as u64 > MAX_BRIDGE_BLOB_BYTES {
            return Err(bridge_err("bridge.limit_exceeded", "blob exceeds 256 MiB"));
        }
        xqua_cas::Cas::put_blob(self, bytes).map_err(map_store)
    }

    fn load_blob(&self, key: &BlobKey) -> Result<Vec<u8>> {
        xqua_cas::Cas::get_blob(self, key).map_err(map_store)
    }

    fn store_tree(&self, manifest: &[u8]) -> Result<TreeHash> {
        xqua_cas::Cas::put_tree(self, manifest).map_err(map_store)
    }

    fn pin_workspace(&self, ws_key: &str, tree: &TreeHash) -> Result<()> {
        let root = RootId::parse(format!("bridge-ws-{ws_key}")).map_err(map_store)?;
        self.retain_trees(&root, std::slice::from_ref(tree))
            .map_err(map_store)
    }

    fn release_workspace(&self, ws_key: &str) -> Result<()> {
        let root = RootId::parse(format!("bridge-ws-{ws_key}")).map_err(map_store)?;
        match xqua_cas::Cas::release(self, &root) {
            Ok(()) => Ok(()),
            Err(err) if err.code == "cas.no_root" => Ok(()),
            Err(err) => Err(map_store(err)),
        }
    }
}

/// Serve `bridge-v1` on an already bound vsock listener until idle, shutdown, or fatal I/O.
pub fn serve_vsock(
    cas: &xqua_cas::Cas<'_>,
    host: &Host<'_>,
    paths: &BridgeServerPaths,
    mut listener: VsockListener,
    nonce: RedactedSecret,
) -> Result<()> {
    let stop = Arc::new(AtomicBool::new(false));
    let active = Arc::new(AtomicUsize::new(0));
    let slots = Arc::new(AtomicUsize::new(0));
    let idle = paths.idle_timeout();
    let mut idle_deadline = Instant::now() + idle;
    thread::scope(|scope| -> Result<()> {
        loop {
            if stop.load(Ordering::Acquire) || termination_requested() {
                break;
            }
            if active.load(Ordering::Acquire) > 0 {
                idle_deadline = Instant::now() + idle;
            } else if Instant::now() >= idle_deadline {
                break;
            }
            if active.load(Ordering::Acquire) >= MAX_BRIDGE_CONNS {
                thread::sleep(Duration::from_millis(250));
                continue;
            }
            let accepted = match listener.accept_timeout(Duration::from_millis(250)) {
                Ok(stream) => stream,
                Err(err) if is_poll_timeout(err.kind()) => None,
                Err(err) => return Err(Error::from_io("bridge.vsock_unavailable", err)),
            };
            let Some(stream) = accepted else {
                continue;
            };
            active.fetch_add(1, Ordering::AcqRel);
            let active_bg = Arc::clone(&active);
            let slots_bg = Arc::clone(&slots);
            let stop_bg = Arc::clone(&stop);
            let nonce_bg = nonce.clone();
            scope.spawn(move || {
                let _dec = ConnDecrement(&active_bg);
                if let Err(err) = handle_vsock_stream(
                    cas,
                    host,
                    paths,
                    &slots_bg,
                    stop_bg.as_ref(),
                    &active_bg,
                    stream,
                    &nonce_bg,
                ) {
                    let _ = err;
                }
            });
        }
        Ok(())
    })
}

/// Serve `bridge-v1` on a stdin/stdout pipe (stdio fallback).
pub fn serve_bridge_stdio<R: BufRead, W: Write>(
    cas: &xqua_cas::Cas<'_>,
    host: &Host<'_>,
    paths: &BridgeServerPaths,
    mut reader: R,
    mut writer: W,
) -> Result<()> {
    let stop = AtomicBool::new(false);
    let active = AtomicUsize::new(1);
    let slots = Arc::new(AtomicUsize::new(0));
    run_connection(
        cas,
        host,
        paths,
        &slots,
        &stop,
        &active,
        AuthMode::Stdio,
        &|| false,
        &mut reader,
        &mut writer,
    )
}

/// Materialize `manifest` into `<workspaces_dir>/<ws_key>/work` under the rank-17 lock.
#[allow(clippy::too_many_arguments)]
pub fn materialize_workspace(
    cas: &xqua_cas::Cas<'_>,
    host: &Host<'_>,
    paths: &BridgeServerPaths,
    ws_key: &str,
    tree_hash: &str,
    ws_root_origin: &str,
    manifest: &[u8],
    lock_timeout_secs: u64,
    clean: bool,
) -> Result<()> {
    materialize_with(
        cas,
        host,
        paths,
        ws_key,
        tree_hash,
        ws_root_origin,
        manifest,
        lock_timeout_secs,
        clean,
    )
}

/// Run `spec` inside the materialized workspace and stream stdout/stderr.
pub fn exec_in_workspace(
    cas: &xqua_cas::Cas<'_>,
    host: &Host<'_>,
    paths: &BridgeServerPaths,
    spec: &BridgeExecSpec,
    slots: &Arc<AtomicUsize>,
    peer_closed: &dyn Fn() -> bool,
    emit: &mut dyn FnMut(ExecStreamFrame) -> Result<()>,
) -> Result<BridgeExecOutcome> {
    exec_with(cas, host, paths, spec, slots, peer_closed, emit)
}

/// Client session over any framed byte stream.
pub struct BridgeClient<R, W> {
    reader: R,
    writer: W,
    next_id: u64,
}

impl<R: BufRead, W: Write> BridgeClient<R, W> {
    /// Wrap an existing reader and writer. The caller owns connect and timeouts.
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            reader,
            writer,
            next_id: 1,
        }
    }

    /// `hello`. `nonce` is required for vsock and ignored by a stdio server.
    pub fn hello(
        &mut self,
        transport: &str,
        nonce: Option<&RedactedSecret>,
    ) -> Result<BridgeResponse> {
        let req = BridgeRequest {
            v: 1,
            id: self.alloc_id(),
            op: "hello".to_string(),
            protocol: BRIDGE_PROTOCOL.to_string(),
            transport: transport.to_string(),
            nonce: nonce
                .map(|secret| secret.expose().to_string())
                .unwrap_or_default(),
            ..empty_request()
        };
        self.roundtrip(&req, &[], 0)
    }

    /// Return the subset of `keys` the target CAS does not have.
    pub fn has_blobs(&mut self, keys: &[String]) -> Result<Vec<String>> {
        if keys.len() > MAX_BRIDGE_BATCH_BLOBS {
            return Err(bridge_err(
                "bridge.limit_exceeded",
                "has_blobs exceeds 1024 keys",
            ));
        }
        let mut req = empty_request();
        req.v = 1;
        req.id = self.alloc_id();
        req.op = "has_blobs".to_string();
        req.keys = keys.to_vec();
        let (header, payload) = self.roundtrip_parts(&req, &[], 1024 * 1024)?;
        expect_ok(&header)?;
        if payload.is_empty() {
            return Ok(Vec::new());
        }
        serde_json::from_slice(&payload).map_err(|err| {
            bridge_err(
                "bridge.protocol",
                format!("has_blobs payload is not a JSON array: {err}"),
            )
        })
    }

    /// Upload one blob. The key must be the `xqua/blob/v1` digest.
    pub fn put_blob(&mut self, key: &str, bytes: &[u8]) -> Result<()> {
        let mut req = empty_request();
        req.v = 1;
        req.id = self.alloc_id();
        req.op = "put_blob".to_string();
        req.key = key.to_string();
        req.payload_len = bytes.len() as u64;
        let header = self.roundtrip(&req, bytes, 0)?;
        expect_ok(&header)
    }

    /// Download one blob. `None` when the target does not have it.
    pub fn get_blob(&mut self, key: &str) -> Result<Option<Vec<u8>>> {
        let mut req = empty_request();
        req.v = 1;
        req.id = self.alloc_id();
        req.op = "get_blob".to_string();
        req.key = key.to_string();
        let (header, payload) = self.roundtrip_parts(&req, &[], MAX_BRIDGE_BLOB_BYTES)?;
        expect_ok(&header)?;
        if !header.found {
            return Ok(None);
        }
        Ok(Some(payload))
    }

    /// Store `manifest` and update `<ws_key>/work`.
    pub fn materialize(
        &mut self,
        ws_key: &str,
        tree_hash: &str,
        ws_root_origin: &str,
        manifest: &[u8],
        lock_timeout_secs: u64,
        clean: bool,
    ) -> Result<()> {
        let mut req = empty_request();
        req.v = 1;
        req.id = self.alloc_id();
        req.op = "materialize".to_string();
        req.ws_key = ws_key.to_string();
        req.tree_hash = tree_hash.to_string();
        req.ws_root_origin = ws_root_origin.to_string();
        req.lock_timeout_secs = lock_timeout_secs;
        req.payload_len = manifest.len() as u64;
        req.clean = clean;
        let header = self.roundtrip(&req, manifest, 0)?;
        expect_ok(&header)
    }

    /// Run `spec` and invoke the callbacks for each stdout and stderr chunk.
    pub fn exec_streaming(
        &mut self,
        spec: &BridgeExecSpec,
        on_stdout: &mut dyn FnMut(&[u8]) -> Result<()>,
        on_stderr: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<BridgeExecOutcome> {
        let mut req = empty_request();
        req.v = 1;
        req.id = self.alloc_id();
        req.op = "exec".to_string();
        req.spec = Some(spec.clone());
        write_frame(&mut self.writer, &req, &[])?;
        loop {
            let header = read_response(&mut self.reader)?;
            if header.id != req.id {
                return Err(bridge_err("bridge.protocol", "exec frame id mismatch"));
            }
            if !header.ok && header.op != "stdout" && header.op != "stderr" {
                return Err(response_error(&header));
            }
            match header.op.as_str() {
                "stdout" => {
                    let payload = read_payload(
                        &mut self.reader,
                        header.payload_len,
                        MAX_BRIDGE_STREAM_CHUNK as u64,
                    )?;
                    on_stdout(&payload)?;
                }
                "stderr" => {
                    let payload = read_payload(
                        &mut self.reader,
                        header.payload_len,
                        MAX_BRIDGE_STREAM_CHUNK as u64,
                    )?;
                    on_stderr(&payload)?;
                }
                "heartbeat" => {}
                "exit" => {
                    return Ok(BridgeExecOutcome {
                        exit_code: header.exit_code,
                        pid: 0,
                        outputs: header.outputs,
                    });
                }
                _ => {
                    return Err(bridge_err(
                        "bridge.protocol",
                        format!("unexpected exec frame {}", header.op),
                    ));
                }
            }
        }
    }

    /// Daemon status.
    pub fn session_status(&mut self) -> Result<BridgeResponse> {
        let mut req = empty_request();
        req.v = 1;
        req.id = self.alloc_id();
        req.op = "status".to_string();
        let header = self.roundtrip(&req, &[], 0)?;
        expect_ok(&header)?;
        Ok(header)
    }

    /// Ask the daemon to exit. `if_idle` leaves it running while exec slots are busy.
    /// `reclaim_workspaces` drops unlocked `<ws_key>` trees and their GC roots.
    pub fn shutdown(&mut self, if_idle: bool, reclaim_workspaces: bool) -> Result<BridgeResponse> {
        let mut req = empty_request();
        req.v = 1;
        req.id = self.alloc_id();
        req.op = "shutdown".to_string();
        req.if_idle = if_idle;
        req.reclaim_workspaces = reclaim_workspaces;
        let header = self.roundtrip(&req, &[], 0)?;
        expect_ok(&header)?;
        Ok(header)
    }

    /// Hash is the caller's job: upload missing blobs, materialize `tree_manifest`, then exec.
    #[allow(clippy::too_many_arguments)]
    pub fn sync_and_exec(
        &mut self,
        host_os: &str,
        distro: Option<&str>,
        canonical_root: &str,
        tree_manifest: &[u8],
        blobs: &[(&str, &[u8])],
        spec: &BridgeExecSpec,
        on_stdout: &mut dyn FnMut(&[u8]) -> Result<()>,
        on_stderr: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<BridgeExecOutcome> {
        let tree_hash = hex_encode(&hash_bytes(DOMAIN_TREE, tree_manifest));
        validate_tree_manifest(tree_manifest).map_err(|err| {
            bridge_err(
                "bridge.hash_mismatch",
                format!("tree manifest rejected: {}", err.message),
            )
        })?;
        let ws_key = compute_ws_key(host_os, distro, canonical_root);
        let mut keys = Vec::with_capacity(blobs.len());
        for (key, bytes) in blobs {
            let actual = hex_encode(&hash_bytes(DOMAIN_BLOB, bytes));
            if actual != *key {
                return Err(bridge_err(
                    "bridge.hash_mismatch",
                    format!("local blob {key} does not match its bytes"),
                ));
            }
            keys.push((*key).to_string());
        }
        let missing = self.has_blobs(&keys)?;
        let missing_set: BTreeSet<&str> = missing.iter().map(String::as_str).collect();
        for (key, bytes) in blobs {
            if missing_set.contains(key) {
                self.put_blob(key, bytes)?;
            }
        }
        self.materialize(
            &ws_key,
            &tree_hash,
            canonical_root,
            tree_manifest,
            spec.lock_timeout_secs,
            false,
        )?;
        let mut exec_spec = spec.clone();
        exec_spec.ws_key = ws_key;
        self.exec_streaming(&exec_spec, on_stdout, on_stderr)
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    fn roundtrip(
        &mut self,
        req: &BridgeRequest,
        payload: &[u8],
        payload_cap: u64,
    ) -> Result<BridgeResponse> {
        Ok(self.roundtrip_parts(req, payload, payload_cap)?.0)
    }

    fn roundtrip_parts(
        &mut self,
        req: &BridgeRequest,
        payload: &[u8],
        payload_cap: u64,
    ) -> Result<(BridgeResponse, Vec<u8>)> {
        write_frame(&mut self.writer, req, payload)?;
        let header = read_response(&mut self.reader)?;
        if header.id != req.id {
            return Err(bridge_err("bridge.protocol", "response id mismatch"));
        }
        let body = read_payload(&mut self.reader, header.payload_len, payload_cap)?;
        if !header.ok {
            return Err(response_error(&header));
        }
        Ok((header, body))
    }
}

fn empty_request() -> BridgeRequest {
    BridgeRequest {
        v: 1,
        id: 0,
        op: String::new(),
        protocol: String::new(),
        transport: String::new(),
        nonce: String::new(),
        keys: Vec::new(),
        key: String::new(),
        payload_len: 0,
        ws_key: String::new(),
        tree_hash: String::new(),
        ws_root_origin: String::new(),
        lock_timeout_secs: 0,
        spec: None,
        if_idle: false,
        clean: false,
        reclaim_workspaces: false,
    }
}

enum AuthMode<'a> {
    Vsock(&'a RedactedSecret),
    Stdio,
}

struct ConnDecrement<'a>(&'a AtomicUsize);

impl Drop for ConnDecrement<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn is_poll_timeout(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_vsock_stream(
    cas: &xqua_cas::Cas<'_>,
    host: &Host<'_>,
    paths: &BridgeServerPaths,
    slots: &Arc<AtomicUsize>,
    stop: &AtomicBool,
    active: &AtomicUsize,
    mut stream: VsockStream,
    nonce: &RedactedSecret,
) -> Result<()> {
    stream
        .set_io_timeout(Some(CONTROL_IO_TIMEOUT))
        .map_err(|err| Error::from_io("bridge.vsock_unavailable", err))?;
    let mut probe = stream
        .try_clone()
        .map_err(|err| Error::from_io("bridge.vsock_unavailable", err))?;
    probe
        .set_io_timeout(Some(CONTROL_IO_TIMEOUT))
        .map_err(|err| Error::from_io("bridge.vsock_unavailable", err))?;
    let mut writer_stream = stream
        .try_clone()
        .map_err(|err| Error::from_io("bridge.vsock_unavailable", err))?;
    writer_stream
        .set_io_timeout(Some(CONTROL_IO_TIMEOUT))
        .map_err(|err| Error::from_io("bridge.vsock_unavailable", err))?;
    let mut reader = BufReader::new(stream);
    let mut writer = writer_stream;
    let peer_closed = || probe.peer_closed().unwrap_or(true);
    run_connection(
        cas,
        host,
        paths,
        slots,
        stop,
        active,
        AuthMode::Vsock(nonce),
        &peer_closed,
        &mut reader,
        &mut writer,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_connection<S: BridgeStore + ?Sized, R: BufRead, W: Write>(
    store: &S,
    host: &Host<'_>,
    paths: &BridgeServerPaths,
    slots: &Arc<AtomicUsize>,
    stop: &AtomicBool,
    active: &AtomicUsize,
    auth: AuthMode<'_>,
    peer_closed: &dyn Fn() -> bool,
    reader: &mut R,
    writer: &mut W,
) -> Result<()> {
    let Some(hello) = read_request(reader)? else {
        return Ok(());
    };
    let session = match authenticate(auth, &hello) {
        Ok(session) => session,
        Err(err) => {
            let _ = write_error(writer, Some(hello.id), &err);
            return Err(err);
        }
    };
    let _verified = session.is_verified();
    write_header(
        writer,
        &BridgeResponse {
            v: 1,
            id: hello.id,
            ok: true,
            op: "hello".to_string(),
            protocol: BRIDGE_PROTOCOL.to_string(),
            server_version: env!("CARGO_PKG_VERSION").to_string(),
            ..BridgeResponse::default()
        },
    )?;
    while !stop.load(Ordering::Acquire) && !termination_requested() {
        let Some(req) = read_request(reader)? else {
            return Ok(());
        };
        if let Err(err) = dispatch(
            &session,
            store,
            host,
            paths,
            slots,
            stop,
            active,
            peer_closed,
            reader,
            writer,
            &req,
        ) {
            let _ = write_error(writer, Some(req.id), &err);
            if fatal_session(&err) {
                return Err(err);
            }
        }
    }
    Ok(())
}

fn authenticate(auth: AuthMode<'_>, req: &BridgeRequest) -> Result<AuthenticatedSession<Verified>> {
    match auth {
        AuthMode::Vsock(expected) => {
            let presented = if req.op == "hello" {
                req.nonce.as_str()
            } else {
                ""
            };
            let session = AuthenticatedSession::new().hello_vsock(presented, expected)?;
            if req.op != "hello" {
                return Err(bridge_err("bridge.auth_failed", "expected hello"));
            }
            if req.v != 1 || req.protocol != BRIDGE_PROTOCOL || req.transport != "vsock" {
                return Err(bridge_err("bridge.protocol", "unsupported bridge hello"));
            }
            Ok(session)
        }
        AuthMode::Stdio => {
            if req.op != "hello" {
                return Err(bridge_err("bridge.auth_failed", "expected hello"));
            }
            if req.transport != "stdio" {
                return Err(bridge_err(
                    "bridge.protocol",
                    "stdio hello requires transport stdio",
                ));
            }
            AuthenticatedSession::new().hello_stdio(req.v, &req.protocol)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch<S: BridgeStore + ?Sized, R: BufRead, W: Write>(
    session: &AuthenticatedSession<Verified>,
    store: &S,
    host: &Host<'_>,
    paths: &BridgeServerPaths,
    slots: &Arc<AtomicUsize>,
    stop: &AtomicBool,
    active: &AtomicUsize,
    peer_closed: &dyn Fn() -> bool,
    reader: &mut R,
    writer: &mut W,
    req: &BridgeRequest,
) -> Result<()> {
    let _ = session.is_verified();
    if req.v != 1 {
        return Err(bridge_err(
            "bridge.protocol",
            "unsupported bridge protocol version",
        ));
    }
    match req.op.as_str() {
        "has_blobs" => dispatch_has_blobs(store, writer, req),
        "put_blob" => dispatch_put_blob(store, reader, writer, req),
        "get_blob" => dispatch_get_blob(store, writer, req),
        "materialize" => dispatch_materialize(store, host, paths, reader, writer, req),
        "exec" => dispatch_exec(store, host, paths, slots, peer_closed, writer, req),
        "status" => write_header(
            writer,
            &BridgeResponse {
                v: 1,
                id: req.id,
                ok: true,
                op: "status".to_string(),
                protocol: BRIDGE_PROTOCOL.to_string(),
                server_version: env!("CARGO_PKG_VERSION").to_string(),
                active_conns: active.load(Ordering::Acquire) as u64,
                active_execs: slots.load(Ordering::Acquire) as u64,
                ..BridgeResponse::default()
            },
        ),
        "shutdown" => {
            let busy = slots.load(Ordering::Acquire) > 0;
            let stopped = if req.if_idle && busy {
                false
            } else {
                stop.store(true, Ordering::Release);
                true
            };
            if req.reclaim_workspaces && stopped {
                reclaim_bridge_workspaces(store, host, paths)?;
            }
            write_header(
                writer,
                &BridgeResponse {
                    v: 1,
                    id: req.id,
                    ok: true,
                    op: "shutdown".to_string(),
                    stopped,
                    ..BridgeResponse::default()
                },
            )
        }
        "hello" => Err(bridge_err("bridge.protocol", "hello is already complete")),
        _ => Err(bridge_err(
            "bridge.protocol",
            format!("unknown bridge op {}", req.op),
        )),
    }
}

fn dispatch_has_blobs<S: BridgeStore + ?Sized, W: Write>(
    store: &S,
    writer: &mut W,
    req: &BridgeRequest,
) -> Result<()> {
    if req.keys.len() > MAX_BRIDGE_BATCH_BLOBS {
        return Err(bridge_err(
            "bridge.limit_exceeded",
            "has_blobs exceeds 1024 keys",
        ));
    }
    let mut missing = Vec::new();
    for key in &req.keys {
        if !is_hex64(key) {
            return Err(bridge_err(
                "bridge.protocol",
                "blob key is not 64 lowercase hex",
            ));
        }
        if !store.blob_exists(key)? {
            missing.push(key.clone());
        }
    }
    let payload = serde_json::to_vec(&missing)
        .map_err(|err| bridge_err("bridge.protocol", err.to_string()))?;
    write_frame(
        writer,
        &BridgeResponse {
            v: 1,
            id: req.id,
            ok: true,
            op: "has_blobs".to_string(),
            payload_len: payload.len() as u64,
            ..BridgeResponse::default()
        },
        &payload,
    )
}

fn dispatch_put_blob<S: BridgeStore + ?Sized, R: Read, W: Write>(
    store: &S,
    reader: &mut R,
    writer: &mut W,
    req: &BridgeRequest,
) -> Result<()> {
    if !is_hex64(&req.key) {
        return Err(bridge_err(
            "bridge.protocol",
            "blob key is not 64 lowercase hex",
        ));
    }
    if req.payload_len > MAX_BRIDGE_BLOB_BYTES {
        return Err(bridge_err("bridge.limit_exceeded", "blob exceeds 256 MiB"));
    }
    let bytes = read_payload(reader, req.payload_len, MAX_BRIDGE_BLOB_BYTES)?;
    let actual = hex_encode(&hash_bytes(DOMAIN_BLOB, &bytes));
    if actual != req.key {
        return Err(bridge_err("bridge.hash_mismatch", "blob digest mismatch"));
    }
    let stored = store.store_blob(&bytes)?;
    if stored.as_str() != req.key {
        return Err(bridge_err(
            "bridge.hash_mismatch",
            "stored blob key mismatch",
        ));
    }
    write_header(
        writer,
        &BridgeResponse {
            v: 1,
            id: req.id,
            ok: true,
            op: "put_blob".to_string(),
            ..BridgeResponse::default()
        },
    )
}

fn dispatch_get_blob<S: BridgeStore + ?Sized, W: Write>(
    store: &S,
    writer: &mut W,
    req: &BridgeRequest,
) -> Result<()> {
    if !is_hex64(&req.key) {
        return Err(bridge_err(
            "bridge.protocol",
            "blob key is not 64 lowercase hex",
        ));
    }
    if !store.blob_exists(&req.key)? {
        return write_header(
            writer,
            &BridgeResponse {
                v: 1,
                id: req.id,
                ok: true,
                op: "get_blob".to_string(),
                found: false,
                ..BridgeResponse::default()
            },
        );
    }
    let key = BlobKey::parse(req.key.clone()).map_err(map_store)?;
    let bytes = store.load_blob(&key)?;
    if bytes.len() as u64 > MAX_BRIDGE_BLOB_BYTES {
        return Err(bridge_err("bridge.limit_exceeded", "blob exceeds 256 MiB"));
    }
    write_frame(
        writer,
        &BridgeResponse {
            v: 1,
            id: req.id,
            ok: true,
            op: "get_blob".to_string(),
            found: true,
            payload_len: bytes.len() as u64,
            ..BridgeResponse::default()
        },
        &bytes,
    )
}

fn dispatch_materialize<S: BridgeStore + ?Sized, R: Read, W: Write>(
    store: &S,
    host: &Host<'_>,
    paths: &BridgeServerPaths,
    reader: &mut R,
    writer: &mut W,
    req: &BridgeRequest,
) -> Result<()> {
    if req.payload_len > 16_777_216 {
        return Err(bridge_err(
            "bridge.limit_exceeded",
            "tree manifest exceeds 16 MiB",
        ));
    }
    let manifest = read_payload(reader, req.payload_len, 16_777_216)?;
    materialize_with(
        store,
        host,
        paths,
        &req.ws_key,
        &req.tree_hash,
        &req.ws_root_origin,
        &manifest,
        req.lock_timeout_secs,
        req.clean,
    )?;
    write_header(
        writer,
        &BridgeResponse {
            v: 1,
            id: req.id,
            ok: true,
            op: "materialize".to_string(),
            ..BridgeResponse::default()
        },
    )
}

fn dispatch_exec<S: BridgeStore + ?Sized, W: Write>(
    store: &S,
    host: &Host<'_>,
    paths: &BridgeServerPaths,
    slots: &Arc<AtomicUsize>,
    peer_closed: &dyn Fn() -> bool,
    writer: &mut W,
    req: &BridgeRequest,
) -> Result<()> {
    let spec = req
        .spec
        .clone()
        .ok_or_else(|| bridge_err("bridge.bad_args", "exec request is missing spec"))?;
    let id = req.id;
    exec_with(
        store,
        host,
        paths,
        &spec,
        slots,
        peer_closed,
        &mut |frame| write_exec_frame(writer, id, &frame),
    )?;
    Ok(())
}

fn write_exec_frame<W: Write>(writer: &mut W, id: u64, frame: &ExecStreamFrame) -> Result<()> {
    match frame {
        ExecStreamFrame::Stdout(bytes) => write_frame(
            writer,
            &BridgeResponse {
                v: 1,
                id,
                ok: true,
                op: "stdout".to_string(),
                payload_len: bytes.len() as u64,
                ..BridgeResponse::default()
            },
            bytes,
        ),
        ExecStreamFrame::Stderr(bytes) => write_frame(
            writer,
            &BridgeResponse {
                v: 1,
                id,
                ok: true,
                op: "stderr".to_string(),
                payload_len: bytes.len() as u64,
                ..BridgeResponse::default()
            },
            bytes,
        ),
        ExecStreamFrame::Heartbeat => write_header(
            writer,
            &BridgeResponse {
                v: 1,
                id,
                ok: true,
                op: "heartbeat".to_string(),
                ..BridgeResponse::default()
            },
        ),
        ExecStreamFrame::Exit { code, outputs } => write_header(
            writer,
            &BridgeResponse {
                v: 1,
                id,
                ok: true,
                op: "exit".to_string(),
                exit_code: *code,
                outputs: outputs.clone(),
                ..BridgeResponse::default()
            },
        ),
    }
}

struct TreeFile {
    path: String,
    size: u64,
    blob: String,
    exec: bool,
}

struct SavedEntry {
    path: String,
    blob: String,
    size: u64,
    mtime_ms: u64,
    exec: bool,
}

#[allow(clippy::too_many_arguments)]
fn materialize_with<S: BridgeStore + ?Sized>(
    store: &S,
    host: &Host<'_>,
    paths: &BridgeServerPaths,
    ws_key: &str,
    tree_hash: &str,
    ws_root_origin: &str,
    manifest: &[u8],
    lock_timeout_secs: u64,
    clean: bool,
) -> Result<()> {
    if !is_hex64(ws_key) {
        return Err(bridge_err(
            "bridge.protocol",
            "ws_key is not 64 lowercase hex",
        ));
    }
    if !is_hex64(tree_hash) {
        return Err(bridge_err(
            "bridge.hash_mismatch",
            "tree hash is not 64 lowercase hex",
        ));
    }
    if ws_root_origin.len() > 4096 || ws_root_origin.contains('\0') {
        return Err(bridge_err("bridge.bad_args", "ws_root_origin is invalid"));
    }
    let actual = hex_encode(&hash_bytes(DOMAIN_TREE, manifest));
    if actual != tree_hash {
        return Err(bridge_err("bridge.hash_mismatch", "tree hash mismatch"));
    }
    let files = parse_tree_files(manifest)?;
    reject_case_collisions(&files)?;
    let fs = host.fs;
    ensure_real_dir(fs, &paths.workspace_locks_dir)?;
    ensure_real_dir(fs, &paths.workspaces_dir)?;
    ensure_real_dir(fs, &paths.cas_tmp)?;
    let lock_path = paths.workspace_locks_dir.join(format!("{ws_key}.lock"));
    let _lock = lock_with(
        fs,
        &lock_path,
        LockMode::Exclusive,
        Some(lock_deadline(host, lock_timeout_secs)),
        host.clock,
    )
    .map_err(map_lock)?;
    for file in &files {
        if !store.blob_exists(&file.blob)? {
            return Err(bridge_err(
                "bridge.hash_mismatch",
                format!("blob {} is not in the store", file.blob),
            ));
        }
    }
    let tree = store.store_tree(manifest)?;
    if tree.as_str() != tree_hash {
        return Err(bridge_err(
            "bridge.hash_mismatch",
            "stored tree key mismatch",
        ));
    }
    store.pin_workspace(ws_key, &tree)?;

    let ws_root = paths.workspaces_dir.join(ws_key);
    ensure_real_dir(fs, &ws_root)?;
    let work = ws_root.join("work");
    ensure_real_dir(fs, &work)?;
    let work_canon = fs
        .canonicalize(&work)
        .map_err(|err| Error::from_io("bridge.path_escape", err))?;
    let manifest_path = ws_root.join("manifest.json");
    let previous = load_saved_manifest(fs, &manifest_path)?;
    let mut saved = Vec::with_capacity(files.len());
    let mut new_paths = BTreeSet::new();
    for file in &files {
        new_paths.insert(file.path.clone());
        let dst = rel_path(&work, &file.path);
        refuse_symlink_walk(fs, &work, &file.path)?;
        let kept = reuse_existing(fs, &dst, file, &previous)?;
        let mtime_ms = if let Some(mtime) = kept {
            mtime
        } else {
            let key = BlobKey::parse(file.blob.clone()).map_err(map_store)?;
            let bytes = store.load_blob(&key)?;
            if bytes.len() as u64 != file.size
                || hex_encode(&hash_bytes(DOMAIN_BLOB, &bytes)) != file.blob
            {
                return Err(bridge_err(
                    "bridge.hash_mismatch",
                    format!("workspace blob {} failed its hash check", file.blob),
                ));
            }
            reject_disk_case_collision(fs, &dst)?;
            let mode = if file.exec { 0o755 } else { 0o644 };
            atomic_write_mode(fs, &paths.cas_tmp, &dst, &bytes, mode)
                .map_err(|err| Error::from_io("bridge.protocol", err))?;
            let _ = fs.set_file_mode(&dst, mode);
            fs.metadata(&dst)
                .ok()
                .and_then(|meta| meta.modified_ms)
                .unwrap_or(0)
        };
        let canon = fs
            .canonicalize(&dst)
            .map_err(|err| Error::from_io("bridge.path_escape", err))?;
        if !canon.starts_with(&work_canon) {
            return Err(bridge_err(
                "bridge.path_escape",
                format!("path {} escapes the workspace", file.path),
            ));
        }
        saved.push(SavedEntry {
            path: file.path.clone(),
            blob: file.blob.clone(),
            size: file.size,
            mtime_ms,
            exec: file.exec,
        });
    }
    for old in &previous {
        if new_paths.contains(&old.path) {
            continue;
        }
        let dst = rel_path(&work, &old.path);
        if fs.is_symlink(&dst).unwrap_or(true) && fs.metadata(&dst).is_ok() {
            return Err(bridge_err(
                "bridge.symlink_refused",
                format!("refusing to delete symlink {}", old.path),
            ));
        }
        if fs.metadata(&dst).is_ok() {
            fs.remove_file(&dst)
                .map_err(|err| Error::from_io("bridge.protocol", err))?;
        }
    }
    if clean {
        purge_untracked(fs, &work, &new_paths)?;
    }
    let body = canonical_json(&json!({
        "v": 1,
        "tree_hash": tree_hash,
        "ws_root_origin": ws_root_origin,
        "last_used_ms": host.clock.wall_ms(),
        "entries": saved.iter().map(|entry| json!({
            "path": entry.path,
            "blob": entry.blob,
            "size": entry.size,
            "mtime_ms": entry.mtime_ms,
            "exec": entry.exec,
        })).collect::<Vec<_>>(),
    }))?;
    atomic_write(fs, &paths.cas_tmp, &manifest_path, &body, FileMode::Private)
        .map_err(|err| Error::from_io("bridge.protocol", err))?;
    Ok(())
}

fn purge_untracked(fs: &dyn Fs, work: &Path, keep: &BTreeSet<String>) -> Result<()> {
    let mut dirs = vec![work.to_path_buf()];
    let mut doomed = Vec::new();
    while let Some(dir) = dirs.pop() {
        if fs.is_symlink(&dir).unwrap_or(false) {
            return Err(bridge_err(
                "bridge.symlink_refused",
                format!("refusing to clean symlink {}", dir.display()),
            ));
        }
        let entries = fs
            .read_dir(&dir)
            .map_err(|err| Error::from_io("bridge.protocol", err))?;
        for entry in entries {
            let child = dir.join(&entry.name);
            if fs.is_symlink(&child).unwrap_or(false) {
                return Err(bridge_err(
                    "bridge.symlink_refused",
                    format!("refusing to clean symlink {}", entry.name),
                ));
            }
            if entry.is_dir {
                dirs.push(child);
                continue;
            }
            let rel = child.strip_prefix(work).map_err(|_| {
                bridge_err("bridge.path_escape", "clean path escaped the workspace")
            })?;
            let rel = rel.to_string_lossy().replace('\\', "/");
            if !keep.contains(&rel) {
                doomed.push(child);
            }
        }
    }
    for path in doomed {
        fs.remove_file(&path)
            .map_err(|err| Error::from_io("bridge.protocol", err))?;
    }
    Ok(())
}

fn reclaim_bridge_workspaces<S: BridgeStore + ?Sized>(
    store: &S,
    host: &Host<'_>,
    paths: &BridgeServerPaths,
) -> Result<()> {
    let fs = host.fs;
    let entries = match fs.read_dir(&paths.workspaces_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(Error::from_io("bridge.protocol", err)),
    };
    let mut names = Vec::new();
    for entry in entries {
        if entry.name == "locks" || !is_hex64(&entry.name) || !entry.is_dir {
            continue;
        }
        names.push(entry.name);
    }
    names.sort();
    for ws_key in names {
        let dir = paths.workspaces_dir.join(&ws_key);
        if fs.is_symlink(&dir).unwrap_or(false) {
            return Err(bridge_err(
                "bridge.symlink_refused",
                format!("workspace {ws_key} is a symlink"),
            ));
        }
        let lock = paths.workspace_locks_dir.join(format!("{ws_key}.lock"));
        let Some(guard) = try_lock_with(fs, &lock, LockMode::Exclusive)? else {
            continue;
        };
        fs.remove_dir_all(&dir)
            .map_err(|err| Error::from_io("bridge.protocol", err))?;
        drop(guard);
        store.release_workspace(&ws_key)?;
    }
    Ok(())
}

fn parse_tree_files(manifest: &[u8]) -> Result<Vec<TreeFile>> {
    validate_tree_manifest(manifest).map_err(|err| {
        bridge_err(
            "bridge.path_escape",
            format!("tree manifest rejected: {}", err.message),
        )
    })?;
    let value: Value = serde_json::from_slice(manifest).map_err(|err| {
        bridge_err(
            "bridge.hash_mismatch",
            format!("tree manifest is not JSON: {err}"),
        )
    })?;
    reject_floats(&value)?;
    let entries = value
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| bridge_err("bridge.hash_mismatch", "tree manifest has no entries"))?;
    if entries.len() > MAX_BRIDGE_WORKSPACE_FILES {
        return Err(bridge_err(
            "bridge.limit_exceeded",
            "workspace exceeds 50000 files",
        ));
    }
    let mut files = Vec::with_capacity(entries.len());
    let mut seen = BTreeSet::new();
    let mut dir_prefixes = BTreeSet::new();
    let mut total = 0u64;
    for entry in entries {
        let path = entry
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| bridge_err("bridge.path_escape", "tree entry is missing a path"))?;
        let kind = entry.get("kind").and_then(Value::as_str).unwrap_or("");
        if kind == "symlink" {
            return Err(bridge_err(
                "bridge.symlink_refused",
                format!("symlink entry {path} is forbidden"),
            ));
        }
        if kind != "file" {
            return Err(bridge_err(
                "bridge.protocol",
                format!("unsupported tree entry kind {kind}"),
            ));
        }
        validate_crate_entry_path(path).map_err(|why| {
            bridge_err("bridge.path_escape", format!("path {path} rejected: {why}"))
        })?;
        if !seen.insert(path.to_string()) {
            return Err(bridge_err(
                "bridge.path_escape",
                format!("duplicate path {path}"),
            ));
        }
        if dir_prefixes.contains(path) {
            return Err(bridge_err(
                "bridge.path_escape",
                format!("file and directory collide at {path}"),
            ));
        }
        let mut prefix = String::new();
        let components = path.split('/').collect::<Vec<_>>();
        for component in &components[..components.len() - 1] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(component);
            if seen.contains(&prefix) {
                return Err(bridge_err(
                    "bridge.path_escape",
                    format!("file and directory collide at {prefix}"),
                ));
            }
            dir_prefixes.insert(prefix.clone());
        }
        let size = entry.get("size").and_then(Value::as_u64).ok_or_else(|| {
            bridge_err(
                "bridge.hash_mismatch",
                format!("entry {path} is missing size"),
            )
        })?;
        let blob = entry.get("blob").and_then(Value::as_str).ok_or_else(|| {
            bridge_err(
                "bridge.hash_mismatch",
                format!("entry {path} is missing blob"),
            )
        })?;
        if !is_hex64(blob) {
            return Err(bridge_err(
                "bridge.hash_mismatch",
                format!("entry {path} has a bad blob key"),
            ));
        }
        total = total.checked_add(size).ok_or_else(|| {
            bridge_err("bridge.limit_exceeded", "workspace byte total overflowed")
        })?;
        if total > MAX_BRIDGE_WORKSPACE_BYTES {
            return Err(bridge_err(
                "bridge.limit_exceeded",
                "workspace exceeds 2 GiB",
            ));
        }
        files.push(TreeFile {
            path: path.to_string(),
            size,
            blob: blob.to_string(),
            exec: entry.get("exec").and_then(Value::as_bool).unwrap_or(false),
        });
    }
    Ok(files)
}

fn find_case_collision(paths: &[String]) -> Option<(String, String)> {
    let mut seen = BTreeMap::<String, String>::new();
    for path in paths {
        let folded = path.to_ascii_lowercase();
        if let Some(previous) = seen.insert(folded, path.clone())
            && previous != *path
        {
            return Some((previous, path.clone()));
        }
    }
    None
}

fn reject_case_collisions(files: &[TreeFile]) -> Result<()> {
    let paths: Vec<String> = files.iter().map(|file| file.path.clone()).collect();
    if cfg!(windows)
        && let Some((left, right)) = find_case_collision(&paths)
    {
        return Err(bridge_err(
            "bridge.path_escape",
            format!("case-insensitive collision between {left} and {right}"),
        ));
    }
    Ok(())
}

fn reject_disk_case_collision(fs: &dyn Fs, dst: &Path) -> Result<()> {
    if !cfg!(windows) {
        return Ok(());
    }
    let Some(parent) = dst.parent() else {
        return Ok(());
    };
    let Some(name) = dst.file_name().and_then(|name| name.to_str()) else {
        return Err(bridge_err("bridge.path_escape", "path has no file name"));
    };
    let entries = match fs.read_dir(parent) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(Error::from_io("bridge.protocol", err)),
    };
    let folded = name.to_ascii_lowercase();
    for entry in entries {
        if entry.name != name && entry.name.to_ascii_lowercase() == folded {
            return Err(bridge_err(
                "bridge.path_escape",
                format!("case-insensitive collision with {}", entry.name),
            ));
        }
    }
    Ok(())
}

fn load_saved_manifest(fs: &dyn Fs, path: &Path) -> Result<Vec<SavedEntry>> {
    if fs.is_symlink(path).unwrap_or(false) {
        return Err(bridge_err(
            "bridge.symlink_refused",
            "manifest.json is a symlink",
        ));
    }
    let bytes = match fs.read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(Error::from_io("bridge.protocol", err)),
    };
    let value: Value = serde_json::from_slice(&bytes).map_err(|err| {
        bridge_err(
            "bridge.hash_mismatch",
            format!("manifest.json is not JSON: {err}"),
        )
    })?;
    reject_floats(&value)?;
    let entries = value.get("entries").and_then(Value::as_array);
    let Some(entries) = entries else {
        return Err(bridge_err(
            "bridge.hash_mismatch",
            "manifest.json has no entries",
        ));
    };
    let mut saved = Vec::new();
    for entry in entries {
        let path = entry.get("path").and_then(Value::as_str).unwrap_or("");
        if validate_crate_entry_path(path).is_err() {
            return Err(bridge_err(
                "bridge.path_escape",
                format!("saved manifest path {path} is invalid"),
            ));
        }
        saved.push(SavedEntry {
            path: path.to_string(),
            blob: entry
                .get("blob")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            size: entry.get("size").and_then(Value::as_u64).unwrap_or(0),
            mtime_ms: entry.get("mtime_ms").and_then(Value::as_u64).unwrap_or(0),
            exec: entry.get("exec").and_then(Value::as_bool).unwrap_or(false),
        });
    }
    Ok(saved)
}

fn reuse_existing(
    fs: &dyn Fs,
    dst: &Path,
    file: &TreeFile,
    previous: &[SavedEntry],
) -> Result<Option<u64>> {
    let Some(old) = previous.iter().find(|entry| entry.path == file.path) else {
        return Ok(None);
    };
    if old.blob != file.blob || old.size != file.size {
        return Ok(None);
    }
    if fs.is_symlink(dst).unwrap_or(false) {
        return Err(bridge_err(
            "bridge.symlink_refused",
            format!("existing path {} is a symlink", file.path),
        ));
    }
    let meta = match fs.metadata(dst) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(Error::from_io("bridge.protocol", err)),
    };
    if meta.is_dir || meta.len != file.size {
        return Ok(None);
    }
    let mtime = meta.modified_ms.unwrap_or(0);
    if mtime == old.mtime_ms && mtime != 0 {
        return Ok(Some(mtime));
    }
    let bytes = fs
        .read(dst)
        .map_err(|err| Error::from_io("bridge.protocol", err))?;
    if bytes.len() as u64 == file.size && hex_encode(&hash_bytes(DOMAIN_BLOB, &bytes)) == file.blob
    {
        Ok(Some(mtime))
    } else {
        Ok(None)
    }
}

fn refuse_symlink_walk(fs: &dyn Fs, root: &Path, rel: &str) -> Result<()> {
    let mut cursor = root.to_path_buf();
    if fs.is_symlink(&cursor).unwrap_or(false) {
        return Err(bridge_err(
            "bridge.symlink_refused",
            "workspace root is a symlink",
        ));
    }
    let parts: Vec<&str> = rel.split('/').collect();
    for (index, part) in parts.iter().enumerate() {
        cursor.push(part);
        if fs.is_symlink(&cursor).unwrap_or(false) {
            return Err(bridge_err(
                "bridge.symlink_refused",
                format!("path {rel} traverses a symlink"),
            ));
        }
        if index + 1 == parts.len() {
            break;
        }
        match fs.metadata(&cursor) {
            Ok(meta) if meta.is_dir => {}
            Ok(_) => {
                return Err(bridge_err(
                    "bridge.path_escape",
                    format!("path {rel} traverses a non-directory"),
                ));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs.create_dir_all(&cursor)
                    .map_err(|err| Error::from_io("bridge.protocol", err))?;
            }
            Err(err) => return Err(Error::from_io("bridge.protocol", err)),
        }
    }
    Ok(())
}

fn rel_path(root: &Path, rel: &str) -> PathBuf {
    let mut path = root.to_path_buf();
    for part in rel.split('/') {
        path.push(part);
    }
    path
}

fn ensure_real_dir(fs: &dyn Fs, path: &Path) -> Result<()> {
    if fs.is_symlink(path).unwrap_or(false) {
        return Err(bridge_err(
            "bridge.symlink_refused",
            format!("symlink refused at {}", path.display()),
        ));
    }
    fs.create_dir_all(path)
        .map_err(|err| Error::from_io("bridge.protocol", err))?;
    if fs.is_symlink(path).unwrap_or(false) {
        return Err(bridge_err(
            "bridge.symlink_refused",
            format!("symlink refused at {}", path.display()),
        ));
    }
    Ok(())
}

fn lock_deadline(host: &Host<'_>, secs: u64) -> u64 {
    let secs = if secs == 0 {
        DEFAULT_LOCK_TIMEOUT_SECS
    } else {
        secs
    };
    host.clock
        .mono_ns()
        .saturating_add(secs.saturating_mul(1_000_000_000))
}

fn exec_with<S: BridgeStore + ?Sized>(
    store: &S,
    host: &Host<'_>,
    paths: &BridgeServerPaths,
    spec: &BridgeExecSpec,
    slots: &Arc<AtomicUsize>,
    peer_closed: &dyn Fn() -> bool,
    emit: &mut dyn FnMut(ExecStreamFrame) -> Result<()>,
) -> Result<BridgeExecOutcome> {
    validate_exec_spec(spec)?;
    let slot = ExecSlotGuard::try_acquire(slots)?;
    let fs = host.fs;
    let lock_path = paths
        .workspace_locks_dir
        .join(format!("{}.lock", spec.ws_key));
    let _lock = lock_with(
        fs,
        &lock_path,
        LockMode::Exclusive,
        Some(lock_deadline(host, spec.lock_timeout_secs)),
        host.clock,
    )
    .map_err(map_lock)?;
    let work = paths.workspaces_dir.join(&spec.ws_key).join("work");
    if fs.is_symlink(&work).unwrap_or(false) {
        return Err(bridge_err(
            "bridge.symlink_refused",
            "workspace root is a symlink",
        ));
    }
    let work_canon = fs
        .canonicalize(&work)
        .map_err(|_| bridge_err("bridge.bad_args", "workspace is not materialized"))?;
    let cwd = resolve_cwd_dir(&work, &work_canon, &spec.rel_cwd).map_err(map_cwd_error)?;
    let tool = resolve_bridge_tool(&spec.argv[0], &cwd, &work_canon, fs)?;
    let env = bridge_child_env(paths, &spec.env);
    let mut child = ProcessTree::spawn_direct(&DirectCommand {
        argv: &spec.argv,
        tool_path: &tool,
        invoked: "",
        cwd: &cwd,
        env: &env,
        inherit: &[],
        sandbox: None,
        grants: None,
        stdio: SupervisedStdio::PipedNullStdin,
    })
    .map_err(|err| bridge_err("bridge.protocol", map_spawn_error(err).message))?;
    let pid = child.id();
    let stdout = child.take_stdout();
    let stderr = child.take_stderr();
    let (tx, rx) = mpsc::sync_channel(STREAM_QUEUE);
    let mut threads = Vec::new();
    if let Some(stdout) = stdout {
        let tx = tx.clone();
        threads.push(thread::spawn(move || pump_pipe(stdout, tx, true)));
    }
    if let Some(stderr) = stderr {
        let tx = tx.clone();
        threads.push(thread::spawn(move || pump_pipe(stderr, tx, false)));
    }
    drop(tx);
    let mut live = LiveChild {
        child,
        rx: Some(rx),
        threads,
        reaped: false,
    };
    let timeout = Duration::from_secs(spec.timeout_secs);
    let started = Instant::now();
    let mut last_io = Instant::now();
    let mut last_beat = Instant::now();
    let mut kill_reason: Option<&'static str> = None;
    let mut kill_at: Option<Instant> = None;
    let mut emit_error: Option<Error> = None;
    loop {
        if kill_reason.is_none()
            && (peer_closed() || termination_requested() || started.elapsed() >= timeout)
        {
            kill_reason = Some(if started.elapsed() >= timeout {
                "timeout"
            } else if termination_requested() {
                "interrupted"
            } else {
                "disconnect"
            });
            kill_at = Some(Instant::now());
            let _ = live.child.kill();
        }
        let rx = live.rx.as_ref().expect("exec channel is open");
        match rx.recv_timeout(EXEC_POLL) {
            Ok(PipeChunk::Stdout(bytes)) if kill_reason.is_none() => {
                last_io = Instant::now();
                last_beat = last_io;
                if let Err(err) = emit(ExecStreamFrame::Stdout(bytes)) {
                    kill_reason = Some("disconnect");
                    kill_at = Some(Instant::now());
                    let _ = live.child.kill();
                    emit_error = Some(err);
                }
            }
            Ok(PipeChunk::Stderr(bytes)) if kill_reason.is_none() => {
                last_io = Instant::now();
                last_beat = last_io;
                if let Err(err) = emit(ExecStreamFrame::Stderr(bytes)) {
                    kill_reason = Some("disconnect");
                    kill_at = Some(Instant::now());
                    let _ = live.child.kill();
                    emit_error = Some(err);
                }
            }
            Ok(_) => {}
            Err(RecvTimeoutError::Timeout) => {
                if kill_at.is_some_and(|at| at.elapsed() > Duration::from_secs(2)) {
                    break;
                }
                if kill_reason.is_none()
                    && last_io.elapsed() >= HEARTBEAT_INTERVAL
                    && last_beat.elapsed() >= HEARTBEAT_INTERVAL
                {
                    if let Err(err) = emit(ExecStreamFrame::Heartbeat) {
                        kill_reason = Some("disconnect");
                        kill_at = Some(Instant::now());
                        let _ = live.child.kill();
                        emit_error = Some(err);
                    } else {
                        last_beat = Instant::now();
                    }
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    let status = live.reap()?;
    drop(slot);
    if let Some(err) = emit_error {
        return Err(err);
    }
    if let Some(reason) = kill_reason {
        return Err(killed_error(reason, pid));
    }
    let code = status.code().unwrap_or(-1);
    let outputs = hash_outputs(store, fs, &work, &work_canon, &spec.outputs)?;
    emit(ExecStreamFrame::Exit {
        code,
        outputs: outputs.clone(),
    })?;
    drop(_lock);
    Ok(BridgeExecOutcome {
        exit_code: code,
        pid,
        outputs,
    })
}

enum PipeChunk {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
}

fn pump_pipe<R: Read>(mut reader: R, tx: SyncSender<PipeChunk>, stdout: bool) {
    let mut buf = vec![0u8; MAX_BRIDGE_STREAM_CHUNK];
    loop {
        match reader.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let chunk = if stdout {
                    PipeChunk::Stdout(buf[..n].to_vec())
                } else {
                    PipeChunk::Stderr(buf[..n].to_vec())
                };
                if tx.send(chunk).is_err() {
                    break;
                }
            }
        }
    }
}

struct LiveChild {
    child: ProcessTree,
    rx: Option<Receiver<PipeChunk>>,
    threads: Vec<JoinHandle<()>>,
    reaped: bool,
}

impl LiveChild {
    fn reap(&mut self) -> io::Result<std::process::ExitStatus> {
        if self.reaped {
            return Err(io::Error::other("child already reaped"));
        }
        if let Some(rx) = self.rx.as_ref() {
            let start = Instant::now();
            loop {
                match rx.recv_timeout(Duration::from_millis(20)) {
                    Ok(_) => {}
                    Err(RecvTimeoutError::Disconnected) => break,
                    Err(RecvTimeoutError::Timeout) => {
                        if start.elapsed() > Duration::from_secs(2) {
                            break;
                        }
                    }
                }
            }
        }
        let status = self.child.wait()?;
        self.reaped = true;
        self.rx.take();
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
        Ok(status)
    }
}

impl Drop for LiveChild {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.child.kill();
            let _ = self.reap();
        }
    }
}

fn validate_exec_spec(spec: &BridgeExecSpec) -> Result<()> {
    if !is_hex64(&spec.ws_key) {
        return Err(bridge_err(
            "bridge.protocol",
            "ws_key is not 64 lowercase hex",
        ));
    }
    if spec.argv.is_empty() || spec.argv.len() > MAX_EXEC_ARGV {
        return Err(bridge_err("bridge.bad_args", "argv length is out of range"));
    }
    if spec.argv[0].is_empty() {
        return Err(bridge_err("bridge.bad_args", "argv[0] is empty"));
    }
    let mut argv_bytes = 0usize;
    for arg in &spec.argv {
        if arg.contains('\0') {
            return Err(bridge_err("bridge.bad_args", "argv contains NUL"));
        }
        argv_bytes = argv_bytes.saturating_add(arg.len());
        if argv_bytes > MAX_EXEC_ARGV_BYTES {
            return Err(bridge_err("bridge.limit_exceeded", "argv exceeds 64 KiB"));
        }
    }
    if spec.rel_cwd != "." {
        validate_crate_entry_path(&spec.rel_cwd)
            .map_err(|why| bridge_err("bridge.path_escape", format!("rel_cwd rejected: {why}")))?;
    }
    if spec.env.len() > MAX_EXEC_ENV_VARS {
        return Err(bridge_err(
            "bridge.limit_exceeded",
            "env exceeds 128 variables",
        ));
    }
    let mut env_bytes = 0usize;
    for (key, value) in &spec.env {
        validate_exec_env_pair(key, value)
            .map_err(|err| bridge_err("bridge.bad_args", err.message))?;
        env_bytes = env_bytes
            .saturating_add(key.len())
            .saturating_add(value.len());
        if env_bytes > MAX_EXEC_ENV_BYTES {
            return Err(bridge_err("bridge.limit_exceeded", "env exceeds 64 KiB"));
        }
    }
    if spec.outputs.len() > MAX_EXEC_OUTPUTS {
        return Err(bridge_err(
            "bridge.limit_exceeded",
            "outputs exceed 256 entries",
        ));
    }
    for output in &spec.outputs {
        validate_crate_entry_path(output).map_err(|why| {
            bridge_err(
                "bridge.path_escape",
                format!("output path {output} rejected: {why}"),
            )
        })?;
    }
    if !(1..=3600).contains(&spec.timeout_secs) {
        return Err(bridge_err(
            "bridge.bad_args",
            "timeout_secs must be between 1 and 3600",
        ));
    }
    Ok(())
}

fn bridge_child_env(
    paths: &BridgeServerPaths,
    request_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for (key, value) in std::env::vars() {
        if value.is_empty() {
            continue;
        }
        let upper = key.to_ascii_uppercase();
        if PRESERVE_ENV.contains(&upper.as_str()) || upper.starts_with("VSCMD_") {
            env_upsert(&mut env, &upper, value);
        }
    }
    env_upsert(
        &mut env,
        "XQUA_HOME",
        paths.xqua_home.to_string_lossy().into_owned(),
    );
    if !env.keys().any(|key| key.eq_ignore_ascii_case("LANG")) {
        env_upsert(&mut env, "LANG", "C.UTF-8".to_string());
    }
    for (key, value) in request_env {
        env_upsert(&mut env, key, value.clone());
    }
    env
}

fn resolve_bridge_tool(arg0: &str, cwd: &Path, work_canon: &Path, fs: &dyn Fs) -> Result<PathBuf> {
    let path = Path::new(arg0);
    if path.is_absolute() {
        return accept_tool(path, work_canon, true);
    }
    if arg0.contains('/') || arg0.contains('\\') {
        let mut cursor = cwd.to_path_buf();
        for component in path.components() {
            match component {
                Component::CurDir => {}
                Component::ParentDir => {
                    if !cursor.pop() || !cursor.starts_with(work_canon) {
                        return Err(bridge_err(
                            "bridge.path_escape",
                            "tool path escapes workspace",
                        ));
                    }
                }
                Component::Normal(part) => {
                    cursor.push(part);
                    if fs.is_symlink(&cursor).unwrap_or(false) {
                        return Err(bridge_err(
                            "bridge.symlink_refused",
                            "relative tool traverses a symlink",
                        ));
                    }
                }
                Component::Prefix(_) | Component::RootDir => {
                    return Err(bridge_err("bridge.bad_args", "tool path is absolute"));
                }
            }
        }
        return accept_tool(&cursor, work_canon, false);
    }
    let raw_path = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&raw_path) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let canon_dir = fs.canonicalize(&dir).unwrap_or(dir.clone());
        if is_ancestor_or_descendant(&canon_dir, work_canon) {
            continue;
        }
        #[cfg(windows)]
        let candidates = {
            let mut found = vec![dir.join(arg0)];
            if path.extension().is_none() {
                let exts =
                    std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
                for ext in exts.split(';').filter(|ext| !ext.is_empty()) {
                    found.push(dir.join(format!("{arg0}{ext}")));
                }
            }
            found
        };
        #[cfg(not(windows))]
        let candidates = vec![dir.join(arg0)];
        for candidate in candidates {
            if let Ok(found) = accept_tool(&candidate, work_canon, true) {
                return Ok(found);
            }
        }
    }
    Err(bridge_err(
        "bridge.bad_args",
        format!("tool {arg0} was not found on PATH"),
    ))
}

fn accept_tool(path: &Path, work_canon: &Path, allow_external_symlink: bool) -> Result<PathBuf> {
    if is_executable_regular_file(path) {
        return Ok(path.to_path_buf());
    }
    let canon = std::fs::canonicalize(path).map_err(|_| {
        bridge_err(
            "bridge.bad_args",
            format!("tool {} was not found", path.display()),
        )
    })?;
    if !is_executable_regular_file(&canon) {
        return Err(bridge_err(
            "bridge.bad_args",
            format!("tool {} is not an executable file", path.display()),
        ));
    }
    let inside = canon.starts_with(work_canon) || path.starts_with(work_canon);
    if inside || !allow_external_symlink {
        return Err(bridge_err(
            "bridge.symlink_refused",
            format!("tool {} is a symlink", path.display()),
        ));
    }
    Ok(path.to_path_buf())
}

fn hash_outputs<S: BridgeStore + ?Sized>(
    store: &S,
    fs: &dyn Fs,
    work: &Path,
    work_canon: &Path,
    outputs: &[String],
) -> Result<Vec<BridgeOutputEntry>> {
    let mut hashed = Vec::with_capacity(outputs.len());
    for output in outputs {
        refuse_symlink_walk(fs, work, output)?;
        let path = rel_path(work, output);
        if fs.is_symlink(&path).unwrap_or(false) {
            return Err(bridge_err(
                "bridge.symlink_refused",
                format!("output {output} is a symlink"),
            ));
        }
        let bytes = fs.read(&path).map_err(|_| {
            bridge_err(
                "bridge.protocol",
                format!("declared output {output} is missing"),
            )
        })?;
        if bytes.len() as u64 > MAX_BRIDGE_BLOB_BYTES {
            return Err(bridge_err(
                "bridge.limit_exceeded",
                "output exceeds 256 MiB",
            ));
        }
        let canon = fs
            .canonicalize(&path)
            .map_err(|err| Error::from_io("bridge.path_escape", err))?;
        if !canon.starts_with(work_canon) {
            return Err(bridge_err(
                "bridge.path_escape",
                format!("output {output} escapes the workspace"),
            ));
        }
        let key = store.store_blob(&bytes)?;
        hashed.push(BridgeOutputEntry {
            path: output.clone(),
            blob: key.as_str().to_string(),
            size: bytes.len() as u64,
        });
    }
    Ok(hashed)
}

fn map_cwd_error(err: Error) -> Error {
    if err.code.contains("symlink") || err.message.contains("symlink") {
        bridge_err("bridge.symlink_refused", err.message)
    } else if err.code.contains("escape") || err.message.contains("escape") {
        bridge_err("bridge.path_escape", err.message)
    } else {
        bridge_err("bridge.bad_args", err.message)
    }
}

fn killed_error(reason: &str, pid: u32) -> Error {
    let (code, message) = match reason {
        "timeout" => ("bridge.timeout", "exec exceeded timeout; child tree killed"),
        "interrupted" => ("bridge.timeout", "exec interrupted; child tree killed"),
        _ => (
            "bridge.protocol",
            "client disconnected during exec; child tree killed",
        ),
    };
    bridge_err(code, message).with_detail_list("pid", vec![pid.to_string()])
}

fn bridge_err(code: &'static str, message: impl Into<String>) -> Error {
    let message = message.into();
    match code {
        "bridge.bad_args" => Error::usage(code, message),
        "bridge.symlink_refused" | "bridge.path_escape" | "bridge.hash_mismatch" => {
            Error::invariant(code, message)
        }
        _ => Error::operational(code, message),
    }
}

fn map_store(err: Error) -> Error {
    match err.code.as_str() {
        "cas.missing" | "cas.corrupt" | "cas.bad_key" | "cas.bad_tree" | "cas.root_missing" => {
            bridge_err("bridge.hash_mismatch", err.message)
        }
        "lock.timeout" => bridge_err("bridge.exec_busy", err.message),
        _ => err,
    }
}

fn map_lock(err: Error) -> Error {
    if err.is_lock_timeout() {
        bridge_err("bridge.exec_busy", "workspace lock timed out")
    } else {
        err
    }
}

fn fatal_session(err: &Error) -> bool {
    matches!(
        err.code.as_str(),
        "bridge.auth_failed" | "bridge.protocol" | "bridge.vsock_unavailable"
    )
}

fn response_error(header: &BridgeResponse) -> Error {
    let code = match header.code.as_str() {
        "bridge.bad_args" => "bridge.bad_args",
        "bridge.symlink_refused" => "bridge.symlink_refused",
        "bridge.path_escape" => "bridge.path_escape",
        "bridge.hash_mismatch" => "bridge.hash_mismatch",
        "bridge.limit_exceeded" => "bridge.limit_exceeded",
        "bridge.timeout" => "bridge.timeout",
        "bridge.exec_busy" => "bridge.exec_busy",
        "bridge.auth_failed" => "bridge.auth_failed",
        _ => "bridge.protocol",
    };
    bridge_err(
        code,
        if header.message.is_empty() {
            "bridge request failed".to_string()
        } else {
            header.message.clone()
        },
    )
}

fn map_response_error(header: &BridgeResponse) -> Result<()> {
    Err(response_error(header))
}

fn expect_ok(header: &BridgeResponse) -> Result<()> {
    if header.ok {
        Ok(())
    } else {
        map_response_error(header)
    }
}

fn reject_floats(value: &Value) -> Result<()> {
    match value {
        Value::Number(number) if number.is_f64() => Err(bridge_err(
            "bridge.protocol",
            "bridge JSON forbids floating point numbers",
        )),
        Value::Array(items) => {
            for item in items {
                reject_floats(item)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for item in map.values() {
                reject_floats(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn read_request<R: BufRead>(reader: &mut R) -> Result<Option<BridgeRequest>> {
    let Some(line) = read_header_line(reader)? else {
        return Ok(None);
    };
    let value: Value = serde_json::from_str(&line)
        .map_err(|err| bridge_err("bridge.protocol", format!("malformed bridge header: {err}")))?;
    reject_floats(&value)?;
    serde_json::from_value(value)
        .map(Some)
        .map_err(|err| bridge_err("bridge.protocol", format!("malformed bridge header: {err}")))
}

fn read_response<R: BufRead>(reader: &mut R) -> Result<BridgeResponse> {
    let line = read_header_line(reader)?
        .ok_or_else(|| bridge_err("bridge.protocol", "unexpected EOF in bridge response"))?;
    let value: Value = serde_json::from_str(&line)
        .map_err(|err| bridge_err("bridge.protocol", format!("malformed bridge header: {err}")))?;
    reject_floats(&value)?;
    serde_json::from_value(value)
        .map_err(|err| bridge_err("bridge.protocol", format!("malformed bridge header: {err}")))
}

fn read_header_line<R: BufRead>(reader: &mut R) -> Result<Option<String>> {
    let mut raw = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .map_err(|err| Error::from_io("bridge.protocol", err))?;
        if available.is_empty() {
            if raw.is_empty() {
                return Ok(None);
            }
            return Err(bridge_err(
                "bridge.protocol",
                "unexpected EOF in bridge header",
            ));
        }
        if let Some(pos) = available.iter().position(|byte| *byte == b'\n') {
            if raw.len() + pos + 1 > MAX_BRIDGE_HEADER_BYTES {
                return Err(bridge_err(
                    "bridge.protocol",
                    "bridge header exceeds 64 KiB",
                ));
            }
            raw.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            if raw.last() == Some(&b'\r') {
                raw.pop();
            }
            let text = String::from_utf8(raw)
                .map_err(|_| bridge_err("bridge.protocol", "bridge header is not valid UTF-8"))?;
            return Ok(Some(text));
        }
        if raw.len() + available.len() > MAX_BRIDGE_HEADER_BYTES {
            return Err(bridge_err(
                "bridge.protocol",
                "bridge header exceeds 64 KiB",
            ));
        }
        let len = available.len();
        raw.extend_from_slice(available);
        reader.consume(len);
    }
}

fn read_payload<R: Read>(reader: &mut R, len: u64, cap: u64) -> Result<Vec<u8>> {
    if len > cap {
        return Err(bridge_err("bridge.limit_exceeded", "payload exceeds cap"));
    }
    let size = usize::try_from(len)
        .map_err(|_| bridge_err("bridge.limit_exceeded", "payload length overflows"))?;
    let mut buf = vec![0u8; size];
    if size > 0 {
        reader
            .read_exact(&mut buf)
            .map_err(|err| Error::from_io("bridge.protocol", err))?;
    }
    Ok(buf)
}

fn write_header<W: Write>(writer: &mut W, header: &impl Serialize) -> Result<()> {
    write_frame(writer, header, &[])
}

fn write_frame<W: Write>(writer: &mut W, header: &impl Serialize, payload: &[u8]) -> Result<()> {
    let mut bytes =
        serde_json::to_vec(header).map_err(|err| bridge_err("bridge.protocol", err.to_string()))?;
    if bytes.len() + 1 > MAX_BRIDGE_HEADER_BYTES {
        return Err(bridge_err(
            "bridge.protocol",
            "bridge header exceeds 64 KiB",
        ));
    }
    bytes.push(b'\n');
    writer
        .write_all(&bytes)
        .map_err(|err| Error::from_io("bridge.protocol", err))?;
    if !payload.is_empty() {
        writer
            .write_all(payload)
            .map_err(|err| Error::from_io("bridge.protocol", err))?;
    }
    writer
        .flush()
        .map_err(|err| Error::from_io("bridge.protocol", err))?;
    Ok(())
}

fn write_error<W: Write>(writer: &mut W, id: Option<u64>, err: &Error) -> Result<()> {
    write_header(
        writer,
        &BridgeResponse {
            v: 1,
            id: id.unwrap_or(0),
            ok: false,
            code: err.code.clone(),
            message: err.message.clone(),
            ..BridgeResponse::default()
        },
    )
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        io::Cursor,
        path::PathBuf,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        thread,
        time::{Duration, Instant},
    };

    use serde_json::json;
    use xqua_cas::{
        BlobKey, TreeHash, canonical_json,
        hash::{DOMAIN_BLOB, DOMAIN_TREE, hash_bytes, hex_encode},
        validate_tree_manifest,
    };
    use xqua_os::Host;

    #[cfg(unix)]
    use super::is_executable_regular_file;
    use super::{
        AuthMode, AuthenticatedSession, BRIDGE_PROTOCOL, BridgeExecSpec, BridgeResponse,
        BridgeServerPaths, BridgeStore, ExecStreamFrame, RedactedSecret, Result, bridge_err,
        compute_ws_key, constant_time_secrets_eq, exec_with, find_case_collision, is_hex64,
        map_store, materialize_with, run_connection,
    };

    struct MemCas {
        blobs: Mutex<BTreeMap<String, Vec<u8>>>,
        trees: Mutex<BTreeMap<String, Vec<u8>>>,
        roots: Mutex<Vec<String>>,
    }

    impl MemCas {
        fn new() -> Self {
            Self {
                blobs: Mutex::new(BTreeMap::new()),
                trees: Mutex::new(BTreeMap::new()),
                roots: Mutex::new(Vec::new()),
            }
        }

        fn roots(&self) -> Vec<String> {
            self.roots.lock().expect("roots").clone()
        }
    }

    impl BridgeStore for MemCas {
        fn blob_exists(&self, key: &str) -> Result<bool> {
            Ok(self.blobs.lock().expect("blobs").contains_key(key))
        }

        fn store_blob(&self, bytes: &[u8]) -> Result<BlobKey> {
            let key = hex_encode(&hash_bytes(DOMAIN_BLOB, bytes));
            self.blobs
                .lock()
                .expect("blobs")
                .insert(key.clone(), bytes.to_vec());
            BlobKey::parse(key).map_err(map_store)
        }

        fn load_blob(&self, key: &BlobKey) -> Result<Vec<u8>> {
            self.blobs
                .lock()
                .expect("blobs")
                .get(key.as_str())
                .cloned()
                .ok_or_else(|| bridge_err("bridge.hash_mismatch", "blob missing"))
        }

        fn store_tree(&self, manifest: &[u8]) -> Result<TreeHash> {
            validate_tree_manifest(manifest)
                .map_err(|err| bridge_err("bridge.hash_mismatch", err.message))?;
            let key = hex_encode(&hash_bytes(DOMAIN_TREE, manifest));
            self.trees
                .lock()
                .expect("trees")
                .insert(key.clone(), manifest.to_vec());
            TreeHash::parse(key).map_err(map_store)
        }

        fn pin_workspace(&self, ws_key: &str, tree: &TreeHash) -> Result<()> {
            if !self
                .trees
                .lock()
                .expect("trees")
                .contains_key(tree.as_str())
            {
                return Err(bridge_err("bridge.hash_mismatch", "tree missing"));
            }
            self.roots
                .lock()
                .expect("roots")
                .push(format!("bridge-ws-{ws_key}"));
            Ok(())
        }

        fn release_workspace(&self, ws_key: &str) -> Result<()> {
            let name = format!("bridge-ws-{ws_key}");
            self.roots
                .lock()
                .expect("roots")
                .retain(|root| root != &name);
            Ok(())
        }
    }

    fn line(value: serde_json::Value) -> Vec<u8> {
        let mut bytes = serde_json::to_vec(&value).expect("json");
        bytes.push(b'\n');
        bytes
    }

    fn nonce(byte: u8) -> RedactedSecret {
        RedactedSecret::new(hex_encode(&[byte; 32])).expect("nonce")
    }

    #[test]
    fn test_bridge_auth_constant_time_gate() {
        let expected = nonce(0x11);
        let wrong = nonce(0x22);
        let same = RedactedSecret::new(expected.expose()).expect("copy");
        assert!(constant_time_secrets_eq(&same, &expected));
        assert!(!constant_time_secrets_eq(&wrong, &expected));

        let denied = AuthenticatedSession::new().hello_vsock(wrong.expose(), &expected);
        assert_eq!(denied.expect_err("bad nonce").code, "bridge.auth_failed");
        let denied_short = AuthenticatedSession::new().hello_vsock("abc", &expected);
        assert_eq!(
            denied_short.expect_err("short nonce").code,
            "bridge.auth_failed"
        );
        let verified = AuthenticatedSession::new()
            .hello_vsock(expected.expose(), &expected)
            .expect("good nonce");
        assert!(verified.is_verified());
        let stdio = AuthenticatedSession::new()
            .hello_stdio(1, BRIDGE_PROTOCOL)
            .expect("stdio hello");
        assert!(stdio.is_verified());
        assert_eq!(
            AuthenticatedSession::new()
                .hello_stdio(2, BRIDGE_PROTOCOL)
                .expect_err("bad version")
                .code,
            "bridge.protocol"
        );

        let host = Host::real();
        let root = xqua_test_support::scratch("bridge-auth");
        let paths = BridgeServerPaths::new(
            root.join("bridge-workspaces"),
            root.join("bridge-workspaces/locks"),
            root.join("cas-tmp"),
            root.join("home"),
        );
        let store = MemCas::new();
        let slots = Arc::new(AtomicUsize::new(0));
        let stop = AtomicBool::new(false);
        let active = AtomicUsize::new(1);
        let mut output = Vec::new();
        let err = run_connection(
            &store,
            &host,
            &paths,
            &slots,
            &stop,
            &active,
            AuthMode::Vsock(&expected),
            &|| false,
            &mut Cursor::new(line(json!({
                "v": 1,
                "id": 4,
                "op": "has_blobs",
                "keys": []
            }))),
            &mut output,
        )
        .expect_err("unauthenticated op");
        assert_eq!(err.code, "bridge.auth_failed");
        let early_reply: BridgeResponse =
            serde_json::from_slice(output.trim_ascii_end()).expect("error json");
        assert!(!early_reply.ok);
        assert_eq!(early_reply.code, "bridge.auth_failed");

        output.clear();
        run_connection(
            &store,
            &host,
            &paths,
            &slots,
            &stop,
            &active,
            AuthMode::Vsock(&expected),
            &|| false,
            &mut Cursor::new(line(json!({
                "v": 1,
                "id": 9,
                "op": "hello",
                "protocol": BRIDGE_PROTOCOL,
                "transport": "vsock",
                "nonce": wrong.expose(),
            }))),
            &mut output,
        )
        .expect_err("wrong nonce");
        let wrong_reply: BridgeResponse =
            serde_json::from_slice(output.trim_ascii_end()).expect("error json");
        assert_eq!(wrong_reply.code, "bridge.auth_failed");

        output.clear();
        run_connection(
            &store,
            &host,
            &paths,
            &slots,
            &stop,
            &active,
            AuthMode::Stdio,
            &|| false,
            &mut Cursor::new(line(json!({
                "v": 1,
                "id": 3,
                "op": "hello",
                "protocol": BRIDGE_PROTOCOL,
                "transport": "stdio",
            }))),
            &mut output,
        )
        .expect("stdio hello");
        let hello_reply: BridgeResponse =
            serde_json::from_slice(output.trim_ascii_end()).expect("hello json");
        assert!(hello_reply.ok);
        assert_eq!(hello_reply.protocol, BRIDGE_PROTOCOL);
    }

    fn scratch_paths(tag: &str) -> (PathBuf, BridgeServerPaths) {
        let root = xqua_test_support::scratch(tag);
        let paths = BridgeServerPaths::new(
            root.join("bridge-workspaces"),
            root.join("bridge-workspaces/locks"),
            root.join("cas-tmp"),
            root.join("home"),
        );
        (root, paths)
    }

    type ManifestParts = (String, Vec<u8>, Vec<(String, Vec<u8>)>);

    fn manifest_for(files: &[(&str, &[u8])]) -> ManifestParts {
        let mut blobs = Vec::new();
        let mut entries = Vec::new();
        for (path, bytes) in files {
            let key = hex_encode(&hash_bytes(DOMAIN_BLOB, bytes));
            entries.push(json!({
                "path": path,
                "kind": "file",
                "size": bytes.len() as u64,
                "blob": key,
                "exec": false,
            }));
            blobs.push((key, bytes.to_vec()));
        }
        let manifest = canonical_json(&json!({ "entries": entries })).expect("manifest");
        let tree = hex_encode(&hash_bytes(DOMAIN_TREE, &manifest));
        (tree, manifest, blobs)
    }

    #[test]
    fn test_bridge_incremental_delta_sync() {
        let collision = find_case_collision(&["Readme.md".to_string(), "README.md".to_string()]);
        assert!(collision.is_some());
        assert!(find_case_collision(&["a.txt".to_string(), "b.txt".to_string()]).is_none());

        let host = Host::real();
        let (_root, paths) = scratch_paths("bridge-delta");
        let store = MemCas::new();
        let ws_key = compute_ws_key("linux", Some("Debian"), "/src/app");
        assert!(is_hex64(&ws_key));

        let (tree, manifest, blobs) = manifest_for(&[("a.txt", b"alpha"), ("c.txt", b"see")]);
        for (_key, bytes) in &blobs {
            store.store_blob(bytes).expect("blob");
        }
        materialize_with(
            &store, &host, &paths, &ws_key, &tree, "/src/app", &manifest, 5, false,
        )
        .expect("first materialize");
        let work = paths.workspaces_dir.join(&ws_key).join("work");
        std::fs::create_dir_all(work.join("target")).expect("target dir");
        std::fs::write(work.join("target/app.o"), b"object").expect("untracked");

        let (tree2, manifest2, blobs2) = manifest_for(&[("a.txt", b"alpha2"), ("b.txt", b"beta")]);
        for (_key, bytes) in &blobs2 {
            store.store_blob(bytes).expect("blob");
        }
        materialize_with(
            &store, &host, &paths, &ws_key, &tree2, "/src/app", &manifest2, 5, false,
        )
        .expect("delta");
        assert_eq!(std::fs::read(work.join("a.txt")).expect("a"), b"alpha2");
        assert_eq!(std::fs::read(work.join("b.txt")).expect("b"), b"beta");
        assert!(!work.join("c.txt").exists());
        assert_eq!(
            std::fs::read(work.join("target/app.o")).expect("obj"),
            b"object"
        );
        assert!(
            store
                .roots()
                .iter()
                .any(|root| root == &format!("bridge-ws-{ws_key}"))
        );
        let saved = std::fs::read(paths.workspaces_dir.join(&ws_key).join("manifest.json"))
            .expect("manifest");
        let saved: serde_json::Value = serde_json::from_slice(&saved).expect("json");
        assert_eq!(saved["tree_hash"], tree2);

        let (bad_tree, bad_manifest, _) = manifest_for(&[("CON", b"nope")]);
        let err = materialize_with(
            &store,
            &host,
            &paths,
            &ws_key,
            &bad_tree,
            "/src/app",
            &bad_manifest,
            5,
            false,
        )
        .expect_err("reserved name");
        assert_eq!(err.code, "bridge.path_escape");

        #[cfg(unix)]
        {
            let outside = paths.cas_tmp.join("outside");
            std::fs::create_dir_all(&outside).expect("outside");
            std::os::unix::fs::symlink(&outside, work.join("link")).expect("symlink");
            let (link_tree, link_manifest, link_blobs) = manifest_for(&[("link/evil.txt", b"x")]);
            for (_key, bytes) in &link_blobs {
                store.store_blob(bytes).expect("blob");
            }
            let err = materialize_with(
                &store,
                &host,
                &paths,
                &ws_key,
                &link_tree,
                "/src/app",
                &link_manifest,
                5,
                false,
            )
            .expect_err("symlink");
            assert_eq!(err.code, "bridge.symlink_refused");
        }
    }

    #[cfg(unix)]
    fn native_tool(name: &str) -> PathBuf {
        let mut candidates = Vec::new();
        if let Some(path) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path) {
                candidates.push(dir.join(name));
            }
        }
        candidates.push(PathBuf::from(format!(
            "/usr/lib/cargo/bin/coreutils/{name}"
        )));
        candidates.push(PathBuf::from(format!("/usr/bin/{name}")));
        candidates.push(PathBuf::from(format!("/bin/{name}")));
        for candidate in &candidates {
            if is_executable_regular_file(candidate) {
                return candidate.clone();
            }
            if let Ok(canon) = std::fs::canonicalize(candidate)
                && is_executable_regular_file(&canon)
            {
                return canon;
            }
        }
        panic!("native tool {name} was not found");
    }

    fn test_echo_argv(msg: &str) -> Vec<String> {
        #[cfg(unix)]
        {
            vec![
                native_tool("echo").to_string_lossy().into_owned(),
                msg.to_string(),
            ]
        }
        #[cfg(windows)]
        {
            let comspec = std::env::var("COMSPEC")
                .unwrap_or_else(|_| r"C:\Windows\System32\cmd.exe".to_string());
            vec![comspec, "/C".to_string(), format!("echo {msg}")]
        }
    }

    fn test_sleep_argv() -> Vec<String> {
        #[cfg(unix)]
        {
            vec![
                native_tool("sleep").to_string_lossy().into_owned(),
                "30".to_string(),
            ]
        }
        #[cfg(windows)]
        {
            let sys_root =
                std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
            let ping = PathBuf::from(sys_root)
                .join("System32")
                .join("ping.exe")
                .to_string_lossy()
                .into_owned();
            vec![
                ping,
                "-n".to_string(),
                "30".to_string(),
                "127.0.0.1".to_string(),
            ]
        }
    }

    #[test]
    fn test_bridge_live_exec_streaming_and_disconnect_kill() {
        let host = Host::real();
        let (_root, paths) = scratch_paths("bridge-exec");
        let store = MemCas::new();
        let ws_key = compute_ws_key("linux", None, "/src/exec");
        let (tree, manifest, _) = manifest_for(&[]);
        materialize_with(
            &store,
            &host,
            &paths,
            &ws_key,
            &tree,
            "/src/exec",
            &manifest,
            5,
            false,
        )
        .expect("empty workspace");
        let slots = Arc::new(AtomicUsize::new(0));
        let spec = BridgeExecSpec {
            ws_key: ws_key.clone(),
            argv: test_echo_argv("hello-bridge"),
            rel_cwd: ".".to_string(),
            env: BTreeMap::new(),
            outputs: Vec::new(),
            timeout_secs: 30,
            lock_timeout_secs: 5,
        };
        let mut stdout = Vec::new();
        let outcome = exec_with(
            &store,
            &host,
            &paths,
            &spec,
            &slots,
            &|| false,
            &mut |frame| {
                if let ExecStreamFrame::Stdout(bytes) = frame {
                    stdout.extend_from_slice(&bytes);
                }
                Ok(())
            },
        )
        .expect("echo");
        assert_eq!(outcome.exit_code, 0);
        assert!(String::from_utf8_lossy(&stdout).contains("hello-bridge"));

        let spec = BridgeExecSpec {
            ws_key,
            argv: test_sleep_argv(),
            rel_cwd: ".".to_string(),
            env: BTreeMap::new(),
            outputs: Vec::new(),
            timeout_secs: 30,
            lock_timeout_secs: 5,
        };
        let closed = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&closed);
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(40));
            flag.store(true, Ordering::Release);
        });
        let started = Instant::now();
        let err = exec_with(
            &store,
            &host,
            &paths,
            &spec,
            &slots,
            &|| closed.load(Ordering::Acquire),
            &mut |_frame| Ok(()),
        )
        .expect_err("disconnect");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "kill did not return quickly"
        );
        assert_eq!(err.code, "bridge.protocol");
        let _pid: u32 = err.detail["pid"][0].parse().expect("pid");
        #[cfg(unix)]
        assert!(
            !std::path::Path::new(&format!("/proc/{_pid}")).exists(),
            "pid {_pid} still alive"
        );
    }
}
