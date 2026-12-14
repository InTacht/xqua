//! `ssh://` remote CAS transport over persistent lazy `xqua server --stdio` child.

use std::{
    io::{BufReader, BufWriter, Read, Write},
    path::PathBuf,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use serde::Deserialize;
use serde_json::json;
use xqua_cas::{
    BlobKey, TreeHash, canonical_json,
    hash::{DOMAIN_BLOB, DOMAIN_TREE, hash_bytes, hex_encode, is_hex64},
    validate_tree_manifest,
};
use xqua_os::{Error, Result};

use crate::{
    ClientConfig, ObjectRef, RemoteCapabilities, RemoteCas, RemoteUrl, SharedKind,
    frame::{
        MAX_BATCH_KEYS, MAX_RECORD_BYTES, MAX_SHARED_CANDIDATES, MAX_SHARED_ENVELOPE_BYTES,
        MAX_TREE_BYTES, SharedUnitEnvelope, validate_record_payload, verify_shared_envelope,
    },
    http::{backoff_delay, retryable_error},
    stdio::{MAX_STDIO_HEADER_BYTES, read_exact_vec, read_line_capped},
};

/// Decoupled kill-and-reap handle for the SSH child process.
///
/// Never locked during stdin/stdout I/O so the timeout watchdog can terminate
/// and reap a wedged child without pipe-lock deadlock.
struct ChildKill {
    child: Mutex<Option<Child>>,
    killed: AtomicBool,
}

impl ChildKill {
    fn new(child: Child) -> Self {
        Self {
            child: Mutex::new(Some(child)),
            killed: AtomicBool::new(false),
        }
    }

    fn kill_and_reap(&self) {
        self.killed.store(true, Ordering::Release);
        let mut slot = self.child.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(mut child) = slot.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn try_wait_finished(&self) -> bool {
        let mut slot = self.child.lock().unwrap_or_else(|p| p.into_inner());
        match slot.as_mut() {
            Some(child) => match child.try_wait() {
                Ok(Some(_)) => {
                    *slot = None;
                    true
                }
                Ok(None) => false,
                Err(_) => {
                    *slot = None;
                    true
                }
            },
            None => true,
        }
    }

    fn was_killed(&self) -> bool {
        self.killed.load(Ordering::Acquire)
    }
}

struct SshSession {
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    kill: Arc<ChildKill>,
    _stderr_drain: Option<std::thread::JoinHandle<()>>,
    capabilities: RemoteCapabilities,
}

#[derive(Deserialize)]
struct StdioHeader {
    v: u32,
    id: Option<u64>,
    ok: bool,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    server_version: Option<String>,
    #[serde(default)]
    capabilities: Option<Vec<String>>,
    #[serde(default)]
    writable: Option<bool>,
    #[serde(default)]
    missing: Option<Vec<ObjectRef>>,
    #[serde(default)]
    found: Option<bool>,
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    payload_len: Option<u64>,
    #[serde(default)]
    keys: Option<Vec<String>>,
}

/// Persistent lazy SSH transport invoking `xqua server --stdio`.
pub struct SshTransport {
    program: PathBuf,
    args: Vec<String>,
    sanitized: String,
    config: ClientConfig,
    next_id: AtomicU64,
    rpc_lock: Mutex<()>,
    session: Mutex<Option<SshSession>>,
}

impl SshTransport {
    /// Construct a lazy `ssh://` transport using `config.ssh_bin`, `XQUA_SSH_BIN`, or `"ssh"`.
    pub fn new(
        user: Option<String>,
        host: String,
        port: Option<u16>,
        path: String,
        config: ClientConfig,
    ) -> Self {
        let sanitized = RemoteUrl::Ssh {
            user: user.clone(),
            host: host.clone(),
            port,
            path: path.clone(),
        }
        .sanitized();
        let program = config
            .ssh_bin
            .clone()
            .or_else(|| std::env::var_os("XQUA_SSH_BIN").map(PathBuf::from))
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| PathBuf::from("ssh"));
        let args = build_ssh_args(
            user.as_deref(),
            &host,
            port,
            &path,
            config.connect_timeout.as_secs().max(1),
        );
        Self {
            program,
            args,
            sanitized,
            config,
            next_id: AtomicU64::new(1),
            rpc_lock: Mutex::new(()),
            session: Mutex::new(None),
        }
    }

    /// Construct an `SshTransport` with an explicit executable and argument list (for tests).
    pub fn with_program(
        program: PathBuf,
        args: Vec<String>,
        sanitized_url: String,
        config: ClientConfig,
    ) -> Self {
        Self {
            program,
            args,
            sanitized: sanitized_url,
            config,
            next_id: AtomicU64::new(1),
            rpc_lock: Mutex::new(()),
            session: Mutex::new(None),
        }
    }

    fn run_rpc_with_retries<F, T>(&self, mut op: F) -> Result<T>
    where
        F: FnMut(&mut SshSession, u64) -> Result<(T, bool)> + Send + 'static,
        T: Send + 'static,
    {
        let _rpc_guard = self.rpc_lock.lock().unwrap_or_else(|p| p.into_inner());
        let max_attempts = self.config.retries.max(1);
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let (returned_op, res) = self.run_single_rpc(op);
            match res {
                Ok(val) => return Ok(val),
                Err(err) => {
                    if let Some(next_op) = returned_op
                        && retryable_error(&err)
                        && attempt < max_attempts
                    {
                        op = next_op;
                        std::thread::sleep(backoff_delay(attempt, &[]));
                        continue;
                    }
                    return Err(err);
                }
            }
        }
    }

    fn run_single_rpc<F, T>(&self, mut op: F) -> (Option<F>, Result<T>)
    where
        F: FnMut(&mut SshSession, u64) -> Result<(T, bool)> + Send + 'static,
        T: Send + 'static,
    {
        let session = {
            let mut slot = self.session.lock().unwrap_or_else(|p| p.into_inner());
            slot.take()
        };
        let mut active = match session {
            Some(s) => s,
            None => match self.spawn_and_hello() {
                Ok(s) => s,
                Err(err) => return (Some(op), Err(err)),
            },
        };
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let kill = Arc::clone(&active.kill);

        let (tx, rx) = mpsc::channel();
        let timeout = self.config.request_timeout;

        let spawn_res = std::thread::Builder::new()
            .name("xqua-ssh-rpc".to_string())
            .spawn(move || {
                let res = op(&mut active, id);
                let _ = tx.send((op, active, res));
            });
        if let Err(e) = spawn_res {
            kill.kill_and_reap();
            return (
                None,
                Err(Error::operational("remote.transport", e.to_string())),
            );
        }

        match rx.recv_timeout(timeout) {
            Ok((returned_op, returned_session, Ok((val, keep_alive)))) => {
                if keep_alive && !returned_session.kill.was_killed() {
                    *self.session.lock().unwrap_or_else(|p| p.into_inner()) =
                        Some(returned_session);
                } else {
                    returned_session.kill.kill_and_reap();
                }
                (Some(returned_op), Ok(val))
            }
            Ok((returned_op, returned_session, Err(err))) => {
                let recoverable = matches!(
                    err.code.as_str(),
                    "remote.read_only"
                        | "remote.quota_exceeded"
                        | "remote.hash_mismatch"
                        | "remote.corrupt"
                        | "remote.body_too_large"
                        | "remote.not_found"
                ) && !returned_session.kill.was_killed();
                if recoverable {
                    *self.session.lock().unwrap_or_else(|p| p.into_inner()) =
                        Some(returned_session);
                } else {
                    returned_session.kill.kill_and_reap();
                }
                (Some(returned_op), Err(err))
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                kill.kill_and_reap();
                (
                    None,
                    Err(Error::operational(
                        "remote.timeout",
                        format!("SSH RPC exceeded {}s timeout", timeout.as_secs()),
                    )),
                )
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                kill.kill_and_reap();
                (
                    None,
                    Err(Error::operational(
                        "remote.transport",
                        "SSH RPC worker disconnected",
                    )),
                )
            }
        }
    }

    fn spawn_and_hello(&self) -> Result<SshSession> {
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| {
            Error::operational(
                "remote.transport",
                format!("failed to spawn {}: {e}", self.program.display()),
            )
        })?;

        let stdin = child.stdin.take().ok_or_else(|| {
            Error::operational("remote.transport", "SSH child missing stdin pipe")
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            Error::operational("remote.transport", "SSH child missing stdout pipe")
        })?;
        let stderr = child.stderr.take();
        let stderr_drain = stderr.and_then(|mut err_pipe| {
            std::thread::Builder::new()
                .name("xqua-ssh-stderr".to_string())
                .spawn(move || {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = err_pipe.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                    }
                })
                .ok()
        });

        let kill = Arc::new(ChildKill::new(child));
        let mut session = SshSession {
            stdin: BufWriter::new(stdin),
            stdout: BufReader::new(stdout),
            kill: Arc::clone(&kill),
            _stderr_drain: stderr_drain,
            capabilities: RemoteCapabilities {
                protocol: "xqua-remote-v1".to_string(),
                transport: "ssh".to_string(),
                capabilities: Vec::new(),
                server_version: None,
                writable: None,
            },
        };

        let hello_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        let timeout = self.config.connect_timeout.min(self.config.request_timeout);

        let spawn_res = std::thread::Builder::new()
            .name("xqua-ssh-hello".to_string())
            .spawn(move || {
                let res = send_hello(&mut session, hello_id);
                let _ = tx.send((session, res));
            });
        if let Err(e) = spawn_res {
            kill.kill_and_reap();
            return Err(Error::operational("remote.transport", e.to_string()));
        }
        match rx.recv_timeout(timeout) {
            Ok((mut ready_session, Ok(caps))) => {
                ready_session.capabilities = caps;
                Ok(ready_session)
            }
            Ok((failed_session, Err(err))) => {
                failed_session.kill.kill_and_reap();
                Err(err)
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                kill.kill_and_reap();
                Err(Error::operational(
                    "remote.timeout",
                    "SSH hello handshake timed out",
                ))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                kill.kill_and_reap();
                Err(Error::operational(
                    "remote.transport",
                    "SSH hello handshake disconnected",
                ))
            }
        }
    }
}

impl Drop for SshTransport {
    fn drop(&mut self) {
        if let Some(session) = self
            .session
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            let SshSession {
                stdin,
                stdout,
                kill,
                ..
            } = session;
            drop(stdin);
            drop(stdout);
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if kill.try_wait_finished() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            kill.kill_and_reap();
        }
    }
}

impl RemoteCas for SshTransport {
    fn transport_name(&self) -> &'static str {
        "ssh"
    }

    fn sanitized_url(&self) -> String {
        self.sanitized.clone()
    }

    fn health(&self) -> Result<RemoteCapabilities> {
        self.run_rpc_with_retries(|session, id| {
            let hdr =
                send_and_read_header(session, id, &json!({"v": 1, "id": id, "op": "health"}))?;
            Ok((parse_capabilities(&hdr)?, true))
        })
    }

    fn find_missing(&self, refs: &[ObjectRef]) -> Result<Vec<ObjectRef>> {
        let mut missing = Vec::new();
        for chunk in refs.chunks(MAX_BATCH_KEYS) {
            let chunk_vec = chunk.to_vec();
            let part = self.run_rpc_with_retries(move |session, id| {
                let hdr = send_and_read_header(
                    session,
                    id,
                    &json!({
                        "v": 1,
                        "id": id,
                        "op": "find_missing",
                        "objects": chunk_vec,
                    }),
                )?;
                Ok((hdr.missing.unwrap_or_default(), true))
            })?;
            missing.extend(part);
        }
        Ok(missing)
    }

    fn get_blob(&self, key: &BlobKey) -> Result<Option<Vec<u8>>> {
        let key_str = key.as_str().to_string();
        let cap = self.config.max_blob_bytes;
        let bytes_opt = self.run_rpc_with_retries(move |session, id| {
            let hdr = send_and_read_header(
                session,
                id,
                &json!({"v": 1, "id": id, "op": "get", "kind": "blob", "key": key_str}),
            )?;
            if !hdr.found.unwrap_or(false) {
                return Ok((None, true));
            }
            let payload = read_stdio_payload(session, &hdr, cap)?;
            Ok((Some(payload), true))
        })?;
        let Some(bytes) = bytes_opt else {
            return Ok(None);
        };
        if hex_encode(&hash_bytes(DOMAIN_BLOB, &bytes)) != key.as_str() {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                format!("ssh blob {} failed BLAKE3 verification", key.as_str()),
            ));
        }
        Ok(Some(bytes))
    }

    fn put_blob(&self, key: &BlobKey, bytes: &[u8]) -> Result<()> {
        if bytes.len() as u64 > self.config.max_blob_bytes {
            return Err(Error::operational(
                "remote.body_too_large",
                format!("blob exceeds {} byte cap", self.config.max_blob_bytes),
            ));
        }
        if hex_encode(&hash_bytes(DOMAIN_BLOB, bytes)) != key.as_str() {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                format!("blob {} BLAKE3 digest mismatch", key.as_str()),
            ));
        }
        let key_str = key.as_str().to_string();
        let data = bytes.to_vec();
        self.run_rpc_with_retries(move |session, id| {
            let req = json!({
                "v": 1,
                "id": id,
                "op": "put",
                "kind": "blob",
                "key": key_str,
                "digest": key_str,
                "payload_len": data.len(),
            });
            let _ = send_with_payload_and_read_header(session, id, &req, &data)?;
            Ok(((), true))
        })
    }

    fn get_tree(&self, key: &TreeHash) -> Result<Option<Vec<u8>>> {
        let key_str = key.as_str().to_string();
        let bytes_opt = self.run_rpc_with_retries(move |session, id| {
            let hdr = send_and_read_header(
                session,
                id,
                &json!({"v": 1, "id": id, "op": "get", "kind": "tree", "key": key_str}),
            )?;
            if !hdr.found.unwrap_or(false) {
                return Ok((None, true));
            }
            let payload = read_stdio_payload(session, &hdr, MAX_TREE_BYTES as u64)?;
            Ok((Some(payload), true))
        })?;
        let Some(bytes) = bytes_opt else {
            return Ok(None);
        };
        if hex_encode(&hash_bytes(DOMAIN_TREE, &bytes)) != key.as_str() {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                format!("ssh tree {} failed BLAKE3 verification", key.as_str()),
            ));
        }
        validate_tree_manifest(&bytes)
            .map_err(|e| Error::invariant("remote.corrupt", e.message))?;
        Ok(Some(bytes))
    }

    fn put_tree(&self, key: &TreeHash, bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_TREE_BYTES {
            return Err(Error::operational(
                "remote.body_too_large",
                "tree manifest exceeds 16 MiB cap",
            ));
        }
        if hex_encode(&hash_bytes(DOMAIN_TREE, bytes)) != key.as_str() {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                format!("tree {} BLAKE3 digest mismatch", key.as_str()),
            ));
        }
        validate_tree_manifest(bytes).map_err(|e| Error::invariant("remote.corrupt", e.message))?;
        let key_str = key.as_str().to_string();
        let data = bytes.to_vec();
        self.run_rpc_with_retries(move |session, id| {
            let req = json!({
                "v": 1,
                "id": id,
                "op": "put",
                "kind": "tree",
                "key": key_str,
                "digest": key_str,
                "payload_len": data.len(),
            });
            let _ = send_with_payload_and_read_header(session, id, &req, &data)?;
            Ok(((), true))
        })
    }

    fn get_record(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let _ = crate::frame::validate_record_key(key)?;
        let key_str = key.to_string();
        let res_opt = self.run_rpc_with_retries(move |session, id| {
            let hdr = send_and_read_header(
                session,
                id,
                &json!({"v": 1, "id": id, "op": "get", "kind": "record", "key": key_str}),
            )?;
            if !hdr.found.unwrap_or(false) {
                return Ok((None, true));
            }
            let digest = hdr.digest.clone();
            let payload = read_stdio_payload(session, &hdr, MAX_RECORD_BYTES as u64)?;
            Ok((Some((digest, payload)), true))
        })?;
        let Some((digest_opt, payload)) = res_opt else {
            return Ok(None);
        };
        let digest_hex = digest_opt.ok_or_else(|| {
            Error::invariant("remote.corrupt", "stdio record response missing digest")
        })?;
        let _ = validate_record_payload(key, &payload, Some(&digest_hex))?;
        Ok(Some(payload))
    }

    fn put_record(&self, key: &str, payload: &[u8]) -> Result<()> {
        let digest = validate_record_payload(key, payload, None)?;
        let digest_hex = hex_encode(&digest);
        let key_str = key.to_string();
        let data = payload.to_vec();
        self.run_rpc_with_retries(move |session, id| {
            let req = json!({
                "v": 1,
                "id": id,
                "op": "put",
                "kind": "record",
                "key": key_str,
                "digest": digest_hex,
                "payload_len": data.len(),
            });
            let _ = send_with_payload_and_read_header(session, id, &req, &data)?;
            Ok(((), true))
        })
    }

    fn list_shared(&self, kind: SharedKind, pre: &str) -> Result<Vec<String>> {
        if !is_hex64(pre) {
            return Err(Error::usage(
                "remote.corrupt",
                "shared pre must be 64 lowercase hex",
            ));
        }
        let kind_str = kind.as_str().to_string();
        let pre_str = pre.to_string();
        self.run_rpc_with_retries(move |session, id| {
            let hdr = send_and_read_header(
                session,
                id,
                &json!({"v": 1, "id": id, "op": "list_shared", "kind": kind_str, "pre": pre_str}),
            )?;
            let mut keys: Vec<String> = hdr
                .keys
                .unwrap_or_default()
                .into_iter()
                .filter(|k| is_hex64(k))
                .collect();
            keys.truncate(MAX_SHARED_CANDIDATES);
            Ok((keys, true))
        })
    }

    fn get_shared(
        &self,
        kind: SharedKind,
        pre: &str,
        key: &str,
    ) -> Result<Option<SharedUnitEnvelope>> {
        if !is_hex64(pre) || !is_hex64(key) {
            return Err(Error::usage(
                "remote.corrupt",
                "shared pre and key must be 64 lowercase hex",
            ));
        }
        let kind_str = kind.as_str().to_string();
        let pre_str = pre.to_string();
        let key_str = key.to_string();
        let bytes_opt = self.run_rpc_with_retries(move |session, id| {
            let hdr = send_and_read_header(
                session,
                id,
                &json!({
                    "v": 1,
                    "id": id,
                    "op": "get_shared",
                    "kind": kind_str,
                    "pre": pre_str,
                    "key": key_str,
                }),
            )?;
            if !hdr.found.unwrap_or(false) {
                return Ok((None, true));
            }
            let payload = read_stdio_payload(session, &hdr, MAX_SHARED_ENVELOPE_BYTES as u64)?;
            Ok((Some(payload), true))
        })?;
        let Some(bytes) = bytes_opt else {
            return Ok(None);
        };
        let env: SharedUnitEnvelope = serde_json::from_slice(&bytes).map_err(|e| {
            Error::invariant(
                "remote.corrupt",
                format!("invalid shared envelope JSON: {e}"),
            )
        })?;
        verify_shared_envelope(&env, kind, pre, key)?;
        Ok(Some(env))
    }

    fn put_shared(&self, envelope: &SharedUnitEnvelope) -> Result<()> {
        verify_shared_envelope(envelope, envelope.kind, &envelope.pre, &envelope.key)?;
        let payload = canonical_json(envelope)?;
        if payload.len() > MAX_SHARED_ENVELOPE_BYTES {
            return Err(Error::operational(
                "remote.body_too_large",
                "shared envelope exceeds 256 KiB cap",
            ));
        }
        let kind_str = envelope.kind.as_str().to_string();
        let pre_str = envelope.pre.clone();
        let key_str = envelope.key.clone();
        self.run_rpc_with_retries(move |session, id| {
            let req = json!({
                "v": 1,
                "id": id,
                "op": "put_shared",
                "kind": kind_str,
                "pre": pre_str,
                "key": key_str,
                "payload_len": payload.len(),
            });
            let _ = send_with_payload_and_read_header(session, id, &req, &payload)?;
            Ok(((), true))
        })
    }
}

/// Build the hardened OpenSSH `argv` without single quotes around `<path>`.
pub fn build_ssh_args(
    user: Option<&str>,
    host: &str,
    port: Option<u16>,
    path: &str,
    connect_timeout_secs: u64,
) -> Vec<String> {
    let bare_host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let target = match user {
        Some(u) => format!("{u}@{bare_host}"),
        None => bare_host.to_string(),
    };
    let mut args = vec![
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        format!("ConnectTimeout={connect_timeout_secs}"),
        "-o".to_string(),
        "ServerAliveInterval=15".to_string(),
        "-o".to_string(),
        "ServerAliveCountMax=3".to_string(),
        "-T".to_string(),
    ];
    if let Some(p) = port {
        args.push("-p".to_string());
        args.push(p.to_string());
    }
    args.push("--".to_string());
    args.push(target);
    args.push("xqua".to_string());
    args.push("server".to_string());
    args.push("--stdio".to_string());
    args.push("--data-dir".to_string());
    args.push(path.to_string());
    args
}

fn send_hello(session: &mut SshSession, id: u64) -> Result<RemoteCapabilities> {
    let hdr = send_and_read_header(session, id, &json!({"v": 1, "id": id, "op": "hello"}))?;
    parse_capabilities(&hdr)
}

fn parse_capabilities(hdr: &StdioHeader) -> Result<RemoteCapabilities> {
    let protocol = hdr
        .protocol
        .clone()
        .unwrap_or_else(|| "xqua-remote-v1".to_string());
    if protocol != "xqua-remote-v1" {
        return Err(Error::operational(
            "remote.protocol",
            format!("unsupported remote protocol: {protocol}"),
        ));
    }
    Ok(RemoteCapabilities {
        protocol,
        transport: "ssh".to_string(),
        capabilities: hdr.capabilities.clone().unwrap_or_default(),
        server_version: hdr.server_version.clone(),
        writable: hdr.writable,
    })
}

fn send_and_read_header(
    session: &mut SshSession,
    expected_id: u64,
    req: &serde_json::Value,
) -> Result<StdioHeader> {
    let mut line = serde_json::to_vec(req)
        .map_err(|e| Error::operational("remote.protocol", e.to_string()))?;
    line.push(b'\n');
    session
        .stdin
        .write_all(&line)
        .and_then(|_| session.stdin.flush())
        .map_err(|e| Error::from_io("remote.transport", e))?;
    read_and_check_header(session, expected_id)
}

fn send_with_payload_and_read_header(
    session: &mut SshSession,
    expected_id: u64,
    req: &serde_json::Value,
    payload: &[u8],
) -> Result<StdioHeader> {
    let mut line = serde_json::to_vec(req)
        .map_err(|e| Error::operational("remote.protocol", e.to_string()))?;
    line.push(b'\n');
    session
        .stdin
        .write_all(&line)
        .and_then(|_| session.stdin.write_all(payload))
        .and_then(|_| session.stdin.flush())
        .map_err(|e| Error::from_io("remote.transport", e))?;
    read_and_check_header(session, expected_id)
}

fn read_and_check_header(session: &mut SshSession, expected_id: u64) -> Result<StdioHeader> {
    let line = read_line_capped(&mut session.stdout, MAX_STDIO_HEADER_BYTES)?
        .ok_or_else(|| Error::operational("remote.transport", "SSH stdio closed unexpectedly"))?;
    let hdr: StdioHeader = serde_json::from_str(&line).map_err(|e| {
        Error::operational(
            "remote.protocol",
            format!("invalid stdio response JSON: {e}"),
        )
    })?;
    if hdr.v != 1 || hdr.id != Some(expected_id) {
        session.kill.kill_and_reap();
        return Err(Error::operational(
            "remote.protocol",
            format!(
                "stdio correlation mismatch: expected id {expected_id}, got {:?}",
                hdr.id
            ),
        ));
    }
    if !hdr.ok {
        let code = hdr.code.as_deref().unwrap_or("remote.protocol");
        let msg = hdr.message.as_deref().unwrap_or("remote stdio error");
        return Err(match code {
            "remote.hash_mismatch" => Error::invariant("remote.hash_mismatch", msg),
            "remote.corrupt" => Error::invariant("remote.corrupt", msg),
            "remote.symlink_refused" => Error::invariant("remote.symlink_refused", msg),
            _ => Error::operational(code, msg),
        });
    }
    Ok(hdr)
}

fn read_stdio_payload(session: &mut SshSession, hdr: &StdioHeader, cap: u64) -> Result<Vec<u8>> {
    let len = hdr.payload_len.ok_or_else(|| {
        session.kill.kill_and_reap();
        Error::operational("remote.protocol", "stdio response missing payload_len")
    })?;
    if len > cap {
        session.kill.kill_and_reap();
        return Err(Error::operational(
            "remote.body_too_large",
            format!("stdio payload {len} exceeds {cap} byte cap"),
        ));
    }
    match read_exact_vec(&mut session.stdout, len) {
        Ok(bytes) => Ok(bytes),
        Err(err) => {
            session.kill.kill_and_reap();
            Err(err)
        }
    }
}
