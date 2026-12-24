//! `xqua server`: self-hostable HTTP/1.1 and `--stdio` remote CAS server,
//! plus the single-user `bridge-v1` daemon (`--bridge` / `--bridge-stdio`).

use std::{
    io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use clap::Args;
use serde::Deserialize;
use serde_json::json;
use xqua_cas::Cas;
use xqua_home::{Home, RealEnv};
use xqua_os::{Error, FileMode, Host, LockMode, Result, atomic_write, termination_requested};
use xqua_remote::{
    DEFAULT_EXEC_MAX_CONCURRENT, DEFAULT_EXEC_MAX_WORKSPACE_BYTES, DEFAULT_EXEC_TIMEOUT_SECS,
    DEFAULT_MAX_BLOB_BYTES, DEFAULT_SERVER_MAX_BYTES, DEFAULT_SERVER_MAX_CONNECTIONS,
    ExecSandboxMode, ExecServerConfig, RedactedSecret, ServerConfig, normalize_http_prefix,
    serve_stdio, start_server_with_exec, validate_exec_server_config,
};

/// `xqua server` arguments.
#[derive(Args, Debug)]
pub struct ServerArgs {
    /// TCP bind address in HTTP mode (default 127.0.0.1:7878).
    #[arg(long, value_name = "ADDR")]
    pub listen: Option<SocketAddr>,
    /// Server storage root (defaults to `<home>/remote-server` in HTTP mode; required with `--stdio`).
    #[arg(long = "data-dir", value_name = "PATH")]
    pub data_dir: Option<PathBuf>,
    /// Optional URL path prefix for reverse-proxy mounting (e.g. `/cas`).
    #[arg(long, default_value = "", value_name = "PATH")]
    pub prefix: String,
    /// Environment variable name holding the read-only bearer token.
    #[arg(long = "read-token-env", value_name = "VAR")]
    pub read_token_env: Option<String>,
    /// Environment variable name holding the read-write bearer token.
    #[arg(long = "write-token-env", value_name = "VAR")]
    pub write_token_env: Option<String>,
    /// Reject all writes (`PUT` returns `403 remote.read_only`).
    #[arg(long = "read-only")]
    pub read_only: bool,
    /// Maximum stored bytes before LRU eviction (default 10 GiB, min 1024).
    #[arg(long = "max-bytes", default_value_t = DEFAULT_SERVER_MAX_BYTES, value_name = "N")]
    pub max_bytes: u64,
    /// Maximum single blob size in bytes (default 256 MiB).
    #[arg(long = "max-blob-bytes", default_value_t = DEFAULT_MAX_BLOB_BYTES, value_name = "N")]
    pub max_blob_bytes: u64,
    /// Maximum concurrent HTTP connections (`1..=512`, default 64).
    #[arg(long = "max-connections", default_value_t = DEFAULT_SERVER_MAX_CONNECTIONS, value_name = "N")]
    pub max_connections: usize,
    /// Enable the read-only HTML status dashboard at `{prefix}/`.
    #[arg(long)]
    pub ui: bool,
    /// Serve the framing protocol over stdin/stdout (used by `ssh://` remotes).
    #[arg(long)]
    pub stdio: bool,
    /// Enable opt-in sandboxed remote execution (`POST {prefix}/v1/exec`, `exec-v1`).
    #[arg(long)]
    pub exec: bool,
    /// Environment variable name holding the exec bearer token.
    #[arg(long = "exec-token-env", value_name = "VAR")]
    pub exec_token_env: Option<String>,
    /// Remote exec sandbox enforcement (`require` or `auto`, default `require`).
    #[arg(long = "exec-sandbox", value_name = "MODE")]
    pub exec_sandbox: Option<String>,
    /// Maximum concurrent remote executions (`1..=64`, default `4`).
    #[arg(long = "exec-max-concurrent", value_name = "N")]
    pub exec_max_concurrent: Option<usize>,
    /// Maximum remote execution timeout in seconds (`1..=3600`, default `300`).
    #[arg(long = "exec-timeout-secs", value_name = "N")]
    pub exec_timeout_secs: Option<u64>,
    /// Maximum materialized/captured workspace bytes per exec (`1024..=10737418240`, default `268435456`).
    #[arg(long = "exec-max-workspace-bytes", value_name = "N")]
    pub exec_max_workspace_bytes: Option<u64>,
    /// Emit readiness JSON on stdout once listening in HTTP mode.
    #[arg(long)]
    pub json: bool,
    /// Serve the persistent single-user `bridge-v1` daemon over AF_VSOCK / AF_HYPERV.
    #[arg(long)]
    pub bridge: bool,
    /// Serve `bridge-v1` over stdin/stdout (fallback when vsock is unavailable).
    #[arg(long = "bridge-stdio")]
    pub bridge_stdio: bool,
    /// Internal launcher: print the unified bridge readiness line and exit.
    #[arg(long, hide = true)]
    pub bootstrap: bool,
    /// Idle exit for `xqua server --bridge` (default 1800 seconds).
    #[arg(long = "idle-timeout-secs", value_name = "SECS")]
    pub idle_timeout_secs: Option<u64>,
}

fn read_token_env_var(name: &str) -> Result<RedactedSecret> {
    let val = std::env::var(name).ok().unwrap_or_default();
    RedactedSecret::new(val).ok_or_else(|| {
        Error::operational(
            "server.token_env_missing",
            format!("token environment variable {name} is unset or empty"),
        )
    })
}

/// Run `xqua server`.
pub fn run(host: &Host<'_>, args: &ServerArgs, timeout_ns: u64) -> Result<()> {
    let any_exec_subflag = args.exec_token_env.is_some()
        || args.exec_sandbox.is_some()
        || args.exec_max_concurrent.is_some()
        || args.exec_timeout_secs.is_some()
        || args.exec_max_workspace_bytes.is_some();

    if args.bridge || args.bridge_stdio || args.bootstrap || args.idle_timeout_secs.is_some() {
        return run_bridge_mode(host, args, timeout_ns, any_exec_subflag);
    }

    if args.stdio {
        if args.listen.is_some() || args.ui || args.exec || any_exec_subflag {
            return Err(Error::usage(
                "server.conflicting_flags",
                "--stdio cannot be combined with --listen, --ui, or --exec*",
            ));
        }
        let Some(ref data_dir) = args.data_dir else {
            return Err(Error::usage(
                "server.data_dir_required",
                "--data-dir is required when running `xqua server --stdio`",
            ));
        };
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        return serve_stdio(
            data_dir,
            args.read_only,
            args.max_bytes,
            args.max_blob_bytes,
            stdin.lock(),
            stdout.lock(),
        );
    }

    if !args.exec && any_exec_subflag {
        return Err(Error::usage(
            "server.conflicting_flags",
            "--exec-* flags require --exec",
        ));
    }
    if args.exec && args.read_only {
        return Err(Error::usage(
            "server.conflicting_flags",
            "--exec cannot be combined with --read-only",
        ));
    }

    let mut exec_cfg = if args.exec {
        let sandbox = match args.exec_sandbox.as_deref() {
            None => ExecSandboxMode::Require,
            Some(text) => ExecSandboxMode::parse(text).ok_or_else(|| {
                Error::usage(
                    "server.bad_exec_config",
                    format!("invalid --exec-sandbox {text:?}; expected require or auto"),
                )
            })?,
        };
        let cfg = ExecServerConfig {
            sandbox,
            max_concurrent: args
                .exec_max_concurrent
                .unwrap_or(DEFAULT_EXEC_MAX_CONCURRENT),
            timeout_secs: args.exec_timeout_secs.unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS),
            max_workspace_bytes: args
                .exec_max_workspace_bytes
                .unwrap_or(DEFAULT_EXEC_MAX_WORKSPACE_BYTES),
            supervisor: std::env::current_exe().ok(),
            exec_token: None,
        };
        validate_exec_server_config(&cfg)?;
        Some(cfg)
    } else {
        None
    };

    let listen = args
        .listen
        .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7878));
    let data_dir = match &args.data_dir {
        Some(dir) => dir.clone(),
        None => {
            let deadline = Some(host.clock.mono_ns().saturating_add(timeout_ns));
            let home = Home::resolve(&RealEnv, host)?
                .with_lock_deadline(deadline)
                .with_lock_timeout(Some(timeout_ns));
            home.ensure_with(host, deadline, Some(&xqua_record::JournalUpgrade))?;
            home.path("remote-server")
        }
    };

    let read_token = match &args.read_token_env {
        Some(var) => Some(read_token_env_var(var)?),
        None => None,
    };
    let write_token = match &args.write_token_env {
        Some(var) => Some(read_token_env_var(var)?),
        None => None,
    };
    if let Some(ref mut cfg) = exec_cfg
        && let Some(ref var) = args.exec_token_env
    {
        cfg.exec_token = Some(read_token_env_var(var)?);
    }
    let prefix = normalize_http_prefix(&args.prefix)?;

    let mut handle = start_server_with_exec(
        ServerConfig {
            listen,
            data_dir: data_dir.clone(),
            prefix: prefix.clone(),
            read_token: read_token.clone(),
            write_token,
            read_only: args.read_only,
            max_bytes: args.max_bytes,
            max_blob_bytes: args.max_blob_bytes,
            max_connections: args.max_connections,
            ui: args.ui,
        },
        exec_cfg,
    )?;

    if !listen.ip().is_loopback() && read_token.is_none() && !args.read_only {
        eprintln!(
            "warning: remote server listening on non-loopback {} without --read-token-env (open-read mode)",
            handle.addr()
        );
    }

    if args.json {
        let mut capabilities = vec!["cas-v1", "shared-v1"];
        if args.exec {
            capabilities.push("exec-v1");
        }
        let payload = json!({
            "v": 1,
            "ok": true,
            "command": "server",
            "data": {
                "listen": handle.addr().to_string(),
                "prefix": prefix,
                "data_dir": data_dir.to_string_lossy(),
                "read_only": args.read_only,
                "ui": args.ui,
                "exec": args.exec,
                "max_bytes": args.max_bytes,
                "capabilities": capabilities,
            }
        });
        println!(
            "{}",
            serde_json::to_string(&payload).expect("encode server json")
        );
        let _ = std::io::stdout().flush();
    } else {
        eprintln!(
            "xqua server listening on {} (data_dir={}, read_only={}, ui={})",
            handle.url(),
            data_dir.display(),
            args.read_only,
            args.ui
        );
    }

    while handle.is_running() && !termination_requested() {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    handle.shutdown();
    Ok(())
}

#[derive(Debug, Deserialize)]
struct BridgeStateFile {
    v: u32,
    port: u32,
    pid: u32,
    daemon_version: String,
    nonce: String,
}

fn run_bridge_mode(
    host: &Host<'_>,
    args: &ServerArgs,
    timeout_ns: u64,
    any_exec_subflag: bool,
) -> Result<()> {
    if args.bridge && args.bridge_stdio {
        return Err(Error::usage(
            "server.conflicting_flags",
            "--bridge cannot be combined with --bridge-stdio",
        ));
    }
    if args.bootstrap && !args.bridge {
        return Err(Error::usage(
            "server.conflicting_flags",
            "--bootstrap requires --bridge",
        ));
    }
    if args.bridge_stdio && (args.bootstrap || args.idle_timeout_secs.is_some()) {
        return Err(Error::usage(
            "server.conflicting_flags",
            "--bridge-stdio cannot be combined with --bootstrap or --idle-timeout-secs",
        ));
    }
    if args.idle_timeout_secs.is_some() && !args.bridge {
        return Err(Error::usage(
            "server.conflicting_flags",
            "--idle-timeout-secs requires --bridge",
        ));
    }
    if args.listen.is_some() || args.stdio || args.ui || args.exec || any_exec_subflag {
        return Err(Error::usage(
            "server.conflicting_flags",
            "--bridge cannot be combined with --listen, --stdio, --ui, or --exec*",
        ));
    }
    if args.bridge_stdio {
        return run_bridge_stdio(host, timeout_ns);
    }
    if args.bootstrap {
        return run_bridge_bootstrap(host, args, timeout_ns);
    }
    run_bridge_daemon(host, args, timeout_ns)
}

fn open_bridge_home(host: &Host<'_>, timeout_ns: u64) -> Result<Home> {
    let deadline = Some(host.clock.mono_ns().saturating_add(timeout_ns));
    let home = Home::resolve(&RealEnv, host)?
        .with_lock_deadline(deadline)
        .with_lock_timeout(Some(timeout_ns));
    home.ensure_with(host, deadline, Some(&xqua_record::JournalUpgrade))?;
    home.ensure_bridge_dirs(host)?;
    Ok(home)
}

fn bridge_paths(home: &Home, idle_timeout_secs: u64) -> xqua_remote::bridge::BridgeServerPaths {
    xqua_remote::bridge::BridgeServerPaths {
        workspaces_dir: home.path("bridge-workspaces"),
        workspace_locks_dir: home.path("bridge-workspaces/locks"),
        cas_tmp: home.cas_tmp(),
        xqua_home: home.root().to_path_buf(),
        idle_timeout_secs,
    }
}

fn fresh_nonce() -> Result<RedactedSecret> {
    let left = xqua_os::random_16().map_err(|err| Error::from_io("bridge.nonce", err))?;
    let right = xqua_os::random_16().map_err(|err| Error::from_io("bridge.nonce", err))?;
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(&left);
    bytes[16..].copy_from_slice(&right);
    let hex = xqua_cas::hash::hex_encode(&bytes);
    RedactedSecret::new(hex).ok_or_else(|| Error::invariant("bridge.nonce", "nonce was empty"))
}

fn bridge_listen_addr() -> xqua_os::VsockAddr {
    #[cfg(windows)]
    {
        xqua_os::VsockAddr::HyperV {
            vm_id: xqua_os::HvVmId::children(),
            port: 0,
        }
    }
    #[cfg(not(windows))]
    {
        xqua_os::VsockAddr::Linux {
            cid: xqua_os::VMADDR_CID_ANY,
            port: 0,
        }
    }
}

fn vsock_os_unavailable(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied
    ) || matches!(
        err.raw_os_error(),
        Some(97) | Some(1) | Some(10047) | Some(10013)
    )
}

fn bind_bridge_listener() -> Result<xqua_os::VsockListener> {
    xqua_os::VsockListener::bind(&bridge_listen_addr()).map_err(|err| {
        if vsock_os_unavailable(&err) {
            Error::operational("bridge.vsock_unavailable", err.to_string())
        } else {
            Error::from_io("bridge.bind", err)
        }
    })
}

fn instance_lock_held(host: &Host<'_>, home: &Home) -> Result<bool> {
    let path = home.run_dir().join("bridge.instance.lock");
    match xqua_os::try_lock_with(host.fs, &path, LockMode::Exclusive)? {
        Some(guard) => {
            drop(guard);
            Ok(false)
        }
        None => Ok(true),
    }
}

/// The nonce lies in the home, so no bridge runs where a sandboxed process may
/// read it.
fn check_bridge_home(home: &Home) -> Result<()> {
    if xqua_os::home_exposed(home.root()) {
        return Err(Error::operational(
            "bridge.home_exposed",
            format!(
                "a sandboxed process may read {}, so no bridge daemon runs there; see run/sandbox-readable in it",
                home.root().display()
            ),
        ));
    }
    Ok(())
}

fn write_bridge_state(
    host: &Host<'_>,
    home: &Home,
    port: u32,
    nonce: &RedactedSecret,
) -> Result<()> {
    let body = json!({
        "v": 1,
        "port": port,
        "pid": std::process::id(),
        "daemon_version": env!("CARGO_PKG_VERSION"),
        "nonce": nonce.expose(),
    });
    let mut bytes = serde_json::to_vec(&body).expect("encode bridge state");
    bytes.push(b'\n');
    atomic_write(
        host.fs,
        &home.cas_tmp(),
        &home.run_dir().join(xqua_os::BRIDGE_STATE),
        &bytes,
        FileMode::Private,
    )
    .map_err(|err| Error::from_io("bridge.state_write", err))
}

/// Read `bridge.state.json` only when the instance lock is held and the
/// bytes stay unchanged across a short gap, so a daemon that is still
/// replacing a stale file is not reported early.
fn stable_bridge_state(
    host: &Host<'_>,
    home: &Home,
    path: &Path,
) -> Result<Option<BridgeStateFile>> {
    if !instance_lock_held(host, home)? || host.fs.metadata(path).is_err() {
        return Ok(None);
    }
    let first = host.fs.read(path).map_err(|err| {
        Error::operational(
            "bridge.bootstrap_failed",
            format!("reading {}: {err}", path.display()),
        )
    })?;
    std::thread::sleep(Duration::from_millis(20));
    if !instance_lock_held(host, home)? {
        return Ok(None);
    }
    let second = match host.fs.read(path) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(None),
    };
    if first != second {
        return Ok(None);
    }
    parse_bridge_state(&second).map(Some)
}

fn parse_bridge_state(bytes: &[u8]) -> Result<BridgeStateFile> {
    let state: BridgeStateFile = serde_json::from_slice(bytes).map_err(|err| {
        Error::operational(
            "bridge.bootstrap_failed",
            format!("bridge.state.json is not readable: {err}"),
        )
    })?;
    if state.v != 1 || state.port == 0 || !is_nonce_hex(&state.nonce) {
        return Err(Error::operational(
            "bridge.bootstrap_failed",
            "bridge.state.json is missing port or nonce",
        ));
    }
    Ok(state)
}

fn is_nonce_hex(nonce: &str) -> bool {
    nonce.len() == 64 && nonce.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn print_bridge_readiness(state: &BridgeStateFile) -> Result<()> {
    let line = json!({
        "v": 1,
        "port": state.port,
        "pid": state.pid,
        "daemon_version": state.daemon_version,
        "nonce": state.nonce,
    });
    println!(
        "{}",
        serde_json::to_string(&line).expect("encode bridge readiness")
    );
    std::io::stdout()
        .flush()
        .map_err(|err| Error::from_io("bridge.readiness", err))
}

fn probe_current_exe() -> Result<()> {
    let mut command = self_command()?;
    command.arg("--version");
    match xqua_os::spawn_probe(&mut command) {
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => Err(Error::operational(
            "bridge.bootstrap_failed",
            format!("xqua --version exited {}", out.status),
        )),
        Err(err) => Err(Error::operational(
            "bridge.bootstrap_failed",
            format!("failed to probe xqua binary: {err}"),
        )),
    }
}

fn self_command() -> Result<std::process::Command> {
    xqua_os::self_command().map_err(|err| {
        Error::operational(
            "bridge.bootstrap_failed",
            format!("current exe unavailable: {err}"),
        )
    })
}

fn spawn_bridge_daemon(idle_secs: u64) -> Result<xqua_os::DetachedChild> {
    probe_current_exe()?;
    let idle = idle_secs.to_string();
    let mut command = self_command()?;
    command.args(["server", "--bridge", "--idle-timeout-secs", idle.as_str()]);
    xqua_os::spawn_detached(&mut command).map_err(|err| {
        Error::operational(
            "bridge.bootstrap_failed",
            format!("failed to spawn bridge daemon: {err}"),
        )
    })
}

fn run_bridge_bootstrap(host: &Host<'_>, args: &ServerArgs, timeout_ns: u64) -> Result<()> {
    let home = open_bridge_home(host, timeout_ns)?;
    check_bridge_home(&home)?;
    let idle = args
        .idle_timeout_secs
        .unwrap_or(xqua_remote::bridge::DEFAULT_BRIDGE_IDLE_TIMEOUT_SECS);
    let mut spawned = if instance_lock_held(host, &home)? {
        None
    } else {
        Some(spawn_bridge_daemon(idle)?)
    };
    let state_path = home.run_dir().join(xqua_os::BRIDGE_STATE);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(state) = stable_bridge_state(host, &home, &state_path)? {
            if let Some(child) = spawned.as_ref() {
                if state.pid != child.id() {
                    if Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                }
                if state.daemon_version != env!("CARGO_PKG_VERSION") {
                    return Err(Error::operational(
                        "bridge.bootstrap_failed",
                        format!(
                            "fresh daemon version {} does not match {}",
                            state.daemon_version,
                            env!("CARGO_PKG_VERSION")
                        ),
                    ));
                }
            }
            return print_bridge_readiness(&state);
        }
        if let Some(child) = spawned.as_mut()
            && let Ok(Some(status)) = child.try_wait()
        {
            return Err(Error::operational(
                "bridge.bootstrap_failed",
                format!("bridge daemon exited early ({status})"),
            ));
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err(Error::operational(
        "bridge.bootstrap_failed",
        "bridge daemon did not become ready within 10 s",
    ))
}

fn run_bridge_daemon(host: &Host<'_>, args: &ServerArgs, timeout_ns: u64) -> Result<()> {
    let home = open_bridge_home(host, timeout_ns)?;
    check_bridge_home(&home)?;
    let instance_path = home.run_dir().join("bridge.instance.lock");
    let live_path = home.run_dir().join("bridge.lock");
    let Some(instance) = xqua_os::try_lock_with(host.fs, &instance_path, LockMode::Exclusive)?
    else {
        return Err(Error::operational(
            "bridge.already_running",
            "bridge daemon is already running",
        ));
    };
    let Some(live) = xqua_os::try_lock_with(host.fs, &live_path, LockMode::Exclusive)? else {
        return Err(Error::operational(
            "bridge.already_running",
            "bridge liveness lock is busy",
        ));
    };
    let listener = bind_bridge_listener()?;
    let port = listener.local_port();
    let nonce = fresh_nonce()?;
    write_bridge_state(host, &home, port, &nonce)?;
    if let Err(error) = check_bridge_home(&home) {
        let _ = host
            .fs
            .remove_file(&home.run_dir().join(xqua_os::BRIDGE_STATE));
        return Err(error);
    }
    let line = json!({
        "v": 1,
        "port": port,
        "pid": std::process::id(),
        "transport": "vsock",
    });
    println!(
        "{}",
        serde_json::to_string(&line).expect("encode bridge listen")
    );
    std::io::stdout()
        .flush()
        .map_err(|err| Error::from_io("bridge.readiness", err))?;
    xqua_os::close_standard_io_for_daemon()
        .map_err(|err| Error::from_io("bridge.daemon_stdio", err))?;
    let cas = Cas::new(&home, host);
    let idle = args
        .idle_timeout_secs
        .unwrap_or(xqua_remote::bridge::DEFAULT_BRIDGE_IDLE_TIMEOUT_SECS);
    xqua_remote::bridge::serve_vsock(&cas, host, &bridge_paths(&home, idle), listener, nonce)?;
    drop(live);
    drop(instance);
    Ok(())
}

fn run_bridge_stdio(host: &Host<'_>, timeout_ns: u64) -> Result<()> {
    let home = open_bridge_home(host, timeout_ns)?;
    let cas = Cas::new(&home, host);
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let paths = bridge_paths(&home, xqua_remote::bridge::DEFAULT_BRIDGE_IDLE_TIMEOUT_SECS);
    xqua_remote::bridge::serve_bridge_stdio(&cas, host, &paths, stdin.lock(), stdout.lock())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_erased_bridge_state_leaves_no_nonce_in_a_link() {
        let dir = xqua_test_support::scratch("bridge-state-link");
        let host = Host::real();
        let env = xqua_home::MapEnv::new().with_var("XQUA_HOME", dir.to_str().expect("utf8"));
        let home = Home::resolve(&env, &host).expect("resolve home");
        home.ensure(&host).expect("ensure home");
        write_bridge_state(&host, &home, 1, &fresh_nonce().expect("nonce")).expect("write");
        let path = home.run_dir().join(xqua_os::BRIDGE_STATE);
        let link = path.with_extension("link");
        std::fs::hard_link(&path, &link).expect("link");
        xqua_os::erase_private_file(&path).expect("erase");
        assert!(!path.exists());
        assert_eq!(std::fs::read(&link).expect("link"), b"");
    }
}
