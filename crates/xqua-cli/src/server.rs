//! `xqua server`: self-hostable HTTP/1.1 and `--stdio` remote CAS server.

use std::{
    io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
};

use clap::Args;
use serde_json::json;
use xqua_home::{Home, RealEnv};
use xqua_os::{Error, Host, Result, termination_requested};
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
