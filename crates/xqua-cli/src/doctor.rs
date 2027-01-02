//! `xqua doctor`: report home health without writing outside the home.

use clap::Args;
use serde_json::{Value, json};
use xqua_build::Budget;
use xqua_cas::{Cas, Journal, journal::Kind};
use xqua_daemon::DaemonPolicy;
use xqua_engine::{DEFAULT_TEST_NETWORK, PostureSource, TestPosture};
use xqua_git::Git;
use xqua_home::{HOME_VERSION, Home, RealEnv, TestConfig, TestSandboxMode};
use xqua_intel::{IndexFreshness, index_status};
use xqua_os::{FsKind, Host, LockMode, Result, SandboxPolicy, lock_with, probe};
use xqua_record::{JournalUpgrade, Receipts, legacy_after_base};

use crate::output::Output;

/// `xqua doctor` arguments.
#[derive(Args, Debug)]
pub struct DoctorArgs {
    /// Print the JSON envelope.
    #[arg(long)]
    pub json: bool,
    /// Verify full CAS integrity (blobs, trees, packs, journal) and rebuild receipt views.
    #[arg(long, visible_alias = "deep")]
    pub verify_cas: bool,
}

struct Check {
    name: &'static str,
    ok: bool,
    detail: String,
}

fn check(name: &'static str, ok: bool, detail: impl Into<String>) -> Check {
    Check {
        name,
        ok,
        detail: detail.into(),
    }
}

/// Run `xqua doctor`.
pub fn run(host: &Host<'_>, args: &DoctorArgs, timeout_ns: u64) -> Result<Output> {
    let cwd = std::env::current_dir().ok();
    run_in(host, args, timeout_ns, cwd.as_deref())
}

/// Run `xqua doctor` with an explicit caller working directory.
pub fn run_in(
    host: &Host<'_>,
    args: &DoctorArgs,
    timeout_ns: u64,
    cwd: Option<&std::path::Path>,
) -> Result<Output> {
    let deadline = Some(host.clock.mono_ns().saturating_add(timeout_ns));
    let home = Home::resolve(&RealEnv, host)?
        .with_lock_deadline(deadline)
        .with_lock_timeout(Some(timeout_ns));
    home.ensure_with(host, deadline, Some(&JournalUpgrade))?;

    let mut checks = Vec::new();
    checks.push(check("home", true, home.root().display().to_string()));

    let probe_path = home.cas_tmp().join(format!(
        "doctor-{}.probe",
        xqua_os::random_16_hex().unwrap_or_default()
    ));
    let writable = host
        .fs
        .write_new(&probe_path, b"probe", xqua_os::FileMode::Private)
        .and_then(|()| host.fs.remove_file(&probe_path))
        .is_ok();
    checks.push(check(
        "permissions",
        writable,
        if writable {
            "read and write"
        } else {
            "write probe failed"
        }
        .to_string(),
    ));

    let version = home.version(host)?;
    checks.push(check(
        "version",
        version == HOME_VERSION,
        format!("v{version}"),
    ));

    let kind = host.fs.fs_kind(home.root())?;
    checks.push(check("fs_kind", kind == FsKind::Local, format!("{kind:?}")));

    let caps = probe(host.fs, &home.cas_tmp());
    checks.push(check(
        "sharing",
        true,
        format!("reflink={} hardlink={}", caps.reflink, caps.hardlink),
    ));
    checks.push(check(
        "dir_link",
        caps.symlink || caps.junction,
        format!("symlink={} junction={}", caps.symlink, caps.junction),
    ));
    checks.push(check(
        "case",
        true,
        format!("case_sensitive={}", caps.case_sensitive),
    ));

    let sync_ok = host.fs.sync_dir(&home.cas_tmp()).is_ok();
    checks.push(check(
        "dir_fsync",
        sync_ok,
        if sync_ok { "supported" } else { "unsupported" }.to_string(),
    ));

    let lock_path = home.run_dir().join("doctor.lock");
    let lock_ok = lock_with(
        host.fs,
        &lock_path,
        LockMode::Exclusive,
        Some(host.clock.mono_ns() + 2_000_000_000),
        host.clock,
    )
    .is_ok();
    checks.push(check(
        "lock",
        lock_ok,
        if lock_ok { "acquired" } else { "failed" }.to_string(),
    ));

    let git = Git::new(&home, host).git_version().ok();
    let git_ok = git.is_some();
    checks.push(check(
        "git",
        git_ok,
        git.unwrap_or_else(|| "git not found".to_string()),
    ));

    if args.verify_cas {
        let cas = Cas::new(&home, host);
        let report = cas.verify(true)?;
        let cas_detail = match report.journal_corrupt {
            Some((seg, at)) => format!(
                "checked={} corrupt={} journal.corrupt=s{seg:06}:{at}",
                report.checked,
                report.corrupt.len()
            ),
            None => format!(
                "checked={} corrupt={}",
                report.checked,
                report.corrupt.len()
            ),
        };
        checks.push(check("cas", report.ok(), cas_detail));

        match Receipts::new(&home, host).rebuild_views() {
            Ok(rebuilt) => checks.push(check("receipts", true, format!("rebuilt={rebuilt}"))),
            Err(error) => checks.push(check(
                "receipts",
                false,
                format!("{}: {}", error.code, error.message),
            )),
        }
    } else {
        let mut missing_cas = Vec::new();
        for rel in ["cas/blobs", "cas/trees", "cas/packs", "cas/tmp"] {
            match host.fs.metadata(&home.path(rel)) {
                Ok(m) if m.is_dir => {}
                _ => missing_cas.push(rel),
            }
        }
        if missing_cas.is_empty() {
            checks.push(check(
                "cas",
                true,
                "skipped (pass --verify-cas to verify CAS integrity)",
            ));
        } else {
            checks.push(check(
                "cas",
                false,
                format!("missing: {}", missing_cas.join(", ")),
            ));
        }
        checks.push(check(
            "receipts",
            true,
            "skipped (pass --verify-cas to rebuild receipt views)",
        ));
    }

    match legacy_after_base(&home, host) {
        Ok(None) => checks.push(check("journal.legacy_after_base", true, "none")),
        Ok(Some((ev, rec))) => checks.push(check(
            "journal.legacy_after_base",
            false,
            format!("legacy entries past base: events={ev} evidence={rec}"),
        )),
        Err(error) => checks.push(check(
            "journal.legacy_after_base",
            false,
            format!("{}: {}", error.code, error.message),
        )),
    }

    let missing_locks = missing_lock_files(&home, host);
    if missing_locks.is_empty() {
        checks.push(check("locks", true, "ok"));
    } else {
        checks.push(check(
            "locks",
            false,
            format!("missing: {}", missing_locks.join(", ")),
        ));
    }

    if let Some(detail) = copy_fallback(&home, cwd) {
        checks.push(check("copy_fallback", true, detail));
    }

    let rp = host.fs.read_patch_probe();
    let rp_detail = if rp.detail.is_empty() {
        rp.backend.label().to_string()
    } else {
        format!("{} ({})", rp.backend.label(), rp.detail)
    };
    checks.push(check("read_patch", true, rp_detail));

    let config = home.config(host)?;
    checks.push(check(
        "gc_budget",
        true,
        format!(
            "{} bytes ({})",
            config.gc_budget_bytes,
            config.gc_budget_source.as_str()
        ),
    ));
    checks.push(check(
        "jobs",
        true,
        format!(
            "{} at once ({}; cpu = {})",
            Budget::from_config(&config).max_jobs(),
            config.job_memory_source.as_str(),
            config.jobs_cpu
        ),
    ));
    checks.push(check("test_sandbox", true, test_sandbox(&config.test)));
    checks.push(check("closed_network", true, closed_network()));
    let auto_start = matches!(
        xqua_daemon::auto_start_policy(&config),
        DaemonPolicy::AutoStart
    );
    let ci_disabled = xqua_daemon::is_ci();
    let daemon_status = if home.run_dir().join("xquad.lock").exists() {
        xqua_daemon::status(&home).unwrap_or_default()
    } else {
        xqua_daemon::DaemonStatus::default()
    };
    let transport = if daemon_status.transport.is_empty() {
        xqua_daemon::endpoint(&home)
            .map(|ep| ep.transport_label().to_string())
            .unwrap_or_else(|_| "unknown".to_string())
    } else {
        daemon_status.transport.clone()
    };
    let daemon_detail = if daemon_status.running {
        format!(
            "running=true version={} transport={} idle={}s/{}s auto_start={} ci_disabled={}",
            daemon_status.version,
            transport,
            daemon_status.idle_secs,
            daemon_status.idle_timeout_secs,
            auto_start,
            ci_disabled,
        )
    } else {
        format!(
            "running=false transport={} idle_timeout={}s auto_start={} ci_disabled={}",
            transport, config.daemon_idle_timeout_secs, auto_start, ci_disabled,
        )
    };
    checks.push(check("daemon", true, daemon_detail));
    checks.push(js_home_check(&home, host));
    checks.push(py_home_check(&home, host));
    checks.push(go_home_check(&home, host));

    let (remote_ok, remote_detail) = crate::remote::doctor_check(&home, host, &config, cwd);
    checks.push(check("remote", remote_ok, remote_detail));

    if let Some(start) = cwd
        && let Some(ws_root) = find_workspace_root(host, start)
    {
        checks.push(check_agent_mcp(host, &ws_root));
        checks.push(check_agent_rules(host, &ws_root));
        checks.push(check_intel_index(&home, host, &ws_root));
    }

    let all_ok = checks.iter().all(|entry| entry.ok);
    let data = json!({
        "home": home.root().display().to_string(),
        "ok": all_ok,
        "checks": checks
            .iter()
            .map(|entry| json!({"name": entry.name, "ok": entry.ok, "detail": entry.detail}))
            .collect::<Vec<Value>>(),
    });
    let human = render(&checks, all_ok);
    Ok(Output::new(data, human))
}

/// The sandbox of `xqua test` in a workspace that sets nothing itself.
fn test_sandbox(config: &TestConfig) -> String {
    let posture = TestPosture::resolve(config, None, DEFAULT_TEST_NETWORK);
    let source = |from| match from {
        PostureSource::Default => "default",
        _ => "config.toml",
    };
    let mode = format!("{} ({})", posture.mode.as_str(), source(posture.mode_from));
    match posture.mode {
        TestSandboxMode::Trace | TestSandboxMode::Off => format!(
            "{mode}, tests run without a sandbox; turn it on with xqua test --sandbox auto or \
             [test] sandbox = \"auto\" in config.toml"
        ),
        TestSandboxMode::Auto | TestSandboxMode::Require => format!(
            "{mode}, network {} ({}); tests get a private terminal, cannot list directories \
             above their temp directory, or let cargo download",
            if posture.network { "open" } else { "denied" },
            source(posture.network_from)
        ),
    }
}

/// What a sandboxed run with `network = false` can still do on this system.
fn closed_network() -> String {
    let policy = SandboxPolicy {
        own_loopback: true,
        ..SandboxPolicy::default()
    };
    let status = match xqua_os::predict_status(&policy) {
        Ok(status) => status,
        Err(error) => return error.to_string(),
    };
    if status.own_loopback() {
        "own loopback; the processes of a sandboxed run reach each other, and nothing outside it \
         over IP; Unix sockets with a path stay reachable"
            .to_string()
    } else if let Some(error) = status.loopback_error() {
        format!(
            "TCP refused, loopback included, UDP open; this system or an outer sandbox allows \
             no private network ({error})"
        )
    } else if cfg!(target_os = "macos") {
        "refused, loopback included".to_string()
    } else {
        "not limited on this system".to_string()
    }
}

fn render(checks: &[Check], all_ok: bool) -> String {
    let mut out = String::new();
    for entry in checks {
        let mark = if entry.ok { "ok" } else { "FAIL" };
        out.push_str(&format!("[{mark}] {}: {}\n", entry.name, entry.detail));
    }
    out.push_str(if all_ok {
        "doctor: ok"
    } else {
        "doctor: problems found"
    });
    out
}

#[cfg(unix)]
fn copy_fallback(home: &Home, cwd: Option<&std::path::Path>) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let cwd = cwd?;
    let here = std::fs::metadata(cwd).ok()?.dev();
    let root = std::fs::metadata(home.root()).ok()?.dev();
    if here != root {
        Some("copy fallback expected, unverified".to_string())
    } else {
        None
    }
}

#[cfg(not(unix))]
fn copy_fallback(_home: &Home, _cwd: Option<&std::path::Path>) -> Option<String> {
    None
}

fn dir_non_empty(host: &Host<'_>, path: &std::path::Path) -> bool {
    host.fs
        .read_dir(path)
        .is_ok_and(|entries| !entries.is_empty())
}

fn is_readonly_dir(host: &Host<'_>, path: &std::path::Path) -> bool {
    host.fs
        .file_mode(path)
        .ok()
        .flatten()
        .is_some_and(|mode| (mode & 0o222) == 0)
}

fn missing_lock_files(home: &Home, host: &Host<'_>) -> Vec<&'static str> {
    let mut missing = Vec::new();
    let check_missing = |rel: &str| host.fs.metadata(&home.path(rel)).is_err();

    if check_missing("events/log.lock") {
        let has_segments = Journal::new(home, host)
            .segments()
            .is_ok_and(|segs| !segs.is_empty());
        let events_expected = has_segments
            || dir_non_empty(host, &home.path("events"))
            || is_readonly_dir(host, &home.path("events"));
        if events_expected {
            missing.push("events/log.lock");
        }
    }

    if check_missing("evidence/log.lock") {
        let has_evidence_frames = Journal::new(home, host)
            .peek(None, &|kind| kind == Kind::Evidence)
            .is_ok_and(|log| log.frames.iter().any(|f| f.kind == Kind::Evidence));
        let evidence_expected = has_evidence_frames
            || host.fs.metadata(&home.path("evidence/log.ndjson")).is_ok()
            || dir_non_empty(host, &home.path("evidence/records"))
            || is_readonly_dir(host, &home.path("evidence/records"));
        if evidence_expected {
            missing.push("evidence/log.lock");
        }
    }

    if check_missing("state/roots.lock") && dir_non_empty(host, &home.path("state/roots")) {
        missing.push("state/roots.lock");
    }

    if check_missing("state/registry.lock")
        && (dir_non_empty(host, &home.path("workspaces"))
            || dir_non_empty(host, &home.path("checkouts")))
    {
        missing.push("state/registry.lock");
    }

    missing
}

fn find_workspace_root(host: &Host<'_>, start: &std::path::Path) -> Option<std::path::PathBuf> {
    let mut cur = start.to_path_buf();
    loop {
        let has_xqua = !host.fs.is_symlink(&cur.join("xqua.toml")).unwrap_or(false)
            && matches!(host.fs.metadata(&cur.join("xqua.toml")), Ok(m) if !m.is_dir);
        let has_cargo = !host.fs.is_symlink(&cur.join("Cargo.toml")).unwrap_or(false)
            && matches!(host.fs.metadata(&cur.join("Cargo.toml")), Ok(m) if !m.is_dir);
        let has_js = !host
            .fs
            .is_symlink(&cur.join("package.json"))
            .unwrap_or(false)
            && matches!(host.fs.metadata(&cur.join("package.json")), Ok(m) if !m.is_dir);
        let has_ts = !host
            .fs
            .is_symlink(&cur.join("tsconfig.json"))
            .unwrap_or(false)
            && matches!(host.fs.metadata(&cur.join("tsconfig.json")), Ok(m) if !m.is_dir);
        if has_xqua || has_cargo || has_js || has_ts {
            return Some(cur);
        }
        if !cur.pop() {
            return None;
        }
    }
}

fn read_regular_non_symlink(host: &Host<'_>, path: &std::path::Path) -> Option<Vec<u8>> {
    if host.fs.is_symlink(path).unwrap_or(false) {
        return None;
    }
    let meta = host.fs.metadata(path).ok()?;
    if meta.is_dir {
        return None;
    }
    host.fs.read(path).ok()
}

fn js_home_check(home: &Home, host: &Host<'_>) -> Check {
    let toolchain = home.path("toolchains/js");
    let store = home.path("build/js/store");
    let present = host.fs.metadata(&toolchain).is_ok() || host.fs.metadata(&store).is_ok();
    if present {
        check("js_home", true, "present")
    } else {
        check("js_home", true, "unused")
    }
}

fn go_home_check(home: &Home, host: &Host<'_>) -> Check {
    let toolchain = home.path("toolchains/go");
    let store = home.path("build/go/store");
    let modcache = home.path("build/go/modcache");
    let present = host.fs.metadata(&toolchain).is_ok()
        || host.fs.metadata(&store).is_ok()
        || host.fs.metadata(&modcache).is_ok();
    if present {
        check("go_home", true, "present")
    } else {
        check("go_home", true, "unused")
    }
}

fn py_home_check(home: &Home, host: &Host<'_>) -> Check {
    let toolchain = home.path("toolchains/python");
    let store = home.path("build/py/store");
    let present = host.fs.metadata(&toolchain).is_ok() || host.fs.metadata(&store).is_ok();
    if present {
        check("py_home", true, "present")
    } else {
        check("py_home", true, "unused")
    }
}

fn check_agent_mcp(host: &Host<'_>, ws_root: &std::path::Path) -> Check {
    let mut configured = Vec::new();
    for (rel, container_key) in [
        (".mcp.json", "mcpServers"),
        (".cursor/mcp.json", "mcpServers"),
        (".vscode/mcp.json", "servers"),
    ] {
        let path = ws_root.join(rel);
        if let Some(bytes) = read_regular_non_symlink(host, &path)
            && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
            && val.get(container_key).and_then(|m| m.get("xqua")).is_some()
        {
            configured.push(rel);
        }
    }
    let detail = if configured.is_empty() {
        "not configured (run xqua init)".to_string()
    } else {
        format!("configured=[{}]", configured.join(", "))
    };
    check("agent_mcp", true, detail)
}

fn check_agent_rules(host: &Host<'_>, ws_root: &std::path::Path) -> Check {
    let mut configured = Vec::new();
    for rel in [
        ".agents/rules/xqua.md",
        ".agents/skills/xqua/SKILL.md",
        ".cursor/rules/xqua.mdc",
        ".claude/rules/xqua.md",
    ] {
        if read_regular_non_symlink(host, &ws_root.join(rel)).is_some() {
            configured.push(rel);
        }
    }
    for rel in [
        "AGENTS.md",
        "CLAUDE.md",
        ".github/copilot-instructions.md",
        ".windsurfrules",
    ] {
        if let Some(bytes) = read_regular_non_symlink(host, &ws_root.join(rel))
            && let Ok(text) = std::str::from_utf8(&bytes)
            && text.contains("<!-- xqua:start -->")
        {
            configured.push(rel);
        }
    }
    let detail = if configured.is_empty() {
        "not configured (run xqua init)".to_string()
    } else {
        format!("configured=[{}]", configured.join(", "))
    };
    check("agent_rules", true, detail)
}

fn check_intel_index(home: &Home, host: &Host<'_>, ws_root: &std::path::Path) -> Check {
    let detail = match index_status(home, host, ws_root) {
        Ok(IndexFreshness::Fresh {
            base_commit,
            index_key,
        }) => {
            let short = &base_commit[..base_commit.len().min(12)];
            format!("fresh commit={short} key={index_key}")
        }
        Ok(IndexFreshness::Missing {
            base_commit,
            index_key: _,
        }) => {
            let short = &base_commit[..base_commit.len().min(12)];
            format!("missing commit={short} (run xqua intel index)")
        }
        Ok(IndexFreshness::NotGit) => "not_git".to_string(),
        Ok(IndexFreshness::NotRust) => "not_rust".to_string(),
        Err(err) => format!("error ({}: {})", err.code, err.message),
    };
    check("intel_index", true, detail)
}
