//! Optional Rust formal verifier backend (`kani`, `anneal`, or `smt`).

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use xqua_build::{ProcessOutcome, default_env};
use xqua_cas::{Cas, canonical_json};
use xqua_home::Home;
use xqua_os::{Error, Host, ReadPatchStatus, Result, SandboxStatus};
use xqua_workspace::{ProveFormalSpec, RustFormalBackend};

use crate::model::{
    ProveEnv, RustFormalReport, materialize_prove_read_patch, run_traced_with_timeout,
};

const RUST_FORMAL_TIMEOUT_MS: u64 = 300_000;

fn which_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let exe = std::env::consts::EXE_SUFFIX;
    let exe_name = format!("{name}{exe}");
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(&exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
        if !exe.is_empty() {
            let bare = dir.join(name);
            if bare.is_file() {
                return Some(bare);
            }
        }
    }
    None
}

fn probe_tool(candidates: &[&str]) -> Option<(String, PathBuf)> {
    for &name in candidates {
        let Some(path) = which_on_path(name) else {
            continue;
        };
        let mut cmd = Command::new(&path);
        cmd.arg("--version");
        if let Ok(output) = xqua_os::spawn_probe(&mut cmd)
            && output.status.success()
        {
            return Some((name.to_string(), path));
        }
    }
    None
}

fn collect_smt_files(fs: &dyn xqua_os::Fs, ws_root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![ws_root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(mut entries) = fs.read_dir(&dir) else {
            continue;
        };
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            if entry.name == "."
                || entry.name == ".."
                || entry.name == ".git"
                || entry.name == "target"
            {
                continue;
            }
            let child = dir.join(&entry.name);
            if entry.is_dir {
                stack.push(child);
            } else if entry.name.ends_with(".smt2") {
                found.push(child);
            }
        }
    }
    found.sort();
    found
}

fn parse_backend_obligations(
    backend: RustFormalBackend,
    packages: &[String],
    stdout: &[u8],
    stderr: &[u8],
    passed: bool,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut verified = Vec::new();
    let mut assumed = Vec::new();
    let mut unverified = Vec::new();
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(stdout),
        String::from_utf8_lossy(stderr)
    );
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("VERIFICATION:- SUCCESSFUL") {
            let label = rest.trim();
            verified.push(if label.is_empty() {
                "kani:verified".to_string()
            } else {
                format!("kani:{label}")
            });
        } else if let Some(rest) = trimmed.strip_prefix("PROVED:") {
            let label = rest.trim();
            if !label.is_empty() {
                verified.push(format!("{}:{label}", backend.as_str()));
            }
        } else if let Some(rest) = trimmed.strip_prefix("ASSUMED:") {
            let label = rest.trim();
            if !label.is_empty() {
                assumed.push(format!("{}:{label}", backend.as_str()));
            }
        }
    }
    if passed {
        if verified.is_empty() {
            if packages.is_empty() {
                verified.push(format!("{}:workspace", backend.as_str()));
            } else {
                for pkg in packages {
                    verified.push(format!("{}:{pkg}", backend.as_str()));
                }
            }
        }
    } else {
        unverified.push(format!("formal:{}:failed", backend.as_str()));
    }
    (verified, assumed, unverified)
}

/// Discover and execute the configured Rust formal verifier (`kani`, `anneal`, or `smt`).
pub fn run_rust_formal(
    home: &Home,
    host: &Host<'_>,
    env: &ProveEnv,
    spec: &ProveFormalSpec,
    backend_override: Option<RustFormalBackend>,
    require: bool,
) -> Result<Option<RustFormalReport>> {
    let backend = backend_override.unwrap_or(spec.rust_backend);
    if backend == RustFormalBackend::None {
        return Ok(None);
    }

    let start_ns = host.clock.mono_ns();
    let candidates: &[&str] = match backend {
        RustFormalBackend::None => unreachable!(),
        RustFormalBackend::Kani => &["cargo-kani", "kani"],
        RustFormalBackend::Anneal => &["anneal"],
        RustFormalBackend::Smt => &["z3"],
    };

    let Some((tool_name, bin_path)) = probe_tool(candidates) else {
        let must_require = require || spec.require_verified || env.prove_spec.fail_on_unverified;
        if must_require {
            return Err(Error::operational(
                "prove.formal_backend_missing",
                format!(
                    "configured Rust formal backend {:?} is not installed on PATH",
                    backend.as_str()
                ),
            ));
        }
        let duration_ms = host.clock.mono_ns().saturating_sub(start_ns) / 1_000_000;
        return Ok(Some(RustFormalReport {
            backend: backend.as_str().to_string(),
            available: false,
            passed: true,
            obligations_verified: Vec::new(),
            obligations_assumed: Vec::new(),
            obligations_unverified: vec![format!("formal:{}:tool_missing", backend.as_str())],
            log_blob: None,
            sandbox: env.sandbox.as_str().to_string(),
            net_enforced: false,
            read_patch_status: env.read_patch.as_str().to_string(),
            read_patch_backend: "unsupported".to_string(),
            read_patch_blob: None,
            impurities: Vec::new(),
            duration_ms,
        }));
    };

    let scratch_dir = home.path("build/scratch").join(format!(
        "prove-rust-formal-{}-{}",
        env.ws_key,
        backend.as_str()
    ));
    let _ = host.fs.remove_dir_all(&scratch_dir);
    host.fs
        .create_dir_all(&scratch_dir)
        .map_err(|e| Error::from_io("prove.scratch", e))?;

    let mut ro_paths = vec![env.ws_root.clone()];
    if let Some(parent) = bin_path.parent() {
        ro_paths.push(parent.to_path_buf());
    }
    let mut child_env = default_env(&env.extra_env);
    xqua_os::env_upsert(
        &mut child_env,
        "TMPDIR",
        scratch_dir.to_string_lossy().into_owned(),
    );

    let mut argv = vec![bin_path.to_string_lossy().into_owned()];
    match backend {
        RustFormalBackend::Kani => {
            if tool_name == "cargo-kani" {
                argv.push("kani".to_string());
            }
            for pkg in &spec.rust_packages {
                argv.push("--package".to_string());
                argv.push(pkg.clone());
            }
        }
        RustFormalBackend::Anneal => {
            for pkg in &spec.rust_packages {
                argv.push("--package".to_string());
                argv.push(pkg.clone());
            }
        }
        RustFormalBackend::Smt => {
            let smt_files = collect_smt_files(host.fs, &env.ws_root);
            if smt_files.is_empty() {
                let duration_ms = host.clock.mono_ns().saturating_sub(start_ns) / 1_000_000;
                return Ok(Some(RustFormalReport {
                    backend: backend.as_str().to_string(),
                    available: true,
                    passed: true,
                    obligations_verified: Vec::new(),
                    obligations_assumed: Vec::new(),
                    obligations_unverified: vec!["formal:smt:no_obligations".to_string()],
                    log_blob: None,
                    sandbox: env.sandbox.as_str().to_string(),
                    net_enforced: false,
                    read_patch_status: env.read_patch.as_str().to_string(),
                    read_patch_backend: "unsupported".to_string(),
                    read_patch_blob: None,
                    impurities: Vec::new(),
                    duration_ms,
                }));
            }
            for f in smt_files {
                argv.push(f.to_string_lossy().into_owned());
            }
        }
        RustFormalBackend::None => unreachable!(),
    }

    let timeout_ms = env.prove_config.fuzz_timeout_ms.max(RUST_FORMAL_TIMEOUT_MS);
    let (traced, t0) = run_traced_with_timeout(
        home,
        host,
        env,
        &bin_path,
        &argv,
        &env.ws_root,
        &child_env,
        &scratch_dir,
        &ro_paths,
        std::slice::from_ref(&scratch_dir),
        timeout_ms,
        true,
    )?;

    let cas = Cas::new(home, host);
    let mut combined_log = Vec::new();
    combined_log.extend_from_slice(&traced.outcome.stdout);
    if !traced.outcome.stdout.is_empty() && !traced.outcome.stderr.is_empty() {
        combined_log.push(b'\n');
    }
    combined_log.extend_from_slice(&traced.outcome.stderr);
    let log_blob = cas.put_blob(&combined_log)?;

    let allowed_rw = [scratch_dir.as_path()];
    let (captured, impurities) = materialize_prove_read_patch(
        home,
        &env.ws_root,
        &scratch_dir,
        &ro_paths,
        &allowed_rw,
        t0,
        env.read_patch,
        &traced,
        true,
    )?;
    let read_patch_blob = if captured.status == ReadPatchStatus::Verified
        && let Some(patch) = &captured.patch
    {
        let json_bytes = canonical_json(patch)?;
        Some(cas.put_blob(&json_bytes)?.as_str().to_string())
    } else {
        None
    };

    let passed = matches!(traced.outcome.outcome, ProcessOutcome::Exited { exit: 0 });
    let (obligations_verified, obligations_assumed, obligations_unverified) =
        parse_backend_obligations(
            backend,
            &spec.rust_packages,
            &traced.outcome.stdout,
            &traced.outcome.stderr,
            passed,
        );

    let duration_ms = host.clock.mono_ns().saturating_sub(start_ns) / 1_000_000;
    Ok(Some(RustFormalReport {
        backend: backend.as_str().to_string(),
        available: true,
        passed,
        obligations_verified,
        obligations_assumed,
        obligations_unverified,
        log_blob: Some(log_blob.as_str().to_string()),
        sandbox: traced.outcome.sandbox,
        net_enforced: matches!(
            traced.sandbox_status,
            SandboxStatus::Enforced {
                net_enforced: true,
                ..
            }
        ),
        read_patch_status: captured.status.as_str().to_string(),
        read_patch_backend: captured.backend.label().to_string(),
        read_patch_blob,
        impurities,
        duration_ms,
    }))
}
