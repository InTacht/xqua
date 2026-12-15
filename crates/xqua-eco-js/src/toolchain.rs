//! JS/TS toolchain adoption, `tsgo` npm binary mapping, and pinned verification.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use serde::{Deserialize, Serialize};
use xqua_cas::hash::{DOMAIN_TOOL, hash_stream, hex_encode};
use xqua_os::{Error, Host, Result, is_xqua_shim_binary, spawn_probe};

/// Supported JS/TS runtimes, typecheckers, linters, and formatters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsToolKind {
    Node,
    Bun,
    Deno,
    Tsgo,
    Oxlint,
    Oxfmt,
    Biome,
    Eslint,
    Prettier,
}

impl JsToolKind {
    /// Stable lowercase tool identifier used in `xqua.lock` and `toolchains/js/`.
    pub fn as_str(self) -> &'static str {
        match self {
            JsToolKind::Node => "node",
            JsToolKind::Bun => "bun",
            JsToolKind::Deno => "deno",
            JsToolKind::Tsgo => "tsgo",
            JsToolKind::Oxlint => "oxlint",
            JsToolKind::Oxfmt => "oxfmt",
            JsToolKind::Biome => "biome",
            JsToolKind::Eslint => "eslint",
            JsToolKind::Prettier => "prettier",
        }
    }

    /// Parse a CLI or `xqua.lock` tool name.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "node" => Some(JsToolKind::Node),
            "bun" => Some(JsToolKind::Bun),
            "deno" => Some(JsToolKind::Deno),
            "tsgo" => Some(JsToolKind::Tsgo),
            "oxlint" => Some(JsToolKind::Oxlint),
            "oxfmt" => Some(JsToolKind::Oxfmt),
            "biome" => Some(JsToolKind::Biome),
            "eslint" => Some(JsToolKind::Eslint),
            "prettier" => Some(JsToolKind::Prettier),
            _ => None,
        }
    }

    /// Executable stem searched on `PATH`.
    pub fn bin_name(self) -> &'static str {
        self.as_str()
    }
}

/// Plain value description of a `[[toolchain.js]]` pin without coupling `xqua-eco-js`
/// to `xqua-eco-rust`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsToolchainSpec {
    pub tool: String,
    pub host: String,
    pub version: String,
    pub source: String,
    pub binary_hash: String,
    pub npm_package: Option<String>,
    pub integrity: Option<String>,
    pub registry: Option<String>,
}

/// Probe interface for locating and inspecting local JS/TS tools.
pub trait JsToolchainProbe {
    fn which(&self, name: &str) -> Result<Option<PathBuf>>;
    fn tool_version(&self, kind: JsToolKind, bin: &Path) -> Result<String>;
}

/// Real OS probe routed strictly through `xqua_os::spawn_probe`.
#[derive(Clone, Copy, Debug, Default)]
pub struct RealJsProbe;

impl JsToolchainProbe for RealJsProbe {
    fn which(&self, name: &str) -> Result<Option<PathBuf>> {
        Ok(which_on_path(name))
    }

    fn tool_version(&self, kind: JsToolKind, bin: &Path) -> Result<String> {
        let mut cmd = Command::new(bin);
        cmd.arg("--version");
        let output = spawn_probe(&mut cmd).map_err(|e| {
            Error::operational("toolchain.not_installed", format!("{}: {e}", bin.display()))
        })?;
        if !output.status.success() {
            return Err(Error::operational(
                "toolchain.probe",
                format!(
                    "{} --version exited {}",
                    bin.display(),
                    output.status.code().unwrap_or(-1)
                ),
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let combined = if stdout.trim().is_empty() {
            stderr.as_ref()
        } else {
            stdout.as_ref()
        };
        parse_js_tool_version(kind, combined)
    }
}

/// Map a Rust host triple to the platform-specific `@typescript/typescript-*` npm
/// package name and relative binary path inside `package/`.
pub fn tsgo_npm_package_for_host(host_triple: &str) -> Result<(&'static str, &'static str)> {
    match host_triple {
        "x86_64-unknown-linux-gnu" => Ok(("@typescript/typescript-linux-x64", "lib/tsc")),
        "aarch64-unknown-linux-gnu" => Ok(("@typescript/typescript-linux-arm64", "lib/tsc")),
        "aarch64-apple-darwin" => Ok(("@typescript/typescript-darwin-arm64", "lib/tsc")),
        "x86_64-apple-darwin" => Ok(("@typescript/typescript-darwin-x64", "lib/tsc")),
        "x86_64-pc-windows-msvc" => Ok(("@typescript/typescript-win32-x64", "lib/tsc.exe")),
        "aarch64-pc-windows-msvc" => Ok(("@typescript/typescript-win32-arm64", "lib/tsc.exe")),
        _ => Err(Error::operational(
            "conformance.platform_unsupported",
            format!("unsupported host triple for tsgo: {host_triple}"),
        )),
    }
}

/// Canonical materialized directory for a pinned JS toolchain under `~/.xqua/toolchains/js/`.
pub fn js_toolchain_dir(home_root: &Path, spec: &JsToolchainSpec) -> PathBuf {
    let prefix_len = spec.binary_hash.len().min(16);
    let hash16 = &spec.binary_hash[..prefix_len];
    home_root
        .join("toolchains/js")
        .join(&spec.tool)
        .join(format!("{}-{}-{}", spec.version, spec.host, hash16))
}

/// Compute `BLAKE3(DOMAIN_TOOL, binary_bytes)` via `host.fs`.
pub fn hash_tool_binary(host: &Host<'_>, path: &Path) -> Result<String> {
    let mut reader = host.fs.open_read(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::operational(
                "toolchain.not_installed",
                format!("{} does not exist", path.display()),
            )
        } else {
            Error::from_io("toolchain.probe", e)
        }
    })?;
    let digest =
        hash_stream(DOMAIN_TOOL, &mut *reader).map_err(|e| Error::from_io("toolchain.probe", e))?;
    Ok(hex_encode(&digest))
}

/// Resolve and verify an already-installed pinned JS/TS tool binary offline.
///
/// Fails closed with `toolchain.not_installed` when absent and `toolchain.mismatch`
/// when the on-disk `DOMAIN_TOOL` BLAKE3 digest differs from `spec.binary_hash`.
pub fn resolve_locked_js_tool(
    host: &Host<'_>,
    home_root: &Path,
    spec: &JsToolchainSpec,
) -> Result<PathBuf> {
    let candidate = if spec.source == "npm" {
        let rel_bin = if spec.tool == "tsgo" {
            tsgo_npm_package_for_host(&spec.host)?.1
        } else {
            return Err(Error::operational(
                "toolchain.not_installed",
                format!("unsupported npm-sourced js tool {:?}", spec.tool),
            ));
        };
        let path = js_toolchain_dir(home_root, spec)
            .join("package")
            .join(rel_bin);
        if !host.fs.metadata(&path).is_ok_and(|m| !m.is_dir) {
            return Err(Error::operational(
                "toolchain.not_installed",
                format!(
                    "{} {} ({}) is not installed at {} (run `xqua fetch`)",
                    spec.tool,
                    spec.version,
                    spec.host,
                    path.display()
                ),
            ));
        }
        path
    } else if spec.source == "path" {
        let tc_dir = js_toolchain_dir(home_root, spec);
        let in_home = first_tool_file(host, &tc_dir.join("bin"), &spec.tool);
        let in_pkg = if spec.tool == "tsgo" {
            tsgo_npm_package_for_host(&spec.host)
                .ok()
                .map(|(_, rel)| tc_dir.join("package").join(rel))
        } else {
            None
        };
        if let Some(path) = in_home {
            path
        } else if let Some(p) = in_pkg.filter(|p| host.fs.metadata(p).is_ok_and(|m| !m.is_dir)) {
            p
        } else if let Some(on_path) = which_on_path(&spec.tool) {
            on_path
        } else {
            return Err(Error::operational(
                "toolchain.not_installed",
                format!(
                    "{} {} was not found in toolchains/js or PATH",
                    spec.tool, spec.version
                ),
            ));
        }
    } else {
        return Err(Error::operational(
            "xqua_lock.invalid",
            format!("invalid js toolchain source {:?}", spec.source),
        ));
    };

    let actual_hash = hash_tool_binary(host, &candidate)?;
    if actual_hash != spec.binary_hash {
        return Err(Error::operational(
            "toolchain.mismatch",
            format!(
                "{} binary hash mismatch at {}: expected {}, got {}",
                spec.tool,
                candidate.display(),
                spec.binary_hash,
                actual_hash
            ),
        ));
    }
    Ok(candidate)
}

/// Extract a normalized version string from `--version` output for any `JsToolKind`.
pub fn parse_js_tool_version(kind: JsToolKind, output: &str) -> Result<String> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return Err(Error::operational(
            "toolchain.probe",
            format!("{} --version returned empty output", kind.as_str()),
        ));
    }
    for token in trimmed.split_whitespace() {
        let cleaned = token.trim_start_matches('v').trim_end_matches(',');
        if looks_like_semver_prefix(cleaned) {
            return Ok(cleaned.to_string());
        }
    }
    Err(Error::operational(
        "toolchain.probe",
        format!("could not parse {} version from {trimmed:?}", kind.as_str()),
    ))
}

fn looks_like_semver_prefix(s: &str) -> bool {
    let core = s.split(['-', '+']).next().unwrap_or("");
    let mut parts = core.split('.');
    let Some(maj) = parts.next() else {
        return false;
    };
    let Some(min) = parts.next() else {
        return false;
    };
    !maj.is_empty()
        && !min.is_empty()
        && maj.bytes().all(|b| b.is_ascii_digit())
        && min.bytes().all(|b| b.is_ascii_digit())
}

/// File names tried, in order, for a tool stem.
///
/// Unix tools are extensionless. Windows JS tools are real PE binaries
/// (`.exe`) or batch shims (`.cmd`, then `.bat`). `xqua-os` runs `.cmd` and
/// `.bat` through `cmd.exe`.
fn tool_file_names(name: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".exe") || lower.ends_with(".cmd") || lower.ends_with(".bat") {
            vec![name.to_string()]
        } else {
            vec![
                format!("{name}.exe"),
                format!("{name}.cmd"),
                format!("{name}.bat"),
            ]
        }
    }
    #[cfg(not(windows))]
    {
        vec![name.to_string()]
    }
}

fn is_installed_file(host: &Host<'_>, path: &Path) -> bool {
    host.fs.metadata(path).is_ok_and(|m| !m.is_dir)
}

fn first_tool_file(host: &Host<'_>, dir: &Path, tool: &str) -> Option<PathBuf> {
    tool_file_names(tool)
        .into_iter()
        .map(|name| dir.join(name))
        .find(|path| is_installed_file(host, path))
}

fn which_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let names = tool_file_names(name);
    for dir in std::env::split_paths(&path) {
        for file_name in &names {
            let candidate = dir.join(file_name);
            if candidate.is_file() && !is_xqua_shim_binary(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tsgo_npm_package_mapping() {
        assert_eq!(
            tsgo_npm_package_for_host("x86_64-unknown-linux-gnu").expect("linux x64"),
            ("@typescript/typescript-linux-x64", "lib/tsc")
        );
        assert_eq!(
            tsgo_npm_package_for_host("aarch64-apple-darwin").expect("darwin arm64"),
            ("@typescript/typescript-darwin-arm64", "lib/tsc")
        );
        assert_eq!(
            tsgo_npm_package_for_host("x86_64-pc-windows-msvc").expect("win x64"),
            ("@typescript/typescript-win32-x64", "lib/tsc.exe")
        );
        assert_eq!(
            tsgo_npm_package_for_host("riscv64gc-unknown-linux-gnu")
                .expect_err("unsupported")
                .code,
            "conformance.platform_unsupported"
        );
    }

    #[test]
    fn test_resolve_locked_js_tool_verifies_hash_and_fails_closed() {
        let dir = xqua_test_support::scratch("eco-js-toolchain");
        let host = Host::real();
        let bin_bytes = b"fake-tsgo-binary-v7.0.2";
        let bin_tmp = dir.join("tmp-bin");
        std::fs::write(&bin_tmp, bin_bytes).expect("write");
        let bin_hash = hash_tool_binary(&host, &bin_tmp).expect("hash");

        let spec = JsToolchainSpec {
            tool: "tsgo".to_string(),
            host: "x86_64-unknown-linux-gnu".to_string(),
            version: "7.0.2".to_string(),
            source: "npm".to_string(),
            binary_hash: bin_hash.clone(),
            npm_package: Some("@typescript/typescript-linux-x64".to_string()),
            integrity: Some("sha512-AAAA".to_string()),
            registry: Some("https://registry.npmjs.org/".to_string()),
        };

        assert_eq!(
            resolve_locked_js_tool(&host, &dir, &spec)
                .expect_err("missing")
                .code,
            "toolchain.not_installed"
        );

        let tc_dir = js_toolchain_dir(&dir, &spec);
        let tsc = tc_dir.join("package/lib/tsc");
        std::fs::create_dir_all(tsc.parent().expect("p")).expect("mkdir");
        std::fs::write(&tsc, bin_bytes).expect("write tsc");

        let resolved = resolve_locked_js_tool(&host, &dir, &spec).expect("ok");
        assert_eq!(resolved, tsc);

        std::fs::write(&tsc, b"tampered").expect("tamper");
        assert_eq!(
            resolve_locked_js_tool(&host, &dir, &spec)
                .expect_err("mismatch")
                .code,
            "toolchain.mismatch"
        );
    }

    #[test]
    fn test_resolve_path_source_uses_platform_tool_filename() {
        let dir = xqua_test_support::scratch("eco-js-path-tool");
        let host = Host::real();
        let body: &[u8] = if cfg!(windows) {
            b"@echo off\r\necho Version 1.0.0\r\n"
        } else {
            b"#!/bin/sh\necho Version 1.0.0\n"
        };
        let bin_tmp = dir.join("tmp-bin");
        std::fs::write(&bin_tmp, body).expect("write");
        let bin_hash = hash_tool_binary(&host, &bin_tmp).expect("hash");
        let spec = JsToolchainSpec {
            tool: "node".to_string(),
            host: "test-host".to_string(),
            version: "1.0.0".to_string(),
            source: "path".to_string(),
            binary_hash: bin_hash,
            npm_package: None,
            integrity: None,
            registry: None,
        };
        let bin_dir = js_toolchain_dir(&dir, &spec).join("bin");
        std::fs::create_dir_all(&bin_dir).expect("mkdir");
        let file_name = if cfg!(windows) { "node.cmd" } else { "node" };
        let installed = bin_dir.join(file_name);
        std::fs::write(&installed, body).expect("install");

        let resolved = resolve_locked_js_tool(&host, &dir, &spec).expect("resolve");
        assert_eq!(resolved, installed);

        #[cfg(windows)]
        {
            let exe = bin_dir.join("node.exe");
            std::fs::write(&exe, b"MZ-preferred").expect("exe");
            let exe_hash = hash_tool_binary(&host, &exe).expect("exe hash");
            let exe_spec = JsToolchainSpec {
                binary_hash: exe_hash,
                ..spec.clone()
            };
            assert_eq!(
                resolve_locked_js_tool(&host, &dir, &exe_spec).expect("exe wins"),
                exe
            );
            std::fs::remove_file(&exe).expect("rm exe");
            std::fs::remove_file(&installed).expect("rm cmd");
            let bat = bin_dir.join("node.bat");
            std::fs::write(&bat, body).expect("bat");
            assert_eq!(
                resolve_locked_js_tool(&host, &dir, &spec).expect("bat"),
                bat
            );
        }
    }

    #[test]
    fn test_parse_js_tool_version_variants() {
        assert_eq!(
            parse_js_tool_version(JsToolKind::Node, "v22.11.0\n").expect("node"),
            "22.11.0"
        );
        assert_eq!(
            parse_js_tool_version(JsToolKind::Tsgo, "Version 7.0.2-dev\n").expect("tsgo"),
            "7.0.2-dev"
        );
        assert_eq!(
            parse_js_tool_version(JsToolKind::Deno, "deno 2.1.4 (release, x86_64)\n")
                .expect("deno"),
            "2.1.4"
        );
        assert_eq!(
            parse_js_tool_version(JsToolKind::Oxlint, "Version: 0.15.1\n").expect("oxlint"),
            "0.15.1"
        );
    }
}
