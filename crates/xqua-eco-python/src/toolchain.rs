//! Python toolchain adoption and host probes through `xqua_os::spawn_probe`.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use semver::Version;
use serde::{Deserialize, Serialize};
use xqua_cas::hash::{DOMAIN_TOOL, hash_stream, hex_encode};
use xqua_os::{Error, Host, Result, is_xqua_shim_binary, spawn_probe};

/// Python tools xqua can pin and run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PyToolKind {
    Python,
    Pytest,
    Ruff,
    Pyright,
    Ty,
    Mypy,
    Uv,
}

impl PyToolKind {
    /// Stable tool name used in `xqua.lock` and `toolchains/python/`.
    pub fn as_str(self) -> &'static str {
        match self {
            PyToolKind::Python => "python",
            PyToolKind::Pytest => "pytest",
            PyToolKind::Ruff => "ruff",
            PyToolKind::Pyright => "pyright",
            PyToolKind::Ty => "ty",
            PyToolKind::Mypy => "mypy",
            PyToolKind::Uv => "uv",
        }
    }

    /// Parse a CLI or lock tool name.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "python" | "python3" => Some(PyToolKind::Python),
            "pytest" => Some(PyToolKind::Pytest),
            "ruff" => Some(PyToolKind::Ruff),
            "pyright" => Some(PyToolKind::Pyright),
            "ty" => Some(PyToolKind::Ty),
            "mypy" => Some(PyToolKind::Mypy),
            "uv" => Some(PyToolKind::Uv),
            _ => None,
        }
    }

    /// PyPI distribution that ships this tool as a wheel, when one exists.
    pub fn pypi_package(self) -> Option<&'static str> {
        match self {
            PyToolKind::Python => None,
            PyToolKind::Pytest => Some("pytest"),
            PyToolKind::Ruff => Some("ruff"),
            PyToolKind::Pyright => Some("pyright"),
            PyToolKind::Ty => Some("ty"),
            PyToolKind::Mypy => Some("mypy"),
            PyToolKind::Uv => Some("uv"),
        }
    }
}

/// Plain `[[toolchain.python]]` pin without coupling to `xqua-eco-rust`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PyToolchainSpec {
    pub tool: String,
    pub host: String,
    pub version: String,
    pub source: String,
    pub binary_hash: String,
    pub abi_tag: Option<String>,
    pub pypi_package: Option<String>,
    pub integrity: Option<String>,
    pub registry: Option<String>,
}

impl PyToolchainSpec {
    /// `path` forbids PyPI fields. `pypi` requires package, integrity, and hash.
    pub fn validate(&self) -> Result<()> {
        if self.source == "path" {
            if self.pypi_package.is_some() || self.integrity.is_some() {
                return Err(Error::operational(
                    "xqua_lock.invalid",
                    "path python toolchain forbids pypi_package and integrity",
                ));
            }
            Ok(())
        } else if self.source == "pypi" {
            if self.pypi_package.is_none()
                || self.integrity.is_none()
                || self.binary_hash.is_empty()
            {
                return Err(Error::operational(
                    "xqua_lock.invalid",
                    "pypi python toolchain requires pypi_package, integrity, and binary_hash",
                ));
            }
            Ok(())
        } else {
            Err(Error::operational(
                "xqua_lock.invalid",
                format!(
                    "python toolchain source must be path or pypi, found {:?}",
                    self.source
                ),
            ))
        }
    }
}

/// Result of the one-shot CPython platform probe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PyProbeInfo {
    pub version: String,
    pub cache_tag: String,
    pub sys_platform: String,
    pub machine: String,
    pub libc_name: String,
    pub libc_version: String,
    pub mac_ver: String,
}

/// Locate and inspect a local Python tool.
pub trait PyToolchainProbe {
    fn which(&self, name: &str) -> Result<Option<PathBuf>>;
    fn tool_version(&self, kind: PyToolKind, bin: &Path) -> Result<String>;
    fn python_probe(&self, bin: &Path) -> Result<PyProbeInfo>;
}

/// Real OS probe. Every child process goes through [`spawn_probe`].
#[derive(Clone, Copy, Debug, Default)]
pub struct RealPyProbe;

const PYTHON_PROBE: &str = "import os,sys,platform;libc=platform.libc_ver() if hasattr(platform,'libc_ver') else ('','');mac=platform.mac_ver()[0] if hasattr(platform,'mac_ver') else '';print(f'{sys.version_info[0]}.{sys.version_info[1]}.{sys.version_info[2]}|{sys.implementation.cache_tag}|{sys.platform}|{platform.machine()}|{libc[0]}:{libc[1]}|{mac}')";

impl PyToolchainProbe for RealPyProbe {
    fn which(&self, name: &str) -> Result<Option<PathBuf>> {
        Ok(which_on_path(name))
    }

    fn tool_version(&self, kind: PyToolKind, bin: &Path) -> Result<String> {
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
        parse_py_tool_version(kind, combined)
    }

    fn python_probe(&self, bin: &Path) -> Result<PyProbeInfo> {
        let mut cmd = Command::new(bin);
        // `-I`: without it `-c` imports modules from the current directory.
        cmd.arg("-I").arg("-c").arg(PYTHON_PROBE);
        let output = spawn_probe(&mut cmd).map_err(|e| {
            Error::operational("toolchain.probe", format!("{}: {e}", bin.display()))
        })?;
        if !output.status.success() {
            return Err(Error::operational(
                "toolchain.probe",
                format!(
                    "{} platform probe exited {}",
                    bin.display(),
                    output.status.code().unwrap_or(-1)
                ),
            ));
        }
        parse_python_probe(&String::from_utf8_lossy(&output.stdout))
    }
}

/// Map a host triple to the PyPI distribution and executable filename.
pub fn pypi_wheel_tool_for_host(
    kind: PyToolKind,
    host_triple: &str,
) -> Result<(&'static str, &'static str)> {
    let package = kind.pypi_package().ok_or_else(|| {
        Error::operational(
            "toolchain.not_installed",
            format!("{} is not distributed as a PyPI wheel tool", kind.as_str()),
        )
    })?;
    let windows = matches!(
        host_triple,
        "x86_64-pc-windows-msvc" | "aarch64-pc-windows-msvc"
    );
    let supported = windows
        || matches!(
            host_triple,
            "x86_64-unknown-linux-gnu"
                | "aarch64-unknown-linux-gnu"
                | "aarch64-apple-darwin"
                | "x86_64-apple-darwin"
        );
    if !supported {
        return Err(Error::operational(
            "conformance.platform_unsupported",
            format!(
                "unsupported host triple for {}: {host_triple}",
                kind.as_str()
            ),
        ));
    }
    let bin = if windows {
        match kind {
            PyToolKind::Pytest => "pytest.exe",
            PyToolKind::Ruff => "ruff.exe",
            PyToolKind::Pyright => "pyright.exe",
            PyToolKind::Ty => "ty.exe",
            PyToolKind::Mypy => "mypy.exe",
            PyToolKind::Uv => "uv.exe",
            PyToolKind::Python => "python.exe",
        }
    } else {
        kind.as_str()
    };
    Ok((package, bin))
}

/// Canonical directory for a pinned Python tool under `toolchains/python/`.
pub fn py_toolchain_dir(home_root: &Path, spec: &PyToolchainSpec) -> PathBuf {
    let prefix_len = spec.binary_hash.len().min(16);
    let hash16 = &spec.binary_hash[..prefix_len];
    home_root
        .join("toolchains/python")
        .join(&spec.tool)
        .join(format!("{}-{}-{}", spec.version, spec.host, hash16))
}

/// `BLAKE3(DOMAIN_TOOL, binary bytes)` via `host.fs`.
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

/// Resolve a pinned Python tool offline and verify `binary_hash`.
pub fn resolve_locked_py_tool(
    host: &Host<'_>,
    home_root: &Path,
    spec: &PyToolchainSpec,
) -> Result<PathBuf> {
    spec.validate()?;
    let kind = PyToolKind::parse(&spec.tool).ok_or_else(|| {
        Error::operational(
            "toolchain.not_installed",
            format!("unknown python tool {:?}", spec.tool),
        )
    })?;
    let tc_dir = py_toolchain_dir(home_root, spec);
    let bin_name = pypi_wheel_tool_for_host(kind, &spec.host)
        .map(|(_, bin)| bin.to_string())
        .unwrap_or_else(|_| spec.tool.clone());
    let candidate = if spec.source == "pypi" {
        let names = pypi_tool_file_names(&bin_name, &spec.host);
        let mut found = None;
        for dir in [
            PathBuf::new(),
            PathBuf::from("bin"),
            PathBuf::from("scripts"),
        ] {
            for name in &names {
                let path = tc_dir.join(&dir).join(name);
                if is_installed_file(host, &path) {
                    found = Some(path);
                    break;
                }
            }
            if found.is_some() {
                break;
            }
        }
        found.ok_or_else(|| {
            Error::operational(
                "toolchain.not_installed",
                format!(
                    "{} {} ({}) is not installed under {} (run `xqua fetch`)",
                    spec.tool,
                    spec.version,
                    spec.host,
                    tc_dir.display()
                ),
            )
        })?
    } else {
        first_tool_file(host, &tc_dir, &spec.tool)
            .or_else(|| first_tool_file(host, &tc_dir.join("bin"), &spec.tool))
            .or_else(|| which_on_path(&spec.tool))
            .ok_or_else(|| {
                Error::operational(
                    "toolchain.not_installed",
                    format!(
                        "{} {} was not found in toolchains/python or PATH",
                        spec.tool, spec.version
                    ),
                )
            })?
    };
    let actual = hash_tool_binary(host, &candidate)?;
    if actual != spec.binary_hash {
        return Err(Error::operational(
            "toolchain.mismatch",
            format!(
                "{} binary hash mismatch at {}: expected {}, got {}",
                spec.tool,
                candidate.display(),
                spec.binary_hash,
                actual
            ),
        ));
    }
    Ok(candidate)
}

/// Extract a version token from `--version` output.
pub fn parse_py_tool_version(kind: PyToolKind, output: &str) -> Result<String> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return Err(Error::operational(
            "toolchain.probe",
            format!("{} --version returned empty output", kind.as_str()),
        ));
    }
    for token in trimmed.split_whitespace() {
        let cleaned = token.trim_start_matches('v').trim_end_matches([',', ')']);
        if let Ok(version) = Version::parse(cleaned) {
            return Ok(version.to_string());
        }
        if looks_like_semver_prefix(cleaned) {
            return Ok(cleaned.to_string());
        }
    }
    Err(Error::operational(
        "toolchain.probe",
        format!("could not parse {} version from {trimmed:?}", kind.as_str()),
    ))
}

pub fn parse_python_probe(output: &str) -> Result<PyProbeInfo> {
    let line = output
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim();
    let parts: Vec<&str> = line.split('|').collect();
    if parts.len() != 6 {
        return Err(Error::operational(
            "toolchain.probe",
            format!("python platform probe returned {line:?}"),
        ));
    }
    let mut libc = parts[4].splitn(2, ':');
    Ok(PyProbeInfo {
        version: parts[0].to_string(),
        cache_tag: parts[1].to_string(),
        sys_platform: parts[2].to_string(),
        machine: parts[3].to_string(),
        libc_name: libc.next().unwrap_or("").to_string(),
        libc_version: libc.next().unwrap_or("").to_string(),
        mac_ver: parts[5].to_string(),
    })
}

fn looks_like_semver_prefix(s: &str) -> bool {
    let core = s.split(['-', '+']).next().unwrap_or("");
    let mut parts = core.split('.');
    let (Some(maj), Some(min)) = (parts.next(), parts.next()) else {
        return false;
    };
    !maj.is_empty()
        && !min.is_empty()
        && maj.bytes().all(|b| b.is_ascii_digit())
        && min.bytes().all(|b| b.is_ascii_digit())
}

fn script_stem(name: &str) -> &str {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".exe") || lower.ends_with(".cmd") || lower.ends_with(".bat") {
        &name[..name.len() - 4]
    } else {
        name
    }
}

/// Windows tool candidates: `.exe`, `.cmd`, `.bat`, then the bare stem.
fn windows_tool_file_names(name: &str) -> Vec<String> {
    let stem = script_stem(name);
    vec![
        format!("{stem}.exe"),
        format!("{stem}.cmd"),
        format!("{stem}.bat"),
        stem.to_string(),
    ]
}

fn pypi_tool_file_names(name: &str, host_triple: &str) -> Vec<String> {
    if host_triple.contains("windows") {
        windows_tool_file_names(name)
    } else {
        tool_file_names(name)
    }
}

fn tool_file_names(name: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        windows_tool_file_names(name)
    }
    #[cfg(not(windows))]
    {
        vec![script_stem(name).to_string()]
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
    fn wheel_names_and_probe_parse() {
        assert_eq!(
            pypi_wheel_tool_for_host(PyToolKind::Ruff, "x86_64-unknown-linux-gnu").expect("linux"),
            ("ruff", "ruff")
        );
        assert_eq!(
            pypi_wheel_tool_for_host(PyToolKind::Uv, "x86_64-pc-windows-msvc").expect("win"),
            ("uv", "uv.exe")
        );
        assert_eq!(
            pypi_wheel_tool_for_host(PyToolKind::Python, "x86_64-unknown-linux-gnu")
                .expect_err("python")
                .code,
            "toolchain.not_installed"
        );
        let info =
            parse_python_probe("3.12.8|cpython-312|linux|x86_64|glibc:2.35|").expect("probe");
        assert_eq!(info.cache_tag, "cpython-312");
        assert_eq!(info.libc_name, "glibc");
        assert_eq!(info.libc_version, "2.35");
        let version = parse_py_tool_version(PyToolKind::Ruff, "ruff 0.8.4\n").expect("ver");
        assert_eq!(version, "0.8.4");
    }

    #[test]
    fn resolve_locked_py_tool_verifies_hash() {
        let dir = xqua_test_support::scratch("eco-py-toolchain");
        let host = Host::real();
        let bin_bytes = b"fake-ruff";
        let tmp = dir.join("tmp-bin");
        std::fs::write(&tmp, bin_bytes).expect("write");
        let hash = hash_tool_binary(&host, &tmp).expect("hash");
        let spec = PyToolchainSpec {
            tool: "ruff".to_string(),
            host: "x86_64-unknown-linux-gnu".to_string(),
            version: "0.8.4".to_string(),
            source: "pypi".to_string(),
            binary_hash: hash,
            abi_tag: None,
            pypi_package: Some("ruff".to_string()),
            integrity: Some(format!("sha256:{}", "ab".repeat(32))),
            registry: Some("https://pypi.org/simple/".to_string()),
        };
        assert_eq!(
            resolve_locked_py_tool(&host, &dir, &spec)
                .expect_err("missing")
                .code,
            "toolchain.not_installed"
        );
        let installed = py_toolchain_dir(&dir, &spec).join("ruff");
        std::fs::create_dir_all(installed.parent().expect("parent")).expect("mkdir");
        std::fs::write(&installed, bin_bytes).expect("bin");
        let resolved = resolve_locked_py_tool(&host, &dir, &spec).expect("ok");
        assert_eq!(resolved, installed);
        assert_eq!(
            windows_tool_file_names("ruff.exe"),
            vec![
                "ruff.exe".to_string(),
                "ruff.cmd".to_string(),
                "ruff.bat".to_string(),
                "ruff".to_string(),
            ]
        );
        let win = PyToolchainSpec {
            host: "x86_64-pc-windows-msvc".to_string(),
            ..spec.clone()
        };
        let cmd = py_toolchain_dir(&dir, &win)
            .join("scripts")
            .join("ruff.cmd");
        std::fs::create_dir_all(cmd.parent().expect("scripts")).expect("scripts");
        std::fs::write(&cmd, bin_bytes).expect("cmd");
        let win = PyToolchainSpec {
            binary_hash: hash_tool_binary(&host, &cmd).expect("cmd hash"),
            ..win
        };
        assert_eq!(resolve_locked_py_tool(&host, &dir, &win).expect("cmd"), cmd);
        std::fs::write(&installed, b"tampered").expect("tamper");
        assert_eq!(
            resolve_locked_py_tool(&host, &dir, &spec)
                .expect_err("mismatch")
                .code,
            "toolchain.mismatch"
        );
    }
}
