//! Go toolchain adoption and host probes through `xqua_os::spawn_probe`.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use semver::Version;
use serde::{Deserialize, Serialize};
use xqua_cas::hash::{DOMAIN_TOOL, hash_stream, hex_encode};
use xqua_os::{Error, Host, Result, is_xqua_shim_binary, spawn_probe};

/// Go tools xqua can pin and run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoToolKind {
    /// The `go` command.
    Go,
    /// `gofmt`.
    Gofmt,
    /// `golangci-lint`.
    GolangciLint,
    /// `staticcheck`.
    Staticcheck,
}

impl GoToolKind {
    /// Stable tool name used in `xqua.lock` and `toolchains/go/`.
    pub fn as_str(self) -> &'static str {
        match self {
            GoToolKind::Go => "go",
            GoToolKind::Gofmt => "gofmt",
            GoToolKind::GolangciLint => "golangci-lint",
            GoToolKind::Staticcheck => "staticcheck",
        }
    }

    /// Parse a CLI or lock tool name.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "go" => Some(GoToolKind::Go),
            "gofmt" => Some(GoToolKind::Gofmt),
            "golangci-lint" => Some(GoToolKind::GolangciLint),
            "staticcheck" => Some(GoToolKind::Staticcheck),
            _ => None,
        }
    }
}

/// Plain `[[toolchain.go]]` pin without coupling to `xqua-eco-rust`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoToolchainSpec {
    /// Tool name.
    pub tool: String,
    /// Host triple.
    pub host: String,
    /// Tool version (`1.22.5`).
    pub version: String,
    /// `path` for an adopted binary.
    pub source: String,
    /// 64-hex `BLAKE3(DOMAIN_TOOL, binary bytes)`.
    pub binary_hash: String,
}

impl GoToolchainSpec {
    /// `path` is the only source. The hash must be present.
    pub fn validate(&self) -> Result<()> {
        if GoToolKind::parse(&self.tool).is_none() {
            return Err(Error::operational(
                "toolchain.not_installed",
                format!("unknown go tool {:?}", self.tool),
            ));
        }
        if self.source != "path" {
            return Err(Error::operational(
                "xqua_lock.invalid",
                format!("go toolchain source must be path, found {:?}", self.source),
            ));
        }
        if self.binary_hash.len() != 64 || !self.binary_hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Error::operational(
                "xqua_lock.invalid",
                "go toolchain binary_hash must be 64 hex characters",
            ));
        }
        Ok(())
    }
}

/// Result of `go version` / `go env`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoProbeInfo {
    /// Release without the `go` prefix (`1.22.5`).
    pub version: String,
    /// `GOOS`.
    pub goos: String,
    /// `GOARCH`.
    pub goarch: String,
}

/// Locate and inspect a local Go tool.
pub trait GoToolchainProbe {
    /// Resolve `name` on `PATH`, including Windows `.exe` / `.cmd` / `.bat`.
    fn which(&self, name: &str) -> Result<Option<PathBuf>>;
    /// Tool version from a one-shot probe.
    fn tool_version(&self, kind: GoToolKind, bin: &Path) -> Result<String>;
    /// `go env GOVERSION GOOS GOARCH`.
    fn go_probe(&self, bin: &Path) -> Result<GoProbeInfo>;
}

/// Probes run in the workspace, outside the sandbox. `local` keeps its `go.mod`
/// from selecting or downloading another toolchain, as in every later Go step.
fn probe_command(bin: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.env("GOTOOLCHAIN", "local");
    cmd
}

/// Real OS probe. Every child process goes through [`spawn_probe`].
#[derive(Clone, Copy, Debug, Default)]
pub struct RealGoProbe;

impl GoToolchainProbe for RealGoProbe {
    fn which(&self, name: &str) -> Result<Option<PathBuf>> {
        Ok(which_on_path(name))
    }

    fn tool_version(&self, kind: GoToolKind, bin: &Path) -> Result<String> {
        let mut cmd = probe_command(bin);
        match kind {
            GoToolKind::Go => {
                cmd.arg("version");
            }
            GoToolKind::Gofmt => {
                cmd.arg("-h");
            }
            GoToolKind::GolangciLint => {
                cmd.arg("version");
            }
            GoToolKind::Staticcheck => {
                cmd.arg("-version");
            }
        }
        let output = spawn_probe(&mut cmd).map_err(|e| {
            Error::operational("toolchain.not_installed", format!("{}: {e}", bin.display()))
        })?;
        if kind != GoToolKind::Gofmt && !output.status.success() {
            return Err(Error::operational(
                "toolchain.not_installed",
                format!(
                    "{} version probe exited {}",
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
        parse_go_tool_version(kind, combined)
    }

    fn go_probe(&self, bin: &Path) -> Result<GoProbeInfo> {
        let mut cmd = probe_command(bin);
        cmd.args(["env", "GOVERSION", "GOOS", "GOARCH"]);
        let output = spawn_probe(&mut cmd).map_err(|e| {
            Error::operational("toolchain.not_installed", format!("{}: {e}", bin.display()))
        })?;
        if !output.status.success() {
            return Err(Error::operational(
                "toolchain.not_installed",
                format!(
                    "{} env probe exited {}",
                    bin.display(),
                    output.status.code().unwrap_or(-1)
                ),
            ));
        }
        parse_go_env(&String::from_utf8_lossy(&output.stdout))
    }
}

/// Canonical directory for a pinned Go tool under `toolchains/go/`.
pub fn go_toolchain_dir(home_root: &Path, spec: &GoToolchainSpec) -> PathBuf {
    let prefix_len = spec.binary_hash.len().min(16);
    let hash16 = &spec.binary_hash[..prefix_len];
    home_root
        .join("toolchains/go")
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
            Error::from_io("toolchain.not_installed", e)
        }
    })?;
    let digest = hash_stream(DOMAIN_TOOL, &mut *reader)
        .map_err(|e| Error::from_io("toolchain.not_installed", e))?;
    Ok(hex_encode(&digest))
}

/// Resolve a pinned Go tool offline and verify `binary_hash`.
pub fn resolve_locked_go_tool(
    host: &Host<'_>,
    home_root: &Path,
    spec: &GoToolchainSpec,
) -> Result<PathBuf> {
    spec.validate()?;
    let tc_dir = go_toolchain_dir(home_root, spec);
    let candidate = first_tool_file(host, &tc_dir, &spec.tool)
        .or_else(|| first_tool_file(host, &tc_dir.join("bin"), &spec.tool))
        .or_else(|| which_on_path(&spec.tool))
        .ok_or_else(|| {
            Error::operational(
                "toolchain.not_installed",
                format!(
                    "{} {} was not found in toolchains/go or PATH",
                    spec.tool, spec.version
                ),
            )
        })?;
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

/// Extract a version from `go version`, linter `--version`, or `gofmt -h`.
pub fn parse_go_tool_version(kind: GoToolKind, output: &str) -> Result<String> {
    let trimmed = output.trim();
    if kind == GoToolKind::Gofmt {
        if trimmed.is_empty() && !output.to_ascii_lowercase().contains("gofmt") {
            return Err(Error::operational(
                "toolchain.not_installed",
                "gofmt -h returned no output",
            ));
        }
        if let Some(version) = find_version_token(trimmed) {
            return Ok(version);
        }
        return Ok("gofmt".to_string());
    }
    find_version_token(trimmed).ok_or_else(|| {
        Error::operational(
            "toolchain.not_installed",
            format!("{} version probe returned {trimmed:?}", kind.as_str()),
        )
    })
}

/// Parse the three lines of `go env GOVERSION GOOS GOARCH`.
pub fn parse_go_env(output: &str) -> Result<GoProbeInfo> {
    let lines: Vec<&str> = output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() < 3 {
        return Err(Error::operational(
            "toolchain.not_installed",
            "go env did not report GOVERSION, GOOS, and GOARCH",
        ));
    }
    let version = lines[0]
        .strip_prefix("go")
        .filter(|rest| Version::parse(rest).is_ok())
        .ok_or_else(|| {
            Error::operational(
                "toolchain.not_installed",
                format!("unrecognized GOVERSION {}", lines[0]),
            )
        })?;
    Ok(GoProbeInfo {
        version: version.to_string(),
        goos: lines[1].to_string(),
        goarch: lines[2].to_string(),
    })
}

/// Windows tool candidates: `.exe`, `.cmd`, `.bat`, then the bare stem.
pub fn windows_go_tool_file_names(name: &str) -> Vec<String> {
    let stem = script_stem(name);
    vec![
        format!("{stem}.exe"),
        format!("{stem}.cmd"),
        format!("{stem}.bat"),
        stem.to_string(),
    ]
}

/// Refuse a module proxy that is not HTTPS (unless loopback) or not an allowed host.
pub fn check_go_proxy_url(url: &str, allowed_hosts: &[String]) -> Result<()> {
    let (scheme, rest) = url.split_once("://").ok_or_else(|| host_disallowed(url))?;
    let hostport = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = hostport.rsplit('@').next().unwrap_or(hostport);
    let host = if let Some(inner) = hostport.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else {
        hostport.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err(host_disallowed(url));
    }
    let loopback = is_loopback(host);
    if scheme != "https" && !(scheme == "http" && loopback) {
        return Err(host_disallowed(url));
    }
    let allowed = allowed_hosts
        .iter()
        .any(|item| item.eq_ignore_ascii_case(host));
    if !allowed {
        return Err(host_disallowed(url));
    }
    Ok(())
}

fn host_disallowed(url: &str) -> Error {
    Error::operational(
        "go.host_disallowed",
        format!("Go proxy {url:?} is not an allowed https host"),
    )
}

fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

fn find_version_token(text: &str) -> Option<String> {
    for token in text.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| matches!(c, ',' | ')' | '(' | ':'));
        let without_go = cleaned.strip_prefix("go").unwrap_or(cleaned);
        let without_v = without_go.strip_prefix('v').unwrap_or(without_go);
        if Version::parse(without_v).is_ok() {
            return Some(without_v.to_string());
        }
    }
    None
}

fn script_stem(name: &str) -> &str {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".exe") || lower.ends_with(".cmd") || lower.ends_with(".bat") {
        &name[..name.len() - 4]
    } else {
        name
    }
}

fn tool_file_names(name: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        windows_go_tool_file_names(name)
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
    fn version_parse_windows_names_and_proxy_host() {
        assert_eq!(
            parse_go_tool_version(GoToolKind::Go, "go version go1.22.5 linux/amd64").expect("go"),
            "1.22.5"
        );
        assert_eq!(
            parse_go_env("go1.22.5\nlinux\namd64\n").expect("env"),
            GoProbeInfo {
                version: "1.22.5".to_string(),
                goos: "linux".to_string(),
                goarch: "amd64".to_string(),
            }
        );
        assert_eq!(
            parse_go_tool_version(GoToolKind::Gofmt, "usage: gofmt [flags] [path ...]")
                .expect("fmt"),
            "gofmt"
        );
        assert_eq!(
            windows_go_tool_file_names("golangci-lint.exe"),
            vec![
                "golangci-lint.exe".to_string(),
                "golangci-lint.cmd".to_string(),
                "golangci-lint.bat".to_string(),
                "golangci-lint".to_string(),
            ]
        );
        assert!(
            check_go_proxy_url("https://proxy.golang.org", &["proxy.golang.org".into()]).is_ok()
        );
        assert_eq!(
            check_go_proxy_url("http://example.com", &["example.com".into()])
                .expect_err("http")
                .code,
            "go.host_disallowed"
        );
        assert!(check_go_proxy_url("http://127.0.0.1:3000", &["127.0.0.1".into()]).is_ok());
        let spec = GoToolchainSpec {
            tool: "go".to_string(),
            host: "x86_64-unknown-linux-gnu".to_string(),
            version: "1.22.5".to_string(),
            source: "path".to_string(),
            binary_hash: "a".repeat(64),
        };
        spec.validate().expect("spec");
        assert!(
            go_toolchain_dir(Path::new("/home"), &spec)
                .ends_with("toolchains/go/go/1.22.5-x86_64-unknown-linux-gnu-aaaaaaaaaaaaaaaa")
        );
    }

    #[cfg(unix)]
    #[test]
    fn probes_never_let_go_mod_select_a_toolchain() {
        use std::os::unix::fs::PermissionsExt;
        let bin = xqua_test_support::scratch("go-probe-local").join("go");
        std::fs::write(
            &bin,
            "#!/bin/sh\n[ \"$GOTOOLCHAIN\" = local ] || exit 9\ncase $1 in\nversion) echo 'go version go1.22.5 linux/amd64' ;;\nenv) printf 'go1.22.5\\nlinux\\namd64\\n' ;;\nesac\n",
        )
        .expect("fake go");
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let version = RealGoProbe.tool_version(GoToolKind::Go, &bin);
        assert_eq!(version.expect("go version"), "1.22.5");
        assert_eq!(RealGoProbe.go_probe(&bin).expect("go env").goos, "linux");
    }
}
