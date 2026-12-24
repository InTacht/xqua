//! The strict `xqua.lock` schema: one toolchain pin per host, no paths, no
//! package versions.

use std::path::Path;

use toml_edit::{DocumentMut, Item, Table};
use xqua_os::{Error, Host, Result, atomic_write_mode};

/// Schema version this binary writes.
pub const XQUA_LOCK_VERSION: u32 = 1;

/// One `[[toolchain.rust]]` pin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolchainPin {
    /// The host triple the pin applies to.
    pub host: String,
    /// The requested channel, or `path` for a path toolchain.
    pub channel: String,
    /// The compiler release, for example `1.97.1`.
    pub release: String,
    /// The compiler commit hash.
    pub commit_hash: String,
    /// `cargo -V` output when `bin/cargo` is present; `None` for a Cargo-less toolchain.
    pub cargo_version: Option<String>,
    /// `rustup` or `path`.
    pub source: String,
}

/// One `[[toolchain.lean]]` pin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeanToolchainPin {
    /// The host triple the pin applies to.
    pub host: String,
    /// The Lean channel (for example `leanprover/lean4:v4.14.0`) or `path`.
    pub channel: String,
    /// The Lean compiler version (for example `4.14.0`).
    pub version: String,
    /// 64-hex `BLAKE3(DOMAIN_TOOL, lean binary bytes)`.
    pub lean_hash: String,
    /// 64-hex `BLAKE3(DOMAIN_TOOL, lake binary bytes)`.
    pub lake_hash: String,
    /// `elan` or `path`.
    pub source: String,
}

/// One `[[toolchain.js]]` pin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsToolchainPin {
    /// Tool name (`node`, `bun`, `deno`, `tsgo`, `oxlint`, `oxfmt`, `biome`, `eslint`, `prettier`).
    pub tool: String,
    /// The host triple the pin applies to.
    pub host: String,
    /// Tool version (for example `7.0.2` or `22.11.0`).
    pub version: String,
    /// `path` or `npm`.
    pub source: String,
    /// 64-hex `BLAKE3(DOMAIN_TOOL, binary bytes)`.
    pub binary_hash: String,
    /// npm package name when `source == "npm"`, for example `@typescript/typescript-linux-x64`.
    pub npm_package: Option<String>,
    /// SRI integrity string when `source == "npm"`, for example `sha512-...`.
    pub integrity: Option<String>,
    /// npm registry URL when `source == "npm"`, for example `https://registry.npmjs.org/`.
    pub registry: Option<String>,
}

/// One `[[toolchain.python]]` pin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PythonToolchainPin {
    /// Tool name (`python`, `pytest`, `ruff`, `pyright`, `ty`, `mypy`, `uv`).
    pub tool: String,
    /// The host triple the pin applies to.
    pub host: String,
    /// Tool version (for example `3.12.8`).
    pub version: String,
    /// `path` or `pypi`.
    pub source: String,
    /// 64-hex `BLAKE3(DOMAIN_TOOL, binary bytes)`.
    pub binary_hash: String,
    /// Python ABI tag when known (for example `cpython-312`).
    pub abi_tag: Option<String>,
    /// PyPI distribution name when `source == "pypi"`.
    pub pypi_package: Option<String>,
    /// `sha256:` or `sha256-` integrity when `source == "pypi"`.
    pub integrity: Option<String>,
    /// Simple repository URL when `source == "pypi"`.
    pub registry: Option<String>,
}

/// One `[[toolchain.go]]` pin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoToolchainPin {
    /// Tool name (`go`, `gofmt`, `golangci-lint`, `staticcheck`).
    pub tool: String,
    /// The host triple the pin applies to.
    pub host: String,
    /// Tool version (for example `1.22.5`).
    pub version: String,
    /// `path` for an adopted binary.
    pub source: String,
    /// 64-hex `BLAKE3(DOMAIN_TOOL, binary bytes)`.
    pub binary_hash: String,
}

/// A parsed `xqua.lock`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XquaLock {
    /// Schema version.
    pub version: u32,
    /// Rust pins sorted by host.
    pub toolchains: Vec<ToolchainPin>,
    /// Lean pins sorted by host.
    pub lean_toolchains: Vec<LeanToolchainPin>,
    /// JS/TS pins sorted by `(tool, host)`.
    pub js_toolchains: Vec<JsToolchainPin>,
    /// Python pins sorted by `(tool, host)`.
    pub python_toolchains: Vec<PythonToolchainPin>,
    /// Go pins sorted by `(tool, host)`. Empty stays absent from [`Self::render`].
    pub go_toolchains: Vec<GoToolchainPin>,
}

const PIN_KEYS: [&str; 6] = [
    "host",
    "channel",
    "release",
    "commit_hash",
    "cargo_version",
    "source",
];

const LEAN_PIN_KEYS: [&str; 6] = [
    "host",
    "channel",
    "version",
    "lean_hash",
    "lake_hash",
    "source",
];

const JS_PIN_KEYS: [&str; 8] = [
    "tool",
    "host",
    "version",
    "source",
    "binary_hash",
    "npm_package",
    "integrity",
    "registry",
];

const PY_PIN_KEYS: [&str; 9] = [
    "tool",
    "host",
    "version",
    "source",
    "binary_hash",
    "abi_tag",
    "pypi_package",
    "integrity",
    "registry",
];

const GO_PIN_KEYS: [&str; 5] = ["tool", "host", "version", "source", "binary_hash"];

impl XquaLock {
    /// A lock with no pins.
    pub fn empty() -> Self {
        XquaLock {
            version: XQUA_LOCK_VERSION,
            toolchains: Vec::new(),
            lean_toolchains: Vec::new(),
            js_toolchains: Vec::new(),
            python_toolchains: Vec::new(),
            go_toolchains: Vec::new(),
        }
    }

    /// Read `xqua.lock`. A missing file is not an error.
    pub fn load(host: &Host<'_>, path: &Path) -> Result<Option<Self>> {
        let bytes = match host.fs.read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Error::from_io("xqua_lock.read", e)),
        };
        Ok(Some(Self::parse(&bytes, path)?))
    }

    /// Parse strict bytes.
    pub fn parse(bytes: &[u8], path: &Path) -> Result<Self> {
        if bytes.starts_with(b"\xef\xbb\xbf") {
            return Err(Error::operational(
                "xqua_lock.invalid",
                format!("{} starts with a byte order mark", path.display()),
            ));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| {
            Error::operational(
                "xqua_lock.invalid",
                format!("{} is not UTF-8", path.display()),
            )
        })?;
        let doc: DocumentMut = text
            .parse::<DocumentMut>()
            .map_err(|e| Error::operational("xqua_lock.invalid", e.to_string()))?;
        for (key, _) in doc.iter() {
            if key != "version" && key != "toolchain" {
                return Err(Error::operational(
                    "xqua_lock.unknown_key",
                    format!("unknown top-level key {key:?}"),
                ));
            }
        }
        let version = doc
            .get("version")
            .and_then(Item::as_integer)
            .ok_or_else(|| Error::operational("xqua_lock.invalid", "missing version"))?;
        if version > i64::from(XQUA_LOCK_VERSION) {
            return Err(Error::operational(
                "xqua_lock.version_ahead",
                format!("xqua.lock version {version} is newer than 1"),
            ));
        }
        if version != 1 {
            return Err(Error::operational(
                "xqua_lock.invalid",
                format!("xqua.lock version must be 1, found {version}"),
            ));
        }
        let mut toolchains = Vec::new();
        let mut lean_toolchains = Vec::new();
        let mut js_toolchains = Vec::new();
        let mut python_toolchains = Vec::new();
        let mut go_toolchains = Vec::new();
        let mut hosts = std::collections::BTreeSet::new();
        let mut lean_hosts = std::collections::BTreeSet::new();
        let mut js_keys = std::collections::BTreeSet::new();
        let mut py_keys = std::collections::BTreeSet::new();
        let mut go_keys = std::collections::BTreeSet::new();
        if let Some(toolchain) = doc.get("toolchain") {
            let table = toolchain.as_table().ok_or_else(|| {
                Error::operational("xqua_lock.invalid", "[toolchain] must be a table")
            })?;
            for (key, _) in table.iter() {
                if key != "rust" && key != "lean" && key != "js" && key != "python" && key != "go" {
                    return Err(Error::operational(
                        "xqua_lock.unknown_key",
                        format!("unknown toolchain key {key:?}"),
                    ));
                }
            }
            if let Some(entries) = table.get("rust").and_then(Item::as_array_of_tables) {
                for entry in entries.iter() {
                    let pin = parse_pin(entry)?;
                    if !hosts.insert(pin.host.clone()) {
                        return Err(Error::operational(
                            "xqua_lock.invalid",
                            format!("two pins for host {}", pin.host),
                        ));
                    }
                    toolchains.push(pin);
                }
            }
            if let Some(item) = table.get("lean") {
                let entries = item.as_array_of_tables().ok_or_else(|| {
                    Error::operational(
                        "xqua_lock.invalid",
                        "[[toolchain.lean]] must be an array of tables",
                    )
                })?;
                for entry in entries.iter() {
                    let pin = parse_lean_pin(entry)?;
                    if !lean_hosts.insert(pin.host.clone()) {
                        return Err(Error::operational(
                            "xqua_lock.invalid",
                            format!("two lean pins for host {}", pin.host),
                        ));
                    }
                    lean_toolchains.push(pin);
                }
            }
            if let Some(item) = table.get("js") {
                let entries = item.as_array_of_tables().ok_or_else(|| {
                    Error::operational(
                        "xqua_lock.invalid",
                        "[[toolchain.js]] must be an array of tables",
                    )
                })?;
                for entry in entries.iter() {
                    let pin = parse_js_pin(entry)?;
                    if !js_keys.insert((pin.tool.clone(), pin.host.clone())) {
                        return Err(Error::operational(
                            "xqua_lock.invalid",
                            format!("two js pins for tool {} and host {}", pin.tool, pin.host),
                        ));
                    }
                    js_toolchains.push(pin);
                }
            }
            if let Some(item) = table.get("python") {
                let entries = item.as_array_of_tables().ok_or_else(|| {
                    Error::operational(
                        "xqua_lock.invalid",
                        "[[toolchain.python]] must be an array of tables",
                    )
                })?;
                for entry in entries.iter() {
                    let pin = parse_python_pin(entry)?;
                    if !py_keys.insert((pin.tool.clone(), pin.host.clone())) {
                        return Err(Error::operational(
                            "xqua_lock.invalid",
                            format!(
                                "two python pins for tool {} and host {}",
                                pin.tool, pin.host
                            ),
                        ));
                    }
                    python_toolchains.push(pin);
                }
            }
            if let Some(item) = table.get("go") {
                let entries = item.as_array_of_tables().ok_or_else(|| {
                    Error::operational(
                        "xqua_lock.invalid",
                        "[[toolchain.go]] must be an array of tables",
                    )
                })?;
                for entry in entries.iter() {
                    let pin = parse_go_pin(entry)?;
                    if !go_keys.insert((pin.tool.clone(), pin.host.clone())) {
                        return Err(Error::operational(
                            "xqua_lock.invalid",
                            format!("two go pins for tool {} and host {}", pin.tool, pin.host),
                        ));
                    }
                    go_toolchains.push(pin);
                }
            }
        }
        toolchains.sort_by(|a, b| a.host.cmp(&b.host));
        lean_toolchains.sort_by(|a, b| a.host.cmp(&b.host));
        js_toolchains.sort_by(|a, b| a.tool.cmp(&b.tool).then_with(|| a.host.cmp(&b.host)));
        python_toolchains.sort_by(|a, b| a.tool.cmp(&b.tool).then_with(|| a.host.cmp(&b.host)));
        go_toolchains.sort_by(|a, b| a.tool.cmp(&b.tool).then_with(|| a.host.cmp(&b.host)));
        Ok(XquaLock {
            version: version as u32,
            toolchains,
            lean_toolchains,
            js_toolchains,
            python_toolchains,
            go_toolchains,
        })
    }

    /// The pin for one host.
    pub fn pin_for(&self, host: &str) -> Option<&ToolchainPin> {
        self.toolchains.iter().find(|pin| pin.host == host)
    }

    /// Insert or replace the pin for its host, then sort.
    pub fn upsert(&mut self, pin: ToolchainPin) {
        self.toolchains.retain(|existing| existing.host != pin.host);
        self.toolchains.push(pin);
        self.toolchains.sort_by(|a, b| a.host.cmp(&b.host));
    }

    /// The Lean pin for one host.
    pub fn lean_pin_for(&self, host: &str) -> Option<&LeanToolchainPin> {
        self.lean_toolchains.iter().find(|pin| pin.host == host)
    }

    /// Insert or replace the Lean pin for its host, then sort.
    pub fn upsert_lean(&mut self, pin: LeanToolchainPin) {
        self.lean_toolchains
            .retain(|existing| existing.host != pin.host);
        self.lean_toolchains.push(pin);
        self.lean_toolchains.sort_by(|a, b| a.host.cmp(&b.host));
    }

    /// The JS pin for one `(tool, host)`.
    pub fn js_pin_for(&self, tool: &str, host: &str) -> Option<&JsToolchainPin> {
        self.js_toolchains
            .iter()
            .find(|pin| pin.tool == tool && pin.host == host)
    }

    /// Insert or replace the JS pin for its `(tool, host)`, then sort.
    pub fn upsert_js(&mut self, pin: JsToolchainPin) {
        self.js_toolchains
            .retain(|existing| !(existing.tool == pin.tool && existing.host == pin.host));
        self.js_toolchains.push(pin);
        self.js_toolchains
            .sort_by(|a, b| a.tool.cmp(&b.tool).then_with(|| a.host.cmp(&b.host)));
    }

    /// The Python pin for one `(tool, host)`.
    pub fn python_pin_for(&self, tool: &str, host: &str) -> Option<&PythonToolchainPin> {
        self.python_toolchains
            .iter()
            .find(|pin| pin.tool == tool && pin.host == host)
    }

    /// Insert or replace the Python pin for its `(tool, host)`, then sort.
    pub fn upsert_python(&mut self, pin: PythonToolchainPin) {
        self.python_toolchains
            .retain(|existing| !(existing.tool == pin.tool && existing.host == pin.host));
        self.python_toolchains.push(pin);
        self.python_toolchains
            .sort_by(|a, b| a.tool.cmp(&b.tool).then_with(|| a.host.cmp(&b.host)));
    }

    /// The Go pin for one `(tool, host)`.
    pub fn go_pin_for(&self, tool: &str, host: &str) -> Option<&GoToolchainPin> {
        self.go_toolchains
            .iter()
            .find(|pin| pin.tool == tool && pin.host == host)
    }

    /// Insert or replace the Go pin for its `(tool, host)`, then sort.
    pub fn upsert_go(&mut self, pin: GoToolchainPin) {
        self.go_toolchains
            .retain(|existing| !(existing.tool == pin.tool && existing.host == pin.host));
        self.go_toolchains.push(pin);
        self.go_toolchains
            .sort_by(|a, b| a.tool.cmp(&b.tool).then_with(|| a.host.cmp(&b.host)));
    }

    /// Render the canonical file.
    pub fn render(&self) -> String {
        let mut out = format!("version = {}\n", self.version);
        let mut pins: Vec<&ToolchainPin> = self.toolchains.iter().collect();
        pins.sort_by(|a, b| a.host.cmp(&b.host));
        for pin in pins {
            out.push('\n');
            out.push_str("[[toolchain.rust]]\n");
            out.push_str(&format!("host = {}\n", toml_string(&pin.host)));
            out.push_str(&format!("channel = {}\n", toml_string(&pin.channel)));
            out.push_str(&format!("release = {}\n", toml_string(&pin.release)));
            out.push_str(&format!(
                "commit_hash = {}\n",
                toml_string(&pin.commit_hash)
            ));
            if let Some(cargo_version) = &pin.cargo_version {
                out.push_str(&format!("cargo_version = {}\n", toml_string(cargo_version)));
            }
            out.push_str(&format!("source = {}\n", toml_string(&pin.source)));
        }
        let mut lean_pins: Vec<&LeanToolchainPin> = self.lean_toolchains.iter().collect();
        lean_pins.sort_by(|a, b| a.host.cmp(&b.host));
        for pin in lean_pins {
            out.push('\n');
            out.push_str("[[toolchain.lean]]\n");
            out.push_str(&format!("host = {}\n", toml_string(&pin.host)));
            out.push_str(&format!("channel = {}\n", toml_string(&pin.channel)));
            out.push_str(&format!("version = {}\n", toml_string(&pin.version)));
            out.push_str(&format!("lean_hash = {}\n", toml_string(&pin.lean_hash)));
            out.push_str(&format!("lake_hash = {}\n", toml_string(&pin.lake_hash)));
            out.push_str(&format!("source = {}\n", toml_string(&pin.source)));
        }
        let mut js_pins: Vec<&JsToolchainPin> = self.js_toolchains.iter().collect();
        js_pins.sort_by(|a, b| a.tool.cmp(&b.tool).then_with(|| a.host.cmp(&b.host)));
        for pin in js_pins {
            out.push('\n');
            out.push_str("[[toolchain.js]]\n");
            out.push_str(&format!("tool = {}\n", toml_string(&pin.tool)));
            out.push_str(&format!("host = {}\n", toml_string(&pin.host)));
            out.push_str(&format!("version = {}\n", toml_string(&pin.version)));
            out.push_str(&format!("source = {}\n", toml_string(&pin.source)));
            out.push_str(&format!(
                "binary_hash = {}\n",
                toml_string(&pin.binary_hash)
            ));
            if let Some(pkg) = &pin.npm_package {
                out.push_str(&format!("npm_package = {}\n", toml_string(pkg)));
            }
            if let Some(integrity) = &pin.integrity {
                out.push_str(&format!("integrity = {}\n", toml_string(integrity)));
            }
            if let Some(registry) = &pin.registry {
                out.push_str(&format!("registry = {}\n", toml_string(registry)));
            }
        }
        let mut py_pins: Vec<&PythonToolchainPin> = self.python_toolchains.iter().collect();
        py_pins.sort_by(|a, b| a.tool.cmp(&b.tool).then_with(|| a.host.cmp(&b.host)));
        for pin in py_pins {
            out.push('\n');
            out.push_str("[[toolchain.python]]\n");
            out.push_str(&format!("tool = {}\n", toml_string(&pin.tool)));
            out.push_str(&format!("host = {}\n", toml_string(&pin.host)));
            out.push_str(&format!("version = {}\n", toml_string(&pin.version)));
            out.push_str(&format!("source = {}\n", toml_string(&pin.source)));
            out.push_str(&format!(
                "binary_hash = {}\n",
                toml_string(&pin.binary_hash)
            ));
            if let Some(abi) = &pin.abi_tag {
                out.push_str(&format!("abi_tag = {}\n", toml_string(abi)));
            }
            if let Some(pkg) = &pin.pypi_package {
                out.push_str(&format!("pypi_package = {}\n", toml_string(pkg)));
            }
            if let Some(integrity) = &pin.integrity {
                out.push_str(&format!("integrity = {}\n", toml_string(integrity)));
            }
            if let Some(registry) = &pin.registry {
                out.push_str(&format!("registry = {}\n", toml_string(registry)));
            }
        }
        let mut go_pins: Vec<&GoToolchainPin> = self.go_toolchains.iter().collect();
        go_pins.sort_by(|a, b| a.tool.cmp(&b.tool).then_with(|| a.host.cmp(&b.host)));
        for pin in go_pins {
            out.push('\n');
            out.push_str("[[toolchain.go]]\n");
            out.push_str(&format!("tool = {}\n", toml_string(&pin.tool)));
            out.push_str(&format!("host = {}\n", toml_string(&pin.host)));
            out.push_str(&format!("version = {}\n", toml_string(&pin.version)));
            out.push_str(&format!("source = {}\n", toml_string(&pin.source)));
            out.push_str(&format!(
                "binary_hash = {}\n",
                toml_string(&pin.binary_hash)
            ));
        }
        out
    }

    /// Write atomically when the bytes change. The caller holds rank 22.
    pub fn write_atomic(&self, host: &Host<'_>, tmp_dir: &Path, path: &Path) -> Result<bool> {
        let rendered = self.render();
        if host.fs.read(path).ok().as_deref() == Some(rendered.as_bytes()) {
            return Ok(false);
        }
        atomic_write_mode(host.fs, tmp_dir, path, rendered.as_bytes(), 0o644)
            .map_err(|e| Error::from_io("xqua_lock.write", e))?;
        Ok(true)
    }
}

fn parse_pin(table: &Table) -> Result<ToolchainPin> {
    for (key, _) in table.iter() {
        if !PIN_KEYS.contains(&key) {
            return Err(Error::operational(
                "xqua_lock.unknown_key",
                format!("unknown toolchain.rust key {key:?}"),
            ));
        }
    }
    let field = |name: &str| -> Result<String> {
        table
            .get(name)
            .and_then(Item::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                Error::operational(
                    "xqua_lock.invalid",
                    format!("toolchain.rust is missing string {name}"),
                )
            })
    };
    let source = field("source")?;
    if source != "rustup" && source != "path" {
        return Err(Error::operational(
            "xqua_lock.invalid",
            format!("toolchain source must be rustup or path, found {source:?}"),
        ));
    }
    let cargo_version = match table.get("cargo_version") {
        None => None,
        Some(item) => {
            let value = item.as_str().ok_or_else(|| {
                Error::operational(
                    "xqua_lock.invalid",
                    "toolchain.rust cargo_version must be a string",
                )
            })?;
            if value.is_empty() {
                return Err(Error::operational(
                    "xqua_lock.invalid",
                    "toolchain.rust cargo_version must not be empty",
                ));
            }
            Some(value.to_string())
        }
    };
    Ok(ToolchainPin {
        host: field("host")?,
        channel: field("channel")?,
        release: field("release")?,
        commit_hash: field("commit_hash")?,
        cargo_version,
        source,
    })
}

fn parse_lean_pin(table: &Table) -> Result<LeanToolchainPin> {
    for (key, _) in table.iter() {
        if !LEAN_PIN_KEYS.contains(&key) {
            return Err(Error::operational(
                "xqua_lock.unknown_key",
                format!("unknown toolchain.lean key {key:?}"),
            ));
        }
    }
    let field = |name: &str| -> Result<String> {
        let value = table
            .get(name)
            .and_then(Item::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                Error::operational(
                    "xqua_lock.invalid",
                    format!("toolchain.lean is missing string {name}"),
                )
            })?;
        if value.is_empty() {
            return Err(Error::operational(
                "xqua_lock.invalid",
                format!("toolchain.lean {name} must not be empty"),
            ));
        }
        Ok(value)
    };
    let source = field("source")?;
    if source != "elan" && source != "path" {
        return Err(Error::operational(
            "xqua_lock.invalid",
            format!("lean toolchain source must be elan or path, found {source:?}"),
        ));
    }
    Ok(LeanToolchainPin {
        host: field("host")?,
        channel: field("channel")?,
        version: field("version")?,
        lean_hash: field("lean_hash")?,
        lake_hash: field("lake_hash")?,
        source,
    })
}

fn parse_js_pin(table: &Table) -> Result<JsToolchainPin> {
    for (key, _) in table.iter() {
        if !JS_PIN_KEYS.contains(&key) {
            return Err(Error::operational(
                "xqua_lock.unknown_key",
                format!("unknown toolchain.js key {key:?}"),
            ));
        }
    }
    let field = |name: &str| -> Result<String> {
        let value = table
            .get(name)
            .and_then(Item::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                Error::operational(
                    "xqua_lock.invalid",
                    format!("toolchain.js is missing string {name}"),
                )
            })?;
        if value.is_empty() {
            return Err(Error::operational(
                "xqua_lock.invalid",
                format!("toolchain.js {name} must not be empty"),
            ));
        }
        Ok(value)
    };
    let opt_field = |name: &str| -> Result<Option<String>> {
        match table.get(name) {
            None => Ok(None),
            Some(item) => {
                let value = item.as_str().ok_or_else(|| {
                    Error::operational(
                        "xqua_lock.invalid",
                        format!("toolchain.js {name} must be a string"),
                    )
                })?;
                if value.is_empty() {
                    return Err(Error::operational(
                        "xqua_lock.invalid",
                        format!("toolchain.js {name} must not be empty"),
                    ));
                }
                Ok(Some(value.to_string()))
            }
        }
    };
    let source = field("source")?;
    if source != "path" && source != "npm" {
        return Err(Error::operational(
            "xqua_lock.invalid",
            format!("js toolchain source must be path or npm, found {source:?}"),
        ));
    }
    let binary_hash = field("binary_hash")?;
    if !is_hex64(&binary_hash) {
        return Err(Error::operational(
            "xqua_lock.invalid",
            "toolchain.js binary_hash must be 64 hex characters",
        ));
    }
    Ok(JsToolchainPin {
        tool: path_part("toolchain.js", field("tool")?)?,
        host: path_part("toolchain.js", field("host")?)?,
        version: path_part("toolchain.js", field("version")?)?,
        source,
        binary_hash,
        npm_package: opt_field("npm_package")?,
        integrity: opt_field("integrity")?,
        registry: opt_field("registry")?,
    })
}

/// A pin field that names the pinned tool's directory under the home. A
/// separator or a parent directory would let the repository point it elsewhere.
fn path_part(table: &str, value: String) -> Result<String> {
    if matches!(value.as_str(), "." | "..")
        || value.contains(['/', '\\', ':'])
        || value.chars().any(char::is_control)
    {
        return Err(Error::operational(
            "xqua_lock.invalid",
            format!("{table} value {value:?} must be a directory name without a path separator"),
        ));
    }
    Ok(value)
}

fn is_hex64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

fn python_integrity_ok(text: &str) -> bool {
    if let Some(hex) = text.strip_prefix("sha256:") {
        return is_hex64(hex);
    }
    if let Some(b64) = text.strip_prefix("sha256-") {
        return b64.len() >= 43
            && b64.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
            });
    }
    false
}

fn parse_python_pin(table: &Table) -> Result<PythonToolchainPin> {
    for (key, _) in table.iter() {
        if !PY_PIN_KEYS.contains(&key) {
            return Err(Error::operational(
                "xqua_lock.unknown_key",
                format!("unknown toolchain.python key {key:?}"),
            ));
        }
    }
    let field = |name: &str| -> Result<String> {
        let value = table
            .get(name)
            .and_then(Item::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                Error::operational(
                    "xqua_lock.invalid",
                    format!("toolchain.python is missing string {name}"),
                )
            })?;
        if value.is_empty() {
            return Err(Error::operational(
                "xqua_lock.invalid",
                format!("toolchain.python {name} must not be empty"),
            ));
        }
        Ok(value)
    };
    let opt_field = |name: &str| -> Result<Option<String>> {
        match table.get(name) {
            None => Ok(None),
            Some(item) => {
                let value = item.as_str().ok_or_else(|| {
                    Error::operational(
                        "xqua_lock.invalid",
                        format!("toolchain.python {name} must be a string"),
                    )
                })?;
                if value.is_empty() {
                    return Err(Error::operational(
                        "xqua_lock.invalid",
                        format!("toolchain.python {name} must not be empty"),
                    ));
                }
                Ok(Some(value.to_string()))
            }
        }
    };
    let source = field("source")?;
    if source != "path" && source != "pypi" {
        return Err(Error::operational(
            "xqua_lock.invalid",
            format!("python toolchain source must be path or pypi, found {source:?}"),
        ));
    }
    let binary_hash = field("binary_hash")?;
    if !is_hex64(&binary_hash) {
        return Err(Error::operational(
            "xqua_lock.invalid",
            "toolchain.python binary_hash must be 64 hex characters",
        ));
    }
    let pypi_package = opt_field("pypi_package")?;
    let integrity = opt_field("integrity")?;
    let registry = opt_field("registry")?;
    if source == "path" {
        if pypi_package.is_some() || integrity.is_some() {
            return Err(Error::operational(
                "xqua_lock.invalid",
                "path python toolchain forbids pypi_package and integrity",
            ));
        }
    } else {
        if pypi_package.is_none() || integrity.is_none() {
            return Err(Error::operational(
                "xqua_lock.invalid",
                "pypi python toolchain requires pypi_package and integrity",
            ));
        }
        if !python_integrity_ok(integrity.as_deref().unwrap_or("")) {
            return Err(Error::operational(
                "xqua_lock.invalid",
                "pypi python toolchain integrity must be sha256:<64hex> or sha256-<base64>",
            ));
        }
    }
    Ok(PythonToolchainPin {
        tool: path_part("toolchain.python", field("tool")?)?,
        host: path_part("toolchain.python", field("host")?)?,
        version: path_part("toolchain.python", field("version")?)?,
        source,
        binary_hash,
        abi_tag: opt_field("abi_tag")?,
        pypi_package,
        integrity,
        registry,
    })
}

fn parse_go_pin(table: &Table) -> Result<GoToolchainPin> {
    for (key, _) in table.iter() {
        if !GO_PIN_KEYS.contains(&key) {
            return Err(Error::operational(
                "xqua_lock.unknown_key",
                format!("unknown toolchain.go key {key:?}"),
            ));
        }
    }
    let field = |name: &str| -> Result<String> {
        let value = table
            .get(name)
            .and_then(Item::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                Error::operational(
                    "xqua_lock.invalid",
                    format!("toolchain.go is missing string {name}"),
                )
            })?;
        if value.is_empty() {
            return Err(Error::operational(
                "xqua_lock.invalid",
                format!("toolchain.go {name} must not be empty"),
            ));
        }
        Ok(value)
    };
    let tool = path_part("toolchain.go", field("tool")?)?;
    if !matches!(
        tool.as_str(),
        "go" | "gofmt" | "golangci-lint" | "staticcheck"
    ) {
        return Err(Error::operational(
            "xqua_lock.invalid",
            format!("unknown go tool {tool:?}"),
        ));
    }
    let source = field("source")?;
    if source != "path" {
        return Err(Error::operational(
            "xqua_lock.invalid",
            format!("go toolchain source must be path, found {source:?}"),
        ));
    }
    let binary_hash = field("binary_hash")?;
    if !is_hex64(&binary_hash) {
        return Err(Error::operational(
            "xqua_lock.invalid",
            "toolchain.go binary_hash must be 64 hex characters",
        ));
    }
    Ok(GoToolchainPin {
        tool,
        host: path_part("toolchain.go", field("host")?)?,
        version: path_part("toolchain.go", field("version")?)?,
        source,
        binary_hash,
    })
}

fn toml_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        GoToolchainPin, JsToolchainPin, LeanToolchainPin, PythonToolchainPin, ToolchainPin,
        XquaLock,
    };

    fn rust_pin(host: &str) -> ToolchainPin {
        ToolchainPin {
            host: host.to_string(),
            channel: "stable".to_string(),
            release: "1.97.1".to_string(),
            commit_hash: "8bab26f4".to_string(),
            cargo_version: Some("1.97.1 (c980f4866 2026-06-30)".to_string()),
            source: "rustup".to_string(),
        }
    }

    fn lean_pin(host: &str) -> LeanToolchainPin {
        LeanToolchainPin {
            host: host.to_string(),
            channel: "leanprover/lean4:v4.14.0".to_string(),
            version: "4.14.0".to_string(),
            lean_hash: "a".repeat(64),
            lake_hash: "b".repeat(64),
            source: "elan".to_string(),
        }
    }

    #[test]
    fn test_xqua_lock_lean_roundtrip_and_byte_identical_empty() {
        let rust_only = "version = 1\n\n[[toolchain.rust]]\nhost = \"x86_64-unknown-linux-gnu\"\nchannel = \"stable\"\nrelease = \"1.97.1\"\ncommit_hash = \"8bab26f4\"\ncargo_version = \"1.97.1 (c980f4866 2026-06-30)\"\nsource = \"rustup\"\n";
        let parsed = XquaLock::parse(rust_only.as_bytes(), Path::new("xqua.lock")).expect("parse");
        assert!(parsed.lean_toolchains.is_empty());
        assert_eq!(parsed.render(), rust_only);

        let mut lock = XquaLock::empty();
        lock.upsert(rust_pin("x86_64-unknown-linux-gnu"));
        lock.upsert_lean(lean_pin("x86_64-unknown-linux-gnu"));
        lock.upsert_lean(lean_pin("aarch64-unknown-linux-gnu"));
        let rendered = lock.render();
        let a_pos = rendered.find("aarch64-unknown-linux-gnu").expect("aarch64");
        let x_pos = rendered
            .rfind("x86_64-unknown-linux-gnu")
            .expect("x86_64 lean");
        assert!(a_pos < x_pos, "lean pins must be sorted by host");

        let reparsed =
            XquaLock::parse(rendered.as_bytes(), Path::new("xqua.lock")).expect("reparse");
        assert_eq!(reparsed, lock);
        assert_eq!(
            reparsed
                .lean_pin_for("x86_64-unknown-linux-gnu")
                .expect("lean pin")
                .version,
            "4.14.0"
        );
    }

    #[test]
    fn test_xqua_lock_lean_rejections() {
        // Duplicate host in [[toolchain.lean]] fails with xqua_lock.invalid.
        let dup = format!(
            "version = 1\n[[toolchain.lean]]\nhost = \"h\"\nchannel = \"c\"\nversion = \"4.14.0\"\nlean_hash = \"{0}\"\nlake_hash = \"{1}\"\nsource = \"elan\"\n[[toolchain.lean]]\nhost = \"h\"\nchannel = \"c\"\nversion = \"4.14.0\"\nlean_hash = \"{0}\"\nlake_hash = \"{1}\"\nsource = \"elan\"\n",
            "a".repeat(64),
            "b".repeat(64)
        );
        assert_eq!(
            XquaLock::parse(dup.as_bytes(), Path::new("xqua.lock"))
                .expect_err("dup host")
                .code,
            "xqua_lock.invalid"
        );

        // Unknown key in [[toolchain.lean]] fails with xqua_lock.unknown_key.
        let unknown = format!(
            "version = 1\n[[toolchain.lean]]\nhost = \"h\"\nchannel = \"c\"\nversion = \"4.14.0\"\nlean_hash = \"{0}\"\nlake_hash = \"{1}\"\nsource = \"elan\"\nextra = 1\n",
            "a".repeat(64),
            "b".repeat(64)
        );
        assert_eq!(
            XquaLock::parse(unknown.as_bytes(), Path::new("xqua.lock"))
                .expect_err("unknown key")
                .code,
            "xqua_lock.unknown_key"
        );

        // Invalid source or non-array [[toolchain.lean]] fails with xqua_lock.invalid.
        let bad_source = format!(
            "version = 1\n[[toolchain.lean]]\nhost = \"h\"\nchannel = \"c\"\nversion = \"4.14.0\"\nlean_hash = \"{0}\"\nlake_hash = \"{1}\"\nsource = \"rustup\"\n",
            "a".repeat(64),
            "b".repeat(64)
        );
        assert_eq!(
            XquaLock::parse(bad_source.as_bytes(), Path::new("xqua.lock"))
                .expect_err("bad source")
                .code,
            "xqua_lock.invalid"
        );
        assert_eq!(
            XquaLock::parse(
                b"version = 1\n[toolchain.lean]\nhost = \"h\"\n",
                Path::new("xqua.lock")
            )
            .expect_err("non-array lean")
            .code,
            "xqua_lock.invalid"
        );
    }

    fn js_pin(tool: &str, host: &str) -> JsToolchainPin {
        JsToolchainPin {
            tool: tool.to_string(),
            host: host.to_string(),
            version: "7.0.2".to_string(),
            source: "npm".to_string(),
            binary_hash: "c".repeat(64),
            npm_package: Some("@typescript/typescript-linux-x64".to_string()),
            integrity: Some("sha512-AAAA".to_string()),
            registry: Some("https://registry.npmjs.org/".to_string()),
        }
    }

    #[test]
    fn test_xqua_lock_js_roundtrip_and_sorting() {
        let mut lock = XquaLock::empty();
        lock.upsert(rust_pin("x86_64-unknown-linux-gnu"));
        lock.upsert_js(js_pin("tsgo", "x86_64-unknown-linux-gnu"));
        lock.upsert_js(JsToolchainPin {
            tool: "node".to_string(),
            host: "x86_64-unknown-linux-gnu".to_string(),
            version: "22.11.0".to_string(),
            source: "path".to_string(),
            binary_hash: "d".repeat(64),
            npm_package: None,
            integrity: None,
            registry: None,
        });
        lock.upsert_js(js_pin("tsgo", "aarch64-unknown-linux-gnu"));
        let rendered = lock.render();
        let node_pos = rendered.find("tool = \"node\"").expect("node");
        let tsgo_arm = rendered
            .find("host = \"aarch64-unknown-linux-gnu\"")
            .expect("arm");
        let tsgo_x86 = rendered
            .rfind("host = \"x86_64-unknown-linux-gnu\"")
            .expect("x86");
        assert!(node_pos < tsgo_arm && tsgo_arm < tsgo_x86);

        let reparsed =
            XquaLock::parse(rendered.as_bytes(), Path::new("xqua.lock")).expect("reparse");
        assert_eq!(reparsed, lock);
        assert_eq!(
            reparsed
                .js_pin_for("tsgo", "x86_64-unknown-linux-gnu")
                .expect("tsgo pin")
                .version,
            "7.0.2"
        );
    }

    #[test]
    fn test_xqua_lock_js_rejections() {
        let dup = format!(
            "version = 1\n[[toolchain.js]]\ntool = \"tsgo\"\nhost = \"h\"\nversion = \"7.0.2\"\nsource = \"path\"\nbinary_hash = \"{0}\"\n[[toolchain.js]]\ntool = \"tsgo\"\nhost = \"h\"\nversion = \"7.0.2\"\nsource = \"path\"\nbinary_hash = \"{0}\"\n",
            "a".repeat(64)
        );
        assert_eq!(
            XquaLock::parse(dup.as_bytes(), Path::new("xqua.lock"))
                .expect_err("dup")
                .code,
            "xqua_lock.invalid"
        );

        let unknown = format!(
            "version = 1\n[[toolchain.js]]\ntool = \"tsgo\"\nhost = \"h\"\nversion = \"7.0.2\"\nsource = \"path\"\nbinary_hash = \"{0}\"\nextra = 1\n",
            "a".repeat(64)
        );
        assert_eq!(
            XquaLock::parse(unknown.as_bytes(), Path::new("xqua.lock"))
                .expect_err("unknown")
                .code,
            "xqua_lock.unknown_key"
        );

        let bad_source = format!(
            "version = 1\n[[toolchain.js]]\ntool = \"tsgo\"\nhost = \"h\"\nversion = \"7.0.2\"\nsource = \"rustup\"\nbinary_hash = \"{0}\"\n",
            "a".repeat(64)
        );
        assert_eq!(
            XquaLock::parse(bad_source.as_bytes(), Path::new("xqua.lock"))
                .expect_err("bad source")
                .code,
            "xqua_lock.invalid"
        );
    }

    #[test]
    fn test_xqua_lock_python_roundtrip_sorted_and_empty_identical() {
        let rust_only = "version = 1\n\n[[toolchain.rust]]\nhost = \"x86_64-unknown-linux-gnu\"\nchannel = \"stable\"\nrelease = \"1.97.1\"\ncommit_hash = \"8bab26f4\"\ncargo_version = \"1.97.1 (c980f4866 2026-06-30)\"\nsource = \"rustup\"\n";
        let parsed = XquaLock::parse(rust_only.as_bytes(), Path::new("xqua.lock")).expect("parse");
        assert!(parsed.python_toolchains.is_empty());
        assert_eq!(parsed.render(), rust_only);
        assert_eq!(super::XQUA_LOCK_VERSION, 1);

        let mut lock = XquaLock::empty();
        lock.upsert_python(PythonToolchainPin {
            tool: "ruff".to_string(),
            host: "x86_64-unknown-linux-gnu".to_string(),
            version: "0.8.4".to_string(),
            source: "pypi".to_string(),
            binary_hash: "a".repeat(64),
            abi_tag: None,
            pypi_package: Some("ruff".to_string()),
            integrity: Some(format!("sha256:{}", "b".repeat(64))),
            registry: Some("https://pypi.org/simple/".to_string()),
        });
        lock.upsert_python(PythonToolchainPin {
            tool: "python".to_string(),
            host: "aarch64-unknown-linux-gnu".to_string(),
            version: "3.12.8".to_string(),
            source: "path".to_string(),
            binary_hash: "c".repeat(64),
            abi_tag: Some("cpython-312".to_string()),
            pypi_package: None,
            integrity: None,
            registry: None,
        });
        lock.upsert_python(PythonToolchainPin {
            tool: "python".to_string(),
            host: "x86_64-unknown-linux-gnu".to_string(),
            version: "3.12.8".to_string(),
            source: "path".to_string(),
            binary_hash: "d".repeat(64),
            abi_tag: Some("cpython-312".to_string()),
            pypi_package: None,
            integrity: None,
            registry: None,
        });
        let rendered = lock.render();
        assert!(
            rendered.find("tool = \"python\"").unwrap() < rendered.find("tool = \"ruff\"").unwrap()
        );
        let reparsed =
            XquaLock::parse(rendered.as_bytes(), Path::new("xqua.lock")).expect("reparse");
        assert_eq!(reparsed, lock);

        let forbidden = format!(
            "version = 1\n[[toolchain.python]]\ntool = \"python\"\nhost = \"h\"\nversion = \"3.12.8\"\nsource = \"path\"\nbinary_hash = \"{0}\"\npypi_package = \"python\"\n",
            "e".repeat(64)
        );
        assert_eq!(
            XquaLock::parse(forbidden.as_bytes(), Path::new("xqua.lock"))
                .expect_err("path forbids pypi")
                .code,
            "xqua_lock.invalid"
        );
    }

    #[test]
    fn test_xqua_lock_go_roundtrip_after_python_and_empty_identical() {
        let rust_only = "version = 1\n\n[[toolchain.rust]]\nhost = \"x86_64-unknown-linux-gnu\"\nchannel = \"stable\"\nrelease = \"1.97.1\"\ncommit_hash = \"8bab26f4\"\ncargo_version = \"1.97.1 (c980f4866 2026-06-30)\"\nsource = \"rustup\"\n";
        let parsed = XquaLock::parse(rust_only.as_bytes(), Path::new("xqua.lock")).expect("parse");
        assert!(parsed.go_toolchains.is_empty());
        assert_eq!(parsed.render(), rust_only);
        assert_eq!(super::XQUA_LOCK_VERSION, 1);

        let mut lock = XquaLock::empty();
        lock.upsert_python(PythonToolchainPin {
            tool: "ruff".to_string(),
            host: "h".to_string(),
            version: "0.8.4".to_string(),
            source: "path".to_string(),
            binary_hash: "a".repeat(64),
            abi_tag: None,
            pypi_package: None,
            integrity: None,
            registry: None,
        });
        lock.upsert_go(GoToolchainPin {
            tool: "staticcheck".to_string(),
            host: "h".to_string(),
            version: "0.5.0".to_string(),
            source: "path".to_string(),
            binary_hash: "b".repeat(64),
        });
        lock.upsert_go(GoToolchainPin {
            tool: "go".to_string(),
            host: "h".to_string(),
            version: "1.22.5".to_string(),
            source: "path".to_string(),
            binary_hash: "c".repeat(64),
        });
        let rendered = lock.render();
        let py = rendered.find("[[toolchain.python]]").expect("python");
        let go = rendered.find("[[toolchain.go]]").expect("go");
        assert!(py < go);
        assert!(
            rendered.find("tool = \"go\"").unwrap()
                < rendered.find("tool = \"staticcheck\"").unwrap()
        );
        let reparsed =
            XquaLock::parse(rendered.as_bytes(), Path::new("xqua.lock")).expect("reparse");
        assert_eq!(reparsed, lock);
        assert_eq!(
            reparsed.go_pin_for("go", "h").expect("go pin").version,
            "1.22.5"
        );
    }

    #[test]
    fn test_go_pin_parts_cannot_leave_the_toolchain_directory() {
        let pin = |tool: &str, host: &str, version: &str| {
            let text = format!(
                "version = 1\n\n[[toolchain.go]]\ntool = {tool:?}\nhost = {host:?}\nversion = {version:?}\nsource = \"path\"\nbinary_hash = \"{}\"\n",
                "c".repeat(64)
            );
            XquaLock::parse(text.as_bytes(), Path::new("xqua.lock"))
        };
        pin("go", "h", "1.22.5").expect("plain names");
        for (tool, host, version) in [
            ("../go", "h", "1.22.5"),
            ("go", "../h", "1.22.5"),
            ("go", "h", "/tmp/1"),
        ] {
            let err = pin(tool, host, version).expect_err("a path separator");
            assert_eq!(err.code, "xqua_lock.invalid");
            assert!(err.message.contains("path separator"), "{}", err.message);
        }
    }

    #[test]
    fn toolchain_pins_name_plain_directories() {
        let hash = "ab".repeat(32);
        let lock = |table: &str, tool: &str, host: &str, version: &str, hash: &str| {
            let text = format!(
                "version = 1\n[[toolchain.{table}]]\ntool = {tool:?}\nhost = {host:?}\nversion = {version:?}\nsource = \"path\"\nbinary_hash = {hash:?}\n"
            );
            XquaLock::parse(text.as_bytes(), Path::new("xqua.lock"))
        };
        for (table, tool) in [("js", "node"), ("python", "python"), ("go", "go")] {
            lock(table, tool, "h", "1.2.3", &hash).expect(table);
            for bad in [".", "..", "../x", "a/b", "a\\b", "c:"] {
                for (tool, host, version) in
                    [(bad, "h", "1.2.3"), (tool, bad, "1.2.3"), (tool, "h", bad)]
                {
                    let error = lock(table, tool, host, version, &hash).expect_err(bad);
                    assert_eq!(error.code, "xqua_lock.invalid", "{table} {bad}");
                }
            }
            // The directory name also holds the start of the hash.
            let error = lock(table, tool, "h", "1.2.3", "/../../../../../x").expect_err("hash");
            assert_eq!(error.code, "xqua_lock.invalid", "{table}");
        }
    }
}
