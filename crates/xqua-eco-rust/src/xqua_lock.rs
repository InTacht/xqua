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

/// A parsed `xqua.lock`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XquaLock {
    /// Schema version.
    pub version: u32,
    /// Pins sorted by host.
    pub toolchains: Vec<ToolchainPin>,
}

const PIN_KEYS: [&str; 6] = [
    "host",
    "channel",
    "release",
    "commit_hash",
    "cargo_version",
    "source",
];

impl XquaLock {
    /// A lock with no pins.
    pub fn empty() -> Self {
        XquaLock {
            version: XQUA_LOCK_VERSION,
            toolchains: Vec::new(),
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
        let mut hosts = std::collections::BTreeSet::new();
        if let Some(toolchain) = doc.get("toolchain") {
            let table = toolchain.as_table().ok_or_else(|| {
                Error::operational("xqua_lock.invalid", "[toolchain] must be a table")
            })?;
            for (key, _) in table.iter() {
                if key != "rust" {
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
        }
        toolchains.sort_by(|a, b| a.host.cmp(&b.host));
        Ok(XquaLock {
            version: version as u32,
            toolchains,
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
