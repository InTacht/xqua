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

/// A parsed `xqua.lock`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XquaLock {
    /// Schema version.
    pub version: u32,
    /// Rust pins sorted by host.
    pub toolchains: Vec<ToolchainPin>,
    /// Lean pins sorted by host.
    pub lean_toolchains: Vec<LeanToolchainPin>,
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

impl XquaLock {
    /// A lock with no pins.
    pub fn empty() -> Self {
        XquaLock {
            version: XQUA_LOCK_VERSION,
            toolchains: Vec::new(),
            lean_toolchains: Vec::new(),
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
        let mut hosts = std::collections::BTreeSet::new();
        let mut lean_hosts = std::collections::BTreeSet::new();
        if let Some(toolchain) = doc.get("toolchain") {
            let table = toolchain.as_table().ok_or_else(|| {
                Error::operational("xqua_lock.invalid", "[toolchain] must be a table")
            })?;
            for (key, _) in table.iter() {
                if key != "rust" && key != "lean" {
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
        }
        toolchains.sort_by(|a, b| a.host.cmp(&b.host));
        lean_toolchains.sort_by(|a, b| a.host.cmp(&b.host));
        Ok(XquaLock {
            version: version as u32,
            toolchains,
            lean_toolchains,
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

    use super::{LeanToolchainPin, ToolchainPin, XquaLock};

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
}
