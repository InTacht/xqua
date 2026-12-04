//! Validated key types. There is no second spelling of any key.

use std::fmt;

use xqua_os::{Error, Result};

use crate::hash::is_hex64;

/// A blob key: 64 lowercase hex characters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlobKey(String);

impl BlobKey {
    /// Validate and wrap a key string.
    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if !is_hex64(&value) {
            return Err(Error::usage(
                "cas.bad_key",
                "a blob key is 64 lowercase hex characters",
            ));
        }
        Ok(Self(value))
    }

    /// Build from a raw hash.
    pub fn from_hash(hash: [u8; 32]) -> Self {
        Self(crate::hash::hex_encode(&hash))
    }

    /// The key string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BlobKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A tree hash: 64 lowercase hex characters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TreeHash(String);

impl TreeHash {
    /// Validate and wrap a hash string.
    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if !is_hex64(&value) {
            return Err(Error::usage(
                "cas.bad_tree",
                "a tree hash is 64 lowercase hex characters",
            ));
        }
        Ok(Self(value))
    }

    /// The hash string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TreeHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A pack id.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackId(String);

impl PackId {
    /// Validate and wrap a pack id.
    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if value.is_empty()
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Error::usage(
                "cas.bad_pack",
                "a pack id is letters, digits, dash, or underscore",
            ));
        }
        Ok(Self(value))
    }

    /// The id string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PackId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A named GC root.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RootId(String);

impl RootId {
    /// Validate and wrap a root id.
    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if value.is_empty() || value.contains('/') || value.contains('\\') || value.contains("..") {
            return Err(Error::usage(
                "cas.bad_root",
                "a root id must be a single safe file name",
            ));
        }
        Ok(Self(value))
    }

    /// The retained root for one store key.
    pub fn retained(key: &str) -> Self {
        Self(format!("retained-{key}"))
    }

    /// The id string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RootId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
