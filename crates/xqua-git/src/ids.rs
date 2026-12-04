//! Validated identifiers and git arguments.
//!
//! Every path join under `<home>/git` and every user-derived value handed to the
//! git binary passes through one of these types, so a raw string can never
//! reach a filesystem join or a git argument by accident.

use std::{fmt, path::Path};

use xqua_cas::hash::is_hex32;
use xqua_os::{Error, Result};

/// A repository id: exactly 32 lowercase hex characters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RepoId(String);

impl RepoId {
    /// Validate and wrap a repository id.
    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if !is_hex32(&value) {
            return Err(Error::usage(
                "repo.bad_id",
                "a repository id is 32 lowercase hex characters",
            ));
        }
        Ok(Self(value))
    }

    /// The id string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RepoId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A checkout id: exactly 32 lowercase hex characters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CheckoutId(String);

impl CheckoutId {
    /// Validate and wrap a checkout id.
    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if !is_hex32(&value) {
            return Err(Error::usage(
                "checkout.bad_id",
                "a checkout id is 32 lowercase hex characters",
            ));
        }
        Ok(Self(value))
    }

    /// The id string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CheckoutId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A validated branch or reference name handed to git.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GitRef(String);

impl GitRef {
    /// Validate and wrap a branch name.
    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        validate_ref_component(&value)?;
        Ok(Self(value))
    }

    /// The reference string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for GitRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Reject any string that `git` would read as an option or that is unsafe as a
/// path argument: leading `-`, control characters, or empty.
pub fn validate_plain_arg(value: &str) -> Result<()> {
    if value.is_empty() {
        return Err(Error::usage(
            "git.bad_arg",
            "a git argument must not be empty",
        ));
    }
    if value.starts_with('-') {
        return Err(Error::usage(
            "git.bad_arg",
            "a git argument must not start with '-'",
        ));
    }
    reject_control(value, "git.bad_arg", "a git argument")
}

/// Validate a filesystem path passed as a git argument and render it.
pub fn safe_path_arg(path: &Path) -> Result<String> {
    let text = path.to_string_lossy();
    if text.is_empty() {
        return Err(Error::usage("git.bad_path", "a git path must not be empty"));
    }
    if text.starts_with('-') {
        return Err(Error::usage(
            "git.bad_path",
            "a git path must not start with '-'",
        ));
    }
    reject_control(&text, "git.bad_path", "a git path")?;
    Ok(text.into_owned())
}

/// Validate a fetch target (URL or local path) before it reaches git.
pub fn validate_fetch_target(target: &str) -> Result<()> {
    if target.is_empty() {
        return Err(Error::usage(
            "repo.invalid_source",
            "a fetch target must not be empty",
        ));
    }
    if target.starts_with('-') {
        return Err(Error::usage(
            "repo.invalid_source",
            "a fetch target must not start with '-'",
        ));
    }
    reject_control(target, "repo.invalid_source", "a fetch target")
}

/// Validate a full reference name such as `refs/heads/main`.
pub fn validate_ref_full(name: &str) -> Result<()> {
    validate_ref_component(name)
}

/// Validate a commit object id: 40 or 64 lowercase hex characters.
pub fn validate_oid(value: &str) -> Result<()> {
    let hex_len = matches!(value.len(), 40 | 64)
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !hex_len {
        return Err(Error::usage(
            "git.bad_oid",
            "a commit id is 40 or 64 lowercase hex characters",
        ));
    }
    Ok(())
}

/// Validate a commit id or the all-zero object id used by create-only updates.
pub fn validate_oid_or_zero(value: &str) -> Result<()> {
    let zero = matches!(value.len(), 40 | 64) && value.bytes().all(|b| b == b'0');
    if zero {
        return Ok(());
    }
    validate_oid(value)
}

fn reject_control(value: &str, code: &str, what: &str) -> Result<()> {
    if value
        .chars()
        .any(|c| (c as u32) < 0x20 || (c as u32) == 0x7f)
    {
        return Err(Error::usage(
            code,
            format!("{what} must not contain control characters"),
        ));
    }
    Ok(())
}

/// Enforce the `git check-ref-format` rules that stop option injection and
/// path traversal without spawning git.
fn validate_ref_component(name: &str) -> Result<()> {
    let bad = |why: &str| {
        Error::usage(
            "git.bad_ref",
            format!("{name:?} is not a valid git reference: {why}"),
        )
    };
    if name.is_empty() {
        return Err(bad("it is empty"));
    }
    if name.starts_with('-') {
        return Err(bad("it starts with '-'"));
    }
    if name == "@" || name.contains("@{") {
        return Err(bad("it is '@' or contains '@{'"));
    }
    if name.contains("..") {
        return Err(bad("it contains '..'"));
    }
    if name.starts_with('/') || name.ends_with('/') || name.contains("//") || name.ends_with('.') {
        return Err(bad("it has an empty or trailing component"));
    }
    if name
        .chars()
        .any(|c| (c as u32) < 0x20 || (c as u32) == 0x7f || c.is_whitespace())
    {
        return Err(bad("it contains whitespace or control characters"));
    }
    if name
        .chars()
        .any(|c| matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\'))
    {
        return Err(bad("it contains a character git forbids"));
    }
    for component in name.split('/') {
        if component.is_empty() || component.starts_with('.') {
            return Err(bad("a path component is empty or starts with '.'"));
        }
        if component.ends_with(".lock") {
            return Err(bad("a path component ends with '.lock'"));
        }
    }
    Ok(())
}
