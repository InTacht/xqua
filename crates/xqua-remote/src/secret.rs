//! Redacted secrets and constant-time token comparison.

use std::fmt;

#[allow(deprecated)]
use ring::constant_time::verify_slices_are_equal;

const DOMAIN_TOKEN_CMP: &str = "xqua/token-cmp/v1";

/// Secret wrapper whose `Debug` and `Display` implementations always emit `"[REDACTED]"`.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedSecret(String);

impl RedactedSecret {
    /// Wrap a non-empty secret string. Returns `None` if `value` is empty.
    pub fn new(value: impl Into<String>) -> Option<Self> {
        let value = value.into();
        if value.is_empty() {
            None
        } else {
            Some(Self(value))
        }
    }

    /// Access the raw secret bytes for authenticated wire headers or signing.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

fn token_digest(token: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_TOKEN_CMP.as_bytes());
    hasher.update(&[0u8]);
    hasher.update(token.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Constant-time token comparison over fixed 32-byte BLAKE3 digests (`xqua/token-cmp/v1`).
#[allow(deprecated)]
pub fn constant_time_token_eq(presented: &str, expected: &RedactedSecret) -> bool {
    let left = token_digest(presented);
    let right = token_digest(expected.expose());
    verify_slices_are_equal(&left, &right).is_ok()
}

/// Constant-time comparison between two [`RedactedSecret`] values.
pub fn constant_time_secrets_eq(left: &RedactedSecret, right: &RedactedSecret) -> bool {
    constant_time_token_eq(left.expose(), right)
}
