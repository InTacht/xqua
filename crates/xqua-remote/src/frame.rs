//! Wire frames and integrity verification for action records and shared unit envelopes.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use xqua_cas::{
    canonical_json,
    hash::{DOMAIN_RECORD, hash_bytes, hex_decode_32, hex_encode, is_hex64},
};
use xqua_os::{Error, Result};

use crate::SharedKind;

/// Domain tag for canonical shared unit envelope digests.
pub const DOMAIN_SHARED_ENVELOPE: &str = "xqua/shared-envelope/v1";

/// 4-byte magic prefix for self-verifying record frames on `file://` and `s3://`.
pub const RECORD_FRAME_MAGIC: &[u8; 4] = b"XQR1";

/// Fixed 72-byte header size for `XQR1` record frames.
pub const RECORD_FRAME_HEADER_LEN: usize = 72;

/// Maximum serialized `ResultRecord` payload size (1 MiB).
pub const MAX_RECORD_BYTES: usize = 1_048_576;

/// Maximum serialized `SharedUnitEnvelope` payload size (256 KiB).
pub const MAX_SHARED_ENVELOPE_BYTES: usize = 262_144;

/// Maximum tree manifest payload size (16 MiB).
pub const MAX_TREE_BYTES: usize = 16_777_216;

/// Maximum number of object references in a single `find_missing` request.
pub const MAX_BATCH_KEYS: usize = 256;

/// Maximum number of candidate shared units returned per `(kind, pre)`.
pub const MAX_SHARED_CANDIDATES: usize = 16;

/// Default maximum blob size (256 MiB).
pub const DEFAULT_MAX_BLOB_BYTES: u64 = 268_435_456;

/// Unhashed body fields of [`SharedUnitEnvelope`] used to compute `digest`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedUnitEnvelopeBody {
    pub v: u32,
    pub kind: SharedKind,
    pub pre: String,
    pub key: String,
    pub entry: serde_json::Value,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub out_dir_tree: String,
    pub blobs: Vec<String>,
}

/// Self-verifying shared build unit envelope exchanged over remote CAS transports.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedUnitEnvelope {
    pub v: u32,
    pub kind: SharedKind,
    pub pre: String,
    pub key: String,
    pub entry: serde_json::Value,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub out_dir_tree: String,
    pub blobs: Vec<String>,
    pub digest: String,
}

/// Validate a non-zero 64-lowercase-hex action key and decode it to 32 bytes.
pub fn validate_record_key(key: &str) -> Result<[u8; 32]> {
    let bytes = hex_decode_32(key)
        .map_err(|_| Error::invariant("remote.corrupt", "record key must be 64 lowercase hex"))?;
    if bytes == [0u8; 32] {
        return Err(Error::invariant(
            "remote.corrupt",
            "all-zero record key is forbidden",
        ));
    }
    Ok(bytes)
}

/// Validate an action record JSON payload against its expected key and optional digest.
///
/// Returns the `BLAKE3(DOMAIN_RECORD, payload)` digest bytes.
pub fn validate_record_payload(
    key: &str,
    payload: &[u8],
    expected_digest_hex: Option<&str>,
) -> Result<[u8; 32]> {
    let _ = validate_record_key(key)?;
    if payload.len() > MAX_RECORD_BYTES {
        return Err(Error::operational(
            "remote.body_too_large",
            format!("record payload exceeds {MAX_RECORD_BYTES} bytes"),
        ));
    }
    let digest = hash_bytes(DOMAIN_RECORD, payload);
    if let Some(expected_hex) = expected_digest_hex {
        if !is_hex64(expected_hex) {
            return Err(Error::invariant(
                "remote.corrupt",
                "record digest header must be 64 lowercase hex",
            ));
        }
        if hex_encode(&digest) != expected_hex {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                "record payload digest mismatch",
            ));
        }
    }
    let value: serde_json::Value = serde_json::from_slice(payload).map_err(|e| {
        Error::invariant("remote.corrupt", format!("record payload is not JSON: {e}"))
    })?;
    if value.get("key").and_then(|v| v.as_str()) != Some(key) {
        return Err(Error::invariant(
            "remote.corrupt",
            "record JSON key does not match requested key",
        ));
    }
    Ok(digest)
}

/// Encode a canonical JSON action record into a 72-byte-header `XQR1` frame.
pub fn encode_record_frame(key: &str, payload: &[u8]) -> Result<Vec<u8>> {
    let key_bytes = validate_record_key(key)?;
    let digest = validate_record_payload(key, payload, None)?;
    let len = u32::try_from(payload.len()).map_err(|_| {
        Error::operational("remote.body_too_large", "record payload exceeds u32 length")
    })?;
    let mut frame = Vec::with_capacity(RECORD_FRAME_HEADER_LEN + payload.len());
    frame.extend_from_slice(RECORD_FRAME_MAGIC);
    frame.extend_from_slice(&key_bytes);
    frame.extend_from_slice(&digest);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Decode and cryptographically verify an `XQR1` record frame against `key`.
pub fn decode_record_frame(key: &str, frame: &[u8]) -> Result<Vec<u8>> {
    let expected_key = validate_record_key(key)?;
    if frame.len() < RECORD_FRAME_HEADER_LEN {
        return Err(Error::invariant(
            "remote.corrupt",
            "XQR1 frame shorter than 72-byte header",
        ));
    }
    if &frame[0..4] != RECORD_FRAME_MAGIC {
        return Err(Error::invariant("remote.corrupt", "invalid XQR1 magic"));
    }
    if frame[4..36] != expected_key {
        return Err(Error::invariant(
            "remote.corrupt",
            "XQR1 frame key does not match requested key",
        ));
    }
    let len = u32::from_be_bytes([frame[68], frame[69], frame[70], frame[71]]) as usize;
    if len > MAX_RECORD_BYTES {
        return Err(Error::invariant(
            "remote.corrupt",
            "XQR1 frame payload exceeds maximum record size",
        ));
    }
    if frame.len() != RECORD_FRAME_HEADER_LEN + len {
        return Err(Error::invariant(
            "remote.corrupt",
            "XQR1 frame length mismatch",
        ));
    }
    let payload = &frame[RECORD_FRAME_HEADER_LEN..];
    let stored_digest = &frame[36..68];
    let actual_digest = hash_bytes(DOMAIN_RECORD, payload);
    if actual_digest != stored_digest {
        return Err(Error::invariant(
            "remote.hash_mismatch",
            "XQR1 payload BLAKE3 digest mismatch",
        ));
    }
    let _ = validate_record_payload(key, payload, None)?;
    Ok(payload.to_vec())
}

/// Build and sign (integrity-digest) a canonical [`SharedUnitEnvelope`].
pub fn build_shared_envelope(
    kind: SharedKind,
    pre: String,
    key: String,
    entry: serde_json::Value,
    out_dir_tree: String,
    mut blobs: Vec<String>,
) -> Result<SharedUnitEnvelope> {
    blobs.sort();
    blobs.dedup();
    let body = SharedUnitEnvelopeBody {
        v: 1,
        kind,
        pre,
        key,
        entry,
        out_dir_tree,
        blobs,
    };
    validate_shared_body(&body)?;
    let canonical = canonical_json(&body)?;
    let digest = hex_encode(&hash_bytes(DOMAIN_SHARED_ENVELOPE, &canonical));
    Ok(SharedUnitEnvelope {
        v: body.v,
        kind: body.kind,
        pre: body.pre,
        key: body.key,
        entry: body.entry,
        out_dir_tree: body.out_dir_tree,
        blobs: body.blobs,
        digest,
    })
}

/// Verify schema, key consistency, sorted unique `blobs`, `entry -> blobs` cross-check,
/// and `DOMAIN_SHARED_ENVELOPE` canonical JSON digest.
pub fn verify_shared_envelope(
    env: &SharedUnitEnvelope,
    expected_kind: SharedKind,
    expected_pre: &str,
    expected_key: &str,
) -> Result<()> {
    if env.kind != expected_kind || env.pre != expected_pre || env.key != expected_key {
        return Err(Error::invariant(
            "remote.corrupt",
            "shared envelope kind/pre/key does not match target",
        ));
    }
    if !is_hex64(&env.digest) {
        return Err(Error::invariant(
            "remote.corrupt",
            "shared envelope digest must be 64 lowercase hex",
        ));
    }
    let body = SharedUnitEnvelopeBody {
        v: env.v,
        kind: env.kind,
        pre: env.pre.clone(),
        key: env.key.clone(),
        entry: env.entry.clone(),
        out_dir_tree: env.out_dir_tree.clone(),
        blobs: env.blobs.clone(),
    };
    validate_shared_body(&body)?;
    let canonical = canonical_json(&body)?;
    let expected_digest = hex_encode(&hash_bytes(DOMAIN_SHARED_ENVELOPE, &canonical));
    if env.digest != expected_digest {
        return Err(Error::invariant(
            "remote.hash_mismatch",
            "shared envelope digest mismatch",
        ));
    }
    Ok(())
}

fn validate_shared_body(body: &SharedUnitEnvelopeBody) -> Result<()> {
    if body.v != 1 {
        return Err(Error::invariant(
            "remote.corrupt",
            format!("unsupported shared envelope version: {}", body.v),
        ));
    }
    if !is_hex64(&body.pre) || !is_hex64(&body.key) {
        return Err(Error::invariant(
            "remote.corrupt",
            "shared envelope pre and key must be 64 lowercase hex",
        ));
    }
    match body.kind {
        SharedKind::Compile => {
            if !body.out_dir_tree.is_empty() {
                return Err(Error::invariant(
                    "remote.corrupt",
                    "compile shared envelope must have empty out_dir_tree",
                ));
            }
        }
        SharedKind::Run => {
            if !body.out_dir_tree.is_empty() && !is_hex64(&body.out_dir_tree) {
                return Err(Error::invariant(
                    "remote.corrupt",
                    "run shared envelope out_dir_tree must be 64 lowercase hex",
                ));
            }
        }
    }
    for (idx, blob) in body.blobs.iter().enumerate() {
        if !is_hex64(blob) {
            return Err(Error::invariant(
                "remote.corrupt",
                "shared envelope blob key must be 64 lowercase hex",
            ));
        }
        if idx > 0 && body.blobs[idx - 1] >= *blob {
            return Err(Error::invariant(
                "remote.corrupt",
                "shared envelope blobs must be strictly sorted and unique",
            ));
        }
    }
    let blob_set: BTreeSet<&str> = body.blobs.iter().map(String::as_str).collect();
    validate_entry_cross_check(body, &blob_set)?;
    Ok(())
}

fn validate_entry_cross_check(
    body: &SharedUnitEnvelopeBody,
    blob_set: &BTreeSet<&str>,
) -> Result<()> {
    let Some(obj) = body.entry.as_object() else {
        return Err(Error::invariant(
            "remote.corrupt",
            "shared envelope entry must be a JSON object",
        ));
    };
    match body.kind {
        SharedKind::Compile => {
            if let Some(pre) = obj.get("pre").and_then(|v| v.as_str())
                && pre != body.pre
            {
                return Err(Error::invariant(
                    "remote.corrupt",
                    "compile entry pre disagrees with envelope pre",
                ));
            }
            if let Some(key) = obj.get("key").and_then(|v| v.as_str())
                && key != body.key
            {
                return Err(Error::invariant(
                    "remote.corrupt",
                    "compile entry key disagrees with envelope key",
                ));
            }
            if let Some(outputs) = obj.get("outputs").and_then(|v| v.as_object()) {
                for (name, file_ref) in outputs {
                    check_file_ref_blob(file_ref, blob_set, name)?;
                }
            }
            if let Some(diag) = obj.get("diagnostics") {
                check_file_ref_blob(diag, blob_set, "diagnostics")?;
            }
        }
        SharedKind::Run => {
            if let Some(bs_pre) = obj.get("bs_pre").and_then(|v| v.as_str())
                && bs_pre != body.pre
            {
                return Err(Error::invariant(
                    "remote.corrupt",
                    "run entry bs_pre disagrees with envelope pre",
                ));
            }
            if let Some(key) = obj.get("key").and_then(|v| v.as_str())
                && key != body.key
            {
                return Err(Error::invariant(
                    "remote.corrupt",
                    "run entry key disagrees with envelope key",
                ));
            }
            if let Some(directives) = obj.get("directives") {
                check_file_ref_blob(directives, blob_set, "directives")?;
            }
        }
    }
    Ok(())
}

fn check_file_ref_blob(
    file_ref: &serde_json::Value,
    blob_set: &BTreeSet<&str>,
    field: &str,
) -> Result<()> {
    let Some(blob) = file_ref.get("blob").and_then(|v| v.as_str()) else {
        return Err(Error::invariant(
            "remote.corrupt",
            format!("shared entry {field} missing blob hash"),
        ));
    };
    if !is_hex64(blob) || !blob_set.contains(blob) {
        return Err(Error::invariant(
            "remote.corrupt",
            format!("shared entry {field} blob {blob} is absent from envelope blobs"),
        ));
    }
    Ok(())
}
