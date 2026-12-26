//! One hash function and one canonical JSON encoder for every id.

use std::io::{self, Read, Write};

use serde::Serialize;
use xqua_os::{Error, Result};

/// Domain for blob keys.
pub const DOMAIN_BLOB: &str = "xqua/blob/v1";
/// Domain for tree keys.
pub const DOMAIN_TREE: &str = "xqua/tree/v1";
/// Domain for content record keys.
pub const DOMAIN_RECORD: &str = "xqua/record/v1";
/// Domain for a record pack's header frame hash.
pub const DOMAIN_PACK_HEADER: &str = "xqua/pack-header/v1";
/// Domain for evidence ids.
pub const DOMAIN_EVIDENCE: &str = "xqua/evidence/v1";
/// Domain for argv digests.
pub const DOMAIN_ARGV: &str = "xqua/argv/v1";
/// Domain for gate digests. A new, dropped, or reordered field needs `v2`.
pub const DOMAIN_GATE: &str = "xqua/gate/v1";
/// Domain for path digests.
pub const DOMAIN_PATH: &str = "xqua/path/v1";
/// Domain for repository ids.
pub const DOMAIN_REPO: &str = "xqua/repo/v1";
/// Domain for source ids.
pub const DOMAIN_SOURCE: &str = "xqua/source/v1";
/// Domain for checkout ids.
pub const DOMAIN_CHECKOUT: &str = "xqua/checkout/v1";
/// Domain for tool file hashes.
pub const DOMAIN_TOOL: &str = "xqua/tool/v1";
/// Domain for public key ids.
pub const DOMAIN_PUBKEY: &str = "xqua/pubkey/v1";
/// Domain for bridge workspace keys (`host_os`, distro, canonical source root).
pub const DOMAIN_BRIDGE_WS: &str = "xqua/bridge-ws/v1";

fn prefix(hasher: &mut blake3::Hasher, domain: &str) {
    hasher.update(domain.as_bytes());
    hasher.update(&[0u8]);
}

/// Hash framed fields under a domain:
/// `BLAKE3(domain || 0x00 || frame(f0) || frame(f1) || ...)`.
pub fn hash(domain: &str, fields: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    prefix(&mut hasher, domain);
    for field in fields {
        hasher.update(&(field.len() as u64).to_le_bytes());
        hasher.update(field);
    }
    *hasher.finalize().as_bytes()
}

/// Hash a trailing byte stream under a domain, the only unframed input.
pub fn hash_stream(domain: &str, reader: &mut dyn Read) -> io::Result<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    prefix(&mut hasher, domain);
    io::copy(reader, &mut hasher)?;
    Ok(*hasher.finalize().as_bytes())
}

/// Copy `reader` to `writer` and return the hash of the bytes written.
pub fn hash_copy(
    domain: &str,
    reader: &mut dyn Read,
    writer: &mut dyn Write,
) -> io::Result<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    prefix(&mut hasher, domain);
    let mut buffer = vec![0u8; 128 * 1024];
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => return Ok(*hasher.finalize().as_bytes()),
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        writer.write_all(&buffer[..read])?;
        hasher.update(&buffer[..read]);
    }
}

/// Hash an in-memory byte stream under a domain.
pub fn hash_bytes(domain: &str, bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    prefix(&mut hasher, domain);
    hasher.update(bytes);
    *hasher.finalize().as_bytes()
}

/// Lowercase hex of all 32 bytes.
pub fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Lowercase hex of the first `n` bytes of a hash.
pub fn hex_trunc(hash: &[u8; 32], n: usize) -> String {
    hex_encode(&hash[..n])
}

/// Decode a 64-character hex string into 32 bytes.
pub fn hex_decode_32(text: &str) -> Result<[u8; 32]> {
    if !is_hex64(text) {
        return Err(Error::usage(
            "hash.hex",
            "expected 64 lowercase hex characters",
        ));
    }
    let mut out = [0u8; 32];
    let (chunks, _) = text.as_bytes().as_chunks::<2>();
    for (i, &[hi, lo]) in chunks.iter().enumerate() {
        out[i] = (nibble(hi) << 4) | nibble(lo);
    }
    Ok(out)
}

fn nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => 0,
    }
}

/// True for exactly 64 lowercase hex characters.
pub fn is_hex64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// True for exactly 32 lowercase hex characters.
pub fn is_hex32(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// True for exactly 16 lowercase hex characters.
pub fn is_hex16(text: &str) -> bool {
    text.len() == 16 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Canonical JSON: UTF-8, sorted keys, no insignificant whitespace, no floats.
pub fn canonical_json<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let value = serde_json::to_value(value)
        .map_err(|e| Error::operational("json.encode", e.to_string()))?;
    reject_floats(&value)?;
    serde_json::to_vec(&value).map_err(|e| Error::operational("json.encode", e.to_string()))
}

fn reject_floats(value: &serde_json::Value) -> Result<()> {
    match value {
        serde_json::Value::Number(number) if number.is_f64() => Err(Error::invariant(
            "json.float",
            "canonical JSON forbids floating point numbers",
        )),
        serde_json::Value::Array(items) => {
            for item in items {
                reject_floats(item)?;
            }
            Ok(())
        }
        serde_json::Value::Object(map) => {
            for item in map.values() {
                reject_floats(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// A blob key for raw bytes.
pub fn blob_key(bytes: &[u8]) -> String {
    hex_encode(&hash_bytes(DOMAIN_BLOB, bytes))
}

/// A tree key for a canonical manifest.
pub fn tree_key(manifest: &[u8]) -> String {
    hex_encode(&hash_bytes(DOMAIN_TREE, manifest))
}

/// A content record key for a payload.
pub fn record_key(payload: &[u8]) -> String {
    hex_encode(&hash_bytes(DOMAIN_RECORD, payload))
}

/// An evidence id for a canonical body.
pub fn evidence_id(body: &[u8]) -> String {
    hex_encode(&hash_bytes(DOMAIN_EVIDENCE, body))
}

/// An argv digest.
pub fn argv_digest(args: &[String]) -> String {
    let fields: Vec<&[u8]> = args.iter().map(|a| a.as_bytes()).collect();
    hex_encode(&hash(DOMAIN_ARGV, &fields))
}

/// The digest of a gate's settings, over their fields in the documented order.
pub fn gate_digest(fields: &[&str]) -> String {
    let fields: Vec<&[u8]> = fields.iter().map(|field| field.as_bytes()).collect();
    hex_encode(&hash(DOMAIN_GATE, &fields))
}

/// A PATH value digest.
pub fn path_digest(path: &str) -> String {
    hex_encode(&hash(DOMAIN_PATH, &[path.as_bytes()]))
}

/// A repository id (128-bit, 32 hex).
pub fn repo_id(kind: &str, value: &str) -> String {
    hex_trunc(&hash(DOMAIN_REPO, &[kind.as_bytes(), value.as_bytes()]), 16)
}

/// A source id (64-bit, 16 hex).
pub fn source_id(repo: &str, source: &str) -> String {
    hex_trunc(
        &hash(DOMAIN_SOURCE, &[repo.as_bytes(), source.as_bytes()]),
        8,
    )
}

/// A checkout id (128-bit, 32 hex).
pub fn checkout_id(repo: &str, canonical_path: &str) -> String {
    hex_trunc(
        &hash(
            DOMAIN_CHECKOUT,
            &[repo.as_bytes(), canonical_path.as_bytes()],
        ),
        16,
    )
}

/// A public key id (64-bit, 16 hex) derived from a 32-byte public key.
pub fn pubkey_id(pubkey: &[u8; 32]) -> String {
    hex_trunc(&hash(DOMAIN_PUBKEY, &[pubkey.as_slice()]), 8)
}
