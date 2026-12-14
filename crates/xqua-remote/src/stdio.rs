//! Framing server (`xqua server --stdio`) over `ObjectStore` and `StorageIndex`.

use std::{
    io::{self, BufRead, Read, Write},
    path::Path,
};

use serde::{Deserialize, Serialize};
use serde_json::json;
use xqua_cas::{
    BlobKey, TreeHash, canonical_json,
    hash::{DOMAIN_BLOB, DOMAIN_RECORD, DOMAIN_TREE, hash_bytes, hex_encode, is_hex64},
    validate_tree_manifest,
};
use xqua_os::{Error, Result};

use crate::{
    ObjectKind, ObjectRef, SharedKind,
    frame::{
        MAX_BATCH_KEYS, MAX_RECORD_BYTES, MAX_SHARED_ENVELOPE_BYTES, MAX_TREE_BYTES,
        SharedUnitEnvelope, validate_record_payload, verify_shared_envelope,
    },
    store::{IndexedObject, ObjectStore, StorageIndex, find_missing_in_store},
};

/// Maximum line length for `--stdio` JSON request/response headers (64 KiB).
pub const MAX_STDIO_HEADER_BYTES: usize = 65_536;

#[derive(Deserialize)]
struct StdioRequest {
    v: u32,
    id: u64,
    op: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    pre: Option<String>,
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    payload_len: Option<u64>,
    #[serde(default)]
    objects: Option<Vec<ObjectRef>>,
}

#[derive(Serialize)]
struct StdioErrorReply<'a> {
    v: u32,
    id: Option<u64>,
    ok: bool,
    code: &'a str,
    message: &'a str,
}

/// Serve `--stdio` protocol frames over `reader` and `writer` until clean EOF or fatal framing error.
pub fn serve_stdio<R: BufRead, W: Write>(
    data_dir: &Path,
    read_only: bool,
    max_bytes: u64,
    max_blob_bytes: u64,
    mut reader: R,
    mut writer: W,
) -> Result<()> {
    if max_bytes < 1_024 {
        return Err(Error::usage(
            "server.bad_max_bytes",
            "max_bytes must be at least 1024",
        ));
    }
    let store = ObjectStore::new(data_dir.to_path_buf());
    let index = StorageIndex::scan_store(&store)?;

    loop {
        let line = match read_line_capped(&mut reader, MAX_STDIO_HEADER_BYTES) {
            Ok(Some(line)) => line,
            Ok(None) => {
                writer
                    .flush()
                    .map_err(|e| Error::from_io("remote.transport", e))?;
                return Ok(());
            }
            Err(err) => {
                let _ = write_err_line(&mut writer, None, &err.code, &err.message);
                return Err(err);
            }
        };

        let req: StdioRequest = match serde_json::from_str(&line) {
            Ok(req) => req,
            Err(e) => {
                let id = extract_id_hint(&line);
                let msg = format!("malformed stdio JSON header: {e}");
                let _ = write_err_line(&mut writer, id, "remote.protocol", &msg);
                return Err(Error::operational("remote.protocol", msg));
            }
        };

        if req.v != 1 {
            let msg = format!("unsupported stdio protocol version: {}", req.v);
            let _ = write_err_line(&mut writer, Some(req.id), "remote.protocol", &msg);
            return Err(Error::operational("remote.protocol", msg));
        }

        match req.op.as_str() {
            "hello" | "health" => {
                let resp = json!({
                    "v": 1,
                    "id": req.id,
                    "ok": true,
                    "protocol": "xqua-remote-v1",
                    "server_version": env!("CARGO_PKG_VERSION"),
                    "capabilities": ["cas-v1", "shared-v1"],
                    "writable": !read_only,
                });
                write_json_line(&mut writer, &resp)?;
            }
            "find_missing" => {
                let objects = req.objects.unwrap_or_default();
                if objects.len() > MAX_BATCH_KEYS {
                    write_err_line(
                        &mut writer,
                        Some(req.id),
                        "remote.protocol",
                        "find_missing exceeds 256 objects",
                    )?;
                    continue;
                }
                match find_missing_in_store(&store, &objects) {
                    Ok(missing) => {
                        let resp = json!({
                            "v": 1,
                            "id": req.id,
                            "ok": true,
                            "missing": missing,
                        });
                        write_json_line(&mut writer, &resp)?;
                    }
                    Err(err) => {
                        write_err_line(&mut writer, Some(req.id), &err.code, &err.message)?;
                    }
                }
            }
            "get" => {
                let Some(kind) = req.kind.as_deref().and_then(parse_object_kind) else {
                    write_err_line(
                        &mut writer,
                        Some(req.id),
                        "remote.protocol",
                        "invalid or missing object kind",
                    )?;
                    continue;
                };
                let Some(key) = req.key.as_deref() else {
                    write_err_line(
                        &mut writer,
                        Some(req.id),
                        "remote.protocol",
                        "missing object key",
                    )?;
                    continue;
                };
                match handle_get(&store, &index, kind, key, max_blob_bytes) {
                    Ok(Some((digest, bytes))) => {
                        let hdr = json!({
                            "v": 1,
                            "id": req.id,
                            "ok": true,
                            "found": true,
                            "digest": digest,
                            "payload_len": bytes.len(),
                        });
                        write_json_line(&mut writer, &hdr)?;
                        writer
                            .write_all(&bytes)
                            .map_err(|e| Error::from_io("remote.transport", e))?;
                        writer
                            .flush()
                            .map_err(|e| Error::from_io("remote.transport", e))?;
                    }
                    Ok(None) => {
                        let resp = json!({
                            "v": 1,
                            "id": req.id,
                            "ok": true,
                            "found": false,
                        });
                        write_json_line(&mut writer, &resp)?;
                    }
                    Err(err) => {
                        write_err_line(&mut writer, Some(req.id), &err.code, &err.message)?;
                    }
                }
            }
            "put" => {
                let payload_len = req.payload_len.unwrap_or(0);
                let kind_opt = req.kind.as_deref().and_then(parse_object_kind);
                let cap = match kind_opt {
                    Some(ObjectKind::Blob) => max_blob_bytes,
                    Some(ObjectKind::Tree) => MAX_TREE_BYTES as u64,
                    Some(ObjectKind::Record) => MAX_RECORD_BYTES as u64,
                    None => max_blob_bytes,
                };
                if payload_len > cap {
                    let msg = format!("payload_len {payload_len} exceeds cap {cap}");
                    let _ =
                        write_err_line(&mut writer, Some(req.id), "remote.body_too_large", &msg);
                    return Err(Error::operational("remote.body_too_large", msg));
                }

                // Drain or buffer exact payload_len BEFORE emitting any recoverable error.
                let outcome = if read_only {
                    drain_exact(&mut reader, payload_len)?;
                    Err(Error::operational(
                        "remote.read_only",
                        "server is running in read-only mode",
                    ))
                } else if payload_len > max_bytes {
                    drain_exact(&mut reader, payload_len)?;
                    Err(Error::operational(
                        "remote.quota_exceeded",
                        "object exceeds server max_bytes limit",
                    ))
                } else {
                    let payload = read_exact_vec(&mut reader, payload_len)?;
                    handle_put(
                        &store,
                        &index,
                        max_bytes,
                        kind_opt,
                        req.key.as_deref(),
                        req.digest.as_deref(),
                        &payload,
                    )
                };

                match outcome {
                    Ok(created) => {
                        let resp = json!({
                            "v": 1,
                            "id": req.id,
                            "ok": true,
                            "created": created,
                        });
                        write_json_line(&mut writer, &resp)?;
                    }
                    Err(err) => {
                        write_err_line(&mut writer, Some(req.id), &err.code, &err.message)?;
                    }
                }
            }
            "list_shared" => {
                let Some(kind) = req.kind.as_deref().and_then(parse_shared_kind) else {
                    write_err_line(
                        &mut writer,
                        Some(req.id),
                        "remote.protocol",
                        "invalid shared kind",
                    )?;
                    continue;
                };
                let pre = req.pre.as_deref().unwrap_or("");
                match store.list_shared(kind, pre) {
                    Ok(keys) => {
                        let resp = json!({
                            "v": 1,
                            "id": req.id,
                            "ok": true,
                            "keys": keys,
                        });
                        write_json_line(&mut writer, &resp)?;
                    }
                    Err(err) => {
                        write_err_line(&mut writer, Some(req.id), &err.code, &err.message)?;
                    }
                }
            }
            "get_shared" => {
                let Some(kind) = req.kind.as_deref().and_then(parse_shared_kind) else {
                    write_err_line(
                        &mut writer,
                        Some(req.id),
                        "remote.protocol",
                        "invalid shared kind",
                    )?;
                    continue;
                };
                let pre = req.pre.as_deref().unwrap_or("");
                let key = req.key.as_deref().unwrap_or("");
                if !is_hex64(pre) || !is_hex64(key) {
                    write_err_line(
                        &mut writer,
                        Some(req.id),
                        "remote.corrupt",
                        "shared pre and key must be 64 lowercase hex",
                    )?;
                    continue;
                }
                let idx_obj = IndexedObject::shared(kind, pre, key);
                let _pin = index.pin_read(idx_obj);
                match store.get_shared(kind, pre, key) {
                    Ok(Some(env)) => {
                        let payload = canonical_json(&env)?;
                        let hdr = json!({
                            "v": 1,
                            "id": req.id,
                            "ok": true,
                            "found": true,
                            "payload_len": payload.len(),
                        });
                        write_json_line(&mut writer, &hdr)?;
                        writer
                            .write_all(&payload)
                            .map_err(|e| Error::from_io("remote.transport", e))?;
                        writer
                            .flush()
                            .map_err(|e| Error::from_io("remote.transport", e))?;
                    }
                    Ok(None) => {
                        let resp = json!({
                            "v": 1,
                            "id": req.id,
                            "ok": true,
                            "found": false,
                        });
                        write_json_line(&mut writer, &resp)?;
                    }
                    Err(err) => {
                        write_err_line(&mut writer, Some(req.id), &err.code, &err.message)?;
                    }
                }
            }
            "put_shared" => {
                let payload_len = req.payload_len.unwrap_or(0);
                if payload_len > MAX_SHARED_ENVELOPE_BYTES as u64 {
                    let msg = "shared envelope exceeds 256 KiB cap";
                    let _ = write_err_line(&mut writer, Some(req.id), "remote.body_too_large", msg);
                    return Err(Error::operational("remote.body_too_large", msg));
                }

                let outcome = if read_only {
                    drain_exact(&mut reader, payload_len)?;
                    Err(Error::operational(
                        "remote.read_only",
                        "server is running in read-only mode",
                    ))
                } else if payload_len > max_bytes {
                    drain_exact(&mut reader, payload_len)?;
                    Err(Error::operational(
                        "remote.quota_exceeded",
                        "shared envelope exceeds server max_bytes limit",
                    ))
                } else {
                    let payload = read_exact_vec(&mut reader, payload_len)?;
                    handle_put_shared(
                        &store,
                        &index,
                        max_bytes,
                        req.kind.as_deref().and_then(parse_shared_kind),
                        req.pre.as_deref(),
                        req.key.as_deref(),
                        &payload,
                    )
                };

                match outcome {
                    Ok(()) => {
                        let resp = json!({
                            "v": 1,
                            "id": req.id,
                            "ok": true,
                        });
                        write_json_line(&mut writer, &resp)?;
                    }
                    Err(err) => {
                        write_err_line(&mut writer, Some(req.id), &err.code, &err.message)?;
                    }
                }
            }
            other => {
                if req.payload_len.unwrap_or(0) > 0 {
                    let msg = format!("unknown stdio op with payload: {other}");
                    let _ = write_err_line(&mut writer, Some(req.id), "remote.protocol", &msg);
                    return Err(Error::operational("remote.protocol", msg));
                }
                write_err_line(
                    &mut writer,
                    Some(req.id),
                    "remote.protocol",
                    &format!("unknown stdio op: {other}"),
                )?;
            }
        }
    }
}

fn handle_get(
    store: &ObjectStore,
    index: &std::sync::Arc<StorageIndex>,
    kind: ObjectKind,
    key: &str,
    max_blob_bytes: u64,
) -> Result<Option<(String, Vec<u8>)>> {
    if !is_hex64(key) {
        return Err(Error::invariant(
            "remote.corrupt",
            "object key must be 64 lowercase hex",
        ));
    }
    let idx_obj = IndexedObject::cas(kind, key);
    let _pin = index.pin_read(idx_obj);
    match kind {
        ObjectKind::Blob => {
            let key = BlobKey::parse(key)?;
            let Some(bytes) = store.get_blob(&key)? else {
                return Ok(None);
            };
            if bytes.len() as u64 > max_blob_bytes {
                return Err(Error::operational(
                    "remote.body_too_large",
                    "blob exceeds max_blob_bytes",
                ));
            }
            Ok(Some((key.as_str().to_string(), bytes)))
        }
        ObjectKind::Tree => {
            let key = TreeHash::parse(key)?;
            let Some(bytes) = store.get_tree(&key)? else {
                return Ok(None);
            };
            Ok(Some((key.as_str().to_string(), bytes)))
        }
        ObjectKind::Record => {
            let Some(payload) = store.get_record(key)? else {
                return Ok(None);
            };
            let digest = hex_encode(&hash_bytes(DOMAIN_RECORD, &payload));
            Ok(Some((digest, payload)))
        }
    }
}

fn handle_put(
    store: &ObjectStore,
    index: &StorageIndex,
    max_bytes: u64,
    kind: Option<ObjectKind>,
    key: Option<&str>,
    digest: Option<&str>,
    payload: &[u8],
) -> Result<bool> {
    let kind = kind.ok_or_else(|| Error::operational("remote.protocol", "invalid object kind"))?;
    let key = key.ok_or_else(|| Error::operational("remote.protocol", "missing object key"))?;
    let outcome = match kind {
        ObjectKind::Blob => {
            let key = BlobKey::parse(key)
                .map_err(|_| Error::invariant("remote.corrupt", "bad blob key"))?;
            if let Some(d) = digest
                && d != key.as_str()
            {
                return Err(Error::invariant(
                    "remote.hash_mismatch",
                    "stdio put blob digest differs from key",
                ));
            }
            let actual = hex_encode(&hash_bytes(DOMAIN_BLOB, payload));
            if actual != key.as_str() {
                return Err(Error::invariant(
                    "remote.hash_mismatch",
                    "blob BLAKE3 digest mismatch",
                ));
            }
            store.put_blob(&key, payload)?
        }
        ObjectKind::Tree => {
            let key = TreeHash::parse(key)
                .map_err(|_| Error::invariant("remote.corrupt", "bad tree key"))?;
            if let Some(d) = digest
                && d != key.as_str()
            {
                return Err(Error::invariant(
                    "remote.hash_mismatch",
                    "stdio put tree digest differs from key",
                ));
            }
            let actual = hex_encode(&hash_bytes(DOMAIN_TREE, payload));
            if actual != key.as_str() {
                return Err(Error::invariant(
                    "remote.hash_mismatch",
                    "tree BLAKE3 digest mismatch",
                ));
            }
            validate_tree_manifest(payload)
                .map_err(|e| Error::invariant("remote.corrupt", e.message))?;
            store.put_tree(&key, payload)?
        }
        ObjectKind::Record => {
            let _ = validate_record_payload(key, payload, digest)?;
            store.put_record(key, payload)?
        }
    };
    index.record_put(IndexedObject::cas(kind, key), outcome.bytes, None, &[]);
    let _ = index.maybe_evict(store, max_bytes);
    Ok(outcome.created)
}

fn handle_put_shared(
    store: &ObjectStore,
    index: &StorageIndex,
    max_bytes: u64,
    kind: Option<SharedKind>,
    pre: Option<&str>,
    key: Option<&str>,
    payload: &[u8],
) -> Result<()> {
    let kind = kind.ok_or_else(|| Error::operational("remote.protocol", "invalid shared kind"))?;
    let pre = pre.ok_or_else(|| Error::operational("remote.protocol", "missing shared pre"))?;
    let key = key.ok_or_else(|| Error::operational("remote.protocol", "missing shared key"))?;
    let env: SharedUnitEnvelope = serde_json::from_slice(payload).map_err(|e| {
        Error::invariant(
            "remote.corrupt",
            format!("invalid shared envelope JSON: {e}"),
        )
    })?;
    verify_shared_envelope(&env, kind, pre, key)?;
    let outcome = store.put_shared(&env)?;
    index.record_put(
        IndexedObject::shared(kind, pre, key),
        outcome.bytes,
        Some((kind, pre)),
        &outcome.pruned_shared,
    );
    let _ = index.maybe_evict(store, max_bytes);
    Ok(())
}

pub(crate) fn read_line_capped<R: BufRead>(reader: &mut R, cap: usize) -> Result<Option<String>> {
    let mut raw = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .map_err(|e| Error::from_io("remote.protocol", e))?;
        if available.is_empty() {
            if raw.is_empty() {
                return Ok(None);
            }
            return Err(Error::operational(
                "remote.protocol",
                "unexpected EOF in stdio header line",
            ));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if raw.len() + pos + 1 > cap {
                return Err(Error::operational(
                    "remote.protocol",
                    "stdio header line exceeds 64 KiB cap",
                ));
            }
            raw.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            if raw.ends_with(b"\r") {
                raw.pop();
            }
            let text = String::from_utf8(raw).map_err(|_| {
                Error::operational("remote.protocol", "stdio header is not valid UTF-8")
            })?;
            return Ok(Some(text));
        }
        if raw.len() + available.len() > cap {
            return Err(Error::operational(
                "remote.protocol",
                "stdio header line exceeds 64 KiB cap",
            ));
        }
        let len = available.len();
        raw.extend_from_slice(available);
        reader.consume(len);
    }
}

pub(crate) fn read_exact_vec<R: Read>(reader: &mut R, len: u64) -> Result<Vec<u8>> {
    let size = usize::try_from(len).map_err(|_| {
        Error::operational("remote.body_too_large", "payload length overflows usize")
    })?;
    let mut buf = vec![0u8; size];
    reader.read_exact(&mut buf).map_err(|e| {
        Error::operational(
            "remote.protocol",
            format!("premature EOF reading {len} byte stdio payload: {e}"),
        )
    })?;
    Ok(buf)
}

fn drain_exact<R: Read>(reader: &mut R, len: u64) -> Result<()> {
    let mut limited = reader.take(len);
    let copied = io::copy(&mut limited, &mut io::sink())
        .map_err(|e| Error::from_io("remote.protocol", e))?;
    if copied != len {
        return Err(Error::operational(
            "remote.protocol",
            "premature EOF while draining rejected stdio payload",
        ));
    }
    Ok(())
}

fn write_json_line<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<()> {
    let mut bytes = serde_json::to_vec(value)
        .map_err(|e| Error::operational("remote.protocol", e.to_string()))?;
    bytes.push(b'\n');
    writer
        .write_all(&bytes)
        .map_err(|e| Error::from_io("remote.transport", e))?;
    writer
        .flush()
        .map_err(|e| Error::from_io("remote.transport", e))?;
    Ok(())
}

fn write_err_line<W: Write>(
    writer: &mut W,
    id: Option<u64>,
    code: &str,
    message: &str,
) -> Result<()> {
    write_json_line(
        writer,
        &StdioErrorReply {
            v: 1,
            id,
            ok: false,
            code,
            message,
        },
    )
}

fn extract_id_hint(line: &str) -> Option<u64> {
    let val: serde_json::Value = serde_json::from_str(line).ok()?;
    val.get("id").and_then(|v| v.as_u64())
}

fn parse_object_kind(text: &str) -> Option<ObjectKind> {
    match text {
        "blob" => Some(ObjectKind::Blob),
        "tree" => Some(ObjectKind::Tree),
        "record" => Some(ObjectKind::Record),
        _ => None,
    }
}

fn parse_shared_kind(text: &str) -> Option<SharedKind> {
    match text {
        "compile" => Some(SharedKind::Compile),
        "run" => Some(SharedKind::Run),
        _ => None,
    }
}
