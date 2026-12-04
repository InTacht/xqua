//! Deterministic S3 object-store simulator over `xqua_rs::RpcRouter`.
//! Domain errors travel inside `RpcStatus::Ok` envelopes. Transport errors stay on `RpcError`.

use std::{
    any::Any,
    collections::{BTreeMap, BTreeSet},
    fmt,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use xqua_rs::{
    CallId, Clock, MethodId, NodeId, RpcError, RpcRouter, SimEndpoint, SimNetwork, SimPlugin, Tag,
    ToSimSocketAddrs,
};

use crate::wire::{WireError, WireReader, WireWriter};

pub const S3_RPC_TAG: Tag = 0x5851_5541_5333_0001;
pub const MAX_S3_WIRE_BODY_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_S3_WIRE_OBJECT_BYTES: usize = MAX_S3_WIRE_BODY_BYTES;

pub const METHOD_CREATE_BUCKET: MethodId = MethodId(1);
pub const METHOD_DELETE_BUCKET: MethodId = MethodId(2);
pub const METHOD_PUT_OBJECT: MethodId = MethodId(3);
pub const METHOD_GET_OBJECT: MethodId = MethodId(4);
pub const METHOD_HEAD_OBJECT: MethodId = MethodId(5);
pub const METHOD_DELETE_OBJECT: MethodId = MethodId(6);
pub const METHOD_LIST_OBJECTS_V2: MethodId = MethodId(7);
pub const METHOD_CREATE_MULTIPART: MethodId = MethodId(8);
pub const METHOD_UPLOAD_PART: MethodId = MethodId(9);
pub const METHOD_COMPLETE_MULTIPART: MethodId = MethodId(10);
pub const METHOD_ABORT_MULTIPART: MethodId = MethodId(11);

const QUOTA_BUCKETS: &str = "max_buckets";
const QUOTA_OBJECTS: &str = "max_objects_per_bucket";
const QUOTA_BYTES: &str = "max_total_bytes";
const QUOTA_UPLOADS: &str = "max_active_uploads";
const QUOTA_PARTS: &str = "max_parts_per_upload";

const CAP_BUCKET: usize = 256;
const CAP_KEY: usize = 2_048;
const CAP_ETAG: usize = 128;
const CAP_UPLOAD: usize = 64;
const CAP_TOKEN: usize = 4_096;
const CAP_CTYPE: usize = 256;
const CAP_META_N: usize = 64;
const CAP_META_KEY: usize = 256;
const CAP_META_VAL: usize = 2_048;
const CAP_PARTS: usize = 10_000;
const MAX_PART_NUMBER: u32 = 10_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum S3Error {
    InvalidBucketName(String),
    InvalidKey(String),
    BucketAlreadyExists(String),
    NoSuchBucket(String),
    BucketNotEmpty(String),
    NoSuchKey {
        bucket: String,
        key: String,
    },
    PreconditionFailed {
        bucket: String,
        key: String,
    },
    InvalidRange {
        len: u64,
        start: u64,
        end_inclusive: Option<u64>,
    },
    NoSuchUpload {
        upload_id: String,
    },
    InvalidPartNumber(u32),
    InvalidPart {
        upload_id: String,
        part_number: u32,
    },
    InvalidToken,
    EntityTooLarge {
        limit_bytes: usize,
        actual_bytes: usize,
    },
    QuotaExceeded(&'static str),
    Wire(WireError),
    TimedOut {
        call_id: CallId,
    },
    Cancelled {
        call_id: CallId,
    },
    Transport(String),
}

impl fmt::Display for S3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBucketName(name) => write!(f, "invalid bucket name {name}"),
            Self::InvalidKey(key) => write!(f, "invalid key {key}"),
            Self::BucketAlreadyExists(name) => write!(f, "bucket already exists {name}"),
            Self::NoSuchBucket(name) => write!(f, "no such bucket {name}"),
            Self::BucketNotEmpty(name) => write!(f, "bucket not empty {name}"),
            Self::NoSuchKey { bucket, key } => write!(f, "no such key {bucket}/{key}"),
            Self::PreconditionFailed { bucket, key } => {
                write!(f, "precondition failed {bucket}/{key}")
            }
            Self::InvalidRange {
                len,
                start,
                end_inclusive,
            } => write!(
                f,
                "invalid range len={len} start={start} end={end_inclusive:?}"
            ),
            Self::NoSuchUpload { upload_id } => write!(f, "no such upload {upload_id}"),
            Self::InvalidPartNumber(n) => write!(f, "invalid part number {n}"),
            Self::InvalidPart {
                upload_id,
                part_number,
            } => write!(f, "invalid part {part_number} of {upload_id}"),
            Self::InvalidToken => write!(f, "invalid continuation token"),
            Self::EntityTooLarge {
                limit_bytes,
                actual_bytes,
            } => write!(f, "entity too large {actual_bytes} > {limit_bytes}"),
            Self::QuotaExceeded(reason) => write!(f, "quota exceeded {reason}"),
            Self::Wire(err) => write!(f, "wire {err}"),
            Self::TimedOut { call_id } => write!(f, "timed out {}", call_id.0),
            Self::Cancelled { call_id } => write!(f, "cancelled {}", call_id.0),
            Self::Transport(msg) => write!(f, "transport {msg}"),
        }
    }
}

impl std::error::Error for S3Error {}

impl From<WireError> for S3Error {
    fn from(err: WireError) -> Self {
        Self::Wire(err)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum S3StorageMode {
    DurableAcrossRestart,
    WipeOnNodeKill,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct S3Config {
    pub storage_mode: S3StorageMode,
    pub abort_inflight_multipart_on_kill: bool,
    pub max_buckets: usize,
    pub max_objects_per_bucket: usize,
    pub max_object_bytes: usize,
    pub max_total_bytes: usize,
    pub max_active_uploads: usize,
    pub max_parts_per_upload: usize,
    pub max_list_keys: u32,
    pub default_timeout_ns: Option<u64>,
}

impl Default for S3Config {
    fn default() -> Self {
        Self {
            storage_mode: S3StorageMode::DurableAcrossRestart,
            abort_inflight_multipart_on_kill: true,
            max_buckets: 64,
            max_objects_per_bucket: 16_384,
            max_object_bytes: 32 * 1024 * 1024,
            max_total_bytes: 64 * 1024 * 1024,
            max_active_uploads: 256,
            max_parts_per_upload: 1_024,
            max_list_keys: 1_000,
            default_timeout_ns: Some(5_000_000_000),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PutCondition {
    Unconditional,
    IfNoneMatchStar,
    IfMatch(String),
    IfNoneMatch(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutObjectRequest {
    pub bucket: String,
    pub key: String,
    pub body: Vec<u8>,
    pub content_type: Option<String>,
    pub metadata: BTreeMap<String, String>,
    pub condition: PutCondition,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutObjectOutput {
    pub etag: String,
    pub version_seq: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteRange {
    pub start: u64,
    pub end_inclusive: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetObjectOutput {
    pub body: Vec<u8>,
    pub content_length: u64,
    pub total_size: u64,
    pub etag: String,
    pub last_modified_ms: u64,
    pub content_type: Option<String>,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectHead {
    pub content_length: u64,
    pub etag: String,
    pub last_modified_ms: u64,
    pub content_type: Option<String>,
    pub metadata: BTreeMap<String, String>,
    pub version_seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S3ObjectSummary {
    pub key: String,
    pub size: u64,
    pub etag: String,
    pub last_modified_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListObjectsV2Request {
    pub bucket: String,
    pub prefix: Option<String>,
    pub delimiter: Option<String>,
    pub start_after: Option<String>,
    pub continuation_token: Option<String>,
    pub max_keys: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListObjectsV2Output {
    pub objects: Vec<S3ObjectSummary>,
    pub common_prefixes: Vec<String>,
    pub is_truncated: bool,
    pub next_continuation_token: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletedPart {
    pub part_number: u32,
    pub etag: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ObjectEntry {
    data: Vec<u8>,
    etag: String,
    content_type: Option<String>,
    user_metadata: BTreeMap<String, String>,
    last_modified_ms: u64,
    version_seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StagedPart {
    etag: String,
    data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MultipartUpload {
    upload_id: String,
    bucket: String,
    key: String,
    content_type: Option<String>,
    user_metadata: BTreeMap<String, String>,
    initiated_ms: u64,
    parts: BTreeMap<u32, StagedPart>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BucketState {
    created_ms: u64,
    objects: BTreeMap<String, ObjectEntry>,
    active_uploads: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct S3StoreInner {
    config: S3Config,
    buckets: BTreeMap<String, BucketState>,
    uploads: BTreeMap<String, MultipartUpload>,
    next_upload_seq: u64,
    next_version_seq: u64,
    used_bytes: usize,
}

pub struct S3ServiceState {
    inner: Mutex<S3StoreInner>,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for S3ServiceState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = self.inner.lock().expect("s3 store");
        f.debug_struct("S3ServiceState")
            .field("buckets", &inner.buckets.len())
            .field("uploads", &inner.uploads.len())
            .field("used_bytes", &inner.used_bytes)
            .field("next_upload_seq", &inner.next_upload_seq)
            .finish()
    }
}

impl S3ServiceState {
    pub fn new(config: S3Config, clock: Arc<dyn Clock>) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(S3StoreInner {
                config,
                buckets: BTreeMap::new(),
                uploads: BTreeMap::new(),
                next_upload_seq: 1,
                next_version_seq: 1,
                used_bytes: 0,
            }),
            clock,
        })
    }

    pub fn used_bytes(&self) -> usize {
        self.lock().used_bytes
    }

    pub fn bucket_count(&self) -> usize {
        self.lock().buckets.len()
    }

    pub fn active_upload_count(&self) -> usize {
        self.lock().uploads.len()
    }

    pub fn next_upload_seq(&self) -> u64 {
        self.lock().next_upload_seq
    }

    pub fn next_version_seq(&self) -> u64 {
        self.lock().next_version_seq
    }

    pub fn create_bucket(&self, bucket: &str) -> Result<(), S3Error> {
        validate_bucket(bucket)?;
        let wall = self.clock.wall_now().0;
        let mut inner = self.lock();
        if inner.buckets.contains_key(bucket) {
            return Err(S3Error::BucketAlreadyExists(bucket.to_string()));
        }
        if inner.buckets.len() >= inner.config.max_buckets {
            return Err(S3Error::QuotaExceeded(QUOTA_BUCKETS));
        }
        inner.buckets.insert(
            bucket.to_string(),
            BucketState {
                created_ms: wall,
                objects: BTreeMap::new(),
                active_uploads: BTreeSet::new(),
            },
        );
        debug_assert_eq!(inner.used_bytes, accounted(&inner));
        Ok(())
    }

    pub fn delete_bucket(&self, bucket: &str) -> Result<(), S3Error> {
        validate_bucket(bucket)?;
        let mut inner = self.lock();
        let nonempty = {
            let Some(state) = inner.buckets.get(bucket) else {
                return Err(S3Error::NoSuchBucket(bucket.to_string()));
            };
            !state.objects.is_empty() || !state.active_uploads.is_empty()
        };
        if nonempty {
            return Err(S3Error::BucketNotEmpty(bucket.to_string()));
        }
        inner.buckets.remove(bucket);
        debug_assert_eq!(inner.used_bytes, accounted(&inner));
        Ok(())
    }

    pub fn put_object(&self, req: PutObjectRequest) -> Result<PutObjectOutput, S3Error> {
        validate_bucket(&req.bucket)?;
        validate_key(&req.key)?;
        let wall = self.clock.wall_now().0;
        let mut inner = self.lock();
        let limit = MAX_S3_WIRE_BODY_BYTES.min(inner.config.max_object_bytes);
        if req.body.len() > limit {
            return Err(S3Error::EntityTooLarge {
                limit_bytes: limit,
                actual_bytes: req.body.len(),
            });
        }
        let (old_len, is_new) = {
            let Some(bucket) = inner.buckets.get(&req.bucket) else {
                return Err(S3Error::NoSuchBucket(req.bucket));
            };
            let existing = bucket.objects.get(&req.key);
            check_condition(existing, &req.condition, &req.bucket, &req.key)?;
            let old_len = existing.map(|obj| obj.data.len()).unwrap_or(0);
            let is_new = existing.is_none();
            if is_new && bucket.objects.len() >= inner.config.max_objects_per_bucket {
                return Err(S3Error::QuotaExceeded(QUOTA_OBJECTS));
            }
            (old_len, is_new)
        };
        let _ = is_new;
        let next = next_used(
            inner.used_bytes,
            inner.config.max_total_bytes,
            old_len,
            req.body.len(),
        )?;
        let etag = compute_s3_etag(&req.body);
        let version_seq = inner.next_version_seq;
        inner.next_version_seq = inner.next_version_seq.saturating_add(1);
        let bucket = inner.buckets.get_mut(&req.bucket).expect("bucket");
        bucket.objects.insert(
            req.key,
            ObjectEntry {
                data: req.body,
                etag: etag.clone(),
                content_type: req.content_type,
                user_metadata: req.metadata,
                last_modified_ms: wall,
                version_seq,
            },
        );
        inner.used_bytes = next;
        debug_assert_eq!(inner.used_bytes, accounted(&inner));
        Ok(PutObjectOutput { etag, version_seq })
    }

    pub fn get_object(
        &self,
        bucket: &str,
        key: &str,
        range: Option<ByteRange>,
    ) -> Result<GetObjectOutput, S3Error> {
        validate_bucket(bucket)?;
        validate_key(key)?;
        let inner = self.lock();
        let obj = lookup_object(&inner, bucket, key)?;
        let total = obj.data.len() as u64;
        let body = match range {
            None => {
                if obj.data.len() > MAX_S3_WIRE_BODY_BYTES {
                    return Err(S3Error::EntityTooLarge {
                        limit_bytes: MAX_S3_WIRE_BODY_BYTES,
                        actual_bytes: obj.data.len(),
                    });
                }
                obj.data.clone()
            }
            Some(ByteRange {
                start,
                end_inclusive,
            }) => {
                if obj.data.is_empty()
                    || start >= total
                    || end_inclusive.is_some_and(|end| start > end)
                {
                    return Err(S3Error::InvalidRange {
                        len: total,
                        start,
                        end_inclusive,
                    });
                }
                let end = end_inclusive.unwrap_or(u64::MAX).min(total - 1);
                let start_idx = start as usize;
                let end_idx = end as usize;
                let slice_len = end_idx - start_idx + 1;
                if slice_len > MAX_S3_WIRE_BODY_BYTES {
                    return Err(S3Error::EntityTooLarge {
                        limit_bytes: MAX_S3_WIRE_BODY_BYTES,
                        actual_bytes: slice_len,
                    });
                }
                obj.data[start_idx..=end_idx].to_vec()
            }
        };
        Ok(GetObjectOutput {
            content_length: body.len() as u64,
            total_size: total,
            etag: obj.etag.clone(),
            last_modified_ms: obj.last_modified_ms,
            content_type: obj.content_type.clone(),
            metadata: obj.user_metadata.clone(),
            body,
        })
    }

    pub fn head_object(&self, bucket: &str, key: &str) -> Result<ObjectHead, S3Error> {
        validate_bucket(bucket)?;
        validate_key(key)?;
        let inner = self.lock();
        let obj = lookup_object(&inner, bucket, key)?;
        Ok(ObjectHead {
            content_length: obj.data.len() as u64,
            etag: obj.etag.clone(),
            last_modified_ms: obj.last_modified_ms,
            content_type: obj.content_type.clone(),
            metadata: obj.user_metadata.clone(),
            version_seq: obj.version_seq,
        })
    }

    pub fn delete_object(&self, bucket: &str, key: &str) -> Result<bool, S3Error> {
        validate_bucket(bucket)?;
        validate_key(key)?;
        let mut inner = self.lock();
        if !inner.buckets.contains_key(bucket) {
            return Err(S3Error::NoSuchBucket(bucket.to_string()));
        }
        let removed = inner
            .buckets
            .get_mut(bucket)
            .expect("bucket")
            .objects
            .remove(key);
        let Some(obj) = removed else {
            return Ok(false);
        };
        inner.used_bytes = inner.used_bytes.saturating_sub(obj.data.len());
        debug_assert_eq!(inner.used_bytes, accounted(&inner));
        Ok(true)
    }

    pub fn list_objects_v2(
        &self,
        req: ListObjectsV2Request,
    ) -> Result<ListObjectsV2Output, S3Error> {
        validate_bucket(&req.bucket)?;
        let cursor = list_cursor(&req)?;
        let inner = self.lock();
        let Some(bucket) = inner.buckets.get(&req.bucket) else {
            return Err(S3Error::NoSuchBucket(req.bucket));
        };
        let prefix = req.prefix.unwrap_or_default();
        let delim = req.delimiter.filter(|value| !value.is_empty());
        let requested = req.max_keys.unwrap_or(inner.config.max_list_keys);
        if requested == 0 {
            return Ok(empty_list());
        }
        let limit = (requested.min(inner.config.max_list_keys)) as usize;
        if limit == 0 {
            return Ok(empty_list());
        }
        let mut objects = Vec::new();
        let mut common_prefixes = Vec::new();
        let mut emitted = 0usize;
        let mut last_emit: Option<String> = None;
        let mut last_common: Option<String> = None;
        let mut truncated = false;
        for key in bucket.objects.keys() {
            if !prefix.is_empty() && !key.starts_with(&prefix) {
                if key.as_str() > prefix.as_str() {
                    break;
                }
                continue;
            }
            let collapsed = delim.as_ref().and_then(|marker| {
                let rest = &key[prefix.len()..];
                rest.find(marker.as_str())
                    .map(|idx| format!("{prefix}{}{marker}", &rest[..idx]))
            });
            if let Some(cp) = collapsed {
                if cursor
                    .as_ref()
                    .is_some_and(|after| cp.as_str() <= after.as_str())
                {
                    continue;
                }
                if last_common.as_ref() == Some(&cp) {
                    continue;
                }
                if emitted == limit {
                    truncated = true;
                    break;
                }
                common_prefixes.push(cp.clone());
                last_emit = Some(cp.clone());
                last_common = Some(cp);
                emitted += 1;
                continue;
            }
            if cursor
                .as_ref()
                .is_some_and(|after| key.as_str() <= after.as_str())
            {
                continue;
            }
            if emitted == limit {
                truncated = true;
                break;
            }
            let obj = &bucket.objects[key];
            objects.push(S3ObjectSummary {
                key: key.clone(),
                size: obj.data.len() as u64,
                etag: obj.etag.clone(),
                last_modified_ms: obj.last_modified_ms,
            });
            last_emit = Some(key.clone());
            emitted += 1;
        }
        Ok(ListObjectsV2Output {
            objects,
            common_prefixes,
            is_truncated: truncated,
            next_continuation_token: if truncated {
                Some(encode_token(last_emit.as_deref().unwrap_or_default()))
            } else {
                None
            },
        })
    }

    pub fn create_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        content_type: Option<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<String, S3Error> {
        validate_bucket(bucket)?;
        validate_key(key)?;
        let wall = self.clock.wall_now().0;
        let mut inner = self.lock();
        if !inner.buckets.contains_key(bucket) {
            return Err(S3Error::NoSuchBucket(bucket.to_string()));
        }
        if inner.uploads.len() >= inner.config.max_active_uploads {
            return Err(S3Error::QuotaExceeded(QUOTA_UPLOADS));
        }
        let seq = inner.next_upload_seq;
        inner.next_upload_seq = inner.next_upload_seq.saturating_add(1);
        let upload_id = format!("mp-{seq:016x}");
        inner
            .buckets
            .get_mut(bucket)
            .expect("bucket")
            .active_uploads
            .insert(upload_id.clone());
        inner.uploads.insert(
            upload_id.clone(),
            MultipartUpload {
                upload_id: upload_id.clone(),
                bucket: bucket.to_string(),
                key: key.to_string(),
                content_type,
                user_metadata: metadata,
                initiated_ms: wall,
                parts: BTreeMap::new(),
            },
        );
        debug_assert_eq!(inner.used_bytes, accounted(&inner));
        Ok(upload_id)
    }

    pub fn upload_part(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        part_number: u32,
        body: Vec<u8>,
    ) -> Result<String, S3Error> {
        validate_part_number(part_number)?;
        if body.len() > MAX_S3_WIRE_BODY_BYTES {
            return Err(S3Error::EntityTooLarge {
                limit_bytes: MAX_S3_WIRE_BODY_BYTES,
                actual_bytes: body.len(),
            });
        }
        let mut inner = self.lock();
        let (old_len, is_new) = {
            let upload = require_upload(&inner, bucket, key, upload_id)?;
            if !upload.parts.contains_key(&part_number)
                && upload.parts.len() >= inner.config.max_parts_per_upload
            {
                return Err(S3Error::QuotaExceeded(QUOTA_PARTS));
            }
            let old_len = upload
                .parts
                .get(&part_number)
                .map(|part| part.data.len())
                .unwrap_or(0);
            (old_len, !upload.parts.contains_key(&part_number))
        };
        let _ = is_new;
        let next = next_used(
            inner.used_bytes,
            inner.config.max_total_bytes,
            old_len,
            body.len(),
        )?;
        let etag = compute_s3_etag(&body);
        let upload = inner.uploads.get_mut(upload_id).expect("upload");
        upload.parts.insert(
            part_number,
            StagedPart {
                etag: etag.clone(),
                data: body,
            },
        );
        inner.used_bytes = next;
        debug_assert_eq!(inner.used_bytes, accounted(&inner));
        Ok(etag)
    }

    pub fn complete_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: Vec<CompletedPart>,
        condition: PutCondition,
    ) -> Result<PutObjectOutput, S3Error> {
        let wall = self.clock.wall_now().0;
        let mut inner = self.lock();
        let prepared = {
            let upload = require_upload(&inner, bucket, key, upload_id)?;
            if parts.is_empty() {
                return Err(S3Error::InvalidPart {
                    upload_id: upload_id.to_string(),
                    part_number: 0,
                });
            }
            let mut prev = 0u32;
            for part in &parts {
                if part.part_number == 0
                    || part.part_number > MAX_PART_NUMBER
                    || part.part_number <= prev
                {
                    return Err(S3Error::InvalidPart {
                        upload_id: upload_id.to_string(),
                        part_number: part.part_number,
                    });
                }
                prev = part.part_number;
                let Some(staged) = upload.parts.get(&part.part_number) else {
                    return Err(S3Error::InvalidPart {
                        upload_id: upload_id.to_string(),
                        part_number: part.part_number,
                    });
                };
                if staged.etag != part.etag {
                    return Err(S3Error::InvalidPart {
                        upload_id: upload_id.to_string(),
                        part_number: part.part_number,
                    });
                }
            }
            let mut assembled = Vec::new();
            for part in &parts {
                assembled.extend_from_slice(&upload.parts[&part.part_number].data);
            }
            (
                assembled,
                upload.content_type.clone(),
                upload.user_metadata.clone(),
                staged_len(upload),
            )
        };
        let (assembled, content_type, metadata, staged_len) = prepared;
        if assembled.len() > inner.config.max_object_bytes {
            return Err(S3Error::EntityTooLarge {
                limit_bytes: inner.config.max_object_bytes,
                actual_bytes: assembled.len(),
            });
        }
        let old_len = {
            let Some(bucket_state) = inner.buckets.get(bucket) else {
                return Err(S3Error::NoSuchBucket(bucket.to_string()));
            };
            let existing = bucket_state.objects.get(key);
            check_condition(existing, &condition, bucket, key)?;
            let old_len = existing.map(|obj| obj.data.len()).unwrap_or(0);
            let is_new = existing.is_none();
            if is_new && bucket_state.objects.len() >= inner.config.max_objects_per_bucket {
                return Err(S3Error::QuotaExceeded(QUOTA_OBJECTS));
            }
            old_len
        };
        let next = next_used(
            inner.used_bytes,
            inner.config.max_total_bytes,
            staged_len + old_len,
            assembled.len(),
        )?;
        let etag_refs: Vec<&str> = parts.iter().map(|part| part.etag.as_str()).collect();
        let etag = compute_multipart_etag(&etag_refs);
        let version_seq = inner.next_version_seq;
        inner.next_version_seq = inner.next_version_seq.saturating_add(1);
        inner.uploads.remove(upload_id);
        let bucket_state = inner.buckets.get_mut(bucket).expect("bucket");
        bucket_state.active_uploads.remove(upload_id);
        bucket_state.objects.insert(
            key.to_string(),
            ObjectEntry {
                data: assembled,
                etag: etag.clone(),
                content_type,
                user_metadata: metadata,
                last_modified_ms: wall,
                version_seq,
            },
        );
        inner.used_bytes = next;
        debug_assert_eq!(inner.used_bytes, accounted(&inner));
        Ok(PutObjectOutput { etag, version_seq })
    }

    pub fn abort_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> Result<(), S3Error> {
        let mut inner = self.lock();
        let staged = {
            let upload = require_upload(&inner, bucket, key, upload_id)?;
            staged_len(upload)
        };
        inner.uploads.remove(upload_id);
        if let Some(bucket_state) = inner.buckets.get_mut(bucket) {
            bucket_state.active_uploads.remove(upload_id);
        }
        inner.used_bytes = inner.used_bytes.saturating_sub(staged);
        debug_assert_eq!(inner.used_bytes, accounted(&inner));
        Ok(())
    }

    fn apply_node_kill(&self) {
        let mut inner = self.lock();
        if inner.config.storage_mode == S3StorageMode::WipeOnNodeKill {
            wipe_keep_seqs(&mut inner);
        } else if inner.config.abort_inflight_multipart_on_kill {
            abort_inflight(&mut inner);
        }
        debug_assert_eq!(inner.used_bytes, accounted(&inner));
    }

    fn reset_keeping_seqs(&self) {
        let mut inner = self.lock();
        wipe_keep_seqs(&mut inner);
        debug_assert_eq!(inner.used_bytes, accounted(&inner));
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, S3StoreInner> {
        self.inner.lock().expect("s3 store")
    }
}

fn wipe_keep_seqs(inner: &mut S3StoreInner) {
    inner.buckets.clear();
    inner.uploads.clear();
    inner.used_bytes = 0;
}

fn abort_inflight(inner: &mut S3StoreInner) {
    let staged: usize = inner.uploads.values().map(staged_len).sum();
    inner.used_bytes = inner.used_bytes.saturating_sub(staged);
    for bucket in inner.buckets.values_mut() {
        bucket.active_uploads.clear();
    }
    inner.uploads.clear();
}

fn staged_len(upload: &MultipartUpload) -> usize {
    upload.parts.values().map(|part| part.data.len()).sum()
}

fn accounted(inner: &S3StoreInner) -> usize {
    let objects: usize = inner
        .buckets
        .values()
        .flat_map(|bucket| bucket.objects.values())
        .map(|obj| obj.data.len())
        .sum();
    let staged: usize = inner.uploads.values().map(staged_len).sum();
    objects + staged
}

fn next_used(used: usize, max: usize, release: usize, add: usize) -> Result<usize, S3Error> {
    debug_assert!(release <= used);
    let base = used.saturating_sub(release);
    let next = base
        .checked_add(add)
        .ok_or(S3Error::QuotaExceeded(QUOTA_BYTES))?;
    if next > max {
        return Err(S3Error::QuotaExceeded(QUOTA_BYTES));
    }
    Ok(next)
}

fn lookup_object<'a>(
    inner: &'a S3StoreInner,
    bucket: &str,
    key: &str,
) -> Result<&'a ObjectEntry, S3Error> {
    let Some(state) = inner.buckets.get(bucket) else {
        return Err(S3Error::NoSuchBucket(bucket.to_string()));
    };
    state.objects.get(key).ok_or_else(|| S3Error::NoSuchKey {
        bucket: bucket.to_string(),
        key: key.to_string(),
    })
}

fn require_upload<'a>(
    inner: &'a S3StoreInner,
    bucket: &str,
    key: &str,
    upload_id: &str,
) -> Result<&'a MultipartUpload, S3Error> {
    match inner.uploads.get(upload_id) {
        Some(upload) if upload.bucket == bucket && upload.key == key => Ok(upload),
        _ => Err(S3Error::NoSuchUpload {
            upload_id: upload_id.to_string(),
        }),
    }
}

fn check_condition(
    existing: Option<&ObjectEntry>,
    condition: &PutCondition,
    bucket: &str,
    key: &str,
) -> Result<(), S3Error> {
    let fail = || S3Error::PreconditionFailed {
        bucket: bucket.to_string(),
        key: key.to_string(),
    };
    match condition {
        PutCondition::Unconditional => Ok(()),
        PutCondition::IfNoneMatchStar => {
            if existing.is_some() {
                Err(fail())
            } else {
                Ok(())
            }
        }
        PutCondition::IfMatch(expected) => match existing {
            Some(obj) if obj.etag == *expected => Ok(()),
            _ => Err(fail()),
        },
        PutCondition::IfNoneMatch(tag) => {
            if existing.is_some_and(|obj| obj.etag == *tag) {
                Err(fail())
            } else {
                Ok(())
            }
        }
    }
}

fn validate_bucket(name: &str) -> Result<(), S3Error> {
    if name.is_empty()
        || name.len() > 63
        || name.as_bytes().contains(&b'/')
        || name.as_bytes().contains(&0)
    {
        Err(S3Error::InvalidBucketName(name.to_string()))
    } else {
        Ok(())
    }
}

fn validate_key(key: &str) -> Result<(), S3Error> {
    if key.is_empty() || key.len() > 1_024 || key.as_bytes().contains(&0) {
        Err(S3Error::InvalidKey(key.to_string()))
    } else {
        Ok(())
    }
}

fn validate_part_number(part_number: u32) -> Result<(), S3Error> {
    if part_number == 0 || part_number > MAX_PART_NUMBER {
        Err(S3Error::InvalidPartNumber(part_number))
    } else {
        Ok(())
    }
}

fn empty_list() -> ListObjectsV2Output {
    ListObjectsV2Output {
        objects: Vec::new(),
        common_prefixes: Vec::new(),
        is_truncated: false,
        next_continuation_token: None,
    }
}

fn list_cursor(req: &ListObjectsV2Request) -> Result<Option<String>, S3Error> {
    let token = match &req.continuation_token {
        Some(raw) => Some(decode_token(raw)?),
        None => None,
    };
    Ok(match (&req.start_after, token) {
        (None, None) => None,
        (Some(start), None) => Some(start.clone()),
        (None, Some(token)) => Some(token),
        (Some(start), Some(token)) => Some(if start.as_str() > token.as_str() {
            start.clone()
        } else {
            token
        }),
    })
}

fn encode_token(entry: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::from("tok:");
    for byte in entry.as_bytes() {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn decode_token(token: &str) -> Result<String, S3Error> {
    let Some(hexpart) = token.strip_prefix("tok:") else {
        return Err(S3Error::InvalidToken);
    };
    if hexpart.len() % 2 != 0 {
        return Err(S3Error::InvalidToken);
    }
    let raw = hexpart.as_bytes();
    let mut bytes = Vec::with_capacity(raw.len() / 2);
    let mut index = 0;
    while index < raw.len() {
        let hi = from_hex(raw[index])?;
        let lo = from_hex(raw[index + 1])?;
        bytes.push((hi << 4) | lo);
        index += 2;
    }
    String::from_utf8(bytes).map_err(|_| S3Error::InvalidToken)
}

fn from_hex(byte: u8) -> Result<u8, S3Error> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(S3Error::InvalidToken),
    }
}

pub fn compute_s3_etag(bytes: &[u8]) -> String {
    let (hi, lo) = digest_128(bytes);
    format!("\"{hi:016x}{lo:016x}\"")
}

pub fn compute_multipart_etag(part_etags: &[&str]) -> String {
    let mut buf = Vec::new();
    for etag in part_etags {
        let bytes = etag.as_bytes();
        buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        buf.extend_from_slice(bytes);
    }
    let (hi, lo) = digest_128(&buf);
    format!("\"{hi:016x}{lo:016x}-{}\"", part_etags.len())
}

fn digest_128(bytes: &[u8]) -> (u64, u64) {
    const FNV_OFFSET: u64 = 0xcbf29ce484222325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hi = FNV_OFFSET ^ 0x5333_0001_0000_0001;
    let mut lo = FNV_OFFSET ^ 0x5333_0001_0000_0002;
    for &byte in bytes {
        hi ^= u64::from(byte);
        hi = hi.wrapping_mul(FNV_PRIME);
        lo ^= u64::from(byte).wrapping_add(0x9E);
        lo = lo.wrapping_mul(FNV_PRIME);
    }
    let len = bytes.len() as u64;
    hi ^= len;
    lo ^= len.rotate_left(17);
    (splitmix64(hi), splitmix64(lo))
}

fn splitmix64(mut value: u64) -> u64 {
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

pub struct S3NodePlugin {
    owner: NodeId,
    state: Arc<S3ServiceState>,
    server: Option<Arc<S3Server>>,
    killed_generation: Option<u64>,
    restart_generation: Option<u64>,
}

impl S3NodePlugin {
    pub fn new(owner: NodeId, state: Arc<S3ServiceState>) -> Self {
        Self {
            owner,
            state,
            server: None,
            killed_generation: None,
            restart_generation: None,
        }
    }

    pub fn state(&self) -> Arc<S3ServiceState> {
        Arc::clone(&self.state)
    }

    pub fn server(&self) -> Option<Arc<S3Server>> {
        self.server.as_ref().map(Arc::clone)
    }

    pub fn attach_server(&mut self, server: Arc<S3Server>) {
        self.server = Some(server);
    }

    pub fn killed_generation(&self) -> Option<u64> {
        self.killed_generation
    }

    pub fn restart_generation(&self) -> Option<u64> {
        self.restart_generation
    }
}

impl fmt::Debug for S3NodePlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3NodePlugin")
            .field("owner", &self.owner)
            .field("server", &self.server.is_some())
            .field("killed_generation", &self.killed_generation)
            .field("restart_generation", &self.restart_generation)
            .finish()
    }
}

impl SimPlugin for S3NodePlugin {
    fn name(&self) -> &'static str {
        "s3"
    }

    fn on_node_kill(&mut self, node: &NodeId, killed_generation: u64) {
        if node != &self.owner {
            return;
        }
        self.server = None;
        self.killed_generation = Some(killed_generation);
        self.state.apply_node_kill();
    }

    fn on_node_restart(&mut self, node: &NodeId, new_generation: u64) {
        if node == &self.owner {
            self.restart_generation = Some(new_generation);
        }
    }

    fn reset_all(&mut self) {
        self.server = None;
        self.state.reset_keeping_seqs();
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

pub struct S3Server {
    router: Arc<RpcRouter>,
    endpoint: Arc<SimEndpoint>,
}

impl fmt::Debug for S3Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Server")
            .field("local", &self.local_addr().ok())
            .finish()
    }
}

impl S3Server {
    pub fn bind(
        net: &Arc<SimNetwork>,
        addr: impl ToSimSocketAddrs,
        state: Arc<S3ServiceState>,
    ) -> io::Result<Self> {
        let endpoint = Arc::new(SimEndpoint::bind(net, addr)?);
        let router = Arc::new(RpcRouter::with_tag(Arc::clone(&endpoint), S3_RPC_TAG));
        register_handlers(&router, &state);
        Ok(Self { router, endpoint })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    pub fn pump_once(&self) -> Result<bool, RpcError> {
        self.router.pump_once()
    }

    pub fn poll_serve(&self, cx: &mut Context<'_>) -> Poll<Result<(), RpcError>> {
        self.router.poll_pump(cx)
    }

    pub async fn serve(self: Arc<Self>) -> Result<(), S3Error> {
        loop {
            match std::future::poll_fn(|cx| self.poll_serve(cx)).await {
                Ok(()) => continue,
                Err(RpcError::Transport(msg)) if endpoint_closed(&msg) => return Ok(()),
                Err(err) => return Err(map_rpc(err)),
            }
        }
    }
}

fn endpoint_closed(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("reset") || lower.contains("closed") || lower.contains("broken pipe")
}

fn register_handlers(router: &RpcRouter, state: &Arc<S3ServiceState>) {
    macro_rules! reg {
        ($method:expr_2021, $handler:ident) => {{
            let state = Arc::clone(state);
            router.register_handler($method, move |bytes| Ok($handler(&state, &bytes)));
        }};
    }
    reg!(METHOD_CREATE_BUCKET, on_create_bucket);
    reg!(METHOD_DELETE_BUCKET, on_delete_bucket);
    reg!(METHOD_PUT_OBJECT, on_put_object);
    reg!(METHOD_GET_OBJECT, on_get_object);
    reg!(METHOD_HEAD_OBJECT, on_head_object);
    reg!(METHOD_DELETE_OBJECT, on_delete_object);
    reg!(METHOD_LIST_OBJECTS_V2, on_list_objects);
    reg!(METHOD_CREATE_MULTIPART, on_create_multipart);
    reg!(METHOD_UPLOAD_PART, on_upload_part);
    reg!(METHOD_COMPLETE_MULTIPART, on_complete_multipart);
    reg!(METHOD_ABORT_MULTIPART, on_abort_multipart);
}

#[derive(Clone)]
pub struct S3Client {
    router: Arc<RpcRouter>,
    endpoint: Arc<SimEndpoint>,
    server: SocketAddr,
    timeout_ns: Option<u64>,
}

impl S3Client {
    pub fn bind(
        net: &Arc<SimNetwork>,
        bind_addr: impl ToSimSocketAddrs,
        server_addr: SocketAddr,
        default_timeout_ns: Option<u64>,
    ) -> io::Result<Self> {
        let endpoint = Arc::new(SimEndpoint::bind(net, bind_addr)?);
        let router = Arc::new(RpcRouter::with_tag(Arc::clone(&endpoint), S3_RPC_TAG));
        Ok(Self {
            router,
            endpoint,
            server: server_addr,
            timeout_ns: default_timeout_ns,
        })
    }

    pub fn with_timeout_ns(&self, timeout_ns: Option<u64>) -> Self {
        Self {
            router: Arc::clone(&self.router),
            endpoint: Arc::clone(&self.endpoint),
            server: self.server,
            timeout_ns,
        }
    }

    pub async fn create_bucket(&self, bucket: &str) -> Result<(), S3Error> {
        let mut w = WireWriter::new();
        w.put_str(bucket);
        let bytes = self.rpc(METHOD_CREATE_BUCKET, w.into_vec()).await?;
        let reader = open_ok(&bytes)?;
        reader.finish_empty()?;
        Ok(())
    }

    pub async fn delete_bucket(&self, bucket: &str) -> Result<(), S3Error> {
        let mut w = WireWriter::new();
        w.put_str(bucket);
        let bytes = self.rpc(METHOD_DELETE_BUCKET, w.into_vec()).await?;
        let reader = open_ok(&bytes)?;
        reader.finish_empty()?;
        Ok(())
    }

    pub async fn put_object(&self, req: PutObjectRequest) -> Result<PutObjectOutput, S3Error> {
        let mut w = WireWriter::new();
        encode_put_req(&mut w, &req);
        let bytes = self.rpc(METHOD_PUT_OBJECT, w.into_vec()).await?;
        let mut reader = open_ok(&bytes)?;
        let out = decode_put_out(&mut reader)?;
        reader.finish_empty()?;
        Ok(out)
    }

    pub async fn get_object(
        &self,
        bucket: &str,
        key: &str,
        range: Option<ByteRange>,
    ) -> Result<GetObjectOutput, S3Error> {
        let mut w = WireWriter::new();
        w.put_str(bucket);
        w.put_str(key);
        w.put_opt(range, |w, range| {
            w.put_u64_le(range.start);
            w.put_opt(range.end_inclusive, |w, end| w.put_u64_le(end));
        });
        let bytes = self.rpc(METHOD_GET_OBJECT, w.into_vec()).await?;
        let mut reader = open_ok(&bytes)?;
        let out = decode_get_out(&mut reader)?;
        reader.finish_empty()?;
        Ok(out)
    }

    pub async fn head_object(&self, bucket: &str, key: &str) -> Result<ObjectHead, S3Error> {
        let mut w = WireWriter::new();
        w.put_str(bucket);
        w.put_str(key);
        let bytes = self.rpc(METHOD_HEAD_OBJECT, w.into_vec()).await?;
        let mut reader = open_ok(&bytes)?;
        let out = decode_head(&mut reader)?;
        reader.finish_empty()?;
        Ok(out)
    }

    pub async fn delete_object(&self, bucket: &str, key: &str) -> Result<bool, S3Error> {
        let mut w = WireWriter::new();
        w.put_str(bucket);
        w.put_str(key);
        let bytes = self.rpc(METHOD_DELETE_OBJECT, w.into_vec()).await?;
        let mut reader = open_ok(&bytes)?;
        let existed = reader.get_bool()?;
        reader.finish_empty()?;
        Ok(existed)
    }

    pub async fn list_objects_v2(
        &self,
        req: ListObjectsV2Request,
    ) -> Result<ListObjectsV2Output, S3Error> {
        let mut w = WireWriter::new();
        encode_list_req(&mut w, &req);
        let bytes = self.rpc(METHOD_LIST_OBJECTS_V2, w.into_vec()).await?;
        let mut reader = open_ok(&bytes)?;
        let out = decode_list_out(&mut reader)?;
        reader.finish_empty()?;
        Ok(out)
    }

    pub async fn create_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        content_type: Option<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<String, S3Error> {
        let mut w = WireWriter::new();
        w.put_str(bucket);
        w.put_str(key);
        w.put_opt(content_type.as_deref(), |w, value| w.put_str(value));
        put_meta(&mut w, &metadata);
        let bytes = self.rpc(METHOD_CREATE_MULTIPART, w.into_vec()).await?;
        let mut reader = open_ok(&bytes)?;
        let id = reader.get_str_capped(CAP_UPLOAD)?.to_string();
        reader.finish_empty()?;
        Ok(id)
    }

    pub async fn upload_part(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        part_number: u32,
        body: Vec<u8>,
    ) -> Result<String, S3Error> {
        let mut w = WireWriter::new();
        w.put_str(bucket);
        w.put_str(key);
        w.put_str(upload_id);
        w.put_u32_le(part_number);
        w.put_bytes(&body);
        let bytes = self.rpc(METHOD_UPLOAD_PART, w.into_vec()).await?;
        let mut reader = open_ok(&bytes)?;
        let etag = reader.get_str_capped(CAP_ETAG)?.to_string();
        reader.finish_empty()?;
        Ok(etag)
    }

    pub async fn complete_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: Vec<CompletedPart>,
        condition: PutCondition,
    ) -> Result<PutObjectOutput, S3Error> {
        let mut w = WireWriter::new();
        w.put_str(bucket);
        w.put_str(key);
        w.put_str(upload_id);
        w.put_seq(&parts, |w, part| {
            w.put_u32_le(part.part_number);
            w.put_str(&part.etag);
        });
        put_condition(&mut w, &condition);
        let bytes = self.rpc(METHOD_COMPLETE_MULTIPART, w.into_vec()).await?;
        let mut reader = open_ok(&bytes)?;
        let out = decode_put_out(&mut reader)?;
        reader.finish_empty()?;
        Ok(out)
    }

    pub async fn abort_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> Result<(), S3Error> {
        let mut w = WireWriter::new();
        w.put_str(bucket);
        w.put_str(key);
        w.put_str(upload_id);
        let bytes = self.rpc(METHOD_ABORT_MULTIPART, w.into_vec()).await?;
        let reader = open_ok(&bytes)?;
        reader.finish_empty()?;
        Ok(())
    }

    async fn rpc(&self, method: MethodId, payload: Vec<u8>) -> Result<Vec<u8>, S3Error> {
        // `CallFut` arms the deadline but does not park on the client mailbox.
        // A response would sit unread until the deadline, which then wins.
        // Park on the endpoint after each pending poll so delivery wakes this task
        // and `router.call` observes the frame before the timeout.
        let mut call = self
            .router
            .call(self.server, method, &payload, self.timeout_ns);
        let endpoint = &self.endpoint;
        std::future::poll_fn(|cx| match Pin::new(&mut call).poll(cx) {
            Poll::Ready(result) => Poll::Ready(result.map_err(map_rpc)),
            Poll::Pending => {
                let mut buf = [0u8; 0];
                match endpoint.poll_recv_tagged(cx, S3_RPC_TAG, &mut buf) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok(_)) => Poll::Pending,
                    Poll::Ready(Err(err)) => Poll::Ready(Err(S3Error::Transport(err.to_string()))),
                }
            }
        })
        .await
    }
}

fn map_rpc(err: RpcError) -> S3Error {
    match err {
        RpcError::TimedOut { call_id } => S3Error::TimedOut { call_id },
        RpcError::Cancelled { call_id } => S3Error::Cancelled { call_id },
        RpcError::Transport(msg) => S3Error::Transport(msg),
        RpcError::Status(status) => S3Error::Transport(format!("rpc status {status:?}")),
    }
}

fn on_create_bucket(state: &S3ServiceState, bytes: &[u8]) -> Vec<u8> {
    pack(decode_name(bytes).and_then(|bucket| state.create_bucket(&bucket).map(|()| Vec::new())))
}

fn on_delete_bucket(state: &S3ServiceState, bytes: &[u8]) -> Vec<u8> {
    pack(decode_name(bytes).and_then(|bucket| state.delete_bucket(&bucket).map(|()| Vec::new())))
}

fn on_put_object(state: &S3ServiceState, bytes: &[u8]) -> Vec<u8> {
    pack(decode_put_req(bytes).and_then(|req| {
        state.put_object(req).map(|out| {
            let mut w = WireWriter::new();
            encode_put_out(&mut w, &out);
            w.into_vec()
        })
    }))
}

fn on_get_object(state: &S3ServiceState, bytes: &[u8]) -> Vec<u8> {
    pack(decode_get_req(bytes).and_then(|(bucket, key, range)| {
        state.get_object(&bucket, &key, range).map(|out| {
            let mut w = WireWriter::new();
            encode_get_out(&mut w, &out);
            w.into_vec()
        })
    }))
}

fn on_head_object(state: &S3ServiceState, bytes: &[u8]) -> Vec<u8> {
    pack(decode_bucket_key(bytes).and_then(|(bucket, key)| {
        state.head_object(&bucket, &key).map(|out| {
            let mut w = WireWriter::new();
            encode_head(&mut w, &out);
            w.into_vec()
        })
    }))
}

fn on_delete_object(state: &S3ServiceState, bytes: &[u8]) -> Vec<u8> {
    pack(decode_bucket_key(bytes).and_then(|(bucket, key)| {
        state.delete_object(&bucket, &key).map(|existed| {
            let mut w = WireWriter::new();
            w.put_bool(existed);
            w.into_vec()
        })
    }))
}

fn on_list_objects(state: &S3ServiceState, bytes: &[u8]) -> Vec<u8> {
    pack(decode_list_req(bytes).and_then(|req| {
        state.list_objects_v2(req).map(|out| {
            let mut w = WireWriter::new();
            encode_list_out(&mut w, &out);
            w.into_vec()
        })
    }))
}

fn on_create_multipart(state: &S3ServiceState, bytes: &[u8]) -> Vec<u8> {
    pack(
        decode_create_mp(bytes).and_then(|(bucket, key, content_type, metadata)| {
            state
                .create_multipart_upload(&bucket, &key, content_type, metadata)
                .map(|id| {
                    let mut w = WireWriter::new();
                    w.put_str(&id);
                    w.into_vec()
                })
        }),
    )
}

fn on_upload_part(state: &S3ServiceState, bytes: &[u8]) -> Vec<u8> {
    pack(
        decode_upload_part(bytes).and_then(|(bucket, key, upload_id, part, body)| {
            state
                .upload_part(&bucket, &key, &upload_id, part, body)
                .map(|etag| {
                    let mut w = WireWriter::new();
                    w.put_str(&etag);
                    w.into_vec()
                })
        }),
    )
}

fn on_complete_multipart(state: &S3ServiceState, bytes: &[u8]) -> Vec<u8> {
    pack(
        decode_complete(bytes).and_then(|(bucket, key, upload_id, parts, condition)| {
            state
                .complete_multipart_upload(&bucket, &key, &upload_id, parts, condition)
                .map(|out| {
                    let mut w = WireWriter::new();
                    encode_put_out(&mut w, &out);
                    w.into_vec()
                })
        }),
    )
}

fn on_abort_multipart(state: &S3ServiceState, bytes: &[u8]) -> Vec<u8> {
    pack(decode_abort(bytes).and_then(|(bucket, key, upload_id)| {
        state
            .abort_multipart_upload(&bucket, &key, &upload_id)
            .map(|()| Vec::new())
    }))
}

fn pack(result: Result<Vec<u8>, S3Error>) -> Vec<u8> {
    match result {
        Ok(payload) => {
            let mut out = Vec::with_capacity(1 + payload.len());
            out.push(0);
            out.extend_from_slice(&payload);
            out
        }
        Err(err) => {
            let mut w = WireWriter::new();
            w.put_u8(1);
            encode_error(&mut w, &err);
            w.into_vec()
        }
    }
}

fn open_ok(bytes: &[u8]) -> Result<WireReader<'_>, S3Error> {
    let mut reader = WireReader::new(bytes);
    match reader.get_u8()? {
        0 => Ok(reader),
        1 => {
            let err = decode_error(&mut reader)?;
            reader.finish_empty()?;
            Err(err)
        }
        tag => Err(WireError::InvalidTag(tag).into()),
    }
}

fn decode_name(bytes: &[u8]) -> Result<String, S3Error> {
    let mut reader = WireReader::new(bytes);
    let name = reader.get_str_capped(CAP_BUCKET)?.to_string();
    reader.finish_empty()?;
    Ok(name)
}

fn decode_bucket_key(bytes: &[u8]) -> Result<(String, String), S3Error> {
    let mut reader = WireReader::new(bytes);
    let bucket = reader.get_str_capped(CAP_BUCKET)?.to_string();
    let key = reader.get_str_capped(CAP_KEY)?.to_string();
    reader.finish_empty()?;
    Ok((bucket, key))
}

fn encode_put_req(w: &mut WireWriter, req: &PutObjectRequest) {
    w.put_str(&req.bucket);
    w.put_str(&req.key);
    w.put_bytes(&req.body);
    w.put_opt(req.content_type.as_deref(), |w, value| w.put_str(value));
    put_meta(w, &req.metadata);
    put_condition(w, &req.condition);
}

fn decode_put_req(bytes: &[u8]) -> Result<PutObjectRequest, S3Error> {
    let mut reader = WireReader::new(bytes);
    let bucket = reader.get_str_capped(CAP_BUCKET)?.to_string();
    let key = reader.get_str_capped(CAP_KEY)?.to_string();
    let body = reader.get_bytes_capped(MAX_S3_WIRE_BODY_BYTES)?.to_vec();
    let content_type =
        reader.get_opt(|reader| Ok(reader.get_str_capped(CAP_CTYPE)?.to_string()))?;
    let metadata = get_meta(&mut reader)?;
    let condition = get_condition(&mut reader)?;
    reader.finish_empty()?;
    Ok(PutObjectRequest {
        bucket,
        key,
        body,
        content_type,
        metadata,
        condition,
    })
}

fn encode_put_out(w: &mut WireWriter, out: &PutObjectOutput) {
    w.put_str(&out.etag);
    w.put_u64_le(out.version_seq);
}

fn decode_put_out(reader: &mut WireReader<'_>) -> Result<PutObjectOutput, S3Error> {
    Ok(PutObjectOutput {
        etag: reader.get_str_capped(CAP_ETAG)?.to_string(),
        version_seq: reader.get_u64_le()?,
    })
}

fn decode_get_req(bytes: &[u8]) -> Result<(String, String, Option<ByteRange>), S3Error> {
    let mut reader = WireReader::new(bytes);
    let bucket = reader.get_str_capped(CAP_BUCKET)?.to_string();
    let key = reader.get_str_capped(CAP_KEY)?.to_string();
    let range = reader.get_opt(|reader| {
        let start = reader.get_u64_le()?;
        let end_inclusive = reader.get_opt(|reader| reader.get_u64_le())?;
        Ok(ByteRange {
            start,
            end_inclusive,
        })
    })?;
    reader.finish_empty()?;
    Ok((bucket, key, range))
}

fn encode_get_out(w: &mut WireWriter, out: &GetObjectOutput) {
    w.put_bytes(&out.body);
    w.put_u64_le(out.content_length);
    w.put_u64_le(out.total_size);
    w.put_str(&out.etag);
    w.put_u64_le(out.last_modified_ms);
    w.put_opt(out.content_type.as_deref(), |w, value| w.put_str(value));
    put_meta(w, &out.metadata);
}

fn decode_get_out(reader: &mut WireReader<'_>) -> Result<GetObjectOutput, S3Error> {
    Ok(GetObjectOutput {
        body: reader.get_bytes_capped(MAX_S3_WIRE_BODY_BYTES)?.to_vec(),
        content_length: reader.get_u64_le()?,
        total_size: reader.get_u64_le()?,
        etag: reader.get_str_capped(CAP_ETAG)?.to_string(),
        last_modified_ms: reader.get_u64_le()?,
        content_type: reader.get_opt(|reader| Ok(reader.get_str_capped(CAP_CTYPE)?.to_string()))?,
        metadata: get_meta(reader)?,
    })
}

fn encode_head(w: &mut WireWriter, out: &ObjectHead) {
    w.put_u64_le(out.content_length);
    w.put_str(&out.etag);
    w.put_u64_le(out.last_modified_ms);
    w.put_opt(out.content_type.as_deref(), |w, value| w.put_str(value));
    put_meta(w, &out.metadata);
    w.put_u64_le(out.version_seq);
}

fn decode_head(reader: &mut WireReader<'_>) -> Result<ObjectHead, S3Error> {
    Ok(ObjectHead {
        content_length: reader.get_u64_le()?,
        etag: reader.get_str_capped(CAP_ETAG)?.to_string(),
        last_modified_ms: reader.get_u64_le()?,
        content_type: reader.get_opt(|reader| Ok(reader.get_str_capped(CAP_CTYPE)?.to_string()))?,
        metadata: get_meta(reader)?,
        version_seq: reader.get_u64_le()?,
    })
}

fn encode_list_req(w: &mut WireWriter, req: &ListObjectsV2Request) {
    w.put_str(&req.bucket);
    w.put_opt(req.prefix.as_deref(), |w, value| w.put_str(value));
    w.put_opt(req.delimiter.as_deref(), |w, value| w.put_str(value));
    w.put_opt(req.start_after.as_deref(), |w, value| w.put_str(value));
    w.put_opt(req.continuation_token.as_deref(), |w, value| {
        w.put_str(value)
    });
    w.put_opt(req.max_keys, |w, value| w.put_u32_le(value));
}

fn decode_list_req(bytes: &[u8]) -> Result<ListObjectsV2Request, S3Error> {
    let mut reader = WireReader::new(bytes);
    let req = ListObjectsV2Request {
        bucket: reader.get_str_capped(CAP_BUCKET)?.to_string(),
        prefix: reader.get_opt(|reader| Ok(reader.get_str_capped(CAP_KEY)?.to_string()))?,
        delimiter: reader.get_opt(|reader| Ok(reader.get_str_capped(CAP_KEY)?.to_string()))?,
        start_after: reader.get_opt(|reader| Ok(reader.get_str_capped(CAP_KEY)?.to_string()))?,
        continuation_token: reader
            .get_opt(|reader| Ok(reader.get_str_capped(CAP_TOKEN)?.to_string()))?,
        max_keys: reader.get_opt(|reader| reader.get_u32_le())?,
    };
    reader.finish_empty()?;
    Ok(req)
}

fn encode_list_out(w: &mut WireWriter, out: &ListObjectsV2Output) {
    w.put_seq(&out.objects, |w, obj| {
        w.put_str(&obj.key);
        w.put_u64_le(obj.size);
        w.put_str(&obj.etag);
        w.put_u64_le(obj.last_modified_ms);
    });
    w.put_seq(&out.common_prefixes, |w, prefix| w.put_str(prefix));
    w.put_bool(out.is_truncated);
    w.put_opt(out.next_continuation_token.as_deref(), |w, token| {
        w.put_str(token)
    });
}

fn decode_list_out(reader: &mut WireReader<'_>) -> Result<ListObjectsV2Output, S3Error> {
    let objects = reader.get_seq_capped(CAP_PARTS, |reader| {
        Ok(S3ObjectSummary {
            key: reader.get_str_capped(CAP_KEY)?.to_string(),
            size: reader.get_u64_le()?,
            etag: reader.get_str_capped(CAP_ETAG)?.to_string(),
            last_modified_ms: reader.get_u64_le()?,
        })
    })?;
    let common_prefixes = reader.get_seq_capped(CAP_PARTS, |reader| {
        Ok(reader.get_str_capped(CAP_KEY)?.to_string())
    })?;
    let is_truncated = reader.get_bool()?;
    let next_continuation_token =
        reader.get_opt(|reader| Ok(reader.get_str_capped(CAP_TOKEN)?.to_string()))?;
    Ok(ListObjectsV2Output {
        objects,
        common_prefixes,
        is_truncated,
        next_continuation_token,
    })
}

type DecodedCreateMp = (String, String, Option<String>, BTreeMap<String, String>);

fn decode_create_mp(bytes: &[u8]) -> Result<DecodedCreateMp, S3Error> {
    let mut reader = WireReader::new(bytes);
    let bucket = reader.get_str_capped(CAP_BUCKET)?.to_string();
    let key = reader.get_str_capped(CAP_KEY)?.to_string();
    let content_type =
        reader.get_opt(|reader| Ok(reader.get_str_capped(CAP_CTYPE)?.to_string()))?;
    let metadata = get_meta(&mut reader)?;
    reader.finish_empty()?;
    Ok((bucket, key, content_type, metadata))
}

fn decode_upload_part(bytes: &[u8]) -> Result<(String, String, String, u32, Vec<u8>), S3Error> {
    let mut reader = WireReader::new(bytes);
    let bucket = reader.get_str_capped(CAP_BUCKET)?.to_string();
    let key = reader.get_str_capped(CAP_KEY)?.to_string();
    let upload_id = reader.get_str_capped(CAP_UPLOAD)?.to_string();
    let part_number = reader.get_u32_le()?;
    let body = reader.get_bytes_capped(MAX_S3_WIRE_BODY_BYTES)?.to_vec();
    reader.finish_empty()?;
    Ok((bucket, key, upload_id, part_number, body))
}

fn decode_complete(
    bytes: &[u8],
) -> Result<(String, String, String, Vec<CompletedPart>, PutCondition), S3Error> {
    let mut reader = WireReader::new(bytes);
    let bucket = reader.get_str_capped(CAP_BUCKET)?.to_string();
    let key = reader.get_str_capped(CAP_KEY)?.to_string();
    let upload_id = reader.get_str_capped(CAP_UPLOAD)?.to_string();
    let parts = reader.get_seq_capped(CAP_PARTS, |reader| {
        Ok(CompletedPart {
            part_number: reader.get_u32_le()?,
            etag: reader.get_str_capped(CAP_ETAG)?.to_string(),
        })
    })?;
    let condition = get_condition(&mut reader)?;
    reader.finish_empty()?;
    Ok((bucket, key, upload_id, parts, condition))
}

fn decode_abort(bytes: &[u8]) -> Result<(String, String, String), S3Error> {
    let mut reader = WireReader::new(bytes);
    let bucket = reader.get_str_capped(CAP_BUCKET)?.to_string();
    let key = reader.get_str_capped(CAP_KEY)?.to_string();
    let upload_id = reader.get_str_capped(CAP_UPLOAD)?.to_string();
    reader.finish_empty()?;
    Ok((bucket, key, upload_id))
}

fn put_meta(w: &mut WireWriter, meta: &BTreeMap<String, String>) {
    let pairs: Vec<(&str, &str)> = meta.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    w.put_seq(&pairs, |w, (key, value)| {
        w.put_str(key);
        w.put_str(value);
    });
}

fn get_meta(reader: &mut WireReader<'_>) -> Result<BTreeMap<String, String>, S3Error> {
    let pairs = reader.get_seq_capped(CAP_META_N, |reader| {
        let key = reader.get_str_capped(CAP_META_KEY)?.to_string();
        let value = reader.get_str_capped(CAP_META_VAL)?.to_string();
        Ok((key, value))
    })?;
    Ok(pairs.into_iter().collect())
}

fn put_condition(w: &mut WireWriter, condition: &PutCondition) {
    match condition {
        PutCondition::Unconditional => w.put_u8(0),
        PutCondition::IfNoneMatchStar => w.put_u8(1),
        PutCondition::IfMatch(tag) => {
            w.put_u8(2);
            w.put_str(tag);
        }
        PutCondition::IfNoneMatch(tag) => {
            w.put_u8(3);
            w.put_str(tag);
        }
    }
}

fn get_condition(reader: &mut WireReader<'_>) -> Result<PutCondition, S3Error> {
    Ok(match reader.get_u8()? {
        0 => PutCondition::Unconditional,
        1 => PutCondition::IfNoneMatchStar,
        2 => PutCondition::IfMatch(reader.get_str_capped(CAP_ETAG)?.to_string()),
        3 => PutCondition::IfNoneMatch(reader.get_str_capped(CAP_ETAG)?.to_string()),
        tag => return Err(WireError::InvalidTag(tag).into()),
    })
}

fn encode_error(w: &mut WireWriter, err: &S3Error) {
    match err {
        S3Error::InvalidBucketName(name) => {
            w.put_u8(1);
            w.put_str(name);
        }
        S3Error::InvalidKey(key) => {
            w.put_u8(2);
            w.put_str(key);
        }
        S3Error::BucketAlreadyExists(name) => {
            w.put_u8(3);
            w.put_str(name);
        }
        S3Error::NoSuchBucket(name) => {
            w.put_u8(4);
            w.put_str(name);
        }
        S3Error::BucketNotEmpty(name) => {
            w.put_u8(5);
            w.put_str(name);
        }
        S3Error::NoSuchKey { bucket, key } => {
            w.put_u8(6);
            w.put_str(bucket);
            w.put_str(key);
        }
        S3Error::PreconditionFailed { bucket, key } => {
            w.put_u8(7);
            w.put_str(bucket);
            w.put_str(key);
        }
        S3Error::InvalidRange {
            len,
            start,
            end_inclusive,
        } => {
            w.put_u8(8);
            w.put_u64_le(*len);
            w.put_u64_le(*start);
            w.put_opt(*end_inclusive, |w, end| w.put_u64_le(end));
        }
        S3Error::NoSuchUpload { upload_id } => {
            w.put_u8(9);
            w.put_str(upload_id);
        }
        S3Error::InvalidPartNumber(n) => {
            w.put_u8(10);
            w.put_u32_le(*n);
        }
        S3Error::InvalidPart {
            upload_id,
            part_number,
        } => {
            w.put_u8(11);
            w.put_str(upload_id);
            w.put_u32_le(*part_number);
        }
        S3Error::InvalidToken => w.put_u8(12),
        S3Error::EntityTooLarge {
            limit_bytes,
            actual_bytes,
        } => {
            w.put_u8(13);
            w.put_u64_le(*limit_bytes as u64);
            w.put_u64_le(*actual_bytes as u64);
        }
        S3Error::QuotaExceeded(reason) => {
            w.put_u8(14);
            w.put_str(reason);
        }
        S3Error::Wire(err) => {
            w.put_u8(15);
            encode_wire(w, err);
        }
        S3Error::TimedOut { call_id } => {
            w.put_u8(16);
            w.put_u64_le(call_id.0);
        }
        S3Error::Cancelled { call_id } => {
            w.put_u8(17);
            w.put_u64_le(call_id.0);
        }
        S3Error::Transport(msg) => {
            w.put_u8(18);
            w.put_str(msg);
        }
    }
}

fn decode_error(reader: &mut WireReader<'_>) -> Result<S3Error, S3Error> {
    Ok(match reader.get_u8()? {
        1 => S3Error::InvalidBucketName(reader.get_str_capped(CAP_BUCKET)?.to_string()),
        2 => S3Error::InvalidKey(reader.get_str_capped(CAP_KEY)?.to_string()),
        3 => S3Error::BucketAlreadyExists(reader.get_str_capped(CAP_BUCKET)?.to_string()),
        4 => S3Error::NoSuchBucket(reader.get_str_capped(CAP_BUCKET)?.to_string()),
        5 => S3Error::BucketNotEmpty(reader.get_str_capped(CAP_BUCKET)?.to_string()),
        6 => S3Error::NoSuchKey {
            bucket: reader.get_str_capped(CAP_BUCKET)?.to_string(),
            key: reader.get_str_capped(CAP_KEY)?.to_string(),
        },
        7 => S3Error::PreconditionFailed {
            bucket: reader.get_str_capped(CAP_BUCKET)?.to_string(),
            key: reader.get_str_capped(CAP_KEY)?.to_string(),
        },
        8 => S3Error::InvalidRange {
            len: reader.get_u64_le()?,
            start: reader.get_u64_le()?,
            end_inclusive: reader.get_opt(|reader| reader.get_u64_le())?,
        },
        9 => S3Error::NoSuchUpload {
            upload_id: reader.get_str_capped(CAP_UPLOAD)?.to_string(),
        },
        10 => S3Error::InvalidPartNumber(reader.get_u32_le()?),
        11 => S3Error::InvalidPart {
            upload_id: reader.get_str_capped(CAP_UPLOAD)?.to_string(),
            part_number: reader.get_u32_le()?,
        },
        12 => S3Error::InvalidToken,
        13 => S3Error::EntityTooLarge {
            limit_bytes: usize::try_from(reader.get_u64_le()?)
                .map_err(|_| WireError::UnexpectedEof)?,
            actual_bytes: usize::try_from(reader.get_u64_le()?)
                .map_err(|_| WireError::UnexpectedEof)?,
        },
        14 => {
            let reason = reader.get_str_capped(64)?;
            S3Error::QuotaExceeded(quota_static(reason)?)
        }
        15 => S3Error::Wire(decode_wire(reader)?),
        16 => S3Error::TimedOut {
            call_id: xqua_rs::FrameId(reader.get_u64_le()?),
        },
        17 => S3Error::Cancelled {
            call_id: xqua_rs::FrameId(reader.get_u64_le()?),
        },
        18 => S3Error::Transport(reader.get_str_capped(512)?.to_string()),
        tag => return Err(WireError::InvalidTag(tag).into()),
    })
}

fn quota_static(reason: &str) -> Result<&'static str, S3Error> {
    match reason {
        QUOTA_BUCKETS => Ok(QUOTA_BUCKETS),
        QUOTA_OBJECTS => Ok(QUOTA_OBJECTS),
        QUOTA_BYTES => Ok(QUOTA_BYTES),
        QUOTA_UPLOADS => Ok(QUOTA_UPLOADS),
        QUOTA_PARTS => Ok(QUOTA_PARTS),
        _ => Err(WireError::InvalidTag(0).into()),
    }
}

fn encode_wire(w: &mut WireWriter, err: &WireError) {
    match err {
        WireError::UnexpectedEof => w.put_u8(1),
        WireError::InvalidTag(tag) => {
            w.put_u8(2);
            w.put_u8(*tag);
        }
        WireError::InvalidBool(byte) => {
            w.put_u8(3);
            w.put_u8(*byte);
        }
        WireError::InvalidUtf8 => w.put_u8(4),
        WireError::LengthExceedsCap { len, cap } => {
            w.put_u8(5);
            w.put_u64_le(*len as u64);
            w.put_u64_le(*cap as u64);
        }
        WireError::TrailingBytes(n) => {
            w.put_u8(6);
            w.put_u64_le(*n as u64);
        }
    }
}

fn decode_wire(reader: &mut WireReader<'_>) -> Result<WireError, S3Error> {
    Ok(match reader.get_u8()? {
        1 => WireError::UnexpectedEof,
        2 => WireError::InvalidTag(reader.get_u8()?),
        3 => WireError::InvalidBool(reader.get_u8()?),
        4 => WireError::InvalidUtf8,
        5 => WireError::LengthExceedsCap {
            len: usize::try_from(reader.get_u64_le()?).map_err(|_| WireError::UnexpectedEof)?,
            cap: usize::try_from(reader.get_u64_le()?).map_err(|_| WireError::UnexpectedEof)?,
        },
        6 => WireError::TrailingBytes(
            usize::try_from(reader.get_u64_le()?).map_err(|_| WireError::UnexpectedEof)?,
        ),
        tag => return Err(WireError::InvalidTag(tag).into()),
    })
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, task::Waker};

    use xqua_rs::{NetConfig, SimClock, SimRng, SimSeed, default_node_ip};

    use super::*;

    struct Lab {
        net: Arc<SimNetwork>,
        state: Arc<S3ServiceState>,
        server: Arc<S3Server>,
        client: S3Client,
    }

    fn open_lab(config: S3Config) -> Lab {
        let clock = Arc::new(SimClock::new());
        let net = Arc::new(SimNetwork::with_config(
            Arc::clone(&clock),
            SimRng::new(SimSeed(1)),
            NetConfig::default(),
        ));
        net.register_node(&NodeId("n0".into()), default_node_ip(0), 1)
            .unwrap();
        net.register_node(&NodeId("n1".into()), default_node_ip(1), 1)
            .unwrap();
        let state = S3ServiceState::new(config, clock);
        let server = Arc::new(S3Server::bind(&net, "10.0.0.1:9000", Arc::clone(&state)).unwrap());
        let client = S3Client::bind(
            &net,
            "10.0.0.2:0",
            "10.0.0.1:9000".parse::<SocketAddr>().unwrap(),
            Some(5_000_000_000),
        )
        .unwrap();
        Lab {
            net,
            state,
            server,
            client,
        }
    }

    fn drive<T>(lab: &Lab, fut: impl Future<Output = T>) -> T {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut fut = std::pin::pin!(fut);
        for _ in 0..16 {
            if let Poll::Ready(value) = fut.as_mut().poll(&mut cx) {
                return value;
            }
            lab.net.deliver_due();
            loop {
                match lab.server.pump_once() {
                    Ok(true) => continue,
                    Ok(false) => break,
                    Err(err) => panic!("pump {err}"),
                }
            }
            lab.net.deliver_due();
        }
        panic!("rpc did not complete");
    }

    fn put(bucket: &str, key: &str, body: &[u8], condition: PutCondition) -> PutObjectRequest {
        PutObjectRequest {
            bucket: bucket.to_string(),
            key: key.to_string(),
            body: body.to_vec(),
            content_type: None,
            metadata: BTreeMap::new(),
            condition,
        }
    }

    fn assert_conserved(state: &S3ServiceState) {
        let inner = state.lock();
        assert_eq!(inner.used_bytes, accounted(&inner));
    }

    #[test]
    fn etag_is_quoted_hex_and_multipart_has_part_count() {
        let a = compute_s3_etag(b"abc");
        assert_eq!(a, compute_s3_etag(b"abc"));
        assert_ne!(a, compute_s3_etag(b"abd"));
        assert!(a.starts_with('"') && a.ends_with('"') && a.len() == 34);
        let multi = compute_multipart_etag(&[&a, &a]);
        assert!(multi.ends_with("-2\""));
        assert_ne!(S3_RPC_TAG, xqua_rs::RPC_DEFAULT_TAG);
    }

    #[test]
    fn bucket_lifecycle() {
        let lab = open_lab(S3Config::default());
        drive(&lab, lab.client.create_bucket("wal")).unwrap();
        assert!(matches!(
            drive(&lab, lab.client.create_bucket("wal")).unwrap_err(),
            S3Error::BucketAlreadyExists(_)
        ));
        assert!(matches!(
            drive(&lab, lab.client.create_bucket("")).unwrap_err(),
            S3Error::InvalidBucketName(_)
        ));
        assert!(matches!(
            drive(&lab, lab.client.create_bucket("a/b")).unwrap_err(),
            S3Error::InvalidBucketName(_)
        ));
        assert!(matches!(
            drive(&lab, lab.client.delete_bucket("missing")).unwrap_err(),
            S3Error::NoSuchBucket(_)
        ));
        drive(
            &lab,
            lab.client
                .put_object(put("wal", "k", b"v", PutCondition::Unconditional)),
        )
        .unwrap();
        assert!(matches!(
            drive(&lab, lab.client.delete_bucket("wal")).unwrap_err(),
            S3Error::BucketNotEmpty(_)
        ));
        assert!(drive(&lab, lab.client.delete_object("wal", "k")).unwrap());
        drive(&lab, lab.client.delete_bucket("wal")).unwrap();
        assert_eq!(lab.state.bucket_count(), 0);
    }

    #[test]
    fn conditional_put_cas_matrix() {
        let lab = open_lab(S3Config::default());
        drive(&lab, lab.client.create_bucket("wal")).unwrap();
        let first = drive(
            &lab,
            lab.client
                .put_object(put("wal", "seg", b"leader", PutCondition::IfNoneMatchStar)),
        )
        .unwrap();
        assert!(matches!(
            drive(
                &lab,
                lab.client
                    .put_object(put("wal", "seg", b"other", PutCondition::IfNoneMatchStar)),
            )
            .unwrap_err(),
            S3Error::PreconditionFailed { .. }
        ));
        let got = drive(&lab, lab.client.get_object("wal", "seg", None)).unwrap();
        assert_eq!(got.body, b"leader");
        assert!(matches!(
            drive(
                &lab,
                lab.client.put_object(put(
                    "wal",
                    "seg",
                    b"stale",
                    PutCondition::IfMatch("\"nope\"".into())
                )),
            )
            .unwrap_err(),
            S3Error::PreconditionFailed { .. }
        ));
        let replaced = drive(
            &lab,
            lab.client.put_object(put(
                "wal",
                "seg",
                b"fresh",
                PutCondition::IfMatch(first.etag.clone()),
            )),
        )
        .unwrap();
        assert!(matches!(
            drive(
                &lab,
                lab.client.put_object(put(
                    "wal",
                    "seg",
                    b"blocked",
                    PutCondition::IfNoneMatch(replaced.etag.clone()),
                )),
            )
            .unwrap_err(),
            S3Error::PreconditionFailed { .. }
        ));
        drive(
            &lab,
            lab.client.put_object(put(
                "wal",
                "seg",
                b"next",
                PutCondition::IfNoneMatch(first.etag),
            )),
        )
        .unwrap();
        assert_eq!(
            drive(&lab, lab.client.get_object("wal", "seg", None))
                .unwrap()
                .body,
            b"next"
        );
    }

    #[test]
    fn ranges_head_and_idempotent_delete() {
        let lab = open_lab(S3Config::default());
        drive(&lab, lab.client.create_bucket("wal")).unwrap();
        let mut meta = BTreeMap::new();
        meta.insert("role".into(), "seg".into());
        drive(
            &lab,
            lab.client.put_object(PutObjectRequest {
                bucket: "wal".into(),
                key: "blob".into(),
                body: b"abcdefghij".to_vec(),
                content_type: Some("application/octet-stream".into()),
                metadata: meta,
                condition: PutCondition::Unconditional,
            }),
        )
        .unwrap();
        let prefix = drive(
            &lab,
            lab.client.get_object(
                "wal",
                "blob",
                Some(ByteRange {
                    start: 0,
                    end_inclusive: Some(1),
                }),
            ),
        )
        .unwrap();
        assert_eq!(prefix.body, b"ab");
        assert_eq!(prefix.content_length, 2);
        assert_eq!(prefix.total_size, 10);
        let middle = drive(
            &lab,
            lab.client.get_object(
                "wal",
                "blob",
                Some(ByteRange {
                    start: 2,
                    end_inclusive: Some(4),
                }),
            ),
        )
        .unwrap();
        assert_eq!(middle.body, b"cde");
        let suffix = drive(
            &lab,
            lab.client.get_object(
                "wal",
                "blob",
                Some(ByteRange {
                    start: 8,
                    end_inclusive: None,
                }),
            ),
        )
        .unwrap();
        assert_eq!(suffix.body, b"ij");
        assert!(matches!(
            drive(
                &lab,
                lab.client.get_object(
                    "wal",
                    "blob",
                    Some(ByteRange {
                        start: 4,
                        end_inclusive: Some(1)
                    }),
                ),
            )
            .unwrap_err(),
            S3Error::InvalidRange { .. }
        ));
        assert!(matches!(
            drive(
                &lab,
                lab.client.get_object(
                    "wal",
                    "blob",
                    Some(ByteRange {
                        start: 10,
                        end_inclusive: None
                    })
                ),
            )
            .unwrap_err(),
            S3Error::InvalidRange { .. }
        ));
        drive(
            &lab,
            lab.client
                .put_object(put("wal", "empty", b"", PutCondition::Unconditional)),
        )
        .unwrap();
        assert!(matches!(
            drive(
                &lab,
                lab.client.get_object(
                    "wal",
                    "empty",
                    Some(ByteRange {
                        start: 0,
                        end_inclusive: None
                    })
                ),
            )
            .unwrap_err(),
            S3Error::InvalidRange { .. }
        ));
        let head = drive(&lab, lab.client.head_object("wal", "blob")).unwrap();
        assert_eq!(head.content_length, 10);
        assert_eq!(
            head.content_type.as_deref(),
            Some("application/octet-stream")
        );
        assert_eq!(head.metadata.get("role").map(String::as_str), Some("seg"));
        assert!(matches!(
            drive(&lab, lab.client.head_object("wal", "missing")).unwrap_err(),
            S3Error::NoSuchKey { .. }
        ));
        assert!(!drive(&lab, lab.client.delete_object("wal", "missing")).unwrap());
        assert!(drive(&lab, lab.client.delete_object("wal", "blob")).unwrap());
        assert!(!drive(&lab, lab.client.delete_object("wal", "blob")).unwrap());
        assert!(matches!(
            drive(&lab, lab.client.delete_object("nope", "blob")).unwrap_err(),
            S3Error::NoSuchBucket(_)
        ));
    }

    #[test]
    fn list_pages_prefixes_and_tokens() {
        let lab = open_lab(S3Config::default());
        drive(&lab, lab.client.create_bucket("wal")).unwrap();
        for key in ["wal/n0/0001", "wal/n0/0002", "wal/n1/0001", "manifest.bin"] {
            drive(
                &lab,
                lab.client
                    .put_object(put("wal", key, key.as_bytes(), PutCondition::Unconditional)),
            )
            .unwrap();
        }
        let listed = drive(
            &lab,
            lab.client.list_objects_v2(ListObjectsV2Request {
                bucket: "wal".into(),
                prefix: Some("wal/".into()),
                delimiter: Some("/".into()),
                start_after: None,
                continuation_token: None,
                max_keys: None,
            }),
        )
        .unwrap();
        assert!(listed.objects.is_empty());
        assert_eq!(
            listed.common_prefixes,
            vec!["wal/n0/".to_string(), "wal/n1/".to_string()]
        );
        assert!(!listed.is_truncated);

        let mut seen = Vec::new();
        let mut token = None;
        loop {
            let page = drive(
                &lab,
                lab.client.list_objects_v2(ListObjectsV2Request {
                    bucket: "wal".into(),
                    prefix: None,
                    delimiter: None,
                    start_after: None,
                    continuation_token: token.clone(),
                    max_keys: Some(2),
                }),
            )
            .unwrap();
            seen.extend(page.objects.into_iter().map(|obj| obj.key));
            if !page.is_truncated {
                assert!(page.next_continuation_token.is_none());
                break;
            }
            token = page.next_continuation_token;
        }
        assert_eq!(
            seen,
            vec![
                "manifest.bin".to_string(),
                "wal/n0/0001".to_string(),
                "wal/n0/0002".to_string(),
                "wal/n1/0001".to_string(),
            ]
        );
        let after = drive(
            &lab,
            lab.client.list_objects_v2(ListObjectsV2Request {
                bucket: "wal".into(),
                prefix: None,
                delimiter: None,
                start_after: Some("wal/n0/0001".into()),
                continuation_token: None,
                max_keys: None,
            }),
        )
        .unwrap();
        assert_eq!(
            after
                .objects
                .iter()
                .map(|obj| obj.key.as_str())
                .collect::<Vec<_>>(),
            vec!["wal/n0/0002", "wal/n1/0001"]
        );
        assert!(matches!(
            drive(
                &lab,
                lab.client.list_objects_v2(ListObjectsV2Request {
                    bucket: "wal".into(),
                    prefix: None,
                    delimiter: None,
                    start_after: None,
                    continuation_token: Some("nope".into()),
                    max_keys: None,
                }),
            )
            .unwrap_err(),
            S3Error::InvalidToken
        ));
        assert!(matches!(
            drive(
                &lab,
                lab.client.list_objects_v2(ListObjectsV2Request {
                    bucket: "wal".into(),
                    prefix: None,
                    delimiter: None,
                    start_after: None,
                    continuation_token: Some("tok:ff".into()),
                    max_keys: None,
                }),
            )
            .unwrap_err(),
            S3Error::InvalidToken
        ));
        let zero = drive(
            &lab,
            lab.client.list_objects_v2(ListObjectsV2Request {
                bucket: "wal".into(),
                prefix: None,
                delimiter: None,
                start_after: None,
                continuation_token: None,
                max_keys: Some(0),
            }),
        )
        .unwrap();
        assert!(zero.objects.is_empty() && !zero.is_truncated);

        drive(
            &lab,
            lab.client
                .put_object(put("wal", "a/1", b"1", PutCondition::Unconditional)),
        )
        .unwrap();
        drive(
            &lab,
            lab.client
                .put_object(put("wal", "a/2", b"2", PutCondition::Unconditional)),
        )
        .unwrap();
        drive(
            &lab,
            lab.client
                .put_object(put("wal", "b", b"b", PutCondition::Unconditional)),
        )
        .unwrap();
        let mut names = Vec::new();
        let mut token = None;
        loop {
            let page = drive(
                &lab,
                lab.client.list_objects_v2(ListObjectsV2Request {
                    bucket: "wal".into(),
                    prefix: None,
                    delimiter: Some("/".into()),
                    start_after: None,
                    continuation_token: token.clone(),
                    max_keys: Some(1),
                }),
            )
            .unwrap();
            names.extend(page.common_prefixes.iter().cloned());
            names.extend(page.objects.iter().map(|obj| obj.key.clone()));
            if !page.is_truncated {
                break;
            }
            token = page.next_continuation_token;
        }
        let resume: Vec<&str> = names
            .iter()
            .filter(|name| name.starts_with('a') || *name == "b" || name.starts_with('c'))
            .map(String::as_str)
            .collect();
        assert!(resume.contains(&"a/"));
        assert!(resume.contains(&"b"));
        assert_eq!(resume.iter().filter(|name| **name == "a/").count(), 1);
    }

    #[test]
    fn multipart_quota_and_byte_conservation() {
        let config = S3Config {
            max_total_bytes: 64,
            max_object_bytes: 32,
            max_active_uploads: 2,
            max_parts_per_upload: 4,
            ..S3Config::default()
        };
        let lab = open_lab(config);
        drive(&lab, lab.client.create_bucket("wal")).unwrap();
        let id = drive(
            &lab,
            lab.client
                .create_multipart_upload("wal", "snap", None, BTreeMap::new()),
        )
        .unwrap();
        assert_eq!(id, "mp-0000000000000001");
        let etag2 = drive(
            &lab,
            lab.client
                .upload_part("wal", "snap", &id, 2, b"bb".to_vec()),
        )
        .unwrap();
        let etag1 = drive(
            &lab,
            lab.client
                .upload_part("wal", "snap", &id, 1, b"aa".to_vec()),
        )
        .unwrap();
        let etag2b = drive(
            &lab,
            lab.client
                .upload_part("wal", "snap", &id, 2, b"BBB".to_vec()),
        )
        .unwrap();
        assert_ne!(etag2, etag2b);
        assert_eq!(lab.state.used_bytes(), 2 + 3);
        assert!(matches!(
            drive(
                &lab,
                lab.client.complete_multipart_upload(
                    "wal",
                    "snap",
                    &id,
                    vec![CompletedPart {
                        part_number: 2,
                        etag: etag2
                    }],
                    PutCondition::Unconditional,
                ),
            )
            .unwrap_err(),
            S3Error::InvalidPart { .. }
        ));
        assert_eq!(lab.state.active_upload_count(), 1);
        assert!(matches!(
            drive(
                &lab,
                lab.client.complete_multipart_upload(
                    "wal",
                    "snap",
                    &id,
                    vec![
                        CompletedPart {
                            part_number: 2,
                            etag: etag2b.clone()
                        },
                        CompletedPart {
                            part_number: 1,
                            etag: etag1.clone()
                        },
                    ],
                    PutCondition::Unconditional,
                ),
            )
            .unwrap_err(),
            S3Error::InvalidPart { .. }
        ));
        assert_eq!(lab.state.active_upload_count(), 1);
        let done = drive(
            &lab,
            lab.client.complete_multipart_upload(
                "wal",
                "snap",
                &id,
                vec![
                    CompletedPart {
                        part_number: 1,
                        etag: etag1,
                    },
                    CompletedPart {
                        part_number: 2,
                        etag: etag2b,
                    },
                ],
                PutCondition::Unconditional,
            ),
        )
        .unwrap();
        assert!(done.etag.ends_with("-2\""));
        assert_eq!(lab.state.used_bytes(), b"aaBBB".len());
        assert_eq!(lab.state.active_upload_count(), 0);
        let body = drive(&lab, lab.client.get_object("wal", "snap", None)).unwrap();
        assert_eq!(body.body, b"aaBBB");
        drive(
            &lab,
            lab.client
                .put_object(put("wal", "snap", b"z", PutCondition::Unconditional)),
        )
        .unwrap();
        assert_eq!(lab.state.used_bytes(), 1);
        assert!(drive(&lab, lab.client.delete_object("wal", "snap")).unwrap());
        assert_eq!(lab.state.used_bytes(), 0);
        assert_conserved(&lab.state);

        let abort_id = drive(
            &lab,
            lab.client
                .create_multipart_upload("wal", "tmp", None, BTreeMap::new()),
        )
        .unwrap();
        assert_eq!(abort_id, "mp-0000000000000002");
        drive(
            &lab,
            lab.client
                .upload_part("wal", "tmp", &abort_id, 1, b"xxxx".to_vec()),
        )
        .unwrap();
        assert_eq!(lab.state.used_bytes(), 4);
        drive(
            &lab,
            lab.client.abort_multipart_upload("wal", "tmp", &abort_id),
        )
        .unwrap();
        assert_eq!(lab.state.used_bytes(), 0);
        assert_eq!(lab.state.active_upload_count(), 0);
        assert!(matches!(
            drive(
                &lab,
                lab.client
                    .upload_part("wal", "tmp", &abort_id, 1, b"z".to_vec())
            )
            .unwrap_err(),
            S3Error::NoSuchUpload { .. }
        ));
        assert!(matches!(
            drive(
                &lab,
                lab.client
                    .upload_part("wal", "other", &id, 1, b"z".to_vec())
            )
            .unwrap_err(),
            S3Error::NoSuchUpload { .. }
        ));
        assert!(matches!(
            drive(
                &lab,
                lab.client
                    .upload_part("wal", "tmp", "mp-0000000000000002", 0, b"z".to_vec())
            )
            .unwrap_err(),
            S3Error::InvalidPartNumber(0)
        ));

        let held = drive(
            &lab,
            lab.client
                .create_multipart_upload("wal", "q", None, BTreeMap::new()),
        )
        .unwrap();
        drive(
            &lab,
            lab.client.upload_part("wal", "q", &held, 1, vec![1; 40]),
        )
        .unwrap();
        assert!(matches!(
            drive(
                &lab,
                lab.client.upload_part("wal", "q", &held, 2, vec![2; 40])
            )
            .unwrap_err(),
            S3Error::QuotaExceeded(_)
        ));
        assert_eq!(lab.state.used_bytes(), 40);
        assert!(matches!(
            drive(
                &lab,
                lab.client
                    .put_object(put("wal", "big", &[9; 40], PutCondition::Unconditional))
            )
            .unwrap_err(),
            S3Error::EntityTooLarge { .. } | S3Error::QuotaExceeded(_)
        ));
        let tiny = S3Config {
            max_object_bytes: 4,
            ..S3Config::default()
        };
        let small = open_lab(tiny);
        drive(&small, small.client.create_bucket("wal")).unwrap();
        assert!(matches!(
            drive(
                &small,
                small
                    .client
                    .put_object(put("wal", "k", b"12345", PutCondition::Unconditional))
            )
            .unwrap_err(),
            S3Error::EntityTooLarge {
                limit_bytes: 4,
                actual_bytes: 5
            }
        ));
    }

    #[test]
    fn ranged_get_of_multipart_over_wire_cap() {
        let lab = open_lab(S3Config::default());
        drive(&lab, lab.client.create_bucket("wal")).unwrap();
        let id = drive(
            &lab,
            lab.client
                .create_multipart_upload("wal", "big", None, BTreeMap::new()),
        )
        .unwrap();
        let part_len = 5 * 1024 * 1024;
        let mut part_a = vec![0x11; part_len];
        part_a[0] = 0xA1;
        let mut part_b = vec![0x22; part_len];
        part_b[part_len - 1] = 0xB2;
        let etag_a = drive(
            &lab,
            lab.client.upload_part("wal", "big", &id, 1, part_a.clone()),
        )
        .unwrap();
        let etag_b = drive(
            &lab,
            lab.client.upload_part("wal", "big", &id, 2, part_b.clone()),
        )
        .unwrap();
        drive(
            &lab,
            lab.client.complete_multipart_upload(
                "wal",
                "big",
                &id,
                vec![
                    CompletedPart {
                        part_number: 1,
                        etag: etag_a,
                    },
                    CompletedPart {
                        part_number: 2,
                        etag: etag_b,
                    },
                ],
                PutCondition::Unconditional,
            ),
        )
        .unwrap();
        assert_eq!(lab.state.used_bytes(), part_len * 2);
        assert!(matches!(
            drive(&lab, lab.client.get_object("wal", "big", None)).unwrap_err(),
            S3Error::EntityTooLarge { .. }
        ));
        let left = drive(
            &lab,
            lab.client.get_object(
                "wal",
                "big",
                Some(ByteRange {
                    start: 0,
                    end_inclusive: Some((part_len as u64) - 1),
                }),
            ),
        )
        .unwrap();
        assert_eq!(left.body, part_a);
        let right = drive(
            &lab,
            lab.client.get_object(
                "wal",
                "big",
                Some(ByteRange {
                    start: part_len as u64,
                    end_inclusive: None,
                }),
            ),
        )
        .unwrap();
        assert_eq!(right.body, part_b);
        assert_eq!(right.total_size, (part_len * 2) as u64);
    }

    #[test]
    fn upload_seq_survives_wipe_reset_and_abort_on_kill() {
        let clock = Arc::new(SimClock::new());
        let wiped_cfg = S3Config {
            storage_mode: S3StorageMode::WipeOnNodeKill,
            ..S3Config::default()
        };
        let wiped = S3ServiceState::new(wiped_cfg, clock);
        wiped.create_bucket("wal").unwrap();
        let first = wiped
            .create_multipart_upload("wal", "k", None, BTreeMap::new())
            .unwrap();
        assert_eq!(first, "mp-0000000000000001");
        let owner = NodeId("n0".into());
        let mut plugin = S3NodePlugin::new(owner.clone(), Arc::clone(&wiped));
        plugin.on_node_kill(&owner, 1);
        assert_eq!(wiped.bucket_count(), 0);
        assert_eq!(wiped.active_upload_count(), 0);
        assert_eq!(wiped.used_bytes(), 0);
        assert_eq!(wiped.next_upload_seq(), 2);
        assert_eq!(plugin.killed_generation(), Some(1));
        plugin.on_node_kill(&NodeId("n1".into()), 9);
        assert_eq!(wiped.next_upload_seq(), 2);
        wiped.create_bucket("wal").unwrap();
        let second = wiped
            .create_multipart_upload("wal", "k", None, BTreeMap::new())
            .unwrap();
        assert_eq!(second, "mp-0000000000000002");
        plugin.reset_all();
        assert_eq!(wiped.bucket_count(), 0);
        assert_eq!(wiped.next_upload_seq(), 3);
        assert_eq!(wiped.next_version_seq(), 1);

        let durable_clock = Arc::new(SimClock::new());
        let durable = S3ServiceState::new(
            S3Config {
                storage_mode: S3StorageMode::DurableAcrossRestart,
                abort_inflight_multipart_on_kill: true,
                ..S3Config::default()
            },
            durable_clock,
        );
        durable.create_bucket("wal").unwrap();
        durable
            .put_object(put("wal", "kept", b"body", PutCondition::Unconditional))
            .unwrap();
        let upload = durable
            .create_multipart_upload("wal", "live", None, BTreeMap::new())
            .unwrap();
        durable
            .upload_part("wal", "live", &upload, 1, b"part".to_vec())
            .unwrap();
        let before = durable.next_upload_seq();
        let mut plugin = S3NodePlugin::new(owner.clone(), Arc::clone(&durable));
        plugin.on_node_kill(&owner, 4);
        assert_eq!(durable.active_upload_count(), 0);
        assert_eq!(durable.used_bytes(), b"body".len());
        assert_eq!(durable.next_upload_seq(), before);
        assert_eq!(
            durable.get_object("wal", "kept", None).unwrap().body,
            b"body"
        );
        plugin.on_node_restart(&owner, 3);
        assert_eq!(plugin.restart_generation(), Some(3));
        assert_conserved(&durable);
    }
}
