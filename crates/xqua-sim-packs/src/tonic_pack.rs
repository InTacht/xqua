//! Deterministic multiplexed gRPC over `SimEndpoint` (`TONIC_RPC_TAG`).
//! Frames are atomic. Sequence gaps fail the stream. No `unsafe`, no floats, no `HashMap`.

use std::{
    any::Any,
    collections::{BTreeMap, VecDeque},
    fmt,
    future::Future,
    io::{self, ErrorKind},
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use xqua_rs::{
    NodeId, SimEndpoint, SimNetwork, SimPlugin, Tag, ToSimSocketAddrs, sync::CancellationToken,
};

use crate::wire::{WireError, WireReader, WireWriter};

pub const TONIC_RPC_TAG: Tag = 0x5851_5541_4752_5043;
pub const MAX_TONIC_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const TONIC_WIRE_VERSION: u8 = 1;
const MAX_METHOD_PATH_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum GrpcCode {
    Ok = 0,
    Cancelled = 1,
    Unknown = 2,
    InvalidArgument = 3,
    DeadlineExceeded = 4,
    NotFound = 5,
    AlreadyExists = 6,
    PermissionDenied = 7,
    ResourceExhausted = 8,
    FailedPrecondition = 9,
    Aborted = 10,
    OutOfRange = 11,
    Unimplemented = 12,
    Internal = 13,
    Unavailable = 14,
    DataLoss = 15,
    Unauthenticated = 16,
}

impl GrpcCode {
    fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            0 => Self::Ok,
            1 => Self::Cancelled,
            2 => Self::Unknown,
            3 => Self::InvalidArgument,
            4 => Self::DeadlineExceeded,
            5 => Self::NotFound,
            6 => Self::AlreadyExists,
            7 => Self::PermissionDenied,
            8 => Self::ResourceExhausted,
            9 => Self::FailedPrecondition,
            10 => Self::Aborted,
            11 => Self::OutOfRange,
            12 => Self::Unimplemented,
            13 => Self::Internal,
            14 => Self::Unavailable,
            15 => Self::DataLoss,
            16 => Self::Unauthenticated,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrpcStatus {
    pub code: GrpcCode,
    pub message: String,
    pub details: Vec<u8>,
}

impl GrpcStatus {
    pub fn ok() -> Self {
        Self {
            code: GrpcCode::Ok,
            message: String::new(),
            details: Vec::new(),
        }
    }

    pub fn new(code: GrpcCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: Vec::new(),
        }
    }

    pub fn with_details(code: GrpcCode, message: impl Into<String>, details: Vec<u8>) -> Self {
        Self {
            code,
            message: message.into(),
            details,
        }
    }

    pub fn cancelled(message: impl Into<String>) -> Self {
        Self::new(GrpcCode::Cancelled, message)
    }

    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(GrpcCode::InvalidArgument, message)
    }

    pub fn deadline_exceeded(message: impl Into<String>) -> Self {
        Self::new(GrpcCode::DeadlineExceeded, message)
    }

    pub fn unimplemented(message: impl Into<String>) -> Self {
        Self::new(GrpcCode::Unimplemented, message)
    }

    pub fn resource_exhausted(message: impl Into<String>) -> Self {
        Self::new(GrpcCode::ResourceExhausted, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(GrpcCode::Internal, message)
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(GrpcCode::Unavailable, message)
    }
}

impl fmt::Display for GrpcStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} ({}): {}", self.code, self.code as u8, self.message)
    }
}

impl std::error::Error for GrpcStatus {}

pub type GrpcMetadata = BTreeMap<String, String>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrpcRequest<T> {
    pub metadata: GrpcMetadata,
    pub message: T,
    pub remote_addr: Option<SocketAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrpcResponse<T> {
    pub metadata: GrpcMetadata,
    pub message: T,
    pub trailers: GrpcMetadata,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpcCardinality {
    Unary = 0,
    ServerStreaming = 1,
    ClientStreaming = 2,
    BidiStreaming = 3,
}

impl RpcCardinality {
    fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            0 => Self::Unary,
            1 => Self::ServerStreaming,
            2 => Self::ClientStreaming,
            3 => Self::BidiStreaming,
            _ => return None,
        })
    }

    fn client_half_close_on_open(self) -> bool {
        matches!(self, Self::Unary | Self::ServerStreaming)
    }
}

#[derive(Clone, Debug)]
pub struct TonicConfig {
    pub max_message_bytes: usize,
    pub max_concurrent_streams: usize,
    pub max_stream_recv_queue: usize,
    pub max_total_buffered_bytes: usize,
    pub max_metadata_entries: usize,
    pub max_metadata_key_bytes: usize,
    pub max_metadata_val_bytes: usize,
    pub max_status_message_bytes: usize,
    pub max_status_details_bytes: usize,
    pub max_rst_message_bytes: usize,
    pub default_timeout_ns: Option<u64>,
    pub open_idle_ns: u64,
}

impl Default for TonicConfig {
    fn default() -> Self {
        Self {
            max_message_bytes: MAX_TONIC_MESSAGE_BYTES,
            max_concurrent_streams: 256,
            max_stream_recv_queue: 64,
            max_total_buffered_bytes: 32 * 1024 * 1024,
            max_metadata_entries: 64,
            max_metadata_key_bytes: 128,
            max_metadata_val_bytes: 2_048,
            max_status_message_bytes: 4_096,
            max_status_details_bytes: 16_384,
            max_rst_message_bytes: 1_024,
            default_timeout_ns: Some(5_000_000_000),
            open_idle_ns: 5_000_000_000,
        }
    }
}

impl TonicConfig {
    fn normalized(mut self) -> Self {
        if self.max_message_bytes > MAX_TONIC_MESSAGE_BYTES {
            self.max_message_bytes = MAX_TONIC_MESSAGE_BYTES;
        }
        self
    }

    fn cap_status(&self, status: GrpcStatus) -> GrpcStatus {
        if status.message.len() > self.max_status_message_bytes
            || status.details.len() > self.max_status_details_bytes
        {
            GrpcStatus::resource_exhausted("status field exceeds cap")
        } else {
            status
        }
    }

    fn cap_rst(&self, code: GrpcCode, message: String) -> (GrpcCode, String) {
        if message.len() > self.max_rst_message_bytes {
            (
                GrpcCode::ResourceExhausted,
                "rst message exceeds cap".to_string(),
            )
        } else {
            (code, message)
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}

fn map_io(err: io::Error) -> GrpcStatus {
    match err.kind() {
        ErrorKind::BrokenPipe
        | ErrorKind::ConnectionReset
        | ErrorKind::HostUnreachable
        | ErrorKind::NotConnected
        | ErrorKind::AddrNotAvailable => GrpcStatus::unavailable("transport reset"),
        ErrorKind::InvalidData => GrpcStatus::resource_exhausted("frame exceeds cap"),
        _ => GrpcStatus::internal(format!("transport error: {err}")),
    }
}

fn ascii_printable(value: &str) -> bool {
    value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

fn validate_path(path: &str) -> Result<(), GrpcStatus> {
    if path.len() > MAX_METHOD_PATH_BYTES || !path.starts_with('/') || !ascii_printable(path) {
        return Err(GrpcStatus::invalid_argument("invalid method path"));
    }
    let rest = &path[1..];
    match rest.find('/') {
        Some(index) if index > 0 && index + 1 < rest.len() => Ok(()),
        _ => Err(GrpcStatus::invalid_argument("invalid method path")),
    }
}

fn validate_metadata(metadata: &GrpcMetadata, config: &TonicConfig) -> Result<(), GrpcStatus> {
    if metadata.len() > config.max_metadata_entries {
        return Err(GrpcStatus::resource_exhausted("metadata entry cap"));
    }
    for (key, value) in metadata {
        if key.is_empty()
            || key.len() > config.max_metadata_key_bytes
            || !ascii_printable(key)
            || value.len() > config.max_metadata_val_bytes
            || !ascii_printable(value)
        {
            return Err(GrpcStatus::invalid_argument("invalid metadata"));
        }
    }
    Ok(())
}

fn put_metadata(writer: &mut WireWriter, metadata: &GrpcMetadata) {
    let len = u32::try_from(metadata.len()).expect("metadata count fits u32");
    writer.put_u32_le(len);
    for (key, value) in metadata {
        writer.put_str(key);
        writer.put_str(value);
    }
}

fn get_metadata(
    reader: &mut WireReader<'_>,
    _config: &TonicConfig,
) -> Result<GrpcMetadata, WireError> {
    let len = reader.get_u32_le()? as usize;
    if len > 1_024 {
        return Err(WireError::LengthExceedsCap { len, cap: 1_024 });
    }
    let mut metadata = BTreeMap::new();
    for _ in 0..len {
        let key = reader.get_str_capped(8_192)?.to_string();
        let value = reader.get_str_capped(8_192)?.to_string();
        metadata.insert(key, value);
    }
    Ok(metadata)
}

fn put_status(writer: &mut WireWriter, status: &GrpcStatus) {
    writer.put_u8(status.code as u8);
    writer.put_str(&status.message);
    writer.put_bytes(&status.details);
}

fn get_status(reader: &mut WireReader<'_>, config: &TonicConfig) -> Result<GrpcStatus, WireError> {
    let code = GrpcCode::from_u8(reader.get_u8()?).ok_or(WireError::InvalidTag(0))?;
    let message = reader
        .get_str_capped(config.max_status_message_bytes.max(1))?
        .to_string();
    let details = reader
        .get_bytes_capped(config.max_status_details_bytes.max(1))?
        .to_vec();
    Ok(GrpcStatus {
        code,
        message,
        details,
    })
}

enum ClientFrame {
    Open {
        stream_id: u64,
        cardinality: RpcCardinality,
        path: String,
        metadata: GrpcMetadata,
        timeout_ns: Option<u64>,
        initial_message: Option<Vec<u8>>,
        half_close: bool,
    },
    Data {
        stream_id: u64,
        seq: u64,
        payload: Vec<u8>,
    },
    HalfClose {
        stream_id: u64,
        seq: u64,
    },
    RstStream {
        stream_id: u64,
        code: GrpcCode,
        message: String,
    },
}

enum ServerFrame {
    OpenAck {
        stream_id: u64,
        session_epoch: u64,
        initial_metadata: GrpcMetadata,
    },
    Headers {
        stream_id: u64,
        session_epoch: u64,
        seq: u64,
        metadata: GrpcMetadata,
    },
    Data {
        stream_id: u64,
        session_epoch: u64,
        seq: u64,
        payload: Vec<u8>,
    },
    Trailers {
        stream_id: u64,
        session_epoch: u64,
        seq: u64,
        status: GrpcStatus,
        trailers: GrpcMetadata,
    },
    RstStream {
        stream_id: u64,
        session_epoch: u64,
        status: GrpcStatus,
    },
}

fn encode_client(frame: &ClientFrame) -> Vec<u8> {
    let mut writer = WireWriter::new();
    writer.put_u8(TONIC_WIRE_VERSION);
    match frame {
        ClientFrame::Open {
            stream_id,
            cardinality,
            path,
            metadata,
            timeout_ns,
            initial_message,
            half_close,
        } => {
            writer.put_u8(1);
            writer.put_u64_le(*stream_id);
            writer.put_u8(*cardinality as u8);
            writer.put_str(path);
            put_metadata(&mut writer, metadata);
            writer.put_opt(*timeout_ns, |writer, timeout| writer.put_u64_le(timeout));
            writer.put_opt(initial_message.as_deref(), |writer, bytes| {
                writer.put_bytes(bytes)
            });
            writer.put_bool(*half_close);
        }
        ClientFrame::Data {
            stream_id,
            seq,
            payload,
        } => {
            writer.put_u8(2);
            writer.put_u64_le(*stream_id);
            writer.put_u64_le(*seq);
            writer.put_bytes(payload);
        }
        ClientFrame::HalfClose { stream_id, seq } => {
            writer.put_u8(3);
            writer.put_u64_le(*stream_id);
            writer.put_u64_le(*seq);
        }
        ClientFrame::RstStream {
            stream_id,
            code,
            message,
        } => {
            writer.put_u8(4);
            writer.put_u64_le(*stream_id);
            writer.put_u8(*code as u8);
            writer.put_str(message);
        }
    }
    writer.into_vec()
}

fn encode_server(frame: &ServerFrame) -> Vec<u8> {
    let mut writer = WireWriter::new();
    writer.put_u8(TONIC_WIRE_VERSION);
    match frame {
        ServerFrame::OpenAck {
            stream_id,
            session_epoch,
            initial_metadata,
        } => {
            writer.put_u8(1);
            writer.put_u64_le(*stream_id);
            writer.put_u64_le(*session_epoch);
            put_metadata(&mut writer, initial_metadata);
        }
        ServerFrame::Headers {
            stream_id,
            session_epoch,
            seq,
            metadata,
        } => {
            writer.put_u8(2);
            writer.put_u64_le(*stream_id);
            writer.put_u64_le(*session_epoch);
            writer.put_u64_le(*seq);
            put_metadata(&mut writer, metadata);
        }
        ServerFrame::Data {
            stream_id,
            session_epoch,
            seq,
            payload,
        } => {
            writer.put_u8(3);
            writer.put_u64_le(*stream_id);
            writer.put_u64_le(*session_epoch);
            writer.put_u64_le(*seq);
            writer.put_bytes(payload);
        }
        ServerFrame::Trailers {
            stream_id,
            session_epoch,
            seq,
            status,
            trailers,
        } => {
            writer.put_u8(4);
            writer.put_u64_le(*stream_id);
            writer.put_u64_le(*session_epoch);
            writer.put_u64_le(*seq);
            put_status(&mut writer, status);
            put_metadata(&mut writer, trailers);
        }
        ServerFrame::RstStream {
            stream_id,
            session_epoch,
            status,
        } => {
            writer.put_u8(5);
            writer.put_u64_le(*stream_id);
            writer.put_u64_le(*session_epoch);
            put_status(&mut writer, status);
        }
    }
    writer.into_vec()
}

fn decode_client(bytes: &[u8], config: &TonicConfig) -> Result<ClientFrame, GrpcStatus> {
    let mut reader = WireReader::new(bytes);
    if reader.get_u8().map_err(wire_status)? != TONIC_WIRE_VERSION {
        return Err(GrpcStatus::internal("wire decode error: bad version"));
    }
    let kind = reader.get_u8().map_err(wire_status)?;
    let stream_id = reader.get_u64_le().map_err(wire_status)?;
    let frame = match kind {
        1 => {
            let cardinality = RpcCardinality::from_u8(reader.get_u8().map_err(wire_status)?)
                .ok_or_else(|| GrpcStatus::internal("wire decode error: cardinality"))?;
            let path = reader
                .get_str_capped(MAX_METHOD_PATH_BYTES)
                .map_err(wire_status)?
                .to_string();
            let metadata = get_metadata(&mut reader, config).map_err(wire_status)?;
            let timeout_ns = reader
                .get_opt(|reader| reader.get_u64_le())
                .map_err(wire_status)?;
            let initial_message = reader
                .get_opt(|reader| {
                    Ok(reader
                        .get_bytes_capped(config.max_message_bytes.max(1))?
                        .to_vec())
                })
                .map_err(wire_status)?;
            let half_close = reader.get_bool().map_err(wire_status)?;
            ClientFrame::Open {
                stream_id,
                cardinality,
                path,
                metadata,
                timeout_ns,
                initial_message,
                half_close,
            }
        }
        2 => ClientFrame::Data {
            stream_id,
            seq: reader.get_u64_le().map_err(wire_status)?,
            payload: reader
                .get_bytes_capped(config.max_message_bytes.max(1))
                .map_err(wire_status)?
                .to_vec(),
        },
        3 => ClientFrame::HalfClose {
            stream_id,
            seq: reader.get_u64_le().map_err(wire_status)?,
        },
        4 => {
            let code = GrpcCode::from_u8(reader.get_u8().map_err(wire_status)?)
                .ok_or_else(|| GrpcStatus::internal("wire decode error: rst code"))?;
            let message = reader
                .get_str_capped(config.max_rst_message_bytes.max(1))
                .map_err(wire_status)?
                .to_string();
            ClientFrame::RstStream {
                stream_id,
                code,
                message,
            }
        }
        _ => return Err(GrpcStatus::internal("wire decode error: client kind")),
    };
    reader.finish_empty().map_err(wire_status)?;
    Ok(frame)
}

fn decode_server(bytes: &[u8], config: &TonicConfig) -> Result<ServerFrame, GrpcStatus> {
    let mut reader = WireReader::new(bytes);
    if reader.get_u8().map_err(wire_status)? != TONIC_WIRE_VERSION {
        return Err(GrpcStatus::internal("wire decode error: bad version"));
    }
    let kind = reader.get_u8().map_err(wire_status)?;
    let stream_id = reader.get_u64_le().map_err(wire_status)?;
    let session_epoch = reader.get_u64_le().map_err(wire_status)?;
    let frame = match kind {
        1 => ServerFrame::OpenAck {
            stream_id,
            session_epoch,
            initial_metadata: get_metadata(&mut reader, config).map_err(wire_status)?,
        },
        2 => ServerFrame::Headers {
            stream_id,
            session_epoch,
            seq: reader.get_u64_le().map_err(wire_status)?,
            metadata: get_metadata(&mut reader, config).map_err(wire_status)?,
        },
        3 => ServerFrame::Data {
            stream_id,
            session_epoch,
            seq: reader.get_u64_le().map_err(wire_status)?,
            payload: reader
                .get_bytes_capped(config.max_message_bytes.max(1))
                .map_err(wire_status)?
                .to_vec(),
        },
        4 => ServerFrame::Trailers {
            stream_id,
            session_epoch,
            seq: reader.get_u64_le().map_err(wire_status)?,
            status: get_status(&mut reader, config).map_err(wire_status)?,
            trailers: get_metadata(&mut reader, config).map_err(wire_status)?,
        },
        5 => ServerFrame::RstStream {
            stream_id,
            session_epoch,
            status: get_status(&mut reader, config).map_err(wire_status)?,
        },
        _ => return Err(GrpcStatus::internal("wire decode error: server kind")),
    };
    reader.finish_empty().map_err(wire_status)?;
    Ok(frame)
}

fn wire_status(err: WireError) -> GrpcStatus {
    GrpcStatus::internal(format!("wire decode error: {err}"))
}

fn stream_id_of_client(frame: &ClientFrame) -> u64 {
    match frame {
        ClientFrame::Open { stream_id, .. }
        | ClientFrame::Data { stream_id, .. }
        | ClientFrame::HalfClose { stream_id, .. }
        | ClientFrame::RstStream { stream_id, .. } => *stream_id,
    }
}

type BoxFut<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type HandlerFut = Pin<Box<dyn Future<Output = ()> + Send>>;

type UnaryHandler = Arc<
    dyn Fn(GrpcRequest<Vec<u8>>) -> BoxFut<Result<GrpcResponse<Vec<u8>>, GrpcStatus>> + Send + Sync,
>;
type ServerHandler = Arc<
    dyn Fn(GrpcRequest<Vec<u8>>, TonicStreamSender) -> BoxFut<Result<GrpcMetadata, GrpcStatus>>
        + Send
        + Sync,
>;
type ClientHandler = Arc<
    dyn Fn(
            GrpcMetadata,
            Option<SocketAddr>,
            TonicStreaming,
        ) -> BoxFut<Result<GrpcResponse<Vec<u8>>, GrpcStatus>>
        + Send
        + Sync,
>;
type BidiHandler = Arc<
    dyn Fn(
            GrpcMetadata,
            Option<SocketAddr>,
            TonicStreaming,
            TonicStreamSender,
        ) -> BoxFut<Result<GrpcMetadata, GrpcStatus>>
        + Send
        + Sync,
>;

enum RouteHandler {
    Unary(UnaryHandler),
    Server(ServerHandler),
    Client(ClientHandler),
    Bidi(BidiHandler),
}

/// One decoded client `Open` frame handed to the server router.
struct OpenRequest {
    from: SocketAddr,
    stream_id: u64,
    cardinality: RpcCardinality,
    path: String,
    metadata: GrpcMetadata,
    timeout_ns: Option<u64>,
    initial_message: Option<Vec<u8>>,
    half_close: bool,
}

impl Clone for RouteHandler {
    fn clone(&self) -> Self {
        match self {
            Self::Unary(handler) => Self::Unary(Arc::clone(handler)),
            Self::Server(handler) => Self::Server(Arc::clone(handler)),
            Self::Client(handler) => Self::Client(Arc::clone(handler)),
            Self::Bidi(handler) => Self::Bidi(Arc::clone(handler)),
        }
    }
}

pub struct TonicServiceRouter {
    config: TonicConfig,
    handlers: BTreeMap<String, RouteHandler>,
}

impl TonicServiceRouter {
    pub fn new() -> Self {
        Self::with_config(TonicConfig::default())
    }

    pub fn with_config(config: TonicConfig) -> Self {
        Self {
            config: config.normalized(),
            handlers: BTreeMap::new(),
        }
    }

    pub fn config(&self) -> &TonicConfig {
        &self.config
    }

    pub fn add_unary<F>(&mut self, path: &str, handler: F)
    where
        F: Fn(GrpcRequest<Vec<u8>>) -> Result<GrpcResponse<Vec<u8>>, GrpcStatus>
            + Send
            + Sync
            + 'static,
    {
        let handler = Arc::new(handler);
        self.add_unary_async(path, move |request| {
            let handler = Arc::clone(&handler);
            async move { handler(request) }
        });
    }

    pub fn add_unary_async<F, Fut>(&mut self, path: &str, handler: F)
    where
        F: Fn(GrpcRequest<Vec<u8>>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<GrpcResponse<Vec<u8>>, GrpcStatus>> + Send + 'static,
    {
        let handler = Arc::new(handler);
        self.handlers.insert(
            path.to_string(),
            RouteHandler::Unary(Arc::new(move |request| Box::pin(handler(request)))),
        );
    }

    pub fn add_server_streaming<F, Fut>(&mut self, path: &str, handler: F)
    where
        F: Fn(GrpcRequest<Vec<u8>>, TonicStreamSender) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<GrpcMetadata, GrpcStatus>> + Send + 'static,
    {
        let handler = Arc::new(handler);
        self.handlers.insert(
            path.to_string(),
            RouteHandler::Server(Arc::new(move |request, sender| {
                Box::pin(handler(request, sender))
            })),
        );
    }

    pub fn add_client_streaming<F, Fut>(&mut self, path: &str, handler: F)
    where
        F: Fn(GrpcMetadata, Option<SocketAddr>, TonicStreaming) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<GrpcResponse<Vec<u8>>, GrpcStatus>> + Send + 'static,
    {
        let handler = Arc::new(handler);
        self.handlers.insert(
            path.to_string(),
            RouteHandler::Client(Arc::new(move |metadata, remote, inbound| {
                Box::pin(handler(metadata, remote, inbound))
            })),
        );
    }

    pub fn add_bidi_streaming<F, Fut>(&mut self, path: &str, handler: F)
    where
        F: Fn(GrpcMetadata, Option<SocketAddr>, TonicStreaming, TonicStreamSender) -> Fut
            + Send
            + Sync
            + 'static,
        Fut: Future<Output = Result<GrpcMetadata, GrpcStatus>> + Send + 'static,
    {
        let handler = Arc::new(handler);
        self.handlers.insert(
            path.to_string(),
            RouteHandler::Bidi(Arc::new(move |metadata, remote, inbound, sender| {
                Box::pin(handler(metadata, remote, inbound, sender))
            })),
        );
    }
}

impl Default for TonicServiceRouter {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ServerStreamKey {
    client: SocketAddr,
    stream_id: u64,
}

struct Armed {
    due: u64,
    id: u64,
}

struct ServerStream {
    cardinality: RpcCardinality,
    epoch: u64,
    expected_c2s: u64,
    next_s2c: u64,
    headers_sent: bool,
    body_started: bool,
    half_closed: bool,
    saw_c2s: bool,
    idle_cancelled: bool,
    open_idle: Option<Armed>,
    call_deadline: Option<Armed>,
    cancel: CancellationToken,
    inbound: VecDeque<Vec<u8>>,
    inbound_end: Option<Result<(), GrpcStatus>>,
    recv_waker: Option<Waker>,
    buffered: usize,
    finished: bool,
}

struct ServerInner {
    streams: BTreeMap<ServerStreamKey, ServerStream>,
    handlers: BTreeMap<ServerStreamKey, HandlerFut>,
    buffered_bytes: usize,
    serve_waker: Option<Waker>,
    closed: bool,
}

struct ServerWake {
    shared: std::sync::Weak<ServerShared>,
}

impl Wake for ServerWake {
    fn wake(self: Arc<Self>) {
        let Some(shared) = self.shared.upgrade() else {
            return;
        };
        let waker = lock(&shared.inner).serve_waker.take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

struct ServerShared {
    net: Arc<SimNetwork>,
    endpoint: Arc<SimEndpoint>,
    router: Arc<TonicServiceRouter>,
    session_epoch: Arc<AtomicU64>,
    config: TonicConfig,
    owner: NodeId,
    wake: Arc<ServerWake>,
    inner: Mutex<ServerInner>,
}

enum Terminal {
    Trailers(GrpcStatus),
    Rst(GrpcStatus),
    Silent,
}

pub struct TonicServer {
    shared: Arc<ServerShared>,
}

impl fmt::Debug for TonicServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TonicServer")
            .field("local", &self.local_addr().ok())
            .field("streams", &self.active_stream_count())
            .finish()
    }
}

impl TonicServer {
    pub fn bind(
        net: &Arc<SimNetwork>,
        addr: impl ToSimSocketAddrs,
        router: Arc<TonicServiceRouter>,
        session_epoch: Arc<AtomicU64>,
    ) -> io::Result<Self> {
        let endpoint = Arc::new(SimEndpoint::bind(net, addr)?);
        let local = endpoint.local_addr()?;
        let owner = net
            .ip_owner(&local.ip())
            .ok_or_else(|| io::Error::new(ErrorKind::AddrNotAvailable, "bind ip has no owner"))?;
        let config = router.config().clone();
        let shared = Arc::new_cyclic(|weak| ServerShared {
            net: Arc::clone(net),
            endpoint,
            router,
            session_epoch,
            config,
            owner,
            wake: Arc::new(ServerWake {
                shared: weak.clone(),
            }),
            inner: Mutex::new(ServerInner {
                streams: BTreeMap::new(),
                handlers: BTreeMap::new(),
                buffered_bytes: 0,
                serve_waker: None,
                closed: false,
            }),
        });
        Ok(Self { shared })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.shared.endpoint.local_addr()
    }

    pub fn session_epoch(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.shared.session_epoch)
    }

    pub fn active_stream_count(&self) -> usize {
        lock(&self.shared.inner)
            .streams
            .values()
            .filter(|stream| !stream.finished)
            .count()
    }

    pub fn buffered_bytes(&self) -> usize {
        lock(&self.shared.inner).buffered_bytes
    }

    pub fn pump_once(&self) -> io::Result<bool> {
        self.shared.turn()
    }

    pub fn poll_serve(&self, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        if lock(&self.shared.inner).closed {
            return Poll::Ready(Ok(()));
        }
        for _ in 0..64 {
            match self.shared.turn() {
                Ok(true) => continue,
                Ok(false) => break,
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
        if lock(&self.shared.inner).closed {
            return Poll::Ready(Ok(()));
        }
        {
            let mut inner = lock(&self.shared.inner);
            inner.serve_waker = Some(cx.waker().clone());
        }
        let waker = Waker::from(Arc::clone(&self.shared.wake));
        let mut park_cx = Context::from_waker(&waker);
        let mut recv = self.shared.endpoint.recv_tagged(TONIC_RPC_TAG);
        match Pin::new(&mut recv).poll(&mut park_cx) {
            Poll::Ready(Ok(message)) => {
                self.shared.on_datagram(message.from, &message.payload);
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Ready(Err(err)) => {
                self.shared.fail_transport(&err);
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    pub async fn serve(self: Arc<Self>) -> Result<(), io::Error> {
        std::future::poll_fn(|cx| self.poll_serve(cx)).await
    }

    pub fn shutdown_abort(&self) {
        let keys: Vec<ServerStreamKey> = lock(&self.shared.inner).streams.keys().copied().collect();
        for key in keys {
            self.shared.close_stream(key, Terminal::Silent);
        }
        let mut inner = lock(&self.shared.inner);
        inner.handlers.clear();
        inner.buffered_bytes = 0;
        inner.closed = true;
        if let Some(waker) = inner.serve_waker.take() {
            drop(inner);
            waker.wake();
        }
    }
}

impl ServerShared {
    fn turn(&self) -> io::Result<bool> {
        if lock(&self.inner).closed {
            return Err(io::Error::new(ErrorKind::ConnectionReset, "endpoint reset"));
        }
        let mut progress = false;
        progress |= self.drain()?;
        progress |= self.expire();
        progress |= self.poll_handlers();
        Ok(progress)
    }

    fn drain(&self) -> io::Result<bool> {
        let mut progress = false;
        loop {
            match self.endpoint.try_recv_from(TONIC_RPC_TAG) {
                Ok(Some(message)) => {
                    self.on_datagram(message.from, &message.payload);
                    progress = true;
                }
                Ok(None) => return Ok(progress),
                Err(err) => {
                    self.fail_transport(&err);
                    return Err(err);
                }
            }
        }
    }

    fn fail_transport(&self, _err: &io::Error) {
        let keys: Vec<ServerStreamKey> = lock(&self.inner).streams.keys().copied().collect();
        for key in keys {
            self.close_stream(key, Terminal::Silent);
        }
        lock(&self.inner).closed = true;
    }

    fn on_datagram(&self, from: SocketAddr, bytes: &[u8]) {
        let frame = match decode_client(bytes, &self.config) {
            Ok(frame) => frame,
            Err(status) => {
                let _ = status;
                return;
            }
        };
        match frame {
            ClientFrame::Open {
                stream_id,
                cardinality,
                path,
                metadata,
                timeout_ns,
                initial_message,
                half_close,
            } => self.on_open(OpenRequest {
                from,
                stream_id,
                cardinality,
                path,
                metadata,
                timeout_ns,
                initial_message,
                half_close,
            }),
            other => {
                let stream_id = stream_id_of_client(&other);
                let key = ServerStreamKey {
                    client: from,
                    stream_id,
                };
                if !lock(&self.inner).streams.contains_key(&key) {
                    return;
                }
                self.on_client_frame(key, other);
            }
        }
    }

    fn on_open(&self, open: OpenRequest) {
        let OpenRequest {
            from,
            stream_id,
            cardinality,
            path,
            metadata,
            timeout_ns,
            initial_message,
            half_close,
        } = open;
        if let Err(status) =
            validate_path(&path).and_then(|_| validate_metadata(&metadata, &self.config))
        {
            self.reject(from, stream_id, status);
            return;
        }
        if cardinality.client_half_close_on_open() && (!half_close || initial_message.is_none()) {
            self.reject(
                from,
                stream_id,
                GrpcStatus::internal("unary open missing body"),
            );
            return;
        }
        if let Some(message) = &initial_message
            && message.len() > self.config.max_message_bytes
        {
            self.reject(
                from,
                stream_id,
                GrpcStatus::resource_exhausted("message exceeds cap"),
            );
            return;
        }
        let key = ServerStreamKey {
            client: from,
            stream_id,
        };
        if lock(&self.inner).streams.contains_key(&key) {
            self.close_stream(key, Terminal::Silent);
        }
        let active = lock(&self.inner)
            .streams
            .values()
            .filter(|stream| !stream.finished)
            .count();
        if active >= self.config.max_concurrent_streams {
            self.reject(
                from,
                stream_id,
                GrpcStatus::resource_exhausted("max concurrent streams"),
            );
            return;
        }
        let owner = self.owner.clone();
        let epoch = self.session_epoch.load(Ordering::SeqCst);
        let now = self.net.now_ns();
        let cancel = CancellationToken::new();
        let mut stream = ServerStream {
            cardinality,
            epoch,
            expected_c2s: 1,
            next_s2c: 1,
            headers_sent: false,
            body_started: false,
            half_closed: false,
            saw_c2s: false,
            idle_cancelled: false,
            open_idle: None,
            call_deadline: None,
            cancel: cancel.clone(),
            inbound: VecDeque::new(),
            inbound_end: None,
            recv_waker: None,
            buffered: 0,
            finished: false,
        };
        if let Some(message) = initial_message.clone()
            && !cardinality.client_half_close_on_open()
        {
            self.account_add(&mut stream, message.len());
            stream.inbound.push_back(message);
            stream.saw_c2s = true;
        }
        if half_close {
            stream.half_closed = true;
            stream.inbound_end = Some(Ok(()));
            if !cardinality.client_half_close_on_open() {
                stream.saw_c2s = true;
            }
        }
        let idle_due = now.saturating_add(self.config.open_idle_ns);
        let idle_waker = Waker::from(Arc::clone(&self.wake));
        let idle_id = self
            .net
            .arm_deadline(idle_due, Some(owner.clone()), idle_waker);
        stream.open_idle = Some(Armed {
            due: idle_due,
            id: idle_id,
        });
        if let Some(timeout) = timeout_ns {
            let due = now.saturating_add(timeout);
            let waker = Waker::from(Arc::clone(&self.wake));
            let id = self.net.arm_deadline(due, Some(owner), waker);
            stream.call_deadline = Some(Armed { due, id });
        }
        {
            let mut inner = lock(&self.inner);
            inner.buffered_bytes = inner.buffered_bytes.saturating_add(stream.buffered);
            inner.streams.insert(key, stream);
        }
        if self.send_open_ack(from, stream_id, epoch).is_err() {
            self.close_stream(key, Terminal::Silent);
            return;
        }
        if cardinality.client_half_close_on_open() || half_close {
            self.cancel_open_idle(key);
        }
        if !self.router.handlers.contains_key(&path) {
            self.close_stream(
                key,
                Terminal::Trailers(GrpcStatus::unimplemented("unknown method")),
            );
            return;
        }
        let request_message = if cardinality.client_half_close_on_open() {
            initial_message.unwrap_or_default()
        } else {
            Vec::new()
        };
        self.spawn_handler(key, from, path, metadata, request_message, cancel);
    }

    fn account_add(&self, stream: &mut ServerStream, bytes: usize) {
        stream.buffered = stream.buffered.saturating_add(bytes);
    }

    fn spawn_handler(
        &self,
        key: ServerStreamKey,
        from: SocketAddr,
        path: String,
        metadata: GrpcMetadata,
        message: Vec<u8>,
        _cancel: CancellationToken,
    ) {
        let Some(handler) = self.router.handlers.get(&path).cloned() else {
            self.close_stream(
                key,
                Terminal::Trailers(GrpcStatus::unimplemented("unknown method")),
            );
            return;
        };
        let shared = shared_from_wake(self);
        let inbound = TonicStreaming {
            shared: Arc::clone(&shared),
            key,
        };
        let sender = TonicStreamSender {
            shared: Arc::clone(&shared),
            key,
        };
        let user: HandlerFut = match handler {
            RouteHandler::Unary(call) => {
                let request = GrpcRequest {
                    metadata,
                    message,
                    remote_addr: Some(from),
                };
                let fut = call(request);
                Box::pin(async move {
                    let mut guard = ResponseGuard {
                        shared,
                        key,
                        result: None,
                    };
                    guard.result = Some(fut.await);
                })
            }
            RouteHandler::Server(call) => {
                let request = GrpcRequest {
                    metadata,
                    message,
                    remote_addr: Some(from),
                };
                let fut = call(request, sender);
                Box::pin(async move {
                    let mut guard = TrailersGuard {
                        shared,
                        key,
                        result: None,
                    };
                    guard.result = Some(fut.await);
                })
            }
            RouteHandler::Client(call) => {
                let fut = call(metadata, Some(from), inbound);
                Box::pin(async move {
                    let mut guard = ResponseGuard {
                        shared,
                        key,
                        result: None,
                    };
                    guard.result = Some(fut.await);
                })
            }
            RouteHandler::Bidi(call) => {
                let fut = call(metadata, Some(from), inbound, sender);
                Box::pin(async move {
                    let mut guard = TrailersGuard {
                        shared,
                        key,
                        result: None,
                    };
                    guard.result = Some(fut.await);
                })
            }
        };
        lock(&self.inner).handlers.insert(key, user);
    }

    fn on_client_frame(&self, key: ServerStreamKey, frame: ClientFrame) {
        let mut wake = None;
        let mut fatal: Option<GrpcStatus> = None;
        let mut progress = false;
        {
            let mut inner = lock(&self.inner);
            let buffered = inner.buffered_bytes;
            let queue_cap = self.config.max_stream_recv_queue;
            let byte_cap = self.config.max_total_buffered_bytes;
            let message_cap = self.config.max_message_bytes;
            let decided = {
                let Some(stream) = inner.streams.get(&key) else {
                    return;
                };
                if stream.finished {
                    return;
                }
                match &frame {
                    ClientFrame::Data { seq, payload, .. } => {
                        if stream.half_closed {
                            1
                        } else if *seq < stream.expected_c2s {
                            2
                        } else if *seq != stream.expected_c2s {
                            3
                        } else if payload.len() > message_cap
                            || stream.inbound.len() >= queue_cap
                            || buffered.saturating_add(payload.len()) > byte_cap
                        {
                            4
                        } else {
                            0
                        }
                    }
                    _ => 5,
                }
            };
            let Some(stream) = inner.streams.get_mut(&key) else {
                return;
            };
            if stream.finished {
                return;
            }
            match frame {
                ClientFrame::Data { seq, payload, .. } => match decided {
                    1 => fatal = Some(GrpcStatus::internal("data after half close")),
                    2 => return,
                    3 => fatal = Some(GrpcStatus::unavailable("stream frame sequence gap")),
                    4 => fatal = Some(GrpcStatus::resource_exhausted("stream queue")),
                    _ => {
                        let added = payload.len();
                        {
                            stream.expected_c2s = seq.saturating_add(1);
                            stream.saw_c2s = true;
                            progress = true;
                            stream.buffered = stream.buffered.saturating_add(added);
                            stream.inbound.push_back(payload);
                            wake = stream.recv_waker.take();
                        }
                        inner.buffered_bytes = inner.buffered_bytes.saturating_add(added);
                    }
                },
                ClientFrame::HalfClose { seq, .. } => {
                    if stream.half_closed {
                        return;
                    }
                    if seq < stream.expected_c2s {
                        return;
                    }
                    if seq != stream.expected_c2s {
                        fatal = Some(GrpcStatus::unavailable("stream frame sequence gap"));
                    } else {
                        stream.expected_c2s = stream.expected_c2s.saturating_add(1);
                        stream.half_closed = true;
                        stream.saw_c2s = true;
                        progress = true;
                        stream.inbound_end = Some(Ok(()));
                        wake = stream.recv_waker.take();
                    }
                }
                ClientFrame::RstStream { code, message, .. } => {
                    fatal = Some(GrpcStatus::new(code, message));
                }
                ClientFrame::Open { .. } => return,
            }
        }
        if progress {
            self.cancel_open_idle(key);
        }
        if let Some(waker) = wake {
            waker.wake();
        }
        if let Some(status) = fatal {
            let terminal = if status.code == GrpcCode::Cancelled {
                Terminal::Silent
            } else {
                Terminal::Rst(status)
            };
            let token_cancel = matches!(terminal, Terminal::Silent);
            if token_cancel && let Some(stream) = lock(&self.inner).streams.get(&key) {
                stream.cancel.cancel();
            }
            self.close_stream(key, terminal);
        }
    }

    fn cancel_open_idle(&self, key: ServerStreamKey) {
        let armed = {
            let mut inner = lock(&self.inner);
            let Some(stream) = inner.streams.get_mut(&key) else {
                return;
            };
            if stream.idle_cancelled {
                return;
            }
            stream.idle_cancelled = true;
            stream.open_idle.take()
        };
        if let Some(armed) = armed {
            self.net.cancel_deadline(armed.due, armed.id);
        }
    }

    fn expire(&self) -> bool {
        let now = self.net.now_ns();
        let due: Vec<(ServerStreamKey, Terminal)> = {
            let inner = lock(&self.inner);
            inner
                .streams
                .iter()
                .filter_map(|(key, stream)| {
                    if stream.finished {
                        return None;
                    }
                    if stream
                        .call_deadline
                        .as_ref()
                        .is_some_and(|armed| now >= armed.due)
                    {
                        return Some((
                            *key,
                            Terminal::Trailers(GrpcStatus::deadline_exceeded("deadline exceeded")),
                        ));
                    }
                    let idle_due = stream
                        .open_idle
                        .as_ref()
                        .is_some_and(|armed| now >= armed.due);
                    let stall = matches!(
                        stream.cardinality,
                        RpcCardinality::ClientStreaming | RpcCardinality::BidiStreaming
                    ) && !stream.saw_c2s
                        && !stream.idle_cancelled;
                    if idle_due && stall {
                        return Some((
                            *key,
                            Terminal::Rst(GrpcStatus::cancelled("open idle eviction")),
                        ));
                    }
                    None
                })
                .collect()
        };
        let hit = !due.is_empty();
        for (key, terminal) in due {
            self.close_stream(key, terminal);
        }
        hit
    }

    fn poll_handlers(&self) -> bool {
        let keys: Vec<ServerStreamKey> = lock(&self.inner).handlers.keys().copied().collect();
        let mut progress = false;
        for key in keys {
            let Some(mut handler) = lock(&self.inner).handlers.remove(&key) else {
                continue;
            };
            let waker = handler_waker(self, key);
            let mut cx = Context::from_waker(&waker);
            match handler.as_mut().poll(&mut cx) {
                Poll::Ready(()) => progress = true,
                Poll::Pending => {
                    let mut inner = lock(&self.inner);
                    let alive = inner
                        .streams
                        .get(&key)
                        .is_some_and(|stream| !stream.finished);
                    if alive {
                        inner.handlers.insert(key, handler);
                    }
                }
            }
        }
        progress
    }

    fn reject(&self, to: SocketAddr, stream_id: u64, status: GrpcStatus) {
        let epoch = self.session_epoch.load(Ordering::SeqCst);
        let status = self.config.cap_status(status);
        let _ = self.write(
            to,
            &ServerFrame::OpenAck {
                stream_id,
                session_epoch: epoch,
                initial_metadata: BTreeMap::new(),
            },
        );
        let _ = self.write(
            to,
            &ServerFrame::Trailers {
                stream_id,
                session_epoch: epoch,
                seq: 1,
                status,
                trailers: BTreeMap::new(),
            },
        );
    }

    fn send_open_ack(&self, to: SocketAddr, stream_id: u64, epoch: u64) -> Result<(), GrpcStatus> {
        self.write(
            to,
            &ServerFrame::OpenAck {
                stream_id,
                session_epoch: epoch,
                initial_metadata: BTreeMap::new(),
            },
        )
    }

    fn write(&self, to: SocketAddr, frame: &ServerFrame) -> Result<(), GrpcStatus> {
        let bytes = encode_server(frame);
        self.endpoint
            .send_to(to, TONIC_RPC_TAG, &bytes)
            .map_err(map_io)
    }

    fn close_stream(&self, key: ServerStreamKey, terminal: Terminal) {
        let taken = {
            let mut inner = lock(&self.inner);
            let Some(mut stream) = inner.streams.remove(&key) else {
                return;
            };
            stream.finished = true;
            stream.cancel.cancel();
            inner.buffered_bytes = inner.buffered_bytes.saturating_sub(stream.buffered);
            let handler = inner.handlers.remove(&key);
            let waker = stream.recv_waker.take();
            (stream, handler, waker)
        };
        let (stream, handler, waker) = taken;
        if let Some(armed) = stream.open_idle {
            self.net.cancel_deadline(armed.due, armed.id);
        }
        if let Some(armed) = stream.call_deadline {
            self.net.cancel_deadline(armed.due, armed.id);
        }
        if let Some(waker) = waker {
            waker.wake();
        }
        match terminal {
            Terminal::Silent => {}
            Terminal::Trailers(status) => {
                let status = self.config.cap_status(status);
                let _ = self.write(
                    key.client,
                    &ServerFrame::Trailers {
                        stream_id: key.stream_id,
                        session_epoch: stream.epoch,
                        seq: stream.next_s2c,
                        status,
                        trailers: BTreeMap::new(),
                    },
                );
            }
            Terminal::Rst(status) => {
                let status = self.config.cap_status(status);
                let _ = self.write(
                    key.client,
                    &ServerFrame::RstStream {
                        stream_id: key.stream_id,
                        session_epoch: stream.epoch,
                        status,
                    },
                );
            }
        }
        drop(handler);
    }

    fn finish_response(
        &self,
        key: ServerStreamKey,
        result: Result<GrpcResponse<Vec<u8>>, GrpcStatus>,
    ) {
        let extracted = {
            let mut inner = lock(&self.inner);
            let pulled = {
                let Some(stream) = inner.streams.get_mut(&key) else {
                    return;
                };
                if stream.finished {
                    return;
                }
                stream.finished = true;
                let idle = stream.open_idle.take();
                let call = stream.call_deadline.take();
                let cancel = stream.cancel.clone();
                let buffered = stream.buffered;
                stream.buffered = 0;
                (
                    stream.epoch,
                    stream.next_s2c,
                    stream.headers_sent,
                    stream.body_started,
                    idle,
                    call,
                    cancel,
                    buffered,
                )
            };
            inner.buffered_bytes = inner.buffered_bytes.saturating_sub(pulled.7);
            inner.streams.remove(&key);
            pulled
        };
        let (epoch, mut seq, headers_sent, body_started, idle, call, cancel, _) = extracted;
        cancel.cancel();
        if let Some(armed) = idle {
            self.net.cancel_deadline(armed.due, armed.id);
        }
        if let Some(armed) = call {
            self.net.cancel_deadline(armed.due, armed.id);
        }
        match result {
            Ok(response) => {
                if body_started {
                    let _ = self.write(
                        key.client,
                        &ServerFrame::Trailers {
                            stream_id: key.stream_id,
                            session_epoch: epoch,
                            seq,
                            status: GrpcStatus::internal(
                                "handler finished without a single response",
                            ),
                            trailers: BTreeMap::new(),
                        },
                    );
                    return;
                }
                if !response.metadata.is_empty() && !headers_sent {
                    if validate_metadata(&response.metadata, &self.config).is_err() {
                        let _ = self.write(
                            key.client,
                            &ServerFrame::Trailers {
                                stream_id: key.stream_id,
                                session_epoch: epoch,
                                seq,
                                status: GrpcStatus::invalid_argument("invalid metadata"),
                                trailers: BTreeMap::new(),
                            },
                        );
                        return;
                    }
                    let _ = self.write(
                        key.client,
                        &ServerFrame::Headers {
                            stream_id: key.stream_id,
                            session_epoch: epoch,
                            seq,
                            metadata: response.metadata,
                        },
                    );
                    seq = seq.saturating_add(1);
                }
                if response.message.len() > self.config.max_message_bytes {
                    let _ = self.write(
                        key.client,
                        &ServerFrame::Trailers {
                            stream_id: key.stream_id,
                            session_epoch: epoch,
                            seq,
                            status: GrpcStatus::resource_exhausted("message exceeds cap"),
                            trailers: BTreeMap::new(),
                        },
                    );
                    return;
                }
                if self
                    .write(
                        key.client,
                        &ServerFrame::Data {
                            stream_id: key.stream_id,
                            session_epoch: epoch,
                            seq,
                            payload: response.message,
                        },
                    )
                    .is_err()
                {
                    return;
                }
                seq = seq.saturating_add(1);
                let status = GrpcStatus::ok();
                let trailers = if validate_metadata(&response.trailers, &self.config).is_ok() {
                    response.trailers
                } else {
                    BTreeMap::new()
                };
                let _ = self.write(
                    key.client,
                    &ServerFrame::Trailers {
                        stream_id: key.stream_id,
                        session_epoch: epoch,
                        seq,
                        status,
                        trailers,
                    },
                );
            }
            Err(status) => {
                let status = self.config.cap_status(status);
                let _ = self.write(
                    key.client,
                    &ServerFrame::Trailers {
                        stream_id: key.stream_id,
                        session_epoch: epoch,
                        seq,
                        status,
                        trailers: BTreeMap::new(),
                    },
                );
            }
        }
    }

    fn finish_trailers(&self, key: ServerStreamKey, result: Result<GrpcMetadata, GrpcStatus>) {
        let extracted = {
            let mut inner = lock(&self.inner);
            let pulled = {
                let Some(stream) = inner.streams.get_mut(&key) else {
                    return;
                };
                if stream.finished {
                    return;
                }
                stream.finished = true;
                let idle = stream.open_idle.take();
                let call = stream.call_deadline.take();
                let cancel = stream.cancel.clone();
                let buffered = stream.buffered;
                stream.buffered = 0;
                (stream.epoch, stream.next_s2c, idle, call, cancel, buffered)
            };
            inner.buffered_bytes = inner.buffered_bytes.saturating_sub(pulled.5);
            inner.streams.remove(&key);
            pulled
        };
        let (epoch, seq, idle, call, cancel, _) = extracted;
        cancel.cancel();
        if let Some(armed) = idle {
            self.net.cancel_deadline(armed.due, armed.id);
        }
        if let Some(armed) = call {
            self.net.cancel_deadline(armed.due, armed.id);
        }
        match result {
            Ok(trailers) => {
                let trailers = if validate_metadata(&trailers, &self.config).is_ok() {
                    trailers
                } else {
                    BTreeMap::new()
                };
                let _ = self.write(
                    key.client,
                    &ServerFrame::Trailers {
                        stream_id: key.stream_id,
                        session_epoch: epoch,
                        seq,
                        status: GrpcStatus::ok(),
                        trailers,
                    },
                );
            }
            Err(status) => {
                let status = self.config.cap_status(status);
                let _ = self.write(
                    key.client,
                    &ServerFrame::Trailers {
                        stream_id: key.stream_id,
                        session_epoch: epoch,
                        seq,
                        status,
                        trailers: BTreeMap::new(),
                    },
                );
            }
        }
    }

    fn send_headers(&self, key: ServerStreamKey, metadata: GrpcMetadata) -> Result<(), GrpcStatus> {
        if metadata.is_empty() {
            let inner = lock(&self.inner);
            let Some(stream) = inner.streams.get(&key) else {
                return Err(GrpcStatus::cancelled("stream closed"));
            };
            if stream.finished {
                return Err(GrpcStatus::cancelled("stream closed"));
            }
            if stream.headers_sent || stream.body_started {
                return Err(GrpcStatus::internal("initial metadata is one-shot"));
            }
            return Ok(());
        }
        validate_metadata(&metadata, &self.config)?;
        let (to, epoch, seq) = {
            let mut inner = lock(&self.inner);
            let Some(stream) = inner.streams.get_mut(&key) else {
                return Err(GrpcStatus::cancelled("stream closed"));
            };
            if stream.finished {
                return Err(GrpcStatus::cancelled("stream closed"));
            }
            if stream.headers_sent || stream.body_started {
                return Err(GrpcStatus::internal("initial metadata is one-shot"));
            }
            let seq = stream.next_s2c;
            stream.next_s2c = seq.saturating_add(1);
            stream.headers_sent = true;
            (key.client, stream.epoch, seq)
        };
        self.cancel_open_idle(key);
        self.write(
            key.client,
            &ServerFrame::Headers {
                stream_id: key.stream_id,
                session_epoch: epoch,
                seq,
                metadata,
            },
        )
        .map(|_| ())
        .inspect_err(|_| {
            let _ = to;
        })
    }

    fn send_data(&self, key: ServerStreamKey, payload: Vec<u8>) -> Result<(), GrpcStatus> {
        if payload.len() > self.config.max_message_bytes {
            self.close_stream(
                key,
                Terminal::Rst(GrpcStatus::resource_exhausted("message exceeds cap")),
            );
            return Err(GrpcStatus::resource_exhausted("message exceeds cap"));
        }
        let (epoch, seq) = {
            let mut inner = lock(&self.inner);
            let Some(stream) = inner.streams.get_mut(&key) else {
                return Err(GrpcStatus::cancelled("stream closed"));
            };
            if stream.finished {
                return Err(GrpcStatus::cancelled("stream closed"));
            }
            let seq = stream.next_s2c;
            stream.next_s2c = seq.saturating_add(1);
            stream.body_started = true;
            (stream.epoch, seq)
        };
        self.cancel_open_idle(key);
        self.write(
            key.client,
            &ServerFrame::Data {
                stream_id: key.stream_id,
                session_epoch: epoch,
                seq,
                payload,
            },
        )
    }

    fn on_sender_drop(&self, _key: ServerStreamKey) {}

    fn poll_inbound(
        &self,
        key: ServerStreamKey,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Vec<u8>>, GrpcStatus>> {
        let mut inner = lock(&self.inner);
        let Some(stream) = inner.streams.get_mut(&key) else {
            return Poll::Ready(Err(GrpcStatus::cancelled("stream closed")));
        };
        if let Some(message) = stream.inbound.pop_front() {
            stream.buffered = stream.buffered.saturating_sub(message.len());
            inner.buffered_bytes = inner.buffered_bytes.saturating_sub(message.len());
            return Poll::Ready(Ok(Some(message)));
        }
        if let Some(end) = stream.inbound_end.clone() {
            return Poll::Ready(match end {
                Ok(()) => Ok(None),
                Err(status) => Err(status),
            });
        }
        if stream.cancel.is_cancelled() || stream.finished {
            return Poll::Ready(Err(GrpcStatus::cancelled("stream closed")));
        }
        stream.recv_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn cancel_token(&self, key: ServerStreamKey) -> CancellationToken {
        lock(&self.inner)
            .streams
            .get(&key)
            .map(|stream| stream.cancel.clone())
            .unwrap_or_default()
    }
}

fn handler_waker(shared: &ServerShared, key: ServerStreamKey) -> Waker {
    Waker::from(Arc::new(HandlerWake {
        shared: Arc::downgrade(&shared_from_wake(shared)),
        key,
    }))
}

fn shared_from_wake(shared: &ServerShared) -> Arc<ServerShared> {
    // ServerWake.shared is the weak created by Arc::new_cyclic. Upgrade fails only
    // during drop. The strong Arc is the allocation we are inside, so we recover it
    // by cloning a temporary strong pointer stored... we cannot. Use the wake weak
    // after the Arc is live: `shared.wake.shared.upgrade()`.
    shared.wake.shared.upgrade().expect("server arc live")
}

struct HandlerWake {
    shared: std::sync::Weak<ServerShared>,
    key: ServerStreamKey,
}

impl Wake for HandlerWake {
    fn wake(self: Arc<Self>) {
        let Some(shared) = self.shared.upgrade() else {
            return;
        };
        let waker = {
            let mut inner = lock(&shared.inner);
            let _ = self.key;
            inner.serve_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

struct ResponseGuard {
    shared: Arc<ServerShared>,
    key: ServerStreamKey,
    result: Option<Result<GrpcResponse<Vec<u8>>, GrpcStatus>>,
}

impl Drop for ResponseGuard {
    fn drop(&mut self) {
        let result = self.result.take().unwrap_or_else(|| {
            Err(GrpcStatus::internal(
                "handler dropped stream without terminal status",
            ))
        });
        if lock(&self.shared.inner).streams.contains_key(&self.key) {
            self.shared.finish_response(self.key, result);
        }
    }
}

struct TrailersGuard {
    shared: Arc<ServerShared>,
    key: ServerStreamKey,
    result: Option<Result<GrpcMetadata, GrpcStatus>>,
}

impl Drop for TrailersGuard {
    fn drop(&mut self) {
        let result = self.result.take().unwrap_or_else(|| {
            Err(GrpcStatus::internal(
                "handler dropped stream without terminal status",
            ))
        });
        if lock(&self.shared.inner).streams.contains_key(&self.key) {
            self.shared.finish_trailers(self.key, result);
        }
    }
}

pub struct TonicStreamSender {
    shared: Arc<ServerShared>,
    key: ServerStreamKey,
}

impl TonicStreamSender {
    pub fn send_initial_metadata(&self, metadata: GrpcMetadata) -> Result<(), GrpcStatus> {
        self.shared.send_headers(self.key, metadata)
    }

    pub fn send(&self, payload: Vec<u8>) -> Result<(), GrpcStatus> {
        self.shared.send_data(self.key, payload)
    }
}

impl Drop for TonicStreamSender {
    fn drop(&mut self) {
        self.shared.on_sender_drop(self.key);
    }
}

pub struct TonicStreaming {
    shared: Arc<ServerShared>,
    key: ServerStreamKey,
}

impl TonicStreaming {
    pub fn cancel_token(&self) -> CancellationToken {
        self.shared.cancel_token(self.key)
    }

    pub async fn next_message(&mut self) -> Result<Option<Vec<u8>>, GrpcStatus> {
        std::future::poll_fn(|cx| self.shared.poll_inbound(self.key, cx)).await
    }
}

enum PendingOut {
    Data { seq: u64, payload: Vec<u8> },
    HalfClose { seq: u64 },
}

struct ClientSlot {
    peer: Option<SocketAddr>,
    epoch: Option<u64>,
    expected_s2c: u64,
    next_c2s: u64,
    pending: VecDeque<PendingOut>,
    messages: VecDeque<Vec<u8>>,
    metadata: Option<GrpcMetadata>,
    trailers: Option<GrpcMetadata>,
    terminal: Option<Result<(), GrpcStatus>>,
    recv_waker: Option<Waker>,
    deadline: Option<Armed>,
    half_closed: bool,
    aborted: bool,
    buffered: usize,
    headers_seen: bool,
    body_started: bool,
}

struct ClientState {
    streams: BTreeMap<u64, ClientSlot>,
    buffered_bytes: usize,
}

struct MuxWake {
    inner: std::sync::Weak<ChannelInner>,
}

impl Wake for MuxWake {
    fn wake(self: Arc<Self>) {
        let Some(inner) = self.inner.upgrade() else {
            return;
        };
        let wakers = {
            let mut state = lock(&inner.state);
            let mut out = Vec::new();
            for slot in state.streams.values_mut() {
                if let Some(waker) = slot.recv_waker.take() {
                    out.push(waker);
                }
            }
            out
        };
        for waker in wakers {
            waker.wake();
        }
    }
}

struct DeadlineWake {
    inner: std::sync::Weak<ChannelInner>,
    id: u64,
}

impl Wake for DeadlineWake {
    fn wake(self: Arc<Self>) {
        let Some(inner) = self.inner.upgrade() else {
            return;
        };
        let waker = lock(&inner.state)
            .streams
            .get_mut(&self.id)
            .and_then(|slot| slot.recv_waker.take());
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

struct ChannelInner {
    net: Arc<SimNetwork>,
    endpoint: Arc<SimEndpoint>,
    target: SocketAddr,
    config: TonicConfig,
    next_id: AtomicU64,
    self_weak: std::sync::Weak<ChannelInner>,
    wake: Arc<MuxWake>,
    state: Mutex<ClientState>,
}

enum Pull {
    Item {
        bytes: Vec<u8>,
        metadata: Option<GrpcMetadata>,
    },
    End {
        metadata: GrpcMetadata,
        trailers: GrpcMetadata,
    },
}

impl ChannelInner {
    fn pump(&self) {
        loop {
            match self.endpoint.try_recv_from(TONIC_RPC_TAG) {
                Ok(Some(message)) => self.on_server(message.from, &message.payload),
                Ok(None) => break,
                Err(_) => {
                    self.fail_all(GrpcStatus::unavailable("transport reset"));
                    break;
                }
            }
        }
    }

    fn park(&self) {
        let waker = Waker::from(Arc::clone(&self.wake));
        let mut cx = Context::from_waker(&waker);
        let mut recv = self.endpoint.recv_tagged(TONIC_RPC_TAG);
        match Pin::new(&mut recv).poll(&mut cx) {
            Poll::Ready(Ok(message)) => self.on_server(message.from, &message.payload),
            Poll::Ready(Err(_)) => self.fail_all(GrpcStatus::unavailable("transport reset")),
            Poll::Pending => {}
        }
    }

    fn fail_all(&self, status: GrpcStatus) {
        let ids: Vec<u64> = lock(&self.state).streams.keys().copied().collect();
        for id in ids {
            self.fail_id(id, status.clone(), false);
        }
    }

    fn open(
        &self,
        cardinality: RpcCardinality,
        path: &str,
        metadata: GrpcMetadata,
        initial: Option<Vec<u8>>,
        half_close: bool,
        timeout_ns: Option<u64>,
    ) -> Result<u64, GrpcStatus> {
        validate_path(path)?;
        validate_metadata(&metadata, &self.config)?;
        if let Some(message) = &initial
            && message.len() > self.config.max_message_bytes
        {
            return Err(GrpcStatus::resource_exhausted("message exceeds cap"));
        }
        let local = self.endpoint.local_addr().map_err(map_io)?;
        let owner = self
            .net
            .ip_owner(&local.ip())
            .ok_or_else(|| GrpcStatus::unavailable("transport reset"))?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        {
            let state = lock(&self.state);
            let active = state
                .streams
                .values()
                .filter(|slot| slot.terminal.is_none())
                .count();
            if active >= self.config.max_concurrent_streams {
                return Err(GrpcStatus::resource_exhausted("max concurrent streams"));
            }
        }
        let mut slot = ClientSlot {
            peer: None,
            epoch: None,
            expected_s2c: 0,
            next_c2s: 1,
            pending: VecDeque::new(),
            messages: VecDeque::new(),
            metadata: None,
            trailers: None,
            terminal: None,
            recv_waker: None,
            deadline: None,
            half_closed: false,
            aborted: false,
            buffered: 0,
            headers_seen: false,
            body_started: false,
        };
        if let Some(timeout) = timeout_ns {
            let due = self.net.now_ns().saturating_add(timeout);
            let waker = Waker::from(Arc::new(DeadlineWake {
                inner: self.self_weak.clone(),
                id,
            }));
            let timer = self.net.arm_deadline(due, Some(owner), waker);
            slot.deadline = Some(Armed { due, id: timer });
        }
        lock(&self.state).streams.insert(id, slot);
        let frame = ClientFrame::Open {
            stream_id: id,
            cardinality,
            path: path.to_string(),
            metadata,
            timeout_ns,
            initial_message: initial,
            half_close,
        };
        if let Err(status) = self.write_client(self.target, &frame) {
            self.fail_id(id, status.clone(), false);
            lock(&self.state).streams.remove(&id);
            return Err(status);
        }
        Ok(id)
    }

    fn write_client(&self, to: SocketAddr, frame: &ClientFrame) -> Result<(), GrpcStatus> {
        let bytes = encode_client(frame);
        self.endpoint
            .send_to(to, TONIC_RPC_TAG, &bytes)
            .map_err(map_io)
    }

    fn on_server(&self, from: SocketAddr, bytes: &[u8]) {
        let frame = match decode_server(bytes, &self.config) {
            Ok(frame) => frame,
            Err(status) => {
                let _ = status;
                return;
            }
        };
        let stream_id = match &frame {
            ServerFrame::OpenAck { stream_id, .. }
            | ServerFrame::Headers { stream_id, .. }
            | ServerFrame::Data { stream_id, .. }
            | ServerFrame::Trailers { stream_id, .. }
            | ServerFrame::RstStream { stream_id, .. } => *stream_id,
        };
        if !lock(&self.state).streams.contains_key(&stream_id) {
            return;
        }
        match frame {
            ServerFrame::OpenAck { session_epoch, .. } => {
                self.on_open_ack(stream_id, from, session_epoch)
            }
            ServerFrame::Headers {
                session_epoch,
                seq,
                metadata,
                ..
            } => {
                self.on_headers(stream_id, session_epoch, seq, metadata);
            }
            ServerFrame::Data {
                session_epoch,
                seq,
                payload,
                ..
            } => {
                self.on_data(stream_id, session_epoch, seq, payload);
            }
            ServerFrame::Trailers {
                session_epoch,
                seq,
                status,
                trailers,
                ..
            } => {
                self.on_trailers(stream_id, session_epoch, seq, status, trailers);
            }
            ServerFrame::RstStream {
                session_epoch,
                status,
                ..
            } => {
                self.on_rst(stream_id, session_epoch, status);
            }
        }
    }

    fn epoch_ok(slot: &ClientSlot, epoch: u64) -> bool {
        match slot.epoch {
            Some(recorded) => recorded == epoch,
            None => false,
        }
    }

    fn on_open_ack(&self, id: u64, from: SocketAddr, epoch: u64) {
        let flush = {
            let mut state = lock(&self.state);
            let pulled = {
                let Some(slot) = state.streams.get_mut(&id) else {
                    return;
                };
                if slot.terminal.is_some() || slot.epoch.is_some() {
                    return;
                }
                slot.peer = Some(from);
                slot.epoch = Some(epoch);
                slot.expected_s2c = 1;
                let frames: Vec<PendingOut> = slot.pending.drain(..).collect();
                let buffered = slot.buffered;
                slot.buffered = 0;
                let waker = slot.recv_waker.take();
                (frames, buffered, waker)
            };
            state.buffered_bytes = state.buffered_bytes.saturating_sub(pulled.1);
            (from, pulled.0, pulled.2)
        };
        let (peer, frames, waker) = flush;
        for frame in frames {
            if let Err(status) = self.write_pending(peer, id, &frame) {
                self.fail_id(id, status, true);
                return;
            }
        }
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn on_headers(&self, id: u64, epoch: u64, seq: u64, metadata: GrpcMetadata) {
        let mut wake = None;
        let mut fatal = None;
        {
            let mut state = lock(&self.state);
            let Some(slot) = state.streams.get_mut(&id) else {
                return;
            };
            if slot.terminal.is_some() || !Self::epoch_ok(slot, epoch) {
                return;
            }
            if seq < slot.expected_s2c {
                return;
            }
            if seq != slot.expected_s2c || slot.headers_seen || slot.body_started {
                fatal = Some(GrpcStatus::internal("initial metadata is one-shot"));
            } else {
                slot.expected_s2c = slot.expected_s2c.saturating_add(1);
                slot.headers_seen = true;
                slot.metadata = Some(metadata);
                wake = slot.recv_waker.take();
            }
        }
        if let Some(waker) = wake {
            waker.wake();
        }
        if let Some(status) = fatal {
            self.fail_id(id, status, true);
        }
    }

    fn on_data(&self, id: u64, epoch: u64, seq: u64, payload: Vec<u8>) {
        let mut wake = None;
        let mut fatal = None;
        {
            let mut state = lock(&self.state);
            let buffered = state.buffered_bytes;
            let added = payload.len();
            let decision = {
                let Some(slot) = state.streams.get(&id) else {
                    return;
                };
                if slot.terminal.is_some() || !Self::epoch_ok(slot, epoch) {
                    return;
                }
                if seq < slot.expected_s2c {
                    return;
                }
                if seq != slot.expected_s2c {
                    1
                } else if slot.messages.len() >= self.config.max_stream_recv_queue
                    || buffered.saturating_add(added) > self.config.max_total_buffered_bytes
                {
                    2
                } else {
                    0
                }
            };
            if decision == 1 {
                fatal = Some(GrpcStatus::unavailable("stream frame sequence gap"));
            } else if decision == 2 {
                fatal = Some(GrpcStatus::resource_exhausted("stream queue"));
            } else {
                let taken = {
                    let slot = state.streams.get_mut(&id).expect("stream");
                    slot.expected_s2c = slot.expected_s2c.saturating_add(1);
                    slot.body_started = true;
                    if slot.metadata.is_none() {
                        slot.metadata = Some(BTreeMap::new());
                    }
                    slot.buffered = slot.buffered.saturating_add(added);
                    slot.messages.push_back(payload);
                    slot.recv_waker.take()
                };
                state.buffered_bytes = state.buffered_bytes.saturating_add(added);
                wake = taken;
            }
        }
        if let Some(waker) = wake {
            waker.wake();
        }
        if let Some(status) = fatal {
            self.fail_id(id, status, true);
        }
    }

    fn on_trailers(
        &self,
        id: u64,
        epoch: u64,
        seq: u64,
        status: GrpcStatus,
        trailers: GrpcMetadata,
    ) {
        let mut fatal = None;
        {
            let mut state = lock(&self.state);
            let Some(slot) = state.streams.get_mut(&id) else {
                return;
            };
            if slot.terminal.is_some() || !Self::epoch_ok(slot, epoch) {
                return;
            }
            if seq < slot.expected_s2c {
                return;
            }
            if seq != slot.expected_s2c {
                fatal = Some(GrpcStatus::unavailable("stream frame sequence gap"));
            } else {
                slot.expected_s2c = slot.expected_s2c.saturating_add(1);
                slot.body_started = true;
                if slot.metadata.is_none() {
                    slot.metadata = Some(BTreeMap::new());
                }
                slot.trailers = Some(trailers);
                slot.terminal = Some(if status.code == GrpcCode::Ok {
                    Ok(())
                } else {
                    Err(status)
                });
            }
        }
        if let Some(status) = fatal {
            self.fail_id(id, status, true);
            return;
        }
        self.disarm_deadline(id);
        self.wake_id(id);
    }

    fn on_rst(&self, id: u64, epoch: u64, status: GrpcStatus) {
        let apply = {
            let state = lock(&self.state);
            let Some(slot) = state.streams.get(&id) else {
                return;
            };
            if slot.terminal.is_some() {
                return;
            }
            !matches!(slot.epoch, Some(recorded) if recorded != epoch)
        };
        if apply {
            self.fail_id(id, status, false);
        }
    }

    fn wake_id(&self, id: u64) {
        let waker = lock(&self.state)
            .streams
            .get_mut(&id)
            .and_then(|slot| slot.recv_waker.take());
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn disarm_deadline(&self, id: u64) {
        let armed = lock(&self.state)
            .streams
            .get_mut(&id)
            .and_then(|slot| slot.deadline.take());
        if let Some(armed) = armed {
            self.net.cancel_deadline(armed.due, armed.id);
        }
    }

    fn fail_id(&self, id: u64, status: GrpcStatus, send_rst: bool) {
        let taken = {
            let mut state = lock(&self.state);
            let Some(slot) = state.streams.get_mut(&id) else {
                return;
            };
            if slot.terminal.is_some() {
                return;
            }
            slot.terminal = Some(Err(status.clone()));
            slot.pending.clear();
            let buffered = slot.buffered;
            slot.buffered = 0;
            slot.messages.clear();
            let peer = slot.peer;
            let deadline = slot.deadline.take();
            let waker = slot.recv_waker.take();
            (buffered, peer, deadline, waker)
        };
        let (buffered, peer, deadline, waker) = taken;
        {
            let mut state = lock(&self.state);
            state.buffered_bytes = state.buffered_bytes.saturating_sub(buffered);
        }
        if let Some(armed) = deadline {
            self.net.cancel_deadline(armed.due, armed.id);
        }
        if send_rst && let Some(peer) = peer {
            let (code, message) = self.config.cap_rst(status.code, status.message.clone());
            let _ = self.write_client(
                peer,
                &ClientFrame::RstStream {
                    stream_id: id,
                    code,
                    message,
                },
            );
        }
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn write_pending(
        &self,
        peer: SocketAddr,
        id: u64,
        frame: &PendingOut,
    ) -> Result<(), GrpcStatus> {
        let frame = match frame {
            PendingOut::Data { seq, payload } => ClientFrame::Data {
                stream_id: id,
                seq: *seq,
                payload: payload.clone(),
            },
            PendingOut::HalfClose { seq } => ClientFrame::HalfClose {
                stream_id: id,
                seq: *seq,
            },
        };
        self.write_client(peer, &frame)
    }

    fn enqueue(&self, id: u64, frame: PendingOut) -> Result<(), GrpcStatus> {
        let nbytes = match &frame {
            PendingOut::Data { payload, .. } => payload.len(),
            PendingOut::HalfClose { .. } => 0,
        };
        if let PendingOut::Data { payload, .. } = &frame
            && payload.len() > self.config.max_message_bytes
        {
            self.fail_id(
                id,
                GrpcStatus::resource_exhausted("message exceeds cap"),
                true,
            );
            return Err(GrpcStatus::resource_exhausted("message exceeds cap"));
        }
        let buffered_now = lock(&self.state).buffered_bytes;
        enum Out {
            Wire(SocketAddr, PendingOut),
            Queued,
        }
        let action = {
            let mut state = lock(&self.state);
            let Some(slot) = state.streams.get_mut(&id) else {
                return Err(GrpcStatus::cancelled("stream closed"));
            };
            if slot.terminal.is_some() || slot.aborted {
                return Err(GrpcStatus::cancelled("stream closed"));
            }
            if slot.half_closed && matches!(frame, PendingOut::Data { .. }) {
                return Err(GrpcStatus::internal("data after half close"));
            }
            if matches!(frame, PendingOut::Data { .. })
                && (slot.pending.len() >= self.config.max_stream_recv_queue
                    || buffered_now.saturating_add(nbytes) > self.config.max_total_buffered_bytes)
            {
                drop(state);
                self.fail_id(id, GrpcStatus::resource_exhausted("stream queue"), true);
                return Err(GrpcStatus::resource_exhausted("stream queue"));
            }
            if matches!(frame, PendingOut::HalfClose { .. }) {
                slot.half_closed = true;
            }
            if let Some(peer) = slot.peer {
                Out::Wire(peer, frame)
            } else {
                slot.buffered = slot.buffered.saturating_add(nbytes);
                slot.pending.push_back(frame);
                Out::Queued
            }
        };
        match action {
            Out::Queued => {
                if nbytes > 0 {
                    let mut state = lock(&self.state);
                    state.buffered_bytes = state.buffered_bytes.saturating_add(nbytes);
                }
                Ok(())
            }
            Out::Wire(peer, frame) => match self.write_pending(peer, id, &frame) {
                Ok(()) => Ok(()),
                Err(status) => {
                    self.fail_id(id, status.clone(), false);
                    Err(status)
                }
            },
        }
    }

    fn half_close_id(&self, id: u64) -> Result<(), GrpcStatus> {
        let already = {
            let state = lock(&self.state);
            let Some(slot) = state.streams.get(&id) else {
                return Ok(());
            };
            slot.half_closed || slot.aborted || slot.terminal.is_some()
        };
        if already {
            return Ok(());
        }
        let seq = {
            let mut state = lock(&self.state);
            let Some(slot) = state.streams.get_mut(&id) else {
                return Ok(());
            };
            let seq = slot.next_c2s;
            slot.next_c2s = seq.saturating_add(1);
            seq
        };
        self.enqueue(id, PendingOut::HalfClose { seq })
    }

    fn send_id(&self, id: u64, message: Vec<u8>) -> Result<(), GrpcStatus> {
        let seq = {
            let mut state = lock(&self.state);
            let Some(slot) = state.streams.get_mut(&id) else {
                return Err(GrpcStatus::cancelled("stream closed"));
            };
            if slot.half_closed {
                return Err(GrpcStatus::internal("data after half close"));
            }
            if slot.terminal.is_some() || slot.aborted {
                return Err(GrpcStatus::cancelled("stream closed"));
            }
            let seq = slot.next_c2s;
            slot.next_c2s = seq.saturating_add(1);
            seq
        };
        self.enqueue(
            id,
            PendingOut::Data {
                seq,
                payload: message,
            },
        )
    }

    fn abort_id(&self, id: u64) {
        {
            let mut state = lock(&self.state);
            let Some(slot) = state.streams.get_mut(&id) else {
                return;
            };
            slot.aborted = true;
        }
        self.fail_id(id, GrpcStatus::cancelled("client aborted stream"), true);
    }

    fn auto_half_close(&self, id: u64) {
        let skip = {
            let state = lock(&self.state);
            match state.streams.get(&id) {
                Some(slot) => slot.half_closed || slot.aborted || slot.terminal.is_some(),
                None => true,
            }
        };
        if !skip {
            let _ = self.half_close_id(id);
        }
    }

    fn check_deadline(&self, id: u64) {
        let due = lock(&self.state)
            .streams
            .get(&id)
            .and_then(|slot| slot.deadline.as_ref().map(|armed| armed.due));
        if due.is_some_and(|due| self.net.now_ns() >= due) {
            self.fail_id(id, GrpcStatus::deadline_exceeded("deadline exceeded"), true);
        }
    }

    fn poll_message(&self, id: u64, cx: &mut Context<'_>) -> Poll<Result<Pull, GrpcStatus>> {
        self.pump();
        self.check_deadline(id);
        {
            let mut state = lock(&self.state);
            if let Some(slot) = state.streams.get_mut(&id)
                && slot.terminal.is_none()
                && slot.messages.is_empty()
            {
                slot.recv_waker = Some(cx.waker().clone());
            }
        }
        self.park();
        self.check_deadline(id);
        let mut state = lock(&self.state);
        let popped = {
            let Some(slot) = state.streams.get_mut(&id) else {
                return Poll::Ready(Err(GrpcStatus::unavailable("stream closed")));
            };
            if let Some(bytes) = slot.messages.pop_front() {
                slot.buffered = slot.buffered.saturating_sub(bytes.len());
                let metadata = slot.metadata.clone();
                Some((bytes, metadata))
            } else {
                None
            }
        };
        if let Some((bytes, metadata)) = popped {
            state.buffered_bytes = state.buffered_bytes.saturating_sub(bytes.len());
            return Poll::Ready(Ok(Pull::Item { bytes, metadata }));
        }
        let Some(slot) = state.streams.get_mut(&id) else {
            return Poll::Ready(Err(GrpcStatus::unavailable("stream closed")));
        };
        if let Some(terminal) = slot.terminal.clone() {
            let metadata = slot.metadata.clone().unwrap_or_default();
            let trailers = slot.trailers.clone().unwrap_or_default();
            drop(state);
            self.remove_slot(id);
            return Poll::Ready(match terminal {
                Ok(()) => Ok(Pull::End { metadata, trailers }),
                Err(status) => Err(status),
            });
        }
        slot.recv_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_metadata(
        &self,
        id: u64,
        cx: &mut Context<'_>,
    ) -> Poll<Result<GrpcMetadata, GrpcStatus>> {
        self.pump();
        self.check_deadline(id);
        {
            let mut state = lock(&self.state);
            if let Some(slot) = state.streams.get_mut(&id)
                && slot.metadata.is_none()
                && slot.terminal.is_none()
            {
                slot.recv_waker = Some(cx.waker().clone());
            }
        }
        self.park();
        self.check_deadline(id);
        let mut state = lock(&self.state);
        let Some(slot) = state.streams.get_mut(&id) else {
            return Poll::Ready(Err(GrpcStatus::unavailable("stream closed")));
        };
        if let Some(metadata) = slot.metadata.clone() {
            return Poll::Ready(Ok(metadata));
        }
        if let Some(Err(status)) = slot.terminal.clone() {
            drop(state);
            self.remove_slot(id);
            return Poll::Ready(Err(status));
        }
        if matches!(slot.terminal, Some(Ok(()))) {
            drop(state);
            self.remove_slot(id);
            return Poll::Ready(Ok(BTreeMap::new()));
        }
        slot.recv_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn remove_slot(&self, id: u64) {
        let mut state = lock(&self.state);
        if let Some(slot) = state.streams.remove(&id) {
            state.buffered_bytes = state.buffered_bytes.saturating_sub(slot.buffered);
            if let Some(armed) = slot.deadline {
                drop(state);
                self.net.cancel_deadline(armed.due, armed.id);
            }
        }
    }

    async fn collect_unary(&self, id: u64) -> Result<GrpcResponse<Vec<u8>>, GrpcStatus> {
        let mut message = None;
        let mut metadata = GrpcMetadata::new();
        loop {
            match std::future::poll_fn(|cx| self.poll_message(id, cx)).await? {
                Pull::Item {
                    bytes,
                    metadata: ready,
                } => {
                    if let Some(ready) = ready
                        && !ready.is_empty()
                    {
                        metadata = ready;
                    }
                    if message.is_some() {
                        return Err(GrpcStatus::internal("unary response message count"));
                    }
                    message = Some(bytes);
                }
                Pull::End {
                    metadata: ready,
                    trailers,
                } => {
                    if !ready.is_empty() {
                        metadata = ready;
                    }
                    let Some(message) = message else {
                        return Err(GrpcStatus::internal("unary response message count"));
                    };
                    return Ok(GrpcResponse {
                        metadata,
                        message,
                        trailers,
                    });
                }
            }
        }
    }
}

struct CancelGuard {
    inner: Arc<ChannelInner>,
    id: u64,
    armed: bool,
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        if self.armed {
            self.inner.fail_id(
                self.id,
                GrpcStatus::cancelled("client dropped stream"),
                true,
            );
            self.inner.remove_slot(self.id);
        }
    }
}

#[derive(Clone)]
pub struct TonicChannel {
    inner: Arc<ChannelInner>,
    timeout_ns: Option<u64>,
}

impl TonicChannel {
    pub fn connect_lazy(
        net: &Arc<SimNetwork>,
        bind_addr: impl ToSimSocketAddrs,
        target_addr: SocketAddr,
        config: TonicConfig,
    ) -> io::Result<Self> {
        let endpoint = Arc::new(SimEndpoint::bind(net, bind_addr)?);
        let config = config.normalized();
        let timeout_ns = config.default_timeout_ns;
        let inner = Arc::new_cyclic(|weak| ChannelInner {
            net: Arc::clone(net),
            endpoint,
            target: target_addr,
            config,
            next_id: AtomicU64::new(1),
            self_weak: weak.clone(),
            wake: Arc::new(MuxWake {
                inner: weak.clone(),
            }),
            state: Mutex::new(ClientState {
                streams: BTreeMap::new(),
                buffered_bytes: 0,
            }),
        });
        Ok(Self { inner, timeout_ns })
    }

    pub fn with_timeout_ns(&self, timeout_ns: Option<u64>) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            timeout_ns,
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.endpoint.local_addr()
    }

    pub fn active_stream_count(&self) -> usize {
        lock(&self.inner.state)
            .streams
            .values()
            .filter(|slot| slot.terminal.is_none())
            .count()
    }

    pub fn buffered_bytes(&self) -> usize {
        lock(&self.inner.state).buffered_bytes
    }

    pub async fn unary(
        &self,
        path: &str,
        request: GrpcRequest<Vec<u8>>,
    ) -> Result<GrpcResponse<Vec<u8>>, GrpcStatus> {
        let id = self.inner.open(
            RpcCardinality::Unary,
            path,
            request.metadata,
            Some(request.message),
            true,
            self.timeout_ns,
        )?;
        let mut guard = CancelGuard {
            inner: Arc::clone(&self.inner),
            id,
            armed: true,
        };
        let result = guard.inner.collect_unary(id).await;
        guard.armed = false;
        result
    }

    pub async fn server_streaming(
        &self,
        path: &str,
        request: GrpcRequest<Vec<u8>>,
    ) -> Result<TonicResponseStream, GrpcStatus> {
        let id = self.inner.open(
            RpcCardinality::ServerStreaming,
            path,
            request.metadata,
            Some(request.message),
            true,
            self.timeout_ns,
        )?;
        Ok(TonicResponseStream {
            inner: Arc::clone(&self.inner),
            id,
            live: true,
            metadata: None,
            trailers: None,
            ended_ok: false,
            failed: None,
        })
    }

    pub fn client_streaming(
        &self,
        path: &str,
        metadata: GrpcMetadata,
    ) -> Result<(TonicRequestStream, ClientStreamingResponseFut), GrpcStatus> {
        let id = self.inner.open(
            RpcCardinality::ClientStreaming,
            path,
            metadata,
            None,
            false,
            self.timeout_ns,
        )?;
        Ok((
            TonicRequestStream {
                inner: Arc::clone(&self.inner),
                id,
                live: true,
            },
            ClientStreamingResponseFut {
                inner: Arc::clone(&self.inner),
                id,
                live: true,
                message: None,
                metadata: BTreeMap::new(),
            },
        ))
    }

    pub fn bidi_streaming(
        &self,
        path: &str,
        metadata: GrpcMetadata,
    ) -> Result<(TonicRequestStream, TonicResponseStream), GrpcStatus> {
        let id = self.inner.open(
            RpcCardinality::BidiStreaming,
            path,
            metadata,
            None,
            false,
            self.timeout_ns,
        )?;
        Ok((
            TonicRequestStream {
                inner: Arc::clone(&self.inner),
                id,
                live: true,
            },
            TonicResponseStream {
                inner: Arc::clone(&self.inner),
                id,
                live: true,
                metadata: None,
                trailers: None,
                ended_ok: false,
                failed: None,
            },
        ))
    }
}

pub struct TonicRequestStream {
    inner: Arc<ChannelInner>,
    id: u64,
    live: bool,
}

impl TonicRequestStream {
    pub fn send(&mut self, message: Vec<u8>) -> Result<(), GrpcStatus> {
        self.inner.send_id(self.id, message)
    }

    pub fn half_close(mut self) -> Result<(), GrpcStatus> {
        let result = self.inner.half_close_id(self.id);
        self.live = false;
        result
    }

    pub fn abort(&mut self) {
        if self.live {
            self.inner.abort_id(self.id);
            self.live = false;
        }
    }
}

impl Drop for TonicRequestStream {
    fn drop(&mut self) {
        if self.live {
            self.inner.auto_half_close(self.id);
            self.live = false;
        }
    }
}

pub struct TonicResponseStream {
    inner: Arc<ChannelInner>,
    id: u64,
    live: bool,
    metadata: Option<GrpcMetadata>,
    trailers: Option<GrpcMetadata>,
    ended_ok: bool,
    failed: Option<GrpcStatus>,
}

impl TonicResponseStream {
    pub async fn initial_metadata(&mut self) -> Result<&GrpcMetadata, GrpcStatus> {
        if self.metadata.is_none() {
            if let Some(status) = self.failed.clone() {
                return Err(status);
            }
            self.metadata =
                Some(std::future::poll_fn(|cx| self.inner.poll_metadata(self.id, cx)).await?);
        }
        Ok(self.metadata.as_ref().expect("metadata"))
    }

    pub async fn next_message(&mut self) -> Result<Option<Vec<u8>>, GrpcStatus> {
        if self.ended_ok {
            return Ok(None);
        }
        if let Some(status) = self.failed.clone() {
            return Err(status);
        }
        match std::future::poll_fn(|cx| self.inner.poll_message(self.id, cx)).await {
            Ok(Pull::Item { bytes, metadata }) => {
                if self.metadata.is_none()
                    && let Some(metadata) = metadata
                {
                    self.metadata = Some(metadata);
                }
                Ok(Some(bytes))
            }
            Ok(Pull::End { metadata, trailers }) => {
                if self.metadata.is_none() {
                    self.metadata = Some(metadata);
                }
                self.trailers = Some(trailers);
                self.ended_ok = true;
                self.live = false;
                Ok(None)
            }
            Err(status) => {
                self.failed = Some(status.clone());
                self.live = false;
                Err(status)
            }
        }
    }

    pub fn trailers(&self) -> Option<&GrpcMetadata> {
        if self.ended_ok {
            self.trailers.as_ref()
        } else {
            None
        }
    }
}

impl Drop for TonicResponseStream {
    fn drop(&mut self) {
        if self.live {
            self.inner.fail_id(
                self.id,
                GrpcStatus::cancelled("client dropped stream"),
                true,
            );
            self.inner.remove_slot(self.id);
            self.live = false;
        }
    }
}

pub struct ClientStreamingResponseFut {
    inner: Arc<ChannelInner>,
    id: u64,
    live: bool,
    message: Option<Vec<u8>>,
    metadata: GrpcMetadata,
}

impl Future for ClientStreamingResponseFut {
    type Output = Result<GrpcResponse<Vec<u8>>, GrpcStatus>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if !this.live {
            return Poll::Ready(Err(GrpcStatus::cancelled("stream closed")));
        }
        loop {
            match this.inner.poll_message(this.id, cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(status)) => {
                    this.live = false;
                    return Poll::Ready(Err(status));
                }
                Poll::Ready(Ok(Pull::Item {
                    bytes,
                    metadata: ready,
                })) => {
                    if let Some(ready) = ready
                        && !ready.is_empty()
                    {
                        this.metadata = ready;
                    }
                    if this.message.is_some() {
                        this.live = false;
                        return Poll::Ready(Err(GrpcStatus::internal(
                            "unary response message count",
                        )));
                    }
                    this.message = Some(bytes);
                }
                Poll::Ready(Ok(Pull::End {
                    metadata: ready,
                    trailers,
                })) => {
                    if !ready.is_empty() {
                        this.metadata = ready;
                    }
                    this.live = false;
                    let Some(message) = this.message.take() else {
                        return Poll::Ready(Err(GrpcStatus::internal(
                            "unary response message count",
                        )));
                    };
                    return Poll::Ready(Ok(GrpcResponse {
                        metadata: std::mem::take(&mut this.metadata),
                        message,
                        trailers,
                    }));
                }
            }
        }
    }
}

impl Drop for ClientStreamingResponseFut {
    fn drop(&mut self) {
        if self.live {
            self.inner.fail_id(
                self.id,
                GrpcStatus::cancelled("client dropped stream"),
                true,
            );
            self.inner.remove_slot(self.id);
            self.live = false;
        }
    }
}

pub struct TonicNodePlugin {
    owner: NodeId,
    router: Arc<TonicServiceRouter>,
    server: Option<Arc<TonicServer>>,
    session_epoch: Arc<AtomicU64>,
    killed_generation: Option<u64>,
    restart_generation: Option<u64>,
}

impl TonicNodePlugin {
    pub fn new(owner: NodeId, router: Arc<TonicServiceRouter>) -> Self {
        Self {
            owner,
            router,
            server: None,
            session_epoch: Arc::new(AtomicU64::new(1)),
            killed_generation: None,
            restart_generation: None,
        }
    }

    pub fn router(&self) -> Arc<TonicServiceRouter> {
        Arc::clone(&self.router)
    }

    pub fn session_epoch(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.session_epoch)
    }

    pub fn server(&self) -> Option<Arc<TonicServer>> {
        self.server.as_ref().map(Arc::clone)
    }

    pub fn attach_server(&mut self, server: Arc<TonicServer>) {
        self.server = Some(server);
    }

    pub fn killed_generation(&self) -> Option<u64> {
        self.killed_generation
    }

    pub fn restart_generation(&self) -> Option<u64> {
        self.restart_generation
    }

    pub fn active_stream_count(&self) -> usize {
        self.server
            .as_ref()
            .map(|server| server.active_stream_count())
            .unwrap_or(0)
    }

    pub fn buffered_bytes(&self) -> usize {
        self.server
            .as_ref()
            .map(|server| server.buffered_bytes())
            .unwrap_or(0)
    }
}

impl fmt::Debug for TonicNodePlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TonicNodePlugin")
            .field("owner", &self.owner)
            .field("server", &self.server.is_some())
            .field("session_epoch", &self.session_epoch.load(Ordering::SeqCst))
            .field("killed_generation", &self.killed_generation)
            .field("restart_generation", &self.restart_generation)
            .finish()
    }
}

impl SimPlugin for TonicNodePlugin {
    fn name(&self) -> &'static str {
        "tonic"
    }

    fn on_node_kill(&mut self, node: &NodeId, killed_generation: u64) {
        if node != &self.owner {
            return;
        }
        if let Some(server) = self.server.take() {
            server.shutdown_abort();
        }
        self.killed_generation = Some(killed_generation);
        self.session_epoch.fetch_add(1, Ordering::SeqCst);
    }

    fn on_node_restart(&mut self, node: &NodeId, new_generation: u64) {
        if node != &self.owner {
            return;
        }
        if let Some(server) = self.server.take() {
            server.shutdown_abort();
        }
        self.restart_generation = Some(new_generation);
        self.session_epoch.fetch_add(1, Ordering::SeqCst);
    }

    fn reset_all(&mut self) {
        if let Some(server) = self.server.take() {
            server.shutdown_abort();
        }
        self.session_epoch.fetch_add(1, Ordering::SeqCst);
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}
