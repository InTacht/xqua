use std::{
    collections::BTreeMap,
    future::Future,
    io::{self, ErrorKind},
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker},
};

use super::{
    MAX_FRAME_BYTES,
    endpoint::{SimEndpoint, Tag, TaggedMessage},
};
use crate::node::NodeId;

pub const RPC_HEADER_BYTES: usize = 18;
pub const MAX_RPC_PAYLOAD_BYTES: usize = MAX_FRAME_BYTES - RPC_HEADER_BYTES;
pub const RPC_DEFAULT_TAG: Tag = 0x5851_5541_5250_4301;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FrameId(pub u64);

pub type CallId = FrameId;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MethodId(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RpcStatus {
    Ok = 0,
    Cancelled = 1,
    Unknown = 2,
    InvalidArgument = 3,
    NotFound = 4,
    Unavailable = 5,
    Internal = 6,
}

impl RpcStatus {
    fn from_byte(byte: u8) -> io::Result<Self> {
        Ok(match byte {
            0 => Self::Ok,
            1 => Self::Cancelled,
            2 => Self::Unknown,
            3 => Self::InvalidArgument,
            4 => Self::NotFound,
            5 => Self::Unavailable,
            6 => Self::Internal,
            _ => {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "rpc status out of range",
                ));
            }
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcFrame {
    pub call_id: CallId,
    pub method: MethodId,
    pub status: RpcStatus,
    pub is_response: bool,
    pub payload: Vec<u8>,
}

impl RpcFrame {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        if self.payload.len() > MAX_RPC_PAYLOAD_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "rpc payload exceeds cap",
            ));
        }
        let mut out = Vec::with_capacity(RPC_HEADER_BYTES + self.payload.len());
        out.extend_from_slice(&self.call_id.0.to_le_bytes());
        out.extend_from_slice(&self.method.0.to_le_bytes());
        out.push(self.status as u8);
        out.push(u8::from(self.is_response));
        out.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < RPC_HEADER_BYTES {
            return Err(io::Error::new(ErrorKind::InvalidData, "short rpc frame"));
        }
        let call_id = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let method = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        let status = RpcStatus::from_byte(bytes[12])?;
        let is_response = bytes[13] == 1;
        let len = u32::from_le_bytes(bytes[14..18].try_into().unwrap()) as usize;
        if len > MAX_RPC_PAYLOAD_BYTES || bytes.len() != RPC_HEADER_BYTES + len {
            return Err(io::Error::new(ErrorKind::InvalidData, "bad rpc payload"));
        }
        Ok(Self {
            call_id: FrameId(call_id),
            method: MethodId(method),
            status,
            is_response,
            payload: bytes[RPC_HEADER_BYTES..].to_vec(),
        })
    }
}

#[derive(Debug)]
pub enum RpcError {
    Status(RpcStatus),
    Transport(String),
    TimedOut { call_id: CallId },
    Cancelled { call_id: CallId },
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Status(status) => write!(f, "rpc status {status:?}"),
            Self::Transport(msg) => write!(f, "rpc transport {msg}"),
            Self::TimedOut { call_id } => write!(f, "rpc timed out {}", call_id.0),
            Self::Cancelled { call_id } => write!(f, "rpc cancelled {}", call_id.0),
        }
    }
}

impl std::error::Error for RpcError {}

type Handler = Arc<dyn Fn(Vec<u8>) -> Result<Vec<u8>, RpcStatus> + Send + Sync>;

struct Pending {
    result: Option<Result<Vec<u8>, RpcError>>,
    waker: Option<Waker>,
    timer: Option<(u64, u64)>,
    node: Option<NodeId>,
}

struct RouterState {
    handlers: BTreeMap<u32, Handler>,
    pending: BTreeMap<u64, Pending>,
}

pub struct RpcRouter {
    endpoint: Arc<SimEndpoint>,
    tag: Tag,
    next_call: AtomicU64,
    state: Mutex<RouterState>,
}

impl RpcRouter {
    pub fn new(endpoint: Arc<SimEndpoint>) -> Self {
        Self::with_tag(endpoint, RPC_DEFAULT_TAG)
    }

    pub fn with_tag(endpoint: Arc<SimEndpoint>, tag: Tag) -> Self {
        Self {
            endpoint,
            tag,
            next_call: AtomicU64::new(1),
            state: Mutex::new(RouterState {
                handlers: BTreeMap::new(),
                pending: BTreeMap::new(),
            }),
        }
    }

    pub fn register_handler<F>(&self, method: MethodId, handler: F)
    where
        F: Fn(Vec<u8>) -> Result<Vec<u8>, RpcStatus> + Send + Sync + 'static,
    {
        self.state
            .lock()
            .expect("rpc")
            .handlers
            .insert(method.0, Arc::new(handler));
    }

    pub fn pump_once(&self) -> Result<bool, RpcError> {
        match self.endpoint.try_recv_from(self.tag) {
            Ok(None) => Ok(false),
            Ok(Some(message)) => {
                self.dispatch(message)?;
                Ok(true)
            }
            Err(err) => {
                self.fail_all_transport(&err);
                Err(RpcError::Transport(err.to_string()))
            }
        }
    }

    pub fn poll_pump(&self, cx: &mut Context<'_>) -> Poll<Result<(), RpcError>> {
        loop {
            match self.pump_once() {
                Ok(true) => continue,
                Ok(false) => {
                    let mut buf = [0u8; 0];
                    match self.endpoint.poll_recv_tagged(cx, self.tag, &mut buf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(_)) => continue,
                        Poll::Ready(Err(err)) => {
                            self.fail_all_transport(&err);
                            return Poll::Ready(Err(RpcError::Transport(err.to_string())));
                        }
                    }
                }
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }

    pub fn start_call(
        &self,
        dst: SocketAddr,
        method: MethodId,
        payload: &[u8],
    ) -> Result<CallId, RpcError> {
        if payload.len() > MAX_RPC_PAYLOAD_BYTES {
            return Err(RpcError::Transport(
                io::Error::new(ErrorKind::InvalidData, "rpc payload exceeds cap").to_string(),
            ));
        }
        let id = self.next_call.fetch_add(1, Ordering::Relaxed);
        let call_id = FrameId(id);
        let frame = RpcFrame {
            call_id,
            method,
            status: RpcStatus::Ok,
            is_response: false,
            payload: payload.to_vec(),
        };
        let bytes = frame
            .encode()
            .map_err(|err| RpcError::Transport(err.to_string()))?;
        if let Err(err) = self.endpoint.send_to(dst, self.tag, &bytes) {
            return Err(RpcError::Transport(err.to_string()));
        }
        let node = self.endpoint.owner_node();
        self.state.lock().expect("rpc").pending.insert(
            id,
            Pending {
                result: None,
                waker: None,
                timer: None,
                node,
            },
        );
        Ok(call_id)
    }

    pub fn cancel_call(&self, call_id: CallId) -> Result<(), RpcError> {
        let mut state = self.state.lock().expect("rpc");
        let Some(pending) = state.pending.get_mut(&call_id.0) else {
            return Err(RpcError::Cancelled { call_id });
        };
        pending.result = Some(Err(RpcError::Cancelled { call_id }));
        let timer = pending.timer.take();
        let waker = pending.waker.take();
        drop(state);
        if let Some((due, id)) = timer {
            self.endpoint.network().cancel_deadline(due, id);
        }
        if let Some(waker) = waker {
            waker.wake();
        }
        Ok(())
    }

    pub fn poll_call(
        &self,
        call_id: CallId,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Vec<u8>, RpcError>> {
        if let Err(err) = self.pump_ready() {
            return Poll::Ready(Err(err));
        }
        let mut state = self.state.lock().expect("rpc");
        let Some(pending) = state.pending.get_mut(&call_id.0) else {
            return Poll::Ready(Err(RpcError::Cancelled { call_id }));
        };
        if let Some(result) = pending.result.take() {
            state.pending.remove(&call_id.0);
            return Poll::Ready(result);
        }
        pending.waker = Some(cx.waker().clone());
        Poll::Pending
    }

    pub fn call<'a>(
        &'a self,
        dst: SocketAddr,
        method: MethodId,
        payload: &[u8],
        timeout_ns: Option<u64>,
    ) -> CallFut<'a> {
        match self.start_call(dst, method, payload) {
            Ok(call_id) => CallFut {
                router: self,
                call_id,
                timeout_ns,
                armed: None,
                done: false,
            },
            Err(err) => CallFut {
                router: self,
                call_id: FrameId(0),
                timeout_ns: None,
                armed: None,
                done: true,
            }
            .failed(err),
        }
    }

    fn failed_slot(&self, err: RpcError) {
        self.state.lock().expect("rpc").pending.insert(
            0,
            Pending {
                result: Some(Err(err)),
                waker: None,
                timer: None,
                node: None,
            },
        );
    }

    fn pump_ready(&self) -> Result<(), RpcError> {
        loop {
            match self.pump_once() {
                Ok(true) => continue,
                Ok(false) => return Ok(()),
                Err(err) => return Err(err),
            }
        }
    }

    fn dispatch(&self, message: TaggedMessage) -> Result<(), RpcError> {
        let frame = match RpcFrame::decode(&message.payload) {
            Ok(frame) => frame,
            Err(err) => return Err(RpcError::Transport(err.to_string())),
        };
        if frame.is_response {
            let mut state = self.state.lock().expect("rpc");
            if let Some(pending) = state.pending.get_mut(&frame.call_id.0) {
                pending.result = Some(match frame.status {
                    RpcStatus::Ok => Ok(frame.payload),
                    status => Err(RpcError::Status(status)),
                });
                let timer = pending.timer.take();
                let waker = pending.waker.take();
                drop(state);
                if let Some((due, id)) = timer {
                    self.endpoint.network().cancel_deadline(due, id);
                }
                if let Some(waker) = waker {
                    waker.wake();
                }
            }
            return Ok(());
        }
        let handler = self
            .state
            .lock()
            .expect("rpc")
            .handlers
            .get(&frame.method.0)
            .cloned();
        let (status, payload) = match handler {
            Some(handler) => match handler(frame.payload) {
                Ok(body) => (RpcStatus::Ok, body),
                Err(status) => (status, Vec::new()),
            },
            None => (RpcStatus::NotFound, Vec::new()),
        };
        let response = RpcFrame {
            call_id: frame.call_id,
            method: frame.method,
            status,
            is_response: true,
            payload,
        };
        let bytes = response
            .encode()
            .map_err(|err| RpcError::Transport(err.to_string()))?;
        self.endpoint
            .send_to(message.from, self.tag, &bytes)
            .map_err(|err| {
                self.fail_all_transport(&err);
                RpcError::Transport(err.to_string())
            })
    }

    fn fail_all_transport(&self, err: &io::Error) {
        let transport = RpcError::Transport(err.to_string());
        let mut state = self.state.lock().expect("rpc");
        let mut wakers = Vec::new();
        for pending in state.pending.values_mut() {
            if pending.result.is_none() {
                pending.result = Some(Err(match &transport {
                    RpcError::Transport(msg) => RpcError::Transport(msg.clone()),
                    other => RpcError::Transport(other.to_string()),
                }));
                if let Some(waker) = pending.waker.take() {
                    wakers.push(waker);
                }
            }
        }
        drop(state);
        for waker in wakers {
            waker.wake();
        }
    }
}

pub struct CallFut<'a> {
    router: &'a RpcRouter,
    call_id: CallId,
    timeout_ns: Option<u64>,
    armed: Option<(u64, u64)>,
    done: bool,
}

impl CallFut<'_> {
    fn failed(self, err: RpcError) -> Self {
        self.router.failed_slot(err);
        self
    }
}

impl Future for CallFut<'_> {
    type Output = Result<Vec<u8>, RpcError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.done && this.call_id.0 == 0 {
            let result = this
                .router
                .state
                .lock()
                .expect("rpc")
                .pending
                .remove(&0)
                .and_then(|pending| pending.result)
                .unwrap_or(Err(RpcError::Transport("rpc start failed".into())));
            return Poll::Ready(result);
        }
        if let Some(timeout_ns) = this.timeout_ns {
            let now = this.router.endpoint.network().now_ns();
            if this.armed.is_none() {
                let due = now.saturating_add(timeout_ns);
                let node = this.router.endpoint.owner_node();
                let id = this.router.endpoint.network().arm_deadline(
                    due,
                    node.clone(),
                    cx.waker().clone(),
                );
                this.armed = Some((due, id));
                if let Some(pending) = this
                    .router
                    .state
                    .lock()
                    .expect("rpc")
                    .pending
                    .get_mut(&this.call_id.0)
                {
                    pending.timer = Some((due, id));
                    pending.node = node;
                }
            }
            if now >= this.armed.map(|(due, _)| due).unwrap_or(u64::MAX) {
                if let Some((due, id)) = this.armed.take() {
                    this.router.endpoint.network().cancel_deadline(due, id);
                }
                this.done = true;
                this.router
                    .state
                    .lock()
                    .expect("rpc")
                    .pending
                    .remove(&this.call_id.0);
                return Poll::Ready(Err(RpcError::TimedOut {
                    call_id: this.call_id,
                }));
            }
        }
        match this.router.poll_call(this.call_id, cx) {
            Poll::Ready(result) => {
                if let Some((due, id)) = this.armed.take() {
                    this.router.endpoint.network().cancel_deadline(due, id);
                }
                this.done = true;
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for CallFut<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        if let Some((due, id)) = self.armed.take() {
            self.router.endpoint.network().cancel_deadline(due, id);
        }
        let _ = self.router.cancel_call(self.call_id);
    }
}
