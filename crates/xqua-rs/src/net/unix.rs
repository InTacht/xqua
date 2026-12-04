use std::{
    collections::VecDeque,
    io::{self, ErrorKind},
    sync::Arc,
    task::{Context, Poll, Waker},
};

use super::{
    MAX_FRAME_BYTES, SimNetwork,
    core::{NetInner, SocketToken},
};
use crate::{
    node::{NodeId, NodeState},
    plugin::current_node_id,
};

pub const MAX_UNIX_ACCEPT_BACKLOG: usize = 128;
pub const MAX_UNIX_DATAGRAM_MAILBOX: usize = 4_096;
const STREAM_CAP: usize = 65_536;

#[derive(Clone, Copy, Debug)]
pub(crate) enum UnixPath {
    Listener(SocketToken),
    Datagram(SocketToken),
}

#[derive(Debug)]
pub(crate) struct UnixListenerSlot {
    pub owner: NodeId,
    pub generation: u64,
    pub path: String,
    pub closed: bool,
    pub accept_queue: VecDeque<SocketToken>,
    pub waker: Option<Waker>,
}

#[derive(Debug)]
pub(crate) struct UnixStreamSlot {
    pub owner: NodeId,
    pub generation: u64,
    pub closed: bool,
    pub peer: Option<SocketToken>,
    pub buf: VecDeque<u8>,
    pub cap: usize,
    pub write_shutdown: bool,
    pub read_waker: Option<Waker>,
    pub write_waker: Option<Waker>,
}

#[derive(Debug)]
pub(crate) struct UnixDgramSlot {
    pub owner: NodeId,
    pub generation: u64,
    pub path: Option<String>,
    pub closed: bool,
    pub peer: Option<String>,
    pub mailbox: VecDeque<(Option<String>, Vec<u8>)>,
    pub waker: Option<Waker>,
}

fn io_err(kind: ErrorKind, msg: &str) -> io::Error {
    io::Error::new(kind, msg)
}

fn norm_path(path: &str) -> io::Result<String> {
    if path.is_empty() || path.contains('\0') {
        return Err(io_err(ErrorKind::InvalidInput, "empty unix path"));
    }
    Ok(path.to_string())
}

fn live(inner: &NetInner, node: &NodeId, generation: u64, closed: bool) -> bool {
    if closed {
        return false;
    }
    let (state, r#gen) = inner
        .generations
        .get(node)
        .copied()
        .unwrap_or((NodeState::Running, 1));
    r#gen == generation && !matches!(state, NodeState::Killed | NodeState::Exited)
}

pub struct SimUnixListener {
    net: Arc<SimNetwork>,
    token: SocketToken,
}

impl std::fmt::Debug for SimUnixListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimUnixListener").finish_non_exhaustive()
    }
}

impl SimUnixListener {
    pub fn bind(net: &Arc<SimNetwork>, path: &str) -> io::Result<Self> {
        let node = current_node_id()
            .ok_or_else(|| io_err(ErrorKind::AddrNotAvailable, "no current node"))?;
        Self::bind_on_node(net, &node, path)
    }

    pub fn bind_on_node(net: &Arc<SimNetwork>, node: &NodeId, path: &str) -> io::Result<Self> {
        let path = norm_path(path)?;
        let mut inner = net.lock_inner();
        let (state, generation) = inner
            .generations
            .get(node)
            .copied()
            .unwrap_or((NodeState::Running, 1));
        if matches!(state, NodeState::Killed | NodeState::Exited) {
            return Err(io_err(ErrorKind::BrokenPipe, "unix bind on dead node"));
        }
        if inner.unix_paths.contains_key(&(node.clone(), path.clone())) {
            return Err(io_err(ErrorKind::AddrInUse, "unix path in use"));
        }
        let token = SocketToken(inner.alloc_token());
        inner.unix_listeners.insert(
            token,
            UnixListenerSlot {
                owner: node.clone(),
                generation,
                path: path.clone(),
                closed: false,
                accept_queue: VecDeque::new(),
                waker: None,
            },
        );
        inner
            .unix_paths
            .insert((node.clone(), path), UnixPath::Listener(token));
        drop(inner);
        Ok(Self {
            net: Arc::clone(net),
            token,
        })
    }

    pub fn local_path(&self) -> io::Result<String> {
        let inner = self.net.lock_inner();
        inner
            .unix_listeners
            .get(&self.token)
            .map(|slot| slot.path.clone())
            .ok_or_else(|| io_err(ErrorKind::ConnectionAborted, "unix listener closed"))
    }

    pub fn try_accept(&self) -> io::Result<SimUnixStream> {
        let mut inner = self.net.lock_inner();
        let (owner, generation, closed) = {
            let slot = inner
                .unix_listeners
                .get(&self.token)
                .ok_or_else(|| io_err(ErrorKind::ConnectionAborted, "unix listener closed"))?;
            (slot.owner.clone(), slot.generation, slot.closed)
        };
        if !live(&inner, &owner, generation, closed) {
            return Err(io_err(ErrorKind::ConnectionAborted, "unix listener closed"));
        }
        let peer = inner
            .unix_listeners
            .get_mut(&self.token)
            .and_then(|slot| slot.accept_queue.pop_front());
        let Some(token) = peer else {
            return Err(io_err(ErrorKind::WouldBlock, "unix accept empty"));
        };
        drop(inner);
        Ok(SimUnixStream {
            net: Arc::clone(&self.net),
            token,
        })
    }

    pub fn poll_accept(&self, cx: &mut Context<'_>) -> Poll<io::Result<SimUnixStream>> {
        match self.try_accept() {
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                let mut inner = self.net.lock_inner();
                if let Some(slot) = inner.unix_listeners.get_mut(&self.token) {
                    slot.waker = Some(cx.waker().clone());
                }
                Poll::Pending
            }
            other => Poll::Ready(other),
        }
    }

    pub async fn accept(&self) -> io::Result<SimUnixStream> {
        std::future::poll_fn(|cx| self.poll_accept(cx)).await
    }
}

impl Drop for SimUnixListener {
    fn drop(&mut self) {
        let mut wakers = Vec::new();
        let mut inner = self.net.lock_inner();
        let Some(slot) = inner.unix_listeners.remove(&self.token) else {
            return;
        };
        inner.unix_paths.remove(&(slot.owner.clone(), slot.path));
        if let Some(waker) = slot.waker {
            wakers.push(waker);
        }
        for token in slot.accept_queue {
            if let Some(stream) = inner.unix_streams.get_mut(&token) {
                stream.closed = true;
                stream.peer = None;
                if let Some(waker) = stream.read_waker.take() {
                    wakers.push(waker);
                }
                if let Some(waker) = stream.write_waker.take() {
                    wakers.push(waker);
                }
            }
        }
        drop(inner);
        for waker in wakers {
            waker.wake();
        }
    }
}

pub struct SimUnixStream {
    net: Arc<SimNetwork>,
    token: SocketToken,
}

impl std::fmt::Debug for SimUnixStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimUnixStream").finish_non_exhaustive()
    }
}

impl SimUnixStream {
    pub fn connect(net: &Arc<SimNetwork>, path: &str) -> io::Result<Self> {
        let node = current_node_id()
            .ok_or_else(|| io_err(ErrorKind::AddrNotAvailable, "no current node"))?;
        Self::connect_on_node(net, &node, path)
    }

    pub fn connect_on_node(net: &Arc<SimNetwork>, node: &NodeId, path: &str) -> io::Result<Self> {
        let path = norm_path(path)?;
        let mut inner = net.lock_inner();
        let (state, generation) = inner
            .generations
            .get(node)
            .copied()
            .unwrap_or((NodeState::Running, 1));
        if matches!(state, NodeState::Killed | NodeState::Exited) {
            return Err(io_err(ErrorKind::BrokenPipe, "unix connect on dead node"));
        }
        let Some(UnixPath::Listener(listener)) =
            inner.unix_paths.get(&(node.clone(), path)).copied()
        else {
            return Err(io_err(ErrorKind::NotFound, "unix listener not found"));
        };
        let backlog_full = inner
            .unix_listeners
            .get(&listener)
            .is_some_and(|slot| slot.accept_queue.len() >= MAX_UNIX_ACCEPT_BACKLOG || slot.closed);
        if backlog_full {
            return Err(io_err(ErrorKind::ConnectionRefused, "unix backlog full"));
        }
        let client = SocketToken(inner.alloc_token());
        let server = SocketToken(inner.alloc_token());
        inner.unix_streams.insert(
            client,
            UnixStreamSlot {
                owner: node.clone(),
                generation,
                closed: false,
                peer: Some(server),
                buf: VecDeque::new(),
                cap: STREAM_CAP,
                write_shutdown: false,
                read_waker: None,
                write_waker: None,
            },
        );
        inner.unix_streams.insert(
            server,
            UnixStreamSlot {
                owner: node.clone(),
                generation,
                closed: false,
                peer: Some(client),
                buf: VecDeque::new(),
                cap: STREAM_CAP,
                write_shutdown: false,
                read_waker: None,
                write_waker: None,
            },
        );
        if let Some(slot) = inner.unix_listeners.get_mut(&listener) {
            slot.accept_queue.push_back(server);
            if let Some(waker) = slot.waker.take() {
                drop(inner);
                waker.wake();
                return Ok(Self {
                    net: Arc::clone(net),
                    token: client,
                });
            }
        }
        drop(inner);
        Ok(Self {
            net: Arc::clone(net),
            token: client,
        })
    }

    pub fn pair(net: &Arc<SimNetwork>, node: &NodeId) -> io::Result<(Self, Self)> {
        bipipe_streams(net, node, STREAM_CAP)
    }

    pub fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        stream_read(&self.net, self.token, buf)
    }

    pub fn try_write(&self, buf: &[u8]) -> io::Result<usize> {
        stream_write(&self.net, self.token, buf)
    }

    pub fn poll_read(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        match self.try_read(buf) {
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                park_read(&self.net, self.token, cx);
                Poll::Pending
            }
            other => Poll::Ready(other),
        }
    }

    pub fn poll_write(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.try_write(buf) {
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                park_write(&self.net, self.token, cx);
                Poll::Pending
            }
            other => Poll::Ready(other),
        }
    }

    pub fn shutdown_write(&self) -> io::Result<()> {
        stream_shutdown(&self.net, self.token)
    }

    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        std::future::poll_fn(|cx| self.poll_read(cx, buf)).await
    }

    pub async fn write(&self, buf: &[u8]) -> io::Result<usize> {
        std::future::poll_fn(|cx| self.poll_write(cx, buf)).await
    }
}

impl Drop for SimUnixStream {
    fn drop(&mut self) {
        let mut inner = self.net.lock_inner();
        if let Some(slot) = inner.unix_streams.get_mut(&self.token) {
            slot.closed = true;
            slot.write_shutdown = true;
            let peer = slot.peer;
            if let Some(waker) = slot.read_waker.take() {
                drop(inner);
                waker.wake();
                if let Some(peer) = peer {
                    wake_peer(&self.net, peer);
                }
                return;
            }
            drop(inner);
            if let Some(peer) = peer {
                wake_peer(&self.net, peer);
            }
        }
    }
}

fn wake_peer(net: &SimNetwork, peer: SocketToken) {
    let mut inner = net.lock_inner();
    let wakers = inner.unix_streams.get_mut(&peer).map(|slot| {
        let mut out = Vec::new();
        if let Some(waker) = slot.read_waker.take() {
            out.push(waker);
        }
        if let Some(waker) = slot.write_waker.take() {
            out.push(waker);
        }
        out
    });
    drop(inner);
    if let Some(wakers) = wakers {
        for waker in wakers {
            waker.wake();
        }
    }
}

fn stream_read(net: &SimNetwork, token: SocketToken, buf: &mut [u8]) -> io::Result<usize> {
    let mut inner = net.lock_inner();
    let (owner, generation, closed, peer_shutdown) = {
        let slot = inner
            .unix_streams
            .get(&token)
            .ok_or_else(|| io_err(ErrorKind::ConnectionReset, "unix stream reset"))?;
        let peer_shutdown = slot.peer.is_some_and(|peer| {
            inner
                .unix_streams
                .get(&peer)
                .is_some_and(|peer| peer.write_shutdown || peer.closed)
        }) || slot.peer.is_none();
        (
            slot.owner.clone(),
            slot.generation,
            slot.closed,
            peer_shutdown,
        )
    };
    if !live(&inner, &owner, generation, closed) {
        return Err(io_err(ErrorKind::ConnectionReset, "unix stream reset"));
    }
    let slot = inner.unix_streams.get_mut(&token).unwrap();
    if slot.buf.is_empty() {
        if peer_shutdown {
            return Ok(0);
        }
        return Err(io_err(ErrorKind::WouldBlock, "unix read empty"));
    }
    let n = buf.len().min(slot.buf.len());
    for byte in buf.iter_mut().take(n) {
        *byte = slot.buf.pop_front().unwrap_or(0);
    }
    let peer = slot.peer;
    drop(inner);
    if let Some(peer) = peer {
        wake_peer(net, peer);
    }
    Ok(n)
}

fn stream_write(net: &SimNetwork, token: SocketToken, buf: &[u8]) -> io::Result<usize> {
    let mut inner = net.lock_inner();
    let (owner, generation, closed, write_shutdown, peer) = {
        let slot = inner
            .unix_streams
            .get(&token)
            .ok_or_else(|| io_err(ErrorKind::BrokenPipe, "unix stream closed"))?;
        (
            slot.owner.clone(),
            slot.generation,
            slot.closed,
            slot.write_shutdown,
            slot.peer,
        )
    };
    if !live(&inner, &owner, generation, closed) || write_shutdown {
        return Err(io_err(ErrorKind::BrokenPipe, "unix stream closed"));
    }
    let Some(peer) = peer else {
        return Err(io_err(ErrorKind::BrokenPipe, "unix peer closed"));
    };
    let peer_dead = inner.unix_streams.get(&peer).is_none_or(|slot| slot.closed);
    if peer_dead {
        return Err(io_err(ErrorKind::BrokenPipe, "unix peer closed"));
    }
    let space = inner
        .unix_streams
        .get(&peer)
        .map(|slot| slot.cap.saturating_sub(slot.buf.len()))
        .unwrap_or(0);
    if space == 0 {
        return Err(io_err(ErrorKind::WouldBlock, "unix buffer full"));
    }
    let n = space.min(buf.len());
    if let Some(slot) = inner.unix_streams.get_mut(&peer) {
        slot.buf.extend(buf.iter().take(n).copied());
        if let Some(waker) = slot.read_waker.take() {
            drop(inner);
            waker.wake();
            return Ok(n);
        }
    }
    Ok(n)
}

fn stream_shutdown(net: &SimNetwork, token: SocketToken) -> io::Result<()> {
    let mut inner = net.lock_inner();
    let (owner, generation, closed, peer) = {
        let slot = inner
            .unix_streams
            .get(&token)
            .ok_or_else(|| io_err(ErrorKind::BrokenPipe, "unix stream closed"))?;
        (slot.owner.clone(), slot.generation, slot.closed, slot.peer)
    };
    if !live(&inner, &owner, generation, closed) {
        return Err(io_err(ErrorKind::BrokenPipe, "unix stream closed"));
    }
    if let Some(slot) = inner.unix_streams.get_mut(&token) {
        slot.write_shutdown = true;
    }
    drop(inner);
    if let Some(peer) = peer {
        wake_peer(net, peer);
    }
    Ok(())
}

fn park_read(net: &SimNetwork, token: SocketToken, cx: &mut Context<'_>) {
    let mut inner = net.lock_inner();
    if let Some(slot) = inner.unix_streams.get_mut(&token) {
        slot.read_waker = Some(cx.waker().clone());
    }
}

fn park_write(net: &SimNetwork, token: SocketToken, cx: &mut Context<'_>) {
    let mut inner = net.lock_inner();
    if let Some(slot) = inner.unix_streams.get_mut(&token) {
        slot.write_waker = Some(cx.waker().clone());
    }
}

fn bipipe_streams(
    net: &Arc<SimNetwork>,
    node: &NodeId,
    cap: usize,
) -> io::Result<(SimUnixStream, SimUnixStream)> {
    let mut inner = net.lock_inner();
    let (state, generation) = inner
        .generations
        .get(node)
        .copied()
        .unwrap_or((NodeState::Running, 1));
    if matches!(state, NodeState::Killed | NodeState::Exited) {
        return Err(io_err(ErrorKind::BrokenPipe, "bipipe on dead node"));
    }
    let cap = cap.max(1);
    let left = SocketToken(inner.alloc_token());
    let right = SocketToken(inner.alloc_token());
    inner.unix_streams.insert(
        left,
        UnixStreamSlot {
            owner: node.clone(),
            generation,
            closed: false,
            peer: Some(right),
            buf: VecDeque::new(),
            cap,
            write_shutdown: false,
            read_waker: None,
            write_waker: None,
        },
    );
    inner.unix_streams.insert(
        right,
        UnixStreamSlot {
            owner: node.clone(),
            generation,
            closed: false,
            peer: Some(left),
            buf: VecDeque::new(),
            cap,
            write_shutdown: false,
            read_waker: None,
            write_waker: None,
        },
    );
    drop(inner);
    Ok((
        SimUnixStream {
            net: Arc::clone(net),
            token: left,
        },
        SimUnixStream {
            net: Arc::clone(net),
            token: right,
        },
    ))
}

pub struct SimBiPipe {
    stream: SimUnixStream,
}

pub fn bipipe(
    net: &Arc<SimNetwork>,
    node: &NodeId,
    cap_bytes: usize,
) -> io::Result<(SimBiPipe, SimBiPipe)> {
    let (left, right) = bipipe_streams(net, node, cap_bytes)?;
    Ok((SimBiPipe { stream: left }, SimBiPipe { stream: right }))
}

impl SimBiPipe {
    pub fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.try_read(buf)
    }

    pub fn try_write(&self, buf: &[u8]) -> io::Result<usize> {
        self.stream.try_write(buf)
    }

    pub fn poll_read(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        self.stream.poll_read(cx, buf)
    }

    pub fn poll_write(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.stream.poll_write(cx, buf)
    }

    pub fn shutdown_write(&self) -> io::Result<()> {
        self.stream.shutdown_write()
    }

    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buf).await
    }

    pub async fn write(&self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf).await
    }
}

pub struct SimUnixDatagram {
    net: Arc<SimNetwork>,
    token: SocketToken,
}

impl SimUnixDatagram {
    pub fn bind(net: &Arc<SimNetwork>, node: &NodeId, path: &str) -> io::Result<Self> {
        let path = norm_path(path)?;
        let mut inner = net.lock_inner();
        let (state, generation) = inner
            .generations
            .get(node)
            .copied()
            .unwrap_or((NodeState::Running, 1));
        if matches!(state, NodeState::Killed | NodeState::Exited) {
            return Err(io_err(ErrorKind::BrokenPipe, "unix datagram on dead node"));
        }
        if inner.unix_paths.contains_key(&(node.clone(), path.clone())) {
            return Err(io_err(ErrorKind::AddrInUse, "unix path in use"));
        }
        let token = SocketToken(inner.alloc_token());
        inner.unix_dgrams.insert(
            token,
            UnixDgramSlot {
                owner: node.clone(),
                generation,
                path: Some(path.clone()),
                closed: false,
                peer: None,
                mailbox: VecDeque::new(),
                waker: None,
            },
        );
        inner
            .unix_paths
            .insert((node.clone(), path), UnixPath::Datagram(token));
        drop(inner);
        Ok(Self {
            net: Arc::clone(net),
            token,
        })
    }

    pub fn unbound(net: &Arc<SimNetwork>, node: &NodeId) -> io::Result<Self> {
        let mut inner = net.lock_inner();
        let (state, generation) = inner
            .generations
            .get(node)
            .copied()
            .unwrap_or((NodeState::Running, 1));
        if matches!(state, NodeState::Killed | NodeState::Exited) {
            return Err(io_err(ErrorKind::BrokenPipe, "unix datagram on dead node"));
        }
        let token = SocketToken(inner.alloc_token());
        inner.unix_dgrams.insert(
            token,
            UnixDgramSlot {
                owner: node.clone(),
                generation,
                path: None,
                closed: false,
                peer: None,
                mailbox: VecDeque::new(),
                waker: None,
            },
        );
        drop(inner);
        Ok(Self {
            net: Arc::clone(net),
            token,
        })
    }

    pub fn connect(&self, path: &str) -> io::Result<()> {
        let path = norm_path(path)?;
        let mut inner = self.net.lock_inner();
        let (owner, generation, closed) = self.meta(&inner)?;
        if !live(&inner, &owner, generation, closed) {
            return Err(io_err(ErrorKind::BrokenPipe, "unix datagram closed"));
        }
        if let Some(slot) = inner.unix_dgrams.get_mut(&self.token) {
            slot.peer = Some(path);
        }
        Ok(())
    }

    pub fn send_to(&self, path: &str, payload: &[u8]) -> io::Result<()> {
        self.dispatch(Some(path), payload, false)
    }

    pub fn send(&self, payload: &[u8]) -> io::Result<()> {
        self.dispatch(None, payload, true)
    }

    fn dispatch(&self, path: Option<&str>, payload: &[u8], use_peer: bool) -> io::Result<()> {
        if payload.len() > MAX_FRAME_BYTES {
            return Err(io_err(ErrorKind::InvalidData, "frame exceeds 16 MiB cap"));
        }
        let mut inner = self.net.lock_inner();
        let (owner, generation, closed, source, peer) = {
            let slot = inner
                .unix_dgrams
                .get(&self.token)
                .ok_or_else(|| io_err(ErrorKind::BrokenPipe, "unix datagram closed"))?;
            (
                slot.owner.clone(),
                slot.generation,
                slot.closed,
                slot.path.clone(),
                slot.peer.clone(),
            )
        };
        if !live(&inner, &owner, generation, closed) {
            return Err(io_err(ErrorKind::BrokenPipe, "unix datagram closed"));
        }
        let path = if use_peer {
            peer.ok_or_else(|| io_err(ErrorKind::NotConnected, "unix datagram not connected"))?
        } else {
            norm_path(path.unwrap_or(""))?
        };
        let Some(UnixPath::Datagram(target)) =
            inner.unix_paths.get(&(owner.clone(), path)).copied()
        else {
            return Err(io_err(ErrorKind::NotFound, "unix datagram path not found"));
        };
        let full = inner
            .unix_dgrams
            .get(&target)
            .is_some_and(|slot| slot.mailbox.len() >= MAX_UNIX_DATAGRAM_MAILBOX);
        if full {
            return Err(io_err(ErrorKind::WouldBlock, "unix datagram mailbox full"));
        }
        if let Some(slot) = inner.unix_dgrams.get_mut(&target) {
            slot.mailbox.push_back((source, payload.to_vec()));
            if let Some(waker) = slot.waker.take() {
                drop(inner);
                waker.wake();
            }
        }
        Ok(())
    }

    pub fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Option<String>)> {
        let mut inner = self.net.lock_inner();
        let (owner, generation, closed) = self.meta(&inner)?;
        if !live(&inner, &owner, generation, closed) {
            return Err(io_err(ErrorKind::ConnectionReset, "unix datagram reset"));
        }
        let slot = inner.unix_dgrams.get_mut(&self.token).unwrap();
        let Some((from, payload)) = slot.mailbox.pop_front() else {
            return Err(io_err(ErrorKind::WouldBlock, "unix datagram empty"));
        };
        let n = buf.len().min(payload.len());
        buf[..n].copy_from_slice(&payload[..n]);
        Ok((n, from))
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Option<String>)> {
        std::future::poll_fn(|cx| match self.try_recv_from(buf) {
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                let mut inner = self.net.lock_inner();
                if let Some(slot) = inner.unix_dgrams.get_mut(&self.token) {
                    slot.waker = Some(cx.waker().clone());
                }
                Poll::Pending
            }
            other => Poll::Ready(other),
        })
        .await
    }

    fn meta(&self, inner: &NetInner) -> io::Result<(NodeId, u64, bool)> {
        inner
            .unix_dgrams
            .get(&self.token)
            .map(|slot| (slot.owner.clone(), slot.generation, slot.closed))
            .ok_or_else(|| io_err(ErrorKind::ConnectionReset, "unix datagram reset"))
    }
}

impl Drop for SimUnixDatagram {
    fn drop(&mut self) {
        let mut inner = self.net.lock_inner();
        if let Some(slot) = inner.unix_dgrams.remove(&self.token)
            && let Some(path) = slot.path
        {
            inner.unix_paths.remove(&(slot.owner, path));
        }
    }
}

pub(crate) fn close_node(inner: &mut NetInner, node: &NodeId, wakers: &mut Vec<Waker>) {
    let listeners: Vec<SocketToken> = inner
        .unix_listeners
        .iter()
        .filter(|(_, slot)| slot.owner == *node)
        .map(|(token, _)| *token)
        .collect();
    for token in listeners {
        if let Some(slot) = inner.unix_listeners.get_mut(&token) {
            slot.closed = true;
            if let Some(waker) = slot.waker.take() {
                wakers.push(waker);
            }
            let owner = slot.owner.clone();
            let path = slot.path.clone();
            inner.unix_paths.remove(&(owner, path));
        }
    }
    let streams: Vec<SocketToken> = inner
        .unix_streams
        .iter()
        .filter(|(_, slot)| slot.owner == *node)
        .map(|(token, _)| *token)
        .collect();
    for token in streams {
        if let Some(slot) = inner.unix_streams.get_mut(&token) {
            slot.closed = true;
            if let Some(waker) = slot.read_waker.take() {
                wakers.push(waker);
            }
            if let Some(waker) = slot.write_waker.take() {
                wakers.push(waker);
            }
        }
    }
    let dgrams: Vec<SocketToken> = inner
        .unix_dgrams
        .iter()
        .filter(|(_, slot)| slot.owner == *node)
        .map(|(token, _)| *token)
        .collect();
    for token in dgrams {
        if let Some(slot) = inner.unix_dgrams.get_mut(&token) {
            slot.closed = true;
            if let Some(path) = slot.path.clone() {
                inner.unix_paths.remove(&(slot.owner.clone(), path));
            }
            if let Some(waker) = slot.waker.take() {
                wakers.push(waker);
            }
        }
    }
    inner.unix_paths.retain(|(owner, _), _| owner != node);
}
