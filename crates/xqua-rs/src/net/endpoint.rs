use std::{
    collections::{BTreeMap, VecDeque},
    future::Future,
    io::{self, ErrorKind},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

use super::{
    MAX_FRAME_BYTES, SimNetwork,
    core::{self, NetInner, Outbound, PortNamespace, SocketToken, TransitBody},
    dns::ToSimSocketAddrs,
    ipvs::{IpvsProtocol, ServiceAddr},
};
use crate::node::NodeId;

pub const MAX_ENDPOINT_MAILBOX_MESSAGES: usize = 4_096;
pub type Tag = u64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaggedMessage {
    pub from: SocketAddr,
    pub tag: Tag,
    pub payload: Vec<u8>,
}

#[derive(Debug)]
pub(crate) struct EndpointSlot {
    pub owner: NodeId,
    pub generation: u64,
    pub local: SocketAddr,
    pub closed: bool,
    pub mailbox: BTreeMap<Tag, VecDeque<TaggedMessage>>,
    pub queued: usize,
    pub overflow: u64,
    pub waker: Option<Waker>,
}

pub(crate) fn deliver(
    inner: &mut NetInner,
    dst: SocketAddr,
    from: SocketAddr,
    tag: Tag,
    payload: Vec<u8>,
    wakers: &mut Vec<Waker>,
) {
    let Some(token) = inner.endpoint_by_addr.get(&dst).copied() else {
        return;
    };
    let Some(slot) = inner.endpoints.get_mut(&token) else {
        return;
    };
    if slot.queued >= MAX_ENDPOINT_MAILBOX_MESSAGES {
        slot.overflow = slot.overflow.saturating_add(1);
        return;
    }
    slot.mailbox
        .entry(tag)
        .or_default()
        .push_back(TaggedMessage { from, tag, payload });
    slot.queued = slot.queued.saturating_add(1);
    if let Some(waker) = slot.waker.take() {
        wakers.push(waker);
    }
}

pub struct SimEndpoint {
    net: Arc<SimNetwork>,
    token: SocketToken,
}

impl SimEndpoint {
    pub fn bind(net: &Arc<SimNetwork>, addr: impl ToSimSocketAddrs) -> io::Result<Self> {
        let mut inner = net.lock_inner();
        let addrs = addr.to_sim_socket_addrs(&inner.dns)?;
        let Some(addr) = addrs.into_iter().next() else {
            return Err(io::Error::new(ErrorKind::NotFound, "empty bind address"));
        };
        let ip = core::concretize_ip(&inner, addr.ip())?;
        let owner = core::require_bindable(&inner, ip)?;
        let generation = inner
            .generations
            .get(&owner)
            .map(|(_, r#gen)| *r#gen)
            .unwrap_or(1);
        let token = SocketToken(inner.alloc_token());
        let port = if addr.port() == 0 {
            core::alloc_ephemeral(&mut inner, ip, PortNamespace::Endpoint, token)?
        } else {
            core::alloc_specific(&mut inner, ip, PortNamespace::Endpoint, addr.port(), token)?;
            addr.port()
        };
        let local = SocketAddr::new(ip, port);
        inner.endpoints.insert(
            token,
            EndpointSlot {
                owner,
                generation,
                local,
                closed: false,
                mailbox: BTreeMap::new(),
                queued: 0,
                overflow: 0,
                waker: None,
            },
        );
        inner.endpoint_by_addr.insert(local, token);
        drop(inner);
        Ok(Self {
            net: Arc::clone(net),
            token,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        let inner = self.net.lock_inner();
        self.slot(&inner).map(|slot| slot.local)
    }

    pub fn dropped_mailbox_overflow(&self) -> u64 {
        let inner = self.net.lock_inner();
        inner
            .endpoints
            .get(&self.token)
            .map(|slot| slot.overflow)
            .unwrap_or(0)
    }

    pub(crate) fn network(&self) -> &Arc<SimNetwork> {
        &self.net
    }

    pub(crate) fn owner_node(&self) -> Option<NodeId> {
        let inner = self.net.lock_inner();
        inner
            .endpoints
            .get(&self.token)
            .map(|slot| slot.owner.clone())
    }

    pub fn send_to(&self, dst: SocketAddr, tag: Tag, payload: &[u8]) -> io::Result<()> {
        if payload.len() > MAX_FRAME_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "frame exceeds 16 MiB cap",
            ));
        }
        let (owner, src, real_dst) = {
            let mut inner = self.net.lock_inner();
            let slot = self.slot(&inner)?;
            if core::socket_dead(&inner, &slot.owner, slot.generation, slot.closed) {
                return Err(io::Error::new(ErrorKind::BrokenPipe, "endpoint closed"));
            }
            let owner = slot.owner.clone();
            let src = slot.local;
            let real_dst = if inner.ipvs.contains(&ServiceAddr::endpoint(dst)) {
                let choice = {
                    let mut ipvs = std::mem::take(&mut inner.ipvs);
                    let choice = ipvs.select_backend(ServiceAddr::endpoint(dst), src, |ip| {
                        core::ip_healthy(&inner, ip)
                    });
                    inner.ipvs = ipvs;
                    choice
                };
                choice.ok_or_else(|| {
                    io::Error::new(ErrorKind::HostUnreachable, "vip has no healthy backend")
                })?
            } else {
                dst
            };
            let _ = IpvsProtocol::Endpoint;
            (owner, src, real_dst)
        };
        self.net.submit_outbound(Outbound {
            from_node: owner,
            src,
            dst: real_dst,
            wire_len: payload.len(),
            body: TransitBody::Endpoint {
                tag,
                payload: payload.to_vec(),
            },
        })
    }

    pub fn try_recv_from(&self, tag: Tag) -> io::Result<Option<TaggedMessage>> {
        let mut inner = self.net.lock_inner();
        let (owner, generation, closed) = {
            let slot = self.slot(&inner)?;
            (slot.owner.clone(), slot.generation, slot.closed)
        };
        if core::socket_dead(&inner, &owner, generation, closed) {
            return Err(io::Error::new(ErrorKind::ConnectionReset, "endpoint reset"));
        }
        let slot = inner.endpoints.get_mut(&self.token).unwrap();
        let Some(queue) = slot.mailbox.get_mut(&tag) else {
            return Ok(None);
        };
        let message = queue.pop_front();
        if queue.is_empty() {
            slot.mailbox.remove(&tag);
        }
        if message.is_some() {
            slot.queued = slot.queued.saturating_sub(1);
        }
        Ok(message)
    }

    pub fn poll_recv_tagged(
        &self,
        cx: &mut Context<'_>,
        tag: Tag,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        match self.try_recv_from(tag) {
            Ok(Some(message)) => {
                Poll::Ready(Ok((copy_payload(buf, &message.payload), message.from)))
            }
            Ok(None) => {
                self.park(cx);
                Poll::Pending
            }
            Err(err) => Poll::Ready(Err(err)),
        }
    }

    pub fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr, Tag)>> {
        let mut inner = self.net.lock_inner();
        let dead = match inner.endpoints.get(&self.token) {
            Some(slot) => core::socket_dead(&inner, &slot.owner, slot.generation, slot.closed),
            None => true,
        };
        if dead {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::ConnectionReset,
                "endpoint reset",
            )));
        }
        let slot = inner.endpoints.get_mut(&self.token).unwrap();
        if let Some(tag) = slot.mailbox.keys().next().copied() {
            let message = slot
                .mailbox
                .get_mut(&tag)
                .and_then(|queue| queue.pop_front());
            if slot.mailbox.get(&tag).is_some_and(|queue| queue.is_empty()) {
                slot.mailbox.remove(&tag);
            }
            if let Some(message) = message {
                slot.queued = slot.queued.saturating_sub(1);
                return Poll::Ready(Ok((
                    copy_payload(buf, &message.payload),
                    message.from,
                    message.tag,
                )));
            }
        }
        slot.waker = Some(cx.waker().clone());
        Poll::Pending
    }

    pub fn recv_tagged(&self, tag: Tag) -> RecvTagged<'_> {
        RecvTagged {
            endpoint: self,
            tag,
        }
    }

    pub fn recv_from(&self) -> RecvAny<'_> {
        RecvAny { endpoint: self }
    }

    fn try_recv_any(&self) -> io::Result<Option<TaggedMessage>> {
        let mut inner = self.net.lock_inner();
        let dead = match inner.endpoints.get(&self.token) {
            Some(slot) => core::socket_dead(&inner, &slot.owner, slot.generation, slot.closed),
            None => true,
        };
        if dead {
            return Err(io::Error::new(ErrorKind::ConnectionReset, "endpoint reset"));
        }
        let slot = inner.endpoints.get_mut(&self.token).unwrap();
        let Some(tag) = slot.mailbox.keys().next().copied() else {
            return Ok(None);
        };
        let message = slot
            .mailbox
            .get_mut(&tag)
            .and_then(|queue| queue.pop_front());
        if slot.mailbox.get(&tag).is_some_and(|queue| queue.is_empty()) {
            slot.mailbox.remove(&tag);
        }
        if message.is_some() {
            slot.queued = slot.queued.saturating_sub(1);
        }
        Ok(message)
    }

    fn park(&self, cx: &mut Context<'_>) {
        let mut inner = self.net.lock_inner();
        if let Some(slot) = inner.endpoints.get_mut(&self.token) {
            slot.waker = Some(cx.waker().clone());
        }
    }

    fn slot<'a>(&self, inner: &'a NetInner) -> io::Result<&'a EndpointSlot> {
        inner
            .endpoints
            .get(&self.token)
            .ok_or_else(|| io::Error::new(ErrorKind::ConnectionReset, "endpoint reset"))
    }
}

impl Drop for SimEndpoint {
    fn drop(&mut self) {
        let mut inner = self.net.lock_inner();
        if let Some(slot) = inner.endpoints.remove(&self.token) {
            inner.endpoint_by_addr.remove(&slot.local);
            core::unbind_port(
                &mut inner,
                slot.local.ip(),
                PortNamespace::Endpoint,
                slot.local.port(),
                self.token,
            );
            if let Some(waker) = slot.waker {
                drop(inner);
                waker.wake();
            }
        }
    }
}

fn copy_payload(buf: &mut [u8], payload: &[u8]) -> usize {
    let n = buf.len().min(payload.len());
    buf[..n].copy_from_slice(&payload[..n]);
    n
}

pub struct RecvTagged<'a> {
    endpoint: &'a SimEndpoint,
    tag: Tag,
}

impl Future for RecvTagged<'_> {
    type Output = io::Result<TaggedMessage>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.endpoint.try_recv_from(self.tag) {
            Ok(Some(message)) => Poll::Ready(Ok(message)),
            Ok(None) => {
                self.endpoint.park(cx);
                Poll::Pending
            }
            Err(err) => Poll::Ready(Err(err)),
        }
    }
}

pub struct RecvAny<'a> {
    endpoint: &'a SimEndpoint,
}

impl Future for RecvAny<'_> {
    type Output = io::Result<TaggedMessage>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.endpoint.try_recv_any() {
            Ok(Some(message)) => Poll::Ready(Ok(message)),
            Ok(None) => {
                self.endpoint.park(cx);
                Poll::Pending
            }
            Err(err) => Poll::Ready(Err(err)),
        }
    }
}

pub(crate) fn close_node(inner: &mut NetInner, node: &NodeId, wakers: &mut Vec<Waker>) {
    let tokens: Vec<SocketToken> = inner
        .endpoints
        .iter()
        .filter(|(_, slot)| slot.owner == *node)
        .map(|(token, _)| *token)
        .collect();
    for token in tokens {
        let local = {
            let Some(slot) = inner.endpoints.get_mut(&token) else {
                continue;
            };
            slot.closed = true;
            if let Some(waker) = slot.waker.take() {
                wakers.push(waker);
            }
            slot.local
        };
        core::unbind_port(
            inner,
            local.ip(),
            PortNamespace::Endpoint,
            local.port(),
            token,
        );
        inner.endpoint_by_addr.remove(&local);
    }
}
