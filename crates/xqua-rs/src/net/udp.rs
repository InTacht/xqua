use std::{
    collections::VecDeque,
    io::{self, ErrorKind},
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll, Waker},
};

use super::{
    MAX_FRAME_BYTES, SimNetwork,
    core::{self, NetInner, Outbound, PortNamespace, SocketToken, TransitBody},
    dns::ToSimSocketAddrs,
    ipvs::ServiceAddr,
};
use crate::node::NodeId;

pub const MAX_UDP_MAILBOX_DATAGRAMS: usize = 4_096;

#[derive(Debug)]
pub(crate) struct UdpSlot {
    pub owner: NodeId,
    pub generation: u64,
    pub local: SocketAddr,
    pub peer: Option<SocketAddr>,
    pub closed: bool,
    pub mailbox: VecDeque<(SocketAddr, Vec<u8>)>,
    pub overflow: u64,
    pub waker: Option<Waker>,
}

pub(crate) fn deliver(
    inner: &mut NetInner,
    dst: SocketAddr,
    from: SocketAddr,
    payload: Vec<u8>,
    wakers: &mut Vec<Waker>,
) {
    let Some(token) = inner.udp_by_addr.get(&dst).copied() else {
        return;
    };
    let Some(slot) = inner.udps.get_mut(&token) else {
        return;
    };
    if slot.mailbox.len() >= MAX_UDP_MAILBOX_DATAGRAMS {
        slot.overflow = slot.overflow.saturating_add(1);
        return;
    }
    slot.mailbox.push_back((from, payload));
    if let Some(waker) = slot.waker.take() {
        wakers.push(waker);
    }
}

pub struct SimUdpSocket {
    net: Arc<SimNetwork>,
    token: SocketToken,
}

impl SimUdpSocket {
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
            core::alloc_ephemeral(&mut inner, ip, PortNamespace::Udp, token)?
        } else {
            core::alloc_specific(&mut inner, ip, PortNamespace::Udp, addr.port(), token)?;
            addr.port()
        };
        let local = SocketAddr::new(ip, port);
        inner.udps.insert(
            token,
            UdpSlot {
                owner,
                generation,
                local,
                peer: None,
                closed: false,
                mailbox: VecDeque::new(),
                overflow: 0,
                waker: None,
            },
        );
        inner.udp_by_addr.insert(local, token);
        drop(inner);
        Ok(Self {
            net: Arc::clone(net),
            token,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        let inner = self.net.lock_inner();
        inner
            .udps
            .get(&self.token)
            .map(|slot| slot.local)
            .ok_or_else(|| io::Error::new(ErrorKind::NotConnected, "udp closed"))
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        let inner = self.net.lock_inner();
        let slot = inner
            .udps
            .get(&self.token)
            .ok_or_else(|| io::Error::new(ErrorKind::NotConnected, "udp closed"))?;
        slot.peer
            .ok_or_else(|| io::Error::new(ErrorKind::NotConnected, "udp not connected"))
    }

    pub fn dropped_mailbox_overflow(&self) -> u64 {
        let inner = self.net.lock_inner();
        inner
            .udps
            .get(&self.token)
            .map(|slot| slot.overflow)
            .unwrap_or(0)
    }

    pub fn connect(&self, dst: SocketAddr) -> io::Result<()> {
        let mut inner = self.net.lock_inner();
        let (owner, generation, closed, src) = {
            let slot = inner
                .udps
                .get(&self.token)
                .ok_or_else(|| io::Error::new(ErrorKind::BrokenPipe, "udp closed"))?;
            (slot.owner.clone(), slot.generation, slot.closed, slot.local)
        };
        if core::socket_dead(&inner, &owner, generation, closed) {
            return Err(io::Error::new(ErrorKind::BrokenPipe, "udp closed"));
        }
        let real = resolve_udp(&mut inner, dst, src)?;
        if let Some(slot) = inner.udps.get_mut(&self.token) {
            slot.peer = Some(real);
        }
        Ok(())
    }

    pub fn send_to(&self, dst: SocketAddr, payload: &[u8]) -> io::Result<()> {
        self.send_resolved(Some(dst), payload, false)
    }

    pub fn send(&self, payload: &[u8]) -> io::Result<()> {
        self.send_resolved(None, payload, true)
    }

    fn send_resolved(
        &self,
        dst: Option<SocketAddr>,
        payload: &[u8],
        require_peer: bool,
    ) -> io::Result<()> {
        if payload.len() > MAX_FRAME_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "frame exceeds 16 MiB cap",
            ));
        }
        let (owner, src, real_dst) = {
            let mut inner = self.net.lock_inner();
            let (owner, generation, closed, src, peer) = {
                let slot = inner
                    .udps
                    .get(&self.token)
                    .ok_or_else(|| io::Error::new(ErrorKind::BrokenPipe, "udp closed"))?;
                (
                    slot.owner.clone(),
                    slot.generation,
                    slot.closed,
                    slot.local,
                    slot.peer,
                )
            };
            if core::socket_dead(&inner, &owner, generation, closed) {
                return Err(io::Error::new(ErrorKind::BrokenPipe, "udp closed"));
            }
            let dst = if require_peer {
                peer.ok_or_else(|| io::Error::new(ErrorKind::NotConnected, "udp not connected"))?
            } else {
                dst.ok_or_else(|| {
                    io::Error::new(ErrorKind::NotConnected, "udp missing destination")
                })?
            };
            let real = if require_peer {
                dst
            } else {
                resolve_udp(&mut inner, dst, src)?
            };
            (owner, src, real)
        };
        self.net.submit_outbound(Outbound {
            from_node: owner,
            src,
            dst: real_dst,
            wire_len: payload.len(),
            body: TransitBody::Udp {
                payload: payload.to_vec(),
            },
        })
    }

    pub fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.recv_inner(buf, false)
    }

    pub fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.recv_inner(buf, true).map(|(n, _)| n)
    }

    fn recv_inner(&self, buf: &mut [u8], only_peer: bool) -> io::Result<(usize, SocketAddr)> {
        let mut inner = self.net.lock_inner();
        let (owner, generation, closed, peer) = {
            let slot = inner
                .udps
                .get(&self.token)
                .ok_or_else(|| io::Error::new(ErrorKind::ConnectionReset, "udp reset"))?;
            (slot.owner.clone(), slot.generation, slot.closed, slot.peer)
        };
        if core::socket_dead(&inner, &owner, generation, closed) {
            return Err(io::Error::new(ErrorKind::ConnectionReset, "udp reset"));
        }
        let slot = inner.udps.get_mut(&self.token).unwrap();
        let index = if only_peer {
            let peer =
                peer.ok_or_else(|| io::Error::new(ErrorKind::NotConnected, "udp not connected"))?;
            slot.mailbox.iter().position(|(from, _)| *from == peer)
        } else {
            (!slot.mailbox.is_empty()).then_some(0)
        };
        let Some(index) = index else {
            return Err(io::Error::new(ErrorKind::WouldBlock, "udp mailbox empty"));
        };
        let (from, payload) = slot.mailbox.remove(index).unwrap();
        let n = buf.len().min(payload.len());
        buf[..n].copy_from_slice(&payload[..n]);
        Ok((n, from))
    }

    pub fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        match self.try_recv_from(buf) {
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                self.park(cx);
                Poll::Pending
            }
            other => Poll::Ready(other),
        }
    }

    pub fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        match self.try_recv(buf) {
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                self.park(cx);
                Poll::Pending
            }
            other => Poll::Ready(other),
        }
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        std::future::poll_fn(|cx| self.poll_recv_from(cx, buf)).await
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        std::future::poll_fn(|cx| self.poll_recv(cx, buf)).await
    }

    fn park(&self, cx: &mut Context<'_>) {
        let mut inner = self.net.lock_inner();
        if let Some(slot) = inner.udps.get_mut(&self.token) {
            slot.waker = Some(cx.waker().clone());
        }
    }
}

impl Drop for SimUdpSocket {
    fn drop(&mut self) {
        let mut inner = self.net.lock_inner();
        if let Some(slot) = inner.udps.remove(&self.token) {
            inner.udp_by_addr.remove(&slot.local);
            core::unbind_port(
                &mut inner,
                slot.local.ip(),
                PortNamespace::Udp,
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

fn resolve_udp(inner: &mut NetInner, dst: SocketAddr, src: SocketAddr) -> io::Result<SocketAddr> {
    let vip = ServiceAddr::udp(dst);
    if !inner.ipvs.contains(&vip) {
        return Ok(dst);
    }
    let mut ipvs = std::mem::take(&mut inner.ipvs);
    let choice = ipvs.select_backend(vip, src, |ip| core::ip_healthy(inner, ip));
    inner.ipvs = ipvs;
    choice.ok_or_else(|| io::Error::new(ErrorKind::HostUnreachable, "vip has no healthy backend"))
}

pub(crate) fn close_node(inner: &mut NetInner, node: &NodeId, wakers: &mut Vec<Waker>) {
    let tokens: Vec<SocketToken> = inner
        .udps
        .iter()
        .filter(|(_, slot)| slot.owner == *node)
        .map(|(token, _)| *token)
        .collect();
    for token in tokens {
        let local = inner.udps.get(&token).map(|slot| slot.local);
        if let Some(slot) = inner.udps.get_mut(&token) {
            slot.closed = true;
            if let Some(waker) = slot.waker.take() {
                wakers.push(waker);
            }
        }
        if let Some(local) = local {
            core::unbind_port(inner, local.ip(), PortNamespace::Udp, local.port(), token);
            inner.udp_by_addr.remove(&local);
        }
    }
}
