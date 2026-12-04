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
    core::{self, NetInner, Outbound, PortNamespace, SocketToken, TransitBody, unbind_port},
    dns::ToSimSocketAddrs,
    ipvs::ServiceAddr,
};
use crate::node::NodeId;

pub const DEFAULT_CONNECT_TIMEOUT_NS: u64 = 5_000_000_000;
pub const DEFAULT_RTO_INITIAL_NS: u64 = 50_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpConfig {
    pub connect_timeout_ns: u64,
    pub rto_initial_ns: u64,
    pub max_retransmits: u32,
    pub mss_bytes: usize,
    pub send_buf_bytes: usize,
    pub recv_buf_bytes: usize,
    pub accept_backlog: usize,
    pub nodelay: bool,
}

impl Default for TcpConfig {
    fn default() -> Self {
        Self {
            connect_timeout_ns: DEFAULT_CONNECT_TIMEOUT_NS,
            rto_initial_ns: DEFAULT_RTO_INITIAL_NS,
            max_retransmits: 8,
            mss_bytes: 16_384,
            send_buf_bytes: 65_536,
            recv_buf_bytes: 65_536,
            accept_backlog: 128,
            nodelay: true,
        }
    }
}

impl TcpConfig {
    pub fn normalized(self) -> Self {
        Self {
            connect_timeout_ns: self.connect_timeout_ns.max(1),
            rto_initial_ns: self.rto_initial_ns.max(1),
            max_retransmits: self.max_retransmits.max(1),
            mss_bytes: self.mss_bytes.clamp(1, MAX_FRAME_BYTES),
            send_buf_bytes: self.send_buf_bytes.max(1),
            recv_buf_bytes: self.recv_buf_bytes.max(1),
            accept_backlog: self.accept_backlog.max(1),
            nodelay: self.nodelay,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    Established,
    FinWait,
    CloseWait,
    Reset,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Side {
    Client,
    Server,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ConnKey {
    pub conn_id: u64,
    pub client: SocketAddr,
    pub server: SocketAddr,
}

#[derive(Clone, Debug)]
pub(crate) enum TcpKind {
    Syn,
    SynAck { rwnd: u32 },
    Ack { ack_seq: u64, rwnd: u32 },
    Data { seq: u64, bytes: Vec<u8> },
    Fin { seq: u64 },
    Rst,
}

#[derive(Clone, Debug)]
pub(crate) struct TcpSegment {
    pub key: ConnKey,
    pub kind: TcpKind,
}

#[derive(Debug)]
pub(crate) struct TcpRole {
    pub token: SocketToken,
    pub owner: NodeId,
    pub generation: u64,
    pub state: TcpState,
    pub closed: bool,
    pub nodelay: bool,
    pub peer_rwnd: u32,
    pub last_advertised: u32,
    pub write_una: u64,
    pub unacked: VecDeque<u8>,
    pub unsent: VecDeque<u8>,
    pub retransmit_attempt: u32,
    pub fin_queued: bool,
    pub fin_sent: bool,
    pub fin_acked: bool,
    pub fin_seq: u64,
    pub graceful: bool,
    pub next_expected: u64,
    pub recv_ready: VecDeque<u8>,
    pub reassembly: BTreeMap<u64, Vec<u8>>,
    pub reassembly_bytes: usize,
    pub fin_at: Option<u64>,
    pub peer_eof: bool,
    pub client_confirmed: bool,
    pub handshake_deadline_ns: Option<u64>,
    pub syn_attempt: u32,
    pub connect_deadline_ns: u64,
    pub timer: Option<(u64, u64)>,
    pub read_waker: Option<Waker>,
    pub write_waker: Option<Waker>,
    pub connect_waker: Option<Waker>,
    pub accepted: bool,
    pub fail: Option<ErrorKind>,
}

#[derive(Debug)]
pub(crate) struct TcpConn {
    pub cfg: TcpConfig,
    pub client: Option<TcpRole>,
    pub server: Option<TcpRole>,
}

#[derive(Debug)]
pub(crate) struct ListenerSlot {
    pub token: SocketToken,
    pub owner: NodeId,
    pub generation: u64,
    pub local: SocketAddr,
    pub closed: bool,
    pub backlog: usize,
    pub accept_queue: VecDeque<ConnKey>,
    pub waker: Option<Waker>,
}

#[derive(Clone, Debug)]
pub(crate) enum TcpTimer {
    Handshake { key: ConnKey, side: Side },
    Retransmit { key: ConnKey, side: Side },
}

pub(crate) fn alloc_conn_id(inner: &mut NetInner) -> u64 {
    let id = inner.next_conn.max(1);
    inner.next_conn = id.saturating_add(1);
    id
}

fn fail_io(kind: ErrorKind, msg: &str) -> io::Error {
    io::Error::new(kind, msg)
}

fn shift_rto(base: u64, shift: u32) -> u64 {
    base.checked_shl(shift).unwrap_or(u64::MAX)
}

fn half(conn: &TcpConn, side: Side) -> Option<&TcpRole> {
    match side {
        Side::Client => conn.client.as_ref(),
        Side::Server => conn.server.as_ref(),
    }
}

fn half_mut(conn: &mut TcpConn, side: Side) -> Option<&mut TcpRole> {
    match side {
        Side::Client => conn.client.as_mut(),
        Side::Server => conn.server.as_mut(),
    }
}

fn buffered(role: &TcpRole) -> usize {
    role.recv_ready.len() + role.reassembly_bytes
}

fn rwnd_of(role: &TcpRole, cfg: &TcpConfig) -> u32 {
    cfg.recv_buf_bytes.saturating_sub(buffered(role)) as u32
}

fn push_seg(
    outgoing: &mut Vec<Outbound>,
    from: &NodeId,
    dst: SocketAddr,
    src: SocketAddr,
    key: ConnKey,
    kind: TcpKind,
) {
    let wire_len = match &kind {
        TcpKind::Data { bytes, .. } => bytes.len(),
        _ => 0,
    };
    outgoing.push(Outbound {
        from_node: from.clone(),
        src,
        dst,
        wire_len,
        body: TransitBody::Tcp(TcpSegment { key, kind }),
    });
}

fn local_peer(side: Side, key: ConnKey) -> (SocketAddr, SocketAddr) {
    match side {
        Side::Client => (key.client, key.server),
        Side::Server => (key.server, key.client),
    }
}

fn arm_at(inner: &mut NetInner, key: ConnKey, side: Side, due: u64, timer: TcpTimer) {
    let old = inner
        .conns
        .get_mut(&key)
        .and_then(|conn| half_mut(conn, side))
        .and_then(|role| role.timer.take());
    if let Some(old) = old {
        inner.tcp_timers.remove(&old);
    }
    inner.timer_seq = inner.timer_seq.saturating_add(1);
    let id = inner.timer_seq;
    inner.tcp_timers.insert((due, id), timer);
    if let Some(conn) = inner.conns.get_mut(&key)
        && let Some(role) = half_mut(conn, side)
    {
        role.timer = Some((due, id));
    }
}

fn clear_timer(inner: &mut NetInner, key: ConnKey, side: Side) {
    let old = inner
        .conns
        .get_mut(&key)
        .and_then(|conn| half_mut(conn, side))
        .and_then(|role| role.timer.take());
    if let Some(old) = old {
        inner.tcp_timers.remove(&old);
    }
}

fn wake_opt(slot: &mut Option<Waker>, out: &mut Vec<Waker>) {
    if let Some(waker) = slot.take() {
        out.push(waker);
    }
}

fn index_token(inner: &mut NetInner, token: SocketToken, key: ConnKey, side: Side) {
    inner.tcp_tokens.insert(token, (key, side));
}

fn retire_side(inner: &mut NetInner, key: ConnKey, side: Side, wakers: &mut Vec<Waker>) {
    let Some(conn) = inner.conns.get_mut(&key) else {
        return;
    };
    let cfg_recv = conn.cfg.recv_buf_bytes;
    let _ = cfg_recv;
    let taken = match side {
        Side::Client => conn.client.take(),
        Side::Server => conn.server.take(),
    };
    if let Some(mut role) = taken {
        if let Some(old) = role.timer.take() {
            inner.tcp_timers.remove(&old);
        }
        wake_opt(&mut role.read_waker, wakers);
        wake_opt(&mut role.write_waker, wakers);
        wake_opt(&mut role.connect_waker, wakers);
        if let Some(kind) = role.fail {
            inner.tcp_errors.insert(role.token, kind);
        }
        inner.tcp_tokens.remove(&role.token);
        if side == Side::Client {
            unbind_port(
                inner,
                key.client.ip(),
                PortNamespace::Tcp,
                key.client.port(),
                role.token,
            );
        }
    }
    let empty = inner
        .conns
        .get(&key)
        .is_some_and(|conn| conn.client.is_none() && conn.server.is_none());
    if empty {
        inner.conns.remove(&key);
    }
}

fn mark_reset(
    inner: &mut NetInner,
    key: ConnKey,
    side: Side,
    kind: ErrorKind,
    wakers: &mut Vec<Waker>,
) {
    if let Some(conn) = inner.conns.get_mut(&key)
        && let Some(role) = half_mut(conn, side)
    {
        role.state = TcpState::Reset;
        role.fail = Some(kind);
        role.closed = true;
    }
    retire_side(inner, key, side, wakers);
}

pub(crate) fn deliver_segment(
    inner: &mut NetInner,
    seg: TcpSegment,
    dst: SocketAddr,
    now: u64,
    outgoing: &mut Vec<Outbound>,
    wakers: &mut Vec<Waker>,
) {
    let side = if dst == seg.key.client {
        Side::Client
    } else if dst == seg.key.server {
        Side::Server
    } else {
        return;
    };
    match seg.kind {
        TcpKind::Syn => {
            if side == Side::Server {
                on_syn(inner, seg.key, now, outgoing, wakers);
            }
        }
        TcpKind::SynAck { rwnd } => {
            if side == Side::Client {
                on_syn_ack(inner, seg.key, rwnd, now, outgoing, wakers);
            }
        }
        TcpKind::Ack { ack_seq, rwnd } => {
            on_ack(inner, seg.key, side, ack_seq, rwnd, now, outgoing, wakers);
        }
        TcpKind::Data { seq, bytes } => {
            on_data(inner, seg.key, side, seq, bytes, now, outgoing, wakers);
        }
        TcpKind::Fin { seq } => on_fin(inner, seg.key, side, seq, now, outgoing, wakers),
        TcpKind::Rst => on_rst(inner, seg.key, side, wakers),
    }
}

fn on_syn(
    inner: &mut NetInner,
    key: ConnKey,
    now: u64,
    outgoing: &mut Vec<Outbound>,
    wakers: &mut Vec<Waker>,
) {
    if let Some(conn) = inner.conns.get(&key)
        && conn.server.is_some()
    {
        let rwnd = conn
            .server
            .as_ref()
            .map(|role| rwnd_of(role, &conn.cfg))
            .unwrap_or(0);
        if let Some(server) = conn.server.as_ref() {
            push_seg(
                outgoing,
                &server.owner,
                key.client,
                key.server,
                key,
                TcpKind::SynAck { rwnd },
            );
        }
        return;
    }
    let Some(token) = inner.listener_by_addr.get(&key.server).copied() else {
        send_rst_from_ip(inner, key, key.server.ip(), key.client, outgoing);
        return;
    };
    let Some(listener) = inner.listeners.get(&token) else {
        send_rst_from_ip(inner, key, key.server.ip(), key.client, outgoing);
        return;
    };
    if listener.closed
        || core::socket_dead(inner, &listener.owner, listener.generation, listener.closed)
    {
        send_rst_from_ip(inner, key, key.server.ip(), key.client, outgoing);
        return;
    }
    if listener.accept_queue.len() >= listener.backlog {
        return;
    }
    let owner = listener.owner.clone();
    let generation = listener.generation;
    let cfg = inner.tcp;
    let backlog_token = SocketToken(inner.alloc_token());
    let rwnd = cfg.recv_buf_bytes as u32;
    let deadline = now.saturating_add(cfg.connect_timeout_ns);
    let server = TcpRole {
        token: backlog_token,
        owner: owner.clone(),
        generation,
        state: TcpState::Established,
        closed: false,
        nodelay: cfg.nodelay,
        peer_rwnd: 0,
        last_advertised: rwnd,
        write_una: 0,
        unacked: VecDeque::new(),
        unsent: VecDeque::new(),
        retransmit_attempt: 0,
        fin_queued: false,
        fin_sent: false,
        fin_acked: false,
        fin_seq: 0,
        graceful: false,
        next_expected: 0,
        recv_ready: VecDeque::new(),
        reassembly: BTreeMap::new(),
        reassembly_bytes: 0,
        fin_at: None,
        peer_eof: false,
        client_confirmed: false,
        handshake_deadline_ns: Some(deadline),
        syn_attempt: 0,
        connect_deadline_ns: deadline,
        timer: None,
        read_waker: None,
        write_waker: None,
        connect_waker: None,
        accepted: false,
        fail: None,
    };
    let conn = inner.conns.entry(key).or_insert_with(|| TcpConn {
        cfg,
        client: None,
        server: None,
    });
    conn.cfg = cfg;
    conn.server = Some(server);
    index_token(inner, backlog_token, key, Side::Server);
    if let Some(listener) = inner.listeners.get_mut(&token) {
        listener.accept_queue.push_back(key);
        wake_opt(&mut listener.waker, wakers);
    }
    arm_at(
        inner,
        key,
        Side::Server,
        deadline.min(now.saturating_add(cfg.rto_initial_ns)),
        TcpTimer::Handshake {
            key,
            side: Side::Server,
        },
    );
    push_seg(
        outgoing,
        &owner,
        key.client,
        key.server,
        key,
        TcpKind::SynAck { rwnd },
    );
}

fn send_rst_from_ip(
    inner: &NetInner,
    key: ConnKey,
    src_ip: std::net::IpAddr,
    dst: SocketAddr,
    outgoing: &mut Vec<Outbound>,
) {
    let Some(owner) = inner.ip_node.get(&src_ip).cloned() else {
        return;
    };
    let src = if dst == key.client {
        key.server
    } else {
        key.client
    };
    push_seg(outgoing, &owner, dst, src, key, TcpKind::Rst);
}

fn on_syn_ack(
    inner: &mut NetInner,
    key: ConnKey,
    rwnd: u32,
    now: u64,
    outgoing: &mut Vec<Outbound>,
    wakers: &mut Vec<Waker>,
) {
    let owner;
    let advertised;
    let clear_after;
    {
        let Some(conn) = inner.conns.get_mut(&key) else {
            return;
        };
        let cfg = conn.cfg;
        let Some(client) = conn.client.as_mut() else {
            return;
        };
        if client.state == TcpState::Established {
            advertised = rwnd_of(client, &cfg);
            owner = client.owner.clone();
            clear_after = false;
        } else if client.state != TcpState::SynSent {
            return;
        } else {
            client.peer_rwnd = rwnd;
            client.state = TcpState::Established;
            advertised = rwnd_of(client, &cfg);
            client.last_advertised = advertised;
            owner = client.owner.clone();
            wake_opt(&mut client.connect_waker, wakers);
            clear_after = true;
        }
    }
    if clear_after {
        clear_timer(inner, key, Side::Client);
    }
    push_seg(
        outgoing,
        &owner,
        key.server,
        key.client,
        key,
        TcpKind::Ack {
            ack_seq: 0,
            rwnd: advertised,
        },
    );
    let _ = now;
}

fn confirm_server(inner: &mut NetInner, key: ConnKey) {
    let pending = inner.conns.get(&key).is_some_and(|conn| {
        conn.server
            .as_ref()
            .is_some_and(|server| !server.client_confirmed)
    });
    if !pending {
        return;
    }
    if let Some(conn) = inner.conns.get_mut(&key)
        && let Some(server) = conn.server.as_mut()
    {
        server.client_confirmed = true;
        server.handshake_deadline_ns = None;
    }
    clear_timer(inner, key, Side::Server);
}

// Segment fields map one-to-one to the wire format; bundling them into a
// struct would only add indirection on the hot path.
#[allow(clippy::too_many_arguments)]
fn on_ack(
    inner: &mut NetInner,
    key: ConnKey,
    side: Side,
    ack_seq: u64,
    rwnd: u32,
    now: u64,
    outgoing: &mut Vec<Outbound>,
    wakers: &mut Vec<Waker>,
) {
    if side == Side::Server {
        confirm_server(inner, key);
    }
    {
        let Some(conn) = inner.conns.get_mut(&key) else {
            return;
        };
        let Some(role) = half_mut(conn, side) else {
            return;
        };
        if matches!(
            role.state,
            TcpState::Reset | TcpState::SynSent | TcpState::Listen | TcpState::Closed
        ) && role.unacked.is_empty()
            && !role.fin_sent
        {
            return;
        }
        apply_ack(role, ack_seq, rwnd);
    }
    flush_half(inner, key, side, now, outgoing, wakers);
}

fn apply_ack(role: &mut TcpRole, ack_seq: u64, rwnd: u32) {
    role.peer_rwnd = rwnd;
    if ack_seq < role.write_una {
        return;
    }
    let advance = (ack_seq - role.write_una) as usize;
    if advance == 0 {
        if rwnd == 0 && role.unacked.is_empty() && !role.unsent.is_empty() {
            role.retransmit_attempt = 0;
        }
        return;
    }
    let from_unacked = advance.min(role.unacked.len());
    role.unacked.drain(..from_unacked);
    let rest = advance - from_unacked;
    if rest > 0 {
        let take = rest.min(role.unsent.len());
        role.unsent.drain(..take);
    }
    role.write_una = ack_seq;
    role.retransmit_attempt = 0;
    if role.fin_sent && role.unacked.is_empty() && role.unsent.is_empty() && ack_seq >= role.fin_seq
    {
        role.fin_acked = true;
        if (role.peer_eof || role.state == TcpState::FinWait && role.graceful)
            && (role.state == TcpState::CloseWait || role.peer_eof)
        {
            role.state = TcpState::Closed;
        }
        if role.state == TcpState::CloseWait {
            role.state = TcpState::Closed;
        }
    }
}

// Segment fields map one-to-one to the wire format; see `on_ack`.
#[allow(clippy::too_many_arguments)]
fn on_data(
    inner: &mut NetInner,
    key: ConnKey,
    side: Side,
    seq: u64,
    bytes: Vec<u8>,
    now: u64,
    outgoing: &mut Vec<Outbound>,
    wakers: &mut Vec<Waker>,
) {
    if side == Side::Server {
        confirm_server(inner, key);
    }
    deliver_payload(inner, key, side, seq, bytes, now, outgoing, wakers);
}

// Segment fields map one-to-one to the wire format; see `on_ack`.
#[allow(clippy::too_many_arguments)]
fn deliver_payload(
    inner: &mut NetInner,
    key: ConnKey,
    side: Side,
    seq: u64,
    bytes: Vec<u8>,
    now: u64,
    outgoing: &mut Vec<Outbound>,
    wakers: &mut Vec<Waker>,
) {
    let (local, _peer) = local_peer(side, key);
    let Some(conn) = inner.conns.get_mut(&key) else {
        return;
    };
    let cfg = conn.cfg;
    let Some(role) = half_mut(conn, side) else {
        return;
    };
    if role.state == TcpState::Reset || role.closed && role.fail.is_some() {
        return;
    }
    // Demux: a segment is for the side whose local address is the packet destination.
    // Both sides are attempted; ignore when the sequence is not relevant and the other
    // side owns the receive window. A side with no outstanding receive interest still
    // accepts in-order data addressed to it. We only ingest on the side that did not
    // send this sequence (the peer). The sender's write_una lives on the other side,
    // so ingesting on both would duplicate. Choose the side whose next_expected can
    // meet this seq, preferring an exact or future match.
    let relevant = seq >= role.next_expected
        || seq.saturating_add(bytes.len() as u64) > role.next_expected
        || role.fin_at.is_some();
    if !relevant
        && role.next_expected == 0
        && role.recv_ready.is_empty()
        && side == Side::Client
        && seq == 0
    {
        // Client does not receive its own SYN-carried data. Fall through to the check below.
    }
    let _ = local;
    ingest(role, &cfg, seq, bytes, wakers);
    pull_reassembly(role, &cfg, wakers);
    maybe_apply_fin(role);
    let advertised = rwnd_of(role, &cfg);
    role.last_advertised = advertised;
    let owner = role.owner.clone();
    let ack = role.next_expected;
    let (src, dst) = local_peer(side, key);
    if matches!(
        role.state,
        TcpState::Established | TcpState::FinWait | TcpState::CloseWait | TcpState::Closed
    ) {
        push_seg(
            outgoing,
            &owner,
            dst,
            src,
            key,
            TcpKind::Ack {
                ack_seq: ack,
                rwnd: advertised,
            },
        );
    }
    let _ = now;
}

fn ingest(
    role: &mut TcpRole,
    cfg: &TcpConfig,
    mut seq: u64,
    mut bytes: Vec<u8>,
    wakers: &mut Vec<Waker>,
) {
    if bytes.is_empty() {
        return;
    }
    let len = bytes.len() as u64;
    if seq.saturating_add(len) <= role.next_expected {
        return;
    }
    if seq < role.next_expected {
        let skip = (role.next_expected - seq) as usize;
        bytes.drain(..skip.min(bytes.len()));
        seq = role.next_expected;
    }
    if bytes.is_empty() {
        return;
    }
    if seq == role.next_expected {
        let space = cfg.recv_buf_bytes.saturating_sub(buffered(role));
        if space == 0 {
            return;
        }
        if bytes.len() > space {
            bytes.truncate(space);
        }
        role.next_expected = role.next_expected.saturating_add(bytes.len() as u64);
        role.recv_ready.extend(bytes);
        wake_opt(&mut role.read_waker, wakers);
        return;
    }
    let space = cfg.recv_buf_bytes.saturating_sub(buffered(role));
    if space == 0 || bytes.len() > space {
        return;
    }
    if let Some(existing) = role.reassembly.get(&seq) {
        if existing.len() >= bytes.len() {
            return;
        }
        role.reassembly_bytes -= existing.len();
    }
    role.reassembly_bytes += bytes.len();
    role.reassembly.insert(seq, bytes);
}

fn pull_reassembly(role: &mut TcpRole, cfg: &TcpConfig, wakers: &mut Vec<Waker>) {
    while let Some(seq) = role.reassembly.keys().next().copied() {
        if seq > role.next_expected {
            break;
        }
        let mut bytes = role.reassembly.remove(&seq).unwrap_or_default();
        role.reassembly_bytes = role.reassembly_bytes.saturating_sub(bytes.len());
        if seq.saturating_add(bytes.len() as u64) <= role.next_expected {
            continue;
        }
        if seq < role.next_expected {
            let skip = (role.next_expected - seq) as usize;
            if skip >= bytes.len() {
                continue;
            }
            bytes.drain(..skip);
        }
        let space = cfg.recv_buf_bytes.saturating_sub(buffered(role));
        if space == 0 {
            break;
        }
        if bytes.len() > space {
            let rest = bytes.split_off(space);
            let rest_at = role.next_expected.saturating_add(space as u64);
            role.recv_ready.extend(bytes);
            role.next_expected = rest_at;
            role.reassembly_bytes += rest.len();
            role.reassembly.insert(rest_at, rest);
            wake_opt(&mut role.read_waker, wakers);
            continue;
        }
        let n = bytes.len() as u64;
        role.recv_ready.extend(bytes);
        role.next_expected = role.next_expected.saturating_add(n);
        wake_opt(&mut role.read_waker, wakers);
    }
}

fn maybe_apply_fin(role: &mut TcpRole) {
    if role.peer_eof {
        return;
    }
    if role.fin_at == Some(role.next_expected) {
        role.fin_at = None;
        role.peer_eof = true;
        role.next_expected = role.next_expected.saturating_add(1);
        match role.state {
            TcpState::Established => role.state = TcpState::CloseWait,
            TcpState::FinWait if role.fin_acked => {
                role.state = TcpState::Closed;
            }
            _ => {}
        }
    }
}

fn on_fin(
    inner: &mut NetInner,
    key: ConnKey,
    side: Side,
    seq: u64,
    now: u64,
    outgoing: &mut Vec<Outbound>,
    wakers: &mut Vec<Waker>,
) {
    if side == Side::Server {
        confirm_server(inner, key);
    }
    apply_fin_side(inner, key, side, seq, now, outgoing, wakers);
}

fn apply_fin_side(
    inner: &mut NetInner,
    key: ConnKey,
    side: Side,
    seq: u64,
    now: u64,
    outgoing: &mut Vec<Outbound>,
    wakers: &mut Vec<Waker>,
) {
    let Some(conn) = inner.conns.get_mut(&key) else {
        return;
    };
    let cfg = conn.cfg;
    let Some(role) = half_mut(conn, side) else {
        return;
    };
    if matches!(
        role.state,
        TcpState::Reset | TcpState::SynSent | TcpState::Listen
    ) {
        return;
    }
    if seq < role.next_expected || role.peer_eof {
        let advertised = rwnd_of(role, &cfg);
        let owner = role.owner.clone();
        let ack = role.next_expected;
        let (src, dst) = local_peer(side, key);
        push_seg(
            outgoing,
            &owner,
            dst,
            src,
            key,
            TcpKind::Ack {
                ack_seq: ack,
                rwnd: advertised,
            },
        );
        return;
    }
    if seq == role.next_expected {
        role.peer_eof = true;
        role.next_expected = role.next_expected.saturating_add(1);
        match role.state {
            TcpState::Established => role.state = TcpState::CloseWait,
            TcpState::FinWait if role.fin_acked => {
                role.state = TcpState::Closed;
            }
            _ => {}
        }
        wake_opt(&mut role.read_waker, wakers);
    } else {
        role.fin_at = Some(seq);
    }
    let advertised = rwnd_of(role, &cfg);
    role.last_advertised = advertised;
    let owner = role.owner.clone();
    let ack = role.next_expected;
    let (src, dst) = local_peer(side, key);
    push_seg(
        outgoing,
        &owner,
        dst,
        src,
        key,
        TcpKind::Ack {
            ack_seq: ack,
            rwnd: advertised,
        },
    );
    let terminal = role.state == TcpState::Closed
        && role.fin_acked
        && role.unacked.is_empty()
        && role.unsent.is_empty();
    #[allow(dropping_references)]
    {
        drop(role);
        drop(conn);
    }
    if terminal {
        retire_side(inner, key, side, wakers);
    }
    let _ = now;
}

fn on_rst(inner: &mut NetInner, key: ConnKey, side: Side, wakers: &mut Vec<Waker>) {
    if side == Side::Client {
        let client_state = inner
            .conns
            .get(&key)
            .and_then(|conn| conn.client.as_ref())
            .map(|role| role.state);
        if client_state == Some(TcpState::SynSent) {
            mark_reset(
                inner,
                key,
                Side::Client,
                ErrorKind::ConnectionRefused,
                wakers,
            );
        } else if client_state.is_some() {
            mark_reset(inner, key, Side::Client, ErrorKind::ConnectionReset, wakers);
        }
        return;
    }
    let server_state = inner
        .conns
        .get(&key)
        .and_then(|conn| conn.server.as_ref())
        .map(|role| role.state);
    if server_state.is_some() {
        if let Some(conn) = inner.conns.get_mut(&key)
            && let Some(server) = conn.server.as_mut()
        {
            server.fail = Some(ErrorKind::ConnectionReset);
            server.state = TcpState::Reset;
            server.closed = true;
        }
        remove_from_accept_queues(inner, key);
        retire_side(inner, key, Side::Server, wakers);
    }
}

fn remove_from_accept_queues(inner: &mut NetInner, key: ConnKey) {
    for listener in inner.listeners.values_mut() {
        listener.accept_queue.retain(|queued| *queued != key);
    }
}

pub(crate) fn fire_timer(
    inner: &mut NetInner,
    timer: TcpTimer,
    now: u64,
    outgoing: &mut Vec<Outbound>,
    wakers: &mut Vec<Waker>,
) {
    match timer {
        TcpTimer::Handshake { key, side } => {
            if side == Side::Client {
                client_handshake_rto(inner, key, now, outgoing, wakers);
            } else {
                server_handshake_rto(inner, key, now, outgoing, wakers);
            }
        }
        TcpTimer::Retransmit { key, side } => {
            data_rto(inner, key, side, now, outgoing, wakers);
        }
    }
}

fn client_handshake_rto(
    inner: &mut NetInner,
    key: ConnKey,
    now: u64,
    outgoing: &mut Vec<Outbound>,
    wakers: &mut Vec<Waker>,
) {
    let decision = {
        let Some(conn) = inner.conns.get_mut(&key) else {
            return;
        };
        let cfg = conn.cfg;
        let Some(client) = conn.client.as_mut() else {
            return;
        };
        if client.state != TcpState::SynSent {
            return;
        }
        client.timer = None;
        if now >= client.connect_deadline_ns || client.syn_attempt >= cfg.max_retransmits {
            client.fail = Some(ErrorKind::TimedOut);
            client.state = TcpState::Reset;
            Some((true, client.owner.clone(), 0u64))
        } else {
            client.syn_attempt = client.syn_attempt.saturating_add(1);
            let shift = client.syn_attempt.min(16);
            let wait = shift_rto(cfg.rto_initial_ns, shift);
            let due = client.connect_deadline_ns.min(now.saturating_add(wait));
            Some((false, client.owner.clone(), due))
        }
    };
    let Some((timed_out, owner, due)) = decision else {
        return;
    };
    if timed_out {
        push_seg(outgoing, &owner, key.server, key.client, key, TcpKind::Rst);
        mark_reset(inner, key, Side::Client, ErrorKind::TimedOut, wakers);
        return;
    }
    arm_at(
        inner,
        key,
        Side::Client,
        due,
        TcpTimer::Handshake {
            key,
            side: Side::Client,
        },
    );
    push_seg(outgoing, &owner, key.server, key.client, key, TcpKind::Syn);
}

fn server_handshake_rto(
    inner: &mut NetInner,
    key: ConnKey,
    now: u64,
    outgoing: &mut Vec<Outbound>,
    wakers: &mut Vec<Waker>,
) {
    let action = {
        let Some(conn) = inner.conns.get_mut(&key) else {
            return;
        };
        let cfg = conn.cfg;
        let Some(server) = conn.server.as_mut() else {
            return;
        };
        if server.client_confirmed || server.state == TcpState::Reset {
            server.timer = None;
            return;
        }
        let deadline = server.handshake_deadline_ns.unwrap_or(now);
        server.timer = None;
        if now >= deadline || server.syn_attempt >= cfg.max_retransmits {
            server.fail = Some(ErrorKind::ConnectionReset);
            server.state = TcpState::Reset;
            server.closed = true;
            None
        } else {
            server.syn_attempt = server.syn_attempt.saturating_add(1);
            let shift = server.syn_attempt.min(16);
            let due = deadline.min(now.saturating_add(shift_rto(cfg.rto_initial_ns, shift)));
            let rwnd = rwnd_of(server, &cfg);
            Some((server.owner.clone(), rwnd, due))
        }
    };
    let Some((owner, rwnd, due)) = action else {
        remove_from_accept_queues(inner, key);
        retire_side(inner, key, Side::Server, wakers);
        return;
    };
    arm_at(
        inner,
        key,
        Side::Server,
        due,
        TcpTimer::Handshake {
            key,
            side: Side::Server,
        },
    );
    push_seg(
        outgoing,
        &owner,
        key.client,
        key.server,
        key,
        TcpKind::SynAck { rwnd },
    );
}

fn data_rto(
    inner: &mut NetInner,
    key: ConnKey,
    side: Side,
    now: u64,
    outgoing: &mut Vec<Outbound>,
    wakers: &mut Vec<Waker>,
) {
    enum Rto {
        Ignore,
        Timeout,
        Probe {
            due: u64,
            byte: u8,
            seq: u64,
            owner: NodeId,
        },
        Resend {
            due: u64,
            owner: NodeId,
            data: Option<Vec<u8>>,
            seq: u64,
            fin: bool,
            fin_seq: u64,
        },
    }
    let action = {
        let Some(conn) = inner.conns.get_mut(&key) else {
            return;
        };
        let cfg = conn.cfg;
        let Some(role) = half_mut(conn, side) else {
            return;
        };
        if role.unacked.is_empty()
            && !(role.fin_sent && !role.fin_acked)
            && !(role.peer_rwnd == 0 && !role.unsent.is_empty())
        {
            role.timer = None;
            Rto::Ignore
        } else {
            role.timer = None;
            let zero_probe =
                role.peer_rwnd == 0 && role.unacked.is_empty() && !role.unsent.is_empty();
            if zero_probe {
                role.retransmit_attempt = role.retransmit_attempt.saturating_add(1);
                if role.retransmit_attempt > cfg.max_retransmits {
                    Rto::Timeout
                } else {
                    let shift = role.retransmit_attempt.saturating_sub(1).min(16);
                    Rto::Probe {
                        due: now.saturating_add(shift_rto(cfg.rto_initial_ns, shift)),
                        byte: role.unsent[0],
                        seq: role.write_una,
                        owner: role.owner.clone(),
                    }
                }
            } else if role.retransmit_attempt >= cfg.max_retransmits {
                Rto::Timeout
            } else {
                role.retransmit_attempt = role.retransmit_attempt.saturating_add(1);
                let shift = role.retransmit_attempt.min(16);
                let data = if !role.unacked.is_empty() {
                    let n = cfg.mss_bytes.min(role.unacked.len());
                    Some(role.unacked.iter().take(n).copied().collect::<Vec<_>>())
                } else {
                    None
                };
                Rto::Resend {
                    due: now.saturating_add(shift_rto(cfg.rto_initial_ns, shift)),
                    owner: role.owner.clone(),
                    data,
                    seq: role.write_una,
                    fin: role.fin_sent && !role.fin_acked && role.unacked.is_empty(),
                    fin_seq: role.fin_seq,
                }
            }
        }
    };
    match action {
        Rto::Ignore => (),
        Rto::Timeout => {
            timeout_half(inner, key, side, outgoing, wakers);
        }
        Rto::Probe {
            due,
            byte,
            seq,
            owner,
        } => {
            arm_at(inner, key, side, due, TcpTimer::Retransmit { key, side });
            let (src, dst) = local_peer(side, key);
            push_seg(
                outgoing,
                &owner,
                dst,
                src,
                key,
                TcpKind::Data {
                    seq,
                    bytes: vec![byte],
                },
            );
        }
        Rto::Resend {
            due,
            owner,
            data,
            seq,
            fin,
            fin_seq,
        } => {
            arm_at(inner, key, side, due, TcpTimer::Retransmit { key, side });
            let (src, dst) = local_peer(side, key);
            if let Some(bytes) = data {
                push_seg(
                    outgoing,
                    &owner,
                    dst,
                    src,
                    key,
                    TcpKind::Data { seq, bytes },
                );
            } else if fin {
                push_seg(
                    outgoing,
                    &owner,
                    dst,
                    src,
                    key,
                    TcpKind::Fin { seq: fin_seq },
                );
            }
        }
    }
}

fn timeout_half(
    inner: &mut NetInner,
    key: ConnKey,
    side: Side,
    outgoing: &mut Vec<Outbound>,
    wakers: &mut Vec<Waker>,
) {
    let owner = inner
        .conns
        .get(&key)
        .and_then(|conn| half(conn, side))
        .map(|role| role.owner.clone());
    if let Some(conn) = inner.conns.get_mut(&key)
        && let Some(role) = half_mut(conn, side)
    {
        role.fail = Some(ErrorKind::TimedOut);
        role.state = TcpState::Reset;
        role.closed = true;
    }
    if let Some(owner) = owner {
        let (src, dst) = local_peer(side, key);
        push_seg(outgoing, &owner, dst, src, key, TcpKind::Rst);
    }
    retire_side(inner, key, side, wakers);
}

#[allow(dropping_references)]
fn flush_half(
    inner: &mut NetInner,
    key: ConnKey,
    side: Side,
    now: u64,
    outgoing: &mut Vec<Outbound>,
    _wakers: &mut Vec<Waker>,
) {
    let Some(conn) = inner.conns.get_mut(&key) else {
        return;
    };
    let cfg = conn.cfg;
    let Some(role) = half_mut(conn, side) else {
        return;
    };
    if matches!(
        role.state,
        TcpState::Reset | TcpState::SynSent | TcpState::Listen | TcpState::Closed
    ) && !role.fin_sent
        && role.state != TcpState::FinWait
    {
        // Closed may still need a final FIN retransmit, handled by the timer.
    }
    if matches!(
        role.state,
        TcpState::Reset | TcpState::SynSent | TcpState::Listen
    ) {
        return;
    }
    loop {
        let inflight = role.unacked.len();
        let credit = (role.peer_rwnd as usize).saturating_sub(inflight);
        if role.unsent.is_empty() {
            break;
        }
        if credit == 0 {
            break;
        }
        let nagle = role.nodelay || inflight == 0 || role.unsent.len() >= cfg.mss_bytes;
        if !nagle {
            break;
        }
        let n = credit.min(cfg.mss_bytes).min(role.unsent.len());
        if n == 0 {
            break;
        }
        let bytes: Vec<u8> = role.unsent.drain(..n).collect();
        let seq = role.write_una + role.unacked.len() as u64;
        role.unacked.extend(bytes.iter().copied());
        let owner = role.owner.clone();
        let (src, dst) = local_peer(side, key);
        push_seg(
            outgoing,
            &owner,
            dst,
            src,
            key,
            TcpKind::Data { seq, bytes },
        );
    }
    if role.fin_queued
        && !role.fin_sent
        && role.unsent.is_empty()
        && role.unacked.is_empty()
        && role.peer_rwnd > 0
        || role.fin_queued && !role.fin_sent && role.unsent.is_empty() && role.unacked.is_empty()
    {
        role.fin_sent = true;
        role.fin_seq = role.write_una + role.unacked.len() as u64;
        let owner = role.owner.clone();
        let (src, dst) = local_peer(side, key);
        let seq = role.fin_seq;
        push_seg(outgoing, &owner, dst, src, key, TcpKind::Fin { seq });
    }
    let need_timer = (!role.unacked.is_empty()
        || (role.fin_sent && !role.fin_acked)
        || (role.peer_rwnd == 0 && role.unacked.is_empty() && !role.unsent.is_empty()))
        && role.timer.is_none();
    let due = now.saturating_add(cfg.rto_initial_ns);
    if role.fin_acked && role.peer_eof {
        role.state = TcpState::Closed;
    }
    let terminal = role.state == TcpState::Closed
        && role.fin_acked
        && role.unacked.is_empty()
        && role.unsent.is_empty()
        && (role.peer_eof || role.graceful);
    drop(role);
    drop(conn);
    if need_timer {
        arm_at(inner, key, side, due, TcpTimer::Retransmit { key, side });
    }
    if terminal {
        retire_side(inner, key, side, _wakers);
    }
}

pub(crate) fn resolve_tcp_split(
    inner: &mut NetInner,
    dst: SocketAddr,
    src: SocketAddr,
) -> io::Result<SocketAddr> {
    let vip = ServiceAddr::tcp(dst);
    if !inner.ipvs.contains(&vip) {
        return Ok(dst);
    }
    let healthy: Vec<(SocketAddr, bool)> = Vec::new();
    let _ = healthy;
    // Manual selection to avoid double borrow.
    let Some(choice) = select_healthy(inner, vip, src) else {
        return Err(fail_io(
            ErrorKind::ConnectionRefused,
            "vip has no healthy backend",
        ));
    };
    Ok(choice)
}

fn select_healthy(inner: &mut NetInner, vip: ServiceAddr, src: SocketAddr) -> Option<SocketAddr> {
    // Take ipvs out, decide health from the rest, put it back.
    let mut ipvs = std::mem::take(&mut inner.ipvs);
    let choice = ipvs.select_backend(vip, src, |ip| super::core::ip_healthy(inner, ip));
    inner.ipvs = ipvs;
    choice
}

pub struct SimTcpListener {
    net: Arc<SimNetwork>,
    token: SocketToken,
}

impl SimTcpListener {
    pub fn bind(net: &Arc<SimNetwork>, addr: impl ToSimSocketAddrs) -> io::Result<Self> {
        let mut inner = net.lock_inner();
        let addrs = addr.to_sim_socket_addrs(&inner.dns)?;
        let Some(addr) = addrs.into_iter().next() else {
            return Err(fail_io(ErrorKind::NotFound, "empty bind address"));
        };
        let ip = super::core::concretize_ip(&inner, addr.ip())?;
        let node = super::core::require_bindable(&inner, ip)?;
        let generation = inner.generations.get(&node).map(|(_, g)| *g).unwrap_or(1);
        let token = SocketToken(inner.alloc_token());
        let port = if addr.port() == 0 {
            super::core::alloc_ephemeral(&mut inner, ip, PortNamespace::Tcp, token)?
        } else {
            super::core::alloc_specific(&mut inner, ip, PortNamespace::Tcp, addr.port(), token)?;
            addr.port()
        };
        let local = SocketAddr::new(ip, port);
        let backlog = inner.tcp.accept_backlog;
        inner.listeners.insert(
            token,
            ListenerSlot {
                token,
                owner: node,
                generation,
                local,
                closed: false,
                backlog,
                accept_queue: VecDeque::new(),
                waker: None,
            },
        );
        inner.listener_by_addr.insert(local, token);
        drop(inner);
        Ok(Self {
            net: Arc::clone(net),
            token,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        let inner = self.net.lock_inner();
        inner
            .listeners
            .get(&self.token)
            .map(|slot| slot.local)
            .ok_or_else(|| fail_io(ErrorKind::NotConnected, "listener closed"))
    }

    pub fn try_accept(&self) -> io::Result<SimTcpStream> {
        let mut inner = self.net.lock_inner();
        let slot = inner
            .listeners
            .get(&self.token)
            .ok_or_else(|| fail_io(ErrorKind::ConnectionAborted, "listener closed"))?;
        if slot.closed || core::socket_dead(&inner, &slot.owner, slot.generation, slot.closed) {
            return Err(fail_io(ErrorKind::ConnectionAborted, "listener closed"));
        }
        let queued: Vec<ConnKey> = inner
            .listeners
            .get(&self.token)
            .map(|slot| slot.accept_queue.iter().copied().collect())
            .unwrap_or_default();
        let mut chosen = None;
        for key in queued {
            let alive = inner.conns.get(&key).is_some_and(|conn| {
                conn.server
                    .as_ref()
                    .is_some_and(|role| role.state != TcpState::Reset && role.fail.is_none())
            });
            if let Some(listener) = inner.listeners.get_mut(&self.token) {
                listener.accept_queue.pop_front();
            }
            if alive {
                chosen = Some(key);
                break;
            }
        }
        let Some(key) = chosen else {
            return Err(fail_io(ErrorKind::WouldBlock, "accept queue empty"));
        };
        if let Some(conn) = inner.conns.get_mut(&key)
            && let Some(server) = conn.server.as_mut()
        {
            server.accepted = true;
            let token = server.token;
            drop(inner);
            return Ok(SimTcpStream {
                inner: Arc::new(StreamHandle {
                    net: Arc::clone(&self.net),
                    token,
                }),
            });
        }
        Err(fail_io(
            ErrorKind::ConnectionAborted,
            "accepted conn missing",
        ))
    }

    pub fn poll_accept(&self, cx: &mut Context<'_>) -> Poll<io::Result<SimTcpStream>> {
        match self.try_accept() {
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                let mut inner = self.net.lock_inner();
                if let Some(slot) = inner.listeners.get_mut(&self.token) {
                    slot.waker = Some(cx.waker().clone());
                }
                Poll::Pending
            }
            other => Poll::Ready(other),
        }
    }

    pub fn accept(&self) -> AcceptFut<'_> {
        AcceptFut { listener: self }
    }
}

impl Drop for SimTcpListener {
    fn drop(&mut self) {
        let mut wakers = Vec::new();
        let mut outgoing = Vec::new();
        {
            let mut inner = self.net.lock_inner();
            let Some(slot) = inner.listeners.remove(&self.token) else {
                return;
            };
            inner.listener_by_addr.remove(&slot.local);
            unbind_port(
                &mut inner,
                slot.local.ip(),
                PortNamespace::Tcp,
                slot.local.port(),
                slot.token,
            );
            if let Some(waker) = slot.waker {
                wakers.push(waker);
            }
            let queued = slot.accept_queue;
            let owner = slot.owner;
            for key in queued {
                if let Some(conn) = inner.conns.get_mut(&key)
                    && let Some(server) = conn.server.as_mut()
                {
                    server.fail = Some(ErrorKind::ConnectionReset);
                    server.state = TcpState::Reset;
                    server.closed = true;
                }
                push_seg(
                    &mut outgoing,
                    &owner,
                    key.client,
                    key.server,
                    key,
                    TcpKind::Rst,
                );
                retire_side(&mut inner, key, Side::Server, &mut wakers);
            }
        }
        for packet in outgoing {
            let _ = self.net.submit_outbound(packet);
        }
        for waker in wakers {
            waker.wake();
        }
    }
}

pub struct AcceptFut<'a> {
    listener: &'a SimTcpListener,
}

impl Future for AcceptFut<'_> {
    type Output = io::Result<SimTcpStream>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.listener.poll_accept(cx)
    }
}

struct StreamHandle {
    net: Arc<SimNetwork>,
    token: SocketToken,
}

pub struct SimTcpStream {
    inner: Arc<StreamHandle>,
}

impl std::fmt::Debug for SimTcpStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimTcpStream").finish_non_exhaustive()
    }
}

pub struct SimTcpReadHalf {
    inner: Arc<StreamHandle>,
}

pub struct SimTcpWriteHalf {
    inner: Arc<StreamHandle>,
}

impl SimTcpStream {
    pub fn connect(net: &Arc<SimNetwork>, addr: impl ToSimSocketAddrs) -> ConnectFut {
        ConnectFut::start(net, addr)
    }

    pub fn conn_id(&self) -> Option<ConnId> {
        let inner = self.inner.net.lock_inner();
        inner
            .tcp_tokens
            .get(&self.inner.token)
            .map(|(key, _)| ConnId(key.conn_id))
    }

    pub fn nodelay(&self) -> bool {
        self.with_role(|role| role.nodelay).unwrap_or(true)
    }

    pub fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        self.with_role_mut(|role| {
            role.nodelay = nodelay;
            Ok(())
        })
    }

    pub fn state(&self) -> TcpState {
        self.with_role(|role| role.state).unwrap_or(TcpState::Reset)
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        let inner = self.inner.net.lock_inner();
        let (key, side) = lookup(&inner, self.inner.token)?;
        let (local, _) = local_peer(side, key);
        Ok(local)
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        let inner = self.inner.net.lock_inner();
        let (key, side) = lookup(&inner, self.inner.token)?;
        let (_, peer) = local_peer(side, key);
        Ok(peer)
    }

    pub fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        read_token(&self.inner.net, self.inner.token, buf)
    }

    pub fn poll_read(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        poll_read_token(&self.inner.net, self.inner.token, cx, buf)
    }

    pub fn try_write(&self, buf: &[u8]) -> io::Result<usize> {
        write_token(&self.inner.net, self.inner.token, buf)
    }

    pub fn poll_write(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        poll_write_token(&self.inner.net, self.inner.token, cx, buf)
    }

    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        std::future::poll_fn(|cx| self.poll_read(cx, buf)).await
    }

    pub async fn write(&self, buf: &[u8]) -> io::Result<usize> {
        std::future::poll_fn(|cx| self.poll_write(cx, buf)).await
    }

    pub async fn write_all(&self, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.write(buf).await?;
            if n == 0 {
                return Err(fail_io(ErrorKind::WriteZero, "tcp write wrote zero"));
            }
            buf = &buf[n..];
        }
        Ok(())
    }

    pub fn shutdown_write(&self) -> io::Result<()> {
        shutdown_token(&self.inner.net, self.inner.token)
    }

    pub fn into_split(self) -> (SimTcpReadHalf, SimTcpWriteHalf) {
        (
            SimTcpReadHalf {
                inner: Arc::clone(&self.inner),
            },
            SimTcpWriteHalf { inner: self.inner },
        )
    }

    fn with_role<R>(&self, f: impl FnOnce(&TcpRole) -> R) -> io::Result<R> {
        let inner = self.inner.net.lock_inner();
        let (key, side) = lookup(&inner, self.inner.token)?;
        let conn = inner
            .conns
            .get(&key)
            .ok_or_else(|| fail_io(ErrorKind::ConnectionReset, "tcp reset"))?;
        let role =
            half(conn, side).ok_or_else(|| fail_io(ErrorKind::ConnectionReset, "tcp reset"))?;
        Ok(f(role))
    }

    fn with_role_mut<R>(&self, f: impl FnOnce(&mut TcpRole) -> io::Result<R>) -> io::Result<R> {
        let mut inner = self.inner.net.lock_inner();
        let (key, side) = lookup(&inner, self.inner.token)?;
        let conn = inner
            .conns
            .get_mut(&key)
            .ok_or_else(|| fail_io(ErrorKind::ConnectionReset, "tcp reset"))?;
        let role =
            half_mut(conn, side).ok_or_else(|| fail_io(ErrorKind::ConnectionReset, "tcp reset"))?;
        f(role)
    }
}

impl SimTcpReadHalf {
    pub fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        read_token(&self.inner.net, self.inner.token, buf)
    }

    pub fn poll_read(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        poll_read_token(&self.inner.net, self.inner.token, cx, buf)
    }

    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        std::future::poll_fn(|cx| self.poll_read(cx, buf)).await
    }
}

impl SimTcpWriteHalf {
    pub fn try_write(&self, buf: &[u8]) -> io::Result<usize> {
        write_token(&self.inner.net, self.inner.token, buf)
    }

    pub fn poll_write(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        poll_write_token(&self.inner.net, self.inner.token, cx, buf)
    }

    pub async fn write(&self, buf: &[u8]) -> io::Result<usize> {
        std::future::poll_fn(|cx| self.poll_write(cx, buf)).await
    }

    pub fn shutdown_write(&self) -> io::Result<()> {
        shutdown_token(&self.inner.net, self.inner.token)
    }
}

fn lookup(inner: &NetInner, token: SocketToken) -> io::Result<(ConnKey, Side)> {
    if let Some(err) = inner.tcp_errors.get(&token).copied() {
        return Err(fail_io(err, "tcp closed"));
    }
    inner
        .tcp_tokens
        .get(&token)
        .copied()
        .ok_or_else(|| fail_io(ErrorKind::ConnectionReset, "tcp reset"))
}

fn ensure_live(inner: &NetInner, token: SocketToken) -> io::Result<(ConnKey, Side)> {
    let (key, side) = lookup(inner, token)?;
    let conn = inner
        .conns
        .get(&key)
        .ok_or_else(|| fail_io(ErrorKind::ConnectionReset, "tcp reset"))?;
    let role = half(conn, side).ok_or_else(|| fail_io(ErrorKind::ConnectionReset, "tcp reset"))?;
    if core::socket_dead(inner, &role.owner, role.generation, role.closed)
        || role.state == TcpState::Reset
    {
        let kind = role.fail.unwrap_or(ErrorKind::ConnectionReset);
        return Err(fail_io(kind, "tcp dead"));
    }
    Ok((key, side))
}

fn read_token(net: &SimNetwork, token: SocketToken, buf: &mut [u8]) -> io::Result<usize> {
    let mut inner = net.lock_inner();
    let (key, side) = ensure_live(&inner, token)?;
    let now = net.now_ns();
    let conn = inner
        .conns
        .get_mut(&key)
        .ok_or_else(|| fail_io(ErrorKind::ConnectionReset, "tcp reset"))?;
    let cfg = conn.cfg;
    let role =
        half_mut(conn, side).ok_or_else(|| fail_io(ErrorKind::ConnectionReset, "tcp reset"))?;
    if role.recv_ready.is_empty() {
        if role.peer_eof {
            return Ok(0);
        }
        return Err(fail_io(ErrorKind::WouldBlock, "tcp read empty"));
    }
    let n = buf.len().min(role.recv_ready.len());
    for byte in buf.iter_mut().take(n) {
        *byte = role.recv_ready.pop_front().unwrap_or(0);
    }
    let old = role.last_advertised;
    let new = rwnd_of(role, &cfg);
    let thresh = cfg.mss_bytes.min((cfg.recv_buf_bytes / 2).max(1));
    let grew = (old == 0 && new > 0) || (new.saturating_sub(old) as usize) >= thresh;
    role.last_advertised = new;
    let owner = role.owner.clone();
    let ack = role.next_expected;
    if grew {
        let (src, dst) = local_peer(side, key);
        let mut outgoing = Vec::new();
        push_seg(
            &mut outgoing,
            &owner,
            dst,
            src,
            key,
            TcpKind::Ack {
                ack_seq: ack,
                rwnd: new,
            },
        );
        drop(inner);
        for packet in outgoing {
            net.submit_outbound(packet)?;
        }
        let _ = now;
        return Ok(n);
    }
    let _ = now;
    Ok(n)
}

fn poll_read_token(
    net: &SimNetwork,
    token: SocketToken,
    cx: &mut Context<'_>,
    buf: &mut [u8],
) -> Poll<io::Result<usize>> {
    match read_token(net, token, buf) {
        Err(err) if err.kind() == ErrorKind::WouldBlock => {
            let mut inner = net.lock_inner();
            if let Ok((key, side)) = lookup(&inner, token)
                && let Some(conn) = inner.conns.get_mut(&key)
                && let Some(role) = half_mut(conn, side)
            {
                role.read_waker = Some(cx.waker().clone());
            }
            Poll::Pending
        }
        other => Poll::Ready(other),
    }
}

#[allow(dropping_references)]
fn write_token(net: &SimNetwork, token: SocketToken, buf: &[u8]) -> io::Result<usize> {
    let mut outgoing = Vec::new();
    let mut wakers = Vec::new();
    let n = {
        let mut inner = net.lock_inner();
        let (key, side) = ensure_live(&inner, token)?;
        let now = net.now_ns();
        let conn = inner
            .conns
            .get_mut(&key)
            .ok_or_else(|| fail_io(ErrorKind::ConnectionReset, "tcp reset"))?;
        let cfg = conn.cfg;
        let role =
            half_mut(conn, side).ok_or_else(|| fail_io(ErrorKind::ConnectionReset, "tcp reset"))?;
        if matches!(role.state, TcpState::FinWait | TcpState::Closed) {
            return Err(fail_io(ErrorKind::BrokenPipe, "tcp write after shutdown"));
        }
        let inflight = role.unacked.len() + role.unsent.len();
        let avail = cfg.send_buf_bytes.saturating_sub(inflight);
        if avail == 0 {
            return Err(fail_io(ErrorKind::WouldBlock, "tcp send buffer full"));
        }
        let n = avail.min(buf.len());
        role.unsent.extend(buf.iter().take(n).copied());
        drop(role);
        drop(conn);
        flush_half(&mut inner, key, side, now, &mut outgoing, &mut wakers);
        n
    };
    for packet in outgoing {
        net.submit_outbound(packet)?;
    }
    for waker in wakers {
        waker.wake();
    }
    Ok(n)
}

fn poll_write_token(
    net: &SimNetwork,
    token: SocketToken,
    cx: &mut Context<'_>,
    buf: &[u8],
) -> Poll<io::Result<usize>> {
    match write_token(net, token, buf) {
        Err(err) if err.kind() == ErrorKind::WouldBlock => {
            let mut inner = net.lock_inner();
            if let Ok((key, side)) = lookup(&inner, token)
                && let Some(conn) = inner.conns.get_mut(&key)
                && let Some(role) = half_mut(conn, side)
            {
                role.write_waker = Some(cx.waker().clone());
            }
            Poll::Pending
        }
        other => Poll::Ready(other),
    }
}

fn shutdown_token(net: &SimNetwork, token: SocketToken) -> io::Result<()> {
    let mut outgoing = Vec::new();
    let mut wakers = Vec::new();
    {
        let mut inner = net.lock_inner();
        let (key, side) = ensure_live(&inner, token)?;
        let now = net.now_ns();
        if let Some(conn) = inner.conns.get_mut(&key)
            && let Some(role) = half_mut(conn, side)
        {
            if matches!(role.state, TcpState::FinWait | TcpState::Closed) {
                return Err(fail_io(ErrorKind::BrokenPipe, "tcp already shut down"));
            }
            role.graceful = true;
            role.fin_queued = true;
            if role.state == TcpState::Established {
                role.state = TcpState::FinWait;
            }
        }
        flush_half(&mut inner, key, side, now, &mut outgoing, &mut wakers);
    }
    for packet in outgoing {
        net.submit_outbound(packet)?;
    }
    for waker in wakers {
        waker.wake();
    }
    Ok(())
}

impl Drop for StreamHandle {
    fn drop(&mut self) {
        let mut outgoing = Vec::new();
        let mut wakers = Vec::new();
        {
            let mut inner = self.net.lock_inner();
            let Ok((key, side)) = lookup(&inner, self.token) else {
                inner.tcp_errors.remove(&self.token);
                return;
            };
            let graceful = inner
                .conns
                .get(&key)
                .and_then(|conn| half(conn, side))
                .is_some_and(|role| role.graceful || role.state == TcpState::Closed);
            if graceful {
                return;
            }
            let owner = inner
                .conns
                .get(&key)
                .and_then(|conn| half(conn, side))
                .map(|role| role.owner.clone());
            if let Some(owner) = owner {
                let (src, dst) = local_peer(side, key);
                push_seg(&mut outgoing, &owner, dst, src, key, TcpKind::Rst);
            }
            if let Some(conn) = inner.conns.get_mut(&key)
                && let Some(role) = half_mut(conn, side)
            {
                role.fail = Some(ErrorKind::ConnectionReset);
                role.state = TcpState::Reset;
                role.closed = true;
            }
            retire_side(&mut inner, key, side, &mut wakers);
        }
        for packet in outgoing {
            let _ = self.net.submit_outbound(packet);
        }
        for waker in wakers {
            waker.wake();
        }
    }
}

pub struct ConnectFut {
    net: Arc<SimNetwork>,
    token: SocketToken,
    done: bool,
}

impl ConnectFut {
    fn start(net: &Arc<SimNetwork>, addr: impl ToSimSocketAddrs) -> Self {
        match connect_now(net, addr) {
            Ok(fut) => fut,
            Err(err) => Self {
                net: Arc::clone(net),
                token: SocketToken(0),
                done: true,
            }
            .with_error(err),
        }
    }

    fn with_error(self, err: io::Error) -> Self {
        let mut inner = self.net.lock_inner();
        inner.tcp_errors.insert(self.token, err.kind());
        // Stash the message alongside the kind by using a side map of strings? Kind is enough
        // for VIP refusal (ConnectionRefused) and addr errors. Keep the original error text
        // in tcp_error_msg.
        inner.tcp_error_msg.insert(self.token, err.to_string());
        drop(inner);
        self
    }
}

fn connect_now(net: &Arc<SimNetwork>, addr: impl ToSimSocketAddrs) -> io::Result<ConnectFut> {
    let dst = {
        let inner = net.lock_inner();
        let addrs = addr.to_sim_socket_addrs(&inner.dns)?;
        addrs
            .into_iter()
            .next()
            .ok_or_else(|| fail_io(ErrorKind::NotFound, "empty connect address"))?
    };
    // Resolve VIP before any NetStat mutation.
    let real = {
        let mut inner = net.lock_inner();
        let src_node = crate::plugin::current_node_id()
            .ok_or_else(|| fail_io(ErrorKind::AddrNotAvailable, "connect requires current node"))?;
        if !super::core::node_bindable(&inner, &src_node) {
            return Err(fail_io(ErrorKind::BrokenPipe, "tcp connect on dead node"));
        }
        let src_ip = inner
            .node_ip
            .get(&src_node)
            .copied()
            .ok_or_else(|| fail_io(ErrorKind::AddrNotAvailable, "source node has no ip"))?;
        let src = SocketAddr::new(src_ip, 0);
        resolve_tcp_split(&mut inner, dst, src)?
    };
    let mut inner = net.lock_inner();
    let src_node = crate::plugin::current_node_id()
        .ok_or_else(|| fail_io(ErrorKind::AddrNotAvailable, "connect requires current node"))?;
    let src_ip = inner
        .node_ip
        .get(&src_node)
        .copied()
        .ok_or_else(|| fail_io(ErrorKind::AddrNotAvailable, "source node has no ip"))?;
    let generation = inner
        .generations
        .get(&src_node)
        .map(|(_, g)| *g)
        .unwrap_or(1);
    let token = SocketToken(inner.alloc_token());
    let port = super::core::alloc_ephemeral(&mut inner, src_ip, PortNamespace::Tcp, token)?;
    let client_addr = SocketAddr::new(src_ip, port);
    let conn_id = alloc_conn_id(&mut inner);
    let key = ConnKey {
        conn_id,
        client: client_addr,
        server: real,
    };
    let cfg = inner.tcp;
    let now = net.now_ns();
    let connect_deadline_ns = now.saturating_add(cfg.connect_timeout_ns);
    let mut client = TcpRole {
        token,
        owner: src_node.clone(),
        generation,
        state: TcpState::SynSent,
        closed: false,
        nodelay: cfg.nodelay,
        peer_rwnd: 0,
        last_advertised: cfg.recv_buf_bytes as u32,
        write_una: 0,
        unacked: VecDeque::new(),
        unsent: VecDeque::new(),
        retransmit_attempt: 0,
        fin_queued: false,
        fin_sent: false,
        fin_acked: false,
        fin_seq: 0,
        graceful: false,
        next_expected: 0,
        recv_ready: VecDeque::new(),
        reassembly: BTreeMap::new(),
        reassembly_bytes: 0,
        fin_at: None,
        peer_eof: false,
        client_confirmed: true,
        handshake_deadline_ns: None,
        syn_attempt: 0,
        connect_deadline_ns,
        timer: None,
        read_waker: None,
        write_waker: None,
        connect_waker: None,
        accepted: true,
        fail: None,
    };
    let due = connect_deadline_ns.min(now.saturating_add(cfg.rto_initial_ns));
    inner.timer_seq = inner.timer_seq.saturating_add(1);
    let timer_id = inner.timer_seq;
    client.timer = Some((due, timer_id));
    inner.tcp_timers.insert(
        (due, timer_id),
        TcpTimer::Handshake {
            key,
            side: Side::Client,
        },
    );
    inner.conns.insert(
        key,
        TcpConn {
            cfg,
            client: Some(client),
            server: None,
        },
    );
    index_token(&mut inner, token, key, Side::Client);
    let mut outgoing = Vec::new();
    push_seg(
        &mut outgoing,
        &src_node,
        real,
        client_addr,
        key,
        TcpKind::Syn,
    );
    drop(inner);
    for packet in outgoing {
        net.submit_outbound(packet)?;
    }
    Ok(ConnectFut {
        net: Arc::clone(net),
        token,
        done: false,
    })
}

impl Future for ConnectFut {
    type Output = io::Result<SimTcpStream>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut inner = this.net.lock_inner();
        if this.token.0 == 0 && this.done {
            let kind = inner
                .tcp_errors
                .remove(&this.token)
                .unwrap_or(ErrorKind::ConnectionRefused);
            let msg = inner
                .tcp_error_msg
                .remove(&this.token)
                .unwrap_or_else(|| "tcp connect failed".into());
            return Poll::Ready(Err(io::Error::new(kind, msg)));
        }
        if let Some(kind) = inner.tcp_errors.get(&this.token).copied() {
            let msg = inner
                .tcp_error_msg
                .get(&this.token)
                .cloned()
                .unwrap_or_else(|| "tcp connect failed".into());
            this.done = true;
            return Poll::Ready(Err(io::Error::new(kind, msg)));
        }
        let Ok((key, side)) = lookup(&inner, this.token) else {
            this.done = true;
            return Poll::Ready(Err(fail_io(
                ErrorKind::ConnectionReset,
                "tcp connect reset",
            )));
        };
        let state = inner
            .conns
            .get(&key)
            .and_then(|conn| half(conn, side))
            .map(|role| (role.state, role.fail));
        match state {
            Some((TcpState::SynSent, _)) => {
                if let Some(conn) = inner.conns.get_mut(&key)
                    && let Some(role) = half_mut(conn, side)
                {
                    role.connect_waker = Some(cx.waker().clone());
                }
                Poll::Pending
            }
            Some((TcpState::Reset, Some(kind))) => {
                this.done = true;
                Poll::Ready(Err(fail_io(kind, "tcp connect failed")))
            }
            Some((TcpState::Reset, None)) => {
                this.done = true;
                Poll::Ready(Err(fail_io(
                    ErrorKind::ConnectionReset,
                    "tcp connect reset",
                )))
            }
            Some(_) => {
                this.done = true;
                let token = this.token;
                drop(inner);
                Poll::Ready(Ok(SimTcpStream {
                    inner: Arc::new(StreamHandle {
                        net: Arc::clone(&this.net),
                        token,
                    }),
                }))
            }
            None => {
                this.done = true;
                Poll::Ready(Err(fail_io(
                    ErrorKind::ConnectionRefused,
                    "tcp connect failed",
                )))
            }
        }
    }
}

impl Drop for ConnectFut {
    fn drop(&mut self) {
        if self.done || self.token.0 == 0 {
            let mut inner = self.net.lock_inner();
            inner.tcp_errors.remove(&self.token);
            inner.tcp_error_msg.remove(&self.token);
            return;
        }
        let mut outgoing = Vec::new();
        let mut wakers = Vec::new();
        {
            let mut inner = self.net.lock_inner();
            let Ok((key, side)) = lookup(&inner, self.token) else {
                return;
            };
            let still_syn = inner
                .conns
                .get(&key)
                .and_then(|conn| half(conn, side))
                .is_some_and(|role| role.state == TcpState::SynSent);
            if !still_syn {
                return;
            }
            let owner = inner
                .conns
                .get(&key)
                .and_then(|conn| half(conn, side))
                .map(|role| role.owner.clone());
            if let Some(owner) = owner {
                let (src, dst) = local_peer(side, key);
                push_seg(&mut outgoing, &owner, dst, src, key, TcpKind::Rst);
            }
            mark_reset(
                &mut inner,
                key,
                side,
                ErrorKind::ConnectionReset,
                &mut wakers,
            );
        }
        for packet in outgoing {
            let _ = self.net.submit_outbound(packet);
        }
    }
}

pub(crate) fn teardown_node(
    inner: &mut NetInner,
    node: &NodeId,
    outgoing: &mut Vec<Outbound>,
    wakers: &mut Vec<Waker>,
) {
    let tokens: Vec<SocketToken> = inner
        .listeners
        .iter()
        .filter(|(_, slot)| slot.owner == *node)
        .map(|(token, _)| *token)
        .collect();
    for token in tokens {
        if let Some(slot) = inner.listeners.remove(&token) {
            inner.listener_by_addr.remove(&slot.local);
            unbind_port(
                inner,
                slot.local.ip(),
                PortNamespace::Tcp,
                slot.local.port(),
                token,
            );
            if let Some(waker) = slot.waker {
                wakers.push(waker);
            }
            for key in slot.accept_queue {
                if let Some(conn) = inner.conns.get_mut(&key)
                    && let Some(server) = conn.server.as_mut()
                    && server.owner == *node
                {
                    server.closed = true;
                    server.state = TcpState::Reset;
                    server.fail = Some(ErrorKind::ConnectionReset);
                }
            }
        }
    }
    let keys: Vec<ConnKey> = inner.conns.keys().copied().collect();
    for key in keys {
        for side in [Side::Client, Side::Server] {
            let owned = inner
                .conns
                .get(&key)
                .and_then(|conn| half(conn, side))
                .is_some_and(|role| role.owner == *node);
            if !owned {
                continue;
            }
            let peer_same = inner.conns.get(&key).is_some_and(|conn| {
                let other = match side {
                    Side::Client => Side::Server,
                    Side::Server => Side::Client,
                };
                half(conn, other).is_some_and(|role| role.owner == *node)
            });
            if peer_same {
                if let Some(conn) = inner.conns.get_mut(&key)
                    && let Some(role) = half_mut(conn, side)
                {
                    role.closed = true;
                    role.state = TcpState::Reset;
                    role.fail = Some(ErrorKind::ConnectionReset);
                }
                retire_side(inner, key, side, wakers);
            } else {
                let owner = node.clone();
                let (src, dst) = local_peer(side, key);
                if let Some(conn) = inner.conns.get_mut(&key)
                    && let Some(role) = half_mut(conn, side)
                {
                    role.closed = true;
                    role.state = TcpState::Reset;
                    role.fail = Some(ErrorKind::ConnectionReset);
                }
                push_seg(outgoing, &owner, dst, src, key, TcpKind::Rst);
                retire_side(inner, key, side, wakers);
            }
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn conn_count(inner: &NetInner) -> usize {
    inner.conns.len()
}
